//! The secret of a room link, sealed to a one-time X-Wing key (HPKE, RFC 9180,
//! with the suite's X25519 + ML-KEM-768); the contact key of a session, and
//! the requests sealed to it or to a one-time reply key (plan 5, decision 21).

use std::fmt;

use akiba_proto::public::{MAX_SEALED_REQUEST_BYTES, SealedRequest, XWingPublic};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{HpkeCiphertext, HpkePrivateKey};
use zeroize::Zeroizing;

use crate::checks::check_hpke_key;
use crate::{CIPHERSUITE, MlsError, Provider, guard};

/// X-Wing ciphertext: ML-KEM-768 (1088) and an X25519 key (32).
const KEM_OUTPUT_LEN: usize = 1120;
/// The sealed secret: what encapsulates the key, the secret and its tag.
pub const SEALED_SECRET_LEN: usize = KEM_OUTPUT_LEN + 32 + 16;
const INFO: &[u8] = b"akiba/room/link/v1";
/// Of a request: a knock, an admission, a contact request.
const REQUEST_INFO: &[u8] = b"akiba/request/v1";
/// What sealing adds to a request: the X-Wing ciphertext and the tag.
pub const REQUEST_OVERHEAD: usize = KEM_OUTPUT_LEN + 16;
/// The largest request that, sealed, fits in a [`SealedRequest`].
pub const MAX_REQUEST_BYTES: usize = MAX_SEALED_REQUEST_BYTES - REQUEST_OVERHEAD;

/// The private half of a one-time key, wiped on drop. Opens one secret.
pub struct LinkSecretKey(HpkePrivateKey);

impl fmt::Debug for LinkSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkSecretKey(..)")
    }
}

fn provider() -> Result<Provider, MlsError> {
    Provider::new().map_err(|_| MlsError::Internal)
}

fn random(provider: &Provider) -> Result<Zeroizing<[u8; 32]>, MlsError> {
    let bytes = provider
        .rand()
        .random_array()
        .map_err(|_| MlsError::Internal)?;
    Ok(Zeroizing::new(bytes))
}

/// A fresh X-Wing pair of the suite.
fn keypair() -> Result<(HpkePrivateKey, Vec<u8>), MlsError> {
    guard(|| {
        let provider = provider()?;
        let seed = random(&provider)?;
        let pair = provider
            .crypto()
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &*seed)
            .map_err(|e| MlsError::openmls(&e))?;
        check_hpke_key(&pair.public)?;
        Ok((pair.private, pair.public))
    })
}

/// A one-time key: what to keep, and the public key to send.
pub fn ephemeral() -> Result<(LinkSecretKey, Vec<u8>), MlsError> {
    let (private, public) = keypair()?;
    Ok((LinkSecretKey(private), public))
}

/// The contact key of a session (plan 5, decision 23): drawn when the public
/// service starts, kept in memory only, wiped on drop. Its public half is
/// published with the session's presences; nothing ties two sessions by it.
/// Also the one-time reply key of a knock, drawn for it alone.
pub struct SessionKey(HpkePrivateKey);

impl SessionKey {
    pub fn generate() -> Result<(SessionKey, XWingPublic), MlsError> {
        let (private, public) = keypair()?;
        let public = XWingPublic::from_slice(&public).ok_or(MlsError::Internal)?;
        Ok((SessionKey(private), public))
    }

    /// A request sealed to this key by [`seal_request`]; an error for any
    /// other, whatever its bytes, and for one out of bounds.
    pub fn open_request(&self, sealed: &SealedRequest) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        let bytes = &sealed.0;
        if bytes.len() <= REQUEST_OVERHEAD || bytes.len() > MAX_SEALED_REQUEST_BYTES {
            return Err(MlsError::Malformed);
        }
        guard(|| {
            let (kem_output, ciphertext) = bytes.split_at(KEM_OUTPUT_LEN);
            let sealed = HpkeCiphertext {
                kem_output: kem_output.to_vec().into(),
                ciphertext: ciphertext.to_vec().into(),
            };
            let opened = provider()?
                .crypto()
                .hpke_open(
                    CIPHERSUITE.hpke_config(),
                    &sealed,
                    &self.0,
                    REQUEST_INFO,
                    &[],
                )
                .map_err(|e| MlsError::openmls(&e))?;
            Ok(Zeroizing::new(opened))
        })
    }
}

/// `request` sealed to the X-Wing key `to`: a session's contact key, or a
/// knock's reply key. Refuses a request too large to be sent.
pub fn seal_request(to: &XWingPublic, request: &[u8]) -> Result<SealedRequest, MlsError> {
    if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
        return Err(MlsError::Malformed);
    }
    check_hpke_key(to.as_bytes())?;
    guard(|| {
        let sealed = provider()?
            .crypto()
            .hpke_seal(
                CIPHERSUITE.hpke_config(),
                to.as_bytes(),
                REQUEST_INFO,
                &[],
                request,
            )
            .map_err(|e| MlsError::openmls(&e))?;
        if sealed.kem_output.as_slice().len() != KEM_OUTPUT_LEN {
            return Err(MlsError::Internal);
        }
        let sealed = [sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()].concat();
        if sealed.len() != request.len() + REQUEST_OVERHEAD {
            return Err(MlsError::Internal);
        }
        Ok(SealedRequest(sealed))
    })
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// A fresh secret, and that secret sealed to `public`. Refuses any key that is
/// not an X-Wing key, so no secret is ever protected by X25519 alone.
pub fn seal_secret(public: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), MlsError> {
    check_hpke_key(public)?;
    guard(|| {
        let provider = provider()?;
        let secret = random(&provider)?;
        let sealed = provider
            .crypto()
            .hpke_seal(CIPHERSUITE.hpke_config(), public, INFO, &[], &*secret)
            .map_err(|e| MlsError::openmls(&e))?;
        let sealed = [sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()].concat();
        if sealed.len() != SEALED_SECRET_LEN {
            return Err(MlsError::Internal);
        }
        Ok((secret, sealed))
    })
}

/// The secret sealed to the key of `key`.
pub fn open_secret(key: LinkSecretKey, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, MlsError> {
    if sealed.len() != SEALED_SECRET_LEN {
        return Err(MlsError::Malformed);
    }
    guard(|| {
        let (kem_output, ciphertext) = sealed.split_at(KEM_OUTPUT_LEN);
        let sealed = HpkeCiphertext {
            kem_output: kem_output.to_vec().into(),
            ciphertext: ciphertext.to_vec().into(),
        };
        let opened = provider()?
            .crypto()
            .hpke_open(CIPHERSUITE.hpke_config(), &sealed, &key.0, INFO, &[])
            .map_err(|e| MlsError::openmls(&e))?;
        let opened = Zeroizing::new(opened);
        let mut secret = Zeroizing::new([0u8; 32]);
        if opened.len() != secret.len() {
            return Err(MlsError::Malformed);
        }
        secret.copy_from_slice(&opened);
        Ok(secret)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_key_is_an_x_wing_key_drawn_each_time() {
        let (_, first) = SessionKey::generate().unwrap();
        let (key, second) = SessionKey::generate().unwrap();
        assert_ne!(first, second);
        assert!(check_hpke_key(first.as_bytes()).is_ok());
        // A secret can be sealed to it, and only X-Wing keys take one.
        assert!(seal_secret(second.as_bytes()).is_ok());
        assert_eq!(format!("{key:?}"), "SessionKey(..)");
    }

    #[test]
    fn a_request_opens_with_its_key_only() {
        let (key, public) = SessionKey::generate().unwrap();
        let (other, _) = SessionKey::generate().unwrap();
        let sealed = seal_request(&public, b"knock").unwrap();
        assert!(sealed.is_bounded());
        assert_eq!(key.open_request(&sealed).unwrap().as_slice(), b"knock");
        assert!(other.open_request(&sealed).is_err());
        // Nothing too large is sealed, nothing out of bounds is opened.
        let large = vec![1u8; MAX_REQUEST_BYTES];
        assert!(seal_request(&public, &large).unwrap().is_bounded());
        assert!(seal_request(&public, &[1u8; MAX_REQUEST_BYTES + 1]).is_err());
        assert!(key.open_request(&SealedRequest(vec![0; 10])).is_err());
        let too_large = SealedRequest(vec![0; MAX_SEALED_REQUEST_BYTES + 1]);
        assert!(key.open_request(&too_large).is_err());
    }
}
