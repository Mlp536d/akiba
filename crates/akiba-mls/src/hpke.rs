//! The secret of a room link, sealed to a one-time X-Wing key (HPKE, RFC 9180,
//! with the suite's X25519 + ML-KEM-768); and the contact key of a session.

use std::fmt;

use akiba_proto::public::XWingPublic;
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
pub struct SessionKey(
    #[expect(dead_code, reason = "opens the requests sealed to it, from task 15")] HpkePrivateKey,
);

impl SessionKey {
    pub fn generate() -> Result<(SessionKey, XWingPublic), MlsError> {
        let (private, public) = keypair()?;
        let public = XWingPublic::from_slice(&public).ok_or(MlsError::Internal)?;
        Ok((SessionKey(private), public))
    }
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
}
