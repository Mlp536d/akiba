//! The secret of a room link, sealed to a one-time X-Wing key (HPKE, RFC 9180,
//! with the suite's X25519 + ML-KEM-768).

use std::fmt;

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

/// A one-time key: what to keep, and the public key to send.
pub fn ephemeral() -> Result<(LinkSecretKey, Vec<u8>), MlsError> {
    guard(|| {
        let provider = provider()?;
        let seed = random(&provider)?;
        let pair = provider
            .crypto()
            .derive_hpke_keypair(CIPHERSUITE.hpke_config(), &*seed)
            .map_err(|e| MlsError::openmls(&e))?;
        check_hpke_key(&pair.public)?;
        Ok((LinkSecretKey(pair.private), pair.public))
    })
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
