//! Profile key derivation: Argon2id for the master key, HKDF-SHA256 for subkeys.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

const AEAD_INFO: &[u8] = b"akiba/store/v1/aead";
const INDEX_INFO: &[u8] = b"akiba/store/v1/index";

/// Argon2id cost parameters. Stored in the database so they can change later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// 128 MiB, 3 passes, 1 lane.
    pub const PROFILE_DEFAULT: KdfParams = KdfParams {
        m_cost_kib: 131_072,
        t_cost: 3,
        p_cost: 1,
    };
}

#[derive(Debug, thiserror::Error)]
pub enum KdfError {
    #[error("invalid key derivation parameters")]
    InvalidParams,
}

/// Key derived from the profile password. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey { .. }")
    }
}

/// Subkeys used by the record layer. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StoreKeys {
    aead: [u8; 32],
    index: [u8; 32],
}

impl StoreKeys {
    pub fn from_master(master: &MasterKey) -> StoreKeys {
        let hk = Hkdf::<Sha256>::new(None, &master.0);
        let mut keys = StoreKeys {
            aead: [0; 32],
            index: [0; 32],
        };
        // Expanding 32 bytes is far below the 255 * 32 limit: cannot fail.
        hk.expand(AEAD_INFO, &mut keys.aead)
            .expect("32 bytes is a valid HKDF output length");
        hk.expand(INDEX_INFO, &mut keys.index)
            .expect("32 bytes is a valid HKDF output length");
        keys
    }

    pub(crate) fn aead_key(&self) -> &[u8; 32] {
        &self.aead
    }

    pub(crate) fn index_key(&self) -> &[u8; 32] {
        &self.index
    }
}

impl fmt::Debug for StoreKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKeys { .. }")
    }
}

/// Derives the 32-byte master key with Argon2id (version 0x13).
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<MasterKey, KdfError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| KdfError::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = MasterKey([0; 32]);
    argon
        .hash_password_into(password, salt, &mut key.0)
        .map_err(|_| KdfError::InvalidParams)?;
    Ok(key)
}
