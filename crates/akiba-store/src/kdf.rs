//! Profile key derivation: Argon2id for the master key, HKDF-SHA256 for subkeys.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

    /// Whether every cost is within the accepted limits. Costs read from a
    /// profile file are untrusted: check them before deriving a key.
    pub fn within_limits(&self) -> bool {
        (1..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            && (1..=MAX_T_COST).contains(&self.t_cost)
            && (1..=MAX_P_COST).contains(&self.p_cost)
    }
}

/// Upper limit for the memory cost: 1 GiB.
pub const MAX_M_COST_KIB: u32 = 1_048_576;
/// Upper limit for the number of passes.
pub const MAX_T_COST: u32 = 16;
/// Upper limit for the number of lanes.
pub const MAX_P_COST: u32 = 16;

#[derive(Debug, thiserror::Error)]
pub enum KdfError {
    #[error("invalid key derivation parameters")]
    InvalidParams,
    /// The working memory could not be allocated. Nothing is damaged.
    #[error("not enough memory for key derivation")]
    OutOfMemory,
}

/// Key derived from the profile password. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> MasterKey {
        MasterKey(*bytes)
    }
}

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

/// Derives a 32-byte master key with Argon2id (version 0x13).
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<MasterKey, KdfError> {
    argon2id_32(password, salt, params).map(|k| MasterKey(*k))
}

/// Argon2id (version 0x13) with a 32-byte output, wiped on drop. Used for the
/// profile password and for contact passphrases.
pub fn argon2id_32(
    password: &[u8],
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, KdfError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| KdfError::InvalidParams)?;
    // Caller-owned working memory, so the password-derived blocks are wiped on
    // drop (the argon2 crate frees its own allocation without wiping it).
    // `try_reserve_exact` keeps an out-of-memory condition an error, not an abort.
    let block_count = argon_params.block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| KdfError::OutOfMemory)?;
    memory.resize(block_count, Block::default());
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into_with_memory(password, salt, key.as_mut(), memory.as_mut_slice())
        .map_err(|_| KdfError::InvalidParams)?;
    Ok(key)
}
