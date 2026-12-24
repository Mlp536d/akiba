//! Sealed records: size-bucket padding, XChaCha20-Poly1305, keyed record keys.

use crate::kdf::StoreKeys;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Largest value accepted by `pad` (16 MiB).
pub const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4;
const BUCKETS: [usize; 5] = [256, 1024, 4096, 16_384, 65_536];
const AD_PREFIX: &[u8] = b"akiba/store/v1";

/// Logical tables. The discriminant is part of the key and associated data.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Check = 0,
    Identity = 1,
    Profile = 2,
    Contacts = 3,
    Messages = 4,
    RoomLogs = 5,
    MessageIndex = 6,
    Settings = 7,
    MlsState = 8,
    Onion = 9,
    Outbox = 10,
    /// Private rooms: their keys and where they stand.
    Rooms = 11,
    /// Commit certificates, states, authorities and commit bytes of the rooms.
    RoomChain = 12,
    /// Digests of the rooms' permanent messages, by day, and the keys they count.
    Digests = 13,
    /// Space taken by permanent messages, per room and per author in a room.
    Usage = 14,
}

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("value too large")]
    TooLarge,
    #[error("invalid padding")]
    BadPadding,
    /// Authentication failed: wrong key, or a damaged or moved record.
    #[error("decryption failed")]
    Decrypt,
    /// The system random generator failed while sealing. Nothing is damaged.
    #[error("system randomness unavailable")]
    Rng,
}

/// Smallest bucket holding `needed` bytes, or `None` on overflow.
fn bucket_for(needed: usize) -> Option<usize> {
    if let Some(b) = BUCKETS.iter().find(|&&b| needed <= b) {
        return Some(*b);
    }
    let step = BUCKETS[BUCKETS.len() - 1];
    needed.div_ceil(step).checked_mul(step)
}

/// Size on disk of a sealed value of `value_len` bytes: nonce, padded value, tag.
/// `None` beyond what `pad` accepts.
pub fn sealed_len(value_len: usize) -> Option<usize> {
    if value_len > MAX_VALUE_BYTES {
        return None;
    }
    let padded = bucket_for(value_len.checked_add(HEADER_LEN)?)?;
    padded.checked_add(NONCE_LEN + TAG_LEN)
}

/// Opaque, deterministic database key: HMAC-SHA256 over `table || key`.
pub fn record_key(keys: &StoreKeys, table: Table, key: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(keys.index_key()).expect("HMAC accepts any key length");
    mac.update(&[table as u8]);
    mac.update(key);
    mac.finalize().into_bytes().into()
}

/// Length prefix (u32 LE), value, then zeros up to the next size bucket.
pub fn pad(value: &[u8]) -> Result<Vec<u8>, RecordError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(RecordError::TooLarge);
    }
    let total = bucket_for(value.len() + HEADER_LEN).ok_or(RecordError::TooLarge)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
    out.resize(total, 0);
    Ok(out)
}

/// Strict inverse of `pad`: exact bucket size, zero filler, bounded length.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, RecordError> {
    let header: [u8; HEADER_LEN] = padded
        .get(..HEADER_LEN)
        .and_then(|h| h.try_into().ok())
        .ok_or(RecordError::BadPadding)?;
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_VALUE_BYTES {
        return Err(RecordError::BadPadding);
    }
    let end = HEADER_LEN + len;
    if bucket_for(end) != Some(padded.len()) {
        return Err(RecordError::BadPadding);
    }
    if padded[end..].iter().any(|&b| b != 0) {
        return Err(RecordError::BadPadding);
    }
    Ok(padded[HEADER_LEN..end].to_vec())
}

fn associated_data(table: Table, key: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(AD_PREFIX.len() + 1 + key.len());
    ad.extend_from_slice(AD_PREFIX);
    ad.push(table as u8);
    ad.extend_from_slice(key);
    ad
}

fn cipher(keys: &StoreKeys) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(keys.aead_key().into())
}

/// Pads and encrypts `value`. Output: `nonce (24) || ciphertext`.
pub fn seal(
    keys: &StoreKeys,
    table: Table,
    key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, RecordError> {
    seal_with(getrandom::fill, keys, table, key, value)
}

/// `seal` with the nonce source given, so a random generator failure can be tested.
pub(crate) fn seal_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    keys: &StoreKeys,
    table: Table,
    key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, RecordError> {
    let padded = Zeroizing::new(pad(value)?);
    let mut nonce = [0u8; NONCE_LEN];
    fill(&mut nonce).map_err(|_| RecordError::Rng)?;
    let ad = associated_data(table, key);
    let ciphertext = cipher(keys)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &padded,
                aad: &ad,
            },
        )
        // Encryption only fails on a plaintext too long for the cipher.
        .map_err(|_| RecordError::TooLarge)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and unpads a record produced by `seal` for the same table and key.
pub fn open(
    keys: &StoreKeys,
    table: Table,
    key: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    if sealed.len() < NONCE_LEN {
        return Err(RecordError::Decrypt);
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| RecordError::Decrypt)?;
    let ad = associated_data(table, key);
    let padded = Zeroizing::new(
        cipher(keys)
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &ad,
                },
            )
            .map_err(|_| RecordError::Decrypt)?,
    );
    unpad(&padded).map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{KdfParams, derive_master_key};

    #[test]
    fn rng_failure_is_not_a_decrypt_failure() {
        let params = KdfParams {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let master = derive_master_key(b"pw", &[0u8; 16], &params).unwrap();
        let keys = StoreKeys::from_master(&master);
        let result = seal_with(
            |_| Err(getrandom::Error::UNEXPECTED),
            &keys,
            Table::Settings,
            b"k",
            b"v",
        );
        assert!(matches!(result, Err(RecordError::Rng)));
        assert!(seal(&keys, Table::Settings, b"k", b"v").is_ok());
    }
}
