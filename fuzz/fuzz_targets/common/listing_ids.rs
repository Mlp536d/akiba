//! The identifier of a listing is a SHA-256 of its owner and salt: random
//! bytes almost never match it, so the targets also try each input with the
//! identifiers it names rewritten, to reach what lies past that check.

use akiba_proto::identity::PublicIdentity;
use akiba_proto::listing::ListingId;

/// The end of a postcard varint starting at `at`.
fn varint(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in data.get(at..)?.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, at + i + 1));
        }
    }
    None
}

/// Past `len` bytes from `at`.
fn skip(data: &[u8], at: usize, len: u64) -> Option<usize> {
    let end = at.checked_add(usize::try_from(len).ok()?)?;
    (end <= data.len()).then_some(end)
}

/// Past a string: its length, then its bytes.
fn string(data: &[u8], at: usize) -> Option<usize> {
    let (len, at) = varint(data, at)?;
    skip(data, at, len)
}

/// Rewrites the identifier of the signed listing at `at` from its owner and
/// salt, as postcard lays them out; the end of that listing.
pub fn fix_listing(data: &mut [u8], at: usize) -> Option<usize> {
    let (_version, id) = varint(data, at)?;
    let salt = skip(data, id, 32)?;
    let (_kind, name) = varint(data, skip(data, salt, 32)?)?;
    let owner = string(data, string(data, name)?)?;
    let nick = skip(data, owner, 32)?;
    let salt: [u8; 32] = data[salt..salt + 32].try_into().ok()?;
    let key: [u8; 32] = data[owner..nick].try_into().ok()?;
    if let Ok(owner) = PublicIdentity::from_bytes(&key) {
        data[id..id + 32].copy_from_slice(&ListingId::derive(&owner, &salt).0);
    }
    let (count, moderators) = varint(data, string(data, nick)?)?;
    let (_signed_at, work) = varint(data, skip(data, moderators, count.checked_mul(32)?)?)?;
    let (_nonce, solution) = varint(data, work)?;
    skip(data, skip(data, solution, 16)?, 64)
}
