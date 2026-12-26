//! The directory of listed rooms (plan 5, decision 14). For now only what a
//! public link carries: the identifier of a listed room, and its entries and
//! beacons as bounded bytes, typed and checked by the directory (task 10).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Largest encoded entry of the directory.
pub const MAX_LISTING_BYTES: usize = 2048;
/// Largest encoded beacon: one holds a 1 216 byte X-Wing key.
pub const MAX_BEACON_BYTES: usize = 1536;

/// The identifier of a listed room, drawn at random when it is created
/// (decision 16): nothing in it ties it to a private room's MLS group.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListingId(pub [u8; 32]);

/// Never which room.
impl fmt::Debug for ListingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListingId(..)")
    }
}

/// An entry of the directory, signed by the room's owner: not read yet.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing(pub Vec<u8>);

/// That the owner or a moderator of a listed room is online: not read yet.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon(pub Vec<u8>);

impl Listing {
    pub fn is_bounded(&self) -> bool {
        self.0.len() <= MAX_LISTING_BYTES
    }
}

impl Beacon {
    pub fn is_bounded(&self) -> bool {
        self.0.len() <= MAX_BEACON_BYTES
    }
}

/// Only the size: an entry names a room and its owner.
impl fmt::Debug for Listing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Listing({} bytes)", self.0.len())
    }
}

impl fmt::Debug for Beacon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Beacon({} bytes)", self.0.len())
    }
}
