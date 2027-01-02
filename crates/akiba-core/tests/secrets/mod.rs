//! What no listing, beacon nor directory link may show of a private room.

use std::path::Path;

use akiba_core::rooms::RoomBook;
use akiba_proto::message::RoomId;
use akiba_store::profile::Profile;

/// The 32-byte secrets of `room`, named, read from the profile in `dir`: its
/// room id, its MLS group id, and the key of each member's onion service for
/// it, that profile's own included.
pub fn private_room_needles(
    dir: &Path,
    password: &str,
    room: RoomId,
) -> Vec<(&'static str, [u8; 32])> {
    let (store, _) = Profile::unlock(dir, password).unwrap();
    let book = RoomBook::load(&store).unwrap();
    let held = book.get(&room).expect("the room is kept");
    let mut needles = vec![
        ("room id", room.0),
        ("group id", held.group.group_id()),
        ("own service key", held.keys.service.address().to_bytes()),
    ];
    let others = held.addresses().into_iter();
    needles.extend(others.map(|(_, a)| ("a member's service key", a.to_bytes())));
    needles
}

/// Which of `needles` is in `bytes`, if any.
pub fn found(needles: &[(&'static str, [u8; 32])], bytes: &[u8]) -> Option<&'static str> {
    (needles.iter())
        .find(|(_, needle)| bytes.windows(32).any(|w| w == needle))
        .map(|(name, _)| *name)
}
