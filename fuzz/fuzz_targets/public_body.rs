//! Public link frames: any input either decodes or is refused, never panics,
//! and what decodes encodes back to the same value, within the bound of a
//! frame. So do openings and the hellos of room links. A peer address decoded
//! is a point of the curve; a presence, a listing, a beacon, a message, the
//! profile work of a catch-up item or an attendance never panics when
//! checked. A body of listings is tried as it is, then with their identifiers
//! made from their owners and salts, and any input as the one listing of a
//! body, its identifier made likewise, so that listings decode.
#![no_main]

use std::sync::atomic::{AtomicU64, Ordering};

use akiba_proto::presence::SignedAttendance;
use akiba_proto::public::{
    MAX_PUBLIC_FRAME_BYTES, OnionKey, PublicBody, decode_body, decode_hello, decode_opening,
    encode_body, encode_hello, encode_opening,
};
use libfuzzer_sys::fuzz_target;

#[path = "common/listing_ids.rs"]
mod listing_ids;

static RUNS: AtomicU64 = AtomicU64::new(0);
static DECODED: AtomicU64 = AtomicU64::new(0);

/// `data` with the identifiers of a body of listings rewritten: its version,
/// the variant of listings (0), their count, then each listing.
fn fixed_listings(data: &[u8]) -> Option<Vec<u8>> {
    let mut fixed = data.to_vec();
    let mut at = data.iter().position(|b| b & 0x80 == 0)? + 1;
    if *data.get(at)? != 0 {
        return None;
    }
    let count = *data.get(at + 1)?;
    if count & 0x80 != 0 {
        return None;
    }
    at += 2;
    for _ in 0..count {
        at = listing_ids::fix_listing(&mut fixed, at)?;
    }
    (fixed != data).then_some(fixed)
}

/// `data` as the one listing of a body, its identifier rewritten.
fn wrapped_listing(data: &[u8]) -> Option<Vec<u8>> {
    let mut body = encode_body(&PublicBody::Listings(Vec::new())).ok()?;
    let count = body.last_mut()?;
    *count = 1;
    let at = body.len();
    body.extend_from_slice(data);
    listing_ids::fix_listing(&mut body, at)?;
    Some(body)
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut decoded = false;
    for fixed in [fixed_listings(data), wrapped_listing(data)]
        .into_iter()
        .flatten()
    {
        decoded |= matches!(decode_body(&fixed), Ok(PublicBody::Listings(l)) if !l.is_empty());
        check(&fixed);
    }
    let runs = RUNS.fetch_add(1, Ordering::Relaxed) + 1;
    let count = DECODED.fetch_add(u64::from(decoded), Ordering::Relaxed) + u64::from(decoded);
    if runs.is_power_of_two() && runs >= 1 << 16 {
        eprintln!("bodies of listings decoded: {count} of {runs} inputs");
    }
});

fn check(data: &[u8]) {
    if let Ok(body) = decode_body(data) {
        let frame = encode_body(&body).expect("what decodes can be sent");
        assert!(frame.len() <= MAX_PUBLIC_FRAME_BYTES);
        match &body {
            PublicBody::Peers(peers) => {
                assert!(
                    peers
                        .iter()
                        .all(|p| OnionKey::from_bytes(&p.to_bytes()).is_some())
                );
            }
            PublicBody::Presence(presence) => {
                let _ = presence.verify();
            }
            PublicBody::Listings(listings) => {
                for listing in listings {
                    let _ = listing.verify();
                }
            }
            PublicBody::Beacons(beacons) => {
                for beacon in beacons {
                    let _ = beacon.verify();
                }
            }
            PublicBody::Live { msg, .. } => {
                assert!(msg.is_bounded());
                let _ = msg.verify(&msg.msg.message.room);
            }
            PublicBody::Items(items) => {
                for item in items {
                    assert!(item.is_bounded());
                    let msg = &item.message;
                    let _ = msg.verify(&msg.msg.message.room);
                    let _ = item.profile_work.verify(&msg.msg.message.author);
                }
            }
            PublicBody::Attendance(attendance) => {
                assert!(attendance.is_bounded());
                let _ = attendance.verify();
            }
            _ => {}
        }
        assert!(decode_body(&frame) == Ok(body));
    }
    if let Ok(attendance) = SignedAttendance::decode(data) {
        assert!(SignedAttendance::decode(&attendance.encode()) == Ok(attendance.clone()));
        let _ = attendance.verify();
    }
    if let Ok(opening) = decode_opening(data) {
        assert!(decode_opening(&encode_opening(opening.purpose)) == Ok(opening));
    }
    if let Ok(hello) = decode_hello(data) {
        assert!(decode_hello(&encode_hello(&hello)) == Ok(hello));
    }
}
