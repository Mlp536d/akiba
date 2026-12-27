//! Public link frames: any input either decodes or is refused, never panics,
//! and what decodes encodes back to the same value, within the bound of a
//! frame. So do openings and the hellos of room links. A peer address decoded
//! is a point of the curve; a presence, a listing or a beacon never panics
//! when checked.
#![no_main]

use akiba_proto::public::{
    MAX_PUBLIC_FRAME_BYTES, OnionKey, PublicBody, decode_body, decode_hello, decode_opening,
    encode_body, encode_hello, encode_opening,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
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
            _ => {}
        }
        assert!(decode_body(&frame) == Ok(body));
    }
    if let Ok(opening) = decode_opening(data) {
        assert!(decode_opening(&encode_opening(opening.purpose)) == Ok(opening));
    }
    if let Ok(hello) = decode_hello(data) {
        assert!(decode_hello(&encode_hello(&hello)) == Ok(hello));
    }
});
