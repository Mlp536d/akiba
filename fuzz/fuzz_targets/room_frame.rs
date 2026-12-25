//! Room link frames: any input either decodes or is refused, never panics, and
//! what decodes encodes back to the same value. The input is also fed to the
//! assembly of bodies sent in parts, both as frames and as their pieces.
#![no_main]

use akiba_proto::room_link::{
    Parts, RoomBody, decode_body, decode_opening, decode_proof, encode_opening, encode_proof,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(opening) = decode_opening(data) {
        assert!(decode_opening(&encode_opening(&opening)) == Ok(opening));
    }
    if let Ok(proof) = decode_proof(data) {
        assert!(decode_proof(&encode_proof(&proof)) == Ok(proof));
    }
    if let Ok(body) = decode_body(data)
        && !matches!(body, RoomBody::Part { .. })
    {
        let frames = Parts::split(&body).expect("what decodes can be sent");
        let mut parts = Parts::default();
        let mut got = None;
        for frame in &frames {
            got = parts.push(frame).expect("what is sent can be read");
        }
        assert!(got == Some(body));
    }

    // Frames one after the other, each under a two byte length.
    let mut parts = Parts::default();
    let mut rest = data;
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        let (frame, tail) = tail.split_at(len);
        let _ = parts.push(frame);
        rest = tail;
    }

    // The input cut in two and announced as one body in parts.
    let (a, b) = data.split_at(data.len() / 2);
    let mut parts = Parts::default();
    for (index, bytes) in [(0, a), (1, b)] {
        let _ = parts.push(&part(index, bytes));
    }
});

/// The frame of piece `index` of 2, written by hand: version 2, the variant of
/// `RoomBody::Part`, then its fields as postcard writes them.
fn part(index: u8, bytes: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 20, index, 2];
    let mut len = bytes.len();
    while len >= 0x80 {
        frame.push(len as u8 | 0x80);
        len >>= 7;
    }
    frame.push(len as u8);
    frame.extend_from_slice(bytes);
    frame
}
