//! Session frames: any input either decodes or is refused, never panics, and what
//! decodes encodes back to something that decodes to the same value. Reading the
//! identity claimed by a frame of another version never panics either.
#![no_main]

use akiba_proto::session::{claimed_identity, decode_frame, encode_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = claimed_identity(data);
    if let Ok(frame) = decode_frame(data) {
        assert!(decode_frame(&encode_frame(&frame)) == Ok(frame));
    }
});
