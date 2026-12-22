//! Session frames: any input either decodes or is refused, never panics, and what
//! decodes encodes back to something that decodes to the same value.
#![no_main]

use akiba_proto::session::{decode_frame, encode_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = decode_frame(data) {
        assert!(decode_frame(&encode_frame(&frame)) == Ok(frame));
    }
});
