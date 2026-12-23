//! What a session carries encrypted: decoding and checking any input never panics,
//! and what decodes encodes back to something that decodes to the same value.
#![no_main]

use akiba_proto::session::{DmPayload, decode_payload, encode_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = decode_payload(data) {
        if let DmPayload::Message(message) = &payload {
            let _ = message.verify();
        }
        assert!(decode_payload(&encode_payload(&payload)) == Ok(payload));
    }
});
