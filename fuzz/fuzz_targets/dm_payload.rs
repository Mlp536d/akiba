//! What a session carries encrypted, room invitations included: decoding and
//! checking any input never panics,
//! and what decodes encodes back to something that decodes to the same value.
#![no_main]

use akiba_proto::session::{DmPayload, MAX_PAYLOAD_BYTES, decode_payload, encode_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = decode_payload(data) {
        if let DmPayload::Message(message) = &payload {
            let _ = message.verify();
        }
        let bytes = encode_payload(&payload);
        // A room invitation read here can be sent on as it is.
        assert!(bytes.len() <= MAX_PAYLOAD_BYTES);
        assert!(decode_payload(&bytes) == Ok(payload));
    }
});
