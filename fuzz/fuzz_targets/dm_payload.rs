//! What a session carries encrypted, room invitations and addresses of the
//! directory included: decoding and checking any input never panics,
//! and what decodes encodes back to something that decodes to the same value.
#![no_main]

use akiba_proto::session::{
    DmPayload, MAX_LOBBY_PEERS, MAX_PAYLOAD_BYTES, decode_payload, encode_payload,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = decode_payload(data) {
        match &payload {
            DmPayload::Message(message) => {
                let _ = message.verify();
            }
            // Never more than a contact may give.
            DmPayload::LobbyPeers(peers) => assert!(peers.len() <= MAX_LOBBY_PEERS),
            _ => {}
        }
        let bytes = encode_payload(&payload);
        // A room invitation read here can be sent on as it is.
        assert!(bytes.len() <= MAX_PAYLOAD_BYTES);
        assert!(decode_payload(&bytes) == Ok(payload));
    }
});
