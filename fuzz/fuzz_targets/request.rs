//! Knocks and the pieces of an admission (plan 5, task 15): any input either
//! decodes or is refused, never panics, and what decodes encodes back to the
//! same value within its bound. Checking a knock (form, work, signature, date,
//! profile work) never panics; opening the input as a sealed request never
//! panics and never opens; a piece decoded goes into an assembly without
//! panicking.
#![no_main]

use std::sync::OnceLock;

use akiba_core::public_room::ProfileWorks;
use akiba_core::requests::{Assembly, check_knock, read_knock};
use akiba_mls::hpke::SessionKey;
use akiba_proto::message::Timestamp;
use akiba_proto::public::SealedRequest;
use akiba_proto::request::{
    AdmissionPiece, MAX_ADMISSION_PIECE_BYTES, MAX_KNOCK_BYTES, MAX_KNOCK_KEY_PACKAGE_BYTES,
    SignedKnock,
};
use libfuzzer_sys::fuzz_target;

const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn key() -> &'static SessionKey {
    static KEY: OnceLock<SessionKey> = OnceLock::new();
    KEY.get_or_init(|| SessionKey::generate().expect("a key").0)
}

fuzz_target!(|data: &[u8]| {
    let mut works = ProfileWorks::new();
    if let Ok(signed) = SignedKnock::decode(data) {
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_KNOCK_BYTES);
        assert!(signed.is_bounded());
        assert!(signed.knock.key_package.len() <= MAX_KNOCK_KEY_PACKAGE_BYTES);
        let _ = signed.verify();
        assert!(SignedKnock::decode(&bytes) == Ok(signed));
    }
    let _ = check_knock(data, &mut works, NOW);
    let sealed = SealedRequest(data.to_vec());
    assert!(read_knock(key(), &sealed, &mut works, NOW).is_none());
    if let Ok(piece) = AdmissionPiece::decode(data) {
        let bytes = piece.encode();
        assert!(bytes.len() <= MAX_ADMISSION_PIECE_BYTES);
        assert!(AdmissionPiece::decode(&bytes) == Ok(piece.clone()));
        let room = piece.room;
        let mut assembly = Assembly::new();
        let whole = assembly.add(&room, piece.clone());
        match whole {
            Some(whole) => assert!(piece.total == 1 && *whole == piece.bytes),
            None => assert!(piece.total > 1 && assembly.add(&room, piece).is_none()),
        }
    }
});
