//! Signed deletions: any input either decodes or is refused, never panics, and what
//! decodes encodes back to the same value. Checking its signature never panics either.
#![no_main]

use akiba_proto::deletion::SignedDeletion;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(deletion) = SignedDeletion::decode(data) {
        let _ = deletion.verify();
        assert!(SignedDeletion::decode(&deletion.encode()) == Ok(deletion));
    }
});
