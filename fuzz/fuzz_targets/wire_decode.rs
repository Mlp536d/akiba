//! Message decoder: any input either decodes or is refused, never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = akiba_proto::wire::decode(data) {
        let _ = message.verify();
    }
});
