//! Commit certs and join infos: any input either decodes or is refused, never
//! panics, and what decodes encodes back to the same value. Building a chain
//! from a join info and comparing it with its own certs never panics either.
#![no_main]

use akiba_mls::branch::{Chain, compare};
use akiba_proto::chain::{CommitCert, JoinInfo};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = CommitCert::decode(data) {
        let _ = cert.verify();
        assert!(CommitCert::decode(&cert.encode()) == Ok(cert));
    }
    if let Ok(info) = JoinInfo::decode(data) {
        assert!(JoinInfo::decode(&info.encode()) == Ok(info.clone()));
        let room = info.certs[0].room;
        let fresh = Chain::new(room);
        let _ = compare(&fresh, &info.certs);
        let _ = fresh.check_winner(&info.certs, &[]);
        if let Ok(chain) = Chain::from_join(room, info.certs.clone(), info.authorities) {
            let _ = compare(&chain, &info.certs);
            let _ = chain.check_winner(&info.certs, &[]);
            let _ = chain.export(0);
            let _ = chain.changes(0);
        }
    }
});
