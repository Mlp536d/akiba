//! Listings and beacons of the directory: any input either decodes or is
//! refused, never panics, and what decodes encodes back to the same value
//! within its bound. A listing decoded has at most 32 distinct moderators, the
//! owner not among them; checking its work and signature, or a beacon's
//! signature, never panics. Each input is tried as it is, then with its
//! identifier made from its owner and salt, so that listings decode.
#![no_main]

use std::sync::atomic::{AtomicU64, Ordering};

use akiba_proto::listing::{
    MAX_BEACON_BYTES, MAX_LISTING_BYTES, MAX_MODERATORS, SignedBeacon, SignedListing,
};
use libfuzzer_sys::fuzz_target;

#[path = "common/listing_ids.rs"]
mod listing_ids;

static RUNS: AtomicU64 = AtomicU64::new(0);
static DECODED: AtomicU64 = AtomicU64::new(0);

fn check_listing(data: &[u8]) -> bool {
    let Ok(signed) = SignedListing::decode(data) else {
        return false;
    };
    let bytes = signed.encode();
    assert!(bytes.len() <= MAX_LISTING_BYTES);
    let l = &signed.listing;
    assert!(l.moderators.len() <= MAX_MODERATORS);
    assert!(!l.moderators.contains(&l.owner));
    let _ = signed.verify();
    let _ = signed.key();
    assert!(SignedListing::decode(&bytes) == Ok(signed));
    true
}

fuzz_target!(|data: &[u8]| {
    let mut decoded = check_listing(data);
    let mut fixed = data.to_vec();
    if listing_ids::fix_listing(&mut fixed, 0).is_some() && fixed != data {
        decoded |= check_listing(&fixed);
    }
    let runs = RUNS.fetch_add(1, Ordering::Relaxed) + 1;
    let count = DECODED.fetch_add(u64::from(decoded), Ordering::Relaxed) + u64::from(decoded);
    if runs.is_power_of_two() && runs >= 1 << 16 {
        eprintln!("listings decoded: {count} of {runs} inputs");
    }
    if let Ok(signed) = SignedBeacon::decode(data) {
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_BEACON_BYTES);
        let _ = signed.verify();
        assert!(SignedBeacon::decode(&bytes) == Ok(signed));
    }
});
