//! Listings and beacons of the directory: any input either decodes or is
//! refused, never panics, and what decodes encodes back to the same value
//! within its bound. A listing decoded has at most 32 distinct moderators, the
//! owner not among them; checking its work and signature, or a beacon's
//! signature, never panics.
#![no_main]

use akiba_proto::listing::{
    MAX_BEACON_BYTES, MAX_LISTING_BYTES, MAX_MODERATORS, SignedBeacon, SignedListing,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(signed) = SignedListing::decode(data) {
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_LISTING_BYTES);
        let l = &signed.listing;
        assert!(l.moderators.len() <= MAX_MODERATORS);
        assert!(!l.moderators.contains(&l.owner));
        let _ = signed.verify();
        let _ = signed.key();
        assert!(SignedListing::decode(&bytes) == Ok(signed));
    }
    if let Ok(signed) = SignedBeacon::decode(data) {
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_BEACON_BYTES);
        let _ = signed.verify();
        assert!(SignedBeacon::decode(&bytes) == Ok(signed));
    }
});
