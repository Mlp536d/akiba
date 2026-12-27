//! The directory of listed rooms (plan 5, decision 14): two signed objects.
//!
//! - A [`Listing`], signed by the room's owner, with a proof of work of
//!   [`Effort::Request`] (about 3 s): what the room is, who owns it and who
//!   moderates it. The work is bound to the signed content without the work;
//!   the signature covers the work as well, so nobody but the owner makes
//!   another copy of it.
//! - A [`Beacon`], signed by the owner or a moderator, without work: that the
//!   room is open now, at which public address and with which contact key.
//!
//! Both travel in [`crate::public::PublicBody`] over the anonymous links of the
//! directory. Decoding is strict and bounded; what a reader then checks
//! (signature, work, author, dates, rates) is for `akiba_core::directory`.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::PROTOCOL_VERSION;
use crate::identity::{Identity, Nick, PublicIdentity};
use crate::message::{Timestamp, sig_bytes};
use crate::pow::{self, Effort, Work};
use crate::public::{OnionKey, XWING_PUBLIC_LEN, XWingPublic};
use crate::room::{RoomName, Topic};
use crate::wire::{WireError, peek_version};

/// Domain of the owner's signature of a listing.
pub const LISTING_DOMAIN: &[u8] = b"akiba/listing/v1";
/// Domain of the signature of a beacon.
pub const BEACON_DOMAIN: &[u8] = b"akiba/beacon/v1";
/// Domain of the proof of work of a listing, as the profile's has its own.
const LISTING_WORK_DOMAIN: &[u8] = b"akiba/pow/listing/v1";
/// Domain of the identifier of a listed room, made from its owner and a salt.
const LISTING_ID_DOMAIN: &[u8] = b"akiba/listing-id/v1";

/// Moderators named in a listing at most.
pub const MAX_MODERATORS: usize = 32;
/// Largest encoded listing: see [`LARGEST_LISTING`].
pub const MAX_LISTING_BYTES: usize = 2304;
/// Largest encoded beacon: one holds a 1 216 byte X-Wing key.
pub const MAX_BEACON_BYTES: usize = 1536;

/// The largest listing there can be, as postcard writes it: version (3),
/// identifier (32), salt (32), kind (1), name (2 + 32 characters of 4 bytes), topic (2 +
/// 200 of 4), owner (32), nick (1 + 24 of 4), moderators (1 + 32 of 32), date
/// (10), work (10 + 16), signature (64).
const LARGEST_LISTING: usize = 3
    + 32
    + 32
    + 1
    + (2 + 4 * 32)
    + (2 + 4 * 200)
    + 32
    + (1 + 4 * 24)
    + (1 + 32 * MAX_MODERATORS)
    + 10
    + (10 + 16)
    + 64;
const _: () = assert!(LARGEST_LISTING <= MAX_LISTING_BYTES);
/// Version (3), identifier (32), author (32), date (10), address (32), contact
/// key, count of those present (1 + 3), signature (64).
const LARGEST_BEACON: usize = 3 + 32 + 32 + 10 + 32 + XWING_PUBLIC_LEN + 4 + 64;
const _: () = assert!(LARGEST_BEACON <= MAX_BEACON_BYTES);

/// Versions of listings and beacons this build reads: they appeared with
/// version 4.
const LISTING_VERSIONS: std::ops::RangeInclusive<u16> = 4..=PROTOCOL_VERSION;

/// The identifier of a listed room: the SHA-256 of its domain, prefixed with
/// its length (u64 LE) as in [`pow::challenge`], then of the owner's identity
/// key and of a salt drawn at random when the room is listed. Nobody but the
/// owner signs a listing of that identifier; nothing in it ties it to a
/// private room's MLS group (decision 16).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListingId(pub [u8; 32]);

impl ListingId {
    pub fn derive(owner: &PublicIdentity, salt: &[u8; 32]) -> ListingId {
        let length = u64::try_from(LISTING_ID_DOMAIN.len()).unwrap_or(u64::MAX);
        let digest = Sha256::new()
            .chain_update(length.to_le_bytes())
            .chain_update(LISTING_ID_DOMAIN)
            .chain_update(owner.to_bytes())
            .chain_update(salt)
            .finalize();
        ListingId(digest.into())
    }
}

/// Never which room.
impl fmt::Debug for ListingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListingId(..)")
    }
}

/// The two sorts of listed rooms (ADR 0017, section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ListingKind {
    /// Anyone enters.
    Public,
    /// A private room, shown: one enters on a request accepted.
    Listed,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum ListingError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("malformed listing")]
    Malformed,
    #[error("bad proof of work")]
    BadWork,
    #[error("bad signature")]
    BadSignature,
}

/// An entry of the directory. Its owner signs it again at each session and
/// at each change.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// [`ListingId::derive`] of `owner` and `salt`.
    pub id: ListingId,
    /// Drawn once, when the room is listed: the same identifier at each
    /// session.
    pub salt: [u8; 32],
    pub kind: ListingKind,
    pub name: RoomName,
    pub topic: Topic,
    pub owner: PublicIdentity,
    pub owner_nick: Nick,
    /// Distinct, the owner not among them: [`MAX_MODERATORS`] at most.
    pub moderators: Vec<PublicIdentity>,
    pub signed_at: Timestamp,
    /// Over [`Listing::challenge`].
    pub work: Work,
}

/// How many moderators only: a listing names a room and people.
impl fmt::Debug for Listing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Listing({:?}, {} moderators, ..)",
            self.kind,
            self.moderators.len()
        )
    }
}

impl Listing {
    /// Postcard of `version` and of every field but the work.
    fn unworked_bytes(&self, version: u16) -> Vec<u8> {
        postcard::to_allocvec(&(
            version,
            self.id,
            self.salt,
            self.kind,
            &self.name,
            &self.topic,
            self.owner,
            &self.owner_nick,
            &self.moderators,
            self.signed_at,
        ))
        .expect("tuple encoding cannot fail")
    }

    /// What the work of this listing, of `version`, is bound to: its signed
    /// content without the work. Also what tells two copies apart, whatever
    /// work each carries.
    pub fn challenge(&self, version: u16) -> [u8; 32] {
        pow::challenge(LISTING_WORK_DOMAIN, &self.unworked_bytes(version))
    }

    /// The identifier made from the owner and the salt; moderators
    /// distinct, the owner not among them, not too many.
    fn is_well_formed(&self) -> bool {
        let m = &self.moderators;
        self.id == ListingId::derive(&self.owner, &self.salt)
            && m.len() <= MAX_MODERATORS
            && !m.contains(&self.owner)
            && m.iter().enumerate().all(|(i, a)| !m[..i].contains(a))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawListing")]
pub struct SignedListing {
    pub version: u16,
    pub listing: Listing,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

/// As written, before its form is checked.
#[derive(Deserialize)]
struct RawListing {
    version: u16,
    listing: Listing,
    #[serde(with = "sig_bytes")]
    signature: [u8; 64],
}

/// A listing of a version this build reads, of a form it takes: nothing
/// else is ever held, even before its signature is checked.
impl TryFrom<RawListing> for SignedListing {
    type Error = &'static str;

    fn try_from(raw: RawListing) -> Result<SignedListing, &'static str> {
        if !LISTING_VERSIONS.contains(&raw.version) {
            return Err("unsupported listing version");
        }
        if !raw.listing.is_well_formed() {
            return Err("bad identifier or moderators");
        }
        Ok(SignedListing {
            version: raw.version,
            listing: raw.listing,
            signature: raw.signature,
        })
    }
}

impl fmt::Debug for SignedListing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedListing(v{}, {:?})", self.version, self.listing)
    }
}

impl SignedListing {
    /// Signs `listing` as its owner, its work already solved over
    /// [`Listing::challenge`] of [`PROTOCOL_VERSION`].
    pub fn sign(owner: &Identity, listing: Listing) -> SignedListing {
        let mut signed = SignedListing {
            version: PROTOCOL_VERSION,
            listing,
            signature: [0u8; 64],
        };
        signed.signature = owner.sign(LISTING_DOMAIN, &signed.signing_bytes());
        signed
    }

    /// Solves the work of `listing`, then signs it: about 3 s, never on the
    /// interface thread nor in the runtime's task.
    pub fn solve_and_sign(owner: &Identity, mut listing: Listing) -> SignedListing {
        let challenge = listing.challenge(PROTOCOL_VERSION);
        listing.work = pow::solve(&challenge, Effort::Request);
        SignedListing::sign(owner, listing)
    }

    /// Postcard of every field but the signature, the work included.
    pub(crate) fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = self.listing.unworked_bytes(self.version);
        bytes.extend_from_slice(&self.listing.work.to_bytes());
        bytes
    }

    /// What tells two copies apart: the content without the work.
    pub fn key(&self) -> [u8; 32] {
        self.listing.challenge(self.version)
    }

    /// Checks the version, the form, the work, then the owner's signature.
    pub fn verify(&self) -> Result<(), ListingError> {
        if !LISTING_VERSIONS.contains(&self.version) {
            return Err(ListingError::UnsupportedVersion(self.version));
        }
        if !self.listing.is_well_formed() {
            return Err(ListingError::Malformed);
        }
        if !pow::verify(&self.key(), Effort::Request, &self.listing.work) {
            return Err(ListingError::BadWork);
        }
        (self.listing.owner)
            .verify(LISTING_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| ListingError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("listing encoding cannot fail")
    }

    /// Whether it stays within [`MAX_LISTING_BYTES`] as written.
    pub fn is_bounded(&self) -> bool {
        self.encode().len() <= MAX_LISTING_BYTES
    }

    /// Strict parse: bounded size, known version read first, no trailing
    /// bytes. Does not check the work nor the signature: see
    /// [`SignedListing::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedListing, WireError> {
        decode(bytes, MAX_LISTING_BYTES)
    }
}

/// The owner or a moderator of a listed room is online, at this public
/// address, with this contact key, for this session (decision 14).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beacon {
    pub id: ListingId,
    pub by: PublicIdentity,
    pub at: Timestamp,
    /// The public service of `by`'s session.
    pub address: OnionKey,
    /// The contact key of `by`'s session (decision 23).
    pub contact_key: XWingPublic,
    /// Those present, in a public room only.
    pub present: Option<u16>,
}

/// Neither the room, who, nor where.
impl fmt::Debug for Beacon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Beacon(..)")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawBeacon")]
pub struct SignedBeacon {
    pub version: u16,
    pub beacon: Beacon,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

#[derive(Deserialize)]
struct RawBeacon {
    version: u16,
    beacon: Beacon,
    #[serde(with = "sig_bytes")]
    signature: [u8; 64],
}

impl TryFrom<RawBeacon> for SignedBeacon {
    type Error = &'static str;

    fn try_from(raw: RawBeacon) -> Result<SignedBeacon, &'static str> {
        if !LISTING_VERSIONS.contains(&raw.version) {
            return Err("unsupported beacon version");
        }
        Ok(SignedBeacon {
            version: raw.version,
            beacon: raw.beacon,
            signature: raw.signature,
        })
    }
}

impl fmt::Debug for SignedBeacon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedBeacon(v{}, ..)", self.version)
    }
}

impl SignedBeacon {
    /// Signs `beacon` as `by`, who must be its author.
    pub fn sign(by: &Identity, beacon: Beacon) -> SignedBeacon {
        let mut signed = SignedBeacon {
            version: PROTOCOL_VERSION,
            beacon,
            signature: [0u8; 64],
        };
        signed.signature = by.sign(BEACON_DOMAIN, &signed.signing_bytes());
        signed
    }

    /// Postcard of every field but the signature.
    pub(crate) fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(self.version, &self.beacon)).expect("tuple encoding cannot fail")
    }

    /// Checks the version, then the signature of its author.
    pub fn verify(&self) -> Result<(), ListingError> {
        if !LISTING_VERSIONS.contains(&self.version) {
            return Err(ListingError::UnsupportedVersion(self.version));
        }
        (self.beacon.by)
            .verify(BEACON_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| ListingError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("beacon encoding cannot fail")
    }

    pub fn is_bounded(&self) -> bool {
        self.encode().len() <= MAX_BEACON_BYTES
    }

    /// Strict parse, as [`SignedListing::decode`]. Does not check the
    /// signature: see [`SignedBeacon::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedBeacon, WireError> {
        decode(bytes, MAX_BEACON_BYTES)
    }
}

/// The size, then the version, are checked before the rest is parsed.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, WireError> {
    if bytes.len() > max {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !LISTING_VERSIONS.contains(&version) {
        return Err(WireError::UnsupportedVersion(version));
    }
    let (value, rest) = postcard::take_from_bytes::<T>(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::identity::Identity;
    use crate::pow::{Work, fast_request_work_for_tests};
    use crate::public::{PublicBody, decode_body, encode_body};

    const T: Timestamp = Timestamp(1_800_000_000_000);

    fn kenji() -> Identity {
        Identity::from_secret_bytes(&[1u8; 32])
    }

    fn lina() -> Identity {
        Identity::from_secret_bytes(&[2u8; 32])
    }

    fn noor() -> Identity {
        Identity::from_secret_bytes(&[3u8; 32])
    }

    fn unsolved() -> Work {
        Work::from_bytes(&[0u8; 24])
    }

    fn listing(owner: &Identity) -> Listing {
        Listing {
            id: ListingId::derive(&owner.public(), &[7u8; 32]),
            salt: [7u8; 32],
            kind: ListingKind::Public,
            name: RoomName::parse("#tea").unwrap(),
            topic: Topic::parse("green and black").unwrap(),
            owner: owner.public(),
            owner_nick: Nick::parse("kenji").unwrap(),
            moderators: vec![lina().public(), noor().public()],
            signed_at: T,
            work: unsolved(),
        }
    }

    fn solved(owner: &Identity) -> SignedListing {
        fast_request_work_for_tests();
        SignedListing::solve_and_sign(owner, listing(owner))
    }

    /// kenji's, solved once for the property tests.
    fn kenjis() -> SignedListing {
        static ONCE: std::sync::OnceLock<SignedListing> = std::sync::OnceLock::new();
        ONCE.get_or_init(|| solved(&kenji())).clone()
    }

    /// An Ed25519 key, as every onion address is.
    fn onion(n: u8) -> OnionKey {
        OnionKey::from_bytes(&Identity::from_secret_bytes(&[n; 32]).public().to_bytes()).unwrap()
    }

    fn contact_key() -> XWingPublic {
        XWingPublic([5u8; XWING_PUBLIC_LEN])
    }

    fn beacon(by: &Identity) -> SignedBeacon {
        SignedBeacon::sign(
            by,
            Beacon {
                id: ListingId([7u8; 32]),
                by: by.public(),
                at: T,
                address: onion(9),
                contact_key: contact_key(),
                present: Some(3),
            },
        )
    }

    #[test]
    fn a_listing_round_trips_and_verifies() {
        let signed = solved(&kenji());
        assert_eq!(signed.version, crate::PROTOCOL_VERSION);
        assert_eq!(signed.verify(), Ok(()));
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_LISTING_BYTES);
        assert_eq!(SignedListing::decode(&bytes), Ok(signed.clone()));
        // Its key is the content without the work: the same for another work.
        let again = SignedListing::sign(&kenji(), signed.listing.clone());
        assert_eq!(again.key(), signed.key());
        let mut other = signed.listing.clone();
        other.topic = Topic::parse("oolong").unwrap();
        assert_ne!(SignedListing::sign(&kenji(), other).key(), signed.key());
    }

    #[test]
    fn a_listing_needs_its_work_and_its_owner() {
        fast_request_work_for_tests();
        let unsolved = SignedListing::sign(&kenji(), listing(&kenji()));
        assert_eq!(unsolved.verify(), Err(ListingError::BadWork));
        // Signed by lina, in kenji's name.
        let mut forged = listing(&kenji());
        let challenge = forged.challenge(crate::PROTOCOL_VERSION);
        forged.work = crate::pow::solve(&challenge, Effort::Request);
        let forged = SignedListing::sign(&lina(), forged);
        assert_eq!(forged.verify(), Err(ListingError::BadSignature));
        // The work of another content.
        let signed = solved(&kenji());
        let mut moved = signed.listing.clone();
        moved.name = RoomName::parse("#coffee").unwrap();
        let moved = SignedListing::sign(&kenji(), moved);
        assert_eq!(moved.verify(), Err(ListingError::BadWork));
        // A changed field breaks the signature, the work changed included.
        let mut changed = signed.clone();
        changed.listing.signed_at = Timestamp(T.0 + 1);
        assert!(changed.verify().is_err());
        let mut rework = signed.clone();
        rework.listing.work = Work::from_bytes(&[1u8; 24]);
        assert!(rework.verify().is_err());
        let mut old = signed;
        old.version = 3;
        assert_eq!(old.verify(), Err(ListingError::UnsupportedVersion(3)));
    }

    #[test]
    fn a_listing_id_is_bound_to_its_owner() {
        let kenjis = solved(&kenji());
        let id = kenjis.listing.id;
        assert_eq!(id, ListingId::derive(&kenji().public(), &[7u8; 32]));
        assert_ne!(id, ListingId::derive(&lina().public(), &[7u8; 32]));
        assert_ne!(id, ListingId::derive(&kenji().public(), &[8u8; 32]));
        // lina copies kenji's identifier, with his salt or her own: her
        // listing neither reads nor verifies.
        for salt in [[7u8; 32], [9u8; 32]] {
            let mut copy = listing(&lina());
            copy.moderators = vec![noor().public()];
            copy.id = id;
            copy.salt = salt;
            let copy = SignedListing::solve_and_sign(&lina(), copy);
            assert_eq!(copy.verify(), Err(ListingError::Malformed));
            assert_eq!(
                SignedListing::decode(&copy.encode()),
                Err(WireError::Malformed)
            );
        }
        // Nor does a salt changed under the same identifier.
        let mut salted = kenjis;
        salted.listing.salt = [8u8; 32];
        assert_eq!(salted.verify(), Err(ListingError::Malformed));
    }

    #[test]
    fn a_listing_signature_is_of_its_own_domain() {
        let signed = solved(&kenji());
        let other = kenji().sign(BEACON_DOMAIN, &signed.signing_bytes());
        let forged = SignedListing {
            signature: other,
            ..signed
        };
        assert_eq!(forged.verify(), Err(ListingError::BadSignature));
        let beacon = beacon(&kenji());
        let other = kenji().sign(LISTING_DOMAIN, &beacon.signing_bytes());
        let forged = SignedBeacon {
            signature: other,
            ..beacon
        };
        assert_eq!(forged.verify(), Err(ListingError::BadSignature));
    }

    #[test]
    fn a_listing_has_at_most_32_distinct_moderators() {
        let others = |n: u8| -> Vec<PublicIdentity> {
            (10..10 + n)
                .map(|i| Identity::from_secret_bytes(&[i; 32]).public())
                .collect()
        };
        let mut full = listing(&kenji());
        full.moderators = others(MAX_MODERATORS as u8);
        let full = SignedListing::sign(&kenji(), full);
        assert!(SignedListing::decode(&full.encode()).is_ok());
        let mut over = full.clone();
        over.listing.moderators = others(MAX_MODERATORS as u8 + 1);
        assert_eq!(
            SignedListing::decode(&over.encode()),
            Err(WireError::Malformed)
        );
        let mut twice = full.clone();
        twice.listing.moderators = vec![lina().public(), lina().public()];
        assert_eq!(
            SignedListing::decode(&twice.encode()),
            Err(WireError::Malformed)
        );
        let mut owner = full;
        owner.listing.moderators = vec![kenji().public()];
        assert_eq!(
            SignedListing::decode(&owner.encode()),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn a_listing_and_a_beacon_decode_strictly() {
        let signed = solved(&kenji());
        let bytes = signed.encode();
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            SignedListing::decode(&longer),
            Err(WireError::TrailingBytes)
        );
        assert_eq!(
            SignedListing::decode(&bytes[..bytes.len() - 1]),
            Err(WireError::Malformed)
        );
        let mut old = signed;
        old.version = 3;
        assert_eq!(
            SignedListing::decode(&old.encode()),
            Err(WireError::UnsupportedVersion(3))
        );
        assert_eq!(
            SignedListing::decode(&[4; MAX_LISTING_BYTES + 1]),
            Err(WireError::TooLarge)
        );

        let beacon = beacon(&lina());
        let bytes = beacon.encode();
        assert!(bytes.len() <= MAX_BEACON_BYTES);
        assert_eq!(SignedBeacon::decode(&bytes), Ok(beacon.clone()));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(SignedBeacon::decode(&longer), Err(WireError::TrailingBytes));
        let mut old = beacon;
        old.version = 3;
        assert_eq!(
            SignedBeacon::decode(&old.encode()),
            Err(WireError::UnsupportedVersion(3))
        );
        assert_eq!(
            SignedBeacon::decode(&[4; MAX_BEACON_BYTES + 1]),
            Err(WireError::TooLarge)
        );
    }

    #[test]
    fn the_largest_listing_fits_its_bound() {
        let mut big = listing(&kenji());
        big.name = RoomName::parse(&"中".repeat(32)).unwrap();
        big.topic = Topic::parse(&"😀".repeat(200)).unwrap();
        big.owner_nick = Nick::parse(&"中".repeat(24)).unwrap();
        big.moderators = (10..10 + MAX_MODERATORS as u8)
            .map(|i| Identity::from_secret_bytes(&[i; 32]).public())
            .collect();
        big.signed_at = Timestamp(u64::MAX);
        big.work = Work::from_bytes(&[0xff; 24]);
        let big = SignedListing::sign(&kenji(), big);
        let bytes = big.encode();
        assert!(bytes.len() <= MAX_LISTING_BYTES, "{}", bytes.len());
        assert_eq!(SignedListing::decode(&bytes), Ok(big));
    }

    #[test]
    fn a_beacon_is_signed_by_its_author() {
        let signed = beacon(&lina());
        assert_eq!(signed.verify(), Ok(()));
        let mut claimed = signed.clone();
        claimed.beacon.by = noor().public();
        assert_eq!(claimed.verify(), Err(ListingError::BadSignature));
        let mut moved = signed.clone();
        moved.beacon.address = onion(10);
        assert_eq!(moved.verify(), Err(ListingError::BadSignature));
        let mut counted = signed.clone();
        counted.beacon.present = None;
        assert_eq!(counted.verify(), Err(ListingError::BadSignature));
        let mut old = signed;
        old.version = 3;
        assert_eq!(old.verify(), Err(ListingError::UnsupportedVersion(3)));
    }

    #[test]
    fn listings_and_beacons_travel_in_public_bodies() {
        let listings = PublicBody::Listings(vec![solved(&kenji()); 3]);
        let frame = encode_body(&listings).unwrap();
        assert_eq!(decode_body(&frame), Ok(listings));
        let beacons = PublicBody::Beacons(vec![beacon(&kenji()), beacon(&lina())]);
        let frame = encode_body(&beacons).unwrap();
        assert_eq!(decode_body(&frame), Ok(beacons));
    }

    #[test]
    fn a_listing_never_shows_names_or_who_in_debug() {
        let signed = solved(&kenji());
        let beacon = beacon(&lina());
        let shown = [
            format!("{signed:?}"),
            format!("{:?}", signed.listing),
            format!("{beacon:?}"),
            format!("{:?}", beacon.beacon),
            format!("{:?}", PublicBody::Listings(vec![signed.clone()])),
        ];
        let fingerprints = [kenji(), lina(), noor()].map(|i| i.public().fingerprint().to_string());
        for text in &shown {
            for word in ["tea", "green", "kenji", "7, 7", "5, 5"] {
                assert!(!text.contains(word), "{text}");
            }
            for fingerprint in &fingerprints {
                assert!(!text.contains(fingerprint.as_str()), "{text}");
            }
        }
    }

    proptest! {
        #[test]
        fn listing_decode_never_panics(bytes in vec(any::<u8>(), 0..8000)) {
            fast_request_work_for_tests();
            if let Ok(listing) = SignedListing::decode(&bytes) {
                prop_assert_eq!(SignedListing::decode(&listing.encode()), Ok(listing.clone()));
                prop_assert!(listing.listing.moderators.len() <= MAX_MODERATORS);
                let _ = listing.verify();
                let _ = listing.key();
            }
            if let Ok(beacon) = SignedBeacon::decode(&bytes) {
                prop_assert_eq!(SignedBeacon::decode(&beacon.encode()), Ok(beacon.clone()));
                let _ = beacon.verify();
            }
        }

        #[test]
        fn a_listing_with_changed_bytes_never_panics_nor_verifies(
            flips in vec((any::<prop::sample::Index>(), any::<u8>()), 1..6)
        ) {
            let listing = kenjis();
            let mut bytes = listing.encode();
            for (at, value) in flips {
                let i = at.index(bytes.len());
                bytes[i] = value;
            }
            if let Ok(changed) = SignedListing::decode(&bytes)
                && changed != listing
            {
                prop_assert!(changed.verify().is_err());
            }
        }
    }
}
