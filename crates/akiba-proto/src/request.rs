//! The requests of the lobby (plan 5, decision 21): a knock at a listed
//! private room, and the admission that answers it.
//!
//! - A [`Knock`], signed by the knocker, with a proof of work of
//!   [`Effort::Request`] (about 3 s) bound to its signed content without the
//!   work, and the knocker's profile work (decision 13). It carries a
//!   KeyPackage bound to the listing ([`crate::message::RoomId::listed`]), the
//!   knocker's session public address and a one-time X-Wing reply key. It is
//!   sealed to the contact key of the owner's or a moderator's beacon.
//! - An [`AdmissionPiece`]: a piece of the join info (Welcome, certificates,
//!   authorities) of the knocker, sealed to the reply key, sent to the reply
//!   address. A refusal sends nothing.
//!
//! Both travel as [`crate::public::PublicBody::Request`] over a link of
//! [`crate::public::Purpose::Request`]. Decoding is strict and bounded; what
//! a reader then checks (profile work, dates, caps) is for
//! `akiba_core::requests`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::chain::MAX_JOIN_INFO_BYTES;
use crate::identity::{Identity, Nick, PublicIdentity};
use crate::listing::ListingId;
use crate::message::{Timestamp, sig_bytes};
use crate::pow::{self, Effort, ProfileWork, Work};
use crate::public::{OnionKey, XWingPublic};
use crate::wire::{WireError, peek_version};

/// Domain of the knocker's signature.
pub const KNOCK_DOMAIN: &[u8] = b"akiba/knock/v1";
/// Domain of the proof of work of a knock.
const KNOCK_WORK_DOMAIN: &[u8] = b"akiba/pow/knock/v1";

/// Largest KeyPackage a knock carries: a room KeyPackage of the suite 0x004D
/// (two X-Wing keys, a card, a binding) is about 3 KiB.
pub const MAX_KNOCK_KEY_PACKAGE_BYTES: usize = 6 * 1024;
/// Largest encoded knock: see [`LARGEST_KNOCK`].
pub const MAX_KNOCK_BYTES: usize = 8 * 1024;
/// Bytes of join info in one admission piece at most.
pub const MAX_PIECE_BYTES: usize = 10 * 1024;
/// Largest encoded admission piece: version (3), listing (32), index and total
/// (3 + 3), length (3), the bytes.
pub const MAX_ADMISSION_PIECE_BYTES: usize = MAX_PIECE_BYTES + 64;
/// Pieces of one admission at most: the largest join info there can be.
pub const MAX_ADMISSION_PIECES: usize = MAX_JOIN_INFO_BYTES.div_ceil(MAX_PIECE_BYTES);

/// The largest knock there can be, as postcard writes it: version (3),
/// listing (32), knocker (32), nick (1 + 24 of 4), KeyPackage (3 + its
/// bytes), address (32), reply key, date (10), profile work and work (2 ×
/// (10 + 16)), signature (64).
const LARGEST_KNOCK: usize = 3
    + 32
    + 32
    + (1 + 4 * 24)
    + (3 + MAX_KNOCK_KEY_PACKAGE_BYTES)
    + 32
    + crate::public::XWING_PUBLIC_LEN
    + 10
    + 2 * (10 + 16)
    + 64;
const _: () = assert!(LARGEST_KNOCK <= MAX_KNOCK_BYTES);
const _: () = assert!(MAX_ADMISSION_PIECES <= u16::MAX as usize);

/// Versions of requests this build reads: they appeared with version 4.
const REQUEST_VERSIONS: std::ops::RangeInclusive<u16> = 4..=PROTOCOL_VERSION;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum KnockError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("malformed knock")]
    Malformed,
    #[error("bad proof of work")]
    BadWork,
    #[error("bad signature")]
    BadSignature,
}

/// Someone asks to enter a listed private room.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Knock {
    pub room: ListingId,
    pub from: PublicIdentity,
    pub nick: Nick,
    /// Bound to [`crate::message::RoomId::listed`] of `room`.
    pub key_package: Vec<u8>,
    /// The knocker's session public address: where the admission goes.
    pub reply_to: OnionKey,
    /// Drawn for this knock alone: what the admission is sealed to.
    pub reply_key: XWingPublic,
    pub at: Timestamp,
    /// The knocker's profile work, over `from` (decision 13).
    pub profile_work: ProfileWork,
    /// Over [`Knock::challenge`].
    pub work: Work,
}

/// Neither the room, who, the nick nor the address.
impl fmt::Debug for Knock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Knock({} bytes of KeyPackage, ..)",
            self.key_package.len()
        )
    }
}

impl Knock {
    /// Postcard of `version` and of every field but the work.
    fn unworked_bytes(&self, version: u16) -> Vec<u8> {
        postcard::to_allocvec(&(
            version,
            self.room,
            self.from,
            &self.nick,
            &self.key_package,
            self.reply_to,
            &self.reply_key,
            self.at,
            self.profile_work,
        ))
        .expect("tuple encoding cannot fail")
    }

    /// What the work of this knock, of `version`, is bound to.
    pub fn challenge(&self, version: u16) -> [u8; 32] {
        pow::challenge(KNOCK_WORK_DOMAIN, &self.unworked_bytes(version))
    }

    fn is_well_formed(&self) -> bool {
        !self.key_package.is_empty() && self.key_package.len() <= MAX_KNOCK_KEY_PACKAGE_BYTES
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawKnock")]
pub struct SignedKnock {
    pub version: u16,
    pub knock: Knock,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

/// As written, before its form is checked.
#[derive(Deserialize)]
struct RawKnock {
    version: u16,
    knock: Knock,
    #[serde(with = "sig_bytes")]
    signature: [u8; 64],
}

impl TryFrom<RawKnock> for SignedKnock {
    type Error = &'static str;

    fn try_from(raw: RawKnock) -> Result<SignedKnock, &'static str> {
        if !REQUEST_VERSIONS.contains(&raw.version) {
            return Err("unsupported knock version");
        }
        if !raw.knock.is_well_formed() {
            return Err("bad KeyPackage");
        }
        Ok(SignedKnock {
            version: raw.version,
            knock: raw.knock,
            signature: raw.signature,
        })
    }
}

impl fmt::Debug for SignedKnock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedKnock(v{}, {:?})", self.version, self.knock)
    }
}

impl SignedKnock {
    /// Signs `knock` as its knocker, its work already solved over
    /// [`Knock::challenge`] of [`PROTOCOL_VERSION`].
    pub fn sign(by: &Identity, knock: Knock) -> SignedKnock {
        let mut signed = SignedKnock {
            version: PROTOCOL_VERSION,
            knock,
            signature: [0u8; 64],
        };
        signed.signature = by.sign(KNOCK_DOMAIN, &signed.signing_bytes());
        signed
    }

    /// Solves the work of `knock`, then signs it: about 3 s, never on the
    /// interface thread nor in the runtime's task.
    pub fn solve_and_sign(by: &Identity, mut knock: Knock) -> SignedKnock {
        knock.work = pow::solve(&knock.challenge(PROTOCOL_VERSION), Effort::Request);
        SignedKnock::sign(by, knock)
    }

    /// Postcard of every field but the signature, the work included.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = self.knock.unworked_bytes(self.version);
        bytes.extend_from_slice(&self.knock.work.to_bytes());
        bytes
    }

    /// Checks the version, the form, the work, then the knocker's signature.
    /// The profile work is for the reader, through its cache.
    pub fn verify(&self) -> Result<(), KnockError> {
        if !REQUEST_VERSIONS.contains(&self.version) {
            return Err(KnockError::UnsupportedVersion(self.version));
        }
        if !self.knock.is_well_formed() {
            return Err(KnockError::Malformed);
        }
        let challenge = self.knock.challenge(self.version);
        if !pow::verify(&challenge, Effort::Request, &self.knock.work) {
            return Err(KnockError::BadWork);
        }
        (self.knock.from)
            .verify(KNOCK_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| KnockError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("knock encoding cannot fail")
    }

    /// Whether it stays within [`MAX_KNOCK_BYTES`] as written.
    pub fn is_bounded(&self) -> bool {
        self.encode().len() <= MAX_KNOCK_BYTES
    }

    /// Strict parse: bounded size, known version read first, form checked, no
    /// trailing bytes. Does not check the work nor the signature: see
    /// [`SignedKnock::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedKnock, WireError> {
        decode(bytes, MAX_KNOCK_BYTES)
    }
}

/// The `index`-th of `total` pieces of the join info of an admitted knocker.
/// Unsigned: sealed to the reply key, which only the beacon's holder saw, and
/// the Welcome inside is checked as any (sender, room, operation).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPiece")]
pub struct AdmissionPiece {
    pub version: u16,
    pub room: ListingId,
    pub index: u16,
    pub total: u16,
    pub bytes: Vec<u8>,
}

#[derive(Deserialize)]
struct RawPiece {
    version: u16,
    room: ListingId,
    index: u16,
    total: u16,
    bytes: Vec<u8>,
}

impl TryFrom<RawPiece> for AdmissionPiece {
    type Error = &'static str;

    fn try_from(raw: RawPiece) -> Result<AdmissionPiece, &'static str> {
        let piece = AdmissionPiece {
            version: raw.version,
            room: raw.room,
            index: raw.index,
            total: raw.total,
            bytes: raw.bytes,
        };
        if !REQUEST_VERSIONS.contains(&piece.version) {
            return Err("unsupported piece version");
        }
        if !piece.is_well_formed() {
            return Err("malformed piece");
        }
        Ok(piece)
    }
}

/// Its place only.
impl fmt::Debug for AdmissionPiece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AdmissionPiece({}/{}, ..)", self.index, self.total)
    }
}

impl AdmissionPiece {
    /// Cuts `info` (an encoded join info) into pieces for `room`; `None` if
    /// it is empty or larger than any join info.
    pub fn split(room: ListingId, info: &[u8]) -> Option<Vec<AdmissionPiece>> {
        if info.is_empty() || info.len() > MAX_JOIN_INFO_BYTES {
            return None;
        }
        let total = u16::try_from(info.len().div_ceil(MAX_PIECE_BYTES)).ok()?;
        let pieces = info.chunks(MAX_PIECE_BYTES).enumerate();
        pieces
            .map(|(index, bytes)| {
                Some(AdmissionPiece {
                    version: PROTOCOL_VERSION,
                    room,
                    index: u16::try_from(index).ok()?,
                    total,
                    bytes: bytes.to_vec(),
                })
            })
            .collect()
    }

    fn is_well_formed(&self) -> bool {
        usize::from(self.total) <= MAX_ADMISSION_PIECES
            && self.index < self.total
            && !self.bytes.is_empty()
            && self.bytes.len() <= MAX_PIECE_BYTES
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("piece encoding cannot fail")
    }

    /// Strict parse: bounded size, known version read first, form checked, no
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<AdmissionPiece, WireError> {
        decode(bytes, MAX_ADMISSION_PIECE_BYTES)
    }
}

/// The size, then the version, are checked before the rest is parsed.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, WireError> {
    if bytes.len() > max {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !REQUEST_VERSIONS.contains(&version) {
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

    fn knock(by: &Identity) -> Knock {
        pow::fast_request_work_for_tests();
        pow::fast_profile_work_for_tests();
        Knock {
            room: ListingId([7; 32]),
            from: by.public(),
            nick: Nick::parse("sam").unwrap(),
            key_package: vec![1; MAX_KNOCK_KEY_PACKAGE_BYTES],
            reply_to: OnionKey::from_bytes(&by.public().to_bytes()).unwrap(),
            reply_key: XWingPublic([9; crate::public::XWING_PUBLIC_LEN]),
            at: Timestamp(1_000),
            profile_work: ProfileWork::solve(&by.public()),
            work: Work::from_bytes(&[0; pow::WORK_BYTES]),
        }
    }

    #[test]
    fn a_knock_round_trips_and_verifies() {
        let sam = Identity::generate();
        let signed = SignedKnock::solve_and_sign(&sam, knock(&sam));
        assert!(signed.is_bounded());
        let back = SignedKnock::decode(&signed.encode()).unwrap();
        assert_eq!(back, signed);
        assert_eq!(back.verify(), Ok(()));
        assert!(!format!("{back:?}").contains("sam"));
    }

    #[test]
    fn a_changed_knock_fails() {
        let sam = Identity::generate();
        let mut signed = SignedKnock::solve_and_sign(&sam, knock(&sam));
        signed.knock.at = Timestamp(2_000);
        assert_eq!(signed.verify(), Err(KnockError::BadWork));
        let mut unsigned = SignedKnock::solve_and_sign(&sam, knock(&sam));
        unsigned.signature[0] ^= 1;
        assert_eq!(unsigned.verify(), Err(KnockError::BadSignature));
        let mut big = knock(&sam);
        big.key_package.push(0);
        let big = SignedKnock::sign(&sam, big);
        assert!(SignedKnock::decode(&big.encode()).is_err());
    }

    #[test]
    fn a_join_info_splits_into_bounded_pieces() {
        let info = vec![5u8; MAX_PIECE_BYTES * 2 + 1];
        let pieces = AdmissionPiece::split(ListingId([1; 32]), &info).unwrap();
        assert_eq!(pieces.len(), 3);
        let mut joined = Vec::new();
        for piece in &pieces {
            let bytes = piece.encode();
            assert!(bytes.len() <= MAX_ADMISSION_PIECE_BYTES);
            assert_eq!(&AdmissionPiece::decode(&bytes).unwrap(), piece);
            joined.extend_from_slice(&piece.bytes);
        }
        assert_eq!(joined, info);
        assert!(AdmissionPiece::split(ListingId([1; 32]), &[]).is_none());
    }

    proptest! {
        #[test]
        fn request_decode_never_panics(bytes in vec(any::<u8>(), 0..12000)) {
            let _ = SignedKnock::decode(&bytes);
            let _ = AdmissionPiece::decode(&bytes);
        }
    }
}
