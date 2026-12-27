//! What a link to the public service of a session carries (plan 5, decisions
//! 15 to 22). Every running Akiba has one such service, with an address drawn
//! for the session.
//!
//! A link opens with a [`PublicOpening`], in clear (Tor already hides it from
//! the network: what a public link carries is public). A [`Purpose::Directory`]
//! or [`Purpose::Request`] link shows no identity at all: bodies follow at once.
//! A [`Purpose::Room`] link goes on with a [`PublicHello`] from each side, then
//! a signed proof from each (see `akiba_core::public_link`). After that, one
//! [`PublicBody`] per frame, never larger than [`MAX_PUBLIC_FRAME_BYTES`].
//!
//! Decoding is strict and bounded. Listings and beacons are typed (see
//! [`crate::listing`]); public messages and operations, attendances and
//! requests are bounded bytes here, typed and checked by their readers (tasks
//! 12 to 15).

use std::fmt;

use ed25519_dalek::VerifyingKey;
use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identity::PublicIdentity;
use crate::listing::{ListingId, SignedBeacon, SignedListing};
use crate::message::MessageKey;
use crate::presence::SignedPresence;
use crate::room_link::{Bucket, KeyEntry, MAX_BATCH, MAX_BUCKETS, MAX_KEYS, RoomDigest};
use crate::wire::{MAX_ENVELOPE_BYTES, WireError, peek_version};
use crate::{PROTOCOL_VERSION, SESSION_VERSIONS};

/// Largest body in one frame of a public link, as encoded.
pub const MAX_PUBLIC_FRAME_BYTES: usize = 16 * 1024;
/// Largest opening or hello.
pub const MAX_PUBLIC_OPENING_BYTES: usize = 128;
/// Addresses given at once (decision 15).
pub const MAX_PEERS: usize = 16;
/// Listings, beacons or operations in one body.
pub const MAX_PUBLIC_BATCH: usize = 64;
/// Largest public message: a signed message and its proof of work.
pub const MAX_PUBLIC_MESSAGE_BYTES: usize = MAX_ENVELOPE_BYTES + 64;
/// Largest signed operation of a public room.
pub const MAX_PUBLIC_OP_BYTES: usize = 2048;
/// Largest signed attendance: one holds a 1 216 byte X-Wing key.
pub const MAX_ATTENDANCE_BYTES: usize = 2048;
/// Largest sealed request: a KeyPackage, a reply key, a proof of work, and
/// what seals them.
pub const MAX_SEALED_REQUEST_BYTES: usize = 12 * 1024;
/// An X-Wing public key: ML-KEM-768 (1184) and X25519 (32).
pub const XWING_PUBLIC_LEN: usize = 1216;

/// An X-Wing public key of the suite 0x004D, never of another size.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublic(pub [u8; XWING_PUBLIC_LEN]);

impl XWingPublic {
    /// `None` unless `bytes` is exactly 1 216 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Option<XWingPublic> {
        Some(XWingPublic(bytes.try_into().ok()?))
    }

    pub fn as_bytes(&self) -> &[u8; XWING_PUBLIC_LEN] {
        &self.0
    }
}

impl fmt::Debug for XWingPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingPublic(..)")
    }
}

/// Written as its bytes, without a length: there is only one.
impl Serialize for XWingPublic {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(XWING_PUBLIC_LEN)?;
        for b in &self.0 {
            t.serialize_element(b)?;
        }
        t.end()
    }
}

impl<'de> Deserialize<'de> for XWingPublic {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<XWingPublic, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = XWingPublic;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("1216 bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<XWingPublic, A::Error> {
                let mut out = [0u8; XWING_PUBLIC_LEN];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(XWingPublic(out))
            }
        }
        deserializer.deserialize_tuple(XWING_PUBLIC_LEN, V)
    }
}

/// The address of an onion service: its Ed25519 key, as `akiba_tor::OnionAddress`
/// holds it. Only points of the curve are taken, as by the transport.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct OnionKey([u8; 32]);

impl OnionKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<OnionKey> {
        VerifyingKey::from_bytes(bytes).ok()?;
        Some(OnionKey(*bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl<'de> Deserialize<'de> for OnionKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<OnionKey, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        OnionKey::from_bytes(&bytes).ok_or_else(|| de::Error::custom("not an onion address"))
    }
}

/// Never the address: it says where someone is.
impl fmt::Debug for OnionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnionKey(..)")
    }
}

/// Bounded bytes, until their task types them; `Debug` shows the size only.
macro_rules! opaque {
    ($(#[$doc:meta])* $name:ident, $max:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name(pub Vec<u8>);

        impl $name {
            pub fn is_bounded(&self) -> bool {
                self.0.len() <= $max
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), self.0.len())
            }
        }
    };
}

opaque!(
    /// A message of a public room, signed, with its proof of work (task 13).
    PublicMessage,
    MAX_PUBLIC_MESSAGE_BYTES
);
opaque!(
    /// A signed operation of a public room's state (task 12).
    SignedPublicOp,
    MAX_PUBLIC_OP_BYTES
);
opaque!(
    /// A participant of a public room, present (task 13).
    SignedAttendance,
    MAX_ATTENDANCE_BYTES
);
opaque!(
    /// A request to enter a room or to become a contact, sealed to the
    /// contact key of a session (tasks 15 and 20).
    SealedRequest,
    MAX_SEALED_REQUEST_BYTES
);

/// What the caller of a public service wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    /// The gossip of the directory: nobody named.
    Directory,
    /// A public room: both sides prove who they are.
    Room(ListingId),
    /// A request to enter a room or to become a contact: nobody named.
    Request,
}

/// The first frame of a public link, from the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicOpening {
    pub version: u16,
    pub purpose: Purpose,
}

/// Each side of a room link: who it is, and a nonce that makes its proof good
/// for this link only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicHello {
    pub nonce: [u8; 32],
    pub identity: PublicIdentity,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicBody {
    Listings(Vec<SignedListing>),
    Beacons(Vec<SignedBeacon>),
    PeersWanted,
    Peers(Vec<OnionKey>),
    /// A message of a public room, and its key: a participant that has it
    /// already does not read it again.
    Live {
        key: MessageKey,
        msg: PublicMessage,
    },
    Attendance(SignedAttendance),
    Presence(SignedPresence),
    Ops(Vec<SignedPublicOp>),
    /// The sender's last operation of the room.
    Head {
        seq: u64,
        hash: [u8; 32],
    },
    /// The catch-up of a room, as `akiba_core::catch_up` runs it.
    Digest(RoomDigest),
    KeysWanted(Vec<Bucket>),
    Keys(Vec<KeyEntry>),
    ItemsWanted(Vec<MessageKey>),
    Items(Vec<PublicMessage>),
    Request(SealedRequest),
    /// The service called has all the links it takes: call another.
    Busy,
}

/// Never the content: only what kind of body, and how much.
impl fmt::Debug for PublicBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublicBody::Listings(l) => write!(f, "Listings({})", l.len()),
            PublicBody::Beacons(b) => write!(f, "Beacons({})", b.len()),
            PublicBody::PeersWanted => f.write_str("PeersWanted"),
            PublicBody::Peers(p) => write!(f, "Peers({})", p.len()),
            PublicBody::Live { msg, .. } => write!(f, "Live({} bytes)", msg.0.len()),
            PublicBody::Attendance(_) => f.write_str("Attendance(..)"),
            PublicBody::Presence(_) => f.write_str("Presence(..)"),
            PublicBody::Ops(o) => write!(f, "Ops({})", o.len()),
            PublicBody::Head { seq, .. } => write!(f, "Head(seq {seq})"),
            PublicBody::Digest(d) => write!(f, "Digest({})", d.buckets.len()),
            PublicBody::KeysWanted(b) => write!(f, "KeysWanted({})", b.len()),
            PublicBody::Keys(k) => write!(f, "Keys({})", k.len()),
            PublicBody::ItemsWanted(k) => write!(f, "ItemsWanted({})", k.len()),
            PublicBody::Items(i) => write!(f, "Items({})", i.len()),
            PublicBody::Request(_) => f.write_str("Request(..)"),
            PublicBody::Busy => f.write_str("Busy"),
        }
    }
}

impl PublicBody {
    /// The bounds of each body, the same for what is written and what is read;
    /// those of the catch-up are those of a private room's.
    fn is_bounded(&self) -> bool {
        let batch = |n: usize| n <= MAX_PUBLIC_BATCH;
        match self {
            PublicBody::Listings(l) => batch(l.len()) && l.iter().all(SignedListing::is_bounded),
            PublicBody::Beacons(b) => batch(b.len()) && b.iter().all(SignedBeacon::is_bounded),
            PublicBody::Peers(p) => p.len() <= MAX_PEERS,
            PublicBody::Live { msg, .. } => msg.is_bounded(),
            PublicBody::Attendance(a) => a.is_bounded(),
            PublicBody::Ops(o) => batch(o.len()) && o.iter().all(SignedPublicOp::is_bounded),
            PublicBody::Digest(d) => d.buckets.len() <= MAX_BUCKETS,
            PublicBody::KeysWanted(b) => b.len() <= MAX_BUCKETS,
            PublicBody::Keys(k) => k.len() <= MAX_KEYS,
            PublicBody::ItemsWanted(k) => k.len() <= MAX_BATCH,
            PublicBody::Items(i) => i.len() <= MAX_BATCH && i.iter().all(PublicMessage::is_bounded),
            PublicBody::Request(r) => r.is_bounded(),
            PublicBody::PeersWanted
            | PublicBody::Presence(_)
            | PublicBody::Head { .. }
            | PublicBody::Busy => true,
        }
    }
}

/// The size, then the version, are checked before the rest is parsed.
fn decode<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, WireError> {
    if bytes.len() > max {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !SESSION_VERSIONS.contains(&version) {
        return Err(WireError::UnsupportedVersion(version));
    }
    let (value, rest) = postcard::take_from_bytes::<T>(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

fn to_vec<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).expect("public link encoding cannot fail")
}

pub fn encode_opening(purpose: Purpose) -> Vec<u8> {
    to_vec(&PublicOpening {
        version: PROTOCOL_VERSION,
        purpose,
    })
}

pub fn decode_opening(bytes: &[u8]) -> Result<PublicOpening, WireError> {
    decode(bytes, MAX_PUBLIC_OPENING_BYTES)
}

pub fn encode_hello(hello: &PublicHello) -> Vec<u8> {
    to_vec(&(PROTOCOL_VERSION, hello))
}

pub fn decode_hello(bytes: &[u8]) -> Result<PublicHello, WireError> {
    decode::<(u16, PublicHello)>(bytes, MAX_PUBLIC_OPENING_BYTES).map(|(_, hello)| hello)
}

/// Refuses what the other side would refuse: a body over its bounds, or one
/// whose frame would be larger than [`MAX_PUBLIC_FRAME_BYTES`].
pub fn encode_body(body: &PublicBody) -> Result<Vec<u8>, WireError> {
    if !body.is_bounded() {
        return Err(WireError::Malformed);
    }
    let frame = to_vec(&(PROTOCOL_VERSION, body));
    if frame.len() > MAX_PUBLIC_FRAME_BYTES {
        return Err(WireError::TooLarge);
    }
    Ok(frame)
}

pub fn decode_body(bytes: &[u8]) -> Result<PublicBody, WireError> {
    let (_, body) = decode::<(u16, PublicBody)>(bytes, MAX_PUBLIC_FRAME_BYTES)?;
    if !body.is_bounded() {
        return Err(WireError::Malformed);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::identity::Identity;
    use crate::identity::Nick;
    use crate::listing::{Beacon, Listing, ListingKind};
    use crate::message::{MessageId, RoomId, Timestamp};
    use crate::pow::Work;
    use crate::room::{RoomName, Topic};
    use crate::room_link::{BucketSum, Held};

    fn identity(n: u8) -> Identity {
        Identity::from_secret_bytes(&[n; 32])
    }

    fn key(n: u8) -> MessageKey {
        MessageKey {
            author: identity(n).public(),
            id: MessageId([n; 16]),
        }
    }

    /// An Ed25519 key, as every onion address is.
    fn onion(n: u8) -> OnionKey {
        OnionKey::from_bytes(&identity(n).public().to_bytes()).unwrap()
    }

    /// Signed, its work not solved: decoding does not check it.
    fn listing(n: u8) -> SignedListing {
        let owner = identity(n);
        SignedListing::sign(
            &owner,
            Listing {
                id: ListingId::derive(&owner.public(), &[n; 32]),
                salt: [n; 32],
                kind: ListingKind::Listed,
                name: RoomName::parse("tea").unwrap(),
                topic: Topic::default(),
                owner: owner.public(),
                owner_nick: Nick::parse("kenji").unwrap(),
                moderators: vec![identity(n + 1).public()],
                signed_at: Timestamp(9),
                work: Work::from_bytes(&[n; 24]),
            },
        )
    }

    fn beacon(n: u8) -> SignedBeacon {
        SignedBeacon::sign(
            &identity(n),
            Beacon {
                id: ListingId([n; 32]),
                by: identity(n).public(),
                at: Timestamp(10),
                address: onion(n),
                contact_key: XWingPublic([n; XWING_PUBLIC_LEN]),
                present: Some(2),
            },
        )
    }

    fn every_body() -> Vec<PublicBody> {
        let presence = SignedPresence::sign(&identity(1), RoomId([4; 32]), Timestamp(9));
        vec![
            PublicBody::Listings(vec![listing(1), listing(2)]),
            PublicBody::Beacons(vec![beacon(3)]),
            PublicBody::PeersWanted,
            PublicBody::Peers((1..=MAX_PEERS as u8).map(onion).collect()),
            PublicBody::Live {
                key: key(5),
                msg: PublicMessage(vec![6; MAX_PUBLIC_MESSAGE_BYTES]),
            },
            PublicBody::Attendance(SignedAttendance(vec![7; 1500])),
            PublicBody::Presence(presence),
            PublicBody::Ops(vec![SignedPublicOp(vec![8; 200]); 3]),
            PublicBody::Head {
                seq: 41,
                hash: [9; 32],
            },
            PublicBody::Digest(RoomDigest {
                ephemeral_from: Timestamp(1),
                permanent_from: Timestamp(2),
                buckets: vec![(Bucket::Hour(3), BucketSum::EMPTY)],
            }),
            PublicBody::KeysWanted(vec![Bucket::Day(4)]),
            PublicBody::Keys(vec![KeyEntry {
                key: key(10),
                at: Timestamp(11),
                held: Held::Ephemeral,
            }]),
            PublicBody::ItemsWanted(vec![key(12), key(13)]),
            PublicBody::Items(vec![PublicMessage(vec![14; 500])]),
            PublicBody::Request(SealedRequest(vec![15; MAX_SEALED_REQUEST_BYTES])),
            PublicBody::Busy,
        ]
    }

    #[test]
    fn a_public_body_round_trips() {
        for body in every_body() {
            let frame = encode_body(&body).unwrap();
            assert!(frame.len() <= MAX_PUBLIC_FRAME_BYTES);
            assert_eq!(decode_body(&frame), Ok(body));
        }
        let listing = ListingId([7; 32]);
        for purpose in [Purpose::Directory, Purpose::Room(listing), Purpose::Request] {
            let opening = decode_opening(&encode_opening(purpose)).unwrap();
            assert_eq!(opening.version, PROTOCOL_VERSION);
            assert_eq!(opening.purpose, purpose);
        }
        let hello = PublicHello {
            nonce: [3; 32],
            identity: identity(2).public(),
        };
        assert_eq!(decode_hello(&encode_hello(&hello)), Ok(hello));
    }

    #[test]
    fn an_oversized_public_frame_is_refused() {
        // A frame over the bound is refused before it is parsed.
        let mut frame = encode_body(&PublicBody::PeersWanted).unwrap();
        frame.resize(MAX_PUBLIC_FRAME_BYTES + 1, 0);
        assert_eq!(decode_body(&frame), Err(WireError::TooLarge));
        // A body that would encode larger is never written.
        let big = PublicBody::Items(vec![PublicMessage(vec![1; MAX_PUBLIC_MESSAGE_BYTES]); 2]);
        assert_eq!(encode_body(&big), Err(WireError::TooLarge));

        // Each part has its bound, written or read.
        let over = [
            PublicBody::Request(SealedRequest(vec![0; MAX_SEALED_REQUEST_BYTES + 1])),
            PublicBody::Peers(vec![onion(1); MAX_PEERS + 1]),
            PublicBody::Live {
                key: key(1),
                msg: PublicMessage(vec![0; MAX_PUBLIC_MESSAGE_BYTES + 1]),
            },
            // Beacons are bounded by the frame first: 12 at most fit in one.
            PublicBody::Listings(vec![listing(1); MAX_PUBLIC_BATCH + 1]),
            PublicBody::Ops(vec![SignedPublicOp(vec![0; MAX_PUBLIC_OP_BYTES + 1])]),
            PublicBody::Attendance(SignedAttendance(vec![0; MAX_ATTENDANCE_BYTES + 1])),
            PublicBody::ItemsWanted(vec![key(1); MAX_BATCH + 1]),
        ];
        for body in over {
            assert_eq!(encode_body(&body), Err(WireError::Malformed), "{body:?}");
            let frame = postcard::to_allocvec(&(PROTOCOL_VERSION, &body)).unwrap();
            assert!(frame.len() <= MAX_PUBLIC_FRAME_BYTES);
            assert_eq!(decode_body(&frame), Err(WireError::Malformed), "{body:?}");
        }

        // Only what this version writes, and nothing after it.
        let mut frame = encode_body(&PublicBody::Busy).unwrap();
        frame.push(0);
        assert_eq!(decode_body(&frame), Err(WireError::TrailingBytes));
        let old = postcard::to_allocvec(&(3u16, &PublicBody::Busy)).unwrap();
        assert_eq!(decode_body(&old), Err(WireError::UnsupportedVersion(3)));
        let mut opening = encode_opening(Purpose::Directory);
        opening.resize(MAX_PUBLIC_OPENING_BYTES + 1, 0);
        assert_eq!(decode_opening(&opening), Err(WireError::TooLarge));
    }

    #[test]
    fn a_peer_address_is_an_ed25519_key() {
        // Not a point of the curve (about half of all values): refused, as by
        // the transport.
        let bytes = (2..=255u8)
            .map(|n| {
                let mut bytes = [0u8; 32];
                bytes[0] = n;
                bytes
            })
            .find(|bytes| OnionKey::from_bytes(bytes).is_none())
            .unwrap();
        let frame = postcard::to_allocvec(&(PROTOCOL_VERSION, 3u8, 1u8, bytes)).unwrap();
        assert_eq!(decode_body(&frame), Err(WireError::Malformed));
    }

    #[test]
    fn an_x_wing_key_is_always_1216_bytes() {
        let bytes: Vec<u8> = (0..XWING_PUBLIC_LEN).map(|i| i as u8).collect();
        let key = XWingPublic::from_slice(&bytes).unwrap();
        assert_eq!(key.as_bytes()[..], bytes[..]);
        let encoded = postcard::to_allocvec(&key).unwrap();
        assert_eq!(encoded.len(), XWING_PUBLIC_LEN);
        assert_eq!(postcard::from_bytes::<XWingPublic>(&encoded), Ok(key));
        for len in [0, 32, XWING_PUBLIC_LEN - 1, XWING_PUBLIC_LEN + 1] {
            assert!(XWingPublic::from_slice(&vec![1; len]).is_none());
        }
        assert!(postcard::from_bytes::<XWingPublic>(&encoded[1..]).is_err());
    }

    #[test]
    fn a_public_room_id_has_its_own_domain() {
        let listing = ListingId([5; 32]);
        let expected: [u8; 32] = Sha256::new()
            .chain_update(b"akiba/public/v1")
            .chain_update(listing.0)
            .finalize()
            .into();
        assert_eq!(RoomId::public(&listing), RoomId(expected));
        assert_ne!(RoomId::public(&listing), RoomId::private(&listing.0));
    }

    proptest! {
        #[test]
        fn public_body_decode_never_panics(bytes in vec(any::<u8>(), 0..20000)) {
            if let Ok(body) = decode_body(&bytes) {
                prop_assert_eq!(decode_body(&encode_body(&body).unwrap()), Ok(body));
            }
            if let Ok(opening) = decode_opening(&bytes) {
                prop_assert_eq!(decode_opening(&encode_opening(opening.purpose)), Ok(opening));
            }
            if let Ok(hello) = decode_hello(&bytes) {
                prop_assert_eq!(decode_hello(&encode_hello(&hello)), Ok(hello));
            }
        }
    }
}
