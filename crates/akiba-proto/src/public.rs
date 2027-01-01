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
//! [`crate::listing`]), and so are the operations of a public room's state
//! ([`SignedPublicOp`]); public messages, attendances and requests are bounded
//! bytes here, typed and checked by their readers (tasks 13 to 15).

use std::fmt;

use ed25519_dalek::VerifyingKey;
use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use sha2::{Digest, Sha256};

use crate::identity::{Identity, PublicIdentity};
use crate::listing::{ListingId, SignedBeacon, SignedListing};
use crate::message::{MAX_TEXT_BYTES, MessageKey, RoomId, SignedMessage, Timestamp, sig_bytes};
use crate::pow::{self, Effort, ProfileWork, Work};
use crate::presence::{SignedAttendance, SignedPresence};
use crate::room::{RoomOp, RoomState, mute_until};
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

/// Characters (code points) a message of a public room holds at most; the
/// 4 096 bytes of [`crate::message::MAX_TEXT_BYTES`] stay the format's bound.
pub const MAX_PUBLIC_CHARS: usize = 300;
/// Domain of the challenge of a message's work.
const MESSAGE_WORK_DOMAIN: &[u8] = b"akiba/pow/message/v1";

/// Why a message of a public room is not taken.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum PublicMessageError {
    #[error("not a message of this room")]
    WrongRoom,
    #[error("more than {MAX_PUBLIC_CHARS} characters")]
    TooLong,
    #[error("invalid message")]
    Invalid,
    #[error("no work, or not enough")]
    NoWork,
}

/// A message of a public room, signed, with its proof of work: about 0.2 s
/// of its author's computer for each, so that one cannot flood a room.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMessage {
    pub msg: SignedMessage,
    pub work: Work,
}

/// Neither the text nor who: the size of the text only.
impl fmt::Debug for PublicMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicMessage({:?})", self.msg.message.body)
    }
}

impl PublicMessage {
    /// What the work is made on: the signature, which covers the whole message.
    fn challenge(msg: &SignedMessage) -> [u8; 32] {
        let mut signed = msg.message.content_hash().to_vec();
        signed.extend_from_slice(&msg.signature);
        pow::challenge(MESSAGE_WORK_DOMAIN, &signed)
    }

    /// Makes the work of `msg`. Blocking: about 0.2 s, never on the thread
    /// of the interface.
    pub fn solve(msg: SignedMessage) -> PublicMessage {
        let work = pow::solve(&PublicMessage::challenge(&msg), Effort::Message);
        PublicMessage { msg, work }
    }

    /// Checks, in order: the room, the length, the message and its signature,
    /// the work. Who the author is, and whether it may write, is the reader's.
    pub fn verify(&self, room: &RoomId) -> Result<(), PublicMessageError> {
        if self.msg.message.room != *room {
            return Err(PublicMessageError::WrongRoom);
        }
        if self.msg.message.body.char_count() > MAX_PUBLIC_CHARS {
            return Err(PublicMessageError::TooLong);
        }
        self.msg.verify().map_err(|_| PublicMessageError::Invalid)?;
        let challenge = PublicMessage::challenge(&self.msg);
        if !pow::verify(&challenge, Effort::Message, &self.work) {
            return Err(PublicMessageError::NoWork);
        }
        Ok(())
    }

    /// The text is bounded as in any message; the length of a public room is
    /// checked by [`PublicMessage::verify`].
    pub fn is_bounded(&self) -> bool {
        self.msg.message.body.text_bytes() <= MAX_TEXT_BYTES
    }
}

/// A message of a public room as a catch-up serves it: with the profile work
/// of its author, as the server checked it when the message came. The author
/// may be gone by now: the reader checks that work against the author before
/// it takes the message (plan 5, decision 13).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicItem {
    pub message: PublicMessage,
    pub profile_work: ProfileWork,
}

/// Neither the text nor who.
impl fmt::Debug for PublicItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicItem({:?})", self.message)
    }
}

impl PublicItem {
    /// The work has a fixed size: the bounds are the message's.
    pub fn is_bounded(&self) -> bool {
        self.message.is_bounded()
    }
}

opaque!(
    /// A request to enter a room or to become a contact, sealed to the
    /// contact key of a session (tasks 15 and 20).
    SealedRequest,
    MAX_SEALED_REQUEST_BYTES
);

/// Domain of the signature of an operation of a public room.
pub const PUBLIC_OP_DOMAIN: &[u8] = b"akiba/public/op/v1";
/// Domain of the hash of an operation: what the next one names as `prev`.
const PUBLIC_OP_HASH_DOMAIN: &[u8] = b"akiba/public/op-hash/v1";
/// Domain of the hash that the first operation of a room names as `prev`.
const PUBLIC_GENESIS_DOMAIN: &[u8] = b"akiba/public/genesis/v1";
/// The version whose encoding of the genesis state is hashed, whatever
/// version this build writes: nodes of versions 4 and later agree on it, and
/// a room saved before a version change still reads back.
const GENESIS_STATE_VERSION: u16 = 4;
/// Versions of public operations this build reads: they appeared with
/// version 4.
const PUBLIC_OP_VERSIONS: std::ops::RangeInclusive<u16> = 4..=PROTOCOL_VERSION;

/// The largest operation there can be, as postcard writes it: version (3),
/// room (32), seq (10), prev (32), the change (a topic: 1 + 2 + 200 characters
/// of 4 bytes; a ban: 1 + 32 + 1 + 24 of 4), author (32), date (10), signature
/// (64).
const LARGEST_PUBLIC_OP: usize = 3 + 32 + 10 + 32 + (1 + 2 + 4 * 200) + 32 + 10 + 64;
const _: () = assert!(LARGEST_PUBLIC_OP <= MAX_PUBLIC_OP_BYTES);

/// SHA-256 of `domain`, prefixed with its length (u64 LE), then of `bytes`.
fn hash_in(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let length = u64::try_from(domain.len()).unwrap_or(u64::MAX);
    let mut hasher = Sha256::new()
        .chain_update(length.to_le_bytes())
        .chain_update(domain);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// What the first operation of the room `room` names as `prev`: its
/// genesis state, as every node builds it, in the encoding of version 4.
pub fn genesis_hash(room: &ListingId, genesis: &RoomState) -> [u8; 32] {
    let state = genesis.encode_in(GENESIS_STATE_VERSION);
    hash_in(PUBLIC_GENESIS_DOMAIN, &[&room.0, &state])
}

/// A change of a public room's state (plan 5, decision 17): the `seq`-th of
/// the room, after the one whose hash is `prev`, by its owner or one of its
/// moderators. No proof of work: nobody else's is taken.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicOp {
    pub room: ListingId,
    /// From 1; 0 is the genesis.
    pub seq: u64,
    pub prev: [u8; 32],
    pub op: RoomOp,
    pub author: PublicIdentity,
    pub at: Timestamp,
}

/// Its place and kind only: neither the room, who, a topic nor a nick.
impl fmt::Debug for PublicOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicOp(seq {}, {}, ..)", self.seq, self.op.kind())
    }
}

impl PublicOp {
    /// After the genesis, and a mute that ends 12 h after its date: the date
    /// is checked against the reader's clock, so the end is too.
    fn is_well_formed(&self) -> bool {
        let mute_ok = match &self.op {
            RoomOp::Mute { until, .. } => *until == mute_until(self.at),
            _ => true,
        };
        self.seq >= 1 && mute_ok
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum PublicOpError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("malformed operation")]
    Malformed,
    #[error("bad signature")]
    BadSignature,
}

/// A [`PublicOp`] signed by its author.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPublicOp")]
pub struct SignedPublicOp {
    pub version: u16,
    pub op: PublicOp,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

/// As written, before its form is checked.
#[derive(Deserialize)]
struct RawPublicOp {
    version: u16,
    op: PublicOp,
    #[serde(with = "sig_bytes")]
    signature: [u8; 64],
}

/// An operation of a version this build reads, of a form it takes: nothing
/// else is ever held, even before its signature is checked.
impl TryFrom<RawPublicOp> for SignedPublicOp {
    type Error = &'static str;

    fn try_from(raw: RawPublicOp) -> Result<SignedPublicOp, &'static str> {
        if !PUBLIC_OP_VERSIONS.contains(&raw.version) {
            return Err("unsupported operation version");
        }
        if !raw.op.is_well_formed() {
            return Err("malformed operation");
        }
        Ok(SignedPublicOp {
            version: raw.version,
            op: raw.op,
            signature: raw.signature,
        })
    }
}

impl fmt::Debug for SignedPublicOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedPublicOp(v{}, {:?})", self.version, self.op)
    }
}

impl SignedPublicOp {
    /// Signs `op` as `by`, who must be its author.
    pub fn sign(by: &Identity, op: PublicOp) -> SignedPublicOp {
        let mut signed = SignedPublicOp {
            version: PROTOCOL_VERSION,
            op,
            signature: [0u8; 64],
        };
        signed.signature = by.sign(PUBLIC_OP_DOMAIN, &signed.signing_bytes());
        signed
    }

    /// Postcard of the version and of the operation: everything but the
    /// signature.
    fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(self.version, &self.op)).expect("tuple encoding cannot fail")
    }

    /// The hash of the signed content: what tells two operations apart, and
    /// what the next one names as `prev`.
    pub fn hash(&self) -> [u8; 32] {
        hash_in(PUBLIC_OP_HASH_DOMAIN, &[&self.signing_bytes()])
    }

    /// Checks the version, the form, then the signature of its author. Who
    /// may make it is for [`RoomState::apply_public`].
    pub fn verify(&self) -> Result<(), PublicOpError> {
        if !PUBLIC_OP_VERSIONS.contains(&self.version) {
            return Err(PublicOpError::UnsupportedVersion(self.version));
        }
        if !self.op.is_well_formed() {
            return Err(PublicOpError::Malformed);
        }
        (self.op.author)
            .verify(PUBLIC_OP_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| PublicOpError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("operation encoding cannot fail")
    }

    /// Whether it stays within [`MAX_PUBLIC_OP_BYTES`] as written.
    pub fn is_bounded(&self) -> bool {
        self.encode().len() <= MAX_PUBLIC_OP_BYTES
    }

    /// Strict parse: bounded size, known version read first, form checked, no
    /// trailing bytes. Does not check the signature: see
    /// [`SignedPublicOp::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedPublicOp, WireError> {
        if bytes.len() > MAX_PUBLIC_OP_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !PUBLIC_OP_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (value, rest) =
            postcard::take_from_bytes::<SignedPublicOp>(bytes).map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(value)
    }
}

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
    /// Boxed, as the attendance: the largest bodies, the others stay small.
    Live {
        key: MessageKey,
        msg: Box<PublicMessage>,
    },
    Attendance(Box<SignedAttendance>),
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
    Items(Vec<PublicItem>),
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
            PublicBody::Live { msg, .. } => write!(f, "Live({msg:?})"),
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
            PublicBody::Items(i) => i.len() <= MAX_BATCH && i.iter().all(PublicItem::is_bounded),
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
    use crate::message::{Body, MessageId, MessageMode, RoomId, Timestamp};
    use crate::pow::{ProfileWork, Work};
    use crate::presence::Attendance;
    use crate::room::{RoomName, Topic};
    use crate::room_link::{BucketSum, Held};

    const T: Timestamp = Timestamp(1_800_000_000_000);

    /// The `seq`-th operation of a room, by `identity(1)`.
    fn public_op(seq: u64) -> SignedPublicOp {
        SignedPublicOp::sign(
            &identity(1),
            PublicOp {
                room: ListingId([7; 32]),
                seq,
                prev: [seq as u8; 32],
                op: RoomOp::Topic(Topic::parse("green and black").unwrap()),
                author: identity(1).public(),
                at: T,
            },
        )
    }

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

    /// A message of `text`, signed by `identity(n)`; its work not solved.
    fn public_message(n: u8, text: &str) -> PublicMessage {
        let msg = SignedMessage::sign(
            &identity(n),
            RoomId([4; 32]),
            T,
            MessageMode::default(),
            Body::Text(text.to_owned()),
        )
        .unwrap();
        PublicMessage {
            msg,
            work: Work::from_bytes(&[n; 24]),
        }
    }

    fn public_item(n: u8, text: &str) -> PublicItem {
        PublicItem {
            message: public_message(n, text),
            profile_work: ProfileWork::from_bytes(&[n.wrapping_add(1); 24]),
        }
    }

    fn attendance(n: u8) -> SignedAttendance {
        SignedAttendance::sign(
            &identity(n),
            Attendance {
                room: ListingId([n; 32]),
                by: identity(n).public(),
                nick: Nick::parse("sam").unwrap(),
                address: onion(n),
                contact_key: XWingPublic([n; XWING_PUBLIC_LEN]),
                profile_work: ProfileWork::from_bytes(&[n; 24]),
                at: T,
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
                msg: Box::new(public_message(6, &"é".repeat(MAX_TEXT_BYTES / 2))),
            },
            PublicBody::Attendance(Box::new(attendance(7))),
            PublicBody::Presence(presence),
            PublicBody::Ops(vec![public_op(1), public_op(2), public_op(3)]),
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
            PublicBody::Items(vec![public_item(14, "hello")]),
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
    fn a_catch_up_item_carries_the_profile_work_of_its_author() {
        let body = PublicBody::Items(vec![public_item(3, "hello")]);
        let frame = encode_body(&body).unwrap();
        let Ok(PublicBody::Items(items)) = decode_body(&frame) else {
            panic!("items not read back");
        };
        assert_eq!(items[0].profile_work, ProfileWork::from_bytes(&[4; 24]));
        // Without its whole work, or with a byte more, an item is not read.
        assert_eq!(
            decode_body(&frame[..frame.len() - 1]),
            Err(WireError::Malformed)
        );
        let mut longer = frame.clone();
        longer.push(0);
        assert_eq!(decode_body(&longer), Err(WireError::TrailingBytes));
    }

    #[test]
    fn an_oversized_public_frame_is_refused() {
        // A frame over the bound is refused before it is parsed.
        let mut frame = encode_body(&PublicBody::PeersWanted).unwrap();
        frame.resize(MAX_PUBLIC_FRAME_BYTES + 1, 0);
        assert_eq!(decode_body(&frame), Err(WireError::TooLarge));
        // A body that would encode larger is never written.
        let big = PublicBody::Items(vec![public_item(1, &"a".repeat(MAX_TEXT_BYTES)); 4]);
        assert_eq!(encode_body(&big), Err(WireError::TooLarge));

        // Each part has its bound, written or read.
        let over = [
            PublicBody::Request(SealedRequest(vec![0; MAX_SEALED_REQUEST_BYTES + 1])),
            PublicBody::Peers(vec![onion(1); MAX_PEERS + 1]),
            PublicBody::Live {
                key: key(1),
                msg: {
                    let mut msg = Box::new(public_message(1, "a"));
                    msg.msg.message.body = Body::Text("a".repeat(MAX_TEXT_BYTES + 1));
                    msg
                },
            },
            // Beacons are bounded by the frame first: 12 at most fit in one.
            PublicBody::Listings(vec![listing(1); MAX_PUBLIC_BATCH + 1]),
            PublicBody::Ops(vec![public_op(1); MAX_PUBLIC_BATCH + 1]),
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

    #[test]
    fn a_public_op_round_trips_and_verifies() {
        let signed = public_op(3);
        assert_eq!(signed.version, PROTOCOL_VERSION);
        assert_eq!(signed.verify(), Ok(()));
        let bytes = signed.encode();
        assert!(bytes.len() <= MAX_PUBLIC_OP_BYTES);
        assert_eq!(SignedPublicOp::decode(&bytes), Ok(signed.clone()));
        // Each field is signed and hashed, the version and the date included.
        let changes: [fn(&mut SignedPublicOp); 6] = [
            |s| s.op.seq += 1,
            |s| s.op.prev[0] ^= 1,
            |s| s.op.room.0[0] ^= 1,
            |s| s.op.at = Timestamp(s.op.at.0 + 1),
            |s| s.op.author = identity(2).public(),
            |s| s.op.op = RoomOp::Kick(identity(3).public()),
        ];
        for change in changes {
            let mut changed = signed.clone();
            change(&mut changed);
            assert_eq!(changed.verify(), Err(PublicOpError::BadSignature));
            assert_ne!(changed.hash(), signed.hash());
        }
        let mut old = signed.clone();
        old.version = 3;
        assert_eq!(old.verify(), Err(PublicOpError::UnsupportedVersion(3)));
        // The hash is of the signed content, not of the signature.
        let mut resigned = signed.clone();
        resigned.signature = [0; 64];
        assert_eq!(resigned.hash(), signed.hash());
        // Its own domain: a listing's signature over the same bytes is not one.
        let other = identity(1).sign(crate::listing::LISTING_DOMAIN, &signed.signing_bytes());
        let forged = SignedPublicOp {
            signature: other,
            ..signed
        };
        assert_eq!(forged.verify(), Err(PublicOpError::BadSignature));
    }

    #[test]
    fn a_public_op_decodes_strictly() {
        let signed = public_op(1);
        let bytes = signed.encode();
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            SignedPublicOp::decode(&longer),
            Err(WireError::TrailingBytes)
        );
        assert_eq!(
            SignedPublicOp::decode(&bytes[..bytes.len() - 1]),
            Err(WireError::Malformed)
        );
        let mut old = signed.clone();
        old.version = 3;
        assert_eq!(
            SignedPublicOp::decode(&old.encode()),
            Err(WireError::UnsupportedVersion(3))
        );
        assert_eq!(
            SignedPublicOp::decode(&[4; MAX_PUBLIC_OP_BYTES + 1]),
            Err(WireError::TooLarge)
        );
        // Neither the genesis's seq, nor a mute that ends past 12 h after its
        // date, even signed.
        let mut genesis = signed.op.clone();
        genesis.seq = 0;
        let mut long = signed.op.clone();
        long.op = RoomOp::Mute {
            who: identity(4).public(),
            until: Timestamp(mute_until(T).0 + 1),
        };
        for op in [genesis, long] {
            let bad = SignedPublicOp::sign(&identity(1), op);
            assert_eq!(bad.verify(), Err(PublicOpError::Malformed));
            assert_eq!(
                SignedPublicOp::decode(&bad.encode()),
                Err(WireError::Malformed)
            );
            let body = postcard::to_allocvec(&(PROTOCOL_VERSION, PublicBody::Ops(vec![bad])));
            assert_eq!(decode_body(&body.unwrap()), Err(WireError::Malformed));
        }
        let mut mute = signed.op;
        mute.op = RoomOp::Mute {
            who: identity(4).public(),
            until: mute_until(T),
        };
        assert_eq!(SignedPublicOp::sign(&identity(1), mute).verify(), Ok(()));
    }

    #[test]
    fn the_largest_public_op_fits_its_bound() {
        let mut big = public_op(u64::MAX);
        big.op.at = Timestamp(u64::MAX);
        big.op.op = RoomOp::Topic(Topic::parse(&"😀".repeat(200)).unwrap());
        let big = SignedPublicOp::sign(&identity(1), big.op);
        let bytes = big.encode();
        assert!(bytes.len() <= MAX_PUBLIC_OP_BYTES, "{}", bytes.len());
        assert_eq!(SignedPublicOp::decode(&bytes), Ok(big));
    }

    #[test]
    fn a_public_op_never_shows_content_in_debug() {
        let signed = public_op(2);
        let shown = [
            format!("{signed:?}"),
            format!("{:?}", signed.op),
            format!("{:?}", PublicBody::Ops(vec![signed.clone()])),
        ];
        let who = identity(1).public().fingerprint().to_string();
        for text in &shown {
            assert!(!text.contains("green") && !text.contains(&who), "{text}");
            assert!(!text.contains("7, 7"), "{text}");
        }
    }

    #[test]
    fn the_genesis_hash_is_of_the_room_and_its_state() {
        let owner = identity(1).public();
        let state = RoomState::public(RoomName::parse("tea").unwrap(), owner);
        let room = ListingId([7; 32]);
        let hash = genesis_hash(&room, &state);
        assert_ne!(genesis_hash(&ListingId([8; 32]), &state), hash);
        let other = RoomState::public(RoomName::parse("tea").unwrap(), identity(2).public());
        assert_ne!(genesis_hash(&room, &other), hash);
    }

    #[test]
    fn the_genesis_hash_does_not_move_with_the_protocol_version() {
        // The bytes hashed are written out here: the length of the domain
        // (u64 LE), the domain, the room, then the state as version 4 encodes
        // it, whatever PROTOCOL_VERSION is.
        let owner = identity(1).public();
        let state = RoomState::public(RoomName::parse("tea").unwrap(), owner);
        let room = ListingId([7; 32]);
        let mut bytes = (PUBLIC_GENESIS_DOMAIN.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(b"akiba/public/genesis/v1");
        bytes.extend_from_slice(&room.0);
        bytes.extend(postcard::to_allocvec(&(4u16, &state)).unwrap());
        let expected: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(genesis_hash(&room, &state), expected);
        // And pinned: a change of this value breaks every room followed.
        // Task 15 added `listed` to the settings, before any release.
        let pinned = "17f060405bb13427df5bcfc0e019458168292c3cebcddd77c9315b0bae0958c6";
        let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, pinned);
    }

    proptest! {
        #[test]
        fn public_op_decode_never_panics(bytes in vec(any::<u8>(), 0..3000)) {
            if let Ok(op) = SignedPublicOp::decode(&bytes) {
                prop_assert_eq!(SignedPublicOp::decode(&op.encode()), Ok(op.clone()));
                prop_assert!(op.op.seq >= 1);
                let _ = op.verify();
                let _ = op.hash();
            }
        }

        #[test]
        fn a_public_op_with_changed_bytes_never_panics_nor_verifies(
            flips in vec((any::<prop::sample::Index>(), any::<u8>()), 1..6)
        ) {
            let op = public_op(5);
            let mut bytes = op.encode();
            for (at, value) in flips {
                let i = at.index(bytes.len());
                bytes[i] = value;
            }
            if let Ok(changed) = SignedPublicOp::decode(&bytes)
                && changed != op
            {
                prop_assert!(changed.verify().is_err());
            }
        }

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
