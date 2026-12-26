//! Frames of a link between two members of a private room. The two openings are
//! sent in clear; everything after them is encrypted by the link's own keys, one
//! [`RoomBody`] per frame, or in [`Parts`] when it is larger. Decoding is strict
//! and bounded; signatures, certs and messages are checked by their readers.

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::chain::{CommitCert, LeaveNote};
use crate::deletion::SignedDeletion;
use crate::identity::PublicIdentity;
use crate::message::{Lifetime, MessageKey, MessageMode, SignedMessage, Timestamp, sig_bytes};
use crate::presence::SignedPresence;
use crate::room::RoomState;
use crate::wire::{WireError, peek_version};
use crate::{PROTOCOL_VERSION, SESSION_VERSIONS};

/// Largest encoded opening: a version, a nonce, an identity and a KEM key or a
/// sealed secret.
pub const MAX_OPENING_BYTES: usize = 2048;
/// Largest body in one frame, before encryption.
pub const MAX_ROOM_FRAME_BYTES: usize = 64 * 1024;
/// Largest commit or GroupInfo.
pub const MAX_BULK_BYTES: usize = 512 * 1024;
/// Largest body sent in parts: a bulk payload and what surrounds it.
pub const MAX_JOINED_BYTES: usize = MAX_BULK_BYTES + 1024;
/// Largest piece of a body sent in parts.
pub const PART_BYTES: usize = 60 * 1024;
const MAX_PARTS: usize = MAX_JOINED_BYTES.div_ceil(PART_BYTES);

/// Largest encrypted MLS message in [`RoomBody::Live`].
pub const MAX_LIVE_BYTES: usize = 32 * 1024;
/// Largest departure proposal.
pub const MAX_LEAVE_BYTES: usize = 16 * 1024;
pub const MAX_CERTS: usize = 1024;
pub const MAX_STATES: usize = 256;
/// Messages stored, asked for or sent at once.
pub const MAX_BATCH: usize = 100;
pub const MAX_KEYS: usize = 4096;
pub const MAX_BUCKETS: usize = 4096;

/// The two frames that open a link, before its keys exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoomOpening {
    /// The caller, with a one-time X-Wing key.
    Hello {
        nonce: [u8; 32],
        identity: PublicIdentity,
        kem: Vec<u8>,
    },
    /// The member called, with the link's secret sealed to that key.
    Offer {
        nonce: [u8; 32],
        identity: PublicIdentity,
        sealed: Vec<u8>,
    },
}

/// A period of a room's messages, by their date: an hour for ephemeral ones, a
/// day for permanent ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Bucket {
    Hour(u64),
    Day(u64),
}

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const DIGEST_DOMAIN: &[u8] = b"akiba/room/digest/v1";

impl Bucket {
    /// The period of a message of `mode` dated `at`.
    pub fn of(mode: MessageMode, at: Timestamp) -> Bucket {
        match mode {
            MessageMode::Ephemeral(_) => Bucket::Hour(at.0 / HOUR_MS),
            MessageMode::Permanent => Bucket::Day(at.0 / DAY_MS),
        }
    }

    /// The mode of the messages counted in it: ephemeral ones of any
    /// lifetime are counted by the hour, so the one given here says nothing.
    pub fn mode(&self) -> MessageMode {
        match self {
            Bucket::Hour(_) => MessageMode::Ephemeral(Lifetime::DEFAULT),
            Bucket::Day(_) => MessageMode::Permanent,
        }
    }

    /// The first instant of the period, and the first after it.
    pub fn span(&self) -> (Timestamp, Timestamp) {
        let (n, len) = match self {
            Bucket::Hour(n) => (*n, HOUR_MS),
            Bucket::Day(n) => (*n, DAY_MS),
        };
        let start = n.saturating_mul(len);
        (Timestamp(start), Timestamp(start.saturating_add(len)))
    }
}

/// What one entry of a digest adds to its sum: SHA-256 of a domain, the key
/// and whether the message was replaced by its deletion.
pub fn entry_hash(key: &MessageKey, deleted: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(key.author.to_bytes());
    hasher.update(key.id.0);
    hasher.update([u8::from(deleted)]);
    hasher.finalize().into()
}

/// How many messages a side has in a period, and the XOR of their
/// [`entry_hash`]es. A deletion keeps the key of its message: the count stays,
/// the sum tells the two apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketSum {
    pub count: u32,
    pub sum: [u8; 32],
}

fn xor(sum: &mut [u8; 32], hash: &[u8; 32]) {
    sum.iter_mut().zip(hash).for_each(|(s, h)| *s ^= h);
}

impl BucketSum {
    pub const EMPTY: BucketSum = BucketSum {
        count: 0,
        sum: [0; 32],
    };

    /// Counts one more entry.
    pub fn add(&mut self, key: &MessageKey, deleted: bool) {
        self.count = self.count.saturating_add(1);
        xor(&mut self.sum, &entry_hash(key, deleted));
    }

    /// The message of `key`, counted, is now its deletion.
    pub fn mark_deleted(&mut self, key: &MessageKey) {
        xor(&mut self.sum, &entry_hash(key, false));
        xor(&mut self.sum, &entry_hash(key, true));
    }
}

/// The periods a side holds, counted for the side it is sent to; and from
/// when the sender itself takes messages, so the other counts and sends
/// nothing older.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomDigest {
    pub ephemeral_from: Timestamp,
    pub permanent_from: Timestamp,
    pub buckets: Vec<(Bucket, BucketSum)>,
}

/// How a side holds a message it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Held {
    Ephemeral,
    Permanent,
    /// Replaced by its deletion, or only the deletion came.
    Deleted,
}

/// One message of a period: its key, its date (for a deletion, that of its
/// message, as the sender knows it) and how the sender holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyEntry {
    pub key: MessageKey,
    pub at: Timestamp,
    pub held: Held,
}

/// What the catch-up of a room carries.
// Kept unboxed: built and consumed a batch at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoomItem {
    Message(SignedMessage),
    Deletion(SignedDeletion),
}

// Kept unboxed: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoomBody {
    /// The sender's last commit.
    Head {
        epoch: u64,
        hash: [u8; 32],
    },
    CertsWanted {
        from: u64,
    },
    Certs(Vec<CommitCert>),
    /// The states where a branch changes them, sent with its certs.
    States(Vec<RoomState>),
    CommitsWanted {
        from: u64,
    },
    Commit {
        cert: CommitCert,
        bytes: Vec<u8>,
    },
    /// The sender applied the commit `hash` of `epoch`.
    Ack {
        epoch: u64,
        hash: [u8; 32],
    },
    /// The sender asks to leave: another member commits it.
    Leave {
        proposal: Vec<u8>,
        note: LeaveNote,
    },
    GroupInfoWanted,
    GroupInfo(Vec<u8>),
    /// A message, encrypted in the room's MLS group by its author, and its
    /// key: a member that has it already does not open it again. Relayed as
    /// it came, so the key is checked against the message once opened.
    Live {
        key: MessageKey,
        bytes: Vec<u8>,
    },
    Stored(Vec<MessageKey>),
    Digest(RoomDigest),
    KeysWanted(Vec<Bucket>),
    Keys(Vec<KeyEntry>),
    ItemsWanted(Vec<MessageKey>),
    Items(Vec<RoomItem>),
    Ping,
    Pong,
    Close,
    /// A piece of a body too large for one frame.
    Part {
        index: u16,
        total: u16,
        bytes: Vec<u8>,
    },
    /// The member called has all the links it takes: call another.
    Busy,
    /// The owner or a moderator is online: relayed like a message, once
    /// checked. From version 4; last, so that the tags of the others do not
    /// move.
    Presence(SignedPresence),
}

/// Never the content: only what kind of body, and how much.
impl fmt::Debug for RoomBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RoomBody::Head { epoch, .. } => write!(f, "Head(epoch {epoch})"),
            RoomBody::CertsWanted { from } => write!(f, "CertsWanted(from {from})"),
            RoomBody::Certs(c) => write!(f, "Certs({})", c.len()),
            RoomBody::States(s) => write!(f, "States({})", s.len()),
            RoomBody::CommitsWanted { from } => write!(f, "CommitsWanted(from {from})"),
            RoomBody::Commit { cert, .. } => write!(f, "Commit(epoch {})", cert.epoch),
            RoomBody::Ack { epoch, .. } => write!(f, "Ack(epoch {epoch})"),
            RoomBody::Leave { .. } => f.write_str("Leave(..)"),
            RoomBody::GroupInfoWanted => f.write_str("GroupInfoWanted"),
            RoomBody::GroupInfo(b) => write!(f, "GroupInfo({} bytes)", b.len()),
            RoomBody::Live { bytes, .. } => write!(f, "Live({} bytes)", bytes.len()),
            RoomBody::Stored(k) => write!(f, "Stored({})", k.len()),
            RoomBody::Digest(d) => write!(f, "Digest({})", d.buckets.len()),
            RoomBody::KeysWanted(b) => write!(f, "KeysWanted({})", b.len()),
            RoomBody::Keys(k) => write!(f, "Keys({})", k.len()),
            RoomBody::ItemsWanted(k) => write!(f, "ItemsWanted({})", k.len()),
            RoomBody::Items(i) => write!(f, "Items({})", i.len()),
            RoomBody::Ping => f.write_str("Ping"),
            RoomBody::Pong => f.write_str("Pong"),
            RoomBody::Close => f.write_str("Close"),
            RoomBody::Part { index, total, .. } => write!(f, "Part({index} of {total})"),
            RoomBody::Busy => f.write_str("Busy"),
            RoomBody::Presence(_) => f.write_str("Presence(..)"),
        }
    }
}

impl RoomBody {
    /// The bounds of each body, the same for what is written and what is read.
    fn is_bounded(&self) -> bool {
        match self {
            RoomBody::Certs(c) => c.len() <= MAX_CERTS && c.iter().all(CommitCert::is_bounded),
            RoomBody::States(s) => s.len() <= MAX_STATES && s.iter().all(RoomState::is_valid),
            RoomBody::Commit { cert, bytes } => cert.is_bounded() && bytes.len() <= MAX_BULK_BYTES,
            RoomBody::Leave { proposal, .. } => proposal.len() <= MAX_LEAVE_BYTES,
            RoomBody::GroupInfo(b) => b.len() <= MAX_BULK_BYTES,
            RoomBody::Live { bytes, .. } => bytes.len() <= MAX_LIVE_BYTES,
            RoomBody::Stored(k) | RoomBody::ItemsWanted(k) => k.len() <= MAX_BATCH,
            RoomBody::Items(i) => i.len() <= MAX_BATCH,
            RoomBody::Keys(k) => k.len() <= MAX_KEYS,
            RoomBody::KeysWanted(b) => b.len() <= MAX_BUCKETS,
            RoomBody::Digest(d) => d.buckets.len() <= MAX_BUCKETS,
            RoomBody::Part {
                index,
                total,
                bytes,
            } => {
                (2..=MAX_PARTS).contains(&usize::from(*total))
                    && index < total
                    && !bytes.is_empty()
                    && bytes.len() <= PART_BYTES
            }
            RoomBody::Head { .. }
            | RoomBody::CertsWanted { .. }
            | RoomBody::CommitsWanted { .. }
            | RoomBody::Ack { .. }
            | RoomBody::GroupInfoWanted
            | RoomBody::Ping
            | RoomBody::Pong
            | RoomBody::Close
            | RoomBody::Busy
            | RoomBody::Presence(_) => true,
        }
    }
}

/// Version, then the value, in a buffer of the exact size: a body can hold
/// message text, so no reallocation leaves a copy behind.
fn encode<T: Serialize>(value: &T) -> Zeroizing<Vec<u8>> {
    let value = (PROTOCOL_VERSION, value);
    let size = postcard::experimental::serialized_size(&value).expect("sizing cannot fail");
    let buffer = Vec::with_capacity(size);
    Zeroizing::new(postcard::to_extend(&value, buffer).expect("room frame encoding cannot fail"))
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
    let ((_, value), rest) =
        postcard::take_from_bytes::<(u16, T)>(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

pub fn encode_opening(opening: &RoomOpening) -> Vec<u8> {
    encode(opening).to_vec()
}

pub fn decode_opening(bytes: &[u8]) -> Result<RoomOpening, WireError> {
    decode(bytes, MAX_OPENING_BYTES)
}

/// The identity an opening of any version claims, unchecked: only to say who
/// must update, once [`decode_opening`] found its version too old.
pub fn claimed_opening_identity(bytes: &[u8]) -> Option<PublicIdentity> {
    if bytes.len() > MAX_OPENING_BYTES {
        return None;
    }
    let ((_, opening), rest) = postcard::take_from_bytes::<(u16, RoomOpening)>(bytes).ok()?;
    if !rest.is_empty() {
        return None;
    }
    match opening {
        RoomOpening::Hello { identity, .. } | RoomOpening::Offer { identity, .. } => Some(identity),
    }
}

/// A side's proof, the first encrypted frame it sends.
pub fn encode_proof(signature: &[u8; 64]) -> Vec<u8> {
    encode(&Signature(*signature)).to_vec()
}

pub fn decode_proof(bytes: &[u8]) -> Result<[u8; 64], WireError> {
    decode::<Signature>(bytes, MAX_OPENING_BYTES).map(|s| s.0)
}

#[derive(Serialize, Deserialize)]
struct Signature(#[serde(with = "sig_bytes")] [u8; 64]);

fn decode_one(bytes: &[u8], max: usize) -> Result<RoomBody, WireError> {
    let body: RoomBody = decode(bytes, max)?;
    if !body.is_bounded() {
        return Err(WireError::Malformed);
    }
    Ok(body)
}

/// The body of one frame; a [`RoomBody::Part`] still has to be put together
/// by [`Parts`].
pub fn decode_body(bytes: &[u8]) -> Result<RoomBody, WireError> {
    decode_one(bytes, MAX_ROOM_FRAME_BYTES)
}

struct Pending {
    total: u16,
    next: u16,
    bytes: Zeroizing<Vec<u8>>,
}

/// Bodies larger than a frame: one at a time on a link, their pieces in order
/// and nothing between them.
#[derive(Default)]
pub struct Parts {
    pending: Option<Pending>,
}

impl Parts {
    /// The plaintext of the frames that carry `body`. Refuses what the other
    /// side would refuse.
    pub fn split(body: &RoomBody) -> Result<Vec<Zeroizing<Vec<u8>>>, WireError> {
        if matches!(body, RoomBody::Part { .. }) || !body.is_bounded() {
            return Err(WireError::Malformed);
        }
        let encoded = encode(body);
        if encoded.len() > MAX_JOINED_BYTES {
            return Err(WireError::TooLarge);
        }
        if encoded.len() <= MAX_ROOM_FRAME_BYTES {
            return Ok(vec![encoded]);
        }
        let total =
            u16::try_from(encoded.len().div_ceil(PART_BYTES)).map_err(|_| WireError::TooLarge)?;
        Ok((0..total)
            .zip(encoded.chunks(PART_BYTES))
            .map(|(index, chunk)| {
                let mut part = RoomBody::Part {
                    index,
                    total,
                    bytes: chunk.to_vec(),
                };
                let frame = encode(&part);
                // The copy of the piece, which can hold message text.
                if let RoomBody::Part { bytes, .. } = &mut part {
                    bytes.zeroize();
                }
                frame
            })
            .collect())
    }

    /// Takes the plaintext of the next frame; the body once it is whole. After
    /// an error the link must be closed.
    pub fn push(&mut self, frame: &[u8]) -> Result<Option<RoomBody>, WireError> {
        // Dropped by any error below. The bounds of a part keep the whole within
        // `MAX_PARTS * PART_BYTES`; the body's own bound is checked once whole.
        let pending = self.pending.take();
        let (index, total, bytes) = match decode_body(frame)? {
            RoomBody::Part {
                index,
                total,
                bytes,
            } => (index, total, Zeroizing::new(bytes)),
            body if pending.is_none() => return Ok(Some(body)),
            _ => return Err(WireError::Malformed),
        };
        let mut pending = match pending {
            Some(pending) if pending.total == total => pending,
            None => {
                let size = (usize::from(total) * bytes.len()).min(MAX_JOINED_BYTES);
                Pending {
                    total,
                    next: 0,
                    bytes: Zeroizing::new(Vec::with_capacity(size)),
                }
            }
            Some(_) => return Err(WireError::Malformed),
        };
        if index != pending.next {
            return Err(WireError::Malformed);
        }
        pending.bytes.extend_from_slice(&bytes);
        pending.next += 1;
        if pending.next < total {
            self.pending = Some(pending);
            return Ok(None);
        }
        match decode_one(&pending.bytes, MAX_JOINED_BYTES)? {
            RoomBody::Part { .. } => Err(WireError::Malformed),
            body => Ok(Some(body)),
        }
    }
}

impl fmt::Debug for Parts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pending {
            Some(p) => write!(f, "Parts({} of {})", p.next, p.total),
            None => f.write_str("Parts(none)"),
        }
    }
}
