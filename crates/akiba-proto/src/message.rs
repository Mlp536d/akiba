//! Author-signed messages.

use std::fmt;
use std::time::Duration;

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::{Identity, PublicIdentity};
use crate::listing::ListingId;
use crate::{PROTOCOL_VERSION, SUPPORTED_VERSIONS};

const MESSAGE_DOMAIN: &[u8] = b"akiba/msg/v1";
const DIRECT_ROOM_DOMAIN: &[u8] = b"akiba/dm/v1";
const PRIVATE_ROOM_DOMAIN: &[u8] = b"akiba/room/v1";
const PUBLIC_ROOM_DOMAIN: &[u8] = b"akiba/public/v1";
const LISTED_ROOM_DOMAIN: &[u8] = b"akiba/listed/v1";

/// Maximum text size of a message, in UTF-8 bytes.
pub const MAX_TEXT_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MessageError {
    #[error("message text is larger than 4096 bytes")]
    BodyTooLarge,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("bad signature")]
    BadSignature,
}

/// Milliseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoomId(pub [u8; 32]);

impl RoomId {
    /// Room of the private conversation between two contacts: the same on both sides.
    /// SHA-256("akiba/dm/v1" || smaller key || larger key), keys compared as bytes.
    pub fn direct(a: &PublicIdentity, b: &PublicIdentity) -> RoomId {
        let (a, b) = (a.to_bytes(), b.to_bytes());
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        let mut hasher = Sha256::new();
        hasher.update(DIRECT_ROOM_DOMAIN);
        hasher.update(low);
        hasher.update(high);
        RoomId(hasher.finalize().into())
    }

    /// Room of a private room: SHA-256("akiba/room/v1" || MLS group id). Its own
    /// domain, so it never takes the id of a conversation.
    pub fn private(group_id: &[u8; 32]) -> RoomId {
        let mut hasher = Sha256::new();
        hasher.update(PRIVATE_ROOM_DOMAIN);
        hasher.update(group_id);
        RoomId(hasher.finalize().into())
    }

    /// Room of a public room: SHA-256("akiba/public/v1" || listing id).
    pub fn public(listing: &ListingId) -> RoomId {
        let mut hasher = Sha256::new();
        hasher.update(PUBLIC_ROOM_DOMAIN);
        hasher.update(listing.0);
        RoomId(hasher.finalize().into())
    }

    /// What a knock's KeyPackage is bound to: the listing of a listed private
    /// room, SHA-256("akiba/listed/v1" || listing id). The knocker does not
    /// know the room's group; the room whose state carries this listing takes
    /// it, no other room does.
    pub fn listed(listing: &ListingId) -> RoomId {
        let mut hasher = Sha256::new();
        hasher.update(LISTED_ROOM_DOMAIN);
        hasher.update(listing.0);
        RoomId(hasher.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    pub fn random() -> MessageId {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).expect("system randomness unavailable");
        MessageId(id)
    }
}

/// Deduplication key of a message: two messages with the same key and different
/// content are an equivocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageKey {
    pub author: PublicIdentity,
    pub id: MessageId,
}

/// How long an ephemeral message lives, from its sending date (ADR 0016,
/// section 3). Chosen by its author and signed with the message, so no relay
/// can make it longer. Ordered from the shortest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lifetime {
    H1,
    H4,
    H8,
    H12,
    H24,
}

impl Lifetime {
    /// The lifetime of a message whose author did not choose another, and of
    /// every ephemeral message of versions 1 to 3.
    pub const DEFAULT: Lifetime = Lifetime::H12;
    /// The longest lifetime, and the default limit of a room.
    pub const MAX: Lifetime = Lifetime::H24;

    const fn hours(self) -> u64 {
        match self {
            Lifetime::H1 => 1,
            Lifetime::H4 => 4,
            Lifetime::H8 => 8,
            Lifetime::H12 => 12,
            Lifetime::H24 => 24,
        }
    }

    pub const fn duration(self) -> Duration {
        Duration::from_secs(self.hours() * 3600)
    }

    const fn millis(self) -> u64 {
        self.hours() * 3_600_000
    }

    /// `"1h"`, `"4h"`, `"8h"`, `"12h"` or `"24h"`, exactly.
    pub fn parse(name: &str) -> Option<Lifetime> {
        match name {
            "1h" => Some(Lifetime::H1),
            "4h" => Some(Lifetime::H4),
            "8h" => Some(Lifetime::H8),
            "12h" => Some(Lifetime::H12),
            "24h" => Some(Lifetime::H24),
            _ => None,
        }
    }
}

/// Encoded as a tag (`Ephemeral` 0, `Permanent` 1), then from version 4 the
/// lifetime of an ephemeral message (see [`AuthoredMessage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageMode {
    Ephemeral(Lifetime),
    Permanent,
}

impl Default for MessageMode {
    fn default() -> MessageMode {
        MessageMode::Ephemeral(Lifetime::DEFAULT)
    }
}

impl MessageMode {
    pub fn is_ephemeral(self) -> bool {
        matches!(self, MessageMode::Ephemeral(_))
    }

    /// The lifetime of an ephemeral message; `None` for a permanent one.
    pub fn lifetime(self) -> Option<Lifetime> {
        match self {
            MessageMode::Ephemeral(lifetime) => Some(lifetime),
            MessageMode::Permanent => None,
        }
    }
}

/// `mode` with its lifetime brought down to `max`, the limit of a room. Each
/// node applies it to what it receives, for its own expiry only: the signed
/// message, and what is relayed, stay as the author wrote them.
pub fn clamp(mode: MessageMode, max: Lifetime) -> MessageMode {
    match mode {
        MessageMode::Ephemeral(lifetime) => MessageMode::Ephemeral(lifetime.min(max)),
        MessageMode::Permanent => MessageMode::Permanent,
    }
}

/// The first version whose messages carry their lifetime.
const LIFETIME_VERSION: u16 = 4;

/// The mode as versions 1 to 3 encoded it: the tag alone.
#[derive(Serialize, Deserialize)]
enum LegacyMode {
    Ephemeral,
    Permanent,
}

/// The mode of a message of `version`, encoded as that version does.
struct VersionedMode(u16, MessageMode);

impl Serialize for VersionedMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            VersionedMode(version, mode) if *version >= LIFETIME_VERSION => {
                mode.serialize(serializer)
            }
            VersionedMode(_, MessageMode::Ephemeral(_)) => {
                LegacyMode::Ephemeral.serialize(serializer)
            }
            VersionedMode(_, MessageMode::Permanent) => LegacyMode::Permanent.serialize(serializer),
        }
    }
}

/// Message content. Wiped on drop; `Debug` never shows the text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum Body {
    Text(String),
    Action(String),
}

impl Body {
    fn text_len(&self) -> usize {
        match self {
            Body::Text(s) | Body::Action(s) => s.len(),
        }
    }

    /// Bytes of the text.
    pub fn text_bytes(&self) -> usize {
        self.text_len()
    }

    /// Characters (code points) of the text: what a public room bounds.
    pub fn char_count(&self) -> usize {
        match self {
            Body::Text(s) | Body::Action(s) => s.chars().count(),
        }
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Body::Text(s) => write!(f, "Text({} bytes)", s.len()),
            Body::Action(s) => write!(f, "Action({} bytes)", s.len()),
        }
    }
}

/// Postcard flavor that feeds the encoding straight into SHA-256, so no
/// buffer holding the message text is ever allocated (and left unwiped).
struct HashFlavor(Sha256);

impl postcard::ser_flavors::Flavor for HashFlavor {
    type Output = [u8; 32];

    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.0.update([data]);
        Ok(())
    }

    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.0.update(data);
        Ok(())
    }

    fn finalize(self) -> postcard::Result<[u8; 32]> {
        Ok(self.0.finalize().into())
    }
}

/// SHA-256 of the postcard encoding of `body`, computed without an
/// intermediate copy of the text.
fn body_hash(body: &Body) -> [u8; 32] {
    postcard::serialize_with_flavor(body, HashFlavor(Sha256::new())).expect("hashing cannot fail")
}

/// A message as its author signed it. Encoded as its fields in order, with the
/// mode as its version has it: versions 1 to 3 have no lifetime, and read as
/// [`Lifetime::DEFAULT`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoredMessage {
    pub version: u16,
    pub room: RoomId,
    pub id: MessageId,
    pub author: PublicIdentity,
    pub sent_at: Timestamp,
    pub mode: MessageMode,
    pub body: Body,
}

impl AuthoredMessage {
    /// Canonical bytes to sign: postcard of the header fields plus the
    /// SHA-256 of the postcard-encoded body. Fixed by `tests/vectors.rs`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let body_hash = body_hash(&self.body);
        postcard::to_allocvec(&(
            self.version,
            self.room,
            self.id,
            self.author.to_bytes(),
            self.sent_at,
            VersionedMode(self.version, self.mode),
            body_hash,
        ))
        .expect("tuple encoding cannot fail")
    }

    /// Before version 4 the lifetime is not signed: only the one those
    /// versions give is the author's.
    fn check_lifetime(&self) -> Result<(), MessageError> {
        let unsigned = self.version < LIFETIME_VERSION
            && self
                .mode
                .lifetime()
                .is_some_and(|lifetime| lifetime != Lifetime::DEFAULT);
        if unsigned {
            return Err(MessageError::BadSignature);
        }
        Ok(())
    }

    /// SHA-256 of `signing_bytes`: identifies the signed content, never the raw envelope.
    pub fn content_hash(&self) -> [u8; 32] {
        Sha256::digest(self.signing_bytes()).into()
    }

    fn check_text_size(&self) -> Result<(), MessageError> {
        if self.body.text_len() > MAX_TEXT_BYTES {
            return Err(MessageError::BodyTooLarge);
        }
        Ok(())
    }
}

impl Serialize for AuthoredMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(7)?;
        t.serialize_element(&self.version)?;
        t.serialize_element(&self.room)?;
        t.serialize_element(&self.id)?;
        t.serialize_element(&self.author)?;
        t.serialize_element(&self.sent_at)?;
        t.serialize_element(&VersionedMode(self.version, self.mode))?;
        t.serialize_element(&self.body)?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for AuthoredMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<AuthoredMessage, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AuthoredMessage;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a signed message")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<AuthoredMessage, A::Error> {
                fn next<'de, T: Deserialize<'de>, A: SeqAccess<'de>>(
                    seq: &mut A,
                    i: usize,
                ) -> Result<T, A::Error> {
                    seq.next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"7 fields"))
                }
                let version: u16 = next(&mut seq, 0)?;
                let room = next(&mut seq, 1)?;
                let id = next(&mut seq, 2)?;
                let author = next(&mut seq, 3)?;
                let sent_at = next(&mut seq, 4)?;
                let mode = if version >= LIFETIME_VERSION {
                    next(&mut seq, 5)?
                } else {
                    match next(&mut seq, 5)? {
                        LegacyMode::Ephemeral => MessageMode::Ephemeral(Lifetime::DEFAULT),
                        LegacyMode::Permanent => MessageMode::Permanent,
                    }
                };
                let body = next(&mut seq, 6)?;
                Ok(AuthoredMessage {
                    version,
                    room,
                    id,
                    author,
                    sent_at,
                    mode,
                    body,
                })
            }
        }
        deserializer.deserialize_tuple(7, V)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMessage {
    pub message: AuthoredMessage,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl SignedMessage {
    pub fn sign(
        author: &Identity,
        room: RoomId,
        sent_at: Timestamp,
        mode: MessageMode,
        body: Body,
    ) -> Result<SignedMessage, MessageError> {
        let message = AuthoredMessage {
            version: PROTOCOL_VERSION,
            room,
            id: MessageId::random(),
            author: author.public(),
            sent_at,
            mode,
            body,
        };
        message.check_text_size()?;
        let signature = author.sign(MESSAGE_DOMAIN, &message.signing_bytes());
        Ok(SignedMessage { message, signature })
    }

    /// When an ephemeral message ends, as its author signed it: its sending
    /// date plus its lifetime. A room's limit can only bring it closer
    /// ([`clamp`]). `None` for a permanent message.
    pub fn expires_at(&self) -> Option<Timestamp> {
        let m = &self.message;
        m.mode
            .lifetime()
            .map(|lifetime| Timestamp(m.sent_at.0.saturating_add(lifetime.millis())))
    }

    pub fn key(&self) -> MessageKey {
        MessageKey {
            author: self.message.author,
            id: self.message.id,
        }
    }

    /// Checks, in order: version, text size, signature (of the lifetime too).
    pub fn verify(&self) -> Result<(), MessageError> {
        let m = &self.message;
        if !SUPPORTED_VERSIONS.contains(&m.version) {
            return Err(MessageError::UnsupportedVersion(m.version));
        }
        m.check_text_size()?;
        m.check_lifetime()?;
        m.author
            .verify(MESSAGE_DOMAIN, &m.signing_bytes(), &self.signature)
            .map_err(|_| MessageError::BadSignature)
    }
}

/// Serde support for a fixed 64-byte array (no length prefix on the wire).
pub(crate) mod sig_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(64)?;
        for b in sig {
            t.serialize_element(b)?;
        }
        t.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; 64], A::Error> {
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        deserializer.deserialize_tuple(64, V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_body_hash_matches_sha256_of_postcard() {
        for body in [
            Body::Text("hello \u{20ac} \u{1f600}".into()),
            Body::Action("waves".into()),
            Body::Text("a".repeat(4096)),
        ] {
            let bytes = postcard::to_allocvec(&body).unwrap();
            let expected: [u8; 32] = Sha256::digest(&bytes).into();
            assert_eq!(body_hash(&body), expected);
        }
    }

    const SENT: Timestamp = Timestamp(1_800_000_000_000);
    const ROOM: RoomId = RoomId([9u8; 32]);
    const HOUR_MS: u64 = 3_600_000;

    fn kenji() -> Identity {
        Identity::from_secret_bytes(&[1u8; 32])
    }

    #[test]
    fn the_lifetime_is_signed() {
        let brief = SignedMessage::sign(
            &kenji(),
            ROOM,
            SENT,
            MessageMode::Ephemeral(Lifetime::H1),
            Body::Text("for an hour".into()),
        )
        .unwrap();
        assert_eq!(brief.message.version, 4);
        assert_eq!(brief.verify(), Ok(()));
        assert_eq!(brief.expires_at(), Some(Timestamp(SENT.0 + HOUR_MS)));

        // Changing H1 to H24 breaks the signature, in memory and on the wire.
        let mut longer = brief.clone();
        longer.message.mode = MessageMode::Ephemeral(Lifetime::H24);
        assert_eq!(longer.verify(), Err(MessageError::BadSignature));
        let read = crate::wire::decode(&crate::wire::encode(&longer)).unwrap();
        assert_eq!(read.message.mode, MessageMode::Ephemeral(Lifetime::H24));
        assert_eq!(read.verify(), Err(MessageError::BadSignature));
        // Nor can it be made permanent.
        let mut kept = brief.clone();
        kept.message.mode = MessageMode::Permanent;
        assert_eq!(kept.verify(), Err(MessageError::BadSignature));
        assert_eq!(kept.expires_at(), None);

        // The lifetime tag on the wire: an unknown one is refused.
        let bytes = crate::wire::encode(&brief);
        let other = crate::wire::encode(&SignedMessage {
            message: AuthoredMessage {
                mode: MessageMode::Ephemeral(Lifetime::H4),
                ..brief.message.clone()
            },
            signature: brief.signature,
        });
        let at = (0..bytes.len()).find(|&i| bytes[i] != other[i]).unwrap();
        assert_eq!((bytes[at - 1], bytes[at], other[at]), (0, 0, 1));
        for tag in [5u8, 0x7f, 0x80] {
            let mut forged = bytes.clone();
            forged[at] = tag;
            assert_eq!(
                crate::wire::decode(&forged),
                Err(crate::wire::WireError::Malformed),
                "tag {tag}"
            );
        }
    }

    #[test]
    fn a_v3_message_reads_as_twelve_hours() {
        let id = MessageId([3u8; 16]);
        let author = kenji().public();
        for (legacy_mode, mode) in [
            (0u8, MessageMode::Ephemeral(Lifetime::H12)),
            (1u8, MessageMode::Permanent),
        ] {
            // A message as version 3 signed and wrote it: the mode alone, no lifetime.
            let body = Body::Text("old news".into());
            let signed_bytes = postcard::to_allocvec(&(
                3u16,
                ROOM,
                id,
                author.to_bytes(),
                SENT,
                legacy_mode,
                body_hash(&body),
            ))
            .unwrap();
            let signature = kenji().sign(MESSAGE_DOMAIN, &signed_bytes);
            let mut bytes =
                postcard::to_allocvec(&(3u16, ROOM, id, author, SENT, legacy_mode, &body)).unwrap();
            bytes.extend(signature);

            let read = crate::wire::decode(&bytes).unwrap();
            assert_eq!(read.message.version, 3);
            assert_eq!(read.message.mode, mode);
            assert_eq!(read.message.signing_bytes(), signed_bytes);
            assert_eq!(read.verify(), Ok(()));
            // Written again as it came: a relay or the journal keeps its bytes.
            assert_eq!(crate::wire::encode(&read), bytes);
            let expiry = mode.lifetime().map(|_| Timestamp(SENT.0 + 12 * HOUR_MS));
            assert_eq!(read.expires_at(), expiry);
        }

        // Version 3 signed no lifetime: none other than 12 h can be claimed.
        let body = Body::Text("old news".into());
        let mut message = AuthoredMessage {
            version: 3,
            room: ROOM,
            id,
            author,
            sent_at: SENT,
            mode: MessageMode::Ephemeral(Lifetime::H12),
            body,
        };
        let signature = kenji().sign(MESSAGE_DOMAIN, &message.signing_bytes());
        message.mode = MessageMode::Ephemeral(Lifetime::H24);
        let claimed = SignedMessage { message, signature };
        assert_eq!(claimed.verify(), Err(MessageError::BadSignature));
    }

    #[test]
    fn a_lifetime_is_parsed_from_its_name_and_clamped() {
        let all = [
            ("1h", Lifetime::H1, 1),
            ("4h", Lifetime::H4, 4),
            ("8h", Lifetime::H8, 8),
            ("12h", Lifetime::H12, 12),
            ("24h", Lifetime::H24, 24),
        ];
        for (name, lifetime, hours) in all {
            assert_eq!(Lifetime::parse(name), Some(lifetime));
            assert_eq!(
                lifetime.duration(),
                std::time::Duration::from_secs(hours * 3600)
            );
        }
        for name in ["", "2h", "12", "12H", " 1h", "1h ", "48h", "permanent"] {
            assert_eq!(Lifetime::parse(name), None, "{name:?}");
        }
        assert_eq!(Lifetime::DEFAULT, Lifetime::H12);
        assert_eq!(
            MessageMode::default(),
            MessageMode::Ephemeral(Lifetime::H12)
        );
        let day = MessageMode::Ephemeral(Lifetime::H24);
        let hour = MessageMode::Ephemeral(Lifetime::H1);
        assert_eq!(
            clamp(day, Lifetime::H4),
            MessageMode::Ephemeral(Lifetime::H4)
        );
        assert_eq!(clamp(hour, Lifetime::H4), hour);
        assert_eq!(
            clamp(MessageMode::Permanent, Lifetime::H4),
            MessageMode::Permanent
        );
    }
}
