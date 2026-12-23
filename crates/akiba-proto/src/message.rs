//! Author-signed messages.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::{Identity, PublicIdentity};
use crate::{PROTOCOL_VERSION, SUPPORTED_VERSIONS};

const MESSAGE_DOMAIN: &[u8] = b"akiba/msg/v1";
const DIRECT_ROOM_DOMAIN: &[u8] = b"akiba/dm/v1";
const PRIVATE_ROOM_DOMAIN: &[u8] = b"akiba/room/v1";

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageMode {
    #[default]
    Ephemeral,
    Permanent,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
            self.mode,
            body_hash,
        ))
        .expect("tuple encoding cannot fail")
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

    pub fn key(&self) -> MessageKey {
        MessageKey {
            author: self.message.author,
            id: self.message.id,
        }
    }

    /// Checks, in order: version, text size, signature.
    pub fn verify(&self) -> Result<(), MessageError> {
        let m = &self.message;
        if !SUPPORTED_VERSIONS.contains(&m.version) {
            return Err(MessageError::UnsupportedVersion(m.version));
        }
        m.check_text_size()?;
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
}
