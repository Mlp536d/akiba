//! Author-signed messages.

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::PROTOCOL_VERSION;
use crate::identity::{Identity, PublicIdentity};

const MESSAGE_DOMAIN: &[u8] = b"akiba/msg/v1";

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    pub fn random() -> MessageId {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).expect("system randomness unavailable");
        MessageId(id)
    }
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
    /// SHA-256 of the postcard-encoded body.
    fn signing_bytes(&self) -> Vec<u8> {
        let body_bytes = postcard::to_allocvec(&self.body).expect("body encoding cannot fail");
        let body_hash: [u8; 32] = Sha256::digest(&body_bytes).into();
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

    /// Checks, in order: version, text size, signature.
    pub fn verify(&self) -> Result<(), MessageError> {
        let m = &self.message;
        if m.version != PROTOCOL_VERSION {
            return Err(MessageError::UnsupportedVersion(m.version));
        }
        m.check_text_size()?;
        m.author
            .verify(MESSAGE_DOMAIN, &m.signing_bytes(), &self.signature)
            .map_err(|_| MessageError::BadSignature)
    }
}

/// Serde support for a fixed 64-byte array (no length prefix on the wire).
mod sig_bytes {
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
