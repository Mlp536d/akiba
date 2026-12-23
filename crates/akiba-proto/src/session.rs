//! Frames of a session between two contacts, and what they carry encrypted in
//! the conversation's MLS group. Decoding is strict and bounded.

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::deletion::SignedDeletion;
use crate::identity::PublicIdentity;
use crate::message::{MessageKey, SignedMessage, sig_bytes};
use crate::phrase::MAX_KEY_PACKAGE_BYTES;
use crate::wire::{WireError, peek_version};
use crate::{PROTOCOL_VERSION, SESSION_VERSIONS};

/// Largest `Mls` or `Welcome`.
pub const MAX_MLS_BYTES: usize = 60 * 1024;
pub const MAX_SESSION_FRAME_BYTES: usize = 64 * 1024;
/// Largest encoded [`DmPayload`].
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFrame {
    pub version: u16,
    pub body: SessionBody,
}

impl SessionFrame {
    pub fn new(body: SessionBody) -> SessionFrame {
        SessionFrame {
            version: PROTOCOL_VERSION,
            body,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionBody {
    Hello {
        nonce: [u8; 32],
        identity: PublicIdentity,
    },
    Proof {
        #[serde(with = "sig_bytes")]
        signature: [u8; 64],
    },
    /// An MLS message: a [`DmPayload`] or a commit.
    Mls(Vec<u8>),
    /// The state of the sender's group when the session opens.
    Sync {
        group: [u8; 32],
        epoch: u64,
        last_hash: Option<[u8; 32]>,
        pending: Option<[u8; 32]>,
    },
    /// The sender applied the commit `hash` of `epoch`.
    Ack {
        epoch: u64,
        hash: [u8; 32],
    },
    KeyPackageRequest,
    KeyPackage(Vec<u8>),
    Welcome(Vec<u8>),
    Close,
    /// Asks for a [`SessionBody::Pong`]: a session silent for a while may be dead.
    Ping,
    Pong,
}

impl fmt::Debug for SessionBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionBody::Hello { .. } => f.write_str("Hello(..)"),
            SessionBody::Proof { .. } => f.write_str("Proof(..)"),
            SessionBody::Mls(bytes) => write!(f, "Mls({} bytes)", bytes.len()),
            SessionBody::Sync { epoch, .. } => write!(f, "Sync(epoch {epoch})"),
            SessionBody::Ack { epoch, .. } => write!(f, "Ack(epoch {epoch})"),
            SessionBody::KeyPackageRequest => f.write_str("KeyPackageRequest"),
            SessionBody::KeyPackage(_) => f.write_str("KeyPackage(..)"),
            SessionBody::Welcome(_) => f.write_str("Welcome(..)"),
            SessionBody::Close => f.write_str("Close"),
            SessionBody::Ping => f.write_str("Ping"),
            SessionBody::Pong => f.write_str("Pong"),
        }
    }
}

pub fn encode_frame(frame: &SessionFrame) -> Vec<u8> {
    postcard::to_allocvec(frame).expect("frame encoding cannot fail")
}

/// The version is checked before the rest is parsed.
pub fn decode_frame(bytes: &[u8]) -> Result<SessionFrame, WireError> {
    if bytes.len() > MAX_SESSION_FRAME_BYTES {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !SESSION_VERSIONS.contains(&version) {
        return Err(WireError::UnsupportedVersion(version));
    }
    let frame: SessionFrame = decode_exact(bytes)?;
    let (len, max) = match &frame.body {
        SessionBody::Mls(bytes) | SessionBody::Welcome(bytes) => (bytes.len(), MAX_MLS_BYTES),
        SessionBody::KeyPackage(bytes) => (bytes.len(), MAX_KEY_PACKAGE_BYTES),
        _ => (0, 0),
    };
    if len > max {
        return Err(WireError::TooLarge);
    }
    Ok(frame)
}

/// The identity a `Hello` of another version claims, read with the layout of this one
/// (version 1 had the same), only to say who must update. Proves nothing.
pub fn claimed_identity(bytes: &[u8]) -> Option<PublicIdentity> {
    if bytes.len() > MAX_SESSION_FRAME_BYTES {
        return None;
    }
    match decode_exact::<SessionFrame>(bytes).ok()?.body {
        SessionBody::Hello { identity, .. } => Some(identity),
        _ => None,
    }
}

// Kept unboxed: one is built and consumed at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DmPayload {
    Message(SignedMessage),
    /// The message with this key is stored on the other side.
    Delivered(MessageKey),
    /// The ephemeral message with this key was not stored, and will not be.
    /// `clock`: it is dated too far ahead of the clock of the other side.
    Refused {
        key: MessageKey,
        clock: bool,
    },
    /// No space is left on the other side for this permanent message of the sender,
    /// or for this deletion of one: it waits for the next session.
    Full(MessageKey),
    /// A deletion of one of the sender's own permanent messages.
    Delete(SignedDeletion),
    /// The deletion of this message is applied on the other side.
    Deleted(MessageKey),
}

/// The buffer holds the text in clear: full capacity at once, wiped on drop.
pub fn encode_payload(payload: &DmPayload) -> Zeroizing<Vec<u8>> {
    let buffer = Vec::with_capacity(MAX_PAYLOAD_BYTES);
    Zeroizing::new(postcard::to_extend(payload, buffer).expect("payload encoding cannot fail"))
}

/// Does not check the signature: see `SignedMessage::verify`.
pub fn decode_payload(bytes: &[u8]) -> Result<DmPayload, WireError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(WireError::TooLarge);
    }
    decode_exact(bytes)
}

fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WireError> {
    let (value, rest) = postcard::take_from_bytes(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}
