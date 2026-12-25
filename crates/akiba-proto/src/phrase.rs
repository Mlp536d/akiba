//! Messages of the passphrase exchange that turns two people into contacts, and
//! the frames that carry them. Decoding is strict and bounded; nothing here is
//! authenticated yet (see `akiba-core`, `framing` and `handshake`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identity::{Nick, PublicIdentity};
use crate::message::RoomId;
use crate::room::RoomName;
use crate::wire::{WireError, peek_version};

pub const MAX_KEY_PACKAGE_BYTES: usize = 16 * 1024;
pub const MAX_WELCOME_BYTES: usize = 60 * 1024;
pub const MAX_SEALED_BYTES: usize = 60 * 1024;
/// Largest encoded [`PhraseMsg`].
pub const MAX_MSG_BYTES: usize = 64 * 1024;
/// A message and its 16-byte authentication tag.
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_MSG_BYTES + 16;
/// Largest encoded [`PhraseFrame`]: version, sequence number, nonce, length and ciphertext.
pub const MAX_FRAME_BYTES: usize = MAX_MSG_BYTES + 64;

/// Why an exchange stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbortReason {
    /// One of the two people saw different codes.
    CodeMismatch,
    Cancelled,
    Expired,
    Used,
    /// The other side did not follow the protocol.
    Invalid,
}

/// The room a room phrase also brings into: its id, which the invitation that
/// follows must name, and its name, which both people see.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhraseRoom {
    pub id: RoomId,
    pub name: RoomName,
}

/// Neither the id nor the name.
impl fmt::Debug for PhraseRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhraseRoom(..)")
    }
}

/// One step of the exchange, between the issuer of the phrase and the joiner.
// Kept unboxed: four messages in an exchange, each built and read once.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhraseMsg {
    /// Joiner: binds what `Reveal` will contain, before seeing the issuer's nonce.
    Hello {
        commitment: [u8; 32],
    },
    /// Issuer. `room`: the phrase also brings into this room, as both people
    /// see before they confirm.
    Offer {
        issuer: PublicIdentity,
        nick: Nick,
        nonce: [u8; 32],
        room: Option<PhraseRoom>,
    },
    /// Joiner.
    Reveal {
        nonce: [u8; 32],
        key_package: Vec<u8>,
        nick: Nick,
    },
    /// Issuer, once the person confirmed the code.
    Welcome {
        welcome: Vec<u8>,
    },
    /// Both: a [`ContactCard`] encrypted in the new MLS group.
    Sealed {
        mls: Vec<u8>,
    },
    /// Both: the person confirmed the code.
    Confirmed,
    Abort {
        reason: AbortReason,
    },
}

impl fmt::Debug for PhraseMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PhraseMsg::Hello { .. } => "Hello(..)",
            PhraseMsg::Offer { .. } => "Offer(..)",
            PhraseMsg::Reveal { .. } => "Reveal(..)",
            PhraseMsg::Welcome { .. } => "Welcome(..)",
            PhraseMsg::Sealed { .. } => "Sealed(..)",
            PhraseMsg::Confirmed => "Confirmed",
            PhraseMsg::Abort { reason } => return write!(f, "Abort({reason:?})"),
        })
    }
}

pub fn encode_msg(msg: &PhraseMsg) -> Vec<u8> {
    postcard::to_allocvec(msg).expect("message encoding cannot fail")
}

pub fn decode_msg(bytes: &[u8]) -> Result<PhraseMsg, WireError> {
    if bytes.len() > MAX_MSG_BYTES {
        return Err(WireError::TooLarge);
    }
    let msg: PhraseMsg = decode_exact(bytes)?;
    let (len, max) = match &msg {
        PhraseMsg::Reveal { key_package, .. } => (key_package.len(), MAX_KEY_PACKAGE_BYTES),
        PhraseMsg::Welcome { welcome } => (welcome.len(), MAX_WELCOME_BYTES),
        PhraseMsg::Sealed { mls } => (mls.len(), MAX_SEALED_BYTES),
        _ => (0, 0),
    };
    if len > max {
        return Err(WireError::TooLarge);
    }
    Ok(msg)
}

/// An encrypted [`PhraseMsg`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhraseFrame {
    pub version: u16,
    pub seq: u32,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for PhraseFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PhraseFrame(seq {}, {} bytes)",
            self.seq,
            self.ciphertext.len()
        )
    }
}

pub fn encode_frame(frame: &PhraseFrame) -> Vec<u8> {
    postcard::to_allocvec(frame).expect("frame encoding cannot fail")
}

/// The version is checked before the rest is parsed.
pub fn decode_frame(bytes: &[u8]) -> Result<PhraseFrame, WireError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !crate::SESSION_VERSIONS.contains(&version) {
        return Err(WireError::UnsupportedVersion(version));
    }
    let frame: PhraseFrame = decode_exact(bytes)?;
    if frame.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(WireError::TooLarge);
    }
    Ok(frame)
}

fn decode_exact<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, WireError> {
    let (value, rest) = postcard::take_from_bytes(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

/// How to reach a new contact: the address of its private service, and the
/// public key it will use to reach ours. Nothing in it is checked here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContactCard {
    pub onion: [u8; 32],
    pub client_key: [u8; 32],
}

impl ContactCard {
    pub const LEN: usize = 64;

    pub fn to_bytes(&self) -> [u8; ContactCard::LEN] {
        let mut out = [0; ContactCard::LEN];
        out[..32].copy_from_slice(&self.onion);
        out[32..].copy_from_slice(&self.client_key);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<ContactCard> {
        let (onion, client_key) = bytes.split_at_checked(32)?;
        Some(ContactCard {
            onion: onion.try_into().ok()?,
            client_key: client_key.try_into().ok()?,
        })
    }
}

impl fmt::Debug for ContactCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactCard(..)")
    }
}
