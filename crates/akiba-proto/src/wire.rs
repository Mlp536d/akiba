//! Strict, bounded binary encoding of signed messages.

use crate::message::SignedMessage;

/// Largest accepted envelope, in bytes.
pub const MAX_ENVELOPE_BYTES: usize = 8192;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    #[error("envelope is larger than 8192 bytes")]
    TooLarge,
    #[error("malformed message")]
    Malformed,
    #[error("trailing bytes after message")]
    TrailingBytes,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
}

/// The returned buffer contains the message text; callers keeping it long-term should wipe it.
pub fn encode(message: &SignedMessage) -> Vec<u8> {
    postcard::to_allocvec(message).expect("message encoding cannot fail")
}

/// Parses an envelope. Does not check the signature: see `SignedMessage::verify`.
pub fn decode(bytes: &[u8]) -> Result<SignedMessage, WireError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(WireError::TooLarge);
    }
    let (message, rest) =
        postcard::take_from_bytes::<SignedMessage>(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    if message.message.version != crate::PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(message.message.version));
    }
    Ok(message)
}
