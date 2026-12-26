//! Strict, bounded binary encoding of signed messages.

use crate::message::SignedMessage;

/// Largest accepted envelope, in bytes.
pub const MAX_ENVELOPE_BYTES: usize = 8192;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum WireError {
    #[error("message is larger than its limit")]
    TooLarge,
    #[error("malformed message")]
    Malformed,
    #[error("trailing bytes after message")]
    TrailingBytes,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
}

/// Serializes into a buffer pre-sized to `MAX_ENVELOPE_BYTES`, so no
/// reallocation happens for any message accepted by `sign`/`verify`: no freed
/// block holding an unwiped copy of the text is left behind. The returned
/// buffer contains the message text; callers keeping it long-term should wipe it.
pub fn encode(message: &SignedMessage) -> Vec<u8> {
    postcard::to_extend(message, Vec::with_capacity(MAX_ENVELOPE_BYTES))
        .expect("message encoding cannot fail")
}

/// Reads the protocol version at the head of an envelope (a postcard varint)
/// without parsing the rest.
pub fn peek_version(bytes: &[u8]) -> Result<u16, WireError> {
    postcard::take_from_bytes::<u16>(bytes)
        .map(|(version, _)| version)
        .map_err(|_| WireError::Malformed)
}

/// Parses an envelope. Does not check the signature: see `SignedMessage::verify`.
/// The version is checked before the rest is parsed.
pub fn decode(bytes: &[u8]) -> Result<SignedMessage, WireError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(WireError::TooLarge);
    }
    let version = peek_version(bytes)?;
    if !crate::SUPPORTED_VERSIONS.contains(&version) {
        return Err(WireError::UnsupportedVersion(version));
    }
    let (message, rest) =
        postcard::take_from_bytes::<SignedMessage>(bytes).map_err(|_| WireError::Malformed)?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::message::{Body, Lifetime, MessageMode, RoomId, Timestamp};

    #[test]
    fn encode_never_reallocates() {
        let text = "a".repeat(4096);
        let m = SignedMessage::sign(
            &Identity::from_secret_bytes(&[1u8; 32]),
            RoomId([9u8; 32]),
            Timestamp(1_800_000_000_000),
            MessageMode::Ephemeral(Lifetime::H24),
            Body::Text(text),
        )
        .unwrap();
        let bytes = encode(&m);
        assert!(bytes.len() > 4096);
        assert_eq!(bytes.capacity(), MAX_ENVELOPE_BYTES);
    }
}
