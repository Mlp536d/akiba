use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, MAX_TEXT_BYTES, MessageError, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::wire::{self, MAX_ENVELOPE_BYTES, WireError};
use proptest::prelude::*;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);
fn kenji() -> Identity {
    Identity::from_secret_bytes(&[1u8; 32])
}
fn lina() -> Identity {
    Identity::from_secret_bytes(&[2u8; 32])
}
fn text(mode: MessageMode, s: &str) -> Result<SignedMessage, MessageError> {
    SignedMessage::sign(&kenji(), ROOM, T, mode, Body::Text(s.into()))
}

#[test]
fn default_mode_is_ephemeral() {
    assert_eq!(MessageMode::default(), MessageMode::Ephemeral);
}

#[test]
fn signed_message_verifies() {
    let m = text(MessageMode::Ephemeral, "hello").unwrap();
    assert!(m.verify().is_ok());
    assert_eq!(m.message.author, kenji().public());
    assert_eq!(m.message.version, PROTOCOL_VERSION);
}

#[test]
fn text_limit_counts_utf8_bytes() {
    assert_eq!(MAX_TEXT_BYTES, 4096);
    assert!(text(MessageMode::Ephemeral, &"a".repeat(4096)).is_ok());
    assert!(matches!(
        text(MessageMode::Ephemeral, &"a".repeat(4097)),
        Err(MessageError::BodyTooLarge)
    ));
    assert!(matches!(
        text(MessageMode::Ephemeral, &"€".repeat(1366)),
        Err(MessageError::BodyTooLarge)
    ));
}

#[test]
fn relay_cannot_alter_signed_fields() {
    let m = text(MessageMode::Ephemeral, "hi").unwrap();
    let mut f = m.clone();
    f.message.mode = MessageMode::Permanent;
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone();
    f.message.body = Body::Text("ho".into());
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone();
    f.message.sent_at = Timestamp(T.0 + 1);
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone();
    f.message.room = RoomId([8u8; 32]);
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
    let mut f = m.clone();
    f.message.author = lina().public();
    assert!(matches!(f.verify(), Err(MessageError::BadSignature)));
}

#[test]
fn wire_roundtrip_and_limits() {
    let m = text(MessageMode::Permanent, &"a".repeat(4096)).unwrap();
    let bytes = wire::encode(&m);
    assert!(bytes.len() <= MAX_ENVELOPE_BYTES);
    assert_eq!(wire::decode(&bytes).unwrap(), m);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        wire::decode(&trailing),
        Err(WireError::TrailingBytes)
    ));
    assert!(matches!(
        wire::decode(&vec![0u8; MAX_ENVELOPE_BYTES + 1]),
        Err(WireError::TooLarge)
    ));
}

#[test]
fn unknown_version_is_rejected_on_decode() {
    let mut m = text(MessageMode::Ephemeral, "hi").unwrap();
    m.message.version = 2;
    assert!(matches!(
        wire::decode(&wire::encode(&m)),
        Err(WireError::UnsupportedVersion(2))
    ));
}

#[test]
fn debug_hides_message_text() {
    let m = text(MessageMode::Ephemeral, "secret-text-42").unwrap();
    assert!(!format!("{m:?}").contains("secret-text-42"));
}

proptest! {
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..10_000)) {
        let _ = wire::decode(&bytes);
    }
}
