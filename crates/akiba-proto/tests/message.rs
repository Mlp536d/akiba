use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, Lifetime, MAX_TEXT_BYTES, MessageError, MessageId, MessageKey, MessageMode, RoomId,
    SignedMessage, Timestamp,
};
use akiba_proto::wire::{self, MAX_ENVELOPE_BYTES, WireError};
use akiba_proto::{PROTOCOL_VERSION, SUPPORTED_VERSIONS};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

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
    assert_eq!(
        MessageMode::default(),
        MessageMode::Ephemeral(Lifetime::DEFAULT)
    );
}

#[test]
fn signed_message_verifies() {
    let m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hello").unwrap();
    assert!(m.verify().is_ok());
    assert_eq!(m.message.author, kenji().public());
    assert_eq!(m.message.version, PROTOCOL_VERSION);
}

#[test]
fn text_limit_counts_utf8_bytes() {
    assert_eq!(MAX_TEXT_BYTES, 4096);
    assert!(text(MessageMode::Ephemeral(Lifetime::DEFAULT), &"a".repeat(4096)).is_ok());
    assert!(matches!(
        text(MessageMode::Ephemeral(Lifetime::DEFAULT), &"a".repeat(4097)),
        Err(MessageError::BodyTooLarge)
    ));
    assert!(matches!(
        text(MessageMode::Ephemeral(Lifetime::DEFAULT), &"€".repeat(1366)),
        Err(MessageError::BodyTooLarge)
    ));
}

#[test]
fn relay_cannot_alter_signed_fields() {
    let m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hi").unwrap();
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
    let mut m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hi").unwrap();
    m.message.version = 5;
    assert!(matches!(
        wire::decode(&wire::encode(&m)),
        Err(WireError::UnsupportedVersion(5))
    ));
}

#[test]
fn debug_hides_message_text() {
    let m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "secret-text-42").unwrap();
    assert!(!format!("{m:?}").contains("secret-text-42"));
}

proptest! {
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..10_000)) {
        let _ = wire::decode(&bytes);
    }
}

#[test]
fn supported_versions_contain_the_written_version() {
    assert!(SUPPORTED_VERSIONS.contains(&PROTOCOL_VERSION));
}

#[test]
fn peek_version_reads_the_leading_varint() {
    let m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hi").unwrap();
    assert_eq!(wire::peek_version(&wire::encode(&m)), Ok(4));
    assert_eq!(wire::peek_version(&[0x02, 0xFF]), Ok(2));
    assert_eq!(wire::peek_version(&[]), Err(WireError::Malformed));
    // Larger than u16::MAX.
    assert_eq!(
        wire::peek_version(&[0xFF, 0xFF, 0x7F]),
        Err(WireError::Malformed)
    );
}

#[test]
fn future_version_is_refused_before_full_parse() {
    let mut bytes = vec![0x05];
    bytes.extend([0xFF; 40]);
    assert_eq!(wire::decode(&bytes), Err(WireError::UnsupportedVersion(5)));
}

#[test]
fn verify_refuses_versions_outside_the_range() {
    let mut m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hi").unwrap();
    m.message.version = *SUPPORTED_VERSIONS.end() + 1;
    assert_eq!(
        m.verify(),
        Err(MessageError::UnsupportedVersion(
            *SUPPORTED_VERSIONS.end() + 1
        ))
    );
}

#[test]
fn content_hash_changes_with_every_signed_field() {
    let base = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "x")
        .unwrap()
        .message;
    let h = base.content_hash();
    assert_eq!(h, <[u8; 32]>::from(Sha256::digest(base.signing_bytes())));

    let mut m = base.clone();
    m.room = RoomId([8u8; 32]);
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.id = MessageId([7u8; 16]);
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.author = lina().public();
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.sent_at = Timestamp(T.0 + 1);
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.mode = MessageMode::Permanent;
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.mode = MessageMode::Ephemeral(Lifetime::H24);
    assert_ne!(m.content_hash(), h);
    let mut m = base.clone();
    m.body = Body::Action("x".into());
    assert_ne!(m.content_hash(), h);
}

#[test]
fn message_key_is_author_and_id() {
    let m = text(MessageMode::Ephemeral(Lifetime::DEFAULT), "hi").unwrap();
    assert_eq!(
        m.key(),
        MessageKey {
            author: kenji().public(),
            id: m.message.id,
        }
    );
}

#[test]
fn direct_room_is_symmetric_and_distinct() {
    let (a, b, c) = (
        kenji().public(),
        lina().public(),
        Identity::from_secret_bytes(&[3u8; 32]).public(),
    );
    assert_eq!(RoomId::direct(&a, &b), RoomId::direct(&b, &a));
    assert_ne!(RoomId::direct(&a, &b), RoomId::direct(&a, &c));
    // Domain separated: not the bare hash of the two keys, in either order.
    for (x, y) in [(a, b), (b, a)] {
        let bare: [u8; 32] = Sha256::digest([x.to_bytes(), y.to_bytes()].concat()).into();
        assert_ne!(RoomId::direct(&a, &b), RoomId(bare));
    }
}
