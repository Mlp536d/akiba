use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::session::{
    DmPayload, MAX_MLS_BYTES, MAX_PAYLOAD_BYTES, MAX_SESSION_FRAME_BYTES, SessionBody,
    SessionFrame, claimed_identity, decode_frame, decode_payload, encode_frame, encode_payload,
};
use akiba_proto::wire::WireError;
use akiba_proto::{PROTOCOL_VERSION, SESSION_VERSIONS, SUPPORTED_VERSIONS, phrase};
use proptest::prelude::*;

fn identity(n: u8) -> Identity {
    Identity::from_secret_bytes(&[n; 32])
}

fn frames() -> Vec<SessionFrame> {
    [
        SessionBody::Hello {
            nonce: [1; 32],
            identity: identity(1).public(),
        },
        SessionBody::Proof { signature: [2; 64] },
        SessionBody::Mls(vec![3; MAX_MLS_BYTES]),
        SessionBody::Sync {
            group: [4; 32],
            epoch: u64::MAX,
            last_hash: Some([5; 32]),
            pending: None,
        },
        SessionBody::Ack {
            epoch: 7,
            hash: [6; 32],
        },
        SessionBody::KeyPackageRequest,
        SessionBody::KeyPackage(vec![7; 16 * 1024]),
        SessionBody::Welcome(vec![8; MAX_MLS_BYTES]),
        SessionBody::Close,
        SessionBody::Ping,
        SessionBody::Pong,
    ]
    .into_iter()
    .map(SessionFrame::new)
    .collect()
}

fn message(text: String) -> SignedMessage {
    SignedMessage::sign(
        &identity(1),
        RoomId([9; 32]),
        Timestamp(1_800_000_000_000),
        MessageMode::Ephemeral,
        Body::Text(text),
    )
    .unwrap()
}

#[test]
fn frames_roundtrip_strictly() {
    for frame in frames() {
        let bytes = encode_frame(&frame);
        assert!(bytes.len() <= MAX_SESSION_FRAME_BYTES);
        assert!(decode_frame(&bytes).unwrap() == frame);
        assert!(decode_frame(&[bytes.as_slice(), &[0]].concat()) == Err(WireError::TrailingBytes));
        assert!(decode_frame(&bytes[..bytes.len() - 1]).is_err());
    }
    assert!(decode_frame(&[3, 0xff]) == Err(WireError::UnsupportedVersion(3)));
    assert!(decode_frame(&vec![1; MAX_SESSION_FRAME_BYTES + 1]) == Err(WireError::TooLarge));
}

#[test]
fn oversized_fields_are_refused() {
    for body in [
        SessionBody::Mls(vec![0; MAX_MLS_BYTES + 1]),
        SessionBody::Welcome(vec![0; MAX_MLS_BYTES + 1]),
        SessionBody::KeyPackage(vec![0; 16 * 1024 + 1]),
    ] {
        assert!(decode_frame(&encode_frame(&SessionFrame::new(body))) == Err(WireError::TooLarge));
    }
}

#[test]
fn payloads_roundtrip_within_8_kib() {
    let key = MessageKey {
        author: identity(2).public(),
        id: MessageId([3; 16]),
    };
    for payload in [
        DmPayload::Message(message("é".repeat(2048))),
        DmPayload::Delivered(key),
        DmPayload::Refused { key, clock: true },
        DmPayload::Full(key),
        DmPayload::Delete(SignedDeletion::sign(
            &identity(2),
            RoomId([4; 32]),
            key,
            Timestamp(5),
        )),
        DmPayload::Deleted(key),
    ] {
        let bytes = encode_payload(&payload);
        assert!(bytes.len() <= MAX_PAYLOAD_BYTES);
        assert!(decode_payload(&bytes).unwrap() == payload);
        assert!(decode_payload(&[&bytes[..], &[0]].concat()) == Err(WireError::TrailingBytes));
    }
    assert!(decode_payload(&vec![0; MAX_PAYLOAD_BYTES + 1]) == Err(WireError::TooLarge));
}

#[test]
fn debug_shows_no_content() {
    for frame in frames() {
        assert!(format!("{:?}", frame.body).len() < 40);
    }
    let text = format!("{:?}", DmPayload::Message(message("bonjour".into())));
    assert!(!text.contains("bonjour"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn session_frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..70_000)) {
        let _ = decode_frame(&bytes);
    }

    #[test]
    fn dm_payload_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..9_000)) {
        let _ = decode_payload(&bytes);
    }

    #[test]
    fn changed_payloads_never_panic(at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut bytes = encode_payload(&DmPayload::Message(message("hi".into()))).to_vec();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        if let Ok(DmPayload::Message(message)) = decode_payload(&bytes) {
            let _ = message.verify();
        }
    }
}

#[test]
fn a_version_1_session_is_refused() {
    assert_eq!(PROTOCOL_VERSION, 2);
    assert_eq!(SESSION_VERSIONS, 2..=2);
    assert_eq!(SUPPORTED_VERSIONS, 1..=2);
    let hello = SessionBody::Hello {
        nonce: [1; 32],
        identity: identity(1).public(),
    };
    let old = SessionFrame {
        version: 1,
        body: hello,
    };
    let bytes = encode_frame(&old);
    assert!(decode_frame(&bytes) == Err(WireError::UnsupportedVersion(1)));
    // Only to say who must update.
    assert_eq!(claimed_identity(&bytes), Some(identity(1).public()));
    let close = encode_frame(&SessionFrame {
        version: 1,
        body: SessionBody::Close,
    });
    assert_eq!(claimed_identity(&close), None);
    assert_eq!(claimed_identity(&[1, 0xff]), None);
    assert_eq!(
        claimed_identity(&vec![1; MAX_SESSION_FRAME_BYTES + 1]),
        None
    );

    let frame = phrase::PhraseFrame {
        version: 1,
        seq: 0,
        nonce: [9; 24],
        ciphertext: vec![1; 16],
    };
    let bytes = phrase::encode_frame(&frame);
    assert!(phrase::decode_frame(&bytes) == Err(WireError::UnsupportedVersion(1)));
}

proptest! {
    #[test]
    fn claimed_identity_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..70_000)) {
        let _ = claimed_identity(&bytes);
    }
}
