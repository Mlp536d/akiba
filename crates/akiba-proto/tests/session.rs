use akiba_proto::chain::MAX_JOIN_INFO_BYTES;
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::phrase::MAX_KEY_PACKAGE_BYTES;
use akiba_proto::public::OnionKey;
use akiba_proto::room::{MAX_MEMBERS, RoomName};
use akiba_proto::room_link::{self, RoomBody};
use akiba_proto::session::{
    DmPayload, MAX_LOBBY_PEERS, MAX_MLS_BYTES, MAX_PAYLOAD_BYTES, MAX_SESSION_FRAME_BYTES,
    MAX_WELCOME_PIECE_BYTES, MAX_WELCOME_PIECES, RoomInviteId, SessionBody, SessionFrame,
    claimed_identity, decode_frame, decode_payload, encode_frame, encode_payload,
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
        MessageMode::Ephemeral(Lifetime::DEFAULT),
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
    assert!(decode_frame(&[5, 0xff]) == Err(WireError::UnsupportedVersion(5)));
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
fn message_payloads_roundtrip_strictly() {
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

fn invitation_payloads() -> Vec<DmPayload> {
    let id = RoomInviteId([7; 16]);
    vec![
        DmPayload::RoomInvite {
            id,
            room: RoomId([8; 32]),
            name: RoomName::parse("#tanuki-den-of-the-night-owls").unwrap(),
            members: MAX_MEMBERS as u16,
            by_phrase: true,
        },
        DmPayload::RoomAnswer {
            id,
            key_package: Some(vec![1; MAX_KEY_PACKAGE_BYTES]),
        },
        DmPayload::RoomAnswer {
            id,
            key_package: None,
        },
        DmPayload::RoomWelcome {
            id,
            index: MAX_WELCOME_PIECES - 1,
            total: MAX_WELCOME_PIECES,
            bytes: vec![2; MAX_WELCOME_PIECE_BYTES],
        },
        DmPayload::RoomEntered { id },
        DmPayload::RoomInviteOver { id },
    ]
}

#[test]
fn room_invitation_payloads_roundtrip_within_48_kib() {
    assert_eq!(MAX_PAYLOAD_BYTES, 48 * 1024);
    for payload in invitation_payloads() {
        let bytes = encode_payload(&payload);
        assert!(bytes.len() <= MAX_PAYLOAD_BYTES);
        assert!(decode_payload(&bytes).unwrap() == payload);
        assert!(decode_payload(&[&bytes[..], &[0]].concat()) == Err(WireError::TrailingBytes));
    }
    // Sealed in the conversation's group, a payload still fits in one frame.
    const { assert!(MAX_PAYLOAD_BYTES + 4 * 1024 <= MAX_MLS_BYTES) };
}

#[test]
fn a_whole_join_info_fits_in_the_welcome_pieces() {
    assert!(usize::from(MAX_WELCOME_PIECES) * MAX_WELCOME_PIECE_BYTES >= MAX_JOIN_INFO_BYTES);
    assert!((usize::from(MAX_WELCOME_PIECES) - 1) * MAX_WELCOME_PIECE_BYTES < MAX_JOIN_INFO_BYTES);
}

#[test]
fn room_invitation_payloads_out_of_bounds_are_refused() {
    let id = RoomInviteId([7; 16]);
    let piece = |index: u16, total: u16, len: usize| DmPayload::RoomWelcome {
        id,
        index,
        total,
        bytes: vec![3; len],
    };
    for payload in [
        DmPayload::RoomAnswer {
            id,
            key_package: Some(vec![1; MAX_KEY_PACKAGE_BYTES + 1]),
        },
        DmPayload::RoomInvite {
            id,
            room: RoomId([8; 32]),
            name: RoomName::parse("den").unwrap(),
            members: MAX_MEMBERS as u16 + 1,
            by_phrase: false,
        },
        piece(0, 1, MAX_WELCOME_PIECE_BYTES + 1),
        piece(1, 1, 10),
        piece(0, 0, 10),
        piece(0, MAX_WELCOME_PIECES + 1, 10),
        piece(0, 1, 0),
    ] {
        let bytes = encode_payload(&payload);
        assert!(decode_payload(&bytes).is_err(), "{payload:?}");
    }
}

/// A public address: an Ed25519 point, as the transport takes.
fn onion(n: u8) -> OnionKey {
    OnionKey::from_bytes(&identity(n).public().to_bytes()).unwrap()
}

fn lobby_peers(count: usize) -> DmPayload {
    DmPayload::LobbyPeers((0..count).map(|n| onion(n as u8 + 1)).collect())
}

#[test]
fn lobby_peers_carry_8_addresses_at_most() {
    assert_eq!(MAX_LOBBY_PEERS, 8);
    for count in [0, 1, MAX_LOBBY_PEERS] {
        let payload = lobby_peers(count);
        let bytes = encode_payload(&payload);
        assert!(decode_payload(&bytes).unwrap() == payload);
        assert!(decode_payload(&[&bytes[..], &[0]].concat()) == Err(WireError::TrailingBytes));
        assert!(decode_payload(&bytes[..bytes.len() - 1]).is_err());
    }
    let nine = encode_payload(&lobby_peers(MAX_LOBBY_PEERS + 1));
    assert!(decode_payload(&nine) == Err(WireError::Malformed));
    // Bytes that are no point of the curve are no address.
    let off_curve = (2..=255u8)
        .map(|n| {
            let mut bytes = [0u8; 32];
            bytes[0] = n;
            bytes
        })
        .find(|bytes| OnionKey::from_bytes(bytes).is_none())
        .unwrap();
    let mut bad = encode_payload(&lobby_peers(1)).to_vec();
    let at = bad.len() - 32;
    bad[at..].copy_from_slice(&off_curve);
    assert!(decode_payload(&bad).is_err());
    assert!(!lobby_peers(1).is_room());
}

#[test]
fn debug_shows_no_content() {
    for frame in frames() {
        assert!(format!("{:?}", frame.body).len() < 40);
    }
    let text = format!("{:?}", DmPayload::Message(message("bonjour".into())));
    assert!(!text.contains("bonjour"));
    for payload in invitation_payloads() {
        let text = format!("{payload:?}");
        assert!(!text.contains("tanuki"), "{text}");
        assert!(text.len() < 60, "{text}");
    }
    let text = format!("{:?}", lobby_peers(MAX_LOBBY_PEERS));
    assert_eq!(text, "LobbyPeers(8)");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn session_frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..70_000)) {
        let _ = decode_frame(&bytes);
    }

    #[test]
    fn dm_payload_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..50_000)) {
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

    #[test]
    fn changed_invitation_payloads_never_panic(
        which in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let payloads = invitation_payloads();
        let mut bytes = encode_payload(which.get(&payloads)).to_vec();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        let _ = decode_payload(&bytes);
    }

    #[test]
    fn changed_lobby_peers_never_panic(
        count in 0..=MAX_LOBBY_PEERS + 1,
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = encode_payload(&lobby_peers(count)).to_vec();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        if let Ok(DmPayload::LobbyPeers(peers)) = decode_payload(&bytes) {
            prop_assert!(peers.len() <= MAX_LOBBY_PEERS);
        }
    }
}

#[test]
fn a_session_below_version_4_is_refused() {
    assert_eq!(PROTOCOL_VERSION, 4);
    assert_eq!(SESSION_VERSIONS, 4..=4);
    assert_eq!(SUPPORTED_VERSIONS, 1..=4);
    for version in [1, 2, 3] {
        let hello = SessionBody::Hello {
            nonce: [1; 32],
            identity: identity(1).public(),
        };
        let old = SessionFrame {
            version,
            body: hello,
        };
        let bytes = encode_frame(&old);
        assert!(decode_frame(&bytes) == Err(WireError::UnsupportedVersion(version)));
        // Only to say who must update.
        assert_eq!(claimed_identity(&bytes), Some(identity(1).public()));
    }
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

    for version in [1, 2, 3] {
        let frame = phrase::PhraseFrame {
            version,
            seq: 0,
            nonce: [9; 24],
            ciphertext: vec![1; 16],
        };
        let bytes = phrase::encode_frame(&frame);
        assert!(phrase::decode_frame(&bytes) == Err(WireError::UnsupportedVersion(version)));
        // Nor a room link frame.
        let ping = postcard::to_allocvec(&(version, &RoomBody::Ping)).unwrap();
        assert_eq!(
            room_link::decode_body(&ping).err(),
            Some(WireError::UnsupportedVersion(version))
        );
    }
}

proptest! {
    #[test]
    fn claimed_identity_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..70_000)) {
        let _ = claimed_identity(&bytes);
    }
}
