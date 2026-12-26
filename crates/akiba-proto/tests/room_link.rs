use akiba_proto::chain::{CertFields, CommitCert, LeaveNote};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::room::{Rank, RoomName, RoomState};
use akiba_proto::room_link::{
    Bucket, BucketSum, Held, KeyEntry, MAX_BATCH, MAX_BULK_BYTES, MAX_CERTS, MAX_JOINED_BYTES,
    MAX_LEAVE_BYTES, MAX_LIVE_BYTES, MAX_OPENING_BYTES, MAX_ROOM_FRAME_BYTES, MAX_STATES,
    PART_BYTES, Parts, RoomBody, RoomDigest, RoomItem, RoomOpening, decode_body, decode_opening,
    decode_proof, encode_opening, encode_proof,
};
use akiba_proto::wire::WireError;
use proptest::prelude::*;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);

fn kenji() -> Identity {
    Identity::from_secret_bytes(&[1u8; 32])
}

fn cert() -> CommitCert {
    CommitCert::sign(
        &kenji(),
        CertFields {
            room: ROOM,
            epoch: 3,
            parent: CommitCert::genesis(ROOM),
            hash: [4u8; 32],
            context: [5u8; 32],
            state: [6u8; 32],
            rank: Rank::Owner,
            external: false,
            leave: None,
        },
    )
}

fn state() -> RoomState {
    RoomState::create(RoomName::parse("#tea").unwrap(), kenji().public(), T)
}

fn message(text: &str) -> SignedMessage {
    SignedMessage::sign(
        &kenji(),
        ROOM,
        T,
        MessageMode::Permanent,
        Body::Text(text.into()),
    )
    .unwrap()
}

/// One frame, as `Parts::split` writes a small body.
fn frame(body: &RoomBody) -> Vec<u8> {
    let mut frames = Parts::split(body).unwrap();
    assert_eq!(frames.len(), 1);
    frames.remove(0).to_vec()
}

fn samples() -> Vec<RoomBody> {
    let m = message("hello");
    let key: MessageKey = m.key();
    let deletion = SignedDeletion::sign(&kenji(), ROOM, key, T);
    vec![
        RoomBody::Head {
            epoch: 4,
            hash: [1; 32],
        },
        RoomBody::CertsWanted { from: 2 },
        RoomBody::Certs(vec![cert(), cert()]),
        RoomBody::States(vec![state()]),
        RoomBody::CommitsWanted { from: 2 },
        RoomBody::Commit {
            cert: cert(),
            bytes: vec![7; 900],
        },
        RoomBody::Ack {
            epoch: 4,
            hash: [2; 32],
        },
        RoomBody::Leave {
            proposal: vec![3; 100],
            note: LeaveNote::sign(&kenji(), ROOM, 4),
        },
        RoomBody::GroupInfoWanted,
        RoomBody::GroupInfo(vec![8; 2000]),
        RoomBody::Live {
            key,
            bytes: vec![9; 1024],
        },
        RoomBody::Stored(vec![key]),
        RoomBody::Digest(RoomDigest {
            ephemeral_from: T,
            permanent_from: Timestamp(0),
            buckets: vec![(
                Bucket::Hour(5),
                BucketSum {
                    count: 1,
                    sum: [1; 32],
                },
            )],
        }),
        RoomBody::KeysWanted(vec![Bucket::Day(3)]),
        RoomBody::Keys(vec![KeyEntry {
            key,
            at: T,
            held: Held::Deleted,
        }]),
        RoomBody::ItemsWanted(vec![key]),
        RoomBody::Items(vec![RoomItem::Message(m), RoomItem::Deletion(deletion)]),
        RoomBody::Ping,
        RoomBody::Pong,
        RoomBody::Close,
        RoomBody::Busy,
    ]
}

#[test]
fn every_body_round_trips_in_one_frame() {
    for body in samples() {
        let bytes = frame(&body);
        assert!(decode_body(&bytes) == Ok(body.clone()), "{body:?}");
        assert!(Parts::default().push(&bytes) == Ok(Some(body)));
    }
}

#[test]
fn openings_and_proofs_round_trip() {
    let hello = RoomOpening::Hello {
        nonce: [1; 32],
        identity: kenji().public(),
        kem: vec![2; 1216],
    };
    let offer = RoomOpening::Offer {
        nonce: [3; 32],
        identity: kenji().public(),
        sealed: vec![4; 1168],
    };
    for opening in [hello, offer] {
        let bytes = encode_opening(&opening);
        assert!(bytes.len() <= MAX_OPENING_BYTES);
        assert_eq!(decode_opening(&bytes), Ok(opening));
    }
    assert_eq!(decode_proof(&encode_proof(&[5; 64])), Ok([5; 64]));
}

#[test]
fn an_opening_of_version_2_is_refused_but_says_who_it_claims() {
    let hello = RoomOpening::Hello {
        nonce: [1; 32],
        identity: kenji().public(),
        kem: vec![2; 1216],
    };
    let old = postcard::to_allocvec(&(2u16, &hello)).unwrap();
    assert_eq!(decode_opening(&old), Err(WireError::UnsupportedVersion(2)));
    assert_eq!(
        akiba_proto::room_link::claimed_opening_identity(&old),
        Some(kenji().public())
    );
    assert_eq!(
        akiba_proto::room_link::claimed_opening_identity(&[&old[..], &[0]].concat()),
        None
    );
    assert_eq!(
        akiba_proto::room_link::claimed_opening_identity(&vec![2; MAX_OPENING_BYTES + 1]),
        None
    );
}

#[test]
fn a_debug_form_shows_no_content() {
    let body = RoomBody::Items(vec![RoomItem::Message(message("secret plans"))]);
    assert!(!format!("{body:?}").contains("secret"));
    let key = message("x").key();
    let body = RoomBody::Live {
        key,
        bytes: vec![65; 20],
    };
    let shown = format!("{body:?}");
    assert!(!shown.contains("65"));
    // Nor whose message it is.
    assert!(!shown.contains(&format!("{:?}", key.author)));
    assert!(!shown.contains(&format!("{:?}", key.id)));
}

#[test]
fn busy_comes_after_every_other_body() {
    // Tags already in use keep their place: Ping 17, Part 20, then Busy.
    let version = u8::try_from(akiba_proto::PROTOCOL_VERSION).unwrap();
    assert_eq!(frame(&RoomBody::Ping), [version, 17]);
    assert_eq!(frame(&RoomBody::Busy), [version, 21]);
}

#[test]
fn version_trailing_bytes_and_size_are_checked_first() {
    let mut bytes = frame(&RoomBody::Ping);
    bytes.push(0);
    assert_eq!(decode_body(&bytes).err(), Some(WireError::TrailingBytes));
    // Version 1 never had rooms.
    let mut old = frame(&RoomBody::Ping);
    old[0] = 1;
    assert_eq!(
        decode_body(&old).err(),
        Some(WireError::UnsupportedVersion(1))
    );
    assert_eq!(
        decode_opening(&[1, 0]).err(),
        Some(WireError::UnsupportedVersion(1))
    );
    assert_eq!(
        decode_proof(&[1, 0]).err(),
        Some(WireError::UnsupportedVersion(1))
    );
    assert_eq!(
        decode_body(&vec![2; MAX_ROOM_FRAME_BYTES + 1]).err(),
        Some(WireError::TooLarge)
    );
    assert_eq!(
        decode_opening(&vec![2; MAX_OPENING_BYTES + 1]).err(),
        Some(WireError::TooLarge)
    );
}

#[test]
fn lists_and_blobs_are_bounded() {
    let key = message("x").key();
    let mut bad_cert = cert();
    bad_cert.rank = Rank::Moderator(99);
    let mut bad_state = state();
    bad_state.members.clear();
    let too_big = vec![
        RoomBody::Certs(vec![cert(); MAX_CERTS + 1]),
        RoomBody::States(vec![state(); MAX_STATES + 1]),
        RoomBody::Stored(vec![key; MAX_BATCH + 1]),
        RoomBody::ItemsWanted(vec![key; MAX_BATCH + 1]),
        RoomBody::Items(vec![RoomItem::Message(message("x")); MAX_BATCH + 1]),
        RoomBody::Live {
            key,
            bytes: vec![0; MAX_LIVE_BYTES + 1],
        },
        RoomBody::Leave {
            proposal: vec![0; MAX_LEAVE_BYTES + 1],
            note: LeaveNote([0; 64]),
        },
        RoomBody::GroupInfo(vec![0; MAX_BULK_BYTES + 1]),
        RoomBody::Commit {
            cert: cert(),
            bytes: vec![0; MAX_BULK_BYTES + 1],
        },
        RoomBody::Certs(vec![bad_cert]),
        RoomBody::States(vec![bad_state]),
    ];
    for body in too_big {
        // Never written, and refused if someone else writes it.
        assert!(Parts::split(&body).is_err(), "{body:?}");
        let bytes = postcard::to_allocvec(&(akiba_proto::PROTOCOL_VERSION, &body)).unwrap();
        assert!(Parts::default().push(&bytes).is_err(), "{body:?}");
        if bytes.len() <= MAX_ROOM_FRAME_BYTES {
            assert!(decode_body(&bytes).is_err(), "{body:?}");
        }
    }
}

fn part(index: u16, total: u16, bytes: Vec<u8>) -> Vec<u8> {
    postcard::to_allocvec(&(
        akiba_proto::PROTOCOL_VERSION,
        RoomBody::Part {
            index,
            total,
            bytes,
        },
    ))
    .unwrap()
}

#[test]
fn parts_are_bounded_and_ordered() {
    let body = RoomBody::GroupInfo((0..MAX_BULK_BYTES).map(|i| i as u8).collect());
    let frames = Parts::split(&body).unwrap();
    assert!(frames.len() > 1);
    assert!(frames.iter().all(|f| f.len() <= MAX_ROOM_FRAME_BYTES));
    let mut parts = Parts::default();
    let last = frames.len() - 1;
    for f in &frames[..last] {
        assert!(parts.push(f) == Ok(None));
    }
    assert!(parts.push(&frames[last]) == Ok(Some(body.clone())));
    // And again on the same link.
    for f in &frames[..last] {
        assert!(parts.push(f) == Ok(None));
    }
    assert!(parts.push(&frames[last]) == Ok(Some(body.clone())));

    // Strict order: no gap, no replay, no start in the middle.
    assert!(Parts::default().push(&frames[1]).is_err());
    let mut parts = Parts::default();
    parts.push(&frames[0]).unwrap();
    assert!(parts.push(&frames[2]).is_err());
    let mut parts = Parts::default();
    parts.push(&frames[0]).unwrap();
    assert!(parts.push(&frames[0]).is_err());

    // One send in parts at a time, and nothing in between.
    let other = Parts::split(&RoomBody::GroupInfo(vec![1; 100_000])).unwrap();
    let mut parts = Parts::default();
    parts.push(&frames[0]).unwrap();
    assert!(parts.push(&other[0]).is_err());
    let mut parts = Parts::default();
    parts.push(&frames[0]).unwrap();
    assert!(parts.push(&frame(&RoomBody::Ping)).is_err());

    // The announced total does not change, and stays small.
    let mut parts = Parts::default();
    parts.push(&part(0, 3, vec![1; 10])).unwrap();
    assert!(parts.push(&part(1, 4, vec![1; 10])).is_err());
    for bad in [
        part(0, 0, vec![1]),
        part(0, 1, vec![1]),
        part(0, u16::MAX, vec![1]),
        part(2, 2, vec![1]),
        part(0, 2, Vec::new()),
        part(0, 2, vec![0; PART_BYTES + 1]),
    ] {
        assert!(Parts::default().push(&bad).is_err());
    }
    // The pieces together stay within 512 KiB and the envelope.
    let total = u16::try_from(MAX_JOINED_BYTES.div_ceil(PART_BYTES)).unwrap();
    let mut parts = Parts::default();
    let mut refused = false;
    for index in 0..total {
        refused |= parts
            .push(&part(index, total, vec![0; PART_BYTES]))
            .is_err();
    }
    assert!(refused);
    // What the parts make together obeys the bounds of its body.
    let oversized = postcard::to_allocvec(&(
        akiba_proto::PROTOCOL_VERSION,
        RoomBody::GroupInfo(vec![0; MAX_BULK_BYTES + 1]),
    ))
    .unwrap();
    let pieces: Vec<_> = oversized.chunks(PART_BYTES).collect();
    let total = u16::try_from(pieces.len()).unwrap();
    let mut parts = Parts::default();
    let results: Vec<_> = (0..total)
        .zip(&pieces)
        .map(|(index, piece)| parts.push(&part(index, total, piece.to_vec())))
        .collect();
    assert!(results.last().unwrap().is_err());
    // A part inside the parts is not a body.
    let inner = part(0, 2, vec![1; 4]);
    let (a, b) = inner.split_at(2);
    let mut parts = Parts::default();
    parts.push(&part(0, 2, a.to_vec())).unwrap();
    assert!(parts.push(&part(1, 2, b.to_vec())).is_err());
}

proptest! {
    #[test]
    fn room_frame_decode_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..4096),
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..64), 1..6),
    ) {
        let _ = decode_body(&bytes);
        let _ = decode_opening(&bytes);
        let _ = decode_proof(&bytes);
        let mut parts = Parts::default();
        let _ = parts.push(&bytes);
        let total = u16::try_from(chunks.len()).unwrap().max(2);
        for (i, chunk) in chunks.into_iter().enumerate() {
            let _ = parts.push(&part(i as u16, total, chunk));
        }
    }

    /// Random changes to a real body are refused or decode to something that
    /// encodes again.
    #[test]
    fn a_damaged_body_never_panics(which in 0usize..21, at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let body = samples().swap_remove(which);
        let mut bytes = frame(&body);
        let i = at.index(bytes.len());
        bytes[i] ^= 1 << bit;
        if let Ok(decoded) = decode_body(&bytes)
            && !matches!(decoded, RoomBody::Part { .. })
        {
            prop_assert!(Parts::split(&decoded).is_ok());
        }
    }
}
