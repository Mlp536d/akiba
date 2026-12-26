use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::chain::{
    CertError, CertFields, CommitCert, JOIN_CERTS, JoinInfo, LeaveNote, MAX_CERT_BYTES,
    MAX_JOIN_INFO_BYTES, state_digest,
};
use akiba_proto::identity::Identity;
use akiba_proto::message::RoomId;
use akiba_proto::message::Timestamp;
use akiba_proto::room::{Authority, MAX_MODERATORS, Rank, RoomName, RoomState};
use akiba_proto::wire::WireError;
use proptest::prelude::*;

const ROOM: RoomId = RoomId([9u8; 32]);

fn kenji() -> Identity {
    Identity::from_secret_bytes(&[1u8; 32])
}

fn fields() -> CertFields {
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
    }
}

fn cert() -> CommitCert {
    CommitCert::sign(&kenji(), fields())
}

#[test]
fn a_signed_cert_verifies_and_round_trips() {
    let c = cert();
    assert_eq!(c.version, akiba_proto::PROTOCOL_VERSION);
    assert_eq!(c.committer, kenji().public());
    assert_eq!(c.verify(), Ok(()));
    let bytes = c.encode();
    assert!(bytes.len() <= MAX_CERT_BYTES, "{}", bytes.len());
    assert_eq!(CommitCert::decode(&bytes), Ok(c));
}

#[test]
fn a_leave_note_is_bound_to_its_room_epoch_and_leaver() {
    let lina = Identity::from_secret_bytes(&[2u8; 32]);
    let note = LeaveNote::sign(&lina, ROOM, 7);
    assert!(note.verify(&lina.public(), ROOM, 7));
    assert!(!note.verify(&kenji().public(), ROOM, 7));
    assert!(!note.verify(&lina.public(), RoomId([8u8; 32]), 7));
    assert!(!note.verify(&lina.public(), ROOM, 8));
    // A cert can carry one, signed with it.
    let c = CommitCert::sign(
        &kenji(),
        CertFields {
            leave: Some(note),
            ..fields()
        },
    );
    let bytes = c.encode();
    assert!(bytes.len() <= MAX_CERT_BYTES, "{}", bytes.len());
    assert_eq!(CommitCert::decode(&bytes), Ok(c));
}

/// A departure cert kept on disk from before version 4 is still replayed:
/// its note, signed under the version of then, still verifies.
#[test]
fn a_leave_note_of_an_earlier_version_still_verifies() {
    let lina = Identity::from_secret_bytes(&[2u8; 32]);
    let signed_in = |version: u16| {
        let bytes =
            postcard::to_allocvec(&(version, ROOM, 7u64, lina.public().to_bytes())).unwrap();
        LeaveNote(lina.sign(b"akiba/room/leave/v1", &bytes))
    };
    assert_eq!(
        signed_in(akiba_proto::PROTOCOL_VERSION),
        LeaveNote::sign(&lina, ROOM, 7)
    );
    for version in [2, 3, 4] {
        assert!(
            signed_in(version).verify(&lina.public(), ROOM, 7),
            "v{version}"
        );
        assert!(
            !signed_in(version).verify(&lina.public(), ROOM, 8),
            "v{version}"
        );
    }
    for version in [1, 5] {
        assert!(
            !signed_in(version).verify(&lina.public(), ROOM, 7),
            "v{version}"
        );
    }
}

#[test]
fn the_state_digest_follows_every_field_of_the_state() {
    let name = RoomName::parse("tea").unwrap();
    let a = RoomState::create(name.clone(), kenji().public(), Timestamp(1));
    let mut b = a.clone();
    assert_eq!(
        state_digest(PROTOCOL_VERSION, &a),
        state_digest(PROTOCOL_VERSION, &b)
    );
    b.rev += 1;
    assert_ne!(
        state_digest(PROTOCOL_VERSION, &a),
        state_digest(PROTOCOL_VERSION, &b)
    );
    let c = RoomState::create(
        name,
        Identity::from_secret_bytes(&[2u8; 32]).public(),
        Timestamp(1),
    );
    assert_ne!(
        state_digest(PROTOCOL_VERSION, &a),
        state_digest(PROTOCOL_VERSION, &c)
    );
}

#[test]
fn genesis_depends_on_the_room() {
    assert_ne!(
        CommitCert::genesis(ROOM),
        CommitCert::genesis(RoomId([8u8; 32]))
    );
    assert_eq!(CommitCert::genesis(ROOM), CommitCert::genesis(ROOM));
}

#[test]
fn a_tampered_cert_is_refused() {
    let tampered: [fn(&mut CommitCert); 11] = [
        |c| c.state[0] ^= 1,
        |c| c.leave = Some(LeaveNote::sign(&kenji(), ROOM, 3)),
        |c| c.room = RoomId([8u8; 32]),
        |c| c.epoch += 1,
        |c| c.parent[0] ^= 1,
        |c| c.hash[0] ^= 1,
        |c| c.context[0] ^= 1,
        |c| c.committer = Identity::from_secret_bytes(&[2u8; 32]).public(),
        |c| c.rank = Rank::Moderator(0),
        |c| c.external = !c.external,
        |c| c.signature[0] ^= 1,
    ];
    for tamper in tampered {
        let mut c = cert();
        tamper(&mut c);
        assert_eq!(c.verify(), Err(CertError::BadSignature));
    }
    let mut c = cert();
    c.version = 1;
    assert_eq!(c.verify(), Err(CertError::UnsupportedVersion(1)));
}

#[test]
fn decode_is_strict() {
    let bytes = cert().encode();
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(CommitCert::decode(&long), Err(WireError::TrailingBytes));
    assert_eq!(
        CommitCert::decode(&bytes[..bytes.len() - 1]),
        Err(WireError::Malformed)
    );
    assert_eq!(
        CommitCert::decode(&vec![2u8; MAX_CERT_BYTES + 1]),
        Err(WireError::TooLarge)
    );
    let mut old = bytes.clone();
    old[0] = 1;
    assert_eq!(
        CommitCert::decode(&old),
        Err(WireError::UnsupportedVersion(1))
    );

    // A moderator's place past the bound, an external commit ranked above a member.
    let far = CertFields {
        rank: Rank::Moderator(MAX_MODERATORS),
        ..fields()
    };
    let far = CommitCert::sign(&kenji(), far).encode();
    assert_eq!(CommitCert::decode(&far), Err(WireError::Malformed));
    let external = CertFields {
        external: true,
        ..fields()
    };
    let external = CommitCert::sign(&kenji(), external).encode();
    assert_eq!(CommitCert::decode(&external), Err(WireError::Malformed));
    let external = CertFields {
        external: true,
        rank: Rank::Member,
        ..fields()
    };
    let external = CommitCert::sign(&kenji(), external);
    assert_eq!(CommitCert::decode(&external.encode()), Ok(external));
    let leaving = CertFields {
        external: true,
        rank: Rank::Member,
        leave: Some(LeaveNote::sign(&kenji(), ROOM, 3)),
        ..fields()
    };
    let leaving = CommitCert::sign(&kenji(), leaving).encode();
    assert_eq!(CommitCert::decode(&leaving), Err(WireError::Malformed));
}

fn join_info() -> JoinInfo {
    JoinInfo {
        welcome: vec![7u8; 1000],
        certs: vec![cert(), cert()],
        authorities: vec![(
            3,
            Authority {
                owner: Some(kenji().public()),
                moderators: vec![Identity::from_secret_bytes(&[2u8; 32]).public()],
            },
        )],
    }
}

#[test]
fn join_info_round_trips_and_is_bounded() {
    let info = join_info();
    assert_eq!(JoinInfo::decode(&info.encode()), Ok(info.clone()));

    let mut long = info.encode();
    long.push(0);
    assert_eq!(JoinInfo::decode(&long), Err(WireError::TrailingBytes));
    assert_eq!(
        JoinInfo::decode(&vec![2u8; MAX_JOIN_INFO_BYTES + 1]),
        Err(WireError::TooLarge)
    );

    let mut many = info.clone();
    many.certs = vec![cert(); JOIN_CERTS + 1];
    assert_eq!(JoinInfo::decode(&many.encode()), Err(WireError::Malformed));

    let mut no_cert = info.clone();
    no_cert.certs.clear();
    assert_eq!(
        JoinInfo::decode(&no_cert.encode()),
        Err(WireError::Malformed)
    );

    let mut too_many_moderators = info;
    too_many_moderators.authorities[0].1.moderators = vec![kenji().public(); MAX_MODERATORS + 1];
    assert_eq!(
        JoinInfo::decode(&too_many_moderators.encode()),
        Err(WireError::Malformed)
    );
}

proptest! {
    #[test]
    fn cert_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = CommitCert::decode(&bytes);
        let _ = JoinInfo::decode(&bytes);
    }

    #[test]
    fn cert_mutations_never_panic(i in 0usize..MAX_CERT_BYTES, b in any::<u8>()) {
        let mut bytes = cert().encode();
        let i = i % bytes.len();
        bytes[i] = b;
        if let Ok(c) = CommitCert::decode(&bytes) {
            let _ = c.verify();
        }
    }
}

/// A room as plan 4 left it: kenji owner, lina moderator, a topic, history on.
fn plan_four_room() -> RoomState {
    use akiba_proto::room::{RoomOp, Topic};
    let kenji = kenji().public();
    let lina = Identity::from_secret_bytes(&[2u8; 32]).public();
    let mut s = RoomState::create(RoomName::parse("tea").unwrap(), kenji, Timestamp(1));
    for op in [
        RoomOp::Add {
            who: lina,
            at: Timestamp(2),
            by_phrase: false,
        },
        RoomOp::Op(lina),
        RoomOp::Topic(Topic::parse("green").unwrap()),
        RoomOp::History(true),
    ] {
        s = s.apply(kenji, &op).unwrap();
    }
    s
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_version_3_cert_still_names_its_state() {
    use akiba_proto::message::Lifetime;
    use akiba_proto::room::RoomOp;
    let state = plan_four_room();
    // Taken before the longest lifetime came: version 3 states keep their layout.
    let digest = state_digest(3, &state);
    assert_eq!(
        hex32(&digest),
        "f0c84f92da06450da5d7f223634ac9fcfaae41899b191647c24736ec406a330f"
    );
    let signed = |version: u16, state: &RoomState| {
        let fields = CertFields {
            state: state_digest(version, state),
            ..fields()
        };
        CommitCert::sign_as(version, &kenji(), fields)
    };
    let old = signed(3, &state);
    assert!(old.verify().is_ok());
    assert!(old.names_state(&state));
    assert_ne!(
        state_digest(3, &state),
        state_digest(PROTOCOL_VERSION, &state)
    );

    // A longest lifetime is a change version 3 cannot carry: no cert of it
    // names a state that has one, or that it ends.
    let capped = state
        .apply(kenji().public(), &RoomOp::MaxLifetime(Lifetime::H4))
        .unwrap();
    assert!(!signed(3, &capped).names_state(&capped));
    assert!(signed(PROTOCOL_VERSION, &capped).names_state(&capped));
    let back = capped
        .apply(kenji().public(), &RoomOp::MaxLifetime(Lifetime::H24))
        .unwrap();
    assert!(!signed(3, &back).names_state(&back));
    assert!(signed(PROTOCOL_VERSION, &back).names_state(&back));
}

#[test]
fn a_version_3_cert_names_no_state_with_a_mute_or_moderator_required() {
    use akiba_proto::room::{RoomOp, mute_until};
    let state = plan_four_room();
    let lina = Identity::from_secret_bytes(&[2u8; 32]).public();
    let signed = |version: u16, state: &RoomState| {
        let fields = CertFields {
            state: state_digest(version, state),
            ..fields()
        };
        CommitCert::sign_as(version, &kenji(), fields)
    };
    for op in [
        RoomOp::ModeratorRequired(true),
        RoomOp::Mute {
            who: lina,
            until: mute_until(Timestamp(1_800_000_000_000)),
        },
    ] {
        let mut next = state.apply(kenji().public(), &op).unwrap();
        assert!(!signed(3, &next).names_state(&next), "{op:?}");
        assert!(signed(PROTOCOL_VERSION, &next).names_state(&next), "{op:?}");
        // What the change left, even once it is not the last one.
        next.last = None;
        assert!(!signed(3, &next).names_state(&next), "{op:?}");
    }
}
