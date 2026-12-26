mod common;

use akiba_mls::card::MemberCard;
use akiba_mls::checks::Refusal;
use akiba_mls::room::context_extensions;
use akiba_mls::room::{FrameKind, PendingRoomJoin, RoomGroup, RoomOpened, frame_kind};
use akiba_mls::{CIPHERSUITE, MlsError, XWING_PUBLIC_KEY_LEN};
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::room::{OpRecord, Role, RoomOp, RoomState, Topic};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use common::room::{
    Room, T0, card, expect_commit, forge_external, remove_proposal, staged_proposals,
};
use openmls::prelude::Proposal;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PW: &[u8] = b"correct horse";

fn store(dir: &tempfile::TempDir) -> EncryptedStore {
    EncryptedStore::create(dir.path(), PW, FAST).unwrap()
}

/// `from` seals `payload`; every other member opens it.
fn talk(room: &mut Room, from: &str, payload: &[u8]) {
    let i = room.index(from);
    let sender = room.who(from);
    let person = &mut room.people[i];
    let bytes = person.group.seal(&person.id, payload).unwrap();
    for opened in room.deliver(i, &bytes) {
        match opened.unwrap() {
            RoomOpened::Application {
                sender: s,
                payload: p,
            } => {
                assert_eq!(s, sender);
                assert_eq!(p.as_slice(), payload);
            }
            other => panic!("expected a message, got {other:?}"),
        }
    }
}

#[test]
fn a_room_of_four_talks_and_survives_reload() {
    let mut room = Room::new(&["lina", "noor", "sam"]);
    room.assert_agree();
    let group = &room.people[0].group;
    assert_eq!(group.ciphersuite(), CIPHERSUITE);
    assert_eq!(group.room(), RoomId::private(&group.group_id()));
    assert_eq!(group.state().members.len(), 4);
    assert_eq!(group.state().name.as_str(), "den");
    let cards = group.cards();
    assert_eq!(cards.len(), 4);
    for person in &room.people {
        let (_, c) = cards.iter().find(|(who, _)| *who == person.who()).unwrap();
        assert_eq!(*c, card(person.nick));
    }
    let view = group.tree_view().unwrap();
    assert!(view.keys.iter().all(|k| k.len() == XWING_PUBLIC_KEY_LEN));

    for nick in ["kenji", "lina", "noor", "sam"] {
        talk(&mut room, nick, format!("hi from {nick}").as_bytes());
    }

    // sam renews with a new nick, which every card shows.
    let sam = room.index("sam");
    let new_card = MemberCard {
        nick: Nick::parse("sammy").unwrap(),
        ..card("sam")
    };
    let person = &mut room.people[sam];
    let own = person
        .group
        .renew(&person.id, Some(new_card.clone()))
        .unwrap();
    let opened = room.deliver(sam, &own.bytes);
    for (i, opened) in (0..room.people.len()).filter(|i| *i != sam).zip(opened) {
        let incoming = expect_commit(opened);
        assert_eq!(incoming.change, None);
        assert_eq!(incoming.committer, room.who("sam"));
        room.people[i].group.merge_incoming(incoming).unwrap();
    }
    room.people[sam].group.merge_own().unwrap();
    room.assert_agree();
    let who = room.who("sam");
    for person in &room.people {
        let cards = person.group.cards();
        assert_eq!(cards.iter().find(|(w, _)| *w == who).unwrap().1, new_card);
    }

    // Everyone saves and reloads, then keeps talking.
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let key = room.people[0].group.room().0;
    for (person, dir) in room.people.iter().zip(&dirs) {
        let store = store(dir);
        store.update(|txn| person.group.save(txn)).unwrap();
    }
    let states: Vec<RoomState> = room
        .people
        .iter()
        .map(|p| p.group.state().clone())
        .collect();
    for ((person, dir), state) in room.people.iter_mut().zip(&dirs).zip(&states) {
        let store = EncryptedStore::open(dir.path(), PW).unwrap();
        person.group = RoomGroup::load(&store, &key).unwrap().unwrap();
        assert_eq!(person.group.state(), state);
    }
    room.assert_agree();
    for nick in ["sam", "noor", "lina", "kenji"] {
        talk(&mut room, nick, b"after reload");
    }
    let topic = RoomOp::Topic(Topic::parse("tea at five").unwrap());
    room.commit(0, topic, None);
    room.assert_agree();
    talk(&mut room, "lina", b"still here");
}

#[test]
fn every_member_has_the_same_state_after_each_op() {
    let mut room = Room::new(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (
        room.who("kenji"),
        room.who("lina"),
        room.who("noor"),
        room.who("sam"),
        room.who("yuki"),
    );
    let ops = [
        (0, RoomOp::Op(lina)),
        (0, RoomOp::Op(noor)),
        (1, RoomOp::Topic(Topic::parse("plans").unwrap())),
        (0, RoomOp::History(true)),
        (0, RoomOp::EphemeralOnly(Some(Timestamp(T0.0 + 5)))),
        (2, RoomOp::Kick(yuki)),
        (
            1,
            RoomOp::Ban {
                who: sam,
                nick: Nick::parse("sam").unwrap(),
            },
        ),
        (2, RoomOp::Unban(sam)),
        (0, RoomOp::Deop(lina)),
        (0, RoomOp::Transfer(noor)),
    ];
    for (by, op) in ops {
        let author = room.people[by].who();
        let before = room.people[by].group.state().clone();
        let expected = before.apply(author, &op).unwrap();
        let own = room.commit(by, op.clone(), None);
        assert_eq!(own.welcome, None);
        room.assert_agree();
        assert_eq!(*room.people[0].group.state(), expected);
        assert_eq!(
            room.people[0].group.state().last,
            Some(OpRecord { author, op })
        );
    }
    let state = room.people[0].group.state();
    assert_eq!(state.owner, Some(noor));
    assert_eq!(state.moderators, vec![kenji]);
    assert_eq!(state.role(&lina), Some(Role::Member));
    assert_eq!(state.members.len(), 3);
    // noor, owner now, adds someone.
    let noor_index = room.index("noor");
    room.add(noor_index, "orin");
    room.assert_agree();
    assert_eq!(room.people[0].group.state().members.len(), 4);
}

#[test]
fn a_frame_names_its_kind_and_a_false_kind_uses_nothing_up() {
    let mut room = Room::new(&["lina", "sam"]);
    let (lina, sam) = (room.index("lina"), room.index("sam"));
    let person = &mut room.people[0];
    let message = person.group.seal(&person.id, b"hi").unwrap();
    let own = person.group.renew(&person.id, None).unwrap();
    let person = &mut room.people[lina];
    let departure = person.group.propose_leave(&person.id).unwrap().proposal;
    assert_eq!(frame_kind(&message), Some(FrameKind::Application));
    assert_eq!(frame_kind(&departure), Some(FrameKind::Departure));
    assert_eq!(frame_kind(&own.bytes), Some(FrameKind::Commit));
    assert_eq!(frame_kind(b"junk"), None);

    // The commit, made to say it is a message: refused, and still readable.
    let at = 4 + 1 + usize::from(own.bytes[4]) + 8;
    assert_eq!(own.bytes[at], 3, "the content type of a commit");
    let mut forged = own.bytes.clone();
    forged[at] = 1;
    assert!(room.people[sam].group.open(&forged).is_err());
    expect_commit(room.people[sam].group.open(&own.bytes));
}

#[test]
fn a_plain_member_commits_a_departure() {
    let mut room = Room::new(&["lina", "sam", "yuki"]);
    let lina = room.index("lina");
    let lina_id = room.who("lina");
    let person = &mut room.people[lina];
    let proposal = person.group.propose_leave(&person.id).unwrap();
    // Everyone sees who leaves; sam, a plain member, commits it.
    let sam = room.index("sam");
    for (i, opened) in (0..room.people.len())
        .filter(|i| *i != lina)
        .zip(room.deliver(lina, &proposal.proposal))
    {
        match opened {
            Ok(RoomOpened::Leave { who }) => assert_eq!(who, lina_id),
            other => panic!("member {i}: expected a departure, got {other:?}"),
        }
    }
    let person = &mut room.people[sam];
    let own = person.group.commit_leave(&person.id, &proposal).unwrap();
    for i in (0..room.people.len()).filter(|i| *i != sam) {
        let incoming = expect_commit(room.people[i].group.open(&own.bytes));
        assert_eq!(
            incoming.change,
            Some(OpRecord {
                author: lina_id,
                op: RoomOp::Leave(lina_id),
            })
        );
        assert_eq!(incoming.committer, room.who("sam"));
        assert_eq!(incoming.removes_me, i == lina);
        room.people[i].group.merge_incoming(incoming).unwrap();
    }
    room.people[sam].group.merge_own().unwrap();
    room.people.remove(lina);
    room.assert_agree();
    let state = room.people[0].group.state();
    assert_eq!(state.members.len(), 3);
    assert_eq!(state.former, vec![lina_id]);
    talk(&mut room, "sam", b"bye lina");
}

#[test]
fn a_resealed_message_far_ahead_does_not_lose_the_next_ones() {
    let mut room = Room::new(&["lina", "noor", "sam"]);
    // noor reads from a group saved and loaded again.
    let dir = tempfile::tempdir().unwrap();
    let key = room.people[0].group.room().0;
    let noor = room.index("noor");
    store(&dir)
        .update(|txn| room.people[noor].group.save(txn))
        .unwrap();
    let saved = EncryptedStore::open(dir.path(), PW).unwrap();
    room.people[noor].group = RoomGroup::load(&saved, &key).unwrap().unwrap();

    // kenji made the room, lina joined it, noor loaded it; a new author each
    // time, so that none starts far ahead.
    for (from, to) in [("lina", "kenji"), ("kenji", "lina"), ("sam", "noor")] {
        let (from, to) = (room.index(from), room.index(to));
        let author = room.people[from].who();
        let person = &mut room.people[from];
        // Ten messages wait for this link, while many go out to others.
        let next: Vec<Vec<u8>> = (0..10)
            .map(|n| person.group.seal(&person.id, &[n]).unwrap())
            .collect();
        for _ in 0..500 {
            person.group.seal(&person.id, b"elsewhere").unwrap();
        }
        // A message read already, sealed again far ahead, comes first.
        let ahead = person.group.seal(&person.id, b"again").unwrap();
        let reader = &mut room.people[to].group;
        assert!(matches!(
            reader.open(&ahead),
            Ok(RoomOpened::Application { sender, .. }) if sender == author
        ));
        for (n, bytes) in (0u8..).zip(&next) {
            match reader.open(bytes) {
                Ok(RoomOpened::Application { sender, payload }) => {
                    assert_eq!((sender, payload.as_slice()), (author, &[n][..]));
                }
                other => panic!("message {n} lost: {other:?}"),
            }
        }
    }
}

#[test]
fn a_pending_join_survives_restart() {
    let mut room = Room::new(&["lina"]);
    let dir = tempfile::tempdir().unwrap();
    let orin = Identity::generate();
    let (pending, key_package) =
        RoomGroup::start_join(&orin, card("orin"), room.people[0].group.room()).unwrap();
    let key = pending.key();
    store(&dir).update(|txn| pending.save(txn)).unwrap();
    drop(pending);
    let op = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: true,
    };
    let own = room.commit(0, op, Some(&key_package));
    let store = EncryptedStore::open(dir.path(), PW).unwrap();
    let pending = PendingRoomJoin::load(&store, &key).unwrap().unwrap();
    let group = pending
        .finish(&orin, own.welcome.as_deref().unwrap(), room.who("kenji"))
        .unwrap();
    assert_eq!(group.state(), room.people[0].group.state());
    assert_eq!(group.context_hash(), room.people[0].group.context_hash());
    assert!(
        group
            .state()
            .members
            .iter()
            .any(|m| m.who == orin.public() && m.by_phrase)
    );
    // Another identity cannot take the pending join.
    let pending = PendingRoomJoin::load(&store, &key).unwrap().unwrap();
    assert!(
        pending
            .finish(
                &Identity::generate(),
                own.welcome.as_deref().unwrap(),
                room.who("kenji")
            )
            .is_err()
    );
}

#[test]
fn sizes_at_100_members_fit_in_512_kib() {
    const LIMIT: usize = 512 * 1024;
    let kenji = Identity::generate();
    let name = akiba_proto::room::RoomName::parse("crowd").unwrap();
    let mut group = RoomGroup::create(&kenji, card("kenji"), name, T0).unwrap();
    let mut largest = (0, 0);
    for n in 1..100 {
        let id = Identity::generate();
        let (_pending, key_package) =
            RoomGroup::start_join(&id, card(&format!("m{n}")), group.room()).unwrap();
        let op = RoomOp::Add {
            who: id.public(),
            at: T0,
            by_phrase: false,
        };
        let own = group.commit_op(&kenji, op, Some(&key_package)).unwrap();
        let welcome = own.welcome.as_ref().unwrap().len();
        largest = (largest.0.max(own.bytes.len()), largest.1.max(welcome));
        group.merge_own().unwrap();
    }
    assert_eq!(group.state().members.len(), 100);
    assert!(largest.0 <= LIMIT, "add commit of {} bytes", largest.0);
    assert!(largest.1 <= LIMIT, "welcome of {} bytes", largest.1);
    eprintln!(
        "largest add commit {} B, welcome {} B",
        largest.0, largest.1
    );
}

#[test]
fn an_external_commit_cannot_remove_someone_else_or_change_the_state() {
    let mut room = Room::new(&["lina", "noor", "sam"]);
    let lina = room.index("lina");
    let lina_id = Identity::from_secret_bytes(&room.people[lina].id.secret_bytes());
    let info = {
        let kenji = &mut room.people[0];
        kenji.group.group_info(&kenji.id).unwrap()
    };
    let noor_key = room.who("noor").to_bytes();
    let noor_leaf = room.people[0]
        .group
        .raw_parts()
        .1
        .members()
        .find(|m| m.signature_key == noor_key)
        .unwrap()
        .index;

    // lina comes back and takes noor out with the same commit.
    let bytes = forge_external(
        &lina_id,
        card("lina"),
        &info,
        vec![remove_proposal(noor_leaf)],
    )
    .unwrap();
    // OpenMLS already refuses it (`InvalidCommit`); the room's own rule (one
    // Remove, of the committer's old leaf) is the second barrier.
    for opened in room.deliver(lina, &bytes) {
        assert!(
            matches!(
                opened,
                Err(MlsError::Refused(Refusal::WrongProposals) | MlsError::OpenMls(_))
            ),
            "{opened:?}"
        );
    }
    room.assert_agree();

    // A change of the state cannot even be built: OpenMLS allows no
    // GroupContextExtensions proposal in an external commit.
    let mut next = room.people[0].group.state().clone();
    next.topic = Topic::parse("mine now").unwrap();
    let extensions = context_extensions(&next).unwrap();
    let change: Vec<Proposal> = staged_proposals(&mut room.people[0], |b| {
        b.propose_group_context_extensions(extensions).unwrap()
    })
    .into_iter()
    .filter(|p| matches!(p, Proposal::GroupContextExtensions(_)))
    .collect();
    assert_eq!(change.len(), 1);
    assert!(forge_external(&lina_id, card("lina"), &info, change).is_err());

    // The plain return of lina passes: a new leaf for the same identity, the
    // same state, ranked as a plain member.
    let bytes = forge_external(&lina_id, card("lina"), &info, Vec::new()).unwrap();
    let who = room.who("lina");
    for opened in room.deliver(lina, &bytes) {
        let incoming = expect_commit(opened);
        assert!(incoming.external);
        assert_eq!(incoming.committer, who);
        assert_eq!(incoming.change, None);
        assert!(!incoming.removes_me);
    }
    room.assert_agree();
}

#[test]
fn a_member_never_builds_two_commits_in_one_epoch() {
    let mut room = Room::new(&["lina"]);
    let kenji = &mut room.people[0];
    let topic = |t: &str| RoomOp::Topic(Topic::parse(t).unwrap());
    let own = kenji
        .group
        .commit_op(&kenji.id, topic("tides"), None)
        .unwrap();
    for second in [
        kenji.group.commit_op(&kenji.id, topic("reefs"), None),
        kenji.group.renew(&kenji.id, None),
    ] {
        assert!(matches!(second, Err(MlsError::PendingCommit)), "{second:?}");
    }
    // The first one is still the one pending, and once dropped another may be built.
    assert_eq!(kenji.group.pending_commit_hash(), Some(own.hash));
    kenji.group.clear_own().unwrap();
    kenji
        .group
        .commit_op(&kenji.id, topic("reefs"), None)
        .unwrap();
}

#[test]
fn room_types_never_print_names_or_addresses() {
    let shown = card("lina");
    let printed = format!("{shown:?}");
    assert!(!printed.contains("lina"), "{printed}");
    assert!(
        !printed.contains(&format!("{:?}", shown.onion)),
        "{printed}"
    );
    assert!(
        !printed.contains(&format!("{:?}", shown.client_key)),
        "{printed}"
    );
}

#[test]
fn a_failed_stage_leaves_no_pending_commit() {
    let mut room = Room::new(&["lina"]);
    let kenji = &mut room.people[0];
    let tides = || RoomOp::Topic(Topic::parse("tides").unwrap());
    kenji.group.fail_after_next_stage();
    assert!(kenji.group.commit_op(&kenji.id, tides(), None).is_err());
    assert!(!kenji.group.has_pending());
    assert_eq!(kenji.group.pending_commit_hash(), None);

    // Saved and read back, the room is not set aside, and the next commit goes.
    let dir = tempfile::tempdir().unwrap();
    let saved = store(&dir);
    saved.update(|txn| kenji.group.save(txn)).unwrap();
    let key = kenji.group.room().0;
    kenji.group = RoomGroup::load(&saved, &key).unwrap().unwrap();
    assert!(kenji.group.commit_op(&kenji.id, tides(), None).is_ok());
}
