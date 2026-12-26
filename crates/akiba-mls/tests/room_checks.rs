//! Commits a member could send without `RoomGroup`, built with OpenMLS
//! directly: every honest member refuses them before applying anything.

mod common;

use akiba_mls::card::STATE_EXTENSION;
use akiba_mls::checks::{ProposalKind, Refusal, TreeView};
use akiba_mls::room::{LeaveRequest, PendingRoomJoin, RoomGroup, RoomOpened, context_extensions};
use akiba_mls::room_checks::{check_not_in_table, check_not_in_tree, check_room_kind};
use akiba_mls::{CIPHERSUITE, IdentitySigner, MlsError, Provider};
use akiba_proto::chain::LeaveNote;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::RoomId;
use akiba_proto::room::{OpRecord, OpRefusal, RoomOp, RoomState, Topic};
use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use common::forge::reforge;
use common::room::{Person, Room, T0, card, expect_commit, forge, forge_with};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};

/// kenji owner, lina moderator, sam and yuki members.
fn den() -> Room {
    let mut room = Room::new(&["lina", "sam", "yuki"]);
    let lina = room.who("lina");
    room.commit(0, RoomOp::Op(lina), None);
    room
}

fn refusal(result: Result<RoomOpened, MlsError>) -> Refusal {
    match result {
        Err(MlsError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Every member but `by` refuses `bytes` for `expected`; nothing changed.
fn all_refuse(room: &mut Room, by: &str, bytes: &[u8], expected: Refusal) {
    let before: Vec<_> = room
        .people
        .iter()
        .map(|p| {
            (
                p.group.epoch(),
                p.group.context_hash(),
                p.group.state().clone(),
            )
        })
        .collect();
    let i = room.index(by);
    for (nick, result) in room
        .people
        .iter()
        .filter(|p| p.nick != by)
        .map(|p| p.nick)
        .collect::<Vec<_>>()
        .into_iter()
        .zip(room.deliver(i, bytes))
    {
        assert_eq!(refusal(result), expected, "refused by {nick}");
    }
    for (person, (epoch, hash, state)) in room.people.iter().zip(before) {
        assert_eq!(person.group.epoch(), epoch);
        assert_eq!(person.group.context_hash(), hash);
        assert_eq!(*person.group.state(), state);
    }
}

/// A way to fill the commit builder.
type Case<'a> = Box<dyn Fn(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial> + 'a>;

fn gce(state: &RoomState) -> Extensions<GroupContext> {
    context_extensions(state).unwrap()
}

fn leaf_of(person: &mut Person, who: PublicIdentity) -> LeafNodeIndex {
    let (_, group) = person.group.raw_parts();
    group
        .members()
        .find(|m| m.signature_key == who.to_bytes())
        .unwrap()
        .index
}

/// A KeyPackage of a newcomer, as `RoomGroup` makes it.
fn newcomer(room: &Room, nick: &str) -> (Identity, PendingRoomJoin, KeyPackage) {
    newcomer_for(room.people[0].group.room(), nick)
}

/// A KeyPackage of a newcomer to the room `id`.
fn newcomer_for(room: RoomId, nick: &str) -> (Identity, PendingRoomJoin, KeyPackage) {
    let id = Identity::generate();
    let (pending, bytes) = RoomGroup::start_join(&id, card(nick), room).unwrap();
    let key_package = KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
        .unwrap()
        .validate(Provider::new().unwrap().crypto(), ProtocolVersion::Mls10)
        .unwrap();
    (id, pending, key_package)
}

/// `state` with its counter and last change set as if `author` had made `op`.
fn claimed(state: &RoomState, author: PublicIdentity, op: RoomOp) -> RoomState {
    let mut next = state.clone();
    next.rev += 1;
    next.last = Some(OpRecord { author, op });
    next
}

#[test]
fn a_plain_member_cannot_add_kick_ban_or_change_the_state() {
    let mut room = den();
    let (kenji, sam, yuki) = (room.who("kenji"), room.who("sam"), room.who("yuki"));
    let (orin, _pending, orin_kp) = newcomer(&room, "orin");
    let orin_bytes = orin_kp.tls_serialize_detached().unwrap();
    let state = room.people[0].group.state().clone();

    // Locally, RoomGroup does not even build them.
    let person = room.get("sam");
    let not_allowed = |r: Result<_, MlsError>| {
        assert!(matches!(
            r,
            Err(MlsError::Refused(Refusal::Op(OpRefusal::NotAllowed)))
        ));
    };
    let add = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: false,
    };
    not_allowed(
        person
            .group
            .commit_op(&person.id, add.clone(), Some(&orin_bytes)),
    );
    not_allowed(person.group.commit_op(&person.id, RoomOp::Kick(yuki), None));
    let ban = RoomOp::Ban {
        who: yuki,
        nick: Nick::parse("yuki").unwrap(),
    };
    not_allowed(person.group.commit_op(&person.id, ban.clone(), None));
    let topic = RoomOp::Topic(Topic::parse("mine now").unwrap());
    not_allowed(person.group.commit_op(&person.id, topic.clone(), None));

    // Forged by sam, in sam's own name: the rules refuse them.
    let yuki_leaf = leaf_of(room.get("sam"), yuki);
    let mut kicked = state.clone();
    kicked.members.retain(|m| m.who != yuki);
    kicked.former.push(yuki);
    let bytes = forge(room.get("sam"), |b| {
        b.propose_removals([yuki_leaf])
            .propose_group_context_extensions(gce(&claimed(&kicked, sam, RoomOp::Kick(yuki))))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::Op(OpRefusal::NotAllowed));

    let mut retitled = state.clone();
    retitled.topic = Topic::parse("mine now").unwrap();
    let bytes = forge(room.get("sam"), |b| {
        b.propose_group_context_extensions(gce(&claimed(&retitled, sam, topic.clone())))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::Op(OpRefusal::NotAllowed));

    // Forged by sam in kenji's name: the change is not its committer's.
    let added = state.apply(kenji, &add).unwrap();
    let bytes = forge(room.get("sam"), |b| {
        b.propose_adds([orin_kp.clone()])
            .propose_group_context_extensions(gce(&added))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::WrongAuthor);

    let banned = state.apply(kenji, &ban).unwrap();
    let bytes = forge(room.get("sam"), |b| {
        b.propose_removals([yuki_leaf])
            .propose_group_context_extensions(gce(&banned))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::WrongAuthor);

    // A renewal that slips a state change in.
    let bytes = forge(room.get("sam"), |b| {
        b.propose_group_context_extensions(gce(&retitled)).unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::StateMismatch);
}

#[test]
fn a_state_that_does_not_match_its_op_is_refused() {
    let mut room = den();
    let (kenji, sam) = (room.who("kenji"), room.who("sam"));
    let state = room.people[0].group.state().clone();
    let topic = RoomOp::Topic(Topic::parse("tea").unwrap());
    let honest = state.apply(kenji, &topic).unwrap();

    // An extra moderator slipped into a Topic commit.
    let mut sneaky = honest.clone();
    sneaky.moderators.push(sam);
    let bytes = forge(room.get("kenji"), |b| {
        b.propose_group_context_extensions(gce(&sneaky)).unwrap()
    });
    all_refuse(&mut room, "kenji", &bytes, Refusal::StateMismatch);

    // The change counter kept, or the last change missing.
    let mut same_rev = honest.clone();
    same_rev.rev = state.rev;
    let mut no_last = honest.clone();
    no_last.last = None;
    for bad in [same_rev, no_last] {
        let bytes = forge(room.get("kenji"), |b| {
            b.propose_group_context_extensions(gce(&bad)).unwrap()
        });
        all_refuse(&mut room, "kenji", &bytes, Refusal::StateMismatch);
    }

    // A state that does not decode.
    let mut garbage = gce(&honest);
    garbage
        .add_or_replace(Extension::Unknown(
            STATE_EXTENSION,
            UnknownExtension(vec![2, 0, 1]),
        ))
        .unwrap();
    let bytes = forge(room.get("kenji"), |b| {
        b.propose_group_context_extensions(garbage).unwrap()
    });
    all_refuse(&mut room, "kenji", &bytes, Refusal::BadState);

    // The honest one passes.
    room.commit(0, topic, None);
    room.assert_agree();
}

#[test]
fn a_remove_or_add_without_its_op_is_refused() {
    let mut room = den();
    let (kenji, sam, yuki) = (room.who("kenji"), room.who("sam"), room.who("yuki"));
    let state = room.people[0].group.state().clone();
    let (sam_leaf, yuki_leaf) = {
        let kenji = room.get("kenji");
        (leaf_of(kenji, sam), leaf_of(kenji, yuki))
    };
    let topic = state
        .apply(kenji, &RoomOp::Topic(Topic::parse("x").unwrap()))
        .unwrap();
    let kick_sam = state.apply(kenji, &RoomOp::Kick(sam)).unwrap();
    let (orin, _pending, orin_kp) = newcomer(&room, "orin");
    let (other, _p, _other_kp) = newcomer(&room, "other");
    let add = |who: PublicIdentity| {
        state
            .apply(
                kenji,
                &RoomOp::Add {
                    who,
                    at: T0,
                    by_phrase: false,
                },
            )
            .unwrap()
    };

    let cases: Vec<(&str, Case<'_>)> = vec![
        (
            "remove with a topic",
            Box::new(|b| {
                b.propose_removals([sam_leaf])
                    .propose_group_context_extensions(gce(&topic))
                    .unwrap()
            }),
        ),
        (
            "remove without a state",
            Box::new(|b| b.propose_removals([sam_leaf])),
        ),
        (
            "add with a topic",
            Box::new(|b| {
                b.propose_adds([orin_kp.clone()])
                    .propose_group_context_extensions(gce(&topic))
                    .unwrap()
            }),
        ),
        (
            "add without a state",
            Box::new(|b| b.propose_adds([orin_kp.clone()])),
        ),
        (
            "add of someone else",
            Box::new(|b| {
                b.propose_adds([orin_kp.clone()])
                    .propose_group_context_extensions(gce(&add(other.public())))
                    .unwrap()
            }),
        ),
        (
            "op of an add without the add",
            Box::new(|b| {
                b.propose_group_context_extensions(gce(&add(orin.public())))
                    .unwrap()
            }),
        ),
        (
            "kick of sam removing yuki",
            Box::new(|b| {
                b.propose_removals([yuki_leaf])
                    .propose_group_context_extensions(gce(&kick_sam))
                    .unwrap()
            }),
        ),
        (
            "kick without a remove",
            Box::new(|b| b.propose_group_context_extensions(gce(&kick_sam)).unwrap()),
        ),
        (
            "kick removing two",
            Box::new(|b| {
                b.propose_removals([sam_leaf, yuki_leaf])
                    .propose_group_context_extensions(gce(&kick_sam))
                    .unwrap()
            }),
        ),
    ];
    for (name, case) in cases {
        let kenji = room.get("kenji");
        let (provider, group) = kenji.group.raw_parts();
        let built = case(group.commit_builder().consume_proposal_store(false))
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(&kenji.id),
                |_| true,
            );
        // OpenMLS builds them all: the checks must refuse them.
        let built = built.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let bytes = built
            .stage_commit(provider)
            .unwrap()
            .commit()
            .tls_serialize_detached()
            .unwrap();
        kenji.group.clear_own().unwrap();
        let i = room.index("kenji");
        for result in room.deliver(i, &bytes) {
            assert!(
                matches!(
                    result,
                    Err(MlsError::Refused(
                        Refusal::WrongProposals | Refusal::StateMismatch
                    ))
                ),
                "{name}: {result:?}"
            );
        }
        room.assert_agree();
        assert_eq!(*room.people[0].group.state(), state, "{name}");
    }
}

#[test]
fn an_identity_already_in_the_group_is_refused_even_if_absent_from_the_table() {
    let room = den();
    let state = room.people[0].group.state().clone();
    let stranger = Identity::generate().public();
    let mut view = room.people[0].group.tree_view().unwrap();
    view.identities.push(stranger);
    assert_eq!(check_not_in_table(&stranger, &state), Ok(()));
    assert_eq!(
        check_not_in_tree(&stranger, &view),
        Err(Refusal::AlreadyInTree)
    );
    assert_eq!(
        check_not_in_tree(&stranger, &room.people[0].group.tree_view().unwrap()),
        Ok(())
    );
}

#[test]
fn an_identity_already_in_the_table_is_refused_even_if_absent_from_the_group() {
    let room = den();
    let sam = room.who("sam");
    let state = room.people[0].group.state().clone();
    let view = TreeView {
        keys: Vec::new(),
        identities: vec![room.who("kenji")],
    };
    assert_eq!(check_not_in_tree(&sam, &view), Ok(()));
    assert_eq!(
        check_not_in_table(&sam, &state),
        Err(Refusal::AlreadyInTable)
    );

    // End to end: kenji asks RoomGroup to add lina again.
    let mut room = room;
    let lina = room.who("lina");
    let (_, _pending, kp) = newcomer(&room, "orin");
    let kp = kp.tls_serialize_detached().unwrap();
    let kenji = room.get("kenji");
    let add = RoomOp::Add {
        who: lina,
        at: T0,
        by_phrase: false,
    };
    assert!(kenji.group.commit_op(&kenji.id, add, Some(&kp)).is_err());
}

#[test]
fn a_departure_is_recognised_by_its_leaf_not_its_identity() {
    let mut room = den();
    let sam = room.who("sam");
    let state = room.people[0].group.state().clone();
    let left = state.apply(sam, &RoomOp::Leave(sam)).unwrap();
    let sam_leaf = leaf_of(room.get("lina"), sam);
    // lina removes sam's leaf herself and claims sam left.
    let bytes = forge(room.get("lina"), |b| {
        b.propose_removals([sam_leaf])
            .propose_group_context_extensions(gce(&left))
            .unwrap()
    });
    all_refuse(&mut room, "lina", &bytes, Refusal::NotOwnLeaf);

    // sam's own proposal, committed by yuki, but claiming yuki left.
    let yuki = room.who("yuki");
    let proposal = {
        let p = room.get("sam");
        p.group.propose_leave(&p.id).unwrap()
    };
    for person in room.people.iter_mut().filter(|p| p.nick != "sam") {
        assert!(matches!(
            person.group.open(&proposal.proposal),
            Ok(RoomOpened::Leave { who }) if who == sam
        ));
    }
    let lina = room.who("lina");
    let mut wrong = state.clone();
    wrong.members.retain(|m| m.who != sam);
    wrong.former.push(sam);
    let wrong = claimed(&wrong, lina, RoomOp::Leave(lina));
    let bytes = {
        let p = room.get("yuki");
        let (provider, group) = p.group.raw_parts();
        let bundle = group
            .commit_builder()
            .propose_group_context_extensions(gce(&wrong))
            .unwrap()
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(&p.id),
                |_| true,
            )
            .unwrap()
            .stage_commit(provider)
            .unwrap();
        let bytes = bundle.commit().tls_serialize_detached().unwrap();
        p.group.clear_own().unwrap();
        bytes
    };
    let _ = yuki;
    let i = room.index("yuki");
    for result in room.deliver(i, &bytes) {
        assert!(matches!(
            result,
            Err(MlsError::Refused(
                Refusal::NotOwnLeaf | Refusal::StateMismatch
            ))
        ));
    }
    // The honest commit of sam's proposal passes.
    let p = room.get("yuki");
    let own = p.group.commit_leave(&p.id, &proposal).unwrap();
    let i = room.index("yuki");
    room.spread(i, &own);
    room.assert_agree();
    assert!(room.people[0].group.state().former.contains(&sam));
}

#[test]
fn a_member_cannot_make_someone_else_leave() {
    let mut room = den();
    let (sam, yuki) = (room.who("sam"), room.who("yuki"));
    let state = room.people[0].group.state().clone();
    let yuki_leaf = leaf_of(room.get("sam"), yuki);

    // A standalone Remove of yuki's leaf, proposed by sam: refused, not stored.
    let proposal = {
        let p = room.get("sam");
        let (provider, group) = p.group.raw_parts();
        let (message, _) = group
            .propose_remove_member(provider, &IdentitySigner::new(&p.id), yuki_leaf)
            .unwrap();
        message.tls_serialize_detached().unwrap()
    };
    for person in room.people.iter_mut().filter(|p| p.nick != "sam") {
        assert_eq!(refusal(person.group.open(&proposal)), Refusal::NotOwnLeaf);
        assert_eq!(person.group.raw_parts().1.pending_proposals().count(), 0);
    }

    // A commit of sam removing yuki, claiming yuki left.
    let mut gone = state.clone();
    gone.members.retain(|m| m.who != yuki);
    gone.former.push(yuki);
    let bytes = forge(room.get("sam"), |b| {
        b.propose_removals([yuki_leaf])
            .propose_group_context_extensions(gce(&claimed(&gone, yuki, RoomOp::Leave(yuki))))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::NotOwnLeaf);

    // RoomGroup will not commit another member's removal as a departure either.
    let p = room.get("sam");
    let request = LeaveRequest {
        note: LeaveNote::sign(&p.id, p.group.room(), p.group.epoch()),
        proposal,
    };
    assert!(p.group.commit_leave(&p.id, &request).is_err());
    let _ = sam;
}

#[test]
fn unsupported_proposals_and_senders_are_refused() {
    use ProposalKind as K;
    for kind in [
        K::Update,
        K::PreSharedKey,
        K::ReInit,
        K::ExternalInit,
        K::SelfRemove,
        K::AppAck,
        K::Custom,
        K::Unknown,
    ] {
        assert_eq!(check_room_kind(kind), Err(Refusal::Unsupported(kind)));
    }
    for kind in [K::Add, K::Remove, K::GroupContextExtensions] {
        assert_eq!(check_room_kind(kind), Ok(()));
    }

    let mut room = den();
    let kenji = room.who("kenji");
    let state = room.people[0].group.state().clone();
    let topic = state
        .apply(kenji, &RoomOp::Topic(Topic::parse("x").unwrap()))
        .unwrap();

    // A context with one more extension, or without the required capabilities.
    let mut extra = gce(&topic);
    extra
        .add(Extension::ExternalSenders(vec![ExternalSender::new(
            room.who("sam").to_bytes().to_vec().into(),
            BasicCredential::new(b"sam".to_vec()).into(),
        )]))
        .unwrap();
    let bytes = forge(room.get("kenji"), |b| {
        b.propose_group_context_extensions(extra).unwrap()
    });
    all_refuse(&mut room, "kenji", &bytes, Refusal::UnexpectedContext);
    // Without the required capabilities, OpenMLS does not even build it.
    let mut bare = gce(&topic);
    bare.remove(ExtensionType::RequiredCapabilities);
    {
        let kenji = room.get("kenji");
        let (provider, group) = kenji.group.raw_parts();
        let built = group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_group_context_extensions(bare)
            .unwrap()
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(&kenji.id),
                |_| true,
            );
        assert!(built.is_err());
    }

    // A custom proposal: OpenMLS does not build it (no member supports it).
    // A ReInit: built, and refused by the checks.
    let custom = Proposal::Custom(Box::new(CustomProposal::new(0xF1A2, vec![1, 2, 3])));
    let reinit = Proposal::ReInit(Box::new(ReInitProposal::new(
        GroupId::from_slice(&[9; 32]),
        ProtocolVersion::Mls10,
        CIPHERSUITE,
        Extensions::empty(),
    )));
    for (proposal, expected) in [(custom, None), (reinit, Some(K::ReInit))] {
        let kenji = room.get("kenji");
        let (provider, group) = kenji.group.raw_parts();
        let built = group
            .commit_builder()
            .consume_proposal_store(false)
            .add_proposal(proposal)
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(&kenji.id),
                |_| true,
            );
        let Some(kind) = expected else {
            assert!(built.is_err());
            continue;
        };
        let bytes = built
            .unwrap()
            .stage_commit(provider)
            .unwrap()
            .commit()
            .tls_serialize_detached()
            .unwrap();
        kenji.group.clear_own().unwrap();
        all_refuse(&mut room, "kenji", &bytes, Refusal::Unsupported(kind));
    }

    // A join proposal: a public message, refused as such before anything is
    // read, like an external commit (OpenMLS cannot build one here: the
    // newcomer's leaf would lack the room's capabilities; task 10 brings the
    // external commit of a member back).
    let orin = Identity::generate();
    let join = {
        let (_, _pending, kp) = newcomer(&room, "orin");
        let group = room.people[0].group.raw_parts().1;
        JoinProposal::new::<<Provider as OpenMlsProvider>::StorageProvider>(
            kp,
            group.group_id().clone(),
            group.epoch(),
            &IdentitySigner::new(&orin),
        )
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
    };
    for result in room.deliver(usize::MAX, &join) {
        assert!(matches!(result, Err(MlsError::Malformed)));
    }
    room.assert_agree();
}

#[test]
fn a_welcome_with_a_duplicate_identity_or_a_short_key_is_refused_and_nothing_is_saved() {
    // kenji, malicious, adds sam with a forged short leaf key to his own group
    // (no check on his side), then invites orin.
    let mut room = Room::new(&["lina"]);
    let kenji_id = room.who("kenji");
    let sam = Identity::generate();
    let (_sam_pending, sam_bytes) =
        RoomGroup::start_join(&sam, card("sam"), room.people[0].group.room()).unwrap();
    let sam_kp = KeyPackageIn::tls_deserialize_exact(sam_bytes.as_slice())
        .unwrap()
        .validate(Provider::new().unwrap().crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let short = reforge(&sam_kp, &sam, None, Some(&[9u8; 32]));
    let state = room.people[0].group.state().clone();
    let with_sam = state
        .apply(
            kenji_id,
            &RoomOp::Add {
                who: sam.public(),
                at: T0,
                by_phrase: false,
            },
        )
        .unwrap();
    forge_with(room.get("kenji"), true, |b| {
        b.propose_adds([short])
            .propose_group_context_extensions(gce(&with_sam))
            .unwrap()
    });
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"pw", FAST).unwrap();
    // `base`: the state to put in the context; `None` for an Add alone, which
    // has no path, so kenji never encrypts to the short key.
    let invite = |room: &mut Room, base: Option<&RoomState>, drop: Option<PublicIdentity>| {
        let kenji_id = room.who("kenji");
        let (orin, pending, kp) = newcomer(room, "orin");
        store.update(|txn| pending.save(txn)).unwrap();
        let key = pending.key();
        std::mem::drop(pending);
        let next = base.map(|base| {
            let mut next = base
                .apply(
                    kenji_id,
                    &RoomOp::Add {
                        who: orin.public(),
                        at: T0,
                        by_phrase: false,
                    },
                )
                .unwrap();
            next.members.retain(|m| Some(m.who) != drop);
            next
        });
        let (_commit, welcome) = forge_with(room.get("kenji"), false, |b| {
            let b = b.propose_adds([kp]);
            match &next {
                Some(next) => b.propose_group_context_extensions(gce(next)).unwrap(),
                None => b,
            }
        });
        let pending = PendingRoomJoin::load(&store, &key).unwrap().unwrap();
        let result = pending.finish(&orin, &welcome.unwrap(), kenji_id);
        (key, result)
    };
    let (key, result) = invite(&mut room, None, None);
    assert!(
        matches!(
            result,
            Err(MlsError::Refused(Refusal::ShortHpkeKey { len: 32 }))
        ),
        "{result:?}"
    );
    // Nothing saved: the pending join is still there, no room record.
    assert!(PendingRoomJoin::load(&store, &key).unwrap().is_some());
    let group_id = room.people[0].group.group_id();
    let room_key = RoomId::private(&group_id).0;
    assert!(store.get(Table::MlsState, &room_key).unwrap().is_none());

    // A tree whose members are not those of the state (lina missing from it).
    let mut room = Room::new(&["lina"]);
    let state = room.people[0].group.state().clone();
    let lina = room.who("lina");
    let (_, result) = invite(&mut room, Some(&state), Some(lina));
    assert!(
        matches!(result, Err(MlsError::Refused(Refusal::MembersMismatch))),
        "{result:?}"
    );
}

#[test]
fn a_refused_commit_leaves_epoch_and_state_unchanged() {
    let mut room = den();
    let sam = room.who("sam");
    let state = room.people[0].group.state().clone();
    let mut sneaky = state.clone();
    sneaky.moderators.push(sam);
    let bytes = forge(room.get("sam"), |b| {
        b.propose_group_context_extensions(gce(&claimed(&sneaky, sam, RoomOp::Op(sam))))
            .unwrap()
    });
    all_refuse(&mut room, "sam", &bytes, Refusal::Op(OpRefusal::NotAllowed));
    // The same bytes again: still refused, nothing applied.
    let i = room.index("sam");
    for result in room.deliver(i, &bytes) {
        assert!(result.is_err());
    }
    room.assert_agree();
    // The group goes on: an honest change and messages.
    let topic = RoomOp::Topic(Topic::parse("after").unwrap());
    let own = room.commit(1, topic, None);
    let i = room.index("lina");
    assert_eq!(own.epoch + 1, room.people[i].group.epoch());
    room.assert_agree();
    let p = room.get("sam");
    let bytes = p.group.seal(&p.id, b"still talking").unwrap();
    let i = room.index("sam");
    for result in room.deliver(i, &bytes) {
        assert!(matches!(result, Ok(RoomOpened::Application { .. })));
    }
    let _ = expect_commit;
}

#[test]
fn a_departure_sent_twice_is_stored_once() {
    let mut room = den();
    let sam = room.who("sam");
    let (first, second) = {
        let p = room.get("sam");
        (
            p.group.propose_leave(&p.id).unwrap(),
            p.group.propose_leave(&p.id).unwrap(),
        )
    };
    for person in room.people.iter_mut().filter(|p| p.nick != "sam") {
        for bytes in [&first.proposal, &second.proposal] {
            assert!(matches!(
                person.group.open(bytes),
                Ok(RoomOpened::Leave { who }) if who == sam
            ));
        }
        assert_eq!(person.group.raw_parts().1.pending_proposals().count(), 1);
    }
    let p = room.get("yuki");
    let own = p.group.commit_leave(&p.id, &second).unwrap();
    let i = room.index("yuki");
    room.spread(i, &own);
    room.assert_agree();
    assert!(room.people[0].group.state().former.contains(&sam));
}

#[test]
fn a_welcome_from_a_plain_member_is_refused() {
    // sam, a plain member, adds orin in its own name with OpenMLS directly.
    let mut room = den();
    let sam = room.who("sam");
    let (orin, pending, kp) = newcomer(&room, "orin");
    let state = room.people[0].group.state().clone();
    let op = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: false,
    };
    let mut next = state.clone();
    let lina_entry = next
        .members
        .iter()
        .find(|m| m.who == room.who("lina"))
        .unwrap()
        .clone();
    let mut entry = lina_entry;
    entry.who = orin.public();
    entry.invited_by = Some(sam);
    entry.joined_at = T0;
    next.members.push(entry);
    next.members.sort_by_key(|m| m.who.to_bytes());
    let next = claimed(&next, sam, op);
    let (_commit, welcome) = forge_with(room.get("sam"), false, |b| {
        b.propose_adds([kp])
            .propose_group_context_extensions(gce(&next))
            .unwrap()
    });
    let result = pending.finish(&orin, &welcome.unwrap(), sam);
    assert!(
        matches!(result, Err(MlsError::Refused(Refusal::WrongAuthor))),
        "{result:?}"
    );
}

#[test]
fn an_add_opened_after_the_key_package_expired_still_passes() {
    // orin's KeyPackage, valid for 3 s only: the adder checks it at once, the
    // others open the commit later (catch-up, or a clock ahead).
    let mut room = Room::new(&["lina"]);
    let orin = Identity::generate();
    let provider = Provider::new().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kp = KeyPackage::builder()
        .key_package_lifetime(Lifetime::init(now - 3600, now + 3))
        .key_package_extensions(
            akiba_mls::card::key_package_extensions(room.people[0].group.room()).unwrap(),
        )
        .leaf_node_capabilities(akiba_mls::card::capabilities())
        .leaf_node_extensions(akiba_mls::card::leaf_extensions(&card("orin")).unwrap())
        .build(
            CIPHERSUITE,
            &provider,
            &IdentitySigner::new(&orin),
            akiba_mls::credential(&orin.public()),
        )
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    let op = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: false,
    };
    let own = {
        let kenji = room.get("kenji");
        kenji.group.commit_op(&kenji.id, op, Some(&kp)).unwrap()
    };
    std::thread::sleep(std::time::Duration::from_secs(4));
    room.spread(0, &own);
    room.assert_agree();
    // A later newcomer joins a tree that holds orin's expired leaf.
    room.add(0, "sam");
    room.assert_agree();
}

/// A KeyPackage `id` builds with OpenMLS directly, with `extensions`.
fn key_package_with(id: &Identity, nick: &str, extensions: Extensions<KeyPackage>) -> KeyPackage {
    KeyPackage::builder()
        .key_package_extensions(extensions)
        .leaf_node_capabilities(akiba_mls::card::capabilities())
        .leaf_node_extensions(akiba_mls::card::leaf_extensions(&card(nick)).unwrap())
        .build(
            CIPHERSUITE,
            &Provider::new().unwrap(),
            &IdentitySigner::new(id),
            akiba_mls::credential(&id.public()),
        )
        .unwrap()
        .key_package()
        .clone()
}

#[test]
fn a_key_package_bound_to_another_room_is_refused_by_every_member() {
    let mut room = den();
    let yard = Room::new(&[]).people[0].group.room();
    let kenji = room.who("kenji");
    let (orin, _pending, for_yard) = newcomer_for(yard, "orin");
    let add = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: false,
    };
    let state = room.people[0].group.state().clone();
    let added = state.apply(kenji, &add).unwrap();
    let other_room = |r: Result<_, MlsError>| {
        assert!(
            matches!(r, Err(MlsError::Refused(Refusal::OtherRoom))),
            "{:?}",
            r.err()
        );
    };

    // The owner's own RoomGroup does not commit it.
    let bytes = for_yard.tls_serialize_detached().unwrap();
    let person = room.get("kenji");
    other_room(
        person
            .group
            .commit_op(&person.id, add.clone(), Some(&bytes)),
    );

    // Forged by the owner, or with no binding, two bindings, a binding of
    // version 2: every member refuses it.
    let no_binding = key_package_with(&orin, "orin", Extensions::empty());
    let binding = |room: RoomId, version: u16| {
        Extension::Unknown(
            akiba_mls::card::BINDING_EXTENSION,
            UnknownExtension(postcard::to_allocvec(&(version, room.0)).unwrap()),
        )
    };
    let den_id = room.people[0].group.room();
    let old_binding = key_package_with(
        &orin,
        "orin",
        Extensions::single(binding(den_id, 2)).unwrap(),
    );
    let trailing = key_package_with(
        &orin,
        "orin",
        Extensions::single(Extension::Unknown(
            akiba_mls::card::BINDING_EXTENSION,
            UnknownExtension(postcard::to_allocvec(&(3u16, den_id.0, 0u8)).unwrap()),
        ))
        .unwrap(),
    );
    for kp in [for_yard, no_binding, old_binding, trailing] {
        let bytes = forge(room.get("kenji"), |b| {
            b.propose_adds([kp.clone()])
                .propose_group_context_extensions(gce(&added))
                .unwrap()
        });
        all_refuse(&mut room, "kenji", &bytes, Refusal::OtherRoom);
    }

    // With a KeyPackage for this room, the same newcomer comes in.
    let (pending, bytes) = RoomGroup::start_join(&orin, card("orin"), den_id).unwrap();
    let own = room.commit(0, add, Some(&bytes));
    let group = pending
        .finish(&orin, own.welcome.as_deref().unwrap(), kenji)
        .unwrap();
    assert_eq!(group.room(), den_id);
}

#[test]
fn a_room_made_before_version_3_keeps_its_requirements() {
    let kenji = Identity::generate();
    let group = RoomGroup::create_before_version_3(
        &kenji,
        card("kenji"),
        akiba_proto::room::RoomName::parse("#den").unwrap(),
        T0,
    )
    .unwrap();
    let mut room = Room {
        people: vec![Person {
            nick: "kenji",
            id: kenji,
            group,
        }],
    };
    room.add(0, "lina");
    room.add(0, "noor");
    let lina = room.who("lina");
    room.commit(0, RoomOp::Op(lina), None);
    room.commit(1, RoomOp::Topic(Topic::parse("old room").unwrap()), None);
    room.assert_agree();
    let legacy = |p: &mut Person| {
        let (_, group) = p.group.raw_parts();
        group.extensions().iter().any(|e| {
            matches!(e, Extension::RequiredCapabilities(c)
                if c.extension_types().len() == 2)
        })
    };
    assert!(legacy(room.get("kenji")));
    assert!(legacy(room.get("noor")));

    // A KeyPackage for another room is refused there too.
    let (orin, _pending, for_yard) = newcomer_for(Room::new(&[]).people[0].group.room(), "orin");
    let add = RoomOp::Add {
        who: orin.public(),
        at: T0,
        by_phrase: false,
    };
    let state = room.people[0].group.state().clone();
    let added = state.apply(room.who("kenji"), &add).unwrap();
    let bytes = forge(room.get("kenji"), |b| {
        let mut current = b;
        current = current.propose_adds([for_yard.clone()]);
        current
            .propose_group_context_extensions(
                akiba_mls::room_checks::next_context(&legacy_context(), &added).unwrap(),
            )
            .unwrap()
    });
    all_refuse(&mut room, "kenji", &bytes, Refusal::OtherRoom);

    // Its requirements cannot be raised (OpenMLS refuses: the old leaves do not
    // support the binding), nor those of a new room lowered.
    let mut room = den();
    let topic = RoomOp::Topic(Topic::parse("old rules").unwrap());
    let state = room.people[0].group.state().clone();
    let retitled = state.apply(room.who("kenji"), &topic).unwrap();
    let bytes = forge(room.get("kenji"), |b| {
        b.propose_group_context_extensions(
            akiba_mls::room_checks::next_context(&legacy_context(), &retitled).unwrap(),
        )
        .unwrap()
    });
    all_refuse(&mut room, "kenji", &bytes, Refusal::UnexpectedContext);
}

/// Any context of a room made before version 3: only its requirements matter.
fn legacy_context() -> Extensions<GroupContext> {
    let state = RoomState::create(
        akiba_proto::room::RoomName::parse("#den").unwrap(),
        Identity::generate().public(),
        T0,
    );
    akiba_mls::room_checks::legacy_context(&state).unwrap()
}
