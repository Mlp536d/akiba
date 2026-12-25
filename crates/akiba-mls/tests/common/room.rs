//! Members of one private room exchanging bytes, as they would over their links.

use akiba_mls::card::{MemberCard, capabilities, leaf_extensions};
use akiba_mls::room::{OwnRoomCommit, RoomGroup, RoomOpened};
use akiba_mls::{IdentitySigner, MlsError, Provider, credential};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::Timestamp;
use akiba_proto::room::{RoomName, RoomOp};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

pub const T0: Timestamp = Timestamp(1_800_000_000_000);

pub fn card(nick: &str) -> MemberCard {
    let seed = nick
        .bytes()
        .fold(7u8, |a, b| a.wrapping_mul(31).wrapping_add(b));
    MemberCard {
        nick: Nick::parse(nick).unwrap(),
        onion: [seed; 32],
        client_key: [seed.wrapping_add(1); 32],
    }
}

pub struct Person {
    pub nick: &'static str,
    pub id: Identity,
    pub group: RoomGroup,
}

impl Person {
    pub fn who(&self) -> PublicIdentity {
        self.id.public()
    }
}

/// Members of one room, kenji (the creator) first.
pub struct Room {
    pub people: Vec<Person>,
}

pub fn expect_commit(opened: Result<RoomOpened, MlsError>) -> akiba_mls::room::IncomingRoomCommit {
    match opened {
        Ok(RoomOpened::Commit(commit)) => *commit,
        other => panic!("expected a commit, got {other:?}"),
    }
}

impl Room {
    /// kenji creates `#den`, then adds each of `others` in turn.
    pub fn new(others: &[&'static str]) -> Room {
        let id = Identity::generate();
        let group =
            RoomGroup::create(&id, card("kenji"), RoomName::parse("#den").unwrap(), T0).unwrap();
        let mut room = Room {
            people: vec![Person {
                nick: "kenji",
                id,
                group,
            }],
        };
        for nick in others {
            room.add(0, nick);
        }
        room
    }

    pub fn index(&self, nick: &str) -> usize {
        self.people.iter().position(|p| p.nick == nick).unwrap()
    }

    pub fn who(&self, nick: &str) -> PublicIdentity {
        self.people[self.index(nick)].who()
    }

    pub fn get(&mut self, nick: &str) -> &mut Person {
        let i = self.index(nick);
        &mut self.people[i]
    }

    /// `by` adds a newcomer: its KeyPackage, the commit merged everywhere, its Welcome.
    pub fn add(&mut self, by: usize, nick: &'static str) {
        let id = Identity::generate();
        let room = self.people[by].group.room();
        let (pending, key_package) = RoomGroup::start_join(&id, card(nick), room).unwrap();
        let op = RoomOp::Add {
            who: id.public(),
            at: T0,
            by_phrase: false,
        };
        let own = self.commit(by, op, Some(&key_package));
        let inviter = self.people[by].who();
        let group = pending
            .finish(&id, own.welcome.as_deref().unwrap(), inviter)
            .unwrap();
        self.people.push(Person { nick, id, group });
    }

    /// `by` commits `op`; everyone else checks and merges it, then `by` merges.
    pub fn commit(&mut self, by: usize, op: RoomOp, key_package: Option<&[u8]>) -> OwnRoomCommit {
        let author = &mut self.people[by];
        let own = author.group.commit_op(&author.id, op, key_package).unwrap();
        self.spread(by, &own);
        own
    }

    /// Every other member opens and merges `own`; then its author merges it.
    pub fn spread(&mut self, by: usize, own: &OwnRoomCommit) {
        for (i, person) in self.people.iter_mut().enumerate() {
            if i == by {
                continue;
            }
            let incoming = expect_commit(person.group.open(&own.bytes));
            assert_eq!((incoming.epoch, incoming.hash), (own.epoch, own.hash));
            person.group.merge_incoming(incoming).unwrap();
        }
        self.people[by].group.merge_own().unwrap();
        self.people
            .retain(|p| p.group.state().members.iter().any(|m| m.who == p.who()));
    }

    /// Every member but `by` opens `bytes`.
    pub fn deliver(&mut self, by: usize, bytes: &[u8]) -> Vec<Result<RoomOpened, MlsError>> {
        self.people
            .iter_mut()
            .enumerate()
            .filter(|(i, _)| *i != by)
            .map(|(_, p)| p.group.open(bytes))
            .collect()
    }

    /// Every member holds the same state and the same group context.
    pub fn assert_agree(&self) {
        let first = &self.people[0].group;
        for person in &self.people[1..] {
            assert_eq!(person.group.state(), first.state(), "{}", person.nick);
            assert_eq!(person.group.context_hash(), first.context_hash());
            assert_eq!(person.group.epoch(), first.epoch());
        }
    }
}

/// A commit `person` builds with OpenMLS directly, without the checks of
/// `RoomGroup`; its pending commit is then dropped.
pub fn forge(
    person: &mut Person,
    f: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
) -> Vec<u8> {
    forge_with(person, false, f).0
}

/// Like [`forge`]; with `merge`, the commit is merged by its author (who then
/// holds whatever state it put in the context), and the Welcome is returned.
pub fn forge_with(
    person: &mut Person,
    merge: bool,
    f: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
) -> (Vec<u8>, Option<Vec<u8>>) {
    forge_raw(&person.id, &mut person.group, merge, f)
}

/// Like [`forge_with`], for the group `room` of `id`.
pub fn forge_raw(
    id: &Identity,
    room: &mut RoomGroup,
    merge: bool,
    f: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let (bytes, welcome) = {
        let (provider, group) = room.raw_parts();
        let bundle = f(group.commit_builder().consume_proposal_store(false))
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(id),
                |_| true,
            )
            .unwrap()
            .stage_commit(provider)
            .unwrap();
        let welcome = bundle
            .to_welcome_msg()
            .map(|w| w.tls_serialize_detached().unwrap());
        let bytes = bundle.commit().tls_serialize_detached().unwrap();
        if merge {
            group.merge_pending_commit(provider).unwrap();
        }
        (bytes, welcome)
    };
    if merge {
        room.resync_for_tests();
    } else {
        room.clear_own().unwrap();
    }
    (bytes, welcome)
}

/// An external commit `id` builds with OpenMLS directly from the group info
/// `info`, with `extra` proposals by value and `card` in its new leaf.
pub fn forge_external(
    id: &Identity,
    card: MemberCard,
    info: &[u8],
    extra: Vec<Proposal>,
) -> Result<Vec<u8>, String> {
    let provider = Provider::new().unwrap();
    let MlsMessageBodyIn::GroupInfo(info) =
        MlsMessageIn::tls_deserialize_exact(info).unwrap().extract()
    else {
        panic!("not a group info");
    };
    let params = LeafNodeParameters::builder()
        .with_capabilities(capabilities())
        .with_extensions(leaf_extensions(&card).unwrap())
        .build();
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let error = |e: &dyn std::fmt::Debug| format!("{e:?}");
    let (_, bundle) = MlsGroup::external_commit_builder()
        .with_config(config)
        .skip_lifetime_validation()
        .build_group(&provider, info, credential(&id.public()))
        .map_err(|e| error(&e))?
        .leaf_node_parameters(params)
        .add_proposals(extra)
        .load_psks(provider.storage())
        .map_err(|e| error(&e))?
        .build(
            provider.rand(),
            provider.crypto(),
            &IdentitySigner::new(id),
            |_| true,
        )
        .map_err(|e| error(&e))?
        .finalize(&provider)
        .map_err(|e| error(&e))?;
    Ok(bundle.commit().tls_serialize_detached().unwrap())
}

/// A Remove of the leaf at `index`, by value.
pub fn remove_proposal(index: LeafNodeIndex) -> Proposal {
    let removal = RemoveProposal::tls_deserialize_exact(index.u32().to_be_bytes()).unwrap();
    Proposal::Remove(Box::new(removal))
}

/// The proposals of a commit `person` stages with OpenMLS directly; the
/// pending commit is then dropped.
pub fn staged_proposals(
    person: &mut Person,
    f: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
) -> Vec<Proposal> {
    let proposals = {
        let (provider, group) = person.group.raw_parts();
        f(group.commit_builder().consume_proposal_store(false))
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(&person.id),
                |_| true,
            )
            .unwrap()
            .stage_commit(provider)
            .unwrap();
        group
            .pending_commit()
            .unwrap()
            .queued_proposals()
            .map(|p| p.proposal().clone())
            .collect()
    };
    person.group.clear_own().unwrap();
    proposals
}
