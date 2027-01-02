//! Invitations into a private room, by conversation and by passphrase, on an
//! in-memory bench: room hubs and links as in `room_session.rs`, and between
//! contacts the payloads of their conversation, carried as bytes.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::time::Duration;

use akiba_core::handshake::{
    Event, IssuerHandshake, JoinerHandshake, MyCard, NewContact, Outcome, PhraseInvites,
};
use akiba_core::invites::{INVITE_TTL, InviteEnv, InviteError, InviteOut, Invites, may_invite};
use akiba_core::outbox::Outbox;
use akiba_core::phrase::{Phrase, PhraseKeys};
use akiba_core::room_link::Access;
use akiba_core::room_session::{Outs, RoomHub, RoomOut};
use akiba_core::rooms::{Room, RoomBook, RoomError, RoomKeys, RoomStatus};
use akiba_core::session::Env;
use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::Quota;
use akiba_mls::branch::Chain;
use akiba_mls::room::RoomGroup;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{Lifetime, MessageMode, RoomId, Timestamp};
use akiba_proto::phrase::{AbortReason, PhraseMsg, PhraseRoom};
use akiba_proto::room::{OpRefusal, RoomName, RoomOp, Topic};
use akiba_proto::room_link::{Parts, RoomBody};
use akiba_proto::session::{DmPayload, RoomInviteId, decode_payload, encode_payload};
use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use akiba_tor::{ClientAuthSecret, OnionIdentity};
use tempfile::TempDir;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const T0: Timestamp = Timestamp(1_800_000_000_000);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn minutes(n: u64) -> Duration {
    secs(60 * n)
}

fn den() -> RoomName {
    RoomName::parse("#den").unwrap()
}

fn open_store(dir: &Path) -> EncryptedStore {
    EncryptedStore::open(dir, b"password").unwrap()
}

fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

struct Node {
    nick: &'static str,
    id: Identity,
    dir: TempDir,
    store: Option<EncryptedStore>,
    ephemeral: EphemeralStore<ManualClock>,
    outbox: Outbox,
    hub: Option<RoomHub>,
    invites: Option<Invites>,
    /// Everything the hub returned but frames.
    events: Vec<RoomOut>,
    /// Invitations shown to the person.
    asked: Vec<(RoomInviteId, PublicIdentity, RoomName)>,
    over: Vec<RoomInviteId>,
}

/// What happens to the payloads between contacts.
#[derive(Clone, Copy)]
enum Cut {
    /// `node` restarts once `count` payloads have arrived anywhere.
    Restart { after: usize, node: usize },
}

struct Bench {
    clock: ManualClock,
    nodes: Vec<Node>,
    /// Room links up.
    links: BTreeSet<(usize, usize)>,
    /// Those isolated from the room.
    away: BTreeSet<usize>,
    wire: VecDeque<(usize, usize, RoomBody)>,
    /// Contacts, and those whose conversation is open now.
    contacts: BTreeSet<(usize, usize)>,
    online: BTreeSet<(usize, usize)>,
    dm: VecDeque<(usize, usize, Vec<u8>)>,
    /// Payloads that arrived, in order.
    arrived: Vec<(usize, usize, DmPayload)>,
    cut: Option<Cut>,
    /// Adds asked of the hubs.
    adds: usize,
}

impl Bench {
    /// kenji, alone in `#den`, and the others named, none in it yet.
    fn new(names: &[&'static str]) -> Bench {
        let mut bench = Bench {
            clock: ManualClock::new(T0),
            nodes: Vec::new(),
            links: BTreeSet::new(),
            away: BTreeSet::new(),
            wire: VecDeque::new(),
            contacts: BTreeSet::new(),
            online: BTreeSet::new(),
            dm: VecDeque::new(),
            arrived: Vec::new(),
            cut: None,
            adds: 0,
        };
        let kenji = bench.spawn("kenji");
        for name in names {
            bench.spawn(name);
        }
        let keys = RoomKeys::generate();
        let group = RoomGroup::create(
            &bench.nodes[kenji].id,
            keys.card(Nick::parse("kenji").unwrap()),
            den(),
            T0,
        )
        .unwrap();
        let chain = Chain::new(group.room());
        let room = Room::new(keys, group, chain, T0).unwrap();
        bench.admit(kenji, room);
        bench
    }

    fn spawn(&mut self, nick: &'static str) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let store = EncryptedStore::create(dir.path(), b"password", FAST).unwrap();
        let invites = Invites::load(&store).unwrap();
        self.nodes.push(Node {
            nick,
            id: Identity::generate(),
            dir,
            store: Some(store),
            ephemeral: EphemeralStore::new(self.clock.clone()),
            outbox: Outbox::new(),
            hub: None,
            invites: Some(invites),
            events: Vec::new(),
            asked: Vec::new(),
            over: Vec::new(),
        });
        self.nodes.len() - 1
    }

    /// Saves `room` in the node's book, in place of an older copy, and opens
    /// its hub on it, linked to the others online.
    fn admit(&mut self, i: usize, room: Room) {
        let now = self.clock.wall();
        let previous = self.nodes[i].hub.take();
        let store = self.nodes[i].store.as_ref().unwrap();
        let mut book = RoomBook::load(store).unwrap();
        if previous.is_some() {
            assert!(book.remove(store, &room.id).unwrap());
        }
        book.insert(store, room, now).unwrap();
        let room = book.into_rooms().pop().unwrap();
        self.nodes[i].hub = Some(RoomHub::open(room));
        let me = self.who(i);
        for j in 0..self.nodes.len() {
            if j != i {
                self.links.remove(&pair(i, j));
                self.wire.retain(|(a, b, _)| pair(*a, *b) != pair(i, j));
                if let Some(hub) = self.nodes[j].hub.as_mut() {
                    hub.link_down(&me);
                }
                if self.nodes[j].hub.is_some() && !self.away.contains(&j) {
                    self.link(i, j);
                }
            }
        }
    }

    fn who(&self, i: usize) -> PublicIdentity {
        self.nodes[i].id.public()
    }

    fn at(&self, who: &PublicIdentity) -> usize {
        self.nodes
            .iter()
            .position(|n| n.id.public() == *who)
            .unwrap()
    }

    // Contacts.

    fn befriend(&mut self, a: usize, b: usize) {
        self.contacts.insert(pair(a, b));
        self.go_online(a, b);
    }

    /// Their conversation opens: each side sends again what it owes.
    fn go_online(&mut self, a: usize, b: usize) {
        if !self.contacts.contains(&pair(a, b)) || !self.online.insert(pair(a, b)) {
            return;
        }
        for (me, other) in [(a, b), (b, a)] {
            let to = self.who(other);
            let outs = self
                .invites(me, |inv, env, _| inv.resume(env, &to))
                .unwrap();
            self.handle(me, outs);
        }
    }

    fn go_offline(&mut self, a: usize, b: usize) {
        self.online.remove(&pair(a, b));
        self.dm.retain(|(x, y, _)| pair(*x, *y) != pair(a, b));
    }

    /// Runs `f` on the invitations of `i`, then does what they say.
    fn invites<T>(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut Invites, &InviteEnv<'_>, &[&Room]) -> Result<T, InviteError>,
    ) -> Result<T, InviteError> {
        let nick = Nick::parse(self.nodes[i].nick).unwrap();
        let now = self.clock.wall();
        let node = &mut self.nodes[i];
        let formers = RoomBook::load(node.store.as_ref().unwrap())
            .unwrap()
            .formers()
            .to_vec();
        let env = InviteEnv {
            me: &node.id,
            nick: &nick,
            store: node.store.as_ref().unwrap(),
            now,
            formers: &formers,
        };
        let rooms: Vec<&Room> = node.hub.iter().map(|h| h.room()).collect();
        f(node.invites.as_mut().unwrap(), &env, &rooms)
    }

    fn act(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut Invites, &InviteEnv<'_>, &[&Room]) -> Result<Vec<InviteOut>, InviteError>,
    ) {
        let outs = self.invites(i, f).unwrap();
        self.handle(i, outs);
    }

    fn invite(&mut self, by: usize, to: usize, by_phrase: bool) -> Result<(), InviteError> {
        let who = self.who(to);
        let outs = self.invites(by, |inv, env, rooms| {
            inv.invite(env, rooms[0], who, by_phrase)
        })?;
        self.handle(by, outs);
        Ok(())
    }

    fn answer(&mut self, i: usize, id: RoomInviteId, accept: bool) {
        self.nodes[i].asked.retain(|(asked, ..)| *asked != id);
        self.act(i, |inv, env, _| inv.answer(env, id, accept));
    }

    fn handle(&mut self, i: usize, outs: Vec<InviteOut>) {
        for out in outs {
            match out {
                InviteOut::Send { to, payload } => {
                    let to = self.at(&to);
                    if self.online.contains(&pair(i, to)) {
                        let bytes = encode_payload(&payload).to_vec();
                        self.dm.push_back((i, to, bytes));
                    }
                }
                InviteOut::Invited { id, from, name, .. } => {
                    self.nodes[i].asked.push((id, from, name));
                }
                InviteOut::Add {
                    room,
                    who,
                    op,
                    key_package,
                } => {
                    self.adds += 1;
                    let result =
                        self.try_call(i, |hub, env| hub.request(env, op, Some(key_package)));
                    match result {
                        Ok(()) => self
                            .invites(i, |inv, env, _| inv.adding(env, room, who))
                            .unwrap(),
                        Err(e) => {
                            self.act(i, |inv, env, _| inv.add_failed(env, room, who, &e));
                        }
                    }
                }
                InviteOut::Enter { id, room } => {
                    self.admit(i, *room);
                    self.act(i, |inv, env, _| inv.entered(env, id));
                }
                InviteOut::Over(id) => self.nodes[i].over.push(id),
            }
        }
    }

    // The room.

    fn try_call(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, ManualClock>) -> Result<Outs, RoomError>,
    ) -> Result<(), RoomError> {
        let clock = self.clock.clone();
        let node = &mut self.nodes[i];
        let hub = node.hub.as_mut().expect("a hub");
        let mut env = Env {
            me: &node.id,
            store: node.store.as_ref().unwrap(),
            ephemeral: &mut node.ephemeral,
            outbox: &mut node.outbox,
            clock: &clock,
            quota: Quota::ROOM,
        };
        let outs = f(hub, &mut env)?;
        self.carry(i, outs);
        Ok(())
    }

    fn call(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, ManualClock>) -> Result<Outs, RoomError>,
    ) {
        self.try_call(i, f).unwrap();
    }

    fn carry(&mut self, from: usize, outs: Outs) {
        let room = self.nodes[from].hub.as_ref().map(|h| h.room().id);
        for out in outs {
            match out {
                RoomOut::Send { to, body } => {
                    let to = self.at(&to);
                    if self.links.contains(&pair(from, to)) {
                        self.wire.push_back((from, to, body));
                    }
                }
                RoomOut::Hangup { to, reason } => {
                    self.nodes[from].events.push(RoomOut::Hangup { to, reason });
                    let to = self.at(&to);
                    self.unlink(from, to);
                }
                RoomOut::Joined { who, info } => {
                    let room = room.unwrap();
                    self.act(from, |inv, env, _| inv.joined(env, room, who, &info));
                }
                RoomOut::AddLost { who, by_phrase } => {
                    self.act(from, |inv, env, rooms| {
                        inv.add_lost(env, rooms[0], who, by_phrase)
                    });
                    self.nodes[from]
                        .events
                        .push(RoomOut::AddLost { who, by_phrase });
                }
                RoomOut::Lost => {
                    self.nodes[from].events.push(RoomOut::Lost);
                    self.act(from, |inv, env, rooms| inv.room_lost(env, rooms[0]));
                }
                other => self.nodes[from].events.push(other),
            }
        }
    }

    fn link(&mut self, a: usize, b: usize) {
        self.away.remove(&a);
        self.away.remove(&b);
        if self.nodes[a].hub.is_none() || self.nodes[b].hub.is_none() {
            return;
        }
        if !self.links.insert(pair(a, b)) {
            return;
        }
        for (me, other) in [(a, b), (b, a)] {
            if self.links.contains(&pair(a, b)) {
                let who = self.who(other);
                self.call(me, |hub, env| hub.link_up(env, who, Access::Member));
            }
        }
    }

    fn unlink(&mut self, a: usize, b: usize) {
        if !self.links.remove(&pair(a, b)) {
            return;
        }
        self.wire.retain(|(x, y, _)| pair(*x, *y) != pair(a, b));
        for (me, other) in [(a, b), (b, a)] {
            let who = self.who(other);
            if let Some(hub) = self.nodes[me].hub.as_mut() {
                hub.link_down(&who);
            }
        }
    }

    fn isolate(&mut self, a: usize) {
        self.away.insert(a);
        for b in 0..self.nodes.len() {
            if a != b {
                self.unlink(a, b);
            }
        }
    }

    /// Carries every frame and payload, and those they cause.
    fn deliver(&mut self) -> usize {
        let mut carried = 0;
        loop {
            if let Some((from, to, body)) = self.wire.pop_front() {
                if !self.links.contains(&pair(from, to)) || self.nodes[to].hub.is_none() {
                    continue;
                }
                carried += 1;
                assert!(carried < 100_000, "the frames never stop");
                let mut parts = Parts::default();
                let mut whole = None;
                for frame in Parts::split(&body).unwrap() {
                    whole = parts.push(&frame).unwrap();
                }
                let body = whole.unwrap();
                let from = self.who(from);
                self.call(to, |hub, env| hub.on_frame(env, from, body));
            } else if let Some((from, to, bytes)) = self.dm.pop_front() {
                carried += 1;
                let payload = decode_payload(&bytes).unwrap();
                self.arrived.push((from, to, payload.clone()));
                let sender = self.who(from);
                self.act(to, |inv, env, rooms| {
                    inv.on_payload(env, rooms, sender, payload)
                });
                if let Some(Cut::Restart { after, node }) = self.cut
                    && self.arrived.len() == after
                {
                    self.restart(node);
                }
            } else {
                return carried;
            }
        }
    }

    fn tick(&mut self) {
        for i in 0..self.nodes.len() {
            if self.nodes[i].hub.is_some() {
                self.call(i, |hub, env| hub.on_tick(env));
            }
            self.act(i, |inv, env, _| inv.on_tick(env));
        }
    }

    fn pass(&mut self, d: Duration) -> usize {
        self.clock.advance(d);
        self.tick();
        self.deliver()
    }

    /// Lets every window end, and every answer the people gave go.
    fn settle(&mut self) {
        let mut carried = self.deliver();
        let mut quiet = 0;
        for round in 0.. {
            assert!(round < 80, "the room never settles");
            let more = self.pass(secs(11));
            quiet = if carried == 0 && more == 0 {
                quiet + 1
            } else {
                0
            };
            carried = more;
            if round >= 6 && quiet >= 2 {
                return;
            }
        }
    }

    /// Closes the profile and opens it again: links and conversations are cut
    /// and come back.
    fn restart(&mut self, i: usize) {
        let contacts: Vec<_> = (0..self.nodes.len())
            .filter(|&j| self.online.contains(&pair(i, j)))
            .collect();
        for &j in &contacts {
            self.go_offline(i, j);
        }
        self.isolate(i);
        let node = &mut self.nodes[i];
        node.hub = None;
        node.invites = None;
        node.store = None;
        node.store = Some(open_store(node.dir.path()));
        node.ephemeral = EphemeralStore::new(self.clock.clone());
        node.outbox = Outbox::new();
        let store = node.store.as_ref().unwrap();
        node.invites = Some(Invites::load(store).unwrap());
        node.asked = node
            .invites
            .as_ref()
            .unwrap()
            .waiting()
            .into_iter()
            .map(|(id, from, name, _)| (id, from, name))
            .collect();
        if let Some(room) = RoomBook::load(store).unwrap().into_rooms().pop() {
            node.hub = Some(RoomHub::open(room));
        }
        self.away.remove(&i);
        for j in 0..self.nodes.len() {
            if j != i && self.nodes[j].hub.is_some() && !self.away.contains(&j) {
                self.link(i, j);
            }
        }
        for j in contacts {
            self.go_online(i, j);
        }
    }

    /// Puts the room of `i` in `status`, as saved, and opens it again.
    fn set_status(&mut self, i: usize, status: RoomStatus) {
        let now = self.clock.wall();
        let node = &mut self.nodes[i];
        node.hub = None;
        let store = node.store.as_ref().unwrap();
        let mut book = RoomBook::load(store).unwrap();
        let id = book.iter().next().unwrap().id;
        let room = book.get_mut(&id).unwrap();
        room.status = status;
        store.update(|txn| RoomBook::save(txn, room, now)).unwrap();
        node.hub = Some(RoomHub::open(book.into_rooms().pop().unwrap()));
    }

    fn room(&self, i: usize) -> &Room {
        self.nodes[i].hub.as_ref().expect("a room").room()
    }

    fn has_room(&self, i: usize) -> bool {
        self.nodes[i].hub.is_some()
    }

    /// `i` is in the room, with a live group.
    fn entered(&self, i: usize) -> bool {
        self.has_room(i)
            && self.room(i).status == RoomStatus::Active
            && self.room(i).group.is_member()
    }

    fn assert_agree(&self, members: &[usize]) {
        let first = self.room(members[0]);
        for &i in &members[1..] {
            let room = self.room(i);
            let name = self.nodes[i].nick;
            assert_eq!(room.group.epoch(), first.group.epoch(), "{name}: epoch");
            assert_eq!(room.group.state(), first.group.state(), "{name}: state");
            assert_eq!(room.chain.head(), first.chain.head(), "{name}: head");
        }
    }

    fn members(&self, i: usize) -> usize {
        self.room(i).group.state().members.len()
    }

    fn idle(&self, i: usize) -> bool {
        self.nodes[i].invites.as_ref().unwrap().is_empty()
    }

    /// The person accepts every invitation shown, until nothing moves.
    fn accept_all(&mut self, i: usize) {
        for _ in 0..10 {
            self.settle();
            let asked: Vec<_> = self.nodes[i].asked.iter().map(|(id, ..)| *id).collect();
            if asked.is_empty() {
                return;
            }
            for id in asked {
                self.answer(i, id, true);
            }
        }
    }

    /// Calls again those not linked, as the runtime does: a newcomer may
    /// have called a member who did not have it yet.
    fn relink(&mut self) {
        for a in 0..self.nodes.len() {
            for b in a + 1..self.nodes.len() {
                if !self.away.contains(&a) && !self.away.contains(&b) {
                    self.link(a, b);
                }
            }
        }
        self.settle();
    }

    fn say_heard(&mut self, from: usize, to: usize) {
        self.relink();
        let before = self.nodes[to].events.len();
        let body = akiba_proto::message::Body::Text(format!("hi from {from}"));
        self.call(from, |hub, env| {
            hub.send(env, MessageMode::Ephemeral(Lifetime::DEFAULT), body)
        });
        self.settle();
        let heard = self.nodes[to].events[before..]
            .iter()
            .any(|e| matches!(e, RoomOut::Deliver(m) if m.message.author == self.who(from)));
        assert!(
            heard,
            "{} heard {}",
            self.nodes[to].nick, self.nodes[from].nick
        );
    }

    fn sent_to(&self, to: usize, wanted: impl Fn(&DmPayload) -> bool) -> usize {
        self.arrived
            .iter()
            .filter(|(_, t, p)| *t == to && wanted(p))
            .count()
    }
}

#[test]
fn an_accepted_invitation_enters_the_room() {
    let mut bench = Bench::new(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, from, name) = bench.nodes[lina].asked[0].clone();
    assert_eq!((from, name), (bench.who(kenji), den()));
    assert!(!bench.has_room(lina), "nothing before the answer");

    bench.answer(lina, id, true);
    bench.settle();
    assert!(bench.entered(lina));
    bench.assert_agree(&[kenji, lina]);
    let state = bench.room(lina).group.state().clone();
    let entry = state
        .members
        .iter()
        .find(|m| m.who == bench.who(lina))
        .unwrap();
    assert_eq!(entry.invited_by, Some(bench.who(kenji)));
    assert!(!entry.by_phrase);
    assert!(bench.idle(kenji) && bench.idle(lina));
    // Once in, the invitation is over for the window of the one invited.
    assert!(bench.nodes[kenji].over.is_empty());
    assert_eq!(bench.nodes[lina].over, [id]);
    bench.say_heard(lina, kenji);
    bench.say_heard(kenji, lina);

    // Invited again once in: the invitation is refused first, and one that
    // still comes is ignored.
    assert!(matches!(
        bench.invite(kenji, lina, false),
        Err(InviteError::Refused(OpRefusal::AlreadyMember))
    ));
    let payload = DmPayload::RoomInvite {
        id: RoomInviteId([9; 16]),
        room: bench.room(kenji).id,
        name: den(),
        members: 2,
        by_phrase: true,
    };
    let sender = bench.who(kenji);
    bench.act(lina, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert!(bench.nodes[lina].asked.is_empty());
    assert!(bench.idle(lina));
}

#[test]
fn an_invitation_under_another_name_does_not_bring_in() {
    let mut bench = Bench::new(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    // kenji's client says #book for the room called #den.
    let book = RoomName::parse("#book").unwrap();
    for (_, _, bytes) in bench.dm.iter_mut() {
        if let Ok(DmPayload::RoomInvite {
            id,
            room,
            members,
            by_phrase,
            ..
        }) = decode_payload(bytes)
        {
            let forged = DmPayload::RoomInvite {
                id,
                room,
                name: book.clone(),
                members,
                by_phrase,
            };
            *bytes = encode_payload(&forged).to_vec();
        }
    }
    bench.settle();
    let (id, _, name) = bench.nodes[lina].asked[0].clone();
    assert_eq!(name, book);
    bench.answer(lina, id, true);
    bench.settle();
    assert!(!bench.has_room(lina), "never in a room it did not accept");
    assert_eq!(bench.nodes[kenji].over, [id]);
    assert!(bench.idle(lina));
}

#[test]
fn a_declined_invitation_leaves_no_trace_of_its_room() {
    let mut bench = Bench::new(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, ..) = bench.nodes[lina].asked[0].clone();
    let room = bench.room(kenji).id;
    let saved = |bench: &Bench| {
        let store = bench.nodes[lina].store.as_ref().unwrap();
        let record = store.get(Table::Rooms, b"invites").unwrap().unwrap();
        let holds = |needle: &[u8]| record.windows(needle.len()).any(|w| w == needle);
        (holds(&room.0), holds(den().as_str().as_bytes()))
    };
    // The invitation asked is kept whole until it is answered.
    assert_eq!(saved(&bench), (true, true));
    bench.answer(lina, id, false);
    bench.settle();
    assert_eq!(saved(&bench), (false, false));
}

#[test]
fn a_declined_invitation_changes_nothing() {
    let mut bench = Bench::new(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, ..) = bench.nodes[lina].asked[0].clone();
    let epoch = bench.room(kenji).group.epoch();
    bench.answer(lina, id, false);
    bench.settle();
    assert_eq!(bench.nodes[kenji].over, [id]);
    assert!(!bench.has_room(lina));
    assert_eq!(bench.room(kenji).group.epoch(), epoch);
    assert_eq!(bench.members(kenji), 1);
    assert!(bench.idle(kenji) && bench.idle(lina));

    // The same invitation coming again is answered the same way, without
    // asking.
    let payload = DmPayload::RoomInvite {
        id,
        room: bench.room(kenji).id,
        name: den(),
        members: 1,
        by_phrase: false,
    };
    let sender = bench.who(kenji);
    bench.act(lina, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert!(bench.nodes[lina].asked.is_empty());
    assert_eq!(
        bench.sent_to(kenji, |p| matches!(
            p,
            DmPayload::RoomAnswer {
                key_package: None,
                ..
            }
        )),
        2
    );

    // Unanswered, an invitation ends after a week, on both sides.
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, ..) = bench.nodes[lina].asked[0].clone();
    bench.clock.advance(INVITE_TTL);
    bench.settle();
    assert!(bench.nodes[kenji].over.contains(&id));
    assert!(bench.nodes[lina].over.contains(&id));
    assert!(bench.idle(kenji) && bench.idle(lina));
}

#[test]
fn a_plain_member_cannot_invite() {
    let mut bench = Bench::new(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    bench.befriend(kenji, lina);
    bench.befriend(lina, sam);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    assert!(bench.entered(lina));

    assert!(matches!(
        bench.invite(lina, sam, false),
        Err(InviteError::Refused(OpRefusal::NotAllowed))
    ));
    assert!(may_invite(bench.room(lina), &bench.who(lina), None).is_err());
    assert!(may_invite(bench.room(kenji), &bench.who(kenji), None).is_ok());

    // An invitation lina makes up anyway: sam's answer finds nothing to add.
    let payload = DmPayload::RoomInvite {
        id: RoomInviteId([5; 16]),
        room: bench.room(lina).id,
        name: den(),
        members: 2,
        by_phrase: false,
    };
    let sender = bench.who(lina);
    bench.act(sam, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.accept_all(sam);
    assert!(!bench.has_room(sam));
    assert_eq!(bench.members(kenji), 2);
    assert!(bench.idle(lina));

    // A moderator may, and one no longer moderator may not.
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    assert!(may_invite(bench.room(lina), &bench.who(lina), Some(&bench.who(sam))).is_ok());
    assert!(matches!(
        may_invite(bench.room(lina), &bench.who(lina), Some(&bench.who(kenji))),
        Err(InviteError::Refused(OpRefusal::AlreadyMember))
    ));
}

#[test]
fn a_key_package_of_someone_else_is_refused() {
    let mut bench = Bench::new(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    bench.befriend(kenji, lina);
    bench.befriend(kenji, noor);
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, ..) = bench.nodes[lina].asked[0].clone();
    let epoch = bench.room(kenji).group.epoch();

    // noor answers lina's invitation: nothing happens.
    let keys = RoomKeys::generate();
    let card = keys.card(Nick::parse("noor").unwrap());
    let den_id = bench.room(kenji).id;
    let (_, noor_package) = RoomGroup::start_join(&bench.nodes[noor].id, card, den_id).unwrap();
    let payload = DmPayload::RoomAnswer {
        id,
        key_package: Some(noor_package),
    };
    let sender = bench.who(noor);
    bench.act(kenji, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert_eq!(bench.room(kenji).group.epoch(), epoch);
    assert!(bench.nodes[kenji].over.is_empty());

    // lina answers with sam's KeyPackage: refused before the room sees it,
    // and the invitation is over.
    let keys = RoomKeys::generate();
    let card = keys.card(Nick::parse("sam").unwrap());
    let (_, sam_package) = RoomGroup::start_join(&bench.nodes[sam].id, card, den_id).unwrap();
    let payload = DmPayload::RoomAnswer {
        id,
        key_package: Some(sam_package),
    };
    let sender = bench.who(lina);
    bench.act(kenji, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert_eq!(bench.room(kenji).group.epoch(), epoch);
    assert_eq!(bench.members(kenji), 1);
    assert_eq!(bench.adds, 0);
    assert_eq!(bench.nodes[kenji].over, [id]);
    assert!(bench.nodes[lina].over.contains(&id));
    assert!(bench.idle(kenji) && bench.idle(lina));

    // So is a KeyPackage that does not read.
    bench.invite(kenji, lina, false).unwrap();
    bench.settle();
    let (id, ..) = bench.nodes[lina].asked[0].clone();
    let payload = DmPayload::RoomAnswer {
        id,
        key_package: Some(vec![7; 300]),
    };
    bench.act(kenji, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert_eq!(bench.members(kenji), 1);
    assert!(bench.nodes[kenji].over.contains(&id));
}

/// kenji invites lina, she accepts; with `cut`, someone restarts on the way.
fn invitation_with(cut: Option<Cut>) -> Bench {
    let mut bench = Bench::new(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.befriend(kenji, lina);
    bench.cut = cut;
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    for _ in 0..3 {
        bench.pass(minutes(6));
        bench.settle();
    }
    bench
}

#[test]
fn a_restart_of_either_side_at_any_step_still_ends_in_the_room() {
    let payloads = invitation_with(None).arrived.len();
    assert!(payloads >= 4, "invite, answer, welcome, entered");
    for node in [0, 1] {
        for after in 1..=payloads {
            let bench = invitation_with(Some(Cut::Restart { after, node }));
            let at = format!(
                "restart of {} after payload {after}",
                bench.nodes[node].nick
            );
            assert!(bench.entered(1), "{at}");
            bench.assert_agree(&[0, 1]);
            assert!(bench.idle(0) && bench.idle(1), "{at}");
            assert!(bench.nodes[0].over.is_empty(), "{at}");
            // Entered once: one end for the window of the one invited.
            assert_eq!(bench.nodes[1].over.len(), 1, "{at}");
        }
    }
    // Before the answer: the invitation is still shown after a restart.
    let mut bench = Bench::new(&["lina"]);
    bench.befriend(0, 1);
    bench.invite(0, 1, false).unwrap();
    bench.settle();
    bench.restart(1);
    assert_eq!(bench.nodes[1].asked.len(), 1);
    bench.accept_all(1);
    assert!(bench.entered(1));
}

#[test]
fn an_invitation_of_someone_banned_meanwhile_is_withdrawn() {
    let mut bench = Bench::new(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    bench.befriend(kenji, sam);
    bench.invite(kenji, sam, false).unwrap();
    bench.settle();
    let ban = RoomOp::Ban {
        who: bench.who(sam),
        nick: Nick::parse("sam").unwrap(),
    };
    bench.call(kenji, |hub, env| hub.request(env, ban, None));
    bench.settle();
    let (id, ..) = bench.nodes[sam].asked[0].clone();
    bench.answer(sam, id, true);
    bench.settle();
    assert!(!bench.has_room(sam));
    assert_eq!(bench.nodes[kenji].over, [id]);
    assert_eq!(bench.nodes[sam].over, [id]);
    assert!(bench.idle(kenji) && bench.idle(sam));
    assert!(matches!(
        bench.invite(kenji, sam, false),
        Err(InviteError::Refused(OpRefusal::Banned))
    ));

    // A moderator who lost the role meanwhile: withdrawn too.
    bench.befriend(kenji, lina);
    bench.befriend(lina, noor);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    bench.invite(lina, noor, false).unwrap();
    bench.settle();
    let deop = RoomOp::Deop(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, deop, None));
    bench.settle();
    let (id, ..) = bench.nodes[noor].asked[0].clone();
    bench.answer(noor, id, true);
    bench.settle();
    assert!(!bench.has_room(noor));
    assert!(bench.nodes[lina].over.contains(&id));
    assert!(bench.nodes[noor].over.contains(&id));
    assert_eq!(bench.members(kenji), 2);
}

// Passphrases.

struct Exchange {
    issuer: IssuerHandshake,
    joiner: JoinerHandshake,
}

fn card() -> MyCard {
    MyCard {
        onion: OnionIdentity::generate().address(),
        reach_key: ClientAuthSecret::generate(),
    }
}

fn one(mut outcome: Outcome) -> PhraseMsg {
    assert_eq!(outcome.send.len(), 1);
    outcome.send.remove(0)
}

impl Bench {
    /// The room of `i`, as its phrase names it.
    fn phrase_room(&self, i: usize) -> PhraseRoom {
        PhraseRoom {
            id: self.room(i).id,
            name: self.room(i).group.state().name.clone(),
        }
    }

    /// `issuer` gives a phrase, for `room` or for a contact only; `joiner`
    /// types it. Up to the codes on both screens.
    fn exchange(&mut self, issuer: usize, joiner: usize, room: Option<PhraseRoom>) -> Exchange {
        let keys = PhraseKeys::derive_with(&Phrase::generate(), &FAST).unwrap();
        let me = &self.nodes[issuer];
        let mut handshake =
            IssuerHandshake::new(&keys, me.id.public(), Nick::parse(me.nick).unwrap(), card());
        if let Some(room) = room {
            handshake = handshake.for_room(room);
        }
        let other = &self.nodes[joiner];
        let (mut joining, hello) =
            JoinerHandshake::new(&keys, &other.id, Nick::parse(other.nick).unwrap(), card())
                .unwrap();
        let offer = one(handshake.on_msg(hello).unwrap());
        let reveal = one(joining.on_msg(&other.id, offer).unwrap());
        handshake.on_msg(reveal).unwrap();
        Exchange {
            issuer: handshake,
            joiner: joining,
        }
    }

    /// Both confirm: the two become contacts, and the room phrase's invitation
    /// follows, as the runtime makes it.
    fn confirm(&mut self, issuer: usize, joiner: usize, mut exchange: Exchange) {
        let (a, b) = (&self.nodes[issuer].id, &self.nodes[joiner].id);
        let sent = exchange.issuer.confirm(a).unwrap();
        for msg in sent.send {
            assert!(exchange.joiner.on_msg(b, msg).unwrap().event.is_none());
        }
        let Outcome { send, event } = exchange.joiner.confirm(b).unwrap();
        let Some(Event::Done(joined)) = event else {
            panic!("the joiner has the contact");
        };
        let mut done = None;
        for msg in send {
            done = exchange.issuer.on_msg(msg).unwrap().event;
        }
        let Some(Event::Done(issued)) = done else {
            panic!("the issuer has the contact");
        };
        self.contacts_made(issuer, joiner, *issued, *joined);
    }

    fn contacts_made(
        &mut self,
        issuer: usize,
        joiner: usize,
        issued: NewContact,
        joined: NewContact,
    ) {
        assert_eq!(issued.room, joined.room);
        let room = joined.room.clone();
        self.befriend(issuer, joiner);
        let peer = self.who(issuer);
        self.invites(joiner, |inv, env, _| inv.phrase_done(env, peer, room))
            .unwrap();
        if issued.room.is_some() {
            self.invite(issuer, joiner, true).unwrap();
        }
    }
}

#[test]
fn a_room_phrase_makes_a_contact_and_a_member_after_both_confirm() {
    let mut bench = Bench::new(&["sam"]);
    let (kenji, sam) = (0, 1);
    let exchange = bench.exchange(kenji, sam, Some(bench.phrase_room(kenji)));
    bench.confirm(kenji, sam, exchange);
    bench.settle();
    assert!(bench.nodes[sam].asked.is_empty(), "accepted without asking");
    assert!(bench.entered(sam));
    bench.assert_agree(&[kenji, sam]);
    let state = bench.room(kenji).group.state().clone();
    let entry = state
        .members
        .iter()
        .find(|m| m.who == bench.who(sam))
        .unwrap();
    assert!(entry.by_phrase);
    assert_eq!(entry.invited_by, Some(bench.who(kenji)));
    assert!(bench.contacts.contains(&pair(kenji, sam)));
    assert!(bench.idle(kenji) && bench.idle(sam));
    bench.say_heard(sam, kenji);
}

#[test]
fn different_codes_or_a_used_expired_cancelled_phrase_let_nobody_in() {
    let mut bench = Bench::new(&["sam"]);
    let (kenji, sam) = (0, 1);
    // sam sees another code and says so: no contact, no member.
    let mut exchange = bench.exchange(kenji, sam, Some(bench.phrase_room(kenji)));
    let abort = exchange.joiner.reject();
    let outcome = exchange.issuer.on_msg(abort).unwrap();
    assert!(matches!(
        outcome.event,
        Some(Event::Aborted(AbortReason::CodeMismatch))
    ));
    assert!(exchange.issuer.confirm(&bench.nodes[kenji].id).is_err());
    // And the other way round.
    let mut exchange = bench.exchange(kenji, sam, Some(bench.phrase_room(kenji)));
    let abort = exchange.issuer.reject();
    let outcome = exchange.joiner.on_msg(&bench.nodes[sam].id, abort).unwrap();
    assert!(matches!(
        outcome.event,
        Some(Event::Aborted(AbortReason::CodeMismatch))
    ));
    bench.settle();
    assert!(!bench.has_room(sam));
    assert!(!bench.contacts.contains(&pair(kenji, sam)));

    // A phrase used, expired or cancelled starts no exchange at all.
    let mut phrases = PhraseInvites::new();
    let (now, mono) = (bench.clock.wall(), bench.clock.mono());
    let (used, _) = phrases.issue(now, mono);
    phrases.admit(used, now, mono).unwrap();
    assert_eq!(phrases.admit(used, now, mono), Err(AbortReason::Used));
    let (expired, _) = phrases.issue(now, mono);
    let late = mono + minutes(61);
    let late_wall = Timestamp(now.0 + 61 * 60_000);
    assert_eq!(
        phrases.admit(expired, late_wall, late),
        Err(AbortReason::Expired)
    );
    let (cancelled, _) = phrases.issue(now, mono);
    phrases.cancel(cancelled);
    assert_eq!(
        phrases.admit(cancelled, now, mono),
        Err(AbortReason::Cancelled)
    );

    // Without an exchange just ended, an invitation by phrase is only shown.
    bench.befriend(kenji, sam);
    bench.invite(kenji, sam, true).unwrap();
    bench.settle();
    assert_eq!(bench.nodes[sam].asked.len(), 1);
    assert!(!bench.has_room(sam));
}

#[test]
fn a_contact_phrase_never_accepts_a_room_by_itself() {
    let mut bench = Bench::new(&["sam", "yuki"]);
    let (kenji, sam, yuki) = (0, 1, 2);
    // A contact phrase, then an invitation said to come from it: shown, not
    // taken.
    let exchange = bench.exchange(kenji, sam, None);
    bench.confirm(kenji, sam, exchange);
    bench.invite(kenji, sam, true).unwrap();
    bench.settle();
    assert_eq!(bench.nodes[sam].asked.len(), 1);
    assert!(!bench.has_room(sam));

    // A room phrase is taken once, within ten minutes, for the room it named.
    let other = PhraseRoom {
        id: RoomId([7; 32]),
        name: RoomName::parse("#other").unwrap(),
    };
    let exchange = bench.exchange(kenji, yuki, Some(other));
    let (a, b) = (&bench.nodes[kenji].id, &bench.nodes[yuki].id);
    let mut exchange = exchange;
    let sent = exchange.issuer.confirm(a).unwrap();
    for msg in sent.send {
        exchange.joiner.on_msg(b, msg).unwrap();
    }
    let Outcome { send, event } = exchange.joiner.confirm(b).unwrap();
    let Some(Event::Done(joined)) = event else {
        panic!("contact");
    };
    for msg in send {
        exchange.issuer.on_msg(msg).unwrap();
    }
    bench.befriend(kenji, yuki);
    let peer = bench.who(kenji);
    let named = joined.room.clone();
    bench
        .invites(yuki, |inv, env, _| inv.phrase_done(env, peer, named))
        .unwrap();
    // Another room than the one named: declined, never shown.
    bench.invite(kenji, yuki, true).unwrap();
    bench.settle();
    assert!(bench.nodes[yuki].asked.is_empty());
    assert!(!bench.has_room(yuki));

    // Too late: shown.
    let mut bench = Bench::new(&["yuki"]);
    let (kenji, yuki) = (0, 1);
    let exchange = bench.exchange(kenji, yuki, Some(bench.phrase_room(kenji)));
    bench.confirm(kenji, yuki, exchange);
    bench.go_offline(kenji, yuki);
    bench.clock.advance(minutes(11));
    bench.go_online(kenji, yuki);
    bench.settle();
    assert_eq!(bench.nodes[yuki].asked.len(), 1);
    assert!(!bench.has_room(yuki));
}

#[test]
fn an_add_lost_with_its_branch_is_done_again_without_asking() {
    let mut bench = Bench::new(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    bench.befriend(kenji, lina);
    bench.befriend(lina, sam);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();

    // Apart, lina brings sam in, and kenji changes the topic.
    bench.unlink(kenji, lina);
    bench.away.insert(kenji);
    bench.invite(lina, sam, true).unwrap();
    bench.accept_all(sam);
    assert!(bench.entered(sam));
    let topic = RoomOp::Topic(Topic::parse("kenji's side").unwrap());
    bench.call(kenji, |hub, env| hub.request(env, topic, None));
    bench.settle();
    let asked = bench.nodes[sam].asked.len();

    // They meet: kenji's branch wins, sam's arrival is lost and made again.
    bench.link(kenji, lina);
    bench.link(kenji, sam);
    for _ in 0..4 {
        bench.settle();
        bench.pass(minutes(11));
    }
    bench.settle();
    assert!(
        bench.nodes[lina].events.iter().any(
            |e| matches!(e, RoomOut::AddLost { who, by_phrase: true } if *who == bench.who(sam))
        )
    );
    assert!(
        bench.nodes[sam]
            .events
            .iter()
            .any(|e| matches!(e, RoomOut::Lost))
    );
    assert_eq!(bench.nodes[sam].asked.len(), asked, "not asked again");
    assert!(bench.entered(sam));
    bench.assert_agree(&[kenji, lina, sam]);
    assert_eq!(bench.room(sam).group.state().topic.as_str(), "kenji's side");
    let state = bench.room(kenji).group.state().clone();
    let entry = state
        .members
        .iter()
        .find(|m| m.who == bench.who(sam))
        .unwrap();
    assert_eq!(entry.invited_by, Some(bench.who(lina)));
    assert!(entry.by_phrase);
    assert!(bench.idle(lina) && bench.idle(sam));
    bench.say_heard(sam, kenji);
}

#[test]
fn a_lost_room_is_taken_back_only_from_whoever_added_one() {
    let mut bench = Bench::new(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    bench.befriend(kenji, lina);
    bench.befriend(lina, sam);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    let room = bench.room(lina).id;
    let invite = |n: u8| DmPayload::RoomInvite {
        id: RoomInviteId([n; 16]),
        room,
        name: den(),
        members: 2,
        by_phrase: false,
    };
    let taken = |bench: &Bench| {
        bench.sent_to(kenji, |p| {
            matches!(
                p,
                DmPayload::RoomAnswer {
                    key_package: Some(_),
                    ..
                }
            )
        }) + bench.sent_to(sam, |p| {
            matches!(
                p,
                DmPayload::RoomAnswer {
                    key_package: Some(_),
                    ..
                }
            )
        })
    };
    let before = taken(&bench);

    // In the room: neither is taken, nor shown.
    for (from, n) in [(sam, 1), (kenji, 2)] {
        let sender = bench.who(from);
        let payload = invite(n);
        bench.act(lina, |inv, env, rooms| {
            inv.on_payload(env, rooms, sender, payload)
        });
    }
    bench.settle();
    assert!(bench.nodes[lina].asked.is_empty());
    assert_eq!(taken(&bench), before);

    // Lost: from sam, it is only shown; from kenji, who had added lina, it
    // is taken at once.
    bench.set_status(lina, RoomStatus::Lost);
    let sender = bench.who(sam);
    let payload = invite(3);
    bench.act(lina, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert_eq!(bench.nodes[lina].asked.len(), 1);
    assert_eq!(taken(&bench), before);
    let sender = bench.who(kenji);
    let payload = invite(4);
    bench.act(lina, |inv, env, rooms| {
        inv.on_payload(env, rooms, sender, payload)
    });
    bench.settle();
    assert_eq!(taken(&bench), before + 1);
}

/// lina, a moderator of kenji's room, invites noor, who accepts: lina's Add
/// is staged while she is cut from the room, not merged yet.
fn lina_adds_noor() -> Bench {
    let mut bench = Bench::new(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    bench.relink();
    assert!(bench.entered(lina));
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    bench.befriend(lina, noor);
    bench.invite(lina, noor, false).unwrap();
    bench.deliver();
    let (id, ..) = bench.nodes[noor].asked[0].clone();
    let adds = bench.adds;
    bench.isolate(lina);
    bench.answer(noor, id, true);
    bench.deliver();
    assert_eq!(bench.adds, adds + 1, "lina's Add is staged");
    assert!(bench.room(lina).pending().is_some());
    bench
}

#[test]
fn the_pending_add_is_sealed_with_the_room() {
    let bench = lina_adds_noor();
    let (lina, noor) = (1, 2);
    let store = bench.nodes[lina].store.as_ref().unwrap();
    let room = RoomBook::load(store).unwrap().into_rooms().pop().unwrap();
    let add = room
        .pending()
        .unwrap()
        .add
        .as_ref()
        .expect("kept with the commit");
    assert!(matches!(add.op, RoomOp::Add { who, .. } if who == bench.who(noor)));
    assert!(!add.key_package.is_empty());
}

#[test]
fn an_add_lost_while_closed_is_made_again() {
    let mut bench = lina_adds_noor();
    let (kenji, lina, noor) = (0, 1, 2);
    // lina closes the app before her window ends, for an hour, and kenji
    // changes the topic in the same epoch meanwhile.
    bench.go_offline(lina, kenji);
    bench.go_offline(lina, noor);
    bench.nodes[lina].hub = None;
    bench.clock.advance(minutes(60));
    let tides = RoomOp::Topic(Topic::parse("tides").unwrap());
    bench.call(kenji, |hub, env| hub.request(env, tides, None));
    bench.settle();
    // She opens it again: kenji's change comes first, her Add loses.
    let reopened = bench.clock.wall();
    bench.restart(lina);
    bench.go_online(lina, kenji);
    bench.go_online(lina, noor);
    bench.deliver();
    for _ in 0..12 {
        bench.pass(secs(10));
    }
    assert!(bench.entered(noor), "in within 2 minutes, not 7 days");
    bench.relink();
    bench.assert_agree(&[kenji, lina, noor]);
    // Dated when it was made again: what was written while lina was away is
    // not noor's.
    let state = bench.room(noor).group.state().clone();
    let entry = state.members.iter().find(|m| m.who == bench.who(noor));
    assert!(entry.unwrap().joined_at >= reopened);
}

// Plan 4, task 3: invitations bound to their room.

#[test]
fn an_agreement_naming_another_room_is_refused() {
    let mut bench = Bench::new(&["sam"]);
    let (kenji, sam) = (0, 1);
    // The phrase named a room also called #den, not kenji's.
    let twin = PhraseRoom {
        id: RoomId([7; 32]),
        name: den(),
    };
    let exchange = bench.exchange(kenji, sam, Some(twin));
    bench.confirm(kenji, sam, exchange);
    bench.settle();
    // Declined at once: never shown, never entered, over on kenji's side.
    assert!(bench.nodes[sam].asked.is_empty());
    assert!(!bench.has_room(sam));
    assert_eq!(bench.nodes[kenji].over.len(), 1);
    assert_eq!(bench.members(kenji), 1);
    // A late copy is declined the same way.
    bench.go_offline(kenji, sam);
    bench.go_online(kenji, sam);
    bench.settle();
    assert!(bench.nodes[sam].asked.is_empty() && !bench.has_room(sam));
}

#[test]
fn an_invitation_with_a_wrong_member_count_is_refused_at_the_welcome() {
    // Off by 2, or a quarter, is those who came or left meanwhile.
    assert!(akiba_core::invites::counts_agree(6, 7));
    assert!(akiba_core::invites::counts_agree(6, 9));
    assert!(!akiba_core::invites::counts_agree(6, 10));
    assert!(akiba_core::invites::counts_agree(40, 51));
    assert!(!akiba_core::invites::counts_agree(40, 52));
    assert!(!akiba_core::invites::counts_agree(3, 91));
    assert!(!akiba_core::invites::counts_agree(90, 4));

    let mut bench = Bench::new(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    bench.befriend(kenji, lina);
    bench.invite(kenji, lina, false).unwrap();
    bench.accept_all(lina);
    bench.befriend(kenji, sam);
    bench.invite(kenji, sam, false).unwrap();
    // On the way, the invitation says 40 members, not 2.
    for (_, to, bytes) in bench.dm.iter_mut() {
        if *to != sam {
            continue;
        }
        if let Ok(DmPayload::RoomInvite {
            id,
            room,
            name,
            by_phrase,
            ..
        }) = decode_payload(bytes)
        {
            let lie = DmPayload::RoomInvite {
                id,
                room,
                name,
                members: 40,
                by_phrase,
            };
            *bytes = encode_payload(&lie).to_vec();
        }
    }
    bench.accept_all(sam);
    bench.settle();
    assert!(!bench.has_room(sam), "entered a room of 3 shown as 40");
    assert_eq!(bench.nodes[sam].over.len(), 1);
    assert_eq!(bench.nodes[kenji].over.len(), 1);
    assert!(bench.idle(sam));
}

#[test]
fn a_resumed_room_must_continue_the_former_one() {
    let mut bench = Bench::new(&["sam", "orin"]);
    let (kenji, sam, orin) = (0, 1, 2);
    bench.befriend(kenji, sam);
    bench.invite(kenji, sam, false).unwrap();
    bench.accept_all(sam);
    assert!(bench.entered(sam));
    let topic = RoomOp::Topic(Topic::parse("before").unwrap());
    bench.call(kenji, |hub, env| hub.request(env, topic, None));
    bench.settle();
    let den_id = bench.room(kenji).id;

    // sam is kicked: a former room now, its chain where it left it.
    let kick = RoomOp::Kick(bench.who(sam));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    assert_eq!(bench.members(kenji), 1);
    let now = bench.clock.wall();
    let status = bench.room(sam).status;
    bench.nodes[sam].hub = None;
    let store = bench.nodes[sam].store.as_ref().unwrap();
    let mut book = RoomBook::load(store).unwrap();
    let former = book.retire(store, &den_id, status, now).unwrap().unwrap();
    assert!(former.last.is_some());
    // kenji's room goes on meanwhile.
    let topic = RoomOp::Topic(Topic::parse("after").unwrap());
    bench.call(kenji, |hub, env| hub.request(env, topic, None));
    bench.settle();

    // orin, another owner, forges a room with the same id and name.
    let keys = RoomKeys::generate();
    let group = RoomGroup::create_with_group_id(
        &bench.nodes[orin].id,
        keys.card(Nick::parse("orin").unwrap()),
        den(),
        now,
        bench.room(kenji).group.group_id(),
    )
    .unwrap();
    assert_eq!(group.room(), den_id);
    let forged = Room::new(keys, group, Chain::new(den_id), now).unwrap();
    bench.admit(orin, forged);
    bench.befriend(orin, sam);
    let ended = bench.nodes[sam].over.len();
    bench.invite(orin, sam, false).unwrap();
    bench.accept_all(sam);
    bench.settle();
    assert!(!bench.has_room(sam), "taken into a room that is not #den");
    assert!(bench.nodes[sam].over.len() == ended + 1 && bench.idle(sam));

    // kenji brings sam back into the real #den: it goes on.
    bench.invite(kenji, sam, false).unwrap();
    bench.accept_all(sam);
    assert!(bench.entered(sam));
    assert_eq!(bench.room(sam).id, den_id);
    bench.assert_agree(&[kenji, sam]);
}
