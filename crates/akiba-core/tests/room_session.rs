//! Room sessions on an in-memory bench: hubs, links opened and cut at will, a
//! clock moved by hand.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::time::Duration;

use akiba_core::events::UserError;
use akiba_core::outbox::Outbox;
use akiba_core::room_link::Access;
use akiba_core::room_session::{Outs, RoomHub, RoomOut};
use akiba_core::rooms::{Room, RoomBook, RoomError, RoomKeys, RoomStatus};
use akiba_core::session::{CloseReason, Env};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{PermanentLog, Quota, StoredEntry};
use akiba_mls::MlsError;
use akiba_mls::branch::Chain;
use akiba_mls::checks::Refusal;
use akiba_mls::room::RoomGroup;
use akiba_proto::chain::{CertFields, CommitCert, LeaveNote};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::presence::SignedPresence;
use akiba_proto::room::{OpRefusal, Rank, RoomName, RoomOp, Topic, mute_until};
use akiba_proto::room_link::{Parts, RoomBody};
use akiba_proto::wire;
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use sha2::{Digest, Sha256};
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

fn topic(text: &str) -> RoomOp {
    RoomOp::Topic(Topic::parse(text).unwrap())
}

fn open_store(dir: &Path) -> EncryptedStore {
    EncryptedStore::open(dir, b"password").unwrap()
}

struct Node {
    nick: &'static str,
    id: Identity,
    dir: TempDir,
    store: Option<EncryptedStore>,
    ephemeral: EphemeralStore<ManualClock>,
    outbox: Outbox,
    hub: Option<RoomHub>,
    /// A member without a hub, to send what an honest one never does.
    raw: Option<Room>,
    /// Everything the hub returned but frames.
    events: Vec<RoomOut>,
}

struct Bench {
    clock: ManualClock,
    nodes: Vec<Node>,
    links: BTreeSet<(usize, usize)>,
    /// Those isolated: a newcomer is not linked to them.
    away: BTreeSet<usize>,
    wire: VecDeque<(usize, usize, RoomBody)>,
    /// Every frame sent, in order.
    sent: Vec<(usize, usize, RoomBody)>,
    /// Bytes of commits each member keeps.
    budget: Option<usize>,
}

fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

impl Bench {
    /// kenji, alone in `#den`.
    fn new(budget: Option<usize>) -> Bench {
        let mut bench = Bench {
            clock: ManualClock::new(T0),
            nodes: Vec::new(),
            links: BTreeSet::new(),
            away: BTreeSet::new(),
            wire: VecDeque::new(),
            sent: Vec::new(),
            budget,
        };
        let kenji = bench.spawn("kenji");
        let keys = RoomKeys::generate();
        let group = RoomGroup::create(
            &bench.nodes[kenji].id,
            keys.card(Nick::parse("kenji").unwrap()),
            RoomName::parse("#den").unwrap(),
            T0,
        )
        .unwrap();
        let chain = Chain::new(group.room());
        let room = Room::new(keys, group, chain, T0).unwrap();
        bench.admit(kenji, room);
        bench
    }

    /// The members named, each added by kenji and linked to all the others.
    fn with(names: &[&'static str]) -> Bench {
        let mut bench = Bench::new(None);
        for name in names {
            bench.add(0, name);
        }
        bench
    }

    fn spawn(&mut self, nick: &'static str) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let store = EncryptedStore::create(dir.path(), b"password", FAST).unwrap();
        self.nodes.push(Node {
            nick,
            id: Identity::generate(),
            dir,
            store: Some(store),
            ephemeral: EphemeralStore::new(self.clock.clone()),
            outbox: Outbox::new(),
            hub: None,
            raw: None,
            events: Vec::new(),
        });
        self.nodes.len() - 1
    }

    /// Saves `room` in the node's book and opens its hub on it.
    fn admit(&mut self, i: usize, mut room: Room) {
        if let Some(bytes) = self.budget {
            room.set_commit_budget(bytes);
        }
        let now = self.clock.wall();
        let store = self.nodes[i].store.as_ref().unwrap();
        let mut book = RoomBook::load(store).unwrap();
        book.insert(store, room, now).unwrap();
        let mut room = book.into_rooms().pop().unwrap();
        if let Some(bytes) = self.budget {
            room.set_commit_budget(bytes);
        }
        self.nodes[i].hub = Some(RoomHub::open(room));
    }

    /// `by` adds a newcomer and everyone takes it in; the room of the newcomer.
    fn join(&mut self, by: usize, name: &'static str) -> (usize, Room) {
        let i = self.spawn(name);
        let keys = RoomKeys::generate();
        let card = keys.card(Nick::parse(name).unwrap());
        let room = self.room(by).id;
        let (pending, key_package) = RoomGroup::start_join(&self.nodes[i].id, card, room).unwrap();
        let who = self.who(i);
        let at = self.clock.wall();
        let op = RoomOp::Add {
            who,
            at,
            by_phrase: false,
        };
        self.call(by, |hub, env| hub.request(env, op, Some(key_package)));
        self.settle();
        let info = self.nodes[by]
            .events
            .iter()
            .find_map(|e| match e {
                RoomOut::Joined { who: w, info } if *w == who => Some(info.clone()),
                _ => None,
            })
            .expect("the newcomer is in");
        let group = pending
            .finish(&self.nodes[i].id, &info.welcome, self.who(by))
            .unwrap();
        let chain = Chain::from_join(group.room(), info.certs, info.authorities).unwrap();
        (i, Room::new(keys, group, chain, at).unwrap())
    }

    fn add(&mut self, by: usize, name: &'static str) -> usize {
        let (i, room) = self.join(by, name);
        self.admit(i, room);
        for other in 0..i {
            if self.nodes[other].hub.is_some() && !self.away.contains(&other) {
                self.link(other, i);
            }
        }
        self.settle();
        i
    }

    /// A member without a hub: the others are linked to it, what they send it
    /// goes nowhere.
    fn add_raw(&mut self, by: usize, name: &'static str) -> usize {
        let (i, room) = self.join(by, name);
        self.nodes[i].raw = Some(room);
        for other in 0..i {
            if self.nodes[other].hub.is_some() && !self.away.contains(&other) {
                self.link(other, i);
            }
        }
        self.settle();
        i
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
        for out in outs {
            match out {
                RoomOut::Send { to, body } => {
                    let to = self.at(&to);
                    if self.links.contains(&pair(from, to)) {
                        self.sent.push((from, to, body.clone()));
                        self.wire.push_back((from, to, body));
                    }
                }
                RoomOut::Hangup { to, reason } => {
                    self.nodes[from].events.push(RoomOut::Hangup { to, reason });
                    let to = self.at(&to);
                    self.cut(from, to);
                }
                other => self.nodes[from].events.push(other),
            }
        }
    }

    fn link(&mut self, a: usize, b: usize) {
        self.away.remove(&a);
        self.away.remove(&b);
        if !self.links.insert(pair(a, b)) {
            return;
        }
        for (me, other) in [(a, b), (b, a)] {
            if self.nodes[me].hub.is_some() && self.links.contains(&pair(a, b)) {
                let who = self.who(other);
                self.call(me, |hub, env| hub.link_up(env, who, Access::Member));
            }
        }
    }

    fn cut(&mut self, a: usize, b: usize) {
        if !self.links.remove(&pair(a, b)) {
            return;
        }
        self.wire
            .retain(|(from, to, _)| pair(*from, *to) != pair(a, b));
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
                self.cut(a, b);
            }
        }
    }

    fn link_all(&mut self, members: &[usize]) {
        for (n, &a) in members.iter().enumerate() {
            for &b in &members[n + 1..] {
                self.link(a, b);
            }
        }
    }

    /// Carries every frame, and those they cause.
    fn deliver(&mut self) -> usize {
        let mut carried = 0;
        while let Some((from, to, body)) = self.wire.pop_front() {
            if !self.links.contains(&pair(from, to)) || self.nodes[to].hub.is_none() {
                continue;
            }
            carried += 1;
            assert!(carried < 100_000, "the frames never stop");
            // As the link does: split, bounded, put together again.
            let mut parts = Parts::default();
            let mut whole = None;
            for frame in Parts::split(&body).unwrap() {
                whole = parts.push(&frame).unwrap();
            }
            let body = whole.unwrap();
            let from = self.who(from);
            self.call(to, |hub, env| hub.on_frame(env, from, body));
        }
        carried
    }

    fn tick(&mut self) {
        for i in 0..self.nodes.len() {
            if self.nodes[i].hub.is_some() {
                self.call(i, |hub, env| hub.on_tick(env));
            }
        }
    }

    /// Time passes: the clock moves, everyone ticks, the frames go.
    fn pass(&mut self, d: Duration) -> usize {
        self.clock.advance(d);
        self.tick();
        self.deliver()
    }

    /// Lets every collection window end and every departure be committed.
    fn settle(&mut self) {
        let mut carried = self.deliver();
        let mut quiet = 0;
        for round in 0.. {
            assert!(round < 60, "the room never settles");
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

    fn room(&self, i: usize) -> &Room {
        match (&self.nodes[i].hub, &self.nodes[i].raw) {
            (Some(hub), _) => hub.room(),
            (None, Some(room)) => room,
            _ => panic!("{} has no room", self.nodes[i].nick),
        }
    }

    fn id(&self) -> RoomId {
        self.room(0).id
    }

    fn epoch(&self, i: usize) -> u64 {
        self.room(i).group.epoch()
    }

    fn topic(&self, i: usize) -> String {
        self.room(i).group.state().topic.as_str().to_owned()
    }

    fn is_in(&self, i: usize, who: usize) -> bool {
        self.room(i).group.state().role(&self.who(who)).is_some()
    }

    fn assert_agree(&self, members: &[usize]) {
        let first = self.room(members[0]);
        for &i in &members[1..] {
            let room = self.room(i);
            let name = self.nodes[i].nick;
            assert_eq!(room.group.epoch(), first.group.epoch(), "{name}: epoch");
            assert_eq!(room.group.state(), first.group.state(), "{name}: state");
            assert_eq!(room.chain.head(), first.chain.head(), "{name}: head");
            assert_eq!(
                room.group.context_hash(),
                first.group.context_hash(),
                "{name}: context"
            );
        }
    }

    fn say(&mut self, i: usize, mode: MessageMode, text: &str) -> MessageKey {
        let before = self.nodes[i].events.len();
        let body = Body::Text(text.into());
        self.call(i, |hub, env| hub.send(env, mode, body));
        self.nodes[i].events[before..]
            .iter()
            .find_map(|e| match e {
                RoomOut::Deliver(m) => Some(m.key()),
                _ => None,
            })
            .expect("own message")
    }

    /// The texts `i` received from others.
    fn heard(&self, i: usize) -> Vec<String> {
        let me = self.who(i);
        self.nodes[i]
            .events
            .iter()
            .filter_map(|e| match e {
                RoomOut::Deliver(m) if m.message.author != me => match &m.message.body {
                    Body::Text(t) => Some(t.clone()),
                    Body::Action(t) => Some(t.clone()),
                },
                _ => None,
            })
            .collect()
    }

    fn delivered(&self, i: usize) -> Vec<MessageKey> {
        self.nodes[i]
            .events
            .iter()
            .filter_map(|e| match e {
                RoomOut::Delivered(key) => Some(*key),
                _ => None,
            })
            .collect()
    }

    fn saw(&self, i: usize, wanted: impl Fn(&RoomOut) -> bool) -> bool {
        self.nodes[i].events.iter().any(wanted)
    }

    fn branch_changed(&self, i: usize) -> bool {
        self.saw(i, |e| matches!(e, RoomOut::BranchChanged))
    }

    fn hung_up(&self, i: usize, on: usize) -> Option<CloseReason> {
        let on = self.who(on);
        self.nodes[i].events.iter().find_map(|e| match e {
            RoomOut::Hangup { to, reason } if *to == on => Some(*reason),
            _ => None,
        })
    }

    /// Feeds `i` a frame as if `from` had sent it.
    fn inject(&mut self, from: usize, to: usize, body: RoomBody) {
        let from = self.who(from);
        self.call(to, |hub, env| hub.on_frame(env, from, body));
    }

    /// Closes the profile and opens it again: the links are gone.
    fn restart(&mut self, i: usize) {
        self.isolate(i);
        let node = &mut self.nodes[i];
        node.hub = None;
        node.store = None;
        node.store = Some(open_store(node.dir.path()));
        node.ephemeral = EphemeralStore::new(self.clock.clone());
        node.outbox = Outbox::new();
        let store = node.store.as_ref().unwrap();
        let room = RoomBook::load(store).unwrap().into_rooms().pop().unwrap();
        node.hub = Some(RoomHub::open(room));
    }

    /// A message of `i`, dated `at`.
    fn signed(&self, i: usize, at: Timestamp, mode: MessageMode, text: &str) -> SignedMessage {
        let body = Body::Text(text.into());
        SignedMessage::sign(&self.nodes[i].id, self.id(), at, mode, body).unwrap()
    }

    /// `message` sealed by `i`, a member without a hub, under `key`.
    fn live_as(&mut self, i: usize, key: MessageKey, message: &SignedMessage) -> RoomBody {
        let node = &mut self.nodes[i];
        let bytes = node
            .raw
            .as_mut()
            .unwrap()
            .group
            .seal(&node.id, &wire::encode(message))
            .unwrap();
        RoomBody::Live { key, bytes }
    }

    /// `message` sealed by `i`, under its own key.
    fn live(&mut self, i: usize, message: &SignedMessage) -> RoomBody {
        self.live_as(i, message.key(), message)
    }

    /// The `Live` frames of `key` that `from` sent to `to`.
    fn lives(&self, from: usize, to: usize, key: &MessageKey) -> usize {
        self.sent
            .iter()
            .filter(|(f, t, body)| {
                (*f, *t) == (from, to) && matches!(body, RoomBody::Live { key: k, .. } if k == key)
            })
            .count()
    }

    /// The bytes of the `Live` of `key` that `from` sent to `to`.
    fn live_bytes(&self, from: usize, to: usize, key: &MessageKey) -> Vec<u8> {
        self.sent
            .iter()
            .find_map(|(f, t, body)| match body {
                RoomBody::Live { key: k, bytes } if (*f, *t) == (from, to) && k == key => {
                    Some(bytes.clone())
                }
                _ => None,
            })
            .expect("a live frame")
    }

    fn logged(&self, i: usize, key: &MessageKey) -> bool {
        let store = self.nodes[i].store.as_ref().unwrap();
        matches!(
            PermanentLog::new(store).get(&self.id(), key).unwrap(),
            Some(StoredEntry::Message { .. })
        )
    }

    /// Each of `members` says something and all the others hear it.
    fn assert_all_talk(&mut self, members: &[usize]) {
        for &from in members {
            let line = format!("{} at {:?}", self.nodes[from].nick, self.clock.mono());
            self.say(from, MessageMode::Ephemeral(Lifetime::DEFAULT), &line);
            // Within the pace of a link.
            self.pass(secs(11));
            for &to in members.iter().filter(|to| **to != from) {
                assert!(
                    self.heard(to).contains(&line),
                    "{} did not hear {}",
                    self.nodes[to].nick,
                    self.nodes[from].nick
                );
            }
        }
    }
}

#[test]
fn four_members_see_each_others_messages() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let all = [0, 1, 2, 3];
    bench.assert_agree(&all);
    let mut keys = Vec::new();
    for &i in &all {
        let text = format!("hello from {}", bench.nodes[i].nick);
        let mode = if i % 2 == 0 {
            MessageMode::Ephemeral(Lifetime::DEFAULT)
        } else {
            MessageMode::Permanent
        };
        keys.push((i, mode, text.clone(), bench.say(i, mode, &text)));
    }
    bench.settle();
    for (from, mode, text, key) in &keys {
        assert_eq!(bench.delivered(*from), [*key], "once, whoever answers");
        for &to in all.iter().filter(|to| *to != from) {
            assert_eq!(bench.heard(to).iter().filter(|t| *t == text).count(), 1);
            assert_eq!(bench.logged(to, key), *mode == MessageMode::Permanent);
        }
    }
    let id = bench.id();
    assert_eq!(bench.nodes[1].ephemeral.messages(&id).len(), 2);

    // With nobody linked, a message waits, then goes to whoever comes.
    bench.isolate(3);
    let key = bench.say(3, MessageMode::Permanent, "written alone");
    bench.settle();
    assert!(!bench.delivered(3).contains(&key));
    bench.restart(3);
    bench.link(3, 1);
    bench.settle();
    assert!(bench.delivered(3).contains(&key));
    assert!(bench.logged(1, &key));
    assert!(bench.logged(0, &key), "and the others by catch-up");
}

#[test]
fn waiting_messages_go_out_within_the_link_limits() {
    let mut bench = Bench::with(&["lina"]);
    bench.isolate(1);
    let keys: Vec<_> = (0..45)
        .map(|n| bench.say(0, MessageMode::Permanent, &format!("line {n}")))
        .collect();
    bench.link(0, 1);
    for _ in 0..8 {
        bench.pass(secs(5));
    }
    assert_eq!(bench.hung_up(1, 0), None, "never over the limit");
    assert!(keys.iter().all(|k| bench.logged(1, k)));
    assert_eq!(bench.delivered(0).len(), 45);
}

#[test]
fn a_commit_reaches_a_member_linked_to_only_one_other() {
    let mut bench = Bench::with(&["lina", "sam"]);
    bench.cut(0, 2);
    bench.call(0, |hub, env| hub.request(env, topic("tides"), None));
    bench.settle();
    bench.assert_agree(&[0, 1, 2]);
    assert_eq!(bench.topic(2), "tides");
    assert!(bench.saw(2, |e| matches!(e, RoomOut::Changed(Some(r))
        if r.op == topic("tides"))));
    // And the other way, a renewal of the far end.
    bench.call(2, |hub, env| hub.renew(env));
    let epoch = bench.epoch(0);
    bench.settle();
    bench.assert_agree(&[0, 1, 2]);
    assert_eq!(bench.epoch(0), epoch + 1);
}

#[test]
fn simultaneous_ops_end_in_one_state_everywhere() {
    let mut bench = Bench::with(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (0, 1, 2, 3, 4);
    for mod_ in [lina, noor] {
        let op = RoomOp::Op(bench.who(mod_));
        bench.call(kenji, |hub, env| hub.request(env, op, None));
        bench.settle();
    }
    let gone = bench.who(sam);
    let kick = RoomOp::Kick(gone);
    let ban = RoomOp::Ban {
        who: gone,
        nick: Nick::parse("sam").unwrap(),
    };
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.call(lina, |hub, env| hub.request(env, ban, None));
    bench.call(noor, |hub, env| hub.renew(env));
    for _ in 0..4 {
        bench.settle();
    }
    let rest = [kenji, lina, noor, yuki];
    bench.assert_agree(&rest);
    assert!(!bench.is_in(kenji, sam));
    // The ban lost the window, then was made again: it still made sense.
    let state = bench.room(yuki).group.state();
    assert!(state.bans.iter().any(|b| b.who == gone));
    assert!(bench.saw(sam, |e| matches!(
        e,
        RoomOut::MeRemoved { banned: false, .. }
    )));
    assert!(matches!(bench.room(sam).status, RoomStatus::Removed { .. }));
    assert!(rest.iter().all(|&i| !bench.branch_changed(i)));
}

#[test]
fn a_member_back_after_a_day_follows_every_commit() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    bench.isolate(sam);
    let before = bench.epoch(sam);
    for n in 0..5 {
        let op = topic(&format!("day {n}"));
        bench.call(kenji, |hub, env| hub.request(env, op, None));
        bench.settle();
    }
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    let yuki = bench.add(kenji, "yuki");
    bench.pass(Duration::from_secs(24 * 3600));
    bench.settle();
    let ahead = bench.epoch(kenji);
    assert!(ahead >= before + 7);
    bench.link(sam, lina);
    bench.settle();
    bench.assert_agree(&[kenji, lina, noor, sam, yuki]);
    assert!(bench.epoch(sam) >= ahead);
    assert!(!bench.branch_changed(sam), "it follows, commit by commit");
    bench.assert_all_talk(&[sam, lina]);
}

#[test]
fn a_member_whose_commits_are_no_longer_kept_rejoins() {
    let mut bench = Bench::new(Some(0));
    for name in ["lina", "noor", "sam"] {
        bench.add(0, name);
    }
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    bench.isolate(sam);
    for n in 0..3 {
        let op = topic(&format!("round {n}"));
        bench.call(kenji, |hub, env| hub.request(env, op, None));
        bench.settle();
    }
    bench.link(sam, lina);
    bench.settle();
    assert!(bench.branch_changed(sam), "back by an external commit");
    bench.assert_agree(&[kenji, lina, noor, sam]);
    assert_eq!(bench.topic(sam), "round 2");
    bench.link_all(&[kenji, lina, noor, sam]);
    bench.settle();
    bench.assert_all_talk(&[sam, kenji, noor]);
}

#[test]
fn a_split_room_heals_and_the_kick_stands() {
    let mut bench = Bench::with(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (0, 1, 2, 3, 4);
    let op = RoomOp::Op(bench.who(noor));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    let fork = bench.epoch(kenji);

    // Two halves that never meet, sam away from both.
    bench.isolate(sam);
    for a in [kenji, lina] {
        for b in [noor, yuki] {
            bench.cut(a, b);
        }
    }
    let kick = RoomOp::Kick(bench.who(sam));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    bench.call(noor, |hub, env| hub.request(env, topic("low tide"), None));
    bench.settle();
    assert_eq!(bench.epoch(noor), fork + 2);
    assert_eq!(bench.epoch(kenji), fork + 1);
    let said = bench.say(yuki, MessageMode::Permanent, "from the other half");
    bench.settle();

    bench.link_all(&[kenji, lina, noor, yuki]);
    for _ in 0..3 {
        bench.settle();
        bench.pass(minutes(11));
    }
    bench.settle();
    let rest = [kenji, lina, noor, yuki];
    bench.assert_agree(&rest);
    assert!(!bench.is_in(noor, sam), "the kick stands");
    assert_eq!(bench.topic(kenji), "low tide", "made again");
    assert!(bench.branch_changed(noor) && bench.branch_changed(yuki));
    assert!(!bench.branch_changed(kenji) && !bench.branch_changed(lina));
    assert!(bench.logged(noor, &said) && bench.logged(yuki, &said));
    bench.assert_all_talk(&rest);

    // sam, met later, learns it.
    bench.link(sam, kenji);
    bench.settle();
    assert!(matches!(bench.room(sam).status, RoomStatus::Removed { .. }));
    assert!(bench.saw(sam, |e| matches!(e, RoomOut::MeRemoved { .. })));
}

#[test]
fn the_switch_limit_survives_a_restart() {
    let mut bench = Bench::with(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (0, 1, 2, 3, 4);
    let switches = |bench: &Bench| {
        bench.nodes[noor]
            .events
            .iter()
            .filter(|e| matches!(e, RoomOut::BranchChanged))
            .count()
    };
    let split = |bench: &mut Bench, one: &[usize], other: &[usize]| {
        for &a in one {
            for &b in other {
                bench.cut(a, b);
            }
        }
    };
    // A first split: noor's half loses, and noor alone meets the other.
    split(&mut bench, &[kenji, lina, yuki], &[noor, sam]);
    bench.call(kenji, |hub, env| hub.request(env, topic("one"), None));
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    bench.isolate(sam);
    bench.link_all(&[kenji, lina, noor, yuki]);
    bench.settle();
    assert_eq!(switches(&bench), 1);
    bench.assert_agree(&[kenji, lina, noor, yuki]);

    // At once a second one, and noor closes the app on the losing side.
    split(&mut bench, &[kenji, yuki], &[noor, lina]);
    bench.call(kenji, |hub, env| hub.request(env, topic("two"), None));
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    bench.restart(noor);
    bench.link(noor, kenji);
    bench.settle();
    assert_eq!(switches(&bench), 1, "a second return within the period");
    assert_eq!(bench.topic(noor), "one");

    bench.pass(minutes(8));
    bench.settle();
    assert_eq!(switches(&bench), 2);
    assert_eq!(bench.topic(noor), "two");
    bench.link_all(&[kenji, lina, noor, yuki]);
    bench.settle();
    bench.assert_agree(&[kenji, lina, noor, yuki]);
}

#[test]
fn a_member_removed_on_the_winning_branch_learns_it_from_the_losing_one() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    for a in [kenji, lina] {
        for b in [noor, sam] {
            bench.cut(a, b);
        }
    }
    let kick = RoomOp::Kick(bench.who(sam));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    assert_eq!(bench.epoch(sam), bench.epoch(noor));

    bench.link(sam, lina);
    bench.settle();
    assert!(matches!(bench.room(sam).status, RoomStatus::Removed { .. }));
    let by = bench.who(kenji);
    assert!(bench.saw(
        sam,
        |e| matches!(e, RoomOut::MeRemoved { by: Some(w), banned: false }
        if *w == by)
    ));
    assert!(!bench.branch_changed(sam));
    bench.restart(sam);
    assert!(matches!(bench.room(sam).status, RoomStatus::Removed { .. }));
    assert!(!bench.is_in(lina, sam));
}

#[test]
fn a_member_who_leaves_is_committed_by_another() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    bench.isolate(noor);
    let epoch = bench.epoch(kenji);
    bench.call(sam, |hub, env| hub.leave(env));
    assert_eq!(bench.room(sam).status, RoomStatus::Leaving);
    bench.settle();
    assert_eq!(bench.room(sam).status, RoomStatus::Left);
    assert_eq!(bench.epoch(kenji), epoch + 1, "committed once");
    bench.assert_agree(&[kenji, lina]);
    assert!(!bench.is_in(kenji, sam));

    // noor, who never saw the request, follows the departure all the same.
    bench.link(noor, lina);
    bench.settle();
    bench.assert_agree(&[kenji, lina, noor]);
    assert!(
        !bench.branch_changed(noor),
        "by its commit, not by coming back"
    );

    // An owner hands the room over first: without a moderator, to nobody.
    bench.call(kenji, |hub, env| hub.leave(env));
    bench.settle();
    assert_eq!(bench.room(kenji).status, RoomStatus::Left);
    assert_eq!(bench.room(lina).group.state().owner, None);
    bench.assert_agree(&[lina, noor]);
    // Out of the room, nothing goes out any more.
    assert!(matches!(
        bench.try_call(sam, |hub, env| hub.send(
            env,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Body::Text("still there?".into())
        )),
        Err(RoomError::NotMember)
    ));
}

#[test]
fn a_departure_asked_alone_is_kept_until_someone_comes() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    bench.isolate(sam);
    bench.call(sam, |hub, env| hub.leave(env));
    bench.restart(sam);
    assert_eq!(bench.room(sam).status, RoomStatus::Leaving);
    // The room moves on in the meantime: the request is made again.
    bench.call(kenji, |hub, env| hub.request(env, topic("tides"), None));
    bench.settle();
    bench.link(sam, lina);
    bench.settle();
    assert_eq!(bench.room(sam).status, RoomStatus::Left);
    assert!(!bench.is_in(kenji, sam));
    bench.assert_agree(&[kenji, lina]);
}

#[test]
fn a_commit_pending_at_a_restart_still_goes_through() {
    let mut bench = Bench::with(&["lina"]);
    // Lost before anyone saw it.
    bench.call(0, |hub, env| hub.request(env, topic("tides"), None));
    bench.restart(0);
    bench.link(0, 1);
    bench.settle();
    bench.assert_agree(&[0, 1]);
    assert_eq!(bench.topic(1), "tides");
    // Merged by the other before the author came back.
    bench.call(0, |hub, env| hub.request(env, topic("reefs"), None));
    bench.deliver();
    bench.clock.advance(secs(11));
    bench.call(1, |hub, env| hub.on_tick(env));
    bench.restart(0);
    assert_eq!(bench.topic(1), "reefs");
    assert_eq!(bench.topic(0), "tides");
    bench.link(0, 1);
    bench.settle();
    bench.assert_agree(&[0, 1]);
    assert!(!bench.branch_changed(0));
    bench.assert_all_talk(&[0, 1]);
}

#[test]
fn a_message_signed_by_someone_else_or_for_another_room_is_dropped() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let (room, now) = (bench.id(), bench.clock.wall());
    let outsider = Identity::generate();
    let sign = |by: &Identity, room: RoomId, text: &str| {
        SignedMessage::sign(
            by,
            room,
            now,
            MessageMode::Permanent,
            Body::Text(text.into()),
        )
        .unwrap()
    };
    let node = &bench.nodes[mallory];
    let by_another = sign(&outsider, room, "not mine");
    let elsewhere = sign(&node.id, RoomId([7; 32]), "another room");
    let mut tampered = sign(&node.id, room, "signed");
    tampered.message.body = Body::Text("changed".into());
    let honest = sign(&node.id, room, "mine");
    for message in [&by_another, &elsewhere, &tampered, &honest] {
        let live = bench.live(mallory, message);
        bench.inject(mallory, 0, live);
    }
    assert_eq!(bench.heard(0), ["mine"]);
    for dropped in [&by_another, &tampered] {
        assert!(!bench.logged(0, &dropped.key()));
    }
    let stored: Vec<_> = bench
        .sent
        .iter()
        .filter_map(|(from, to, body)| match body {
            RoomBody::Stored(keys) if *from == 0 && *to == mallory => Some(keys.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(stored, [vec![honest.key()]]);
    assert_eq!(bench.hung_up(0, mallory), None);
}

#[test]
fn a_departed_link_only_gets_its_removal() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let stranger = bench.spawn("orin");
    bench.isolate(sam);
    let kick = RoomOp::Kick(bench.who(sam));
    let removal = bench.epoch(kenji);
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    bench.call(kenji, |hub, env| hub.request(env, topic("after"), None));
    bench.settle();
    bench.say(lina, MessageMode::Permanent, "not for sam");
    bench.settle();

    // A stranger is not even answered.
    let who = bench.who(stranger);
    bench.links.insert(pair(kenji, stranger));
    bench.call(kenji, |hub, env| hub.link_up(env, who, Access::Member));
    assert_eq!(bench.hung_up(kenji, stranger), Some(CloseReason::Refused));

    let start = bench.sent.len();
    bench.link(sam, kenji);
    // sam asks for everything it can.
    for body in [
        RoomBody::GroupInfoWanted,
        RoomBody::CommitsWanted { from: removal + 1 },
        RoomBody::CertsWanted { from: 0 },
        RoomBody::ItemsWanted(vec![]),
        RoomBody::Live {
            key: MessageKey {
                author: bench.who(sam),
                id: MessageId([1; 16]),
            },
            bytes: vec![1, 2, 3],
        },
    ] {
        bench.inject(sam, kenji, body);
    }
    bench.settle();
    for (from, to, body) in &bench.sent[start..] {
        if (*from, *to) != (kenji, sam) {
            continue;
        }
        match body {
            RoomBody::Head { epoch, .. } => assert_eq!(*epoch, removal + 1),
            RoomBody::Certs(certs) => assert!(certs.iter().all(|c| c.epoch <= removal)),
            RoomBody::States(states) => {
                assert!(states.iter().all(|s| s.topic.as_str() != "after"));
            }
            RoomBody::Commit { cert, .. } => assert!(cert.epoch <= removal),
            other => panic!("sent to a departed member: {other:?}"),
        }
    }
    assert!(matches!(bench.room(sam).status, RoomStatus::Removed { .. }));
    // Its group stays where it was taken out, its chain holds the removal.
    assert_eq!(bench.room(sam).chain.next_epoch(), removal + 1);
    assert!(bench.heard(sam).is_empty());
    assert!(bench.heard(kenji).iter().all(|t| t == "not for sam"));
}

#[test]
fn a_flood_of_commits_closes_the_link() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");

    // Many commits for one epoch.
    for n in 0..21 {
        let node = &mut bench.nodes[mallory];
        let room = node.raw.as_mut().unwrap();
        let own = room.group.renew(&node.id, None).unwrap();
        let bytes = own.bytes.clone();
        let cert = room.stage(&node.id, own);
        room.clear_own().unwrap();
        assert_eq!(bench.hung_up(1, mallory), None, "commit {n}");
        bench.inject(mallory, 1, RoomBody::Commit { cert, bytes });
    }
    assert_eq!(bench.hung_up(1, mallory), Some(CloseReason::RateLimited));
}

#[test]
fn a_departure_with_a_bad_note_blocks_nobody() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let epoch = bench.epoch(0);
    let node = &mut bench.nodes[mallory];
    let room = node.raw.as_mut().unwrap();
    let request = room.group.propose_leave(&node.id).unwrap();
    // Signed for another room.
    let note = LeaveNote::sign(&node.id, RoomId([7; 32]), epoch);
    let proposal = request.proposal;
    bench.inject(mallory, 0, RoomBody::Leave { proposal, note });
    bench.say(0, MessageMode::Ephemeral(Lifetime::DEFAULT), "still here");
    bench.deliver();
    assert_eq!(bench.heard(1), ["still here"]);
}

#[test]
fn a_commit_certificate_of_no_member_closes_the_link() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let stranger = bench.spawn("orin");
    let chain = &bench.room(0).chain;
    let fields = CertFields {
        room: bench.id(),
        epoch: chain.next_epoch(),
        parent: chain.head(),
        hash: Sha256::digest(b"not a commit").into(),
        context: [0; 32],
        state: [0; 32],
        rank: Rank::Member,
        external: false,
        leave: Some(LeaveNote([0; 64])),
    };
    let cert = CommitCert::sign(&bench.nodes[stranger].id, fields);
    let bytes = b"not a commit".to_vec();
    bench.inject(mallory, 0, RoomBody::Commit { cert, bytes });
    assert_eq!(bench.hung_up(0, mallory), Some(CloseReason::Protocol));
}

#[test]
fn answers_not_asked_for_count_as_frames() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    // A head further on: the certificates are asked for, not the states.
    let epoch = bench.epoch(0) + 3;
    bench.inject(
        mallory,
        0,
        RoomBody::Head {
            epoch,
            hash: [9; 32],
        },
    );
    // The head was one frame: 599 more pass.
    for n in 0..599 {
        bench.inject(mallory, 0, RoomBody::States(Vec::new()));
        assert_eq!(bench.hung_up(0, mallory), None, "frame {n}");
    }
    bench.inject(mallory, 0, RoomBody::States(Vec::new()));
    assert_eq!(bench.hung_up(0, mallory), Some(CloseReason::RateLimited));
}

#[test]
fn a_newcomer_is_not_told_the_states_before_it_came() {
    let mut bench = Bench::with(&["lina"]);
    for name in ["before", "after"] {
        bench.call(0, |hub, env| hub.request(env, topic(name), None));
        bench.settle();
    }
    let mallory = bench.add_raw(0, "mallory");
    let start = bench.sent.len();
    bench.inject(mallory, 0, RoomBody::CertsWanted { from: 0 });
    bench.deliver();
    let states: Vec<_> = bench.sent[start..]
        .iter()
        .filter_map(|(from, to, body)| match body {
            RoomBody::States(states) if *from == 0 && *to == mallory => Some(states),
            _ => None,
        })
        .flatten()
        .collect();
    let who = bench.who(mallory);
    assert!(!states.is_empty());
    assert!(states.iter().all(|s| s.role(&who).is_some()), "{states:?}");
}

/// The last commit `from` sent `to`.
fn commit_sent(bench: &Bench, from: usize, to: usize) -> (CommitCert, Vec<u8>) {
    bench
        .sent
        .iter()
        .rev()
        .find_map(|(f, t, body)| match body {
            RoomBody::Commit { cert, bytes } if (*f, *t) == (from, to) => {
                Some((cert.clone(), bytes.clone()))
            }
            _ => None,
        })
        .expect("a commit")
}

/// Opening a commit uses up its key: one who has it first must not be able to
/// make another unable to read it.
#[test]
fn a_commit_replayed_in_any_frame_is_still_followed() {
    for frame in ["live", "leave", "commit"] {
        let mut bench = Bench::with(&["lina"]);
        let mallory = bench.add_raw(0, "mallory");
        let (kenji, lina) = (0, 1);
        bench.isolate(lina);
        let kick = RoomOp::Kick(bench.who(mallory));
        bench.call(kenji, |hub, env| hub.request(env, kick, None));
        bench.settle();
        let (cert, bytes) = commit_sent(&bench, kenji, mallory);

        // mallory reaches lina before anyone else does.
        bench.link(lina, mallory);
        let id = &bench.nodes[mallory].id;
        let body = match frame {
            "live" => RoomBody::Live {
                key: MessageKey {
                    author: id.public(),
                    id: MessageId([1; 16]),
                },
                bytes,
            },
            "leave" => RoomBody::Leave {
                proposal: bytes,
                note: LeaveNote::sign(id, bench.id(), cert.epoch),
            },
            _ => {
                let fields = CertFields {
                    room: cert.room,
                    epoch: cert.epoch,
                    parent: cert.parent,
                    hash: cert.hash,
                    context: cert.context,
                    state: cert.state,
                    rank: Rank::Member,
                    external: false,
                    leave: None,
                };
                let cert = CommitCert::sign(id, fields);
                RoomBody::Commit { cert, bytes }
            }
        };
        bench.inject(mallory, lina, body);
        bench.link(lina, kenji);
        bench.settle();
        bench.assert_agree(&[kenji, lina]);
        assert!(!bench.is_in(lina, mallory), "{frame}");
        assert!(!bench.branch_changed(lina), "{frame}: the commit is read");
    }
}

#[test]
fn a_restart_during_the_window_leaves_no_member_behind() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.call(kenji, |hub, env| hub.request(env, topic("dusk"), None));
    bench.deliver();
    bench.restart(lina);
    bench.link(kenji, lina);
    bench.settle();
    bench.assert_agree(&[kenji, lina]);
    assert_eq!(bench.topic(lina), "dusk");
}

#[test]
fn a_commit_claimed_as_merged_does_not_skip_the_window() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let (kenji, lina) = (0, 1);
    let kick = RoomOp::Kick(bench.who(mallory));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.deliver();

    // The one being kicked claims its own renewal was merged already.
    let node = &mut bench.nodes[mallory];
    let room = node.raw.as_mut().unwrap();
    let own = room.group.renew(&node.id, None).unwrap();
    let bytes = own.bytes.clone();
    let cert = room.stage(&node.id, own);
    room.clear_own().unwrap();
    let epoch = cert.epoch + 1;
    let hash = cert.hash;
    bench.inject(mallory, lina, RoomBody::Head { epoch, hash });
    bench.inject(mallory, lina, RoomBody::Certs(vec![cert.clone()]));
    let merged = cert.epoch;
    bench.inject(mallory, lina, RoomBody::Commit { cert, bytes });
    assert_eq!(bench.epoch(lina), merged, "the window still runs");
    bench.settle();
    bench.assert_agree(&[kenji, lina]);
    assert!(!bench.is_in(lina, mallory));
    assert!(!bench.branch_changed(lina));
}

#[test]
fn one_removed_on_both_sides_learns_nothing_after_the_winning_removal() {
    let mut bench = Bench::with(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (0, 1, 2, 3, 4);
    let op = RoomOp::Op(bench.who(noor));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    let fork = bench.epoch(kenji);
    bench.isolate(sam);
    for a in [kenji, lina] {
        bench.cut(a, noor);
        bench.cut(a, yuki);
    }
    let who = bench.who(sam);
    bench.call(kenji, |hub, env| hub.request(env, RoomOp::Kick(who), None));
    bench.settle();
    // noor's side goes further before it takes sam out too.
    for _ in 0..2 {
        bench.call(noor, |hub, env| hub.renew(env));
        bench.settle();
    }
    bench.call(noor, |hub, env| hub.request(env, RoomOp::Kick(who), None));
    bench.settle();
    assert_eq!(bench.epoch(noor), fork + 3);
    bench.link_all(&[kenji, lina, noor, yuki]);
    for _ in 0..3 {
        bench.settle();
        bench.pass(minutes(11));
    }
    bench.settle();
    bench.assert_agree(&[kenji, lina, noor, yuki]);
    assert!(bench.branch_changed(noor));

    let start = bench.sent.len();
    bench.link(sam, noor);
    bench.inject(sam, noor, RoomBody::CertsWanted { from: 0 });
    bench.deliver();
    let told: Vec<u64> = bench.sent[start..]
        .iter()
        .filter_map(|(from, to, body)| match body {
            RoomBody::Certs(certs) if (*from, *to) == (noor, sam) => certs.last().map(|c| c.epoch),
            _ => None,
        })
        .collect();
    assert!(!told.is_empty());
    assert!(
        told.iter().all(|epoch| *epoch <= fork),
        "{told:?} after {fork}"
    );
}

#[test]
fn a_return_is_not_sent_to_one_removed_on_the_winning_branch() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    for a in [kenji, lina] {
        bench.cut(a, noor);
        bench.cut(a, sam);
    }
    let kick = RoomOp::Kick(bench.who(sam));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    bench.call(noor, |hub, env| hub.renew(env));
    bench.settle();
    let start = bench.sent.len();
    bench.link(noor, kenji);
    bench.settle();
    assert!(bench.branch_changed(noor));
    let returned = bench.sent[start..].iter().any(|(from, to, body)| {
        (*from, *to) == (noor, sam)
            && matches!(body, RoomBody::Commit { cert, .. } if cert.external)
    });
    assert!(!returned);
}

#[test]
fn a_long_renewal_schedule_converges() {
    let mut bench = Bench::with(&["lina", "noor", "sam", "yuki"]);
    let all = [0, 1, 2, 3, 4];
    let start = bench.epoch(0);
    // The same cuts at each run.
    let mut seed: u64 = 0x5eed;
    let mut draw = move |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % n
    };
    for _ in 0..(7 * 24 * 2) {
        for _ in 0..draw(3) {
            let (a, b) = (draw(5) as usize, draw(5) as usize);
            if a == b {
                continue;
            }
            if bench.links.contains(&pair(a, b)) {
                bench.cut(a, b);
            } else {
                bench.link(a, b);
            }
        }
        bench.pass(minutes(30));
        for _ in 0..3 {
            bench.pass(secs(11));
        }
    }
    bench.link_all(&all);
    for _ in 0..8 {
        bench.settle();
        bench.pass(minutes(11));
    }
    bench.settle();
    bench.assert_agree(&all);
    assert!(bench.epoch(0) > start + 20, "the keys kept turning");
    bench.assert_all_talk(&all);
}

#[test]
fn a_message_sent_while_leaving_is_still_delivered() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (lina, sam) = (1, 2);
    bench.call(sam, |hub, env| hub.leave(env));
    bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "before you go",
    );
    bench.deliver();
    assert_eq!(bench.room(sam).status, RoomStatus::Leaving);
    assert_eq!(bench.heard(sam), ["before you go"]);
}

#[test]
fn states_of_a_gap_before_a_new_add_are_not_served() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let who = bench.who(mallory);
    bench.call(0, |hub, env| hub.request(env, RoomOp::Kick(who), None));
    bench.settle();
    for name in ["gap", "back"] {
        bench.call(0, |hub, env| hub.request(env, topic(name), None));
        bench.settle();
    }
    // mallory comes back, with a new KeyPackage of the same identity.
    let keys = RoomKeys::generate();
    let card = keys.card(Nick::parse("mallory").unwrap());
    let room = bench.room(0).id;
    let (_pending, key_package) =
        RoomGroup::start_join(&bench.nodes[mallory].id, card, room).unwrap();
    let op = RoomOp::Add {
        who,
        at: bench.clock.wall(),
        by_phrase: false,
    };
    bench.call(0, |hub, env| hub.request(env, op, Some(key_package)));
    bench.settle();
    assert!(bench.is_in(0, mallory));
    bench.cut(0, mallory);
    bench.link(0, mallory);
    let start = bench.sent.len();
    bench.inject(mallory, 0, RoomBody::CertsWanted { from: 0 });
    bench.deliver();
    let states: Vec<_> = bench.sent[start..]
        .iter()
        .filter_map(|(from, to, body)| match body {
            RoomBody::States(states) if *from == 0 && *to == mallory => Some(states),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(states.iter().any(|s| s.topic.as_str() == "back"));
    assert!(
        states.iter().all(|s| s.topic.as_str() != "gap"),
        "{states:?}"
    );
}

#[test]
fn a_window_rebuilt_after_a_return_to_the_same_epoch_keeps_candidates() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    let op = RoomOp::Op(bench.who(noor));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    let fork = bench.epoch(kenji);

    // noor alone moves two epochs on, and a third change waits in its window.
    bench.isolate(noor);
    for name in ["ebb", "flow"] {
        bench.call(noor, |hub, env| hub.request(env, topic(name), None));
        bench.settle();
    }
    bench.call(kenji, |hub, env| {
        hub.request(env, topic("spring tide"), None)
    });
    bench.settle();
    assert_eq!(bench.epoch(kenji), fork + 1);
    assert_eq!(bench.epoch(noor), fork + 2);
    bench.call(noor, |hub, env| {
        hub.request(env, topic("slack water"), None)
    });

    // noor comes back on kenji's branch, at the epoch number its window had.
    bench.link_all(&[kenji, lina, noor]);
    for _ in 0..3 {
        bench.settle();
        bench.pass(minutes(11));
    }
    bench.settle();
    assert!(bench.branch_changed(noor));
    bench.assert_agree(&[kenji, lina, noor]);
    assert_eq!(bench.topic(kenji), "slack water", "made again");
}

// The relay of messages between neighbours.

impl Bench {
    fn hangups(&self, i: usize, on: usize) -> Vec<CloseReason> {
        let on = self.who(on);
        self.nodes[i]
            .events
            .iter()
            .filter_map(|e| match e {
                RoomOut::Hangup { to, reason } if *to == on => Some(*reason),
                _ => None,
            })
            .collect()
    }

    fn heard_once(&self, i: usize, text: &str) -> bool {
        self.heard(i).iter().filter(|t| *t == text).count() == 1
    }
}

#[test]
fn a_new_message_goes_on_to_the_other_neighbours_only() {
    // kenji - lina, and lina - noor - sam - lina.
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    bench.cut(kenji, noor);
    bench.cut(kenji, sam);
    let start = bench.sent.len();
    let key = bench.say(
        kenji,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "tea at five",
    );
    bench.deliver();
    for to in [lina, noor, sam] {
        assert!(
            bench.heard_once(to, "tea at five"),
            "{}",
            bench.nodes[to].nick
        );
    }
    assert_eq!(bench.lives(lina, noor, &key), 1);
    assert_eq!(bench.lives(lina, sam, &key), 1);
    assert_eq!(
        bench.lives(lina, kenji, &key),
        0,
        "never back to its author"
    );
    for (from, to) in [(noor, lina), (sam, lina)] {
        assert_eq!(bench.lives(from, to, &key), 0, "never back to the relay");
    }
    // The bytes kenji sealed, as they came.
    assert_eq!(
        bench.live_bytes(lina, noor, &key),
        bench.live_bytes(kenji, lina, &key)
    );
    // An acknowledgement goes to the author only, and is not relayed.
    for (from, to, body) in &bench.sent[start..] {
        if let RoomBody::Stored(keys) = body {
            assert_eq!((*from, *to), (lina, kenji), "{keys:?}");
        }
    }
    assert_eq!(bench.delivered(kenji), [key]);
    // Ephemeral, so on no disk on the way.
    assert!(!bench.logged(lina, &key));

    // Its own message sent back to the author is not opened.
    let bytes = bench.live_bytes(kenji, lina, &key);
    bench.inject(lina, kenji, RoomBody::Live { key, bytes });
    assert_eq!(bench.hung_up(kenji, lina), None);

    // From an author linked to the relay, which got it from someone else:
    // never back to the author either.
    let mallory = bench.add_raw(kenji, "mallory");
    let message = bench.signed(
        mallory,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "through kenji",
    );
    let live = bench.live(mallory, &message);
    bench.inject(mallory, kenji, live);
    bench.deliver();
    let key = message.key();
    assert!(bench.heard_once(lina, "through kenji"));
    assert_eq!(bench.lives(kenji, lina, &key), 1);
    assert_eq!(bench.lives(kenji, mallory, &key), 0);
    assert_eq!(bench.lives(lina, mallory, &key), 0);
}

#[test]
fn a_seen_key_is_not_opened_again() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let key = bench.say(lina, MessageMode::Permanent, "once");
    bench.deliver();
    let bytes = bench.live_bytes(lina, kenji, &key);
    // The same again, as a second neighbour relays it, then the same key on
    // bytes that cannot be read: neither is opened, so neither is refused.
    bench.inject(lina, kenji, RoomBody::Live { key, bytes });
    bench.inject(
        lina,
        kenji,
        RoomBody::Live {
            key,
            bytes: vec![1, 2, 3],
        },
    );
    assert_eq!(bench.hung_up(kenji, lina), None);
    assert_eq!(bench.heard(kenji), ["once"]);
}

#[test]
fn a_false_live_sent_first_does_not_block_the_real_one() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let (kenji, lina) = (0, 1);
    bench.cut(kenji, lina);
    let first = bench.say(lina, MessageMode::Permanent, "the real one");
    let second = bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "the second",
    );

    // Before them, mallory sends bytes that cannot be read under the key of
    // the first...
    bench.inject(
        mallory,
        kenji,
        RoomBody::Live {
            key: first,
            bytes: vec![1, 2, 3],
        },
    );
    // ...then, on a new link, a message of its own under the key of the second.
    bench.link(kenji, mallory);
    let own = bench.signed(
        mallory,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "not the second",
    );
    let fake = bench.live_as(mallory, second, &own);
    bench.inject(mallory, kenji, fake);
    assert_eq!(
        bench.hangups(kenji, mallory),
        [CloseReason::Protocol, CloseReason::Protocol]
    );

    bench.link(kenji, lina);
    bench.settle();
    assert!(bench.heard_once(kenji, "the real one"));
    assert!(bench.heard_once(kenji, "the second"));
    // What mallory wrote is its own, read once: it is kept.
    assert!(bench.heard_once(kenji, "not the second"));
}

/// On the live path a relay cannot change a message: it carries the bytes the
/// author sealed, and one it seals again has a sender other than the author,
/// so it is dropped. What this shows is that the copy with another lifetime
/// is neither shown nor relayed nor stored, and that the real one still passes.
/// That the signature itself breaks on the way is shown on the catch-up path,
/// where a relay hands over a `SignedMessage`
/// (`a_lifetime_changed_in_catch_up_is_refused_and_the_real_one_passes` in
/// `catch_up.rs`); the case of public rooms, signed without MLS, comes in part B.
#[test]
fn a_relayed_message_with_another_lifetime_is_refused_and_the_real_one_passes() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let sam = bench.add_raw(kenji, "sam");
    let mika = bench.add_raw(kenji, "mika");
    // sam writes for an hour; mika, a member on the way, makes it last a day
    // and seals it again, as the bytes sam sealed cannot be changed.
    let real = bench.signed(
        sam,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::H1),
        "for an hour",
    );
    let mut longer = real.clone();
    longer.message.mode = MessageMode::Ephemeral(Lifetime::H24);
    assert!(longer.verify().is_err());
    let forged = bench.live(mika, &longer);
    bench.inject(mika, kenji, forged);
    bench.deliver();
    assert!(!bench.heard_once(kenji, "for an hour"));
    assert!(!bench.heard_once(lina, "for an hour"));
    assert_eq!(bench.lives(kenji, lina, &real.key()), 0, "not relayed");
    assert!(bench.nodes[kenji].ephemeral.get(&real.key()).is_none());

    // The real one, from another neighbour, passes and keeps its hour.
    let live = bench.live(sam, &real);
    bench.inject(sam, kenji, live);
    bench.deliver();
    assert!(bench.heard_once(kenji, "for an hour"));
    assert!(bench.heard_once(lina, "for an hour"));
    for i in [kenji, lina] {
        let kept = bench.nodes[i].ephemeral.get(&real.key()).unwrap();
        assert_eq!(kept.message.mode, MessageMode::Ephemeral(Lifetime::H1));
        assert_eq!(
            bench.nodes[i].ephemeral.remaining(&real.key()),
            Some(secs(3600))
        );
    }
    assert_eq!(bench.hung_up(kenji, sam), None);
    bench.pass(secs(3600));
    assert!(bench.nodes[kenji].ephemeral.get(&real.key()).is_none());
}

#[test]
fn a_key_that_does_not_match_the_message_cuts_the_link() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let (kenji, lina) = (0, 1);
    bench.cut(lina, mallory);
    // Another id, then another author.
    for n in 0..2 {
        let message = bench.signed(
            mallory,
            bench.clock.wall(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("named wrong {n}"),
        );
        let named = message.key();
        let key = if n == 0 {
            MessageKey {
                id: MessageId([7; 16]),
                ..named
            }
        } else {
            MessageKey {
                author: bench.who(lina),
                ..named
            }
        };
        let live = bench.live_as(mallory, key, &message);
        bench.link(kenji, mallory);
        bench.inject(mallory, kenji, live);
        assert_eq!(bench.hangups(kenji, mallory).len(), n + 1, "key {n}");
        assert_eq!(bench.lives(kenji, lina, &key), 0, "key {n}");
    }
    assert!(
        bench
            .hangups(kenji, mallory)
            .iter()
            .all(|r| *r == CloseReason::Protocol)
    );
}

#[test]
fn a_message_with_a_false_signature_cuts_the_link() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let kenji = 0;
    let message = bench.signed(
        mallory,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "signed by another",
    );
    let other = Identity::generate();
    let node = &mut bench.nodes[mallory];
    let bytes = node
        .raw
        .as_mut()
        .unwrap()
        .group
        .seal_signed_by(&other, &wire::encode(&message))
        .unwrap();
    let live = RoomBody::Live {
        key: message.key(),
        bytes,
    };
    bench.inject(mallory, kenji, live);
    assert_eq!(bench.hangups(kenji, mallory), vec![CloseReason::Protocol]);
    assert!(!bench.heard_once(kenji, "signed by another"));
}

#[test]
fn a_message_of_a_banned_or_former_member_is_never_relayed() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    for (name, banned) in [("mallory", true), ("orin", false)] {
        let out = bench.add_raw(kenji, name);
        // Sealed while still in the room: the epoch before its removal can
        // still be read.
        let message = bench.signed(
            out,
            bench.clock.wall(),
            MessageMode::Permanent,
            "from before",
        );
        let live = bench.live(out, &message);
        let op = if banned {
            RoomOp::Ban {
                who: bench.who(out),
                nick: Nick::parse(name).unwrap(),
            }
        } else {
            RoomOp::Kick(bench.who(out))
        };
        bench.call(kenji, |hub, env| hub.request(env, op, None));
        bench.settle();
        assert!(!bench.is_in(lina, out), "{name}");
        // sam, a member not told yet, passes it on to lina.
        let start = bench.sent.len();
        bench.inject(sam, lina, live);
        bench.deliver();
        let key = message.key();
        assert_eq!(bench.lives(lina, kenji, &key), 0, "{name}");
        assert!(
            !bench.heard(lina).contains(&"from before".to_owned()),
            "{name}"
        );
        assert!(
            bench.sent[start..]
                .iter()
                .all(|(_, _, b)| !matches!(b, RoomBody::Stored(_))),
            "{name}"
        );
        assert_eq!(bench.hung_up(lina, sam), None);
    }
}

#[test]
fn nothing_is_relayed_to_a_former_member_link() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    // A former member that keeps its link open, as an honest one does not.
    let orin = bench.add_raw(kenji, "orin");
    bench.cut(kenji, orin);
    let kick = RoomOp::Kick(bench.who(orin));
    bench.call(kenji, |hub, env| hub.request(env, kick, None));
    bench.settle();
    assert!(!bench.is_in(lina, orin));
    assert!(bench.links.contains(&pair(lina, orin)), "still linked");
    let key = bench.say(
        kenji,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "after the kick",
    );
    bench.deliver();
    assert!(bench.heard_once(lina, "after the kick"));
    assert_eq!(bench.lives(lina, orin, &key), 0);
}

#[test]
fn an_author_past_its_limit_is_stored_but_not_relayed() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    let (kenji, lina) = (0, 1);
    bench.cut(lina, mallory);
    let mut keys = Vec::new();
    for n in 0..31 {
        let message = bench.signed(
            mallory,
            bench.clock.wall(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("line {n}"),
        );
        keys.push(message.key());
        let live = bench.live(mallory, &message);
        bench.inject(mallory, kenji, live);
    }
    bench.deliver();
    assert_eq!(bench.hung_up(kenji, mallory), None, "the link stays");
    assert_eq!(bench.heard(kenji).len(), 31, "all stored");
    let relayed: Vec<_> = keys.iter().map(|k| bench.lives(kenji, lina, k)).collect();
    assert_eq!(relayed[..30], [1; 30]);
    assert_eq!(relayed[30], 0);
    // The next period, relayed again.
    bench.clock.advance(secs(10));
    let message = bench.signed(
        mallory,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "later",
    );
    let live = bench.live(mallory, &message);
    bench.inject(mallory, kenji, live);
    assert_eq!(bench.lives(kenji, lina, &message.key()), 1);
}

#[test]
fn a_link_past_300_messages_in_10s_is_cut() {
    let mut bench = Bench::with(&["lina"]);
    let mallory = bench.add_raw(0, "mallory");
    for n in 0..301 {
        let message = bench.signed(
            mallory,
            bench.clock.wall(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("{n}"),
        );
        let live = bench.live(mallory, &message);
        assert_eq!(bench.hung_up(0, mallory), None, "message {n}");
        bench.inject(mallory, 0, live);
    }
    assert_eq!(bench.hung_up(0, mallory), Some(CloseReason::RateLimited));
    assert_eq!(bench.heard(0).len(), 300);
}

#[test]
fn a_message_opened_late_is_relayed_when_opened() {
    let mut bench = Bench::with(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    // kenji and sam move on alone; lina and noor stay behind.
    bench.isolate(lina);
    bench.isolate(noor);
    bench.call(kenji, |hub, env| hub.request(env, topic("later"), None));
    bench.settle();
    bench.cut(kenji, sam);
    let key = bench.say(
        sam,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "from the next epoch",
    );

    // lina reads the message before the commit it was sealed after.
    bench.link(lina, noor);
    bench.link(lina, sam);
    bench.settle();
    assert_eq!(bench.topic(lina), "later");
    assert!(bench.heard_once(lina, "from the next epoch"));
    assert_eq!(bench.lives(lina, noor, &key), 1);
    assert!(bench.heard_once(noor, "from the next epoch"));
}

#[test]
fn a_message_from_before_a_newcomer_came_is_not_relayed_to_it() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let before = bench.clock.wall();
    bench.clock.advance(minutes(30));
    let noor = bench.add(kenji, "noor");
    let mallory = bench.add_raw(kenji, "mallory");
    bench.cut(kenji, mallory);
    bench.cut(noor, mallory);
    // A message dated before noor came, sealed now: as one written alone and
    // sent once the author is back.
    let message = bench.signed(
        mallory,
        before,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "old news",
    );
    let live = bench.live(mallory, &message);
    bench.inject(mallory, lina, live);
    bench.deliver();
    assert!(bench.heard_once(lina, "old news"));
    let key = message.key();
    assert_eq!(bench.lives(lina, kenji, &key), 1);
    assert_eq!(bench.lives(lina, noor, &key), 0);
    assert!(bench.heard(noor).is_empty());
}

#[test]
fn a_busy_member_says_so_and_hangs_up() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let who = bench.who(lina);
    let start = bench.sent.len();
    bench.call(kenji, |hub, _| Ok(hub.busy(who)));
    assert!(matches!(&bench.sent[start..], [(0, 1, RoomBody::Busy)]));
    assert_eq!(bench.hung_up(kenji, lina), Some(CloseReason::Refused));

    bench.link(kenji, lina);
    bench.inject(kenji, lina, RoomBody::Busy);
    let kenji_id = bench.who(kenji);
    assert!(bench.saw(
        lina,
        |e| matches!(e, RoomOut::Busy { who } if *who == kenji_id)
    ));
    assert_eq!(bench.hung_up(lina, kenji), Some(CloseReason::Peer));
}

#[test]
fn a_day_long_message_lives_4_h_in_a_room_capped_at_4_h() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let cap = RoomOp::MaxLifetime(Lifetime::H4);
    bench.call(kenji, |hub, env| hub.request(env, cap, None));
    bench.settle();
    for i in [kenji, lina] {
        let max = bench.room(i).group.state().settings.max_lifetime;
        assert_eq!(max, Lifetime::H4);
    }
    // sam, who came after, writes for a day anyway.
    let sam = bench.add_raw(kenji, "sam");
    let day = bench.signed(
        sam,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::H24),
        "for a day",
    );
    let live = bench.live(sam, &day);
    bench.inject(sam, kenji, live);
    bench.deliver();
    for i in [kenji, lina] {
        assert!(bench.heard_once(i, "for a day"));
        // Kept and relayed as signed; only its end here moves.
        let kept = bench.nodes[i].ephemeral.get(&day.key()).unwrap();
        assert_eq!(kept.message.mode, MessageMode::Ephemeral(Lifetime::H24));
        assert_eq!(
            bench.nodes[i].ephemeral.remaining(&day.key()),
            Some(secs(4 * 3600))
        );
    }
    // A member's own message is signed for the room's longest lifetime.
    let own = bench.say(lina, MessageMode::Ephemeral(Lifetime::H24), "mine");
    bench.deliver();
    for i in [kenji, lina] {
        let kept = bench.nodes[i].ephemeral.get(&own).unwrap();
        assert_eq!(kept.message.mode, MessageMode::Ephemeral(Lifetime::H4));
    }
    bench.pass(secs(4 * 3600));
    for i in [kenji, lina] {
        assert!(bench.nodes[i].ephemeral.get(&day.key()).is_none());
        assert!(bench.nodes[i].ephemeral.get(&own).is_none());
    }
}

#[test]
fn held_messages_follow_a_lowered_max_lifetime_and_never_a_raised_one() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let early = bench.say(lina, MessageMode::Ephemeral(Lifetime::H24), "early");
    bench.deliver();
    let sent = bench.nodes[kenji]
        .ephemeral
        .get(&early)
        .unwrap()
        .message
        .sent_at;
    bench.pass(secs(3600));
    let left = |bench: &Bench, i: usize| bench.nodes[i].ephemeral.remaining(&early);
    let until = |bench: &Bench, hours: u64| {
        Some(Duration::from_millis(
            sent.0 + hours * 3_600_000 - bench.clock.wall().0,
        ))
    };
    for i in [kenji, lina] {
        assert_eq!(left(&bench, i), until(&bench, 24));
    }
    let set = |max| RoomOp::MaxLifetime(max);
    bench.call(kenji, |hub, env| hub.request(env, set(Lifetime::H4), None));
    bench.settle();
    for i in [kenji, lina] {
        assert_eq!(
            bench.room(i).group.state().settings.max_lifetime,
            Lifetime::H4
        );
        assert_eq!(left(&bench, i), until(&bench, 4), "brought down");
    }
    // Raised again: what is held keeps its end.
    bench.call(kenji, |hub, env| hub.request(env, set(Lifetime::H24), None));
    bench.settle();
    for i in [kenji, lina] {
        assert_eq!(
            bench.room(i).group.state().settings.max_lifetime,
            Lifetime::MAX
        );
        assert_eq!(left(&bench, i), until(&bench, 4), "never lengthened");
    }
    let wait = until(&bench, 4).unwrap();
    bench.pass(wait);
    for i in [kenji, lina] {
        assert!(bench.nodes[i].ephemeral.get(&early).is_none());
    }
}

// Presence of the owner and the moderators, "Moderator required", mutes.

impl Bench {
    /// kenji turns "Moderator required" on.
    fn require_moderator(&mut self) {
        let on = RoomOp::ModeratorRequired(true);
        self.call(0, |hub, env| hub.request(env, on, None));
        self.settle();
        for i in 0..self.nodes.len() {
            if self.nodes[i].hub.is_some() {
                assert!(self.room(i).group.state().settings.moderator_required);
            }
        }
    }

    /// Time passes as in an app: a tick every 10 s at most, the frames going.
    fn run(&mut self, d: Duration) {
        let mut left = d;
        while !left.is_zero() {
            let step = left.min(secs(10));
            self.pass(step);
            left -= step;
        }
    }

    fn open(&self, i: usize) -> bool {
        let hub = self.nodes[i].hub.as_ref().unwrap();
        hub.is_open(self.clock.wall())
    }

    /// A presence of `by`, dated now.
    fn presence(&self, by: usize) -> RoomBody {
        let at = self.clock.wall();
        RoomBody::Presence(SignedPresence::sign(&self.nodes[by].id, self.id(), at))
    }

    /// The presences `from` sent to `to` since `start`.
    fn presences(&self, start: usize, from: usize, to: usize) -> usize {
        self.sent[start..]
            .iter()
            .filter(|(f, t, b)| (*f, *t) == (from, to) && matches!(b, RoomBody::Presence(_)))
            .count()
    }

    /// The room closed for `i`, as its hub said.
    fn closed_for(&self, i: usize) -> bool {
        self.saw(i, |e| matches!(e, RoomOut::OpenChanged(false)))
    }

    /// `message` sealed by `i`, a member with a hub, as its hub never would.
    fn sealed_by_hub(&mut self, i: usize, message: &SignedMessage) -> RoomBody {
        let node = &mut self.nodes[i];
        let mut room = node.hub.take().unwrap().into_room();
        let bytes = room.group.seal(&node.id, &wire::encode(message)).unwrap();
        node.hub = Some(RoomHub::open(room));
        let linked: Vec<usize> = (0..self.nodes.len())
            .filter(|o| *o != i && self.links.contains(&pair(i, *o)))
            .collect();
        for other in linked {
            let who = self.who(other);
            self.call(i, |hub, env| hub.link_up(env, who, Access::Member));
        }
        RoomBody::Live {
            key: message.key(),
            bytes,
        }
    }

    fn mute(&mut self, by: usize, who: usize) {
        let op = RoomOp::Mute {
            who: self.who(who),
            until: mute_until(self.clock.wall()),
        };
        self.call(by, |hub, env| hub.request(env, op, None));
        self.settle();
    }
}

#[test]
fn moderator_required_is_off_by_default() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    assert!(!bench.room(sam).group.state().settings.moderator_required);
    // Neither the owner nor a moderator online, for long.
    bench.isolate(kenji);
    bench.pass(minutes(10));
    for i in [lina, sam] {
        assert!(bench.open(i), "{}", bench.nodes[i].nick);
    }
    let line = "still open";
    bench.say(sam, MessageMode::Ephemeral(Lifetime::DEFAULT), line);
    bench.deliver();
    assert!(bench.heard_once(lina, line));
    // No presence is sent where none is needed.
    assert!(
        bench
            .sent
            .iter()
            .all(|(_, _, b)| !matches!(b, RoomBody::Presence(_)))
    );
}

#[test]
fn moderator_required_closes_the_room_after_3_min_without_presence() {
    let mut bench = Bench::with(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    bench.require_moderator();
    // Online, the owner and the moderator keep it open.
    bench.run(minutes(5));
    for i in [sam, noor] {
        assert!(bench.open(i));
        assert!(!bench.closed_for(i));
    }
    for i in [kenji, lina] {
        assert!(bench.presences(0, i, sam) > 0, "{}", bench.nodes[i].nick);
    }
    // Both go; the last presence comes through noor.
    bench.isolate(kenji);
    bench.isolate(lina);
    let last = bench.presence(lina);
    bench.inject(noor, sam, last);
    bench.run(secs(179));
    assert!(bench.open(sam));
    bench.run(secs(1));
    assert!(!bench.open(sam));
    assert!(bench.closed_for(sam));
    // The owner and the moderators themselves never find it closed.
    assert!(bench.open(kenji) && bench.open(lina));
    // Back: open again at its first presence.
    bench.link(lina, sam);
    bench.deliver();
    assert!(bench.open(sam));
    assert!(bench.saw(sam, |e| matches!(e, RoomOut::OpenChanged(true))));
}

#[test]
fn a_one_minute_drop_of_the_only_moderator_keeps_the_room_open() {
    let mut bench = Bench::with(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    bench.require_moderator();
    bench.isolate(kenji);
    bench.run(minutes(2));
    // lina is the only one online; her link drops for a minute.
    bench.isolate(lina);
    bench.run(secs(60));
    for i in [sam, noor] {
        assert!(bench.open(i), "{}", bench.nodes[i].nick);
    }
    bench.link_all(&[lina, sam, noor]);
    bench.run(minutes(4));
    for i in [sam, noor] {
        assert!(bench.open(i), "{}", bench.nodes[i].nick);
        assert!(
            !bench.closed_for(i),
            "never offline: {}",
            bench.nodes[i].nick
        );
    }
    // Gone 3 min: closed for everyone, and a message is refused, not lost.
    bench.isolate(lina);
    bench.run(secs(181));
    for i in [sam, noor] {
        assert!(!bench.open(i), "{}", bench.nodes[i].nick);
        assert!(bench.closed_for(i), "{}", bench.nodes[i].nick);
    }
    let start = bench.sent.len();
    let body = Body::Text("anyone?".into());
    let refused = bench.try_call(sam, |hub, env| {
        hub.send(env, MessageMode::Ephemeral(Lifetime::DEFAULT), body)
    });
    assert!(matches!(refused, Err(RoomError::RoomClosed)), "{refused:?}");
    bench.deliver();
    assert!(!bench.heard(noor).contains(&"anyone?".to_owned()));
    assert_eq!(bench.sent.len(), start);
}

#[test]
fn writing_in_a_closed_room_says_why() {
    let mut bench = Bench::with(&["sam", "noor"]);
    let (kenji, sam, noor) = (0, 1, 2);
    bench.require_moderator();
    bench.isolate(kenji);
    bench.pass(secs(181));
    assert!(!bench.open(sam));
    let before = bench.nodes[sam].events.len();
    let start = bench.sent.len();
    let body = Body::Text("hello?".into());
    let refused = bench.try_call(sam, |hub, env| {
        hub.send(env, MessageMode::Ephemeral(Lifetime::DEFAULT), body)
    });
    let Err(e) = refused else {
        panic!("sent in a closed room");
    };
    let shown = UserError::from(e);
    assert_eq!(shown, UserError::RoomClosed);
    assert_eq!(shown.to_string(), "Closed: no owner or moderator online");
    // Nothing shown as sent, nothing on the wire, nothing waiting to go.
    assert_eq!(bench.nodes[sam].events.len(), before);
    bench.pass(secs(11));
    assert_eq!(
        bench.sent[start..]
            .iter()
            .filter(|(_, _, b)| matches!(b, RoomBody::Live { .. }))
            .count(),
        0
    );
    let (me, room) = (bench.who(sam), bench.id());
    let node = &mut bench.nodes[sam];
    let waiting = node
        .outbox
        .next_in_room(node.store.as_ref().unwrap(), &bench.clock, &me, &room, 10)
        .unwrap();
    assert!(waiting.is_empty());
    assert!(!bench.heard(noor).contains(&"hello?".to_owned()));
}

#[test]
fn a_presence_from_a_plain_member_is_ignored() {
    let mut bench = Bench::with(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    bench.require_moderator();
    bench.isolate(kenji);
    bench.pass(secs(181));
    assert!(!bench.open(sam));
    // noor, a plain member, says it is there: not counted, not passed on.
    let start = bench.sent.len();
    let plain = bench.presence(noor);
    bench.inject(noor, sam, plain);
    bench.deliver();
    assert!(!bench.open(sam));
    assert_eq!(bench.presences(start, sam, lina), 0);
    assert_eq!(bench.hung_up(sam, noor), None);
    // The owner's own, relayed by noor: counted, and passed on to lina.
    let owner = bench.presence(kenji);
    bench.inject(noor, sam, owner);
    bench.deliver();
    assert!(bench.open(sam) && bench.open(lina));
    assert_eq!(bench.presences(start, sam, lina), 1);
    assert_eq!(bench.presences(start, sam, noor), 0, "never back");
}

#[test]
fn a_presence_is_checked_before_it_is_used_or_relayed() {
    let mut bench = Bench::with(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    bench.require_moderator();
    bench.isolate(kenji);
    bench.pass(secs(181));
    let start = bench.sent.len();
    let wall = bench.clock.wall();
    let room = bench.id();
    let kenji_id = &bench.nodes[kenji].id;
    let dated = |at: u64| RoomBody::Presence(SignedPresence::sign(kenji_id, room, Timestamp(at)));
    // Too old to count, too far ahead, or of another room.
    let stale = dated(wall.0 - 180_000);
    let ahead = dated(wall.0 + 5 * 60_000 + 1);
    let elsewhere = RoomBody::Presence(SignedPresence::sign(kenji_id, RoomId([7; 32]), wall));
    for body in [stale, ahead, elsewhere] {
        bench.inject(noor, sam, body);
        bench.deliver();
        assert!(!bench.open(sam));
    }
    assert_eq!(bench.presences(start, sam, lina), 0);
    // A signature that is not the owner's cuts the link it came on.
    let mut forged = SignedPresence::sign(&bench.nodes[noor].id, room, wall);
    forged.presence.by = bench.who(kenji);
    bench.inject(noor, sam, RoomBody::Presence(forged));
    assert!(!bench.open(sam));
    assert_eq!(bench.hung_up(sam, noor), Some(CloseReason::Protocol));
    assert_eq!(bench.presences(start, sam, lina), 0);
}

#[test]
fn a_moderator_flooding_presences_is_heard_once_per_half_period() {
    let mut bench = Bench::with(&["lina", "sam", "noor"]);
    let (kenji, lina, sam, noor) = (0, 1, 2, 3);
    bench.require_moderator();
    bench.isolate(kenji);
    bench.cut(lina, noor);
    let start = bench.sent.len();
    let room = bench.id();
    for n in 0..20u64 {
        let at = Timestamp(bench.clock.wall().0 + n);
        let body = RoomBody::Presence(SignedPresence::sign(&bench.nodes[kenji].id, room, at));
        bench.inject(lina, sam, body);
    }
    bench.deliver();
    assert_eq!(bench.presences(start, sam, noor), 1);
    assert_eq!(bench.hung_up(sam, lina), None);
    // The same again: older than what is kept, never passed on.
    bench.clock.advance(secs(30));
    let again = bench.presence(kenji);
    bench.inject(lina, sam, again.clone());
    bench.inject(lina, sam, again);
    bench.deliver();
    assert_eq!(bench.presences(start, sam, noor), 2);
}

#[test]
fn the_owner_cannot_be_muted() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let op = RoomOp::Op(bench.who(lina));
    bench.call(kenji, |hub, env| hub.request(env, op, None));
    bench.settle();
    for by in [kenji, lina] {
        let op = RoomOp::Mute {
            who: bench.who(kenji),
            until: mute_until(bench.clock.wall()),
        };
        let refused = bench.try_call(by, |hub, env| hub.request(env, op, None));
        let Err(e) = refused else {
            panic!("the owner muted");
        };
        assert!(
            matches!(
                e,
                RoomError::Mls(MlsError::Refused(Refusal::Op(OpRefusal::OwnerIsProtected)))
            ),
            "{e:?}"
        );
        assert_eq!(UserError::from(e), UserError::OwnerIsProtected);
    }
    // Nor by a plain member, of anyone.
    let op = RoomOp::Mute {
        who: bench.who(lina),
        until: mute_until(bench.clock.wall()),
    };
    assert!(
        bench
            .try_call(sam, |hub, env| hub.request(env, op, None))
            .is_err()
    );
    bench.settle();
    for i in [kenji, lina, sam] {
        assert!(bench.room(i).group.state().mutes.is_empty());
    }
}

#[test]
fn a_mute_is_made_for_12_h_from_now_only() {
    let mut bench = Bench::with(&["sam"]);
    let (kenji, sam) = (0, 1);
    let wall = bench.clock.wall();
    for until in [
        Timestamp(wall.0 + 24 * 3_600_000),
        Timestamp(wall.0 + 3_600_000),
        Timestamp(u64::MAX),
    ] {
        let op = RoomOp::Mute {
            who: bench.who(sam),
            until,
        };
        let refused = bench.try_call(kenji, |hub, env| hub.request(env, op, None));
        assert!(refused.is_err(), "{until:?}");
    }
    bench.mute(kenji, sam);
    assert_eq!(
        bench.room(sam).group.state().mute_of(&bench.who(sam)),
        Some(mute_until(wall))
    );
}

#[test]
fn a_muted_member_is_neither_shown_nor_relayed_for_12_h() {
    let mut bench = Bench::with(&["lina", "mika"]);
    let (kenji, lina, mika) = (0, 1, 2);
    // mika reaches lina through kenji only.
    bench.cut(lina, mika);
    let muted_at = bench.clock.wall();
    bench.mute(kenji, mika);
    // mika's own app says until when, and sends nothing.
    let hub = bench.nodes[mika].hub.as_ref().unwrap();
    assert_eq!(
        hub.muted_until(bench.clock.wall()),
        Some(mute_until(muted_at))
    );
    let body = Body::Text("buy now".into());
    let refused = bench.try_call(mika, |hub, env| {
        hub.send(env, MessageMode::Ephemeral(Lifetime::DEFAULT), body)
    });
    assert!(
        matches!(refused, Err(RoomError::Muted { until }) if until == mute_until(muted_at)),
        "{refused:?}"
    );
    // Written anyway, as an honest app does not: neither shown nor relayed.
    for (n, mode) in [
        MessageMode::Ephemeral(Lifetime::H24),
        MessageMode::Permanent,
    ]
    .into_iter()
    .enumerate()
    {
        let spam = bench.signed(mika, bench.clock.wall(), mode, &format!("buy now {n}"));
        let live = bench.sealed_by_hub(mika, &spam);
        bench.inject(mika, kenji, live);
        bench.deliver();
        assert!(bench.heard(kenji).is_empty(), "{mode:?}");
        assert_eq!(bench.lives(kenji, lina, &spam.key()), 0, "{mode:?}");
        assert!(!bench.logged(kenji, &spam.key()), "{mode:?}");
    }
    assert!(bench.heard(lina).is_empty());
    assert_eq!(bench.hung_up(kenji, mika), None);
    // Still muted a minute before the end, then free again.
    let end = mute_until(muted_at);
    bench.pass(Duration::from_millis(end.0 - bench.clock.wall().0) - minutes(1));
    let hub = bench.nodes[mika].hub.as_ref().unwrap();
    assert!(hub.muted_until(bench.clock.wall()).is_some());
    bench.pass(minutes(2));
    let hub = bench.nodes[mika].hub.as_ref().unwrap();
    assert_eq!(hub.muted_until(bench.clock.wall()), None);
    bench.say(mika, MessageMode::Ephemeral(Lifetime::DEFAULT), "sorry");
    bench.settle();
    assert!(bench.heard_once(lina, "sorry"));
    assert!(bench.heard_once(kenji, "sorry"));
}

#[test]
fn mls_messages_of_a_muted_member_are_still_relayed() {
    let mut bench = Bench::with(&["lina", "mika"]);
    let (kenji, lina, mika) = (0, 1, 2);
    bench.cut(lina, mika);
    bench.mute(kenji, mika);
    // Its own keys, renewed: through kenji to lina.
    let epoch = bench.epoch(lina);
    bench.call(mika, |hub, env| hub.renew(env));
    bench.settle();
    assert!(bench.epoch(lina) > epoch);
    bench.assert_agree(&[kenji, lina, mika]);
    assert!(
        bench
            .sent
            .iter()
            .any(|(f, t, b)| (*f, *t) == (kenji, lina) && matches!(b, RoomBody::Commit { .. }))
    );
    // Its departure: asked, passed on, committed.
    bench.call(mika, |hub, env| hub.leave(env));
    bench.settle();
    for i in [kenji, lina] {
        assert!(!bench.is_in(i, mika), "{}", bench.nodes[i].nick);
    }
}

#[test]
fn a_hub_that_starts_brings_held_messages_down_to_the_room_max() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let cap = RoomOp::MaxLifetime(Lifetime::H4);
    bench.call(kenji, |hub, env| hub.request(env, cap, None));
    bench.settle();
    // Held for a day, from before this room was opened again here.
    let day = bench.signed(
        lina,
        bench.clock.wall(),
        MessageMode::Ephemeral(Lifetime::H24),
        "from before",
    );
    bench.nodes[kenji].ephemeral.insert(day.clone()).unwrap();
    let room = bench.nodes[kenji].hub.take().unwrap().into_room();
    bench.nodes[kenji].hub = Some(RoomHub::open(room));
    bench.call(kenji, |hub, env| hub.on_tick(env));
    assert_eq!(
        bench.nodes[kenji].ephemeral.remaining(&day.key()),
        Some(secs(4 * 3600))
    );
}
