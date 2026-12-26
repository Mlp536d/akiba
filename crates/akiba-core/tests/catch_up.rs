//! Catch-up between members of a room: digests by period, history for
//! newcomers, "Ephemeral only" and deletions for everyone, on an in-memory
//! bench whose members may have their own wrong clocks.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use akiba_core::outbox::Outbox;
use akiba_core::room_link::Access;
use akiba_core::room_session::{Outs, RoomHub, RoomOut};
use akiba_core::rooms::{Room, RoomBook, RoomError, RoomKeys};
use akiba_core::session::{CloseReason, Env};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{PermanentError, PermanentLog, Quota, StoredEntry, append_in};
use akiba_mls::branch::Chain;
use akiba_mls::room::RoomGroup;
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{
    Body, Lifetime, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::room::{RoomName, RoomOp};
use akiba_proto::room_link::{
    Bucket, BucketSum, Held, KeyEntry, MAX_BATCH, Parts, RoomBody, RoomDigest, RoomItem,
};
use akiba_proto::wire;
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use tempfile::TempDir;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const T0: Timestamp = Timestamp(1_800_000_000_000);
const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn minutes(n: u64) -> Duration {
    secs(60 * n)
}

/// A member's own clock: the bench's, moved by an offset.
#[derive(Clone)]
struct Skewed {
    base: ManualClock,
    offset: Arc<AtomicI64>,
}

impl Clock for Skewed {
    fn wall(&self) -> Timestamp {
        let offset = self.offset.load(Ordering::Relaxed);
        Timestamp(self.base.wall().0.saturating_add_signed(offset))
    }

    fn mono(&self) -> Duration {
        self.base.mono()
    }
}

struct Node {
    nick: &'static str,
    id: Identity,
    clock: Skewed,
    _dir: TempDir,
    store: EncryptedStore,
    ephemeral: EphemeralStore<Skewed>,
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
    away: BTreeSet<usize>,
    wire: VecDeque<(usize, usize, RoomBody)>,
    /// Every frame sent, when, from whom, to whom.
    sent: Vec<(Duration, usize, usize, RoomBody)>,
}

fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

impl Bench {
    /// kenji, alone in `#den`.
    fn new() -> Bench {
        let mut bench = Bench {
            clock: ManualClock::new(T0),
            nodes: Vec::new(),
            links: BTreeSet::new(),
            away: BTreeSet::new(),
            wire: VecDeque::new(),
            sent: Vec::new(),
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

    fn with(names: &[&'static str]) -> Bench {
        let mut bench = Bench::new();
        for name in names {
            bench.add(0, name);
        }
        bench
    }

    fn spawn(&mut self, nick: &'static str) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let store = EncryptedStore::create(dir.path(), b"password", FAST).unwrap();
        let clock = Skewed {
            base: self.clock.clone(),
            offset: Arc::new(AtomicI64::new(0)),
        };
        self.nodes.push(Node {
            nick,
            id: Identity::generate(),
            ephemeral: EphemeralStore::new(clock.clone()),
            clock,
            _dir: dir,
            store,
            outbox: Outbox::new(),
            hub: None,
            raw: None,
            events: Vec::new(),
        });
        self.nodes.len() - 1
    }

    /// The clock of `i` is `ms` ahead (behind when negative) from now on.
    fn skew(&mut self, i: usize, ms: i64) {
        self.nodes[i].clock.offset.store(ms, Ordering::Relaxed);
    }

    fn wall(&self, i: usize) -> Timestamp {
        self.nodes[i].clock.wall()
    }

    fn admit(&mut self, i: usize, room: Room) {
        let now = self.wall(i);
        let store = &self.nodes[i].store;
        let mut book = RoomBook::load(store).unwrap();
        book.insert(store, room, now).unwrap();
        let room = book.into_rooms().pop().unwrap();
        self.nodes[i].hub = Some(RoomHub::open(room));
    }

    /// `by` adds a newcomer, dated by its own clock; the newcomer's room,
    /// dated by the newcomer's.
    fn join(&mut self, by: usize, name: &'static str) -> (usize, Room) {
        self.join_skewed(by, name, 0)
    }

    /// The same, the newcomer's clock off by `ms`.
    fn join_skewed(&mut self, by: usize, name: &'static str, ms: i64) -> (usize, Room) {
        let i = self.spawn(name);
        self.skew(i, ms);
        let keys = RoomKeys::generate();
        let card = keys.card(Nick::parse(name).unwrap());
        let room = self.room(by).id;
        let (pending, key_package) = RoomGroup::start_join(&self.nodes[i].id, card, room).unwrap();
        let who = self.who(i);
        let op = RoomOp::Add {
            who,
            at: self.wall(by),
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
        let arrived = self.wall(i);
        (i, Room::new(keys, group, chain, arrived).unwrap())
    }

    fn link_newcomer(&mut self, i: usize) {
        for other in 0..i {
            let present = self.nodes[other].hub.is_some() || self.nodes[other].raw.is_some();
            if present && !self.away.contains(&other) {
                self.link(other, i);
            }
        }
        self.settle();
    }

    fn add(&mut self, by: usize, name: &'static str) -> usize {
        let (i, room) = self.join(by, name);
        self.admit(i, room);
        self.link_newcomer(i);
        i
    }

    fn add_raw(&mut self, by: usize, name: &'static str) -> usize {
        let (i, room) = self.join(by, name);
        self.nodes[i].raw = Some(room);
        self.link_newcomer(i);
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
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, Skewed>) -> Result<Outs, RoomError>,
    ) -> Result<(), RoomError> {
        let node = &mut self.nodes[i];
        let clock = node.clock.clone();
        let hub = node.hub.as_mut().expect("a hub");
        let mut env = Env {
            me: &node.id,
            store: &node.store,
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
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, Skewed>) -> Result<Outs, RoomError>,
    ) {
        self.try_call(i, f).unwrap();
    }

    fn op(&mut self, by: usize, op: RoomOp) {
        self.call(by, |hub, env| hub.request(env, op, None));
        self.settle();
    }

    fn carry(&mut self, from: usize, outs: Outs) {
        let now = self.clock.mono();
        for out in outs {
            match out {
                RoomOut::Send { to, body } => {
                    let to = self.at(&to);
                    if self.links.contains(&pair(from, to)) {
                        self.sent.push((now, from, to, body.clone()));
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

    fn deliver(&mut self) -> usize {
        let mut carried = 0;
        while let Some((from, to, body)) = self.wire.pop_front() {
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

    fn pass(&mut self, d: Duration) -> usize {
        self.clock.advance(d);
        self.tick();
        self.deliver()
    }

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

    /// Lets several digest periods go by.
    fn wait_periods(&mut self, n: u64) {
        for _ in 0..n {
            self.pass(minutes(5));
            self.settle();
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

    fn assert_agree(&self, members: &[usize]) {
        let first = self.room(members[0]);
        for &i in &members[1..] {
            let room = self.room(i);
            let name = self.nodes[i].nick;
            assert_eq!(room.group.epoch(), first.group.epoch(), "{name}: epoch");
            assert_eq!(room.group.state(), first.group.state(), "{name}: state");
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

    /// A message signed by `i`'s identity and dated by its clock, not sent.
    fn sign(&self, i: usize, mode: MessageMode, text: &str) -> SignedMessage {
        let body = Body::Text(text.into());
        SignedMessage::sign(&self.nodes[i].id, self.id(), self.wall(i), mode, body).unwrap()
    }

    /// The texts `i` was given from others.
    fn heard(&self, i: usize) -> Vec<String> {
        let me = self.who(i);
        self.nodes[i]
            .events
            .iter()
            .filter_map(|e| match e {
                RoomOut::Deliver(m) if m.message.author != me => match &m.message.body {
                    Body::Text(t) | Body::Action(t) => Some(t.clone()),
                },
                _ => None,
            })
            .collect()
    }

    fn saw(&self, i: usize, wanted: impl Fn(&RoomOut) -> bool) -> bool {
        self.nodes[i].events.iter().any(wanted)
    }

    fn hung_up(&self, i: usize, on: usize) -> Option<CloseReason> {
        let on = self.who(on);
        self.nodes[i].events.iter().find_map(|e| match e {
            RoomOut::Hangup { to, reason } if *to == on => Some(*reason),
            _ => None,
        })
    }

    fn inject(&mut self, from: usize, to: usize, body: RoomBody) {
        let from = self.who(from);
        self.call(to, |hub, env| hub.on_frame(env, from, body));
    }

    fn entry(&self, i: usize, key: &MessageKey) -> Option<StoredEntry> {
        PermanentLog::new(&self.nodes[i].store)
            .get(&self.id(), key)
            .unwrap()
    }

    fn logged(&self, i: usize, key: &MessageKey) -> bool {
        matches!(self.entry(i, key), Some(StoredEntry::Message { .. }))
    }

    fn deleted_here(&self, i: usize, key: &MessageKey) -> bool {
        matches!(self.entry(i, key), Some(StoredEntry::Deleted { .. }))
    }

    fn message(&self, i: usize, key: &MessageKey) -> SignedMessage {
        match self.entry(i, key) {
            Some(StoredEntry::Message { message, .. }) => message,
            other => panic!("not a message: {other:?}"),
        }
    }

    fn ephemeral_has(&self, i: usize, key: &MessageKey) -> bool {
        self.nodes[i].ephemeral.get(key).is_some()
    }

    fn log_len(&self, i: usize) -> usize {
        PermanentLog::new(&self.nodes[i].store)
            .read(&self.id(), 0, 100_000)
            .unwrap()
            .len()
    }

    /// The catch-up bodies sent since `start`, from and to whom.
    fn catch_up_since(&self, start: usize) -> Vec<(usize, usize, &RoomBody)> {
        self.sent[start..]
            .iter()
            .filter(|(_, _, _, body)| {
                matches!(
                    body,
                    RoomBody::KeysWanted(_)
                        | RoomBody::Keys(_)
                        | RoomBody::ItemsWanted(_)
                        | RoomBody::Items(_)
                )
            })
            .map(|(_, from, to, body)| (*from, *to, body))
            .collect()
    }

    /// Erases `i`'s copy of the room, as the runtime does.
    fn erase(&mut self, i: usize) {
        let (id, now) = (self.id(), self.wall(i));
        PermanentLog::new(&self.nodes[i].store)
            .erase(&id, now)
            .unwrap();
        self.nodes[i].ephemeral.remove_room(&id);
    }

    /// `raw` plays a member who serves `to` what it likes: a digest that
    /// differs on `bucket`, then `entries` when asked for its keys, then
    /// `items` when asked for them. Whether `to` asked for the items.
    fn serve_forged(
        &mut self,
        raw: usize,
        to: usize,
        bucket: Bucket,
        entries: Vec<KeyEntry>,
        items: Vec<RoomItem>,
    ) -> bool {
        let start = self.sent.len();
        let forged = BucketSum {
            count: 99,
            sum: [9; 32],
        };
        let digest = RoomDigest {
            ephemeral_from: Timestamp(0),
            permanent_from: Timestamp(0),
            buckets: vec![(bucket, forged)],
        };
        self.inject(raw, to, RoomBody::Digest(digest));
        let asked_keys = self.sent[start..].iter().any(|(_, from, dest, body)| {
            (*from, *dest) == (to, raw)
                && matches!(body, RoomBody::KeysWanted(b) if b.contains(&bucket))
        });
        assert!(asked_keys, "{} asks for the keys", self.nodes[to].nick);
        let start = self.sent.len();
        self.inject(raw, to, RoomBody::Keys(entries));
        let asked_items = self.sent[start..].iter().any(|(_, from, dest, body)| {
            (*from, *dest) == (to, raw) && matches!(body, RoomBody::ItemsWanted(_))
        });
        self.inject(raw, to, RoomBody::Items(items));
        self.deliver();
        asked_items
    }
}

fn day_of(at: Timestamp) -> Bucket {
    Bucket::of(MessageMode::Permanent, at)
}

#[test]
fn equal_rooms_exchange_only_the_digest() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    for n in 0..3 {
        bench.say(kenji, MessageMode::Permanent, &format!("kenji {n}"));
        bench.say(
            lina,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("lina {n}"),
        );
        bench.say(noor, MessageMode::Permanent, &format!("noor {n}"));
        bench.pass(secs(5));
    }
    bench.settle();
    let start = bench.sent.len();
    bench.cut(kenji, lina);
    bench.link(kenji, lina);
    bench.settle();
    bench.wait_periods(4);
    let digests = |from: usize, to: usize| {
        bench.sent[start..]
            .iter()
            .filter(|(_, f, t, body)| (*f, *t) == (from, to) && matches!(body, RoomBody::Digest(_)))
            .count()
    };
    for (a, b) in [(kenji, lina), (lina, kenji), (noor, lina), (kenji, noor)] {
        assert!(digests(a, b) >= 2, "{a} tells {b} its digest");
    }
    assert_eq!(bench.catch_up_since(start), []);
}

#[test]
fn a_member_absent_10_hours_gets_live_ephemerals_and_missed_permanents() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    bench.isolate(lina);
    let gone = bench.say(
        kenji,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "gone by then",
    );
    bench.settle();
    bench.pass(Duration::from_secs(3 * 3600));
    let live = bench.say(
        kenji,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "still alive",
    );
    let kept: Vec<_> = (0..3)
        .map(|n| bench.say(noor, MessageMode::Permanent, &format!("missed {n}")))
        .collect();
    bench.settle();
    for _ in 0..10 {
        bench.pass(Duration::from_secs(3600));
    }
    bench.settle();
    let start = bench.sent.len();
    bench.link(lina, kenji);
    bench.link(lina, noor);
    bench.settle();

    assert!(bench.ephemeral_has(lina, &live));
    assert!(!bench.ephemeral_has(lina, &gone));
    assert!(kept.iter().all(|k| bench.logged(lina, k)));
    let heard = bench.heard(lina);
    assert!(heard.contains(&"still alive".to_owned()));
    assert!(!heard.contains(&"gone by then".to_owned()));
    assert_eq!(heard.iter().filter(|t| t.starts_with("missed")).count(), 3);
    let served = bench
        .catch_up_since(start)
        .iter()
        .any(|(_, to, body)| *to == lina && matches!(body, RoomBody::Items(i) if !i.is_empty()));
    assert!(served, "by catch-up, not from an outbox");
    bench.assert_agree(&[kenji, lina, noor]);
}

#[test]
fn catch_up_serves_ephemerals_up_to_24h() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    bench.isolate(lina);
    let day = bench.say(kenji, MessageMode::Ephemeral(Lifetime::H24), "all day");
    let half = bench.say(noor, MessageMode::Ephemeral(Lifetime::H12), "half a day");
    let hour = bench.say(noor, MessageMode::Ephemeral(Lifetime::H1), "an hour");
    bench.settle();
    for _ in 0..20 {
        bench.pass(Duration::from_secs(3600));
    }
    let late = bench.say(noor, MessageMode::Ephemeral(Lifetime::H4), "late");
    bench.settle();
    let start = bench.sent.len();
    bench.link(lina, kenji);
    bench.link(lina, noor);
    bench.settle();

    // 20 h old: past the 12 h of before, within its own day.
    assert!(bench.ephemeral_has(lina, &day));
    assert!(bench.ephemeral_has(lina, &late));
    assert!(!bench.ephemeral_has(lina, &half));
    assert!(!bench.ephemeral_has(lina, &hour));
    let heard = bench.heard(lina);
    assert!(heard.contains(&"all day".to_owned()));
    assert!(!heard.contains(&"half a day".to_owned()));
    assert!(!heard.contains(&"an hour".to_owned()));
    let served = bench
        .catch_up_since(start)
        .iter()
        .any(|(_, to, body)| *to == lina && matches!(body, RoomBody::Items(i) if !i.is_empty()));
    assert!(served, "by catch-up, not from an outbox");
    // It ends with its day, everywhere.
    for _ in 0..4 {
        bench.pass(Duration::from_secs(3600));
    }
    for i in [kenji, lina, noor] {
        assert!(!bench.ephemeral_has(i, &day), "{i}");
    }
}

/// The same message served by catch-up with another lifetime: its signature
/// breaks, the link is cut, and the real one, served by another, is taken.
#[test]
fn a_lifetime_changed_in_catch_up_is_refused_and_the_real_one_passes() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let mika = bench.add_raw(kenji, "mika");
    bench.isolate(sam);
    let key = bench.say(kenji, MessageMode::Ephemeral(Lifetime::H1), "for an hour");
    bench.settle();
    let real = bench.nodes[lina].ephemeral.get(&key).unwrap().clone();
    let mut longer = real.clone();
    longer.message.mode = MessageMode::Ephemeral(Lifetime::H24);
    let entries = vec![KeyEntry {
        key,
        at: real.message.sent_at,
        held: Held::Ephemeral,
    }];
    let bucket = Bucket::of(real.message.mode, real.message.sent_at);
    bench.link(sam, mika);
    let asked = bench.serve_forged(mika, sam, bucket, entries, vec![RoomItem::Message(longer)]);
    assert!(asked);
    assert_eq!(bench.hung_up(sam, mika), Some(CloseReason::Protocol));
    assert!(!bench.ephemeral_has(sam, &key));

    bench.link(sam, lina);
    bench.settle();
    assert!(bench.ephemeral_has(sam, &key));
    assert_eq!(bench.nodes[sam].ephemeral.get(&key), Some(&real));
    assert_eq!(
        bench.nodes[sam].ephemeral.remaining(&key),
        bench.nodes[lina].ephemeral.remaining(&key)
    );
}

#[test]
fn without_history_a_newcomer_gets_nothing_older_even_from_a_modified_member() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let mallory = bench.add_raw(kenji, "mallory");
    let old_permanent = bench.say(lina, MessageMode::Permanent, "old permanent");
    let old_ephemeral = bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "old ephemeral",
    );
    bench.settle();
    bench.pass(minutes(2));
    let sam = bench.add(kenji, "sam");
    bench.wait_periods(2);
    assert!(bench.heard(sam).is_empty(), "nothing from before");
    assert!(!bench.logged(sam, &old_permanent));
    assert!(!bench.ephemeral_has(sam, &old_ephemeral));

    // mallory says the old messages are new, and serves them.
    let now = bench.wall(sam);
    let old: Vec<_> = [old_permanent, old_ephemeral]
        .iter()
        .map(|key| match bench.entry(kenji, key) {
            Some(StoredEntry::Message { message, .. }) => message,
            _ => bench.nodes[kenji].ephemeral.get(key).unwrap().clone(),
        })
        .collect();
    let entries = vec![
        KeyEntry {
            key: old_permanent,
            at: now,
            held: Held::Permanent,
        },
        KeyEntry {
            key: old_ephemeral,
            at: now,
            held: Held::Ephemeral,
        },
    ];
    let items = old.iter().cloned().map(RoomItem::Message).collect();
    let asked = bench.serve_forged(mallory, sam, day_of(now), entries, items);
    assert!(asked, "the dates said nothing against them");
    assert!(bench.heard(sam).is_empty());
    assert!(!bench.logged(sam, &old_permanent));
    assert!(!bench.ephemeral_has(sam, &old_ephemeral));
    // Unasked, they are not even looked at.
    for message in old {
        bench.inject(
            mallory,
            sam,
            RoomBody::Items(vec![RoomItem::Message(message)]),
        );
    }
    assert!(bench.heard(sam).is_empty());
}

#[test]
fn with_history_a_newcomer_gets_the_permanent_log_from_anyone() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    bench.op(kenji, RoomOp::History(true));
    let old: Vec<_> = (0..5)
        .map(|n| bench.say(lina, MessageMode::Permanent, &format!("old {n}")))
        .collect();
    let ephemeral = bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "old ephemeral",
    );
    bench.settle();
    // The author is away when the newcomer comes.
    bench.isolate(lina);
    bench.pass(minutes(2));
    let sam = bench.add(kenji, "sam");
    bench.settle();
    assert!(old.iter().all(|k| bench.logged(sam, k)));
    assert_eq!(bench.heard(sam).len(), 5);
    assert!(!bench.ephemeral_has(sam, &ephemeral), "never an ephemeral");
    let state = bench.room(sam).group.state();
    assert!(
        state
            .members
            .iter()
            .any(|m| m.who == bench.who(sam) && m.history)
    );
}

#[test]
fn a_message_changed_by_the_relaying_member_is_refused() {
    let mut bench = Bench::with(&["lina"]);
    let kenji = 0;
    let mallory = bench.add_raw(kenji, "mallory");
    let sam = bench.add(kenji, "sam");
    bench.isolate(sam);
    let key = bench.say(kenji, MessageMode::Permanent, "the real text");
    bench.settle();
    let real = bench.message(kenji, &key);
    let mut changed = real.clone();
    changed.message.body = Body::Text("a changed text".into());

    bench.link(sam, mallory);
    let entry = KeyEntry {
        key,
        at: real.message.sent_at,
        held: Held::Permanent,
    };
    let asked = bench.serve_forged(
        mallory,
        sam,
        day_of(real.message.sent_at),
        vec![entry],
        vec![RoomItem::Message(changed)],
    );
    assert!(asked);
    assert!(!bench.logged(sam, &key));
    assert!(bench.heard(sam).is_empty());
    assert_eq!(bench.hung_up(sam, mallory), Some(CloseReason::Protocol));

    // From an honest member, the real one.
    bench.link(sam, kenji);
    bench.settle();
    assert_eq!(bench.heard(sam), ["the real text"]);
    assert_eq!(bench.message(sam, &key), real);
}

#[test]
fn a_message_from_someone_never_in_the_room_is_refused() {
    let mut bench = Bench::with(&["lina", "yuki"]);
    let (kenji, yuki) = (0, 2);
    let mallory = bench.add_raw(kenji, "mallory");
    let sam = bench.add(kenji, "sam");
    bench.isolate(sam);
    // A former member's messages are still the room's.
    let from_yuki = bench.say(yuki, MessageMode::Permanent, "from yuki");
    bench.settle();
    bench.op(kenji, RoomOp::Kick(bench.who(yuki)));

    let outsider = Identity::generate();
    let now = bench.wall(kenji);
    let stranger = SignedMessage::sign(
        &outsider,
        bench.id(),
        now,
        MessageMode::Permanent,
        Body::Text("from nowhere".into()),
    )
    .unwrap();
    let entry = KeyEntry {
        key: stranger.key(),
        at: now,
        held: Held::Permanent,
    };
    bench.link(sam, mallory);
    bench.serve_forged(
        mallory,
        sam,
        day_of(now),
        vec![entry],
        vec![RoomItem::Message(stranger.clone())],
    );
    assert!(!bench.logged(sam, &stranger.key()));
    assert!(bench.heard(sam).is_empty());
    assert_eq!(bench.hung_up(sam, mallory), None, "signed, just not theirs");

    bench.link(sam, kenji);
    bench.settle();
    assert!(bench.logged(sam, &from_yuki));
    assert_eq!(bench.heard(sam), ["from yuki"]);
}

#[test]
fn the_setting_applies_to_those_who_arrive_after_it() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let early = bench.say(lina, MessageMode::Permanent, "early");
    bench.settle();
    bench.pass(minutes(2));
    let sam = bench.add(kenji, "sam");
    bench.op(kenji, RoomOp::History(true));
    let yuki = bench.add(kenji, "yuki");
    bench.op(kenji, RoomOp::History(false));
    let orin = bench.add(kenji, "orin");
    bench.wait_periods(2);

    assert!(bench.logged(yuki, &early));
    assert!(!bench.logged(sam, &early), "it came before the setting");
    assert!(
        !bench.logged(orin, &early),
        "it came after it was turned off"
    );
    let state = bench.room(kenji).group.state();
    let history = |i: usize| {
        state
            .members
            .iter()
            .find(|m| m.who == bench.who(i))
            .unwrap()
            .history
    };
    assert!(!history(sam) && history(yuki) && !history(orin));
    // What is written after an arrival reaches everyone.
    let later = bench.say(lina, MessageMode::Permanent, "later");
    bench.settle();
    assert!([sam, yuki, orin].iter().all(|&i| bench.logged(i, &later)));
}

#[test]
fn ephemeral_only_refuses_new_permanents_and_keeps_old_ones() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    let old = bench.say(lina, MessageMode::Permanent, "old");
    bench.settle();
    bench.pass(minutes(1));
    let since = bench.wall(kenji);
    bench.op(kenji, RoomOp::EphemeralOnly(Some(since)));
    // Added after the setting, so its group seals at the epoch members are in.
    let mallory = bench.add_raw(kenji, "mallory");

    for i in [kenji, lina] {
        let body = Body::Text("permanent".into());
        let sent = bench.try_call(i, |hub, env| hub.send(env, MessageMode::Permanent, body));
        assert!(matches!(sent, Err(RoomError::EphemeralOnly)));
    }
    bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "still possible",
    );
    bench.settle();
    assert!(bench.heard(kenji).contains(&"still possible".to_owned()));

    // From a member who ignores the setting: neither live nor by catch-up.
    let late = bench.sign(mallory, MessageMode::Permanent, "late");
    let node = &mut bench.nodes[mallory];
    let live = node
        .raw
        .as_mut()
        .unwrap()
        .group
        .seal(&node.id, &wire::encode(&late))
        .unwrap();
    bench.inject(
        mallory,
        kenji,
        RoomBody::Live {
            key: late.key(),
            bytes: live,
        },
    );
    let entry = KeyEntry {
        key: late.key(),
        at: late.message.sent_at,
        held: Held::Permanent,
    };
    let day = day_of(late.message.sent_at);
    bench.serve_forged(
        mallory,
        lina,
        day,
        vec![entry],
        vec![RoomItem::Message(late.clone())],
    );
    assert!(!bench.logged(kenji, &late.key()) && !bench.logged(lina, &late.key()));

    // What was written before stays, and still reaches a newcomer.
    assert!(bench.logged(kenji, &old) && bench.logged(lina, &old));
    bench.op(kenji, RoomOp::History(true));
    let sam = bench.add(kenji, "sam");
    bench.settle();
    assert!(bench.logged(sam, &old));
    assert!(!bench.logged(sam, &late.key()));
}

#[test]
fn a_moderator_deletes_for_everyone_and_absent_members_too() {
    let mut bench = Bench::with(&["lina", "sam", "yuki"]);
    let (kenji, lina, sam, yuki) = (0, 1, 2, 3);
    bench.op(kenji, RoomOp::Op(bench.who(lina)));
    let oops = bench.say(sam, MessageMode::Permanent, "oops");
    bench.settle();
    assert!(bench.logged(yuki, &oops));
    bench.isolate(yuki);

    bench.call(lina, |hub, env| hub.delete(env, oops));
    bench.settle();
    for i in [kenji, lina, sam] {
        assert!(bench.deleted_here(i, &oops), "{}", bench.nodes[i].nick);
    }
    for i in [kenji, sam] {
        assert!(bench.saw(i, |e| matches!(e, RoomOut::Deleted(k) if *k == oops)));
    }

    // yuki comes back: lina is still a moderator (see
    // a_moderator_who_lost_the_role_deletes_nothing_more).
    bench.link(yuki, kenji);
    bench.settle();
    assert!(bench.deleted_here(yuki, &oops));
    assert!(bench.saw(yuki, |e| matches!(e, RoomOut::Deleted(k) if *k == oops)));

    // A newcomer who sees the history gets the deletion, never the message.
    bench.op(kenji, RoomOp::History(true));
    let orin = bench.add(kenji, "orin");
    bench.settle();
    assert!(bench.deleted_here(orin, &oops));
    assert!(bench.heard(orin).is_empty());
}

#[test]
fn a_plain_member_cannot_delete_someone_elses_message() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let mallory = bench.add_raw(kenji, "mallory");
    let kenjis = bench.say(kenji, MessageMode::Permanent, "kenji's");
    let sams = bench.say(sam, MessageMode::Permanent, "sam's");
    bench.settle();

    let refused = bench.try_call(sam, |hub, env| hub.delete(env, kenjis));
    assert!(matches!(refused, Err(RoomError::CannotDelete)));
    bench.settle();
    assert!(bench.logged(lina, &kenjis) && bench.logged(sam, &kenjis));

    // One signed by a plain member and served anyway is refused.
    let at = bench.message(kenji, &kenjis).message.sent_at;
    let forged = SignedDeletion::sign(&bench.nodes[mallory].id, bench.id(), kenjis, at);
    let entry = KeyEntry {
        key: kenjis,
        at,
        held: Held::Deleted,
    };
    let asked = bench.serve_forged(
        mallory,
        lina,
        day_of(at),
        vec![entry],
        vec![RoomItem::Deletion(forged)],
    );
    assert!(asked, "lina has the message, the other says it is deleted");
    assert!(bench.logged(lina, &kenjis));

    // Its author may.
    bench.call(sam, |hub, env| hub.delete(env, sams));
    bench.settle();
    assert!(
        [kenji, lina, sam]
            .iter()
            .all(|&i| bench.deleted_here(i, &sams))
    );
}

#[test]
fn a_moderator_who_lost_the_role_deletes_nothing_more() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let mallory = bench.add_raw(kenji, "mallory");
    bench.op(kenji, RoomOp::Op(bench.who(lina)));
    bench.op(kenji, RoomOp::Deop(bench.who(lina)));
    let sams = bench.say(sam, MessageMode::Permanent, "sam's");
    bench.settle();
    let refused = bench.try_call(lina, |hub, env| hub.delete(env, sams));
    assert!(matches!(refused, Err(RoomError::CannotDelete)));

    // Signed by lina all the same, and served: she was a moderator, no more.
    let at = bench.message(sam, &sams).message.sent_at;
    let late = SignedDeletion::sign(&bench.nodes[lina].id, bench.id(), sams, at);
    let entry = KeyEntry {
        key: sams,
        at,
        held: Held::Deleted,
    };
    let asked = bench.serve_forged(
        mallory,
        kenji,
        day_of(at),
        vec![entry],
        vec![RoomItem::Deletion(late)],
    );
    assert!(asked, "kenji has the message, the other says it is deleted");
    assert!(bench.logged(kenji, &sams));
    assert!(!bench.deleted_here(kenji, &sams));
}

#[test]
fn what_a_banned_person_writes_is_never_taken() {
    let mut bench = Bench::with(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let mallory = bench.add_raw(kenji, "mallory");
    let ban = RoomOp::Ban {
        who: bench.who(sam),
        nick: Nick::parse("sam").unwrap(),
    };
    bench.op(kenji, ban);
    bench.settle();

    // sam writes on, and a member on sam's side serves it.
    for mode in [
        MessageMode::Permanent,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
    ] {
        let after = bench.sign(sam, mode, "after the ban");
        let at = after.message.sent_at;
        let held = match mode {
            MessageMode::Permanent => Held::Permanent,
            MessageMode::Ephemeral(_) => Held::Ephemeral,
        };
        let entry = KeyEntry {
            key: after.key(),
            at,
            held,
        };
        bench.serve_forged(
            mallory,
            lina,
            Bucket::of(mode, at),
            vec![entry],
            vec![RoomItem::Message(after.clone())],
        );
        assert!(!bench.logged(lina, &after.key()));
        assert!(!bench.ephemeral_has(lina, &after.key()));
    }
    assert!(bench.heard(lina).is_empty());
}

#[test]
fn an_erased_room_does_not_fill_again() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    let old: Vec<_> = (0..3)
        .map(|n| bench.say(kenji, MessageMode::Permanent, &format!("old {n}")))
        .collect();
    let old_ephemeral = bench.say(
        kenji,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "old ephemeral",
    );
    bench.settle();
    assert!(old.iter().all(|k| bench.logged(lina, k)));

    bench.erase(lina);
    let start = bench.sent.len();
    bench.cut(kenji, lina);
    bench.link(kenji, lina);
    bench.settle();
    bench.wait_periods(2);
    assert_eq!(bench.log_len(lina), 0);
    assert!(!bench.ephemeral_has(lina, &old_ephemeral));
    let asked = bench
        .catch_up_since(start)
        .iter()
        .any(|(from, _, body)| *from == lina && matches!(body, RoomBody::ItemsWanted(_)));
    assert!(!asked, "nothing from before the erase is asked for");

    // What is written after it still comes, by catch-up too.
    bench.pass(minutes(1));
    bench.isolate(lina);
    let after = bench.say(kenji, MessageMode::Permanent, "after");
    bench.settle();
    bench.link(lina, noor);
    bench.settle();
    assert!(bench.logged(lina, &after));
    assert_eq!(bench.log_len(lina), 1);
}

#[test]
fn a_wrong_clock_is_reported_and_does_not_open_the_past() {
    let mut bench = Bench::new();
    let kenji = 0;
    bench.skew(kenji, -2 * HOUR_MS);
    let lina = bench.add(kenji, "lina");
    let noor = bench.add(kenji, "noor");
    bench.skew(noor, 10 * MINUTE_MS);
    // Half an hour before sam comes, by the right clock.
    let before = bench.say(lina, MessageMode::Permanent, "before, permanent");
    let before_ephemeral = bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "before, ephemeral",
    );
    bench.settle();
    bench.pass(minutes(30));

    // The inviter dates the arrival two hours early: it is still possible.
    let sam = bench.add(kenji, "sam");
    let joined = bench
        .room(lina)
        .group
        .state()
        .members
        .iter()
        .find(|m| m.who == bench.who(sam))
        .unwrap()
        .joined_at;
    assert!(joined.0 + 90 * MINUTE_MS as u64 <= bench.wall(sam).0);
    bench.wait_periods(2);
    assert!(!bench.logged(sam, &before));
    assert!(!bench.ephemeral_has(sam, &before_ephemeral));
    assert!(bench.heard(sam).is_empty(), "the past is not shown");

    // A clock ten minutes ahead: its ephemeral messages are refused, and said so.
    bench.say(
        noor,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "from ahead",
    );
    bench.settle();
    for i in [lina, sam] {
        assert!(!bench.heard(i).contains(&"from ahead".to_owned()));
        let noor_id = bench.who(noor);
        assert!(bench.saw(
            i,
            |e| matches!(e, RoomOut::ClockDiffers { who } if *who == noor_id)
        ));
    }
    // Permanent messages still go everywhere, whatever the clocks.
    bench.say(kenji, MessageMode::Permanent, "late clock");
    bench.say(noor, MessageMode::Permanent, "early clock");
    bench.settle();
    let heard = bench.heard(sam);
    assert!(heard.contains(&"late clock".to_owned()) && heard.contains(&"early clock".to_owned()));
    bench.assert_agree(&[kenji, lina, noor, sam]);
}

#[test]
fn ten_thousand_messages_catch_up_within_the_link_limits() {
    let mut bench = Bench::with(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    bench.isolate(lina);
    bench.isolate(noor);
    // noor wrote them while lina was away; kenji has them, noor is gone.
    let id = bench.id();
    let messages: Vec<_> = (0..10_000u32)
        .map(|n| {
            let at = Timestamp(bench.wall(noor).0 + u64::from(n));
            let body = Body::Text(format!("line {n}"));
            SignedMessage::sign(&bench.nodes[noor].id, id, at, MessageMode::Permanent, body)
                .unwrap()
        })
        .collect();
    for batch in messages.chunks(1000) {
        bench.nodes[kenji]
            .store
            .update(|txn| {
                for m in batch {
                    append_in(txn, m, &Quota::ROOM)?;
                }
                Ok::<_, PermanentError>(())
            })
            .unwrap();
    }
    bench.pass(minutes(1));
    let start = bench.sent.len();
    bench.link(lina, kenji);
    let mut waited = Duration::ZERO;
    while bench.log_len(lina) < messages.len() {
        assert!(waited < minutes(15), "caught up in time");
        bench.pass(secs(5));
        waited += secs(5);
    }
    bench.settle();
    assert_eq!(bench.hung_up(kenji, lina), None);
    assert_eq!(bench.hung_up(lina, kenji), None);
    assert!(
        messages
            .iter()
            .take(50)
            .all(|m| bench.logged(lina, &m.key()))
    );

    // Asks paced under what kenji answers, each bounded.
    let asks: Vec<_> = bench.sent[start..]
        .iter()
        .filter(|(_, from, _, body)| {
            *from == lina && matches!(body, RoomBody::KeysWanted(_) | RoomBody::ItemsWanted(_))
        })
        .map(|(at, ..)| *at)
        .collect();
    assert!(asks.len() >= messages.len() / MAX_BATCH);
    for (n, at) in asks.iter().enumerate() {
        let window = asks[n..]
            .iter()
            .take_while(|t| **t < *at + secs(10))
            .count();
        assert!(window <= 30, "{window} asks in 10 s");
    }
    for (_, from, _, body) in &bench.sent[start..] {
        match body {
            RoomBody::ItemsWanted(keys) => assert!(keys.len() <= MAX_BATCH),
            RoomBody::Items(items) if *from == kenji => {
                assert!(postcard_size(items) <= 32 * 1024);
            }
            _ => {}
        }
    }
}

fn postcard_size(items: &[RoomItem]) -> usize {
    items
        .iter()
        .map(|item| match item {
            RoomItem::Message(m) => wire::encode(m).len(),
            RoomItem::Deletion(d) => d.encode().len(),
        })
        .sum()
}

/// lina writes while `sam`, just in, is away; then they meet again.
fn written_while_away(bench: &mut Bench, sam: usize) -> (MessageKey, MessageKey) {
    let lina = 1;
    bench.isolate(sam);
    let permanent = bench.say(lina, MessageMode::Permanent, "after you came");
    let ephemeral = bench.say(
        lina,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "still after",
    );
    bench.settle();
    bench.link(sam, lina);
    bench.link(sam, 0);
    bench.wait_periods(2);
    (permanent, ephemeral)
}

#[test]
fn an_inviter_with_a_clock_ahead_does_not_hide_what_follows_the_arrival() {
    let mut bench = Bench::with(&["lina"]);
    let kenji = 0;
    bench.skew(kenji, HOUR_MS);
    let sam = bench.add(kenji, "sam");
    let (permanent, ephemeral) = written_while_away(&mut bench, sam);
    assert!(bench.logged(sam, &permanent));
    assert!(bench.ephemeral_has(sam, &ephemeral));
}

#[test]
fn a_newcomer_with_a_clock_ahead_still_gets_what_follows_its_entry() {
    let mut bench = Bench::with(&["lina"]);
    let (sam, room) = bench.join_skewed(0, "sam", 4 * MINUTE_MS);
    bench.admit(sam, room);
    bench.link_newcomer(sam);
    let (permanent, ephemeral) = written_while_away(&mut bench, sam);
    assert!(bench.logged(sam, &permanent));
    assert!(bench.ephemeral_has(sam, &ephemeral));
}

#[test]
fn nothing_from_before_the_arrival_is_served_without_history() {
    let mut bench = Bench::with(&["lina"]);
    let kenji = 0;
    let lina = 1;
    let mallory = bench.add_raw(kenji, "mallory");
    // lina's clock an hour behind: she sees sam come in an hour early, and
    // serves him from then. sam does not take what kenji wrote a minute before.
    bench.skew(lina, -HOUR_MS);
    let before = bench.say(kenji, MessageMode::Permanent, "a minute before");
    bench.settle();
    bench.pass(minutes(1));
    let sam = bench.add(kenji, "sam");
    bench.wait_periods(2);
    assert!(!bench.logged(sam, &before));
    assert!(bench.heard(sam).is_empty());

    // mallory serves it anyway: sam does not take it.
    let now = bench.wall(sam);
    let message = match bench.entry(kenji, &before) {
        Some(StoredEntry::Message { message, .. }) => message,
        other => panic!("{other:?}"),
    };
    let entries = vec![KeyEntry {
        key: before,
        at: now,
        held: Held::Permanent,
    }];
    let items = vec![RoomItem::Message(message)];
    bench.serve_forged(mallory, sam, day_of(now), entries, items);
    assert!(!bench.logged(sam, &before));
}

#[test]
fn a_member_serves_a_newcomer_from_when_it_saw_it_come_in() {
    let mut bench = Bench::with(&["lina"]);
    let (kenji, lina) = (0, 1);
    // The Add dated an hour early: a clock behind, or an Add made again late.
    bench.skew(kenji, -HOUR_MS);
    let at = bench.wall(lina);
    let before = bench.say(lina, MessageMode::Permanent, "ten minutes before");
    bench.settle();
    bench.pass(minutes(10));
    // sam's client takes whatever it is offered, and asks for everything.
    let sam = bench.add_raw(kenji, "sam");
    let start = bench.sent.len();
    let everything = RoomDigest {
        ephemeral_from: Timestamp(0),
        permanent_from: Timestamp(0),
        buckets: vec![(
            day_of(at),
            BucketSum {
                count: 99,
                sum: [9; 32],
            },
        )],
    };
    bench.inject(sam, lina, RoomBody::Digest(everything));
    bench.inject(sam, lina, RoomBody::KeysWanted(vec![day_of(at)]));
    bench.deliver();
    let answered = bench.sent[start..].iter().any(|(_, from, to, body)| {
        (*from, *to) == (lina, sam) && matches!(body, RoomBody::Keys(_))
    });
    assert!(answered, "lina answers");
    let offered = bench.sent[start..].iter().any(|(_, from, to, body)| {
        (*from, *to) == (lina, sam)
            && matches!(body, RoomBody::Keys(k) if k.iter().any(|e| e.key == before))
    });
    assert!(!offered, "nothing from before she saw sam come in");
}
