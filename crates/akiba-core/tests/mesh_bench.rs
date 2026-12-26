//! The simulated mesh bench: the `mesh` module as it is, over a model of the
//! network (a delay per hop, members offline, groups kept apart), without MLS
//! or Tor. A discrete event simulation on a simulated clock: 2 000 nodes run
//! in seconds. Every number comes from `SHA-256(seed ‖ counter)`.
//!
//! The rules are those of `RoomHub` and the runtime: links to [`target`]
//! members, [`MAX_LINKS`] at most, taken or refused by [`admit`] on both sides
//! (a link a member called comes before one that came in, the oldest of which
//! goes in its place), calls in the order of [`Neighbours::plan`],
//! the pauses of the runtime after a failed call, a `Busy` or a link let go; a
//! message new to a member is relayed to its other neighbours but its author,
//! once [`Seen`] did not know it and [`AuthorRates`] lets it through; linked
//! members catch up with each other when the link comes up and every
//! [`DIGEST_PERIOD`], and what comes by catch-up is not relayed.
//!
//! Left out: the limits per link (300 messages and 600 frames per 10 s, 250
//! relays sent, 1 000 queued): the room_session tests pin them, and no node
//! here comes near them.
//!
//! `cargo test -q --locked -p akiba-core --test mesh_bench -- --nocapture`
//! prints each report.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::time::Duration;

use akiba_core::catch_up::DIGEST_PERIOD;
use akiba_core::mesh::{
    AUTHOR_LIMIT, Admit, AuthorRates, LinkInfo, MAX_LINKS, Neighbours, ROTATE_PERIOD, Seen, admit,
    target,
};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::{MessageId, MessageKey};
use sha2::{Digest, Sha256};

/// The pauses of the runtime (`runtime/rooms.rs`) before a member is called
/// again: after a failed call, then once 3 have failed, for [`ROOM_BURST`]
/// after the member was first seen; past it.
const ROOM_RETRY: [Duration; 3] = [secs(15), secs(30), secs(60)];
const ROOM_SOON: Duration = secs(2 * 60);
const ROOM_LATE: Duration = secs(10 * 60);
const ROOM_BURST: Duration = secs(10 * 60);
/// A call to a member offline fails after this.
const CALL_TIMEOUT: Duration = secs(20);
/// Hops to set up a call (the rendezvous), then one back to the caller.
const CALL_HOPS: u32 = 2;
/// Hops for a catch-up: the digest, then the parts.
const CATCH_UP_HOPS: u32 = 2;
/// The latency bounds: 5 s at 20 members (design), 10 s beyond.
const P95_AT_20: Duration = secs(5);
const P95_BEYOND: Duration = secs(10);
/// The author limit is counted over this.
const RATE_PERIOD: Duration = secs(10);

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The delay of one hop, drawn uniformly in `low..=high`.
#[derive(Clone, Copy, Debug)]
struct HopModel {
    low: Duration,
    high: Duration,
}

impl Default for HopModel {
    /// From `three_runtimes_in_a_room_over_real_tor` (`docs/spikes/tor.md`):
    /// 12 hops measured between 0.12 s and 0.37 s on links already up, so
    /// 0.1 s at the least. The most is kept at 2.5 s, seven times the
    /// slowest measured, for the slow circuits a few hops on one PC do not
    /// show.
    fn default() -> HopModel {
        HopModel {
            low: Duration::from_millis(100),
            high: Duration::from_millis(2_500),
        }
    }
}

/// `nodes` nodes, in `rooms` (each the node indices of its members); each
/// node online with the chance `online`.
#[derive(Clone, Debug)]
struct Bench {
    nodes: usize,
    rooms: Vec<Vec<usize>>,
    hop: HopModel,
    online: f64,
    seed: [u8; 32],
}

/// Over the honest messages of one burst, among the members online but the
/// author.
#[derive(Clone, Copy, Debug)]
struct Report {
    delivered: f64,
    p95: Duration,
    max: Duration,
    /// Copies received over live links per message taken.
    copies_per_node: f64,
    /// Messages taken by a node not member of their room.
    outsiders_reached: usize,
}

/// `count` messages in `room` from `start`, one every `every`, each from a
/// member online drawn at random.
#[derive(Clone, Copy, Debug)]
struct Burst {
    room: usize,
    start: Duration,
    count: usize,
    every: Duration,
}

/// A member sending `per_second` messages of its own each second, to every
/// neighbour, for `lasting` from `start`.
#[derive(Clone, Copy, Debug)]
struct Flooder {
    room: usize,
    node: usize,
    start: Duration,
    lasting: Duration,
    per_second: usize,
}

/// Nodes of different groups cannot call each other before `until`.
#[derive(Clone, Debug)]
struct Apart {
    group: Vec<u8>,
    until: Duration,
}

#[derive(Clone, Debug, Default)]
struct Traffic {
    bursts: Vec<Burst>,
    flooder: Option<Flooder>,
    apart: Option<Apart>,
    /// Time simulated.
    until: Duration,
}

/// What a run gives: one report per burst, and what the tests look at.
#[derive(Debug)]
struct Outcome {
    reports: Vec<Report>,
    /// Most copies of one message one node received.
    max_copies: usize,
    /// Most member links a node held at once, in any room.
    max_links: usize,
    /// Links let go for another member.
    rotations: usize,
    /// Calls taken by a member full of links, by letting go one that came in.
    admitted: usize,
    /// First link between two groups kept apart, and messages that crossed
    /// before the groups could meet.
    first_link_across: Option<Duration>,
    crossed_early: usize,
    /// Rotations done once the groups could meet, before the first link
    /// across.
    first_rotation_after_apart: Option<Duration>,
    /// Per node not linked to the flooder at the end of the flood: its
    /// messages taken over live links. And how many it sent.
    flood_taken_away: Vec<usize>,
    flood_sent: usize,
    flooder_links: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    /// Seed of the mesh, at the node's own start.
    Start {
        node: usize,
        room: usize,
    },
    Plan {
        node: usize,
        room: usize,
    },
    CallReached {
        caller: usize,
        callee: usize,
        room: usize,
    },
    CallFailed {
        caller: usize,
        callee: usize,
        room: usize,
    },
    LinkUp {
        caller: usize,
        callee: usize,
        room: usize,
    },
    Busy {
        caller: usize,
        callee: usize,
        room: usize,
    },
    Digest {
        node: usize,
        room: usize,
    },
    Send {
        node: usize,
        room: usize,
        message: usize,
    },
    Flood {
        second: usize,
    },
    Live {
        from: usize,
        to: usize,
        room: usize,
        message: usize,
    },
    CaughtUp {
        to: usize,
        room: usize,
        message: usize,
    },
}

#[derive(Default)]
struct Call {
    ended: Option<Duration>,
    failures: usize,
    soon_until: Duration,
    not_before: Duration,
}

impl Call {
    fn fresh(now: Duration) -> Call {
        Call {
            soon_until: now + ROOM_BURST,
            ..Call::default()
        }
    }

    /// As `RoomCall::turn` in the runtime.
    fn turn(&self, now: Duration) -> Option<Duration> {
        let pause = match ROOM_RETRY.get(self.failures.saturating_sub(1)) {
            Some(pause) => *pause,
            None if now < self.soon_until => ROOM_SOON,
            None => ROOM_LATE,
        };
        self.ended.map(|ended| (ended + pause).max(self.not_before))
    }
}

/// The links of `me` but the one to `peer`.
fn others(me: &Member, peer: usize) -> Vec<LinkInfo> {
    (me.links.iter())
        .filter(|(p, _)| **p != peer)
        .map(|(_, l)| *l)
        .collect()
}

/// One node in one room.
struct Member {
    mesh: Option<Neighbours>,
    links: BTreeMap<usize, LinkInfo>,
    ringing: BTreeSet<usize>,
    calls: BTreeMap<usize, Call>,
    seen: Seen,
    authors: AuthorRates,
    have: HashSet<usize>,
}

struct Message {
    room: usize,
    author: usize,
    key: MessageKey,
    sent_at: Duration,
    /// The burst it belongs to; `None` for a flood message.
    burst: Option<usize>,
}

struct Sim {
    hop: HopModel,
    seed: [u8; 32],
    counter: u64,
    now: Duration,
    queue: BinaryHeap<Reverse<(Duration, u64, Event)>>,
    order: u64,
    ids: Vec<PublicIdentity>,
    bytes: Vec<[u8; 32]>,
    index: HashMap<[u8; 32], usize>,
    online: Vec<bool>,
    rooms: Vec<Vec<usize>>,
    members: Vec<HashMap<usize, Member>>,
    messages: Vec<Message>,
    /// First time each node took each message.
    taken: HashMap<(usize, usize), Duration>,
    copies: HashMap<(usize, usize), usize>,
    /// Messages that reached a node out of their room.
    outsiders: usize,
    traffic: Traffic,
    out: Outcome,
}

impl Bench {
    fn run(&self, traffic: Traffic) -> Outcome {
        let mut sim = Sim::new(self, traffic);
        sim.run();
        sim.finish()
    }
}

impl Sim {
    fn new(bench: &Bench, traffic: Traffic) -> Sim {
        let mut sim = Sim {
            hop: bench.hop,
            seed: bench.seed,
            counter: 0,
            now: Duration::ZERO,
            queue: BinaryHeap::new(),
            order: 0,
            ids: Vec::new(),
            bytes: Vec::new(),
            index: HashMap::new(),
            online: Vec::new(),
            rooms: bench.rooms.clone(),
            members: Vec::new(),
            messages: Vec::new(),
            taken: HashMap::new(),
            copies: HashMap::new(),
            outsiders: 0,
            traffic,
            out: Outcome {
                reports: Vec::new(),
                max_copies: 0,
                max_links: 0,
                rotations: 0,
                admitted: 0,
                first_link_across: None,
                crossed_early: 0,
                first_rotation_after_apart: None,
                flood_taken_away: Vec::new(),
                flood_sent: 0,
                flooder_links: 0,
            },
        };
        for _ in 0..bench.nodes {
            let identity = Identity::from_secret_bytes(&sim.draw()).public();
            sim.index.insert(identity.to_bytes(), sim.ids.len());
            sim.bytes.push(identity.to_bytes());
            sim.ids.push(identity);
            let online = sim.chance(bench.online);
            sim.online.push(online);
            sim.members.push(HashMap::new());
        }
        let flooder = sim.traffic.flooder.map(|f| f.node);
        if let Some(node) = flooder {
            sim.online[node] = true;
        }
        for (room, members) in bench.rooms.iter().enumerate() {
            for &node in members {
                sim.members[node].insert(
                    room,
                    Member {
                        mesh: None,
                        links: BTreeMap::new(),
                        ringing: BTreeSet::new(),
                        calls: BTreeMap::new(),
                        seen: Seen::new(),
                        authors: AuthorRates::new(),
                        have: HashSet::new(),
                    },
                );
                if sim.online[node] {
                    // Nodes start within the first 10 s, each on its own.
                    let at = sim.within(secs(10));
                    sim.at(at, Event::Start { node, room });
                }
            }
        }
        let bursts = sim.traffic.bursts.clone();
        for (b, burst) in bursts.iter().enumerate() {
            let online: Vec<usize> = (sim.rooms[burst.room].iter())
                .copied()
                .filter(|n| sim.online[*n] && Some(*n) != flooder)
                .collect();
            for i in 0..burst.count {
                let author = online[sim.below(online.len())];
                let message = sim.message(burst.room, author, Some(b));
                let at = burst.start + burst.every * i as u32;
                sim.at(
                    at,
                    Event::Send {
                        node: author,
                        room: burst.room,
                        message,
                    },
                );
            }
        }
        if let Some(f) = sim.traffic.flooder {
            sim.at(f.start, Event::Flood { second: 0 });
        }
        sim
    }

    // Numbers.

    fn draw(&mut self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.seed);
        hash.update(self.counter.to_le_bytes());
        self.counter += 1;
        hash.finalize().into()
    }

    fn unit(&mut self) -> f64 {
        let bytes = self.draw();
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[..8]);
        (u64::from_le_bytes(word) >> 11) as f64 / (1u64 << 53) as f64
    }

    fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.unit() * n as f64) as usize).min(n.saturating_sub(1))
    }

    fn within(&mut self, span: Duration) -> Duration {
        span.mul_f64(self.unit())
    }

    fn hop(&mut self) -> Duration {
        let HopModel { low, high } = self.hop;
        low + (high - low).mul_f64(self.unit())
    }

    fn hops(&mut self, n: u32) -> Duration {
        (0..n).map(|_| self.hop()).sum()
    }

    fn message(&mut self, room: usize, author: usize, burst: Option<usize>) -> usize {
        let mut id = [0u8; 16];
        id.copy_from_slice(&self.draw()[..16]);
        self.messages.push(Message {
            room,
            author,
            key: MessageKey {
                author: self.ids[author],
                id: MessageId(id),
            },
            sent_at: Duration::ZERO,
            burst,
        });
        self.messages.len() - 1
    }

    // Events.

    fn at(&mut self, at: Duration, event: Event) {
        self.order += 1;
        self.queue.push(Reverse((at, self.order, event)));
    }

    fn after(&mut self, delay: Duration, event: Event) {
        self.at(self.now + delay, event);
    }

    fn run(&mut self) {
        while let Some(Reverse((at, _, event))) = self.queue.pop() {
            if at > self.traffic.until {
                break;
            }
            self.now = at;
            self.step(event);
        }
    }

    fn member(&mut self, node: usize, room: usize) -> &mut Member {
        self.members[node]
            .get_mut(&room)
            .expect("a member of the room")
    }

    fn apart(&self, a: usize, b: usize) -> bool {
        self.traffic
            .apart
            .as_ref()
            .is_some_and(|apart| self.now < apart.until && apart.group[a] != apart.group[b])
    }

    fn step(&mut self, event: Event) {
        match event {
            Event::Start { node, room } => {
                let seed = self.draw();
                let now = self.now;
                self.member(node, room).mesh = Some(Neighbours::new(seed, now));
                self.plan(node, room);
                self.after(DIGEST_PERIOD, Event::Digest { node, room });
            }
            Event::Plan { node, room } => self.plan(node, room),
            Event::CallReached {
                caller,
                callee,
                room,
            } => {
                let me = self.member(callee, room);
                let linked = me.links.contains_key(&caller);
                if !linked && admit(&others(me, caller), false) == Admit::Refuse {
                    let back = self.hop();
                    self.after(
                        back,
                        Event::Busy {
                            caller,
                            callee,
                            room,
                        },
                    );
                    return;
                }
                let now = self.now;
                if !linked {
                    self.link(callee, caller, room, false, now);
                }
                let back = self.hop();
                self.after(
                    back,
                    Event::LinkUp {
                        caller,
                        callee,
                        room,
                    },
                );
            }
            Event::LinkUp {
                caller,
                callee,
                room,
            } => {
                let now = self.now;
                let gone = !self.member(callee, room).links.contains_key(&caller);
                let me = self.member(caller, room);
                me.ringing.remove(&callee);
                if gone {
                    // Let go by the callee before it came up.
                    return;
                }
                let linked = me.links.contains_key(&callee);
                let admitted = if linked {
                    Admit::Accept
                } else {
                    admit(&others(me, callee), true)
                };
                let call = me.calls.entry(callee).or_insert_with(|| Call::fresh(now));
                call.failures = 0;
                if let Admit::Replace(gone) = admitted {
                    // Filled by links that came in while it rang: the oldest
                    // goes, as the runtime does.
                    self.out.admitted += 1;
                    let gone = self.index[&gone];
                    self.unlink(caller, gone, room);
                }
                if admitted == Admit::Refuse {
                    // Filled by links it called while it rang: refused with
                    // `Busy` both ways, as the runtime does.
                    for (a, b) in [(caller, callee), (callee, caller)] {
                        let me = self.member(a, room);
                        me.links.remove(&b);
                        let call = me.calls.entry(b).or_insert_with(|| Call::fresh(now));
                        call.ended = Some(now);
                        call.not_before = now + ROOM_SOON;
                    }
                    self.replan(caller, room, callee);
                    self.replan(callee, room, caller);
                    return;
                }
                if !linked {
                    self.link(caller, callee, room, true, now);
                }
                if let Some(apart) = &self.traffic.apart
                    && apart.group[caller] != apart.group[callee]
                    && self.out.first_link_across.is_none()
                {
                    self.out.first_link_across = Some(now);
                }
                self.catch_up(caller, callee, room);
                self.catch_up(callee, caller, room);
            }
            Event::CallFailed {
                caller,
                callee,
                room,
            } => {
                let now = self.now;
                let me = self.member(caller, room);
                me.ringing.remove(&callee);
                let call = me.calls.entry(callee).or_insert_with(|| Call::fresh(now));
                call.ended = Some(now);
                call.failures += 1;
                self.replan(caller, room, callee);
            }
            Event::Busy {
                caller,
                callee,
                room,
            } => {
                let now = self.now;
                let me = self.member(caller, room);
                me.ringing.remove(&callee);
                let call = me.calls.entry(callee).or_insert_with(|| Call::fresh(now));
                call.ended = Some(now);
                call.failures = 0;
                call.not_before = now + ROOM_SOON;
                self.replan(caller, room, callee);
            }
            Event::Digest { node, room } => {
                let peers: Vec<usize> = self.member(node, room).links.keys().copied().collect();
                for peer in peers {
                    self.catch_up(node, peer, room);
                }
                self.after(DIGEST_PERIOD, Event::Digest { node, room });
            }
            Event::Send {
                node,
                room,
                message,
            } => {
                let now = self.now;
                self.messages[message].sent_at = now;
                let key = self.messages[message].key;
                let me = self.member(node, room);
                me.have.insert(message);
                me.seen.insert(key, now);
                let to: Vec<usize> = me.links.keys().copied().collect();
                for peer in to {
                    let delay = self.hop();
                    self.after(
                        delay,
                        Event::Live {
                            from: node,
                            to: peer,
                            room,
                            message,
                        },
                    );
                }
            }
            Event::Flood { second } => {
                let Some(f) = self.traffic.flooder else {
                    return;
                };
                for _ in 0..f.per_second {
                    let message = self.message(f.room, f.node, None);
                    self.out.flood_sent += 1;
                    let at = self.within(secs(1));
                    self.after(
                        at,
                        Event::Send {
                            node: f.node,
                            room: f.room,
                            message,
                        },
                    );
                }
                let next = second + 1;
                if secs(next as u64) < f.lasting {
                    self.after(secs(1), Event::Flood { second: next });
                }
            }
            Event::Live {
                from,
                to,
                room,
                message,
            } => self.live(from, to, room, message),
            Event::CaughtUp { to, room, message } => {
                if !self.members[to].contains_key(&room) {
                    self.outsiders += 1;
                    return;
                }
                let now = self.now;
                let key = self.messages[message].key;
                let me = self.member(to, room);
                me.seen.insert(key, now);
                if me.have.insert(message) {
                    self.took(to, message);
                }
            }
        }
    }

    fn took(&mut self, node: usize, message: usize) {
        self.taken.entry((node, message)).or_insert(self.now);
        if let Some(apart) = &self.traffic.apart
            && self.now < apart.until
            && apart.group[node] != apart.group[self.messages[message].author]
        {
            self.out.crossed_early += 1;
        }
    }

    /// As `RoomHub`: a key seen is not opened; a message new is taken, and
    /// relayed to the other neighbours but its author while its author is
    /// within the limit.
    fn live(&mut self, from: usize, to: usize, room: usize, message: usize) {
        let Some(me) = self.members[to].get_mut(&room) else {
            self.outsiders += 1;
            return;
        };
        // The link went down while it travelled.
        if !me.links.contains_key(&from) {
            return;
        }
        let now = self.now;
        let key = self.messages[message].key;
        let copies = self.copies.entry((to, message)).or_insert(0);
        *copies += 1;
        self.out.max_copies = self.out.max_copies.max(*copies);
        let author = self.messages[message].author;
        let me = self.member(to, room);
        if me.seen.contains(&key, now) {
            return;
        }
        me.seen.insert(key, now);
        if !me.have.insert(message) {
            return;
        }
        let relay = me.authors.hit(&key.author, now);
        let to_peers: Vec<usize> = if relay {
            (me.links.keys())
                .copied()
                .filter(|p| *p != from && *p != author)
                .collect()
        } else {
            Vec::new()
        };
        self.took(to, message);
        for peer in to_peers {
            let delay = self.hop();
            self.after(
                delay,
                Event::Live {
                    from: to,
                    to: peer,
                    room,
                    message,
                },
            );
        }
    }

    /// `node` sends `peer` what it has and `peer` lacks.
    fn catch_up(&mut self, node: usize, peer: usize, room: usize) {
        let has: Vec<usize> = self.member(node, room).have.iter().copied().collect();
        let lacks: Vec<usize> = {
            let theirs = &self.member(peer, room).have;
            let mut lacks: Vec<usize> = has.into_iter().filter(|m| !theirs.contains(m)).collect();
            lacks.sort_unstable();
            lacks
        };
        if lacks.is_empty() {
            return;
        }
        let delay = self.hops(CATCH_UP_HOPS);
        for message in lacks {
            self.after(
                delay,
                Event::CaughtUp {
                    to: peer,
                    room,
                    message,
                },
            );
        }
    }

    fn link(&mut self, node: usize, peer: usize, room: usize, called: bool, now: Duration) {
        let info = LinkInfo {
            peer: self.bytes[peer],
            called,
            since: now,
        };
        let me = self.member(node, room);
        me.links.insert(peer, info);
        let links = me.links.len();
        self.out.max_links = self.out.max_links.max(links);
    }

    /// Plans again now, and once the turn of `peer` comes.
    fn replan(&mut self, node: usize, room: usize, peer: usize) {
        let now = self.now;
        self.plan(node, room);
        let turn = self
            .member(node, room)
            .calls
            .get(&peer)
            .and_then(|c| c.turn(now));
        if let Some(turn) = turn
            && turn > now
        {
            self.at(turn, Event::Plan { node, room });
        }
    }

    /// As `due_room_calls`: the mesh is given the members linked, ringing,
    /// or whose turn came.
    fn plan(&mut self, node: usize, room: usize) {
        let now = self.now;
        let others: Vec<usize> = (self.rooms[room].iter())
            .copied()
            .filter(|n| *n != node)
            .collect();
        let bytes = &self.bytes;
        let seed = {
            let mut hash = Sha256::new();
            hash.update(self.seed);
            hash.update(self.counter.to_le_bytes());
            self.counter += 1;
            let seed: [u8; 32] = hash.finalize().into();
            seed
        };
        let me = self.members[node]
            .get_mut(&room)
            .expect("a member of the room");
        let Some(mesh) = me.mesh.as_mut() else {
            return;
        };
        let mut members = Vec::new();
        let mut ringing = Vec::new();
        for &other in &others {
            if me.links.contains_key(&other) {
                members.push(bytes[other]);
                continue;
            }
            if me.ringing.contains(&other) {
                members.push(bytes[other]);
                ringing.push(bytes[other]);
                continue;
            }
            let call = me.calls.entry(other).or_insert_with(|| Call::fresh(now));
            if call.turn(now).is_none_or(|turn| now >= turn) {
                members.push(bytes[other]);
            }
        }
        let linked: Vec<LinkInfo> = me.links.values().copied().collect();
        let plan = mesh.plan(&members, &linked, &ringing, now, || seed);
        let calls: Vec<usize> = plan.call.iter().map(|b| self.index[b]).collect();
        if let Some(closed) = plan.close.map(|b| self.index[&b]) {
            self.out.rotations += 1;
            if let Some(apart) = &self.traffic.apart
                && now >= apart.until
                && self.out.first_rotation_after_apart.is_none()
            {
                self.out.first_rotation_after_apart = Some(now);
            }
            self.unlink(node, closed, room);
        }
        for callee in calls {
            self.member(node, room).ringing.insert(callee);
            let reachable = self.online[callee] && !self.apart(node, callee);
            if reachable {
                let delay = self.hops(CALL_HOPS);
                self.after(
                    delay,
                    Event::CallReached {
                        caller: node,
                        callee,
                        room,
                    },
                );
            } else {
                self.after(
                    CALL_TIMEOUT,
                    Event::CallFailed {
                        caller: node,
                        callee,
                        room,
                    },
                );
            }
        }
        // The next rotation.
        self.at(now + ROTATE_PERIOD, Event::Plan { node, room });
    }

    /// The link between `node` and `peer` let go, on both sides: each calls
    /// the other again only at its turn.
    fn unlink(&mut self, node: usize, peer: usize, room: usize) {
        let now = self.now;
        for (a, b) in [(node, peer), (peer, node)] {
            let me = self.member(a, room);
            me.links.remove(&b);
            let call = me.calls.entry(b).or_insert_with(|| Call::fresh(now));
            call.ended = Some(now);
            call.failures = 0;
        }
        let delay = self.hop();
        self.after(delay, Event::Plan { node: peer, room });
        let turn = self
            .member(peer, room)
            .calls
            .get(&node)
            .and_then(|c| c.turn(now));
        if let Some(turn) = turn {
            self.at(turn, Event::Plan { node: peer, room });
        }
        let turn = self
            .member(node, room)
            .calls
            .get(&peer)
            .and_then(|c| c.turn(now));
        if let Some(turn) = turn {
            self.at(turn, Event::Plan { node, room });
        }
    }

    fn finish(mut self) -> Outcome {
        for (b, _) in self.traffic.bursts.iter().enumerate() {
            let (mut wanted, mut delays, mut copies) = (0usize, Vec::new(), 0usize);
            for (m, message) in self.messages.iter().enumerate() {
                if message.burst != Some(b) {
                    continue;
                }
                for &node in &self.rooms[message.room] {
                    if node == message.author || !self.online[node] {
                        continue;
                    }
                    wanted += 1;
                    if let Some(at) = self.taken.get(&(node, m)) {
                        delays.push(at.saturating_sub(message.sent_at));
                        copies += self.copies.get(&(node, m)).copied().unwrap_or(0);
                    }
                }
            }
            delays.sort_unstable();
            let p95 = match delays.len() {
                0 => Duration::ZERO,
                n => delays[(n * 95).div_ceil(100) - 1],
            };
            self.out.reports.push(Report {
                delivered: delays.len() as f64 / wanted.max(1) as f64,
                p95,
                max: delays.last().copied().unwrap_or_default(),
                copies_per_node: copies as f64 / delays.len().max(1) as f64,
                outsiders_reached: 0,
            });
        }
        // Reached a node out of the room, or taken by one.
        let outsiders = self.outsiders
            + (self.taken.keys())
                .filter(|(node, m)| !self.rooms[self.messages[*m].room].contains(node))
                .count();
        for report in &mut self.out.reports {
            report.outsiders_reached += outsiders;
        }
        if let Some(f) = self.traffic.flooder {
            let linked: BTreeSet<usize> = self.members[f.node][&f.room]
                .links
                .keys()
                .copied()
                .collect();
            self.out.flooder_links = linked.len();
            for &node in &self.rooms[f.room] {
                if node == f.node || linked.contains(&node) || !self.online[node] {
                    continue;
                }
                let live = (0..self.messages.len())
                    .filter(|m| {
                        self.messages[*m].burst.is_none() && self.copies.contains_key(&(node, *m))
                    })
                    .count();
                self.out.flood_taken_away.push(live);
            }
        }
        self.out
    }
}

// Rooms.

/// `count` distinct nodes out of `nodes`, drawn from `seed`.
fn pick(nodes: usize, count: usize, seed: &[u8; 32], room: usize) -> Vec<usize> {
    let mut ranked: Vec<([u8; 32], usize)> = (0..nodes)
        .map(|n| {
            let mut hash = Sha256::new();
            hash.update(seed);
            hash.update(b"room");
            hash.update((room as u64).to_le_bytes());
            hash.update((n as u64).to_le_bytes());
            (hash.finalize().into(), n)
        })
        .collect();
    ranked.sort_unstable();
    let mut members: Vec<usize> = ranked.into_iter().take(count).map(|(_, n)| n).collect();
    members.sort_unstable();
    members
}

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn print(name: &str, report: &Report) {
    println!(
        "{name}: delivered {:.4}, p95 {:.2} s, max {:.2} s, copies per node {:.2}, outsiders reached {}",
        report.delivered,
        report.p95.as_secs_f64(),
        report.max.as_secs_f64(),
        report.copies_per_node,
        report.outsiders_reached,
    );
}

/// Messages from 2 min on, once the links are up.
const WARM: Duration = secs(120);

fn burst(room: usize, count: usize, every: Duration) -> Burst {
    Burst {
        room,
        start: WARM,
        count,
        every,
    }
}

#[test]
fn twenty_members_p95_under_5s() {
    let bench = Bench {
        nodes: 20,
        rooms: vec![(0..20).collect()],
        hop: HopModel::default(),
        online: 1.0,
        seed: seed(1),
    };
    let out = bench.run(Traffic {
        bursts: vec![burst(0, 200, Duration::from_millis(500))],
        until: WARM + secs(5 * 60),
        ..Traffic::default()
    });
    let report = out.reports[0];
    print("20 members", &report);
    assert_eq!(report.delivered, 1.0);
    assert!(report.p95 < P95_AT_20, "{report:?}");
    assert!(report.copies_per_node <= MAX_LINKS as f64, "{report:?}");
    assert!(out.max_copies <= MAX_LINKS && out.max_links <= MAX_LINKS);
    assert_eq!(report.outsiders_reached, 0);
}

#[test]
fn two_hundred_nodes_in_overlapping_rooms() {
    let s = seed(2);
    // Rooms of 20 to 100, which share nodes.
    let rooms: Vec<Vec<usize>> = (0..10).map(|r| pick(200, 20 + r * 80 / 9, &s, r)).collect();
    let bench = Bench {
        nodes: 200,
        rooms,
        hop: HopModel::default(),
        online: 1.0,
        seed: s,
    };
    let bursts = (0..10)
        .map(|r| Burst {
            start: WARM + Duration::from_millis(100 * r as u64),
            ..burst(r, 20, secs(1))
        })
        .collect();
    let out = bench.run(Traffic {
        bursts,
        until: WARM + secs(5 * 60),
        ..Traffic::default()
    });
    for (r, report) in out.reports.iter().enumerate() {
        print(
            &format!("200 nodes, room {r} of {}", bench.rooms[r].len()),
            report,
        );
        assert_eq!(report.delivered, 1.0, "room {r}");
        assert!(report.p95 < P95_BEYOND, "room {r}: {report:?}");
        assert_eq!(report.outsiders_reached, 0);
    }
    assert!(out.max_links <= MAX_LINKS);
}

#[test]
fn two_thousand_nodes() {
    let s = seed(3);
    // One topic of 2 000 (the lobby of plan 5), and 40 private rooms of 50.
    let mut rooms = vec![(0..2_000).collect::<Vec<usize>>()];
    rooms.extend((1..=40).map(|r| pick(2_000, 50, &s, r)));
    let bench = Bench {
        nodes: 2_000,
        rooms,
        hop: HopModel::default(),
        online: 1.0,
        seed: s,
    };
    let mut bursts = vec![burst(0, 20, secs(1))];
    bursts.extend((1..=40).map(|r| Burst {
        start: WARM + Duration::from_millis(50 * r as u64),
        ..burst(r, 5, secs(2))
    }));
    let out = bench.run(Traffic {
        bursts,
        until: WARM + secs(3 * 60),
        ..Traffic::default()
    });
    print("2000 nodes, topic of 2000", &out.reports[0]);
    let worst = (out.reports[1..].iter())
        .max_by_key(|r| r.p95)
        .copied()
        .expect("40 rooms");
    print("2000 nodes, worst room of 50", &worst);
    for (r, report) in out.reports.iter().enumerate() {
        assert_eq!(report.delivered, 1.0, "room {r}");
        assert!(report.p95 < P95_BEYOND, "room {r}: {report:?}");
        assert_eq!(report.outsiders_reached, 0);
    }
    assert!(out.max_links <= MAX_LINKS);
}

#[test]
fn a_third_offline_still_delivers_to_all_online() {
    let bench = Bench {
        nodes: 60,
        rooms: vec![(0..60).collect()],
        hop: HopModel::default(),
        online: 2.0 / 3.0,
        seed: seed(4),
    };
    let out = bench.run(Traffic {
        bursts: vec![burst(0, 100, secs(1))],
        until: WARM + secs(5 * 60),
        ..Traffic::default()
    });
    let report = out.reports[0];
    print("60 members, a third offline", &report);
    assert_eq!(report.delivered, 1.0);
    assert!(report.p95 < P95_BEYOND, "{report:?}");
}

#[test]
fn two_halves_meet_after_rotations() {
    // Two groups of 8: each member links to all 7 others of its group, more
    // than the 6 aimed at, so none calls across once the groups may meet;
    // only the rotation of a link joins them.
    let n = 16;
    let until = secs(12 * 60);
    let group: Vec<u8> = (0..n).map(|i| (i % 2) as u8).collect();
    let bench = Bench {
        nodes: n,
        rooms: vec![(0..n).collect()],
        hop: HopModel::default(),
        online: 1.0,
        seed: seed(5),
    };
    let apart_burst = Burst {
        room: 0,
        start: secs(60),
        count: 20,
        every: secs(30),
    };
    let after = Burst {
        room: 0,
        start: until + 3 * ROTATE_PERIOD,
        count: 40,
        every: secs(1),
    };
    let out = bench.run(Traffic {
        bursts: vec![apart_burst, after],
        apart: Some(Apart { group, until }),
        until: until + 4 * ROTATE_PERIOD,
        ..Traffic::default()
    });
    print("two halves, written apart", &out.reports[0]);
    print("two halves, once one room", &out.reports[1]);
    println!(
        "two halves: first link across after {:?}, first rotation after {:?}, {} rotations",
        out.first_link_across, out.first_rotation_after_apart, out.rotations
    );
    assert_eq!(out.crossed_early, 0, "a message crossed while apart");
    let across = out.first_link_across.expect("the groups never met");
    let rotated = out.first_rotation_after_apart.expect("no rotation");
    assert!(across >= rotated, "met before any rotation: {across:?}");
    assert!(across < until + 2 * ROTATE_PERIOD, "{across:?}");
    assert_eq!(
        out.reports[0].delivered, 1.0,
        "written apart, never crossed"
    );
    assert_eq!(out.reports[1].delivered, 1.0);
    assert!(out.reports[1].p95 < P95_AT_20, "{:?}", out.reports[1]);
}

#[test]
fn a_flooder_is_held_to_its_limit_two_hops_away() {
    let n = 20;
    let flooder = Flooder {
        room: 0,
        node: 0,
        start: WARM,
        lasting: secs(30),
        // Seven times the author limit, under the cut of a link (300).
        per_second: 20,
    };
    let bench = Bench {
        nodes: n,
        rooms: vec![(0..n).collect()],
        hop: HopModel::default(),
        online: 1.0,
        seed: seed(6),
    };
    let out = bench.run(Traffic {
        bursts: vec![burst(0, 60, Duration::from_millis(500))],
        flooder: Some(flooder),
        until: WARM + secs(3 * 60),
        ..Traffic::default()
    });
    let report = out.reports[0];
    print("20 members, one flooding", &report);
    let periods = flooder.lasting.as_secs().div_ceil(RATE_PERIOD.as_secs()) as usize + 1;
    let bound = AUTHOR_LIMIT * periods * out.flooder_links;
    let most = out.flood_taken_away.iter().copied().max().unwrap_or(0);
    println!(
        "flood: {} sent to {} neighbours, at most {most} reached a member two hops away (bound {bound})",
        out.flood_sent, out.flooder_links
    );
    assert!(
        !out.flood_taken_away.is_empty(),
        "everyone linked to the flooder"
    );
    assert!(most <= bound, "{most} > {bound}");
    assert!(most < out.flood_sent / 2, "the limit held nothing back");
    assert_eq!(report.delivered, 1.0);
    assert!(report.p95 < P95_AT_20, "{report:?}");
    assert!(target(n) <= out.flooder_links);
}

#[test]
fn bench_a_called_link_is_admitted_before_incoming() {
    let n = 20;
    let bench = Bench {
        nodes: n,
        rooms: vec![(0..n).collect()],
        hop: HopModel::default(),
        online: 1.0,
        seed: seed(7),
    };
    let traffic = Traffic {
        bursts: vec![burst(0, 100, secs(1))],
        until: WARM + secs(5 * 60),
        ..Traffic::default()
    };
    let mut sim = Sim::new(&bench, traffic);
    // Before anyone starts: node 0 is full of links that came in one after
    // the other, from node 1 first, when its own call to node 13 comes up.
    let (me, callee, room) = (0, 13, 0);
    for peer in 1..=MAX_LINKS {
        let since = Duration::from_millis(peer as u64);
        sim.link(peer, me, room, true, since);
        sim.link(me, peer, room, false, since);
    }
    sim.link(callee, me, room, false, Duration::ZERO);
    sim.member(me, room).ringing.insert(callee);
    sim.step(Event::LinkUp {
        caller: me,
        callee,
        room,
    });
    let links = &sim.member(me, room).links;
    assert!(
        links.get(&callee).is_some_and(|l| l.called),
        "its own call was refused"
    );
    assert_eq!(links.len(), MAX_LINKS);
    assert!(
        !links.contains_key(&1),
        "the oldest link that came in stayed"
    );
    assert!((2..=MAX_LINKS).all(|p| links.contains_key(&p)));
    assert!(
        !sim.member(1, room).links.contains_key(&me),
        "kept on one side"
    );
    assert!(sim.member(callee, room).links.contains_key(&me));

    sim.run();
    let out = sim.finish();
    let report = out.reports[0];
    print("20 members, a call taken before one that came in", &report);
    println!(
        "calls taken by letting one that came in go: {}",
        out.admitted
    );
    assert!(out.admitted >= 1);
    assert_eq!(report.delivered, 1.0);
    assert!(report.p95 < P95_AT_20, "{report:?}");
    assert!(out.max_links <= MAX_LINKS);
}
