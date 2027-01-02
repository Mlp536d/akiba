//! The mesh of a private room, without I/O: which members to call, which link
//! to let go, and what not to open or relay again. [`crate::room_session`] and
//! the runtime call it; the simulated bench runs it as it is. The directory of
//! listed rooms calls and rotates its neighbours the same way, under
//! [`Rules::Directory`].
//!
//! - Each member aims at [`target`] links: six, or every other member in a
//!   room of seven or fewer. It accepts [`MAX_LINKS`] at most.
//! - Members are called in the order of `SHA-256(seed ‖ identity)`. The seed
//!   is drawn again every [`ROTATE_PERIOD`]: the order is fixed in tests, and
//!   cannot be guessed by the other members.
//! - Once per period, with its links all there, a member closes the oldest
//!   link it called and calls another member: two halves of the room end up
//!   meeting, and nobody keeps the same neighbours for good.
//! - [`Seen`] keeps a digest of the keys of the messages already taken, [`AuthorRates`]
//!   how many each author sent: past [`AUTHOR_LIMIT`], a new message is kept
//!   but not relayed.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::MessageKey;
use akiba_proto::room::MAX_MEMBERS;
use akiba_tor::MAX_AUTHORIZED_CLIENTS;
use sha2::{Digest, Sha256};

use crate::session::{RATE_PERIOD, Rate};

/// Links aimed at per room, when it has more members than that.
pub const NEIGHBOURS: usize = 6;
/// Links to members accepted at most per room.
pub const MAX_LINKS: usize = 12;
/// The seed changes, and one link with it, this often.
pub const ROTATE_PERIOD: Duration = Duration::from_secs(15 * 60);
/// Keys of messages kept, and for how long.
pub const SEEN_CAPACITY: usize = 65_536;
pub const SEEN_TTL: Duration = Duration::from_secs(60 * 60);
/// Messages of one author relayed per [`RATE_PERIOD`].
pub const AUTHOR_LIMIT: usize = 30;
/// Authors counted at once: the members, and those who left lately.
pub const MAX_AUTHORS: usize = MAX_MEMBERS + MAX_AUTHORIZED_CLIENTS;

/// Directory links this node calls, when it knows that many peers (plan 5,
/// decision 15).
pub const DIRECTORY_NEIGHBOURS: usize = 6;
/// Directory links at most, those that came in and those called.
pub const DIRECTORY_MAX_LINKS: usize = 12;
/// Messages of one author relayed per [`RATE_PERIOD`] in a public room (plan
/// 5, decision 19).
pub const PUBLIC_AUTHOR_LIMIT: usize = 5;
/// Authors counted at once in a public room: those present, at most.
pub const MAX_PUBLIC_AUTHORS: usize = 1024;

/// What a mesh carries, and the numbers that come with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rules {
    /// A private room: links between members, who prove who they are.
    Private,
    /// The directory of listed rooms: anonymous links between the public
    /// services of sessions, which cannot tell a link that came in from whom.
    Directory,
    /// Public rooms: neighbours chosen among those present, each one
    /// relaying (plan 5, decision 19).
    Public,
}

impl Rules {
    /// Links called when there are that many others.
    pub fn neighbours(self) -> usize {
        match self {
            Rules::Private => NEIGHBOURS,
            Rules::Directory => DIRECTORY_NEIGHBOURS,
            Rules::Public => NEIGHBOURS,
        }
    }

    /// Links at most.
    pub fn max_links(self) -> usize {
        match self {
            Rules::Private => MAX_LINKS,
            Rules::Directory => DIRECTORY_MAX_LINKS,
            Rules::Public => MAX_LINKS,
        }
    }

    /// Links that came in, accepted at most. A directory keeps the rest for
    /// those it calls: callers cannot take every place and leave it alone
    /// among them.
    pub fn max_incoming(self) -> usize {
        match self {
            Rules::Private => MAX_LINKS,
            Rules::Directory => DIRECTORY_MAX_LINKS - DIRECTORY_NEIGHBOURS,
            Rules::Public => MAX_LINKS - NEIGHBOURS,
        }
    }

    /// Messages of one author relayed per [`RATE_PERIOD`].
    pub fn author_limit(self) -> usize {
        match self {
            Rules::Private | Rules::Directory => AUTHOR_LIMIT,
            Rules::Public => PUBLIC_AUTHOR_LIMIT,
        }
    }

    /// Authors counted at once.
    pub fn max_authors(self) -> usize {
        match self {
            Rules::Private | Rules::Directory => MAX_AUTHORS,
            Rules::Public => MAX_PUBLIC_AUTHORS,
        }
    }

    /// Links aimed at among `nodes`, this one included.
    pub fn target(self, nodes: usize) -> usize {
        self.neighbours().min(nodes.saturating_sub(1))
    }

    /// Whether one more link is accepted, with `linked` already.
    pub fn accepts(self, linked: usize) -> bool {
        linked < self.max_links()
    }
}

/// Links aimed at in a room of `members`, this one included.
pub fn target(members: usize) -> usize {
    Rules::Private.target(members)
}

/// Whether one more link is accepted, with `linked` member links already.
pub fn accepts(linked: usize) -> bool {
    Rules::Private.accepts(linked)
}

/// A link to a member, as the mesh needs to know it.
/// What to do with a link authenticated, given the other links to members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Accept,
    /// Answered `Busy`: call another member.
    Refuse,
    /// Taken, and this link that came in is let go: members that call first
    /// cannot keep this one from its own choice of neighbours.
    Replace([u8; 32]),
}

/// A link this member called is refused only if every other one was called too.
pub fn admit(others: &[LinkInfo], called: bool) -> Admit {
    if accepts(others.len()) {
        return Admit::Accept;
    }
    let oldest = (others.iter())
        .filter(|l| called && !l.called)
        .min_by_key(|l| (l.since, l.peer));
    oldest.map_or(Admit::Refuse, |l| Admit::Replace(l.peer))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    /// Identity bytes.
    pub peer: [u8; 32],
    /// This member called it; otherwise it came in.
    pub called: bool,
    pub since: Duration,
}

/// What to do now: members to call, in that order, and a link to close.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshPlan {
    pub call: Vec<[u8; 32]>,
    pub close: Option<[u8; 32]>,
}

/// The order of the calls of one room, and when it last changed.
pub struct Neighbours {
    seed: [u8; 32],
    seeded_at: Duration,
}

/// Without the seed: it would tell the order of the calls.
impl fmt::Debug for Neighbours {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Neighbours").finish_non_exhaustive()
    }
}

impl Neighbours {
    pub fn new(seed: [u8; 32], now: Duration) -> Neighbours {
        Neighbours {
            seed,
            seeded_at: now,
        }
    }

    /// The place of `who` in the order of the calls, until the next rotation.
    pub(crate) fn rank(&self, who: &[u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.seed);
        hash.update(who);
        hash.finalize().into()
    }

    /// `members`: the others, by identity bytes. `linked`: the links to
    /// members (any other is not counted). `ringing`: calls running.
    /// `reseed`: a fresh seed, taken when [`ROTATE_PERIOD`] has passed.
    pub fn plan(
        &mut self,
        members: &[[u8; 32]],
        linked: &[LinkInfo],
        ringing: &[[u8; 32]],
        now: Duration,
        reseed: impl FnOnce() -> [u8; 32],
    ) -> MeshPlan {
        self.plan_with(Rules::Private, members, linked, ringing, now, reseed)
    }

    /// As [`Neighbours::plan`], under `rules`. For the directory, `members`
    /// are the public addresses known and `linked` the links called: one that
    /// came in has no address to count.
    pub fn plan_with(
        &mut self,
        rules: Rules,
        members: &[[u8; 32]],
        linked: &[LinkInfo],
        ringing: &[[u8; 32]],
        now: Duration,
        reseed: impl FnOnce() -> [u8; 32],
    ) -> MeshPlan {
        let rotate = now >= self.seeded_at.saturating_add(ROTATE_PERIOD);
        if rotate {
            self.seed = reseed();
            self.seeded_at = now;
        }
        let members: HashSet<&[u8; 32]> = members.iter().collect();
        let linked: Vec<&LinkInfo> = linked
            .iter()
            .filter(|l| members.contains(&l.peer))
            .collect();
        let ringing: HashSet<&[u8; 32]> = ringing.iter().filter(|r| members.contains(r)).collect();
        let peers: HashSet<&[u8; 32]> = linked.iter().map(|l| &l.peer).collect();
        let mut free: Vec<([u8; 32], [u8; 32])> = members
            .iter()
            .filter(|m| !ringing.contains(*m) && !peers.contains(*m))
            .map(|m| (self.rank(m), **m))
            .collect();
        free.sort_unstable();
        let aim = rules.target(members.len() + 1);
        let wanted = aim.saturating_sub(peers.len() + ringing.len());
        let mut plan = MeshPlan {
            call: free.iter().take(wanted).map(|(_, m)| *m).collect(),
            close: None,
        };
        if rotate && peers.len() >= aim && aim < members.len() {
            // A member full of links that came in rotates one of those: else
            // members that call it first could keep it among them for good.
            let full = !rules.accepts(peers.len());
            let oldest = linked
                .iter()
                .filter(|l| l.called)
                .min_by_key(|l| (l.since, l.peer))
                .or_else(|| {
                    let incoming = linked.iter().filter(|_| full);
                    incoming.min_by_key(|l| (l.since, l.peer))
                });
            if let (Some(oldest), Some((_, next))) = (oldest, free.first()) {
                plan.close = Some(oldest.peer);
                plan.call = vec![*next];
            }
        }
        plan
    }
}

/// A slot of the index of [`Seen`] that holds no key.
const FREE: u32 = u32::MAX;
const _: () = assert!(SEEN_CAPACITY < FREE as usize);

/// Keys of the messages taken in the last [`SEEN_TTL`], [`SEEN_CAPACITY`] at
/// most: the oldest go first. Each is kept as its SHA-256, with the time it
/// came, in a ring in that order; an index of 4 bytes a slot, with at least
/// twice as many slots as keys, finds it. Full, it weighs 3.5 MiB, where a
/// map of the keys themselves weighed tens.
#[derive(Default)]
pub struct Seen {
    /// `len` entries from `start`, wrapping at [`SEEN_CAPACITY`].
    ring: Vec<([u8; 32], Duration)>,
    start: usize,
    len: usize,
    /// Positions in `ring`, or [`FREE`]: open addressing, linear probing.
    slots: Vec<u32>,
    /// Keyed: an author who picks its ids cannot pile them up in one place.
    hasher: RandomState,
}

/// Without the digests: each points at an author.
impl fmt::Debug for Seen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seen").field("len", &self.len()).finish()
    }
}

fn digest(key: &MessageKey) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(key.author.to_bytes());
    hash.update(key.id.0);
    hash.finalize().into()
}

impl Seen {
    pub fn new() -> Seen {
        Seen::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes taken on the heap.
    pub fn heap_bytes(&self) -> usize {
        self.ring.capacity() * size_of::<([u8; 32], Duration)>()
            + self.slots.capacity() * size_of::<u32>()
    }

    pub fn contains(&self, key: &MessageKey, now: Duration) -> bool {
        self.find(&digest(key))
            .and_then(|slot| self.entry(self.slots[slot]))
            .is_some_and(|(_, at)| now < *at + SEEN_TTL)
    }

    /// Seen from `now`, unless it is already.
    pub fn insert(&mut self, key: MessageKey, now: Duration) {
        while let Some((_, at)) = self.ring.get(self.start)
            && self.len > 0
            && now >= *at + SEEN_TTL
        {
            self.forget_oldest();
        }
        let digest = digest(&key);
        if self.find(&digest).is_some() {
            return;
        }
        if self.len >= SEEN_CAPACITY {
            self.forget_oldest();
        }
        if 2 * (self.len + 1) > self.slots.len() {
            self.grow();
        }
        // Free: the ring holds fewer than its capacity.
        let pos = (self.start + self.len) % SEEN_CAPACITY;
        match self.ring.get_mut(pos) {
            Some(entry) => *entry = (digest, now),
            None => self.ring.push((digest, now)),
        }
        self.len += 1;
        self.place(pos as u32);
    }

    fn entry(&self, pos: u32) -> Option<&([u8; 32], Duration)> {
        self.ring.get(pos as usize)
    }

    /// The first slot of `digest`, with `mask` one less than the slots.
    fn home(&self, digest: &[u8; 32], mask: usize) -> usize {
        self.hasher.hash_one(digest) as usize & mask
    }

    /// The slot that holds `digest`. Half the slots at least are free: the
    /// search ends.
    fn find(&self, digest: &[u8; 32]) -> Option<usize> {
        let mask = self.slots.len().checked_sub(1)?;
        let mut slot = self.home(digest, mask);
        loop {
            let pos = *self.slots.get(slot)?;
            if pos == FREE {
                return None;
            }
            if self.entry(pos).is_some_and(|(d, _)| d == digest) {
                return Some(slot);
            }
            slot = (slot + 1) & mask;
        }
    }

    /// Puts the entry at `pos` of the ring in the index.
    fn place(&mut self, pos: u32) {
        let Some((digest, _)) = self.entry(pos) else {
            return;
        };
        let mask = self.slots.len() - 1;
        let mut slot = self.home(digest, mask);
        while self.slots[slot] != FREE {
            slot = (slot + 1) & mask;
        }
        self.slots[slot] = pos;
    }

    /// Twice as many slots, the entries placed again.
    fn grow(&mut self) {
        self.slots = vec![FREE; (2 * self.slots.len()).max(16)];
        for n in 0..self.len {
            self.place(((self.start + n) % SEEN_CAPACITY) as u32);
        }
    }

    fn forget_oldest(&mut self) {
        if let Some((digest, _)) = self.ring.get(self.start)
            && let Some(slot) = self.find(digest)
        {
            self.free(slot);
        }
        self.start = (self.start + 1) % SEEN_CAPACITY;
        self.len -= 1;
    }

    /// Frees `slot`, and moves back the entries after it that would no longer
    /// be found from their first slot.
    fn free(&mut self, slot: usize) {
        let mask = self.slots.len() - 1;
        let (mut hole, mut next) = (slot, slot);
        loop {
            next = (next + 1) & mask;
            let pos = self.slots[next];
            let Some((digest, _)) = self.entry(pos) else {
                break;
            };
            let home = self.home(digest, mask);
            // It stays if its first slot is after the hole, up to it.
            let stays = if hole <= next {
                hole < home && home <= next
            } else {
                hole < home || home <= next
            };
            if !stays {
                self.slots[hole] = pos;
                hole = next;
            }
        }
        self.slots[hole] = FREE;
    }
}

/// Messages relayed per author over the last [`RATE_PERIOD`].
#[derive(Default)]
pub struct AuthorRates {
    rates: HashMap<PublicIdentity, Rate>,
}

impl fmt::Debug for AuthorRates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorRates")
            .field("len", &self.len())
            .finish()
    }
}

impl AuthorRates {
    pub fn new() -> AuthorRates {
        AuthorRates::default()
    }

    pub fn len(&self) -> usize {
        self.rates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rates.is_empty()
    }

    /// False past [`AUTHOR_LIMIT`] in the period: store, do not relay. Also
    /// false for a new author while [`MAX_AUTHORS`] others sent in the period,
    /// which members alone never reach.
    pub fn hit(&mut self, author: &PublicIdentity, now: Duration) -> bool {
        self.hit_under(Rules::Private, author, now)
    }

    /// [`AuthorRates::hit`], with the limits of `rules`.
    pub fn hit_under(&mut self, rules: Rules, author: &PublicIdentity, now: Duration) -> bool {
        let max = rules.max_authors();
        if !self.rates.contains_key(author) && self.rates.len() >= max {
            self.rates.retain(|_, rate| rate.count(now) > 0);
            if self.rates.len() >= max {
                return false;
            }
        }
        self.rates
            .entry(*author)
            .or_default()
            .hit_over(now, rules.author_limit(), RATE_PERIOD)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use akiba_proto::identity::Identity;
    use akiba_proto::message::{MessageId, MessageKey};
    use proptest::prelude::*;

    use super::*;

    fn ids(n: u8) -> Vec<[u8; 32]> {
        (1..=n).map(|i| [i; 32]).collect()
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn link(peer: [u8; 32], called: bool, since: u64) -> LinkInfo {
        LinkInfo {
            peer,
            called,
            since: secs(since),
        }
    }

    fn never() -> [u8; 32] {
        panic!("reseeded within the period")
    }

    fn key(n: u8) -> MessageKey {
        MessageKey {
            author: Identity::generate().public(),
            id: MessageId([n; 16]),
        }
    }

    #[test]
    fn up_to_seven_members_everyone_is_called() {
        assert_eq!(target(7), 6);
        assert_eq!((target(0), target(1), target(2)), (0, 0, 1));
        let others = ids(6);
        let mut mesh = Neighbours::new([0; 32], secs(0));
        let plan = mesh.plan(&others, &[], &[], secs(1), never);
        let mut called = plan.call.clone();
        called.sort_unstable();
        assert_eq!(called, others);
        assert_eq!(plan.close, None);
    }

    #[test]
    fn the_directory_calls_six_and_keeps_places_for_its_calls() {
        let rules = Rules::Directory;
        assert_eq!((rules.neighbours(), rules.max_links()), (6, 12));
        // Links that come in leave room for those this node calls.
        assert_eq!(rules.max_incoming(), 6);
        assert_eq!(Rules::Private.max_incoming(), MAX_LINKS);
        assert_eq!(rules.target(1000), 6);
        let peers = ids(20);
        let mut mesh = Neighbours::new([0; 32], secs(0));
        let plan = mesh.plan_with(rules, &peers, &[], &[], secs(1), never);
        assert_eq!(plan.call.len(), DIRECTORY_NEIGHBOURS);
        // With its six called, it calls nobody until the rotation.
        let linked: Vec<LinkInfo> = plan.call.iter().map(|p| link(*p, true, 1)).collect();
        let plan = mesh.plan_with(rules, &peers, &linked, &[], secs(2), never);
        assert!(plan.call.is_empty() && plan.close.is_none());
        let plan = mesh.plan_with(rules, &peers, &linked, &[], ROTATE_PERIOD, || [9; 32]);
        assert_eq!(plan.call.len(), 1);
        assert!(plan.close.is_some());
    }

    #[test]
    fn eight_members_call_six() {
        assert_eq!(target(8), 6);
        assert_eq!(target(100), NEIGHBOURS);
        let others = ids(7);
        let mut mesh = Neighbours::new([0; 32], secs(0));
        let plan = mesh.plan(&others, &[], &[], secs(1), never);
        assert_eq!(plan.call.len(), 6);
        assert!(plan.call.iter().all(|c| others.contains(c)));
        // Already linked to six: nobody more.
        let linked: Vec<_> = plan.call.iter().map(|&p| link(p, true, 1)).collect();
        let plan = mesh.plan(&others, &linked, &[], secs(2), never);
        assert!(plan.call.is_empty() && plan.close.is_none());
    }

    #[test]
    fn calls_never_exceed_the_target_with_calls_ringing() {
        let others = ids(20);
        let mut mesh = Neighbours::new([3; 32], secs(0));
        let linked = [link(others[0], false, 0), link(others[1], true, 0)];
        let ringing = [others[2], others[3]];
        let plan = mesh.plan(&others, &linked, &ringing, secs(1), never);
        assert_eq!(plan.call.len(), 2);
        for c in &plan.call {
            assert!(!ringing.contains(c) && linked.iter().all(|l| l.peer != *c));
        }
        // Twelve links, all incoming: none called, none closed.
        let full: Vec<_> = others[..12].iter().map(|&p| link(p, false, 0)).collect();
        let plan = mesh.plan(&others, &full, &[], secs(2), never);
        assert!(plan.call.is_empty() && plan.close.is_none());
        assert!(accepts(MAX_LINKS - 1) && !accepts(MAX_LINKS));
    }

    #[test]
    fn a_link_this_member_called_is_never_refused_the_oldest_incoming_goes() {
        let others = ids(14);
        let incoming: Vec<_> = (0..MAX_LINKS)
            .map(|i| link(others[i], false, 100 - i as u64))
            .collect();
        assert_eq!(admit(&incoming[1..], false), Admit::Accept);
        assert_eq!(admit(&incoming, false), Admit::Refuse);
        assert_eq!(
            admit(&incoming, true),
            Admit::Replace(others[MAX_LINKS - 1])
        );
        let called: Vec<_> = (0..MAX_LINKS).map(|i| link(others[i], true, 0)).collect();
        assert_eq!(admit(&called, true), Admit::Refuse);
    }

    #[test]
    fn a_member_full_of_incoming_links_rotates_one() {
        let others = ids(20);
        let mut mesh = Neighbours::new([1; 32], secs(0));
        let full: Vec<_> = (0..MAX_LINKS)
            .map(|i| link(others[i], false, 100 - i as u64))
            .collect();
        let plan = mesh.plan(&others, &full, &[], ROTATE_PERIOD, || [2; 32]);
        assert_eq!(plan.close, Some(others[MAX_LINKS - 1]));
        assert_eq!(plan.call.len(), 1);
        assert!(full.iter().all(|l| l.peer != plan.call[0]));
    }

    #[test]
    fn one_link_is_rotated_per_period_and_never_an_incoming_one() {
        let others = ids(20);
        let mut mesh = Neighbours::new([1; 32], secs(0));
        let linked = [
            link(others[0], true, 30),
            link(others[1], true, 10),
            link(others[2], false, 5),
            link(others[3], true, 20),
            link(others[4], false, 1),
            link(others[5], true, 40),
        ];
        let plan = mesh.plan(&others, &linked, &[], ROTATE_PERIOD - secs(1), never);
        assert!(plan.call.is_empty() && plan.close.is_none());
        let plan = mesh.plan(&others, &linked, &[], ROTATE_PERIOD, || [2; 32]);
        // The oldest of those this member called, not the incoming ones.
        assert_eq!(plan.close, Some(others[1]));
        assert_eq!(plan.call.len(), 1);
        assert!(linked.iter().all(|l| l.peer != plan.call[0]));
        // Once per period.
        let plan = mesh.plan(&others, &linked, &[], ROTATE_PERIOD + secs(1), never);
        assert!(plan.call.is_empty() && plan.close.is_none());

        // All incoming: the seed changes, no link is closed.
        let incoming: Vec<_> = others[..6].iter().map(|&p| link(p, false, 0)).collect();
        let plan = mesh.plan(&others, &incoming, &[], 2 * ROTATE_PERIOD, || [3; 32]);
        assert!(plan.call.is_empty() && plan.close.is_none());
        // Everyone linked (seven members): nothing to rotate.
        let all: Vec<_> = others[..6].iter().map(|&p| link(p, true, 0)).collect();
        let plan = mesh.plan(&others[..6], &all, &[], 3 * ROTATE_PERIOD, || [4; 32]);
        assert!(plan.call.is_empty() && plan.close.is_none());
    }

    #[test]
    fn the_order_changes_with_the_seed_and_not_otherwise() {
        let others = ids(30);
        let first = |seed| {
            let mut mesh = Neighbours::new(seed, secs(0));
            mesh.plan(&others, &[], &[], secs(1), never).call
        };
        assert_eq!(first([1; 32]), first([1; 32]));
        assert_ne!(first([1; 32]), first([2; 32]));
        // Not the order of the list given.
        let mut reversed = others.clone();
        reversed.reverse();
        let mut mesh = Neighbours::new([1; 32], secs(0));
        assert_eq!(
            mesh.plan(&reversed, &[], &[], secs(1), never).call,
            first([1; 32])
        );
        // A new seed at the period: the next calls follow it.
        let mut mesh = Neighbours::new([1; 32], secs(0));
        let plan = mesh.plan(&others, &[], &[], ROTATE_PERIOD, || [2; 32]);
        assert_eq!(plan.call, first([2; 32]));
    }

    #[test]
    fn a_key_is_seen_for_an_hour_then_forgotten() {
        let mut seen = Seen::new();
        let (a, b) = (key(1), key(2));
        assert!(!seen.contains(&a, secs(0)));
        seen.insert(a, secs(0));
        seen.insert(b, secs(600));
        assert!(seen.contains(&a, SEEN_TTL - secs(1)));
        assert!(!seen.contains(&a, SEEN_TTL));
        assert!(seen.contains(&b, SEEN_TTL));
        // Seen again: it counts from then.
        seen.insert(a, SEEN_TTL);
        assert!(seen.contains(&a, 2 * SEEN_TTL - secs(1)));
        assert!(!seen.contains(&b, SEEN_TTL + secs(600)));
    }

    #[test]
    fn seen_never_holds_more_than_its_capacity() {
        let mut seen = Seen::new();
        let author = Identity::generate().public();
        let key = |i: u32| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            MessageKey {
                author,
                id: MessageId(id),
            }
        };
        let total = u32::try_from(SEEN_CAPACITY).unwrap() + 100;
        for i in 0..total {
            seen.insert(key(i), secs(1));
            assert!(seen.len() <= SEEN_CAPACITY);
        }
        // The oldest are the ones forgotten.
        assert!(!seen.contains(&key(0), secs(1)));
        assert!(!seen.contains(&key(99), secs(1)));
        assert!(seen.contains(&key(100), secs(1)));
        assert!(seen.contains(&key(total - 1), secs(1)));
        // And everything goes once its hour is over.
        seen.insert(key(0), SEEN_TTL + secs(1));
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn seen_holds_65536_keys_in_under_4_mib() {
        let mut seen = Seen::new();
        let author = Identity::generate().public();
        let key = |i: u32| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            MessageKey {
                author,
                id: MessageId(id),
            }
        };
        let total = u32::try_from(SEEN_CAPACITY).unwrap();
        for i in 0..total {
            seen.insert(key(i), secs(1));
        }
        assert_eq!(seen.len(), SEEN_CAPACITY);
        assert!(seen.heap_bytes() < 4 * 1024 * 1024, "{}", seen.heap_bytes());
        assert!((0..total).all(|i| seen.contains(&key(i), secs(2))));
        // Once full, the next ones take the place of the oldest, in the same
        // memory.
        let full = seen.heap_bytes();
        for i in total..total + 1_000 {
            seen.insert(key(i), secs(3));
        }
        assert_eq!(seen.heap_bytes(), full);
        assert!(!seen.contains(&key(999), secs(3)) && seen.contains(&key(1_000), secs(3)));
    }

    #[test]
    fn an_author_past_its_limit_is_not_relayed_for_the_rest_of_the_period() {
        let mut rates = AuthorRates::new();
        let (kenji, lina) = (Identity::generate().public(), Identity::generate().public());
        for _ in 0..AUTHOR_LIMIT {
            assert!(rates.hit(&kenji, secs(100)));
        }
        assert!(!rates.hit(&kenji, secs(100)));
        assert!(!rates.hit(&kenji, secs(109)));
        // Others are not held back.
        assert!(rates.hit(&lina, secs(109)));
        assert!(rates.hit(&kenji, secs(110)));
    }

    #[test]
    fn authors_gone_quiet_are_forgotten() {
        let mut rates = AuthorRates::new();
        for _ in 0..1_000 {
            rates.hit(&Identity::generate().public(), secs(0));
            assert!(rates.len() <= MAX_AUTHORS);
        }
        rates.hit(&Identity::generate().public(), secs(11));
        assert!(rates.len() <= MAX_AUTHORS);
    }

    proptest! {
        /// Against a plain map of the keys, with times that only go forward.
        #[test]
        fn seen_answers_as_a_map_of_the_keys(
            steps in proptest::collection::vec((0u8..40, 0u64..900, any::<bool>()), 1..400),
        ) {
            let author = Identity::from_secret_bytes(&[5; 32]).public();
            let key = |n: u8| MessageKey { author, id: MessageId([n; 16]) };
            let mut seen = Seen::new();
            let mut model: HashMap<u8, Duration> = HashMap::new();
            let mut now = Duration::ZERO;
            for (n, step, insert) in steps {
                now += secs(step);
                if insert {
                    model.retain(|_, at| now < *at + SEEN_TTL);
                    model.entry(n).or_insert(now);
                    seen.insert(key(n), now);
                    prop_assert_eq!(seen.len(), model.len());
                }
                for m in 0..40 {
                    let held = model.get(&m).is_some_and(|at| now < *at + SEEN_TTL);
                    prop_assert_eq!(seen.contains(&key(m), now), held);
                }
            }
        }

        #[test]
        fn plan_never_calls_a_linked_or_ringing_member_or_itself(
            others in proptest::collection::vec(1u8..60, 0..40),
            linked in proptest::collection::vec((0u8..70, any::<bool>(), 0u64..2_000), 0..16),
            ringing in proptest::collection::vec(0u8..70, 0..8),
            seed in any::<[u8; 32]>(),
            at in 0u64..4_000,
        ) {
            let me = [0u8; 32];
            let others: Vec<[u8; 32]> = others.into_iter().map(|i| [i; 32]).collect();
            let linked: Vec<LinkInfo> = linked
                .into_iter()
                .map(|(p, called, since)| link([p; 32], called, since))
                .collect();
            let ringing: Vec<[u8; 32]> = ringing.into_iter().map(|i| [i; 32]).collect();
            let mut mesh = Neighbours::new(seed, secs(0));
            let plan = mesh.plan(&others, &linked, &ringing, secs(at), || [7; 32]);
            let mut distinct = others.clone();
            distinct.sort_unstable();
            distinct.dedup();
            let count = |peers: Vec<[u8; 32]>| {
                let mut peers: Vec<_> = peers.into_iter().filter(|p| distinct.contains(p)).collect();
                peers.sort_unstable();
                peers.dedup();
                peers.len()
            };
            let members_linked = count(linked.iter().map(|l| l.peer).collect());
            let busy = count(ringing.clone());
            let mut calls = plan.call.clone();
            calls.sort_unstable();
            calls.dedup();
            prop_assert_eq!(calls.len(), plan.call.len());
            for c in &plan.call {
                prop_assert!(*c != me);
                prop_assert!(distinct.contains(c));
                prop_assert!(!ringing.contains(c));
                prop_assert!(linked.iter().all(|l| l.peer != *c));
            }
            let aim = target(distinct.len() + 1);
            let rotated = usize::from(plan.close.is_some());
            prop_assert!(plan.call.len() <= aim.saturating_sub(members_linked + busy) + rotated);
            if let Some(closed) = plan.close {
                prop_assert!(linked.iter().any(|l| l.peer == closed && l.called));
                prop_assert_eq!(plan.call.len(), 1);
            }
        }
    }
}
