//! Peers of the directory, without I/O (plan 5, decision 15 and task 11):
//! the addresses a node may call, where each came from, which ones it calls,
//! and the addresses it gives to others.
//!
//! An address learnt is only a candidate: nothing proves that a session is
//! behind it before a link opens. A beacon is signed by its author, but the
//! address in it is whatever the author put; a `Peers` answer is whatever the
//! other side of an anonymous link said. So no owner of listings and no
//! answering peer alone may fill the links of a node: [`choose`] takes
//! [`MAX_PER_SOURCE`] at most of those whose only source it is, and those
//! that answered before others. A source is who vouches for the address (the
//! owner, the peer that answered), not one listing or one answer: the same
//! one saying it again, in another listing or another minute, is still one.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;

use akiba_proto::identity::PublicIdentity;
use akiba_proto::public::OnionKey;
use akiba_tor::OnionAddress;

use crate::mesh::DIRECTORY_NEIGHBOURS;

/// Candidates kept, besides those the beacons held give. A node calls 6 and
/// takes 12 links; one `Peers` answer gives 16 addresses and a contact 8. 256
/// holds the answers of every link a node has, many times over, so that the
/// rotation always finds new peers, while a flood of answers costs at most
/// 256 small entries (a few dozen KB); past it, those no contact nor the
/// person gave leave first, those that never answered first among them.
pub const MAX_CANDIDATES: usize = 256;
/// Neighbours targeted at most whose only source is the same owner of
/// listings or the same peer answering `Peers`.
pub const MAX_PER_SOURCE: usize = 2;

/// Where an address of the directory came from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The beacons of the listings of this owner.
    Listing(PublicIdentity),
    /// The `Peers` answers of the peer at this address.
    Answer(OnionAddress),
    /// A contact, in the conversation with it: its own public address.
    Contact,
    /// The other addresses this contact gave: its neighbours and beacons,
    /// which it vouches for no more than a `Peers` answer does.
    Relayed(PublicIdentity),
    /// The person pasted it.
    Pasted,
}

impl Source {
    /// A source nobody vouches for: no more than [`MAX_PER_SOURCE`] of the
    /// neighbours may come from it alone.
    fn is_capped(self) -> bool {
        matches!(
            self,
            Source::Listing(_) | Source::Answer(_) | Source::Relayed(_)
        )
    }

    /// A contact, or the person.
    fn is_vouched(self) -> bool {
        !self.is_capped()
    }
}

/// Which kind of source, never who.
impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Listing(_) => f.write_str("Listing(..)"),
            Source::Answer(_) => f.write_str("Answer(..)"),
            Source::Contact => f.write_str("Contact"),
            Source::Relayed(_) => f.write_str("Relayed(..)"),
            Source::Pasted => f.write_str("Pasted"),
        }
    }
}

/// Sources kept per address: more would only give more ways to charge it,
/// and an address vouched for by this many is charged to one of them anyway.
const MAX_SOURCES: usize = 8;

/// An address that may be called, and what is known of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Pooled {
    pub peer: OnionAddress,
    /// Who gave it, [`MAX_SOURCES`] at most, the first first.
    sources: Vec<Source>,
    /// A contact or the person gave it.
    vouched: bool,
    /// A link to it opened, and no call failed since.
    pub answered: bool,
}

/// Never the address.
impl fmt::Debug for Pooled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pooled")
            .field("sources", &self.sources.len())
            .field("vouched", &self.vouched)
            .field("answered", &self.answered)
            .finish_non_exhaustive()
    }
}

impl Pooled {
    pub fn new(peer: OnionAddress) -> Pooled {
        Pooled {
            peer,
            sources: Vec::new(),
            vouched: false,
            answered: false,
        }
    }

    /// One more source of this address.
    pub fn add(&mut self, source: Source) {
        self.vouched |= source.is_vouched();
        if self.sources.len() < MAX_SOURCES && !self.sources.contains(&source) {
            self.sources.push(source);
        }
    }

    /// The only source of this address, if it has one only.
    pub fn sole(&self) -> Option<Source> {
        match self.sources.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }
}

/// Who a place is charged to: a capped source, or `None`, the one shared
/// by every address no source vouches for any more (a candidate evicted
/// while it was neither linked nor called, then linked again).
type Payer = Option<Source>;

/// The source `pooled` is charged to: of those vouching for it, the one with
/// the fewest places charged; [`Charge::Full`] if `room` is asked for and
/// even that one holds [`MAX_PER_SOURCE`] places.
fn charge(pooled: &Pooled, used: &HashMap<Payer, usize>, room: bool) -> Charge {
    // A contact or the person vouches for it: nothing to charge. Every other
    // source is capped.
    if pooled.vouched {
        return Charge::Free;
    }
    let count = |p: &Payer| used.get(p).copied().unwrap_or(0);
    let payer = (pooled.sources.iter().map(|s| Some(*s)))
        .min_by_key(count)
        .unwrap_or(None);
    if !room || count(&payer) < MAX_PER_SOURCE {
        Charge::To(payer)
    } else {
        Charge::Full
    }
}

enum Charge {
    Free,
    To(Payer),
    /// Every source vouching for it holds [`MAX_PER_SOURCE`] places.
    Full,
}

/// Which of `callable` to call, `want` at most: those that answered first,
/// then in the order of `rank` (the mesh's, which rotates). Each place among
/// the neighbours, `targeted` (linked or called now) included, is charged to
/// one capped source vouching for its address, the one with the fewest
/// places: no owner and no answering peer holds more than [`MAX_PER_SOURCE`]
/// of them, however many sources vouch for the same addresses. Those no
/// source vouches for share [`MAX_PER_SOURCE`] places between them.
pub fn choose(
    targeted: &[&Pooled],
    callable: &[&Pooled],
    want: usize,
    rank: impl Fn(&[u8; 32]) -> [u8; 32],
) -> Vec<OnionAddress> {
    let mut used: HashMap<Payer, usize> = HashMap::new();
    // Those linked are charged whatever room is left: they are there.
    for pooled in targeted {
        if let Charge::To(payer) = charge(pooled, &used, false) {
            *used.entry(payer).or_default() += 1;
        }
    }
    let mut order: Vec<(bool, [u8; 32], &Pooled)> = (callable.iter())
        .map(|p| (!p.answered, rank(&p.peer.to_bytes()), *p))
        .collect();
    order.sort_unstable_by_key(|a| (a.0, a.1));
    let mut chosen = Vec::new();
    for (.., pooled) in order {
        if chosen.len() >= want {
            break;
        }
        match charge(pooled, &used, true) {
            Charge::Free => {}
            Charge::To(payer) => *used.entry(payer).or_default() += 1,
            Charge::Full => continue,
        }
        chosen.push(pooled.peer);
    }
    chosen
}

/// The candidates learnt from answers, contacts and the person, and those
/// that answered: [`MAX_CANDIDATES`] at most.
#[derive(Default)]
pub struct Candidates {
    held: HashMap<OnionAddress, (Pooled, u64)>,
    /// Order of learning.
    next: u64,
}

/// How many only.
impl fmt::Debug for Candidates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidates")
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl Candidates {
    pub fn new() -> Candidates {
        Candidates::default()
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Learns `peer` from `source`. Full, one leaves for it: never one in
    /// `busy` (linked or called now); those no contact nor the person gave
    /// first, then those that never answered, the oldest first: a stranger's
    /// answers cannot push out what a contact gave. `false` if none could
    /// leave.
    pub fn learn(
        &mut self,
        peer: OnionAddress,
        source: Source,
        busy: &HashSet<OnionAddress>,
    ) -> bool {
        if let Some((pooled, _)) = self.held.get_mut(&peer) {
            pooled.add(source);
            return true;
        }
        if self.held.len() >= MAX_CANDIDATES {
            let leaves = (self.held.iter())
                .filter(|(peer, _)| !busy.contains(*peer))
                .min_by_key(|(_, (pooled, order))| (pooled.vouched, pooled.answered, *order))
                .map(|(peer, _)| *peer);
            let Some(leaves) = leaves else {
                return false;
            };
            self.held.remove(&leaves);
        }
        let mut pooled = Pooled::new(peer);
        pooled.add(source);
        self.next += 1;
        self.held.insert(peer, (pooled, self.next));
        true
    }

    /// A link to `peer` opened: it is kept, and called before the others.
    pub fn answered(&mut self, peer: OnionAddress) {
        self.next += 1;
        let order = self.next;
        match self.held.entry(peer) {
            Entry::Occupied(mut held) => held.get_mut().0.answered = true,
            Entry::Vacant(free) => {
                let mut pooled = Pooled::new(peer);
                pooled.answered = true;
                free.insert((pooled, order));
            }
        }
        // One beyond the bound at most, for a link that opened: one leaves
        // for it, in the same order as for `learn`.
        if self.held.len() > MAX_CANDIDATES {
            let leaves = (self.held.iter())
                .filter(|(other, _)| **other != peer)
                .min_by_key(|(_, (pooled, order))| (pooled.vouched, pooled.answered, *order))
                .map(|(peer, _)| *peer);
            if let Some(leaves) = leaves {
                self.held.remove(&leaves);
            }
        }
    }

    /// A call to `peer` failed: it no longer comes first.
    pub fn failed(&mut self, peer: &OnionAddress) {
        if let Some((pooled, _)) = self.held.get_mut(peer) {
            pooled.answered = false;
        }
    }

    pub fn forget(&mut self, peer: &OnionAddress) {
        self.held.remove(peer);
    }

    pub fn get(&self, peer: &OnionAddress) -> Option<&Pooled> {
        self.held.get(peer).map(|(pooled, _)| pooled)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Pooled> {
        self.held.values().map(|(pooled, _)| pooled)
    }

    /// The addresses that may be called or are linked now: the candidates,
    /// those of the beacons held (`listed`, with the owner of each), and
    /// those linked or called (`busy`) whatever is kept of them.
    pub fn pool(
        &self,
        listed: &[(OnionAddress, PublicIdentity)],
        busy: &HashSet<OnionAddress>,
    ) -> HashMap<OnionAddress, Pooled> {
        let mut pool: HashMap<OnionAddress, Pooled> =
            self.iter().map(|p| (p.peer, p.clone())).collect();
        for (peer, owner) in listed {
            let pooled = pool.entry(*peer).or_insert_with(|| Pooled::new(*peer));
            pooled.add(Source::Listing(*owner));
        }
        for peer in busy {
            pool.entry(*peer).or_insert_with(|| Pooled::new(*peer));
        }
        pool
    }

    /// `pooled` is called or linked: the sources it had in the pool are
    /// kept, so it is still charged to them once a beacon that named it is
    /// gone. A link never takes a source away.
    pub fn keep(&mut self, pooled: &Pooled, busy: &HashSet<OnionAddress>) {
        for source in &pooled.sources {
            self.learn(pooled.peer, *source, busy);
        }
    }
}

/// The addresses given to another node or a contact, `max` at most: `first`,
/// then the neighbours (they answered), then the addresses of the beacons,
/// each list in the order of `order`, without those of `except` (this node,
/// the one who asks) nor twice the same.
pub fn addresses(
    first: Option<OnionKey>,
    neighbours: &[OnionKey],
    beacons: &[OnionKey],
    except: &[OnionKey],
    max: usize,
    order: impl Fn(&[u8; 32]) -> [u8; 32],
) -> Vec<OnionKey> {
    let sorted = |list: &[OnionKey]| {
        let mut list: Vec<([u8; 32], OnionKey)> =
            list.iter().map(|k| (order(&k.to_bytes()), *k)).collect();
        list.sort_unstable_by_key(|(rank, _)| *rank);
        list.into_iter().map(|(_, k)| k)
    };
    let mut given: Vec<OnionKey> = Vec::new();
    let all = first
        .into_iter()
        .chain(sorted(neighbours))
        .chain(sorted(beacons));
    for key in all {
        if given.len() >= max {
            break;
        }
        if !except.contains(&key) && !given.contains(&key) {
            given.push(key);
        }
    }
    given
}

/// When a conversation sends addresses of the directory.
/// What the addresses a contact gave are: the first is its own public
/// address, which the contact vouches for; the others it only relays, and
/// share the places of one capped source, as an answer does.
pub fn relayed(contact: PublicIdentity, peers: &[OnionKey]) -> Vec<(OnionAddress, Source)> {
    (peers.iter().enumerate())
        .filter_map(|(at, peer)| {
            let peer = OnionAddress::from_bytes(&peer.to_bytes()).ok()?;
            let source = if at == 0 {
                Source::Contact
            } else {
                Source::Relayed(contact)
            };
            Some((peer, source))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LobbyStep {
    /// The session with the other side opened.
    Opened,
    /// The other side sent its own.
    Received,
}

/// Whether a conversation sends this node's addresses of the directory now:
/// only to a contact, once per session, and at the opening only by a node
/// with fewer than [`DIRECTORY_NEIGHBOURS`] neighbours. `neighbours`: the
/// directory links this node called.
pub fn lobby_peers_due(contact: bool, step: LobbyStep, neighbours: usize, sent: bool) -> bool {
    if !contact || sent {
        return false;
    }
    match step {
        LobbyStep::Opened => neighbours < DIRECTORY_NEIGHBOURS,
        LobbyStep::Received => true,
    }
}
