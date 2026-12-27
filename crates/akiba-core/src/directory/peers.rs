//! Peers of the directory, without I/O (plan 5, decision 15 and task 11):
//! the addresses a node may call, where each came from, which ones it calls,
//! and the addresses it gives to others.
//!
//! An address learnt is only a candidate: nothing proves that a session is
//! behind it before a link opens. A beacon is signed by its author, but the
//! address in it is whatever the author put; a `Peers` answer is whatever the
//! other side of an anonymous link said. So no listing and no answer alone
//! may fill the links of a node: [`choose`] takes [`MAX_PER_SOURCE`] at most
//! of those whose only source it is, and those that answered before others.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;

use akiba_proto::listing::ListingId;
use akiba_proto::public::OnionKey;
use akiba_tor::OnionAddress;

use crate::mesh::DIRECTORY_NEIGHBOURS;

/// Candidates kept, besides those the beacons held give. A node calls 6 and
/// takes 12 links; one `Peers` answer gives 16 addresses and a contact 8. 256
/// holds the answers of every link a node has, many times over, so that the
/// rotation always finds new peers, while a flood of answers costs at most
/// 256 small entries (a few dozen KB); past it, those that never answered
/// leave first, the oldest first.
pub const MAX_CANDIDATES: usize = 256;
/// Neighbours targeted at most whose only source is the same listing or the
/// same `Peers` answer.
pub const MAX_PER_SOURCE: usize = 2;

/// Where an address of the directory came from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The beacons of this listing.
    Listing(ListingId),
    /// One `Peers` answer, numbered here.
    Answer(u64),
    /// A contact, in the conversation with it.
    Contact,
    /// The person pasted it.
    Pasted,
}

impl Source {
    /// A source nobody vouches for: no more than [`MAX_PER_SOURCE`] of the
    /// neighbours may come from it alone.
    fn is_capped(self) -> bool {
        matches!(self, Source::Listing(_) | Source::Answer(_))
    }
}

/// Which source, never the room.
impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Listing(_) => f.write_str("Listing(..)"),
            Source::Answer(n) => write!(f, "Answer({n})"),
            Source::Contact => f.write_str("Contact"),
            Source::Pasted => f.write_str("Pasted"),
        }
    }
}

/// An address that may be called, and what is known of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Pooled {
    pub peer: OnionAddress,
    /// The first source; `several`: another one gave it too.
    first: Option<Source>,
    several: bool,
    /// A link to it opened, and no call failed since.
    pub answered: bool,
}

/// Never the address.
impl fmt::Debug for Pooled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pooled")
            .field("sole", &self.sole())
            .field("answered", &self.answered)
            .finish_non_exhaustive()
    }
}

impl Pooled {
    pub fn new(peer: OnionAddress) -> Pooled {
        Pooled {
            peer,
            first: None,
            several: false,
            answered: false,
        }
    }

    /// One more source of this address.
    pub fn add(&mut self, source: Source) {
        match self.first {
            None => self.first = Some(source),
            Some(first) if first != source => self.several = true,
            Some(_) => {}
        }
    }

    /// The only source of this address, if it has one only.
    pub fn sole(&self) -> Option<Source> {
        self.first.filter(|_| !self.several)
    }

    fn capped(&self) -> Option<Source> {
        self.sole().filter(|s| s.is_capped())
    }
}

/// Which of `callable` to call, `want` at most: those that answered first,
/// then in the order of `rank` (the mesh's, which rotates), never more than
/// [`MAX_PER_SOURCE`] of the neighbours from one listing or one answer alone,
/// `targeted` (linked or called now) included.
pub fn choose(
    targeted: &[&Pooled],
    callable: &[&Pooled],
    want: usize,
    rank: impl Fn(&[u8; 32]) -> [u8; 32],
) -> Vec<OnionAddress> {
    let mut used: HashMap<Source, usize> = HashMap::new();
    for source in targeted.iter().filter_map(|p| p.capped()) {
        *used.entry(source).or_default() += 1;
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
        if let Some(source) = pooled.capped() {
            let count = used.entry(source).or_default();
            if *count >= MAX_PER_SOURCE {
                continue;
            }
            *count += 1;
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
    next_answer: u64,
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

    /// A new source for the next `Peers` answer.
    pub fn next_answer(&mut self) -> Source {
        self.next_answer += 1;
        Source::Answer(self.next_answer)
    }

    /// Learns `peer` from `source`. Full, one leaves for it: never one in
    /// `busy` (linked or called now); those that never answered first, the
    /// oldest first. `false` if none could leave.
    pub fn learn(
        &mut self,
        peer: OnionAddress,
        source: Source,
        busy: &std::collections::HashSet<OnionAddress>,
    ) -> bool {
        if let Some((pooled, _)) = self.held.get_mut(&peer) {
            pooled.add(source);
            return true;
        }
        if self.held.len() >= MAX_CANDIDATES {
            let leaves = (self.held.iter())
                .filter(|(peer, _)| !busy.contains(*peer))
                .min_by_key(|(_, (pooled, order))| (pooled.answered, *order))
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
        // One beyond the bound at most, for a link that opened: the oldest
        // that never answered leaves for it, else the oldest.
        if self.held.len() > MAX_CANDIDATES {
            let leaves = (self.held.iter())
                .filter(|(other, _)| **other != peer)
                .min_by_key(|(_, (pooled, order))| (pooled.answered, *order))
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
