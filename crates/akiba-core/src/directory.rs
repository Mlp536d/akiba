//! The directory of listed rooms, in memory only and without I/O (plan 5,
//! decision 14): the listings this node holds, the beacons that say which
//! rooms are open, and the addresses they give.
//!
//! Everything offered is checked here before it is kept or passed on: the
//! form, the dates, the author, the rate of beacons, the proof of work, then
//! the signature. What is [`Offer::New`] goes on to the other neighbours of the
//! directory; anything else stops here. Nothing of it is ever written to disk:
//! the directory is learnt again from the neighbours at each start.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::listing::{
    Beacon, Listing, ListingError, ListingId, ListingKind, SignedBeacon, SignedListing,
};
use akiba_proto::message::Timestamp;
use akiba_proto::presence::PRESENCE_TIMEOUT;
use akiba_tor::OnionAddress;

pub mod peers;

/// A listing is kept this long after its owner signed it.
pub const LISTING_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Listings of one owner at most: the most recent ones.
pub const MAX_PER_OWNER: usize = 3;
/// Listings at most: past it, the oldest signatures leave first.
pub const MAX_ENTRIES: usize = 2000;
/// One beacon per author and room taken this often at most: faster ones are
/// neither kept nor relayed.
pub const BEACON_INTERVAL: Duration = Duration::from_secs(30);
/// Announcers kept per entry: the owner always, then the most recent beacons.
/// A listing may name 32 moderators, but beacons cost no work: 2 000 entries
/// with 33 beacons of about 1.5 KB each would let anyone with a few listings
/// fill about 100 MB of every node. With 8, the whole directory stays near 25
/// MB, and a room has enough addresses to be reached.
pub const MAX_ANNOUNCERS: usize = 8;

/// What became of a listing or a beacon offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// Kept: to pass on to the other neighbours.
    New,
    /// Already held, or no newer than what is: dropped in silence.
    Old,
    Refused(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A version or a form this build does not take.
    Malformed,
    BadWork,
    BadSignature,
    /// Signed more than [`LISTING_TTL`] ago.
    Expired,
    /// Dated past this clock by more than [`MAX_FUTURE_SKEW`].
    Future,
    /// A beacon of a room whose listing is not held.
    UnknownListing,
    /// A beacon from neither the owner nor a moderator of the room.
    NotAnnouncer,
    /// A beacon sooner than [`BEACON_INTERVAL`] after the last one taken from
    /// the same author for the same room.
    TooSoon,
}

impl Reason {
    /// Only a sender that checks nothing passes these on: an honest
    /// neighbour refuses them as this node does.
    pub fn is_forged(self) -> bool {
        matches!(self, Reason::BadWork | Reason::BadSignature)
    }
}

impl From<ListingError> for Reason {
    fn from(error: ListingError) -> Reason {
        match error {
            ListingError::UnsupportedVersion(_) | ListingError::Malformed => Reason::Malformed,
            ListingError::BadWork => Reason::BadWork,
            ListingError::BadSignature => Reason::BadSignature,
        }
    }
}

/// A room of the directory, as shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub listing: Listing,
    /// The owner or a moderator sent a beacon less than 3 min ago.
    pub online: bool,
    /// Those online, with their addresses: the owner first, then the most
    /// recent.
    pub announcers: Vec<Beacon>,
}

/// Neither the room nor who.
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("kind", &self.listing.kind)
            .field("online", &self.online)
            .field("announcers", &self.announcers.len())
            .finish_non_exhaustive()
    }
}

/// The last beacon taken from one author for one room.
#[derive(Clone, Copy)]
struct Rated {
    /// Its date.
    at: Timestamp,
    /// When it was taken, by this clock.
    taken: Timestamp,
}

struct Held {
    listing: SignedListing,
    /// Its content without the work: two copies of it are one.
    key: [u8; 32],
    /// [`MAX_ANNOUNCERS`] at most.
    announcers: HashMap<PublicIdentity, SignedBeacon>,
    /// The pace of every author named, kept apart from the announcers: one
    /// pushed out of them by others is still held to [`BEACON_INTERVAL`].
    /// The owner and its moderators at most, dropped with the entry.
    rates: HashMap<PublicIdentity, Rated>,
    /// Of a room followed here: see [`Directory::offer_followed`].
    followed: bool,
}

/// What an entry weighs in a full book: the lowest leaves first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Other,
    /// With a recent beacon, which costs no work.
    Beaconed,
    Followed,
}

impl Held {
    fn may_announce(&self, who: &PublicIdentity) -> bool {
        let l = &self.listing.listing;
        l.owner == *who || l.moderators.contains(who)
    }

    fn rank(&self, now: Timestamp) -> Rank {
        if self.followed {
            Rank::Followed
        } else if (self.announcers.values()).any(|b| is_current(b.beacon.at, now)) {
            Rank::Beaconed
        } else {
            Rank::Other
        }
    }

    fn current(&self, now: Timestamp) -> Vec<&SignedBeacon> {
        let mut current: Vec<&SignedBeacon> = (self.announcers.values())
            .filter(|b| is_current(b.beacon.at, now))
            .collect();
        let owner = self.listing.listing.owner;
        current.sort_by_key(|b| {
            let by = b.beacon.by;
            (by != owner, std::cmp::Reverse(b.beacon.at), by.to_bytes())
        });
        current
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn is_ahead(at: Timestamp, now: Timestamp) -> bool {
    at.0 > now.0.saturating_add(millis(MAX_FUTURE_SKEW))
}

fn is_expired(signed_at: Timestamp, now: Timestamp) -> bool {
    now.0.saturating_sub(signed_at.0) >= millis(LISTING_TTL)
}

/// A beacon less than [`PRESENCE_TIMEOUT`] old.
fn is_current(at: Timestamp, now: Timestamp) -> bool {
    now.0.saturating_sub(at.0) < millis(PRESENCE_TIMEOUT)
}

/// The listings and beacons held, in memory.
#[derive(Default)]
pub struct Directory {
    entries: HashMap<ListingId, Held>,
    /// Hidden here by the person: still held and passed on.
    hidden: HashSet<ListingId>,
    /// What [`Directory::entries`] shows changed since it was last asked.
    changed: bool,
}

/// How much only: it names rooms and people.
impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directory")
            .field("entries", &self.entries.len())
            .field("hidden", &self.hidden.len())
            .finish()
    }
}

impl Directory {
    pub fn new() -> Directory {
        Directory::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The listing of the oldest signature among those `keep` keeps, if any.
    fn oldest(&self, keep: impl Fn(&Held) -> bool) -> Option<(Timestamp, ListingId)> {
        (self.entries.iter())
            .filter(|(_, held)| keep(held))
            .map(|(id, held)| (held.listing.listing.signed_at, *id))
            .min()
    }

    /// Which entry leaves first when the book is full: the lowest [`Rank`]
    /// (neither, then a recent beacon, then followed here), and within a rank
    /// the oldest signature, a date ahead counting as `now`.
    fn weakest(&self, now: Timestamp) -> Option<(Rank, Timestamp, ListingId)> {
        (self.entries.iter())
            .map(|(id, held)| (held.rank(now), held.listing.listing.signed_at.min(now), *id))
            .min()
    }

    /// [`Directory::offer_listing`], for the listing of a room followed or
    /// listed here. A full book takes it, whatever its age within
    /// [`LISTING_TTL`], in place of an entry not followed; where all are
    /// followed, only if newer than the oldest of them.
    ///
    /// Once held, no entry not followed takes its place in a full book. It
    /// leaves only by its [`LISTING_TTL`], by the cap of [`MAX_PER_OWNER`]
    /// (its own owner's newer listings), by a newer followed one where all are
    /// followed, or once [`Directory::unfollow`] makes it as any other.
    pub fn offer_followed(&mut self, signed: SignedListing, now: Timestamp) -> Offer {
        self.offer(signed, now, true)
    }

    /// Marks the entry held of `id` as that of a room followed here, as
    /// [`Directory::offer_followed`] does. `false` if none is held.
    pub fn follow(&mut self, id: &ListingId) -> bool {
        let held = self.entries.get_mut(id);
        held.map(|held| held.followed = true).is_some()
    }

    /// The room of `id` is followed no more: its entry stays, as any other.
    pub fn unfollow(&mut self, id: &ListingId) {
        if let Some(held) = self.entries.get_mut(id) {
            held.followed = false;
        }
    }

    /// Checks `signed` and keeps it if it is new: see [`Offer`].
    pub fn offer_listing(&mut self, signed: SignedListing, now: Timestamp) -> Offer {
        self.offer(signed, now, false)
    }

    fn offer(&mut self, signed: SignedListing, now: Timestamp, followed: bool) -> Offer {
        let listing = &signed.listing;
        let (id, owner, signed_at) = (listing.id, listing.owner, listing.signed_at);
        if is_ahead(signed_at, now) {
            return Offer::Refused(Reason::Future);
        }
        if is_expired(signed_at, now) {
            return Offer::Refused(Reason::Expired);
        }
        // Made from its owner: a listing of the same identifier is the same
        // owner's.
        if id != ListingId::derive(&owner, &listing.salt) {
            return Offer::Refused(Reason::Malformed);
        }
        let key = signed.key();
        let replaces = self.entries.get(&id);
        if replaces
            .is_some_and(|held| held.key == key || signed_at <= held.listing.listing.signed_at)
        {
            if followed && let Some(held) = self.entries.get_mut(&id) {
                held.followed = true;
            }
            return Offer::Old;
        }
        // Which one leaves for it, if one must: decided before the checks,
        // done after them.
        let mut leaves = None;
        if replaces.is_none() {
            let owned = |held: &Held| held.listing.listing.owner == owner;
            let count = self.entries.values().filter(|h| owned(h)).count();
            if count >= MAX_PER_OWNER {
                if let Some((at, oldest)) = self.oldest(owned) {
                    if (signed_at, id) <= (at, oldest) {
                        return Offer::Old;
                    }
                    leaves = Some(oldest);
                }
            } else if self.entries.len() >= MAX_ENTRIES
                && let Some((rank, at, weakest)) = self.weakest(now)
            {
                let newer = (signed_at.min(now), id) > (at, weakest);
                let enters = match rank {
                    Rank::Followed => followed && newer,
                    Rank::Other | Rank::Beaconed => followed || newer,
                };
                if !enters {
                    return Offer::Old;
                }
                leaves = Some(weakest);
            }
        }
        if let Err(e) = signed.verify() {
            return Offer::Refused(e.into());
        }
        if let Some(oldest) = leaves {
            self.entries.remove(&oldest);
        }
        // The beacons and the pace of those still named stay.
        let (mut announcers, mut rates, followed) = match self.entries.remove(&id) {
            Some(held) => (held.announcers, held.rates, followed || held.followed),
            None => (HashMap::new(), HashMap::new(), followed),
        };
        let named = |who: &PublicIdentity| *who == owner || signed.listing.moderators.contains(who);
        announcers.retain(|who, _| named(who));
        rates.retain(|who, _| named(who));
        self.entries.insert(
            id,
            Held {
                listing: signed,
                key,
                announcers,
                rates,
                followed,
            },
        );
        self.changed = true;
        Offer::New
    }

    /// Checks `signed` and keeps it if it is new: see [`Offer`].
    pub fn offer_beacon(&mut self, signed: SignedBeacon, now: Timestamp) -> Offer {
        let beacon = &signed.beacon;
        let Some(held) = self.entries.get(&beacon.id) else {
            return Offer::Refused(Reason::UnknownListing);
        };
        if !held.may_announce(&beacon.by) {
            return Offer::Refused(Reason::NotAnnouncer);
        }
        let counted = match held.listing.listing.kind {
            ListingKind::Public => beacon.present.is_some(),
            ListingKind::Listed => beacon.present.is_none(),
        };
        if !counted {
            return Offer::Refused(Reason::Malformed);
        }
        if is_ahead(beacon.at, now) {
            return Offer::Refused(Reason::Future);
        }
        if !is_current(beacon.at, now) {
            return Offer::Old;
        }
        let owner = held.listing.listing.owner;
        if let Some(rated) = held.rates.get(&beacon.by) {
            if beacon.at <= rated.at {
                return Offer::Old;
            }
            // A clock set back here does not hold anyone off.
            let since = now.0.checked_sub(rated.taken.0);
            if since.is_some_and(|since| since < millis(BEACON_INTERVAL)) {
                return Offer::Refused(Reason::TooSoon);
            }
        }
        let before = held.announcers.get(&beacon.by);
        // Who leaves for a new announcer: the oldest beacon but the owner's.
        let mut leaves = None;
        if before.is_none() && held.announcers.len() >= MAX_ANNOUNCERS {
            let oldest = (held.announcers.iter())
                .filter(|(who, _)| **who != owner)
                .min_by_key(|(who, b)| (b.beacon.at, who.to_bytes()));
            match oldest {
                Some((who, b)) if beacon.by == owner || beacon.at > b.beacon.at => {
                    leaves = Some(*who);
                }
                _ => return Offer::Old,
            }
        }
        if let Err(e) = signed.verify() {
            return Offer::Refused(e.into());
        }
        let was_online = !held.current(now).is_empty();
        let shown = before.is_none_or(|b| {
            let b = &b.beacon;
            (b.address, &b.contact_key, b.present)
                != (beacon.address, &beacon.contact_key, beacon.present)
        });
        let Some(held) = self.entries.get_mut(&signed.beacon.id) else {
            return Offer::Refused(Reason::UnknownListing);
        };
        if let Some(who) = leaves {
            held.announcers.remove(&who);
        }
        let (by, at) = (signed.beacon.by, signed.beacon.at);
        held.rates.insert(by, Rated { at, taken: now });
        held.announcers.insert(by, signed);
        self.changed |= shown || !was_online;
        Offer::New
    }

    /// Drops the listings past [`LISTING_TTL`] and the beacons past
    /// [`PRESENCE_TIMEOUT`].
    pub fn expire(&mut self, now: Timestamp) {
        let before = self.entries.len();
        self.entries
            .retain(|_, held| !is_expired(held.listing.listing.signed_at, now));
        let mut changed = self.entries.len() != before;
        for held in self.entries.values_mut() {
            let count = held.announcers.len();
            held.announcers.retain(|_, b| is_current(b.beacon.at, now));
            changed |= held.announcers.len() != count;
        }
        self.changed |= changed;
    }

    /// The rooms to show at `now`, but those hidden here, by name.
    pub fn entries(&self, now: Timestamp) -> Vec<Entry> {
        let mut entries: Vec<Entry> = (self.entries.iter())
            .filter(|(id, held)| {
                !self.hidden.contains(id) && !is_expired(held.listing.listing.signed_at, now)
            })
            .map(|(_, held)| {
                let announcers: Vec<Beacon> = held
                    .current(now)
                    .into_iter()
                    .map(|b| b.beacon.clone())
                    .collect();
                Entry {
                    listing: held.listing.listing.clone(),
                    online: !announcers.is_empty(),
                    announcers,
                }
            })
            .collect();
        fn key(e: &Entry) -> (&str, ListingId) {
            (e.listing.name.as_str(), e.listing.id)
        }
        entries.sort_by(|a, b| key(a).cmp(&key(b)));
        entries
    }

    /// Hides a room here only: it is still held and passed on to others.
    pub fn hide(&mut self, id: ListingId) {
        self.changed |= self.hidden.insert(id);
    }

    /// The public addresses of the beacons held: the peers of the directory
    /// this node knows.
    pub fn peers(&self) -> Vec<OnionAddress> {
        let addresses: HashSet<[u8; 32]> = (self.entries.values())
            .flat_map(|held| held.announcers.values())
            .map(|b| b.beacon.address.to_bytes())
            .collect();
        (addresses.iter())
            .filter_map(|bytes| OnionAddress::from_bytes(bytes).ok())
            .collect()
    }

    /// The public addresses of the beacons held, each with the owner of the
    /// listing whose beacon gave it.
    pub fn peer_sources(&self) -> Vec<(OnionAddress, PublicIdentity)> {
        let held = self.entries.values();
        held.flat_map(|held| {
            let addresses = held.announcers.values();
            addresses
                .filter_map(|b| OnionAddress::from_bytes(&b.beacon.address.to_bytes()).ok())
                .map(|address| (address, held.listing.listing.owner))
        })
        .collect()
    }

    pub fn listing(&self, id: &ListingId) -> Option<&SignedListing> {
        self.entries.get(id).map(|held| &held.listing)
    }

    pub fn beacon(&self, id: &ListingId, by: &PublicIdentity) -> Option<&SignedBeacon> {
        let held = self.entries.get(id)?;
        held.announcers.get(by)
    }

    /// Every listing held, the oldest signature first.
    pub fn listing_ids(&self) -> Vec<ListingId> {
        let mut ids: Vec<(Timestamp, ListingId)> = (self.entries.iter())
            .map(|(id, held)| (held.listing.listing.signed_at, *id))
            .collect();
        ids.sort_unstable();
        ids.into_iter().map(|(_, id)| id).collect()
    }

    /// Every beacon held that still counts at `now`.
    pub fn beacon_keys(&self, now: Timestamp) -> Vec<(ListingId, PublicIdentity)> {
        let held = self.entries.iter();
        held.flat_map(|(id, held)| held.current(now).into_iter().map(|b| (*id, b.beacon.by)))
            .collect()
    }

    /// Whether what [`Directory::entries`] shows changed since the last call.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }
}
