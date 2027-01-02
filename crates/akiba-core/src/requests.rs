//! Knocks at listed private rooms (plan 5, decision 21), without I/O.
//!
//! - At the owner or a moderator: [`read_knock`] opens and checks what came
//!   (seal, form, signature, both works, date) before anything is kept, then
//!   [`Requests`] keeps one request per person and room, the most recent,
//!   50 per room and [`MAX_PENDING`] in all, each for an hour at most. It
//!   also counts the knocks of each person at each room over that hour,
//!   refusals included, and drops any past [`MAX_KNOCKS_PER_ROOM`]: the cap
//!   holds whatever the knocker's app does. A refusal drops the request:
//!   nothing goes back.
//! - At the knocker: [`may_knock`] holds it to [`MAX_KNOCKS_PER_ROOM`] per room
//!   and [`MAX_KNOCKS`] in all; an [`Assembly`] puts the admission back
//!   together from its pieces.
//!
//! Everything here lives in memory only: nothing of a knock is written to
//! disk.

use std::fmt;
use std::time::Duration;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_mls::hpke::SessionKey;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::listing::{ListingId, MAX_MODERATORS};
use akiba_proto::message::Timestamp;
use akiba_proto::public::SealedRequest;
use akiba_proto::request::{AdmissionPiece, Knock, MAX_ADMISSION_PIECES, SignedKnock};
use akiba_proto::room::RoomState;
use zeroize::Zeroizing;

use crate::public_room::ProfileWorks;

/// A knock lives this long after it was made, at most (decision 21).
pub const REQUEST_TTL: Duration = Duration::from_secs(60 * 60);
/// Requests waiting per room at an owner or a moderator.
pub const MAX_PENDING_PER_ROOM: usize = 50;
/// Requests waiting in all at an owner or a moderator.
pub const MAX_PENDING: usize = 200;
/// Own knocks waiting per room, and knocks taken from one person at one
/// room within [`REQUEST_TTL`] at an owner or a moderator.
pub const MAX_KNOCKS_PER_ROOM: usize = 3;
/// (person, room) pairs whose knocks are counted at once: past it, the one
/// seen least recently is forgotten.
pub const MAX_TALLIED: usize = 1024;
/// Own knocks waiting in all: each one is a reply key every request body
/// received may be tried against.
pub const MAX_KNOCKS: usize = 8;

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// When a knock made at `at`, received at `now`, ends: an hour after the
/// earlier of both, so that a clock running ahead gains nothing.
pub fn expiry(at: Timestamp, now: Timestamp) -> Timestamp {
    Timestamp(at.0.min(now.0).saturating_add(millis(REQUEST_TTL)))
}

/// The knock sealed to `key`, if it is one and it holds: its form, the
/// knocker's signature, the work of the request, the knocker's profile work
/// (checked once per identity in `works`), and its date, neither over nor
/// ahead of this clock. Anything else is `None`: dropped without a word.
pub fn read_knock(
    key: &SessionKey,
    sealed: &SealedRequest,
    works: &mut ProfileWorks,
    now: Timestamp,
) -> Option<Knock> {
    let bytes = key.open_request(sealed).ok()?;
    check_knock(&bytes, works, now)
}

/// [`read_knock`] once the seal is opened.
pub fn check_knock(bytes: &[u8], works: &mut ProfileWorks, now: Timestamp) -> Option<Knock> {
    let signed = SignedKnock::decode(bytes).ok()?;
    signed.verify().ok()?;
    let knock = signed.knock;
    let ahead = knock.at.0 > now.0.saturating_add(millis(MAX_FUTURE_SKEW));
    if ahead || expiry(knock.at, now).0 <= now.0 {
        return None;
    }
    works
        .check(&knock.from, &knock.profile_work)
        .then_some(knock)
}

/// What became of a knock offered to [`Requests`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    New,
    /// The same person's earlier request for this room is gone: one per
    /// person and room is shown.
    Replaced,
    /// The same person's request for this room is as recent or more: this
    /// one came late.
    Stale,
    /// This very knock came already, kept or refused since.
    Seen,
    /// [`MAX_KNOCKS_PER_ROOM`] knocks of this person at this room came within
    /// the hour already.
    TooMany,
    /// 50 requests wait for this room already.
    RoomFull,
    /// [`MAX_PENDING`] requests wait already.
    Full,
    Expired,
}

/// A request waiting for the owner or a moderator.
pub struct Pending {
    pub knock: Knock,
    pub until: Timestamp,
}

/// Neither the room nor who.
impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pending(..)")
    }
}

/// The knocks taken from one person at one room: their signed times, each
/// until its knock cannot be read any more.
struct Tally {
    who: PublicIdentity,
    room: ListingId,
    knocks: Vec<(Timestamp, Timestamp)>,
}

/// The requests waiting at an owner or a moderator, in memory only. One per
/// person and room: the most recent by its signed time replaces the older.
/// What came from whom is counted apart, refusals included.
#[derive(Default)]
pub struct Requests {
    pending: Vec<Pending>,
    /// Least recently seen first.
    tallies: Vec<Tally>,
}

impl fmt::Debug for Requests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Requests({})", self.pending.len())
    }
}

impl Requests {
    pub fn new() -> Requests {
        Requests::default()
    }

    /// Keeps a knock already read by [`read_knock`], within the caps of
    /// decision 21.
    pub fn offer(&mut self, knock: Knock, now: Timestamp) -> Offer {
        self.expire(now);
        let until = expiry(knock.at, now);
        if until.0 <= now.0 {
            return Offer::Expired;
        }
        if let Some(refused) = self.count(&knock, now) {
            return refused;
        }
        let same = |p: &Pending| p.knock.room == knock.room && p.knock.from == knock.from;
        let in_room = |p: &&Pending| p.knock.room == knock.room && p.knock.from != knock.from;
        if self.pending.iter().filter(in_room).count() >= MAX_PENDING_PER_ROOM {
            return Offer::RoomFull;
        }
        if let Some(p) = self.pending.iter_mut().find(|p| same(p)) {
            if p.knock.at.0 >= knock.at.0 {
                return Offer::Stale;
            }
            *p = Pending { knock, until };
            return Offer::Replaced;
        }
        if self.pending.len() >= MAX_PENDING {
            return Offer::Full;
        }
        self.pending.push(Pending { knock, until });
        Offer::New
    }

    /// Counts `knock` against the knocks of its author at its room: `None`
    /// if it stays within [`MAX_KNOCKS_PER_ROOM`] and is new, the refusal
    /// otherwise. A knock is counted until it cannot be read any more, so
    /// that the same one coming again is known.
    fn count(&mut self, knock: &Knock, now: Timestamp) -> Option<Offer> {
        let at = self
            .tallies
            .iter()
            .position(|t| t.who == knock.from && t.room == knock.room);
        let mut tally = match at {
            Some(at) => self.tallies.remove(at),
            None => Tally {
                who: knock.from,
                room: knock.room,
                knocks: Vec::new(),
            },
        };
        let refused = if tally.knocks.iter().any(|(at, _)| *at == knock.at) {
            Some(Offer::Seen)
        } else if tally.knocks.len() >= MAX_KNOCKS_PER_ROOM {
            Some(Offer::TooMany)
        } else {
            let readable = Timestamp(knock.at.0.max(now.0).saturating_add(millis(REQUEST_TTL)));
            tally.knocks.push((knock.at, readable));
            None
        };
        if self.tallies.len() >= MAX_TALLIED {
            self.tallies.remove(0);
        }
        self.tallies.push(tally);
        refused
    }

    /// The request of `who` for `room`, taken out: admitted or denied. It
    /// stays counted.
    pub fn take(&mut self, room: &ListingId, who: &PublicIdentity) -> Option<Knock> {
        let at =
            (self.pending.iter()).position(|p| p.knock.from == *who && p.knock.room == *room)?;
        Some(self.pending.remove(at).knock)
    }

    /// Drops what is over, requests and counts; `true` if a request was.
    pub fn expire(&mut self, now: Timestamp) -> bool {
        for tally in &mut self.tallies {
            tally.knocks.retain(|(_, readable)| readable.0 > now.0);
        }
        self.tallies.retain(|t| !t.knocks.is_empty());
        let before = self.pending.len();
        self.pending.retain(|p| p.until.0 > now.0);
        self.pending.len() != before
    }

    /// Drops the requests for which `keep` is false; `true` if any was.
    pub fn retain(&mut self, keep: impl FnMut(&Pending) -> bool) -> bool {
        let before = self.pending.len();
        self.pending.retain(keep);
        self.pending.len() != before
    }

    pub fn iter(&self) -> impl Iterator<Item = &Pending> {
        self.pending.iter()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Whether one more knock at `room` stays within the caps, given the rooms of
/// the knocks still waiting.
pub fn may_knock<'a>(waiting: impl IntoIterator<Item = &'a ListingId>, room: &ListingId) -> bool {
    let (mut all, mut here) = (0, 0);
    for waiting in waiting {
        all += 1;
        if waiting == room {
            here += 1;
        }
    }
    all < MAX_KNOCKS && here < MAX_KNOCKS_PER_ROOM
}

/// Whether a room joined on a knock is the room knocked at: listed under
/// `listing`, and owned by `owner`, the listing's owner when the knock was
/// made, as the room's own state records it. Otherwise a moderator named in
/// the listing could bring the knocker into a room of its own, listed under
/// the same identifier.
pub fn is_room_knocked_at(state: &RoomState, listing: &ListingId, owner: &PublicIdentity) -> bool {
    state.settings.listed == Some(*listing) && state.owner == Some(*owner)
}

/// Whether the current owner of the room of `state` is the lister of
/// `listing`, whose salt is `salt`: a listed room is listed only by its
/// owner (rule 4), and a knocker takes only a room of the listing's owner.
pub fn is_listed_by_owner(state: &RoomState, listing: &ListingId, salt: &[u8; 32]) -> bool {
    (state.owner).is_some_and(|owner| ListingId::derive(&owner, salt) == *listing)
}

/// Who the listing of a listed room names besides its lister, `lister`: those
/// whose beacons keep it open, the owner of its state if it is someone else,
/// then its moderators. Never its members, nor how many they are.
pub fn listed_staff(state: &RoomState, lister: &PublicIdentity) -> Vec<PublicIdentity> {
    let mut staff: Vec<PublicIdentity> = Vec::new();
    for who in state.owner.iter().chain(&state.moderators) {
        if who != lister && !staff.contains(who) {
            staff.push(*who);
        }
    }
    staff.truncate(MAX_MODERATORS);
    staff
}

/// An admission put back together from its pieces, for one knock. Pieces of
/// another count, or a piece twice, are ignored.
#[derive(Default)]
pub struct Assembly {
    total: u16,
    pieces: Vec<Option<Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for Assembly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.pieces.iter().filter(|p| p.is_some()).count();
        write!(f, "Assembly({held} of {})", self.total)
    }
}

impl Assembly {
    pub fn new() -> Assembly {
        Assembly::default()
    }

    /// Adds a piece for `room`; the whole join info once every piece came.
    pub fn add(&mut self, room: &ListingId, piece: AdmissionPiece) -> Option<Zeroizing<Vec<u8>>> {
        let total = usize::from(piece.total);
        let index = usize::from(piece.index);
        if piece.room != *room || total == 0 || total > MAX_ADMISSION_PIECES || index >= total {
            return None;
        }
        if self.pieces.is_empty() {
            self.total = piece.total;
            self.pieces = vec![None; total];
        }
        if piece.total != self.total {
            return None;
        }
        let slot = self.pieces.get_mut(index)?;
        if slot.is_none() {
            *slot = Some(Zeroizing::new(piece.bytes));
        }
        if self.pieces.iter().any(Option::is_none) {
            return None;
        }
        let mut whole = Zeroizing::new(Vec::new());
        for piece in self.pieces.iter().flatten() {
            whole.extend_from_slice(piece);
        }
        self.pieces.clear();
        Some(whole)
    }
}
