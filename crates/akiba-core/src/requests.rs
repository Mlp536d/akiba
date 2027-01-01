//! Knocks at listed private rooms (plan 5, decision 21), without I/O.
//!
//! - At the owner or a moderator: [`read_knock`] opens and checks what came
//!   (seal, form, signature, both works, date) before anything is kept, then
//!   [`Requests`] keeps one request per person, 50 per room and
//!   [`MAX_PENDING`] in all, each for an hour at most. A refusal drops the
//!   request: nothing goes back.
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
/// Own knocks waiting per room.
pub const MAX_KNOCKS_PER_ROOM: usize = 3;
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
    /// The same person's earlier request is gone: one per person is shown.
    Replaced,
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

/// The requests waiting at an owner or a moderator, in memory only. One per
/// person, whatever the room: the newest replaces the older, so that
/// `/admit` and `/deny` name a person alone.
#[derive(Default)]
pub struct Requests {
    pending: Vec<Pending>,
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
        let in_room = |p: &&Pending| p.knock.room == knock.room && p.knock.from != knock.from;
        if self.pending.iter().filter(in_room).count() >= MAX_PENDING_PER_ROOM {
            return Offer::RoomFull;
        }
        if let Some(p) = self.pending.iter_mut().find(|p| p.knock.from == knock.from) {
            *p = Pending { knock, until };
            return Offer::Replaced;
        }
        if self.pending.len() >= MAX_PENDING {
            return Offer::Full;
        }
        self.pending.push(Pending { knock, until });
        Offer::New
    }

    /// The request of `who`, taken out: admitted or denied.
    pub fn take(&mut self, who: &PublicIdentity) -> Option<Knock> {
        let at = self.pending.iter().position(|p| p.knock.from == *who)?;
        Some(self.pending.remove(at).knock)
    }

    /// Drops what is over; `true` if anything was.
    pub fn expire(&mut self, now: Timestamp) -> bool {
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
