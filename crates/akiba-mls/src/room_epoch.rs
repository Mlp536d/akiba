//! When a room group changes epoch, as a state machine without I/O: the caller
//! feeds the commits it opens or makes, the acks it receives and a monotonic
//! clock, and carries out the actions returned.
//!
//! - The first commit seen for an epoch opens a collection window of 10 s. Each
//!   author has one candidate per epoch: the first seen.
//! - When the window ends, the smallest `(Rank, hash)` wins (design 6.4): the
//!   owner, then the moderator appointed first, then the smallest hash.
//! - A lone own change is merged without an ack, so that a moderator can invite
//!   while the others sleep. A lone own renewal waits for the ack of another
//!   member, and is dropped after 60 s.
//! - The author of a losing own commit is told to try again; the caller drops
//!   the change if `RoomState::apply` now refuses it.
//! - Every member acks the commit it merges.

use std::time::Duration;

use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::Timestamp;
use akiba_proto::room::{Rank, RoomOp};

use crate::dm::sha256;

pub const ROOM_WINDOW: Duration = Duration::from_secs(10);
pub const RENEWAL_ABANDON: Duration = Duration::from_secs(60);
/// An epoch unchanged this long is renewed by the online member with the
/// smallest identity.
pub const IDLE_EPOCH: Duration = Duration::from_secs(6 * 60 * 60);
/// Renewal period per member of a room (design: `members x 15 min`).
const RENEWAL_PER_MEMBER: Duration = Duration::from_secs(15 * 60);
/// Renewals are spread over this much after their period.
const RENEWAL_SPREAD: Duration = Duration::from_secs(60 * 60);
/// Gap between two linked members that could commit the same departure.
const LEAVE_STEP: Duration = Duration::from_secs(10);

/// What an own commit does, to retry it if another one wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnKind {
    Renewal,
    Change(Box<RoomOp>),
}

/// A commit seen for an epoch. `rank` is the author's rank in the state of
/// that epoch (`state.authority().rank(&author)`); `own` is set only for the
/// commits this member made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub epoch: u64,
    pub hash: [u8; 32],
    pub author: PublicIdentity,
    pub rank: Rank,
    pub own: Option<OwnKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomAction {
    /// Merge this commit (own or received); the epoch moves on.
    Merge { hash: [u8; 32] },
    /// Tell the linked members that this commit is merged.
    Ack { epoch: u64, hash: [u8; 32] },
    /// The own commit lost: make it again in the next epoch, if still valid.
    Retry(OwnKind),
    /// Drop the own pending commit: nobody took it.
    ClearOwn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    #[error("commit of another epoch")]
    WrongEpoch,
}

struct Seen {
    candidate: Candidate,
    at: Duration,
}

pub struct RoomEpochs {
    epoch: u64,
    /// Candidates of the current epoch, in order of arrival.
    seen: Vec<Seen>,
    /// When the first candidate of the epoch was seen.
    opened: Option<Duration>,
    /// Some other member merged the own commit.
    acked: bool,
}

impl RoomEpochs {
    pub fn new(epoch: u64) -> RoomEpochs {
        RoomEpochs {
            epoch,
            seen: Vec::new(),
            opened: None,
            acked: false,
        }
    }

    /// The epoch the next commit is for.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// A commit of another epoch is `WrongEpoch` (a late copy, or a branch the
    /// caller settles otherwise). A second commit of the same author, or one
    /// already seen, is ignored.
    pub fn on_commit(&mut self, candidate: Candidate, now: Duration) -> Result<(), EpochError> {
        if candidate.epoch != self.epoch {
            return Err(EpochError::WrongEpoch);
        }
        let known = self.seen.iter().any(|s| {
            s.candidate.author == candidate.author
                || s.candidate.hash == candidate.hash
                || (s.candidate.own.is_some() && candidate.own.is_some())
        });
        if known {
            return Ok(());
        }
        self.opened.get_or_insert(now);
        self.seen.push(Seen { candidate, at: now });
        Ok(())
    }

    /// `from` merged `hash` in `epoch`. Only an ack of the own commit counts.
    pub fn on_ack(&mut self, from: PublicIdentity, epoch: u64, hash: [u8; 32]) {
        let own = self.own().map(|s| (&s.candidate.author, s.candidate.hash));
        if epoch == self.epoch
            && let Some((me, own_hash)) = own
            && own_hash == hash
            && *me != from
        {
            self.acked = true;
        }
    }

    pub fn on_tick(&mut self, now: Duration) -> Vec<RoomAction> {
        let Some(opened) = self.opened else {
            return Vec::new();
        };
        if now < opened + ROOM_WINDOW {
            return Vec::new();
        }
        let Some(best) = self.best() else {
            return Vec::new();
        };
        let best_is_own = best.candidate.own.is_some();
        if best_is_own && best.candidate.own == Some(OwnKind::Renewal) && !self.acked {
            if now < best.at + RENEWAL_ABANDON {
                return Vec::new();
            }
            // Nobody took the renewal: drop it, and let what else was seen
            // settle the epoch on a later tick.
            self.seen.retain(|s| s.candidate.own.is_none());
            if self.seen.is_empty() {
                self.opened = None;
            }
            return vec![RoomAction::ClearOwn];
        }
        let hash = best.candidate.hash;
        let mut actions = vec![
            RoomAction::Merge { hash },
            RoomAction::Ack {
                epoch: self.epoch,
                hash,
            },
        ];
        if !best_is_own && let Some(own) = self.own().and_then(|s| s.candidate.own.clone()) {
            actions.push(RoomAction::Retry(own));
        }
        self.epoch = self.epoch.saturating_add(1);
        self.seen.clear();
        self.opened = None;
        self.acked = false;
        actions
    }

    fn own(&self) -> Option<&Seen> {
        self.seen.iter().find(|s| s.candidate.own.is_some())
    }

    fn best(&self) -> Option<&Seen> {
        self.seen
            .iter()
            .min_by_key(|s| (s.candidate.rank, s.candidate.hash))
    }
}

/// How long a member keeps its keys in a room: `max(6 h, members x 15 min)`.
pub fn renew_after(members: usize) -> Duration {
    let members = u32::try_from(members).unwrap_or(u32::MAX);
    IDLE_EPOCH.max(RENEWAL_PER_MEMBER.saturating_mul(members))
}

/// Whether `me` is due to renew its keys, `last` being its last renewal. Each
/// member waits its period plus up to an hour, set by the first two bytes of
/// SHA-256(identity), so that renewals do not come all at once. A clock set
/// back renews rather than wait for it to catch up.
pub fn renewal_due(me: &PublicIdentity, members: usize, last: Timestamp, now: Timestamp) -> bool {
    if now < last {
        return true;
    }
    let digest = sha256(&me.to_bytes());
    let spread = u128::from(u16::from_be_bytes([digest[0], digest[1]]));
    let offset = RENEWAL_SPREAD.as_millis() * spread / 65_536;
    let wait = renew_after(members).as_millis() + offset;
    u128::from(now.0 - last.0) >= wait
}

/// How long `me` waits before committing a departure it received: 10 s per
/// place in the order of identity bytes among the online members linked to it
/// (`linked`, which may name `me`). The first one commits, the others see its
/// commit before their turn.
pub fn leave_delay(me: &PublicIdentity, linked: &[PublicIdentity]) -> Duration {
    let mine = me.to_bytes();
    let before = linked
        .iter()
        .map(PublicIdentity::to_bytes)
        .filter(|other| *other < mine)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    LEAVE_STEP.saturating_mul(u32::try_from(before).unwrap_or(u32::MAX))
}
