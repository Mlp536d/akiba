//! The session of one private room, over its links to the other members, without
//! network I/O. The caller opens the links ([`crate::room_link`]), tells the hub
//! about them, carries the bodies, calls [`RoomHub::on_tick`] about once a
//! second and does what the outputs say. There is one hub, and so one live copy
//! of the group, per room.
//!
//! What moves a room:
//! - a commit is certified, saved, then sent; each member waits out the window
//!   of [`RoomEpochs`] and keeps the same one. A commit new to a member goes on
//!   to the others it is linked to, so it reaches those the author does not;
//! - members that meet exchange the head of their chain. The one behind asks
//!   for the commits it missed; the one on the losing branch, or behind commits
//!   no longer kept, comes back by an external commit, after replaying what it
//!   missed by the rules. One such return per [`SWITCH_PERIOD`];
//! - a message is encrypted once and sent to everyone linked; it is kept until
//!   one member says it has it. A member that takes a new message, opened and
//!   checked, relays the same bytes to its other neighbours, within the limits
//!   of [`crate::mesh`]: a key already seen is not opened again;
//! - a departure is asked by the leaver and committed by another member;
//! - what a member missed, and the history a newcomer may see, come by the
//!   catch-up of [`crate::catch_up`], from any member linked;
//! - with "Moderator required", the owner and each moderator online sign a
//!   presence every [`PRESENCE_PERIOD`], relayed like a message once checked;
//!   without one for [`akiba_proto::presence::PRESENCE_TIMEOUT`], the others
//!   write nothing ([`RoomError::RoomClosed`]);
//! - the messages of a muted member are neither shown nor relayed; its
//!   commits, proposals and departure always are.
//!
//! Someone removed or gone, still linked, only gets what leads to the commit
//! that says so, and nothing from it is taken. The room is saved before any
//! output of a call is returned.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::digest::{MemberView, Since};
use akiba_messages::ephemeral::{EphemeralError, InsertOutcome, MAX_FUTURE_SKEW};
use akiba_messages::permanent::{
    AppendOutcome, PermanentError, PermanentLog, Quota, StoredEntry, append_in, delete_in,
};
use akiba_mls::MlsError;
use akiba_mls::branch::{Verdict, compare};
use akiba_mls::card::MemberCard;
use akiba_mls::checks::Refusal;
use akiba_mls::room::{
    FrameKind, IncomingRoomCommit, LeaveRequest, OwnRoomCommit, RoomGroup, RoomOpened, frame_kind,
};
use akiba_mls::room_epoch::{
    Candidate, IDLE_EPOCH, OwnKind, ROOM_WINDOW, RoomAction, RoomEpochs, leave_delay, renewal_due,
};
use akiba_proto::chain::{CommitCert, JoinInfo, LeaveNote};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{
    Body, Lifetime, MessageKey, MessageMode, SignedMessage, Timestamp, clamp,
};
use akiba_proto::presence::{PRESENCE_PERIOD, SignedPresence};
use akiba_proto::room::{OpRecord, OpRefusal, Role, RoomOp, RoomState, mute_until};
use akiba_proto::room_link::{
    Bucket, Held as Holding, KeyEntry, MAX_CERTS, MAX_STATES, RoomBody, RoomDigest, RoomItem,
};
use akiba_proto::wire;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::catch_up::{self, CatchUp, DIGEST_PERIOD, Judge};
use crate::mesh::{AuthorRates, Seen};
use crate::room_link::Access;
use crate::rooms::{self, PendingAdd, Room, RoomBook, RoomError, RoomKind, RoomStatus};
use crate::session::{COMMIT_LIMIT, COMMIT_PERIOD, CloseReason, Env, Rate, SEND_LIMIT};

/// Messages accepted on a link per [`crate::session::RATE_PERIOD`]: a
/// neighbour relays those of the others.
pub const ROOM_MESSAGE_LIMIT: usize = 300;
/// Frames of any kind accepted on a link per period.
pub const ROOM_FRAME_LIMIT: usize = 600;
/// Messages sent on a link per period, relayed and own together: 50 under
/// what the other side accepts, for Tor may hand over the end of one period
/// with the next.
pub const RELAY_LIMIT: usize = 250;
/// Relays waiting for one link, in memory only.
pub const MAX_RELAYED: usize = 1000;
/// At most one change of branch per room in this time.
pub const SWITCH_PERIOD: Duration = Duration::from_secs(10 * 60);
/// Requests answered on a link per rate period: each can cost a lot.
const ASK_LIMIT: usize = 60;
/// Without an answer for this long, a request is forgotten.
const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// The head is told again this often, in case something was missed.
const HEAD_PERIOD: Duration = Duration::from_secs(5 * 60);
/// Commits sent for one request.
const CATCH_UP_BATCH: u64 = 32;
/// How far before the shorter chain a comparison starts, then how much further
/// each time the two do not meet.
const LOOK_BACK: u64 = 16;
const LOOK_FURTHER: u64 = 256;
/// Encoded states put in one body.
const STATES_BYTES: usize = 400 * 1024;
/// Messages waiting for one link.
const MAX_QUEUED: usize = 1000;
/// Commits opened in one epoch and kept.
const MAX_HELD: usize = 64;
/// Keys refused for good, remembered so they are not asked for again.
const MAX_REFUSED: usize = 10_000;
/// Commits, messages and departures of an epoch not reached yet.
const MAX_EARLY_COMMITS: usize = 32;
const MAX_EARLY_MESSAGES: usize = 64;
const MAX_EARLY_LEAVES: usize = 8;
/// Messages of an epoch not reached yet held from one link: a neighbour that
/// lies about the epoch takes a quarter of the places at most.
const MAX_EARLY_PER_LINK: usize = 16;
/// Between a return and the changes made again, once another member has it.
const REDO_DELAY: Duration = Duration::from_secs(ROOM_WINDOW.as_secs() + 5);
/// A renewal not taken is not made again before this.
const RENEWAL_RETRY: Duration = Duration::from_secs(60);
/// A departure nobody commits keeps everyone from writing: a renewal ends it.
const BLOCKED_TIMEOUT: Duration = Duration::from_secs(60);
/// One presence per author is taken, and passed on, in this time at most.
const PRESENCE_PACE: Duration = Duration::from_secs(PRESENCE_PERIOD.as_secs() / 2);
/// The kind of a private room: listed in the lobby while its state says so.
fn kind(state: &RoomState) -> RoomKind {
    match state.settings.listed {
        Some(_) => RoomKind::Listed,
        None => RoomKind::Unlisted,
    }
}

/// What the caller must do or show.
// Kept unboxed: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum RoomOut {
    /// Over the link to `to`, the frames of one body with nothing between.
    Send { to: PublicIdentity, body: RoomBody },
    /// Close the link to `to`.
    Hangup {
        to: PublicIdentity,
        reason: CloseReason,
    },
    /// A new message, already stored; also each own message, as it is sent.
    Deliver(SignedMessage),
    /// A member has this own message.
    Delivered(MessageKey),
    /// A commit was merged; `None` when the state did not change.
    Changed(Option<OpRecord>),
    /// A member this one added is in: what to give it.
    Joined { who: PublicIdentity, info: JoinInfo },
    /// This member was taken out of the room.
    MeRemoved {
        by: Option<PublicIdentity>,
        banned: bool,
    },
    /// This member came back into the branch of the others: what it had done on
    /// its own is made again when it can be.
    BranchChanged,
    /// After a [`RoomOut::BranchChanged`]: someone this member added on the
    /// branch left is not in the room kept. A new KeyPackage is needed to add
    /// them again (see [`crate::invites`]).
    AddLost {
        who: PublicIdentity,
        by_phrase: bool,
    },
    /// This member's own arrival was on a branch the room left: it is out,
    /// without having been removed. Whoever added it may bring it in again.
    Lost,
    /// Who may reach the room's service, or whom to call, changed.
    AccessChanged,
    /// Once per hub: no space is left for the room's permanent messages.
    StorageFull,
    /// A permanent message was replaced by its deletion here.
    Deleted(MessageKey),
    /// An ephemeral message of `who` was refused: dated too far ahead of this
    /// clock, or this one is behind.
    ClockDiffers { who: PublicIdentity },
    /// `who`, called, has all the links it takes: call another member.
    Busy { who: PublicIdentity },
    /// The room opened, or closed, for writing.
    OpenChanged(bool),
}

pub type Outs = Vec<RoomOut>;

/// What a link waits for.
enum Asked {
    /// The certificates from `from` on.
    Certs { from: u64 },
    /// The commits of those certificates, in order.
    Commits {
        certs: VecDeque<CommitCert>,
        /// Certificates and states sent instead, or with them: taken only if
        /// the commits do not come.
        instead: Option<(Vec<CommitCert>, Vec<RoomState>)>,
    },
    /// What it takes to come back into the branch of those certificates.
    Branch {
        certs: Vec<CommitCert>,
        states: Vec<RoomState>,
    },
}

struct Link {
    peer: PublicIdentity,
    access: Access,
    frames: Rate,
    messages: Rate,
    asks: Rate,
    commits: HashMap<PublicIdentity, Rate>,
    sending: Rate,
    /// Every message sent, own and relayed.
    lives: Rate,
    queue: VecDeque<SignedMessage>,
    /// Messages of others to pass on, as they came: never on disk.
    relay: VecDeque<(MessageKey, Vec<u8>)>,
    asked: Option<(Duration, Asked)>,
    /// The last head told, and when.
    head_sent: Option<(u64, [u8; 32])>,
    head_at: Duration,
    /// The peer's branch wins and could not be taken: compare again from this
    /// epoch, at that time or later.
    again: Option<(u64, Duration)>,
    /// This member lacks what it takes to follow commit by commit.
    wants_branch: bool,
    /// A commit claimed as merged ranks below one of the window: compare again
    /// once the window is over.
    later: Option<Duration>,
    catch: CatchUp,
}

impl Link {
    fn new(peer: PublicIdentity, access: Access, now: Duration) -> Link {
        Link {
            peer,
            access,
            frames: Rate::default(),
            messages: Rate::default(),
            asks: Rate::default(),
            commits: HashMap::new(),
            sending: Rate::default(),
            lives: Rate::default(),
            queue: VecDeque::new(),
            relay: VecDeque::new(),
            asked: None,
            head_sent: None,
            head_at: now,
            again: None,
            wants_branch: false,
            later: None,
            catch: CatchUp::new(now),
        }
    }

    /// Whether `body` answers what this side asked: not counted as a frame.
    fn awaits(&self, body: &RoomBody) -> bool {
        let Some((_, asked)) = &self.asked else {
            return false;
        };
        match (asked, body) {
            (Asked::Certs { .. }, RoomBody::Certs(_)) => true,
            (Asked::Commits { instead, .. }, RoomBody::Certs(_)) => instead.is_none(),
            (Asked::Commits { certs, .. }, RoomBody::Commit { cert, .. }) => {
                certs.front() == Some(cert)
            }
            // Bounded in number: one too many closes the link.
            (
                Asked::Commits {
                    instead: Some(_), ..
                }
                | Asked::Branch { .. },
                RoomBody::States(states),
            ) => !states.is_empty(),
            (
                Asked::Commits {
                    instead: Some(_), ..
                }
                | Asked::Branch { .. },
                RoomBody::GroupInfo(_),
            ) => true,
            _ => false,
        }
    }
}

/// A commit opened in this epoch, not merged yet.
struct Held {
    cert: CommitCert,
    bytes: Vec<u8>,
    commit: IncomingRoomCommit,
}

/// The last presence taken from the owner or a moderator, and when.
struct Heard {
    presence: SignedPresence,
    since: Duration,
}

/// A departure asked in this epoch.
struct Departure {
    proposal: Vec<u8>,
    note: LeaveNote,
    /// When this member commits it, if it is its to do.
    due: Option<Duration>,
}

/// What the bytes of a commit turned out to be.
enum Read {
    Fits(Box<IncomingRoomCommit>),
    /// Not what the certificate says.
    Misfit,
    Unreadable(MlsError),
}

/// The commit to merge.
enum Merging {
    Own,
    Held(usize),
}

/// Why handling a frame stops early.
enum Stop {
    Hangup(CloseReason),
    Failed(RoomError),
}

type Step = Result<(), Stop>;

impl<E: Into<RoomError>> From<E> for Stop {
    fn from(e: E) -> Stop {
        Stop::Failed(e.into())
    }
}

const BAD: Stop = Stop::Hangup(CloseReason::Protocol);

/// An MLS failure that is ours, not that of whoever sent the bytes.
fn ours(e: &MlsError) -> bool {
    matches!(
        e,
        MlsError::Internal | MlsError::Broken | MlsError::Store(_) | MlsError::Damaged
    )
}

fn send(to: PublicIdentity, body: RoomBody) -> RoomOut {
    RoomOut::Send { to, body }
}

/// What the runtime gives to the room's service and calls.
type Reach = (Vec<[u8; 32]>, Vec<[u8; 32]>);

/// The session of one room.
pub struct RoomHub {
    room: Room,
    /// By identity bytes.
    links: BTreeMap<[u8; 32], Link>,
    epochs: RoomEpochs,
    held: Vec<Held>,
    /// Commits of this epoch read under a certificate that did not fit, by
    /// hash, for the one that does: their key is used up.
    opened: HashMap<[u8; 32], IncomingRoomCommit>,
    /// Own commits dropped in this epoch: a copy of one is not opened.
    dropped: HashSet<[u8; 32]>,
    departures: HashMap<PublicIdentity, Departure>,
    early_commits: VecDeque<([u8; 32], CommitCert, Vec<u8>)>,
    early_messages: EarlyMessages,
    early_leaves: VecDeque<([u8; 32], Vec<u8>, LeaveNote)>,
    /// Messages encrypted in this epoch.
    sealed: HashMap<MessageKey, Vec<u8>>,
    /// Keys of the messages taken: one is not opened again.
    seen: Seen,
    /// Messages of each author relayed.
    authors: AuthorRates,
    /// The change of the pending commit, to make again if it loses.
    own: Option<(RoomOp, Option<Vec<u8>>)>,
    redo: VecDeque<(RoomOp, Option<Vec<u8>>)>,
    redo_at: Duration,
    /// The epoch of the own return, while no other member is seen to have it:
    /// a change made again on a return they dropped would split the room.
    unconfirmed: Option<u64>,
    /// The departure asked for this member, and its epoch.
    leaving: Option<(u64, LeaveRequest)>,
    own_commits: Rate,
    renew: bool,
    renewed_at: Option<Duration>,
    epoch_since: Duration,
    blocked_since: Option<Duration>,
    /// No change of branch before this.
    switch_from: Duration,
    reach: Reach,
    /// Received items that can never be taken.
    refused: HashSet<MessageKey>,
    started: bool,
    /// The nickname this member's card must show, once a renewal carries it.
    nick: Option<Nick>,
    /// The last presence of each owner or moderator: one each at most.
    presences: HashMap<PublicIdentity, Heard>,
    /// When this member last signed its own.
    presence_sent: Option<Duration>,
    /// When "Moderator required" came on here: by a commit of the owner, who
    /// was online then, so it counts as a presence.
    required_at: Option<Timestamp>,
    /// Whether the room took messages at the end of the last call.
    open: bool,
    /// The room changed since it was last saved.
    dirty: bool,
    broken: bool,
    full: bool,
}

impl fmt::Debug for RoomHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomHub")
            .field("room", &self.room)
            .field("links", &self.links.len())
            .finish_non_exhaustive()
    }
}

impl RoomHub {
    /// The session of `room`, with no link yet.
    pub fn open(room: Room) -> RoomHub {
        let epochs = RoomEpochs::new(room.group.epoch());
        RoomHub {
            room,
            links: BTreeMap::new(),
            epochs,
            held: Vec::new(),
            opened: HashMap::new(),
            dropped: HashSet::new(),
            departures: HashMap::new(),
            early_commits: VecDeque::new(),
            early_messages: EarlyMessages::default(),
            early_leaves: VecDeque::new(),
            sealed: HashMap::new(),
            seen: Seen::new(),
            authors: AuthorRates::new(),
            own: None,
            redo: VecDeque::new(),
            redo_at: Duration::ZERO,
            unconfirmed: None,
            leaving: None,
            own_commits: Rate::default(),
            renew: false,
            renewed_at: None,
            epoch_since: Duration::ZERO,
            blocked_since: None,
            switch_from: Duration::ZERO,
            reach: Reach::default(),
            refused: HashSet::new(),
            started: false,
            nick: None,
            presences: HashMap::new(),
            presence_sent: None,
            required_at: None,
            open: true,
            dirty: false,
            broken: false,
            full: false,
        }
    }

    pub fn room(&self) -> &Room {
        &self.room
    }

    pub fn into_room(self) -> Room {
        self.room
    }

    /// What `who` may receive: to answer a caller of the room's service.
    pub fn access(&self, who: &PublicIdentity, now: Timestamp) -> Access {
        if !self.active() {
            return Access::Refused;
        }
        if *who != self.me() && self.state().role(who).is_some() {
            return Access::Member;
        }
        self.room
            .departed
            .iter()
            .rev()
            .find(|d| d.who == *who && now < d.until)
            .map_or(Access::Refused, |d| Access::Departed { epoch: d.epoch })
    }

    /// A link to `who` is authenticated. `access` is what the link gave it;
    /// the room as it is now has the last word.
    pub fn link_up<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        who: PublicIdentity,
        access: Access,
    ) -> Result<Outs, RoomError> {
        self.call(env, |hub, env, out| {
            let key = who.to_bytes();
            hub.links.remove(&key);
            let granted = hub.access(&who, env.clock.wall());
            if access == Access::Refused || granted == Access::Refused {
                out.push(RoomOut::Hangup {
                    to: who,
                    reason: CloseReason::Refused,
                });
                return Ok(());
            }
            let now = env.clock.mono();
            hub.links.insert(key, Link::new(who, granted, now));
            hub.send_head(&key, now, out);
            if granted == Access::Member {
                hub.share_presences(env, &key, out);
                hub.send_digest(env, &key, out)?;
                hub.send_candidates(&key, out);
                if let Some((epoch, request)) = &hub.leaving
                    && *epoch == hub.room.group.epoch()
                {
                    out.push(send(who, leave_body(request)));
                }
                hub.queue_waiting(env, &key)?;
            }
            Ok(())
        })
    }

    /// A link to `who` is authenticated, but this member has all the links it
    /// takes: `who` is told to call someone else.
    pub fn busy(&mut self, who: PublicIdentity) -> Outs {
        self.links.remove(&who.to_bytes());
        vec![
            send(who, RoomBody::Busy),
            RoomOut::Hangup {
                to: who,
                reason: CloseReason::Refused,
            },
        ]
    }

    /// The link to `who` is gone.
    pub fn link_down(&mut self, who: &PublicIdentity) {
        self.links.remove(&who.to_bytes());
    }

    /// A body from the link to `who`.
    pub fn on_frame<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        who: PublicIdentity,
        body: RoomBody,
    ) -> Result<Outs, RoomError> {
        self.call(env, |hub, env, out| {
            let key = who.to_bytes();
            if !hub.links.contains_key(&key) {
                return Ok(());
            }
            let step = hub.frame(env, key, body, out);
            hub.done(&key, step, out)?;
            hub.replay_early(env, out)
        })
    }

    /// The window, the departures, the renewals and the paced sending.
    pub fn on_tick<C: Clock + Clone>(&mut self, env: &mut Env<'_, C>) -> Result<Outs, RoomError> {
        self.call(env, RoomHub::tick)
    }

    /// Commits `op`; an Add takes the newcomer's KeyPackage.
    pub fn request<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        op: RoomOp,
        key_package: Option<Vec<u8>>,
    ) -> Result<Outs, RoomError> {
        self.ensure_in()?;
        // A mute lasts 12 h from now, by this clock: no other end is made.
        if let RoomOp::Mute { until, .. } = &op {
            let due = mute_until(env.clock.wall()).0;
            let skew = u64::try_from(MAX_FUTURE_SKEW.as_millis()).unwrap_or(0);
            if until.0.abs_diff(due) > skew {
                return Err(MlsError::Refused(Refusal::Op(OpRefusal::NotAllowed)).into());
            }
        }
        self.call(env, |hub, env, out| {
            hub.commit_op(env, op, key_package, out)
        })
    }

    /// Renews this member's keys.
    pub fn renew<C: Clock + Clone>(&mut self, env: &mut Env<'_, C>) -> Result<Outs, RoomError> {
        self.ensure_in()?;
        self.call(env, RoomHub::commit_renewal)
    }

    /// The nickname this member shows the room: a renewal carries it to the
    /// others when their card is older. To give at the start and after each
    /// change; a renewal that does not pass is made again.
    pub fn set_nick(&mut self, nick: Nick) {
        let shown = self.own_card().map(|card| card.nick);
        if self.active() && shown.as_ref() != Some(&nick) {
            self.renew = true;
        }
        self.nick = Some(nick);
    }

    /// The card of this member in the group.
    fn own_card(&self) -> Option<MemberCard> {
        let me = self.me();
        let cards = self.room.group.cards();
        cards
            .into_iter()
            .find(|(who, _)| *who == me)
            .map(|(_, card)| card)
    }

    /// Writes a message to the room, its lifetime brought down to the room's
    /// longest: the others would not keep it longer.
    pub fn send<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        mode: MessageMode,
        body: Body,
    ) -> Result<Outs, RoomError> {
        self.ensure_in()?;
        self.call(env, |hub, env, out| {
            let wall = env.clock.wall();
            // Refused here, with the reason: never sent to be dropped.
            if let Some(until) = hub.muted_until(wall) {
                return Err(RoomError::Muted { until });
            }
            if !hub.is_open(wall) {
                return Err(RoomError::RoomClosed);
            }
            if mode == MessageMode::Permanent && catch_up::ephemeral_only(hub.state(), wall) {
                return Err(RoomError::EphemeralOnly);
            }
            let max = hub.max_lifetime();
            let mode = clamp(mode, max);
            let message = SignedMessage::sign(env.me, hub.room.id, wall, mode, body)?;
            if mode.is_ephemeral() {
                env.ephemeral.insert_within(message.clone(), max)?;
            }
            env.outbox
                .push_room(env.store, env.clock, message.clone())?;
            out.push(RoomOut::Deliver(message.clone()));
            for link in hub.links.values_mut() {
                if link.access == Access::Member {
                    enqueue(link, message.clone());
                }
            }
            Ok(())
        })
    }

    /// Deletes a permanent message for everyone: one of this member's, or any
    /// as the owner or a moderator. The others take it by catch-up.
    pub fn delete<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: MessageKey,
    ) -> Result<Outs, RoomError> {
        self.ensure_in()?;
        self.call(env, |hub, env, out| {
            let me = hub.me();
            let staff = matches!(hub.state().role(&me), Some(Role::Owner | Role::Moderator));
            let log = PermanentLog::new(env.store);
            let Some(StoredEntry::Message { message, .. }) = log.get(&hub.room.id, &key)? else {
                return Err(RoomError::CannotDelete);
            };
            if key.author != me && !staff {
                return Err(RoomError::CannotDelete);
            }
            let deletion = SignedDeletion::sign(env.me, hub.room.id, key, env.clock.wall());
            log.delete_dated(&deletion, message.message.sent_at, &Quota::NONE)?;
            out.push(RoomOut::Deleted(key));
            let linked: Vec<_> = hub.members_linked();
            for key in linked {
                hub.send_digest(env, &key, out)?;
            }
            Ok(())
        })
    }

    /// Asks to leave. Another member commits it; asked again after each commit
    /// that does not, until then. The owner hands the room over first, to the
    /// moderator named earliest, or to nobody when there is none.
    pub fn leave<C: Clock + Clone>(&mut self, env: &mut Env<'_, C>) -> Result<Outs, RoomError> {
        if !self.active() {
            return Err(RoomError::NotMember);
        }
        let me = self.me();
        if self.state().role(&me) != Some(Role::Owner) {
            self.state()
                .apply(me, &RoomOp::Leave(me))
                .map_err(|e| MlsError::Refused(Refusal::Op(e)))?;
        }
        self.call(env, |hub, env, out| {
            hub.room.status = RoomStatus::Leaving;
            hub.dirty = true;
            hub.ask_to_leave(env, out)
        })
    }

    fn me(&self) -> PublicIdentity {
        self.room.group.me()
    }

    fn state(&self) -> &RoomState {
        self.room.group.state()
    }

    /// Whether the room takes messages at `now`: always for its owner and
    /// moderators, who are online themselves; for the others, as
    /// [`rooms::is_open`] says from the presences taken.
    pub fn is_open(&self, now: Timestamp) -> bool {
        let state = self.state();
        if self.is_staff(&self.me()) {
            return true;
        }
        let last = self
            .presences
            .iter()
            .filter(|(who, _)| self.is_staff(who))
            // Dated ahead by a clock that runs fast: counted from now.
            .map(|(_, heard)| heard.presence.presence.at.min(now))
            .chain(self.required_at)
            .max();
        rooms::is_open(state, kind(state), last, now)
    }

    /// Until when this member is muted here, if it is at `now`.
    pub fn muted_until(&self, now: Timestamp) -> Option<Timestamp> {
        if !self.active() {
            return None;
        }
        rooms::muted_until(self.state(), &self.me(), now)
    }

    fn is_staff(&self, who: &PublicIdentity) -> bool {
        matches!(self.state().role(who), Some(Role::Owner | Role::Moderator))
    }

    /// The longest an ephemeral message lives here, whatever its author chose.
    pub fn max_lifetime(&self) -> Lifetime {
        self.state().settings.max_lifetime
    }

    /// In the room, and not only until a departure is committed.
    fn active(&self) -> bool {
        self.room.group.is_member()
            && matches!(self.room.status, RoomStatus::Active | RoomStatus::Leaving)
    }

    fn ensure_in(&self) -> Result<(), RoomError> {
        if self.active() && self.room.status == RoomStatus::Active {
            Ok(())
        } else {
            Err(RoomError::NotMember)
        }
    }

    /// Runs `f`, sends what is waiting, and saves the room before anything is
    /// returned.
    fn call<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, C>, &mut Outs) -> Result<(), RoomError>,
    ) -> Result<Outs, RoomError> {
        if self.broken {
            return Err(RoomError::Broken);
        }
        self.start(env);
        let max = self.max_lifetime();
        let mut out = Vec::new();
        let done = f(self, env, &mut out).and_then(|()| self.flush(env, &mut out));
        // A lowered limit ends the messages held sooner; a raised one never
        // lengthens them.
        if self.max_lifetime() < max {
            env.ephemeral.shorten(&self.room.id, self.max_lifetime());
        }
        // Saved even after an error: nothing is returned then, but the group
        // may have moved.
        let saved = self.save(env);
        self.broken = saved.is_err();
        done.and(saved)?;
        let reach = self.reach_now(env.clock.wall());
        if reach != self.reach {
            self.reach = reach;
            out.push(RoomOut::AccessChanged);
        }
        let open = self.is_open(env.clock.wall());
        if self.active() && open != self.open {
            out.push(RoomOut::OpenChanged(open));
        }
        self.open = open;
        Ok(out)
    }

    /// Once: the commit left pending by the last run goes back into the window,
    /// the last change of branch still counts, and the messages held follow the
    /// room's longest lifetime (lowered while it was not open here: left and
    /// joined again, for one).
    fn start<C: Clock + Clone>(&mut self, env: &mut Env<'_, C>) {
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        let (now, wall) = (env.clock.mono(), env.clock.wall());
        self.epoch_since = now;
        self.reach = self.reach_now(wall);
        self.open = self.is_open(wall);
        // Never lengthened: safe whatever was held.
        env.ephemeral.shorten(&self.room.id, self.max_lifetime());
        // The last return, before the restart, counts. A clock set back since
        // waits the whole period.
        if let Some(at) = self.room.switched_at {
            let ago = Duration::from_millis(wall.0.saturating_sub(at.0));
            let left = if wall < at {
                SWITCH_PERIOD
            } else {
                SWITCH_PERIOD.saturating_sub(ago)
            };
            self.switch_from = now + left;
        }
        let me = self.me();
        if let Some(pending) = self.room.pending() {
            // An Add is made again if it loses; what any other change was is
            // not known any more, and it is not.
            let kind = if let Some(add) = &pending.add {
                self.own = Some((add.op.clone(), Some(add.key_package.clone())));
                OwnKind::Change(Box::new(add.op.clone()))
            } else if pending.cert.names_state(self.state()) {
                OwnKind::Renewal
            } else {
                OwnKind::Change(Box::new(RoomOp::Abandon))
            };
            let candidate = candidate(&pending.cert, me, Some(kind));
            // Of the epoch of the group, checked when the room was loaded.
            let _ = self.epochs.on_commit(candidate, now);
        }
    }

    fn save<C: Clock + Clone>(&mut self, env: &Env<'_, C>) -> Result<(), RoomError> {
        if !self.dirty {
            return Ok(());
        }
        let (room, now) = (&mut self.room, env.clock.wall());
        env.store.update(|txn| RoomBook::save(txn, room, now))?;
        self.dirty = false;
        Ok(())
    }

    fn reach_now(&self, now: Timestamp) -> Reach {
        if !self.active() {
            return Reach::default();
        }
        let mut callers: Vec<_> = self
            .room
            .authorized(now)
            .keys()
            .iter()
            .map(|k| k.to_bytes())
            .collect();
        callers.sort_unstable();
        let mut called: Vec<_> = self
            .room
            .client_keys()
            .iter()
            .map(|(address, _)| address.to_bytes())
            .collect();
        called.sort_unstable();
        (callers, called)
    }

    fn hang_up(&mut self, key: &[u8; 32], reason: CloseReason, out: &mut Outs) {
        if let Some(link) = self.links.remove(key) {
            out.push(RoomOut::Hangup {
                to: link.peer,
                reason,
            });
        }
    }

    fn done(&mut self, key: &[u8; 32], step: Step, out: &mut Outs) -> Result<(), RoomError> {
        match step {
            Ok(()) => Ok(()),
            Err(Stop::Hangup(reason)) => {
                self.hang_up(key, reason, out);
                Ok(())
            }
            Err(Stop::Failed(e)) => Err(e),
        }
    }

    /// To every member linked, but `except`.
    fn broadcast(&self, body: &RoomBody, except: &[[u8; 32]], out: &mut Outs) {
        for (key, link) in &self.links {
            if link.access == Access::Member && !except.contains(key) {
                out.push(send(link.peer, body.clone()));
            }
        }
    }

    fn frame<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: [u8; 32],
        body: RoomBody,
        out: &mut Outs,
    ) -> Step {
        let now = env.clock.mono();
        let wall = env.clock.wall();
        let Some(peer) = self.links.get(&key).map(|l| l.peer) else {
            return Ok(());
        };
        let granted = self.access(&peer, wall);
        let Some(link) = self.links.get_mut(&key) else {
            return Ok(());
        };
        link.access = granted;
        if granted == Access::Refused {
            return Err(Stop::Hangup(CloseReason::Refused));
        }
        let answer = link.awaits(&body) || link.catch.awaits(&body);
        if !answer && !link.frames.hit(now, ROOM_FRAME_LIMIT) {
            return Err(Stop::Hangup(CloseReason::RateLimited));
        }
        let asks = matches!(
            body,
            RoomBody::CertsWanted { .. }
                | RoomBody::CommitsWanted { .. }
                | RoomBody::GroupInfoWanted
                | RoomBody::KeysWanted(_)
                | RoomBody::ItemsWanted(_)
        );
        if asks && !link.asks.hit(now, ASK_LIMIT) {
            return Err(Stop::Hangup(CloseReason::RateLimited));
        }
        match body {
            RoomBody::Ping => out.push(send(peer, RoomBody::Pong)),
            RoomBody::Close => return Err(Stop::Hangup(CloseReason::Peer)),
            RoomBody::Busy => {
                out.push(RoomOut::Busy { who: peer });
                return Err(Stop::Hangup(CloseReason::Peer));
            }
            RoomBody::CertsWanted { from } => self.serve_certs(&key, from, out),
            RoomBody::CommitsWanted { from } => self.serve_commits(env, &key, from, out)?,
            // Nothing else is taken from someone who is out.
            _ if granted != Access::Member => {}
            RoomBody::Head { epoch, hash } => {
                self.on_head(&key, epoch, hash, now, out);
                if !self.active() {
                    self.review(env, out)?;
                }
            }
            RoomBody::Certs(certs) => {
                self.on_certs(&key, certs, now, out)?;
                if !self.active() {
                    self.review(env, out)?;
                }
            }
            RoomBody::States(states) => self.on_states(env, &key, states, out)?,
            RoomBody::Commit { cert, bytes } => self.on_commit(env, &key, cert, bytes, out)?,
            RoomBody::Ack { epoch, hash } => self.on_ack(&key, epoch, hash, now, out),
            RoomBody::Leave { proposal, note } => self.on_leave(env, &key, proposal, note)?,
            RoomBody::GroupInfoWanted => self.send_group_info(env, &key, out)?,
            RoomBody::GroupInfo(info) => self.on_group_info(env, &key, &info, out)?,
            RoomBody::Live { key: named, bytes } => self.on_live(env, &key, named, bytes, out)?,
            RoomBody::Stored(keys) => self.on_stored(env, &keys, out)?,
            RoomBody::Digest(digest) => self.on_digest(env, &key, digest, out)?,
            RoomBody::KeysWanted(buckets) => self.serve_keys(env, &key, &buckets, out)?,
            RoomBody::Keys(entries) => self.on_keys(env, &key, entries, out)?,
            RoomBody::ItemsWanted(keys) => self.serve_items(env, &key, &keys, out)?,
            RoomBody::Items(items) => self.on_items(env, &key, items, out)?,
            RoomBody::Pong => {}
            RoomBody::Presence(presence) => self.on_presence(env, &key, presence, out)?,
            // Put together by the link, never seen here.
            RoomBody::Part { .. } => return Err(BAD),
        }
        Ok(())
    }

    // Heads and comparison.

    /// The hash the commit of `epoch` builds on, if the chain knows it.
    fn head_at(&self, epoch: u64) -> Option<[u8; 32]> {
        if epoch == self.room.chain.next_epoch() {
            Some(self.room.chain.head())
        } else {
            self.room.chain.at(epoch).map(|c| c.parent)
        }
    }

    fn chain_start(&self) -> u64 {
        self.room
            .chain
            .since(0)
            .first()
            .map_or(self.room.chain.next_epoch(), |c| c.epoch)
    }

    /// The head `key` may know: to someone out, no further than what says so.
    fn head_for(&self, access: Access) -> Option<(u64, [u8; 32])> {
        match access {
            Access::Departed { epoch } => self
                .room
                .chain
                .at(epoch)
                .map(|c| (epoch.saturating_add(1), c.hash)),
            _ => Some((self.room.chain.next_epoch(), self.room.chain.head())),
        }
    }

    fn send_head(&mut self, key: &[u8; 32], now: Duration, out: &mut Outs) {
        let Some(access) = self.links.get(key).map(|l| l.access) else {
            return;
        };
        let Some((epoch, hash)) = self.head_for(access) else {
            return;
        };
        if let Some(link) = self.links.get_mut(key) {
            link.head_sent = Some((epoch, hash));
            link.head_at = now;
            out.push(send(link.peer, RoomBody::Head { epoch, hash }));
        }
    }

    /// Tells the members linked who were told another head.
    fn tell_heads(&mut self, except: &[u8; 32], now: Duration, out: &mut Outs) {
        let head = (self.room.chain.next_epoch(), self.room.chain.head());
        let behind: Vec<_> = self
            .links
            .iter()
            .filter(|(key, l)| {
                *key != except && l.access == Access::Member && l.head_sent != Some(head)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in behind {
            self.send_head(&key, now, out);
        }
    }

    fn ask_certs(&mut self, key: &[u8; 32], from: u64, now: Duration, out: &mut Outs) {
        if let Some(link) = self.links.get_mut(key)
            && link.asked.is_none()
        {
            link.asked = Some((now, Asked::Certs { from }));
            out.push(send(link.peer, RoomBody::CertsWanted { from }));
        }
    }

    fn on_head(
        &mut self,
        key: &[u8; 32],
        epoch: u64,
        hash: [u8; 32],
        now: Duration,
        out: &mut Outs,
    ) {
        let (next, head) = (self.room.chain.next_epoch(), self.room.chain.head());
        let Some(link) = self.links.get_mut(key) else {
            return;
        };
        // A head ends a batch of commits.
        let caught_up = matches!(link.asked, Some((_, Asked::Commits { .. })));
        let instead = match link.asked.take() {
            Some((_, Asked::Commits { instead, .. })) => instead,
            other => {
                link.asked = other;
                None
            }
        };
        // No commit came with them: they may still say this member is out.
        if let Some((certs, states)) = instead
            && self.learn_removal(&certs, &states, out)
        {
            return;
        }
        if let Some(last) = epoch.checked_sub(1) {
            self.confirm(last, hash);
        }
        let Some(link) = self.links.get_mut(key) else {
            return;
        };
        if (epoch, hash) == (next, head) {
            link.again = None;
            link.wants_branch = false;
            if caught_up {
                self.tell_heads(key, now, out);
            }
            return;
        }
        if epoch < next && self.head_at(epoch) == Some(hash) {
            // Behind on this chain: shown this head, it asks.
            if self
                .links
                .get(key)
                .is_some_and(|l| l.head_sent != Some((next, head)))
            {
                self.send_head(key, now, out);
            }
            return;
        }
        // A commit of the window leads there: the window is enough.
        let about_to = epoch == next.saturating_add(1)
            && (self.room.pending().is_some_and(|p| p.cert.hash == hash)
                || self.held.iter().any(|h| h.cert.hash == hash));
        if about_to {
            return;
        }
        let from = if epoch > next {
            next
        } else {
            epoch.saturating_sub(LOOK_BACK)
        };
        self.ask_certs(key, from, now, out);
    }

    fn on_certs(
        &mut self,
        key: &[u8; 32],
        certs: Vec<CommitCert>,
        now: Duration,
        out: &mut Outs,
    ) -> Step {
        let waits = self.any_outranked(&certs);
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        let Some((since, asked)) = link.asked.take() else {
            return Ok(());
        };
        let from = match asked {
            Asked::Certs { from } => from,
            // Sent when the commits are not kept any more.
            Asked::Commits {
                certs: expected, ..
            } => {
                let instead = Some((certs, Vec::new()));
                let asked = Asked::Commits {
                    certs: expected,
                    instead,
                };
                link.asked = Some((since, asked));
                return Ok(());
            }
            branch @ Asked::Branch { .. } => {
                link.asked = Some((since, branch));
                return Ok(());
            }
        };
        match compare(&self.room.chain, &certs) {
            Verdict::Same | Verdict::IAmAhead { .. } => {
                link.again = None;
                link.wants_branch = false;
            }
            Verdict::Invalid => return Err(BAD),
            Verdict::Unrelated => {
                let start = self.chain_start();
                if from > start {
                    let further = from.saturating_sub(LOOK_FURTHER).max(start);
                    self.ask_certs(key, further, now, out);
                }
            }
            // They compare and come back.
            Verdict::KeepMine { .. } => self.send_head(key, now, out),
            Verdict::TheyAreAhead { from: at } if at != from => self.ask_certs(key, at, now, out),
            Verdict::TakeTheirs { fork } if fork != from => self.ask_certs(key, fork, now, out),
            Verdict::TheyAreAhead { .. } if waits => self.wait_for_window(key, now),
            Verdict::TheyAreAhead { .. } if !link.wants_branch => {
                let asked = Asked::Commits {
                    certs: certs.into(),
                    instead: None,
                };
                link.asked = Some((now, asked));
                out.push(send(link.peer, RoomBody::CommitsWanted { from }));
            }
            // Come in on the branch left, there is nothing to come back to.
            Verdict::TakeTheirs { .. } if self.learn_lost(&certs, out) => {}
            Verdict::TheyAreAhead { .. } | Verdict::TakeTheirs { .. } => {
                self.ask_branch(key, from, certs, now, out);
            }
        }
        Ok(())
    }

    fn may_switch(&self, now: Duration) -> bool {
        now >= self.switch_from
    }

    /// The states follow the certs already; the group info is asked for only if
    /// this member may change branch now.
    fn ask_branch(
        &mut self,
        key: &[u8; 32],
        from: u64,
        certs: Vec<CommitCert>,
        now: Duration,
        out: &mut Outs,
    ) {
        let may = self.may_switch(now);
        let Some(link) = self.links.get_mut(key) else {
            return;
        };
        let states = Vec::new();
        link.asked = Some((now, Asked::Branch { certs, states }));
        if may {
            out.push(send(link.peer, RoomBody::GroupInfoWanted));
        } else {
            link.again = Some((from, now));
        }
    }

    fn on_states<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        mut more: Vec<RoomState>,
        out: &mut Outs,
    ) -> Step {
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        let (states, asked_branch) = match &mut link.asked {
            Some((_, Asked::Branch { states, .. })) => (states, true),
            Some((
                _,
                Asked::Commits {
                    instead: Some((_, states)),
                    ..
                },
            )) => (states, false),
            _ => return Ok(()),
        };
        if states.len() + more.len() > MAX_STATES {
            return Err(BAD);
        }
        states.append(&mut more);
        if !asked_branch {
            return Ok(());
        }
        let Some((since, Asked::Branch { certs, states })) = link.asked.take() else {
            return Ok(());
        };
        if self.learn_removal(&certs, &states, out) {
            self.review(env, out)?;
        } else if let Some(link) = self.links.get_mut(key) {
            link.asked = Some((since, Asked::Branch { certs, states }));
        }
        Ok(())
    }

    /// Whether the branch those show wins and has this member out: there is
    /// then no coming back to wait for.
    fn learn_removal(
        &mut self,
        certs: &[CommitCert],
        states: &[RoomState],
        out: &mut Outs,
    ) -> bool {
        let me = self.me();
        let Ok(winner) = self.room.chain.check_winner(certs, states) else {
            return self.learn_lost(certs, out);
        };
        if winner.state().role(&me).is_some() {
            return false;
        }
        let by = states
            .iter()
            .find(|s| s.role(&me).is_none())
            .and_then(|s| s.last.as_ref())
            .map(|record| record.author);
        let banned = winner.state().bans.iter().any(|b| b.who == me);
        self.room.status = RoomStatus::Removed { by, banned };
        self.dirty = true;
        out.push(RoomOut::MeRemoved { by, banned });
        true
    }

    /// Whether `certs` win over the branch this member came in on, after its
    /// state at their fork: it knows no state there, so it came in after the
    /// fork, on the branch left. The certs are checked by [`compare`]:
    /// signatures, links, and the ranks of the fork's authority.
    fn learn_lost(&mut self, certs: &[CommitCert], out: &mut Outs) -> bool {
        let Verdict::TakeTheirs { fork } = compare(&self.room.chain, certs) else {
            return false;
        };
        let knew_fork = self
            .room
            .chain
            .states()
            .iter()
            .any(|(epoch, _)| *epoch <= fork);
        if knew_fork {
            return false;
        }
        self.room.status = RoomStatus::Lost;
        self.dirty = true;
        out.push(RoomOut::Lost);
        true
    }

    fn on_ack(
        &mut self,
        key: &[u8; 32],
        epoch: u64,
        hash: [u8; 32],
        now: Duration,
        out: &mut Outs,
    ) {
        let Some(peer) = self.links.get(key).map(|l| l.peer) else {
            return;
        };
        self.epochs.on_ack(peer, epoch, hash);
        self.confirm(epoch, hash);
        let next = self.room.chain.next_epoch();
        // Another commit than the one merged here: the two have parted.
        if self.room.chain.at(epoch).is_some_and(|c| c.hash != hash) {
            self.ask_certs(key, epoch, now, out);
        } else if epoch >= next && self.held.is_empty() && self.room.pending().is_none() {
            // Merged there, and nothing on its way here.
            self.ask_certs(key, next, now, out);
        }
    }

    /// Another member has the commit `hash` of `epoch`.
    fn confirm(&mut self, epoch: u64, hash: [u8; 32]) {
        let has_return = self.unconfirmed.is_some_and(|back| epoch >= back)
            && self.room.chain.at(epoch).is_some_and(|c| c.hash == hash);
        if has_return {
            self.unconfirmed = None;
        }
    }

    // Answering the others.

    /// The first epoch `key` is told nothing of.
    fn limit_for(&self, access: Access) -> u64 {
        let next = self.room.chain.next_epoch();
        match access {
            Access::Departed { epoch } => epoch.saturating_add(1).min(next),
            _ => next,
        }
    }

    fn serve_certs(&mut self, key: &[u8; 32], from: u64, out: &mut Outs) {
        let Some((peer, access)) = self.links.get(key).map(|l| (l.peer, l.access)) else {
            return;
        };
        let upto = self.limit_for(access);
        let certs = self
            .room
            .chain
            .since(from)
            .iter()
            .take_while(|c| c.epoch < upto)
            .take(MAX_CERTS)
            .cloned()
            .collect();
        out.push(send(peer, RoomBody::Certs(certs)));
        let (mut batch, mut size) = (Vec::new(), 0);
        // Nothing of the topics and members from before it was in the room.
        let mut before = false;
        for (epoch, state) in self.room.chain.states() {
            // Those it is in, and the one that takes it out.
            let now_in = state.role(&peer).is_some();
            let shown = now_in || before;
            before = now_in;
            if !shown || *epoch <= from || *epoch > upto {
                continue;
            }
            let len = state.encode().len();
            if !batch.is_empty() && (size + len > STATES_BYTES || batch.len() >= MAX_STATES) {
                out.push(send(peer, RoomBody::States(std::mem::take(&mut batch))));
                size = 0;
            }
            batch.push(state.clone());
            size += len;
        }
        if !batch.is_empty() {
            out.push(send(peer, RoomBody::States(batch)));
        }
    }

    fn serve_commits<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        key: &[u8; 32],
        from: u64,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let Some((peer, access)) = self.links.get(key).map(|l| (l.peer, l.access)) else {
            return Ok(());
        };
        let upto = self.limit_for(access);
        if from >= upto {
            return Ok(());
        }
        let id = self.room.id;
        let mut sent = 0;
        for epoch in from..upto.min(from.saturating_add(CATCH_UP_BATCH)) {
            let Some(cert) = self.room.chain.at(epoch) else {
                break;
            };
            let Some(bytes) = RoomBook::commit_bytes(env.store, &id, epoch)? else {
                break;
            };
            if let Some(note) = cert.leave
                && let Some(proposal) = RoomBook::departure_bytes(env.store, &id, epoch)?
            {
                let proposal = proposal.to_vec();
                out.push(send(peer, RoomBody::Leave { proposal, note }));
            }
            out.push(send(
                peer,
                RoomBody::Commit {
                    cert: cert.clone(),
                    bytes: bytes.to_vec(),
                },
            ));
            sent += 1;
        }
        let now = env.clock.mono();
        if sent > 0 {
            self.send_head(key, now, out);
        } else if from >= self.chain_start() {
            // Not kept any more: a member comes back by the branch itself, one
            // who is out learns it from the states.
            self.serve_certs(key, from, out);
            if access == Access::Member {
                self.send_group_info(env, key, out)?;
            } else {
                self.send_head(key, now, out);
            }
        }
        Ok(())
    }

    fn send_group_info<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        key: &[u8; 32],
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        if let Some(link) = self.links.get(key)
            && link.access == Access::Member
        {
            let info = self.room.group.group_info(env.me)?;
            out.push(send(link.peer, RoomBody::GroupInfo(info)));
        }
        Ok(())
    }

    /// The commits of this epoch this member holds, for a member just linked.
    fn send_candidates(&self, key: &[u8; 32], out: &mut Outs) {
        let Some(peer) = self.links.get(key).map(|l| l.peer) else {
            return;
        };
        if let Some(pending) = self.room.pending() {
            if let (Some(note), Some(proposal)) = (pending.cert.leave, &pending.departure) {
                let proposal = proposal.clone();
                out.push(send(peer, RoomBody::Leave { proposal, note }));
            }
            out.push(send(
                peer,
                RoomBody::Commit {
                    cert: pending.cert.clone(),
                    bytes: pending.bytes.clone(),
                },
            ));
        }
        for held in &self.held {
            if let Some(body) = self.departure_of(&held.commit) {
                out.push(send(peer, body));
            }
            out.push(send(
                peer,
                RoomBody::Commit {
                    cert: held.cert.clone(),
                    bytes: held.bytes.clone(),
                },
            ));
        }
    }

    // Commits.

    /// The departure `commit` makes, as it was asked: it goes before the commit.
    fn departure_of(&self, commit: &IncomingRoomCommit) -> Option<RoomBody> {
        let Some(OpRecord {
            author,
            op: RoomOp::Leave(_),
        }) = &commit.change
        else {
            return None;
        };
        let departure = self.departures.get(author)?;
        Some(RoomBody::Leave {
            proposal: departure.proposal.clone(),
            note: departure.note,
        })
    }

    fn on_commit<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        cert: CommitCert,
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        if cert.room != self.room.id || cert.verify().is_err() {
            return Err(BAD);
        }
        let epoch = self.room.group.epoch();
        if let Some(link) = self.links.get_mut(key)
            && let Some((since, Asked::Commits { certs, .. })) = &mut link.asked
        {
            // Merged meanwhile, by another link.
            while certs.front().is_some_and(|c| c.epoch < epoch) {
                certs.pop_front();
            }
            if certs.front() == Some(&cert) {
                certs.pop_front();
                *since = env.clock.mono();
                return self.settled(env, key, cert, bytes, out);
            }
        }
        self.live_commit(env, key, cert, bytes, out)
    }

    /// A commit asked for, that the sender merged: applied at once, with no
    /// window.
    fn settled<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        cert: CommitCert,
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        if cert.epoch != self.room.group.epoch() || cert.parent != self.room.chain.head() {
            return Ok(());
        }
        if self
            .room
            .pending()
            .is_some_and(|p| p.cert.hash == cert.hash)
        {
            self.merge(env, Merging::Own, out)?;
            return Ok(());
        }
        // Opened for the window: it cannot be opened twice.
        if let Some(i) = self.held.iter().position(|h| h.cert.hash == cert.hash) {
            self.merge(env, Merging::Held(i), out)?;
            return Ok(());
        }
        let now = env.clock.mono();
        if self.outranked(&cert) {
            self.wait_for_window(key, now);
            return Ok(());
        }
        // An own commit dropped, that the others kept, cannot be opened here.
        if cert.committer == self.me() {
            self.come_back_instead(key, now, out);
            return Ok(());
        }
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != cert.hash {
            return Err(BAD);
        }
        match self.read_commit(&cert, &bytes) {
            Read::Fits(commit) => {
                self.held.push(Held {
                    cert,
                    bytes,
                    commit: *commit,
                });
                let last = self.held.len() - 1;
                self.merge(env, Merging::Held(last), out)?;
                Ok(())
            }
            Read::Misfit => Err(BAD),
            Read::Unreadable(e) if ours(&e) => Err(e.into()),
            // Read before a restart, or its departure never came.
            Read::Unreadable(_) => {
                self.come_back_instead(key, now, out);
                Ok(())
            }
        }
    }

    /// Opens the commit `bytes` of this epoch, once: that uses up its key.
    fn read_commit(&mut self, cert: &CommitCert, bytes: &[u8]) -> Read {
        let commit = match self.opened.remove(&cert.hash) {
            Some(commit) => commit,
            None => {
                if frame_kind(bytes) != Some(FrameKind::Commit) {
                    return Read::Misfit;
                }
                self.dirty = true;
                match self.room.group.open(bytes) {
                    Ok(RoomOpened::Commit(commit)) => *commit,
                    Ok(_) => return Read::Misfit,
                    Err(e) => return Read::Unreadable(e),
                }
            }
        };
        if commit.check_cert(cert, &self.room.chain.head()).is_ok() {
            return Read::Fits(Box::new(commit));
        }
        if self.opened.len() < MAX_HELD {
            self.opened.insert(cert.hash, commit);
        }
        Read::Misfit
    }

    /// Whether the window holds a commit that ranks above `cert`: one claimed
    /// as merged does not go past it. An own renewal does not count: unless
    /// acked it is given up, and another is made.
    fn outranked(&self, cert: &CommitCert) -> bool {
        if cert.epoch != self.room.group.epoch() {
            return false;
        }
        let pending = self.room.pending().map(|p| &p.cert);
        let held = self.held.iter().map(|h| &h.cert);
        held.chain(pending.filter(|c| !c.names_state(self.state())))
            .any(|c| (c.rank, c.hash) < (cert.rank, cert.hash))
    }

    /// The same for the commit of this epoch among `certs`.
    fn any_outranked(&self, certs: &[CommitCert]) -> bool {
        certs.iter().any(|c| self.outranked(c))
    }

    /// Compare with `key` again once the window is over.
    fn wait_for_window(&mut self, key: &[u8; 32], now: Duration) {
        if let Some(link) = self.links.get_mut(key) {
            link.asked = None;
            link.later = Some(now + ROOM_WINDOW + Duration::from_secs(1));
        }
    }

    /// The commits cannot be followed one by one: compare again, to come back.
    fn come_back_instead(&mut self, key: &[u8; 32], now: Duration, out: &mut Outs) {
        if let Some(link) = self.links.get_mut(key) {
            link.asked = None;
            link.wants_branch = true;
        }
        let next = self.room.chain.next_epoch();
        self.ask_certs(key, next, now, out);
    }

    /// A commit as it is made: it waits out the window.
    fn live_commit<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        cert: CommitCert,
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        let now = env.clock.mono();
        let known = self.dropped.contains(&cert.hash)
            || self.held.iter().any(|h| h.cert.hash == cert.hash)
            || self
                .room
                .pending()
                .is_some_and(|p| p.cert.hash == cert.hash);
        if known {
            return Ok(());
        }
        let epoch = self.room.group.epoch();
        if cert.epoch < epoch {
            // A rival of a commit merged here.
            let merged = self.room.chain.at(cert.epoch);
            if merged.is_some_and(|c| c.hash != cert.hash) {
                self.ask_certs(key, cert.epoch, now, out);
            }
            return Ok(());
        }
        if cert.epoch > epoch {
            if self.early_commits.len() < MAX_EARLY_COMMITS {
                self.early_commits.push_back((*key, cert, bytes));
            }
            // No window of this epoch is going to lead there.
            if self.held.is_empty() && self.room.pending().is_none() {
                self.ask_certs(key, epoch, now, out);
            }
            return Ok(());
        }
        let head = self.room.chain.head();
        if cert.parent != head {
            self.ask_certs(key, epoch.saturating_sub(LOOK_BACK), now, out);
            return Ok(());
        }
        // Every commit of this epoch is made by one of its members.
        if self.state().role(&cert.committer).is_none()
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != cert.hash
        {
            return Err(BAD);
        }
        if self.held.len() >= MAX_HELD {
            return Ok(());
        }
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        let rate = link.commits.entry(cert.committer).or_default();
        if !rate.hit_over(now, COMMIT_LIMIT, COMMIT_PERIOD) {
            return Err(Stop::Hangup(CloseReason::RateLimited));
        }
        match self.read_commit(&cert, &bytes) {
            Read::Fits(commit) => {
                let author = commit.committer;
                // One candidate per author and epoch: the first.
                let first =
                    author != self.me() && !self.held.iter().any(|h| h.commit.committer == author);
                if first {
                    let candidate = candidate(&cert, author, None);
                    // Of the epoch of the group: just checked.
                    let _ = self.epochs.on_commit(candidate, now);
                    let except = [*key, author.to_bytes()];
                    if let Some(body) = self.departure_of(&commit) {
                        self.broadcast(&body, &except, out);
                    }
                    let body = RoomBody::Commit {
                        cert: cert.clone(),
                        bytes: bytes.clone(),
                    };
                    self.broadcast(&body, &except, out);
                }
                self.held.push(Held {
                    cert,
                    bytes,
                    commit: *commit,
                });
                Ok(())
            }
            Read::Misfit => Err(BAD),
            Read::Unreadable(MlsError::WrongEpoch) => Ok(()),
            Read::Unreadable(e) if ours(&e) => Err(e.into()),
            // Read before a restart, or its departure never came.
            Read::Unreadable(_) => {
                self.come_back_instead(key, now, out);
                Ok(())
            }
        }
    }

    /// Certifies the commit just built, puts it in the window and sends it.
    fn stage_own<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        own: OwnRoomCommit,
        kind: OwnKind,
        departure: Option<(Vec<u8>, LeaveNote)>,
        out: &mut Outs,
    ) {
        let now = env.clock.mono();
        let bytes = own.bytes.clone();
        let cert = self.room.stage(env.me, own);
        if let Some((proposal, _)) = &departure {
            self.room.keep_own_departure(proposal.clone());
        }
        let candidate = candidate(&cert, env.me.public(), Some(kind));
        // Of the epoch of the group, which built it.
        let _ = self.epochs.on_commit(candidate, now);
        self.own_commits.hit_over(now, COMMIT_LIMIT, COMMIT_PERIOD);
        self.dirty = true;
        if let Some((proposal, note)) = departure {
            self.broadcast(&RoomBody::Leave { proposal, note }, &[], out);
        }
        self.broadcast(&RoomBody::Commit { cert, bytes }, &[], out);
    }

    fn too_fast(&mut self, now: Duration) -> bool {
        self.own_commits.count_over(now, COMMIT_PERIOD) >= COMMIT_LIMIT
    }

    fn commit_op<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        op: RoomOp,
        key_package: Option<Vec<u8>>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        if self.too_fast(env.clock.mono()) {
            return Err(RoomError::TooFast);
        }
        let built = self
            .room
            .group
            .commit_op(env.me, op.clone(), key_package.as_deref())?;
        let kind = OwnKind::Change(Box::new(op.clone()));
        self.stage_own(env, built, kind, None, out);
        // Kept with the commit: made again if it loses, even after a restart.
        if let (RoomOp::Add { .. }, Some(key_package)) = (&op, &key_package) {
            self.room.keep_add(PendingAdd {
                op: op.clone(),
                key_package: key_package.clone(),
            });
        }
        self.own = Some((op, key_package));
        Ok(())
    }

    fn commit_renewal<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        if self.too_fast(env.clock.mono()) {
            return Err(RoomError::TooFast);
        }
        let shown = self.own_card().map(|card| card.nick);
        let card = (self.nick.is_some() && self.nick != shown)
            .then(|| self.nick.clone().map(|nick| self.room.keys.card(nick)))
            .flatten();
        let built = self.room.group.renew(env.me, card)?;
        self.renew = false;
        self.renewed_at = Some(env.clock.mono());
        self.stage_own(env, built, OwnKind::Renewal, None, out);
        Ok(())
    }

    fn apply<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        actions: Vec<RoomAction>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        for action in actions {
            match action {
                RoomAction::Merge { hash } => {
                    if self.room.pending().is_some_and(|p| p.cert.hash == hash) {
                        self.merge(env, Merging::Own, out)?;
                    } else if let Some(i) = self.held.iter().position(|h| h.cert.hash == hash) {
                        self.merge(env, Merging::Held(i), out)?;
                    }
                }
                RoomAction::Ack { epoch, hash } => {
                    self.broadcast(&RoomBody::Ack { epoch, hash }, &[], out);
                }
                RoomAction::Retry(OwnKind::Renewal) => self.renew = true,
                RoomAction::Retry(OwnKind::Change(_)) => {
                    if let Some(own) = self.own.take() {
                        self.redo.push_front(own);
                        self.redo_at = env.clock.mono();
                    }
                }
                RoomAction::ClearOwn => {
                    if let Some(pending) = self.room.pending() {
                        self.dropped.insert(pending.cert.hash);
                    }
                    self.room.clear_own()?;
                    self.own = None;
                    self.dirty = true;
                }
            }
        }
        Ok(())
    }

    fn merge<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        which: Merging,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let wall = env.clock.wall();
        let before = self.state();
        let rev = before.rev;
        let required = before.settings.moderator_required;
        let members: HashSet<_> = before.members.iter().map(|m| m.who).collect();
        let (committer, change, welcome) = match which {
            Merging::Own => {
                let welcome = self.room.pending().and_then(|p| p.welcome.clone());
                self.room.merge_own(wall)?;
                self.own = None;
                let state = self.state();
                let change = state.last.clone().filter(|_| state.rev != rev);
                (self.me(), change, welcome)
            }
            Merging::Held(i) => {
                let held = self.held.swap_remove(i);
                if let Some(RoomBody::Leave { proposal, .. }) = self.departure_of(&held.commit) {
                    self.room.keep_departure(held.cert.epoch, proposal);
                }
                let committer = held.commit.committer;
                let change = held.commit.change.clone();
                self.room
                    .merge_incoming(held.commit, held.cert, held.bytes, wall)?;
                // The own commit of the epoch lost, from the window or not:
                // made again.
                if let Some(own) = self.own.take() {
                    self.redo.push_front(own);
                    self.redo_at = env.clock.mono();
                }
                (committer, change, None)
            }
        };
        self.dirty = true;
        self.new_epoch(env.clock.mono());
        if !required && self.state().settings.moderator_required {
            self.required_at = Some(wall);
        }
        let me = self.me();
        if !self.room.group.is_member() {
            let left = matches!(&change, Some(r) if r.op == RoomOp::Leave(me));
            self.room.status = if left {
                RoomStatus::Left
            } else {
                let by = Some(committer);
                let banned = self.state().bans.iter().any(|b| b.who == me);
                out.push(RoomOut::MeRemoved { by, banned });
                RoomStatus::Removed { by, banned }
            };
            out.push(RoomOut::Changed(change));
            return self.review(env, out);
        }
        out.push(RoomOut::Changed(change));
        if let Some(welcome) = welcome {
            let added = self
                .state()
                .members
                .iter()
                .filter(|m| !members.contains(&m.who));
            for member in added {
                out.push(RoomOut::Joined {
                    who: member.who,
                    info: self.room.chain.join_info(welcome.clone()),
                });
            }
        }
        self.review(env, out)
    }

    /// Forgets what belonged to the epoch left.
    fn new_epoch(&mut self, now: Duration) {
        self.epoch_since = now;
        self.epochs = RoomEpochs::new(self.room.group.epoch());
        self.held.clear();
        self.opened.clear();
        self.dropped.clear();
        self.departures.clear();
        self.sealed.clear();
    }

    /// After the members changed: the links of those who are out, what waits
    /// for those who are in, and the own departure asked again.
    fn review<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let (now, wall) = (env.clock.mono(), env.clock.wall());
        let links: Vec<_> = self
            .links
            .iter()
            .map(|(key, l)| (*key, l.peer, l.access))
            .collect();
        for (key, peer, was) in links {
            match self.access(&peer, wall) {
                Access::Refused => self.hang_up(&key, CloseReason::Refused, out),
                access @ Access::Departed { .. } => {
                    if let Some(link) = self.links.get_mut(&key) {
                        link.access = access;
                        link.queue.clear();
                        link.relay.clear();
                        link.asked = None;
                        link.again = None;
                    }
                    if was == Access::Member {
                        self.send_head(&key, now, out);
                    }
                }
                Access::Member => {
                    if let Some(link) = self.links.get_mut(&key) {
                        link.access = Access::Member;
                    }
                    self.queue_waiting(env, &key)?;
                }
            }
        }
        self.ask_to_leave(env, out)
    }

    /// The departure asked for this member, again in a new epoch; while it is
    /// the owner, the room handed over first.
    fn ask_to_leave<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let me = self.me();
        if self.room.status == RoomStatus::Leaving && self.state().role(&me) == Some(Role::Owner) {
            return self.hand_over(env, out);
        }
        let epoch = self.room.group.epoch();
        let asked = self.leaving.as_ref().is_some_and(|(e, _)| *e == epoch);
        let wanted = self.room.status == RoomStatus::Leaving
            && self.room.group.is_member()
            && self.room.pending().is_none();
        if !wanted || asked {
            return Ok(());
        }
        let request = self.room.group.propose_leave(env.me)?;
        self.dirty = true;
        self.broadcast(&leave_body(&request), &[], out);
        self.leaving = Some((epoch, request));
        Ok(())
    }

    /// The owner who leaves: `Transfer` to the moderator named earliest, else
    /// `Abandon`, once nothing else is under way.
    fn hand_over<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        if !self.idle() || self.too_fast(env.clock.mono()) {
            return Ok(());
        }
        let op = self
            .state()
            .successor()
            .map_or(RoomOp::Abandon, RoomOp::Transfer);
        self.commit_op(env, op, None, out)
    }

    fn on_leave<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        key: &[u8; 32],
        proposal: Vec<u8>,
        note: LeaveNote,
    ) -> Step {
        let Some(peer) = self.links.get(key).map(|l| l.peer) else {
            return Ok(());
        };
        // Opening it holds back every message until it is committed, so the
        // note comes first: of a member, for this epoch or the next.
        let epoch = self.room.group.epoch();
        let Some(who) = self.note_of(&note, epoch) else {
            // Of an epoch left behind: the leaver asks again.
            if self.note_of(&note, epoch.saturating_add(1)).is_some()
                && self.early_leaves.len() < MAX_EARLY_LEAVES
            {
                self.early_leaves.push_back((*key, proposal, note));
            }
            return Ok(());
        };
        if self.room.group.opened_departure(&proposal) != Some(who) {
            if frame_kind(&proposal) != Some(FrameKind::Departure) {
                return Err(BAD);
            }
            self.dirty = true;
            match self.room.group.open(&proposal) {
                Ok(RoomOpened::Leave { who: asked }) if asked == who => {}
                Ok(_) => return Err(BAD),
                Err(e) if ours(&e) => return Err(e.into()),
                Err(_) => return Ok(()),
            }
        }
        let linked: Vec<_> = self
            .links
            .values()
            .filter(|l| l.access == Access::Member && l.peer != who)
            .map(|l| l.peer)
            .collect();
        let due = env.clock.mono() + leave_delay(&self.me(), &linked);
        // Asked by the leaver itself: one of those it asked commits it.
        let direct = peer == who && self.room.status == RoomStatus::Active;
        let departure = self.departures.entry(who).or_insert(Departure {
            proposal,
            note,
            due: None,
        });
        if direct && departure.due.is_none() {
            departure.due = Some(due);
        }
        Ok(())
    }

    /// The member whose departure `note` asks, in `epoch`.
    fn note_of(&self, note: &LeaveNote, epoch: u64) -> Option<PublicIdentity> {
        let room = self.room.id;
        self.state()
            .members
            .iter()
            .map(|m| m.who)
            .find(|who| note.verify(who, room, epoch))
    }

    /// Commits a departure whose turn has come.
    fn commit_departure<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let now = env.clock.mono();
        if self.room.pending().is_some() || self.too_fast(now) {
            return Ok(());
        }
        let due = self
            .departures
            .iter()
            .find_map(|(who, d)| (d.due.is_some_and(|due| due <= now)).then_some(*who));
        let Some(who) = due else {
            return Ok(());
        };
        // Already in the window: another member was quicker.
        let taken = self
            .held
            .iter()
            .any(|h| matches!(&h.commit.change, Some(r) if r.op == RoomOp::Leave(who)));
        let Some(departure) = self.departures.get_mut(&who) else {
            return Ok(());
        };
        departure.due = None;
        if taken || self.room.group.state().role(&who).is_none() {
            return Ok(());
        }
        let request = LeaveRequest {
            proposal: departure.proposal.clone(),
            note: departure.note,
        };
        match self.room.group.commit_leave(env.me, &request) {
            Ok(built) => {
                let kind = OwnKind::Change(Box::new(RoomOp::Leave(who)));
                let departure = Some((request.proposal, request.note));
                self.stage_own(env, built, kind, departure, out);
                Ok(())
            }
            Err(e) if ours(&e) => Err(e.into()),
            // Not a departure this member can commit: the leaver asks again.
            Err(_) => Ok(()),
        }
    }

    // Coming back.

    fn on_group_info<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        info: &[u8],
        out: &mut Outs,
    ) -> Step {
        let now = env.clock.mono();
        let may = self.may_switch(now);
        let me = self.me();
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        let (certs, states) = match link.asked.take() {
            Some((_, Asked::Branch { certs, states })) => (certs, states),
            Some((
                _,
                Asked::Commits {
                    instead: Some(instead),
                    ..
                },
            )) => instead,
            other => {
                link.asked = other;
                return Ok(());
            }
        };
        if !may {
            return Ok(());
        }
        if self.any_outranked(&certs) {
            self.wait_for_window(key, now);
            return Ok(());
        }
        // A branch this member cannot check: it stays apart, and takes nothing.
        let Ok(winner) = self.room.chain.check_winner(&certs, &states) else {
            return Ok(());
        };
        let cards = self.room.group.cards();
        let Some((_, card)) = cards.into_iter().find(|(who, _)| *who == me) else {
            return Ok(());
        };
        // Those it added there need a new KeyPackage: they are told apart.
        let mut lost: Vec<(PublicIdentity, bool)> = Vec::new();
        for record in self
            .room
            .chain
            .changes(winner.fork())
            .into_iter()
            .filter_map(|s| s.last)
        {
            if let RoomOp::Add { who, by_phrase, .. } = record.op
                && record.author == me
                && winner.state().role(&who).is_none()
                && !lost.iter().any(|(w, _)| *w == who)
            {
                lost.push((who, by_phrase));
            }
        }
        // What this member changed on the branch left is made again.
        let mut again: VecDeque<_> = self
            .room
            .chain
            .changes(winner.fork())
            .into_iter()
            .filter_map(|s| s.last)
            .filter(|r| r.author == me)
            .filter(|r| !matches!(r.op, RoomOp::Add { .. } | RoomOp::Leave(_)))
            .map(|r| (r.op, None))
            .collect();
        let joined = RoomGroup::rejoin(env.me, card, info, &winner);
        let (group, own) = match joined {
            Ok(joined) => joined,
            Err(e @ MlsError::Store(_)) => return Err(e.into()),
            // The branch moved on since: compared again in a while.
            Err(_) => {
                if let Some(link) = self.links.get_mut(key) {
                    link.again = Some((winner.fork(), now + ASK_TIMEOUT));
                }
                return Ok(());
            }
        };
        let bytes = own.bytes.clone();
        let cert = self
            .room
            .take_branch(env.me, group, &winner, own, env.clock.wall())?;
        self.dirty = true;
        self.switch_from = now + SWITCH_PERIOD;
        self.unconfirmed = Some(cert.epoch);
        self.new_epoch(now);
        again.extend(self.own.take());
        again.extend(self.redo.drain(..));
        self.redo = again;
        self.redo_at = now + REDO_DELAY;
        self.leaving = None;
        for link in self.links.values_mut() {
            link.asked = None;
            link.again = None;
            link.wants_branch = false;
            link.head_sent = None;
        }
        // To the members of the branch taken only: the links are not reviewed
        // yet.
        let wall = env.clock.wall();
        let body = RoomBody::Commit { cert, bytes };
        for link in self.links.values() {
            if self.access(&link.peer, wall) == Access::Member {
                out.push(send(link.peer, body.clone()));
            }
        }
        out.push(RoomOut::BranchChanged);
        for (who, by_phrase) in lost {
            out.push(RoomOut::AddLost { who, by_phrase });
        }
        out.push(RoomOut::Changed(None));
        self.review(env, out)?;
        Ok(())
    }

    // Messages.

    fn on_live<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        named: MessageKey,
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        let now = env.clock.mono();
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        if !link.messages.hit(now, ROOM_MESSAGE_LIMIT) {
            return Err(Stop::Hangup(CloseReason::RateLimited));
        }
        self.open_live(env, key, named, bytes, out)
    }

    /// Opens a message sent under the key `named`, unless that key was seen:
    /// the neighbour has it, and is not sent it.
    fn open_live<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        named: MessageKey,
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        if self.seen.contains(&named, env.clock.mono()) {
            if let Some(link) = self.links.get_mut(key) {
                link.relay.retain(|(k, _)| *k != named);
            }
            return Ok(());
        }
        if frame_kind(&bytes) != Some(FrameKind::Application) {
            return Err(BAD);
        }
        match self.room.group.open(&bytes) {
            // Sealed in an epoch not reached yet: nothing was consumed.
            Err(MlsError::EarlyEpoch) => {
                self.early_messages.hold(*key, named, bytes);
                Ok(())
            }
            opened => {
                // A failed open changes nothing in the group (OpenMLS uses a
                // key up only once the message is verified): nothing to save.
                self.dirty |= opened.is_ok();
                match opened {
                    Ok(RoomOpened::Application { sender, payload }) => {
                        self.receive(env, key, named, sender, &payload, bytes, out)
                    }
                    Ok(_) => Err(BAD),
                    Err(e) if ours(&e) => Err(e.into()),
                    // Honest relays pass on only what they opened: the maker
                    // of a false signature is the one that sent it.
                    Err(MlsError::Refused(Refusal::BadSignature)) => Err(BAD),
                    // Too old to be read, for one.
                    Err(_) => Ok(()),
                }
            }
        }
    }

    /// Takes a message of `sender`, sent under the key `named` in `bytes`. A
    /// new one is relayed; one that is not its own, or not of this room, is
    /// dropped without an answer. A key that is not the message's closes the
    /// link, once what was opened is taken: its key is used up.
    #[allow(clippy::too_many_arguments)]
    fn receive<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        named: MessageKey,
        sender: PublicIdentity,
        payload: &[u8],
        bytes: Vec<u8>,
        out: &mut Outs,
    ) -> Step {
        let message = wire::decode(payload).map_err(|_| BAD)?;
        let real = message.key();
        let now = env.clock.mono();
        // Its own, signed: its key is used up, so another copy is not opened
        // again even if it is not taken (its date, a full store). A message of
        // someone else's is not noted: the real one must still come in.
        let authentic = message.message.room == self.room.id
            && message.message.author == sender
            && message.verify().is_ok();
        if authentic {
            self.seen.insert(real, now);
        }
        if let Some(new) = self.store_live(env, sender, &message, out)? {
            if new {
                out.push(RoomOut::Deliver(message.clone()));
                if self.authors.hit(&real.author, now) {
                    self.relay(key, &message, bytes);
                }
            }
            // Only the author waits for it.
            if let Some(link) = self.links.get(key)
                && link.peer == real.author
            {
                out.push(send(link.peer, RoomBody::Stored(vec![real])));
            }
        }
        if named != real {
            return Err(BAD);
        }
        Ok(())
    }

    /// Stores a message of `sender`: whether it is new, or `None` when it is
    /// not taken.
    fn store_live<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        sender: PublicIdentity,
        message: &SignedMessage,
        out: &mut Outs,
    ) -> Result<Option<bool>, Stop> {
        let theirs = message.message.room == self.room.id
            && message.message.author == sender
            && self.state().role(&sender).is_some()
            && message.verify().is_ok();
        if !theirs {
            return Ok(None);
        }
        // Muted: neither shown, nor kept, nor relayed.
        let sent_at = message.message.sent_at;
        if rooms::silenced(self.state(), &sender, sent_at, env.clock.wall()) {
            return Ok(None);
        }
        let max = self.max_lifetime();
        let new = match message.message.mode {
            MessageMode::Ephemeral(_) => match env.ephemeral.insert_within(message.clone(), max) {
                Ok(outcome) => outcome == InsertOutcome::Inserted,
                Err(EphemeralError::TooFarInFuture) => {
                    out.push(RoomOut::ClockDiffers { who: sender });
                    return Ok(None);
                }
                // Expired, contradictory, or no room left.
                Err(_) => return Ok(None),
            },
            // Sealed in an epoch this member is in: never history, whatever
            // its date. Only the setting is checked.
            MessageMode::Permanent
                if catch_up::ephemeral_only(self.state(), message.message.sent_at) =>
            {
                return Ok(None);
            }
            MessageMode::Permanent => {
                match PermanentLog::new(env.store).append_with(message, &env.quota) {
                    Ok(outcome) => matches!(outcome, AppendOutcome::Appended(_)),
                    Err(PermanentError::Equivocation) => return Ok(None),
                    Err(PermanentError::QuotaReached { .. }) => {
                        if !std::mem::replace(&mut self.full, true) {
                            out.push(RoomOut::StorageFull);
                        }
                        return Ok(None);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        Ok(Some(new))
    }

    /// Queues `bytes`, the message as it came over the link `from`, for every
    /// other member linked but its author, if it may see it: nothing written
    /// before it came in, unless it sees the history.
    fn relay(&mut self, from: &[u8; 32], message: &SignedMessage, bytes: Vec<u8>) {
        let named = message.key();
        let author = named.author.to_bytes();
        let (mode, at) = (message.message.mode, message.message.sent_at);
        let to: Vec<[u8; 32]> = self
            .links
            .iter()
            .filter(|(key, link)| {
                link.access == Access::Member
                    && **key != *from
                    && **key != author
                    && self
                        .served_from(&link.peer)
                        .is_some_and(|view| view.since().admits(mode, at))
            })
            .map(|(key, _)| *key)
            .collect();
        for key in to {
            if let Some(link) = self.links.get_mut(&key) {
                queue_relay(link, named, bytes.clone());
            }
        }
    }

    fn on_stored<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        keys: &[MessageKey],
        out: &mut Outs,
    ) -> Step {
        let me = self.me();
        for key in keys.iter().filter(|k| k.author == me) {
            if env
                .outbox
                .delivered_in_room(env.store, &self.room.id, key)?
            {
                out.push(RoomOut::Delivered(*key));
            }
        }
        Ok(())
    }

    /// Own messages no member has yet, for a member who may see them: nothing
    /// written before it came in, unless it sees the history.
    fn queue_waiting<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
    ) -> Result<(), RoomError> {
        let me = self.me();
        let Some(view) = self
            .links
            .get(key)
            .and_then(|link| self.served_from(&link.peer))
        else {
            return Ok(());
        };
        let Some(link) = self.links.get_mut(key) else {
            return Ok(());
        };
        let waiting =
            env.outbox
                .next_in_room(env.store, env.clock, &me, &self.room.id, MAX_QUEUED)?;
        for message in waiting {
            let seen = message.message.sent_at >= view.joined_at
                || (view.history && message.message.mode == MessageMode::Permanent);
            if seen {
                enqueue(link, message);
            }
        }
        Ok(())
    }

    /// Sends what waits on each link, within its pace.
    fn flush<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let now = env.clock.mono();
        if !self.active() {
            return Ok(());
        }
        let can_seal = self.room.group.can_seal();
        for link in self.links.values_mut() {
            if link.access != Access::Member {
                continue;
            }
            while can_seal
                && !link.queue.is_empty()
                && link.lives.count(now) < RELAY_LIMIT
                && link.sending.hit(now, SEND_LIMIT)
            {
                let Some(message) = link.queue.pop_front() else {
                    break;
                };
                let key = message.key();
                let bytes = match self.sealed.get(&key) {
                    Some(bytes) => bytes.clone(),
                    None => {
                        let payload = Zeroizing::new(wire::encode(&message));
                        let bytes = self.room.group.seal(env.me, &payload)?;
                        self.dirty = true;
                        if self.sealed.len() >= MAX_QUEUED {
                            self.sealed.clear();
                        }
                        self.sealed.insert(key, bytes.clone());
                        // Sent back by a neighbour, it is not opened.
                        self.seen.insert(key, now);
                        bytes
                    }
                };
                link.lives.hit(now, RELAY_LIMIT);
                out.push(send(link.peer, RoomBody::Live { key, bytes }));
            }
            while !link.relay.is_empty() && link.lives.hit(now, RELAY_LIMIT) {
                let Some((key, bytes)) = link.relay.pop_front() else {
                    break;
                };
                out.push(send(link.peer, RoomBody::Live { key, bytes }));
            }
        }
        Ok(())
    }

    // Presence of the owner and the moderators.

    /// A presence from the link `key`: taken and passed on only if it is of
    /// this room, by its owner or a moderator, new enough, not dated too far
    /// ahead, the first of its author for [`PRESENCE_PACE`], and signed by it.
    /// Anything else is dropped without a word; a false signature closes the
    /// link: honest relays pass on only what they checked.
    fn on_presence<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        presence: SignedPresence,
        out: &mut Outs,
    ) -> Step {
        let (now, wall) = (env.clock.mono(), env.clock.wall());
        let by = presence.presence.by;
        let wanted = presence.presence.room == self.room.id
            && by != self.me()
            && self.is_staff(&by)
            && presence.is_current(wall, MAX_FUTURE_SKEW)
            && self.presences.get(&by).is_none_or(|last| {
                presence.presence.at > last.presence.presence.at
                    && now >= last.since + PRESENCE_PACE
            });
        if !wanted {
            return Ok(());
        }
        if presence.verify().is_err() {
            return Err(BAD);
        }
        let except = [*key, by.to_bytes()];
        self.broadcast(&RoomBody::Presence(presence.clone()), &except, out);
        self.presences.insert(
            by,
            Heard {
                presence,
                since: now,
            },
        );
        Ok(())
    }

    /// Where presences are needed: the own one every [`PRESENCE_PERIOD`], for
    /// the owner or a moderator; those of others who are no longer either go.
    fn tick_presence<C: Clock + Clone>(&mut self, env: &Env<'_, C>, out: &mut Outs) {
        let staff: HashSet<PublicIdentity> = self
            .state()
            .moderators
            .iter()
            .copied()
            .chain(self.state().owner)
            .collect();
        self.presences.retain(|who, _| staff.contains(who));
        if !rooms::needs_presence(self.state(), kind(self.state())) || !staff.contains(&self.me()) {
            return;
        }
        let now = env.clock.mono();
        if self
            .presence_sent
            .is_some_and(|sent| now < sent + PRESENCE_PERIOD)
        {
            return;
        }
        self.presence_sent = Some(now);
        let presence = SignedPresence::sign(env.me, self.room.id, env.clock.wall());
        self.broadcast(&RoomBody::Presence(presence), &[], out);
    }

    /// To a member just linked, where presences are needed: the own one, as
    /// the owner or a moderator, and those taken that still count.
    fn share_presences<C: Clock + Clone>(&self, env: &Env<'_, C>, key: &[u8; 32], out: &mut Outs) {
        let Some(peer) = self.links.get(key).map(|l| l.peer) else {
            return;
        };
        if !rooms::needs_presence(self.state(), kind(self.state())) {
            return;
        }
        let wall = env.clock.wall();
        if self.is_staff(&self.me()) {
            let own = SignedPresence::sign(env.me, self.room.id, wall);
            out.push(send(peer, RoomBody::Presence(own)));
        }
        for (who, heard) in &self.presences {
            if *who != peer && heard.presence.is_current(wall, MAX_FUTURE_SKEW) {
                out.push(send(peer, RoomBody::Presence(heard.presence.clone())));
            }
        }
    }

    // Catch-up.

    fn members_linked(&self) -> Vec<[u8; 32]> {
        self.links
            .iter()
            .filter(|(_, l)| l.access == Access::Member)
            .map(|(key, _)| *key)
            .collect()
    }

    /// What this member takes: from its arrival, all permanent ones with the
    /// history, nothing from before an erase. Its arrival is the earlier of
    /// the date it was given and its own, as the clock of either may run
    /// ahead, but never more than the skew allowed before its own: the date
    /// given may also run behind.
    fn own_since<C: Clock + Clone>(&self, env: &Env<'_, C>) -> Result<Since, RoomError> {
        let me = self.me();
        let erased = PermanentLog::new(env.store).erased_since(&self.room.id)?;
        let Some(view) = catch_up::view_of(self.state(), &me) else {
            let never = Timestamp(u64::MAX);
            return Ok(Since {
                ephemeral: never,
                permanent: never,
            });
        };
        let arrived = self.room.arrived();
        let skew = u64::try_from(MAX_FUTURE_SKEW.as_millis()).unwrap_or(u64::MAX);
        let earliest = Timestamp(arrived.0.saturating_sub(skew));
        let view = MemberView {
            joined_at: view.joined_at.min(arrived).max(earliest),
            history: view.history,
        };
        Ok(view.since().narrow(erased))
    }

    /// What `who` is served: from the date the one who added it gave, or from
    /// when this member saw it come in if that is earlier, as the clock of the
    /// one who added it may run ahead; never more than the skew allowed
    /// before that, as the date given may run behind or be old.
    fn served_from(&self, who: &PublicIdentity) -> Option<MemberView> {
        let view = catch_up::view_of(self.state(), who)?;
        let skew = u64::try_from(MAX_FUTURE_SKEW.as_millis()).unwrap_or(u64::MAX);
        let joined_at = self.room.seen_join(who).map_or(view.joined_at, |seen| {
            let earliest = Timestamp(seen.0.saturating_sub(skew));
            view.joined_at.min(seen).max(earliest)
        });
        Some(MemberView {
            joined_at,
            history: view.history,
        })
    }

    /// What the peer of `key` may receive, narrowed by what it said it takes.
    fn peer_since(&self, key: &[u8; 32]) -> Option<Since> {
        let link = self.links.get(key)?;
        let since = self.served_from(&link.peer)?.since();
        Some(link.catch.said().map_or(since, |said| since.narrow(said)))
    }

    fn judge(&self, own: Since) -> Judge<'_> {
        Judge {
            room: self.room.id,
            state: self.state(),
            own,
        }
    }

    fn send_digest<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let Some(since) = self.peer_since(key).filter(|_| self.active()) else {
            return Ok(());
        };
        let own = self.own_since(env)?;
        let digest = catch_up::digest_for(env, &self.room.id, since, own)?;
        if let Some(link) = self.links.get_mut(key) {
            link.catch.digest_at = env.clock.mono();
            out.push(send(link.peer, RoomBody::Digest(digest)));
        }
        Ok(())
    }

    /// The next ask on the link of `key`, once the chain is followed: the
    /// state says who and what may be taken.
    fn ask_more(&mut self, now: Duration, key: &[u8; 32], out: &mut Outs) {
        let following = self.links.values().any(|l| l.asked.is_some());
        if following || !self.active() {
            return;
        }
        if let Some(link) = self.links.get_mut(key)
            && let Some(body) = link.catch.next(now)
        {
            out.push(send(link.peer, body));
        }
    }

    fn on_digest<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        digest: RoomDigest,
        out: &mut Outs,
    ) -> Step {
        if !self.active() {
            return Ok(());
        }
        let own = self.own_since(env)?;
        let ours = catch_up::digest_for(env, &self.room.id, own, own)?.buckets;
        if let Some(link) = self.links.get_mut(key) {
            link.catch.on_digest(digest, &ours, own);
        }
        self.ask_more(env.clock.mono(), key, out);
        Ok(())
    }

    fn serve_keys<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        buckets: &[Bucket],
        out: &mut Outs,
    ) -> Step {
        let Some(since) = self.peer_since(key).filter(|_| self.active()) else {
            return Ok(());
        };
        let bodies = catch_up::keys_for(env, &self.room.id, since, buckets)?;
        if let Some(link) = self.links.get(key) {
            out.extend(bodies.into_iter().map(|body| send(link.peer, body)));
        }
        Ok(())
    }

    fn serve_items<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        keys: &[MessageKey],
        out: &mut Outs,
    ) -> Step {
        let Some(since) = self.peer_since(key).filter(|_| self.active()) else {
            return Ok(());
        };
        let bodies = catch_up::items_for(env, &self.room.id, since, keys)?;
        if let Some(link) = self.links.get(key) {
            out.extend(bodies.into_iter().map(|body| send(link.peer, body)));
        }
        Ok(())
    }

    fn on_keys<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        entries: Vec<KeyEntry>,
        out: &mut Outs,
    ) -> Step {
        let Some(entries) = self
            .links
            .get_mut(key)
            .and_then(|link| link.catch.take_keys(entries))
        else {
            return Ok(());
        };
        if !self.active() {
            return Ok(());
        }
        let own = self.own_since(env)?;
        let log = PermanentLog::new(env.store);
        let quota = env.quota;
        let full = quota.room.is_some_and(|limit| {
            log.room_usage(&self.room.id)
                .is_ok_and(|used| used >= limit)
        });
        let mut authors_full: HashMap<PublicIdentity, bool> = HashMap::new();
        let (wall, skew, ttl) = (
            env.clock.wall().0,
            u64::try_from(MAX_FUTURE_SKEW.as_millis()).unwrap_or(0),
            u64::try_from(self.max_lifetime().duration().as_millis()).unwrap_or(0),
        );
        let mut wanted = Vec::new();
        for entry in entries {
            let mode = match entry.held {
                Holding::Ephemeral => MessageMode::default(),
                Holding::Permanent | Holding::Deleted => MessageMode::Permanent,
            };
            let author = entry.key.author;
            let worth = !self.refused.contains(&entry.key)
                && own.admits(mode, entry.at)
                && catch_up::known(self.state(), &author)
                && !rooms::silenced(self.state(), &author, entry.at, env.clock.wall());
            if !worth {
                continue;
            }
            let here = match entry.held {
                Holding::Ephemeral => None,
                _ => log.get(&self.room.id, &entry.key)?,
            };
            let want = match entry.held {
                // Within the room's longest lifetime: its own is known when it comes.
                Holding::Ephemeral => {
                    !env.ephemeral.knows(&entry.key)
                        && entry.at.0.saturating_add(ttl) > wall
                        && entry.at.0 <= wall.saturating_add(skew)
                }
                Holding::Permanent => {
                    let author_full = *authors_full.entry(author).or_insert_with(|| {
                        quota.author.is_some_and(|limit| {
                            log.usage(&self.room.id, &author)
                                .is_ok_and(|used| used >= limit)
                        })
                    });
                    here.is_none()
                        && !full
                        && !author_full
                        && !catch_up::ephemeral_only(self.state(), entry.at)
                }
                Holding::Deleted => !matches!(here, Some(StoredEntry::Deleted { .. })),
            };
            if want {
                wanted.push(entry);
            }
        }
        if let Some(link) = self.links.get_mut(key) {
            link.catch.want(wanted);
        }
        self.ask_more(env.clock.mono(), key, out);
        Ok(())
    }

    fn refuse(&mut self, key: MessageKey) {
        if self.refused.len() >= MAX_REFUSED {
            self.refused.clear();
        }
        self.refused.insert(key);
    }

    /// Items asked for: each judged, then those taken stored in one
    /// transaction. One the relay changed closes its link.
    fn on_items<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        key: &[u8; 32],
        items: Vec<RoomItem>,
        out: &mut Outs,
    ) -> Step {
        let Some(taken) = self
            .links
            .get_mut(key)
            .and_then(|link| link.catch.take_items(items))
        else {
            return Ok(());
        };
        if !self.active() {
            return Ok(());
        }
        let own = self.own_since(env)?;
        let log = PermanentLog::new(env.store);
        let mut forged = false;
        let mut permanents = Vec::new();
        let mut deletions = Vec::new();
        let mut again = Vec::new();
        let mut last = Vec::new();
        let wall = env.clock.wall();
        for (item, entry) in taken {
            match item {
                RoomItem::Message(message) => match self.judge(own).message(&message) {
                    // Written while muted, or coming while it is: never taken.
                    catch_up::Verdict::Take
                        if rooms::silenced(
                            self.state(),
                            &message.message.author,
                            message.message.sent_at,
                            wall,
                        ) =>
                    {
                        last.push(entry.key);
                    }
                    catch_up::Verdict::Take => match message.message.mode {
                        MessageMode::Permanent => permanents.push(message),
                        MessageMode::Ephemeral(_) => match env
                            .ephemeral
                            .insert_within(message.clone(), self.max_lifetime())
                        {
                            Ok(InsertOutcome::Inserted) => out.push(RoomOut::Deliver(message)),
                            Ok(InsertOutcome::Duplicate) => {}
                            Err(EphemeralError::Invalid(_) | EphemeralError::NotEphemeral) => {
                                forged = true;
                            }
                            Err(EphemeralError::TooFarInFuture) => {
                                let who = message.message.author;
                                out.push(RoomOut::ClockDiffers { who });
                                again.push(entry);
                            }
                            Err(EphemeralError::Full) => again.push(entry),
                            Err(EphemeralError::Expired | EphemeralError::Equivocation) => {
                                last.push(entry.key);
                            }
                        },
                    },
                    catch_up::Verdict::Refused { last: true } => last.push(entry.key),
                    catch_up::Verdict::Refused { last: false } => again.push(entry),
                    catch_up::Verdict::Forged => forged = true,
                },
                RoomItem::Deletion(deletion) => {
                    let had = match log.get(&self.room.id, &deletion.target)? {
                        Some(StoredEntry::Message { message, .. }) => Some(message.message.sent_at),
                        _ => None,
                    };
                    let at = had.unwrap_or(entry.at);
                    match self.judge(own).deletion(&deletion, at) {
                        catch_up::Verdict::Take => deletions.push((deletion, at, had.is_some())),
                        catch_up::Verdict::Refused { last: true } => last.push(entry.key),
                        catch_up::Verdict::Refused { last: false } => again.push(entry),
                        catch_up::Verdict::Forged => forged = true,
                    }
                }
            }
        }
        let quota = env.quota;
        let (appended, deleted) = env.store.update(|txn| {
            let mut appended = Vec::new();
            for message in permanents {
                match append_in(txn, &message, &quota) {
                    Ok(outcome) => appended.push((message, Ok(outcome))),
                    Err(
                        e @ (PermanentError::Invalid(_)
                        | PermanentError::NotPermanent
                        | PermanentError::Equivocation
                        | PermanentError::QuotaReached { .. }),
                    ) => appended.push((message, Err(e))),
                    Err(e) => return Err(e),
                }
            }
            let mut deleted = Vec::new();
            for (deletion, at, had) in deletions {
                match delete_in(txn, &deletion, at, &quota) {
                    Ok(changed) => deleted.push((deletion.target, changed && had)),
                    Err(PermanentError::QuotaReached { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok::<_, PermanentError>((appended, deleted))
        })?;
        for (message, outcome) in appended {
            match outcome {
                Ok(AppendOutcome::Appended(_)) => out.push(RoomOut::Deliver(message)),
                Ok(AppendOutcome::Duplicate(_)) => {}
                Err(PermanentError::Equivocation) => last.push(message.key()),
                Err(PermanentError::QuotaReached { .. }) => {
                    if !std::mem::replace(&mut self.full, true) {
                        out.push(RoomOut::StorageFull);
                    }
                }
                Err(_) => forged = true,
            }
        }
        for (target, shown) in deleted {
            if shown {
                out.push(RoomOut::Deleted(target));
            }
        }
        for key in last {
            self.refuse(key);
        }
        if let Some(link) = self.links.get_mut(key) {
            for entry in &again {
                link.catch.again(entry);
            }
        }
        if forged {
            return Err(BAD);
        }
        self.ask_more(env.clock.mono(), key, out);
        Ok(())
    }

    /// Unanswered asks, the periodic digest, and the asks the pace held back.
    fn tick_catch_up<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let now = env.clock.mono();
        for key in self.members_linked() {
            let due = match self.links.get_mut(&key) {
                Some(link) => {
                    link.catch.tick(now);
                    now >= link.catch.digest_at + DIGEST_PERIOD
                }
                None => continue,
            };
            if due {
                self.send_digest(env, &key, out)?;
            }
            self.ask_more(now, &key, out);
        }
        Ok(())
    }

    // Time.

    fn tick<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        if !self.active() {
            return Ok(());
        }
        let now = env.clock.mono();
        let actions = self.epochs.on_tick(now);
        self.apply(env, actions, out)?;
        self.replay_early(env, out)?;
        if !self.active() {
            return Ok(());
        }
        self.tick_links(now, out);
        self.tick_presence(env, out);
        self.tick_catch_up(env, out)?;
        self.commit_departure(env, out)?;
        self.ask_to_leave(env, out)?;
        if self.room.status == RoomStatus::Active {
            self.make_again(env, out)?;
            self.renew_if_due(env, out)?;
        }
        Ok(())
    }

    fn tick_links(&mut self, now: Duration, out: &mut Outs) {
        let may = self.may_switch(now);
        let mut again = Vec::new();
        let next = self.room.chain.next_epoch();
        let mut silent = Vec::new();
        for (key, link) in &mut self.links {
            if link.access != Access::Member {
                continue;
            }
            if link
                .asked
                .as_ref()
                .is_some_and(|(since, _)| now >= *since + ASK_TIMEOUT)
            {
                link.asked = None;
            }
            if let Some((from, at)) = link.again
                && may
                && now >= at
                && link.asked.is_none()
            {
                link.again = None;
                again.push((*key, from));
            }
            if link.later.is_some_and(|at| now >= at) && link.asked.is_none() {
                link.later = None;
                again.push((*key, next));
            }
            if now >= link.head_at + HEAD_PERIOD {
                silent.push(*key);
            }
        }
        for (key, from) in again {
            self.ask_certs(&key, from, now, out);
        }
        for key in silent {
            self.send_head(&key, now, out);
        }
    }

    /// Commits are on their way to this member: it does not add one of its own.
    fn catching_up(&self) -> bool {
        self.links.values().any(|l| {
            matches!(
                l.asked,
                Some((_, Asked::Commits { .. } | Asked::Branch { .. }))
            )
        })
    }

    /// Nothing is in the window and nothing is coming.
    fn idle(&self) -> bool {
        self.room.pending().is_none() && self.held.is_empty() && !self.catching_up()
    }

    fn make_again<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let now = env.clock.mono();
        let waits = now < self.redo_at || self.unconfirmed.is_some();
        if waits || !self.idle() || self.too_fast(now) {
            return Ok(());
        }
        let Some((mut op, key_package)) = self.redo.pop_front() else {
            return Ok(());
        };
        // An Add is dated when it is made: what was written since it was
        // first tried, maybe days ago, is not the newcomer's.
        if let RoomOp::Add { at, .. } = &mut op {
            *at = (*at).max(env.clock.wall());
        }
        // So is a mute: 12 h from when it is made.
        if let RoomOp::Mute { until, .. } = &mut op {
            *until = (*until).max(mute_until(env.clock.wall()));
        }
        match self.commit_op(env, op, key_package, out) {
            // It no longer means anything, or is not ours to make any more.
            Err(RoomError::Mls(MlsError::Refused(_))) => Ok(()),
            done => done,
        }
    }

    /// The own period, an epoch left alone for too long (by the smallest
    /// identity online), or a departure that keeps everyone from writing.
    fn renew_if_due<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let (now, wall) = (env.clock.mono(), env.clock.wall());
        if self.room.group.can_seal() {
            self.blocked_since = None;
        } else {
            self.blocked_since.get_or_insert(now);
        }
        let me = self.me();
        let linked: Vec<_> = self
            .links
            .values()
            .filter(|l| l.access == Access::Member)
            .map(|l| l.peer.to_bytes())
            .collect();
        // Alone, nobody would take it.
        let waits = linked.is_empty()
            || !self.idle()
            || self.too_fast(now)
            || self.renewed_at.is_some_and(|t| now < t + RENEWAL_RETRY);
        if waits {
            return Ok(());
        }
        let members = self.state().members.len();
        let idle_too_long = now >= self.epoch_since + IDLE_EPOCH
            && linked.iter().all(|other| *other > me.to_bytes());
        let blocked = self
            .blocked_since
            .is_some_and(|t| now >= t + BLOCKED_TIMEOUT);
        let due = self.renew
            || idle_too_long
            || blocked
            || renewal_due(&me, members, self.room.last_renewal, wall);
        if !due {
            return Ok(());
        }
        self.commit_renewal(env, out)
    }

    /// What came before its epoch, now that it may be reached.
    fn replay_early<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Outs,
    ) -> Result<(), RoomError> {
        let epoch = self.room.group.epoch();
        if !self.active() {
            return Ok(());
        }
        let commits = std::mem::take(&mut self.early_commits);
        for (key, cert, bytes) in commits {
            if cert.epoch > epoch {
                self.early_commits.push_back((key, cert, bytes));
            } else if self.links.contains_key(&key) {
                let step = self.live_commit(env, &key, cert, bytes, out);
                self.done(&key, step, out)?;
            }
        }
        // Each still early goes back into its queue.
        let leaves = std::mem::take(&mut self.early_leaves);
        for (key, proposal, note) in leaves {
            let step = self.on_leave(env, &key, proposal, note);
            self.done(&key, step, out)?;
        }
        for (key, named, bytes) in self.early_messages.take() {
            let step = self.open_live(env, &key, named, bytes, out);
            self.done(&key, step, out)?;
        }
        Ok(())
    }
}

/// Messages sealed in an epoch not reached yet, with the link each came on,
/// in the order they came.
#[derive(Default)]
struct EarlyMessages(VecDeque<([u8; 32], MessageKey, Vec<u8>)>);

impl EarlyMessages {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.len()
    }

    /// Held, unless the same bytes are under the same key already, or `link`
    /// holds [`MAX_EARLY_PER_LINK`]: the first ones stay, those of the next
    /// epoch. Past [`MAX_EARLY_MESSAGES`], the oldest goes. Other bytes under
    /// a key held are held too: the key is only checked once opened, and a
    /// false copy sent first must not keep the real one out.
    fn hold(&mut self, link: [u8; 32], key: MessageKey, bytes: Vec<u8>) {
        let held = self.0.iter().any(|(_, k, b)| *k == key && *b == bytes);
        let from_link = self.0.iter().filter(|(l, ..)| *l == link).count();
        if held || from_link >= MAX_EARLY_PER_LINK {
            return;
        }
        if self.0.len() >= MAX_EARLY_MESSAGES {
            self.0.pop_front();
        }
        self.0.push_back((link, key, bytes));
    }

    /// All of them, to be opened again: those still early come back.
    fn take(&mut self) -> VecDeque<([u8; 32], MessageKey, Vec<u8>)> {
        std::mem::take(&mut self.0)
    }
}

fn candidate(cert: &CommitCert, author: PublicIdentity, own: Option<OwnKind>) -> Candidate {
    Candidate {
        epoch: cert.epoch,
        hash: cert.hash,
        author,
        rank: cert.rank,
        own,
    }
}

fn leave_body(request: &LeaveRequest) -> RoomBody {
    RoomBody::Leave {
        proposal: request.proposal.clone(),
        note: request.note,
    }
}

/// The oldest goes when the queue is full.
fn queue_relay(link: &mut Link, key: MessageKey, bytes: Vec<u8>) {
    if link.relay.iter().any(|(k, _)| *k == key) {
        return;
    }
    if link.relay.len() >= MAX_RELAYED {
        link.relay.pop_front();
    }
    link.relay.push_back((key, bytes));
}

fn enqueue(link: &mut Link, message: SignedMessage) {
    let key = message.key();
    if link.queue.iter().any(|m| m.key() == key) {
        return;
    }
    if link.queue.len() >= MAX_QUEUED {
        link.queue.pop_front();
    }
    link.queue.push_back(message);
}

#[cfg(test)]
mod tests {
    use akiba_proto::identity::Identity;
    use akiba_proto::message::MessageId;

    use super::*;
    use crate::session::RATE_PERIOD;

    #[test]
    fn relay_queues_hold_no_more_than_1000() {
        let author = Identity::generate().public();
        let mut link = Link::new(
            Identity::generate().public(),
            Access::Member,
            Duration::ZERO,
        );
        let key = |n: u32| {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&n.to_le_bytes());
            MessageKey {
                author,
                id: MessageId(id),
            }
        };
        for n in 0..1001 {
            queue_relay(&mut link, key(n), vec![1]);
        }
        // Twice the same: once.
        queue_relay(&mut link, key(1000), vec![1]);
        assert_eq!(link.relay.len(), MAX_RELAYED);
        assert_eq!(link.relay.front().map(|(k, _)| *k), Some(key(1)));
        assert_eq!(link.relay.back().map(|(k, _)| *k), Some(key(1000)));
    }

    fn early_key(n: u32) -> MessageKey {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&n.to_le_bytes());
        MessageKey {
            author: Identity::from_secret_bytes(&[1; 32]).public(),
            id: MessageId(id),
        }
    }

    #[test]
    fn a_liar_cannot_fill_the_early_messages_from_one_link() {
        let (liar, honest) = ([1; 32], [2; 32]);
        let mut early = EarlyMessages::default();
        for n in 0..64 {
            early.hold(liar, early_key(n), vec![9]);
        }
        assert_eq!(early.len(), MAX_EARLY_PER_LINK);
        // The first ones are kept: the next epoch's come first.
        let held: Vec<_> = early.take().into_iter().map(|(_, k, _)| k).collect();
        let first: Vec<_> = (0..16).map(early_key).collect();
        assert_eq!(held, first);

        for n in 0..64 {
            early.hold(liar, early_key(n), vec![9]);
        }
        early.hold(honest, early_key(1_000), vec![7]);
        assert_eq!(early.len(), MAX_EARLY_PER_LINK + 1);
        let held = early.take();
        assert!(
            held.iter()
                .any(|(l, k, _)| *l == honest && *k == early_key(1_000))
        );

        // Four links fill it; a fifth pushes out the oldest.
        for link in 0..5u8 {
            for n in 0..16 {
                early.hold([link; 32], early_key(u32::from(link) * 100 + n), vec![1]);
            }
        }
        assert_eq!(early.len(), MAX_EARLY_MESSAGES);
        let held = early.take();
        assert!(held.iter().all(|(l, ..)| *l != [0; 32]));
    }

    #[test]
    fn an_early_message_seen_twice_is_held_once() {
        let mut early = EarlyMessages::default();
        early.hold([1; 32], early_key(5), vec![4, 2]);
        early.hold([2; 32], early_key(5), vec![4, 2]);
        early.hold([1; 32], early_key(5), vec![4, 2]);
        assert_eq!(early.len(), 1);
        // Other bytes under the same key: a false copy sent first does not
        // keep the real one out.
        early.hold([3; 32], early_key(5), vec![4, 3]);
        assert_eq!(early.len(), 2);
    }

    /// Whether a link is cut when its sender paces at `send_limit` and Tor
    /// holds back the tail of one period, to hand it over with the next one.
    fn cut_when_two_periods_merge(send_limit: usize) -> bool {
        let (mut sending, mut receiving) = (Rate::default(), Rate::default());
        let start = Duration::from_secs(100);
        // The last 50 of every other period come with the whole next one.
        let tail = 50;
        let mut held_back = 0;
        for period in 0..6u32 {
            let now = start + RATE_PERIOD * period;
            let mut sent = 0;
            while sending.hit(now, send_limit) {
                sent += 1;
            }
            let hold = if period % 2 == 0 { tail.min(sent) } else { 0 };
            let arrived = now + Duration::from_millis(100);
            for _ in 0..held_back + sent - hold {
                if !receiving.hit(arrived, ROOM_MESSAGE_LIMIT) {
                    return true;
                }
            }
            held_back = hold;
        }
        false
    }

    #[test]
    fn relay_sending_stays_below_the_receiving_limit() {
        const { assert!(RELAY_LIMIT < ROOM_MESSAGE_LIMIT) };
        assert!(!cut_when_two_periods_merge(RELAY_LIMIT));
        // Sending as much as the other side takes, the same delay cuts it.
        assert!(cut_when_two_periods_merge(ROOM_MESSAGE_LIMIT));
    }
}
