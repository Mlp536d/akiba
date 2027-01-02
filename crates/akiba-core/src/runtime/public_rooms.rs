//! Public rooms in the runtime (plan 5, task 13): created and listed by their
//! owner, entered from the directory, written with signed messages that carry
//! a proof of work, and caught up over the links of their own mesh.
//!
//! - Entering calls the address of a beacon of the room, then of those
//!   present: the neighbours of the room are chosen among them as in the
//!   private rooms' mesh ([`Rules::Public`]). Nobody enters nor writes a room
//!   that is closed ([`is_open`]): neither its owner nor a moderator online.
//! - Each node present signs an attendance every [`ATTENDANCE_PERIOD`]; those
//!   of a room go to every link of it, after their checks.
//! - A message is signed, its work solved beside the runtime, then sent. A
//!   message received is checked (size, room, signature, work, profile work
//!   of its author, bans and mutes, seen, rate of its author) before it is
//!   kept, shown or relayed.
//! - The operations of a room go as whole branches ([`PublicChain`]): a
//!   branch that lost is never relayed.
//! - The catch-up is that of the private rooms, over 24 h for the ephemeral
//!   messages; permanent ones as "History for new members" says.
//!
//! Ephemeral messages stay in memory. Logs never hold a room, a name, an
//! address, an identity nor a message.

use akiba_messages::digest::Since;
use akiba_messages::ephemeral::{InsertOutcome, MAX_FUTURE_SKEW};
use akiba_messages::permanent::AppendOutcome;
use akiba_proto::identity::Fingerprint;
use akiba_proto::listing::{Listing, ListingId, ListingKind, SignedListing};
use akiba_proto::message::clamp;
use akiba_proto::pow::Proofs;
use akiba_proto::presence::{ATTENDANCE_PERIOD, Attendance, SignedAttendance};
use akiba_proto::public::{
    MAX_PUBLIC_BATCH, MAX_PUBLIC_CHARS, MAX_PUBLIC_FRAME_BYTES, OnionKey, PublicBody, PublicItem,
    PublicMessage, PublicOp, SignedPublicOp,
};
use akiba_proto::room::{OpRefusal, RoomName, RoomOp, RoomState, Topic, mute_until};
use akiba_proto::room_link::{Bucket, Held, KeyEntry, RoomBody, RoomDigest, RoomItem};

use super::*;
use crate::catch_up::{self, CatchUp, DIGEST_PERIOD};
use crate::events::PublicRoomView;
use crate::mesh::{LinkInfo, Neighbours, Rules};
use crate::public_link::{PUBLIC_FRAME_LIMIT, PUBLIC_MESSAGE_LIMIT, PublicClientAuth};
use crate::public_room::{
    Applied, Arrival, AttendanceRefusal, Dropped, MAX_AUTHOR_EPHEMERALS, MAX_PUBLIC_OPS,
    MAX_ROOM_EPHEMERALS, ProfileWorks, PublicChain, PublicLive, Taken, public_staff,
};
use crate::rooms::{PublicRoomBook, is_open, muted_until, silenced};
use crate::session::Rate;
use crate::spam::{Outgoing, text_hash};

/// Frames a room link sends per period at most: two thirds of what the other
/// side takes, as for the directory.
const ROOM_FRAMES: usize = PUBLIC_FRAME_LIMIT * 2 / 3;
/// Messages, live or caught up, a room link sends per period at most.
const ROOM_MESSAGES: usize = PUBLIC_MESSAGE_LIMIT * 2 / 3;
/// Messages the catch-up of a link asks for at once, and per period.
const ASK_ITEMS: usize = 20;
const ASKED_ITEMS: usize = 2 * ASK_ITEMS;
/// Keys of one body of the catch-up, and periods of one digest: both well
/// within a frame.
const KEYS_CHUNK: usize = 128;
const DIGEST_BUCKETS: usize = 128;
/// Messages of one body of the catch-up, in bytes.
const ITEMS_BYTES: usize = MAX_PUBLIC_FRAME_BYTES / 2;
/// The heads of the chains are compared this often, and the link kept alive.
const HEAD_PERIOD: Duration = Duration::from_secs(60);
/// A peer that did not answer, refused or was busy is not called again
/// before this.
const ROOM_PAUSE: Duration = Duration::from_secs(60);
/// Calls to those present in public rooms running at once.
const MAX_ROOM_CALLS: usize = 6;
/// Attendances sent when a link opens, and to a caller turned away.
const LINK_ATTENDANCES: usize = 48;
const BUSY_ATTENDANCES: usize = 16;
/// The ephemeral messages a newcomer catches up.
const EPHEMERAL_HISTORY: Duration = Duration::from_secs(24 * 60 * 60);
/// Own messages waiting for the rate of their room, or for their work.
const MAX_HELD: usize = 10;
/// One attempt per call: the pause above is the retry.
const ROOM_CALL: RetryPolicy = RetryPolicy {
    attempt_timeout: Duration::from_secs(20),
    first_pause: Duration::from_secs(20),
    max_pause: Duration::from_secs(20),
    deadline: Duration::from_secs(20),
};

/// What this node holds of its public rooms.
pub(super) struct PublicRooms {
    book: PublicRoomBook,
    runs: HashMap<ListingId, PublicRun>,
    /// The profile works checked, of everyone of every room.
    profiles: ProfileWorks,
    /// By connection.
    links: HashMap<u64, RoomLink>,
    calls: HashMap<(ListingId, PublicIdentity), RoomCall>,
    pauses: HashMap<(ListingId, PublicIdentity), Duration>,
    shown: Vec<PublicRoomView>,
}

impl PublicRooms {
    /// Whether the room of `id` is followed here.
    pub(super) fn follows(&self, id: &ListingId) -> bool {
        self.book.get(id).is_some()
    }

    /// Whether `me` owns or moderates this room followed, as its chain says,
    /// and is not put out of it.
    pub(super) fn staffs(&self, id: &ListingId, me: &PublicIdentity) -> bool {
        let staff = (self.book.get(id)).is_some_and(|room| {
            let state = room.chain.state();
            state.owner == Some(*me) || state.moderators.contains(me)
        });
        staff && self.runs.get(id).is_some_and(|run| !run.out)
    }
}

/// A room followed, in memory.
struct PublicRun {
    live: PublicLive,
    mesh: Neighbours,
    /// When this node last signed its attendance.
    attended: Option<Duration>,
    /// Kicked or banned: out of the session until entered again.
    out: bool,
    /// The longest part of the chain a peer said it holds, this session.
    seen: u64,
    /// Own messages planned and sent, to keep within the rate of the room.
    outgoing: Outgoing,
    /// Own messages done, waiting for the time they were signed at, in order.
    held: VecDeque<Waiting>,
    /// Own messages whose work is being solved.
    solving: usize,
}

/// An own message done, held until its time.
struct Waiting {
    m: Box<PublicMessage>,
    /// When it may go, by the monotonic clock.
    at: Duration,
}

struct RoomLink {
    room: ListingId,
    peer: PublicIdentity,
    /// This node called it.
    called: bool,
    since: Duration,
    /// The operations of a branch, until its last body.
    gathering: Vec<SignedPublicOp>,
    frames: Rate,
    messages: Rate,
    /// Messages this side asked for.
    asked: Rate,
    head_sent: Duration,
    head_answered: Option<Duration>,
    digest_sent: Duration,
    catch: CatchUp,
}

struct RoomCall {
    number: u64,
    /// Until the transport answers.
    task: Option<Task>,
}

impl PublicRooms {
    pub(super) fn load(store: &EncryptedStore, now: Duration) -> Result<PublicRooms, UserError> {
        let book = PublicRoomBook::load(store)?;
        let runs = (book.iter())
            .map(|room| (room.id(), PublicRun::new(room.id(), now)))
            .collect();
        Ok(PublicRooms {
            book,
            runs,
            profiles: ProfileWorks::new(),
            links: HashMap::new(),
            calls: HashMap::new(),
            pauses: HashMap::new(),
            shown: Vec::new(),
        })
    }

    /// The profile works checked, shared with the knocks (decision 13).
    pub(super) fn profiles(&mut self) -> &mut ProfileWorks {
        &mut self.profiles
    }

    /// The room of `id`, if it is one of this node's public rooms.
    pub(super) fn listing_of(&self, id: &RoomId) -> Option<ListingId> {
        (self.book.iter())
            .map(|room| room.id())
            .find(|listing| RoomId::public(listing) == *id)
    }

    /// Whether this node takes links to the room `id`.
    pub(super) fn hosts(&self, id: &ListingId) -> bool {
        self.runs.get(id).is_some_and(|run| !run.out)
    }

    /// Whether `who` may link to the room `id`: not banned from it.
    pub(super) fn admits(&self, id: &ListingId, who: &PublicIdentity) -> bool {
        (self.book.get(id)).is_some_and(|room| !banned(room.chain.state(), who))
    }

    /// Those present in each room, this node included, for its beacons.
    pub(super) fn present_counts(
        &self,
        now: Timestamp,
        me: &PublicIdentity,
    ) -> HashMap<ListingId, u16> {
        (self.runs.iter())
            .map(|(id, run)| {
                let count = present_with(&run.live, now, me);
                (*id, u16::try_from(count).unwrap_or(u16::MAX))
            })
            .collect()
    }
}

/// Those present in `live`, `me` counted whether its attendance is held or
/// not.
fn present_with(live: &PublicLive, now: Timestamp, me: &PublicIdentity) -> usize {
    let present = live.present(now);
    present.len() + usize::from(!present.iter().any(|a| a.who == *me))
}

fn banned(state: &RoomState, who: &PublicIdentity) -> bool {
    state.bans.iter().any(|ban| ban.who == *who)
}

impl PublicRun {
    fn new(id: ListingId, now: Duration) -> PublicRun {
        PublicRun {
            live: PublicLive::new(id),
            mesh: Neighbours::new(*crate::random::<32>(), now),
            attended: None,
            out: false,
            seen: 0,
            outgoing: Outgoing::new(),
            held: VecDeque::new(),
            solving: 0,
        }
    }
}

impl RoomLink {
    fn new(room: ListingId, peer: PublicIdentity, called: bool, now: Duration) -> RoomLink {
        RoomLink {
            room,
            peer,
            called,
            since: now,
            gathering: Vec::new(),
            frames: Rate::default(),
            messages: Rate::default(),
            asked: Rate::default(),
            head_sent: now,
            head_answered: None,
            digest_sent: now,
            catch: CatchUp::new(now),
        }
    }
}

/// The items of the bodies of a catch-up answer, the empty one that ends it
/// included.
/// Who the listing of a room names besides its lister, `me`, to keep it open:
/// the owner of its chain, once the room was handed over, then its moderators,
/// as `list_room` keeps them. The identifier of a listing is made from
/// its lister's key (decision 16): the room keeps it, and its lister signs it.
fn listed_staff(state: &RoomState, me: &PublicIdentity) -> Vec<PublicIdentity> {
    let mut staff: Vec<PublicIdentity> = Vec::new();
    for who in state.owner.iter().chain(&state.moderators) {
        if who != me && !staff.contains(who) {
            staff.push(*who);
        }
    }
    staff.truncate(akiba_proto::listing::MAX_MODERATORS);
    staff
}

fn bodies_of_items(bodies: Vec<RoomBody>) -> impl Iterator<Item = Vec<RoomItem>> {
    bodies.into_iter().filter_map(|body| match body {
        RoomBody::Items(items) => Some(items),
        _ => None,
    })
}

/// The messages of a body, as the other side counts them.
fn messages_in(body: &PublicBody) -> usize {
    match body {
        PublicBody::Live { .. } => 1,
        PublicBody::Items(items) => items.len(),
        _ => 0,
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Commands.

    /// Lists a new public room: it is followed once its listing is signed.
    pub(super) fn create_public_room(&mut self, name: RoomName) {
        let salt = *crate::random::<32>();
        self.list_room(
            salt,
            ListingKind::Public,
            name,
            Topic::default(),
            Vec::new(),
        );
    }

    /// Enters the public room `name` of the directory.
    pub(super) fn join_public(
        &mut self,
        name: RoomName,
        owner: Option<Fingerprint>,
    ) -> Result<(), UserError> {
        let entry = self.entry_named(ListingKind::Public, &name, owner)?;
        self.enter_public(entry.listing.id)
    }

    /// Enters the public room of the listing `id` of the directory.
    pub(super) fn join_listing(&mut self, id: ListingId) -> Result<(), UserError> {
        let entry = self.entry_of(ListingKind::Public, id)?;
        self.enter_public(entry.listing.id)
    }

    fn enter_public(&mut self, id: ListingId) -> Result<(), UserError> {
        let wall = self.local.clock.wall();
        let me = self.local.me();
        if let Some(room) = self.public_rooms.book.get(&id) {
            if banned(room.chain.state(), &me) {
                return Err(UserError::RoomRight);
            }
            if !self.public_open(&room.listing.listing, room.chain.state(), wall) {
                return Err(UserError::RoomClosed);
            }
            return match self.public_rooms.runs.get_mut(&id) {
                // Kicked: back in the session.
                Some(run) if run.out => {
                    run.out = false;
                    run.attended = None;
                    self.show_public_rooms();
                    Ok(())
                }
                _ => Err(UserError::AlreadyInRoom),
            };
        }
        let listing = self.directory.book().listing(&id).cloned();
        let listing = listing.ok_or(UserError::NoSuchRoom)?;
        let genesis = RoomState::public(listing.listing.name.clone(), listing.listing.owner);
        let chain = PublicChain::new(id, genesis).map_err(|_| UserError::Internal)?;
        // Not followed yet: the listing is all there is to go by.
        let staff = public_staff(&listing.listing, None);
        if !self.open_with(&id, &staff, chain.state(), wall) {
            return Err(UserError::RoomClosed);
        }
        self.public_rooms
            .book
            .follow(&self.local.store, listing.clone(), chain)?;
        self.follow_listing(listing);
        let run = PublicRun::new(id, self.now());
        self.public_rooms.runs.insert(id, run);
        debug!("public room entered");
        self.show_public_rooms();
        self.attend(id, self.now());
        self.plan_public_mesh(id);
        Ok(())
    }

    /// Leaves a public room: its links close and its record goes; its
    /// messages stay until they expire or are erased.
    pub(super) fn leave_public(&mut self, id: ListingId) -> Result<(), UserError> {
        let me = self.local.me();
        let owner_now = (self.public_rooms.book.get(&id))
            .map(|room| (room.chain.state().owner).unwrap_or(room.listing.listing.owner));
        if owner_now == Some(me) {
            return Err(UserError::OwnerCannotLeave);
        }
        if self.handover_pending(id) {
            return Err(UserError::HandoverPending);
        }
        // Whoever is gone announces nothing: the listing it signed last stays.
        self.unlist_room(&id);
        self.cut_room_links(id, |_| true);
        self.public_rooms.runs.remove(&id);
        self.public_rooms.calls.retain(|(room, _), _| *room != id);
        self.public_rooms.book.unfollow(&self.local.store, &id)?;
        self.unfollow_listing(&id);
        self.show_public_rooms();
        Ok(())
    }

    /// Whether this profile handed the room over and leaving would lose it:
    /// no peer is known to hold the transfer, or the listing that names the
    /// new owner is still being solved.
    fn handover_pending(&self, id: ListingId) -> bool {
        let me = self.local.me();
        let Some(room) = self.public_rooms.book.get(&id) else {
            return false;
        };
        let handover = (room.chain.held())
            .map(|(op, _)| &op.op)
            .filter(|op| op.author == me && matches!(op.op, RoomOp::Transfer(_)))
            .map(|op| op.seq)
            .last();
        let Some(at) = handover else {
            return false;
        };
        let seen = (self.public_rooms.runs.get(&id)).map_or(0, |run| run.seen);
        // An operation of someone else after it shows it went out too.
        let after = usize::try_from(at).unwrap_or(usize::MAX);
        let built_on = room
            .chain
            .held()
            .skip(after)
            .any(|(op, _)| op.op.author != me);
        !(seen >= at || built_on) || self.listing_pending(&id)
    }

    /// Signs `body`, solves its work beside the runtime, then sends it: shown
    /// pending meanwhile.
    pub(super) fn send_public_message(
        &mut self,
        id: ListingId,
        mode: MessageMode,
        body: Body,
    ) -> Result<(), UserError> {
        let wall = self.local.clock.wall();
        let me = self.local.me();
        let Some(room) = self.public_rooms.book.get(&id) else {
            return Err(UserError::NotInRoom);
        };
        let hasty = self.hasty;
        let Some(run) = self.public_rooms.runs.get(&id) else {
            return Err(UserError::NotInRoom);
        };
        if run.out {
            return Err(UserError::NotInRoom);
        }
        if run.held.len() + run.solving >= MAX_HELD && !hasty {
            return Err(UserError::TooManyWaiting);
        }
        // Without it, no peer would take the message (plan 5, decision 13).
        if self.work.get().is_none() {
            return Err(UserError::ProfileWorkPending);
        }
        let state = room.chain.state();
        if !self.public_open(&room.listing.listing, state, wall) {
            return Err(UserError::RoomClosed);
        }
        if body.char_count() > MAX_PUBLIC_CHARS {
            return Err(UserError::MessageTooLong);
        }
        // A hasty app sends it all the same: the others refuse it.
        if !hasty && let Some(until) = muted_until(state, &me, wall) {
            return Err(UserError::Muted { until });
        }
        if !mode.is_ephemeral() && catch_up::ephemeral_only(state, wall) {
            return Err(UserError::EphemeralOnly);
        }
        let Some(run) = self.public_rooms.runs.get_mut(&id) else {
            return Err(UserError::NotInRoom);
        };
        // Signed at the time it may go, as the others count signed times; a
        // repeat they would refuse is not sent (plan 5, task 14). Last, as it
        // is kept.
        let sent = match hasty {
            true => wall,
            false => (run.outgoing.plan(text_hash(&body), wall)).ok_or(UserError::Repeated)?,
        };
        let mode = clamp(mode, state.settings.max_lifetime);
        let room_id = RoomId::public(&id);
        let identity = &self.local.profile.identity;
        let msg = SignedMessage::sign(identity, room_id, sent, mode, body)?;
        run.solving += 1;
        self.show_message(view(&msg, MessageState::Pending));
        let inbox = self.inbox.clone();
        tokio::task::spawn_blocking(move || {
            let worked = PublicMessage::solve(msg);
            let _ = inbox.blocking_send(Inbox::MessageWork(id, Box::new(worked)));
        });
        Ok(())
    }

    /// The work of an own message is done: it is sent, or held while the
    /// others would refuse it for its rate, and the person warned.
    pub(super) fn on_message_work(&mut self, id: ListingId, m: PublicMessage) {
        let (now, wall, hasty) = (self.now(), self.local.clock.wall(), self.hasty);
        let Some(run) = self.public_rooms.runs.get_mut(&id) else {
            return;
        };
        run.solving = run.solving.saturating_sub(1);
        let ahead = m.msg.message.sent_at.0.saturating_sub(wall.0);
        let at = now.saturating_add(Duration::from_millis(ahead));
        let free = run.held.is_empty() && run.outgoing.hold(now).is_none();
        if hasty || (at <= now && free) {
            self.send_own(id, m, now);
            return;
        }
        if run.held.is_empty() {
            self.out.push_back(Event::SlowDown {
                room: RoomId::public(&id),
            });
        }
        // The work of two messages may end out of order.
        let i = run.held.partition_point(|w| w.at <= at);
        let m = Box::new(m);
        run.held.insert(i, Waiting { m, at });
    }

    /// Own messages held, sent once their time has come and the rate of
    /// their room allows.
    fn release_held(&mut self, id: ListingId, now: Duration) {
        loop {
            let Some(run) = self.public_rooms.runs.get_mut(&id) else {
                return;
            };
            if run.outgoing.hold(now).is_some() || run.held.front().is_none_or(|w| w.at > now) {
                return;
            }
            let Some(w) = run.held.pop_front() else {
                return;
            };
            self.send_own(id, *w.m, now);
        }
    }

    /// Whether an own message, checked when it was written, may still go: a
    /// mute, a closed room or a new rule may have come since.
    fn may_still_send(
        &self,
        id: &ListingId,
        state: &RoomState,
        m: &PublicMessage,
    ) -> Result<(), UserError> {
        let wall = self.local.clock.wall();
        let in_room = (self.public_rooms.runs.get(id)).is_some_and(|run| !run.out);
        let Some(room) = self.public_rooms.book.get(id).filter(|_| in_room) else {
            return Err(UserError::NotInRoom);
        };
        if !self.public_open(&room.listing.listing, state, wall) {
            return Err(UserError::RoomClosed);
        }
        if let Some(until) = muted_until(state, &self.local.me(), wall) {
            return Err(UserError::Muted { until });
        }
        if !m.msg.message.mode.is_ephemeral() && catch_up::ephemeral_only(state, wall) {
            return Err(UserError::EphemeralOnly);
        }
        Ok(())
    }

    /// An own message that can no longer go: refused, and the person told
    /// why. Those held after it are refused with it when none of them may go
    /// either (out of the room, the room closed, muted); for a permanent
    /// message in a room for ephemeral ones only, the others stay held and
    /// are checked each in turn.
    fn refuse_own(&mut self, id: ListingId, key: MessageKey, error: UserError) {
        self.out.push_back(Event::Refused(key));
        if error != UserError::EphemeralOnly
            && let Some(run) = self.public_rooms.runs.get_mut(&id)
        {
            for w in run.held.drain(..) {
                self.out.push_back(Event::Refused(w.m.msg.key()));
            }
        }
        self.out.push_back(Event::Error(error));
    }

    /// An own message: kept, then sent, if it may still go.
    fn send_own(&mut self, id: ListingId, m: PublicMessage, now: Duration) {
        let key = m.msg.key();
        let Some(state) = self.room_state(&id) else {
            return;
        };
        if !self.hasty
            && let Err(error) = self.may_still_send(&id, &state, &m)
        {
            self.refuse_own(id, key, error);
            return;
        }
        let Some(run) = self.public_rooms.runs.get_mut(&id) else {
            return;
        };
        run.outgoing.sent(now);
        run.live.take_own(&m, now);
        self.keep_public(&m, &state);
        self.out.push_back(Event::Delivered(key));
        self.relay_public(
            id,
            None,
            &PublicBody::Live {
                key,
                msg: Box::new(m),
            },
        );
    }

    /// A change of the room by its owner or a moderator: signed on the head
    /// of its chain, then sent.
    pub(super) fn change_public(&mut self, id: ListingId, op: RoomOp) -> Result<(), UserError> {
        let (me, wall) = (self.local.me(), self.local.clock.wall());
        let Some(room) = self.public_rooms.book.get_mut(&id) else {
            return Err(UserError::NotInRoom);
        };
        match room.chain.state().apply_public(me, &op) {
            Ok(_) => {}
            Err(OpRefusal::NothingToDo) if matches!(op, RoomOp::Mute { .. }) => {
                return Err(UserError::AlreadyMuted);
            }
            Err(OpRefusal::NothingToDo) => return Ok(()),
            Err(refusal) => return Err(refusal.into()),
        }
        let (seq, prev) = room.chain.head();
        let op = PublicOp {
            room: id,
            seq: seq + 1,
            prev,
            op,
            author: me,
            at: wall,
        };
        let signed = SignedPublicOp::sign(&self.local.profile.identity, op);
        if !matches!(room.chain.offer(signed.clone(), wall), Applied::New) {
            debug!("own room change not taken");
            return Err(UserError::Internal);
        }
        PublicRoomBook::save(&self.local.store, room)?;
        self.relay_ops(id, None, std::slice::from_ref(&signed));
        self.ops_taken(id, std::slice::from_ref(&signed));
        Ok(())
    }

    pub(super) fn mute_public(
        &mut self,
        id: ListingId,
        who: PublicIdentity,
    ) -> Result<(), UserError> {
        let until = mute_until(self.local.clock.wall());
        self.change_public(id, RoomOp::Mute { who, until })
    }

    // The room and its listing.

    /// The listing of a room of this node is signed: an owned public room is
    /// followed, from its genesis, or its listing renewed.
    pub(super) fn public_listing_signed(&mut self, listing: &SignedListing) {
        let me = self.local.me();
        let l = &listing.listing;
        if l.kind != ListingKind::Public || l.owner != me {
            return;
        }
        let id = l.id;
        if let Some(room) = self.public_rooms.book.get_mut(&id) {
            room.listing = listing.clone();
            if PublicRoomBook::save(&self.local.store, room).is_err() {
                warn!("public room listing not saved");
            }
            self.follow_listing(listing.clone());
            return;
        }
        let genesis = RoomState::public(l.name.clone(), me);
        let Ok(chain) = PublicChain::new(id, genesis) else {
            return;
        };
        let followed = (self.public_rooms.book).follow(&self.local.store, listing.clone(), chain);
        match followed {
            Ok(()) => {
                self.follow_listing(listing.clone());
                let run = PublicRun::new(id, self.now());
                self.public_rooms.runs.insert(id, run);
                debug!("public room created");
                self.show_public_rooms();
                self.attend(id, self.now());
            }
            Err(e) => {
                warn!(error = ?e, "public room not created");
                self.out.push_back(Event::Error(UserError::from(e)));
            }
        }
    }

    /// Listings newly taken by the directory: those of rooms followed are
    /// kept with them, so that they outlive a restart.
    pub(super) fn public_listings_heard(&mut self, ids: &[ListingId]) {
        for id in ids {
            let Some(listing) = self.directory.book().listing(id).cloned() else {
                continue;
            };
            // Held before the room was followed here: marked now.
            if self.public_rooms.book.get(id).is_some() {
                self.follow_listing(listing.clone());
            }
            if let Err(e) = (self.public_rooms.book).renew_listing(&self.local.store, &listing) {
                warn!(error = ?e, "public room listing not saved");
            }
        }
    }

    /// At start: the rooms this node lists are listed again; the listings
    /// kept with the others are offered to the directory; every room is
    /// shown.
    pub(super) fn open_public_rooms(&mut self) {
        let me = self.local.me();
        let rooms: Vec<(SignedListing, RoomState)> = (self.public_rooms.book.iter())
            .map(|room| (room.listing.clone(), room.chain.state().clone()))
            .collect();
        for (signed, state) in rooms {
            if signed.listing.owner != me {
                self.offer_kept_listing(signed);
                continue;
            }
            let listing = signed.listing;
            let (salt, name) = (listing.salt, listing.name);
            let (kind, staff) = (ListingKind::Public, listed_staff(&state, &me));
            self.list_room(salt, kind, name, state.topic, staff);
        }
        self.show_public_rooms();
    }

    /// Whether a room followed takes messages: its owner or a moderator, as
    /// its chain says, is online, as their beacons say, or this node is one
    /// of them.
    fn public_open(&self, listing: &Listing, state: &RoomState, wall: Timestamp) -> bool {
        self.open_with(
            &listing.id,
            &public_staff(listing, Some(state)),
            state,
            wall,
        )
    }

    fn open_with(
        &self,
        id: &ListingId,
        staff: &[PublicIdentity],
        state: &RoomState,
        wall: Timestamp,
    ) -> bool {
        let me = self.local.me();
        let last = if staff.contains(&me) {
            Some(wall)
        } else {
            (staff.iter())
                .filter_map(|who| self.directory.book().beacon(id, who))
                .map(|b| b.beacon.at)
                .max()
        };
        is_open(state, RoomKind::Public, last, wall)
    }

    pub(super) fn show_public_rooms(&mut self) {
        let wall = self.local.clock.wall();
        let me = self.local.me();
        let rooms = &self.public_rooms;
        let views: Vec<PublicRoomView> = (rooms.book.iter())
            .filter_map(|room| {
                let run = rooms.runs.get(&room.id()).filter(|run| !run.out)?;
                let state = room.chain.state();
                Some(PublicRoomView {
                    listing: room.id(),
                    room: RoomId::public(&room.id()),
                    name: state.name.clone(),
                    topic: state.topic.clone(),
                    owner: state.owner.unwrap_or(room.listing.listing.owner),
                    owned: state.owner.unwrap_or(room.listing.listing.owner) == me,
                    open: self.public_open(&room.listing.listing, state, wall),
                    present: present_with(&run.live, wall, &me),
                    max_lifetime: state.settings.max_lifetime,
                    ephemeral_only: state.settings.ephemeral_since.is_some(),
                })
            })
            .collect();
        if views != self.public_rooms.shown {
            self.public_rooms.shown = views.clone();
            self.out.push_back(Event::PublicRooms(views));
        }
    }

    // The tick.

    pub(super) fn tick_public_rooms(&mut self, now: Duration) {
        let wall = self.local.clock.wall();
        self.public_rooms.pauses.retain(|_, until| now < *until);
        self.sync_public_staff();
        let ids: Vec<ListingId> = self.public_rooms.runs.keys().copied().collect();
        for id in ids {
            if let Some(run) = self.public_rooms.runs.get_mut(&id) {
                run.live.expire(wall);
            }
            self.release_held(id, now);
            self.attend(id, now);
            self.plan_public_mesh(id);
        }
        let links: Vec<u64> = self.public_rooms.links.keys().copied().collect();
        for link in links {
            self.tick_room_link(link, now);
        }
        self.show_public_rooms();
    }

    /// This node's attendance, signed again when due and sent to every link.
    fn attend(&mut self, id: ListingId, now: Duration) {
        let due = (self.public_rooms.runs.get(&id)).is_some_and(|run| {
            !run.out && run.attended.is_none_or(|at| now >= at + ATTENDANCE_PERIOD)
        });
        if !due {
            return;
        }
        let Some(signed) = self.own_attendance(id) else {
            return;
        };
        let (me, wall) = (self.local.me(), self.local.clock.wall());
        let rooms = &mut self.public_rooms;
        let (Some(room), Some(run)) = (rooms.book.get(&id), rooms.runs.get_mut(&id)) else {
            return;
        };
        rooms.profiles.trust(&me, &signed.attendance.profile_work);
        run.attended = Some(now);
        let state = room.chain.state();
        if let Err(refusal) = (run.live).offer_attendance(&signed, state, &mut rooms.profiles, wall)
        {
            debug!(?refusal, "own attendance not taken");
        }
        self.relay_public(id, None, &PublicBody::Attendance(Box::new(signed)));
    }

    fn own_attendance(&self, id: ListingId) -> Option<SignedAttendance> {
        if !self.public.is_up() {
            return None;
        }
        let address = OnionKey::from_bytes(&self.public.address().to_bytes())?;
        let profile_work = self.work.get()?;
        let attendance = Attendance {
            room: id,
            by: self.local.me(),
            nick: self.local.profile.nick.clone(),
            address,
            contact_key: self.public.contact_public().clone(),
            profile_work,
            at: self.local.clock.wall(),
        };
        Some(SignedAttendance::sign(
            &self.local.profile.identity,
            attendance,
        ))
    }

    fn tick_room_link(&mut self, link_id: u64, now: Duration) {
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return;
        };
        let room = link.room;
        link.catch.tick(now);
        let head = now >= link.head_sent + HEAD_PERIOD;
        let digest = now >= link.digest_sent + DIGEST_PERIOD;
        if head {
            link.head_sent = now;
        }
        if digest {
            link.digest_sent = now;
        }
        if head {
            self.send_head(link_id, room);
        }
        if digest {
            self.send_digest(link_id, room);
        }
        self.ask_more(link_id, now);
    }

    // The mesh.

    fn plan_public_mesh(&mut self, id: ListingId) {
        let (now, wall, me) = (self.now(), self.local.clock.wall(), self.local.me());
        if !self.public.is_up() || !self.public_rooms.hosts(&id) {
            return;
        }
        let Some(room) = self.public_rooms.book.get(&id) else {
            return;
        };
        // Linked while the listing or the chain names someone online: a
        // newcomer links to learn the chain, which alone then says whether
        // the room is open to write in.
        let (listing, state) = (&room.listing.listing, room.chain.state());
        let mut staff = public_staff(listing, None);
        staff.extend(public_staff(listing, Some(state)));
        if !self.open_with(&id, &staff, state, wall) {
            return;
        }
        // Those present, then those who announce the room.
        let mut callable: HashMap<[u8; 32], (PublicIdentity, OnionKey)> = HashMap::new();
        if let Some(run) = self.public_rooms.runs.get(&id) {
            for a in run.live.present(wall) {
                callable.insert(a.who.to_bytes(), (a.who, a.address));
            }
        }
        let entry = (self.directory.book().entries(wall).into_iter()).find(|e| e.listing.id == id);
        for b in entry.map(|e| e.announcers).unwrap_or_default() {
            callable.entry(b.by.to_bytes()).or_insert((b.by, b.address));
        }
        let rooms = &mut self.public_rooms;
        callable.remove(&me.to_bytes());
        callable.retain(|_, (who, _)| !rooms.pauses.contains_key(&(id, *who)));
        let linked: Vec<LinkInfo> = (rooms.links.values())
            .filter(|l| l.room == id)
            .map(|l| LinkInfo {
                peer: l.peer.to_bytes(),
                called: l.called,
                since: l.since,
            })
            .collect();
        let mut members: Vec<[u8; 32]> = callable.keys().copied().collect();
        members.extend(linked.iter().map(|l| l.peer));
        members.sort_unstable();
        members.dedup();
        let ringing: Vec<[u8; 32]> = (rooms.calls.keys())
            .filter(|(room, _)| *room == id)
            .map(|(_, who)| who.to_bytes())
            .collect();
        let Some(run) = rooms.runs.get_mut(&id) else {
            return;
        };
        let plan = (run.mesh).plan_with(Rules::Public, &members, &linked, &ringing, now, || {
            *crate::random::<32>()
        });
        let free = MAX_ROOM_CALLS.saturating_sub(rooms.calls.len());
        let due: Vec<(PublicIdentity, OnionKey)> = (plan.call.iter())
            .filter_map(|key| callable.get(key).copied())
            .take(free)
            .collect();
        if let Some(key) = plan.close {
            let close: Vec<u64> = (rooms.links.iter())
                .filter(|(_, l)| l.room == id && l.peer.to_bytes() == key)
                .map(|(link, _)| *link)
                .collect();
            for link in close {
                debug!("public room link let go for another");
                self.cut_room_link(link);
            }
        }
        for (who, address) in due {
            self.call_room_peer(id, who, address);
        }
    }

    fn call_room_peer(&mut self, id: ListingId, who: PublicIdentity, address: OnionKey) {
        let Ok(peer) = OnionAddress::from_bytes(&address.to_bytes()) else {
            return;
        };
        let number = self.new_id();
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &peer, &ROOM_CALL).await;
            let called = Inbox::PublicRoomCalled(id, who, peer, number, stream);
            let _ = inbox.send(called).await;
        });
        let call = RoomCall {
            number,
            task: Some(task),
        };
        self.public_rooms.calls.insert((id, who), call);
    }

    pub(super) fn on_public_room_called(
        &mut self,
        id: ListingId,
        who: PublicIdentity,
        peer: OnionAddress,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        let key = (id, who);
        if (self.public_rooms.calls.get(&key)).is_none_or(|call| call.number != number) {
            return;
        }
        let stream = match stream {
            Ok(stream) if self.public_rooms.hosts(&id) => stream,
            Ok(_) => {
                self.public_rooms.calls.remove(&key);
                return;
            }
            Err(e) => {
                let reason = connect_error_kind(&e);
                debug!(reason, "public room peer not reached");
                return self.public_call_failed(id, who);
            }
        };
        if let Some(call) = self.public_rooms.calls.get_mut(&key) {
            call.task = None;
        }
        let (auth, frames) = PublicClientAuth::room(&self.local.profile.identity, id, peer);
        let (link_id, link) = self.connect_within(stream, None, MAX_PUBLIC_FRAME_BYTES);
        if !frames.into_iter().all(|frame| link.send(frame)) {
            return self.public_call_failed(id, who);
        }
        let deadline = Some(self.now() + AUTH_TIMEOUT);
        let stage = Stage::PublicOutgoing(id, who, Box::new(auth));
        self.keep(link_id, link, deadline, stage);
    }

    fn public_call_failed(&mut self, id: ListingId, who: PublicIdentity) {
        self.public_rooms.calls.remove(&(id, who));
        let until = self.now() + ROOM_PAUSE;
        self.public_rooms.pauses.insert((id, who), until);
    }

    pub(super) fn on_public_outgoing(
        &mut self,
        link_id: u64,
        link: Link,
        deadline: Option<Duration>,
        (id, who, mut auth): (ListingId, PublicIdentity, Box<PublicClientAuth>),
        frame: Option<Vec<u8>>,
    ) {
        let Some(frame) = frame else {
            return self.public_call_failed(id, who);
        };
        let step = match auth.on_frame(&self.local.profile.identity, &frame) {
            Ok(step) => step,
            Err(reason) => {
                debug!(?reason, "public room call refused");
                return self.public_call_failed(id, who);
            }
        };
        if !step.send.is_none_or(|frame| link.send(frame)) {
            return self.public_call_failed(id, who);
        }
        match step.link {
            None => {
                let stage = Stage::PublicOutgoing(id, who, auth);
                self.keep(link_id, link, deadline, stage);
            }
            Some(public_link) if public_link.peer() == Some(who) => {
                self.public_rooms.calls.remove(&(id, who));
                let idle = Some(self.now() + super::public::PUBLIC_IDLE);
                let stage = Stage::PublicLinked(Box::new(public_link));
                self.keep(link_id, link, idle, stage);
                self.public_room_linked(link_id, id, who, true);
            }
            // Someone else answers at this address.
            Some(_) => self.public_call_failed(id, who),
        }
    }

    pub(super) fn on_public_outgoing_deadline(&mut self, id: ListingId, who: PublicIdentity) {
        debug!("public room call: no answer");
        self.public_call_failed(id, who);
    }

    /// A room link that came in: within the places of the room, else turned
    /// away with some of those present, to call them instead.
    pub(super) fn admit_room_link(
        &mut self,
        link_id: u64,
        room: ListingId,
        peer: Option<PublicIdentity>,
    ) -> bool {
        let Some(peer) = peer else {
            return false;
        };
        let links = || (self.public_rooms.links.values()).filter(|l| l.room == room);
        let incoming = links().filter(|l| !l.called).count();
        let all = links().count();
        if incoming >= Rules::Public.max_incoming() || !Rules::Public.accepts(all) {
            let wall = self.local.clock.wall();
            let present = (self.public_rooms.runs.get(&room))
                .map(|run| run.live.attendances(wall))
                .unwrap_or_default();
            for a in present.into_iter().take(BUSY_ATTENDANCES) {
                self.send_public(link_id, &PublicBody::Attendance(Box::new(a)));
            }
            self.send_public(link_id, &PublicBody::Busy);
            debug!("public room link refused: all places taken");
            return false;
        }
        self.public_room_linked(link_id, room, peer, false)
    }

    /// A room link is up, either way: one link per peer and room, the one
    /// called by the smaller identity. Whether this one is kept.
    fn public_room_linked(
        &mut self,
        link_id: u64,
        room: ListingId,
        peer: PublicIdentity,
        called: bool,
    ) -> bool {
        let me = self.local.me();
        let caller = |called: bool| {
            if called {
                me.to_bytes()
            } else {
                peer.to_bytes()
            }
        };
        let twin = (self.public_rooms.links.iter())
            .find(|(_, l)| l.room == room && l.peer == peer)
            .map(|(id, l)| (*id, l.called));
        if let Some((twin, twin_called)) = twin {
            if caller(called) < caller(twin_called) {
                self.cut_room_link(twin);
            } else {
                self.connections.remove(&link_id);
                return false;
            }
        }
        let now = self.now();
        let link = RoomLink::new(room, peer, called, now);
        self.public_rooms.links.insert(link_id, link);
        debug!(connection = link_id, "public room link up");
        let wall = self.local.clock.wall();
        let present = (self.public_rooms.runs.get(&room))
            .map(|run| run.live.attendances(wall))
            .unwrap_or_default();
        for a in present.into_iter().take(LINK_ATTENDANCES) {
            self.send_room(link_id, &PublicBody::Attendance(Box::new(a)));
        }
        self.send_head(link_id, room);
        self.send_digest(link_id, room);
        true
    }

    /// The link `link_id` closed, or is closed: it is forgotten.
    pub(super) fn public_room_link_over(&mut self, link_id: u64) {
        if self.public_rooms.links.remove(&link_id).is_some() {
            debug!(connection = link_id, "public room link over");
        }
    }

    fn cut_room_link(&mut self, link_id: u64) {
        self.connections.remove(&link_id);
        self.public_room_link_over(link_id);
    }

    fn cut_room_links(&mut self, room: ListingId, which: impl Fn(&PublicIdentity) -> bool) {
        let cut: Vec<u64> = (self.public_rooms.links.iter())
            .filter(|(_, l)| l.room == room && which(&l.peer))
            .map(|(id, _)| *id)
            .collect();
        for link in cut {
            self.cut_room_link(link);
        }
    }

    // Sending.

    /// Sends `body` on a room link within its pace; false if not sent.
    fn send_room(&mut self, link_id: u64, body: &PublicBody) -> bool {
        let now = self.now();
        let n = messages_in(body);
        if !self.room_paced(link_id, 1, n) {
            return false;
        }
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return false;
        };
        link.frames.hit(now, usize::MAX);
        link.messages.hit_many(now, n, usize::MAX);
        self.send_public(link_id, body)
    }

    /// Whether `frames` frames holding `messages` messages are within the
    /// pace of the link now.
    fn room_paced(&mut self, link_id: u64, frames: usize, messages: usize) -> bool {
        let now = self.now();
        (self.public_rooms.links.get_mut(&link_id)).is_some_and(|link| {
            link.frames.count(now).saturating_add(frames) <= ROOM_FRAMES
                && link.messages.count(now).saturating_add(messages) <= ROOM_MESSAGES
        })
    }

    /// Sends `body` to every link of the room but `from`.
    fn relay_public(&mut self, room: ListingId, from: Option<u64>, body: &PublicBody) {
        for link in self.room_links(room, from) {
            self.send_room(link, body);
        }
    }

    fn room_links(&self, room: ListingId, but: Option<u64>) -> Vec<u64> {
        (self.public_rooms.links.iter())
            .filter(|(id, l)| l.room == room && Some(**id) != but)
            .map(|(id, _)| *id)
            .collect()
    }

    fn send_head(&mut self, link_id: u64, room: ListingId) {
        let Some(r) = self.public_rooms.book.get(&room) else {
            return;
        };
        let (seq, hash) = r.chain.head();
        self.send_room(link_id, &PublicBody::Head { seq, hash });
    }

    /// The operations of a branch, by bodies of [`MAX_PUBLIC_BATCH`]: a
    /// smaller one, empty if need be, ends it.
    fn send_ops(&mut self, link_id: u64, ops: &[SignedPublicOp]) {
        // A whole branch or nothing: a part of one would be taken with the
        // next. The heads, compared again, ask for it later.
        let frames = ops.len() / MAX_PUBLIC_BATCH + 1;
        if !self.room_paced(link_id, frames, 0) {
            debug!("public room branch held back: link busy");
            return;
        }
        for chunk in ops.chunks(MAX_PUBLIC_BATCH) {
            if !self.send_room(link_id, &PublicBody::Ops(chunk.to_vec())) {
                return;
            }
        }
        if ops.len().is_multiple_of(MAX_PUBLIC_BATCH) {
            self.send_room(link_id, &PublicBody::Ops(Vec::new()));
        }
    }

    // Received.

    /// A body of a room link, bounded and within the link's limits.
    pub(super) fn on_room_body(&mut self, link_id: u64, room: ListingId, body: PublicBody) {
        let known = (self.public_rooms.links.get(&link_id)).is_some_and(|l| l.room == room);
        if !known || !self.public_rooms.hosts(&room) {
            // A room left, or a link turned away.
            return self.cut_room_link(link_id);
        }
        let ok = match body {
            PublicBody::Live { key, msg } => self.on_live(link_id, room, key, *msg),
            PublicBody::Attendance(a) => self.on_attendance(link_id, room, *a),
            PublicBody::Ops(ops) => self.on_ops(link_id, room, ops),
            PublicBody::Head { seq, hash } => self.on_head(link_id, room, seq, hash),
            PublicBody::Digest(digest) => self.on_room_digest(link_id, room, digest),
            PublicBody::KeysWanted(buckets) => self.serve_keys(link_id, room, &buckets),
            PublicBody::Keys(entries) => self.on_keys(link_id, room, entries),
            PublicBody::ItemsWanted(keys) => self.serve_items(link_id, room, &keys),
            PublicBody::Items(items) => self.on_items(link_id, room, items),
            PublicBody::Busy => {
                if let Some(link) = self.public_rooms.links.get(&link_id) {
                    let until = self.now() + ROOM_PAUSE;
                    self.public_rooms.pauses.insert((room, link.peer), until);
                }
                false
            }
            // Bodies of the directory or of requests: not of a room link.
            _ => false,
        };
        if !ok {
            self.cut_room_link(link_id);
        }
    }

    fn on_live(
        &mut self,
        link_id: u64,
        room: ListingId,
        key: MessageKey,
        m: PublicMessage,
    ) -> bool {
        if m.msg.key() != key {
            return false;
        }
        match self.take_public(room, &m, true) {
            Some(Taken::Relay) => {
                self.relay_public(
                    room,
                    Some(link_id),
                    &PublicBody::Live {
                        key,
                        msg: Box::new(m),
                    },
                );
                true
            }
            Some(Taken::Drop(Dropped::Invalid(_) | Dropped::Unbounded)) => {
                debug!("public message forged: link cut");
                false
            }
            Some(Taken::Keep | Taken::Drop(_)) | None => true,
        }
    }

    /// Checks `m`, then keeps it and shows it if it is new. Whatever is not
    /// kept here is not relayed either; `live` when it comes live, not
    /// caught up. The owner and the moderators are told when an author
    /// silenced here keeps writing: a ban is theirs to sign.
    fn take_public(&mut self, room: ListingId, m: &PublicMessage, live: bool) -> Option<Taken> {
        let (wall, mono, me) = (self.local.clock.wall(), self.now(), self.local.me());
        let (msg_room, author) = (m.msg.message.room, m.msg.message.author);
        let ephemeral = &self.local.ephemeral;
        let arrival = Arrival {
            live,
            ignored: self.local.ignored.contains(&author),
            held: crate::public_room::Held {
                author: ephemeral.author_count(&msg_room, &author),
            },
            ..Arrival::live(wall, mono)
        };
        let rooms = &mut self.public_rooms;
        let state = rooms.book.get(&room)?.chain.state().clone();
        let run = rooms.runs.get_mut(&room)?;
        // Writing again once silenced, not the message that silences.
        let silenced_before = run.live.auto_muted(&author, wall).is_some();
        let mut taken = run.live.take_message(&state, &rooms.profiles, m, arrival);
        if matches!(taken, Taken::Drop(Dropped::AutoMuted(_)))
            && silenced_before
            && live
            && (state.owner == Some(me) || state.moderators.contains(&me))
            && run.live.suggest_ban(&author, wall)
        {
            self.out.push_back(Event::SuggestBan {
                room: RoomId::public(&room),
                who: author,
            });
        }
        if matches!(taken, Taken::Relay | Taken::Keep) {
            match self.keep_public(m, &state) {
                true => self.show_message(view(&m.msg, MessageState::Received)),
                false => {
                    // Not held: no trace in the slow mode either.
                    if live && let Some(run) = self.public_rooms.runs.get_mut(&room) {
                        run.live.not_kept(m, wall);
                    }
                    taken = Taken::Drop(Dropped::Full);
                }
            }
        }
        Some(taken)
    }

    /// Ephemeral in memory, within the limits of a public room: past those
    /// of the room, room is made from the author who holds the most there,
    /// taken off the view
    /// ([`akiba_messages::ephemeral::EphemeralStore::make_room`]); permanent
    /// in the log, within its quota. Its work and its author's profile work,
    /// checked, are kept with it, to serve it again once its author is gone.
    /// Whether it was new: never without its author's profile work.
    fn keep_public(&mut self, worked: &PublicMessage, state: &RoomState) -> bool {
        let m = &worked.msg;
        let (room, author) = (m.message.room, m.message.author);
        let profile = match author == self.local.me() {
            true => self.work.get(),
            false => self.public_rooms.profiles.work(&author),
        };
        let Some(profile) = profile else {
            return false;
        };
        let work = Proofs {
            message: worked.work,
            profile,
        };
        if m.message.mode.is_ephemeral() {
            let ephemeral = &mut self.local.ephemeral;
            if ephemeral.author_count(&room, &author) >= MAX_AUTHOR_EPHEMERALS
                || ephemeral.knows(&m.key())
            {
                return false;
            }
            for key in ephemeral.make_room(&room, MAX_ROOM_EPHEMERALS) {
                if self.shown.remove(&key) {
                    self.out.push_back(Event::Expired(key));
                }
            }
            let ephemeral = &mut self.local.ephemeral;
            let kept = ephemeral.insert_worked(m.clone(), state.settings.max_lifetime, work);
            matches!(kept, Ok(InsertOutcome::Inserted))
        } else {
            if catch_up::ephemeral_only(state, m.message.sent_at) {
                return false;
            }
            let log = PermanentLog::new(&self.local.store);
            let kept = log.append_worked_with(m, &work, &Quota::ROOM);
            matches!(kept, Ok(AppendOutcome::Appended(_)))
        }
    }

    fn on_attendance(&mut self, link_id: u64, room: ListingId, a: SignedAttendance) -> bool {
        let wall = self.local.clock.wall();
        let rooms = &mut self.public_rooms;
        let (Some(r), Some(run)) = (rooms.book.get(&room), rooms.runs.get_mut(&room)) else {
            return true;
        };
        let state = r.chain.state();
        match run
            .live
            .offer_attendance(&a, state, &mut rooms.profiles, wall)
        {
            Ok(()) => {
                self.relay_public(room, Some(link_id), &PublicBody::Attendance(Box::new(a)));
                true
            }
            Err(
                AttendanceRefusal::Unbounded
                | AttendanceRefusal::WrongRoom
                | AttendanceRefusal::Invalid(_)
                | AttendanceRefusal::NoProfileWork,
            ) => {
                debug!("attendance forged: link cut");
                false
            }
            Err(_) => true,
        }
    }

    fn on_ops(&mut self, link_id: u64, room: ListingId, ops: Vec<SignedPublicOp>) -> bool {
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return true;
        };
        let last = ops.len() < MAX_PUBLIC_BATCH;
        link.gathering.extend(ops);
        if link.gathering.len() > MAX_PUBLIC_OPS {
            debug!("public room branch too long: link cut");
            return false;
        }
        if !last {
            return true;
        }
        let branch = std::mem::take(&mut link.gathering);
        if branch.is_empty() {
            return true;
        }
        let wall = self.local.clock.wall();
        let store = &self.local.store;
        let Some(r) = self.public_rooms.book.get_mut(&room) else {
            return true;
        };
        let (held, head) = r.chain.head();
        match r.chain.offer_branch(branch.clone(), wall) {
            Applied::New => {
                if PublicRoomBook::save(store, r).is_err() {
                    warn!("public room operations not saved");
                }
                // The branch may start with operations held already: their
                // effect is not applied a second time.
                let new: Vec<_> = (branch.iter().filter(|op| op.op.seq > held))
                    .cloned()
                    .collect();
                self.relay_ops(room, Some(link_id), &branch);
                self.ops_taken(room, &new);
                true
            }
            Applied::Conflict { kept, dropped } => {
                // A head unchanged: the branch kept is the own one, applied
                // already.
                let replaced = r.chain.head() != (held, head);
                // Own operations of the branch that lost are signed again on
                // the one kept.
                let again = r
                    .chain
                    .propose_again(&self.local.profile.identity, &dropped);
                let mut proposed = Vec::new();
                for op in again {
                    if matches!(r.chain.offer(op.clone(), wall), Applied::New) {
                        proposed.push(op);
                    }
                }
                if PublicRoomBook::save(store, r).is_err() {
                    warn!("public room operations not saved");
                }
                // The branch kept goes to every link, the one that sent the
                // other too: the losing one never leaves this node.
                self.relay_ops(room, None, &kept);
                if replaced {
                    self.ops_taken(room, &kept);
                }
                if !proposed.is_empty() {
                    self.relay_ops(room, None, &proposed);
                    self.ops_taken(room, &proposed);
                }
                true
            }
            Applied::Old | Applied::Refused(_) => true,
            Applied::Invalid(_) => {
                debug!("public room branch invalid: link cut");
                false
            }
        }
    }

    /// Sends a branch on to the room's links, but the one it came from.
    fn relay_ops(&mut self, room: ListingId, from: Option<u64>, ops: &[SignedPublicOp]) {
        for link in self.room_links(room, from) {
            self.send_ops(link, ops);
        }
    }

    /// The effect on the session of operations newly on the chain.
    fn ops_taken(&mut self, room: ListingId, ops: &[SignedPublicOp]) {
        let me = self.local.me();
        for op in ops {
            let who = match &op.op.op {
                RoomOp::Kick(who) => *who,
                RoomOp::Ban { who, .. } => {
                    self.purge_author(room, who);
                    *who
                }
                // Told to the one muted, while it holds.
                RoomOp::Mute { who, until } if *who == me => {
                    if *until > self.local.clock.wall() {
                        self.out.push_back(Event::Muted {
                            room: RoomId::public(&room),
                            until: *until,
                        });
                    }
                    continue;
                }
                RoomOp::Mute { who, until } => {
                    if *until > self.local.clock.wall() {
                        self.purge_author(room, who);
                    }
                    continue;
                }
                _ => continue,
            };
            if who == me {
                debug!("put out of a public room");
                self.cut_room_links(room, |_| true);
                if let Some(run) = self.public_rooms.runs.get_mut(&room) {
                    run.out = true;
                }
            } else {
                if let Some(run) = self.public_rooms.runs.get_mut(&room) {
                    run.live.forget(&who);
                }
                self.cut_room_links(room, |peer| *peer == who);
            }
        }
        self.sync_public_staff();
        self.show_public_rooms();
    }

    /// Takes the ephemeral messages of `who`, banned or muted in `room`, off
    /// the store and the view, so that they hold no room any more. Their keys
    /// stay known: never taken again. Permanent messages stay.
    fn purge_author(&mut self, room: ListingId, who: &PublicIdentity) {
        if *who == self.local.me() {
            return;
        }
        for key in self
            .local
            .ephemeral
            .remove_author(&RoomId::public(&room), who)
        {
            if self.shown.remove(&key) {
                self.out.push_back(Event::Expired(key));
            }
        }
    }

    /// The beacons follow the chain: its owner and its moderators announce the
    /// room as long as the chain names them (and they are not put out), so the
    /// room stays open without its lister; the lister lists the room again
    /// when they or its topic change, so that the beacons of the new ones are
    /// taken. A room handed over keeps its listing: its new owner is named in
    /// it as those who keep it open are.
    fn sync_public_staff(&mut self) {
        let me = self.local.me();
        let rooms: Vec<(Listing, RoomState, bool)> = (self.public_rooms.book.iter())
            .map(|room| {
                let id = room.listing.listing.id;
                let out = (self.public_rooms.runs.get(&id)).is_none_or(|run| run.out);
                (
                    room.listing.listing.clone(),
                    room.chain.state().clone(),
                    out,
                )
            })
            .collect();
        for (listing, state, out) in rooms {
            if listing.owner == me {
                let staff = listed_staff(&state, &me);
                if listing.moderators != staff || listing.topic != state.topic {
                    let kind = ListingKind::Public;
                    let (salt, name) = (listing.salt, listing.name);
                    self.list_room(salt, kind, name, state.topic, staff);
                }
            } else if !out && (state.owner == Some(me) || state.moderators.contains(&me)) {
                self.announce_room(listing.id);
            } else {
                self.unlist_room(&listing.id);
            }
        }
    }

    /// The head of the other side: if this side is ahead, it is sent what it
    /// lacks, from where both agree, else the whole chain.
    fn on_head(&mut self, link_id: u64, room: ListingId, seq: u64, hash: [u8; 32]) -> bool {
        let now = self.now();
        let Some(r) = self.public_rooms.book.get(&room) else {
            return true;
        };
        let head = r.chain.head();
        let agreed = usize::try_from(seq)
            .ok()
            .and_then(|seq| seq.checked_sub(1))
            .and_then(|n| r.chain.held().nth(n))
            .is_some_and(|(_, held)| *held == hash);
        if agreed && let Some(run) = self.public_rooms.runs.get_mut(&room) {
            run.seen = run.seen.max(seq);
        }
        if head == (seq, hash) || head.0 < seq {
            return true;
        }
        let Some(r) = self.public_rooms.book.get(&room) else {
            return true;
        };
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return true;
        };
        if link.head_answered.is_some_and(|at| now < at + RATE_PERIOD) {
            return true;
        }
        link.head_answered = Some(now);
        let ops = r.chain.since(if agreed { seq } else { 0 });
        self.send_ops(link_id, &ops);
        true
    }

    // The catch-up.

    /// What this node takes: the ephemeral messages of the last 24 h, the
    /// permanent ones as "History for new members" says.
    fn own_since(&self, state: &RoomState) -> Since {
        let wall = self.local.clock.wall();
        let day = u64::try_from(EPHEMERAL_HISTORY.as_millis()).unwrap_or(u64::MAX);
        let day = Timestamp(wall.0.saturating_sub(day));
        let permanent = if state.settings.history {
            Timestamp(0)
        } else {
            day
        };
        Since {
            ephemeral: day,
            permanent,
        }
    }

    /// What the peer of `link_id` is sent: what it said it takes, within what
    /// this node takes.
    fn peer_since(&self, link_id: u64, state: &RoomState) -> Since {
        let own = self.own_since(state);
        let said = (self.public_rooms.links.get(&link_id)).and_then(|l| l.catch.said());
        said.map_or(own, |said| own.narrow(said))
    }

    fn room_state(&self, room: &ListingId) -> Option<RoomState> {
        (self.public_rooms.book.get(room)).map(|r| r.chain.state().clone())
    }

    fn send_digest(&mut self, link_id: u64, room: ListingId) {
        let Some(state) = self.room_state(&room) else {
            return;
        };
        let (since, own) = (self.peer_since(link_id, &state), self.own_since(&state));
        let id = RoomId::public(&room);
        let mut env = self.local.room_env();
        match catch_up::digest_within(&mut env, &id, since, own, DIGEST_BUCKETS) {
            Ok(digest) => {
                self.send_room(link_id, &PublicBody::Digest(digest));
            }
            Err(e) => warn!(error = ?e, "public room digest not made"),
        }
    }

    fn on_room_digest(&mut self, link_id: u64, room: ListingId, digest: RoomDigest) -> bool {
        let Some(state) = self.room_state(&room) else {
            return true;
        };
        let own = self.own_since(&state);
        let id = RoomId::public(&room);
        let mut env = self.local.room_env();
        let Ok(ours) = catch_up::digest_for(&mut env, &id, own, own) else {
            return true;
        };
        if let Some(link) = self.public_rooms.links.get_mut(&link_id) {
            link.catch.on_digest(digest, &ours.buckets, own);
        }
        self.ask_more(link_id, self.now());
        true
    }

    fn serve_keys(&mut self, link_id: u64, room: ListingId, buckets: &[Bucket]) -> bool {
        let Some(state) = self.room_state(&room) else {
            return true;
        };
        let since = self.peer_since(link_id, &state);
        let id = RoomId::public(&room);
        let mut env = self.local.room_env();
        let Ok(bodies) = catch_up::keys_within(&mut env, &id, since, buckets, KEYS_CHUNK) else {
            return true;
        };
        for body in bodies {
            if let RoomBody::Keys(keys) = body
                && !self.send_room(link_id, &PublicBody::Keys(keys))
            {
                break;
            }
        }
        true
    }

    fn on_keys(&mut self, link_id: u64, room: ListingId, entries: Vec<KeyEntry>) -> bool {
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return true;
        };
        let Some(entries) = link.catch.take_keys_within(entries, KEYS_CHUNK) else {
            return true;
        };
        let Some(state) = self.room_state(&room) else {
            return true;
        };
        let own = self.own_since(&state);
        let wall = self.local.clock.wall();
        let id = RoomId::public(&room);
        let ttl = u64::try_from(state.settings.max_lifetime.duration().as_millis()).unwrap_or(0);
        let skew = u64::try_from(MAX_FUTURE_SKEW.as_millis()).unwrap_or(0);
        let log = PermanentLog::new(&self.local.store);
        let mut wanted = Vec::new();
        for entry in entries {
            let mode = match entry.held {
                Held::Ephemeral => MessageMode::default(),
                Held::Permanent | Held::Deleted => MessageMode::Permanent,
            };
            let author = entry.key.author;
            let worth = own.admits(mode, entry.at)
                && !banned(&state, &author)
                && !silenced(&state, &author, entry.at, wall)
                && !self.local.ignored.contains(&author)
                && (self.public_rooms.runs.get_mut(&room))
                    .is_none_or(|run| run.live.auto_muted(&author, wall).is_none());
            let want = worth
                && match entry.held {
                    Held::Ephemeral => {
                        !self.local.ephemeral.knows(&entry.key)
                            && entry.at.0.saturating_add(ttl) > wall.0
                            && entry.at.0 <= wall.0.saturating_add(skew)
                    }
                    Held::Permanent => {
                        !catch_up::ephemeral_only(&state, entry.at)
                            && log.get(&id, &entry.key).is_ok_and(|held| held.is_none())
                    }
                    // Deletions are not carried in public rooms.
                    Held::Deleted => false,
                };
            if want {
                wanted.push(entry);
            }
        }
        if let Some(link) = self.public_rooms.links.get_mut(&link_id) {
            link.catch.want(wanted);
        }
        self.ask_more(link_id, self.now());
        true
    }

    /// The next ask of the catch-up, within the pace of the other side.
    fn ask_more(&mut self, link_id: u64, now: Duration) {
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return;
        };
        if link.asked.count(now).saturating_add(ASK_ITEMS) > ASKED_ITEMS {
            return;
        }
        let body = match link.catch.next_within(now, ASK_ITEMS) {
            Some(RoomBody::ItemsWanted(keys)) => {
                link.asked.hit_many(now, keys.len(), usize::MAX);
                PublicBody::ItemsWanted(keys)
            }
            Some(RoomBody::KeysWanted(buckets)) => PublicBody::KeysWanted(buckets),
            _ => return,
        };
        self.send_room(link_id, &body);
    }

    fn serve_items(&mut self, link_id: u64, room: ListingId, keys: &[MessageKey]) -> bool {
        let Some(state) = self.room_state(&room) else {
            return true;
        };
        let since = self.peer_since(link_id, &state);
        let id = RoomId::public(&room);
        let mut env = self.local.room_env();
        let Ok(bodies) = catch_up::items_within(&mut env, &id, since, keys, ITEMS_BYTES) else {
            return true;
        };
        // Only the messages kept with their works, checked again: no deletion.
        let (ephemeral, log) = (&self.local.ephemeral, PermanentLog::new(&self.local.store));
        let worked = |items: Vec<RoomItem>| -> Vec<PublicItem> {
            (items.into_iter())
                .filter_map(|item| match item {
                    RoomItem::Message(msg) => {
                        let key = msg.key();
                        let proofs = match msg.message.mode.is_ephemeral() {
                            true => ephemeral.proofs(&key),
                            false => log.proofs(&id, &key).ok().flatten(),
                        }?;
                        let profile_work = proofs.profile;
                        let message = PublicMessage {
                            msg,
                            work: proofs.message,
                        };
                        let author = message.msg.message.author;
                        (message.verify(&id).is_ok() && profile_work.verify(&author)).then_some(
                            PublicItem {
                                message,
                                profile_work,
                            },
                        )
                    }
                    RoomItem::Deletion(_) => None,
                })
                .collect()
        };
        let (mut answer, mut lost) = (Vec::new(), false);
        for items in bodies_of_items(bodies) {
            let len = items.len();
            let items = worked(items);
            lost |= items.len() < len;
            if !items.is_empty() {
                answer.push(items);
            }
        }
        // An empty body says not all was served: it ends the answer.
        if lost || answer.is_empty() {
            answer.push(Vec::new());
        }
        for items in answer {
            if !self.send_room(link_id, &PublicBody::Items(items)) {
                break;
            }
        }
        true
    }

    fn on_items(&mut self, link_id: u64, room: ListingId, items: Vec<PublicItem>) -> bool {
        let mut works: HashMap<MessageKey, PublicItem> = (items.iter())
            .map(|i| (i.message.msg.key(), i.clone()))
            .collect();
        let items: Vec<RoomItem> = (items.into_iter())
            .map(|i| RoomItem::Message(i.message.msg))
            .collect();
        let Some(link) = self.public_rooms.links.get_mut(&link_id) else {
            return true;
        };
        // Not asked for: counted by the link, and dropped.
        let Some(taken) = link.catch.take_items(items) else {
            return true;
        };
        let mut again = Vec::new();
        for (item, entry) in taken {
            let Some(PublicItem {
                message: m,
                profile_work,
            }) = works.remove(&catch_up::item_key(&item))
            else {
                continue;
            };
            // Its author may be gone: the profile work served with it stands for
            // their attendance, checked first. A server checked it when the
            // message came: one that serves a forged work is cut.
            let author = m.msg.message.author;
            if !self.public_rooms.profiles.check(&author, &profile_work) {
                debug!("public profile work forged: link cut");
                return false;
            }
            match self.take_public(room, &m, false) {
                Some(Taken::Drop(Dropped::Invalid(_) | Dropped::Unbounded)) => {
                    debug!("public message forged: link cut");
                    return false;
                }
                Some(Taken::Drop(Dropped::UnknownProfile)) => again.push(entry),
                _ => {}
            }
        }
        if let Some(link) = self.public_rooms.links.get_mut(&link_id) {
            for entry in &again {
                link.catch.again(entry);
            }
        }
        self.ask_more(link_id, self.now());
        true
    }
}

#[cfg(test)]
mod tests {
    use akiba_proto::identity::Identity;
    use akiba_proto::message::{Body, MAX_TEXT_BYTES, MessageId, MessageMode, SignedMessage};
    use akiba_proto::pow::{self, ProfileWork, Work};
    use akiba_proto::public::encode_body;
    use akiba_proto::room_link::BucketSum;
    use akiba_proto::room_link::MAX_BATCH;

    use super::*;

    fn fits(body: &PublicBody) -> bool {
        encode_body(body).is_ok_and(|frame| frame.len() <= MAX_PUBLIC_FRAME_BYTES)
    }

    #[test]
    fn the_bodies_of_a_catch_up_fit_in_a_public_frame() {
        let author = Identity::from_secret_bytes(&[3; 32]).public();
        let at = Timestamp(u64::MAX);
        let keys = (0..KEYS_CHUNK).map(|n| KeyEntry {
            key: MessageKey {
                author,
                id: MessageId([u8::try_from(n % 256).unwrap_or(0); 16]),
            },
            at,
            held: Held::Permanent,
        });
        assert!(fits(&PublicBody::Keys(keys.collect())));
        let sum = BucketSum {
            count: u32::MAX,
            sum: [9; 32],
        };
        let buckets = (0..DIGEST_BUCKETS).map(|n| (Bucket::Day(u64::MAX - n as u64), sum));
        let digest = RoomDigest {
            ephemeral_from: at,
            permanent_from: at,
            buckets: buckets.collect(),
        };
        assert!(fits(&PublicBody::Digest(digest)));
        assert!(fits(&PublicBody::KeysWanted(vec![
            Bucket::Day(u64::MAX);
            DIGEST_BUCKETS
        ])));
        let key = MessageKey {
            author,
            id: MessageId([1; 16]),
        };
        assert!(fits(&PublicBody::ItemsWanted(vec![key; ASK_ITEMS])));
    }

    /// The bodies of items that `serve_items` sends: those of at most
    /// [`ITEMS_BYTES`] as a private room counts them, or a single one, each
    /// item with its two works.
    #[test]
    fn the_items_of_a_catch_up_fit_in_a_public_frame_with_their_works() {
        let author = Identity::from_secret_bytes(&[3; 32]);
        let room = RoomId::public(&ListingId([4; 32]));
        let item = |text: String| {
            let mode = MessageMode::Permanent;
            let msg =
                SignedMessage::sign(&author, room, Timestamp(u64::MAX), mode, Body::Text(text));
            let Ok(msg) = msg else {
                panic!("message not signed");
            };
            let size = akiba_proto::wire::encode(&msg).len();
            let item = PublicItem {
                message: PublicMessage {
                    msg,
                    work: Work::from_bytes(&[0xFF; pow::WORK_BYTES]),
                },
                profile_work: ProfileWork::from_bytes(&[0xFF; pow::WORK_BYTES]),
            };
            (item, size)
        };
        // As many of the smallest as the bound lets in, and one more.
        let (small, size) = item("a".to_owned());
        let count = (ITEMS_BYTES / size + 1).min(MAX_BATCH);
        assert!(fits(&PublicBody::Items(vec![small; count])));
        // The largest, alone, then two of them: under the bound together.
        let (large, _) = item("a".repeat(MAX_TEXT_BYTES));
        assert!(fits(&PublicBody::Items(vec![large.clone()])));
        let (half, _) = item("a".repeat(ITEMS_BYTES / 2));
        assert!(fits(&PublicBody::Items(vec![half; 2])));
    }
}
