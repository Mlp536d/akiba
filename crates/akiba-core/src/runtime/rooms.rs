//! Private rooms: one onion service per room, links to six other members
//! online (see [`crate::mesh`]), the session of each room, and the
//! invitations, which travel in the conversations with the contacts.
//!
//! A room is never named in the logs, nor its members, its address or what is
//! written in it.

use akiba_mls::branch::Chain;
use akiba_mls::room::RoomGroup;
use akiba_proto::chain::JoinInfo;
use akiba_proto::phrase::PhraseRoom;
use akiba_proto::room::{OpRefusal, Role, RoomName, RoomOp, RoomState, mute_until};
use akiba_proto::room_link::{RoomBody, claimed_opening_identity};
use akiba_proto::session::{DmPayload, RoomInviteId};
use akiba_tor::AuthorizedClients;

use super::*;
use crate::events::{RoomMember, RoomView};
use crate::invites::{InviteEnv, InviteError, InviteOut, may_invite};
use crate::mesh::{self, Admit, LinkInfo, Neighbours};
use crate::room_link::{Access, RoomAuthStep, RoomClientAuth, RoomLink, RoomServerAuth};
use crate::room_session::{Outs, RoomHub, RoomOut};
use crate::rooms::{FormerRoom, Room, RoomBook, RoomError, RoomKeys, RoomStatus};
use crate::session::CloseReason;

/// Calls to a member: after a failed one, then once 3 have failed, for
/// [`ROOM_BURST`] after an entry or a lost link; past it.
const ROOM_RETRY: [Duration; 3] = [
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const ROOM_SOON: Duration = Duration::from_secs(2 * 60);
const ROOM_LATE: Duration = Duration::from_secs(10 * 60);
const ROOM_BURST: Duration = Duration::from_secs(10 * 60);
/// One attempt per call: the pauses above are the retries.
const ROOM_CALL: RetryPolicy = RetryPolicy {
    attempt_timeout: Duration::from_secs(20),
    first_pause: Duration::from_secs(20),
    max_pause: Duration::from_secs(20),
    deadline: Duration::from_secs(20),
};
/// Callers of one room's service that have not proven who they are.
const MAX_ROOM_CALLERS: usize = 16;

/// Accepts on a room's service, and gives it who may call: stops it when
/// dropped.
pub(super) struct RoomService {
    control: mpsc::UnboundedSender<Vec<ClientAuthPublic>>,
    _task: Task,
}

#[derive(Default)]
pub(super) struct RoomCall {
    /// End of the last attempt or link.
    ended: Option<Duration>,
    /// Attempts failed in a row.
    failures: usize,
    soon_until: Duration,
    /// Not called before: it answered that it had all the links it takes.
    not_before: Duration,
    running: Option<(u64, Task)>,
}

impl RoomCall {
    fn fresh(now: Duration) -> RoomCall {
        RoomCall {
            soon_until: now + ROOM_BURST,
            ..RoomCall::default()
        }
    }

    /// When to call again, if ever called.
    fn turn(&self, now: Duration) -> Option<Duration> {
        let pause = match ROOM_RETRY.get(self.failures.saturating_sub(1)) {
            Some(pause) => *pause,
            None if now < self.soon_until => ROOM_SOON,
            None => ROOM_LATE,
        };
        self.ended.map(|ended| (ended + pause).max(self.not_before))
    }
}

/// A link to a member of the room, or to someone who left it lately.
#[derive(Clone, Copy)]
pub(super) struct MemberLink {
    connection: u64,
    since: Duration,
    /// This member called; otherwise the other one did.
    called: bool,
}

/// One room and what runs for it.
pub(super) struct RoomRun {
    hub: RoomHub,
    /// `None` while out of the room, or while it must be launched again.
    service: Option<RoomService>,
    service_retry: Duration,
    /// Addresses given a client key, taken back once they leave the room.
    keyed: HashSet<OnionAddress>,
    calls: HashMap<PublicIdentity, RoomCall>,
    links: HashMap<PublicIdentity, MemberLink>,
    /// Whom to call, and which link to let go.
    mesh: Neighbours,
}

impl RoomRun {
    fn id(&self) -> RoomId {
        self.hub.room().id
    }

    fn active(&self) -> bool {
        let room = self.hub.room();
        room.group.is_member() && matches!(room.status, RoomStatus::Active | RoomStatus::Leaving)
    }

    /// The links to members, but `except`'s: those who left are not counted.
    fn member_links(&self, wall: Timestamp, except: &PublicIdentity) -> Vec<LinkInfo> {
        let links = self.links.iter().filter(|(who, _)| *who != except);
        links
            .filter(|(who, _)| self.hub.access(who, wall) == Access::Member)
            .map(|(who, link)| LinkInfo {
                peer: who.to_bytes(),
                called: link.called,
                since: link.since,
            })
            .collect()
    }
}

/// A call due: when its turn came, and whom.
pub(super) enum Due {
    Contact(PublicIdentity, OnionAddress),
    Room(RoomId, PublicIdentity, OnionAddress),
}

/// What the invitations work with.
fn invite_env<'a, C: Clock + Clone>(
    local: &'a Local<C>,
    formers: &'a [FormerRoom],
) -> InviteEnv<'a> {
    InviteEnv {
        me: &local.profile.identity,
        nick: &local.profile.nick,
        store: &local.store,
        now: local.clock.wall(),
        formers,
    }
}

fn nick_in(room: &Room, who: &PublicIdentity) -> Option<Nick> {
    let cards = room.group.cards();
    cards
        .into_iter()
        .find(|(w, _)| w == who)
        .map(|(_, card)| card.nick)
}

/// A refusal of the rules, as the person is told.
fn refused(state: &RoomState, op: &RoomOp, refusal: OpRefusal) -> UserError {
    match (refusal, op) {
        (OpRefusal::Banned, RoomOp::Add { who, .. }) => state
            .bans
            .iter()
            .find(|ban| ban.who == *who)
            .map_or(UserError::RoomRight, |ban| UserError::BannedHere {
                nick: ban.nick.clone(),
            }),
        (refusal, _) => refusal.into(),
    }
}

impl<C: Clock + Clone> Local<C> {
    /// What a room session works with: a room's own space limits.
    pub(super) fn room_env(&mut self) -> Env<'_, C> {
        Env {
            me: &self.profile.identity,
            store: &self.store,
            ephemeral: &mut self.ephemeral,
            outbox: &mut self.outbox,
            clock: &self.clock,
            quota: Quota::ROOM,
        }
    }

    /// The messages of `entries`, deletions left out; the oldest is noted. Own
    /// ones read back are shown delivered: the room keeps no list of them.
    fn room_logged(&mut self, room: RoomId, entries: &[StoredEntry]) -> Vec<MessageView> {
        if let Some(first) = entries.first() {
            self.oldest.insert(room, seq(first));
        }
        let me = self.me();
        entries
            .iter()
            .filter_map(|entry| match entry {
                StoredEntry::Message { message, .. } => Some(view(message, own(&me, message))),
                StoredEntry::Deleted { .. } => None,
            })
            .collect()
    }

    /// The end of the room's log, then its ephemeral messages; and whether older
    /// ones are left.
    pub(super) fn room_conversation(
        &mut self,
        room: RoomId,
    ) -> Result<(Vec<MessageView>, bool), UserError> {
        self.oldest.remove(&room);
        let (entries, more) = PermanentLog::new(&self.store).read_before(&room, None, HISTORY)?;
        let mut messages = self.room_logged(room, &entries);
        let me = self.me();
        let ephemeral = self.ephemeral.messages(&room).into_iter();
        messages.extend(ephemeral.map(|message| view(message, own(&me, message))));
        Ok((messages, more))
    }

    pub(super) fn room_older(
        &mut self,
        room: RoomId,
    ) -> Result<(Vec<MessageView>, bool), UserError> {
        let before = self.oldest.get(&room).copied();
        let (entries, more) = PermanentLog::new(&self.store).read_before(&room, before, HISTORY)?;
        Ok((self.room_logged(room, &entries), more))
    }
}

/// Over for this member: only its messages are kept.
fn ended(status: RoomStatus) -> bool {
    matches!(status, RoomStatus::Left | RoomStatus::Removed { .. })
}

fn own(me: &PublicIdentity, message: &SignedMessage) -> MessageState {
    if message.message.author == *me {
        MessageState::Delivered
    } else {
        MessageState::Received
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Rooms and their services.

    /// At the start: the rooms of the profile, and the invitations waiting.
    /// What a stop left unfinished is finished first: a room over whose keys
    /// are still there is retired, a room being forgotten goes.
    pub(super) fn open_rooms(&mut self, mut book: RoomBook) {
        self.unreadable = book.unreadable().to_vec();
        let (store, now) = (&self.local.store, self.local.clock.wall());
        let over: Vec<(RoomId, RoomStatus)> = (book.iter())
            .filter(|r| ended(r.status))
            .map(|r| (r.id, r.status))
            .collect();
        for (room, status) in over {
            if let Err(e) = book.retire(store, &room, status, now) {
                self.out.push_back(Event::Error(e.into()));
            }
        }
        self.formers = book.formers().to_vec();
        let forgotten: Vec<RoomId> = (self.formers.iter())
            .filter(|f| f.forgetting)
            .map(|f| f.id)
            .collect();
        for room in forgotten {
            if let Err(e) = self.finish_forgetting(&room) {
                self.out.push_back(Event::Error(e));
            }
        }
        // Every room is known before any sets its keys: none takes the address
        // of another opened after it.
        let rooms: Vec<RoomId> = (book.into_rooms().into_iter())
            .filter(|r| !ended(r.status))
            .map(|room| self.push_run(room, None))
            .collect();
        for room in rooms {
            self.sync_room(&room);
        }
        self.sync_joining();
    }

    pub(super) fn is_room_or_former(&self, room: &RoomId) -> bool {
        self.is_room(room) || self.formers.iter().any(|f| f.id == *room)
    }

    fn run_index(&self, room: &RoomId) -> Option<usize> {
        self.rooms.iter().position(|r| r.id() == *room)
    }

    pub(super) fn is_room(&self, room: &RoomId) -> bool {
        self.run_index(room).is_some()
    }

    /// The modes chosen in the conversations still here.
    pub(super) fn show_modes(&mut self) {
        let contacts = self.local.book.iter().map(|c| c.room);
        let rooms: Vec<RoomId> = contacts.chain(self.rooms.iter().map(RoomRun::id)).collect();
        for conversation in rooms {
            match settings::load_mode(&self.local.store, &conversation) {
                Ok(Some(mode)) => self.out.push_back(Event::Mode { conversation, mode }),
                Ok(None) => {}
                Err(e) => self.out.push_back(Event::Error(e)),
            }
        }
    }

    /// Kept for the next start: the interface holds it until then. Nothing is
    /// written any more in a room left for good: its choice is not kept.
    pub(super) fn set_mode(
        &mut self,
        conversation: RoomId,
        mode: MessageMode,
    ) -> Result<(), UserError> {
        match self.run_index(&conversation).map(|i| &self.rooms[i]) {
            Some(run) => {
                let state = run.hub.room().group.state();
                let wall = self.local.clock.wall();
                let refused = run.active()
                    && mode == MessageMode::Permanent
                    && crate::catch_up::ephemeral_only(state, wall);
                if refused {
                    return Err(UserError::EphemeralOnly);
                }
            }
            None if self.formers.iter().any(|f| f.id == conversation) => return Ok(()),
            None => {
                self.contact_of(&conversation)?;
            }
        }
        settings::save_mode(&self.local.store, &conversation, mode)
    }

    fn add_run(&mut self, room: Room, service: Option<RoomService>) {
        let id = self.push_run(room, service);
        self.sync_room(&id);
    }

    fn push_run(&mut self, room: Room, service: Option<RoomService>) -> RoomId {
        let id = room.id;
        let mut hub = RoomHub::open(room);
        hub.set_nick(self.local.profile.nick.clone());
        let mesh = Neighbours::new(*crate::random::<32>(), self.now());
        self.rooms.push(RoomRun {
            hub,
            service,
            service_retry: Duration::ZERO,
            keyed: HashSet::new(),
            calls: HashMap::new(),
            links: HashMap::new(),
            mesh,
        });
        let now = self.now();
        if let Some(run) = self.rooms.last_mut() {
            for (who, _) in run.hub.room().addresses() {
                run.calls.insert(who, RoomCall::fresh(now));
            }
        }
        id
    }

    fn launch_room_service(
        &self,
        room: RoomId,
        identity: &OnionIdentity,
        clients: &[ClientAuthPublic],
    ) -> Result<RoomService, UserError> {
        let mut service = self.transport.launch(identity, Some(clients))?;
        let (control, mut orders) = mpsc::unbounded_channel::<Vec<ClientAuthPublic>>();
        let inbox = self.inbox.clone();
        let task = Task::spawn(async move {
            loop {
                tokio::select! {
                    stream = service.accept() => match stream {
                        Some(stream) => {
                            if inbox.send(Inbox::RoomCaller(room, stream)).await.is_err() {
                                return;
                            }
                        }
                        None => {
                            let _ = inbox.send(Inbox::RoomServiceDown(room)).await;
                            return;
                        }
                    },
                    keys = orders.recv() => match keys {
                        Some(keys) => {
                            if service.set_authorized(Some(&keys)).is_err() {
                                let _ = inbox.send(Inbox::RoomServiceDown(room)).await;
                                return;
                            }
                        }
                        None => return,
                    },
                }
            }
        });
        Ok(RoomService {
            control,
            _task: task,
        })
    }

    /// Gives the room's service who may call, and the transport the keys to call
    /// the others with; hangs up whoever may no longer be linked. Out of the room,
    /// its service stops.
    fn sync_room(&mut self, room: &RoomId) {
        let Some(i) = self.run_index(room) else {
            return;
        };
        let (wall, now) = (self.local.clock.wall(), self.now());
        let active = self.rooms[i].active();
        self.sync_room_keys(i);
        let run = &mut self.rooms[i];
        let unwelcome: Vec<PublicIdentity> = run
            .links
            .keys()
            .filter(|who| !active || run.hub.access(who, wall) != Access::Member)
            .copied()
            .collect();
        if !active {
            run.service = None;
        } else {
            let clients = run.hub.room().authorized(wall).keys();
            let stopped = run
                .service
                .as_ref()
                .is_some_and(|service| service.control.send(clients.clone()).is_err());
            if stopped {
                run.service = None;
            }
            if run.service.is_none() && now >= run.service_retry {
                run.service_retry = now + SERVICE_RETRY;
                let identity = &self.rooms[i].hub.room().keys.service;
                match self.launch_room_service(*room, identity, &clients) {
                    Ok(service) => self.rooms[i].service = Some(service),
                    Err(e) => self.out.push_back(Event::Error(e)),
                }
            }
        }
        for who in unwelcome {
            debug!("room link closed: no longer a member");
            self.room_link_over(*room, &who, None);
        }
    }

    /// Gives the transport the keys to call the other members of the room at
    /// `i` with, and takes back those of members gone. An address whose key is
    /// kept for something else is never touched: a member's card could name a
    /// contact's, this profile's own service or another room's.
    fn sync_room_keys(&mut self, i: usize) {
        let held = self.held_besides(&self.rooms[i].id());
        let mut keyed = HashSet::new();
        if self.rooms[i].active() {
            for (address, key) in self.rooms[i].hub.room().client_keys() {
                if held.contains(&address) {
                    continue;
                }
                if self.transport.set_client_key(&address, Some(key)).is_err() {
                    warn!("a room client key could not be set");
                }
                keyed.insert(address);
            }
        }
        let gone: Vec<OnionAddress> = self.rooms[i].keyed.difference(&keyed).copied().collect();
        self.take_back_keys(gone, &held);
        self.rooms[i].keyed = keyed;
    }

    /// After a change of contacts: the rooms give up or take the addresses
    /// involved.
    pub(super) fn sync_rooms_keys(&mut self) {
        for i in 0..self.rooms.len() {
            self.sync_room_keys(i);
        }
    }

    fn take_back_keys(&self, addresses: Vec<OnionAddress>, held: &HashSet<OnionAddress>) {
        for address in addresses.iter().filter(|a| !held.contains(a)) {
            self.forget_client_key(address);
        }
    }

    /// The addresses whose client key is kept for something other than `room`:
    /// the contacts, this profile's own service, the passphrase called, and
    /// the other rooms (their own services and the keys they set).
    fn held_besides(&self, room: &RoomId) -> HashSet<OnionAddress> {
        let mut held: HashSet<OnionAddress> = self.local.book.iter().map(|c| c.onion).collect();
        held.insert(self.onion.address());
        if let Some((keys, _)) = self.joining.as_ref().and_then(|j| j.call.as_ref()) {
            held.insert(keys.onion().address());
        }
        for run in self.rooms.iter().filter(|r| r.id() != *room) {
            held.insert(run.hub.room().keys.service.address());
            held.extend(run.keyed.iter().copied());
        }
        held
    }

    pub(super) fn on_room_service_down(&mut self, room: RoomId) {
        if let Some(run) = self.rooms.iter_mut().find(|r| r.id() == room) {
            warn!("a room service stopped");
            run.service = None;
            run.service_retry = self.local.clock.mono() + SERVICE_RETRY;
        } else {
            self.joining_services.remove(&room);
        }
    }

    /// The services of the rooms being joined, so that they are published by the
    /// time the room is entered; those no longer joined stop.
    fn sync_joining(&mut self) {
        let joining = self.room_invites.joining();
        self.joining_services
            .retain(|room, _| joining.iter().any(|(r, _)| r == room));
        for (room, keys) in joining {
            if self.joining_services.contains_key(&room) || self.is_room_active(&room) {
                continue;
            }
            let clients = AuthorizedClients::new(keys.probe.public()).keys();
            match self.launch_room_service(room, &keys.service, &clients) {
                Ok(service) => {
                    self.joining_services.insert(room, service);
                }
                Err(e) => self.out.push_back(Event::Error(e)),
            }
        }
    }

    fn is_room_active(&self, room: &RoomId) -> bool {
        self.run_index(room).is_some_and(|i| self.rooms[i].active())
    }

    // The sessions of the rooms.

    /// Runs `f` on the hub of `room`, then carries out what it returns.
    fn with_hub_raw(
        &mut self,
        room: RoomId,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, C>) -> Result<Outs, RoomError>,
    ) -> Result<(), RoomError> {
        let Some(i) = self.run_index(&room) else {
            return Err(RoomError::NotMember);
        };
        let outs = {
            let mut env = self.local.room_env();
            f(&mut self.rooms[i].hub, &mut env)?
        };
        self.carry_room(room, outs);
        Ok(())
    }

    fn with_hub(
        &mut self,
        room: RoomId,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, C>) -> Result<Outs, RoomError>,
    ) -> Result<(), UserError> {
        self.with_hub_raw(room, f).map_err(UserError::from)
    }

    /// For what the network or the clock started: nobody waits for an answer.
    fn hub_background(
        &mut self,
        room: RoomId,
        f: impl FnOnce(&mut RoomHub, &mut Env<'_, C>) -> Result<Outs, RoomError>,
    ) {
        if let Err(e) = self.with_hub_raw(room, f) {
            warn!("room session failed: {e}");
            if matches!(e, RoomError::Store(_) | RoomError::Damaged) {
                self.out.push_back(Event::Error(e.into()));
            }
        }
    }

    fn carry_room(&mut self, room: RoomId, outs: Outs) {
        let mut changed = false;
        let mut access = false;
        let mut invites = Vec::new();
        for out in outs {
            match out {
                RoomOut::Send { to, body } => self.room_send(room, to, &body),
                RoomOut::Hangup { to, .. } => {
                    debug!("room link closed by its session");
                    self.room_link_over(room, &to, None);
                }
                // Leaving: nothing more is shown.
                RoomOut::Deliver(_) if self.is_leaving(&room) => {}
                RoomOut::Deliver(message) => {
                    let me = self.local.me();
                    let state = if message.message.author == me {
                        MessageState::Pending
                    } else {
                        MessageState::Received
                    };
                    self.show_message(view(&message, state));
                }
                RoomOut::Delivered(key) => self.out.push_back(Event::Delivered(key)),
                RoomOut::Changed(notice) => {
                    if let Some(notice) = notice {
                        let at = self.local.clock.wall();
                        self.out.push_back(Event::RoomNotice { room, at, notice });
                    }
                    changed = true;
                }
                RoomOut::Joined { who, info } => {
                    self.admitted_joined(room, who, &info);
                    invites.extend(self.on_joined_room(room, who, &info));
                }
                RoomOut::OpenChanged(_) => changed = true,
                RoomOut::MeRemoved { .. } | RoomOut::AccessChanged => {
                    changed = true;
                    access = true;
                }
                RoomOut::BranchChanged => {
                    info!("room branch changed");
                    changed = true;
                }
                RoomOut::AddLost { who, by_phrase } => {
                    self.admission_lost(room, who);
                    let Some(i) = self.run_index(&room) else {
                        continue;
                    };
                    let env = invite_env(&self.local, &self.formers);
                    let hub_room = self.rooms[i].hub.room();
                    match self.room_invites.add_lost(&env, hub_room, who, by_phrase) {
                        Ok(more) => invites.extend(more),
                        Err(e) => self.out.push_back(Event::Error(e.into())),
                    }
                }
                RoomOut::Lost => {
                    changed = true;
                    access = true;
                    let Some(i) = self.run_index(&room) else {
                        continue;
                    };
                    let env = invite_env(&self.local, &self.formers);
                    let hub_room = self.rooms[i].hub.room();
                    match self.room_invites.room_lost(&env, hub_room) {
                        Ok(more) => invites.extend(more),
                        Err(e) => self.out.push_back(Event::Error(e.into())),
                    }
                }
                RoomOut::StorageFull => {
                    self.out.push_back(Event::StorageFull {
                        room,
                        theirs: false,
                    });
                }
                RoomOut::Deleted(key) => self.out.push_back(Event::Deleted { room, key }),
                RoomOut::ClockDiffers { who } => self.show_room_clock(room, who),
                // Its Hangup follows: the calls go on to the next member.
                RoomOut::Busy { who } => {
                    debug!("room member called has all its links");
                    self.room_busy(room, who);
                }
            }
        }
        let over = (self.run_index(&room)).is_some_and(|i| ended(self.rooms[i].hub.room().status));
        // Its service stops and its links close even if it cannot be retired.
        if access || over {
            self.sync_room(&room);
        }
        if over {
            self.retire_run(&room, None);
            changed = true;
        }
        if changed {
            self.show_rooms();
        }
        self.carry_invites(invites);
    }

    fn is_leaving(&self, room: &RoomId) -> bool {
        (self.run_index(room))
            .is_some_and(|i| self.rooms[i].hub.room().status == RoomStatus::Leaving)
    }

    /// The room is over for this member: its service stops, its keys, group,
    /// chain and links go, its messages stay. `status`: how, if the session
    /// does not say it. Kept open if that cannot be written.
    fn retire_run(&mut self, room: &RoomId, status: Option<RoomStatus>) {
        let Some(i) = self.run_index(room) else {
            return;
        };
        let status = status.unwrap_or(self.rooms[i].hub.room().status);
        let (store, now) = (&self.local.store, self.local.clock.wall());
        let retired =
            RoomBook::load(store).and_then(|mut book| book.retire(store, room, status, now));
        match retired {
            Ok(former) => {
                self.close_run(room);
                self.formers.retain(|f| f.id != *room);
                self.formers.extend(former);
                info!("room over");
            }
            Err(e) => self.out.push_back(Event::Error(e.into())),
        }
    }

    fn on_joined_room(
        &mut self,
        room: RoomId,
        who: PublicIdentity,
        info: &JoinInfo,
    ) -> Vec<InviteOut> {
        let env = invite_env(&self.local, &self.formers);
        match self.room_invites.joined(&env, room, who, info) {
            Ok(out) => out,
            Err(e) => {
                self.out.push_back(Event::Error(e.into()));
                Vec::new()
            }
        }
    }

    /// Once per member of a room and launch.
    fn show_room_clock(&mut self, room: RoomId, who: PublicIdentity) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        if let Some(name) = nick_in(self.rooms[i].hub.room(), &who)
            && self.room_clocks.insert((room, who))
        {
            self.out
                .push_back(Event::Error(UserError::ClockDiffers { name }));
        }
    }

    /// Over the link to `to`, if there is one; a body that does not leave ends it.
    fn room_send(&mut self, room: RoomId, to: PublicIdentity, body: &RoomBody) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        let Some(MemberLink { connection, .. }) = self.rooms[i].links.get(&to).copied() else {
            return;
        };
        let sent = match self.connections.get_mut(&connection) {
            Some(Connection {
                link,
                stage: Stage::RoomLinked(_, _, room_link),
                ..
            }) => room_link
                .seal(body)
                .is_ok_and(|frames| frames.into_iter().all(|frame| link.send(frame))),
            _ => false,
        };
        if !sent {
            debug!("room link lost while sending");
            self.room_link_over(room, &to, Some(connection));
        }
    }

    /// The link to `who` is over; `connection`: only if it is that one.
    fn room_link_over(&mut self, room: RoomId, who: &PublicIdentity, connection: Option<u64>) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        let run = &mut self.rooms[i];
        let Some(MemberLink {
            connection: current,
            ..
        }) = run.links.get(who).copied()
        else {
            return;
        };
        if connection.is_some_and(|c| c != current) {
            return;
        }
        run.links.remove(who);
        run.hub.link_down(who);
        let now = self.local.clock.mono();
        let call = run.calls.entry(*who).or_default();
        call.ended = Some(now);
        call.failures = 0;
        call.soon_until = now + ROOM_BURST;
        self.connections.remove(&current);
        self.room_registry.release(&(room, *who));
        info!("room link down");
        self.show_rooms();
    }

    pub(super) fn tick_rooms(&mut self) {
        let now = self.now();
        let ids: Vec<RoomId> = self.rooms.iter().map(RoomRun::id).collect();
        for room in ids {
            self.hub_background(room, |hub, env| hub.on_tick(env));
            let relaunch = self.run_index(&room).is_some_and(|i| {
                let run = &self.rooms[i];
                run.active() && run.service.is_none() && now >= run.service_retry
            });
            if relaunch {
                self.sync_room(&room);
            }
        }
        let env = invite_env(&self.local, &self.formers);
        match self.room_invites.on_tick(&env) {
            Ok(out) => self.carry_invites(out),
            Err(e) => warn!("invitations not updated: {e}"),
        }
    }

    // Calls and links between members.

    /// The members of every room to call now, with when their turn came: those
    /// the mesh wants, among the members whose turn came. A link the mesh lets
    /// go is closed here.
    pub(super) fn due_room_calls(
        &mut self,
        now: Duration,
        answering: &HashSet<(RoomId, PublicIdentity)>,
    ) -> Vec<(Option<Duration>, Due)> {
        let wall = self.local.clock.wall();
        let mut due = Vec::new();
        let mut closes = Vec::new();
        for run in self.rooms.iter_mut().filter(|r| r.active()) {
            let room = run.id();
            // Members linked, ringing, or whose turn came: any other is not
            // there for the mesh until it is.
            let (mut members, mut ringing) = (Vec::new(), Vec::new());
            let mut callable = HashMap::new();
            for (who, address) in run.hub.room().addresses() {
                let key = who.to_bytes();
                if run.links.contains_key(&who) {
                    members.push(key);
                    continue;
                }
                // An address kept for something else is not called for this room.
                if !run.keyed.contains(&address) {
                    continue;
                }
                let call = run.calls.entry(who).or_insert_with(|| RoomCall::fresh(now));
                if call.running.is_some() || answering.contains(&(room, who)) {
                    members.push(key);
                    ringing.push(key);
                    continue;
                }
                let turn = call.turn(now);
                if turn.is_none_or(|turn| now >= turn) {
                    members.push(key);
                    callable.insert(key, (turn, who, address));
                }
            }
            let linked: Vec<LinkInfo> = (run.links.iter())
                .filter(|(who, _)| run.hub.access(who, wall) == Access::Member)
                .map(|(who, link)| LinkInfo {
                    peer: who.to_bytes(),
                    called: link.called,
                    since: link.since,
                })
                .collect();
            let plan = (run.mesh).plan(&members, &linked, &ringing, now, || *crate::random::<32>());
            for key in plan.call {
                if let Some((turn, who, address)) = callable.remove(&key) {
                    due.push((turn, Due::Room(room, who, address)));
                }
            }
            let closed = plan.close.and_then(|key| {
                let mut peers = run.links.keys();
                peers.find(|who| who.to_bytes() == key).copied()
            });
            closes.extend(closed.map(|who| (room, who)));
        }
        for (room, who) in closes {
            debug!("room link let go for another");
            self.room_send(room, who, &RoomBody::Close);
            self.room_link_over(room, &who, None);
        }
        due
    }

    /// `who` has all the links it takes: called again after a pause.
    fn room_busy(&mut self, room: RoomId, who: PublicIdentity) {
        let now = self.now();
        if let Some(i) = self.run_index(&room) {
            self.rooms[i].calls.entry(who).or_default().not_before = now + ROOM_SOON;
        }
    }

    pub(super) fn ringing_rooms(&self) -> usize {
        let calls = self.rooms.iter().flat_map(|r| r.calls.values());
        calls.filter(|c| c.running.is_some()).count()
    }

    pub(super) fn call_member(&mut self, room: RoomId, who: PublicIdentity, address: OnionAddress) {
        let number = self.new_id();
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &address, &ROOM_CALL).await;
            let _ = inbox
                .send(Inbox::RoomCalled(room, who, number, stream))
                .await;
        });
        if let Some(i) = self.run_index(&room) {
            self.rooms[i].calls.entry(who).or_default().running = Some((number, task));
        }
    }

    fn room_call_failed(&mut self, room: RoomId, who: PublicIdentity) {
        let now = self.now();
        if let Some(i) = self.run_index(&room) {
            let call = self.rooms[i].calls.entry(who).or_default();
            call.failures += 1;
            call.ended = Some(now);
        }
    }

    pub(super) fn on_room_called(
        &mut self,
        room: RoomId,
        who: PublicIdentity,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        let run = &mut self.rooms[i];
        let current = run
            .calls
            .get_mut(&who)
            .and_then(|call| call.running.take_if(|(running, _)| *running == number));
        if current.is_none() {
            return;
        }
        let address = run
            .hub
            .room()
            .addresses()
            .into_iter()
            .find(|(w, _)| *w == who);
        let (stream, Some((_, address))) = (stream, address) else {
            return self.room_call_failed(room, who);
        };
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(reason = connect_error_kind(&e), "room member not reached");
                return self.room_call_failed(room, who);
            }
        };
        let (auth, hello) = match RoomClientAuth::new(&self.local.profile.identity, who, address) {
            Ok(started) => started,
            Err(_) => return self.room_call_failed(room, who),
        };
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, None);
        link.send(hello);
        self.keep(
            id,
            link,
            Some(deadline),
            Stage::RoomOutgoing(room, Box::new(auth), who),
        );
    }

    /// Someone reached the service of `room`: a member, or anyone with its key.
    pub(super) fn on_room_caller(&mut self, room: RoomId, stream: T::Stream) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        if self.rooms[i].service.is_none() {
            return;
        }
        let callers = self
            .connections
            .iter()
            .filter(|(_, c)| matches!(&c.stage, Stage::RoomIncoming(r, _) if *r == room))
            .map(|(id, _)| *id);
        let (count, oldest) = callers.fold((0, None), |(count, oldest), id| {
            (count + 1, Some(oldest.map_or(id, |o: u64| o.min(id))))
        });
        if let Some(oldest) = oldest.filter(|_| count >= MAX_ROOM_CALLERS) {
            debug!("too many room callers: the oldest is closed");
            self.connections.remove(&oldest);
        }
        let address = self.rooms[i].hub.room().keys.service.address();
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, None);
        let auth = RoomServerAuth::new(address);
        self.keep(id, link, Some(deadline), Stage::RoomIncoming(room, auth));
    }

    pub(super) fn on_room_incoming(
        &mut self,
        id: u64,
        link: Link,
        deadline: Option<Duration>,
        room: RoomId,
        mut auth: RoomServerAuth,
        frame: Option<Vec<u8>>,
    ) {
        let (Some(frame), Some(i)) = (frame, self.run_index(&room)) else {
            return;
        };
        let wall = self.local.clock.wall();
        let hub = &self.rooms[i].hub;
        let step = auth.on_frame(&self.local.profile.identity, &frame, |who| {
            hub.access(who, wall)
        });
        match step {
            Ok(RoomAuthStep { send, link: linked }) => {
                // Before its proof: the limits of a link start again with each one.
                let last = linked
                    .as_ref()
                    .and_then(|l| self.room_arrivals.get(&(room, l.peer)));
                if last.is_some_and(|last| self.now() < *last + SESSION_INTERVAL) {
                    debug!("a room member links again too fast");
                    return;
                }
                if !send.is_none_or(|frame| link.send(frame)) {
                    return;
                }
                match linked {
                    Some(room_link) => {
                        let client = room_link.peer;
                        self.room_linked(id, link, room, room_link, client);
                    }
                    None => self.keep(id, link, deadline, Stage::RoomIncoming(room, auth)),
                }
            }
            Err(CloseReason::OldVersion) => {
                // Not proven: said, but without a name.
                if let Some(who) = claimed_opening_identity(&frame) {
                    self.show_older_member(&room, &who, false);
                }
            }
            Err(reason) => debug!(?reason, "room caller refused"),
        }
    }

    /// A member of `room` uses an older version: said once per launch, and if
    /// `named` (its own address was called) named as a contact, or by its nick
    /// in the room. Anyone else is not announced.
    fn show_older_member(&mut self, room: &RoomId, who: &PublicIdentity, named: bool) {
        let Some(i) = self.run_index(room) else {
            return;
        };
        let hub_room = self.rooms[i].hub.room();
        if hub_room.group.state().role(who).is_none() {
            return;
        }
        let name = match self.local.book.get(who) {
            _ if !named => None,
            Some(contact) => Some(contact.local_name.clone()),
            None => nick_in(hub_room, who),
        };
        if self.older.insert(*who) {
            self.out
                .push_back(Event::Error(UserError::OldVersion { name }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_room_outgoing(
        &mut self,
        id: u64,
        link: Link,
        deadline: Option<Duration>,
        room: RoomId,
        mut auth: Box<RoomClientAuth>,
        who: PublicIdentity,
        frame: Option<Vec<u8>>,
    ) {
        let step = frame.map(|f| auth.on_frame(&self.local.profile.identity, &f));
        if let Some(Err(CloseReason::OldVersion)) = step {
            self.show_older_member(&room, &who, true);
        }
        let Some(Ok(RoomAuthStep { send, link: linked })) = step else {
            debug!("the member's room service did not accept the link");
            return self.room_call_failed(room, who);
        };
        if !send.is_none_or(|frame| link.send(frame)) {
            return self.room_call_failed(room, who);
        }
        match linked {
            Some(room_link) => {
                let me = self.local.me();
                self.room_linked(id, link, room, room_link, me);
            }
            None => self.keep(id, link, deadline, Stage::RoomOutgoing(room, auth, who)),
        }
    }

    /// A member is authenticated on this connection, which `client` opened.
    fn room_linked(
        &mut self,
        id: u64,
        link: Link,
        room: RoomId,
        room_link: RoomLink,
        client: PublicIdentity,
    ) {
        let peer = room_link.peer;
        let now = self.now();
        let Some(i) = self.run_index(&room) else {
            return;
        };
        let stale = |link: &MemberLink| now >= link.since + STALE_SESSION;
        if self.rooms[i].links.get(&peer).is_some_and(stale) {
            self.room_registry.release(&(room, peer));
        }
        if self.room_registry.admit(&(room, peer), client) == Admission::RejectNew {
            if client == self.local.me() {
                self.room_call_failed(room, peer);
            }
            return;
        }
        if client == peer {
            self.room_arrivals.insert((room, peer), now);
        }
        let wall = self.local.clock.wall();
        let run = &mut self.rooms[i];
        let me = self.local.me();
        let called = client == me;
        // Those who left are not counted, and never refused for it.
        let admit = if run.hub.access(&peer, wall) == Access::Member {
            mesh::admit(&run.member_links(wall, &peer), called)
        } else {
            Admit::Accept
        };
        let full = admit == Admit::Refuse;
        let replaced = match admit {
            Admit::Replace(key) => run.links.keys().find(|who| who.to_bytes() == key).copied(),
            _ => None,
        };
        if let Some(MemberLink { connection, .. }) = run.links.remove(&peer) {
            run.hub.link_down(&peer);
            self.connections.remove(&connection);
        }
        let member_link = MemberLink {
            connection: id,
            since: now,
            called,
        };
        run.links.insert(peer, member_link);
        let call = run.calls.entry(peer).or_default();
        call.running = None;
        call.failures = 0;
        let access = room_link.access;
        self.keep(
            id,
            link,
            None,
            Stage::RoomLinked(room, peer, Box::new(room_link)),
        );
        if full {
            // Told before the link closes: it calls another member.
            debug!("room link refused: all links taken");
            if called {
                self.room_busy(room, peer);
            }
            let outs = self.rooms[i].hub.busy(peer);
            return self.carry_room(room, outs);
        }
        if let Some(other) = replaced {
            debug!("room link that came in let go for one called");
            self.room_send(room, other, &RoomBody::Close);
            self.room_link_over(room, &other, None);
        }
        info!(connection = id, "room link up");
        self.hub_background(room, |hub, env| hub.link_up(env, peer, access));
        self.show_rooms();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_room_frame(
        &mut self,
        id: u64,
        link: Link,
        deadline: Option<Duration>,
        room: RoomId,
        who: PublicIdentity,
        mut room_link: Box<RoomLink>,
        frame: Option<Vec<u8>>,
    ) {
        let Some(frame) = frame else {
            return self.room_link_over(room, &who, Some(id));
        };
        match room_link.open(&frame) {
            Ok(body) => {
                self.keep(id, link, deadline, Stage::RoomLinked(room, who, room_link));
                if let Some(body) = body {
                    self.hub_background(room, |hub, env| hub.on_frame(env, who, body));
                }
            }
            Err(_) => {
                debug!("room link sent what does not open");
                self.room_link_over(room, &who, Some(id));
            }
        }
    }

    pub(super) fn on_room_deadline(&mut self, stage: Stage) {
        if let Stage::RoomOutgoing(room, _, who) = stage {
            self.room_call_failed(room, who);
        }
    }

    // Commands.

    /// A private room; listed in the directory if `salt` is given, by the
    /// identifier made from it (decision 16), kept with the room.
    pub(super) fn create_room(
        &mut self,
        name: RoomName,
        salt: Option<[u8; 32]>,
    ) -> Result<(), UserError> {
        let (local, now) = (&self.local, self.local.clock.wall());
        let keys = RoomKeys::generate();
        let card = keys.card(local.profile.nick.clone());
        let me = &local.profile.identity;
        let group = match salt {
            Some(salt) => {
                let listed = akiba_proto::listing::ListingId::derive(&me.public(), &salt);
                RoomGroup::create_listed(me, card, name, now, listed)?
            }
            None => RoomGroup::create(me, card, name, now)?,
        };
        let chain = Chain::new(group.room());
        let room = Room::new(keys, group, chain, now)?;
        if let Some(salt) = salt {
            super::requests::save_salt(&self.local.store, &room.id, &salt)?;
        }
        let room = self.save_room(room)?;
        self.add_run(room, None);
        self.show_rooms();
        Ok(())
    }

    /// The state of each room this member is active in.
    pub(super) fn active_states(&self) -> impl Iterator<Item = (RoomId, &RoomState)> {
        (self.rooms.iter())
            .filter(|run| run.active())
            .map(|run| (run.id(), run.hub.room().group.state()))
    }

    /// Adds the author of a knock by its KeyPackage, as an invitation does.
    pub(super) fn add_by_knock(
        &mut self,
        room: RoomId,
        who: PublicIdentity,
        key_package: Vec<u8>,
    ) -> Result<(), UserError> {
        let op = RoomOp::Add {
            who,
            at: self.local.clock.wall(),
            by_phrase: false,
        };
        if !self.is_room_active(&room) {
            return Err(UserError::NotInRoom);
        }
        self.with_hub(room, |hub, env| hub.request(env, op, Some(key_package)))
    }

    /// A room entered by a knock: as by an invitation, nobody made a contact.
    pub(super) fn enter_by_knock(&mut self, room: Room) -> Result<(), UserError> {
        let id = room.id;
        let held = self.run_index(&id).map(|i| &self.rooms[i].hub.room().chain);
        let former = self.formers.iter().find(|f| f.id == id);
        let goes_on = match (held, former) {
            (Some(chain), _) => akiba_mls::branch::continues(chain, &room.chain),
            (None, Some(former)) => former.continued_by(&room.chain),
            (None, None) => true,
        };
        if !goes_on || self.is_room_active(&id) {
            return Err(UserError::AlreadyInRoom);
        }
        self.close_run(&id);
        let room = self.save_room(room)?;
        self.add_run(room, None);
        info!("room entered");
        self.show_rooms();
        Ok(())
    }

    /// Saves a room just created or entered, in place of an older copy of it.
    fn save_room(&mut self, room: Room) -> Result<Room, UserError> {
        let (store, now) = (&self.local.store, self.local.clock.wall());
        let id = room.id;
        let mut book = RoomBook::load(store)?;
        book.remove(store, &id)?;
        book.insert(store, room, now)?;
        let room = book.into_rooms().into_iter().find(|r| r.id == id);
        room.ok_or(UserError::Internal)
    }

    /// Stops what runs for `room` and forgets its session, saved as it is.
    fn close_run(&mut self, room: &RoomId) {
        let Some(i) = self.run_index(room) else {
            return;
        };
        let held = self.held_besides(room);
        let run = self.rooms.remove(i);
        for (who, MemberLink { connection, .. }) in run.links {
            self.connections.remove(&connection);
            self.room_registry.release(&(*room, who));
        }
        self.take_back_keys(run.keyed.into_iter().collect(), &held);
    }

    pub(super) fn invite(&mut self, room: RoomId, who: PublicIdentity) -> Result<(), UserError> {
        if self.local.book.get(&who).is_none() {
            return Err(UserError::UnknownContact);
        }
        let i = self.run_index(&room).ok_or(UserError::NotInRoom)?;
        let env = invite_env(&self.local, &self.formers);
        let hub_room = self.rooms[i].hub.room();
        let op = RoomOp::Add {
            who,
            at: env.now,
            by_phrase: false,
        };
        let out = match self.room_invites.invite(&env, hub_room, who, false) {
            Ok(out) => out,
            Err(InviteError::Refused(refusal)) => {
                return Err(refused(hub_room.group.state(), &op, refusal));
            }
            Err(e) => return Err(e.into()),
        };
        self.carry_invites(out);
        Ok(())
    }

    pub(super) fn answer_invite(
        &mut self,
        id: RoomInviteId,
        accept: bool,
    ) -> Result<(), UserError> {
        let env = invite_env(&self.local, &self.formers);
        match self.room_invites.answer(&env, id, accept) {
            Ok(out) => self.carry_invites(out),
            // Over in the meantime.
            Err(InviteError::Unknown) => self.out.push_back(Event::RoomInviteOver(id)),
            Err(e) => return Err(e.into()),
        }
        self.sync_joining();
        Ok(())
    }

    pub(super) fn change_room(&mut self, room: RoomId, op: RoomOp) -> Result<(), UserError> {
        let i = self.run_index(&room).ok_or(UserError::NotInRoom)?;
        let (me, hub) = (self.local.me(), &self.rooms[i].hub);
        if !self.rooms[i].active() {
            return Err(UserError::NotInRoom);
        }
        match hub.room().group.state().apply(me, &op) {
            Ok(_) => {}
            // Its author is told: the member stays muted as long as before.
            Err(OpRefusal::NothingToDo) if matches!(op, RoomOp::Mute { .. }) => {
                return Err(UserError::AlreadyMuted);
            }
            Err(OpRefusal::NothingToDo) => return Ok(()),
            Err(refusal) => return Err(refused(hub.room().group.state(), &op, refusal)),
        }
        self.with_hub(room, |hub, env| hub.request(env, op, None))
    }

    /// For 12 h from now, by this clock.
    pub(super) fn mute_in_room(
        &mut self,
        room: RoomId,
        who: PublicIdentity,
    ) -> Result<(), UserError> {
        let until = mute_until(self.local.clock.wall());
        self.change_room(room, RoomOp::Mute { who, until })
    }

    /// Alone in the room, it is left at once: nobody else would commit it.
    pub(super) fn leave_room(&mut self, room: RoomId) -> Result<(), UserError> {
        let i = self.run_index(&room).ok_or(UserError::NotInRoom)?;
        let run = &self.rooms[i];
        let alone = run.active() && run.hub.room().group.state().members.len() == 1;
        if alone {
            self.retire_run(&room, Some(RoomStatus::Left));
        } else {
            self.with_hub(room, |hub, env| hub.leave(env))?;
        }
        self.show_rooms();
        Ok(())
    }

    /// Only a room this member is out of: what is left of it goes, its
    /// messages too. Marked first, so that a stop in between is finished at
    /// the next start.
    pub(super) fn forget_room(&mut self, room: RoomId) -> Result<(), UserError> {
        match self.run_index(&room) {
            Some(i) if self.rooms[i].active() => return Err(UserError::RoomRight),
            Some(_) => self.close_run(&room),
            None if self.formers.iter().any(|f| f.id == room) => {}
            None if self.unreadable.contains(&room) => return self.forget_unreadable(room),
            None => return Err(UserError::NotInRoom),
        }
        let store = &self.local.store;
        let now = self.local.clock.wall();
        RoomBook::load(store)?.start_forgetting(store, &room, now)?;
        self.finish_forgetting(&room)?;
        self.out.push_back(Event::Erased(room));
        self.show_rooms();
        Ok(())
    }

    /// A room set aside: its messages first, then what reads of it. A stop in
    /// between leaves it set aside, to forget again.
    fn forget_unreadable(&mut self, room: RoomId) -> Result<(), UserError> {
        let (store, now) = (&self.local.store, self.local.clock.wall());
        PermanentLog::new(store).forget(&room, now)?;
        RoomBook::load(store)?.forget_unreadable(store, &room)?;
        store.request_compaction()?;
        settings::forget_mode(store, &room)?;
        self.forget_salt(&room)?;
        self.unreadable.retain(|u| *u != room);
        self.local.oldest.remove(&room);
        self.forget_ephemeral(&room, false);
        self.out.push_back(Event::Erased(room));
        self.out
            .push_back(Event::RoomsUnreadable(self.unreadable.clone()));
        Ok(())
    }

    /// The messages of a room being forgotten, then the room itself.
    fn finish_forgetting(&mut self, room: &RoomId) -> Result<(), UserError> {
        self.forget_salt(room)?;
        let (store, now) = (&self.local.store, self.local.clock.wall());
        PermanentLog::new(store).forget(room, now)?;
        RoomBook::load(store)?.drop_former(store, room)?;
        settings::forget_mode(store, room)?;
        store.request_compaction()?;
        self.formers.retain(|f| f.id != *room);
        self.local.oldest.remove(room);
        self.forget_ephemeral(room, false);
        Ok(())
    }

    pub(super) fn send_to_room(
        &mut self,
        room: RoomId,
        mode: MessageMode,
        body: Body,
    ) -> Result<(), UserError> {
        if !self.is_room(&room) {
            return Err(UserError::NotInRoom);
        }
        self.with_hub(room, |hub, env| hub.send(env, mode, body))
    }

    pub(super) fn delete_in_room(
        &mut self,
        room: RoomId,
        key: MessageKey,
    ) -> Result<(), UserError> {
        self.with_hub(room, |hub, env| hub.delete(env, key))
    }

    /// The new nickname reaches each room with the next renewal.
    pub(super) fn nick_to_rooms(&mut self) {
        let nick = self.local.profile.nick.clone();
        for run in &mut self.rooms {
            run.hub.set_nick(nick.clone());
        }
    }

    /// The name of `room` if a phrase may bring someone into it.
    pub(super) fn phrase_room(&self, room: &RoomId) -> Result<PhraseRoom, UserError> {
        let i = self.run_index(room).ok_or(UserError::NotInRoom)?;
        let hub_room = self.rooms[i].hub.room();
        may_invite(hub_room, &self.local.me(), None).map_err(|_| UserError::NotInRoom)?;
        Ok(PhraseRoom {
            id: hub_room.id,
            name: hub_room.group.state().name.clone(),
        })
    }

    // Invitations.

    /// The other side of a room phrase is a contact now: it is invited, and comes
    /// in without being asked.
    pub(super) fn invite_by_phrase(&mut self, room: RoomId, contact: PublicIdentity) {
        let Some(i) = self.run_index(&room) else {
            return;
        };
        let env = invite_env(&self.local, &self.formers);
        let hub_room = self.rooms[i].hub.room();
        match self.room_invites.invite(&env, hub_room, contact, true) {
            Ok(out) => self.carry_invites(out),
            Err(e) => self.out.push_back(Event::Error(e.into())),
        }
    }

    /// On the side that typed the phrase: what the issuer may bring it into.
    pub(super) fn phrase_room_done(&mut self, issuer: PublicIdentity, room: Option<PhraseRoom>) {
        let env = invite_env(&self.local, &self.formers);
        if let Err(e) = self.room_invites.phrase_done(&env, issuer, room) {
            self.out.push_back(Event::Error(e.into()));
        }
    }

    /// A payload of an invitation, from the conversation with `from`.
    pub(super) fn on_room_payload(&mut self, from: PublicIdentity, payload: DmPayload) {
        let env = invite_env(&self.local, &self.formers);
        let rooms: Vec<&Room> = self.rooms.iter().map(|r| r.hub.room()).collect();
        match self.room_invites.on_payload(&env, &rooms, from, payload) {
            Ok(out) => self.carry_invites(out),
            Err(e) => warn!("invitation not taken: {e}"),
        }
        self.sync_joining();
    }

    /// The conversation with `contact` opened: what the invitations owe it.
    pub(super) fn resume_invites(&mut self, contact: PublicIdentity) {
        let env = invite_env(&self.local, &self.formers);
        match self.room_invites.resume(&env, &contact) {
            Ok(out) => self.carry_invites(out),
            Err(e) => warn!("invitations not resumed: {e}"),
        }
    }

    fn carry_invites(&mut self, outs: Vec<InviteOut>) {
        for out in outs {
            match out {
                InviteOut::Send { to, payload } => {
                    self.with_session(&to, |session, env| session.send_room(env, payload));
                }
                InviteOut::Invited {
                    id,
                    from,
                    name,
                    members,
                } => self.out.push_back(Event::RoomInvited {
                    id,
                    from,
                    name,
                    members,
                }),
                InviteOut::Add {
                    room,
                    who,
                    op,
                    key_package,
                } => {
                    let added =
                        self.with_hub_raw(room, |hub, env| hub.request(env, op, Some(key_package)));
                    let env = invite_env(&self.local, &self.formers);
                    let next = match added {
                        Ok(()) => self
                            .room_invites
                            .adding(&env, room, who)
                            .map(|()| Vec::new()),
                        Err(e) => self.room_invites.add_failed(&env, room, who, &e),
                    };
                    match next {
                        Ok(out) => self.carry_invites(out),
                        Err(e) => self.out.push_back(Event::Error(e.into())),
                    }
                }
                InviteOut::Enter { id, room } => {
                    if let Err(e) = self.enter_room(id, *room) {
                        self.out.push_back(Event::Error(e));
                    }
                }
                InviteOut::Over(id) => {
                    self.out.push_back(Event::RoomInviteOver(id));
                    self.sync_joining();
                }
            }
        }
    }

    /// The join info came: the room replaces any older copy of it.
    fn enter_room(&mut self, id: RoomInviteId, room: Room) -> Result<(), UserError> {
        let room_id = room.id;
        self.close_run(&room_id);
        let room = self.save_room(room)?;
        let service = self.joining_services.remove(&room_id);
        self.add_run(room, service);
        info!("room entered");
        let env = invite_env(&self.local, &self.formers);
        let out = self.room_invites.entered(&env, id)?;
        self.carry_invites(out);
        self.show_rooms();
        Ok(())
    }

    // What the interface is shown.

    fn room_view(&self, run: &RoomRun) -> RoomView {
        let room = run.hub.room();
        let state = room.group.state();
        let me = self.local.me();
        let cards = room.group.cards();
        // A member without a card is in a group that does not read: none.
        let members = state
            .members
            .iter()
            .filter_map(|m| Some((m, cards.iter().find(|(who, _)| *who == m.who)?)))
            .map(|(m, (_, card))| RoomMember {
                identity: m.who,
                nick: card.nick.clone(),
                role: state.role(&m.who).unwrap_or(Role::Member),
                online: m.who == me || run.links.contains_key(&m.who),
                joined_at: m.joined_at,
                invited_by: m.invited_by,
                by_phrase: m.by_phrase,
            })
            .collect();
        let wall = self.local.clock.wall();
        RoomView {
            room: room.id,
            name: state.name.clone(),
            topic: state.topic.clone(),
            settings: state.settings.clone(),
            on_lobby: self.shows_listed(&room.id, state),
            status: room.status,
            my_role: run.active().then(|| state.role(&me)).flatten(),
            me,
            members,
            moderators: state.moderators.clone(),
            bans: state.bans.clone(),
            open: run.hub.is_open(wall),
            muted_until: run.hub.muted_until(wall),
        }
    }

    pub(super) fn show_rooms(&mut self) {
        let mut views: Vec<RoomView> = self.rooms.iter().map(|run| self.room_view(run)).collect();
        let shown = self.formers.iter().filter(|f| !f.forgetting);
        let me = self.local.me();
        views.extend(shown.map(|former| former_view(former, me)));
        self.out.push_back(Event::Rooms(views));
    }

    /// At the start: the rooms, those set aside, their messages and the
    /// invitations to answer.
    pub(super) fn show_rooms_at_start(&mut self) {
        self.show_rooms();
        self.out
            .push_back(Event::RoomsUnreadable(self.unreadable.clone()));
        let runs = self.rooms.iter().map(RoomRun::id);
        let ids: Vec<RoomId> = runs.chain(self.formers.iter().map(|f| f.id)).collect();
        for room in ids {
            match self.local.room_conversation(room) {
                Ok((messages, more)) => {
                    messages.into_iter().for_each(|m| self.show_message(m));
                    if more {
                        self.out.push_back(Event::OlderMessages(room));
                    }
                }
                Err(e) => self.out.push_back(Event::Error(e)),
            }
        }
        for (id, from, name, members) in self.room_invites.waiting() {
            self.out.push_back(Event::RoomInvited {
                id,
                from,
                name,
                members,
            });
        }
    }
}

/// A room this member is out of: its name, how it ended, nobody in it.
fn former_view(former: &FormerRoom, me: PublicIdentity) -> RoomView {
    RoomView {
        room: former.id,
        name: former.name.clone(),
        topic: former.topic.clone(),
        settings: Default::default(),
        on_lobby: false,
        status: former.status,
        my_role: None,
        me,
        members: Vec::new(),
        moderators: Vec::new(),
        bans: Vec::new(),
        open: true,
        muted_until: None,
    }
}
