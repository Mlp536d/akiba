//! Everything running together: one task owns the profile, the contacts, the
//! phrase exchanges and the sessions. It never waits for the network or for the
//! interface: connections, calls and key derivations run beside it and report
//! to its inbox.
//!
//! Logs never hold a message, a phrase, a code, an address or who a contact is.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{PermanentLog, Quota, StoredEntry};
use akiba_mls::MlsError;
use akiba_mls::dm::DmGroup;
use akiba_proto::SESSION_VERSIONS;
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Body, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::phrase::{AbortReason, PhraseMsg};
use akiba_proto::session::{
    SessionBody, SessionFrame, claimed_identity, decode_frame, encode_frame,
};
use akiba_proto::wire::WireError;
use akiba_store::kdf::{KdfError, KdfParams};
use akiba_store::profile::Profile;
use akiba_store::store::{EncryptedStore, StoreError};
use akiba_tor::{
    BootstrapProgress, BridgeConfig, ClientAuthPublic, ClientAuthSecret, ConnectError,
    OnionAddress, OnionIdentity, OnionService, Reachability, ReachabilityProbe, RetryPolicy,
    Transport, connect_with_retry, probe_once,
};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use crate::contacts::{ContactBook, OnionKeys};
use crate::events::{
    Command, ContactView, Event, ExchangeId, ExchangeOutcome, MessageState, MessageView,
    PhraseText, UserError,
};
use crate::framing::{FrameCryptoError, FrameKeys, FrameOpener, FrameSealer};
use crate::handshake::{
    Event as Step, HandshakeError, InviteId, IssuerHandshake, JoinerHandshake, MyCard, NewContact,
    Outcome, PhraseInvites,
};
use crate::link::{Link, Task};
use crate::outbox::Outbox;
use crate::phrase::{PHRASE_KDF, PHRASE_TTL, Phrase, PhraseKeys};
use crate::session::{
    Admission, AuthStep, ClientAuth, DmSession, Env, RATE_PERIOD, ServerAuth, SessionError,
    SessionOut, SessionRegistry,
};
use crate::settings::{self, change_connection, load_connection, save_connection};

/// Drives the sessions, the deadlines and the calls.
const TICK: Duration = Duration::from_secs(1);
const PURGE_PERIOD: Duration = Duration::from_secs(60);
/// For a caller to prove who it is, or to start a phrase exchange. The
/// reachability probe never does.
const AUTH_TIMEOUT: Duration = Duration::from_secs(20);
/// For a phrase exchange to reach the codes, then to end.
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const COMPARE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// A contact only connects again when it lost the session: past this age (two
/// connections crossing are younger), the new connection wins.
const STALE_SESSION: Duration = Duration::from_secs(60);
/// Between two sessions opened by the same contact: its message limits
/// ([`crate::session::RATE_LIMIT`]) start again with each one.
const SESSION_INTERVAL: Duration = RATE_PERIOD;
/// A session silent this long is asked for a pong, messages waiting or not.
const PING_AFTER: Duration = Duration::from_secs(60);
/// Without any frame this long after a ping, the session is dead.
const PONG_WITHIN: Duration = Duration::from_secs(30);
/// Pause between two calls to a contact: with messages waiting, or for a while
/// after an exchange or a lost session; otherwise.
const CALL_SOON: Duration = Duration::from_secs(2 * 60);
const CALL_LATE: Duration = Duration::from_secs(10 * 60);
const MAX_CALLS: usize = 4;
/// Incoming connections that have not proven who they are, on the private
/// service and on each phrase's.
const MAX_CALLERS: usize = 64;
const MAX_PHRASE_CALLERS: usize = 4;
const SERVICE_RETRY: Duration = Duration::from_secs(60);
/// Permanent messages shown per contact at the start, and per page after.
const HISTORY: usize = 200;
/// Events the interface has not taken: past it, the network waits.
const MAX_WAITING_EVENTS: usize = 1024;
const QUIT_GRACE: Duration = Duration::from_secs(5);
const CHANNEL: usize = 64;

/// Dropping either end quits, as [`Command::Quit`] does. The event channel
/// closes once the profile is closed.
#[derive(Debug)]
pub struct RuntimeHandle {
    pub commands: mpsc::Sender<Command>,
    pub events: mpsc::Receiver<Event>,
}

pub struct Runtime;

impl Runtime {
    pub fn profile_exists(dir: &Path) -> Result<bool, UserError> {
        Ok(EncryptedStore::exists(dir)?)
    }

    /// Slow on purpose (Argon2id), like [`Runtime::open`]: not on the interface
    /// thread.
    pub fn create_profile(dir: &Path, nick: Nick, password: &str) -> Result<(), UserError> {
        Profile::create(dir, nick, password, KdfParams::PROFILE_DEFAULT)?;
        Ok(())
    }

    /// Before the transport starts: an open profile keeps a second Akiba out of the
    /// directory, whose Tor files the transport cleans.
    pub fn open(dir: &Path, password: &str) -> Result<OpenProfile, UserError> {
        let (store, profile) = Profile::unlock(dir, password)?;
        Ok(OpenProfile {
            store,
            profile,
            contact_quota: Quota::CONTACT,
        })
    }
}

/// An unlocked profile, not online yet.
#[derive(Debug)]
pub struct OpenProfile {
    store: EncryptedStore,
    profile: Profile,
    contact_quota: Quota,
}

impl OpenProfile {
    /// For tests: the space for the permanent messages of each contact, otherwise
    /// [`Quota::CONTACT`]. 200 MB take long to fill.
    pub fn set_contact_quota(&mut self, quota: Quota) {
        self.contact_quota = quota;
    }

    /// How to start the transport; `None` when the person was never asked, and then
    /// nothing may start before they answer. On error, ask the person: never connect
    /// directly.
    pub fn connection(&self) -> Result<Option<settings::Connection>, UserError> {
        load_connection(&self.store)
    }

    pub fn set_connection(&self, connection: &settings::Connection) -> Result<(), UserError> {
        save_connection(&self.store, connection)
    }

    /// Goes online. To call within a Tokio runtime.
    pub fn start<T: Transport>(
        self,
        transport: T,
        clock: impl Clock + Clone + Send + 'static,
    ) -> Result<RuntimeHandle, UserError> {
        self.start_with(transport, clock, PHRASE_KDF)
    }

    /// For tests: any other phrase cost gives keys the other side will not find.
    pub fn start_with<T: Transport>(
        self,
        transport: T,
        clock: impl Clock + Clone + Send + 'static,
        phrase_kdf: KdfParams,
    ) -> Result<RuntimeHandle, UserError> {
        Handle::try_current().map_err(|_| UserError::Internal)?;
        let connection = self.connection()?;
        let bridges = connection.as_ref().and_then(settings::Connection::bridges);
        let bridges = bridges.map(BridgeConfig::kind);
        let OpenProfile {
            store,
            profile,
            contact_quota,
        } = self;
        let book = ContactBook::load(&store)?;
        finish_erases(&store, &book, clock.wall())?;
        let keys = OnionKeys::load_or_create(&store)?;
        let own = keys.service.address();
        let probe = keys.probe.public();
        let authorized = book.authorized(probe).map_err(|_| UserError::Internal)?;
        transport.set_client_key(&own, Some(&keys.probe))?;
        let service = transport.launch(&keys.service, Some(&authorized.keys()))?;

        let transport = Arc::new(transport);
        let (inbox, messages) = mpsc::channel(CHANNEL);
        let helpers = [
            Task::spawn(watch_progress(transport.clone(), inbox.clone())),
            Task::spawn(watch_reachability(
                transport.clone(),
                own,
                clock.clone(),
                inbox.clone(),
            )),
        ];
        let mut core = Core {
            local: Local {
                profile,
                store,
                book,
                ephemeral: EphemeralStore::new(clock.clone()),
                outbox: Outbox::new(),
                clock,
                quota: contact_quota,
                oldest: HashMap::new(),
            },
            transport,
            phrase_kdf,
            service: Some(service),
            service_retry: Duration::ZERO,
            onion: keys.service,
            probe,
            access_stale: false,
            shown: HashSet::new(),
            wrong_clocks: HashSet::new(),
            older: HashSet::new(),
            next_purge: Duration::ZERO,
            registry: SessionRegistry::new(),
            sessions: HashMap::new(),
            arrivals: HashMap::new(),
            calls: HashMap::new(),
            connections: HashMap::new(),
            next_id: 0,
            invites: PhraseInvites::new(),
            issued: HashMap::new(),
            joining: None,
            writers: JoinSet::new(),
            inbox,
            out: VecDeque::from([Event::Bridges(bridges)]),
            _helpers: helpers,
        };
        core.sync_access();
        core.show_everything();
        let (commands, received) = mpsc::channel(CHANNEL);
        let (sender, events) = mpsc::channel(CHANNEL);
        tokio::spawn(core.run(received, sender, messages));
        Ok(RuntimeHandle { commands, events })
    }
}

/// What the tasks beside the runtime report.
enum Inbox<S> {
    /// A frame, or the end of the connection.
    Frame(u64, Option<Vec<u8>>),
    Progress(BootstrapProgress),
    Reachability(Reachability),
    PhraseKeys(NewPhrase, Result<PhraseKeys, KdfError>),
    PhraseCaller(InviteId, S),
    JoinKeys(ExchangeId, Result<PhraseKeys, KdfError>),
    Joined(ExchangeId, Result<S, ConnectError>),
    /// The end of the call with this number.
    Called(PublicIdentity, u64, Result<S, ConnectError>),
}

type Sender<T> = mpsc::Sender<Inbox<<T as Transport>::Stream>>;

async fn watch_progress<T: Transport>(transport: Arc<T>, inbox: Sender<T>) {
    let mut progress = transport.progress();
    loop {
        let now = progress.borrow_and_update().clone();
        if inbox.send(Inbox::Progress(now)).await.is_err() || progress.changed().await.is_err() {
            return;
        }
    }
}

async fn watch_reachability<T: Transport>(
    transport: Arc<T>,
    own: OnionAddress,
    clock: impl Clock + Send,
    inbox: Sender<T>,
) {
    let mut probe = ReachabilityProbe::new();
    let mut known = Reachability::Unknown;
    loop {
        let ok = probe_once(&*transport, &own).await;
        let state = probe.on_result(ok, clock.mono());
        if state != known {
            known = state;
            if inbox.send(Inbox::Reachability(state)).await.is_err() {
                return;
            }
        }
        tokio::time::sleep(probe.next_delay()).await;
    }
}

/// The variant only: the rest could hold an address.
fn connect_error_kind(error: &ConnectError) -> &'static str {
    match error {
        ConnectError::Timeout => "timeout",
        ConnectError::AuthRequired => "authorization required",
        ConnectError::NotFound => "not found",
        ConnectError::Other(_) => "failed",
    }
}

/// Erases started and not finished, the application closed in the middle.
fn finish_erases(
    store: &EncryptedStore,
    book: &ContactBook,
    now: Timestamp,
) -> Result<(), UserError> {
    let log = PermanentLog::new(store);
    let mut erased = false;
    for contact in book.iter() {
        if log.pending_erase(&contact.room)?.is_some() {
            log.erase(&contact.room, now)?;
            erased = true;
        }
    }
    if erased {
        store.request_compaction()?;
    }
    Ok(())
}

/// The profile and what is kept in memory beside it.
struct Local<C: Clock + Clone> {
    profile: Profile,
    store: EncryptedStore,
    book: ContactBook,
    ephemeral: EphemeralStore<C>,
    outbox: Outbox,
    clock: C,
    quota: Quota,
    /// Sequence of the oldest permanent entry shown, per room.
    oldest: HashMap<RoomId, u64>,
}

fn seq(entry: &StoredEntry) -> u64 {
    match entry {
        StoredEntry::Message { seq, .. } | StoredEntry::Deleted { seq, .. } => *seq,
    }
}

fn state(
    me: &PublicIdentity,
    waiting: &HashSet<MessageKey>,
    message: &SignedMessage,
) -> MessageState {
    let key = message.key();
    if key.author != *me {
        MessageState::Received
    } else if waiting.contains(&key) {
        MessageState::Pending
    } else {
        MessageState::Delivered
    }
}

impl<C: Clock + Clone> Local<C> {
    fn me(&self) -> PublicIdentity {
        self.profile.identity.public()
    }

    /// The contacts, and what a session works with.
    fn split(&mut self) -> (&ContactBook, Env<'_, C>) {
        let env = Env {
            me: &self.profile.identity,
            store: &self.store,
            ephemeral: &mut self.ephemeral,
            outbox: &mut self.outbox,
            clock: &self.clock,
            quota: self.quota,
        };
        (&self.book, env)
    }

    /// The own messages waiting for `contact`.
    fn waiting(
        &mut self,
        contact: &PublicIdentity,
        room: &RoomId,
    ) -> Result<HashSet<MessageKey>, UserError> {
        let me = self.me();
        let waiting = self.outbox.next(
            &self.store,
            &self.clock,
            (&me, contact, room),
            &HashSet::new(),
            usize::MAX,
            true,
        )?;
        Ok(waiting.iter().map(SignedMessage::key).collect())
    }

    /// The messages of `entries`, deletions left out; the oldest is noted.
    fn logged(
        &mut self,
        contact: &PublicIdentity,
        room: RoomId,
        entries: &[StoredEntry],
    ) -> Result<Vec<MessageView>, UserError> {
        if let Some(first) = entries.first() {
            self.oldest.insert(room, seq(first));
        }
        let (me, waiting) = (self.me(), self.waiting(contact, &room)?);
        let messages = entries.iter().filter_map(|entry| match entry {
            StoredEntry::Message { message, .. } => {
                Some(view(message, state(&me, &waiting, message)))
            }
            StoredEntry::Deleted { .. } => None,
        });
        Ok(messages.collect())
    }

    /// The page before the oldest permanent entry shown, and whether older ones are
    /// left.
    fn older(
        &mut self,
        contact: &PublicIdentity,
        room: RoomId,
    ) -> Result<(Vec<MessageView>, bool), UserError> {
        let before = self.oldest.get(&room).copied();
        let (entries, more) = PermanentLog::new(&self.store).read_before(&room, before, HISTORY)?;
        Ok((self.logged(contact, room, &entries)?, more))
    }

    /// The conversation as stored: the end of the log, then the ephemeral messages.
    /// Also the room, if its log holds older messages.
    fn conversation(
        &mut self,
        contact: &PublicIdentity,
    ) -> Result<(Vec<MessageView>, Option<RoomId>), UserError> {
        let Some(room) = self.book.get(contact).map(|c| c.room) else {
            return Ok((Vec::new(), None));
        };
        self.oldest.remove(&room);
        let (entries, more) = PermanentLog::new(&self.store).read_before(&room, None, HISTORY)?;
        let mut messages = self.logged(contact, room, &entries)?;
        let (me, waiting) = (self.me(), self.waiting(contact, &room)?);
        let ephemeral = self.ephemeral.messages(&room).into_iter();
        messages.extend(ephemeral.map(|message| view(message, state(&me, &waiting, message))));
        Ok((messages, more.then_some(room)))
    }
}

fn view(message: &SignedMessage, state: MessageState) -> MessageView {
    let m = &message.message;
    MessageView {
        key: message.key(),
        room: m.room,
        author: m.author,
        sent_at: m.sent_at,
        mode: m.mode,
        body: m.body.clone(),
        state,
    }
}

struct Connection {
    link: Link,
    /// When to give up on the current stage.
    deadline: Option<Duration>,
    stage: Stage,
}

enum Stage {
    /// Someone reached the private service.
    Incoming(ServerAuth),
    /// This side reached a contact's.
    Outgoing(Box<ClientAuth>, PublicIdentity),
    Session(PublicIdentity),
    Exchange(Box<Exchange>),
}

/// A phrase exchange, on either side.
struct Exchange {
    /// Issuer: `None` until the other side spent the phrase.
    id: Option<ExchangeId>,
    /// The phrase, if issued here.
    invite: Option<InviteId>,
    /// Known with the code.
    peer: Option<PublicIdentity>,
    sealer: FrameSealer,
    opener: FrameOpener,
    side: Side,
}

// Kept unboxed: `Exchange` is boxed.
#[allow(clippy::large_enum_variant)]
enum Side {
    Issuer(IssuerHandshake),
    Joiner(JoinerHandshake),
}

/// Queues `messages`, sealed; `false` if the connection is lost.
fn send_sealed(link: &Link, sealer: &mut FrameSealer, messages: &[PhraseMsg]) -> bool {
    messages
        .iter()
        .all(|message| sealer.seal(message).is_ok_and(|frame| link.send(frame)))
}

/// A frame of a version before the one sessions need.
fn is_older(error: WireError) -> bool {
    matches!(error, WireError::UnsupportedVersion(v) if v < *SESSION_VERSIONS.start())
}

fn send_close(link: &Link) {
    link.send(encode_frame(&SessionFrame::new(SessionBody::Close)));
}

/// A phrase whose keys are being derived.
struct NewPhrase {
    id: InviteId,
    text: PhraseText,
    /// Whichever comes first, as for [`PhraseInvites`].
    mono_end: Duration,
    wall_end: Timestamp,
}

/// A phrase that can be used, or whose exchange is running.
struct Issued {
    keys: PhraseKeys,
    mono_end: Duration,
    wall_end: Timestamp,
    /// Accepts on the temporary service, and stops it when dropped.
    service: Arc<Task>,
}

/// A phrase typed here, until the connection is made.
struct Joining {
    id: ExchangeId,
    call: Option<(PhraseKeys, Task)>,
}

struct Session {
    connection: u64,
    session: DmSession,
    opened: Duration,
    /// Last frame received.
    heard: Duration,
    /// A ping was sent since then.
    pinged: bool,
}

/// The attempts to reach a contact.
#[derive(Default)]
struct Call {
    /// End of the last attempt or session.
    ended: Option<Duration>,
    /// Until then, call again soon.
    soon_until: Duration,
    running: Option<(u64, Task)>,
}

struct Core<T: Transport, C: Clock + Clone> {
    local: Local<C>,
    transport: Arc<T>,
    phrase_kdf: KdfParams,
    /// The private service; `None` while it must be launched again.
    service: Option<T::Service>,
    service_retry: Duration,
    onion: OnionIdentity,
    probe: ClientAuthPublic,
    /// The transport does not have the current keys yet.
    access_stale: bool,
    /// Ephemeral messages the interface knows.
    shown: HashSet<MessageKey>,
    /// Contacts whose clock was already said to differ.
    wrong_clocks: HashSet<PublicIdentity>,
    /// Contacts already said to use an older version, since the launch.
    older: HashSet<PublicIdentity>,
    next_purge: Duration,
    registry: SessionRegistry,
    sessions: HashMap<PublicIdentity, Session>,
    /// When each contact last opened a session.
    arrivals: HashMap<PublicIdentity, Duration>,
    calls: HashMap<PublicIdentity, Call>,
    connections: HashMap<u64, Connection>,
    /// Connections, calls and exchanges.
    next_id: u64,
    invites: PhraseInvites,
    issued: HashMap<InviteId, Issued>,
    joining: Option<Joining>,
    writers: JoinSet<()>,
    inbox: Sender<T>,
    /// Events the interface has not taken yet.
    out: VecDeque<Event>,
    _helpers: [Task; 2],
}

async fn accept<S: OnionService>(service: &mut Option<S>) -> Option<S::Stream> {
    match service {
        Some(service) => service.accept().await,
        None => std::future::pending().await,
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        events: mpsc::Sender<Event>,
        mut inbox: mpsc::Receiver<Inbox<T::Stream>>,
    ) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let ready = self.out.len() < MAX_WAITING_EVENTS;
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(Command::Quit) => break,
                    Some(command) => {
                        if let Err(e) = self.on_command(command) {
                            self.out.push_back(Event::Error(e));
                        }
                    }
                },
                () = events.closed() => break,
                Ok(permit) = events.reserve(), if !self.out.is_empty() => {
                    if let Some(event) = self.out.pop_front() {
                        permit.send(event);
                    }
                }
                Some(message) = inbox.recv(), if ready => self.on_inbox(message),
                stream = accept(&mut self.service), if ready => match stream {
                    Some(stream) => self.on_caller(stream),
                    None => {
                        warn!("the private service stopped");
                        self.service = None;
                    }
                },
                _ = tick.tick() => self.on_tick(),
            }
        }
        // Tasks still reporting must not wait for this one.
        drop(inbox);
        self.hang_up_everyone();
        let mut writers = std::mem::take(&mut self.writers);
        let flushed = async { while writers.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(QUIT_GRACE, flushed).await;
        // The profile is closed before `events`.
        drop(self);
    }

    fn now(&self) -> Duration {
        self.local.clock.mono()
    }

    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn on_command(&mut self, command: Command) -> Result<(), UserError> {
        match command {
            // No room is kept here yet (plan 3, task 16): none can be invited into.
            Command::CreatePhrase { room: Some(_) } => return Err(UserError::NotInRoom),
            Command::CreatePhrase { room: None } => self.create_phrase()?,
            Command::CancelPhrase(id) => self.cancel_phrase(id),
            Command::JoinWithPhrase(text) => self.join(&text)?,
            Command::CancelJoin => self.cancel_join(),
            Command::ConfirmCode(id) => self.answer(id, true),
            Command::RejectCode(id) => self.answer(id, false),
            Command::Send { to, mode, body } => self.send_message(to, mode, body)?,
            Command::SetNick(nick) => {
                self.local.profile.set_nick(&self.local.store, nick)?;
                self.show_nick();
            }
            Command::RenameContact(id, name) => {
                if !self.local.book.rename(&self.local.store, &id, name)? {
                    return Err(UserError::UnknownContact);
                }
                self.show_contacts();
            }
            Command::RemoveContact { id, erase } => self.remove_contact(&id, erase)?,
            Command::EraseConversation(room) => {
                let contact = self.contact_of(&room)?;
                self.erase_conversation(&contact)?;
            }
            Command::DeleteMessage { room, key } => self.delete_message(room, key)?,
            Command::ReadOlder { room } => {
                let contact = self.contact_of(&room)?;
                let (messages, more) = self.local.older(&contact, room)?;
                self.out.push_back(Event::History {
                    room,
                    messages,
                    more,
                });
            }
            Command::UseBridges(bridges) => {
                let connection = settings::Connection::from_bridges(bridges);
                let bridges = connection.bridges();
                let apply = || Ok(self.transport.set_bridges(bridges)?);
                change_connection(&self.local.store, &connection, apply)?;
                self.out
                    .push_back(Event::Bridges(bridges.map(BridgeConfig::kind)));
            }
            // Handled by `run`.
            Command::Quit => {}
        }
        Ok(())
    }

    fn on_inbox(&mut self, message: Inbox<T::Stream>) {
        match message {
            Inbox::Frame(id, frame) => self.on_frame(id, frame),
            Inbox::Progress(progress) => self.out.push_back(Event::TorProgress(progress)),
            Inbox::Reachability(state) => self.out.push_back(Event::Reachability(state)),
            Inbox::PhraseKeys(phrase, keys) => self.on_phrase_keys(phrase, keys),
            Inbox::PhraseCaller(invite, stream) => self.on_phrase_caller(invite, stream),
            Inbox::JoinKeys(id, keys) => self.on_join_keys(id, keys),
            Inbox::Joined(id, stream) => self.on_joined(id, stream),
            Inbox::Called(contact, call, stream) => self.on_called(contact, call, stream),
        }
    }

    fn on_tick(&mut self) {
        let now = self.now();
        while self.writers.try_join_next().is_some() {}
        if self.access_stale {
            self.sync_access();
        }
        if self.service.is_none() && now >= self.service_retry {
            self.relaunch(now);
        }
        let late: Vec<u64> = self
            .connections
            .iter()
            .filter(|(_, c)| c.deadline.is_some_and(|deadline| now >= deadline))
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            self.on_deadline(id);
        }
        self.expire_phrases(now);
        if now >= self.next_purge {
            self.next_purge = now + PURGE_PERIOD;
            self.purge();
        }
        let contacts: Vec<PublicIdentity> = self.sessions.keys().copied().collect();
        for contact in contacts {
            if self.is_dead(&contact, now) {
                info!("session dropped: no answer");
                self.hang_up(&contact);
            } else {
                self.with_session(&contact, |session, env| session.on_tick(env));
            }
        }
        self.place_calls(now);
    }

    // Access to the private services.

    /// Gives the transport who may call, and the keys to call the contacts with.
    /// Tried again at every tick until it works: until then a removed contact is
    /// still refused, by its identity.
    fn sync_access(&mut self) {
        let first = !std::mem::replace(&mut self.access_stale, true);
        match self.try_sync_access() {
            Ok(()) => self.access_stale = false,
            Err(e) if first => warn!("access keys not updated: {e}"),
            Err(_) => {}
        }
    }

    fn try_sync_access(&self) -> Result<(), UserError> {
        let clients = self.local.book.authorized(self.probe);
        let clients = clients.map_err(|_| UserError::Internal)?;
        if let Some(service) = &self.service {
            service.set_authorized(Some(&clients.keys()))?;
        }
        for contact in self.local.book.iter() {
            self.transport
                .set_client_key(&contact.onion, Some(&contact.reach_key))?;
        }
        Ok(())
    }

    fn relaunch(&mut self, now: Duration) {
        self.service_retry = now + SERVICE_RETRY;
        let launched = self
            .local
            .book
            .authorized(self.probe)
            .map_err(|_| UserError::Internal)
            .and_then(|clients| Ok(self.transport.launch(&self.onion, Some(&clients.keys()))?));
        match launched {
            Ok(service) => self.service = Some(service),
            Err(e) => self.out.push_back(Event::Error(e)),
        }
    }

    // Connections.

    fn connect(&mut self, stream: T::Stream, keep: Option<Arc<Task>>) -> (u64, Link) {
        let id = self.new_id();
        let wrap = move |frame| Inbox::Frame(id, frame);
        let link = Link::open(stream, self.inbox.clone(), wrap, &mut self.writers, keep);
        (id, link)
    }

    fn keep(&mut self, id: u64, link: Link, deadline: Option<Duration>, stage: Stage) {
        let connection = Connection {
            link,
            deadline,
            stage,
        };
        self.connections.insert(id, connection);
    }

    /// The connection is taken out, and put back only if it goes on: dropping it
    /// closes it.
    fn on_frame(&mut self, id: u64, frame: Option<Vec<u8>>) {
        let Some(connection) = self.connections.remove(&id) else {
            return;
        };
        let Connection {
            link,
            deadline,
            stage,
        } = connection;
        match stage {
            Stage::Incoming(mut auth) => {
                let frame = match frame.map(|f| (decode_frame(&f), f)) {
                    Some((Ok(frame), _)) => frame,
                    Some((Err(e), bytes)) => {
                        if is_older(e) {
                            self.show_older(claimed_identity(&bytes));
                        }
                        return;
                    }
                    None => return,
                };
                let step = auth.on_frame(&self.local.profile.identity, &self.local.book, frame);
                match step {
                    Ok(AuthStep { send, peer }) => {
                        if !send.is_none_or(|frame| link.send(encode_frame(&frame))) {
                            return;
                        }
                        match peer {
                            Some(contact) => self.open_session(id, link, contact, contact),
                            None => self.keep(id, link, deadline, Stage::Incoming(auth)),
                        }
                    }
                    Err(reason) => {
                        debug!(?reason, "incoming connection refused");
                        send_close(&link);
                    }
                }
            }
            Stage::Outgoing(mut auth, contact) => {
                let step = match frame.map(|f| decode_frame(&f)) {
                    Some(Ok(frame)) => auth.on_frame(&self.local.profile.identity, frame).ok(),
                    Some(Err(e)) => {
                        if is_older(e) {
                            self.show_older(Some(contact));
                        }
                        None
                    }
                    None => None,
                };
                let Some(AuthStep { send, peer }) = step else {
                    debug!("the contact's service did not accept the session");
                    send_close(&link);
                    return self.call_ended(contact);
                };
                if !send.is_none_or(|frame| link.send(encode_frame(&frame))) {
                    return self.call_ended(contact);
                }
                match peer {
                    Some(_) => self.open_session(id, link, contact, self.local.me()),
                    None => self.keep(id, link, deadline, Stage::Outgoing(auth, contact)),
                }
            }
            Stage::Session(contact) => {
                let frame = frame.map(|f| {
                    let f = link.unseal(f).ok_or(WireError::Malformed)?;
                    decode_frame(&f)
                });
                self.keep(id, link, deadline, Stage::Session(contact));
                match frame {
                    Some(Ok(frame)) => {
                        let now = self.now();
                        if let Some(session) = self.sessions.get_mut(&contact) {
                            session.heard = now;
                            session.pinged = false;
                        }
                        self.with_session(&contact, |session, env| session.on_frame(env, frame));
                    }
                    Some(Err(_)) => self.hang_up(&contact),
                    None => self.session_over(&contact),
                }
            }
            Stage::Exchange(exchange) => match frame {
                Some(frame) => self.on_exchange_frame(id, link, deadline, exchange, &frame),
                None => {
                    let outcome = self.interrupted(&exchange);
                    self.exchange_over(&exchange, outcome);
                }
            },
        }
    }

    fn on_deadline(&mut self, id: u64) {
        let Some(connection) = self.connections.remove(&id) else {
            return;
        };
        match connection.stage {
            Stage::Incoming(_) | Stage::Session(_) => {}
            Stage::Outgoing(_, contact) => self.call_ended(contact),
            Stage::Exchange(exchange) => {
                self.abort(&connection.link, exchange, AbortReason::Expired);
            }
        }
    }

    /// Someone reached the private service: a contact, or the probe.
    fn on_caller(&mut self, stream: T::Stream) {
        let callers = self
            .connections
            .iter()
            .filter(|(_, c)| matches!(c.stage, Stage::Incoming(_)))
            .map(|(id, _)| *id);
        // The oldest leaves its place: a contact proves who it is at once, and
        // must get in even if someone else fills the queue.
        let (count, oldest) = callers.fold((0, None), |(count, oldest), id| {
            (count + 1, Some(oldest.map_or(id, |o: u64| o.min(id))))
        });
        if let Some(oldest) = oldest.filter(|_| count >= MAX_CALLERS) {
            debug!("too many callers: the oldest is closed");
            self.connections.remove(&oldest);
        }
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, None);
        let auth = ServerAuth::new(self.onion.address());
        self.keep(id, link, Some(deadline), Stage::Incoming(auth));
    }

    // Calls to the contacts.

    /// Calls the contacts without a session whose turn has come: the most overdue
    /// first, so that nobody is forgotten, then those with messages waiting.
    fn place_calls(&mut self, now: Duration) {
        let answering: HashSet<PublicIdentity> = self
            .connections
            .values()
            .filter_map(|c| match c.stage {
                Stage::Outgoing(_, contact) => Some(contact),
                _ => None,
            })
            .collect();
        let ringing = self.calls.values().filter(|c| c.running.is_some()).count();
        let free = MAX_CALLS.saturating_sub(answering.len() + ringing);
        if free == 0 {
            return;
        }
        let mut due = Vec::new();
        for contact in self.local.book.iter() {
            let id = contact.identity;
            let call = self.calls.entry(id).or_default();
            if call.running.is_some()
                || self.sessions.contains_key(&id)
                || answering.contains(&id)
                || call.ended.is_some_and(|ended| now < ended + CALL_SOON)
            {
                continue;
            }
            // Unreadable: the call will tell.
            let idle = self.local.outbox.is_empty(&self.local.store, &id);
            let waiting = !idle.unwrap_or(false);
            let soon = waiting || now < call.soon_until;
            let pause = if soon { CALL_SOON } else { CALL_LATE };
            let turn = call.ended.map(|ended| ended + pause);
            if turn.is_none_or(|turn| now >= turn) {
                due.push((turn, !waiting, id, contact.onion));
            }
        }
        due.sort_by_key(|(turn, idle, ..)| (*turn, *idle));
        for (.., id, onion) in due.into_iter().take(free) {
            let number = self.new_id();
            let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
            let task = Task::spawn(async move {
                let stream = connect_with_retry(&*transport, &onion, &RetryPolicy::PEER).await;
                let _ = inbox.send(Inbox::Called(id, number, stream)).await;
            });
            self.calls.entry(id).or_default().running = Some((number, task));
        }
    }

    fn on_called(
        &mut self,
        contact: PublicIdentity,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        // Otherwise given up since.
        let current = self
            .calls
            .get_mut(&contact)
            .and_then(|call| call.running.take_if(|(running, _)| *running == number));
        if current.is_none() {
            return;
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(reason = connect_error_kind(&e), "contact not reached");
                return self.call_ended(contact);
            }
        };
        let Some((auth, hello)) = self
            .local
            .book
            .get(&contact)
            .map(|c| ClientAuth::new(&self.local.profile.identity, c))
        else {
            return;
        };
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, None);
        link.send(encode_frame(&hello));
        let stage = Stage::Outgoing(Box::new(auth), contact);
        self.keep(id, link, Some(deadline), stage);
    }

    fn call_ended(&mut self, contact: PublicIdentity) {
        let now = self.now();
        self.calls.entry(contact).or_default().ended = Some(now);
    }

    // Sessions.

    /// `contact` is authenticated on this connection, which `client` opened.
    fn open_session(
        &mut self,
        id: u64,
        link: Link,
        contact: PublicIdentity,
        client: PublicIdentity,
    ) {
        let now = self.now();
        let last = self.arrivals.get(&contact).filter(|_| client == contact);
        if last.is_some_and(|last| now < *last + SESSION_INTERVAL) {
            debug!("the contact reconnects too fast");
            return send_close(&link);
        }
        let stale = |s: &Session| now >= s.opened + STALE_SESSION;
        if self.sessions.get(&contact).is_some_and(stale) {
            self.registry.release(&contact);
        }
        if self.registry.admit(&contact, client) == Admission::RejectNew {
            send_close(&link);
            if client == self.local.me() {
                self.call_ended(contact);
            }
            return;
        }
        if client == contact {
            self.arrivals.insert(contact, now);
        }
        // Its copy of the group is dropped here, before the group is loaded.
        let replaced = self.sessions.remove(&contact).map(|s| s.connection);
        if let Some(old) = replaced.and_then(|id| self.connections.remove(&id)) {
            send_close(&old.link);
        }
        self.calls.insert(contact, Call::default());

        // The store always holds the latest group: a session saves it before
        // anything made with it leaves.
        let (book, mut env) = self.local.split();
        let opened = match book.get(&contact) {
            Some(c) => DmGroup::load(env.store, &c.room.0)
                .and_then(|group| group.ok_or(MlsError::Damaged))
                .map_err(SessionError::from)
                .and_then(|group| DmSession::new(&mut env, c, group)),
            None => Err(SessionError::ContactGone),
        };
        match opened {
            Ok((session, out)) => {
                info!(connection = id, "session opened");
                let session = Session {
                    connection: id,
                    session,
                    opened: now,
                    heard: now,
                    pinged: false,
                };
                self.sessions.insert(contact, session);
                self.keep(id, link, None, Stage::Session(contact));
                if replaced.is_none() {
                    self.show_online(contact, true);
                }
                self.carry_out(&contact, out);
            }
            Err(e) => {
                send_close(&link);
                self.registry.release(&contact);
                self.call_ended(contact);
                if replaced.is_some() {
                    self.show_online(contact, false);
                }
                self.session_failed(&contact, e);
            }
        }
    }

    fn with_session(
        &mut self,
        contact: &PublicIdentity,
        f: impl FnOnce(&mut DmSession, &mut Env<'_, C>) -> Result<Vec<SessionOut>, SessionError>,
    ) {
        let Some(session) = self.sessions.get_mut(contact) else {
            return;
        };
        let (_, mut env) = self.local.split();
        match f(&mut session.session, &mut env) {
            Ok(out) => self.carry_out(contact, out),
            Err(e) => {
                self.hang_up(contact);
                self.session_failed(contact, e);
            }
        }
    }

    fn carry_out(&mut self, contact: &PublicIdentity, out: Vec<SessionOut>) {
        let mut over = false;
        let room = self.local.book.get(contact).map(|c| c.room);
        for out in out {
            match out {
                SessionOut::Send(frame) => {
                    let connection = self
                        .sessions
                        .get(contact)
                        .and_then(|s| self.connections.get(&s.connection));
                    // What follows may still be an event: it must be shown.
                    over |= !connection.is_some_and(|c| c.link.send(encode_frame(&frame)));
                }
                SessionOut::Deliver(message) => {
                    self.show_message(view(&message, MessageState::Received));
                }
                SessionOut::Delivered(key) => self.out.push_back(Event::Delivered(key)),
                SessionOut::Refused { key, clock } => {
                    self.out.push_back(Event::Refused(key));
                    if clock {
                        self.show_clock_differs(contact);
                    }
                }
                SessionOut::ClockDiffers => self.show_clock_differs(contact),
                SessionOut::Deleted { key } => {
                    self.out
                        .extend(room.map(|room| Event::Deleted { room, key }));
                }
                SessionOut::StorageFull { theirs } => {
                    let full = room.map(|room| Event::StorageFull { room, theirs });
                    self.out.extend(full);
                }
                SessionOut::GroupRecreated => info!("conversation keys recreated"),
                // Rooms come to the runtime with plan 3, task 16.
                SessionOut::Room(_) => {}
                SessionOut::Close(reason) => {
                    info!(?reason, "session closed");
                    over = true;
                }
            }
        }
        if over {
            self.session_over(contact);
        }
    }

    /// Silent for [`PING_AFTER`], the contact is asked for a pong; still silent
    /// [`PONG_WITHIN`] later, the session is dead. A session can die without a word:
    /// a computer asleep, a network gone.
    fn is_dead(&mut self, contact: &PublicIdentity, now: Duration) -> bool {
        let Some(session) = self.sessions.get_mut(contact) else {
            return false;
        };
        let silent = now.saturating_sub(session.heard);
        if silent >= PING_AFTER + PONG_WITHIN {
            return true;
        }
        if silent >= PING_AFTER && !session.pinged {
            session.pinged = true;
            let ping = encode_frame(&SessionFrame::new(SessionBody::Ping));
            let connection = self.connections.get(&session.connection);
            return !connection.is_some_and(|c| c.link.send(ping));
        }
        false
    }

    /// Once per contact and launch; someone else is not named, nor announced.
    fn show_older(&mut self, claimed: Option<PublicIdentity>) {
        let Some(contact) = claimed.and_then(|id| self.local.book.get(&id)) else {
            return;
        };
        if self.older.insert(contact.identity) {
            let name = Some(contact.local_name.clone());
            self.out
                .push_back(Event::Error(UserError::OldVersion { name }));
        }
    }

    /// Ends the session, telling the contact.
    fn hang_up(&mut self, contact: &PublicIdentity) {
        let connection = self
            .sessions
            .get(contact)
            .and_then(|s| self.connections.get(&s.connection));
        if let Some(connection) = connection {
            send_close(&connection.link);
        }
        self.session_over(contact);
    }

    fn session_over(&mut self, contact: &PublicIdentity) {
        let Some(session) = self.sessions.remove(contact) else {
            return;
        };
        self.connections.remove(&session.connection);
        self.registry.release(contact);
        let now = self.now();
        let call = self.calls.entry(*contact).or_default();
        call.ended = Some(now);
        call.soon_until = now + CALL_LATE;
        self.show_online(*contact, false);
    }

    /// After a local failure, messages may have been stored without being shown.
    fn session_failed(&mut self, contact: &PublicIdentity, e: SessionError) {
        warn!("session failed: {e}");
        if !matches!(e, SessionError::ContactGone) {
            self.out.push_back(Event::Error(e.into()));
        }
        self.show_conversation(contact);
    }

    fn hang_up_everyone(&mut self) {
        for (_, connection) in std::mem::take(&mut self.connections) {
            match connection.stage {
                Stage::Exchange(exchange) => {
                    self.abort(&connection.link, exchange, AbortReason::Cancelled);
                }
                _ => send_close(&connection.link),
            }
        }
        self.sessions.clear();
    }

    // Messages.

    fn send_message(
        &mut self,
        to: PublicIdentity,
        mode: MessageMode,
        body: Body,
    ) -> Result<(), UserError> {
        let local = &mut self.local;
        let room = local.book.get(&to).ok_or(UserError::UnknownContact)?.room;
        let sent_at = local.clock.wall();
        let message = SignedMessage::sign(&local.profile.identity, room, sent_at, mode, body)?;
        let view = view(&message, MessageState::Pending);
        if mode == MessageMode::Ephemeral {
            local.ephemeral.insert(message.clone())?;
        }
        local
            .outbox
            .push(&local.store, &local.clock, &to, message)?;
        self.show_message(view);
        self.with_session(&to, |session, env| session.flush(env));
        Ok(())
    }

    fn purge(&mut self) {
        self.local.outbox.purge_expired(&self.local.clock);
        let ephemeral = &mut self.local.ephemeral;
        ephemeral.purge_expired();
        for key in self
            .shown
            .extract_if(|key| ephemeral.remaining(key).is_none())
        {
            self.out.push_back(Event::Expired(key));
        }
    }

    fn show_message(&mut self, message: MessageView) {
        if message.mode == MessageMode::Ephemeral {
            self.shown.insert(message.key);
        }
        self.out.push_back(Event::Message(message));
    }

    fn show_clock_differs(&mut self, contact: &PublicIdentity) {
        if let Some(contact) = self.local.book.get(contact)
            && self.wrong_clocks.insert(contact.identity)
        {
            let name = contact.local_name.clone();
            self.out
                .push_back(Event::Error(UserError::ClockDiffers { name }));
        }
    }

    fn show_conversation(&mut self, contact: &PublicIdentity) {
        match self.local.conversation(contact) {
            Ok((messages, older)) => {
                messages.into_iter().for_each(|m| self.show_message(m));
                self.out.extend(older.map(Event::OlderMessages));
            }
            Err(e) => self.out.push_back(Event::Error(e)),
        }
    }

    // Contacts.

    fn contact_view(&self, id: &PublicIdentity) -> Option<ContactView> {
        let contact = self.local.book.get(id)?;
        Some(ContactView {
            identity: *id,
            local_name: contact.local_name.clone(),
            room: contact.room,
            fingerprint: id.fingerprint(),
            online: self.sessions.contains_key(id),
        })
    }

    fn show_contacts(&mut self) {
        let contacts = self.local.book.iter();
        let contacts = contacts.filter_map(|c| self.contact_view(&c.identity));
        let event = Event::Contacts(contacts.collect());
        self.out.push_back(event);
    }

    fn show_online(&mut self, id: PublicIdentity, online: bool) {
        self.out.push_back(Event::ContactOnline { id, online });
    }

    fn show_everything(&mut self) {
        self.show_contacts();
        let contacts: Vec<_> = self.local.book.iter().map(|c| c.identity).collect();
        for contact in contacts {
            self.show_conversation(&contact);
        }
        self.show_nick();
    }

    fn show_nick(&mut self) {
        let nick = self.local.profile.nick.clone();
        self.out.push_back(Event::Nick(nick));
    }

    /// Ends every connection and call with a contact whose keys will change.
    fn forget_connections(&mut self, id: &PublicIdentity) {
        self.hang_up(id);
        self.connections
            .retain(|_, c| !matches!(&c.stage, Stage::Outgoing(_, contact) if contact == id));
        self.calls.remove(id);
        self.arrivals.remove(id);
    }

    fn forget_client_key(&self, onion: &OnionAddress) {
        if self.transport.set_client_key(onion, None).is_err() {
            warn!("a client key could not be removed");
        }
    }

    fn add_contact(&mut self, new: NewContact) -> Result<ContactView, UserError> {
        let id = new.identity;
        // Only this person learns of it: the other side is told nothing.
        let taken =
            self.local.book.iter().find(|c| {
                c.identity != id && (c.onion == new.onion || c.their_key == new.their_key)
            });
        if let Some(contact) = taken {
            let name = contact.local_name.clone();
            return Err(UserError::ContactConflict { name });
        }
        self.forget_connections(&id);
        let previous = self.local.book.get(&id).map(|c| c.onion);
        let onion = new.onion;
        let now = self.local.clock.wall();
        self.local.book.upsert(&self.local.store, new, now)?;
        if let Some(previous) = previous.filter(|previous| *previous != onion) {
            self.forget_client_key(&previous);
        }
        self.sync_access();
        let call = Call {
            soon_until: self.now() + CALL_LATE,
            ..Call::default()
        };
        self.calls.insert(id, call);
        self.show_contacts();
        self.contact_view(&id).ok_or(UserError::Internal)
    }

    fn remove_contact(&mut self, id: &PublicIdentity, erase: bool) -> Result<(), UserError> {
        let contact = self.local.book.get(id).ok_or(UserError::UnknownContact)?;
        let (onion, room) = (contact.onion, contact.room);
        // While the contact is known: an erase cut short is finished at the next start.
        if erase {
            self.erase_conversation(id)?;
        }
        self.forget_ephemeral(&room, true);
        self.forget_connections(id);
        // One already confirmed here would bring the contact back.
        self.cancel_exchanges(|e| e.peer == Some(*id));
        self.local.book.remove(&self.local.store, id)?;
        self.calls.remove(id);
        self.forget_client_key(&onion);
        self.sync_access();
        self.show_contacts();
        Ok(())
    }

    /// The contact whose conversation is `room`.
    fn contact_of(&self, room: &RoomId) -> Result<PublicIdentity, UserError> {
        let mut contacts = self.local.book.iter();
        let contact = contacts.find(|c| c.room == *room);
        contact.map(|c| c.identity).ok_or(UserError::UnknownContact)
    }

    /// Forgets the ephemeral messages of `room` kept in memory; `announce`: as expired.
    fn forget_ephemeral(&mut self, room: &RoomId, announce: bool) {
        for key in self.local.ephemeral.remove_room(room) {
            if self.shown.remove(&key) && announce {
                self.out.push_back(Event::Expired(key));
            }
        }
    }

    // Erase and delete.

    /// Erases this computer's copy of the conversation, and what waits for the contact.
    /// Deletions still leave: they are for the contact's copy.
    fn erase_conversation(&mut self, contact: &PublicIdentity) -> Result<(), UserError> {
        let room = self
            .local
            .book
            .get(contact)
            .ok_or(UserError::UnknownContact)?
            .room;
        let local = &mut self.local;
        // The log first: a waiting message whose entry is gone is never sent.
        PermanentLog::new(&local.store).erase(&room, local.clock.wall())?;
        local.store.request_compaction()?;
        local.outbox.forget(&local.store, contact)?;
        local.oldest.remove(&room);
        self.forget_ephemeral(&room, false);
        self.out.push_back(Event::Erased(room));
        // Space again: the contact's permanent messages wait for the next session.
        if self
            .sessions
            .get(contact)
            .is_some_and(|s| s.session.full_here())
        {
            self.hang_up(contact);
        }
        Ok(())
    }

    fn delete_message(&mut self, room: RoomId, key: MessageKey) -> Result<(), UserError> {
        let contact = self.contact_of(&room)?;
        let local = &mut self.local;
        if key.author != local.me() {
            return Err(UserError::CannotDelete);
        }
        let log = PermanentLog::new(&local.store);
        match log.get(&room, &key)? {
            Some(StoredEntry::Message { .. }) => {}
            Some(StoredEntry::Deleted { .. }) => {
                self.out.push_back(Event::Deleted { room, key });
                return Ok(());
            }
            None => return Err(UserError::CannotDelete),
        }
        let at = local.clock.wall();
        let deletion = SignedDeletion::sign(&local.profile.identity, room, key, at);
        // Queued first: after a crash between the two, it still leaves.
        if !local
            .outbox
            .push_deletion(&local.store, &contact, &deletion)?
        {
            return Err(UserError::TooManyDeletions);
        }
        log.delete_for_everyone(&deletion)?;
        self.out.push_back(Event::Deleted { room, key });
        self.with_session(&contact, |session, env| session.flush(env));
        Ok(())
    }

    // Phrases issued here.

    fn derive_keys(
        &self,
        phrase: Phrase,
        wrap: impl FnOnce(Result<PhraseKeys, KdfError>) -> Inbox<T::Stream> + Send + 'static,
    ) {
        let (kdf, inbox) = (self.phrase_kdf, self.inbox.clone());
        tokio::task::spawn_blocking(move || {
            let keys = PhraseKeys::derive_with(&phrase, &kdf);
            let _ = inbox.blocking_send(wrap(keys));
        });
    }

    /// Also when the list is full: the end of the exchange decides, once it knows
    /// whether the other person is a contact already.
    fn create_phrase(&mut self) -> Result<(), UserError> {
        let (wall, mono) = (self.local.clock.wall(), self.now());
        let (id, phrase) = self.invites.issue(wall, mono);
        let ttl = u64::try_from(PHRASE_TTL.as_millis()).unwrap_or(0);
        let new = NewPhrase {
            id,
            text: PhraseText::new(phrase.canonical()),
            mono_end: mono + PHRASE_TTL,
            wall_end: Timestamp(wall.0.saturating_add(ttl)),
        };
        self.derive_keys(phrase, move |keys| Inbox::PhraseKeys(new, keys));
        Ok(())
    }

    fn on_phrase_keys(&mut self, new: NewPhrase, keys: Result<PhraseKeys, KdfError>) {
        let id = new.id;
        let launched = keys
            .map_err(|e| UserError::from(StoreError::from(e)))
            .and_then(|keys| {
                let clients = [keys.client_auth().public()];
                let service = self.transport.launch(&keys.onion(), Some(&clients));
                Ok((service?, keys))
            });
        let (mut service, keys) = match launched {
            Ok(launched) => launched,
            Err(e) => {
                self.invites.cancel(id);
                return self.out.push_back(Event::Error(e));
            }
        };
        let inbox = self.inbox.clone();
        let service = Arc::new(Task::spawn(async move {
            while let Some(stream) = service.accept().await {
                if inbox.send(Inbox::PhraseCaller(id, stream)).await.is_err() {
                    return;
                }
            }
        }));
        let issued = Issued {
            keys,
            mono_end: new.mono_end,
            wall_end: new.wall_end,
            service,
        };
        self.issued.insert(id, issued);
        self.out.push_back(Event::PhraseCreated {
            id,
            phrase: new.text,
            expires_at: new.wall_end,
        });
    }

    /// Someone who has the phrase reached its temporary service.
    fn on_phrase_caller(&mut self, invite: InviteId, stream: T::Stream) {
        let callers = self.connections.values().filter(|c| {
            matches!(&c.stage, Stage::Exchange(e) if e.id.is_none() && e.invite == Some(invite))
        });
        let callers = callers.count();
        let Some(issued) = self.issued.get(&invite) else {
            return;
        };
        if callers >= MAX_PHRASE_CALLERS {
            return;
        }
        let (sealer, opener) = FrameKeys::issuer(issued.keys.handshake_key()).split();
        let card = self.new_card();
        let side = Side::Issuer(IssuerHandshake::new(
            &issued.keys,
            self.local.me(),
            self.local.profile.nick.clone(),
            card,
        ));
        let service = issued.service.clone();
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, Some(service));
        let exchange = Exchange {
            id: None,
            invite: Some(invite),
            peer: None,
            sealer,
            opener,
            side,
        };
        let stage = Stage::Exchange(Box::new(exchange));
        self.keep(id, link, Some(deadline), stage);
    }

    fn new_card(&self) -> MyCard {
        MyCard {
            onion: self.onion.address(),
            reach_key: ClientAuthSecret::generate(),
        }
    }

    fn cancel_phrase(&mut self, invite: InviteId) {
        self.invites.cancel(invite);
        self.cancel_exchanges(|e| e.invite == Some(invite) && e.id.is_some());
        self.issued.remove(&invite);
    }

    fn cancel_exchanges(&mut self, which: impl Fn(&Exchange) -> bool) {
        let cancelled: Vec<Connection> = self
            .connections
            .extract_if(|_, c| matches!(&c.stage, Stage::Exchange(e) if which(e)))
            .map(|(_, connection)| connection)
            .collect();
        for Connection { link, stage, .. } in cancelled {
            if let Stage::Exchange(exchange) = stage {
                self.abort(&link, exchange, AbortReason::Cancelled);
            }
        }
    }

    /// Stops the services of expired phrases, except during their exchange.
    fn expire_phrases(&mut self, now: Duration) {
        let wall = self.local.clock.wall();
        let connections = &self.connections;
        self.issued.retain(|invite, issued| {
            let running = |c: &Connection| {
                matches!(&c.stage, Stage::Exchange(e) if e.invite == Some(*invite) && e.id.is_some())
            };
            (now < issued.mono_end && wall < issued.wall_end)
                || connections.values().any(running)
        });
    }

    // Phrases typed here.

    /// As [`Core::create_phrase`], also when the list is full.
    fn join(&mut self, text: &PhraseText) -> Result<(), UserError> {
        let phrase = Phrase::parse(text.as_str())?;
        self.stop_joining();
        let id = ExchangeId(self.new_id());
        self.joining = Some(Joining { id, call: None });
        self.derive_keys(phrase, move |keys| Inbox::JoinKeys(id, keys));
        Ok(())
    }

    fn cancel_join(&mut self) {
        self.stop_joining();
        self.cancel_exchanges(|e| e.invite.is_none());
    }

    /// The keys, if the temporary service was being called.
    fn stop_joining(&mut self) -> Option<PhraseKeys> {
        let (keys, _) = self.joining.take()?.call?;
        self.forget_client_key(&keys.onion().address());
        Some(keys)
    }

    fn on_join_keys(&mut self, id: ExchangeId, keys: Result<PhraseKeys, KdfError>) {
        let Some(joining) = self.joining.as_mut().filter(|j| j.id == id) else {
            return;
        };
        let keys = keys
            .map_err(|e| UserError::from(StoreError::from(e)))
            .and_then(|keys| {
                let (onion, key) = (keys.onion().address(), keys.client_auth());
                self.transport.set_client_key(&onion, Some(&key))?;
                Ok(keys)
            });
        let keys = match keys {
            Ok(keys) => keys,
            Err(e) => {
                self.joining = None;
                return self.out.push_back(Event::Error(e));
            }
        };
        let onion = keys.onion().address();
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        // Only the connection is tried again, never the exchange: each one gives
        // someone in the middle a guess at the code.
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &onion, &RetryPolicy::PEER).await;
            let _ = inbox.send(Inbox::Joined(id, stream)).await;
        });
        joining.call = Some((keys, task));
    }

    fn on_joined(&mut self, id: ExchangeId, stream: Result<T::Stream, ConnectError>) {
        if self.joining.as_ref().is_none_or(|j| j.id != id) {
            return;
        }
        let Some(keys) = self.stop_joining() else {
            return;
        };
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(
                    reason = connect_error_kind(&e),
                    "phrase service not reached"
                );
                return self
                    .out
                    .push_back(Event::Error(UserError::PhraseUnreachable));
            }
        };
        let (sealer, opener) = FrameKeys::joiner(keys.handshake_key()).split();
        let nick = self.local.profile.nick.clone();
        let me = &self.local.profile.identity;
        let (handshake, hello) = match JoinerHandshake::new(&keys, me, nick, self.new_card()) {
            Ok(started) => started,
            Err(e) => {
                warn!("phrase exchange not started: {e}");
                let outcome = ExchangeOutcome::Interrupted { known: false };
                return self.out.push_back(Event::ExchangeEnded { id, outcome });
            }
        };
        let exchange = Box::new(Exchange {
            id: Some(id),
            invite: None,
            peer: None,
            sealer,
            opener,
            side: Side::Joiner(handshake),
        });
        let deadline = Some(self.now() + STEP_TIMEOUT);
        let (connection, link) = self.connect(stream, None);
        let first = Outcome {
            send: vec![hello],
            event: None,
        };
        self.advance(connection, link, deadline, exchange, Ok(first));
    }

    // Exchanges, on either side.

    fn on_exchange_frame(
        &mut self,
        id: u64,
        link: Link,
        mut deadline: Option<Duration>,
        mut exchange: Box<Exchange>,
        frame: &[u8],
    ) {
        let message = match exchange.opener.open(frame) {
            Ok(message) => message,
            Err(e) => {
                if matches!(e, FrameCryptoError::Wire(e) if is_older(e)) {
                    let older = UserError::OldVersion { name: None };
                    self.out.push_back(Event::Error(older));
                }
                return self.abort(&link, exchange, AbortReason::Invalid);
            }
        };
        if let (None, Some(invite)) = (exchange.id, exchange.invite) {
            // Only a real start spends the phrase.
            if !matches!(message, PhraseMsg::Hello { .. }) {
                return;
            }
            let now = self.now();
            if let Err(reason) = self.invites.admit(invite, self.local.clock.wall(), now) {
                send_sealed(&link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
                return;
            }
            exchange.id = Some(ExchangeId(self.new_id()));
            deadline = Some(now + STEP_TIMEOUT);
        }
        let result = match &mut exchange.side {
            Side::Issuer(handshake) => handshake.on_msg(message),
            Side::Joiner(handshake) => handshake.on_msg(&self.local.profile.identity, message),
        };
        self.advance(id, link, deadline, exchange, result);
    }

    /// The person compared the codes.
    fn answer(&mut self, id: ExchangeId, same: bool) {
        let connection = self.connections.iter().find_map(|(connection, c)| {
            matches!(&c.stage, Stage::Exchange(e) if e.id == Some(id)).then_some(*connection)
        });
        let Some(connection) = connection else {
            // It ended in the meantime, as its event says.
            return;
        };
        let Some(Connection {
            link,
            deadline,
            stage: Stage::Exchange(mut exchange),
        }) = self.connections.remove(&connection)
        else {
            return;
        };
        let me = &self.local.profile.identity;
        if same {
            let result = match &mut exchange.side {
                Side::Issuer(handshake) => handshake.confirm(me),
                Side::Joiner(handshake) => handshake.confirm(me),
            };
            return self.advance(connection, link, deadline, exchange, result);
        }
        let abort = match &mut exchange.side {
            Side::Issuer(handshake) => handshake.reject(),
            Side::Joiner(handshake) => handshake.reject(),
        };
        send_sealed(&link, &mut exchange.sealer, &[abort]);
        self.exchange_over(
            &exchange,
            ExchangeOutcome::Refused(AbortReason::CodeMismatch),
        );
    }

    /// Carries out one step of an exchange and keeps its connection if it goes on.
    fn advance(
        &mut self,
        connection: u64,
        link: Link,
        mut deadline: Option<Duration>,
        mut exchange: Box<Exchange>,
        result: Result<Outcome, HandshakeError>,
    ) {
        let Outcome { send, event } = match result {
            Ok(outcome) => outcome,
            // Confirmed twice.
            Err(HandshakeError::NotReady) => Outcome {
                send: Vec::new(),
                event: None,
            },
            Err(e) => {
                warn!("phrase exchange failed: {e}");
                let reason = AbortReason::Cancelled;
                send_sealed(&link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
                let outcome = self.interrupted(&exchange);
                return self.exchange_over(&exchange, outcome);
            }
        };
        if let Some(Step::Done(new)) = event {
            let contact = new.identity;
            // Kept here before the other side is told it can keep us. A full list
            // refuses only someone new.
            match self.add_contact(*new) {
                Ok(view) => {
                    let sent = send_sealed(&link, &mut exchange.sealer, &send);
                    self.exchange_over(&exchange, ExchangeOutcome::Added(view));
                    if sent {
                        self.go_on_as_session(connection, link, exchange, contact);
                    }
                }
                // Closed without a word, as if the connection were lost: a reason
                // could tell the other side who the contacts are.
                Err(e) => {
                    self.out.push_back(Event::Error(e));
                    let outcome = self.interrupted(&exchange);
                    self.exchange_over(&exchange, outcome);
                }
            }
            return;
        }
        let sent = send_sealed(&link, &mut exchange.sealer, &send);
        if let Some(Step::Aborted(reason)) = event {
            return self.exchange_over(&exchange, ExchangeOutcome::Refused(reason));
        }
        if !sent {
            let outcome = self.interrupted(&exchange);
            return self.exchange_over(&exchange, outcome);
        }
        if let (
            Some(Step::ShowCode {
                code,
                peer,
                nick,
                room,
            }),
            Some(id),
        ) = (event, exchange.id)
        {
            deadline = Some(self.now() + COMPARE_TIMEOUT);
            exchange.peer = Some(peer);
            self.out.push_back(Event::ExchangeCode {
                id,
                code,
                peer,
                nick,
                room,
            });
        }
        self.keep(connection, link, deadline, Stage::Exchange(exchange));
    }

    /// The exchange proved both identities: its connection goes on as the first
    /// session of the two contacts, without a new `Hello` and without waiting for the
    /// private services to be published. The frames stay sealed with the keys of the
    /// exchange. The one who typed the phrase is the client. On the issuer's side the
    /// temporary service lives as long as this connection, and lets nobody else in.
    fn go_on_as_session(
        &mut self,
        connection: u64,
        mut link: Link,
        exchange: Box<Exchange>,
        contact: PublicIdentity,
    ) {
        let client = match exchange.side {
            Side::Joiner(_) => self.local.me(),
            Side::Issuer(_) => contact,
        };
        let Exchange { sealer, opener, .. } = *exchange;
        link.seal(sealer, opener);
        self.open_session(connection, link, contact, client);
    }

    /// Lost, or failed here. Between known contacts, the keys may now differ on the
    /// two sides.
    fn interrupted(&self, exchange: &Exchange) -> ExchangeOutcome {
        let known = exchange
            .peer
            .is_some_and(|p| self.local.book.get(&p).is_some());
        ExchangeOutcome::Interrupted { known }
    }

    /// Stops an exchange from here, telling the other side.
    fn abort(&mut self, link: &Link, mut exchange: Box<Exchange>, reason: AbortReason) {
        send_sealed(link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
        self.exchange_over(&exchange, ExchangeOutcome::Refused(reason));
    }

    /// The phrase is spent: its service stops once the last frame has left.
    fn exchange_over(&mut self, exchange: &Exchange, outcome: ExchangeOutcome) {
        let Some(id) = exchange.id else {
            return;
        };
        if let Some(invite) = exchange.invite {
            self.issued.remove(&invite);
        }
        self.out.push_back(Event::ExchangeEnded { id, outcome });
    }
}
