//! Everything running together: one task owns the profile, the contacts, the
//! phrase exchanges and the sessions. It never waits for the network or for the
//! interface: connections, calls and key derivations run beside it and report
//! to its inbox.
//!
//! Logs never hold a message, a phrase, a code, an address or who a contact is.

mod contacts;
mod directory;
mod phrases;
mod public;
mod public_rooms;
mod requests;
mod rooms;
mod work;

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
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{Body, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::phrase::{AbortReason, PhraseMsg};
use akiba_proto::pow::ProfileWork;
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

use crate::contacts::{ContactBook, IgnoreList, OnionKeys};
use crate::events::{
    CancelReason, Command, ContactView, Event, ExchangeId, ExchangeOutcome, MessageState,
    MessageView, PhraseText, Target, UserError,
};
use crate::framing::{FrameCryptoError, FrameKeys, FrameOpener, FrameSealer, MAX_FRAME};
use crate::handshake::{
    Event as Step, HandshakeError, InviteId, IssuerHandshake, JoinerHandshake, MyCard, NewContact,
    Outcome, PhraseInvites,
};
use crate::invites::Invites;
use crate::link::{Link, Task};
use crate::outbox::Outbox;
use crate::phrase::{PHRASE_KDF, PHRASE_TTL, Phrase, PhraseKeys};
use crate::public_link::{PublicLink, PublicServerAuth};
use crate::room_link::{RoomClientAuth, RoomLink, RoomServerAuth};
use crate::rooms::{RoomBook, RoomKind};
use crate::session::{
    Admission, AuthStep, ClientAuth, DmSession, Env, RATE_PERIOD, ServerAuth, SessionError,
    SessionOut, SessionRegistry,
};
use crate::settings::{self, change_connection, load_connection, save_connection};
use work::WorkSlot;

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
/// Calls at a time, to contacts and to the members of the rooms.
const MAX_CALLS: usize = 8;
/// Incoming connections that have not proven who they are, on the private
/// service and on each phrase's.
const MAX_CALLERS: usize = 64;
const MAX_PHRASE_CALLERS: usize = 4;
/// For a caller of a phrase's service to send its first frame, a hello.
const FIRST_FRAME_DEADLINE: Duration = Duration::from_secs(15);
/// Calls closed without a hello before the phrase is cancelled: someone else has it.
const MAX_CUT_CALLERS: u8 = 3;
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

    /// Slow on purpose (Argon2id, then the profile's proof of work, about a
    /// minute), like [`Runtime::open`]: not on the interface thread. A profile
    /// closed before its work is sealed computes it at its next opening.
    pub fn create_profile(dir: &Path, nick: Nick, password: &str) -> Result<(), UserError> {
        let (store, profile) = Profile::create(dir, nick, password, KdfParams::PROFILE_DEFAULT)?;
        let work = ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work)?;
        Ok(())
    }

    /// Before the transport starts: an open profile keeps a second Akiba out of the
    /// directory, whose Tor files the transport cleans. A profile without its
    /// proof of work starts computing it in the background.
    pub fn open(dir: &Path, password: &str) -> Result<OpenProfile, UserError> {
        let (store, profile) = Profile::unlock(dir, password)?;
        let store = Arc::new(store);
        let work = WorkSlot::load_or_compute(&store, profile.identity.public())?;
        Ok(OpenProfile {
            store,
            profile,
            contact_quota: Quota::CONTACT,
            work,
            hasty: false,
        })
    }
}

/// An unlocked profile, not online yet.
#[derive(Debug)]
pub struct OpenProfile {
    store: Arc<EncryptedStore>,
    profile: Profile,
    contact_quota: Quota,
    work: WorkSlot,
    /// Sends at once in a public room, past its rate: only tests flood.
    hasty: bool,
}

impl OpenProfile {
    /// The profile's proof of work; `None` while it is computed in the
    /// background (plan 5, decision 13).
    pub fn profile_work(&self) -> Option<ProfileWork> {
        self.work.get()
    }

    /// For tests: the profile as if its proof of work were still computed.
    #[cfg(feature = "test-hooks")]
    pub fn forget_profile_work_for_tests(&mut self) {
        self.work = WorkSlot::default();
    }

    /// For tests: the app sends at once in a public room, never waiting for
    /// its rate nor refusing its repeats, as a spammer's would.
    #[cfg(feature = "test-hooks")]
    pub fn send_without_waiting_for_tests(&mut self) {
        self.hasty = true;
    }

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
            // A computation under way seals the work on its own.
            work,
            hasty,
        } = self;
        let book = ContactBook::load(&store)?;
        let ignored = IgnoreList::load(&store)?;
        finish_erases(&store, &book, clock.wall())?;
        drop_older_queues(&store, &profile.identity, &book, clock.wall())?;
        let rooms = RoomBook::load(&store)?;
        let public_rooms = public_rooms::PublicRooms::load(&store, Duration::ZERO)?;
        let room_invites = Invites::load(&store)?;
        let keys = OnionKeys::load_or_create(&store)?;
        let own = keys.service.address();
        let probe = keys.probe.public();
        let authorized = book.authorized(probe).map_err(|_| UserError::Internal)?;
        transport.set_client_key(&own, Some(&keys.probe))?;
        let service = transport.launch(&keys.service, Some(&authorized.keys()))?;
        let public = public::PublicService::new()?;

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
                ignored,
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
            public,
            directory: directory::DirectoryRun::new(Duration::ZERO),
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
            rooms: Vec::new(),
            unreadable: Vec::new(),
            formers: Vec::new(),
            room_invites,
            room_registry: SessionRegistry::new(),
            room_clocks: HashSet::new(),
            room_arrivals: HashMap::new(),
            joining_services: HashMap::new(),
            public_rooms,
            work,
            hasty,
            requests: requests::RequestRun::default(),
            writers: JoinSet::new(),
            inbox,
            out: VecDeque::from([Event::Bridges(bridges)]),
            _helpers: helpers,
        };
        core.sync_access();
        core.launch_public(core.now());
        core.open_rooms(rooms);
        core.open_public_rooms();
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
    /// Someone reached the service of this room.
    RoomCaller(RoomId, S),
    RoomServiceDown(RoomId),
    /// The end of the call to this member of the room.
    RoomCalled(RoomId, PublicIdentity, u64, Result<S, ConnectError>),
    /// Someone reached the public service.
    PublicCaller(S),
    PublicServiceDown,
    /// The end of the call to this peer of the directory.
    DirectoryCalled(OnionAddress, u64, Result<S, ConnectError>),
    /// The work of a listing of this node, for this draft.
    ListingWork(akiba_proto::listing::ListingId, u64, akiba_proto::pow::Work),
    /// A call to someone present in a public room: the room, who, at which
    /// address, the call's number.
    PublicRoomCalled(
        akiba_proto::listing::ListingId,
        PublicIdentity,
        OnionAddress,
        u64,
        Result<S, ConnectError>,
    ),
    /// The work of an own message of a public room is done.
    MessageWork(
        akiba_proto::listing::ListingId,
        Box<akiba_proto::public::PublicMessage>,
    ),
    /// The work of the own knock with this number.
    KnockWork(u64, akiba_proto::pow::Work),
    /// The end of the request call with this number: a knock or an admission.
    RequestCalled(u64, Result<S, ConnectError>),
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

/// The messages an older version queued for offline contacts are not sent.
fn drop_older_queues(
    store: &EncryptedStore,
    me: &Identity,
    book: &ContactBook,
    now: Timestamp,
) -> Result<(), UserError> {
    let mut dropped = false;
    for contact in book.iter() {
        let (id, room) = (contact.identity, contact.room);
        dropped |= Outbox::drop_queued_by_older_version(store, me, &id, &room, now)?;
    }
    if dropped {
        store.request_compaction()?;
    }
    Ok(())
}

/// The profile and what is kept in memory beside it.
struct Local<C: Clock + Clone> {
    profile: Profile,
    store: Arc<EncryptedStore>,
    book: ContactBook,
    /// Those whose messages are never shown (`/ignore`).
    ignored: IgnoreList,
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
    unconfirmed: &HashSet<MessageKey>,
    message: &SignedMessage,
) -> MessageState {
    let key = message.key();
    if key.author != *me {
        MessageState::Received
    } else if waiting.contains(&key) {
        MessageState::Pending
    } else if unconfirmed.contains(&key) {
        MessageState::Refused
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
    fn waiting(&mut self, contact: &PublicIdentity) -> HashSet<MessageKey> {
        let none = HashSet::new();
        let waiting = self
            .outbox
            .next(&self.clock, contact, &none, usize::MAX, true);
        waiting.iter().map(SignedMessage::key).collect()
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
        let (me, waiting) = (self.me(), self.waiting(contact));
        let lost = self.outbox.unconfirmed(&self.store, &me, contact)?;
        let messages = entries.iter().filter_map(|entry| match entry {
            StoredEntry::Message { message, .. } => {
                Some(view(message, state(&me, &waiting, &lost, message)))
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
        let (me, waiting) = (self.me(), self.waiting(contact));
        let lost = self.outbox.unconfirmed(&self.store, &me, contact)?;
        let ephemeral = self.ephemeral.messages(&room).into_iter();
        messages
            .extend(ephemeral.map(|message| view(message, state(&me, &waiting, &lost, message))));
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
    /// Someone reached the service of a room.
    RoomIncoming(RoomId, RoomServerAuth),
    /// This side reached a member's service for a room.
    RoomOutgoing(RoomId, Box<RoomClientAuth>, PublicIdentity),
    RoomLinked(RoomId, PublicIdentity, Box<RoomLink>),
    /// Someone reached the public service, and has not opened its link yet.
    PublicIncoming(Box<PublicServerAuth>),
    PublicLinked(Box<PublicLink>),
    /// This side called someone present in a public room.
    PublicOutgoing(
        akiba_proto::listing::ListingId,
        PublicIdentity,
        Box<crate::public_link::PublicClientAuth>,
    ),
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

impl Exchange {
    /// The phrase, if this is a caller of its service that has not said hello yet: a
    /// connection is kept past its first frame only once it has an `id`.
    fn silent_caller_of(&self) -> Option<InviteId> {
        self.invite.filter(|_| self.id.is_none())
    }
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
    /// A room phrase: the room it also brings into.
    room: Option<RoomId>,
    text: PhraseText,
    /// Whichever comes first, as for [`PhraseInvites`].
    mono_end: Duration,
    wall_end: Timestamp,
}

/// A phrase that can be used, or whose exchange is running.
struct Issued {
    keys: PhraseKeys,
    room: Option<RoomId>,
    mono_end: Duration,
    wall_end: Timestamp,
    /// Accepts on the temporary service, and stops it when dropped.
    service: Arc<Task>,
    /// Calls closed without a hello.
    cut: u8,
    /// An exchange started: the phrase can no longer be cancelled by its callers.
    spent: bool,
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
    public: public::PublicService,
    directory: directory::DirectoryRun,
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
    rooms: Vec<rooms::RoomRun>,
    /// Rooms of the profile that do not read back, left as they are.
    unreadable: Vec<RoomId>,
    /// Rooms this member is out of: their messages, to read.
    formers: Vec<crate::rooms::FormerRoom>,
    room_invites: Invites,
    /// One link per room and member.
    room_registry: SessionRegistry<(RoomId, PublicIdentity)>,
    /// Members whose clock was already said to differ.
    room_clocks: HashSet<(RoomId, PublicIdentity)>,
    /// When each member last opened a link to a room, as for the contacts.
    room_arrivals: HashMap<(RoomId, PublicIdentity), Duration>,
    /// Services of the rooms being joined.
    joining_services: HashMap<RoomId, rooms::RoomService>,
    writers: JoinSet<()>,
    inbox: Sender<T>,
    /// Events the interface has not taken yet.
    out: VecDeque<Event>,
    _helpers: [Task; 2],
    public_rooms: public_rooms::PublicRooms,
    /// The profile's work, once done: given in attendances.
    work: WorkSlot,
    /// Sends past the rate of a public room: tests only.
    hasty: bool,
    /// The knocks, sent and received, in memory only.
    requests: requests::RequestRun,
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
            Command::CreatePhrase { room } => self.create_phrase(room)?,
            Command::CancelPhrase(id) => self.cancel_phrase(id),
            Command::JoinWithPhrase(text) => self.join(&text)?,
            Command::CancelJoin => self.cancel_join(),
            Command::ConfirmCode(id) => self.answer(id, true),
            Command::RejectCode(id) => self.answer(id, false),
            Command::Send {
                to: Target::Contact(to),
                mode,
                body,
            } => self.send_message(to, mode, body)?,
            Command::Send {
                to: Target::Room(room),
                mode,
                body,
            } => match self.public_rooms.listing_of(&room) {
                Some(id) => self.send_public_message(id, mode, body)?,
                None => self.send_to_room(room, mode, body)?,
            },
            Command::SetMode { conversation, mode } => self.set_mode(conversation, mode)?,
            Command::CreateRoom {
                name,
                kind: RoomKind::Public,
            } => self.create_public_room(name),
            Command::CreateRoom {
                name,
                kind: RoomKind::Listed,
            } => self.create_room(name, Some(*crate::random::<32>()))?,
            Command::CreateRoom { name, .. } => self.create_room(name, None)?,
            Command::Knock { name, owner } => self.knock(name, owner)?,
            Command::KnockListing(id) => self.knock_listing(id)?,
            Command::Admit { room, who } => self.admit(room, who)?,
            Command::Deny { room, who } => self.deny(room, who)?,
            Command::Join { name, owner } => self.join_public(name, owner)?,
            Command::JoinListing(id) => self.join_listing(id)?,
            Command::Invite { room, who } => self.invite(room, who)?,
            Command::AnswerInvite { id, accept } => self.answer_invite(id, accept)?,
            Command::ChangeRoom { room, op } => match self.public_rooms.listing_of(&room) {
                Some(id) => self.change_public(id, op)?,
                // A listed room goes under a fresh identifier of its owner.
                None if matches!(op, akiba_proto::room::RoomOp::Listed(Some(_))) => {
                    self.list_private(room)?
                }
                None if matches!(op, akiba_proto::room::RoomOp::Listed(None)) => {
                    self.unlist_private(room)?
                }
                None => self.change_room(room, op)?,
            },
            Command::Mute { room, who } => match self.public_rooms.listing_of(&room) {
                Some(id) => self.mute_public(id, who)?,
                None => self.mute_in_room(room, who)?,
            },
            Command::Ignore(who) => self.ignore(who)?,
            Command::Unignore(who) => {
                if self.local.ignored.unignore(&self.local.store, &who)? {
                    self.show_ignored();
                }
            }
            Command::LeaveRoom(room) => match self.public_rooms.listing_of(&room) {
                Some(id) => self.leave_public(id)?,
                None => self.leave_room(room)?,
            },
            Command::ForgetRoom(room) => self.forget_room(room)?,
            Command::SetNick(nick) => {
                self.local.profile.set_nick(&self.local.store, nick)?;
                self.nick_to_rooms();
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
            Command::DeleteMessage { room, key } if self.is_room_or_former(&room) => {
                self.delete_in_room(room, key)?;
            }
            Command::DeleteMessage { room, key } => self.delete_message(room, key)?,
            Command::ReadOlder { room } => {
                let (messages, more) = if self.is_room_or_former(&room) {
                    self.local.room_older(room)?
                } else {
                    let contact = self.contact_of(&room)?;
                    self.local.older(&contact, room)?
                };
                let me = self.local.me();
                let ignored = &self.local.ignored;
                let messages = (messages.into_iter())
                    .filter(|m| m.author == me || !ignored.contains(&m.author))
                    .collect();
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
            Command::CopyLobbyAddress => self.copy_lobby_address(),
            Command::PasteLobbyAddress(text) => self.paste_lobby_address(&text)?,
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
            Inbox::RoomCaller(room, stream) => self.on_room_caller(room, stream),
            Inbox::RoomServiceDown(room) => self.on_room_service_down(room),
            Inbox::RoomCalled(room, who, call, stream) => {
                self.on_room_called(room, who, call, stream);
            }
            Inbox::PublicCaller(stream) => self.on_public_caller(stream),
            Inbox::PublicServiceDown => self.on_public_service_down(),
            Inbox::DirectoryCalled(peer, call, stream) => {
                self.on_directory_called(peer, call, stream);
            }
            Inbox::ListingWork(id, number, work) => self.on_listing_work(id, number, work),
            Inbox::PublicRoomCalled(room, who, peer, number, stream) => {
                self.on_public_room_called(room, who, peer, number, stream);
            }
            Inbox::MessageWork(room, message) => self.on_message_work(room, *message),
            Inbox::KnockWork(number, work) => self.on_knock_work(number, work),
            Inbox::RequestCalled(number, stream) => self.on_request_called(number, stream),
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
        self.tick_public(now);
        self.tick_directory(now);
        self.tick_public_rooms(now);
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
        self.tick_rooms();
        self.tick_requests();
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
        self.connect_within(stream, keep, MAX_FRAME)
    }

    /// As [`Core::connect`], reading no frame longer than `max`.
    fn connect_within(
        &mut self,
        stream: T::Stream,
        keep: Option<Arc<Task>>,
        max: usize,
    ) -> (u64, Link) {
        let id = self.new_id();
        let wrap = move |frame| Inbox::Frame(id, frame);
        let link = Link::open(
            stream,
            self.inbox.clone(),
            wrap,
            &mut self.writers,
            keep,
            max,
        );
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
                    let silent = exchange.silent_caller_of();
                    let outcome = self.interrupted(&exchange);
                    self.exchange_over(&exchange, outcome);
                    if let Some(invite) = silent {
                        self.caller_cut(invite);
                    }
                }
            },
            Stage::RoomIncoming(room, auth) => {
                self.on_room_incoming(id, link, deadline, room, auth, frame);
            }
            Stage::RoomOutgoing(room, auth, who) => {
                self.on_room_outgoing(id, link, deadline, room, auth, who, frame);
            }
            Stage::RoomLinked(room, who, room_link) => {
                self.on_room_frame(id, link, deadline, room, who, room_link, frame);
            }
            Stage::PublicIncoming(auth) => {
                self.on_public_incoming(id, link, deadline, auth, frame);
            }
            Stage::PublicLinked(public_link) => {
                self.on_public_frame(id, link, public_link, frame);
            }
            Stage::PublicOutgoing(room, who, auth) => {
                self.on_public_outgoing(id, link, deadline, (room, who, auth), frame);
            }
        }
    }

    fn on_deadline(&mut self, id: u64) {
        let Some(connection) = self.connections.remove(&id) else {
            return;
        };
        match connection.stage {
            Stage::Incoming(_) | Stage::Session(_) | Stage::PublicIncoming(_) => {}
            Stage::PublicLinked(_) => {
                self.directory_link_over(id);
                self.public_room_link_over(id);
            }
            Stage::PublicOutgoing(room, who, _) => self.on_public_outgoing_deadline(room, who),
            Stage::Outgoing(_, contact) => self.call_ended(contact),
            Stage::Exchange(exchange) => {
                let silent = exchange.silent_caller_of();
                self.abort(&connection.link, exchange, AbortReason::Expired);
                if let Some(invite) = silent {
                    self.caller_cut(invite);
                }
            }
            stage @ (Stage::RoomIncoming(..) | Stage::RoomOutgoing(..) | Stage::RoomLinked(..)) => {
                self.on_room_deadline(stage)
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
}
