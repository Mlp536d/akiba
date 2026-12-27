//! A session between two contacts, without I/O: mutual authentication, then the
//! conversation (`DmSession`). The caller carries frames, calls `on_tick` about
//! once a second, and closes the connection on [`SessionOut::Close`] or an error.
//!
//! The MLS group is saved before anything produced with it is returned: after a
//! crash, no key is ever used twice.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::ephemeral::{EphemeralError, EphemeralStore, InsertOutcome};
use akiba_messages::permanent::{AppendOutcome, PermanentError, PermanentLog, Quota};
use akiba_mls::MlsError;
use akiba_mls::checks::DmPair;
use akiba_mls::dm::{DmGroup, IncomingCommit, Opened, PendingJoin};
use akiba_mls::epoch::{EpochAction, EpochCoordinator, SyncState, renewal_due};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::{MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::public::OnionKey;
use akiba_proto::session::{
    DmPayload, MAX_LOBBY_PEERS, SessionBody, SessionFrame, decode_payload, encode_payload,
};
use akiba_store::store::{EncryptedStore, StoreError};
use akiba_tor::{ClientAuthPublic, OnionAddress};

use crate::contacts::{Contact, ContactBook, ContactError, is_current, last_renewal, put_renewal};
use crate::outbox::Outbox;
use crate::random;

/// Messages accepted from a contact per [`RATE_PERIOD`].
pub const RATE_LIMIT: usize = 30;
pub const RATE_PERIOD: Duration = Duration::from_secs(10);
/// Frames of any kind accepted per [`RATE_PERIOD`].
pub(crate) const FRAME_LIMIT: usize = 120;
/// Own messages sent per [`RATE_PERIOD`], and sent but not acknowledged: half
/// the limit, so that a stalled connection releasing two periods at once stays
/// within it.
pub(crate) const SEND_LIMIT: usize = RATE_LIMIT / 2;
/// Payloads of room invitations accepted from a contact per [`RATE_PERIOD`]:
/// a join info comes in up to 23 pieces.
pub const ROOM_PAYLOAD_LIMIT: usize = 60;
/// Own ones sent per [`RATE_PERIOD`], and kept until the session is ready.
const ROOM_SEND_LIMIT: usize = ROOM_PAYLOAD_LIMIT / 2;
const MAX_ROOM_QUEUE: usize = 256;
/// Without an answer for this long, a message no longer holds back the others.
const ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest wait for the other side to settle the group's state.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Commits of the other side accepted per [`COMMIT_PERIOD`], in a conversation
/// as on a room link; and those this member makes in a room.
pub(crate) const COMMIT_LIMIT: usize = 20;
pub(crate) const COMMIT_PERIOD: Duration = Duration::from_secs(10 * 60);
/// Messages kept while the epoch they belong to is not reached here.
const MAX_EARLY: usize = 32;

const PROOF_DOMAIN: &[u8] = b"akiba/session/v1";
const CLIENT: u8 = 0;
const SERVER: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The other side closed.
    Peer,
    /// Not a contact, or not the one called, or a bad proof: never told apart.
    Refused,
    /// The other side did not follow the protocol.
    Protocol,
    RateLimited,
    /// The other side stopped answering while the keys were changing.
    Stalled,
    /// The other side opened with a version of Akiba older than this one's.
    OldVersion,
}

// Authentication.

/// Everything a proof covers. The onion address keeps a contact from passing a
/// proof on to someone else's service.
struct Proof<'a> {
    server_onion: &'a OnionAddress,
    client_nonce: &'a [u8; 32],
    server_nonce: &'a [u8; 32],
    client: &'a PublicIdentity,
    server: &'a PublicIdentity,
}

impl Proof<'_> {
    fn bytes(&self, role: u8) -> Vec<u8> {
        [
            &[role][..],
            &self.server_onion.to_bytes(),
            self.client_nonce,
            self.server_nonce,
            &self.client.to_bytes(),
            &self.server.to_bytes(),
        ]
        .concat()
    }

    fn sign(&self, role: u8, me: &Identity) -> SessionFrame {
        SessionFrame::new(SessionBody::Proof {
            signature: me.sign(PROOF_DOMAIN, &self.bytes(role)),
        })
    }

    fn check(&self, role: u8, signature: &[u8; 64]) -> bool {
        let signer = if role == CLIENT {
            self.client
        } else {
            self.server
        };
        signer
            .verify(PROOF_DOMAIN, &self.bytes(role), signature)
            .is_ok()
    }
}

/// A frame to send, then the authenticated peer once known.
#[derive(Debug)]
pub struct AuthStep {
    pub send: Option<SessionFrame>,
    pub peer: Option<PublicIdentity>,
}

fn hello(nonce: [u8; 32], me: &Identity) -> SessionFrame {
    SessionFrame::new(SessionBody::Hello {
        nonce,
        identity: me.public(),
    })
}

/// The side that connects to a contact's private service.
pub struct ClientAuth {
    peer: PublicIdentity,
    server_onion: OnionAddress,
    nonce: [u8; 32],
    server_nonce: Option<[u8; 32]>,
}

impl ClientAuth {
    /// Also returns the first frame to send.
    pub fn new(me: &Identity, contact: &Contact) -> (ClientAuth, SessionFrame) {
        let nonce = *random();
        let auth = ClientAuth {
            peer: contact.identity,
            server_onion: contact.onion,
            nonce,
            server_nonce: None,
        };
        (auth, hello(nonce, me))
    }

    pub fn on_frame(
        &mut self,
        me: &Identity,
        frame: SessionFrame,
    ) -> Result<AuthStep, CloseReason> {
        let (client, client_nonce) = (me.public(), self.nonce);
        let proof = |server_nonce| Proof {
            server_onion: &self.server_onion,
            client_nonce: &client_nonce,
            server_nonce,
            client: &client,
            server: &self.peer,
        };
        match (self.server_nonce, frame.body) {
            (None, SessionBody::Hello { nonce, identity }) => {
                if identity != self.peer {
                    return Err(CloseReason::Refused);
                }
                let send = proof(&nonce).sign(CLIENT, me);
                self.server_nonce = Some(nonce);
                Ok(AuthStep {
                    send: Some(send),
                    peer: None,
                })
            }
            (Some(nonce), SessionBody::Proof { signature }) => {
                if !proof(&nonce).check(SERVER, &signature) {
                    return Err(CloseReason::Refused);
                }
                Ok(AuthStep {
                    send: None,
                    peer: Some(self.peer),
                })
            }
            (_, SessionBody::Close) => Err(CloseReason::Peer),
            _ => Err(CloseReason::Protocol),
        }
    }
}

/// The side whose private service was reached. Whoever connects gets the same
/// answers until its proof: a caller cannot learn who the contacts are by
/// naming them.
pub struct ServerAuth {
    onion: OnionAddress,
    nonce: [u8; 32],
    client: Option<([u8; 32], PublicIdentity)>,
}

impl ServerAuth {
    /// `onion` is the address of this side's private service.
    pub fn new(onion: OnionAddress) -> ServerAuth {
        ServerAuth {
            onion,
            nonce: *random(),
            client: None,
        }
    }

    pub fn on_frame(
        &mut self,
        me: &Identity,
        book: &ContactBook,
        frame: SessionFrame,
    ) -> Result<AuthStep, CloseReason> {
        match (self.client, frame.body) {
            (None, SessionBody::Hello { nonce, identity }) => {
                self.client = Some((nonce, identity));
                Ok(AuthStep {
                    send: Some(hello(self.nonce, me)),
                    peer: None,
                })
            }
            (Some((client_nonce, client)), SessionBody::Proof { signature }) => {
                let proof = Proof {
                    server_onion: &self.onion,
                    client_nonce: &client_nonce,
                    server_nonce: &self.nonce,
                    client: &client,
                    server: &me.public(),
                };
                let proven = proof.check(CLIENT, &signature);
                if !proven || book.get(&client).is_none() {
                    return Err(CloseReason::Refused);
                }
                Ok(AuthStep {
                    send: Some(proof.sign(SERVER, me)),
                    peer: Some(client),
                })
            }
            (_, SessionBody::Close) => Err(CloseReason::Peer),
            _ => Err(CloseReason::Protocol),
        }
    }
}

/// What to do with a newly authenticated connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Keep,
    ReplaceExisting,
    RejectNew,
}

/// One session per contact, or one link per room and member (`K`). When both
/// sides connect at once, both keep the connection opened by the smaller
/// identity key.
pub struct SessionRegistry<K = PublicIdentity> {
    /// Contact, and who opened its session.
    open: HashMap<K, PublicIdentity>,
}

impl<K> Default for SessionRegistry<K> {
    fn default() -> SessionRegistry<K> {
        SessionRegistry {
            open: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq + Clone> SessionRegistry<K> {
    pub fn new() -> SessionRegistry<K> {
        SessionRegistry::default()
    }

    /// Only for an authenticated connection: a claimed identity must not close
    /// someone else's session. `client` is the side that connected.
    pub fn admit(&mut self, contact: &K, client: PublicIdentity) -> Admission {
        match self.open.get(contact) {
            Some(current) if current.to_bytes() < client.to_bytes() => Admission::RejectNew,
            current => {
                let admission = match current {
                    Some(_) => Admission::ReplaceExisting,
                    None => Admission::Keep,
                };
                self.open.insert(contact.clone(), client);
                admission
            }
        }
    }

    /// The current session with `contact` ended (not one that was replaced).
    pub fn release(&mut self, contact: &K) {
        self.open.remove(contact);
    }
}

// Conversation.

/// What a session works with, borrowed for one call.
pub struct Env<'a, C: Clock + Clone> {
    pub me: &'a Identity,
    pub store: &'a EncryptedStore,
    pub ephemeral: &'a mut EphemeralStore<C>,
    pub outbox: &'a mut Outbox,
    pub clock: &'a C,
    /// Space for the contact's permanent messages: [`Quota::CONTACT`].
    pub quota: Quota,
}

// Kept unboxed: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum SessionOut {
    Send(SessionFrame),
    /// A new message, already stored.
    Deliver(SignedMessage),
    /// The contact has this message.
    Delivered(MessageKey),
    /// The contact did not take this ephemeral message, and never will.
    Refused {
        key: MessageKey,
        /// It is dated too far ahead of their clock.
        clock: bool,
    },
    /// An ephemeral message was refused: it is dated too far ahead of this clock.
    ClockDiffers,
    /// The contact deleted one of its permanent messages here.
    Deleted {
        key: MessageKey,
    },
    /// Once per session and side: no space is left for the contact's permanent
    /// messages here, or (`theirs`) for this side's ones there.
    StorageFull {
        theirs: bool,
    },
    /// The two sides had diverged: the conversation goes on in a new group.
    GroupRecreated,
    /// A payload of a room invitation, for [`crate::invites::Invites`].
    Room(DmPayload),
    /// Public addresses of the directory the contact gave: the first ones of
    /// this session only.
    LobbyPeers(Vec<OnionKey>),
    /// The last output: send what precedes, then close the connection.
    Close(CloseReason),
}

/// A local failure: the session must be dropped.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The contact was removed, or exchanged new keys, since the session opened.
    #[error("the contact changed since the session opened")]
    ContactGone,
    /// [`DmSession::send_room`] takes the payloads of room invitations only.
    #[error("not a payload of a room invitation")]
    NotRoomPayload,
    #[error(transparent)]
    Mls(#[from] MlsError),
    #[error(transparent)]
    Log(#[from] PermanentError),
    #[error(transparent)]
    Contact(#[from] ContactError),
}

impl From<StoreError> for SessionError {
    fn from(e: StoreError) -> SessionError {
        SessionError::Log(e.into())
    }
}

/// Counts events over the last [`RATE_PERIOD`], or over a period of its own.
#[derive(Default)]
pub(crate) struct Rate(VecDeque<Duration>);

impl Rate {
    pub(crate) fn count(&mut self, now: Duration) -> usize {
        self.count_over(now, RATE_PERIOD)
    }

    pub(crate) fn count_over(&mut self, now: Duration, period: Duration) -> usize {
        while self.0.front().is_some_and(|t| *t + period <= now) {
            self.0.pop_front();
        }
        self.0.len()
    }

    /// Whether one more stays within `limit`.
    pub(crate) fn hit(&mut self, now: Duration, limit: usize) -> bool {
        self.hit_over(now, limit, RATE_PERIOD)
    }

    /// Whether `n` more stay within `limit` over [`RATE_PERIOD`]: all are
    /// counted, or none.
    pub(crate) fn hit_many(&mut self, now: Duration, n: usize, limit: usize) -> bool {
        let within = self.count(now).saturating_add(n) <= limit;
        if within {
            self.0.extend(std::iter::repeat_n(now, n));
        }
        within
    }

    pub(crate) fn hit_over(&mut self, now: Duration, limit: usize, period: Duration) -> bool {
        let within = self.count_over(now, period) < limit;
        if within {
            self.0.push_back(now);
        }
        within
    }
}

enum Phase {
    /// The state sent; the group must not change until the other's arrives.
    Sync(SyncState),
    /// The group is being recreated. This side creates it:
    NeedKeyPackage,
    /// or joins it.
    NeedRequest,
    NeedWelcome(Box<PendingJoin>),
    Ready,
    Closed,
}

pub struct DmSession {
    pair: DmPair,
    room: RoomId,
    /// The keys exchanged with the contact, to notice a new exchange.
    keys: (ClientAuthPublic, ClientAuthPublic),
    group: DmGroup,
    epochs: EpochCoordinator,
    phase: Phase,
    opened: Duration,
    /// The group changed since it was last saved.
    dirty: bool,
    /// Last renewal of the own keys. The contact's renewals do not count: it could
    /// otherwise put this one off for ever. `new_renewal`: not saved yet.
    last_renewal: Timestamp,
    new_renewal: bool,
    /// Renew the own keys as soon as possible.
    renew: bool,
    /// The peer's commit waiting for the collection window to end.
    held: Option<IncomingCommit>,
    /// Messages of the next epoch, and when the first arrived.
    early: VecDeque<Vec<u8>>,
    early_since: Duration,
    /// Since when the own renewal, due, waits for commits of the contact: one
    /// after another, they could put it off for ever.
    put_off_since: Option<Duration>,
    commits: Rate,
    /// Sent in this session, and those not acknowledged yet.
    sent: HashSet<MessageKey>,
    /// Targets of the deletions sent in this session.
    sent_deletions: HashSet<MessageKey>,
    /// The contact's permanent messages were refused for space here; the own ones
    /// there, which are lost if it ends first.
    full_here: bool,
    full_there: bool,
    in_flight: HashMap<MessageKey, Duration>,
    sending: Rate,
    messages: Rate,
    frames: Rate,
    /// Own payloads of room invitations not sent yet, oldest first, and the
    /// own addresses of the directory.
    room_queue: VecDeque<DmPayload>,
    room_sending: Rate,
    room_payloads: Rate,
    /// Addresses of the directory sent, and received, in this session: once
    /// each way at most.
    lobby_sent: bool,
    lobby_received: bool,
}

impl fmt::Debug for DmSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DmSession({})", self.pair.peer.fingerprint())
    }
}

impl DmSession {
    /// Opens the conversation with an authenticated, admitted contact. `group`
    /// comes from the store or from the session being replaced: never two live
    /// copies of the same group. Refuses one replaced since by a new exchange.
    pub fn new<C: Clock + Clone>(
        env: &mut Env<'_, C>,
        contact: &Contact,
        group: DmGroup,
    ) -> Result<(DmSession, Vec<SessionOut>), SessionError> {
        let pair = DmPair {
            me: env.me.public(),
            peer: contact.identity,
        };
        let epochs = EpochCoordinator::new(pair);
        let mine = epochs.local_sync(&group);
        let stored = DmGroup::load(env.store, &contact.room.0)?;
        if stored.is_none_or(|g| g.group_id() != group.group_id()) {
            return Err(SessionError::ContactGone);
        }
        let last_renewal = last_renewal(env.store, &contact.room)?;
        let session = DmSession {
            pair,
            room: contact.room,
            keys: (contact.their_key, contact.reach_key.public()),
            group,
            epochs,
            phase: Phase::Sync(mine),
            opened: env.clock.mono(),
            dirty: false,
            last_renewal,
            new_renewal: false,
            renew: false,
            held: None,
            early: VecDeque::new(),
            early_since: Duration::ZERO,
            put_off_since: None,
            commits: Rate::default(),
            sent: HashSet::new(),
            sent_deletions: HashSet::new(),
            full_here: false,
            full_there: false,
            in_flight: HashMap::new(),
            sending: Rate::default(),
            messages: Rate::default(),
            frames: Rate::default(),
            room_queue: VecDeque::new(),
            room_sending: Rate::default(),
            room_payloads: Rate::default(),
            lobby_sent: false,
            lobby_received: false,
        };
        let sync = SessionBody::Sync {
            group: mine.group,
            epoch: mine.epoch,
            last_hash: mine.last_hash,
            pending: mine.pending,
        };
        Ok((session, vec![SessionOut::Send(SessionFrame::new(sync))]))
    }

    /// Whether a permanent message of the contact was refused for space in this
    /// session: after an erase, the next session takes them again.
    pub fn full_here(&self) -> bool {
        self.full_here
    }

    /// The group, for the session that replaces this one. After an error, load it
    /// from the store instead.
    pub fn into_group(self) -> DmGroup {
        self.group
    }

    pub fn on_frame<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        frame: SessionFrame,
    ) -> Result<Vec<SessionOut>, SessionError> {
        self.call(env, |session, env, out| session.frame(env, frame, out))
    }

    /// Key renewal, collection window, timeouts and paced sending.
    pub fn on_tick<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
    ) -> Result<Vec<SessionOut>, SessionError> {
        self.call(env, DmSession::tick)
    }

    /// Sends what the outbox holds for this contact, within the pace. Nothing
    /// leaves before the two sides agree on the group.
    pub fn flush<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
    ) -> Result<Vec<SessionOut>, SessionError> {
        self.call(env, DmSession::send_waiting)
    }

    /// Sends a payload of a room invitation, within the pace, once the two
    /// sides agree on the group. Kept in memory only: the invitations send
    /// again what a closed session lost.
    pub fn send_room<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        payload: DmPayload,
    ) -> Result<Vec<SessionOut>, SessionError> {
        if !payload.is_room() {
            return Err(SessionError::NotRoomPayload);
        }
        if self.room_queue.len() >= MAX_ROOM_QUEUE {
            self.room_queue.pop_front();
        }
        self.room_queue.push_back(payload);
        self.call(env, DmSession::send_waiting)
    }

    /// Sends public addresses of the directory, once per session: later calls
    /// send nothing. Kept in memory only, as the payloads of rooms.
    pub fn send_lobby_peers<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        mut peers: Vec<OnionKey>,
    ) -> Result<Vec<SessionOut>, SessionError> {
        if std::mem::replace(&mut self.lobby_sent, true) {
            return Ok(Vec::new());
        }
        peers.truncate(MAX_LOBBY_PEERS);
        if self.room_queue.len() >= MAX_ROOM_QUEUE {
            self.room_queue.pop_front();
        }
        self.room_queue.push_back(DmPayload::LobbyPeers(peers));
        self.call(env, DmSession::send_waiting)
    }

    /// Whether addresses of the directory were sent in this session.
    pub fn lobby_peers_sent(&self) -> bool {
        self.lobby_sent
    }

    /// Runs `f`, then saves the group before its outputs are returned. After an
    /// error nothing is returned and the session is closed.
    fn call<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        f: impl FnOnce(&mut DmSession, &mut Env<'_, C>, &mut Vec<SessionOut>) -> Step,
    ) -> Result<Vec<SessionOut>, SessionError> {
        if matches!(self.phase, Phase::Closed) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let result = f(self, env, &mut out).or_else(|stop| match stop {
            Stop::Close(reason) => {
                self.phase = Phase::Closed;
                if reason != CloseReason::Peer {
                    out.push(send(SessionBody::Close));
                }
                out.push(SessionOut::Close(reason));
                Ok(())
            }
            Stop::Failed(e) => Err(e),
        });
        let result = result.and_then(|()| self.save(env.store));
        if let Err(e) = result {
            self.phase = Phase::Closed;
            return Err(e);
        }
        Ok(out)
    }

    /// Refuses to write if the contact was removed or exchanged new keys: an
    /// open session must not bring back the old state.
    fn save(&mut self, store: &EncryptedStore) -> Result<(), SessionError> {
        if !self.dirty {
            return Ok(());
        }
        store.update(|txn| {
            if !is_current(txn, &self.pair.peer, &self.keys)? {
                return Err(SessionError::ContactGone);
            }
            self.group.save(txn)?;
            if self.new_renewal {
                put_renewal(txn, &self.room, self.last_renewal)?;
            }
            Ok(())
        })?;
        self.dirty = false;
        self.new_renewal = false;
        Ok(())
    }

    fn frame<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        frame: SessionFrame,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let now = env.clock.mono();
        if !self.frames.hit(now, FRAME_LIMIT) {
            return Err(Stop::Close(CloseReason::RateLimited));
        }
        // Closed until a branch below says otherwise.
        let phase = std::mem::replace(&mut self.phase, Phase::Closed);
        match (phase, frame.body) {
            (_, SessionBody::Close) => Err(Stop::Close(CloseReason::Peer)),
            // At any time: the runtime keeps track of silence.
            (phase, SessionBody::Ping) => {
                self.phase = phase;
                out.push(send(SessionBody::Pong));
                Ok(())
            }
            (phase, SessionBody::Pong) => {
                self.phase = phase;
                Ok(())
            }
            (
                Phase::Sync(mine),
                SessionBody::Sync {
                    group,
                    epoch,
                    last_hash,
                    pending,
                },
            ) => {
                let theirs = SyncState {
                    group,
                    epoch,
                    last_hash,
                    pending,
                };
                let actions = self.epochs.on_peer_sync(mine, theirs);
                self.phase = Phase::Ready;
                self.apply(env, actions, out)?;
                self.send_waiting(env, out)
            }
            (Phase::NeedRequest, SessionBody::KeyPackageRequest) => {
                let (pending, key_package) = DmGroup::start_join(env.me)?;
                self.phase = Phase::NeedWelcome(Box::new(pending));
                out.push(send(SessionBody::KeyPackage(key_package)));
                Ok(())
            }
            (Phase::NeedKeyPackage, SessionBody::KeyPackage(key_package)) => {
                let (group, welcome) =
                    DmGroup::create(env.me, &key_package, Some(self.pair.peer)).map_err(refused)?;
                self.replace_group(env, group, out);
                out.push(send(SessionBody::Welcome(welcome)));
                self.send_waiting(env, out)
            }
            (Phase::NeedWelcome(pending), SessionBody::Welcome(welcome)) => {
                let group = pending
                    .finish(env.me, &welcome, self.pair.peer)
                    .map_err(refused)?;
                // The creator chooses the id: a new group must have a new one.
                if group.group_id() == self.group.group_id() {
                    return Err(Stop::Close(CloseReason::Protocol));
                }
                self.replace_group(env, group, out);
                self.send_waiting(env, out)
            }
            (Phase::Ready, SessionBody::Mls(bytes)) => {
                self.phase = Phase::Ready;
                self.open(env, bytes, out)?;
                self.send_waiting(env, out)
            }
            (Phase::Ready, SessionBody::Ack { epoch, hash }) => {
                self.phase = Phase::Ready;
                self.epochs.on_peer_ack(epoch, hash);
                self.settle(env, out)
            }
            _ => Err(Stop::Close(CloseReason::Protocol)),
        }
    }

    fn replace_group<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        group: DmGroup,
        out: &mut Vec<SessionOut>,
    ) {
        self.group = group;
        self.epochs = EpochCoordinator::new(self.pair);
        self.held = None;
        self.early.clear();
        self.renew = false;
        self.renewed(env);
        self.phase = Phase::Ready;
        out.push(SessionOut::GroupRecreated);
    }

    fn renewed<C: Clock + Clone>(&mut self, env: &Env<'_, C>) {
        self.last_renewal = env.clock.wall();
        self.new_renewal = true;
        self.dirty = true;
    }

    fn tick<C: Clock + Clone>(&mut self, env: &mut Env<'_, C>, out: &mut Vec<SessionOut>) -> Step {
        let now = env.clock.mono();
        if !matches!(self.phase, Phase::Ready) {
            return if now >= self.opened + STALL_TIMEOUT {
                Err(Stop::Close(CloseReason::Stalled))
            } else {
                Ok(())
            };
        }
        self.settle(env, out)?;
        if !self.early.is_empty() && now >= self.early_since + STALL_TIMEOUT {
            return Err(Stop::Close(CloseReason::Stalled));
        }
        let due = self.renew || renewal_due(self.last_renewal, env.clock.wall());
        // Cut as a contact that stops answering would be: the next session
        // tries again.
        if due && self.held.is_some() {
            let since = *self.put_off_since.get_or_insert(now);
            if now >= since + STALL_TIMEOUT {
                return Err(Stop::Close(CloseReason::Stalled));
            }
        } else {
            self.put_off_since = None;
        }
        if due && self.held.is_none() && self.group.pending_commit_hash().is_none() {
            let commit = self.group.self_update(env.me)?;
            self.renew = false;
            self.dirty = true;
            self.epochs.on_own_commit(commit.epoch, commit.hash, now);
            out.push(send(SessionBody::Mls(commit.bytes)));
        }
        self.send_waiting(env, out)
    }

    /// Changes epoch if the window allows it, then opens what waited for it.
    fn settle<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let epoch = self.group.epoch();
        let actions = self.epochs.on_tick(env.clock.mono());
        self.apply(env, actions, out)?;
        if self.group.epoch() != epoch {
            for bytes in std::mem::take(&mut self.early) {
                self.open(env, bytes, out)?;
            }
        }
        Ok(())
    }

    fn apply<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        actions: Vec<EpochAction>,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        for action in actions {
            match action {
                EpochAction::MergeOwn => {
                    self.group.merge_own()?;
                    self.held = None;
                    self.renewed(env);
                }
                EpochAction::MergePeer { hash } => {
                    let commit = self.held.take().filter(|c| c.hash() == hash);
                    let commit = commit.ok_or(MlsError::NoPendingCommit)?;
                    self.group.merge_incoming(commit)?;
                    self.dirty = true;
                }
                EpochAction::SendAck { epoch, hash } => {
                    out.push(send(SessionBody::Ack { epoch, hash }));
                }
                EpochAction::ClearOwn => {
                    self.group.clear_own()?;
                    self.dirty = true;
                }
                EpochAction::RetryRenewal => self.renew = true,
                EpochAction::Recreate { initiator: true } => {
                    self.phase = Phase::NeedKeyPackage;
                    out.push(send(SessionBody::KeyPackageRequest));
                }
                EpochAction::Recreate { initiator: false } => self.phase = Phase::NeedRequest,
                EpochAction::CloseSession => return Err(Stop::Close(CloseReason::Stalled)),
            }
        }
        Ok(())
    }

    fn open<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        bytes: Vec<u8>,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let now = env.clock.mono();
        let opened = match self.group.open(&bytes) {
            Ok(opened) => opened,
            // A commit of an epoch already settled.
            Err(MlsError::WrongEpoch) => return Ok(()),
            // The other side changed epoch first: its commit is known here, the
            // window has yet to end.
            Err(MlsError::EarlyEpoch) => {
                if self.early.len() >= MAX_EARLY {
                    return Err(Stop::Close(CloseReason::Protocol));
                }
                if self.early.is_empty() {
                    self.early_since = now;
                }
                self.early.push_back(bytes);
                return Ok(());
            }
            Err(e) => return Err(refused(e)),
        };
        self.dirty = true;
        match opened {
            Opened::Commit(commit) => {
                if !self.commits.hit_over(now, COMMIT_LIMIT, COMMIT_PERIOD) {
                    return Err(Stop::Close(CloseReason::RateLimited));
                }
                let seen = self
                    .epochs
                    .on_peer_commit(commit.epoch(), commit.hash(), now);
                // Only the first one of an epoch counts, as for the coordinator.
                if seen.is_ok()
                    && self
                        .held
                        .as_ref()
                        .is_none_or(|h| h.epoch() != commit.epoch())
                {
                    self.held = Some(commit);
                }
                Ok(())
            }
            Opened::Application { payload, .. } => {
                match decode_payload(&payload).map_err(|_| Stop::Close(CloseReason::Protocol))? {
                    DmPayload::Message(message) => {
                        if !self.messages.hit(now, RATE_LIMIT) {
                            return Err(Stop::Close(CloseReason::RateLimited));
                        }
                        self.receive(env, message, out)
                    }
                    // A permanent one waits: it can only be delivered.
                    DmPayload::Refused { key, clock } => {
                        if key.author == self.pair.me && env.outbox.refused(&self.pair.peer, &key) {
                            self.in_flight.remove(&key);
                            out.push(SessionOut::Refused { key, clock });
                        }
                        Ok(())
                    }
                    DmPayload::Delivered(key) => {
                        self.in_flight.remove(&key);
                        if key.author == self.pair.me
                            && env.outbox.delivered(env.store, &self.pair.peer, &key)?
                        {
                            out.push(SessionOut::Delivered(key));
                        }
                        Ok(())
                    }
                    // No room over there: this session sends no more permanent
                    // messages. What stays unacknowledged is refused and dropped
                    // when the contact goes offline (ADR 0016).
                    DmPayload::Full(key) => {
                        if key.author == self.pair.me {
                            self.in_flight.remove(&key);
                            if !std::mem::replace(&mut self.full_there, true) {
                                out.push(SessionOut::StorageFull { theirs: true });
                            }
                        }
                        Ok(())
                    }
                    DmPayload::Delete(deletion) => {
                        if !self.messages.hit(now, RATE_LIMIT) {
                            return Err(Stop::Close(CloseReason::RateLimited));
                        }
                        self.receive_deletion(env, deletion, out)
                    }
                    DmPayload::Deleted(key) => {
                        self.in_flight.remove(&key);
                        if key.author == self.pair.me {
                            env.outbox
                                .deletion_acked(env.store, &self.pair.peer, &key)?;
                        }
                        Ok(())
                    }
                    payload @ (DmPayload::RoomInvite { .. }
                    | DmPayload::RoomAnswer { .. }
                    | DmPayload::RoomWelcome { .. }
                    | DmPayload::RoomEntered { .. }
                    | DmPayload::RoomInviteOver { .. }) => {
                        if !self.room_payloads.hit(now, ROOM_PAYLOAD_LIMIT) {
                            return Err(Stop::Close(CloseReason::RateLimited));
                        }
                        out.push(SessionOut::Room(payload));
                        Ok(())
                    }
                    // Once per session: an honest contact sends no more.
                    DmPayload::LobbyPeers(peers) => {
                        if !self.room_payloads.hit(now, ROOM_PAYLOAD_LIMIT) {
                            return Err(Stop::Close(CloseReason::RateLimited));
                        }
                        if !std::mem::replace(&mut self.lobby_received, true) {
                            out.push(SessionOut::LobbyPeers(peers));
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    /// Stores a message, then acknowledges it; an ephemeral one that cannot be
    /// kept is refused, or its author would send it again for 12 h. A message
    /// that is not the contact's own, for this conversation, is dropped without
    /// an answer.
    fn receive<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        message: SignedMessage,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let key = message.key();
        if key.author != self.pair.peer
            || message.message.room != self.room
            || message.verify().is_err()
        {
            return Ok(());
        }
        let new = match message.message.mode {
            MessageMode::Ephemeral(_) => match env.ephemeral.insert(message.clone()) {
                Ok(outcome) => outcome == InsertOutcome::Inserted,
                // Dated too far ahead, expired, contradictory, or no room left.
                Err(e) => {
                    let clock = matches!(e, EphemeralError::TooFarInFuture);
                    if clock {
                        out.push(SessionOut::ClockDiffers);
                    }
                    return self.seal(env, &DmPayload::Refused { key, clock }, out);
                }
            },
            MessageMode::Permanent => {
                match PermanentLog::new(env.store).append_with(&message, &env.quota) {
                    Ok(outcome) => matches!(outcome, AppendOutcome::Appended(_)),
                    Err(PermanentError::Equivocation) => return Ok(()),
                    Err(PermanentError::QuotaReached { .. }) => return self.full(env, key, out),
                    Err(e) => return Err(e.into()),
                }
            }
        };
        if new {
            out.push(SessionOut::Deliver(message));
        }
        self.seal(env, &DmPayload::Delivered(key), out)
    }

    /// Applies a deletion of one of the contact's own messages, then acknowledges it.
    /// Any other is dropped without an answer, like a message that is not its own.
    fn receive_deletion<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        deletion: SignedDeletion,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let key = deletion.target;
        if deletion.by != self.pair.peer
            || key.author != self.pair.peer
            || deletion.room != self.room
        {
            return Ok(());
        }
        match PermanentLog::new(env.store).delete_with(&deletion, &env.quota) {
            Ok(true) => out.push(SessionOut::Deleted { key }),
            Ok(false) => {}
            Err(PermanentError::InvalidDeletion) => return Ok(()),
            // Kept ahead of its message, it takes space: it waits like a message.
            Err(PermanentError::QuotaReached { .. }) => return self.full(env, key, out),
            Err(e) => return Err(e.into()),
        }
        self.seal(env, &DmPayload::Deleted(key), out)
    }

    /// No space here for `key`: told to the contact each time, to the person once.
    fn full<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        key: MessageKey,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        if !std::mem::replace(&mut self.full_here, true) {
            out.push(SessionOut::StorageFull { theirs: false });
        }
        self.seal(env, &DmPayload::Full(key), out)
    }

    fn seal<C: Clock + Clone>(
        &mut self,
        env: &Env<'_, C>,
        payload: &DmPayload,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        let mls = self.group.seal(env.me, &encode_payload(payload))?;
        self.dirty = true;
        out.push(send(SessionBody::Mls(mls)));
        Ok(())
    }

    fn send_waiting<C: Clock + Clone>(
        &mut self,
        env: &mut Env<'_, C>,
        out: &mut Vec<SessionOut>,
    ) -> Step {
        if !matches!(self.phase, Phase::Ready) {
            return Ok(());
        }
        let now = env.clock.mono();
        let room_free = ROOM_SEND_LIMIT.saturating_sub(self.room_sending.count(now));
        for _ in 0..room_free {
            let Some(payload) = self.room_queue.pop_front() else {
                break;
            };
            self.seal(env, &payload, out)?;
            self.room_sending.hit(now, ROOM_SEND_LIMIT);
        }
        self.in_flight.retain(|_, sent| now < *sent + ACK_TIMEOUT);
        let busy = self.sending.count(now).max(self.in_flight.len());
        let free = SEND_LIMIT.saturating_sub(busy);
        if free == 0 {
            return Ok(());
        }
        let deletions = env.outbox.deletions(env.store, &self.pair.peer)?;
        let deletions = deletions
            .into_iter()
            .filter(|d| !self.sent_deletions.contains(&d.target))
            .take(free)
            .collect::<Vec<_>>();
        let mut free = free;
        for deletion in deletions {
            let key = deletion.target;
            self.seal(env, &DmPayload::Delete(deletion), out)?;
            self.sending.hit(now, SEND_LIMIT);
            self.sent_deletions.insert(key);
            self.in_flight.insert(key, now);
            free -= 1;
        }
        if free == 0 {
            return Ok(());
        }
        let permanent = !self.full_there;
        let waiting = env
            .outbox
            .next(env.clock, &self.pair.peer, &self.sent, free, permanent);
        for message in waiting {
            let key = message.key();
            self.seal(env, &DmPayload::Message(message), out)?;
            self.sending.hit(now, SEND_LIMIT);
            self.sent.insert(key);
            self.in_flight.insert(key, now);
        }
        Ok(())
    }
}

fn send(body: SessionBody) -> SessionOut {
    SessionOut::Send(SessionFrame::new(body))
}

/// Why a call stops early.
enum Stop {
    Close(CloseReason),
    Failed(SessionError),
}

type Step = Result<(), Stop>;

impl<E: Into<SessionError>> From<E> for Stop {
    fn from(e: E) -> Stop {
        Stop::Failed(e.into())
    }
}

/// An error while handling something the other side made: its fault, unless the
/// group itself failed.
fn refused(e: MlsError) -> Stop {
    match e {
        MlsError::Internal | MlsError::Broken | MlsError::Store(_) => Stop::Failed(e.into()),
        _ => Stop::Close(CloseReason::Protocol),
    }
}
