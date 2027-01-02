//! The private rooms of a profile. Each has its own onion service and keys, so
//! two rooms share no address and leaving one puts its address out. The keys,
//! the MLS group and the chain of commits are sealed in the profile.
//!
//! A commit changes the room in memory first ([`Room::stage`],
//! [`Room::merge_own`], [`Room::merge_incoming`]); [`RoomBook::save`] then
//! writes all of it in one transaction, and nothing may be sent before that: a
//! commit sent and then lost would be made again, another one, in the same
//! epoch.
//!
//! The room's service accepts the probe, the other members, and for 7 days
//! those who are gone, so that they learn it. Of two member cards showing the
//! same address or access key, only the first to have shown it counts: the
//! other is never called nor let in, and the room goes on.

use std::collections::HashSet;
use std::fmt;

use crate::public_room::{MAX_PUBLIC_OPS, PublicChain};
use akiba_messages::ephemeral::{EphemeralError, MAX_FUTURE_SKEW};
use akiba_messages::permanent::PermanentError;
use akiba_mls::MlsError;
use akiba_mls::branch::{Chain, ChainError, Winner};
use akiba_mls::card::MemberCard;
use akiba_mls::checks::Refusal;
use akiba_mls::room::{IncomingRoomCommit, OwnRoomCommit, RoomGroup};
use akiba_proto::chain::CommitCert;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{ListingId, ListingKind, SignedListing};
use akiba_proto::message::{MessageError, RoomId, Timestamp};
use akiba_proto::presence::PRESENCE_TIMEOUT;
use akiba_proto::public::SignedPublicOp;
use akiba_proto::room::{Authority, MAX_MEMBERS, Mute, RoomName, RoomOp, RoomState, Topic};
use akiba_store::record::{RecordError, Table};
use akiba_store::store::{EncryptedStore, StoreError, StoreTxn};

use akiba_tor::{
    AuthorizedClients, ClientAuthPublic, ClientAuthSecret, ClientLabel, MAX_AUTHORIZED_CLIENTS,
    OnionAddress, OnionIdentity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Rooms of one profile: each runs an onion service of its own.
pub const MAX_ROOMS: usize = 20;

const DAY_MS: u64 = 86_400_000;
/// How long someone gone still reaches the room, to be told.
const DEPARTED_ACCESS_MS: u64 = 7 * DAY_MS;
/// Commit bytes are kept this long, for the members who are behind.
const COMMIT_BYTES_KEPT_MS: u64 = 30 * DAY_MS;
/// And no more than this per room. Certificates are kept for good.
const COMMIT_BYTES_BUDGET: usize = 64 * 1024 * 1024;
/// Departed members kept: as many as a service could ever let in.
const MAX_DEPARTED: usize = MAX_AUTHORIZED_CLIENTS - 1;

const VERSION: u8 = 3;
/// Records saved before the last change of branch.
const VERSION_2: u8 = 2;
/// Records saved before the joins seen and the Add kept.
const VERSION_1: u8 = 1;
/// The list of rooms. Versions 1 and 2 have the same layout: builds of plan 4
/// before its task 3 wrote 2.
const INDEX_VERSION: u8 = 1;
/// Former rooms with where their chain stood. Lists of versions 1 and 2
/// have none: such a room cannot be taken back ([`FormerRoom::last`]).
const FORMERS_VERSION: u8 = 3;
/// Not 32 bytes, so never a room.
const INDEX_KEY: &[u8] = b"index";
const FORMERS_KEY: &[u8] = b"formers";
/// Rooms this member is out of, kept with their messages until forgotten.
pub const MAX_FORMER_ROOMS: usize = 256;
/// Version, the three secrets.
const HEADER_LEN: usize = 1 + 3 * 32;

/// Kinds of records of [`Table::RoomChain`].
const CERT: u8 = b'c';
const STATE: u8 = b's';
const AUTHORITY: u8 = b'a';
const BYTES: u8 = b'b';
/// The proposal of a departure, next to the bytes of its commit.
const DEPARTURE: u8 = b'p';

#[derive(Debug, thiserror::Error)]
pub enum RoomError {
    #[error("no more than {max} rooms")]
    Full { max: usize },
    #[error("this room is already known")]
    Exists,
    #[error("the saved rooms are damaged")]
    Damaged,
    /// The group holds a commit that is not the one staged here.
    #[error("the pending commit was not staged")]
    Unstaged,
    /// Out of the room: left, or removed.
    #[error("not a member of this room")]
    NotMember,
    /// More changes than the others accept from one member.
    #[error("too many changes: wait a few minutes")]
    TooFast,
    /// A save failed: the room must be opened again from the profile.
    #[error("the room must be opened again")]
    Broken,
    /// "Ephemeral only" is on: no permanent message.
    #[error("this room takes only ephemeral messages")]
    EphemeralOnly,
    /// Not a permanent message here, or not this member's to delete.
    #[error("this message cannot be deleted")]
    CannotDelete,
    /// A public room followed with the listing of another.
    #[error("this listing is not the room's")]
    NotTheListing,
    /// It needs its owner or a moderator online, and none is.
    #[error("the room is closed: no owner or moderator online")]
    RoomClosed,
    /// This member is muted here until then.
    #[error("muted in this room")]
    Muted { until: Timestamp },
    #[error(transparent)]
    Message(#[from] MessageError),
    #[error(transparent)]
    Ephemeral(#[from] EphemeralError),
    #[error(transparent)]
    Log(#[from] PermanentError),
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Mls(#[from] MlsError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The three kinds of room (ADR 0017, section 2). Only private unlisted ones
/// exist so far; the public and the listed ones come with the lobby.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RoomKind {
    Public,
    /// Private, and shown in the lobby.
    Listed,
    /// Private, never listed.
    Unlisted,
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Whether a room of `kind` needs its owner or a moderator online to take
/// messages: a public or a listed one always, an unlisted one only with
/// "Moderator required" (ADR 0017, section 4).
pub fn needs_presence(state: &RoomState, kind: RoomKind) -> bool {
    match kind {
        RoomKind::Public | RoomKind::Listed => true,
        RoomKind::Unlisted => state.settings.moderator_required,
    }
}

/// Whether a room of `kind` takes messages at `now`. `last_presence`: the
/// latest presence of its owner or one of its moderators, as counted; the room
/// closes [`PRESENCE_TIMEOUT`] after it.
pub fn is_open(
    state: &RoomState,
    kind: RoomKind,
    last_presence: Option<Timestamp>,
    now: Timestamp,
) -> bool {
    if !needs_presence(state, kind) {
        return true;
    }
    last_presence.is_some_and(|at| {
        at.0 <= now.0.saturating_add(millis(MAX_FUTURE_SKEW))
            && now.0.saturating_sub(at.0) < millis(PRESENCE_TIMEOUT)
    })
}

/// The mute of `who`, if it is one this clock can believe: made no further
/// ahead of `now` than the clocks may differ. One dated later counts for
/// nothing: the state has no clock, so its date is checked here.
fn believed(state: &RoomState, who: &PublicIdentity, now: Timestamp) -> Option<Mute> {
    let until = state.mute_of(who)?;
    let mute = Mute { who: *who, until };
    (mute.since().0 <= now.0.saturating_add(millis(MAX_FUTURE_SKEW))).then_some(mute)
}

/// When the mute of `who` ends, if it holds at `now`.
pub fn muted_until(state: &RoomState, who: &PublicIdentity, now: Timestamp) -> Option<Timestamp> {
    believed(state, who, now)
        .filter(|mute| now < mute.until)
        .map(|mute| mute.until)
}

/// Whether a message of `who` dated `sent_at` is neither shown nor relayed
/// at `now`: it comes while `who` is muted, or was written while it was.
pub fn silenced(
    state: &RoomState,
    who: &PublicIdentity,
    sent_at: Timestamp,
    now: Timestamp,
) -> bool {
    believed(state, who, now)
        .is_some_and(|mute| now < mute.until || (mute.since() <= sent_at && sent_at < mute.until))
}

/// The keys of one room, drawn at random for it alone.
pub struct RoomKeys {
    /// Its onion service.
    pub service: OnionIdentity,
    /// The key we reach the other members' services with.
    pub client: ClientAuthSecret,
    /// The key of the reachability probe of our own service.
    pub probe: ClientAuthSecret,
}

impl fmt::Debug for RoomKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomKeys(..)")
    }
}

impl RoomKeys {
    pub fn generate() -> RoomKeys {
        RoomKeys {
            service: OnionIdentity::generate(),
            client: ClientAuthSecret::generate(),
            probe: ClientAuthSecret::generate(),
        }
    }

    /// The three secrets, as saved.
    pub(crate) fn secrets(&self) -> [Zeroizing<[u8; 32]>; 3] {
        [
            Zeroizing::new(*self.service.seed()),
            Zeroizing::new(*self.client.to_bytes()),
            Zeroizing::new(*self.probe.to_bytes()),
        ]
    }

    pub(crate) fn from_secrets(
        service: &[u8; 32],
        client: &[u8; 32],
        probe: &[u8; 32],
    ) -> RoomKeys {
        RoomKeys {
            service: OnionIdentity::from_seed(service),
            client: ClientAuthSecret::from_bytes(client),
            probe: ClientAuthSecret::from_bytes(probe),
        }
    }

    /// The card that shows these keys to the room, under `nick`.
    pub fn card(&self, nick: Nick) -> MemberCard {
        MemberCard {
            nick,
            onion: self.service.address().to_bytes(),
            client_key: self.client.public().to_bytes(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
// One per room, 20 at most: boxing the identity would only complicate callers.
#[allow(clippy::large_enum_variant)]
pub enum RoomStatus {
    Active,
    /// Asked to leave, waiting for a member to commit the departure.
    Leaving,
    Removed {
        by: Option<PublicIdentity>,
        banned: bool,
    },
    Left,
    /// This member was added on a branch the room left: it was never in the
    /// room the others kept, and nobody removed it.
    Lost,
}

/// Someone gone from the room, still let into its service to be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Departed {
    pub who: PublicIdentity,
    pub client_key: [u8; 32],
    /// The epoch of the commit that says so.
    pub epoch: u64,
    pub until: Timestamp,
}

/// A room this member is out of: its keys, group and chain are gone, its
/// messages stay, to be read, until it is forgotten.
#[derive(Clone, PartialEq, Eq)]
pub struct FormerRoom {
    pub id: RoomId,
    pub name: RoomName,
    pub topic: Topic,
    /// How it ended: `Left`, `Removed`, or `Lost` for one being forgotten.
    pub status: RoomStatus,
    pub at: Timestamp,
    /// Its forgetting began: what is left of it goes at the next chance.
    pub forgetting: bool,
    /// The last cert of its chain, and the authority of that epoch, when it
    /// ended: whoever brings this member back must continue that chain
    /// ([`FormerRoom::continued_by`]). `None` for a room with no cert, or
    /// left before version 3.
    pub last: Option<(CommitCert, Authority)>,
}

impl FormerRoom {
    /// Whether `chain`, of a room this member is brought back into, continues
    /// this one.
    pub fn continued_by(&self, chain: &Chain) -> bool {
        let Some((cert, authority)) = &self.last else {
            return false;
        };
        let epoch = cert.epoch;
        Chain::restore(
            self.id,
            vec![cert.clone()],
            vec![(epoch, authority.clone())],
            Vec::new(),
        )
        .is_ok_and(|former| akiba_mls::branch::continues(&former, chain))
    }
}

impl fmt::Debug for FormerRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormerRoom")
            .field("status", &self.status)
            .field("forgetting", &self.forgetting)
            .finish_non_exhaustive()
    }
}

/// A [`FormerRoom`] as it is written.
#[derive(Serialize, Deserialize)]
struct StoredFormer {
    id: RoomId,
    name: String,
    topic: String,
    status: RoomStatus,
    at: Timestamp,
    forgetting: bool,
    last: Option<(CommitCert, Authority)>,
}

/// As versions 1 and 2 wrote it.
#[derive(Serialize, Deserialize)]
struct StoredFormerV1 {
    id: RoomId,
    name: String,
    topic: String,
    status: RoomStatus,
    at: Timestamp,
    forgetting: bool,
}

impl From<StoredFormerV1> for StoredFormer {
    fn from(f: StoredFormerV1) -> StoredFormer {
        StoredFormer {
            id: f.id,
            name: f.name,
            topic: f.topic,
            status: f.status,
            at: f.at,
            forgetting: f.forgetting,
            last: None,
        }
    }
}

fn encode_formers(formers: &[FormerRoom]) -> Result<Vec<u8>, RoomError> {
    let stored: Vec<StoredFormer> = formers
        .iter()
        .map(|f| StoredFormer {
            id: f.id,
            name: f.name.as_str().to_owned(),
            topic: f.topic.as_str().to_owned(),
            status: f.status,
            at: f.at,
            forgetting: f.forgetting,
            last: f.last.clone(),
        })
        .collect();
    postcard::to_extend(&stored, vec![FORMERS_VERSION]).map_err(|_| RoomError::Damaged)
}

fn parse_formers(bytes: &[u8]) -> Option<Vec<FormerRoom>> {
    let (&version, body) = bytes.split_first()?;
    let (stored, rest) = match version {
        FORMERS_VERSION => postcard::take_from_bytes::<Vec<StoredFormer>>(body).ok()?,
        1 | 2 => {
            let (old, rest) = postcard::take_from_bytes::<Vec<StoredFormerV1>>(body).ok()?;
            (old.into_iter().map(StoredFormer::from).collect(), rest)
        }
        _ => return None,
    };
    if !rest.is_empty() || stored.len() > MAX_FORMER_ROOMS {
        return None;
    }
    let bound = |f: &StoredFormer| {
        f.last.as_ref().is_none_or(|(cert, authority)| {
            cert.room == f.id && authority.moderators.len() <= akiba_proto::room::MAX_MODERATORS
        })
    };
    if !stored.iter().all(bound) {
        return None;
    }
    let formers = stored
        .into_iter()
        .map(|f| {
            Some(FormerRoom {
                id: f.id,
                name: RoomName::parse(&f.name).ok()?,
                topic: Topic::parse(&f.topic).ok()?,
                status: f.status,
                at: f.at,
                forgetting: f.forgetting,
                last: f.last,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let unique = (1..formers.len()).all(|i| formers[..i].iter().all(|f| f.id != formers[i].id));
    unique.then_some(formers)
}

/// An own commit, certified and saved, not merged yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingCommit {
    pub cert: CommitCert,
    pub bytes: Vec<u8>,
    /// For the newcomer an Add brings in.
    pub welcome: Option<Vec<u8>>,
    /// The leaver's proposal, for a departure: those behind need it to read
    /// the commit.
    pub departure: Option<Vec<u8>>,
    /// For an Add: to make it again if the commit loses, even after a restart.
    pub add: Option<PendingAdd>,
}

/// An Add waiting in the own pending commit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingAdd {
    pub op: RoomOp,
    pub key_package: Vec<u8>,
}

/// The pending commit of the records of version 1, which kept no Add.
#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct PendingCommitV1 {
    cert: CommitCert,
    bytes: Vec<u8>,
    welcome: Option<Vec<u8>>,
    departure: Option<Vec<u8>>,
}

impl From<PendingCommitV1> for PendingCommit {
    fn from(old: PendingCommitV1) -> PendingCommit {
        PendingCommit {
            cert: old.cert,
            bytes: old.bytes,
            welcome: old.welcome,
            departure: old.departure,
            add: None,
        }
    }
}

/// A commit merged and not saved yet.
struct Unsaved {
    epoch: u64,
    at: Timestamp,
    bytes: Vec<u8>,
    departure: Option<Vec<u8>>,
}

/// What a commit changes, as it was before.
struct Before {
    authority: Authority,
    cards: Vec<(PublicIdentity, MemberCard)>,
    /// Those whose card counted.
    counted: Vec<PublicIdentity>,
    members: Vec<PublicIdentity>,
}

/// One private room: its keys, its group, its chain and where it stands.
pub struct Room {
    pub id: RoomId,
    pub keys: RoomKeys,
    /// Commits are merged through this room, never on the group alone.
    pub group: RoomGroup,
    pub chain: Chain,
    pub status: RoomStatus,
    /// Oldest first.
    pub departed: Vec<Departed>,
    pub last_renewal: Timestamp,
    /// When this member last came back on another branch, by its own clock:
    /// the limit of one return per period holds across a restart.
    pub switched_at: Option<Timestamp>,
    /// When this member came in, by its own clock: nothing older is taken
    /// without the history, whatever date the one who added it gave.
    arrived: Timestamp,
    /// When this member applied the commit that brought each of the others in,
    /// by its own clock: the date the one who added them gave may run ahead.
    seen_joins: Vec<(PublicIdentity, Timestamp)>,
    /// The members, in the order their address and access key appeared here.
    seniority: Vec<PublicIdentity>,
    pending: Option<PendingCommit>,
    /// Commits merged since the last save.
    unsaved: Vec<Unsaved>,
    /// The proposal of the departure committed in that epoch, not merged yet.
    departure: Option<(u64, Vec<u8>)>,
    commit_budget: usize,
}

impl fmt::Debug for Room {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Room")
            .field("status", &self.status)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// The members of `cards` not in `known`, by date of arrival, then identity.
fn newcomers(
    state: &RoomState,
    cards: &[(PublicIdentity, MemberCard)],
    known: &[PublicIdentity],
) -> Vec<PublicIdentity> {
    let mut new: Vec<_> = state
        .members
        .iter()
        .filter(|m| !known.contains(&m.who) && cards.iter().any(|(w, _)| *w == m.who))
        .map(|m| (m.joined_at.0, m.who.to_bytes(), m.who))
        .collect();
    new.sort_by_key(|(at, key, _)| (*at, *key));
    new.into_iter().map(|(.., who)| who).collect()
}

/// The address and access key `who` shows.
fn shown(
    cards: &[(PublicIdentity, MemberCard)],
    who: &PublicIdentity,
) -> Option<([u8; 32], [u8; 32])> {
    cards
        .iter()
        .find(|(w, _)| w == who)
        .map(|(_, card)| (card.onion, card.client_key))
}

impl Room {
    /// A room just created or just joined. `chain` must describe `group`.
    pub fn new(
        keys: RoomKeys,
        group: RoomGroup,
        mut chain: Chain,
        now: Timestamp,
    ) -> Result<Room, RoomError> {
        chain.set_state(group.state())?;
        if !chain.fits(&group) {
            return Err(ChainError::BadState.into());
        }
        let seniority = newcomers(group.state(), &group.cards(), &[]);
        Ok(Room {
            id: group.room(),
            keys,
            group,
            chain,
            status: RoomStatus::Active,
            departed: Vec::new(),
            last_renewal: now,
            switched_at: None,
            arrived: now,
            seen_joins: Vec::new(),
            seniority,
            pending: None,
            unsaved: Vec::new(),
            departure: None,
            commit_budget: COMMIT_BYTES_BUDGET,
        })
    }

    /// When this member came in, by its own clock.
    pub fn arrived(&self) -> Timestamp {
        self.arrived
    }

    /// Lowers the bytes of commits kept for this room, in this run.
    pub fn set_commit_budget(&mut self, bytes: usize) {
        self.commit_budget = bytes.min(COMMIT_BYTES_BUDGET);
    }

    /// The cards that count: of two showing the same address or the same
    /// access key, the first to have shown it.
    fn counted(&self) -> Vec<(PublicIdentity, MemberCard)> {
        let cards = self.group.cards();
        let (mut addresses, mut keys) = (HashSet::new(), HashSet::new());
        self.seniority
            .iter()
            .filter_map(|who| cards.iter().find(|(w, _)| w == who))
            .filter(|(_, card)| {
                let free = !addresses.contains(&card.onion) && !keys.contains(&card.client_key);
                if free {
                    addresses.insert(card.onion);
                    keys.insert(card.client_key);
                }
                free
            })
            .cloned()
            .collect()
    }

    /// Who may reach this room's service at `now`: the probe, the other
    /// members, then those gone less than 7 days ago, the latest first while
    /// there is room.
    pub fn authorized(&self, now: Timestamp) -> AuthorizedClients {
        let me = self.group.me();
        let mut clients = AuthorizedClients::new(self.keys.probe.public());
        let members = self
            .counted()
            .into_iter()
            .filter(|(who, _)| *who != me)
            .map(|(who, card)| (who, card.client_key));
        let gone = self
            .departed
            .iter()
            .rev()
            .filter(|d| now < d.until)
            .map(|d| (d.who, d.client_key));
        for (who, key) in members.chain(gone) {
            if clients.remaining() == 0 {
                break;
            }
            // A card can hold anything: a key that is none lets nobody in.
            if let Ok(key) = ClientAuthPublic::from_untrusted(&key) {
                // Never full here.
                let _ = clients.add(ClientLabel(who.to_bytes()), key);
            }
        }
        clients
    }

    /// The key to present to each address: our own service (the probe's), then
    /// every other member's.
    pub fn client_keys(&self) -> Vec<(OnionAddress, &ClientAuthSecret)> {
        let me = self.group.me();
        let own = self.keys.service.address();
        let members = self
            .counted()
            .into_iter()
            .filter(|(who, _)| *who != me)
            .filter_map(|(_, card)| OnionAddress::from_bytes(&card.onion).ok())
            .filter(|address| *address != own)
            .map(|address| (address, &self.keys.client));
        std::iter::once((own, &self.keys.probe))
            .chain(members)
            .collect()
    }

    /// The other members to call, at the address of the card that counts.
    pub fn addresses(&self) -> Vec<(PublicIdentity, OnionAddress)> {
        let me = self.group.me();
        let own = self.keys.service.address();
        self.counted()
            .into_iter()
            .filter(|(who, _)| *who != me)
            .filter_map(|(who, card)| Some((who, OnionAddress::from_bytes(&card.onion).ok()?)))
            .filter(|(_, address)| *address != own)
            .collect()
    }

    /// Certifies the commit the group just built, and keeps it until it is
    /// merged or loses. To save before it is sent.
    pub fn stage(&mut self, me: &Identity, own: OwnRoomCommit) -> CommitCert {
        let cert = own.certify(me, self.id, self.chain.head());
        self.pending = Some(PendingCommit {
            cert: cert.clone(),
            bytes: own.bytes,
            welcome: own.welcome,
            departure: None,
            add: None,
        });
        cert
    }

    /// Keeps, with the own pending commit, the Add it makes.
    pub fn keep_add(&mut self, add: PendingAdd) {
        if let Some(pending) = self.pending.as_mut() {
            pending.add = Some(add);
        }
    }

    /// When this member saw `who` come in, by its own clock: the commit
    /// that added it applied here. `None` if `who` was in before this member.
    pub fn seen_join(&self, who: &PublicIdentity) -> Option<Timestamp> {
        self.seen_joins
            .iter()
            .find(|(w, _)| w == who)
            .map(|(_, at)| *at)
    }

    /// Keeps, with the own pending commit, the proposal of the departure it
    /// makes: saved with its bytes once merged.
    pub fn keep_own_departure(&mut self, proposal: Vec<u8>) {
        if let Some(pending) = self.pending.as_mut()
            && pending.cert.leave.is_some()
        {
            pending.departure = Some(proposal);
        }
    }

    /// The same for a commit received, of `epoch`, about to be merged.
    pub fn keep_departure(&mut self, epoch: u64, proposal: Vec<u8>) {
        self.departure = Some((epoch, proposal));
    }

    /// The own commit waiting to be merged.
    pub fn pending(&self) -> Option<&PendingCommit> {
        self.pending.as_ref()
    }

    /// The commit the group holds back is the one staged here, or there is
    /// none on either side.
    fn ensure_staged(&self) -> Result<(), RoomError> {
        let staged = self.pending.as_ref().map(|p| p.cert.hash);
        if self.group.pending_commit_hash() == staged {
            Ok(())
        } else {
            Err(RoomError::Unstaged)
        }
    }

    fn before(&self) -> Before {
        Before {
            authority: self.group.state().authority(),
            cards: self.group.cards(),
            counted: self.counted().into_iter().map(|(who, _)| who).collect(),
            members: self.group.state().members.iter().map(|m| m.who).collect(),
        }
    }

    /// `cert` is that of the next commit of the chain.
    fn ensure_next(&self, cert: &CommitCert) -> Result<(), ChainError> {
        if cert.epoch == self.chain.next_epoch() && cert.parent == self.chain.head() {
            Ok(())
        } else {
            Err(ChainError::NotNext)
        }
    }

    /// Applies the own pending commit, at `now`.
    pub fn merge_own(&mut self, now: Timestamp) -> Result<(), RoomError> {
        let pending = self.pending.as_ref().ok_or(MlsError::NoPendingCommit)?;
        self.ensure_staged()?;
        self.ensure_next(&pending.cert)?;
        let before = self.before();
        self.group.merge_own()?;
        let pending = self.pending.take().ok_or(MlsError::NoPendingCommit)?;
        // Any commit of ours renews our keys.
        self.last_renewal = now;
        self.merged(pending.cert, pending.bytes, pending.departure, before, now)
    }

    /// Applies a commit received, with its certificate, at `now`. The own
    /// pending commit is dropped. Nothing changes if the certificate or the
    /// bytes are not this commit's.
    pub fn merge_incoming(
        &mut self,
        commit: IncomingRoomCommit,
        cert: CommitCert,
        bytes: Vec<u8>,
        now: Timestamp,
    ) -> Result<(), RoomError> {
        commit.check_cert(&cert, &self.chain.head())?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != cert.hash {
            return Err(MlsError::from(Refusal::CertMismatch).into());
        }
        self.ensure_next(&cert)?;
        let before = self.before();
        self.group.merge_incoming(commit)?;
        self.pending = None;
        let departure = self
            .departure
            .take()
            .filter(|(epoch, _)| *epoch == cert.epoch && cert.leave.is_some())
            .map(|(_, proposal)| proposal);
        self.merged(cert, bytes, departure, before, now)
    }

    /// Takes the winning branch this member came back into: `group` and `own`
    /// as [`RoomGroup::rejoin`] gave them, from `winner`. The pending commit of
    /// the branch left is dropped. Returns the certificate of the return, to
    /// send with its bytes once saved.
    pub fn take_branch(
        &mut self,
        me: &Identity,
        group: RoomGroup,
        winner: &Winner,
        own: OwnRoomCommit,
        now: Timestamp,
    ) -> Result<CommitCert, RoomError> {
        let before = self.before();
        let fork = winner.fork();
        let at_fork = self
            .chain
            .states()
            .iter()
            .rev()
            .find(|(epoch, _)| *epoch <= fork)
            .map(|(_, state)| state.clone());
        self.chain.adopt(winner)?;
        let cert = own.certify(me, self.id, self.chain.head());
        self.chain.push(cert.clone(), &group.state().authority())?;
        self.chain.set_state(group.state())?;
        self.group = group;
        self.pending = None;
        self.departure = None;
        self.last_renewal = now;
        self.switched_at = Some(now);
        self.unsaved.push(Unsaved {
            epoch: own.epoch,
            at: now,
            bytes: own.bytes,
            departure: None,
        });
        self.follow(before, own.epoch, now);
        // Those gone before the split are gone on both sides. Of those gone
        // since, only the ones of the room when it split were taken out on
        // this side. The others were added on the branch left: they keep the
        // epoch of the return, so that they can see the branch that won
        // without them.
        let states = self.chain.states();
        self.departed.retain_mut(|gone| {
            if gone.epoch < fork {
                return true;
            }
            if at_fork.as_ref().is_none_or(|s| s.role(&gone.who).is_none()) {
                return true;
            }
            if let Some((epoch, _)) = states
                .iter()
                .find(|(epoch, s)| *epoch > fork && s.role(&gone.who).is_none())
            {
                gone.epoch = gone.epoch.min(epoch.saturating_sub(1));
            }
            true
        });
        Ok(cert)
    }

    /// Drops the own pending commit: another one took its place.
    pub fn clear_own(&mut self) -> Result<(), RoomError> {
        self.group.clear_own()?;
        self.pending = None;
        Ok(())
    }

    /// The chain and what is remembered of the members, after a merge.
    fn merged(
        &mut self,
        cert: CommitCert,
        bytes: Vec<u8>,
        departure: Option<Vec<u8>>,
        before: Before,
        now: Timestamp,
    ) -> Result<(), RoomError> {
        let epoch = cert.epoch;
        self.chain.push(cert, &before.authority)?;
        self.chain.set_state(self.group.state())?;
        self.unsaved.push(Unsaved {
            epoch,
            at: now,
            bytes,
            departure,
        });
        // Removed ourselves, we know nothing more of the others.
        if self.group.is_member() {
            self.follow(before, epoch, now);
        }
        Ok(())
    }

    /// Who left in the commit of `epoch` is remembered, who is back is not any
    /// more, and a card that changed address or key goes to the back, behind
    /// those the commit brought in.
    fn follow(&mut self, before: Before, epoch: u64, now: Timestamp) {
        let cards = self.group.cards();
        let state = self.group.state();
        self.departed
            .retain(|d| now < d.until && state.role(&d.who).is_none());
        for (who, card) in &before.cards {
            if state.role(who).is_none() && before.counted.contains(who) {
                self.departed.push(Departed {
                    who: *who,
                    client_key: card.client_key,
                    epoch,
                    until: Timestamp(now.0.saturating_add(DEPARTED_ACCESS_MS)),
                });
            }
        }
        let excess = self.departed.len().saturating_sub(MAX_DEPARTED);
        self.departed.drain(..excess);
        self.seen_joins
            .retain(|(who, _)| state.members.iter().any(|m| m.who == *who));
        for member in &state.members {
            if !before.members.contains(&member.who) {
                self.seen_joins.push((member.who, now));
            }
        }
        self.seniority.retain(|who| {
            let now_shown = shown(&cards, who);
            now_shown.is_some() && now_shown == shown(&before.cards, who)
        });
        let mut new = newcomers(state, &cards, &self.seniority);
        // A newcomer showed its card first, in its KeyPackage.
        new.sort_by_key(|who| before.cards.iter().any(|(w, _)| w == who));
        self.seniority.extend(new);
    }
}

/// What the record of a room says is stored in [`Table::RoomChain`].
#[derive(Default, Serialize, Deserialize)]
struct Stored {
    /// Certs of the epochs `first..next`.
    first: u64,
    next: u64,
    authorities: Vec<u64>,
    states: Vec<u64>,
    bytes: Vec<Kept>,
}

/// Commit bytes kept.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Kept {
    epoch: u64,
    len: u64,
    at: Timestamp,
}

/// The record of a room, after its secrets.
#[derive(Serialize, Deserialize)]
struct Record {
    status: RoomStatus,
    departed: Vec<Departed>,
    last_renewal: Timestamp,
    switched_at: Option<Timestamp>,
    arrived: Timestamp,
    seen_joins: Vec<(PublicIdentity, Timestamp)>,
    seniority: Vec<PublicIdentity>,
    pending: Option<PendingCommit>,
    stored: Stored,
}

/// The record of version 2, before the last change of branch.
#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct RecordV2 {
    status: RoomStatus,
    departed: Vec<Departed>,
    last_renewal: Timestamp,
    arrived: Timestamp,
    seen_joins: Vec<(PublicIdentity, Timestamp)>,
    seniority: Vec<PublicIdentity>,
    pending: Option<PendingCommit>,
    stored: Stored,
}

impl From<RecordV2> for Record {
    fn from(old: RecordV2) -> Record {
        Record {
            status: old.status,
            departed: old.departed,
            last_renewal: old.last_renewal,
            switched_at: None,
            arrived: old.arrived,
            seen_joins: old.seen_joins,
            seniority: old.seniority,
            pending: old.pending,
            stored: old.stored,
        }
    }
}

/// The record of version 1, before the joins seen and the Add kept.
#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct RecordV1 {
    status: RoomStatus,
    departed: Vec<Departed>,
    last_renewal: Timestamp,
    arrived: Timestamp,
    seniority: Vec<PublicIdentity>,
    pending: Option<PendingCommitV1>,
    stored: Stored,
}

impl From<RecordV1> for Record {
    fn from(old: RecordV1) -> Record {
        Record {
            status: old.status,
            departed: old.departed,
            last_renewal: old.last_renewal,
            switched_at: None,
            arrived: old.arrived,
            seen_joins: Vec::new(),
            seniority: old.seniority,
            pending: old.pending.map(PendingCommit::from),
            stored: old.stored,
        }
    }
}

fn encode_record(keys: &RoomKeys, record: &Record) -> Result<Zeroizing<Vec<u8>>, RoomError> {
    let size = postcard::experimental::serialized_size(record).map_err(|_| RoomError::Damaged)?;
    // Full capacity at once: growing would leave unwiped copies behind.
    let mut out = Vec::with_capacity(HEADER_LEN + size);
    out.push(VERSION);
    out.extend_from_slice(&*keys.service.seed());
    out.extend_from_slice(&*keys.client.to_bytes());
    out.extend_from_slice(&*keys.probe.to_bytes());
    postcard::to_extend(record, out)
        .map(Zeroizing::new)
        .map_err(|_| RoomError::Damaged)
}

fn parse_record(bytes: &[u8]) -> Result<(RoomKeys, Record), RoomError> {
    let (header, body) = bytes
        .split_at_checked(HEADER_LEN)
        .ok_or(RoomError::Damaged)?;
    let (&version, secrets) = header.split_first().ok_or(RoomError::Damaged)?;
    if ![VERSION, VERSION_2, VERSION_1].contains(&version) {
        return Err(RoomError::Damaged);
    }
    let ([service, client, probe], []) = secrets.as_chunks::<32>() else {
        return Err(RoomError::Damaged);
    };
    let (record, rest) = match version {
        VERSION => postcard::take_from_bytes::<Record>(body),
        VERSION_2 => {
            postcard::take_from_bytes::<RecordV2>(body).map(|(old, rest)| (old.into(), rest))
        }
        _ => postcard::take_from_bytes::<RecordV1>(body).map(|(old, rest)| (old.into(), rest)),
    }
    .map_err(|_| RoomError::Damaged)?;
    let bounded = rest.is_empty()
        && record.departed.len() <= MAX_DEPARTED
        && record.seen_joins.len() <= MAX_MEMBERS
        && record.seniority.len() <= MAX_MEMBERS;
    if !bounded {
        return Err(RoomError::Damaged);
    }
    let keys = RoomKeys {
        service: OnionIdentity::from_seed(service),
        client: ClientAuthSecret::from_bytes(client),
        probe: ClientAuthSecret::from_bytes(probe),
    };
    Ok((keys, record))
}

fn chain_key(room: RoomId, kind: u8, epoch: u64) -> [u8; 41] {
    let mut key = [0; 41];
    key[..32].copy_from_slice(&room.0);
    key[32] = kind;
    key[33..].copy_from_slice(&epoch.to_be_bytes());
    key
}

fn put_index<'a>(
    txn: &mut StoreTxn<'_>,
    ids: impl Iterator<Item = &'a RoomId>,
) -> Result<(), StoreError> {
    let mut index = vec![INDEX_VERSION];
    ids.for_each(|id| index.extend_from_slice(&id.0));
    txn.put(Table::Rooms, INDEX_KEY, &index)
}

fn parse_index(index: &[u8]) -> Option<Vec<RoomId>> {
    let (&(1 | 2), ids) = index.split_first()? else {
        return None;
    };
    let (ids, rest) = ids.as_chunks::<32>();
    if !rest.is_empty() || ids.len() > MAX_ROOMS {
        return None;
    }
    let unique = (1..ids.len()).all(|i| !ids[..i].contains(&ids[i]));
    unique.then(|| ids.iter().map(|id| RoomId(*id)).collect())
}

/// Writes the states or authorities of the chain that the store lacks, those
/// after the epoch `changed` again, and deletes those the chain dropped.
fn save_marks(
    txn: &mut StoreTxn<'_>,
    room: RoomId,
    kind: u8,
    old: &[u64],
    changed: u64,
    marks: impl Iterator<Item = (u64, Vec<u8>)>,
) -> Result<Vec<u64>, RoomError> {
    let mut epochs = Vec::new();
    for (epoch, value) in marks {
        if epoch > changed || !old.contains(&epoch) {
            txn.put(Table::RoomChain, &chain_key(room, kind, epoch), &value)?;
        }
        epochs.push(epoch);
    }
    for epoch in old.iter().filter(|e| !epochs.contains(e)) {
        txn.delete(Table::RoomChain, &chain_key(room, kind, *epoch))?;
    }
    Ok(epochs)
}

/// Writes what changed in the chain and the commit bytes, then purges the old
/// ones. Returns what the store holds now.
fn save_chain(
    txn: &mut StoreTxn<'_>,
    room: &mut Room,
    old: Stored,
    now: Timestamp,
) -> Result<Stored, RoomError> {
    let (id, chain) = (room.id, &room.chain);
    let next = chain.next_epoch();
    let first = chain.since(0).first().map_or(next, |c| c.epoch);
    // The first epoch whose stored cert is not the chain's: a branch taken
    // since the last save replaced the certs from there on.
    let mut changed = old.next.min(next);
    while changed > first {
        let cert = chain.at(changed - 1).ok_or(RoomError::Damaged)?;
        let stored = txn.get(Table::RoomChain, &chain_key(id, CERT, changed - 1))?;
        if stored.is_some_and(|s| *s == cert.encode()) {
            break;
        }
        changed -= 1;
    }
    for cert in chain.since(changed) {
        txn.put(
            Table::RoomChain,
            &chain_key(id, CERT, cert.epoch),
            &cert.encode(),
        )?;
    }
    for epoch in next..old.next {
        txn.delete(Table::RoomChain, &chain_key(id, CERT, epoch))?;
    }
    let states = chain.states().iter().map(|(e, s)| (*e, s.encode()));
    let states = save_marks(txn, id, STATE, &old.states, changed, states)?;
    let authorities = chain
        .authorities()
        .iter()
        .map(|(e, a)| postcard::to_allocvec(a).map(|bytes| (*e, bytes)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RoomError::Damaged)?;
    let authorities = save_marks(
        txn,
        id,
        AUTHORITY,
        &old.authorities,
        changed,
        authorities.into_iter(),
    )?;

    let (mut kept, replaced): (Vec<Kept>, Vec<Kept>) =
        old.bytes.into_iter().partition(|k| k.epoch < changed);
    for gone in replaced {
        txn.delete(Table::RoomChain, &chain_key(id, BYTES, gone.epoch))?;
        txn.delete(Table::RoomChain, &chain_key(id, DEPARTURE, gone.epoch))?;
    }
    // Those of the certs stored before went with them, those of a branch left
    // go nowhere.
    room.unsaved.retain(|commit| {
        let of_the_chain = chain
            .at(commit.epoch)
            .is_some_and(|c| c.hash == <[u8; 32]>::from(Sha256::digest(&commit.bytes)));
        commit.epoch >= changed && of_the_chain
    });
    for commit in &room.unsaved {
        let epoch = commit.epoch;
        txn.put(
            Table::RoomChain,
            &chain_key(id, BYTES, epoch),
            &commit.bytes,
        )?;
        let mut len = commit.bytes.len();
        if let Some(proposal) = &commit.departure {
            txn.put(Table::RoomChain, &chain_key(id, DEPARTURE, epoch), proposal)?;
            len += proposal.len();
        }
        kept.push(Kept {
            epoch,
            len: len as u64,
            at: commit.at,
        });
    }
    kept.sort_by_key(|k| k.epoch);
    let budget = room.commit_budget as u64;
    let fresh = |k: &Kept| now.0 < k.at.0.saturating_add(COMMIT_BYTES_KEPT_MS);
    let mut total: u64 = kept.iter().filter(|k| fresh(k)).map(|k| k.len).sum();
    let mut bytes = Vec::with_capacity(kept.len());
    for entry in kept {
        if fresh(&entry) && total <= budget {
            bytes.push(entry);
            continue;
        }
        if fresh(&entry) {
            total -= entry.len;
        }
        txn.delete(Table::RoomChain, &chain_key(id, BYTES, entry.epoch))?;
        txn.delete(Table::RoomChain, &chain_key(id, DEPARTURE, entry.epoch))?;
    }
    Ok(Stored {
        first,
        next,
        authorities,
        states,
        bytes,
    })
}

fn load_room(store: &EncryptedStore, id: RoomId) -> Result<Room, RoomError> {
    let record = store.get(Table::Rooms, &id.0)?.ok_or(RoomError::Damaged)?;
    let (keys, record) = parse_record(&record)?;
    let read = |kind, epoch| {
        store
            .get(Table::RoomChain, &chain_key(id, kind, epoch))?
            .ok_or(RoomError::Damaged)
    };
    let certs = (record.stored.first..record.stored.next)
        .map(|e| CommitCert::decode(&read(CERT, e)?).map_err(|_| RoomError::Damaged))
        .collect::<Result<_, _>>()?;
    let states = record
        .stored
        .states
        .iter()
        .map(|&e| {
            let state = RoomState::decode(&read(STATE, e)?).map_err(|_| RoomError::Damaged)?;
            Ok((e, state))
        })
        .collect::<Result<_, RoomError>>()?;
    let authorities = record
        .stored
        .authorities
        .iter()
        .map(|&e| {
            let authority = postcard::from_bytes::<Authority>(&read(AUTHORITY, e)?)
                .map_err(|_| RoomError::Damaged)?;
            Ok((e, authority))
        })
        .collect::<Result<_, RoomError>>()?;
    let chain = Chain::restore(id, certs, authorities, states)?;
    let group = RoomGroup::load(store, &id.0)?.ok_or(RoomError::Damaged)?;
    let pending = record.pending.as_ref().map(|p| p.cert.hash);
    // A group this member was taken out of stays behind its chain.
    let behind = group.is_member() && !chain.fits(&group);
    if behind || group.pending_commit_hash() != pending {
        return Err(RoomError::Damaged);
    }
    Ok(Room {
        id,
        keys,
        group,
        chain,
        status: record.status,
        departed: record.departed,
        last_renewal: record.last_renewal,
        switched_at: record.switched_at,
        arrived: record.arrived,
        seen_joins: record.seen_joins,
        seniority: record.seniority,
        pending: record.pending,
        unsaved: Vec::new(),
        departure: None,
        commit_budget: COMMIT_BYTES_BUDGET,
    })
}

/// Whether `e`, met reading a room back, says that its records are damaged,
/// rather than that the profile cannot be read now.
fn damaged(e: &RoomError) -> bool {
    match e {
        RoomError::Store(e) | RoomError::Mls(MlsError::Store(e)) => matches!(
            e,
            StoreError::Corrupted
                | StoreError::Record(
                    RecordError::Decrypt | RecordError::BadPadding | RecordError::TooLarge
                )
        ),
        _ => true,
    }
}

/// Every room of the profile, in the order they were added, and those that
/// do not read back.
pub struct RoomBook {
    rooms: Vec<Room>,
    /// Set aside: never written here, kept in the index until the person
    /// forgets it.
    unreadable: Vec<RoomId>,
    /// Out of them, in the order they were left.
    formers: Vec<FormerRoom>,
}

impl fmt::Debug for RoomBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RoomBook({} rooms, {} unreadable, {} former)",
            self.rooms.len(),
            self.unreadable.len(),
            self.formers.len()
        )
    }
}

impl RoomBook {
    /// Reads every room back. A damaged one is set aside, the others load;
    /// only a list of rooms that does not read, or a profile out of reach,
    /// fails the whole book.
    pub fn load(store: &EncryptedStore) -> Result<RoomBook, RoomError> {
        let ids = match store.get(Table::Rooms, INDEX_KEY)? {
            Some(index) => parse_index(&index).ok_or(RoomError::Damaged)?,
            None => Vec::new(),
        };
        let formers = match store.get(Table::Rooms, FORMERS_KEY)? {
            Some(formers) => parse_formers(&formers).ok_or(RoomError::Damaged)?,
            None => Vec::new(),
        };
        let mut book = RoomBook {
            rooms: Vec::new(),
            unreadable: Vec::new(),
            formers,
        };
        for id in ids {
            match load_room(store, id) {
                Ok(room) => book.rooms.push(room),
                Err(e) if damaged(&e) => book.unreadable.push(id),
                Err(e) => return Err(e),
            }
        }
        Ok(book)
    }

    /// Every room of the index, those set aside included.
    fn ids(&self) -> impl Iterator<Item = &RoomId> {
        self.rooms.iter().map(|r| &r.id).chain(&self.unreadable)
    }

    pub fn get(&self, id: &RoomId) -> Option<&Room> {
        self.rooms.iter().find(|r| r.id == *id)
    }

    /// The rooms of the profile that do not read back. They stay as they
    /// are on disk and in the list of rooms, and count in [`MAX_ROOMS`].
    pub fn unreadable(&self) -> &[RoomId] {
        &self.unreadable
    }

    /// Deletes a room set aside, as far as it reads: its record and its group;
    /// its chain only if its record still reads, as only the record lists it.
    /// False for a room that is not set aside.
    pub fn forget_unreadable(
        &mut self,
        store: &EncryptedStore,
        id: &RoomId,
    ) -> Result<bool, RoomError> {
        let Some(at) = self.unreadable.iter().position(|u| u == id) else {
            return Ok(false);
        };
        store.update(|txn| {
            match delete_room(txn, id) {
                Ok(()) => {}
                Err(e) if damaged(&e) => {
                    txn.delete(Table::Rooms, &id.0)?;
                    txn.delete(Table::MlsState, &id.0)?;
                }
                Err(e) => return Err(e),
            }
            put_index(txn, self.ids().filter(|other| *other != id))?;
            Ok::<_, RoomError>(())
        })?;
        self.unreadable.remove(at);
        Ok(true)
    }

    /// The rooms this member is out of, with their messages.
    pub fn formers(&self) -> &[FormerRoom] {
        &self.formers
    }

    pub fn get_mut(&mut self, id: &RoomId) -> Option<&mut Room> {
        self.rooms.iter_mut().find(|r| r.id == *id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Room> {
        self.rooms.iter()
    }

    /// The rooms themselves, to open their sessions.
    pub fn into_rooms(self) -> Vec<Room> {
        self.rooms
    }

    /// Adds a room just created or joined, and saves it.
    pub fn insert(
        &mut self,
        store: &EncryptedStore,
        mut room: Room,
        now: Timestamp,
    ) -> Result<(), RoomError> {
        if self.ids().any(|id| *id == room.id) {
            return Err(RoomError::Exists);
        }
        if self.ids().count() >= MAX_ROOMS {
            return Err(RoomError::Full { max: MAX_ROOMS });
        }
        // Back in a room once left: it is no longer a former one.
        let formers: Vec<FormerRoom> = (self.formers.iter())
            .filter(|f| f.id != room.id)
            .cloned()
            .collect();
        store.update(|txn| {
            RoomBook::save(txn, &mut room, now)?;
            put_index(txn, self.ids().chain([&room.id]))?;
            if formers.len() != self.formers.len() {
                txn.put(Table::Rooms, FORMERS_KEY, &encode_formers(&formers)?)?;
            }
            Ok::<_, RoomError>(())
        })?;
        self.rooms.push(room);
        self.formers = formers;
        Ok(())
    }

    /// Writes a room of the book: its group, the new certificates and commit
    /// bytes, and where it stands, all in `txn`. To commit before anything of
    /// it is sent.
    pub fn save(txn: &mut StoreTxn<'_>, room: &mut Room, now: Timestamp) -> Result<(), RoomError> {
        room.ensure_staged()?;
        let old = match txn.get(Table::Rooms, &room.id.0)? {
            Some(record) => parse_record(&record)?.1.stored,
            None => Stored::default(),
        };
        room.group.save(txn)?;
        let stored = save_chain(txn, room, old, now)?;
        let record = Record {
            status: room.status,
            departed: room.departed.clone(),
            last_renewal: room.last_renewal,
            switched_at: room.switched_at,
            arrived: room.arrived,
            seen_joins: room.seen_joins.clone(),
            seniority: room.seniority.clone(),
            pending: room.pending.clone(),
            stored,
        };
        let record = encode_record(&room.keys, &record)?;
        txn.put(Table::Rooms, &room.id.0, &record)?;
        Ok(())
    }

    /// The bytes of the commit made in `epoch`, while they are kept.
    pub fn commit_bytes(
        store: &EncryptedStore,
        id: &RoomId,
        epoch: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, RoomError> {
        Ok(store.get(Table::RoomChain, &chain_key(*id, BYTES, epoch))?)
    }

    /// The proposal of the departure committed in `epoch`, kept as long as
    /// its commit.
    pub fn departure_bytes(
        store: &EncryptedStore,
        id: &RoomId,
        epoch: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, RoomError> {
        Ok(store.get(Table::RoomChain, &chain_key(*id, DEPARTURE, epoch))?)
    }

    /// Forgets a room: its keys, its group and its chain. Its service must be
    /// stopped. Its messages stay. Returns whether it was a room; one set
    /// aside is not, and stays as it is.
    pub fn remove(&mut self, store: &EncryptedStore, id: &RoomId) -> Result<bool, RoomError> {
        let Some(position) = self.rooms.iter().position(|r| r.id == *id) else {
            return Ok(false);
        };
        store.update(|txn| {
            delete_room(txn, id)?;
            put_index(txn, self.ids().filter(|other| *other != id))?;
            Ok::<_, RoomError>(())
        })?;
        self.rooms.remove(position);
        Ok(true)
    }

    /// The room is over for this member: its keys, group and chain go, and it
    /// becomes a former room, `status` saying how, all in one transaction. Its
    /// service must be stopped. `None` if it is not a room of the book.
    pub fn retire(
        &mut self,
        store: &EncryptedStore,
        id: &RoomId,
        status: RoomStatus,
        now: Timestamp,
    ) -> Result<Option<FormerRoom>, RoomError> {
        self.retire_as(store, id, status, now, false)
    }

    fn retire_as(
        &mut self,
        store: &EncryptedStore,
        id: &RoomId,
        status: RoomStatus,
        now: Timestamp,
        forgetting: bool,
    ) -> Result<Option<FormerRoom>, RoomError> {
        let Some(position) = self.rooms.iter().position(|r| r.id == *id) else {
            return Ok(None);
        };
        if self.formers.len() >= MAX_FORMER_ROOMS {
            return Err(RoomError::Full {
                max: MAX_FORMER_ROOMS,
            });
        }
        let room = &self.rooms[position];
        let state = room.group.state();
        let last = room.chain.last().and_then(|cert| {
            let authority = room.chain.authority_at(cert.epoch)?;
            Some((cert.clone(), authority.clone()))
        });
        let former = FormerRoom {
            id: *id,
            name: state.name.clone(),
            topic: state.topic.clone(),
            status,
            at: now,
            forgetting,
            last,
        };
        let mut formers = self.formers.clone();
        formers.push(former.clone());
        store.update(|txn| {
            delete_room(txn, id)?;
            put_index(txn, self.ids().filter(|other| *other != id))?;
            txn.put(Table::Rooms, FORMERS_KEY, &encode_formers(&formers)?)?;
            Ok::<_, RoomError>(())
        })?;
        self.rooms.remove(position);
        self.formers = formers;
        Ok(Some(former))
    }

    /// Marks the room as being forgotten, before its messages are erased: a
    /// room still open is retired first, as it stands. Returns whether it was
    /// a room of the book.
    pub fn start_forgetting(
        &mut self,
        store: &EncryptedStore,
        id: &RoomId,
        now: Timestamp,
    ) -> Result<bool, RoomError> {
        if let Some(status) = self.get(id).map(|r| r.status) {
            return Ok(self.retire_as(store, id, status, now, true)?.is_some());
        }
        let Some(at) = self.formers.iter().position(|f| f.id == *id) else {
            return Ok(false);
        };
        let mut formers = self.formers.clone();
        formers[at].forgetting = true;
        let bytes = encode_formers(&formers)?;
        store.update(|txn| txn.put(Table::Rooms, FORMERS_KEY, &bytes))?;
        self.formers = formers;
        Ok(true)
    }

    /// The former room goes from the list, once its messages are erased.
    pub fn drop_former(&mut self, store: &EncryptedStore, id: &RoomId) -> Result<bool, RoomError> {
        if !self.formers.iter().any(|f| f.id == *id) {
            return Ok(false);
        }
        let formers: Vec<FormerRoom> = (self.formers.iter())
            .filter(|f| f.id != *id)
            .cloned()
            .collect();
        let bytes = encode_formers(&formers)?;
        store.update(|txn| txn.put(Table::Rooms, FORMERS_KEY, &bytes))?;
        self.formers = formers;
        Ok(true)
    }
}

/// Deletes the keys, group and chain of a room, in `txn`.
fn delete_room(txn: &mut StoreTxn<'_>, id: &RoomId) -> Result<(), RoomError> {
    if let Some(record) = txn.get(Table::Rooms, &id.0)? {
        let stored = parse_record(&record)?.1.stored;
        let certs = (stored.first..stored.next).map(|e| (CERT, e));
        let states = stored.states.iter().map(|&e| (STATE, e));
        let authorities = stored.authorities.iter().map(|&e| (AUTHORITY, e));
        let bytes = stored
            .bytes
            .iter()
            .flat_map(|k| [(BYTES, k.epoch), (DEPARTURE, k.epoch)]);
        for (kind, epoch) in certs.chain(states).chain(authorities).chain(bytes) {
            txn.delete(Table::RoomChain, &chain_key(*id, kind, epoch))?;
        }
    }
    txn.delete(Table::Rooms, &id.0)?;
    txn.delete(Table::MlsState, &id.0)?;
    Ok(())
}

/// Public rooms followed at most, as many as private ones: each may hold
/// [`MAX_PUBLIC_OPS`] operations, a few megabytes.
pub const MAX_PUBLIC_ROOMS: usize = MAX_ROOMS;
const PUBLIC_VERSION: u8 = 1;
/// The list of the public rooms followed.
const PUBLIC_INDEX_KEY: &[u8] = b"public-index";
/// Before the 32 bytes of a listing: 33 bytes, so never a private room.
const PUBLIC_PREFIX: u8 = b'P';
/// Kind of the records of [`Table::RoomChain`] that hold the operations of
/// a public room, under its [`RoomId::public`].
const PUBLIC_OP: u8 = b'o';

/// A public room followed: its listing, and the chain of its state.
pub struct PublicRoom {
    pub listing: SignedListing,
    pub chain: PublicChain,
    /// The hashes of the operations stored, in order.
    saved: Vec<[u8; 32]>,
}

impl fmt::Debug for PublicRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicRoom({:?})", self.chain)
    }
}

impl PublicRoom {
    pub fn id(&self) -> ListingId {
        self.chain.room()
    }
}

/// What a public room's record holds, after its version: the operations are
/// records of their own.
#[derive(Serialize, Deserialize)]
struct PublicRecord {
    listing: Vec<u8>,
    genesis: Vec<u8>,
    ops: u64,
}

fn public_key(id: &ListingId) -> [u8; 33] {
    let mut key = [PUBLIC_PREFIX; 33];
    key[1..].copy_from_slice(&id.0);
    key
}

fn public_op_key(id: &ListingId, seq: u64) -> [u8; 41] {
    chain_key(RoomId::public(id), PUBLIC_OP, seq)
}

fn put_public_index<'a>(
    txn: &mut StoreTxn<'_>,
    ids: impl Iterator<Item = &'a ListingId>,
) -> Result<(), StoreError> {
    let mut index = vec![PUBLIC_VERSION];
    ids.for_each(|id| index.extend_from_slice(&id.0));
    txn.put(Table::Rooms, PUBLIC_INDEX_KEY, &index)
}

fn parse_public_index(index: &[u8]) -> Option<Vec<ListingId>> {
    let (&PUBLIC_VERSION, ids) = index.split_first()? else {
        return None;
    };
    let (ids, rest) = ids.as_chunks::<32>();
    if !rest.is_empty() || ids.len() > MAX_PUBLIC_ROOMS {
        return None;
    }
    let unique = (1..ids.len()).all(|i| !ids[..i].contains(&ids[i]));
    unique.then(|| ids.iter().map(|id| ListingId(*id)).collect())
}

/// Whether `genesis` is the state every node starts a public room of
/// `listing` from: a public listing, and its owner as the owner, alone.
fn genesis_of(listing: &SignedListing, genesis: &RoomState) -> bool {
    let l = &listing.listing;
    l.kind == ListingKind::Public && *genesis == RoomState::public(l.name.clone(), l.owner)
}

fn load_public(store: &EncryptedStore, id: ListingId) -> Result<PublicRoom, RoomError> {
    let record = (store.get(Table::Rooms, &public_key(&id))?).ok_or(RoomError::Damaged)?;
    let (&PUBLIC_VERSION, record) = record.split_first().ok_or(RoomError::Damaged)? else {
        return Err(RoomError::Damaged);
    };
    let (record, rest) =
        postcard::take_from_bytes::<PublicRecord>(record).map_err(|_| RoomError::Damaged)?;
    let count = usize::try_from(record.ops).map_err(|_| RoomError::Damaged)?;
    if !rest.is_empty() || count > MAX_PUBLIC_OPS {
        return Err(RoomError::Damaged);
    }
    let listing = SignedListing::decode(&record.listing).map_err(|_| RoomError::Damaged)?;
    let genesis = RoomState::decode_public(&record.genesis).map_err(|_| RoomError::Damaged)?;
    if listing.listing.id != id || !genesis_of(&listing, &genesis) {
        return Err(RoomError::Damaged);
    }
    let ops = (1..=record.ops)
        .map(|seq| {
            let bytes = store.get(Table::RoomChain, &public_op_key(&id, seq))?;
            let bytes = bytes.ok_or(RoomError::Damaged)?;
            SignedPublicOp::decode(&bytes).map_err(|_| RoomError::Damaged)
        })
        .collect::<Result<Vec<_>, RoomError>>()?;
    let chain = PublicChain::restore(id, genesis, ops).map_err(|_| RoomError::Damaged)?;
    let saved = chain.held().map(|(_, hash)| *hash).collect();
    Ok(PublicRoom {
        listing,
        chain,
        saved,
    })
}

/// Writes the operations that the store lacks or holds otherwise, deletes
/// those the chain dropped, then the record. Returns the hashes stored.
fn save_public(txn: &mut StoreTxn<'_>, room: &PublicRoom) -> Result<Vec<[u8; 32]>, RoomError> {
    let id = room.id();
    let mut saved = Vec::with_capacity(room.saved.len());
    for (i, (op, hash)) in room.chain.held().enumerate() {
        if room.saved.get(i) != Some(hash) {
            txn.put(
                Table::RoomChain,
                &public_op_key(&id, op.op.seq),
                &op.encode(),
            )?;
        }
        saved.push(*hash);
    }
    for seq in saved.len() + 1..=room.saved.len() {
        txn.delete(Table::RoomChain, &public_op_key(&id, seq as u64))?;
    }
    let record = PublicRecord {
        listing: room.listing.encode(),
        genesis: room.chain.genesis().encode(),
        ops: saved.len() as u64,
    };
    let mut bytes = vec![PUBLIC_VERSION];
    bytes.extend(postcard::to_allocvec(&record).map_err(|_| RoomError::Damaged)?);
    txn.put(Table::Rooms, &public_key(&id), &bytes)?;
    Ok(saved)
}

/// The public rooms a profile follows, in the order they were followed, and
/// those that do not read back. Each is sealed with the profile key: its
/// listing, its genesis and its operations (plan 5, task 12).
pub struct PublicRoomBook {
    rooms: Vec<PublicRoom>,
    /// Set aside: kept in the index, never written.
    unreadable: Vec<ListingId>,
}

impl fmt::Debug for PublicRoomBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicRoomBook({} rooms, {} unreadable)",
            self.rooms.len(),
            self.unreadable.len()
        )
    }
}

impl PublicRoomBook {
    /// Reads every public room back; a damaged one is set aside, as a
    /// private room is.
    pub fn load(store: &EncryptedStore) -> Result<PublicRoomBook, RoomError> {
        let ids = match store.get(Table::Rooms, PUBLIC_INDEX_KEY)? {
            Some(index) => parse_public_index(&index).ok_or(RoomError::Damaged)?,
            None => Vec::new(),
        };
        let mut book = PublicRoomBook {
            rooms: Vec::new(),
            unreadable: Vec::new(),
        };
        for id in ids {
            match load_public(store, id) {
                Ok(room) => book.rooms.push(room),
                Err(e) if damaged(&e) => book.unreadable.push(id),
                Err(e) => return Err(e),
            }
        }
        Ok(book)
    }

    fn ids(&self) -> impl Iterator<Item = &ListingId> {
        let ids = self.rooms.iter().map(|r| &r.listing.listing.id);
        ids.chain(&self.unreadable)
    }

    pub fn get(&self, id: &ListingId) -> Option<&PublicRoom> {
        self.rooms.iter().find(|r| r.id() == *id)
    }

    pub fn get_mut(&mut self, id: &ListingId) -> Option<&mut PublicRoom> {
        self.rooms.iter_mut().find(|r| r.id() == *id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PublicRoom> {
        self.rooms.iter()
    }

    pub fn unreadable(&self) -> &[ListingId] {
        &self.unreadable
    }

    /// Follows the room of `listing`, whose state is `chain`, and writes it.
    pub fn follow(
        &mut self,
        store: &EncryptedStore,
        listing: SignedListing,
        chain: PublicChain,
    ) -> Result<(), RoomError> {
        let id = listing.listing.id;
        if chain.room() != id || !genesis_of(&listing, chain.genesis()) {
            return Err(RoomError::NotTheListing);
        }
        if self.ids().any(|known| *known == id) {
            return Err(RoomError::Exists);
        }
        if self.ids().count() >= MAX_PUBLIC_ROOMS {
            return Err(RoomError::Full {
                max: MAX_PUBLIC_ROOMS,
            });
        }
        let mut room = PublicRoom {
            listing,
            chain,
            saved: Vec::new(),
        };
        room.saved = store.update(|txn| {
            let saved = save_public(txn, &room)?;
            put_public_index(txn, self.ids().chain([&id]))?;
            Ok::<_, RoomError>(saved)
        })?;
        self.rooms.push(room);
        Ok(())
    }

    /// Writes what changed in a room of the book: its listing, and its
    /// operations since the first one the store holds otherwise.
    pub fn save(store: &EncryptedStore, room: &mut PublicRoom) -> Result<(), RoomError> {
        room.saved = store.update(|txn| save_public(txn, room))?;
        Ok(())
    }

    /// Keeps `listing` for its room if it is newer than the one held and of
    /// the same room: its identifier, its owner and its name, as the genesis
    /// says. Whoever passes it checked its signature and its work. Written at
    /// once: a node that restarts while the owner is away offers it again to
    /// its directory. Returns whether it was kept.
    pub fn renew_listing(
        &mut self,
        store: &EncryptedStore,
        listing: &SignedListing,
    ) -> Result<bool, RoomError> {
        let id = listing.listing.id;
        let Some(room) = self.get_mut(&id) else {
            return Ok(false);
        };
        let newer = listing.listing.signed_at > room.listing.listing.signed_at;
        if !newer || !genesis_of(listing, room.chain.genesis()) {
            return Ok(false);
        }
        let held = std::mem::replace(&mut room.listing, listing.clone());
        if let Err(e) = PublicRoomBook::save(store, room) {
            room.listing = held;
            return Err(e);
        }
        Ok(true)
    }

    /// Stops following a room: its record and its operations go. Returns
    /// whether it was followed; one set aside stays as it is.
    pub fn unfollow(&mut self, store: &EncryptedStore, id: &ListingId) -> Result<bool, RoomError> {
        let Some(position) = self.rooms.iter().position(|r| r.id() == *id) else {
            return Ok(false);
        };
        let stored = self.rooms[position].saved.len() as u64;
        store.update(|txn| {
            for seq in 1..=stored {
                txn.delete(Table::RoomChain, &public_op_key(id, seq))?;
            }
            txn.delete(Table::Rooms, &public_key(id))?;
            put_public_index(txn, self.ids().filter(|other| *other != id))?;
            Ok::<_, RoomError>(())
        })?;
        self.rooms.remove(position);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_index_and_formers_of_version_1_still_load() {
        let ids = [RoomId([1; 32]), RoomId([2; 32])];
        for version in [1u8, 2] {
            let mut index = vec![version];
            ids.iter().for_each(|id| index.extend_from_slice(&id.0));
            assert_eq!(parse_index(&index).unwrap(), ids);
        }
        index_refused(&[3]);
        let old = StoredFormerV1 {
            id: ids[0],
            name: "#den".to_owned(),
            topic: String::new(),
            status: RoomStatus::Left,
            at: Timestamp(9),
            forgetting: false,
        };
        for version in [1u8, 2] {
            let bytes = postcard::to_extend(&vec![&old], vec![version]).unwrap();
            let formers = parse_formers(&bytes).unwrap();
            assert_eq!(formers.len(), 1);
            assert_eq!((formers[0].id, formers[0].at), (ids[0], Timestamp(9)));
            assert!(
                formers[0].last.is_none(),
                "a former of before cannot be taken back"
            );
        }
        let written = encode_formers(
            &parse_formers(&postcard::to_extend(&vec![&old], vec![1]).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(written[0], FORMERS_VERSION);
        assert_eq!(parse_formers(&written).unwrap().len(), 1);
        let mut future = written;
        future[0] = FORMERS_VERSION + 1;
        assert!(parse_formers(&future).is_none());
    }

    fn index_refused(index: &[u8]) {
        assert!(parse_index(index).is_none());
    }

    #[test]
    fn a_record_of_version_1_still_reads() {
        let old = || RecordV1 {
            status: RoomStatus::Active,
            departed: Vec::new(),
            last_renewal: Timestamp(5),
            arrived: Timestamp(7),
            seniority: Vec::new(),
            pending: None,
            stored: Stored::default(),
        };
        let keys = RoomKeys::generate();
        let current = encode_record(&keys, &Record::from(old())).unwrap();
        let mut bytes = current[..HEADER_LEN].to_vec();
        bytes[0] = VERSION_1;
        bytes.extend(postcard::to_allocvec(&old()).unwrap());
        let (_, record) = parse_record(&bytes).unwrap();
        assert_eq!(
            (record.last_renewal, record.arrived),
            (Timestamp(5), Timestamp(7))
        );
        assert!(record.seen_joins.is_empty() && record.pending.is_none());
        // Read as a record of the version now, it does not.
        bytes[0] = VERSION;
        assert!(matches!(parse_record(&bytes), Err(RoomError::Damaged)));
        bytes[0] = VERSION + 1;
        assert!(matches!(parse_record(&bytes), Err(RoomError::Damaged)));
    }

    #[test]
    fn a_record_of_version_2_still_reads() {
        let old = || RecordV2 {
            status: RoomStatus::Active,
            departed: Vec::new(),
            last_renewal: Timestamp(5),
            arrived: Timestamp(7),
            seen_joins: Vec::new(),
            seniority: Vec::new(),
            pending: None,
            stored: Stored::default(),
        };
        let keys = RoomKeys::generate();
        let current = encode_record(&keys, &Record::from(old())).unwrap();
        let mut bytes = current[..HEADER_LEN].to_vec();
        bytes[0] = VERSION_2;
        bytes.extend(postcard::to_allocvec(&old()).unwrap());
        let (_, record) = parse_record(&bytes).unwrap();
        assert_eq!(
            (record.last_renewal, record.arrived, record.switched_at),
            (Timestamp(5), Timestamp(7), None)
        );
        // A record of the version now keeps the last change of branch.
        let mut new = Record::from(old());
        new.switched_at = Some(Timestamp(9));
        let (_, read) = parse_record(&encode_record(&keys, &new).unwrap()).unwrap();
        assert_eq!(read.switched_at, Some(Timestamp(9)));
    }

    #[test]
    fn only_damage_sets_a_room_aside() {
        let decrypt = || StoreError::Record(RecordError::Decrypt);
        assert!(damaged(&RoomError::Damaged));
        assert!(damaged(&RoomError::Store(decrypt())));
        assert!(damaged(&RoomError::Mls(MlsError::Store(decrypt()))));
        assert!(damaged(&RoomError::Mls(MlsError::Store(
            StoreError::Corrupted
        ))));
        assert!(damaged(&RoomError::Mls(MlsError::Damaged)));
        // The profile out of reach now: the whole book fails, nothing is set
        // aside for good.
        let io = || StoreError::Io(std::io::ErrorKind::PermissionDenied.into());
        assert!(!damaged(&RoomError::Store(io())));
        assert!(!damaged(&RoomError::Mls(MlsError::Store(io()))));
        assert!(!damaged(&RoomError::Store(StoreError::Backend(
            "upgrade".into()
        ))));
    }

    fn public_book_store() -> (tempfile::TempDir, EncryptedStore) {
        let dir = tempfile::tempdir().unwrap();
        let fast = akiba_store::kdf::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let store = EncryptedStore::create(dir.path(), b"password", fast).unwrap();
        (dir, store)
    }

    fn public_room(n: u8) -> (SignedListing, PublicChain) {
        use akiba_proto::listing::Listing;
        let owner = Identity::from_secret_bytes(&[1; 32]);
        let name = RoomName::parse("tea-house").unwrap();
        let id = ListingId::derive(&owner.public(), &[n; 32]);
        let listing = SignedListing::sign(
            &owner,
            Listing {
                id,
                salt: [n; 32],
                kind: ListingKind::Public,
                name: name.clone(),
                topic: Topic::default(),
                owner: owner.public(),
                owner_nick: Nick::parse("kenji").unwrap(),
                moderators: Vec::new(),
                signed_at: Timestamp(1),
                work: akiba_proto::pow::Work::from_bytes(&[0; 24]),
            },
        );
        let chain = PublicChain::new(id, RoomState::public(name, owner.public())).unwrap();
        (listing, chain)
    }

    #[test]
    fn a_damaged_public_room_is_set_aside_and_the_cap_holds() {
        let (_dir, store) = public_book_store();
        let mut book = PublicRoomBook::load(&store).unwrap();
        for n in 0..MAX_PUBLIC_ROOMS as u8 {
            let (listing, chain) = public_room(n);
            book.follow(&store, listing, chain).unwrap();
        }
        let (listing, chain) = public_room(200);
        assert!(matches!(
            book.follow(&store, listing, chain),
            Err(RoomError::Full {
                max: MAX_PUBLIC_ROOMS
            })
        ));
        // One record damaged: the others still load, it still counts.
        let damaged = public_room(3).0.listing.id;
        store
            .put(Table::Rooms, &public_key(&damaged), &[PUBLIC_VERSION, 9])
            .unwrap();
        let mut book = PublicRoomBook::load(&store).unwrap();
        assert_eq!(book.unreadable(), &[damaged]);
        assert_eq!(book.iter().count(), MAX_PUBLIC_ROOMS - 1);
        let (listing, chain) = public_room(200);
        assert!(matches!(
            book.follow(&store, listing, chain),
            Err(RoomError::Full { .. })
        ));
        assert!(!book.unfollow(&store, &damaged).unwrap());
        assert_eq!(
            PublicRoomBook::load(&store).unwrap().unreadable(),
            &[damaged]
        );
    }
}
