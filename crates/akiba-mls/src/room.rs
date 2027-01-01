//! The MLS group of a private room. Same guarantees as a conversation
//! ([`crate::dm`]): X-Wing, pure ciphertext, 1 024-byte padding, one past
//! epoch, the panic guard, a broken group never saved. The room state lives in
//! the group context (extension `0xF1A0`), so every member of an epoch holds
//! the same table of roles; each member's card is in its leaf (`0xF1A1`). Every
//! commit received goes through [`crate::room_checks`] before it is applied,
//! and comes with a signed certificate ([`CommitCert`]) that must match it. A
//! member left on a losing branch comes back by an external commit
//! ([`RoomGroup::rejoin`]), the only public message a room accepts.

use std::fmt;

use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::chain::{CertFields, CommitCert, LeaveNote, state_digest};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::listing::ListingId;
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::room::{OpRecord, Rank, Role, RoomName, RoomOp, RoomState};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreTxn};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::branch::Winner;
use crate::card::{
    MemberCard, capabilities, check_binding_in, key_package_extensions, leaf_card, leaf_extensions,
};
use crate::checks::{self, ProposalKind, Refusal, TreeView};
use crate::dm::{
    GROUP_ID_LEN, MAX_PAST_EPOCHS, PADDING_SIZE, encode, lifetime, openmls, read_key_package,
    sha256, signer,
};
use crate::room_checks::{self, CheckedCommit};
use crate::{
    CIPHERSUITE, IdentitySigner, MlsError, Provider, credential, guard, restore, snapshot,
};

const RECORD_VERSION: u8 = 1;
const JOIN_RECORD_VERSION: u8 = 1;
const JOIN_DOMAIN: &[u8] = b"akiba/room-join/v1";
/// Departures opened and not yet committed, kept at most.
const MAX_OPENED_LEAVES: usize = 100;
/// Keys of the messages skipped by an author kept, per author and epoch: a
/// message sealed again for a link that came up late goes out far ahead of
/// those waiting for other links (up to 1 000 a link, in `akiba-core`), and
/// these must still open. OpenMLS keeps 5.
pub const OUT_OF_ORDER_TOLERANCE: u32 = 1_000;
/// How far ahead of the last one opened from an author a message may be.
pub const MAXIMUM_FORWARD_DISTANCE: u32 = 1_000;

/// The settings of a room's group, as made, joined or loaded.
fn room_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(PADDING_SIZE)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(sender_ratchet())
        .build()
}

fn sender_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, MAXIMUM_FORWARD_DISTANCE)
}

/// Saved form: version, own identity, group id, last commit hash, pending own
/// commit hash, departures opened (hash of the proposal's bytes, who leaves),
/// provider snapshot.
type Record<'a> = (
    u8,
    [u8; 32],
    &'a [u8],
    Option<[u8; 32]>,
    Option<[u8; 32]>,
    Vec<([u8; 32], [u8; 32])>,
    &'a [u8],
);
/// Saved form of a pending join: version, own identity, key, provider snapshot.
type JoinRecord<'a> = (u8, [u8; 32], [u8; 32], &'a [u8]);

/// The group context of a new room holding `state`: the required
/// capabilities and the state, nothing else.
pub fn context_extensions(state: &RoomState) -> Result<Extensions<GroupContext>, MlsError> {
    Ok(room_checks::admitted_context(state)?)
}

fn context_hash_of(context: &GroupContext) -> [u8; 32] {
    context
        .tls_serialize_detached()
        .map(|bytes| sha256(&bytes))
        .unwrap_or_default()
}

/// Written into a buffer allocated once, so no unwiped copy is left.
fn encode_with_snapshot(
    size: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, postcard::Error>,
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let mut out = Zeroizing::new(vec![0u8; size]);
    let used = write(out.as_mut_slice()).map_err(|_| MlsError::Internal)?;
    out.truncate(used);
    Ok(out)
}

/// A KeyPackage sent, waiting for the Welcome. Its private keys stay in the
/// provider, saved with [`PendingRoomJoin::save`] if the app may close first.
pub struct PendingRoomJoin {
    provider: Provider,
    me: PublicIdentity,
    key: [u8; 32],
}

impl fmt::Debug for PendingRoomJoin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingRoomJoin { .. }")
    }
}

impl PendingRoomJoin {
    /// Record key: SHA-256("akiba/room-join/v1" || the KeyPackage's bytes).
    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// Seals the pending join as one record of table `MlsState`, under [`Self::key`].
    pub fn save(&self, txn: &mut StoreTxn<'_>) -> Result<(), MlsError> {
        let record = guard(|| {
            let storage = snapshot(&self.provider)?;
            let record: JoinRecord<'_> =
                (JOIN_RECORD_VERSION, self.me.to_bytes(), self.key, &storage);
            encode_with_snapshot(storage.len() + 80, |out| {
                postcard::to_slice(&record, out).map(|used| used.len())
            })
        })?;
        txn.put(Table::MlsState, &self.key, &record)?;
        Ok(())
    }

    /// The pending join saved under `key`, if any.
    pub fn load(
        store: &EncryptedStore,
        key: &[u8; 32],
    ) -> Result<Option<PendingRoomJoin>, MlsError> {
        let Some(bytes) = store.get(Table::MlsState, key)? else {
            return Ok(None);
        };
        guard(|| {
            let (record, rest): (JoinRecord<'_>, &[u8]) =
                postcard::take_from_bytes(&bytes).map_err(|_| MlsError::Damaged)?;
            let (version, me, saved_key, storage) = record;
            if !rest.is_empty() || version != JOIN_RECORD_VERSION || saved_key != *key {
                return Err(MlsError::Damaged);
            }
            Ok(Some(PendingRoomJoin {
                provider: restore(storage)?,
                me: PublicIdentity::from_bytes(&me).map_err(|_| MlsError::Damaged)?,
                key: saved_key,
            }))
        })
    }

    /// Joins from the Welcome of `inviter`. Before a group exists anywhere but
    /// in this call's memory: the inviter, the context (required capabilities
    /// and a valid state), the tree (X-Wing keys, no identity twice, a card per
    /// leaf, exactly the members of the state), and that the last change of the
    /// state is the inviter, owner or moderator, adding this member.
    pub fn finish(
        self,
        me: &Identity,
        welcome: &[u8],
        inviter: PublicIdentity,
    ) -> Result<RoomGroup, MlsError> {
        guard(move || {
            signer(me, &self.me)?;
            let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
                .map_err(|_| MlsError::Malformed)?
                .extract()
            else {
                return Err(MlsError::Malformed);
            };
            // Leaves still carrying their KeyPackage's lifetime may have
            // expired since they were added: see `open_inner`.
            let staged = StagedWelcome::build_from_welcome(&self.provider, &room_config(), welcome)
                .map_err(openmls)?
                .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
                .build()
                .map_err(openmls)?;
            let sender = staged.welcome_sender().map_err(openmls)?;
            if checks::leaf_identity(sender)? != inviter {
                return Err(Refusal::UnexpectedMember.into());
            }
            let group = staged.into_group(&self.provider).map_err(openmls)?;
            if group.ciphersuite() != CIPHERSUITE {
                return Err(MlsError::Malformed);
            }
            let state = room_checks::check_context(group.extensions())?;
            room_checks::check_room_tree(&group.export_ratchet_tree(), &state)?;
            let added_by_inviter = matches!(
                &state.last,
                Some(OpRecord { author, op: RoomOp::Add { who, .. } })
                    if *author == inviter && *who == self.me
            );
            if !added_by_inviter {
                return Err(Refusal::StateMismatch.into());
            }
            // An Add changes no role: the inviter must still be in charge.
            if !matches!(state.role(&inviter), Some(Role::Owner | Role::Moderator)) {
                return Err(Refusal::WrongAuthor.into());
            }
            RoomGroup::new(self.provider, group, self.me)
        })
    }
}

/// A commit received, checked but not applied.
pub struct IncomingRoomCommit {
    pub committer: PublicIdentity,
    /// The epoch the commit was made in: merging it moves the group to `epoch + 1`.
    pub epoch: u64,
    /// SHA-256 of the bytes received.
    pub hash: [u8; 32],
    /// The state change, `None` for a key renewal.
    pub change: Option<OpRecord>,
    /// The commit takes this member out of the room.
    pub removes_me: bool,
    /// SHA-256 of the group context after the commit.
    pub context_hash_after: [u8; 32],
    /// A member coming back by an external commit: same state, a new leaf.
    pub external: bool,
    /// Its rank among the commits of its epoch ([`crate::room_epoch`]): the
    /// committer's, by the authority of the epoch; a return by external commit
    /// counts as a plain member.
    pub rank: Rank,
    staged: Box<StagedCommit>,
    state: Box<RoomState>,
    group_id: [u8; GROUP_ID_LEN],
}

impl fmt::Debug for IncomingRoomCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingRoomCommit")
            .field("committer", &self.committer)
            .field("epoch", &self.epoch)
            .field("change", &self.change)
            .field("removes_me", &self.removes_me)
            .field("external", &self.external)
            .field("rank", &self.rank)
            .finish_non_exhaustive()
    }
}

impl IncomingRoomCommit {
    /// `cert` is this commit's: signed by its committer, for this room, this
    /// epoch, its hash, the context and the state after it, its rank and its
    /// kind, on top of `parent` (the head of this member's chain); for a
    /// departure, with the leaver's note for this epoch, and none otherwise.
    /// Anything else is refused. The member it takes out cannot check the
    /// context.
    pub fn check_cert(&self, cert: &CommitCert, parent: &[u8; 32]) -> Result<(), MlsError> {
        let room = RoomId::private(&self.group_id);
        let leave = match &self.change {
            Some(OpRecord {
                author,
                op: RoomOp::Leave(_),
            }) => cert
                .leave
                .is_some_and(|note| note.verify(author, room, self.epoch)),
            _ => cert.leave.is_none(),
        };
        let fits = cert.verify().is_ok()
            && leave
            && cert.room == room
            && cert.names_state(&self.state)
            && cert.epoch == self.epoch
            && cert.parent == *parent
            && cert.hash == self.hash
            // Taken out, this member cannot derive the next context.
            && (self.removes_me || cert.context == self.context_hash_after)
            && cert.committer == self.committer
            && cert.rank == self.rank
            && cert.external == self.external;
        if fits {
            Ok(())
        } else {
            Err(Refusal::CertMismatch.into())
        }
    }
}

/// An own commit, sent to the other members and left pending.
#[derive(Debug)]
pub struct OwnRoomCommit {
    /// The epoch the commit was made in.
    pub epoch: u64,
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes`.
    pub hash: [u8; 32],
    /// The Welcome of the member an Add brings in.
    pub welcome: Option<Vec<u8>>,
    /// SHA-256 of the group context after the commit.
    pub context: [u8; 32],
    /// [`state_digest`] of the room state after the commit.
    pub state: [u8; 32],
    /// The leaver's note, for a departure.
    pub leave: Option<LeaveNote>,
    /// An external commit ([`RoomGroup::rejoin`]), already merged.
    pub external: bool,
    /// The committer's rank in `epoch`; `Member` for an external commit.
    pub rank: Rank,
}

impl OwnRoomCommit {
    /// The certificate of this commit, signed by `me`, on top of `parent` (the
    /// head of the chain).
    pub fn certify(&self, me: &Identity, room: RoomId, parent: [u8; 32]) -> CommitCert {
        CommitCert::sign(
            me,
            CertFields {
                room,
                epoch: self.epoch,
                parent,
                hash: self.hash,
                context: self.context,
                state: self.state,
                rank: self.rank,
                external: self.external,
                leave: self.leave,
            },
        )
    }
}

/// A member's request to leave: the Remove proposal of its own leaf, for the
/// others to commit, and its signed note for the cert of that commit. Both go
/// together to whoever commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaveRequest {
    pub proposal: Vec<u8>,
    pub note: LeaveNote,
}

/// What a received message turned out to be.
pub enum RoomOpened {
    Application {
        sender: PublicIdentity,
        payload: Zeroizing<Vec<u8>>,
    },
    /// Boxed: a commit holds the state after it.
    Commit(Box<IncomingRoomCommit>),
    /// A member asks to leave; any member may commit it ([`RoomGroup::commit_leave`]).
    Leave { who: PublicIdentity },
}

impl fmt::Debug for RoomOpened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RoomOpened::Application { sender, .. } => f
                .debug_struct("Application")
                .field("sender", sender)
                .finish_non_exhaustive(),
            RoomOpened::Commit(c) => f.debug_tuple("Commit").field(c).finish(),
            RoomOpened::Leave { who } => f.debug_struct("Leave").field("who", who).finish(),
        }
    }
}

/// What a frame of a room carries, as its clear header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Application,
    Departure,
    Commit,
}

/// The kind of `bytes`, read without opening them: opening uses up a key, so
/// what arrives where it has no place must not be opened. The kind is
/// authenticated: opened, bytes that lie about it are refused and use nothing.
pub fn frame_kind(bytes: &[u8]) -> Option<FrameKind> {
    let message: ProtocolMessage = match MlsMessageIn::tls_deserialize_exact(bytes).ok()?.extract()
    {
        MlsMessageBodyIn::PrivateMessage(message) => message.into(),
        MlsMessageBodyIn::PublicMessage(message) => message.into(),
        _ => return None,
    };
    Some(match message.content_type() {
        ContentType::Application => FrameKind::Application,
        ContentType::Proposal => FrameKind::Departure,
        ContentType::Commit => FrameKind::Commit,
    })
}

/// The MLS group of a private room.
pub struct RoomGroup {
    provider: Provider,
    group: MlsGroup,
    group_id: [u8; GROUP_ID_LEN],
    me: PublicIdentity,
    room: RoomId,
    state: RoomState,
    cards: Vec<(PublicIdentity, MemberCard)>,
    last_commit_hash: Option<[u8; 32]>,
    own_pending: Option<[u8; 32]>,
    /// Departures opened and stored, by hash of the proposal's bytes.
    opened_leaves: Vec<([u8; 32], PublicIdentity)>,
    broken: bool,
    #[cfg(feature = "test-hooks")]
    panic_next: bool,
    #[cfg(feature = "test-hooks")]
    fail_stage: bool,
}

impl fmt::Debug for RoomGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomGroup")
            .field("epoch", &self.group.epoch().as_u64())
            .finish_non_exhaustive()
    }
}

impl RoomGroup {
    /// Reads the state from the context and, while a member, the cards from the
    /// tree, both checked. Refuses a group id that is not 32 bytes.
    fn new(provider: Provider, group: MlsGroup, me: PublicIdentity) -> Result<RoomGroup, MlsError> {
        let group_id: [u8; GROUP_ID_LEN] = group
            .group_id()
            .as_slice()
            .try_into()
            .map_err(|_| MlsError::Malformed)?;
        let state = room_checks::check_context(group.extensions())?;
        // The commit that took us out is merged without its path being opened:
        // its keys are not checked then, and must not be here either.
        let cards = if group.is_active() {
            room_checks::check_room_tree(&group.export_ratchet_tree(), &state)?
        } else {
            Vec::new()
        };
        Ok(RoomGroup {
            room: RoomId::private(&group_id),
            group_id,
            provider,
            group,
            me,
            state,
            cards,
            last_commit_hash: None,
            own_pending: None,
            opened_leaves: Vec::new(),
            broken: false,
            #[cfg(feature = "test-hooks")]
            panic_next: false,
            #[cfg(feature = "test-hooks")]
            fail_stage: false,
        })
    }

    /// A new room named `name`, created by `me` at `at`, alone in it.
    pub fn create(
        me: &Identity,
        card: MemberCard,
        name: RoomName,
        at: Timestamp,
    ) -> Result<RoomGroup, MlsError> {
        let state = RoomState::create(name, me.public(), at);
        let context = room_checks::admitted_context(&state)?;
        RoomGroup::create_with(me, card, context, capabilities(), None)
    }

    /// A new listed private room (ADR 0017): as [`RoomGroup::create`], its
    /// state carrying from the start the identifier of its listing.
    pub fn create_listed(
        me: &Identity,
        card: MemberCard,
        name: RoomName,
        at: Timestamp,
        listed: ListingId,
    ) -> Result<RoomGroup, MlsError> {
        let mut state = RoomState::create(name, me.public(), at);
        state.settings.listed = Some(listed);
        let context = room_checks::admitted_context(&state)?;
        RoomGroup::create_with(me, card, context, capabilities(), None)
    }

    /// A room with the group id of another, as a forger would make it: the
    /// same [`RoomId`], none of its members or chain.
    #[cfg(feature = "test-hooks")]
    pub fn create_with_group_id(
        me: &Identity,
        card: MemberCard,
        name: RoomName,
        at: Timestamp,
        group_id: [u8; GROUP_ID_LEN],
    ) -> Result<RoomGroup, MlsError> {
        let state = RoomState::create(name, me.public(), at);
        let context = room_checks::admitted_context(&state)?;
        RoomGroup::create_with(me, card, context, capabilities(), Some(group_id))
    }

    /// A room as a build before version 3 created it: its context does not
    /// require the binding, and its creator's leaf does not support it.
    #[cfg(feature = "test-hooks")]
    pub fn create_before_version_3(
        me: &Identity,
        card: MemberCard,
        name: RoomName,
        at: Timestamp,
    ) -> Result<RoomGroup, MlsError> {
        let state = RoomState::create(name, me.public(), at);
        let context = room_checks::legacy_context(&state)?;
        let capabilities = Capabilities::builder()
            .ciphersuites(vec![CIPHERSUITE])
            .credentials(vec![CredentialType::Basic])
            .extensions(vec![
                ExtensionType::Unknown(crate::card::STATE_EXTENSION),
                ExtensionType::Unknown(crate::card::CARD_EXTENSION),
            ])
            .build();
        RoomGroup::create_with(me, card, context, capabilities, None)
    }

    fn create_with(
        me: &Identity,
        card: MemberCard,
        context: Extensions<GroupContext>,
        capabilities: Capabilities,
        group_id: Option<[u8; GROUP_ID_LEN]>,
    ) -> Result<RoomGroup, MlsError> {
        guard(|| {
            let provider = Provider::new().map_err(|_| MlsError::Internal)?;
            let group_id = match group_id {
                Some(id) => id,
                None => provider
                    .rand()
                    .random_array::<GROUP_ID_LEN>()
                    .map_err(|_| MlsError::Internal)?,
            };
            let signer = IdentitySigner::new(me);
            let group = MlsGroup::builder()
                .with_group_id(GroupId::from_slice(&group_id))
                .ciphersuite(CIPHERSUITE)
                .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
                .padding_size(PADDING_SIZE)
                .max_past_epochs(MAX_PAST_EPOCHS)
                .use_ratchet_tree_extension(true)
                .sender_ratchet_configuration(sender_ratchet())
                .with_group_context_extensions(context)
                .with_capabilities(capabilities)
                .with_leaf_node_extensions(leaf_extensions(&card)?)
                .map_err(openmls)?
                .build(&provider, &signer, credential(&me.public()))
                .map_err(openmls)?;
            RoomGroup::new(provider, group, me.public())
        })
    }

    /// A fresh KeyPackage of `me` carrying `card`, for `room` only, as TLS
    /// bytes for whoever adds `me`.
    pub fn start_join(
        me: &Identity,
        card: MemberCard,
        room: RoomId,
    ) -> Result<(PendingRoomJoin, Vec<u8>), MlsError> {
        guard(|| {
            let provider = Provider::new().map_err(|_| MlsError::Internal)?;
            let bundle = KeyPackage::builder()
                .key_package_lifetime(lifetime())
                .key_package_extensions(key_package_extensions(room)?)
                .leaf_node_capabilities(capabilities())
                .leaf_node_extensions(leaf_extensions(&card)?)
                .build(
                    CIPHERSUITE,
                    &provider,
                    &IdentitySigner::new(me),
                    credential(&me.public()),
                )
                .map_err(openmls)?;
            let bytes = encode(bundle.key_package())?;
            let mut hasher = Sha256::new();
            hasher.update(JOIN_DOMAIN);
            hasher.update(&bytes);
            let key = hasher.finalize().into();
            Ok((
                PendingRoomJoin {
                    provider,
                    me: me.public(),
                    key,
                },
                bytes,
            ))
        })
    }

    /// Runs `f` under the panic guard. A panic leaves the group broken: this
    /// call returns `Internal`, every later one `Broken`.
    fn run<T>(
        &mut self,
        f: impl FnOnce(&mut RoomGroup) -> Result<T, MlsError>,
    ) -> Result<T, MlsError> {
        if self.broken {
            return Err(MlsError::Broken);
        }
        #[cfg(feature = "test-hooks")]
        let forced = std::mem::take(&mut self.panic_next);
        let mut returned = false;
        let result = guard(|| {
            #[cfg(feature = "test-hooks")]
            #[allow(clippy::panic)]
            if forced {
                panic!("panic forced by a test hook");
            }
            let result = f(self);
            returned = true;
            result
        });
        if !returned {
            self.broken = true;
        }
        result
    }

    fn leaf_of(&self, who: &PublicIdentity) -> Option<LeafNodeIndex> {
        let key = who.to_bytes();
        self.group
            .members()
            .find(|m| m.signature_key == key)
            .map(|m| m.index)
    }

    /// Stages a commit of `proposals` (the state change, if any, and the Add
    /// or Remove it needs); stored proposals are left out except the one
    /// `stored` names. The commit stays pending.
    fn stage(
        &mut self,
        me: &Identity,
        build: impl FnOnce(CommitBuilder<'_, Initial>) -> Result<CommitBuilder<'_, Initial>, MlsError>,
        stored: Option<openmls::ciphersuite::hash_ref::ProposalRef>,
        renewal: Option<LeafNodeParameters>,
    ) -> Result<OwnRoomCommit, MlsError> {
        // A second commit of an epoch, sent after the first, would split the room.
        if self.own_pending.is_some() {
            return Err(MlsError::PendingCommit);
        }
        let signer = signer(me, &self.me)?;
        let epoch = self.group.epoch().as_u64();
        let mut builder = self
            .group
            .commit_builder()
            .consume_proposal_store(stored.is_some());
        if let Some(params) = renewal {
            builder = builder.force_self_update(true).leaf_node_parameters(params);
        }
        let bundle = build(builder)?
            .load_psks(self.provider.storage())
            .map_err(openmls)?
            .build(self.provider.rand(), self.provider.crypto(), &signer, |p| {
                p.proposal_or_ref_type() == ProposalOrRefType::Proposal
                    || stored.as_ref() == Some(p.proposal_reference_ref())
            })
            .map_err(openmls)?
            .stage_commit(&self.provider)
            .map_err(openmls)?;
        let finish = |g: &mut RoomGroup| -> Result<OwnRoomCommit, MlsError> {
            #[cfg(feature = "test-hooks")]
            if std::mem::take(&mut g.fail_stage) {
                return Err(MlsError::NoPendingCommit);
            }
            let bytes = encode(bundle.commit())?;
            let welcome = bundle.to_welcome_msg().map(|w| encode(&w)).transpose()?;
            let hash = sha256(&bytes);
            let staged = g.group.pending_commit().ok_or(MlsError::NoPendingCommit)?;
            let context = context_hash_of(staged.group_context());
            let state = state_digest(
                PROTOCOL_VERSION,
                &room_checks::check_context(staged.group_context().extensions())?,
            );
            Ok(OwnRoomCommit {
                epoch,
                bytes,
                hash,
                welcome,
                context,
                state,
                leave: None,
                external: false,
                rank: g.state.authority().rank(&g.me),
            })
        };
        match finish(self) {
            Ok(own) => {
                self.own_pending = Some(own.hash);
                Ok(own)
            }
            // The group holds the commit now: kept without its hash, it would
            // leave the room unreadable at the next start.
            Err(e) => {
                self.group
                    .clear_pending_commit(self.provider.storage())
                    .map_err(openmls)?;
                Err(e)
            }
        }
    }

    /// Commits `op` by `me`, refused here if the rules refuse it. An Add takes
    /// the newcomer's KeyPackage, checked like any received one; no other
    /// change takes one. A departure goes through [`Self::propose_leave`].
    pub fn commit_op(
        &mut self,
        me: &Identity,
        op: RoomOp,
        key_package: Option<&[u8]>,
    ) -> Result<OwnRoomCommit, MlsError> {
        self.run(|g| {
            signer(me, &g.me)?;
            if matches!(op, RoomOp::Leave(_)) {
                return Err(Refusal::Unsupported(ProposalKind::Remove).into());
            }
            let next = g.state.apply(me.public(), &op).map_err(Refusal::Op)?;
            let extensions = room_checks::next_context(g.group.extensions(), &next)?;
            let mut add = None;
            let mut remove = None;
            match (&op, key_package) {
                (RoomOp::Add { who, .. }, Some(bytes)) => {
                    let (key_package, owner) = read_key_package(&g.provider, bytes)?;
                    if owner != *who {
                        return Err(Refusal::UnexpectedMember.into());
                    }
                    check_binding_in(&key_package, g.room, &g.state)?;
                    leaf_card(key_package.leaf_node())?;
                    room_checks::check_not_in_table(who, &g.state)?;
                    room_checks::check_not_in_tree(
                        who,
                        &TreeView::from_tree(&g.group.export_ratchet_tree())?,
                    )?;
                    add = Some(key_package);
                }
                (RoomOp::Add { .. }, None) | (_, Some(_)) => {
                    return Err(Refusal::WrongProposals.into());
                }
                (RoomOp::Kick(who) | RoomOp::Ban { who, .. }, None)
                    if g.state.role(who).is_some() =>
                {
                    // MLS forbids a committer to remove itself: that is a departure.
                    if *who == g.me {
                        return Err(Refusal::Unsupported(ProposalKind::Remove).into());
                    }
                    remove = Some(g.leaf_of(who).ok_or(Refusal::MembersMismatch)?);
                }
                _ => {}
            }
            g.stage(
                me,
                |b| {
                    let b = b
                        .propose_adds(add)
                        .propose_removals(remove)
                        .propose_group_context_extensions(extensions)
                        .map_err(openmls)?;
                    Ok(b)
                },
                None,
                None,
            )
        })
    }

    /// Renews the own leaf, with a new card if `card` is given. No state change.
    pub fn renew(
        &mut self,
        me: &Identity,
        card: Option<MemberCard>,
    ) -> Result<OwnRoomCommit, MlsError> {
        self.run(|g| {
            let params = match card {
                Some(card) => LeafNodeParameters::builder()
                    .with_capabilities(capabilities())
                    .with_extensions(leaf_extensions(&card)?)
                    .build(),
                None => LeafNodeParameters::default(),
            };
            g.stage(me, |b| Ok(b), None, Some(params))
        })
    }

    /// A proposal to remove the own leaf, for the others to commit. Refused if
    /// the rules refuse the departure (an owner must hand the room over first).
    pub fn propose_leave(&mut self, me: &Identity) -> Result<LeaveRequest, MlsError> {
        self.run(|g| {
            let signer = signer(me, &g.me)?;
            g.state
                .apply(g.me, &RoomOp::Leave(g.me))
                .map_err(Refusal::Op)?;
            let message = g.group.leave_group(&g.provider, &signer).map_err(openmls)?;
            Ok(LeaveRequest {
                proposal: encode(&message)?,
                note: LeaveNote::sign(me, g.room(), g.group.epoch().as_u64()),
            })
        })
    }

    /// Commits the departure `request` asks: its proposal checked and stored
    /// first if this group has not opened it yet, its note signed by the
    /// leaver for this epoch, then committed alone.
    pub fn commit_leave(
        &mut self,
        me: &Identity,
        request: &LeaveRequest,
    ) -> Result<OwnRoomCommit, MlsError> {
        self.run(|g| {
            signer(me, &g.me)?;
            let proposal = request.proposal.as_slice();
            let hash = sha256(proposal);
            let leaver = match g.opened_leaves.iter().find(|(h, _)| *h == hash) {
                Some((_, who)) => *who,
                None => match g.open_inner(proposal)? {
                    RoomOpened::Leave { who } => who,
                    _ => return Err(Refusal::WrongProposals.into()),
                },
            };
            let leaf = g.leaf_of(&leaver).ok_or(Refusal::MembersMismatch)?;
            let stored = g
                .group
                .pending_proposals()
                .find(|p| {
                    p.sender() == &Sender::Member(leaf)
                        && matches!(p.proposal(), Proposal::Remove(r) if r.removed() == leaf)
                })
                .map(|p| p.proposal_reference_ref().clone())
                .ok_or(Refusal::WrongProposals)?;
            if !request
                .note
                .verify(&leaver, g.room(), g.group.epoch().as_u64())
            {
                return Err(Refusal::CertMismatch.into());
            }
            let next = g
                .state
                .apply(leaver, &RoomOp::Leave(leaver))
                .map_err(Refusal::Op)?;
            let extensions = room_checks::next_context(g.group.extensions(), &next)?;
            let mut own = g.stage(
                me,
                |b| {
                    b.propose_group_context_extensions(extensions)
                        .map_err(openmls)
                },
                Some(stored),
                None,
            )?;
            own.leave = Some(request.note);
            Ok(own)
        })
    }

    /// An application message carrying `payload`.
    pub fn seal(&mut self, me: &Identity, payload: &[u8]) -> Result<Vec<u8>, MlsError> {
        self.run(|g| {
            let signer = signer(me, &g.me)?;
            let message = g
                .group
                .create_message(&g.provider, &signer, payload)
                .map_err(openmls)?;
            encode(&message)
        })
    }

    /// An application message of this member, signed by `other`: a fake whose
    /// signature fails where it is opened.
    #[cfg(feature = "test-hooks")]
    pub fn seal_signed_by(
        &mut self,
        other: &Identity,
        payload: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        self.run(|g| {
            let signer = IdentitySigner::new(other);
            let message = g
                .group
                .create_message(&g.provider, &signer, payload)
                .map_err(openmls)?;
            encode(&message)
        })
    }

    /// Opens a message of a member. Commits are checked, not applied. A
    /// standalone proposal is accepted only as a departure of its sender, and
    /// stored then. A handshake message of another epoch is refused before any
    /// decryption, so a late copy leaves no trace.
    pub fn open(&mut self, bytes: &[u8]) -> Result<RoomOpened, MlsError> {
        self.run(|g| g.open_inner(bytes))
    }

    fn open_inner(&mut self, bytes: &[u8]) -> Result<RoomOpened, MlsError> {
        let message = match MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|_| MlsError::Malformed)?
            .extract()
        {
            MlsMessageBodyIn::PrivateMessage(message) => ProtocolMessage::from(message),
            // The one public message of a room: the external commit of a
            // member coming back, checked like any commit.
            MlsMessageBodyIn::PublicMessage(message)
                if *message.sender() == Sender::NewMemberCommit
                    && message.content_type() == ContentType::Commit =>
            {
                ProtocolMessage::from(message)
            }
            _ => return Err(MlsError::Malformed),
        };
        let epoch = self.group.epoch();
        if message.epoch() > epoch {
            return Err(MlsError::EarlyEpoch);
        }
        if message.is_handshake_message() && message.epoch() != epoch {
            return Err(MlsError::WrongEpoch);
        }
        // The lifetime of a KeyPackage is checked once, by whoever adds its
        // owner: checked again by each member's clock, an Add opened late
        // (catch-up, a clock ahead) would be refused by some and kept by
        // others, and the room would split.
        let processed = self
            .group
            .process_message_with_lifetime_policy(
                &self.provider,
                message,
                LeafNodeLifetimePolicy::Skip,
            )
            .map_err(|e| match e {
                // OpenMLS keeps the key (it is used up only once verified): told
                // apart, so that only its maker's link is cut.
                ProcessMessageError::ValidationError(ValidationError::InvalidSignature) => {
                    Refusal::BadSignature.into()
                }
                e => openmls(e),
            })?;
        let sender = processed.sender().clone();
        #[allow(unreachable_patterns)]
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                let payload = Zeroizing::new(application.into_bytes());
                let from = checks::sender_identity(&self.group, &sender)?;
                Ok(RoomOpened::Application {
                    sender: from,
                    payload,
                })
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                let who = room_checks::check_leave_proposal(&self.group, &proposal, &self.state)?;
                if self.opened_leaves.len() >= MAX_OPENED_LEAVES {
                    return Err(Refusal::WrongProposals.into());
                }
                // A departure sent again is not stored again: the first is enough.
                if !self.opened_leaves.iter().any(|(_, w)| *w == who) {
                    self.group
                        .store_pending_proposal(self.provider.storage(), *proposal)
                        .map_err(openmls)?;
                }
                self.opened_leaves.push((sha256(bytes), who));
                Ok(RoomOpened::Leave { who })
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(Refusal::ExternalSender.into())
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let CheckedCommit {
                    committer,
                    change,
                    removes_me,
                    state,
                    external,
                } = room_checks::check_room_commit(
                    &self.group,
                    self.provider.crypto(),
                    &staged,
                    &sender,
                    &self.state,
                    self.me,
                )?;
                Ok(RoomOpened::Commit(Box::new(IncomingRoomCommit {
                    committer,
                    epoch: epoch.as_u64(),
                    hash: sha256(bytes),
                    change,
                    removes_me,
                    context_hash_after: context_hash_of(staged.group_context()),
                    external,
                    rank: if external {
                        Rank::Member
                    } else {
                        self.state.authority().rank(&committer)
                    },
                    staged,
                    state: Box::new(state),
                    group_id: self.group_id,
                })))
            }
            // A content kind behind an OpenMLS feature, or added later.
            _ => Err(Refusal::Unsupported(ProposalKind::Unknown).into()),
        }
    }

    /// After a merge: the stored proposals are gone, the state and cards are new.
    fn after_merge(&mut self, hash: [u8; 32], state: RoomState) -> Result<(), MlsError> {
        self.own_pending = None;
        self.last_commit_hash = Some(hash);
        self.opened_leaves.clear();
        self.cards = if self.group.is_active() {
            room_checks::check_room_tree(&self.group.export_ratchet_tree(), &state)?
        } else {
            Vec::new()
        };
        self.state = state;
        Ok(())
    }

    /// Applies the own pending commit.
    pub fn merge_own(&mut self) -> Result<(), MlsError> {
        self.run(|g| {
            let hash = g.own_pending.ok_or(MlsError::NoPendingCommit)?;
            if g.group.pending_commit().is_none() {
                return Err(MlsError::NoPendingCommit);
            }
            g.group.merge_pending_commit(&g.provider).map_err(openmls)?;
            let state = room_checks::check_context(g.group.extensions())?;
            g.after_merge(hash, state)
        })
    }

    /// Applies a commit opened by this group in its current epoch; an own
    /// pending commit is dropped.
    pub fn merge_incoming(&mut self, commit: IncomingRoomCommit) -> Result<(), MlsError> {
        self.run(|g| {
            if commit.group_id != g.group_id || commit.epoch != g.group.epoch().as_u64() {
                return Err(MlsError::WrongEpoch);
            }
            g.group
                .merge_staged_commit(&g.provider, *commit.staged)
                .map_err(openmls)?;
            g.after_merge(commit.hash, *commit.state)
        })
    }

    /// Drops the own pending commit, if any.
    pub fn clear_own(&mut self) -> Result<(), MlsError> {
        self.run(|g| {
            g.group
                .clear_pending_commit(g.provider.storage())
                .map_err(openmls)?;
            g.own_pending = None;
            Ok(())
        })
    }

    /// A signed group info of the current epoch, with the ratchet tree, for a
    /// member to come back by ([`Self::rejoin`]). It holds every card: it
    /// goes only to members, over a room link.
    pub fn group_info(&self, me: &Identity) -> Result<Vec<u8>, MlsError> {
        if self.broken {
            return Err(MlsError::Broken);
        }
        guard(|| {
            let signer = signer(me, &self.me)?;
            let info = self
                .group
                .export_group_info(self.provider.crypto(), &signer, true)
                .map_err(openmls)?;
            encode(&info)
        })
    }

    /// Comes back into the room by an external commit that replaces the own
    /// leaf, from the group info `info` of a member on the `winner` branch,
    /// at its head. Before anything is built: the head cert is signed and
    /// names this room, the epoch and the context of `info`; the context is
    /// admitted, its state is the one the branch was replayed to, and `me` is
    /// a member of it. The resulting
    /// group then passes the checks of a Welcome (tree against state). The
    /// group is active at once, the commit already merged: if another commit
    /// of the same epoch wins elsewhere, [`crate::branch::compare`] says so
    /// and this member comes back again.
    pub fn rejoin(
        me: &Identity,
        card: MemberCard,
        info: &[u8],
        winner: &Winner,
    ) -> Result<(RoomGroup, OwnRoomCommit), MlsError> {
        let expected = winner.head();
        guard(|| {
            let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(info)
                .map_err(|_| MlsError::Malformed)?
                .extract()
            else {
                return Err(MlsError::Malformed);
            };
            if info.ciphersuite() != CIPHERSUITE {
                return Err(MlsError::Malformed);
            }
            let provider = Provider::new().map_err(|_| MlsError::Internal)?;
            // Leaves never renewed still carry their KeyPackage's lifetime,
            // checked once by whoever added them: see `open_inner`.
            let verified = MlsGroup::external_commit_builder()
                .with_config(room_config())
                .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
                .verify_group(&provider, info)
                .map_err(openmls)?;
            let context = verified.group_context();
            let group_id: [u8; GROUP_ID_LEN] = context
                .group_id()
                .as_slice()
                .try_into()
                .map_err(|_| MlsError::Malformed)?;
            let epoch = context.epoch().as_u64();
            let fits = expected.verify().is_ok()
                && expected.room == RoomId::private(&group_id)
                && expected.epoch.checked_add(1) == Some(epoch)
                && expected.context == context_hash_of(context);
            if !fits {
                return Err(Refusal::CertMismatch.into());
            }
            let state = room_checks::check_context(context.extensions())?;
            if state != *winner.state() {
                return Err(Refusal::StateMismatch.into());
            }
            if state.role(&me.public()).is_none() {
                return Err(Refusal::UnexpectedMember.into());
            }
            let params = LeafNodeParameters::builder()
                .with_capabilities(capabilities())
                .with_extensions(leaf_extensions(&card)?)
                .build();
            let signer = IdentitySigner::new(me);
            let (group, bundle) = verified
                .build_group(&provider, credential(&me.public()))
                .map_err(openmls)?
                .leaf_node_parameters(params)
                .load_psks(provider.storage())
                .map_err(openmls)?
                .build(provider.rand(), provider.crypto(), &signer, |_| true)
                .map_err(openmls)?
                .finalize(&provider)
                .map_err(openmls)?;
            let bytes = encode(bundle.commit())?;
            let hash = sha256(&bytes);
            let mut room = RoomGroup::new(provider, group, me.public())?;
            if room.state != state || room.group_id != group_id {
                return Err(Refusal::StateMismatch.into());
            }
            room.last_commit_hash = Some(hash);
            let own = OwnRoomCommit {
                epoch,
                bytes,
                hash,
                welcome: None,
                context: room.context_hash(),
                state: state_digest(PROTOCOL_VERSION, &room.state),
                leave: None,
                external: true,
                rank: Rank::Member,
            };
            Ok((room, own))
        })
    }

    /// `RoomId::private` of the group id: also the record key.
    pub fn room(&self) -> RoomId {
        self.room
    }

    /// The member this group is that of.
    pub fn me(&self) -> PublicIdentity {
        self.me
    }

    /// Random per room.
    pub fn group_id(&self) -> [u8; GROUP_ID_LEN] {
        self.group_id
    }

    /// The state of the current epoch.
    pub fn state(&self) -> &RoomState {
        &self.state
    }

    /// Identity and card of every member, in tree order.
    pub fn cards(&self) -> Vec<(PublicIdentity, MemberCard)> {
        self.cards.clone()
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// SHA-256 of the encoded group context: the same for every member of an epoch.
    pub fn context_hash(&self) -> [u8; 32] {
        context_hash_of(self.group.public_group().group_context())
    }

    /// Hash of the last commit merged, own or received.
    pub fn last_commit_hash(&self) -> Option<[u8; 32]> {
        self.last_commit_hash
    }

    /// Hash of the own commit waiting to be merged, if any.
    pub fn pending_commit_hash(&self) -> Option<[u8; 32]> {
        self.own_pending
    }

    /// Still in the room: false once a commit removing this member is merged.
    pub fn is_member(&self) -> bool {
        self.group.is_active()
    }

    /// Whether a message can be sealed now: OpenMLS refuses while a departure
    /// waits to be committed.
    pub fn can_seal(&self) -> bool {
        self.group.is_active() && self.group.pending_proposals().next().is_none()
    }

    /// Who the departure `proposal` is of, if it was opened in this epoch: it
    /// cannot be opened a second time.
    pub fn opened_departure(&self, proposal: &[u8]) -> Option<PublicIdentity> {
        let hash = sha256(proposal);
        self.opened_leaves
            .iter()
            .find(|(h, _)| *h == hash)
            .map(|(_, who)| *who)
    }

    pub fn ciphersuite(&self) -> Ciphersuite {
        self.group.ciphersuite()
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Keys and identities of the current tree.
    pub fn tree_view(&self) -> Result<TreeView, MlsError> {
        guard(|| TreeView::from_tree(&self.group.export_ratchet_tree()))
    }

    /// Seals the group as one record of table `MlsState`, under [`Self::room`].
    /// A broken group is never saved: the last save stays the reference.
    pub fn save(&self, txn: &mut StoreTxn<'_>) -> Result<(), MlsError> {
        if self.broken {
            return Err(MlsError::Broken);
        }
        let record = guard(|| {
            let storage = snapshot(&self.provider)?;
            let leaves: Vec<([u8; 32], [u8; 32])> = self
                .opened_leaves
                .iter()
                .map(|(hash, who)| (*hash, who.to_bytes()))
                .collect();
            let record: Record<'_> = (
                RECORD_VERSION,
                self.me.to_bytes(),
                &self.group_id,
                self.last_commit_hash,
                self.own_pending,
                leaves,
                &storage,
            );
            let overhead = 1 + 32 + 1 + GROUP_ID_LEN + 2 * 33 + 10 + 64 * (MAX_OPENED_LEAVES + 1);
            encode_with_snapshot(storage.len() + overhead, |out| {
                postcard::to_slice(&record, out).map(|used| used.len())
            })
        })?;
        txn.put(Table::MlsState, &self.room.0, &record)?;
        Ok(())
    }

    /// The group saved under `key`, if any.
    pub fn load(store: &EncryptedStore, key: &[u8; 32]) -> Result<Option<RoomGroup>, MlsError> {
        let Some(bytes) = store.get(Table::MlsState, key)? else {
            return Ok(None);
        };
        guard(|| {
            let (record, rest): (Record<'_>, &[u8]) =
                postcard::take_from_bytes(&bytes).map_err(|_| MlsError::Damaged)?;
            let (version, me, group_id, last_commit_hash, own_pending, leaves, storage) = record;
            if !rest.is_empty() || version != RECORD_VERSION || leaves.len() > MAX_OPENED_LEAVES {
                return Err(MlsError::Damaged);
            }
            let group_id_array: [u8; GROUP_ID_LEN] =
                group_id.try_into().map_err(|_| MlsError::Damaged)?;
            if RoomId::private(&group_id_array).0 != *key {
                return Err(MlsError::Damaged);
            }
            let me = PublicIdentity::from_bytes(&me).map_err(|_| MlsError::Damaged)?;
            let provider = restore(storage)?;
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
                .map_err(|_| MlsError::Damaged)?
                .ok_or(MlsError::Damaged)?;
            // Saved before the settings changed: those of today.
            if *group.configuration() != room_config() {
                group
                    .set_configuration(provider.storage(), &room_config())
                    .map_err(|_| MlsError::Internal)?;
            }
            if own_pending.is_some() != group.pending_commit().is_some() {
                return Err(MlsError::Damaged);
            }
            let mut room = RoomGroup::new(provider, group, me).map_err(|_| MlsError::Damaged)?;
            room.last_commit_hash = last_commit_hash;
            room.own_pending = own_pending;
            room.opened_leaves = leaves
                .into_iter()
                .map(|(hash, who)| PublicIdentity::from_bytes(&who).map(|who| (hash, who)))
                .collect::<Result<_, _>>()
                .map_err(|_| MlsError::Damaged)?;
            Ok(Some(room))
        })
    }
}

#[cfg(feature = "test-hooks")]
impl RoomGroup {
    /// Makes the next guarded call panic.
    pub fn panic_on_next_call(&mut self) {
        self.panic_next = true;
    }

    /// Makes the next commit fail once the group holds it.
    pub fn fail_after_next_stage(&mut self) {
        self.fail_stage = true;
    }

    /// Whether the OpenMLS group holds a pending commit.
    pub fn has_pending(&self) -> bool {
        self.group.pending_commit().is_some()
    }

    /// The provider and the OpenMLS group, to forge what an honest member never sends.
    pub fn raw_parts(&mut self) -> (&Provider, &mut MlsGroup) {
        (&self.provider, &mut self.group)
    }

    /// An Add whose commit also changes the committer's own card, which an
    /// honest member never does in one commit.
    pub fn add_showing(
        &mut self,
        me: &Identity,
        op: RoomOp,
        key_package: &[u8],
        card: &MemberCard,
    ) -> Result<OwnRoomCommit, MlsError> {
        let next = self.state.apply(me.public(), &op).map_err(Refusal::Op)?;
        let extensions = room_checks::next_context(self.group.extensions(), &next)?;
        let (key_package, _) = read_key_package(&self.provider, key_package)?;
        let params = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .with_extensions(leaf_extensions(card)?)
            .build();
        self.stage(
            me,
            |b| {
                b.propose_adds(Some(key_package))
                    .propose_group_context_extensions(extensions)
                    .map_err(openmls)
            },
            None,
            Some(params),
        )
    }

    /// Reads the state and cards again after a change made through [`Self::raw_parts`].
    pub fn resync_for_tests(&mut self) {
        if let Ok(state) = room_checks::check_context(self.group.extensions()) {
            self.cards =
                room_checks::tree_cards(&self.group.export_ratchet_tree()).unwrap_or_default();
            self.state = state;
        }
    }
}
