//! Two-member conversation groups: X-Wing, pure ciphertext, 1 024-byte padding,
//! one past epoch kept. Everything received goes through [`crate::checks`]
//! before OpenMLS acts on it, and every call runs under the panic guard: after a
//! panic the group is broken and refuses everything (it is then recreated).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::RoomId;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreTxn};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::checks::{self, DmPair, Refusal, TreeView};
use crate::{
    CIPHERSUITE, IdentitySigner, MlsError, Provider, credential, guard, restore, snapshot,
};

/// Application and handshake contents are padded to a multiple of this size.
pub const PADDING_SIZE: usize = 1024;
/// Secrets of the previous epoch are kept for messages sent before a commit.
pub const MAX_PAST_EPOCHS: usize = 1;

pub(crate) const GROUP_ID_LEN: usize = 32;
const RECORD_VERSION: u8 = 1;

/// Saved form: version, own identity, peer, group id, last commit hash,
/// pending own commit hash, provider snapshot.
type Record<'a> = (
    u8,
    [u8; 32],
    [u8; 32],
    &'a [u8],
    Option<[u8; 32]>,
    Option<[u8; 32]>,
    &'a [u8],
);
const DAY: u64 = 24 * 3600;
/// Clocks can differ by this much, in seconds: more than Tor accepts.
const CLOCK_MARGIN: u64 = 7 * DAY;
const KEY_PACKAGE_LIFE: u64 = 77 * DAY;
/// Upper bound of a record's encoding without its snapshot.
const RECORD_OVERHEAD: usize = 1 + 32 + 32 + 1 + GROUP_ID_LEN + 2 * 33 + 10;

pub(crate) fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(PADDING_SIZE)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .use_ratchet_tree_extension(true)
        .build()
}

pub(crate) fn openmls(e: impl fmt::Debug) -> MlsError {
    MlsError::openmls(&e)
}

/// Of a KeyPackage. By default OpenMLS starts it 1 h ago, so a clock 1 h ahead
/// of the other one was enough to be refused. It is used at once and only once:
/// its dates protect nothing here. The whole range stays under OpenMLS's limit.
pub(crate) fn lifetime() -> Lifetime {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    Lifetime::init(
        now.saturating_sub(CLOCK_MARGIN),
        now.saturating_add(KEY_PACKAGE_LIFE),
    )
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn encode(message: &impl tls_codec::Serialize) -> Result<Vec<u8>, MlsError> {
    message
        .tls_serialize_detached()
        .map_err(|_| MlsError::Internal)
}

/// `me` signs, after checking it is the identity this group was made for.
pub(crate) fn signer<'a>(
    me: &'a Identity,
    expected: &PublicIdentity,
) -> Result<IdentitySigner<'a>, MlsError> {
    if me.public() != *expected {
        return Err(Refusal::IdentityChanged.into());
    }
    Ok(IdentitySigner::new(me))
}

/// Exactly the two expected members, every node key an X-Wing key.
fn check_group(group: &MlsGroup, pair: &DmPair) -> Result<(), MlsError> {
    let identities = checks::check_tree(&TreeView::from_tree(&group.export_ratchet_tree())?)?;
    checks::check_dm_members(&identities, pair)?;
    Ok(())
}

/// Parses and checks a received KeyPackage: its signature, its lifetime, its
/// keys, and that its credential is the identity that signed it.
pub(crate) fn read_key_package(
    provider: &Provider,
    bytes: &[u8],
) -> Result<(KeyPackage, PublicIdentity), MlsError> {
    let key_package = KeyPackageIn::tls_deserialize_exact(bytes)
        .map_err(|_| MlsError::Malformed)?
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(openmls)?;
    let owner = checks::check_key_package(&key_package)?;
    Ok((key_package, owner))
}

/// Who a received KeyPackage belongs to, with the same checks as
/// [`DmGroup::create`].
pub fn key_package_owner(bytes: &[u8]) -> Result<PublicIdentity, MlsError> {
    guard(|| {
        let provider = Provider::new().map_err(|_| MlsError::Internal)?;
        read_key_package(&provider, bytes).map(|(_, owner)| owner)
    })
}

/// A KeyPackage sent, waiting for the Welcome. Its private keys stay in memory.
pub struct PendingJoin {
    provider: Provider,
    me: PublicIdentity,
}

impl fmt::Debug for PendingJoin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingJoin { .. }")
    }
}

impl PendingJoin {
    /// Joins from the Welcome of `expected_peer`. The received tree is checked
    /// (X-Wing keys, exactly `me` and `expected_peer`) before a group exists
    /// anywhere but in this call's memory.
    pub fn finish(
        self,
        me: &Identity,
        welcome: &[u8],
        expected_peer: PublicIdentity,
    ) -> Result<DmGroup, MlsError> {
        guard(move || {
            signer(me, &self.me)?;
            let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
                .map_err(|_| MlsError::Malformed)?
                .extract()
            else {
                return Err(MlsError::Malformed);
            };
            let staged =
                StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None)
                    .map_err(openmls)?;
            let inviter = staged.welcome_sender().map_err(openmls)?;
            if checks::leaf_identity(inviter)? != expected_peer {
                return Err(Refusal::UnexpectedMember.into());
            }
            let group = staged.into_group(&self.provider).map_err(openmls)?;
            if group.ciphersuite() != CIPHERSUITE {
                return Err(MlsError::Malformed);
            }
            let pair = DmPair {
                me: self.me,
                peer: expected_peer,
            };
            check_group(&group, &pair)?;
            DmGroup::new(self.provider, group, pair)
        })
    }
}

/// A commit received from the peer, checked but not applied.
pub struct IncomingCommit {
    staged: Box<StagedCommit>,
    epoch: u64,
    hash: [u8; 32],
    group_id: [u8; GROUP_ID_LEN],
    /// The conversation: a peer chooses the group id of the groups it creates.
    key: [u8; 32],
}

impl IncomingCommit {
    /// The epoch the commit was made in: merging it moves the group to `epoch + 1`.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// SHA-256 of the bytes received.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

impl fmt::Debug for IncomingCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingCommit")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// An own commit, sent to the peer and left pending.
#[derive(Debug)]
pub struct OwnCommit {
    /// The epoch the commit was made in.
    pub epoch: u64,
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes`.
    pub hash: [u8; 32],
}

/// What a received message turned out to be.
pub enum Opened {
    Application {
        sender: PublicIdentity,
        payload: Zeroizing<Vec<u8>>,
    },
    Commit(IncomingCommit),
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Opened::Application { sender, .. } => f
                .debug_struct("Application")
                .field("sender", sender)
                .finish_non_exhaustive(),
            Opened::Commit(c) => f.debug_tuple("Commit").field(c).finish(),
        }
    }
}

/// The MLS group of a conversation between two contacts.
pub struct DmGroup {
    provider: Provider,
    group: MlsGroup,
    group_id: [u8; GROUP_ID_LEN],
    pair: DmPair,
    key: [u8; 32],
    last_commit_hash: Option<[u8; 32]>,
    own_pending: Option<[u8; 32]>,
    broken: bool,
    #[cfg(feature = "test-hooks")]
    panic_next: bool,
}

impl fmt::Debug for DmGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmGroup")
            .field("peer", &self.pair.peer)
            .finish_non_exhaustive()
    }
}

impl DmGroup {
    /// Refuses a group id that is not 32 bytes (a peer chooses it in a Welcome).
    fn new(provider: Provider, group: MlsGroup, pair: DmPair) -> Result<DmGroup, MlsError> {
        let group_id = group
            .group_id()
            .as_slice()
            .try_into()
            .map_err(|_| MlsError::Malformed)?;
        Ok(DmGroup {
            group_id,
            provider,
            group,
            key: RoomId::direct(&pair.me, &pair.peer).0,
            pair,
            last_commit_hash: None,
            own_pending: None,
            broken: false,
            #[cfg(feature = "test-hooks")]
            panic_next: false,
        })
    }

    /// A fresh KeyPackage of `me`, as TLS bytes for the peer.
    pub fn start_join(me: &Identity) -> Result<(PendingJoin, Vec<u8>), MlsError> {
        guard(|| {
            let provider = Provider::new().map_err(|_| MlsError::Internal)?;
            let bundle = KeyPackage::builder()
                .key_package_lifetime(lifetime())
                .build(
                    CIPHERSUITE,
                    &provider,
                    &IdentitySigner::new(me),
                    credential(&me.public()),
                )
                .map_err(openmls)?;
            let bytes = encode(bundle.key_package())?;
            Ok((
                PendingJoin {
                    provider,
                    me: me.public(),
                },
                bytes,
            ))
        })
    }

    /// Creates the group with the owner of `peer_key_package` and returns the
    /// Welcome. The KeyPackage is checked before OpenMLS uses any of its keys.
    /// `expected_peer` is `None` in a passphrase exchange (the identity comes
    /// from the KeyPackage and the short code confirms it), `Some(contact)`
    /// when the group of a known contact is recreated.
    pub fn create(
        me: &Identity,
        peer_key_package: &[u8],
        expected_peer: Option<PublicIdentity>,
    ) -> Result<(DmGroup, Vec<u8>), MlsError> {
        guard(|| {
            let provider = Provider::new().map_err(|_| MlsError::Internal)?;
            let (key_package, peer) = read_key_package(&provider, peer_key_package)?;
            if expected_peer.is_some_and(|expected| expected != peer) {
                return Err(Refusal::UnexpectedMember.into());
            }
            if peer == me.public() {
                return Err(Refusal::DuplicateIdentity.into());
            }
            let group_id = provider
                .rand()
                .random_array::<GROUP_ID_LEN>()
                .map_err(|_| MlsError::Internal)?;
            let signer = IdentitySigner::new(me);
            let mut group = MlsGroup::builder()
                .with_group_id(GroupId::from_slice(&group_id))
                .ciphersuite(CIPHERSUITE)
                .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
                .padding_size(PADDING_SIZE)
                .max_past_epochs(MAX_PAST_EPOCHS)
                .use_ratchet_tree_extension(true)
                .build(&provider, &signer, credential(&me.public()))
                .map_err(openmls)?;
            let (_commit, welcome, _group_info) = group
                .add_members(&provider, &signer, &[key_package])
                .map_err(openmls)?;
            group.merge_pending_commit(&provider).map_err(openmls)?;
            let pair = DmPair {
                me: me.public(),
                peer,
            };
            check_group(&group, &pair)?;
            let welcome = encode(&welcome)?;
            Ok((DmGroup::new(provider, group, pair)?, welcome))
        })
    }

    /// Runs `f` under the panic guard. A panic leaves the group broken: this
    /// call returns `Internal`, every later one `Broken`.
    fn run<T>(
        &mut self,
        f: impl FnOnce(&mut DmGroup) -> Result<T, MlsError>,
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

    fn signer<'a>(&self, me: &'a Identity) -> Result<IdentitySigner<'a>, MlsError> {
        signer(me, &self.pair.me)
    }

    /// An application message carrying `payload`.
    pub fn seal(&mut self, me: &Identity, payload: &[u8]) -> Result<Vec<u8>, MlsError> {
        self.run(|g| {
            let signer = g.signer(me)?;
            let message = g
                .group
                .create_message(&g.provider, &signer, payload)
                .map_err(openmls)?;
            encode(&message)
        })
    }

    /// Opens a message of the peer. Commits are checked, not applied; a
    /// handshake message of another epoch is refused before any decryption, so
    /// a late copy leaves no trace. Standalone proposals are not part of the
    /// protocol (keys are renewed by commits) and are refused.
    pub fn open(&mut self, bytes: &[u8]) -> Result<Opened, MlsError> {
        self.run(|g| g.open_inner(bytes))
    }

    fn open_inner(&mut self, bytes: &[u8]) -> Result<Opened, MlsError> {
        let MlsMessageBodyIn::PrivateMessage(message) = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|_| MlsError::Malformed)?
            .extract()
        else {
            return Err(MlsError::Malformed);
        };
        let message = ProtocolMessage::from(message);
        let epoch = self.group.epoch();
        if message.epoch() > epoch {
            return Err(MlsError::EarlyEpoch);
        }
        if message.is_handshake_message() && message.epoch() != epoch {
            return Err(MlsError::WrongEpoch);
        }
        let processed = self
            .group
            .process_message(&self.provider, message)
            .map_err(openmls)?;
        let sender = processed.sender().clone();
        #[allow(unreachable_patterns)]
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                let payload = Zeroizing::new(application.into_bytes());
                let from = checks::sender_identity(&self.group, &sender)?;
                if from != self.pair.peer {
                    return Err(Refusal::UnexpectedMember.into());
                }
                Ok(Opened::Application {
                    sender: from,
                    payload,
                })
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                checks::check_dm_proposal(&self.group, &proposal, &self.pair)?;
                Err(Refusal::Unsupported(checks::kind_of(proposal.proposal())).into())
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(Refusal::ExternalSender.into())
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                checks::check_dm_commit(
                    &self.group,
                    self.provider.crypto(),
                    &staged,
                    &sender,
                    &self.pair,
                )?;
                Ok(Opened::Commit(IncomingCommit {
                    staged,
                    epoch: epoch.as_u64(),
                    hash: sha256(bytes),
                    group_id: self.group_id,
                    key: self.key,
                }))
            }
            // A content kind behind an OpenMLS feature, or added later.
            _ => Err(Refusal::Unsupported(checks::ProposalKind::Unknown).into()),
        }
    }

    /// Renews the own leaf; the commit stays pending until `merge_own` or `clear_own`.
    pub fn self_update(&mut self, me: &Identity) -> Result<OwnCommit, MlsError> {
        self.run(|g| {
            let signer = g.signer(me)?;
            let epoch = g.group.epoch().as_u64();
            let bundle = g
                .group
                .self_update(&g.provider, &signer, LeafNodeParameters::default())
                .map_err(openmls)?;
            let bytes = encode(bundle.commit())?;
            let hash = sha256(&bytes);
            g.own_pending = Some(hash);
            Ok(OwnCommit { epoch, bytes, hash })
        })
    }

    /// Applies the own pending commit.
    pub fn merge_own(&mut self) -> Result<(), MlsError> {
        self.run(|g| {
            let hash = g.own_pending.ok_or(MlsError::NoPendingCommit)?;
            if g.group.pending_commit().is_none() {
                return Err(MlsError::NoPendingCommit);
            }
            g.group.merge_pending_commit(&g.provider).map_err(openmls)?;
            g.own_pending = None;
            g.last_commit_hash = Some(hash);
            Ok(())
        })
    }

    /// Applies a commit of the peer opened by this group in its current epoch;
    /// an own pending commit is dropped.
    pub fn merge_incoming(&mut self, commit: IncomingCommit) -> Result<(), MlsError> {
        self.run(|g| {
            if commit.key != g.key
                || commit.group_id != g.group_id
                || commit.epoch != g.group.epoch().as_u64()
            {
                return Err(MlsError::WrongEpoch);
            }
            g.group
                .merge_staged_commit(&g.provider, *commit.staged)
                .map_err(openmls)?;
            g.own_pending = None;
            g.last_commit_hash = Some(commit.hash);
            Ok(())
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

    /// Random per group: a recreated group has another one.
    pub fn group_id(&self) -> [u8; GROUP_ID_LEN] {
        self.group_id
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Hash of the last commit merged, own or the peer's.
    pub fn last_commit_hash(&self) -> Option<[u8; 32]> {
        self.last_commit_hash
    }

    /// Hash of the own commit waiting to be merged, if any.
    pub fn pending_commit_hash(&self) -> Option<[u8; 32]> {
        self.own_pending
    }

    pub fn peer(&self) -> PublicIdentity {
        self.pair.peer
    }

    /// Record key of the group: `RoomId::direct` of the two identities.
    pub fn key(&self) -> [u8; 32] {
        self.key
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

    /// Seals the group as one record of table `MlsState`. A broken group is
    /// never saved: the last save stays the reference.
    pub fn save(&self, txn: &mut StoreTxn<'_>) -> Result<(), MlsError> {
        if self.broken {
            return Err(MlsError::Broken);
        }
        let record = guard(|| self.encode_record())?;
        txn.put(Table::MlsState, &self.key, &record)?;
        Ok(())
    }

    fn encode_record(&self) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        let storage = snapshot(&self.provider)?;
        let record: Record<'_> = (
            RECORD_VERSION,
            self.pair.me.to_bytes(),
            self.pair.peer.to_bytes(),
            &self.group_id,
            self.last_commit_hash,
            self.own_pending,
            &storage,
        );
        // Written into a buffer allocated once, so no unwiped copy is left.
        let mut out = Zeroizing::new(vec![0u8; storage.len() + RECORD_OVERHEAD]);
        let used = postcard::to_slice(&record, out.as_mut_slice())
            .map_err(|_| MlsError::Internal)?
            .len();
        out.truncate(used);
        Ok(out)
    }

    /// The group saved under `key`, if any.
    pub fn load(store: &EncryptedStore, key: &[u8; 32]) -> Result<Option<DmGroup>, MlsError> {
        let Some(bytes) = store.get(Table::MlsState, key)? else {
            return Ok(None);
        };
        guard(|| {
            let (record, rest): (Record<'_>, &[u8]) =
                postcard::take_from_bytes(&bytes).map_err(|_| MlsError::Damaged)?;
            let (version, me, peer, group_id, last_commit_hash, own_pending, storage) = record;
            if !rest.is_empty() || version != RECORD_VERSION {
                return Err(MlsError::Damaged);
            }
            let pair = DmPair {
                me: PublicIdentity::from_bytes(&me).map_err(|_| MlsError::Damaged)?,
                peer: PublicIdentity::from_bytes(&peer).map_err(|_| MlsError::Damaged)?,
            };
            if RoomId::direct(&pair.me, &pair.peer).0 != *key {
                return Err(MlsError::Damaged);
            }
            let provider = restore(storage)?;
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
                .map_err(|_| MlsError::Damaged)?
                .ok_or(MlsError::Damaged)?;
            if own_pending.is_some() != group.pending_commit().is_some() {
                return Err(MlsError::Damaged);
            }
            let mut dm = DmGroup::new(provider, group, pair).map_err(|_| MlsError::Damaged)?;
            dm.last_commit_hash = last_commit_hash;
            dm.own_pending = own_pending;
            Ok(Some(dm))
        })
    }
}

#[cfg(feature = "test-hooks")]
impl DmGroup {
    /// Makes the next guarded call panic.
    pub fn panic_on_next_call(&mut self) {
        self.panic_next = true;
    }

    /// The provider's whole storage, to compare states.
    pub fn snapshot_for_tests(&self) -> Zeroizing<Vec<u8>> {
        snapshot(&self.provider).unwrap_or_default()
    }
}
