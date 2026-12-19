//! Throwaway spike (plan 0, task 2): OpenMLS groups with the X-Wing
//! ciphersuite (X25519 + ML-KEM-768, code 0x004D) and the libcrux provider.
//!
//! The scenarios are `#[test]` functions (steps 1 to 7). `main` runs the size
//! and timing measurements of step 5 and the HPKE check of step 6, and prints
//! them; run it with `cargo run --release`.
//!
//! There is no server: every member applies commits itself. Roles (owner,
//! moderators) are application data, held in a small table, and every member
//! checks the proposals of a received commit against the room's rule before
//! merging it.

// The scenario helpers (rule, tie-break) are only used by the tests.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_libcrux_crypto::{CryptoProvider, Provider};
use openmls_traits::signatures::{Signer, SignerError};

/// X-Wing (X25519 + ML-KEM-768) | ChaCha20-Poly1305 | SHA-256 | Ed25519.
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

/// Size of an X-Wing public key: ML-KEM-768 (1184) + X25519 (32).
const XWING_PUBLIC_KEY_LEN: usize = 1216;

// ---------------------------------------------------------------------------
// Signer on top of the libcrux provider (no extra signature crate needed).
// ---------------------------------------------------------------------------

/// Ed25519 signer that delegates to `openmls_libcrux_crypto`, so the spike
/// does not need `openmls_basic_credential` (which pulls ed25519-dalek, p256,
/// p384 and ml-dsa from RustCrypto).
struct Ed25519Signer {
    crypto: CryptoProvider,
    private: Vec<u8>,
    public: Vec<u8>,
}

impl Ed25519Signer {
    fn generate() -> Self {
        let crypto = CryptoProvider::new().expect("seed the libcrux DRBG");
        let (private, public) = crypto
            .signature_key_gen(SignatureScheme::ED25519)
            .expect("generate an Ed25519 key pair");
        Self {
            crypto,
            private,
            public,
        }
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.crypto
            .sign(SignatureScheme::ED25519, payload, &self.private)
            .map_err(SignerError::CryptoError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

// ---------------------------------------------------------------------------
// Wire helpers: every message goes through bytes, as it would over Tor.
// ---------------------------------------------------------------------------

fn to_wire(message: &MlsMessageOut) -> Vec<u8> {
    message
        .tls_serialize_detached()
        .expect("serialize an MLS message")
}

fn from_wire(bytes: &[u8]) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(bytes).expect("parse an MLS message")
}

fn protocol_message(bytes: &[u8]) -> ProtocolMessage {
    from_wire(bytes)
        .try_into_protocol_message()
        .expect("a protocol message")
}

fn welcome_from_wire(bytes: &[u8]) -> Welcome {
    match from_wire(bytes).extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => panic!("expected a Welcome"),
    }
}

fn identity_of(credential: &Credential) -> Vec<u8> {
    BasicCredential::try_from(credential.clone())
        .expect("a basic credential")
        .identity()
        .to_vec()
}

fn name(identity: &[u8]) -> String {
    String::from_utf8_lossy(identity).into_owned()
}

// ---------------------------------------------------------------------------
// A member: its own provider (crypto + in-memory storage), keys and group.
// ---------------------------------------------------------------------------

struct Client {
    name: String,
    provider: Provider,
    signer: Ed25519Signer,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl Client {
    fn new(name: &str) -> Self {
        let provider = Provider::new().expect("libcrux provider");
        let signer = Ed25519Signer::generate();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.public.clone().into(),
        };
        Self {
            name: name.to_owned(),
            provider,
            signer,
            credential,
            group: None,
        }
    }

    fn identity(&self) -> Vec<u8> {
        self.name.as_bytes().to_vec()
    }

    /// A fresh KeyPackage; its private part stays in this client's storage.
    fn key_package(&self) -> KeyPackage {
        KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .expect("build a KeyPackage")
            .key_package()
            .clone()
    }

    fn create_group(&mut self) {
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build(&self.provider, &self.signer, self.credential.clone())
            .expect("create the group");
        self.group = Some(group);
    }

    fn join(&mut self, welcome: &[u8]) {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(
            &self.provider,
            &config,
            welcome_from_wire(welcome),
            None,
        )
        .expect("stage the Welcome")
        .into_group(&self.provider)
        .expect("join from the Welcome");
        self.group = Some(group);
    }

    fn group(&self) -> &MlsGroup {
        self.group.as_ref().expect("member of a group")
    }

    fn epoch(&self) -> u64 {
        self.group().epoch().as_u64()
    }

    fn leaf(&self) -> LeafNodeIndex {
        self.group().own_leaf_index()
    }

    /// Adds members in one commit, merges it, returns (commit, welcome).
    fn add_and_merge(&mut self, key_packages: &[KeyPackage]) -> (Vec<u8>, Vec<u8>) {
        let (commit, welcome) = self.add(key_packages);
        self.merge_own();
        (commit, welcome)
    }

    /// Adds members in one commit, left pending; returns (commit, welcome).
    fn add(&mut self, key_packages: &[KeyPackage]) -> (Vec<u8>, Vec<u8>) {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let (commit, welcome, _) = group
            .as_mut()
            .expect("member of a group")
            .add_members(provider, signer, key_packages)
            .expect("add members");
        (to_wire(&commit), to_wire(&welcome))
    }

    /// Removes members in one commit (inline Remove proposals), left pending.
    fn remove(&mut self, leaves: &[LeafNodeIndex]) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let (commit, _, _) = group
            .as_mut()
            .expect("member of a group")
            .remove_members(provider, signer, leaves)
            .expect("remove members");
        to_wire(&commit)
    }

    /// Renews the own leaf keys (commit with a path, no proposal), left pending.
    fn self_update(&mut self) -> Vec<u8> {
        self.self_update_with(LeafNodeParameters::default())
    }

    /// Same, with explicit leaf parameters (for instance another credential).
    fn self_update_with(&mut self, parameters: LeafNodeParameters) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let bundle = group
            .as_mut()
            .expect("member of a group")
            .self_update(provider, signer, parameters)
            .expect("self update");
        to_wire(bundle.commit())
    }

    /// Sends a standalone Update proposal with explicit leaf parameters.
    fn propose_update_with(&mut self, parameters: LeafNodeParameters) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let (proposal, _) = group
            .as_mut()
            .expect("member of a group")
            .propose_self_update(provider, signer, parameters)
            .expect("propose an update");
        to_wire(&proposal)
    }

    /// Leaf parameters that keep the signature key but claim another name.
    fn renamed(&self, identity: &str) -> LeafNodeParameters {
        LeafNodeParameters::builder()
            .with_credential_with_key(CredentialWithKey {
                credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
                signature_key: self.signer.public.clone().into(),
            })
            .build()
    }

    /// Sends a standalone Remove proposal (by reference in a later commit).
    fn propose_remove(&mut self, leaf: LeafNodeIndex) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let (proposal, _) = group
            .as_mut()
            .expect("member of a group")
            .propose_remove_member(provider, signer, leaf)
            .expect("propose a removal");
        to_wire(&proposal)
    }

    /// Departure (`/part`): a Remove proposal for the own leaf.
    fn leave(&mut self) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let proposal = group
            .as_mut()
            .expect("member of a group")
            .leave_group(provider, signer)
            .expect("leave the group");
        to_wire(&proposal)
    }

    /// Commits the proposals stored in the proposal store, left pending.
    fn commit_pending_proposals(&mut self) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let (commit, _, _) = group
            .as_mut()
            .expect("member of a group")
            .commit_to_pending_proposals(provider, signer)
            .expect("commit to pending proposals");
        to_wire(&commit)
    }

    fn merge_own(&mut self) {
        let Client {
            provider, group, ..
        } = self;
        group
            .as_mut()
            .expect("member of a group")
            .merge_pending_commit(provider)
            .expect("merge the own commit");
    }

    fn drop_own_pending_commit(&mut self) {
        let Client {
            provider, group, ..
        } = self;
        group
            .as_mut()
            .expect("member of a group")
            .clear_pending_commit(provider.storage())
            .expect("clear the pending commit");
    }

    fn send(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let Client {
            provider,
            signer,
            group,
            ..
        } = self;
        let message = group
            .as_mut()
            .expect("member of a group")
            .create_message(provider, signer, plaintext)
            .expect("encrypt an application message");
        to_wire(&message)
    }

    fn process(
        &mut self,
        bytes: &[u8],
    ) -> Result<
        ProcessedMessage,
        ProcessMessageError<<Provider as openmls::storage::OpenMlsProvider>::StorageError>,
    > {
        let Client {
            provider, group, ..
        } = self;
        group
            .as_mut()
            .expect("member of a group")
            .process_message(provider, protocol_message(bytes))
    }

    /// Decrypts an application message and returns its plaintext.
    fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
        match self.process(bytes).expect("process").into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
            other => panic!(
                "{}: expected an application message, got {other:?}",
                self.name
            ),
        }
    }

    /// Receives a standalone proposal, checks it against the rule, stores it
    /// if allowed.
    fn receive_proposal(&mut self, roles: &Roles, bytes: &[u8]) -> Result<(), Refusal> {
        let processed = self.process(bytes).expect("process a proposal");
        let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
            panic!("{}: expected a proposal", self.name);
        };
        check_proposal(self.group(), roles, &queued)?;
        let Client {
            provider, group, ..
        } = self;
        group
            .as_mut()
            .expect("member of a group")
            .store_pending_proposal(provider.storage(), *queued)
            .expect("store the proposal");
        Ok(())
    }

    /// Processes a commit, checks it against the rule and merges it only if
    /// it is allowed. A refused commit is simply dropped: the group stays at
    /// its current epoch.
    fn receive_commit(&mut self, roles: &Roles, bytes: &[u8]) -> Result<(), Refusal> {
        let (committer, staged) = self.stage(bytes);
        check_commit(self.group(), roles, &committer, &staged)?;
        self.merge(staged);
        Ok(())
    }

    /// Decrypts and stages a commit without applying it.
    fn stage(&mut self, bytes: &[u8]) -> (Sender, StagedCommit) {
        let processed = self.process(bytes).expect("process a commit");
        let committer = processed.sender().clone();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => (committer, *staged),
            other => panic!("{}: expected a commit, got {other:?}", self.name),
        }
    }

    fn merge(&mut self, staged: StagedCommit) {
        let Client {
            provider, group, ..
        } = self;
        group
            .as_mut()
            .expect("member of a group")
            .merge_staged_commit(provider, staged)
            .expect("merge a staged commit");
    }

    /// Copy of every storage entry (key and value).
    fn storage(&self) -> Storage {
        self.provider
            .storage()
            .values
            .read()
            .expect("storage lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Storage inspection (keys of `openmls_memory_storage` start with a label).
// ---------------------------------------------------------------------------

type Storage = BTreeMap<Vec<u8>, Vec<u8>>;

/// Labels used by `openmls_memory_storage` 0.6.0 as key prefixes.
const STORAGE_LABELS: &[&str] = &[
    "KeyPackage",
    "Psk",
    "EncryptionKeyPair",
    "SignatureKeyPair",
    "EpochKeyPairs",
    "Tree",
    "GroupContext",
    "InterimTranscriptHash",
    "ConfirmationTag",
    "MlsGroupJoinConfig",
    "OwnLeafNodes",
    "OwnLeafNodeIndex",
    "GroupState",
    "QueuedProposal",
    "ProposalQueueRefs",
    "EpochSecrets",
    "ResumptionPsk",
    "MessageSecrets",
];

fn label_of(key: &[u8]) -> &'static str {
    STORAGE_LABELS
        .iter()
        .filter(|label| key.starts_with(label.as_bytes()))
        .max_by_key(|label| label.len())
        .copied()
        .unwrap_or("unknown")
}

/// Labels of the entries added, removed or rewritten between two snapshots.
fn changed_labels(before: &Storage, after: &Storage) -> Vec<&'static str> {
    let mut keys: Vec<&Vec<u8>> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|key| before.get(*key) != after.get(*key))
        .map(|key| label_of(key))
        .collect()
}

/// Number of entries per label.
fn label_counts(storage: &Storage) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for key in storage.keys() {
        *counts.entry(label_of(key)).or_insert(0) += 1;
    }
    counts
}

/// Values of the entries with a given label.
fn values_with_label<'a>(storage: &'a Storage, label: &str) -> Vec<&'a Vec<u8>> {
    storage
        .iter()
        .filter(|(key, _)| label_of(key) == label)
        .map(|(_, value)| value)
        .collect()
}

// ---------------------------------------------------------------------------
// Roles and the authorization rule (application data, not MLS data).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Owner,
    /// `appointed_at` orders moderators: the earliest appointed wins a tie.
    Moderator {
        appointed_at: u64,
    },
    Member,
}

#[derive(Default)]
struct Roles(HashMap<Vec<u8>, Role>);

impl Roles {
    fn with(mut self, identity: &str, role: Role) -> Self {
        self.0.insert(identity.as_bytes().to_vec(), role);
        self
    }

    fn role(&self, identity: &[u8]) -> Role {
        self.0.get(identity).copied().unwrap_or(Role::Member)
    }

    fn manages(&self, identity: &[u8]) -> bool {
        matches!(self.role(identity), Role::Owner | Role::Moderator { .. })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The sender of the commit or of a proposal is not a group member.
    NotAMember,
    /// A plain member proposed to add someone.
    AddByPlainMember { proposer: String },
    /// A plain member proposed to remove someone else.
    RemoveByPlainMember { proposer: String, target: String },
    /// Somebody other than the owner proposed to remove the owner.
    OwnerRemoved { proposer: String },
    /// A proposal type the room rule does not allow.
    Unsupported { proposer: String, kind: String },
    /// A new leaf (update path or Update proposal) carries another identity
    /// than the member it replaces.
    IdentityChanged { member: String, claimed: String },
    /// An added member claims an identity already in the group or in the
    /// role table (or twice in the same commit).
    DuplicateIdentity { proposer: String, claimed: String },
}

fn member_identity(group: &MlsGroup, leaf: LeafNodeIndex) -> Result<Vec<u8>, Refusal> {
    group
        .member(leaf)
        .map(identity_of)
        .ok_or(Refusal::NotAMember)
}

/// Roles are looked up by identity, so an identity must stay attached to one
/// leaf: a new leaf keeps the identity of the leaf it replaces.
fn check_same_identity(old: &[u8], new_leaf: &LeafNode) -> Result<(), Refusal> {
    let claimed = identity_of(new_leaf.credential());
    if claimed == old {
        Ok(())
    } else {
        Err(Refusal::IdentityChanged {
            member: name(old),
            claimed: name(&claimed),
        })
    }
}

/// Rule of spec 5.2 and 6.4, applied to one proposal:
/// - Add: only the owner or a moderator, and only for a new identity;
/// - Remove of someone else: only the owner or a moderator, and never the owner;
/// - Remove of the own leaf (departure), SelfRemove: anyone;
/// - Update (own keys): anyone, keeping the same identity;
/// - anything else: refused.
fn check_proposal(group: &MlsGroup, roles: &Roles, queued: &QueuedProposal) -> Result<(), Refusal> {
    let Sender::Member(proposer_leaf) = queued.sender() else {
        return Err(Refusal::NotAMember);
    };
    let proposer = member_identity(group, *proposer_leaf)?;
    match queued.proposal() {
        Proposal::Add(add) => {
            if !roles.manages(&proposer) {
                return Err(Refusal::AddByPlainMember {
                    proposer: name(&proposer),
                });
            }
            let claimed = identity_of(add.key_package().leaf_node().credential());
            let taken = roles.0.contains_key(&claimed)
                || group
                    .members()
                    .any(|m| identity_of(&m.credential) == claimed);
            if taken {
                Err(Refusal::DuplicateIdentity {
                    proposer: name(&proposer),
                    claimed: name(&claimed),
                })
            } else {
                Ok(())
            }
        }
        Proposal::Remove(remove) => {
            let target = member_identity(group, remove.removed())?;
            // Departure: decided on the leaf index, not on the identity.
            if remove.removed() == *proposer_leaf {
                Ok(())
            } else if roles.role(&target) == Role::Owner {
                Err(Refusal::OwnerRemoved {
                    proposer: name(&proposer),
                })
            } else if roles.manages(&proposer) {
                Ok(())
            } else {
                Err(Refusal::RemoveByPlainMember {
                    proposer: name(&proposer),
                    target: name(&target),
                })
            }
        }
        // An Update always replaces the proposer's own leaf.
        Proposal::Update(update) => check_same_identity(&proposer, update.leaf_node()),
        Proposal::SelfRemove => Ok(()),
        other => Err(Refusal::Unsupported {
            proposer: name(&proposer),
            kind: format!("{:?}", other.proposal_type()),
        }),
    }
}

/// Checks a staged (not yet merged) commit: the committer's new leaf (update
/// path) keeps the committer's identity, every proposal it covers, inline or
/// by reference, passes `check_proposal`, and no identity is added twice.
/// These are the credentials `StagedCommit::credentials_to_verify()` lists
/// (update path, Update, Add; GroupContextExtensions is refused anyway).
fn check_commit(
    group: &MlsGroup,
    roles: &Roles,
    committer: &Sender,
    staged: &StagedCommit,
) -> Result<(), Refusal> {
    let Sender::Member(committer_leaf) = committer else {
        return Err(Refusal::NotAMember);
    };
    let committer_identity = member_identity(group, *committer_leaf)?;
    if let Some(new_leaf) = staged.update_path_leaf_node() {
        check_same_identity(&committer_identity, new_leaf)?;
    }
    let mut added: Vec<Vec<u8>> = Vec::new();
    for queued in staged.queued_proposals() {
        check_proposal(group, roles, queued)?;
        if let Proposal::Add(add) = queued.proposal() {
            let claimed = identity_of(add.key_package().leaf_node().credential());
            if added.contains(&claimed) {
                let proposer = match queued.sender() {
                    Sender::Member(leaf) => member_identity(group, *leaf)?,
                    _ => return Err(Refusal::NotAMember),
                };
                return Err(Refusal::DuplicateIdentity {
                    proposer: name(&proposer),
                    claimed: name(&claimed),
                });
            }
            added.push(claimed);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tie-break between commits for the same epoch.
// ---------------------------------------------------------------------------

/// Ordering key of a commit (smallest wins): role class, appointment epoch
/// for moderators, SHA-256 of the commit bytes.
type Rank = (u8, u64, Vec<u8>);

/// Owner first, then the earliest appointed moderator, then among plain
/// members the smallest SHA-256 of the commit bytes.
fn rank(roles: &Roles, committer: &[u8], commit_hash: &[u8]) -> Rank {
    match roles.role(committer) {
        Role::Owner => (0, 0, commit_hash.to_vec()),
        Role::Moderator { appointed_at } => (1, appointed_at, commit_hash.to_vec()),
        Role::Member => (2, 0, commit_hash.to_vec()),
    }
}

fn commit_hash(bytes: &[u8]) -> Vec<u8> {
    CryptoProvider::new()
        .expect("libcrux provider")
        .hash(HashType::Sha2_256, bytes)
        .expect("SHA-256")
}

/// What one member does with the commits it collected for its current epoch:
/// stage each one (or recognise its own pending commit), drop those the rule
/// refuses, keep the best ranked one, merge it, drop the others. Returns the
/// index of the kept commit.
fn resolve_epoch(
    client: &mut Client,
    roles: &Roles,
    candidates: &[Vec<u8>],
    own: Option<usize>,
) -> usize {
    let mut best: Option<(Rank, usize, Option<StagedCommit>)> = None;
    for (index, bytes) in candidates.iter().enumerate() {
        let hash = commit_hash(bytes);
        let (committer, staged) = if own == Some(index) {
            (client.identity(), None)
        } else {
            let (sender, staged) = client.stage(bytes);
            if check_commit(client.group(), roles, &sender, &staged).is_err() {
                continue;
            }
            let Sender::Member(leaf) = sender else {
                continue;
            };
            let committer = member_identity(client.group(), leaf).expect("committer is a member");
            (committer, Some(staged))
        };
        let key = rank(roles, &committer, &hash);
        if best.as_ref().is_none_or(|(best_key, _, _)| key < *best_key) {
            best = Some((key, index, staged));
        }
    }
    let (_, index, staged) = best.expect("at least one acceptable commit");
    match staged {
        // Merging another member's commit also clears our own pending one.
        Some(staged) => client.merge(staged),
        None => client.merge_own(),
    }
    index
}

// ---------------------------------------------------------------------------
// Step 5: sizes and timings.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Stats {
    median: Duration,
    max: Duration,
}

fn stats(mut samples: Vec<Duration>) -> Stats {
    samples.sort();
    Stats {
        median: samples[samples.len() / 2],
        max: *samples.last().expect("at least one sample"),
    }
}

#[derive(Debug)]
struct Measurements {
    members: usize,
    /// Every member renewed its keys once after the creation, so that every
    /// parent node of the tree holds a key (steady state). Otherwise the tree
    /// is the one left by the creation commit, mostly blank (worst case for
    /// the size of commits).
    filled: bool,
    key_package_bytes: usize,
    key_package_time: Stats,
    /// Group creation: one commit adding `members - 1` people at once.
    batch_commit_bytes: usize,
    batch_welcome_bytes: usize,
    batch_commit_time: Duration,
    batch_join_time: Stats,
    ratchet_tree_bytes: usize,
    /// One more member added to the group of `members`.
    add_commit_bytes: usize,
    add_welcome_bytes: usize,
    add_commit_time: Duration,
    add_process_time: Stats,
    add_join_time: Duration,
    /// 1 KiB application message in the group of `members + 1`.
    app_message_bytes: usize,
    app_encrypt_time: Duration,
    app_decrypt_time: Stats,
    /// Removal of one member from the group of `members + 1`.
    remove_commit_bytes: usize,
    remove_commit_time: Duration,
    remove_process_time: Stats,
    /// Key renewal (commit with path only) by a plain member.
    update_commit_bytes: usize,
    update_commit_time: Duration,
    update_process_time: Stats,
}

fn measure(members: usize, filled: bool) -> Measurements {
    let roles = Roles::default().with("member-0", Role::Owner);
    let mut clients: Vec<Client> = (0..members)
        .map(|i| Client::new(&format!("member-{i}")))
        .collect();

    // KeyPackages of everyone but the owner.
    let mut kp_times = Vec::new();
    let mut key_packages = Vec::new();
    for client in &clients[1..] {
        let start = Instant::now();
        let kp = client.key_package();
        kp_times.push(start.elapsed());
        key_packages.push(kp);
    }
    let key_package_bytes = key_packages[0]
        .tls_serialize_detached()
        .expect("serialize a KeyPackage")
        .len();

    // Group creation with one commit.
    clients[0].create_group();
    let start = Instant::now();
    let (batch_commit, batch_welcome) = clients[0].add(&key_packages);
    let batch_commit_time = start.elapsed();
    clients[0].merge_own();
    let mut join_times = Vec::new();
    for client in &mut clients[1..] {
        let start = Instant::now();
        client.join(&batch_welcome);
        join_times.push(start.elapsed());
    }
    if filled {
        for updater in 0..clients.len() {
            let commit = clients[updater].self_update();
            clients[updater].merge_own();
            for (i, client) in clients.iter_mut().enumerate() {
                if i != updater {
                    client
                        .receive_commit(&roles, &commit)
                        .expect("key renewal allowed");
                }
            }
        }
    }
    let ratchet_tree_bytes = clients[0]
        .group()
        .export_ratchet_tree()
        .tls_serialize_detached()
        .expect("serialize the tree")
        .len();

    // One more member.
    let mut newcomer = Client::new(&format!("member-{members}"));
    let newcomer_kp = newcomer.key_package();
    let start = Instant::now();
    let (add_commit, add_welcome) = clients[0].add(&[newcomer_kp]);
    let add_commit_time = start.elapsed();
    clients[0].merge_own();
    let mut add_process = Vec::new();
    for client in &mut clients[1..] {
        let start = Instant::now();
        client
            .receive_commit(&roles, &add_commit)
            .expect("add commit allowed");
        add_process.push(start.elapsed());
    }
    let start = Instant::now();
    newcomer.join(&add_welcome);
    let add_join_time = start.elapsed();
    clients.push(newcomer);
    let epoch = clients[0].epoch();
    assert!(clients.iter().all(|c| c.epoch() == epoch));

    // 1 KiB application message.
    let plaintext = vec![0x5a_u8; 1024];
    let start = Instant::now();
    let app = clients[0].send(&plaintext);
    let app_encrypt_time = start.elapsed();
    let mut decrypt = Vec::new();
    for client in &mut clients[1..] {
        let start = Instant::now();
        let read = client.read(&app);
        decrypt.push(start.elapsed());
        assert_eq!(read, plaintext);
    }

    // Key renewal by a plain member.
    let updater = members / 2;
    let start = Instant::now();
    let update_commit = clients[updater].self_update();
    let update_commit_time = start.elapsed();
    clients[updater].merge_own();
    let mut update_process = Vec::new();
    for (i, client) in clients.iter_mut().enumerate() {
        if i == updater {
            continue;
        }
        let start = Instant::now();
        client
            .receive_commit(&roles, &update_commit)
            .expect("key renewal allowed");
        update_process.push(start.elapsed());
    }

    // Removal of one member (the newcomer) by the owner.
    let removed = clients.pop().expect("newcomer");
    let start = Instant::now();
    let remove_commit = clients[0].remove(&[removed.leaf()]);
    let remove_commit_time = start.elapsed();
    clients[0].merge_own();
    let mut remove_process = Vec::new();
    for client in &mut clients[1..] {
        let start = Instant::now();
        client
            .receive_commit(&roles, &remove_commit)
            .expect("removal allowed");
        remove_process.push(start.elapsed());
    }
    let epoch = clients[0].epoch();
    assert!(clients.iter().all(|c| c.epoch() == epoch));
    assert_eq!(clients[0].group().members().count(), members);

    Measurements {
        members,
        filled,
        key_package_bytes,
        key_package_time: stats(kp_times),
        batch_commit_bytes: batch_commit.len(),
        batch_welcome_bytes: batch_welcome.len(),
        batch_commit_time,
        batch_join_time: stats(join_times),
        ratchet_tree_bytes,
        add_commit_bytes: add_commit.len(),
        add_welcome_bytes: add_welcome.len(),
        add_commit_time,
        add_process_time: stats(add_process),
        add_join_time,
        app_message_bytes: app.len(),
        app_encrypt_time,
        app_decrypt_time: stats(decrypt),
        remove_commit_bytes: remove_commit.len(),
        remove_commit_time,
        remove_process_time: stats(remove_process),
        update_commit_bytes: update_commit.len(),
        update_commit_time,
        update_process_time: stats(update_process),
    }
}

// ---------------------------------------------------------------------------
// Step 6: HPKE with the X-Wing KEM, same provider.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HpkeReport {
    public_key_bytes: usize,
    kem_output_bytes: usize,
    ciphertext_bytes: usize,
    keygen_time: Duration,
    seal_time: Duration,
    open_time: Duration,
}

fn hpke_roundtrip(plaintext: &[u8]) -> HpkeReport {
    let provider = Provider::new().expect("libcrux provider");
    let crypto = provider.crypto();
    // HpkeConfig is not Copy: build it again for every call.
    let config = || CIPHERSUITE.hpke_config();
    assert_eq!(config().0, HpkeKemType::XWingKemDraft6);
    let info = b"akiba contact request v0";
    let aad = b"spike";

    let ikm = provider.rand().random_vec(32).expect("random seed");
    let start = Instant::now();
    let keys = crypto
        .derive_hpke_keypair(config(), &ikm)
        .expect("derive an X-Wing key pair");
    let keygen_time = start.elapsed();

    let start = Instant::now();
    let sealed = crypto
        .hpke_seal(config(), &keys.public, info, aad, plaintext)
        .expect("seal");
    let seal_time = start.elapsed();

    let start = Instant::now();
    let opened = crypto
        .hpke_open(config(), &sealed, &keys.private, info, aad)
        .expect("open");
    let open_time = start.elapsed();
    assert_eq!(opened, plaintext);

    // Wrong associated data, tampered ciphertext and wrong key must fail.
    assert!(
        crypto
            .hpke_open(config(), &sealed, &keys.private, info, b"other")
            .is_err()
    );
    let mut tampered = sealed.clone();
    let mut bytes = tampered.ciphertext.as_slice().to_vec();
    bytes[0] ^= 1;
    tampered.ciphertext = bytes.into();
    assert!(
        crypto
            .hpke_open(config(), &tampered, &keys.private, info, aad)
            .is_err()
    );
    let other_ikm = provider.rand().random_vec(32).expect("random seed");
    let other = crypto
        .derive_hpke_keypair(config(), &other_ikm)
        .expect("derive a second key pair");
    assert!(
        crypto
            .hpke_open(config(), &sealed, &other.private, info, aad)
            .is_err()
    );

    HpkeReport {
        public_key_bytes: keys.public.len(),
        kem_output_bytes: sealed.kem_output.as_slice().len(),
        ciphertext_bytes: sealed.ciphertext.as_slice().len(),
        keygen_time,
        seal_time,
        open_time,
    }
}

// ---------------------------------------------------------------------------
// main: measurements (run with --release).
// ---------------------------------------------------------------------------

fn ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1000.0)
}

fn st(s: &Stats) -> String {
    format!("{} (max {})", ms(s.median), ms(s.max))
}

fn print_measurements(m: &Measurements) {
    let tree = if m.filled {
        "every member renewed its keys once (filled tree)"
    } else {
        "right after the creation commit (mostly blank tree)"
    };
    println!("## {} members, {tree}", m.members);
    println!("| Item | Size (bytes) | Time |");
    println!("|---|---|---|");
    println!(
        "| KeyPackage | {} | {} median (max) |",
        m.key_package_bytes,
        st(&m.key_package_time)
    );
    println!(
        "| Creation commit adding {} members | {} | {} |",
        m.members - 1,
        m.batch_commit_bytes,
        ms(m.batch_commit_time)
    );
    println!(
        "| Creation Welcome ({} recipients, tree included) | {} | join {} median (max) |",
        m.members - 1,
        m.batch_welcome_bytes,
        st(&m.batch_join_time)
    );
    println!(
        "| Ratchet tree of {} members | {} | - |",
        m.members, m.ratchet_tree_bytes
    );
    println!(
        "| Add commit (1 member to {}) | {} | create {}, process {} median (max) |",
        m.members,
        m.add_commit_bytes,
        ms(m.add_commit_time),
        st(&m.add_process_time)
    );
    println!(
        "| Add Welcome (1 recipient, tree of {}) | {} | join {} |",
        m.members + 1,
        m.add_welcome_bytes,
        ms(m.add_join_time)
    );
    println!(
        "| Application message 1 KiB ({} members) | {} | encrypt {}, decrypt {} median (max) |",
        m.members + 1,
        m.app_message_bytes,
        ms(m.app_encrypt_time),
        st(&m.app_decrypt_time)
    );
    println!(
        "| Key renewal commit (plain member) | {} | create {}, process {} median (max) |",
        m.update_commit_bytes,
        ms(m.update_commit_time),
        st(&m.update_process_time)
    );
    println!(
        "| Remove commit (1 of {}) | {} | create {}, process {} median (max) |",
        m.members + 1,
        m.remove_commit_bytes,
        ms(m.remove_commit_time),
        st(&m.remove_process_time)
    );
    println!();
}

fn main() {
    println!(
        "ciphersuite: {CIPHERSUITE:?} (0x{:04X})",
        CIPHERSUITE as u16
    );
    for filled in [false, true] {
        for members in [20, 100] {
            let m = measure(members, filled);
            print_measurements(&m);
        }
    }
    let h = hpke_roundtrip(&[0xa5; 2048]);
    println!("## HPKE X-Wing, 2048 bytes");
    println!(
        "public key {} bytes, KEM output {} bytes, ciphertext {} bytes; keygen {}, seal {}, open {}",
        h.public_key_bytes,
        h.kem_output_bytes,
        h.ciphertext_bytes,
        ms(h.keygen_time),
        ms(h.seal_time),
        ms(h.open_time)
    );
}

// ---------------------------------------------------------------------------
// Scenarios.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// kenji (owner) creates the room and adds the others in one commit.
    fn room(names: &[&str]) -> Vec<Client> {
        let mut clients: Vec<Client> = names.iter().map(|n| Client::new(n)).collect();
        clients[0].create_group();
        let key_packages: Vec<KeyPackage> = clients[1..].iter().map(Client::key_package).collect();
        let (_, welcome) = clients[0].add_and_merge(&key_packages);
        for client in &mut clients[1..] {
            client.join(&welcome);
        }
        assert_same_epoch(&clients);
        clients
    }

    fn roles() -> Roles {
        // lina was appointed moderator at epoch 1 (when she joined).
        Roles::default()
            .with("kenji", Role::Owner)
            .with("lina", Role::Moderator { appointed_at: 1 })
    }

    fn assert_same_epoch(clients: &[Client]) {
        let epoch = clients[0].epoch();
        for client in clients {
            assert_eq!(client.epoch(), epoch, "{} is at another epoch", client.name);
        }
    }

    /// `from` sends, everybody else in `to` reads the same plaintext.
    fn assert_message(clients: &mut [Client], from: usize, text: &str) {
        let bytes = clients[from].send(text.as_bytes());
        for (i, client) in clients.iter_mut().enumerate() {
            if i != from {
                assert_eq!(client.read(&bytes), text.as_bytes(), "{}", client.name);
            }
        }
    }

    const KENJI: usize = 0;
    const LINA: usize = 1;
    const NOOR: usize = 2;
    const SAM: usize = 3;

    #[test]
    fn step1_group_of_three_messages_key_renewal_and_removal() {
        let mut c = room(&["kenji", "lina", "noor"]);
        let roles = roles();
        assert_eq!(c[KENJI].group().ciphersuite(), CIPHERSUITE);
        assert_eq!(CIPHERSUITE as u16, 0x004D);
        assert_eq!(c[KENJI].epoch(), 1);
        // The leaf encryption keys really are X-Wing keys.
        for client in &c {
            let leaf = client.group().own_leaf_node().expect("own leaf");
            // Serialized with a 2-byte length prefix.
            let key = leaf.encryption_key().tls_serialize_detached().unwrap();
            assert_eq!(key.len(), 2 + XWING_PUBLIC_KEY_LEN);
            let kp = client.key_package();
            assert_eq!(kp.hpke_init_key().as_slice().len(), XWING_PUBLIC_KEY_LEN);
        }

        // Application messages in both directions.
        assert_message(&mut c, KENJI, "hello from kenji");
        assert_message(&mut c, NOOR, "hi kenji, noor here");
        assert_message(&mut c, LINA, "lina says hi");

        // Key renewal by noor (a plain member): new leaf key, same epoch for all.
        let before = c[NOOR]
            .group()
            .own_leaf_node()
            .unwrap()
            .encryption_key()
            .clone();
        let update = c[NOOR].self_update();
        c[NOOR].merge_own();
        for i in [KENJI, LINA] {
            c[i].receive_commit(&roles, &update)
                .expect("own key renewal is allowed");
        }
        let after = c[NOOR]
            .group()
            .own_leaf_node()
            .unwrap()
            .encryption_key()
            .clone();
        assert_ne!(before, after);
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), 2);
        assert_message(&mut c, NOOR, "after key renewal");

        // Removal of noor by kenji.
        let noor_leaf = c[NOOR].leaf();
        let removal = c[KENJI].remove(&[noor_leaf]);
        c[KENJI].merge_own();
        c[LINA]
            .receive_commit(&roles, &removal)
            .expect("owner removes noor");
        let (_, staged) = c[NOOR].stage(&removal);
        assert!(staged.self_removed());
        c[NOOR].merge(staged);
        assert!(!c[NOOR].group().is_active());
        assert_eq!(c[KENJI].epoch(), 3);
        assert_eq!(c[LINA].epoch(), 3);
        assert_eq!(c[KENJI].group().members().count(), 2);

        // noor can no longer read the room.
        let secret = c[KENJI].send(b"noor is gone");
        assert_eq!(c[LINA].read(&secret), b"noor is gone");
        assert!(c[NOOR].process(&secret).is_err());
    }

    #[test]
    fn step2_plain_member_commits_a_moderator_proposal() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // lina (moderator) proposes to remove sam.
        let sam_leaf = c[SAM].leaf();
        let proposal = c[LINA].propose_remove(sam_leaf);
        for i in [KENJI, NOOR, SAM] {
            c[i].receive_proposal(&roles, &proposal)
                .expect("a moderator may propose a removal");
        }

        // noor (plain member) commits it by reference.
        let commit = c[NOOR].commit_pending_proposals();
        c[NOOR].merge_own();
        for i in [KENJI, LINA, SAM] {
            let (committer, staged) = c[i].stage(&commit);
            assert_eq!(committer, Sender::Member(c[NOOR].leaf()));
            let proposals: Vec<&QueuedProposal> = staged.queued_proposals().collect();
            assert_eq!(proposals.len(), 1);
            assert_eq!(
                proposals[0].proposal_or_ref_type(),
                ProposalOrRefType::Reference
            );
            assert_eq!(*proposals[0].sender(), Sender::Member(c[LINA].leaf()));
            check_commit(c[i].group(), &roles, &committer, &staged)
                .expect("an authorized proposal committed by a plain member");
            assert_eq!(staged.self_removed(), i == SAM);
            c[i].merge(staged);
        }

        assert!(!c[SAM].group().is_active());
        let remaining = &mut c[..SAM];
        assert_same_epoch(remaining);
        assert_eq!(remaining[KENJI].epoch(), start + 1);
        assert_eq!(remaining[KENJI].group().members().count(), 3);
        assert_message(remaining, NOOR, "sam was removed");
    }

    #[test]
    fn step3_members_refuse_unauthorized_commits() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // noor commits her own (inline) proposal to remove kenji, the owner.
        let kenji_leaf = c[KENJI].leaf();
        let commit = c[NOOR].remove(&[kenji_leaf]);
        for i in [KENJI, LINA, SAM] {
            let before = c[i].storage();
            let (committer, staged) = c[i].stage(&commit);
            // The proposals are visible before anything is applied.
            let proposals: Vec<&QueuedProposal> = staged.queued_proposals().collect();
            assert_eq!(proposals.len(), 1);
            assert_eq!(
                proposals[0].proposal_or_ref_type(),
                ProposalOrRefType::Proposal
            );
            assert_eq!(*proposals[0].sender(), Sender::Member(c[NOOR].leaf()));
            assert!(
                matches!(proposals[0].proposal(), Proposal::Remove(r) if r.removed() == kenji_leaf)
            );
            assert_eq!(
                check_commit(c[i].group(), &roles, &committer, &staged),
                Err(Refusal::OwnerRemoved {
                    proposer: "noor".into()
                })
            );
            assert_eq!(staged.self_removed(), i == KENJI);
            drop(staged); // refused: never merged
            assert_eq!(c[i].epoch(), start);
            // Same epoch, no new entry: decrypting the commit only advanced
            // noor's handshake ratchet (one rewritten MessageSecrets entry).
            assert_eq!(
                changed_labels(&before, &c[i].storage()),
                vec!["MessageSecrets"]
            );
        }
        // noor gives up her commit (nobody followed it).
        c[NOOR].drop_own_pending_commit();
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start);
        assert_message(&mut c, KENJI, "still at the old epoch");
        assert_message(&mut c, NOOR, "noor still reads and writes");

        // noor tries to remove sam: plain members cannot remove others.
        let sam_leaf = c[SAM].leaf();
        let commit = c[NOOR].remove(&[sam_leaf]);
        for i in [KENJI, LINA, SAM] {
            assert_eq!(
                c[i].receive_commit(&roles, &commit),
                Err(Refusal::RemoveByPlainMember {
                    proposer: "noor".into(),
                    target: "sam".into()
                })
            );
        }
        c[NOOR].drop_own_pending_commit();

        // noor tries to add yuki: plain members cannot add.
        let yuki = Client::new("yuki");
        let (commit, _) = c[NOOR].add(&[yuki.key_package()]);
        for i in [KENJI, LINA, SAM] {
            assert_eq!(
                c[i].receive_commit(&roles, &commit),
                Err(Refusal::AddByPlainMember {
                    proposer: "noor".into()
                })
            );
        }
        c[NOOR].drop_own_pending_commit();

        // A refused standalone proposal is never stored, so a later commit
        // that references it cannot even be processed.
        let proposal = c[NOOR].propose_remove(sam_leaf);
        for i in [KENJI, LINA, SAM] {
            assert!(c[i].receive_proposal(&roles, &proposal).is_err());
        }
        let commit = c[NOOR].commit_pending_proposals();
        for i in [KENJI, LINA, SAM] {
            let error = c[i].process(&commit).expect_err("unknown proposal");
            assert!(matches!(
                error,
                ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal)
            ));
        }
        c[NOOR].drop_own_pending_commit();
        let Client {
            provider, group, ..
        } = &mut c[NOOR];
        group
            .as_mut()
            .unwrap()
            .clear_pending_proposals(provider.storage())
            .unwrap();

        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start);
        assert_message(&mut c, LINA, "nothing changed");
    }

    fn named(group: &MlsGroup, identity: &str) -> usize {
        group
            .members()
            .filter(|m| identity_of(&m.credential) == identity.as_bytes())
            .count()
    }

    #[test]
    fn step3_members_refuse_a_member_renaming_herself() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // Standalone Update proposal in which noor claims to be kenji.
        let renamed = c[NOOR].renamed("kenji");
        let proposal = c[NOOR].propose_update_with(renamed);
        for i in [KENJI, LINA, SAM] {
            assert_eq!(
                c[i].receive_proposal(&roles, &proposal),
                Err(Refusal::IdentityChanged {
                    member: "noor".into(),
                    claimed: "kenji".into()
                })
            );
        }
        let Client {
            provider, group, ..
        } = &mut c[NOOR];
        group
            .as_mut()
            .unwrap()
            .clear_pending_proposals(provider.storage())
            .unwrap();

        // Same through the update path of a commit without any proposal.
        let renamed = c[NOOR].renamed("kenji");
        let commit = c[NOOR].self_update_with(renamed);
        for i in [KENJI, LINA] {
            assert_eq!(
                c[i].receive_commit(&roles, &commit),
                Err(Refusal::IdentityChanged {
                    member: "noor".into(),
                    claimed: "kenji".into()
                })
            );
            assert_eq!(c[i].epoch(), start);
        }

        // OpenMLS itself accepts the renaming: the check is the
        // application's job. sam applies the commit without the rule.
        let (_, staged) = c[SAM].stage(&commit);
        let new_leaf = staged.update_path_leaf_node().expect("update path");
        assert_eq!(identity_of(new_leaf.credential()), b"kenji");
        assert!(
            staged
                .credentials_to_verify()
                .any(|credential| identity_of(credential) == b"kenji")
        );
        c[SAM].merge(staged);
        c[NOOR].merge_own();
        assert_eq!(named(c[SAM].group(), "kenji"), 2);

        // On that branch, the fake kenji removes the real one. The departure
        // is decided on the leaf index, so this is still refused...
        let kenji_leaf = c[KENJI].leaf();
        let commit = c[NOOR].remove(&[kenji_leaf]);
        assert_eq!(
            c[SAM].receive_commit(&roles, &commit),
            Err(Refusal::OwnerRemoved {
                proposer: "kenji".into()
            })
        );
        c[NOOR].drop_own_pending_commit();
        // ...but removing lina passes, since roles follow the identity:
        // without the identity check, a renamed member gets the owner's rights.
        let lina_leaf = c[LINA].leaf();
        let commit = c[NOOR].remove(&[lina_leaf]);
        let (committer, staged) = c[SAM].stage(&commit);
        assert_eq!(
            check_commit(c[SAM].group(), &roles, &committer, &staged),
            Ok(())
        );

        // kenji and lina, who applied the rule, are untouched.
        let mut honest = vec![c.remove(KENJI), c.remove(KENJI)];
        assert_same_epoch(&honest);
        assert_eq!(honest[0].epoch(), start);
        assert_eq!(named(honest[0].group(), "kenji"), 1);
        assert_message(&mut honest, LINA, "noor is still noor here");
    }

    #[test]
    fn step3_members_refuse_an_invitee_named_like_a_member() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // lina (moderator) adds an invitee whose KeyPackage says "kenji".
        let impostor = Client::new("kenji");
        let (commit, _) = c[LINA].add(&[impostor.key_package()]);
        for i in [KENJI, NOOR, SAM] {
            assert_eq!(
                c[i].receive_commit(&roles, &commit),
                Err(Refusal::DuplicateIdentity {
                    proposer: "lina".into(),
                    claimed: "kenji".into()
                })
            );
        }
        c[LINA].drop_own_pending_commit();

        // Two invitees with the same name in one commit.
        let first = Client::new("yuki");
        let second = Client::new("yuki");
        let (commit, _) = c[LINA].add(&[first.key_package(), second.key_package()]);
        for i in [KENJI, NOOR, SAM] {
            assert_eq!(
                c[i].receive_commit(&roles, &commit),
                Err(Refusal::DuplicateIdentity {
                    proposer: "lina".into(),
                    claimed: "yuki".into()
                })
            );
        }
        c[LINA].drop_own_pending_commit();
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start);

        // A new name is fine.
        let mut yuki = Client::new("yuki");
        let (commit, welcome) = c[LINA].add(&[yuki.key_package()]);
        c[LINA].merge_own();
        for i in [KENJI, NOOR, SAM] {
            c[i].receive_commit(&roles, &commit)
                .expect("a moderator adds a new identity");
        }
        yuki.join(&welcome);
        c.push(yuki);
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 1);
        assert_message(&mut c, 4, "yuki joined");
    }

    #[test]
    fn step3_members_accept_departure_and_own_key_renewal() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // sam leaves (/part); noor, a plain member, commits the departure.
        let part = c[SAM].leave();
        for i in [KENJI, LINA, NOOR] {
            c[i].receive_proposal(&roles, &part)
                .expect("a departure is allowed");
        }
        let commit = c[NOOR].commit_pending_proposals();
        c[NOOR].merge_own();
        for i in [KENJI, LINA, SAM] {
            c[i].receive_commit(&roles, &commit)
                .expect("departure committed by a member");
        }
        assert!(!c[SAM].group().is_active());
        c.truncate(SAM);
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 1);

        // noor renews her own keys.
        let update = c[NOOR].self_update();
        c[NOOR].merge_own();
        for i in [KENJI, LINA] {
            c[i].receive_commit(&roles, &update)
                .expect("own key renewal");
        }
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 2);
        assert_message(&mut c, NOOR, "keys renewed");
    }

    #[test]
    fn step4_concurrent_commits_owner_wins_and_moderator_retries() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();
        let lina_before = c[LINA].storage();

        // Same epoch: kenji adds yuki, lina removes sam. Neither merges yet.
        let mut yuki = Client::new("yuki");
        let (kenji_commit, kenji_welcome) = c[KENJI].add(&[yuki.key_package()]);
        let sam_leaf = c[SAM].leaf();
        let lina_commit = c[LINA].remove(&[sam_leaf]);
        assert!(c[LINA].group().pending_commit().is_some());
        let lina_pending = c[LINA].storage();
        // The pending commit lives in the GroupState entry (plus lina's own
        // sender ratchet, advanced by sending it).
        assert_eq!(
            changed_labels(&lina_before, &lina_pending),
            vec!["GroupState", "MessageSecrets"]
        );
        assert_ne!(
            values_with_label(&lina_pending, "GroupState"),
            values_with_label(&c[NOOR].storage(), "GroupState")
        );

        // Every member collects both commits, in a different order, and
        // applies the rule.
        let kenji_first = vec![kenji_commit.clone(), lina_commit.clone()];
        let lina_first = vec![lina_commit.clone(), kenji_commit.clone()];
        assert_eq!(
            resolve_epoch(&mut c[KENJI], &roles, &kenji_first, Some(0)),
            0
        );
        assert_eq!(resolve_epoch(&mut c[LINA], &roles, &lina_first, Some(0)), 1);
        assert_eq!(resolve_epoch(&mut c[NOOR], &roles, &lina_first, None), 1);
        assert_eq!(resolve_epoch(&mut c[SAM], &roles, &kenji_first, None), 0);
        yuki.join(&kenji_welcome);

        // Everybody kept kenji's commit; lina's pending commit is gone.
        assert!(c[LINA].group().pending_commit().is_none());
        c.push(yuki);
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 1);
        assert_eq!(c[KENJI].group().members().count(), 5);
        assert_message(&mut c, LINA, "yuki is in");
        // No leftover of the discarded commit: lina's GroupState entry is
        // now the same as noor's (who never committed), and she has the
        // same kinds and number of entries.
        let lina_after = c[LINA].storage();
        let noor_after = c[NOOR].storage();
        assert_eq!(
            values_with_label(&lina_after, "GroupState"),
            values_with_label(&noor_after, "GroupState")
        );
        assert_eq!(label_counts(&lina_after), label_counts(&noor_after));
        assert!(!label_counts(&lina_after).contains_key("unknown"));

        // A late copy of lina's discarded commit is rejected by OpenMLS
        // itself (old epoch) and changes nothing.
        let epoch = c[NOOR].epoch();
        let noor_before_late = c[NOOR].storage();
        let late = c[NOOR].process(&lina_commit);
        assert!(matches!(
            late,
            Err(ProcessMessageError::ValidationError(
                ValidationError::WrongEpoch
            ))
        ));
        assert_eq!(c[NOOR].epoch(), epoch);
        assert!(changed_labels(&noor_before_late, &c[NOOR].storage()).is_empty());

        // lina proposes her change again on the new epoch.
        let sam_leaf = c[SAM].leaf();
        let retry = c[LINA].remove(&[sam_leaf]);
        c[LINA].merge_own();
        for i in [KENJI, NOOR, SAM, 4] {
            c[i].receive_commit(&roles, &retry)
                .expect("moderator removes sam");
        }
        assert!(!c[SAM].group().is_active());
        c.remove(SAM);
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 2);
        assert_message(&mut c, 3, "yuki here, sam left");
    }

    #[test]
    fn step4_plain_members_tie_break_on_smallest_hash() {
        let mut c = room(&["kenji", "lina", "noor", "sam"]);
        let roles = roles();
        let start = c[KENJI].epoch();

        // noor and sam renew their keys at the same epoch.
        let noor_commit = c[NOOR].self_update();
        let sam_commit = c[SAM].self_update();
        let expected = if commit_hash(&noor_commit) < commit_hash(&sam_commit) {
            0
        } else {
            1
        };
        let candidates = vec![noor_commit, sam_commit];
        for i in [KENJI, LINA] {
            assert_eq!(
                resolve_epoch(&mut c[i], &roles, &candidates, None),
                expected
            );
        }
        assert_eq!(
            resolve_epoch(&mut c[NOOR], &roles, &candidates, Some(0)),
            expected
        );
        assert_eq!(
            resolve_epoch(&mut c[SAM], &roles, &candidates, Some(1)),
            expected
        );
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 1);
        assert_message(&mut c, SAM, "one renewal kept");

        // The loser renews again on the new epoch.
        let loser = if expected == 0 { SAM } else { NOOR };
        let retry = c[loser].self_update();
        c[loser].merge_own();
        for i in [KENJI, LINA, NOOR, SAM] {
            if i != loser {
                c[i].receive_commit(&roles, &retry)
                    .expect("own key renewal");
            }
        }
        assert_same_epoch(&c);
        assert_eq!(c[KENJI].epoch(), start + 2);
    }

    #[test]
    fn step4_rank_orders_owner_then_earliest_moderator_then_hash() {
        let roles = Roles::default()
            .with("kenji", Role::Owner)
            .with("lina", Role::Moderator { appointed_at: 1 })
            .with("yuki", Role::Moderator { appointed_at: 7 });
        let low = [0x00; 32];
        let high = [0xff; 32];
        assert!(rank(&roles, b"kenji", &high) < rank(&roles, b"lina", &low));
        assert!(rank(&roles, b"lina", &high) < rank(&roles, b"yuki", &low));
        assert!(rank(&roles, b"yuki", &high) < rank(&roles, b"noor", &low));
        assert!(rank(&roles, b"noor", &low) < rank(&roles, b"sam", &high));
    }

    #[test]
    fn step5_sizes_and_timings() {
        // The filled 100-member variant is left to `main` (slow in debug).
        for (members, filled) in [(20, false), (100, false), (20, true)] {
            let m = measure(members, filled);
            print_measurements(&m);
            // Success criterion: an add commit for 100 members under 1 MB.
            assert!(m.add_commit_bytes < 1_000_000);
            assert!(m.batch_commit_bytes < 1_000_000);
            assert!(m.batch_welcome_bytes < 1_000_000);
            assert!(m.app_message_bytes > 1024);
        }
    }

    #[test]
    fn step6_hpke_xwing_roundtrip_2k() {
        let report = hpke_roundtrip(&[0xa5; 2048]);
        assert_eq!(report.public_key_bytes, XWING_PUBLIC_KEY_LEN);
        // X-Wing ciphertext: ML-KEM-768 (1088) + X25519 (32).
        assert_eq!(report.kem_output_bytes, 1120);
        // ChaCha20-Poly1305 adds a 16-byte tag.
        assert_eq!(report.ciphertext_bytes, 2048 + 16);
    }

    /// Re-signs a KeyPackage after replacing its X-Wing init key with a
    /// 32-byte one, as a malicious invitee could do with its own key.
    fn key_package_with_short_init_key(client: &Client) -> KeyPackage {
        let bytes = client.key_package().tls_serialize_detached().unwrap();
        // version (2) | ciphersuite (2) | init_key: varint 0x44C0 = 1216 | key
        assert_eq!(&bytes[4..6], &[0x44, 0xC0]);
        let rest_start = 6 + XWING_PUBLIC_KEY_LEN;
        // signature: varint 0x4040 = 64 | 64 bytes, at the very end
        let signature_start = bytes.len() - 66;
        assert_eq!(&bytes[signature_start..signature_start + 2], &[0x40, 0x40]);

        let mut tbs = bytes[..4].to_vec();
        tbs.push(32);
        tbs.extend_from_slice(&[7u8; 32]);
        tbs.extend_from_slice(&bytes[rest_start..signature_start]);
        // SignWithLabel(., "KeyPackageTBS", tbs), RFC 9420 section 5.1.2.
        let mut content = VLBytes::new(b"MLS 1.0 KeyPackageTBS".to_vec())
            .tls_serialize_detached()
            .unwrap();
        content.extend(VLBytes::new(tbs.clone()).tls_serialize_detached().unwrap());
        let signature = client.signer.sign(&content).unwrap();

        let mut forged = tbs;
        forged.extend(VLBytes::new(signature).tls_serialize_detached().unwrap());
        KeyPackageIn::tls_deserialize_exact(forged.as_slice())
            .unwrap()
            .validate(client.provider.crypto(), ProtocolVersion::Mls10)
            .expect("OpenMLS accepts the forged KeyPackage")
    }

    /// RUSTSEC-2026-0331 (libcrux-kem 0.0.9): decoding a short X-Wing public
    /// key panics. OpenMLS validates the forged KeyPackage (signature, leaf,
    /// lifetime) but not the init key length, so adding it crashes the adder.
    #[test]
    fn step7_short_xwing_key_in_key_package_panics_the_adder() {
        let mut c = room(&["kenji", "lina"]);
        let mallory = Client::new("yuki");
        let forged = key_package_with_short_init_key(&mallory);
        assert_eq!(forged.hpke_init_key().as_slice().len(), 32);
        let Client {
            provider,
            signer,
            group,
            ..
        } = &mut c[KENJI];
        let group = group.as_mut().unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.add_members(provider, signer, &[forged]).map(|_| ())
        }));
        // Err: the panic comes from inside the library, not from a returned
        // error (openmls 0.10.0-rc.3 with libcrux-kem 0.0.12 returns an error).
        match &outcome {
            Ok(result) => eprintln!("add_members returned: {result:?}"),
            Err(_) => eprintln!("add_members panicked"),
        }
        assert!(
            outcome.is_err(),
            "adding the forged KeyPackage did not panic"
        );
    }
}
