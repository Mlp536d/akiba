//! Checks on everything received over MLS, before OpenMLS acts on it: X-Wing
//! key sizes (RUSTSEC-2026-0331 in older libcrux), identities bound to their
//! signature keys, the two members of a conversation, allowed proposals and
//! senders. Nothing unknown passes: a new OpenMLS variant is refused. The
//! checks of a private room are in [`crate::room_checks`].

use std::collections::HashSet;

use akiba_proto::identity::PublicIdentity;
use akiba_proto::room::OpRefusal;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize, VLBytes};
use openmls::prelude::*;
use openmls::treesync::RatchetTree;
use openmls_traits::crypto::OpenMlsCrypto;

use crate::{MlsError, XWING_PUBLIC_KEY_LEN};

/// Kinds of MLS proposals, with `Unknown` for any variant OpenMLS may add.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProposalKind {
    Add,
    Remove,
    Update,
    PreSharedKey,
    ReInit,
    ExternalInit,
    GroupContextExtensions,
    SelfRemove,
    AppAck,
    Custom,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("HPKE public key of {len} bytes, not an X-Wing key")]
    ShortHpkeKey { len: usize },
    #[error("credential is not the signature key")]
    CredentialMismatch,
    #[error("identity key is invalid or weak")]
    BadIdentityKey,
    #[error("a member's identity changed")]
    IdentityChanged,
    #[error("the same identity appears twice")]
    DuplicateIdentity,
    #[error("unexpected member")]
    UnexpectedMember,
    #[error("a conversation has 2 members, not {0}")]
    WrongMemberCount(usize),
    #[error("sender is not a member")]
    ExternalSender,
    #[error("unsupported proposal: {0:?}")]
    Unsupported(ProposalKind),
    /// The rules of the room refuse the change ([`RoomState::apply`]).
    ///
    /// [`RoomState::apply`]: akiba_proto::room::RoomState::apply
    #[error("change refused: {0}")]
    Op(OpRefusal),
    /// The new room state is not the old one with its change applied.
    #[error("room state does not follow from its change")]
    StateMismatch,
    /// A room state that is missing or does not decode.
    #[error("room state is missing or malformed")]
    BadState,
    /// A group context other than the required capabilities and the state.
    #[error("unexpected group context")]
    UnexpectedContext,
    /// A leaf without exactly one well-formed member card.
    #[error("member card is missing or malformed")]
    BadCard,
    /// The members of the tree are not those of the room state.
    #[error("tree members differ from the room's")]
    MembersMismatch,
    /// The proposals of a commit are not those its change needs.
    #[error("proposals do not match the change")]
    WrongProposals,
    /// The change is claimed by someone other than its committer.
    #[error("change made in someone else's name")]
    WrongAuthor,
    /// A departure that does not remove the leaf of whoever asked for it.
    #[error("a departure must remove its sender's own leaf")]
    NotOwnLeaf,
    #[error("identity already in the room's table")]
    AlreadyInTable,
    #[error("identity already in the group")]
    AlreadyInTree,
    /// A commit certificate that is not signed by its committer, or does not
    /// match its commit, the chain or the group info it comes with.
    #[error("commit certificate does not match")]
    CertMismatch,
    /// A KeyPackage for a room that does not name this room, exactly once.
    #[error("key package is not for this room")]
    OtherRoom,
    /// A message whose signature is not its sender's: only its maker sends it.
    #[error("signature is not the sender's")]
    BadSignature,
}

pub fn kind_of(proposal: &Proposal) -> ProposalKind {
    #[allow(unreachable_patterns)]
    match proposal {
        Proposal::Add(_) => ProposalKind::Add,
        Proposal::Update(_) => ProposalKind::Update,
        Proposal::Remove(_) => ProposalKind::Remove,
        Proposal::PreSharedKey(_) => ProposalKind::PreSharedKey,
        Proposal::ReInit(_) => ProposalKind::ReInit,
        Proposal::ExternalInit(_) => ProposalKind::ExternalInit,
        Proposal::GroupContextExtensions(_) => ProposalKind::GroupContextExtensions,
        Proposal::SelfRemove => ProposalKind::SelfRemove,
        Proposal::Custom(_) => ProposalKind::Custom,
        // Variants behind OpenMLS features (AppDataUpdate, AppEphemeral) or
        // added later: refused like any unknown proposal.
        _ => ProposalKind::Unknown,
    }
}

/// In a conversation the two members only renew their own keys.
pub fn check_dm_kind(kind: ProposalKind) -> Result<(), Refusal> {
    match kind {
        ProposalKind::Update => Ok(()),
        other => Err(Refusal::Unsupported(other)),
    }
}

/// An X-Wing public key is exactly 1 216 bytes.
pub fn check_hpke_key(key: &[u8]) -> Result<(), Refusal> {
    if key.len() == XWING_PUBLIC_KEY_LEN {
        Ok(())
    } else {
        Err(Refusal::ShortHpkeKey { len: key.len() })
    }
}

/// The HPKE key at the start of `item`'s TLS encoding (a leaf encryption key,
/// or a parent node, whose first field it is): OpenMLS keeps the accessor
/// crate-private. An encoding that does not decode gives an empty key, which
/// `check_hpke_key` refuses.
pub(crate) fn leading_hpke_key(item: &impl Serialize) -> Vec<u8> {
    let Ok(encoded) = item.tls_serialize_detached() else {
        return Vec::new();
    };
    let mut reader = encoded.as_slice();
    VLBytes::tls_deserialize(&mut reader)
        .map(|key| key.as_slice().to_vec())
        .unwrap_or_default()
}

pub(crate) fn identity_from_key(key: &[u8]) -> Result<PublicIdentity, Refusal> {
    let bytes: [u8; 32] = key.try_into().map_err(|_| Refusal::BadIdentityKey)?;
    PublicIdentity::from_bytes(&bytes).map_err(|_| Refusal::BadIdentityKey)
}

/// The identity a leaf stands for: its basic credential must name its own
/// signature key, a valid Ed25519 key that is not of small order.
pub fn leaf_identity(leaf: &LeafNode) -> Result<PublicIdentity, Refusal> {
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| Refusal::CredentialMismatch)?;
    let key = leaf.signature_key().as_slice();
    if credential.identity() != key {
        return Err(Refusal::CredentialMismatch);
    }
    identity_from_key(key)
}

/// A received KeyPackage: both HPKE keys are X-Wing keys, then the leaf's identity.
pub fn check_key_package(key_package: &KeyPackage) -> Result<PublicIdentity, Refusal> {
    check_hpke_key(key_package.hpke_init_key().as_slice())?;
    check_hpke_key(&leading_hpke_key(key_package.leaf_node().encryption_key()))?;
    leaf_identity(key_package.leaf_node())
}

/// What the checks need from a ratchet tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeView {
    /// Encryption key of every non-blank node, leaves and parents.
    pub keys: Vec<Vec<u8>>,
    /// Identity of every leaf, in tree order.
    pub identities: Vec<PublicIdentity>,
}

impl TreeView {
    pub fn from_tree(tree: &RatchetTree) -> Result<TreeView, MlsError> {
        let mut view = TreeView::default();
        for node in tree.nodes() {
            match node {
                Node::LeafNode(leaf) => {
                    view.keys.push(leading_hpke_key(leaf.encryption_key()));
                    view.identities.push(leaf_identity(leaf)?);
                }
                Node::ParentNode(parent) => view.keys.push(leading_hpke_key(&**parent)),
            }
        }
        Ok(view)
    }
}

/// Every node key is an X-Wing key and no identity appears twice; returns the
/// leaves' identities.
pub fn check_tree(view: &TreeView) -> Result<Vec<PublicIdentity>, Refusal> {
    view.keys.iter().try_for_each(|key| check_hpke_key(key))?;
    let mut seen = HashSet::new();
    if !view.identities.iter().all(|id| seen.insert(*id)) {
        return Err(Refusal::DuplicateIdentity);
    }
    Ok(view.identities.clone())
}

/// The two members of a conversation, as this side expects them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmPair {
    pub me: PublicIdentity,
    pub peer: PublicIdentity,
}

impl DmPair {
    fn contains(&self, id: &PublicIdentity) -> bool {
        *id == self.me || *id == self.peer
    }
}

/// Exactly two leaves: `me` and the expected peer.
pub fn check_dm_members(identities: &[PublicIdentity], pair: &DmPair) -> Result<(), Refusal> {
    if identities.len() != 2 {
        return Err(Refusal::WrongMemberCount(identities.len()));
    }
    if !(identities.contains(&pair.me) && identities.contains(&pair.peer)) {
        return Err(Refusal::UnexpectedMember);
    }
    Ok(())
}

/// The identity of a member sender; anyone else is refused.
pub fn sender_identity(group: &MlsGroup, sender: &Sender) -> Result<PublicIdentity, Refusal> {
    match sender {
        Sender::Member(leaf) => {
            let credential = group.member(*leaf).ok_or(Refusal::UnexpectedMember)?;
            let basic = BasicCredential::try_from(credential.clone())
                .map_err(|_| Refusal::CredentialMismatch)?;
            identity_from_key(basic.identity())
        }
        Sender::External(_) | Sender::NewMemberProposal | Sender::NewMemberCommit => {
            Err(Refusal::ExternalSender)
        }
    }
}

/// A new leaf of `owner` (Update proposal or commit path): X-Wing key, same identity.
pub(crate) fn check_new_leaf(leaf: &LeafNode, owner: PublicIdentity) -> Result<(), Refusal> {
    check_hpke_key(&leading_hpke_key(leaf.encryption_key()))?;
    if leaf_identity(leaf)? != owner {
        return Err(Refusal::IdentityChanged);
    }
    Ok(())
}

/// A proposal received alone, checked before `store_pending_proposal`: sent by
/// one of the pair, an Update that keeps its sender's identity.
pub fn check_dm_proposal(
    group: &MlsGroup,
    proposal: &QueuedProposal,
    pair: &DmPair,
) -> Result<(), Refusal> {
    let sender = sender_identity(group, proposal.sender())?;
    if !pair.contains(&sender) {
        return Err(Refusal::UnexpectedMember);
    }
    check_dm_kind(kind_of(proposal.proposal()))?;
    if let Proposal::Update(update) = proposal.proposal() {
        check_new_leaf(update.leaf_node(), sender)?;
    }
    Ok(())
}

/// A staged commit, checked before `merge_staged_commit`: committed by one of
/// the pair, covering only Updates that keep their senders' identities, a
/// path leaf that keeps the committer's, and a resulting tree of X-Wing keys
/// with exactly the pair as members.
pub fn check_dm_commit(
    group: &MlsGroup,
    crypto: &impl OpenMlsCrypto,
    staged: &StagedCommit,
    sender: &Sender,
    pair: &DmPair,
) -> Result<(), MlsError> {
    let committer = sender_identity(group, sender)?;
    if !pair.contains(&committer) {
        return Err(Refusal::UnexpectedMember.into());
    }
    for proposal in staged.queued_proposals() {
        check_dm_proposal(group, proposal, pair)?;
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        check_new_leaf(leaf, committer)?;
    }
    // Whatever OpenMLS asks the application to verify must be one of the pair.
    for credential in staged.credentials_to_verify() {
        let basic = BasicCredential::try_from(credential.clone())
            .map_err(|_| Refusal::CredentialMismatch)?;
        if !pair.contains(&identity_from_key(basic.identity())?) {
            return Err(Refusal::IdentityChanged.into());
        }
    }
    let tree = staged
        .export_ratchet_tree(crypto, group.export_ratchet_tree())
        .map_err(|e| MlsError::openmls(&e))?
        // No tree: the commit removes this member.
        .ok_or(Refusal::Unsupported(ProposalKind::Remove))?;
    let identities = check_tree(&TreeView::from_tree(&tree)?)?;
    check_dm_members(&identities, pair)?;
    Ok(())
}
