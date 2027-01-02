//! Checks of a private room, on top of [`crate::checks`]: the group context
//! (required capabilities and the room state, nothing else), the member cards,
//! the tree against the state, and every commit received before OpenMLS
//! applies it. A commit is accepted only if its new state is exactly the old
//! one with its change applied ([`RoomState::apply`]), and if its proposals are
//! exactly those that change needs.

use std::collections::BTreeSet;

use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::RoomId;
use akiba_proto::room::{OpRecord, RoomOp, RoomState};
use openmls::prelude::*;
use openmls::treesync::RatchetTree;
use openmls_traits::crypto::OpenMlsCrypto;

use crate::MlsError;
use crate::card::{
    BINDING_EXTENSION, CARD_EXTENSION, MemberCard, STATE_EXTENSION, check_binding_in, leaf_card,
};
use crate::checks::{
    ProposalKind, Refusal, TreeView, check_key_package, check_new_leaf, check_tree,
    identity_from_key, kind_of, sender_identity,
};

/// In a room, a commit carries at most a state change, with the Add or the
/// Remove that change needs. Anything else is refused.
pub fn check_room_kind(kind: ProposalKind) -> Result<(), Refusal> {
    match kind {
        ProposalKind::Add | ProposalKind::Remove | ProposalKind::GroupContextExtensions => Ok(()),
        other => Err(Refusal::Unsupported(other)),
    }
}

/// `who` is not a member of the room's table.
pub fn check_not_in_table(who: &PublicIdentity, state: &RoomState) -> Result<(), Refusal> {
    if state.members.iter().any(|m| m.who == *who) {
        return Err(Refusal::AlreadyInTable);
    }
    Ok(())
}

/// `who` has no leaf in the tree.
pub fn check_not_in_tree(who: &PublicIdentity, tree: &TreeView) -> Result<(), Refusal> {
    if tree.identities.contains(who) {
        return Err(Refusal::AlreadyInTree);
    }
    Ok(())
}

/// The required capabilities of a room made with version 3 or later: the
/// state, card and binding extensions.
pub fn required_capabilities() -> RequiredCapabilitiesExtension {
    RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(STATE_EXTENSION),
            ExtensionType::Unknown(CARD_EXTENSION),
            ExtensionType::Unknown(BINDING_EXTENSION),
        ],
        &[],
        &[],
    )
}

/// Those of a room made before version 3, which it keeps: its leaves may not
/// support the binding. Every member still checks the binding of each Add
/// ([`check_proposals`]).
pub fn legacy_required_capabilities() -> RequiredCapabilitiesExtension {
    RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(STATE_EXTENSION),
            ExtensionType::Unknown(CARD_EXTENSION),
        ],
        &[],
        &[],
    )
}

/// The group context of a new room holding `state`.
pub fn admitted_context(state: &RoomState) -> Result<Extensions<GroupContext>, Refusal> {
    context_with(required_capabilities(), state)
}

/// The group context of a room whose context is now `current`, holding
/// `state`: the room keeps its required capabilities.
pub fn next_context(
    current: &Extensions<GroupContext>,
    state: &RoomState,
) -> Result<Extensions<GroupContext>, Refusal> {
    context_with(requirements(current)?, state)
}

/// The group context a build before version 3 gave a room holding `state`.
#[cfg(feature = "test-hooks")]
pub fn legacy_context(state: &RoomState) -> Result<Extensions<GroupContext>, Refusal> {
    context_with(legacy_required_capabilities(), state)
}

fn context_with(
    required: RequiredCapabilitiesExtension,
    state: &RoomState,
) -> Result<Extensions<GroupContext>, Refusal> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required),
        Extension::Unknown(STATE_EXTENSION, UnknownExtension(state.encode())),
    ])
    .map_err(|_| Refusal::BadState)
}

/// The required capabilities of an admitted context.
fn requirements(
    extensions: &Extensions<GroupContext>,
) -> Result<RequiredCapabilitiesExtension, Refusal> {
    check_context(extensions)?;
    extensions
        .iter()
        .find_map(|e| match e {
            Extension::RequiredCapabilities(c) => Some(c.clone()),
            _ => None,
        })
        .ok_or(Refusal::UnexpectedContext)
}

/// A commit keeps the required capabilities of the room.
fn check_same_requirements(
    current: &Extensions<GroupContext>,
    next: &Extensions<GroupContext>,
) -> Result<(), Refusal> {
    if requirements(current)?.extension_types() != requirements(next)?.extension_types() {
        return Err(Refusal::UnexpectedContext);
    }
    Ok(())
}

/// The room of a group: [`RoomId::private`] of its group id.
fn room_of(group: &MlsGroup) -> Result<RoomId, Refusal> {
    let id: [u8; 32] = group
        .group_id()
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::UnexpectedContext)?;
    Ok(RoomId::private(&id))
}

/// The state of an admitted context: exactly the required capabilities of a
/// room, of this version or of one before, and a state that decodes.
pub fn check_context(extensions: &Extensions<GroupContext>) -> Result<RoomState, Refusal> {
    let mut capabilities = None;
    let mut state = None;
    for extension in extensions.iter() {
        match extension {
            Extension::RequiredCapabilities(c) if capabilities.is_none() => capabilities = Some(c),
            Extension::Unknown(STATE_EXTENSION, UnknownExtension(bytes)) if state.is_none() => {
                state = Some(bytes)
            }
            _ => return Err(Refusal::UnexpectedContext),
        }
    }
    let (Some(capabilities), Some(state)) = (capabilities, state) else {
        return Err(Refusal::UnexpectedContext);
    };
    let known = [required_capabilities(), legacy_required_capabilities()]
        .iter()
        .any(|expected| capabilities.extension_types() == expected.extension_types());
    if !known
        || !capabilities.proposal_types().is_empty()
        || !capabilities.credential_types().is_empty()
    {
        return Err(Refusal::UnexpectedContext);
    }
    RoomState::decode(state).map_err(|_| Refusal::BadState)
}

/// Every node key is an X-Wing key, no identity appears twice, every leaf holds
/// a valid card, and the leaves are exactly the members of `state`. Returns the
/// cards, in tree order.
pub fn check_room_tree(
    tree: &RatchetTree,
    state: &RoomState,
) -> Result<Vec<(PublicIdentity, MemberCard)>, MlsError> {
    let identities = check_tree(&TreeView::from_tree(tree)?)?;
    let cards = tree_cards(tree)?;
    let leaves: BTreeSet<[u8; 32]> = identities.iter().map(|id| id.to_bytes()).collect();
    let members: BTreeSet<[u8; 32]> = state.members.iter().map(|m| m.who.to_bytes()).collect();
    if leaves != members || identities.len() != state.members.len() {
        return Err(Refusal::MembersMismatch.into());
    }
    Ok(cards)
}

/// The identity and card of every leaf, in tree order.
pub fn tree_cards(tree: &RatchetTree) -> Result<Vec<(PublicIdentity, MemberCard)>, Refusal> {
    tree.nodes()
        .filter_map(|node| match node {
            Node::LeafNode(leaf) => Some(leaf),
            Node::ParentNode(_) => None,
        })
        .map(|leaf| Ok((crate::checks::leaf_identity(leaf)?, leaf_card(leaf)?)))
        .collect()
}

/// The identity of the leaf at `index` in the current group.
fn leaf_owner(group: &MlsGroup, index: LeafNodeIndex) -> Result<PublicIdentity, Refusal> {
    sender_identity(group, &Sender::Member(index))
}

/// A standalone proposal, checked before it is stored: a member asking to
/// leave, by removing its own leaf, which the rules allow. Returns who leaves.
pub fn check_leave_proposal(
    group: &MlsGroup,
    proposal: &QueuedProposal,
    state: &RoomState,
) -> Result<PublicIdentity, Refusal> {
    let who = sender_identity(group, proposal.sender())?;
    let kind = kind_of(proposal.proposal());
    let (Proposal::Remove(remove), Sender::Member(from)) = (proposal.proposal(), proposal.sender())
    else {
        return Err(Refusal::Unsupported(kind));
    };
    if remove.removed() != *from {
        return Err(Refusal::NotOwnLeaf);
    }
    state.apply(who, &RoomOp::Leave(who)).map_err(Refusal::Op)?;
    Ok(who)
}

/// What a commit that passed [`check_room_commit`] does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedCommit {
    pub committer: PublicIdentity,
    /// The state change, `None` for a renewal of the committer's keys.
    pub change: Option<OpRecord>,
    /// The commit removes this member from the room.
    pub removes_me: bool,
    /// The state after the commit.
    pub state: RoomState,
    /// A member coming back by an external commit ([`check_external_commit`]).
    pub external: bool,
}

/// A staged commit, checked before `merge_staged_commit`:
/// 1. committed by a member, no other kind of sender;
/// 2. without a state change: no proposal at all, only the committer's path,
///    which keeps its identity;
/// 3. with one: a single change, the new state exactly `state.apply(author, op)`,
///    `author` the committer, except for a departure, whose author is the
///    member whose referenced Remove takes out its own leaf;
/// 4. an Add exactly for the identity added, a Remove exactly for the member a
///    Kick, a Ban or a departure takes out, nothing else;
/// 5. the resulting tree: X-Wing keys, no identity twice, a valid card in each
///    leaf, its members exactly those of the new state.
///
/// The only other sender admitted is a member coming back by an external
/// commit: see [`check_external_commit`].
pub fn check_room_commit(
    group: &MlsGroup,
    crypto: &impl OpenMlsCrypto,
    staged: &StagedCommit,
    sender: &Sender,
    state: &RoomState,
    me: PublicIdentity,
) -> Result<CheckedCommit, MlsError> {
    if *sender == Sender::NewMemberCommit {
        return check_external_commit(group, crypto, staged, state, me);
    }
    let committer = sender_identity(group, sender)?;
    if state.role(&committer).is_none() {
        return Err(Refusal::UnexpectedMember.into());
    }

    let mut context_change = None;
    let mut adds = Vec::new();
    let mut removes = Vec::new();
    for proposal in staged.queued_proposals() {
        check_room_kind(kind_of(proposal.proposal()))?;
        let by_committer = proposal.sender() == sender
            && proposal.proposal_or_ref_type() == ProposalOrRefType::Proposal;
        match proposal.proposal() {
            Proposal::GroupContextExtensions(_) => {
                if !by_committer || context_change.replace(()).is_some() {
                    return Err(Refusal::WrongProposals.into());
                }
            }
            Proposal::Add(add) => adds.push(add.key_package()),
            Proposal::Remove(remove) => removes.push((proposal, remove.removed())),
            other => return Err(Refusal::Unsupported(kind_of(other)).into()),
        }
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        check_new_leaf(leaf, committer)?;
        leaf_card(leaf)?;
    }
    let next = check_context(staged.group_context().extensions())?;
    check_same_requirements(group.extensions(), staged.group_context().extensions())?;

    let change = match context_change {
        None => {
            if !adds.is_empty() || !removes.is_empty() {
                return Err(Refusal::WrongProposals.into());
            }
            if next != *state {
                return Err(Refusal::StateMismatch.into());
            }
            None
        }
        Some(()) => {
            let record = next.last.clone().ok_or(Refusal::StateMismatch)?;
            if Some(next.rev) != state.rev.checked_add(1) {
                return Err(Refusal::StateMismatch.into());
            }
            let author = match &record.op {
                RoomOp::Leave(who) => {
                    let [(proposal, removed)] = removes.as_slice() else {
                        return Err(Refusal::WrongProposals.into());
                    };
                    let Sender::Member(from) = proposal.sender() else {
                        return Err(Refusal::ExternalSender.into());
                    };
                    // The leaf removed is the leaf that asked, never the
                    // committer's own proposal.
                    if from != removed
                        || proposal.proposal_or_ref_type() != ProposalOrRefType::Reference
                    {
                        return Err(Refusal::NotOwnLeaf.into());
                    }
                    let leaver = leaf_owner(group, *from)?;
                    if leaver != record.author || *who != leaver {
                        return Err(Refusal::NotOwnLeaf.into());
                    }
                    leaver
                }
                _ => {
                    if record.author != committer {
                        return Err(Refusal::WrongAuthor.into());
                    }
                    committer
                }
            };
            let expected = state.apply(author, &record.op).map_err(Refusal::Op)?;
            if expected != next {
                return Err(Refusal::StateMismatch.into());
            }
            check_proposals(group, state, &record.op, &adds, &removes, sender)?;
            Some(record)
        }
    };

    // Whatever OpenMLS asks the application to verify is a member after the commit.
    check_credentials(staged, &next)?;
    let tree = staged
        .export_ratchet_tree(crypto, group.export_ratchet_tree())
        .map_err(|e| MlsError::openmls(&e))?;
    let removes_me = match tree {
        Some(tree) => {
            check_room_tree(&tree, &next)?;
            false
        }
        // No tree: the commit takes this member out, which the state must say.
        None => {
            if next.role(&me).is_some() {
                return Err(Refusal::MembersMismatch.into());
            }
            true
        }
    };
    Ok(CheckedCommit {
        committer,
        change,
        removes_me,
        state: next,
        external: false,
    })
}

/// Whatever OpenMLS asks the application to verify is a member of `next`.
fn check_credentials(staged: &StagedCommit, next: &RoomState) -> Result<(), Refusal> {
    for credential in staged.credentials_to_verify() {
        let basic = BasicCredential::try_from(credential.clone())
            .map_err(|_| Refusal::CredentialMismatch)?;
        if next.role(&identity_from_key(basic.identity())?).is_none() {
            return Err(Refusal::IdentityChanged);
        }
    }
    Ok(())
}

/// An external commit (`Sender::NewMemberCommit`), checked before
/// `merge_staged_commit`: a member of the room, other than this one, coming
/// back with a new leaf (X-Wing key, valid card). Its proposals, all by value,
/// are exactly one ExternalInit and one Remove of the leaf that carries the
/// same identity as the new one: it adds nobody and takes nobody else out. The
/// state is unchanged and the resulting tree is checked like any other.
pub fn check_external_commit(
    group: &MlsGroup,
    crypto: &impl OpenMlsCrypto,
    staged: &StagedCommit,
    state: &RoomState,
    me: PublicIdentity,
) -> Result<CheckedCommit, MlsError> {
    let leaf = staged
        .update_path_leaf_node()
        .ok_or(Refusal::WrongProposals)?;
    let committer = crate::checks::leaf_identity(leaf)?;
    if state.role(&committer).is_none() || committer == me {
        return Err(Refusal::UnexpectedMember.into());
    }
    check_new_leaf(leaf, committer)?;
    leaf_card(leaf)?;

    let mut inits = 0usize;
    let mut removed = Vec::new();
    for proposal in staged.queued_proposals() {
        if proposal.proposal_or_ref_type() != ProposalOrRefType::Proposal
            || *proposal.sender() != Sender::NewMemberCommit
        {
            return Err(Refusal::WrongProposals.into());
        }
        match proposal.proposal() {
            Proposal::ExternalInit(_) => inits += 1,
            Proposal::Remove(remove) => removed.push(remove.removed()),
            other => return Err(Refusal::Unsupported(kind_of(other)).into()),
        }
    }
    let ([old_leaf], 1) = (removed.as_slice(), inits) else {
        return Err(Refusal::WrongProposals.into());
    };
    if leaf_owner(group, *old_leaf)? != committer {
        return Err(Refusal::WrongProposals.into());
    }

    let next = check_context(staged.group_context().extensions())?;
    check_same_requirements(group.extensions(), staged.group_context().extensions())?;
    if next != *state {
        return Err(Refusal::StateMismatch.into());
    }
    check_credentials(staged, &next)?;
    let tree = staged
        .export_ratchet_tree(crypto, group.export_ratchet_tree())
        .map_err(|e| MlsError::openmls(&e))?
        // No tree would mean this member is taken out, which only its own leaf's
        // Remove does, and the committer is someone else.
        .ok_or(Refusal::MembersMismatch)?;
    check_room_tree(&tree, &next)?;
    Ok(CheckedCommit {
        committer,
        change: None,
        removes_me: false,
        state: next,
        external: true,
    })
}

/// Rule 4: the Add and Remove proposals `op` needs, and no other.
fn check_proposals(
    group: &MlsGroup,
    state: &RoomState,
    op: &RoomOp,
    adds: &[&KeyPackage],
    removes: &[(&QueuedProposal, LeafNodeIndex)],
    sender: &Sender,
) -> Result<(), MlsError> {
    match op {
        RoomOp::Add { who, .. } => {
            let ([key_package], []) = (adds, removes) else {
                return Err(Refusal::WrongProposals.into());
            };
            if check_key_package(key_package)? != *who {
                return Err(Refusal::WrongProposals.into());
            }
            check_binding_in(key_package, room_of(group)?, state)?;
            leaf_card(key_package.leaf_node())?;
            check_not_in_table(who, state)?;
            check_not_in_tree(who, &TreeView::from_tree(&group.export_ratchet_tree())?)?;
        }
        RoomOp::Kick(who) | RoomOp::Ban { who, .. } | RoomOp::Leave(who)
            if state.role(who).is_some() =>
        {
            let ([], [(proposal, removed)]) = (adds, removes) else {
                return Err(Refusal::WrongProposals.into());
            };
            if leaf_owner(group, *removed)? != *who {
                return Err(Refusal::WrongProposals.into());
            }
            let by_committer = proposal.sender() == sender
                && proposal.proposal_or_ref_type() == ProposalOrRefType::Proposal;
            if !matches!(op, RoomOp::Leave(_)) && !by_committer {
                return Err(Refusal::WrongProposals.into());
            }
        }
        _ => {
            if !adds.is_empty() || !removes.is_empty() {
                return Err(Refusal::WrongProposals.into());
            }
        }
    }
    Ok(())
}
