mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use akiba_mls::checks::{
    DmPair, ProposalKind, Refusal, TreeView, check_dm_commit, check_dm_kind, check_dm_members,
    check_dm_proposal, check_hpke_key, check_key_package, check_tree,
};
use akiba_mls::{
    CIPHERSUITE, IdentitySigner, MlsError, Provider, XWING_PUBLIC_KEY_LEN, credential,
};
use akiba_proto::identity::Identity;
use common::{Member, forge, kenji_and_lina, kenji_and_lina_with};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

/// Checks the commit `bytes` as `receiver` would before merging it.
fn check_commit(receiver: &mut Member, sender: &Member, bytes: &[u8]) -> Result<(), MlsError> {
    let pair = receiver.pair_with(sender);
    let processed = receiver.process(bytes);
    let from = processed.sender().clone();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a commit");
    };
    check_dm_commit(
        receiver.group(),
        receiver.provider.crypto(),
        &staged,
        &from,
        &pair,
    )
}

/// Checks the standalone proposal `bytes` as `receiver` would before storing it.
fn check_proposal(receiver: &mut Member, sender: &Member, bytes: &[u8]) -> Result<(), Refusal> {
    let pair = receiver.pair_with(sender);
    let queued = match receiver.process(bytes).into_content() {
        ProcessedMessageContent::ProposalMessage(queued)
        | ProcessedMessageContent::ExternalJoinProposalMessage(queued) => queued,
        _ => panic!("expected a proposal"),
    };
    check_dm_proposal(receiver.group(), &queued, &pair)
}

fn refused(r: Result<(), MlsError>) -> Refusal {
    match r {
        Err(MlsError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Leaf parameters claiming `claimed` as identity, with the member's own key.
fn renamed(member: &Member, claimed: &[u8]) -> LeafNodeParameters {
    LeafNodeParameters::builder()
        .with_credential_with_key(CredentialWithKey {
            credential: BasicCredential::new(claimed.to_vec()).into(),
            signature_key: member.identity.public().to_bytes().to_vec().into(),
        })
        .build()
}

fn identities(n: u8) -> Vec<akiba_proto::identity::PublicIdentity> {
    (0..n).map(|_| Identity::generate().public()).collect()
}

#[test]
fn short_init_key_in_key_package_is_refused_without_panic() {
    let orin = Member::new();
    let forged = forge::key_package_with_short_init_key(&orin);
    let result = catch_unwind(AssertUnwindSafe(|| check_key_package(&forged)));
    assert!(matches!(result, Ok(Err(Refusal::ShortHpkeKey { len: 32 }))));
}

#[test]
fn short_leaf_key_in_key_package_is_refused() {
    let orin = Member::new();
    let forged = forge::key_package_with_short_leaf_key(&orin);
    assert_eq!(
        check_key_package(&forged),
        Err(Refusal::ShortHpkeKey { len: 32 })
    );
    let honest = orin.key_package();
    assert_eq!(check_key_package(&honest), Ok(orin.identity.public()));
}

#[test]
fn credential_other_than_signature_key_is_refused() {
    let orin = Member::new();
    let kp = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &orin.provider,
            &IdentitySigner::new(&orin.identity),
            CredentialWithKey {
                credential: BasicCredential::new(b"kenji".to_vec()).into(),
                signature_key: orin.identity.public().to_bytes().to_vec().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone();
    assert_eq!(check_key_package(&kp), Err(Refusal::CredentialMismatch));
}

#[test]
fn weak_identity_key_is_refused() {
    let orin = Member::new();
    let mut weak = [0u8; 32];
    weak[0] = 1;
    for key in [weak.to_vec(), vec![5u8; 33]] {
        let kp = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &orin.provider,
                &IdentitySigner::new(&orin.identity),
                CredentialWithKey {
                    credential: BasicCredential::new(key.clone()).into(),
                    signature_key: key.into(),
                },
            )
            .unwrap()
            .key_package()
            .clone();
        assert_eq!(check_key_package(&kp), Err(Refusal::BadIdentityKey));
    }
}

#[test]
fn update_changing_identity_is_refused() {
    let (mut kenji, mut lina) = kenji_and_lina();
    let claimed = kenji.identity.public().to_bytes();
    let proposal = lina.propose_update(renamed(&lina, &claimed));
    assert_eq!(
        check_proposal(&mut kenji, &lina, &proposal),
        Err(Refusal::CredentialMismatch)
    );
}

#[test]
fn commit_path_changing_identity_is_refused() {
    let (mut kenji, mut lina) = kenji_and_lina();
    let claimed = kenji.identity.public().to_bytes();
    let commit = lina.self_update(renamed(&lina, &claimed));
    assert_eq!(
        refused(check_commit(&mut kenji, &lina, &commit)),
        Refusal::CredentialMismatch
    );
}

#[test]
fn signature_key_rotation_is_refused() {
    let (mut kenji, mut lina) = kenji_and_lina();
    let next = Identity::generate();
    let next_signer = IdentitySigner::new(&next);
    let bundle = {
        let Member {
            identity,
            provider,
            group,
        } = &mut lina;
        group
            .as_mut()
            .unwrap()
            .self_update_with_new_signer(
                provider,
                &IdentitySigner::new(identity),
                NewSignerBundle {
                    signer: &next_signer,
                    credential_with_key: credential(&next.public()),
                },
                LeafNodeParameters::default(),
            )
            .unwrap()
    };
    let commit = bundle.commit().tls_serialize_detached().unwrap();
    assert_eq!(
        refused(check_commit(&mut kenji, &lina, &commit)),
        Refusal::IdentityChanged
    );
}

#[test]
fn check_tree_refuses_any_short_node_key() {
    let ids = identities(2);
    let mut view = TreeView {
        keys: vec![vec![0u8; XWING_PUBLIC_KEY_LEN]; 3],
        identities: ids.clone(),
    };
    assert_eq!(check_tree(&view), Ok(ids));
    view.keys[1] = vec![0u8; 32];
    assert_eq!(check_tree(&view), Err(Refusal::ShortHpkeKey { len: 32 }));
    assert_eq!(
        check_hpke_key(&[0u8; 1217]),
        Err(Refusal::ShortHpkeKey { len: 1217 })
    );
}

#[test]
fn check_tree_refuses_duplicate_identities() {
    let id = Identity::generate().public();
    let view = TreeView {
        keys: vec![vec![0u8; XWING_PUBLIC_KEY_LEN]; 3],
        identities: vec![id, id],
    };
    assert_eq!(check_tree(&view), Err(Refusal::DuplicateIdentity));
}

#[test]
fn dm_members_must_be_me_and_expected_peer() {
    let ids = identities(3);
    let pair = DmPair {
        me: ids[0],
        peer: ids[1],
    };
    assert_eq!(check_dm_members(&ids[..2], &pair), Ok(()));
    assert_eq!(check_dm_members(&[ids[1], ids[0]], &pair), Ok(()));
    assert_eq!(
        check_dm_members(&ids, &pair),
        Err(Refusal::WrongMemberCount(3))
    );
    assert_eq!(
        check_dm_members(&ids[..1], &pair),
        Err(Refusal::WrongMemberCount(1))
    );
    assert_eq!(
        check_dm_members(&[ids[0], ids[2]], &pair),
        Err(Refusal::UnexpectedMember)
    );
}

#[test]
fn every_unsupported_proposal_kind_is_refused() {
    use ProposalKind as K;
    for kind in [
        K::Add,
        K::Remove,
        K::PreSharedKey,
        K::ReInit,
        K::ExternalInit,
        K::GroupContextExtensions,
        K::SelfRemove,
        K::AppAck,
        K::Custom,
        K::Unknown,
    ] {
        assert_eq!(check_dm_kind(kind), Err(Refusal::Unsupported(kind)));
    }
    assert_eq!(check_dm_kind(K::Update), Ok(()));

    // End to end, where OpenMLS produces them.
    let (mut kenji, mut lina) = kenji_and_lina();
    let orin = Member::new();
    let orin_kp = orin.key_package();
    let add = kenji.commit_with(|b| b.propose_adds([orin_kp]));
    assert_eq!(
        refused(check_commit(&mut lina, &kenji, &add)),
        Refusal::Unsupported(K::Add)
    );

    let (mut kenji, mut lina) = kenji_and_lina();
    let lina_leaf = lina.group().own_leaf_index();
    let remove = kenji.commit_with(|b| b.propose_removals([lina_leaf]));
    assert_eq!(
        refused(check_commit(&mut lina, &kenji, &remove)),
        Refusal::Unsupported(K::Remove)
    );

    let (mut kenji, mut lina) = kenji_and_lina();
    let gce = kenji.commit_with(|b| {
        b.propose_group_context_extensions(Extensions::empty())
            .unwrap()
    });
    assert_eq!(
        refused(check_commit(&mut lina, &kenji, &gce)),
        Refusal::Unsupported(K::GroupContextExtensions)
    );

    // A conversation is pure ciphertext, where OpenMLS will not build a
    // SelfRemove (always public): a mixed group shows the check still refuses it.
    let (mut kenji, mut lina) = kenji_and_lina_with(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY);
    let self_remove = {
        let Member {
            identity,
            provider,
            group,
        } = &mut lina;
        group
            .as_mut()
            .unwrap()
            .leave_group_via_self_remove(provider, &IdentitySigner::new(identity))
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    };
    assert_eq!(
        check_proposal(&mut kenji, &lina, &self_remove),
        Err(Refusal::Unsupported(K::SelfRemove))
    );
}

#[test]
fn external_and_new_member_senders_are_refused() {
    // External commit: orin joins from kenji's GroupInfo.
    let (kenji, mut lina) = kenji_and_lina();
    let orin = Member::new();
    let group_info = kenji
        .group()
        .export_group_info(
            kenji.provider.crypto(),
            &IdentitySigner::new(&kenji.identity),
            true,
        )
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let MlsMessageBodyIn::GroupInfo(group_info) =
        MlsMessageIn::tls_deserialize_exact(group_info.as_slice())
            .unwrap()
            .extract()
    else {
        panic!("expected a GroupInfo");
    };
    let (_orin_group, bundle) = MlsGroup::external_commit_builder()
        .build_group(
            &orin.provider,
            group_info,
            credential(&orin.identity.public()),
        )
        .unwrap()
        .load_psks(orin.provider.storage())
        .unwrap()
        .build(
            orin.provider.rand(),
            orin.provider.crypto(),
            &IdentitySigner::new(&orin.identity),
            |_| true,
        )
        .unwrap()
        .finalize(&orin.provider)
        .unwrap();
    let external = bundle.commit().tls_serialize_detached().unwrap();
    assert_eq!(
        refused(check_commit(&mut lina, &kenji, &external)),
        Refusal::ExternalSender
    );

    // Join proposal: a new member proposes its own Add.
    let group = kenji.group();
    let join = JoinProposal::new::<<Provider as OpenMlsProvider>::StorageProvider>(
        orin.key_package(),
        group.group_id().clone(),
        group.epoch(),
        &IdentitySigner::new(&orin.identity),
    )
    .unwrap()
    .tls_serialize_detached()
    .unwrap();
    assert_eq!(
        check_proposal(&mut lina, &kenji, &join),
        Err(Refusal::ExternalSender)
    );
}

#[test]
fn honest_self_updates_pass() {
    let (mut kenji, mut lina) = kenji_and_lina();
    let commit = kenji.self_update(LeafNodeParameters::default());
    assert!(check_commit(&mut lina, &kenji, &commit).is_ok());

    let (mut kenji, mut lina) = kenji_and_lina();
    let commit = lina.self_update(LeafNodeParameters::default());
    assert!(check_commit(&mut kenji, &lina, &commit).is_ok());

    // lina proposes an Update, kenji checks then commits it, lina checks the commit.
    let (mut kenji, mut lina) = kenji_and_lina();
    let proposal = lina.propose_update(LeafNodeParameters::default());
    let pair = kenji.pair_with(&lina);
    let processed = kenji.process(&proposal);
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        panic!("expected a proposal");
    };
    assert_eq!(check_dm_proposal(kenji.group(), &queued, &pair), Ok(()));
    {
        let Member {
            provider, group, ..
        } = &mut kenji;
        group
            .as_mut()
            .unwrap()
            .store_pending_proposal(provider.storage(), *queued)
            .unwrap();
    }
    let commit = kenji.commit_with(|b| b.consume_proposal_store(true));
    assert!(check_commit(&mut lina, &kenji, &commit).is_ok());
}
