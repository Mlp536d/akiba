mod common;

use std::cell::RefCell;
use std::time::{Duration, SystemTime};

use akiba_mls::checks::{Refusal, check_key_package};
use akiba_mls::dm::{DmGroup, MAX_PAST_EPOCHS, Opened, PADDING_SIZE};
use akiba_mls::{
    CIPHERSUITE, IdentitySigner, MlsError, Provider, XWING_PUBLIC_KEY_LEN, credential,
};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::RoomId;
use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use common::{Member, forge};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PW: &[u8] = b"correct horse";

struct Side {
    id: Identity,
    group: DmGroup,
}

/// kenji invites lina: lina sends her KeyPackage, kenji answers with the Welcome.
fn kenji_and_lina() -> (Side, Side) {
    let kenji = Identity::generate();
    let lina = Identity::generate();
    let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
    let (kenji_group, welcome) = DmGroup::create(&kenji, &key_package, None).unwrap();
    let lina_group = pending.finish(&lina, &welcome, kenji.public()).unwrap();
    (
        Side {
            id: kenji,
            group: kenji_group,
        },
        Side {
            id: lina,
            group: lina_group,
        },
    )
}

fn text(from: &mut Side, to: &mut Side, payload: &[u8]) -> PublicIdentity {
    let bytes = from.group.seal(&from.id, payload).unwrap();
    match to.group.open(&bytes).unwrap() {
        Opened::Application {
            sender,
            payload: got,
        } => {
            assert_eq!(got.as_slice(), payload);
            sender
        }
        Opened::Commit(_) => panic!("expected an application message"),
    }
}

/// `from` renews its keys, `to` checks and merges, `from` merges its own.
fn renew(from: &mut Side, to: &mut Side) -> [u8; 32] {
    let own = from.group.self_update(&from.id).unwrap();
    assert_eq!(own.epoch, from.group.epoch());
    let Opened::Commit(incoming) = to.group.open(&own.bytes).unwrap() else {
        panic!("expected a commit");
    };
    assert_eq!((incoming.epoch(), incoming.hash()), (own.epoch, own.hash));
    to.group.merge_incoming(incoming).unwrap();
    from.group.merge_own().unwrap();
    assert_eq!(from.group.epoch(), own.epoch + 1);
    assert_eq!(to.group.epoch(), own.epoch + 1);
    own.hash
}

fn store(dir: &tempfile::TempDir) -> EncryptedStore {
    EncryptedStore::create(dir.path(), PW, FAST).unwrap()
}

#[test]
fn dm_uses_xwing_and_1216_byte_keys() {
    assert_eq!((PADDING_SIZE, MAX_PAST_EPOCHS), (1024, 1));
    let lina = Identity::generate();
    let (_pending, bytes) = DmGroup::start_join(&lina).unwrap();
    let key_package = KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
        .unwrap()
        .validate(Provider::new().unwrap().crypto(), ProtocolVersion::Mls10)
        .unwrap();
    assert_eq!(key_package.ciphersuite(), CIPHERSUITE);
    assert_eq!(
        key_package.hpke_init_key().as_slice().len(),
        XWING_PUBLIC_KEY_LEN
    );
    assert_eq!(check_key_package(&key_package), Ok(lina.public()));

    let (mut kenji, mut lina) = kenji_and_lina();
    renew(&mut kenji, &mut lina);
    for side in [&kenji, &lina] {
        assert_eq!(side.group.ciphersuite(), CIPHERSUITE);
        let view = side.group.tree_view().unwrap();
        // Two leaves and, once a path was sent, their parent.
        assert_eq!(view.keys.len(), 3);
        assert!(view.keys.iter().all(|k| k.len() == XWING_PUBLIC_KEY_LEN));
    }
}

#[test]
fn messages_flow_both_ways_and_survive_reload() {
    let (kenji_dir, lina_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (kenji_store, lina_store) = (store(&kenji_dir), store(&lina_dir));
    let (mut kenji, mut lina) = kenji_and_lina();
    let key = kenji.group.key();
    assert_eq!(key, lina.group.key());
    assert_eq!(key, RoomId::direct(&kenji.id.public(), &lina.id.public()).0);
    assert_eq!(kenji.group.peer(), lina.id.public());
    assert_eq!(lina.group.peer(), kenji.id.public());

    text(&mut kenji, &mut lina, b"hi lina");
    text(&mut lina, &mut kenji, b"hi kenji");
    let hash = renew(&mut lina, &mut kenji);
    // kenji's next renewal is left pending across the restart.
    let pending = kenji.group.self_update(&kenji.id).unwrap();
    kenji_store.update(|txn| kenji.group.save(txn)).unwrap();
    lina_store.update(|txn| lina.group.save(txn)).unwrap();
    let epoch = kenji.group.epoch();
    drop((kenji_store, lina_store));

    let kenji_store = EncryptedStore::open(kenji_dir.path(), PW).unwrap();
    let lina_store = EncryptedStore::open(lina_dir.path(), PW).unwrap();
    let mut kenji = Side {
        group: DmGroup::load(&kenji_store, &key).unwrap().unwrap(),
        id: kenji.id,
    };
    let mut lina = Side {
        group: DmGroup::load(&lina_store, &key).unwrap().unwrap(),
        id: lina.id,
    };
    for side in [&kenji, &lina] {
        assert_eq!(side.group.epoch(), epoch);
        assert_eq!(side.group.last_commit_hash(), Some(hash));
    }
    assert_eq!(kenji.group.peer(), lina.id.public());

    assert_eq!(text(&mut kenji, &mut lina, b"back"), kenji.id.public());
    assert_eq!(text(&mut lina, &mut kenji, b"me too"), lina.id.public());
    let Opened::Commit(incoming) = lina.group.open(&pending.bytes).unwrap() else {
        panic!("expected the pending commit");
    };
    lina.group.merge_incoming(incoming).unwrap();
    kenji.group.merge_own().unwrap();
    assert_eq!(kenji.group.last_commit_hash(), Some(pending.hash));
    assert_eq!(lina.group.last_commit_hash(), Some(pending.hash));
    text(&mut kenji, &mut lina, b"new keys");
    text(&mut lina, &mut kenji, b"new keys too");
    assert!(DmGroup::load(&kenji_store, &[0u8; 32]).unwrap().is_none());
}

#[test]
fn ciphertext_length_hides_text_length() {
    let (kenji, _lina) = kenji_and_lina();
    let Side { id, mut group } = kenji;
    let mut len = |n: usize| group.seal(&id, &vec![b'a'; n]).unwrap().len();
    let short = len(1);
    assert_eq!(len(900), short);
    let long = len(1100) - short;
    assert!(long > 0 && long % PADDING_SIZE == 0, "{long}");
}

#[test]
fn forged_key_package_never_reaches_add_members() {
    let kenji = Identity::generate();
    let orin = Member::new();
    for forged in [
        forge::key_package_with_short_init_key(&orin),
        forge::key_package_with_short_leaf_key(&orin),
    ] {
        let bytes = forged.tls_serialize_detached().unwrap();
        assert!(matches!(
            DmGroup::create(&kenji, &bytes, None),
            Err(MlsError::Refused(Refusal::ShortHpkeKey { len: 32 }))
        ));
    }
    let honest = orin.key_package().tls_serialize_detached().unwrap();
    let lina = Identity::generate().public();
    assert!(matches!(
        DmGroup::create(&kenji, &honest, Some(lina)),
        Err(MlsError::Refused(Refusal::UnexpectedMember))
    ));
    let (_pending, own) = DmGroup::start_join(&kenji).unwrap();
    assert!(matches!(
        DmGroup::create(&kenji, &own, None),
        Err(MlsError::Refused(Refusal::DuplicateIdentity))
    ));
    for garbage in [&b""[..], &[0u8; 64], &honest[..honest.len() - 1]] {
        assert!(matches!(
            DmGroup::create(&kenji, garbage, None),
            Err(MlsError::Malformed)
        ));
    }
    assert!(DmGroup::create(&kenji, &honest, Some(orin.identity.public())).is_ok());
}

#[test]
fn welcome_from_unexpected_issuer_is_refused_and_nothing_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let lina_store = store(&dir);
    let lina = Identity::generate();
    let kenji = Identity::generate();
    let orin = Identity::generate();

    // orin answers the KeyPackage lina meant for kenji.
    let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
    let (_orin_group, welcome) = DmGroup::create(&orin, &key_package, None).unwrap();
    assert!(matches!(
        pending.finish(&lina, &welcome, kenji.public()),
        Err(MlsError::Refused(Refusal::UnexpectedMember))
    ));

    // kenji invites lina into a group that already holds orin.
    let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
    let mut kenji_member = Member {
        identity: kenji,
        provider: Provider::new().unwrap(),
        group: None,
    };
    kenji_member.create_group();
    kenji_member.add(Member::new().key_package());
    let key_package = KeyPackageIn::tls_deserialize_exact(key_package.as_slice())
        .unwrap()
        .validate(kenji_member.provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let welcome = kenji_member.add(key_package);
    assert!(matches!(
        pending.finish(&lina, &welcome, kenji_member.identity.public()),
        Err(MlsError::Refused(Refusal::WrongMemberCount(3)))
    ));

    // Not a Welcome at all.
    let (pending, _) = DmGroup::start_join(&lina).unwrap();
    assert!(matches!(
        pending.finish(&lina, &[1, 2, 3], orin.public()),
        Err(MlsError::Malformed)
    ));

    for peer in [kenji_member.identity.public(), orin.public()] {
        let key = RoomId::direct(&lina.public(), &peer).0;
        assert!(lina_store.get(Table::MlsState, &key).unwrap().is_none());
    }
}

#[test]
fn opened_sender_is_the_peer_identity() {
    let (mut kenji, mut lina) = kenji_and_lina();
    assert_eq!(
        text(&mut kenji, &mut lina, b"from kenji"),
        kenji.id.public()
    );
    assert_eq!(text(&mut lina, &mut kenji, b"from lina"), lina.id.public());
    // Opening one's own message is refused, it never comes back as the peer's.
    let own = kenji.group.seal(&kenji.id, b"echo").unwrap();
    assert!(kenji.group.open(&own).is_err());
    // A message of another conversation does not open here.
    let (mut sam, _yuki) = kenji_and_lina();
    let other = sam.group.seal(&sam.id, b"elsewhere").unwrap();
    assert!(lina.group.open(&other).is_err());
    text(&mut kenji, &mut lina, b"still fine");
}

#[test]
fn late_copy_of_an_old_commit_is_refused_without_side_effect() {
    let (mut kenji, mut lina) = kenji_and_lina();
    // Both renew at the same epoch; kenji's commit is merged on both sides.
    let lina_commit = lina.group.self_update(&lina.id).unwrap();
    let kenji_commit = kenji.group.self_update(&kenji.id).unwrap();
    let Opened::Commit(incoming) = lina.group.open(&kenji_commit.bytes).unwrap() else {
        panic!("expected a commit");
    };
    lina.group.merge_incoming(incoming).unwrap();
    kenji.group.merge_own().unwrap();
    let epoch = kenji.group.epoch();

    for (side, late) in [
        (&mut kenji, &lina_commit.bytes),
        (&mut lina, &kenji_commit.bytes),
    ] {
        let before = side.group.snapshot_for_tests();
        assert!(matches!(side.group.open(late), Err(MlsError::WrongEpoch)));
        assert_eq!(*side.group.snapshot_for_tests(), *before);
        assert_eq!(side.group.epoch(), epoch);
        assert_eq!(side.group.last_commit_hash(), Some(kenji_commit.hash));
    }
    // lina's own pending commit is gone with the merge.
    assert!(matches!(
        lina.group.merge_own(),
        Err(MlsError::NoPendingCommit)
    ));
    text(&mut kenji, &mut lina, b"after");
    text(&mut lina, &mut kenji, b"after too");
    renew(&mut lina, &mut kenji);
}

#[test]
fn panicking_group_becomes_broken() {
    let dir = tempfile::tempdir().unwrap();
    let kenji_store = store(&dir);
    let (mut kenji, mut lina) = kenji_and_lina();
    let to_kenji = lina.group.seal(&lina.id, b"hello").unwrap();
    kenji.group.panic_on_next_call();
    assert!(matches!(
        kenji.group.seal(&kenji.id, b"boom"),
        Err(MlsError::Internal)
    ));
    assert!(kenji.group.is_broken());
    assert!(matches!(kenji.group.open(&to_kenji), Err(MlsError::Broken)));
    assert!(matches!(
        kenji.group.seal(&kenji.id, b"again"),
        Err(MlsError::Broken)
    ));
    assert!(matches!(
        kenji.group.self_update(&kenji.id),
        Err(MlsError::Broken)
    ));
    assert!(matches!(
        kenji_store.update(|txn| kenji.group.save(txn)),
        Err(MlsError::Broken)
    ));
    assert!(
        DmGroup::load(&kenji_store, &kenji.group.key())
            .unwrap()
            .is_none()
    );
    // lina is unaffected.
    assert!(!lina.group.is_broken());
}

#[test]
fn open_never_panics() {
    let (mut kenji, lina) = kenji_and_lina();
    let valid = kenji.group.seal(&kenji.id, b"seed").unwrap();
    let lina = RefCell::new(lina);
    let config = Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    };
    let survives = |bytes: &[u8]| {
        let mut lina = lina.borrow_mut();
        let result = lina.group.open(bytes);
        prop_assert!(!matches!(
            result,
            Err(MlsError::Internal | MlsError::Broken)
        ));
        prop_assert!(!lina.group.is_broken());
        Ok(())
    };
    TestRunner::new(config.clone())
        .run(&vec(any::<u8>(), 0..4096), |bytes| survives(&bytes))
        .unwrap();
    // Valid framing, damaged content.
    TestRunner::new(config)
        .run(
            &(0..valid.len(), any::<u8>(), 0..valid.len()),
            |(at, byte, cut)| {
                let mut bytes = valid.clone();
                bytes[at] ^= byte | 1;
                bytes.truncate(cut.max(at + 1));
                survives(&bytes)
            },
        )
        .unwrap();
}

#[test]
fn welcome_with_another_group_id_length_is_refused() {
    let lina = Identity::generate();
    for len in [0usize, 31, 64] {
        let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
        let kenji = Identity::generate();
        let provider = Provider::new().unwrap();
        let signer = IdentitySigner::new(&kenji);
        let mut group = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(&vec![1; len]))
            .ciphersuite(CIPHERSUITE)
            .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build(&provider, &signer, credential(&kenji.public()))
            .unwrap();
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package.as_slice())
            .unwrap()
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        let (_, welcome, _) = group
            .add_members(&provider, &signer, &[key_package])
            .unwrap();
        let welcome = welcome.tls_serialize_detached().unwrap();
        assert!(
            matches!(
                pending.finish(&lina, &welcome, kenji.public()),
                Err(MlsError::Malformed)
            ),
            "len = {len}"
        );
    }
}

#[test]
fn commit_of_a_recreated_group_is_not_merged() {
    let kenji = Identity::generate();
    let lina = Identity::generate();
    let pair = || {
        let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
        let (k, welcome) = DmGroup::create(&kenji, &key_package, None).unwrap();
        (k, pending.finish(&lina, &welcome, kenji.public()).unwrap())
    };
    let (mut old_kenji, mut old_lina) = pair();
    let (_new_kenji, mut new_lina) = pair();
    assert_eq!(old_lina.key(), new_lina.key());
    assert_eq!(old_lina.epoch(), new_lina.epoch());
    assert_ne!(old_lina.group_id(), new_lina.group_id());
    let own = old_kenji.self_update(&kenji).unwrap();
    let Opened::Commit(incoming) = old_lina.open(&own.bytes).unwrap() else {
        panic!("expected a commit");
    };
    assert!(matches!(
        new_lina.merge_incoming(incoming),
        Err(MlsError::WrongEpoch)
    ));
    assert!(!new_lina.is_broken());
}

#[test]
fn commit_of_another_contact_with_the_same_group_id_is_not_merged() {
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
    let (_, welcome) = DmGroup::create(&kenji, &key_package, None).unwrap();
    let mut with_kenji = pending.finish(&lina, &welcome, kenji.public()).unwrap();

    // noor chooses the group id of the kenji-lina conversation.
    let (pending, key_package) = DmGroup::start_join(&lina).unwrap();
    let provider = Provider::new().unwrap();
    let signer = IdentitySigner::new(&noor);
    let mut noor_group = MlsGroup::builder()
        .with_group_id(GroupId::from_slice(&with_kenji.group_id()))
        .ciphersuite(CIPHERSUITE)
        .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build(&provider, &signer, credential(&noor.public()))
        .unwrap();
    let key_package = KeyPackageIn::tls_deserialize_exact(key_package.as_slice())
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let (_, welcome, _) = noor_group
        .add_members(&provider, &signer, &[key_package])
        .unwrap();
    noor_group.merge_pending_commit(&provider).unwrap();
    let welcome = welcome.tls_serialize_detached().unwrap();
    let mut with_noor = pending.finish(&lina, &welcome, noor.public()).unwrap();
    assert_eq!(with_noor.group_id(), with_kenji.group_id());
    assert_eq!(with_noor.epoch(), with_kenji.epoch());

    let commit = noor_group
        .self_update(&provider, &signer, LeafNodeParameters::default())
        .unwrap()
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    let Opened::Commit(incoming) = with_noor.open(&commit).unwrap() else {
        panic!("expected a commit");
    };
    assert!(matches!(
        with_kenji.merge_incoming(incoming),
        Err(MlsError::WrongEpoch)
    ));
    assert!(!with_kenji.is_broken());
}

#[test]
fn a_key_package_is_accepted_by_a_clock_days_off() {
    let lina = Identity::generate();
    let provider = Provider::new().unwrap();
    let (_pending, bytes) = DmGroup::start_join(&lina).unwrap();
    let key_package = KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let lifetime = key_package.life_time();
    assert!(lifetime.has_acceptable_range());
    // Tor itself refuses to work when the date is further off.
    let (now, off) = (SystemTime::now(), Duration::from_secs(3 * 24 * 3600));
    for clock in [now - off, now + off] {
        assert!(lifetime.validate_with_time(clock).is_ok(), "{lifetime:?}");
    }
}
