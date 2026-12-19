mod common;

use akiba_mls::{MlsError, guard, load_group, restore, save_group, snapshot};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PW: &[u8] = b"correct horse";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The key as raw bytes and as OpenMLS's storage writes it (a JSON list).
fn forms(key: &[u8; 32]) -> [Vec<u8>; 2] {
    let json: Vec<String> = key.iter().map(|b| b.to_string()).collect();
    [key.to_vec(), json.join(",").into_bytes()]
}

#[test]
fn snapshot_roundtrip_restores_group() {
    let (mut kenji, mut lina) = common::kenji_and_lina();
    let group_id = lina.group.as_ref().unwrap().group_id().clone();
    let saved = snapshot(&lina.provider).unwrap();
    assert_eq!(
        *snapshot(&lina.provider).unwrap(),
        *saved,
        "snapshots are deterministic"
    );
    lina.group = None;
    lina.provider = restore(&saved).unwrap();
    lina.group = MlsGroup::load(lina.provider.storage(), &group_id).unwrap();
    assert!(lina.group.is_some());
    let to_lina = kenji.send(b"still there?");
    assert_eq!(lina.receive(&to_lina), b"still there?");
}

#[test]
fn restore_refuses_malformed_snapshots() {
    let (_kenji, lina) = common::kenji_and_lina();
    let saved = snapshot(&lina.provider).unwrap();
    let mut trailing = saved.to_vec();
    trailing.push(0);
    assert!(matches!(restore(&trailing), Err(MlsError::Damaged)));
    assert!(matches!(
        restore(&saved[..saved.len() - 1]),
        Err(MlsError::Damaged)
    ));
    // Two entries with the same key: not a snapshot this crate wrote.
    let twice =
        postcard::to_allocvec(&vec![(vec![1u8], vec![2u8]), (vec![1u8], vec![3u8])]).unwrap();
    assert!(matches!(restore(&twice), Err(MlsError::Damaged)));
    let unsorted =
        postcard::to_allocvec(&vec![(vec![2u8], vec![0u8]), (vec![1u8], vec![0u8])]).unwrap();
    assert!(matches!(restore(&unsorted), Err(MlsError::Damaged)));
    assert!(restore(&postcard::to_allocvec(&Vec::<(Vec<u8>, Vec<u8>)>::new()).unwrap()).is_ok());
}

#[test]
fn saved_group_is_sealed_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (mut kenji, mut lina) = common::kenji_and_lina();
    let lina_key = lina.identity.public().to_bytes();
    // The tree holds lina's identity key: the snapshot does contain it.
    let saved = snapshot(&lina.provider).unwrap();
    assert!(forms(&lina_key).iter().any(|f| contains(&saved, f)));
    let group_id = lina.group.as_ref().unwrap().group_id().clone();
    let slot = [7u8; 32];
    let store = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    store
        .update(|txn| save_group(txn, &slot, &lina.provider))
        .unwrap();
    drop(store);
    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(forms(&lina_key).iter().all(|f| !contains(&raw, f)));

    let store = EncryptedStore::open(dir.path(), PW).unwrap();
    assert!(load_group(&store, &[8u8; 32]).unwrap().is_none());
    lina.provider = load_group(&store, &slot).unwrap().unwrap();
    lina.group = MlsGroup::load(lina.provider.storage(), &group_id).unwrap();
    let to_lina = kenji.send(b"after a restart");
    assert_eq!(lina.receive(&to_lina), b"after a restart");
}

#[test]
fn guard_turns_a_panic_into_internal() {
    let caught: Result<(), MlsError> = guard(|| panic!("boom"));
    assert!(matches!(caught, Err(MlsError::Internal)));
    assert!(matches!(guard(|| Ok(5)), Ok(5)));
    let passed: Result<(), MlsError> = guard(|| Err(MlsError::Damaged));
    assert!(matches!(passed, Err(MlsError::Damaged)));
}
