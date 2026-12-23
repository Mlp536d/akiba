use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PW: &[u8] = b"correct horse";

#[derive(Debug)]
enum TestError {
    Store,
    Stop,
}

impl From<StoreError> for TestError {
    fn from(_: StoreError) -> Self {
        TestError::Store
    }
}

#[test]
fn update_reads_its_own_writes() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    let seen = store
        .update(|txn| -> Result<_, StoreError> {
            txn.put(Table::Settings, b"k", b"v1")?;
            let first = txn.get(Table::Settings, b"k")?;
            assert!(txn.delete(Table::Settings, b"k")?);
            let after_delete = txn.get(Table::Settings, b"k")?;
            txn.put(Table::Settings, b"k", b"v2")?;
            Ok((first.map(|v| v.to_vec()), after_delete.is_none()))
        })
        .unwrap();
    assert_eq!(seen, (Some(b"v1".to_vec()), true));
    assert_eq!(
        store
            .get(Table::Settings, b"k")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"v2"
    );
}

#[test]
fn update_aborts_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    store.put(Table::Settings, b"kept", b"old").unwrap();
    let result = store.update(|txn| -> Result<(), TestError> {
        txn.put(Table::Settings, b"kept", b"new")?;
        txn.put(Table::Settings, b"other", b"x")?;
        Err(TestError::Stop)
    });
    assert!(matches!(result, Err(TestError::Stop)));
    assert_eq!(
        store
            .get(Table::Settings, b"kept")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"old"
    );
    assert!(store.get(Table::Settings, b"other").unwrap().is_none());
}

#[test]
fn concurrent_updates_do_not_lose_writes() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    store
        .put(Table::Settings, b"counter", &0u32.to_le_bytes())
        .unwrap();
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..100 {
                    store
                        .update(|txn| -> Result<(), StoreError> {
                            let v = txn.get(Table::Settings, b"counter")?.unwrap();
                            let n = u32::from_le_bytes(v.as_slice().try_into().unwrap());
                            txn.put(Table::Settings, b"counter", &(n + 1).to_le_bytes())
                        })
                        .unwrap();
                }
            });
        }
    });
    let v = store.get(Table::Settings, b"counter").unwrap().unwrap();
    assert_eq!(u32::from_le_bytes(v.as_slice().try_into().unwrap()), 200);
}
