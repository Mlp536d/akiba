use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError, WriteOp};
use std::fs;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PW: &[u8] = b"correct horse";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn create_then_reopen_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Contacts, b"kenji", b"contact data").unwrap();
    drop(s);
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert_eq!(
        &*s.get(Table::Contacts, b"kenji").unwrap().unwrap(),
        b"contact data"
    );
    assert!(s.delete(Table::Contacts, b"kenji").unwrap());
    assert!(s.get(Table::Contacts, b"kenji").unwrap().is_none());
}

#[test]
fn wrong_password_then_right_password() {
    let dir = tempfile::tempdir().unwrap();
    EncryptedStore::create(dir.path(), PW, FAST)
        .unwrap()
        .put(Table::Settings, b"k", b"v")
        .unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), b"wrong horse"),
        Err(StoreError::WrongPassword)
    ));
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert_eq!(&*s.get(Table::Settings, b"k").unwrap().unwrap(), b"v");
}

#[test]
fn create_twice_and_open_missing_fail() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::NotFound)
    ));
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    assert!(matches!(
        EncryptedStore::create(dir.path(), PW, FAST),
        Err(StoreError::AlreadyExists)
    ));
}

#[test]
fn second_open_while_first_is_alive_fails() {
    let dir = tempfile::tempdir().unwrap();
    let first = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::AlreadyOpen)
    ));
    drop(first);
    assert!(EncryptedStore::open(dir.path(), PW).is_ok());
}

#[test]
fn nothing_readable_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(
        Table::Contacts,
        b"contact:kenji",
        b"kenji-secret-marker-1234",
    )
    .unwrap();
    drop(s);
    let raw = fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(!contains(&raw, b"kenji"));
    assert!(!contains(&raw, b"secret-marker"));
    assert!(!contains(&raw, b"contact"));
}

#[test]
fn write_batch_applies_all_operations() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Settings, b"old", b"x").unwrap();
    s.write_batch(&[
        WriteOp::Put(Table::Settings, b"a", b"1"),
        WriteOp::Put(Table::Settings, b"b", b"2"),
        WriteOp::Delete(Table::Settings, b"old"),
    ])
    .unwrap();
    assert!(s.get(Table::Settings, b"a").unwrap().is_some());
    assert!(s.get(Table::Settings, b"b").unwrap().is_some());
    assert!(s.get(Table::Settings, b"old").unwrap().is_none());
}

#[test]
fn truncated_file_is_reported_as_corrupted() {
    let dir = tempfile::tempdir().unwrap();
    EncryptedStore::create(dir.path(), PW, FAST)
        .unwrap()
        .put(Table::Settings, b"k", b"v")
        .unwrap();
    let path = dir.path().join("profile.redb");
    let len = fs::metadata(&path).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(len / 2)
        .unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
}

#[test]
fn garbage_file_is_reported_as_corrupted() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("profile.redb"), vec![0x5Au8; 4096]).unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
}

#[test]
fn create_makes_missing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("a").join("b");
    assert!(EncryptedStore::create(&nested, PW, FAST).is_ok());
}

#[test]
fn absurd_stored_kdf_params_are_corrupted_quickly() {
    use redb::{Database, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    {
        let db = Database::open(dir.path().join("profile.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
            let mut t = tx.open_table(meta).unwrap();
            let mut kdf = Vec::new();
            kdf.extend_from_slice(&u32::MAX.to_le_bytes());
            kdf.extend_from_slice(&1u32.to_le_bytes());
            kdf.extend_from_slice(&1u32.to_le_bytes());
            t.insert("kdf", kdf.as_slice()).unwrap();
        }
        tx.commit().unwrap();
    }
    let start = std::time::Instant::now();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn missing_check_row_is_corrupted() {
    use redb::{Database, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    {
        let db = Database::open(dir.path().join("profile.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
            let mut t = tx.open_table(meta).unwrap();
            assert!(t.remove("check").unwrap().is_some());
        }
        tx.commit().unwrap();
    }
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
}

#[test]
fn short_check_row_is_corrupted() {
    use redb::{Database, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    {
        let db = Database::open(dir.path().join("profile.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
            let mut t = tx.open_table(meta).unwrap();
            t.insert("check", [0u8; 10].as_slice()).unwrap();
        }
        tx.commit().unwrap();
    }
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
}

#[test]
fn write_op_debug_hides_plaintext() {
    let put = format!(
        "{:?}",
        WriteOp::Put(Table::Settings, b"kenji-key", b"lina-secret-value")
    );
    let del = format!("{:?}", WriteOp::Delete(Table::Settings, b"kenji-key"));
    for text in [put, del] {
        assert!(!text.contains("kenji") && !text.contains("lina") && !text.contains("secret"));
        assert!(!text.contains("107")); // no byte dump of 'k'
    }
    assert_eq!(
        format!(
            "{:?}",
            WriteOp::Put(Table::Settings, b"abc", b"0123456789ab")
        ),
        "Put(Settings, key: 3 bytes, value: 12 bytes)"
    );
}

#[cfg(windows)]
#[test]
fn sharing_violation_is_io_not_corrupted() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    // Hold the file with no sharing at all.
    let _held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(dir.path().join("profile.redb"))
        .unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn create_refuses_unusable_kdf_params_without_touching_the_disk() {
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("profile");
    let bad = KdfParams {
        m_cost_kib: u32::MAX,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        EncryptedStore::create(&target, PW, bad),
        Err(StoreError::InvalidKdfParams)
    ));
    assert!(!target.exists());
}

#[test]
fn out_of_memory_maps_to_io() {
    use akiba_store::kdf::KdfError;
    assert!(matches!(
        StoreError::from(KdfError::OutOfMemory),
        StoreError::Io(e) if e.kind() == std::io::ErrorKind::OutOfMemory
    ));
    assert!(matches!(
        StoreError::from(KdfError::InvalidParams),
        StoreError::InvalidKdfParams
    ));
}

#[test]
fn missing_records_table_is_corrupted() {
    use redb::{Database, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    {
        let db = Database::open(dir.path().join("profile.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");
        assert!(tx.delete_table(records).unwrap());
        tx.commit().unwrap();
    }
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
}

#[test]
fn create_errors_are_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let held = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    assert!(matches!(
        EncryptedStore::create(dir.path(), PW, FAST),
        Err(StoreError::AlreadyOpen)
    ));
    drop(held);
    assert!(matches!(
        EncryptedStore::create(dir.path(), PW, FAST),
        Err(StoreError::AlreadyExists)
    ));
    let file = dir.path().join("not-a-dir");
    fs::write(&file, b"x").unwrap();
    assert!(matches!(
        EncryptedStore::create(&file, PW, FAST),
        Err(StoreError::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn unreadable_dir_is_io_not_not_found() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("profile");
    drop(EncryptedStore::create(&dir, PW, FAST).unwrap());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    // Root ignores permission bits: then there is nothing to check.
    let bits_enforced = fs::read_dir(&dir).is_err();
    let result = EncryptedStore::open(&dir, PW);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    if bits_enforced {
        assert!(matches!(result, Err(StoreError::Io(_))), "{result:?}");
    }
}

fn meta_put(dir: &std::path::Path, name: &str, value: &[u8]) {
    use redb::{Database, TableDefinition};
    let db = Database::open(dir.join("profile.redb")).unwrap();
    let tx = db.begin_write().unwrap();
    {
        let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
        tx.open_table(meta).unwrap().insert(name, value).unwrap();
    }
    tx.commit().unwrap();
}

fn meta_get(dir: &std::path::Path, name: &str) -> Vec<u8> {
    use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
    let db = Database::open(dir.join("profile.redb")).unwrap();
    let tx = db.begin_read().unwrap();
    let meta: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
    let t = tx.open_table(meta).unwrap();
    t.get(name).unwrap().unwrap().value().to_vec()
}

fn sealed_records(dir: &std::path::Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
    let db = Database::open(dir.join("profile.redb")).unwrap();
    let tx = db.begin_read().unwrap();
    let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");
    let t = tx.open_table(records).unwrap();
    t.iter()
        .unwrap()
        .map(|e| {
            let (k, v) = e.unwrap();
            (k.value().to_vec(), v.value().to_vec())
        })
        .collect()
}

#[test]
fn meta_holds_format_2_and_a_72_byte_wrap() {
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    assert_eq!(meta_get(dir.path(), "format"), 2u16.to_le_bytes());
    assert_eq!(meta_get(dir.path(), "wrap").len(), 72);
}

#[test]
fn failed_create_leaves_no_file() {
    use akiba_store::record::MAX_VALUE_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let big = vec![0u8; MAX_VALUE_BYTES + 1];
    let result = EncryptedStore::create_with(
        dir.path(),
        PW,
        FAST,
        &[
            WriteOp::Put(Table::Settings, b"small", b"x"),
            WriteOp::Put(Table::Settings, b"big", &big),
        ],
    );
    assert!(result.is_err());
    assert!(!dir.path().join("profile.redb").exists());
    assert!(!dir.path().join("profile.redb.partial").exists());
}

#[test]
fn create_with_writes_initial_records() {
    let dir = tempfile::tempdir().unwrap();
    drop(
        EncryptedStore::create_with(
            dir.path(),
            PW,
            FAST,
            &[WriteOp::Put(Table::Settings, b"a", b"1")],
        )
        .unwrap(),
    );
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert_eq!(
        s.get(Table::Settings, b"a").unwrap().unwrap().as_slice(),
        b"1"
    );
}

#[test]
fn leftover_partial_file_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("profile.redb.partial"), b"half written").unwrap();
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::NotFound)
    ));
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    assert!(!dir.path().join("profile.redb.partial").exists());
    assert!(EncryptedStore::open(dir.path(), PW).is_ok());
}

#[test]
fn change_password_rewraps_without_resealing() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    s.put(Table::Settings, b"k", b"kept").unwrap();
    assert!(matches!(
        s.change_password(b"not the password", b"new horse", FAST),
        Err(StoreError::WrongPassword)
    ));
    drop(s);
    let before = sealed_records(dir.path());
    let old_salt = meta_get(dir.path(), "salt");
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    s.change_password(PW, b"new horse", FAST).unwrap();
    assert_eq!(s.kdf_params().unwrap(), FAST);
    drop(s);
    assert_eq!(sealed_records(dir.path()), before);
    assert_ne!(meta_get(dir.path(), "salt"), old_salt);
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::WrongPassword)
    ));
    let s = EncryptedStore::open(dir.path(), b"new horse").unwrap();
    assert_eq!(
        s.get(Table::Settings, b"k").unwrap().unwrap().as_slice(),
        b"kept"
    );
}

#[test]
fn change_password_checks_the_new_costs() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    let bad = KdfParams {
        m_cost_kib: u32::MAX,
        t_cost: 1,
        p_cost: 1,
    };
    assert!(matches!(
        s.change_password(PW, b"new horse", bad),
        Err(StoreError::InvalidKdfParams)
    ));
    drop(s);
    assert!(EncryptedStore::open(dir.path(), PW).is_ok());
}

#[test]
fn tampered_kdf_costs_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let params = KdfParams {
        m_cost_kib: 16,
        t_cost: 2,
        p_cost: 1,
    };
    drop(EncryptedStore::create(dir.path(), PW, params).unwrap());
    let mut kdf = Vec::new();
    for word in [8u32, 1, 1] {
        kdf.extend_from_slice(&word.to_le_bytes());
    }
    meta_put(dir.path(), "kdf", &kdf);
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::WrongPassword)
    ));
}

#[test]
fn format_1_profile_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    meta_put(dir.path(), "format", &1u16.to_le_bytes());
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::UnsupportedFormat(1))
    ));
}

#[test]
fn tampered_check_with_valid_wrap_is_corrupted() {
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    let mut check = meta_get(dir.path(), "check");
    check[30] ^= 1;
    meta_put(dir.path(), "check", &check);
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::Corrupted)
    ));
    // A wrong password is still told apart from the damage.
    assert!(matches!(
        EncryptedStore::open(dir.path(), b"wrong horse"),
        Err(StoreError::WrongPassword)
    ));
}

#[test]
fn tampered_wrap_is_a_wrong_password() {
    let dir = tempfile::tempdir().unwrap();
    drop(EncryptedStore::create(dir.path(), PW, FAST).unwrap());
    let mut wrap = meta_get(dir.path(), "wrap");
    wrap[40] ^= 1;
    meta_put(dir.path(), "wrap", &wrap);
    assert!(matches!(
        EncryptedStore::open(dir.path(), PW),
        Err(StoreError::WrongPassword)
    ));
}

#[cfg(unix)]
#[test]
fn profile_dir_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("profile");
    drop(EncryptedStore::create(&dir, PW, FAST).unwrap());
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    drop(EncryptedStore::open(&dir, PW).unwrap());
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn a_compaction_request_is_carried_out_at_the_next_open() {
    let dir = tempfile::tempdir().unwrap();
    let s = EncryptedStore::create(dir.path(), PW, FAST).unwrap();
    assert!(!s.compaction_pending().unwrap());
    s.put(Table::Contacts, b"kenji", b"contact data").unwrap();
    s.request_compaction().unwrap();
    s.request_compaction().unwrap();
    assert!(s.compaction_pending().unwrap());
    drop(s);
    // A wrong password neither compacts nor clears the request.
    assert!(matches!(
        EncryptedStore::open(dir.path(), b"wrong"),
        Err(StoreError::WrongPassword)
    ));
    let s = EncryptedStore::open(dir.path(), PW).unwrap();
    assert!(!s.compaction_pending().unwrap());
    assert_eq!(
        &*s.get(Table::Contacts, b"kenji").unwrap().unwrap(),
        b"contact data"
    );
}

#[test]
fn sealed_len_is_the_size_written() {
    use akiba_store::record::{pad, sealed_len};
    for n in [0usize, 1, 252, 253, 5000, 70_000] {
        assert_eq!(
            sealed_len(n),
            Some(24 + pad(&vec![1u8; n]).unwrap().len() + 16)
        );
    }
    assert_eq!(sealed_len(usize::MAX), None);
}
