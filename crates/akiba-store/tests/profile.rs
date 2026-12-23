use akiba_proto::identity::Nick;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::{Profile, ProfileError};
use akiba_store::store::StoreError;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn create_then_unlock_restores_identity_and_nick() {
    let dir = tempfile::tempdir().unwrap();
    let (store, p) = Profile::create(
        dir.path(),
        Nick::parse("kenji").unwrap(),
        "correct horse",
        FAST,
    )
    .unwrap();
    let fp = p.identity.public().fingerprint();
    drop(store);
    let (_store, again) = Profile::unlock(dir.path(), "correct horse").unwrap();
    assert_eq!(again.identity.public().fingerprint(), fp);
    assert_eq!(again.nick.as_str(), "kenji");
}

#[test]
fn password_needs_8_characters() {
    let dir = tempfile::tempdir().unwrap();
    let nick = || Nick::parse("lina").unwrap();
    assert!(matches!(
        Profile::create(dir.path(), nick(), "1234567", FAST),
        Err(ProfileError::PasswordTooShort)
    ));
    assert!(Profile::create(dir.path(), nick(), "éééééééé", FAST).is_ok());
}

#[test]
fn unlock_with_wrong_password_fails() {
    let dir = tempfile::tempdir().unwrap();
    drop(
        Profile::create(
            dir.path(),
            Nick::parse("noor").unwrap(),
            "correct horse",
            FAST,
        )
        .unwrap(),
    );
    assert!(matches!(
        Profile::unlock(dir.path(), "wrong horse!"),
        Err(ProfileError::Store(StoreError::WrongPassword))
    ));
}

#[test]
fn nick_change_persists() {
    let dir = tempfile::tempdir().unwrap();
    let (store, mut p) = Profile::create(
        dir.path(),
        Nick::parse("sam").unwrap(),
        "correct horse",
        FAST,
    )
    .unwrap();
    p.set_nick(&store, Nick::parse("yuki").unwrap()).unwrap();
    drop(store);
    assert_eq!(
        Profile::unlock(dir.path(), "correct horse")
            .unwrap()
            .1
            .nick
            .as_str(),
        "yuki"
    );
}

/// Moves every sealed value of table `r` to the next key: each record then fails
/// authentication (its associated data names another key).
fn rotate_sealed_records(dir: &std::path::Path) {
    use redb::{Database, ReadableTable, TableDefinition};
    let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");
    let db = Database::open(dir.join("profile.redb")).unwrap();
    let tx = db.begin_write().unwrap();
    {
        let mut t = tx.open_table(records).unwrap();
        let entries: Vec<(Vec<u8>, Vec<u8>)> = t
            .iter()
            .unwrap()
            .map(|e| {
                let (k, v) = e.unwrap();
                (k.value().to_vec(), v.value().to_vec())
            })
            .collect();
        assert!(entries.len() >= 2);
        for (i, (key, _)) in entries.iter().enumerate() {
            let value = &entries[(i + 1) % entries.len()].1;
            t.insert(key.as_slice(), value.as_slice()).unwrap();
        }
    }
    tx.commit().unwrap();
}

#[test]
fn swapped_records_after_unlock_are_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = Profile::create(
        dir.path(),
        Nick::parse("kenji").unwrap(),
        "correct horse",
        FAST,
    )
    .unwrap();
    drop(store);
    rotate_sealed_records(dir.path());
    assert!(matches!(
        Profile::unlock(dir.path(), "correct horse"),
        Err(ProfileError::Damaged)
    ));
}

#[test]
fn nfc_and_nfd_passwords_open_the_same_profile() {
    let dir = tempfile::tempdir().unwrap();
    let nfc = "caf\u{e9} au lait";
    let nfd = "cafe\u{301} au lait";
    drop(Profile::create(dir.path(), Nick::parse("lina").unwrap(), nfc, FAST).unwrap());
    assert!(Profile::unlock(dir.path(), nfd).is_ok());
}

#[test]
fn password_length_counts_nfc_characters() {
    let dir = tempfile::tempdir().unwrap();
    // 11 characters as typed (NFD), 7 once composed (NFC).
    let nfd = "e\u{301}e\u{301}e\u{301}e\u{301}xyz";
    assert!(matches!(
        Profile::create(dir.path(), Nick::parse("noor").unwrap(), nfd, FAST),
        Err(ProfileError::PasswordTooShort)
    ));
    assert!(!dir.path().join("profile.redb").exists());
}

#[test]
fn change_password_keeps_the_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (store, p) = Profile::create(
        dir.path(),
        Nick::parse("kenji").unwrap(),
        "correct horse",
        FAST,
    )
    .unwrap();
    assert!(matches!(
        p.change_password(&store, "correct horse", "short"),
        Err(ProfileError::PasswordTooShort)
    ));
    p.change_password(&store, "correct horse", "battery staple")
        .unwrap();
    let fp = p.identity.public().fingerprint();
    drop(store);
    let (_s, again) = Profile::unlock(dir.path(), "battery staple").unwrap();
    assert_eq!(again.identity.public().fingerprint(), fp);
}
