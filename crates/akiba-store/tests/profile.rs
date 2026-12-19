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
