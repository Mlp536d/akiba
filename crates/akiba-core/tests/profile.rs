//! The profile's proof of work (plan 5, decision 13): made with the profile,
//! or once in the background for a profile made before it existed.

use std::time::{Duration, Instant};

use akiba_core::runtime::Runtime;
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::pow::{self, ProfileWork};
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;

const PASSWORD: &str = "correct horse battery";
const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

fn nick(s: &str) -> Nick {
    Nick::parse(s).unwrap()
}

/// The work the open profile gives, once its background computation ends.
async fn computed(open: &akiba_core::runtime::OpenProfile) -> ProfileWork {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(work) = open.profile_work() {
            return work;
        }
        assert!(Instant::now() < deadline, "no profile work after 60 s");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn a_new_profile_carries_its_work() {
    pow::fast_profile_work_for_tests();
    let dir = tempfile::tempdir().unwrap();
    Runtime::create_profile(dir.path(), nick("kenji"), PASSWORD).unwrap();
    let (store, profile) = Profile::unlock(dir.path(), PASSWORD).unwrap();
    let me = profile.identity.public();
    let sealed = Profile::load_work(&store, &me).unwrap().unwrap();
    assert!(sealed.verify(&me));
    assert!(!sealed.verify(&Identity::generate().public()));
    drop(store);
    let open = Runtime::open(dir.path(), PASSWORD).unwrap();
    assert_eq!(open.profile_work(), Some(sealed));
}

#[tokio::test]
async fn an_old_profile_computes_its_work_once_in_the_background() {
    pow::fast_profile_work_for_tests();
    let dir = tempfile::tempdir().unwrap();
    // As a profile made before the proof of work.
    let (store, profile) = Profile::create(dir.path(), nick("lina"), PASSWORD, FAST).unwrap();
    let me = profile.identity.public();
    assert_eq!(Profile::load_work(&store, &me).unwrap(), None);
    drop(store);

    let open = Runtime::open(dir.path(), PASSWORD).unwrap();
    let work = computed(&open).await;
    assert!(work.verify(&me));
    drop(open);

    // Sealed in the profile: the next opening has it at once.
    let (store, _) = Profile::unlock(dir.path(), PASSWORD).unwrap();
    assert_eq!(Profile::load_work(&store, &me).unwrap(), Some(work));
    drop(store);
    let again = Runtime::open(dir.path(), PASSWORD).unwrap();
    assert_eq!(again.profile_work(), Some(work));
}

#[tokio::test]
async fn a_work_that_no_longer_verifies_is_computed_again() {
    pow::fast_profile_work_for_tests();
    let dir = tempfile::tempdir().unwrap();
    let (store, profile) = Profile::create(dir.path(), nick("noor"), PASSWORD, FAST).unwrap();
    let me = profile.identity.public();
    // A work of another identity, or of an effort raised since.
    let other = ProfileWork::solve(&Identity::generate().public());
    Profile::save_work(&store, &other).unwrap();
    assert_eq!(Profile::load_work(&store, &me).unwrap(), None);
    drop(store);

    let open = Runtime::open(dir.path(), PASSWORD).unwrap();
    let work = computed(&open).await;
    assert!(work.verify(&me));
    drop(open);
    let (store, _) = Profile::unlock(dir.path(), PASSWORD).unwrap();
    assert_eq!(Profile::load_work(&store, &me).unwrap(), Some(work));
}
