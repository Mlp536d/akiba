//! Alone in its program: a subscriber is installed once, for all of it.

use akiba_tor::problems;
use tracing::level_filters::LevelFilter;

#[test]
fn once_installed_it_sees_the_warnings_of_every_thread() {
    let found = problems::install().expect("the first subscriber");
    std::thread::spawn(|| tracing::warn!("Invalid HS descriptor. Rejected."))
        .join()
        .unwrap();
    assert_eq!(found.hsdir_rejects(), 1);
    // The rest of arti's logs is not even prepared.
    assert_eq!(LevelFilter::current(), LevelFilter::WARN);
    assert!(problems::install().is_none());
}
