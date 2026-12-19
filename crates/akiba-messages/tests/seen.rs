use akiba_messages::clock::ManualClock;
use akiba_messages::seen::{SEEN_RETENTION, SeenCache, SeenFull, SeenOutcome};
use akiba_proto::identity::Identity;
use akiba_proto::message::{MessageId, MessageKey, Timestamp};
use std::time::Duration;

const T: Timestamp = Timestamp(1_800_000_000_000);
const MIN: Duration = Duration::from_secs(60);
const H: Duration = Duration::from_secs(3600);

fn key(seed: u8, id: u8) -> MessageKey {
    MessageKey {
        author: Identity::from_secret_bytes(&[seed; 32]).public(),
        id: MessageId([id; 16]),
    }
}

#[test]
fn retention_is_12h05() {
    assert_eq!(SEEN_RETENTION, 12 * H + 5 * MIN);
}

#[test]
fn same_key_same_hash_is_same_other_hash_is_conflict() {
    let mut seen = SeenCache::new(ManualClock::new(T), 10);
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::New)
    );
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::Same)
    );
    assert_eq!(
        seen.check_and_insert(key(1, 1), [8; 32]),
        Ok(SeenOutcome::Conflict)
    );
    // The conflict did not replace the first content.
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::Same)
    );
    // Same id, other author: another message.
    assert_eq!(
        seen.check_and_insert(key(2, 1), [8; 32]),
        Ok(SeenOutcome::New)
    );
}

#[test]
fn seen_entries_expire_after_12h05() {
    let clock = ManualClock::new(T);
    let mut seen = SeenCache::new(clock.clone(), 10);
    seen.check_and_insert(key(1, 1), [7; 32]).unwrap();
    clock.advance(12 * H + 4 * MIN);
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::Same)
    );
    clock.advance(MIN);
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::New)
    );
}

#[test]
fn wall_clock_moved_back_keeps_entries_longer() {
    let clock = ManualClock::new(T);
    let mut seen = SeenCache::new(clock.clone(), 10);
    seen.check_and_insert(key(1, 1), [7; 32]).unwrap();
    clock.shift_wall(-3_600_000);
    // Monotonic retention is over, but the wall clock is an hour behind: a message
    // sent at T would still be accepted, so it must still be remembered.
    clock.advance(12 * H + 30 * MIN);
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::Same)
    );
    clock.advance(40 * MIN);
    assert_eq!(
        seen.check_and_insert(key(1, 1), [7; 32]),
        Ok(SeenOutcome::New)
    );
}

#[test]
fn full_cache_refuses_until_entries_expire() {
    let clock = ManualClock::new(T);
    let mut seen = SeenCache::new(clock.clone(), 2);
    seen.check_and_insert(key(1, 1), [1; 32]).unwrap();
    seen.check_and_insert(key(1, 2), [2; 32]).unwrap();
    assert_eq!(seen.check_and_insert(key(1, 3), [3; 32]), Err(SeenFull));
    // Known keys are still answered when full.
    assert_eq!(
        seen.check_and_insert(key(1, 1), [1; 32]),
        Ok(SeenOutcome::Same)
    );
    clock.advance(SEEN_RETENTION);
    assert_eq!(
        seen.check_and_insert(key(1, 3), [3; 32]),
        Ok(SeenOutcome::New)
    );
    assert_eq!(seen.len(), 1);
}
