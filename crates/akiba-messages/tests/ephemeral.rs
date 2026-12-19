use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::{EphemeralError, EphemeralStore, InsertOutcome};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageMode, RoomId, SignedMessage, Timestamp};
use std::time::Duration;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);
const MIN: Duration = Duration::from_secs(60);
const H: Duration = Duration::from_secs(3600);
const H_MS: u64 = 3_600_000;

fn msg(mode: MessageMode, sent_at: Timestamp) -> SignedMessage {
    SignedMessage::sign(
        &Identity::from_secret_bytes(&[1u8; 32]),
        ROOM,
        sent_at,
        mode,
        Body::Text("hi".into()),
    )
    .unwrap()
}
fn setup() -> (ManualClock, EphemeralStore<ManualClock>) {
    let clock = ManualClock::new(T);
    (clock.clone(), EphemeralStore::new(clock))
}

#[test]
fn purged_12h_after_sending() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral, T)).unwrap();
    clock.advance(11 * H + 59 * MIN);
    assert_eq!(s.messages(&ROOM).len(), 1);
    clock.advance(MIN);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn late_arrival_keeps_the_original_deadline() {
    let (clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral, Timestamp(T.0 - 6 * H_MS));
    let id = m.message.id;
    s.insert(m).unwrap();
    assert_eq!(s.remaining(&id), Some(6 * H));
    clock.advance(6 * H);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn timestamps_outside_the_window_are_refused() {
    let (_clock, mut s) = setup();
    assert!(
        s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 5 * 60_000)))
            .is_ok()
    );
    assert!(matches!(
        s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 5 * 60_000 + 1))),
        Err(EphemeralError::TooFarInFuture)
    ));
    assert!(matches!(
        s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 - 12 * H_MS))),
        Err(EphemeralError::Expired)
    ));
}

#[test]
fn permanent_and_duplicate_messages() {
    let (_clock, mut s) = setup();
    assert!(matches!(
        s.insert(msg(MessageMode::Permanent, T)),
        Err(EphemeralError::NotEphemeral)
    ));
    let m = msg(MessageMode::Ephemeral, T);
    assert_eq!(s.insert(m.clone()).unwrap(), InsertOutcome::Inserted);
    assert_eq!(s.insert(m).unwrap(), InsertOutcome::Duplicate);
    assert_eq!(s.len(), 1);
}

#[test]
fn forged_message_is_refused() {
    let (_clock, mut s) = setup();
    let mut m = msg(MessageMode::Ephemeral, T);
    m.message.body = Body::Text("forged".into());
    assert!(matches!(s.insert(m), Err(EphemeralError::Invalid(_))));
}

#[test]
fn wall_clock_moved_back_does_not_extend_lifetime() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral, T)).unwrap();
    clock.shift_wall(-24 * H_MS as i64);
    clock.advance(12 * H);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn wall_clock_moved_forward_purges_early() {
    // A suspend on Linux/macOS looks like a forward wall jump with no
    // monotonic progress: the message must still be gone after 12 h.
    let (clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral, T);
    let id = m.message.id;
    s.insert(m).unwrap();
    clock.shift_wall(12 * H_MS as i64);
    assert_eq!(s.remaining(&id), None);
    assert_eq!(s.messages(&ROOM).len(), 0);
    assert!(s.is_empty());
}
