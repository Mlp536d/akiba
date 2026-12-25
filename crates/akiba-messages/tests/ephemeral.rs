use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::{EphemeralError, EphemeralLimits, EphemeralStore, InsertOutcome};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageId, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::wire;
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
    let key = m.key();
    s.insert(m).unwrap();
    assert_eq!(s.remaining(&key), Some(6 * H));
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
    let key = m.key();
    s.insert(m).unwrap();
    clock.shift_wall(12 * H_MS as i64);
    assert_eq!(s.remaining(&key), None);
    assert_eq!(s.messages(&ROOM).len(), 0);
    assert!(s.is_empty());
}

fn signed(seed: u8, room: RoomId, id: [u8; 16], text: &str) -> SignedMessage {
    let identity = Identity::from_secret_bytes(&[seed; 32]);
    let mut m = SignedMessage::sign(
        &identity,
        room,
        T,
        MessageMode::Ephemeral,
        Body::Text(text.into()),
    )
    .unwrap();
    m.message.id = MessageId(id);
    m.signature = identity.sign(b"akiba/msg/v1", &m.message.signing_bytes());
    m
}

#[test]
fn defaults_bound_the_store() {
    let l = EphemeralLimits::DEFAULT;
    assert_eq!(
        (l.max_total, l.max_per_room, l.seen_capacity),
        (50_000, 5_000, 200_000)
    );
}

#[test]
fn purged_message_cannot_be_replayed_after_wall_clock_moves_back() {
    let (clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral, T);
    s.insert(m.clone()).unwrap();
    clock.shift_wall(-3_600_000);
    clock.advance(12 * H);
    assert_eq!(s.purge_expired(), 1);
    // The local wall clock reads T + 11 h: the message is not expired by its date.
    assert_eq!(s.insert(m.clone()).unwrap(), InsertOutcome::Duplicate);
    clock.advance(30 * MIN);
    assert_eq!(s.insert(m).unwrap(), InsertOutcome::Duplicate);
    assert_eq!(s.len(), 0);
}

#[test]
fn same_author_and_id_with_other_content_is_equivocation() {
    let (_clock, mut s) = setup();
    s.insert(signed(1, ROOM, [5; 16], "first")).unwrap();
    assert_eq!(
        s.insert(signed(1, ROOM, [5; 16], "second")),
        Err(EphemeralError::Equivocation)
    );
    let kept = s.messages(&ROOM);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].message.body, Body::Text("first".into()));
}

#[test]
fn same_id_from_two_authors_are_two_messages() {
    let (_clock, mut s) = setup();
    s.insert(signed(1, ROOM, [5; 16], "kenji")).unwrap();
    assert_eq!(
        s.insert(signed(2, ROOM, [5; 16], "lina")).unwrap(),
        InsertOutcome::Inserted
    );
    assert_eq!(s.len(), 2);
}

#[test]
fn store_refuses_beyond_limits() {
    let clock = ManualClock::new(T);
    let limits = EphemeralLimits {
        max_total: 3,
        max_per_room: 2,
        max_per_author: 2,
        seen_capacity: 10,
    };
    let mut s = EphemeralStore::with_limits(clock.clone(), limits);
    let other = RoomId([8u8; 32]);
    s.insert(signed(1, ROOM, [1; 16], "a")).unwrap();
    s.insert(signed(1, ROOM, [2; 16], "b")).unwrap();
    assert_eq!(
        s.insert(signed(1, ROOM, [3; 16], "c")),
        Err(EphemeralError::Full)
    );
    // A duplicate is still answered as such when the room is full.
    assert_eq!(
        s.insert(signed(1, ROOM, [1; 16], "a")).unwrap(),
        InsertOutcome::Duplicate
    );
    s.insert(signed(1, other, [4; 16], "d")).unwrap();
    assert_eq!(
        s.insert(signed(1, other, [5; 16], "e")),
        Err(EphemeralError::Full)
    );
    // The room is free again once its messages expire.
    clock.advance(12 * H);
    assert_eq!(s.purge_expired(), 3);
    assert_eq!(
        s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 12 * H_MS)))
            .unwrap(),
        InsertOutcome::Inserted
    );
}

#[test]
fn one_author_cannot_fill_a_room() {
    assert_eq!(EphemeralLimits::DEFAULT.max_per_author, 500);
    let clock = ManualClock::new(T);
    let limits = EphemeralLimits {
        max_total: 10,
        max_per_room: 10,
        max_per_author: 2,
        seen_capacity: 10,
    };
    let mut s = EphemeralStore::with_limits(clock.clone(), limits);
    s.insert(signed(1, ROOM, [1; 16], "a")).unwrap();
    s.insert(signed(1, ROOM, [2; 16], "b")).unwrap();
    assert_eq!(
        s.insert(signed(1, ROOM, [3; 16], "c")),
        Err(EphemeralError::Full)
    );
    // Others still write, and the author again once its own expire.
    s.insert(signed(2, ROOM, [4; 16], "d")).unwrap();
    s.insert(signed(1, RoomId([8u8; 32]), [5; 16], "e"))
        .unwrap();
    clock.advance(12 * H);
    s.purge_expired();
    assert_eq!(
        s.insert(msg(MessageMode::Ephemeral, Timestamp(T.0 + 12 * H_MS)))
            .unwrap(),
        InsertOutcome::Inserted
    );
}

#[test]
fn full_seen_cache_refuses_new_messages() {
    let clock = ManualClock::new(T);
    let limits = EphemeralLimits {
        max_total: 10,
        max_per_room: 10,
        max_per_author: 10,
        seen_capacity: 1,
    };
    let mut s = EphemeralStore::with_limits(clock, limits);
    s.insert(signed(1, ROOM, [1; 16], "a")).unwrap();
    assert_eq!(
        s.insert(signed(1, ROOM, [2; 16], "b")),
        Err(EphemeralError::Full)
    );
    assert_eq!(s.len(), 1);
}

/// Rewrites the `sent_at` varint of a wire message in an overlong form.
fn overlong_sent_at(m: &SignedMessage) -> Vec<u8> {
    let bytes = wire::encode(m);
    let author_len = postcard::to_allocvec(&m.message.author).unwrap().len();
    let start = 1 + 32 + 16 + author_len;
    let canonical = postcard::to_allocvec(&m.message.sent_at).unwrap();
    assert_eq!(&bytes[start..start + canonical.len()], canonical.as_slice());
    let mut overlong = canonical.clone();
    *overlong.last_mut().unwrap() |= 0x80;
    overlong.push(0x00);
    [
        &bytes[..start],
        &overlong,
        &bytes[start + canonical.len()..],
    ]
    .concat()
}

#[test]
fn noncanonical_reencoding_is_never_a_new_message() {
    let (_clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral, T);
    s.insert(m.clone()).unwrap();
    match wire::decode(&overlong_sent_at(&m)) {
        Err(e) => assert_eq!(e, wire::WireError::Malformed),
        Ok(again) => {
            assert_eq!(again, m);
            assert_eq!(s.insert(again).unwrap(), InsertOutcome::Duplicate);
        }
    }
    assert_eq!(s.len(), 1);
}

#[test]
fn remove_room_forgets_only_that_room() {
    let (_clock, mut s) = setup();
    let here = msg(MessageMode::Ephemeral, T);
    s.insert(here.clone()).unwrap();
    let other = SignedMessage::sign(
        &Identity::from_secret_bytes(&[2u8; 32]),
        RoomId([7u8; 32]),
        T,
        MessageMode::Ephemeral,
        Body::Text("there".into()),
    )
    .unwrap();
    s.insert(other).unwrap();
    assert_eq!(s.remove_room(&ROOM), vec![here.key()]);
    assert!(s.messages(&ROOM).is_empty());
    assert_eq!(s.len(), 1);
    assert!(s.remove_room(&ROOM).is_empty());
    // Still known: a replay is not shown again.
    assert_eq!(s.insert(here).unwrap(), InsertOutcome::Duplicate);
    assert!(s.messages(&ROOM).is_empty());
}
