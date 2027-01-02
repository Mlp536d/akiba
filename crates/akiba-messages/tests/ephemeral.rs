use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::ephemeral::{EphemeralError, EphemeralLimits, EphemeralStore, InsertOutcome};
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageMode, RoomId, SignedMessage, Timestamp,
};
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
    s.insert(msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T))
        .unwrap();
    clock.advance(11 * H + 59 * MIN);
    assert_eq!(s.messages(&ROOM).len(), 1);
    clock.advance(MIN);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn late_arrival_keeps_the_original_deadline() {
    let (clock, mut s) = setup();
    let m = msg(
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        Timestamp(T.0 - 6 * H_MS),
    );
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
        s.insert(msg(
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Timestamp(T.0 + 5 * 60_000)
        ))
        .is_ok()
    );
    assert!(matches!(
        s.insert(msg(
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Timestamp(T.0 + 5 * 60_000 + 1)
        )),
        Err(EphemeralError::TooFarInFuture)
    ));
    assert!(matches!(
        s.insert(msg(
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Timestamp(T.0 - 12 * H_MS)
        )),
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
    let m = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
    assert_eq!(s.insert(m.clone()).unwrap(), InsertOutcome::Inserted);
    assert_eq!(s.insert(m).unwrap(), InsertOutcome::Duplicate);
    assert_eq!(s.len(), 1);
}

#[test]
fn forged_message_is_refused() {
    let (_clock, mut s) = setup();
    let mut m = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
    m.message.body = Body::Text("forged".into());
    assert!(matches!(s.insert(m), Err(EphemeralError::Invalid(_))));
}

#[test]
fn wall_clock_moved_back_does_not_extend_lifetime() {
    let (clock, mut s) = setup();
    s.insert(msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T))
        .unwrap();
    clock.shift_wall(-24 * H_MS as i64);
    clock.advance(12 * H);
    assert_eq!(s.messages(&ROOM).len(), 0);
}

#[test]
fn wall_clock_moved_forward_purges_early() {
    // A suspend on Linux/macOS looks like a forward wall jump with no
    // monotonic progress: the message must still be gone after 12 h.
    let (clock, mut s) = setup();
    let m = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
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
        MessageMode::Ephemeral(Lifetime::DEFAULT),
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
    let m = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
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
        s.insert(msg(
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Timestamp(T.0 + 12 * H_MS)
        ))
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
        s.insert(msg(
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            Timestamp(T.0 + 12 * H_MS)
        ))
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
    let m = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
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
    let here = msg(MessageMode::Ephemeral(Lifetime::DEFAULT), T);
    s.insert(here.clone()).unwrap();
    let other = SignedMessage::sign(
        &Identity::from_secret_bytes(&[2u8; 32]),
        RoomId([7u8; 32]),
        T,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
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

fn lasting(lifetime: Lifetime, sent_at: Timestamp, text: &str) -> SignedMessage {
    SignedMessage::sign(
        &Identity::from_secret_bytes(&[1u8; 32]),
        ROOM,
        sent_at,
        MessageMode::Ephemeral(lifetime),
        Body::Text(text.into()),
    )
    .unwrap()
}

#[test]
fn each_message_expires_at_its_own_time() {
    let (clock, mut s) = setup();
    let hour = lasting(Lifetime::H1, T, "an hour");
    let day = lasting(Lifetime::H24, T, "a day");
    let (hour_key, day_key) = (hour.key(), day.key());
    s.insert(hour).unwrap();
    s.insert(day).unwrap();
    assert_eq!(s.remaining(&hour_key), Some(H));
    assert_eq!(s.remaining(&day_key), Some(24 * H));

    clock.advance(H - MIN);
    assert_eq!(s.messages(&ROOM).len(), 2);
    clock.advance(MIN);
    let left: Vec<_> = s.messages(&ROOM).iter().map(|m| m.key()).collect();
    assert_eq!(left, [day_key], "H1 gone at 1 h, H24 still there");
    assert_eq!(s.remaining(&day_key), Some(23 * H));
    clock.advance(23 * H - MIN);
    assert_eq!(s.messages(&ROOM).len(), 1);
    clock.advance(MIN);
    assert!(s.messages(&ROOM).is_empty());

    // One that came late keeps the expiry its date gives it.
    let late = lasting(Lifetime::H4, Timestamp(clock.wall().0 - 3 * H_MS), "late");
    let key = late.key();
    s.insert(late).unwrap();
    assert_eq!(s.remaining(&key), Some(H));
    let gone = lasting(Lifetime::H1, Timestamp(clock.wall().0 - H_MS), "gone");
    assert!(matches!(s.insert(gone), Err(EphemeralError::Expired)));
}

#[test]
fn a_lifetime_above_the_room_limit_is_brought_down() {
    let (clock, mut s) = setup();
    let day = lasting(Lifetime::H24, T, "a day");
    let short = lasting(Lifetime::H1, T, "an hour");
    let (key, short_key) = (day.key(), short.key());
    let bytes = wire::encode(&day);
    assert_eq!(
        s.insert_within(day.clone(), Lifetime::H4),
        Ok(InsertOutcome::Inserted)
    );
    s.insert_within(short, Lifetime::H4).unwrap();
    assert_eq!(s.remaining(&key), Some(4 * H));
    assert_eq!(s.remaining(&short_key), Some(H), "a shorter one is kept");
    // Only the local expiry changed: the message is as its author signed it.
    let kept = s.get(&key).unwrap();
    assert_eq!(kept.message.mode, MessageMode::Ephemeral(Lifetime::H24));
    assert_eq!(wire::encode(kept), bytes);
    assert_eq!(kept.verify(), Ok(()));

    clock.advance(4 * H - MIN);
    assert!(s.get(&key).is_some());
    clock.advance(MIN);
    assert!(s.get(&key).is_none(), "expires at 4 h");
    assert!(s.messages(&ROOM).is_empty());

    // An H24 message older than 4 h is already over for this room.
    let old = lasting(Lifetime::H24, Timestamp(clock.wall().0 - 5 * H_MS), "old");
    assert!(matches!(
        s.insert_within(old, Lifetime::H4),
        Err(EphemeralError::Expired)
    ));
    // Within the largest lifetime, nothing changes.
    let day = lasting(Lifetime::H24, clock.wall(), "another day");
    let key = day.key();
    s.insert_within(day, Lifetime::H24).unwrap();
    assert_eq!(s.remaining(&key), Some(24 * H));
}

#[test]
fn a_lowered_room_limit_ends_held_messages_sooner_and_a_raised_one_never_later() {
    let (clock, mut s) = setup();
    let day = lasting(Lifetime::H24, T, "a day");
    let hour = lasting(Lifetime::H1, T, "an hour");
    let elsewhere = SignedMessage::sign(
        &Identity::from_secret_bytes(&[1u8; 32]),
        RoomId([3u8; 32]),
        T,
        MessageMode::Ephemeral(Lifetime::H24),
        Body::Text("elsewhere".into()),
    )
    .unwrap();
    let (day_key, hour_key, other_key) = (day.key(), hour.key(), elsewhere.key());
    for m in [day, hour, elsewhere] {
        s.insert(m).unwrap();
    }
    clock.advance(30 * MIN);
    assert_eq!(
        s.shorten(&ROOM, Lifetime::H4),
        1,
        "only the day-long one moves"
    );
    assert_eq!(s.remaining(&day_key), Some(4 * H - 30 * MIN));
    assert_eq!(
        s.remaining(&hour_key),
        Some(30 * MIN),
        "a shorter one stays"
    );
    assert_eq!(
        s.remaining(&other_key),
        Some(24 * H - 30 * MIN),
        "another room"
    );
    // Raised again: nothing grows back.
    assert_eq!(s.shorten(&ROOM, Lifetime::H24), 0);
    assert_eq!(s.remaining(&day_key), Some(4 * H - 30 * MIN));
    // Lowered under what has passed: over at once.
    clock.advance(H);
    assert_eq!(s.shorten(&ROOM, Lifetime::H1), 1);
    assert!(s.get(&day_key).is_none());
    assert_eq!(s.purge_expired(), 2, "the day-long one and the hour");
    assert!(s.get(&other_key).is_some());
}

#[test]
fn the_work_of_an_ephemeral_message_lives_as_long_as_it() {
    let (clock, mut s) = setup();
    let work = akiba_proto::pow::Proofs::from_bytes(&[5; akiba_proto::pow::PROOFS_BYTES]);
    let worked = msg(MessageMode::Ephemeral(Lifetime::H1), T);
    let plain = SignedMessage::sign(
        &Identity::from_secret_bytes(&[2u8; 32]),
        ROOM,
        T,
        MessageMode::Ephemeral(Lifetime::H1),
        Body::Text("hi".into()),
    )
    .unwrap();
    assert_eq!(
        s.insert_worked(worked.clone(), Lifetime::MAX, work),
        Ok(InsertOutcome::Inserted)
    );
    s.insert(plain.clone()).unwrap();
    assert_eq!(s.proofs(&worked.key()), Some(work));
    assert_eq!(s.proofs(&plain.key()), None);
    clock.advance(59 * MIN);
    assert_eq!(s.proofs(&worked.key()), Some(work));
    clock.advance(MIN);
    assert_eq!(s.proofs(&worked.key()), None);
    s.purge_expired();
    assert_eq!(s.proofs(&worked.key()), None);
}

fn signed_at(seed: u8, room: RoomId, id: u16, sent_at: Timestamp) -> SignedMessage {
    let identity = Identity::from_secret_bytes(&[seed; 32]);
    let mut m = SignedMessage::sign(
        &identity,
        room,
        sent_at,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        Body::Text(format!("cup {id}")),
    )
    .unwrap();
    let mut bytes = [0u8; 16];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    m.message.id = MessageId(bytes);
    m.signature = identity.sign(b"akiba/msg/v1", &m.message.signing_bytes());
    m
}

#[test]
fn a_full_room_makes_room_from_the_author_who_holds_the_most() {
    let (_clock, mut s) = setup();
    let at = |secs: u64| Timestamp(T.0 + secs * 1000);
    // Author 1 holds three, author 2 two: the room holds five at most.
    let heavy: Vec<SignedMessage> = (0..3)
        .map(|n| signed_at(1, ROOM, n, at(n as u64)))
        .collect();
    for m in &heavy {
        s.insert(m.clone()).unwrap();
    }
    s.insert(signed_at(2, ROOM, 10, T)).unwrap();
    s.insert(signed_at(2, ROOM, 11, at(1))).unwrap();
    // Another room is not counted.
    s.insert(signed_at(3, RoomId([8u8; 32]), 20, T)).unwrap();
    // Under the bound: nothing goes.
    assert!(s.make_room(&ROOM, 6).is_empty());
    // At it: the oldest of the heaviest goes, and only it.
    assert_eq!(s.make_room(&ROOM, 5), vec![heavy[0].key()]);
    assert_eq!(s.room_count(&ROOM), 4);
    let ident = |seed: u8| Identity::from_secret_bytes(&[seed; 32]).public();
    assert_eq!(s.author_count(&ROOM, &ident(1)), 2);
    assert_eq!(s.len(), 5);
    // Two each now: the oldest of the two goes first.
    let gone = s.make_room(&ROOM, 4);
    assert_eq!(gone, vec![signed_at(2, ROOM, 10, T).key()]);
    // Still known: a replay is not taken again.
    assert_eq!(
        s.insert(heavy[0].clone()).unwrap(),
        InsertOutcome::Duplicate
    );
}

#[test]
fn remove_author_forgets_only_their_messages_in_that_room() {
    let (_clock, mut s) = setup();
    let other = RoomId([8u8; 32]);
    let theirs = signed_at(1, ROOM, 1, T);
    s.insert(theirs.clone()).unwrap();
    s.insert(signed_at(1, other, 2, T)).unwrap();
    s.insert(signed_at(2, ROOM, 3, T)).unwrap();
    let author = Identity::from_secret_bytes(&[1u8; 32]).public();
    assert_eq!(s.remove_author(&ROOM, &author), vec![theirs.key()]);
    assert_eq!(s.author_count(&ROOM, &author), 0);
    assert_eq!(s.author_count(&other, &author), 1);
    assert_eq!(s.room_count(&ROOM), 1);
    assert_eq!(s.len(), 2);
    assert!(s.remove_author(&ROOM, &author).is_empty());
    assert_eq!(s.insert(theirs).unwrap(), InsertOutcome::Duplicate);
}
