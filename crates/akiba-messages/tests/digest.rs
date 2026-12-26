//! Digests of a room's messages by period: permanent ones kept with the log,
//! ephemeral ones counted in memory.

use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::digest::{MemberView, Since};
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{PermanentError, PermanentLog, Quota, append_in};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::room_link::{Bucket, BucketSum, Held, KeyEntry};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use std::time::Duration;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const ROOM: RoomId = RoomId([9u8; 32]);
const OTHER: RoomId = RoomId([7u8; 32]);
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
/// The start of an hour, 8 hours into a day.
const T: Timestamp = Timestamp(1_800_000_000_000);
const TODAY: u64 = T.0 / DAY;

fn at(offset_ms: u64) -> Timestamp {
    Timestamp(T.0 + offset_ms)
}

fn identity(seed: u8) -> Identity {
    Identity::from_secret_bytes(&[seed; 32])
}

fn say(seed: u8, room: RoomId, mode: MessageMode, sent_at: Timestamp, text: &str) -> SignedMessage {
    SignedMessage::sign(
        &identity(seed),
        room,
        sent_at,
        mode,
        Body::Text(text.into()),
    )
    .unwrap()
}

fn permanent(seed: u8, sent_at: Timestamp, text: &str) -> SignedMessage {
    say(seed, ROOM, MessageMode::Permanent, sent_at, text)
}

fn delete(seed: u8, target: MessageKey) -> SignedDeletion {
    SignedDeletion::sign(&identity(seed), ROOM, target, at(DAY))
}

fn store() -> (tempfile::TempDir, EncryptedStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    (dir, store)
}

/// The sum of `entries`, computed apart from the log.
fn sum_of(entries: &[(MessageKey, bool)]) -> BucketSum {
    let mut sum = BucketSum::EMPTY;
    for (key, deleted) in entries {
        sum.add(key, *deleted);
    }
    sum
}

const ALL: Timestamp = Timestamp(0);

#[test]
fn permanent_sums_follow_appends_and_deletions() {
    let (_dir, store) = store();
    let log = PermanentLog::new(&store);
    let a = permanent(1, at(0), "a");
    let b = permanent(2, at(HOUR), "b");
    let c = permanent(1, at(DAY), "c");
    for m in [&a, &b, &c] {
        log.append_with(m, &Quota::ROOM).unwrap();
    }
    let elsewhere = say(1, OTHER, MessageMode::Permanent, at(0), "elsewhere");
    log.append(&elsewhere).unwrap();
    // A duplicate changes nothing.
    log.append(&a).unwrap();

    let digest = log.digest(&ROOM, ALL).unwrap();
    assert_eq!(
        digest,
        [
            (
                Bucket::Day(TODAY),
                sum_of(&[(a.key(), false), (b.key(), false)])
            ),
            (Bucket::Day(TODAY + 1), sum_of(&[(c.key(), false)])),
        ]
    );
    assert_eq!(digest[0].1.count, 2);

    // A deletion keeps the key of its message, in its message's day.
    assert!(log.delete_for_everyone(&delete(2, b.key())).unwrap());
    let digest = log.digest(&ROOM, ALL).unwrap();
    assert_eq!(
        digest[0],
        (
            Bucket::Day(TODAY),
            sum_of(&[(a.key(), false), (b.key(), true)])
        )
    );
    assert_ne!(
        digest[0].1,
        sum_of(&[(a.key(), false), (b.key(), false)]),
        "a member who still has the message tells it apart"
    );

    // A deletion that comes first is counted on the day it is said to belong to.
    let unseen = permanent(3, at(2 * DAY), "unseen");
    assert!(
        log.delete_dated(
            &delete(3, unseen.key()),
            unseen.message.sent_at,
            &Quota::ROOM
        )
        .unwrap()
    );
    // Its message, when it comes, is refused and changes nothing.
    log.append_with(&unseen, &Quota::ROOM).unwrap();
    let digest = log.digest(&ROOM, ALL).unwrap();
    assert_eq!(
        digest[2],
        (Bucket::Day(TODAY + 2), sum_of(&[(unseen.key(), true)]))
    );
    assert_eq!(digest.len(), 3);
    assert_eq!(
        log.digest(&OTHER, ALL).unwrap(),
        [(Bucket::Day(TODAY), sum_of(&[(elsewhere.key(), false)]))]
    );
}

#[test]
fn the_keys_of_a_day_say_when_and_what() {
    let (_dir, store) = store();
    let log = PermanentLog::new(&store);
    let a = permanent(1, at(0), "a");
    let b = permanent(2, at(HOUR), "b");
    log.append(&a).unwrap();
    log.append(&b).unwrap();
    log.delete_for_everyone(&delete(1, a.key())).unwrap();
    let mut keys = log.keys(&ROOM, TODAY, ALL).unwrap();
    keys.sort_by_key(|k| k.at);
    assert_eq!(
        keys,
        [
            KeyEntry {
                key: a.key(),
                at: at(0),
                held: Held::Deleted,
            },
            KeyEntry {
                key: b.key(),
                at: at(HOUR),
                held: Held::Permanent,
            },
        ]
    );
    assert!(log.keys(&ROOM, TODAY + 1, ALL).unwrap().is_empty());
}

#[test]
fn a_view_counts_only_what_it_may_receive() {
    let (_dir, store) = store();
    let log = PermanentLog::new(&store);
    let yesterday = permanent(1, Timestamp(T.0 - DAY), "yesterday");
    let morning = permanent(1, at(0), "morning");
    let evening = permanent(2, at(8 * HOUR), "evening");
    for m in [&yesterday, &morning, &evening] {
        log.append(m).unwrap();
    }
    let joined = at(HOUR);
    let without = MemberView {
        joined_at: joined,
        history: false,
    }
    .since();
    let with = MemberView {
        joined_at: joined,
        history: true,
    }
    .since();
    assert_eq!(
        without,
        Since {
            ephemeral: joined,
            permanent: joined,
        }
    );
    assert_eq!(with.ephemeral, joined);
    assert_eq!(with.permanent, ALL);
    assert!(without.admits(MessageMode::Permanent, joined));
    assert!(!without.admits(MessageMode::Permanent, at(HOUR - 1)));
    assert!(with.admits(MessageMode::Permanent, at(0)));
    assert!(!with.admits(MessageMode::Ephemeral(Lifetime::DEFAULT), at(0)));
    assert!(!without.admits_bucket(Bucket::Day(TODAY - 1)));
    assert!(without.admits_bucket(Bucket::Day(TODAY)));
    assert!(!without.admits_bucket(Bucket::Hour(T.0 / HOUR)));
    assert!(without.admits_bucket(Bucket::Hour(T.0 / HOUR + 1)));

    // Only what is dated from the arrival on, in the day it falls in.
    assert_eq!(
        log.digest(&ROOM, without.permanent).unwrap(),
        [(Bucket::Day(TODAY), sum_of(&[(evening.key(), false)]))]
    );
    let keys = log.keys(&ROOM, TODAY, without.permanent).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key, evening.key());
    assert_eq!(log.digest(&ROOM, with.permanent).unwrap().len(), 2);

    // The narrower of two bounds wins, kind by kind.
    let erased = Since {
        ephemeral: at(2 * HOUR),
        permanent: at(2 * HOUR),
    };
    assert_eq!(
        with.narrow(erased),
        Since {
            ephemeral: at(2 * HOUR),
            permanent: at(2 * HOUR),
        }
    );
    assert_eq!(without.narrow(Since::ALL), without);
}

#[test]
fn an_erase_empties_the_digest_and_what_comes_after_counts_again() {
    let (_dir, store) = store();
    store
        .update(|txn| {
            for i in 0..1500u16 {
                append_in(txn, &permanent(2, at(0), &i.to_string()), &Quota::NONE)?;
            }
            Ok::<_, PermanentError>(())
        })
        .unwrap();
    let log = PermanentLog::new(&store);
    assert_eq!(log.digest(&ROOM, ALL).unwrap()[0].1.count, 1500);
    assert_eq!(log.keys(&ROOM, TODAY, ALL).unwrap().len(), 1500);
    // Interrupted: the digest is already empty, what comes meanwhile counts.
    assert!(!log.erase_step(&ROOM, at(DAY)).unwrap());
    assert!(log.digest(&ROOM, ALL).unwrap().is_empty());
    let newer = permanent(1, at(DAY), "newer");
    log.append(&newer).unwrap();
    log.erase(&ROOM, at(DAY + 5)).unwrap();
    assert_eq!(
        log.digest(&ROOM, ALL).unwrap(),
        [(Bucket::Day(TODAY + 1), sum_of(&[(newer.key(), false)]))]
    );
    assert_eq!(log.keys(&ROOM, TODAY, ALL).unwrap(), []);
    log.erase(&ROOM, at(DAY + 6)).unwrap();
    assert!(log.digest(&ROOM, ALL).unwrap().is_empty());
}

#[test]
fn a_refused_or_failed_append_leaves_the_digest_as_it_was() {
    let (_dir, store) = store();
    let log = PermanentLog::new(&store);
    let first = permanent(1, at(0), "first");
    log.append(&first).unwrap();
    let before = log.digest(&ROOM, ALL).unwrap();

    // Same key, other content.
    let mut other = permanent(1, at(0), "other");
    other.message.id = first.message.id;
    other.signature = identity(1).sign(b"akiba/msg/v1", &other.message.signing_bytes());
    assert!(matches!(
        log.append(&other),
        Err(PermanentError::Equivocation)
    ));
    let tiny = Quota {
        room: Some(10),
        author: None,
    };
    let big = permanent(2, at(0), "big");
    assert!(matches!(
        log.append_with(&big, &tiny),
        Err(PermanentError::QuotaReached { author: false })
    ));
    // An append undone with its transaction leaves nothing in the digest.
    let undone = permanent(3, at(0), "undone");
    let failed: Result<(), PermanentError> = store.update(|txn| {
        append_in(txn, &undone, &Quota::NONE)?;
        Err(PermanentError::Damaged)
    });
    assert!(failed.is_err());
    assert_eq!(log.digest(&ROOM, ALL).unwrap(), before);
}

#[test]
fn the_same_messages_give_the_same_digest_in_any_order() {
    let messages: Vec<_> = (0..40u8)
        .map(|i| permanent(i % 5 + 1, at(u64::from(i) * 3 * HOUR), &i.to_string()))
        .collect();
    let (_a_dir, a) = store();
    let (_b_dir, b) = store();
    for m in &messages {
        PermanentLog::new(&a).append(m).unwrap();
    }
    for m in messages.iter().rev() {
        PermanentLog::new(&b).append(m).unwrap();
    }
    let digest = PermanentLog::new(&a).digest(&ROOM, ALL).unwrap();
    assert_eq!(digest.len(), 6);
    assert_eq!(digest, PermanentLog::new(&b).digest(&ROOM, ALL).unwrap());
}

#[test]
fn ephemeral_digests_count_live_messages_by_hour() {
    let clock = ManualClock::new(at(2 * HOUR));
    let mut store = EphemeralStore::new(clock.clone());
    let early = say(
        1,
        ROOM,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        at(0),
        "early",
    );
    let late = say(
        2,
        ROOM,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        at(2 * HOUR),
        "late",
    );
    let elsewhere = say(
        1,
        OTHER,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        at(0),
        "elsewhere",
    );
    for m in [&early, &late, &elsewhere] {
        store.insert(m.clone()).unwrap();
    }
    let hour = T.0 / HOUR;
    assert_eq!(
        store.digest(&ROOM, ALL),
        [
            (Bucket::Hour(hour), sum_of(&[(early.key(), false)])),
            (Bucket::Hour(hour + 2), sum_of(&[(late.key(), false)])),
        ]
    );
    assert_eq!(
        store.keys(&ROOM, hour, ALL),
        [KeyEntry {
            key: early.key(),
            at: at(0),
            held: Held::Ephemeral,
        }]
    );
    assert_eq!(store.digest(&ROOM, at(HOUR)).len(), 1);
    assert!(store.keys(&ROOM, hour, at(HOUR)).is_empty());
    assert_eq!(store.get(&late.key()), Some(&late));
    assert!(store.knows(&late.key()));
    let unknown = MessageKey {
        author: identity(1).public(),
        id: MessageId([4; 16]),
    };
    assert!(!store.knows(&unknown));

    // Gone once expired, but still known: it is not asked for again.
    clock.advance(Duration::from_secs(11 * 3600));
    assert_eq!(clock.wall(), at(13 * HOUR));
    assert_eq!(store.digest(&ROOM, ALL).len(), 1);
    assert_eq!(store.get(&early.key()), None);
    assert!(store.knows(&early.key()));
    // Forgotten with its room: no longer counted, still known.
    store.remove_room(&ROOM);
    assert!(store.digest(&ROOM, ALL).is_empty());
    assert!(store.knows(&late.key()));
}
