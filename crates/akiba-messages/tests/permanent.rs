use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{
    AppendOutcome, PermanentError, PermanentLog, Quota, StoredEntry, append_in,
};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::Identity;
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_store::kdf::KdfParams;
use akiba_store::record::{Table, pad};
use akiba_store::store::EncryptedStore;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const ROOM: RoomId = RoomId([9u8; 32]);
const OTHER: RoomId = RoomId([7u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);

fn say(seed: u8, room: RoomId, mode: MessageMode, text: &str) -> SignedMessage {
    SignedMessage::sign(
        &Identity::from_secret_bytes(&[seed; 32]),
        room,
        T,
        mode,
        Body::Text(text.into()),
    )
    .unwrap()
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn append_then_read_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    for (seed, text) in [(1, "kenji here"), (2, "lina here"), (3, "noor here")] {
        log.append(&say(seed, ROOM, MessageMode::Permanent, text))
            .unwrap();
    }
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert_eq!(entries.len(), 3);
    assert!(matches!(&entries[2], StoredEntry::Message { seq: 2, .. }));
    assert!(log.read(&OTHER, 0, 10).unwrap().is_empty());
    assert_eq!(log.read(&ROOM, 1, 1).unwrap().len(), 1);
}

#[test]
fn refuses_ephemeral_and_forged_messages() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    assert!(matches!(
        log.append(&say(
            1,
            ROOM,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "x"
        )),
        Err(PermanentError::NotPermanent)
    ));
    let mut forged = say(1, ROOM, MessageMode::Permanent, "x");
    forged.message.body = Body::Text("y".into());
    assert!(matches!(
        log.append(&forged),
        Err(PermanentError::Invalid(_))
    ));
}

#[test]
fn duplicate_returns_the_same_sequence() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "once");
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Appended(0));
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Duplicate(0));
}

#[test]
fn delete_for_everyone_leaves_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "oops");
    log.append(&m).unwrap();
    assert!(log.delete_for_everyone(&delete(1, ROOM, m.key())).unwrap());
    assert!(matches!(
        log.read(&ROOM, 0, 10).unwrap()[0],
        StoredEntry::Deleted { seq: 0, key, .. } if key == m.key()
    ));
    assert!(!log.delete_for_everyone(&delete(1, ROOM, m.key())).unwrap());
    // The tombstone keeps the key: a replay is still a duplicate.
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Duplicate(0));
}

#[test]
fn log_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    PermanentLog::new(&store)
        .append(&say(1, ROOM, MessageMode::Permanent, "kept"))
        .unwrap();
    drop(store);
    let store = EncryptedStore::open(dir.path(), b"correct horse").unwrap();
    assert_eq!(
        PermanentLog::new(&store).read(&ROOM, 0, 10).unwrap().len(),
        1
    );
}

#[test]
fn ephemeral_text_never_reaches_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let mut eph = EphemeralStore::new(ManualClock::new(T));
    eph.insert(say(
        1,
        ROOM,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "EPHEMERAL-MARKER-7f3a",
    ))
    .unwrap();
    PermanentLog::new(&store)
        .append(&say(
            2,
            ROOM,
            MessageMode::Permanent,
            "PERMANENT-MARKER-9c1e",
        ))
        .unwrap();
    drop(store);
    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(!contains(&raw, b"EPHEMERAL-MARKER"));
    assert!(!contains(&raw, b"PERMANENT-MARKER"));
    assert_eq!(eph.len(), 1);
}

#[test]
fn delete_refuses_an_index_entry_pointing_at_another_message() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let a = say(1, ROOM, MessageMode::Permanent, "message a");
    log.append(&a).unwrap();
    let b = say(2, ROOM, MessageMode::Permanent, "message b");
    // Key and value encodings duplicated from permanent.rs on purpose: room (32 bytes),
    // author (32), message id (16); value is postcard (u64 sequence, 32-byte content hash).
    let mut key = Vec::new();
    key.extend_from_slice(&ROOM.0);
    key.extend_from_slice(&b.message.author.to_bytes());
    key.extend_from_slice(&b.message.id.0);
    let value = postcard::to_allocvec(&(0u64, b.message.content_hash())).unwrap();
    store
        .put(akiba_store::record::Table::MessageIndex, &key, &value)
        .unwrap();
    assert!(matches!(
        log.delete_for_everyone(&delete(2, ROOM, b.key())),
        Err(PermanentError::Damaged)
    ));
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert!(
        matches!(&entries[0], StoredEntry::Message { seq: 0, message } if message.message.id == a.message.id)
    );
}

fn signed(seed: u8, room: RoomId, id: [u8; 16], text: &str) -> SignedMessage {
    let identity = Identity::from_secret_bytes(&[seed; 32]);
    let mut m = say(seed, room, MessageMode::Permanent, text);
    m.message.id = MessageId(id);
    m.signature = identity.sign(b"akiba/msg/v1", &m.message.signing_bytes());
    m
}

#[test]
fn equivocation_is_refused_and_original_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    log.append(&signed(1, ROOM, [5; 16], "first")).unwrap();
    assert!(matches!(
        log.append(&signed(1, ROOM, [5; 16], "second")),
        Err(PermanentError::Equivocation)
    ));
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        matches!(&entries[0], StoredEntry::Message { message, .. } if message.message.body == Body::Text("first".into()))
    );
}

#[test]
fn same_id_different_authors_both_logged() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    assert_eq!(
        log.append(&signed(1, ROOM, [5; 16], "kenji")).unwrap(),
        AppendOutcome::Appended(0)
    );
    assert_eq!(
        log.append(&signed(2, ROOM, [5; 16], "lina")).unwrap(),
        AppendOutcome::Appended(1)
    );
}

#[test]
fn concurrent_appends_get_distinct_sequences() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    std::thread::scope(|s| {
        for seed in [1u8, 2] {
            let store = &store;
            s.spawn(move || {
                let log = PermanentLog::new(store);
                for i in 0..50u8 {
                    let outcome = log.append(&signed(seed, ROOM, [i; 16], "m")).unwrap();
                    assert!(matches!(outcome, AppendOutcome::Appended(_)));
                }
            });
        }
    });
    let entries = PermanentLog::new(&store).read(&ROOM, 0, 200).unwrap();
    assert_eq!(entries.len(), 100);
    let seqs: std::collections::BTreeSet<u64> = entries
        .iter()
        .map(|e| match e {
            StoredEntry::Message { seq, .. } | StoredEntry::Deleted { seq, .. } => *seq,
        })
        .collect();
    assert_eq!(seqs, (0..100).collect());
}

#[test]
fn get_and_delete_take_a_message_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let kenji = signed(1, ROOM, [5; 16], "kenji");
    let lina = signed(2, ROOM, [5; 16], "lina");
    log.append(&kenji).unwrap();
    log.append(&lina).unwrap();
    assert!(
        matches!(log.get(&ROOM, &lina.key()).unwrap(), Some(StoredEntry::Message { seq: 1, message }) if message == lina)
    );
    assert!(log.get(&OTHER, &lina.key()).unwrap().is_none());
    assert!(
        log.delete_for_everyone(&delete(1, ROOM, kenji.key()))
            .unwrap()
    );
    assert!(matches!(
        log.get(&ROOM, &kenji.key()).unwrap(),
        Some(StoredEntry::Deleted { seq: 0, .. })
    ));
    assert!(matches!(
        log.get(&ROOM, &lina.key()).unwrap(),
        Some(StoredEntry::Message { .. })
    ));
}

#[test]
fn noncanonical_reencoding_is_a_duplicate_in_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "kept");
    log.append(&m).unwrap();
    let bytes = akiba_proto::wire::encode(&m);
    let author_len = postcard::to_allocvec(&m.message.author).unwrap().len();
    let start = 1 + 32 + 16 + author_len;
    let canonical = postcard::to_allocvec(&m.message.sent_at).unwrap();
    let mut overlong = canonical.clone();
    *overlong.last_mut().unwrap() |= 0x80;
    overlong.push(0x00);
    let rewritten = [
        &bytes[..start],
        &overlong,
        &bytes[start + canonical.len()..],
    ]
    .concat();
    if let Ok(again) = akiba_proto::wire::decode(&rewritten) {
        assert_eq!(log.append(&again).unwrap(), AppendOutcome::Duplicate(0));
    }
    assert_eq!(log.read(&ROOM, 0, 10).unwrap().len(), 1);
}

#[test]
fn permanent_log_reports_swapped_records_as_damaged() {
    use redb::{Database, ReadableTable, TableDefinition};
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    log.append(&say(1, ROOM, MessageMode::Permanent, "a"))
        .unwrap();
    log.append(&say(2, ROOM, MessageMode::Permanent, "b"))
        .unwrap();
    drop(store);
    {
        let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");
        let db = Database::open(dir.path().join("profile.redb")).unwrap();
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
            for (i, (key, _)) in entries.iter().enumerate() {
                let value = &entries[(i + 1) % entries.len()].1;
                t.insert(key.as_slice(), value.as_slice()).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let store = EncryptedStore::open(dir.path(), b"correct horse").unwrap();
    assert!(matches!(
        PermanentLog::new(&store).read(&ROOM, 0, 10),
        Err(PermanentError::Damaged)
    ));
}

#[test]
fn read_last_returns_the_end_of_the_log_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    assert!(log.read_last(&ROOM, 2).unwrap().is_empty());
    for text in ["one", "two", "three"] {
        log.append(&say(1, ROOM, MessageMode::Permanent, text))
            .unwrap();
    }
    let seqs = |limit| -> Vec<u64> {
        let entries = log.read_last(&ROOM, limit).unwrap();
        entries
            .iter()
            .map(|e| match e {
                StoredEntry::Message { seq, .. } | StoredEntry::Deleted { seq, .. } => *seq,
            })
            .collect()
    };
    assert_eq!(seqs(2), [1, 2]);
    assert_eq!(seqs(10), [0, 1, 2]);
}

// ---- Plan 3, task 4: quotas, erase, signed deletions ----

const LATER: Timestamp = Timestamp(1_800_000_100_000);

fn create(dir: &tempfile::TempDir) -> EncryptedStore {
    EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap()
}

fn reopen(dir: &tempfile::TempDir) -> EncryptedStore {
    EncryptedStore::open(dir.path(), b"correct horse").unwrap()
}

/// Sealed size of a logged message, computed apart from the log: nonce (24),
/// padded value (tag byte then wire bytes), tag (16).
fn sealed(m: &SignedMessage) -> u64 {
    let mut value = vec![0u8];
    value.extend_from_slice(&akiba_proto::wire::encode(m));
    (24 + pad(&value).unwrap().len() + 16) as u64
}

/// Sealed size of a kept deletion: tag 2, then the encoded deletion.
fn sealed_deletion(d: &SignedDeletion) -> u64 {
    (24 + pad(&[[2u8].as_slice(), &d.encode()].concat())
        .unwrap()
        .len()
        + 16) as u64
}

fn author(seed: u8) -> akiba_proto::identity::PublicIdentity {
    Identity::from_secret_bytes(&[seed; 32]).public()
}

fn delete(seed: u8, room: RoomId, target: MessageKey) -> SignedDeletion {
    SignedDeletion::sign(&Identity::from_secret_bytes(&[seed; 32]), room, target, T)
}

fn seq_of(e: &StoredEntry) -> u64 {
    match e {
        StoredEntry::Message { seq, .. } | StoredEntry::Deleted { seq, .. } => *seq,
    }
}

fn record_count(dir: &tempfile::TempDir) -> usize {
    use redb::{Database, ReadableDatabase, ReadableTableMetadata, TableDefinition};
    let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");
    let db = Database::open(dir.path().join("profile.redb")).unwrap();
    let tx = db.begin_read().unwrap();
    tx.open_table(records).unwrap().len().unwrap() as usize
}

#[test]
fn quota_constants_follow_the_owner_decision() {
    assert_eq!(
        Quota::CONTACT,
        Quota {
            room: None,
            author: Some(200_000_000)
        }
    );
    assert_eq!(
        Quota::ROOM,
        Quota {
            room: Some(500_000_000),
            author: Some(100_000_000)
        }
    );
    assert_eq!(
        Quota::NONE,
        Quota {
            room: None,
            author: None
        }
    );
}

#[test]
fn a_contact_past_its_quota_is_refused_and_ours_still_pass() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    let one = sealed(&say(2, ROOM, MessageMode::Permanent, "a"));
    let contact = Quota {
        room: None,
        author: Some(2 * one),
    };
    for text in ["a", "b"] {
        let m = say(2, ROOM, MessageMode::Permanent, text);
        assert!(matches!(
            log.append_with(&m, &contact),
            Ok(AppendOutcome::Appended(_))
        ));
    }
    let third = say(2, ROOM, MessageMode::Permanent, "c");
    assert!(matches!(
        log.append_with(&third, &contact),
        Err(PermanentError::QuotaReached { author: true })
    ));
    // Ours are never limited, and the contact's usage is unchanged.
    for _ in 0..3 {
        log.append(&say(1, ROOM, MessageMode::Permanent, "mine"))
            .unwrap();
    }
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), 2 * one);
    assert_eq!(log.read(&ROOM, 0, 10).unwrap().len(), 5);
    // A room limit counts every author.
    let room = Quota {
        room: Some(5 * one),
        author: None,
    };
    assert!(matches!(
        log.append_with(&say(3, ROOM, MessageMode::Permanent, "d"), &room),
        Err(PermanentError::QuotaReached { author: false })
    ));
    // The same quota inside a larger transaction.
    let refused = store.update(|txn| append_in(txn, &third, &contact));
    assert!(matches!(
        refused,
        Err(PermanentError::QuotaReached { author: true })
    ));
}

#[test]
fn usage_counts_sealed_bytes_and_goes_back_to_zero_after_erase() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), 0);
    let short = say(2, ROOM, MessageMode::Permanent, "short");
    let long = say(2, ROOM, MessageMode::Permanent, &"x".repeat(3000));
    log.append(&short).unwrap();
    log.append(&long).unwrap();
    log.append(&say(1, ROOM, MessageMode::Permanent, "mine"))
        .unwrap();
    assert!(sealed(&long) > sealed(&short));
    assert_eq!(
        log.usage(&ROOM, &author(2)).unwrap(),
        sealed(&short) + sealed(&long)
    );
    assert_eq!(log.usage(&OTHER, &author(2)).unwrap(), 0);
    // A deletion gives the space back.
    assert!(
        log.delete_for_everyone(&delete(2, ROOM, long.key()))
            .unwrap()
    );
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), sealed(&short));
    log.erase(&ROOM, LATER).unwrap();
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), 0);
    assert_eq!(log.usage(&ROOM, &author(1)).unwrap(), 0);
}

#[test]
fn a_duplicate_is_never_refused_for_space() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    let m = say(2, ROOM, MessageMode::Permanent, "once");
    let exact = Quota {
        room: Some(sealed(&m)),
        author: Some(sealed(&m)),
    };
    assert_eq!(
        log.append_with(&m, &exact).unwrap(),
        AppendOutcome::Appended(0)
    );
    assert_eq!(
        log.append_with(&m, &exact).unwrap(),
        AppendOutcome::Duplicate(0)
    );
}

#[test]
fn erase_removes_every_record_of_the_room_and_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let kept = say(3, OTHER, MessageMode::Permanent, "other room");
    PermanentLog::new(&store).append(&kept).unwrap();
    drop(store);
    let before = record_count(&dir);

    let store = reopen(&dir);
    let log = PermanentLog::new(&store);
    let mut keys = Vec::new();
    for (seed, text) in [(1, "kenji"), (2, "lina"), (2, "lina again")] {
        let m = say(seed, ROOM, MessageMode::Permanent, text);
        keys.push(m.key());
        log.append(&m).unwrap();
    }
    assert!(log.delete_for_everyone(&delete(2, ROOM, keys[1])).unwrap());
    // A deletion kept for a message not received yet is a record too.
    let unseen = MessageKey {
        author: author(2),
        id: MessageId([8; 16]),
    };
    log.delete_for_everyone(&delete(2, ROOM, unseen)).unwrap();
    assert_eq!(log.erased_until(&ROOM).unwrap(), None);
    log.erase(&ROOM, LATER).unwrap();

    assert!(log.read(&ROOM, 0, 10).unwrap().is_empty());
    assert!(log.read_last(&ROOM, 10).unwrap().is_empty());
    for key in keys.iter().chain([&unseen]) {
        assert!(log.get(&ROOM, key).unwrap().is_none());
    }
    assert_eq!(log.erased_until(&ROOM).unwrap(), Some(LATER));
    assert_eq!(log.erased_until(&OTHER).unwrap(), None);
    assert_eq!(log.pending_erase(&ROOM).unwrap(), None);
    assert!(log.get(&OTHER, &kept.key()).unwrap().is_some());
    assert_eq!(log.read(&OTHER, 0, 10).unwrap().len(), 1);
    // The room goes on after the erase.
    let next = say(1, ROOM, MessageMode::Permanent, "after");
    assert_eq!(log.append(&next).unwrap(), AppendOutcome::Appended(4));
    assert_eq!(log.read(&ROOM, 0, 10).unwrap().len(), 1);
    drop(store);
    // Only the room counter is left of the room: no message, index or usage record.
    let store = reopen(&dir);
    PermanentLog::new(&store).erase(&ROOM, LATER).unwrap();
    drop(store);
    assert_eq!(record_count(&dir), before + 1);
}

#[test]
fn an_interrupted_erase_can_be_finished() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    store
        .update(|txn| {
            for i in 0..1500u16 {
                let m = say(2, ROOM, MessageMode::Permanent, &i.to_string());
                append_in(txn, &m, &Quota::NONE)?;
            }
            Ok::<_, PermanentError>(())
        })
        .unwrap();
    let log = PermanentLog::new(&store);
    assert!(!log.erase_step(&ROOM, LATER).unwrap());
    drop(store);

    let store = reopen(&dir);
    let log = PermanentLog::new(&store);
    assert_eq!(log.pending_erase(&ROOM).unwrap(), Some(LATER));
    assert_eq!(log.erased_until(&ROOM).unwrap(), None);
    let (left, more) = log.read_before(&ROOM, None, 2000).unwrap();
    assert_eq!(left.len(), 500);
    assert!(!more);
    assert_eq!(seq_of(&left[0]), 1000);
    // A message that arrives meanwhile is not part of the erase.
    let newer = say(1, ROOM, MessageMode::Permanent, "newer");
    log.append(&newer).unwrap();
    log.erase(&ROOM, Timestamp(LATER.0 + 5)).unwrap();
    assert_eq!(log.pending_erase(&ROOM).unwrap(), None);
    assert_eq!(log.erased_until(&ROOM).unwrap(), Some(LATER));
    let entries = log.read(&ROOM, 0, 2000).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        matches!(&entries[0], StoredEntry::Message { seq: 1500, message } if *message == newer)
    );
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), 0);
    assert_eq!(log.usage(&ROOM, &author(1)).unwrap(), sealed(&newer));
}

#[test]
fn a_deletion_replaces_the_message_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let m = say(2, ROOM, MessageMode::Permanent, "oops");
    let kept = say(1, ROOM, MessageMode::Permanent, "kept");
    let log = PermanentLog::new(&store);
    log.append(&m).unwrap();
    log.append(&kept).unwrap();
    let d = delete(2, ROOM, m.key());
    assert!(log.delete_for_everyone(&d).unwrap());
    assert!(!log.delete_for_everyone(&d).unwrap());
    drop(store);

    let store = reopen(&dir);
    let log = PermanentLog::new(&store);
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(matches!(
        &entries[0],
        StoredEntry::Deleted { seq: 0, key, deletion: Some(stored) } if *key == m.key() && *stored == d
    ));
    assert!(matches!(&entries[1], StoredEntry::Message { seq: 1, .. }));
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Duplicate(0));
    // A forged deletion changes nothing.
    let mut forged = delete(2, ROOM, kept.key());
    forged.at = LATER;
    assert!(matches!(
        log.delete_for_everyone(&forged),
        Err(PermanentError::InvalidDeletion)
    ));
    assert!(matches!(
        log.get(&ROOM, &kept.key()).unwrap(),
        Some(StoredEntry::Message { .. })
    ));
}

#[test]
fn a_deletion_received_first_blocks_the_message() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    let m = say(2, ROOM, MessageMode::Permanent, "late");
    let d = delete(2, ROOM, m.key());
    assert!(log.delete_for_everyone(&d).unwrap());
    assert!(!log.delete_for_everyone(&d).unwrap());
    assert_eq!(log.append(&m).unwrap(), AppendOutcome::Duplicate(0));
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(matches!(
        &entries[0],
        StoredEntry::Deleted { seq: 0, deletion: Some(stored), .. } if *stored == d
    ));
    // The blocked message takes no space; the kept deletion does (see below).
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), sealed_deletion(&d));
    drop(store);
    let store = reopen(&dir);
    assert_eq!(
        PermanentLog::new(&store).append(&m).unwrap(),
        AppendOutcome::Duplicate(0)
    );
}

#[test]
fn plan_2_counters_and_tombstones_are_still_read() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    let a = say(1, ROOM, MessageMode::Permanent, "a");
    let b = say(2, ROOM, MessageMode::Permanent, "b");
    log.append(&a).unwrap();
    log.append(&b).unwrap();
    // Plan 2 records, written by hand: a bare counter, and a tombstone with
    // tag 1, author (32 bytes) and id (16 bytes).
    store
        .put(
            Table::RoomLogs,
            &ROOM.0,
            &postcard::to_allocvec(&2u64).unwrap(),
        )
        .unwrap();
    let mut key = ROOM.0.to_vec();
    key.extend_from_slice(&1u64.to_be_bytes());
    let mut tombstone = vec![1u8];
    tombstone.extend_from_slice(&b.message.author.to_bytes());
    tombstone.extend_from_slice(&b.message.id.0);
    store.put(Table::Messages, &key, &tombstone).unwrap();

    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert!(matches!(&entries[0], StoredEntry::Message { seq: 0, .. }));
    assert!(matches!(
        &entries[1],
        StoredEntry::Deleted { seq: 1, key, deletion: None } if *key == b.key()
    ));
    assert_eq!(log.erased_until(&ROOM).unwrap(), None);
    assert!(!log.delete_for_everyone(&delete(2, ROOM, b.key())).unwrap());
    assert_eq!(log.append(&b).unwrap(), AppendOutcome::Duplicate(1));
    let c = say(3, ROOM, MessageMode::Permanent, "c");
    assert_eq!(log.append(&c).unwrap(), AppendOutcome::Appended(2));
    let (all, more) = log.read_before(&ROOM, None, 10).unwrap();
    assert_eq!(all.len(), 3);
    assert!(!more);
    log.erase(&ROOM, LATER).unwrap();
    assert!(log.read(&ROOM, 0, 10).unwrap().is_empty());
}

#[test]
fn reading_backwards_gives_every_entry_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    assert!(!log.read_before(&ROOM, None, 10).unwrap().1);
    let mut keys = Vec::new();
    for i in 0..25u8 {
        let m = say(1 + i % 3, ROOM, MessageMode::Permanent, &i.to_string());
        keys.push(m.key());
        log.append(&m).unwrap();
    }
    log.delete_for_everyone(&delete(1, ROOM, keys[0])).unwrap();
    let mut seen = Vec::new();
    let mut before = None;
    let mut pages = 0;
    loop {
        let (page, more) = log.read_before(&ROOM, before, 10).unwrap();
        pages += 1;
        let seqs: Vec<u64> = page.iter().map(seq_of).collect();
        assert!(seqs.windows(2).all(|w| w[0] + 1 == w[1]), "oldest first");
        before = seqs.first().copied();
        seen.splice(0..0, seqs);
        if !more {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, (0..25).collect::<Vec<u64>>());
    assert!(log.read_before(&ROOM, Some(0), 10).unwrap().0.is_empty());
    assert_eq!(log.read_before(&ROOM, Some(99), 5).unwrap().0.len(), 5);
}

#[test]
fn compaction_shrinks_the_file_after_an_erase() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let text = "z".repeat(4000);
    store
        .update(|txn| {
            for _ in 0..400 {
                let m = say(2, ROOM, MessageMode::Permanent, &text);
                append_in(txn, &m, &Quota::NONE)?;
            }
            Ok::<_, PermanentError>(())
        })
        .unwrap();
    let log = PermanentLog::new(&store);
    log.erase(&ROOM, LATER).unwrap();
    store.request_compaction().unwrap();
    drop(store);
    let file = dir.path().join("profile.redb");
    let big = std::fs::metadata(&file).unwrap().len();
    assert!(big > 4_000_000, "{big}");

    let store = reopen(&dir);
    assert!(!store.compaction_pending().unwrap());
    drop(store);
    let small = std::fs::metadata(&file).unwrap().len();
    assert!(small < big / 4, "{small} vs {big}");
}

#[test]
fn a_deletion_kept_ahead_takes_space_and_can_be_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir);
    let log = PermanentLog::new(&store);
    let unseen = |id: u8| MessageKey {
        author: author(2),
        id: MessageId([id; 16]),
    };
    let first = delete(2, ROOM, unseen(1));
    assert!(log.delete_with(&first, &Quota::NONE).unwrap());
    let one = (24
        + pad(&[[2u8].as_slice(), &first.encode()].concat())
            .unwrap()
            .len()
        + 16) as u64;
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), one);
    // Counted against the author of the target, like its messages.
    let full = Quota {
        room: None,
        author: Some(one),
    };
    assert!(matches!(
        log.delete_with(&delete(2, ROOM, unseen(2)), &full),
        Err(PermanentError::QuotaReached { author: true })
    ));
    assert!(log.get(&ROOM, &unseen(2)).unwrap().is_none());
    // Deleting a message that is there always passes: it gives space back.
    let m = say(2, ROOM, MessageMode::Permanent, "there");
    log.append(&m).unwrap();
    assert!(log.delete_with(&delete(2, ROOM, m.key()), &full).unwrap());
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), one);
    log.erase(&ROOM, LATER).unwrap();
    assert_eq!(log.usage(&ROOM, &author(2)).unwrap(), 0);
}

/// A permanent message written by version 3 (no lifetime in its bytes) still
/// loads, verifies and is served as it was signed.
#[test]
fn a_v3_permanent_message_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let kenji = Identity::from_secret_bytes(&[1; 32]);
    let mut message = say(1, ROOM, MessageMode::Permanent, "kept from before").message;
    message.version = 3;
    let signature = kenji.sign(b"akiba/msg/v1", &message.signing_bytes());
    let old = SignedMessage { message, signature };
    assert_eq!(old.verify(), Ok(()));
    {
        let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
        PermanentLog::new(&store).append(&old).unwrap();
    }
    let store = reopen(&dir);
    let log = PermanentLog::new(&store);
    match log.get(&ROOM, &old.key()).unwrap() {
        Some(StoredEntry::Message { message, .. }) => {
            assert_eq!(message, old);
            assert_eq!(message.message.version, 3);
            assert_eq!(message.verify(), Ok(()));
            assert_eq!(message.expires_at(), None);
        }
        other => panic!("{other:?}"),
    }
}

fn a_work(byte: u8) -> akiba_proto::pow::Proofs {
    use akiba_proto::pow::{PROOFS_BYTES, Proofs};
    let mut bytes = [byte; PROOFS_BYTES];
    // The profile work differs from the message's.
    bytes[PROOFS_BYTES - 1] = byte.wrapping_add(1);
    Proofs::from_bytes(&bytes)
}

#[test]
fn the_work_of_a_permanent_message_is_kept_with_it_and_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let worked = say(1, ROOM, MessageMode::Permanent, "worked one");
    let plain = say(2, ROOM, MessageMode::Permanent, "plain one");
    let work = a_work(0xA7);
    let log = PermanentLog::new(&store);
    assert_eq!(
        log.append_worked_with(&worked, &work, &Quota::ROOM)
            .unwrap(),
        AppendOutcome::Appended(0)
    );
    log.append(&plain).unwrap();
    // Read as any other message.
    assert!(matches!(
        log.get(&ROOM, &worked.key()).unwrap(),
        Some(StoredEntry::Message { seq: 0, .. })
    ));
    assert_eq!(log.read(&ROOM, 0, 10).unwrap().len(), 2);
    drop(store);
    // After a restart: both works are there, and only with their message.
    let store = EncryptedStore::open(dir.path(), b"correct horse").unwrap();
    let log = PermanentLog::new(&store);
    assert_eq!(log.proofs(&ROOM, &worked.key()).unwrap(), Some(work));
    assert_eq!(log.proofs(&ROOM, &plain.key()).unwrap(), None);
    assert_eq!(log.proofs(&OTHER, &worked.key()).unwrap(), None);
    // A duplicate keeps the first work.
    assert_eq!(
        log.append_worked_with(&worked, &a_work(1), &Quota::ROOM)
            .unwrap(),
        AppendOutcome::Duplicate(0)
    );
    assert_eq!(log.proofs(&ROOM, &worked.key()).unwrap(), Some(work));
    drop(store);
    // Nothing of it in clear on disk.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!contains(&bytes, &work.message.to_bytes()));
        assert!(!contains(&bytes, &work.profile.to_bytes()));
        assert!(!contains(&bytes, b"worked one"));
    }
}

#[test]
fn the_work_goes_with_its_message() {
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"correct horse", FAST).unwrap();
    let log = PermanentLog::new(&store);
    let m = say(1, ROOM, MessageMode::Permanent, "soon gone");
    log.append_worked_with(&m, &a_work(3), &Quota::ROOM)
        .unwrap();
    let deletion = SignedDeletion::sign(&Identity::from_secret_bytes(&[1; 32]), ROOM, m.key(), T);
    assert!(log.delete_for_everyone(&deletion).unwrap());
    assert_eq!(log.proofs(&ROOM, &m.key()).unwrap(), None);
}
