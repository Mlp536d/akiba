use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{AppendOutcome, PermanentError, PermanentLog, StoredEntry};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageId, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_store::kdf::KdfParams;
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
        log.append(&say(1, ROOM, MessageMode::Ephemeral, "x")),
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
    assert!(log.delete_for_everyone(&ROOM, &m.key()).unwrap());
    assert!(matches!(
        log.read(&ROOM, 0, 10).unwrap()[0],
        StoredEntry::Deleted { seq: 0, key } if key == m.key()
    ));
    assert!(!log.delete_for_everyone(&ROOM, &m.key()).unwrap());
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
        MessageMode::Ephemeral,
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
        log.delete_for_everyone(&ROOM, &b.key()),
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
    assert!(log.delete_for_everyone(&ROOM, &kenji.key()).unwrap());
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
