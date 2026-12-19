use akiba_messages::clock::ManualClock;
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{AppendOutcome, PermanentError, PermanentLog, StoredEntry};
use akiba_proto::identity::Identity;
use akiba_proto::message::{Body, MessageMode, RoomId, SignedMessage, Timestamp};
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
    assert!(log.delete_for_everyone(&ROOM, &m.message.id).unwrap());
    assert!(matches!(
        log.read(&ROOM, 0, 10).unwrap()[0],
        StoredEntry::Deleted { seq: 0, .. }
    ));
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
    // Key and value encodings duplicated from permanent.rs on purpose:
    // room (32 bytes) then message id (16 bytes); value is postcard u64 (0 is one byte).
    let mut key = Vec::new();
    key.extend_from_slice(&ROOM.0);
    key.extend_from_slice(&b.message.id.0);
    store
        .put(akiba_store::record::Table::MessageIndex, &key, &[0u8])
        .unwrap();
    assert!(matches!(
        log.delete_for_everyone(&ROOM, &b.message.id),
        Err(PermanentError::Damaged)
    ));
    let entries = log.read(&ROOM, 0, 10).unwrap();
    assert!(
        matches!(&entries[0], StoredEntry::Message { seq: 0, message } if message.message.id == a.message.id)
    );
}
