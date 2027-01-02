use std::collections::HashSet;
use std::path::Path;

use akiba_core::rooms::{Departed, MAX_ROOMS, Room, RoomBook, RoomError, RoomKeys, RoomStatus};
use akiba_mls::MlsError;
use akiba_mls::branch::Chain;
use akiba_mls::checks::Refusal;
use akiba_mls::room::{RoomGroup, RoomOpened};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::room::{RoomName, RoomOp, Topic};
use akiba_store::kdf::KdfParams;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};
use akiba_tor::{ClientAuthPublic, ClientAuthSecret, MAX_AUTHORIZED_CLIENTS, OnionAddress};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const T0: Timestamp = Timestamp(1_800_000_000_000);
const DAY: u64 = 86_400_000;

fn after(ms: u64) -> Timestamp {
    Timestamp(T0.0 + ms)
}

fn nick(s: &str) -> Nick {
    Nick::parse(s).unwrap()
}

fn create(dir: &Path) -> EncryptedStore {
    EncryptedStore::create(dir, b"password", FAST).unwrap()
}

fn reopen(dir: &Path) -> EncryptedStore {
    EncryptedStore::open(dir, b"password").unwrap()
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A member and its copy of the room.
struct Peer {
    id: Identity,
    room: Room,
}

impl Peer {
    fn who(&self) -> PublicIdentity {
        self.id.public()
    }

    /// The access key this member's card shows.
    fn key(&self) -> ClientAuthPublic {
        self.room.keys.client.public()
    }

    fn address(&self) -> OnionAddress {
        self.room.keys.service.address()
    }
}

/// `name` created by `creator`, alone in it.
fn new_room(creator: &str, name: &str) -> Peer {
    let id = Identity::generate();
    let keys = RoomKeys::generate();
    let group = RoomGroup::create(
        &id,
        keys.card(nick(creator)),
        RoomName::parse(name).unwrap(),
        T0,
    )
    .unwrap();
    let chain = Chain::new(group.room());
    let room = Room::new(keys, group, chain, T0).unwrap();
    Peer { id, room }
}

/// `by` commits `op` and every one of `others` merges it, at `now`.
fn commit(by: &mut Peer, others: &mut [&mut Peer], op: RoomOp, now: Timestamp) {
    let own = by.room.group.commit_op(&by.id, op, None).unwrap();
    let bytes = own.bytes.clone();
    let cert = by.room.stage(&by.id, own);
    by.room.merge_own(now).unwrap();
    for other in others {
        receive(other, &bytes, cert.clone(), now);
    }
}

fn receive(by: &mut Peer, bytes: &[u8], cert: akiba_proto::chain::CommitCert, now: Timestamp) {
    let RoomOpened::Commit(incoming) = by.room.group.open(bytes).unwrap() else {
        panic!("expected a commit");
    };
    by.room
        .merge_incoming(*incoming, cert, bytes.to_vec(), now)
        .unwrap();
}

/// `by` adds a newcomer named `name` with `keys`; `others` follow.
fn add_with(by: &mut Peer, others: &mut [&mut Peer], name: &str, keys: RoomKeys) -> Peer {
    let id = Identity::generate();
    let card = keys.card(nick(name));
    add_card(by, others, id, keys, card)
}

fn add_card(
    by: &mut Peer,
    others: &mut [&mut Peer],
    id: Identity,
    keys: RoomKeys,
    card: akiba_mls::card::MemberCard,
) -> Peer {
    let (pending, key_package) = RoomGroup::start_join(&id, card, by.room.id).unwrap();
    // Each arrives later than the one before, as in a real room.
    let op = RoomOp::Add {
        who: id.public(),
        at: after(by.room.group.epoch()),
        by_phrase: false,
    };
    let own = by
        .room
        .group
        .commit_op(&by.id, op, Some(&key_package))
        .unwrap();
    let bytes = own.bytes.clone();
    let welcome = own.welcome.clone().unwrap();
    let cert = by.room.stage(&by.id, own);
    by.room.merge_own(T0).unwrap();
    for other in others {
        receive(other, &bytes, cert.clone(), T0);
    }
    let info = by.room.chain.join_info(welcome);
    let group = pending.finish(&id, &info.welcome, by.who()).unwrap();
    let chain = Chain::from_join(group.room(), info.certs, info.authorities).unwrap();
    let room = Room::new(keys, group, chain, T0).unwrap();
    Peer { id, room }
}

fn add(by: &mut Peer, others: &mut [&mut Peer], name: &str) -> Peer {
    add_with(by, others, name, RoomKeys::generate())
}

/// The keys the room's service accepts at `now`.
fn authorized(peer: &Peer, now: Timestamp) -> Vec<ClientAuthPublic> {
    peer.room.authorized(now).keys()
}

/// The addresses the room calls, its own (probed) left out.
fn called(peer: &Peer) -> Vec<OnionAddress> {
    peer.room
        .client_keys()
        .into_iter()
        .map(|(address, _)| address)
        .filter(|address| *address != peer.address())
        .collect()
}

fn book_with(store: &EncryptedStore, room: Room) -> RoomBook {
    let mut book = RoomBook::load(store).unwrap();
    book.insert(store, room, T0).unwrap();
    book
}

fn save(store: &EncryptedStore, room: &mut Room, now: Timestamp) {
    store.update(|txn| RoomBook::save(txn, room, now)).unwrap();
}

#[test]
fn each_room_has_its_own_address_and_keys() {
    let one = new_room("kenji", "#den");
    let two = new_room("kenji", "#attic");
    let (a, b) = (&one.room, &two.room);
    assert_ne!(a.id, b.id);
    assert_ne!(a.keys.service.address(), b.keys.service.address());
    assert_ne!(a.keys.client.public(), b.keys.client.public());
    assert_ne!(a.keys.probe.public(), b.keys.probe.public());
    assert_ne!(a.keys.client.public(), a.keys.probe.public());
    // The card shows this room's address and key, to the others of this room.
    let card = &a.group.cards()[0].1;
    assert_eq!(card.onion, a.keys.service.address().to_bytes());
    assert_eq!(card.client_key, a.keys.client.public().to_bytes());
    // Alone, the service is opened to the probe only, which calls it.
    assert_eq!(a.authorized(T0).keys(), [a.keys.probe.public()]);
    let calls = a.client_keys();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, a.keys.service.address());
    assert_eq!(*calls[0].1.to_bytes(), *a.keys.probe.to_bytes());
}

#[test]
fn a_full_room_never_exceeds_the_cap() {
    let mut kenji = new_room("kenji", "#den");
    let mut members = Vec::new();
    for i in 0..99 {
        let id = Identity::generate();
        let keys = RoomKeys::generate();
        let (_, key_package) =
            RoomGroup::start_join(&id, keys.card(nick(&format!("m{i}"))), kenji.room.id).unwrap();
        let op = RoomOp::Add {
            who: id.public(),
            at: T0,
            by_phrase: false,
        };
        let own = kenji
            .room
            .group
            .commit_op(&kenji.id, op, Some(&key_package))
            .unwrap();
        kenji.room.stage(&kenji.id, own);
        kenji.room.merge_own(T0).unwrap();
        members.push(keys.client.public());
    }
    let departed: Vec<ClientAuthPublic> = (0..60u64)
        .map(|i| {
            let key = ClientAuthSecret::generate().public();
            kenji.room.departed.push(Departed {
                who: Identity::generate().public(),
                client_key: key.to_bytes(),
                epoch: i,
                until: after(7 * DAY + i),
            });
            key
        })
        .collect();
    let keys = authorized(&kenji, T0);
    assert_eq!(keys.len(), MAX_AUTHORIZED_CLIENTS);
    assert!(keys.contains(&kenji.room.keys.probe.public()));
    assert!(
        members.iter().all(|k| keys.contains(k)),
        "a member left out"
    );
    // 99 members and the probe leave room for 50: the oldest ten are out.
    assert!(departed[10..].iter().all(|k| keys.contains(k)));
    assert!(departed[..10].iter().all(|k| !keys.contains(k)));
}

#[test]
fn a_kicked_member_keeps_7_days_of_restricted_access() {
    let mut kenji = new_room("kenji", "#den");
    let mut lina = add(&mut kenji, &mut [], "lina");
    let sam = add(&mut kenji, &mut [&mut lina], "sam");
    assert!(authorized(&lina, T0).contains(&sam.key()));
    assert!(called(&lina).contains(&sam.address()));
    let epoch = kenji.room.group.epoch();
    let kicked = after(DAY);
    commit(
        &mut kenji,
        &mut [&mut lina],
        RoomOp::Kick(sam.who()),
        kicked,
    );
    // Both the one who kicked and the one who followed remember it.
    for peer in [&kenji, &lina] {
        assert_eq!(peer.room.departed.len(), 1);
        let gone = &peer.room.departed[0];
        assert_eq!(gone.who, sam.who());
        assert_eq!(gone.epoch, epoch);
        assert_eq!(gone.until, after(8 * DAY));
        assert!(authorized(peer, after(8 * DAY - 1)).contains(&sam.key()));
        assert!(!authorized(peer, after(8 * DAY)).contains(&sam.key()));
        // Only to be told: the room never calls sam again.
        assert!(!called(peer).contains(&sam.address()));
    }
    // Added again, sam is a member like the others, with its new key only.
    let id = sam.id;
    let keys = RoomKeys::generate();
    let card = keys.card(nick("sam"));
    let back = add_card(&mut kenji, &mut [&mut lina], id, keys, card);
    for peer in [&kenji, &lina] {
        assert!(peer.room.departed.is_empty());
        assert!(authorized(peer, after(30 * DAY)).contains(&back.key()));
    }
}

#[test]
fn a_commit_that_does_not_match_its_certificate_changes_nothing() {
    let mut kenji = new_room("kenji", "#den");
    let mut lina = add(&mut kenji, &mut [], "lina");
    let topic = RoomOp::Topic(Topic::parse("tides").unwrap());
    let own = kenji.room.group.commit_op(&kenji.id, topic, None).unwrap();
    let bytes = own.bytes.clone();
    let mut wrong = kenji.room.stage(&kenji.id, own);
    wrong.parent[0] ^= 1;
    let (epoch, head) = (lina.room.group.epoch(), lina.room.chain.head());
    let RoomOpened::Commit(incoming) = lina.room.group.open(&bytes).unwrap() else {
        panic!("expected a commit");
    };
    let refused = lina.room.merge_incoming(*incoming, wrong, bytes, T0);
    assert!(matches!(
        refused,
        Err(RoomError::Mls(MlsError::Refused(Refusal::CertMismatch)))
    ));
    assert_eq!(lina.room.group.epoch(), epoch);
    assert_eq!(lina.room.chain.head(), head);
}

#[test]
fn a_crash_between_commit_and_save_never_reuses_an_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let kenji = new_room("kenji", "#den");
    let (me, id) = (kenji.id, kenji.room.id);
    let mut book = book_with(&store, kenji.room);
    let topic = |t: &str| RoomOp::Topic(Topic::parse(t).unwrap());

    // Lost before the save: nothing had left, the epoch is still free.
    let room = book.get_mut(&id).unwrap();
    let own = room.group.commit_op(&me, topic("tides"), None).unwrap();
    room.stage(&me, own);
    drop(book);
    let mut book = RoomBook::load(&store).unwrap();
    let room = book.get_mut(&id).unwrap();
    assert_eq!((room.group.epoch(), room.chain.next_epoch()), (0, 0));
    assert!(room.pending().is_none());

    // A transaction that fails leaves all of it, never a part.
    let own = room.group.commit_op(&me, topic("tides"), None).unwrap();
    room.stage(&me, own);
    let failed: Result<(), RoomError> = store.update(|txn| {
        RoomBook::save(txn, room, T0)?;
        Err(StoreError::NotFound.into())
    });
    assert!(failed.is_err());
    drop(book);
    let mut book = RoomBook::load(&store).unwrap();
    assert!(book.get(&id).unwrap().pending().is_none());

    // Lost after the save: the same commit is still the one of this epoch.
    let room = book.get_mut(&id).unwrap();
    let own = room.group.commit_op(&me, topic("tides"), None).unwrap();
    let bytes = own.bytes.clone();
    let cert = room.stage(&me, own);
    save(&store, room, T0);
    drop(book);
    let mut book = RoomBook::load(&store).unwrap();
    let room = book.get_mut(&id).unwrap();
    let pending = room.pending().unwrap();
    assert_eq!(pending.cert, cert);
    assert_eq!(pending.bytes, bytes);
    assert!(
        room.group.commit_op(&me, topic("reefs"), None).is_err(),
        "a second commit in the same epoch"
    );
    room.merge_own(T0).unwrap();
    save(&store, room, T0);
    drop(book);
    let book = RoomBook::load(&store).unwrap();
    let room = book.get(&id).unwrap();
    assert_eq!((room.group.epoch(), room.chain.next_epoch()), (1, 1));
    assert_eq!(room.group.state().topic.as_str(), "tides");
    assert!(room.pending().is_none());
    assert_eq!(
        RoomBook::commit_bytes(&store, &id, 0).unwrap().as_deref(),
        Some(&bytes)
    );
}

#[test]
fn rooms_survive_restart_and_nothing_readable_is_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut kenji = new_room("kenji-du-port", "#the-lighthouse-den");
    let mut lina = add(&mut kenji, &mut [], "lina-du-phare");
    let sam = add(&mut kenji, &mut [&mut lina], "sam-des-dunes");
    let topic = "meet at the old pier";
    commit(
        &mut kenji,
        &mut [&mut lina],
        RoomOp::Topic(Topic::parse(topic).unwrap()),
        after(1),
    );
    commit(
        &mut kenji,
        &mut [&mut lina],
        RoomOp::Kick(sam.who()),
        after(2),
    );
    kenji.room.status = RoomStatus::Leaving;
    let id = kenji.room.id;
    let state = kenji.room.group.state().clone();
    let chain = kenji.room.chain.clone();
    let departed = kenji.room.departed.clone();
    let (renewed, allowed) = (kenji.room.last_renewal, authorized(&kenji, after(3)));
    let secrets = [
        *kenji.room.keys.service.seed(),
        *kenji.room.keys.client.to_bytes(),
        *kenji.room.keys.probe.to_bytes(),
    ];
    let addresses = [kenji.address().to_bytes(), lina.address().to_bytes()];
    let book = book_with(&store, kenji.room);
    drop(book);
    drop(store);

    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    for text in [
        "the-lighthouse-den",
        topic,
        "kenji-du-port",
        "lina-du-phare",
        "sam-des-dunes",
    ] {
        assert!(!holds(&raw, text.as_bytes()), "{text} on disk");
    }
    for bytes in secrets.iter().chain(&addresses) {
        assert!(!holds(&raw, bytes));
    }
    assert!(!holds(&raw, &id.0));

    let store = reopen(dir.path());
    let mut book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().count(), 1);
    let room = book.get(&id).unwrap();
    assert_eq!(room.group.state(), &state);
    assert_eq!(room.chain, chain);
    assert_eq!(room.status, RoomStatus::Leaving);
    assert_eq!(room.departed, departed);
    assert_eq!(room.last_renewal, renewed);
    assert_eq!(room.authorized(after(3)).keys(), allowed);
    assert_eq!(*room.keys.service.seed(), secrets[0]);
    assert_eq!(*room.keys.client.to_bytes(), secrets[1]);
    assert_eq!(*room.keys.probe.to_bytes(), secrets[2]);

    assert!(book.remove(&store, &id).unwrap());
    assert!(!book.remove(&store, &id).unwrap());
    assert!(book.get(&id).is_none());
    assert_eq!(RoomBook::load(&store).unwrap().iter().count(), 0);
    assert!(RoomGroup::load(&store, &id.0).unwrap().is_none());
    for epoch in 0..4 {
        assert!(
            RoomBook::commit_bytes(&store, &id, epoch)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_removed_member_keeps_its_room_until_it_is_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut kenji = new_room("kenji", "#den");
    let mut sam = add(&mut kenji, &mut [], "sam");
    let gone = sam.who();
    commit(&mut kenji, &mut [&mut sam], RoomOp::Kick(gone), T0);
    assert!(!sam.room.group.is_member());
    // Those who stay did not leave.
    assert!(sam.room.departed.is_empty());
    sam.room.status = RoomStatus::Removed {
        by: Some(kenji.who()),
        banned: false,
    };
    let id = sam.room.id;
    // Out of the room, it holds no card and calls nobody.
    assert!(sam.room.group.cards().is_empty());
    drop(book_with(&store, sam.room));
    let book = RoomBook::load(&store).unwrap();
    let room = book.get(&id).unwrap();
    assert!(!room.group.is_member());
    assert_eq!(room.chain.next_epoch(), 2);
    // The same after a restart: the tree of a room left is not read again.
    assert!(room.group.cards().is_empty());
    assert_eq!(room.client_keys().len(), 1);
}

#[test]
fn old_commit_bytes_are_purged_certificates_stay() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let kenji = new_room("kenji", "#den");
    let (me, id) = (kenji.id, kenji.room.id);
    let mut book = book_with(&store, kenji.room);
    let renew = |room: &mut Room, at: Timestamp| {
        let own = room.group.renew(&me, None).unwrap();
        let len = own.bytes.len();
        room.stage(&me, own);
        room.merge_own(at).unwrap();
        save(&store, room, at);
        len
    };
    let kept = |epoch| {
        RoomBook::commit_bytes(&store, &id, epoch)
            .unwrap()
            .is_some()
    };
    let room = book.get_mut(&id).unwrap();
    renew(room, T0);
    renew(room, after(30 * DAY - 1));
    assert!(kept(0) && kept(1));
    renew(room, after(30 * DAY));
    assert!(!kept(0), "30 days old");
    assert!(kept(1) && kept(2));
    // Past the size budget, the oldest go first.
    let len = renew(room, after(30 * DAY));
    assert!(kept(1) && kept(2) && kept(3));
    room.set_commit_budget(2 * len + len / 2);
    renew(room, after(30 * DAY));
    assert!(!kept(1) && !kept(2));
    assert!(kept(3) && kept(4));
    drop(book);
    let book = RoomBook::load(&store).unwrap();
    let chain = &book.get(&id).unwrap().chain;
    assert_eq!(chain.since(0).len(), 5);
}

#[test]
fn a_card_that_copies_another_address_is_ignored() {
    let mut kenji = new_room("kenji", "#den");
    let mut lina = add(&mut kenji, &mut [], "lina");
    // yuki shows lina's address, orin lina's access key.
    let keys = RoomKeys::generate();
    let mut card = keys.card(nick("yuki"));
    card.onion = lina.address().to_bytes();
    let yuki = add_card(
        &mut kenji,
        &mut [&mut lina],
        Identity::generate(),
        keys,
        card,
    );
    let keys = RoomKeys::generate();
    let own_address = keys.service.address();
    let mut card = keys.card(nick("orin"));
    card.client_key = lina.key().to_bytes();
    let orin = add_card(
        &mut kenji,
        &mut [&mut lina],
        Identity::generate(),
        keys,
        card,
    );
    // The room goes on with all four.
    assert_eq!(kenji.room.group.state().members.len(), 4);
    for peer in [&kenji, &yuki, &orin] {
        let calls = called(peer);
        let twice = calls.iter().filter(|a| **a == lina.address()).count();
        assert_eq!(twice, 1);
        assert!(!calls.contains(&own_address));
        let allowed = authorized(peer, T0);
        assert!(!allowed.contains(&yuki.key()));
        assert_eq!(allowed.iter().filter(|k| **k == lina.key()).count(), 1);
    }
    // Gone, a copier is not let back to be told either.
    commit(&mut kenji, &mut [&mut lina], RoomOp::Kick(yuki.who()), T0);
    assert!(kenji.room.departed.is_empty());
}

#[test]
fn a_card_copied_in_the_commit_that_brings_its_owner_is_ignored() {
    let mut kenji = new_room("kenji", "#den");
    let mut lina = add(&mut kenji, &mut [], "lina");
    // In the very commit that adds sam, kenji takes sam's address.
    let id = Identity::generate();
    let keys = RoomKeys::generate();
    let (_, key_package) =
        RoomGroup::start_join(&id, keys.card(nick("sam")), kenji.room.id).unwrap();
    let mut card = kenji.room.keys.card(nick("kenji"));
    card.onion = keys.service.address().to_bytes();
    let op = RoomOp::Add {
        who: id.public(),
        at: after(1),
        by_phrase: false,
    };
    let own = kenji
        .room
        .group
        .add_showing(&kenji.id, op, &key_package, &card)
        .unwrap();
    let bytes = own.bytes.clone();
    let cert = kenji.room.stage(&kenji.id, own);
    kenji.room.merge_own(T0).unwrap();
    receive(&mut lina, &bytes, cert, T0);
    // sam showed this address first, in its KeyPackage.
    let allowed = authorized(&lina, T0);
    assert!(allowed.contains(&keys.client.public()));
    assert!(!allowed.contains(&kenji.key()));
    assert!(called(&lina).contains(&keys.service.address()));
}

#[test]
fn a_member_who_renews_into_anothers_address_is_the_one_ignored() {
    let mut kenji = new_room("kenji", "#den");
    let mut sam = add(&mut kenji, &mut [], "sam");
    let mut lina = add(&mut kenji, &mut [&mut sam], "lina");
    // sam came first, but lina showed this address first.
    let mut card = sam.room.keys.card(nick("sam"));
    card.onion = lina.address().to_bytes();
    let own = sam.room.group.renew(&sam.id, Some(card)).unwrap();
    let bytes = own.bytes.clone();
    let cert = sam.room.stage(&sam.id, own);
    sam.room.merge_own(T0).unwrap();
    receive(&mut kenji, &bytes, cert.clone(), T0);
    receive(&mut lina, &bytes, cert, T0);
    assert!(called(&kenji).contains(&lina.address()));
    assert!(authorized(&kenji, T0).contains(&lina.key()));
    assert!(!authorized(&kenji, T0).contains(&sam.key()));
    // lina ignores it too, though the copied address is its own.
    assert!(!authorized(&lina, T0).contains(&sam.key()));
    assert!(!called(&lina).contains(&lina.address()));
}

#[test]
fn the_book_holds_20_rooms_at_most() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut book = RoomBook::load(&store).unwrap();
    for i in 0..MAX_ROOMS {
        let room = new_room("kenji", &format!("#room{i}")).room;
        book.insert(&store, room, T0).unwrap();
    }
    let extra = new_room("kenji", "#extra").room;
    let id = extra.id;
    assert!(matches!(
        book.insert(&store, extra, T0),
        Err(RoomError::Full { max: MAX_ROOMS })
    ));
    assert!(RoomGroup::load(&store, &id.0).unwrap().is_none());
    let book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().count(), MAX_ROOMS);
    let names: Vec<String> = book
        .iter()
        .map(|r| r.group.state().name.as_str().to_owned())
        .collect();
    assert_eq!(names.first().map(String::as_str), Some("room0"));
    assert_eq!(names.last().map(String::as_str), Some("room19"));
}

#[test]
fn a_commit_not_staged_is_never_saved_nor_merged() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let kenji = new_room("kenji", "#den");
    let (me, id) = (kenji.id, kenji.room.id);
    let mut book = book_with(&store, kenji.room);
    let room = book.get_mut(&id).unwrap();
    let topic = |t: &str| RoomOp::Topic(Topic::parse(t).unwrap());
    // Saved as it is, this room could not be read back.
    room.group.commit_op(&me, topic("tides"), None).unwrap();
    let saved = store.update(|txn| RoomBook::save(txn, room, T0));
    assert!(matches!(saved, Err(RoomError::Unstaged)));
    assert_eq!(RoomBook::load(&store).unwrap().iter().count(), 1);
    // Nor is the certificate of another commit given to this one.
    room.group.clear_own().unwrap();
    let own = room.group.commit_op(&me, topic("tides"), None).unwrap();
    room.stage(&me, own);
    room.group.clear_own().unwrap();
    room.group.commit_op(&me, topic("reefs"), None).unwrap();
    assert!(matches!(room.merge_own(T0), Err(RoomError::Unstaged)));
    assert_eq!(room.group.epoch(), 0);
}

#[test]
fn a_branch_taken_replaces_the_certificates_saved() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut kenji = new_room("kenji", "#den");
    let mut lina = add(&mut kenji, &mut [], "lina");
    // They commit apart in the same epoch: lina renews, kenji sets the topic.
    let own = lina.room.group.renew(&lina.id, None).unwrap();
    lina.room.stage(&lina.id, own);
    lina.room.merge_own(T0).unwrap();
    let topic = RoomOp::Topic(Topic::parse("tides").unwrap());
    commit(&mut kenji, &mut [], topic, T0);
    let (me, id) = (lina.id, lina.room.id);
    let card = lina.room.keys.card(nick("lina"));
    let mut book = book_with(&store, lina.room);
    assert!(RoomBook::commit_bytes(&store, &id, 1).unwrap().is_some());

    // lina takes kenji's branch and comes back by an external commit.
    let room = book.get_mut(&id).unwrap();
    let theirs = kenji.room.chain.since(1);
    let winner = room
        .chain
        .check_winner(theirs, &kenji.room.chain.changes(1))
        .unwrap();
    let info = kenji.room.group.group_info(&kenji.id).unwrap();
    let (group, own) = RoomGroup::rejoin(&me, card, &info, &winner).unwrap();
    room.chain.adopt(&winner).unwrap();
    let cert = own.certify(&me, id, room.chain.head());
    room.chain.push(cert, &group.state().authority()).unwrap();
    room.chain.set_state(group.state()).unwrap();
    room.group = group;
    save(&store, room, T0);
    let chain = room.chain.clone();
    drop(book);

    let book = RoomBook::load(&store).unwrap();
    assert_eq!(book.get(&id).unwrap().chain, chain);
    // The bytes of the branch left are gone with it.
    assert!(RoomBook::commit_bytes(&store, &id, 1).unwrap().is_none());
}

/// What the profile holds for the room `id`, as it is: its record and its
/// group.
fn records_of(store: &EncryptedStore, id: &RoomId) -> [Option<Vec<u8>>; 2] {
    [Table::Rooms, Table::MlsState]
        .map(|table| store.get(table, &id.0).unwrap().map(|v| v.to_vec()))
}

#[test]
fn a_damaged_room_is_set_aside_and_the_others_still_load() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut book = RoomBook::load(&store).unwrap();
    let mut ids = Vec::new();
    for name in ["#harbor", "#dunes", "#pier", "#lantern"] {
        let room = new_room("kenji", name).room;
        ids.push(room.id);
        book.insert(&store, room, T0).unwrap();
    }
    let [harbor, dunes, pier, lantern] = ids[..] else {
        unreachable!()
    };
    // A copy of one room, to try to add it again once it is damaged.
    let copy = RoomBook::load(&store)
        .unwrap()
        .into_rooms()
        .into_iter()
        .find(|r| r.id == dunes)
        .unwrap();
    drop(book);

    // Three kinds of damage: a record that does not read, a group missing,
    // a group that does not read.
    let [dunes_record, _] = records_of(&store, &dunes);
    let [_, pier_group] = records_of(&store, &pier);
    store.put(Table::Rooms, &dunes.0, b"not a room").unwrap();
    store.delete(Table::MlsState, &pier.0).unwrap();
    store
        .put(Table::MlsState, &lantern.0, b"not a group")
        .unwrap();
    let damaged = [dunes, pier, lantern];
    let before = damaged.map(|id| records_of(&store, &id));

    let mut book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().map(|r| r.id).collect::<Vec<_>>(), [harbor]);
    assert_eq!(book.unreadable(), damaged);
    assert_eq!(damaged.map(|id| records_of(&store, &id)), before);

    // Adding or removing other rooms keeps them, as they are.
    assert!(matches!(
        book.insert(&store, copy, T0),
        Err(RoomError::Exists)
    ));
    let beacon = new_room("kenji", "#beacon").room;
    let beacon_id = beacon.id;
    book.insert(&store, beacon, T0).unwrap();
    assert!(book.remove(&store, &harbor).unwrap());
    assert!(!book.remove(&store, &dunes).unwrap());
    assert_eq!(damaged.map(|id| records_of(&store, &id)), before);
    drop(book);
    drop(store);

    let store = reopen(dir.path());
    let book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().map(|r| r.id).collect::<Vec<_>>(), [beacon_id]);
    assert_eq!(book.unreadable(), damaged);
    assert_eq!(damaged.map(|id| records_of(&store, &id)), before);

    // Nothing of them was lost: repaired, they load again.
    store
        .put(Table::Rooms, &dunes.0, &dunes_record.unwrap())
        .unwrap();
    store
        .put(Table::MlsState, &pier.0, &pier_group.unwrap())
        .unwrap();
    let book = RoomBook::load(&store).unwrap();
    let loaded: HashSet<_> = book.iter().map(|r| r.id).collect();
    assert_eq!(loaded, HashSet::from([beacon_id, dunes, pier]));
    assert_eq!(book.unreadable(), [lantern]);
}

#[test]
fn a_room_set_aside_still_counts_against_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut book = RoomBook::load(&store).unwrap();
    let damaged = new_room("kenji", "#damaged").room;
    let id = damaged.id;
    book.insert(&store, damaged, T0).unwrap();
    drop(book);
    store.put(Table::Rooms, &id.0, b"not a room").unwrap();

    let mut book = RoomBook::load(&store).unwrap();
    for i in 1..MAX_ROOMS {
        let room = new_room("kenji", &format!("#room{i}")).room;
        book.insert(&store, room, T0).unwrap();
    }
    let extra = new_room("kenji", "#extra").room;
    assert!(matches!(
        book.insert(&store, extra, T0),
        Err(RoomError::Full { max: MAX_ROOMS })
    ));
    let book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().count(), MAX_ROOMS - 1);
    assert_eq!(book.unreadable(), [id]);
}

// Task 18: a room set aside can be forgotten.

#[test]
fn a_room_set_aside_can_be_forgotten_and_what_still_reads_goes_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let mut book = RoomBook::load(&store).unwrap();
    let mut ids = Vec::new();
    for name in ["#harbor", "#dunes", "#pier"] {
        let room = new_room("kenji", name).room;
        ids.push(room.id);
        book.insert(&store, room, T0).unwrap();
    }
    let [harbor, dunes, pier] = ids[..] else {
        unreachable!()
    };
    drop(book);
    // A record that does not read, and a group missing: its record still reads.
    store.put(Table::Rooms, &dunes.0, b"not a room").unwrap();
    store.delete(Table::MlsState, &pier.0).unwrap();

    let mut book = RoomBook::load(&store).unwrap();
    assert_eq!(book.unreadable(), [dunes, pier]);
    // Only a room set aside: a sound one is left by the normal ways.
    assert!(!book.forget_unreadable(&store, &harbor).unwrap());
    assert!(book.forget_unreadable(&store, &dunes).unwrap());
    assert!(book.forget_unreadable(&store, &pier).unwrap());
    assert!(!book.forget_unreadable(&store, &pier).unwrap());
    assert!(book.unreadable().is_empty());
    assert_eq!(records_of(&store, &dunes), [None, None]);
    assert_eq!(records_of(&store, &pier), [None, None]);
    drop(book);
    drop(store);

    let store = reopen(dir.path());
    let book = RoomBook::load(&store).unwrap();
    assert_eq!(book.iter().map(|r| r.id).collect::<Vec<_>>(), [harbor]);
    assert!(book.unreadable().is_empty());
    // Their places are free again.
    let mut book = book;
    for i in 1..MAX_ROOMS {
        let room = new_room("kenji", &format!("#room{i}")).room;
        book.insert(&store, room, T0).unwrap();
    }
}

#[test]
fn room_types_never_print_names_or_addresses() {
    use akiba_core::events::{RoomMember, RoomView};
    use akiba_proto::room::{Ban, Role, RoomSettings};
    let me = Identity::generate().public();
    let orin = Identity::generate().public();
    let view = RoomView {
        room: RoomId([3; 32]),
        name: RoomName::parse("#tea").unwrap(),
        topic: Topic::parse("tides at dawn").unwrap(),
        settings: RoomSettings::default(),
        on_lobby: false,
        status: RoomStatus::Active,
        my_role: Some(Role::Owner),
        me,
        members: vec![RoomMember {
            identity: me,
            nick: nick("kenji"),
            role: Role::Owner,
            online: true,
            joined_at: T0,
            invited_by: None,
            by_phrase: false,
        }],
        moderators: Vec::new(),
        bans: vec![Ban {
            who: orin,
            nick: nick("orin"),
        }],
        open: true,
        muted_until: None,
    };
    let printed = format!("{view:?}");
    for secret in ["tea", "tides", "kenji", "orin"] {
        assert!(!printed.contains(secret), "{secret} in {printed}");
    }
}

#[test]
fn a_room_is_open_as_its_kind_and_the_presences_say() {
    use akiba_core::rooms::{RoomKind, is_open};
    use akiba_proto::room::RoomState;
    let kenji = Identity::from_secret_bytes(&[1; 32]).public();
    let plain = RoomState::create(RoomName::parse("#tea").unwrap(), kenji, T0);
    let required = plain
        .apply(kenji, &RoomOp::ModeratorRequired(true))
        .unwrap();
    let now = after(DAY);
    let minute = 60_000;
    let seen = |ago: u64| Some(Timestamp(now.0 - ago));
    for state in [&plain, &required] {
        for kind in [RoomKind::Public, RoomKind::Listed] {
            // Always a presence of the owner or a moderator: 3 min at most.
            assert!(!is_open(state, kind, None, now), "{kind:?}");
            assert!(is_open(state, kind, seen(0), now), "{kind:?}");
            assert!(is_open(state, kind, seen(3 * minute - 1), now), "{kind:?}");
            assert!(!is_open(state, kind, seen(3 * minute), now), "{kind:?}");
            assert!(!is_open(state, kind, seen(DAY), now), "{kind:?}");
            // Dated ahead by more than the clocks may differ: not counted.
            let ahead = |ms: u64| Some(Timestamp(now.0 + ms));
            assert!(is_open(state, kind, ahead(5 * minute), now), "{kind:?}");
            assert!(
                !is_open(state, kind, ahead(5 * minute + 1), now),
                "{kind:?}"
            );
        }
    }
    // Unlisted: only with "Moderator required".
    for last in [None, seen(DAY)] {
        assert!(is_open(&plain, RoomKind::Unlisted, last, now));
        assert!(!is_open(&required, RoomKind::Unlisted, last, now));
    }
    assert!(is_open(&required, RoomKind::Unlisted, seen(minute), now));
    assert!(!is_open(
        &required,
        RoomKind::Unlisted,
        seen(3 * minute),
        now
    ));
}

#[test]
fn a_mute_holds_12_h_from_its_date_by_this_clock() {
    use akiba_core::rooms::{muted_until, silenced};
    use akiba_proto::room::{RoomState, mute_until};
    let kenji = Identity::from_secret_bytes(&[1; 32]).public();
    let mika = Identity::from_secret_bytes(&[7; 32]).public();
    let tao = Identity::from_secret_bytes(&[8; 32]).public();
    let mut state = RoomState::create(RoomName::parse("#tea").unwrap(), kenji, T0);
    for who in [mika, tao] {
        let add = RoomOp::Add {
            who,
            at: T0,
            by_phrase: false,
        };
        state = state.apply(kenji, &add).unwrap();
    }
    let made = after(DAY);
    let end = mute_until(made);
    let muted = state
        .apply(
            kenji,
            &RoomOp::Mute {
                who: mika,
                until: end,
            },
        )
        .unwrap();
    let hour = 3_600_000;
    assert_eq!(muted_until(&muted, &mika, made), Some(end));
    assert_eq!(muted_until(&muted, &mika, Timestamp(end.0 - 1)), Some(end));
    assert_eq!(muted_until(&muted, &mika, end), None);
    assert_eq!(muted_until(&muted, &tao, made), None);
    assert_eq!(muted_until(&state, &mika, made), None);
    // Written during the mute: never taken, even later; before or after it is.
    assert!(silenced(&muted, &mika, made, made));
    assert!(silenced(
        &muted,
        &mika,
        Timestamp(made.0 + hour),
        after(3 * DAY)
    ));
    assert!(!silenced(
        &muted,
        &mika,
        Timestamp(made.0 - 1),
        after(3 * DAY)
    ));
    assert!(!silenced(&muted, &mika, end, end));
    // Coming while it holds: not taken, whatever its date says.
    assert!(silenced(&muted, &mika, Timestamp(made.0 - DAY), made));
    assert!(!silenced(&muted, &tao, made, made));
    // A mute dated further ahead than the clocks differ counts for nothing.
    let far = mute_until(after(30 * DAY));
    let bogus = state
        .apply(
            kenji,
            &RoomOp::Mute {
                who: mika,
                until: far,
            },
        )
        .unwrap();
    assert_eq!(muted_until(&bogus, &mika, made), None);
    assert!(!silenced(&bogus, &mika, made, made));
    let soon = Timestamp(after(30 * DAY).0 - 5 * 60_000);
    assert_eq!(muted_until(&bogus, &mika, soon), Some(far));
}
