use std::path::Path;

use akiba_core::contacts::{Contact, ContactBook, ContactError, MAX_CONTACTS, OnionKeys, Upsert};
use akiba_core::handshake::NewContact;
use akiba_mls::MlsError;
use akiba_mls::dm::DmGroup;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use akiba_tor::{ClientAuthSecret, OnionIdentity};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const NOW: Timestamp = Timestamp(1_800_000_000_000);

fn nick(s: &str) -> Nick {
    Nick::parse(s).unwrap()
}

fn create(dir: &Path) -> EncryptedStore {
    EncryptedStore::create(dir, b"password", FAST).unwrap()
}

fn reopen(dir: &Path) -> EncryptedStore {
    EncryptedStore::open(dir, b"password").unwrap()
}

/// `peer` as `me` knows it after an exchange, with fresh keys and a fresh group.
fn new_contact(me: &Identity, peer: &Identity, name: &str) -> NewContact {
    let (_, key_package) = DmGroup::start_join(peer).unwrap();
    let (group, _) = DmGroup::create(me, &key_package, None).unwrap();
    NewContact {
        identity: peer.public(),
        nick: nick(name),
        onion: OnionIdentity::generate().address(),
        their_key: ClientAuthSecret::generate().public(),
        reach_key: ClientAuthSecret::generate(),
        group,
        room: None,
    }
}

fn ids(book: &ContactBook) -> Vec<PublicIdentity> {
    book.iter().map(|c| c.identity).collect()
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn same(a: &Contact, b: &Contact) -> bool {
    a.identity == b.identity
        && a.local_name == b.local_name
        && a.nick_at_add == b.nick_at_add
        && a.onion == b.onion
        && *a.reach_key.to_bytes() == *b.reach_key.to_bytes()
        && a.their_key == b.their_key
        && a.room == b.room
        && a.added_at == b.added_at
}

#[test]
fn contacts_survive_reopen_and_are_sealed_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    assert_eq!(book.len(), 0);
    for (peer, name) in [(&lina, "lina-du-port"), (&noor, "noor-du-phare")] {
        let new = new_contact(&kenji, peer, name);
        assert_eq!(book.upsert(&store, new, NOW).unwrap(), Upsert::Added);
    }
    drop(store);

    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    for contact in book.iter() {
        assert!(!holds(&raw, &contact.identity.to_bytes()));
        assert!(!holds(&raw, &contact.onion.to_bytes()));
        assert!(!holds(&raw, &contact.their_key.to_bytes()));
        assert!(!holds(&raw, &*contact.reach_key.to_bytes()));
        assert!(!holds(&raw, &contact.room.0));
        assert!(!holds(&raw, contact.local_name.as_str().as_bytes()));
    }

    let store = reopen(dir.path());
    let read = ContactBook::load(&store).unwrap();
    assert_eq!(ids(&read), [lina.public(), noor.public()]);
    assert!(read.iter().zip(book.iter()).all(|(a, b)| same(a, b)));
    let contact = read.get(&lina.public()).unwrap();
    assert_eq!(contact.nick_at_add, nick("lina-du-port"));
    assert_eq!(contact.added_at, NOW);
    assert_eq!(
        contact.room,
        RoomId::direct(&kenji.public(), &lina.public())
    );
    // The conversation is there too.
    let group = DmGroup::load(&store, &contact.room.0).unwrap().unwrap();
    assert_eq!(group.peer(), lina.public());
}

/// Plan 2 allowed names that are refused now: they stay readable on disk.
#[test]
fn a_contact_and_a_profile_saved_with_an_old_name_still_load() {
    let old = Nick::from_saved("k\u{0435}nji").unwrap();
    assert!(Nick::parse(old.as_str()).is_err());
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = Profile::create(dir.path(), old.clone(), "password", FAST).unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let mut book = ContactBook::load(&store).unwrap();
    let mut new = new_contact(&kenji, &lina, "lina");
    new.nick = Nick::from_saved("lina\u{3164}").unwrap();
    book.upsert(&store, new, NOW).unwrap();
    book.upsert(&store, new_contact(&kenji, &noor, "noor"), NOW)
        .unwrap();
    let hidden = Nick::from_saved("n\u{03bf}or").unwrap();
    book.rename(&store, &noor.public(), hidden.clone()).unwrap();
    drop(store);

    let (store, profile) = Profile::unlock(dir.path(), "password").unwrap();
    assert_eq!(profile.nick, old);
    let read = ContactBook::load(&store).unwrap();
    let lina = read.get(&lina.public()).unwrap();
    assert_eq!(lina.nick_at_add.as_str(), "lina\u{3164}");
    assert_eq!(read.get(&noor.public()).unwrap().local_name, hidden);
}

#[test]
fn re_adding_a_contact_updates_it_and_keeps_its_local_name() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    book.upsert(&store, new_contact(&kenji, &noor, "noor"), NOW)
        .unwrap();
    assert!(
        book.rename(&store, &lina.public(), nick("voisine"))
            .unwrap()
    );
    assert!(!book.rename(&store, &kenji.public(), nick("moi")).unwrap());

    let again = new_contact(&kenji, &lina, "lina2");
    let (onion, their_key, reach) = (again.onion, again.their_key, again.reach_key.public());
    let group_id = again.group.group_id();
    let later = Timestamp(NOW.0 + 1);
    assert_eq!(book.upsert(&store, again, later).unwrap(), Upsert::Updated);

    let read = ContactBook::load(&store).unwrap();
    for book in [&book, &read] {
        assert_eq!(ids(book), [lina.public(), noor.public()]);
        let contact = book.get(&lina.public()).unwrap();
        assert_eq!(contact.local_name, nick("voisine"));
        assert_eq!(contact.nick_at_add, nick("lina"));
        assert_eq!(contact.added_at, NOW);
        assert_eq!((contact.onion, contact.their_key), (onion, their_key));
        assert_eq!(contact.reach_key.public(), reach);
        let group = DmGroup::load(&store, &contact.room.0).unwrap().unwrap();
        assert_eq!(group.group_id(), group_id);
    }
}

#[test]
fn removing_a_contact_revokes_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    book.upsert(&store, new_contact(&kenji, &noor, "noor"), NOW)
        .unwrap();
    let lina_key = book.get(&lina.public()).unwrap().their_key;
    let lina_room = book.get(&lina.public()).unwrap().room;
    let noor_key = book.get(&noor.public()).unwrap().their_key;
    let probe = ClientAuthSecret::generate().public();
    assert_eq!(book.authorized(probe).unwrap().len(), 3);

    assert!(book.remove(&store, &lina.public()).unwrap());
    assert!(!book.remove(&store, &lina.public()).unwrap());
    let read = ContactBook::load(&store).unwrap();
    for book in [&book, &read] {
        let keys = book.authorized(probe).unwrap().keys();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&probe) && keys.contains(&noor_key) && !keys.contains(&lina_key));
        assert!(book.get(&lina.public()).is_none());
    }
    // Nothing is left of the conversation keys.
    assert!(DmGroup::load(&store, &lina_room.0).unwrap().is_none());
    assert!(
        store
            .get(Table::Contacts, &lina.public().to_bytes())
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_150th_authorized_key_is_refused_before_any_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let kenji = Identity::generate();
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    assert_eq!(MAX_CONTACTS, 149);
    for _ in 0..149 {
        book.ensure_can_add().unwrap();
        let new = new_contact(&kenji, &Identity::generate(), "sam");
        book.upsert(&store, new, NOW).unwrap();
    }
    assert!(!book.can_add());
    assert!(matches!(
        book.ensure_can_add(),
        Err(ContactError::Full { max_contacts: 149 })
    ));
    let probe = ClientAuthSecret::generate().public();
    assert_eq!(book.authorized(probe).unwrap().remaining(), 0);

    // Checked again when the exchange ends.
    let new = new_contact(&kenji, &Identity::generate(), "yuki");
    assert!(matches!(
        book.upsert(&store, new, NOW),
        Err(ContactError::Full { max_contacts: 149 })
    ));
    assert_eq!(ContactBook::load(&store).unwrap().len(), 149);

    // A known contact can still be updated.
    let secret = Identity::generate();
    book.remove(&store, &ids(&book)[0]).unwrap();
    book.upsert(&store, new_contact(&kenji, &secret, "orin"), NOW)
        .unwrap();
    let again = new_contact(&kenji, &secret, "orin");
    assert_eq!(book.upsert(&store, again, NOW).unwrap(), Upsert::Updated);
}

#[test]
fn a_key_or_address_of_another_contact_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    let (onion, their_key) = {
        let lina = book.get(&lina.public()).unwrap();
        (lina.onion, lina.their_key)
    };
    let mut same_key = new_contact(&kenji, &noor, "noor");
    same_key.their_key = their_key;
    let mut same_onion = new_contact(&kenji, &noor, "noor");
    same_onion.onion = onion;
    for new in [same_key, same_onion] {
        assert!(matches!(
            book.upsert(&store, new, NOW),
            Err(ContactError::KeyInUse)
        ));
    }
    assert_eq!(ContactBook::load(&store).unwrap().len(), 1);
}

#[test]
fn onion_keys_are_created_once_and_reused() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path());
    let first = OnionKeys::load_or_create(&store).unwrap();
    let again = OnionKeys::load_or_create(&store).unwrap();
    drop(store);
    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    assert!(!holds(&raw, &*first.service.seed()));
    assert!(!holds(&raw, &*first.probe.to_bytes()));
    let store = reopen(dir.path());
    let reopened = OnionKeys::load_or_create(&store).unwrap();
    for keys in [again, reopened] {
        assert_eq!(keys.service.address(), first.service.address());
        assert_eq!(keys.probe.public(), first.probe.public());
    }
    assert_ne!(*first.service.seed(), *first.probe.to_bytes());
}

#[test]
fn failed_write_leaves_index_and_records_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina, noor) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    // A broken group refuses to be saved: the whole transaction must go.
    let broken = |peer: &Identity| {
        let mut new = new_contact(&kenji, peer, "orin");
        new.group.panic_on_next_call();
        assert!(new.group.seal(&kenji, b"x").is_err());
        new
    };
    let onion = book.get(&lina.public()).unwrap().onion;
    for peer in [&noor, &lina] {
        assert!(matches!(
            book.upsert(&store, broken(peer), NOW),
            Err(ContactError::Mls(MlsError::Broken))
        ));
        let read = ContactBook::load(&store).unwrap();
        for book in [&book, &read] {
            assert_eq!(ids(book), [lina.public()]);
            assert_eq!(book.get(&lina.public()).unwrap().onion, onion);
        }
    }
    assert!(
        store
            .get(Table::Contacts, &noor.public().to_bytes())
            .unwrap()
            .is_none()
    );
}

#[test]
fn damaged_records_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    let key = lina.public().to_bytes();
    let index = store.get(Table::Contacts, b"index").unwrap().unwrap();
    let record = store.get(Table::Contacts, &key).unwrap().unwrap();
    let twice = [&index[..], &key].concat();
    for bad in [&index[..32], &twice, &[]] {
        store.put(Table::Contacts, b"index", bad).unwrap();
        assert!(matches!(
            ContactBook::load(&store),
            Err(ContactError::Damaged)
        ));
    }
    store.put(Table::Contacts, b"index", &index).unwrap();
    let longer = [&record[..], &[0]].concat();
    for bad in [&record[..record.len() - 1], &longer] {
        store.put(Table::Contacts, &key, bad).unwrap();
        assert!(matches!(
            ContactBook::load(&store),
            Err(ContactError::Damaged)
        ));
    }
    store.delete(Table::Contacts, &key).unwrap();
    assert!(matches!(
        ContactBook::load(&store),
        Err(ContactError::Damaged)
    ));
    store.put(Table::Onion, b"private", &[1; 63]).unwrap();
    assert!(matches!(
        OnionKeys::load_or_create(&store),
        Err(ContactError::Damaged)
    ));
}

#[test]
fn debug_shows_fingerprint_and_local_name_only() {
    let dir = tempfile::tempdir().unwrap();
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let store = create(dir.path());
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, new_contact(&kenji, &lina, "lina"), NOW)
        .unwrap();
    let contact = book.get(&lina.public()).unwrap();
    assert_eq!(
        format!("{contact:?}"),
        format!("Contact({}, lina)", lina.public().fingerprint())
    );
    assert_eq!(format!("{book:?}"), "ContactBook(1 contacts)");
    let keys = OnionKeys::load_or_create(&store).unwrap();
    assert_eq!(format!("{keys:?}"), "OnionKeys(..)");
}
