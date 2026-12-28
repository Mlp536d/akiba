//! The contact book and the keys of the private onion service, sealed in the
//! profile. Memory changes only after the transaction is committed.

use std::fmt;

use akiba_mls::MlsError;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError, StoreTxn};
use akiba_tor::{
    AuthorizedClients, AuthzError, ClientAuthPublic, ClientAuthSecret, ClientLabel,
    MAX_AUTHORIZED_CLIENTS, OnionAddress, OnionIdentity,
};
use zeroize::Zeroizing;

use crate::handshake::NewContact;

/// One authorized key of the private service is kept for the reachability probe.
pub const MAX_CONTACTS: usize = MAX_AUTHORIZED_CLIENTS - 1;
/// People ignored at most (`/ignore`).
pub const MAX_IGNORED: usize = 1024;

/// Not 32 bytes, so never an identity.
const INDEX_KEY: &[u8] = b"index";
const ONION_KEYS_KEY: &[u8] = b"private";
/// Not 32 bytes either.
const IGNORED_KEY: &[u8] = b"ignored";
const VERSION: u8 = 1;
/// Version, two nicks of 24 characters (4 bytes each at most) with their
/// length, four 32-byte fields, date.
const MAX_RECORD_LEN: usize = 1 + 2 * (1 + 24 * 4) + 4 * 32 + 10;

#[derive(Debug, thiserror::Error)]
pub enum ContactError {
    #[error("the contact book is full ({max_contacts} contacts)")]
    Full { max_contacts: usize },
    /// Removing one of the two would leave the key authorized through the other.
    #[error("another contact already uses this address or key")]
    KeyInUse,
    #[error("the contact book is damaged")]
    Damaged,
    #[error("too many people ignored ({MAX_IGNORED})")]
    IgnoreListFull,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Mls(#[from] MlsError),
}

pub struct Contact {
    pub identity: PublicIdentity,
    /// The name this person chose for the contact.
    pub local_name: Nick,
    /// The name the contact gave the first time.
    pub nick_at_add: Nick,
    /// Its private service.
    pub onion: OnionAddress,
    /// The key we use to reach its private service.
    pub reach_key: ClientAuthSecret,
    /// The key it uses to reach ours.
    pub their_key: ClientAuthPublic,
    /// The private conversation, also the key of its MLS group in the store.
    pub room: RoomId,
    pub added_at: Timestamp,
}

impl fmt::Debug for Contact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Contact({}, {})",
            self.identity.fingerprint(),
            self.local_name
        )
    }
}

/// Version, local name, nick at add, onion, reach key, their key, room, date.
/// The names are read with [`Nick::from_saved`]: plan 2 allowed some that are
/// refused now.
type Record = (
    u8,
    String,
    String,
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    u64,
);

impl Contact {
    fn put(&self, txn: &mut StoreTxn<'_>) -> Result<(), ContactError> {
        let reach_key = self.reach_key.to_bytes();
        // Full capacity at once: growing would leave unwiped copies behind.
        let record = postcard::to_extend(
            &(
                VERSION,
                &self.local_name,
                &self.nick_at_add,
                self.onion.to_bytes(),
                &*reach_key,
                self.their_key.to_bytes(),
                self.room.0,
                self.added_at.0,
            ),
            Vec::with_capacity(MAX_RECORD_LEN),
        )
        .map(Zeroizing::new)
        .map_err(|_| ContactError::Damaged)?;
        txn.put(Table::Contacts, &self.identity.to_bytes(), &record)?;
        Ok(())
    }

    fn parse(identity: PublicIdentity, record: &[u8]) -> Option<Contact> {
        let (record, rest) = postcard::take_from_bytes::<Record>(record).ok()?;
        let (version, local_name, nick_at_add, onion, reach_key, their_key, room, added_at) =
            record;
        let reach_key = Zeroizing::new(reach_key);
        if version != VERSION || !rest.is_empty() {
            return None;
        }
        Some(Contact {
            identity,
            local_name: Nick::from_saved(&local_name).ok()?,
            nick_at_add: Nick::from_saved(&nick_at_add).ok()?,
            onion: OnionAddress::from_bytes(&onion).ok()?,
            reach_key: ClientAuthSecret::from_bytes(&reach_key),
            their_key: ClientAuthPublic::from_untrusted(&their_key).ok()?,
            room: RoomId(room),
            added_at: Timestamp(added_at),
        })
    }
}

/// Beside the group's own record, whose key is the room alone.
fn renewal_key(room: &RoomId) -> [u8; 40] {
    let mut key = [0; 40];
    key[..32].copy_from_slice(&room.0);
    key[32..].copy_from_slice(b"/renewed");
    key
}

/// When the own keys of the conversation were last renewed.
pub(crate) fn put_renewal(
    txn: &mut StoreTxn<'_>,
    room: &RoomId,
    at: Timestamp,
) -> Result<(), StoreError> {
    txn.put(Table::MlsState, &renewal_key(room), &at.0.to_be_bytes())
}

pub(crate) fn last_renewal(
    store: &EncryptedStore,
    room: &RoomId,
) -> Result<Timestamp, ContactError> {
    let record = store
        .get(Table::MlsState, &renewal_key(room))?
        .ok_or(ContactError::Damaged)?;
    let at = record
        .as_slice()
        .try_into()
        .map_err(|_| ContactError::Damaged)?;
    Ok(Timestamp(u64::from_be_bytes(at)))
}

/// Whether `id` is still a contact with these keys (its own, and the one we
/// reach it with), which change with every exchange.
pub(crate) fn is_current(
    txn: &StoreTxn<'_>,
    id: &PublicIdentity,
    (their_key, reach_key): &(ClientAuthPublic, ClientAuthPublic),
) -> Result<bool, ContactError> {
    let Some(record) = txn.get(Table::Contacts, &id.to_bytes())? else {
        return Ok(false);
    };
    let contact = Contact::parse(*id, &record).ok_or(ContactError::Damaged)?;
    Ok(contact.their_key == *their_key && contact.reach_key.public() == *reach_key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upsert {
    Added,
    Updated,
}

/// Every contact, in the order they were added.
pub struct ContactBook {
    contacts: Vec<Contact>,
}

impl fmt::Debug for ContactBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContactBook({} contacts)", self.contacts.len())
    }
}

fn put_index<'a>(
    txn: &mut StoreTxn<'_>,
    ids: impl Iterator<Item = &'a PublicIdentity>,
) -> Result<(), StoreError> {
    let mut index = vec![VERSION];
    ids.for_each(|id| index.extend_from_slice(&id.to_bytes()));
    txn.put(Table::Contacts, INDEX_KEY, &index)
}

fn parse_index(index: &[u8]) -> Option<Vec<PublicIdentity>> {
    let (&VERSION, ids) = index.split_first()? else {
        return None;
    };
    let (ids, rest) = ids.as_chunks::<32>();
    if !rest.is_empty() || ids.len() > MAX_CONTACTS {
        return None;
    }
    let ids: Vec<PublicIdentity> = ids
        .iter()
        .map(|id| PublicIdentity::from_bytes(id).ok())
        .collect::<Option<_>>()?;
    let unique = (1..ids.len()).all(|i| !ids[..i].contains(&ids[i]));
    unique.then_some(ids)
}

impl ContactBook {
    pub fn load(store: &EncryptedStore) -> Result<ContactBook, ContactError> {
        let Some(index) = store.get(Table::Contacts, INDEX_KEY)? else {
            return Ok(ContactBook {
                contacts: Vec::new(),
            });
        };
        let contacts = parse_index(&index)
            .ok_or(ContactError::Damaged)?
            .into_iter()
            .map(|id| {
                let record = store
                    .get(Table::Contacts, &id.to_bytes())?
                    .ok_or(ContactError::Damaged)?;
                Contact::parse(id, &record).ok_or(ContactError::Damaged)
            })
            .collect::<Result<_, ContactError>>()?;
        Ok(ContactBook { contacts })
    }

    /// Adds a contact, or replaces the keys, the address and the group of a known
    /// one, keeping its name and conversation. The group is saved with it.
    pub fn upsert(
        &mut self,
        store: &EncryptedStore,
        new: NewContact,
        now: Timestamp,
    ) -> Result<Upsert, ContactError> {
        let taken = self.contacts.iter().any(|c| {
            c.identity != new.identity && (c.onion == new.onion || c.their_key == new.their_key)
        });
        if taken {
            return Err(ContactError::KeyInUse);
        }
        let position = self.position(&new.identity);
        let (local_name, nick_at_add, added_at) = match position.map(|i| &self.contacts[i]) {
            Some(known) => (
                known.local_name.clone(),
                known.nick_at_add.clone(),
                known.added_at,
            ),
            None => {
                self.ensure_can_add()?;
                (new.nick.clone(), new.nick, now)
            }
        };
        let contact = Contact {
            identity: new.identity,
            local_name,
            nick_at_add,
            onion: new.onion,
            reach_key: new.reach_key,
            their_key: new.their_key,
            room: RoomId(new.group.key()),
            added_at,
        };
        store.update(|txn| {
            contact.put(txn)?;
            if position.is_none() {
                let ids = self.contacts.iter().map(|c| &c.identity);
                put_index(txn, ids.chain([&contact.identity]))?;
            }
            new.group.save(txn)?;
            put_renewal(txn, &contact.room, now)?;
            Ok::<_, ContactError>(())
        })?;
        Ok(match position {
            Some(i) => {
                self.contacts[i] = contact;
                Upsert::Updated
            }
            None => {
                self.contacts.push(contact);
                Upsert::Added
            }
        })
    }

    /// Forgets a contact: its keys and the keys of the conversation. Its open
    /// sessions must be closed, and the private service given the new
    /// [`ContactBook::authorized`] list. Returns whether it was a contact.
    ///
    /// What waits to be sent stays, as the messages do: it leaves if the contact
    /// comes back. Without it, these messages would look delivered.
    pub fn remove(
        &mut self,
        store: &EncryptedStore,
        id: &PublicIdentity,
    ) -> Result<bool, ContactError> {
        let Some(position) = self.position(id) else {
            return Ok(false);
        };
        let room = self.contacts[position].room;
        store.update(|txn| {
            let key = id.to_bytes();
            txn.delete(Table::Contacts, &key)?;
            txn.delete(Table::MlsState, &room.0)?;
            txn.delete(Table::MlsState, &renewal_key(&room))?;
            let ids = self.contacts.iter().map(|c| &c.identity);
            put_index(txn, ids.filter(|other| *other != id))
        })?;
        self.contacts.remove(position);
        Ok(true)
    }

    /// Changes the local name. Returns whether it was a contact.
    pub fn rename(
        &mut self,
        store: &EncryptedStore,
        id: &PublicIdentity,
        name: Nick,
    ) -> Result<bool, ContactError> {
        let Some(position) = self.position(id) else {
            return Ok(false);
        };
        let contact = &mut self.contacts[position];
        let previous = std::mem::replace(&mut contact.local_name, name);
        if let Err(e) = store.update(|txn| contact.put(txn)) {
            contact.local_name = previous;
            return Err(e);
        }
        Ok(true)
    }

    fn position(&self, id: &PublicIdentity) -> Option<usize> {
        self.contacts.iter().position(|c| c.identity == *id)
    }

    pub fn get(&self, id: &PublicIdentity) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.identity == *id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Contact> {
        self.contacts.iter()
    }

    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }

    pub fn can_add(&self) -> bool {
        self.contacts.len() < MAX_CONTACTS
    }

    /// To call before a phrase is issued or typed, so that nobody completes an
    /// exchange that cannot be kept.
    pub fn ensure_can_add(&self) -> Result<(), ContactError> {
        if self.can_add() {
            Ok(())
        } else {
            Err(ContactError::Full {
                max_contacts: MAX_CONTACTS,
            })
        }
    }

    /// Who may reach the private service: the probe and every contact.
    pub fn authorized(&self, probe: ClientAuthPublic) -> Result<AuthorizedClients, AuthzError> {
        let mut clients = AuthorizedClients::new(probe);
        for contact in &self.contacts {
            clients.add(ClientLabel(contact.identity.to_bytes()), contact.their_key)?;
        }
        Ok(clients)
    }
}

/// The keys of the private service: its address never changes for a profile.
pub struct OnionKeys {
    pub service: OnionIdentity,
    /// The client key of the reachability probe.
    pub probe: ClientAuthSecret,
}

impl fmt::Debug for OnionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnionKeys(..)")
    }
}

impl OnionKeys {
    pub fn load_or_create(store: &EncryptedStore) -> Result<OnionKeys, ContactError> {
        store.update(|txn| {
            if let Some(record) = txn.get(Table::Onion, ONION_KEYS_KEY)? {
                let (halves, rest) = record.as_chunks::<32>();
                let ([seed, probe], []) = (halves, rest) else {
                    return Err(ContactError::Damaged);
                };
                return Ok(OnionKeys {
                    service: OnionIdentity::from_seed(seed),
                    probe: ClientAuthSecret::from_bytes(probe),
                });
            }
            let keys = OnionKeys {
                service: OnionIdentity::generate(),
                probe: ClientAuthSecret::generate(),
            };
            let mut record = Zeroizing::new([0u8; 64]);
            record[..32].copy_from_slice(&*keys.service.seed());
            record[32..].copy_from_slice(&*keys.probe.to_bytes());
            txn.put(Table::Onion, ONION_KEYS_KEY, &*record)?;
            Ok(keys)
        })
    }
}

/// Those this profile ignores (`/ignore`): sealed in the profile like the
/// contacts, whoever they are. `Debug` shows how many only.
#[derive(Default)]
pub struct IgnoreList {
    ignored: Vec<PublicIdentity>,
}

impl fmt::Debug for IgnoreList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IgnoreList({} ignored)", self.ignored.len())
    }
}

fn parse_ignored(record: &[u8]) -> Option<Vec<PublicIdentity>> {
    let (&VERSION, ids) = record.split_first()? else {
        return None;
    };
    let (ids, rest) = ids.as_chunks::<32>();
    if !rest.is_empty() || ids.len() > MAX_IGNORED {
        return None;
    }
    let ids: Vec<PublicIdentity> = ids
        .iter()
        .map(|id| PublicIdentity::from_bytes(id).ok())
        .collect::<Option<_>>()?;
    let unique = (1..ids.len()).all(|i| !ids[..i].contains(&ids[i]));
    unique.then_some(ids)
}

impl IgnoreList {
    pub fn load(store: &EncryptedStore) -> Result<IgnoreList, ContactError> {
        let Some(record) = store.get(Table::Contacts, IGNORED_KEY)? else {
            return Ok(IgnoreList::default());
        };
        let ignored = parse_ignored(&record).ok_or(ContactError::Damaged)?;
        Ok(IgnoreList { ignored })
    }

    pub fn contains(&self, who: &PublicIdentity) -> bool {
        self.ignored.contains(who)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PublicIdentity> {
        self.ignored.iter()
    }

    pub fn len(&self) -> usize {
        self.ignored.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ignored.is_empty()
    }

    /// Ignores `who`; whether they were not already. Saved first.
    pub fn ignore(
        &mut self,
        store: &EncryptedStore,
        who: PublicIdentity,
    ) -> Result<bool, ContactError> {
        if self.contains(&who) {
            return Ok(false);
        }
        if self.ignored.len() >= MAX_IGNORED {
            return Err(ContactError::IgnoreListFull);
        }
        let mut next = self.ignored.clone();
        next.push(who);
        self.save(store, next)?;
        Ok(true)
    }

    /// Ignores `who` no more; whether they were. Saved first.
    pub fn unignore(
        &mut self,
        store: &EncryptedStore,
        who: &PublicIdentity,
    ) -> Result<bool, ContactError> {
        if !self.contains(who) {
            return Ok(false);
        }
        let next = self.ignored.iter().copied().filter(|i| i != who).collect();
        self.save(store, next)?;
        Ok(true)
    }

    fn save(
        &mut self,
        store: &EncryptedStore,
        next: Vec<PublicIdentity>,
    ) -> Result<(), ContactError> {
        let mut record = Zeroizing::new(vec![VERSION]);
        next.iter()
            .for_each(|id| record.extend_from_slice(&id.to_bytes()));
        store.update(|txn| match next.is_empty() {
            true => txn.delete(Table::Contacts, IGNORED_KEY).map(|_| ()),
            false => txn.put(Table::Contacts, IGNORED_KEY, &record),
        })?;
        self.ignored = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use akiba_proto::identity::Identity;
    use akiba_store::kdf::KdfParams;

    use super::*;

    fn store(dir: &tempfile::TempDir) -> EncryptedStore {
        let fast = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        EncryptedStore::create(dir.path(), b"password", fast).unwrap()
    }

    fn who(n: usize) -> PublicIdentity {
        let mut secret = [0u8; 32];
        secret[..8].copy_from_slice(&(n as u64).to_le_bytes());
        secret[31] = 1;
        Identity::from_secret_bytes(&secret).public()
    }

    #[test]
    fn the_ignore_list_is_kept_in_the_profile_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let mut list = IgnoreList::load(&store).unwrap();
        assert!(list.is_empty());
        assert!(list.ignore(&store, who(1)).unwrap());
        assert!(!list.ignore(&store, who(1)).unwrap());
        assert!(list.ignore(&store, who(2)).unwrap());
        drop(store);
        let store = EncryptedStore::open(dir.path(), b"password").unwrap();
        let mut list = IgnoreList::load(&store).unwrap();
        assert_eq!(
            list.iter().copied().collect::<Vec<_>>(),
            vec![who(1), who(2)]
        );
        assert!(list.unignore(&store, &who(1)).unwrap());
        assert!(!list.unignore(&store, &who(1)).unwrap());
        assert!(!IgnoreList::load(&store).unwrap().contains(&who(1)));
        // Filled at once: a commit each would be slow.
        list.save(&store, (2..MAX_IGNORED + 1).map(who).collect())
            .unwrap();
        assert_eq!(list.len(), MAX_IGNORED - 1);
        assert!(list.ignore(&store, who(MAX_IGNORED + 1)).unwrap());
        assert_eq!(list.len(), MAX_IGNORED);
        assert!(matches!(
            list.ignore(&store, who(0)),
            Err(ContactError::IgnoreListFull)
        ));
        assert_eq!(IgnoreList::load(&store).unwrap().len(), MAX_IGNORED);
        assert_eq!(
            format!("{list:?}"),
            format!("IgnoreList({MAX_IGNORED} ignored)")
        );
    }
}
