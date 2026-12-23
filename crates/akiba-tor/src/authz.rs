//! The clients allowed to reach the private onion service. The cap is counted
//! here: past it the descriptor grows too large and arti fails to publish it
//! without returning an error.

use std::collections::BTreeMap;
use std::fmt;

use crate::keys::ClientAuthPublic;

/// Authorized keys of one onion service, the probe's included.
pub const MAX_AUTHORIZED_CLIENTS: usize = 150;

/// Who a key belongs to: a contact's identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientLabel(pub [u8; 32]);

impl fmt::Debug for ClientLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientLabel(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    #[error("the service already has {max} authorized clients")]
    Full { max: usize },
}

/// The keys of the private service: the reachability probe's, and one per contact.
#[derive(Debug)]
pub struct AuthorizedClients {
    probe: ClientAuthPublic,
    contacts: BTreeMap<ClientLabel, ClientAuthPublic>,
}

#[allow(clippy::len_without_is_empty)] // never empty: the probe is always there
impl AuthorizedClients {
    pub fn new(probe: ClientAuthPublic) -> AuthorizedClients {
        AuthorizedClients {
            probe,
            contacts: BTreeMap::new(),
        }
    }

    /// Adds a contact's key, or replaces it if the contact is already listed.
    pub fn add(&mut self, label: ClientLabel, key: ClientAuthPublic) -> Result<(), AuthzError> {
        if self.remaining() == 0 && !self.contacts.contains_key(&label) {
            return Err(AuthzError::Full {
                max: MAX_AUTHORIZED_CLIENTS,
            });
        }
        self.contacts.insert(label, key);
        Ok(())
    }

    /// Returns whether the contact was listed.
    pub fn remove(&mut self, label: &ClientLabel) -> bool {
        self.contacts.remove(label).is_some()
    }

    /// What to give `OnionService::set_authorized`: never more than the cap.
    pub fn keys(&self) -> Vec<ClientAuthPublic> {
        std::iter::once(self.probe)
            .chain(self.contacts.values().copied())
            .collect()
    }

    /// Number of keys, the probe's included.
    pub fn len(&self) -> usize {
        self.contacts.len() + 1
    }

    pub fn remaining(&self) -> usize {
        MAX_AUTHORIZED_CLIENTS.saturating_sub(self.len())
    }
}
