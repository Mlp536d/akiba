//! The profile's proof of work (plan 5, decision 13): loaded with the profile,
//! or, for a profile made before it existed, computed once beside everything
//! else and sealed when done.

use std::sync::{Arc, OnceLock, Weak};

use akiba_proto::identity::PublicIdentity;
use akiba_proto::pow::ProfileWork;
use akiba_store::profile::Profile;
use akiba_store::store::EncryptedStore;
use tracing::{info, warn};

use crate::events::UserError;

/// Holds the work once it is known.
#[derive(Clone, Debug, Default)]
pub(super) struct WorkSlot(Arc<OnceLock<ProfileWork>>);

impl WorkSlot {
    /// The sealed work of `me`, or its computation started on a thread of its
    /// own: about a minute, and closing the profile never waits for it.
    pub(super) fn load_or_compute(
        store: &Arc<EncryptedStore>,
        me: PublicIdentity,
    ) -> Result<WorkSlot, UserError> {
        let slot = WorkSlot::default();
        if let Some(work) = Profile::load_work(store, &me)? {
            let _ = slot.0.set(work);
            return Ok(slot);
        }
        let store = Arc::downgrade(store);
        let done = slot.0.clone();
        let spawned = std::thread::Builder::new()
            .name("akiba-profile-work".into())
            .spawn(move || compute(&store, &me, &done));
        if spawned.is_err() {
            warn!("profile work not started, tried again at the next opening");
        }
        Ok(slot)
    }

    pub(super) fn get(&self) -> Option<ProfileWork> {
        self.0.get().copied()
    }
}

fn compute(store: &Weak<EncryptedStore>, me: &PublicIdentity, done: &OnceLock<ProfileWork>) {
    let work = ProfileWork::solve(me);
    // Sealed before it is told, so a work shown is a work kept. The thread only
    // holds the store for that one write: a profile closed while it computes is
    // released at once, and computes the work again at its next opening.
    if let Some(store) = store.upgrade() {
        match Profile::save_work(&store, &work) {
            Ok(()) => info!("profile work sealed"),
            Err(_) => warn!("profile work not sealed, computed again at the next opening"),
        }
    }
    let _ = done.set(work);
}
