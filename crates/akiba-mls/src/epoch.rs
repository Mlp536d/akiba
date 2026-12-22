//! When a conversation group changes epoch, as a state machine without I/O: the
//! caller feeds commits, acks, `Sync` states and a monotonic clock, and carries
//! out the actions returned.
//!
//! - The first commit seen for an epoch (own or the peer's) opens a collection
//!   window; when it ends, the smallest SHA-256 among the commits seen wins.
//! - A lone own commit is merged only once the peer has acknowledged it; without
//!   a commit or an ack of the peer for 60 s, the session is closed and the next
//!   `Sync` decides.
//! - `Sync` settles what a lost message left: merge, clear and retry, or recreate
//!   the group when the two sides diverged (initiator: the smaller identity key).

use std::time::Duration;

use akiba_proto::message::Timestamp;

use crate::checks::DmPair;
use crate::dm::DmGroup;

pub const COLLECTION_WINDOW: Duration = Duration::from_secs(5);
pub const ABANDON_AFTER: Duration = Duration::from_secs(60);
pub const RENEW_AFTER: Duration = Duration::from_secs(6 * 60 * 60);

/// What a side tells the other when a session opens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SyncState {
    /// Group id: two sides in different groups (a recreation left half-done)
    /// can otherwise report the same state.
    pub group: [u8; 32],
    pub epoch: u64,
    pub last_hash: Option<[u8; 32]>,
    pub pending: Option<[u8; 32]>,
}

/// The epoch only: a group id in a log would link its lines to a conversation.
impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SyncState(epoch {})", self.epoch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochAction {
    MergeOwn,
    MergePeer {
        hash: [u8; 32],
    },
    SendAck {
        epoch: u64,
        hash: [u8; 32],
    },
    ClearOwn,
    /// Renew the own keys again, in the next epoch.
    RetryRenewal,
    Recreate {
        initiator: bool,
    },
    CloseSession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    #[error("commit of another epoch")]
    WrongEpoch,
}

/// Whether the keys are due for renewal. A clock set back also renews, rather
/// than wait for it to catch up.
pub fn renewal_due(last_change: Timestamp, now: Timestamp) -> bool {
    let every = u64::try_from(RENEW_AFTER.as_millis()).unwrap_or(u64::MAX);
    now < last_change || now.0 - last_change.0 >= every
}

struct Window {
    epoch: u64,
    first_seen: Duration,
    /// Own commit and when it was made.
    own: Option<([u8; 32], Duration)>,
    /// The first commit of the peer for this epoch.
    peer: Option<[u8; 32]>,
    acked: bool,
    closed: bool,
}

pub struct EpochCoordinator {
    pair: DmPair,
    /// The group's epoch as far as this coordinator knows.
    epoch: Option<u64>,
    window: Option<Window>,
}

impl EpochCoordinator {
    pub fn new(pair: DmPair) -> EpochCoordinator {
        EpochCoordinator {
            pair,
            epoch: None,
            window: None,
        }
    }

    fn window(&mut self, epoch: u64, now: Duration) -> Option<&mut Window> {
        if self.window.as_ref().map(|w| w.epoch) != Some(epoch) {
            self.window = Some(Window {
                epoch,
                first_seen: now,
                own: None,
                peer: None,
                acked: false,
                closed: false,
            });
        }
        self.window.as_mut()
    }

    pub fn on_own_commit(&mut self, epoch: u64, hash: [u8; 32], now: Duration) {
        self.epoch = Some(epoch);
        if let Some(window) = self.window(epoch, now) {
            window.own = Some((hash, now));
            window.acked = false;
        }
    }

    /// A late copy (an epoch already settled) or a commit from an epoch this
    /// side is not in is `WrongEpoch`. Only the peer's first commit of an epoch
    /// is a candidate.
    pub fn on_peer_commit(
        &mut self,
        epoch: u64,
        hash: [u8; 32],
        now: Duration,
    ) -> Result<(), EpochError> {
        if self.epoch.is_some_and(|current| current != epoch) {
            return Err(EpochError::WrongEpoch);
        }
        self.epoch = Some(epoch);
        if let Some(window) = self.window(epoch, now) {
            window.peer.get_or_insert(hash);
        }
        Ok(())
    }

    /// The peer merged `hash` in `epoch`; only an ack of the own commit counts.
    pub fn on_peer_ack(&mut self, epoch: u64, hash: [u8; 32]) {
        if let Some(window) = self.window.as_mut()
            && window.epoch == epoch
            && window.own.map(|(own, _)| own) == Some(hash)
        {
            window.acked = true;
        }
    }

    pub fn on_tick(&mut self, now: Duration) -> Vec<EpochAction> {
        let Some(window) = self.window.as_mut() else {
            return Vec::new();
        };
        if now < window.first_seen + COLLECTION_WINDOW {
            return Vec::new();
        }
        let epoch = window.epoch;
        let actions = match (window.own, window.peer) {
            (Some((own, _)), Some(peer)) if own <= peer => {
                vec![
                    EpochAction::MergeOwn,
                    EpochAction::SendAck { epoch, hash: own },
                ]
            }
            (Some(_), Some(peer)) => vec![
                EpochAction::MergePeer { hash: peer },
                EpochAction::SendAck { epoch, hash: peer },
                EpochAction::RetryRenewal,
            ],
            (None, Some(peer)) => vec![
                EpochAction::MergePeer { hash: peer },
                EpochAction::SendAck { epoch, hash: peer },
            ],
            (Some((own, _)), None) if window.acked => {
                vec![
                    EpochAction::MergeOwn,
                    EpochAction::SendAck { epoch, hash: own },
                ]
            }
            (Some((_, made)), None) => {
                if !window.closed && now >= made + ABANDON_AFTER {
                    window.closed = true;
                    return vec![EpochAction::CloseSession];
                }
                return Vec::new();
            }
            (None, None) => return Vec::new(),
        };
        self.window = None;
        self.epoch = Some(epoch.saturating_add(1));
        actions
    }

    /// This side's state, as sent in `Sync`.
    pub fn local_sync(&self, group: &DmGroup) -> SyncState {
        SyncState {
            group: group.group_id(),
            epoch: group.epoch(),
            last_hash: group.last_commit_hash(),
            pending: group.pending_commit_hash(),
        }
    }

    /// Settles the two states exchanged when a session opens. Both sides reach
    /// matching decisions from the same pair of states.
    pub fn on_peer_sync(&mut self, mine: SyncState, theirs: SyncState) -> Vec<EpochAction> {
        self.window = None;
        let smaller = self.pair.me.to_bytes() < self.pair.peer.to_bytes();
        let recreate = vec![EpochAction::Recreate { initiator: smaller }];
        let actions = if theirs.group != mine.group {
            recreate
        } else if theirs.epoch == mine.epoch {
            if mine.last_hash != theirs.last_hash {
                recreate
            } else {
                match (mine.pending, theirs.pending) {
                    // The peer never received the own commit.
                    (Some(_), None) => vec![EpochAction::ClearOwn, EpochAction::RetryRenewal],
                    // Both pending: both clear, one side retries.
                    (Some(_), Some(_)) if smaller => {
                        vec![EpochAction::ClearOwn, EpochAction::RetryRenewal]
                    }
                    (Some(_), Some(_)) => vec![EpochAction::ClearOwn],
                    (None, _) => Vec::new(),
                }
            }
        } else if mine.epoch.checked_add(1) == Some(theirs.epoch) {
            // The peer merged the own pending commit; its ack was lost.
            if mine.pending.is_some() && theirs.last_hash == mine.pending {
                vec![EpochAction::MergeOwn]
            } else {
                recreate
            }
        } else if theirs.epoch.checked_add(1) == Some(mine.epoch) {
            // The mirror case: the peer will merge its own commit. An own commit
            // of the current epoch was lost on it: clear and retry.
            if theirs.pending.is_some() && theirs.pending == mine.last_hash {
                if mine.pending.is_some() {
                    vec![EpochAction::ClearOwn, EpochAction::RetryRenewal]
                } else {
                    Vec::new()
                }
            } else {
                recreate
            }
        } else {
            recreate
        };
        self.epoch = match actions.first() {
            Some(EpochAction::MergeOwn) => mine.epoch.checked_add(1),
            Some(EpochAction::Recreate { .. }) => None,
            _ => Some(mine.epoch),
        };
        actions
    }
}
