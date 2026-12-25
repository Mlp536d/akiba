//! The chain of commit certificates of a room, and the choice of branch when
//! two halves of the room met again after committing apart. No I/O.
//!
//! Each member keeps the certs of the commits it merged ([`Chain`]), with the
//! authority (owner, moderators in order) in effect at each epoch. When two
//! members meet, one sends the certs it holds from some epoch on, and the
//! other [`compare`]s them with its own chain:
//! - signatures and links are checked first, before anything is read;
//! - if one chain only extends the other, the member behind catches up;
//! - if they part at an epoch (the fork), both keep the branch holding the
//!   commit of the highest rank since the fork (owner, then moderators by
//!   appointment, then plain members). If both ranks are equal, the smaller
//!   hash of the first commit that differs wins. For one commit on each side,
//!   this is the rule of the design (6.4).
//!
//! The rank of a commit after the fork is the lower of two: its committer's
//! rank in the authority of the fork, the only one both sides know, so nobody
//! ranks higher than they were when the room split; and the rank its cert
//! states, signed by the committer and checked by every member who merged it,
//! so somebody who lost a role since (a moderator taken out and added back)
//! does not keep it. A return by external commit states `Member`. Read in the
//! fork's authority alone, one commit could rank as owner from an older fork
//! and as member from a newer one, and three branches could each beat
//! another: with the lower of the two, every member ends on the same branch
//! whatever the order in which they meet.
//!
//! Ranks and hashes decide which branch wins, but they come from certs alone:
//! before coming back, a member of the losing branch checks the winning one
//! ([`Chain::check_winner`]). So does a member merely behind, when the commits
//! it missed are no longer kept: its fork is its own head. From its own state
//! at the fork, it replays each
//! state change the winning member sends ([`Chain::changes`]): every
//! committer a member with the rank its cert states, every change allowed
//! by the rules and made by its committer (a departure: asked by the leaver,
//! whose signed note the cert carries), each state the one its cert's digest
//! names. Only then does it come back by an external commit
//! ([`crate::room::RoomGroup::rejoin`], into the state replayed) and
//! [`Chain::adopt`] the winning branch.

use akiba_proto::chain::{CommitCert, JOIN_CERTS, JoinInfo, state_digest};
use akiba_proto::message::RoomId;
use akiba_proto::room::{Authority, Rank, RoomOp, RoomState};

use crate::room::RoomGroup;

/// What [`compare`] finds between my chain and the certs of another member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The same head.
    Same,
    /// Their chain extends mine: I take their commits from epoch `from` on.
    TheyAreAhead { from: u64 },
    /// My chain extends theirs: they take mine from epoch `from` on.
    IAmAhead { from: u64 },
    /// The chains part at epoch `fork` and mine wins: they come back.
    KeepMine { fork: u64 },
    /// The chains part at epoch `fork` and theirs wins: I come back.
    TakeTheirs { fork: u64 },
    /// A bad signature, a cert of another room, broken links or epochs.
    Invalid,
    /// Their certs do not meet my chain: they start past my head, or part
    /// before the epoch they start at, or before the start of my chain.
    Unrelated,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum ChainError {
    /// A bad signature, or a cert of another room.
    #[error("bad commit certificate")]
    BadCert,
    /// A cert that does not follow the head (epoch or parent).
    #[error("certificate does not follow the chain")]
    NotNext,
    /// Authorities unsorted, missing for the first cert, or past the chain.
    #[error("bad authorities")]
    BadAuthorities,
    /// No cert where at least one is needed.
    #[error("no certificate")]
    Empty,
    /// A state that is not the one the last cert names.
    #[error("state does not match the chain")]
    BadState,
    /// Their certs neither win against this chain nor extend it.
    #[error("not the winning branch")]
    NotWinner,
    /// The winning branch breaks the rules of the room, or this chain does
    /// not know its own state at the fork.
    #[error("the winning branch does not follow the rules")]
    BadBranch,
}

/// The winning branch, checked by [`Chain::check_winner`]: what a member of
/// the losing one comes back into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Winner {
    fork: u64,
    /// From the fork on, at least one.
    certs: Vec<CommitCert>,
    /// Authorities that change after the fork, from the replayed states.
    authorities: Vec<(u64, Authority)>,
    /// Each state reached after the fork, from the epoch it holds.
    states: Vec<(u64, RoomState)>,
    state: RoomState,
}

impl Winner {
    pub fn fork(&self) -> u64 {
        self.fork
    }

    /// The last cert of the branch: the group info to come back from must be
    /// at the epoch after it, with the context it names.
    pub fn head(&self) -> &CommitCert {
        // Never empty: built from a branch that won.
        &self.certs[self.certs.len() - 1]
    }

    /// The state the branch leads to, replayed from the fork.
    pub fn state(&self) -> &RoomState {
        &self.state
    }
}

/// The certs of a room's commits, in order, from `start` on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    room: RoomId,
    /// Epoch of the first cert (or of the next one, while there is none).
    start: u64,
    /// Parent of the first cert.
    base: [u8; 32],
    certs: Vec<CommitCert>,
    /// The authority in effect from each epoch on, strictly increasing.
    authorities: Vec<(u64, Authority)>,
    /// The room state in effect from each epoch on, where this member knows
    /// it ([`Chain::set_state`]), strictly increasing.
    states: Vec<(u64, RoomState)>,
}

/// Signed for `room`, with a version this build reads.
fn cert_ok(cert: &CommitCert, room: RoomId) -> bool {
    cert.room == room && cert.verify().is_ok()
}

/// Every cert is good, and each follows the one before it.
fn linked(certs: &[CommitCert], room: RoomId) -> bool {
    certs.iter().all(|c| cert_ok(c, room))
        && certs
            .windows(2)
            .all(|w| w[0].epoch.checked_add(1) == Some(w[1].epoch) && w[1].parent == w[0].hash)
}

fn sorted(authorities: &[(u64, Authority)]) -> bool {
    authorities.windows(2).all(|w| w[0].0 < w[1].0)
}

impl Chain {
    /// The chain of a room just created: no cert, head [`CommitCert::genesis`].
    pub fn new(room: RoomId) -> Chain {
        Chain {
            room,
            start: 0,
            base: CommitCert::genesis(room),
            certs: Vec::new(),
            authorities: Vec::new(),
            states: Vec::new(),
        }
    }

    /// The chain a newcomer gets from a [`JoinInfo`]: linked, signed certs of
    /// `room`, the first authority at or before the first cert, all sorted and
    /// none past the last cert. Check [`Chain::fits`] against the group.
    pub fn from_join(
        room: RoomId,
        certs: Vec<CommitCert>,
        authorities: Vec<(u64, Authority)>,
    ) -> Result<Chain, ChainError> {
        let (Some(first), Some(last)) = (certs.first(), certs.last()) else {
            return Err(ChainError::Empty);
        };
        if !linked(&certs, room) {
            return Err(ChainError::BadCert);
        }
        let covered = authorities.first().is_some_and(|(e, _)| *e <= first.epoch)
            && authorities.last().is_some_and(|(e, _)| *e <= last.epoch)
            && sorted(&authorities);
        if !covered {
            return Err(ChainError::BadAuthorities);
        }
        Ok(Chain {
            room,
            start: first.epoch,
            base: first.parent,
            certs,
            authorities,
            states: Vec::new(),
        })
    }

    /// A chain read back from its own parts, as saved: certs that follow each
    /// other, none for a room just created, and sorted authorities and states.
    /// Signatures are not checked again: the parts come from the sealed
    /// profile, never from a member ([`Chain::from_join`]).
    pub fn restore(
        room: RoomId,
        certs: Vec<CommitCert>,
        authorities: Vec<(u64, Authority)>,
        states: Vec<(u64, RoomState)>,
    ) -> Result<Chain, ChainError> {
        let linked = certs.iter().all(|c| c.room == room)
            && certs
                .windows(2)
                .all(|w| w[0].epoch.checked_add(1) == Some(w[1].epoch) && w[1].parent == w[0].hash);
        if !linked {
            return Err(ChainError::NotNext);
        }
        if !sorted(&authorities) {
            return Err(ChainError::BadAuthorities);
        }
        if !states.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(ChainError::BadState);
        }
        let (start, base) = certs
            .first()
            .map_or((0, CommitCert::genesis(room)), |c| (c.epoch, c.parent));
        Ok(Chain {
            room,
            start,
            base,
            certs,
            authorities,
            states,
        })
    }

    pub fn room(&self) -> RoomId {
        self.room
    }

    /// Each authority kept, from the epoch it holds.
    pub fn authorities(&self) -> &[(u64, Authority)] {
        &self.authorities
    }

    /// Each state kept, from the epoch it holds.
    pub fn states(&self) -> &[(u64, RoomState)] {
        &self.states
    }

    /// Hash of the last commit, or the base of a chain with no cert yet.
    pub fn head(&self) -> [u8; 32] {
        self.certs.last().map_or(self.base, |c| c.hash)
    }

    /// The epoch of the next commit: that of the group.
    pub fn next_epoch(&self) -> u64 {
        self.start.saturating_add(self.certs.len() as u64)
    }

    pub fn last(&self) -> Option<&CommitCert> {
        self.certs.last()
    }

    /// The cert of the commit made in `epoch`, if this chain holds it.
    pub fn at(&self, epoch: u64) -> Option<&CommitCert> {
        let i = usize::try_from(epoch.checked_sub(self.start)?).ok()?;
        self.certs.get(i)
    }

    /// The authority in effect in `epoch`, if this chain knows it.
    pub fn authority_at(&self, epoch: u64) -> Option<&Authority> {
        self.authorities
            .iter()
            .rev()
            .find(|(e, _)| *e <= epoch)
            .map(|(_, a)| a)
    }

    /// The certs of `epoch` and after: all of them from before the start,
    /// none from the next epoch on.
    pub fn since(&self, epoch: u64) -> &[CommitCert] {
        let skip = epoch.saturating_sub(self.start);
        let skip = usize::try_from(skip).map_or(self.certs.len(), |s| s.min(self.certs.len()));
        &self.certs[skip..]
    }

    /// Takes the cert of a commit just merged. `authority` is that of the
    /// epoch the commit was made in (before merging it); it is kept only when
    /// it changes.
    pub fn push(&mut self, cert: CommitCert, authority: &Authority) -> Result<(), ChainError> {
        if !cert_ok(&cert, self.room) {
            return Err(ChainError::BadCert);
        }
        if cert.epoch != self.next_epoch() || cert.parent != self.head() {
            return Err(ChainError::NotNext);
        }
        if self.authority_at(cert.epoch) != Some(authority) {
            self.authorities.push((cert.epoch, authority.clone()));
        }
        self.certs.push(cert);
        Ok(())
    }

    /// The room state after the head: the group's, once it merged the commit
    /// of the last cert, or once it was created or joined. It must be the one
    /// the last cert names. Kept when it changes: needed to check a winning
    /// branch from a fork ([`Chain::check_winner`]) and to send one
    /// ([`Chain::changes`]).
    pub fn set_state(&mut self, state: &RoomState) -> Result<(), ChainError> {
        if self
            .certs
            .last()
            .is_some_and(|last| last.state != state_digest(state))
        {
            return Err(ChainError::BadState);
        }
        let at = self.next_epoch();
        if self.state_at(at) != Some(state) {
            self.states.retain(|(e, _)| *e < at);
            self.states.push((at, state.clone()));
        }
        Ok(())
    }

    /// The states reached after `fork`, in order: what a member of the
    /// losing branch replays ([`Chain::check_winner`]).
    pub fn changes(&self, fork: u64) -> Vec<RoomState> {
        self.states
            .iter()
            .filter(|(e, _)| *e > fork)
            .map(|(_, s)| s.clone())
            .collect()
    }

    /// The certs from `from` on, and the authorities in effect for them: to
    /// send to a member who catches up or joins.
    pub fn export(&self, from: u64) -> (Vec<CommitCert>, Vec<(u64, Authority)>) {
        let certs = self.since(from).to_vec();
        let first = certs.first().map_or(self.next_epoch(), |c| c.epoch);
        let mut authorities = Vec::new();
        if let Some(i) = self.authorities.iter().rposition(|(e, _)| *e <= first) {
            authorities.extend_from_slice(&self.authorities[i..]);
        }
        (certs, authorities)
    }

    /// What a newcomer receives, with the `welcome` that brings it in: the
    /// last [`JOIN_CERTS`] certs and their authorities.
    pub fn join_info(&self, welcome: Vec<u8>) -> JoinInfo {
        let from = self
            .next_epoch()
            .saturating_sub(JOIN_CERTS as u64)
            .max(self.start);
        let (certs, authorities) = self.export(from);
        JoinInfo {
            welcome,
            certs,
            authorities,
        }
    }

    /// Checks `theirs`, certs of the winning branch or of one that extends
    /// this chain, and `changes`, its states after the fork
    /// ([`Chain::changes`]): see the module documentation.
    pub fn check_winner(
        &self,
        theirs: &[CommitCert],
        changes: &[RoomState],
    ) -> Result<Winner, ChainError> {
        let (Verdict::TakeTheirs { fork } | Verdict::TheyAreAhead { from: fork }) =
            compare(self, theirs)
        else {
            return Err(ChainError::NotWinner);
        };
        let first = theirs
            .iter()
            .position(|c| c.epoch == fork)
            .ok_or(ChainError::NotWinner)?;
        let certs = theirs[first..].to_vec();
        let mut state = self
            .state_at_fork(fork)
            .ok_or(ChainError::BadBranch)?
            .clone();
        let mut changes = changes.iter();
        let mut authorities: Vec<(u64, Authority)> = Vec::new();
        let mut states = Vec::new();
        for cert in &certs {
            let next = replay(self.room, &state, cert, &mut changes)?;
            if let Some(next) = next {
                let at = cert.epoch.checked_add(1).ok_or(ChainError::BadBranch)?;
                if next.authority() != state.authority() {
                    authorities.push((at, next.authority()));
                }
                states.push((at, next.clone()));
                state = next;
            }
        }
        if changes.next().is_some() {
            return Err(ChainError::BadBranch);
        }
        Ok(Winner {
            fork,
            certs,
            authorities,
            states,
            state,
        })
    }

    /// Takes the winning branch, checked from this chain: keeps what comes
    /// before the fork, with its authorities and states, then the branch.
    pub fn adopt(&mut self, winner: &Winner) -> Result<(), ChainError> {
        let first = &winner.certs[0];
        if winner.fork < self.start
            || winner.fork > self.next_epoch()
            || first.epoch != winner.fork
            || self.parent_of(first.epoch) != Some(first.parent)
        {
            return Err(ChainError::NotNext);
        }
        let keep = usize::try_from(winner.fork - self.start).map_err(|_| ChainError::NotNext)?;
        self.certs.truncate(keep);
        self.certs.extend_from_slice(&winner.certs);
        self.authorities.retain(|(e, _)| *e <= winner.fork);
        self.authorities.extend(winner.authorities.iter().cloned());
        self.states.retain(|(e, _)| *e <= winner.fork);
        self.states.extend(winner.states.iter().cloned());
        Ok(())
    }

    /// The state in effect at `fork`, if this chain knows it for sure: the
    /// one the cert before the fork names, or (no cert before) the one kept
    /// from that very epoch.
    fn state_at_fork(&self, fork: u64) -> Option<&RoomState> {
        let state = self.state_at(fork)?;
        let named = match fork.checked_sub(1).and_then(|e| self.at(e)) {
            Some(before) => before.state == state_digest(state),
            None => self.states.iter().any(|(e, _)| *e == fork),
        };
        named.then_some(state)
    }

    /// The state in effect in `epoch`, if this chain knows it.
    fn state_at(&self, epoch: u64) -> Option<&RoomState> {
        self.states
            .iter()
            .rev()
            .find(|(e, _)| *e <= epoch)
            .map(|(_, s)| s)
    }

    /// This chain describes `group`: same room, the group at the next epoch,
    /// and the context promised by the last cert (no cert: a room just created).
    pub fn fits(&self, group: &RoomGroup) -> bool {
        group.room() == self.room
            && group.epoch() == self.next_epoch()
            && match self.certs.last() {
                Some(last) => last.context == group.context_hash(),
                None => self.start == 0,
            }
    }

    /// The hash the commit of `epoch` builds on, if this chain knows it.
    fn parent_of(&self, epoch: u64) -> Option<[u8; 32]> {
        if epoch == self.start {
            return Some(self.base);
        }
        let before = epoch.checked_sub(1)?;
        self.at(before).map(|c| c.hash)
    }
}

/// One commit of a winning branch, on top of `state`: its committer a member
/// with the rank its cert states; either the state unchanged, or the next of
/// `changes`, the very result of the change it records, made by the committer
/// (a departure: by the leaver, whose note the cert carries). Returns the new
/// state, `None` if unchanged.
fn replay<'a>(
    room: RoomId,
    state: &RoomState,
    cert: &CommitCert,
    changes: &mut impl Iterator<Item = &'a RoomState>,
) -> Result<Option<RoomState>, ChainError> {
    if state.role(&cert.committer).is_none() {
        return Err(ChainError::BadBranch);
    }
    let rank = if cert.external {
        Rank::Member
    } else {
        state.authority().rank(&cert.committer)
    };
    if cert.rank != rank {
        return Err(ChainError::BadBranch);
    }
    if cert.state == state_digest(state) {
        return if cert.leave.is_none() {
            Ok(None)
        } else {
            Err(ChainError::BadBranch)
        };
    }
    if cert.external {
        return Err(ChainError::BadBranch);
    }
    let next = changes.next().ok_or(ChainError::BadBranch)?;
    let record = next.last.as_ref().ok_or(ChainError::BadBranch)?;
    let asked = match &record.op {
        RoomOp::Leave(who) => {
            *who == record.author
                && *who != cert.committer
                && cert
                    .leave
                    .is_some_and(|note| note.verify(who, room, cert.epoch))
        }
        _ => record.author == cert.committer && cert.leave.is_none(),
    };
    if !asked {
        return Err(ChainError::BadBranch);
    }
    let expected = state
        .apply(record.author, &record.op)
        .map_err(|_| ChainError::BadBranch)?;
    if expected != *next || state_digest(next) != cert.state {
        return Err(ChainError::BadBranch);
    }
    Ok(Some(expected))
}

/// A cert's rank at a fork: the lower of the committer's rank by the
/// authority of the fork and the rank the cert states.
fn rank(cert: &CommitCert, authority: &Authority) -> Rank {
    if cert.external {
        Rank::Member
    } else {
        authority.rank(&cert.committer).max(cert.rank)
    }
}

/// The key of a branch from its fork on: its best rank, then the hash of its
/// first commit. The smaller key wins.
fn key(branch: &[CommitCert], authority: &Authority) -> (Rank, [u8; 32]) {
    let best = branch
        .iter()
        .map(|c| rank(c, authority))
        .min()
        .unwrap_or(Rank::Member);
    (best, branch.first().map_or([0xFF; 32], |c| c.hash))
}

/// Whether `theirs`, the chain a member got from the join info that brings it
/// back into a room, continues `former`, what it kept of that room: their
/// certs follow it, or part from it and win (it had lost with a branch).
/// Past the end of `former` with a gap their certs do not cover, the owner
/// must be the one it knew last: a successor named in the gap is not seen.
pub fn continues(former: &Chain, theirs: &Chain) -> bool {
    match compare(former, &theirs.certs) {
        Verdict::Same | Verdict::TheyAreAhead { .. } | Verdict::TakeTheirs { .. } => true,
        Verdict::Unrelated if theirs.start > former.next_epoch() => {
            let last = former.next_epoch().saturating_sub(1);
            let known = former.authority_at(last).map(|a| a.owner);
            let first = theirs.authorities.first().map(|(_, a)| a.owner);
            known.is_some() && known == first
        }
        _ => false,
    }
}

/// Compares `mine` with `theirs`, certs another member sent from some epoch
/// on. The same certs give opposite verdicts on the two sides.
pub fn compare(mine: &Chain, theirs: &[CommitCert]) -> Verdict {
    if !linked(theirs, mine.room) {
        return Verdict::Invalid;
    }
    let Some(last) = theirs.last() else {
        return if mine.certs.is_empty() {
            Verdict::Same
        } else {
            Verdict::Unrelated
        };
    };
    // Where their certs meet my chain.
    let Some(first) = theirs.iter().position(|c| c.epoch >= mine.start) else {
        // They end before my chain starts: behind me, if they end on my base.
        return if last.epoch.checked_add(1) == Some(mine.start) && last.hash == mine.base {
            if mine.certs.is_empty() {
                Verdict::Same
            } else {
                Verdict::IAmAhead { from: mine.start }
            }
        } else {
            Verdict::Unrelated
        };
    };
    let theirs = &theirs[first..];
    let start = &theirs[0];
    if start.epoch > mine.next_epoch() || mine.parent_of(start.epoch) != Some(start.parent) {
        return Verdict::Unrelated;
    }
    for (i, cert) in theirs.iter().enumerate() {
        match mine.at(cert.epoch) {
            Some(own) if own.hash == cert.hash => {}
            Some(_) => {
                let fork = cert.epoch;
                let Some(authority) = mine.authority_at(fork) else {
                    return Verdict::Unrelated;
                };
                return if key(mine.since(fork), authority) < key(&theirs[i..], authority) {
                    Verdict::KeepMine { fork }
                } else {
                    Verdict::TakeTheirs { fork }
                };
            }
            None => return Verdict::TheyAreAhead { from: cert.epoch },
        }
    }
    let their_next = last.epoch.saturating_add(1);
    if their_next == mine.next_epoch() {
        Verdict::Same
    } else {
        Verdict::IAmAhead { from: their_next }
    }
}
