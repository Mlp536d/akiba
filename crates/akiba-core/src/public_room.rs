//! The state of a public room, without I/O (plan 5, decision 17): a chain of
//! operations signed by its owner and its moderators, each checked by
//! [`RoomState::apply_public`] on the state it follows.
//!
//! Every node keeps the same chain whatever the order the operations arrive
//! in. Two branches from the same operation: the one kept is chosen as ADR
//! 0014 (point 7) chooses between two branches of commits. The key of a
//! branch is the best rank among its operations, then the hash of its first
//! one; the smaller key wins. The rank of an operation is the worse of two:
//! its author's rank in the state at the fork, which both sides know (nobody
//! counts higher than then), and its author's rank in the state it follows on
//! its own branch (a role lost since no longer counts). The losing branch
//! goes; its authors make their operations again if they still hold
//! ([`PublicChain::propose_again`]). An operation whose `prev` this node does
//! not have is refused: the catch-up brings it back, as a branch.
//!
//! A moderator never takes the role of another (only the owner kicks, bans,
//! mutes or deops a moderator), so every loss of a role is signed by the
//! owner, and the branch holding it wins over any branch of the one who lost
//! it.

use std::fmt;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_proto::identity::Identity;
use akiba_proto::listing::ListingId;
use akiba_proto::message::Timestamp;
use akiba_proto::public::{PublicOp, PublicOpError, SignedPublicOp, genesis_hash};
use akiba_proto::room::{Authority, OpRefusal, Rank, RoomState};

/// Operations of one public room at most: past it, none is taken. A room
/// changes its state seldom; a snapshot would let it go on (not yet). It is
/// also the longest branch taken at once.
pub const MAX_PUBLIC_OPS: usize = 4096;
/// A state is kept every this many operations: an operation offered deep in
/// the chain is checked from the one before it, never from the genesis.
const CHECKPOINT: usize = 64;

/// What became of a branch offered.
#[derive(Clone, PartialEq, Eq)]
pub enum Applied {
    /// Taken, on the head: to pass on.
    New,
    /// Already held.
    Old,
    /// Another branch from the same operation. `kept`: the branch the chain
    /// holds from the fork now; `dropped`: the other, in order (the one
    /// offered if it lost).
    Conflict {
        kept: Vec<SignedPublicOp>,
        dropped: Vec<SignedPublicOp>,
    },
    /// Its author may not make it on the state it follows.
    Refused(OpRefusal),
    /// Not an operation this chain can take.
    Invalid(Invalid),
}

/// How many, never which: an operation names people and topics.
impl fmt::Debug for Applied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Applied::New => f.write_str("New"),
            Applied::Old => f.write_str("Old"),
            Applied::Conflict { kept, dropped } => {
                write!(
                    f,
                    "Conflict({} kept, {} dropped)",
                    kept.len(),
                    dropped.len()
                )
            }
            Applied::Refused(r) => write!(f, "Refused({r:?})"),
            Applied::Invalid(i) => write!(f, "Invalid({i:?})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    #[error("malformed operation")]
    Malformed,
    #[error("bad signature")]
    BadSignature,
    #[error("an operation of another room")]
    WrongRoom,
    /// Dated past this clock by more than [`MAX_FUTURE_SKEW`].
    #[error("dated ahead of this clock")]
    Ahead,
    /// Its `prev` is not the operation this chain holds before its `seq`, it
    /// comes after one this chain lacks, or a branch that does not follow
    /// itself.
    #[error("not after an operation of this chain")]
    BrokenPrev,
    /// The chain would hold more than [`MAX_PUBLIC_OPS`].
    #[error("too many operations in this room")]
    Full,
    /// A chain read back that does not follow from its genesis.
    #[error("the chain does not follow from its genesis")]
    Damaged,
}

impl From<PublicOpError> for Invalid {
    fn from(e: PublicOpError) -> Invalid {
        match e {
            PublicOpError::UnsupportedVersion(_) | PublicOpError::Malformed => Invalid::Malformed,
            PublicOpError::BadSignature => Invalid::BadSignature,
        }
    }
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The rank of an operation at a fork: the worse of its author's rank by the
/// authority of the fork and of `own`, its rank in the state it follows.
fn rank_at(fork: &Authority, op: &SignedPublicOp, own: Rank) -> Rank {
    fork.rank(&op.op.author).max(own)
}

/// A branch checked on the state of its fork, ready to be taken.
struct Replayed {
    /// Who was in charge at the fork.
    fork: Authority,
    /// Each operation's rank in the state it follows.
    own: Vec<Rank>,
    hashes: Vec<[u8; 32]>,
    /// The states after the operations that end a checkpoint, in order.
    checkpoints: Vec<RoomState>,
    last: RoomState,
}

/// The operations of a public room since its genesis, and the state they make.
///
/// Known limit, as in private rooms (ADR 0014): ranks tie between two
/// branches of the same author, and the smaller hash wins. An author can sign
/// another operation in place of one of their own and grind its hash: it only
/// moves what they did themselves, as long as nothing better ranked follows
/// on the branch held. Notably, a former owner can undo their own `Transfer`
/// or `Abandon` this way, the operations of the new owner ranking no higher
/// than what that owner was at the fork (see the test
/// `known_limit_a_former_owner_can_undo_his_own_transfer`).
#[derive(Clone)]
pub struct PublicChain {
    room: ListingId,
    genesis: RoomState,
    genesis_hash: [u8; 32],
    ops: Vec<SignedPublicOp>,
    /// `hashes[i]` is the hash of `ops[i]`.
    hashes: Vec<[u8; 32]>,
    /// `own[i]`: the rank of the author of `ops[i]` in the state it follows.
    own: Vec<Rank>,
    /// `checkpoints[k]`: the state after the first `k * CHECKPOINT` ops.
    checkpoints: Vec<RoomState>,
    state: RoomState,
}

/// Where the chain stands only: neither the room nor what its state says.
impl fmt::Debug for PublicChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicChain({} ops, {:?})", self.ops.len(), self.state)
    }
}

impl PublicChain {
    /// The chain of `room`, at its genesis. `genesis` must be a public state
    /// ([`RoomState::public`]); every node must build the same one, or their
    /// first operations follow different hashes.
    pub fn new(room: ListingId, genesis: RoomState) -> Result<PublicChain, Invalid> {
        if !genesis.is_valid_public() {
            return Err(Invalid::Malformed);
        }
        Ok(PublicChain {
            room,
            genesis_hash: genesis_hash(&room, &genesis),
            checkpoints: vec![genesis.clone()],
            state: genesis.clone(),
            genesis,
            ops: Vec::new(),
            hashes: Vec::new(),
            own: Vec::new(),
        })
    }

    /// A chain read back: each operation checked as when it came, but its
    /// date, and each on the head of those before it.
    pub fn restore(
        room: ListingId,
        genesis: RoomState,
        ops: Vec<SignedPublicOp>,
    ) -> Result<PublicChain, Invalid> {
        let mut chain = PublicChain::new(room, genesis)?;
        // No clock: dated as they were taken.
        match chain.offer_branch(ops, Timestamp(u64::MAX)) {
            Applied::New | Applied::Old => Ok(chain),
            _ => Err(Invalid::Damaged),
        }
    }

    pub fn room(&self) -> ListingId {
        self.room
    }

    pub fn genesis(&self) -> &RoomState {
        &self.genesis
    }

    /// The state after the last operation.
    pub fn state(&self) -> &RoomState {
        &self.state
    }

    /// The `seq` and hash of the last operation; `(0, genesis hash)` before
    /// the first.
    pub fn head(&self) -> (u64, [u8; 32]) {
        let last = self.hashes.last().copied();
        (self.len(), last.unwrap_or(self.genesis_hash))
    }

    /// The operations after the `seq`-th, in order: all of them from 0.
    pub fn since(&self, seq: u64) -> Vec<SignedPublicOp> {
        let from = usize::try_from(seq).unwrap_or(usize::MAX);
        self.ops.get(from..).map(<[_]>::to_vec).unwrap_or_default()
    }

    /// Each operation held, in order, and its hash.
    pub(crate) fn held(&self) -> impl Iterator<Item = (&SignedPublicOp, &[u8; 32])> {
        self.ops.iter().zip(&self.hashes)
    }

    fn len(&self) -> u64 {
        self.ops.len() as u64
    }

    /// The hash of the `seq`-th operation, the genesis's for 0; `None` past
    /// the head.
    fn hash_at(&self, seq: u64) -> Option<[u8; 32]> {
        match seq.checked_sub(1) {
            None => Some(self.genesis_hash),
            Some(i) => self.hashes.get(usize::try_from(i).ok()?).copied(),
        }
    }

    /// The state after the first `count` operations, from the checkpoint
    /// before them.
    fn state_after(&self, count: usize) -> Result<RoomState, Invalid> {
        if count == self.ops.len() {
            return Ok(self.state.clone());
        }
        let k = count / CHECKPOINT;
        let mut state = self.checkpoints.get(k).cloned().ok_or(Invalid::Damaged)?;
        for held in self
            .ops
            .get(k * CHECKPOINT..count)
            .ok_or(Invalid::Damaged)?
        {
            state =
                (state.apply_public(held.op.author, &held.op.op)).map_err(|_| Invalid::Damaged)?;
        }
        Ok(state)
    }

    /// Of this room, each after the one before it.
    fn check_branch(&self, branch: &[SignedPublicOp]) -> Result<(), Invalid> {
        if branch.iter().any(|op| op.op.room != self.room) {
            return Err(Invalid::WrongRoom);
        }
        let linked = branch.windows(2).all(|w| {
            w[0].op.seq.checked_add(1) == Some(w[1].op.seq) && w[1].op.prev == w[0].hash()
        });
        if !linked {
            return Err(Invalid::BrokenPrev);
        }
        Ok(())
    }

    /// `branch` applied on the state after the first `fork` operations, each
    /// by its author on the state it follows.
    fn replay(
        &self,
        fork: usize,
        branch: &[SignedPublicOp],
        hashes: Vec<[u8; 32]>,
    ) -> Result<Replayed, Applied> {
        let mut state = self.state_after(fork).map_err(Applied::Invalid)?;
        let authority = state.authority();
        let mut own = Vec::with_capacity(branch.len());
        let mut checkpoints = Vec::new();
        for (i, op) in branch.iter().enumerate() {
            own.push(state.authority().rank(&op.op.author));
            state = (state.apply_public(op.op.author, &op.op.op)).map_err(Applied::Refused)?;
            if (fork + i + 1).is_multiple_of(CHECKPOINT) {
                checkpoints.push(state.clone());
            }
        }
        Ok(Replayed {
            fork: authority,
            own,
            hashes,
            checkpoints,
            last: state,
        })
    }

    /// Replaces the operations after the first `fork` with `branch`.
    fn take(&mut self, fork: usize, branch: Vec<SignedPublicOp>, replayed: Replayed) {
        self.ops.truncate(fork);
        self.hashes.truncate(fork);
        self.own.truncate(fork);
        self.checkpoints.truncate(fork / CHECKPOINT + 1);
        self.ops.extend(branch);
        self.hashes.extend(replayed.hashes);
        self.own.extend(replayed.own);
        self.checkpoints.extend(replayed.checkpoints);
        self.state = replayed.last;
    }

    /// The key of a branch from the fork after `fork` operations: its best
    /// rank, then the hash of its first operation. The smaller key wins.
    fn key<'a>(
        authority: &Authority,
        branch: impl Iterator<Item = (&'a SignedPublicOp, &'a Rank)>,
        first: [u8; 32],
    ) -> (Rank, [u8; 32]) {
        let best = branch.map(|(op, own)| rank_at(authority, op, *own)).min();
        (best.unwrap_or(Rank::Member), first)
    }

    /// Offers one operation: a branch of one.
    pub fn offer(&mut self, signed: SignedPublicOp, now: Timestamp) -> Applied {
        self.offer_branch(vec![signed], now)
    }

    /// Offers `branch`, operations that follow each other, the first after
    /// an operation of this chain (or the genesis). Those this chain holds
    /// already are skipped; the others must all be of this room, dated no
    /// further ahead of `now` than the clocks may differ, signed by their
    /// authors, and each allowed on the state it follows: one that is not
    /// refuses the whole branch. Then the branch is taken if it continues the
    /// head, or if it wins over the one held from the same fork (see the
    /// module).
    ///
    /// At most it costs, for [`MAX_PUBLIC_OPS`] operations offered: hashing
    /// each twice, checking each signature, the rules once per operation
    /// plus 63 from a checkpoint, a state kept every 64, and the ranks of the
    /// branch held, already known.
    pub fn offer_branch(&mut self, branch: Vec<SignedPublicOp>, now: Timestamp) -> Applied {
        if branch.len() > MAX_PUBLIC_OPS {
            return Applied::Invalid(Invalid::Full);
        }
        if let Err(e) = self.check_branch(&branch) {
            return Applied::Invalid(e);
        }
        let hashes: Vec<[u8; 32]> = branch.iter().map(SignedPublicOp::hash).collect();
        let held = branch
            .iter()
            .zip(&hashes)
            .take_while(|(op, hash)| op.op.seq >= 1 && self.hash_at(op.op.seq) == Some(**hash))
            .count();
        let mut branch = branch;
        let theirs = branch.split_off(held);
        let hashes = hashes[held..].to_vec();
        let Some(first) = theirs.first() else {
            return Applied::Old;
        };
        let follows = (first.op.seq.checked_sub(1)).and_then(|before| self.hash_at(before));
        if follows != Some(first.op.prev) {
            return Applied::Invalid(Invalid::BrokenPrev);
        }
        // The fork: the operations both sides hold, at most the head.
        let fork = usize::try_from(first.op.seq - 1).unwrap_or(usize::MAX);
        if fork.saturating_add(theirs.len()) > MAX_PUBLIC_OPS {
            return Applied::Invalid(Invalid::Full);
        }
        let ahead = now.0.saturating_add(millis(MAX_FUTURE_SKEW));
        if theirs.iter().any(|op| op.op.at.0 > ahead) {
            return Applied::Invalid(Invalid::Ahead);
        }
        if let Some(Err(e)) = theirs
            .iter()
            .map(SignedPublicOp::verify)
            .find(Result::is_err)
        {
            return Applied::Invalid(Invalid::from(e));
        }
        let replayed = match self.replay(fork, &theirs, hashes) {
            Ok(replayed) => replayed,
            Err(applied) => return applied,
        };
        if fork == self.ops.len() {
            self.take(fork, theirs, replayed);
            return Applied::New;
        }
        let (Some(ours), Some(own), Some(&first_held)) = (
            self.ops.get(fork..),
            self.own.get(fork..),
            self.hashes.get(fork),
        ) else {
            return Applied::Invalid(Invalid::Damaged);
        };
        let authority = &replayed.fork;
        let first_theirs = replayed.hashes.first().copied().unwrap_or([0xFF; 32]);
        let their_key = PublicChain::key(authority, theirs.iter().zip(&replayed.own), first_theirs);
        let our_key = PublicChain::key(authority, ours.iter().zip(own), first_held);
        if our_key < their_key {
            return Applied::Conflict {
                kept: ours.to_vec(),
                dropped: theirs,
            };
        }
        let dropped = ours.to_vec();
        self.take(fork, theirs.clone(), replayed);
        Applied::Conflict {
            kept: theirs,
            dropped,
        }
    }

    /// Those of `dropped` that `me` made, made again on the head, in order,
    /// each one only if `me` may still make it there: to offer to this chain,
    /// then to pass on. Dated as they were: a mute still ends 12 h after its
    /// date.
    pub fn propose_again(&self, me: &Identity, dropped: &[SignedPublicOp]) -> Vec<SignedPublicOp> {
        let author = me.public();
        let (mut seq, mut prev) = self.head();
        let mut state = self.state.clone();
        let mut again = Vec::new();
        for old in dropped.iter().filter(|old| old.op.author == author) {
            if self.ops.len() + again.len() >= MAX_PUBLIC_OPS {
                break;
            }
            let Ok(next) = state.apply_public(author, &old.op.op) else {
                continue;
            };
            seq += 1;
            let signed = SignedPublicOp::sign(
                me,
                PublicOp {
                    room: self.room,
                    seq,
                    prev,
                    op: old.op.op.clone(),
                    author,
                    at: old.op.at,
                },
            );
            prev = signed.hash();
            state = next;
            again.push(signed);
        }
        again
    }
}
