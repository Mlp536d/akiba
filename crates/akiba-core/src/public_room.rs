//! The state of a public room, without I/O (plan 5, decision 17): a chain of
//! operations signed by its owner and its moderators, each checked by
//! [`RoomState::apply_public`] on the state it follows.
//!
//! Every node keeps the same chain whatever the order the operations arrive
//! in. Two operations at the same `seq`, after the same one: the one kept is
//! the one whose author ranks first in the state they both follow (the owner,
//! then the moderator appointed first), then the one of the smaller hash, as
//! ADR 0014 chooses between two commits. The other goes, and everything built
//! on it; its author makes it again if it still holds
//! ([`PublicChain::propose_again`]). An operation whose `prev` this node does
//! not have is refused: the catch-up brings it back in order.

use std::fmt;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_proto::identity::Identity;
use akiba_proto::listing::ListingId;
use akiba_proto::message::Timestamp;
use akiba_proto::public::{PublicOp, PublicOpError, SignedPublicOp, genesis_hash};
use akiba_proto::room::{OpRefusal, RoomState};

/// Operations of one public room at most: past it, none is taken. A room
/// changes its state seldom; a snapshot would let it go on (not yet).
pub const MAX_PUBLIC_OPS: usize = 4096;
/// A state is kept every this many operations: an operation offered deep in
/// the chain is checked from the one before it, never from the genesis.
const CHECKPOINT: usize = 64;

/// What became of an operation offered.
#[derive(Clone, PartialEq, Eq)]
pub enum Applied {
    /// Taken, on the head: to pass on.
    New,
    /// Already held.
    Old,
    /// Another at its `seq`, after the same one: `kept` is the one the chain
    /// holds now. `dropped`, in order: the one offered if it lost; otherwise
    /// the one it replaced and every one after it.
    Conflict {
        kept: Box<SignedPublicOp>,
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
            Applied::Conflict { dropped, .. } => write!(f, "Conflict({} dropped)", dropped.len()),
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
    /// Its `prev` is not the operation this chain holds before its `seq`, or
    /// it comes after one this chain lacks.
    #[error("not after an operation of this chain")]
    BrokenPrev,
    /// The chain holds [`MAX_PUBLIC_OPS`].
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

/// The operations of a public room since its genesis, and the state they make.
#[derive(Clone)]
pub struct PublicChain {
    room: ListingId,
    genesis: RoomState,
    genesis_hash: [u8; 32],
    ops: Vec<SignedPublicOp>,
    /// `hashes[i]` is the hash of `ops[i]`.
    hashes: Vec<[u8; 32]>,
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
        for op in ops {
            if op.op.seq != chain.len() + 1 || chain.check(&op).is_err() {
                return Err(Invalid::Damaged);
            }
            let next = chain.state.apply_public(op.op.author, &op.op.op);
            let next = next.map_err(|_| Invalid::Damaged)?;
            let hash = op.hash();
            chain.push(op, hash, next);
        }
        Ok(chain)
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

    /// What every operation must be, before the rules: of this room, after
    /// an operation of this chain, in its form and signed by its author.
    fn check(&self, signed: &SignedPublicOp) -> Result<(), Invalid> {
        let op = &signed.op;
        if op.room != self.room {
            return Err(Invalid::WrongRoom);
        }
        let follows = op
            .seq
            .checked_sub(1)
            .and_then(|before| self.hash_at(before));
        if follows != Some(op.prev) {
            return Err(Invalid::BrokenPrev);
        }
        if op.seq > self.len() && self.ops.len() >= MAX_PUBLIC_OPS {
            return Err(Invalid::Full);
        }
        signed.verify().map_err(Invalid::from)
    }

    fn push(&mut self, signed: SignedPublicOp, hash: [u8; 32], next: RoomState) {
        self.hashes.push(hash);
        self.ops.push(signed);
        if self.ops.len().is_multiple_of(CHECKPOINT) {
            self.checkpoints.push(next.clone());
        }
        self.state = next;
    }

    /// Takes `signed` if it is of this chain, its date no further ahead of
    /// `now` than the clocks may differ, and its author may make it on the
    /// state it follows; see the module for two at the same `seq`.
    pub fn offer(&mut self, signed: SignedPublicOp, now: Timestamp) -> Applied {
        let seq = signed.op.seq;
        let hash = signed.hash();
        if let Some(i) = seq.checked_sub(1).and_then(|i| usize::try_from(i).ok())
            && self.hashes.get(i) == Some(&hash)
        {
            return Applied::Old;
        }
        if signed.op.at.0 > now.0.saturating_add(millis(MAX_FUTURE_SKEW)) {
            return Applied::Invalid(Invalid::Ahead);
        }
        if let Err(e) = self.check(&signed) {
            return Applied::Invalid(e);
        }
        // `check` keeps `seq` within 1 ..= len + 1.
        let before = usize::try_from(seq - 1).unwrap_or(usize::MAX);
        let base = match self.state_after(before) {
            Ok(state) => state,
            Err(e) => return Applied::Invalid(e),
        };
        let next = match base.apply_public(signed.op.author, &signed.op.op) {
            Ok(next) => next,
            Err(refusal) => return Applied::Refused(refusal),
        };
        let Some(held) = self.ops.get(before) else {
            self.push(signed, hash, next);
            return Applied::New;
        };
        let authority = base.authority();
        let rank = |op: &SignedPublicOp, hash: [u8; 32]| (authority.rank(&op.op.author), hash);
        let held_hash = self.hashes.get(before).copied().unwrap_or_default();
        if rank(&signed, hash) > rank(held, held_hash) {
            return Applied::Conflict {
                kept: Box::new(held.clone()),
                dropped: vec![signed],
            };
        }
        let dropped = self.ops.split_off(before);
        self.hashes.truncate(before);
        self.checkpoints.truncate(before / CHECKPOINT + 1);
        self.push(signed.clone(), hash, next);
        Applied::Conflict {
            kept: Box::new(signed),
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
