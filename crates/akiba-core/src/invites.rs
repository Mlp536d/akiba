//! Invitations into a private room, without network I/O. They travel in the
//! conversation of the two contacts ([`crate::session::DmSession::send_room`]):
//!
//! ```text
//! inviter (owner, moderator)                invitee
//! RoomInvite                     ->
//!                                <-         RoomAnswer(KeyPackage) or RoomAnswer(none)
//! commits the Add, then
//! RoomWelcome x n (join info)    ->
//!                                <-         RoomEntered
//! ```
//!
//! Either side can end it with `RoomInviteOver`. Everything is saved in the
//! profile (table `Rooms`) before it is sent, and each side sends again what
//! it owes when the conversation opens ([`Invites::resume`]): a restart at any
//! step still ends in the room. An invitation lasts [`INVITE_TTL`].
//!
//! The invitee takes the join info only from the contact it answered, who
//! must be the one whose commit added it ([`PendingRoomJoin::finish`]), and
//! only for the room it was invited into, its KeyPackage naming that room.
//! The room must have about the number of members the invitation said
//! ([`counts_agree`]), and a room this member was in before must go on from
//! where it left it ([`FormerRoom::continued_by`]). It accepts without asking
//! in two cases: the invitation that follows a room phrase it just exchanged
//! (once, within [`PHRASE_GRACE`], for the room both people saw, by its id;
//! one for another room is declined), and the one that brings it back into a
//! room it lost with a branch, from the contact who had added it. An
//! invitation into a room it is in is ignored.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use akiba_mls::MlsError;
use akiba_mls::branch::Chain;
use akiba_mls::dm::key_package_owner;
use akiba_mls::room::{PendingRoomJoin, RoomGroup};
use akiba_proto::chain::JoinInfo;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::phrase::PhraseRoom;
use akiba_proto::room::{OpRefusal, Role, RoomName, RoomOp};
use akiba_proto::session::{DmPayload, MAX_WELCOME_PIECE_BYTES, RoomInviteId};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError, StoreTxn};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::random;
use crate::rooms::{FormerRoom, Room, RoomError, RoomKeys, RoomStatus};

/// An invitation not finished by then is over, on both sides.
pub const INVITE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Invitations waiting between the same two people, each way.
pub const MAX_PENDING_PER_CONTACT: usize = 5;
/// After a room phrase, its invitation is accepted without asking this long.
pub const PHRASE_GRACE: Duration = Duration::from_secs(10 * 60);
/// Invitations kept, each way.
const MAX_SENT: usize = 100;
const MAX_RECEIVED: usize = 100;
/// Invitations finished here, remembered to answer a late copy the same way.
const MAX_DONE: usize = 256;
const MAX_GRANTS: usize = 16;
/// Join infos put together at once.
const MAX_ASSEMBLING: usize = 8;
/// An Add the room could not commit yet is tried again this often.
const ADD_RETRY_MS: u64 = 10_000;

const VERSION: u8 = 2;
/// Records saved before grants named their room by its id.
const VERSION_1: u8 = 1;
/// Neither 32 bytes nor `index`: never a room of [`crate::rooms::RoomBook`].
const RECORD_KEY: &[u8] = b"invites";
const INFO_PREFIX: &[u8] = b"invite-info/";

#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("not allowed: {0}")]
    Refused(OpRefusal),
    /// Not an active member of the room.
    #[error("not in this room")]
    NotInRoom,
    #[error("too many invitations wait for this person")]
    TooMany,
    #[error("no such invitation")]
    Unknown,
    #[error("the saved invitations are damaged")]
    Damaged,
    #[error(transparent)]
    Mls(#[from] MlsError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Room(#[from] RoomError),
    /// The room entered is not the one the invitation described: far more or
    /// fewer members, or not the room this member was in before.
    #[error("the room is not the one the invitation described")]
    Mismatch,
}

/// What a call works with.
pub struct InviteEnv<'a> {
    pub me: &'a Identity,
    /// Shown to the room in this member's card.
    pub nick: &'a Nick,
    pub store: &'a EncryptedStore,
    pub now: Timestamp,
    /// The rooms this member is out of: one it is brought back into must go
    /// on from where it left it.
    pub formers: &'a [FormerRoom],
}

/// What the caller must do.
// Kept unboxed: handled one at a time.
#[allow(clippy::large_enum_variant)]
pub enum InviteOut {
    /// Over the conversation with `to`, if it is open; otherwise
    /// [`Invites::resume`] gives it again.
    Send {
        to: PublicIdentity,
        payload: DmPayload,
    },
    /// Ask the person, then [`Invites::answer`].
    Invited {
        id: RoomInviteId,
        from: PublicIdentity,
        name: RoomName,
        members: u16,
    },
    /// `RoomHub::request(op, Some(key_package))` on the hub of `room`, then
    /// [`Invites::adding`], or [`Invites::add_failed`] with the error.
    Add {
        room: RoomId,
        who: PublicIdentity,
        op: RoomOp,
        key_package: Vec<u8>,
    },
    /// Save `room` in the book, in place of any older copy of it, open its
    /// hub, then [`Invites::entered`].
    Enter { id: RoomInviteId, room: Box<Room> },
    /// Nothing more comes of this invitation: declined, withdrawn, refused or
    /// expired.
    Over(RoomInviteId),
}

impl fmt::Debug for InviteOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InviteOut::Send { payload, .. } => write!(f, "Send({payload:?})"),
            InviteOut::Invited { id, .. } => write!(f, "Invited({id:?})"),
            InviteOut::Add { .. } => f.write_str("Add(..)"),
            InviteOut::Enter { id, .. } => write!(f, "Enter({id:?})"),
            InviteOut::Over(id) => write!(f, "Over({id:?})"),
        }
    }
}

/// Whether `me` may invite into `room`; `who`, someone to add now.
pub fn may_invite(
    room: &Room,
    me: &PublicIdentity,
    who: Option<&PublicIdentity>,
) -> Result<(), InviteError> {
    if room.status != RoomStatus::Active || !room.group.is_member() {
        return Err(InviteError::NotInRoom);
    }
    let state = room.group.state();
    match who {
        Some(who) => {
            let op = RoomOp::Add {
                who: *who,
                at: Timestamp(0),
                by_phrase: false,
            };
            state.apply(*me, &op).map(|_| ())
        }
        None if !matches!(state.role(me), Some(Role::Owner | Role::Moderator)) => {
            Err(OpRefusal::NotAllowed)
        }
        None if state.members.len() >= akiba_proto::room::MAX_MEMBERS => Err(OpRefusal::RoomFull),
        None => Ok(()),
    }
    .map_err(InviteError::Refused)
}

/// The three keys of a room being joined, as saved. Wiped on drop.
#[derive(Clone, Serialize, Deserialize)]
struct Secrets([u8; 32], [u8; 32], [u8; 32]);

impl Drop for Secrets {
    fn drop(&mut self) {
        self.0.zeroize();
        self.1.zeroize();
        self.2.zeroize();
    }
}

impl Secrets {
    fn of(keys: &RoomKeys) -> Secrets {
        let [service, client, probe] = keys.secrets();
        Secrets(*service, *client, *probe)
    }

    fn keys(&self) -> RoomKeys {
        RoomKeys::from_secrets(&self.0, &self.1, &self.2)
    }
}

#[derive(Clone, Serialize, Deserialize)]
enum SentStep {
    Asked,
    /// Accepted with this KeyPackage, the Add not taken by the room yet.
    ToAdd {
        key_package: Vec<u8>,
        tried: Timestamp,
    },
    /// The Add is the room's: waiting for it to be merged.
    Adding,
    /// The join info, saved apart, goes to the newcomer until it is in.
    Welcoming,
}

#[derive(Clone, Serialize, Deserialize)]
struct Sent {
    id: RoomInviteId,
    room: RoomId,
    name: RoomName,
    members: u16,
    to: PublicIdentity,
    by_phrase: bool,
    at: Timestamp,
    step: SentStep,
}

#[derive(Clone, Serialize, Deserialize)]
enum ReceivedStep {
    /// Shown to the person.
    Asked,
    /// From whoever added this member into a room it is in: taken only if
    /// that room turns out lost with a branch.
    Held,
    /// The KeyPackage sent; its private keys are saved under `join`.
    Accepted {
        join: [u8; 32],
        key_package: Vec<u8>,
        secrets: Secrets,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct Received {
    id: RoomInviteId,
    room: RoomId,
    from: PublicIdentity,
    name: RoomName,
    members: u16,
    at: Timestamp,
    step: ReceivedStep,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Done {
    Declined,
    Entered,
}

/// What is kept of an invitation once over, to answer it the same way if it
/// comes again. On purpose it holds no identifier nor name of the room: after
/// a refusal, nothing here tells which room, maybe an invisible one, it was.
#[derive(Clone, Serialize, Deserialize)]
struct Finished {
    id: RoomInviteId,
    from: PublicIdentity,
    done: Done,
    at: Timestamp,
}

/// A room phrase just exchanged with `issuer`, for the room named.
#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    issuer: PublicIdentity,
    room: RoomId,
    name: RoomName,
    at: Timestamp,
}

#[derive(Default, Serialize, Deserialize)]
struct Record {
    sent: Vec<Sent>,
    received: Vec<Received>,
    done: Vec<Finished>,
    grants: Vec<Grant>,
}

/// A grant of version 1: the room by its name only.
#[derive(Deserialize)]
struct GrantV1 {
    _issuer: PublicIdentity,
    _name: RoomName,
    _at: Timestamp,
}

/// A record of version 1. Its grants, of 10 minutes, are dropped: the
/// invitation that follows is then asked.
#[derive(Deserialize)]
struct RecordV1 {
    sent: Vec<Sent>,
    received: Vec<Received>,
    done: Vec<Finished>,
    _grants: Vec<GrantV1>,
}

impl From<RecordV1> for Record {
    fn from(old: RecordV1) -> Record {
        Record {
            sent: old.sent,
            received: old.received,
            done: old.done,
            grants: Vec::new(),
        }
    }
}

/// The members a room has when its Welcome comes, `entered` the newcomer
/// included, against `announced`, the count the invitation gave: off by at
/// most 2, or a quarter, for those who came or left in between.
pub fn counts_agree(announced: u16, entered: usize) -> bool {
    let others = entered.saturating_sub(1);
    let announced = usize::from(announced);
    others.abs_diff(announced) <= (announced / 4).max(2)
}

/// The pieces of one join info that arrived.
struct Pieces {
    total: u16,
    parts: Vec<Option<Vec<u8>>>,
}

/// Both sides of every invitation of the profile.
#[derive(Default)]
pub struct Invites {
    record: Record,
    assembling: HashMap<RoomInviteId, Pieces>,
}

impl fmt::Debug for Invites {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Invites({} sent, {} received)",
            self.record.sent.len(),
            self.record.received.len()
        )
    }
}

fn info_key(id: &RoomInviteId) -> Vec<u8> {
    [INFO_PREFIX, &id.0].concat()
}

fn send(to: PublicIdentity, payload: DmPayload) -> InviteOut {
    InviteOut::Send { to, payload }
}

fn over(to: PublicIdentity, id: RoomInviteId) -> [InviteOut; 2] {
    [
        send(to, DmPayload::RoomInviteOver { id }),
        InviteOut::Over(id),
    ]
}

fn older(at: Timestamp, now: Timestamp, ttl: Duration) -> bool {
    let ttl = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
    now.0.saturating_sub(at.0) >= ttl
}

/// Who added `me` into `room`, as its state says.
fn added_by(room: &Room, me: &PublicIdentity) -> Option<PublicIdentity> {
    room.group
        .state()
        .members
        .iter()
        .find(|m| m.who == *me)
        .and_then(|m| m.invited_by)
}

/// The pieces of an encoded join info.
fn pieces(id: RoomInviteId, info: &[u8]) -> Vec<DmPayload> {
    let chunks: Vec<_> = info.chunks(MAX_WELCOME_PIECE_BYTES).collect();
    let total = u16::try_from(chunks.len()).unwrap_or(u16::MAX);
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, bytes)| DmPayload::RoomWelcome {
            id,
            index: u16::try_from(index).unwrap_or(u16::MAX),
            total,
            bytes: bytes.to_vec(),
        })
        .collect()
}

impl Invites {
    /// The invitations saved in the profile.
    pub fn load(store: &EncryptedStore) -> Result<Invites, InviteError> {
        let Some(bytes) = store.get(Table::Rooms, RECORD_KEY)? else {
            return Ok(Invites::default());
        };
        let (&version, body) = bytes.split_first().ok_or(InviteError::Damaged)?;
        let (record, rest) = match version {
            VERSION => postcard::take_from_bytes::<Record>(body),
            VERSION_1 => postcard::take_from_bytes::<RecordV1>(body)
                .map(|(old, rest)| (Record::from(old), rest)),
            _ => return Err(InviteError::Damaged),
        }
        .map_err(|_| InviteError::Damaged)?;
        let bounded = rest.is_empty()
            && record.sent.len() <= MAX_SENT
            && record.received.len() <= MAX_RECEIVED
            && record.done.len() <= MAX_DONE
            && record.grants.len() <= MAX_GRANTS;
        if !bounded {
            return Err(InviteError::Damaged);
        }
        Ok(Invites {
            record,
            assembling: HashMap::new(),
        })
    }

    fn save(&self, txn: &mut StoreTxn<'_>) -> Result<(), InviteError> {
        let size = postcard::experimental::serialized_size(&self.record)
            .map_err(|_| InviteError::Damaged)?;
        // Full capacity at once: the record holds the keys of rooms being
        // joined, and growing would leave unwiped copies behind.
        let mut out = Vec::with_capacity(1 + size);
        out.push(VERSION);
        let bytes = postcard::to_extend(&self.record, out)
            .map(Zeroizing::new)
            .map_err(|_| InviteError::Damaged)?;
        txn.put(Table::Rooms, RECORD_KEY, &bytes)?;
        Ok(())
    }

    fn store(&self, env: &InviteEnv<'_>) -> Result<(), InviteError> {
        env.store.update(|txn| self.save(txn))
    }

    /// Nothing waits on either side. An invitation held aside, in case a
    /// room turns out lost, does not count.
    pub fn is_empty(&self) -> bool {
        self.record.sent.is_empty()
            && self
                .record
                .received
                .iter()
                .all(|r| matches!(r.step, ReceivedStep::Held))
    }

    /// The invitations to show to the person, at a start.
    pub fn waiting(&self) -> Vec<(RoomInviteId, PublicIdentity, RoomName, u16)> {
        self.record
            .received
            .iter()
            .filter(|r| matches!(r.step, ReceivedStep::Asked))
            .map(|r| (r.id, r.from, r.name.clone(), r.members))
            .collect()
    }

    /// The rooms being joined, with their keys: their services must run, so
    /// that the members reach the newcomer once it is in.
    pub fn joining(&self) -> Vec<(RoomId, RoomKeys)> {
        self.record
            .received
            .iter()
            .filter_map(|r| match &r.step {
                ReceivedStep::Accepted { secrets, .. } => Some((r.room, secrets.keys())),
                _ => None,
            })
            .collect()
    }

    // The side that invites.

    /// Invites the contact `to` into `room`, where `me` is owner or
    /// moderator. `by_phrase`: right after a room phrase with `to`.
    pub fn invite(
        &mut self,
        env: &InviteEnv<'_>,
        room: &Room,
        to: PublicIdentity,
        by_phrase: bool,
    ) -> Result<Vec<InviteOut>, InviteError> {
        may_invite(room, &env.me.public(), Some(&to))?;
        if let Some(sent) = self
            .record
            .sent
            .iter()
            .find(|s| s.room == room.id && s.to == to && matches!(s.step, SentStep::Asked))
        {
            return Ok(vec![send(to, invitation(sent))]);
        }
        let pending = self.record.sent.iter().filter(|s| s.to == to).count();
        if pending >= MAX_PENDING_PER_CONTACT || self.record.sent.len() >= MAX_SENT {
            return Err(InviteError::TooMany);
        }
        let state = room.group.state();
        let sent = Sent {
            id: RoomInviteId(*random::<16>()),
            room: room.id,
            name: state.name.clone(),
            members: u16::try_from(state.members.len()).unwrap_or(u16::MAX),
            to,
            by_phrase,
            at: env.now,
            step: SentStep::Asked,
        };
        let payload = invitation(&sent);
        self.record.sent.push(sent);
        self.store(env)?;
        Ok(vec![send(to, payload)])
    }

    /// The room took the Add of `who`: nothing to try again.
    pub fn adding(
        &mut self,
        env: &InviteEnv<'_>,
        room: RoomId,
        who: PublicIdentity,
    ) -> Result<(), InviteError> {
        let Some(sent) =
            self.record.sent.iter_mut().find(|s| {
                s.room == room && s.to == who && matches!(s.step, SentStep::ToAdd { .. })
            })
        else {
            return Ok(());
        };
        sent.step = SentStep::Adding;
        self.store(env)
    }

    /// The room refused the Add of `who` with `error`: tried again later if
    /// it may pass then, otherwise over.
    pub fn add_failed(
        &mut self,
        env: &InviteEnv<'_>,
        room: RoomId,
        who: PublicIdentity,
        error: &RoomError,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(at) = self.record.sent.iter().position(|s| {
            s.room == room && s.to == who && matches!(s.step, SentStep::ToAdd { .. })
        }) else {
            return Ok(Vec::new());
        };
        let later = matches!(
            error,
            RoomError::TooFast
                | RoomError::Broken
                | RoomError::Store(_)
                | RoomError::Mls(
                    MlsError::PendingCommit
                        | MlsError::Store(_)
                        | MlsError::Internal
                        | MlsError::Broken
                )
        );
        if later {
            return Ok(Vec::new());
        }
        let sent = self.record.sent.remove(at);
        self.store(env)?;
        Ok(over(sent.to, sent.id).into())
    }

    /// The Add of `who` into `room` is merged: its join info goes to it.
    pub fn joined(
        &mut self,
        env: &InviteEnv<'_>,
        room: RoomId,
        who: PublicIdentity,
        info: &JoinInfo,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(sent) = self.record.sent.iter_mut().find(|s| {
            s.room == room
                && s.to == who
                && matches!(s.step, SentStep::ToAdd { .. } | SentStep::Adding)
        }) else {
            return Ok(Vec::new());
        };
        sent.step = SentStep::Welcoming;
        let id = sent.id;
        let bytes = info.encode();
        env.store.update(|txn| {
            txn.put(Table::Rooms, &info_key(&id), &bytes)?;
            self.save(txn)
        })?;
        Ok(pieces(id, &bytes)
            .into_iter()
            .map(|p| send(who, p))
            .collect())
    }

    /// After a change of branch: `who`, added by this member on the branch
    /// left, is invited again. Its client accepts without asking.
    pub fn add_lost(
        &mut self,
        env: &InviteEnv<'_>,
        room: &Room,
        who: PublicIdentity,
        by_phrase: bool,
    ) -> Result<Vec<InviteOut>, InviteError> {
        match self.invite(env, room, who, by_phrase) {
            Err(InviteError::Refused(_) | InviteError::NotInRoom | InviteError::TooMany) => {
                Ok(Vec::new())
            }
            other => other,
        }
    }

    // The side invited.

    /// The person's answer to an invitation shown.
    pub fn answer(
        &mut self,
        env: &InviteEnv<'_>,
        id: RoomInviteId,
        accept: bool,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let at = self
            .record
            .received
            .iter()
            .position(|r| r.id == id && matches!(r.step, ReceivedStep::Asked))
            .ok_or(InviteError::Unknown)?;
        if accept {
            return self.accept(env, at);
        }
        let received = self.record.received.remove(at);
        self.finish(&received, Done::Declined, env.now);
        self.store(env)?;
        let payload = DmPayload::RoomAnswer {
            id,
            key_package: None,
        };
        Ok(vec![send(received.from, payload)])
    }

    /// The exchange of a phrase with `issuer` ended with both confirmations;
    /// `room`, the room it named.
    pub fn phrase_done(
        &mut self,
        env: &InviteEnv<'_>,
        issuer: PublicIdentity,
        room: Option<PhraseRoom>,
    ) -> Result<(), InviteError> {
        self.record.grants.retain(|g| g.issuer != issuer);
        if let Some(PhraseRoom { id, name }) = room {
            if self.record.grants.len() >= MAX_GRANTS {
                self.record.grants.remove(0);
            }
            self.record.grants.push(Grant {
                issuer,
                room: id,
                name,
                at: env.now,
            });
        }
        self.store(env)
    }

    /// The hub of `room` found it lost with a branch: an invitation held from
    /// whoever had added this member is taken.
    pub fn room_lost(
        &mut self,
        env: &InviteEnv<'_>,
        room: &Room,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(adder) = added_by(room, &env.me.public()) else {
            return Ok(Vec::new());
        };
        let Some(at) = self.record.received.iter().position(|r| {
            r.room == room.id && r.from == adder && matches!(r.step, ReceivedStep::Held)
        }) else {
            return Ok(Vec::new());
        };
        self.accept(env, at)
    }

    /// The room of an `Enter` is saved and open.
    pub fn entered(
        &mut self,
        env: &InviteEnv<'_>,
        id: RoomInviteId,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(at) = self.record.received.iter().position(|r| r.id == id) else {
            return Ok(Vec::new());
        };
        let received = self.record.received.remove(at);
        self.assembling.remove(&id);
        self.finish(&received, Done::Entered, env.now);
        env.store.update(|txn| {
            if let ReceivedStep::Accepted { join, .. } = &received.step {
                txn.delete(Table::MlsState, join)?;
            }
            self.save(txn)
        })?;
        // `Over` too: the window drops its "Joining" line.
        Ok(vec![
            send(received.from, DmPayload::RoomEntered { id }),
            InviteOut::Over(id),
        ])
    }

    fn finish(&mut self, received: &Received, done: Done, now: Timestamp) {
        if self.record.done.len() >= MAX_DONE {
            self.record.done.remove(0);
        }
        self.record.done.push(Finished {
            id: received.id,
            from: received.from,
            done,
            at: now,
        });
    }

    /// Creates the keys of the room and a KeyPackage carrying them, saved
    /// before the answer leaves.
    fn accept(&mut self, env: &InviteEnv<'_>, at: usize) -> Result<Vec<InviteOut>, InviteError> {
        let keys = RoomKeys::generate();
        let room = self.record.received[at].room;
        let (pending, key_package) =
            RoomGroup::start_join(env.me, keys.card(env.nick.clone()), room)?;
        let received = &mut self.record.received[at];
        received.step = ReceivedStep::Accepted {
            join: pending.key(),
            key_package: key_package.clone(),
            secrets: Secrets::of(&keys),
        };
        let (id, from) = (received.id, received.from);
        env.store.update(|txn| {
            pending.save(txn)?;
            self.save(txn)
        })?;
        let payload = DmPayload::RoomAnswer {
            id,
            key_package: Some(key_package),
        };
        Ok(vec![send(from, payload)])
    }

    // Both.

    /// A payload of a room invitation from the contact `from`. `rooms`: those
    /// of the profile, for the rights and to know where this member is.
    pub fn on_payload(
        &mut self,
        env: &InviteEnv<'_>,
        rooms: &[&Room],
        from: PublicIdentity,
        payload: DmPayload,
    ) -> Result<Vec<InviteOut>, InviteError> {
        match payload {
            DmPayload::RoomInvite {
                id,
                room,
                name,
                members,
                by_phrase,
            } => {
                let invite = Received {
                    id,
                    room,
                    from,
                    name,
                    members,
                    at: env.now,
                    step: ReceivedStep::Asked,
                };
                self.on_invite(env, rooms, invite, by_phrase)
            }
            DmPayload::RoomAnswer { id, key_package } => {
                self.on_answer(env, rooms, from, id, key_package)
            }
            DmPayload::RoomWelcome {
                id,
                index,
                total,
                bytes,
            } => self.on_piece(env, rooms, from, id, (index, total), bytes),
            DmPayload::RoomEntered { id } => {
                let Some(at) = self
                    .record
                    .sent
                    .iter()
                    .position(|s| s.id == id && s.to == from)
                else {
                    return Ok(Vec::new());
                };
                self.record.sent.remove(at);
                env.store.update(|txn| {
                    txn.delete(Table::Rooms, &info_key(&id))?;
                    self.save(txn)
                })?;
                Ok(Vec::new())
            }
            DmPayload::RoomInviteOver { id } => self.on_over(env, from, id),
            _ => Ok(Vec::new()),
        }
    }

    fn on_invite(
        &mut self,
        env: &InviteEnv<'_>,
        rooms: &[&Room],
        invite: Received,
        by_phrase: bool,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let (id, from) = (invite.id, invite.from);
        if let Some(done) = self
            .record
            .done
            .iter()
            .find(|d| d.id == id && d.from == from)
        {
            return Ok(match done.done {
                Done::Declined => vec![send(
                    from,
                    DmPayload::RoomAnswer {
                        id,
                        key_package: None,
                    },
                )],
                Done::Entered => Vec::new(),
            });
        }
        if let Some(known) = self.record.received.iter().find(|r| r.id == id) {
            return Ok(match &known.step {
                ReceivedStep::Accepted { key_package, .. } if known.from == from => {
                    let key_package = Some(key_package.clone());
                    vec![send(from, DmPayload::RoomAnswer { id, key_package })]
                }
                _ => Vec::new(),
            });
        }
        let from_contact = self
            .record
            .received
            .iter()
            .filter(|r| r.from == from)
            .count();
        if from_contact >= MAX_PENDING_PER_CONTACT || self.record.received.len() >= MAX_RECEIVED {
            return Ok(Vec::new());
        }
        let me = env.me.public();
        let held = rooms.iter().find(|r| r.id == invite.room);
        let lost_by = held
            .filter(|r| r.status == RoomStatus::Lost)
            .and_then(|r| added_by(r, &me));
        match held {
            // In the room: kept aside if it may turn out lost, else ignored.
            Some(room) if matches!(room.status, RoomStatus::Active | RoomStatus::Leaving) => {
                let again = added_by(room, &me) == Some(from)
                    && !self
                        .record
                        .received
                        .iter()
                        .any(|r| r.room == invite.room && matches!(r.step, ReceivedStep::Held));
                if again {
                    self.record.received.push(Received {
                        step: ReceivedStep::Held,
                        ..invite
                    });
                    self.store(env)?;
                }
                return Ok(Vec::new());
            }
            Some(_) if lost_by == Some(from) => {
                self.record.received.push(invite);
                let at = self.record.received.len() - 1;
                return self.accept(env, at);
            }
            _ => {}
        }
        let grant = by_phrase
            .then(|| {
                self.record
                    .grants
                    .iter()
                    .position(|g| g.issuer == from && !older(g.at, env.now, PHRASE_GRACE))
            })
            .flatten();
        if let Some(grant) = grant {
            let grant = self.record.grants.remove(grant);
            if grant.room != invite.room || grant.name != invite.name {
                // Not the room both people saw: declined, never shown.
                self.finish(&invite, Done::Declined, env.now);
                self.store(env)?;
                let payload = DmPayload::RoomAnswer {
                    id,
                    key_package: None,
                };
                return Ok(vec![send(from, payload)]);
            }
            self.record.received.push(invite);
            let at = self.record.received.len() - 1;
            return self.accept(env, at);
        }
        let shown = InviteOut::Invited {
            id,
            from,
            name: invite.name.clone(),
            members: invite.members,
        };
        self.record.received.push(invite);
        self.store(env)?;
        Ok(vec![shown])
    }

    fn on_answer(
        &mut self,
        env: &InviteEnv<'_>,
        rooms: &[&Room],
        from: PublicIdentity,
        id: RoomInviteId,
        key_package: Option<Vec<u8>>,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(at) = self
            .record
            .sent
            .iter()
            .position(|s| s.id == id && s.to == from && matches!(s.step, SentStep::Asked))
        else {
            return Ok(Vec::new());
        };
        let Some(key_package) = key_package else {
            self.record.sent.remove(at);
            self.store(env)?;
            return Ok(vec![InviteOut::Over(id)]);
        };
        let room = rooms.iter().find(|r| r.id == self.record.sent[at].room);
        let owner = key_package_owner(&key_package);
        let allowed = room.is_some_and(|r| may_invite(r, &env.me.public(), Some(&from)).is_ok());
        if !matches!(owner, Ok(owner) if owner == from) || !allowed {
            let sent = self.record.sent.remove(at);
            self.store(env)?;
            return Ok(over(sent.to, sent.id).into());
        }
        let sent = &mut self.record.sent[at];
        sent.step = SentStep::ToAdd {
            key_package: key_package.clone(),
            tried: env.now,
        };
        let add = InviteOut::Add {
            room: sent.room,
            who: from,
            op: RoomOp::Add {
                who: from,
                at: env.now,
                by_phrase: sent.by_phrase,
            },
            key_package,
        };
        self.store(env)?;
        Ok(vec![add])
    }

    fn on_piece(
        &mut self,
        env: &InviteEnv<'_>,
        rooms: &[&Room],
        from: PublicIdentity,
        id: RoomInviteId,
        (index, total): (u16, u16),
        bytes: Vec<u8>,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let Some(at) = self.record.received.iter().position(|r| {
            r.id == id && r.from == from && matches!(r.step, ReceivedStep::Accepted { .. })
        }) else {
            let entered = self
                .record
                .done
                .iter()
                .any(|d| d.id == id && d.from == from && d.done == Done::Entered);
            return Ok(if entered && index == 0 {
                vec![send(from, DmPayload::RoomEntered { id })]
            } else {
                Vec::new()
            });
        };
        if !self.assembling.contains_key(&id) && self.assembling.len() >= MAX_ASSEMBLING {
            return Ok(Vec::new());
        }
        let pieces = self.assembling.entry(id).or_insert_with(|| Pieces {
            total,
            parts: vec![None; usize::from(total)],
        });
        if pieces.total != total {
            *pieces = Pieces {
                total,
                parts: vec![None; usize::from(total)],
            };
        }
        if let Some(part) = pieces.parts.get_mut(usize::from(index)) {
            *part = Some(bytes);
        }
        if pieces.parts.iter().any(Option::is_none) {
            return Ok(Vec::new());
        }
        let Some(pieces) = self.assembling.remove(&id) else {
            return Ok(Vec::new());
        };
        let whole: Vec<u8> = pieces.parts.into_iter().flatten().flatten().collect();
        let room_id = self.record.received[at].room;
        // Saved and open already: only the end was lost.
        if rooms
            .iter()
            .any(|r| r.id == room_id && r.status == RoomStatus::Active && r.group.is_member())
        {
            return self.entered(env, id);
        }
        match self.enter(env, rooms, at, &whole) {
            Ok(room) => Ok(vec![InviteOut::Enter {
                id,
                room: Box::new(room),
            }]),
            Err(e @ (InviteError::Store(_) | InviteError::Mls(MlsError::Store(_)))) => Err(e),
            Err(_) => {
                let received = self.record.received.remove(at);
                env.store.update(|txn| {
                    if let ReceivedStep::Accepted { join, .. } = &received.step {
                        txn.delete(Table::MlsState, join)?;
                    }
                    self.save(txn)
                })?;
                Ok(over(from, id).into())
            }
        }
    }

    /// The room the join info `bytes` brings into, by the inviter's Welcome,
    /// for the room invited into: the one accepted, by its id and the name
    /// shown (asked, or under the phrase's code), with about the members it
    /// said, and going on from where this member left it, if it was in it.
    fn enter(
        &self,
        env: &InviteEnv<'_>,
        rooms: &[&Room],
        at: usize,
        bytes: &[u8],
    ) -> Result<Room, InviteError> {
        let received = &self.record.received[at];
        let ReceivedStep::Accepted { join, secrets, .. } = &received.step else {
            return Err(InviteError::Unknown);
        };
        let info = JoinInfo::decode(bytes).map_err(|_| InviteError::Damaged)?;
        let pending = PendingRoomJoin::load(env.store, join)?.ok_or(InviteError::Unknown)?;
        let group = pending.finish(env.me, &info.welcome, received.from)?;
        if group.room() != received.room || group.state().name != received.name {
            return Err(InviteError::Damaged);
        }
        if !counts_agree(received.members, group.state().members.len()) {
            return Err(InviteError::Mismatch);
        }
        let chain = Chain::from_join(group.room(), info.certs, info.authorities)
            .map_err(RoomError::from)?;
        let held = rooms.iter().find(|r| r.id == received.room);
        let former = env.formers.iter().find(|f| f.id == received.room);
        let goes_on = match (held, former) {
            (Some(room), _) => akiba_mls::branch::continues(&room.chain, &chain),
            (None, Some(former)) => former.continued_by(&chain),
            (None, None) => true,
        };
        if !goes_on {
            return Err(InviteError::Mismatch);
        }
        Ok(Room::new(secrets.keys(), group, chain, env.now)?)
    }

    fn on_over(
        &mut self,
        env: &InviteEnv<'_>,
        from: PublicIdentity,
        id: RoomInviteId,
    ) -> Result<Vec<InviteOut>, InviteError> {
        if let Some(at) = self
            .record
            .sent
            .iter()
            .position(|s| s.id == id && s.to == from)
        {
            self.record.sent.remove(at);
            env.store.update(|txn| {
                txn.delete(Table::Rooms, &info_key(&id))?;
                self.save(txn)
            })?;
            return Ok(vec![InviteOut::Over(id)]);
        }
        let Some(at) = self
            .record
            .received
            .iter()
            .position(|r| r.id == id && r.from == from)
        else {
            return Ok(Vec::new());
        };
        let received = self.record.received.remove(at);
        self.assembling.remove(&id);
        env.store.update(|txn| {
            if let ReceivedStep::Accepted { join, .. } = &received.step {
                txn.delete(Table::MlsState, join)?;
            }
            self.save(txn)
        })?;
        Ok(vec![InviteOut::Over(id)])
    }

    /// The conversation with `to` opened: what this side owes it.
    pub fn resume(
        &self,
        env: &InviteEnv<'_>,
        to: &PublicIdentity,
    ) -> Result<Vec<InviteOut>, InviteError> {
        let mut out = Vec::new();
        for sent in self.record.sent.iter().filter(|s| s.to == *to) {
            match sent.step {
                SentStep::Asked => out.push(send(*to, invitation(sent))),
                SentStep::Welcoming => {
                    if let Some(bytes) = env.store.get(Table::Rooms, &info_key(&sent.id))? {
                        out.extend(pieces(sent.id, &bytes).into_iter().map(|p| send(*to, p)));
                    }
                }
                SentStep::ToAdd { .. } | SentStep::Adding => {}
            }
        }
        for received in self.record.received.iter().filter(|r| r.from == *to) {
            if let ReceivedStep::Accepted { key_package, .. } = &received.step {
                let payload = DmPayload::RoomAnswer {
                    id: received.id,
                    key_package: Some(key_package.clone()),
                };
                out.push(send(*to, payload));
            }
        }
        Ok(out)
    }

    /// About once a second: what expired, and the Adds to try again.
    pub fn on_tick(&mut self, env: &InviteEnv<'_>) -> Result<Vec<InviteOut>, InviteError> {
        let now = env.now;
        let mut out = Vec::new();
        let mut changed = false;
        let (expired, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.record.sent)
            .into_iter()
            .partition(|s| older(s.at, now, INVITE_TTL));
        self.record.sent = kept;
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.record.received)
            .into_iter()
            .partition(|r| older(r.at, now, INVITE_TTL));
        self.record.received = kept;
        let done = self.record.done.len();
        self.record.done.retain(|d| !older(d.at, now, INVITE_TTL));
        let grants = self.record.grants.len();
        self.record
            .grants
            .retain(|g| !older(g.at, now, PHRASE_GRACE));
        changed |= !expired.is_empty()
            || !gone.is_empty()
            || done != self.record.done.len()
            || grants != self.record.grants.len();
        for sent in &expired {
            out.extend(over(sent.to, sent.id));
        }
        for received in &gone {
            self.assembling.remove(&received.id);
            if !matches!(received.step, ReceivedStep::Held) {
                out.extend(over(received.from, received.id));
            }
        }
        for sent in &mut self.record.sent {
            if let SentStep::ToAdd { key_package, tried } = &mut sent.step
                && now.0.saturating_sub(tried.0) >= ADD_RETRY_MS
            {
                *tried = now;
                changed = true;
                out.push(InviteOut::Add {
                    room: sent.room,
                    who: sent.to,
                    op: RoomOp::Add {
                        who: sent.to,
                        at: now,
                        by_phrase: sent.by_phrase,
                    },
                    key_package: key_package.clone(),
                });
            }
        }
        if changed {
            env.store.update(|txn| {
                for sent in &expired {
                    txn.delete(Table::Rooms, &info_key(&sent.id))?;
                }
                for received in &gone {
                    if let ReceivedStep::Accepted { join, .. } = &received.step {
                        txn.delete(Table::MlsState, join)?;
                    }
                }
                self.save(txn)
            })?;
        }
        Ok(out)
    }
}

/// The invitation `sent`, as it was made.
fn invitation(sent: &Sent) -> DmPayload {
    DmPayload::RoomInvite {
        id: sent.id,
        room: sent.room,
        name: sent.name.clone(),
        members: sent.members,
        by_phrase: sent.by_phrase,
    }
}
