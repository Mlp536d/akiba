//! Private room state and its rules: who may change what. No I/O.
//!
//! [`RoomState::apply`] is the only place that says what is permitted. Every member
//! of an epoch holds the same state (task 8 keeps it in the MLS group context), so
//! the same change gives the same answer everywhere.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::identity::{Nick, NickError, PublicIdentity, name_rules};
use crate::listing::ListingId;
use crate::message::{Lifetime, Timestamp};
use crate::wire::{WireError, peek_version};

/// Members of a room, owner included.
pub const MAX_MEMBERS: usize = 100;
pub const MAX_MODERATORS: usize = 32;
pub const MAX_BANS: usize = 128;
/// Former members kept: the most recent.
pub const MAX_FORMER: usize = 256;
/// Members muted at once: only members are, never the owner.
pub const MAX_MUTES: usize = MAX_MEMBERS - 1;
/// Mutes held at once in a public room, where anyone may be muted: past it,
/// those over before a new one begins make room for it.
pub const MAX_PUBLIC_MUTES: usize = 128;
/// How long a mute lasts, from its date (plan 5, decision 10).
pub const MUTE_DURATION: Duration = Duration::from_secs(12 * 3600);
const MUTE_MS: u64 = 12 * 3_600_000;
/// Largest encoded state. A full room takes about half.
pub const MAX_STATE_BYTES: usize = 65_536;

const MAX_ROOM_NAME_CHARS: usize = 32;
const MAX_TOPIC_CHARS: usize = 200;

/// Versions of room states this build reads: they appeared with version 2.
const STATE_VERSIONS: std::ops::RangeInclusive<u16> = 2..=PROTOCOL_VERSION;
/// The first version whose states carry the longest lifetime of the room,
/// "Moderator required" and the mutes.
const VERSION_4: u16 = 4;

/// The end of a mute made at `at`: 12 h later.
pub fn mute_until(at: Timestamp) -> Timestamp {
    Timestamp(at.0.saturating_add(MUTE_MS))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum RoomNameError {
    #[error("room name is empty")]
    Empty,
    #[error("room name is longer than 32 characters")]
    TooLong,
    #[error("forbidden character {0:?} in room name")]
    ForbiddenChar(char),
    #[error("misleading room name")]
    Misleading,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum TopicError {
    #[error("topic is longer than 200 characters")]
    TooLong,
    #[error("control character in topic")]
    ControlChar,
}

/// Name of a room, without its `#`: the rules of [`Nick`], 32 characters at most.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomName(String);

/// Its length only: a room's name is never logged.
impl fmt::Debug for RoomName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoomName({} chars)", self.0.chars().count())
    }
}

impl RoomName {
    /// A typed or received name; one leading `#` is dropped.
    pub fn parse(s: &str) -> Result<RoomName, RoomNameError> {
        let bare = s.strip_prefix('#').unwrap_or(s);
        name_rules(bare, MAX_ROOM_NAME_CHARS)
            .map(RoomName)
            .map_err(|e| match e {
                NickError::Empty => RoomNameError::Empty,
                NickError::TooLong => RoomNameError::TooLong,
                NickError::ForbiddenChar(c) => RoomNameError::ForbiddenChar(c),
                NickError::Misleading => RoomNameError::Misleading,
            })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RoomName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Topic of a room: 200 characters at most, on one line, empty allowed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Topic(String);

/// Its length only: a topic is never logged.
impl fmt::Debug for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Topic({} chars)", self.0.chars().count())
    }
}

impl Topic {
    /// Refuses control characters, and also the characters that turn text
    /// around or break the line: they would let a topic disguise what follows.
    pub fn parse(s: &str) -> Result<Topic, TopicError> {
        if s.chars().count() > MAX_TOPIC_CHARS {
            return Err(TopicError::TooLong);
        }
        if s.chars().any(|c| c.is_control() || is_layout_control(c)) {
            return Err(TopicError::ControlChar);
        }
        Ok(Topic(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Bidirectional controls and line or paragraph separators.
fn is_layout_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub who: PublicIdentity,
    pub joined_at: Timestamp,
    /// Copied from the setting on arrival: a later change does not touch it.
    pub history: bool,
    /// Who added this member; `None` for the creator.
    pub invited_by: Option<PublicIdentity>,
    pub by_phrase: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub who: PublicIdentity,
    /// Nick at the time of the ban, to show the list.
    pub nick: Nick,
}

/// A member whose messages are neither shown nor relayed until `until`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mute {
    pub who: PublicIdentity,
    pub until: Timestamp,
}

impl Mute {
    /// When it was made: 12 h before its end.
    pub fn since(&self) -> Timestamp {
        Timestamp(self.until.0.saturating_sub(MUTE_MS))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomSettings {
    /// "Ephemeral only", since that time. Permanent messages written before stay.
    pub ephemeral_since: Option<Timestamp>,
    /// "History for new members".
    pub history: bool,
    /// The longest an ephemeral message lives here: each member brings a longer
    /// one down to it, for its own expiry (ADR 0016, section 3). From version 4;
    /// a state of an earlier version has [`Lifetime::MAX`].
    pub max_lifetime: Lifetime,
    /// "Moderator required": the room is closed while neither its owner nor a
    /// moderator is online (ADR 0017, section 4). Off by default; from
    /// version 4.
    pub moderator_required: bool,
    /// A listed private room (ADR 0017): the identifier of its listing in the
    /// lobby, unrelated to its group, sealed here with the rest of the state.
    /// Only its owner sets it; from version 4.
    pub listed: Option<ListingId>,
}

impl Default for RoomSettings {
    fn default() -> RoomSettings {
        RoomSettings {
            ephemeral_since: None,
            history: false,
            max_lifetime: Lifetime::MAX,
            moderator_required: false,
            listed: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoomOp {
    Add {
        who: PublicIdentity,
        at: Timestamp,
        by_phrase: bool,
    },
    Kick(PublicIdentity),
    Ban {
        who: PublicIdentity,
        nick: Nick,
    },
    Unban(PublicIdentity),
    Op(PublicIdentity),
    Deop(PublicIdentity),
    Transfer(PublicIdentity),
    /// The owner leaves nobody in charge: only when there is no moderator.
    Abandon,
    Topic(Topic),
    EphemeralOnly(Option<Timestamp>),
    History(bool),
    Leave(PublicIdentity),
    /// From version 4. Last, so that the tags of the others do not move.
    MaxLifetime(Lifetime),
    /// From version 4: "Moderator required", by the owner.
    ModeratorRequired(bool),
    /// From version 4: `who` is muted until `until`, the date of the change
    /// and [`MUTE_DURATION`]. By the owner and the moderators, never against
    /// the owner. The state has no clock: the reader checks the date.
    Mute {
        who: PublicIdentity,
        until: Timestamp,
    },
    /// From version 4: the owner lists the room in the lobby under this
    /// identifier, or withdraws it (`None`): its listing is no longer renewed
    /// and ends with time. Never in a public room.
    Listed(Option<ListingId>),
}

impl RoomOp {
    /// The first version whose states can carry this change. No wildcard: a
    /// new change does not compile until it says.
    fn since_version(&self) -> u16 {
        match self {
            RoomOp::Add { .. }
            | RoomOp::Kick(_)
            | RoomOp::Ban { .. }
            | RoomOp::Unban(_)
            | RoomOp::Op(_)
            | RoomOp::Deop(_)
            | RoomOp::Transfer(_)
            | RoomOp::Abandon
            | RoomOp::Topic(_)
            | RoomOp::EphemeralOnly(_)
            | RoomOp::History(_)
            | RoomOp::Leave(_) => *STATE_VERSIONS.start(),
            RoomOp::MaxLifetime(_)
            | RoomOp::ModeratorRequired(_)
            | RoomOp::Mute { .. }
            | RoomOp::Listed(_) => VERSION_4,
        }
    }
}

/// The last change applied, and who made it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRecord {
    pub author: PublicIdentity,
    pub op: RoomOp,
}

impl RoomOp {
    /// The kind of change only: neither a topic, a nick nor who.
    pub fn kind(&self) -> &'static str {
        match self {
            RoomOp::Add { .. } => "Add",
            RoomOp::Kick(_) => "Kick",
            RoomOp::Ban { .. } => "Ban",
            RoomOp::Unban(_) => "Unban",
            RoomOp::Op(_) => "Op",
            RoomOp::Deop(_) => "Deop",
            RoomOp::Transfer(_) => "Transfer",
            RoomOp::Abandon => "Abandon",
            RoomOp::Topic(_) => "Topic",
            RoomOp::EphemeralOnly(_) => "EphemeralOnly",
            RoomOp::History(_) => "History",
            RoomOp::Leave(_) => "Leave",
            RoomOp::MaxLifetime(_) => "MaxLifetime",
            RoomOp::ModeratorRequired(_) => "ModeratorRequired",
            RoomOp::Mute { .. } => "Mute",
            RoomOp::Listed(_) => "Listed",
        }
    }
}

/// The kind of change only: neither a topic, a nick nor who made it.
impl fmt::Debug for OpRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpRecord {{ op: {}, .. }}", self.op.kind())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Owner,
    Moderator,
    Member,
}

/// Order in which simultaneous changes are kept (design 6.4): smaller first.
/// The owner, then moderators by order of appointment, then members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Rank {
    Owner,
    Moderator(usize),
    Member,
}

/// Who is in charge at an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authority {
    pub owner: Option<PublicIdentity>,
    pub moderators: Vec<PublicIdentity>,
}

impl Authority {
    pub fn rank(&self, who: &PublicIdentity) -> Rank {
        if self.owner.as_ref() == Some(who) {
            return Rank::Owner;
        }
        match self.moderators.iter().position(|m| m == who) {
            Some(i) => Rank::Moderator(i),
            None => Rank::Member,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum OpRefusal {
    #[error("not allowed")]
    NotAllowed,
    #[error("the owner cannot be kicked or banned")]
    OwnerIsProtected,
    #[error("not a member")]
    NotAMember,
    #[error("already a member")]
    AlreadyMember,
    #[error("banned")]
    Banned,
    #[error("the room is full")]
    RoomFull,
    #[error("too many")]
    TooMany,
    #[error("nothing to do")]
    NothingToDo,
    #[error("the owner must hand the room over first")]
    OwnerMustHandOver,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomState {
    pub name: RoomName,
    pub topic: Topic,
    pub owner: Option<PublicIdentity>,
    /// Order of appointment.
    pub moderators: Vec<PublicIdentity>,
    /// Sorted by identity bytes.
    pub members: Vec<MemberEntry>,
    /// Oldest first.
    pub former: Vec<PublicIdentity>,
    /// Sorted by identity bytes.
    pub bans: Vec<Ban>,
    /// Sorted by identity bytes; members only, never the owner. From version 4.
    pub mutes: Vec<Mute>,
    pub settings: RoomSettings,
    pub rev: u64,
    pub last: Option<OpRecord>,
}

/// Sizes only: neither the name, the topic, the members nor the nicks of the bans.
impl fmt::Debug for RoomState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RoomState {{ members: {}, moderators: {}, bans: {}, .. }}",
            self.members.len(),
            self.moderators.len(),
            self.bans.len()
        )
    }
}

impl RoomState {
    pub fn create(name: RoomName, owner: PublicIdentity, at: Timestamp) -> RoomState {
        let settings = RoomSettings::default();
        RoomState {
            name,
            topic: Topic::default(),
            owner: Some(owner),
            moderators: Vec::new(),
            members: vec![MemberEntry {
                who: owner,
                joined_at: at,
                history: settings.history,
                invited_by: None,
                by_phrase: false,
            }],
            former: Vec::new(),
            bans: Vec::new(),
            mutes: Vec::new(),
            settings,
            rev: 0,
            last: None,
        }
    }

    pub fn role(&self, who: &PublicIdentity) -> Option<Role> {
        if !self.is_member(who) {
            return None;
        }
        Some(match self.authority().rank(who) {
            Rank::Owner => Role::Owner,
            Rank::Moderator(_) => Role::Moderator,
            Rank::Member => Role::Member,
        })
    }

    pub fn authority(&self) -> Authority {
        Authority {
            owner: self.owner,
            moderators: self.moderators.clone(),
        }
    }

    /// Who becomes owner if the owner leaves: the moderator appointed first.
    pub fn successor(&self) -> Option<PublicIdentity> {
        self.moderators.first().copied()
    }

    fn member_index(&self, who: &PublicIdentity) -> Result<usize, usize> {
        let key = who.to_bytes();
        self.members
            .binary_search_by(|m| m.who.to_bytes().cmp(&key))
    }

    fn is_member(&self, who: &PublicIdentity) -> bool {
        self.member_index(who).is_ok()
    }

    fn ban_index(&self, who: &PublicIdentity) -> Result<usize, usize> {
        let key = who.to_bytes();
        self.bans.binary_search_by(|b| b.who.to_bytes().cmp(&key))
    }

    fn mute_index(&self, who: &PublicIdentity) -> Result<usize, usize> {
        let key = who.to_bytes();
        self.mutes.binary_search_by(|m| m.who.to_bytes().cmp(&key))
    }

    /// The end of the last mute of `who`, over or not: whether it holds now is
    /// for the reader's clock.
    pub fn mute_of(&self, who: &PublicIdentity) -> Option<Timestamp> {
        self.mute_index(who).ok().map(|i| self.mutes[i].until)
    }

    /// Whether the mute of `who` already held stays over one until `until`.
    /// Made longer only: never shortened, never lifted early. Except a mute
    /// that begins only after this one is over: dated ahead by a wrong clock,
    /// believed by nobody yet, it gives way, or it would keep every honest
    /// mute of this member out.
    fn keeps_mute(&self, who: &PublicIdentity, until: Timestamp) -> bool {
        self.mute_of(who).is_some_and(|end| {
            let kept = Mute {
                who: *who,
                until: end,
            };
            end >= until && kept.since() <= until
        })
    }

    /// The state after `op` by `author`, or why it is refused. `self` is unchanged.
    pub fn apply(&self, author: PublicIdentity, op: &RoomOp) -> Result<RoomState, OpRefusal> {
        let role = self.role(&author).ok_or(OpRefusal::NotAllowed)?;
        let staff = matches!(role, Role::Owner | Role::Moderator);
        let owner = role == Role::Owner;
        let needed = match op {
            RoomOp::Add { .. }
            | RoomOp::Kick(_)
            | RoomOp::Ban { .. }
            | RoomOp::Unban(_)
            | RoomOp::Topic(_)
            | RoomOp::Mute { .. } => staff,
            RoomOp::Op(_)
            | RoomOp::Deop(_)
            | RoomOp::Transfer(_)
            | RoomOp::Abandon
            | RoomOp::EphemeralOnly(_)
            | RoomOp::History(_)
            | RoomOp::MaxLifetime(_)
            | RoomOp::ModeratorRequired(_)
            | RoomOp::Listed(_) => owner,
            RoomOp::Leave(who) => *who == author,
        };
        if !needed {
            return Err(OpRefusal::NotAllowed);
        }

        let mut next = self.clone();
        match op {
            RoomOp::Add { who, at, by_phrase } => {
                if self.ban_index(who).is_ok() {
                    return Err(OpRefusal::Banned);
                }
                let Err(slot) = self.member_index(who) else {
                    return Err(OpRefusal::AlreadyMember);
                };
                if self.members.len() >= MAX_MEMBERS {
                    return Err(OpRefusal::RoomFull);
                }
                next.members.insert(
                    slot,
                    MemberEntry {
                        who: *who,
                        joined_at: *at,
                        history: self.settings.history,
                        invited_by: Some(author),
                        by_phrase: *by_phrase,
                    },
                );
                next.former.retain(|f| f != who);
            }
            RoomOp::Kick(who) => {
                if self.owner.as_ref() == Some(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                next.remove_member(who)?;
            }
            RoomOp::Ban { who, nick } => {
                if self.owner.as_ref() == Some(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                let Err(slot) = self.ban_index(who) else {
                    return Err(OpRefusal::NothingToDo);
                };
                if self.bans.len() >= MAX_BANS {
                    return Err(OpRefusal::TooMany);
                }
                if self.is_member(who) {
                    next.remove_member(who)?;
                }
                next.bans.insert(
                    slot,
                    Ban {
                        who: *who,
                        nick: nick.clone(),
                    },
                );
            }
            RoomOp::Unban(who) => {
                let Ok(i) = self.ban_index(who) else {
                    return Err(OpRefusal::NothingToDo);
                };
                next.bans.remove(i);
            }
            RoomOp::Op(who) => {
                if !self.is_member(who) {
                    return Err(OpRefusal::NotAMember);
                }
                if self.owner.as_ref() == Some(who) || self.moderators.contains(who) {
                    return Err(OpRefusal::NothingToDo);
                }
                if self.moderators.len() >= MAX_MODERATORS {
                    return Err(OpRefusal::TooMany);
                }
                next.moderators.push(*who);
            }
            RoomOp::Deop(who) => {
                if !self.moderators.contains(who) {
                    return Err(OpRefusal::NothingToDo);
                }
                next.moderators.retain(|m| m != who);
            }
            RoomOp::Transfer(who) => {
                if !self.is_member(who) {
                    return Err(OpRefusal::NotAMember);
                }
                if *who == author {
                    return Err(OpRefusal::NothingToDo);
                }
                next.moderators.retain(|m| m != who);
                if next.moderators.len() >= MAX_MODERATORS {
                    return Err(OpRefusal::TooMany);
                }
                next.moderators.push(author);
                next.owner = Some(*who);
                next.mutes.retain(|m| m.who != *who);
            }
            RoomOp::Abandon => {
                if self.successor().is_some() {
                    return Err(OpRefusal::OwnerMustHandOver);
                }
                next.owner = None;
            }
            RoomOp::Topic(topic) => {
                if *topic == self.topic {
                    return Err(OpRefusal::NothingToDo);
                }
                next.topic = topic.clone();
            }
            RoomOp::EphemeralOnly(since) => {
                if since.is_some() == self.settings.ephemeral_since.is_some() {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.ephemeral_since = *since;
            }
            RoomOp::History(on) => {
                if *on == self.settings.history {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.history = *on;
            }
            RoomOp::MaxLifetime(max) => {
                if *max == self.settings.max_lifetime {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.max_lifetime = *max;
            }
            RoomOp::ModeratorRequired(on) => {
                if *on == self.settings.moderator_required {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.moderator_required = *on;
            }
            RoomOp::Listed(listed) => {
                if *listed == self.settings.listed {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.listed = *listed;
            }
            RoomOp::Mute { who, until } => {
                if self.owner.as_ref() == Some(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                if !self.is_member(who) {
                    return Err(OpRefusal::NotAMember);
                }
                // Nobody mutes themselves, nor dates a mute before the epoch.
                if *who == author || until.0 < MUTE_MS {
                    return Err(OpRefusal::NotAllowed);
                }
                let entry = Mute {
                    who: *who,
                    until: *until,
                };
                if self.keeps_mute(who, *until) {
                    return Err(OpRefusal::NothingToDo);
                }
                // No other mute goes by the date of this one: a date is only
                // what its author says. The list stays bounded by the members,
                // a mute leaving with its member.
                match next.mute_index(who) {
                    Ok(i) => next.mutes[i] = entry,
                    Err(slot) => {
                        if next.mutes.len() >= MAX_MUTES {
                            return Err(OpRefusal::TooMany);
                        }
                        next.mutes.insert(slot, entry);
                    }
                }
            }
            RoomOp::Leave(who) => {
                if role == Role::Owner {
                    return Err(OpRefusal::OwnerMustHandOver);
                }
                next.remove_member(who)?;
            }
        }
        next.rev = self.rev.checked_add(1).ok_or(OpRefusal::TooMany)?;
        next.last = Some(OpRecord {
            author,
            op: op.clone(),
        });
        Ok(next)
    }

    /// The state of a public room at its start: its name and its owner, and
    /// nobody else. A public room has no member list: `members` stays empty,
    /// the bans, mutes and roles live here as in any room (plan 5, decision
    /// 17).
    pub fn public(name: RoomName, owner: PublicIdentity) -> RoomState {
        RoomState {
            name,
            topic: Topic::default(),
            owner: Some(owner),
            moderators: Vec::new(),
            members: Vec::new(),
            former: Vec::new(),
            bans: Vec::new(),
            mutes: Vec::new(),
            settings: RoomSettings::default(),
            rev: 0,
            last: None,
        }
    }

    /// The rules of a public room: those of [`RoomState::apply`], without a
    /// member list. Only the owner and the moderators change anything; nobody
    /// is added and nobody leaves (`Add` and `Leave` are refused). `Op`, `Ban`
    /// and `Mute` may name anyone; a banned moderator loses the role, and
    /// nobody banned is appointed or muted. `Kick` only records that `who` is
    /// put out of the session. The owner is never kicked, banned nor muted,
    /// and only the owner kicks, bans, mutes or deops a moderator: every loss
    /// of a role is signed by the owner, whose operation then makes its
    /// branch win (ADR 0014, point 7).
    pub fn apply_public(
        &self,
        author: PublicIdentity,
        op: &RoomOp,
    ) -> Result<RoomState, OpRefusal> {
        let rank = self.authority().rank(&author);
        let staff = rank != Rank::Member;
        let owner = rank == Rank::Owner;
        let needed = match op {
            RoomOp::Add { .. } | RoomOp::Leave(_) | RoomOp::Listed(_) => false,
            RoomOp::Kick(_)
            | RoomOp::Ban { .. }
            | RoomOp::Unban(_)
            | RoomOp::Topic(_)
            | RoomOp::Mute { .. } => staff,
            RoomOp::Op(_)
            | RoomOp::Deop(_)
            | RoomOp::Transfer(_)
            | RoomOp::Abandon
            | RoomOp::EphemeralOnly(_)
            | RoomOp::History(_)
            | RoomOp::MaxLifetime(_)
            | RoomOp::ModeratorRequired(_) => owner,
        };
        if !needed {
            return Err(OpRefusal::NotAllowed);
        }
        let protected = |who: &PublicIdentity| self.owner.as_ref() == Some(who);
        let banned = |who: &PublicIdentity| self.ban_index(who).is_ok();
        if let RoomOp::Kick(who) | RoomOp::Ban { who, .. } | RoomOp::Mute { who, .. } = op
            && !owner
            && self.moderators.contains(who)
        {
            return Err(OpRefusal::NotAllowed);
        }

        let mut next = self.clone();
        match op {
            RoomOp::Add { .. } | RoomOp::Leave(_) | RoomOp::Listed(_) => {
                return Err(OpRefusal::NotAllowed);
            }
            RoomOp::Kick(who) => {
                if protected(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                if *who == author {
                    return Err(OpRefusal::NothingToDo);
                }
            }
            RoomOp::Ban { who, nick } => {
                if protected(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                let Err(slot) = self.ban_index(who) else {
                    return Err(OpRefusal::NothingToDo);
                };
                if self.bans.len() >= MAX_BANS {
                    return Err(OpRefusal::TooMany);
                }
                next.moderators.retain(|m| m != who);
                next.mutes.retain(|m| m.who != *who);
                next.bans.insert(
                    slot,
                    Ban {
                        who: *who,
                        nick: nick.clone(),
                    },
                );
            }
            RoomOp::Unban(who) => {
                let Ok(i) = self.ban_index(who) else {
                    return Err(OpRefusal::NothingToDo);
                };
                next.bans.remove(i);
            }
            RoomOp::Op(who) => {
                if banned(who) {
                    return Err(OpRefusal::Banned);
                }
                if protected(who) || self.moderators.contains(who) {
                    return Err(OpRefusal::NothingToDo);
                }
                if self.moderators.len() >= MAX_MODERATORS {
                    return Err(OpRefusal::TooMany);
                }
                next.moderators.push(*who);
            }
            RoomOp::Deop(who) => {
                if !self.moderators.contains(who) {
                    return Err(OpRefusal::NothingToDo);
                }
                next.moderators.retain(|m| m != who);
            }
            RoomOp::Transfer(who) => {
                if *who == author {
                    return Err(OpRefusal::NothingToDo);
                }
                if banned(who) {
                    return Err(OpRefusal::Banned);
                }
                next.moderators.retain(|m| m != who);
                if next.moderators.len() >= MAX_MODERATORS {
                    return Err(OpRefusal::TooMany);
                }
                next.moderators.push(author);
                next.owner = Some(*who);
                next.mutes.retain(|m| m.who != *who);
            }
            RoomOp::Abandon => {
                if self.successor().is_some() {
                    return Err(OpRefusal::OwnerMustHandOver);
                }
                next.owner = None;
            }
            RoomOp::Topic(topic) => {
                if *topic == self.topic {
                    return Err(OpRefusal::NothingToDo);
                }
                next.topic = topic.clone();
            }
            RoomOp::EphemeralOnly(since) => {
                if since.is_some() == self.settings.ephemeral_since.is_some() {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.ephemeral_since = *since;
            }
            RoomOp::History(on) => {
                if *on == self.settings.history {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.history = *on;
            }
            RoomOp::MaxLifetime(max) => {
                if *max == self.settings.max_lifetime {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.max_lifetime = *max;
            }
            RoomOp::ModeratorRequired(on) => {
                if *on == self.settings.moderator_required {
                    return Err(OpRefusal::NothingToDo);
                }
                next.settings.moderator_required = *on;
            }
            RoomOp::Mute { who, until } => {
                if protected(who) {
                    return Err(OpRefusal::OwnerIsProtected);
                }
                if banned(who) {
                    return Err(OpRefusal::Banned);
                }
                if *who == author || until.0 < MUTE_MS {
                    return Err(OpRefusal::NotAllowed);
                }
                if self.keeps_mute(who, *until) {
                    return Err(OpRefusal::NothingToDo);
                }
                let entry = Mute {
                    who: *who,
                    until: *until,
                };
                match next.mute_index(who) {
                    Ok(i) => next.mutes[i] = entry,
                    Err(_) => {
                        // Anyone may be muted here: when the list is full,
                        // those over before this one begins make room.
                        if next.mutes.len() >= MAX_PUBLIC_MUTES {
                            let since = entry.since();
                            next.mutes.retain(|m| m.until > since);
                        }
                        if next.mutes.len() >= MAX_PUBLIC_MUTES {
                            return Err(OpRefusal::TooMany);
                        }
                        let Err(slot) = next.mute_index(who) else {
                            return Err(OpRefusal::NothingToDo);
                        };
                        next.mutes.insert(slot, entry);
                    }
                }
            }
        }
        next.rev = self.rev.checked_add(1).ok_or(OpRefusal::TooMany)?;
        next.last = Some(OpRecord {
            author,
            op: op.clone(),
        });
        Ok(next)
    }

    /// Whether this is a state [`RoomState::apply_public`] keeps from
    /// [`RoomState::public`]: no member, sorted and bounded lists, nobody
    /// banned in charge or muted, the owner neither a moderator nor muted.
    pub fn is_valid_public(&self) -> bool {
        let strictly_sorted = |keys: Vec<[u8; 32]>| keys.windows(2).all(|w| w[0] < w[1]);
        let banned = |who: &PublicIdentity| self.ban_index(who).is_ok();
        let bounds = self.moderators.len() <= MAX_MODERATORS
            && self.bans.len() <= MAX_BANS
            && self.mutes.len() <= MAX_PUBLIC_MUTES;
        let sorted = strictly_sorted(self.bans.iter().map(|b| b.who.to_bytes()).collect())
            && strictly_sorted(self.mutes.iter().map(|m| m.who.to_bytes()).collect());
        let owner_ok = match &self.owner {
            Some(owner) => {
                !self.moderators.contains(owner) && !banned(owner) && self.mute_of(owner).is_none()
            }
            None => self.moderators.is_empty(),
        };
        let moderators_ok = self
            .moderators
            .iter()
            .enumerate()
            .all(|(i, m)| !banned(m) && !self.moderators[..i].contains(m));
        let mutes_ok = self.mutes.iter().all(|m| !banned(&m.who));
        self.members.is_empty()
            && self.former.is_empty()
            && bounds
            && sorted
            && owner_ok
            && moderators_ok
            && mutes_ok
    }

    /// Strict parse of a public room's state, as [`RoomState::decode`]: of
    /// version 4 at least, when public rooms appeared, and
    /// [`RoomState::is_valid_public`].
    pub fn decode_public(bytes: &[u8]) -> Result<RoomState, WireError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !(VERSION_4..=PROTOCOL_VERSION).contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let ((_, state), rest) = postcard::take_from_bytes::<(u16, RoomState)>(bytes)
            .map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        if !state.is_valid_public() {
            return Err(WireError::Malformed);
        }
        Ok(state)
    }

    /// Takes `who` out of the members and of the moderators, into the former
    /// members (the oldest are forgotten past [`MAX_FORMER`]).
    fn remove_member(&mut self, who: &PublicIdentity) -> Result<(), OpRefusal> {
        let i = self.member_index(who).map_err(|_| OpRefusal::NotAMember)?;
        self.members.remove(i);
        self.moderators.retain(|m| m != who);
        self.mutes.retain(|m| m.who != *who);
        self.former.retain(|f| f != who);
        self.former.push(*who);
        if self.former.len() > MAX_FORMER {
            let extra = self.former.len() - MAX_FORMER;
            self.former.drain(..extra);
        }
        Ok(())
    }

    /// Version, then the state. Does not check the state: see [`RoomState::decode`].
    pub fn encode(&self) -> Vec<u8> {
        self.encode_in(PROTOCOL_VERSION)
    }

    /// The state as `version` encodes it: what a cert of that version hashes.
    /// Versions 2 and 3 keep the layout plan 4 wrote, without the longest
    /// lifetime: see [`RoomState::fits`].
    pub(crate) fn encode_in(&self, version: u16) -> Vec<u8> {
        let encoded = if version < VERSION_4 {
            postcard::to_allocvec(&(version, LegacyStateRef::of(self)))
        } else {
            postcard::to_allocvec(&(version, self))
        };
        encoded.expect("room state encoding cannot fail")
    }

    /// Whether `version` can carry this state: before version 4, neither a
    /// longest lifetime other than [`Lifetime::MAX`], "Moderator required", a
    /// mute, nor a change it lacks.
    pub(crate) fn fits(&self, version: u16) -> bool {
        let last_fits = self
            .last
            .as_ref()
            .is_none_or(|last| last.op.since_version() <= version);
        let settings_fit = version >= VERSION_4
            || (self.settings.max_lifetime == Lifetime::MAX
                && !self.settings.moderator_required
                && self.settings.listed.is_none()
                && self.mutes.is_empty());
        last_fits && settings_fit
    }

    /// Strict parse: bounded size, known version read first, no trailing bytes,
    /// then the rules every state of [`RoomState::apply`] keeps (sorted and unique
    /// lists, bounds, owner and moderators among the members, nobody banned inside).
    pub fn decode(bytes: &[u8]) -> Result<RoomState, WireError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !STATE_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (state, rest) = if version < VERSION_4 {
            let ((_, old), rest) = postcard::take_from_bytes::<(u16, LegacyState)>(bytes)
                .map_err(|_| WireError::Malformed)?;
            (RoomState::from(old), rest)
        } else {
            let ((_, state), rest) = postcard::take_from_bytes::<(u16, RoomState)>(bytes)
                .map_err(|_| WireError::Malformed)?;
            (state, rest)
        };
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        if !state.fits(version) || !state.is_valid() {
            return Err(WireError::Malformed);
        }
        Ok(state)
    }

    pub(crate) fn is_valid(&self) -> bool {
        let sorted_members = self
            .members
            .windows(2)
            .all(|w| w[0].who.to_bytes() < w[1].who.to_bytes());
        let sorted_bans = self
            .bans
            .windows(2)
            .all(|w| w[0].who.to_bytes() < w[1].who.to_bytes());
        let bounds = self.members.len() <= MAX_MEMBERS
            && self.moderators.len() <= MAX_MODERATORS
            && self.bans.len() <= MAX_BANS
            && self.former.len() <= MAX_FORMER;
        let owner_ok = match &self.owner {
            Some(owner) => self.is_member(owner) && !self.moderators.contains(owner),
            // Only `Abandon` clears the owner, and only without moderators.
            None => self.moderators.is_empty(),
        };
        let moderators_ok = self
            .moderators
            .iter()
            .enumerate()
            .all(|(i, m)| self.is_member(m) && !self.moderators[..i].contains(m));
        let former_ok = self
            .former
            .iter()
            .enumerate()
            .all(|(i, f)| !self.is_member(f) && !self.former[..i].contains(f));
        let bans_ok = self.bans.iter().all(|b| !self.is_member(&b.who));
        let mutes_ok = self.mutes.len() <= MAX_MUTES
            && self
                .mutes
                .windows(2)
                .all(|w| w[0].who.to_bytes() < w[1].who.to_bytes())
            && self
                .mutes
                .iter()
                .all(|m| self.is_member(&m.who) && self.owner != Some(m.who));
        sorted_members
            && sorted_bans
            && bounds
            && owner_ok
            && moderators_ok
            && former_ok
            && bans_ok
            && mutes_ok
    }
}

/// The settings as versions 2 and 3 encode them.
#[derive(Serialize, Deserialize)]
struct LegacySettings {
    ephemeral_since: Option<Timestamp>,
    history: bool,
}

/// A state as versions 2 and 3 encode it, read: the fields of [`RoomState`]
/// in order, with [`LegacySettings`].
#[derive(Deserialize)]
struct LegacyState {
    name: RoomName,
    topic: Topic,
    owner: Option<PublicIdentity>,
    moderators: Vec<PublicIdentity>,
    members: Vec<MemberEntry>,
    former: Vec<PublicIdentity>,
    bans: Vec<Ban>,
    settings: LegacySettings,
    rev: u64,
    last: Option<OpRecord>,
}

impl From<LegacyState> for RoomState {
    fn from(old: LegacyState) -> RoomState {
        RoomState {
            name: old.name,
            topic: old.topic,
            owner: old.owner,
            moderators: old.moderators,
            members: old.members,
            former: old.former,
            bans: old.bans,
            mutes: Vec::new(),
            settings: RoomSettings {
                ephemeral_since: old.settings.ephemeral_since,
                history: old.settings.history,
                max_lifetime: Lifetime::MAX,
                moderator_required: false,
                listed: None,
            },
            rev: old.rev,
            last: old.last,
        }
    }
}

/// The same layout, written from a state without a copy.
#[derive(Serialize)]
struct LegacyStateRef<'a> {
    name: &'a RoomName,
    topic: &'a Topic,
    owner: &'a Option<PublicIdentity>,
    moderators: &'a [PublicIdentity],
    members: &'a [MemberEntry],
    former: &'a [PublicIdentity],
    bans: &'a [Ban],
    settings: LegacySettings,
    rev: u64,
    last: &'a Option<OpRecord>,
}

impl<'a> LegacyStateRef<'a> {
    fn of(state: &'a RoomState) -> LegacyStateRef<'a> {
        LegacyStateRef {
            name: &state.name,
            topic: &state.topic,
            owner: &state.owner,
            moderators: &state.moderators,
            members: &state.members,
            former: &state.former,
            bans: &state.bans,
            settings: LegacySettings {
                ephemeral_since: state.settings.ephemeral_since,
                history: state.settings.history,
            },
            rev: state.rev,
            last: &state.last,
        }
    }
}

impl Serialize for RoomName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Same rules as [`RoomName::parse`], without the `#`: a received name is no
/// freer than a typed one, and has one encoding only.
impl<'de> Deserialize<'de> for RoomName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as Deserialize>::deserialize(deserializer)?;
        if text.starts_with('#') {
            return Err(serde::de::Error::custom("room name with its #"));
        }
        match RoomName::parse(&text) {
            Ok(name) if name.0 == text => Ok(name),
            _ => Err(serde::de::Error::custom("bad room name")),
        }
    }
}

impl Serialize for Topic {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Topic {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as Deserialize>::deserialize(deserializer)?;
        Topic::parse(&text).map_err(serde::de::Error::custom)
    }
}
