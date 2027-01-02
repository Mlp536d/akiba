//! What the interface asks of the runtime, and what it is told. No `Debug` here
//! shows a phrase, a code or the text of a message.

use std::fmt;

use akiba_messages::ephemeral::EphemeralError;
use akiba_messages::permanent::PermanentError;
use akiba_mls::MlsError;
use akiba_mls::checks::Refusal;
use akiba_proto::identity::{Fingerprint, Nick, PublicIdentity};
use akiba_proto::listing::ListingId;
use akiba_proto::message::{
    Body, Lifetime, MessageError, MessageKey, MessageMode, RoomId, Timestamp,
};
use akiba_proto::phrase::AbortReason;
use akiba_proto::room::{Ban, OpRecord, OpRefusal, Role, RoomName, RoomOp, RoomSettings, Topic};
use akiba_proto::session::RoomInviteId;
use akiba_store::profile::ProfileError;
use akiba_store::store::StoreError;
use akiba_tor::{
    BootstrapProgress, BridgeConfig, BridgeError, BridgeKind, OnionAddress, Reachability,
    TransportError,
};
use zeroize::Zeroizing;

use crate::contacts::ContactError;
use crate::directory::Entry;
use crate::handshake::InviteId;
use crate::invites::InviteError;
use crate::phrase::{PhraseError, VerificationCode};
use crate::rooms::{RoomError, RoomKind, RoomStatus};
use crate::session::SessionError;

/// A contact phrase as typed or shown. Wiped on drop, hidden in `Debug`.
pub struct PhraseText(Zeroizing<String>);

impl PhraseText {
    pub(crate) fn new(text: Zeroizing<String>) -> PhraseText {
        PhraseText(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for PhraseText {
    fn from(text: String) -> PhraseText {
        PhraseText(Zeroizing::new(text))
    }
}

impl fmt::Debug for PhraseText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhraseText(..)")
    }
}

/// A text pasted as a public address, as it came. Hidden in `Debug`: an
/// address says where someone is.
#[derive(Clone, PartialEq, Eq)]
pub struct PastedAddress(String);

impl PastedAddress {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for PastedAddress {
    fn from(text: String) -> PastedAddress {
        PastedAddress(text)
    }
}

impl From<&str> for PastedAddress {
    fn from(text: &str) -> PastedAddress {
        PastedAddress(text.to_owned())
    }
}

impl fmt::Debug for PastedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PastedAddress(..)")
    }
}

/// One phrase exchange, on either side, for the life of the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId(pub u64);

/// Where a message goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Contact(PublicIdentity),
    Room(RoomId),
}

#[derive(Debug)]
pub enum Command {
    /// Answered by [`Event::PhraseCreated`]. `room`: a room phrase, which also
    /// brings into this room; only its owner and moderators may give one.
    CreatePhrase {
        room: Option<RoomId>,
    },
    /// Also ends the exchange the phrase started, if any.
    CancelPhrase(InviteId),
    /// Replaces a previous attempt that has not reached anyone yet.
    JoinWithPhrase(PhraseText),
    /// Gives up the phrase typed here, up to the end of its exchange.
    CancelJoin,
    ConfirmCode(ExchangeId),
    RejectCode(ExchangeId),
    /// `mode`, its lifetime brought down to the room's longest; refused if a
    /// room takes ephemeral messages only and `mode` is permanent.
    Send {
        to: Target,
        mode: MessageMode,
        body: Body,
    },
    /// The mode chosen in a conversation (the room of a contact's messages, or a
    /// room), kept with the profile until changed. Told back by [`Event::Mode`]
    /// at each start; the interface keeps it meanwhile and sends with it.
    SetMode {
        conversation: RoomId,
        mode: MessageMode,
    },
    /// A new room, with this profile as its owner, alone in it. Public: listed
    /// in the directory at once, its listing signed with its work (plan 5).
    /// Unlisted: a private room. Listed: a private room too, listed in the
    /// directory by its name, its topic and its owner alone: whoever wants in
    /// knocks ([`Command::Knock`]).
    CreateRoom {
        name: RoomName,
        kind: RoomKind,
    },
    /// Enters the public room `name` of the directory; `owner`: the one whose
    /// fingerprint starts so, when several rooms have this name (answered by
    /// [`UserError::AmbiguousRoom`] otherwise).
    Join {
        name: RoomName,
        owner: Option<Fingerprint>,
    },
    /// Enters the public room of this listing of the directory: the one the
    /// interface shows, whatever other rooms bear its name and fingerprint.
    JoinListing(ListingId),
    /// Asks to enter the listed private room `name` of the directory, at its
    /// owner or a moderator online; `owner` as for [`Command::Join`]. Shown
    /// there as an [`Event::Requests`] line; nothing comes back on a refusal.
    Knock {
        name: RoomName,
        owner: Option<Fingerprint>,
    },
    /// [`Command::Knock`] at the room of this listing, as
    /// [`Command::JoinListing`] aims a join.
    KnockListing(ListingId),
    /// Lets in the person `who` of an [`Event::Requests`] line for `room`, as
    /// owner or moderator of it: added as by an invitation, not made a
    /// contact.
    Admit {
        room: RoomId,
        who: PublicIdentity,
    },
    /// Drops the request of `who` for `room`: nothing is sent.
    Deny {
        room: RoomId,
        who: PublicIdentity,
    },
    /// Invites a contact into a room; as owner or moderator only.
    Invite {
        room: RoomId,
        who: PublicIdentity,
    },
    /// The answer to an [`Event::RoomInvited`].
    AnswerInvite {
        id: RoomInviteId,
        accept: bool,
    },
    /// A change of the room: members, roles, topic or settings.
    ChangeRoom {
        room: RoomId,
        op: RoomOp,
    },
    /// Mutes a member of the room for 12 h from now, as the owner or a
    /// moderator: its messages are neither shown nor relayed meanwhile.
    Mute {
        room: RoomId,
        who: PublicIdentity,
    },
    /// Hides everything `who` writes, everywhere, kept in the profile; in a
    /// public room their messages are not relayed either. In a private room
    /// they are relayed still: the room needs every member.
    Ignore(PublicIdentity),
    Unignore(PublicIdentity),
    /// Asks to leave; another member commits it.
    LeaveRoom(RoomId),
    /// Erases a room this profile is no longer in, its messages included.
    ForgetRoom(RoomId),
    /// Also shown to the rooms, at the next renewal of the own keys.
    SetNick(Nick),
    RenameContact(PublicIdentity, Nick),
    /// Also forgets the ephemeral messages kept in memory; `erase`: and erases the
    /// conversation, as [`Command::EraseConversation`].
    RemoveContact {
        id: PublicIdentity,
        erase: bool,
    },
    /// Erases the copy of this computer, waiting messages included. The contact keeps
    /// theirs. Answered by [`Event::Erased`].
    EraseConversation(RoomId),
    /// Deletes one of the own permanent messages, here and then on the contact's side.
    /// Answered by [`Event::Deleted`].
    DeleteMessage {
        room: RoomId,
        key: MessageKey,
    },
    /// The page of permanent messages before the oldest shown. Answered by
    /// [`Event::History`].
    ReadOlder {
        room: RoomId,
    },
    /// From now on and at the next starts; `None` for a direct connection. Answered
    /// by [`Event::Bridges`].
    UseBridges(Option<BridgeConfig>),
    /// Answered by [`Event::LobbyAddress`]: the address of this session's
    /// public service, to give to someone who knows none ("Copy lobby
    /// address").
    CopyLobbyAddress,
    /// An address given by someone, to reach the directory through it ("Paste
    /// address"). One that does not read is told [`UserError::InvalidLobbyAddress`];
    /// one that does not answer, [`Event::LobbyAddressUnreachable`]. Another
    /// one pasted meanwhile replaces it: nothing waits for it.
    PasteLobbyAddress(PastedAddress),
    /// The event channel closes once the profile is closed.
    Quit,
}

// Kept unboxed, like `Event`: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeOutcome {
    /// A new contact, or a known one with new keys.
    Added(ContactView),
    Refused(AbortReason),
    /// The connection was lost, or this side failed: a new phrase is needed.
    /// `known`: the other person was a contact already, whose keys may now differ on
    /// the two sides.
    Interrupted {
        known: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactView {
    pub identity: PublicIdentity,
    pub local_name: Nick,
    /// Of the messages exchanged with this contact.
    pub room: RoomId,
    pub fingerprint: Fingerprint,
    pub online: bool,
}

/// One private room as this member sees it.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomView {
    pub room: RoomId,
    pub name: RoomName,
    pub topic: Topic,
    pub settings: RoomSettings,
    /// What "Listed in the lobby" shows: for the owner, whether this profile
    /// is the one listing the room (not so after `/owner`, until it lists it
    /// again); for the others, what the settings say.
    pub on_lobby: bool,
    pub status: RoomStatus,
    /// `None` once out of the room.
    pub my_role: Option<Role>,
    /// This profile: in `members` while in the room.
    pub me: PublicIdentity,
    /// This member included, sorted by identity.
    pub members: Vec<RoomMember>,
    /// In the order they were named: the first one takes over from an owner
    /// who leaves.
    pub moderators: Vec<PublicIdentity>,
    pub bans: Vec<Ban>,
    /// It takes messages: false while it needs its owner or a moderator online
    /// and none is ([`UserError::RoomClosed`]).
    pub open: bool,
    /// This member is muted here until then, if it is.
    pub muted_until: Option<Timestamp>,
}

/// Sizes only: neither the name, the topic nor a nick.
impl fmt::Debug for RoomView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RoomView {{ status: {:?}, my_role: {:?}, members: {}, moderators: {}, bans: {}, .. }}",
            self.status,
            self.my_role,
            self.members.len(),
            self.moderators.len(),
            self.bans.len()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomMember {
    pub identity: PublicIdentity,
    /// As its card shows it to the room.
    pub nick: Nick,
    pub role: Role,
    /// Linked to this member now; always for this member itself.
    pub online: bool,
    pub joined_at: Timestamp,
    pub invited_by: Option<PublicIdentity>,
    pub by_phrase: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    /// Ours, not acknowledged by the contact yet.
    Pending,
    /// Ours, stored by the contact.
    Delivered,
    /// Ours, not taken by the contact, or not acknowledged before it went offline.
    Refused,
    /// The contact's.
    Received,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageView {
    pub key: MessageKey,
    pub room: RoomId,
    pub author: PublicIdentity,
    pub sent_at: Timestamp,
    pub mode: MessageMode,
    pub body: Body,
    pub state: MessageState,
}

/// A public room this profile is in.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicRoomView {
    pub listing: ListingId,
    /// Where its messages go: [`RoomId::public`] of its listing.
    pub room: RoomId,
    pub name: RoomName,
    pub topic: Topic,
    pub owner: PublicIdentity,
    /// This profile is that owner: it cannot just leave.
    pub owned: bool,
    /// It takes messages: its owner or a moderator is online.
    pub open: bool,
    /// Those present, as their attendances say, this profile included.
    pub present: usize,
    /// The longest an ephemeral message lives in it, as its settings say.
    pub max_lifetime: Lifetime,
    /// Its settings take no permanent message.
    pub ephemeral_only: bool,
}

/// Neither its name nor its owner.
impl fmt::Debug for PublicRoomView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicRoomView")
            .field("open", &self.open)
            .field("present", &self.present)
            .finish()
    }
}

/// A request to enter a listed private room, waiting at its owner or a
/// moderator: one per person, an hour at most.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestView {
    pub room: RoomId,
    pub who: PublicIdentity,
    /// As the knocker gave it: not checked against anything.
    pub nick: Nick,
    pub at: Timestamp,
}

/// Neither who nor the nick.
impl fmt::Debug for RequestView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestView")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// A knock of this profile, waiting: there is no answer to a refusal, so it
/// goes after an hour.
#[derive(Clone, PartialEq, Eq)]
pub struct KnockView {
    pub listing: ListingId,
    pub name: RoomName,
    pub sent_at: Timestamp,
}

/// Not the name of the room.
impl fmt::Debug for KnockView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnockView")
            .field("sent_at", &self.sent_at)
            .finish_non_exhaustive()
    }
}

/// Why a phrase issued here was cancelled without the person asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    /// Too many calls were closed without a hello.
    Contested,
}

impl fmt::Display for CancelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CancelReason::Contested => {
                f.write_str("Someone else is using this passphrase. It was cancelled.")
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Event {
    TorProgress(BootstrapProgress),
    /// The bridges in use, at the start and after every change.
    Bridges(Option<BridgeKind>),
    Reachability(Reachability),
    /// The address of this session's public service, once it is up: drawn for
    /// the session, and the one others find it at ("Copy lobby address").
    PublicAddress(OnionAddress),
    PhraseCreated {
        id: InviteId,
        phrase: PhraseText,
        expires_at: Timestamp,
    },
    /// The phrase can no longer be used; nobody was added by it.
    PhraseCancelled {
        invite: InviteId,
        reason: CancelReason,
    },
    /// Compare the code with the other person, then confirm or reject. Show the
    /// nick and the fingerprint as well.
    ExchangeCode {
        id: ExchangeId,
        code: VerificationCode,
        peer: PublicIdentity,
        nick: Nick,
        /// A room phrase: the room it also brings into, to show as well.
        room: Option<RoomName>,
    },
    /// Possibly without an `ExchangeCode` before it. The phrase is spent.
    ExchangeEnded {
        id: ExchangeId,
        outcome: ExchangeOutcome,
    },
    /// The nickname of the profile: at the start, once the history is sent, then
    /// after every change.
    Nick(Nick),
    /// The whole list, at the start and after every change.
    Contacts(Vec<ContactView>),
    /// The mode chosen in a conversation, at the start: one for each
    /// conversation where one was chosen.
    Mode {
        conversation: RoomId,
        mode: MessageMode,
    },
    ContactOnline {
        id: PublicIdentity,
        online: bool,
    },
    /// A message to show, or to update if its key is already shown: history at
    /// the start, then each new one.
    Message(MessageView),
    Delivered(MessageKey),
    /// The contact did not take this message, or went offline before saying it
    /// had it: it is not sent again.
    Refused(MessageKey),
    /// This room has older permanent messages than the ones shown.
    OlderMessages(RoomId),
    /// Older permanent messages, oldest first, at most 200; `more`: there are older
    /// ones still.
    History {
        room: RoomId,
        messages: Vec<MessageView>,
        more: bool,
    },
    /// Nothing is left of this conversation on this computer.
    Erased(RoomId),
    /// This permanent message is deleted: by its author, here or on the other side.
    Deleted {
        room: RoomId,
        key: MessageKey,
    },
    /// No space left for permanent messages: the contact's here, or (`theirs`) the own
    /// ones on the contact's side. Ephemeral messages still pass.
    StorageFull {
        room: RoomId,
        theirs: bool,
    },
    /// An ephemeral message reached the end of its life.
    Expired(MessageKey),
    /// Every room, at the start and after every change, links included.
    Rooms(Vec<RoomView>),
    /// The rooms of the profile that do not read back, at the start and after
    /// one is forgotten. They are left as they are, without a service.
    RoomsUnreadable(Vec<RoomId>),
    /// A change of a room, to show in it.
    RoomNotice {
        room: RoomId,
        at: Timestamp,
        notice: OpRecord,
    },
    /// Ask the person, then [`Command::AnswerInvite`]. Again at each start
    /// while it is not answered.
    RoomInvited {
        id: RoomInviteId,
        from: PublicIdentity,
        name: RoomName,
        members: u16,
    },
    /// Nothing more comes of this invitation, on either side.
    RoomInviteOver(RoomInviteId),
    /// The directory of listed rooms, at most once a second, whenever what it
    /// shows changed: rooms, whether they are open, who announces them.
    Directory(Vec<Entry>),
    /// The public rooms this profile is in, whenever what it shows changed.
    PublicRooms(Vec<PublicRoomView>),
    /// The answer to [`Command::CopyLobbyAddress`]: this session's public
    /// address, to put in the clipboard. Displayed in full, it is the text
    /// [`Command::PasteLobbyAddress`] takes.
    LobbyAddress(OnionAddress),
    /// Nobody answered at the address pasted last, or not as a session of
    /// Akiba: say [`NO_ONE_ANSWERED`], and let the person paste another.
    LobbyAddressUnreachable,
    /// The session at the address pasted last has all the links it takes:
    /// say [`ADDRESS_BUSY`], and let the person paste another.
    LobbyAddressBusy,
    /// This profile reached its rate in a public room: its next messages
    /// wait. Say [`crate::spam::SLOW_DOWN`].
    SlowDown {
        room: RoomId,
    },
    /// The owner or a moderator muted this profile in a public room, until
    /// then.
    Muted {
        room: RoomId,
        until: Timestamp,
    },
    /// `who`, silenced here for flooding, still writes in a public room this
    /// profile moderates: offer to ban them. Never done without a person.
    SuggestBan {
        room: RoomId,
        who: PublicIdentity,
    },
    /// The requests to enter the listed rooms this profile runs, whenever
    /// they change.
    Requests(Vec<RequestView>),
    /// The knocks of this profile still waiting, whenever they change.
    Knocks(Vec<KnockView>),
    /// Those this profile ignores, at start and whenever it changes.
    Ignored(Vec<PublicIdentity>),
    Error(UserError),
}

/// What to show on [`Event::LobbyAddressUnreachable`].
pub const NO_ONE_ANSWERED: &str = "No one answered at this address";
/// What to show on [`Event::LobbyAddressBusy`].
pub const ADDRESS_BUSY: &str =
    "This address is busy: paste another one, or try again in a few minutes";

/// One case per message shown to the person. Details stay out: they could name
/// an address or a contact.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UserError {
    #[error("wrong password")]
    WrongPassword,
    #[error("the password is too short")]
    PasswordTooShort,
    #[error("Akiba is already open with this profile")]
    ProfileOpen,
    #[error("there is already a profile here")]
    ProfileExists,
    #[error("there is no profile here")]
    ProfileNotFound,
    #[error("this profile is damaged")]
    ProfileDamaged,
    #[error("this profile was made by another version of Akiba")]
    ProfileUnsupported,
    /// The disk is full, a file is locked, memory ran out: nothing is damaged.
    #[error("the profile could not be read or written")]
    Storage,
    #[error(transparent)]
    Phrase(#[from] PhraseError),
    /// Nobody answered with this phrase: used, expired, cancelled, or mistyped.
    #[error("nobody answers with this phrase; check the words")]
    PhraseUnreachable,
    #[error("the contact list is full ({max} contacts)")]
    ContactsFull { max: usize },
    /// The new contact gave an address or a key that belongs to this one.
    #[error("this person uses the address or key of {name}")]
    ContactConflict { name: Nick },
    #[error("Offline: messages can't be delivered")]
    ContactOffline,
    #[error("not one of your contacts")]
    UnknownContact,
    /// Not in this room, or not owner or moderator of it to invite.
    #[error("you cannot invite anyone into this room")]
    NotInRoom,
    /// Only the owner, or the owner and the moderators, may do this.
    #[error("you are not allowed to do this in this room")]
    RoomRight,
    #[error("nobody can remove the owner of a room")]
    OwnerIsProtected,
    #[error("this person is in the room already")]
    AlreadyInRoom,
    #[error("{nick} is banned from this room: unban them first")]
    BannedHere { nick: Nick },
    /// The room, or one of its lists, has no place left.
    #[error("this room is full")]
    RoomFull,
    #[error("there are 20 rooms already")]
    TooManyRooms,
    #[error("this room keeps ephemeral messages only")]
    EphemeralOnly,
    #[error("too many invitations wait for this person already")]
    TooManyInvites,
    #[error("the message is too long")]
    MessageTooLong,
    #[error("too many ephemeral messages are kept already")]
    TooManyMessages,
    /// Only own permanent messages, in a conversation with a contact.
    #[error("only your own permanent messages can be deleted")]
    CannotDelete,
    #[error("too many deletions wait for this contact already")]
    TooManyDeletions,
    #[error("this conversation reached 200 MB: erase it to receive permanent messages again")]
    ConversationFull,
    /// Said once per contact, on both sides: messages are dated too far ahead.
    #[error(
        "the clocks of this computer and of {name} differ by more than 5 minutes: ephemeral messages are lost; check the date and time"
    )]
    ClockDiffers { name: Nick },
    /// Said once per contact and launch; `None` for the other side of a phrase.
    #[error(
        "{} uses an older version of Akiba: both must update",
        .name.as_ref().map_or("the other person".to_owned(), Nick::to_string)
    )]
    OldVersion { name: Option<Nick> },
    #[error("Tor seems blocked on this network")]
    TorBlocked,
    #[error(transparent)]
    Bridge(#[from] BridgeError),
    #[error("the onion service could not start")]
    OnionService,
    #[error("internal error")]
    Internal,
    /// The room needs its owner or a moderator online, and none is: nothing
    /// was sent.
    #[error("Closed: no owner or moderator online")]
    RoomClosed,
    /// The proof of work of the profile is still being computed (about a
    /// minute, once): nothing was sent to a public room meanwhile.
    #[error("Your profile is still being prepared: try again in a minute")]
    ProfileWorkPending,
    /// Several public rooms of the directory have this name: say which, by
    /// the fingerprint of its owner.
    #[error("Several rooms have this name")]
    AmbiguousRoom(Vec<Entry>),
    /// No public room of the directory has this name, or none can be reached.
    #[error("No such room in the lobby")]
    NoSuchRoom,
    /// The owner of a public room hands it over before leaving it.
    #[error("You own this room: hand it over with /owner before leaving it")]
    OwnerCannotLeave,
    /// Leaving now would lose the handover, or the listing that names the new
    /// owner.
    #[error("Nobody has the handover yet: try leaving again in a minute")]
    HandoverPending,
    /// Three knocks at this room, or eight in all, wait already.
    #[error("Your requests to enter wait already: try again later")]
    TooManyKnocks,
    /// Nobody of this identity asks to enter this room.
    #[error("No such request")]
    NoSuchRequest,
    /// As many admissions as can be sent at once wait already for their
    /// commit or their delivery.
    #[error("Too many admissions are on their way: try again in a minute")]
    TooManyAdmissions,
    /// The room's listing is not its owner's any more, after a transfer:
    /// whoever knocked expects the former owner's room, and is not let in.
    #[error(
        "This room is no longer listed by its owner: nobody can be let in until the owner lists it again"
    )]
    NotListedByOwner,
    /// Muted in this room by its owner or a moderator: nothing was sent. The
    /// interface says until when, by its own clock.
    #[error("You are muted in this room")]
    Muted { until: Timestamp },
    /// The member to mute is muted until later than the new mute would last:
    /// a mute is never shortened.
    #[error("Already muted for longer")]
    AlreadyMuted,
    /// A pasted text that is not a public address of Akiba.
    #[error("This is not a lobby address")]
    InvalidLobbyAddress,
    #[error("This is your own lobby address")]
    OwnLobbyAddress,
    /// The same text as the previous one, within a minute: the room would
    /// refuse it.
    #[error("You just sent this")]
    Repeated,
    /// Too many messages wait for the rate of the room already.
    #[error("Slow down: too many messages are waiting")]
    TooManyWaiting,
    #[error("You cannot ignore yourself")]
    CannotIgnoreYourself,
    #[error("You ignore too many people already")]
    IgnoreListFull,
}

impl From<StoreError> for UserError {
    fn from(e: StoreError) -> UserError {
        match e {
            StoreError::NotFound => UserError::ProfileNotFound,
            StoreError::AlreadyExists => UserError::ProfileExists,
            StoreError::AlreadyOpen => UserError::ProfileOpen,
            StoreError::WrongPassword => UserError::WrongPassword,
            StoreError::Corrupted | StoreError::Record(_) => UserError::ProfileDamaged,
            StoreError::UnsupportedFormat(_) => UserError::ProfileUnsupported,
            StoreError::InvalidKdfParams => UserError::Internal,
            StoreError::Io(_) | StoreError::Backend(_) => UserError::Storage,
        }
    }
}

impl From<ProfileError> for UserError {
    fn from(e: ProfileError) -> UserError {
        match e {
            ProfileError::PasswordTooShort => UserError::PasswordTooShort,
            ProfileError::Damaged => UserError::ProfileDamaged,
            ProfileError::Store(e) => e.into(),
        }
    }
}

impl From<PermanentError> for UserError {
    fn from(e: PermanentError) -> UserError {
        match e {
            PermanentError::Damaged => UserError::ProfileDamaged,
            PermanentError::Store(e) => e.into(),
            PermanentError::Invalid(e) => e.into(),
            PermanentError::QuotaReached { .. } => UserError::ConversationFull,
            PermanentError::InvalidDeletion => UserError::CannotDelete,
            PermanentError::NotPermanent | PermanentError::Equivocation => UserError::Internal,
        }
    }
}

impl From<MessageError> for UserError {
    fn from(e: MessageError) -> UserError {
        match e {
            MessageError::BodyTooLarge => UserError::MessageTooLong,
            MessageError::UnsupportedVersion(_) | MessageError::BadSignature => UserError::Internal,
        }
    }
}

impl From<EphemeralError> for UserError {
    fn from(e: EphemeralError) -> UserError {
        match e {
            EphemeralError::Full => UserError::TooManyMessages,
            EphemeralError::Invalid(e) => e.into(),
            _ => UserError::Internal,
        }
    }
}

impl From<MlsError> for UserError {
    fn from(e: MlsError) -> UserError {
        match e {
            MlsError::Store(e) => e.into(),
            MlsError::Damaged => UserError::ProfileDamaged,
            _ => UserError::Internal,
        }
    }
}

impl From<ContactError> for UserError {
    fn from(e: ContactError) -> UserError {
        match e {
            ContactError::Full { max_contacts } => UserError::ContactsFull { max: max_contacts },
            ContactError::KeyInUse => UserError::Internal,
            ContactError::Damaged => UserError::ProfileDamaged,
            ContactError::IgnoreListFull => UserError::IgnoreListFull,
            ContactError::Store(e) => e.into(),
            ContactError::Mls(e) => e.into(),
        }
    }
}

impl From<SessionError> for UserError {
    fn from(e: SessionError) -> UserError {
        match e {
            SessionError::ContactGone => UserError::UnknownContact,
            // Only a caller's mistake: nothing of the person's.
            SessionError::NotRoomPayload => UserError::Storage,
            SessionError::Mls(e) => e.into(),
            SessionError::Log(e) => e.into(),
            SessionError::Contact(e) => e.into(),
        }
    }
}

impl From<TransportError> for UserError {
    fn from(e: TransportError) -> UserError {
        match e {
            TransportError::Bootstrap(_) => UserError::TorBlocked,
            TransportError::Bridge(e) => UserError::Bridge(e),
            TransportError::Launch(_) | TransportError::Config(_) => UserError::OnionService,
        }
    }
}

impl From<OpRefusal> for UserError {
    fn from(e: OpRefusal) -> UserError {
        match e {
            OpRefusal::OwnerIsProtected => UserError::OwnerIsProtected,
            OpRefusal::AlreadyMember => UserError::AlreadyInRoom,
            OpRefusal::RoomFull | OpRefusal::TooMany => UserError::RoomFull,
            // Banned: told with the nick by the caller, which has the list.
            OpRefusal::NotAllowed
            | OpRefusal::NotAMember
            | OpRefusal::Banned
            | OpRefusal::NothingToDo
            | OpRefusal::OwnerMustHandOver => UserError::RoomRight,
        }
    }
}

impl From<RoomError> for UserError {
    fn from(e: RoomError) -> UserError {
        match e {
            RoomError::Full { .. } => UserError::TooManyRooms,
            RoomError::Exists => UserError::AlreadyInRoom,
            RoomError::Damaged => UserError::ProfileDamaged,
            RoomError::NotMember => UserError::NotInRoom,
            RoomError::EphemeralOnly => UserError::EphemeralOnly,
            RoomError::CannotDelete => UserError::CannotDelete,
            RoomError::Message(e) => e.into(),
            RoomError::Ephemeral(e) => e.into(),
            RoomError::Log(e) => e.into(),
            RoomError::Mls(MlsError::Refused(Refusal::Op(e))) => e.into(),
            RoomError::Mls(e) => e.into(),
            RoomError::Store(e) => e.into(),
            RoomError::RoomClosed => UserError::RoomClosed,
            RoomError::Muted { until } => UserError::Muted { until },
            RoomError::Unstaged
            | RoomError::TooFast
            | RoomError::Broken
            | RoomError::Chain(_)
            | RoomError::NotTheListing => UserError::Internal,
        }
    }
}

impl From<InviteError> for UserError {
    fn from(e: InviteError) -> UserError {
        match e {
            InviteError::Refused(e) => e.into(),
            InviteError::NotInRoom | InviteError::Unknown | InviteError::Mismatch => {
                UserError::NotInRoom
            }
            InviteError::TooMany => UserError::TooManyInvites,
            InviteError::Damaged => UserError::ProfileDamaged,
            InviteError::Mls(e) => e.into(),
            InviteError::Store(e) => e.into(),
            InviteError::Room(e) => e.into(),
        }
    }
}
