//! What the interface asks of the runtime, and what it is told. No `Debug` here
//! shows a phrase, a code or the text of a message.

use std::fmt;

use akiba_messages::ephemeral::EphemeralError;
use akiba_messages::permanent::PermanentError;
use akiba_mls::MlsError;
use akiba_proto::identity::{Fingerprint, Nick, PublicIdentity};
use akiba_proto::message::{Body, MessageError, MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::phrase::AbortReason;
use akiba_proto::room::RoomName;
use akiba_store::profile::ProfileError;
use akiba_store::store::StoreError;
use akiba_tor::{
    BootstrapProgress, BridgeConfig, BridgeError, BridgeKind, Reachability, TransportError,
};
use zeroize::Zeroizing;

use crate::contacts::ContactError;
use crate::handshake::InviteId;
use crate::phrase::{PhraseError, VerificationCode};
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

/// One phrase exchange, on either side, for the life of the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId(pub u64);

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
    Send {
        to: PublicIdentity,
        mode: MessageMode,
        body: Body,
    },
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    /// Ours, not acknowledged by the contact yet.
    Pending,
    /// Ours, stored by the contact.
    Delivered,
    /// Ours, not taken by the contact: it will not arrive.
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

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Event {
    TorProgress(BootstrapProgress),
    /// The bridges in use, at the start and after every change.
    Bridges(Option<BridgeKind>),
    Reachability(Reachability),
    PhraseCreated {
        id: InviteId,
        phrase: PhraseText,
        expires_at: Timestamp,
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
    ContactOnline {
        id: PublicIdentity,
        online: bool,
    },
    /// A message to show, or to update if its key is already shown: history at
    /// the start, then each new one.
    Message(MessageView),
    Delivered(MessageKey),
    /// The contact did not take this ephemeral message: it will not arrive.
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
    /// ones on the contact's side. They wait; ephemeral messages still pass.
    StorageFull {
        room: RoomId,
        theirs: bool,
    },
    /// An ephemeral message reached the end of its life.
    Expired(MessageKey),
    Error(UserError),
}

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
    #[error("not one of your contacts")]
    UnknownContact,
    /// Not in this room, or not owner or moderator of it.
    #[error("you cannot invite anyone into this room")]
    NotInRoom,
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
