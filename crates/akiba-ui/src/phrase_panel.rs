//! Adding a contact with a passphrase, on both sides, step by step. One phrase at a time:
//! whoever starts again gives up the previous one. A room passphrase is the same, and
//! also brings the other person into a room.

use std::time::Duration;

use akiba_core::events::{
    CancelReason, Command, ExchangeId, ExchangeOutcome, PhraseText, UserError,
};
use akiba_core::handshake::InviteId;
use akiba_core::phrase::{PHRASE_TTL, VerificationCode};
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::phrase::AbortReason;
use akiba_proto::room::RoomName;

#[derive(Default)]
pub enum Step {
    /// Give a phrase, or type one.
    #[default]
    Start,
    Creating,
    Issued(Issued),
    Connecting,
    /// The person compares the codes. Nothing goes on without them.
    Compare(Peer, VerificationCode),
    /// They match here; the other person has not said so yet.
    Waiting(Peer),
    Added(PublicIdentity),
    /// Nobody was added, and why.
    Failed(String),
}

pub struct Issued {
    id: InviteId,
    pub phrase: PhraseText,
    expires_at: Timestamp,
    /// The same end on the monotonic clock: whichever comes first, as in the core.
    mono_end: Duration,
    pub left: Duration,
}

/// Who is at the other end, as far as they say.
#[derive(Clone)]
pub struct Peer {
    exchange: ExchangeId,
    /// This side issued the phrase.
    pub invite: Option<InviteId>,
    pub identity: PublicIdentity,
    pub nick: Nick,
}

#[derive(Default)]
pub struct PhrasePanel {
    pub step: Step,
    /// This side asked for a passphrase that also brings into this room.
    pub room: Option<(RoomId, RoomName)>,
    /// The room shown: the one asked, until the core names it with the code, on
    /// either side.
    pub room_name: Option<RoomName>,
    /// This side gives the passphrase.
    issuer: bool,
}

impl PhrasePanel {
    /// From the start, a contact's; once one failed, the same kind again.
    pub fn create(&mut self) -> Vec<Command> {
        if matches!(self.step, Step::Start) {
            self.forget_room();
        }
        self.start_creating()
    }

    /// A passphrase that also brings into this room.
    pub fn create_for(&mut self, room: RoomId, name: RoomName) -> Vec<Command> {
        self.room = Some((room, name));
        self.start_creating()
    }

    fn start_creating(&mut self) -> Vec<Command> {
        let mut commands: Vec<_> = self.give_up().into_iter().collect();
        self.step = Step::Creating;
        self.issuer = true;
        self.room_name = self.room.as_ref().map(|(_, name)| name.clone());
        let room = self.room.as_ref().map(|(id, _)| *id);
        commands.push(Command::CreatePhrase { room });
        commands
    }

    /// This side gives a passphrase that also brings into a room.
    pub fn inviting(&self) -> bool {
        self.issuer && self.room_name.is_some()
    }

    /// Back at the start: the next passphrase is a contact's.
    pub fn forget_room(&mut self) {
        self.room = None;
        self.room_name = None;
    }

    pub fn join(&mut self, phrase: PhraseText) -> Vec<Command> {
        let mut commands: Vec<_> = self.give_up().into_iter().collect();
        self.forget_room();
        self.issuer = false;
        self.step = Step::Connecting;
        commands.push(Command::JoinWithPhrase(phrase));
        commands
    }

    /// Back to the start; the core forgets the phrase, if there is one.
    pub fn give_up(&mut self) -> Option<Command> {
        match std::mem::take(&mut self.step) {
            Step::Issued(issued) => Some(Command::CancelPhrase(issued.id)),
            Step::Connecting => Some(Command::CancelJoin),
            Step::Compare(peer, _) | Step::Waiting(peer) => Some(match peer.invite {
                Some(invite) => Command::CancelPhrase(invite),
                None => Command::CancelJoin,
            }),
            // One being created is cancelled when it comes: see `created`.
            Step::Creating | Step::Start | Step::Added(_) | Step::Failed(_) => None,
        }
    }

    /// The panel is closed: a finished step is not shown again.
    pub fn close(&mut self) {
        if matches!(self.step, Step::Added(_) | Step::Failed(_)) {
            self.step = Step::Start;
        }
    }

    /// `mono`: now, on the monotonic clock.
    pub fn created(
        &mut self,
        id: InviteId,
        phrase: PhraseText,
        expires_at: Timestamp,
        mono: Duration,
    ) -> Option<Command> {
        if !matches!(self.step, Step::Creating) {
            return Some(Command::CancelPhrase(id));
        }
        self.step = Step::Issued(Issued {
            id,
            phrase,
            expires_at,
            mono_end: mono + PHRASE_TTL,
            left: PHRASE_TTL,
        });
        None
    }

    /// The core gave up the phrase on screen: its words are not shown any longer.
    pub fn cancelled(&mut self, invite: InviteId, reason: CancelReason) {
        if matches!(&self.step, Step::Issued(issued) if issued.id == invite) {
            self.step = Step::Failed(reason.to_string());
        }
    }

    /// Counts down. Once the first of the two ends has passed, the phrase is given up.
    pub fn expire(&mut self, wall: Timestamp, mono: Duration) -> Option<Command> {
        let Step::Issued(issued) = &mut self.step else {
            return None;
        };
        let by_wall = Duration::from_millis(issued.expires_at.0.saturating_sub(wall.0));
        // A clock set back gives no more time: the monotonic one goes on.
        let by_mono = issued.mono_end.saturating_sub(mono);
        issued.left = issued.left.min(by_wall).min(by_mono);
        if issued.left.as_secs() > 0 {
            return None;
        }
        let cancel = self.give_up();
        self.step = Step::Failed("This passphrase has expired.".into());
        cancel
    }

    /// `room`: the room the passphrase also brings into, as the core says. It is the one
    /// shown from then on, on both sides: a passphrase given up while it was made can
    /// still come, and be taken for the one asked next.
    pub fn code(
        &mut self,
        exchange: ExchangeId,
        code: VerificationCode,
        identity: PublicIdentity,
        nick: Nick,
        room: Option<RoomName>,
    ) {
        let invite = match &self.step {
            Step::Issued(issued) => Some(issued.id),
            Step::Connecting => None,
            // Given up: the core ends it.
            _ => return,
        };
        self.room_name = room;
        let peer = Peer {
            exchange,
            invite,
            identity,
            nick,
        };
        self.step = Step::Compare(peer, code);
    }

    pub fn answer(&mut self, same: bool) -> Option<Command> {
        let Step::Compare(peer, _) = &self.step else {
            return None;
        };
        let peer = peer.clone();
        let exchange = peer.exchange;
        if same {
            self.step = Step::Waiting(peer);
            Some(Command::ConfirmCode(exchange))
        } else {
            // The core answers with the end of the exchange.
            Some(Command::RejectCode(exchange))
        }
    }

    /// Who is at the other end, once the codes are shown.
    pub fn peer(&self) -> Option<&Peer> {
        match &self.step {
            Step::Compare(peer, _) | Step::Waiting(peer) => Some(peer),
            _ => None,
        }
    }

    /// `name`: the one kept here for the other person, if a contact already.
    pub fn ended(&mut self, exchange: ExchangeId, outcome: ExchangeOutcome, name: Option<String>) {
        let ours = match &self.step {
            // It can end before the codes: the phrase is spent all the same.
            Step::Issued(_) | Step::Connecting => true,
            Step::Compare(peer, _) | Step::Waiting(peer) => peer.exchange == exchange,
            Step::Start | Step::Creating | Step::Added(_) | Step::Failed(_) => false,
        };
        if !ours {
            return;
        }
        self.step = match outcome {
            ExchangeOutcome::Added(contact) => Step::Added(contact.identity),
            ExchangeOutcome::Refused(reason) => Step::Failed(refusal(reason).into()),
            ExchangeOutcome::Interrupted { known } => {
                let mut why = String::from("The exchange was interrupted: nobody was added.");
                // Its keys may have changed on one side only.
                if let Some(name) = name.filter(|_| known) {
                    why.push_str(&format!(
                        " You may need a new passphrase to reach {name} again."
                    ));
                }
                Step::Failed(why)
            }
        };
    }

    /// An error that ends what was just asked: the person can try again.
    pub fn failed(&mut self, error: &UserError) {
        let ends = matches!(
            error,
            UserError::Phrase(_)
                | UserError::PhraseUnreachable
                | UserError::ContactsFull { .. }
                | UserError::OnionService
                | UserError::Storage
                | UserError::Internal
        );
        if ends && matches!(self.step, Step::Creating | Step::Connecting) {
            self.step = Step::Start;
        }
    }
}

fn refusal(reason: AbortReason) -> &'static str {
    match reason {
        AbortReason::CodeMismatch => {
            "The codes do not match: nobody was added. Someone may be between you: give the next passphrase another way."
        }
        AbortReason::Cancelled => "The exchange was cancelled: nobody was added.",
        AbortReason::Expired => "It took too long: nobody was added.",
        AbortReason::Used => "This passphrase was used already: nobody was added.",
        AbortReason::Invalid => "The other side gave a wrong answer: nobody was added.",
    }
}
