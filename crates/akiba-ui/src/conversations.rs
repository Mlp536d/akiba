//! The contacts, the private rooms and what was said in each, as the core told it.
//! Nothing here is written to the disk. The rooms' own half is in `rooms.rs`.

use std::collections::{HashMap, HashSet};

use akiba_core::events::{ContactView, MessageState, MessageView, PublicRoomView, RoomView};
use akiba_core::rooms::RoomStatus;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Body, Lifetime, MessageKey, MessageMode, RoomId, Timestamp, clamp};
use akiba_proto::room::{OpRecord, Role};
use slint::SharedString;
use time::{OffsetDateTime, UtcOffset};

use crate::{ContactRow, MessageRow};

/// A conversation on screen: a contact's or a room's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Talk {
    Contact(PublicIdentity),
    Room(RoomId),
}

pub(crate) enum Line {
    Message(MessageView),
    /// A change of the room, in italics.
    Notice(OpRecord),
}

pub(crate) struct Shown {
    pub(crate) line: Line,
    time: SharedString,
    day: SharedString,
    /// When an ephemeral message ends here, as the core holds it: its author's
    /// lifetime brought down to the room's longest at arrival, and down again
    /// each time that limit goes down ([`Conversations::shorten`]), never up.
    ends: Option<Timestamp>,
}

impl Shown {
    fn new(message: MessageView, max: Lifetime) -> Shown {
        let (day, time) = day_and_time(message.sent_at);
        let ends = clamp(message.mode, max)
            .lifetime()
            .map(|lifetime| end_of(message.sent_at, lifetime));
        let line = Line::Message(message);
        Shown {
            line,
            time,
            day,
            ends,
        }
    }

    fn message(&self) -> Option<&MessageView> {
        match &self.line {
            Line::Message(message) => Some(message),
            Line::Notice(_) => None,
        }
    }

    fn message_mut(&mut self) -> Option<&mut MessageView> {
        match &mut self.line {
            Line::Message(message) => Some(message),
            Line::Notice(_) => None,
        }
    }

    fn is(&self, key: &MessageKey) -> bool {
        self.message().is_some_and(|m| m.key == *key)
    }
}

/// What was said with a contact or in a room.
#[derive(Default)]
pub struct Chat {
    pub(crate) messages: Vec<Shown>,
    unread: usize,
    /// It has older messages than the ones the core sent.
    pub older: bool,
    /// No space left for the contact's permanent messages here; for the own ones on the
    /// contact's side.
    pub full_here: bool,
    pub full_there: bool,
    /// Of the next message written here.
    pub mode: MessageMode,
    /// Typed, not sent.
    pub draft: SharedString,
}

#[derive(Default)]
pub struct Conversations {
    pub(crate) me: Option<Nick>,
    pub(crate) contacts: Vec<ContactView>,
    /// The chats of removed contacts stay: the core does not send their messages again
    /// if they come back.
    chats: HashMap<RoomId, Chat>,
    places: HashMap<MessageKey, RoomId>,
    pub(crate) current: Option<Talk>,
    /// The private rooms, sorted by name.
    pub(crate) rooms: Vec<RoomView>,
    /// Rooms of the profile that do not read back.
    pub(crate) unreadable: Vec<RoomId>,
    /// The last nickname seen of each member of a room, gone or not.
    pub(crate) nicks: HashMap<PublicIdentity, Nick>,
    /// The last owner seen of each room.
    pub(crate) owners: HashMap<RoomId, PublicIdentity>,
    /// The public rooms this profile is in, sorted by name.
    pub(crate) public: Vec<PublicRoomView>,
    /// Who was heard in each public room.
    pub(crate) authors: HashMap<RoomId, Vec<PublicIdentity>>,
    /// Until when this profile is muted in a public room.
    pub(crate) muted: HashMap<RoomId, Timestamp>,
    /// Nothing they wrote is shown.
    pub(crate) ignored: HashSet<PublicIdentity>,
}

impl Conversations {
    /// A nickname learnt from a listing; a card says better.
    pub(crate) fn know(&mut self, who: PublicIdentity, nick: &Nick) {
        self.nicks.entry(who).or_insert_with(|| nick.clone());
    }

    /// The nickname comes after the history: messages are new from then on.
    pub fn set_me(&mut self, nick: Nick) {
        self.me = Some(nick);
    }

    pub fn set_contacts(&mut self, mut contacts: Vec<ContactView>) {
        contacts
            .sort_by_cached_key(|c| (c.local_name.as_str().to_lowercase(), c.identity.to_bytes()));
        for gone in &self.contacts {
            let kept = contacts.iter().any(|c| c.identity == gone.identity);
            if let Some(chat) = self.chats.get_mut(&gone.room).filter(|_| !kept) {
                chat.unread = 0;
                chat.draft = SharedString::default();
            }
        }
        self.contacts = contacts;
        if let Some(Talk::Contact(id)) = self.current {
            self.current = self.contact(&id).is_some().then_some(Talk::Contact(id));
        }
    }

    pub fn set_online(&mut self, id: &PublicIdentity, online: bool) {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.identity == *id) {
            contact.online = online;
        }
    }

    /// Only an online contact can be written to (ADR 0016).
    pub fn can_write(&self, id: &PublicIdentity) -> bool {
        self.contact(id).is_some_and(|c| c.online)
    }

    pub fn online(&self) -> usize {
        self.contacts.iter().filter(|c| c.online).count()
    }

    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }

    pub fn contact(&self, id: &PublicIdentity) -> Option<&ContactView> {
        self.contacts.iter().find(|c| c.identity == *id)
    }

    /// The contact on screen, if it is a contact's conversation.
    pub fn current(&self) -> Option<&ContactView> {
        match self.current? {
            Talk::Contact(id) => self.contact(&id),
            Talk::Room(_) => None,
        }
    }

    pub fn talk(&self) -> Option<Talk> {
        self.current
    }

    pub fn open(&mut self, id: PublicIdentity) {
        self.current = Some(Talk::Contact(id));
    }

    /// Where the messages of this conversation are kept.
    pub fn chat_of(&self, talk: Talk) -> Option<RoomId> {
        match talk {
            Talk::Contact(id) => self.contact(&id).map(|c| c.room),
            Talk::Room(id) => Some(id),
        }
    }

    /// The contact at this place in [`Conversations::contact_rows`].
    pub fn at(&self, index: i32) -> Option<PublicIdentity> {
        let index = usize::try_from(index).ok()?;
        Some(self.contacts.get(index)?.identity)
    }

    pub fn chat(&mut self, id: RoomId) -> &mut Chat {
        self.chats.entry(id).or_default()
    }

    /// A message already shown keeps its text, its room and its date: only its state
    /// follows. What was read on the screen does not change afterwards.
    pub fn add(&mut self, message: MessageView) {
        let key = message.key;
        let new = self.me.is_some() && message.state == MessageState::Received;
        let room = *self.places.entry(key).or_insert(message.room);
        if message.state == MessageState::Received && self.public_view(&room).is_some() {
            self.heard(room, message.author);
        }
        let new = new && !self.ignored.contains(&message.author);
        let max = self.max_lifetime(&room);
        let chat = self.chats.entry(room).or_default();
        let place = chat.messages.iter().rposition(|m| m.is(&key));
        match place.and_then(|place| chat.messages[place].message_mut()) {
            Some(shown) => shown.state = message.state,
            None => {
                chat.messages.push(Shown::new(message, max));
                chat.unread += usize::from(new);
            }
        }
    }

    /// A change of a room: shown in it, not counted as new.
    pub fn add_notice(&mut self, room: RoomId, at: Timestamp, notice: OpRecord) {
        let (day, time) = day_and_time(at);
        let line = Line::Notice(notice);
        let ends = None;
        let shown = Shown {
            line,
            time,
            day,
            ends,
        };
        self.chat(room).messages.push(shown);
    }

    /// Older messages than the ones shown, oldest first: before them, and not new.
    pub fn add_older(&mut self, id: RoomId, messages: Vec<MessageView>, more: bool) {
        let max = self.max_lifetime(&id);
        let mut older = Vec::new();
        for message in messages {
            if self.places.contains_key(&message.key) {
                continue;
            }
            self.places.insert(message.key, id);
            older.push(Shown::new(message, max));
        }
        let chat = self.chat(id);
        chat.messages.splice(0..0, older);
        chat.older = more;
    }

    /// The room's longest lifetime went down to `max`: its ephemeral messages
    /// end sooner, as in the core. A limit that goes up lengthens nothing.
    pub(crate) fn shorten(&mut self, id: RoomId, max: Lifetime) {
        for shown in &mut self.chat(id).messages {
            let sent = shown.message().map(|m| m.sent_at);
            if let (Some(ends), Some(sent)) = (shown.ends, sent) {
                shown.ends = Some(ends.min(end_of(sent, max)));
            }
        }
    }

    /// Nothing is left of this conversation on this computer.
    pub fn erase(&mut self, id: RoomId) {
        let chat = self.chats.entry(id).or_default();
        for shown in chat.messages.drain(..) {
            if let Some(message) = shown.message() {
                self.places.remove(&message.key);
            }
        }
        chat.unread = 0;
        chat.older = false;
        chat.full_here = false;
    }

    /// The key of the message at this place in [`Conversations::message_rows`], if it
    /// can be deleted for everyone.
    pub fn deletable_at(&self, id: &RoomId, index: i32) -> Option<MessageKey> {
        let chat = self.chats.get(id)?;
        let mut shown = chat.messages.iter().filter(|shown| self.shows(shown));
        let message = shown.nth(usize::try_from(index).ok()?)?.message()?;
        self.deletable(id, message).then_some(message.key)
    }

    pub fn delivered(&mut self, key: &MessageKey) {
        self.set_state(key, MessageState::Delivered);
        let chat = self.places.get(key).and_then(|id| self.chats.get_mut(id));
        // A permanent one got through: there is space again.
        if let Some(chat) = chat {
            let permanent = |m: &Shown| {
                m.message()
                    .is_some_and(|m| m.key == *key && m.mode == MessageMode::Permanent)
            };
            if chat.messages.iter().any(permanent) {
                chat.full_there = false;
            }
        }
    }

    /// What was still being sent there will not go.
    pub(crate) fn give_up_sending(&mut self, id: RoomId) {
        for shown in &mut self.chat(id).messages {
            if let Some(message) = shown.message_mut()
                && message.state == MessageState::Pending
            {
                message.state = MessageState::Refused;
            }
        }
    }

    pub fn refused(&mut self, key: &MessageKey) {
        self.set_state(key, MessageState::Refused);
    }

    fn set_state(&mut self, key: &MessageKey, state: MessageState) {
        let chat = self.places.get(key).and_then(|id| self.chats.get_mut(id));
        let messages = chat.into_iter().flat_map(|r| r.messages.iter_mut().rev());
        let mut messages = messages.filter_map(Shown::message_mut);
        if let Some(message) = messages.find(|m| m.key == *key) {
            message.state = state;
        }
    }

    /// Deleted for everyone, here or on the other side.
    pub fn deleted(&mut self, key: &MessageKey) {
        self.expired(key);
    }

    pub fn expired(&mut self, key: &MessageKey) {
        let room = self.places.remove(key);
        let Some(chat) = room.and_then(|id| self.chats.get_mut(&id)) else {
            return;
        };
        // The oldest go first.
        if let Some(place) = chat.messages.iter().position(|m| m.is(key)) {
            chat.messages.remove(place);
        }
    }

    /// The person sees this conversation.
    pub fn read(&mut self, id: RoomId) {
        self.chat(id).unread = 0;
    }

    /// New messages of this chat, for the left column.
    pub(crate) fn unread(&self, id: &RoomId) -> i32 {
        let unread = self.chats.get(id).map_or(0, |chat| chat.unread);
        i32::try_from(unread).unwrap_or(i32::MAX)
    }

    /// Whether another name, this person's own included, could be taken for this one.
    fn ambiguous(&self, contact: &ContactView) -> bool {
        let name = &contact.local_name;
        let others = self.contacts.iter();
        let mut others = others.filter(|c| c.identity != contact.identity);
        others.any(|c| c.local_name.looks_like(name))
            || self.me.as_ref().is_some_and(|me| me.looks_like(name))
    }

    /// `lina`, or `lina#a3f9c2e1` when the name alone could mislead.
    pub fn label(&self, contact: &ContactView) -> String {
        if self.ambiguous(contact) {
            with_key(contact)
        } else {
            contact.local_name.to_string()
        }
    }

    /// The contact named `lina` or `lina#a3f9`, or why there is not exactly one.
    pub fn find(&self, typed: &str) -> Result<PublicIdentity, String> {
        let (name, prefix) = match typed.split_once('#') {
            Some((name, prefix)) => (name, Some(prefix)),
            None => (typed, None),
        };
        // A name saved under the rules of plan 2 can still be typed.
        let Ok(name) = Nick::parse(name).or_else(|_| Nick::from_saved(name)) else {
            return Err(format!("{typed} is not one of your contacts."));
        };
        let named = self.contacts.iter();
        let named = named.filter(|c| {
            let matches = |p| c.fingerprint.matches_prefix(p).unwrap_or(false);
            c.local_name.looks_like(&name) && prefix.is_none_or(matches)
        });
        let named: Vec<_> = named.collect();
        match named.as_slice() {
            [] => Err(format!("{typed} is not one of your contacts.")),
            [contact] => Ok(contact.identity),
            several => {
                let names: Vec<_> = several.iter().map(|c| with_key(c)).collect();
                Err(format!("Which one? Write {}.", names.join(" or ")))
            }
        }
    }

    pub fn contact_rows(&self, selected: Option<Talk>) -> Vec<ContactRow> {
        let row = |contact: &ContactView| ContactRow {
            name: contact.local_name.as_str().into(),
            key: match self.ambiguous(contact) {
                true => slint::format!("#{}", contact.fingerprint),
                false => SharedString::default(),
            },
            online: contact.online,
            unread: self.unread(&contact.room),
            selected: selected == Some(Talk::Contact(contact.identity)),
        };
        self.contacts.iter().map(row).collect()
    }

    /// The messages of the conversation on screen, and the changes of a room.
    pub fn message_rows(
        &self,
        talk: Talk,
        now: Timestamp,
        chosen: Option<MessageKey>,
    ) -> Vec<MessageRow> {
        let Some((id, chat)) = self
            .chat_of(talk)
            .and_then(|id| Some((id, self.chats.get(&id)?)))
        else {
            return Vec::new();
        };
        let public = self.public_view(&id).is_some();
        let mut names: HashMap<PublicIdentity, SharedString> = HashMap::new();
        let mut name = |message: &MessageView| -> SharedString {
            let author = message.author;
            let made = || match talk {
                Talk::Contact(id) => match message.state {
                    MessageState::Received => self.contact(&id).map(|c| self.label(c)),
                    _ => self.me.as_ref().map(Nick::to_string),
                },
                Talk::Room(_) if public => {
                    let own = message.state != MessageState::Received;
                    Some(self.public_name(&author, own))
                }
                Talk::Room(room) => self.room_view(&room).map(|r| self.who(r, &author)),
            };
            let made = || SharedString::from(made().unwrap_or_else(|| "me".into()));
            names.entry(author).or_insert_with(made).clone()
        };
        let (mut day, _) = day_and_time(now);
        let mut rows = Vec::with_capacity(chat.messages.len());
        for shown in chat.messages.iter().filter(|shown| self.shows(shown)) {
            let new_day = day != shown.day;
            if new_day {
                day = shown.day.clone();
            }
            let day = if new_day { day.clone() } else { "".into() };
            let row = match &shown.line {
                Line::Message(message) => {
                    let nick = name(message);
                    let (text, action) = match &message.body {
                        Body::Text(text) => (text.into(), false),
                        Body::Action(text) => (slint::format!("{nick} {text}"), true),
                    };
                    MessageRow {
                        day,
                        left: shown
                            .ends
                            .map(|ends| time_left(ends, now))
                            .unwrap_or_default(),
                        permanent: message.mode == MessageMode::Permanent,
                        time: shown.time.clone(),
                        nick,
                        text,
                        action,
                        notice: false,
                        pending: !public && message.state == MessageState::Pending,
                        // Its proof of work is being computed, or it is held back.
                        sending: public && message.state == MessageState::Pending,
                        refused: message.state == MessageState::Refused,
                        deletable: self.deletable(&id, message),
                        chosen: chosen == Some(message.key),
                    }
                }
                Line::Notice(notice) => {
                    let Talk::Room(room) = talk else { continue };
                    MessageRow {
                        day,
                        time: shown.time.clone(),
                        nick: "*".into(),
                        text: self.notice_text(&room, notice).into(),
                        action: true,
                        notice: true,
                        ..MessageRow::default()
                    }
                }
            };
            rows.push(row);
        }
        rows
    }
}

impl Conversations {
    /// Not one of someone ignored.
    fn shows(&self, shown: &Shown) -> bool {
        let author = shown.message().map(|m| m.author);
        !author.is_some_and(|author| self.ignored.contains(&author))
    }

    /// A permanent message the core can delete for everyone: one of the own, or in a
    /// room this person is still in, anyone's as its owner or one of its moderators.
    fn deletable(&self, chat: &RoomId, message: &MessageView) -> bool {
        if message.mode != MessageMode::Permanent || self.public_view(chat).is_some() {
            return false;
        }
        match self.room_view(chat) {
            Some(room) => {
                room.status == RoomStatus::Active
                    && (message.author == room.me
                        || matches!(room.my_role, Some(Role::Owner | Role::Moderator)))
            }
            None => !self.is_unreadable(chat) && message.state != MessageState::Received,
        }
    }
}

/// Every lifetime, from the shortest.
pub const LIFETIMES: [Lifetime; 5] = [
    Lifetime::H1,
    Lifetime::H4,
    Lifetime::H8,
    Lifetime::H12,
    Lifetime::H24,
];

/// `4 h`
pub fn spell_lifetime(lifetime: Lifetime) -> String {
    format!("{} h", lifetime.duration().as_secs() / 3600)
}

/// As the composer writes it: `Ephemeral 4 h`, `Permanent`.
pub fn spell_mode(mode: MessageMode) -> String {
    match mode {
        MessageMode::Ephemeral(lifetime) => format!("Ephemeral {}", spell_lifetime(lifetime)),
        MessageMode::Permanent => "Permanent".into(),
    }
}

fn with_key(contact: &ContactView) -> String {
    format!("{}#{}", contact.local_name, contact.fingerprint)
}

fn end_of(sent_at: Timestamp, lifetime: Lifetime) -> Timestamp {
    let lifetime = u64::try_from(lifetime.duration().as_millis()).unwrap_or(u64::MAX);
    Timestamp(sent_at.0.saturating_add(lifetime))
}

/// `11h59`: the whole minutes left, as they were counted from the sending date.
fn time_left(ends: Timestamp, now: Timestamp) -> SharedString {
    let left = ends.0.saturating_sub(now.0) / 60_000;
    slint::format!("{}h{:02}", left / 60, left % 60)
}

/// On this computer's clock.
pub(crate) fn day_and_time(at: Timestamp) -> (SharedString, SharedString) {
    let utc = i64::try_from(at.0 / 1000)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok());
    // None: near the last date `time` knows, the local one can be past it.
    let local = utc.and_then(|utc| {
        let offset = UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC);
        utc.checked_to_offset(offset)
    });
    let Some(at) = local else {
        return ("unknown date".into(), "--:--".into());
    };
    let (year, month, day) = at.to_calendar_date();
    (
        slint::format!("{year:04}-{:02}-{day:02}", u8::from(month)),
        slint::format!("{:02}:{:02}", at.hour(), at.minute()),
    )
}
