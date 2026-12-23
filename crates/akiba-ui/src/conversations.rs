//! The contacts and what was said with each one, as the core told it. Nothing here is
//! written to the disk.

use std::collections::HashMap;

use akiba_core::events::{ContactView, MessageState, MessageView};
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Body, MessageKey, MessageMode, RoomId, Timestamp};
use slint::SharedString;
use time::{OffsetDateTime, UtcOffset};

use crate::{ContactRow, MessageRow};

/// Life of an ephemeral message, in minutes.
const EPHEMERAL_MINUTES: u64 = 12 * 60;

struct Shown {
    message: MessageView,
    time: SharedString,
    day: SharedString,
}

impl Shown {
    fn new(message: MessageView) -> Shown {
        let (day, time) = day_and_time(message.sent_at);
        Shown { message, time, day }
    }
}

#[derive(Default)]
pub struct Room {
    messages: Vec<Shown>,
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
    me: Option<Nick>,
    contacts: Vec<ContactView>,
    /// The rooms of removed contacts stay: the core does not send their messages again if
    /// they come back.
    rooms: HashMap<RoomId, Room>,
    places: HashMap<MessageKey, RoomId>,
    current: Option<PublicIdentity>,
}

impl Conversations {
    /// The nickname comes after the history: messages are new from then on.
    pub fn set_me(&mut self, nick: Nick) {
        self.me = Some(nick);
    }

    pub fn set_contacts(&mut self, mut contacts: Vec<ContactView>) {
        contacts
            .sort_by_cached_key(|c| (c.local_name.as_str().to_lowercase(), c.identity.to_bytes()));
        for gone in &self.contacts {
            let kept = contacts.iter().any(|c| c.identity == gone.identity);
            if let Some(room) = self.rooms.get_mut(&gone.room).filter(|_| !kept) {
                room.unread = 0;
                room.draft = SharedString::default();
            }
        }
        self.contacts = contacts;
        self.current = self.current.filter(|id| self.contact(id).is_some());
    }

    pub fn set_online(&mut self, id: &PublicIdentity, online: bool) {
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.identity == *id) {
            contact.online = online;
        }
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

    pub fn current(&self) -> Option<&ContactView> {
        self.contact(self.current.as_ref()?)
    }

    pub fn open(&mut self, id: PublicIdentity) {
        self.current = Some(id);
    }

    /// The contact at this place in [`Conversations::contact_rows`].
    pub fn at(&self, index: i32) -> Option<PublicIdentity> {
        let index = usize::try_from(index).ok()?;
        Some(self.contacts.get(index)?.identity)
    }

    pub fn room(&mut self, id: RoomId) -> &mut Room {
        self.rooms.entry(id).or_default()
    }

    /// A message already shown keeps its text, its room and its date: only its state
    /// follows. What was read on the screen does not change afterwards.
    pub fn add(&mut self, message: MessageView) {
        let key = message.key;
        let new = self.me.is_some() && message.state == MessageState::Received;
        let room = *self.places.entry(key).or_insert(message.room);
        let room = self.rooms.entry(room).or_default();
        let place = room.messages.iter().rposition(|m| m.message.key == key);
        match place {
            Some(place) => room.messages[place].message.state = message.state,
            None => {
                room.messages.push(Shown::new(message));
                room.unread += usize::from(new);
            }
        }
    }

    /// Older messages than the ones shown, oldest first: before them, and not new.
    pub fn add_older(&mut self, id: RoomId, messages: Vec<MessageView>, more: bool) {
        let mut older = Vec::new();
        for message in messages {
            if self.places.contains_key(&message.key) {
                continue;
            }
            self.places.insert(message.key, id);
            older.push(Shown::new(message));
        }
        let room = self.room(id);
        room.messages.splice(0..0, older);
        room.older = more;
    }

    /// Nothing is left of this conversation on this computer.
    pub fn erase(&mut self, id: RoomId) {
        let room = self.rooms.entry(id).or_default();
        for shown in room.messages.drain(..) {
            self.places.remove(&shown.message.key);
        }
        room.unread = 0;
        room.older = false;
        room.full_here = false;
    }

    /// The key of the message at this place in [`Conversations::message_rows`], if it
    /// can be deleted for everyone.
    pub fn deletable_at(&self, id: &RoomId, index: i32) -> Option<MessageKey> {
        let room = self.rooms.get(id)?;
        let shown = room.messages.get(usize::try_from(index).ok()?)?;
        deletable(&shown.message).then_some(shown.message.key)
    }

    pub fn delivered(&mut self, key: &MessageKey) {
        self.set_state(key, MessageState::Delivered);
        let room = self.places.get(key).and_then(|id| self.rooms.get_mut(id));
        // A permanent one got through: there is space again.
        if let Some(room) = room {
            let permanent =
                |m: &Shown| m.message.key == *key && m.message.mode == MessageMode::Permanent;
            if room.messages.iter().any(permanent) {
                room.full_there = false;
            }
        }
    }

    pub fn refused(&mut self, key: &MessageKey) {
        self.set_state(key, MessageState::Refused);
    }

    fn set_state(&mut self, key: &MessageKey, state: MessageState) {
        let room = self.places.get(key).and_then(|id| self.rooms.get_mut(id));
        let messages = room.into_iter().flat_map(|r| r.messages.iter_mut().rev());
        for shown in messages.filter(|m| m.message.key == *key).take(1) {
            shown.message.state = state;
        }
    }

    /// Deleted for everyone, here or on the other side.
    pub fn deleted(&mut self, key: &MessageKey) {
        self.expired(key);
    }

    pub fn expired(&mut self, key: &MessageKey) {
        let room = self.places.remove(key);
        let Some(room) = room.and_then(|id| self.rooms.get_mut(&id)) else {
            return;
        };
        // The oldest go first.
        if let Some(place) = room.messages.iter().position(|m| m.message.key == *key) {
            room.messages.remove(place);
        }
    }

    /// The person sees this conversation.
    pub fn read(&mut self, id: RoomId) {
        self.room(id).unread = 0;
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

    pub fn contact_rows(&self, selected: Option<PublicIdentity>) -> Vec<ContactRow> {
        let row = |contact: &ContactView| ContactRow {
            name: contact.local_name.as_str().into(),
            key: match self.ambiguous(contact) {
                true => slint::format!("#{}", contact.fingerprint),
                false => SharedString::default(),
            },
            online: contact.online,
            unread: self
                .rooms
                .get(&contact.room)
                .map_or(0, |room| i32::try_from(room.unread).unwrap_or(i32::MAX)),
            selected: selected == Some(contact.identity),
        };
        self.contacts.iter().map(row).collect()
    }

    pub fn message_rows(
        &self,
        contact: &ContactView,
        now: Timestamp,
        chosen: Option<MessageKey>,
    ) -> Vec<MessageRow> {
        let Some(room) = self.rooms.get(&contact.room) else {
            return Vec::new();
        };
        let theirs = SharedString::from(self.label(contact));
        let mine = self.me.as_ref().map(Nick::as_str).unwrap_or("me");
        let mine = SharedString::from(mine);
        let (mut day, _) = day_and_time(now);
        let row = |shown: &Shown| {
            let message = &shown.message;
            let nick = match message.state {
                MessageState::Received => &theirs,
                MessageState::Pending | MessageState::Delivered | MessageState::Refused => &mine,
            };
            let (text, action) = match &message.body {
                Body::Text(text) => (text.into(), false),
                Body::Action(text) => (slint::format!("{nick} {text}"), true),
            };
            let new_day = day != shown.day;
            if new_day {
                day = shown.day.clone();
            }
            MessageRow {
                day: if new_day { day.clone() } else { "".into() },
                left: match message.mode {
                    MessageMode::Ephemeral => time_left(message.sent_at, now),
                    MessageMode::Permanent => SharedString::default(),
                },
                permanent: message.mode == MessageMode::Permanent,
                time: shown.time.clone(),
                nick: nick.clone(),
                text,
                action,
                pending: message.state == MessageState::Pending,
                refused: message.state == MessageState::Refused,
                deletable: deletable(message),
                chosen: chosen == Some(message.key),
            }
        };
        room.messages.iter().map(row).collect()
    }
}

/// One of the own permanent messages, which the core can delete for everyone.
fn deletable(message: &MessageView) -> bool {
    message.mode == MessageMode::Permanent && message.state != MessageState::Received
}

fn with_key(contact: &ContactView) -> String {
    format!("{}#{}", contact.local_name, contact.fingerprint)
}

/// `11h59`
fn time_left(sent_at: Timestamp, now: Timestamp) -> SharedString {
    let passed = now.0.saturating_sub(sent_at.0).div_ceil(60_000);
    let left = EPHEMERAL_MINUTES.saturating_sub(passed);
    slint::format!("{}h{:02}", left / 60, left % 60)
}

/// On this computer's clock.
fn day_and_time(at: Timestamp) -> (SharedString, SharedString) {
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
