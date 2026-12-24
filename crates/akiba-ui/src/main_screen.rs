//! What the main screen shows and what it asks for: contacts, conversations, passphrases.

use std::rc::Rc;

use akiba_core::events::{Command, Event, PhraseText, Target};
use akiba_core::phrase::Phrase;
use akiba_messages::clock::Clock;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Body, MAX_TEXT_BYTES, MessageKey, MessageMode, RoomId};
use akiba_tor::Reachability;
use akiba_tor::problems::TorProblems;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::bridge::{self, nick_error, sentence};
use crate::commands::{ParsedInput, parse};
use crate::conversations::Conversations;
use crate::flow::Request;
use crate::phrase_panel::{PhrasePanel, Step};
use crate::{AppWindow, Asking, ContactRow, MessageRow, PhraseStep, PhraseView, TalkView};

pub struct MainScreen {
    ask: Rc<dyn Fn(Request)>,
    clock: Box<dyn Clock>,
    problems: Option<TorProblems>,
    reachability: Reachability,
    talk: Conversations,
    phrase: PhrasePanel,
    /// The passphrase covers the conversation.
    phrase_open: bool,
    /// The conversation on screen, whose draft the window holds.
    shown: Option<(PublicIdentity, RoomId)>,
    /// The message chosen there, if it can be deleted for everyone. Kept by key: the
    /// rows move when messages expire.
    chosen: Option<MessageKey>,
    /// `/clear` was typed: the window asks.
    ask_erase: bool,
    contacts: Rc<VecModel<ContactRow>>,
    messages: Rc<VecModel<MessageRow>>,
}

impl MainScreen {
    pub fn new(
        ui: &AppWindow,
        ask: Rc<dyn Fn(Request)>,
        clock: Box<dyn Clock>,
        problems: Option<TorProblems>,
    ) -> MainScreen {
        let contacts = Rc::<VecModel<_>>::default();
        let messages = Rc::<VecModel<_>>::default();
        let view = ui.global::<TalkView>();
        view.set_contacts(ModelRc::from(contacts.clone()));
        view.set_messages(ModelRc::from(messages.clone()));
        MainScreen {
            ask,
            clock,
            problems,
            reachability: Reachability::Unknown,
            talk: Conversations::default(),
            phrase: PhrasePanel::default(),
            phrase_open: false,
            shown: None,
            chosen: None,
            ask_erase: false,
            contacts,
            messages,
        }
    }

    fn command(&self, commands: impl IntoIterator<Item = Command>) {
        for command in commands {
            (self.ask)(Request::Core(command));
        }
    }

    /// Takes in what the core says. [`MainScreen::refresh`] shows it.
    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Reachability(state) => self.reachability = state,
            Event::PhraseCreated {
                id,
                phrase,
                expires_at,
            } => {
                let mono = self.clock.mono();
                let given_up = self.phrase.created(id, phrase, expires_at, mono);
                self.command(given_up);
            }
            Event::ExchangeCode {
                id,
                code,
                peer,
                nick,
                ..
            } => self.phrase.code(id, code, peer, nick),
            Event::ExchangeEnded { id, outcome } => {
                let peer = self.phrase.peer().map(|peer| peer.identity);
                let contact = peer.and_then(|id| self.talk.contact(&id));
                let name = contact.map(|contact| self.talk.label(contact));
                self.phrase.ended(id, outcome, name);
            }
            Event::Nick(nick) => self.talk.set_me(nick),
            Event::Contacts(contacts) => self.talk.set_contacts(contacts),
            Event::ContactOnline { id, online } => self.talk.set_online(&id, online),
            Event::Message(message) => self.talk.add(message),
            Event::Delivered(key) => self.talk.delivered(&key),
            Event::Refused(key) => self.talk.refused(&key),
            Event::OlderMessages(room) => self.talk.room(room).older = true,
            Event::History {
                room,
                messages,
                more,
            } => self.talk.add_older(room, messages, more),
            Event::Erased(room) => self.talk.erase(room),
            Event::Deleted { key, .. } => self.talk.deleted(&key),
            Event::StorageFull { room, theirs } => {
                let room = self.talk.room(room);
                match theirs {
                    true => room.full_there = true,
                    false => room.full_here = true,
                }
            }
            Event::Expired(key) => self.talk.expired(&key),
            Event::Error(error) => self.phrase.failed(&error),
            // Of the Tor screen: see `bridge`.
            Event::TorProgress(_) | Event::Bridges(_) => {}
            // Rooms are shown with plan 3, task 18.
            Event::Rooms(_)
            | Event::RoomsUnreadable(_)
            | Event::RoomNotice { .. }
            | Event::RoomInvited { .. }
            | Event::RoomInviteOver(_) => {}
        }
    }

    // What the person does.

    pub fn open_at(&mut self, index: i32) {
        if let Some(id) = self.talk.at(index) {
            self.open(id);
        }
    }

    fn open(&mut self, id: PublicIdentity) {
        self.talk.open(id);
        self.close_phrase();
    }

    pub fn open_added(&mut self) {
        if let Step::Added(id) = self.phrase.step {
            self.open(id);
        }
    }

    pub fn toggle_mode(&mut self) {
        if let Some((_, room)) = self.shown {
            let mode = &mut self.talk.room(room).mode;
            *mode = match mode {
                MessageMode::Ephemeral => MessageMode::Permanent,
                MessageMode::Permanent => MessageMode::Ephemeral,
            };
        }
    }

    /// A line typed in the conversation on screen. An error says what is wrong with it.
    pub fn submit(&mut self, line: &str) -> Result<(), String> {
        let Some((contact, room)) = self.shown else {
            return Ok(());
        };
        match parse(line) {
            ParsedInput::Text(text) if text.trim().is_empty() => {}
            ParsedInput::Text(text) => self.send(contact, room, Body::Text(text))?,
            ParsedInput::Action(text) if text.is_empty() => {
                return Err("Say what you do: /me waves".into());
            }
            ParsedInput::Action(text) => self.send(contact, room, Body::Action(text))?,
            ParsedInput::Msg { to, text } => {
                if to.is_empty() || text.is_empty() {
                    return Err("Write: /msg nickname text".into());
                }
                let to = self.talk.find(&to)?;
                let Some(room) = self.talk.contact(&to).map(|c| c.room) else {
                    return Ok(());
                };
                self.send(to, room, Body::Text(text))?;
                self.open(to);
            }
            ParsedInput::Nick(name) => {
                let nick = Nick::parse(&name).map_err(nick_error)?;
                self.command([Command::SetNick(nick)]);
            }
            ParsedInput::SetMode(mode) => self.talk.room(room).mode = mode,
            ParsedInput::Clear => self.ask_erase = true,
            ParsedInput::NotAvailableYet(name) => {
                return Err(format!("{name} is not available yet."));
            }
            ParsedInput::Unknown(name) => {
                return Err(format!(
                    "There is no command {name}. To send this line as it is, start it with a space."
                ));
            }
        }
        Ok(())
    }

    /// The core shows the message in return. It would refuse one too long, but the text
    /// would be gone.
    fn send(&mut self, to: PublicIdentity, room: RoomId, body: Body) -> Result<(), String> {
        let (Body::Text(text) | Body::Action(text)) = &body;
        if text.len() > MAX_TEXT_BYTES {
            return Err("The message is too long.".into());
        }
        let mode = self.talk.room(room).mode;
        self.command([Command::Send {
            to: Target::Contact(to),
            mode,
            body,
        }]);
        Ok(())
    }

    pub fn rename(&mut self, name: &str) -> Result<(), String> {
        let name = Nick::parse(name.trim()).map_err(nick_error)?;
        if let Some((id, _)) = self.shown {
            self.command([Command::RenameContact(id, name)]);
        }
        Ok(())
    }

    pub fn remove(&mut self, erase: bool) {
        if let Some((id, _)) = self.shown {
            self.command([Command::RemoveContact { id, erase }]);
        }
    }

    /// Asked first by the window.
    pub fn erase(&mut self) {
        if let Some((_, room)) = self.shown {
            self.command([Command::EraseConversation(room)]);
        }
    }

    /// The message at this place in the conversation on screen.
    pub fn choose(&mut self, index: i32) {
        self.chosen = self
            .shown
            .and_then(|(_, room)| self.talk.deletable_at(&room, index));
    }

    /// Asked first by the window.
    pub fn delete_chosen(&mut self) {
        if let (Some((_, room)), Some(key)) = (self.shown, self.chosen.take()) {
            self.command([Command::DeleteMessage { room, key }]);
        }
    }

    pub fn read_older(&mut self) {
        if let Some((_, room)) = self.shown {
            self.command([Command::ReadOlder { room }]);
        }
    }

    pub fn open_phrase(&mut self) {
        self.phrase_open = true;
    }

    pub fn close_phrase(&mut self) {
        self.phrase_open = false;
        self.phrase.close();
    }

    pub fn create_phrase(&mut self) {
        let commands = self.phrase.create();
        self.command(commands);
    }

    pub fn join(&mut self, typed: &str) -> Result<(), String> {
        // The core checks it again: here, the words can still be corrected.
        Phrase::parse(typed).map_err(|e| sentence(&e.to_string()))?;
        let commands = self.phrase.join(PhraseText::from(typed.to_owned()));
        self.command(commands);
        Ok(())
    }

    pub fn answer_code(&mut self, same: bool) {
        let command = self.phrase.answer(same);
        self.command(command);
    }

    pub fn give_up_phrase(&mut self) {
        let command = self.phrase.give_up();
        self.command(command);
    }

    // What the window shows.

    pub fn refresh(&mut self, ui: &AppWindow) {
        self.refresh_phrase(ui);
        self.refresh_talk(ui);
        ui.set_peers(i32::try_from(self.talk.online()).unwrap_or(i32::MAX));
        self.tick(ui);
    }

    /// What changes with time only: called every second.
    pub fn tick(&mut self, ui: &AppWindow) {
        let problems = self.problems.as_ref();
        let service = bridge::service_text(
            self.reachability,
            problems.is_some_and(TorProblems::descriptor_too_large),
            problems.map_or(0, TorProblems::hsdir_rejects),
        );
        ui.set_service(service.into());

        let now = self.clock.wall();
        let expired = self.phrase.expire(now, self.clock.mono());
        if expired.is_some() {
            self.command(expired);
            self.refresh_phrase(ui);
        }
        if let Step::Issued(issued) = &self.phrase.step {
            let left = issued.left.as_secs();
            let left = slint::format!("{:02}:{:02}", left / 60, left % 60);
            ui.global::<PhraseView>().set_time_left(left);
        }

        let rows = match self.shown.and_then(|(id, _)| self.talk.contact(&id)) {
            Some(contact) => self.talk.message_rows(contact, now, self.chosen),
            None => Vec::new(),
        };
        // Gone since: expired, deleted or erased.
        if !rows.iter().any(|row| row.chosen) {
            self.chosen = None;
        }
        ui.global::<TalkView>()
            .set_chosen_deletable(self.chosen.is_some());
        let waiting = rows.iter().any(|row| row.pending);
        ui.global::<TalkView>().set_waiting(waiting);
        update(&self.messages, rows);
    }

    fn refresh_talk(&mut self, ui: &AppWindow) {
        let view = ui.global::<TalkView>();
        let current = self.talk.current().filter(|_| !self.phrase_open);
        let open = current.map(|c| (c.identity, c.room));
        if open != self.shown {
            if let Some((id, room)) = self.shown.take() {
                // Of a contact just removed: gone with them.
                if self.talk.contact(&id).is_some() {
                    self.talk.room(room).draft = view.get_draft();
                }
            }
            let draft = open.map(|(_, room)| self.talk.room(room).draft.clone());
            view.set_draft(draft.unwrap_or_default());
            view.set_asking(Asking::Nothing);
            view.set_opened(view.get_opened().wrapping_add(1));
            self.shown = open;
            self.chosen = None;
        }
        if std::mem::take(&mut self.ask_erase) && open.is_some() {
            view.set_asking(Asking::Erase);
        }
        let mut full = Vec::new();
        if let Some((_, room)) = open {
            self.talk.read(room);
            let shown = self.talk.room(room);
            let (here, there) = (shown.full_here, shown.full_there);
            if here {
                full.push(
                    "This conversation reached 200 MB. Erase it to receive permanent messages again."
                        .to_owned(),
                );
            }
            if there {
                let name = self.talk.current().map(|c| self.talk.label(c));
                let name = name.unwrap_or_default();
                full.push(format!(
                    "{name} has no room left for your permanent messages."
                ));
            }
            view.set_older(self.talk.room(room).older);
            view.set_permanent(self.talk.room(room).mode == MessageMode::Permanent);
        }
        view.set_full(full.join(" ").into());
        view.set_open(open.is_some());
        view.set_alone(self.talk.is_empty());
        if let Some(contact) = self.talk.current() {
            view.set_name(contact.local_name.as_str().into());
            view.set_label(self.talk.label(contact).into());
            view.set_key(slint::format!("{}", contact.fingerprint));
            view.set_online(contact.online);
        }
        let selected = open.map(|(id, _)| id);
        update(&self.contacts, self.talk.contact_rows(selected));
    }

    fn refresh_phrase(&mut self, ui: &AppWindow) {
        let view = ui.global::<PhraseView>();
        view.set_open(self.phrase_open);
        let mut words = SharedString::default();
        let mut code = SharedString::default();
        let step = match &self.phrase.step {
            Step::Start => PhraseStep::Start,
            Step::Creating => PhraseStep::Creating,
            Step::Issued(issued) => {
                words = issued.phrase.as_str().into();
                PhraseStep::Issued
            }
            Step::Connecting => PhraseStep::Connecting,
            Step::Compare(peer, digits) => {
                code = slint::format!("{digits}");
                view.set_issuer(peer.invite.is_some());
                view.set_peer(peer.nick.as_str().into());
                view.set_peer_key(slint::format!("{}", peer.identity.fingerprint()));
                PhraseStep::Compare
            }
            Step::Waiting(peer) => {
                view.set_peer(peer.nick.as_str().into());
                PhraseStep::Waiting
            }
            Step::Added(id) => {
                let name = self.talk.contact(id).map(|c| self.talk.label(c));
                if let Some(name) = name {
                    view.set_peer(name.into());
                }
                PhraseStep::Added
            }
            Step::Failed(why) => {
                view.set_outcome(why.as_str().into());
                PhraseStep::Failed
            }
        };
        // Typed words are kept until they have served.
        if matches!(step, PhraseStep::Compare | PhraseStep::Failed) {
            view.set_typed(SharedString::default());
        }
        if view.get_phrase() != words {
            let list: Vec<SharedString> = words.split_whitespace().map(Into::into).collect();
            view.set_words(ModelRc::new(VecModel::from(list)));
            view.set_phrase(words);
        }
        view.set_code(code);
        view.set_step(step);
    }
}

/// Only the rows that differ change: the others keep their place and their selection.
fn update<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    for (i, row) in rows.into_iter().enumerate() {
        match model.row_data(i) {
            Some(old) if old == row => {}
            Some(_) => model.set_row_data(i, row),
            None => model.push(row),
        }
    }
}
