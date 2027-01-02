//! What the main screen shows and what it asks for: contacts, conversations, rooms,
//! passphrases.

use std::rc::Rc;

use akiba_core::events::{
    ADDRESS_BUSY, Command, Event, NO_ONE_ANSWERED, PastedAddress, PhraseText, Target, UserError,
};
use akiba_core::phrase::Phrase;
use akiba_core::rooms::RoomKind;
use akiba_messages::clock::Clock;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Body, MAX_TEXT_BYTES, MessageKey, MessageMode, RoomId};
use akiba_proto::public::MAX_PUBLIC_CHARS;
use akiba_proto::room::{RoomName, RoomOp, Topic, TopicError};
use akiba_tor::Reachability;
use akiba_tor::problems::TorProblems;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::bridge::{self, nick_error, sentence};
use crate::commands::{ParsedInput, parse};
use crate::conversations::{Conversations, Talk, spell_mode};
use crate::flow::Request;
use crate::lobby::{Lobby, Pressed};
use crate::phrase_panel::{PhrasePanel, Step};
use crate::room_panel::RoomPanel;
use crate::{
    AppWindow, Asking, ContactRow, MemberRow, MessageRow, PhraseStep, PhraseView, RoomRow, TalkView,
};

pub struct MainScreen {
    ask: Rc<dyn Fn(Request)>,
    clock: Box<dyn Clock>,
    problems: Option<TorProblems>,
    reachability: Reachability,
    talk: Conversations,
    phrase: PhrasePanel,
    /// The passphrase covers the conversation.
    phrase_open: bool,
    /// So does the panel that creates a room.
    create_open: bool,
    /// Inviting into a room, its settings, its members' menus, the invitations received.
    panel: RoomPanel,
    /// The listed rooms, and the requests to enter one.
    lobby: Lobby,
    /// The conversation on screen, and where its messages are kept; the window holds
    /// its draft.
    shown: Option<(Talk, RoomId)>,
    /// The message chosen there, if it can be deleted for everyone. Kept by key: the
    /// rows move when messages expire.
    chosen: Option<MessageKey>,
    /// `/clear` was typed: the window asks.
    ask_erase: bool,
    /// `/part` was typed by the owner: the window asks.
    ask_leave: bool,
    rooms: Rc<VecModel<RoomRow>>,
    contacts: Rc<VecModel<ContactRow>>,
    members: Rc<VecModel<MemberRow>>,
    messages: Rc<VecModel<MessageRow>>,
    public_rooms: Rc<VecModel<RoomRow>>,
}

impl MainScreen {
    pub fn new(
        ui: &AppWindow,
        ask: Rc<dyn Fn(Request)>,
        clock: Box<dyn Clock>,
        problems: Option<TorProblems>,
    ) -> MainScreen {
        let rooms = Rc::<VecModel<_>>::default();
        let contacts = Rc::<VecModel<_>>::default();
        let members = Rc::<VecModel<_>>::default();
        let messages = Rc::<VecModel<_>>::default();
        let public_rooms = Rc::<VecModel<_>>::default();
        let view = ui.global::<TalkView>();
        view.set_public_rooms(ModelRc::from(public_rooms.clone()));
        view.set_rooms(ModelRc::from(rooms.clone()));
        view.set_contacts(ModelRc::from(contacts.clone()));
        view.set_members(ModelRc::from(members.clone()));
        view.set_messages(ModelRc::from(messages.clone()));
        MainScreen {
            ask,
            clock,
            problems,
            reachability: Reachability::Unknown,
            talk: Conversations::default(),
            phrase: PhrasePanel::default(),
            phrase_open: false,
            create_open: false,
            panel: RoomPanel::new(ui),
            lobby: Lobby::new(ui),
            shown: None,
            chosen: None,
            ask_erase: false,
            ask_leave: false,
            rooms,
            contacts,
            members,
            messages,
            public_rooms,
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
            Event::PhraseCancelled { invite, reason } => self.phrase.cancelled(invite, reason),
            Event::ExchangeCode {
                id,
                code,
                peer,
                nick,
                room,
            } => self.phrase.code(id, code, peer, nick, room),
            Event::ExchangeEnded { id, outcome } => {
                let peer = self.phrase.peer().map(|peer| peer.identity);
                let contact = peer.and_then(|id| self.talk.contact(&id));
                let name = contact.map(|contact| self.talk.label(contact));
                self.phrase.ended(id, outcome, name);
            }
            Event::Nick(nick) => self.talk.set_me(nick),
            Event::Contacts(contacts) => self.talk.set_contacts(contacts),
            Event::Mode { conversation, mode } => self.talk.chat(conversation).mode = mode,
            Event::ContactOnline { id, online } => self.talk.set_online(&id, online),
            Event::Message(message) => self.talk.add(message),
            Event::Delivered(key) => self.talk.delivered(&key),
            Event::Refused(key) => self.talk.refused(&key),
            Event::OlderMessages(room) => self.talk.chat(room).older = true,
            Event::History {
                room,
                messages,
                more,
            } => self.talk.add_older(room, messages, more),
            Event::Erased(room) => self.talk.erase(room),
            Event::Deleted { key, .. } => self.talk.deleted(&key),
            Event::StorageFull { room, theirs } => {
                let room = self.talk.chat(room);
                match theirs {
                    true => room.full_there = true,
                    false => room.full_here = true,
                }
            }
            Event::Expired(key) => self.talk.expired(&key),
            Event::Error(error) => self.phrase.failed(&error),
            // Of the Tor screen: see `bridge`.
            Event::TorProgress(_) | Event::Bridges(_) => {}
            // Of the window: see `bridge`.
            Event::PublicAddress(_) | Event::LobbyAddress(_) | Event::SlowDown { .. } => {}
            Event::Directory(entries) => {
                self.lobby.set_entries(entries);
                for (owner, nick) in self.lobby.owners() {
                    self.talk.know(owner, nick);
                }
            }
            Event::LobbyAddressUnreachable => self.lobby.set_status(NO_ONE_ANSWERED),
            Event::LobbyAddressBusy => self.lobby.set_status(ADDRESS_BUSY),
            Event::PublicRooms(rooms) => self.talk.set_public(rooms),
            Event::Muted { room, until } => self.talk.set_muted(room, until),
            Event::SuggestBan { room, who } => self.lobby.flooded(room, who),
            Event::Requests(requests) => self.lobby.set_requests(requests),
            Event::Knocks(knocks) => self.lobby.set_knocks(knocks),
            Event::Ignored(ignored) => self.talk.set_ignored(ignored),
            Event::Rooms(rooms) => self.talk.set_rooms(rooms),
            Event::RoomsUnreadable(rooms) => self.talk.set_unreadable(rooms),
            Event::RoomNotice { room, at, notice } => self.talk.add_notice(room, at, notice),
            Event::RoomInvited {
                id,
                from,
                name,
                members,
            } => self.panel.invited(id, from, name, members),
            Event::RoomInviteOver(id) => self.panel.invite_over(&id),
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
        self.lobby.open = false;
        self.close_phrase();
        self.create_open = false;
        self.panel.close();
    }

    pub fn open_room_at(&mut self, index: i32) {
        if let Some(id) = self.talk.room_at(index) {
            self.talk.open_room(id);
            self.lobby.open = false;
            self.close_phrase();
            self.create_open = false;
            self.panel.close();
        }
    }

    pub fn open_public_at(&mut self, index: i32) {
        if let Some(id) = self.talk.public_at(index) {
            self.show_room(id);
        }
    }

    // The lobby.

    pub fn open_lobby(&mut self) {
        self.close_phrase();
        self.create_open = false;
        self.panel.close();
        self.lobby.set_status("");
        self.lobby.open = true;
    }

    pub fn close_lobby(&mut self) {
        self.lobby.open = false;
    }

    /// The button of the room at this place in the lobby.
    pub fn enter_listed(&mut self, index: i32) {
        match self.lobby.act(&self.talk, index) {
            Some(Pressed::Open(room)) => self.show_room(room),
            Some(Pressed::Ask(command)) => self.command([*command]),
            None => {}
        }
    }

    fn show_room(&mut self, id: RoomId) {
        self.talk.open_room(id);
        self.lobby.open = false;
        self.close_phrase();
        self.create_open = false;
        self.panel.close();
    }

    pub fn hide_listed(&mut self, index: i32) {
        self.lobby.hide(index);
    }

    pub fn copy_address(&mut self) {
        self.command([Command::CopyLobbyAddress]);
    }

    pub fn paste_address(&mut self, typed: &str) -> Result<(), String> {
        let typed = typed.trim();
        if typed.is_empty() {
            return Err("Paste someone's lobby address first.".into());
        }
        self.lobby.set_status("");
        self.command([Command::PasteLobbyAddress(PastedAddress::from(typed))]);
        Ok(())
    }

    pub fn admit_at(&mut self, index: i32) {
        let request = self.lobby.request_at(index);
        self.command(request.map(|(room, who)| Command::Admit { room, who }));
    }

    pub fn deny_at(&mut self, index: i32) {
        let request = self.lobby.request_at(index);
        self.command(request.map(|(room, who)| Command::Deny { room, who }));
    }

    /// Proposed by the person, once asked: never on its own.
    pub fn ban_flooder(&mut self) {
        let Some(room) = self.current_room() else {
            return;
        };
        let Some(who) = self.lobby.flooder(&room) else {
            return;
        };
        let Some(nick) = self.talk.card_nick(&room, &who) else {
            return;
        };
        self.lobby.answered(&room);
        self.command([Command::ChangeRoom {
            room,
            op: RoomOp::Ban { who, nick },
        }]);
    }

    pub fn keep_flooder(&mut self) {
        if let Some(room) = self.current_room() {
            self.lobby.answered(&room);
        }
    }

    pub fn open_create(&mut self) {
        self.lobby.open = false;
        self.close_phrase();
        self.panel.close();
        self.create_open = true;
    }

    pub fn close_create(&mut self) {
        self.create_open = false;
    }

    /// From the panel: a name, with or without its `#`.
    pub fn create_room(&mut self, typed: &str) -> Result<(), String> {
        self.create_as(RoomKind::Unlisted, typed)
    }

    fn create_as(&mut self, kind: RoomKind, typed: &str) -> Result<(), String> {
        let name = RoomName::parse(typed.trim()).map_err(room_name_error)?;
        self.command([Command::CreateRoom { name, kind }]);
        self.create_open = false;
        Ok(())
    }

    pub fn open_added(&mut self) {
        if let Step::Added(id) = self.phrase.step {
            self.open(id);
        }
    }

    /// The mode at this place in the composer's menu.
    pub fn choose_mode(&mut self, index: i32) {
        let Some((_, chat)) = self.shown else {
            return;
        };
        let choices = self.talk.mode_choices(&chat);
        if let Some(mode) = usize::try_from(index).ok().and_then(|i| choices.get(i)) {
            // Offered: always taken.
            let _ = self.set_mode(chat, *mode);
        }
    }

    /// Stays the mode of this conversation until changed, here and at the next
    /// starts.
    fn set_mode(&mut self, chat: RoomId, mode: MessageMode) -> Result<(), String> {
        if mode == MessageMode::Permanent && self.talk.ephemeral_only(&chat) {
            return Err("This room takes ephemeral messages only.".into());
        }
        let kept = &mut self.talk.chat(chat).mode;
        if std::mem::replace(kept, mode) != mode {
            self.command([Command::SetMode {
                conversation: chat,
                mode,
            }]);
        }
        Ok(())
    }

    /// A line typed in the conversation on screen. An error says what is wrong with it.
    pub fn submit(&mut self, line: &str) -> Result<(), String> {
        let Some((talk, chat)) = self.shown else {
            return Ok(());
        };
        let room = match talk {
            Talk::Room(room) => Some(room),
            Talk::Contact(_) => None,
        };
        let parsed = parse(line);
        let in_room = |name: &str| match room {
            Some(room) => Ok(room),
            None => Err(format!("{name} works in a room.")),
        };
        let typed = |name: &str, who: String| match who.is_empty() {
            true => Err(format!("Write: {name} nickname")),
            false => Ok(who),
        };
        match parsed {
            ParsedInput::Text(text) if text.trim().is_empty() => {}
            ParsedInput::Text(text) => self.send(talk, chat, Body::Text(text))?,
            ParsedInput::Action(text) if text.is_empty() => {
                return Err("Say what you do: /me waves".into());
            }
            ParsedInput::Action(text) => self.send(talk, chat, Body::Action(text))?,
            ParsedInput::Msg { to, text } => {
                if to.is_empty() || text.is_empty() {
                    return Err("Write: /msg nickname text".into());
                }
                let to = self.talk.find(&to)?;
                let Some(room) = self.talk.contact(&to).map(|c| c.room) else {
                    return Ok(());
                };
                self.send(Talk::Contact(to), room, Body::Text(text))?;
                self.open(to);
            }
            ParsedInput::Nick(name) => {
                let nick = Nick::parse(&name).map_err(nick_error)?;
                self.command([Command::SetNick(nick)]);
            }
            ParsedInput::SetMode(mode) => self.set_mode(chat, mode)?,
            ParsedInput::Wrong(hint) => return Err(format!("{hint}.")),
            ParsedInput::Clear if room.is_some() => {
                return Err(
                    "Erasing a room's messages here comes later. Leave the room, then forget it."
                        .into(),
                );
            }
            ParsedInput::Clear => self.ask_erase = true,
            ParsedInput::Create { kind, name } => self.create_as(kind, &name)?,
            ParsedInput::List => self.open_lobby(),
            ParsedInput::Join { name, key } => {
                let command = self.lobby.enter(false, &name, &key)?;
                self.command([command]);
            }
            ParsedInput::Knock { name, key } => {
                let command = self.lobby.enter(true, &name, &key)?;
                self.command([command]);
            }
            ParsedInput::Admit { who, key } => {
                let room = in_room("/admit")?;
                let who =
                    self.lobby
                        .find_request(&self.talk, room, &typed("/admit", who)?, &key)?;
                self.command([Command::Admit { room, who }]);
            }
            ParsedInput::Deny { who, key } => {
                let room = in_room("/deny")?;
                let who = self
                    .lobby
                    .find_request(&self.talk, room, &typed("/deny", who)?, &key)?;
                self.command([Command::Deny { room, who }]);
            }
            ParsedInput::Ignore(who) => {
                let typed = typed("/ignore", who)?;
                // Someone of the room on screen, else one of the contacts.
                // A contact only when nobody in the room is called so.
                let who = match room {
                    Some(room) => match self.talk.match_member(&room, &typed)? {
                        Some(who) => who,
                        None => self.talk.find(&typed).or_else(|_| {
                            // Says why nobody in the room is meant.
                            self.talk.find_member(&room, &typed)
                        })?,
                    },
                    None => self.talk.find(&typed)?,
                };
                self.command([Command::Ignore(who)]);
            }
            ParsedInput::Unignore(who) => {
                let typed = typed("/unignore", who)?;
                let found = self.talk.find_person(self.talk.ignored_people(), &typed)?;
                let who = found.ok_or_else(|| format!("You are not ignoring {typed}."))?;
                self.command([Command::Unignore(who)]);
            }
            ParsedInput::Part => {
                let room = in_room("/part")?;
                if !self.talk.room_writable(&room) {
                    return Err("You are not in this room any more.".into());
                }
                if let Some(why) = self.talk.cannot_leave(&room) {
                    return Err(why);
                }
                // Typed, it is meant: only the owner is asked what comes next.
                match self.talk.owns(&room) {
                    true => self.ask_leave = true,
                    false => self.command([Command::LeaveRoom(room)]),
                }
            }
            ParsedInput::Invite(None) => {
                let room = in_room("/invite")?;
                if !self.talk.staff(&room) {
                    return Err("Only the owner and the moderators invite people here.".into());
                }
                self.open_invite();
            }
            ParsedInput::Invite(Some(who)) => {
                let room = in_room("/invite")?;
                let who = self.talk.find(&who)?;
                self.command([Command::Invite { room, who }]);
            }
            ParsedInput::Op(who) => self.change(in_room("/op")?, typed("/op", who)?, RoomOp::Op)?,
            ParsedInput::Deop(who) => {
                self.change(in_room("/deop")?, typed("/deop", who)?, RoomOp::Deop)?;
            }
            ParsedInput::Kick(who) => {
                self.change(in_room("/kick")?, typed("/kick", who)?, RoomOp::Kick)?;
            }
            ParsedInput::Owner(who) => {
                self.change(in_room("/owner")?, typed("/owner", who)?, RoomOp::Transfer)?;
            }
            ParsedInput::Mute(who) => {
                let room = in_room("/mute")?;
                let who = self.talk.find_member(&room, &typed("/mute", who)?)?;
                self.command([Command::Mute { room, who }]);
            }
            ParsedInput::Ban(who) => {
                let room = in_room("/ban")?;
                let who = self.talk.find_member(&room, &typed("/ban", who)?)?;
                let nick = self.talk.card_nick(&room, &who);
                let Some(nick) = nick else {
                    return Ok(());
                };
                self.command([Command::ChangeRoom {
                    room,
                    op: RoomOp::Ban { who, nick },
                }]);
            }
            ParsedInput::Unban(who) => {
                let room = in_room("/unban")?;
                let who = self.talk.find_banned(&room, &typed("/unban", who)?)?;
                self.command([Command::ChangeRoom {
                    room,
                    op: RoomOp::Unban(who),
                }]);
            }
            ParsedInput::Topic(text) => {
                let room = in_room("/topic")?;
                let topic = Topic::parse(&text).map_err(topic_error)?;
                self.command([Command::ChangeRoom {
                    room,
                    op: RoomOp::Topic(topic),
                }]);
            }
            ParsedInput::Unknown(name) => {
                return Err(format!(
                    "There is no command {name}. To send this line as it is, start it with a space."
                ));
            }
        }
        Ok(())
    }

    /// A change about one member, named as typed.
    fn change(
        &mut self,
        room: RoomId,
        typed: String,
        op: fn(PublicIdentity) -> RoomOp,
    ) -> Result<(), String> {
        let who = self.talk.find_member(&room, &typed)?;
        self.command([Command::ChangeRoom { room, op: op(who) }]);
        Ok(())
    }

    /// The core shows the message in return. It would refuse one too long, but the text
    /// would be gone.
    fn send(&mut self, talk: Talk, chat: RoomId, body: Body) -> Result<(), String> {
        let (Body::Text(text) | Body::Action(text)) = &body;
        let public = match talk {
            Talk::Room(room) => self.talk.public_view(&room).is_some(),
            Talk::Contact(_) => false,
        };
        if public && text.chars().count() > MAX_PUBLIC_CHARS {
            return Err("The message is too long: 300 characters at most in a public room.".into());
        }
        if text.len() > MAX_TEXT_BYTES {
            return Err("The message is too long.".into());
        }
        let to = match talk {
            Talk::Contact(id) if !self.talk.can_write(&id) => {
                return Err(UserError::ContactOffline.to_string());
            }
            Talk::Contact(id) => Target::Contact(id),
            Talk::Room(room) => match self.talk.room_blocked(&room, self.clock.wall()) {
                Some(why) => return Err(why),
                None if self.talk.room_writable(&room) => Target::Room(room),
                None => return Err("You are not in this room any more.".into()),
            },
        };
        let mode = self.talk.mode_of(chat);
        self.command([Command::Send { to, mode, body }]);
        Ok(())
    }

    /// Asked first by the window.
    /// False, with why, when the room cannot be left.
    pub fn leave(&mut self) -> Result<(), String> {
        if let Some((Talk::Room(room), _)) = self.shown {
            if let Some(why) = self.talk.cannot_leave(&room) {
                return Err(why);
            }
            self.command([Command::LeaveRoom(room)]);
        }
        Ok(())
    }

    /// Asked first by the window.
    pub fn forget(&mut self) {
        if let Some((Talk::Room(room), _)) = self.shown {
            self.command([Command::ForgetRoom(room)]);
        }
    }

    pub fn rename(&mut self, name: &str) -> Result<(), String> {
        let name = Nick::parse(name.trim()).map_err(nick_error)?;
        if let Some((Talk::Contact(id), _)) = self.shown {
            self.command([Command::RenameContact(id, name)]);
        }
        Ok(())
    }

    pub fn remove(&mut self, erase: bool) {
        if let Some((Talk::Contact(id), _)) = self.shown {
            self.command([Command::RemoveContact { id, erase }]);
        }
    }

    /// Asked first by the window.
    pub fn erase(&mut self) {
        if let Some((Talk::Contact(_), room)) = self.shown {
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
        self.lobby.open = false;
        self.phrase_open = true;
        self.create_open = false;
        self.panel.close();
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
        // One that would have brought into a room goes back to it.
        if self.phrase.room.is_some() {
            self.phrase_open = false;
        }
        let command = self.phrase.give_up();
        self.command(command);
    }

    // A room's tools, about the room chosen on the left.

    fn current_room(&self) -> Option<RoomId> {
        match self.talk.talk() {
            Some(Talk::Room(room)) => Some(room),
            _ => None,
        }
    }

    pub fn open_invite(&mut self) {
        if let Some(room) = self.current_room() {
            self.lobby.open = false;
            self.close_phrase();
            self.create_open = false;
            self.panel.open_invite(&self.talk, room);
        }
    }

    pub fn close_invite(&mut self) {
        self.panel.close_invite();
    }

    pub fn invite_at(&mut self, index: i32) {
        let command = self.panel.invite_at(&self.talk, index);
        self.command(command);
    }

    /// From "Invite to #family": the passphrase panel, named after the room.
    pub fn create_room_phrase(&mut self) {
        let Some(room) = self.panel.take_inviting() else {
            return;
        };
        let Some(name) = self.talk.room_view(&room).map(|r| r.name.clone()) else {
            return;
        };
        self.phrase_open = true;
        let commands = self.phrase.create_for(room, name);
        self.command(commands);
    }

    pub fn open_settings(&mut self) {
        if let Some(room) = self.current_room() {
            self.lobby.open = false;
            self.close_phrase();
            self.create_open = false;
            self.panel.open_settings(&self.talk, room);
        }
    }

    pub fn close_settings(&mut self) {
        self.panel.close_settings();
    }

    pub fn toggle_ephemeral(&mut self) {
        let command = self.panel.toggle_ephemeral(&self.talk, self.clock.wall());
        self.command(command);
    }

    pub fn toggle_history(&mut self) {
        let command = self.panel.toggle_history(&self.talk);
        self.command(command);
    }

    pub fn toggle_listed(&mut self) {
        let command = self.panel.toggle_listed(&self.talk);
        self.command(command);
    }

    pub fn toggle_moderator_required(&mut self) {
        let command = self.panel.toggle_moderator_required(&self.talk);
        self.command(command);
    }

    /// The lifetime at this place in the settings, from the shortest.
    pub fn set_max_lifetime(&mut self, index: i32) {
        let command = self.panel.set_max_lifetime(&self.talk, index);
        self.command(command);
    }

    pub fn save_topic(&mut self, typed: &str) -> Result<(), String> {
        let command = self.panel.save_topic(&self.talk, typed)?;
        self.command(command);
        Ok(())
    }

    pub fn unban_at(&mut self, index: i32) {
        let command = self.panel.unban_at(&self.talk, index);
        self.command(command);
    }

    /// The member at this place on the right, in the room on screen.
    pub fn open_member(&mut self, index: i32) {
        if let Some((Talk::Room(room), _)) = self.shown {
            self.panel.open_member(&self.talk, room, index);
        }
    }

    pub fn close_menu(&mut self) {
        self.panel.close_menu();
    }

    pub fn act(&mut self, index: i32) {
        if let Some((Talk::Room(room), _)) = self.shown {
            let command = self.panel.act(&self.talk, room, index);
            self.command(command);
        }
    }

    pub fn confirmed(&mut self) {
        match self.shown {
            Some((Talk::Room(room), _)) => {
                let command = self.panel.confirmed(&self.talk, room);
                self.command(command);
            }
            _ => self.panel.kept(),
        }
    }

    pub fn kept(&mut self) {
        self.panel.kept();
    }

    pub fn join_invite(&mut self, index: i32) {
        let command = self.panel.join_at(index);
        self.command(command);
    }

    pub fn decline_invite(&mut self, index: i32) {
        let command = self.panel.decline_at(index);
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

        if let Some((Talk::Room(room), _)) = self.shown {
            self.show_blocked(ui, room);
        }
        let rows = match self.shown {
            Some((talk, _)) => self.talk.message_rows(talk, now, self.chosen),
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

    /// The composer of a room, greyed with the reason while nothing can be
    /// written in it: closed, or muted until a time that passes on its own.
    fn show_blocked(&self, ui: &AppWindow, room: RoomId) {
        let view = ui.global::<TalkView>();
        let blocked = self.talk.room_blocked(&room, self.clock.wall());
        view.set_can_write(blocked.is_none());
        view.set_blocked(blocked.unwrap_or_default().into());
    }

    fn refresh_talk(&mut self, ui: &AppWindow) {
        let view = ui.global::<TalkView>();
        self.panel.check(&self.talk, self.current_room());
        let covered =
            self.phrase_open || self.create_open || self.panel.covers() || self.lobby.open;
        let current = self.talk.talk().filter(|_| !covered);
        let open = current.and_then(|talk| Some((talk, self.talk.chat_of(talk)?)));
        if open != self.shown {
            if let Some((talk, room)) = self.shown.take() {
                // Of a contact just removed, or a room forgotten: gone with them.
                if self.talk.chat_of(talk).is_some() {
                    self.talk.chat(room).draft = view.get_draft();
                }
            }
            let draft = open.map(|(_, room)| self.talk.chat(room).draft.clone());
            view.set_draft(draft.unwrap_or_default());
            view.set_asking(Asking::Nothing);
            view.set_members_open(false);
            view.set_choosing_mode(false);
            view.set_opened(view.get_opened().wrapping_add(1));
            self.shown = open;
            self.chosen = None;
            self.panel.leave_room();
        }
        if std::mem::take(&mut self.ask_erase) && open.is_some() {
            view.set_asking(Asking::Erase);
        }
        if std::mem::take(&mut self.ask_leave) && open.is_some() {
            view.set_asking(Asking::Leave);
        }
        let mut full = Vec::new();
        if let Some((_, room)) = open {
            self.talk.read(room);
            let shown = self.talk.chat(room);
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
            let mode = self.talk.mode_of(room);
            let choices = self.talk.mode_choices(&room).into_iter().map(spell_mode);
            let choices: Vec<SharedString> = choices.map(SharedString::from).collect();
            view.set_older(self.talk.chat(room).older);
            view.set_mode_locked(self.talk.ephemeral_only(&room));
            view.set_permanent(mode == MessageMode::Permanent);
            view.set_mode_text(spell_mode(mode).into());
            view.set_mode_choices(ModelRc::new(VecModel::from(choices)));
        }
        view.set_full(full.join(" ").into());
        view.set_open(open.is_some());
        view.set_creating(self.create_open);
        view.set_alone(self.talk.is_empty());
        let public = matches!(open, Some((_, id)) if self.talk.public_view(&id).is_some());
        view.set_public_room(public);
        let mut members = Vec::new();
        match open.map(|(talk, _)| talk) {
            Some(Talk::Contact(_)) | None => {
                if let Some(contact) = self.talk.current() {
                    view.set_name(contact.local_name.as_str().into());
                    view.set_label(self.talk.label(contact).into());
                    view.set_key(slint::format!("{}", contact.fingerprint));
                    view.set_online(contact.online);
                    view.set_can_write(self.talk.can_write(&contact.identity));
                    view.set_blocked(UserError::ContactOffline.to_string().into());
                }
                view.set_room(false);
                view.set_ended(SharedString::default());
                view.set_writable(true);
                view.set_forgettable(false);
            }
            Some(Talk::Room(room)) => {
                let (name, about) = self.talk.room_header(&room);
                view.set_name(name.as_str().into());
                view.set_label(name.as_str().into());
                view.set_about(about.into());
                view.set_room(true);
                view.set_ended(self.talk.room_ended(&room).unwrap_or_default().into());
                view.set_writable(self.talk.room_writable(&room));
                self.show_blocked(ui, room);
                view.set_forgettable(self.talk.forgettable(&room));
                view.set_forget_question(self.talk.forget_question(&room).into());
                let leave = self.talk.leave_question(&room).unwrap_or_default();
                view.set_leave_question(leave.into());
                view.set_may_leave(self.talk.cannot_leave(&room).is_none());
                let count = self.talk.member_count(&room);
                view.set_member_count(i32::try_from(count).unwrap_or(i32::MAX));
                members = self.talk.member_rows(&room);
            }
        }
        let selected = open.map(|(talk, _)| talk);
        update(&self.rooms, self.talk.room_rows(selected));
        update(&self.contacts, self.talk.contact_rows(selected));
        update(&self.public_rooms, self.talk.public_rows(selected));
        update(&self.members, members);
        self.panel.refresh(ui, &self.talk, self.current_room());
        let shown = open.map(|(_, room)| room);
        self.lobby.refresh(ui, &self.talk, shown);
    }

    fn refresh_phrase(&mut self, ui: &AppWindow) {
        let view = ui.global::<PhraseView>();
        view.set_open(self.phrase_open);
        if matches!(self.phrase.step, Step::Start) {
            self.phrase.forget_room();
        }
        let room = self.phrase.room_name.as_ref().map(RoomName::to_string);
        view.set_room(room.unwrap_or_default().into());
        view.set_inviting(self.phrase.inviting());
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
pub(crate) fn update<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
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

fn room_name_error(error: akiba_proto::room::RoomNameError) -> &'static str {
    use akiba_proto::room::RoomNameError;
    match error {
        RoomNameError::Empty => "Choose a name for the room.",
        RoomNameError::TooLong => "The name of the room is too long: 32 characters at most.",
        RoomNameError::ForbiddenChar(_) => {
            "In the name of a room, only letters, digits, - and _ are allowed."
        }
        RoomNameError::Misleading => {
            "This name could pass for another: use letters of one alphabet, none hidden."
        }
    }
}

pub(crate) fn topic_error(error: TopicError) -> &'static str {
    match error {
        TopicError::TooLong => "The topic is too long: 200 characters at most.",
        TopicError::ControlChar => "A topic cannot hold control characters.",
    }
}
