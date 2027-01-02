//! The lobby and the public rooms: what the directory lists, what a room asks its staff,
//! and how a room anyone may enter is shown.
//!
//! Every name, topic and nickname here comes from the network. It is handed to the
//! window as plain text, and a person is always named with their fingerprint. Nothing
//! of it is written to the disk; what is hidden is hidden until Akiba closes.

use std::collections::HashSet;
use std::rc::Rc;

use akiba_core::directory::Entry;
use akiba_core::events::{Command, ContactView, KnockView, PublicRoomView, RequestView, UserError};
use akiba_proto::identity::{Fingerprint, Nick, PublicIdentity};
use akiba_proto::listing::{ListingId, ListingKind};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::room::RoomName;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::conversations::{Conversations, Talk, day_and_time};
use crate::main_screen::update;
use crate::{AppWindow, LobbyRow, LobbyView, RequestRow, RoomRow};

/// The most authors of one public room remembered, to name them in a command.
const MAX_AUTHORS: usize = 1000;

/// The public rooms' half of [`Conversations`].
impl Conversations {
    /// The whole list of the public rooms this profile is in. What was being sent to
    /// one that is gone will not go.
    pub fn set_public(&mut self, mut rooms: Vec<PublicRoomView>) {
        rooms.sort_by_cached_key(|r| (r.name.as_str().to_lowercase(), r.room.0));
        let gone: Vec<RoomId> = (self.public.iter())
            .map(|r| r.room)
            .filter(|id| !rooms.iter().any(|r| r.room == *id))
            .collect();
        self.public = rooms;
        for id in gone {
            self.give_up_sending(id);
        }
        self.keep_current();
    }

    pub fn public_view(&self, id: &RoomId) -> Option<&PublicRoomView> {
        self.public.iter().find(|r| r.room == *id)
    }

    /// The room at this place in [`Conversations::public_rows`].
    pub fn public_at(&self, index: i32) -> Option<RoomId> {
        let index = usize::try_from(index).ok()?;
        Some(self.public.get(index)?.room)
    }

    /// A public room is always told apart by its owner: anyone may take its name.
    pub fn public_rows(&self, selected: Option<Talk>) -> Vec<RoomRow> {
        let row = |room: &PublicRoomView| {
            let key = format!("owner #{}", room.owner.fingerprint());
            let unread = self.unread(&room.room);
            let mut label = format!("{}, {key}, public room", room.name);
            if unread > 0 {
                label = format!("{label}, {unread} new");
            }
            RoomRow {
                name: room.name.to_string().into(),
                key: key.into(),
                state: SharedString::default(),
                label: label.into(),
                unread,
                selected: selected == Some(Talk::Room(room.room)),
            }
        };
        self.public.iter().map(row).collect()
    }

    /// `#garden`, then `owner #a3f9c2e1 · public room · 3 present · topic: ...`.
    pub(crate) fn public_header(&self, room: &PublicRoomView) -> (String, String) {
        let mut about = vec![
            format!("owner #{}", room.owner.fingerprint()),
            "public room".into(),
            format!("{} present", room.present),
        ];
        if !room.topic.as_str().is_empty() {
            about.push(format!("topic: {}", room.topic.as_str()));
        }
        (room.name.to_string(), about.join(" · "))
    }

    /// Whoever writes in a public room: the own nickname, a contact's name on this
    /// computer, else the nickname they are known by, always with their fingerprint.
    pub(crate) fn public_name(&self, who: &PublicIdentity, own: bool) -> String {
        if own {
            let me = self.me.as_ref().map(Nick::to_string);
            return me.unwrap_or_else(|| "me".into());
        }
        if let Some(contact) = self.contact(who) {
            return self.label(contact);
        }
        match self.nicks.get(who) {
            Some(nick) => format!("{nick}#{}", who.fingerprint()),
            None => format!("#{}", who.fingerprint()),
        }
    }

    pub(crate) fn heard(&mut self, room: RoomId, who: PublicIdentity) {
        let authors = self.authors.entry(room).or_default();
        if authors.len() < MAX_AUTHORS && !authors.contains(&who) {
            authors.push(who);
        }
    }

    /// The nickname a ban keeps of someone whose card this profile never saw.
    pub fn known_nick(&self, who: &PublicIdentity) -> Option<Nick> {
        let known = self.nicks.get(who).cloned();
        known.or_else(|| Nick::parse(&who.fingerprint().to_string()).ok())
    }

    /// Whoever was heard in this public room as `sam`, `sam#a3f9` or `#a3f9`.
    pub(crate) fn find_author(&self, id: &RoomId, typed: &str) -> Result<PublicIdentity, String> {
        let found = self.match_author(id, typed)?;
        found.ok_or_else(|| format!("{typed} has not written in this room."))
    }

    pub(crate) fn match_author(
        &self,
        id: &RoomId,
        typed: &str,
    ) -> Result<Option<PublicIdentity>, String> {
        let heard = self.authors.get(id).into_iter().flatten().copied();
        self.find_person(heard, typed)
    }

    /// A contact who is called like this and is not `who`: the name alone may
    /// mean them, so the fingerprint must say which.
    pub(crate) fn contact_called(&self, name: &Nick, who: &PublicIdentity) -> Option<&ContactView> {
        let mut others = self.contacts.iter().filter(|c| c.identity != *who);
        others.find(|c| c.local_name.looks_like(name))
    }

    /// Never a guess: several that match are named for the person to choose.
    pub(crate) fn find_person(
        &self,
        people: impl Iterator<Item = PublicIdentity>,
        typed: &str,
    ) -> Result<Option<PublicIdentity>, String> {
        let (name, prefix) = match typed.split_once('#') {
            Some((name, prefix)) => (name, Some(prefix)),
            None => (typed, None),
        };
        let nick = Nick::parse(name).or_else(|_| Nick::from_saved(name)).ok();
        if nick.is_none() && (!name.is_empty() || prefix.is_none()) {
            return Ok(None);
        }
        let matching: Vec<_> = people
            .filter(|who| {
                let contact = self.contact(who).map(|c| &c.local_name);
                let known = [contact, self.nicks.get(who)];
                let named = nick
                    .as_ref()
                    .is_none_or(|nick| known.into_iter().flatten().any(|k| k.looks_like(nick)));
                let key = |p| who.fingerprint().matches_prefix(p).unwrap_or(false);
                named && prefix.is_none_or(key)
            })
            .collect();
        match matching.as_slice() {
            [] => Ok(None),
            [one] => {
                let contact = nick.as_ref().filter(|_| prefix.is_none());
                match contact.and_then(|name| self.contact_called(name, one)) {
                    Some(contact) => Err(format!(
                        "Which one? {} has not written in this room. To name this one, write {name}#{}.",
                        self.label(contact),
                        one.fingerprint()
                    )),
                    None => Ok(Some(*one)),
                }
            }
            several => {
                let names = several.iter().map(|who| self.public_name(who, false));
                let names: Vec<_> = names.collect();
                Err(format!("Which one? Write {}.", names.join(" or ")))
            }
        }
    }

    /// Why nothing can be written in a public room now.
    pub(crate) fn public_blocked(&self, room: &PublicRoomView, now: Timestamp) -> Option<String> {
        if let Some(until) = self.muted.get(&room.room).filter(|until| now < **until) {
            return Some(muted_until(*until));
        }
        (!room.open).then(|| UserError::RoomClosed.to_string())
    }

    pub fn set_muted(&mut self, room: RoomId, until: Timestamp) {
        self.muted.insert(room, until);
    }

    pub fn set_ignored(&mut self, ignored: Vec<PublicIdentity>) {
        self.ignored = ignored.into_iter().collect();
    }

    pub fn ignored_people(&self) -> impl Iterator<Item = PublicIdentity> + '_ {
        self.ignored.iter().copied()
    }
}

pub(crate) fn muted_until(until: Timestamp) -> String {
    let (_, time) = day_and_time(until);
    format!("You are muted in this room until {time}")
}

/// Why a name typed after `/join` or `/knock` does not say which room.
pub fn which_room(entries: &[Entry]) -> String {
    let names: Vec<_> = entries.iter().map(owner_key).collect();
    format!(
        "Several rooms have this name, of {}. Add the start of the fingerprint: /join #name a3f9.",
        names.join(" and of ")
    )
}

/// `sam#a3f9c2e1`, the owner of a listed room.
fn owner_key(entry: &Entry) -> String {
    let listing = &entry.listing;
    format!("{}#{}", listing.owner_nick, listing.owner.fingerprint())
}

/// What the button of a listed room does.
pub enum Pressed {
    /// Already in it.
    Open(RoomId),
    Ask(Box<Command>),
}

/// What the lobby screen shows, and the requests of the room on screen.
pub struct Lobby {
    pub open: bool,
    entries: Vec<Entry>,
    /// For this run of Akiba only.
    hidden: HashSet<ListingId>,
    knocks: Vec<KnockView>,
    requests: Vec<RequestView>,
    /// Who floods which room.
    flooders: Vec<(RoomId, PublicIdentity)>,
    status: SharedString,
    /// The listing of each row shown, and the person of each request.
    listed: Vec<ListingId>,
    asking: Vec<(RoomId, PublicIdentity)>,
    rows: Rc<VecModel<LobbyRow>>,
    request_rows: Rc<VecModel<RequestRow>>,
}

impl Lobby {
    pub fn new(ui: &AppWindow) -> Lobby {
        let rows = Rc::<VecModel<_>>::default();
        let request_rows = Rc::<VecModel<_>>::default();
        let view = ui.global::<LobbyView>();
        view.set_rows(ModelRc::from(rows.clone()));
        view.set_requests(ModelRc::from(request_rows.clone()));
        Lobby {
            open: false,
            entries: Vec::new(),
            hidden: HashSet::new(),
            knocks: Vec::new(),
            requests: Vec::new(),
            flooders: Vec::new(),
            status: SharedString::default(),
            listed: Vec::new(),
            asking: Vec::new(),
            rows,
            request_rows,
        }
    }

    pub fn set_entries(&mut self, entries: Vec<Entry>) {
        self.entries = entries;
    }

    pub fn set_knocks(&mut self, knocks: Vec<KnockView>) {
        self.knocks = knocks;
    }

    pub fn set_requests(&mut self, requests: Vec<RequestView>) {
        self.requests = requests;
    }

    pub fn set_status(&mut self, status: &str) {
        self.status = status.into();
    }

    pub fn flooded(&mut self, room: RoomId, who: PublicIdentity) {
        self.flooders.retain(|(other, _)| *other != room);
        self.flooders.push((room, who));
    }

    /// Who floods this room, until the person answers.
    pub fn flooder(&self, room: &RoomId) -> Option<PublicIdentity> {
        let found = self.flooders.iter().find(|(other, _)| other == room);
        found.map(|(_, who)| *who)
    }

    pub fn answered(&mut self, room: &RoomId) {
        self.flooders.retain(|(other, _)| other != room);
    }

    /// The button of the row at this place: join, ask to, or open what is joined.
    pub fn act(&self, talk: &Conversations, index: i32) -> Option<Pressed> {
        let entry = self.entry_at(index)?;
        if let Some(room) = self.joined(talk, entry) {
            return Some(Pressed::Open(room));
        }
        if self.knocked(entry) {
            return None;
        }
        // The listing of this row: a name and a fingerprint may be another's too.
        let id = entry.listing.id;
        Some(Pressed::Ask(Box::new(match entry.listing.kind {
            ListingKind::Public => Command::JoinListing(id),
            ListingKind::Listed => Command::KnockListing(id),
        })))
    }

    pub fn hide(&mut self, index: i32) {
        if let Some(id) = usize::try_from(index).ok().and_then(|i| self.listed.get(i)) {
            self.hidden.insert(*id);
        }
    }

    /// `/join` and `/knock`: which listed room of this name, by the start of its
    /// owner's fingerprint when there are several.
    pub fn enter(&self, knock: bool, name: &str, key: &str) -> Result<Command, String> {
        let (command, wanted) = match knock {
            true => ("/knock", ListingKind::Listed),
            false => ("/join", ListingKind::Public),
        };
        if name.is_empty() {
            return Err(format!("Write: {command} #name"));
        }
        let name = RoomName::parse(name).map_err(|_| format!("{name} is not a room's name."))?;
        let key = key.trim_start_matches('#');
        let named = self.entries.iter().filter(|e| e.listing.name == name);
        let named: Vec<_> = named.collect();
        let both = [ListingKind::Public, ListingKind::Listed]
            .iter()
            .all(|kind| named.iter().any(|e| e.listing.kind == *kind));
        if both && key.is_empty() {
            let of = |kind| {
                let found = named.iter().filter(|e| e.listing.kind == kind);
                let names: Vec<_> = found.map(|e| owner_key(e)).collect();
                names.join(" or of ")
            };
            return Err(format!(
                "Which one? {name} is public of {} and private of {}. Write /join {name} or /knock {name}, and the start of the fingerprint.",
                of(ListingKind::Public),
                of(ListingKind::Listed)
            ));
        }
        let candidates: Vec<&Entry> = (named.iter().copied())
            .filter(|e| e.listing.kind == wanted)
            .filter(|e| {
                let owner = e.listing.owner.fingerprint();
                key.is_empty() || owner.matches_prefix(key).unwrap_or(false)
            })
            .collect();
        let owner: Option<Fingerprint> = match candidates.as_slice() {
            [] if !key.is_empty() => {
                return Err(format!("No listed {name} has an owner with #{key}."));
            }
            // The core says there is none.
            [] if named.is_empty() => None,
            [] if knock => return Err(format!("{name} is public: use /join {name}.")),
            [] => return Err(format!("{name} is private: use /knock {name}.")),
            [one] => (!key.is_empty()).then(|| one.listing.owner.fingerprint()),
            several => {
                let names: Vec<_> = several.iter().map(|e| owner_key(e)).collect();
                return Err(format!(
                    "Which one? {name} of {}. Write {command} {name} and the start of the fingerprint.",
                    names.join(" or of ")
                ));
            }
        };
        Ok(match knock {
            true => Command::Knock { name, owner },
            false => Command::Join { name, owner },
        })
    }

    /// `/admit` and `/deny`: the request of this room named `sam`, or `sam` then the
    /// start of the fingerprint.
    pub fn find_request(
        &self,
        talk: &Conversations,
        room: RoomId,
        who: &str,
        key: &str,
    ) -> Result<PublicIdentity, String> {
        let (name, prefix) = who.split_once('#').unwrap_or((who, key));
        let nick = Nick::parse(name).ok();
        let matching: Vec<&RequestView> = (self.requests.iter())
            .filter(|r| r.room == room)
            .filter(|r| nick.as_ref().is_some_and(|nick| r.nick.looks_like(nick)))
            .filter(|r| {
                let found = r.who.fingerprint().matches_prefix(prefix);
                prefix.is_empty() || found.unwrap_or(false)
            })
            .collect();
        match matching.as_slice() {
            [] => Err(format!("{name} has not asked to join this room.")),
            [one] => {
                let contact = nick.as_ref().filter(|_| prefix.is_empty());
                match contact.and_then(|name| talk.contact_called(name, &one.who)) {
                    Some(contact) => Err(format!(
                        "Which one? {} has not asked to join. To answer this one, write {}#{}.",
                        talk.label(contact),
                        one.nick,
                        one.who.fingerprint()
                    )),
                    None => Ok(one.who),
                }
            }
            several => {
                let names = several
                    .iter()
                    .map(|r| format!("{}#{}", r.nick, r.who.fingerprint()));
                let names: Vec<_> = names.collect();
                Err(format!(
                    "Which one? {}. Write the name and the start of the fingerprint.",
                    names.join(" or ")
                ))
            }
        }
    }

    /// The request at this place in the room on screen.
    pub fn request_at(&self, index: i32) -> Option<(RoomId, PublicIdentity)> {
        let index = usize::try_from(index).ok()?;
        self.asking.get(index).copied()
    }

    /// The owners of the listed rooms, by the nickname they sign with.
    pub fn owners(&self) -> impl Iterator<Item = (PublicIdentity, &Nick)> {
        let listed = self.entries.iter().map(|e| &e.listing);
        listed.map(|l| (l.owner, &l.owner_nick))
    }

    pub fn refresh(&mut self, ui: &AppWindow, talk: &Conversations, room: Option<RoomId>) {
        let view = ui.global::<LobbyView>();
        view.set_open(self.open);
        view.set_status(self.status.clone());

        self.listed.clear();
        let mut rows = Vec::new();
        for entry in &self.entries {
            if self.hidden.contains(&entry.listing.id) {
                continue;
            }
            self.listed.push(entry.listing.id);
            rows.push(self.row(talk, entry));
        }
        update(&self.rows, rows);

        self.asking.clear();
        let mut requests = Vec::new();
        for request in self.requests.iter().filter(|r| Some(r.room) == room) {
            let name = format!("{}#{}", request.nick, request.who.fingerprint());
            self.asking.push((request.room, request.who));
            requests.push(RequestRow {
                text: format!("{name} asks to join.").into(),
                admit_label: format!("Admit {name}").into(),
                deny_label: format!("Deny {name}").into(),
            });
        }
        update(&self.request_rows, requests);

        let flooder = room.and_then(|room| self.flooder(&room));
        let flooder = flooder.map(|who| talk.public_name(&who, false));
        let flooder = SharedString::from(flooder.unwrap_or_default());
        if view.get_suggestion() != flooder {
            view.set_confirming(false);
            view.set_suggestion(flooder);
        }
    }

    fn entry_at(&self, index: i32) -> Option<&Entry> {
        let id = self.listed.get(usize::try_from(index).ok()?)?;
        self.entries.iter().find(|e| e.listing.id == *id)
    }

    fn joined(&self, talk: &Conversations, entry: &Entry) -> Option<RoomId> {
        match entry.listing.kind {
            ListingKind::Public => {
                let room = RoomId::public(&entry.listing.id);
                talk.public_view(&room).map(|r| r.room)
            }
            ListingKind::Listed => talk.room_of(&entry.listing.name, &entry.listing.owner),
        }
    }

    fn knocked(&self, entry: &Entry) -> bool {
        self.knocks.iter().any(|k| k.listing == entry.listing.id)
    }

    /// Whether another room shown bears the same name and owner fingerprint: a
    /// fingerprint is short enough to be ground to that.
    fn has_twin(&self, entry: &Entry) -> bool {
        let (name, mark) = (&entry.listing.name, entry.listing.owner.fingerprint());
        self.entries.iter().any(|other| {
            other.listing.id != entry.listing.id
                && !self.hidden.contains(&other.listing.id)
                && other.listing.name == *name
                && other.listing.owner.fingerprint() == mark
        })
    }

    fn row(&self, talk: &Conversations, entry: &Entry) -> LobbyRow {
        let listing = &entry.listing;
        let public = listing.kind == ListingKind::Public;
        let present = public.then(|| {
            let joined = talk.public_view(&RoomId::public(&listing.id));
            let said = entry.announcers.iter().filter_map(|b| b.present);
            joined.map(|r| r.present).or(said.max().map(usize::from))
        });
        let present = present.flatten().filter(|present| *present > 0);
        let action = if self.joined(talk, entry).is_some() {
            "Open"
        } else if public {
            "Join"
        } else if self.knocked(entry) {
            "Asked"
        } else {
            "Ask to join"
        };
        let name = &listing.name;
        let mut owner = owner_key(entry);
        if self.has_twin(entry) {
            let key = listing.owner.to_bytes();
            let key: String = key[..8].iter().map(|byte| format!("{byte:02x}")).collect();
            owner = format!("{owner}, same fingerprint as another room, key {key}");
        }
        LobbyRow {
            name: name.to_string().into(),
            kind: if public { "Public" } else { "Private" }.into(),
            present: present
                .map(|count| format!("{count} present"))
                .unwrap_or_default()
                .into(),
            topic: listing.topic.as_str().into(),
            owner: owner.as_str().into(),
            state: if entry.online { "Online" } else { "offline" }.into(),
            action: action.into(),
            action_label: format!("{action} {name}, owner {owner}").into(),
            hide_label: format!("Hide {name}, owner {owner}").into(),
        }
    }
}
