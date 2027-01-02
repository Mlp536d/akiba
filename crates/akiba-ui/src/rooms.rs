//! The private rooms' half of [`Conversations`]: who is in which room, with which role,
//! how each one is named, and what the window says of a room.

use akiba_core::events::{RoomMember, RoomView, UserError};
use akiba_core::rooms::RoomStatus;
use akiba_proto::identity::{Nick, PublicIdentity};
use akiba_proto::message::{Lifetime, MessageMode, RoomId, Timestamp, clamp};
use akiba_proto::room::{OpRecord, Role, RoomName, RoomOp};
use slint::SharedString;

use crate::conversations::{Conversations, LIFETIMES, Talk, day_and_time, spell_lifetime};
use crate::{MemberRow, RoomRow};

/// What the window says of a room the person cannot read.
pub const UNREADABLE: &str = "This room does not read back from your profile. Akiba keeps its data as it is, encrypted, and shows nothing of it.";

impl Conversations {
    /// The whole list, as the core sends it after every change.
    pub fn set_rooms(&mut self, mut rooms: Vec<RoomView>) {
        rooms.sort_by_cached_key(|r| (r.name.as_str().to_lowercase(), r.room.0));
        for room in &rooms {
            for member in &room.members {
                self.nicks.insert(member.identity, member.nick.clone());
                if member.role == Role::Owner {
                    self.owners.insert(room.room, member.identity);
                }
            }
            for ban in &room.bans {
                self.nicks
                    .entry(ban.who)
                    .or_insert_with(|| ban.nick.clone());
            }
        }
        for room in &rooms {
            let max = room.settings.max_lifetime;
            if max < self.max_lifetime(&room.room) {
                self.shorten(room.room, max);
            }
        }
        self.rooms = rooms;
        self.keep_current();
    }

    pub fn set_unreadable(&mut self, rooms: Vec<RoomId>) {
        self.unreadable = rooms;
        self.keep_current();
    }

    /// A room forgotten or left closes.
    pub(crate) fn keep_current(&mut self) {
        if let Some(Talk::Room(id)) = self.current {
            let known = self.room_view(&id).is_some()
                || self.unreadable.contains(&id)
                || self.public_view(&id).is_some();
            self.current = known.then_some(Talk::Room(id));
        }
    }

    pub fn room_view(&self, id: &RoomId) -> Option<&RoomView> {
        self.rooms.iter().find(|r| r.room == *id)
    }

    pub fn is_unreadable(&self, id: &RoomId) -> bool {
        self.unreadable.contains(id)
    }

    pub fn open_room(&mut self, id: RoomId) {
        self.current = Some(Talk::Room(id));
    }

    /// The room at this place in [`Conversations::room_rows`].
    pub fn room_at(&self, index: i32) -> Option<RoomId> {
        let index = usize::try_from(index).ok()?;
        let ids = self.rooms.iter().map(|r| r.room);
        ids.chain(self.unreadable.iter().copied()).nth(index)
    }

    /// Whether another room could be taken for this one.
    fn room_ambiguous(&self, room: &RoomView) -> bool {
        let others = self.rooms.iter().filter(|r| r.room != room.room);
        others.into_iter().any(|r| names_alike(&r.name, &room.name))
    }

    /// `owner #a3f9c2e1`, when the name alone could mislead.
    fn room_key(&self, room: &RoomView) -> String {
        if !self.room_ambiguous(room) {
            return String::new();
        }
        match self.owners.get(&room.room) {
            Some(owner) => format!("owner #{}", owner.fingerprint()),
            None => format!("room #{}", short(&room.room)),
        }
    }

    pub fn room_rows(&self, selected: Option<Talk>) -> Vec<RoomRow> {
        let mut rows = Vec::new();
        for room in &self.rooms {
            let key = self.room_key(room);
            let state = match room.status {
                RoomStatus::Active => "",
                RoomStatus::Leaving => "leaving",
                RoomStatus::Left => "left",
                RoomStatus::Removed { banned: false, .. } => "removed",
                RoomStatus::Removed { banned: true, .. } => "banned",
                RoomStatus::Lost => "not in the room",
            };
            let unread = self.unread(&room.room);
            let mut label = room.name.to_string();
            for part in [key.as_str(), "private room", state] {
                if !part.is_empty() {
                    label = format!("{label}, {part}");
                }
            }
            if unread > 0 {
                label = format!("{label}, {unread} new");
            }
            rows.push(RoomRow {
                name: room.name.to_string().into(),
                key: key.into(),
                state: state.into(),
                label: label.into(),
                unread,
                selected: selected == Some(Talk::Room(room.room)),
            });
        }
        for id in &self.unreadable {
            let key = format!("#{}", short(id));
            rows.push(RoomRow {
                name: "unreadable room".into(),
                label: format!("unreadable room {key}").into(),
                key: key.into(),
                state: "unreadable".into(),
                unread: 0,
                selected: selected == Some(Talk::Room(*id)),
            });
        }
        rows
    }

    /// The private room of this name and owner.
    pub(crate) fn room_of(&self, name: &RoomName, owner: &PublicIdentity) -> Option<RoomId> {
        let mut rooms = self.rooms.iter();
        let room = rooms.find(|r| r.name == *name && self.owners.get(&r.room) == Some(owner));
        room.map(|r| r.room)
    }

    /// `#family`, then `private room · 6 members · topic: ...`.
    pub fn room_header(&self, id: &RoomId) -> (String, String) {
        if let Some(room) = self.public_view(id) {
            return self.public_header(room);
        }
        let Some(room) = self.room_view(id) else {
            return ("unreadable room".into(), format!("#{}", short(id)));
        };
        let mut about = Vec::new();
        let key = self.room_key(room);
        if !key.is_empty() {
            about.push(key);
        }
        about.push("private room".into());
        if room.status == RoomStatus::Active {
            let count = room.members.len();
            about.push(match count {
                1 => "1 member".into(),
                _ => format!("{count} members"),
            });
        }
        if !room.topic.as_str().is_empty() {
            about.push(format!("topic: {}", room.topic.as_str()));
        }
        (room.name.to_string(), about.join(" · "))
    }

    /// The name of this person here, without the key: the contact's name on this
    /// computer, the own nickname, or the one of their card.
    fn base_name(&self, room: &RoomView, who: &PublicIdentity) -> Option<Nick> {
        if *who == room.me {
            return self
                .me
                .clone()
                .or_else(|| card(room, who).map(|m| m.nick.clone()));
        }
        if let Some(contact) = self.contact(who) {
            return Some(contact.local_name.clone());
        }
        let nick = card(room, who).map(|m| &m.nick);
        nick.or_else(|| self.nicks.get(who)).cloned()
    }

    /// Whether someone else of the room, this person included, could be taken for them.
    /// The contacts count, in the room or not: a stranger's card must never pass for one
    /// of them.
    fn member_ambiguous(&self, room: &RoomView, who: &PublicIdentity, name: &Nick) -> bool {
        let others = room.members.iter().map(|m| m.identity);
        let others = others.chain([room.me]).filter(|other| other != who);
        let mut names = others.filter_map(|other| self.base_name(room, &other));
        let mut contacts = self.contacts.iter().filter(|c| c.identity != *who);
        names.any(|other| other.looks_like(name)) || contacts.any(|c| c.local_name.looks_like(name))
    }

    /// `sam`, or `sam#a3f9c2e1` when the name alone could mislead.
    pub fn who(&self, room: &RoomView, who: &PublicIdentity) -> String {
        match self.base_name(room, who) {
            Some(name) if self.member_ambiguous(room, who, &name) => {
                format!("{name}#{}", who.fingerprint())
            }
            Some(name) => name.to_string(),
            None => format!("#{}", who.fingerprint()),
        }
    }

    /// The members on the right, by role.
    pub fn member_rows(&self, id: &RoomId) -> Vec<MemberRow> {
        self.member_list(id)
            .into_iter()
            .map(|(_, row)| row)
            .collect()
    }

    /// The member at this place in [`Conversations::member_rows`]; `None` for a heading.
    pub fn member_at(&self, id: &RoomId, index: i32) -> Option<PublicIdentity> {
        let index = usize::try_from(index).ok()?;
        self.member_list(id).into_iter().nth(index)?.0
    }

    /// The rows, with whom each one is about.
    fn member_list(&self, id: &RoomId) -> Vec<(Option<PublicIdentity>, MemberRow)> {
        let Some(room) = self.room_view(id) else {
            return Vec::new();
        };
        let owner = room.members.iter().filter(|m| m.role == Role::Owner);
        let moderators = room.moderators.iter();
        let moderators = moderators.filter_map(|who| card(room, who));
        let mut members: Vec<_> = room
            .members
            .iter()
            .filter(|m| m.role == Role::Member)
            .collect();
        members.sort_by_cached_key(|m| {
            (
                self.who(room, &m.identity).to_lowercase(),
                m.identity.to_bytes(),
            )
        });
        let mut rows = Vec::new();
        let groups: [(&str, &str, &str, Vec<&RoomMember>); 3] = [
            ("Owner", "~", "owner", owner.collect()),
            ("Moderators", "@", "moderator", moderators.collect()),
            ("Members", "", "member", members),
        ];
        for (heading, sign, role, people) in groups {
            if people.is_empty() {
                continue;
            }
            let row = MemberRow {
                heading: heading.into(),
                ..MemberRow::default()
            };
            rows.push((None, row));
            for m in people {
                let name = self.who(room, &m.identity);
                let online = if m.online { "online" } else { "offline" };
                let row = MemberRow {
                    heading: SharedString::default(),
                    sign: sign.into(),
                    label: format!("{name}, {role}, {online}").into(),
                    name: name.into(),
                    online: m.online,
                    menu: !self.member_actions(id, &m.identity).is_empty(),
                };
                rows.push((Some(m.identity), row));
            }
        }
        rows
    }

    /// The nickname of this member's card.
    pub fn card_nick(&self, id: &RoomId, who: &PublicIdentity) -> Option<Nick> {
        // A public room has no member list.
        if self.public_view(id).is_some() {
            return self.known_nick(who);
        }
        card(self.room_view(id)?, who).map(|m| m.nick.clone())
    }

    pub fn member_count(&self, id: &RoomId) -> usize {
        self.room_view(id).map_or(0, |r| r.members.len())
    }

    /// The member named `sam` or `sam#a3f9`, or why there is not exactly one.
    pub fn find_member(&self, id: &RoomId, typed: &str) -> Result<PublicIdentity, String> {
        let found = self.match_member(id, typed)?;
        found.ok_or_else(|| match self.public_view(id) {
            Some(_) => format!("{typed} has not written in this room."),
            None => format!("{typed} is not in this room."),
        })
    }

    /// As [`Self::find_member`], but nobody being called so is not an error: only
    /// not being able to tell who is.
    pub(crate) fn match_member(
        &self,
        id: &RoomId,
        typed: &str,
    ) -> Result<Option<PublicIdentity>, String> {
        if self.public_view(id).is_some() {
            return self.match_author(id, typed);
        }
        let room = self
            .room_view(id)
            .ok_or("You are not in this room any more.")?;
        let people = room.members.iter().map(|m| (m.identity, m.nick.clone()));
        self.find_among(room, typed, people.collect())
    }

    /// The person banned here as `sam` or `sam#a3f9`.
    pub fn find_banned(&self, id: &RoomId, typed: &str) -> Result<PublicIdentity, String> {
        if self.public_view(id).is_some() {
            return self.find_author(id, typed);
        }
        let room = self
            .room_view(id)
            .ok_or("You are not in this room any more.")?;
        let people = room.bans.iter().map(|b| (b.who, b.nick.clone()));
        let found = self.find_among(room, typed, people.collect())?;
        found.ok_or_else(|| format!("{typed} is not banned here."))
    }

    /// Never a guess: several that match, or look alike, are named for the person to
    /// choose.
    fn find_among(
        &self,
        room: &RoomView,
        typed: &str,
        people: Vec<(PublicIdentity, Nick)>,
    ) -> Result<Option<PublicIdentity>, String> {
        let (name, prefix) = match typed.split_once('#') {
            Some((name, prefix)) => (name, Some(prefix)),
            None => (typed, None),
        };
        let Ok(name) = Nick::parse(name).or_else(|_| Nick::from_saved(name)) else {
            return Ok(None);
        };
        let matching = people.into_iter().filter(|(who, card)| {
            let shown = self.base_name(room, who);
            let alike = card.looks_like(&name) || shown.is_some_and(|s| s.looks_like(&name));
            let key = |p| who.fingerprint().matches_prefix(p).unwrap_or(false);
            alike && prefix.is_none_or(key)
        });
        let matching: Vec<_> = matching.map(|(who, _)| who).collect();
        match matching.as_slice() {
            [] => Ok(None),
            // The name of a contact who is not this member: the key must say which.
            [one] if prefix.is_none() => match self.contact_called(&name, one) {
                Some(contact) => Err(format!(
                    "Which one? {} is not in this room. To name the member, write {}#{}.",
                    self.label(contact),
                    self.base_name(room, one)
                        .map(|n| n.to_string())
                        .unwrap_or_default(),
                    one.fingerprint()
                )),
                None => Ok(Some(*one)),
            },
            [one] => Ok(Some(*one)),
            several => {
                let names = several.iter().map(|who| {
                    let name = self.base_name(room, who).map(|n| n.to_string());
                    format!("{}#{}", name.unwrap_or_default(), who.fingerprint())
                });
                let names: Vec<_> = names.collect();
                Err(format!("Which one? Write {}.", names.join(" or ")))
            }
        }
    }

    /// A line in italics, as the room's change says it.
    pub fn notice_text(&self, id: &RoomId, notice: &OpRecord) -> String {
        let Some(room) = self.room_view(id) else {
            return String::new();
        };
        let who = |who: &PublicIdentity| self.who(room, who);
        let by = who(&notice.author);
        match &notice.op {
            RoomOp::Add {
                who: added,
                by_phrase: true,
                ..
            } => format!(
                "{} joined with a passphrase from {by} (code verified)",
                who(added)
            ),
            RoomOp::Add { who: added, .. } => format!("{} joined, invited by {by}", who(added)),
            RoomOp::Leave(gone) => format!("{} left", who(gone)),
            RoomOp::Kick(gone) => format!("{} was removed by {by}", who(gone)),
            RoomOp::Ban { who: gone, .. } => format!("{} was banned by {by}", who(gone)),
            RoomOp::Unban(back) => format!("{} is no longer banned, by {by}", who(back)),
            RoomOp::Op(named) => format!("{} is now a moderator", who(named)),
            RoomOp::Deop(named) => format!("{} is no longer a moderator", who(named)),
            RoomOp::Transfer(named) => format!("{} is now the owner", who(named)),
            RoomOp::Abandon => format!("{by} left the room without an owner"),
            RoomOp::Topic(topic) => format!("topic: {}", topic.as_str()),
            RoomOp::EphemeralOnly(Some(_)) => "ephemeral messages only from now on".into(),
            RoomOp::EphemeralOnly(None) => "permanent messages allowed again".into(),
            RoomOp::History(true) => "new members will see the history".into(),
            RoomOp::History(false) => "new members will not see the history".into(),
            RoomOp::MaxLifetime(max) => {
                format!("ephemeral messages last {} at most", spell_lifetime(*max))
            }
            RoomOp::ModeratorRequired(true) => {
                "the room now needs its owner or a moderator online".into()
            }
            RoomOp::ModeratorRequired(false) => {
                "the room no longer needs its owner or a moderator online".into()
            }
            RoomOp::Mute { who: muted, .. } => {
                format!("{} was muted for 12 h by {by}", who(muted))
            }
            RoomOp::Listed(Some(_)) => "the room is now listed in the lobby".into(),
            RoomOp::Listed(None) => "the room is no longer listed in the lobby".into(),
        }
    }

    /// Why nothing can be written in this room any more, if so.
    pub fn room_ended(&self, id: &RoomId) -> Option<String> {
        let Some(room) = self.room_view(id) else {
            return self.is_unreadable(id).then(|| UNREADABLE.into());
        };
        let name = &room.name;
        let kept = "Its messages stay here, read-only.";
        match room.status {
            RoomStatus::Active => None,
            RoomStatus::Leaving => {
                Some(format!("Leaving {name}: a member online will confirm it."))
            }
            RoomStatus::Left => Some(format!("You left {name}. {kept}")),
            RoomStatus::Removed { by, banned } => {
                let how = if banned { "banned" } else { "removed" };
                let by = by.map(|by| format!(" by {}", self.who(room, &by)));
                Some(format!(
                    "You were {how} from {name}{}. {kept}",
                    by.unwrap_or_default()
                ))
            }
            RoomStatus::Lost => Some(format!(
                "You were added to {name} in a change the others did not keep. Whoever added you can invite you again."
            )),
        }
    }

    /// Out of it for good: the person can erase what is left of it.
    pub fn forgettable(&self, id: &RoomId) -> bool {
        match self.room_view(id) {
            Some(room) => !matches!(room.status, RoomStatus::Active | RoomStatus::Leaving),
            None => self.is_unreadable(id),
        }
    }

    /// The question before forgetting this room.
    pub fn forget_question(&self, id: &RoomId) -> String {
        match self.room_view(id) {
            Some(room) => format!(
                "Forget {}? Its messages are erased from this computer. This cannot be undone.",
                room.name
            ),
            None => "Forget this room? What is left of it on this computer is erased, its messages too. This cannot be undone.".into(),
        }
    }

    /// Only a room whose settings say so.
    pub fn ephemeral_only(&self, id: &RoomId) -> bool {
        if let Some(room) = self.public_view(id) {
            return room.ephemeral_only;
        }
        let room = self.room_view(id);
        room.is_some_and(|r| r.settings.ephemeral_since.is_some())
    }

    /// The longest an ephemeral message lives in this conversation: a room's
    /// setting, or a day with a contact.
    pub fn max_lifetime(&self, id: &RoomId) -> Lifetime {
        if let Some(room) = self.public_view(id) {
            return room.max_lifetime;
        }
        self.room_view(id)
            .map_or(Lifetime::MAX, |r| r.settings.max_lifetime)
    }

    /// What the next message written here goes as: the mode chosen, brought
    /// down to the room's longest lifetime, ephemeral where the room wants it.
    pub fn mode_of(&mut self, id: RoomId) -> MessageMode {
        let mode = self.chat(id).mode;
        let chosen = match mode {
            MessageMode::Permanent if self.ephemeral_only(&id) => MessageMode::default(),
            mode => mode,
        };
        clamp(chosen, self.max_lifetime(&id))
    }

    /// The modes offered here, in the order of the menu: the lifetimes up to the
    /// room's longest, then permanent unless the room takes ephemeral only.
    pub fn mode_choices(&self, id: &RoomId) -> Vec<MessageMode> {
        let max = self.max_lifetime(id);
        let lifetimes = LIFETIMES.into_iter().filter(|l| *l <= max);
        let mut choices: Vec<_> = lifetimes.map(MessageMode::Ephemeral).collect();
        if !self.ephemeral_only(id) {
            choices.push(MessageMode::Permanent);
        }
        choices
    }

    /// Why this person cannot write in this room now, while still in it: closed
    /// for want of its owner or a moderator online, or muted.
    pub fn room_blocked(&self, id: &RoomId, now: Timestamp) -> Option<String> {
        if let Some(room) = self.public_view(id) {
            return self.public_blocked(room, now);
        }
        let room = self.room_view(id)?;
        if room.status != RoomStatus::Active {
            return None;
        }
        if let Some(until) = room.muted_until.filter(|until| now < *until) {
            let (_, time) = day_and_time(until);
            return Some(format!("You are muted until {time}"));
        }
        (!room.open).then(|| UserError::RoomClosed.to_string())
    }

    pub fn room_writable(&self, id: &RoomId) -> bool {
        self.public_view(id).is_some()
            || self
                .room_view(id)
                .is_some_and(|r| r.status == RoomStatus::Active)
    }

    /// Leaving a public room drops its record: its owner would lose it for good.
    pub fn cannot_leave(&self, id: &RoomId) -> Option<String> {
        let room = self.public_view(id).filter(|room| room.owned)?;
        let name = &room.name;
        Some(format!(
            "You own {name}: hand it over with /owner and a nickname before leaving."
        ))
    }

    /// What happens next if this person leaves.
    pub fn leave_question(&self, id: &RoomId) -> Option<String> {
        if let Some(why) = self.cannot_leave(id) {
            return Some(why);
        }
        if let Some(room) = self.public_view(id) {
            return Some(format!(
                "Leave {}? You can join it again from the lobby.",
                room.name
            ));
        }
        let room = self.room_view(id)?;
        if room.my_role != Some(Role::Owner) {
            let back = "To come back, someone must invite you again.";
            return Some(format!("Leave {}? {back}", room.name));
        }
        let alone = room.members.iter().all(|m| m.identity == room.me);
        let next = match room.moderators.first() {
            Some(next) => format!("{} becomes the owner.", self.who(room, next)),
            None if alone => "You are alone in it: it ends with your leaving.".into(),
            None => "Nobody will be able to invite, remove or ban anyone after you leave.".into(),
        };
        Some(format!("Leave {}? {next}", room.name))
    }
}

fn card<'a>(room: &'a RoomView, who: &PublicIdentity) -> Option<&'a RoomMember> {
    room.members.iter().find(|m| m.identity == *who)
}

/// Room names follow the rules of nicknames: the same look-alikes.
fn names_alike(a: &RoomName, b: &RoomName) -> bool {
    match (Nick::parse(a.as_str()), Nick::parse(b.as_str())) {
        (Ok(a), Ok(b)) => a.looks_like(&b),
        _ => a.as_str().to_lowercase() == b.as_str().to_lowercase(),
    }
}

/// The first bytes of a room id, in hexadecimal.
fn short(id: &RoomId) -> String {
    id.0[..4].iter().map(|b| format!("{b:02x}")).collect()
}
