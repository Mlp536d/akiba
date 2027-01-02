//! What a private room offers beyond its messages: inviting into it, its settings, the
//! menu of each member, and the invitations received.
//!
//! The window offers only what the rules of the room allow this person; the core checks
//! every change again.

use std::rc::Rc;

use akiba_core::events::Command;
use akiba_core::rooms::RoomStatus;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::listing::ListingId;
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::room::{Role, RoomName, RoomOp, Topic};
use akiba_proto::session::RoomInviteId;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::conversations::{Conversations, LIFETIMES, spell_lifetime};
use crate::main_screen::{topic_error, update};
use crate::{ActionRow, AppWindow, Asking, InvitationRow, RoomPanelView, TalkView};

/// What can be done about one member, from its menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberAction {
    MakeModerator,
    RemoveModerator,
    Mute,
    Kick,
    Ban,
    MakeOwner,
}

impl MemberAction {
    fn text(self) -> &'static str {
        match self {
            MemberAction::MakeModerator => "Make moderator",
            MemberAction::RemoveModerator => "Remove moderator",
            MemberAction::Mute => "Mute for 12 h",
            MemberAction::Kick => "Kick",
            MemberAction::Ban => "Ban",
            MemberAction::MakeOwner => "Make owner",
        }
    }

    fn label(self, name: &str) -> String {
        match self {
            MemberAction::MakeModerator => format!("Make {name} a moderator"),
            MemberAction::RemoveModerator => format!("Remove {name} as moderator"),
            MemberAction::Mute => format!("Mute {name} for 12 h"),
            MemberAction::Kick => format!("Kick {name}"),
            MemberAction::Ban => format!("Ban {name}"),
            MemberAction::MakeOwner => format!("Make {name} the owner"),
        }
    }

    /// Asked first: nobody takes it back from this window.
    fn dangerous(self) -> bool {
        matches!(
            self,
            MemberAction::Kick | MemberAction::Ban | MemberAction::MakeOwner
        )
    }

    /// The question, the button that does it, the one that does not.
    fn question(self, name: &str, room: &RoomName) -> (String, String, String) {
        match self {
            MemberAction::Kick => (
                format!("Remove {name} from {room}? {name} can be invited again."),
                format!("Remove {name}"),
                format!("Keep {name}"),
            ),
            MemberAction::Ban => (
                format!(
                    "Ban {name} from {room}? {name} is removed and cannot come back until unbanned."
                ),
                format!("Ban {name}"),
                format!("Keep {name}"),
            ),
            MemberAction::MakeOwner => (
                format!(
                    "Make {name} the owner of {room}? You become a moderator, and only {name} can give it back."
                ),
                format!("Make {name} the owner"),
                "Stay the owner".into(),
            ),
            MemberAction::MakeModerator | MemberAction::RemoveModerator | MemberAction::Mute => {
                (String::new(), String::new(), String::new())
            }
        }
    }
}

impl Conversations {
    /// This person is the owner or a moderator of this room, and still in it.
    pub fn staff(&self, id: &RoomId) -> bool {
        self.room_view(id).is_some_and(|r| {
            r.status == RoomStatus::Active
                && matches!(r.my_role, Some(Role::Owner | Role::Moderator))
        })
    }

    /// This person is the owner of this room, and still in it.
    pub fn owns(&self, id: &RoomId) -> bool {
        self.room_view(id)
            .is_some_and(|r| r.status == RoomStatus::Active && r.my_role == Some(Role::Owner))
    }

    /// What this person may do about `who`, as the rules of the room say: the owner names
    /// and removes moderators and hands the room over; the owner and the moderators mute,
    /// kick and ban anyone but the owner, moderators included. Never about oneself.
    pub fn member_actions(&self, id: &RoomId, who: &PublicIdentity) -> Vec<MemberAction> {
        use MemberAction::{Ban, Kick, MakeModerator, MakeOwner, Mute, RemoveModerator};
        let Some(room) = self.room_view(id) else {
            return Vec::new();
        };
        let target = room.members.iter().find(|m| m.identity == *who);
        let Some(target) = target.filter(|_| room.status == RoomStatus::Active) else {
            return Vec::new();
        };
        if *who == room.me {
            return Vec::new();
        }
        match (room.my_role, target.role) {
            (_, Role::Owner) | (None | Some(Role::Member), _) => Vec::new(),
            (Some(Role::Owner), Role::Member) => vec![MakeModerator, Mute, Kick, Ban, MakeOwner],
            (Some(Role::Owner), Role::Moderator) => {
                vec![RemoveModerator, Mute, Kick, Ban, MakeOwner]
            }
            (Some(Role::Moderator), _) => vec![Mute, Kick, Ban],
        }
    }

    /// The contacts who could be invited here: neither in it nor banned from it.
    pub fn invitable(&self, id: &RoomId) -> Vec<PublicIdentity> {
        let Some(room) = self.room_view(id) else {
            return Vec::new();
        };
        let ids = self.contacts.iter().map(|c| c.identity);
        let ids = ids.filter(|c| !room.members.iter().any(|m| m.identity == *c));
        ids.filter(|c| !room.bans.iter().any(|b| b.who == *c))
            .collect()
    }
}

/// An invitation into a room, until it is answered and over.
struct Invitation {
    id: RoomInviteId,
    from: PublicIdentity,
    name: RoomName,
    members: u16,
    /// Accepted: on its way in.
    joining: bool,
}

/// The state of the room tools; [`RoomPanel::refresh`] shows it.
pub struct RoomPanel {
    /// "Invite to #family" covers the conversation of this room.
    inviting: Option<RoomId>,
    /// So do its settings.
    settings: Option<RoomId>,
    /// The member whose menu is open, in the room on screen.
    menu: Option<PublicIdentity>,
    /// The action asked about first.
    question: Option<(PublicIdentity, MemberAction)>,
    /// The window has not asked it yet.
    ask: bool,
    invitations: Vec<Invitation>,
    invitable: Rc<VecModel<SharedString>>,
    bans: Rc<VecModel<SharedString>>,
    actions: Rc<VecModel<ActionRow>>,
    invitation_rows: Rc<VecModel<InvitationRow>>,
}

impl RoomPanel {
    pub fn new(ui: &AppWindow) -> RoomPanel {
        let panel = RoomPanel {
            inviting: None,
            settings: None,
            menu: None,
            question: None,
            ask: false,
            invitations: Vec::new(),
            invitable: Rc::default(),
            bans: Rc::default(),
            actions: Rc::default(),
            invitation_rows: Rc::default(),
        };
        let view = ui.global::<RoomPanelView>();
        view.set_invitable(ModelRc::from(panel.invitable.clone()));
        view.set_bans(ModelRc::from(panel.bans.clone()));
        view.set_actions(ModelRc::from(panel.actions.clone()));
        view.set_invitations(ModelRc::from(panel.invitation_rows.clone()));
        panel
    }

    /// A panel of a room takes the place of its conversation.
    pub fn covers(&self) -> bool {
        self.inviting.is_some() || self.settings.is_some()
    }

    /// Something else takes the place of the conversation.
    pub fn close(&mut self) {
        self.inviting = None;
        self.settings = None;
    }

    /// Another conversation comes on screen: the menu was about this one.
    pub fn leave_room(&mut self) {
        self.menu = None;
        self.question = None;
        self.ask = false;
    }

    // Inviting.

    pub fn open_invite(&mut self, talk: &Conversations, room: RoomId) {
        if talk.staff(&room) {
            self.settings = None;
            self.inviting = Some(room);
        }
    }

    pub fn close_invite(&mut self) {
        self.inviting = None;
    }

    /// The room that a passphrase now created would bring into, closing the panel.
    pub fn take_inviting(&mut self) -> Option<RoomId> {
        self.inviting.take()
    }

    pub fn invite_at(&mut self, talk: &Conversations, index: i32) -> Option<Command> {
        let room = self.inviting?;
        let who = *talk.invitable(&room).get(usize::try_from(index).ok()?)?;
        self.inviting = None;
        Some(Command::Invite { room, who })
    }

    // Settings.

    pub fn open_settings(&mut self, talk: &Conversations, room: RoomId) {
        if talk.staff(&room) {
            self.inviting = None;
            self.settings = Some(room);
        }
    }

    pub fn close_settings(&mut self) {
        self.settings = None;
    }

    /// A change of the settings, by the owner only.
    fn owner_change(
        &self,
        talk: &Conversations,
        op: impl FnOnce(bool, bool) -> RoomOp,
    ) -> Option<Command> {
        let room = self.settings.filter(|room| talk.owns(room))?;
        let settings = &talk.room_view(&room)?.settings;
        let op = op(settings.ephemeral_since.is_some(), settings.history);
        Some(Command::ChangeRoom { room, op })
    }

    pub fn toggle_ephemeral(&self, talk: &Conversations, now: Timestamp) -> Option<Command> {
        self.owner_change(talk, |on, _| RoomOp::EphemeralOnly((!on).then_some(now)))
    }

    pub fn toggle_history(&self, talk: &Conversations) -> Option<Command> {
        self.owner_change(talk, |_, on| RoomOp::History(!on))
    }

    /// Lists a private room in the lobby, or takes it off. The identifier of
    /// the listing is drawn by the core, whatever is given here.
    pub fn toggle_listed(&self, talk: &Conversations) -> Option<Command> {
        let room = self.settings.filter(|room| talk.owns(room))?;
        let on = talk.room_view(&room)?.settings.listed.is_some();
        let op = RoomOp::Listed((!on).then_some(ListingId([0; 32])));
        Some(Command::ChangeRoom { room, op })
    }

    pub fn toggle_moderator_required(&self, talk: &Conversations) -> Option<Command> {
        let room = self.settings.filter(|room| talk.owns(room))?;
        let on = talk.room_view(&room)?.settings.moderator_required;
        let op = RoomOp::ModeratorRequired(!on);
        Some(Command::ChangeRoom { room, op })
    }

    /// The longest lifetime at this place, from the shortest; by the owner only.
    pub fn set_max_lifetime(&self, talk: &Conversations, index: i32) -> Option<Command> {
        let max = *LIFETIMES.get(usize::try_from(index).ok()?)?;
        let room = self.settings.filter(|room| talk.owns(room))?;
        (talk.max_lifetime(&room) != max).then_some(Command::ChangeRoom {
            room,
            op: RoomOp::MaxLifetime(max),
        })
    }

    pub fn save_topic(&self, talk: &Conversations, typed: &str) -> Result<Option<Command>, String> {
        let Some(room) = self.settings.filter(|room| talk.staff(room)) else {
            return Ok(None);
        };
        let topic = Topic::parse(typed).map_err(topic_error)?;
        let op = RoomOp::Topic(topic);
        Ok(Some(Command::ChangeRoom { room, op }))
    }

    pub fn unban_at(&self, talk: &Conversations, index: i32) -> Option<Command> {
        let room = self.settings.filter(|room| talk.staff(room))?;
        let ban = talk
            .room_view(&room)?
            .bans
            .get(usize::try_from(index).ok()?)?;
        let op = RoomOp::Unban(ban.who);
        Some(Command::ChangeRoom { room, op })
    }

    // A member's menu.

    /// The row at `index` of the members of `room`, the one on screen.
    pub fn open_member(&mut self, talk: &Conversations, room: RoomId, index: i32) {
        let who = talk.member_at(&room, index);
        let who = who.filter(|who| !talk.member_actions(&room, who).is_empty());
        self.menu = who;
        self.question = None;
    }

    pub fn close_menu(&mut self) {
        self.menu = None;
    }

    /// Done at once, or asked first.
    pub fn act(&mut self, talk: &Conversations, room: RoomId, index: i32) -> Option<Command> {
        let who = self.menu?;
        let actions = talk.member_actions(&room, &who);
        let action = *actions.get(usize::try_from(index).ok()?)?;
        if action.dangerous() {
            self.question = Some((who, action));
            self.ask = true;
            return None;
        }
        self.menu = None;
        change(talk, room, who, action)
    }

    /// The answer to the question: yes.
    pub fn confirmed(&mut self, talk: &Conversations, room: RoomId) -> Option<Command> {
        self.menu = None;
        let (who, action) = self.question.take()?;
        // Still allowed: the roles may have changed in between.
        if !talk.member_actions(&room, &who).contains(&action) {
            return None;
        }
        change(talk, room, who, action)
    }

    /// The answer to the question: no.
    pub fn kept(&mut self) {
        self.menu = None;
        self.question = None;
    }

    // Invitations received.

    pub fn invited(
        &mut self,
        id: RoomInviteId,
        from: PublicIdentity,
        name: RoomName,
        members: u16,
    ) {
        match self.invitations.iter_mut().find(|i| i.id == id) {
            Some(known) => {
                (known.from, known.name, known.members) = (from, name, members);
            }
            None => self.invitations.push(Invitation {
                id,
                from,
                name,
                members,
                joining: false,
            }),
        }
    }

    pub fn invite_over(&mut self, id: &RoomInviteId) {
        self.invitations.retain(|i| i.id != *id);
    }

    pub fn join_at(&mut self, index: i32) -> Option<Command> {
        let invitation = self.invitations.get_mut(usize::try_from(index).ok()?)?;
        if invitation.joining {
            return None;
        }
        invitation.joining = true;
        let id = invitation.id;
        Some(Command::AnswerInvite { id, accept: true })
    }

    pub fn decline_at(&mut self, index: i32) -> Option<Command> {
        let index = usize::try_from(index).ok()?;
        if self.invitations.get(index)?.joining {
            return None;
        }
        let id = self.invitations.remove(index).id;
        Some(Command::AnswerInvite { id, accept: false })
    }

    // What the window shows.

    /// What no longer holds goes: a role lost, a room left, another room on screen.
    /// `room`: the room chosen on the left, covered or not.
    pub fn check(&mut self, talk: &Conversations, room: Option<RoomId>) {
        let here = |panel: Option<RoomId>| panel.filter(|p| Some(*p) == room && talk.staff(p));
        self.inviting = here(self.inviting);
        self.settings = here(self.settings);
        let Some(room) = room else {
            self.leave_room();
            return;
        };
        if let Some(who) = self.menu
            && talk.member_actions(&room, &who).is_empty()
        {
            self.leave_room();
        }
        if let Some((who, action)) = self.question
            && !talk.member_actions(&room, &who).contains(&action)
        {
            self.leave_room();
        }
    }

    pub fn refresh(&mut self, ui: &AppWindow, talk: &Conversations, room: Option<RoomId>) {
        let view = ui.global::<RoomPanelView>();
        let shown = room.and_then(|id| talk.room_view(&id));
        let name = shown.map(|r| r.name.to_string()).unwrap_or_default();
        view.set_room(name.into());
        view.set_owner(room.is_some_and(|id| talk.owns(&id)));
        view.set_staff(room.is_some_and(|id| talk.staff(&id)));
        view.set_inviting(self.inviting.is_some());
        view.set_settings_open(self.settings.is_some());

        let mut invitable = Vec::new();
        let mut bans = Vec::new();
        let mut actions = Vec::new();
        let mut menu = (String::new(), String::new());
        if let (Some(id), Some(shown)) = (room, shown) {
            if self.inviting.is_some() {
                let names = talk
                    .invitable(&id)
                    .into_iter()
                    .filter_map(|who| talk.contact(&who));
                invitable = names.map(|c| talk.label(c).into()).collect();
            }
            view.set_ephemeral_only(shown.settings.ephemeral_since.is_some());
            view.set_history(shown.settings.history);
            view.set_moderator_required(shown.settings.moderator_required);
            view.set_listed(shown.settings.listed.is_some());
            let max = shown.settings.max_lifetime;
            view.set_max_lifetime(spell_lifetime(max).into());
            view.set_topic(shown.topic.as_str().into());
            bans = shown
                .bans
                .iter()
                .map(|b| talk.who(shown, &b.who).into())
                .collect();
            if let Some(who) = self.menu {
                let name = talk.who(shown, &who);
                let role = match shown.members.iter().find(|m| m.identity == who) {
                    Some(m) if m.role == Role::Moderator => "moderator",
                    _ => "member",
                };
                actions = (talk.member_actions(&id, &who).into_iter())
                    .map(|a| ActionRow {
                        text: a.text().into(),
                        label: a.label(&name).into(),
                    })
                    .collect();
                menu = (format!("{name} · {role}"), format!("Actions for {name}"));
            }
            match self.question {
                Some((who, action)) => {
                    let name = talk.who(shown, &who);
                    let (question, confirm, keep) = action.question(&name, &shown.name);
                    view.set_question(question.into());
                    view.set_confirm(confirm.into());
                    view.set_keep(keep.into());
                }
                None => view.set_question(SharedString::default()),
            }
        }
        update(&self.invitable, invitable);
        update(&self.bans, bans);
        update(&self.actions, actions);
        view.set_menu(menu.0.into());
        view.set_menu_label(menu.1.into());

        let talk_view = ui.global::<TalkView>();
        if std::mem::take(&mut self.ask) && self.question.is_some() {
            talk_view.set_asking(Asking::Member);
        } else if self.question.is_none() && talk_view.get_asking() == Asking::Member {
            talk_view.set_asking(Asking::Nothing);
        }

        let rows = self.invitations.iter().map(|i| {
            let from = match talk.contact(&i.from) {
                Some(contact) => talk.label(contact),
                None => format!("#{}", i.from.fingerprint()),
            };
            let members = match i.members {
                1 => "1 member".to_owned(),
                n => format!("{n} members"),
            };
            InvitationRow {
                text: format!("{from} invites you to {} ({members}).", i.name).into(),
                room: i.name.to_string().into(),
                joining: i.joining,
            }
        });
        update(&self.invitation_rows, rows.collect());
    }
}

/// The change asked of the core.
fn change(
    talk: &Conversations,
    room: RoomId,
    who: PublicIdentity,
    action: MemberAction,
) -> Option<Command> {
    let op = match action {
        // Dated by the core, 12 h from when it is made.
        MemberAction::Mute => return Some(Command::Mute { room, who }),
        MemberAction::MakeModerator => RoomOp::Op(who),
        MemberAction::RemoveModerator => RoomOp::Deop(who),
        MemberAction::Kick => RoomOp::Kick(who),
        MemberAction::Ban => RoomOp::Ban {
            who,
            nick: talk.card_nick(&room, &who)?,
        },
        MemberAction::MakeOwner => RoomOp::Transfer(who),
    };
    Some(Command::ChangeRoom { room, op })
}
