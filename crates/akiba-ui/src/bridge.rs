//! Between the core and the windows: the only place where what the core says becomes
//! properties of the interface.

use akiba_core::events::{ADDRESS_BUSY, Event, NO_ONE_ANSWERED, UserError};
use akiba_core::spam::SLOW_DOWN;
use akiba_proto::identity::NickError;
use akiba_tor::{BridgeError, BridgeKind, Reachability};

use crate::lobby::{muted_until, which_room};
use crate::main_screen::MainScreen;
use crate::{AppWindow, Screen};

/// What the application tells the interface to show.
// Kept unboxed, like `Event`: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Update {
    /// This screen, and what it asks for.
    Ask(Screen),
    /// The profile was not created or opened: try again.
    Failed(UserError),
    /// Tor could not start: nothing is tried until the person chooses how to reach it.
    TorFailed(UserError),
    /// The core stopped.
    Stopped(Option<UserError>),
    Event(Event),
}

/// The texts of messages must reach the components of `message.slint` as they are.
pub(crate) fn show(update: Update, ui: &AppWindow, main: &mut MainScreen) {
    match update {
        Update::Ask(screen) => {
            ui.set_busy(false);
            ui.set_notice("".into());
            ui.set_screen(screen);
        }
        Update::Failed(error) => {
            ui.set_busy(false);
            ui.set_notice(text(&error).into());
        }
        Update::TorFailed(error) => {
            ui.set_tor_failed(true);
            ui.set_notice(tor_text(&error).into());
        }
        Update::Stopped(error) => {
            let why = error.as_ref().map(text).unwrap_or_default();
            let stopped = format!("{why} Akiba has stopped: close it, then open it again.");
            ui.set_notice(stopped.trim_start().into());
            ui.set_screen(Screen::None);
        }
        Update::Event(event) => {
            apply(&event, ui);
            main.apply(event);
        }
    }
}

fn apply(event: &Event, ui: &AppWindow) {
    match event {
        Event::TorProgress(progress) => {
            let connecting = ui.get_tor_percent() < 100;
            ui.set_tor_percent(progress.percent.into());
            // arti's own words stay out: they can hold an address.
            if progress.blocked.is_some() {
                ui.set_bridges_offered(true);
            }
            // Not when the person came back to this screen once connected.
            if connecting && progress.percent == 100 && ui.get_screen() == Screen::Tor {
                ui.set_screen(Screen::Main);
            }
        }
        Event::Bridges(kind) => {
            ui.set_bridges(kind.map(bridge_name).unwrap_or_default().into());
            ui.set_tor_failed(false);
            ui.set_bridges_offered(false);
            ui.set_notice("".into());
        }
        Event::Error(error) => ui.set_notice(text(error).into()),
        // To give to someone who knows none.
        Event::LobbyAddress(address) => {
            ui.invoke_copy_text(address.to_string().into());
            ui.set_notice("Lobby address copied.".into());
        }
        Event::LobbyAddressUnreachable => ui.set_notice(sentence(NO_ONE_ANSWERED).into()),
        Event::LobbyAddressBusy => ui.set_notice(ADDRESS_BUSY.into()),
        Event::SlowDown { .. } => ui.set_notice(SLOW_DOWN.into()),
        // Seen even with the passphrase panel closed.
        Event::PhraseCancelled { reason, .. } => ui.set_notice(reason.to_string().into()),
        // Of the main screen.
        Event::Reachability(_)
        | Event::PublicAddress(_)
        | Event::PhraseCreated { .. }
        | Event::ExchangeCode { .. }
        | Event::ExchangeEnded { .. }
        | Event::Contacts(_)
        | Event::Mode { .. }
        | Event::Nick(_)
        | Event::ContactOnline { .. }
        | Event::Message(_)
        | Event::Delivered(_)
        | Event::Refused(_)
        | Event::OlderMessages(_)
        | Event::History { .. }
        | Event::Erased(_)
        | Event::Deleted { .. }
        | Event::StorageFull { .. }
        | Event::Expired(_)
        | Event::Rooms(_)
        | Event::RoomsUnreadable(_)
        | Event::RoomNotice { .. }
        | Event::RoomInvited { .. }
        | Event::RoomInviteOver(_)
        | Event::Directory(_)
        | Event::PublicRooms(_)
        | Event::Muted { .. }
        | Event::SuggestBan { .. }
        | Event::Requests(_)
        | Event::Knocks(_)
        | Event::Ignored(_) => {}
    }
}

/// The core has one text per case, in English and without details: only the sentence
/// is made here.
pub fn text(error: &UserError) -> String {
    match error {
        UserError::AmbiguousRoom(entries) => which_room(entries),
        UserError::Muted { until } => format!("{}.", muted_until(*until)),
        // A nickname stays as written: "lina", not "Lina".
        UserError::OldVersion { name: Some(_) } => format!("{error}."),
        _ => sentence(&error.to_string()),
    }
}

fn tor_text(error: &UserError) -> String {
    match error {
        UserError::Bridge(BridgeError::LyrebirdMissing(_)) => text(error),
        UserError::Bridge(_) | UserError::ProfileDamaged => {
            "The bridges kept in your profile cannot be used. Choose again.".into()
        }
        _ => "Tor could not start. Check the free space of the disk, then choose again.".into(),
    }
}

pub(crate) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let first = chars.next().map(|c| c.to_uppercase().to_string());
    format!("{}{}.", first.unwrap_or_default(), chars.as_str())
}

pub(crate) fn nick_error(error: NickError) -> &'static str {
    match error {
        NickError::Empty => "Choose a nickname.",
        NickError::TooLong => "The nickname is too long: 24 characters at most.",
        NickError::ForbiddenChar(_) => "In a nickname, only letters, digits, - and _ are allowed.",
        NickError::Misleading => {
            "This nickname could pass for another: use letters of one alphabet, none hidden."
        }
    }
}

/// Only the probe knows whether contacts can reach the service. The rest comes from
/// arti's logs: why they cannot.
pub fn service_text(state: Reachability, too_large: bool, refusals: u32) -> &'static str {
    match state {
        Reachability::Reachable { .. } => "reachable",
        Reachability::Unknown | Reachability::Unreachable { .. } => {
            if too_large {
                "not reachable, too many contacts"
            } else if refusals > 0 {
                "not reachable, refused by Tor relays"
            } else {
                "not reachable yet"
            }
        }
    }
}

pub fn bridge_name(kind: BridgeKind) -> &'static str {
    match kind {
        BridgeKind::Obfs4 => "obfs4",
        BridgeKind::Snowflake => "Snowflake",
        BridgeKind::WebTunnel => "WebTunnel",
    }
}
