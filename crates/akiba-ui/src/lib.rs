//! Akiba's interface: everything written by hand, under `forbid(unsafe_code)`.
//!
//! The windows are described in `akiba-ui-generated`, the only crate that relaxes that
//! lint, for the code Slint generates (ADR 0013).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use akiba_core::Connection;
use akiba_messages::clock::Clock;
use akiba_proto::identity::Nick;
use akiba_tor::problems::TorProblems;
use akiba_tor::{BridgeConfig, BridgeKind, bridges};
pub use akiba_ui_generated::{
    AboutWindow, ActionRow, AppWindow, Asking, BridgeOption, ContactRow, InvitationRow, LobbyRow,
    LobbyView, MemberRow, MessageRow, PhraseStep, PhraseView, RequestRow, RoomPanelView, RoomRow,
    Screen, TalkView,
};
use slint::{
    CloseRequestResponse, ComponentHandle, ModelRc, PlatformError, SharedString, Timer, TimerMode,
    VecModel,
};
use zeroize::Zeroizing;

pub mod bridge;
pub mod commands;
mod conversations;
pub mod flow;
mod lobby;
mod main_screen;
mod password;
mod phrase_panel;
pub mod profile_dir;
mod room_panel;
mod rooms;

use bridge::Update;
use flow::Request;
use main_screen::MainScreen;
use password::Strength;

/// The application's windows, wired to each other. They start hidden.
pub struct Windows {
    pub app: AppWindow,
    pub about: AboutWindow,
    main: Rc<RefCell<MainScreen>>,
    /// Counts down on the main screen.
    _seconds: Timer,
}

impl Windows {
    /// Creates the windows; `ask` gets what the person asks for, `problems` is what arti's
    /// logs say. Call it on the thread that runs the event loop.
    pub fn new(
        ask: impl Fn(Request) + 'static,
        clock: impl Clock + 'static,
        problems: Option<TorProblems>,
    ) -> Result<Self, PlatformError> {
        let app = AppWindow::new()?;
        let about = AboutWindow::new()?;

        let weak = about.as_weak();
        app.on_about_requested(move || {
            if let Some(about) = weak.upgrade() {
                // A failure here only means that About does not open.
                let _ = about.show();
            }
        });
        let weak = about.as_weak();
        about.on_close_requested(move || {
            if let Some(about) = weak.upgrade() {
                let _ = about.hide();
            }
        });
        // The application ends with its last window: About must not keep it alive.
        let weak = about.as_weak();
        app.window().on_close_requested(move || {
            if let Some(about) = weak.upgrade() {
                let _ = about.hide();
            }
            CloseRequestResponse::HideWindow
        });

        let ask: Rc<dyn Fn(Request)> = Rc::new(ask);
        wire_profile(&app, ask.clone());
        wire_bridges(&app, ask.clone());
        let main = MainScreen::new(&app, ask, Box::new(clock), problems);
        let main = Rc::new(RefCell::new(main));
        wire_main(&app, &main);
        let seconds = Timer::default();
        let (weak, ticking) = (app.as_weak(), main.clone());
        seconds.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            if let Some(app) = weak.upgrade() {
                ticking.borrow_mut().tick(&app);
            }
        });
        Ok(Self {
            app,
            about,
            main,
            _seconds: seconds,
        })
    }

    pub fn show(&self, update: Update) {
        self.show_all([update]);
    }

    /// Several at once: the screen is drawn again only once.
    pub fn show_all(&self, updates: impl IntoIterator<Item = Update>) {
        let mut main = self.main.borrow_mut();
        for update in updates {
            bridge::show(update, &self.app, &mut main);
        }
        main.refresh(&self.app);
    }
}

fn wire_main(app: &AppWindow, main: &Rc<RefCell<MainScreen>>) {
    // Does what the person asks, then shows the result.
    let act = |weak: slint::Weak<AppWindow>, action: fn(&mut MainScreen)| {
        let main = main.clone();
        move || {
            if let Some(app) = weak.upgrade() {
                let mut main = main.borrow_mut();
                action(&mut main);
                main.refresh(&app);
            }
        }
    };
    // The same for something typed: false when it is refused, with a notice.
    let take = |weak: slint::Weak<AppWindow>,
                action: fn(&mut MainScreen, &str) -> Result<(), String>| {
        let main = main.clone();
        move |typed: SharedString| {
            let Some(app) = weak.upgrade() else {
                return false;
            };
            let mut main = main.borrow_mut();
            let result = action(&mut main, &typed);
            let accepted = result.is_ok();
            app.set_notice(result.err().unwrap_or_default().into());
            if accepted {
                main.refresh(&app);
            }
            accepted
        }
    };
    // The same for a place in a list.
    let at = |weak: slint::Weak<AppWindow>, action: fn(&mut MainScreen, i32)| {
        let main = main.clone();
        move |index: i32| {
            if let Some(app) = weak.upgrade() {
                let mut main = main.borrow_mut();
                action(&mut main, index);
                main.refresh(&app);
            }
        }
    };
    let weak = || app.as_weak();

    let talk = app.global::<TalkView>();
    let (window, opened) = (weak(), main.clone());
    talk.on_open_contact(move |index| {
        if let Some(app) = window.upgrade() {
            let mut main = opened.borrow_mut();
            main.open_at(index);
            main.refresh(&app);
        }
    });
    let (window, opened) = (weak(), main.clone());
    talk.on_open_room(move |index| {
        if let Some(app) = window.upgrade() {
            let mut main = opened.borrow_mut();
            main.open_room_at(index);
            main.refresh(&app);
        }
    });
    talk.on_open_public(at(weak(), MainScreen::open_public_at));
    talk.on_open_create(act(weak(), MainScreen::open_create));
    talk.on_close_create(act(weak(), MainScreen::close_create));
    talk.on_create_room(take(weak(), MainScreen::create_room));
    talk.on_forget(act(weak(), MainScreen::forget));
    let (window, left) = (weak(), main.clone());
    talk.on_leave(move || {
        if let Some(app) = window.upgrade() {
            let mut main = left.borrow_mut();
            app.set_notice(main.leave().err().unwrap_or_default().into());
            main.refresh(&app);
        }
    });
    talk.on_choose_mode(at(weak(), MainScreen::choose_mode));
    let (window, submitted) = (weak(), main.clone());
    talk.on_submit(move |line| {
        if let Some(app) = window.upgrade() {
            let mut main = submitted.borrow_mut();
            let refused = main.submit(&line).err();
            if refused.is_none() {
                // First: another conversation may open, with its own draft.
                app.global::<TalkView>().set_draft(SharedString::default());
            }
            app.set_notice(refused.unwrap_or_default().into());
            main.refresh(&app);
        }
    });
    talk.on_rename(take(weak(), MainScreen::rename));
    let (window, removed) = (weak(), main.clone());
    talk.on_remove(move |erase| {
        if let Some(app) = window.upgrade() {
            let mut main = removed.borrow_mut();
            main.remove(erase);
            main.refresh(&app);
        }
    });
    talk.on_erase(act(weak(), MainScreen::erase));
    let (window, chosen) = (weak(), main.clone());
    talk.on_choose(move |index| {
        if let Some(app) = window.upgrade() {
            let mut main = chosen.borrow_mut();
            main.choose(index);
            main.refresh(&app);
        }
    });
    talk.on_delete_chosen(act(weak(), MainScreen::delete_chosen));
    talk.on_read_older(act(weak(), MainScreen::read_older));

    let phrase = app.global::<PhraseView>();
    phrase.on_open_panel(act(weak(), MainScreen::open_phrase));
    phrase.on_close_panel(act(weak(), MainScreen::close_phrase));
    phrase.on_create(act(weak(), MainScreen::create_phrase));
    phrase.on_join(take(weak(), MainScreen::join));
    phrase.on_same_code(act(weak(), |main| main.answer_code(true)));
    phrase.on_other_code(act(weak(), |main| main.answer_code(false)));
    phrase.on_give_up(act(weak(), MainScreen::give_up_phrase));
    phrase.on_open_added(act(weak(), MainScreen::open_added));

    let lobby = app.global::<LobbyView>();
    lobby.on_open_lobby(act(weak(), MainScreen::open_lobby));
    lobby.on_close(act(weak(), MainScreen::close_lobby));
    lobby.on_act(at(weak(), MainScreen::enter_listed));
    lobby.on_hide(at(weak(), MainScreen::hide_listed));
    lobby.on_copy_address(act(weak(), MainScreen::copy_address));
    lobby.on_paste_address(take(weak(), MainScreen::paste_address));
    lobby.on_admit(at(weak(), MainScreen::admit_at));
    lobby.on_deny(at(weak(), MainScreen::deny_at));
    lobby.on_ban(act(weak(), MainScreen::ban_flooder));
    lobby.on_dismiss(act(weak(), MainScreen::keep_flooder));

    let room = app.global::<RoomPanelView>();
    room.on_open_invite(act(weak(), MainScreen::open_invite));
    room.on_invite(at(weak(), MainScreen::invite_at));
    room.on_create_phrase(act(weak(), MainScreen::create_room_phrase));
    room.on_close_invite(act(weak(), MainScreen::close_invite));
    room.on_open_settings(act(weak(), MainScreen::open_settings));
    room.on_close_settings(act(weak(), MainScreen::close_settings));
    room.on_toggle_ephemeral(act(weak(), MainScreen::toggle_ephemeral));
    room.on_toggle_history(act(weak(), MainScreen::toggle_history));
    room.on_toggle_moderator_required(act(weak(), MainScreen::toggle_moderator_required));
    room.on_toggle_listed(act(weak(), MainScreen::toggle_listed));
    room.on_set_max_lifetime(at(weak(), MainScreen::set_max_lifetime));
    room.on_save_topic(take(weak(), MainScreen::save_topic));
    room.on_unban(at(weak(), MainScreen::unban_at));
    room.on_open_member(at(weak(), MainScreen::open_member));
    room.on_act(at(weak(), MainScreen::act));
    room.on_close_menu(act(weak(), MainScreen::close_menu));
    room.on_confirmed(act(weak(), MainScreen::confirmed));
    room.on_kept(act(weak(), MainScreen::kept));
    room.on_join(at(weak(), MainScreen::join_invite));
    room.on_decline(at(weak(), MainScreen::decline_invite));
}

fn wire_profile(app: &AppWindow, ask: Rc<dyn Fn(Request)>) {
    let show_strength = |app: &AppWindow, password: &str| {
        app.set_strength(Strength::of(password).text().into());
    };
    show_strength(app, "");
    let weak = app.as_weak();
    app.on_password_edited(move |password| {
        if let Some(app) = weak.upgrade() {
            show_strength(&app, &password);
        }
    });

    // Asks, or says what is wrong.
    let submit = move |app: &AppWindow, request: Result<Request, String>| {
        let accepted = request.is_ok();
        app.set_busy(accepted);
        match request {
            Ok(request) => {
                app.set_notice("".into());
                ask(request);
            }
            Err(notice) => app.set_notice(notice.into()),
        }
        accepted
    };
    let submit = Rc::new(submit);
    let (weak, create) = (app.as_weak(), submit.clone());
    app.on_create_profile(move |nick, password, again| {
        weak.upgrade()
            .is_some_and(|app| create(&app, new_profile(&nick, &password, &again)))
    });
    let weak = app.as_weak();
    app.on_unlock(move |password| {
        let request = if password.is_empty() {
            Err("Type your password.".into())
        } else {
            Ok(Request::Unlock(secret(&password)))
        };
        weak.upgrade().is_some_and(|app| submit(&app, request))
    });
}

/// Ours is wiped. Slint's own copies are not: it has no field that wipes its text.
fn secret(password: &SharedString) -> Zeroizing<String> {
    Zeroizing::new(password.as_str().to_owned())
}

fn new_profile(
    nick: &str,
    password: &SharedString,
    again: &SharedString,
) -> Result<Request, String> {
    let nick = Nick::parse(nick).map_err(bridge::nick_error)?;
    if Strength::of(password) == Strength::TooShort {
        return Err("The password is too short: 8 characters at least.".into());
    }
    if password != again {
        return Err("The two passwords are different.".into());
    }
    let password = secret(password);
    Ok(Request::Create { nick, password })
}

fn wire_bridges(app: &AppWindow, ask: Rc<dyn Fn(Request)>) {
    let options = BridgeKind::ALL.map(|kind| BridgeOption {
        name: bridge::bridge_name(kind).into(),
        outside_tor: kind.leaves_tor(),
        builtin: !bridges::builtin(kind).is_empty(),
    });
    app.set_bridge_options(ModelRc::new(VecModel::from(options.to_vec())));
    // The interface names a kind by its place in the list above.
    let kind = |index: i32| {
        usize::try_from(index)
            .ok()
            .and_then(|i| BridgeKind::ALL.get(i))
    };

    let (weak, asked) = (app.as_weak(), ask.clone());
    app.on_use_pasted_bridges(move |index, text| {
        let (Some(app), Some(kind)) = (weak.upgrade(), kind(index)) else {
            return;
        };
        match BridgeConfig::pasted(*kind, &text) {
            Ok(config) => {
                app.set_notice("".into());
                asked(Request::Connect(Connection::Bridges(config)));
            }
            Err(e) => app.set_notice(bridge::sentence(&e.to_string()).into()),
        }
    });
    let asked = ask.clone();
    app.on_use_builtin_bridges(move |index| {
        if let Some(config) = kind(index).copied().and_then(BridgeConfig::builtin) {
            asked(Request::Connect(Connection::Bridges(config)));
        }
    });
    app.on_use_no_bridges(move || ask(Request::Connect(Connection::Direct)));
}
