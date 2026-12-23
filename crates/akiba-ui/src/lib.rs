//! Akiba's interface: everything written by hand, under `forbid(unsafe_code)`.
//!
//! The windows are described in `akiba-ui-generated`, the only crate that relaxes that
//! lint, for the code Slint generates (ADR 0013).

use std::rc::Rc;

use akiba_proto::identity::{Nick, NickError};
use akiba_tor::{BridgeConfig, BridgeKind, bridges};
pub use akiba_ui_generated::{AboutWindow, AppWindow, BridgeOption, Screen};
use slint::{
    CloseRequestResponse, ComponentHandle, ModelRc, PlatformError, SharedString, VecModel,
};
use zeroize::Zeroizing;

pub mod bridge;
pub mod flow;
mod password;
pub mod profile_dir;

use flow::Request;
use password::Strength;

/// The application's windows, wired to each other. They start hidden.
pub struct Windows {
    pub app: AppWindow,
    pub about: AboutWindow,
}

impl Windows {
    /// Creates the windows; `ask` gets what the person asks for. Call it on the thread
    /// that runs the event loop.
    pub fn new(ask: impl Fn(Request) + 'static) -> Result<Self, PlatformError> {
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

        let ask = Rc::new(ask);
        wire_profile(&app, ask.clone());
        wire_bridges(&app, ask);
        Ok(Self { app, about })
    }
}

fn wire_profile(app: &AppWindow, ask: Rc<impl Fn(Request) + 'static>) {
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
    let nick = Nick::parse(nick).map_err(|e| match e {
        NickError::Empty => "Choose a nickname.",
        NickError::TooLong => "The nickname is too long: 24 characters at most.",
        NickError::ForbiddenChar(_) => "In a nickname, only letters, digits, - and _ are allowed.",
    })?;
    if Strength::of(password) == Strength::TooShort {
        return Err("The password is too short: 8 characters at least.".into());
    }
    if password != again {
        return Err("The two passwords are different.".into());
    }
    let password = secret(password);
    Ok(Request::Create { nick, password })
}

fn wire_bridges(app: &AppWindow, ask: Rc<impl Fn(Request) + 'static>) {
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
                asked(Request::UseBridges(Some(config)));
            }
            Err(e) => app.set_notice(bridge::sentence(&e.to_string()).into()),
        }
    });
    let asked = ask.clone();
    app.on_use_builtin_bridges(move |index| {
        if let Some(config) = kind(index).copied().and_then(BridgeConfig::builtin) {
            asked(Request::UseBridges(Some(config)));
        }
    });
    app.on_use_no_bridges(move || ask(Request::UseBridges(None)));
}
