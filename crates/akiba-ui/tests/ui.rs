//! Interface tests on Slint's testing backend (software renderer, no window on screen).

use std::{cell::RefCell, rc::Rc, time::Duration};

use akiba_core::Connection;
use akiba_core::directory::Entry;
use akiba_core::events::{
    Command, ContactView, Event, ExchangeId, ExchangeOutcome, MessageState, MessageView,
    PublicRoomView, RequestView, RoomMember, RoomView, Target, UserError,
};
use akiba_core::handshake::InviteId;
use akiba_core::phrase::VerificationCode;
use akiba_core::rooms::{RoomKind, RoomStatus};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{Listing, ListingId, ListingKind};
use akiba_proto::message::{Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::phrase::AbortReason;
use akiba_proto::pow::Work;
use akiba_proto::room::{Ban, OpRecord, Role, RoomName, RoomOp, RoomSettings, Topic};
use akiba_proto::session::RoomInviteId;
use akiba_tor::{BootstrapProgress, BridgeConfig, BridgeError, BridgeKind, Reachability};
use akiba_ui::bridge::{Update, service_text};
use akiba_ui::commands::{ParsedInput, parse};
use akiba_ui::flow::Request;
use akiba_ui::{AboutWindow, AppWindow, PhraseView, Screen, Windows};
use akiba_ui_generated::{BareAbout, MonoProbe, TextProbe};
use i_slint_backend_testing::{
    AccessibleRole, ElementHandle, ElementRoot, TestingBackend, TestingBackendOptions,
};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalSize, Model, SharedString};

const START: u64 = 1_800_000_000_000;

/// Installs the testing backend and returns the last URL the interface asked to open.
fn init() -> Rc<RefCell<Option<SharedString>>> {
    let backend = backend();
    let opened = backend.open_url.clone();
    slint::platform::set_platform(Box::new(backend)).expect("one platform per test thread");
    opened
}

fn backend() -> TestingBackend {
    TestingBackend::new(TestingBackendOptions {
        mock_time: true,
        threading: false,
        renderer_name: Some("software".into()),
    })
}

/// The application, and what it asked for.
struct App {
    windows: Windows,
    asked: Rc<RefCell<Vec<Request>>>,
    clock: ManualClock,
}

impl App {
    fn on(screen: Screen) -> App {
        // A test may open several in turn: the first backend stays.
        let _ = slint::platform::set_platform(Box::new(backend()));
        let asked = Rc::<RefCell<Vec<Request>>>::default();
        let requests = asked.clone();
        let clock = ManualClock::new(Timestamp(START));
        let ask = move |request| requests.borrow_mut().push(request);
        let windows = Windows::new(ask, clock.clone(), None).unwrap();
        windows.show(Update::Ask(screen));
        windows.app.show().unwrap();
        App {
            windows,
            asked,
            clock,
        }
    }

    fn show(&self, update: Update) {
        self.windows.show(update);
        wait(0);
    }

    fn tor(&self, percent: u8, blocked: Option<&str>) {
        let blocked = blocked.map(str::to_owned);
        self.show(Update::Event(Event::TorProgress(BootstrapProgress {
            percent,
            blocked,
        })));
    }

    fn text(&self) -> String {
        labels(&self.windows.app)
    }

    fn find(&self, label: &str) -> ElementHandle {
        ElementHandle::find_by_accessible_label(&self.windows.app, label)
            .next()
            .unwrap_or_else(|| panic!("no {label:?} in:\n{}", self.text()))
    }

    /// Clicks the element of this label at this place among those that bear it.
    fn click_at(&self, label: &str, at: usize) {
        let found = ElementHandle::find_by_accessible_label(&self.windows.app, label).nth(at);
        let element = found.unwrap_or_else(|| panic!("no {label:?} {at} in:\n{}", self.text()));
        element.mock_single_click(PointerEventButton::Left);
        wait(0);
    }

    fn click(&self, label: &str) {
        self.find(label).mock_single_click(PointerEventButton::Left);
        wait(0);
    }

    /// Types where the focus is.
    fn keys(&self, text: &str) {
        for c in text.chars() {
            press(self.windows.app.window(), c);
        }
    }

    fn key(&self, key: Key) {
        press(self.windows.app.window(), key);
        wait(0);
    }

    fn asked(&self) -> Vec<Request> {
        self.asked.take()
    }
}

/// Lets time pass: timers fire, the screens follow their properties.
fn wait(seconds: u64) {
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(seconds * 1000 + 1));
}

fn press(window: &slint::Window, key: impl Into<SharedString>) {
    let text = key.into();
    window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    window.dispatch_event(WindowEvent::KeyReleased { text });
}

/// Every text a screen reader would find in the component.
fn labels(root: &impl ElementRoot) -> String {
    root.root_element()
        .query_descendants()
        .find_all()
        .iter()
        .filter_map(|e| e.accessible_label())
        .map(|l| l.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The pixels of a window, as lit or not.
#[derive(PartialEq)]
struct Ink {
    width: usize,
    lit: Vec<bool>,
}

impl Ink {
    fn of(window: &slint::Window) -> Self {
        let shot = window.take_snapshot().expect("software renderer");
        Self {
            width: shot.width() as usize,
            lit: shot.as_slice().iter().map(|p| p.g > 128).collect(),
        }
    }

    /// Distance between the first and the last lit columns.
    fn span(&self) -> usize {
        let columns = || {
            self.lit
                .iter()
                .enumerate()
                .filter(|(_, lit)| **lit)
                .map(|(i, _)| i % self.width)
        };
        match (columns().min(), columns().max()) {
            (Some(first), Some(last)) => last - first + 1,
            _ => 0,
        }
    }
}

const PLAIN: i32 = 0;
const MESSAGE: i32 = 1;
const PLAIN_ITALIC: i32 = 2;
const ACTION: i32 = 3;

fn draw(probe: &TextProbe, kind: i32, value: &str) -> Ink {
    probe.set_kind(kind);
    probe.set_value(value.into());
    Ink::of(probe.window())
}

#[test]
fn generated_types_are_usable_from_the_forbid_crate() {
    init();
    let app = AppWindow::new().unwrap();
    app.show().unwrap();
    assert!(app.window().is_visible());
    assert!(labels(&app).contains("Akiba"));
}

#[test]
fn about_click_never_opens_a_url() {
    let opened = init();
    // Control: alone, AboutSlint opens https://slint.dev in the browser, outside Tor.
    let bare = BareAbout::new().unwrap();
    bare.show().unwrap();
    ElementHandle::find_by_accessible_label(&bare, "#MadeWithSlint")
        .next()
        .expect("the Slint logo")
        .mock_single_click(PointerEventButton::Left);
    assert!(
        opened
            .borrow_mut()
            .take()
            .is_some_and(|url| url.starts_with("https://slint.dev")),
        "the control must open the browser, or this test proves nothing"
    );

    let about = AboutWindow::new().unwrap();
    about.show().unwrap();
    assert!(
        labels(&about).contains("#MadeWithSlint"),
        "Slint's licence requires AboutSlint"
    );
    let elements = about.root_element().query_descendants().find_all();
    assert!(elements.len() > 5, "only {} elements", elements.len());
    for element in &elements {
        for button in [
            PointerEventButton::Left,
            PointerEventButton::Middle,
            PointerEventButton::Right,
        ] {
            element.mock_single_click(button);
        }
        element.invoke_accessible_default_action();
        assert_eq!(*opened.borrow(), None, "{:?}", element.accessible_label());
    }
    for _ in 0..6 {
        press(about.window(), Key::Tab);
        press(about.window(), Key::Return);
        press(about.window(), " ");
    }
    assert_eq!(*opened.borrow(), None, "a key opened the browser");
}

#[test]
fn about_opens_from_the_main_window_and_escape_closes_it() {
    init();
    let clock = ManualClock::new(Timestamp(START));
    let windows = Windows::new(|_| {}, clock, None).unwrap();
    windows.app.show().unwrap();
    assert!(!windows.about.window().is_visible());
    ElementHandle::find_by_accessible_label(&windows.app, "About")
        .next()
        .expect("Slint's licence requires About to be reachable from the top of the application")
        .mock_single_click(PointerEventButton::Left);
    assert!(windows.about.window().is_visible());
    press(windows.about.window(), Key::Escape);
    assert!(!windows.about.window().is_visible());
}

#[test]
fn message_text_is_drawn_raw() {
    init();
    let probe = TextProbe::new().unwrap();
    probe.show().unwrap();
    for text in ["<b>x</b>", "**x**", "[a](b)", "_y_"] {
        let plain = draw(&probe, PLAIN, text).span();
        let message = draw(&probe, MESSAGE, text).span();
        assert!(plain > 0, "{text}: nothing drawn");
        assert!(message.abs_diff(plain) <= 1, "{text}: {message} {plain}");
    }
}

#[test]
fn no_ligature_changes_what_a_message_says() {
    init();
    let probe = TextProbe::new().unwrap();
    probe.show().unwrap();
    // JetBrains Mono draws "!=" as one sign, "->" as an arrow.
    for text in ["->", "!=", "</", "://", "=>", "www", "--"] {
        for kind in [PLAIN, MESSAGE, PLAIN_ITALIC, ACTION] {
            let whole = draw(&probe, kind, text);
            let mut apart = vec![false; whole.lit.len()];
            for (i, c) in text.chars().enumerate() {
                let alone = format!("{}{c}", "\u{a0}".repeat(i));
                for (all, lit) in apart.iter_mut().zip(draw(&probe, kind, &alone).lit) {
                    *all |= lit;
                }
            }
            assert!(whole.lit == apart, "{text:?}, kind {kind}");
        }
    }
}

#[test]
fn action_text_is_drawn_raw_in_italics() {
    init();
    let probe = TextProbe::new().unwrap();
    probe.show().unwrap();
    for text in ["*x*", "_x_"] {
        let italic = draw(&probe, PLAIN_ITALIC, text);
        let action = draw(&probe, ACTION, text);
        assert!(italic.span() > 0, "{text}: nothing drawn");
        assert!(
            action.span().abs_diff(italic.span()) <= 1,
            "{text}: {} {}",
            action.span(),
            italic.span()
        );
    }
    // Slanted: "l" does not have the same pixels upright.
    assert!(draw(&probe, ACTION, "lll") != draw(&probe, MESSAGE, "lll"));
}

#[test]
fn every_line_of_a_received_text_is_drawn() {
    init();
    let probe = TextProbe::new().unwrap();
    probe.show().unwrap();
    // The second line is the longest: its width shows that it is there. CR alone and the
    // Unicode separators are what a hostile sender could use to hide the rest of a message.
    for text in [
        "a\nhidden line",
        "a\r\nhidden line",
        "a\n\nhidden line",
        "a\rhidden line",
        "a\u{2028}hidden line",
        "a\u{2029}hidden line",
        "a\u{85}hidden line",
        "a\u{b}hidden line",
        "a\u{c}hidden line",
        "a\u{e541}hidden line",
    ] {
        let line = draw(&probe, PLAIN, "hidden line").span();
        for kind in [MESSAGE, ACTION] {
            let drawn = draw(&probe, kind, text).span();
            assert!(drawn + 2 >= line, "{text:?}, kind {kind}: {drawn} < {line}");
        }
    }
}

#[test]
fn ui_uses_the_embedded_mono_font() {
    init();
    let probe = MonoProbe::new().unwrap();
    probe.show().unwrap();
    let width = |text: &str| {
        probe.set_value(text.into());
        probe.get_text_width()
    };
    let one = width("M");
    assert_eq!(width("MMMM"), 4.0 * one);
    assert_eq!(width("iiii"), 4.0 * one);
    // JetBrains Mono advances by 0.6 em. Consolas (0.55), Menlo and DejaVu Sans Mono (0.602),
    // the likely system fonts, do not.
    assert!((one - 0.6 * probe.get_size()).abs() < 0.01, "{one}");
}

#[test]
fn title_size_follows_breakpoints_and_scale() {
    init();
    let app = AppWindow::new().unwrap();
    app.show().unwrap();
    for (width, title) in [
        (640.0, 27.0),
        (899.0, 27.0),
        (900.0, 36.0),
        (1279.0, 36.0),
        (1280.0, 45.0),
        (1679.0, 45.0),
        (1680.0, 54.0),
        (2400.0, 54.0),
    ] {
        app.window().set_size(LogicalSize::new(width, 600.0));
        assert_eq!(app.get_title_size(), title, "width {width}");
    }

    // BM Biscuit is drawn on a 9-pixel grid: it is only sharp at multiples of 9 physical pixels.
    for scale in [1.0f32, 1.25, 1.5, 1.75, 2.0] {
        app.window()
            .dispatch_event(WindowEvent::ScaleFactorChanged {
                scale_factor: scale,
            });
        for width in [760.0, 1000.0, 1300.0, 1700.0] {
            app.window().dispatch_event(WindowEvent::Resized {
                size: LogicalSize::new(width, 600.0),
            });
            let physical = app.get_title_size() * scale;
            let module = (physical / 9.0).round();
            assert!(
                module >= 1.0 && (physical - 9.0 * module).abs() < 0.01,
                "scale {scale}, width {width}: {physical}"
            );
            // "Akiba" is 37 font pixels wide, after a 12 px margin.
            let room = (app.get_side_width() - 12.0) * scale;
            assert!(
                37.0 * module <= room + 0.5,
                "scale {scale}, width {width}: {module} in {room}"
            );
        }
    }
}

#[test]
fn about_credits_the_fonts_and_the_wordlist() {
    init();
    let about = AboutWindow::new().unwrap();
    about.show().unwrap();
    let text = labels(&about);
    for credit in [
        "BM Biscuit",
        "BitmapMania / cooz",
        "JetBrains Mono",
        "SIL Open Font License",
        "Electronic Frontier Foundation",
        "CC BY 4.0",
    ] {
        assert!(text.contains(credit), "{credit} missing from:\n{text}");
    }
}

const PASSWORD: &str = "correct horse battery";

#[test]
fn profile_screen_tab_order_and_labels() {
    let app = App::on(Screen::Create);
    let text = app.text();
    for label in [
        "Nickname",
        "Password",
        "Repeat the password",
        "Create profile",
    ] {
        assert!(text.contains(label), "{label} missing from:\n{text}");
    }
    // The keyboard alone, from the first field, which has the focus.
    app.keys("kenji");
    for _ in 0..2 {
        app.key(Key::Tab);
        app.keys(PASSWORD);
    }
    app.key(Key::Tab);
    assert_eq!(app.find("Nickname").accessible_value().unwrap(), "kenji");
    assert!(app.asked().is_empty());
    app.key(Key::Return);
    match app.asked().as_slice() {
        [Request::Create { nick, password }] => {
            assert_eq!(nick.as_str(), "kenji");
            assert_eq!(password.as_str(), PASSWORD);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_password_is_never_read_aloud_nor_kept_on_screen() {
    for (screen, button) in [
        (Screen::Create, "Create profile"),
        (Screen::Unlock, "Unlock"),
    ] {
        let app = App::on(screen);
        if screen == Screen::Create {
            app.keys("kenji");
            app.key(Key::Tab);
            app.keys(PASSWORD);
            app.key(Key::Tab);
        }
        app.keys(PASSWORD);
        let shown = || {
            app.windows
                .app
                .root_element()
                .query_descendants()
                .find_all()
                .iter()
                .flat_map(|e| [e.accessible_value(), e.accessible_label()])
                .flatten()
                .any(|text| text.contains("horse"))
        };
        assert!(!shown());
        app.click(button);
        assert_eq!(app.asked().len(), 1);
        // The profile did not open: the fields are empty again.
        app.show(Update::Failed(UserError::Storage));
        app.click(button);
        assert!(app.asked().is_empty(), "{screen:?}");
    }
}

#[test]
fn a_wrong_form_says_why_and_asks_nothing() {
    let app = App::on(Screen::Create);
    let fill = |nick: &str, password: &str, again: &str| {
        for (label, text) in [
            ("Nickname", nick),
            ("Password", password),
            ("Repeat the password", again),
        ] {
            app.find(label).set_accessible_value(text);
        }
        app.click("Create profile");
        app.text()
    };
    for (nick, password, again, why) in [
        ("", PASSWORD, PASSWORD, "Choose a nickname."),
        ("a b", PASSWORD, PASSWORD, "letters, digits, - and _"),
        (&"a".repeat(25), PASSWORD, PASSWORD, "24 characters at most"),
        ("kenji", "short", "short", "8 characters at least"),
        (
            "kenji",
            PASSWORD,
            "another one",
            "The two passwords are different.",
        ),
    ] {
        let text = fill(nick, password, again);
        assert!(text.contains(why), "{nick:?}: {why} missing from:\n{text}");
        assert!(app.asked().is_empty());
    }
    fill("kenji", PASSWORD, PASSWORD);
    assert_eq!(app.asked().len(), 1);
    assert!(!app.text().contains("different"), "the old error stays");
}

#[test]
fn strength_meter_is_text_not_color_only() {
    let app = App::on(Screen::Create);
    let mut last = String::new();
    for (password, shown) in [
        ("short", "Strength: weak (8 characters at least)"),
        ("aaaaaaaaaaaa", "Strength: weak"),
        ("kettle-42-moss", "Strength: fair"),
        ("correct horse battery staple", "Strength: strong"),
    ] {
        app.find("Password").set_accessible_value(password);
        wait(0);
        let text = app.text();
        let line = text.lines().find(|l| l.starts_with("Strength")).unwrap();
        assert_eq!(line, shown, "{password}");
        assert_ne!(line, last);
        last = line.to_owned();
    }
}

#[test]
fn each_unlock_error_has_its_own_message() {
    let app = App::on(Screen::Unlock);
    let mut seen = Vec::new();
    for (error, words) in [
        (UserError::WrongPassword, "Wrong password."),
        (
            UserError::ProfileOpen,
            "Akiba is already open with this profile.",
        ),
        (UserError::ProfileDamaged, "This profile is damaged."),
        (UserError::ProfileUnsupported, "another version of Akiba"),
        (UserError::ProfileNotFound, "There is no profile here."),
        (UserError::Storage, "could not be read or written"),
        (UserError::Internal, "Internal error."),
    ] {
        app.show(Update::Failed(error));
        let text = app.text();
        assert!(text.contains(words), "{words} missing from:\n{text}");
        assert!(!seen.contains(&text), "twice:\n{text}");
        seen.push(text);
        // The person can try again.
        app.find("Password").set_accessible_value(PASSWORD);
        app.click("Unlock");
        assert!(matches!(app.asked().as_slice(), [Request::Unlock(_)]));
    }
}

#[test]
fn a_profile_is_opened_once_at_a_time() {
    let app = App::on(Screen::Unlock);
    app.keys(PASSWORD);
    app.key(Key::Return);
    assert_eq!(app.asked().len(), 1);
    assert!(app.text().contains("Opening the profile"));
    app.find("Password").set_accessible_value(PASSWORD);
    app.key(Key::Return);
    app.click("Unlock");
    assert!(app.asked().is_empty());
}

const OFFER: &str = "Tor seems blocked on this network. Use a bridge?";
const OUTSIDE: &str = "reach the bridge outside Tor";
const OBFS4: &str = "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";

#[test]
fn bridges_are_offered_when_tor_is_stuck() {
    let app = App::on(Screen::Tor);
    app.tor(0, None);
    wait(59);
    assert!(app.text().contains("Connecting to Tor: 0 %"));
    assert!(!app.text().contains(OFFER));
    wait(1);
    let text = app.text();
    for label in [OFFER, "obfs4", "Snowflake", "WebTunnel", "Paste bridges"] {
        assert!(text.contains(label), "{label} missing from:\n{text}");
    }
    // What the person types is not taken away when Tor moves again.
    app.tor(10, None);
    assert!(app.text().contains(OFFER));
}

#[test]
fn progress_puts_the_offer_off() {
    let app = App::on(Screen::Tor);
    for percent in [5, 20, 60] {
        app.tor(percent, None);
        wait(50);
        assert!(!app.text().contains(OFFER), "{percent}");
    }
    // The same value again is not progress.
    app.tor(60, None);
    wait(11);
    assert!(app.text().contains(OFFER));
}

#[test]
fn bridges_are_offered_at_once_when_tor_is_blocked() {
    let app = App::on(Screen::Tor);
    app.tor(5, Some("arti's words, with an address 192.0.2.7"));
    let text = app.text();
    assert!(text.contains(OFFER));
    assert!(!text.contains("192.0.2.7"), "{text}");
}

#[test]
fn snowflake_shows_the_outside_tor_warning() {
    let app = App::on(Screen::Tor);
    app.tor(0, Some("blocked"));
    for (kind, warned) in [
        ("obfs4", false),
        ("Snowflake", true),
        ("WebTunnel", true),
        ("obfs4", false),
    ] {
        app.click(kind);
        assert_eq!(app.find(kind).accessible_checked(), Some(true));
        assert_eq!(app.text().contains(OUTSIDE), warned, "{kind}");
    }
    app.click("Snowflake");
    let warning = "Snowflake and WebTunnel reach the bridge outside Tor";
    assert!(app.text().contains(warning));
}

#[test]
fn pasted_bridges_are_checked_then_used() {
    let app = App::on(Screen::Tor);
    app.tor(0, Some("blocked"));
    let paste = |text: &str| {
        app.find("Paste bridges").set_accessible_value(text);
        app.click("Use these bridges");
        app.text()
    };
    assert!(paste("").contains("No bridge was given."));
    let text = paste(&format!("{OBFS4}\nnonsense"));
    assert!(text.contains("Line 2 is not a bridge of this kind."));
    assert!(app.asked().is_empty());
    paste(OBFS4);
    let expected = BridgeConfig::pasted(BridgeKind::Obfs4, OBFS4).unwrap();
    match app.asked().as_slice() {
        [Request::Connect(Connection::Bridges(config))] => assert_eq!(*config, expected),
        other => panic!("{other:?}"),
    }
    // In use: the offer goes away, and comes back if nothing moves.
    app.show(Update::Event(Event::Bridges(Some(BridgeKind::Obfs4))));
    assert!(app.text().contains("through obfs4 bridges"));
    assert!(!app.text().contains(OFFER));
    wait(60);
    assert!(app.text().contains("These bridges do not work so far."));
    app.click("Connect without bridges");
    assert!(matches!(
        app.asked().as_slice(),
        [Request::Connect(Connection::Direct)]
    ));
}

#[test]
fn a_direct_connection_is_only_proposed_instead_of_bridges() {
    let app = App::on(Screen::Tor);
    app.tor(0, Some("blocked"));
    assert!(!app.text().contains("Connect without bridges"));
    // Saved bridges that cannot be used: Tor has not started.
    let missing = BridgeError::LyrebirdMissing("lyrebird".into());
    app.show(Update::TorFailed(UserError::Bridge(missing)));
    assert!(
        app.text()
            .contains("Lyrebird, the program that reaches bridges, is missing")
    );
    assert!(app.text().contains("Connect without bridges"));
}

#[test]
fn the_keyboard_reaches_every_bridge_choice() {
    let app = App::on(Screen::Tor);
    app.tor(0, Some("blocked"));
    // The first choice has the focus.
    app.key(Key::Tab);
    app.key(Key::Return);
    assert_eq!(app.find("Snowflake").accessible_checked(), Some(true));
    app.key(Key::Tab);
    app.keys(" ");
    assert_eq!(app.find("WebTunnel").accessible_checked(), Some(true));
    app.key(Key::Tab);
    app.keys("webtunnel x");
    app.key(Key::Tab);
    app.key(Key::Return);
    assert!(app.text().contains("Line 1 is not a bridge"));
}

const EXPLAINED: &str =
    "Your internet provider can see that you use Tor, not what you do with it. A bridge hides it.";

#[test]
fn the_connection_screen_works_with_the_keyboard() {
    let app = App::on(Screen::Connection);
    let text = app.text();
    for label in ["How should Akiba reach Tor?", EXPLAINED, "Tor: off"] {
        assert!(text.contains(label), "{label} missing from:\n{text}");
    }
    // No answer by chance: no button has the focus.
    app.key(Key::Return);
    app.keys(" ");
    assert!(app.asked().is_empty());
    assert!(!app.text().contains("Paste bridges"));
    // About, in the side column, then the first answer.
    app.key(Key::Tab);
    app.key(Key::Tab);
    app.key(Key::Return);
    assert!(matches!(
        app.asked().as_slice(),
        [Request::Connect(Connection::Direct)]
    ));

    let app = App::on(Screen::Connection);
    for _ in 0..3 {
        app.key(Key::Tab);
    }
    app.key(Key::Return);
    assert!(app.asked().is_empty());
    // The first kind has the focus, then the field.
    for _ in 0..3 {
        app.key(Key::Tab);
    }
    app.keys(OBFS4);
    app.key(Key::Tab);
    app.key(Key::Return);
    let expected = BridgeConfig::pasted(BridgeKind::Obfs4, OBFS4).unwrap();
    match app.asked().as_slice() {
        [Request::Connect(Connection::Bridges(config))] => assert_eq!(*config, expected),
        other => panic!("{other:?}"),
    }
    // Only bridges, from there.
    assert!(!app.text().contains("Connect without bridges"));
}

#[test]
fn the_main_screen_comes_once_connected() {
    let app = App::on(Screen::Tor);
    app.tor(99, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Tor);
    app.tor(100, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Main);
    assert!(app.text().contains("Tor: connected"));
    // A connection lost later does not hide the conversations.
    app.tor(80, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Main);
    assert!(app.text().contains("Tor: 80 %"));
}

#[test]
fn progress_before_the_profile_is_open_changes_no_screen() {
    let app = App::on(Screen::Unlock);
    app.tor(100, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Unlock);
}

#[test]
fn every_screen_fits_the_smallest_window() {
    for screen in [
        Screen::Create,
        Screen::Unlock,
        Screen::Connection,
        Screen::Tor,
    ] {
        let app = App::on(screen);
        let window = app.windows.app.window();
        window.set_size(LogicalSize::new(640.0, 480.0));
        if screen == Screen::Connection {
            app.click("Use a bridge");
            app.click("Snowflake");
            app.show(Update::Failed(UserError::Storage));
        } else if screen == Screen::Tor {
            app.show(Update::Event(Event::Bridges(Some(BridgeKind::Snowflake))));
            app.show(Update::TorFailed(UserError::ProfileDamaged));
            app.click("Snowflake");
        } else {
            app.show(Update::Failed(UserError::Storage));
        }
        let elements = app.windows.app.root_element().query_descendants();
        for element in elements.find_all() {
            let Some(label) = element.accessible_label().filter(|l| !l.is_empty()) else {
                continue;
            };
            let (at, size) = (element.absolute_position(), element.size());
            assert!(
                at.x >= 0.0 && at.x + size.width <= 640.5 && at.y + size.height <= 480.5,
                "{screen:?}: {label:?} at {at:?}, {size:?}"
            );
        }
    }
}

#[test]
fn closing_the_main_window_closes_about_too() {
    let app = App::on(Screen::Main);
    app.click("About");
    assert!(app.windows.about.window().is_visible());
    let window = app.windows.app.window();
    window.dispatch_event(WindowEvent::CloseRequested);
    assert!(!window.is_visible());
    assert!(!app.windows.about.window().is_visible());
}

// The main screen.

const HOUR: u64 = 60 * 60;

/// Someone else, as the core describes them.
struct Person {
    id: PublicIdentity,
    room: RoomId,
}

impl Person {
    fn new(me: &PublicIdentity) -> Person {
        let id = Identity::generate().public();
        let room = RoomId::direct(me, &id);
        Person { id, room }
    }

    fn view(&self, name: &str, online: bool) -> ContactView {
        ContactView {
            identity: self.id,
            local_name: nick(name),
            room: self.room,
            fingerprint: self.id.fingerprint(),
            online,
        }
    }

    fn key(&self) -> String {
        self.id.fingerprint().to_string()
    }
}

fn nick(name: &str) -> Nick {
    Nick::parse(name).unwrap()
}

/// kenji's window, connected, with these contacts.
struct Main {
    app: App,
    me: PublicIdentity,
    people: Vec<Person>,
}

impl Main {
    /// [`Main::with`], everyone online: they can be written to.
    fn online(names: &[&str]) -> Main {
        let main = Main::with(names);
        for person in &main.people {
            let id = person.id;
            main.event(Event::ContactOnline { id, online: true });
        }
        main
    }

    fn with(names: &[&str]) -> Main {
        let app = App::on(Screen::Tor);
        app.windows
            .app
            .window()
            .set_size(LogicalSize::new(1000.0, 600.0));
        app.tor(100, None);
        let me = Identity::generate().public();
        let people: Vec<Person> = names.iter().map(|_| Person::new(&me)).collect();
        let main = Main { app, me, people };
        let named = main.people.iter().zip(names);
        main.event(Event::Contacts(
            named.map(|(p, name)| p.view(name, false)).collect(),
        ));
        main.event(Event::Nick(nick("kenji")));
        main
    }

    fn event(&self, event: Event) {
        self.app.show(Update::Event(event));
    }

    /// Time passes, for the clock and for the timers.
    fn pass(&self, seconds: u64) {
        self.app.clock.advance(Duration::from_secs(seconds));
        wait(1);
    }

    fn message(
        &self,
        with: usize,
        mode: MessageMode,
        state: MessageState,
        body: Body,
    ) -> MessageKey {
        let person = &self.people[with];
        let author = match state {
            MessageState::Received => person.id,
            _ => self.me,
        };
        let key = MessageKey {
            author,
            id: MessageId::random(),
        };
        self.event(Event::Message(MessageView {
            key,
            room: person.room,
            author,
            sent_at: self.app.clock.wall(),
            mode,
            body,
            state,
        }));
        key
    }

    fn received(&self, from: usize, text: &str) -> MessageKey {
        let body = Body::Text(text.into());
        self.message(
            from,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            MessageState::Received,
            body,
        )
    }

    /// Where the messages are written.
    fn composer(&self) -> ElementHandle {
        let elements = self.app.windows.app.root_element().query_descendants();
        let fields = elements.match_predicate(|e| {
            let label = e.accessible_label().unwrap_or_default();
            label.starts_with("Message ") && e.accessible_value().is_some()
        });
        fields.find_first().expect("no conversation is open")
    }

    /// Types a line there, and sends it.
    fn say(&self, line: &str) {
        let field = self.composer();
        field.set_accessible_value(line);
        field.mock_single_click(PointerEventButton::Left);
        self.app.key(Key::Return);
    }

    fn code(&self, id: u64, from: &Person, name: &str) {
        self.event(Event::ExchangeCode {
            id: ExchangeId(id),
            code: VerificationCode(48_210_736),
            peer: from.id,
            nick: nick(name),
            room: None,
        });
    }

    fn ended(&self, id: u64, outcome: ExchangeOutcome) {
        let id = ExchangeId(id);
        self.event(Event::ExchangeEnded { id, outcome });
    }

    fn commands(&self) -> Vec<Command> {
        let command = |request| match request {
            Request::Core(command) => command,
            other => panic!("{other:?}"),
        };
        self.app.asked().into_iter().map(command).collect()
    }

    fn notice(&self) -> String {
        self.app.windows.app.get_notice().to_string()
    }

    fn issue(&self) {
        self.app.click("Add a contact");
        self.app.click("Create a passphrase");
        assert!(matches!(
            self.commands().as_slice(),
            [Command::CreatePhrase { room: None }]
        ));
        self.event(Event::PhraseCreated {
            id: InviteId(7),
            phrase: PHRASE.to_owned().into(),
            expires_at: Timestamp(self.app.clock.wall().0 + HOUR * 1000),
        });
    }

    fn join(&self) {
        self.app.click("Add a contact");
        self.app
            .find("Passphrase you received")
            .set_accessible_value(PHRASE);
        self.app.click("Connect");
        match self.commands().as_slice() {
            [Command::JoinWithPhrase(phrase)] => assert_eq!(phrase.as_str(), PHRASE),
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn shows(&self, wanted: &[&str]) {
        let text = self.app.text();
        for label in wanted {
            assert!(text.contains(label), "{label:?} missing from:\n{text}");
        }
    }

    #[track_caller]
    fn hides(&self, unwanted: &str) {
        let text = self.app.text();
        assert!(!text.contains(unwanted), "{unwanted:?} in:\n{text}");
    }
}

// Words of the EFF list.
const PHRASE: &str = "abacus unwind candle gravel tiger walnut";
const CODE: &str = "4821 · 0736";

#[test]
fn issuer_flow_shows_phrase_countdown_and_code() {
    let main = Main::with(&[]);
    main.issue();
    main.shows(&PHRASE.split(' ').collect::<Vec<_>>());
    main.shows(&[
        "Passphrase · single use · expires in 60:00",
        "Give it in person or through another channel. Never post it in a room.",
        "Copy",
        "Cancel",
    ]);
    main.pass(48);
    main.shows(&["expires in 59:12"]);

    let sam = Person::new(&main.me);
    main.code(3, &sam, "sam");
    main.shows(&[
        "Someone used this passphrase. Compare this code with them, out loud or on a call:",
        CODE,
        "sam",
        &sam.key(),
        "It doesn't match",
    ]);
    main.hides("tiger");
    main.app.click("It matches, add them");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ConfirmCode(ExchangeId(3))]
    ));
    main.shows(&["Waiting for sam to confirm..."]);
    main.event(Event::Contacts(vec![sam.view("sam", false)]));
    main.ended(3, ExchangeOutcome::Added(sam.view("sam", false)));
    main.shows(&["sam is now one of your contacts."]);
    main.app.click("Open the conversation");
    main.shows(&["Message sam", &sam.key()]);
}

#[test]
fn joiner_must_confirm_too() {
    let main = Main::with(&[]);
    main.join();
    main.shows(&["Connecting through Tor..."]);
    let lina = Person::new(&main.me);
    main.code(1, &lina, "lina");
    main.shows(&[CODE, "It matches", "It doesn't match", "lina", &lina.key()]);
    main.hides("Waiting for");
    assert!(main.commands().is_empty(), "nothing is confirmed alone");
    main.app.click("It matches");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ConfirmCode(ExchangeId(1))]
    ));
    main.shows(&["Waiting for lina to confirm..."]);
    main.hides("is now one of your contacts");
    main.ended(1, ExchangeOutcome::Added(lina.view("lina", true)));
    main.shows(&["lina is now one of your contacts."]);
}

#[test]
fn mismatch_shows_that_nobody_was_added() {
    let main = Main::with(&[]);
    main.issue();
    main.code(3, &Person::new(&main.me), "sam");
    main.app.click("It doesn't match");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::RejectCode(ExchangeId(3))]
    ));
    main.ended(3, ExchangeOutcome::Refused(AbortReason::CodeMismatch));
    main.shows(&["The codes do not match: nobody was added."]);
    main.hides(CODE);
    main.hides("is now one of your contacts");
}

#[test]
fn interrupted_exchange_offers_a_new_phrase() {
    // Even before the codes: the phrase is spent all the same.
    for compared in [false, true] {
        for outcome in [
            ExchangeOutcome::Interrupted { known: false },
            ExchangeOutcome::Refused(AbortReason::Expired),
        ] {
            let main = Main::with(&[]);
            main.issue();
            if compared {
                main.code(3, &Person::new(&main.me), "sam");
                main.app.click("It matches, add them");
                main.commands();
            }
            main.ended(3, outcome);
            main.shows(&["nobody was added", "This passphrase cannot be used again."]);
            main.hides("tiger");
            main.app.click("Create a new passphrase");
            assert!(matches!(
                main.commands().as_slice(),
                [Command::CreatePhrase { room: None }]
            ));
        }
    }
}

#[test]
fn eph_and_perm_margins_differ_without_color() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    // Drawn in the margin: the same message in both modes.
    let margin = |mode, words: &str| {
        let body = Body::Text("nice".into());
        let key = main.message(0, mode, MessageState::Received, body);
        main.pass(1);
        main.shows(&[words]);
        let elements = main.app.windows.app.root_element().query_descendants();
        let named = |e: &ElementHandle| e.accessible_label().is_some_and(|l| l.ends_with(words));
        let row = elements.find_all().into_iter().find(named).unwrap();
        let (at, size) = (row.absolute_position(), row.size());
        let ink = Ink::of(main.app.windows.app.window());
        let rows = at.y as usize..(at.y + size.height) as usize;
        let columns = at.x as usize..at.x as usize + 86;
        let drawn: Vec<Vec<bool>> = rows
            .map(|y| {
                columns
                    .clone()
                    .map(|x| ink.lit[y * ink.width + x])
                    .collect()
            })
            .collect();
        main.event(Event::Expired(key));
        drawn
    };
    let eph = margin(
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "ephemeral, 11h59 left: nice",
    );
    let perm = margin(MessageMode::Permanent, "permanent: nice");
    // Black and white: PERM is in a frame, EPH is not.
    let framed = |drawn: &[Vec<bool>]| {
        let full = |line: &&Vec<bool>| {
            let runs = line.split(|lit| !lit).map(<[bool]>::len);
            runs.max().unwrap_or(0) > 25
        };
        drawn.iter().filter(full).count()
    };
    assert!(eph.iter().flatten().any(|lit| *lit), "no EPH margin");
    assert_eq!(framed(&eph), 0);
    assert!(framed(&perm) >= 2, "{}", framed(&perm));
}

#[test]
fn the_composer_is_greyed_while_the_contact_is_offline() {
    const OFFLINE: &str = "Offline: messages can't be delivered";
    let main = Main::with(&["lina", "noor"]);
    let online = |i: usize, online: bool| {
        let id = main.people[i].id;
        main.event(Event::ContactOnline { id, online });
    };
    let greyed = || main.composer().accessible_enabled() == Some(false);
    let placeholder = || main.composer().accessible_placeholder_text().unwrap();
    main.app.click("lina, contact, offline");
    assert!(greyed());
    assert_eq!(placeholder(), OFFLINE);
    main.say("are you there?");
    assert!(main.commands().is_empty());

    online(0, true);
    assert!(!greyed());
    assert!(placeholder().starts_with("Message lina"));
    main.say("are you there?");
    assert!(matches!(main.commands().as_slice(), [Command::Send { .. }]));

    // Nor from another conversation.
    online(0, false);
    online(1, true);
    main.app.click("noor, contact, online");
    main.say("/msg lina hi");
    assert!(main.commands().is_empty());
    assert_eq!(main.notice(), OFFLINE);
}

const LIMIT: &str = "Delivered only when you are both online. Ephemeral messages are lost when their time is up or when you close Akiba.";

#[test]
fn pending_message_explains_the_delivery_limit() {
    let main = Main::online(&["lina"]);
    main.app.click("lina, contact, online");
    main.hides(LIMIT);
    main.say("are you there?");
    match main.commands().as_slice() {
        [Command::Send { to, mode, body }] => {
            assert_eq!(*to, Target::Contact(main.people[0].id));
            assert_eq!(*mode, MessageMode::Ephemeral(Lifetime::DEFAULT));
            assert_eq!(*body, Body::Text("are you there?".into()));
        }
        other => panic!("{other:?}"),
    }
    let body = Body::Text("are you there?".into());
    let key = main.message(
        0,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageState::Pending,
        body,
    );
    main.shows(&["are you there?, pending", LIMIT]);
    main.event(Event::Delivered(key));
    main.hides("pending");
    main.hides(LIMIT);
}

#[test]
fn a_message_the_contact_did_not_take_is_marked() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    let body = Body::Text("are you there?".into());
    let key = main.message(
        0,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageState::Pending,
        body,
    );
    main.event(Event::Refused(key));
    main.shows(&["are you there?, not delivered"]);
    main.hides("pending");
    main.hides(LIMIT);
}

#[test]
fn a_conversation_shown_in_part_says_so() {
    const OLDER: &str = "Older permanent messages are kept on this computer, but not shown yet.";
    let main = Main::with(&["lina", "noor"]);
    main.event(Event::OlderMessages(main.people[0].room));
    main.app.click("noor, contact, offline");
    main.hides(OLDER);
    main.app.click("lina, contact, offline");
    main.shows(&[OLDER]);
}

#[test]
fn the_removal_question_says_what_becomes_of_the_messages() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    main.app.click("Remove contact");
    main.shows(&["The permanent messages stay on this computer, encrypted."]);
    main.hides("will be sent if you add this contact again");
}

#[test]
fn commands_are_parsed() {
    use ParsedInput::*;
    let msg = |to: &str, text: &str| Msg {
        to: to.into(),
        text: text.into(),
    };
    for (input, parsed) in [
        ("hi all", Text("hi all".into())),
        ("either/or", Text("either/or".into())),
        (" /me waves", Text(" /me waves".into())),
        ("/msg lina hi", msg("lina", "hi")),
        (
            "/msg  lina#a3f9  two  words ",
            msg("lina#a3f9", "two  words"),
        ),
        ("/msg lina", msg("lina", "")),
        ("/msg", msg("", "")),
        ("/me waves", Action("waves".into())),
        ("/me", Action("".into())),
        ("/ME waves", Action("waves".into())),
        ("/eph", SetMode(MessageMode::Ephemeral(Lifetime::DEFAULT))),
        ("/perm", SetMode(MessageMode::Permanent)),
        ("/clear", Clear),
        ("/CLEAR", Clear),
        ("/nick sam", Nick("sam".into())),
        ("/nick  sam ", Nick("sam".into())),
        ("/meet", Unknown("/meet".into())),
        ("/", Unknown("/".into())),
    ] {
        assert_eq!(parse(input), parsed, "{input:?}");
    }
    // The others are parsed with the rooms: see every_room_command_is_parsed.
}

#[test]
fn status_bar_reachability_comes_from_the_probe() {
    let main = Main::with(&["lina", "noor"]);
    // Tor being connected says nothing of the service.
    main.shows(&["Tor: connected", "Onion service: not reachable yet"]);
    main.shows(&["Peers: 0", "Profile: unlocked"]);
    let since = Duration::from_secs(1);
    main.event(Event::Reachability(Reachability::Reachable { since }));
    main.shows(&["Onion service: reachable"]);
    main.event(Event::Reachability(Reachability::Unreachable { since }));
    main.shows(&["Onion service: not reachable yet"]);
    main.event(Event::ContactOnline {
        id: main.people[1].id,
        online: true,
    });
    main.shows(&["Peers: 1", "noor, contact, online"]);

    // The reason, once arti's logs gave one.
    let lost = Reachability::Unreachable { since };
    assert_eq!(service_text(lost, false, 0), "not reachable yet");
    assert_eq!(
        service_text(lost, true, 0),
        "not reachable, too many contacts"
    );
    assert_eq!(
        service_text(Reachability::Unknown, false, 2),
        "not reachable, refused by Tor relays"
    );
    // An old refusal does not matter once others get through.
    let reached = Reachability::Reachable { since };
    assert_eq!(service_text(reached, true, 2), "reachable");
}

#[test]
fn duplicate_nicks_show_fingerprints() {
    let main = Main::online(&["lina", "lina", "noor", "Sam", "sam"]);
    let key = |i: usize| main.people[i].key();
    main.shows(&[
        &format!("lina#{}, contact", key(0)),
        &format!("lina#{}, contact", key(1)),
        "noor, contact",
        // Alike is enough.
        &format!("Sam#{}, contact", key(3)),
        &format!("sam#{}, contact", key(4)),
    ]);
    // Taking this person's own nickname shows too.
    main.event(Event::Nick(nick("noor")));
    main.shows(&[&format!("noor#{}, contact", key(2))]);
    main.app.click(&format!("noor#{}, contact, online", key(2)));
    main.received(2, "hi");
    main.shows(&[&format!("noor#{}, ", key(2))]);

    // A command that could mean two people asks which one.
    main.say("/msg lina hi");
    assert!(main.commands().is_empty());
    assert!(main.notice().contains(&format!("lina#{}", key(0))));
    main.say(&format!("/msg lina#{} hi", &key(1)[..6]));
    match main.commands().as_slice() {
        [Command::Send { to, .. }] => assert_eq!(*to, Target::Contact(main.people[1].id)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_look_alike_contact_shows_its_key_in_the_left_column() {
    // "cop" in Latin, then the same shapes in Cyrillic.
    let cyrillic = "\u{0441}\u{043e}\u{0440}";
    let main = Main::online(&["cop", cyrillic, "noor", "rnoor"]);
    let key = |i: usize| main.people[i].key();
    main.shows(&[
        &format!("cop#{}, contact", key(0)),
        &format!("{cyrillic}#{}, contact", key(1)),
        "noor, contact",
        "rnoor, contact",
    ]);
    main.hides("noor#");
    // Taking a look-alike of this person's own nickname shows too.
    main.event(Event::Nick(nick("moor")));
    main.shows(&[&format!("rnoor#{}, contact", key(3)), "noor, contact"]);
    // Their messages carry the key as well.
    main.app
        .click(&format!("{cyrillic}#{}, contact, online", key(1)));
    main.received(1, "hi");
    main.shows(&[&format!("{cyrillic}#{}, ", key(1))]);

    // A command that could mean either asks which one.
    main.say("/msg cop hi");
    assert!(main.commands().is_empty());
    let notice = main.notice();
    assert!(notice.contains(&format!("cop#{}", key(0))), "{notice}");
    assert!(
        notice.contains(&format!("{cyrillic}#{}", key(1))),
        "{notice}"
    );
    main.say(&format!("/msg cop#{} hi", &key(0)[..6]));
    match main.commands().as_slice() {
        [Command::Send { to, .. }] => assert_eq!(*to, Target::Contact(main.people[0].id)),
        other => panic!("{other:?}"),
    }

    // A nickname that mixes alphabets is refused, and the screen says why.
    main.say("/nick k\u{0435}nji");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("could pass for another"),
        "{}",
        main.notice()
    );
}

#[test]
fn current_conversation_is_exposed_as_selected() {
    let main = Main::with(&["lina", "noor"]);
    let selected = |label: &str| {
        let row = main.app.find(label);
        assert_eq!(row.accessible_item_selectable(), Some(true));
        row.accessible_item_selected()
    };
    assert_eq!(selected("lina, contact, offline"), Some(false));
    main.app.click("lina, contact, offline");
    assert_eq!(selected("lina, contact, offline"), Some(true));
    assert_eq!(selected("noor, contact, offline"), Some(false));
    // It stays on the same person when the list changes.
    let renamed = vec![
        main.people[1].view("noor", false),
        main.people[0].view("zoe", false),
    ];
    main.event(Event::Contacts(renamed));
    assert_eq!(selected("zoe, contact, offline"), Some(true));
    assert_eq!(selected("noor, contact, offline"), Some(false));
}

/// What the keyboard can reach on the main screen, by label.
fn controls(app: &App) -> Vec<(String, ElementHandle)> {
    let elements = app.windows.app.root_element().query_descendants();
    let control = |e: ElementHandle| {
        let label = e.accessible_label()?.to_string();
        let reached = match e.accessible_role()? {
            AccessibleRole::Button | AccessibleRole::TextInput => true,
            AccessibleRole::ListItem => e.accessible_item_selectable() == Some(true),
            AccessibleRole::List => {
                label.starts_with("Messages with") || label.starts_with("Messages in")
            }
            _ => false,
        };
        reached.then_some((label, e))
    };
    let elements = elements.find_all();
    elements.into_iter().filter_map(control).collect()
}

fn pixels(app: &App) -> slint::SharedPixelBuffer<slint::Rgba8Pixel> {
    app.windows.app.window().take_snapshot().unwrap()
}

/// The controls that look different after `act`: moving the focus must be visible.
fn changed(app: &App, act: impl FnOnce()) -> Vec<String> {
    let before = pixels(app);
    act();
    let after = pixels(app);
    let differs = |e: &ElementHandle| {
        let (at, size) = (e.absolute_position(), e.size());
        (at.y as usize..(at.y + size.height) as usize).any(|y| {
            let row = |shot: &slint::SharedPixelBuffer<slint::Rgba8Pixel>| {
                let start = y * shot.width() as usize;
                let row = start + at.x as usize..start + (at.x + size.width) as usize;
                shot.as_slice()[row].to_vec()
            };
            row(&before) != row(&after)
        })
    };
    let all = controls(app).into_iter();
    all.filter(|(_, e)| differs(e)).map(|(l, _)| l).collect()
}

/// The control that has the focus: the one that changes when it leaves, but not when the
/// next one loses it in turn.
fn focused(app: &App) -> String {
    let left = changed(app, || app.key(Key::Tab));
    let next = changed(app, || app.key(Key::Tab));
    app.key(Key::Backtab);
    app.key(Key::Backtab);
    let mut one = left.into_iter().filter(|label| !next.contains(label));
    let label = one.next().expect("nothing has the focus");
    assert_eq!(one.next(), None);
    label
}

/// Tab reaches each control once, in a loop, these ones among them.
#[track_caller]
fn every_control_once(main: &Main, place: &str, wanted: &[&str]) {
    let mut left: Vec<String> = controls(&main.app).into_iter().map(|c| c.0).collect();
    for label in wanted {
        let shown = left.iter().any(|l| l.starts_with(label));
        assert!(shown, "{place}: no {label:?} in {left:?}");
    }
    main.app.key(Key::Tab);
    let start = focused(&main.app);
    let mut here = start.clone();
    for _ in 0..left.len() {
        let Some(i) = left.iter().position(|label| *label == here) else {
            panic!("{place}: {here:?} twice, left: {left:?}");
        };
        left.remove(i);
        let moved = changed(&main.app, || main.app.key(Key::Tab));
        let next: Vec<_> = moved.into_iter().filter(|label| *label != here).collect();
        assert_eq!(next.len(), 1, "{place}: from {here:?} to {next:?}");
        here = next[0].clone();
    }
    assert!(left.is_empty(), "{place}: never reached: {left:?}");
    assert_eq!(here, start, "{place}: not a loop");
}

#[test]
fn keyboard_reaches_every_control_once() {
    let main = Main::online(&["lina", "noor"]);
    let smallest = LogicalSize::new(640.0, 480.0);
    main.app.windows.app.window().set_size(smallest);
    let every_control = |place: &str, wanted: &[&str]| every_control_once(&main, place, wanted);
    every_control(
        "no conversation",
        &["lina", "noor", "Add a contact", "Bridges", "About"],
    );
    main.app.click("lina, contact, online");
    main.received(0, "hi");
    assert_eq!(focused(&main.app), "Message lina", "ready to write");
    every_control(
        "conversation",
        &[
            "Rename",
            "Remove contact",
            "Messages with lina",
            "Message mode",
            "Message lina",
        ],
    );
    main.app.click("Rename");
    assert_eq!(focused(&main.app), "Name shown on this computer only");
    every_control("renaming", &["Save", "Keep the old name"]);
    main.app.click("Keep the old name");
    main.app.click("Remove contact");
    assert_eq!(focused(&main.app), "Keep lina");
    every_control("removing", &["Remove lina", "Keep lina"]);
    main.app.click("Keep lina");
    main.app.click("Add a contact");
    every_control("passphrase", &["Create a passphrase", "Connect", "Close"]);
    main.app.click("Close");
    main.issue();
    every_control("issued", &["Copy", "Cancel"]);
    main.code(3, &Person::new(&main.me), "sam");
    // A key typed when the code comes confirms nothing.
    main.app.key(Key::Return);
    main.app.keys(" ");
    assert!(main.commands().is_empty());
    every_control("code", &["It matches, add them", "It doesn't match"]);

    // The keyboard alone: from the field to a sent message.
    main.app.click("lina, contact, online");
    main.commands();
    main.app.keys("hi");
    main.app.key(Key::Return);
    assert!(matches!(main.commands().as_slice(), [Command::Send { .. }]));
}

// Beyond the plan's list.

#[test]
fn a_date_out_of_range_breaks_nothing() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    // A contact chooses the date of a permanent message.
    for sent_at in [0, u64::MAX, i64::MAX as u64, 253_402_300_799_999, START] {
        let author = main.people[0].id;
        main.event(Event::Message(MessageView {
            key: MessageKey {
                author,
                id: MessageId::random(),
            },
            room: main.people[0].room,
            author,
            sent_at: Timestamp(sent_at),
            mode: MessageMode::Permanent,
            body: Body::Text(format!("sent at {sent_at}")),
            state: MessageState::Received,
        }));
        main.shows(&[&format!("permanent: sent at {sent_at}")]);
    }
    main.shows(&["unknown date", "--:--"]);
}

#[test]
fn a_draft_never_goes_to_someone_else() {
    let main = Main::online(&["lina", "noor"]);
    main.app.click("lina, contact, online");
    main.app.keys("for lina only");
    main.app.click("noor, contact, online");
    let draft = || main.composer().accessible_value().unwrap();
    assert_eq!(draft(), "");
    main.app.key(Key::Return);
    assert!(main.commands().is_empty());
    main.app.click("lina, contact, online");
    assert_eq!(draft(), "for lina only");
    // Nor to the next conversation once this contact is gone.
    main.event(Event::Contacts(vec![main.people[1].view("noor", true)]));
    main.hides("Message lina");
    main.app.click("noor, contact, online");
    assert_eq!(draft(), "");
}

#[test]
fn refused_input_stays_and_says_why() {
    let main = Main::online(&["lina"]);
    main.app.click("lina, contact, online");
    let long = "é".repeat(2049);
    for (line, why) in [
        ("/knock", "Write: /knock #name"),
        ("/foo", "There is no command /foo."),
        ("/me", "/me"),
        ("/msg lina", "/msg nickname text"),
        ("/msg orin hi", "orin is not one of your contacts."),
        ("/nick a b", "letters, digits, - and _"),
        (&long, "The message is too long."),
    ] {
        main.say(line);
        let notice = main.notice();
        assert!(notice.contains(why), "{why:?} missing from {notice:?}");
        assert!(main.commands().is_empty(), "{line}");
        assert_eq!(main.composer().accessible_value().unwrap(), line);
    }
    main.say("   ");
    assert!(main.commands().is_empty());
    // Sent: the field and the error go away.
    main.say("/me waves");
    assert_eq!(main.notice(), "");
    assert_eq!(main.composer().accessible_value().unwrap(), "");
    match main.commands().as_slice() {
        [Command::Send { body, .. }] => assert_eq!(*body, Body::Action("waves".into())),
        other => panic!("{other:?}"),
    }
}

#[test]
fn each_conversation_keeps_its_mode() {
    let main = Main::online(&["lina", "noor"]);
    main.app.click("lina, contact, online");
    main.shows(&["Message mode: Ephemeral 12 h"]);
    main.say("/perm");
    main.shows(&["Message mode: Permanent"]);
    main.app.click("noor, contact, online");
    main.shows(&["Message mode: Ephemeral 12 h"]);
    // The mode of the conversation it goes to, which opens.
    main.say("/msg lina hi");
    match main.commands().as_slice() {
        [
            Command::SetMode { conversation, .. },
            Command::Send { to, mode, .. },
        ] => {
            assert_eq!(*conversation, main.people[0].room);
            assert_eq!(*to, Target::Contact(main.people[0].id));
            assert_eq!(*mode, MessageMode::Permanent);
        }
        other => panic!("{other:?}"),
    }
    main.shows(&["Message lina", "Message mode: Permanent"]);
    main.app.click("Message mode: Permanent");
    main.app.click("Ephemeral 12 h");
    main.shows(&["Message mode: Ephemeral 12 h"]);
}

#[test]
fn the_mode_stays_until_changed() {
    let main = Main::online(&["lina", "noor"]);
    let (lina, noor) = (main.people[0].room, main.people[1].room);
    // Kept from the last time: the core tells it at the start.
    main.event(Event::Mode {
        conversation: noor,
        mode: MessageMode::Ephemeral(Lifetime::H8),
    });
    main.app.click("lina, contact, online");
    main.say("/eph 4h");
    let four = MessageMode::Ephemeral(Lifetime::H4);
    assert!(matches!(
        main.commands().as_slice(),
        [Command::SetMode { conversation, mode }] if *conversation == lina && *mode == four
    ));
    for text in ["one", "two"] {
        main.say(text);
        match main.commands().as_slice() {
            [Command::Send { mode, .. }] => assert_eq!(*mode, four),
            other => panic!("{other:?}"),
        }
    }
    // The same again changes nothing, and tells the core nothing.
    main.say("/eph 4h");
    assert!(main.commands().is_empty());
    main.app.click("noor, contact, online");
    main.shows(&["Message mode: Ephemeral 8 h"]);
    main.app.click("lina, contact, online");
    main.shows(&["Message mode: Ephemeral 4 h"]);
    // From the menu.
    main.app.click("Message mode: Ephemeral 4 h");
    main.app.click("Ephemeral 1 h");
    main.shows(&["Message mode: Ephemeral 1 h"]);
    assert!(matches!(
        main.commands().as_slice(),
        [Command::SetMode {
            mode: MessageMode::Ephemeral(Lifetime::H1),
            ..
        }]
    ));
    // Typed wrong: said, and the mode stays.
    main.say("/eph 3h");
    assert!(
        main.notice().contains("Use 1h, 4h, 8h, 12h or 24h"),
        "{}",
        main.notice()
    );
    assert!(main.commands().is_empty());
    main.shows(&["Message mode: Ephemeral 1 h"]);
}

#[test]
fn the_composer_spells_the_mode_out() {
    let main = Main::online(&["lina"]);
    main.app.click("lina, contact, online");
    for (line, spelled) in [
        ("/eph 1h", "Ephemeral 1 h"),
        ("/eph 4h", "Ephemeral 4 h"),
        ("/eph 8h", "Ephemeral 8 h"),
        ("/eph 24h", "Ephemeral 24 h"),
        ("/eph", "Ephemeral 12 h"),
        ("/perm", "Permanent"),
    ] {
        main.say(line);
        main.shows(&[&format!("Message mode: {spelled}")]);
    }
    // The menu: the five lifetimes, then permanent.
    main.app.click("Message mode: Permanent");
    for choice in [
        "Ephemeral 1 h",
        "Ephemeral 4 h",
        "Ephemeral 8 h",
        "Ephemeral 12 h",
        "Ephemeral 24 h",
        "Permanent",
    ] {
        assert!(main.has(choice), "{choice}");
    }

    // In a room of 4 h at most: what goes, and what the menu offers.
    let (family, sam) = main.family();
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(sam, "sam", Role::Member, true),
    ];
    let mut view = room(family, "#family", &main.me, members);
    view.settings.max_lifetime = Lifetime::H4;
    main.event(Event::Rooms(vec![view]));
    main.app.click("#family, private room");
    main.say("/eph 24h");
    main.shows(&["Message mode: Ephemeral 4 h"]);
    let _ = main.commands();
    main.say("hi");
    match main.commands().as_slice() {
        [Command::Send { mode, .. }] => assert_eq!(*mode, MessageMode::Ephemeral(Lifetime::H4)),
        other => panic!("{other:?}"),
    }
    main.app.click("Message mode: Ephemeral 4 h");
    assert!(main.has("Ephemeral 4 h"));
    assert!(!main.has("Ephemeral 8 h"));
    assert!(main.has("Permanent"));
    // A day-long message from sam ends here after 4 h.
    main.event(Event::Message(MessageView {
        key: MessageKey {
            author: sam,
            id: MessageId::random(),
        },
        room: family,
        author: sam,
        sent_at: Timestamp(main.app.clock.wall().0 - 60_000),
        mode: MessageMode::Ephemeral(Lifetime::H24),
        body: Body::Text("for a day".into()),
        state: MessageState::Received,
    }));
    main.shows(&["ephemeral, 3h59 left"]);
}

#[test]
fn a_public_room_offers_only_the_modes_its_settings_allow() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "kenji", 1, true);
    let mut view = public_view(&garden, 2);
    view.max_lifetime = Lifetime::H4;
    view.ephemeral_only = true;
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![view]));
    main.app.click(&format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    ));
    main.shows(&["Message mode: Ephemeral 4 h"]);
    main.app.click("Message mode: Ephemeral 4 h");
    assert!(main.has("Ephemeral 1 h"));
    assert!(!main.has("Ephemeral 8 h"));
    assert!(!main.has("Permanent"));
}

#[test]
fn ephemeral_only_still_refuses_permanent() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    main.app.click("#family, private room");
    main.say("/perm");
    main.shows(&["Message mode: Permanent"]);
    let _ = main.commands();
    let members = vec![member(main.me, "kenji", Role::Owner, true)];
    let mut view = room(family, "#family", &main.me, members);
    view.settings.ephemeral_since = Some(Timestamp(START));
    main.event(Event::Rooms(vec![view]));
    main.shows(&["Message mode: Ephemeral 12 h"]);
    // The lifetimes stay a choice; permanent is not one.
    main.app.click("Message mode: Ephemeral 12 h");
    main.shows(&["Ephemeral only in this room"]);
    assert!(!main.has("Permanent"));
    main.app.click("Ephemeral 4 h");
    main.shows(&["Message mode: Ephemeral 4 h"]);
    let _ = main.commands();
    main.say("/perm");
    assert!(main.commands().is_empty());
    assert!(
        main.notice()
            .contains("This room takes ephemeral messages only."),
        "{}",
        main.notice()
    );
    main.say("hi");
    match main.commands().as_slice() {
        [Command::Send { mode, .. }] => {
            assert_eq!(*mode, MessageMode::Ephemeral(Lifetime::H4))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_owner_sets_the_longest_lifetime() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    main.app.click("#family, private room");
    main.app.click("Room settings");
    main.shows(&["An ephemeral message lives here 24 h at most, whatever its author chose."]);
    main.app.click("Longest lifetime 4 h");
    assert_eq!(main.change_in(family), RoomOp::MaxLifetime(Lifetime::H4));
    // The one already set: nothing to ask.
    main.app.click("Longest lifetime 24 h");
    assert!(main.commands().is_empty());
    main.notice_in(family, main.me, RoomOp::MaxLifetime(Lifetime::H4));
    main.app.click("Close the settings");
    main.shows(&["* ephemeral messages last 4 h at most"]);
}

#[test]
fn only_what_comes_after_the_history_is_new() {
    let main = Main::with(&[]);
    let lina = Person::new(&main.me);
    let app = App::on(Screen::Main);
    let start = Main {
        app,
        me: main.me,
        people: vec![lina],
    };
    let list = vec![start.people[0].view("lina", false)];
    start.event(Event::Contacts(list));
    start.received(0, "old");
    start.event(Event::Nick(nick("kenji")));
    start.hides("new");
    let key = start.received(0, "fresh");
    start.shows(&["lina, contact, offline, 1 new"]);
    // The same message again is an update.
    start.event(Event::Message(MessageView {
        key,
        room: start.people[0].room,
        author: key.author,
        sent_at: start.app.clock.wall(),
        mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
        body: Body::Text("fresh".into()),
        state: MessageState::Received,
    }));
    start.shows(&["lina, contact, offline, 1 new"]);
    start.app.click("lina, contact, offline, 1 new");
    start.hides("1 new");
    start.shows(&["old", "fresh"]);
    assert_eq!(start.app.text().matches("fresh").count(), 1);
}

#[test]
fn the_end_of_the_conversation_stays_on_screen() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    // How far a message is from the bottom of the list, if it is drawn.
    let gap = |text: &str| {
        wait(1);
        let elements = main.app.windows.app.root_element().query_descendants();
        let named = |e: &ElementHandle| e.accessible_label().is_some_and(|l| l.ends_with(text));
        let row = elements.find_all().into_iter().find(named)?;
        let list = main.app.find("Messages with lina");
        let bottom = list.absolute_position().y + list.size().height;
        Some(bottom - row.absolute_position().y - row.size().height)
    };
    let on_screen = |text: &str| gap(text).is_some_and(|gap| gap > -1.0);
    for i in 0..60 {
        main.received(0, &format!("number {i}, {}", "long ".repeat(i % 40)));
    }
    main.received(0, "the last");
    assert!(on_screen(": the last"), "{:?}", gap(": the last"));
    // Less room for the messages.
    main.app.click("Remove contact");
    assert!(on_screen(": the last"), "{:?}", gap(": the last"));
    main.app.click("Keep lina");
    let window = main.app.windows.app.window();
    window.set_size(LogicalSize::new(700.0, 480.0));
    assert!(on_screen(": the last"), "{:?}", gap(": the last"));
    // The person reads what is above: nothing moves.
    main.app.key(Key::Backtab);
    main.app.key(Key::Backtab);
    main.app.key(Key::Home);
    let first = ": number 0, ";
    assert!(gap(first).is_some(), "the keyboard does not go back up");
    main.received(0, "even later");
    assert!(gap(first).is_some());
    assert!(!on_screen(": even later"));
    main.app.key(Key::End);
    assert!(on_screen(": even later"));
}

#[test]
fn an_expired_message_leaves_the_screen() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    let key = main.received(0, "gone soon");
    main.pass(11 * HOUR + 59 * 60);
    main.shows(&["ephemeral, 0h01 left: gone soon"]);
    main.event(Event::Expired(key));
    main.hides("gone soon");
}

#[test]
fn received_text_is_shown_as_it_is() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    let text = "<b>x</b> **y** [a](https://example.org) `z`";
    main.received(0, text);
    main.shows(&[text]);
    let body = Body::Action("*waves* _now_".into());
    main.message(
        0,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageState::Received,
        body,
    );
    main.shows(&["* lina *waves* _now_"]);
}

#[test]
fn renaming_and_removing_a_contact() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    main.app.click("Rename");
    let field = "Name shown on this computer only";
    assert_eq!(main.app.find(field).accessible_value().unwrap(), "lina");
    main.app.find(field).set_accessible_value("a b");
    main.app.click("Save");
    assert!(main.notice().contains("letters, digits, - and _"));
    assert!(main.commands().is_empty());
    main.app.find(field).set_accessible_value("lina-w");
    main.app.click("Save");
    match main.commands().as_slice() {
        [Command::RenameContact(id, name)] => {
            assert_eq!(*id, main.people[0].id);
            assert_eq!(*name, nick("lina-w"));
        }
        other => panic!("{other:?}"),
    }
    main.hides(field);
    main.event(Event::Contacts(vec![main.people[0].view("lina-w", false)]));

    main.app.click("Remove contact");
    main.shows(&["They will not be able to reach you any more."]);
    assert!(main.commands().is_empty(), "removed without being sure");
    main.app.click("Keep lina-w");
    main.app.click("Remove contact");
    main.app.click("Remove lina-w");
    match main.commands().as_slice() {
        [Command::RemoveContact { id, erase: false }] => assert_eq!(*id, main.people[0].id),
        other => panic!("{other:?}"),
    }
    main.event(Event::Contacts(Vec::new()));
    main.hides("lina");
}

#[test]
fn a_question_about_one_contact_is_not_kept_for_the_next() {
    let main = Main::with(&["lina", "noor"]);
    main.app.click("lina, contact, offline");
    main.app.click("Remove contact");
    main.app.click("noor, contact, offline");
    main.hides("Remove noor");
    main.app.click("Rename");
    main.app.click("lina, contact, offline");
    main.hides("Save");
}

#[test]
fn a_phrase_that_reaches_nobody_can_be_corrected() {
    let main = Main::with(&[]);
    main.app.click("Add a contact");
    let field = "Passphrase you received";
    main.app
        .find(field)
        .set_accessible_value("abacus unwind candle gravel tigre walnut");
    main.app.click("Connect");
    assert_eq!(main.notice(), "Word 5 is not in the list.");
    assert!(main.commands().is_empty());
    main.app.click("Close");
    main.join();
    main.event(Event::Error(UserError::PhraseUnreachable));
    assert!(main.notice().contains("Nobody answers with this phrase"));
    assert_eq!(main.app.find(field).accessible_value().unwrap(), PHRASE);
    // Given up while connecting.
    main.app.click("Connect");
    main.commands();
    main.app.click("Cancel");
    assert!(matches!(main.commands().as_slice(), [Command::CancelJoin]));
    main.shows(&["Create a passphrase"]);
}

#[test]
fn a_phrase_given_up_before_it_came_is_cancelled() {
    let main = Main::with(&[]);
    main.app.click("Add a contact");
    main.app.click("Create a passphrase");
    main.commands();
    main.app.click("Cancel");
    main.event(Event::PhraseCreated {
        id: InviteId(9),
        phrase: PHRASE.to_owned().into(),
        expires_at: Timestamp(START + HOUR * 1000),
    });
    main.hides("tiger");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CancelPhrase(InviteId(9))]
    ));
}

#[test]
fn a_phrase_waits_while_the_person_writes_elsewhere() {
    let main = Main::online(&["lina"]);
    main.issue();
    main.app.click("lina, contact, online");
    main.hides("tiger");
    assert!(main.commands().is_empty(), "the phrase was cancelled");
    main.shows(&["Passphrase: 60:00"]);
    // The code comes: it takes neither the screen nor the keys.
    main.code(3, &Person::new(&main.me), "sam");
    assert_eq!(focused(&main.app), "Message lina");
    main.hides(CODE);
    main.app.click("Compare the code");
    main.shows(&[CODE]);
}

#[test]
fn an_expired_phrase_offers_a_new_one() {
    let main = Main::with(&[]);
    main.issue();
    main.pass(HOUR);
    main.hides("tiger");
    main.shows(&["This passphrase has expired.", "Create a new passphrase"]);
    // Nothing is left of it, neither in the window nor once it is closed.
    let view = main.app.windows.app.global::<PhraseView>();
    assert_eq!(view.get_phrase(), "");
    assert_eq!(view.get_words().row_count(), 0);
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CancelPhrase(InviteId(7))]
    ));
    main.app.click("Close");
    main.pass(2);
    main.hides("Nobody was added");
    main.app.click("Add a contact");
    main.shows(&["Create a passphrase"]);
}

#[test]
fn copy_puts_the_phrase_in_the_clipboard() {
    let main = Main::with(&[]);
    main.issue();
    main.app.click("Copy");
    main.app.click("Cancel");
    main.commands();
    main.app.click("Create a passphrase");
    main.commands();
    main.app.click("Cancel");
    main.app.click("Passphrase you received");
    let paste = WindowEvent::KeyPressed {
        text: Key::Control.into(),
    };
    main.app.windows.app.window().dispatch_event(paste);
    main.app.keys("v");
    let field = main.app.find("Passphrase you received");
    assert_eq!(field.accessible_value().unwrap(), PHRASE);
}

#[test]
fn an_error_of_the_core_stays_until_it_is_dismissed() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    main.event(Event::Error(UserError::TooManyMessages));
    main.shows(&["Too many ephemeral messages are kept already."]);
    main.received(0, "hi");
    main.shows(&["Too many ephemeral messages are kept already."]);
    main.app.click("Dismiss");
    main.hides("Too many");
}

#[test]
fn conversations_and_bridges_are_both_reachable_at_any_time() {
    // Before Tor connects: the history can be read.
    let app = App::on(Screen::Tor);
    app.tor(40, None);
    app.click("Read your conversations");
    assert_eq!(app.windows.app.get_screen(), Screen::Main);
    assert!(app.text().contains("Tor: 40 %"));
    // Once connected: the bridges can be changed.
    app.tor(100, None);
    app.click("Bridges");
    assert_eq!(app.windows.app.get_screen(), Screen::Tor);
    let text = app.text();
    assert!(text.contains("Connected to Tor"), "{text}");
    assert!(text.contains("Paste bridges"), "{text}");
    assert!(!text.contains("seems blocked"), "{text}");
    // The same progress again does not take the screen away.
    app.tor(100, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Tor);
    app.show(Update::Event(Event::Bridges(Some(BridgeKind::Obfs4))));
    app.tor(30, None);
    app.tor(100, None);
    assert_eq!(app.windows.app.get_screen(), Screen::Main);
}

#[test]
fn conversations_are_not_offered_before_the_core_runs() {
    let app = App::on(Screen::Tor);
    app.show(Update::TorFailed(UserError::OnionService));
    assert!(!app.text().contains("Read your conversations"));
}

#[test]
fn the_main_screen_fits_every_width() {
    let long = "m".repeat(24);
    let main = Main::with(&[&long, &long, "lina"]);
    let window = main.app.windows.app.window();
    let first = format!("{long}#{}, contact, offline", main.people[0].key());
    let fits = |place: &str| {
        for (width, height) in [
            (640.0, 480.0),
            (1000.0, 600.0),
            (1300.0, 700.0),
            (1700.0, 900.0),
        ] {
            window.set_size(LogicalSize::new(width, height));
            wait(0);
            let elements = main.app.windows.app.root_element().query_descendants();
            for element in elements.find_all() {
                let Some(label) = element.accessible_label().filter(|l| !l.is_empty()) else {
                    continue;
                };
                let (at, size) = (element.absolute_position(), element.size());
                assert!(
                    at.x >= 0.0
                        && at.x + size.width <= width + 0.5
                        && at.y + size.height <= height + 0.5,
                    "{place}, {width}: {label:?} at {at:?}, {size:?}"
                );
            }
        }
        window.set_size(LogicalSize::new(640.0, 480.0));
        wait(0);
    };
    fits("nothing open");
    main.app.click(&first);
    main.received(0, &"long ".repeat(60));
    main.event(Event::Error(UserError::ProfileDamaged));
    fits("conversation");
    main.app.click("Rename");
    fits("renaming");
    main.app.click("Remove contact");
    fits("removing");
    main.app.click("Add a contact");
    fits("passphrase");
    main.app.click("Close");
    main.issue();
    fits("issued");
    main.code(3, &Person::new(&main.me), &long);
    fits("code");
    main.app.click("It matches, add them");
    fits("waiting");
    main.ended(3, ExchangeOutcome::Refused(AbortReason::CodeMismatch));
    fits("failed");

    // A room, its members and a long topic; then the same room, left.
    let name = format!("#{}", "r".repeat(32));
    let mut members = vec![member(main.me, "kenji", Role::Owner, true)];
    members.extend((0..8).map(|_| member(stranger(), &long, Role::Member, false)));
    let mut view = room(room_id(9), &name, &main.me, members);
    view.topic = Topic::parse(&"t".repeat(200)).unwrap();
    main.event(Event::Rooms(vec![view.clone()]));
    main.app.click("Close");
    main.app.click(&format!("{name}, private room"));
    main.notice_in(room_id(9), main.me, RoomOp::Topic(view.topic.clone()));
    fits("room");
    main.app.click("Members (9)");
    fits("room, members open");
    let elements = main.app.windows.app.root_element().query_descendants();
    let one = elements.match_predicate(|e| {
        e.accessible_label()
            .is_some_and(|l| l.ends_with(", member, offline"))
    });
    one.find_first()
        .expect("no member")
        .mock_single_click(PointerEventButton::Left);
    wait(0);
    fits("member menu");
    main.app.click("Close the menu");
    main.app.click(&format!("Invite someone to {name}"));
    fits("inviting");
    main.app.click("Close");
    main.app.click("Room settings");
    fits("settings");
    main.app.click("Close the settings");
    main.event(Event::RoomInvited {
        id: RoomInviteId([3; 16]),
        from: main.people[0].id,
        name: RoomName::parse(&name).unwrap(),
        members: 100,
    });
    fits("invited");
    view.status = RoomStatus::Removed {
        by: Some(main.me),
        banned: true,
    };
    main.event(Event::Rooms(vec![view]));
    fits("room left");
}

#[test]
fn an_older_version_is_named_as_written() {
    let name = Some(nick("lina"));
    assert_eq!(
        akiba_ui::bridge::text(&UserError::OldVersion { name }),
        "lina uses an older version of Akiba: both must update."
    );
    assert_eq!(
        akiba_ui::bridge::text(&UserError::OldVersion { name: None }),
        "The other person uses an older version of Akiba: both must update."
    );
}

#[test]
fn an_exchange_interrupted_with_a_contact_says_a_new_phrase_may_be_needed() {
    let main = Main::with(&["lina"]);
    main.event(Event::Contacts(vec![main.people[0].view("lina", true)]));
    main.issue();
    // She gave another nickname this time: the name kept here is the one shown.
    main.code(3, &main.people[0], "lina_new");
    main.app.click("It matches, add them");
    main.commands();
    main.ended(3, ExchangeOutcome::Interrupted { known: true });
    main.shows(&[
        "The exchange was interrupted: nobody was added. You may need a new passphrase to reach lina again.",
    ]);
}

#[test]
fn an_expired_phrase_leaves_the_screen_when_the_clock_goes_back() {
    let main = Main::with(&[]);
    main.issue();
    // Set back two hours: the wall clock alone would give it three hours.
    main.app.clock.shift_wall(-2 * 3600 * 1000);
    main.pass(HOUR - 1);
    main.shows(&["expires in 00:01"]);
    main.pass(1);
    main.shows(&["This passphrase has expired."]);
    main.hides("tiger");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CancelPhrase(InviteId(7))]
    ));
}

#[test]
fn a_shown_message_never_changes_its_text() {
    let main = Main::with(&["lina"]);
    main.app.click("lina, contact, offline");
    let key = main.received(0, "first words");
    let person = &main.people[0];
    // The same key again, with other words and another state.
    main.event(Event::Message(MessageView {
        key,
        room: person.room,
        author: person.id,
        sent_at: main.app.clock.wall(),
        mode: MessageMode::Permanent,
        body: Body::Text("other words".into()),
        state: MessageState::Refused,
    }));
    main.shows(&["first words"]);
    main.hides("other words");
    // Only the state follows, for its own messages.
    let body = Body::Text("mine".into());
    let mine = main.message(
        0,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageState::Pending,
        body,
    );
    main.event(Event::Message(MessageView {
        key: mine,
        room: person.room,
        author: main.me,
        sent_at: main.app.clock.wall(),
        mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
        body: Body::Text("not mine".into()),
        state: MessageState::Refused,
    }));
    main.shows(&["mine, not delivered"]);
    main.hides("not mine");
}

// Erase, delete for everyone, older messages (plan 3, task 5).

impl Main {
    /// The row of the message with this text.
    fn row(&self, text: &str) -> ElementHandle {
        let end = format!(": {text}");
        let elements = self.app.windows.app.root_element().query_descendants();
        let rows = elements.match_predicate(move |e| {
            e.accessible_role() == Some(AccessibleRole::ListItem)
                && e.accessible_label().is_some_and(|l| l.ends_with(&end))
        });
        rows.find_first()
            .unwrap_or_else(|| panic!("no message {text:?} in:\n{}", self.app.text()))
    }

    fn choose(&self, text: &str) {
        self.row(text).invoke_accessible_default_action();
        wait(0);
    }
}

fn text(text: &str) -> Body {
    Body::Text(text.into())
}

#[test]
fn erase_and_delete_ask_first_and_say_what_stays() {
    const ERASE: &str = "Erase this conversation?";
    const STAYS: &str = "Your copy is erased on this computer. lina keeps theirs.";
    const PENDING: &str = "Messages still pending are erased too: they will not be sent.";
    const DELETE: &str = "Akiba removes it on both sides. A modified app could keep it.";
    let main = Main::online(&["lina"]);
    let room = main.people[0].room;
    main.app.click("lina, contact, online");
    main.message(
        0,
        MessageMode::Permanent,
        MessageState::Delivered,
        text("kept by both"),
    );
    main.received(0, "hello");

    main.app.click("Erase the conversation on this computer");
    main.shows(&[ERASE, STAYS]);
    main.hides(PENDING);
    assert!(main.commands().is_empty(), "erased without being sure");
    assert_eq!(focused(&main.app), "Keep the conversation");
    main.app.click("Keep the conversation");
    main.hides(ERASE);
    main.message(
        0,
        MessageMode::Permanent,
        MessageState::Pending,
        text("not sent yet"),
    );
    main.say("/clear");
    main.shows(&[ERASE, STAYS, PENDING]);
    assert!(main.commands().is_empty());
    main.app.click("Erase the conversation");
    match main.commands().as_slice() {
        [Command::EraseConversation(r)] => assert_eq!(*r, room),
        other => panic!("{other:?}"),
    }
    main.event(Event::Erased(room));
    main.hides(ERASE);
    for gone in ["kept by both", "not sent yet", "hello"] {
        main.hides(gone);
    }

    let mine = main.message(
        0,
        MessageMode::Permanent,
        MessageState::Delivered,
        text("regret"),
    );
    main.received(0, "theirs");
    main.message(
        0,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageState::Delivered,
        text("brief"),
    );
    // Only the own permanent messages.
    for other in ["theirs", "brief"] {
        main.choose(other);
        main.hides("Delete for everyone");
    }
    main.choose("regret");
    main.app.click("Delete for everyone");
    main.shows(&[DELETE]);
    assert!(main.commands().is_empty(), "deleted without being sure");
    main.app.click("Keep the message");
    main.hides(DELETE);
    main.shows(&["regret"]);
    main.choose("regret");
    main.app.click("Delete for everyone");
    main.app.click("Delete it");
    match main.commands().as_slice() {
        [Command::DeleteMessage { room: r, key }] => assert_eq!((*r, *key), (room, mine)),
        other => panic!("{other:?}"),
    }
    main.event(Event::Deleted { room, key: mine });
    main.hides("regret");
    main.hides(DELETE);

    // Removing can erase as well.
    main.app.click("Remove contact");
    main.shows(&["The permanent messages stay on this computer, encrypted."]);
    main.app.click("Remove lina and erase the messages");
    match main.commands().as_slice() {
        [Command::RemoveContact { id, erase: true }] => assert_eq!(*id, main.people[0].id),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_full_conversation_says_what_to_do() {
    const HERE: &str =
        "This conversation reached 200 MB. Erase it to receive permanent messages again.";
    const THERE: &str = "lina has no room left for your permanent messages.";
    let main = Main::with(&["lina"]);
    let room = main.people[0].room;
    main.app.click("lina, contact, offline");
    main.event(Event::StorageFull {
        room,
        theirs: false,
    });
    main.shows(&[HERE]);
    main.event(Event::StorageFull { room, theirs: true });
    main.shows(&[THERE]);
    main.event(Event::Erased(room));
    main.hides(HERE);
    let key = main.message(
        0,
        MessageMode::Permanent,
        MessageState::Pending,
        text("at last"),
    );
    main.event(Event::Delivered(key));
    main.hides(THERE);
}

#[test]
fn older_messages_are_shown_on_demand() {
    const OLDER: &str = "Older permanent messages are kept on this computer, but not shown yet.";
    let main = Main::with(&["lina"]);
    let person = &main.people[0];
    let room = person.room;
    main.app.click("lina, contact, offline");
    main.message(
        0,
        MessageMode::Permanent,
        MessageState::Received,
        text("recent"),
    );
    main.event(Event::OlderMessages(room));
    main.shows(&[OLDER]);
    main.app.click("Show older messages");
    match main.commands().as_slice() {
        [Command::ReadOlder { room: r }] => assert_eq!(*r, room),
        other => panic!("{other:?}"),
    }
    let old = MessageView {
        key: MessageKey {
            author: person.id,
            id: MessageId::random(),
        },
        room,
        author: person.id,
        sent_at: Timestamp(START - 1000),
        mode: MessageMode::Permanent,
        body: text("long ago"),
        state: MessageState::Received,
    };
    main.event(Event::History {
        room,
        messages: vec![old],
        more: false,
    });
    main.hides(OLDER);
    main.hides("Show older messages");
    let rows: Vec<String> = main
        .app
        .windows
        .app
        .global::<akiba_ui::TalkView>()
        .get_messages()
        .iter()
        .map(|r| r.text.to_string())
        .collect();
    assert_eq!(rows, ["long ago", "recent"]);
}

// Plan 3, task 18: private rooms in the main window.

/// A member of a room, as the core describes them.
fn member(identity: PublicIdentity, name: &str, role: Role, online: bool) -> RoomMember {
    RoomMember {
        identity,
        nick: nick(name),
        role,
        online,
        joined_at: Timestamp(START),
        invited_by: None,
        by_phrase: false,
    }
}

fn stranger() -> PublicIdentity {
    Identity::generate().public()
}

fn room_id(n: u8) -> RoomId {
    RoomId([n; 32])
}

/// An active room; this person's role is the one of its member `me`, if there.
fn room(id: RoomId, name: &str, me: &PublicIdentity, members: Vec<RoomMember>) -> RoomView {
    RoomView {
        room: id,
        name: RoomName::parse(name).unwrap(),
        topic: Topic::parse("").unwrap(),
        settings: RoomSettings::default(),
        on_lobby: false,
        status: RoomStatus::Active,
        my_role: members.iter().find(|m| m.identity == *me).map(|m| m.role),
        me: *me,
        moderators: (members.iter())
            .filter(|m| m.role == Role::Moderator)
            .map(|m| m.identity)
            .collect(),
        members,
        bans: Vec::new(),
        open: true,
        muted_until: None,
    }
}

impl Main {
    fn in_room(&self, room: RoomId, author: PublicIdentity, text: &str) -> MessageKey {
        let key = MessageKey {
            author,
            id: MessageId::random(),
        };
        let state = match author == self.me {
            true => MessageState::Delivered,
            false => MessageState::Received,
        };
        self.event(Event::Message(MessageView {
            key,
            room,
            author,
            sent_at: self.app.clock.wall(),
            mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
            body: Body::Text(text.into()),
            state,
        }));
        key
    }

    fn notice_in(&self, room: RoomId, author: PublicIdentity, op: RoomOp) {
        self.event(Event::RoomNotice {
            room,
            at: self.app.clock.wall(),
            notice: OpRecord { author, op },
        });
    }

    /// kenji owner of #family, with lina (a contact, whose card says "lin") and sam.
    fn family(&self) -> (RoomId, PublicIdentity) {
        let id = room_id(1);
        let sam = stranger();
        let members = vec![
            member(self.me, "kenji", Role::Owner, true),
            member(self.people[0].id, "lin", Role::Member, true),
            member(sam, "sam", Role::Member, false),
        ];
        self.event(Event::Rooms(vec![room(id, "#family", &self.me, members)]));
        (id, sam)
    }

    #[track_caller]
    fn order(&self, labels: &[&str]) {
        let text = self.app.text();
        let mut from = 0;
        for label in labels {
            let Some(at) = text[from..].find(label) else {
                panic!("{label:?} missing, or out of order, in:\n{text}");
            };
            from += at + label.len();
        }
    }
}

#[test]
fn rooms_are_listed_with_their_unread_count() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    main.in_room(family, sam, "hi all");
    main.in_room(family, main.people[0].id, "hello");
    main.order(&[
        "My private rooms",
        "#family, private room, 2 new",
        "Direct",
        "lina, contact, offline",
        "Create a room",
        "Add a contact",
    ]);
    // A room message is not one of lina's.
    main.app.click("lina, contact, offline");
    main.hides("hello");
    main.app.click("#family, private room, 2 new");
    main.shows(&["#family, private room", "hi all", "hello"]);
    main.hides("2 new");
    // Shown with the name of this computer for a contact, with the card's otherwise.
    main.shows(&["lina, ", "sam, "]);
    main.say("hello there");
    match main.commands().as_slice() {
        [Command::Send { to, mode, .. }] => {
            assert_eq!(*to, Target::Room(family));
            assert_eq!(*mode, MessageMode::Ephemeral(Lifetime::DEFAULT));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_room_is_created_from_the_left_column_or_by_command() {
    let main = Main::online(&["lina"]);
    main.app.click("Create a room");
    main.app
        .find("Name of the new private room")
        .set_accessible_value("#family");
    main.app.click("Create");
    match main.commands().as_slice() {
        [
            Command::CreateRoom {
                name,
                kind: RoomKind::Unlisted,
            },
        ] => assert_eq!(name.as_str(), "family"),
        other => panic!("{other:?}"),
    }
    main.app.click("Create a room");
    main.app
        .find("Name of the new private room")
        .set_accessible_value("a b");
    main.app.click("Create");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("letters, digits"),
        "{}",
        main.notice()
    );

    main.app.click("lina, contact, online");
    main.say("/create #x");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CreateRoom {
            kind: RoomKind::Public,
            ..
        }]
    ));
    main.say("/create -private #x");
    match main.commands().as_slice() {
        [
            Command::CreateRoom {
                name,
                kind: RoomKind::Unlisted,
            },
        ] => assert_eq!(name.as_str(), "x"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn members_are_grouped_by_role_and_folded_under_900px() {
    let main = Main::with(&["lina"]);
    let (orin, noor, sam, yuki) = (stranger(), stranger(), stranger(), stranger());
    let members = vec![
        member(orin, "orin", Role::Owner, true),
        member(main.me, "kenji", Role::Moderator, true),
        member(main.people[0].id, "lina", Role::Moderator, false),
        member(noor, "noor", Role::Member, true),
        member(sam, "sam", Role::Member, false),
        member(yuki, "yuki", Role::Member, false),
    ];
    let mut view = room(room_id(1), "#akiba-dev", &main.me, members);
    view.topic = Topic::parse("spike results").unwrap();
    main.event(Event::Rooms(vec![view]));
    main.app.click("#akiba-dev, private room");
    main.shows(&["private room · 6 members · topic: spike results"]);
    main.order(&[
        "Owner",
        "orin, owner, online",
        "Moderators",
        "kenji, moderator, online",
        "lina, moderator, offline",
        "Members",
        "noor, member, online",
        "sam, member, offline",
        "yuki, member, offline",
    ]);
    main.hides("Members (6)");

    main.app
        .windows
        .app
        .window()
        .set_size(LogicalSize::new(640.0, 480.0));
    wait(0);
    main.hides("orin, owner");
    main.app.click("Members (6)");
    main.shows(&["orin, owner, online", "yuki, member, offline"]);
    main.app.click("Members (6)");
    main.hides("orin, owner");
}

#[test]
fn two_rooms_with_the_same_name_can_be_told_apart() {
    let main = Main::with(&["lina"]);
    let (orin, noor) = (stranger(), stranger());
    let ours = room(
        room_id(1),
        "#family",
        &main.me,
        vec![
            member(orin, "orin", Role::Owner, true),
            member(main.me, "kenji", Role::Member, true),
        ],
    );
    let theirs = room(
        room_id(2),
        "#Family",
        &main.me,
        vec![
            member(noor, "noor", Role::Owner, true),
            member(main.me, "kenji", Role::Member, true),
        ],
    );
    let alone = room(
        room_id(3),
        "#dunes",
        &main.me,
        vec![member(main.me, "kenji", Role::Owner, true)],
    );
    main.event(Event::Rooms(vec![ours, theirs, alone]));
    let first = format!("#family, owner #{}, private room", orin.fingerprint());
    let second = format!("#Family, owner #{}, private room", noor.fingerprint());
    main.shows(&[&first, &second, "#dunes, private room"]);
    main.hides("#dunes, owner");
    main.app.click(&second);
    main.shows(&[&format!("owner #{} · private room", noor.fingerprint())]);
}

#[test]
fn an_ambiguous_member_is_never_guessed() {
    let main = Main::with(&["lina"]);
    let (sam, other_sam, rnoor, moor) = (stranger(), stranger(), stranger(), stranger());
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(sam, "sam", Role::Member, false),
        member(other_sam, "Sam", Role::Member, false),
        member(rnoor, "rnoor", Role::Member, false),
        member(moor, "moor", Role::Member, false),
    ];
    let id = room_id(1);
    main.event(Event::Rooms(vec![room(id, "#family", &main.me, members)]));
    main.app.click("#family, private room");
    main.shows(&[
        &format!("sam#{}, member", sam.fingerprint()),
        &format!("Sam#{}, member", other_sam.fingerprint()),
        &format!("rnoor#{}, member", rnoor.fingerprint()),
    ]);
    for (typed, both) in [("sam", [sam, other_sam]), ("moor", [rnoor, moor])] {
        main.say(&format!("/kick {typed}"));
        assert!(main.commands().is_empty(), "{typed}");
        let notice = main.notice();
        assert!(notice.starts_with("Which one?"), "{notice}");
        for who in both {
            assert!(notice.contains(&who.fingerprint().to_string()), "{notice}");
        }
    }
    main.say("/kick orin");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("orin is not in this room."),
        "{}",
        main.notice()
    );
    let prefix = &other_sam.fingerprint().to_string()[..6];
    main.say(&format!("/kick sam#{prefix}"));
    match main.commands().as_slice() {
        [Command::ChangeRoom { room, op }] => {
            assert_eq!(*room, id);
            assert_eq!(*op, RoomOp::Kick(other_sam));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn room_commands_ask_the_core() {
    let main = Main::online(&["lina", "noor"]);
    let (family, sam) = main.family();
    let lina = main.people[0].id;
    main.app.click("#family, private room");
    let op = |line: &str| {
        main.say(line);
        let commands = main.commands();
        let notice = main.notice();
        match commands.as_slice() {
            [Command::ChangeRoom { room, op }] if *room == family => op.clone(),
            other => panic!("{line}: {other:?} {notice}"),
        }
    };
    assert_eq!(op("/op lina"), RoomOp::Op(lina));
    assert_eq!(op("/deop lina"), RoomOp::Deop(lina));
    assert_eq!(op("/kick sam"), RoomOp::Kick(sam));
    assert_eq!(
        op("/ban sam"),
        RoomOp::Ban {
            who: sam,
            nick: nick("sam"),
        }
    );
    assert_eq!(op("/owner lina"), RoomOp::Transfer(lina));
    assert_eq!(
        op("/topic spike results"),
        RoomOp::Topic(Topic::parse("spike results").unwrap())
    );
    // Gone from the room: found in its bans.
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(lina, "lin", Role::Member, true),
    ];
    let mut view = room(family, "#family", &main.me, members);
    view.bans = vec![Ban {
        who: sam,
        nick: nick("sam"),
    }];
    main.event(Event::Rooms(vec![view]));
    assert_eq!(op("/unban sam"), RoomOp::Unban(sam));
    main.say("/kick sam");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("sam is not in this room."),
        "{}",
        main.notice()
    );
    main.say("/unban lina");
    assert!(
        main.notice().contains("lina is not banned here."),
        "{}",
        main.notice()
    );

    // A contact: lina is in, noor not yet.
    main.say("/invite noor");
    match main.commands().as_slice() {
        [Command::Invite { room, who }] => {
            assert_eq!((*room, *who), (family, main.people[1].id));
        }
        other => panic!("{other:?}"),
    }
    for (line, why) in [
        ("/kick", "Write: /kick nickname"),
        ("/invite orin", "orin is not one of your contacts."),
        ("/topic \u{202e}x", "control"),
        ("/clear", "Leave the room, then forget it"),
    ] {
        main.say(line);
        assert!(main.commands().is_empty(), "{line}");
        assert!(main.notice().contains(why), "{line}: {}", main.notice());
    }

    // A command of the rooms, out of one.
    main.app.click("lina, contact, online");
    main.say("/kick sam");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("/kick works in a room."),
        "{}",
        main.notice()
    );
    main.say("/part");
    assert!(main.commands().is_empty());
}

#[test]
fn leaving_a_room_asks_the_owner_first() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    main.app.click("#family, private room");
    // The owner, without a moderator: the room stays without one.
    main.say("/part");
    assert!(main.commands().is_empty());
    main.shows(&["Nobody will be able to invite, remove or ban anyone after you leave."]);
    main.app.click("Stay in #family");
    assert!(main.commands().is_empty());
    main.say("/part");
    main.app.click("Leave #family");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::LeaveRoom(room)] if *room == family
    ));
    // With a moderator, they become the owner.
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(main.people[0].id, "lin", Role::Moderator, true),
    ];
    main.event(Event::Rooms(vec![room(
        family, "#family", &main.me, members,
    )]));
    main.say("/part");
    main.shows(&["lina becomes the owner."]);
    // A plain member leaves at once.
    let members = vec![
        member(main.people[0].id, "lin", Role::Owner, true),
        member(main.me, "kenji", Role::Member, true),
    ];
    main.event(Event::Rooms(vec![room(
        family, "#family", &main.me, members,
    )]));
    main.app.click("Stay in #family");
    main.say("/part");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::LeaveRoom(room)] if *room == family
    ));
}

#[test]
fn a_topic_and_a_notice_are_drawn_raw() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    let raw = "<b>x</b> **x** [a](b) _y_";
    let members = vec![member(main.me, "kenji", Role::Owner, true)];
    let mut view = room(family, "#family", &main.me, members);
    view.topic = Topic::parse(raw).unwrap();
    main.event(Event::Rooms(vec![view]));
    main.notice_in(family, main.me, RoomOp::Topic(Topic::parse(raw).unwrap()));
    main.app.click("#family, private room");
    main.shows(&[
        &format!("private room · 1 member · topic: {raw}"),
        &format!("* topic: {raw}"),
    ]);
}

#[test]
fn room_notices_say_what_happened_and_who_did_it() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    let (me, lina) = (main.me, main.people[0].id);
    let added = |by_phrase| RoomOp::Add {
        who: sam,
        at: Timestamp(START),
        by_phrase,
    };
    for (author, op, text) in [
        (
            me,
            added(true),
            "sam joined with a passphrase from kenji (code verified)",
        ),
        (me, added(false), "sam joined, invited by kenji"),
        (lina, RoomOp::Leave(lina), "lina left"),
        (me, RoomOp::Kick(sam), "sam was removed by kenji"),
        (
            me,
            RoomOp::Ban {
                who: sam,
                nick: nick("sam"),
            },
            "sam was banned by kenji",
        ),
        (me, RoomOp::Unban(sam), "sam is no longer banned, by kenji"),
        (me, RoomOp::Op(lina), "lina is now a moderator"),
        (me, RoomOp::Deop(lina), "lina is no longer a moderator"),
        (me, RoomOp::Transfer(lina), "lina is now the owner"),
        (me, RoomOp::Abandon, "kenji left the room without an owner"),
        (
            me,
            RoomOp::EphemeralOnly(Some(Timestamp(START))),
            "ephemeral messages only from now on",
        ),
        (
            me,
            RoomOp::EphemeralOnly(None),
            "permanent messages allowed again",
        ),
        (
            me,
            RoomOp::History(true),
            "new members will see the history",
        ),
        (
            me,
            RoomOp::History(false),
            "new members will not see the history",
        ),
    ] {
        main.notice_in(family, author, op);
        main.app.click("#family, private room");
        main.shows(&[&format!("* {text}")]);
    }
    // Not counted as new messages.
    main.app.click("lina, contact, offline");
    main.notice_in(family, me, RoomOp::Kick(sam));
    main.shows(&["#family, private room"]);
    main.hides("#family, private room, 1 new");
}

#[test]
fn a_removed_room_is_read_only_and_says_by_whom() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    let lina = main.people[0].id;
    main.in_room(family, lina, "before");
    main.app.click("#family, private room, 1 new");
    let ended = |status| RoomView {
        room: family,
        name: RoomName::parse("#family").unwrap(),
        topic: Topic::parse("").unwrap(),
        settings: RoomSettings::default(),
        on_lobby: false,
        status,
        my_role: None,
        me: main.me,
        members: Vec::new(),
        moderators: Vec::new(),
        bans: Vec::new(),
        open: true,
        muted_until: None,
    };
    for (status, label, says) in [
        (
            RoomStatus::Removed {
                by: Some(lina),
                banned: false,
            },
            "#family, private room, removed",
            "You were removed from #family by lina.",
        ),
        (
            RoomStatus::Removed {
                by: Some(lina),
                banned: true,
            },
            "#family, private room, banned",
            "You were banned from #family by lina.",
        ),
        (
            RoomStatus::Left,
            "#family, private room, left",
            "You left #family.",
        ),
        (
            RoomStatus::Leaving,
            "#family, private room, leaving",
            "Leaving #family: a member online will confirm it.",
        ),
    ] {
        main.event(Event::Rooms(vec![ended(status)]));
        main.app.click(label);
        main.shows(&[says, "before"]);
        let elements = main.app.windows.app.root_element().query_descendants();
        let fields = elements.match_predicate(|e| {
            let label = e.accessible_label().unwrap_or_default();
            label.starts_with("Message ") && e.accessible_value().is_some()
        });
        assert!(
            fields.find_first().is_none(),
            "{label}: a field to write in"
        );
    }
    main.event(Event::Rooms(vec![ended(RoomStatus::Left)]));
    main.app.click("Forget this room");
    main.shows(&["Forget #family? Its messages are erased from this computer."]);
    assert_eq!(focused(&main.app), "Keep the room");
    main.app.click("Keep the room");
    assert!(main.commands().is_empty());
    main.app.click("Forget this room");
    main.app.click("Forget the room");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ForgetRoom(room)] if *room == family
    ));
    // Leaving still: nothing to forget yet.
    main.event(Event::Rooms(vec![ended(RoomStatus::Leaving)]));
    main.hides("Forget this room");
    main.event(Event::Rooms(Vec::new()));
    main.event(Event::Erased(family));
    main.hides("#family");
}

#[test]
fn an_unreadable_room_is_listed_and_can_be_forgotten() {
    let main = Main::with(&["lina"]);
    let id = room_id(0xab);
    main.event(Event::RoomsUnreadable(vec![id]));
    let label = "unreadable room #abababab";
    main.app.click(label);
    main.shows(&[
        "This room does not read back from your profile. Akiba keeps its data as it is, encrypted, and shows nothing of it.",
    ]);
    main.app.click("Forget this room");
    main.shows(&[
        "Forget this room? What is left of it on this computer is erased, its messages too.",
    ]);
    assert_eq!(focused(&main.app), "Keep the room");
    main.app.click("Forget the room");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ForgetRoom(room)] if *room == id
    ));
    main.event(Event::Erased(id));
    main.event(Event::RoomsUnreadable(Vec::new()));
    main.hides(label);
}

#[test]
fn the_keyboard_reaches_rooms_and_members_once() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    main.in_room(family, main.people[0].id, "hi");
    main.app.click("#family, private room, 1 new");
    assert_eq!(focused(&main.app), "Message #family", "ready to write");
    every_control_once(
        &main,
        "room",
        &[
            "#family, private room",
            "lina, contact",
            "Create a room",
            "Add a contact",
            "kenji, owner",
            "lina, member",
            "sam, member",
            "Messages in #family",
            "Message mode",
            "Message #family",
            "Bridges",
            "About",
        ],
    );
    main.app
        .windows
        .app
        .window()
        .set_size(LogicalSize::new(640.0, 480.0));
    wait(0);
    every_control_once(&main, "room, narrow", &["Members (3)", "Message #family"]);
    main.app.click("Members (3)");
    every_control_once(&main, "room, members open", &["Members (3)", "sam, member"]);
    // Enter on a room opens it.
    main.app.click("lina, contact, offline");
    main.app.key(Key::Tab);
    let mut tries = 0;
    while focused(&main.app) != "#family, private room" {
        main.app.key(Key::Backtab);
        tries += 1;
        assert!(tries < 40, "never reached the room");
    }
    main.app.key(Key::Return);
    assert_eq!(focused(&main.app), "Message #family");
}

// Security review of task 18.

#[test]
fn a_member_never_passes_for_a_contact_who_is_not_in_the_room() {
    let main = Main::with(&["lina"]);
    let mallory = stranger();
    let id = room_id(1);
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(mallory, "Lina", Role::Member, true),
    ];
    main.event(Event::Rooms(vec![room(id, "#family", &main.me, members)]));
    main.app.click("#family, private room");
    main.in_room(id, mallory, "hi");
    let shown = format!("Lina#{}", mallory.fingerprint());
    main.shows(&[&format!("{shown}, member, online"), &format!("{shown}, ")]);
    main.say("/op lina");
    assert!(main.commands().is_empty());
    let notice = main.notice();
    assert!(
        notice.contains(&mallory.fingerprint().to_string()),
        "{notice}"
    );
    assert!(notice.contains("not in this room"), "{notice}");
    let prefix = &mallory.fingerprint().to_string()[..6];
    main.say(&format!("/op lina#{prefix}"));
    match main.commands().as_slice() {
        [Command::ChangeRoom { op, .. }] => assert_eq!(*op, RoomOp::Op(mallory)),
        other => panic!("{other:?}"),
    }
}

// Plan 3, task 19: inviting, settings and sanctions.

impl Main {
    fn permanent_in(&self, room: RoomId, author: PublicIdentity, text: &str) -> MessageKey {
        let key = MessageKey {
            author,
            id: MessageId::random(),
        };
        let state = match author == self.me {
            true => MessageState::Delivered,
            false => MessageState::Received,
        };
        self.event(Event::Message(MessageView {
            key,
            room,
            author,
            sent_at: self.app.clock.wall(),
            mode: MessageMode::Permanent,
            body: Body::Text(text.into()),
            state,
        }));
        key
    }

    /// Whether a screen reader finds exactly this label.
    fn has(&self, label: &str) -> bool {
        self.app.text().lines().any(|line| line == label)
    }

    /// The one change asked of the core, in this room.
    #[track_caller]
    fn change_in(&self, room: RoomId) -> RoomOp {
        match self.commands().as_slice() {
            [Command::ChangeRoom { room: r, op }] if *r == room => op.clone(),
            other => panic!("{other:?} {}", self.notice()),
        }
    }
}

/// Everything a member's menu could hold, about `name`.
fn every_action(name: &str) -> [String; 6] {
    [
        format!("Make {name} a moderator"),
        format!("Remove {name} as moderator"),
        format!("Mute {name} for 12 h"),
        format!("Kick {name}"),
        format!("Ban {name}"),
        format!("Make {name} the owner"),
    ]
}

#[test]
fn only_allowed_actions_are_offered() {
    let main = Main::with(&["lina", "noor"]);
    let family = room_id(1);
    let (lina, noor, sam) = (main.people[0].id, main.people[1].id, stranger());
    let set = |kenji: Role, lina_role: Role, noor_role: Role| {
        let members = vec![
            member(main.me, "kenji", kenji, true),
            member(lina, "lina", lina_role, true),
            member(noor, "noor", noor_role, false),
            member(sam, "sam", Role::Member, false),
        ];
        main.event(Event::Rooms(vec![room(
            family, "#family", &main.me, members,
        )]));
    };
    // What the menu of this member offers, then closed again.
    let offered = |item: &str, name: &str| -> Vec<String> {
        main.app.click(item);
        let shown = every_action(name).into_iter().filter(|a| main.has(a));
        let shown: Vec<_> = shown.collect();
        if main.has("Close the menu") {
            main.app.click("Close the menu");
        }
        assert!(!main.has("Close the menu"), "{item}: the menu stays");
        shown
    };
    let expect = |names: &[&str], name: &str| -> Vec<String> {
        names.iter().map(|n| n.replace("{}", name)).collect()
    };

    // The owner: everything but what the role already is.
    set(Role::Owner, Role::Moderator, Role::Member);
    main.app.click("#family, private room");
    assert_eq!(
        offered("sam, member, offline", "sam"),
        expect(
            &[
                "Make {} a moderator",
                "Mute {} for 12 h",
                "Kick {}",
                "Ban {}",
                "Make {} the owner"
            ],
            "sam"
        )
    );
    assert_eq!(
        offered("lina, moderator, online", "lina"),
        expect(
            &[
                "Remove {} as moderator",
                "Mute {} for 12 h",
                "Kick {}",
                "Ban {}",
                "Make {} the owner"
            ],
            "lina"
        )
    );
    assert!(
        offered("kenji, owner, online", "kenji").is_empty(),
        "oneself"
    );
    main.app.click("sam, member, offline");
    main.app.click("Make sam a moderator");
    assert_eq!(main.change_in(family), RoomOp::Op(sam));
    assert!(!main.has("Close the menu"), "done: the menu closes");
    main.app.click("lina, moderator, online");
    main.app.click("Remove lina as moderator");
    assert_eq!(main.change_in(family), RoomOp::Deop(lina));

    // A moderator: kick and ban anyone but the owner, moderators included.
    set(Role::Moderator, Role::Owner, Role::Moderator);
    assert!(
        offered("lina, owner, online", "lina").is_empty(),
        "the owner"
    );
    assert_eq!(
        offered("noor, moderator, offline", "noor"),
        expect(&["Mute {} for 12 h", "Kick {}", "Ban {}"], "noor")
    );
    assert_eq!(
        offered("sam, member, offline", "sam"),
        expect(&["Mute {} for 12 h", "Kick {}", "Ban {}"], "sam")
    );
    assert!(offered("kenji, moderator, online", "kenji").is_empty());

    // A plain member: nothing on anyone.
    set(Role::Member, Role::Owner, Role::Moderator);
    for (item, name) in [
        ("lina, owner, online", "lina"),
        ("noor, moderator, offline", "noor"),
        ("sam, member, offline", "sam"),
    ] {
        assert!(offered(item, name).is_empty(), "{item}");
    }
    assert!(!main.has("Invite someone to #family"));
    assert!(!main.has("Room settings"));
    assert!(main.commands().is_empty());

    // A menu open when the role goes: nothing stays of it.
    set(Role::Owner, Role::Member, Role::Member);
    main.app.click("sam, member, offline");
    assert!(main.has("Kick sam"));
    set(Role::Member, Role::Owner, Role::Member);
    assert!(!main.has("Kick sam"), "a role lost takes the menu away");
    // And the question asked before it.
    set(Role::Owner, Role::Member, Role::Member);
    main.app.click("sam, member, offline");
    main.app.click("Kick sam");
    main.shows(&["Remove sam from #family?"]);
    set(Role::Member, Role::Owner, Role::Member);
    main.hides("Remove sam from #family?");
    assert!(!main.has("Remove sam"));
    assert!(main.commands().is_empty());
}

#[test]
fn leaving_as_owner_says_what_happens_next() {
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    let lina = main.people[0].id;
    main.app.click("#family, private room");
    main.app.click("Leave the room");
    main.shows(&[
        "Leave #family? Nobody will be able to invite, remove or ban anyone after you leave.",
    ]);
    assert!(main.commands().is_empty(), "left without being sure");
    main.app.click("Stay in #family");
    main.hides("Leave #family?");
    assert!(main.commands().is_empty());

    // With a moderator, the first one named takes over.
    let members = vec![
        member(main.me, "kenji", Role::Owner, true),
        member(lina, "lin", Role::Moderator, true),
        member(stranger(), "noor", Role::Moderator, true),
    ];
    let mut view = room(family, "#family", &main.me, members);
    view.moderators.sort_by_key(|m| *m != lina);
    main.event(Event::Rooms(vec![view]));
    main.app.click("Leave the room");
    main.shows(&["Leave #family? lina becomes the owner."]);
    main.hides("noor becomes the owner");
    main.app.click("Leave #family");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::LeaveRoom(room)] if *room == family
    ));

    // Alone in it.
    let members = vec![member(main.me, "kenji", Role::Owner, true)];
    main.event(Event::Rooms(vec![room(
        family, "#family", &main.me, members,
    )]));
    main.app.click("Leave the room");
    main.shows(&["Leave #family? You are alone in it: it ends with your leaving."]);
    main.app.click("Stay in #family");

    // Anyone else is asked too, with what it means for them.
    let members = vec![
        member(lina, "lin", Role::Owner, true),
        member(main.me, "kenji", Role::Member, true),
    ];
    main.event(Event::Rooms(vec![room(
        family, "#family", &main.me, members,
    )]));
    main.app.click("Leave the room");
    main.shows(&["Leave #family? To come back, someone must invite you again."]);
    main.hides("becomes the owner");
    assert!(main.commands().is_empty());
    main.app.click("Leave #family");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::LeaveRoom(room)] if *room == family
    ));
}

#[test]
fn an_invitation_never_takes_the_focus() {
    let main = Main::online(&["lina", "noor"]);
    let (lina, noor) = (main.people[0].id, main.people[1].id);
    let invited = |n: u8, from: PublicIdentity, name: &str, members: u16| {
        main.event(Event::RoomInvited {
            id: RoomInviteId([n; 16]),
            from,
            name: RoomName::parse(name).unwrap(),
            members,
        });
    };
    main.app.click("noor, contact, online");
    main.app.keys("hel");
    invited(1, lina, "#family", 6);
    main.app.keys("lo");
    let draft = main.composer().accessible_value().unwrap_or_default();
    assert_eq!(draft, "hello", "the keys went elsewhere");
    main.shows(&[
        "lina invites you to #family (6 members).",
        "Members will see your nickname and that you are online.",
        "Message noor",
    ]);
    assert!(main.commands().is_empty(), "answered without being asked");

    // Sent again at each start: still one line.
    invited(1, lina, "#family", 6);
    let text = main.app.text();
    let lines = text.matches("lina invites you to #family").count();
    assert_eq!(lines, 1, "{text}");
    invited(2, noor, "#music", 1);
    main.shows(&["noor invites you to #music (1 member)."]);
    main.keys_reach_the_composer();

    main.app.click("Join #family");
    match main.commands().as_slice() {
        [Command::AnswerInvite { id, accept: true }] => assert_eq!(id.0, [1; 16]),
        other => panic!("{other:?}"),
    }
    main.shows(&["Joining #family..."]);
    assert!(!main.has("Join #family"), "answered once");
    main.app.click("Decline the invitation to #music");
    match main.commands().as_slice() {
        [Command::AnswerInvite { id, accept: false }] => assert_eq!(id.0, [2; 16]),
        other => panic!("{other:?}"),
    }
    main.hides("#music");
    main.event(Event::RoomInviteOver(RoomInviteId([1; 16])));
    main.hides("#family");
}

impl Main {
    /// Typing goes on in the conversation on screen.
    #[track_caller]
    fn keys_reach_the_composer(&self) {
        let before = self.composer().accessible_value().unwrap_or_default();
        self.app.keys("!");
        let after = self.composer().accessible_value().unwrap_or_default();
        assert_eq!(after, format!("{before}!"), "the keys went elsewhere");
    }
}

#[test]
fn a_room_passphrase_names_the_room_and_asks_both_people() {
    let main = Main::with(&["lina", "noor"]);
    let (family, _) = main.family();
    let noor = main.people[1].id;
    main.app.click("#family, private room");

    // A contact, or a passphrase for someone who is not one yet.
    main.say("/invite");
    main.shows(&["Invite to #family", "Invite noor", "Create a passphrase"]);
    assert!(!main.has("Invite lina"), "lina is in the room already");
    main.app.click("Invite noor");
    match main.commands().as_slice() {
        [Command::Invite { room, who }] => assert_eq!((*room, *who), (family, noor)),
        other => panic!("{other:?}"),
    }
    main.hides("Invite to #family");
    main.app.click("Invite someone to #family");
    main.app.click("Create a passphrase");
    match main.commands().as_slice() {
        [Command::CreatePhrase { room: Some(room) }] => assert_eq!(*room, family),
        other => panic!("{other:?}"),
    }
    main.event(Event::PhraseCreated {
        id: InviteId(7),
        phrase: PHRASE.to_owned().into(),
        expires_at: Timestamp(main.app.clock.wall().0 + HOUR * 1000),
    });
    main.shows(&[
        "Invite to #family",
        "Passphrase · single use · expires in",
        "Never post it in a room.",
        "Cancel invitation",
    ]);
    // The core names the room with the code, on this side too.
    let sam = Person::new(&main.me);
    main.event(Event::ExchangeCode {
        id: ExchangeId(1),
        code: VerificationCode(48_210_736),
        peer: sam.id,
        nick: nick("sam"),
        room: Some(RoomName::parse("#family").unwrap()),
    });
    main.shows(&["Invite to #family", CODE, "It matches", "It doesn't match"]);
    assert!(!main.has("It matches, add them"));
    main.app.click("It matches");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ConfirmCode(ExchangeId(1))]
    ));
    main.shows(&["Waiting for sam to confirm..."]);
    main.ended(1, ExchangeOutcome::Added(sam.view("sam", true)));
    main.shows(&["sam is now one of your contacts. Akiba brings them into #family."]);
    main.app.click("Open the conversation");

    // The other side: the passphrase typed also brings into a room.
    main.join();
    let kenji = Person::new(&main.me);
    main.event(Event::ExchangeCode {
        id: ExchangeId(2),
        code: VerificationCode(48_210_736),
        peer: kenji.id,
        nick: nick("yuki"),
        room: Some(RoomName::parse("#music").unwrap()),
    });
    main.shows(&[
        "Join #music",
        "Compare this code with the person who invited you, out loud or on a call:",
        CODE,
        "It also brings you into #music. Members will see your nickname and that you are online.",
        "It matches",
        "It doesn't match",
    ]);
    assert!(!main.has("It matches, add them"));
    main.app.click("It matches");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ConfirmCode(ExchangeId(2))]
    ));
    main.ended(2, ExchangeOutcome::Added(kenji.view("yuki", true)));
    main.shows(&["yuki is now one of your contacts. You enter #music once yuki adds you."]);

    // Cancelled, it goes back to the room, and the next passphrase is a contact's.
    main.app.click("Open the conversation");
    main.app.click("#family, private room");
    main.app.click("Invite someone to #family");
    main.app.click("Create a passphrase");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CreatePhrase { room: Some(_) }]
    ));
    main.event(Event::PhraseCreated {
        id: InviteId(8),
        phrase: PHRASE.to_owned().into(),
        expires_at: Timestamp(main.app.clock.wall().0 + HOUR * 1000),
    });
    main.app.click("Cancel invitation");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CancelPhrase(InviteId(8))]
    ));
    main.shows(&["Message #family"]);
    main.issue();
    main.hides("Invite to #family");
}

#[test]
fn a_dangerous_action_is_never_the_focused_button() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    main.app.click("#family, private room");
    let ask = |action: &str, question: &str, keep: &str, confirm: &str| -> RoomOp {
        main.app.click("sam, member, offline");
        assert_eq!(focused(&main.app), "Close the menu", "{action}");
        main.app.click(action);
        main.shows(&[question]);
        assert!(main.commands().is_empty(), "{action} without being sure");
        assert_eq!(focused(&main.app), keep, "{action}");
        main.app.click(keep);
        main.hides(question);
        assert!(main.commands().is_empty(), "{action}");
        main.app.click("sam, member, offline");
        main.app.click(action);
        main.app.click(confirm);
        main.hides(question);
        main.change_in(family)
    };
    assert_eq!(
        ask(
            "Kick sam",
            "Remove sam from #family? sam can be invited again.",
            "Keep sam",
            "Remove sam"
        ),
        RoomOp::Kick(sam)
    );
    assert_eq!(
        ask(
            "Ban sam",
            "Ban sam from #family? sam is removed and cannot come back until unbanned.",
            "Keep sam",
            "Ban sam"
        ),
        RoomOp::Ban {
            who: sam,
            nick: nick("sam"),
        }
    );
    assert_eq!(
        ask(
            "Make sam the owner",
            "Make sam the owner of #family? You become a moderator, and only sam can give it back.",
            "Stay the owner",
            "Make sam the owner"
        ),
        RoomOp::Transfer(sam)
    );
    main.app.click("Leave the room");
    assert_eq!(focused(&main.app), "Stay in #family");
    main.app.click("Stay in #family");
    // From the keyboard: Enter on a member opens its menu, without acting.
    main.app.click("sam, member, offline");
    main.app.click("Close the menu");
    main.app.key(Key::Tab);
    let mut tries = 0;
    while focused(&main.app) != "sam, member, offline" {
        main.app.key(Key::Tab);
        tries += 1;
        assert!(tries < 40, "never reached sam");
    }
    main.app.key(Key::Return);
    assert_eq!(focused(&main.app), "Close the menu");
    main.app.key(Key::Return);
    assert!(!main.has("Close the menu"));
    assert!(main.commands().is_empty());
}

#[test]
fn the_listed_switch_takes_a_room_off_the_lobby() {
    let main = Main::with(&["lina"]);
    let family = room_id(1);
    let members = vec![member(main.me, "kenji", Role::Owner, true)];
    let mut view = room(family, "#family", &main.me, members);
    view.settings.listed = Some(ListingId([7; 32]));
    view.on_lobby = true;
    main.event(Event::Rooms(vec![view.clone()]));
    main.app.click("#family, private room");
    main.app.click("Room settings");
    main.shows(&["owner, moderators; no members", "Off: stays up to 30 days."]);
    main.app.click("Listed in the lobby, on");
    assert_eq!(main.change_in(family), RoomOp::Listed(None));
    // Handed over: listed in the state, by nobody. A click lists it.
    view.on_lobby = false;
    main.event(Event::Rooms(vec![view]));
    main.app.click("Listed in the lobby, off");
    assert!(matches!(main.change_in(family), RoomOp::Listed(Some(_))));
}

#[test]
fn settings_are_read_only_for_a_moderator() {
    let main = Main::with(&["lina"]);
    let family = room_id(1);
    let (lina, sam) = (main.people[0].id, stranger());
    let set = |kenji: Role, lina_role: Role| {
        let members = vec![
            member(main.me, "kenji", kenji, true),
            member(lina, "lin", lina_role, true),
        ];
        let mut view = room(family, "#family", &main.me, members);
        view.bans = vec![Ban {
            who: sam,
            nick: nick("sam"),
        }];
        view.topic = Topic::parse("spike results").unwrap();
        main.event(Event::Rooms(vec![view]));
    };
    set(Role::Owner, Role::Member);
    main.app.click("#family, private room");
    main.app.click("Room settings");
    main.shows(&[
        "Settings of #family",
        "Turning it on does not erase the permanent messages already written.",
        "Off, a new member only sees what is written after they join.",
        "Banned",
        "sam",
    ]);
    main.hides("Message #family");
    main.app.click("Moderator required, off");
    assert_eq!(main.change_in(family), RoomOp::ModeratorRequired(true));
    main.app.click("Ephemeral only, off");
    assert_eq!(
        main.change_in(family),
        RoomOp::EphemeralOnly(Some(main.app.clock.wall()))
    );
    main.app.click("History for new members, off");
    assert_eq!(main.change_in(family), RoomOp::History(true));
    // The core draws the listing's identifier: any one asks for it.
    main.app.click("Listed in the lobby, off");
    assert!(matches!(main.change_in(family), RoomOp::Listed(Some(_))));
    main.app
        .find("Topic of #family")
        .set_accessible_value("plans for june");
    main.app.click("Save the topic");
    assert_eq!(
        main.change_in(family),
        RoomOp::Topic(Topic::parse("plans for june").unwrap())
    );
    main.app
        .find("Topic of #family")
        .set_accessible_value("\u{202e}x");
    main.app.click("Save the topic");
    assert!(main.commands().is_empty());
    assert!(main.notice().contains("control"), "{}", main.notice());
    main.app.click("Unban sam");
    assert_eq!(main.change_in(family), RoomOp::Unban(sam));

    // A moderator sees the settings; the topic and the bans are theirs too.
    set(Role::Moderator, Role::Owner);
    main.shows(&[
        "Settings of #family",
        "Listed in the lobby: off",
        "Ephemeral only: off",
        "History for new members: off",
        "Only the owner changes these settings.",
    ]);
    let controls: Vec<String> = controls(&main.app).into_iter().map(|c| c.0).collect();
    let toggles = controls
        .iter()
        .filter(|c| c.starts_with("Ephemeral only") || c.starts_with("History for new"));
    assert_eq!(toggles.count(), 0, "{controls:?}");
    main.app.click("Unban sam");
    assert_eq!(main.change_in(family), RoomOp::Unban(sam));

    // A plain member has none of it, and the panel closes.
    set(Role::Member, Role::Owner);
    main.hides("Settings of #family");
    assert!(!main.has("Room settings"));
    main.shows(&["Message #family"]);
}

#[test]
fn the_owner_and_moderators_may_delete_any_permanent_message() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    let lina = main.people[0].id;
    main.app.click("#family, private room");
    let theirs = main.permanent_in(family, sam, "kept");
    main.in_room(family, sam, "brief");
    main.choose("brief");
    main.hides("Delete for everyone");
    main.choose("kept");
    main.app.click("Delete for everyone");
    main.app.click("Delete it");
    match main.commands().as_slice() {
        [Command::DeleteMessage { room, key }] => assert_eq!((*room, *key), (family, theirs)),
        other => panic!("{other:?}"),
    }

    // A moderator too.
    let set = |kenji: Role, status: RoomStatus| {
        let members = vec![
            member(lina, "lin", Role::Owner, true),
            member(main.me, "kenji", kenji, true),
            member(sam, "sam", Role::Member, true),
        ];
        let mut view = room(family, "#family", &main.me, members);
        view.status = status;
        main.event(Event::Rooms(vec![view]));
    };
    set(Role::Moderator, RoomStatus::Active);
    main.choose("kept");
    main.shows(&["Delete for everyone"]);

    // A plain member: its own only.
    set(Role::Member, RoomStatus::Active);
    main.choose("kept");
    main.hides("Delete for everyone");
    main.permanent_in(family, main.me, "mine");
    main.choose("mine");
    main.shows(&["Delete for everyone"]);

    // Out of the room: nothing more to delete there.
    set(Role::Member, RoomStatus::Left);
    main.choose("mine");
    main.hides("Delete for everyone");
}

// Security review of task 19.

#[test]
fn the_code_names_the_room_the_core_says() {
    let main = Main::with(&["lina"]);
    main.family();
    main.app.click("#family, private room");
    main.app.click("Invite someone to #family");
    main.app.click("Create a passphrase");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CreatePhrase { room: Some(_) }]
    ));
    // Given up while it is made: the room's passphrase may still come, and be taken
    // for the contact's asked next.
    main.app.click("Cancel");
    main.app.click("Add a contact");
    main.app.click("Create a passphrase");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CreatePhrase { room: None }]
    ));
    main.event(Event::PhraseCreated {
        id: InviteId(7),
        phrase: PHRASE.to_owned().into(),
        expires_at: Timestamp(main.app.clock.wall().0 + HOUR * 1000),
    });
    let sam = Person::new(&main.me);
    main.event(Event::ExchangeCode {
        id: ExchangeId(1),
        code: VerificationCode(48_210_736),
        peer: sam.id,
        nick: nick("sam"),
        room: Some(RoomName::parse("#family").unwrap()),
    });
    main.shows(&["Invite to #family", CODE, "It matches"]);
    assert!(!main.has("It matches, add them"), "the room is not named");
    main.app.click("It matches");
    main.ended(1, ExchangeOutcome::Added(sam.view("sam", true)));
    main.shows(&["sam is now one of your contacts. Akiba brings them into #family."]);
    main.app.click("Open the conversation");

    // The other way: a contact's passphrase taken for the room's.
    main.app.click("#family, private room");
    main.app.click("Invite someone to #family");
    main.app.click("Create a passphrase");
    main.commands();
    main.event(Event::PhraseCreated {
        id: InviteId(8),
        phrase: PHRASE.to_owned().into(),
        expires_at: Timestamp(main.app.clock.wall().0 + HOUR * 1000),
    });
    main.code(2, &Person::new(&main.me), "yuki");
    main.shows(&["Add a contact", "It matches, add them"]);
    assert!(!main.has("Invite to #family"));
}

#[test]
fn the_time_left_follows_a_lowered_max_lifetime_and_never_a_raised_one() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    let view = |max| {
        let members = vec![
            member(main.me, "kenji", Role::Owner, true),
            member(sam, "sam", Role::Member, true),
        ];
        let mut view = room(family, "#family", &main.me, members);
        view.settings.max_lifetime = max;
        view
    };
    main.app.click("#family, private room");
    main.event(Event::Message(MessageView {
        key: MessageKey {
            author: sam,
            id: MessageId::random(),
        },
        room: family,
        author: sam,
        sent_at: Timestamp(main.app.clock.wall().0 - 60_000),
        mode: MessageMode::Ephemeral(Lifetime::H24),
        body: Body::Text("for a day".into()),
        state: MessageState::Received,
    }));
    main.shows(&["ephemeral, 23h59 left"]);
    main.event(Event::Rooms(vec![view(Lifetime::H4)]));
    main.shows(&["ephemeral, 3h59 left"]);
    // Raised again: the core keeps the end it had, and so does the screen.
    main.event(Event::Rooms(vec![view(Lifetime::H24)]));
    main.shows(&["ephemeral, 3h59 left"]);
    main.hides("23h59");
}

#[test]
fn mute_asks_the_core_for_12_h_from_the_menu_or_the_command() {
    let main = Main::with(&["lina"]);
    let (family, sam) = main.family();
    main.app.click("#family, private room");
    main.say("/mute sam");
    match main.commands().as_slice() {
        [Command::Mute { room, who }] => assert_eq!((*room, *who), (family, sam)),
        other => panic!("{other:?} {}", main.notice()),
    }
    main.say("/mute");
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("Write: /mute nickname"),
        "{}",
        main.notice()
    );
    main.say("/mute orin");
    assert!(main.commands().is_empty());
    main.app.click("sam, member, offline");
    main.app.click("Mute sam for 12 h");
    match main.commands().as_slice() {
        [Command::Mute { room, who }] => assert_eq!((*room, *who), (family, sam)),
        other => panic!("{other:?}"),
    }
    // A notice says it in the room.
    let at = main.app.clock.wall();
    main.notice_in(
        family,
        main.me,
        RoomOp::Mute {
            who: sam,
            until: Timestamp(at.0 + 12 * HOUR * 1000),
        },
    );
    main.shows(&["sam was muted for 12 h by kenji"]);
}

#[test]
fn a_closed_room_or_a_mute_greys_the_composer_and_says_why() {
    const CLOSED: &str = "Closed: no owner or moderator online";
    let main = Main::with(&["lina"]);
    let (family, _) = main.family();
    let lina = main.people[0].id;
    let members = || {
        vec![
            member(lina, "lina", Role::Owner, false),
            member(main.me, "kenji", Role::Member, true),
        ]
    };
    let mut view = room(family, "#family", &main.me, members());
    view.open = false;
    main.event(Event::Rooms(vec![view]));
    main.app.click("#family, private room");
    let greyed = || main.composer().accessible_enabled() == Some(false);
    let placeholder = || main.composer().accessible_placeholder_text().unwrap();
    assert!(greyed());
    assert_eq!(placeholder(), CLOSED);
    main.say("anyone?");
    assert!(main.commands().is_empty());

    // Muted: until when, by this clock; then it passes on its own.
    let until = Timestamp(main.app.clock.wall().0 + 12 * HOUR * 1000);
    let mut view = room(family, "#family", &main.me, members());
    view.muted_until = Some(until);
    main.event(Event::Rooms(vec![view]));
    assert!(greyed());
    assert!(
        placeholder().starts_with("You are muted until "),
        "{}",
        placeholder()
    );
    main.say("buy now");
    assert!(main.commands().is_empty());
    main.pass(12 * HOUR + 1);
    assert!(!greyed());
    main.say("back");
    assert!(matches!(main.commands().as_slice(), [Command::Send { .. }]));
}

// The lobby, the public rooms and their commands.

fn entry(name: &str, kind: ListingKind, owner_nick: &str, seed: u8, online: bool) -> Entry {
    let owner = Identity::generate().public();
    let salt = [seed; 32];
    let listing = Listing {
        id: ListingId::derive(&owner, &salt),
        salt,
        kind,
        name: RoomName::parse(name).unwrap(),
        topic: Topic::parse("plants and seeds").unwrap(),
        owner,
        owner_nick: nick(owner_nick),
        moderators: Vec::new(),
        signed_at: Timestamp(START),
        work: Work::from_bytes(&[0; 24]),
    };
    Entry {
        listing,
        online,
        announcers: Vec::new(),
    }
}

fn public_view(entry: &Entry, present: usize) -> PublicRoomView {
    PublicRoomView {
        listing: entry.listing.id,
        room: RoomId::public(&entry.listing.id),
        name: entry.listing.name.clone(),
        topic: entry.listing.topic.clone(),
        owner: entry.listing.owner,
        owned: false,
        open: true,
        present,
        max_lifetime: Lifetime::H24,
        ephemeral_only: false,
    }
}

fn received_in(room: RoomId, author: PublicIdentity, text: &str) -> MessageView {
    MessageView {
        key: MessageKey {
            author,
            id: MessageId::random(),
        },
        room,
        author,
        sent_at: Timestamp(START),
        mode: MessageMode::Ephemeral(Lifetime::H24),
        body: Body::Text(text.into()),
        state: MessageState::Received,
    }
}

fn key_of(entry: &Entry) -> String {
    format!(
        "{}#{}",
        entry.listing.owner_nick,
        entry.listing.owner.fingerprint()
    )
}

/// lina's conversation on screen, to type commands in.
fn talking() -> Main {
    let main = Main::online(&["lina"]);
    main.app.click("lina, contact, online");
    main.commands();
    main
}

#[test]
fn the_lobby_shows_offline_rooms() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, false);
    main.event(Event::Directory(vec![garden.clone()]));
    main.app.click("Lobby");
    main.shows(&[
        "#garden",
        "Public",
        "offline",
        "plants and seeds",
        &key_of(&garden),
    ]);
}

#[test]
fn two_rooms_with_the_same_name_show_their_owner_fingerprint() {
    let main = Main::with(&["lina"]);
    let first = entry("#general", ListingKind::Public, "sam", 1, true);
    let second = entry("#general", ListingKind::Public, "sam", 2, true);
    main.event(Event::Directory(vec![first.clone(), second.clone()]));
    main.app.click("Lobby");
    assert_ne!(key_of(&first), key_of(&second));
    main.shows(&[&key_of(&first), &key_of(&second), "Online"]);
}

#[test]
fn join_with_an_ambiguous_name_asks_which() {
    let main = talking();
    let first = entry("#general", ListingKind::Public, "sam", 1, true);
    let second = entry("#general", ListingKind::Public, "yuki", 2, true);
    main.event(Event::Directory(vec![first.clone(), second.clone()]));

    main.say("/join #general");
    assert!(main.commands().is_empty());
    for which in [&first, &second] {
        assert!(main.notice().contains(&key_of(which)), "{}", main.notice());
    }

    let prefix = second.listing.owner.fingerprint().to_string();
    main.say(&format!("/join #general {}", &prefix[..4]));
    let key = second.listing.owner.fingerprint();
    assert!(matches!(
        main.commands().as_slice(),
        [Command::Join { name, owner }] if *name == second.listing.name && *owner == Some(key)
    ));
}

#[test]
fn a_listed_private_room_offers_ask_to_join_not_join() {
    let main = Main::with(&["lina"]);
    let club = entry("#club", ListingKind::Listed, "kenji2", 3, true);
    main.event(Event::Directory(vec![club.clone()]));
    main.app.click("Lobby");
    main.shows(&["#club", "Private"]);
    main.hides(&format!("Join #club, owner {}", key_of(&club)));
    main.app
        .click(&format!("Ask to join #club, owner {}", key_of(&club)));
    let listing = club.listing.id;
    assert!(matches!(
        main.commands().as_slice(),
        [Command::KnockListing(id)] if *id == listing
    ));
}

#[test]
fn rows_with_one_name_and_one_fingerprint_are_marked_and_aim_at_their_own_room() {
    let main = Main::with(&["lina"]);
    let first = entry("#garden", ListingKind::Public, "sam", 1, true);
    // The same owner again: a fingerprint ground to collide reads the same.
    let mut second = first.clone();
    second.listing.salt = [2; 32];
    second.listing.id = ListingId::derive(&second.listing.owner, &second.listing.salt);
    let alone = entry("#kitchen", ListingKind::Public, "noor", 3, true);
    let entries = vec![first.clone(), second.clone(), alone.clone()];
    main.event(Event::Directory(entries));
    main.app.click("Lobby");
    let key: String = (first.listing.owner.to_bytes()[..8].iter())
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let marked = format!(
        "{}, same fingerprint as another room, key {key}",
        key_of(&first)
    );
    main.shows(&[&marked]);
    main.hides(&format!("{}, same fingerprint", key_of(&alone)));
    let label = format!("Join #garden, owner {marked}");
    for (at, entry) in [&first, &second].into_iter().enumerate() {
        main.app.click_at(&label, at);
        let listing = entry.listing.id;
        assert!(matches!(
            main.commands().as_slice(),
            [Command::JoinListing(id)] if *id == listing
        ));
    }
    // One of the two hidden, the other is no longer marked.
    main.app
        .click_at(&format!("Hide #garden, owner {marked}"), 1);
    main.hides("same fingerprint");
}

#[test]
fn the_public_room_header_says_not_private() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, true);
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![public_view(&garden, 3)]));
    main.hides("Not private");
    main.app.click(&format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    ));
    main.shows(&["Not private", "3 present"]);
}

#[test]
fn the_empty_lobby_explains_how_to_find_rooms() {
    let main = Main::with(&["lina"]);
    main.app.click("Lobby");
    main.shows(&["No room is listed yet. Ask a contact, or paste someone's lobby address."]);
}

#[test]
fn the_lobby_hides_an_entry_and_takes_a_pasted_address() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, true);
    main.event(Event::Directory(vec![garden.clone()]));
    main.app.click("Lobby");
    main.app
        .click(&format!("Hide #garden, owner {}", key_of(&garden)));
    main.hides("#garden");
    // Hidden for the session: the next directory does not bring it back.
    main.event(Event::Directory(vec![garden]));
    main.hides("#garden");

    main.app.click("Copy lobby address");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::CopyLobbyAddress]
    ));

    main.app.find("Lobby address").set_accessible_value("abc");
    main.app.click("Paste address");
    assert!(matches!(
        main.commands().as_slice(),
        [Command::PasteLobbyAddress(_)]
    ));
    main.event(Event::LobbyAddressUnreachable);
    main.shows(&["No one answered at this address"]);
    main.event(Event::LobbyAddressBusy);
    main.shows(&["This address is busy"]);
}

#[test]
fn list_create_and_ignore_ask_the_core() {
    let main = talking();
    main.say("/create -listed #club");
    main.say("/create #garden");
    assert!(matches!(
        main.commands().as_slice(),
        [
            Command::CreateRoom {
                name: club,
                kind: RoomKind::Listed,
            },
            Command::CreateRoom {
                name: garden,
                kind: RoomKind::Public,
            },
        ] if club.to_string() == "#club" && garden.to_string() == "#garden"
    ));
    let lina = main.people[0].id;
    main.say("/ignore lina");
    assert!(matches!(main.commands().as_slice(), [Command::Ignore(who)] if *who == lina));
    main.event(Event::Ignored(vec![lina]));
    main.say("/unignore lina");
    assert!(matches!(main.commands().as_slice(), [Command::Unignore(who)] if *who == lina));
    main.say("/list");
    main.shows(&["No room is listed yet."]);
}

#[test]
fn the_staff_answers_requests_in_the_room_or_by_command() {
    let main = Main::with(&["lina"]);
    let (id, _) = main.family();
    main.app.click("#family, private room");
    main.commands();
    let (sam, other) = (stranger(), stranger());
    let request = |who| RequestView {
        room: id,
        who,
        nick: nick("sam"),
        at: Timestamp(START),
    };
    main.event(Event::Requests(vec![request(sam), request(other)]));

    main.say("/admit sam");
    assert!(main.commands().is_empty());
    assert!(
        main.notice()
            .contains(&format!("sam#{}", sam.fingerprint()))
    );
    main.say(&format!("/admit sam {}", sam.fingerprint()));
    main.say(&format!("/deny sam {}", other.fingerprint()));
    assert!(matches!(
        main.commands().as_slice(),
        [
            Command::Admit { room: a, who: x },
            Command::Deny { room: b, who: y },
        ] if *a == id && *b == id && *x == sam && *y == other
    ));
    main.app.click(&format!("Admit sam#{}", sam.fingerprint()));
    main.app.click(&format!("Deny sam#{}", other.fingerprint()));
    assert!(matches!(
        main.commands().as_slice(),
        [
            Command::Admit { room: a, who: x },
            Command::Deny { room: b, who: y },
        ] if *a == id && *b == id && *x == sam && *y == other
    ));
}

#[test]
fn a_public_message_says_sending_and_never_stays_stuck() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, true);
    let view = public_view(&garden, 2);
    let room = view.room;
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![view.clone()]));
    let label = format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    );
    main.app.click(&label);
    main.commands();

    main.say(&"a".repeat(301));
    assert!(main.commands().is_empty());
    assert!(
        main.notice().contains("300 characters"),
        "{}",
        main.notice()
    );

    let me = main.me;
    main.event(Event::Message(MessageView {
        key: MessageKey {
            author: me,
            id: MessageId::random(),
        },
        room,
        author: me,
        sent_at: main.app.clock.wall(),
        mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
        body: Body::Text("hello garden".into()),
        state: MessageState::Pending,
    }));
    main.shows(&["Sending…"]);
    main.hides("Delivered once a member is online");
    // Left, then joined again: what was being sent is gone.
    main.event(Event::PublicRooms(Vec::new()));
    main.event(Event::PublicRooms(vec![view]));
    main.app.click(&label);
    main.hides("Sending…");
    main.shows(&["not delivered"]);
}

#[test]
fn a_flooder_is_banned_only_after_a_question() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, true);
    let view = public_view(&garden, 2);
    let room = view.room;
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![view]));
    main.app.click(&format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    ));
    main.commands();
    let mika = stranger();
    main.event(Event::SuggestBan { room, who: mika });
    assert!(main.commands().is_empty());
    main.app.click("Suggest ban");
    assert!(main.commands().is_empty());
    main.app.click("Ban");
    let shown = nick(&mika.fingerprint().to_string());
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ChangeRoom {
            room: banned_from,
            op: RoomOp::Ban { who, nick },
        }] if *banned_from == room && *who == mika && *nick == shown
    ));
    main.event(Event::SlowDown { room });
    assert_eq!(
        main.notice(),
        "Slow down: you'll be muted for 12 h if this continues"
    );
    main.event(Event::Muted {
        room,
        until: Timestamp(START + 12 * 3_600_000),
    });
    let placeholder = main.composer().accessible_placeholder_text().unwrap();
    assert!(
        placeholder.starts_with("You are muted in this room until "),
        "{placeholder}"
    );
}

#[test]
fn a_public_author_is_banned_by_command_and_the_ignored_are_not_shown() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "sam", 1, true);
    let view = public_view(&garden, 2);
    let room = view.room;
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![view]));
    let label = format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    );
    main.app.click(&label);
    let mika = stranger();
    main.event(Event::Message(received_in(room, mika, "buy now")));
    main.shows(&["buy now"]);
    main.commands();

    main.say(&format!("/ban #{}", mika.fingerprint()));
    let shown = nick(&mika.fingerprint().to_string());
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ChangeRoom {
            room: banned_from,
            op: RoomOp::Ban { who, nick },
        }] if *banned_from == room && *who == mika && *nick == shown
    ));

    // What someone ignored wrote goes, and does not count as new.
    main.event(Event::Ignored(vec![mika]));
    main.hides("buy now");
    main.app.click("lina, contact, offline");
    main.event(Event::Message(received_in(room, mika, "buy again")));
    // The label would end with "1 new".
    main.app.find(&label);
}

/// kenji in #garden, where a stranger who calls themself `name` has written.
fn with_a_namesake(main: &Main, name: &str, seed: u8) -> (RoomId, PublicIdentity) {
    let garden = entry("#garden", ListingKind::Public, "yuki", 1, true);
    let other = entry("#other", ListingKind::Public, name, seed, true);
    let view = public_view(&garden, 2);
    let room = view.room;
    let who = other.listing.owner;
    main.event(Event::Directory(vec![garden.clone(), other]));
    main.event(Event::PublicRooms(vec![view]));
    main.app.click(&format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    ));
    main.event(Event::Message(received_in(room, who, "hello")));
    main.commands();
    (room, who)
}

#[test]
fn ignore_never_falls_back_to_a_contact_on_an_ambiguous_name() {
    let main = Main::with(&["sam"]);
    let (room, first) = with_a_namesake(&main, "sam", 2);
    let second = entry("#more", ListingKind::Public, "sam", 3, true);
    main.event(Event::Directory(vec![
        entry("#other", ListingKind::Public, "sam", 2, true),
        second.clone(),
    ]));
    main.event(Event::Message(received_in(
        room,
        second.listing.owner,
        "me too",
    )));
    main.commands();

    main.say("/ignore sam");
    assert!(main.commands().is_empty());
    for who in [first, second.listing.owner] {
        let key = who.fingerprint().to_string();
        assert!(main.notice().contains(&key), "{}", main.notice());
    }
}

#[test]
fn a_public_author_with_a_contacts_name_is_asked_about() {
    let main = Main::with(&["sam"]);
    let (room, impostor) = with_a_namesake(&main, "sam", 2);
    for command in [
        "/ban sam",
        "/mute sam",
        "/op sam",
        "/owner sam",
        "/ignore sam",
    ] {
        main.say(command);
        assert!(main.commands().is_empty(), "{command}");
        let key = impostor.fingerprint().to_string();
        assert!(main.notice().contains(&key), "{command}: {}", main.notice());
    }
    main.say(&format!("/ban sam#{}", impostor.fingerprint()));
    assert!(matches!(
        main.commands().as_slice(),
        [Command::ChangeRoom { room: r, op: RoomOp::Ban { who, .. } }]
            if *r == room && *who == impostor
    ));
}

#[test]
fn admit_and_deny_ask_when_the_name_is_a_contacts() {
    let main = Main::with(&["sam"]);
    let id = room_id(1);
    let members = vec![member(main.me, "kenji", Role::Owner, true)];
    main.event(Event::Rooms(vec![room(id, "#family", &main.me, members)]));
    main.app.click("#family, private room");
    main.commands();
    let impostor = stranger();
    main.event(Event::Requests(vec![RequestView {
        room: id,
        who: impostor,
        nick: nick("sam"),
        at: Timestamp(START),
    }]));

    for command in ["/admit sam", "/deny sam"] {
        main.say(command);
        assert!(main.commands().is_empty(), "{command}");
        let key = format!("sam#{}", impostor.fingerprint());
        assert!(main.notice().contains(&key), "{}", main.notice());
    }
    main.say(&format!("/admit sam#{}", impostor.fingerprint()));
    assert!(matches!(
        main.commands().as_slice(),
        [Command::Admit { who, .. }] if *who == impostor
    ));
}

#[test]
fn the_owner_of_a_public_room_cannot_just_leave_it() {
    let main = Main::with(&["lina"]);
    let garden = entry("#garden", ListingKind::Public, "kenji", 1, true);
    let mut view = public_view(&garden, 2);
    view.owned = true;
    main.event(Event::Directory(vec![garden.clone()]));
    main.event(Event::PublicRooms(vec![view]));
    main.app.click(&format!(
        "#garden, owner #{}, public room",
        garden.listing.owner.fingerprint()
    ));
    main.commands();

    main.say("/part");
    assert!(main.commands().is_empty());
    assert!(main.notice().contains("/owner"), "{}", main.notice());

    main.app.click("Leave the room");
    main.shows(&["You own #garden", "/owner", "Stay in #garden"]);
    // No button that could only fail.
    main.hides("Leave #garden");
    main.app.click("Stay in #garden");
    assert!(main.commands().is_empty());
}

/// Tabs until a button that starts out below its list is brought inside it.
#[track_caller]
fn scrolls_to_the_focus(main: &Main, list: &str, labels: &[String]) {
    let shown =
        |label: &str| ElementHandle::find_by_accessible_label(&main.app.windows.app, label).next();
    // What is clipped away is not found at all.
    wait(1);
    let hidden = labels.iter().find(|label| shown(label).is_none());
    let hidden = hidden.expect("everything is on screen already");
    let inside = || {
        wait(1);
        let list = main.app.find(list);
        let (top, bottom) = (list.absolute_position().y, list.size().height);
        shown(hidden).is_some_and(|row| {
            let y = row.absolute_position().y;
            y >= top - 1.0 && y + row.size().height <= top + bottom + 1.0
        })
    };
    for _ in 0..200 {
        main.app.key(Key::Tab);
        if inside() {
            return;
        }
    }
    panic!("the keyboard never brings {hidden} into view");
}

#[test]
fn the_keyboard_scrolls_the_lobby() {
    let main = Main::with(&["lina"]);
    let entries: Vec<_> = (1..=30)
        .map(|i| entry(&format!("#room{i}"), ListingKind::Public, "sam", i, true))
        .collect();
    let labels: Vec<_> = (entries.iter())
        .map(|e| format!("Join {}, owner {}", e.listing.name, key_of(e)))
        .collect();
    main.event(Event::Directory(entries));
    main.app.click("Lobby");
    scrolls_to_the_focus(&main, "Listed rooms", &labels);
}

#[test]
fn the_keyboard_scrolls_the_requests() {
    let main = Main::with(&["lina"]);
    let (id, _) = main.family();
    main.app.click("#family, private room");
    let requests: Vec<_> = (0..12)
        .map(|_| RequestView {
            room: id,
            who: stranger(),
            nick: nick("noor"),
            at: Timestamp(START),
        })
        .collect();
    let labels: Vec<_> = (requests.iter())
        .map(|r| format!("Deny noor#{}", r.who.fingerprint()))
        .collect();
    main.event(Event::Requests(requests));
    scrolls_to_the_focus(&main, "Requests to enter", &labels);
}

#[test]
fn join_says_when_the_name_is_also_a_room_of_the_other_kind() {
    let main = talking();
    let open = entry("#club", ListingKind::Public, "sam", 1, true);
    let closed = entry("#club", ListingKind::Listed, "yuki", 2, true);
    main.event(Event::Directory(vec![open.clone(), closed.clone()]));
    for command in ["/join #club", "/knock #club"] {
        main.say(command);
        assert!(main.commands().is_empty(), "{command}");
        for which in [&open, &closed] {
            assert!(main.notice().contains(&key_of(which)), "{}", main.notice());
        }
    }
    let prefix = open.listing.owner.fingerprint().to_string();
    main.say(&format!("/join #club {prefix}"));
    assert!(matches!(main.commands().as_slice(), [Command::Join { .. }]));
}
