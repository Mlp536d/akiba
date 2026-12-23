//! Interface tests on Slint's testing backend (software renderer, no window on screen).

use std::{cell::RefCell, rc::Rc, time::Duration};

use akiba_core::events::{Event, UserError};
use akiba_tor::{BootstrapProgress, BridgeConfig, BridgeError, BridgeKind};
use akiba_ui::bridge::{self, Update};
use akiba_ui::flow::Request;
use akiba_ui::{AboutWindow, AppWindow, Screen, Windows};
use akiba_ui_generated::{BareAbout, MonoProbe, TextProbe};
use i_slint_backend_testing::{ElementHandle, ElementRoot, TestingBackend, TestingBackendOptions};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalSize, SharedString};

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
}

impl App {
    fn on(screen: Screen) -> App {
        // A test may open several in turn: the first backend stays.
        let _ = slint::platform::set_platform(Box::new(backend()));
        let asked = Rc::<RefCell<Vec<Request>>>::default();
        let requests = asked.clone();
        let windows = Windows::new(move |request| requests.borrow_mut().push(request)).unwrap();
        bridge::show(&Update::Ask(screen), &windows.app);
        windows.app.show().unwrap();
        App { windows, asked }
    }

    fn show(&self, update: Update) {
        bridge::show(&update, &self.windows.app);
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
    let windows = Windows::new(|_| {}).unwrap();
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
        [Request::UseBridges(Some(config))] => assert_eq!(*config, expected),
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
        [Request::UseBridges(None)]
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
    for screen in [Screen::Create, Screen::Unlock, Screen::Tor] {
        let app = App::on(screen);
        let window = app.windows.app.window();
        window.set_size(LogicalSize::new(640.0, 480.0));
        if screen == Screen::Tor {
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
