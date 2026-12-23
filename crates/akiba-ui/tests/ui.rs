//! Interface tests on Slint's testing backend (software renderer, no window on screen).

use std::{cell::RefCell, rc::Rc};

use akiba_ui::{AboutWindow, AppWindow, Windows};
use akiba_ui_generated::{BareAbout, MonoProbe, TextProbe};
use i_slint_backend_testing::{ElementHandle, ElementRoot, TestingBackend, TestingBackendOptions};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalSize, SharedString};

/// Installs the testing backend and returns the last URL the interface asked to open.
fn init() -> Rc<RefCell<Option<SharedString>>> {
    let backend = TestingBackend::new(TestingBackendOptions {
        mock_time: true,
        threading: false,
        renderer_name: Some("software".into()),
    });
    let opened = backend.open_url.clone();
    slint::platform::set_platform(Box::new(backend)).expect("one platform per test thread");
    opened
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
    let windows = Windows::new().unwrap();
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
