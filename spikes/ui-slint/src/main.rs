//! Throwaway spike (plan 0, task 3): the main window of mock-up 4 in Slint.
//!
//! Subcommands (results in docs/spikes/interface.md):
//! - `run` (default): the window with 10 000 generated messages;
//! - `capture --out DIR [--rule snapped|fixed]`: title crops and measurements
//!   at each breakpoint, for the scale factor set by `SLINT_SCALE_FACTOR`;
//! - `bench [--messages N] [--scroll-secs S] [--tick-ms T]`: startup time,
//!   memory, frame times while scrolling with the wheel;
//! - `probe [--hold-secs S] [--out DIR]`: drives the real window with
//!   synthetic events (minimum width, paste, composed characters, raw send,
//!   mouse selection and Ctrl+C, Tab order, About), then stays open for the
//!   UI Automation script (`scripts/probe.ps1`).
//!
//! The scenarios that need no real window are `#[test]`s at the end, on
//! Slint's testing backend with its software renderer.

use std::{
    cell::RefCell,
    collections::HashMap,
    error::Error,
    fs::File,
    io::BufWriter,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use slint::{
    ComponentHandle, LogicalPosition, LogicalSize, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer,
    SharedString, Timer, TimerMode, VecModel,
    platform::{Key, PointerEventButton, WindowEvent},
};

slint::include_modules!();

type AnyResult<T> = Result<T, Box<dyn Error>>;

/// Invented nicknames only.
const NICKS: [&str; 6] = ["kenji", "lina", "noor", "sam", "yuki", "orin"];
/// Nickname of the local user in the spike.
const ME: &str = "orin";
/// Message that must show exactly as typed (step 5).
const RAW_SAMPLE: &str = "<b>x</b> stays as typed, so do **stars** and [brackets](x)";
const NON_ASCII_SAMPLE: &str = "dead keys: é è ê ñ ü ç, and the IME: 日本語の入力";

const PHRASES: [&str; 16] = [
    "the bridge test passed on the second try",
    "who can review the store patch tonight?",
    "relay count looks stable since this morning",
    "I will restart my node after the update",
    "the invite phrase expired, can you send a new one?",
    "ok for me",
    "latency is fine from here",
    "pushed a fix for the reconnect loop",
    "let's keep this one permanent",
    "anyone tried the snowflake bridge from a hotel network?",
    "the capacity estimate says about 180 members",
    "thanks!",
    "the mesh healed after two peers left",
    "can we rename the room to #akiba-core?",
    "I measured 0.8 s for a warm start",
    "see you tomorrow",
];
const SYSTEM_LINES: [&str; 3] = [
    "{a} joined with a passphrase from {b} (code verified)",
    "{a} left the room",
    "{a} waves",
];

fn main() -> AnyResult<()> {
    let started = Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = match args.first() {
        Some(c) if !c.starts_with("--") => (c.as_str(), &args[1..]),
        _ => ("run", &args[..]),
    };
    let opts = Opts::parse(rest)?;
    match command {
        "run" => run(&opts),
        "capture" => capture(&opts),
        "bench" => bench(&opts, started),
        "probe" => probe(&opts),
        other => Err(format!("unknown command {other:?} (run, capture, bench, probe)").into()),
    }
}

// ---------------------------------------------------------------------------
// Options

struct Opts(HashMap<String, String>);

impl Opts {
    fn parse(args: &[String]) -> AnyResult<Self> {
        let mut map = HashMap::new();
        let mut it = args.iter();
        while let Some(key) = it.next() {
            let name = key
                .strip_prefix("--")
                .ok_or_else(|| format!("expected --option, got {key:?}"))?;
            let value = it
                .next()
                .ok_or_else(|| format!("missing value for {key}"))?;
            map.insert(name.to_string(), value.clone());
        }
        Ok(Self(map))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> AnyResult<T> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| format!("bad value for --{name}: {v:?}").into()),
        }
    }
}

// ---------------------------------------------------------------------------
// Messages

fn msg(nick: &str, time: &str, text: &str, perm: bool, eph_left: &str, system: bool) -> Message {
    Message {
        nick: nick.into(),
        time: time.into(),
        text: text.into(),
        perm,
        eph_left: eph_left.into(),
        system,
    }
}

/// The rows of mock-up 4, then rows that exercise raw text, non-ASCII text and wrapping.
fn mockup_rows() -> Vec<Message> {
    vec![
        msg(
            "kenji",
            "13:58",
            "pushed the onion spike results, p95 is around 3.1 s",
            false,
            "11h50",
            false,
        ),
        msg(
            "lina",
            "14:01",
            "Decision: we keep arti, bridges only through lyrebird",
            true,
            "",
            false,
        ),
        msg("noor", "14:02", "nice", false, "11h54", false),
        msg(
            "*",
            "14:03",
            "sam joined with a passphrase from kenji (code verified)",
            false,
            "",
            true,
        ),
        msg("sam", "14:05", "hi all", false, "11h57", false),
        msg(
            "kenji",
            "14:06",
            "image · tor-latency.png · 412 KB · metadata removed · Download",
            true,
            "",
            false,
        ),
        msg("*", "14:07", "lina waves", false, "11h59", true),
        msg("yuki", "14:08", RAW_SAMPLE, false, "12h00", false),
        msg("noor", "14:08", NON_ASCII_SAMPLE, true, "", false),
        msg(
            "lina",
            "14:09",
            "a longer message to check wrapping: the room keeps permanent messages encrypted on disk, \
             ephemeral ones only in memory for twelve hours, and the margin says which is which",
            false,
            "12h00",
            false,
        ),
    ]
}

/// `n` messages: the mock-up rows, then deterministic generated ones.
fn generate_messages(n: usize) -> Vec<Message> {
    let mut rows = mockup_rows();
    rows.truncate(n);
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut minute: u64 = 14 * 60 + 10;
    while rows.len() < n {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let r = seed >> 11;
        let nick = NICKS[(r % 6) as usize];
        minute += (r >> 3) % 3;
        let time = format!("{:02}:{:02}", (minute / 60) % 24, minute % 60);
        let perm = (r >> 6).is_multiple_of(5);
        let left = 720 - (r >> 9) % 720;
        let eph_left = if perm {
            String::new()
        } else {
            format!("{}h{:02}", left / 60, left % 60)
        };
        if (r >> 19).is_multiple_of(31) {
            let other = NICKS[((r >> 24) % 6) as usize];
            let text = SYSTEM_LINES[((r >> 28) % 3) as usize]
                .replace("{a}", nick)
                .replace("{b}", other);
            rows.push(msg("*", &time, &text, false, &eph_left, true));
        } else {
            let mut text = PHRASES[((r >> 31) % 16) as usize].to_string();
            if (r >> 36).is_multiple_of(13) {
                text.push_str(
                    ", and a longer follow-up so that this row wraps onto a second line when the \
                     window is narrow, as long messages do",
                );
            }
            rows.push(msg(nick, &time, &text, perm, &eph_left, false));
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Application

struct App {
    ui: MainWindow,
    about: AboutWindow,
    model: Rc<VecModel<Message>>,
}

fn build_app(n: usize, copy_mode: i32) -> Result<App, slint::PlatformError> {
    let ui = MainWindow::new()?;
    let about = AboutWindow::new()?;
    let model = Rc::new(VecModel::from(generate_messages(n)));
    ui.set_messages(ModelRc::from(model.clone()));
    ui.set_copy_mode(copy_mode);
    {
        let model = model.clone();
        let weak = ui.as_weak();
        ui.on_send(move |text| {
            let Some(ui) = weak.upgrade() else { return };
            let perm = ui.get_perm_mode();
            model.push(Message {
                nick: ME.into(),
                time: "now".into(),
                text,
                perm,
                eph_left: if perm { "".into() } else { "12h00".into() },
                system: false,
            });
            let last = model.row_count() as i32 - 1;
            ui.set_current_msg(last);
            ui.invoke_scroll_to_message(last);
        });
    }
    {
        let about = about.as_weak();
        ui.on_about_requested(move || {
            if let Some(about) = about.upgrade() {
                about.show().ok();
            }
        });
    }
    {
        let about_weak = about.as_weak();
        about.on_close_requested(move || {
            if let Some(about) = about_weak.upgrade() {
                about.hide().ok();
            }
        });
    }
    ui.on_room_selected(|_| {});
    Ok(App { ui, about, model })
}

fn run(opts: &Opts) -> AnyResult<()> {
    let app = build_app(opts.num("messages", 10_000)?, opts.num("copy-mode", 2)?)?;
    app.ui.show()?;
    app.ui.invoke_focus_input();
    let _quit = quit_after(opts.num("exit-after-secs", 0u64)?);
    slint::run_event_loop()?;
    drop(app.about);
    Ok(())
}

/// Quits the event loop after `secs` seconds (0: never), so that scripted runs
/// never leave a window behind.
fn quit_after(secs: u64) -> Option<Timer> {
    (secs > 0).then(|| {
        let timer = Timer::default();
        timer.start(TimerMode::SingleShot, Duration::from_secs(secs), || {
            slint::quit_event_loop().ok();
        });
        timer
    })
}

// ---------------------------------------------------------------------------
// Steps run one after the other on the event loop

type Step = Box<dyn FnOnce()>;

struct Script(Vec<(u64, Step)>);

impl Script {
    fn new() -> Self {
        Self(Vec::new())
    }

    /// Runs `f` `delay_ms` after the previous step.
    fn then(&mut self, delay_ms: u64, f: impl FnOnce() + 'static) -> &mut Self {
        self.0.push((delay_ms, Box::new(f)));
        self
    }

    fn start(self) {
        fn next(steps: Rc<RefCell<std::vec::IntoIter<(u64, Step)>>>) {
            let item = steps.borrow_mut().next();
            if let Some((delay, f)) = item {
                Timer::single_shot(Duration::from_millis(delay), move || {
                    f();
                    next(steps);
                });
            }
        }
        next(Rc::new(RefCell::new(self.0.into_iter())));
    }
}

fn key_press(window: &slint::Window, text: impl Into<SharedString>) {
    let text = text.into();
    window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    window.dispatch_event(WindowEvent::KeyReleased { text });
}

fn ctrl(window: &slint::Window, letter: &str) {
    window.dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    key_press(window, letter);
    window.dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
}

// ---------------------------------------------------------------------------
// Pixels

/// An RGB image.
struct Img {
    w: u32,
    h: u32,
    px: Vec<[u8; 3]>,
}

impl Img {
    fn filled(w: u32, h: u32, c: [u8; 3]) -> Self {
        Self {
            w,
            h,
            px: vec![c; (w * h) as usize],
        }
    }

    fn from_snapshot(buf: &SharedPixelBuffer<Rgba8Pixel>) -> Self {
        let px = buf.as_slice().iter().map(|p| [p.r, p.g, p.b]).collect();
        Self {
            w: buf.width(),
            h: buf.height(),
            px,
        }
    }

    fn at(&self, x: u32, y: u32) -> [u8; 3] {
        self.px[(y * self.w + x) as usize]
    }

    fn crop(&self, x0: u32, y0: u32, x1: u32, y1: u32) -> Self {
        let (x1, y1) = (x1.min(self.w), y1.min(self.h));
        let mut out = Self::filled(x1 - x0, y1 - y0, [0; 3]);
        for y in y0..y1 {
            for x in x0..x1 {
                out.px[((y - y0) * out.w + (x - x0)) as usize] = self.at(x, y);
            }
        }
        out
    }

    /// Nearest-neighbour zoom, so that every physical pixel stays visible.
    fn zoom(&self, z: u32) -> Self {
        let mut out = Self::filled(self.w * z, self.h * z, [0; 3]);
        for y in 0..out.h {
            for x in 0..out.w {
                out.px[(y * out.w + x) as usize] = self.at(x / z, y / z);
            }
        }
        out
    }

    /// Stacks images vertically, separated by a grey line.
    fn stack(images: &[Img], bg: [u8; 3]) -> Self {
        let w = images.iter().map(|i| i.w).max().unwrap_or(1);
        let h = images.iter().map(|i| i.h + 3).sum::<u32>();
        let mut out = Self::filled(w, h.max(1), bg);
        let mut top = 0;
        for img in images {
            for y in 0..img.h {
                for x in 0..img.w {
                    out.px[((top + y) * w + x) as usize] = img.at(x, y);
                }
            }
            for x in 0..w {
                out.px[((top + img.h + 1) * w + x) as usize] = [0x60; 3];
            }
            top += img.h + 3;
        }
        out
    }

    fn save_png(&self, path: &Path) -> AnyResult<()> {
        let mut encoder = png::Encoder::new(BufWriter::new(File::create(path)?), self.w, self.h);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::High);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&self.px.concat())?;
        Ok(())
    }
}

/// Coverage of `fg` over `bg` for a pixel: 0 = background, 1 = full ink.
fn coverage(p: [u8; 3], bg: [u8; 3], fg: [u8; 3]) -> f32 {
    let mut num = 0.0;
    let mut den = 0.0;
    for c in 0..3 {
        let d = fg[c] as f32 - bg[c] as f32;
        num += (p[c] as f32 - bg[c] as f32) * d;
        den += d * d;
    }
    (num / den).clamp(0.0, 1.0)
}

/// What the title looks like in physical pixels.
#[derive(Debug, Default)]
struct InkStats {
    /// Bounding box of the pixels at least half covered: x0, y0, x1, y1 (exclusive).
    bbox: (u32, u32, u32, u32),
    /// Pixels covered at 90 % or more.
    full: u32,
    /// Pixels covered between 25 % and 75 %: visibly blurred edges.
    half: u32,
    /// Pixels covered between 10 % and 90 %.
    partial: u32,
    /// Distinct lengths of horizontal runs of pixels at least half covered.
    runs: Vec<u32>,
}

fn ink_stats(img: &Img, region: (u32, u32, u32, u32), bg: [u8; 3], fg: [u8; 3]) -> InkStats {
    let (rx0, ry0, rx1, ry1) = (region.0, region.1, region.2.min(img.w), region.3.min(img.h));
    let mut s = InkStats {
        bbox: (u32::MAX, u32::MAX, 0, 0),
        ..Default::default()
    };
    let mut runs = std::collections::BTreeSet::new();
    for y in ry0..ry1 {
        let mut run = 0;
        for x in rx0..rx1 {
            let a = coverage(img.at(x, y), bg, fg);
            if a >= 0.9 {
                s.full += 1;
            }
            if (0.25..0.75).contains(&a) {
                s.half += 1;
            }
            if (0.1..0.9).contains(&a) {
                s.partial += 1;
            }
            if a >= 0.5 {
                s.bbox.0 = s.bbox.0.min(x);
                s.bbox.1 = s.bbox.1.min(y);
                s.bbox.2 = s.bbox.2.max(x + 1);
                s.bbox.3 = s.bbox.3.max(y + 1);
                run += 1;
            } else if run > 0 {
                runs.insert(run);
                run = 0;
            }
        }
        if run > 0 {
            runs.insert(run);
        }
    }
    s.runs = runs.into_iter().collect();
    s
}

const SIDE_BG: [u8; 3] = [0x1d, 0x20, 0x23];
const AMBER: [u8; 3] = [0xf0, 0xc6, 0x74];

// ---------------------------------------------------------------------------
// capture: title sharpness at each breakpoint (step 3)

fn capture(opts: &Opts) -> AnyResult<()> {
    let out = PathBuf::from(opts.get("out").unwrap_or("captures"));
    std::fs::create_dir_all(&out)?;
    let rule = opts.get("rule").unwrap_or("snapped").to_string();
    let widths: Vec<f32> = opts
        .get("widths")
        .unwrap_or("760,1000,1300,1700")
        .split(',')
        .map(|w| w.parse())
        .collect::<Result<_, _>>()?;
    let height: f32 = opts.num("height", 600.0)?;

    let app = build_app(10_000, 2)?;
    app.ui.set_snap_title(rule == "snapped");
    app.ui
        .window()
        .set_size(LogicalSize::new(widths[0], height));
    app.ui.show()?;

    let crops: Rc<RefCell<Vec<Img>>> = Rc::default();
    let mut script = Script::new();
    for &w in &widths {
        let weak = app.ui.as_weak();
        script.then(300, move || {
            weak.unwrap().window().set_size(LogicalSize::new(w, height));
        });
        let weak = app.ui.as_weak();
        let crops = crops.clone();
        let out = out.clone();
        let rule = rule.clone();
        script.then(700, move || {
            let ui = weak.unwrap();
            if let Err(e) = capture_one(&ui, w, &rule, &out, &mut crops.borrow_mut()) {
                eprintln!("capture failed at width {w}: {e}");
            }
        });
    }
    let weak = app.ui.as_weak();
    let tag = rule.clone();
    script.then(100, move || {
        let ui = weak.unwrap();
        let scale = ui.window().scale_factor();
        let sheet = Img::stack(&crops.borrow(), SIDE_BG);
        let path = out.join(format!(
            "title-{tag}-{}.png",
            (scale * 100.0).round() as u32
        ));
        match sheet.save_png(&path) {
            Ok(()) => println!("SAVED {}", path.display()),
            Err(e) => eprintln!("save failed: {e}"),
        }
        slint::quit_event_loop().ok();
    });
    script.start();
    let _guard = quit_after(60);
    slint::run_event_loop()?;
    Ok(())
}

fn capture_one(
    ui: &MainWindow,
    width: f32,
    rule: &str,
    out: &Path,
    crops: &mut Vec<Img>,
) -> AnyResult<()> {
    let window = ui.window();
    let scale = window.scale_factor();
    let snap = window.take_snapshot()?;
    let img = Img::from_snapshot(&snap);
    let size = window.size();
    let title = ui.get_title_size();
    // The title sits in the left column, above the "LOBBY" label.
    let region_bottom = ((8.0 + 6.0 + title + 12.0) * scale).ceil() as u32 + 2;
    let region_right = (ui.get_side_width() * scale).floor() as u32;
    if let Ok(dir) = std::env::var("SPIKE_FULL_SNAPSHOTS") {
        // Whole window, for checking the layout by eye (not kept in the repository).
        let path = Path::new(&dir).join(format!(
            "full-{rule}-{}-{width}.png",
            (scale * 100.0).round()
        ));
        img.save_png(&path)?;
    }
    let s = ink_stats(&img, (0, 0, region_right, region_bottom), SIDE_BG, AMBER);
    let (bw, bh) = (
        s.bbox.2.saturating_sub(s.bbox.0),
        s.bbox.3.saturating_sub(s.bbox.1),
    );
    let runs: Vec<String> = s.runs.iter().take(8).map(u32::to_string).collect();
    // On the grid: the ink box is exactly 37 x 8 font pixels of m physical
    // pixels, every run of ink is a whole number of font pixels, and almost no
    // pixel is half covered (at most 0.5 % of the ink: a few faint corners).
    let m = bh / 8;
    let on_grid = m > 0 && bh == 8 * m && bw == 37 * m && s.runs.iter().all(|r| r % m == 0);
    let crisp = on_grid && s.half * 200 <= s.full;
    println!(
        "CAPTURE scale={scale} rule={rule} width={width} window_phys={}x{} title_logical={} title_set={title:.3} \
         title_phys={:.2} module={} ink_box={bw}x{bh} module_from_height={:.2} module_from_width={:.2} \
         full={} half_25_75={} partial_10_90={} runs=[{}] on_grid={on_grid} crisp={}",
        size.width,
        size.height,
        ui.get_title_logical(),
        title * scale,
        ui.get_title_module(),
        bh as f32 / 8.0,
        bw as f32 / 37.0,
        s.full,
        s.half,
        s.partial,
        runs.join(","),
        if crisp { "yes" } else { "no" },
    );
    if bw > 0 {
        let margin = 4;
        let crop = img.crop(
            s.bbox.0.saturating_sub(margin),
            s.bbox.1.saturating_sub(margin),
            s.bbox.2 + margin,
            s.bbox.3 + margin,
        );
        crops.push(crop.zoom(4));
    }
    // Message margins (EPH / PERM) and the raw-text row, at 100 % and 1000 px only.
    if (scale - 1.0).abs() < f32::EPSILON && (width - 1000.0).abs() < 0.5 && rule == "snapped" {
        let x0 = (ui.get_list_x() * scale) as u32;
        let y0 = (ui.get_list_y() * scale) as u32;
        let rows = img.crop(x0, y0, x0 + 600, y0 + 200);
        let path = out.join("messages-1000-100.png");
        rows.zoom(2).save_png(&path)?;
        println!("SAVED {}", path.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// bench: startup, memory and frame times with N messages (step 4)

#[derive(Default)]
struct FrameLog {
    /// (start, end) of each rendered frame.
    frames: Vec<(Instant, Instant)>,
    pending: Option<Instant>,
    first_frame: Option<Instant>,
}

fn bench(opts: &Opts, started: Instant) -> AnyResult<()> {
    let n: usize = opts.num("messages", 10_000)?;
    let scroll_secs: u64 = opts.num("scroll-secs", 10)?;
    let wheel: f32 = opts.num("wheel-delta", 120.0)?;
    let tick: u64 = opts.num("tick-ms", 16)?;

    let t = Instant::now();
    let rows = generate_messages(n);
    let gen_ms = ms(t.elapsed());
    let t = Instant::now();
    let ui = MainWindow::new()?;
    let new_ms = ms(t.elapsed());
    let model = Rc::new(VecModel::from(rows));
    ui.set_messages(ModelRc::from(model.clone()));
    ui.window().set_size(LogicalSize::new(1000.0, 600.0));

    let log: Rc<RefCell<FrameLog>> = Rc::default();
    {
        let log = log.clone();
        let notifier = ui.window().set_rendering_notifier(move |state, _| {
            let mut log = log.borrow_mut();
            match state {
                slint::RenderingState::BeforeRendering => log.pending = Some(Instant::now()),
                slint::RenderingState::AfterRendering => {
                    let end = Instant::now();
                    if log.first_frame.is_none() {
                        log.first_frame = Some(end);
                        let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                        println!(
                            "STARTUP messages={n} generate_ms={gen_ms:.1} component_new_ms={new_ms:.1} \
                             main_to_first_frame_ms={:.1} first_frame_unix_ms={}",
                            ms(end - started),
                            unix.as_millis()
                        );
                    }
                    if let Some(start) = log.pending.take() {
                        log.frames.push((start, end));
                    }
                }
                _ => {}
            }
        });
        // The software renderer has no rendering notifier: no frame times then.
        if let Err(e) = notifier {
            println!("NOTIFIER unavailable ({e}): no startup or frame times with this renderer");
        }
    }
    ui.show()?;

    let mut script = Script::new();
    let weak = ui.as_weak();
    script.then(2000, move || {
        let ui = weak.unwrap();
        let size = ui.window().size();
        println!(
            "WINDOW phys={}x{} scale={} list_visible_height_px={:.0} list_content_height_px={:.0}",
            size.width,
            size.height,
            ui.window().scale_factor(),
            ui.get_list_visible_height(),
            ui.get_list_content_height()
        );
        memory("idle_after_start");
    });
    // Scroll with the mouse wheel over the list, one notch every `tick` ms.
    let phase: Rc<RefCell<(usize, f32, u32)>> = Rc::default();
    {
        let weak = ui.as_weak();
        let log = log.clone();
        let phase = phase.clone();
        script.then(200, move || {
            let ui = weak.unwrap();
            *phase.borrow_mut() = (log.borrow().frames.len(), ui.get_list_content_y(), 0);
            let timer = Timer::default();
            let start = Instant::now();
            let weak = ui.as_weak();
            let phase2 = phase.clone();
            let log = log.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(tick), move || {
                if SCROLL_DONE.with(|d| d.get()) {
                    return;
                }
                let ui = weak.unwrap();
                let position = LogicalPosition::new(ui.get_list_x() + 300.0, ui.get_list_y() + 150.0);
                ui.window().dispatch_event(WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: -wheel });
                phase2.borrow_mut().2 += 1;
                if start.elapsed() >= Duration::from_secs(scroll_secs) {
                    let (first, y0, events) = *phase2.borrow();
                    report_frames("scroll", &log.borrow().frames[first..], events);
                    let y1 = ui.get_list_content_y();
                    println!(
                        "SCROLL distance_px={:.0} content_height_px={:.0} visible_height_px={:.0} wheel_delta={wheel} tick_ms={tick}",
                        y0 - y1,
                        ui.get_list_content_height(),
                        ui.get_list_visible_height()
                    );
                    SCROLL_DONE.with(|d| d.set(true));
                }
            });
            KEEP.with(|k| k.borrow_mut().push(timer));
        });
    }
    // Wait for the scroll phase to finish.
    script.then((scroll_secs + 1) * 1000, || {
        KEEP.with(|k| k.borrow_mut().clear());
    });
    // Jumps far away in the list: the rows there are created on demand.
    for (label, fraction) in [
        ("jump_middle", 0.5f32),
        ("jump_end", 1.0),
        ("jump_start", 0.0),
    ] {
        let weak = ui.as_weak();
        let log1 = log.clone();
        let mark: Rc<RefCell<usize>> = Rc::default();
        let mark2 = mark.clone();
        script.then(500, move || {
            let ui = weak.unwrap();
            *mark.borrow_mut() = log1.borrow().frames.len();
            let target = if fraction >= 1.0 {
                ui.invoke_scroll_to_message(ui.get_messages().row_count() as i32 - 1);
                None
            } else {
                Some(-(ui.get_list_content_height() - ui.get_list_visible_height()) * fraction)
            };
            if let Some(y) = target {
                ui.set_list_content_y(y);
            }
            let t = Instant::now();
            JUMP_START.with(|j| j.set(Some(t)));
        });
        let log = log.clone();
        script.then(700, move || {
            let frames = &log.borrow().frames[*mark2.borrow()..];
            let t0 = JUMP_START.with(|j| j.get()).unwrap_or_else(Instant::now);
            match frames.first() {
                Some((start, end)) => println!(
                    "JUMP {label} first_frame_render_ms={:.2} input_to_frame_end_ms={:.2} frames={}",
                    ms(*end - *start),
                    ms(end.saturating_duration_since(t0)),
                    frames.len()
                ),
                None => println!("JUMP {label} no frame rendered"),
            }
        });
    }
    script.then(500, || memory("after_scroll"));
    script.then(100, || {
        slint::quit_event_loop().ok();
    });
    script.start();
    let _guard = quit_after(scroll_secs + 60);
    slint::run_event_loop()?;
    drop(model);
    Ok(())
}

thread_local! {
    static KEEP: RefCell<Vec<Timer>> = const { RefCell::new(Vec::new()) };
    static SCROLL_DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static JUMP_START: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i]
}

fn report_frames(label: &str, frames: &[(Instant, Instant)], events: u32) {
    let mut render: Vec<f64> = frames.iter().map(|(s, e)| ms(*e - *s)).collect();
    let mut interval: Vec<f64> = frames.windows(2).map(|w| ms(w[1].0 - w[0].0)).collect();
    render.sort_by(f64::total_cmp);
    interval.sort_by(f64::total_cmp);
    let span = match (frames.first(), frames.last()) {
        (Some(a), Some(b)) => ms(b.1 - a.0) / 1000.0,
        _ => 0.0,
    };
    println!(
        "FRAMES {label} wheel_events={events} frames={} fps={:.1} render_ms_p50={:.2} p95={:.2} p99={:.2} max={:.2} \
         interval_ms_p50={:.2} p95={:.2} p99={:.2} max={:.2} intervals_over_25ms={} intervals_over_50ms={}",
        frames.len(),
        frames.len() as f64 / span.max(1e-9),
        percentile(&render, 0.5),
        percentile(&render, 0.95),
        percentile(&render, 0.99),
        render.last().copied().unwrap_or(f64::NAN),
        percentile(&interval, 0.5),
        percentile(&interval, 0.95),
        percentile(&interval, 0.99),
        interval.last().copied().unwrap_or(f64::NAN),
        interval.iter().filter(|&&i| i > 25.0).count(),
        interval.iter().filter(|&&i| i > 50.0).count(),
    );
}

/// Working set and private bytes of this process, read by `Get-Process`.
fn memory(label: &str) {
    let pid = std::process::id();
    let script =
        format!("$p = Get-Process -Id {pid}; \"$($p.WorkingSet64) $($p.PrivateMemorySize64)\"");
    match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let nums: Vec<f64> = text
                .split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect();
            if let [ws, private] = nums[..] {
                println!(
                    "MEMORY {label} working_set_mib={:.1} private_mib={:.1}",
                    ws / 1_048_576.0,
                    private / 1_048_576.0
                );
            } else {
                println!("MEMORY {label} unreadable: {text:?}");
            }
        }
        Err(e) => println!("MEMORY {label} failed: {e}"),
    }
}

// ---------------------------------------------------------------------------
// probe: the real window driven by synthetic events (steps 5, 6, 7)

/// The first row of the message list, as drawn (420 logical px wide).
fn first_row(ui: &MainWindow) -> Option<Img> {
    let snap = ui.window().take_snapshot().ok()?;
    let img = Img::from_snapshot(&snap);
    let scale = ui.window().scale_factor();
    let x0 = (ui.get_list_x() * scale) as u32;
    let y0 = (ui.get_list_y() * scale) as u32;
    Some(img.crop(
        x0,
        y0,
        x0 + (420.0 * scale) as u32,
        y0 + (20.0 * scale) as u32,
    ))
}

fn probe(opts: &Opts) -> AnyResult<()> {
    let hold: u64 = opts.num("hold-secs", 20)?;
    let out = PathBuf::from(opts.get("out").unwrap_or("captures"));
    std::fs::create_dir_all(&out)?;
    let app = build_app(10_000, 2)?;
    app.ui.window().set_size(LogicalSize::new(1000.0, 600.0));
    app.ui.show()?;
    app.ui.invoke_focus_input();

    let mut script = Script::new();
    let ui = || app.ui.as_weak();

    // Minimum width: ask for 500 px, read back what the window got.
    let w = ui();
    script.then(500, move || {
        w.unwrap().window().set_size(LogicalSize::new(500.0, 600.0))
    });
    let w = ui();
    script.then(500, move || {
        let ui = w.unwrap();
        let size = ui.window().size();
        let scale = ui.window().scale_factor();
        println!(
            "MINWIDTH requested=500 got_phys={}x{} got_logical_width={:.1} scale={scale}",
            size.width,
            size.height,
            size.width as f32 / scale
        );
        ui.window().set_size(LogicalSize::new(1000.0, 600.0));
    });

    // Paste from the system clipboard (filled by the calling script).
    let w = ui();
    script.then(500, move || {
        let ui = w.unwrap();
        ui.invoke_focus_input();
        ui.set_draft("".into());
        ctrl(ui.window(), "v");
    });
    let w = ui();
    script.then(300, move || {
        println!("PASTE field={:?}", w.unwrap().get_draft().as_str())
    });

    // Characters as winit delivers them after a dead key or an IME commit.
    let w = ui();
    script.then(100, move || {
        let ui = w.unwrap();
        ui.set_draft("".into());
        for text in ["é", "ñ", " ", "日本語"] {
            key_press(ui.window(), text);
        }
    });
    let w = ui();
    script.then(200, move || {
        println!("COMPOSED field={:?}", w.unwrap().get_draft().as_str())
    });

    // Enter sends the raw sample; it must come back unchanged in the model.
    let w = ui();
    let model = app.model.clone();
    script.then(100, move || {
        let ui = w.unwrap();
        ui.set_draft(RAW_SAMPLE.into());
        key_press(ui.window(), Key::Return);
        let last = model
            .row_data(model.row_count() - 1)
            .map(|m| m.text.to_string());
        println!(
            "SEND raw_unchanged={} rows={}",
            last.as_deref() == Some(RAW_SAMPLE),
            model.row_count()
        );
        ui.set_list_content_y(0.0);
        ui.set_current_msg(0);
    });

    // Mouse selection and Ctrl+C in each kind of message element, then Ctrl+V
    // in the field to read what reached the system clipboard. The first row is
    // captured before and after the drag: changed pixels mean a drawn selection.
    let before: Rc<RefCell<Option<Img>>> = Rc::default();
    for mode in [0, 1, 2] {
        let w = ui();
        script.then(400, move || {
            let ui = w.unwrap();
            ui.set_copy_mode(mode);
            ui.set_list_content_y(0.0);
        });
        let w = ui();
        let before1 = before.clone();
        script.then(400, move || {
            let ui = w.unwrap();
            *before1.borrow_mut() = first_row(&ui);
            let y = ui.get_list_y() + 10.0;
            let x0 = ui.get_list_x() + 223.0;
            let window = ui.window();
            let button = PointerEventButton::Left;
            window.dispatch_event(WindowEvent::PointerMoved {
                position: LogicalPosition::new(x0, y),
            });
            window.dispatch_event(WindowEvent::PointerPressed {
                position: LogicalPosition::new(x0, y),
                button,
            });
            for i in 1..=10 {
                let position = LogicalPosition::new(x0 + 15.0 * i as f32, y);
                window.dispatch_event(WindowEvent::PointerMoved { position });
            }
            let end = LogicalPosition::new(x0 + 150.0, y);
            window.dispatch_event(WindowEvent::PointerReleased {
                position: end,
                button,
            });
        });
        let w = ui();
        let before2 = before.clone();
        let out3 = out.clone();
        script.then(200, move || {
            let ui = w.unwrap();
            let after = first_row(&ui);
            if let (Some(a), Some(b)) = (after.as_ref(), before2.borrow().as_ref()) {
                let changed = a.px.iter().zip(&b.px).filter(|(p, q)| p != q).count();
                println!("SELECT mode={mode} first_row_changed_px={changed}");
                if mode == 2 {
                    let path = out3.join("selection-1000-100.png");
                    match a.zoom(2).save_png(&path) {
                        Ok(()) => println!("SAVED {}", path.display()),
                        Err(e) => println!("SAVE failed: {e}"),
                    }
                }
            }
            ctrl(ui.window(), "c");
        });
        let w = ui();
        script.then(300, move || {
            let ui = w.unwrap();
            println!(
                "SELECT mode={mode} content_y_after_drag={:.1}",
                ui.get_list_content_y()
            );
            ui.invoke_focus_input();
            ui.set_draft("".into());
            ctrl(ui.window(), "v");
        });
        let w = ui();
        script.then(300, move || {
            let ui = w.unwrap();
            println!("COPY mode={mode} pasted={:?}", ui.get_draft().as_str());
            ui.set_draft("".into());
        });
    }

    // Tab order from the field, around the whole window.
    let w = ui();
    script.then(300, move || {
        let ui = w.unwrap();
        ui.set_copy_mode(2);
        ui.invoke_focus_input();
        let mut order = Vec::new();
        for _ in 0..15 {
            key_press(ui.window(), Key::Tab);
            order.push(ui.global::<Probe>().get_focused().to_string());
        }
        println!("TAB order={order:?}");
        ui.invoke_focus_input();
    });

    // Raw text, as drawn: crop of the rows with RAW_SAMPLE and NON_ASCII_SAMPLE.
    let w = ui();
    let out2 = out.clone();
    script.then(300, move || {
        let ui = w.unwrap();
        match ui.window().take_snapshot() {
            Ok(snap) => {
                let img = Img::from_snapshot(&snap);
                let scale = ui.window().scale_factor();
                let x0 = (ui.get_list_x() * scale) as u32;
                let y0 = ((ui.get_list_y() + 7.0 * 19.0) * scale) as u32;
                let crop = img.crop(
                    x0,
                    y0,
                    x0 + (640.0 * scale) as u32,
                    y0 + (60.0 * scale) as u32,
                );
                let path = out2.join("raw-text-1000-100.png");
                match crop.zoom(2).save_png(&path) {
                    Ok(()) => println!("SAVED {}", path.display()),
                    Err(e) => println!("SAVE failed {e}"),
                }
            }
            Err(e) => println!("SNAPSHOT failed {e}"),
        }
    });

    // About window, then Escape.
    let w = ui();
    script.then(200, move || w.unwrap().invoke_about_requested());
    let a = app.about.as_weak();
    let out3 = out.clone();
    script.then(800, move || {
        let about = a.unwrap();
        println!("ABOUT visible={}", about.window().is_visible());
        if let Ok(snap) = about.window().take_snapshot() {
            let img = Img::from_snapshot(&snap);
            let path = out3.join("about-100.png");
            if img.save_png(&path).is_ok() {
                println!("SAVED {}", path.display());
            }
        }
        key_press(about.window(), Key::Escape);
    });
    let a = app.about.as_weak();
    script.then(300, move || {
        println!(
            "ABOUT after_escape_visible={}",
            a.unwrap().window().is_visible()
        )
    });
    // Open it again, so that the UI Automation script also reads its tree.
    let w = ui();
    script.then(200, move || w.unwrap().invoke_about_requested());

    // Leave the window open for the UI Automation script.
    script.then(200, move || {
        println!("HOLD pid={} secs={hold}", std::process::id());
    });
    script.then(hold * 1000, || {
        slint::quit_event_loop().ok();
    });
    script.start();
    let _guard = quit_after(hold + 60);
    slint::run_event_loop()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests on Slint's testing backend (software renderer, no window on screen)

#[cfg(test)]
mod tests {
    use super::*;
    use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};

    /// Testing backend with the software renderer, so that text has real
    /// metrics and `take_snapshot` works. Returns the URL the app asked to open.
    fn init() -> Rc<RefCell<Option<SharedString>>> {
        let backend = i_slint_backend_testing::TestingBackend::new(
            i_slint_backend_testing::TestingBackendOptions {
                mock_time: true,
                threading: false,
                renderer_name: Some("software".into()),
            },
        );
        let opened = backend.open_url.clone();
        slint::platform::set_platform(Box::new(backend)).expect("platform already set");
        opened
    }

    fn sized_app(width: f32, copy_mode: i32) -> App {
        let app = build_app(200, copy_mode).unwrap();
        app.ui.window().set_size(LogicalSize::new(width, 600.0));
        app.ui.show().unwrap();
        app
    }

    fn focused(ui: &MainWindow) -> String {
        ui.global::<Probe>().get_focused().to_string()
    }

    #[test]
    fn step2_breakpoints_follow_the_logical_width() {
        init();
        let app = sized_app(1000.0, 2);
        let ui = &app.ui;
        let mut table = Vec::new();
        for w in [
            640.0, 760.0, 899.0, 900.0, 1000.0, 1279.0, 1280.0, 1300.0, 1679.0, 1680.0, 1700.0,
            2400.0,
        ] {
            ui.window().set_size(LogicalSize::new(w, 600.0));
            let expected = if w < 900.0 {
                27.0
            } else if w < 1280.0 {
                36.0
            } else if w < 1680.0 {
                45.0
            } else {
                54.0
            };
            assert_eq!(ui.get_title_logical(), expected, "width {w}");
            assert_eq!(ui.get_title_size(), expected, "scale 1, width {w}");
            assert_eq!(ui.get_narrow(), w < 900.0, "width {w}");
            table.push(format!(
                "{w}: title {} side {} members {} narrow {}",
                ui.get_title_size(),
                ui.get_side_width(),
                ui.get_members_width(),
                ui.get_narrow()
            ));
        }
        println!("{}", table.join("\n"));
        // Members collapsed under 900 px: the toggle is a button there, and only there.
        ui.window().set_size(LogicalSize::new(760.0, 600.0));
        assert!(
            ElementHandle::find_by_accessible_label(ui, "Members (6)")
                .next()
                .is_some()
        );
        assert!(
            ElementHandle::find_by_accessible_label(ui, "orin, owner")
                .next()
                .is_none()
        );
        ui.window().set_size(LogicalSize::new(1000.0, 600.0));
        assert!(
            ElementHandle::find_by_accessible_label(ui, "orin, owner")
                .next()
                .is_some()
        );
    }

    #[test]
    fn step3_snapped_title_is_a_multiple_of_9_physical_pixels_and_fits() {
        init();
        let app = sized_app(1000.0, 2);
        let ui = &app.ui;
        for scale in [1.0f32, 1.25, 1.5, 1.75, 2.0] {
            ui.window().dispatch_event(WindowEvent::ScaleFactorChanged {
                scale_factor: scale,
            });
            let mut line = Vec::new();
            for w in [760.0, 1000.0, 1300.0, 1700.0] {
                ui.window().dispatch_event(WindowEvent::Resized {
                    size: LogicalSize::new(w, 600.0),
                });
                assert_eq!(ui.get_scale(), scale);
                ui.set_snap_title(true);
                let phys = ui.get_title_size_phx();
                let module = ui.get_title_module();
                assert!(
                    (phys - (module * 9) as f32).abs() < 0.01,
                    "scale {scale} width {w}: {phys}"
                );
                // "Akiba" is 37 font pixels wide and must stay inside the column
                // (it may run into the right padding, as in the mock-up).
                let room = (ui.get_side_width() - 12.0) * scale;
                assert!(
                    (module * 37) as f32 <= room + 0.5,
                    "scale {scale} width {w}: {module} in {room}"
                );
                ui.set_snap_title(false);
                let fixed = ui.get_title_size_phx();
                line.push(format!(
                    "{w}: fixed {fixed:.2} snapped {phys:.0} (module {module})"
                ));
            }
            println!("scale {scale}: {}", line.join(" | "));
        }
    }

    fn ink_width(img: &Img) -> u32 {
        let cols: Vec<u32> = (0..img.w)
            .filter(|&x| (0..img.h).any(|y| img.at(x, y)[0] > 128))
            .collect();
        match (cols.first(), cols.last()) {
            (Some(a), Some(b)) => b - a + 1,
            _ => 0,
        }
    }

    #[test]
    fn step5_message_text_is_drawn_raw() {
        init();
        let probe = RawProbe::new().unwrap();
        probe.show().unwrap();
        let width = |value: &str, kind: i32| {
            probe.set_value(value.into());
            probe.set_kind(kind);
            ink_width(&Img::from_snapshot(
                &probe.window().take_snapshot().unwrap(),
            ))
        };
        let text_raw = width("<b>x</b>", 0);
        let styled_raw = width("<b>x</b>", 1);
        let styled_stars = width("**x**", 1);
        let parsed = width("", 2);
        println!(
            "ink width: Text <b>x</b> {text_raw}, StyledText <b>x</b> {styled_raw}, **x** {styled_stars}, parsed **x** {parsed}"
        );
        // Consolas: every character has the same advance, so 8 characters are
        // about 8 times wider than the single bold "x" of the parsed markdown.
        assert!(
            text_raw > 6 * parsed && styled_raw > 6 * parsed,
            "{text_raw} {styled_raw} {parsed}"
        );
        assert!(styled_stars > 4 * parsed);
        assert!((text_raw as i32 - styled_raw as i32).abs() <= 2);

        // In the window, the row keeps the raw string for screen readers too.
        let app = sized_app(1000.0, 2);
        let rows = app
            .ui
            .root_element()
            .query_descendants()
            .match_accessible_role(AccessibleRole::ListItem)
            .find_all();
        assert!(rows.iter().any(|r| {
            r.accessible_label()
                .is_some_and(|l| l.ends_with(RAW_SAMPLE))
        }));
    }

    #[test]
    fn step5_composed_characters_and_enter_send_raw_text() {
        init();
        let app = sized_app(1000.0, 2);
        let ui = &app.ui;
        ui.invoke_focus_input();
        for text in ["é", "ñ", " ", "日本語", " ", "<b>x</b>"] {
            key_press(ui.window(), text);
        }
        assert_eq!(ui.get_draft().as_str(), "éñ 日本語 <b>x</b>");
        key_press(ui.window(), Key::Return);
        assert_eq!(ui.get_draft().as_str(), "");
        let last = app.model.row_data(app.model.row_count() - 1).unwrap();
        assert_eq!(last.text.as_str(), "éñ 日本語 <b>x</b>");
        assert!(!last.perm);
        // /perm switches the mode, it is not sent.
        ui.set_draft("/perm".into());
        key_press(ui.window(), Key::Return);
        assert!(ui.get_perm_mode());
        assert_eq!(app.model.row_count(), 201);
    }

    /// Drags across the text of the first message, presses Ctrl+C, then pastes
    /// in the message field and returns what arrived there.
    fn select_copy_paste(app: &App) -> String {
        let ui = &app.ui;
        let rows = ui
            .root_element()
            .query_descendants()
            .match_accessible_role(AccessibleRole::ListItem)
            .find_all();
        let first = rows
            .iter()
            .find(|r| r.accessible_item_index() == Some(0))
            .expect("first message row");
        let pos = first.absolute_position();
        let y = pos.y + 9.0;
        let x0 = pos.x + 223.0;
        let window = ui.window();
        let button = PointerEventButton::Left;
        window.dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(x0, y),
        });
        window.dispatch_event(WindowEvent::PointerPressed {
            position: LogicalPosition::new(x0, y),
            button,
        });
        for i in 1..=10 {
            i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(16));
            window.dispatch_event(WindowEvent::PointerMoved {
                position: LogicalPosition::new(x0 + 15.0 * i as f32, y),
            });
        }
        window.dispatch_event(WindowEvent::PointerReleased {
            position: LogicalPosition::new(x0 + 150.0, y),
            button,
        });
        ctrl(window, "c");
        ui.invoke_focus_input();
        ui.set_draft("".into());
        ctrl(window, "v");
        ui.get_draft().to_string()
    }

    #[test]
    fn step6_mouse_selection_and_ctrl_c_copy_from_the_message_list() {
        init();
        let first = "pushed the onion spike results, p95 is around 3.1 s";
        let mut results = Vec::new();
        for mode in [0, 1, 2] {
            let app = sized_app(1000.0, mode);
            let pasted = select_copy_paste(&app);
            println!("copy mode {mode}: pasted {pasted:?}");
            results.push(pasted);
        }
        assert_eq!(results[0], "", "Text is not selectable");
        for pasted in &results[1..] {
            assert!(
                pasted.len() >= 10 && first.starts_with(pasted.as_str()),
                "{pasted:?}"
            );
        }
    }

    fn tab_order(ui: &MainWindow, presses: usize) -> Vec<String> {
        ui.invoke_focus_input();
        (0..presses)
            .map(|_| {
                key_press(ui.window(), Key::Tab);
                focused(ui)
            })
            .collect()
    }

    #[test]
    fn step7_tab_order_reaches_every_control_once() {
        init();
        let app = sized_app(1000.0, 2);
        let order = tab_order(&app.ui, 14);
        println!("wide: {order:?}");
        let expected = [
            "#lobby",
            "#rust-fr",
            "#tor-help",
            "#akiba-dev",
            "#family",
            "kenji",
            "lina",
            "Join or create a room",
            "Room settings",
            "About",
            "messages",
            "mode",
            "field",
            "#lobby",
        ];
        assert_eq!(order, expected);
        // Under 900 px the members toggle joins the order.
        app.ui.window().set_size(LogicalSize::new(760.0, 600.0));
        let order = tab_order(&app.ui, 10);
        println!("narrow: {order:?}");
        assert_eq!(order[8], "Members (6)");
        // Shift+Tab goes back.
        app.ui.invoke_focus_input();
        app.ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Shift.into(),
        });
        key_press(app.ui.window(), Key::Tab);
        app.ui.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::Shift.into(),
        });
        assert_eq!(focused(&app.ui), "mode");
    }

    #[test]
    fn step7_read_only_text_input_puts_every_message_in_the_tab_order() {
        init();
        let app = sized_app(1000.0, 1);
        let order = tab_order(&app.ui, 14);
        println!("copy mode 1: {order:?}");
        // After "messages", Tab walks into the visible message TextInputs (the
        // probe does not see them, so the name stays "messages") instead of
        // reaching the mode button.
        let i = order.iter().position(|n| n == "messages").unwrap();
        assert_eq!(order[i + 1], "messages");
    }

    #[test]
    fn step7_enter_activates_escape_closes_and_focus_returns() {
        init();
        let app = sized_app(760.0, 2);
        let ui = &app.ui;
        // Members (6): Enter opens the panel and moves focus into it.
        let order = tab_order(ui, 9);
        assert_eq!(order[8], "Members (6)");
        key_press(ui.window(), Key::Return);
        assert!(ui.get_members_open());
        assert_eq!(focused(ui), "close-members");
        assert!(
            ElementHandle::find_by_accessible_label(ui, "orin, owner")
                .next()
                .is_some()
        );
        // Escape closes it and gives the focus back to the toggle.
        key_press(ui.window(), Key::Escape);
        assert!(!ui.get_members_open());
        assert_eq!(focused(ui), "Members (6)");
        // Space toggles the message mode; the label follows.
        ui.invoke_focus_input();
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Shift.into(),
        });
        key_press(ui.window(), Key::Tab);
        ui.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::Shift.into(),
        });
        assert_eq!(focused(ui), "mode");
        key_press(ui.window(), " ");
        assert!(ui.get_perm_mode());
        assert!(
            ElementHandle::find_by_accessible_label(ui, "Message mode: permanent")
                .next()
                .is_some()
        );
        key_press(ui.window(), Key::Return);
        assert!(!ui.get_perm_mode());
        // About: Enter opens the window, Escape closes it.
        let about = tab_order(ui, 11)
            .iter()
            .position(|n| n == "About")
            .map(|_| ());
        assert!(about.is_some());
        while focused(ui) != "About" {
            key_press(ui.window(), Key::Tab);
        }
        key_press(ui.window(), Key::Return);
        assert!(app.about.window().is_visible());
        key_press(app.about.window(), Key::Escape);
        assert!(!app.about.window().is_visible());
    }

    #[test]
    fn step7_accessibility_tree_has_roles_and_labels() {
        init();
        let app = sized_app(760.0, 2);
        let ui = &app.ui;
        let buttons: Vec<String> = ui
            .root_element()
            .query_descendants()
            .match_accessible_role(AccessibleRole::Button)
            .find_all()
            .iter()
            .filter_map(|b| b.accessible_label().map(|l| l.to_string()))
            .collect();
        println!("buttons: {buttons:?}");
        for label in [
            "#lobby, 214",
            "#family, 2 new",
            "lina, 1 new",
            "Join or create a room",
            "Members (6)",
            "Room settings",
            "About Akiba",
            "Message mode: ephemeral, 12 hours",
        ] {
            assert!(buttons.iter().any(|b| b == label), "missing button {label}");
        }
        let mode = ElementHandle::find_by_accessible_label(ui, "Message mode: ephemeral, 12 hours")
            .next()
            .unwrap();
        assert_eq!(
            mode.accessible_live_region(),
            Some(i_slint_backend_testing::AccessibleLiveness::Polite)
        );
        assert!(
            mode.accessible_description()
                .is_some_and(|d| d.contains("Space"))
        );
        let toggle = ElementHandle::find_by_accessible_label(ui, "Members (6)")
            .next()
            .unwrap();
        assert_eq!(toggle.accessible_expandable(), Some(true));
        assert_eq!(toggle.accessible_expanded(), Some(false));
        mode.invoke_accessible_default_action();
        assert!(ui.get_perm_mode());

        let list = ui
            .root_element()
            .query_descendants()
            .match_accessible_role(AccessibleRole::List)
            .find_first()
            .unwrap();
        assert_eq!(
            list.accessible_label().as_deref(),
            Some("Messages in #akiba-dev")
        );
        let rows = ui
            .root_element()
            .query_descendants()
            .match_accessible_role(AccessibleRole::ListItem)
            .find_all();
        let labels: Vec<String> = rows
            .iter()
            .take(4)
            .filter_map(|r| r.accessible_label().map(|l| l.to_string()))
            .collect();
        println!("first rows: {labels:#?}");
        assert!(labels.iter().any(|l| l == "kenji, 13:58, ephemeral, 11h50 left: pushed the onion spike results, p95 is around 3.1 s"));
        assert!(labels.iter().any(|l| l
            == "lina, 14:01, permanent: Decision: we keep arti, bridges only through lyrebird"));
        assert!(
            rows.len() < 100,
            "rows are created on demand, {} exist",
            rows.len()
        );
        assert_eq!(rows[0].accessible_item_count(), Some(200));
    }

    #[test]
    fn step8_about_window_shows_aboutslint_without_opening_the_browser() {
        let opened = init();
        // Control: a bare AboutSlint opens https://slint.dev when clicked.
        let bare = BareAbout::new().unwrap();
        bare.show().unwrap();
        let logo = ElementHandle::find_by_accessible_label(&bare, "#MadeWithSlint")
            .next()
            .unwrap();
        logo.mock_single_click(PointerEventButton::Left);
        println!("bare AboutSlint opened {:?}", opened.borrow());
        assert!(
            opened
                .borrow()
                .as_deref()
                .is_some_and(|u| u.starts_with("https://slint.dev"))
        );
        *opened.borrow_mut() = None;

        let app = sized_app(1000.0, 2);
        app.ui.invoke_about_requested();
        assert!(app.about.window().is_visible());
        let logo = ElementHandle::find_by_accessible_label(&app.about, "#MadeWithSlint")
            .next()
            .expect("AboutSlint shown");
        logo.mock_single_click(PointerEventButton::Left);
        assert_eq!(
            *opened.borrow(),
            None,
            "the About window must not open the browser"
        );

        // Screen reader path (UI Automation Invoke): the default accessible
        // action of every element, in the bare AboutSlint and in the About
        // window, except the Close button.
        let mut invoked = Vec::new();
        for element in bare.root_element().query_descendants().find_all() {
            element.invoke_accessible_default_action();
            invoked.push(element.accessible_label().map(|l| l.to_string()));
        }
        for element in app.about.root_element().query_descendants().find_all() {
            if element.accessible_label().as_deref() == Some("Close About") {
                continue;
            }
            element.invoke_accessible_default_action();
            invoked.push(element.accessible_label().map(|l| l.to_string()));
        }
        println!(
            "accessible default action on {} elements: opened {:?}",
            invoked.len(),
            opened.borrow()
        );
        assert!(
            invoked
                .iter()
                .any(|l| l.as_deref() == Some("#MadeWithSlint"))
        );
        assert_eq!(
            *opened.borrow(),
            None,
            "an accessible action opened the browser"
        );

        // Keyboard path: Tab around the About window, Return and Space on
        // each stop; only Close may react (it hides the window).
        app.about.show().unwrap();
        for _ in 0..4 {
            key_press(app.about.window(), Key::Tab);
            key_press(app.about.window(), Key::Return);
            key_press(app.about.window(), " ");
            app.about.show().unwrap();
        }
        // Bare AboutSlint: nothing in it takes the keyboard focus.
        for _ in 0..4 {
            key_press(bare.window(), Key::Tab);
            key_press(bare.window(), Key::Return);
            key_press(bare.window(), " ");
        }
        println!("keyboard on About windows: opened {:?}", opened.borrow());
        assert_eq!(*opened.borrow(), None, "a key opened the browser");
    }
}
