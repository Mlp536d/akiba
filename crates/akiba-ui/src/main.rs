//! The `akiba` application.
// No console window behind the application on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::error::Error;
use std::rc::Rc;
use std::time::Duration;

use akiba_messages::clock::SystemClock;
use akiba_ui::Windows;
use akiba_ui::bridge::Update;
use akiba_ui::flow::{self, Arti};
use akiba_ui::profile_dir::profile_dir;
use slint::ComponentHandle;
use tokio::sync::mpsc;

/// Longer than what the application gives itself to close the profile.
const CLOSING: Duration = Duration::from_secs(10);
/// Shown at once: the history of a profile comes as thousands of them.
const MAX_UPDATES: usize = 512;

fn main() -> Result<(), Box<dyn Error>> {
    // Reads arti's logs; nothing is written.
    let problems = akiba_tor::problems::install();
    let (ask, asked) = mpsc::unbounded_channel();
    let ask = move |request| {
        // Closed when the application stopped, which it has shown.
        let _ = ask.send(request);
    };
    let windows = Rc::new(Windows::new(ask, SystemClock::new(), problems)?);
    let dir = match profile_dir(std::env::args_os().skip(1), |name| std::env::var_os(name)) {
        Ok(dir) => dir,
        Err(e) => {
            windows.app.set_notice(e.text().into());
            return Ok(windows.app.run()?);
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (tell, mut told) = mpsc::unbounded_channel::<Update>();
    let show = move |update| {
        // Fails once the window is closed: nobody is there to see.
        let _ = tell.send(update);
    };
    // Weak: the windows must be gone at the end, for the flow to know.
    let shown = Rc::downgrade(&windows);
    slint::spawn_local(async move {
        let mut updates = Vec::new();
        while told.recv_many(&mut updates, MAX_UPDATES).await > 0 {
            let Some(windows) = shown.upgrade() else {
                return;
            };
            windows.show_all(updates.drain(..));
        }
    })?;
    let flow = runtime.spawn(flow::run(dir, Arti, asked, show));
    windows.app.run()?;
    // Without the windows nobody can ask anything: the flow closes the profile.
    drop(windows);
    let _ = runtime.block_on(async { tokio::time::timeout(CLOSING, flow).await });
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}
