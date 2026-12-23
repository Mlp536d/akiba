//! The `akiba` application.
// No console window behind the application on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::error::Error;
use std::time::Duration;

use akiba_ui::Windows;
use akiba_ui::bridge::{self, Update};
use akiba_ui::flow::{self, Arti};
use akiba_ui::profile_dir::profile_dir;
use slint::ComponentHandle;
use tokio::sync::mpsc;

/// Longer than what the application gives itself to close the profile.
const CLOSING: Duration = Duration::from_secs(10);

fn main() -> Result<(), Box<dyn Error>> {
    // Reads arti's logs; nothing is written.
    let _problems = akiba_tor::problems::install();
    let (ask, asked) = mpsc::unbounded_channel();
    let windows = Windows::new(move |request| {
        // Closed when the application stopped, which it has shown.
        let _ = ask.send(request);
    })?;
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
    let app = windows.app.as_weak();
    let show = move |update: Update| {
        // Fails once the window is closed: nobody is there to see.
        let _ = app.upgrade_in_event_loop(move |app| bridge::show(&update, &app));
    };
    let flow = runtime.spawn(flow::run(dir, Arti, asked, show));
    windows.app.run()?;
    // Without the windows nobody can ask anything: the flow closes the profile.
    drop(windows);
    let _ = runtime.block_on(async { tokio::time::timeout(CLOSING, flow).await });
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}
