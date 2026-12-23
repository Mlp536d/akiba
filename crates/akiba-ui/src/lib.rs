//! Akiba's interface: everything written by hand, under `forbid(unsafe_code)`.
//!
//! The windows are described in `akiba-ui-generated`, the only crate that relaxes that
//! lint, for the code Slint generates (ADR 0013).

pub use akiba_ui_generated::{AboutWindow, AppWindow};
use slint::{ComponentHandle, PlatformError};

/// The application's windows, wired to each other. They start hidden.
pub struct Windows {
    pub app: AppWindow,
    pub about: AboutWindow,
}

impl Windows {
    /// Creates the windows. Call it on the thread that runs the event loop.
    pub fn new() -> Result<Self, PlatformError> {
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

        Ok(Self { app, about })
    }
}
