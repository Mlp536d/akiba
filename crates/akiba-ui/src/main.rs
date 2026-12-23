//! The `akiba` application.

use akiba_ui::Windows;
use slint::ComponentHandle;

fn main() -> Result<(), slint::PlatformError> {
    let windows = Windows::new()?;
    windows.app.run()
}
