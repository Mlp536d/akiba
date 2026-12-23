//! Failures arti only writes in its logs, read there: a descriptor too large to
//! publish, and descriptors refused by the onion directories.
//!
//! The texts are those of arti 0.49: check them at each upgrade.

use std::error::Error;
use std::fmt::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

/// How arti's report of a failed publication starts. The text of a directory
/// never comes in this one.
const UPLOAD_FAILED: &str = "descriptor upload failed for HS service";
const TOO_LARGE: &str = "HsDesc was too large";
const REJECTED: &str = "Invalid HS descriptor. Rejected.";

#[derive(Default)]
struct Found {
    too_large: AtomicBool,
    rejects: AtomicU32,
}

/// What was seen in arti's logs since the start. Clones share it.
#[derive(Clone, Default)]
pub struct TorProblems(Arc<Found>);

impl TorProblems {
    /// Too many authorized keys: the service cannot be reached.
    pub fn descriptor_too_large(&self) -> bool {
        self.0.too_large.load(Ordering::Relaxed)
    }

    /// Refusals reported by arti, which groups repeated ones: a sign, not a count
    /// of the uploads refused.
    pub fn hsdir_rejects(&self) -> u32 {
        self.0.rejects.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for TorProblems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TorProblems")
            .field("descriptor_too_large", &self.descriptor_too_large())
            .field("hsdir_rejects", &self.hsdir_rejects())
            .finish()
    }
}

struct Watch(TorProblems);

/// To add to the application's `tracing` subscriber. It keeps no text.
pub fn layer<S: Subscriber>() -> (impl Layer<S>, TorProblems) {
    let problems = TorProblems::default();
    (Watch(problems.clone()), problems)
}

/// Installs [`layer`] alone, for the whole application: arti's logs are read here and
/// written nowhere. `None` if a subscriber is already there.
pub fn install() -> Option<TorProblems> {
    let (layer, problems) = layer();
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::set_global_default(subscriber).ok()?;
    Some(problems)
}

impl<S: Subscriber> Layer<S> for Watch {
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::WARN)
    }

    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if *event.metadata().level() > Level::WARN {
            return;
        }
        let mut text = Text::default();
        event.record(&mut text);
        let found = &self.0.0;
        if text.message.starts_with(UPLOAD_FAILED) && text.errors.contains(TOO_LARGE) {
            found.too_large.store(true, Ordering::Relaxed);
        }
        if text.message.contains(REJECTED) || text.errors.contains(REJECTED) {
            found.rejects.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
struct Text {
    message: String,
    /// The errors attached to the event, with their causes.
    errors: String,
}

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }

    fn record_error(&mut self, _: &Field, value: &(dyn Error + 'static)) {
        let mut next = Some(value);
        while let Some(error) = next {
            let _ = writeln!(self.errors, "{error}");
            next = error.source();
        }
    }
}
