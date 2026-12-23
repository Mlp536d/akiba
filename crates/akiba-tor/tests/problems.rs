//! arti says some failures only in its logs. The events here copy the wording
//! of arti 0.49 (tor-hsservice, publish/reactor.rs): check them at each upgrade.

use std::fmt;

use akiba_tor::problems;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Debug)]
struct Failure(&'static str, Option<Box<Failure>>);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.1.as_deref().map(|e| e as _)
    }
}

const TOO_LARGE: &str =
    "HsDesc was too large to upload: try fewer authorized clients or introduction points";
const REJECTED: &str = "HTTP status code 400: Invalid HS descriptor. Rejected.";

fn error(e: &Failure) -> &(dyn std::error::Error + 'static) {
    e
}

#[test]
fn too_large_descriptor_event_is_surfaced() {
    let (layer, found) = problems::layer();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
        tracing::error!("descriptor upload failed for HS service s1: no route");
        assert!(!found.descriptor_too_large());
        let e = Failure(TOO_LARGE, None);
        tracing::error!(
            error = error(&e),
            "descriptor upload failed for HS service s1 and time period 1"
        );
    });
    assert!(found.descriptor_too_large());
    assert_eq!(found.hsdir_rejects(), 0);
}

#[test]
fn hsdir_rejects_are_counted() {
    let (layer, found) = problems::layer();
    let copy = found.clone();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
        // The refusal is the cause of the error reported.
        let e = Failure("upload failed", Some(Box::new(Failure(REJECTED, None))));
        for _ in 0..2 {
            tracing::warn!(error = error(&e), "failed to upload descriptor");
        }
        tracing::warn!("The peer says our upload was invalid: {REJECTED}");
        tracing::warn!("something else");
    });
    assert_eq!(copy.hsdir_rejects(), 3);
    assert!(!copy.descriptor_too_large());
}

/// An onion directory chooses the text of its refusal.
#[test]
fn a_directory_cannot_fake_a_too_large_descriptor() {
    let (layer, found) = problems::layer();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
        let e = Failure(TOO_LARGE, None);
        tracing::warn!(
            error = error(&e),
            "failed to upload descriptor for service s1"
        );
    });
    assert!(!found.descriptor_too_large());
}
