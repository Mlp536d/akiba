use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::MlsError;

/// Runs an OpenMLS operation; a panic becomes [`MlsError::Internal`] instead of
/// stopping the app (the workspace keeps `panic = "unwind"`). After `Internal`
/// the group's in-memory state is not trusted: reload it from its last save.
pub fn guard<T>(f: impl FnOnce() -> Result<T, MlsError>) -> Result<T, MlsError> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(MlsError::Internal))
}
