//! When the server runs its work in tasks of its own.

use tokio::runtime::{Handle, RuntimeFlavor};

/// Whether work should run in tasks of its own: only on a multi-thread runtime, where a task
/// can run on another core. DataFusion's `spawn_buffered` follows the same rule.
pub(crate) fn spawn_tasks() -> bool {
    Handle::try_current().is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
}
