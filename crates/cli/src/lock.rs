//! Cross-process lock for commands that mutate the destination or source.
//!
//! Uses the standard library's advisory file lock (`flock` on Unix,
//! `LockFileEx` on Windows), so the lock is released automatically when the
//! process exits or the lock file handle is dropped. The lock file itself is
//! left in place between runs.

use anyhow::{Context, Result};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

/// An exclusive lock held for the lifetime of the value.
pub(crate) struct ProcessLock {
    _file: File,
}

impl ProcessLock {
    /// Acquire the lock for mutating commands.
    ///
    /// # Errors
    ///
    /// Returns an error when the state directory cannot be determined or
    /// created, the lock file cannot be opened, or another guisu process
    /// currently holds the lock.
    pub(crate) fn acquire() -> Result<Self> {
        let state_dir = guisu_config::dirs::state_dir()
            .context("Could not determine state directory for the process lock")?;
        std::fs::create_dir_all(&state_dir).with_context(|| {
            format!(
                "Failed to create state directory for process lock: {}",
                state_dir.display()
            )
        })?;
        Self::acquire_at(&state_dir.join("guisu.lock"))
    }

    fn acquire_at(lock_path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| {
                format!("Failed to open process lock file: {}", lock_path.display())
            })?;

        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => anyhow::bail!(
                "Another guisu process is already running (lock held: {}). \
                 Wait for it to finish before retrying.",
                lock_path.display()
            ),
            Err(TryLockError::Error(error)) => Err(error).with_context(|| {
                format!("Failed to acquire process lock: {}", lock_path.display())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn second_acquire_is_rejected_until_first_is_dropped() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("guisu.lock");

        let first = ProcessLock::acquire_at(&path).unwrap();
        let err = ProcessLock::acquire_at(&path)
            .err()
            .expect("second lock must fail");
        assert!(
            err.to_string()
                .contains("Another guisu process is already running"),
            "unexpected error: {err}"
        );

        drop(first);
        ProcessLock::acquire_at(&path).expect("lock should be reusable after drop");
    }
}
