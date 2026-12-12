//! Error types for CLI commands

/// Result type alias for command operations
pub type Result<T> = guisu_core::Result<T>;

/// A failure that is reported through the exit code only
///
/// Hook scripts report their own errors, so guisu does not add a second
/// diagnostic on top of them. The command still fails, the process still
/// exits non-zero, but nothing is printed.
#[derive(Debug, Clone, Copy)]
pub struct SilentFailure;

impl std::fmt::Display for SilentFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a hook failed")
    }
}

impl std::error::Error for SilentFailure {}
