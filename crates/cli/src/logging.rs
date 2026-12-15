//! Logging configuration for guisu CLI
//!
//! Provides beautiful terminal output and optional file logging using tracing.

use anyhow::{Context, Result};
use std::path::Path;
use tracing_subscriber::{EnvFilter, Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

/// Open a log file for appending with owner-only permissions on Unix
fn open_log_file(log_path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Creation mode; existing files are tightened below.
        options.mode(0o600);
    }

    let file = options
        .open(log_path)
        .with_context(|| format!("Failed to open log file: {}", log_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(log_path, std::fs::Permissions::from_mode(0o600)).with_context(
            || format!("Failed to set log file permissions: {}", log_path.display()),
        )?;
    }

    Ok(file)
}

/// Initialize the logging system
///
/// # Arguments
/// * `verbose` - Enable debug/trace level logging
/// * `log_file` - Optional path to write logs to a file
///
/// # Errors
///
/// Returns an error if:
/// - The log file cannot be created or opened for writing
/// - The tracing subscriber fails to initialize
///
/// # Panics
///
/// Panics if:
/// - The default environment filter cannot be created (hardcoded filter string is invalid)
/// - The hardcoded "debug" filter string is invalid for file logging
///
/// These panics should never happen as the filter strings are validated at compile time.
#[expect(
    clippy::expect_used,
    reason = "the filter strings are compile-time constants"
)]
pub fn init(verbose: bool, log_file: Option<&Path>) -> Result<()> {
    // Determine log level based on verbose flag
    let level = if verbose { "debug" } else { "info" };

    // Create environment filter
    // Allows overriding with RUST_LOG env var
    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| {
            EnvFilter::try_new(format!(
                "guisu={level},engine={level},crypto={level},template={level}"
            ))
        })
        .expect("failed to create default env filter");

    // Build different subscribers based on verbose mode and log file
    match (verbose, log_file) {
        (true, Some(log_path)) => {
            // Verbose mode with file logging
            let stdout_layer = fmt::layer()
                .with_target(false)
                .with_thread_ids(false)
                .with_thread_names(false)
                .with_file(false)
                .with_line_number(false)
                .compact()
                .with_ansi(true)
                .with_filter(env_filter);

            let file = open_log_file(log_path)?;

            let file_layer = fmt::layer()
                .with_writer(file)
                .with_ansi(false)
                .with_target(true)
                .with_thread_ids(true)
                .with_file(true)
                .with_line_number(true)
                .pretty()
                .with_filter(EnvFilter::try_new("debug").expect("'debug' is a valid filter"));

            tracing_subscriber::registry()
                .with(stdout_layer)
                .with(file_layer)
                .init();
        }
        (true, None) => {
            // Verbose mode without file logging
            let stdout_layer = fmt::layer()
                .with_target(false)
                .with_thread_ids(false)
                .with_thread_names(false)
                .with_file(false)
                .with_line_number(false)
                .compact()
                .with_ansi(true)
                .with_filter(env_filter);

            tracing_subscriber::registry().with(stdout_layer).init();
        }
        (false, Some(log_path)) => {
            // Normal mode with file logging
            let stdout_layer = fmt::layer()
                .with_target(false)
                .with_thread_ids(false)
                .with_thread_names(false)
                .with_file(false)
                .with_line_number(false)
                .without_time() // No timestamps in normal mode
                .compact()
                .with_ansi(true)
                .with_filter(env_filter);

            let file = open_log_file(log_path)?;

            let file_layer = fmt::layer()
                .with_writer(file)
                .with_ansi(false)
                .with_target(true)
                .with_thread_ids(true)
                .with_file(true)
                .with_line_number(true)
                .pretty()
                .with_filter(EnvFilter::try_new("debug").expect("'debug' is a valid filter"));

            tracing_subscriber::registry()
                .with(stdout_layer)
                .with(file_layer)
                .init();
        }
        (false, None) => {
            // Normal mode without file logging
            let stdout_layer = fmt::layer()
                .with_target(false)
                .with_thread_ids(false)
                .with_thread_names(false)
                .with_file(false)
                .with_line_number(false)
                .without_time() // No timestamps in normal mode
                .compact()
                .with_ansi(true)
                .with_filter(env_filter);

            tracing_subscriber::registry().with(stdout_layer).init();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    #[cfg(unix)]
    #[test]
    fn test_open_log_file_sets_owner_only_permissions() {
        use super::open_log_file;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("guisu.log");

        let mut file = open_log_file(&path).unwrap();
        writeln!(file, "hello").unwrap();
        drop(file);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Existing files with wider permissions are tightened too.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(open_log_file(&path).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
