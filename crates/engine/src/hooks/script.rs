//! Script execution with shebang parsing and interpreter inference
//!
//! Handles running scripts via their shebang interpreter, parsing shebang lines,
//! and inferring interpreters from file extensions when no shebang is present.

use guisu_core::{Error, Result};
use indexmap::IndexMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Whether a hook script path points at a template (`.j2` suffix,
/// case-insensitive).
///
/// Single source of truth for the question previously asked with three
/// different idioms across `loader`, `executor`, `diff`, and `status`.
#[must_use]
pub fn is_template_script(script: &str) -> bool {
    script.to_lowercase().ends_with(".j2")
}

/// Display name for a hook script: the trailing `.j2` suffix is hidden,
/// matching how dotfile targets strip their template extension.
#[must_use]
pub fn display_script_name(script: &str) -> &str {
    script.strip_suffix(".j2").unwrap_or(script)
}

/// Render a hook script body, expanding `.j2` paths through `render`.
///
/// Template failures degrade to the raw content (with a warning) so diff
/// and status still show something instead of erroring out the whole run.
/// The caller owns the template engine; this layer just dispatches on the
/// extension. This is the single implementation that `diff`, `status`, and
/// `hooks show` previously each carried their own copy of.
#[must_use]
pub fn render_script_body(
    script: &str,
    raw: &str,
    render: &dyn Fn(&str) -> Result<String>,
) -> String {
    if is_template_script(script) {
        return match render(raw) {
            Ok(rendered) => rendered,
            Err(e) => {
                tracing::warn!("Failed to render hook template: {e}");
                raw.to_owned()
            }
        };
    }
    raw.to_owned()
}

/// Run a hook process with stdout and stderr connected directly to the parent.
pub(crate) fn execute_hook_process(
    command: &duct::Expression,
    timeout: u64,
    display_name: &str,
) -> Result<()> {
    let process = command.unchecked().start().map_err(|error| {
        Error::hook_execution(format!("Failed to start {display_name}")).with_source(error)
    })?;
    let started_at = Instant::now();
    let timeout_duration = Duration::from_secs(timeout);
    let mut timed_out = false;

    loop {
        match process.try_wait() {
            Ok(Some(_)) if timed_out => {
                return Err(Error::hook_execution(format!(
                    "{display_name} timed out after {timeout} seconds"
                )));
            }
            Ok(Some(output)) => return finish_hook_process(display_name, output.status),
            Ok(None) => {}
            Err(error) => {
                return Err(Error::hook_execution(format!(
                    "Failed while waiting for {display_name}: {error}"
                )));
            }
        }

        if timeout > 0 && !timed_out && started_at.elapsed() >= timeout_duration {
            timed_out = true;
        }
        if timed_out && let Err(error) = process.kill() {
            tracing::debug!(%error, "Failed to stop timed-out hook process");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn finish_hook_process(display_name: &str, status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        return Ok(());
    }

    // The script already printed whatever went wrong on its own stderr, so
    // this failure is reported through the exit code only.
    Err(Error::HookScriptFailed(format!(
        "{display_name} exited with {status}"
    )))
}

/// Execute a script using its shebang interpreter
///
/// Reads the script's shebang line to determine the interpreter,
/// then executes the script with that interpreter.
#[tracing::instrument(skip(env, script_path), fields(script_path = %display_path.display(), working_dir = %working_dir.display(), timeout))]
pub(crate) fn execute_script(
    script_path: &Path,
    display_path: &Path,
    working_dir: &Path,
    env: &IndexMap<String, String>,
    timeout: u64,
) -> Result<()> {
    if !script_path.exists() {
        return Err(Error::hook_execution(format!(
            "Script not found: {}",
            script_path.display()
        )));
    }

    tracing::debug!("Executing script: {}", display_path.display());
    tracing::debug!("Working directory: {}", working_dir.display());
    if timeout > 0 {
        tracing::debug!("Timeout: {} seconds", timeout);
    }

    // Parse shebang to get interpreter
    let (interpreter, args) = parse_shebang_for_display(script_path, display_path)?;

    // Build command: interpreter + args + script_path
    let mut cmd_args = args;
    cmd_args.push(script_path.to_string_lossy().to_string());

    tracing::debug!("Using interpreter: {} {:?}", interpreter, cmd_args);

    // Build command - inherits parent env by default
    let mut cmd_builder = duct::cmd(&interpreter, &cmd_args).dir(working_dir);

    // Add custom environment variables (guisu-specific + hook-specific)
    for (key, value) in env {
        cmd_builder = cmd_builder.env(key, value);
    }

    execute_hook_process(
        &cmd_builder,
        timeout,
        &format!("Script '{}'", display_path.display()),
    )
}

/// Execute processed script content via a temporary file
///
/// Creates a temporary file with the given content, sets executable permissions,
/// and executes it using its shebang interpreter.
pub(crate) fn execute_processed_script(
    content: &str,
    display_path: &Path,
    working_dir: &Path,
    env: &IndexMap<String, String>,
    timeout: u64,
) -> Result<()> {
    use tempfile::NamedTempFile;

    // Create temporary file
    let mut temp_file = NamedTempFile::new()
        .map_err(|e| Error::hook_execution("Failed to create temp file").with_source(e))?;

    // Write content
    temp_file
        .write_all(content.as_bytes())
        .map_err(|e| Error::hook_execution("Failed to write temp file").with_source(e))?;

    // Set executable permissions (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        temp_file
            .as_file()
            .set_permissions(perms)
            .map_err(|e| Error::hook_execution("Failed to set permissions").with_source(e))?;
    }

    // Drop the write handle before exec: a file that is still open for
    // writing cannot be executed (ETXTBSY). `into_temp_path` closes the fd
    // while keeping automatic cleanup via `TempPath`.
    let temp_path = temp_file.into_temp_path();
    tracing::debug!("Executing processed script: {}", display_path.display());
    tracing::debug!("Working directory: {}", working_dir.display());

    // Execute script using shebang (same as regular scripts)
    let result = execute_script(temp_path.as_ref(), display_path, working_dir, env, timeout);
    temp_path
        .close()
        .map_err(|e| Error::hook_execution("Failed to clean up temp script").with_source(e))?;
    result
}

/// Parse shebang line from a script file
///
/// Returns (interpreter, args)
///
/// # Examples
///
/// - `#!/bin/bash` -> ("bash", [])
/// - `#!/usr/bin/env python3` -> ("python3", [])
/// - `#!/bin/bash -e` -> ("bash", [`"-e"`])
#[cfg(test)]
pub(crate) fn parse_shebang(script_path: &Path) -> Result<(String, Vec<String>)> {
    parse_shebang_for_display(script_path, script_path)
}

fn parse_shebang_for_display(
    script_path: &Path,
    display_path: &Path,
) -> Result<(String, Vec<String>)> {
    use std::io::{BufRead, BufReader};

    let file = fs::File::open(script_path).map_err(|e| {
        Error::hook_execution(format!(
            "Failed to open script {}: {}",
            display_path.display(),
            e
        ))
    })?;

    let mut reader = BufReader::new(file);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).map_err(|e| {
        Error::hook_execution(format!(
            "Failed to read script {}: {}",
            display_path.display(),
            e
        ))
    })?;

    if !first_line.starts_with("#!") {
        return infer_interpreter(display_path);
    }

    let shebang = first_line[2..].trim();
    if shebang.starts_with("/usr/bin/env") || shebang.starts_with("/bin/env") {
        let parts: Vec<&str> = shebang.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(Error::hook_execution(format!(
                "Invalid env shebang: {first_line}"
            )));
        }

        let interpreter = parts[1].to_owned();
        let args = parts[2..].iter().map(|s| (*s).to_owned()).collect();
        return Ok((interpreter, args));
    }

    let parts: Vec<&str> = shebang.split_whitespace().collect();
    if parts.is_empty() {
        return Err(Error::hook_execution(format!(
            "Empty shebang: {first_line}"
        )));
    }

    let interpreter_path = PathBuf::from(parts[0]);
    let interpreter = interpreter_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::hook_execution(format!("Invalid interpreter path: {}", parts[0])))?
        .to_owned();

    let args = parts[1..].iter().map(|s| (*s).to_owned()).collect();
    Ok((interpreter, args))
}

/// Infer interpreter from script extension when no shebang is present
pub(crate) fn infer_interpreter(script_path: &Path) -> Result<(String, Vec<String>)> {
    let extension = script_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    let interpreter = match extension {
        "sh" => "sh",
        "bash" => "bash",
        "zsh" => "zsh",
        "py" => "python3",
        "rb" => "ruby",
        "pl" => "perl",
        "js" => "node",
        "" => {
            // No extension, check if executable
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let metadata = fs::metadata(script_path)?;
                if metadata.permissions().mode() & 0o111 != 0 {
                    // Executable, try to execute directly
                    return Ok((script_path.to_string_lossy().to_string(), vec![]));
                }
            }

            // Default to sh
            "sh"
        }
        _ => {
            return Err(Error::hook_execution(format!(
                "Cannot infer interpreter for script: {} (extension: {})",
                script_path.display(),
                extension
            )));
        }
    };

    Ok((interpreter.to_owned(), vec![]))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn is_template_script_recognizes_j2_case_insensitively() {
        assert!(is_template_script("scripts/setup.sh.j2"));
        assert!(is_template_script("scripts/SETUP.J2"));
        assert!(!is_template_script("scripts/setup.sh"));
        assert!(!is_template_script("scripts/j2"));
    }

    #[test]
    fn display_script_name_strips_exact_j2_suffix() {
        assert_eq!(
            display_script_name("scripts/setup.sh.j2"),
            "scripts/setup.sh"
        );
        assert_eq!(display_script_name("scripts/setup.sh"), "scripts/setup.sh");
        // Uppercase suffix is rendered but not stripped (matches historical
        // `strip_suffix(".j2")` behavior across diff/status/show).
        assert_eq!(display_script_name("scripts/setup.J2"), "scripts/setup.J2");
    }

    #[test]
    fn render_script_body_dispatches_and_falls_back() {
        let ok_render = |_: &str| -> Result<String> { Ok("rendered".to_owned()) };
        let fail_render = |_: &str| -> Result<String> { Err(Error::message("boom".to_owned())) };

        assert_eq!(
            render_script_body("a.sh.j2", "{{ x }}", &ok_render),
            "rendered"
        );
        // Failed template render degrades to raw content.
        assert_eq!(render_script_body("a.sh.j2", "{{ x", &fail_render), "{{ x");
        // Plain scripts never touch the renderer.
        assert_eq!(render_script_body("a.sh", "plain", &fail_render), "plain");
    }
    use std::fs;
    use tempfile::TempDir;

    // ======================================================================
    // Shebang Parsing Tests
    // ======================================================================

    #[test]
    fn test_parse_shebang_bash() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "#!/bin/bash\necho hello").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_parse_shebang_bash_with_args() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "#!/bin/bash -e\necho hello").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args, vec!["-e"]);
    }

    #[test]
    fn test_parse_shebang_env_python() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.py");
        fs::write(&script_path, "#!/usr/bin/env python3\nprint('hello')").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "python3");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_parse_shebang_env_with_args() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "#!/usr/bin/env bash -x\necho hello").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args, vec!["-x"]);
    }

    #[test]
    fn test_parse_shebang_bin_env() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "#!/bin/env bash\necho hello").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_parse_shebang_with_spaces() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "#! /bin/bash\necho hello").unwrap();

        let (interpreter, args) = parse_shebang(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args.len(), 0);
    }

    // ======================================================================
    // Interpreter Inference Tests
    // ======================================================================

    #[test]
    fn test_infer_interpreter_sh() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.sh");
        fs::write(&script_path, "echo hello").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "sh");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_bash() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.bash");
        fs::write(&script_path, "echo hello").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "bash");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_python() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.py");
        fs::write(&script_path, "print('hello')").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "python3");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_ruby() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.rb");
        fs::write(&script_path, "puts 'hello'").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "ruby");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_perl() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.pl");
        fs::write(&script_path, "print 'hello'").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "perl");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_javascript() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.js");
        fs::write(&script_path, "console.log('hello')").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "node");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_zsh() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.zsh");
        fs::write(&script_path, "echo hello").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "zsh");
        assert_eq!(args.len(), 0);
    }

    #[test]
    fn test_infer_interpreter_unknown_extension() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test.unknown");
        fs::write(&script_path, "content").unwrap();

        let result = infer_interpreter(&script_path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Cannot infer"));
    }

    #[test]
    fn test_infer_interpreter_no_extension_defaults_to_sh() {
        let temp = TempDir::new().unwrap();
        let script_path = temp.path().join("test");
        fs::write(&script_path, "echo hello").unwrap();

        let (interpreter, args) = infer_interpreter(&script_path).unwrap();
        assert_eq!(interpreter, "sh");
        assert_eq!(args.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_execute_hook_process_kills_timed_out_process() {
        let command = duct::cmd("sh", ["-c", "exec sleep 5"]);
        let error = execute_hook_process(&command, 1, "hook command")
            .unwrap_err()
            .to_string();

        assert!(error.contains("hook command timed out after 1 seconds"));
    }

    #[cfg(unix)]
    #[test]
    fn test_execute_hook_process_keeps_monitoring_after_output_closes() {
        use std::time::{Duration, Instant};

        let command = duct::cmd("sh", ["-c", "exec 1>&- 2>&-; exec sleep 3"]);
        let started_at = Instant::now();
        let error = execute_hook_process(&command, 1, "hook command")
            .unwrap_err()
            .to_string();

        assert!(error.contains("hook command timed out after 1 seconds"));
        assert!(started_at.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn test_execute_hook_process_reports_exit_status() {
        let command = duct::cmd(
            "sh",
            [
                "-c",
                "printf 'package-manager original error\\n' >&2; exit 7",
            ],
        );
        let error = execute_hook_process(&command, 0, "hook command")
            .unwrap_err()
            .to_string();

        assert!(error.contains("hook command exited with exit status: 7"));
    }

    #[cfg(unix)]
    #[test]
    fn test_execute_processed_script_uses_display_path_on_failure() {
        let temp = TempDir::new().unwrap();
        let display_path = Path::new("hooks/install-packages.sh");
        let content = "#!/bin/sh\nexit 7\n";

        let error =
            execute_processed_script(content, display_path, temp.path(), &IndexMap::new(), 0)
                .unwrap_err()
                .to_string();

        assert!(error.contains("install-packages.sh"));
        assert!(error.contains("exit status: 7"));
        assert!(!error.contains(temp.path().to_str().unwrap()));
    }
}
