//! Integration tests for hook execution.
//!
//! A hook script that fails reports the failure itself, so guisu must not
//! add a diagnostic on top of it. The command still fails, through the
//! exit code.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![expect(
    clippy::indexing_slicing,
    reason = "tests index known JSON fixture keys"
)]

use assert_cmd::Command;
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use tempfile::TempDir;

#[cfg(unix)]
use std::path::Path;

/// Write the minimal configuration the CLI expects in the source directory.
#[cfg(unix)]
fn write_config(source: &Path) {
    fs::write(
        source.join(".guisu.toml"),
        "[age]\nidentity = \"~/.config/guisu/key.txt\"\n",
    )
    .unwrap();
}

/// Create a source directory with a single pre hook whose script fails.
#[cfg(unix)]
fn setup_failing_hook(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = root.join("source");
    let dest = root.join("dest");
    let hooks_dir = source.join(".guisu/hooks/pre");

    fs::create_dir_all(hooks_dir.join("scripts")).unwrap();
    fs::create_dir_all(source.join("home")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    write_config(&source);
    fs::write(
        hooks_dir.join("scripts/fail.sh"),
        "#!/bin/sh\necho 'the script says it failed'\nexit 1\n",
    )
    .unwrap();
    fs::write(
        hooks_dir.join("10-fail.toml"),
        r#"
name = "fail"
script = "scripts/fail.sh"
order = 10
"#,
    )
    .unwrap();

    (source, dest)
}

/// A failing hook script fails the command, quietly: the script's own
/// output is the only diagnostic, and the exit code is non-zero.
#[cfg(unix)]
#[test]
#[serial]
fn failing_hook_script_fails_without_a_framework_diagnostic() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup_failing_hook(temp.path());

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "hooks",
            "run",
            "--yes",
        ])
        .output()
        .expect("run hooks");

    assert_eq!(
        output.status.code(),
        Some(1),
        "a failed hook must fail the command"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.is_empty(),
        "guisu must not add a diagnostic of its own; stderr: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("the script says it failed"),
        "the script's own output must survive; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("All hooks completed!"),
        "a failed hook must not be reported as a success; stdout: {stdout}"
    );
}

/// `diff` only displays current hooks, not removed hooks from the last snapshot.
#[cfg(unix)]
#[test]
#[serial]
fn diff_omits_removed_hook_from_last_snapshot() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let hooks_dir = source.join(".guisu/hooks/pre");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::create_dir_all(&dest).unwrap();
    write_config(&source);
    fs::write(
        hooks_dir.join("10-fail.toml"),
        "name = \"fail\"\ncmd = \"true\"\n",
    )
    .unwrap();

    let run_hooks = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "hooks",
            "run",
            "--yes",
        ])
        .output()
        .expect("run hooks");
    assert!(
        run_hooks.status.success(),
        "initial hook run should save a snapshot: {}",
        String::from_utf8_lossy(&run_hooks.stderr)
    );

    fs::remove_file(hooks_dir.join("10-fail.toml")).unwrap();

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "diff",
        ])
        .output()
        .expect("run diff");
    assert!(output.status.success(), "diff should succeed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("pre hook: fail"),
        "removed hooks must not be shown; stdout: {stdout}"
    );
}

/// A successful run reports success and exits zero.
#[cfg(unix)]
#[test]
#[serial]
fn successful_hook_exits_zero() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let hooks_dir = source.join(".guisu/hooks/pre");

    fs::create_dir_all(&hooks_dir).unwrap();
    fs::create_dir_all(&dest).unwrap();
    write_config(&source);
    fs::write(
        hooks_dir.join("10-ok.toml"),
        r#"
name = "ok"
cmd = "true"
order = 10
"#,
    )
    .unwrap();

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "hooks",
            "run",
            "--yes",
        ])
        .output()
        .expect("run hooks");

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("All hooks completed!"),
        "a successful run should report success; stdout: {stdout}"
    );
}

/// `guisu apply` still applies the files when a hook fails, but the run
/// fails through the exit code and adds no diagnostic of its own.
#[cfg(unix)]
#[test]
#[serial]
fn apply_with_failing_hook_applies_files_and_exits_non_zero() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup_failing_hook(temp.path());
    fs::write(source.join("home/hello.txt"), "hello\n").unwrap();

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "apply",
        ])
        .output()
        .expect("run apply");

    assert_eq!(
        output.status.code(),
        Some(1),
        "a failed hook must fail apply"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.is_empty(),
        "guisu must not add a diagnostic of its own; stderr: {stderr}"
    );

    assert_eq!(
        fs::read_to_string(dest.join("hello.txt")).unwrap(),
        "hello\n",
        "the files must still be applied"
    );
}

/// `hooks plan` reports what would run without executing hook commands.
#[test]
#[serial]
fn hooks_plan_reports_and_does_not_execute() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let hooks_dir = source.join(".guisu/hooks/pre");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    fs::write(
        hooks_dir.join("10-plan.toml"),
        r#"
name = "plan-hook"
cmd = "touch plan-marker"
order = 10
"#,
    )
    .unwrap();

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("HOME", temp.path().join("home"))
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "hooks",
            "plan",
        ])
        .output()
        .expect("run hooks plan");
    assert!(
        output.status.success(),
        "hooks plan should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("plan-hook"),
        "plan should name the hook: {stdout}"
    );
    assert!(
        stdout.contains("would run"),
        "plan should report the planned status: {stdout}"
    );
    assert!(
        !source.join("plan-marker").exists(),
        "hooks plan must not execute the hook"
    );
}

/// `hooks plan --format json` emits the structured plan.
#[test]
#[serial]
fn hooks_plan_json_shape() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let hooks_dir = source.join(".guisu/hooks/pre");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    fs::write(
        hooks_dir.join("10-json.toml"),
        r#"
name = "json-hook"
cmd = "true"
order = 10
mode = "once"
"#,
    )
    .unwrap();

    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("HOME", temp.path().join("home"))
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "hooks",
            "plan",
            "--format",
            "json",
        ])
        .output()
        .expect("run hooks plan json");
    assert!(
        output.status.success(),
        "hooks plan json should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value =
        serde_json::from_str(&stdout).expect("hooks plan json should be valid JSON");
    let hooks = value["hooks"].as_array().expect("hooks array");
    let first = hooks.first().expect("one hook");
    assert_eq!(first["stage"], "pre");
    assert_eq!(first["name"], "json-hook");
    assert_eq!(first["order"], 10);
    assert_eq!(first["mode"], "once");
    assert_eq!(first["would_run"], true);
    assert_eq!(first["reason"], "would run");
}
