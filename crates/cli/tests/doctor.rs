//! Integration tests for `guisu doctor`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use serial_test::serial;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

struct Fixture {
    config_temp: TempDir,
    source: PathBuf,
    dest: PathBuf,
    state: PathBuf,
    home: PathBuf,
}

fn setup(root: &Path) -> Fixture {
    let source = root.join("source");
    let dest = root.join("dest");
    let state = root.join("state");
    let home = root.join("home");
    fs::create_dir_all(source.join("home")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    git2::Repository::init(&source).unwrap();
    Fixture {
        config_temp: TempDir::new_in(root).unwrap(),
        source,
        dest,
        state,
        home,
    }
}

fn run_doctor(fixture: &Fixture, args: &[&str]) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", &fixture.state)
        .env("XDG_CONFIG_HOME", fixture.config_temp.path().join("config"))
        .env("XDG_DATA_HOME", fixture.config_temp.path().join("data"))
        .env("HOME", &fixture.home)
        .args([
            "--source",
            fixture.source.to_str().unwrap(),
            "--dest",
            fixture.dest.to_str().unwrap(),
            "doctor",
        ])
        .args(args)
        .output()
        .expect("run doctor")
}

fn create_fixture(root: &Path, config: &str) -> Fixture {
    let fixture = Fixture {
        config_temp: TempDir::new_in(root).unwrap(),
        source: root.join("source"),
        dest: root.join("dest"),
        state: root.join("state"),
        home: root.join("home"),
    };
    fs::create_dir_all(fixture.source.join("home")).unwrap();
    fs::create_dir_all(&fixture.dest).unwrap();
    fs::create_dir_all(&fixture.home).unwrap();
    fs::write(fixture.source.join(".guisu.toml"), config).unwrap();
    git2::Repository::init(&fixture.source).unwrap();
    fixture
}

#[test]
#[serial]
fn doctor_passes_on_clean_setup() {
    let temp = TempDir::new().unwrap();
    let fixture = setup(temp.path());

    let output = run_doctor(&fixture, &[]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "doctor should succeed on a clean setup; stdout: {stdout}, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("[ok] source directory"), "stdout: {stdout}");
    assert!(stdout.contains("All checks passed"), "stdout: {stdout}");
    assert!(!stdout.contains("[fail]"), "stdout: {stdout}");
}

#[test]
#[serial]
fn doctor_json_is_structured_and_ok() {
    let temp = TempDir::new().unwrap();
    let fixture = setup(temp.path());

    let output = run_doctor(&fixture, &["--json"]);
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let checks = value
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .expect("checks array");
    let first = checks.first().expect("checks array should not be empty");
    assert!(first.get("status").is_some());
    assert!(checks.iter().all(|check| check.get("status").is_some()));
}

#[test]
#[serial]
fn doctor_reports_malformed_state_metadata() {
    let temp = TempDir::new().unwrap();
    let fixture = setup(temp.path());
    fs::create_dir_all(fixture.source.join(".guisu")).unwrap();
    fs::write(
        fixture.source.join(".guisu/state.toml"),
        "not valid toml {{{",
    )
    .unwrap();

    let output = run_doctor(&fixture, &[]);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[fail] state metadata"), "stdout: {stdout}");
}

#[test]
#[serial]
fn doctor_reports_malformed_ignores_file() {
    let temp = TempDir::new().unwrap();
    let fixture = setup(temp.path());
    fs::create_dir_all(fixture.source.join(".guisu")).unwrap();
    fs::write(
        fixture.source.join(".guisu/ignores.toml"),
        "global = [not valid",
    )
    .unwrap();

    let output = run_doctor(&fixture, &[]);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("[fail] ignore patterns"),
        "stdout: {stdout}"
    );
}

#[test]
#[serial]
fn doctor_reports_missing_configured_identity() {
    let temp = TempDir::new().unwrap();
    let fixture = create_fixture(
        temp.path(),
        "[general]\nroot_entry = \"home\"\n[age]\nidentity = \"~/missing-key.txt\"\n",
    );

    let output = run_doctor(&fixture, &[]);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[fail] age identities"), "stdout: {stdout}");
}
