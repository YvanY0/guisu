//! Integration tests for the process lock protecting mutating commands.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use assert_cmd::Command;
use serial_test::serial;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

struct Fixture {
    source: PathBuf,
    dest: PathBuf,
    state: PathBuf,
}

fn setup(root: &Path) -> Fixture {
    let source = root.join("source");
    let dest = root.join("dest");
    let state = root.join("state");
    fs::create_dir_all(source.join("home")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    fs::write(source.join("home/file.txt"), "content\n").unwrap();
    Fixture {
        source,
        dest,
        state,
    }
}

fn run_apply(fixture: &Fixture) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", &fixture.state)
        .env("HOME", fixture.dest.parent().unwrap())
        .args([
            "--source",
            fixture.source.to_str().unwrap(),
            "--dest",
            fixture.dest.to_str().unwrap(),
            "apply",
        ])
        .output()
        .expect("run apply")
}

#[test]
#[serial]
fn apply_refuses_while_another_process_holds_the_lock() {
    let temp = TempDir::new().unwrap();
    let fixture = setup(temp.path());

    let state_dir = fixture.state.join("guisu");
    fs::create_dir_all(&state_dir).unwrap();
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_dir.join("guisu.lock"))
        .unwrap();
    lock_file.try_lock().expect("test should hold the lock");

    let blocked = run_apply(&fixture);
    assert!(
        !blocked.status.success(),
        "apply must fail while the lock is held"
    );
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("Another guisu process is already running"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !fixture.dest.join("file.txt").exists(),
        "apply must not write while blocked by the lock"
    );

    drop(lock_file);

    let allowed = run_apply(&fixture);
    assert!(
        allowed.status.success(),
        "apply should succeed after the lock is released: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(
        fs::read_to_string(fixture.dest.join("file.txt")).unwrap(),
        "content\n"
    );
}
