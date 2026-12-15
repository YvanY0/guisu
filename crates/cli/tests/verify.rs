//! Integration tests for the verify command.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use serial_test::serial;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

/// Create a source tree with a `home/` root entry and an empty destination.
fn setup(root: &Path) -> (PathBuf, PathBuf) {
    let source = root.join("source");
    let dest = root.join("dest");
    fs::create_dir_all(source.join("home")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    (source, dest)
}

fn write_source_file(source: &Path, name: &str, content: &str) {
    let path = source.join("home").join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_dest_file(dest: &Path, name: &str, content: &str) {
    let path = dest.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_state(source: &Path, content: &str) {
    let guisu_dir = source.join(".guisu");
    fs::create_dir_all(&guisu_dir).unwrap();
    fs::write(guisu_dir.join("state.toml"), content).unwrap();
}

fn run_verify(source: &Path, dest: &Path, state: &Path, args: &[&str]) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", state)
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("destination path is utf8"),
            "verify",
        ])
        .args(args)
        .output()
        .expect("run verify")
}

fn assert_drift(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected drift exit 1; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_clean(output: &Output) {
    assert!(
        output.status.success(),
        "expected exit 0; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A file path argument with the default `rootEntry = "home"` must match the
/// dest-relative target path, not a `home/`-prefixed one.
#[test]
#[serial]
fn verify_file_path_catches_drift_and_passes_when_synced() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_source_file(&source, ".bashrc", "from source\n");
    write_dest_file(&dest, ".bashrc", "locally drifted\n");

    assert_drift(&run_verify(&source, &dest, &state, &[".bashrc"]));

    write_dest_file(&dest, ".bashrc", "from source\n");
    assert_clean(&run_verify(&source, &dest, &state, &[".bashrc"]));
}

/// A directory argument selects every entry beneath it.
#[test]
#[serial]
fn verify_directory_path_matches_descendants() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_source_file(&source, ".config/zsh/init.zsh", "zsh init\n");
    write_source_file(&source, ".config/other.txt", "other\n");

    assert_drift(&run_verify(&source, &dest, &state, &[".config/zsh"]));

    // Syncing the directory's contents clears drift even though `other.txt`
    // (outside the requested directory) is still missing.
    write_dest_file(&dest, ".config/zsh/init.zsh", "zsh init\n");
    assert_clean(&run_verify(&source, &dest, &state, &[".config/zsh"]));

    // Sibling prefix without a component boundary must not match.
    assert_clean(&run_verify(&source, &dest, &state, &[".config/zshrc"]));
}

/// `--include` and `--exclude` continue to filter entry kinds.
#[test]
#[serial]
fn verify_include_and_exclude_filters_still_work() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_source_file(&source, "file.txt", "content\n");
    fs::create_dir_all(source.join("home/empty_dir")).unwrap();

    assert_drift(&run_verify(&source, &dest, &state, &["--include", "files"]));
    assert_drift(&run_verify(&source, &dest, &state, &["--include", "dirs"]));

    fs::create_dir_all(dest.join("empty_dir")).unwrap();
    assert_clean(&run_verify(&source, &dest, &state, &["--include", "dirs"]));
    assert_drift(&run_verify(&source, &dest, &state, &["--exclude", "dirs"]));

    write_dest_file(&dest, "file.txt", "content\n");
    assert_clean(&run_verify(&source, &dest, &state, &["--exclude", "dirs"]));
}

/// A create-once destination that already exists is authoritative: local
/// modifications are not reported as drift, while a missing destination is.
#[test]
#[serial]
fn verify_create_once_modified_destination_is_not_drift() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_source_file(&source, ".once", "generated\n");
    write_state(source.as_path(), "[create-once]\nfiles = [\".once\"]\n");
    write_dest_file(&dest, ".once", "edited locally\n");

    assert_clean(&run_verify(&source, &dest, &state, &[".once"]));

    fs::remove_file(dest.join(".once")).unwrap();
    assert_drift(&run_verify(&source, &dest, &state, &[".once"]));
}

/// Remove directives resolve `~` relative to the destination root and are
/// reported as drift while the declared path exists. A directory argument
/// also selects declared remove paths beneath it.
#[test]
#[serial]
fn verify_remove_tilde_path_detects_presence() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_state(source.as_path(), "[remove]\npaths = [\"~/.cache/foo\"]\n");
    write_dest_file(&dest, ".cache/foo", "stale\n");

    assert_drift(&run_verify(&source, &dest, &state, &[]));
    assert_drift(&run_verify(&source, &dest, &state, &[".cache"]));

    fs::remove_file(dest.join(".cache/foo")).unwrap();
    assert_clean(&run_verify(&source, &dest, &state, &[]));
    assert_clean(&run_verify(&source, &dest, &state, &[".cache"]));
}

/// A dangling symlink at a remove path still counts as present drift.
#[cfg(unix)]
#[test]
#[serial]
fn verify_remove_path_detects_dangling_symlink() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    write_state(source.as_path(), "[remove]\npaths = [\"~/.dangling\"]\n");
    std::os::unix::fs::symlink(dest.join("missing-target"), dest.join(".dangling")).unwrap();

    assert_drift(&run_verify(&source, &dest, &state, &[]));

    fs::remove_file(dest.join(".dangling")).unwrap();
    assert_clean(&run_verify(&source, &dest, &state, &[]));
}
