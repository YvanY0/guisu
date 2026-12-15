//! Integration tests for the diff command.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

/// Write the minimal configuration the CLI expects in the source directory.
fn write_config(source: &Path) {
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
}

/// Create a source directory with the given files and an empty destination.
fn setup(root: &Path, files: &[&str]) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = root.join("source");
    let dest = root.join("dest");
    let home = source.join("home");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&dest).unwrap();
    write_config(&source);

    for file in files {
        let path = home.join(file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, format!("contents of {file}\n")).unwrap();
    }

    (source, dest)
}

/// The diff lists files in path order.
///
/// The target state is a hash map, so its iteration order is not stable.
/// Without an explicit sort the same diff came out in a different order on
/// every run.
#[test]
#[serial]
fn diff_lists_files_in_path_order() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(
        temp.path(),
        &["zebra.txt", "alpha.txt", "middle.txt", "beta/inner.txt"],
    );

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

    let position = |name: &str| {
        stdout
            .find(name)
            .unwrap_or_else(|| panic!("{name} should appear in the diff: {stdout}"))
    };

    assert!(
        position("alpha.txt") < position("beta/inner.txt"),
        "alpha.txt should come before beta/inner.txt: {stdout}"
    );
    assert!(
        position("beta/inner.txt") < position("middle.txt"),
        "beta/inner.txt should come before middle.txt: {stdout}"
    );
    assert!(
        position("middle.txt") < position("zebra.txt"),
        "middle.txt should come before zebra.txt: {stdout}"
    );
}

/// The same diff run twice produces the same order.
#[test]
#[serial]
fn diff_output_order_is_stable_across_runs() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path(), &["one.txt", "two.txt", "three.txt"]);

    let run = || {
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
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    let first = run();
    let second = run();

    assert_eq!(
        first, second,
        "the diff output must not change between runs"
    );
}

/// Directories and symlinks from the source tree are included in diff output.
#[cfg(unix)]
#[test]
#[serial]
fn diff_reports_directories_and_symlinks() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path(), &["file.txt"]);
    let home = source.join("home");
    fs::create_dir_all(home.join("emptydir")).unwrap();
    std::os::unix::fs::symlink("missing-target", home.join("link")).unwrap();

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

    assert!(
        output.status.success(),
        "diff should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("emptydir"), "stdout: {stdout}");
    assert!(stdout.contains("New directory"), "stdout: {stdout}");
    assert!(stdout.contains("link"), "stdout: {stdout}");
    assert!(stdout.contains("New symlink"), "stdout: {stdout}");
    assert!(stdout.contains("missing-target"), "stdout: {stdout}");
}
