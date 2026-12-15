//! Integration tests for apply behavior.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use serial_test::serial;
use std::fs;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

/// A source directory with one managed file and an empty destination.
fn setup(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = root.join("source");
    let home = source.join("home");
    let dest = root.join("dest");

    fs::create_dir_all(&home).expect("create source home");
    fs::create_dir_all(&dest).expect("create destination");
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .expect("write config");

    (source, dest)
}

fn run_apply(source: &Path, dest: &Path, state: &Path, args: &[&str]) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", state)
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("destination path is utf8"),
            "apply",
        ])
        .args(args)
        .output()
        .expect("run apply")
}

/// A plain apply writes the source over a locally edited destination, without
/// asking for an overwrite decision.
#[test]
#[serial]
fn apply_overwrites_destination_changes_without_prompting() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let source_file = source.join("home/file.txt");
    let dest_file = dest.join("file.txt");
    fs::write(&source_file, "original source\n").expect("write initial source file");

    let initial_output = run_apply(&source, &dest, &state, &[]);
    assert!(
        initial_output.status.success(),
        "initial apply should succeed: {}",
        String::from_utf8_lossy(&initial_output.stderr)
    );

    fs::write(&source_file, "new source content\n").expect("update source file");
    fs::write(&dest_file, "local destination edit\n").expect("write locally modified destination");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        output.status.success(),
        "apply should not prompt for an overwrite decision: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&dest_file).expect("read destination"),
        "new source content\n"
    );
}

/// Interactive apply reviews files that already match the destination: they
/// need no decision, so the run finishes without asking anything.
#[test]
#[serial]
fn interactive_apply_does_not_review_unchanged_files() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    fs::write(source.join("home/file.txt"), "same content\n").expect("write source file");
    fs::write(dest.join("file.txt"), "same content\n").expect("write destination file");

    let output = run_apply(&source, &dest, &state, &["--interactive"]);

    assert!(
        output.status.success(),
        "an unchanged file must not trigger a review: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Interactive apply creates a file that does not exist yet: there is no
/// destination content to review, so the run finishes without asking anything.
#[test]
#[serial]
fn interactive_apply_creates_new_files_without_a_review() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    fs::write(source.join("home/file.txt"), "new content\n").expect("write source file");

    let output = run_apply(&source, &dest, &state, &["--interactive"]);

    assert!(
        output.status.success(),
        "a new file must not trigger a review: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(dest.join("file.txt")).expect("read destination"),
        "new content\n"
    );
}

/// Interactive apply reviews a changed file before writing it. The review
/// needs a terminal, so a run without one fails instead of writing the file.
#[test]
#[serial]
fn interactive_apply_reviews_changed_files_before_writing() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    fs::write(source.join("home/file.txt"), "source content\n").expect("write source file");
    fs::write(dest.join("file.txt"), "local edit\n").expect("write destination file");

    let output = run_apply(&source, &dest, &state, &["--interactive"]);

    assert!(
        !output.status.success(),
        "a review without a terminal must fail rather than apply silently"
    );
    assert_eq!(
        fs::read_to_string(dest.join("file.txt")).expect("read destination"),
        "local edit\n",
        "the file must not be written before the review is answered"
    );
}

/// `--force` skips the interactive review and applies the source anyway.
#[test]
#[serial]
fn force_skips_the_interactive_review() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    fs::write(source.join("home/file.txt"), "source content\n").expect("write source file");
    fs::write(dest.join("file.txt"), "local edit\n").expect("write destination file");

    let output = run_apply(&source, &dest, &state, &["--interactive", "--force"]);

    assert!(
        output.status.success(),
        "--force should apply without a review: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(dest.join("file.txt")).expect("read destination"),
        "source content\n",
        "--force must overwrite the changed destination"
    );
}

/// Source directories and symlinks (including a dangling target) are applied
/// to the destination, and directory mode is propagated.
#[cfg(unix)]
#[test]
#[serial]
fn apply_creates_source_directories_and_dangling_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let source_dir = source.join("home/.config");
    fs::create_dir_all(&source_dir).expect("create source directory");
    fs::set_permissions(&source_dir, fs::Permissions::from_mode(0o750)).expect("chmod source");
    std::os::unix::fs::symlink("missing-target", source.join("home/link"))
        .expect("create dangling source symlink");

    let output = run_apply(&source, &dest, &state, &[]);
    assert!(
        output.status.success(),
        "apply should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let applied_dir = dest.join(".config");
    assert!(applied_dir.is_dir(), "source directory should be created");
    let dir_mode = fs::metadata(&applied_dir)
        .expect("dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o750, "directory mode should be propagated");

    let applied_link = dest.join("link");
    let link_meta = fs::symlink_metadata(&applied_link).expect("symlink metadata");
    assert!(link_meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(&applied_link).expect("read link"),
        Path::new("missing-target")
    );
}

/// A remove directive with a tilde resolves relative to the destination root
/// and unlinks a dangling symlink.
#[cfg(unix)]
#[test]
#[serial]
fn apply_remove_directive_unlinks_dangling_symlink_under_dest_root() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let guisu_dir = source.join(".guisu");
    fs::create_dir_all(&guisu_dir).expect("create .guisu");
    fs::write(
        guisu_dir.join("state.toml"),
        "[remove]\npaths = [\"~/.stale-link\"]\n",
    )
    .expect("write state.toml");
    let stale = dest.join(".stale-link");
    std::os::unix::fs::symlink(dest.join("missing"), &stale).expect("create dangling symlink");

    let output = run_apply(&source, &dest, &state, &[]);
    assert!(
        output.status.success(),
        "apply should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        fs::symlink_metadata(&stale).is_err(),
        "link should be removed"
    );
}
