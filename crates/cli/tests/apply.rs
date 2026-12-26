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
    let home = state
        .parent()
        .expect("state directory should have a parent")
        .join("home");
    fs::create_dir_all(&home).expect("create temporary home");
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", state)
        .env("HOME", home)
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

/// A bad rendered template must fail before apply performs remove or mode
/// directives against the destination.
#[cfg(unix)]
#[test]
#[serial]
fn apply_builds_target_before_removing_or_changing_modes() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    let guisu_dir = source.join(".guisu");
    fs::create_dir_all(&guisu_dir).expect("create .guisu");
    fs::write(
        guisu_dir.join("state.toml"),
        "[remove]\npaths = [\"old.txt\"]\n\n[mode]\n\"kept.txt\" = \"600\"\n",
    )
    .expect("write state.toml");
    fs::write(source.join("home/broken.txt.j2"), "{{ unclosed").expect("write bad template");

    let remove_target = dest.join("old.txt");
    fs::write(&remove_target, "keep this file\n").expect("create remove target");
    let mode_target = dest.join("kept.txt");
    fs::write(&mode_target, "keep these permissions\n").expect("create mode target");
    fs::set_permissions(&mode_target, fs::Permissions::from_mode(0o644)).expect("set initial mode");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(!output.status.success(), "bad template must fail apply");
    assert_eq!(
        fs::read_to_string(&remove_target).expect("remove target should remain"),
        "keep this file\n"
    );
    assert_eq!(
        fs::metadata(&mode_target)
            .expect("mode target should remain")
            .permissions()
            .mode()
            & 0o777,
        0o644,
        "mode must remain unchanged when target construction fails"
    );
}

/// A declared directory mode is applied when the directory is first created,
/// and repeated applies preserve the declared mode.
#[cfg(unix)]
#[test]
#[serial]
fn apply_sets_declared_mode_on_new_directory() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/child.txt"), "managed\n").expect("write child file");

    let first = run_apply(&source, &dest, &state, &[]);
    assert!(
        first.status.success(),
        "first apply should succeed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let applied_dir = dest.join("private");
    assert_eq!(
        fs::metadata(&applied_dir)
            .expect("directory should exist")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_to_string(applied_dir.join("child.txt")).expect("child should be written"),
        "managed\n"
    );

    let second = run_apply(&source, &dest, &state, &[]);
    assert!(
        second.status.success(),
        "repeated apply should succeed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        fs::metadata(&applied_dir)
            .expect("directory should remain")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

/// Remove and mode directives still run when there are no source entries.
#[cfg(unix)]
#[test]
#[serial]
fn apply_runs_state_directives_with_empty_source() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[remove]\npaths = [\"old.txt\"]\n\n[mode]\n\"kept.txt\" = \"600\"\n",
    )
    .expect("write state.toml");
    let remove_target = dest.join("old.txt");
    fs::write(&remove_target, "remove me\n").expect("create remove target");
    let mode_target = dest.join("kept.txt");
    fs::write(&mode_target, "change mode\n").expect("create mode target");
    fs::set_permissions(&mode_target, fs::Permissions::from_mode(0o644)).expect("set initial mode");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        output.status.success(),
        "empty-source directive apply should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!remove_target.exists(), "remove directive should still run");
    assert_eq!(
        fs::metadata(mode_target)
            .expect("mode target should remain")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

/// A restrictive declared mode is in place before apply tries to write a
/// child. Skip the permission-denial assertion when this filesystem does not
/// enforce the mode bits.
#[cfg(unix)]
#[test]
#[serial]
fn apply_sets_declared_directory_mode_before_child_write() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"500\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/child.txt"), "managed\n").expect("write child file");

    let permission_probe = temp.path().join("permission-probe");
    fs::create_dir(&permission_probe).expect("create permission probe");
    fs::set_permissions(&permission_probe, fs::Permissions::from_mode(0o500))
        .expect("set probe mode");
    let probe_write = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(permission_probe.join("write-test"));
    match probe_write {
        Ok(file) => {
            drop(file);
            fs::remove_file(permission_probe.join("write-test")).expect("remove probe file");
            eprintln!(
                "skipping permission assertion: this environment permits writes through mode 0500"
            );
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(error) => {
            eprintln!("skipping permission assertion: permission probe is inconclusive: {error}");
            return;
        }
    }

    let output = run_apply(&source, &dest, &state, &[]);

    let applied_dir = dest.join("private");
    assert!(
        !output.status.success(),
        "child creation should fail when mode is enforced"
    );
    assert_eq!(
        fs::metadata(&applied_dir)
            .expect("directory should exist")
            .permissions()
            .mode()
            & 0o777,
        0o500
    );
    assert!(
        fs::symlink_metadata(applied_dir.join("child.txt")).is_err(),
        "child file must not be created without directory write permission"
    );
}

/// Declared modes must not chmod a symlink target outside the destination.
#[cfg(unix)]
#[test]
#[serial]
fn apply_declared_mode_rejects_destination_symlink_directory() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).expect("create isolated outside directory");
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).expect("set outside mode");
    symlink(&outside, dest.join("private")).expect("link destination to outside directory");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "mode apply must reject destination symlink"
    );
    assert_eq!(
        fs::metadata(outside)
            .expect("outside directory remains")
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "mode declaration must not follow the destination symlink"
    );
}

/// A missing managed directory below a symlinked parent must not be created
/// or chmod-ed outside the destination root.
#[cfg(unix)]
#[test]
#[serial]
fn apply_declared_mode_rejects_symlinked_destination_parent() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"container/private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/container/private"))
        .expect("create nested source directory");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).expect("create isolated outside directory");
    symlink(&outside, dest.join("container")).expect("link destination parent outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "mode apply must reject symlinked parent"
    );
    assert!(
        !outside.join("private").exists(),
        "apply must not create the declared directory outside the destination"
    );
}

/// Selecting only a file still applies an explicit mode to its managed parent
/// directory before writing the file.
#[cfg(unix)]
#[test]
#[serial]
fn apply_selected_child_creates_declared_mode_parent() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/child.txt"), "managed\n").expect("write child file");
    fs::write(source.join("home/private/sibling.txt"), "sibling\n")
        .expect("write sibling source file");

    let selected_child = fs::canonicalize(&dest)
        .expect("canonicalize destination")
        .join("private/child.txt");
    let output = run_apply(
        &source,
        &dest,
        &state,
        &[selected_child.to_str().expect("selected path is utf8")],
    );

    assert!(
        output.status.success(),
        "selected child apply should succeed. stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::metadata(dest.join("private"))
            .expect("declared parent should exist")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_to_string(dest.join("private/child.txt")).expect("child should be written"),
        "managed\n"
    );
    assert!(
        !dest.join("private/sibling.txt").exists(),
        "selecting one child must not deploy its sibling"
    );
}

/// A regular file occupying a source directory destination is an apply error,
/// and the file is left intact when the directory has no declared mode.
#[test]
#[serial]
fn apply_rejects_file_at_unmanaged_directory_destination() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join("home/occupied")).expect("create source directory");
    let destination = dest.join("occupied");
    fs::write(&destination, "preserve regular file\n").expect("create conflicting file");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "directory/file type conflict must fail apply: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata = fs::symlink_metadata(&destination).expect("conflicting file remains");
    assert!(metadata.is_file(), "destination must remain a regular file");
    assert_eq!(
        fs::read(&destination).expect("read preserved file"),
        b"preserve regular file\n"
    );
}

/// A mode-less directory entry also rejects a destination symlink to an
/// external directory before writing any children.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_unmanaged_directory_symlink_to_outside_root() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join("home/linked")).expect("create source directory");
    fs::write(source.join("home/linked/child.txt"), "managed\n").expect("write child");
    let outside = temp.path().join("isolated-root");
    fs::create_dir_all(&outside).expect("create isolated root");
    let sentinel = outside.join("sentinel.txt");
    fs::write(&sentinel, "outside sentinel\n").expect("write sentinel");
    symlink(&outside, dest.join("linked")).expect("link directory destination outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "directory symlink must be rejected"
    );
    assert_eq!(
        fs::read(&sentinel).expect("sentinel remains"),
        b"outside sentinel\n"
    );
    assert!(!outside.join("child.txt").exists());
}

/// A mode-less directory entry rejects a destination symlink even when its
/// target is another directory inside the destination root.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_unmanaged_directory_symlink_inside_root() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join("home/linked")).expect("create source directory");
    fs::write(source.join("home/linked/child.txt"), "managed\n").expect("write child");
    let real = dest.join("real-directory");
    fs::create_dir(&real).expect("create internal real directory");
    let sentinel = real.join("sentinel.txt");
    fs::write(&sentinel, "keep\n").expect("write internal sentinel");
    symlink(&real, dest.join("linked")).expect("link directory destination internally");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "directory symlink must be rejected"
    );
    assert_eq!(fs::read(&sentinel).expect("sentinel remains"), b"keep\n");
    assert!(!real.join("child.txt").exists());
}

/// File symlinks whose target is inside the destination retain write-through
/// behavior. Dry-run leaves the target alone; backup apply updates it and undo
/// restores the previous contents while retaining the link.
#[cfg(unix)]
#[test]
#[serial]
fn apply_internal_file_symlink_write_through_dry_run_and_backup_undo() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::write(source.join("home/link.txt"), "new content\n").expect("write source");
    let target = dest.join("target.txt");
    fs::write(&target, "old content\n").expect("write internal target");
    let link = dest.join("link.txt");
    symlink("target.txt", &link).expect("create internal destination symlink");

    let dry_run = run_apply(&source, &dest, &state, &["--dry-run"]);
    assert!(
        dry_run.status.success(),
        "dry-run should accept internal file symlink: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    assert_eq!(
        fs::read(&target).expect("dry-run target remains"),
        b"old content\n"
    );
    assert!(
        fs::symlink_metadata(&link)
            .expect("link remains")
            .file_type()
            .is_symlink()
    );

    let applied = run_apply(&source, &dest, &state, &["--backup"]);
    assert!(
        applied.status.success(),
        "backup apply should write through internal symlink: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(
        fs::read(&target).expect("read updated target"),
        b"new content\n"
    );
    assert!(
        fs::symlink_metadata(&link)
            .expect("link remains")
            .file_type()
            .is_symlink()
    );

    let home = state.parent().expect("state parent").join("home");
    let undo = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", &state)
        .env("HOME", home)
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("destination path is utf8"),
            "undo",
        ])
        .output()
        .expect("run undo");
    assert!(
        undo.status.success(),
        "undo should restore internal symlink target: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert_eq!(
        fs::read(&target).expect("restored target"),
        b"old content\n"
    );
    assert!(
        fs::symlink_metadata(&link)
            .expect("link remains after undo")
            .file_type()
            .is_symlink()
    );
}

/// A destination directory symlink must not let child writes escape when its
/// mode differs from the declaration.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_child_write_through_external_directory_symlink_with_mode_drift() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/child.txt"), "managed\n").expect("write child file");

    let outside = temp.path().join("isolated-root");
    fs::create_dir_all(&outside).expect("create isolated root");
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).expect("set outside mode");
    let outside_child = outside.join("child.txt");
    fs::write(&outside_child, "outside sentinel\n").expect("write sentinel");
    symlink(&outside, dest.join("private")).expect("link destination outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "external symlink target must fail apply"
    );
    assert_eq!(
        fs::read(&outside_child).expect("sentinel remains"),
        b"outside sentinel\n"
    );
    assert!(!outside.join("child.txt.tmp").exists());
    assert_eq!(
        fs::metadata(&outside)
            .expect("outside directory remains")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "private/child.txt")
            .expect("read entry state")
            .is_none(),
        "escaped child must not be recorded as applied"
    );
}

/// A matching declared mode can make the directory comparison a no-op, but
/// must not allow a later child write through the final symlink.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_child_write_through_external_directory_symlink_with_matching_mode() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/child.txt"), "managed\n").expect("write child file");

    let outside = temp.path().join("isolated-root");
    fs::create_dir_all(&outside).expect("create isolated root");
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).expect("set outside mode");
    symlink(&outside, dest.join("private")).expect("link destination outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "external symlink target must fail apply"
    );
    assert_eq!(
        fs::metadata(&outside)
            .expect("outside directory remains")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(
        !outside.join("child.txt").exists(),
        "child must not escape destination"
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "private/child.txt")
            .expect("read entry state")
            .is_none()
    );
}

/// Existing file symlink leaves retain write-through behavior for targets
/// inside destination, but an external target is rejected before writing.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_file_symlink_target_outside_destination() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::write(source.join("home/link.txt"), "managed\n").expect("write source file");
    let outside = temp.path().join("isolated-root");
    fs::create_dir_all(&outside).expect("create isolated root");
    let outside_file = outside.join("target.txt");
    fs::write(&outside_file, "outside sentinel\n").expect("write outside file");
    fs::set_permissions(&outside_file, fs::Permissions::from_mode(0o640))
        .expect("set outside file mode");
    symlink(&outside_file, dest.join("link.txt")).expect("link destination outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "external file symlink target must fail apply"
    );
    assert_eq!(
        fs::read(&outside_file).expect("outside file remains"),
        b"outside sentinel\n"
    );
    assert_eq!(
        fs::metadata(&outside_file)
            .expect("outside file metadata")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "link.txt")
            .expect("read entry state")
            .is_none()
    );
}

/// A symlinked ancestor is checked even when no mode declaration refers to it.
#[cfg(unix)]
#[test]
#[serial]
fn apply_rejects_file_write_through_external_parent_symlink() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join("home/container")).expect("create source parent");
    fs::write(source.join("home/container/child.txt"), "managed\n").expect("write source file");
    let outside = temp.path().join("isolated-root");
    fs::create_dir_all(&outside).expect("create isolated root");
    symlink(&outside, dest.join("container")).expect("link parent outside");

    let output = run_apply(&source, &dest, &state, &[]);

    assert!(
        !output.status.success(),
        "external parent symlink must fail apply"
    );
    assert!(
        !outside.join("child.txt").exists(),
        "external child must not be created"
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "container/child.txt")
            .expect("read entry state")
            .is_none()
    );
}

/// A missing requested child is filtered out and must not cause its parent to
/// be created solely because it has a mode declaration.
#[cfg(unix)]
#[test]
#[serial]
fn apply_missing_selected_child_does_not_create_mode_parent() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(source.join(".guisu")).expect("create .guisu");
    fs::write(
        source.join(".guisu/state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/real.txt"), "managed\n").expect("write source child");
    let requested = fs::canonicalize(&dest)
        .expect("canonicalize destination")
        .join("private/missing.txt");

    let output = run_apply(
        &source,
        &dest,
        &state,
        &[requested.to_str().expect("requested path is utf8")],
    );

    assert!(output.status.success(), "missing target is a no-op");
    assert!(
        !dest.join("private").exists(),
        "unselected parent must stay absent"
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "private/real.txt")
            .expect("read entry state")
            .is_none()
    );
}

/// An ignored child does not qualify its parent for creation.
#[cfg(unix)]
#[test]
#[serial]
fn apply_ignored_selected_child_does_not_create_mode_parent() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    let guisu_dir = source.join(".guisu");
    fs::create_dir_all(&guisu_dir).expect("create .guisu");
    fs::write(
        guisu_dir.join("state.toml"),
        "[mode]\n\"private\" = \"700\"\n",
    )
    .expect("write state.toml");
    fs::write(
        guisu_dir.join("ignores.toml"),
        "global = [\"private/ignored.txt\"]\n",
    )
    .expect("write ignores.toml");
    fs::create_dir_all(source.join("home/private")).expect("create source directory");
    fs::write(source.join("home/private/ignored.txt"), "ignored\n").expect("write ignored child");
    let requested = fs::canonicalize(&dest)
        .expect("canonicalize destination")
        .join("private/ignored.txt");

    let output = run_apply(
        &source,
        &dest,
        &state,
        &[requested.to_str().expect("requested path is utf8")],
    );

    assert!(output.status.success(), "ignored target is a no-op");
    assert!(
        !dest.join("private").exists(),
        "ignored child must not create parent"
    );
    let db = guisu_engine::RedbPersistentState::new(state.join("guisu/state.db"))
        .expect("open temporary state database");
    assert!(
        guisu_engine::get_entry_state(&db, "private/ignored.txt")
            .expect("read entry state")
            .is_none()
    );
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
/// to the destination. Directory modes are not managed (git does not record
/// them), so a created directory just needs to exist.
#[cfg(unix)]
#[test]
#[serial]
fn apply_creates_source_directories_and_dangling_symlinks() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let source_dir = source.join("home/.config");
    fs::create_dir_all(&source_dir).expect("create source directory");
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
