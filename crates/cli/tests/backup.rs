//! Integration tests for `apply --backup` and `guisu undo`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

/// A source directory with a `home/` root entry and an empty destination.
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

fn write_source_file(source: &Path, relative: &str, contents: &str) {
    let path = source.join("home").join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_dest_file(dest: &Path, relative: &str, contents: &str) {
    let path = dest.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_state(source: &Path, contents: &str) {
    let guisu_dir = source.join(".guisu");
    fs::create_dir_all(&guisu_dir).unwrap();
    fs::write(guisu_dir.join("state.toml"), contents).unwrap();
}

fn run_guisu(source: &Path, dest: &Path, state: &Path, args: &[&str]) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", state)
        .env("XDG_CONFIG_HOME", state.join("config"))
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("dest path is utf8"),
        ])
        .args(args)
        .output()
        .expect("run guisu")
}

fn combined_output(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!("stdout:\n{stdout}\nstderr:\n{stderr}")
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected success: {}",
        combined_output(output)
    );
}

fn backup_runs(state: &Path) -> Vec<PathBuf> {
    let root = state.join("guisu").join("backups");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut runs: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    runs.sort();
    runs
}

fn run_name(run: &Path) -> String {
    run.file_name()
        .and_then(|name| name.to_str())
        .expect("backup run directory name is utf8")
        .to_owned()
}

#[cfg(unix)]
fn contains_manifest(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.filter_map(std::result::Result::ok) {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            if contains_manifest(&path) {
                return true;
            }
        } else if path.file_name().and_then(|name| name.to_str()) == Some("manifest.json") {
            return true;
        }
    }
    false
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_restores_overwritten_file_content_and_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_source_file(&source, "file.txt", "new content\n");
    let dest_file = dest.join("file.txt");
    fs::write(&dest_file, "old content\n").unwrap();
    fs::set_permissions(&dest_file, fs::Permissions::from_mode(0o640)).unwrap();

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert_eq!(
        fs::read_to_string(&dest_file).unwrap(),
        "new content\n",
        "apply should overwrite the destination"
    );

    let runs = backup_runs(&state);
    assert_eq!(runs.len(), 1, "expected exactly one backup run");
    let run = runs.first().expect("expected exactly one backup run");
    assert!(
        run.join("manifest.json").is_file(),
        "run manifest should live under the XDG state directory"
    );
    assert!(
        !contains_manifest(&dest),
        "backup data must not be stored inside the destination"
    );
    assert!(
        !contains_manifest(&source),
        "backup data must not be stored inside the source"
    );
    let output_text = combined_output(&output);
    assert!(
        output_text.contains("Backups saved to:"),
        "apply should print the backup location: {output_text}"
    );
    assert!(
        output_text.contains(&run_name(run)),
        "apply should print the state-backed run location: {output_text}"
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    assert_eq!(fs::read_to_string(&dest_file).unwrap(), "old content\n");
    let mode = fs::metadata(&dest_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "undo should restore the original Unix mode");
    assert!(
        combined_output(&undo).contains("Restored 1 path(s)"),
        "undo should report a summary: {}",
        combined_output(&undo)
    );
}

#[test]
#[serial]
fn apply_backup_creates_new_file_and_undo_removes_it() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_source_file(&source, "new.txt", "created\n");

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert_eq!(
        fs::read_to_string(dest.join("new.txt")).unwrap(),
        "created\n"
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    assert!(
        fs::symlink_metadata(dest.join("new.txt")).is_err(),
        "undo should remove a path that did not exist before apply"
    );
}

#[test]
#[serial]
fn apply_backup_remove_directive_restores_removed_file() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_state(source.as_path(), "[remove]\npaths = [\"old.txt\"]\n");
    write_dest_file(&dest, "old.txt", "keep me\n");

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert!(
        fs::symlink_metadata(dest.join("old.txt")).is_err(),
        "remove directive should delete the file"
    );
    assert!(
        combined_output(&output).contains("Backups saved to:"),
        "remove-only run should still report the backup location: {}",
        combined_output(&output)
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    assert_eq!(
        fs::read_to_string(dest.join("old.txt")).unwrap(),
        "keep me\n"
    );
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_remove_directive_restores_directory_tree() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_state(source.as_path(), "[remove]\npaths = [\"olddir\"]\n");
    let olddir = dest.join("olddir");
    let sub = olddir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::set_permissions(&olddir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o750)).unwrap();
    let nested = sub.join("nested.txt");
    fs::write(&nested, "nested old\n").unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink("sub/nested.txt", olddir.join("link")).unwrap();

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert!(
        fs::symlink_metadata(&olddir).is_err(),
        "remove directive should remove the whole directory tree"
    );

    // Add unrelated user data and overwrite one managed child before undo:
    // undo must restore the backed-up tree without deleting the extra file.
    fs::create_dir_all(olddir.join("sub")).unwrap();
    fs::write(olddir.join("extra.txt"), "user extra\n").unwrap();
    fs::write(olddir.join("sub").join("nested.txt"), "stale\n").unwrap();
    fs::write(olddir.join("link"), "not a link\n").unwrap();

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);

    assert_eq!(
        fs::read_to_string(&nested).unwrap(),
        "nested old\n",
        "nested file content should be restored"
    );
    let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "nested file mode should be restored");
    let sub_mode = fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
    assert_eq!(sub_mode, 0o750, "nested directory mode should be restored");
    let dir_mode = fs::metadata(&olddir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "root directory mode should be restored");
    let link = olddir.join("link");
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "stored symlink should be restored as a symlink"
    );
    assert_eq!(
        fs::read_link(&link).unwrap(),
        PathBuf::from("sub/nested.txt")
    );
    assert_eq!(
        fs::read_to_string(olddir.join("extra.txt")).unwrap(),
        "user extra\n",
        "undo must not delete files absent from the backup"
    );
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_restores_replaced_symlink() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    std::os::unix::fs::symlink("new-target", source.join("home/link")).unwrap();
    let dest_link = dest.join("link");
    std::os::unix::fs::symlink("old-target", &dest_link).unwrap();

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert_eq!(
        fs::read_link(&dest_link).unwrap(),
        PathBuf::from("new-target")
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    let metadata = fs::symlink_metadata(&dest_link).unwrap();
    assert!(metadata.file_type().is_symlink());
    assert_eq!(
        fs::read_link(&dest_link).unwrap(),
        PathBuf::from("old-target")
    );
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_restores_file_replaced_by_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    std::os::unix::fs::symlink("target", source.join("home/thing")).unwrap();
    let dest_file = dest.join("thing");
    fs::write(&dest_file, "old file\n").unwrap();
    fs::set_permissions(&dest_file, fs::Permissions::from_mode(0o640)).unwrap();

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert!(
        fs::symlink_metadata(&dest_file)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    assert!(
        !fs::symlink_metadata(&dest_file)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&dest_file).unwrap(), "old file\n");
    let mode = fs::metadata(&dest_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_file_through_symlink_captures_write_target() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let real_file = dest.join("real.txt");
    fs::write(&real_file, "old real\n").unwrap();
    fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dest.join("link");
    std::os::unix::fs::symlink("real.txt", &link).unwrap();
    write_source_file(&source, "link", "new through link\n");

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert_eq!(
        fs::read_to_string(&real_file).unwrap(),
        "new through link\n",
        "apply should write through the destination symlink"
    );

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the destination symlink should stay a symlink"
    );
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("real.txt"));
    assert_eq!(fs::read_to_string(&real_file).unwrap(), "old real\n");
    let mode = fs::metadata(&real_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
#[serial]
fn apply_backup_restores_existing_directory_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    // Directory modes are not managed by apply (git does not record them),
    // so an existing directory is never chmod-ed and a mode-only difference
    // is not a change worth backing up. Use the remove-directive path,
    // which does capture directories recursively, to prove undo restores a
    // recorded directory mode.
    write_state(source.as_path(), "[remove]\npaths = [\"olddir\"]\n");
    let olddir = dest.join("olddir");
    fs::create_dir_all(&olddir).unwrap();
    fs::set_permissions(&olddir, fs::Permissions::from_mode(0o750)).unwrap();

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup"]);
    assert_success(&output);
    assert!(
        fs::symlink_metadata(&olddir).is_err(),
        "remove directive should remove the directory"
    );

    // Recreate with a different mode, then undo: the recorded 0o750 must
    // come back.
    fs::create_dir_all(&olddir).unwrap();
    fs::set_permissions(&olddir, fs::Permissions::from_mode(0o700)).unwrap();

    let undo = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo);
    let restored_mode = fs::metadata(&olddir).unwrap().permissions().mode() & 0o777;
    assert_eq!(restored_mode, 0o750);
}

#[test]
#[serial]
fn undo_dry_run_plans_without_changing_the_destination() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_source_file(&source, "new.txt", "created\n");
    assert_success(&run_guisu(&source, &dest, &state, &["apply", "--backup"]));
    let created = dest.join("new.txt");
    assert!(created.exists());

    let undo = run_guisu(&source, &dest, &state, &["undo", "--dry-run"]);
    assert_success(&undo);
    let text = combined_output(&undo);
    assert!(
        text.contains("Would remove 'new.txt'"),
        "dry-run should print the planned action: {text}"
    );
    assert!(
        text.contains("Dry run"),
        "dry-run should identify itself in the summary: {text}"
    );
    assert!(created.exists(), "dry-run must not remove the created file");

    assert_success(&run_guisu(&source, &dest, &state, &["undo"]));
    assert!(!created.exists());
}

#[test]
#[serial]
fn undo_without_backups_errors_cleanly() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let output = run_guisu(&source, &dest, &state, &["undo"]);
    assert!(!output.status.success(), "undo without backups must fail");
    let text = combined_output(&output);
    assert!(
        text.contains("No backups found"),
        "error should explain that there are no backups: {text}"
    );
}

#[test]
#[serial]
fn undo_rejects_invalid_run_ids_and_missing_runs() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    fs::create_dir_all(state.join("guisu").join("backups")).unwrap();

    for run in ["../escape", "run/child", ".."] {
        let output = run_guisu(&source, &dest, &state, &["undo", run]);
        assert!(
            !output.status.success(),
            "run id {run:?} must be rejected: {}",
            combined_output(&output)
        );
        let text = combined_output(&output);
        assert!(
            text.contains("Invalid backup run id"),
            "error should name the invalid run id: {text}"
        );
    }

    let output = run_guisu(&source, &dest, &state, &["undo", "run-missing"]);
    assert!(!output.status.success());
    assert!(
        combined_output(&output).contains("not found"),
        "missing run should be reported: {}",
        combined_output(&output)
    );
}

#[test]
#[serial]
fn undo_rejects_manifest_path_traversal_before_changing_anything() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let outside = temp.path().join("outside.txt");
    fs::write(&outside, "sentinel\n").unwrap();

    let run_dir = state
        .join("guisu")
        .join("backups")
        .join("run-00000000000000000001");
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("manifest.json"),
        "{\"version\":1,\"entries\":[{\"path\":\"../outside.txt\",\"existed\":false}]}",
    )
    .unwrap();

    let output = run_guisu(&source, &dest, &state, &["undo"]);
    assert!(
        !output.status.success(),
        "manifest traversal must be rejected"
    );
    let text = combined_output(&output);
    assert!(
        text.contains("..") || text.contains("Invalid path"),
        "error should explain the rejected path: {text}"
    );
    assert_eq!(
        fs::read_to_string(&outside).unwrap(),
        "sentinel\n",
        "path outside the destination must not be touched"
    );
}

#[test]
#[serial]
fn undo_rejects_stored_path_traversal_in_manifest() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    let outside = temp.path().join("outside-secret.txt");
    fs::write(&outside, "secret\n").unwrap();
    let run_dir = state
        .join("guisu")
        .join("backups")
        .join("run-00000000000000000001");
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("manifest.json"),
        "{\"version\":1,\"entries\":[{\"path\":\"inside.txt\",\"existed\":true,\"kind\":\"file\",\"stored_path\":\"../../outside-secret.txt\"}]}",
    )
    .unwrap();

    let output = run_guisu(&source, &dest, &state, &["undo"]);
    assert!(
        !output.status.success(),
        "stored path traversal must be rejected"
    );
    assert!(
        fs::symlink_metadata(dest.join("inside.txt")).is_err(),
        "nothing should be restored from a rejected manifest"
    );
}

#[test]
#[serial]
fn repeated_backups_undo_latest_by_default_and_allow_explicit_older_run() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");
    let dest_file = dest.join("file.txt");

    write_dest_file(&dest, "file.txt", "v0\n");
    write_source_file(&source, "file.txt", "v1\n");
    assert_success(&run_guisu(&source, &dest, &state, &["apply", "--backup"]));
    assert_eq!(fs::read_to_string(&dest_file).unwrap(), "v1\n");

    write_source_file(&source, "file.txt", "v2\n");
    assert_success(&run_guisu(&source, &dest, &state, &["apply", "--backup"]));
    assert_eq!(fs::read_to_string(&dest_file).unwrap(), "v2\n");

    let runs = backup_runs(&state);
    assert_eq!(runs.len(), 2, "two apply runs should create two backups");
    let older_run = run_name(runs.first().expect("older backup run"));
    let latest_run = run_name(runs.get(1).expect("latest backup run"));

    let undo_latest = run_guisu(&source, &dest, &state, &["undo"]);
    assert_success(&undo_latest);
    assert_eq!(
        fs::read_to_string(&dest_file).unwrap(),
        "v1\n",
        "default undo should select the latest run"
    );
    assert!(
        combined_output(&undo_latest).contains(&latest_run),
        "summary should name the selected run: {}",
        combined_output(&undo_latest)
    );

    let undo_older = run_guisu(&source, &dest, &state, &["undo", older_run.as_str()]);
    assert_success(&undo_older);
    assert_eq!(
        fs::read_to_string(&dest_file).unwrap(),
        "v0\n",
        "explicit older run should restore its snapshot"
    );
}

#[test]
#[serial]
fn apply_backup_dry_run_creates_no_backups() {
    let temp = TempDir::new().unwrap();
    let (source, dest) = setup(temp.path());
    let state = temp.path().join("state");

    write_source_file(&source, "file.txt", "new content\n");
    write_dest_file(&dest, "file.txt", "old content\n");

    let output = run_guisu(&source, &dest, &state, &["apply", "--backup", "--dry-run"]);
    assert_success(&output);
    assert_eq!(
        fs::read_to_string(dest.join("file.txt")).unwrap(),
        "old content\n",
        "dry-run must not modify the destination"
    );
    assert!(
        backup_runs(&state).is_empty(),
        "dry-run must not create backup runs"
    );
    assert!(
        !state.join("guisu").join("backups").exists(),
        "dry-run should not create the backups directory"
    );
    assert!(
        !combined_output(&output).contains("Backups saved to:"),
        "dry-run must not print a backup location: {}",
        combined_output(&output)
    );
}
