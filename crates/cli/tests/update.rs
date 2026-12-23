//! Integration tests for update dirty-worktree protection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

fn compact(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn write_config(source: &Path) {
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
}

fn init_repo_with_commit(dir: &Path, content: &str) {
    let mut opts = git2::RepositoryInitOptions::new();
    opts.initial_head("refs/heads/main").unwrap();
    let repo = git2::Repository::init_opts(dir, &opts).unwrap();
    fs::write(dir.join("file.txt"), content).unwrap();

    let mut index = repo.index().unwrap();
    index.add_path(Path::new("file.txt")).unwrap();
    index.write().unwrap();
    let tree_id = index.write_tree().unwrap();
    let tree = repo.find_tree(tree_id).unwrap();
    let sig = git2::Signature::now("guisu test", "test@guisu.local").unwrap();
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .unwrap();
}

fn run_update(root: &Path, source: &Path, dest: &Path, extra: &[&str]) -> Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", root.join("state"))
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("destination path is utf8"),
            "update",
        ])
        .args(extra)
        .output()
        .expect("run update")
}

#[test]
#[serial]
fn update_refuses_dirty_tracked_file_without_force() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    init_repo_with_commit(&source, "v1");
    write_config(&source);
    fs::write(source.join("file.txt"), "local edit").unwrap();

    let output = run_update(temp.path(), &source, &dest, &[]);

    assert!(!output.status.success(), "dirty update must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let compact_stderr = compact(&stderr);
    assert!(
        compact_stderr.contains("uncommitted changes"),
        "stderr should explain the dirty worktree: {stderr}"
    );
    assert!(
        compact_stderr.contains("--force"),
        "stderr should suggest --force: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(source.join("file.txt")).unwrap(),
        "local edit",
        "dirty file must be preserved"
    );
}

#[test]
#[serial]
fn update_allows_untracked_files() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    init_repo_with_commit(&source, "v1");
    write_config(&source);
    fs::write(source.join("untracked.txt"), "local").unwrap();

    let output = run_update(temp.path(), &source, &dest, &[]);

    // No remote is configured, so update fails after the cleanliness check.
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let compact_stderr = compact(&stderr);
    assert!(
        compact_stderr.contains("No remotes found"),
        "cleanliness check should pass to remote lookup: {stderr}"
    );
    assert!(
        !compact_stderr.contains("uncommitted changes"),
        "untracked files must not be treated as dirty: {stderr}"
    );
}

#[test]
#[serial]
fn update_force_bypasses_dirty_check() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    init_repo_with_commit(&source, "v1");
    write_config(&source);
    fs::write(source.join("file.txt"), "local edit").unwrap();

    let output = run_update(temp.path(), &source, &dest, &["--force"]);

    assert!(!output.status.success(), "no remote is configured");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let compact_stderr = compact(&stderr);
    assert!(
        !compact_stderr.contains("uncommitted changes"),
        "--force must bypass the dirty check: {stderr}"
    );
    assert!(
        compact_stderr.contains("No remotes found"),
        "update should continue to remote lookup: {stderr}"
    );
}
