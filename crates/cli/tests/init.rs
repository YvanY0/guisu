//! Integration tests for init URL/shorthand handling without network access.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
#[cfg(unix)]
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

fn init_repo_with_origin(target: &Path, url: &str) {
    let repo = git2::Repository::init(target).unwrap();
    repo.remote("origin", url).unwrap();
}

#[cfg(unix)]
fn init_repo_with_commit(dir: &Path) {
    let mut opts = git2::RepositoryInitOptions::new();
    opts.initial_head("refs/heads/main").unwrap();
    let repo = git2::Repository::init_opts(dir, &opts).unwrap();
    fs::write(dir.join("file.txt"), "v1").unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(Path::new("file.txt")).unwrap();
    index.write().unwrap();
    let tree_id = index.write_tree().unwrap();
    let tree = repo.find_tree(tree_id).unwrap();
    let sig = git2::Signature::now("guisu test", "test@guisu.local").unwrap();
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .unwrap();
}

fn run_init(root: &Path, source: Option<&Path>, args: &[&str]) -> Output {
    let dest = root.join("dest");
    let data_dir = root.join("data");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let mut command = Command::cargo_bin("guisu").expect("guisu binary should build");
    command
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_DATA_HOME", &data_dir)
        .args(["--dest", dest.to_str().expect("dest path is utf8")]);
    if let Some(source) = source {
        command.args(["--source", source.to_str().expect("source path is utf8")]);
    }
    command.args(args).output().expect("run init")
}

/// Existing repo with matching full HTTPS URL is already initialized.
#[test]
#[serial]
fn init_full_https_url_matches_existing_remote() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("source");
    let url = "https://github.com/owner/dotfiles.git";
    init_repo_with_origin(&target, url);

    let output = run_init(temp.path(), Some(&target), &["init", url]);

    assert!(
        output.status.success(),
        "matching full URL should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `owner/repo` and `owner/repo.git` both normalize to the HTTPS `.git` URL.
#[test]
#[serial]
fn init_owner_repo_shorthand_matches_existing_remote() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("source");
    init_repo_with_origin(&target, "https://github.com/owner/repo.git");

    for input in ["owner/repo", "owner/repo.git"] {
        let output = run_init(temp.path(), Some(&target), &["init", input]);
        assert!(
            output.status.success(),
            "{input} should match existing remote: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// A bare username expands to `username/dotfiles.git`.
#[test]
#[serial]
fn init_username_shorthand_matches_existing_dotfiles_remote() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("source");
    init_repo_with_origin(&target, "https://github.com/someuser/dotfiles.git");

    let output = run_init(temp.path(), Some(&target), &["init", "someuser"]);

    assert!(
        output.status.success(),
        "username shorthand should match: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `--ssh` selects the SSH URL for shorthand input.
#[test]
#[serial]
fn init_ssh_shorthand_matches_existing_remote() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("source");
    init_repo_with_origin(&target, "git@github.com:owner/repo.git");

    let output = run_init(temp.path(), Some(&target), &["init", "--ssh", "owner/repo"]);

    assert!(
        output.status.success(),
        "ssh shorthand should match: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A different existing remote is an error instead of silently applying the wrong repo.
#[test]
#[serial]
fn init_mismatched_existing_remote_errors() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("source");
    let existing = "https://github.com/owner/repo.git";
    let requested = "https://github.com/other/repo.git";
    init_repo_with_origin(&target, existing);

    let output = run_init(temp.path(), Some(&target), &["init", requested]);

    assert!(!output.status.success(), "mismatched remote must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let compact_stderr = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        compact_stderr.contains("different remote"),
        "stderr should explain mismatch: {stderr}"
    );
    assert!(
        compact_stderr.contains("Existing remote:"),
        "stderr should show existing remote: {stderr}"
    );
    assert!(
        compact_stderr.contains("Requested remote:"),
        "stderr should show requested remote: {stderr}"
    );
}

/// Explicit local paths initialise a directory instead of trying to clone.
#[test]
#[serial]
fn init_local_path_creates_directory() {
    let temp = TempDir::new().unwrap();
    let target = temp.path().join("local-source");

    let output = run_init(
        temp.path(),
        None,
        &["init", target.to_str().expect("target path is utf8")],
    );

    assert!(
        output.status.success(),
        "local init should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(target.is_dir(), "local target directory should be created");
    assert!(
        !target.join(".git").exists(),
        "local init must not clone a repository"
    );
}

/// A full `file://` URL is cloned verbatim without appending `.git`.
#[cfg(unix)]
#[test]
#[serial]
fn init_full_url_clones_exact_url() {
    let temp = TempDir::new().unwrap();
    let remote = temp.path().join("remote");
    init_repo_with_commit(&remote);
    let url = format!("file://{}", remote.display());
    let target = temp.path().join("cloned");

    let output = run_init(temp.path(), Some(&target), &["init", &url]);

    assert!(
        output.status.success(),
        "file URL clone should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let repo = git2::Repository::open(&target).unwrap();
    let origin = repo.find_remote("origin").unwrap();
    let origin_url = origin.url().unwrap_or_default();
    assert_eq!(
        origin_url,
        url.as_str(),
        "clone must use the exact URL without appending .git"
    );
}
