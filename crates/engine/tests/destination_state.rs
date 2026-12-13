//! Tests for how the destination state classifies what is on disk.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use guisu_core::path::{AbsPath, RelPath};
use guisu_engine::RealSystem;
use guisu_engine::entry::EntryKind;
use guisu_engine::state::DestinationState;
use std::fs;
use tempfile::TempDir;

fn rel(name: &str) -> RelPath {
    RelPath::new(std::path::PathBuf::from(name)).expect("valid relative path")
}

#[cfg(unix)]
#[test]
fn a_symlinked_destination_is_reported_as_a_symlink() {
    // `fs::metadata` follows symlinks, so asking it for the type of a
    // symlink answers for the file it points at. The destination state has
    // to look at the link itself, otherwise a symlinked dotfile is
    // misclassified as a regular file and compared byte for byte against
    // the target's content.
    let temp = TempDir::new().expect("temp dir");
    let root = AbsPath::new(fs::canonicalize(temp.path()).expect("canonicalize temp dir"))
        .expect("absolute path");

    let real_file = root.as_path().join("real.txt");
    fs::write(&real_file, b"content").expect("write real file");
    std::os::unix::fs::symlink(&real_file, root.as_path().join("link.txt"))
        .expect("create symlink");

    let mut state = DestinationState::new(root);
    let entry = state
        .read(&rel("link.txt"), &RealSystem)
        .expect("read destination entry")
        .clone();

    assert_eq!(
        entry.kind,
        EntryKind::Symlink,
        "a symlinked destination must not be reported as a regular file"
    );
}

#[test]
fn a_regular_file_is_reported_as_a_file() {
    let temp = TempDir::new().expect("temp dir");
    let root = AbsPath::new(fs::canonicalize(temp.path()).expect("canonicalize temp dir"))
        .expect("absolute path");

    fs::write(root.as_path().join("plain.txt"), b"content").expect("write file");

    let mut state = DestinationState::new(root);
    let entry = state
        .read(&rel("plain.txt"), &RealSystem)
        .expect("read destination entry")
        .clone();

    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.content.as_deref(), Some(&b"content"[..]));
}

#[test]
fn a_directory_is_reported_as_a_directory() {
    let temp = TempDir::new().expect("temp dir");
    let root = AbsPath::new(fs::canonicalize(temp.path()).expect("canonicalize temp dir"))
        .expect("absolute path");

    fs::create_dir(root.as_path().join("subdir")).expect("create directory");

    let mut state = DestinationState::new(root);
    let entry = state
        .read(&rel("subdir"), &RealSystem)
        .expect("read destination entry")
        .clone();

    assert_eq!(entry.kind, EntryKind::Directory);
}

#[test]
fn a_missing_path_is_reported_as_missing() {
    let temp = TempDir::new().expect("temp dir");
    let root = AbsPath::new(fs::canonicalize(temp.path()).expect("canonicalize temp dir"))
        .expect("absolute path");

    let mut state = DestinationState::new(root);
    let entry = state
        .read(&rel("nope.txt"), &RealSystem)
        .expect("read destination entry")
        .clone();

    assert_eq!(entry.kind, EntryKind::Missing);
}
