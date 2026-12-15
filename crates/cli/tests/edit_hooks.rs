//! Integration test: `guisu edit --apply` runs pre/post hooks like `apply`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
use assert_cmd::Command;
#[cfg(unix)]
use serial_test::serial;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use tempfile::TempDir;

#[cfg(unix)]
#[test]
#[serial]
fn edit_apply_runs_pre_and_post_hooks() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let state = temp.path().join("state");
    let home = temp.path().join("home");
    let marker = temp.path().join("hook-markers");

    fs::create_dir_all(source.join("home")).unwrap();
    fs::create_dir_all(source.join(".guisu/hooks/pre")).unwrap();
    fs::create_dir_all(source.join(".guisu/hooks/post")).unwrap();
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(
        source.join(".guisu.toml"),
        "[general]\nroot_entry = \"home\"\n",
    )
    .unwrap();
    fs::write(source.join("home/file.txt"), "old content\n").unwrap();
    fs::write(
        source.join(".guisu/hooks/pre/10-pre.toml"),
        format!(
            "name = \"pre-marker\"\ncmd = \"sh -c 'echo pre >> {}'\"\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        source.join(".guisu/hooks/post/20-post.toml"),
        format!(
            "name = \"post-marker\"\ncmd = \"sh -c 'echo post >> {}'\"\n",
            marker.display()
        ),
    )
    .unwrap();

    let editor = temp.path().join("editor.sh");
    fs::write(&editor, "#!/bin/sh\nprintf 'new content\\n' > \"$1\"\n").unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();

    let target = dest.join("file.txt");
    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", &state)
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env("HOME", &home)
        .env("VISUAL", &editor)
        .env("EDITOR", &editor)
        .args([
            "--source",
            source.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "edit",
            target.to_str().unwrap(),
            "--apply",
        ])
        .output()
        .expect("run edit --apply");

    assert!(
        output.status.success(),
        "edit --apply should succeed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(source.join("home/file.txt")).unwrap(),
        "new content\n"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "new content\n");
    let markers = fs::read_to_string(&marker).expect("hooks should have written markers");
    assert_eq!(markers, "pre\npost\n");
    assert!(Path::new(&marker).is_file());
}
