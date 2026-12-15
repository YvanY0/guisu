//! Integration tests for the edit command.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use guisu_crypto::{Identity, IdentityFile, decrypt_file_content_strict, encrypt_inline};
use pretty_assertions::assert_eq;
use serial_test::serial;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A source directory with a single managed file and an empty destination.
fn setup(
    root: &Path,
    file_name: &str,
    contents: &str,
    config_extra: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let source = root.join("source");
    let home = source.join("home");
    let dest = root.join("dest");

    fs::create_dir_all(&home).expect("create source home");
    fs::create_dir_all(&dest).expect("create destination");
    fs::write(
        source.join(".guisu.toml"),
        format!("[general]\nroot_entry = \"home\"\n{config_extra}"),
    )
    .expect("write config");
    let source_file = home.join(file_name);
    fs::write(&source_file, contents).expect("write source file");

    (source, dest, source_file)
}

fn write_editor_script(path: &Path, body: &str) {
    fs::write(path, body).expect("write editor script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make script executable");
}

fn run_edit(
    temp: &TempDir,
    source: &Path,
    dest: &Path,
    target: &Path,
    editor: &Path,
) -> std::process::Output {
    Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env_remove("VISUAL")
        .env("EDITOR", editor)
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("dest path is utf8"),
            "edit",
            target.to_str().expect("target path is utf8"),
        ])
        .output()
        .expect("run edit")
}

/// Editing a regular file does not need an age identity, including when the
/// file contains text like `image:` that merely looks like an age prefix.
#[test]
#[serial]
fn edit_regular_file_without_identity_handles_image_prefix() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest, source_file) =
        setup(temp.path(), "notes.txt", "image:foo\nmessage: secret\n", "");
    let script = temp.path().join("editor.sh");
    write_editor_script(
        &script,
        "#!/bin/sh\nset -eu\nfile=\"$1\"\ntmp=\"$file.tmp\"\nsed 's/image:foo/image:bar/' \"$file\" > \"$tmp\"\nmv \"$tmp\" \"$file\"\n",
    );

    let output = run_edit(&temp, &source, &dest, &dest.join("notes.txt"), &script);

    assert!(
        output.status.success(),
        "edit should succeed without an identity: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&source_file).expect("read source"),
        "image:bar\nmessage: secret\n"
    );
}

/// Editing an inline-encrypted file exposes marker-wrapped plaintext to the
/// editor and writes back fresh ciphertext, never plaintext.
#[test]
#[serial]
fn edit_inline_encrypted_file_reencrypts_changed_secret() {
    let temp = TempDir::new().expect("create temp directory");
    let identity = Identity::generate();
    let recipient = identity.to_public();
    let identity_path = temp.path().join("key.txt");
    IdentityFile::save(&identity_path, std::slice::from_ref(&identity)).expect("save identity");

    let age_config = format!(
        "\n[age]\nidentity = {}\nrecipient = {}\n",
        toml_string(&identity_path.to_string_lossy()),
        toml_string(&recipient.to_string()),
    );
    let encrypted = encrypt_inline("old-secret", std::slice::from_ref(&recipient))
        .expect("encrypt initial value");
    let original = format!("prefix\npassword = {encrypted}\nsuffix\n");

    let (source, dest, source_file) = setup(temp.path(), "secret.txt", &original, &age_config);
    fs::set_permissions(&source_file, fs::Permissions::from_mode(0o600))
        .expect("set source permissions");

    let script = temp.path().join("editor.sh");
    write_editor_script(
        &script,
        "#!/bin/sh\nset -eu\nfile=\"$1\"\ntmp=\"$file.tmp\"\nsed 's/old-secret/new-secret/' \"$file\" > \"$tmp\"\nmv \"$tmp\" \"$file\"\n",
    );

    let output = run_edit(&temp, &source, &dest, &dest.join("secret.txt"), &script);

    assert!(
        output.status.success(),
        "inline edit should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let edited_source = fs::read_to_string(&source_file).expect("read source");
    assert!(edited_source.contains("age:"));
    assert!(!edited_source.contains("old-secret"));
    assert!(!edited_source.contains("new-secret"));
    assert!(edited_source.starts_with("prefix\npassword = age:"));
    assert!(edited_source.ends_with("\nsuffix\n"));

    let decrypted = decrypt_file_content_strict(&edited_source, std::slice::from_ref(&identity))
        .expect("decrypt edited source");
    assert_eq!(decrypted, "prefix\npassword = new-secret\nsuffix\n");

    let mode = fs::metadata(&source_file)
        .expect("inspect source")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "source permissions must be preserved");
}

/// `$EDITOR` can include arguments; they are split and passed to the editor.
#[test]
#[serial]
fn edit_parses_editor_arguments_from_environment() {
    let temp = TempDir::new().expect("create temp directory");
    let (source, dest, source_file) = setup(temp.path(), "plain.txt", "plain\n", "");
    let script = temp.path().join("editor.sh");
    write_editor_script(
        &script,
        "#!/bin/sh\nset -eu\nif [ \"$1\" != \"--transform\" ]; then\n  echo \"unexpected flag: $1\" >&2\n  exit 2\nfi\nfile=\"$2\"\ntmp=\"$file.tmp\"\nsed 's/plain/transformed/' \"$file\" > \"$tmp\"\nmv \"$tmp\" \"$file\"\n",
    );

    let target = dest.join("plain.txt");
    let output = Command::cargo_bin("guisu")
        .expect("guisu binary should build")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env_remove("VISUAL")
        .env(
            "EDITOR",
            format!(
                "{} --transform",
                script.to_str().expect("script path is utf8")
            ),
        )
        .args([
            "--source",
            source.to_str().expect("source path is utf8"),
            "--dest",
            dest.to_str().expect("dest path is utf8"),
            "edit",
            target.to_str().expect("target is utf8"),
        ])
        .output()
        .expect("run edit");

    assert!(
        output.status.success(),
        "edit with editor arguments should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&source_file).expect("read source"),
        "transformed\n"
    );
}

/// Editing a `.age` file decrypts for the editor and re-encrypts with the
/// configured recipients, preserving the source file permissions.
#[test]
#[serial]
fn edit_age_file_uses_configured_recipients_and_preserves_permissions() {
    let temp = TempDir::new().expect("create temp directory");
    let owner_identity = Identity::generate();
    let teammate_identity = Identity::generate();
    let teammate_recipient = teammate_identity.to_public();
    let identity_path = temp.path().join("owner-key.txt");
    IdentityFile::save(&identity_path, std::slice::from_ref(&owner_identity))
        .expect("save owner identity");

    let age_config = format!(
        "\n[age]\nidentity = {}\nrecipient = {}\n",
        toml_string(&identity_path.to_string_lossy()),
        toml_string(&teammate_recipient.to_string()),
    );
    let encrypted = guisu_crypto::encrypt(b"old-secret\n", &[owner_identity.to_public()])
        .expect("encrypt age file");
    let source = temp.path().join("source");
    let dest = temp.path().join("dest");
    let home = source.join("home");
    fs::create_dir_all(&home).expect("create source home");
    fs::create_dir_all(&dest).expect("create destination");
    fs::write(
        source.join(".guisu.toml"),
        format!("[general]\nroot_entry = \"home\"\n{age_config}"),
    )
    .expect("write config");
    let source_file = home.join("secret.age");
    fs::write(&source_file, encrypted).expect("write encrypted source");
    fs::set_permissions(&source_file, fs::Permissions::from_mode(0o600))
        .expect("set source permissions");

    let script = temp.path().join("editor.sh");
    write_editor_script(
        &script,
        "#!/bin/sh\nset -eu\nfile=\"$1\"\ntmp=\"$file.tmp\"\nsed 's/old-secret/new-secret/' \"$file\" > \"$tmp\"\nmv \"$tmp\" \"$file\"\n",
    );

    let output = run_edit(&temp, &source, &dest, &dest.join("secret"), &script);

    assert!(
        output.status.success(),
        "age edit should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let edited_source = fs::read(&source_file).expect("read source");
    let decrypted = guisu_crypto::decrypt(&edited_source, std::slice::from_ref(&teammate_identity))
        .expect("teammate recipient should decrypt re-encrypted file");
    assert_eq!(decrypted, b"new-secret\n");
    assert!(
        guisu_crypto::decrypt(&edited_source, std::slice::from_ref(&owner_identity)).is_err(),
        "configured recipient should replace the identity-derived recipient"
    );

    let mode = fs::metadata(&source_file)
        .expect("inspect source")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "source permissions must be preserved");
}

/// An inline-encrypted file with no usable identity fails clearly and leaves
/// the source untouched.
#[test]
#[serial]
fn edit_inline_encrypted_file_without_identity_does_not_write() {
    let temp = TempDir::new().expect("create temp directory");
    let identity = Identity::generate();
    let encrypted =
        encrypt_inline("old-secret", &[identity.to_public()]).expect("encrypt initial value");
    let original = format!("password = {encrypted}\n");
    let (source, dest, source_file) = setup(temp.path(), "secret.txt", &original, "");

    let script = temp.path().join("editor.sh");
    write_editor_script(&script, "#!/bin/sh\nset -eu\nexit 0\n");

    let output = run_edit(&temp, &source, &dest, &dest.join("secret.txt"), &script);

    assert!(
        !output.status.success(),
        "editing inline data without an identity must fail"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Cannot decrypt inline age values"),
        "error should explain the missing identity: {combined}"
    );
    assert_eq!(
        fs::read_to_string(&source_file).expect("read source"),
        original
    );
}
