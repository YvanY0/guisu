//! Per-entry drift detection between target state and destination filesystem.
//!
//! Promoted from `cmd::apply::needs_update` so that the `apply`, `verify`,
//! and (future) drift-summary commands share one comparison primitive.

use crate::Result;
use crate::entry::TargetEntry;
use guisu_core::path::AbsPath;
use std::fs;

/// Permission bit mask used when comparing POSIX modes.
///
/// The source file's mode carries the `S_IFREG` file-type bit (it is the raw
/// `PermissionsExt::mode()` from `std::fs::metadata`). The destination's mode
/// is masked to permission bits before comparison, so mask here too —
/// otherwise a regular `0o644` file would falsely compare unequal to its
/// `target_mode` of `0o100644` on every comparison.
pub const PERM_MASK: u32 = 0o777;

/// Outcome of comparing one target entry to its destination path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchResult {
    /// Destination matches target.
    Match,
    /// Destination is missing.
    Missing,
    /// Destination exists but content / mode / target differs.
    Modified,
}

/// Read the current content of a destination file.
///
/// `None` when the file does not exist.
///
/// The apply path needs the same content for the conflict detection and
/// for the comparison, and a dotfile can be large. Reading it once and
/// passing it around is cheaper than reading it again for each step.
///
/// # Errors
///
/// Returns an error if the file exists but cannot be read.
pub fn read_destination(dest_path: &AbsPath) -> Result<Option<Vec<u8>>> {
    match fs::read(dest_path.as_path()) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(crate::Error::FileRead {
            path: dest_path.as_path().to_path_buf(),
            source: e,
        }),
    }
}

/// Read symlink metadata, mapping "not found" to `None`.
fn destination_metadata(dest_path: &AbsPath) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(dest_path.as_path()) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(crate::Error::Metadata {
            path: dest_path.as_path().to_path_buf(),
            source,
        }),
    }
}

/// Compare one `TargetEntry` against the destination path on disk.
///
/// Returns `Match` if the entry would be a no-op for `apply`; any other
/// variant means `apply` would have to write something.
///
/// # Errors
///
/// Returns an error only for unexpected I/O / decrypt failures, not for the
/// "files differ" case (which is reported as `MatchResult::Modified`).
pub fn matches_dest(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    identities: &[guisu_crypto::Identity],
    fail_on_decrypt_error: bool,
) -> Result<MatchResult> {
    // Only regular files are compared by content; directories and symlinks
    // are inspected via metadata. Reading a directory as a file would fail.
    let content = match entry {
        TargetEntry::File { .. } => read_destination(dest_path)?,
        TargetEntry::Directory { .. } | TargetEntry::Symlink { .. } => None,
    };
    matches_dest_content(
        entry,
        dest_path,
        content.as_deref(),
        identities,
        fail_on_decrypt_error,
    )
}

/// Compare one `TargetEntry` against destination content that has already
/// been read.
///
/// `content` is the pre-read destination content for [`TargetEntry::File`]
/// entries, and `None` when the destination file does not exist. Directory
/// and symlink entries are compared from metadata on disk, so their
/// `content` argument is ignored and should be `None`.
///
/// # Errors
///
/// Returns an error only for unexpected I/O / decrypt failures, not for the
/// "files differ" case (which is reported as `MatchResult::Modified`).
#[allow(clippy::too_many_lines)]
#[cfg_attr(
    not(unix),
    expect(unused_variables, reason = "mode comparison only applies on Unix")
)]
pub fn matches_dest_content(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    content: Option<&[u8]>,
    identities: &[guisu_crypto::Identity],
    fail_on_decrypt_error: bool,
) -> Result<MatchResult> {
    match entry {
        TargetEntry::File {
            content: target,
            mode,
            ..
        } => {
            let Some(existing_content) = content else {
                return Ok(MatchResult::Missing);
            };

            let target_content_decrypted =
                decrypt_inline_age_values(target, identities, fail_on_decrypt_error)?;

            if existing_content != target_content_decrypted {
                return Ok(MatchResult::Modified);
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(target_mode) = mode
                    && let Ok(metadata) = fs::metadata(dest_path.as_path())
                {
                    let current_mode = metadata.permissions().mode() & PERM_MASK;
                    let target_mode_masked = *target_mode & PERM_MASK;
                    if current_mode != target_mode_masked {
                        return Ok(MatchResult::Modified);
                    }
                }
            }

            Ok(MatchResult::Match)
        }
        TargetEntry::Directory { mode, .. } => {
            // Existence and type are always compared. Directory modes are
            // *not* compared by default: the source walk never produces one
            // (git does not record directory permissions, so the source's
            // would-be mode is clone-environment noise), and `mode` arrives
            // as `None`. An explicit `.guisu/state.toml` `[mode]`
            // declaration is overlaid onto the entry before comparison, and
            // a declared directory's mode *is* drift-checked here.
            if !dest_path.as_path().exists() {
                return Ok(MatchResult::Missing);
            }
            if !dest_path.as_path().is_dir() {
                return Ok(MatchResult::Modified);
            }

            #[cfg(unix)]
            if let Some(target_mode) = mode {
                use std::os::unix::fs::PermissionsExt;
                let metadata =
                    fs::metadata(dest_path.as_path()).map_err(|source| crate::Error::Metadata {
                        path: dest_path.as_path().to_path_buf(),
                        source,
                    })?;
                let current_mode = metadata.permissions().mode() & PERM_MASK;
                if current_mode != target_mode & PERM_MASK {
                    return Ok(MatchResult::Modified);
                }
            }

            Ok(MatchResult::Match)
        }
        TargetEntry::Symlink { target, .. } => {
            let Some(metadata) = destination_metadata(dest_path)? else {
                return Ok(MatchResult::Missing);
            };
            if !metadata.file_type().is_symlink() {
                return Ok(MatchResult::Modified);
            }

            let existing_target = fs::read_link(dest_path.as_path()).map_err(|source| {
                crate::Error::Io(std::io::Error::new(
                    source.kind(),
                    format!(
                        "Failed to read symlink {}: {source}",
                        dest_path.as_path().display()
                    ),
                ))
            })?;
            if existing_target != target.as_path() {
                return Ok(MatchResult::Modified);
            }

            Ok(MatchResult::Match)
        }
    }
}

/// Decrypt any `age:base64...` inline values in a UTF-8 text file.
///
/// - If the content is not valid UTF-8, returns it unchanged (binary file).
/// - If the content has no inline encrypted values, returns it unchanged
///   (this includes text such as `image:` or `message:` that merely contains
///   the `age:` substring).
/// - If inline values exist and no identity is available, behaviour depends
///   on `fail_on_decrypt_error`.
/// - Otherwise the values are decrypted; on failure, behaviour depends on
///   `fail_on_decrypt_error`.
///
/// # Errors
///
/// Returns an error when `fail_on_decrypt_error` is `true` and inline
/// encrypted values could not be decrypted — either because the decryption
/// call failed, or because no identity was available at all. Non-UTF-8
/// content and content without inline encrypted values are short-circuited
/// and never produce errors.
///
/// An empty identity list is an error rather than a pass-through: writing
/// the ciphertext into the destination would deploy a file the consuming
/// application cannot read, while reporting success.
pub fn decrypt_inline_age_values(
    content: &[u8],
    identities: &[guisu_crypto::Identity],
    fail_on_decrypt_error: bool,
) -> Result<Vec<u8>> {
    let Ok(content_str) = std::str::from_utf8(content) else {
        return Ok(content.to_vec());
    };

    if !guisu_crypto::has_inline_encrypted_values(content_str) {
        return Ok(content.to_vec());
    }

    if identities.is_empty() {
        if !fail_on_decrypt_error {
            tracing::warn!(
                "No age identity available; inline age: values are left encrypted. \
                 Generate one with: guisu age generate"
            );
            return Ok(content.to_vec());
        }
        return Err(guisu_core::Error::InlineDecryption {
            message: "No age identity available to decrypt inline age: values.\n\
                      \n\
                      To fix this:\n\
                      1. Generate an identity:  guisu age generate\n\
                      2. Or point guisu at an existing one in .guisu.toml:\n\
                      \n\
                      [age]\n\
                      identity = \"~/.config/guisu/key.txt\""
                .to_owned(),
        });
    }

    if fail_on_decrypt_error {
        match guisu_crypto::decrypt_file_content_strict(content_str, identities) {
            Ok(decrypted) => Ok(decrypted.into_bytes()),
            Err(e) => Err(guisu_core::Error::InlineDecryption {
                message: format!(
                    "Failed to decrypt inline age values in file. \
                     This usually means the wrong identity was used or the encrypted value is corrupted. \
                     Error: {e}"
                ),
            }),
        }
    } else {
        match guisu_crypto::decrypt_file_content(content_str, identities) {
            Ok(decrypted) => Ok(decrypted.into_bytes()),
            Err(e) => {
                tracing::warn!(
                    "Failed to decrypt inline age values in file. \
                     Content will be returned with encrypted age: values intact. \
                     Error: {}",
                    e
                );
                Ok(content.to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[cfg(unix)]
    use guisu_core::path::RelPath;
    #[cfg(unix)]
    use tempfile::TempDir;

    #[cfg(unix)]
    fn abs_temp(temp: &TempDir) -> AbsPath {
        AbsPath::new(fs::canonicalize(temp.path()).expect("canonicalize temp dir"))
            .expect("absolute path")
    }

    #[cfg(unix)]
    fn rel(name: &str) -> RelPath {
        RelPath::new(std::path::PathBuf::from(name)).expect("relative path")
    }

    fn inline_value(identity: &guisu_crypto::Identity) -> String {
        guisu_crypto::encrypt_inline("s3cret", &[identity.to_public()])
            .expect("encryption should succeed")
    }

    #[test]
    fn strict_decrypt_rejects_wrong_identity() {
        let identity = guisu_crypto::Identity::generate();
        let wrong = guisu_crypto::Identity::generate();
        let encrypted = inline_value(&identity);
        let content = format!("password: {encrypted}\n");

        let result = decrypt_inline_age_values(content.as_bytes(), &[wrong], true);

        match result {
            Err(guisu_core::Error::InlineDecryption { message }) => {
                assert!(
                    message.contains("Failed to decrypt inline age values"),
                    "unexpected message: {message}"
                );
            }
            Err(other) => panic!("expected InlineDecryption, got {other}"),
            Ok(_) => panic!("expected strict decryption to fail with the wrong identity"),
        }
    }

    #[test]
    fn lenient_decrypt_preserves_ciphertext_on_wrong_identity() {
        let identity = guisu_crypto::Identity::generate();
        let wrong = guisu_crypto::Identity::generate();
        let encrypted = inline_value(&identity);
        let content = format!("password: {encrypted}\n");

        let result =
            decrypt_inline_age_values(content.as_bytes(), &[wrong], false).expect("lenient");

        assert_eq!(result.as_slice(), content.as_bytes());
    }

    #[test]
    fn text_that_only_contains_age_substring_is_unchanged() {
        let content = b"image:foo\n";

        let result = decrypt_inline_age_values(content, &[], true).expect("not encrypted");

        assert_eq!(result, content);
    }

    #[cfg(unix)]
    #[test]
    fn directory_match_checks_type_only() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("temp dir");
        let root = abs_temp(&temp);
        let path = root.join(&rel("managed"));
        fs::create_dir(path.as_path()).expect("create dir");
        fs::set_permissions(path.as_path(), fs::Permissions::from_mode(0o700))
            .expect("set permissions");

        // Directory modes are not compared: the destination keeps whatever
        // mode it has, whatever the (always-None) target mode says.
        let entry = TargetEntry::Directory {
            path: rel("managed"),
            mode: None,
        };
        assert_eq!(
            matches_dest(&entry, &path, &[], true).expect("compare"),
            MatchResult::Match
        );

        let missing_path = root.join(&rel("absent"));
        assert_eq!(
            matches_dest(&entry, &missing_path, &[], true).expect("compare"),
            MatchResult::Missing
        );

        fs::write(root.join(&rel("regular")).as_path(), b"x").expect("write file");
        let regular_path = root.join(&rel("regular"));
        assert_eq!(
            matches_dest(&entry, &regular_path, &[], true).expect("compare"),
            MatchResult::Modified
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_match_checks_a_declared_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("temp dir");
        let root = abs_temp(&temp);
        let path = root.join(&rel("managed"));
        fs::create_dir(path.as_path()).expect("create dir");
        fs::set_permissions(path.as_path(), fs::Permissions::from_mode(0o755))
            .expect("set permissions");

        // A declared `[mode]` is overlaid onto the entry before comparison,
        // so a destination that disagrees with the declaration is drift.
        let entry = TargetEntry::Directory {
            path: rel("managed"),
            mode: Some(0o700),
        };
        assert_eq!(
            matches_dest(&entry, &path, &[], true).expect("compare"),
            MatchResult::Modified
        );

        fs::set_permissions(path.as_path(), fs::Permissions::from_mode(0o700))
            .expect("set permissions");
        assert_eq!(
            matches_dest(&entry, &path, &[], true).expect("compare"),
            MatchResult::Match
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_match_handles_dangling_targets() {
        let temp = TempDir::new().expect("temp dir");
        let root = abs_temp(&temp);
        let path = root.join(&rel("link"));
        std::os::unix::fs::symlink("does-not-exist", path.as_path()).expect("create symlink");

        let matching = TargetEntry::Symlink {
            path: rel("link"),
            target: std::path::PathBuf::from("does-not-exist"),
        };
        assert_eq!(
            matches_dest(&matching, &path, &[], true).expect("compare"),
            MatchResult::Match
        );

        let other = TargetEntry::Symlink {
            path: rel("link"),
            target: std::path::PathBuf::from("elsewhere"),
        };
        assert_eq!(
            matches_dest(&other, &path, &[], true).expect("compare"),
            MatchResult::Modified
        );

        let missing = TargetEntry::Symlink {
            path: rel("absent"),
            target: std::path::PathBuf::from("anything"),
        };
        let missing_path = root.join(&rel("absent"));
        assert_eq!(
            matches_dest(&missing, &missing_path, &[], true).expect("compare"),
            MatchResult::Missing
        );

        fs::write(root.join(&rel("regular")).as_path(), b"x").expect("write file");
        let regular_path = root.join(&rel("regular"));
        assert_eq!(
            matches_dest(&matching, &regular_path, &[], true).expect("compare"),
            MatchResult::Modified
        );
    }
}
