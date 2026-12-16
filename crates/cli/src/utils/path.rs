//! Path utility functions for consistent path resolution across commands
//!
//! This module provides extension traits for common path operations,
//! reducing code duplication and ensuring consistent path handling.

use anyhow::Context;
use guisu_core::path::AbsPath;
use std::path::{Component, Path, PathBuf};

/// Resolve a declared `.guisu/state.toml` path against the destination root.
///
/// Used for both the `[remove]` and `[mode]` tables. Declared paths are
/// dest-relative and may use a leading `~/` (or `~\` on Windows) as a
/// home-relative marker. The marker is stripped and the remainder is
/// resolved inside `dest_root`, never against the process's actual home
/// directory.
///
/// Rejects empty paths, bare `~`, absolute paths, and any lexical traversal
/// (`..`, root, or Windows prefix components) so a typo or malicious
/// `state.toml` cannot escape the destination tree.
///
/// # Errors
///
/// Returns an error when `declared` is empty, absolute, resolves to the
/// destination root itself, or contains a traversal component.
pub(crate) fn resolve_declared_path(
    dest_root: &AbsPath,
    declared: &str,
) -> anyhow::Result<AbsPath> {
    if declared.is_empty() {
        anyhow::bail!("declared path is empty; refusing to operate on the destination root");
    }

    let declared_path = Path::new(declared);
    if declared_path.is_absolute() {
        anyhow::bail!(
            "declared path '{}' is absolute; must be dest-relative (or start with '~')",
            declared_path.display()
        );
    }

    if declared == "~" {
        anyhow::bail!("declared path '~' is empty; refusing to operate on the destination root");
    }

    let remainder = if let Some(rest) = declared.strip_prefix("~/") {
        rest
    } else {
        #[cfg(windows)]
        if let Some(rest) = declared.strip_prefix("~\\") {
            rest
        } else {
            declared
        }
        #[cfg(not(windows))]
        {
            declared
        }
    };

    if remainder.is_empty() {
        anyhow::bail!(
            "declared path '{declared}' is empty; refusing to operate on the destination root"
        );
    }

    let relative = Path::new(remainder);
    if relative.is_absolute() {
        anyhow::bail!(
            "declared path '{declared}' is absolute; must be dest-relative (or start with '~')"
        );
    }

    let mut normalized = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                anyhow::bail!(
                    "declared path '{declared}' contains '..' and escapes the destination root"
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "declared path '{declared}' is absolute; must be dest-relative (or start with '~')"
                );
            }
            Component::CurDir => {}
        }
    }

    if normalized.as_os_str().is_empty() {
        anyhow::bail!(
            "declared path '{declared}' is empty; refusing to operate on the destination root"
        );
    }

    AbsPath::new(dest_root.as_path().join(normalized)).with_context(|| {
        format!(
            "declared path '{declared}' did not resolve to an absolute path under '{}'",
            dest_root.as_path().display()
        )
    })
}

/// Extension trait for source directory path operations
///
/// Provides convenient methods for resolving guisu-specific paths
/// relative to the source directory.
pub trait SourceDirExt {
    /// Get the `.guisu` directory path
    ///
    /// # Returns
    /// Path to `.guisu/` directory inside the source directory
    fn guisu_dir(&self) -> PathBuf;

    /// Get the hooks directory path
    ///
    /// # Returns
    /// Path to `.guisu/hooks/` directory
    fn hooks_dir(&self) -> PathBuf;

    /// Get the templates directory path
    ///
    /// # Returns
    /// Path to `.guisu/templates/` directory
    fn templates_dir(&self) -> PathBuf;
}

impl SourceDirExt for Path {
    fn guisu_dir(&self) -> PathBuf {
        self.join(".guisu")
    }

    fn hooks_dir(&self) -> PathBuf {
        self.guisu_dir().join("hooks")
    }

    fn templates_dir(&self) -> PathBuf {
        self.guisu_dir().join("templates")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::path::Path;

    #[test]
    fn test_guisu_dir() {
        let source = Path::new("/home/user/dotfiles");
        assert_eq!(source.guisu_dir(), Path::new("/home/user/dotfiles/.guisu"));
    }

    #[test]
    fn test_hooks_dir() {
        let source = Path::new("/home/user/dotfiles");
        assert_eq!(
            source.hooks_dir(),
            Path::new("/home/user/dotfiles/.guisu/hooks")
        );
    }

    #[test]
    fn test_templates_dir() {
        let source = Path::new("/home/user/dotfiles");
        assert_eq!(
            source.templates_dir(),
            Path::new("/home/user/dotfiles/.guisu/templates")
        );
    }

    #[test]
    fn test_relative_path() {
        let source = Path::new("dotfiles");
        assert_eq!(source.guisu_dir(), Path::new("dotfiles/.guisu"));
        assert_eq!(source.hooks_dir(), Path::new("dotfiles/.guisu/hooks"));
    }

    fn dest_root(path: &str) -> AbsPath {
        AbsPath::new(PathBuf::from(path)).unwrap()
    }

    #[test]
    fn resolve_declared_path_treats_tilde_as_dest_root_relative() {
        let root = dest_root("/custom/dest");
        let resolved = resolve_declared_path(&root, "~/.cache/foo").unwrap();
        assert_eq!(resolved.as_path(), Path::new("/custom/dest/.cache/foo"));

        let resolved = resolve_declared_path(&root, ".cache/foo").unwrap();
        assert_eq!(resolved.as_path(), Path::new("/custom/dest/.cache/foo"));
    }

    #[test]
    fn resolve_declared_path_rejects_empty_and_bare_tilde() {
        let root = dest_root("/custom/dest");
        for declared in ["", "~", "~/", "~//"] {
            assert!(
                resolve_declared_path(&root, declared).is_err(),
                "'{declared}' must be rejected"
            );
        }
    }

    #[test]
    fn resolve_declared_path_rejects_absolute_paths() {
        let root = dest_root("/custom/dest");
        let err = resolve_declared_path(&root, "/etc/passwd").unwrap_err();
        assert!(err.to_string().contains("is absolute"));
    }

    #[test]
    fn resolve_declared_path_rejects_traversal() {
        let root = dest_root("/custom/dest");
        for declared in [
            "../escape",
            "a/../../escape",
            "~/.cache/../../../etc/passwd",
        ] {
            let err = resolve_declared_path(&root, declared).unwrap_err();
            assert!(
                err.to_string().contains("..") || err.to_string().contains("escapes"),
                "unexpected error for '{declared}': {err}"
            );
        }
    }

    #[test]
    fn resolve_declared_path_rejects_dot_only() {
        let root = dest_root("/custom/dest");
        for declared in [".", "./", "~/."] {
            assert!(resolve_declared_path(&root, declared).is_err());
        }
    }
}
