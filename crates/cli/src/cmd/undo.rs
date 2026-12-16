//! Undo command implementation.
//!
//! Restores destination paths captured by `guisu apply --backup`. Each run
//! lives under `${XDG_STATE_HOME}/guisu/backups/<run-id>` with a JSON
//! manifest. Restore is deliberately conservative: extra files are never
//! deleted, a directory that would be replaced by a file or symlink is an
//! error, and non-empty directories created by apply are left in place with
//! a warning.

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tracing::warn;

use crate::backup::{
    EntryKind, Manifest, ManifestEntry, backups_root, create_symlink, load_manifest, manifest_path,
};
use crate::command::Command;
use crate::common::RuntimeContext;

/// Restore destination paths from a `guisu apply --backup` run.
#[derive(Args)]
pub struct UndoCommand {
    /// Backup run id to restore (defaults to the latest run with a manifest)
    pub run: Option<String>,

    /// Show planned restore actions without changing anything
    #[arg(short, long)]
    pub dry_run: bool,
}

impl Command for UndoCommand {
    type Output = ();

    fn execute(&self, context: &mut RuntimeContext) -> anyhow::Result<()> {
        let backups_root = backups_root()?;
        let run_id = select_run(&backups_root, self.run.as_deref())?;
        let run_dir = backups_root.join(&run_id);
        let run_root = fs::canonicalize(&run_dir).with_context(|| {
            format!(
                "Failed to resolve backup run directory: {}",
                run_dir.display()
            )
        })?;
        let manifest = load_manifest(&run_root)?;
        let dest_root = fs::canonicalize(context.dest_dir().as_path()).with_context(|| {
            format!(
                "Failed to resolve destination root: {}",
                context.dest_dir().as_path().display()
            )
        })?;

        // Validate the whole manifest before touching anything, so a crafted
        // or corrupted run cannot restore part of its entries and then fail on
        // a traversal path.
        validate_manifest(&manifest, &run_root, &dest_root)?;

        if self.dry_run {
            for entry in manifest.entries.iter().rev() {
                let plan = plan_entry(entry)?;
                println!("Would {plan}");
            }
            println!(
                "Dry run: would restore {} path(s) from backup run '{run_id}'",
                manifest.entries.len()
            );
            return Ok(());
        }

        // Restore in reverse capture order. Apply captures directories before
        // their children, so reverse order removes newly created files before
        // trying to remove the directory that now contains them.
        for entry in manifest.entries.iter().rev() {
            restore_entry(entry, &run_root, &dest_root).with_context(|| {
                format!(
                    "Failed to restore '{}' from backup run '{run_id}'",
                    entry.path
                )
            })?;
        }

        println!(
            "Restored {} path(s) from backup run '{run_id}'",
            manifest.entries.len()
        );
        Ok(())
    }
}

/// Select the run to restore, either the explicit id or the latest run with a
/// manifest under `backups_root`.
fn select_run(backups_root: &Path, requested: Option<&str>) -> Result<String> {
    if let Some(run) = requested {
        validate_run_id(run)?;
        let run_dir = backups_root.join(run);
        match fs::symlink_metadata(&run_dir) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => bail!(
                "Backup run '{run}' is not a directory under {}",
                backups_root.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "Backup run '{run}' not found under {}",
                backups_root.display()
            ),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect backup run directory: {}",
                        run_dir.display()
                    )
                });
            }
        }
        let manifest = manifest_path(&run_dir);
        if !manifest.is_file() {
            bail!("Backup run '{run}' has no manifest: {}", manifest.display());
        }
        return Ok(run.to_owned());
    }

    let entries = match fs::read_dir(backups_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "No backups found under {}. Run `guisu apply --backup` to create one.",
                backups_root.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to read backup directory: {}",
                    backups_root.display()
                )
            });
        }
    };

    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read an entry in backup directory: {}",
                backups_root.display()
            )
        })?;
        let file_type = entry.file_type().with_context(|| {
            format!(
                "Failed to inspect backup directory entry: {}",
                entry.path().display()
            )
        })?;
        if !file_type.is_dir() || !manifest_path(&entry.path()).is_file() {
            continue;
        }
        let name = entry.file_name().into_string().map_err(|name| {
            anyhow!(
                "Backup run directory name is not valid UTF-8: {}",
                PathBuf::from(name).display()
            )
        })?;
        candidates.push(name);
    }

    latest_run_id(candidates).ok_or_else(|| {
        anyhow!(
            "No backups found under {}. Run `guisu apply --backup` to create one.",
            backups_root.display()
        )
    })
}

/// Pick the lexicographically greatest run id; run ids are time-sortable.
fn latest_run_id<I>(candidates: I) -> Option<String>
where
    I: IntoIterator<Item = String>,
{
    candidates.into_iter().max()
}

/// Reject anything that is not a single run-id directory name.
fn validate_run_id(run: &str) -> Result<()> {
    if run.is_empty() {
        bail!("Invalid backup run id: empty value");
    }
    if run == "." || run == ".." {
        bail!("Invalid backup run id '{run}': must be a single directory name");
    }
    if run.contains('/') || run.contains('\\') {
        bail!("Invalid backup run id '{run}': must not contain path separators");
    }
    if Path::new(run).is_absolute() {
        bail!("Invalid backup run id '{run}': must not be an absolute path");
    }
    let mut components = Path::new(run).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("Invalid backup run id '{run}': must be a single directory name"),
    }
}

/// Validate a manifest-relative path: only normal components are allowed.
fn validate_manifest_path(path: &str) -> Result<PathBuf> {
    if path.is_empty() {
        bail!("Manifest path is empty");
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        bail!("Manifest path '{path}' is absolute");
    }
    let mut normalized = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {
                bail!("Manifest path '{path}' contains a '.' component");
            }
            Component::ParentDir => {
                bail!("Manifest path '{path}' contains '..' and is not allowed");
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("Manifest path '{path}' is absolute");
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        bail!("Manifest path '{path}' is empty");
    }
    Ok(normalized)
}

/// Validate every path and payload reference in the manifest before making
/// any changes.
fn validate_manifest(manifest: &Manifest, run_root: &Path, dest_root: &Path) -> Result<()> {
    for entry in &manifest.entries {
        let relative = validate_manifest_path(&entry.path)
            .with_context(|| format!("Invalid path in backup manifest: '{}'", entry.path))?;
        safe_destination_path(dest_root, &relative).with_context(|| {
            format!(
                "Invalid destination path '{}' in backup manifest",
                entry.path
            )
        })?;
        validate_entry_references(entry, run_root)?;
    }
    Ok(())
}

/// Check the stored payload referenced by an entry.
fn validate_entry_references(entry: &ManifestEntry, run_root: &Path) -> Result<()> {
    if !entry.existed {
        return Ok(());
    }
    let kind = entry.kind.ok_or_else(|| {
        anyhow!(
            "Backup entry '{}' is marked as existing but has no kind",
            entry.path
        )
    })?;
    match kind {
        EntryKind::File => {
            let stored = entry.stored_path.as_deref().ok_or_else(|| {
                anyhow!("Backup file entry '{}' is missing stored_path", entry.path)
            })?;
            let stored_path = stored_path_from_manifest(stored, run_root).with_context(|| {
                format!(
                    "Invalid stored_path '{stored}' for backup entry '{}'",
                    entry.path
                )
            })?;
            let metadata = fs::symlink_metadata(&stored_path).with_context(|| {
                format!(
                    "Backup file for '{}' is missing: {}",
                    entry.path,
                    stored_path.display()
                )
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                bail!(
                    "Backup file for '{}' is not a regular file: {}",
                    entry.path,
                    stored_path.display()
                );
            }
        }
        EntryKind::Directory => {
            let tree_payload = entry.tree_path.as_deref().or(entry.stored_path.as_deref());
            if let Some(tree) = tree_payload {
                let tree_path = stored_path_from_manifest(tree, run_root).with_context(|| {
                    format!(
                        "Invalid tree_path '{tree}' for backup entry '{}'",
                        entry.path
                    )
                })?;
                let metadata = fs::symlink_metadata(&tree_path).with_context(|| {
                    format!(
                        "Backup tree for '{}' is missing: {}",
                        entry.path,
                        tree_path.display()
                    )
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!(
                        "Backup tree for '{}' is not a directory: {}",
                        entry.path,
                        tree_path.display()
                    );
                }
            }
        }
        EntryKind::Symlink => {
            if entry.link_target.is_none() {
                bail!(
                    "Backup symlink entry '{}' is missing link_target",
                    entry.path
                );
            }
        }
    }
    Ok(())
}

/// Describe what a dry-run would do for one entry.
fn plan_entry(entry: &ManifestEntry) -> Result<String> {
    if !entry.existed {
        return Ok(format!("remove '{}'", entry.path));
    }
    let kind = entry
        .kind
        .ok_or_else(|| anyhow!("Backup entry '{}' has no kind", entry.path))?;
    match kind {
        EntryKind::File => Ok(format!("restore file '{}'", entry.path)),
        EntryKind::Symlink => {
            let target = entry.link_target.as_deref().ok_or_else(|| {
                anyhow!(
                    "Backup symlink entry '{}' is missing link_target",
                    entry.path
                )
            })?;
            Ok(format!("restore symlink '{}' -> {target}", entry.path))
        }
        EntryKind::Directory => Ok(format!("restore directory '{}'", entry.path)),
    }
}

/// Restore one manifest entry.
fn restore_entry(entry: &ManifestEntry, run_root: &Path, dest_root: &Path) -> Result<()> {
    let relative = validate_manifest_path(&entry.path)
        .with_context(|| format!("Invalid path in backup manifest: '{}'", entry.path))?;
    let dest_path = safe_destination_path(dest_root, &relative)?;
    if !entry.existed {
        return remove_created_path(&dest_path);
    }
    let kind = entry
        .kind
        .ok_or_else(|| anyhow!("Backup entry '{}' has no kind", entry.path))?;
    match kind {
        EntryKind::File => restore_file_entry(entry, run_root, &dest_path),
        EntryKind::Symlink => restore_symlink_entry(entry, &dest_path),
        EntryKind::Directory => restore_directory_entry(entry, run_root, dest_root, &dest_path),
    }
}

/// Restore a file entry from its stored payload.
fn restore_file_entry(entry: &ManifestEntry, run_root: &Path, dest_path: &Path) -> Result<()> {
    let stored = entry
        .stored_path
        .as_deref()
        .ok_or_else(|| anyhow!("Backup file entry '{}' is missing stored_path", entry.path))?;
    let stored_path = stored_path_from_manifest(stored, run_root)?;
    restore_file_from_stored(&stored_path, dest_path, entry.mode)
}

/// Restore a symlink entry from its recorded link target.
fn restore_symlink_entry(entry: &ManifestEntry, dest_path: &Path) -> Result<()> {
    let target = entry.link_target.as_deref().ok_or_else(|| {
        anyhow!(
            "Backup symlink entry '{}' is missing link_target",
            entry.path
        )
    })?;
    restore_symlink_from_target(target, dest_path)
}

/// Restore a directory entry, including its stored tree when present.
fn restore_directory_entry(
    entry: &ManifestEntry,
    run_root: &Path,
    dest_root: &Path,
    dest_path: &Path,
) -> Result<()> {
    prepare_directory(dest_path)?;
    let tree_payload = entry.tree_path.as_deref().or(entry.stored_path.as_deref());
    if let Some(tree) = tree_payload {
        let stored_tree = stored_path_from_manifest(tree, run_root)?;
        let metadata = fs::symlink_metadata(&stored_tree).with_context(|| {
            format!(
                "Backup tree for '{}' is missing: {}",
                entry.path,
                stored_tree.display()
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!(
                "Backup tree for '{}' is not a directory: {}",
                entry.path,
                stored_tree.display()
            );
        }
        restore_tree_from_backup(dest_root, &stored_tree, dest_path)?;
    }
    if let Some(mode) = entry.mode {
        set_unix_mode(dest_path, mode)?;
    }
    Ok(())
}

/// Resolve a manifest-relative path under the canonical backup run root and
/// verify its parent chain stays inside that root.
fn stored_path_from_manifest(relative_text: &str, run_root: &Path) -> Result<PathBuf> {
    let relative = validate_manifest_path(relative_text)?;
    let path = run_root.join(&relative);
    ensure_parent_within(run_root, &path, "backup run")?;
    Ok(path)
}

/// Validate a manifest-relative destination path and resolve it under the
/// canonical destination root, verifying its parent chain cannot escape via a
/// symlink.
fn safe_destination_path(dest_root: &Path, relative: &Path) -> Result<PathBuf> {
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            bail!("Refusing unsafe relative path '{}'", relative.display());
        }
    }
    let target = dest_root.join(relative);
    ensure_parent_within(dest_root, &target, "destination root")?;
    Ok(target)
}

/// Verify the nearest existing ancestor of `target` resolves inside `root`.
fn ensure_parent_within(root: &Path, target: &Path, root_label: &str) -> Result<()> {
    let mut ancestor = target.parent();
    while let Some(candidate) = ancestor {
        match fs::symlink_metadata(candidate) {
            Ok(_) => {
                let canonical = fs::canonicalize(candidate).with_context(|| {
                    format!(
                        "Failed to resolve parent directory: {}",
                        candidate.display()
                    )
                })?;
                if !canonical.starts_with(root) {
                    bail!(
                        "Path '{}' escapes {} '{}' via symlinked parent '{}'",
                        target.display(),
                        root_label,
                        root.display(),
                        candidate.display()
                    );
                }
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor = candidate.parent();
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect parent directory: {}",
                        candidate.display()
                    )
                });
            }
        }
    }
    bail!(
        "Path '{}' has no ancestor inside {} '{}'",
        target.display(),
        root_label,
        root.display()
    );
}

/// Remove a path that `apply` created (manifest entry had `existed = false`).
fn remove_created_path(dest_path: &Path) -> Result<()> {
    match fs::symlink_metadata(dest_path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                let mut entries = fs::read_dir(dest_path).with_context(|| {
                    format!(
                        "Failed to inspect directory during undo: {}",
                        dest_path.display()
                    )
                })?;
                if entries.next().is_some() {
                    warn!(
                        path = %dest_path.display(),
                        "Leaving non-empty directory in place during undo"
                    );
                    return Ok(());
                }
                fs::remove_dir(dest_path).with_context(|| {
                    format!("Failed to remove directory: {}", dest_path.display())
                })?;
                Ok(())
            } else {
                remove_file_or_symlink(dest_path)
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "Failed to inspect path during undo: {}",
                dest_path.display()
            )
        }),
    }
}

/// Remove a regular file or symlink at `path`; directories are refused.
fn remove_file_or_symlink(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to inspect path: {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        #[cfg(windows)]
        if fs::metadata(path).is_ok_and(|target| target.is_dir()) {
            return fs::remove_dir(path).with_context(|| {
                format!("Failed to remove directory symlink: {}", path.display())
            });
        }
        fs::remove_file(path)
            .with_context(|| format!("Failed to remove symlink: {}", path.display()))
    } else if metadata.is_dir() {
        bail!(
            "Refusing to remove directory where a file or symlink is expected: {}",
            path.display()
        );
    } else {
        fs::remove_file(path).with_context(|| format!("Failed to remove file: {}", path.display()))
    }
}

/// Ensure `dest_path` is a real directory, replacing files or symlinks.
fn prepare_directory(dest_path: &Path) -> Result<()> {
    match fs::symlink_metadata(dest_path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Ok(());
            }
            remove_file_or_symlink(dest_path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect destination directory: {}",
                    dest_path.display()
                )
            });
        }
    }
    fs::create_dir_all(dest_path)
        .with_context(|| format!("Failed to create directory: {}", dest_path.display()))
}

/// Restore one stored file into `dest_path`, replacing a file or symlink.
fn restore_file_from_stored(stored: &Path, dest_path: &Path, mode: Option<u32>) -> Result<()> {
    let stored_metadata = fs::symlink_metadata(stored)
        .with_context(|| format!("Failed to inspect stored backup file: {}", stored.display()))?;
    if stored_metadata.file_type().is_symlink() || !stored_metadata.is_file() {
        bail!(
            "Stored backup file is not a regular file: {}",
            stored.display()
        );
    }
    match fs::symlink_metadata(dest_path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                bail!(
                    "Cannot restore file '{}': destination path is a directory",
                    dest_path.display()
                );
            }
            remove_file_or_symlink(dest_path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect destination path: {}",
                    dest_path.display()
                )
            });
        }
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;
    }
    fs::copy(stored, dest_path).with_context(|| {
        format!(
            "Failed to copy backup file {} to {}",
            stored.display(),
            dest_path.display()
        )
    })?;
    let mode = mode.or_else(|| metadata_mode(&stored_metadata));
    if let Some(mode) = mode {
        set_unix_mode(dest_path, mode)?;
    }
    Ok(())
}

/// Restore a symlink with `target` at `dest_path`, replacing a file or symlink.
fn restore_symlink_from_target(target: &str, dest_path: &Path) -> Result<()> {
    match fs::symlink_metadata(dest_path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                bail!(
                    "Cannot restore symlink '{}': destination path is a directory",
                    dest_path.display()
                );
            }
            remove_file_or_symlink(dest_path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect destination path: {}",
                    dest_path.display()
                )
            });
        }
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;
    }
    create_symlink(Path::new(target), dest_path)
}

/// Recursively restore a stored directory tree into `dest_dir`.
///
/// Existing files and symlinks at matching paths are overwritten. Extra
/// destination entries that are not in the backup are left untouched.
fn restore_tree_from_backup(dest_root: &Path, stored_dir: &Path, dest_dir: &Path) -> Result<()> {
    let mut children = Vec::new();
    for entry in fs::read_dir(stored_dir).with_context(|| {
        format!(
            "Failed to read stored backup tree directory: {}",
            stored_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read an entry in stored backup tree: {}",
                stored_dir.display()
            )
        })?;
        children.push(entry.path());
    }
    children.sort();

    for stored_child in children {
        let name = stored_child.file_name().ok_or_else(|| {
            anyhow!(
                "Backup tree entry has no file name: {}",
                stored_child.display()
            )
        })?;
        let dest_child = dest_dir.join(name);
        ensure_parent_within(dest_root, &dest_child, "destination root").with_context(|| {
            format!(
                "Unsafe restore path while restoring backup tree: {}",
                dest_child.display()
            )
        })?;

        let metadata = fs::symlink_metadata(&stored_child).with_context(|| {
            format!(
                "Failed to inspect stored backup tree entry: {}",
                stored_child.display()
            )
        })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&stored_child).with_context(|| {
                format!(
                    "Failed to read symlink in stored backup tree: {}",
                    stored_child.display()
                )
            })?;
            let target = target.to_str().ok_or_else(|| {
                anyhow!(
                    "Stored symlink target is not valid UTF-8: {}",
                    stored_child.display()
                )
            })?;
            restore_symlink_from_target(target, &dest_child)
                .with_context(|| format!("Failed to restore symlink: {}", dest_child.display()))?;
        } else if file_type.is_file() {
            restore_file_from_stored(&stored_child, &dest_child, metadata_mode(&metadata))
                .with_context(|| format!("Failed to restore file: {}", dest_child.display()))?;
        } else if file_type.is_dir() {
            prepare_directory(&dest_child).with_context(|| {
                format!("Failed to prepare directory: {}", dest_child.display())
            })?;
            restore_tree_from_backup(dest_root, &stored_child, &dest_child)?;
        } else {
            bail!(
                "Unsupported file type in stored backup tree: {}",
                stored_child.display()
            );
        }
    }

    let root_metadata = fs::symlink_metadata(stored_dir).with_context(|| {
        format!(
            "Failed to inspect stored backup tree directory: {}",
            stored_dir.display()
        )
    })?;
    if let Some(mode) = metadata_mode(&root_metadata) {
        set_unix_mode(dest_dir, mode)?;
    }
    Ok(())
}

/// Unix permission bits from metadata, or `None` on other platforms.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "non-Unix builds return None from this helper"
)]
fn metadata_mode(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o7777)
}

/// Unix permission bits from metadata, or `None` on other platforms.
#[cfg(not(unix))]
fn metadata_mode(_metadata: &fs::Metadata) -> Option<u32> {
    None
}

/// Set Unix permissions on `path`.
#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

/// Set Unix permissions on `path`; a no-op on other platforms.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Unix variant returns errors; the signature stays uniform"
)]
fn set_unix_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validate_manifest_path_accepts_normal_relative_paths() {
        assert_eq!(
            validate_manifest_path("file.txt").unwrap(),
            PathBuf::from("file.txt")
        );
        assert_eq!(
            validate_manifest_path("a/b/c.txt").unwrap(),
            PathBuf::from("a/b/c.txt")
        );
    }

    #[test]
    fn validate_manifest_path_rejects_traversal_and_absolute_paths() {
        for path in [
            "",
            ".",
            "..",
            "../escape.txt",
            "a/../b",
            "./a",
            "/etc/passwd",
            "a//../b",
        ] {
            assert!(
                validate_manifest_path(path).is_err(),
                "manifest path {path:?} must be rejected"
            );
        }
    }

    #[test]
    fn validate_run_id_accepts_single_directory_name() {
        assert!(validate_run_id("run-00000000000000000001").is_ok());
        assert!(validate_run_id("custom-run").is_ok());
    }

    #[test]
    fn validate_run_id_rejects_invalid_names() {
        for run in [
            "",
            ".",
            "..",
            "../escape",
            "run/child",
            "run\\child",
            "/absolute",
            "run/",
        ] {
            assert!(
                validate_run_id(run).is_err(),
                "run id {run:?} must be rejected"
            );
        }
    }

    #[test]
    fn latest_run_id_selects_lexicographic_maximum() {
        assert_eq!(latest_run_id(Vec::<String>::new()), None);
        assert_eq!(
            latest_run_id(vec![
                "run-00000000000000000001".to_owned(),
                "run-00000000000000000003".to_owned(),
                "run-00000000000000000002".to_owned(),
            ]),
            Some("run-00000000000000000003".to_owned())
        );
        assert_eq!(
            latest_run_id(vec![
                "run-00000000000000000003".to_owned(),
                "run-00000000000000000003-1".to_owned(),
            ]),
            Some("run-00000000000000000003-1".to_owned())
        );
    }

    #[test]
    fn select_run_ignores_directories_without_manifests() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("backups");
        fs::create_dir_all(root.join("run-00000000000000000001")).unwrap();
        fs::create_dir_all(root.join("run-00000000000000000002")).unwrap();
        fs::write(
            manifest_path(&root.join("run-00000000000000000001")),
            b"{\"version\":1,\"entries\":[]}",
        )
        .unwrap();

        assert_eq!(select_run(&root, None).unwrap(), "run-00000000000000000001");
        assert!(select_run(&root, Some("run-00000000000000000002")).is_err());
        assert!(select_run(&root, Some("../escape")).is_err());
    }
}
