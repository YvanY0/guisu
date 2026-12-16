//! Backup capture for `guisu apply --backup`.
//!
//! A [`BackupSession`] records the state of destination paths before `apply`
//! modifies them. Each capture is persisted immediately to a per-run
//! directory under `${XDG_STATE_HOME}/guisu/backups`, so a crash part-way
//! through an apply still leaves a usable snapshot for `guisu undo`.
//!
//! The run manifest is JSON. Stored payloads live in sibling directories
//! (`files/` for single files, `trees/` for removed directory trees) and are
//! only ever referenced by run-relative paths that `undo` validates again
//! before touching the destination.

use anyhow::{Context, Result, anyhow, bail};
use guisu_core::path::AbsPath;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Name of the manifest file inside each backup run directory.
pub(crate) const MANIFEST_FILE: &str = "manifest.json";

/// Current manifest schema version.
const MANIFEST_VERSION: u32 = 1;

/// Default manifest schema version when a manifest omits the field.
fn default_manifest_version() -> u32 {
    MANIFEST_VERSION
}

/// Kind of a captured destination path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EntryKind {
    /// A regular file whose contents were copied into the run directory.
    File,
    /// A symlink, stored as its link target string.
    #[serde(alias = "link")]
    Symlink,
    /// A directory; a directory tree may also be stored.
    #[serde(alias = "dir")]
    Directory,
}

/// Backup manifest persisted per run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    /// Manifest schema version.
    #[serde(default = "default_manifest_version")]
    pub(crate) version: u32,
    /// Captured entries in capture order.
    pub(crate) entries: Vec<ManifestEntry>,
}

/// One captured destination path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ManifestEntry {
    /// Destination-relative path, `/`-separated.
    pub(crate) path: String,
    /// Whether the path existed before apply modified it.
    pub(crate) existed: bool,
    /// What kind of path existed; absent when `existed` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<EntryKind>,
    /// Unix permission bits for files and directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
    /// Run-relative path of a stored payload (file or directory tree).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stored_path: Option<String>,
    /// Link target string for a stored symlink.
    #[serde(default, alias = "target", skip_serializing_if = "Option::is_none")]
    pub(crate) link_target: Option<String>,
    /// Run-relative path of a stored directory tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tree_path: Option<String>,
}

/// Root directory containing all backup runs.
///
/// # Errors
///
/// Returns an error when the guisu state directory cannot be determined.
pub(crate) fn backups_root() -> Result<PathBuf> {
    let state_dir = guisu_config::dirs::state_dir()
        .ok_or_else(|| anyhow!("Could not determine the state directory for backups"))?;
    Ok(state_dir.join("backups"))
}

/// Path of the manifest inside `run_dir`.
pub(crate) fn manifest_path(run_dir: &Path) -> PathBuf {
    run_dir.join(MANIFEST_FILE)
}

/// Load and validate a run manifest.
///
/// # Errors
///
/// Returns an error if the manifest cannot be read, parsed, or has an
/// unsupported schema version.
pub(crate) fn load_manifest(run_dir: &Path) -> Result<Manifest> {
    let path = manifest_path(run_dir);
    let bytes = fs::read(&path)
        .with_context(|| format!("Failed to read backup manifest: {}", path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse backup manifest: {}", path.display()))?;
    if manifest.version != MANIFEST_VERSION {
        bail!(
            "Unsupported backup manifest version {} in {} (expected {MANIFEST_VERSION})",
            manifest.version,
            path.display()
        );
    }
    Ok(manifest)
}

/// Create a symlink at `link` pointing at `target`.
///
/// On Windows the link creation call depends on whether the target is a
/// directory; the target is resolved relative to the link's parent for that
/// check when it is not absolute.
///
/// # Errors
///
/// Returns an error if the operating system refuses to create the link.
pub(crate) fn create_symlink(target: &Path, link: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
            .with_context(|| format!("Failed to create symlink: {}", link.display()))
    }

    #[cfg(windows)]
    {
        let resolved = if target.is_absolute() {
            target.to_path_buf()
        } else {
            let parent = link.parent().unwrap_or_else(|| Path::new("."));
            parent.join(target)
        };
        let target_is_dir = fs::metadata(&resolved).is_ok_and(|metadata| metadata.is_dir());
        create_symlink_typed(target, link, target_is_dir)
    }
}

/// Create a symlink with an explicit target kind for Windows.
#[cfg(windows)]
fn create_symlink_typed(target: &Path, link: &Path, target_is_dir: bool) -> Result<()> {
    let result = if target_is_dir {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    };
    result.with_context(|| format!("Failed to create symlink: {}", link.display()))
}

/// Create a symlink with an explicit target kind for Windows.
#[cfg(unix)]
fn create_symlink_typed(target: &Path, link: &Path, _target_is_dir: bool) -> Result<()> {
    create_symlink(target, link)
}

/// A backup capture session for one apply run.
///
/// The run directory is created lazily on the first capture, so an apply
/// that changes nothing leaves no empty backup run behind.
#[derive(Debug)]
pub(crate) struct BackupSession {
    dest_root: PathBuf,
    backups_root: PathBuf,
    manifest: Manifest,
    captured: BTreeSet<String>,
    run_dir: Option<PathBuf>,
}

impl BackupSession {
    /// Create a session targeting `dest_root`.
    ///
    /// Refuses a state directory that resolves inside the destination root
    /// or the source tree, so backup payloads never land in either place. The
    /// exception is the home directory itself: it is the default destination,
    /// and the default XDG state directory lives under it.
    ///
    /// # Errors
    ///
    /// Returns an error if the destination root cannot be resolved, the
    /// state directory cannot be determined, or the backup root would live
    /// inside the destination or source tree.
    pub(crate) fn new(dest_root: &AbsPath, source_root: &Path) -> Result<Self> {
        let dest_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
            format!(
                "Failed to resolve destination root: {}",
                dest_root.as_path().display()
            )
        })?;
        let backups_root = backups_root()?;
        let backups_canon = canonicalize_lenient(&backups_root);
        let dest_canon = canonicalize_lenient(&dest_root);
        let dest_is_home =
            dirs::home_dir().is_some_and(|home| canonicalize_lenient(&home) == dest_canon);
        if backups_canon.starts_with(&dest_canon) && !dest_is_home {
            bail!(
                "Backup directory {} must not be inside the destination root {}",
                backups_root.display(),
                dest_root.display()
            );
        }
        let source_canon = canonicalize_lenient(source_root);
        if backups_canon.starts_with(&source_canon) {
            bail!(
                "Backup directory {} must not be inside the source tree {}",
                backups_root.display(),
                source_root.display()
            );
        }

        Ok(Self {
            dest_root,
            backups_root,
            manifest: Manifest {
                version: MANIFEST_VERSION,
                entries: Vec::new(),
            },
            captured: BTreeSet::new(),
            run_dir: None,
        })
    }

    /// Run directory once the first capture has created it.
    #[must_use]
    pub(crate) fn run_dir(&self) -> Option<&Path> {
        self.run_dir.as_deref()
    }

    /// Whether `path` lies lexically inside the destination root.
    #[must_use]
    pub(crate) fn contains_destination_path(&self, path: &Path) -> bool {
        let Ok(relative) = path.strip_prefix(&self.dest_root) else {
            return false;
        };
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
    }

    /// Capture `path` before apply modifies or removes it.
    ///
    /// A missing path is recorded with `existed = false` so `undo` knows to
    /// remove whatever apply creates there. Paths already captured in this
    /// run are skipped. When `recursive` is true and the path is a real
    /// directory, its tree is copied without following symlinks inside.
    ///
    /// # Errors
    ///
    /// Returns an error if the path escapes the destination root, is not
    /// valid UTF-8, has an unsupported file type, or cannot be read or
    /// written. The manifest is updated after every successful capture.
    pub(crate) fn capture(&mut self, path: &Path, recursive: bool) -> Result<()> {
        let relative_string = self.relative_path(path)?;
        if !self.captured.insert(relative_string.clone()) {
            return Ok(());
        }

        let run_dir = self.ensure_run_dir()?;
        let index = self
            .manifest
            .entries
            .len()
            .checked_add(1)
            .ok_or_else(|| anyhow!("Too many backup entries in one run"))?;
        let entry = capture_entry(&run_dir, index, path, &relative_string, recursive)?;
        self.manifest.entries.push(entry);
        self.write_manifest()?;
        Ok(())
    }

    /// Resolve a destination-relative path and verify its parent chain
    /// stays inside the destination root.
    fn relative_path(&self, path: &Path) -> Result<String> {
        let relative = path.strip_prefix(&self.dest_root).with_context(|| {
            format!(
                "Backup path {} is outside destination root {}",
                path.display(),
                self.dest_root.display()
            )
        })?;
        let mut parts = Vec::new();
        for component in relative.components() {
            match component {
                Component::Normal(part) => {
                    let part = part.to_str().ok_or_else(|| {
                        anyhow!(
                            "Backup path is not valid UTF-8 and cannot be recorded: {}",
                            path.display()
                        )
                    })?;
                    parts.push(part.to_owned());
                }
                _ => bail!(
                    "Backup path {} escapes or is not a normal relative path",
                    path.display()
                ),
            }
        }
        if parts.is_empty() {
            bail!(
                "Refusing to back up the destination root itself: {}",
                path.display()
            );
        }

        // A symlink's own target may point outside the destination root, but
        // its parent chain must not: operating through a symlinked parent that
        // escapes would back up data outside the managed tree.
        ensure_existing_ancestor_within(&self.dest_root, path)?;

        Ok(parts.join("/"))
    }

    /// Lazily create the run directory on the first capture.
    fn ensure_run_dir(&mut self) -> Result<PathBuf> {
        if let Some(existing) = &self.run_dir {
            return Ok(existing.clone());
        }

        fs::create_dir_all(&self.backups_root).with_context(|| {
            format!(
                "Failed to create backup root directory: {}",
                self.backups_root.display()
            )
        })?;

        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System clock is before the Unix epoch")?;
        let nanos = elapsed.as_nanos();

        for attempt in 0u32..1000 {
            let run_id = if attempt == 0 {
                format!("run-{nanos:020}")
            } else {
                format!("run-{nanos:020}-{attempt:03}")
            };
            let run_dir = self.backups_root.join(&run_id);
            match fs::create_dir(&run_dir) {
                Ok(()) => {
                    self.run_dir = Some(run_dir.clone());
                    return Ok(run_dir);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "Failed to create backup run directory: {}",
                            run_dir.display()
                        )
                    });
                }
            }
        }

        bail!(
            "Failed to allocate a unique backup run directory under {}",
            self.backups_root.display()
        )
    }

    /// Persist the manifest after a capture.
    fn write_manifest(&self) -> Result<()> {
        let run_dir = self
            .run_dir
            .as_ref()
            .ok_or_else(|| anyhow!("Backup run directory has not been created"))?;
        let bytes =
            serde_json::to_vec_pretty(&self.manifest).context("Failed to serialize manifest")?;
        let path = manifest_path(run_dir);
        fs::write(&path, bytes)
            .with_context(|| format!("Failed to write backup manifest: {}", path.display()))
    }
}

/// Build the manifest entry for one captured path.
fn capture_entry(
    run_dir: &Path,
    index: usize,
    path: &Path,
    relative_string: &str,
    recursive: bool,
) -> Result<ManifestEntry> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            let mode = permission_bits(&metadata);
            if file_type.is_symlink() {
                let target = fs::read_link(path)
                    .with_context(|| format!("Failed to read symlink: {}", path.display()))?;
                let target = target.to_str().ok_or_else(|| {
                    anyhow!(
                        "Symlink target is not valid UTF-8 and cannot be recorded: {}",
                        path.display()
                    )
                })?;
                Ok(ManifestEntry {
                    path: relative_string.to_owned(),
                    existed: true,
                    kind: Some(EntryKind::Symlink),
                    mode: None,
                    stored_path: None,
                    link_target: Some(target.to_owned()),
                    tree_path: None,
                })
            } else if file_type.is_file() {
                let files_dir = run_dir.join("files");
                fs::create_dir_all(&files_dir).with_context(|| {
                    format!(
                        "Failed to create backup files directory: {}",
                        files_dir.display()
                    )
                })?;
                let stored_relative = format!("files/{index:04}");
                let stored_path = run_dir.join(&stored_relative);
                copy_file(path, &stored_path, mode)?;
                Ok(ManifestEntry {
                    path: relative_string.to_owned(),
                    existed: true,
                    kind: Some(EntryKind::File),
                    mode,
                    stored_path: Some(stored_relative),
                    link_target: None,
                    tree_path: None,
                })
            } else if file_type.is_dir() {
                let tree_relative = if recursive {
                    let trees_dir = run_dir.join("trees");
                    fs::create_dir_all(&trees_dir).with_context(|| {
                        format!(
                            "Failed to create backup trees directory: {}",
                            trees_dir.display()
                        )
                    })?;
                    let tree_relative = format!("trees/{index:04}");
                    let tree_path = run_dir.join(&tree_relative);
                    copy_tree(path, &tree_path)?;
                    Some(tree_relative)
                } else {
                    None
                };
                let (stored_path, tree_path) = match tree_relative {
                    Some(relative) => (Some(relative.clone()), Some(relative)),
                    None => (None, None),
                };
                Ok(ManifestEntry {
                    path: relative_string.to_owned(),
                    existed: true,
                    kind: Some(EntryKind::Directory),
                    mode,
                    stored_path,
                    link_target: None,
                    tree_path,
                })
            } else {
                bail!("Cannot back up {}: unsupported file type", path.display());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ManifestEntry {
            path: relative_string.to_owned(),
            existed: false,
            kind: None,
            mode: None,
            stored_path: None,
            link_target: None,
            tree_path: None,
        }),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to inspect backup path: {}", path.display()))
        }
    }
}

/// Copy a regular file into the backup run, preserving its Unix mode.
fn copy_file(source: &Path, destination: &Path, mode: Option<u32>) -> Result<()> {
    let bytes = fs::read(source)
        .with_context(|| format!("Failed to read file for backup: {}", source.display()))?;
    fs::write(destination, bytes)
        .with_context(|| format!("Failed to write backup file: {}", destination.display()))?;
    if let Some(mode) = mode {
        set_unix_mode(destination, mode)?;
    }
    Ok(())
}

/// Recursively copy a directory tree into the backup run without following
/// symlinks inside it.
fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("Failed to inspect backup source: {}", source.display()))?;
    let file_type = metadata.file_type();

    if file_type.is_symlink() {
        let target = fs::read_link(source).with_context(|| {
            format!(
                "Failed to read symlink in backup tree: {}",
                source.display()
            )
        })?;
        let target_is_dir = fs::metadata(source).is_ok_and(|resolved| resolved.is_dir());
        create_symlink_typed(&target, destination, target_is_dir).with_context(|| {
            format!(
                "Failed to copy symlink into backup tree: {}",
                source.display()
            )
        })?;
        return Ok(());
    }

    if file_type.is_file() {
        return copy_file(source, destination, permission_bits(&metadata));
    }

    if !file_type.is_dir() {
        bail!(
            "Cannot back up {}: unsupported file type inside directory tree",
            source.display()
        );
    }

    fs::create_dir_all(destination).with_context(|| {
        format!(
            "Failed to create backup tree directory: {}",
            destination.display()
        )
    })?;
    let mut children = Vec::new();
    for entry in fs::read_dir(source)
        .with_context(|| format!("Failed to read directory for backup: {}", source.display()))?
    {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read entry while backing up directory: {}",
                source.display()
            )
        })?;
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        let name = child.file_name().ok_or_else(|| {
            anyhow!(
                "Cannot back up path without a file name: {}",
                child.display()
            )
        })?;
        copy_tree(&child, &destination.join(name))?;
    }

    if let Some(mode) = permission_bits(&metadata) {
        set_unix_mode(destination, mode)?;
    }
    Ok(())
}

/// Verify that the nearest existing ancestor of `path` canonicalizes inside
/// `root`.
fn ensure_existing_ancestor_within(root: &Path, path: &Path) -> Result<()> {
    let mut ancestor = path.parent();
    while let Some(candidate) = ancestor {
        match fs::symlink_metadata(candidate) {
            Ok(_) => {
                let canonical = fs::canonicalize(candidate).with_context(|| {
                    format!(
                        "Failed to resolve backup path ancestor: {}",
                        candidate.display()
                    )
                })?;
                if !canonical.starts_with(root) {
                    bail!(
                        "Backup path {} escapes destination root {} via {}",
                        path.display(),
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
                        "Failed to inspect backup path ancestor: {}",
                        candidate.display()
                    )
                });
            }
        }
    }
    bail!(
        "Backup path {} escapes destination root {}",
        path.display(),
        root.display()
    );
}

/// Canonicalize `path`, tolerating components that do not exist yet by
/// resolving the longest existing ancestor and appending the rest.
fn canonicalize_lenient(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(current_dir) => current_dir.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    if let Ok(canonical) = fs::canonicalize(&absolute) {
        return canonical;
    }
    let mut missing = Vec::new();
    let mut current = absolute.as_path();
    loop {
        if let Ok(canonical) = fs::canonicalize(current) {
            let mut result = canonical;
            for component in missing.iter().rev() {
                result.push(component);
            }
            return result;
        }
        let Some(parent) = current.parent() else {
            return absolute;
        };
        let Some(name) = current.file_name() else {
            return absolute;
        };
        missing.push(name.to_os_string());
        current = parent;
    }
}

/// Unix permission bits for a metadata value, or `None` on other platforms.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "non-Unix builds return None from this helper"
)]
fn permission_bits(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o7777)
}

/// Unix permission bits for a metadata value, or `None` on other platforms.
#[cfg(not(unix))]
fn permission_bits(_metadata: &fs::Metadata) -> Option<u32> {
    None
}

/// Set Unix permission bits when `mode` is present; a no-op elsewhere.
#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

/// Set Unix permission bits when `mode` is present; a no-op elsewhere.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Unix variant returns errors; the signature stays uniform"
)]
fn set_unix_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}
