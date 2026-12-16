//! State management for dotfiles
//!
//! Provides state tracking for source, target, destination, and persistent states.
//!
//! The persistence layer (the [`PersistentState`] trait and the
//! [`RedbPersistentState`](persistence::RedbPersistentState) implementation)
//! lives in the [`persistence`] submodule.

mod persistence;

use crate::attr::FileAttributes;
use crate::entry::{DestEntry, SourceEntry, TargetEntry};
use crate::processor::ContentProcessor;
use crate::system::System;
use guisu_core::path::{AbsPath, RelPath, SourceRelPath};
use guisu_core::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use walkdir::WalkDir;

// Re-exports so callers can keep addressing the persistence API at
// `crate::state::*` without churning their imports.
pub use persistence::{
    CONFIG_METADATA_BUCKET, ENTRY_STATE_BUCKET, HOOK_STATE_BUCKET, PersistentState,
    PersistentStateVisitor, RedbPersistentState, hash_data,
};

/// Custom serde module for `SystemTime` serialization
mod systemtime_serde {
    use super::{Deserialize, Deserializer, Duration, Serializer, SystemTime, UNIX_EPOCH};

    // This signature is required by serde's `#[serde(with)]` attribute
    #[allow(clippy::ref_option)]
    pub fn serialize<S>(
        time: &Option<SystemTime>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match time {
            Some(t) => {
                let duration = t
                    .duration_since(UNIX_EPOCH)
                    .map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(&duration.as_secs())
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Option<SystemTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let secs: Option<u64> = Option::deserialize(deserializer)?;
        Ok(secs.map(|s| UNIX_EPOCH + Duration::from_secs(s)))
    }
}

/// State tracking for hook execution
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookState {
    /// Last time hooks were executed
    #[serde(with = "systemtime_serde")]
    pub last_executed: Option<std::time::SystemTime>,
    /// blake3 hash of the hooks directory content (fixed 32-byte array)
    pub content_hash: Option<[u8; 32]>,
    /// Names of hooks that have been executed with mode=once
    /// These hooks will never be executed again unless state is reset
    #[serde(default)]
    pub once_executed: std::collections::HashSet<String>,
    /// Content hashes for hooks with mode=onchange
    /// Maps hook name to blake3 hash of its content (cmd or script, fixed 32-byte array)
    #[serde(default)]
    pub onchange_hashes: std::collections::HashMap<String, [u8; 32]>,
    /// Script content from the last run, per hook (for diff display)
    /// Maps hook name to rendered (template) or raw (plain) script content.
    /// Field name kept for state-DB compatibility.
    #[serde(default)]
    pub onchange_rendered: std::collections::HashMap<String, String>,
    /// Snapshot of hooks from last execution (for diff display)
    #[serde(default)]
    pub last_collections: Option<crate::hooks::config::HookCollections>,
}

impl HookState {
    /// Create new hook state
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_executed: None,
            content_hash: None,
            once_executed: std::collections::HashSet::new(),
            onchange_hashes: std::collections::HashMap::new(),
            onchange_rendered: std::collections::HashMap::new(),
            last_collections: None,
        }
    }

    /// Check if a hook with mode=once has already been executed
    #[must_use]
    pub fn has_executed_once(&self, hook_name: &str) -> bool {
        self.once_executed.contains(hook_name)
    }

    /// Mark a hook with mode=once as executed
    pub fn mark_executed_once(&mut self, hook_name: String) {
        self.once_executed.insert(hook_name);
    }

    /// Check if a hook's content has changed (for mode=onchange)
    ///
    /// Returns true if:
    /// - No hash is stored (first run)
    /// - The stored hash differs from the provided hash
    #[must_use]
    pub fn hook_content_changed(&self, hook_name: &str, content_hash: &[u8]) -> bool {
        match self.onchange_hashes.get(hook_name) {
            None => true, // First run
            Some(stored_hash) => !bool::from(stored_hash.ct_eq(content_hash)),
        }
    }

    /// Update the content hash for a hook with mode=onchange
    pub fn update_onchange_hash(&mut self, hook_name: String, content_hash: [u8; 32]) {
        self.onchange_hashes.insert(hook_name, content_hash);
    }

    /// Update the script content recorded for a hook (for diff display)
    pub fn update_onchange_rendered(&mut self, hook_name: String, rendered_content: String) {
        self.onchange_rendered.insert(hook_name, rendered_content);
    }

    /// Update the state from a hooks directory
    ///
    /// This computes a hash of all files in the hooks directory and updates
    /// the `last_executed` timestamp.
    /// Optionally saves the current hook collections for diff display.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory hash cannot be computed (e.g., I/O error, permission denied)
    pub fn update(&mut self, hooks_dir: &Path) -> Result<()> {
        self.content_hash = Some(Self::compute_directory_hash(hooks_dir)?);
        self.last_executed = Some(std::time::SystemTime::now());
        Ok(())
    }

    /// Update state and save current hook collections
    ///
    /// # Errors
    ///
    /// Returns an error if the directory hash cannot be computed (e.g., I/O error, permission denied)
    pub fn update_with_collections(
        &mut self,
        hooks_dir: &Path,
        collections: crate::hooks::config::HookCollections,
    ) -> Result<()> {
        self.content_hash = Some(Self::compute_directory_hash(hooks_dir)?);
        self.last_executed = Some(std::time::SystemTime::now());
        self.last_collections = Some(collections);
        Ok(())
    }

    /// Check if hooks directory has changed
    ///
    /// Compares the current directory hash with the stored hash.
    /// Returns true if:
    /// - The directory doesn't exist
    /// - No hash is stored (first run)
    /// - The hash has changed
    ///
    /// # Errors
    ///
    /// Returns an error if the directory hash cannot be computed (e.g., I/O error, permission denied)
    pub fn has_changed(&self, hooks_dir: &Path) -> Result<bool> {
        // If directory doesn't exist, consider it unchanged
        if !hooks_dir.exists() {
            return Ok(false);
        }

        // If we have no stored hash, consider it changed (first run)
        let Some(stored_hash) = &self.content_hash else {
            return Ok(true);
        };

        // Compute current hash and compare using constant-time comparison
        // to prevent timing side-channel attacks
        let current_hash = Self::compute_directory_hash(hooks_dir)?;
        Ok(!bool::from(current_hash.ct_eq(stored_hash)))
    }

    /// Compute a hash of all files in a directory
    ///
    /// This creates a combined hash by:
    /// 1. Collecting all file paths (sequential - required by `WalkDir`)
    /// 2. Reading files and computing hashes in parallel
    /// 3. Sorting by path for deterministic ordering
    /// 4. Computing a final combined hash
    fn compute_directory_hash(dir: &Path) -> Result<[u8; 32]> {
        use rayon::prelude::*;

        // First pass: collect all file paths (must be sequential due to WalkDir)
        let file_paths: Vec<std::path::PathBuf> = WalkDir::new(dir)
            .follow_links(false)
            .into_iter()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.path().to_path_buf())
            .collect();

        // Second pass: parallel processing of files (read + hash)
        // This is where the performance benefit comes from for large hook directories
        let file_hashes: Result<Vec<(String, [u8; 32])>> = file_paths
            .par_iter()
            .map(|path| {
                // Get relative path
                let rel_path = path
                    .strip_prefix(dir)
                    .map_err(|_| {
                        Error::invalid_config(format!(
                            "Invalid path in hooks directory: {}",
                            path.display()
                        ))
                    })?
                    .to_string_lossy()
                    .to_string();

                // Read file content and compute hash
                let content = fs::read(path).map_err(|e| {
                    Error::invalid_config(format!(
                        "Failed to read hook file {}: {}",
                        path.display(),
                        e
                    ))
                })?;

                let file_hash = hash_data(&content);
                Ok((rel_path, file_hash))
            })
            .collect();

        let mut file_hashes = file_hashes?;

        // Sort by path for deterministic hashing
        file_hashes.sort_by(|a, b| a.0.cmp(&b.0));

        // Combine all hashes into a single hash using blake3
        let mut hasher = blake3::Hasher::new();
        for (path, hash) in file_hashes {
            hasher.update(path.as_bytes());
            hasher.update(&hash);
        }

        Ok(*hasher.finalize().as_bytes())
    }

    /// Serialize to bytes for database storage
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (e.g., encoding error)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| Error::StateSerialization {
            type_name: "HookState",
            operation: "to_allocvec",
            source: Box::new(e),
        })
    }

    /// Deserialize from bytes
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

impl Default for HookState {
    fn default() -> Self {
        Self::new()
    }
}

/// Hook state persistence wrapper
pub struct HookStatePersistence<'a, T: PersistentState + ?Sized> {
    db: &'a mut T,
}

impl<'a, T: PersistentState + ?Sized> HookStatePersistence<'a, T> {
    /// Create new hook state persistence
    #[must_use]
    pub fn new(db: &'a mut T) -> Self {
        Self { db }
    }

    /// Load hook state from database
    ///
    /// Returns a new `HookState` if no state is stored or if deserialization fails
    /// (e.g., when schema has changed).
    ///
    /// # Errors
    ///
    /// Returns an error if the state cannot be loaded from the database (e.g., database error)
    pub fn load(&mut self) -> Result<HookState> {
        const HOOK_STATE_KEY: &[u8] = b"hooks";

        match self.db.get(HOOK_STATE_BUCKET, HOOK_STATE_KEY)? {
            Some(bytes) => {
                // Try to deserialize, but if it fails (e.g., bincode→postcard migration), reset state
                Ok(HookState::from_bytes(&bytes).unwrap_or_else(|| {
                    tracing::warn!("Failed to deserialize hook state (possibly due to schema change), creating new state");
                    let _ = self.db.delete(HOOK_STATE_BUCKET, HOOK_STATE_KEY);
                    HookState::new()
                }))
            }
            None => Ok(HookState::new()),
        }
    }

    /// Save hook state to database
    ///
    /// # Errors
    ///
    /// Returns an error if the state cannot be serialized or saved (e.g., serialization error, database error)
    pub fn save(&mut self, state: &HookState) -> Result<()> {
        const HOOK_STATE_KEY: &[u8] = b"hooks";

        let bytes = state.to_bytes()?;
        self.db.set(HOOK_STATE_BUCKET, HOOK_STATE_KEY, &bytes)?;
        Ok(())
    }
}

/// State of destination directory (actual files on disk)
#[derive(Debug)]
pub struct DestinationState {
    /// Root directory (typically home directory)
    root: AbsPath,

    /// Cached entries
    cache: HashMap<RelPath, DestEntry>,
}

impl DestinationState {
    /// Create a new destination state
    #[must_use]
    pub fn new(root: AbsPath) -> Self {
        Self {
            root,
            cache: HashMap::new(),
        }
    }

    /// Get the root directory
    #[must_use]
    pub fn root(&self) -> &AbsPath {
        &self.root
    }

    /// Read the current state of a file from the filesystem
    ///
    /// This reads the actual file and caches the result.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read from the filesystem (e.g., permission denied, I/O error)
    pub fn read<S: System>(&mut self, path: &RelPath, system: &S) -> Result<&DestEntry> {
        match self.cache.entry(path.clone()) {
            Entry::Occupied(occupied) => Ok(occupied.into_mut()),
            Entry::Vacant(vacant) => {
                let abs_path = self.root.join(path);
                let entry = Self::read_entry(path, &abs_path, system)?;
                Ok(vacant.insert(entry))
            }
        }
    }

    /// Read the current state of a file without caching it.
    ///
    /// The cached [`DestinationState::read`] is for callers that look the
    /// same path up repeatedly. In a pass over distinct paths the cache
    /// only adds a lookup, and sharing one cache between threads means
    /// holding a lock across the file read.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read from the filesystem (e.g., permission denied, I/O error)
    pub fn read_uncached<S: System>(&self, path: &RelPath, system: &S) -> Result<DestEntry> {
        let abs_path = self.root.join(path);
        Self::read_entry(path, &abs_path, system)
    }

    /// Extract file mode from metadata (Unix-specific)
    #[cfg(unix)]
    #[allow(clippy::unnecessary_wraps)]
    fn extract_mode(metadata: &std::fs::Metadata) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode())
    }

    /// Extract file mode from metadata (non-Unix always returns None)
    #[cfg(not(unix))]
    fn extract_mode(_metadata: &std::fs::Metadata) -> Option<u32> {
        None
    }

    /// Read an entry from the filesystem
    fn read_entry<S: System>(
        rel_path: &RelPath,
        abs_path: &AbsPath,
        system: &S,
    ) -> Result<DestEntry> {
        if !system.exists(abs_path) {
            return Ok(DestEntry::missing(rel_path.clone()));
        }

        // Read the metadata of the link itself, not of what it points at.
        // `fs::metadata` follows symlinks, so `is_symlink()` would always be
        // false and every symlinked dotfile would be misread as a regular
        // file.
        let metadata = system.symlink_metadata(abs_path)?;

        if metadata.file_type().is_symlink() {
            let target = system.read_link(abs_path)?;
            Ok(DestEntry::symlink(rel_path.clone(), target))
        } else if metadata.is_dir() {
            let mode = Self::extract_mode(&metadata);
            Ok(DestEntry::directory(rel_path.clone(), mode))
        } else {
            let content = system.read_file(abs_path)?;
            let mode = Self::extract_mode(&metadata);
            Ok(DestEntry::file(rel_path.clone(), content, mode))
        }
    }

    /// Get a cached entry
    #[must_use]
    pub fn get(&self, path: &RelPath) -> Option<&DestEntry> {
        self.cache.get(path)
    }

    /// Clear the cache
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }
}

/// Metadata configuration from .guisu/metadata.toml
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Files that should only be created once and not tracked afterwards
    #[serde(default, rename = "create-once")]
    pub create_once: CreateOnceConfig,

    /// Dest paths to remove on apply. Each entry is a dest-relative path
    /// (e.g. `~/.cache/foo`) that `apply` will `rm` if it exists.
    #[serde(default, rename = "remove")]
    pub remove: RemoveConfig,

    /// Explicit permission modes for specific dest paths. Each key is a
    /// dest-relative path (with the same `~/` convention as `remove`), each
    /// value an octal permission string (`"700"`, `"600"`, …). Declared
    /// paths — files or directories — are chmod-ed by `apply` and checked
    /// by `diff`/`status`/`verify`. Undeclared paths keep the default
    /// behaviour: files take the source mode, directories are not managed.
    #[serde(default)]
    pub mode: ModeConfig,
}

/// Configuration for create-once files
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOnceConfig {
    /// List of file paths (relative to destination) that should only be created once
    #[serde(default)]
    pub files: HashSet<String>,
}

/// Configuration for paths to remove on apply
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveConfig {
    /// Dest paths (relative to destination) that `apply` should remove
    #[serde(default)]
    pub paths: HashSet<String>,
}

/// Explicit mode declarations for specific dest paths
///
/// Keys are dest-relative paths (with the same `~/` prefix convention as
/// `[remove]`), values are octal permission strings such as `"700"`. The
/// leading `~/` is a marker for the destination root, so `"~/.ssh"` and
/// `".ssh"` name the same path; lookups accept either form.
/// A `BTreeMap` keeps iteration deterministic (sorted by path), which the
/// `clippy::iter_over_hash_type` policy requires for user-visible loops.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeConfig {
    /// Dest path → octal mode string (e.g. `"~/.ssh" = "700"`)
    #[serde(flatten)]
    pub entries: std::collections::BTreeMap<String, String>,
}

impl ModeConfig {
    /// Look up the declared mode for a dest path, parsed from octal.
    ///
    /// `path` is a dest-relative target path (as carried by
    /// `TargetEntry::path`). A leading `~/` on either the query or the
    /// declared key is ignored, so `.ssh`, `~/.ssh`, and a key written as
    /// `~/.ssh` all resolve to the same entry.
    ///
    /// Returns `None` when the path is not declared. An unparsable mode
    /// string is a configuration error and is surfaced as such rather than
    /// silently skipped.
    ///
    /// # Errors
    ///
    /// Returns an error if the declared mode is not a valid octal number
    /// or exceeds `0o7777`.
    pub fn mode_for(&self, path: &str) -> Result<Option<u32>> {
        let bare = path.strip_prefix("~/").unwrap_or(path);
        let lookup = |key: &str| self.entries.get(key).map(String::as_str);
        if let Some(text) = lookup(bare).or_else(|| lookup(&format!("~/{bare}"))) {
            return parse_mode(text).map(Some);
        }
        Ok(None)
    }

    /// Iterate over declared `(path, parsed mode)` pairs in sorted order.
    ///
    /// Keys are returned as written in `state.toml` (`~/.ssh` stays
    /// tilde-prefixed); resolve them against the destination root before
    /// use.
    ///
    /// # Errors
    ///
    /// Returns an error if any declared mode string is invalid.
    #[expect(
        clippy::iter_not_returning_iterator,
        reason = "validation must happen up front, so the iterator is wrapped in Result"
    )]
    pub fn iter(&self) -> Result<impl Iterator<Item = (&str, u32)>> {
        let result: Result<Vec<_>> = self
            .entries
            .iter()
            .map(|(path, text)| parse_mode(text).map(|mode| (path.as_str(), mode)))
            .collect();
        result.map(std::iter::IntoIterator::into_iter)
    }

    /// Check whether a dest path has a declared mode
    ///
    /// Accepts both the bare and the `~/`-prefixed forms (see
    /// [`ModeConfig::mode_for`]).
    #[must_use]
    pub fn contains(&self, path: &str) -> bool {
        let bare = path.strip_prefix("~/").unwrap_or(path);
        self.entries
            .keys()
            .any(|key| key.strip_prefix("~/").unwrap_or(key) == bare)
    }
}

/// Parse an octal mode string (`"700"`, `"640"`, …) into permission bits.
///
/// Accepts an optional `0o`/`0O` prefix. Values above `0o7777` are rejected:
/// setuid/setgid/sticky bits are allowed deliberately (a declared mode is an
/// explicit user decision), but anything wider is a typo.
fn parse_mode(text: &str) -> Result<u32> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    u32::from_str_radix(digits, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
        .ok_or_else(|| {
            Error::invalid_config(format!(
                "Invalid mode '{text}' in .guisu/state.toml [mode]: expected octal digits, at most 7777"
            ))
        })
}

impl RemoveConfig {
    /// Add a path to the remove set
    pub fn add(&mut self, path: String) {
        self.paths.insert(path);
    }

    /// Iterate over the configured paths
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.paths.iter().map(String::as_str)
    }

    /// Check whether the given dest path is scheduled for removal
    #[must_use]
    pub fn contains(&self, path: &str) -> bool {
        self.paths.contains(path)
    }
}

impl Metadata {
    /// Load state from `.guisu/state.toml`
    ///
    /// # Errors
    ///
    /// Returns an error if the state file cannot be read or parsed (e.g., file not found, permission denied, invalid TOML syntax)
    pub fn load(source_dir: &Path) -> Result<Self> {
        let metadata_path = source_dir.join(".guisu/state.toml");

        if !metadata_path.exists() {
            return Ok(Self::default());
        }

        // Make path absolute for better error messages
        let abs_metadata_path =
            fs::canonicalize(&metadata_path).unwrap_or_else(|_| metadata_path.clone());

        let content = fs::read_to_string(&metadata_path).map_err(|e| {
            // Try to convert to AbsPath for error message, but fall back to PathBuf if it fails
            let path = guisu_core::path::AbsPath::new(abs_metadata_path.clone()).map_or_else(
                |_| abs_metadata_path.clone(),
                |abs| abs.as_path().to_path_buf(),
            );
            Error::FileRead { path, source: e }
        })?;

        toml::from_str(&content)
            .map_err(|e| Error::invalid_config("Failed to parse .guisu/state.toml").with_source(e))
    }

    /// Save state to `.guisu/state.toml`
    ///
    /// # Errors
    ///
    /// Returns an error if the state file cannot be written (e.g., permission denied, disk full, serialization error)
    pub fn save(&self, source_dir: &Path) -> Result<()> {
        let guisu_dir = source_dir.join(".guisu");

        // Make paths absolute for better error messages
        let abs_guisu_dir =
            fs::canonicalize(source_dir).map_or_else(|_| guisu_dir.clone(), |p| p.join(".guisu"));

        // Create .guisu directory if it doesn't exist
        if !guisu_dir.exists() {
            fs::create_dir_all(&guisu_dir).map_err(|e| {
                // Try to convert to AbsPath for error message, but fall back to PathBuf if it fails
                let path = guisu_core::path::AbsPath::new(abs_guisu_dir.clone())
                    .map_or_else(|_| abs_guisu_dir.clone(), |abs| abs.as_path().to_path_buf());
                Error::DirectoryCreate { path, source: e }
            })?;
        }

        let metadata_path = guisu_dir.join("state.toml");
        let abs_metadata_path = abs_guisu_dir.join("state.toml");

        let content = toml::to_string_pretty(self)
            .map_err(|e| Error::invalid_config("Failed to serialize metadata").with_source(e))?;

        fs::write(&metadata_path, content).map_err(|e| {
            // Try to convert to AbsPath for error message, but fall back to PathBuf if it fails
            let path = guisu_core::path::AbsPath::new(abs_metadata_path.clone()).map_or_else(
                |_| abs_metadata_path.clone(),
                |abs| abs.as_path().to_path_buf(),
            );
            Error::FileWrite { path, source: e }
        })?;

        Ok(())
    }

    /// Add a file to the create-once list
    pub fn add_create_once(&mut self, file_path: String) {
        self.create_once.files.insert(file_path);
    }

    /// Check if a file is in the create-once list
    #[must_use]
    pub fn is_create_once(&self, file_path: &str) -> bool {
        self.create_once.files.contains(file_path)
    }

    /// Remove a file from the create-once list
    pub fn remove_create_once(&mut self, file_path: &str) -> bool {
        self.create_once.files.remove(file_path)
    }
}

/// State of source directory (files in the guisu repository)
///
/// Tracks all files in the source directory with their attributes and target paths.
#[derive(Debug)]
pub struct SourceState {
    /// Root directory of the source files
    root: AbsPath,

    /// Map of target paths to source entries
    entries: HashMap<RelPath, SourceEntry>,
}

impl SourceState {
    /// Read the source state from a directory
    ///
    /// Preserves original filenames and uses file extensions and permissions.
    ///
    /// # Arguments
    ///
    /// * `root` - The root directory to read from
    /// * `matcher` - Optional ignore matcher to filter files
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read or files cannot be processed (e.g., permission denied, I/O error, invalid attributes)
    pub fn read(root: AbsPath) -> Result<Self> {
        Self::read_with_matcher(root, None)
    }

    /// Read the source state from a directory with ignore matcher
    ///
    /// This version allows filtering files using an `IgnoreMatcher`.
    ///
    /// # Arguments
    ///
    /// * `root` - The root directory to read from
    /// * `matcher` - Optional ignore matcher to filter files based on patterns
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read or files cannot be processed (e.g., permission denied, I/O error, invalid attributes, invalid path structure)
    #[allow(clippy::too_many_lines)]
    pub fn read_with_matcher(
        root: AbsPath,
        matcher: Option<&guisu_config::IgnoreMatcher>,
    ) -> Result<Self> {
        use rayon::prelude::*;

        #[derive(Clone, Copy)]
        enum WalkedKind {
            File,
            Directory,
            Symlink,
        }

        let root_path = root.as_path();

        // First, collect all supported paths (WalkDir must be sequential).
        // Note: With rootEntry enforced (defaults to "home"), all dotfiles are
        // in a subdirectory, so we don't need to skip .git, .guisu, etc.
        let mut walked: Vec<(std::path::PathBuf, WalkedKind)> = Vec::new();
        for entry in WalkDir::new(root_path)
            .follow_links(false)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            let path = entry.path();

            // Skip the root directory itself
            if path == root_path {
                continue;
            }

            let file_type = entry.file_type();
            let kind = if file_type.is_dir() {
                WalkedKind::Directory
            } else if file_type.is_symlink() {
                WalkedKind::Symlink
            } else if file_type.is_file() {
                WalkedKind::File
            } else {
                // Unsupported entry types (fifos, sockets, devices) are skipped.
                continue;
            };

            // Apply ignore matcher if provided
            if let Some(matcher) = matcher
                && let Ok(rel_path) = path.strip_prefix(root_path)
                && matcher.is_ignored(rel_path, matches!(kind, WalkedKind::Directory))
            {
                continue;
            }

            walked.push((path.to_path_buf(), kind));
        }

        // WalkDir's traversal order depends on the filesystem's directory
        // iteration order. Sorting makes entry processing and error reporting
        // deterministic.
        walked.sort_by(|a, b| a.0.cmp(&b.0));

        // Now process all entries in parallel (metadata reading + attribute parsing)
        // Pre-wrap root_path in Arc to avoid cloning in parallel error paths
        let root_path_arc = Arc::new(root_path.to_path_buf());

        let entries: Result<Vec<_>> = walked
            .par_iter()
            .map(|(path, kind)| {
                // Get relative path from root
                let rel_path =
                    path.strip_prefix(root_path)
                        .map_err(|_| Error::InvalidPathPrefix {
                            path: Arc::new(path.clone()),
                            base: Arc::clone(&root_path_arc),
                        })?;

                let source_rel_path = SourceRelPath::new(rel_path.to_path_buf())?;

                let file_name = path
                    .file_name()
                    .ok_or_else(|| {
                        Error::invalid_config(format!("Invalid path: {}", path.display()))
                    })?
                    .to_string_lossy();

                let target_path_for = |target_name: &str| -> Result<RelPath> {
                    let target_rel = if let Some(parent) = rel_path.parent() {
                        parent.join(target_name)
                    } else {
                        std::path::PathBuf::from(target_name)
                    };
                    RelPath::new(target_rel)
                };

                match kind {
                    WalkedKind::File => {
                        // Parse attributes from filename
                        #[cfg(unix)]
                        let permissions = {
                            use std::os::unix::fs::PermissionsExt;
                            let metadata =
                                std::fs::metadata(path).map_err(|e| Error::FileRead {
                                    path: root
                                        .join(&source_rel_path.to_rel_path())
                                        .as_path()
                                        .to_path_buf(),
                                    source: e,
                                })?;
                            Some(metadata.permissions().mode())
                        };

                        #[cfg(not(unix))]
                        let permissions = None;

                        let (attrs, target_name) =
                            FileAttributes::parse_from_source(&file_name, permissions);

                        let target_path = target_path_for(&target_name)?;

                        let source_entry = SourceEntry::File {
                            source_path: source_rel_path,
                            target_path: target_path.clone(),
                            attributes: attrs,
                        };

                        Ok((target_path, source_entry))
                    }

                    WalkedKind::Directory => {
                        // Directories don't carry template/encryption attributes
                        // and keep their original name. Their mode is not read
                        // from the source: git does not record directory
                        // permissions, so a freshly cloned working tree gets
                        // whatever mode the clone's umask produces. Treating
                        // that as authoritative would let `apply` widen (or
                        // narrow) destination modes based on clone noise, so
                        // directories are managed as structure only.
                        let attrs = FileAttributes {
                            is_template: false,
                            is_encrypted: false,
                            mode: None,
                        };

                        let target_path = target_path_for(&file_name)?;

                        let source_entry = SourceEntry::Directory {
                            source_path: source_rel_path,
                            target_path: target_path.clone(),
                            attributes: attrs,
                        };

                        Ok((target_path, source_entry))
                    }

                    WalkedKind::Symlink => {
                        // Never follow symlinks: record the link target as-is.
                        let link_target = std::fs::read_link(path).map_err(|source| {
                            Error::Io(std::io::Error::new(
                                source.kind(),
                                format!("Failed to read symlink {}: {source}", path.display()),
                            ))
                        })?;

                        let target_path = target_path_for(&file_name)?;

                        let source_entry = SourceEntry::Symlink {
                            source_path: source_rel_path,
                            target_path: target_path.clone(),
                            link_target,
                        };

                        Ok((target_path, source_entry))
                    }
                }
            })
            .collect();

        let mut entry_map = HashMap::new();
        for (target_path, source_entry) in entries? {
            entry_map.insert(target_path, source_entry);
        }

        Ok(Self {
            root,
            entries: entry_map,
        })
    }

    /// Get all source entries
    pub fn entries(&self) -> impl Iterator<Item = &SourceEntry> {
        self.entries.values()
    }

    /// Get a source entry by target path
    #[must_use]
    pub fn get(&self, target_path: &RelPath) -> Option<&SourceEntry> {
        self.entries.get(target_path)
    }

    /// Get the root directory
    #[must_use]
    pub fn root(&self) -> &AbsPath {
        &self.root
    }

    /// Get the number of entries
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if there are no entries
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Get the absolute path to a source file
    #[must_use]
    pub fn source_file_path(&self, source_path: &SourceRelPath) -> AbsPath {
        // Convert SourceRelPath to RelPath first, then join
        self.root.join(&source_path.to_rel_path())
    }
}

/// State of target files (after processing templates and encryption)
///
/// Represents the final state of files after applying all transformations
/// (template rendering, decryption) but before writing to destination.
#[derive(Debug)]
pub struct TargetState {
    /// Map of target paths to target entries
    entries: HashMap<RelPath, TargetEntry>,
}

impl TargetState {
    /// Create a new empty target state
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Create a target state from a source state
    ///
    /// This processes all source entries through the content processor,
    /// applying template rendering and decryption as needed.
    ///
    /// # Arguments
    ///
    /// * `source` - The source state to process
    /// * `processor` - The content processor to use for transformations
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_core::path::AbsPath;
    /// use guisu_engine::content::{NoOpDecryptor, NoOpRenderer};
    /// use guisu_engine::processor::ContentProcessor;
    /// use guisu_engine::state::{SourceState, TargetState};
    /// use serde_json::json;
    ///
    /// let dir = tempfile::tempdir()?;
    /// std::fs::write(dir.path().join("config.txt"), "example")?;
    /// let source = SourceState::read(AbsPath::new(dir.path().to_path_buf())?)?;
    ///
    /// let processor = ContentProcessor::new(NoOpDecryptor, NoOpRenderer);
    /// let target = TargetState::from_source(&source, &processor, &json!({}))?;
    /// assert_eq!(target.len(), 1);
    /// # Ok::<(), guisu_engine::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if processing fails (e.g., file read error, decryption failure, template rendering error, invalid UTF-8)
    pub fn from_source<D, R>(
        source: &SourceState,
        processor: &ContentProcessor<D, R>,
        context: &serde_json::Value,
    ) -> Result<Self>
    where
        D: crate::content::Decryptor + Sync,
        R: guisu_core::TemplateRenderer + Sync,
    {
        use rayon::prelude::*;

        // Parallel processing of source entries (template rendering + decryption are CPU-intensive)
        let entries: Result<Vec<_>> = source
            .entries()
            .par_bridge()
            .map(|source_entry| Self::process_entry(source, source_entry, processor, context))
            .collect();

        let mut target_state = Self::new();
        for entry in entries? {
            target_state.add(entry);
        }

        Ok(target_state)
    }

    /// Process a single source entry into a target entry
    ///
    /// This applies the appropriate transformations based on the entry type:
    /// - Files: Read contents, decrypt if needed, render templates if needed
    /// - Directories: Create directory entry with permissions
    /// - Symlinks: Create symlink entry (no content processing)
    fn process_entry<D, R>(
        source: &SourceState,
        source_entry: &SourceEntry,
        processor: &ContentProcessor<D, R>,
        context: &serde_json::Value,
    ) -> Result<TargetEntry>
    where
        D: crate::content::Decryptor,
        R: guisu_core::TemplateRenderer,
    {
        match source_entry {
            SourceEntry::File {
                source_path,
                target_path,
                attributes,
            } => {
                // Get the absolute path to the source file
                let abs_source_path = source.source_file_path(source_path);

                // Process the file contents through the decrypt→render pipeline
                // Note: process_file already provides detailed error context,
                // so we don't wrap it here to avoid redundant error messages
                let processed_content =
                    processor.process_file(&abs_source_path, attributes, context)?;

                let content_hash = crate::hash::hash_content(&processed_content);

                // Regular file. The source file's mode bits (if any) are
                // propagated to the destination by `apply` and compared
                // against the destination's mode by `diff`. Removal is no
                // longer expressed as an entry-type variant — see
                // `Metadata::remove` (`.guisu/state.toml`).
                let mode = attributes.mode();
                Ok(TargetEntry::File {
                    path: target_path.clone(),
                    content: processed_content,
                    content_hash,
                    mode,
                })
            }

            SourceEntry::Directory {
                target_path,
                attributes,
                ..
            } => {
                // Directories don't have content processing. The attribute
                // mode is always `None` for directories (the source walk
                // never reads directory modes; git does not record them), so
                // the target entry carries no directory permission and
                // `apply` never chmods an existing directory.
                let mode = attributes.mode();

                Ok(TargetEntry::Directory {
                    path: target_path.clone(),
                    mode,
                })
            }

            SourceEntry::Symlink {
                target_path,
                link_target,
                ..
            } => {
                // Symlinks don't have content processing currently
                // NOTE: Future enhancement - support templating in symlink targets
                // Chezmoi supports this via .tmpl suffix on symlink files
                // See CLAUDE.md: "Symlink Target Templating"
                Ok(TargetEntry::Symlink {
                    path: target_path.clone(),
                    target: link_target.clone(),
                })
            }
        }
    }

    /// Add an entry to the target state
    pub fn add(&mut self, entry: TargetEntry) {
        let path = entry.path().clone();
        self.entries.insert(path, entry);
    }

    /// Get a target entry by path
    #[must_use]
    pub fn get(&self, path: &RelPath) -> Option<&TargetEntry> {
        self.entries.get(path)
    }

    /// Get a mutable target entry by path
    pub fn get_mut(&mut self, path: &RelPath) -> Option<&mut TargetEntry> {
        self.entries.get_mut(path)
    }

    /// Iterate over all entries
    pub fn entries(&self) -> impl Iterator<Item = &TargetEntry> {
        self.entries.values()
    }

    /// Get the number of entries
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the target state is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for TargetState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod metadata_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn metadata_remove_round_trip() {
        // A `.guisu/state.toml` like:
        //   [remove]
        //   paths = ["~/.cache/foo", "~/.config/dead"]
        // round-trips through Metadata::load and Metadata::save.
        let toml = r#"
[remove]
paths = ["~/.cache/foo", "~/.config/dead"]

[create-once]
files = ["~/.config/once.txt"]
"#;
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        assert!(parsed.remove.contains("~/.cache/foo"));
        assert!(parsed.remove.contains("~/.config/dead"));
        assert!(!parsed.remove.contains("missing"));
        assert!(parsed.create_once.files.contains("~/.config/once.txt"));

        let rendered = toml::to_string(&parsed).expect("render toml");
        let reparsed: Metadata = toml::from_str(&rendered).expect("parse rendered");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn metadata_remove_default_is_empty() {
        // A missing [remove] section should default to an empty path set,
        // not error.
        let parsed: Metadata = toml::from_str("").expect("parse empty toml");
        assert_eq!(parsed.remove.paths.len(), 0);
        assert!(parsed.remove.iter().next().is_none());
    }

    #[test]
    fn metadata_remove_add_and_iterate() {
        let mut m = Metadata::default();
        m.remove.add("~/.cache/foo".to_owned());
        m.remove.add("~/.config/dead".to_owned());

        let collected: Vec<&str> = m.remove.iter().collect();
        assert!(collected.contains(&"~/.cache/foo"));
        assert!(collected.contains(&"~/.config/dead"));
    }

    #[test]
    fn metadata_mode_round_trip() {
        // [mode] is a flat table: dest path → octal mode string. It
        // round-trips through Metadata::load and Metadata::save.
        let toml = r#"
[mode]
"~/.ssh" = "700"
"~/.ssh/authorized_keys" = "600"
"#;
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        assert_eq!(parsed.mode.mode_for("~/.ssh").expect("parse"), Some(0o700));
        assert_eq!(
            parsed
                .mode
                .mode_for("~/.ssh/authorized_keys")
                .expect("parse"),
            Some(0o600)
        );
        assert_eq!(parsed.mode.mode_for("undeclared").expect("parse"), None);

        let rendered = toml::to_string(&parsed).expect("render toml");
        let reparsed: Metadata = toml::from_str(&rendered).expect("parse rendered");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn metadata_mode_default_is_empty() {
        let parsed: Metadata = toml::from_str("").expect("parse empty toml");
        assert!(parsed.mode.entries.is_empty());
        assert!(!parsed.mode.contains("~/.ssh"));
        assert!(parsed.mode.iter().expect("iterate").next().is_none());
    }

    #[test]
    fn metadata_mode_lookup_accepts_bare_and_tilde_keys() {
        // A key written with `~/` is found by the bare dest-relative path
        // (and vice versa), so callers can pass `TargetEntry::path`
        // directly.
        let toml = "[mode]\n\"~/.ssh\" = \"700\"\n\".config/app.conf\" = \"600\"\n";
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        assert_eq!(parsed.mode.mode_for(".ssh").expect("parse"), Some(0o700));
        assert_eq!(
            parsed.mode.mode_for("~/.config/app.conf").expect("parse"),
            Some(0o600)
        );
        assert!(parsed.mode.contains(".ssh"));
        assert!(parsed.mode.contains("~/.ssh"));
        assert!(!parsed.mode.contains("missing"));
    }

    #[test]
    fn metadata_mode_accepts_zero_o_prefix_and_sticky_bits() {
        let toml = "[mode]\n\"~/.tmp\" = \"0o1777\"\n";
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        assert_eq!(parsed.mode.mode_for("~/.tmp").expect("parse"), Some(0o1777));
    }

    #[test]
    fn metadata_mode_rejects_invalid_values() {
        for bad in ["999", "abc", "", "0o10000", "-700", "7.5"] {
            let toml = format!("[mode]\n\"~/.x\" = \"{bad}\"\n");
            let parsed: Metadata = toml::from_str(&toml).expect("table itself parses");
            assert!(
                parsed.mode.mode_for("~/.x").is_err(),
                "'{bad}' must be rejected"
            );
        }
    }

    #[test]
    fn metadata_mode_iterates_sorted_and_validates_all() {
        let toml = r#"
[mode]
"~/.zsh" = "700"
"~/.ssh" = "700"
"#;
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        let paths: Vec<&str> = parsed
            .mode
            .iter()
            .expect("iterate")
            .map(|(path, _)| path)
            .collect();
        assert_eq!(paths, vec!["~/.ssh", "~/.zsh"]);

        // One bad value fails the whole iteration: callers must not apply a
        // partial mode set.
        let toml = "[mode]\n\"~/.ssh\" = \"700\"\n\"~/.bad\" = \"999\"\n";
        let parsed: Metadata = toml::from_str(toml).expect("parse toml");
        assert!(parsed.mode.iter().is_err());
    }
}

#[cfg(test)]
mod source_walk_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use tempfile::TempDir;

    fn abs_dir(path: &Path) -> AbsPath {
        AbsPath::new(path.to_path_buf()).expect("absolute path")
    }

    fn rel(name: &str) -> RelPath {
        RelPath::new(std::path::PathBuf::from(name)).expect("relative path")
    }

    #[test]
    fn walk_includes_regular_files_with_attributes_stripped() {
        let temp = TempDir::new().expect("temp dir");
        std::fs::write(temp.path().join("config.toml.j2.age"), b"content")
            .expect("write source file");

        let state = SourceState::read_with_matcher(abs_dir(temp.path()), None).expect("read state");

        let entry = state.get(&rel("config.toml")).expect("target entry");
        match entry {
            SourceEntry::File {
                source_path,
                target_path,
                attributes,
            } => {
                assert_eq!(
                    source_path.to_rel_path().as_path(),
                    Path::new("config.toml.j2.age")
                );
                assert_eq!(target_path, &rel("config.toml"));
                assert!(attributes.is_template);
                assert!(attributes.is_encrypted);
            }
            other => panic!("expected file entry, got {other:?}"),
        }
    }

    #[test]
    fn walk_includes_directories_without_stripping_extensions() {
        let temp = TempDir::new().expect("temp dir");
        let dir = temp.path().join("dir.j2");
        std::fs::create_dir_all(&dir).expect("create directory");
        std::fs::write(dir.join("nested.txt"), b"inside").expect("write nested file");

        let state = SourceState::read_with_matcher(abs_dir(temp.path()), None).expect("read state");

        let dir_entry = state.get(&rel("dir.j2")).expect("directory entry");
        match dir_entry {
            SourceEntry::Directory {
                source_path,
                target_path,
                attributes,
            } => {
                assert_eq!(source_path.to_rel_path().as_path(), Path::new("dir.j2"));
                assert_eq!(target_path, &rel("dir.j2"));
                assert!(!attributes.is_template);
                assert!(!attributes.is_encrypted);
                // Directory modes are never read from the source tree (see
                // the WalkedKind::Directory arm): git does not record them,
                // so they carry no cross-machine meaning.
                assert!(attributes.mode().is_none());
            }
            other => panic!("expected directory entry, got {other:?}"),
        }

        let nested = state.get(&rel("dir.j2/nested.txt")).expect("nested entry");
        assert!(matches!(nested, SourceEntry::File { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn walk_includes_symlinks_without_following_them() {
        let temp = TempDir::new().expect("temp dir");
        std::os::unix::fs::symlink("missing-target", temp.path().join("dangling"))
            .expect("create dangling symlink");
        std::os::unix::fs::symlink("/etc/hosts", temp.path().join("link.j2"))
            .expect("create symlink");

        let state = SourceState::read_with_matcher(abs_dir(temp.path()), None).expect("read state");

        let dangling = state.get(&rel("dangling")).expect("dangling entry");
        match dangling {
            SourceEntry::Symlink {
                target_path,
                link_target,
                ..
            } => {
                assert_eq!(target_path, &rel("dangling"));
                assert_eq!(link_target, Path::new("missing-target"));
            }
            other => panic!("expected symlink entry, got {other:?}"),
        }

        // Symlink names are not parsed for template/encryption markers.
        let link = state.get(&rel("link.j2")).expect("link entry");
        match link {
            SourceEntry::Symlink { link_target, .. } => {
                assert_eq!(link_target, Path::new("/etc/hosts"));
            }
            other => panic!("expected symlink entry, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn walk_ignores_directory_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("temp dir");
        let dir = temp.path().join("perm.d");
        std::fs::create_dir(&dir).expect("create directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))
            .expect("set directory mode");

        // Directory modes are never read from the source: git does not
        // record them, so the entry must carry `mode = None` regardless of
        // what the on-disk directory mode is.
        let state = SourceState::read_with_matcher(abs_dir(temp.path()), None).expect("read state");
        let entry = state.get(&rel("perm.d")).expect("directory entry");
        let mode = entry.attributes().and_then(FileAttributes::mode);
        assert_eq!(mode, None);
    }

    #[test]
    fn walk_applies_ignore_matcher_with_directory_flag() {
        let temp = TempDir::new().expect("temp dir");
        std::fs::create_dir(temp.path().join("ignored_dir")).expect("create ignored dir");
        std::fs::write(temp.path().join("ignored_dir/inside.txt"), b"x").expect("write inside");
        std::fs::write(temp.path().join("ignored.log"), b"x").expect("write ignored file");
        std::fs::write(temp.path().join("kept.txt"), b"x").expect("write kept file");

        let config_temp = TempDir::new().expect("config temp dir");
        let guisu_dir = config_temp.path().join(".guisu");
        std::fs::create_dir_all(&guisu_dir).expect("create .guisu");
        std::fs::write(
            guisu_dir.join("ignores.toml"),
            "global = [\"ignored.log\", \"ignored_dir/\"]\n",
        )
        .expect("write ignores");

        let matcher = guisu_config::IgnoreMatcher::from_ignores_toml(config_temp.path())
            .expect("build matcher");
        let state = SourceState::read_with_matcher(abs_dir(temp.path()), Some(&matcher))
            .expect("read state");

        assert!(state.get(&rel("ignored.log")).is_none());
        assert!(state.get(&rel("ignored_dir")).is_none());
        assert!(state.get(&rel("ignored_dir/inside.txt")).is_none());
        assert!(state.get(&rel("kept.txt")).is_some());
    }
}

// === Data types ===

/// Entry state - tracks file state
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryState {
    /// blake3 hash of the file content (fixed 32-byte array)
    pub content_hash: [u8; 32],
    /// File mode/permissions (Unix only)
    pub mode: Option<u32>,
}

impl EntryState {
    /// Create a new entry state from content and mode
    #[must_use]
    pub fn new(content: &[u8], mode: Option<u32>) -> Self {
        Self {
            content_hash: hash_data(content),
            mode,
        }
    }

    /// Serialize to bytes
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (e.g., encoding error)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| Error::StateSerialization {
            type_name: "EntryState",
            operation: "to_allocvec",
            source: Box::new(e),
        })
    }

    /// Deserialize from bytes
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

/// Script state - tracks script execution
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptState {
    /// blake3 hash of the script content (fixed 32-byte array)
    pub content_hash: [u8; 32],
}

impl ScriptState {
    /// Create a new script state from content
    #[must_use]
    pub fn new(content: &[u8]) -> Self {
        Self {
            content_hash: hash_data(content),
        }
    }

    /// Serialize to bytes
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (e.g., encoding error)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| Error::StateSerialization {
            type_name: "ScriptState",
            operation: "to_allocvec",
            source: Box::new(e),
        })
    }

    /// Deserialize from bytes
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

/// Config metadata - tracks rendered configuration state
///
/// Stores the rendered configuration file content along with a hash of the template source.
/// This enables caching: if the template hasn't changed, we can use the cached rendered config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigMetadata {
    /// blake3 hash of the config template source file (fixed 32-byte array)
    /// Used to detect changes in .guisu.toml.j2
    pub template_hash: [u8; 32],
    /// Rendered TOML configuration string
    /// Result of processing the template with full context
    pub rendered_config: String,
}

impl ConfigMetadata {
    /// Create new config metadata from template source and rendered output
    #[must_use]
    pub fn new(template_source: &str, rendered_config: String) -> Self {
        Self {
            template_hash: hash_data(template_source.as_bytes()),
            rendered_config,
        }
    }

    /// Serialize to bytes
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails (e.g., encoding error)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| Error::StateSerialization {
            type_name: "ConfigMetadata",
            operation: "to_allocvec",
            source: Box::new(e),
        })
    }

    /// Deserialize from bytes
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<ConfigMetadata> {
        postcard::from_bytes(bytes).ok()
    }

    /// Check if template source matches stored hash (for cache validation)
    #[must_use]
    pub fn template_matches(&self, template_source: &str) -> bool {
        let current_hash = hash_data(template_source.as_bytes());
        bool::from(self.template_hash.ct_eq(&current_hash))
    }
}
