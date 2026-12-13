//! Common utilities and types shared across CLI commands

use anyhow::{Context, Result};
use guisu_config::Config;
use guisu_core::path::AbsPath;
use guisu_engine::state::RedbPersistentState;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Resolved paths for dotfile operations
///
/// Holds canonicalized absolute paths, handling `root_entry` configuration.
#[derive(Debug, Clone)]
pub struct ResolvedPaths {
    /// Source directory path (not necessarily absolute)
    pub source_dir: PathBuf,
    /// Canonicalized destination directory
    pub dest_dir: AbsPath,
    /// Canonicalized dotfiles directory (accounts for `root_entry` config)
    pub dotfiles_dir: AbsPath,
}

impl ResolvedPaths {
    /// Resolve and canonicalize paths from source/dest directories
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Canonicalizing the dotfiles directory fails
    /// - Canonicalizing the destination directory fails
    /// - Creating absolute path wrappers fails
    pub fn resolve(source_dir: &Path, dest_dir: &Path, config: &Config) -> Result<Self> {
        let dotfiles_dir = config.dotfiles_dir(source_dir);

        // If dotfiles_dir doesn't exist, use its absolute path without canonicalizing
        // This matches chezmoi's behavior: when sourceDir doesn't exist, it simply
        // treats it as having no managed files instead of erroring
        let dotfiles_abs = if let Ok(canonical) = fs::canonicalize(&dotfiles_dir) {
            AbsPath::new(canonical)?
        } else {
            // Directory doesn't exist, use absolute path
            let abs_path = if dotfiles_dir.is_absolute() {
                dotfiles_dir.clone()
            } else {
                std::env::current_dir()?.join(&dotfiles_dir)
            };
            AbsPath::new(abs_path)?
        };

        let dest_abs = AbsPath::new(fs::canonicalize(dest_dir).with_context(|| {
            format!("Destination directory not found: {}", dest_dir.display())
        })?)?;

        Ok(Self {
            source_dir: source_dir.to_path_buf(),
            dest_dir: dest_abs,
            dotfiles_dir: dotfiles_abs,
        })
    }
}

/// Runtime context for CLI commands
///
/// Consolidates config, paths, database, and caches to reduce parameter passing.
pub struct RuntimeContext {
    /// Application configuration
    pub config: Arc<Config>,
    /// Resolved and canonicalized paths
    pub paths: ResolvedPaths,
    /// Config file selected with `--config` / `GUISU_CONFIG`, if any
    config_file: Option<PathBuf>,
    database: Box<dyn guisu_engine::state::PersistentState>,
    identities_cache: std::sync::OnceLock<Arc<[guisu_crypto::Identity]>>,
    guisu_dir_cache: std::sync::OnceLock<PathBuf>,
    templates_dir_cache: std::sync::OnceLock<Option<PathBuf>>,
}

impl RuntimeContext {
    /// Create runtime context with resolved and canonicalized paths
    ///
    /// # Errors
    ///
    /// Returns an error if resolving and canonicalizing paths fails or database creation fails
    pub fn new(config: Config, source_dir: &Path, dest_dir: &Path) -> Result<Self> {
        let paths = ResolvedPaths::resolve(source_dir, dest_dir, &config)?;

        // Initialize database
        let db_path = guisu_engine::get_db_path().context("Failed to get database path")?;
        let database =
            RedbPersistentState::new(&db_path).context("Failed to create database instance")?;
        Ok(Self {
            config: Arc::new(config),
            paths,
            config_file: None,
            database: Box::new(database),
            identities_cache: std::sync::OnceLock::new(),
            guisu_dir_cache: std::sync::OnceLock::new(),
            templates_dir_cache: std::sync::OnceLock::new(),
        })
    }

    /// Create context from already-resolved paths
    ///
    /// # Errors
    ///
    /// Returns an error if the database path cannot be determined or the
    /// database cannot be created. An unwritable state directory is a
    /// configuration problem the user has to hear about, not a reason to
    /// abort the process.
    pub fn from_parts(config: Arc<Config>, paths: ResolvedPaths) -> Result<Self> {
        let db_path = guisu_engine::get_db_path().context("Failed to get database path")?;
        let database =
            RedbPersistentState::new(&db_path).context("Failed to create the state database")?;
        Ok(Self {
            config,
            paths,
            config_file: None,
            database: Box::new(database),
            identities_cache: std::sync::OnceLock::new(),
            guisu_dir_cache: std::sync::OnceLock::new(),
            templates_dir_cache: std::sync::OnceLock::new(),
        })
    }

    /// Create context from already-resolved paths and existing persistent state
    #[must_use]
    pub fn from_parts_with_db(
        config: Arc<Config>,
        paths: ResolvedPaths,
        database: Box<dyn guisu_engine::state::PersistentState>,
    ) -> Self {
        Self {
            config,
            paths,
            config_file: None,
            database,
            identities_cache: std::sync::OnceLock::new(),
            guisu_dir_cache: std::sync::OnceLock::new(),
            templates_dir_cache: std::sync::OnceLock::new(),
        }
    }

    /// Set the config file selected with `--config` / `GUISU_CONFIG`
    pub fn set_config_file(&mut self, path: Option<PathBuf>) {
        self.config_file = path;
    }

    /// Get the config file selected with `--config` / `GUISU_CONFIG`
    #[must_use]
    pub fn config_file(&self) -> Option<&Path> {
        self.config_file.as_deref()
    }

    /// Get the source directory (original input, may contain .guisu)
    #[inline]
    #[must_use]
    pub fn source_dir(&self) -> &Path {
        &self.paths.source_dir
    }

    /// Get the destination directory (canonicalized)
    #[inline]
    #[must_use]
    pub fn dest_dir(&self) -> &AbsPath {
        &self.paths.dest_dir
    }

    /// Get the dotfiles directory (canonicalized, includes `root_entry` if configured)
    #[inline]
    #[must_use]
    pub fn dotfiles_dir(&self) -> &AbsPath {
        &self.paths.dotfiles_dir
    }

    /// Get the persistent state backend
    #[inline]
    #[must_use]
    pub fn database(&self) -> &dyn guisu_engine::state::PersistentState {
        self.database.as_ref()
    }

    /// Get mutable access to the persistent state backend
    #[inline]
    pub fn database_mut(&mut self) -> &mut dyn guisu_engine::state::PersistentState {
        self.database.as_mut()
    }

    /// Load age identities (cached)
    ///
    /// # Errors
    ///
    /// Returns an error if loading age identities from configuration fails
    pub fn load_identities(&self) -> crate::error::Result<Arc<[guisu_crypto::Identity]>> {
        // Check if already initialized
        if let Some(identities) = self.identities_cache.get() {
            return Ok(Arc::clone(identities));
        }

        // Initialize if not cached
        let identities = self.config.age_identities()?;
        let arc_identities = Arc::from(identities.into_boxed_slice());

        // Try to set the value (ignore if another thread already set it)
        let _ = self.identities_cache.set(Arc::clone(&arc_identities));

        Ok(arc_identities)
    }

    /// Get the primary identity or generate a dummy one
    ///
    /// # Errors
    ///
    /// Returns an error if loading age identities fails
    pub fn primary_identity(&self) -> crate::error::Result<guisu_crypto::Identity> {
        let identities = self.load_identities()?;
        Ok(identities
            .first()
            .cloned()
            .unwrap_or_else(guisu_crypto::Identity::generate))
    }

    /// Get the .guisu directory path
    #[must_use]
    pub fn guisu_dir(&self) -> &PathBuf {
        self.guisu_dir_cache
            .get_or_init(|| self.source_dir().join(".guisu"))
    }

    /// Get the templates directory path if it exists
    #[must_use]
    pub fn templates_dir(&self) -> Option<&PathBuf> {
        self.templates_dir_cache
            .get_or_init(|| {
                let dir = self.source_dir().join(".guisu").join("templates");
                dir.exists().then_some(dir)
            })
            .as_ref()
    }

    /// Get the git working tree path (repository root)
    ///
    /// Attempts to find the git repository root from `source_dir`.
    /// Falls back to `source_dir` if no git repository is found.
    #[must_use]
    pub fn working_tree(&self) -> PathBuf {
        guisu_engine::git::find_working_tree(self.source_dir())
            .unwrap_or_else(|| self.source_dir().to_path_buf())
    }

    /// Create runtime context with a custom database path (test only)
    ///
    /// # Errors
    ///
    /// Returns an error if resolving paths fails or database creation fails
    #[cfg(test)]
    pub fn new_with_db_path(
        config: Config,
        source_dir: &Path,
        dest_dir: &Path,
        db_path: &Path,
    ) -> Result<Self> {
        let paths = ResolvedPaths::resolve(source_dir, dest_dir, &config)?;

        // Initialize database with custom path
        let database =
            RedbPersistentState::new(db_path).context("Failed to create database instance")?;
        Ok(Self {
            config: Arc::new(config),
            paths,
            config_file: None,
            database: Box::new(database),
            identities_cache: std::sync::OnceLock::new(),
            guisu_dir_cache: std::sync::OnceLock::new(),
            templates_dir_cache: std::sync::OnceLock::new(),
        })
    }
}

/// Load the age identities a command should use for decryption.
///
/// Loading can fail: the identity file named in `.guisu.toml` may be
/// missing or unreadable. That failure is deliberately **not** fatal here.
///
/// A dotfile repository is shared between machines, and `[age] identity`
/// travels with it. On a machine that has not generated its key yet the
/// file is legitimately absent, and a command that never decrypts anything
/// (`guisu hooks run`, `guisu status` on a repo without secrets) must still
/// work.
///
/// When an identity really is needed, the failure surfaces at the decrypt
/// step instead: the whole-file decryptor reports `NoIdentity` and the
/// inline `age:` decryptor refuses to hand back ciphertext.
pub fn load_age_identities(config: &Config) -> Vec<guisu_crypto::Identity> {
    match config.age_identities() {
        Ok(identities) => identities,
        Err(e) => {
            // The full message is several lines of guidance, and this
            // warning is printed on every command. Keep it to the one line
            // that says what went wrong; the guidance shows up with the
            // full error when a value actually needs decrypting.
            let message = e.to_string();
            let summary = message.lines().next().unwrap_or("unknown error");
            tracing::warn!("Could not load age identity: {summary}");
            Vec::new()
        }
    }
}

/// Resolve a target path: tilde-expand it, convert to absolute
/// (canonicalized if it exists; otherwise the path itself is used),
/// and reduce it to its path under `dest_abs`.
///
/// Returns `(absolute_path, path_relative_to_dest)`. Works for both
/// existing files (`cat`, `edit`) and missing ones (`edit` can target
/// a file that hasn't been symlinked to dest yet — only the matching
/// source file needs to exist).
///
/// # Errors
///
/// Returns an error if path resolution fails or the path is not
/// under `dest_abs`.
pub fn resolve_target(
    target: &Path,
    dest_abs: &AbsPath,
) -> Result<(guisu_core::path::AbsPath, guisu_core::path::RelPath)> {
    let expanded = crate::expand_tilde(target);
    let abs = crate::resolve_absolute_path(&expanded)
        .with_context(|| format!("Failed to resolve path: {}", expanded.display()))?;
    let rel = abs.strip_prefix(dest_abs).with_context(|| {
        format!(
            "File {} is not under destination directory {}",
            abs.as_path().display(),
            dest_abs.as_path().display()
        )
    })?;
    Ok((abs, rel))
}

/// Given a target's path relative to `dest_abs`, find the matching
/// source file under `source_dir`. Tries the bare path first, then
/// `.age`, `.j2`, and `.j2.age` extensions, returning the first one
/// that exists.
///
/// Returns an error with a `guisu add` hint if no candidate exists.
///
/// # Errors
///
/// Currently infallible in practice (the underlying `Path::exists`
/// does not error), but returns `Result` for API symmetry with
/// `resolve_target`.
pub fn find_source_candidate(
    source_dir: &Path,
    root_entry: &Path,
    rel_path: &guisu_core::path::RelPath,
    target_display: &str,
) -> Result<PathBuf> {
    let base = source_dir.join(root_entry).join(rel_path.as_path());

    let candidates = [
        base.clone(),
        with_appended_ext(&base, ".age"),
        with_appended_ext(&base, ".j2"),
        with_j2_age_ext(&base),
    ];

    candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
        anyhow::anyhow!(
            "File not managed by guisu: {target_display}\n\n  \
                 Hint: run `guisu add {target_display}` to start managing this file."
        )
    })
}

/// Add a `.age` / `.j2` extension to the file name part of `path`,
/// preserving any other extensions that are already there.
fn with_appended_ext(base: &Path, ext: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    if let Some(file_name) = base.file_name() {
        path.set_file_name(format!("{}{}", file_name.to_string_lossy(), ext));
    }
    path
}

/// Add a `.j2.age` extension for files whose source is both a
/// template and encrypted.
fn with_j2_age_ext(base: &Path) -> PathBuf {
    with_appended_ext(base, ".j2.age")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use guisu_engine::state::{ENTRY_STATE_BUCKET, PersistentState};
    use std::collections::HashMap;
    use tempfile::TempDir;

    #[derive(Default)]
    struct MemoryPersistentState {
        values: HashMap<(String, Vec<u8>), Vec<u8>>,
    }

    impl PersistentState for MemoryPersistentState {
        fn get(&self, bucket: &str, key: &[u8]) -> guisu_core::Result<Option<Vec<u8>>> {
            Ok(self.values.get(&(bucket.to_owned(), key.to_vec())).cloned())
        }

        fn set(&mut self, bucket: &str, key: &[u8], value: &[u8]) -> guisu_core::Result<()> {
            self.values
                .insert((bucket.to_owned(), key.to_vec()), value.to_vec());
            Ok(())
        }

        fn set_batch(
            &mut self,
            bucket: &str,
            entries: &[(&[u8], &[u8])],
        ) -> guisu_core::Result<()> {
            for (key, value) in entries {
                self.set(bucket, key, value)?;
            }
            Ok(())
        }

        fn delete(&mut self, bucket: &str, key: &[u8]) -> guisu_core::Result<()> {
            self.values.remove(&(bucket.to_owned(), key.to_vec()));
            Ok(())
        }

        fn delete_bucket(&mut self, bucket: &str) -> guisu_core::Result<()> {
            self.values.retain(|(name, _), _| name != bucket);
            Ok(())
        }

        #[expect(
            clippy::iter_over_hash_type,
            reason = "the in-memory test database stores records in a HashMap"
        )]
        fn for_each(
            &self,
            bucket: &str,
            f: &mut guisu_engine::state::PersistentStateVisitor<'_>,
        ) -> guisu_core::Result<()> {
            for ((name, key), value) in &self.values {
                if name == bucket {
                    f(key, value)?;
                }
            }
            Ok(())
        }
    }

    // Helper to create test config
    fn test_config() -> Config {
        Config::default()
    }

    // Helper to create test config with root_entry
    fn test_config_with_root_entry(root_entry: &str) -> Config {
        let mut config = Config::default();
        config.general.root_entry = root_entry.into();
        config
    }

    // Helper to create RuntimeContext with isolated database for testing
    fn test_runtime_context(
        config: Config,
        source_dir: &Path,
        dest_dir: &Path,
        temp_db_dir: &TempDir,
    ) -> RuntimeContext {
        let db_path = temp_db_dir.path().join("test.db");
        RuntimeContext::new_with_db_path(config, source_dir, dest_dir, &db_path)
            .expect("Failed to create test RuntimeContext")
    }

    // Tests for ResolvedPaths

    #[test]
    fn test_resolved_paths_basic() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");

        // Create home directory (default root_entry)
        let home_dir = source_dir.join("home");
        std::fs::create_dir_all(&home_dir).expect("Failed to create home dir");

        let config = test_config();
        let paths = ResolvedPaths::resolve(&source_dir, &dest_dir, &config);

        assert!(paths.is_ok());
        let paths = paths.unwrap();

        assert_eq!(paths.source_dir, source_dir);
        assert!(paths.dest_dir.as_path().ends_with("dst"));
        assert!(paths.dotfiles_dir.as_path().ends_with("home"));
    }

    #[test]
    fn test_resolved_paths_with_custom_root_entry() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");

        // Create custom root_entry directory
        let dotfiles_dir = source_dir.join("dotfiles");
        std::fs::create_dir_all(&dotfiles_dir).expect("Failed to create dotfiles dir");

        let config = test_config_with_root_entry("dotfiles");
        let paths = ResolvedPaths::resolve(&source_dir, &dest_dir, &config);

        assert!(paths.is_ok());
        let paths = paths.unwrap();

        assert_eq!(paths.source_dir, source_dir);
        assert!(paths.dotfiles_dir.as_path().ends_with("dotfiles"));
    }

    #[test]
    fn test_resolved_paths_nonexistent_dest() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("nonexistent");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let paths = ResolvedPaths::resolve(&source_dir, &dest_dir, &config);

        // Should fail because dest_dir doesn't exist
        assert!(paths.is_err());
    }

    #[test]
    fn test_resolved_paths_clone() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let paths = ResolvedPaths::resolve(&source_dir, &dest_dir, &config).unwrap();

        let cloned = paths.clone();
        assert_eq!(paths.source_dir, cloned.source_dir);
        assert_eq!(paths.dest_dir, cloned.dest_dir);
        assert_eq!(paths.dotfiles_dir, cloned.dotfiles_dir);
    }

    // Tests for RuntimeContext

    #[test]
    fn test_runtime_context_new() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let _context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);
        // Test passes if no panic occurs during creation
    }

    #[test]
    fn test_runtime_context_from_parts() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        assert_eq!(context.source_dir(), &source_dir);
    }

    #[test]
    fn test_runtime_context_source_dir() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        assert_eq!(context.source_dir(), &source_dir);
    }

    #[test]
    fn test_runtime_context_dest_dir() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        assert!(context.dest_dir().as_path().ends_with("dst"));
    }

    #[test]
    fn test_runtime_context_dotfiles_dir() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        assert!(context.dotfiles_dir().as_path().ends_with("home"));
    }

    #[test]
    fn test_runtime_context_guisu_dir() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        let guisu_dir = context.guisu_dir();
        assert!(guisu_dir.ends_with(".guisu"));
    }

    #[test]
    fn test_runtime_context_guisu_dir_cached() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        // Call twice to test caching
        let guisu_dir1 = context.guisu_dir();
        let guisu_dir2 = context.guisu_dir();

        assert_eq!(guisu_dir1, guisu_dir2);
        // Verify they're the same pointer (cached)
        assert!(std::ptr::eq(guisu_dir1, guisu_dir2));
    }

    #[test]
    fn test_runtime_context_templates_dir_exists() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create templates directory
        let templates_dir = source_dir.join(".guisu").join("templates");
        std::fs::create_dir_all(&templates_dir).expect("Failed to create templates dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        let templates = context.templates_dir();
        assert!(templates.is_some());
        assert!(templates.unwrap().ends_with("templates"));
    }

    #[test]
    fn test_runtime_context_templates_dir_not_exists() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        let templates = context.templates_dir();
        assert!(templates.is_none());
    }

    #[test]
    fn test_runtime_context_database_mut_write() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");
        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let paths = ResolvedPaths::resolve(&source_dir, &dest_dir, &config)
            .expect("failed to resolve test paths");
        let mut context = RuntimeContext::from_parts_with_db(
            Arc::new(config),
            paths,
            Box::<MemoryPersistentState>::default(),
        );

        {
            let db = context.database_mut();
            db.set(ENTRY_STATE_BUCKET, b"key", b"value")
                .expect("database_mut write should succeed");
        }

        let value = context
            .database()
            .get(ENTRY_STATE_BUCKET, b"key")
            .expect("database read should succeed");
        assert_eq!(value, Some(b"value".to_vec()));
    }

    #[test]
    fn test_runtime_context_working_tree_no_git() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        let working_tree = context.working_tree();
        // Should fallback to source_dir when no git repo found
        assert_eq!(working_tree, source_dir);
    }

    #[test]
    fn test_runtime_context_primary_identity_no_identities() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize");

        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&source_dir).expect("Failed to create source dir");
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        let config = test_config();
        let temp_db = TempDir::new().expect("Failed to create temp db dir");
        let context = test_runtime_context(config, &source_dir, &dest_dir, &temp_db);

        // No identity is configured, which is the normal state for a user
        // who does not use age. Loading identities succeeds with an empty
        // list, and the primary identity falls back to a generated dummy
        // rather than failing the whole command.
        let identity = context.primary_identity();
        assert!(identity.is_ok(), "expected a dummy identity: {identity:?}");
    }
}
