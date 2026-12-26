//! Apply command implementation
//!
//! Apply the source state to the destination directory.

use anyhow::{Context, Result};
use clap::Args;
use guisu_core::path::AbsPath;
use guisu_engine::entry::TargetEntry;
use guisu_engine::processor::ContentProcessor;
use guisu_engine::state::{SourceState, TargetState};
use guisu_engine::verify::{decrypt_inline_age_values, matches_dest_content, read_destination};
use owo_colors::OwoColorize;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};

use crate::backup::BackupSession;
use crate::command::Command;
use crate::common::RuntimeContext;
use crate::conflict::{ConflictAction, ConflictHandler};
use crate::stats::ApplyStats;
use crate::ui::progress;
use crate::utils::filter::{path_matches_any_filter, path_matches_filter};
use crate::utils::path::{SourceDirExt, resolve_declared_path};

// File permission constants
#[cfg(unix)]
const DEFAULT_SECURE_MODE: u32 = 0o600; // Default secure file mode (rw-------)

#[cfg(unix)]
const fn directory_creation_mode(mode: u32) -> u32 {
    mode & 0o700
}

/// Type alias for batch entry state data (path, content, mode)
type BatchEntryData = (String, Vec<u8>, Option<u32>);

/// Apply the source state to the destination
#[derive(Debug, Clone, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "ApplyCommand mirrors the clap CLI flags"
)]
pub struct ApplyCommand {
    /// Specific files to apply (all if not specified)
    #[arg(value_name = "FILES")]
    pub files: Vec<PathBuf>,

    /// Dry run - show what would be done
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Force overwrite of changed files
    #[arg(short, long)]
    pub force: bool,

    /// Interactive mode - prompt on conflicts
    #[arg(short, long)]
    pub interactive: bool,

    /// Back up existing destination paths before applying so `guisu undo` can restore them
    #[arg(long)]
    pub backup: bool,
}

/// Get the last written content hash for an entry from the database
///
/// Returns the content hash if the entry is a file and has state in the database.
/// Returns None for non-file entries or if no state exists.
fn get_last_written_hash(
    db: &dyn guisu_engine::state::PersistentState,
    entry: &TargetEntry,
) -> Option<[u8; 32]> {
    match entry {
        TargetEntry::File { .. } => {
            let path_str = entry.path().to_string();
            guisu_engine::get_entry_state(db, &path_str)
                .ok()
                .flatten()
                .map(|state| state.content_hash)
        }
        _ => None,
    }
}

/// Load and prepare all variables for template rendering
pub(crate) fn load_all_variables(
    source_dir: &std::path::Path,
    config: &guisu_config::Config,
) -> Result<indexmap::IndexMap<String, serde_json::Value>> {
    use guisu_config::variables;

    let guisu_dir = source_dir.guisu_dir();
    let platform_name = guisu_core::platform::CURRENT_PLATFORM.os.as_str();

    let guisu_variables = if guisu_dir.exists() {
        variables::load_variables(&guisu_dir, platform_name)
            .context("Failed to load variables from .guisu/variables/")?
    } else {
        indexmap::IndexMap::new()
    };

    // Merge variables: guisu variables + config variables (config overrides)
    let mut all_variables = guisu_variables;
    all_variables.extend(config.variables.clone());

    Ok(all_variables)
}

/// Verify that a canonicalized path stays within the canonical destination root.
fn ensure_within_dest_root(
    canonical: &Path,
    canonical_dest_root: &Path,
    declared: &str,
    allow_root: bool,
) -> Result<()> {
    let inside = canonical
        .strip_prefix(canonical_dest_root)
        .is_ok_and(|relative| allow_root || !relative.as_os_str().is_empty());
    if !inside {
        anyhow::bail!("declared state.toml path '{declared}' escapes the destination root");
    }
    Ok(())
}

struct CheckedDestinationPath {
    path: AbsPath,
    metadata: fs::Metadata,
    is_symlink: bool,
}

/// Inspect a declared path one component at a time. Parent symlinks resolve
/// only within the destination root, and the final symlink remains unfollowed.
fn inspect_declared_destination_path(
    dest_root: &AbsPath,
    declared: &str,
    canonical_dest_root: &Path,
) -> Result<Option<CheckedDestinationPath>> {
    ensure_within_dest_root(
        &fs::canonicalize(dest_root.as_path()).with_context(|| {
            format!(
                "Failed to resolve destination root: {}",
                dest_root.as_path().display()
            )
        })?,
        canonical_dest_root,
        declared,
        true,
    )?;
    let declared_path = resolve_declared_path(dest_root, declared)?;
    let relative = declared_path
        .as_path()
        .strip_prefix(dest_root.as_path())
        .with_context(|| format!("Declared path is not under destination root: {declared}"))?;
    let components: Vec<_> = relative.components().collect();
    let mut current = canonical_dest_root.to_path_buf();

    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let is_final = index + 1 == components.len();
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to inspect declared path: {declared}"));
            }
        };

        if metadata.file_type().is_symlink() {
            if is_final {
                return Ok(Some(CheckedDestinationPath {
                    path: AbsPath::new(current).context("Checked path should be absolute")?,
                    metadata,
                    is_symlink: true,
                }));
            }
            let canonical = fs::canonicalize(&current)
                .with_context(|| format!("Failed to resolve declared path parent: {declared}"))?;
            ensure_within_dest_root(&canonical, canonical_dest_root, declared, true)?;
            if !canonical.is_dir() {
                anyhow::bail!("declared path parent is not a directory: {declared}");
            }
            current = canonical;
            continue;
        }

        if is_final {
            let canonical = fs::canonicalize(&current)
                .with_context(|| format!("Failed to resolve declared path: {declared}"))?;
            ensure_within_dest_root(&canonical, canonical_dest_root, declared, false)?;
            return Ok(Some(CheckedDestinationPath {
                path: AbsPath::new(canonical).context("Checked path should be absolute")?,
                metadata,
                is_symlink: false,
            }));
        }

        if !metadata.is_dir() {
            anyhow::bail!("declared path parent is not a directory: {declared}");
        }
    }

    anyhow::bail!("declared path does not name a destination entry: {declared}")
}

/// Validate that applying an entry cannot traverse a symlink outside the
/// canonical destination root. File symlink leaves preserve their existing
/// write-through behavior only when the resolved target stays inside root.
fn validate_entry_destination_path(entry: &TargetEntry, dest_root: &AbsPath) -> Result<()> {
    let canonical_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
        format!(
            "Failed to resolve destination root: {}",
            dest_root.as_path().display()
        )
    })?;
    let dest_path = dest_root.join(entry.path());
    let relative = dest_path
        .as_path()
        .strip_prefix(dest_root.as_path())
        .context("Entry path is not under destination root")?;
    let components: Vec<_> = relative.components().collect();
    let mut current = canonical_root.clone();

    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let is_final = index + 1 == components.len();
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to inspect destination path: {}", current.display())
                });
            }
        };

        if metadata.file_type().is_symlink() {
            if is_final {
                match entry {
                    TargetEntry::Directory { .. } => {
                        anyhow::bail!(
                            "refusing to apply directory through symlink: {}",
                            current.display()
                        );
                    }
                    TargetEntry::File { .. } => {
                        let resolved = fs::canonicalize(&current).with_context(|| {
                            format!(
                                "Failed to resolve destination symlink: {}",
                                current.display()
                            )
                        })?;
                        ensure_within_dest_root(
                            &resolved,
                            &canonical_root,
                            &entry.path().to_string(),
                            false,
                        )?;
                    }
                    TargetEntry::Symlink { .. } => {}
                }
                return Ok(());
            }

            let resolved = fs::canonicalize(&current).with_context(|| {
                format!(
                    "Failed to resolve destination parent: {}",
                    current.display()
                )
            })?;
            ensure_within_dest_root(&resolved, &canonical_root, &entry.path().to_string(), true)?;
            if !resolved.is_dir() {
                anyhow::bail!(
                    "destination parent is not a directory: {}",
                    current.display()
                );
            }
            current = resolved;
            continue;
        }

        if is_final {
            let resolved = fs::canonicalize(&current).with_context(|| {
                format!("Failed to resolve destination path: {}", current.display())
            })?;
            ensure_within_dest_root(&resolved, &canonical_root, &entry.path().to_string(), false)?;
        } else if !metadata.is_dir() {
            anyhow::bail!(
                "destination parent is not a directory: {}",
                current.display()
            );
        }
    }
    Ok(())
}

/// Create missing destination parents one component at a time, checking
/// containment before and after each directory creation.
fn create_destination_parents(dest_path: &AbsPath, dest_root: &AbsPath) -> Result<()> {
    let canonical_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
        format!(
            "Failed to resolve destination root: {}",
            dest_root.as_path().display()
        )
    })?;
    let parent = dest_path
        .as_path()
        .parent()
        .context("Destination path has no parent")?;
    let relative = parent
        .strip_prefix(dest_root.as_path())
        .context("Destination parent is not under root")?;
    let mut current = canonical_root.clone();

    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let resolved = fs::canonicalize(&current).with_context(|| {
                    format!(
                        "Failed to resolve destination parent: {}",
                        current.display()
                    )
                })?;
                ensure_within_dest_root(
                    &resolved,
                    &canonical_root,
                    &parent.display().to_string(),
                    true,
                )?;
                if !resolved.is_dir() {
                    anyhow::bail!(
                        "destination parent is not a directory: {}",
                        current.display()
                    );
                }
                current = resolved;
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => anyhow::bail!(
                "destination parent is not a directory: {}",
                current.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).with_context(|| {
                    format!("Failed to create parent directory: {}", current.display())
                })?;
                let resolved = fs::canonicalize(&current).with_context(|| {
                    format!("Failed to resolve created directory: {}", current.display())
                })?;
                ensure_within_dest_root(
                    &resolved,
                    &canonical_root,
                    &parent.display().to_string(),
                    true,
                )?;
                current = resolved;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect destination parent: {}",
                        current.display()
                    )
                });
            }
        }
    }
    Ok(())
}

/// Apply the user-declared remove directives from `Metadata::remove`.
///
/// Each entry in `Metadata::remove.paths` is a dest-relative path (which may
/// start with `~/` to mean the user's home, resolved relative to
/// `dest_root`). If the corresponding file or directory exists in the
/// destination, it is removed. Missing paths are silently ignored — they are
/// an idempotent directive, not an error.
///
/// Paths that escape the destination root (absolute paths, `..` segments,
/// or symlinked parents pointing outside it) are rejected. This guards
/// against a malicious or typo'd `state.toml` from deleting files outside
/// the dest tree. Symlinks are unlinked directly based on their parent's
/// containment; their target is never followed.
fn apply_removed_paths(
    metadata: &guisu_engine::state::Metadata,
    dest_root: &AbsPath,
    system: &dyn guisu_engine::System,
    dry_run: bool,
    stats: &ApplyStats,
    mut backup: Option<&mut BackupSession>,
) -> Result<()> {
    let canonical_dest_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
        format!(
            "Failed to resolve destination root: {}",
            dest_root.as_path().display()
        )
    })?;

    for declared in metadata.remove.iter() {
        let Some(checked) =
            inspect_declared_destination_path(dest_root, declared, &canonical_dest_root)?
        else {
            debug!(declared, "remove directive: path absent, skipping");
            continue;
        };
        let abs_path = checked.path;
        let is_dir = checked.metadata.is_dir();

        // Use the System trait so DryRunSystem can record the operation.
        if dry_run {
            info!(
                "{} would remove: {}",
                "→".bright_cyan(),
                abs_path.as_path().display()
            );
            stats.inc_removed();
            continue;
        }

        if let Some(session) = backup.as_deref_mut() {
            session.capture(abs_path.as_path(), is_dir)?;
        }

        let remove_result = if is_dir {
            system.remove_all(&abs_path)
        } else {
            system.remove(&abs_path)
        };
        remove_result
            .with_context(|| format!("Failed to remove: {}", abs_path.as_path().display()))?;
        stats.inc_removed();
        info!(
            "{} removed: {}",
            "✓".bright_green(),
            abs_path.as_path().display()
        );
    }
    Ok(())
}

/// Validate every remove directive before any apply directive can mutate the
/// destination. The apply pass repeats the shared inspection before use.
fn validate_removed_paths(
    metadata: &guisu_engine::state::Metadata,
    dest_root: &AbsPath,
) -> Result<()> {
    let canonical_dest_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
        format!(
            "Failed to resolve destination root: {}",
            dest_root.as_path().display()
        )
    })?;

    for declared in metadata.remove.iter() {
        inspect_declared_destination_path(dest_root, declared, &canonical_dest_root)?;
    }
    Ok(())
}

/// Verify a declared mode path and return its canonical path and permission
/// bits. This uses the same path inspection as remove directives.
///
/// # Errors
///
/// Returns an error when a parent resolves outside the destination root or
/// path metadata cannot be read.
#[cfg(unix)]
fn checked_mode_path(
    dest_root: &AbsPath,
    canonical_dest_root: &Path,
    declared: &str,
) -> Result<Option<(AbsPath, u32)>> {
    use std::os::unix::fs::PermissionsExt;

    let Some(checked) =
        inspect_declared_destination_path(dest_root, declared, canonical_dest_root)?
    else {
        return Ok(None);
    };
    if checked.is_symlink {
        return Ok(None);
    }
    let mode = checked.metadata.permissions().mode() & guisu_engine::verify::PERM_MASK;
    Ok(Some((checked.path, mode)))
}

/// Set or report the mode for one declared path.
///
/// Shared by the real and dry-run paths of [`apply_declared_modes`]: both
/// count the change; only the real path captures a backup and chmods.
///
/// # Errors
///
/// Returns an error when the backup capture or the permission change
/// fails.
#[cfg(unix)]
fn apply_one_declared_mode(
    abs_path: &AbsPath,
    current_mode: u32,
    mode: u32,
    dry_run: bool,
    stats: &ApplyStats,
    backup: Option<&mut BackupSession>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if current_mode == mode {
        debug!(
            path = %abs_path.as_path().display(),
            "mode directive: already correct, skipping"
        );
        return Ok(());
    }

    if dry_run {
        info!(
            "{} would chmod {:o} -> {:o}: {}",
            "→".bright_cyan(),
            current_mode,
            mode,
            abs_path.as_path().display()
        );
        stats.inc_mode_fixed();
        return Ok(());
    }

    if let Some(session) = backup {
        session.capture(abs_path.as_path(), false)?;
    }

    fs::set_permissions(abs_path.as_path(), fs::Permissions::from_mode(mode)).with_context(
        || {
            format!(
                "Failed to set mode {:o} on: {}",
                mode,
                abs_path.as_path().display()
            )
        },
    )?;
    stats.inc_mode_fixed();
    info!(
        "{} mode {:o} -> {:o}: {}",
        "✓".bright_green(),
        current_mode,
        mode,
        abs_path.as_path().display()
    );
    Ok(())
}

/// Apply the explicit `[mode]` declarations from `.guisu/state.toml`.
///
/// Each entry maps a dest-relative path (same `~/` convention as
/// `[remove]`) to an octal mode such as `"700"`. When the path exists in
/// the destination its mode is set exactly as declared — files and
/// directories alike, including widening or narrowing. This is the escape
/// hatch for paths whose mode git cannot carry (notably directories, whose
/// source modes are clone-umask noise).
///
/// Missing paths are silently skipped: a declaration for a path `apply`
/// has not created yet takes effect on a later run, and stays a no-op
/// otherwise. Existing modes are compared first, so an already-correct
/// path is not rewritten (and not backed up) — the pass is idempotent.
///
/// Paths that escape the destination root (absolute paths, `..` segments,
/// or symlinked parents pointing outside it) are rejected, mirroring the
/// remove-directive safety checks. A declared symlink is skipped without
/// error: its mode belongs to its target, not to the link.
#[cfg_attr(
    not(unix),
    expect(
        unused_mut,
        reason = "backup is only reborrowed mutably in the Unix branch"
    )
)]
fn apply_declared_modes(
    metadata: &guisu_engine::state::Metadata,
    dest_root: &AbsPath,
    dry_run: bool,
    stats: &ApplyStats,
    mut backup: Option<&mut BackupSession>,
) -> Result<()> {
    #[cfg(not(unix))]
    {
        // Mode bits are a Unix concept; on other platforms the declarations
        // are accepted but have nothing to act on. Validate them anyway so
        // a typo is still reported.
        for (declared, _) in metadata.mode.iter()? {
            resolve_declared_path(dest_root, declared)?;
        }
        let _ = (dry_run, stats, backup);
        Ok(())
    }
    #[cfg(unix)]
    {
        let canonical_dest_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
            format!(
                "Failed to resolve destination root: {}",
                dest_root.as_path().display()
            )
        })?;

        for (declared, mode) in metadata.mode.iter()? {
            let checked = checked_mode_path(dest_root, &canonical_dest_root, declared)?;
            let Some((abs_path, current_mode)) = checked else {
                debug!(declared, "mode directive: path absent or symlink, skipping");
                continue;
            };
            apply_one_declared_mode(
                &abs_path,
                current_mode,
                mode,
                dry_run,
                stats,
                backup.as_deref_mut(),
            )?;
        }
        Ok(())
    }
}

/// Validate mode values and destination paths before remove or chmod can run.
fn validate_declared_modes(
    metadata: &guisu_engine::state::Metadata,
    dest_root: &AbsPath,
) -> Result<()> {
    #[cfg(not(unix))]
    {
        for (declared, _) in metadata.mode.iter()? {
            resolve_declared_path(dest_root, declared)?;
        }
    }
    #[cfg(unix)]
    {
        let canonical_dest_root = fs::canonicalize(dest_root.as_path()).with_context(|| {
            format!(
                "Failed to resolve destination root: {}",
                dest_root.as_path().display()
            )
        })?;

        for (declared, _) in metadata.mode.iter()? {
            checked_mode_path(dest_root, &canonical_dest_root, declared)?;
        }
    }
    Ok(())
}

/// Setup content processor with decryptor and template renderer
pub(crate) fn setup_content_processor(
    source_dir: &std::path::Path,
    identities: &Arc<Vec<guisu_crypto::Identity>>,
    config: &guisu_config::Config,
) -> ContentProcessor<
    guisu_engine::adapters::crypto::CryptoDecryptorAdapter,
    guisu_engine::adapters::template::TemplateRendererAdapter,
> {
    use guisu_engine::adapters::crypto::CryptoDecryptorAdapter;
    use guisu_engine::adapters::template::TemplateRendererAdapter;

    let template_engine = crate::create_template_engine(source_dir, identities, config);

    // Every configured identity is handed to the decryptor: it tries them in
    // order, and reports `NoIdentity` when there are none. Generating a
    // throwaway key here would turn "no key configured" into a confusing
    // "no identity matched" decryption failure.
    let decryptor = CryptoDecryptorAdapter::new(identities.as_ref().clone());
    let renderer = TemplateRendererAdapter::new(template_engine);
    ContentProcessor::new(decryptor, renderer)
}

/// Read source state with optional ignore filtering
pub(crate) fn read_source_state(
    source_abs: AbsPath,
    source_dir: &std::path::Path,
    has_named_target: bool,
    config: &guisu_config::Config,
) -> Result<SourceState> {
    let spinner = if has_named_target {
        None
    } else {
        Some(progress::create_spinner("Reading source state..."))
    };

    let matcher = guisu_config::IgnoreMatcher::from_config(source_dir, config)
        .context("Failed to load ignore patterns from .guisu/ignores.toml")?;
    let source_state = SourceState::read_with_matcher(source_abs, Some(&matcher))
        .context("Failed to read source state with ignore matcher")?;

    if let Some(spinner) = spinner {
        spinner.finish_and_clear();
    }

    Ok(source_state)
}

/// Build target state from source state (process templates, decrypt files)
#[allow(clippy::too_many_arguments)]
fn build_target_state(
    filtered_source_state: &SourceState,
    processor: &ContentProcessor<
        guisu_engine::adapters::crypto::CryptoDecryptorAdapter,
        guisu_engine::adapters::template::TemplateRendererAdapter,
    >,
    source_abs: &AbsPath,
    dest_abs: &AbsPath,
    working_tree: &Path,
    config: &guisu_config::Config,
    all_variables: indexmap::IndexMap<String, serde_json::Value>,
    has_named_target: bool,
) -> Result<TargetState> {
    let spinner = if has_named_target {
        None
    } else {
        Some(progress::create_spinner(
            "Processing templates and encrypted files...",
        ))
    };

    let template_context = guisu_template::TemplateContext::with_guisu_context(
        source_abs.to_string(),
        working_tree.display().to_string(),
        dest_abs.to_string(),
        config.general.root_entry.display().to_string(),
        all_variables,
    );

    let template_context_value =
        serde_json::to_value(&template_context).context("Failed to serialize template context")?;

    let target_state =
        TargetState::from_source(filtered_source_state, processor, &template_context_value)?;

    if let Some(spinner) = spinner {
        spinner.finish_and_clear();
    }

    Ok(target_state)
}

/// Filter entries to apply based on file paths, ignore patterns, and create-once status
fn filter_entries_to_apply<'a>(
    target_state: &'a TargetState,
    filter_paths: Option<&Vec<guisu_core::path::RelPath>>,
    ignore_matcher: &guisu_config::IgnoreMatcher,
    metadata: &guisu_engine::state::Metadata,
    dest_abs: &AbsPath,
) -> Vec<&'a TargetEntry> {
    let allowed = |entry: &&TargetEntry| {
        if ignore_matcher.is_ignored(entry.path().as_path(), entry.is_directory()) {
            debug!(path = %entry.path(), "Skipping ignored file");
            return false;
        }
        if let Some(path_str) = entry.path().as_path().to_str()
            && metadata.is_create_once(path_str)
        {
            let dest_path = dest_abs.join(entry.path());
            if dest_path.as_path().exists() {
                debug!(path = %entry.path(), "Skipping create-once file that already exists");
                return false;
            }
        }
        true
    };

    let all_entries: Vec<&TargetEntry> = target_state.entries().collect();
    let selected: Vec<&TargetEntry> = all_entries
        .iter()
        .filter(|entry| {
            filter_paths.is_none_or(|filter| {
                filter
                    .iter()
                    .any(|path| path_matches_any_filter(entry.path(), std::slice::from_ref(path)))
            })
        })
        .filter(|entry| allowed(entry))
        .copied()
        .collect();

    let mut entries = selected.clone();
    if filter_paths.is_some() {
        for selected_entry in &selected {
            let selected_path = selected_entry.path();
            for candidate in &all_entries {
                if candidate.is_directory()
                    && path_matches_filter(selected_path, candidate.path())
                    && allowed(candidate)
                    && !entries.iter().any(|entry| entry.path() == candidate.path())
                {
                    entries.push(candidate);
                }
            }
        }
    }

    entries.sort_by(|a, b| a.path().as_path().cmp(b.path().as_path()));
    entries
}
/// Read destination content only for file entries.
///
/// Directory and symlink entries are compared via metadata in
/// `matches_dest_content`, and attempting to read a directory as a file
/// fails.
fn read_destination_for_entry(entry: &TargetEntry, dest_path: &AbsPath) -> Result<Option<Vec<u8>>> {
    match entry {
        TargetEntry::File { .. } => Ok(read_destination(dest_path)?),
        TargetEntry::Directory { .. } | TargetEntry::Symlink { .. } => Ok(None),
    }
}

/// Handle dry run mode for a single entry
fn handle_dry_run_entry(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    identities: &[guisu_crypto::Identity],
    stats: &ApplyStats,
    show_icons: bool,
    fail_on_decrypt_error: bool,
) -> Result<bool> {
    let dest_content = read_destination_for_entry(entry, dest_path)?;
    let needs_update = entry_needs_update(
        entry,
        dest_path,
        dest_content.as_deref(),
        identities,
        fail_on_decrypt_error,
    )?;
    if !needs_update {
        debug!(path = %entry.path(), "File is already up to date, skipping");
        return Ok(false);
    }

    debug!(path = %entry.path(), "Would apply entry");
    print_dry_run_entry(entry, show_icons);
    stats.record_dry_run(entry);
    Ok(true)
}

/// Did the destination fall out of sync with the target entry?
///
/// Returns `true` if applying this entry would write to the destination.
/// `MatchResult` collapses into a single "needs write" predicate here:
/// both `Missing` and `Modified` (and any future "stale" variant) count
/// as drift. Adding a new `MatchResult` variant forces a decision in
/// the `match` below — the compiler won't let a new variant be silently
/// bucketed into the wrong category.
fn entry_needs_update(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    dest_content: Option<&[u8]>,
    identities: &[guisu_crypto::Identity],
    fail_on_decrypt_error: bool,
) -> Result<bool> {
    use guisu_engine::verify::MatchResult;
    Ok(matches!(
        matches_dest_content(
            entry,
            dest_path,
            dest_content,
            identities,
            fail_on_decrypt_error
        )?,
        MatchResult::Missing | MatchResult::Modified
    ))
}

/// Review changed entries in interactive mode.
fn handle_interactive_conflict(
    db: &dyn guisu_engine::state::PersistentState,
    entry: &TargetEntry,
    dest_abs: &AbsPath,
    dest_path: &AbsPath,
    identities: &[guisu_crypto::Identity],
    handler: &mut ConflictHandler,
    fail_on_decrypt_error: bool,
) -> Result<bool> {
    // Only files are reviewed: the other entry kinds have no diff to show,
    // so they follow the plain changed-entry decision. Their comparison does
    // not read the destination content, which for a directory would fail.
    if !matches!(entry, TargetEntry::File { .. }) {
        return entry_needs_update(entry, dest_path, None, identities, fail_on_decrypt_error);
    }

    // Read the destination once. The conflict detection and the comparison
    // both need its content.
    let dest_content = read_destination_for_entry(entry, dest_path)?;

    // Nothing on disk yet: there is no destination content to review, so the
    // new file is created without a decision.
    if dest_content.is_none() {
        return Ok(true);
    }

    // Nothing to write: the destination already matches the target.
    if !entry_needs_update(
        entry,
        dest_path,
        dest_content.as_deref(),
        identities,
        fail_on_decrypt_error,
    )? {
        return Ok(false);
    }

    let last_written_hash = get_last_written_hash(db, entry);
    let change_type = ConflictHandler::detect_change_type(
        entry,
        dest_content.as_deref(),
        last_written_hash.as_ref().map(|arr| &arr[..]),
        identities,
    );

    // `detect_change_type` compares content only. A file whose content
    // matches but whose mode differs still needs a write, so it is reviewed
    // with the "mode changed" label.
    let action = handler.prompt_action(entry, dest_abs, change_type)?;
    match action {
        ConflictAction::Override => Ok(true),
        ConflictAction::Skip => {
            debug!(path = %entry.path(), "Skipping due to user choice");
            println!("  {} {}", "⏭".yellow(), entry.path().bright_white());
            Ok(false)
        }
        ConflictAction::Quit => Err(anyhow::anyhow!("Apply cancelled by user")),
    }
}

/// The path a destination file's content should actually be written to.
///
/// A symlinked destination keeps its symlink: the content goes to the file
/// the link points at. Renaming over the link itself would silently replace
/// the symlink with a regular file, which breaks setups where `~/.zshrc`
/// points into a managed directory.
///
/// # Errors
///
/// Returns an error if the destination is a symlink that cannot be resolved.
fn resolve_write_target(dest_path: &AbsPath) -> Result<AbsPath> {
    let Ok(metadata) = fs::symlink_metadata(dest_path.as_path()) else {
        // No file there yet: the destination is created as a regular file.
        return Ok(dest_path.clone());
    };

    if !metadata.file_type().is_symlink() {
        return Ok(dest_path.clone());
    }

    let resolved = fs::canonicalize(dest_path.as_path())
        .with_context(|| format!("Failed to resolve symlink: {dest_path:?}"))?;

    AbsPath::new(resolved).with_context(|| format!("Failed to resolve symlink: {dest_path:?}"))
}

/// Apply entry and handle errors, returning entry data for batch save
///
/// Returns `Some((path, content, mode))` if the entry was successfully applied and needs state saved
fn apply_entry_with_error_handling(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    dest_root: &AbsPath,
    identities: &[guisu_crypto::Identity],
    stats: &ApplyStats,
    show_icons: bool,
    fail_on_decrypt_error: bool,
) -> Option<BatchEntryData> {
    match apply_target_entry(
        entry,
        dest_path,
        dest_root,
        identities,
        fail_on_decrypt_error,
    ) {
        Ok(()) => {
            debug!(path = %entry.path(), "Applied entry successfully");
            print_success_entry(entry, show_icons);
            stats.record_success(entry);

            // Return entry data for batch save (files only — Modify entries
            // have been removed; removal is driven by Metadata).
            match entry {
                TargetEntry::File { content, mode, .. } => {
                    // Save decrypted content to match what was written to disk
                    let final_content = match decrypt_inline_age_values(
                        content,
                        identities,
                        fail_on_decrypt_error,
                    ) {
                        Ok(decrypted) => decrypted,
                        Err(e) => {
                            warn!(path = %entry.path(), error = %e, "Failed to decrypt inline age values for state saving");
                            // Fall back to original content to avoid data loss
                            content.clone()
                        }
                    };
                    Some((entry.path().to_string(), final_content, *mode))
                }
                _ => None,
            }
        }
        Err(e) => {
            warn!(path = %entry.path(), error = %e, "Failed to apply entry");
            print_error_entry(entry, &e, show_icons);
            stats.record_failure();
            None
        }
    }
}

/// Process entries sequentially (for interactive mode or dry run)
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn process_entries_sequential(
    db: &mut dyn guisu_engine::state::PersistentState,
    entries: Vec<&TargetEntry>,
    dest_abs: &AbsPath,
    identities: &[guisu_crypto::Identity],
    conflict_handler: &mut Option<ConflictHandler>,
    stats: &ApplyStats,
    show_icons: bool,
    dry_run: bool,
    fail_on_decrypt_error: bool,
    force: bool,
    mut backup: Option<&mut BackupSession>,
) -> Result<()> {
    // Pre-allocate capacity for worst case (all entries applied successfully)
    let mut batch_entries = Vec::with_capacity(entries.len());

    for entry in entries {
        let dest_path = dest_abs.join(entry.path());

        if dry_run {
            handle_dry_run_entry(
                entry,
                &dest_path,
                identities,
                stats,
                show_icons,
                fail_on_decrypt_error,
            )?;
        } else {
            validate_entry_destination_path(entry, dest_abs)?;
            let should_apply = if !force && let Some(handler) = conflict_handler {
                handle_interactive_conflict(
                    db,
                    entry,
                    dest_abs,
                    &dest_path,
                    identities,
                    handler,
                    fail_on_decrypt_error,
                )?
            } else {
                let dest_content = read_destination_for_entry(entry, &dest_path)?;
                entry_needs_update(
                    entry,
                    &dest_path,
                    dest_content.as_deref(),
                    identities,
                    fail_on_decrypt_error,
                )?
            };

            if should_apply {
                if let Some(session) = backup.as_deref_mut() {
                    // Capture the destination path before it is written or
                    // replaced. Directory entries only need their metadata and
                    // mode; file and symlink entries are captured
                    // non-recursively.
                    session.capture(dest_path.as_path(), false)?;

                    // A file entry whose destination is a symlink writes
                    // through the link into the resolved target. Capture that
                    // target too when it lives inside the destination root; the
                    // symlink itself was already recorded above.
                    if matches!(entry, TargetEntry::File { .. })
                        && fs::symlink_metadata(dest_path.as_path())
                            .is_ok_and(|metadata| metadata.file_type().is_symlink())
                        && let Ok(write_target) = resolve_write_target(&dest_path)
                        && write_target.as_path() != dest_path.as_path()
                        && session.contains_destination_path(write_target.as_path())
                    {
                        session.capture(write_target.as_path(), false)?;
                    }
                }

                if let Some(state_data) = apply_entry_with_error_handling(
                    entry,
                    &dest_path,
                    dest_abs,
                    identities,
                    stats,
                    show_icons,
                    fail_on_decrypt_error,
                ) {
                    batch_entries.push(state_data);
                }
            }
        }
    }

    // Batch save all successful entries to database
    if !batch_entries.is_empty() {
        guisu_engine::save_entry_states_batch(db, &batch_entries).map_err(|e| {
            warn!(error = %e, "Failed to save batch state to database");
            e
        })?;
    }

    Ok(())
}

/// Print where the backup run was saved after an apply run that captured paths.
fn report_backup_location(backup: Option<&BackupSession>) {
    if let Some(session) = backup
        && let Some(run_dir) = session.run_dir()
    {
        println!();
        println!("Backups saved to: {}", run_dir.display());
        println!("Restore with: guisu undo");
    }
}

impl Command for ApplyCommand {
    type Output = ApplyStats;
    #[allow(clippy::too_many_lines)]
    fn execute(&self, context: &mut RuntimeContext) -> anyhow::Result<ApplyStats> {
        // Extract paths and config from context. Every `config` use below
        // happens before `context.database_mut()`, so the immutable borrow
        // is released by the time we need exclusive access to the database.
        // The database itself is not cloned here — drift detection takes
        // an Arc clone inside its own scope and lets it drop before the
        // mutable database borrow further down.
        let source_abs = context.dotfiles_dir();
        let dest_abs = context.dest_dir().clone();
        let source_dir = context.source_dir();
        let config = &context.config;
        let working_tree = context.working_tree();

        // Load age identities for decryption
        let spinner = progress::create_spinner("Loading identities...");
        let identities = Arc::new(crate::common::load_age_identities(config));
        spinner.finish_and_clear();

        // Detect if output is to a terminal for icon auto mode
        let is_tty = std::io::stdout().is_terminal();
        let show_icons = config.ui.icons.should_show_icons(is_tty);

        // Get decryption failure handling configuration
        let fail_on_decrypt_error = config.age.fail_on_decrypt_error;

        // Load variables and create processor
        let all_variables = load_all_variables(source_dir, config)?;
        let processor = setup_content_processor(source_dir, &identities, config);

        // Load metadata for create-once tracking
        let metadata =
            guisu_engine::state::Metadata::load(source_dir).context("Failed to load metadata")?;

        // Create ignore matcher from .guisu/ignores.toml
        let ignore_matcher = guisu_config::IgnoreMatcher::from_config(source_dir, config)
            .context("Failed to load ignore patterns from .guisu/ignores.toml")?;

        // `has_named_target` is true when the user passed exactly one positional
        // path. Drives verbose-mode gates: spinner + drift-detection are
        // skipped because a single named target doesn't benefit from
        // progress bars or per-file conflict hints. The two "No files"
        // messages below are intentionally UNCONDITIONAL — silently
        // succeeding on a typo'd path is worse than a noisy info line.
        let has_named_target = !self.files.is_empty() && self.files.len() == 1;

        // Build filter paths if specific paths requested
        let filter_paths = if self.files.is_empty() {
            None
        } else {
            Some(crate::build_filter_paths(&self.files, &dest_abs)?)
        };

        // Validate state.toml paths and modes now, while deferring every
        // destination mutation until the source target has been built.
        validate_removed_paths(&metadata, &dest_abs)?;
        validate_declared_modes(&metadata, &dest_abs)?;

        // Read source state
        let source_state =
            read_source_state(source_abs.to_owned(), source_dir, has_named_target, config)?;

        // Build target state
        let mut target_state = build_target_state(
            &source_state,
            &processor,
            source_abs,
            &dest_abs,
            &working_tree,
            config,
            all_variables,
            has_named_target,
        )?;

        // Explicit `[mode]` declarations win over source-derived modes so
        // the entry loop writes files with the declared mode and the
        // needs-update comparison matches it.
        crate::target_state::overlay_declared_modes(&mut target_state, &metadata.mode)
            .context("Invalid [mode] declaration in .guisu/state.toml")?;

        // Filter first so only entries that survive selection, ignore, and
        // create-once checks can cause destination parents to be created.
        let entries_to_apply = filter_entries_to_apply(
            &target_state,
            filter_paths.as_ref(),
            &ignore_matcher,
            &metadata,
            &dest_abs,
        );

        // Fail fast before remove/mode directives or any entry write if an
        // actual target would traverse outside the canonical destination.
        for entry in &entries_to_apply {
            validate_entry_destination_path(entry, &dest_abs)?;
        }

        // State directives run only after source reading, template rendering,
        // and target construction succeed. Keep their passes before entries so
        // remove and mode behavior remains deterministic.
        let stats = Arc::new(ApplyStats::new());
        let mut backup = if self.backup && !self.dry_run {
            Some(BackupSession::new(&dest_abs, source_dir)?)
        } else {
            None
        };
        if let Err(error) = apply_removed_paths(
            &metadata,
            &dest_abs,
            &guisu_engine::RealSystem,
            self.dry_run,
            &stats,
            backup.as_mut(),
        ) {
            report_backup_location(backup.as_ref());
            return Err(error);
        }
        if let Err(error) =
            apply_declared_modes(&metadata, &dest_abs, self.dry_run, &stats, backup.as_mut())
        {
            report_backup_location(backup.as_ref());
            return Err(error);
        }

        if source_state.is_empty() {
            info!("No files to apply");
            report_backup_location(backup.as_ref());
            return Ok(stats.snapshot());
        }

        if entries_to_apply.is_empty() {
            info!("No matching files to apply");
            report_backup_location(backup.as_ref());
            return Ok(stats.snapshot());
        }

        // Create conflict handler for interactive mode
        let mut conflict_handler = if self.interactive && !self.dry_run {
            Some(ConflictHandler::new(config.clone(), identities.clone()))
        } else {
            None
        };

        // Sequential processing. `filter_entries_to_apply` already sorts
        // `entries_to_apply` by path, so output order is deterministic across
        // runs. Parallel execution was removed because rayon `par_iter()`
        // produces non-deterministic print order — see "apply ordering" in
        // CHANGELOG if the regression needs revisiting.
        let process_result = process_entries_sequential(
            context.database_mut(),
            entries_to_apply,
            &dest_abs,
            &identities,
            &mut conflict_handler,
            &stats,
            show_icons,
            self.dry_run,
            fail_on_decrypt_error,
            self.force,
            backup.as_mut(),
        );
        report_backup_location(backup.as_ref());
        process_result?;

        // Return stats instead of printing here
        // The caller (lib.rs) will print the summary after hooks complete

        let failed_count = stats.failed();
        if failed_count > 0 {
            return Err(anyhow::anyhow!("Failed to apply {failed_count} entries"));
        }

        Ok(stats.snapshot())
    }
}

/// Apply a single target entry to the destination
#[allow(clippy::too_many_lines)]
#[cfg_attr(
    not(unix),
    expect(unused_variables, reason = "mode handling only applies on Unix")
)]
fn apply_target_entry(
    entry: &TargetEntry,
    dest_path: &AbsPath,
    dest_root: &AbsPath,
    identities: &[guisu_crypto::Identity],
    fail_on_decrypt_error: bool,
) -> Result<()> {
    match entry {
        TargetEntry::File { content, mode, .. } => {
            // Ensure parent directory exists
            validate_entry_destination_path(entry, dest_root)?;
            create_destination_parents(dest_path, dest_root)?;

            // Check if file exists and save its permissions
            #[cfg(unix)]
            let existing_mode = if dest_path.as_path().exists() {
                use std::os::unix::fs::PermissionsExt;
                fs::metadata(dest_path.as_path())
                    .ok()
                    .map(|m| m.permissions().mode())
            } else {
                None
            };

            // Decrypt inline age values before writing to destination
            // This allows source files to contain age:... encrypted values
            // but destination files get plaintext (for applications to use)
            let final_content =
                decrypt_inline_age_values(content, identities, fail_on_decrypt_error)?;

            // A symlinked destination keeps its symlink: the content goes to
            // the file the link points at. Renaming over the link itself
            // would silently replace the symlink with a regular file.
            let write_target = resolve_write_target(dest_path)?;
            let canonical_root = fs::canonicalize(dest_root.as_path())?;
            let canonical_write_target = if write_target.as_path().exists() {
                fs::canonicalize(write_target.as_path()).with_context(|| {
                    format!(
                        "Failed to resolve write target: {}",
                        write_target.as_path().display()
                    )
                })?
            } else {
                let parent = write_target
                    .as_path()
                    .parent()
                    .context("Write target has no parent")?;
                let canonical_parent = fs::canonicalize(parent).with_context(|| {
                    format!(
                        "Failed to resolve write target parent: {}",
                        parent.display()
                    )
                })?;
                let file_name = write_target
                    .as_path()
                    .file_name()
                    .context("Write target has no file name")?;
                canonical_parent.join(file_name)
            };
            ensure_within_dest_root(
                &canonical_write_target,
                &canonical_root,
                &entry.path().to_string(),
                false,
            )?;

            // Write to a temporary file next to the destination and rename it into
            // place. Writing in place truncates the destination first, so a
            // crash, a full disk or a Ctrl-C would leave the user with an
            // empty or half-written ~/.zshrc. The rename makes the swap
            // atomic.
            let parent = write_target
                .as_path()
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut temp = tempfile::NamedTempFile::new_in(parent).with_context(|| {
                format!("Failed to create temporary file in {}", parent.display())
            })?;

            temp.write_all(&final_content)
                .with_context(|| format!("Failed to write file content: {dest_path:?}"))?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                // Determine permissions to use
                // - If source has mode, use it (source is authoritative)
                // - Otherwise, preserve existing permissions if file existed
                // - Default to 0o600 (owner read/write only) for security
                let mode_to_use = mode.or(existing_mode).unwrap_or(DEFAULT_SECURE_MODE);

                // Set the mode before the rename, so the file never exists
                // at the destination with the wrong permissions.
                let permissions = std::fs::Permissions::from_mode(mode_to_use);
                temp.as_file()
                    .set_permissions(permissions)
                    .with_context(|| format!("Failed to set permissions: {dest_path:?}"))?;
            }

            temp.persist(write_target.as_path())
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to move file into place: {dest_path:?}"))?;

            Ok(())
        }

        TargetEntry::Directory { mode, .. } => {
            // Directory modes are unmanaged unless state.toml explicitly
            // declares one. The target mode is applied as soon as the
            // directory is created, before sorted child entries run.
            validate_entry_destination_path(entry, dest_root)?;
            let declared = dest_path
                .as_path()
                .strip_prefix(dest_root.as_path())
                .context("Directory target is not under destination root")?
                .to_string_lossy()
                .into_owned();
            let canonical_dest_root = fs::canonicalize(dest_root.as_path())?;
            if let Some(existing) =
                inspect_declared_destination_path(dest_root, &declared, &canonical_dest_root)?
            {
                if existing.is_symlink {
                    anyhow::bail!("refusing to apply directory through symlink: {dest_path:?}");
                }
                if !existing.metadata.is_dir() {
                    anyhow::bail!("directory target is occupied by a non-directory: {dest_path:?}");
                }
            }
            #[cfg(unix)]
            if let Some(mode) = mode {
                use std::os::unix::fs::DirBuilderExt;
                use std::os::unix::fs::PermissionsExt;

                let canonical_dest_root =
                    fs::canonicalize(dest_root.as_path()).with_context(|| {
                        format!(
                            "Failed to resolve destination root: {}",
                            dest_root.as_path().display()
                        )
                    })?;
                let declared = dest_path
                    .as_path()
                    .strip_prefix(dest_root.as_path())
                    .context("Directory target is not under destination root")?
                    .to_string_lossy()
                    .into_owned();
                let existing =
                    inspect_declared_destination_path(dest_root, &declared, &canonical_dest_root)?;
                if existing.as_ref().is_some_and(|checked| checked.is_symlink) {
                    anyhow::bail!(
                        "refusing to apply directory mode through symlink: {dest_path:?}"
                    );
                }

                if existing.is_none() {
                    create_destination_parents(dest_path, dest_root)?;
                    let mut builder = fs::DirBuilder::new();
                    // mkdir applies the process umask atomically. The exact
                    // declared mode is then installed before child entries;
                    // the initial permissions can only be more restrictive.
                    builder.mode(directory_creation_mode(*mode));
                    builder
                        .create(dest_path.as_path())
                        .with_context(|| format!("Failed to create directory: {dest_path:?}"))?;
                }
                let checked =
                    inspect_declared_destination_path(dest_root, &declared, &canonical_dest_root)?
                        .context("Created directory should exist")?;
                if checked.is_symlink || !checked.metadata.is_dir() {
                    anyhow::bail!("directory target is not a real directory: {dest_path:?}");
                }
                let canonical = fs::canonicalize(dest_root.as_path())?;
                ensure_within_dest_root(checked.path.as_path(), &canonical, &declared, false)?;
                fs::set_permissions(checked.path.as_path(), fs::Permissions::from_mode(*mode))
                    .with_context(|| format!("Failed to set permissions: {dest_path:?}"))?;
            } else {
                create_destination_parents(dest_path, dest_root)?;
                if !dest_path.as_path().exists() {
                    fs::create_dir(dest_path.as_path())
                        .with_context(|| format!("Failed to create directory: {dest_path:?}"))?;
                }
            }

            #[cfg(not(unix))]
            {
                create_destination_parents(dest_path, dest_root)?;
                if !dest_path.as_path().exists() {
                    fs::create_dir(dest_path.as_path())
                        .with_context(|| format!("Failed to create directory: {dest_path:?}"))?;
                }
            }

            Ok(())
        }

        TargetEntry::Symlink { target, .. } => {
            // Ensure parent directory exists
            validate_entry_destination_path(entry, dest_root)?;
            create_destination_parents(dest_path, dest_root)?;

            // Remove existing symlink/file if it exists. Use
            // `symlink_metadata` so a dangling symlink or a symlink to a
            // directory is replaced as a link (never followed), and an
            // existing *empty* directory can be replaced while a non-empty
            // one is refused by `remove_dir` to preserve user data.
            match fs::symlink_metadata(dest_path.as_path()) {
                Ok(metadata) if metadata.is_dir() => {
                    fs::remove_dir(dest_path.as_path()).with_context(|| {
                        format!(
                            "Failed to remove existing directory (must be empty): {dest_path:?}"
                        )
                    })?;
                }
                Ok(_) => {
                    fs::remove_file(dest_path.as_path()).with_context(|| {
                        format!("Failed to remove existing file/symlink: {dest_path:?}")
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("Failed to inspect existing destination: {dest_path:?}")
                    });
                }
            }

            // Create symlink
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                symlink(target, dest_path.as_path())
                    .with_context(|| format!("Failed to create symlink: {dest_path:?}"))?;
            }

            #[cfg(windows)]
            {
                use std::os::windows::fs::symlink_file;
                symlink_file(target, dest_path.as_path())
                    .with_context(|| format!("Failed to create symlink: {dest_path:?}"))?;
            }

            Ok(())
        }
    }
}

impl ApplyStats {
    fn record_success(&self, entry: &TargetEntry) {
        match entry {
            TargetEntry::File { .. } => self.inc_files(),
            TargetEntry::Directory { .. } => self.inc_directories(),
            TargetEntry::Symlink { .. } => self.inc_symlinks(),
        }
    }

    fn record_failure(&self) {
        self.inc_failed();
    }

    fn record_dry_run(&self, entry: &TargetEntry) {
        // Same as success for counting purposes
        self.record_success(entry);
    }
}

/// Print a dry-run entry
fn print_dry_run_entry(entry: &TargetEntry, use_nerd_fonts: bool) {
    use lscolors::{LsColors, Style};
    use std::sync::atomic::{AtomicBool, Ordering};

    // Print blank line before first file to separate from INFO message
    static FIRST_PRINT: AtomicBool = AtomicBool::new(true);
    if FIRST_PRINT.swap(false, Ordering::Relaxed) {
        println!();
    }

    let lscolors = LsColors::from_env().unwrap_or_default();
    let path = entry.path();
    let display_path = format!("~/{path}");

    // Get file icon
    let (is_directory, is_symlink) = match entry {
        TargetEntry::File { .. } => (false, false),
        TargetEntry::Directory { .. } => (true, false),
        TargetEntry::Symlink { .. } => (false, true),
    };

    let icon_info = crate::ui::icons::FileIconInfo {
        path: display_path.as_str(),
        is_directory,
        is_symlink,
    };
    let icon = crate::ui::icons::icon_for_file(&icon_info, use_nerd_fonts);

    // Get color style
    let file_style = lscolors
        .style_for_path(&display_path)
        .map_or_default(Style::to_nu_ansi_term_style);

    let styled_icon = file_style.paint(icon);
    let styled_path = file_style.paint(&display_path);

    println!("  {styled_icon} {styled_path}");
}

/// Print a successful entry
fn print_success_entry(entry: &TargetEntry, use_nerd_fonts: bool) {
    use lscolors::{LsColors, Style};

    let lscolors = LsColors::from_env().unwrap_or_default();
    let path = entry.path();
    let display_path = format!("~/{path}");

    // Get file icon
    let (is_directory, is_symlink) = match entry {
        TargetEntry::File { .. } => (false, false),
        TargetEntry::Directory { .. } => (true, false),
        TargetEntry::Symlink { .. } => (false, true),
    };

    let icon_info = crate::ui::icons::FileIconInfo {
        path: display_path.as_str(),
        is_directory,
        is_symlink,
    };
    let icon = crate::ui::icons::icon_for_file(&icon_info, use_nerd_fonts);

    // Get color style
    let file_style = lscolors
        .style_for_path(&display_path)
        .map_or_default(Style::to_nu_ansi_term_style);

    let styled_icon = file_style.paint(icon);
    let styled_path = file_style.paint(&display_path);

    println!("  {} {} {}", "✓".bright_green(), styled_icon, styled_path);
}

/// Print an error entry
fn print_error_entry(entry: &TargetEntry, error: &anyhow::Error, use_nerd_fonts: bool) {
    use lscolors::{LsColors, Style};

    let lscolors = LsColors::from_env().unwrap_or_default();
    let path = entry.path();
    let display_path = format!("~/{path}");

    // Get file icon
    let (is_directory, is_symlink) = match entry {
        TargetEntry::File { .. } => (false, false),
        TargetEntry::Directory { .. } => (true, false),
        TargetEntry::Symlink { .. } => (false, true),
    };

    let icon_info = crate::ui::icons::FileIconInfo {
        path: display_path.as_str(),
        is_directory,
        is_symlink,
    };
    let icon = crate::ui::icons::icon_for_file(&icon_info, use_nerd_fonts);

    // Get color style
    let file_style = lscolors
        .style_for_path(&display_path)
        .map_or_default(Style::to_nu_ansi_term_style);

    let styled_icon = file_style.paint(icon);
    let styled_path = file_style.paint(&display_path);

    println!(
        "  {} {} {} - {}",
        "✗".bright_red(),
        styled_icon,
        styled_path,
        error.to_string().red()
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #![expect(
        clippy::indexing_slicing,
        reason = "tests use known fixture indexes; production code is checked"
    )]
    use super::*;
    use guisu_core::path::AbsPath;
    use guisu_engine::entry::TargetEntry;
    use guisu_engine::hash_content;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn directory_creation_mode_is_owner_restricted_and_umask_only_clears_bits() {
        assert_eq!(directory_creation_mode(0o777), 0o700);
        assert_eq!(directory_creation_mode(0o750), 0o700);
        assert_eq!(directory_creation_mode(0o640), 0o600);
        assert_eq!(directory_creation_mode(0o500), 0o500);
        // mkdir applies umask by clearing bits from its requested mode.
        assert_eq!(directory_creation_mode(0o777) & !0o022, 0o700);
    }

    /// A persistent state that keeps everything in memory, so the apply loop
    /// can be driven without a database file.
    #[derive(Default)]
    struct TestState {
        entries: std::collections::BTreeMap<(String, Vec<u8>), Vec<u8>>,
    }

    impl guisu_engine::state::PersistentState for TestState {
        fn get(&self, bucket: &str, key: &[u8]) -> guisu_core::Result<Option<Vec<u8>>> {
            Ok(self
                .entries
                .get(&(bucket.to_owned(), key.to_vec()))
                .cloned())
        }

        fn set(&mut self, bucket: &str, key: &[u8], value: &[u8]) -> guisu_core::Result<()> {
            self.entries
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
            self.entries.remove(&(bucket.to_owned(), key.to_vec()));
            Ok(())
        }

        fn delete_bucket(&mut self, bucket: &str) -> guisu_core::Result<()> {
            self.entries.retain(|(name, _), _| name != bucket);
            Ok(())
        }

        fn for_each(
            &self,
            bucket: &str,
            f: &mut guisu_engine::state::PersistentStateVisitor<'_>,
        ) -> guisu_core::Result<()> {
            for ((name, key), value) in &self.entries {
                if name == bucket {
                    f(key, value)?;
                }
            }
            Ok(())
        }
    }

    /// A reviewer that answers with a fixed action.
    fn reviewer(action: ConflictAction) -> ConflictHandler {
        let config = std::sync::Arc::new(guisu_config::Config::default());
        ConflictHandler::with_chooser(config, std::sync::Arc::new(Vec::new()), move |_prompt| {
            Ok(action)
        })
    }

    /// A changed file: the destination holds something else than the source.
    fn changed_entry(dest_dir: &AbsPath, name: &str) -> (TargetEntry, AbsPath) {
        let rel = guisu_core::path::RelPath::new(name.into()).expect("invalid rel path");
        let dest_path = dest_dir.join(&rel);
        std::fs::write(dest_path.as_path(), b"local edit").expect("write destination");

        let content = b"source content".to_vec();
        let entry = TargetEntry::File {
            path: rel,
            content_hash: hash_content(&content),
            content,
            mode: None,
        };
        (entry, dest_path)
    }

    /// Skip leaves the destination as it is.
    #[test]
    fn interactive_review_skip_leaves_the_destination_alone() {
        let temp = TempDir::new().expect("create temp dir");
        let dest_dir = AbsPath::new(std::fs::canonicalize(temp.path()).expect("canonicalize"))
            .expect("create AbsPath");
        let (entry, dest_path) = changed_entry(&dest_dir, "file.txt");
        let mut handler = reviewer(ConflictAction::Skip);

        let should_apply = handle_interactive_conflict(
            &TestState::default(),
            &entry,
            &dest_dir,
            &dest_path,
            &[],
            &mut handler,
            false,
        )
        .expect("review should succeed");

        assert!(!should_apply, "skip must not write the file");
        assert_eq!(
            std::fs::read(dest_path.as_path()).expect("read destination"),
            b"local edit"
        );
    }

    /// Apply writes the source over the destination.
    #[test]
    fn interactive_review_override_writes_the_source() {
        let temp = TempDir::new().expect("create temp dir");
        let dest_dir = AbsPath::new(std::fs::canonicalize(temp.path()).expect("canonicalize"))
            .expect("create AbsPath");
        let (entry, dest_path) = changed_entry(&dest_dir, "file.txt");
        let mut handler = reviewer(ConflictAction::Override);

        let should_apply = handle_interactive_conflict(
            &TestState::default(),
            &entry,
            &dest_dir,
            &dest_path,
            &[],
            &mut handler,
            false,
        )
        .expect("review should succeed");

        assert!(should_apply, "override must write the file");
    }

    /// Quit stops the whole run: the entries after the reviewed one are left
    /// untouched.
    #[test]
    fn interactive_review_quit_stops_the_run() {
        let temp = TempDir::new().expect("create temp dir");
        let dest_dir = AbsPath::new(std::fs::canonicalize(temp.path()).expect("canonicalize"))
            .expect("create AbsPath");
        let (first, first_dest) = changed_entry(&dest_dir, "a-first.txt");
        let (second, second_dest) = changed_entry(&dest_dir, "b-second.txt");

        let mut handler = Some(reviewer(ConflictAction::Quit));
        let mut db = TestState::default();
        let stats = ApplyStats::new();

        let result = process_entries_sequential(
            &mut db,
            vec![&first, &second],
            &dest_dir,
            &[],
            &mut handler,
            &stats,
            false,
            false,
            false,
            false,
            None,
        );

        assert!(result.is_err(), "quit must abort the run");
        assert_eq!(
            std::fs::read(first_dest.as_path()).expect("read destination"),
            b"local edit",
            "the reviewed file must not be written"
        );
        assert_eq!(
            std::fs::read(second_dest.as_path()).expect("read destination"),
            b"local edit",
            "files after the quit must not be written"
        );
    }

    // Tests for decrypt_inline_age_values

    #[test]
    fn test_decrypt_inline_age_values_no_age_prefix() {
        let content = b"password: my-secret";
        let identities = vec![];

        let result = decrypt_inline_age_values(content, &identities, true).unwrap();
        assert_eq!(result, content);
    }

    #[test]
    fn test_decrypt_inline_age_values_empty_identities() {
        // A file that carries an inline `age:` value but has no identity to
        // decrypt it with. Failing loudly is the point: the alternative is
        // writing the ciphertext into the destination and calling it a
        // success.
        let identity = guisu_crypto::Identity::generate();
        let encrypted = guisu_crypto::encrypt_inline("s3cret", &[identity.to_public()]).unwrap();
        let content = format!("password: {encrypted}\n").into_bytes();

        let result = decrypt_inline_age_values(&content, &[], true);

        assert!(
            result.is_err(),
            "expected an error when no identity is available"
        );
    }

    #[test]
    fn test_decrypt_inline_age_values_binary_content() {
        // Binary content (invalid UTF-8)
        let content = b"\xFF\xFE\xFD\xFC";
        let identities = vec![guisu_crypto::Identity::generate()];

        let result = decrypt_inline_age_values(content, &identities, true).unwrap();
        // Should return original binary content as-is
        assert_eq!(result, content);
    }

    #[test]
    fn test_decrypt_inline_age_values_empty_content() {
        let content = b"";
        let identities = vec![];

        let result = decrypt_inline_age_values(content, &identities, true).unwrap();
        assert_eq!(result, b"");
    }

    #[test]
    fn test_decrypt_inline_age_values_no_encrypted_values() {
        let content = b"username: john\npassword: plain-text";
        let identities = vec![guisu_crypto::Identity::generate()];

        let result = decrypt_inline_age_values(content, &identities, true).unwrap();
        // Should return original content when no age: prefix found
        assert_eq!(result, content);
    }

    // Tests for ApplyCommand structure

    #[test]
    fn test_apply_command_default_fields() {
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: false,
            force: false,
            interactive: false,
            backup: false,
        };

        assert_eq!(cmd.files, [] as [std::path::PathBuf; 0]);
        assert!(!cmd.dry_run);
        assert!(!cmd.force);
        assert!(!cmd.interactive);
        assert!(!cmd.backup);
    }

    #[test]
    fn test_apply_command_with_files() {
        let cmd = ApplyCommand {
            files: vec![PathBuf::from("file1.txt"), PathBuf::from("file2.txt")],
            dry_run: false,
            force: false,
            interactive: false,
            backup: false,
        };

        assert_eq!(cmd.files.len(), 2);
        assert_eq!(cmd.files[0], PathBuf::from("file1.txt"));
    }

    #[test]
    fn test_apply_command_dry_run() {
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: true,
            force: false,
            interactive: false,
            backup: false,
        };

        assert!(cmd.dry_run);
    }

    #[test]
    fn test_apply_command_force() {
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: false,
            force: true,
            interactive: false,
            backup: false,
        };

        assert!(cmd.force);
    }

    #[test]
    fn test_apply_command_interactive() {
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: false,
            force: false,
            interactive: true,
            backup: false,
        };

        assert!(cmd.interactive);
    }

    #[test]
    fn test_apply_command_clone() {
        let cmd = ApplyCommand {
            files: vec![PathBuf::from("test.txt")],
            dry_run: true,
            force: false,
            interactive: false,
            backup: false,
        };

        let cloned = cmd.clone();
        assert_eq!(cloned.files, cmd.files);
        assert_eq!(cloned.dry_run, cmd.dry_run);
        assert_eq!(cloned.force, cmd.force);
        assert_eq!(cloned.interactive, cmd.interactive);
        assert_eq!(cloned.backup, cmd.backup);
    }

    #[test]
    fn test_apply_target_entry_chmods_existing_dest_file() {
        // Regression test: when source has a different mode than the
        // existing destination file, `apply` must chmod the destination
        // to match. Previously, `OpenOptions::mode()` was a no-op for
        // already-existing files, so a `0o600` dest would silently stay
        // `0o600` even when source was `0o644`.
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel = guisu_core::path::RelPath::new("perm.txt".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);

        // Pre-create dest file with 0o600.
        std::fs::write(dest_path.as_path(), b"old content").expect("Failed to write dest");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dest_path.as_path(), std::fs::Permissions::from_mode(0o600))
                .expect("Failed to chmod dest");
        }

        // Source entry declares 0o644.
        let content = b"new content".to_vec();
        let content_hash = hash_content(&content);
        let entry = TargetEntry::File {
            path: guisu_core::path::RelPath::new("perm.txt".into()).expect("Invalid rel path"),
            content,
            content_hash,
            mode: Some(0o644),
        };

        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("apply failed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let actual_mode = std::fs::metadata(dest_path.as_path())
                .expect("dest missing after apply")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                actual_mode, 0o644,
                "apply must chmod existing dest to source mode (was {actual_mode:o})"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_target_entry_keeps_a_symlinked_destination_a_symlink() {
        // A symlinked destination keeps its symlink: the content is written
        // to the file the link points at. Renaming over the link itself
        // would replace the symlink with a regular file.
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel = guisu_core::path::RelPath::new("link.txt".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);

        let real_file = dest_dir.as_path().join("real.txt");
        std::fs::write(&real_file, b"old").expect("Failed to write real file");
        std::os::unix::fs::symlink(&real_file, dest_path.as_path())
            .expect("Failed to create symlink");

        let content = b"new content".to_vec();
        let content_hash = hash_content(&content);
        let entry = TargetEntry::File {
            path: rel,
            content,
            content_hash,
            mode: Some(0o644),
        };

        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("apply failed");

        let metadata =
            std::fs::symlink_metadata(dest_path.as_path()).expect("destination disappeared");
        assert!(
            metadata.file_type().is_symlink(),
            "the destination must stay a symlink"
        );
        assert_eq!(
            std::fs::read(&real_file).expect("real file missing"),
            b"new content",
            "the content must land in the file the link points at"
        );
    }

    #[test]
    fn test_apply_target_entry_leaves_no_temporary_files_behind() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel = guisu_core::path::RelPath::new("file.txt".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);

        let content = b"content".to_vec();
        let content_hash = hash_content(&content);
        let entry = TargetEntry::File {
            path: rel,
            content,
            content_hash,
            mode: Some(0o644),
        };

        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("apply failed");

        let leftovers: Vec<_> = std::fs::read_dir(dest_dir.as_path())
            .expect("Failed to read destination dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name() != "file.txt")
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            leftovers.is_empty(),
            "apply left temporary files behind: {leftovers:?}"
        );
    }

    #[test]
    fn test_apply_symlink_refuses_nonempty_destination_directory() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel_path = guisu_core::path::RelPath::new("occupied".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel_path);
        std::fs::create_dir(dest_path.as_path()).expect("Failed to create destination dir");
        let preserved = dest_path.as_path().join("user-data.txt");
        std::fs::write(&preserved, b"keep me").expect("Failed to write user data");
        let entry = TargetEntry::Symlink {
            path: rel_path,
            target: PathBuf::from("target"),
        };

        let result = apply_target_entry(&entry, &dest_path, &dest_dir, &[], false);

        assert!(result.is_err(), "nonempty destination must not be removed");
        assert_eq!(
            std::fs::read(&preserved).expect("user data was removed"),
            b"keep me"
        );
    }

    #[test]
    fn test_apply_removed_paths_removes_dest_relative_path() {
        // Regression test: a dest-relative path declared in `Metadata::remove`
        // is removed from the destination on apply. Missing paths are an
        // idempotent no-op.
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        // Pre-create two files: one will be removed, one stays.
        let victim = dest_dir.as_path().join("victim.txt");
        let survivor = dest_dir.as_path().join("survivor.txt");
        std::fs::write(&victim, b"remove me").expect("Failed to write victim");
        std::fs::write(&survivor, b"keep me").expect("Failed to write survivor");

        let mut metadata = guisu_engine::state::Metadata::default();
        // Use dest-relative filenames, NOT the absolute paths — the
        // security guard rejects absolute paths.
        metadata.remove.add("victim.txt".to_owned());
        metadata.remove.add("not-there.txt".to_owned());

        apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        )
        .expect("apply_removed_paths failed");

        assert!(!victim.exists(), "victim should have been removed");
        assert!(survivor.exists(), "survivor must not be touched");
    }

    #[test]
    fn test_apply_removed_paths_rejects_absolute_path() {
        // Security: an absolute path in Metadata::remove would otherwise let
        // a malicious state.toml delete files outside the destination root
        // (since `Path::join` ignores the base when given an absolute
        // argument). The function must bail.
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        // Pre-create a "victim" outside the dest tree.
        let outside = temp.path().join("outside.txt");
        std::fs::write(&outside, b"sensitive").expect("Failed to write outside victim");
        let absolute_outside = outside.to_string_lossy().into_owned();

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add(absolute_outside);

        let result = apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        );
        assert!(
            result.is_err(),
            "apply_removed_paths must reject absolute path escape"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("is absolute"),
            "error should mention absolute-path rejection, got: {err}"
        );
        assert!(
            outside.exists(),
            "victim outside dest must NOT be deleted by apply_removed_paths"
        );
    }

    #[test]
    fn test_apply_removed_paths_respects_dry_run() {
        // Regression: --dry-run must not actually delete the file. The
        // function emits a "would remove" line and returns Ok without
        // touching the filesystem.
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        let victim = dest_dir.as_path().join("victim.txt");
        std::fs::write(&victim, b"keep me in dry run").expect("Failed to write victim");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("victim.txt".to_owned());

        apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            true,
            &ApplyStats::new(),
            None,
        )
        .expect("dry-run must not error");

        assert!(victim.exists(), "dry-run must not actually remove the file");
    }

    /// Regression test: `handle_dry_run_entry` must only emit output for
    /// entries that actually drifted against the destination. An entry
    /// whose target content already matches the dest is a no-op for
    /// `apply` and must be skipped (returning `false`, no `record_dry_run`,
    /// no `print_dry_run_entry`). An entry whose target content differs
    /// from the dest must be reported (returning `true`).
    ///
    /// This pins the polarity: the previous bug had the conditions
    /// inverted, so dry-run printed only up-to-date files and silently
    /// hid the drifted ones — the opposite of the intended behaviour.
    #[test]
    fn dry_run_entry_skips_up_to_date_and_prints_drifted() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        // Entry 1: dest already matches target — should be skipped.
        let up_to_date_content = b"already in sync".to_vec();
        let up_to_date_path = dest_dir.as_path().join("up_to_date.txt");
        std::fs::write(&up_to_date_path, &up_to_date_content).expect("Failed to write dest");

        let up_to_date_entry = TargetEntry::File {
            path: guisu_core::path::RelPath::new("up_to_date.txt".into())
                .expect("Invalid rel path"),
            content: up_to_date_content.clone(),
            content_hash: hash_content(&up_to_date_content),
            mode: None,
        };
        let up_to_date_dest = dest_dir.join(up_to_date_entry.path());

        // Entry 2: dest missing — should be reported as would-apply.
        let drifted_content = b"new content not on dest yet".to_vec();
        let drifted_entry = TargetEntry::File {
            path: guisu_core::path::RelPath::new("drifted.txt".into()).expect("Invalid rel path"),
            content: drifted_content.clone(),
            content_hash: hash_content(&drifted_content),
            mode: None,
        };
        let drifted_dest = dest_dir.join(drifted_entry.path());

        let stats = ApplyStats::new();

        // Up-to-date entry: handle_dry_run_entry must return Ok(false) and
        // record nothing.
        let applied = handle_dry_run_entry(
            &up_to_date_entry,
            &up_to_date_dest,
            &[],
            &stats,
            false,
            false,
        )
        .expect("handle_dry_run_entry failed on up-to-date entry");
        assert!(
            !applied,
            "up-to-date entry must not be reported by dry-run, got applied=true"
        );
        assert_eq!(
            stats.files(),
            0,
            "up-to-date entry must not increment dry-run file count"
        );

        // Drifted entry must report and bump stats.files() to 1.
        let applied =
            handle_dry_run_entry(&drifted_entry, &drifted_dest, &[], &stats, false, false)
                .expect("handle_dry_run_entry failed on drifted entry");
        assert!(
            applied,
            "drifted entry must be reported by dry-run, got applied=false"
        );
        assert_eq!(
            stats.files(),
            1,
            "drifted entry must increment dry-run file count exactly once"
        );
    }

    /// Regression: dry-run `apply_removed_paths` must bump stats so the
    /// summary headline counts pending removes.
    #[test]
    fn test_apply_removed_paths_increments_stats_on_dry_run() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        let victim = dest_dir.as_path().join("victim.txt");
        std::fs::write(&victim, b"remove me").expect("Failed to write victim");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("victim.txt".to_owned());

        let stats = ApplyStats::new();
        apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            true,
            &stats,
            None,
        )
        .expect("apply_removed_paths dry-run must not error");

        assert!(
            stats.total() >= 1,
            "dry-run must record at least one pending remove in stats, got total={}",
            stats.total()
        );
    }

    /// Both `info!("No files to apply")` and `info!("No matching files to apply")`
    /// must be UNCONDITIONAL. A user who explicitly named a single path
    /// (e.g. `guisu apply ~/.bashrc`) needs to see "nothing to apply"
    /// when their path is filtered out — silent failure is worse than
    /// a single info line. We assert via `include_str!` rather than
    /// capturing log output; `tracing-subscriber` for one test isn't
    /// worth the dep.
    #[test]
    fn test_no_matching_files_message_always_emitted() {
        let src = include_str!("apply.rs").replace("\r\n", "\n");
        let window_before = |needle: &str| -> &str {
            let idx = src
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` must exist in apply.rs"));
            &src[idx.saturating_sub(160)..idx]
        };

        for needle in [
            "info!(\"No files to apply\")",
            "info!(\"No matching files to apply\")",
        ] {
            assert!(
                !window_before(needle).contains("!is_single_file"),
                "`{needle}` must NOT be gated on `!is_single_file` \
                 — single-path users need to see why nothing was applied"
            );
        }
    }

    /// Progress spinners remain suppressed for a named target.
    #[test]
    fn test_named_target_gates_remain_on_spinners() {
        let src = include_str!("apply.rs").replace("\r\n", "\n");
        for needle in [
            "create_spinner(\"Reading source state...\")",
            "Processing templates and encrypted files...",
        ] {
            let idx = src
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` must exist in apply.rs"));
            let window = &src[idx.saturating_sub(160)..idx];
            assert!(
                window.contains("has_named_target"),
                "spinner for {needle} must be gated on a named target"
            );
        }
    }

    /// `entry_needs_update` must use an exhaustive `match` on `MatchResult`
    /// rather than `!= MatchResult::Match`. The exhaustive form forces
    /// a decision on every future variant — `Missing` and `Modified`
    /// count as drift today, but if `MatchResult` gains e.g. `Stale`
    /// or `SymlinkTarget`, the compiler pins the call site until someone
    /// consciously decides where the new variant belongs.
    #[test]
    fn test_entry_needs_update_uses_exhaustive_match() {
        let src = include_str!("apply.rs").replace("\r\n", "\n");
        // Locate the function body — find the definition line and walk
        // forward to its closing `}`.
        let def_idx = src
            .find("fn entry_needs_update(")
            .expect("entry_needs_update must exist");
        let body_start = src[def_idx..]
            .find('{')
            .map(|o| def_idx + o + 1)
            .expect("function body must start with `{{`");
        let body_end = src[body_start..]
            .find("\n}\n")
            .map(|o| body_start + o)
            .expect("function body must end with `}}` at column 0");
        let body = &src[body_start..body_end];

        assert!(
            body.contains("matches!(") || body.contains("match "),
            "entry_needs_update must branch on MatchResult via match/matches! \
             rather than `!= MatchResult::Match`"
        );
        assert!(
            !body.contains("!= MatchResult::Match")
                && !body.contains("!= guisu_engine::verify::MatchResult::Match"),
            "entry_needs_update must not use the `!= Match` collapsing pattern \
             (forces new variants through exhaustive decision)"
        );
        // And pin the explicit variants we currently bucket as drift.
        assert!(
            body.contains("Missing"),
            "entry_needs_update body must enumerate `Missing`"
        );
        assert!(
            body.contains("Modified"),
            "entry_needs_update body must enumerate `Modified`"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_target_entry_creates_directory_without_touching_existing_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel =
            guisu_core::path::RelPath::new("nested/managed".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);

        // Directory modes are not managed (git does not record them), so
        // apply creates the directory and never chmods it.
        let entry = TargetEntry::Directory {
            path: rel,
            mode: None,
        };
        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("create directory");

        assert!(dest_path.as_path().is_dir());

        // A pre-existing directory keeps its mode across re-apply.
        std::fs::set_permissions(dest_path.as_path(), std::fs::Permissions::from_mode(0o700))
            .expect("set permissions");
        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false)
            .expect("re-apply existing directory");
        let mode = std::fs::metadata(dest_path.as_path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_target_entry_creates_symlink_with_dangling_target() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel = guisu_core::path::RelPath::new("link".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);

        let entry = TargetEntry::Symlink {
            path: rel,
            target: PathBuf::from("missing-target"),
        };
        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("create symlink");

        let metadata = std::fs::symlink_metadata(dest_path.as_path()).expect("symlink metadata");
        assert!(metadata.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(dest_path.as_path()).expect("read link"),
            PathBuf::from("missing-target")
        );
        assert!(
            !dest_path.as_path().exists(),
            "target is intentionally dangling"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_target_entry_replaces_empty_directory_with_symlink() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let rel = guisu_core::path::RelPath::new("replaced".into()).expect("Invalid rel path");
        let dest_path = dest_dir.join(&rel);
        std::fs::create_dir(dest_path.as_path()).expect("create empty directory");

        let entry = TargetEntry::Symlink {
            path: rel,
            target: PathBuf::from("elsewhere"),
        };
        apply_target_entry(&entry, &dest_path, &dest_dir, &[], false).expect("replace directory");

        let metadata = std::fs::symlink_metadata(dest_path.as_path()).expect("symlink metadata");
        assert!(metadata.file_type().is_symlink());
    }

    #[test]
    fn test_apply_removed_paths_resolves_tilde_relative_to_dest_root() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");

        let victim = dest_dir.as_path().join(".cache/foo");
        std::fs::create_dir_all(victim.parent().expect("parent")).expect("create cache dir");
        std::fs::write(&victim, b"remove me").expect("write victim");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("~/.cache/foo".to_owned());

        apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        )
        .expect("apply_removed_paths failed");

        assert!(!victim.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_removed_paths_removes_dangling_symlink() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = AbsPath::new(temp_canon).expect("Failed to create AbsPath");
        let link = dest_dir.as_path().join("dangling");
        std::os::unix::fs::symlink(dest_dir.as_path().join("missing"), &link)
            .expect("create dangling symlink");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("dangling".to_owned());

        apply_removed_paths(
            &metadata,
            &dest_dir,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        )
        .expect("apply_removed_paths failed");

        assert!(std::fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn test_apply_removed_paths_rejects_traversal() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = temp_canon.join("dest");
        std::fs::create_dir(&dest_dir).expect("create dest");
        let dest_abs = AbsPath::new(dest_dir).expect("abs dest");

        let outside = temp_canon.join("outside.txt");
        std::fs::write(&outside, b"sensitive").expect("write outside");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("../outside.txt".to_owned());

        let result = apply_removed_paths(
            &metadata,
            &dest_abs,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        );

        assert!(result.is_err());
        assert!(outside.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_removed_paths_rejects_symlinked_parent_escape() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon =
            std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp dir");
        let dest_dir = temp_canon.join("dest");
        let outside_dir = temp_canon.join("outside");
        std::fs::create_dir(&dest_dir).expect("create dest");
        std::fs::create_dir(&outside_dir).expect("create outside");
        let victim = outside_dir.join("victim.txt");
        std::fs::write(&victim, b"sensitive").expect("write outside victim");
        std::os::unix::fs::symlink(&outside_dir, dest_dir.join("escape"))
            .expect("create escaping symlink");
        let dest_abs = AbsPath::new(dest_dir).expect("abs dest");

        let mut metadata = guisu_engine::state::Metadata::default();
        metadata.remove.add("escape/victim.txt".to_owned());

        let result = apply_removed_paths(
            &metadata,
            &dest_abs,
            &guisu_engine::RealSystem,
            false,
            &ApplyStats::new(),
            None,
        );

        let err = result.expect_err("symlinked parent escape must be rejected");
        assert!(
            err.to_string().contains("escapes the destination root"),
            "unexpected error: {err}"
        );
        assert!(victim.exists());
    }
}
