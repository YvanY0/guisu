//! Conflict resolution for apply command
//!
//! Handles three-state comparison (target, lastWritten, actual) and interactive prompts using ratatui.

use anyhow::{Context, Result, anyhow};
use guisu_core::path::AbsPath;
use guisu_engine::entry::TargetEntry;
use owo_colors::OwoColorize;
use std::fs;
use subtle::ConstantTimeEq;

use crate::ui::{
    ChangePreview, ChangeSummary, ConflictAction, ConflictPrompt, DiffFormat, DiffViewer,
};
use guisu_config::Config;

// File permission constants
const PERM_MASK: u32 = 0o7777; // Permission bits mask (rwxrwxrwx)

/// Present the standard multi-option conflict prompt and return the chosen action.
///
/// When `with_diff` is true, "Diff" is offered as the first option so callers
/// can loop on it (show the full diff, then re-prompt), letting the user
/// request a diff before committing.
///
/// Binary callers pass `false` because there is nothing meaningful to diff.
/// Text-file callers pass `true` and handle the resulting `ConflictAction::Diff`
/// by re-rendering the diff and looping.
pub(crate) fn select_action(prompt: &str, with_diff: bool) -> Result<ConflictAction> {
    use std::io::Write;

    use dialoguer::{Select, theme::ColorfulTheme};

    let mut options: Vec<&str> = vec![
        "Overwrite - apply source changes",
        "Skip - keep destination as-is",
        "All Overwrite - apply source for all remaining",
        "All Skip - keep all remaining as-is",
        "Quit - exit operation",
    ];
    if with_diff {
        options.insert(0, "Diff - view full changes");
    }

    // console (dialoguer's input backend) only parses CSI arrow sequences
    // ("ESC [ A"). Terminals left in application cursor mode (smkx) — e.g.
    // inside tmux, or after a shell that leaves it enabled — send SS3
    // sequences ("ESC O A") instead, which would make the menu
    // unnavigable. Disable application cursor keys (rmkx) for the duration
    // of the prompt, then restore (smkx) afterwards.
    let mut stdout = std::io::stdout();
    write!(stdout, "\x1b[?1l\x1b>").context("Failed to write to stdout")?;
    stdout.flush().context("Failed to flush stdout")?;
    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .items(&options)
        .default(0)
        .interact();
    write!(stdout, "\x1b[?1h\x1b=").context("Failed to write to stdout")?;
    stdout.flush().context("Failed to flush stdout")?;
    let selection = selection.context("Failed to read user input")?;

    Ok(map_select_index(selection, with_diff))
}

/// Map a `dialoguer::Select` index to a `ConflictAction`, accounting for the
/// optional leading "Diff" option.
///
/// Extracted from `select_action` so the mapping is testable without a TTY
/// (dialoguer's `interact()` requires one).
///
/// Option ordering:
///
/// | `with_diff` | 0 | 1 | 2 | 3 | 4 | 5 |
/// |---|---|---|---|---|---|---|
/// | `false`     | Override | Skip | AllOverride | AllSkip | Quit | — |
/// | `true`      | Diff | Override | Skip | AllOverride | AllSkip | Quit |
fn map_select_index(selection: usize, with_diff: bool) -> ConflictAction {
    match (with_diff, selection) {
        (true, 0) => ConflictAction::Diff,
        (false, 0) | (true, 1) => ConflictAction::Override,
        (false, 1) | (true, 2) => ConflictAction::Skip,
        (false, 2) | (true, 3) => ConflictAction::AllOverride,
        (false, 3) | (true, 4) => ConflictAction::AllSkip,
        _ => ConflictAction::Quit,
    }
}

/// Type of change detected
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    /// Only destination was modified locally
    LocalModification,
    /// Only source was updated
    SourceUpdate,
    /// Both source and destination were modified (true conflict)
    TrueConflict,
}

/// Result of three-way comparison
///
/// Used by both status and apply commands to ensure consistent behavior
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreeWayComparisonResult {
    /// No changes detected (all three states match)
    NoChange,
    /// Only source changed (can safely update)
    SourceChanged,
    /// Only destination changed (local modification)
    DestinationChanged,
    /// Both changed to different values (conflict)
    BothChanged,
    /// Both changed but converged to same value (no action needed)
    Converged,
}

impl From<ThreeWayComparisonResult> for Option<ChangeType> {
    fn from(result: ThreeWayComparisonResult) -> Self {
        match result {
            ThreeWayComparisonResult::NoChange | ThreeWayComparisonResult::Converged => None,
            ThreeWayComparisonResult::SourceChanged => Some(ChangeType::SourceUpdate),
            ThreeWayComparisonResult::DestinationChanged => Some(ChangeType::LocalModification),
            ThreeWayComparisonResult::BothChanged => Some(ChangeType::TrueConflict),
        }
    }
}

/// Perform three-way comparison of content hashes
///
/// This is the canonical implementation used by both `status` and `apply` commands
/// to ensure consistent behavior when detecting changes.
///
/// # Arguments
///
/// * `source_hash` - Hash of processed source content (templates rendered, files decrypted)
/// * `dest_hash` - Hash of actual destination file content
/// * `base_hash` - Optional hash of last written content (from database)
///
/// # Returns
///
/// Returns the comparison result indicating which states changed
#[must_use]
pub fn compare_three_way(
    source_hash: &[u8],
    dest_hash: &[u8],
    base_hash: Option<&[u8]>,
) -> ThreeWayComparisonResult {
    if let Some(base) = base_hash {
        // Three-way comparison with base state
        let source_changed = !bool::from(source_hash.ct_eq(base));
        let dest_changed = !bool::from(dest_hash.ct_eq(base));

        match (source_changed, dest_changed) {
            (false, false) => ThreeWayComparisonResult::NoChange,
            (true, false) => ThreeWayComparisonResult::SourceChanged,
            (false, true) => ThreeWayComparisonResult::DestinationChanged,
            (true, true) => {
                // Both changed - check if they converged to same content
                if bool::from(source_hash.ct_eq(dest_hash)) {
                    ThreeWayComparisonResult::Converged
                } else {
                    ThreeWayComparisonResult::BothChanged
                }
            }
        }
    } else {
        // No base state - two-way comparison
        if bool::from(source_hash.ct_eq(dest_hash)) {
            ThreeWayComparisonResult::NoChange
        } else {
            // Content differs, but we can't tell who changed
            // Conservatively treat as source update (safer to update)
            ThreeWayComparisonResult::SourceChanged
        }
    }
}

/// Conflict handler that manages three-state comparison and user interaction
pub struct ConflictHandler {
    /// Whether to override all remaining conflicts
    override_all: bool,
    /// Configuration (shared, unused but kept for future use)
    _config: std::sync::Arc<Config>,
    /// Diff viewer
    diff_viewer: DiffViewer,
    /// Age identities for decrypting inline age values
    identities: std::sync::Arc<Vec<guisu_crypto::Identity>>,
}

impl ConflictHandler {
    /// Create a new conflict handler
    #[must_use]
    pub fn new(
        config: std::sync::Arc<Config>,
        identities: std::sync::Arc<Vec<guisu_crypto::Identity>>,
    ) -> Self {
        let diff_format = config.ui.diff_format.parse().unwrap_or(DiffFormat::Unified);
        let diff_viewer = DiffViewer::new(diff_format, config.ui.context_lines);

        Self {
            override_all: false,
            _config: config,
            diff_viewer,
            identities,
        }
    }

    /// Detect the type of change for the given entry
    ///
    /// Returns:
    /// - `None` if no change detected
    /// - `Some(LocalModification)` if only destination was modified
    /// - `Some(SourceUpdate)` if only source was updated
    /// - `Some(TrueConflict)` if both were modified
    ///
    /// # Arguments
    ///
    /// * `entry` - The target entry to check
    /// * `dest_abs` - Absolute path to the destination directory
    /// * `last_written_hash` - Last written content hash from database (if available)
    ///
    /// # Returns
    ///
    /// Returns the type of change detected, or None if file is up to date
    ///
    /// # Errors
    ///
    /// Returns an error if reading the destination file fails
    pub fn detect_change_type(
        entry: &TargetEntry,
        dest_abs: &AbsPath,
        last_written_hash: Option<&[u8]>,
        identities: &[guisu_crypto::Identity],
    ) -> Result<Option<ChangeType>> {
        // Only check files
        let TargetEntry::File {
            content: target_content,
            ..
        } = entry
        else {
            return Ok(None);
        };

        let dest_path = dest_abs.join(entry.path());

        // If destination doesn't exist, no conflict (will be created)
        if !dest_path.as_path().exists() {
            return Ok(None);
        }

        // Read actual content
        let actual_content = fs::read(dest_path.as_path())
            .with_context(|| format!("Failed to read destination file: {dest_path}"))?;

        // Decrypt inline age: values in target_content before hashing (to match status behavior).
        // The content is borrowed, not copied: the previous version cloned
        // the whole file four times over to look for the `age:` marker.
        let decrypted = if identities.is_empty() {
            None
        } else {
            std::str::from_utf8(target_content)
                .ok()
                .filter(|content_str| content_str.contains("age:"))
                .and_then(|content_str| {
                    guisu_crypto::decrypt_file_content(content_str, identities).ok()
                })
        };

        // Compute hashes for three-way comparison
        let target_hash = match &decrypted {
            Some(decrypted) => guisu_engine::hash_content(decrypted.as_bytes()),
            None => guisu_engine::hash_content(target_content),
        };
        let actual_hash = guisu_engine::hash_content(&actual_content);

        // Use the unified three-way comparison function
        let result = compare_three_way(&target_hash, &actual_hash, last_written_hash);
        Ok(result.into())
    }

    /// Prompt user for action when a change is detected
    ///
    /// # Arguments
    ///
    /// * `entry` - The target entry with the change
    /// * `dest_abs` - Absolute path to the destination directory
    /// * `last_written_content` - Last written content from database (for merge)
    /// * `change_type` - Type of change detected
    ///
    /// # Returns
    ///
    /// Returns the user's chosen action
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Reading file content fails
    /// - Generating diff or preview fails
    /// - User interaction (TUI prompt) fails
    pub fn prompt_action(
        &mut self,
        entry: &TargetEntry,
        dest_abs: &AbsPath,
        _last_written_content: Option<&[u8]>,
        change_type: ChangeType,
    ) -> Result<ConflictAction> {
        // If override_all is set, always return Override
        if self.override_all {
            return Ok(ConflictAction::Override);
        }

        let TargetEntry::File {
            content: target_content,
            mode: _target_mode,
            ..
        } = entry
        else {
            return Err(anyhow!("Cannot handle conflict for non-file entry"));
        };

        // Decrypt inline age: values in target_content before displaying
        let target_content = self.decrypt_inline_age_values(target_content);

        let dest_path = dest_abs.join(entry.path());
        let actual_content = fs::read(dest_path.as_path())
            .with_context(|| format!("Failed to read destination file: {dest_path}"))?;

        // Check if binary
        if is_binary(&target_content) || is_binary(&actual_content) {
            // Use appropriate messaging based on change type
            let title = match change_type {
                ChangeType::LocalModification => "Local modification:",
                ChangeType::SourceUpdate => "Source updated:",
                ChangeType::TrueConflict => "Conflict:",
            };

            println!(
                "\n{} {} (binary file)",
                title.yellow().bold(),
                entry.path().bright_white()
            );
            println!("{}", "Binary files cannot be merged or previewed.".dimmed());
            println!("Choose Override to use source version, or Skip to keep destination.\n");

            // Simple prompt for binary files
            return Self::simple_prompt(entry);
        }

        // Generate change summary and preview
        let target_str = String::from_utf8_lossy(&target_content);
        let actual_str = String::from_utf8_lossy(&actual_content);

        let summary = ChangeSummary::from_texts(&actual_str, &target_str);
        // Show complete diff content (no line limit) for better review
        let preview = ChangePreview::from_texts(&actual_str, &target_str, usize::MAX);

        // Create and run interactive prompt with change type info
        let mut prompt =
            ConflictPrompt::new(entry.path().to_string(), summary, preview, change_type);

        loop {
            let action = prompt.run()?;

            match action {
                ConflictAction::Diff => {
                    // Show full diff
                    self.show_diff(entry, dest_abs)?;
                    println!("\nPress Enter to continue...");
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input)?;
                    // Continue prompting
                }
                ConflictAction::AllOverride => {
                    self.override_all = true;
                    return Ok(ConflictAction::Override);
                }
                other => return Ok(other),
            }
        }
    }

    /// Simple prompt for binary files (no preview/merge available)
    fn simple_prompt(_entry: &TargetEntry) -> Result<ConflictAction> {
        select_action("Binary file - choose action", false)
    }

    /// Show a diff between target and actual states
    fn show_diff(&self, entry: &TargetEntry, dest_abs: &AbsPath) -> Result<()> {
        let TargetEntry::File {
            content: target_content,
            mode: target_mode,
            ..
        } = entry
        else {
            return Ok(());
        };

        let dest_path = dest_abs.join(entry.path());
        let actual_content = fs::read(dest_path.as_path())
            .with_context(|| format!("Failed to read destination file: {dest_path}"))?;

        // Get actual mode
        #[cfg(unix)]
        let actual_mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(dest_path.as_path())
                .ok()
                .map(|m| m.permissions().mode())
        };
        #[cfg(not(unix))]
        let actual_mode: Option<u32> = None;

        // Decrypt inline age: values in target_content before displaying
        let target_content = self.decrypt_inline_age_values(target_content);

        // Check if binary
        if is_binary(&target_content) || is_binary(&actual_content) {
            println!("{}", "Binary files differ".bold());
            return Ok(());
        }

        // Generate text diff using new diff viewer
        let target_str = String::from_utf8_lossy(&target_content);
        let actual_str = String::from_utf8_lossy(&actual_content);

        let mut stdout = std::io::stdout();
        self.diff_viewer.display(
            &mut stdout,
            &actual_str,
            &target_str,
            "actual (destination)",
            "target (source)",
        )?;

        // Show mode diff if applicable
        #[cfg(unix)]
        if let (Some(target_m), Some(actual_m)) = (target_mode, actual_mode)
            && (target_m & PERM_MASK) != (actual_m & PERM_MASK)
        {
            println!();
            println!("old mode {actual_m:06o}");
            println!("new mode {target_m:06o}");
        }

        Ok(())
    }

    /// Decrypt inline age: encrypted values in file content
    ///
    /// This function scans the content for age:base64(...) patterns and decrypts them,
    /// allowing source files to store encrypted secrets while previews show plaintext.
    ///
    /// If decryption fails or no identities are available, returns the original content unchanged.
    fn decrypt_inline_age_values(&self, content: &[u8]) -> Vec<u8> {
        // Convert to string (if not valid UTF-8, return original)
        let Ok(content_str) = String::from_utf8(content.to_vec()) else {
            return content.to_vec(); // Binary file, return as-is
        };

        // Check if content contains age: prefix (quick check before decrypting)
        if !content_str.contains("age:") {
            return content.to_vec(); // No encrypted values, return as-is
        }

        // If no identities available, return original content
        if self.identities.is_empty() {
            return content.to_vec();
        }

        // Decrypt all inline age values
        match guisu_crypto::decrypt_file_content(&content_str, &self.identities) {
            Ok(decrypted) => decrypted.into_bytes(),
            Err(_) => {
                // If decryption fails, return original content
                // This allows the preview to show encrypted values
                content.to_vec()
            }
        }
    }
}

/// Check if content is binary
pub(crate) fn is_binary(content: &[u8]) -> bool {
    // Simple heuristic: check for null bytes in first 8KB
    content.iter().take(8000).any(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    // Helper function to create hash from string using blake3
    fn hash(s: &str) -> Vec<u8> {
        guisu_engine::hash_content(s.as_bytes()).to_vec()
    }

    // Tests for compare_three_way function

    #[test]
    fn test_compare_three_way_no_change() {
        // All three states match
        let source_hash = hash("content");
        let dest_hash = hash("content");
        let base_hash = hash("content");

        let result = compare_three_way(&source_hash, &dest_hash, Some(&base_hash));
        assert_eq!(result, ThreeWayComparisonResult::NoChange);
    }

    #[test]
    fn test_compare_three_way_source_changed() {
        // Only source was updated
        let source_hash = hash("new content");
        let dest_hash = hash("old content");
        let base_hash = hash("old content");

        let result = compare_three_way(&source_hash, &dest_hash, Some(&base_hash));
        assert_eq!(result, ThreeWayComparisonResult::SourceChanged);
    }

    #[test]
    fn test_compare_three_way_destination_changed() {
        // Only destination was modified
        let source_hash = hash("old content");
        let dest_hash = hash("modified content");
        let base_hash = hash("old content");

        let result = compare_three_way(&source_hash, &dest_hash, Some(&base_hash));
        assert_eq!(result, ThreeWayComparisonResult::DestinationChanged);
    }

    #[test]
    fn test_compare_three_way_both_changed_conflict() {
        // Both source and destination changed to different values
        let source_hash = hash("source update");
        let dest_hash = hash("dest modification");
        let base_hash = hash("original");

        let result = compare_three_way(&source_hash, &dest_hash, Some(&base_hash));
        assert_eq!(result, ThreeWayComparisonResult::BothChanged);
    }

    #[test]
    fn test_compare_three_way_both_changed_converged() {
        // Both changed but ended up with same content
        let source_hash = hash("same new content");
        let dest_hash = hash("same new content");
        let base_hash = hash("old content");

        let result = compare_three_way(&source_hash, &dest_hash, Some(&base_hash));
        assert_eq!(result, ThreeWayComparisonResult::Converged);
    }

    #[test]
    fn test_compare_three_way_no_base_same_content() {
        // No base state, source and destination match
        let source_hash = hash("content");
        let dest_hash = hash("content");

        let result = compare_three_way(&source_hash, &dest_hash, None);
        assert_eq!(result, ThreeWayComparisonResult::NoChange);
    }

    #[test]
    fn test_compare_three_way_no_base_different_content() {
        // No base state, content differs (treat as source update)
        let source_hash = hash("source content");
        let dest_hash = hash("dest content");

        let result = compare_three_way(&source_hash, &dest_hash, None);
        assert_eq!(result, ThreeWayComparisonResult::SourceChanged);
    }

    // Tests for is_binary function

    #[test]
    fn test_is_binary_empty_content() {
        assert!(!is_binary(b""));
    }

    #[test]
    fn test_is_binary_text_content() {
        let text = b"This is plain text content\nWith multiple lines\nNo null bytes";
        assert!(!is_binary(text));
    }

    #[test]
    fn test_is_binary_with_null_byte() {
        let binary = b"Some text\0with a null byte";
        assert!(is_binary(binary));
    }

    #[test]
    fn test_is_binary_null_at_start() {
        let binary = b"\0Binary content starts with null";
        assert!(is_binary(binary));
    }

    #[test]
    fn test_is_binary_null_at_end() {
        let binary = b"Binary content ends with null\0";
        assert!(is_binary(binary));
    }

    #[test]
    fn test_is_binary_utf8_with_unicode() {
        let text = "Unicode text with émojis 🚀 and special chars: ñ, ü, ö".as_bytes();
        assert!(!is_binary(text));
    }

    #[test]
    fn test_is_binary_large_text_file() {
        // Create large text content (> 8KB)
        let large_text = "Line of text\n".repeat(1000);
        assert!(!is_binary(large_text.as_bytes()));
    }

    #[test]
    fn test_is_binary_null_beyond_8kb() {
        // Null byte after 8KB should not be detected
        let mut content = vec![b'a'; 9000];
        content[8500] = 0; // Put null beyond the check limit
        assert!(!is_binary(&content));
    }

    #[test]
    fn test_is_binary_null_within_8kb() {
        // Null byte within 8KB should be detected
        let mut content = vec![b'a'; 9000];
        content[7000] = 0; // Put null within check limit
        assert!(is_binary(&content));
    }

    // Tests for From<ThreeWayComparisonResult> conversion

    #[test]
    fn test_conversion_no_change() {
        let result = ThreeWayComparisonResult::NoChange;
        let change_type: Option<ChangeType> = result.into();
        assert_eq!(change_type, None);
    }

    #[test]
    fn test_conversion_source_changed() {
        let result = ThreeWayComparisonResult::SourceChanged;
        let change_type: Option<ChangeType> = result.into();
        assert_eq!(change_type, Some(ChangeType::SourceUpdate));
    }

    #[test]
    fn test_conversion_destination_changed() {
        let result = ThreeWayComparisonResult::DestinationChanged;
        let change_type: Option<ChangeType> = result.into();
        assert_eq!(change_type, Some(ChangeType::LocalModification));
    }

    #[test]
    fn test_conversion_both_changed() {
        let result = ThreeWayComparisonResult::BothChanged;
        let change_type: Option<ChangeType> = result.into();
        assert_eq!(change_type, Some(ChangeType::TrueConflict));
    }

    #[test]
    fn test_conversion_converged() {
        let result = ThreeWayComparisonResult::Converged;
        let change_type: Option<ChangeType> = result.into();
        assert_eq!(change_type, None);
    }

    // Tests for ChangeType and ThreeWayComparisonResult enums

    #[test]
    fn test_change_type_equality() {
        assert_eq!(ChangeType::LocalModification, ChangeType::LocalModification);
        assert_ne!(ChangeType::LocalModification, ChangeType::SourceUpdate);
        assert_ne!(ChangeType::LocalModification, ChangeType::TrueConflict);
    }

    #[test]
    fn test_three_way_comparison_result_equality() {
        assert_eq!(
            ThreeWayComparisonResult::NoChange,
            ThreeWayComparisonResult::NoChange
        );
        assert_ne!(
            ThreeWayComparisonResult::NoChange,
            ThreeWayComparisonResult::SourceChanged
        );
        assert_ne!(
            ThreeWayComparisonResult::BothChanged,
            ThreeWayComparisonResult::Converged
        );
    }

    #[test]
    fn test_map_select_index_no_diff_variant() {
        // Binary prompt — five options, no Diff.
        assert_eq!(map_select_index(0, false), ConflictAction::Override);
        assert_eq!(map_select_index(1, false), ConflictAction::Skip);
        assert_eq!(map_select_index(2, false), ConflictAction::AllOverride);
        assert_eq!(map_select_index(3, false), ConflictAction::AllSkip);
        assert_eq!(map_select_index(4, false), ConflictAction::Quit);
    }

    #[test]
    fn test_map_select_index_with_diff_variant() {
        // Text prompt — Diff is the first option, shifting every other index by 1.
        assert_eq!(map_select_index(0, true), ConflictAction::Diff);
        assert_eq!(map_select_index(1, true), ConflictAction::Override);
        assert_eq!(map_select_index(2, true), ConflictAction::Skip);
        assert_eq!(map_select_index(3, true), ConflictAction::AllOverride);
        assert_eq!(map_select_index(4, true), ConflictAction::AllSkip);
        assert_eq!(map_select_index(5, true), ConflictAction::Quit);
    }

    #[test]
    fn test_map_select_index_out_of_range_falls_back_to_quit() {
        // Defensive default — anything past the offered options is treated as Quit
        // so a malformed TTY selection can't silently apply.
        assert_eq!(map_select_index(99, false), ConflictAction::Quit);
        assert_eq!(map_select_index(usize::MAX, true), ConflictAction::Quit);
    }
}
