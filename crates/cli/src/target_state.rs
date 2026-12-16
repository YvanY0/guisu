//! Shared target-state construction for the read-only commands.
//!
//! `status` and `diff` need the same thing: the rendered and decrypted
//! content of every managed file. Each used to carry its own serial copy
//! of that loop, while `apply` did the same work in parallel through
//! `TargetState::from_source`. The copies also drifted apart: `diff`
//! skipped ignored entries while `status` did not, and both handled
//! per-file failures differently.
//!
//! This module is the single implementation both commands use.

use guisu_core::path::RelPath;
use guisu_engine::adapters::crypto::CryptoDecryptorAdapter;
use guisu_engine::adapters::template::TemplateRendererAdapter;
use guisu_engine::entry::{SourceEntry, TargetEntry};
use guisu_engine::processor::ContentProcessor;
use guisu_engine::state::{ModeConfig, SourceState, TargetState};
use rayon::prelude::*;

/// Overlay explicit `[mode]` declarations from `.guisu/state.toml` onto the
/// target entries.
///
/// A declared path's target mode becomes the declaration itself, for files
/// and directories alike. After this, every downstream comparison (apply's
/// needs-update check, `diff`, `verify`, `status`) and the entry writer use
/// the declared mode instead of the source-derived one, so a declared file
/// is written with its declared mode in the same pass and no later step
/// clobbers it. Declared paths that are not managed entries are left for
/// the dest-side pre-pass in `apply` (and the unmanaged loops in `verify`
/// and `diff`).
///
/// # Errors
///
/// Returns an error if any declared mode string is not valid octal.
pub(crate) fn overlay_declared_modes(
    target_state: &mut TargetState,
    mode_config: &ModeConfig,
) -> anyhow::Result<()> {
    for (declared, mode) in mode_config.iter()? {
        let bare = declared.strip_prefix("~/").unwrap_or(declared);
        let Ok(rel) = RelPath::new(std::path::PathBuf::from(bare)) else {
            // Not a usable dest-relative path (`.`, empty, …). The
            // dest-side loops resolve the same key through
            // `resolve_declared_path` and report the problem there.
            continue;
        };
        match target_state.get_mut(&rel) {
            Some(
                TargetEntry::File {
                    mode: entry_mode, ..
                }
                | TargetEntry::Directory {
                    mode: entry_mode, ..
                },
            ) => {
                *entry_mode = Some(mode);
            }
            Some(TargetEntry::Symlink { .. }) | None => {}
        }
    }
    Ok(())
}

/// Build the target state for `status` and `diff`.
///
/// Entries are filtered first (by the requested paths and by the ignore
/// patterns) and then processed in parallel: reading the file, decrypting
/// it and rendering the template are all CPU-bound work that used to run
/// on a single core.
///
/// A file that fails to process is reported through `on_error` and left out
/// of the target state, so one bad file does not sink the whole run.
pub(crate) fn build_target_state<F>(
    source_state: &SourceState,
    processor: &ContentProcessor<CryptoDecryptorAdapter, TemplateRendererAdapter>,
    template_ctx_value: &serde_json::Value,
    filter_paths: Option<&Vec<RelPath>>,
    ignore_matcher: &guisu_config::IgnoreMatcher,
    identities: &[guisu_crypto::Identity],
    on_error: F,
) -> TargetState
where
    F: Fn(&RelPath, &guisu_core::Error) + Send + Sync,
{
    let entries: Vec<TargetEntry> = source_state
        .entries()
        .filter(|entry| {
            let target_path = entry.target_path();
            if let Some(filter) = filter_paths
                && !crate::utils::filter::path_matches_any_filter(target_path, filter)
            {
                return false;
            }
            !ignore_matcher.is_ignored(target_path.as_path(), entry.is_directory())
        })
        .par_bridge()
        .filter_map(|entry| {
            match process_entry(
                source_state,
                entry,
                processor,
                template_ctx_value,
                identities,
                &on_error,
            ) {
                Ok(entry) => Some(entry),
                Err(e) => {
                    on_error(entry.target_path(), &e);
                    None
                }
            }
        })
        .collect();

    let mut target_state = TargetState::new();
    for entry in entries {
        target_state.add(entry);
    }
    target_state
}

/// Turn one source entry into its target entry.
fn process_entry<F>(
    source_state: &SourceState,
    source_entry: &SourceEntry,
    processor: &ContentProcessor<CryptoDecryptorAdapter, TemplateRendererAdapter>,
    template_ctx_value: &serde_json::Value,
    identities: &[guisu_crypto::Identity],
    on_error: &F,
) -> guisu_core::Result<TargetEntry>
where
    F: Fn(&RelPath, &guisu_core::Error) + Send + Sync,
{
    match source_entry {
        SourceEntry::File {
            source_path,
            target_path,
            attributes,
        } => {
            let abs_source_path = source_state.source_file_path(source_path);
            let mut content =
                processor.process_file(&abs_source_path, attributes, template_ctx_value)?;

            // Decrypt inline age: values (sops-like behavior). The content
            // is borrowed, not copied: `String::from_utf8(content.clone())`
            // allocated a second copy of every file just to look for the
            // `age:` marker.
            if !identities.is_empty()
                && let Ok(content_str) = std::str::from_utf8(&content)
                && content_str.contains("age:")
            {
                match guisu_crypto::decrypt_file_content(content_str, identities) {
                    Ok(decrypted) => content = decrypted.into_bytes(),
                    Err(e) => {
                        // Keep the encrypted content so the diff still shows
                        // something, but say so: a value that stayed
                        // encrypted looks exactly like one that decrypted.
                        on_error(target_path, &e);
                    }
                }
            }

            let content_hash = guisu_engine::hash_content(&content);
            Ok(TargetEntry::File {
                path: target_path.clone(),
                content,
                content_hash,
                mode: attributes.mode(),
            })
        }

        SourceEntry::Directory {
            target_path,
            attributes,
            ..
        } => Ok(TargetEntry::Directory {
            path: target_path.clone(),
            mode: attributes.mode(),
        }),

        SourceEntry::Symlink {
            target_path,
            link_target,
            ..
        } => Ok(TargetEntry::Symlink {
            path: target_path.clone(),
            target: link_target.clone(),
        }),
    }
}
