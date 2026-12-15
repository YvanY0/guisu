//! Edit command implementation
//!
//! Edit files in the source directory with transparent decryption for encrypted files.

use anyhow::{Context, Result};
use clap::Args;
use guisu_core::path::AbsPath;
use guisu_crypto::{
    Identity, Recipient, decrypt, decrypt_inline, encrypt, encrypt_inline,
    has_inline_encrypted_values, inline_encrypted_ranges,
};
use owo_colors::OwoColorize;
use std::fs;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use tempfile::TempDir;

use crate::command::Command;
use crate::common::RuntimeContext;
use guisu_config::{Config, Env};

/// Base token used to build markers around decrypted inline values.
const MARKER_CORE_BASE: &str = "GUISU_INLINE_SECRET_";
const START_MARKER_OPEN: &str = "<<<";
const END_MARKER_OPEN: &str = "<<<END_";
const MARKER_CLOSE: &str = ">>>";

/// Edit command
#[derive(Args)]
pub struct EditCommand {
    /// Target file to edit (e.g., ~/.bashrc)
    #[arg(required = true)]
    pub target: PathBuf,

    /// Apply changes after editing
    #[arg(short, long)]
    pub apply: bool,
}

impl Command for EditCommand {
    type Output = ();
    fn execute(&self, context: &mut RuntimeContext) -> anyhow::Result<()> {
        // Determine whether to apply: command line flag takes precedence over config
        // If --apply is passed on command line, use it
        // Otherwise, use config.edit.apply as default
        let should_apply = self.apply || context.config.edit.apply;

        // Edit the file and check if it was modified
        let modified = edit_file(
            context.source_dir(),
            context.dest_dir(),
            &self.target,
            &context.config,
        )?;

        // Apply only if requested AND file was modified
        if should_apply && modified {
            let mut apply_cmd = crate::cmd::apply::ApplyCommand {
                files: vec![self.target.clone()],
                dry_run: false,
                force: false,
                interactive: false,
                backup: false,
            };

            crate::apply_with_hooks(&mut apply_cmd, context, true)?;
        }

        Ok(())
    }
}

/// Edit a file in the source directory
/// Returns true if the file was modified
fn edit_file(
    source_dir: &Path,
    dest_dir: &AbsPath,
    target: &Path,
    config: &Config,
) -> Result<bool> {
    let source_file = find_source_file(source_dir, dest_dir, target, config)?;

    // Read original content
    let before = fs::read(&source_file)?;

    // Edit the file
    let is_encrypted = source_file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e == "age");

    if is_encrypted {
        edit_encrypted_file(&source_file, config)?;
    } else {
        edit_regular_file(&source_file, config)?;
    }

    // Check if modified
    let after = fs::read(&source_file)?;
    Ok(before != after)
}

/// Find the source file corresponding to a target file.
///
/// The target doesn't have to exist yet (the dotfile may not be
/// symlinked to `dest_dir`); only the matching source file in
/// `source_dir` needs to exist. Delegates path resolution to the
/// shared [`crate::common::resolve_target`] and source lookup to
/// [`crate::common::find_source_candidate`].
fn find_source_file(
    source_dir: &Path,
    dest_abs: &AbsPath,
    target: &Path,
    config: &Config,
) -> Result<PathBuf> {
    let (_, rel) = crate::common::resolve_target(target, dest_abs)?;
    crate::common::find_source_candidate(
        source_dir,
        &config.general.root_entry,
        &rel,
        &target.display().to_string(),
    )
}

/// Parse an editor value from the environment, preserving arguments.
fn parse_editor_env_value(value: &str, variable: &str) -> Result<(String, Vec<String>)> {
    let parts = shell_words::split(value)
        .map_err(|error| anyhow::anyhow!("Invalid ${variable} value {value:?}: {error}"))?;
    let Some((command, args)) = parts.split_first() else {
        anyhow::bail!("${variable} is set to an empty editor command");
    };
    if command.is_empty() {
        anyhow::bail!("${variable} names an empty editor command");
    }
    Ok((command.clone(), args.to_vec()))
}

/// Resolve the editor command and arguments using config and environment.
fn resolve_editor(config: &Config, env: &Env) -> Result<(String, Vec<String>)> {
    #[cfg(unix)]
    const DEFAULT_EDITOR: &str = "vi";
    #[cfg(windows)]
    const DEFAULT_EDITOR: &str = "notepad.exe";

    // 1. Use configured editor if available
    if let Some(editor_cmd) = config.editor_command()
        && let Some((cmd, args)) = editor_cmd.split_first()
    {
        return Ok((cmd.clone(), args.to_vec()));
    }

    // 2. Try $VISUAL environment variable
    if let Some(visual) = env.get("VISUAL") {
        return parse_editor_env_value(&visual, "VISUAL");
    }

    // 3. Try $EDITOR environment variable
    if let Some(editor) = env.get("EDITOR") {
        return parse_editor_env_value(&editor, "EDITOR");
    }

    Ok((DEFAULT_EDITOR.to_owned(), Vec::new()))
}

/// Get the editor command to use
fn get_editor(config: &Config) -> Result<(String, Vec<String>)> {
    resolve_editor(config, &Env::system())
}

/// Run the editor with the given file
fn run_editor(editor: &str, args: &[String], file: &Path) -> Result<()> {
    let status = ProcessCommand::new(editor)
        .args(args)
        .arg(file)
        .status()
        .with_context(|| format!("Failed to run editor: {editor}"))?;

    if !status.success() {
        anyhow::bail!("Editor exited with error: {status}");
    }

    Ok(())
}

/// Edit a regular (non-encrypted) file
/// This also handles files with inline age: encrypted values (sops-like behavior)
fn edit_regular_file(source_file: &Path, config: &Config) -> Result<()> {
    let has_inline_values = match fs::read_to_string(source_file) {
        Ok(content) => has_inline_encrypted_values(&content),
        Err(_) => false,
    };

    if has_inline_values {
        let identities = config.age_identities().with_context(|| {
            format!(
                "Cannot decrypt inline age values in {}: failed to load age identities",
                source_file.display()
            )
        })?;
        if identities.is_empty() {
            anyhow::bail!(
                "Cannot decrypt inline age values in {}: no age identity is configured. \
                 Configure [age] identity or generate one with `guisu age generate`.",
                source_file.display()
            );
        }
        return edit_file_with_inline_encryption(source_file, config, &identities);
    }

    // No actual inline encryption: edit the source file directly, with no
    // identity required. This includes files that merely contain "image:".
    let (editor, args) = get_editor(config)?;
    run_editor(&editor, &args, source_file)
}

/// A marker-safe editable copy of content containing inline age: values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreparedInlineEdit {
    content: String,
    marker_core: String,
    secret_count: usize,
}

/// Parsed secrets and marker spans from edited inline content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedInlineContent {
    secrets: Vec<String>,
    marker_spans: Vec<Range<usize>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerKind {
    Start,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedMarker {
    kind: MarkerKind,
    index: usize,
    token_start: usize,
    token_end: usize,
}

/// Build the start marker for one inline secret.
fn start_marker(marker_core: &str, index: usize) -> String {
    format!("{START_MARKER_OPEN}{marker_core}{index}{MARKER_CLOSE}")
}

/// Build the end marker for one inline secret.
fn end_marker(marker_core: &str, index: usize) -> String {
    format!("{END_MARKER_OPEN}{marker_core}{index}{MARKER_CLOSE}")
}

/// Replace inline ciphertexts with marker-wrapped plaintext for editing.
///
/// The marker core is extended with underscores until it does not occur in
/// the original content or any decrypted plaintext, so markers cannot collide
/// with existing text.
fn prepare_inline_editable(original: &str, identities: &[Identity]) -> Result<PreparedInlineEdit> {
    let ranges = inline_encrypted_ranges(original);
    let mut decrypted: Vec<(Range<usize>, String)> = Vec::with_capacity(ranges.len());

    for range in ranges {
        let ciphertext = original.get(range.clone()).ok_or_else(|| {
            anyhow::anyhow!(
                "Invalid inline ciphertext range at bytes {}..{}",
                range.start,
                range.end
            )
        })?;
        let plaintext = decrypt_inline(ciphertext, identities).with_context(|| {
            format!(
                "Failed to decrypt inline age value at bytes {}..{}",
                range.start, range.end
            )
        })?;
        decrypted.push((range, plaintext));
    }

    let mut marker_core = MARKER_CORE_BASE.to_owned();
    while original.contains(&marker_core)
        || decrypted
            .iter()
            .any(|(_, plaintext)| plaintext.contains(&marker_core))
    {
        marker_core.push('_');
    }

    let mut content = String::with_capacity(original.len());
    let mut position = 0;

    for (index, (range, plaintext)) in decrypted.iter().enumerate() {
        let before = original
            .get(position..range.start)
            .ok_or_else(|| anyhow::anyhow!("Invalid inline value boundaries"))?;
        content.push_str(before);
        content.push_str(&start_marker(&marker_core, index));
        content.push_str(plaintext);
        content.push_str(&end_marker(&marker_core, index));
        position = range.end;
    }

    let tail = original
        .get(position..)
        .ok_or_else(|| anyhow::anyhow!("Invalid inline value boundaries"))?;
    content.push_str(tail);

    Ok(PreparedInlineEdit {
        content,
        marker_core,
        secret_count: decrypted.len(),
    })
}

/// Parse a single start or end marker whose core begins at `core_pos`.
fn parse_marker_at(edited: &str, core_pos: usize, marker_core: &str) -> Result<ParsedMarker> {
    let before = edited
        .get(..core_pos)
        .ok_or_else(|| anyhow::anyhow!("Invalid inline marker position {core_pos}"))?;
    let (token_start, kind) = if let Some(prefix) = before.strip_suffix(END_MARKER_OPEN) {
        (prefix.len(), MarkerKind::End)
    } else if let Some(prefix) = before.strip_suffix(START_MARKER_OPEN) {
        (prefix.len(), MarkerKind::Start)
    } else {
        anyhow::bail!("Unexpected or malformed inline secret marker near byte {core_pos}");
    };

    let after_core = edited
        .get(core_pos..)
        .and_then(|rest| rest.strip_prefix(marker_core))
        .ok_or_else(|| anyhow::anyhow!("Malformed inline secret marker near byte {core_pos}"))?;
    let Some(close_offset) = after_core.find(MARKER_CLOSE) else {
        anyhow::bail!(
            "Inline secret marker near byte {core_pos} is missing its closing '{MARKER_CLOSE}'"
        );
    };
    let digits = after_core
        .get(..close_offset)
        .ok_or_else(|| anyhow::anyhow!("Malformed inline secret marker near byte {core_pos}"))?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        anyhow::bail!("Inline secret marker near byte {core_pos} has an invalid index");
    }
    let index: usize = digits.parse().map_err(|_| {
        anyhow::anyhow!("Inline secret marker near byte {core_pos} has an out-of-range index")
    })?;
    if index.to_string() != digits {
        anyhow::bail!("Inline secret marker near byte {core_pos} has a non-canonical index");
    }

    let token_end = core_pos
        .checked_add(marker_core.len())
        .and_then(|value| value.checked_add(close_offset))
        .and_then(|value| value.checked_add(MARKER_CLOSE.len()))
        .ok_or_else(|| {
            anyhow::anyhow!("Inline secret marker near byte {core_pos} is out of bounds")
        })?;

    Ok(ParsedMarker {
        kind,
        index,
        token_start,
        token_end,
    })
}

/// Parse edited content, requiring one marker pair per original secret in order.
fn parse_marked_inline_content(
    edited: &str,
    marker_core: &str,
    expected_count: usize,
) -> Result<ParsedInlineContent> {
    let mut secrets = Vec::with_capacity(expected_count);
    let mut marker_spans = Vec::with_capacity(expected_count);
    let mut search_from = 0;
    // (index, plaintext_start, pair_start)
    let mut open: Option<(usize, usize, usize)> = None;
    let mut next_index = 0;

    loop {
        let rest = edited
            .get(search_from..)
            .ok_or_else(|| anyhow::anyhow!("Invalid inline marker parse position {search_from}"))?;
        let Some(relative) = rest.find(marker_core) else {
            break;
        };
        let core_pos = search_from
            .checked_add(relative)
            .ok_or_else(|| anyhow::anyhow!("Inline marker position overflow"))?;
        let marker = parse_marker_at(edited, core_pos, marker_core)?;

        match marker.kind {
            MarkerKind::Start => {
                if let Some((open_index, _, _)) = open {
                    anyhow::bail!(
                        "Nested inline secret markers: start for secret {} while secret {open_index} is still open",
                        marker.index
                    );
                }
                if marker.index != next_index {
                    anyhow::bail!(
                        "Unexpected inline secret start marker {}; expected {}",
                        marker.index,
                        next_index
                    );
                }
                open = Some((marker.index, marker.token_end, marker.token_start));
            }
            MarkerKind::End => {
                let Some((open_index, secret_start, pair_start)) = open.take() else {
                    anyhow::bail!(
                        "Inline secret end marker {} has no matching start marker",
                        marker.index
                    );
                };
                if marker.index != open_index {
                    anyhow::bail!(
                        "Inline secret end marker {} does not match start marker {open_index}",
                        marker.index
                    );
                }
                let secret = edited
                    .get(secret_start..marker.token_start)
                    .ok_or_else(|| {
                        anyhow::anyhow!("Invalid inline secret span for index {open_index}")
                    })?;
                secrets.push(secret.to_owned());
                marker_spans.push(pair_start..marker.token_end);
                next_index = open_index
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("Inline secret index overflow"))?;
            }
        }

        search_from = marker.token_end;
    }

    if let Some((index, _, _)) = open {
        anyhow::bail!("Inline secret {index} is missing its end marker");
    }
    if secrets.len() != expected_count {
        anyhow::bail!(
            "Expected {expected_count} inline secret marker pair(s), found {}",
            secrets.len()
        );
    }

    Ok(ParsedInlineContent {
        secrets,
        marker_spans,
    })
}

/// Replace marker spans in `edited` with pre-encrypted replacements.
fn render_marked_inline_content(
    edited: &str,
    marker_spans: &[Range<usize>],
    replacements: &[String],
) -> Result<String> {
    if marker_spans.len() != replacements.len() {
        anyhow::bail!(
            "Internal error: {} marker span(s) but {} replacement(s)",
            marker_spans.len(),
            replacements.len()
        );
    }

    let mut result = String::with_capacity(edited.len());
    let mut position = 0;

    for (span, replacement) in marker_spans.iter().zip(replacements) {
        let before = edited
            .get(position..span.start)
            .ok_or_else(|| anyhow::anyhow!("Invalid inline marker span"))?;
        result.push_str(before);
        result.push_str(replacement);
        position = span.end;
    }

    let tail = edited
        .get(position..)
        .ok_or_else(|| anyhow::anyhow!("Invalid inline marker span"))?;
    result.push_str(tail);
    Ok(result)
}

/// Re-encrypt every edited inline secret and rebuild the final file content.
fn rewrite_marked_inline_content(
    edited: &str,
    marker_core: &str,
    expected_count: usize,
    recipients: &[Recipient],
) -> Result<String> {
    let parsed = parse_marked_inline_content(edited, marker_core, expected_count)?;
    let mut ciphertexts = Vec::with_capacity(parsed.secrets.len());

    for secret in &parsed.secrets {
        let ciphertext =
            encrypt_inline(secret, recipients).context("Failed to encrypt edited inline secret")?;
        ciphertexts.push(ciphertext);
    }

    render_marked_inline_content(edited, &parsed.marker_spans, &ciphertexts)
}

/// Create a temporary directory with owner-only permissions.
fn create_secure_temp_dir() -> Result<TempDir> {
    let temp_dir = tempfile::Builder::new()
        .prefix("guisu-edit-")
        .tempdir()
        .context("Failed to create temporary directory")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o700)).with_context(
            || {
                format!(
                    "Failed to secure temporary directory: {}",
                    temp_dir.path().display()
                )
            },
        )?;
    }

    Ok(temp_dir)
}

/// Create a temporary file with owner-only permissions.
fn write_secure_temp_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("Failed to create temporary file: {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("Failed to write temporary file: {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to secure temporary file: {}", path.display()))?;
    }

    Ok(())
}

/// Write a source file while preserving its existing permissions.
fn write_preserving_permissions(path: &Path, contents: &[u8]) -> Result<()> {
    let permissions = fs::metadata(path)
        .with_context(|| format!("Failed to inspect permissions for {}", path.display()))?
        .permissions();
    fs::write(path, contents)
        .with_context(|| format!("Failed to write file: {}", path.display()))?;
    fs::set_permissions(path, permissions)
        .with_context(|| format!("Failed to preserve permissions for {}", path.display()))?;
    Ok(())
}

/// Edit a file that contains inline age: encrypted values
/// Decrypts them before editing and re-encrypts after
fn edit_file_with_inline_encryption(
    source_file: &Path,
    config: &Config,
    identities: &[Identity],
) -> Result<()> {
    let original_content = fs::read_to_string(source_file)
        .with_context(|| format!("Failed to read file: {}", source_file.display()))?;

    let prepared = prepare_inline_editable(&original_content, identities).with_context(|| {
        format!(
            "Failed to prepare decrypted inline age values for {}",
            source_file.display()
        )
    })?;

    let temp_dir = create_secure_temp_dir()?;
    let temp_file = temp_dir
        .path()
        .join(source_file.file_name().context("Invalid file name")?);
    write_secure_temp_file(&temp_file, prepared.content.as_bytes())
        .context("Failed to write decrypted content to temporary file")?;

    let (editor, args) = get_editor(config)?;
    run_editor(&editor, &args, &temp_file)?;

    let edited_content = fs::read_to_string(&temp_file).context("Failed to read edited content")?;

    if edited_content == prepared.content {
        println!("  {} No changes made", "ℹ".bright_blue());
        return Ok(());
    }

    let recipients = config
        .age_encryption_recipients(identities)
        .context("Failed to determine recipients for re-encryption")?;
    let final_content = rewrite_marked_inline_content(
        &edited_content,
        &prepared.marker_core,
        prepared.secret_count,
        &recipients,
    )
    .with_context(|| {
        format!(
            "Edited inline secrets in {} could not be re-encrypted; source file left unchanged",
            source_file.display()
        )
    })?;

    write_preserving_permissions(source_file, final_content.as_bytes())?;

    println!(
        "  {} File updated with re-encrypted values",
        "✓".bright_green()
    );

    Ok(())
}

/// Edit an encrypted file with transparent decryption/encryption
fn edit_encrypted_file(source_file: &Path, config: &Config) -> Result<()> {
    // Load all configured identities
    let identities = config
        .age_identities()
        .context("Failed to load age identities for editing encrypted file")?;
    if identities.is_empty() {
        anyhow::bail!(
            "Age identity not configured. Cannot edit encrypted file: {}",
            source_file.display()
        );
    }

    // Read and decrypt the file
    let encrypted_content = fs::read(source_file)
        .with_context(|| format!("Failed to read encrypted file: {}", source_file.display()))?;

    let decrypted_content =
        decrypt(&encrypted_content, &identities).context("Failed to decrypt file")?;

    // Create temporary directory and file
    let temp_dir = create_secure_temp_dir()?;

    // Build temporary file name (remove .age extension)
    let temp_file_name = source_file
        .file_stem()
        .and_then(|s| s.to_str())
        .context("Invalid file name")?;

    let temp_file = temp_dir.path().join(temp_file_name);

    // Write decrypted content to temporary file
    write_secure_temp_file(&temp_file, &decrypted_content)
        .context("Failed to write decrypted content to temporary file")?;

    // Get editor and run it
    let (editor, args) = get_editor(config)?;
    run_editor(&editor, &args, &temp_file)?;

    // Read the edited content
    let edited_content =
        fs::read(&temp_file).context("Failed to read edited content from temporary file")?;

    // Check if content changed
    if edited_content == decrypted_content {
        return Ok(());
    }

    // Re-encrypt the content with configured recipients (or all identities)
    let recipients = config
        .age_encryption_recipients(&identities)
        .context("Failed to determine recipients for re-encryption")?;
    let reencrypted_content =
        encrypt(&edited_content, &recipients).context("Failed to re-encrypt file")?;

    // Write back to source file, preserving its permissions
    write_preserving_permissions(source_file, &reencrypted_content)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use tempfile::TempDir;

    // Helper to create test config
    fn test_config() -> Config {
        Config::default()
    }

    fn identity_and_recipient() -> (Identity, Recipient) {
        let identity = Identity::generate();
        let recipient = identity.to_public();
        (identity, recipient)
    }

    fn encrypted_inline(plaintext: &str, recipient: &Recipient) -> String {
        encrypt_inline(plaintext, std::slice::from_ref(recipient)).expect("encrypt inline")
    }

    fn env_with(pairs: &[(&str, Option<&str>)]) -> Env {
        let overrides: HashMap<String, Option<String>> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).map(str::to_owned)))
            .collect();
        Env::with_overrides(overrides)
    }

    #[test]
    fn prepare_replaces_real_values_with_markers() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("old-secret", &recipient);
        let original = format!("before\npassword = {ciphertext}\nafter\n");

        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        assert_eq!(prepared.secret_count, 1);
        assert_eq!(prepared.marker_core, MARKER_CORE_BASE);
        assert!(!prepared.content.contains("age:"));
        assert_eq!(
            prepared.content,
            format!(
                "before\npassword = {}old-secret{}\nafter\n",
                start_marker(&prepared.marker_core, 0),
                end_marker(&prepared.marker_core, 0)
            )
        );
    }

    #[test]
    fn rewrite_changed_secret_encrypts_new_value_and_drops_plaintext() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("old-secret", &recipient);
        let original = format!("before\npassword = {ciphertext}\nafter\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        let edited = prepared.content.replace("old-secret", "new-secret");
        let final_content = rewrite_marked_inline_content(
            &edited,
            &prepared.marker_core,
            prepared.secret_count,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert!(!final_content.contains("old-secret"));
        assert!(!final_content.contains("new-secret"));
        assert!(final_content.contains("age:"));
        let decrypted = guisu_crypto::decrypt_file_content_strict(
            &final_content,
            std::slice::from_ref(&identity),
        )
        .unwrap();
        assert_eq!(decrypted, "before\npassword = new-secret\nafter\n");
    }

    #[test]
    fn rewrite_reencrypts_unchanged_secret_with_fresh_nonce() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("keep-secret", &recipient);
        let original = format!("value = {ciphertext}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        let final_content = rewrite_marked_inline_content(
            &prepared.content,
            &prepared.marker_core,
            prepared.secret_count,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert_ne!(final_content, original);
        let decrypted = guisu_crypto::decrypt_file_content_strict(
            &final_content,
            std::slice::from_ref(&identity),
        )
        .unwrap();
        assert_eq!(decrypted, "value = keep-secret\n");
    }

    #[test]
    fn rewrite_handles_multiple_secrets_and_only_changes_edited_one() {
        let (identity, recipient) = identity_and_recipient();
        let first = encrypted_inline("first-secret", &recipient);
        let second = encrypted_inline("second-secret", &recipient);
        let original = format!("a = {first}\nb = {second}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();
        assert_eq!(prepared.secret_count, 2);

        let edited = prepared.content.replace("second-secret", "updated-secret");
        let final_content = rewrite_marked_inline_content(
            &edited,
            &prepared.marker_core,
            prepared.secret_count,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert!(!final_content.contains("first-secret"));
        assert!(!final_content.contains("updated-secret"));
        let decrypted = guisu_crypto::decrypt_file_content_strict(
            &final_content,
            std::slice::from_ref(&identity),
        )
        .unwrap();
        assert_eq!(decrypted, "a = first-secret\nb = updated-secret\n");
    }

    #[test]
    fn rewrite_handles_multiline_secret() {
        let (identity, recipient) = identity_and_recipient();
        let secret = "line one\nline two\nline three";
        let ciphertext = encrypted_inline(secret, &recipient);
        let original = format!("key = {ciphertext}\nend\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        let edited = prepared.content.replace("line two", "LINE TWO");
        let final_content = rewrite_marked_inline_content(
            &edited,
            &prepared.marker_core,
            prepared.secret_count,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert!(!final_content.contains("LINE TWO"));
        let decrypted = guisu_crypto::decrypt_file_content_strict(
            &final_content,
            std::slice::from_ref(&identity),
        )
        .unwrap();
        assert_eq!(decrypted, "key = line one\nLINE TWO\nline three\nend\n");
    }

    #[test]
    fn rewrite_rejects_missing_markers() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("secret", &recipient);
        let original = format!("value = {ciphertext}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();
        let start = start_marker(&prepared.marker_core, 0);
        let end = end_marker(&prepared.marker_core, 0);

        for edited in [
            prepared.content.replace(&start, ""),
            prepared.content.replace(&end, ""),
        ] {
            assert!(
                rewrite_marked_inline_content(
                    &edited,
                    &prepared.marker_core,
                    prepared.secret_count,
                    std::slice::from_ref(&recipient),
                )
                .is_err(),
                "missing marker must fail"
            );
        }
    }

    #[test]
    fn rewrite_rejects_duplicate_nested_and_out_of_order_markers() {
        let (identity, recipient) = identity_and_recipient();
        let first = encrypted_inline("first-secret", &recipient);
        let second = encrypted_inline("second-secret", &recipient);
        let original = format!("a = {first}\nb = {second}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();
        let core = &prepared.marker_core;
        let start0 = start_marker(core, 0);
        let end0 = end_marker(core, 0);
        let start1 = start_marker(core, 1);
        let end1 = end_marker(core, 1);

        let duplicate = format!("{}{}", prepared.content, start0);
        let nested = prepared
            .content
            .replacen(&start0, &format!("{start0}{start1}"), 1);
        let swapped = prepared
            .content
            .replace(&end0, "__END_ZERO__")
            .replace(&end1, &end0)
            .replace("__END_ZERO__", &end1);
        let wrong_index = prepared
            .content
            .replacen(&start1, &start_marker(core, 9), 1);

        for (name, edited) in [
            ("duplicate", duplicate),
            ("nested", nested),
            ("out of order", swapped),
            ("wrong index", wrong_index),
        ] {
            assert!(
                rewrite_marked_inline_content(
                    &edited,
                    core,
                    prepared.secret_count,
                    std::slice::from_ref(&recipient),
                )
                .is_err(),
                "{name} markers must fail"
            );
        }
    }

    #[test]
    fn rewrite_rejects_corrupted_and_unexpected_marker_tokens() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("secret", &recipient);
        let original = format!("value = {ciphertext}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();
        let start = start_marker(&prepared.marker_core, 0);

        let corrupted_close = prepared.content.replacen(">>>", ">>", 1);
        let malformed_open = prepared
            .content
            .replacen(&start, "<<GUISU_INLINE_SECRET_0>>>", 1);
        let unexpected_core =
            prepared
                .content
                .replacen("secret", "literal GUISU_INLINE_SECRET_ token", 1);
        let leftover_core = format!("{}GUISU_INLINE_SECRET_", prepared.content);

        for (name, edited) in [
            ("corrupted close", corrupted_close),
            ("malformed open", malformed_open),
            ("unexpected core", unexpected_core),
            ("leftover core", leftover_core),
        ] {
            assert!(
                rewrite_marked_inline_content(
                    &edited,
                    &prepared.marker_core,
                    prepared.secret_count,
                    std::slice::from_ref(&recipient),
                )
                .is_err(),
                "{name} must fail"
            );
        }
    }

    #[test]
    fn marker_prefix_collision_extends_markers_and_preserves_text() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("secret-value", &recipient);
        let literal = "<<<GUISU_INLINE_SECRET_0>>> not a marker";
        let original = format!("{literal}\nvalue = {ciphertext}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        assert!(prepared.marker_core.starts_with(MARKER_CORE_BASE));
        assert_ne!(prepared.marker_core, MARKER_CORE_BASE);
        assert!(!original.contains(&prepared.marker_core));
        assert!(prepared.content.contains(literal));

        let edited = prepared.content.replace("secret-value", "changed-value");
        let final_content = rewrite_marked_inline_content(
            &edited,
            &prepared.marker_core,
            prepared.secret_count,
            std::slice::from_ref(&recipient),
        )
        .unwrap();

        assert!(final_content.contains(literal));
        let decrypted = guisu_crypto::decrypt_file_content_strict(
            &final_content,
            std::slice::from_ref(&identity),
        )
        .unwrap();
        assert_eq!(decrypted, format!("{literal}\nvalue = changed-value\n"));
    }

    #[test]
    fn word_prefixes_are_not_treated_as_inline_values() {
        let content = "image:foo\nmessage: secret\nage:short\n";
        let prepared = prepare_inline_editable(content, &[]).unwrap();

        assert_eq!(prepared.secret_count, 0);
        assert_eq!(prepared.content, content);
    }

    #[test]
    fn word_prefixes_around_real_value_are_preserved() {
        let (identity, recipient) = identity_and_recipient();
        let ciphertext = encrypted_inline("secret", &recipient);
        let original = format!("image:foo\nage:short\nvalue = {ciphertext}\n");
        let prepared = prepare_inline_editable(&original, std::slice::from_ref(&identity)).unwrap();

        assert_eq!(prepared.secret_count, 1);
        assert!(prepared.content.contains("image:foo"));
        assert!(prepared.content.contains("age:short"));
        assert!(
            prepared
                .content
                .contains(&start_marker(&prepared.marker_core, 0))
        );
        assert!(!prepared.content.contains(&ciphertext));
    }

    #[test]
    fn resolve_editor_parses_visual_arguments() {
        let env = env_with(&[
            ("VISUAL", Some("code --wait --new-window")),
            ("EDITOR", None),
        ]);
        let (editor, args) = resolve_editor(&Config::default(), &env).unwrap();

        assert_eq!(editor, "code");
        assert_eq!(args, vec!["--wait".to_owned(), "--new-window".to_owned()]);
    }

    #[test]
    fn resolve_editor_falls_back_to_editor_and_parses_arguments() {
        let env = env_with(&[("VISUAL", None), ("EDITOR", Some("vim -f"))]);
        let (editor, args) = resolve_editor(&Config::default(), &env).unwrap();

        assert_eq!(editor, "vim");
        assert_eq!(args, vec!["-f".to_owned()]);
    }

    #[test]
    fn resolve_editor_reports_malformed_env_quoting() {
        let env = env_with(&[("VISUAL", Some("vim 'unterminated")), ("EDITOR", None)]);
        let err = resolve_editor(&Config::default(), &env).unwrap_err();
        let message = err.to_string();

        assert!(message.contains("VISUAL"), "unexpected error: {message}");
        assert!(
            message.contains("unterminated"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn resolve_editor_config_wins_and_keeps_args() {
        let mut config = Config::default();
        config.general.editor = Some("emacs".to_owned());
        config.general.editor_args = vec!["-n".to_owned()];
        let env = env_with(&[("VISUAL", Some("code --wait")), ("EDITOR", None)]);

        let (editor, args) = resolve_editor(&config, &env).unwrap();

        assert_eq!(editor, "emacs");
        assert_eq!(args, vec!["-n".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_editor_defaults_to_vi_when_unset() {
        let env = env_with(&[("VISUAL", None), ("EDITOR", None)]);
        let (editor, args) = resolve_editor(&Config::default(), &env).unwrap();

        assert_eq!(editor, "vi");
        assert_eq!(args, [] as [std::string::String; 0]);
    }

    #[test]
    fn get_editor_from_config() {
        let mut config = Config::default();
        config.general.editor = Some("vim".to_owned());
        config.general.editor_args = vec!["-n".to_owned()];

        let env = env_with(&[("VISUAL", None), ("EDITOR", None)]);
        let (editor, args) = resolve_editor(&config, &env).unwrap();
        assert_eq!(editor, "vim");
        assert_eq!(args, vec!["-n".to_owned()]);
    }

    #[test]
    fn get_editor_from_config_without_args() {
        let mut config = Config::default();
        config.general.editor = Some("emacs".to_owned());

        let env = env_with(&[("VISUAL", None), ("EDITOR", None)]);
        let (editor, args) = resolve_editor(&config, &env).unwrap();
        assert_eq!(editor, "emacs");
        assert_eq!(args, [] as [std::string::String; 0]);
    }

    #[cfg(unix)]
    #[test]
    fn secure_temp_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = create_secure_temp_dir().unwrap();
        let path = temp_dir.path().join("secret.txt");
        write_secure_temp_file(&path, b"data").unwrap();

        let dir_mode = fs::metadata(temp_dir.path()).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_preserving_permissions_keeps_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().unwrap();
        let path = temp.path().join("secret.txt");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        write_preserving_permissions(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_find_source_file_plain() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        // Canonicalize temp path to resolve symlinks (like /var -> /private/var on macOS)
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        // Create directories
        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create a plain file in source
        let source_file = source_dir.join("home").join("test.txt");
        std::fs::write(&source_file, "content").expect("Failed to write source file");

        // Create corresponding target file in destination
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "content").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), source_file);
    }

    #[test]
    fn test_find_source_file_encrypted() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create encrypted file in source (with .age extension)
        let source_file = source_dir.join("home").join("test.txt.age");
        std::fs::write(&source_file, "encrypted").expect("Failed to write source file");

        // Create corresponding target file in destination
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "plain").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), source_file);
    }

    #[test]
    fn test_find_source_file_template() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create template file in source (with .j2 extension)
        let source_file = source_dir.join("home").join("test.txt.j2");
        std::fs::write(&source_file, "template").expect("Failed to write source file");

        // Create corresponding target file in destination
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "rendered").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), source_file);
    }

    #[test]
    fn test_find_source_file_encrypted_template() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create encrypted template file in source (with .j2.age extension)
        let source_file = source_dir.join("home").join("test.txt.j2.age");
        std::fs::write(&source_file, "encrypted template").expect("Failed to write source file");

        // Create corresponding target file in destination
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "rendered").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), source_file);
    }

    #[test]
    fn test_find_source_file_not_found() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create target file in destination but no corresponding source file
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "content").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not managed"));
    }

    #[test]
    fn test_find_source_file_not_under_dest() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");

        // Create target file outside destination directory
        let target_file = temp_canon.join("outside.txt");
        std::fs::write(&target_file, "content").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not under destination")
        );
    }

    #[test]
    fn test_find_source_file_prefers_plain() {
        let temp = TempDir::new().expect("Failed to create temp dir");
        let temp_canon = std::fs::canonicalize(temp.path()).expect("Failed to canonicalize temp");
        let source_dir = temp_canon.join("src");
        let dest_dir = temp_canon.join("dst");

        std::fs::create_dir_all(&dest_dir).expect("Failed to create dest dir");
        std::fs::create_dir_all(source_dir.join("home")).expect("Failed to create home dir");

        // Create both plain and .age versions
        let plain_file = source_dir.join("home").join("test.txt");
        let age_file = source_dir.join("home").join("test.txt.age");

        std::fs::write(&plain_file, "plain").expect("Failed to write plain file");
        std::fs::write(&age_file, "encrypted").expect("Failed to write age file");

        // Create target
        let target_file = dest_dir.join("test.txt");
        std::fs::write(&target_file, "content").expect("Failed to write target file");

        let config = test_config();

        let result = find_source_file(
            &source_dir,
            &AbsPath::new(dest_dir).expect("dest abs"),
            &target_file,
            &config,
        );
        assert!(result.is_ok());
        // Should prefer plain file (checked first in candidates list)
        assert_eq!(result.unwrap(), plain_file);
    }
}
