//! File operation functions
//!
//! Provides functions for including file contents and templates.

use std::fs;
use std::path::PathBuf;
use walkdir::WalkDir;

fn validate_include_path(
    path: &str,
    source_dir: &std::path::Path,
) -> Result<std::path::PathBuf, minijinja::Error> {
    use std::path::Component;

    let requested_path = std::path::Path::new(path);

    // Reject absolute paths
    if requested_path.is_absolute() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Absolute paths not allowed in include(): {path}"),
        ));
    }

    // Check for path traversal components
    for component in requested_path.components() {
        match component {
            Component::ParentDir => {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("Path traversal (..) not allowed in include(): {path}"),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("Invalid path component in include(): {path}"),
                ));
            }
            _ => {}
        }
    }

    let file_path = source_dir.join(path);

    // Final safety check: ensure resolved path is still within source_dir
    let canonical_file = fs::canonicalize(&file_path).map_err(|e| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to resolve path '{path}': {e}"),
        )
    })?;

    let canonical_source = fs::canonicalize(source_dir).map_err(|e| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to resolve source directory: {e}"),
        )
    })?;

    if !canonical_file.starts_with(&canonical_source) {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!(
                "Path '{}' escapes source directory. Canonical path: {}",
                path,
                canonical_file.display()
            ),
        ));
    }

    Ok(canonical_file)
}

/// Include the contents of a file
///
/// Reads and includes the raw contents of a file from the dotfiles directory (guisu.srcDir).
/// The file path is relative to the dotfiles directory.
///
/// Usage: `{{ include("dot_zshrc-common") }}`
///
/// # Arguments
///
/// - `path`: Relative path to the file from the dotfiles directory (guisu.srcDir)
///
/// # Examples
///
/// ```jinja2
/// # Include a common shell configuration from dotfiles
/// {{ include("dot_zshrc-common") }}
///
/// # Include platform-specific config
/// {{ include("dot_config/nvim/init.lua") }}
///
/// # Calculate hash of included file
/// {{ include("darwin/Brewfile") | blake3sum }}
/// ```
///
/// # Security
///
/// This function validates the path to prevent directory traversal attacks:
/// - Absolute paths are rejected
/// - Path traversal (..) is not allowed
/// - The final resolved path must be within the dotfiles directory
///
/// # Errors
///
/// Returns an error if:
/// - Dotfiles directory (guisu.srcDir) is not available in context
/// - Path contains invalid components (absolute, .., etc.)
/// - Path escapes the dotfiles directory
/// - File does not exist
/// - File cannot be read
pub fn include(state: &minijinja::State, path: &str) -> Result<String, minijinja::Error> {
    // Get guisu.srcDir from context
    let src_dir_str = state
        .lookup("guisu")
        .and_then(|guisu| guisu.get_attr("srcDir").ok())
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                "guisu.srcDir not found in template context for include() function",
            )
        })?;

    let source_dir = PathBuf::from(&src_dir_str);
    let canonical_file = validate_include_path(path, &source_dir)?;

    fs::read_to_string(&canonical_file).map_err(|e| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to read file '{path}': {e}"),
        )
    })
}

/// Calculate the BLAKE3 hash of a source file.
///
/// Unlike `include(path) | blake3sum`, this function reads the file as raw
/// bytes, so it also works for files that are not UTF-8. The path is relative
/// to `guisu.srcDir`.
///
/// Usage: `{{ fileHash(".config/homebrew/Brewfile") }}`
///
/// The result is a 64-character hexadecimal BLAKE3-256 hash.
///
/// # Errors
///
/// Returns a template error when `guisu.srcDir` is missing, the path is
/// invalid or escapes the source directory, the path is not a regular file,
/// or the file cannot be read.
pub fn file_hash(state: &minijinja::State, path: &str) -> Result<String, minijinja::Error> {
    let source_dir = source_dir_from_state(state, "fileHash")?;
    let file_path = validate_source_path(path, &source_dir, "fileHash")?;

    if !file_path.is_file() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Path is not a regular file for fileHash(): {path}"),
        ));
    }

    let content = fs::read(&file_path).map_err(|error| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to read file '{path}' for fileHash(): {error}"),
        )
    })?;

    Ok(hex::encode(blake3::hash(&content).as_bytes()))
}

/// Calculate a deterministic BLAKE3 hash of all regular files in a source directory.
///
/// The directory is walked recursively without following symbolic links. Each
/// regular file contributes its source-relative path and its content hash.
/// Entries are sorted by path before the final hash is calculated, so filesystem
/// enumeration order does not affect the result. The path is relative to
/// `guisu.srcDir`.
///
/// Usage: `{{ dirHash(".config/nixos") }}`
///
/// The result is a 64-character hexadecimal BLAKE3-256 hash.
///
/// # Errors
///
/// Returns a template error when `guisu.srcDir` is missing, the path is
/// invalid or escapes the source directory, the path is not a directory, or
/// a directory entry cannot be read.
pub fn dir_hash(state: &minijinja::State, path: &str) -> Result<String, minijinja::Error> {
    let source_dir = source_dir_from_state(state, "dirHash")?;
    let directory = validate_source_path(path, &source_dir, "dirHash")?;

    if !directory.is_dir() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Path is not a directory for dirHash(): {path}"),
        ));
    }

    let mut entries = Vec::new();
    for entry in WalkDir::new(&directory).follow_links(false) {
        let entry = entry.map_err(|error| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                format!("Failed to walk directory '{path}' for dirHash(): {error}"),
            )
        })?;

        if !entry.file_type().is_file() {
            continue;
        }

        let relative_path = entry.path().strip_prefix(&directory).map_err(|error| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                format!("Failed to get relative path for dirHash('{path}'): {error}"),
            )
        })?;
        let relative_path = relative_path.to_string_lossy().into_owned();
        let content = fs::read(entry.path()).map_err(|error| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                format!("Failed to read '{path}/{relative_path}' for dirHash(): {error}"),
            )
        })?;

        entries.push((relative_path, blake3::hash(&content)));
    }

    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let mut hasher = blake3::Hasher::new();
    for (relative_path, content_hash) in entries {
        hasher.update(relative_path.as_bytes());
        hasher.update(content_hash.as_bytes());
    }

    Ok(hex::encode(hasher.finalize().as_bytes()))
}

fn source_dir_from_state(
    state: &minijinja::State,
    function_name: &str,
) -> Result<PathBuf, minijinja::Error> {
    state
        .lookup("guisu")
        .and_then(|guisu| guisu.get_attr("srcDir").ok())
        .and_then(|value| value.as_str().map(PathBuf::from))
        .ok_or_else(|| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                format!(
                    "guisu.srcDir not found in template context for {function_name}() function"
                ),
            )
        })
}

fn validate_source_path(
    path: &str,
    source_dir: &std::path::Path,
    function_name: &str,
) -> Result<std::path::PathBuf, minijinja::Error> {
    let requested_path = std::path::Path::new(path);

    if requested_path.is_absolute() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Absolute paths not allowed in {function_name}(): {path}"),
        ));
    }

    for component in requested_path.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("Path traversal (..) not allowed in {function_name}(): {path}"),
                ));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("Invalid path component in {function_name}(): {path}"),
                ));
            }
            _ => {}
        }
    }

    let requested = source_dir.join(path);
    let canonical_path = fs::canonicalize(&requested).map_err(|error| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to resolve path '{path}' for {function_name}(): {error}"),
        )
    })?;
    let canonical_source = fs::canonicalize(source_dir).map_err(|error| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to resolve source directory for {function_name}(): {error}"),
        )
    })?;

    if !canonical_path.starts_with(&canonical_source) {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Path '{path}' escapes source directory in {function_name}()"),
        ));
    }

    Ok(canonical_path)
}

/// Include a template file from .guisu/templates directory
///
/// Reads the raw contents of a template file from the .guisu/templates directory.
/// The file path is relative to guisu.workingTree/.guisu/templates.
///
/// This function reads the file content but does NOT render it - the content is
/// returned as-is and will be rendered in the parent template context.
///
/// For platform-specific templates, the loader searches in this order:
/// 1. .guisu/templates/{platform}/{name}.j2
/// 2. .guisu/templates/{platform}/{name}
/// 3. .guisu/templates/{name}.j2
/// 4. .guisu/templates/{name}
///
/// Usage: `{{ includeTemplate("darwin/Brewfile") }}`
///
/// # Arguments
///
/// - `path`: Relative path to the template file from .guisu/templates directory
///
/// # Examples
///
/// ```jinja2
/// # Include a template file (uses template loader search order)
/// {{ includeTemplate("darwin/Brewfile") }}
///
/// # Include and hash the content
/// {{ includeTemplate("darwin/Brewfile") | blake3sum }}
/// ```
///
/// # Note
///
/// This function is useful when you want to include template content without
/// creating a separate rendering context. For example, to hash the content of
/// a template file for change detection.
///
/// For full template rendering with a separate context, use minijinja's
/// built-in `{% include %}` statement instead:
/// ```jinja2
/// {% include "darwin/Brewfile" %}
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Templates directory (guisu.workingTree/.guisu/templates) is not available
/// - Path contains invalid components (absolute, .., etc.)
/// - File does not exist
/// - File cannot be read
pub fn include_template(state: &minijinja::State, path: &str) -> Result<String, minijinja::Error> {
    // Get guisu.workingTree from context
    let working_tree_str = state
        .lookup("guisu")
        .and_then(|guisu| guisu.get_attr("workingTree").ok())
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                "guisu.workingTree not found in template context for includeTemplate() function",
            )
        })?;

    let templates_dir = PathBuf::from(&working_tree_str)
        .join(".guisu")
        .join("templates");

    if !templates_dir.exists() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!(
                "Templates directory does not exist: {}",
                templates_dir.display()
            ),
        ));
    }

    let canonical_file = validate_include_path(path, &templates_dir)?;

    fs::read_to_string(&canonical_file).map_err(|e| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Failed to read template file '{path}': {e}"),
        )
    })
}
