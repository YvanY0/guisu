//! Error types for guisu
//!
//! This module provides unified error types for all guisu crates.
//! All crates (engine, config, crypto, template, etc.) use this single error type.

use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;

/// Unified error type for all guisu operations
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum Error {
    // ========== I/O Errors ==========
    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Error reading a file
    #[error("Failed to read file {path}: {source}")]
    FileRead {
        /// Path to the file that failed to read
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    /// Error writing a file
    #[error("Failed to write file {path}: {source}")]
    FileWrite {
        /// Path to the file that failed to write
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    /// Error creating a directory
    #[error("Failed to create directory {path}: {source}")]
    DirectoryCreate {
        /// Path to the directory that failed to create
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    /// Error reading a directory
    #[error("Failed to read directory {path}: {source}")]
    DirectoryRead {
        /// Path to the directory that failed to read
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    /// Error with file metadata
    #[error("Failed to read metadata for {path}: {source}")]
    Metadata {
        /// Path to the file whose metadata failed to read
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    // ========== Path Errors ==========
    /// Path is not absolute
    #[error("Path must be absolute: {path}")]
    PathNotAbsolute {
        /// The path that is not absolute
        path: PathBuf,
    },

    /// Path is not relative
    #[error("Path must be relative: {path}")]
    PathNotRelative {
        /// The path that is not relative
        path: PathBuf,
    },

    /// Invalid path prefix
    #[error("Path {} is not under base directory {}", path.display(), base.display())]
    InvalidPathPrefix {
        /// The path that is invalid
        path: Arc<PathBuf>,
        /// The base directory
        base: Arc<PathBuf>,
    },

    /// Generic path error
    #[error("Path error: {0}")]
    Path(String),

    // ========== Entry Errors ==========
    /// Source entry not found
    #[error("Source entry not found: {0}")]
    EntryNotFound(String),

    // ========== Configuration Errors ==========
    /// Invalid configuration
    #[error("Invalid configuration: {message}")]
    InvalidConfig {
        /// What is wrong with the configuration.
        message: String,
        /// The underlying cause, when there is one: a TOML parse error, for
        /// instance. Keeping it as a source means the chain survives to the
        /// user instead of being flattened into the message.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // ========== Template Errors ==========
    /// Template rendering error
    #[error("Template rendering failed for {path}: {source}")]
    TemplateRender {
        /// Path to the template file
        path: String,
        /// Underlying error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Template rendering error with location details
    #[error("Template error at {location}: {message}")]
    TemplateRenderDetailed {
        /// Location where the error occurred (file, line, column)
        location: String,
        /// Error message describing what went wrong
        message: String,
    },

    /// Template syntax error
    #[error("Template syntax error: {message}")]
    TemplateSyntax {
        /// What is wrong with the template.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// Failed to convert template context
    #[error("Failed to convert template context: {message}")]
    TemplateContextConversion {
        /// What could not be converted.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    // ========== Encryption/Decryption Errors ==========
    /// Age encryption/decryption error
    #[error("Age encryption error: {message}")]
    Age {
        /// What went wrong.
        message: String,
        /// The underlying age error, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// No recipients provided for encryption
    #[error(
        "No recipients provided for encryption\n\
         \n\
         To fix this:\n\
         1. Add recipients to your .guisu.toml:\n\
         \n\
         [age]\n\
         recipient = \"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\"\n\
         \n\
         2. Or generate a recipient from your identity:\n\
            guisu age show --full"
    )]
    NoRecipients,

    /// Identity file not found
    #[error(
        "Identity file not found: {path}\n\
         \n\
         The default identity lives at ~/.config/guisu/key.txt.\n\
         \n\
         To fix this:\n\
         1. Generate a new identity:    guisu age generate\n\
         2. Or check the file path:     ls {path}\n\
         3. Or override it in .guisu.toml:\n\
         \n\
         [age]\n\
         identity = \"{path}\""
    )]
    IdentityNotFound {
        /// Path to the identity file that was not found
        path: String,
    },

    /// Identity file IO error (read/write failures)
    #[error(
        "Failed to {operation} identity file: {path}\n\
         Error: {source}\n\
         \n\
         To fix this:\n\
         1. Check file permissions:     ls -la {path}\n\
         2. Ensure directory exists:    mkdir -p $(dirname {path})\n\
         3. Check disk space:           df -h"
    )]
    IdentityFile {
        /// Operation that failed (read/write)
        operation: String,
        /// Path to the identity file
        path: String,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    /// Invalid identity format or content
    #[error(
        "Invalid identity: {reason}\n\
         \n\
         Expected format:\n\
         - Age PQ identity:  AGE-SECRET-KEY-PQ-...\n\
\
         \n\
         To fix this:\n\
         1. Generate a new identity:  guisu age generate\n\
         2. Check file contents:      cat {path}"
    )]
    InvalidIdentity {
        /// Reason for the invalid identity
        reason: String,
        /// Path to the identity file
        path: String,
    },

    /// Invalid recipient format
    #[error(
        "Invalid recipient: {recipient}\n\
         Reason: {reason}\n\
         \n\
         Expected format: age1pq... (post-quantum age recipient)\n\
         \n\
         To fix this:\n\
         1. Get recipient from identity:  guisu age show --full\n\
         2. Or from public key file:      cat ~/.config/guisu/key.txt.pub\n\
         3. Check the recipient string carefully"
    )]
    InvalidRecipient {
        /// Invalid recipient string
        recipient: String,
        /// Reason for the invalid recipient
        reason: String,
    },

    /// Decryption failed due to wrong key
    #[error("Decryption failed - wrong key or corrupted data")]
    WrongKey,

    /// Decryption error (generic, with path)
    #[error("Decryption failed for {path}: {source}")]
    Decryption {
        /// Path to the encrypted file
        path: String,
        /// Underlying error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Decryption failed for other reasons
    #[error(
        "Decryption failed: {reason}\n\
         \n\
         To fix this:\n\
         1. Check the encrypted file:   cat <file>\n\
         2. Verify identity is loaded:  guisu age show\n\
         3. Check file format is valid"
    )]
    DecryptionFailed {
        /// Reason for decryption failure
        reason: String,
    },

    /// No identity available for decryption
    #[error(
        "No identity available for decryption\n\
         \n\
         The default identity is ~/.config/guisu/key.txt.\n\
         \n\
         To fix this:\n\
         1. Generate a new identity:  guisu age generate\n\
         2. Or override it in .guisu.toml:\n\
         \n\
         [age]\n\
         identity = \"~/.config/guisu/key.txt\""
    )]
    NoIdentity,

    /// Attempted to encrypt empty value
    #[error(
        "Cannot encrypt empty value\n\
         \n\
         To fix this:\n\
         1. Provide non-empty content to encrypt\n\
         2. Or remove the encrypted file attribute if not needed"
    )]
    EmptyValue,

    /// Inline decryption error (for template content)
    #[error("Inline decryption failed: {message}")]
    InlineDecryption {
        /// Error message
        message: String,
    },

    /// Invalid UTF-8 encountered during processing
    #[error("Invalid UTF-8 in {path}: {source}")]
    InvalidUtf8 {
        /// Path to the file with invalid UTF-8
        path: String,
        /// UTF-8 conversion error
        #[source]
        source: std::string::FromUtf8Error,
    },

    // ========== Vault/Secret Manager Errors ==========
    /// Secret provider is not available or not installed
    #[error("Provider not available: {0}")]
    VaultProviderNotAvailable(String),

    /// Authentication is required to access the vault
    #[error("Authentication required: {0}")]
    VaultAuthenticationRequired(String),

    /// The requested secret was not found in the vault
    #[error("Secret not found: {0}")]
    VaultSecretNotFound(String),

    /// Invalid arguments provided to the provider
    #[error("Invalid vault arguments: {0}")]
    VaultInvalidArguments(String),

    /// Command execution failed
    #[error("Vault command execution failed: {0}")]
    VaultExecutionFailed(String),

    /// Failed to parse provider response
    #[error("Failed to parse vault response: {0}")]
    VaultParseError(String),

    /// User cancelled the operation
    #[error("User cancelled vault operation")]
    VaultCancelled,

    /// JSON parsing error
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    // ========== Hook Errors ==========
    /// Hook configuration error
    #[error("Hook configuration error: {message}")]
    HookConfig {
        /// What is wrong with the hook configuration.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// Hook execution error
    #[error("Hook execution failed: {message}")]
    HookExecution {
        /// What went wrong.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// A hook script ran and exited with a non-zero status
    ///
    /// The script printed its own diagnostics, so the CLI reports this
    /// failure through the exit code only and stays quiet.
    #[error("{0}")]
    HookScriptFailed(String),

    // ========== Variables Error ==========
    /// Variables loading error
    #[error("Variables error: {0}")]
    Variables(String),

    // ========== State Persistence Errors ==========
    /// A typed operation against a state-persistence database table failed
    ///
    /// The `#[source]` field preserves the underlying `redb::Error` for
    /// `miette` rendering and `source()` chains.
    #[error("Database {operation} on bucket '{bucket}' failed: {source}")]
    BucketOperation {
        /// What we were trying to do (e.g. `get`, `set`, `begin_write_txn`)
        operation: &'static str,
        /// Which bucket/table was being touched (e.g. `ENTRY_STATE_BUCKET`).
        /// Owned `String` because `bucket` parameters arrive as `&str` from
        /// the public `PersistentState` API — making this `&'static` would
        /// force every caller to pass string literals.
        bucket: String,
        /// The underlying redb error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A typed operation against a state-persistence database transaction failed
    ///
    /// Variant of [`Error::BucketOperation`] for operations not tied to a
    /// specific bucket (begin/commit transactions, table open, etc.).
    #[error("Database {operation} failed: {source}")]
    DatabaseTransaction {
        /// What we were trying to do (e.g. `begin_write`, `commit`, `open_table`)
        operation: &'static str,
        /// The underlying redb error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Failed to serialize a struct into the persistence format (bincode)
    #[error("Failed to serialize {type_name} for {operation}: {source}")]
    StateSerialization {
        /// The struct type being serialized (e.g. `EntryState`, `HookState`)
        type_name: &'static str,
        /// What we were trying to do (e.g. `save`, `build_entry`)
        operation: &'static str,
        /// The underlying bincode/serde error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Failed to deserialize a struct from the persistence format (bincode)
    #[error("Failed to deserialize {type_name} from state: {source}")]
    StateDeserialize {
        /// The struct type being deserialized
        type_name: &'static str,
        /// The underlying bincode/serde error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Unknown bucket name passed to a state persistence operation
    ///
    /// Returned when `PersistentState::get/set/delete/...` is called with a bucket
    /// name that is not registered in the persistence layer. The valid bucket
    /// names are defined by each `PersistentState` implementation.
    #[error("Unknown bucket name: '{name}'. {context}")]
    InvalidBucket {
        /// The invalid bucket name
        name: String,
        /// Context explaining which buckets are valid
        context: String,
    },

    /// Failed to look up the state directory location (XDG / platform)
    #[error("Failed to locate state directory")]
    StateDirectory,

    // ========== Git Errors ==========
    /// A git operation failed
    ///
    /// Wraps a `git2::Error` with a label describing the operation we were
    /// attempting, replacing `Error::Message(format!("Git error: {e}"))`
    /// patterns that lost the operation context.
    #[error("Git {operation} failed: {source}")]
    GitOp {
        /// The git operation being attempted (e.g. "clone", "fetch", "merge")
        operation: &'static str,
        /// The underlying git2 error
        #[source]
        source: git2::Error,
    },

    // ========== Content Processing Errors ==========
    /// Content decryption failed inside the engine pipeline
    #[error("Decryption failed: {source}")]
    DecryptionPipeline {
        /// The underlying decryptor error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Content rendering failed inside the engine pipeline
    #[error("Rendering failed: {source}")]
    RenderingPipeline {
        /// The underlying renderer error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    // ========== Vault Errors ==========
    /// Failed to deserialize a cached vault secret from JSON
    #[error("Failed to deserialize cached vault secret: {source}")]
    VaultCacheDeserialize {
        /// The underlying `serde_json` error
        #[source]
        source: serde_json::Error,
    },

    // ========== CLI Command Errors ==========
    /// Path not under destination directory
    #[error("Path {} is not under destination directory {}", path.display(), dest_dir.display())]
    PathNotUnderDestination {
        /// The path that is not under the destination directory
        path: PathBuf,
        /// The destination directory path
        dest_dir: PathBuf,
    },

    /// Apply operation failed
    #[error("Apply failed: {failed} out of {total} entries")]
    ApplyFailed {
        /// Number of entries that failed
        failed: usize,
        /// Total number of entries
        total: usize,
    },

    /// File not found
    #[error("File not found: {0}")]
    FileNotFound(PathBuf),

    /// File already exists
    #[error("File already exists: {0}")]
    FileAlreadyExists(PathBuf),

    /// Git operation error
    #[error("Git error: {0}")]
    Git(#[from] git2::Error),

    // ========== Generic Errors ==========
    /// Generic error message
    #[error("{message}")]
    Message {
        /// What went wrong.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// Other error with context
    #[error("{context}: {source}")]
    Other {
        /// Contextual description of the error
        context: String,
        /// Underlying error
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl Error {
    /// Create an error with additional context
    #[must_use]
    pub fn context(self, context: impl Into<String>) -> Self {
        Error::Other {
            context: context.into(),
            source: Box::new(self),
        }
    }

    /// Attach an underlying cause to an error that has a place for one.
    ///
    /// The cause stays a source instead of being formatted into the
    /// message, so `std::error::Error::source()` returns it and the
    /// renderer can show it as a cause of its own.
    #[must_use]
    pub fn with_source(self, source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        let source = source.into();
        match self {
            Self::InvalidConfig { message, .. } => Self::InvalidConfig {
                message,
                source: Some(source),
            },
            Self::TemplateSyntax { message, .. } => Self::TemplateSyntax {
                message,
                source: Some(source),
            },
            Self::TemplateContextConversion { message, .. } => Self::TemplateContextConversion {
                message,
                source: Some(source),
            },
            Self::Age { message, .. } => Self::Age {
                message,
                source: Some(source),
            },
            Self::HookConfig { message, .. } => Self::HookConfig {
                message,
                source: Some(source),
            },
            Self::HookExecution { message, .. } => Self::HookExecution {
                message,
                source: Some(source),
            },
            Self::Message { message, .. } => Self::Message {
                message,
                source: Some(source),
            },
            other => Self::Other {
                context: other.to_string(),
                source,
            },
        }
    }

    /// An invalid configuration, with no underlying cause.
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::InvalidConfig {
            message: message.into(),
            source: None,
        }
    }

    /// A template syntax error, with no underlying cause.
    pub fn template_syntax(message: impl Into<String>) -> Self {
        Self::TemplateSyntax {
            message: message.into(),
            source: None,
        }
    }

    /// A template context conversion error, with no underlying cause.
    pub fn template_context_conversion(message: impl Into<String>) -> Self {
        Self::TemplateContextConversion {
            message: message.into(),
            source: None,
        }
    }

    /// An age encryption error, with no underlying cause.
    pub fn age(message: impl Into<String>) -> Self {
        Self::Age {
            message: message.into(),
            source: None,
        }
    }

    /// A hook configuration error, with no underlying cause.
    pub fn hook_config(message: impl Into<String>) -> Self {
        Self::HookConfig {
            message: message.into(),
            source: None,
        }
    }

    /// A hook execution error, with no underlying cause.
    pub fn hook_execution(message: impl Into<String>) -> Self {
        Self::HookExecution {
            message: message.into(),
            source: None,
        }
    }

    /// A generic error, with no underlying cause.
    pub fn message(message: impl Into<String>) -> Self {
        Self::Message {
            message: message.into(),
            source: None,
        }
    }
}

/// Result type alias
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn test_error_context() {
        let base_error = Error::Message {
            message: "base error".to_owned(),
            source: None,
        };
        let error_with_context = base_error.context("additional context");

        let error_string = error_with_context.to_string();
        assert!(error_string.contains("additional context"));
        assert!(error_string.contains("base error"));
    }

    #[test]
    fn test_error_context_chain() {
        let base_error = Error::Message {
            message: "original".to_owned(),
            source: None,
        };
        let error = base_error.context("level 1").context("level 2");

        let error_string = error.to_string();
        assert!(error_string.contains("level 2"));
    }
}
