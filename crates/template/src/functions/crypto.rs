//! Cryptographic functions
//!
//! Provides decryption and hashing helpers. Templates use pre-encrypted
//! `age:` values (for example from `guisu age encrypt`) with the `decrypt`
//! filter; encryption is intentionally not a template filter because age uses
//! a random nonce and would make template output differ on every render.

use guisu_crypto::{Identity, decrypt_inline};
use std::sync::Arc;

/// Decrypt an inline encrypted value: `age:base64(...)`
///
/// This function decrypts values encrypted with the age encryption format.
/// The encrypted value must be in the inline format produced by
/// `guisu age encrypt` (or `guisu_crypto::encrypt_inline`).
///
/// # Errors
///
/// Returns an error if:
/// - No identities are available for decryption
/// - Decryption fails (wrong key, corrupted data, etc.)
pub fn decrypt(value: &str, identities: &Arc<Vec<Identity>>) -> Result<String, minijinja::Error> {
    decrypt_inline(value, identities).map_err(|e| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Decryption failed: {e}"),
        )
    })
}

/// Calculate blake3 hash of a string and return hex-encoded result
///
/// This filter hashes the input string using blake3 and returns the hex-encoded hash.
/// Blake3 is used throughout guisu for content hashing and change detection.
///
/// # Usage
///
/// ```jinja2
/// {# Hash a file's content to track changes #}
/// : << 'BREWFILE_HASH'
/// {{ include("darwin/Brewfile") | blake3sum }}
/// BREWFILE_HASH
///
/// {# Hash inline content #}
/// checksum = {{ "content to hash" | blake3sum }}
/// ```
///
/// # Returns
///
/// Hex-encoded blake3 hash (64 characters, 32 bytes)
///
/// # Examples
///
/// ```jinja2
/// # Track Brewfile changes by its hash
/// : << 'BREWFILE_HASH'
/// {{ include("darwin/Brewfile") | blake3sum }}
/// BREWFILE_HASH
/// ```
#[must_use]
pub fn blake3sum(value: &str) -> String {
    let hash_bytes = blake3::hash(value.as_bytes());
    hex::encode(hash_bytes.as_bytes())
}
