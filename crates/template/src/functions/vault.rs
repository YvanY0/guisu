//! Password manager (vault) integration functions
//!
//! Provides functions for accessing secrets from password managers like Bitwarden.

#[cfg(feature = "bws")]
use guisu_vault::{CachedSecretProvider, bws::BwsCli};
use guisu_vault::{SecretProvider, VaultCommand};
use indexmap::IndexMap;
use minijinja::value::{Serde, Value};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value as JsonValue;
use std::sync::{Arc, Mutex, OnceLock};

// Bitwarden cache structure with separated provider and cache
// Cache stores JSON as SecretString for automatic memory zeroization
struct BitwardenCache {
    provider: Box<dyn SecretProvider>,
    cache: Mutex<IndexMap<String, SecretString>>,
}

impl BitwardenCache {
    fn new(provider_spec: &str) -> Result<Self, guisu_vault::Error> {
        let provider = Self::create_provider(provider_spec)?;
        Ok(Self {
            provider,
            cache: Mutex::new(IndexMap::new()),
        })
    }

    /// Split a provider spec into the CLI kind and the binary to invoke.
    ///
    /// The spec is either a bare binary name (`"bw"`, `"rbw"`, resolved
    /// via `PATH`) or an explicit path to the binary
    /// (e.g. `/home/user/.cargo/bin/rbw`); in the path case the CLI kind
    /// is taken from the file name so the right argument syntax is used.
    fn split_provider_spec(spec: &str) -> (&str, &str) {
        if spec.contains('/') {
            let name = std::path::Path::new(spec)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(spec);
            (name, spec)
        } else {
            (spec, spec)
        }
    }

    /// Create Bitwarden provider based on configuration.
    ///
    /// Both `bw` and `rbw` are routed here; the [`VaultCommand`] returned
    /// by each provider is translated by the provider itself, so this
    /// template layer never has to know CLI-specific argument syntax.
    fn create_provider(provider_spec: &str) -> Result<Box<dyn SecretProvider>, guisu_vault::Error> {
        let (kind, bin) = Self::split_provider_spec(provider_spec);
        match kind {
            #[cfg(feature = "bw")]
            "bw" => Ok(Box::new(guisu_vault::bw::BwCli::with_bin(bin))),

            #[cfg(feature = "bw")]
            "rbw" => Ok(Box::new(guisu_vault::bw::RbwCli::with_bin(bin))),

            _ => {
                // Build list of available providers based on enabled features
                let providers = [
                    #[cfg(feature = "bw")]
                    "bw",
                    #[cfg(feature = "bw")]
                    "rbw",
                ];

                Err(guisu_vault::Error::VaultProviderNotAvailable(format!(
                    "Unknown Bitwarden Vault provider: '{}'. Valid options: {} (a bare name or a path to the binary)",
                    provider_spec,
                    providers.join(", ")
                )))
            }
        }
    }

    #[expect(
        clippy::significant_drop_tightening,
        reason = "the lock is held across the provider call on purpose: it makes concurrent renders of the same item spawn one provider call instead of racing the cache"
    )]
    fn get_or_fetch(&self, cmd: VaultCommand<'_>) -> Result<JsonValue, guisu_vault::Error> {
        let cache_key = cmd.cache_key();

        // Hold the lock across the lookup AND the fetch so that parallel
        // template renders asking for the same item spawn exactly one
        // provider call instead of racing the cache and duplicating it.
        let mut cache = self.cache.lock().map_err(|_| {
            guisu_vault::Error::VaultExecutionFailed("Bitwarden cache lock poisoned".to_owned())
        })?;

        if let Some(cached_secret) = cache.get(&cache_key) {
            let json_str = cached_secret.expose_secret();
            return serde_json::from_str(json_str)
                .map_err(|e| guisu_vault::Error::VaultCacheDeserialize { source: e });
        }

        // Fetch from provider
        let result = self.provider.execute(cmd)?;

        // Serialize to string and wrap in SecretString for automatic zeroization
        if let Ok(json_str) = serde_json::to_string(&result) {
            cache.insert(cache_key, SecretString::new(json_str.into()));
        }

        Ok(result)
    }
}

// Single Bitwarden cache: OnceLock gives thread-safe shared ownership
// without an extra Mutex.
static BITWARDEN_CACHE: OnceLock<Arc<BitwardenCache>> = OnceLock::new();

// Cache for Bitwarden Secrets Manager CLI calls
#[cfg(feature = "bws")]
static BWS_CACHE: Mutex<Option<CachedSecretProvider<BwsCli>>> = Mutex::new(None);

/// Convert vault error to minijinja error
fn convert_error(e: guisu_vault::Error) -> minijinja::Error {
    use guisu_vault::Error;
    match e {
        Error::VaultCancelled => minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Operation cancelled by user",
        ),
        Error::VaultAuthenticationRequired(msg) => minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Authentication required: {msg}"),
        ),
        Error::VaultProviderNotAvailable(msg) => minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            format!("Provider not available: {msg}"),
        ),
        _ => minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, e.to_string()),
    }
}

/// Look up (or lazily init) the shared Bitwarden cache for the given
/// provider. Init failures panic — the template engine can't run if the
/// vault provider can't be constructed, so it's a startup-time failure
/// rather than something to surface per-render.
fn shared_cache(provider_spec: &str) -> Result<Arc<BitwardenCache>, minijinja::Error> {
    if let Some(cache) = BITWARDEN_CACHE.get() {
        return Ok(cache.clone());
    }

    // A provider that cannot be constructed is a normal failure, not a
    // programming error: the `bw` binary may not be installed. Building the
    // cache inside `get_or_init` would panic, and a panic inside a
    // template render takes the whole `apply` down with it.
    let cache = Arc::new(BitwardenCache::new(provider_spec).map_err(convert_error)?);

    // Another thread may have won the race; either instance works.
    let _ = BITWARDEN_CACHE.set(cache.clone());
    Ok(cache)
}

/// Access Bitwarden Vault items
///
/// Retrieves a Bitwarden vault item (password, note, identity, etc.) by its name or UUID.
/// The item data is cached for the duration of the template rendering session.
///
/// # Usage
///
/// ```jinja2
/// {# Get a Bitwarden item #}
/// api_key = {{ bitwarden("Google").login.password }}
/// username = {{ bitwarden("Google").login.username }}
/// ```
///
/// # Arguments
///
/// - `item_id`: The name or UUID of the Bitwarden item
/// - `provider_name`: `"bw"` or `"rbw"`
///
/// # Returns
///
/// Returns the full Bitwarden item as a JSON object with all fields.
///
/// # Environment
///
/// Requires the chosen Bitwarden CLI (`bw` or `rbw`) to be installed and unlocked.
///
/// # Errors
///
/// Returns error if the Bitwarden provider is not available or item
/// retrieval fails.
#[allow(clippy::missing_errors_doc)]
pub fn bitwarden(args: &[Value], provider_spec: &str) -> Result<Value, minijinja::Error> {
    if args.is_empty() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "bitwarden requires at least 1 argument: item_id",
        ));
    }

    let item_id = args.first().and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Item ID must be a string",
        )
    })?;

    let cache = shared_cache(provider_spec)?;
    let result = cache
        .get_or_fetch(VaultCommand::GetItem { name: item_id })
        .map_err(convert_error)?;
    Ok(Value::from(Serde(&result)))
}

/// Get an attachment from a Bitwarden item
///
/// Retrieves an attachment file from a Bitwarden item using the Bitwarden CLI.
///
/// # Usage
///
/// ```jinja2
/// {# Get an attachment by filename and item ID #}
/// {{ bitwardenAttachment("config.json", "item-uuid") }}
///
/// {# Common use case: SSH keys, certificates, config files #}
/// {{ bitwardenAttachment("id_rsa", "ssh-keys-item") }}
/// {{ bitwardenAttachment("server.crt", "certificates") }}
/// ```
///
/// # Arguments
///
/// - `filename`: The name of the attachment file
/// - `item_id`: The name or UUID of the item containing the attachment
/// - `provider_name`: `"bw"` (rbw does not support attachments)
///
/// # Command executed
///
/// This function executes: `bw get attachment <filename> --itemid <itemid> --raw`
///
/// # Important
///
/// - Only works with `bw` CLI (Bitwarden official CLI)
/// - The attachment content is returned as a string
/// - Binary attachments will be returned as-is (you may need to handle encoding)
///
/// # Environment
///
/// Requires `bw` CLI to be installed and authenticated. The vault must be unlocked.
///
/// # Panics
///
/// Should not panic under normal circumstances. Cache access is protected by mutex.
///
/// # Errors
///
/// Returns error if Bitwarden CLI is not available or attachment retrieval fails
pub fn bitwarden_attachment(
    args: &[Value],
    provider_spec: &str,
) -> Result<String, minijinja::Error> {
    if args.len() < 2 {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "bitwardenAttachment requires 2 arguments: filename, item_id",
        ));
    }

    let filename = args.first().and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Filename must be a string",
        )
    })?;

    let item_id = args.get(1).and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Item ID must be a string",
        )
    })?;

    let cache = shared_cache(provider_spec)?;
    let result = cache
        .get_or_fetch(VaultCommand::GetAttachment { item_id, filename })
        .map_err(convert_error)?;

    // Extract string content from result
    let content = if let Some(s) = result.as_str() {
        s.to_owned()
    } else {
        result.to_string()
    };

    Ok(content)
}

/// Get a specific field from a Bitwarden item's fields array
///
/// Retrieves a value from the custom fields array in a Bitwarden item.
/// Also supports shorthand access to common fields like username, password, and notes.
///
/// # Usage
///
/// ```jinja2
/// {# Get custom fields from fields array #}
/// api_key = {{ bitwardenFields("Google", "APIKey") }}
/// project = {{ bitwardenFields("Google", "VertexProject") }}
///
/// {# Shorthand for common fields #}
/// username = {{ bitwardenFields("Google", "username") }}
/// password = {{ bitwardenFields("Google", "password") }}
/// notes = {{ bitwardenFields("Google", "notes") }}
/// ```
///
/// # Arguments
///
/// - `item_id`: The name or UUID of the item
/// - `field_name`: The name of the field to extract from the fields array
/// - `provider_name`: `"bw"` or `"rbw"`
///
/// # Note
///
/// For accessing top-level item properties (like sshKey), use `bitwarden()` instead:
/// `{{ bitwarden("YvanYo-ssh").sshKey.publicKey }}`
///
/// # Environment
///
/// Requires the chosen Bitwarden CLI to be installed and unlocked.
///
/// # Errors
///
/// Returns error if Bitwarden provider is not available or field retrieval fails
pub fn bitwarden_fields(args: &[Value], provider_spec: &str) -> Result<Value, minijinja::Error> {
    if args.len() < 2 {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "bitwardenFields requires 2 arguments: item_id, field_name",
        ));
    }

    let item_id = args.first().and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Item ID must be a string",
        )
    })?;

    let field_name = args.get(1).and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Field name must be a string",
        )
    })?;

    let cache = shared_cache(provider_spec)?;
    let item_value = cache
        .get_or_fetch(VaultCommand::GetItem { name: item_id })
        .map_err(convert_error)?;
    let item = Value::from(Serde(&item_value));

    // Extract the specific field
    get_single_field(&item, field_name)
}

/// Get a single field from a Bitwarden item
fn get_single_field(
    item: &minijinja::Value,
    field_name: &str,
) -> Result<minijinja::Value, minijinja::Error> {
    // Try to get the field from common locations
    // First check custom fields
    if let Ok(fields) = item.get_attr("fields") {
        // Try to iterate if it's an array-like value
        if let Ok(iter) = fields.try_iter() {
            for field in iter {
                // Get name and value separately to avoid lifetime issues
                let name_result = field.get_attr("name");
                let value_result = field.get_attr("value");

                if let (Ok(name_val), Ok(value)) = (name_result, value_result)
                    && let Some(name) = name_val.as_str()
                    && name == field_name
                {
                    return Ok(value);
                }
            }
        }
    }

    // Check common shorthand fields
    match field_name {
        "username" => {
            if let Ok(login) = item.get_attr("login")
                && let Ok(username) = login.get_attr("username")
            {
                return Ok(username);
            }
        }
        "password" => {
            if let Ok(login) = item.get_attr("login")
                && let Ok(password) = login.get_attr("password")
            {
                return Ok(password);
            }
        }
        "notes" => {
            if let Ok(notes) = item.get_attr("notes") {
                return Ok(notes);
            }
        }
        _ => {}
    }

    Err(minijinja::Error::new(
        minijinja::ErrorKind::InvalidOperation,
        format!("Field '{field_name}' not found in Bitwarden item"),
    ))
}

/// Access Bitwarden Secrets Manager secrets
///
/// This function retrieves secrets from Bitwarden Secrets Manager (organization secrets).
/// This is separate from Bitwarden Vault (personal/team passwords).
///
/// # Usage
///
/// ```jinja2
/// {# Get a secret by ID #}
/// api_key = {{ bitwardenSecrets("secret-uuid") }}
///
/// {# Get secret value directly #}
/// api_key = {{ bitwardenSecrets("secret-uuid").value }}
/// ```
///
/// # Arguments
///
/// - `secret_id`: The secret ID/UUID
///
/// # Requirements
///
/// - Install: `cargo install bws`
/// - Set `BWS_ACCESS_TOKEN` environment variable with your machine account token
///
/// # Environment Variables
///
/// - `BWS_ACCESS_TOKEN`: Required - Your Bitwarden Secrets Manager access token
///
/// # Errors
///
/// Returns error if BWS CLI is not available, access token is missing, or secret retrieval fails
#[cfg(feature = "bws")]
#[expect(
    clippy::significant_drop_tightening,
    reason = "the lock must outlive the provider borrow; it serialises access to the provider's unsynchronised cache"
)]
pub fn bitwarden_secrets(args: &[Value]) -> Result<Value, minijinja::Error> {
    if args.is_empty() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "bitwardenSecrets requires a secret ID",
        ));
    }

    let secret_id = args.first().and_then(Value::as_str).ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Secret ID must be a string",
        )
    })?;

    // Get or create the cached provider.
    //
    // The lock stays held across `execute_cached` on purpose: the provider
    // keeps its own cache in a plain map, so the lock is what serialises
    // concurrent renders that would otherwise race on it.
    let mut cache = BWS_CACHE.lock().unwrap_or_else(|poisoned| {
        // Recover from poisoned lock - cache may be lost but we can recreate it
        poisoned.into_inner()
    });

    if cache.is_none() {
        *cache = Some(CachedSecretProvider::new(BwsCli::new()));
    }

    let provider = cache.as_mut().ok_or_else(|| {
        minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Failed to initialize BWS cache provider",
        )
    })?;

    let result = provider
        .execute_cached(VaultCommand::GetItem { name: secret_id })
        .map_err(convert_error)?;

    Ok(Value::from(Serde(&result)))
}
