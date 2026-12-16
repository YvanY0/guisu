//! Configuration management
//!
//! This module handles loading and saving guisu configuration.

use crate::Result;
use crate::variables::load_variables;
use guisu_core::platform::CURRENT_PLATFORM;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Auto boolean type supporting "auto", true, or false
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum AutoBool {
    /// Automatically determine the appropriate value
    #[default]
    Auto,
    /// Explicitly enable
    #[serde(rename = "true")]
    True,
    /// Explicitly disable
    #[serde(rename = "false")]
    False,
}

/// Icon display mode (similar to eza's --icons option)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IconMode {
    /// Automatically show icons when output is a terminal
    #[default]
    #[serde(alias = "automatic")]
    Auto,
    /// Always show icons
    Always,
    /// Never show icons
    Never,
}

impl IconMode {
    /// Determine if icons should be shown based on mode and terminal detection
    #[must_use]
    pub fn should_show_icons(&self, is_tty: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => is_tty,
        }
    }
}

/// General configuration section
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    /// Source directory path (simplified name)
    #[serde(default, rename = "srcDir")]
    pub src_dir: Option<PathBuf>,

    /// Destination directory path (simplified name)
    #[serde(default, rename = "dstDir")]
    pub dst_dir: Option<PathBuf>,

    /// Subdirectory within source directory where dotfiles are stored
    /// Defaults to "home" to separate dotfiles from repository metadata (.git, .guisu)
    #[serde(default = "default_root_entry", rename = "rootEntry")]
    pub root_entry: PathBuf,

    /// Enable colored output
    #[serde(default = "default_color")]
    pub color: bool,

    /// Show progress bars
    #[serde(default = "default_progress")]
    pub progress: bool,

    /// Use builtin age encryption (auto, true, or false)
    #[serde(default, rename = "useBuiltinAge")]
    pub use_builtin_age: AutoBool,

    /// Use builtin git (auto, true, or false)
    #[serde(default, rename = "useBuiltinGit")]
    pub use_builtin_git: AutoBool,

    /// Custom editor command
    #[serde(default)]
    pub editor: Option<String>,

    /// Arguments to pass to the editor
    #[serde(default, rename = "editorArgs")]
    pub editor_args: Vec<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            src_dir: None,
            dst_dir: None,
            root_entry: default_root_entry(),
            color: default_color(),
            progress: default_progress(),
            use_builtin_age: AutoBool::Auto,
            use_builtin_git: AutoBool::Auto,
            editor: None,
            editor_args: Vec::new(),
        }
    }
}

/// Ignore configuration section
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IgnoreConfig {
    /// Global ignore patterns for all platforms
    #[serde(default)]
    pub global: Vec<String>,

    /// Darwin (macOS) specific ignore patterns
    #[serde(default)]
    pub darwin: Vec<String>,

    /// Linux specific ignore patterns
    #[serde(default)]
    pub linux: Vec<String>,

    /// Windows specific ignore patterns
    #[serde(default)]
    pub windows: Vec<String>,
}

/// Bitwarden configuration
///
/// Configure which Bitwarden CLI to use: bw (official Node.js CLI) or rbw (Rust CLI)
///
/// ```toml
/// [bitwarden]
/// provider = "rbw"  # or "bw" (default), or a path to the binary
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitwardenConfig {
    /// Which Bitwarden CLI to use: "bw" or "rbw"
    /// - "bw": Official Bitwarden CLI (Node.js based)
    /// - "rbw": Rust Bitwarden CLI (faster, daemon-based)
    ///
    /// May also be an explicit path to the binary (e.g.
    /// `/home/user/.cargo/bin/rbw`) when multiple versions are installed;
    /// the CLI kind is determined from the file name.
    #[serde(default = "default_bitwarden_provider")]
    pub provider: String,
}

fn default_bitwarden_provider() -> String {
    "bw".to_owned()
}

impl Default for BitwardenConfig {
    fn default() -> Self {
        Self {
            provider: default_bitwarden_provider(),
        }
    }
}

/// UI configuration section
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    /// Icon display mode: "auto", "always", or "never"
    /// - auto: Show icons when output is a terminal (default)
    /// - always: Always show icons
    /// - never: Never show icons
    #[serde(default)]
    pub icons: IconMode,

    /// Diff format: "unified", "split", "inline"
    #[serde(default = "default_diff_format", rename = "diffFormat")]
    pub diff_format: String,

    /// Number of context lines for diffs
    #[serde(default = "default_context_lines", rename = "contextLines")]
    pub context_lines: usize,
}

fn default_diff_format() -> String {
    "unified".to_owned()
}

fn default_context_lines() -> usize {
    3
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            icons: IconMode::default(),
            diff_format: default_diff_format(),
            context_lines: default_context_lines(),
        }
    }
}

/// Age encryption configuration
///
/// Supports both chezmoi-compatible and simplified configurations:
///
/// ```toml
/// # Single identity and recipient
/// [age]
/// identity = "~/.config/guisu/key.txt"
/// recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
///
/// # Multiple identities and recipients
/// [age]
/// identities = ["~/.config/guisu/key1.txt", "~/.config/guisu/key2.txt"]
/// recipients = ["age1pq...", "age1pq..."]
///
/// # Symmetric encryption (same key for encryption and decryption)
/// [age]
/// identity = "~/.config/guisu/key.txt"
/// symmetric = true
///
/// # Post-quantum age identity
/// [age]
/// identity = "~/.config/guisu/key.txt"
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgeConfig {
    /// Single post-quantum age identity file path
    /// Can use ~ for home directory
    /// Mutually exclusive with `identities`
    pub identity: Option<PathBuf>,

    /// Multiple identity file paths
    /// Mutually exclusive with `identity`
    pub identities: Option<Vec<PathBuf>>,

    /// Single post-quantum recipient public key
    /// Mutually exclusive with `recipients`
    pub recipient: Option<String>,

    /// Multiple post-quantum recipient public keys
    #[serde(default)]
    pub recipients: Vec<String>,

    /// Derive recipient from identity
    ///
    /// When true, automatically derives the public key from `identity` for encryption.
    /// This is required when no `recipient/recipients` are specified.
    ///
    /// Note: This still uses asymmetric age encryption - the identity's public key
    /// is derived and used as the recipient. The name `derive` accurately reflects
    /// this behavior (vs the misleading `symmetric` used by chezmoi).
    ///
    /// Configuration accepts both `derive` (recommended) and `symmetric` (legacy):
    /// ```toml
    /// [age]
    /// identity = "~/.config/guisu/key.txt"
    /// derive = true      # Recommended: derive recipient from identity
    /// # symmetric = true # Legacy name (still supported for backward compatibility)
    /// ```
    #[serde(default, alias = "symmetric")]
    pub derive: bool,

    /// Fail on decryption errors
    ///
    /// When true (default), decryption failures will cause the apply command to fail.
    /// When false, decryption failures will log a warning and continue with encrypted content.
    ///
    /// Default: true (matches chezmoi behavior - fail loudly for security)
    ///
    /// ```toml
    /// [age]
    /// identity = "~/.config/guisu/key.txt"
    /// fail_on_decrypt_error = true   # Default: fail on decrypt errors
    /// # fail_on_decrypt_error = false # Warn and continue (insecure)
    /// ```
    #[serde(
        default = "default_fail_on_decrypt_error",
        rename = "failOnDecryptError"
    )]
    pub fail_on_decrypt_error: bool,
}

/// Edit command configuration
///
/// Configure default behavior for the edit command.
///
/// ```toml
/// [edit]
/// apply = true  # Automatically apply changes after editing (default: false)
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EditConfig {
    /// Apply changes immediately after editing
    ///
    /// When true, automatically runs `apply` after editing files.
    /// This is equivalent to always passing `--apply` to `guisu edit`.
    ///
    /// Default: false (matches chezmoi's default behavior)
    ///
    /// ```toml
    /// [edit]
    /// apply = true  # Auto-apply after editing
    /// ```
    #[serde(default)]
    pub apply: bool,
}

/// Guisu configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    /// General configuration section
    #[serde(default)]
    pub general: GeneralConfig,

    /// Age encryption configuration
    #[serde(default)]
    pub age: AgeConfig,

    /// Edit command configuration
    #[serde(default)]
    pub edit: EditConfig,

    /// Bitwarden configuration
    #[serde(default)]
    pub bitwarden: BitwardenConfig,

    /// UI configuration
    #[serde(default)]
    pub ui: UiConfig,

    /// Ignore patterns configuration
    #[serde(default)]
    pub ignore: IgnoreConfig,

    /// Template variables
    #[serde(default)]
    pub variables: IndexMap<String, serde_json::Value>,

    /// Base directory for resolving relative paths (not serialized)
    /// This is set internally when loading config from source directory
    #[serde(skip)]
    base_dir: Option<PathBuf>,
}

fn default_color() -> bool {
    true
}

fn default_progress() -> bool {
    true
}

fn default_root_entry() -> PathBuf {
    PathBuf::from("home")
}

fn default_fail_on_decrypt_error() -> bool {
    true // Default to failing loudly for security (matches chezmoi)
}

impl Config {
    /// Load configuration from a file
    ///
    /// This is primarily used for testing. In production, use `load_from_source()` instead.
    ///
    /// # Errors
    ///
    /// Returns error if file cannot be read or TOML parsing fails
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content =
            fs::read_to_string(path.as_ref()).map_err(|e| guisu_core::Error::FileRead {
                path: path.as_ref().to_path_buf(),
                source: e,
            })?;

        let mut config: Self = toml::from_str(&content).map_err(|e| {
            guisu_core::Error::invalid_config(format!(
                "failed to parse {}: {e}",
                path.as_ref().display()
            ))
        })?;

        // Resolve relative paths using the config file's directory as base
        if let Some(parent) = path.as_ref().parent() {
            config.resolve_relative_paths(parent);
        }

        Ok(config)
    }

    /// Load configuration from TOML string
    ///
    /// This method parses configuration from a TOML string and resolves paths
    /// relative to the provided source directory.
    ///
    /// This is useful for loading configuration from rendered templates.
    ///
    /// # Errors
    ///
    /// Returns error if TOML parsing fails
    pub fn from_toml_str(toml_content: &str, source_dir: &Path) -> Result<Self> {
        let mut config: Self = toml::from_str(toml_content).map_err(|e| {
            guisu_core::Error::invalid_config("failed to parse config TOML").with_source(e)
        })?;

        // Store the source directory for relative path resolution
        config.resolve_relative_paths(source_dir);

        Ok(config)
    }

    /// Parse TOML config and merge per-platform variables and ignores
    ///
    /// Like [`Self::from_toml_str`], but also merges variables from
    /// `.guisu/variables/` and ignore patterns from `.guisu/ignores.toml`,
    /// both read from `source_dir`. This is the shared entry point for
    /// rendered config templates.
    ///
    /// # Errors
    ///
    /// Returns error if TOML parsing fails
    pub fn from_toml_str_with_variables(toml_content: &str, source_dir: &Path) -> Result<Self> {
        let mut config = Self::from_toml_str(toml_content, source_dir)?;
        config.merge_platform_sources(source_dir);
        Ok(config)
    }

    /// Load configuration from an explicit config file
    ///
    /// Reads `config_path` instead of `<source_dir>/.guisu.toml` and merges
    /// per-platform variables and ignores from `source_dir`. Template
    /// (`.j2`) files must be rendered by the CLI layer first.
    ///
    /// # Errors
    ///
    /// Returns error if the file is missing, cannot be read, or is invalid TOML
    pub fn load_from_path(config_path: &Path, source_dir: &Path) -> Result<Self> {
        if !config_path.exists() {
            return Err(guisu_core::Error::invalid_config(format!(
                "configuration file not found: {} (given by --config or GUISU_CONFIG)",
                config_path.display()
            )));
        }

        if config_path.extension().and_then(std::ffi::OsStr::to_str) == Some("j2") {
            return Err(guisu_core::Error::invalid_config(format!(
                "configuration template must be rendered by the CLI layer: {}",
                config_path.display()
            )));
        }

        let content = fs::read_to_string(config_path).map_err(|e| guisu_core::Error::FileRead {
            path: config_path.to_path_buf(),
            source: e,
        })?;

        Self::from_toml_str_with_variables(&content, source_dir)
    }

    /// Merge per-platform variables and ignores from the source directory
    fn merge_platform_sources(&mut self, source_dir: &Path) {
        let platform = CURRENT_PLATFORM.os.as_str();
        let guisu_dir = source_dir.join(".guisu");
        if !guisu_dir.exists() {
            return;
        }

        match load_variables(&guisu_dir, platform) {
            Ok(loaded_vars) => {
                // Platform files override config file within the same section
                for (key, value) in loaded_vars {
                    self.variables.insert(key, value);
                }
            }
            Err(e) => {
                tracing::debug!("Failed to load platform variables: {}", e);
            }
        }

        match crate::ignores::IgnoresConfig::load(source_dir) {
            Ok(ignores_config) => {
                self.ignore.global.extend(ignores_config.global);
                self.ignore.darwin.extend(ignores_config.darwin);
                self.ignore.linux.extend(ignores_config.linux);
                self.ignore.windows.extend(ignores_config.windows);
            }
            Err(e) => {
                tracing::debug!("Failed to load ignores: {}", e);
            }
        }
    }

    /// Load configuration from source directory (.guisu.toml)
    ///
    /// This method looks for .guisu.toml in the source directory and parses it directly.
    ///
    /// Note: For template support (.guisu.toml.j2), use the CLI wrapper which handles
    /// template rendering before calling this method.
    ///
    /// No syncing to ~/.config/guisu - config only exists in the repo.
    ///
    /// # Errors
    ///
    /// Returns error if config file is missing or cannot be read/parsed
    pub fn load_from_source(source_dir: &Path) -> Result<Self> {
        let config_path = source_dir.join(".guisu.toml");
        let template_path = source_dir.join(".guisu.toml.j2");

        // Check if .guisu.toml exists
        if !config_path.exists() {
            // If .guisu.toml.j2 exists, provide helpful error
            if template_path.exists() {
                return Err(guisu_core::Error::invalid_config( "found .guisu.toml.j2 template but .guisu.toml is missing. \
                             Template rendering should be handled by CLI layer. \
                             This is likely a bug - please use Config::load_with_variables() instead.".to_owned()));
            }

            return Err(guisu_core::Error::invalid_config(format!(
                "configuration file not found in source directory. \
                     Expected: .guisu.toml in {}. \
                     Create one with: \
                     cat > .guisu.toml << 'EOF' \
                     # Guisu configuration \
                     \
                     [age] \
                     identity = \"~/.config/guisu/key.txt\" \
                     # Or use a key in the repo: \
                     # identity = \"./key.txt\" \
                     EOF",
                source_dir.display()
            )));
        }

        // Read and parse TOML config
        let content =
            fs::read_to_string(&config_path).map_err(|e| guisu_core::Error::FileRead {
                path: config_path.clone(),
                source: e,
            })?;

        Self::from_toml_str(&content, source_dir)
    }

    /// Resolve relative paths in configuration
    ///
    /// Converts relative paths (starting with `./ ` or `../`) to absolute paths
    /// based on the source directory. Also expands `~/` to home directory.
    fn resolve_relative_paths(&mut self, base_dir: &Path) {
        self.base_dir = Some(base_dir.to_path_buf());

        // Resolve general config paths
        if let Some(ref src_dir) = self.general.src_dir {
            self.general.src_dir = Some(Self::resolve_path(src_dir, base_dir));
        }
        if let Some(ref dst_dir) = self.general.dst_dir {
            self.general.dst_dir = Some(Self::resolve_path(dst_dir, base_dir));
        }
        // Note: root_entry should NOT be resolved - it's a relative subdirectory name
        // used with join() operations, not an absolute path

        // Resolve age identity paths
        if let Some(ref identity) = self.age.identity {
            self.age.identity = Some(Self::resolve_path(identity, base_dir));
        }
        if let Some(ref identities) = self.age.identities {
            self.age.identities = Some(
                identities
                    .iter()
                    .map(|p| Self::resolve_path(p, base_dir))
                    .collect(),
            );
        }
    }

    /// Resolve a single path: expand ~/ and resolve relative paths
    fn resolve_path(path: &PathBuf, base_dir: &Path) -> PathBuf {
        let path_str = path.to_string_lossy();

        // First expand ~/
        if let Some(stripped) = path_str.strip_prefix("~/") {
            if let Some(home) = ::dirs::home_dir() {
                return home.join(stripped);
            }
        } else if path_str == "~"
            && let Some(home) = ::dirs::home_dir()
        {
            return home;
        }

        // Then resolve relative paths (./ or ../)
        if path.is_relative() {
            base_dir.join(path)
        } else {
            path.clone()
        }
    }

    /// Load configuration with platform-aware variables
    ///
    /// This method extends the standard configuration loading with automatic
    /// variables loading from multiple sources. Variables are merged with
    /// section-based smart merge logic.
    ///
    /// # Variable Sources:
    ///
    /// 1. `.guisu.toml[variables]` - Global variables (no section)
    /// 2. `.guisu.toml[variables.section]` - Sectioned variables
    /// 3. `.guisu/{platform}/*.yaml` - Platform-specific YAML files
    /// 4. `.guisu/{platform}/*.toml` - Platform-specific TOML files
    ///
    /// # Smart Merge Behavior:
    ///
    /// Platform files override global config **within the same section only**.
    /// Different sections remain independent. This allows you to:
    /// - Define common variables in `.guisu.toml[variables]`
    /// - Organize variables by section (e.g., `[variables.visual]`)
    /// - Override specific sections per platform (e.g., `darwin/visual.yaml`)
    ///
    /// # Arguments
    ///
    /// * `config_path` - Optional path to config file (.guisu.toml)
    /// * `source_dir` - Path to source directory
    ///
    /// # Error Handling
    ///
    /// If loading platform variables fails (e.g., file not found, invalid TOML),
    /// the error is logged as debug and an empty variables map is used. This
    /// ensures that configuration loading never fails solely due to missing or
    /// invalid variables files.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use guisu_config::Config;
    /// use std::path::Path;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // Load config with variables from default locations
    /// let config = Config::load_with_variables(
    ///     None,
    ///     Path::new("/home/user/dotfiles"),
    /// )?;
    ///
    /// // Access merged variables
    /// if let Some(email) = config.variables.get("email") {
    ///     println!("Email: {}", email);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Difference from `load()` and `load_from_source()`
    ///
    /// - `load()`: Loads only .guisu.toml, no variables merging
    /// - `load_from_source()`: Loads .guisu.toml from source directory, no variables merging
    /// - `load_with_variables()`: Loads config AND merges variables from all sources
    ///
    /// Use this method when you need full template variable support across
    /// multiple configuration sources.
    ///
    /// # Errors
    ///
    /// Returns error if config loading or variable merging fails
    pub fn load_with_variables(config_path: Option<&Path>, source_dir: &Path) -> Result<Self> {
        // 1. Load the config file. An explicit path wins over the source-dir
        //    default, and a missing explicit path is an error. The explicit
        //    loader already merges platform variables and ignores.
        if let Some(path) = config_path {
            return Self::load_from_path(path, source_dir);
        }

        let mut config = Self::load_from_source(source_dir)?;

        // 2. Merge platform-specific variables and ignore patterns. These
        //    always come from the source directory.
        config.merge_platform_sources(source_dir);

        Ok(config)
    }

    /// Save configuration to a file
    ///
    /// # Errors
    ///
    /// Returns error if serialization or file write fails
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let content = toml::to_string_pretty(self).map_err(|e| {
            guisu_core::Error::invalid_config("failed to serialize config").with_source(e)
        })?;

        if let Some(parent) = path.as_ref().parent() {
            fs::create_dir_all(parent).map_err(|e| guisu_core::Error::DirectoryCreate {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }

        fs::write(path.as_ref(), &content).map_err(|e| guisu_core::Error::FileWrite {
            path: path.as_ref().to_path_buf(),
            source: e,
        })?;

        Ok(())
    }

    /// Get age recipients from configuration
    ///
    /// Returns recipients from either `recipient` (single) or `recipients` (multiple).
    /// Returns None if no recipients are configured.
    ///
    /// Merges both `recipient` and `recipients` fields to support flexible configurations.
    ///
    /// # Examples
    ///
    /// Single recipient:
    /// ```toml
    /// [age]
    /// identity = "~/.config/guisu/key.txt"
    /// recipient = "age1ql3z..."
    /// ```
    ///
    /// Multiple recipients:
    /// ```toml
    /// [age]
    /// identity = "~/.config/guisu/key.txt"
    /// recipients = [
    ///     "age1ql3z...",  # Alice
    ///     "age1zvk...",  # Bob
    /// ]
    /// ```
    ///
    /// Combined (both fields):
    /// ```toml
    /// [age]
    /// recipient = "age1ql3z..."
    /// recipients = ["age1zvk..."]  # Will be merged
    /// ```
    ///
    /// # Errors
    ///
    /// Returns error if recipient string parsing fails
    pub fn age_recipients(&self) -> Result<Vec<guisu_crypto::Recipient>> {
        // Collect recipients from both fields
        let mut recipient_strings = Vec::new();

        // Add single recipient if configured
        if let Some(ref recipient) = self.age.recipient {
            recipient_strings.push(recipient.clone());
        }

        // Add multiple recipients if configured
        if !self.age.recipients.is_empty() {
            recipient_strings.extend(self.age.recipients.clone());
        }

        if recipient_strings.is_empty() {
            return Ok(Vec::new());
        }

        // Parse all recipient strings
        let mut recipients = Vec::new();
        for recipient_str in recipient_strings {
            let recipient = recipient_str
                .parse::<guisu_crypto::Recipient>()
                .map_err(|e| guisu_core::Error::InvalidRecipient {
                    recipient: recipient_str.clone(),
                    reason: e.to_string(),
                })?;
            recipients.push(recipient);
        }

        Ok(recipients)
    }

    /// Resolve the recipients to use for encrypting values or files.
    ///
    /// Configured `[age] recipient` / `[age] recipients` entries win. If none
    /// are configured, every supplied identity contributes its public key as a
    /// recipient. If neither is available, returns an actionable error rather
    /// than letting callers encrypt to an empty recipient list.
    ///
    /// # Errors
    ///
    /// - Returns an error if configured recipients cannot be parsed
    /// - Returns [`guisu_core::Error::NoRecipients`] when no configured
    ///   recipients exist and `identities` is empty
    pub fn age_encryption_recipients(
        &self,
        identities: &[guisu_crypto::Identity],
    ) -> Result<Vec<guisu_crypto::Recipient>> {
        let configured = self.age_recipients()?;
        if !configured.is_empty() {
            return Ok(configured);
        }

        if !identities.is_empty() {
            return Ok(guisu_crypto::identities_to_recipients(identities));
        }

        Err(guisu_core::Error::NoRecipients)
    }

    /// Identity file paths in effect.
    ///
    /// Uses the configured `[age] identity` / `[age] identities` paths when
    /// present. Otherwise returns the default identity in the config directory.
    #[must_use]
    pub fn age_identity_paths(&self) -> Vec<PathBuf> {
        self.age_identity_path_entries()
            .into_iter()
            .map(|(path, _required)| path)
            .collect()
    }

    /// Identity file paths in effect, paired with whether the user asked for them.
    ///
    /// A path that comes from the default location (`~/.config/guisu/key.txt`)
    /// is *optional*: most users never touch age, and the file legitimately
    /// may not exist. A path the user wrote in `[age]` is *required*: they
    /// named that file, so its absence is a configuration mistake rather
    /// than a signal that this user does not use age.
    fn age_identity_path_entries(&self) -> Vec<(PathBuf, bool)> {
        let mut entries: Vec<(PathBuf, bool)> = Vec::new();

        if let Some(ref identity) = self.age.identity {
            entries.push((identity.clone(), true));
        }

        if let Some(ref identities) = self.age.identities {
            entries.extend(identities.iter().map(|path| (path.clone(), true)));
        }

        if entries.is_empty()
            && let Some(default_path) = crate::dirs::default_age_identity()
        {
            entries.push((default_path, false));
        }

        entries
    }

    /// Load all age identities from configuration
    ///
    /// Loads identities from all configured identity files, supporting both
    /// single `identity` and multiple `identities` configurations.
    /// Each identity file may contain multiple keys. When none are configured,
    /// the default identity in the config directory is used.
    ///
    /// # Returns
    ///
    /// - `Ok(Vec<Identity>)` - All loaded identities from all effective identity
    ///   files. An empty vector means "no identity is available", which is the
    ///   normal state for a user who never uses age.
    /// - `Err(_)` - If no identity path can be determined, or a *required*
    ///   identity file is missing or unreadable
    ///
    /// # Examples
    ///
    /// Single identity file:
    /// ```toml
    /// [age]
    /// identity = "~/.config/guisu/key.txt"
    /// ```
    ///
    /// Multiple identity files:
    /// ```toml
    /// [age]
    /// identities = [
    ///     "~/.config/guisu/key1.txt",
    ///     "~/.config/guisu/key2.txt",
    /// ]
    /// ```
    ///
    /// # Errors
    ///
    /// Returns error if no identity path can be determined, or if an identity
    /// file the user explicitly configured is missing or cannot be loaded.
    ///
    /// The default identity location (`~/.config/guisu/key.txt`) is optional:
    /// when it does not exist the result is an empty vector rather than an
    /// error, because most users never use age.
    pub fn age_identities(&self) -> Result<Vec<guisu_crypto::Identity>> {
        let identity_paths = self.age_identity_path_entries();

        if identity_paths.is_empty() {
            return Err(guisu_core::Error::invalid_config(
                "could not determine an age identity path. \
                          Add to your .guisu.toml: \
                          [age] identity = \"~/.config/guisu/key.txt\". \
                          Generate age key with: guisu age generate"
                    .to_owned(),
            ));
        }

        Self::load_identities_from(&identity_paths)
    }

    /// Load identities from `(path, required)` pairs.
    ///
    /// A `required` path is one the user named in `[age]`: if it is missing
    /// that is a configuration error. An optional path is the default
    /// location, which most users never create; a missing optional path is
    /// skipped rather than reported.
    fn load_identities_from(entries: &[(PathBuf, bool)]) -> Result<Vec<guisu_crypto::Identity>> {
        use guisu_crypto::load_identities;

        let mut all_identities = Vec::new();

        for (identity_path, required) in entries {
            if !identity_path.exists() {
                if *required {
                    return Err(guisu_core::Error::IdentityNotFound {
                        path: identity_path.display().to_string(),
                    });
                }
                // Optional default location and the file is not there:
                // this user simply does not use age.
                continue;
            }

            let identities = load_identities(identity_path).map_err(|e| {
                e.context(format!(
                    "failed to load identity from {}",
                    identity_path.display()
                ))
            })?;

            if identities.is_empty() {
                return Err(guisu_core::Error::InvalidIdentity {
                    reason: "no identities found in file".to_owned(),
                    path: identity_path.display().to_string(),
                });
            }

            all_identities.extend(identities);
        }

        Ok(all_identities)
    }

    /// Get the actual dotfiles directory
    ///
    /// Returns `source_dir/root_entry` (defaults to `source_dir/home`).
    /// This separates dotfiles from repository metadata (`.git`, `.guisu`).
    #[must_use]
    pub fn dotfiles_dir(&self, source_dir: &Path) -> PathBuf {
        source_dir.join(&self.general.root_entry)
    }

    /// Get the source directory from general config
    #[must_use]
    pub fn source_dir(&self) -> Option<&PathBuf> {
        self.general.src_dir.as_ref()
    }

    /// Get the destination directory from general config
    #[must_use]
    pub fn dest_dir(&self) -> Option<&PathBuf> {
        self.general.dst_dir.as_ref()
    }

    /// Get the editor command with arguments
    ///
    /// Returns None if no editor is configured.
    /// Returns a Vec with the editor command as first element and args following.
    #[must_use]
    pub fn editor_command(&self) -> Option<Vec<String>> {
        self.general.editor.as_ref().map(|editor| {
            let mut cmd = vec![editor.clone()];
            cmd.extend(self.general.editor_args.clone());
            cmd
        })
    }

    /// Get platform-specific ignore patterns for the current platform
    ///
    /// Returns the patterns from the ignore section that apply to the current platform.
    /// This combines global patterns with platform-specific patterns.
    #[must_use]
    pub fn platform_ignore_patterns(&self) -> (Vec<String>, Vec<String>) {
        let platform = CURRENT_PLATFORM.os.as_str();
        let platform_patterns = match platform {
            "darwin" => &self.ignore.darwin,
            "linux" => &self.ignore.linux,
            "windows" => &self.ignore.windows,
            _ => &vec![],
        };

        (self.ignore.global.clone(), platform_patterns.clone())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #![expect(
        clippy::indexing_slicing,
        reason = "tests use known fixture indexes; production code is checked"
    )]
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    // Helper function to create a test directory with a config file
    fn create_test_config(toml_content: &str) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".guisu.toml");
        fs::write(&config_path, toml_content).unwrap();
        (temp_dir, config_path)
    }

    #[test]
    fn test_icon_mode_always() {
        let mode = IconMode::Always;
        assert!(mode.should_show_icons(true));
        assert!(mode.should_show_icons(false));
    }

    #[test]
    fn test_icon_mode_never() {
        let mode = IconMode::Never;
        assert!(!mode.should_show_icons(true));
        assert!(!mode.should_show_icons(false));
    }

    #[test]
    fn test_icon_mode_auto() {
        let mode = IconMode::Auto;
        assert!(mode.should_show_icons(true));
        assert!(!mode.should_show_icons(false));
    }

    #[test]
    fn test_icon_mode_default() {
        let mode = IconMode::default();
        assert_eq!(mode, IconMode::Auto);
    }

    #[test]
    fn test_auto_bool_default() {
        let ab = AutoBool::default();
        matches!(ab, AutoBool::Auto);
    }

    #[test]
    fn test_general_config_defaults() {
        let config = GeneralConfig::default();
        assert_eq!(config.root_entry, PathBuf::from("home"));
        assert!(config.color);
        assert!(config.progress);
        assert!(config.src_dir.is_none());
        assert!(config.dst_dir.is_none());
        assert!(config.editor.is_none());
        assert_eq!(config.editor_args, [] as [std::string::String; 0]);
    }

    #[test]
    fn test_bitwarden_config_default() {
        let config = BitwardenConfig::default();
        assert_eq!(config.provider, "bw");
    }

    #[test]
    fn test_ui_config_defaults() {
        let config = UiConfig::default();
        assert_eq!(config.icons, IconMode::Auto);
        assert_eq!(config.diff_format, "unified");
        assert_eq!(config.context_lines, 3);
    }

    #[test]
    fn test_age_config_default() {
        let config = AgeConfig::default();
        assert!(config.identity.is_none());
        assert!(config.identities.is_none());
        assert!(config.recipient.is_none());
        assert_eq!(config.recipients, [] as [std::string::String; 0]);
        assert!(!config.derive);
    }

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert!(config.general.color);
        assert!(config.variables.is_empty());
        assert!(config.base_dir.is_none());
    }

    #[test]
    fn test_load_empty_config() {
        let (_temp_dir, config_path) = create_test_config("");
        let config = Config::load(&config_path).unwrap();

        // Should use defaults
        assert_eq!(config.general.root_entry, PathBuf::from("home"));
        assert!(config.general.color);
        assert!(config.general.progress);
    }

    #[test]
    fn test_load_config_with_general_section() {
        let toml = r#"
[general]
rootEntry = "dotfiles"
color = false
progress = false
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.general.root_entry, PathBuf::from("dotfiles"));
        assert!(!config.general.color);
        assert!(!config.general.progress);
    }

    #[test]
    fn test_load_config_with_age_section() {
        let toml = r#"
[age]
identity = "~/.config/guisu/key.txt"
recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        // Path should be expanded
        assert!(config.age.identity.is_some());
        assert_eq!(
            config.age.recipient.as_deref(),
            Some("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
        );
    }

    #[test]
    fn test_load_config_with_multiple_recipients() {
        let toml = r#"
[age]
identity = "~/.config/guisu/key.txt"
recipients = [
    "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
    "age1p3kwk3994wdjked7gn888c6vdljmwjj5admq3cjyp87emtdswc4q294pha",
]
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.age.recipients.len(), 2);
    }

    #[test]
    fn test_load_config_with_symmetric_alias() {
        let toml = r#"
[age]
identity = "~/.config/guisu/key.txt"
symmetric = true
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        // symmetric is an alias for derive
        assert!(config.age.derive);
    }

    #[test]
    fn test_load_config_with_ui_section() {
        let toml = r#"
[ui]
icons = "always"
diffFormat = "split"
contextLines = 5
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.ui.icons, IconMode::Always);
        assert_eq!(config.ui.diff_format, "split");
        assert_eq!(config.ui.context_lines, 5);
    }

    #[test]
    fn test_load_config_with_bitwarden_section() {
        let toml = r#"
[bitwarden]
provider = "rbw"
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.bitwarden.provider, "rbw");
    }

    #[test]
    fn test_load_config_with_ignore_section() {
        let toml = r#"
[ignore]
global = ["*.tmp", "*.log"]
darwin = [".DS_Store"]
linux = ["*.swp"]
windows = ["Thumbs.db"]
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.ignore.global, vec!["*.tmp", "*.log"]);
        assert_eq!(config.ignore.darwin, vec![".DS_Store"]);
        assert_eq!(config.ignore.linux, vec!["*.swp"]);
        assert_eq!(config.ignore.windows, vec!["Thumbs.db"]);
    }

    #[test]
    fn test_load_config_with_variables() {
        let toml = r#"
[variables]
email = "user@example.com"
name = "Test User"
"#;
        let (_temp_dir, config_path) = create_test_config(toml);
        let config = Config::load(&config_path).unwrap();

        assert_eq!(config.variables.len(), 2);
        assert_eq!(
            config.variables.get("email").and_then(|v| v.as_str()),
            Some("user@example.com")
        );
        assert_eq!(
            config.variables.get("name").and_then(|v| v.as_str()),
            Some("Test User")
        );
    }

    #[test]
    fn test_resolve_tilde_path() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        let path = PathBuf::from("~/test/file.txt");
        let resolved = Config::resolve_path(&path, base);

        // Should expand to home directory
        if let Some(home) = ::dirs::home_dir() {
            assert_eq!(resolved, home.join("test/file.txt"));
        }
    }

    #[test]
    fn test_resolve_tilde_only() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        let path = PathBuf::from("~");
        let resolved = Config::resolve_path(&path, base);

        // Should expand to home directory
        if let Some(home) = ::dirs::home_dir() {
            assert_eq!(resolved, home);
        }
    }

    #[test]
    fn test_resolve_relative_path() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        let path = PathBuf::from("./relative/path");
        let resolved = Config::resolve_path(&path, base);

        assert_eq!(resolved, base.join("relative/path"));
    }

    #[test]
    fn test_resolve_absolute_path() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        #[cfg(unix)]
        let path = PathBuf::from("/absolute/path");
        #[cfg(windows)]
        let path = PathBuf::from("C:\\absolute\\path");
        let resolved = Config::resolve_path(&path, base);

        // Absolute paths should remain unchanged
        assert_eq!(resolved, path);
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("test.toml");

        let mut config = Config::default();
        config.general.color = false;
        config.general.root_entry = PathBuf::from("dotfiles");
        config
            .variables
            .insert("test".to_owned(), serde_json::json!("value"));

        // Save
        config.save(&config_path).unwrap();

        // Load
        let loaded = Config::load(&config_path).unwrap();

        assert!(!loaded.general.color);
        assert_eq!(loaded.general.root_entry, PathBuf::from("dotfiles"));
        assert_eq!(
            loaded.variables.get("test").and_then(|v| v.as_str()),
            Some("value")
        );
    }

    #[test]
    fn test_dotfiles_dir_default() {
        let config = Config::default();
        let source_dir = PathBuf::from("/home/user/dotfiles");

        let dotfiles = config.dotfiles_dir(&source_dir);
        assert_eq!(dotfiles, PathBuf::from("/home/user/dotfiles/home"));
    }

    #[test]
    fn test_dotfiles_dir_custom() {
        let mut config = Config::default();
        config.general.root_entry = PathBuf::from("files");
        let source_dir = PathBuf::from("/home/user/dotfiles");

        let dotfiles = config.dotfiles_dir(&source_dir);
        assert_eq!(dotfiles, PathBuf::from("/home/user/dotfiles/files"));
    }

    #[test]
    fn test_editor_command_none() {
        let config = Config::default();
        assert!(config.editor_command().is_none());
    }

    #[test]
    fn test_editor_command_no_args() {
        let mut config = Config::default();
        config.general.editor = Some("vim".to_owned());

        let cmd = config.editor_command().unwrap();
        assert_eq!(cmd, vec!["vim"]);
    }

    #[test]
    fn test_editor_command_with_args() {
        let mut config = Config::default();
        config.general.editor = Some("code".to_owned());
        config.general.editor_args = vec!["--wait".to_owned(), "--new-window".to_owned()];

        let cmd = config.editor_command().unwrap();
        assert_eq!(cmd, vec!["code", "--wait", "--new-window"]);
    }

    #[test]
    fn test_platform_ignore_patterns() {
        let mut config = Config::default();
        config.ignore.global = vec!["*.tmp".to_owned()];
        config.ignore.darwin = vec![".DS_Store".to_owned()];
        config.ignore.linux = vec!["*.swp".to_owned()];
        config.ignore.windows = vec!["Thumbs.db".to_owned()];

        let (global, platform) = config.platform_ignore_patterns();

        assert_eq!(global, vec!["*.tmp"]);

        // Platform-specific depends on current platform
        let current_platform = CURRENT_PLATFORM.os.as_str();
        match current_platform {
            "darwin" => assert_eq!(platform, vec![".DS_Store"]),
            "linux" => assert_eq!(platform, vec!["*.swp"]),
            "windows" => assert_eq!(platform, vec!["Thumbs.db"]),
            _ => assert_eq!(platform, [] as [std::string::String; 0]),
        }
    }

    #[test]
    fn test_icon_mode_serialization() {
        assert_eq!(
            serde_json::to_value(IconMode::Auto).unwrap(),
            serde_json::json!("auto")
        );
        assert_eq!(
            serde_json::to_value(IconMode::Always).unwrap(),
            serde_json::json!("always")
        );
        assert_eq!(
            serde_json::to_value(IconMode::Never).unwrap(),
            serde_json::json!("never")
        );
    }

    #[test]
    fn test_icon_mode_deserialization() {
        assert_eq!(
            serde_json::from_value::<IconMode>(serde_json::json!("auto")).unwrap(),
            IconMode::Auto
        );
        assert_eq!(
            serde_json::from_value::<IconMode>(serde_json::json!("always")).unwrap(),
            IconMode::Always
        );
        assert_eq!(
            serde_json::from_value::<IconMode>(serde_json::json!("never")).unwrap(),
            IconMode::Never
        );
        // Test automatic alias
        assert_eq!(
            serde_json::from_value::<IconMode>(serde_json::json!("automatic")).unwrap(),
            IconMode::Auto
        );
    }

    #[test]
    fn test_auto_bool_serialization() {
        assert_eq!(
            serde_json::to_value(&AutoBool::Auto).unwrap(),
            serde_json::json!("auto")
        );
        assert_eq!(
            serde_json::to_value(&AutoBool::True).unwrap(),
            serde_json::json!("true")
        );
        assert_eq!(
            serde_json::to_value(&AutoBool::False).unwrap(),
            serde_json::json!("false")
        );
    }

    #[test]
    fn test_from_toml_str() {
        let temp_dir = TempDir::new().unwrap();
        let toml = r#"
[general]
color = false

[age]
identity = "./key.txt"
"#;

        let config = Config::from_toml_str(toml, temp_dir.path()).unwrap();
        assert!(!config.general.color);

        // Relative path should be resolved
        assert_eq!(
            config.age.identity.as_ref().unwrap(),
            &temp_dir.path().join("key.txt")
        );
    }

    #[test]
    fn test_load_from_source_missing_file() {
        let temp_dir = TempDir::new().unwrap();
        let result = Config::load_from_source(temp_dir.path());

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("configuration file not found"));
    }

    #[test]
    fn test_load_from_source_with_template_exists() {
        let temp_dir = TempDir::new().unwrap();
        let template_path = temp_dir.path().join(".guisu.toml.j2");
        fs::write(&template_path, "# template config").unwrap();

        let result = Config::load_from_source(temp_dir.path());

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("found .guisu.toml.j2 template"));
    }

    #[test]
    fn test_load_from_source_success() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".guisu.toml");
        fs::write(&config_path, "[general]\ncolor = false").unwrap();

        let config = Config::load_from_source(temp_dir.path()).unwrap();
        assert!(!config.general.color);
    }

    #[test]
    fn test_load_with_variables_honours_explicit_path() {
        let source_dir = TempDir::new().unwrap();
        fs::write(
            source_dir.path().join(".guisu.toml"),
            "[general]\ncolor = true\n",
        )
        .unwrap();

        let other_dir = TempDir::new().unwrap();
        let explicit_path = other_dir.path().join("custom.toml");
        fs::write(
            &explicit_path,
            "[general]\ncolor = false\n[variables]\nfrom_custom = \"yes\"\n",
        )
        .unwrap();

        let config = Config::load_with_variables(Some(&explicit_path), source_dir.path()).unwrap();

        // Values come from the explicit file, not the source-dir default.
        assert!(!config.general.color);
        assert_eq!(
            config.variables.get("from_custom"),
            Some(&serde_json::json!("yes"))
        );
    }

    #[test]
    fn test_load_with_variables_missing_explicit_path_names_it() {
        let source_dir = TempDir::new().unwrap();
        let missing_path = source_dir.path().join("does-not-exist.toml");

        let err = Config::load_with_variables(Some(&missing_path), source_dir.path())
            .unwrap_err()
            .to_string();

        assert!(err.contains("not found"));
        assert!(err.contains("does-not-exist.toml"));
    }

    #[test]
    fn test_source_dir_and_dest_dir_accessors() {
        let mut config = Config::default();
        assert!(config.source_dir().is_none());
        assert!(config.dest_dir().is_none());

        config.general.src_dir = Some(PathBuf::from("/src"));
        config.general.dst_dir = Some(PathBuf::from("/dst"));

        assert_eq!(config.source_dir(), Some(&PathBuf::from("/src")));
        assert_eq!(config.dest_dir(), Some(&PathBuf::from("/dst")));
    }

    #[test]
    fn test_config_fields_access() {
        let mut config = Config::default();
        config.general.src_dir = Some(PathBuf::from("/src"));
        config.general.dst_dir = Some(PathBuf::from("/dst"));
        config
            .variables
            .insert("key".to_owned(), serde_json::json!("value"));

        assert_eq!(config.general.src_dir, Some(PathBuf::from("/src")));
        assert_eq!(config.general.dst_dir, Some(PathBuf::from("/dst")));
        assert_eq!(config.variables.len(), 1);
    }

    #[test]
    fn test_load_invalid_toml() {
        let (_temp_dir, config_path) = create_test_config("invalid toml {{");
        let result = Config::load(&config_path);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("failed to parse"));
    }

    #[test]
    fn test_save_creates_parent_directory() {
        let temp_dir = TempDir::new().unwrap();
        let nested_path = temp_dir.path().join("nested/dir/config.toml");

        let config = Config::default();
        config.save(&nested_path).unwrap();

        assert!(nested_path.exists());
    }

    #[test]
    fn test_age_recipients_none() {
        let config = Config::default();
        let result = config.age_recipients().unwrap();

        assert!(result.is_empty());
    }

    #[test]
    fn test_age_identity_paths_uses_configured_identity() {
        let mut config = Config::default();
        config.age.identity = Some(PathBuf::from("/configured/key.txt"));

        assert_eq!(
            config.age_identity_paths(),
            vec![PathBuf::from("/configured/key.txt")]
        );
    }

    #[test]
    fn test_age_identity_paths_uses_configured_identities() {
        let mut config = Config::default();
        config.age.identities = Some(vec![
            PathBuf::from("/configured/key1.txt"),
            PathBuf::from("/configured/key2.txt"),
        ]);

        assert_eq!(
            config.age_identity_paths(),
            vec![
                PathBuf::from("/configured/key1.txt"),
                PathBuf::from("/configured/key2.txt"),
            ]
        );
    }

    #[test]
    fn test_age_identities_file_not_found() {
        let mut config = Config::default();
        config.age.identity = Some(PathBuf::from("/nonexistent/key.txt"));

        let result = config.age_identities();

        assert!(result.is_err());
        if let Err(e) = result {
            let err_msg = e.to_string();
            assert!(
                err_msg.contains("Identity file not found")
                    || err_msg.contains("/nonexistent/key.txt")
            );
        }
    }

    #[test]
    fn test_ignore_config_default() {
        let config = IgnoreConfig::default();
        assert_eq!(config.global, [] as [std::string::String; 0]);
        assert_eq!(config.darwin, [] as [std::string::String; 0]);
        assert_eq!(config.linux, [] as [std::string::String; 0]);
        assert_eq!(config.windows, [] as [std::string::String; 0]);
    }

    #[test]
    fn test_complex_config_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("complex.toml");

        let mut config = Config::default();
        config.general.color = false;
        config.general.progress = true;
        config.general.root_entry = PathBuf::from("files");
        config.general.editor = Some("nvim".to_owned());
        config.general.editor_args = vec!["-u".to_owned(), "NONE".to_owned()];

        config.ui.icons = IconMode::Always;
        config.ui.diff_format = "split".to_owned();
        config.ui.context_lines = 5;

        config.ignore.global = vec!["*.log".to_owned()];
        config.ignore.darwin = vec![".DS_Store".to_owned()];

        config
            .variables
            .insert("name".to_owned(), serde_json::json!("test"));
        config
            .variables
            .insert("email".to_owned(), serde_json::json!("test@example.com"));

        config.bitwarden.provider = "rbw".to_owned();

        // Save and reload
        config.save(&config_path).unwrap();
        let loaded = Config::load(&config_path).unwrap();

        assert_eq!(loaded.general.color, config.general.color);
        assert_eq!(loaded.general.progress, config.general.progress);
        assert_eq!(loaded.general.root_entry, config.general.root_entry);
        assert_eq!(loaded.general.editor, config.general.editor);
        assert_eq!(loaded.general.editor_args, config.general.editor_args);
        assert_eq!(loaded.ui.icons, config.ui.icons);
        assert_eq!(loaded.ui.diff_format, config.ui.diff_format);
        assert_eq!(loaded.ui.context_lines, config.ui.context_lines);
        assert_eq!(loaded.ignore.global, config.ignore.global);
        assert_eq!(loaded.ignore.darwin, config.ignore.darwin);
        assert_eq!(loaded.bitwarden.provider, config.bitwarden.provider);
        assert_eq!(loaded.variables.len(), 2);
    }

    // ----- age identity loading ------------------------------------------

    #[test]
    fn test_age_identities_missing_explicit_identity_is_an_error() {
        // The user named this file, so its absence is a mistake worth
        // reporting rather than a silent "this user does not use age".
        let mut config = Config::default();
        config.age.identity = Some(PathBuf::from("/nonexistent/guisu-test-key.txt"));

        // `Identity` has no `Debug` impl (it holds a private key), so match
        // on the error instead of formatting the `Result`.
        match config.age_identities() {
            Err(guisu_core::Error::IdentityNotFound { .. }) => {}
            Err(other) => panic!("Expected IdentityNotFound, got {other}"),
            Ok(_) => panic!("Expected IdentityNotFound, got Ok"),
        }
    }

    #[test]
    fn test_age_identities_missing_optional_identity_is_empty() {
        // The default location is optional: most users never create it.
        let identities = Config::load_identities_from(&[(
            PathBuf::from("/nonexistent/guisu-test-key.txt"),
            false,
        )])
        .expect("optional missing identity should not be an error");

        assert!(identities.is_empty(), "expected no identities");
    }

    #[test]
    fn test_age_identity_path_entries_marks_configured_paths_required() {
        let mut config = Config::default();
        config.age.identities = Some(vec![
            PathBuf::from("/tmp/a.txt"),
            PathBuf::from("/tmp/b.txt"),
        ]);

        let entries = config.age_identity_path_entries();

        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|(_, required)| *required));
    }

    #[test]
    fn test_age_identity_path_entries_default_is_optional() {
        let config = Config::default();

        let entries = config.age_identity_path_entries();

        // The default location is used only when nothing is configured, and
        // it is never "required".
        assert!(entries.iter().all(|(_, required)| !*required));
    }

    #[test]
    fn test_age_identities_loads_a_real_identity_file() {
        let temp_dir = TempDir::new().unwrap();
        let identity_path = temp_dir.path().join("key.txt");
        let identity = guisu_crypto::Identity::generate();
        guisu_crypto::identity::IdentityFile::save(&identity_path, std::slice::from_ref(&identity))
            .unwrap();

        let mut config = Config::default();
        config.age.identity = Some(identity_path);

        let identities = config.age_identities().expect("identity should load");

        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].to_string(), identity.to_string());
    }

    // ----- encryption recipient resolution ---------------------------------

    #[test]
    fn test_age_encryption_recipients_prefers_configured_recipients() {
        let configured_identity = guisu_crypto::Identity::generate();
        let configured_recipient = configured_identity.to_public();
        let other_identity = guisu_crypto::Identity::generate();

        let mut config = Config::default();
        config.age.recipient = Some(configured_recipient.to_string());

        let recipients = config
            .age_encryption_recipients(std::slice::from_ref(&other_identity))
            .expect("configured recipient should be used");

        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].to_string(), configured_recipient.to_string());
        assert_ne!(
            recipients[0].to_string(),
            other_identity.to_public().to_string()
        );
    }

    #[test]
    fn test_age_encryption_recipients_falls_back_to_all_identities() {
        let id1 = guisu_crypto::Identity::generate();
        let id2 = guisu_crypto::Identity::generate();
        let identities = vec![id1.clone(), id2.clone()];
        let config = Config::default();

        let recipients = config
            .age_encryption_recipients(&identities)
            .expect("identities should supply recipients");

        assert_eq!(recipients.len(), 2);
        assert_eq!(recipients[0].to_string(), id1.to_public().to_string());
        assert_eq!(recipients[1].to_string(), id2.to_public().to_string());
    }

    #[test]
    fn test_age_encryption_recipients_errors_when_nothing_configured() {
        let config = Config::default();

        let err = config
            .age_encryption_recipients(&[])
            .expect_err("missing recipients and identities should error");

        assert!(matches!(err, guisu_core::Error::NoRecipients));
    }
}
