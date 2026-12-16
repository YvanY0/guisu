//! Info command implementation
//!
//! Display current guisu status information.

use anyhow::{Context, Result};
use clap::Args;
use owo_colors::OwoColorize;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use tracing::debug;

use crate::command::Command;
use crate::common::RuntimeContext;
use guisu_config::Config;
use guisu_crypto::Recipient;

use serde::Serialize;

const NOT_FOUND: &str = "not found";
const NOT_CONFIGURED: &str = "not configured";
const SOME_FILES_NOT_FOUND: &str = "some files not found";
const UNCOMMITTED_CHANGES: &str = "uncommitted changes";
const BUILTIN: &str = "builtin";

/// Information about guisu status
#[derive(Debug, Serialize)]
struct InfoData {
    guisu: GuisuInfo,
    build: Option<BuildInfo>,
    system: SystemInfo,
    git: GitInfo,
    age: AgeInfo,
    bitwarden: BitwardenInfo,
}

#[derive(Debug, Serialize)]
struct GuisuInfo {
    version: String,
    config: String,
    config_exists: bool,
    editor: Option<String>,
}

#[derive(Debug, Serialize)]
struct BuildInfo {
    rustc: String,
    timestamp: Option<String>,
    git_sha: Option<String>,
}

#[derive(Debug, Serialize)]
struct SystemInfo {
    os: String,
    architecture: String,
    kernel: Option<String>,
}

#[derive(Debug, Serialize)]
struct GitInfo {
    version: Option<&'static str>,
    repository: Option<String>,
    branch: Option<String>,
    sha: Option<String>,
    dirty: bool,
}

#[derive(Debug, Serialize)]
struct AgeInfo {
    identities: Vec<String>,
    all_files_exist: bool,
    derive: String,
    public_keys: Vec<String>,
    recipient_count: Option<usize>,
    version: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct BitwardenInfo {
    provider: Option<String>,
    version: Option<String>,
}

/// Info command
#[derive(Args)]
pub struct InfoCommand {
    /// Show all details (build info, versions, public keys, configuration, etc.)
    #[arg(long)]
    pub all: bool,

    /// Output in JSON format (default: table format)
    #[arg(long)]
    pub json: bool,
}

impl Command for InfoCommand {
    type Output = ();
    fn execute(&self, context: &mut RuntimeContext) -> anyhow::Result<()> {
        run_impl(
            context.source_dir(),
            context.config_file(),
            &context.config,
            self.all,
            self.json,
        )
    }
}

/// Run the info command implementation
fn run_impl(
    source_dir: &Path,
    config_file: Option<&Path>,
    config: &Config,
    all: bool,
    json: bool,
) -> Result<()> {
    // Validate configuration
    validate_configuration(source_dir, config_file)?;

    let info = gather_info(source_dir, config_file, config, all);

    if json {
        display_json(&info, config, all)?;
    } else {
        display_table(&info);
    }

    Ok(())
}

/// Gather all system information
fn gather_info(
    source_dir: &Path,
    config_file: Option<&Path>,
    config: &Config,
    all: bool,
) -> InfoData {
    debug!("Gathering system information");

    let guisu_version = env!("CARGO_PKG_VERSION").to_owned();
    let config_file_path = find_config_file(source_dir, config_file);

    let build_info = if all {
        Some(BuildInfo {
            rustc: option_env!("VERGEN_RUSTC_SEMVER")
                .unwrap_or(env!("CARGO_PKG_RUST_VERSION"))
                .to_owned(),
            timestamp: option_env!("VERGEN_BUILD_TIMESTAMP").and_then(|s| {
                s.parse::<jiff::Timestamp>().ok().map(|ts| {
                    let utc = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC);
                    utc.strftime("%Y-%m-%d %H:%M:%S UTC").to_string()
                })
            }),
            git_sha: option_env!("VERGEN_GIT_SHA").map(str::to_owned),
        })
    } else {
        None
    };

    let os = get_os_name();
    let architecture = std::env::consts::ARCH.to_owned();
    let kernel = all.then(get_kernel_version);

    let git = get_git_info(source_dir, all);
    let age = get_age_info(config, all);
    let bitwarden = get_bitwarden_info(config, all);

    let (config_display, config_exists) = match config_file_path {
        Some(ref path) => {
            let display = if all {
                path.display().to_string()
            } else {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_else(|| path.to_str().unwrap_or(NOT_FOUND))
                    .to_owned()
            };
            (display, true)
        }
        None => (NOT_FOUND.to_owned(), false),
    };

    InfoData {
        guisu: GuisuInfo {
            version: guisu_version,
            config: config_display,
            config_exists,
            editor: all.then(|| config.general.editor.clone()).flatten(),
        },
        build: build_info,
        system: SystemInfo {
            os,
            architecture,
            kernel,
        },
        git,
        age,
        bitwarden,
    }
}

/// Find the effective config file path
///
/// An explicit `--config` / `GUISU_CONFIG` file wins over the source-dir
/// default.
fn find_config_file(source_dir: &Path, config_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = config_file {
        return Some(path.to_path_buf());
    }

    let config_path = source_dir.join(".guisu.toml");
    let template_path = source_dir.join(".guisu.toml.j2");

    if config_path.exists() {
        Some(config_path)
    } else if template_path.exists() {
        Some(template_path)
    } else {
        None
    }
}

/// Get git repository information
fn get_git_info(source_dir: &Path, all: bool) -> GitInfo {
    if !source_dir.join(".git").exists() {
        return GitInfo {
            version: None,
            repository: None,
            branch: None,
            sha: None,
            dirty: false,
        };
    }

    match git2::Repository::open(source_dir) {
        Ok(repo) => {
            let repository = repo
                .find_remote("origin")
                .ok()
                .and_then(|remote| remote.url().ok().map(str::to_owned));

            let branch = repo
                .head()
                .ok()
                .and_then(|head| head.shorthand().ok().map(str::to_owned))
                .or_else(|| {
                    let git_head = source_dir.join(".git").join("HEAD");
                    std::fs::read_to_string(git_head).ok().and_then(|content| {
                        content
                            .strip_prefix("ref: refs/heads/")
                            .map(|s| s.trim().to_owned())
                    })
                });

            let sha = if all {
                repo.head().ok().and_then(|head| {
                    head.peel_to_commit()
                        .ok()
                        .map(|commit| commit.id().to_string()[..8].to_string())
                })
            } else {
                None
            };

            let dirty = if all {
                let mut opts = git2::StatusOptions::new();
                opts.include_untracked(true);
                opts.include_ignored(false);
                repo.statuses(Some(&mut opts))
                    .is_ok_and(|statuses| !statuses.is_empty())
            } else {
                false
            };

            GitInfo {
                version: None,
                repository,
                branch,
                sha,
                dirty,
            }
        }
        Err(_) => GitInfo {
            version: None,
            repository: Some("local repository".to_owned()),
            branch: None,
            sha: None,
            dirty: false,
        },
    }
}

/// Get bitwarden provider and command version
fn get_bitwarden_info(config: &Config, all: bool) -> BitwardenInfo {
    let provider = &config.bitwarden.provider;
    let version = ProcessCommand::new(provider)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            let version_str = String::from_utf8_lossy(&output.stdout);
            let trimmed = version_str.trim();
            let cleaned = trimmed
                .strip_prefix("rbw ")
                .or_else(|| trimmed.strip_prefix("bw "))
                .unwrap_or(trimmed);
            all.then(|| cleaned.to_owned())
        });

    BitwardenInfo {
        provider: version.as_ref().map(|_| provider.clone()),
        version,
    }
}

/// Get kernel version
fn get_kernel_version() -> String {
    #[cfg(unix)]
    {
        let info = rustix::system::uname();
        let release = info.release().to_string_lossy().to_string();
        if release.is_empty() {
            "unknown".to_owned()
        } else {
            release
        }
    }

    #[cfg(not(unix))]
    {
        "unknown".to_string()
    }
}

/// Get OS name with version if possible using `os_info` crate
fn get_os_name() -> String {
    let info = os_info::get();

    // Format: "OS Type Version"
    let version = info.version();
    if version == &os_info::Version::Unknown {
        info.os_type().to_string()
    } else {
        format!("{} {}", info.os_type(), version)
    }
}

/// Get age encryption information
fn get_age_info(config: &Config, all: bool) -> AgeInfo {
    let identity_paths = config.age_identity_paths();

    if identity_paths.is_empty() {
        return AgeInfo {
            identities: vec![],
            all_files_exist: false,
            derive: config.age.derive.to_string(),
            public_keys: vec![],
            recipient_count: None,
            version: None,
        };
    }

    let identity_files: Vec<String> = identity_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    let all_files_exist = identity_paths.iter().all(|p| p.exists());

    let public_keys = if all {
        extract_public_keys(config)
    } else {
        Vec::new()
    };

    let recipient_count =
        (all && !config.age.recipients.is_empty()).then_some(config.age.recipients.len());

    AgeInfo {
        identities: identity_files,
        all_files_exist,
        derive: config.age.derive.to_string(),
        public_keys,
        recipient_count,
        version: all.then_some(BUILTIN),
    }
}

/// Extract all public keys from configured identities
fn extract_public_keys(config: &Config) -> Vec<String> {
    match config.age_identities() {
        Ok(identities) => identities
            .iter()
            .map(|id| id.to_public().to_string())
            .collect(),
        Err(e) => {
            debug!("Failed to load identities: {}", e);
            vec![]
        }
    }
}

/// Minimum label column width, in characters.
const MIN_LABEL_WIDTH: usize = 14;

struct InfoSection {
    header: &'static str,
    rows: Vec<InfoRow>,
}

struct InfoRow {
    label: String,
    value: String,
    ok: bool,
    note: Option<&'static str>,
}

impl InfoRow {
    fn new(
        label: impl Into<String>,
        value: impl Into<String>,
        ok: bool,
        note: Option<&'static str>,
    ) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            ok,
            note,
        }
    }
}

/// Print a section header
fn print_section_header(name: &str) {
    println!("{}", name.bright_white().bold());
}

/// Display information in table format
fn display_table(info: &InfoData) {
    let sections = [
        guisu_section(&info.guisu),
        build_section(info.build.as_ref()),
        system_section(&info.system),
        git_section(&info.git),
        age_section(&info.age),
        bitwarden_section(&info.bitwarden),
    ];

    let label_width = table_label_width(&sections);

    for section in sections.iter().filter(|section| !section.rows.is_empty()) {
        print_section_header(section.header);
        for row in &section.rows {
            print_row(row, label_width);
        }
        println!();
    }
}

fn table_label_width(sections: &[InfoSection]) -> usize {
    sections
        .iter()
        .flat_map(|section| section.rows.iter())
        .map(|row| row.label.chars().count())
        .max()
        .unwrap_or(0)
        .max(MIN_LABEL_WIDTH)
}

fn guisu_section(guisu: &GuisuInfo) -> InfoSection {
    let note = if guisu.config_exists {
        None
    } else {
        Some(NOT_FOUND)
    };
    let mut rows = vec![
        InfoRow::new("Version", guisu.version.clone(), true, None),
        InfoRow::new("Config", guisu.config.clone(), guisu.config_exists, note),
    ];
    if let Some(editor) = guisu.editor.as_ref() {
        rows.push(InfoRow::new("Editor", editor.clone(), true, None));
    }
    InfoSection {
        header: "Guisu",
        rows,
    }
}

fn build_section(build: Option<&BuildInfo>) -> InfoSection {
    let mut rows = Vec::new();
    if let Some(build) = build {
        rows.push(InfoRow::new("Rustc", build.rustc.clone(), true, None));
        if let Some(time) = build.timestamp.as_ref() {
            rows.push(InfoRow::new("Timestamp", time.clone(), true, None));
        }
        if let Some(sha) = build.git_sha.as_ref() {
            rows.push(InfoRow::new("Git SHA", sha.clone(), true, None));
        }
    }
    InfoSection {
        header: "Build",
        rows,
    }
}

fn system_section(system: &SystemInfo) -> InfoSection {
    let mut rows = vec![
        InfoRow::new("OS", system.os.clone(), true, None),
        InfoRow::new("Architecture", system.architecture.clone(), true, None),
    ];
    if let Some(kernel) = system.kernel.as_ref() {
        rows.push(InfoRow::new("Kernel", kernel.clone(), true, None));
    }
    InfoSection {
        header: "System",
        rows,
    }
}

fn git_section(git: &GitInfo) -> InfoSection {
    let mut rows = Vec::new();
    if git.version.is_some()
        || git.repository.is_some()
        || git.branch.is_some()
        || git.sha.is_some()
    {
        if let Some(version) = git.version {
            rows.push(InfoRow::new("Version", version, true, None));
        }
        if let Some(repo) = git.repository.as_ref() {
            rows.push(InfoRow::new("Repository", repo.clone(), true, None));
        }
        if let Some(branch) = git.branch.as_ref() {
            rows.push(InfoRow::new("Branch", branch.clone(), true, None));
        }
        if let Some(sha) = git.sha.as_ref() {
            let note = if git.dirty {
                Some(UNCOMMITTED_CHANGES)
            } else {
                None
            };
            rows.push(InfoRow::new("SHA", sha.clone(), !git.dirty, note));
        }
    }
    InfoSection {
        header: "Git",
        rows,
    }
}

fn age_section(age: &AgeInfo) -> InfoSection {
    let mut rows = Vec::new();
    if let Some(version) = age.version {
        rows.push(InfoRow::new("Version", version, true, None));
    }
    rows.extend(age_identity_rows(age));
    rows.push(InfoRow::new("Derive", age.derive.clone(), true, None));
    rows.extend(age_fingerprint_rows(&age.public_keys));
    if let Some(count) = age.recipient_count {
        rows.push(InfoRow::new(
            "Recipients",
            format!("{count} keys"),
            true,
            None,
        ));
    }
    InfoSection {
        header: "Age",
        rows,
    }
}

fn age_identity_rows(age: &AgeInfo) -> Vec<InfoRow> {
    if age.identities.is_empty() {
        return vec![InfoRow::new("Identity", NOT_CONFIGURED, false, None)];
    }

    if age.identities.len() == 1
        && let Some(identity) = age.identities.first()
    {
        let note = if age.all_files_exist {
            None
        } else {
            Some(SOME_FILES_NOT_FOUND)
        };
        return vec![InfoRow::new(
            "Identity",
            identity.clone(),
            age.all_files_exist,
            note,
        )];
    }

    age.identities
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let label = if index == 0 { "Identities" } else { "" };
            let note = if index == 0 && !age.all_files_exist {
                Some(SOME_FILES_NOT_FOUND)
            } else {
                None
            };
            InfoRow::new(label, file.clone(), age.all_files_exist, note)
        })
        .collect()
}

fn age_fingerprint_rows(public_keys: &[String]) -> Vec<InfoRow> {
    public_keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let label = if index == 0 {
                if public_keys.len() == 1 {
                    "Fingerprint"
                } else {
                    "Fingerprints"
                }
            } else {
                ""
            };
            let fingerprint = key
                .parse::<Recipient>()
                .map_or_else(|_| key.clone(), |recipient| recipient.fingerprint());
            InfoRow::new(label, fingerprint, true, None)
        })
        .collect()
}

fn bitwarden_section(bitwarden: &BitwardenInfo) -> InfoSection {
    let mut rows = Vec::new();
    if let Some(provider) = bitwarden.provider.as_ref() {
        rows.push(InfoRow::new("Provider", provider.clone(), true, None));
    }
    if let Some(version) = bitwarden.version.as_ref() {
        rows.push(InfoRow::new("Version", version.clone(), true, None));
    }
    InfoSection {
        header: "Bitwarden",
        rows,
    }
}

/// Print a single table row with status indicator
fn print_row(row: &InfoRow, label_width: usize) {
    let symbol = if row.ok {
        "✓".bright_green().to_string()
    } else if row.note.is_some() {
        "✗".bright_red().to_string()
    } else {
        "⚠".yellow().to_string()
    };

    let formatted_value = if row.ok {
        row.value.bright_white().to_string()
    } else {
        row.value.dimmed().to_string()
    };

    if let Some(note_text) = row.note {
        println!(
            "  {} {:width$} {} {}",
            symbol,
            row.label,
            formatted_value,
            format!("({note_text})").dimmed(),
            width = label_width
        );
    } else {
        println!(
            "  {symbol} {:width$} {formatted_value}",
            row.label,
            width = label_width
        );
    }
}

/// Validate configuration file
fn validate_configuration(source_dir: &Path, config_file: Option<&Path>) -> Result<()> {
    if let Some(path) = config_file {
        // An explicit path is validated by loading it; a missing file errors there.
        return crate::load_config_with_template_support(Some(path), source_dir, None)
            .map(|_| ())
            .context("Configuration validation failed");
    }

    // Check if .guisu.toml or .guisu.toml.j2 exists
    let config_path = source_dir.join(".guisu.toml");
    let config_template = source_dir.join(".guisu.toml.j2");

    if !config_template.exists() && !config_path.exists() {
        anyhow::bail!(
            "Configuration file not found.\n\
             Expected: .guisu.toml or .guisu.toml.j2 in {}",
            source_dir.display()
        );
    }

    // Try to load config to validate it
    crate::load_config_with_template_support(None, source_dir, None)
        .context("Configuration validation failed")?;

    Ok(())
}

/// Display info data in JSON format
fn display_json(info: &InfoData, config: &Config, all: bool) -> Result<()> {
    if all {
        // Include configuration in JSON output
        use serde::Serialize;

        #[derive(Serialize)]
        struct InfoWithConfig<'a> {
            #[serde(flatten)]
            info: &'a InfoData,
            config: ConfigDisplay<'a>,
        }

        #[derive(Serialize)]
        struct ConfigDisplay<'a> {
            general: &'a guisu_config::GeneralConfig,
            age: &'a guisu_config::AgeConfig,
            bitwarden: &'a guisu_config::BitwardenConfig,
            ignore: &'a guisu_config::IgnoreConfig,
        }

        let output = InfoWithConfig {
            info,
            config: ConfigDisplay {
                general: &config.general,
                age: &config.age,
                bitwarden: &config.bitwarden,
                ignore: &config.ignore,
            },
        };

        let json = serde_json::to_string_pretty(&output)?;
        println!("{json}");
    } else {
        let json = serde_json::to_string_pretty(info)?;
        println!("{json}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    // Tests for InfoCommand

    #[test]
    fn table_label_width_keeps_minimum() {
        let sections = vec![InfoSection {
            header: "Test",
            rows: vec![InfoRow::new("OS", "linux", true, None)],
        }];
        assert_eq!(table_label_width(&sections), MIN_LABEL_WIDTH);
    }

    #[test]
    fn table_label_width_expands_for_long_labels() {
        let sections = vec![InfoSection {
            header: "Test",
            rows: vec![InfoRow::new("A longer label", "value", true, None)],
        }];
        assert_eq!(
            table_label_width(&sections),
            "A longer label".chars().count()
        );
    }

    #[test]
    fn test_info_command_default() {
        let cmd = InfoCommand {
            all: false,
            json: false,
        };

        assert!(!cmd.all);
        assert!(!cmd.json);
    }

    #[test]
    fn test_info_command_all_flag() {
        let cmd = InfoCommand {
            all: true,
            json: false,
        };

        assert!(cmd.all);
        assert!(!cmd.json);
    }

    #[test]
    fn test_info_command_json_flag() {
        let cmd = InfoCommand {
            all: false,
            json: true,
        };

        assert!(!cmd.all);
        assert!(cmd.json);
    }

    #[test]
    fn test_info_command_both_flags() {
        let cmd = InfoCommand {
            all: true,
            json: true,
        };

        assert!(cmd.all);
        assert!(cmd.json);
    }

    // Tests for InfoData structures

    #[test]
    fn test_info_data_debug() {
        let info = InfoData {
            guisu: GuisuInfo {
                version: "test".to_owned(),
                config: "/test/.guisu.toml".to_owned(),
                config_exists: true,
                editor: None,
            },
            build: Some(BuildInfo {
                rustc: "1.70.0".to_owned(),
                timestamp: Some("2025-01-01".to_owned()),
                git_sha: Some("abc123".to_owned()),
            }),
            system: SystemInfo {
                os: "Linux".to_owned(),
                architecture: "x86_64".to_owned(),
                kernel: Some("6.0.0".to_owned()),
            },
            git: GitInfo {
                version: Some("builtin"),
                repository: Some("repo".to_owned()),
                branch: Some("main".to_owned()),
                sha: Some("abc".to_owned()),
                dirty: false,
            },
            age: AgeInfo {
                identities: vec!["/path".to_owned()],
                all_files_exist: true,
                derive: "true".to_owned(),
                public_keys: vec!["key1".to_owned()],
                recipient_count: Some(3),
                version: Some("1.0"),
            },
            bitwarden: BitwardenInfo {
                provider: Some("bw".to_owned()),
                version: Some("1.0".to_owned()),
            },
        };

        let debug_str = format!("{info:?}");
        assert!(debug_str.contains("InfoData"));
        assert!(debug_str.contains("test"));
    }

    #[test]
    fn test_info_data_serialize() {
        let info = InfoData {
            guisu: GuisuInfo {
                version: "test".to_owned(),
                config: "/config".to_owned(),
                config_exists: true,
                editor: None,
            },
            build: None,
            system: SystemInfo {
                os: "Linux".to_owned(),
                architecture: "x86_64".to_owned(),
                kernel: None,
            },
            git: GitInfo {
                version: None,
                repository: None,
                branch: None,
                sha: None,
                dirty: false,
            },
            age: AgeInfo {
                identities: vec![],
                all_files_exist: true,
                derive: "false".to_owned(),
                public_keys: vec![],
                recipient_count: None,
                version: None,
            },
            bitwarden: BitwardenInfo {
                provider: None,
                version: None,
            },
        };

        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"version\":\"test\""));
        assert!(json.contains("\"os\":\"Linux\""));
    }

    #[test]
    fn test_guisu_info_debug() {
        let guisu = GuisuInfo {
            version: "1.0.0".to_owned(),
            config: "/config/.guisu.toml".to_owned(),
            config_exists: true,
            editor: None,
        };

        let debug_str = format!("{guisu:?}");
        assert!(debug_str.contains("GuisuInfo"));
        assert!(debug_str.contains("1.0.0"));
    }

    #[test]
    fn test_guisu_info_serialize() {
        let guisu = GuisuInfo {
            version: "1.0.0".to_owned(),
            config: "/config/.guisu.toml".to_owned(),
            config_exists: true,
            editor: None,
        };

        let json = serde_json::to_string(&guisu).unwrap();
        assert!(json.contains("\"version\":\"1.0.0\""));
        assert!(json.contains("\"config\":\"/config/.guisu.toml\""));
    }

    #[test]
    fn test_build_info_debug() {
        let build = BuildInfo {
            rustc: "1.70.0".to_owned(),
            timestamp: Some("2025-01-01T00:00:00Z".to_owned()),
            git_sha: Some("abc123".to_owned()),
        };

        let debug_str = format!("{build:?}");
        assert!(debug_str.contains("BuildInfo"));
        assert!(debug_str.contains("abc123"));
    }

    #[test]
    fn test_build_info_serialize() {
        let build = BuildInfo {
            rustc: "1.70.0".to_owned(),
            timestamp: None,
            git_sha: None,
        };

        let json = serde_json::to_string(&build).unwrap();
        assert!(json.contains("\"rustc\":\"1.70.0\""));
    }

    #[test]
    fn test_system_info_debug() {
        let system = SystemInfo {
            os: "Linux".to_owned(),
            architecture: "x86_64".to_owned(),
            kernel: Some("6.0.0".to_owned()),
        };

        let debug_str = format!("{system:?}");
        assert!(debug_str.contains("SystemInfo"));
        assert!(debug_str.contains("Linux"));
    }

    #[test]
    fn test_system_info_serialize() {
        let system = SystemInfo {
            os: "macOS".to_owned(),
            architecture: "aarch64".to_owned(),
            kernel: None,
        };

        let json = serde_json::to_string(&system).unwrap();
        assert!(json.contains("\"os\":\"macOS\""));
        assert!(json.contains("\"architecture\":\"aarch64\""));
    }

    #[test]
    fn test_git_info_debug() {
        let git = GitInfo {
            version: Some("builtin"),
            repository: Some("repo".to_owned()),
            branch: Some("main".to_owned()),
            sha: Some("abc123".to_owned()),
            dirty: false,
        };

        let debug_str = format!("{git:?}");
        assert!(debug_str.contains("GitInfo"));
        assert!(debug_str.contains("main"));
    }

    #[test]
    fn test_git_info_serialize() {
        let git = GitInfo {
            version: None,
            repository: None,
            branch: None,
            sha: None,
            dirty: false,
        };

        let json = serde_json::to_string(&git).unwrap();
        assert!(json.contains("\"dirty\":false"));
    }

    #[test]
    fn test_age_info_debug() {
        let age = AgeInfo {
            identities: vec!["/path1".to_owned(), "/path2".to_owned()],
            all_files_exist: true,
            derive: "key".to_owned(),
            public_keys: vec!["age1pq...".to_owned()],
            recipient_count: Some(3),
            version: Some("1.0"),
        };

        let debug_str = format!("{age:?}");
        assert!(debug_str.contains("AgeInfo"));
        assert!(debug_str.contains("identities"));
    }

    #[test]
    fn test_age_info_serialize() {
        let age = AgeInfo {
            identities: vec!["/identity".to_owned()],
            all_files_exist: true,
            derive: "false".to_owned(),
            public_keys: vec![],
            recipient_count: None,
            version: None,
        };

        let json = serde_json::to_string(&age).unwrap();
        assert!(json.contains("\"identities\":[\"/identity\"]"));
    }

    #[test]
    fn test_bitwarden_info_debug() {
        let bw = BitwardenInfo {
            provider: Some("bw".to_owned()),
            version: Some("1.0.0".to_owned()),
        };

        let debug_str = format!("{bw:?}");
        assert!(debug_str.contains("BitwardenInfo"));
        assert!(debug_str.contains("bw"));
    }

    #[test]
    fn test_bitwarden_info_serialize() {
        let bw = BitwardenInfo {
            provider: None,
            version: None,
        };

        let json = serde_json::to_string(&bw).unwrap();
        assert!(json.contains("null"));
    }

    // Tests for pure functions

    #[test]
    fn test_get_os_name_from_os_info() {
        // This function uses os_info::get() which returns the actual OS
        let os_name = get_os_name();

        // Just verify it returns a non-empty string
        assert_ne!(os_name, "");
    }

    #[test]
    fn test_get_kernel_version() {
        // This function returns String (not Option)
        let kernel = get_kernel_version();

        // Just verify it returns a non-empty string
        assert_ne!(kernel, "");
    }

    #[test]
    fn test_get_age_info_with_configured_identity() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let identity_path = temp_dir.path().join("key.txt");
        std::fs::write(&identity_path, "").unwrap();

        let mut config = Config::default();
        config.age.identity = Some(identity_path.clone());

        let age = get_age_info(&config, false);

        assert_eq!(age.identities, vec![identity_path.display().to_string()]);
        assert!(age.all_files_exist);
    }
}
