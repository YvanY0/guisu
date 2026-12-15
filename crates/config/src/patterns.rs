//! Ignore pattern matcher with include/exclude support
//!
//! Uses the `ignore` crate (from ripgrep) for gitignore-style pattern matching.
//! Supports negation using ! prefix.
//!
//! Example:
//! ```toml
//! global = [
//!     ".config/*",        # Ignore all .config contents
//!     "!.config/atuin/",  # Re-include .config/atuin/
//!     "!.config/bat/",    # Re-include .config/bat/
//! ]
//! ```

use crate::{IgnoresConfig, Result};
use guisu_core::platform::CURRENT_PLATFORM;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::path::Path;

/// Ignore pattern matcher using ripgrep's gitignore implementation
///
/// This is a thin wrapper around `ignore::gitignore::Gitignore` that handles
/// loading patterns from `.guisu/ignores.toml` and platform-specific filtering.
pub struct IgnoreMatcher {
    /// The compiled gitignore matcher from the ignore crate
    gitignore: Gitignore,
}

impl IgnoreMatcher {
    /// Create from .guisu/ignores.toml file
    ///
    /// Loads patterns for the current platform (global + platform-specific).
    /// Patterns starting with ! are treated as exclude patterns (re-include).
    /// Uses ripgrep's gitignore implementation for accurate gitignore semantics.
    ///
    /// # Errors
    ///
    /// Returns error if ignores config cannot be loaded
    pub fn from_ignores_toml(source_dir: &Path) -> Result<Self> {
        let config = IgnoresConfig::load(source_dir)
            .map_err(|e| crate::Error::Io(std::io::Error::other(e.to_string())))?;
        let platform = CURRENT_PLATFORM.os.as_str();
        let selected_platform =
            select_platform_patterns(&config.darwin, &config.linux, &config.windows, platform);
        Self::from_pattern_lists(source_dir, &config.global, selected_platform)
    }

    /// Create from both the `[ignore]` config table and `.guisu/ignores.toml`
    ///
    /// Loads `.guisu/ignores.toml` so malformed files still error, then
    /// combines its rules with `config.ignore` for the current platform.
    /// Patterns from `config.ignore` come first, followed by any missing
    /// `ignores.toml` patterns; duplicates are skipped because
    /// [`crate::Config::load_with_variables`] already merges `ignores.toml` into
    /// `config.ignore`.
    ///
    /// # Errors
    ///
    /// Returns error if either ignore source cannot be loaded or a pattern
    /// is invalid.
    pub fn from_config(source_dir: &Path, config: &crate::Config) -> Result<Self> {
        let ignores_config = IgnoresConfig::load(source_dir)?;
        let platform = CURRENT_PLATFORM.os.as_str();

        let global = merge_patterns(&config.ignore.global, &ignores_config.global);

        let config_platform = select_platform_patterns(
            &config.ignore.darwin,
            &config.ignore.linux,
            &config.ignore.windows,
            platform,
        );
        let toml_platform = select_platform_patterns(
            &ignores_config.darwin,
            &ignores_config.linux,
            &ignores_config.windows,
            platform,
        );
        let platform_rules = merge_patterns(config_platform, toml_platform);

        Self::from_pattern_lists(source_dir, &global, &platform_rules)
    }

    /// Compile global and current-platform pattern lists into a matcher
    fn from_pattern_lists(
        source_dir: &Path,
        global_patterns: &[String],
        platform_patterns: &[String],
    ) -> Result<Self> {
        // Build gitignore matcher using ignore crate
        let mut builder = GitignoreBuilder::new(source_dir);

        // Helper closure to add pattern and its directory content variant
        let mut add_pattern = |pattern: &str| -> Result<()> {
            // add_line returns error if pattern is invalid
            // We use None for the source path (means pattern is not from a file)
            builder
                .add_line(None, pattern)
                .map_err(|e| crate::Error::Io(std::io::Error::other(e.to_string())))?;

            // For patterns that might match directories, also add a pattern to match their contents
            // This is needed because ignore crate's directory patterns only match the directory itself,
            // not its contents. In a tree-walking scenario, you'd skip into ignored directories,
            // but guisu checks individual paths.
            //
            // Add /** suffix for:
            // 1. Patterns ending with / (explicit directory patterns)
            // 2. Patterns without / that could be directory names (like node_modules, .git)
            //
            // Don't add for patterns that already have glob wildcards in the last component
            // (like *.log, test-*.txt) as these are clearly file patterns.
            let needs_content_pattern = if pattern.ends_with('/') {
                !pattern.ends_with("**/")
            } else {
                // Check if the last path component contains wildcards
                let last_component = pattern.rsplit('/').next().unwrap_or(pattern);
                !last_component.contains('*') && !last_component.contains('?')
            };

            if needs_content_pattern {
                // Remove trailing / if present
                let base = pattern.strip_suffix('/').unwrap_or(pattern);

                // Add **/ prefix if pattern doesn't start with / (meaning it should match at any level)
                // Pre-allocate string with exact capacity to avoid reallocation
                let content_pattern = if base.starts_with('/') {
                    // Pattern starts with / - only matches at root
                    // Capacity: base.len() + 3 for "/**"
                    let mut s = String::with_capacity(base.len() + 3);
                    s.push_str(base);
                    s.push_str("/**");
                    s
                } else {
                    // Pattern doesn't start with / - should match at any level
                    // Capacity: base.len() + 7 for "**/" prefix and "/**" suffix
                    let mut s = String::with_capacity(base.len() + 7);
                    s.push_str("**/");
                    s.push_str(base);
                    s.push_str("/**");
                    s
                };

                builder
                    .add_line(None, &content_pattern)
                    .map_err(|e| crate::Error::Io(std::io::Error::other(e.to_string())))?;
            }

            Ok(())
        };

        // Process global patterns first
        for pattern in global_patterns {
            add_pattern(pattern)?;
        }

        // Process platform-specific patterns
        for pattern in platform_patterns {
            add_pattern(pattern)?;
        }

        let gitignore = builder
            .build()
            .map_err(|e| crate::Error::Io(std::io::Error::other(e.to_string())))?;

        Ok(Self { gitignore })
    }

    /// Check if path should be ignored
    ///
    /// Uses ripgrep's gitignore matching logic which correctly handles:
    /// - Glob patterns (*, ?, [])
    /// - Directory patterns (trailing /)
    /// - Negation patterns (! prefix)
    /// - Last match wins semantics
    ///
    /// The `is_dir` parameter indicates whether the path represents a
    /// directory. It is important for patterns ending with `/`, which only
    /// match directories.
    ///
    /// The caller must supply it. Deriving it from the filesystem would
    /// mean stat-ing a path that is relative to the match root, which
    /// resolves against the process working directory instead and answers
    /// a different question than the one being asked.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use guisu_config::IgnoreMatcher;
    /// use std::path::Path;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let matcher = IgnoreMatcher::from_ignores_toml(Path::new("."))?;
    ///
    /// // A file
    /// if matcher.is_ignored(Path::new(".config/nvim/init.lua"), false) {
    ///     println!("File is ignored");
    /// }
    ///
    /// // A directory
    /// if matcher.is_ignored(Path::new(".config"), true) {
    ///     println!("Directory is ignored");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn is_ignored(&self, path: &Path, is_dir: bool) -> bool {
        // matched() returns Match enum:
        // - Match::None: not matched
        // - Match::Ignore(_): matched an ignore pattern (should be ignored)
        // - Match::Whitelist(_): matched a negation pattern (should NOT be ignored)
        match self.gitignore.matched(path, is_dir) {
            ignore::Match::Ignore(_) => true, // Matched ignore pattern
            ignore::Match::None | ignore::Match::Whitelist(_) => false, // Not matched or whitelisted
        }
    }
}

fn select_platform_patterns<'a>(
    darwin: &'a [String],
    linux: &'a [String],
    windows: &'a [String],
    platform: &str,
) -> &'a [String] {
    match platform {
        "darwin" => darwin,
        "linux" => linux,
        "windows" => windows,
        _ => &[],
    }
}

fn merge_patterns(base: &[String], extra: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(base.len().saturating_add(extra.len()));
    for pattern in base.iter().chain(extra) {
        if !merged.contains(pattern) {
            merged.push(pattern.clone());
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::Config;
    use std::fs;
    use tempfile::TempDir;

    fn create_test_ignores(temp: &TempDir, content: &str) -> std::path::PathBuf {
        let guisu_dir = temp.path().join(".guisu");
        fs::create_dir_all(&guisu_dir).unwrap();
        fs::write(guisu_dir.join("ignores.toml"), content).unwrap();
        temp.path().to_path_buf()
    }

    #[test]
    fn test_from_ignores_toml_basic() {
        let temp = TempDir::new().unwrap();
        let content = r#"
global = ["*.log", ".DS_Store"]
"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Test that matcher was created successfully
        assert!(matcher.is_ignored(Path::new("test.log"), false));
        assert!(matcher.is_ignored(Path::new(".DS_Store"), false));
    }

    #[test]
    fn test_from_ignores_toml_with_negation() {
        let temp = TempDir::new().unwrap();
        let content = r#"
global = [".config/*", "!.config/atuin/"]
"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // .config/* should be ignored
        assert!(matcher.is_ignored(Path::new(".config/nvim"), true));

        // !.config/atuin/ should NOT be ignored
        assert!(!matcher.is_ignored(Path::new(".config/atuin/config.toml"), false));
    }

    #[test]
    fn test_is_ignored_exact_match() {
        let temp = TempDir::new().unwrap();
        let content = r#"global = ["file.txt"]"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        assert!(matcher.is_ignored(Path::new("file.txt"), false));
        assert!(!matcher.is_ignored(Path::new("other.txt"), false));
    }

    #[test]
    fn test_is_ignored_glob_pattern() {
        let temp = TempDir::new().unwrap();
        let content = r#"global = ["*.log"]"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        assert!(matcher.is_ignored(Path::new("test.log"), false));
        assert!(matcher.is_ignored(Path::new("error.log"), false));
        assert!(!matcher.is_ignored(Path::new("test.txt"), false));
    }

    #[test]
    fn test_is_ignored_directory_prefix() {
        let temp = TempDir::new().unwrap();
        // Use .config/** pattern to match everything under .config/
        let content = r#"global = [".config/**"]"#;
        let source_dir = create_test_ignores(&temp, content);

        // Create actual directories for testing (in temp directory)
        fs::create_dir_all(temp.path().join(".config/foo")).unwrap();
        fs::create_dir_all(temp.path().join(".config/foo/bar")).unwrap();
        fs::create_dir_all(temp.path().join(".confi")).unwrap();

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Pattern .config/** matches everything under .config/
        assert!(matcher.is_ignored(Path::new(".config/foo"), true));
        assert!(matcher.is_ignored(Path::new(".config/foo/bar"), true));
        assert!(matcher.is_ignored(Path::new(".config/nvim/init.lua"), false));
        // .confi doesn't match the pattern
        assert!(!matcher.is_ignored(Path::new(".confi"), true));
    }

    #[test]
    fn test_is_ignored_directory_wildcard() {
        let temp = TempDir::new().unwrap();
        let content = r#"global = [".config/*"]"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // .config/* matches both files and directories under .config/
        assert!(matcher.is_ignored(Path::new(".config/foo"), true));
        assert!(matcher.is_ignored(Path::new(".config/bar"), false));
    }

    #[test]
    fn test_is_ignored_negation_pattern() {
        let temp = TempDir::new().unwrap();
        let content = r#"
global = [".config/*", "!.config/atuin/"]
"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Matches .config/* -> ignored
        assert!(matcher.is_ignored(Path::new(".config/random"), false));

        // Matches !.config/atuin/ -> not ignored
        assert!(!matcher.is_ignored(Path::new(".config/atuin/config.toml"), false));
    }

    #[test]
    fn test_is_ignored_last_match_wins() {
        let temp = TempDir::new().unwrap();
        let content = r#"
global = [".config/*", "!.config/atuin/", ".config/atuin/secret"]
"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Last pattern .config/atuin/secret wins
        assert!(matcher.is_ignored(Path::new(".config/atuin/secret"), false));

        // Negation pattern wins for other files
        assert!(!matcher.is_ignored(Path::new(".config/atuin/config.toml"), false));
    }

    #[test]
    fn test_is_ignored_directory_name_match() {
        let temp = TempDir::new().unwrap();
        // Use pattern to match directory and its contents
        let content = r#"global = ["**/DankMaterialShell/**", "**/DankMaterialShell"]"#;
        let source_dir = create_test_ignores(&temp, content);

        // Create actual directories and files for testing
        fs::create_dir_all(temp.path().join("DankMaterialShell")).unwrap();
        fs::create_dir_all(temp.path().join(".config/DankMaterialShell")).unwrap();
        fs::write(
            temp.path().join(".config/DankMaterialShell/file.txt"),
            "content",
        )
        .unwrap();

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Pattern matches directory at any level and all its contents
        assert!(matcher.is_ignored(Path::new("DankMaterialShell"), true));
        assert!(matcher.is_ignored(Path::new(".config/DankMaterialShell"), true));
        assert!(matcher.is_ignored(Path::new(".config/DankMaterialShell/file.txt"), false));
        assert!(matcher.is_ignored(Path::new("DankMaterialShell/foo/bar.txt"), false));
    }

    #[test]
    fn test_is_ignored_default_not_ignored() {
        let temp = TempDir::new().unwrap();
        let content = r"global = []";
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // No patterns means nothing is ignored
        assert!(!matcher.is_ignored(Path::new("anything"), false));
    }

    #[test]
    fn test_debug_directory_pattern() {
        let temp = TempDir::new().unwrap();
        let content = r#"global = ["DankMaterialShell"]"#;
        let source_dir = create_test_ignores(&temp, content);

        let matcher = IgnoreMatcher::from_ignores_toml(&source_dir).unwrap();

        // Test how DankMaterialShell pattern behaves
        println!("\nTesting DankMaterialShell pattern (no trailing slash):");
        println!(
            "  DankMaterialShell:                       {:?}",
            matcher
                .gitignore
                .matched(Path::new("DankMaterialShell"), true)
        );
        println!(
            "  DankMaterialShell/config:                {:?}",
            matcher
                .gitignore
                .matched(Path::new("DankMaterialShell/config"), false)
        );
        println!(
            "  .config/DankMaterialShell:               {:?}",
            matcher
                .gitignore
                .matched(Path::new(".config/DankMaterialShell"), true)
        );
        println!(
            "  .config/DankMaterialShell/theme.json:    {:?}",
            matcher
                .gitignore
                .matched(Path::new(".config/DankMaterialShell/theme.json"), false)
        );

        // According to gitignore semantics, DankMaterialShell should match at any level
        assert!(matcher.is_ignored(Path::new("DankMaterialShell"), true));
        assert!(matcher.is_ignored(Path::new("DankMaterialShell/config"), false));
        assert!(matcher.is_ignored(Path::new(".config/DankMaterialShell"), true));
        assert!(matcher.is_ignored(Path::new(".config/DankMaterialShell/theme.json"), false));
    }

    #[test]
    fn test_from_config_ignore_table_alone() {
        let temp = TempDir::new().unwrap();
        let mut config = Config::default();
        config.ignore.global = vec!["*.cfg".to_owned()];

        let matcher = IgnoreMatcher::from_config(temp.path(), &config).unwrap();

        assert!(matcher.is_ignored(Path::new("settings.cfg"), false));
        assert!(!matcher.is_ignored(Path::new("settings.toml"), false));
    }

    #[test]
    fn test_from_config_ignores_toml_alone() {
        let temp = TempDir::new().unwrap();
        let source_dir = create_test_ignores(&temp, r#"global = ["*.log"]"#);
        let config = Config::default();

        let matcher = IgnoreMatcher::from_config(&source_dir, &config).unwrap();

        assert!(matcher.is_ignored(Path::new("app.log"), false));
        assert!(!matcher.is_ignored(Path::new("app.txt"), false));
    }

    #[test]
    fn test_from_config_merges_ignore_table_and_ignores_toml() {
        let temp = TempDir::new().unwrap();
        let source_dir = create_test_ignores(&temp, r#"global = ["*.log", "!important.log"]"#);
        let mut config = Config::default();
        // Simulate Config::load having already merged ignores.toml: the
        // duplicate "*.log" must not be emitted twice, and the ignores.toml
        // negation must still come after the config-side "*.log" rule.
        config.ignore.global = vec!["*.cfg".to_owned(), "*.log".to_owned()];

        let matcher = IgnoreMatcher::from_config(&source_dir, &config).unwrap();

        assert!(matcher.is_ignored(Path::new("settings.cfg"), false));
        assert!(matcher.is_ignored(Path::new("app.log"), false));
        assert!(!matcher.is_ignored(Path::new("important.log"), false));
    }

    #[test]
    fn test_from_config_negation() {
        let temp = TempDir::new().unwrap();
        let source_dir = create_test_ignores(&temp, r#"global = ["!keep.log"]"#);
        let mut config = Config::default();
        config.ignore.global = vec!["*.log".to_owned()];

        let matcher = IgnoreMatcher::from_config(&source_dir, &config).unwrap();

        assert!(matcher.is_ignored(Path::new("other.log"), false));
        assert!(!matcher.is_ignored(Path::new("keep.log"), false));
    }

    #[test]
    fn test_from_config_platform_selection() {
        let temp = TempDir::new().unwrap();
        let source_dir = create_test_ignores(
            &temp,
            r#"
darwin = ["*.darwin-toml"]
linux = ["*.linux-toml"]
windows = ["*.windows-toml"]
"#,
        );
        let mut config = Config::default();
        config.ignore.darwin = vec!["*.darwin-cfg".to_owned()];
        config.ignore.linux = vec!["*.linux-cfg".to_owned()];
        config.ignore.windows = vec!["*.windows-cfg".to_owned()];

        let platform = CURRENT_PLATFORM.os.as_str();
        let (selected, unselected) = match platform {
            "darwin" => ("darwin", "linux"),
            "linux" => ("linux", "darwin"),
            "windows" => ("windows", "linux"),
            _ => return,
        };

        let matcher = IgnoreMatcher::from_config(&source_dir, &config).unwrap();

        let selected_toml = format!("file.{selected}-toml");
        let selected_cfg = format!("file.{selected}-cfg");
        let unselected_toml = format!("file.{unselected}-toml");
        let unselected_cfg = format!("file.{unselected}-cfg");

        assert!(matcher.is_ignored(Path::new(&selected_toml), false));
        assert!(matcher.is_ignored(Path::new(&selected_cfg), false));
        assert!(!matcher.is_ignored(Path::new(&unselected_toml), false));
        assert!(!matcher.is_ignored(Path::new(&unselected_cfg), false));
    }

    #[test]
    fn test_from_config_invalid_ignores_toml_errors() {
        let temp = TempDir::new().unwrap();
        let source_dir = create_test_ignores(&temp, "invalid toml {{{");
        let mut config = Config::default();
        config.ignore.global = vec!["*.cfg".to_owned()];

        assert!(IgnoreMatcher::from_config(&source_dir, &config).is_err());
    }

    #[test]
    fn test_merge_patterns_preserves_order_and_skips_duplicates() {
        let base = vec!["*.log".to_owned(), "*.tmp".to_owned(), "*.log".to_owned()];
        let extra = vec!["*.tmp".to_owned(), "*.bak".to_owned()];

        assert_eq!(
            merge_patterns(&base, &extra),
            vec!["*.log".to_owned(), "*.tmp".to_owned(), "*.bak".to_owned()]
        );
    }
}
