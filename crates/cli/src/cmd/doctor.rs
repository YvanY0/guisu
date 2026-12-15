//! Doctor command: inspect configuration, paths, encryption, state, git and hooks.

use anyhow::Result;
use clap::Args;
use guisu_engine::hooks::HookLoader;
use guisu_engine::state::Metadata;
use serde::Serialize;
use std::fs;

use crate::command::Command;
use crate::common::RuntimeContext;

/// Check the guisu setup for common problems
#[derive(Args)]
pub struct DoctorCommand {
    /// Output the report as JSON
    #[arg(long)]
    pub json: bool,
}

/// Result of a single check
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

/// One diagnostic check
#[derive(Debug, Clone, Serialize)]
struct DoctorCheck {
    name: String,
    status: CheckStatus,
    detail: String,
}

/// Full doctor report
#[derive(Debug, Clone, Serialize)]
struct DoctorReport {
    ok: bool,
    checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn new(checks: Vec<DoctorCheck>) -> Self {
        let ok = !checks.iter().any(|check| check.status == CheckStatus::Fail);
        Self { ok, checks }
    }

    fn failures(&self) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == CheckStatus::Fail)
            .count()
    }

    fn warnings(&self) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == CheckStatus::Warn)
            .count()
    }
}

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_owned(),
        status,
        detail: detail.into(),
    }
}

impl Command for DoctorCommand {
    type Output = bool;

    fn execute(&self, context: &mut RuntimeContext) -> Result<Self::Output> {
        let report = run_checks(context);
        if self.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_report(&report);
        }
        Ok(report.ok)
    }

    fn exit_code(&self, output: &Self::Output) -> u8 {
        u8::from(!*output)
    }
}

fn run_checks(context: &RuntimeContext) -> DoctorReport {
    let mut checks = Vec::new();
    check_directories(context, &mut checks);
    check_configuration(context, &mut checks);
    check_age_identities(context, &mut checks);
    check_state_database(context, &mut checks);
    check_git(context, &mut checks);
    check_hooks(context, &mut checks);
    DoctorReport::new(checks)
}

fn check_directories(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    let source_dir = context.source_dir();
    if source_dir.is_dir() {
        match fs::read_dir(source_dir) {
            Ok(_) => checks.push(check(
                "source directory",
                CheckStatus::Ok,
                source_dir.display().to_string(),
            )),
            Err(error) => checks.push(check(
                "source directory",
                CheckStatus::Fail,
                format!("{} is not readable: {error}", source_dir.display()),
            )),
        }
    } else {
        checks.push(check(
            "source directory",
            CheckStatus::Fail,
            format!("{} does not exist", source_dir.display()),
        ));
    }

    let dotfiles_dir = context.dotfiles_dir();
    if dotfiles_dir.as_path().is_dir() {
        checks.push(check(
            "dotfiles directory",
            CheckStatus::Ok,
            dotfiles_dir.as_path().display().to_string(),
        ));
    } else {
        checks.push(check(
            "dotfiles directory",
            CheckStatus::Warn,
            format!(
                "{} does not exist yet; add files with guisu add",
                dotfiles_dir.as_path().display()
            ),
        ));
    }

    let dest_dir = context.dest_dir();
    if dest_dir.as_path().is_dir() {
        checks.push(check(
            "destination directory",
            CheckStatus::Ok,
            dest_dir.as_path().display().to_string(),
        ));
    } else {
        checks.push(check(
            "destination directory",
            CheckStatus::Fail,
            format!("{} does not exist", dest_dir.as_path().display()),
        ));
    }
}

fn check_configuration(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    let source_dir = context.source_dir();

    let config_path = if let Some(path) = context.config_file() {
        Some(path.to_path_buf())
    } else {
        let plain = source_dir.join(".guisu.toml");
        let template = source_dir.join(".guisu.toml.j2");
        if plain.exists() {
            Some(plain)
        } else if template.exists() {
            Some(template)
        } else {
            None
        }
    };

    match config_path {
        Some(path) if path.is_file() => checks.push(check(
            "config file",
            CheckStatus::Ok,
            path.display().to_string(),
        )),
        Some(path) => checks.push(check(
            "config file",
            CheckStatus::Fail,
            format!("{} is missing or not a file", path.display()),
        )),
        None => checks.push(check(
            "config file",
            CheckStatus::Warn,
            "no .guisu.toml or .guisu.toml.j2 found in the source directory",
        )),
    }

    match Metadata::load(source_dir) {
        Ok(metadata) => checks.push(check(
            "state metadata",
            CheckStatus::Ok,
            format!(
                ".guisu/state.toml parsed ({} create-once, {} remove path(s))",
                metadata.create_once.files.len(),
                metadata.remove.paths.len()
            ),
        )),
        Err(error) => checks.push(check(
            "state metadata",
            CheckStatus::Fail,
            format!("Failed to parse .guisu/state.toml: {error}"),
        )),
    }

    match guisu_config::IgnoreMatcher::from_config(source_dir, &context.config) {
        Ok(_) => checks.push(check(
            "ignore patterns",
            CheckStatus::Ok,
            "ignore rules from config and .guisu/ignores.toml parsed",
        )),
        Err(error) => checks.push(check(
            "ignore patterns",
            CheckStatus::Fail,
            format!("Failed to load ignore patterns: {error}"),
        )),
    }
}

fn check_age_identities(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    match context.load_identities() {
        Ok(identities) if identities.is_empty() => checks.push(check(
            "age identities",
            CheckStatus::Ok,
            "none configured (optional unless you use age encryption)",
        )),
        Ok(identities) => checks.push(check(
            "age identities",
            CheckStatus::Ok,
            format!(
                "loaded {} identity/identities from {} configured path(s)",
                identities.len(),
                context.config.age_identity_paths().len()
            ),
        )),
        Err(error) => checks.push(check(
            "age identities",
            CheckStatus::Fail,
            format!("Failed to load configured identities: {error}"),
        )),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for path in context.config.age_identity_paths() {
            let path = crate::expand_tilde(&path);
            if let Ok(metadata) = fs::metadata(&path) {
                let mode = metadata.permissions().mode();
                if mode & 0o077 != 0 {
                    checks.push(check(
                        "age identity permissions",
                        CheckStatus::Warn,
                        format!(
                            "{} is accessible by group or others (mode {:o}); chmod 600 it",
                            path.display(),
                            mode & 0o777
                        ),
                    ));
                }
            }
        }
    }
}

fn check_state_database(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    match guisu_engine::get_db_path() {
        Ok(db_path) => {
            if db_path.is_file() {
                checks.push(check(
                    "state database",
                    CheckStatus::Ok,
                    db_path.display().to_string(),
                ));
            } else {
                checks.push(check(
                    "state database",
                    CheckStatus::Warn,
                    format!(
                        "{} does not exist yet; it will be created on first use",
                        db_path.display()
                    ),
                ));
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                if let Ok(metadata) = fs::metadata(&db_path) {
                    let mode = metadata.permissions().mode();
                    if mode & 0o077 != 0 {
                        checks.push(check(
                            "state database permissions",
                            CheckStatus::Warn,
                            format!(
                                "{} is accessible by group or others (mode {:o}); it may hold cached rendered config. chmod 600 it",
                                db_path.display(),
                                mode & 0o777
                            ),
                        ));
                    }
                }
            }
        }
        Err(error) => checks.push(check(
            "state database",
            CheckStatus::Fail,
            format!("Failed to determine state database path: {error}"),
        )),
    }

    match guisu_engine::get_config_metadata(context.database()) {
        Ok(_) => checks.push(check(
            "state database read",
            CheckStatus::Ok,
            "state entries can be read",
        )),
        Err(error) => checks.push(check(
            "state database read",
            CheckStatus::Fail,
            format!("Failed to read state database: {error}"),
        )),
    }
}

fn check_git(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    let source_dir = context.source_dir();
    match git2::Repository::discover(source_dir) {
        Ok(repo) => {
            let branch = repo
                .head()
                .ok()
                .and_then(|head| head.shorthand().ok().map(str::to_owned))
                .unwrap_or_else(|| "detached HEAD".to_owned());
            let remote = repo
                .find_remote("origin")
                .ok()
                .and_then(|remote| remote.url().ok().map(str::to_owned));
            let remote_detail = remote.as_deref().map_or_else(
                || "no origin remote".to_owned(),
                |url| format!("origin {url}"),
            );
            checks.push(check(
                "git repository",
                CheckStatus::Ok,
                format!("branch {branch}, {remote_detail}"),
            ));

            match repo.statuses(None) {
                Ok(statuses) => {
                    let dirty = statuses
                        .iter()
                        .filter(|entry| {
                            entry.status().intersects(
                                git2::Status::INDEX_NEW
                                    | git2::Status::INDEX_MODIFIED
                                    | git2::Status::INDEX_DELETED
                                    | git2::Status::INDEX_RENAMED
                                    | git2::Status::INDEX_TYPECHANGE
                                    | git2::Status::WT_MODIFIED
                                    | git2::Status::WT_DELETED
                                    | git2::Status::WT_RENAMED
                                    | git2::Status::WT_TYPECHANGE
                                    | git2::Status::CONFLICTED,
                            )
                        })
                        .count();
                    if dirty == 0 {
                        checks.push(check(
                            "git worktree",
                            CheckStatus::Ok,
                            "no uncommitted tracked changes",
                        ));
                    } else {
                        checks.push(check(
                            "git worktree",
                            CheckStatus::Warn,
                            format!(
                                "{dirty} tracked file(s) have uncommitted changes; guisu update refuses without --force"
                            ),
                        ));
                    }
                }
                Err(error) => checks.push(check(
                    "git worktree",
                    CheckStatus::Warn,
                    format!("Failed to inspect repository status: {error}"),
                )),
            }
        }
        Err(_) => checks.push(check(
            "git repository",
            CheckStatus::Warn,
            format!(
                "{} is not a git repository; update and version control are unavailable",
                source_dir.display()
            ),
        )),
    }
}

fn check_hooks(context: &RuntimeContext, checks: &mut Vec<DoctorCheck>) {
    let loader = HookLoader::current_platform(context.source_dir());
    match loader.load_if_exists() {
        Ok(Some(collections)) => checks.push(check(
            "hooks",
            CheckStatus::Ok,
            format!(
                "loaded {} pre and {} post hook(s)",
                collections.pre.len(),
                collections.post.len()
            ),
        )),
        Ok(None) => checks.push(check(
            "hooks",
            CheckStatus::Ok,
            "no hooks directory configured (optional)",
        )),
        Err(error) => checks.push(check(
            "hooks",
            CheckStatus::Fail,
            format!("Failed to load hooks: {error}"),
        )),
    }
}

fn print_report(report: &DoctorReport) {
    for check in &report.checks {
        let label = match check.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        };
        println!("[{label}] {}: {}", check.name, check.detail);
    }

    if report.ok {
        if report.warnings() > 0 {
            println!(
                "\nDoctor found {} warning(s) and no failures.",
                report.warnings()
            );
        } else {
            println!("\nAll checks passed.");
        }
    } else {
        println!(
            "\nDoctor found {} failure(s) and {} warning(s).",
            report.failures(),
            report.warnings()
        );
    }
}

/// Expose the health predicate for tests without exposing internals.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use guisu_core::path::AbsPath;

    #[test]
    fn report_is_ok_unless_a_check_fails() {
        let warning = check("paths", CheckStatus::Warn, "missing");
        assert!(DoctorReport::new(vec![warning]).ok);

        let failure = check("paths", CheckStatus::Fail, "broken");
        assert!(!DoctorReport::new(vec![failure]).ok);
    }

    #[test]
    fn exit_code_maps_failed_checks_to_nonzero() {
        let cmd = DoctorCommand { json: false };
        assert_eq!(cmd.exit_code(&true), 0);
        assert_eq!(cmd.exit_code(&false), 1);
    }

    #[test]
    fn absent_paths_are_reported() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dest = AbsPath::new(temp.path().to_path_buf()).expect("abs");
        let missing = temp.path().join("missing");
        let source = missing.clone();
        let dotfiles = missing.join("home");
        let paths = crate::common::ResolvedPaths {
            source_dir: source,
            dest_dir: dest,
            dotfiles_dir: AbsPath::new(dotfiles).expect("abs"),
        };
        let config = std::sync::Arc::new(guisu_config::Config::default());
        let db_path = temp.path().join("state.db");
        let db = guisu_engine::state::RedbPersistentState::new(&db_path).expect("db");
        let context = RuntimeContext::from_parts_with_db(config, paths, Box::new(db));
        let report = run_checks(&context);
        assert!(!report.ok);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.status == CheckStatus::Fail && c.name == "source directory")
        );
    }
}
