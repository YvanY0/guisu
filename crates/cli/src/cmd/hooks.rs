//! Hook management commands
//!
//! This module provides commands for managing and executing hooks.
//! Hooks are executed before and after applying dotfiles.

use anyhow::{Context, Result};
use dialoguer::{Confirm, theme::ColorfulTheme};
use guisu_config::Config;
use guisu_core::platform::CURRENT_PLATFORM;
use guisu_engine::hooks::{
    HookLoader, HookMode, HookRunner, HookStage, ScriptRenderer, StageOutcome, render_script_body,
    will_run,
};
use guisu_engine::state::{HookState, HookStatePersistence, PersistentState};
use owo_colors::OwoColorize;
use serde::Serialize;
use std::io::IsTerminal;
use std::path::Path;

use crate::error::SilentFailure;
use crate::ui::hooks::format_hook_list;
use crate::ui::icons::StatusIcon;
use crate::utils::hooks::HookBodies;
use crate::utils::path::SourceDirExt;

/// Run hooks
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - Database operations fail (saving state)
/// - User confirmation input fails (when not skipped)
/// - Template engine creation fails
/// - A hook could not run at all (missing script, broken template, timeout)
///
/// A hook script that exited with a non-zero status is not an error the
/// framework reports: the script printed its own diagnostics. It still
/// fails the command, silently.
pub fn run_hooks(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
    skip_confirm: bool,
    hook_filter: Option<&str>,
) -> Result<()> {
    let is_tty = std::io::stdout().is_terminal();
    let use_nerd_fonts = config.ui.icons.should_show_icons(is_tty);

    let Some(collections) = prepare_collections(source_dir, hook_filter)? else {
        return Ok(());
    };

    if collections.is_empty() {
        println!("{}", "No hooks configured.".yellow());
        return Ok(());
    }

    if hook_filter.is_none() {
        print_overview(&collections, use_nerd_fonts);
    }

    if !confirm_run(skip_confirm)? {
        println!("Cancelled.");
        return Ok(());
    }

    let outcome = execute_and_persist(source_dir, config, db, &collections)?;

    if outcome.failed() {
        return Err(hook_failure(&outcome));
    }

    println!(
        "\n{} {}",
        StatusIcon::Success.get(use_nerd_fonts),
        "All hooks completed!".green().bold()
    );

    Ok(())
}

/// Translate a hook outcome into the failure the command reports
///
/// A script that exited non-zero reported the problem itself, so the
/// framework stays quiet and only flips the exit code. A hook that could
/// not run at all produced no output, so the framework reports it.
pub(crate) fn hook_failure(outcome: &StageOutcome) -> anyhow::Error {
    if outcome.errors.is_empty() {
        return SilentFailure.into();
    }

    anyhow::anyhow!("{}", outcome.errors.join("; "))
}

/// Load hooks, apply the optional name filter, and print the early-exit messages
/// ("no hooks directory", "single hook not found"). Returns `Ok(None)` when the caller
/// should stop after the early-exit message, `Ok(Some(collections))` to proceed.
fn prepare_collections(
    source_dir: &Path,
    hook_filter: Option<&str>,
) -> Result<Option<guisu_engine::hooks::HookCollections>> {
    let loader = HookLoader::current_platform(source_dir);

    let Some(mut collections) = loader.load_if_exists().context("Failed to load hooks")? else {
        print_no_hooks_directory();
        return Ok(None);
    };

    if let Some(filter_name) = hook_filter {
        collections.pre.retain(|h| h.name.as_str() == filter_name);
        collections.post.retain(|h| h.name.as_str() == filter_name);

        if collections.is_empty() {
            println!("{}", format!("Hook '{filter_name}' not found.").yellow());
            return Ok(None);
        }
    }

    Ok(Some(collections))
}

/// Print the "platform / counts / names" overview used in unfiltered mode.
fn print_overview(collections: &guisu_engine::hooks::HookCollections, use_nerd_fonts: bool) {
    let platform = CURRENT_PLATFORM.os.as_str();
    println!("{} {}", "Platform:".bold(), platform.cyan());
    println!(
        "{} {}",
        StatusIcon::Hook.get(use_nerd_fonts),
        format!("{} hook(s) will run", collections.total()).bold()
    );

    if !collections.pre.is_empty() {
        println!("\n{} ({}):", "Pre hooks".bold(), collections.pre.len());
        format_hook_list(&collections.pre, platform, StatusIcon::Hook.get(false));
    }
    if !collections.post.is_empty() {
        println!("\n{} ({}):", "Post hooks".bold(), collections.post.len());
        format_hook_list(&collections.post, platform, StatusIcon::Hook.get(false));
    }
}

/// Prompt for confirmation unless `skip_confirm` is set. Returns whether to proceed.
fn confirm_run(skip_confirm: bool) -> Result<bool> {
    if skip_confirm {
        return Ok(true);
    }

    let confirmed = Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt("Run hooks?")
        .default(true)
        .interact()?;

    Ok(confirmed)
}

/// Build the runner, execute pre/post stages (skipping empty ones), and persist state.
fn execute_and_persist(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
    collections: &guisu_engine::hooks::HookCollections,
) -> Result<StageOutcome> {
    let mut persistence = HookStatePersistence::new(db);
    let mut state = persistence.load()?;

    let renderer = HookBodies::new(source_dir, config)?;

    let runner = HookRunner::builder(collections, source_dir)
        .template_renderer(renderer)
        .build();

    let mut outcome = StageOutcome::default();

    if !collections.pre.is_empty() {
        println!("\n{}", "Running pre hooks...".bold());
        outcome.merge(runner.run_stage(HookStage::Pre)?);
    }
    if !collections.post.is_empty() {
        println!("\n{}", "Running post hooks...".bold());
        outcome.merge(runner.run_stage(HookStage::Post)?);
    }

    merge_runner_state(&runner, &mut state);

    let hooks_dir = source_dir.hooks_dir();
    // Persist the FULL collection (not the filter-narrowed `collections`) so that
    // `status`/`diff` can compare every hook's current definition against the
    // last-run snapshot. Saving the filtered collection would leave hooks that
    // weren't in this run invisible to subsequent comparisons and cause them to
    // be reported as Latent forever.
    let full_collections = HookLoader::new(source_dir, CURRENT_PLATFORM.os.as_str())
        .load()
        .context("Failed to load full hook collection for state persistence")?;
    state
        .update_with_collections(&hooks_dir, full_collections)
        .context("Failed to update hook state")?;
    persistence
        .save(&state)
        .context("Failed to save hook state")?;

    Ok(outcome)
}

/// Print the "no hooks directory" help block shown when `.guisu/hooks/` is missing.
fn print_no_hooks_directory() {
    println!("{}", "No hooks directory found.".yellow());
    println!("Create .guisu/hooks/pre/ and .guisu/hooks/post/ directories to get started.");
    println!("\nExample structure:");
    println!(
        "{}",
        r"
.guisu/hooks/
  pre/
    01-setup.sh          # Script to run before applying
    02-install.toml      # Hook configuration
  post/
    01-cleanup.sh        # Script to run after applying
    99-notify.toml       # Notification hook
"
        .dimmed()
    );
}

/// List configured hooks
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - JSON serialization fails (when format is "json")
pub fn run_list(source_dir: &Path, _config: &Config, format: &str) -> Result<()> {
    // Load hooks using HookLoader
    let loader = HookLoader::current_platform(source_dir);

    let Some(collections) = loader.load_if_exists().context("Failed to load hooks")? else {
        println!("{}", "No hooks directory found.".yellow());
        return Ok(());
    };

    let platform = CURRENT_PLATFORM.os.as_str();

    if format == "json" {
        // JSON output
        let json = serde_json::json!({
            "hooks_dir": source_dir.hooks_dir(),
            "platform": platform,
            "hooks": {
                "pre": collections.pre,
                "post": collections.post,
            },
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        // Simple output
        println!(
            "Hooks directory: {}",
            source_dir.hooks_dir().display().cyan()
        );
        println!("Platform: {}", platform.cyan());
        println!();

        println!("{} ({} hooks)", "Pre hooks:".bold(), collections.pre.len());
        format_hook_list(&collections.pre, platform, "•");

        println!(
            "\n{} ({} hooks)",
            "Post hooks:".bold(),
            collections.post.len()
        );
        format_hook_list(&collections.post, platform, "•");
    }

    Ok(())
}

/// One hook's planned outcome, rendered for simple or JSON output
#[derive(Debug, Clone, Serialize)]
struct HookPlanEntry {
    stage: &'static str,
    name: String,
    order: i32,
    mode: &'static str,
    platforms: Vec<String>,
    would_run: bool,
    reason: String,
}

/// Full hook plan document for JSON output
#[derive(Debug, Serialize)]
struct HookPlan {
    hooks_dir: std::path::PathBuf,
    platform: String,
    hooks: Vec<HookPlanEntry>,
}

#[must_use]
fn hook_mode_name(mode: HookMode) -> &'static str {
    match mode {
        HookMode::Always => "always",
        HookMode::Once => "once",
        HookMode::OnChange => "onchange",
    }
}

fn stage_rank(stage: &str) -> u8 {
    match stage {
        "pre" => 0,
        _ => 1,
    }
}

/// Render a hook's script or command body following the template rules
fn hook_plan_content(
    hook: &guisu_engine::hooks::config::Hook,
    source_dir: &Path,
    bodies: &HookBodies,
) -> String {
    if let Some(cmd) = &hook.cmd {
        return match bodies.render(cmd) {
            Ok(rendered) => rendered,
            Err(error) => {
                tracing::warn!(
                    hook = %hook.name,
                    kind = "cmd",
                    "Failed to render hook command template: {error}"
                );
                cmd.clone()
            }
        };
    }

    let Some(script) = &hook.script else {
        return String::new();
    };

    let raw = match &hook.script_content {
        Some(content) => content.clone(),
        None => std::fs::read_to_string(source_dir.join(script)).unwrap_or_default(),
    };

    render_script_body(script, &raw, &|content| bodies.render(content))
}

/// Build deterministic plan entries sorted by stage, order, and name
fn build_hook_plan_entries(
    collections: &guisu_engine::hooks::HookCollections,
    state: &HookState,
    source_dir: &Path,
    config: &Config,
) -> Result<Vec<HookPlanEntry>> {
    let platform = CURRENT_PLATFORM.os.as_str();
    let bodies = HookBodies::new(source_dir, config)?;

    let mut entries = Vec::new();
    let stages: [(&'static str, &[guisu_engine::hooks::Hook]); 2] =
        [("pre", &collections.pre), ("post", &collections.post)];
    for (stage, hooks) in stages {
        for hook in hooks {
            let would_run_now = will_run(hook, platform, &state.once_executed);
            let (would_run, reason) = if !would_run_now {
                if hook.should_run_on(platform) {
                    (false, "skipped: mode=once already executed".to_owned())
                } else {
                    (false, "skipped: platform mismatch".to_owned())
                }
            } else if hook.mode == HookMode::OnChange {
                let content = hook_plan_content(hook, source_dir, &bodies);
                let current_hash = guisu_engine::hash_content(content.as_bytes());
                match state.onchange_hashes.get(hook.name.as_str()) {
                    Some(stored) if stored == &current_hash => {
                        (false, "skipped (unchanged)".to_owned())
                    }
                    Some(_) | None => (true, "would run (content changed)".to_owned()),
                }
            } else {
                (true, "would run".to_owned())
            };

            entries.push(HookPlanEntry {
                stage,
                name: hook.name.as_str().to_owned(),
                order: hook.order,
                mode: hook_mode_name(hook.mode),
                platforms: hook.platforms.clone(),
                would_run,
                reason,
            });
        }
    }

    entries.sort_by(|left, right| {
        stage_rank(left.stage)
            .cmp(&stage_rank(right.stage))
            .then_with(|| left.order.cmp(&right.order))
            .then_with(|| left.name.cmp(&right.name))
    });

    Ok(entries)
}

fn format_hook_plan_simple(source_dir: &Path, platform: &str, entries: &[HookPlanEntry]) -> String {
    use std::fmt::Write;

    let mut output = String::new();
    let _ = writeln!(
        output,
        "Hooks directory: {}",
        source_dir.hooks_dir().display()
    );
    let _ = writeln!(output, "Platform: {platform}");

    if entries.is_empty() {
        let _ = writeln!(output, "No hooks configured.");
    } else {
        for entry in entries {
            let platforms = if entry.platforms.is_empty() {
                "all".to_owned()
            } else {
                entry.platforms.join(",")
            };
            let _ = writeln!(
                output,
                "  [{}] {} (order: {}, mode: {}, platforms: {}): {}",
                entry.stage, entry.name, entry.order, entry.mode, platforms, entry.reason
            );
        }
    }

    output.trim_end_matches('\n').to_owned()
}

fn format_hook_plan_json(
    source_dir: &Path,
    platform: &str,
    entries: &[HookPlanEntry],
) -> Result<String> {
    let plan = HookPlan {
        hooks_dir: source_dir.hooks_dir(),
        platform: platform.to_owned(),
        hooks: entries.to_vec(),
    };
    serde_json::to_string_pretty(&plan).context("Failed to serialize hook plan")
}

/// Show which hooks would run and why without executing them
///
/// Reads hooks for the current platform and the persisted hook state,
/// renders hook bodies for `mode=onchange` comparison, and reports each
/// hook's planned status. No hook is executed and no state is written.
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - Loading hook state fails
/// - Hook template rendering setup fails
/// - JSON serialization fails
pub fn run_plan(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
    format: &str,
) -> Result<()> {
    let platform = CURRENT_PLATFORM.os.as_str();
    let loader = HookLoader::current_platform(source_dir);
    let collections = loader
        .load_if_exists()
        .context("Failed to load hooks")?
        .unwrap_or_default();

    let mut persistence = HookStatePersistence::new(db);
    let state = persistence.load()?;

    let entries = build_hook_plan_entries(&collections, &state, source_dir, config)?;

    let output = if format == "json" {
        format_hook_plan_json(source_dir, platform, &entries)?
    } else {
        format_hook_plan_simple(source_dir, platform, &entries)
    };
    println!("{output}");

    Ok(())
}

/// Check hook configuration status
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - Database operations fail (loading state)
/// - Checking for changes in hooks directory fails
/// - JSON serialization fails (when format is "json")
pub fn run_check(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
    format: &str,
) -> Result<()> {
    let is_tty = std::io::stdout().is_terminal();
    let use_nerd_fonts = config.ui.icons.should_show_icons(is_tty);
    // Load hooks using HookLoader
    let loader = HookLoader::current_platform(source_dir);

    let Some(collections) = loader.load_if_exists().context("Failed to load hooks")? else {
        println!("{}", "No hooks directory found.".yellow());
        return Ok(());
    };

    // Load state from database (using provided database)
    let mut persistence = HookStatePersistence::new(db);
    let state = persistence.load()?;

    let hooks_dir = source_dir.hooks_dir();
    let has_changed = state.has_changed(&hooks_dir)?;
    let platform = CURRENT_PLATFORM.os.as_str();

    if format == "json" {
        let json = serde_json::json!({
            "hooks_dir": hooks_dir,
            "platform": platform,
            "has_changed": has_changed,
            "last_executed": state.last_executed,
            "total_hooks": collections.total(),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!("Hooks directory: {}", hooks_dir.display().cyan());
        println!("Platform: {}", platform.cyan());
        println!();

        if has_changed {
            println!(
                "{} {}",
                StatusIcon::Warning.get(use_nerd_fonts),
                "Hooks have changed since last execution".yellow().bold()
            );
            println!("Run {} to execute hooks", "guisu hooks run".cyan());
        } else {
            println!(
                "{} {}",
                StatusIcon::Success.get(use_nerd_fonts),
                "Hooks are up to date".green()
            );
        }

        let total_hooks = collections.total();

        println!("\nTotal hooks: {total_hooks}");
        println!("  Pre: {}", collections.pre.len());
        println!("  Post: {}", collections.post.len());
    }

    Ok(())
}

/// Show detailed information about a specific hook
///
/// # Errors
///
/// Returns an error if loading hooks from the hooks directory fails
pub fn run_show(source_dir: &Path, config: &Config, hook_name: &str) -> Result<()> {
    let is_tty = std::io::stdout().is_terminal();
    let use_nerd_fonts = config.ui.icons.should_show_icons(is_tty);

    let collections = load_hooks_or_return(source_dir)?;

    let hook = collections
        .pre
        .iter()
        .chain(collections.post.iter())
        .find(|h| h.name.as_str() == hook_name);

    if let Some(hook) = hook {
        let stage = determine_hook_stage(&collections, hook_name);

        display_basic_hook_info(hook, stage);
        display_platform_info(hook);
        display_hook_settings(hook);
        display_script_or_command(hook, source_dir, config);
        display_environment_variables(hook);

        println!();
    } else {
        display_hook_not_found(hook_name, use_nerd_fonts);
    }

    Ok(())
}

/// Load hooks from directory or return early if directory doesn't exist
fn load_hooks_or_return(source_dir: &Path) -> Result<guisu_engine::hooks::HookCollections> {
    let loader = HookLoader::current_platform(source_dir);

    let Some(collections) = loader.load_if_exists().context("Failed to load hooks")? else {
        println!("{}", "No hooks directory found.".yellow());
        return Ok(guisu_engine::hooks::HookCollections::default());
    };

    Ok(collections)
}

/// Determine whether hook is in pre or post stage
fn determine_hook_stage(
    collections: &guisu_engine::hooks::HookCollections,
    hook_name: &str,
) -> &'static str {
    if collections.pre.iter().any(|h| h.name.as_str() == hook_name) {
        "pre"
    } else {
        "post"
    }
}

/// Display basic hook information (name, stage, order, mode)
fn display_basic_hook_info(hook: &guisu_engine::hooks::config::Hook, stage: &str) {
    println!();
    println!("{} {}", "Hook:".bold(), hook.name.cyan());
    println!("{} {}", "Stage:".bold(), stage);
    println!("{} {}", "Order:".bold(), hook.order);
    println!("{} {:?}", "Mode:".bold(), hook.mode);
}

/// Display platform compatibility information
fn display_platform_info(hook: &guisu_engine::hooks::config::Hook) {
    if hook.platforms.is_empty() {
        println!("{} All platforms", "Platforms:".bold());
    } else {
        println!(
            "{} {}",
            "Platforms:".bold(),
            hook.platforms
                .iter()
                .map(|p| format!("{p:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

/// Display command or script content
fn display_script_or_command(
    hook: &guisu_engine::hooks::config::Hook,
    source_dir: &Path,
    config: &Config,
) {
    if let Some(ref cmd) = hook.cmd {
        println!("{} {}", "Command:".bold(), cmd);
    } else if let Some(ref script) = hook.script {
        println!("{} {}", "Script:".bold(), script);

        let script_path = source_dir.join(script);

        if script_path.exists()
            && let Ok(content) = std::fs::read_to_string(&script_path)
        {
            display_script_file_content(&script_path, &content, source_dir, config);
        }
    }
}

/// Display the content of a script file (with template rendering if needed)
fn display_script_file_content(
    script_path: &Path,
    content: &str,
    source_dir: &Path,
    config: &Config,
) {
    let is_template = script_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "j2");

    let display_content = if is_template {
        render_template_or_show_error(content, source_dir, config)
    } else {
        content.to_owned()
    };

    println!("\n{}", "Script content:".bold());
    if is_template {
        println!("{}", "(rendered from template)".dimmed());
    }
    println!("{}", "─".repeat(60).dimmed());
    println!("{}", display_content.dimmed());
    println!("{}", "─".repeat(60).dimmed());
}

/// Render template content or return error message with raw template
fn render_template_or_show_error(content: &str, source_dir: &Path, config: &Config) -> String {
    match HookBodies::new(source_dir, config) {
        Ok(bodies) => match bodies.render(content) {
            Ok(rendered) => rendered,
            Err(e) => format!("Template rendering failed: {e}\n\nRaw template:\n{content}"),
        },
        Err(e) => format!("Failed to create template engine: {e}\n\nRaw template:\n{content}"),
    }
}

/// Display environment variables
fn display_environment_variables(hook: &guisu_engine::hooks::config::Hook) {
    if !hook.env.is_empty() {
        println!("\n{}", "Environment variables:".bold());
        for (key, value) in &hook.env {
            println!("  {} = {}", key.cyan(), value);
        }
    }
}

/// Display timeout and failfast settings
fn display_hook_settings(hook: &guisu_engine::hooks::config::Hook) {
    // Only display timeout if it's set (non-zero)
    if hook.timeout > 0 {
        println!("{} {} seconds", "Timeout:".bold(), hook.timeout);
    }

    println!("{} {}", "Failfast:".bold(), hook.failfast);
}

/// Display message when hook is not found
fn display_hook_not_found(hook_name: &str, use_nerd_fonts: bool) {
    println!(
        "{} {}",
        StatusIcon::Warning.get(use_nerd_fonts),
        format!("Hook '{hook_name}' not found.").yellow()
    );
    println!(
        "\nUse {} to list all available hooks.",
        "guisu hooks list".cyan()
    );
}

/// Handle a hook stage during apply (auto-run if hooks changed).
///
/// Shared body for [`handle_hooks_pre`] / [`handle_hooks_post`] — the two
/// used to be separate copies that drifted only in their stage name.
fn handle_hooks_stage(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
    hook_stage: HookStage,
) -> Result<StageOutcome> {
    // Load hooks using HookLoader
    let loader = HookLoader::current_platform(source_dir);

    let Some(collections) = loader.load_if_exists().context("Failed to load hooks")? else {
        tracing::debug!("No hooks directory found, skipping");
        return Ok(StageOutcome::default());
    };

    let stage_hooks = match hook_stage {
        HookStage::Pre => &collections.pre,
        HookStage::Post => &collections.post,
    };
    if stage_hooks.is_empty() {
        tracing::debug!(stage = hook_stage.name(), "No hooks configured, skipping");
        return Ok(StageOutcome::default());
    }

    // Load persistent state for hook execution tracking (using provided database)
    let mut persistence = HookStatePersistence::new(db);
    let mut state = persistence.load()?;

    // Which hooks will actually run: platform-compatible and not a
    // already-executed `mode=once`. `mode=onchange` needs template
    // rendering, which the executor decides; selection defers to it.
    let platform = guisu_core::platform::CURRENT_PLATFORM.os.as_str();
    let active_count = stage_hooks
        .iter()
        .filter(|h| will_run(h, platform, &state.once_executed))
        .count();

    let mut outcome = StageOutcome::default();

    // Only run hooks if there are active ones, but always update state
    if active_count > 0 {
        // Create hook runner with builder pattern and run the stage.
        // Pass persistent state to respect mode=once and mode=onchange.
        let runner = HookRunner::builder(&collections, source_dir)
            .template_renderer(HookBodies::new(source_dir, config)?)
            .persistent_state(state.once_executed.clone(), state.onchange_hashes.clone())
            .build();
        outcome = runner.run_stage(hook_stage)?;

        // Get newly executed hooks and merge with state
        merge_runner_state(&runner, &mut state);
    }

    // Always update state in database, even if no hooks ran
    // This marks the hooks directory as "checked" and prevents repeated warnings
    state.update_with_collections(loader.hooks_dir(), collections)?;
    persistence.save(&state)?;

    Ok(outcome)
}

/// Fold the runner's execution records into the persisted hook state.
///
/// Shared by `execute_and_persist` (`guisu hooks run`) and
/// `handle_hooks_stage` (apply), which previously repeated the same three
/// merge loops.
fn merge_runner_state<R: ScriptRenderer + Sync>(runner: &HookRunner<'_, R>, state: &mut HookState) {
    let mut once_executed: Vec<_> = runner.get_once_executed().into_iter().collect();
    once_executed.sort();
    for hook_name in once_executed {
        state.mark_executed_once(hook_name);
    }

    let mut onchange_hashes: Vec<_> = runner.get_onchange_hashes().into_iter().collect();
    onchange_hashes.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (hook_name, content_hash) in onchange_hashes {
        state.update_onchange_hash(hook_name, content_hash);
    }

    let mut onchange_rendered: Vec<_> = runner.get_onchange_rendered().into_iter().collect();
    onchange_rendered.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (hook_name, rendered_content) in onchange_rendered {
        state.update_onchange_rendered(hook_name, rendered_content);
    }
}

/// Handle hooks before apply.
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - Database operations fail (loading or saving state)
/// - Template engine creation fails
///
/// A hook that fails is reported through the returned [`StageOutcome`],
/// not as an error.
pub fn handle_hooks_pre(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
) -> Result<StageOutcome> {
    handle_hooks_stage(source_dir, config, db, HookStage::Pre)
}

/// Handle hooks after apply.
///
/// # Errors
///
/// Returns an error if:
/// - Loading hooks from the hooks directory fails
/// - Database operations fail (loading or saving state)
/// - Template engine creation fails
///
/// A hook that fails is reported through the returned [`StageOutcome`],
/// not as an error.
pub fn handle_hooks_post(
    source_dir: &Path,
    config: &Config,
    db: &mut dyn PersistentState,
) -> Result<StageOutcome> {
    handle_hooks_stage(source_dir, config, db, HookStage::Post)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #![expect(
        clippy::indexing_slicing,
        reason = "tests index known JSON fixture keys"
    )]
    use super::*;
    use guisu_engine::state::HookState;
    use std::fs;
    use tempfile::TempDir;

    /// Helper to create a basic test directory with hooks
    fn setup_hooks_test_env() -> (TempDir, Config) {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();

        // Create hooks directory structure
        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::create_dir_all(hooks_dir.join("post")).unwrap();

        // Create pre hooks
        fs::write(
            hooks_dir.join("pre/10-setup.toml"),
            r#"
name = "setup"
cmd = "echo setup"
order = 10
"#,
        )
        .unwrap();

        fs::write(
            hooks_dir.join("pre/20-install.toml"),
            r#"
name = "install"
cmd = "echo install"
order = 20
"#,
        )
        .unwrap();

        // Create post hooks
        fs::write(
            hooks_dir.join("post/90-cleanup.toml"),
            r#"
name = "cleanup"
cmd = "echo cleanup"
order = 90
"#,
        )
        .unwrap();

        let config = Config::default();
        (temp, config)
    }

    #[test]
    fn test_run_list_no_hooks_directory() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();

        // No .guisu/hooks directory
        let result = run_list(source_dir, &config, "simple");
        assert!(result.is_ok(), "Should succeed with no hooks directory");
    }

    #[test]
    fn test_run_list_empty_hooks() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();

        // Create empty hooks directory
        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::create_dir_all(hooks_dir.join("post")).unwrap();

        let config = Config::default();

        let result = run_list(source_dir, &config, "simple");
        assert!(result.is_ok(), "Should handle empty hooks directory");
    }

    #[test]
    fn test_run_list_simple_format() {
        let (temp, config) = setup_hooks_test_env();
        let source_dir = temp.path();

        let result = run_list(source_dir, &config, "simple");
        assert!(
            result.is_ok(),
            "Should list hooks in simple format: {result:?}"
        );
    }

    #[test]
    fn test_run_list_json_format() {
        let (temp, config) = setup_hooks_test_env();
        let source_dir = temp.path();

        let result = run_list(source_dir, &config, "json");
        assert!(
            result.is_ok(),
            "Should list hooks in JSON format: {result:?}"
        );
    }

    #[test]
    fn test_run_list_with_platform_filtering() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();

        // Create hook that only runs on Linux
        fs::write(
            hooks_dir.join("pre/linux-only.toml"),
            r#"
name = "linux-only"
cmd = "echo linux"
platforms = ["linux"]
"#,
        )
        .unwrap();

        // Create hook that runs on all platforms
        fs::write(
            hooks_dir.join("pre/all-platforms.toml"),
            r#"
name = "all-platforms"
cmd = "echo all"
"#,
        )
        .unwrap();

        let config = Config::default();

        // Both formats should handle platform filtering
        let result_simple = run_list(source_dir, &config, "simple");
        assert!(
            result_simple.is_ok(),
            "Simple format should handle platform filtering"
        );

        let result_json = run_list(source_dir, &config, "json");
        assert!(
            result_json.is_ok(),
            "JSON format should handle platform filtering"
        );
    }

    #[test]
    fn test_run_list_with_multiple_hooks() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::create_dir_all(hooks_dir.join("post")).unwrap();

        // Create multiple pre hooks
        for i in 1..=5 {
            fs::write(
                hooks_dir.join(format!("pre/hook{i}.toml")),
                format!(
                    r#"
name = "hook{}"
cmd = "echo {}"
order = {}
"#,
                    i,
                    i,
                    i * 10
                ),
            )
            .unwrap();
        }

        // Create multiple post hooks
        for i in 1..=3 {
            fs::write(
                hooks_dir.join(format!("post/post{i}.toml")),
                format!(
                    r#"
name = "post{}"
cmd = "echo post {}"
order = {}
"#,
                    i,
                    i,
                    i * 10
                ),
            )
            .unwrap();
        }

        let config = Config::default();

        let result = run_list(source_dir, &config, "json");
        assert!(result.is_ok(), "Should handle multiple hooks");
    }

    #[test]
    fn test_run_list_with_invalid_toml() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();

        // Create invalid TOML file
        fs::write(hooks_dir.join("pre/invalid.toml"), "invalid toml {{{").unwrap();

        let config = Config::default();

        let result = run_list(source_dir, &config, "simple");
        assert!(result.is_err(), "Should fail with invalid TOML");
    }

    #[test]
    fn test_run_list_unknown_format() {
        let (temp, config) = setup_hooks_test_env();
        let source_dir = temp.path();

        // Unknown format should default to simple format
        let result = run_list(source_dir, &config, "unknown");
        assert!(
            result.is_ok(),
            "Should default to simple format for unknown format"
        );
    }

    /// `guisu hooks run <name>` must persist `last_collections` so that
    /// subsequent `guisu status`/`guisu diff` can compare current hook
    /// definitions against the last run. Without this, every hook is
    /// reported as Latent after a successful `hooks run`.
    ///
    /// Regression test for: status showing [L] for already-run `mode=once` hook.
    #[test]
    fn test_hooks_run_persists_last_collections() {
        use guisu_engine::state::{HookStatePersistence, RedbPersistentState};

        let (temp, config) = setup_hooks_test_env();
        let source_dir = temp.path();

        // Use a hook whose cmd is a no-op so execution succeeds without side effects.
        let hooks_dir = source_dir.hooks_dir();
        fs::write(
            hooks_dir.join("pre/05-noop.toml"),
            r#"
name = "noop"
cmd = "true"
order = 5
mode = "once"
"#,
        )
        .unwrap();

        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        run_hooks(source_dir, &config, &mut db, true, Some("noop")).unwrap();

        let mut persistence = HookStatePersistence::new(&mut db);
        let state = persistence.load().unwrap();

        assert!(
            state.last_collections.is_some(),
            "hooks run must persist last_collections so `status` can mark hooks Steady"
        );
        assert!(
            state.once_executed.contains("noop"),
            "mode=once hook should be recorded as executed"
        );
    }

    /// A hook script that exits non-zero fails the command, but quietly:
    /// the script reported the failure itself, so guisu only flips the
    /// exit code.
    #[cfg(unix)]
    #[test]
    fn test_run_hooks_fails_silently_when_script_fails() {
        use guisu_engine::state::{HookStatePersistence, RedbPersistentState};

        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::write(
            hooks_dir.join("pre/fail.sh"),
            "#!/bin/sh\necho 'the script says it failed'\nexit 1\n",
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/10-fail.toml"),
            r#"
name = "fail"
script = "fail.sh"
order = 10
mode = "once"
"#,
        )
        .unwrap();

        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let error = run_hooks(source_dir, &config, &mut db, true, Some("fail")).unwrap_err();

        assert!(
            error.downcast_ref::<SilentFailure>().is_some(),
            "a failing hook script must fail the command silently; got {error}"
        );

        let mut persistence = HookStatePersistence::new(&mut db);
        let state = persistence.load().unwrap();
        assert!(
            !state.once_executed.contains("fail"),
            "a failed hook must not be recorded as executed"
        );
    }

    /// A hook that cannot run at all produced no output of its own, so
    /// the framework reports it.
    #[test]
    fn test_run_hooks_reports_hook_that_cannot_run() {
        use guisu_engine::state::RedbPersistentState;

        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::write(
            hooks_dir.join("pre/10-missing.toml"),
            r#"
name = "missing"
script = "missing.sh"
order = 10
"#,
        )
        .unwrap();

        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let error = run_hooks(source_dir, &config, &mut db, true, Some("missing")).unwrap_err();

        assert!(
            error.downcast_ref::<SilentFailure>().is_none(),
            "a hook that cannot run must be reported"
        );
        assert!(
            error.to_string().contains("missing.sh"),
            "the error should name the missing script; got {error}"
        );
    }

    /// When a stage has both kinds of failure, the framework reports the
    /// one it has to report and stays quiet about the script failure.
    #[cfg(unix)]
    #[test]
    fn test_run_hooks_reports_only_the_framework_failure() {
        use guisu_engine::state::RedbPersistentState;

        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();

        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre")).unwrap();
        fs::write(
            hooks_dir.join("pre/fail.sh"),
            "#!/bin/sh\necho 'the script says it failed'\nexit 1\n",
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/10-fail.toml"),
            r#"
name = "fail"
script = "fail.sh"
order = 10
failfast = false
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/20-missing.toml"),
            r#"
name = "missing"
script = "missing.sh"
order = 20
failfast = false
"#,
        )
        .unwrap();

        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let error = run_hooks(source_dir, &config, &mut db, true, None).unwrap_err();

        assert!(
            error.downcast_ref::<SilentFailure>().is_none(),
            "a hook that cannot run must be reported"
        );
        assert!(
            error.to_string().contains("missing.sh"),
            "the error should name the missing script; got {error}"
        );
        assert!(
            !error.to_string().contains("fail.sh"),
            "the script failure must stay silent; got {error}"
        );
    }

    fn plan_entry<'a>(entries: &'a [HookPlanEntry], name: &str) -> &'a HookPlanEntry {
        entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("missing plan entry for {name}"))
    }

    fn write_plan_hooks(source_dir: &Path) {
        let hooks_dir = source_dir.hooks_dir();
        fs::create_dir_all(hooks_dir.join("pre/scripts")).unwrap();
        fs::create_dir_all(hooks_dir.join("post")).unwrap();

        let other_platform = if CURRENT_PLATFORM.os.as_str() == "darwin" {
            "linux"
        } else {
            "darwin"
        };

        fs::write(
            hooks_dir.join("pre/10-always.toml"),
            r#"
name = "always-hook"
cmd = "touch plan-marker-created"
order = 10
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/20-once.toml"),
            r#"
name = "once-hook"
cmd = "touch once-marker"
order = 20
mode = "once"
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/30-other.toml"),
            format!(
                "name = \"other-platform\"\ncmd = \"touch other-marker\"\norder = 30\nplatforms = [\"{other_platform}\"]\n"
            ),
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/40-cmd-unchanged.toml"),
            r#"
name = "cmd-unchanged"
cmd = "echo {{ guisu.rootEntry }}"
order = 40
mode = "onchange"
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/50-cmd-changed.toml"),
            r#"
name = "cmd-changed"
cmd = "echo changed-{{ guisu.rootEntry }}"
order = 50
mode = "onchange"
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/60-cmd-first.toml"),
            r#"
name = "cmd-first"
cmd = "echo first-{{ guisu.rootEntry }}"
order = 60
mode = "onchange"
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/70-script.toml"),
            r#"
name = "script-unchanged"
script = "scripts/echo.sh"
order = 70
mode = "onchange"
"#,
        )
        .unwrap();
        fs::write(
            hooks_dir.join("pre/scripts/echo.sh.j2"),
            "#!/bin/sh\necho {{ guisu.rootEntry }}\n",
        )
        .unwrap();
        fs::write(
            hooks_dir.join("post/05-post.toml"),
            r#"
name = "post-hook"
cmd = "true"
order = 5
"#,
        )
        .unwrap();
    }

    fn plan_fixture_state() -> HookState {
        let mut state = HookState::new();
        state.mark_executed_once("once-hook".to_owned());
        state.update_onchange_hash(
            "cmd-unchanged".to_owned(),
            guisu_engine::hash_content(b"echo home"),
        );
        state.update_onchange_hash(
            "cmd-changed".to_owned(),
            guisu_engine::hash_content(b"old command content"),
        );
        state.update_onchange_hash(
            "script-unchanged".to_owned(),
            guisu_engine::hash_content(b"#!/bin/sh\necho home\n"),
        );
        state
    }

    #[test]
    fn test_build_hook_plan_entries_statuses_and_order() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();
        write_plan_hooks(source_dir);
        let state = plan_fixture_state();

        let collections = HookLoader::current_platform(source_dir).load().unwrap();
        let entries = build_hook_plan_entries(&collections, &state, source_dir, &config).unwrap();

        assert_eq!(entries.len(), 8, "all hooks should be reported");
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec![
                "always-hook",
                "once-hook",
                "other-platform",
                "cmd-unchanged",
                "cmd-changed",
                "cmd-first",
                "script-unchanged",
                "post-hook",
            ],
            "entries must sort by stage, order, and name"
        );

        let always = plan_entry(&entries, "always-hook");
        assert!(always.would_run);
        assert_eq!(always.reason, "would run");

        let once = plan_entry(&entries, "once-hook");
        assert!(!once.would_run);
        assert_eq!(once.reason, "skipped: mode=once already executed");

        let other = plan_entry(&entries, "other-platform");
        assert!(!other.would_run);
        assert_eq!(other.reason, "skipped: platform mismatch");

        let unchanged = plan_entry(&entries, "cmd-unchanged");
        assert!(!unchanged.would_run);
        assert_eq!(unchanged.reason, "skipped (unchanged)");

        let changed = plan_entry(&entries, "cmd-changed");
        assert!(changed.would_run);
        assert_eq!(changed.reason, "would run (content changed)");

        let first_run = plan_entry(&entries, "cmd-first");
        assert!(first_run.would_run);
        assert_eq!(first_run.reason, "would run (content changed)");

        let script = plan_entry(&entries, "script-unchanged");
        assert!(!script.would_run);
        assert_eq!(script.reason, "skipped (unchanged)");

        let post = plan_entry(&entries, "post-hook");
        assert!(post.would_run);
        assert_eq!(post.stage, "post");
    }

    #[test]
    fn test_hook_plan_simple_and_json_output() {
        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();
        write_plan_hooks(source_dir);
        let state = plan_fixture_state();
        let collections = HookLoader::current_platform(source_dir).load().unwrap();
        let entries = build_hook_plan_entries(&collections, &state, source_dir, &config).unwrap();

        let simple = format_hook_plan_simple(source_dir, CURRENT_PLATFORM.os.as_str(), &entries);
        assert!(
            simple
                .contains("[pre] always-hook (order: 10, mode: always, platforms: all): would run"),
            "simple output should include fields and status: {simple}"
        );
        assert!(
            simple.contains("skipped: mode=once already executed"),
            "simple output should include skip reason: {simple}"
        );

        let json =
            format_hook_plan_json(source_dir, CURRENT_PLATFORM.os.as_str(), &entries).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["platform"], CURRENT_PLATFORM.os.as_str());
        let hooks = parsed["hooks"].as_array().unwrap();
        assert_eq!(hooks.len(), entries.len());
        let first = hooks.first().unwrap();
        assert_eq!(first["stage"], "pre");
        assert_eq!(first["name"], "always-hook");
        assert_eq!(first["order"], 10);
        assert_eq!(first["mode"], "always");
        assert_eq!(first["platforms"], serde_json::json!([]));
        assert_eq!(first["would_run"], true);
        assert_eq!(first["reason"], "would run");
    }

    #[test]
    fn test_run_plan_does_not_execute_or_mutate_state() {
        use guisu_engine::state::{HookStatePersistence, RedbPersistentState};

        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();
        write_plan_hooks(source_dir);
        let state = plan_fixture_state();

        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();
        {
            let mut persistence = HookStatePersistence::new(&mut db);
            persistence.save(&state).unwrap();
        }

        run_plan(source_dir, &config, &mut db, "simple").unwrap();
        run_plan(source_dir, &config, &mut db, "json").unwrap();

        assert!(
            !source_dir.join("plan-marker-created").exists(),
            "plan must not execute hook commands"
        );
        assert!(
            !source_dir.join("once-marker").exists(),
            "plan must not execute mode=once hook commands"
        );
        assert!(
            !source_dir.join("other-marker").exists(),
            "plan must not execute skipped hook commands"
        );

        let mut persistence = HookStatePersistence::new(&mut db);
        let after = persistence.load().unwrap();
        assert_eq!(after, state, "plan must not mutate hook state");
    }

    #[test]
    fn test_run_plan_no_hooks_directory() {
        use guisu_engine::state::RedbPersistentState;

        let temp = TempDir::new().unwrap();
        let source_dir = temp.path();
        let config = Config::default();
        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        run_plan(source_dir, &config, &mut db, "simple").unwrap();
        run_plan(source_dir, &config, &mut db, "json").unwrap();
    }
}
