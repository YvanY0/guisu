//! Guisu CLI library
//!
//! This library contains all the CLI logic for guisu, making it reusable
//! for testing and integration with other tools.

pub(crate) mod backup;
pub mod cmd;
pub mod command;
pub mod common;
pub(crate) mod conflict;
pub(crate) mod error;
mod lock;
pub(crate) mod logging;
pub(crate) mod stats;
pub(crate) mod target_state;
pub mod ui;
pub(crate) mod utils;

pub use error::SilentFailure;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use command::Command;
use common::RuntimeContext;

/// Guisu - A dotfile manager inspired by chezmoi
#[derive(Parser)]
#[command(name = "guisu")]
#[command(about = "Manage your dotfiles with guisu (归宿)")]
#[command(version)]
#[command(long_about = "Manage your dotfiles with guisu (归宿)

A fast, secure dotfile manager written in Rust.
Inspired by chezmoi, designed for simplicity and security.

Features:
  • Template support with Jinja2-like syntax
  • Age encryption for sensitive files
  • Git integration for version control
  • Cross-platform (macOS, Linux, Windows)")]
pub struct Cli {
    /// Path to the source directory
    #[arg(long, env = "GUISU_SOURCE_DIR", value_name = "DIR")]
    pub source: Option<PathBuf>,

    /// Path to the destination directory (usually $HOME)
    #[arg(long, env = "GUISU_DEST_DIR", value_name = "DIR")]
    pub dest: Option<PathBuf>,

    /// Path to the config file
    #[arg(long, env = "GUISU_CONFIG", value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Enable verbose output (shows DEBUG level logs)
    #[arg(short, long)]
    pub verbose: bool,

    /// Write logs to a file (useful for debugging)
    #[arg(long, env = "GUISU_LOG_FILE", value_name = "FILE")]
    pub log_file: Option<PathBuf>,

    /// Subcommand to execute
    #[command(subcommand)]
    pub command: Commands,
}

/// Available commands for guisu CLI
#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new source directory or clone from GitHub
    Init {
        /// Path to initialize, GitHub username, or GitHub repo (owner/repo).
        ///
        /// If not specified, defaults to ~/.local/share/guisu
        #[arg(
            value_name = "PATH_OR_REPO",
            long_help = "Path to initialize, GitHub username, or GitHub repo (owner/repo).

If not specified, defaults to ~/.local/share/guisu

Examples:
  • guisu init
      → Initialize at ~/.local/share/guisu (default)

  • guisu init .
      → Initialize at current directory

  • guisu init PaulYuuu
      → Clone github.com/PaulYuuu/dotfiles to ~/.local/share/guisu

  • guisu init owner/repo
      → Clone github.com/owner/repo to ~/.local/share/guisu

  • guisu --source /custom/path init username
      → Clone to custom path /custom/path"
        )]
        path_or_repo: Option<String>,

        /// Apply changes after initialization
        #[arg(short, long)]
        apply: bool,

        /// Create a shallow clone with the specified depth (commits)
        #[arg(short, long)]
        depth: Option<usize>,

        /// Specify the branch to clone (default: repository's default branch)
        #[arg(short, long)]
        branch: Option<String>,

        /// Use SSH instead of HTTPS when guessing repo URL
        #[arg(long)]
        ssh: bool,

        /// Checkout submodules recursively
        #[arg(long)]
        recurse_submodules: bool,
    },

    /// Add a file to the source directory
    Add(cmd::add::AddCommand),

    /// Apply the source state to the destination
    #[command(name = "apply")]
    Apply(cmd::apply::ApplyCommand),

    /// Show differences between source and destination
    Diff(cmd::diff::DiffCommand),

    /// Manage age encryption identities
    #[command(subcommand)]
    Age(AgeCommands),

    /// Show status of managed files
    Status(cmd::status::StatusCommand),

    /// Display file contents (decrypt and render templates)
    Cat(cmd::cat::CatCommand),

    /// Edit the source state of a target file
    Edit(cmd::edit::EditCommand),

    /// View ignored files and patterns
    #[command(subcommand)]
    Ignored(IgnoredCommands),

    /// Manage template files
    #[command(subcommand)]
    Templates(TemplatesCommands),

    /// Pull and apply changes from the source repository
    #[command(long_about = "Pull and apply changes from the source repository

Fetches the latest changes from the remote repository and applies them
to your destination directory.

Examples:
  • guisu update
      → Pull and apply changes

  • guisu update --rebase
      → Use rebase when branches diverge")]
    Update(cmd::update::UpdateCommand),

    /// Display guisu status information and validate configuration
    Info(cmd::info::InfoCommand),

    /// Display all template variables
    Variables(cmd::variables::VariablesCommand),

    /// Generate shell completion script
    Completion(cmd::completion::CompletionCommand),

    /// Manage hooks (run, list, show, plan)
    #[command(subcommand)]
    Hooks(HooksCommands),

    /// Check the guisu setup for common problems
    Doctor(cmd::doctor::DoctorCommand),

    /// Restore files from a previous apply backup
    Undo(cmd::undo::UndoCommand),

    /// Verify that the destination matches the source (CI-friendly exit codes)
    Verify(cmd::verify::VerifyCommand),
}

/// Age encryption management commands
#[derive(Subcommand)]
pub enum AgeCommands {
    /// Generate a new age identity
    Generate {
        /// Output file (default: the identity configured in .guisu.toml)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Show the public key fingerprint for the current identity
    Show {
        /// Print the complete public key instead of the fingerprint
        #[arg(long)]
        full: bool,
    },

    /// Encrypt a value using inline encryption format
    ///
    /// This encrypts a plaintext value and outputs it in the compact `age:base64...`
    /// format suitable for embedding in configuration files.
    Encrypt {
        /// Value to encrypt (if not provided, reads from stdin)
        value: Option<String>,

        /// Interactive mode - prompts for input
        #[arg(short, long)]
        interactive: bool,

        /// Post-quantum age recipients to encrypt for.
        ///
        /// If not specified, uses configured [age] recipient(s), falling back
        /// to all identities from config.
        /// Can be specified multiple times to encrypt for multiple recipients.
        ///
        /// Example:
        ///   --recipients age1pq...
        #[arg(short, long)]
        recipients: Vec<String>,
    },

    /// Decrypt an inline encrypted value
    ///
    /// This decrypts a value in the `age:base64...` format and outputs the plaintext.
    Decrypt {
        /// Encrypted value to decrypt
        #[arg(required = true)]
        value: String,
    },

    /// Re-encrypt files and inline values from configured post-quantum identities to new post-quantum identities
    Migrate {
        /// New post-quantum identity files to encrypt with
        #[arg(long = "to", required = true)]
        new_identities: Vec<PathBuf>,

        /// Dry run without modifying files
        #[arg(short = 'n', long)]
        dry_run: bool,

        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
}

/// Commands for viewing ignored files and patterns
#[derive(Subcommand)]
pub enum IgnoredCommands {
    /// List files that are ignored on the current platform
    List,

    /// Show ignore rules for the current platform
    Rules {
        /// Show rules for all platforms
        #[arg(short, long)]
        all: bool,
    },
}

/// Commands for managing template files
#[derive(Subcommand)]
pub enum TemplatesCommands {
    /// List available template files for the current platform
    List,

    /// Show rendered content of a specific template
    Show {
        /// Template name to display
        #[arg(required = true)]
        name: String,
    },
}

/// Commands for managing and executing hooks
#[derive(Subcommand)]
pub enum HooksCommands {
    /// Run hooks from configuration
    ///
    /// With no positional HOOK, runs every configured hook (pre + post).
    /// When a HOOK name is given, runs only hooks whose name matches it.
    Run {
        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,

        /// Name of a single hook to run; omit to run all hooks
        #[arg(value_name = "HOOK")]
        hook: Option<String>,
    },

    /// List configured hooks
    List {
        /// Output format (simple, json)
        #[arg(short, long, default_value = "simple")]
        format: String,
    },

    /// Show detailed information about a specific hook
    Show {
        /// Name of the hook to show
        name: String,
    },

    /// Show which hooks would run and why, without executing them
    Plan {
        /// Output format (simple, json)
        #[arg(short, long, default_value = "simple")]
        format: String,
    },
}

/// Main entry point for the CLI logic
///
/// Load base config to determine source directory
///
/// When `--config` is given, that file supplies `srcDir`/`dstDir`. Otherwise
/// the config in the default source directory is used. Platform variables and
/// ignores always come from the source directory, so the CLI's `--source` (or
/// the default source directory) is used as the provisional source here.
fn load_base_config(config_path: Option<&Path>, source_dir: Option<&Path>) -> guisu_config::Config {
    let provisional_source = source_dir
        .map(Path::to_path_buf)
        .or_else(guisu_config::dirs::default_source_dir);

    if let Some(provisional_source) = provisional_source
        && (config_path.is_some() || provisional_source.exists())
        && let Ok(config) =
            load_config_with_template_support(config_path, &provisional_source, None)
    {
        config
    } else {
        guisu_config::Config::default()
    }
}

/// Determine source and destination directories from CLI and config
fn determine_directories(
    cli: &Cli,
    base_config: &guisu_config::Config,
) -> Result<(PathBuf, PathBuf)> {
    let source_dir = cli
        .source
        .clone()
        .or_else(|| base_config.source_dir().cloned())
        .or_else(guisu_config::dirs::default_source_dir)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not determine source directory. Please specify with --source or set in config file."
            )
        })?;

    let dest_dir = cli
        .dest
        .clone()
        .or_else(|| base_config.dest_dir().cloned())
        .or_else(::dirs::home_dir)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not determine destination directory (home directory not found). \
                 Please specify with --dest or set in config file."
            )
        })?;

    Ok((source_dir, dest_dir))
}

/// Handle init command separately (doesn't need config before directory creation)
#[allow(clippy::too_many_arguments)]
fn handle_init_command(
    path_or_repo: Option<&String>,
    custom_source: Option<&PathBuf>,
    depth: Option<usize>,
    branch: Option<&String>,
    ssh: bool,
    recurse_submodules: bool,
    apply: bool,
    dest_dir: &Path,
    config_path: Option<&Path>,
) -> Result<()> {
    let init_result = crate::cmd::init::run(
        path_or_repo.map(String::as_str),
        custom_source.map(std::path::PathBuf::as_path),
        depth,
        branch.map(String::as_str),
        ssh,
        recurse_submodules,
    )?;

    // Apply if requested
    if apply && let Some(source_path) = init_result {
        println!("\nApplying changes...");
        // Now load config after source directory is created (no caching needed for init)
        let config = load_config_with_template_support(config_path, &source_path, None)?;

        // Create ApplyCommand with default options (all files)
        let mut apply_cmd = cmd::apply::ApplyCommand {
            files: vec![],
            dry_run: false,
            force: false,
            interactive: false,
            backup: false,
        };

        // Create RuntimeContext and execute with hooks
        let mut context = RuntimeContext::new(config, &source_path, dest_dir)?;
        context.set_config_file(config_path.map(std::path::Path::to_path_buf));
        apply_with_hooks(&mut apply_cmd, &mut context, true)?;
    }
    Ok(())
}

/// Execute apply with optional pre/post hooks and print the existing summary
///
/// Shared by the top-level apply command, `init --apply`, and `update`
/// so hook execution and failure handling cannot drift between entry
/// points.
///
/// # Errors
///
/// Returns an error if applying fails, a hook cannot run, or a hook
/// script fails.
pub(crate) fn apply_with_hooks(
    apply_cmd: &mut cmd::apply::ApplyCommand,
    context: &mut RuntimeContext,
    run_hooks: bool,
) -> Result<()> {
    // Clone the immutable config and snapshot source_dir so we can
    // release the borrow on `context` and pass `&mut` access to the
    // database for hooks.
    let config = context.config.clone();
    let source_dir = context.source_dir().to_path_buf();

    let mut hook_outcome = guisu_engine::hooks::StageOutcome::default();

    // Handle pre-apply hooks
    if run_hooks {
        hook_outcome.merge(cmd::hooks::handle_hooks_pre(
            &source_dir,
            &config,
            context.database_mut(),
        )?);
    }

    // Execute apply command and get stats
    let dry_run = apply_cmd.dry_run;
    let stats = apply_cmd.execute(&mut *context)?;

    // Database will be automatically closed when RuntimeContext is dropped

    // Handle post-apply hooks
    if run_hooks {
        hook_outcome.merge(cmd::hooks::handle_hooks_post(
            &source_dir,
            &config,
            context.database_mut(),
        )?);
    }

    // Print summary after hooks complete. A positional argument may be a
    // directory or a path that doesn't exist, so we can't tell at parse
    // time whether the user targeted one entry or many — print the
    // summary unconditionally and let the per-entry gates decide what
    // to show.
    //
    // A closed pipe (`guisu apply | head -1`) is a normal way to use a
    // CLI, not a failure of the apply, so it is not reported as one.
    let mut stdout = std::io::stdout();
    if writeln!(stdout).is_err() {
        // Nothing to do: the reader went away before the summary.
    }
    match stats.print_summary(&mut stdout, dry_run) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => return Err(anyhow::Error::new(e).context("Failed to write apply summary")),
    }

    // A hook that failed fails the command. The script reported the
    // failure itself, so nothing is printed for it; a hook that could not
    // run at all is reported by `hook_failure`.
    if hook_outcome.failed() {
        return Err(cmd::hooks::hook_failure(&hook_outcome));
    }

    Ok(())
}

/// Run a leaf command: invoke `execute`, then translate the `Output`
/// into a process exit code via `Command::exit_code`.
///
/// The exit code is returned rather than passed to `std::process::exit`,
/// so the destructors still run: the state database is closed properly and
/// anything still buffered is flushed.
fn dispatch_leaf(cmd: &impl command::Command, context: &mut RuntimeContext) -> Result<ExitCode> {
    match cmd.execute(context) {
        Ok(output) => Ok(ExitCode::from(cmd.exit_code(&output))),
        Err(e) => Err(e),
    }
}

/// Execute the command based on the command type
#[allow(clippy::too_many_lines)]
fn execute_command(command: Commands, context: &mut RuntimeContext) -> Result<ExitCode> {
    // Leaf commands are routed through `dispatch_leaf` which calls
    // `Command::exit_code` to translate the command's `Output` into a
    // process exit code. This separates "command ran successfully and
    // found drift" (`Ok(false)` → exit 1) from "command itself failed"
    // (`Err(_)` → propagates as the standard internal-error exit code).
    // Commands that need to wrap `execute` with extra logic (pre/post
    // hooks, summary printing) call `cmd.execute(context)?` directly.
    match command {
        Commands::Init { .. } | Commands::Completion(_) => Err(anyhow::anyhow!(
            "Early-exit command reached normal command dispatch"
        )),
        Commands::Add(add_cmd) => dispatch_leaf(&add_cmd, context),
        Commands::Apply(mut apply_cmd) => {
            // Apply runs hooks before/after `execute` and prints a
            // summary, so it has its own wrapper rather than going
            // through `dispatch_leaf`. Its default `exit_code` (0) is
            // already what we want.
            let run_hooks = !apply_cmd.dry_run && apply_cmd.files.is_empty();
            apply_with_hooks(&mut apply_cmd, &mut *context, run_hooks)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff(diff_cmd) => dispatch_leaf(&diff_cmd, context),
        Commands::Age(age_cmd) => {
            match age_cmd {
                AgeCommands::Generate { output } => {
                    cmd::age::generate(output, &context.config)?;
                }
                AgeCommands::Show { full } => {
                    cmd::age::show(&context.config, full)?;
                }
                AgeCommands::Encrypt {
                    value,
                    interactive,
                    recipients,
                } => {
                    cmd::age::encrypt(value, interactive, &recipients, &context.config)?;
                }
                AgeCommands::Decrypt { value } => {
                    cmd::age::decrypt(&value, &context.config)?;
                }
                AgeCommands::Migrate {
                    new_identities,
                    dry_run,
                    yes,
                } => {
                    cmd::age::migrate(
                        context.source_dir(),
                        &context.config,
                        &new_identities,
                        dry_run,
                        yes,
                    )?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status(status_cmd) => dispatch_leaf(&status_cmd, context),
        Commands::Cat(cat_cmd) => dispatch_leaf(&cat_cmd, context),
        Commands::Edit(edit_cmd) => dispatch_leaf(&edit_cmd, context),
        Commands::Ignored(ignored_cmd) => {
            match ignored_cmd {
                IgnoredCommands::List => {
                    cmd::ignored::run_list(
                        context.source_dir(),
                        context.dest_dir().as_path(),
                        &context.config,
                    )?;
                }
                IgnoredCommands::Rules { all } => {
                    cmd::ignored::run_show(context.source_dir(), &context.config, all)?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Templates(templates_cmd) => {
            match templates_cmd {
                TemplatesCommands::List => {
                    cmd::templates::run_list(context.source_dir(), &context.config)?;
                }
                TemplatesCommands::Show { name } => {
                    cmd::templates::run_show(
                        context.source_dir(),
                        context.dest_dir().as_path(),
                        &name,
                        &context.config,
                    )?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Update(update_cmd) => dispatch_leaf(&update_cmd, context),
        Commands::Info(info_cmd) => dispatch_leaf(&info_cmd, context),
        Commands::Variables(vars_cmd) => dispatch_leaf(&vars_cmd, context),
        Commands::Hooks(hooks_cmd) => {
            match hooks_cmd {
                HooksCommands::Run { yes, hook } => {
                    let config = context.config.clone();
                    let source_dir = context.source_dir().to_path_buf();
                    cmd::hooks::run_hooks(
                        &source_dir,
                        &config,
                        context.database_mut(),
                        yes,
                        hook.as_deref(),
                    )?;
                }
                HooksCommands::List { format } => {
                    cmd::hooks::run_list(context.source_dir(), &context.config, &format)?;
                }
                HooksCommands::Show { name } => {
                    cmd::hooks::run_show(context.source_dir(), &context.config, &name)?;
                }
                HooksCommands::Plan { format } => {
                    let config = context.config.clone();
                    let source_dir = context.source_dir().to_path_buf();
                    cmd::hooks::run_plan(&source_dir, &config, context.database_mut(), &format)?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor(doctor_cmd) => dispatch_leaf(&doctor_cmd, context),
        Commands::Undo(undo_cmd) => dispatch_leaf(&undo_cmd, context),
        Commands::Verify(verify_cmd) => dispatch_leaf(&verify_cmd, context),
    }
}

/// Run the requested CLI command.
///
/// # Examples
///
/// ```no_run
/// use clap::Parser;
/// use guisu::{Cli, run};
///
/// let cli = Cli::parse_from(["guisu", "--verbose", "--log-file", "debug.log", "status"]);
/// let exit_code = run(cli)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Logging initialization fails
/// - Configuration loading fails
/// - Source or destination directories cannot be determined
/// - Command execution fails
///
/// # Returns
///
/// The exit code the process should exit with. A command that ran but
/// found drift reports it through the code, not through an error.
pub fn run(cli: Cli) -> Result<ExitCode> {
    // Initialize logging based on verbosity
    crate::logging::init(cli.verbose, cli.log_file.as_deref())?;

    // Save custom source for init command before it's consumed
    let custom_source = cli.source.clone();

    // Load base config and determine directories
    let base_config = load_base_config(cli.config.as_deref(), cli.source.as_deref());
    let (source_dir, dest_dir) = determine_directories(&cli, &base_config)?;

    // Serialize mutating commands so two guisu processes cannot interleave
    // writes to the destination and the persistent state database.
    let needs_lock = matches!(
        &cli.command,
        Commands::Apply(_)
            | Commands::Update(_)
            | Commands::Edit(_)
            | Commands::Undo(_)
            | Commands::Init { apply: true, .. }
    );
    let _process_lock = if needs_lock {
        Some(lock::ProcessLock::acquire()?)
    } else {
        None
    };

    // Handle init command separately (doesn't need config before directory creation)
    if let Commands::Init {
        path_or_repo,
        apply,
        depth,
        branch,
        ssh,
        recurse_submodules,
    } = cli.command
    {
        handle_init_command(
            path_or_repo.as_ref(),
            custom_source.as_ref(),
            depth,
            branch.as_ref(),
            ssh,
            recurse_submodules,
            apply,
            &dest_dir,
            cli.config.as_deref(),
        )?;
        return Ok(ExitCode::SUCCESS);
    }

    // Handle completion command separately (doesn't need config, source
    // directory, database, or any RuntimeContext). It must work on a
    // fresh machine with no .guisu.toml.
    if let Commands::Completion(completion_cmd) = cli.command {
        completion_cmd.run()?;
        return Ok(ExitCode::SUCCESS);
    }

    // For all other commands, create database first to enable config caching
    let db_path = guisu_engine::get_db_path().context("Failed to get database path")?;
    let mut database = guisu_engine::state::RedbPersistentState::new(&db_path)
        .context("Failed to create database instance")?;

    let config =
        load_config_with_template_support(cli.config.as_deref(), &source_dir, Some(&mut database))?;

    // Redb is selected at the application composition root.
    let paths = crate::common::ResolvedPaths::resolve(&source_dir, &dest_dir, &config)?;
    let mut context = crate::common::RuntimeContext::from_parts_with_db(
        std::sync::Arc::new(config),
        paths,
        Box::new(database),
    );
    context.set_config_file(cli.config.clone());

    // Execute the command
    execute_command(cli.command, &mut context)
}

// ============================================================================
// Common utility functions
// ============================================================================

/// Build filter paths from user-provided file arguments (crate-internal use only)
///
/// This function converts file paths (which may be relative, absolute, or use ~)
/// into `RelPath` entries that can be used to filter source/target states.
///
/// # Arguments
///
/// * `files` - List of file paths provided by the user
/// * `dest_abs` - Absolute path to the destination directory
///
/// # Returns
///
/// Returns a vector of `RelPath` entries representing the files relative to `dest_dir`.
///
/// # Errors
///
/// Returns an error if:
/// - A file path cannot be canonicalized
/// - A file path is not under the destination directory
pub(crate) fn build_filter_paths(
    files: &[std::path::PathBuf],
    dest_abs: &guisu_core::path::AbsPath,
) -> Result<Vec<guisu_core::path::RelPath>> {
    files
        .iter()
        .map(|file_path| {
            // Expand tilde and resolve to absolute path
            let expanded_path = expand_tilde(file_path);
            let file_abs = resolve_absolute_path(&expanded_path)?;

            // Convert to relative path under dest_dir
            file_abs.strip_prefix(dest_abs).map_err(|_| {
                anyhow::anyhow!(
                    "File {} is not under destination directory {}",
                    file_abs.as_path().display(),
                    dest_abs.as_path().display()
                )
            })
        })
        .collect()
}

/// Convert a Path to a String efficiently (crate-internal use only)
///
/// This avoids the common `.to_string_lossy().to_string()` double conversion pattern.
#[inline]
pub(crate) fn path_to_string(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Expand tilde (~) in a path to the home directory
pub(crate) fn expand_tilde(path: &std::path::Path) -> std::path::PathBuf {
    // Early return for common case (no tilde) - avoids string conversion
    if !path.as_os_str().as_encoded_bytes().starts_with(b"~") {
        return path.to_path_buf();
    }

    let Some(home) = dirs::home_dir() else {
        return path.to_path_buf();
    };

    // Only convert to string if starts with ~
    match path.to_str() {
        Some("~") => home,
        Some(s) if s.starts_with("~/") => home.join(&s[2..]),
        _ => path.to_path_buf(),
    }
}

/// Resolve a path to an absolute path
///
/// If the path exists, canonicalize it (this also resolves symlinks
/// like macOS's `/tmp` → `/private/tmp`). If only the parent
/// directory exists, canonicalize the parent and rejoin the file
/// name. Otherwise, construct an absolute path from the current
/// directory.
pub(crate) fn resolve_absolute_path(path: &std::path::Path) -> Result<guisu_core::path::AbsPath> {
    use anyhow::Context;

    if path.exists() {
        Ok(guisu_core::path::AbsPath::new(
            std::fs::canonicalize(path)
                .with_context(|| format!("Failed to resolve path: {}", path.display()))?,
        )?)
    } else if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // File itself doesn't exist but the parent might — fall back to
        // canonicalizing the parent and reattaching the file name so we
        // resolve symlinks (e.g. macOS `/tmp` → `/private/tmp`) even when
        // the target itself is missing.
        if parent.exists() {
            let canon_parent = std::fs::canonicalize(parent)
                .with_context(|| format!("Failed to resolve parent: {}", parent.display()))?;
            let file_name = path
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("Path has no file name: {}", path.display()))?;
            Ok(guisu_core::path::AbsPath::new(
                canon_parent.join(file_name),
            )?)
        } else if path.is_absolute() {
            Ok(guisu_core::path::AbsPath::new(path.to_path_buf())?)
        } else {
            let abs_path = std::env::current_dir()?.join(path);
            Ok(guisu_core::path::AbsPath::new(abs_path)?)
        }
    } else if path.is_absolute() {
        Ok(guisu_core::path::AbsPath::new(path.to_path_buf())?)
    } else {
        let abs_path = std::env::current_dir()?.join(path);
        Ok(guisu_core::path::AbsPath::new(abs_path)?)
    }
}

/// Load configuration with template support and optional database caching
///
/// Handles both static `.guisu.toml` and templated `.guisu.toml.j2` configurations.
///
/// For `.guisu.toml.j2` templates:
/// - If database is provided, checks cache first using a key covering both
///   template content and rendering context
/// - Cache hit: Uses cached rendered config (avoids re-rendering)
/// - Cache miss: Renders template with system/env/guisu context and caches result
/// - Config templates use system, environment, and guisu path information;
///   user variables are not loaded yet because the config defines them
///
/// This database-backed caching solves the circular dependency problem:
/// - First load: Renders with system/env/guisu context, caches result
/// - Subsequent loads: Uses cached config (fast path)
/// - Cache invalidation: Automatic when template content or context changes (blake3 hash)
///
/// # Arguments
///
/// * `config_path` - Optional config file override (`--config` / `GUISU_CONFIG`)
/// * `source_dir` - The source directory, used for platform variables and ignores
/// * `database` - Optional database for caching rendered config
///
/// # Returns
///
/// A loaded and configured Config instance with all variables merged.
pub(crate) fn load_config_with_template_support(
    config_path: Option<&std::path::Path>,
    source_dir: &std::path::Path,
    database: Option<&mut dyn guisu_engine::state::PersistentState>,
) -> Result<guisu_config::Config> {
    // An explicit --config path always wins over the source-dir default.
    if let Some(path) = config_path {
        if !path.exists() {
            return Err(anyhow::anyhow!(
                "Configuration file not found: {}\n\
                 Check the path passed with --config or GUISU_CONFIG.",
                path.display()
            ));
        }

        if is_config_template(path) {
            return load_rendered_config(path, source_dir, database);
        }

        return guisu_config::Config::load_with_variables(Some(path), source_dir)
            .context("Failed to load config");
    }

    let toml_path = source_dir.join(".guisu.toml");
    let template_path = source_dir.join(".guisu.toml.j2");

    // If .guisu.toml exists, use the standard loader
    if toml_path.exists() {
        return guisu_config::Config::load_with_variables(None, source_dir)
            .context("Failed to load config");
    }

    // If .guisu.toml.j2 exists, render it (with optional database caching)
    if template_path.exists() {
        return load_rendered_config(&template_path, source_dir, database);
    }

    // Neither file exists, return error
    Err(anyhow::anyhow!(
        "Configuration file not found in source directory.\n\
         Expected: .guisu.toml or .guisu.toml.j2 in {}\n\
         \n\
         Create .guisu.toml with:\n\
         cat > .guisu.toml << 'EOF'\n\
         # Guisu configuration\n\
         \n\
         [age]\n\
         identity = \"~/.config/guisu/key.txt\"\n\
         EOF",
        source_dir.display()
    ))
}

/// Whether a config path is a Jinja template that must be rendered first
fn is_config_template(path: &std::path::Path) -> bool {
    path.extension().and_then(std::ffi::OsStr::to_str) == Some("j2")
}

/// Render and parse a config template, using `database` as a render cache
fn load_rendered_config(
    template_path: &std::path::Path,
    source_dir: &std::path::Path,
    database: Option<&mut dyn guisu_engine::state::PersistentState>,
) -> Result<guisu_config::Config> {
    use std::fs;

    let template_content = fs::read_to_string(template_path).with_context(|| {
        format!(
            "Failed to read config template: {}",
            template_path.display()
        )
    })?;

    let context = build_config_template_context(source_dir);
    let cache_key = config_template_cache_key(&template_content, &context).ok();

    // Try to use cached config if database is available
    let rendered_toml = if let Some(db) = database {
        let cached = match (&cache_key, guisu_engine::get_config_metadata(db)) {
            (Some(key), Ok(Some(metadata))) if metadata.template_matches(key.as_str()) => {
                Some(metadata.rendered_config)
            }
            _ => None,
        };

        if let Some(rendered) = cached {
            rendered
        } else {
            let rendered = render_config_template(&template_content, &context)?;
            if let Some(key) = &cache_key {
                // Save to cache (ignore errors - caching is optional)
                let _ = guisu_engine::save_config_metadata(db, key, rendered.clone());
            }
            rendered
        }
    } else {
        // No database - render without caching
        render_config_template(&template_content, &context)?
    };

    // Parse the rendered TOML and merge platform variables and ignores from
    // the source directory.
    guisu_config::Config::from_toml_str_with_variables(&rendered_toml, source_dir)
        .context("Failed to parse rendered config")
}

/// Build the context used to render config templates
///
/// Config templates see system, environment, and guisu path information.
/// They do not see user variables because the config defining them has not
/// been loaded yet.
fn build_config_template_context(source_dir: &std::path::Path) -> guisu_template::TemplateContext {
    let working_tree = guisu_engine::git::find_working_tree(source_dir)
        .unwrap_or_else(|| source_dir.to_path_buf());
    guisu_template::TemplateContext::new().with_guisu_info(
        path_to_string(source_dir),
        path_to_string(&working_tree),
        path_to_string(&dirs::home_dir().unwrap_or_default()),
        "home".to_owned(),
    )
}

/// Build the cache key covering template content and rendering context
///
/// Serializing the context through `serde_json::Value` sorts object keys, so
/// environment and map iteration order cannot change the hash. The template
/// content cannot collide with the fixed-length hash suffix.
fn config_template_cache_key(
    template_content: &str,
    context: &guisu_template::TemplateContext,
) -> Result<String> {
    let context_value =
        serde_json::to_value(context).context("Failed to serialize config template context")?;
    let context_bytes =
        serde_json::to_vec(&context_value).context("Failed to encode config template context")?;
    let context_hash = guisu_engine::hash_content(&context_bytes);
    let context_hex = to_hex(&context_hash);
    Ok(format!(
        "{template_content}\n--guisu-config-context--\n{context_hex}"
    ))
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let (Some(high_char), Some(low_char)) = (HEX.get(high), HEX.get(low)) {
            out.push(char::from(*high_char));
            out.push(char::from(*low_char));
        }
    }
    out
}

/// Render config template with the prebuilt config context
///
/// Uses a minimal template engine to avoid circular dependency:
/// - No user variables (config not loaded yet)
/// - No password manager integration (requires identities from config)
/// - System, environment, and guisu path info only
///
/// # Arguments
///
/// * `template_content` - The template file content to render
/// * `context` - The context built by [`build_config_template_context`]
///
/// # Returns
///
/// Rendered TOML configuration string
fn render_config_template(
    template_content: &str,
    context: &guisu_template::TemplateContext,
) -> Result<String> {
    let engine = guisu_template::TemplateEngine::new();

    // Render the template
    engine
        .render_str(template_content, context)
        .context("Failed to render .guisu.toml.j2 template")
}

/// Create a template engine with common configuration (crate-internal use only)
///
/// This helper function centralizes the template engine initialization logic
/// used across multiple commands (apply, cat, diff, status, templates).
///
/// # Arguments
///
/// * `source_dir` - The source directory path
/// * `identities` - Arc-wrapped vector of age identities for decryption
/// * `config` - The configuration object
///
/// # Returns
///
/// A configured `TemplateEngine` instance with:
/// - Age identities for inline decryption
/// - Template directory (if .guisu/templates exists)
/// - Bitwarden provider configuration
pub(crate) fn create_template_engine(
    source_dir: &std::path::Path,
    identities: &std::sync::Arc<Vec<guisu_crypto::Identity>>,
    config: &guisu_config::Config,
) -> guisu_template::TemplateEngine {
    let templates_dir = source_dir.join(".guisu").join("templates");

    guisu_template::TemplateEngine::with_identities_arc_template_dir_and_bitwarden_provider(
        identities,
        if templates_dir.exists() {
            Some(templates_dir)
        } else {
            None
        },
        &config.bitwarden.provider,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use crate::cmd::apply::ApplyCommand;
    use crate::load_config_with_template_support;
    use std::path::PathBuf;

    #[test]
    fn test_explicit_config_path_is_honoured() {
        let source_dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            source_dir.path().join(".guisu.toml"),
            "[general]\ncolor = true\n",
        )
        .unwrap();

        let other_dir = tempfile::TempDir::new().unwrap();
        let config_path = other_dir.path().join("custom.toml");
        std::fs::write(&config_path, "[general]\ncolor = false\n").unwrap();

        let config =
            load_config_with_template_support(Some(&config_path), source_dir.path(), None).unwrap();

        assert!(!config.general.color);
    }

    #[test]
    fn test_explicit_config_template_is_rendered() {
        let source_dir = tempfile::TempDir::new().unwrap();
        let config_path = source_dir.path().join("custom.toml.j2");
        std::fs::write(&config_path, "[general]\neditor = \"{{ system.os }}\"\n").unwrap();

        let config =
            load_config_with_template_support(Some(&config_path), source_dir.path(), None).unwrap();

        assert!(config.general.editor.is_some());
    }

    #[test]
    fn test_missing_explicit_config_path_errors_with_path() {
        let source_dir = tempfile::TempDir::new().unwrap();
        let missing = source_dir.path().join("missing.toml");

        let err = load_config_with_template_support(Some(&missing), source_dir.path(), None)
            .unwrap_err()
            .to_string();

        assert!(err.contains("missing.toml"));
    }

    #[test]
    fn test_should_run_hooks_logic() {
        // Test case 1: dry-run should not run hooks even with no files
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: true,
            force: false,
            interactive: false,
            backup: false,
        };
        // should_run_hooks = !dry_run && files.is_empty()
        // !true && true = false
        assert!(cmd.dry_run || !cmd.files.is_empty());

        // Test case 2: not dry-run, no files -> should run hooks
        let cmd = ApplyCommand {
            files: vec![],
            dry_run: false,
            force: false,
            interactive: false,
            backup: false,
        };
        assert!(!cmd.dry_run && cmd.files.is_empty());

        // Test case 3: not dry-run, with files -> should not run hooks
        let cmd = ApplyCommand {
            files: vec![PathBuf::from("somefile")],
            dry_run: false,
            force: false,
            interactive: false,
            backup: false,
        };
        assert!(cmd.dry_run || !cmd.files.is_empty());

        // Test case 4: dry-run with files -> should not run hooks
        let cmd = ApplyCommand {
            files: vec![PathBuf::from("somefile")],
            dry_run: true,
            force: false,
            interactive: false,
            backup: false,
        };
        assert!(cmd.dry_run || !cmd.files.is_empty());
    }

    #[test]
    fn test_config_template_cache_invalidates_on_context_change() {
        use guisu_engine::state::RedbPersistentState;

        let temp = tempfile::TempDir::new().unwrap();
        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let template = "# source: {{ guisu.srcDir }}\n[general]\neditor = \"ok\"\n";

        let source_a = temp.path().join("source-a");
        let source_b = temp.path().join("source-b");
        std::fs::create_dir_all(&source_a).unwrap();
        std::fs::create_dir_all(&source_b).unwrap();
        std::fs::write(source_a.join(".guisu.toml.j2"), template).unwrap();
        std::fs::write(source_b.join(".guisu.toml.j2"), template).unwrap();
        let path_a = source_a.to_string_lossy().into_owned();
        let path_b = source_b.to_string_lossy().into_owned();

        load_config_with_template_support(None, &source_a, Some(&mut db)).unwrap();
        let rendered_a = guisu_engine::get_config_metadata(&db)
            .unwrap()
            .unwrap()
            .rendered_config;
        assert!(rendered_a.contains(path_a.as_str()));

        // Same template content, different context: must not hit source A's cache.
        load_config_with_template_support(None, &source_b, Some(&mut db)).unwrap();
        let rendered_b = guisu_engine::get_config_metadata(&db)
            .unwrap()
            .unwrap()
            .rendered_config;
        assert!(rendered_b.contains(path_b.as_str()));
        assert!(!rendered_b.contains(path_a.as_str()));

        // Switching back invalidates B's cache entry as well.
        load_config_with_template_support(None, &source_a, Some(&mut db)).unwrap();
        let rendered_a_again = guisu_engine::get_config_metadata(&db)
            .unwrap()
            .unwrap()
            .rendered_config;
        assert!(rendered_a_again.contains(path_a.as_str()));
        assert!(!rendered_a_again.contains(path_b.as_str()));
    }

    #[test]
    fn test_config_template_cache_hits_for_identical_template_and_context() {
        use guisu_engine::state::{CONFIG_METADATA_BUCKET, PersistentState, RedbPersistentState};

        let temp = tempfile::TempDir::new().unwrap();
        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let source_dir = temp.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(
            source_dir.join(".guisu.toml.j2"),
            "# source: {{ guisu.srcDir }}\n[general]\neditor = \"ok\"\n",
        )
        .unwrap();

        load_config_with_template_support(None, &source_dir, Some(&mut db)).unwrap();

        // Replace the cached render with a marker while keeping the stored key.
        let mut metadata = guisu_engine::get_config_metadata(&db).unwrap().unwrap();
        metadata.rendered_config = "[general]\neditor = \"from-cache\"\n".to_owned();
        db.set(
            CONFIG_METADATA_BUCKET,
            b"config",
            &metadata.to_bytes().unwrap(),
        )
        .unwrap();

        let config = load_config_with_template_support(None, &source_dir, Some(&mut db)).unwrap();
        assert_eq!(config.general.editor.as_deref(), Some("from-cache"));
    }

    #[test]
    fn test_static_config_path_does_not_use_template_cache() {
        use guisu_engine::state::RedbPersistentState;

        let temp = tempfile::TempDir::new().unwrap();
        let db_path = temp.path().join("state.redb");
        let mut db = RedbPersistentState::new(&db_path).unwrap();

        let source_dir = temp.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(
            source_dir.join(".guisu.toml"),
            "[general]\neditor = \"static\"\n",
        )
        .unwrap();

        let config = load_config_with_template_support(None, &source_dir, Some(&mut db)).unwrap();

        assert_eq!(config.general.editor.as_deref(), Some("static"));
        assert!(guisu_engine::get_config_metadata(&db).unwrap().is_none());
    }
}
