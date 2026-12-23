//! Init command implementation
//!
//! Initialize a new guisu source directory or clone from GitHub.

use anyhow::{Context, Result, anyhow};
use git2::{FetchOptions, RemoteCallbacks, Repository, SubmoduleUpdateOptions};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info};

/// Classified init input: a local path or an exact clone URL
#[derive(Debug, Clone, PartialEq, Eq)]
enum InitInput {
    LocalPath(PathBuf),
    CloneUrl(String),
}

/// Resolved init target: where to initialise and the URL to clone if any
#[derive(Debug, Clone, PartialEq, Eq)]
struct InitTarget {
    path: PathBuf,
    clone_url: Option<String>,
}

/// Run the init command
///
/// Returns the path to the initialized source directory if successful
///
/// # Errors
///
/// Returns an error if:
/// - The target directory cannot be determined
/// - Git cloning fails
/// - Local directory initialization fails
pub fn run(
    path_or_repo: Option<&str>,
    custom_source: Option<&Path>,
    depth: Option<usize>,
    branch: Option<&str>,
    use_ssh: bool,
    recurse_submodules: bool,
) -> Result<Option<PathBuf>> {
    let target = determine_init_target(path_or_repo, custom_source, use_ssh)?;
    debug!(
        path = %target.path.display(),
        is_clone = target.clone_url.is_some(),
        "Initializing guisu"
    );

    if let Some(repo_url) = target.clone_url {
        clone_from_github(&repo_url, &target.path, depth, branch, recurse_submodules)?;
        return Ok(Some(target.path));
    }

    // Initialize local directory
    initialize_local_directory(&target.path)?;
    Ok(Some(target.path))
}

fn default_clone_target(custom_source: Option<&Path>) -> Result<PathBuf> {
    custom_source
        .map(Path::to_path_buf)
        .or_else(guisu_config::dirs::data_dir)
        .ok_or_else(|| anyhow!("Could not determine data directory"))
}

/// Determine the target path and optional clone URL
fn determine_init_target(
    path_or_repo: Option<&str>,
    custom_source: Option<&Path>,
    use_ssh: bool,
) -> Result<InitTarget> {
    let Some(input) = path_or_repo else {
        // Default: use custom source or XDG data directory
        return Ok(InitTarget {
            path: default_clone_target(custom_source)?,
            clone_url: None,
        });
    };

    match classify_init_input(input, use_ssh)? {
        InitInput::LocalPath(path) => Ok(InitTarget {
            path,
            clone_url: None,
        }),
        InitInput::CloneUrl(url) => Ok(InitTarget {
            path: default_clone_target(custom_source)?,
            clone_url: Some(url),
        }),
    }
}

/// Classify user input as a local path, full clone URL, or GitHub shorthand
fn classify_init_input(input: &str, use_ssh: bool) -> Result<InitInput> {
    classify_init_input_with_exists(input, use_ssh, Path::exists)
}

fn classify_init_input_with_exists(
    input: &str,
    use_ssh: bool,
    path_exists: impl Fn(&Path) -> bool,
) -> Result<InitInput> {
    // Local paths win over GitHub shorthand, including existing local
    // directories named like a username or owner/repo.
    if input.starts_with('/')
        || input.starts_with('.')
        || input.starts_with('~')
        || input.contains('\\')
        || path_exists(Path::new(input))
    {
        return Ok(InitInput::LocalPath(PathBuf::from(input)));
    }

    // Full clone URLs are used verbatim; --ssh only affects guessed shorthand URLs.
    if input.contains("://") || input.starts_with("git@") {
        return Ok(InitInput::CloneUrl(input.to_owned()));
    }

    build_github_clone_url(input, use_ssh).map(InitInput::CloneUrl)
}

/// Build a GitHub clone URL from `owner/repo` or a bare username
fn build_github_clone_url(reference: &str, use_ssh: bool) -> Result<String> {
    let mut segments = reference.split('/');
    let (owner, repo) = match (segments.next(), segments.next(), segments.next()) {
        (Some(username), None, None) => {
            validate_github_component(username, "username", reference)?;
            (username, "dotfiles".to_owned())
        }
        (Some(owner), Some(raw_repo), None) => {
            validate_github_component(owner, "owner", reference)?;
            let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
            validate_github_component(repo, "repository", reference)?;
            (owner, repo.to_owned())
        }
        _ => return Err(invalid_github_reference(reference)),
    };

    if use_ssh {
        Ok(format!("git@github.com:{owner}/{repo}.git"))
    } else {
        Ok(format!("https://github.com/{owner}/{repo}.git"))
    }
}

fn validate_github_component(component: &str, kind: &str, reference: &str) -> Result<()> {
    if component.is_empty() || component == "." || component.contains("..") {
        return Err(anyhow!(
            "Invalid GitHub {kind} in reference '{reference}': components must not be empty or contain '..'"
        ));
    }

    if !component
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(anyhow!(
            "Invalid GitHub {kind} in reference '{reference}': allowed characters are letters, digits, '.', '_' and '-'"
        ));
    }

    Ok(())
}

fn invalid_github_reference(reference: &str) -> anyhow::Error {
    anyhow!(
        "Invalid GitHub repository reference '{reference}'. Use a full clone URL, 'owner/repo', or a GitHub username."
    )
}

/// Skip cloning when the target is already an initialized repository
fn check_existing_clone_target(target_path: &Path, repo_url: &str) -> Result<bool> {
    if !target_path.exists() {
        return Ok(false);
    }

    if let Ok(existing_repo) = Repository::open(target_path) {
        if let Ok(remote) = existing_repo.find_remote("origin")
            && let Ok(existing_url) = remote.url()
        {
            if existing_url != repo_url {
                return Err(anyhow!(
                    "Source directory {} is already a git repository with a different remote.\n\
                     Existing remote: {existing_url}\n\
                     Requested remote: {repo_url}\n\
                     Update the remote or use a different --source path.",
                    target_path.display()
                ));
            }
            info!("Source directory is already initialized");
            return Ok(true);
        }

        info!("Source directory is already initialized");
        return Ok(true);
    }

    // Not a git repository, check if empty
    if target_path.read_dir()?.next().is_some() {
        return Err(anyhow!(
            "Target directory is not empty and not a git repository: {}",
            target_path.display()
        ));
    }

    Ok(false)
}

/// Clone a repository from GitHub
#[allow(clippy::too_many_lines)]
#[expect(
    clippy::expect_used,
    reason = "an in-memory git config only fails to allocate"
)]
fn clone_from_github(
    repo_url: &str,
    target_path: &Path,
    depth: Option<usize>,
    branch: Option<&str>,
    recurse_submodules: bool,
) -> Result<()> {
    if check_existing_clone_target(target_path, repo_url)? {
        return Ok(());
    }

    info!("Cloning repository from {}", repo_url);

    let progress_bar = ProgressBar::new(100);
    let progress_style = ProgressStyle::default_bar()
        .template("  {spinner:.cyan} {bar:50.cyan/black} {pos:>3}% {msg:.white.dim}")
        .context("Failed to build progress bar template (this is a compile-time constant)")?
        .progress_chars("━━╸ ");
    progress_bar.set_style(progress_style);

    let mut callbacks = RemoteCallbacks::new();
    // Try the user's git config first; fall back to an in-memory empty config
    // so we don't panic on minimal environments (containers, fresh installs).
    let git_config = git2::Config::open_default()
        .unwrap_or_else(|_| git2::Config::new().expect("Failed to create in-memory git2::Config"));
    let mut credential_handler = git2_credentials::CredentialHandler::new(git_config);

    callbacks.transfer_progress(|stats| {
        let received = stats.received_objects();
        let total = stats.total_objects();

        if total > 0 {
            #[allow(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss
            )]
            let percentage = (received as f64 / total as f64 * 100.0) as u64;
            progress_bar.set_position(percentage);

            if stats.received_bytes() > 0 {
                #[allow(clippy::cast_precision_loss)]
                let mb = stats.received_bytes() as f64 / 1_048_576.0;
                progress_bar.set_message(format!("{received}/{total} objects ({mb:.2} MiB)"));
            } else {
                progress_bar.set_message(format!("{received}/{total} objects"));
            }
        }

        true
    });

    callbacks.credentials(move |url, username_from_url, allowed_types| {
        credential_handler.try_next_credential(url, username_from_url, allowed_types)
    });

    let mut fetch_options = FetchOptions::new();
    fetch_options.remote_callbacks(callbacks);

    if let Some(depth_value) = depth {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        fetch_options.depth(depth_value as i32);
    }

    debug!(url = %repo_url, path = %target_path.display(), "Starting git clone");
    let mut builder = git2::build::RepoBuilder::new();
    builder.fetch_options(fetch_options);

    if let Some(branch_name) = branch {
        builder
            .branch(branch_name)
            .with_context(|| format!("Failed to set branch '{branch_name}'"))?;
    }

    let repo = builder
        .clone(repo_url, target_path)
        .with_context(|| {
            progress_bar.finish_and_clear();
            format!(
                "Failed to clone repository from {repo_url}. Make sure the repository exists and you have access."
            )
        })?;

    progress_bar.finish_and_clear();
    info!("Repository cloned successfully");

    if recurse_submodules {
        debug!("Initializing submodules recursively");
        init_submodules_recursive(&repo, target_path)?;
        info!("Submodules initialized successfully");
    }

    Ok(())
}

/// Initialize submodules recursively using git2
#[expect(
    clippy::expect_used,
    reason = "an in-memory git config only fails to allocate"
)]
fn init_submodules_recursive(repo: &Repository, repo_path: &Path) -> Result<()> {
    let submodules = repo.submodules().context("Failed to get submodules")?;

    if submodules.is_empty() {
        debug!("No submodules found");
        return Ok(());
    }

    debug!(count = submodules.len(), "Found submodules");

    for mut submodule in submodules {
        let name = submodule.name().unwrap_or("<unnamed>").to_owned();
        let path = submodule.path().to_path_buf();
        debug!(name = %name, path = %path.display(), "Initializing submodule");

        // Initialize the submodule
        submodule
            .init(false)
            .with_context(|| format!("Failed to initialize submodule '{name}'"))?;

        // Update the submodule (clone and checkout)
        let mut update_options = SubmoduleUpdateOptions::new();

        // Set up fetch options with credentials
        let mut fetch_options = FetchOptions::new();
        let mut callbacks = RemoteCallbacks::new();
        let git_config = git2::Config::open_default().unwrap_or_else(|_| {
            git2::Config::new().expect("Failed to create in-memory git2::Config")
        });
        let mut credential_handler = git2_credentials::CredentialHandler::new(git_config);

        callbacks.transfer_progress(|_| true);
        callbacks.credentials(move |url, username_from_url, allowed_types| {
            credential_handler.try_next_credential(url, username_from_url, allowed_types)
        });
        fetch_options.remote_callbacks(callbacks);

        update_options.fetch(fetch_options);

        submodule
            .update(true, Some(&mut update_options))
            .with_context(|| format!("Failed to update submodule '{name}'"))?;

        debug!(name = %name, "Submodule initialized");

        // Recursively initialize submodules of this submodule
        let submodule_path = repo_path.join(&path);
        if let Ok(sub_repo) = Repository::open(&submodule_path) {
            init_submodules_recursive(&sub_repo, &submodule_path)?;
        }
    }

    Ok(())
}

/// Initialize a local directory
fn initialize_local_directory(path: &Path) -> Result<()> {
    info!("Initializing source directory");

    if path.exists() {
        debug!(path = %path.display(), "Directory already exists");
    } else {
        fs::create_dir_all(path)
            .with_context(|| format!("Failed to create directory: {}", path.display()))?;
        debug!(path = %path.display(), "Created directory");
    }

    // If the user initialised to a non-default source dir, point subsequent
    // `guisu apply` (no args) at it — `apply` falls back to `data_dir()`
    // otherwise. GUISU_SOURCE_DIR is the per-machine, repo-external override
    // (config stays repo-managed by design).
    if let Some(default_dir) = guisu_config::dirs::default_source_dir()
        && path != default_dir
    {
        println!();
        println!(
            "This is not the default source location ({}) on this machine.",
            default_dir.display()
        );
        println!("Subsequent `guisu apply` (no args) defaults there. To use this");
        println!("directory every time, export once in your shell profile:");
        println!();
        println!("    export GUISU_SOURCE_DIR=\"{}\"", path.display());
        println!();
        println!("Or pass --source on each invocation.");
    }
    info!("Source directory initialized successfully");

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    #[test]
    fn test_full_https_url_kept_verbatim() {
        let input = "https://github.com/user/dotfiles.git";

        for use_ssh in [false, true] {
            assert_eq!(
                classify_init_input(input, use_ssh).unwrap(),
                InitInput::CloneUrl(input.to_owned())
            );
        }
    }

    #[test]
    fn test_full_ssh_url_kept_verbatim() {
        let input = "ssh://git@github.com/user/dotfiles.git";
        assert_eq!(
            classify_init_input(input, false).unwrap(),
            InitInput::CloneUrl(input.to_owned())
        );
    }

    #[test]
    fn test_git_at_url_kept_verbatim() {
        let input = "git@github.com:user/dotfiles.git";
        assert_eq!(
            classify_init_input(input, false).unwrap(),
            InitInput::CloneUrl(input.to_owned())
        );
    }

    #[test]
    fn test_owner_repo_shorthand() {
        assert_eq!(
            classify_init_input("owner/repo", false).unwrap(),
            InitInput::CloneUrl("https://github.com/owner/repo.git".to_owned())
        );
        assert_eq!(
            classify_init_input("owner/repo.git", false).unwrap(),
            InitInput::CloneUrl("https://github.com/owner/repo.git".to_owned())
        );
    }

    #[test]
    fn test_owner_repo_shorthand_with_ssh() {
        assert_eq!(
            classify_init_input("owner/repo", true).unwrap(),
            InitInput::CloneUrl("git@github.com:owner/repo.git".to_owned())
        );
        assert_eq!(
            classify_init_input("owner/repo.git", true).unwrap(),
            InitInput::CloneUrl("git@github.com:owner/repo.git".to_owned())
        );
    }

    #[test]
    fn test_bare_username_shorthand() {
        assert_eq!(
            classify_init_input("someuser", false).unwrap(),
            InitInput::CloneUrl("https://github.com/someuser/dotfiles.git".to_owned())
        );
        assert_eq!(
            classify_init_input("someuser", true).unwrap(),
            InitInput::CloneUrl("git@github.com:someuser/dotfiles.git".to_owned())
        );
    }

    #[test]
    fn test_local_path_prefixes() {
        for input in ["./x", ".", "..", "/x", "~/x", "foo\\bar"] {
            assert_eq!(
                classify_init_input(input, false).unwrap(),
                InitInput::LocalPath(PathBuf::from(input)),
                "input {input} should be treated as a local path"
            );
        }
    }

    #[test]
    fn test_existing_path_named_like_username_is_local() {
        let input = "someuser";
        let classified = classify_init_input_with_exists(input, false, |_| true).unwrap();
        assert_eq!(classified, InitInput::LocalPath(PathBuf::from(input)));

        let classified = classify_init_input_with_exists(input, false, |_| false).unwrap();
        assert_eq!(
            classified,
            InitInput::CloneUrl("https://github.com/someuser/dotfiles.git".to_owned())
        );
    }

    #[test]
    fn test_invalid_shorthand_errors() {
        for input in [
            "",
            "owner//repo",
            "owner/repo/extra",
            "owner/.git",
            "owner/..",
            "bad!name",
        ] {
            let result = classify_init_input_with_exists(input, false, |_| false);
            assert!(result.is_err(), "input {input:?} should be rejected");
        }
    }

    #[test]
    fn test_determine_init_target_semantics() {
        let temp = TempDir::new().unwrap();
        let custom = temp.path().join("custom-source");

        let clone = determine_init_target(Some("owner/repo"), Some(&custom), false).unwrap();
        assert_eq!(clone.path, custom);
        assert_eq!(
            clone.clone_url,
            Some("https://github.com/owner/repo.git".to_owned())
        );

        let local = determine_init_target(Some("./local"), Some(&custom), false).unwrap();
        assert_eq!(local.path, PathBuf::from("./local"));
        assert_eq!(local.clone_url, None);

        let default = determine_init_target(None, Some(&custom), false).unwrap();
        assert_eq!(default.path, custom);
        assert_eq!(default.clone_url, None);
    }

    #[test]
    fn test_existing_repo_same_remote_is_already_initialized() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("repo");
        let url = "https://github.com/owner/repo.git";
        Repository::init(&target)
            .unwrap()
            .remote("origin", url)
            .unwrap();

        assert!(check_existing_clone_target(&target, url).unwrap());
    }

    #[test]
    fn test_existing_repo_different_remote_errors() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("repo");
        let existing = "https://github.com/owner/repo.git";
        let requested = "https://github.com/other/repo.git";
        Repository::init(&target)
            .unwrap()
            .remote("origin", existing)
            .unwrap();

        let error = check_existing_clone_target(&target, requested)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains(existing),
            "error should name existing: {error}"
        );
        assert!(
            error.contains(requested),
            "error should name requested: {error}"
        );
        assert!(
            error.contains("different remote"),
            "error should explain: {error}"
        );
    }

    #[test]
    fn test_clone_target_states() {
        let temp = TempDir::new().unwrap();

        let missing = temp.path().join("missing");
        assert!(!check_existing_clone_target(&missing, "https://github.com/a/b.git").unwrap());

        let empty = temp.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(!check_existing_clone_target(&empty, "https://github.com/a/b.git").unwrap());

        let non_empty = temp.path().join("non-empty");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("file.txt"), "content").unwrap();
        assert!(check_existing_clone_target(&non_empty, "https://github.com/a/b.git").is_err());
    }
}
