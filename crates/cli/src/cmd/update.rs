//! Update command implementation
//!
//! Pull the latest changes from the source repository and optionally apply them.

use anyhow::{Context, Result, anyhow};
use clap::Args;
use git2::{AnnotatedCommit, AutotagOption, FetchOptions, RemoteCallbacks, Repository};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::Path;
use tracing::{debug, info, warn};

use crate::command::Command;
use crate::common::RuntimeContext;

/// Update command
#[derive(Args)]
pub struct UpdateCommand {
    /// Apply changes after pulling (default: true)
    #[arg(short, long, default_value_t = true)]
    pub apply: bool,

    /// Use rebase instead of merge when branches diverge
    #[arg(short, long)]
    pub rebase: bool,

    /// Discard local changes to tracked files before updating
    #[arg(short, long)]
    pub force: bool,
}

impl Command for UpdateCommand {
    type Output = ();
    fn execute(&self, context: &mut RuntimeContext) -> anyhow::Result<()> {
        run_impl(context, self.apply, self.rebase, self.force)
    }
}

/// Paths with staged or unstaged changes to tracked files
fn dirty_tracked_paths(repo: &Repository) -> Result<Vec<String>> {
    let mut options = git2::StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    let statuses = repo
        .statuses(Some(&mut options))
        .context("Failed to inspect repository status")?;

    let mut paths = Vec::new();
    for entry in statuses.iter() {
        let status = entry.status();
        // Untracked files are allowed unless they collide with incoming
        // paths; that check needs the fetched commit.
        if status.is_wt_new() && !status.is_index_new() {
            continue;
        }
        if status.intersects(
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
        ) {
            paths.push(entry.path().unwrap_or("<non-utf8 path>").to_owned());
        }
    }
    paths.sort();
    Ok(paths)
}

/// Refuse to update when tracked files have uncommitted changes
fn ensure_clean_worktree(repo: &Repository, force: bool) -> Result<()> {
    if force {
        return Ok(());
    }

    let dirty = dirty_tracked_paths(repo)?;
    if dirty.is_empty() {
        return Ok(());
    }

    Err(anyhow!(
        "Source repository has uncommitted changes:\n  {}\n\nCommit or stash these changes, or re-run with --force to discard them.",
        dirty.join("\n  ")
    ))
}

/// Untracked paths in the worktree
fn untracked_paths(repo: &Repository) -> Result<Vec<String>> {
    let mut options = git2::StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    let statuses = repo
        .statuses(Some(&mut options))
        .context("Failed to inspect repository status")?;

    let mut paths = Vec::new();
    for entry in statuses.iter() {
        let status = entry.status();
        if status.is_wt_new() && !status.is_index_new() {
            paths.push(entry.path().unwrap_or("<non-utf8 path>").to_owned());
        }
    }
    paths.sort();
    Ok(paths)
}

/// Paths touched by the incoming commit relative to HEAD
fn incoming_changed_paths(
    repo: &Repository,
    fetch_commit: &AnnotatedCommit,
) -> Result<Vec<String>> {
    let head_tree = match repo.head() {
        Ok(head) => Some(head.peel_to_tree().context("Failed to peel HEAD to tree")?),
        Err(_) => None,
    };

    let fetched_commit = repo
        .find_commit(fetch_commit.id())
        .context("Failed to find fetched commit")?;
    let fetched_tree = fetched_commit
        .tree()
        .context("Failed to read fetched commit tree")?;

    let diff = repo
        .diff_tree_to_tree(head_tree.as_ref(), Some(&fetched_tree), None)
        .context("Failed to diff incoming changes")?;

    let mut paths = Vec::new();
    for delta in diff.deltas() {
        if let Some(path) = delta.new_file().path().and_then(Path::to_str) {
            paths.push(path.to_owned());
        }
        if let Some(path) = delta.old_file().path().and_then(Path::to_str) {
            paths.push(path.to_owned());
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn path_is_within(path: &str, parent: &str) -> bool {
    if path == parent {
        return true;
    }
    path.strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn paths_conflict(left: &str, right: &str) -> bool {
    path_is_within(left, right) || path_is_within(right, left)
}

/// Refuse to overwrite untracked files that collide with incoming changes
fn ensure_untracked_not_overwritten(
    repo: &Repository,
    fetch_commit: &AnnotatedCommit,
    force: bool,
) -> Result<()> {
    if force {
        return Ok(());
    }

    let untracked = untracked_paths(repo)?;
    if untracked.is_empty() {
        return Ok(());
    }

    let incoming = incoming_changed_paths(repo, fetch_commit)?;
    let mut conflicts = Vec::new();
    for path in untracked {
        if incoming
            .iter()
            .any(|incoming_path| paths_conflict(&path, incoming_path))
        {
            conflicts.push(path);
        }
    }

    if conflicts.is_empty() {
        return Ok(());
    }

    Err(anyhow!(
        "Untracked file(s) would be overwritten by incoming changes:\n  {}\n\nMove or remove them, or re-run with --force.",
        conflicts.join("\n  ")
    ))
}

/// Validate source directory and open repository
fn validate_and_open_repository(source_dir: &Path) -> Result<Repository> {
    if !source_dir.exists() {
        return Err(anyhow!(
            "Source directory does not exist: {}",
            source_dir.display()
        ));
    }

    Repository::open(source_dir).with_context(|| {
        format!(
            "Failed to open git repository at {}. Did you initialize with 'guisu init'?",
            source_dir.display()
        )
    })
}

/// Get the default remote for the repository
fn get_default_remote(repo: &Repository) -> Result<String> {
    if let Ok(head) = repo.head()
        && let Ok(branch_name) = head.shorthand()
        && let Ok(branch) = repo.find_branch(branch_name, git2::BranchType::Local)
        && let Ok(upstream) = branch.upstream()
        && let Some(upstream_name) = upstream.name()?
        && let Some(remote_name) = upstream_name.split('/').nth(2)
    {
        return Ok(remote_name.to_owned());
    }

    let remotes = repo.remotes()?;
    if let Ok(Some(first_remote)) = remotes.get(0) {
        Ok(first_remote.to_owned())
    } else {
        Err(anyhow!(
            "No remotes found. Make sure this repository has at least one remote."
        ))
    }
}

/// Get the upstream branch refspec for the current branch
fn get_upstream_refspec(repo: &Repository) -> Result<Option<String>> {
    if let Ok(head) = repo.head()
        && let Ok(branch_name) = head.shorthand()
        && let Ok(branch) = repo.find_branch(branch_name, git2::BranchType::Local)
        && let Ok(upstream) = branch.upstream()
        && let Some(upstream_name) = upstream.name()?
    {
        // Extract branch name from refs/remotes/<remote>/<branch>
        // e.g., "refs/remotes/origin/main" -> "main"
        if let Some(branch_part) = upstream_name.strip_prefix("refs/remotes/")
            && let Some((_remote, branch)) = branch_part.split_once('/')
        {
            return Ok(Some(branch.to_owned()));
        }
    }
    Ok(None)
}

/// Setup and perform fetch with progress bar
#[expect(
    clippy::expect_used,
    reason = "the progress template and the in-memory git config are constants"
)]
fn setup_fetch_with_progress(repo: &Repository) -> Result<()> {
    let remote_name = get_default_remote(repo)?;
    let mut remote = repo.find_remote(&remote_name)?;

    let refspecs = if let Some(branch) = get_upstream_refspec(repo)? {
        vec![branch]
    } else {
        vec![]
    };

    let progress_bar = ProgressBar::new(100);
    progress_bar.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.cyan} {bar:50.cyan/black} {pos:>3}% {msg:.white.dim}")
            .expect("Invalid progress bar template")
            .progress_chars("━━╸ "),
    );

    let mut callbacks = RemoteCallbacks::new();
    let git_config = git2::Config::open_default()
        .unwrap_or_else(|_| git2::Config::new().expect("Failed to create git config"));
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
    fetch_options.download_tags(AutotagOption::Auto);

    debug!("Fetching from remote");
    progress_bar.set_message("Fetching updates...");

    remote
        .fetch(&refspecs, Some(&mut fetch_options), None)
        .with_context(|| "Failed to fetch from remote. Check your network connection.")?;

    progress_bar.finish_and_clear();

    Ok(())
}

/// Analyze fetch result and return merge analysis
fn analyze_fetch_result(repo: &Repository) -> Result<AnnotatedCommit<'_>> {
    let fetch_head = repo
        .find_reference("FETCH_HEAD")
        .context("Failed to find FETCH_HEAD after fetch")?;

    repo.reference_to_annotated_commit(&fetch_head)
        .context("Failed to get fetch commit")
}

/// Handle different merge scenarios
fn handle_merge_scenarios(
    repo: &Repository,
    fetch_commit: &AnnotatedCommit,
    source_dir: &Path,
    rebase: bool,
    force: bool,
) -> Result<()> {
    ensure_clean_worktree(repo, force)?;

    let analysis = repo
        .merge_analysis(&[fetch_commit])
        .context("Failed to analyze merge")?;

    if analysis.0.is_up_to_date() {
        info!("Already up to date");
        return Ok(());
    }

    if analysis.0.is_fast_forward() {
        debug!("Performing fast-forward merge");
        perform_fast_forward(repo, fetch_commit, force)
            .context("Failed to perform fast-forward merge")?;

        let commit_count = count_new_commits(repo, fetch_commit)?;
        info!(commits = commit_count, "Successfully updated");
        println!(
            "✓ Updated successfully ({} new commit{})",
            commit_count,
            if commit_count == 1 { "" } else { "s" }
        );
    } else if analysis.0.is_normal() {
        if rebase {
            debug!("Performing rebase");
            println!("Branches have diverged. Rebasing local changes...");

            perform_rebase(repo, fetch_commit, force).context("Failed to perform rebase")?;

            let commit_count = count_new_commits(repo, fetch_commit)?;
            info!(commits = commit_count, "Successfully rebased and updated");
            println!(
                "✓ Rebased successfully ({} new commit{})",
                commit_count,
                if commit_count == 1 { "" } else { "s" }
            );
        } else {
            warn!("Manual merge required");
            return Err(anyhow!(
                "Cannot fast-forward. Your local repository has diverged from the remote.\n\
                Please resolve this manually:\n\
                  cd {}\n\
                  git pull --rebase\n\
                \n\
                Or use: guisu update --rebase",
                source_dir.display()
            ));
        }
    } else {
        return Err(anyhow!(
            "Unknown merge state. Please update manually:\n\
              cd {}\n\
              git pull",
            source_dir.display()
        ));
    }

    Ok(())
}

/// Apply changes after update, including configured pre/post hooks
fn apply_changes_after_update(context: &mut RuntimeContext) -> Result<()> {
    let mut apply_cmd = crate::cmd::apply::ApplyCommand {
        files: vec![],
        dry_run: false,
        force: false,
        interactive: false,
        backup: false,
    };

    crate::apply_with_hooks(&mut apply_cmd, context, true).context("Failed to apply changes")
}

/// Run the update command implementation
///
/// Pulls the latest changes from the remote repository and optionally applies them.
fn run_impl(context: &mut RuntimeContext, apply: bool, rebase: bool, force: bool) -> Result<()> {
    let source_dir = context.source_dir();
    let repo = validate_and_open_repository(source_dir)?;

    // Refuse before fetching when tracked/index changes are present.
    ensure_clean_worktree(&repo, force)?;

    let remote_name = get_default_remote(&repo)?;
    let remote_url = repo
        .find_remote(&remote_name)
        .ok()
        .and_then(|r| r.url().ok().map(str::to_owned))
        .unwrap_or_else(|| source_dir.display().to_string());

    info!("Updating repository from {}", remote_url);

    setup_fetch_with_progress(&repo)?;

    let fetch_commit = analyze_fetch_result(&repo)?;

    handle_merge_scenarios(&repo, &fetch_commit, source_dir, rebase, force)?;

    if apply {
        apply_changes_after_update(context)?;
    }

    Ok(())
}

/// Fast-forward the current state to the fetched commit
///
/// The caller has already confirmed via merge analysis that the fetched
/// commit descends from HEAD, so a hard reset produces exactly the
/// fast-forward result (like `git reset --hard <fetched>` after `git fetch`):
/// on a branch it advances that branch, with a detached HEAD it moves HEAD.
/// Refuses dirty tracked state and untracked path collisions unless `force`.
fn perform_fast_forward(
    repo: &Repository,
    fetch_commit: &AnnotatedCommit,
    force: bool,
) -> Result<()> {
    ensure_clean_worktree(repo, force)?;
    ensure_untracked_not_overwritten(repo, fetch_commit, force)?;

    let commit_id = fetch_commit.id();

    let object = repo
        .find_object(commit_id, Some(git2::ObjectType::Commit))
        .context("Failed to find fetched commit")?;

    repo.reset(
        &object,
        git2::ResetType::Hard,
        Some(
            git2::build::CheckoutBuilder::new()
                .force()
                .remove_untracked(false),
        ),
    )
    .context("Failed to fast-forward to fetched commit")?;

    debug!(commit = %commit_id, "Fast-forward complete");
    Ok(())
}

/// Perform a rebase operation, refusing dirty state unless forced
fn perform_rebase(repo: &Repository, fetch_commit: &AnnotatedCommit, force: bool) -> Result<()> {
    use git2::RebaseOptions;

    ensure_clean_worktree(repo, force)?;
    ensure_untracked_not_overwritten(repo, fetch_commit, force)?;

    let head = repo.head().context("Failed to get HEAD")?;
    let head_commit_obj = head.peel_to_commit().context("Failed to get HEAD commit")?;
    let head_commit = repo
        .find_annotated_commit(head_commit_obj.id())
        .context("Failed to convert HEAD commit to annotated commit")?;

    let branch_name = head
        .shorthand()
        .context("Failed to get branch name")?
        .to_owned();

    debug!(branch = %branch_name, "Starting rebase");

    let mut rebase_options = RebaseOptions::new();
    let mut rebase = repo
        .rebase(
            Some(&head_commit),
            Some(fetch_commit),
            None,
            Some(&mut rebase_options),
        )
        .context("Failed to initialize rebase")?;

    while let Some(op) = rebase.next() {
        let operation = op.context("Failed to get rebase operation")?;
        let commit_id = operation.id();
        debug!(commit = %commit_id, "Rebasing commit");

        rebase
            .commit(None, &repo.signature()?, None)
            .with_context(|| format!("Failed to apply commit {commit_id} during rebase"))?;
    }

    rebase.finish(None).context("Failed to finish rebase")?;

    debug!("Rebase complete");
    Ok(())
}

/// Count how many new commits were pulled
fn count_new_commits(repo: &Repository, new_commit: &AnnotatedCommit) -> Result<usize> {
    let head = repo.head().context("Failed to get HEAD")?;
    let head_commit = head
        .peel_to_commit()
        .context("Failed to peel HEAD to commit")?;

    let new_commit_obj = repo
        .find_commit(new_commit.id())
        .context("Failed to find new commit")?;

    let mut revwalk = repo.revwalk().context("Failed to create revwalk")?;
    revwalk
        .push(new_commit_obj.id())
        .context("Failed to push new commit")?;
    revwalk
        .hide(head_commit.id())
        .context("Failed to hide old commit")?;

    let count = revwalk.count();
    Ok(count)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use tempfile::TempDir;

    /// Create a repo with two commits on the given initial branch and return
    /// the ids of both commits (the second is the "fetched" commit).
    ///
    /// HEAD, the index, and the worktree all start clean at the first commit;
    /// the second commit is an unreferenced commit object used as `FETCH_HEAD`.
    fn repo_with_two_commits(dir: &Path, initial_head: &str) -> (Repository, git2::Oid, git2::Oid) {
        let mut opts = git2::RepositoryInitOptions::new();
        opts.initial_head(initial_head);
        let repo = Repository::init_opts(dir, &opts).unwrap();

        // Fixed signature — repo.signature() would fall back to the global
        // git config (user.name/user.email), which CI environments lack.
        let sig = git2::Signature::now("guisu test", "test@guisu.local").unwrap();

        std::fs::write(dir.join("file.txt"), "v1").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("file.txt")).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let first = repo
            .commit(Some("HEAD"), &sig, &sig, "first", &tree, &[])
            .unwrap();

        let tree_id2 = {
            let odb = repo.odb().unwrap();
            let blob_id2 = odb.write(git2::ObjectType::Blob, b"v2").unwrap();
            let added_id = odb.write(git2::ObjectType::Blob, b"added-v2").unwrap();
            let mut builder = repo.treebuilder(None).unwrap();
            builder
                .insert("file.txt", blob_id2, git2::FileMode::Blob.into())
                .unwrap();
            builder
                .insert("added.txt", added_id, git2::FileMode::Blob.into())
                .unwrap();
            builder.write().unwrap()
        };

        let tree2 = repo.find_tree(tree_id2).unwrap();
        let parent = repo.find_commit(first).unwrap();
        let second = repo
            .commit(None, &sig, &sig, "second", &tree2, &[&parent])
            .unwrap();

        drop(tree);
        drop(tree2);
        drop(parent);

        (repo, first, second)
    }

    #[test]
    fn test_fast_forward_detached_head() {
        let temp = TempDir::new().unwrap();
        let (repo, first_id, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/guisu");

        // Detach HEAD at the first commit
        repo.set_head_detached(first_id).unwrap();

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, false).unwrap();

        let head = repo.head().unwrap();
        assert!(!head.is_branch());
        assert_eq!(head.peel_to_commit().unwrap().id(), fetched_id);
    }

    #[test]
    fn test_fast_forward_custom_branch_name() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/guisu");

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, false).unwrap();

        let head = repo.head().unwrap();
        assert_eq!(head.shorthand().unwrap(), "guisu");
        assert_eq!(head.peel_to_commit().unwrap().id(), fetched_id);
    }

    #[test]
    fn test_fast_forward_main_branch() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, false).unwrap();

        let head = repo.head().unwrap();
        assert_eq!(head.shorthand().unwrap(), "main");
        assert_eq!(head.peel_to_commit().unwrap().id(), fetched_id);
    }

    #[test]
    fn test_fast_forward_clean_worktree_updates_files() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, false).unwrap();

        assert_eq!(
            std::fs::read_to_string(temp.path().join("file.txt")).unwrap(),
            "v2"
        );
        assert_eq!(
            std::fs::read_to_string(temp.path().join("added.txt")).unwrap(),
            "added-v2"
        );
    }

    #[test]
    fn test_fast_forward_rejects_dirty_tracked_file_without_force() {
        let temp = TempDir::new().unwrap();
        let (repo, first_id, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");
        std::fs::write(temp.path().join("file.txt"), "dirty").unwrap();

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        let error = perform_fast_forward(&repo, &fetch_commit, false)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("uncommitted changes"),
            "dirty worktree must be reported: {error}"
        );
        assert!(
            error.contains("--force"),
            "error should mention --force: {error}"
        );
        assert_eq!(
            std::fs::read_to_string(temp.path().join("file.txt")).unwrap(),
            "dirty",
            "dirty file must be preserved"
        );
        assert_eq!(
            repo.head().unwrap().peel_to_commit().unwrap().id(),
            first_id,
            "HEAD must not move when refused"
        );
    }

    #[test]
    fn test_fast_forward_force_allows_dirty_tracked_file() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");
        std::fs::write(temp.path().join("file.txt"), "dirty").unwrap();

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, true).unwrap();

        assert_eq!(
            repo.head().unwrap().peel_to_commit().unwrap().id(),
            fetched_id
        );
        assert_eq!(
            std::fs::read_to_string(temp.path().join("file.txt")).unwrap(),
            "v2"
        );
    }

    #[test]
    fn test_fast_forward_allows_non_conflicting_untracked_file() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");
        std::fs::write(temp.path().join("untracked.txt"), "local").unwrap();

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        perform_fast_forward(&repo, &fetch_commit, false).unwrap();

        assert_eq!(
            std::fs::read_to_string(temp.path().join("untracked.txt")).unwrap(),
            "local"
        );
    }

    #[test]
    fn test_fast_forward_rejects_untracked_file_colliding_with_incoming() {
        let temp = TempDir::new().unwrap();
        let (repo, _, fetched_id) = repo_with_two_commits(temp.path(), "refs/heads/main");
        std::fs::write(temp.path().join("added.txt"), "local untracked").unwrap();

        let fetch_commit = repo.find_annotated_commit(fetched_id).unwrap();
        let error = perform_fast_forward(&repo, &fetch_commit, false)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("added.txt"),
            "conflicting untracked path should be named: {error}"
        );
        assert_eq!(
            std::fs::read_to_string(temp.path().join("added.txt")).unwrap(),
            "local untracked"
        );
    }

    #[test]
    fn test_paths_conflict_detects_parent_child_and_exact_matches() {
        assert!(paths_conflict("foo", "foo"));
        assert!(paths_conflict("foo/bar", "foo"));
        assert!(paths_conflict("foo", "foo/bar"));
        assert!(!paths_conflict("foo", "foobar"));
        assert!(!paths_conflict("foo/bar", "foo/baz"));
    }
}
