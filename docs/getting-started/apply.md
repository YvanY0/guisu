# Getting Started — `apply`

`guisu apply` materialises the source state into the destination directory, applying templates and decrypting files. By default, source is authoritative: changed destination files are overwritten, and unchanged files are skipped. Use `-i` to review changes before applying. `guisu update` runs `git pull` followed by `apply`.

## Basic usage

```bash
guisu apply                 # apply everything
guisu apply --dry-run       # show what would change, do not write
guisu apply -i              # review each file's diff before applying
guisu apply --force         # apply without the interactive review
guisu apply --backup        # keep copies of overwritten/removed paths for undo
guisu apply path1 path2     # apply only specific paths
guisu undo                  # restore the latest --backup run
```

## What apply does

For each managed path, Guisu compares the rendered, decrypted source with the destination. If they differ or the destination is missing, `apply` writes the source version. Local destination edits are overwritten by default; the database's last-applied state is still used by `status` and other commands, but does not block a normal apply.

Source directories are created or updated, including their modes. Source symlinks are created as links (including dangling targets); an existing file, symlink, or empty directory at the destination is replaced, while a non-empty directory is not removed and causes an error. Remove directives from `.guisu/state.toml` run before entries are applied.

`guisu update` fetches and updates the source repository before applying. It refuses uncommitted changes to tracked files and refuses incoming changes that would overwrite a colliding untracked file; pass `--force` to bypass both guards.

Mutating commands (`apply`, `update`, `edit`, `undo`, and `init --apply`) take an exclusive lock under the state directory. A second guisu process fails immediately instead of interleaving writes.

## Backup and undo

Pass `--backup` to copy each existing destination file, symlink, or directory tree under `${XDG_STATE_HOME:-~/.local/state}/guisu/backups/<run-id>/` before it is overwritten or removed. Paths created by the run are recorded so they can be removed again. `--dry-run` does not create backups.

`guisu undo` restores the latest run by default; pass a run id to select an older one, or `--dry-run` to preview. Undo removes paths the backed-up run created (leaving non-empty directories in place with a warning), restores overwritten files and links with their modes, and never deletes extra files or replaces a directory with a file.

## Interactive mode

`-i` handles changed files one at a time. It prints the file's diff, then offers **Apply**, **Skip**, or **Quit**. Quit stops the whole run. Files that already match the source are skipped, and new files are created without a review because there is no destination content to compare.

```bash
guisu apply --interactive
```

> [!TIP]
> **Pipe-friendly output**
> `guisu apply --dry-run` prints a list of planned changes. Combine with `guisu info` for a complete preview before a real apply.

> [!NOTE]
> **Output order**
> Files are written sequentially in path-sorted order (e.g. `.zshrc` before `.config/zsh/conf.d/00_utils.zsh`). The order is deterministic across runs and matches what `guisu diff` shows. Earlier versions applied entries in parallel via rayon, which made the print order non-deterministic; sequential execution trades a small amount of throughput for predictable, log-friendly output. For very large repos the per-entry overhead is bounded — entries that already match the destination short-circuit on `needs_update` and cost only a `stat` + read.



## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All changes applied (or nothing to do). |
| `1` | An error occurred. |

For drift detection in CI, use `guisu verify` — it exits 1 on drift, 0 on a clean state. Run `guisu doctor` to check paths, config, identities, state database, git, and hooks.

## Hooks

`apply` runs pre- and post-hooks from `.guisu/hooks/pre/` and `.guisu/hooks/post/` around the apply. Hooks run for a top-level apply with no positional files and without `--dry-run`; the apply steps of `update`, `init --apply`, and `edit --apply` also run hooks. Hook `cmd` strings are rendered as templates. See [Hooks](../user-guide/hooks.md).

## Next step

Read the [User Guide](../user-guide/file-attributes.md) for the file-attribute conventions, or jump to [Templates](../user-guide/templates.md) if your dotfiles need environment-specific rendering.
