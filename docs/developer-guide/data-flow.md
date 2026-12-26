# Data Flow

This page traces the major commands through the layers. Each flow is the same shape: parse args → load config → load identities → read source → build target → compare with destination → write changed entries → update database.

## `guisu apply`

The core command. Materialises source into destination. The flow is:

1. **Parse CLI args** — `--interactive`, `--dry-run`, `--force`, `--backup`, source/destination overrides. Before loading config or the state DB, mutating commands (`apply`, `update`, `edit`, `undo`, `init --apply`) take the exclusive `guisu.lock` under the state directory and fail fast if another process holds it.
2. **Load `.guisu.toml`** + any platform-specific variable files; merge them. A `.guisu.toml.j2` template is rendered with system, environment, and guisu path context (no user `[variables]` yet) and cached in the state DB under a key covering template content and context hash, so env/hostname/source path changes invalidate it.
3. **Load post-quantum age identities** from the configured identity files.
4. **Build the template engine** and a context populated with system info, guisu metadata, and user variables.
5. **Read `SourceState`** — walk the source directory, sort entries deterministically, then process them in parallel via rayon. The walk includes regular files, real directories, and real symlinks (never following links), applies the ignore matcher with the directory flag, reads file modes (directories carry no mode), and records link targets. Directory and symlink names are not extension-stripped.
6. **Build `TargetState`** — for each source entry, decrypt `.age` files and render `.j2` templates in parallel. Directories and symlinks pass through without transformation.
7. **Open the redb database** at `${XDG_STATE_HOME:-~/.local/state}/guisu/state.db` (mode `0600` on Unix).
8. **Validate `Metadata::remove` and `Metadata::mode` directives**, including path boundaries and octal mode values, before any destination mutation.
9. **Apply `Metadata::remove` and `Metadata::mode` directives** after source reading and target construction, before entries. Paths are dest-relative with a leading `~/` resolved against the destination root; absolute paths, `..`, and symlinked parents escaping the destination root are rejected. Missing paths are skipped, dangling symlinks are unlinked, and declared symlinks are skipped for chmod. Existing files and directories are chmod-ed exactly; already-correct paths are left untouched. Directories created from managed source entries start with a restricted mode and receive the declared mode before child files are written. These directives still run when the source has no entries.
10. **For each entry in the target state** (sequential, so writes are deterministic):
    1. Read the corresponding destination content and compare it with the target.
    2. Skip entries that already match. Otherwise, default apply writes the target, regardless of local destination edits.
    3. Inline `age:` values are decrypted strictly by default (`failOnDecryptError = true`): an actual ciphertext that fails to decrypt or has no identity fails the write. Ordinary text containing `image:`, `message:`, or a short `age:` is not treated as ciphertext. With `false`, failures warn and leave ciphertext intact.
    4. With `--interactive`, display the current file's diff and ask whether to apply, skip, or quit; quit stops the run.
    5. Update the database with the new hash and mode after a successful write. Directories are created if missing and receive an explicit declared mode immediately, before child entries are applied; undeclared directory modes remain unmanaged. Symlinks are created as links, including dangling targets.
11. **Show stats** — counts of added / modified / skipped / errored entries.

With `--backup` (and only outside `--dry-run`), each destination path is captured before `apply` modifies or removes it. Captures are written immediately to a per-run directory under the state directory's `backups/` tree (files, symlinks, recursive directory trees, modes, and paths that did not previously exist) with a JSON manifest, so even a partial apply can be undone.

Steps 5 and 6 use rayon for parallel processing. Steps 9 and 10 are sequential so writes happen in a deterministic order and a mid-apply crash leaves the destination in a recoverable state.

## `guisu undo`

1. Select the latest backup run with a manifest under `${XDG_STATE_HOME:-~/.local/state}/guisu/backups/`, or the explicit run id.
2. Validate the run id, every manifest path (normal components only), destination containment including symlinked parents, and each stored payload reference before touching anything.
3. In reverse capture order, remove paths that `apply` created (leaving non-empty directories with a warning) and restore existing files, symlinks, directory modes, and recorded directory trees. A directory is never replaced by a file or symlink, and extra files are never deleted. `--dry-run` prints the plan without writes.

## `guisu doctor`

1. Load config and the state DB through the normal runtime context.
2. Run read-only checks over the source, dotfiles, and destination directories; config file, `.guisu/state.toml`, and merged ignore rules; identity loading and Unix identity permissions; state DB readability and permissions; git repository, branch, remote, and dirty tracked files; and hook loading.
3. Report `ok` / `warn` / `fail` lines (or JSON with `--json`). Warnings exit 0; any failure exits 1.

## `guisu init`

1. Classify the input. Local paths (starting with `/`, `.`, `~`, containing `\`, or naming an existing path) win over shorthand. Full URLs containing `://` or starting with `git@` are used verbatim. Otherwise `owner/repo` or a username becomes a GitHub URL; `--ssh` affects only guessed shorthand URLs. Invalid shorthand errors.
2. Determine the target directory (default `~/.local/share/guisu`).
3. For a clone, inspect an existing target: a repository with the same `origin` is already initialised, a different `origin` errors, and a non-empty non-repository directory errors.
4. Clone the repository (in-process via the `git2` crate), or create a local directory.
5. With `--apply`, run apply over all entries, including configured hooks.

## `guisu add`

1. Resolve the path: expand `~`, make it absolute, verify it exists.
2. Compute the target path: strip the `$HOME` prefix.
3. If `--encrypt` was passed, encrypt the content to configured `[age]` recipients (or identities when `derive = true`) and append `.age` as the suffix. `--template` instead appends `.j2`. Otherwise the file is used as-is.
4. Copy the (possibly transformed) file to the source directory, preserving metadata.

## `guisu update`

1. Open the source repo via `git2`.
2. Refuse uncommitted changes to tracked files unless `--force`.
3. `git fetch origin`.
4. Fast-forward, or rebase with `--rebase`; refuse untracked files that collide with incoming paths unless `--force`. If there are conflicts, error out (the user must resolve them manually).
5. Unless `--apply` is disabled, run apply including configured hooks.

## `guisu edit`

1. Map the destination path back to the source path (look for `.j2` / `.age` suffixes).
2. For an `.age` source, decrypt to a temp file. For a regular file containing actual inline `age:` values, decrypt each value into a marker-wrapped plaintext; otherwise edit the source directly.
3. Create a `0700` temp directory and `0600` temp file under the system temp directory. Resolve the editor from `[general] editor` / `editorArgs`, then `$VISUAL`, then `$EDITOR` (parsed into command and arguments with shell-style splitting), and wait for it to exit.
4. If the content changed, re-encrypt using configured `[age]` recipients (falling back to identities), preserving the source permissions. Inline editing requires valid, ordered marker pairs; missing, duplicated, reordered, or corrupted markers abort without writing the source.
5. Remove the temp directory. With `--apply`, run apply including hooks.

The temp directory and file are deleted when the editor exits. Secure erasure (overwrite before unlink) is not implemented.

## Parallel processing

The engine uses [rayon](https://docs.rs/rayon) for two passes:

| Pass | Operation | What parallelises |
| --- | --- | --- |
| Read source | `SourceState::read_with_matcher(root, matcher)` | One task per file system entry after sorting: read file bytes, read mode/metadata for files and directories, read link targets for symlinks, parse file attributes. |
| Build target | `TargetState::from_source(source, processor, context)` | One task per source entry: decrypt (if `.age`) and render (if `.j2`) for files; directories and symlinks pass through. |

Sequential steps (`write`, `update db`, `compare`) stay single-threaded to keep the on-disk state coherent and the diff output stable.

## See also

- [Three-State Model](three-state-model.md) — the four stores the flows above touch.
- [Crates — guisu-engine](crates.md#guisu-engine) — the types in the flow.
