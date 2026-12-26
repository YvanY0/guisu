# Commands

This page enumerates every guisu subcommand. Run `guisu <subcommand> --help` for the authoritative flag list; this page is the curated overview.

> [!NOTE]
> **How the page is organised**
> Top-level commands first, then sub-commands grouped under their parents (`age`, `ignored`, `templates`, `hooks`). Flags shown are the curated highlights; the full set comes from `--help`.



## Top-level commands

| Command | Purpose |
| --- | --- |
| `guisu init [PATH_OR_REPO]` | Clone a dotfiles repo or initialise a new one locally. |
| `guisu add PATH...` | Copy files from the destination into the source repo. |
| `guisu apply [FILES]...` | Render the source state and write to the destination. |
| `guisu diff [FILES]...` | Show the differences between target and destination. |
| `guisu status [FILES]...` | Per-file status (`Latent` / `Ahead` / `Behind` / `Conflict` / `Steady`). |
| `guisu cat PATHS...` | Print the rendered (target) content of one or more files. |
| `guisu edit PATH` | Open the source file in `$EDITOR` with transparent decrypt/encrypt. |
| `guisu update` | Fetch, merge (or rebase), and apply. |
| `guisu undo` | Restore destination paths from a previous `apply --backup` run. |
| `guisu doctor` | Check paths, config, identities, state database, git, and hooks. |
| `guisu verify` | Verify destination matches source; exits non-zero on drift (CI-friendly). |
| `guisu info` | Print resolved source / destination / version / configuration. |
| `guisu variables` | Print all template variables available in the current context. |
| `guisu completion <SHELL>` | Generate a shell completion script (zsh, bash, fish). |
| `guisu age` | See age subcommand group. |
| `guisu ignored` | See ignored subcommand group. |
| `guisu templates` | See templates subcommand group. |
| `guisu hooks` | See hooks subcommand group (run, list, show, plan). |

### `guisu init`

```bash
guisu init [PATH_OR_REPO] [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--apply`, `-a` | Apply changes after initialisation (off by default). |
| `--depth N` | Shallow clone with the given commit depth. |
| `--branch NAME` | Clone the specified branch. |
| `--ssh` | Use SSH instead of HTTPS when guessing the GitHub URL. |
| `--recurse-submodules` | Clone submodules recursively. |

`PATH_OR_REPO` accepts a local path, a full clone URL, or a GitHub shorthand:

- A full URL (`https://...`, `ssh://...`, or `git@...`) is used verbatim.
- `owner/repo` or `owner/repo.git` expands to `github.com/owner/repo`.
- A bare username expands to `github.com/USER/dotfiles`.
- A local path wins over shorthand when it starts with `/`, `.`, `~`, or contains `\`, or when the path already exists. An existing path named like a username is treated as local.

`--ssh` only changes shorthand URLs; a full URL is left unchanged. Invalid shorthand references error. Cloning into an existing repository succeeds when its `origin` matches and errors when it has a different remote; a non-empty non-repository target also errors. The default source directory is `~/.local/share/guisu`.

`--apply` runs the apply step after initialisation, including configured hooks.

### `guisu add`

```bash
guisu add PATH... [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--encrypt`, `-E` | Encrypt the file with age; store as `name.age`. |
| `--template`, `-t` | Store the file as `name.j2` for Jinja rendering. |
| `--autotemplate`, `-a` | Auto-detect template variables; store as `name.j2` (implies `--template`). |
| `--create`, `-c` | Create-once: only copy if the destination doesn't already exist. |
| `--force`, `-f` | Overwrite an existing source entry. |
| `--secrets {ignore\|warning\|error}` | How to handle files containing secrets (default `warning`). |

A symlink is added as a symlink, not as a copy of what it points at. `--encrypt` writes to the configured `[age] recipient(s)`; when none are configured, it derives recipients from the configured identities only if `[age] derive = true`.

### `guisu apply`

```bash
guisu apply [FILES]... [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--dry-run`, `-n` | Show planned changes without writing. |
| `--force`, `-f` | Skip the interactive review and apply the source. |
| `--backup` | Copy existing destination paths to the state backups directory before modifying or removing them. |
| `--interactive`, `-i` | Show each changed file's diff, then prompt to apply, skip, or quit. |

By default, apply overwrites destination changes with source. Matching files
are skipped. Use `-i` to review each file before it is written; `--force`
applies the same files without that review. New files are created without a
review, because there is no destination content to compare.

Each file is written to a temporary file next to its destination and then
renamed into place, so an interrupted run never leaves a half-written file
behind. A destination file that is a symlink keeps its symlink: the content goes
to the file the link points at when its resolved target stays inside the
canonical destination root. Apply rejects a file symlink whose target is
outside that root. Destination directory symlinks are rejected for managed
directory entries, including when their mode already matches a declaration.

Source directories are created and never chmod-ed; their modes are not
managed (git does not record directory permissions). An existing regular file
at a managed directory path is an error and is left unchanged. Destination
directory symlinks are rejected rather than followed. Paths declared in the
`[mode]` table of `.guisu/state.toml` are chmod-ed to the declared octal mode
on every run, files and directories alike, before entries are applied. Source
symlinks are
created as symlinks, including links with dangling targets; an existing file,
symlink, or empty directory at the destination is replaced, while a non-empty
directory is left in place and causes an error. Hooks run around a top-level
apply with no positional file arguments and no `--dry-run`.

With `--backup`, existing destination files, symlinks, and directory trees are
copied under `${XDG_STATE_HOME:-~/.local/state}/guisu/backups/<run-id>/` before
they are overwritten or removed; paths that did not exist are recorded too.
Nothing is backed up during `--dry-run`. Restore a run with `guisu undo`.

### `guisu diff`

```bash
guisu diff [FILES]... [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--interactive`, `-i` | Open the interactive diff viewer. |
| `--pager` | Pipe output through `$PAGER`. |

Shows a diff between target and destination. The format follows `[ui] diffFormat` (`unified` / `split` / `inline`). Honours the same source/destination overrides as `apply`.

Non-interactive diff reports directory creation and mode changes and symlink target changes as well as file content. The interactive viewer shows textual file diffs only.

Files are listed in path order, and the order does not change between runs.

For hooks, the section after "Processing hooks" compares the current hooks against the state from the last run and shows script and command content diffs (rendered for `.j2` scripts and `cmd` templates) alongside attribute changes. Content for the old side comes from the last run, so hooks must have run at least once with the new script before a content diff appears.

### `guisu status`

```bash
guisu status [FILES]... [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--all` | Show synced (`Steady`) entries too (hidden by default). |
| `--tree` | Render output as a tree. |
| `--absolute` | Show full destination paths instead of chezmoi-style relative paths. |

Per-file status output, one line per entry. Statuses: `Latent` (to deploy), `Ahead` (local changes), `Behind` (source updated), `Conflict`, `Steady` (synced). Positional paths match at component boundaries, so a directory argument selects all entries beneath it.

### `guisu cat`

```bash
guisu cat PATHS...
```

Print the rendered (decrypted + templated) target content to stdout. Useful for debugging templates without applying. Accepts multiple paths.

### `guisu edit`

```bash
guisu edit PATH [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--apply`, `-a` | Run `apply` after a successful save. Also enabled by `[edit] apply = true`. |

Decrypts `.age` files or inline `age:` values, opens the result in `$EDITOR`, and re-encrypts on save. Temporary content lives in a `0700` directory with a `0600` file under the system temp directory; source permissions are preserved on write. Re-encryption uses configured `[age]` recipients, falling back to configured identities. Inline values appear as plaintext between visible marker pairs; invalid, missing, or reordered markers abort without writing the source. `$VISUAL`/`$EDITOR` values are split into command and arguments like a shell. With `--apply`, hooks run around the apply that follows a modified save.

### `guisu update`

```bash
guisu update [FLAGS]
```

| Flag | Effect |
| --- | --- |
| `--rebase`, `-r` | Rebase (instead of erroring) when branches have diverged. |
| `--apply`, `-a` | Apply after pulling (default: on). |
| `--force`, `-f` | Skip the dirty-worktree and untracked-collision guards; local changes may be discarded. |

Fetch from the source repo's remote, fast-forward or (with `--rebase`) rebase, then apply. `update` refuses to run when tracked files have uncommitted changes, and refuses incoming changes that would overwrite an untracked file (including a parent/child path collision); `--force` bypasses both guards. When branches have diverged and `--rebase` is not set, `update` errors and tells you to resolve manually. When `update` applies, it runs configured hooks around the apply.

### `guisu undo`

```bash
guisu undo [RUN] [FLAGS]
```

Restore destination paths from a run created by `guisu apply --backup`. With no
`RUN`, the latest run with a manifest under the state backups directory is
restored. Existing files, symlinks, directories, and removed directory trees
are restored, and paths that `apply` created are removed (a non-empty created
directory is left in place with a warning). Extra files not present in the
backup are never deleted, and a destination directory is never replaced by a
restored file or symlink.

| Flag | Effect |
| --- | --- |
| `--dry-run`, `-n` | Print planned restore actions without changing anything. |

### `guisu doctor`

```bash
guisu doctor [FLAGS]
```

Check the resolved setup and report `[ok]`, `[warn]`, or `[fail]` per check.
Warnings do not affect the exit code; any failed check exits 1. The report
covers the source, dotfiles, and destination directories; the config file,
`.guisu/state.toml`, and ignore rules; age identity loading and Unix identity
file permissions; state database readability and permissions; the git
repository, branch, remote, and dirty tracked files; and hook loading.

| Flag | Effect |
| --- | --- |
| `--json` | Emit the report as JSON (`ok` plus a `checks` array). |

### `guisu info`

```bash
guisu info [FLAGS]
```

Print the resolved source directory, working tree, destination directory, and version. With `--all`, also print build info, public key fingerprints, and configuration. With `--json`, machine-readable.

> [!TIP]
> **Use info for first-time setup debugging**
> If `guisu apply` cannot find your source dir, run `guisu info --all` to see what Guisu resolved. Most "why is nothing happening?" questions answer themselves in this output.

> [!NOTE]
> **How the age identity is reported**
> The `Age` section lists the identity files in effect: the ones you configured
> (`[age] identity` / `[age] identities`), or the default
> `~/.config/guisu/key.txt` when you configured none. `not configured` means no
> identity path could be determined at all. `some files not found` means a
> listed identity file is actually missing from disk.



### `guisu variables`

```bash
guisu variables [FLAGS]
```

Print every variable available in the current template context: system, guisu, user-defined, and platform-specific. `--builtin` shows only system + guisu; `--user` shows only user-defined; `--json` emits machine-readable.

### `guisu completion`

```bash
guisu completion <SHELL>
```

Print a shell completion script for `bash`, `elvish`, `fish`, `powershell`, or `zsh`. Load it with `eval "$(guisu completion zsh)"` (see [Installation](../installation.md#shell-completion)).

### `guisu verify`

```bash
guisu verify [PATHS]... [FLAGS]
```

Verify that the destination filesystem matches the source. Exits
non-zero when any drift is detected; silent on both success and
drift. Designed for CI: `guisu verify && echo "no drift"`.

Walks the source tree, renders the target state (template expansion,
age decryption), then compares each entry against the destination.
By default it checks files, directories, symlinks, and
`Metadata::remove` paths. Symlinks are compared by their stored target,
including dangling links. A create-once entry is only drift while its
destination is missing; once present, local changes to it are not drift.
A path declared in `[mode]` in `.guisu/state.toml` is also drift-checked:
its destination mode must equal the declared octal mode, for files and
directories alike. Hooks and scripts are skipped in v1 — run `guisu status` if you also need to
check hook source drift. To see *what* drifted, run `guisu diff`.

`guisu verify` recurses into all managed entries; it does not limit recursion depth. Use `--include`/`--exclude` to filter which entry types are checked.

`PATHS` are interpreted dest-relative: `.bashrc` and `~/.bashrc` both select
`<dest>/.bashrc`, and an absolute path must lie under the destination root.
`..` traversal is rejected with an error. A path matches descendants at
component boundaries, so a directory selects everything beneath it. Positional
paths also filter `Metadata::remove` checks. Remove paths use the same lexical
resolution as `apply`: a leading `~/` resolves against the destination root,
absolute paths and `..` are rejected, and a dangling symlink still counts as
present until unlinked.

| Flag | Effect |
| --- | --- |
| `--exclude TYPES` | Exclude entry types (comma-separated: `dirs,files,symlinks,remove`). |
| `--include TYPES` | Include only these entry types. Default: `dirs,files,symlinks,remove`. |

`--include` and `--exclude` are mutually exclusive; combining them
errors out.

**Exit codes**

| Code | Meaning |
| --- | --- |
| 0 | All selected entries match between source and destination. |
| 1 | Drift detected, or an error occurred. |

**Example**

```bash
$ guisu verify
$ echo $?
0
$ # ... user edits ~/.bashrc by hand ...
$ guisu verify
$ echo $?
1
$ guisu diff
... shows the drift ...
$ guisu apply
$ guisu verify
$ echo $?
0
```

**CI usage**

A typical GitHub Actions step:

```yaml
- name: Verify dotfiles match
  run: |
    cargo install --path crates/cli --root ./install
    ./install/bin/guisu verify
```

The step fails when the destination has drifted from the source,
catching manual edits, missed `guisu apply` runs, or
pull-then-forget workflows.

## Subcommand groups

### `guisu age`

| Subcommand | Purpose |
| --- | --- |
| `guisu age generate [-o FILE]` | Create a new post-quantum age identity (default: the identity configured in `.guisu.toml`, else `~/.config/guisu/key.txt`). Existing keys are never overwritten. |
| `guisu age show [--full]` | Print a short fingerprint for each configured identity. `--full` prints the complete public keys. |
| `guisu age encrypt [VALUE]` | Encrypt a value to the inline `age:base64,...` format. |
| `guisu age decrypt VALUE` | Decrypt an inline-encrypted value. |
| `guisu age migrate --to NEW` | Re-encrypt `.age` files and inline values from configured post-quantum identities to a new post-quantum identity. |

`guisu age encrypt` always outputs the compact inline format. With no
`VALUE`, or with `--interactive`/`-i`, it reads from stdin. Recipient
precedence is explicit `--recipients`/`-r`, then configured
`[age] recipient`/`recipients`, then public keys derived from configured
identities.
`guisu age migrate` requires one or more `--to` identity files and uses the
identities from `.guisu.toml` to decrypt. It also accepts `--dry-run`/`-n` and
`--yes`/`-y`.

### `guisu ignored`

| Subcommand | Purpose |
| --- | --- |
| `guisu ignored list` | List currently ignored files and the patterns that matched. |
| `guisu ignored rules [--all]` | Show ignore rules for the current platform (or all platforms with `--all`). |

Both subcommands use the merged patterns from `[ignore]` in `.guisu.toml` and
`.guisu/ignores.toml`.

### `guisu templates`

| Subcommand | Purpose |
| --- | --- |
| `guisu templates list` | List available template files for the current platform. |
| `guisu templates show NAME` | Print the rendered content of a specific template. |

### `guisu hooks`

| Subcommand | Purpose |
| --- | --- |
| `guisu hooks run [HOOK]` | Run hooks; with a `HOOK` name, only hooks matching it. |
| `guisu hooks list [--format simple\|json]` | List all discovered hooks with their resolved mode. |
| `guisu hooks show NAME` | Show a hook's script path and the environment variables it would receive. |
| `guisu hooks plan [--format simple\|json]` | Show which hooks would run and why, without executing them or changing state. |

`guisu hooks run` flags: `--yes`/`-y` (skip confirmation). With no `HOOK`, every
configured hook (pre + post) runs.

Hooks run around top-level `apply` (when no positional files are given and
`--dry-run` is not set), around the apply step of `update`, and around the
apply performed by `init --apply` and `edit --apply`. `cmd` strings are rendered
as templates before execution, and `mode = "onchange"` hashes the rendered
command or script.

`guisu hooks plan` never executes a hook or writes state. It reports each
hook's `would_run` status and reason, including `once` history, platform
mismatch, and `onchange` content comparison against the persisted hash.

A hook script that exits with a non-zero status fails the command with a
non-zero exit status. Guisu prints nothing about it: the script's own output
is the report. See [User Guide — Hooks](../user-guide/hooks.md#failure-handling).

## Concurrency lock

Commands that modify the source, destination, or state (`apply`, `update`,
`edit`, `undo`, and `init --apply`) take an exclusive lock at
`${XDG_STATE_HOME:-~/.local/state}/guisu/guisu.lock`. If another guisu process
holds the lock, the command fails before changing anything. Read-only commands
are not blocked.

## Global flags

Most top-level commands accept:

| Flag | Effect |
| --- | --- |
| `--source DIR` | Override the source directory. Also reads `GUISU_SOURCE_DIR`. |
| `--dest DIR` | Override the destination directory. Also reads `GUISU_DEST_DIR`. |
| `--config FILE` | Read the config from `FILE` instead of `<source>/.guisu.toml`. A missing path is an error; a `.j2` file is rendered first. Also reads `GUISU_CONFIG`. |
| `--log-file FILE` | Mirror logs to this file (mode `0600` on Unix). Also reads `GUISU_LOG_FILE`. |
| `--verbose`, `-v` | Show debug-level logs. |
