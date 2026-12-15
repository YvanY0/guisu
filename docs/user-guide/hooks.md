# Hooks

Hooks are scripts that run before or after an `apply`. They live under `.guisu/hooks/` in the source repository, version-controlled alongside your dotfiles.

Hooks run around top-level `apply` (when no positional file arguments are given and `--dry-run` is not set), around the apply step of `update`, and around the apply performed by `init --apply` and `edit --apply`.

## Layout

Hooks are discovered in **flat** `pre/` and `post/` directories. Each entry is
either an executable script (run directly) or a `.toml` hook definition that
points at a `cmd` or `script`:

```text
.guisu/hooks/
├── pre/
│   ├── 01-setup.sh          # executable script
│   └── 02-install.toml      # hook definition (mode, platforms, script)
└── post/
    ├── 01-cleanup.sh
    └── 99-notify.toml
```

- `pre/` runs **before** the apply begins.
- `post/` runs **after** the apply completes successfully.
- Files are sorted by filename, so numeric prefixes (`01-`, `02-`, …) control
  order; ties break lexicographically. Each file's position also seeds its
  default `order` value (0, 10, 20, …).
- Hidden files (`.*`) and editor backups (`*~`, `*.swp`) are skipped.

There is **no** `always/` / `once/` / `onchange/` subdirectory tree, and no
`pre/<platform>/` or `post/<platform>/` directories: mode and platforms are
TOML fields on a hook definition. Platform-specific script bodies do live under
`scripts/{platform}/`; see below.

## Script vs TOML hook

A hook is one of:

- An **executable script** placed directly in `pre/` or `post/` (filename becomes the hook name; mode defaults to `always`).
- A **TOML file** defining one or more hooks. A single hook:

  ```toml
  name = "install-packages"
  cmd = "brew bundle --file ~/.Brewfile"
  mode = "once"
  platforms = ["darwin"]
  ```

  Or an array of hooks (`[[pre]]` / `[[post]]` tables in one file). Use `cmd`
  for an inline command, or `script = "install.sh"` to run a script file
  (resolved relative to the hook file; a `script.sh.j2` next to it is
  auto-detected and rendered as a template).

A hook must have exactly one of `cmd` or `script`.

## Execution mode

`mode` controls when a hook re-runs:

| Mode | Behaviour |
| --- | --- |
| `always` | Run every time (default). |
| `once` | Run at most once ever, tracked by name in the persistent state DB. |
| `onchange` | Run when the rendered content's blake3 hash has changed since the last run. |

Mode is recorded in the state DB (`state.db`), not in `.guisu/state.toml`.

## Planning hooks

`guisu hooks plan` reports what would happen without executing any hook or
writing state:

```bash
guisu hooks plan
guisu hooks plan --format json
```

Each entry reports the stage, name, order, mode, platforms, and a reason; JSON
output also includes a `would_run` boolean. Reasons include `would run`,
`would run (content changed)`, `skipped (unchanged)`,
`skipped: mode=once already executed`, and `skipped: platform mismatch`. The
plan reads the persisted hook state, renders `cmd` and `.j2` script bodies, and
hashes the rendered content for `mode = "onchange"` comparison.

## Script interpreter

The script interpreter is auto-detected from the shebang line. `#!/bin/bash`, `#!/usr/bin/env python3`, `#!/usr/bin/env nix-shell`, etc. all work. A bare executable script with no shebang is executed as-is; a non-executable, non-`cmd` file is skipped with a warning.

## Template rendering

Hook scripts ending in `.j2` (and `cmd` strings are always rendered) are rendered as templates before execution. `{{ system.os }}`, `{{ guisu.srcDir }}`, `{{ guisu.workingTree }}`, `{{ guisu.dstDir }}`, etc. are available. For `mode = "onchange"`, the hash is computed over the rendered `cmd` or script content, so a template change that alters the output triggers the hook again. Branch on platform inside a single hook file:

```bash
#!/bin/bash
{% if system.os == "darwin" %}
brew update
{% elif system.os == "linux" %}
sudo apt-get update
{% endif %}
```

## Platform filtering

Scope a hook to platforms with the `platforms` TOML field (a list). Empty means
all platforms. Valid values: `darwin`, `linux`, `windows`.

```toml
name = "install-brew"
cmd = "brew bundle"
platforms = ["darwin"]
```

There are no platform subdirectories under `pre/` or `post/`; the filter is the field. Platform script bodies live under `scripts/{platform}/`, as described next.

### Platform-specific scripts

While the hook *definition* stays in `pre/` and `post/`, the *script*
body is chosen by the hook's `platforms` field:

- **`platforms` set** (e.g. `platforms = ["linux", "darwin"]`): the
  loader resolves the script inside `scripts/{platform}/` only, where
  `{platform}` is `CURRENT_PLATFORM.os` (`linux`, `darwin`,
  `windows`). The platform directory must hold the script (plain or
  `.j2`) — the shared base path is **not** a fallback, and a missing
  platform script is a configuration error. If the current platform is
  not in the hook's `platforms` list, the hook is skipped on this
  machine.
- **`platforms` unset/empty**: the hook is platform-agnostic and the
  script resolves in `scripts/` directly.

Probing is **identical in both directories** and favors the template:
for the logical script name (the `script` value with any explicit
`.j2` suffix stripped — `foo.sh.j2` probes `foo.sh`, `foo` probes
`foo`), the directory is first probed for the adjacent `{logical}.j2`
template, then the plain `{logical}` path. Only `.j2` scripts are
rendered through the template engine, so platform scripts can freely
use variables. Platform names containing `/`, `\`, or `..` are
rejected, so the override cannot escape the script root.

```text
.guisu/hooks/
├── pre/
│   ├── 01-install-packages.toml      # platforms=["linux","darwin"]
│   │                                 #   → scripts/{platform}/install-packages.sh
│   ├── 02-cleanup.toml               # no platforms field
│   │                                 #   → scripts/cleanup.sh (shared)
│   └── scripts/
│       ├── cleanup.sh               # platform-agnostic hook
│       ├── linux/install-packages.sh
│       └── darwin/install-packages.sh
```

This mirrors chezmoi's `.chezmoiscripts/{linux,darwin}/` layout: the
TOML definition is a Guisu-level concern, the script body lives in
platform subdirectories of `scripts/`.

## Other hook fields

| Field | Default | Notes |
| --- | --- | --- |
| `order` | derived from filename position | Lower runs first. Override explicitly in TOML. |
| `env` | `{}` | Environment variables set for the hook (table of `KEY = "value"`). |
| `failfast` | `true` | Stop the remaining hooks of the stage when this hook fails. |
| `timeout` | `0` | Seconds before the hook is killed. `0` = no timeout. |

## Failure handling

A hook script that exits with a non-zero status **fails the run**:

- `guisu hooks run` exits with a non-zero status.
- Apply-like commands (`apply`, `update`, `init --apply`, `edit --apply`) still
  apply the files, but exit with a non-zero status.

Guisu adds **no diagnostic of its own** for a script that ran and failed. The
script's stdout and stderr are the report, so print the error where it
happened:

```bash
#!/bin/bash
set -euo pipefail

if ! brew bundle --file ~/.Brewfile; then
  echo "could not install the packages in ~/.Brewfile" >&2
  exit 1
fi
```

Two consequences of the failure are worth knowing:

- A failed hook is **not recorded as executed**. The next `guisu apply` or
  `guisu hooks run` retries it, whether it is `mode = "once"` or
  `mode = "onchange"`.
- `failfast` decides whether the **remaining hooks of the stage** still run.
  It does not change the exit status: a failed hook always fails the command.

The one case guisu does report is a hook that could not run at all — a missing
script, a template that fails to render, a script that cannot be started, or a
timeout. Those produce no script output, so guisu prints the reason.

## Environment variables

When a hook runs, the following are set in addition to its `[env]` table and the parent shell's environment:

| Variable | Value |
| --- | --- |
| `GUISU_SOURCE` | Absolute path to the source repo. |
| `HOME` | The current user's home directory. |

Phase (`pre`/`post`) and mode (`always`/`once`/`onchange`) are configuration,
not exposed to scripts as environment variables.

## See also

- [Reference — Commands](../reference/commands.md#guisu-hooks) for `guisu hooks run/list/show/plan`.
- [Three-State Model](../developer-guide/three-state-model.md) for where hook state is recorded.
