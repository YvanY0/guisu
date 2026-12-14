# Getting Started — `apply`

`guisu apply` materialises the source state into the destination directory, applying templates and decrypting files. By default, source is authoritative: changed destination files are overwritten, and unchanged files are skipped. Use `-i` to review changes before applying. `guisu update` runs `git pull` followed by `apply`.

## Basic usage

```bash
guisu apply                 # apply everything
guisu apply --dry-run       # show what would change, do not write
guisu apply -i              # review each file's diff before applying
guisu apply --force         # apply without the interactive review
guisu apply path1 path2     # apply only specific paths
```

## What apply does

For each managed path, Guisu compares the rendered, decrypted source with the destination. If they differ or the destination is missing, `apply` writes the source version. Local destination edits are overwritten by default; the database's last-applied state is still used by `status` and other commands, but does not block a normal apply.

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

For drift detection in CI, use `guisu verify` — it exits 1 on drift, 0 on a clean state.

## Hooks

`apply` runs pre- and post-hooks from `.guisu/hooks/pre/` and `.guisu/hooks/post/` around the apply. See [Hooks](../user-guide/hooks.md).

## Next step

Read the [User Guide](../user-guide/file-attributes.md) for the file-attribute conventions, or jump to [Templates](../user-guide/templates.md) if your dotfiles need environment-specific rendering.
