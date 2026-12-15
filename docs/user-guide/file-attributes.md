# File Attributes

Guisu manages regular files, real directories, and real symlinks. It derives
per-file behaviour from three sources, in this order of precedence:

1. The **source entry's actual Unix mode bits** (read from disk via
   `metadata().mode()`). These are the source of truth for permissions and
   are propagated verbatim to the destination by `apply`. Directory modes are
   propagated too.
2. The **file extension** on the source filename (`.j2`, `.age`,
   `.j2.age`). The extension is stripped from the target name. Directory and
   symlink names are not extension-stripped: a directory named `dir.j2` or a
   symlink named `link.j2` keeps that name in the destination.
3. The **`[remove] paths` array** in `.guisu/state.toml`, which
   declares dest paths to remove on `apply`.

## Extensions (transformation markers)

| Suffix | Meaning | Result on apply |
| --- | --- | --- |
| `.j2` | Jinja2 template | File is rendered with the template engine before write |
| `.age` | age-encrypted | File is decrypted before any other processing |
| `.j2.age` | Encrypted template | Decrypt first, then render |

Extensions stack in the order **`.j2.age`** (decrypt, then render). The
reverse order `.age.j2` is **not** valid — the renderer would run on
the encrypted bytes. These markers apply to regular files only; directory and
symlink names are used literally.

## File permissions

The destination file's mode is the source file's mode. If
`~/.local/share/guisu/home/.config/zsh/zshrc` is `0o644` on disk, the
rendered `~/.config/zsh/zshrc` will be `0o644` after `guisu apply`.
`guisu diff` reports any mismatch between source and dest mode bits.
`guisu apply` chmods the destination to match the source on every run.
Directory modes are propagated the same way.

This is a deliberate departure from chezmoi: guisu **does not** encode
permissions in the filename. There is no `private_` or `executable_`
prefix — if you want a private file, make the source file private
(`chmod 600 path/to/source`) and `apply` will propagate it. Keeping
the filename free of permission markers means a dotfiles repo can be
shared across machines with different UIDs without the filename lying
about the resulting mode.

## Removing a file from the destination

To remove a file or directory from the destination on `apply`, list
it under `[remove] paths` in `.guisu/state.toml`:

```toml
[remove]
paths = [
  "~/.cache/foo",
  "~/.config/old-app",
]
```

- Paths are **dest-relative** under the destination root. A leading `~/`
  (or `~\` on Windows) is a home-relative marker resolved against the
  destination root, not the process's actual home; `~/.cache/foo` and
  `.cache/foo` choose the same path. Absolute paths, bare `~`, empty paths,
  and any `..` traversal are rejected as a safety check.
- A removal whose parent resolves outside the destination root through a
  symlink is rejected. Symlinks themselves are unlinked directly, including
  dangling links, and their target is never followed.
- A declared directory is removed recursively. With `guisu apply --backup`,
  its tree is captured first so `guisu undo` can restore it.
- Missing paths are silently ignored (idempotent directive).
- `--dry-run` reports the removal without touching the filesystem.

The legacy `remove_xxx` filename convention is **not** supported — the
only way to declare a removal is via `state.toml`. There is currently
no CLI command for editing the remove list; edit `state.toml` by
hand.

## Directories

The same rules apply. Source directories are managed entries, not just
containers for files. A directory's mode is read from the source and
propagated to the destination. Directory names are used literally, without
stripping `.j2` or `.age`. A directory with no source counterpart (an
"extra" directory in the dest) is left alone unless it is listed under
`[remove]`.

## Symlinks

Real symlinks in the source are managed as symlinks: `apply` creates a link
with the recorded target instead of copying the target's contents. A link
may be dangling; apply still creates it, and comparison checks the link
target itself. Symlink names are not extension-stripped, and an existing
file, link, or empty directory at the destination is replaced by the link.
A non-empty destination directory is not removed; apply reports an error
instead.

## See also

- [Templates](templates.md) — how `.j2` files are rendered.
- [Encryption](encryption.md) — how `.age` files are decrypted.
- [Hooks](hooks.md) — pre/post scripts that run around `apply`.
- [Config](config.md) — how `.guisu/state.toml` is loaded.
