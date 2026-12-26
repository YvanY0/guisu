# Three-State Model

The engine keeps three views of every file under management, plus a persistent record of what was last applied. Comparing the four is what makes conflict detection and safe interactive resolution possible.

## The four stores

The engine keeps four views of every file under management. The arrows below describe how data flows from one store to the next during an `apply`.

```
SOURCE                 TARGET                  DESTINATION            PERSISTENT
(filesystem)           (in memory)             (filesystem)           (redb)

.bashrc.j2     ───►    .bashrc (rendered) ──►  ~/.bashrc       ◄──►  blake3(.bashrc)
key.txt.age    ───►    key.txt (decrypted)──►  ~/key.txt      ◄──►  blake3(key.txt)
                     decrypt + render        write + chmod          record

Source     →  Target     : decrypt .age, then render .j2
Target     →  Destination: write to disk, apply mode
Target     ↔  Persistent : hash target, store in db
Target     ↔  Destination: compare content to decide whether to write
```

The bold arrows show the **writes** the apply loop performs. The persistent hash supports status reporting; normal apply compares target with destination and treats source as authoritative.

| Store | Where it lives | Mutable? | Notes |
| --- | --- | --- | --- |
| **Source** | Files in the source repository (filesystem) | Read-only during apply | Includes regular files, directories, and real symlinks. File names encode extensions (`.j2`, `.age`, `.j2.age`), and file mode bits come from `metadata().mode()`. Directory modes are never read: git does not record directory permissions, so a cloned tree's directory modes are umask noise. Directory and symlink names are not extension-stripped; symlink targets are recorded without following links. |
| **Target** | Rendered, decrypted content (in memory) | Recomputed on demand | Always the desired post-`apply` state for a given source. Inline `age:` values are decrypted strictly by default; only actual detected ciphertext is treated as encrypted. |
| **Destination** | The actual files on the user's machine (filesystem) | Read + Write | Where the user's dotfiles actually live. |
| **Persistent** | `redb` database at `${XDG_STATE_HOME:-~/.local/state}/guisu/state.db` (mode `0600` on Unix) | Written after a successful apply | Content hash + mode of the last applied target, hook state, and the rendered config-template cache keyed by template content and context. |

## Status types

For each managed file, `guisu status` computes a status by comparing target, destination, and the database hash. Normal `guisu apply` does not gate writes on this status; if target and destination differ, source is applied. The status enum (`FileStatus`) is defined in the CLI crate (`crates/cli/src/cmd/status.rs`) and has five variants. Removals are expressed via `Metadata::remove` in `.guisu/state.toml` and processed in an apply pre-pass: paths are dest-relative, a leading `~/` resolves against the destination root, absolute paths and `..` are rejected, symlinked parents escaping the root are rejected, and dangling symlinks are unlinked. `guisu update` separately refuses a dirty tracked worktree or incoming collisions with untracked paths unless `--force` is passed.

| Status | Label | Meaning | Default action |
| --- | --- | --- | --- |
| `Steady` | `[S]` | Target, destination, and last-applied hash all agree. | Skip. |
| `Latent` | `[L]` | Destination missing — file is pending deployment. | Create. |
| `Behind` | `[B]` | Source moved ahead of the last-applied state. | Apply. |
| `Ahead` | `[A]` | Destination moved ahead of the last-applied state (local edits). | Apply source; `-i` can review first. |
| `Conflict` | `[C]` | Both source and destination moved since the last apply. | Apply source; `-i` can review first. |

The conceptual mapping to chezmoi-style names: `Steady`≈synced, `Latent`≈added, `Behind`≈modified-in-source, `Ahead`≈modified-by-you, `Conflict`≈conflict.

## Entry types

`crates/engine/src/entry.rs` defines three enums and a struct:

```rust
pub enum SourceEntry {
    File { source_path, target_path, attributes },
    Directory { source_path, target_path, attributes },
    Symlink { source_path, target_path, link_target },
}

pub enum TargetEntry {
    File { path, content: Vec<u8>, content_hash: [u8; 32], mode: Option<u32> },
    Directory { path, mode: Option<u32> },
    Symlink { path, target: PathBuf },
}

pub struct DestEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub content: Option<Vec<u8>>,
    pub mode: Option<u32>,
    pub link_target: Option<PathBuf>,
}

pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Missing,
}
```

`SourceEntry` and `TargetEntry` differ slightly because the source carries parsed `attributes` while the target carries concrete content. `TargetEntry::File` stores a blake3 `content_hash` so drift detection can compare hashes without re-reading destination content.

> [!NOTE]
> **No `TargetEntry::Remove`**
> An earlier design had a `Remove` variant expressed via the `remove_` filename prefix. Both have been dropped. Removals are now declared via
> `Metadata::remove` in `.guisu/state.toml`; apply validates the directives before destination mutation, then processes them after target construction and before applying entries. Remove and mode directives also run when source has no entries. See
> [User Guide — File Attributes](../user-guide/file-attributes.md#removing-a-file-from-the-destination).

## File attributes

`FileAttributes` in `crates/engine/src/attr.rs` is a plain struct:

```rust
pub struct FileAttributes {
    pub is_template: bool,    // .j2 extension
    pub is_encrypted: bool,   // .age extension
    pub mode: Option<u32>,     // source file's metadata().mode()
}
```

`is_template` and `is_encrypted` are decoded from the filename extension at read time, for regular files only. `mode` is read from the source file's `metadata().mode()` and propagated to the destination by `apply` for files; directories always carry `mode = None` because git does not record directory permissions. Symlinks carry their recorded link target instead. On top of the source-derived mode, a `[mode]` table in `.guisu/state.toml` can declare an explicit octal mode for specific paths; the declaration is overlaid onto the entry (replacing the source mode) and its destination is chmod-ed on every apply, files and directories alike. See [User Guide — File Attributes](../user-guide/file-attributes.md#declared-modes).
The
permission-related bitflags (`private_` / `readonly_` / `executable_`
/ `dot_` / `exact_`) and the entry-type prefixes (`modify_` /
`remove_` / `symlink_`) are no longer recognized. See
[User Guide — File Attributes](../user-guide/file-attributes.md).

`guisu edit` handles inline values by decrypting each one into a visible marker pair in a `0700` temp directory (`0600` file under the system temp directory). On save it re-encrypts the marker contents; invalid or removed markers abort without writing the source.

## See also

- [Data Flow](data-flow.md) — apply / init / add / update flows.
- [Crates — guisu-engine](crates.md#guisu-engine) — the public API for state types.
