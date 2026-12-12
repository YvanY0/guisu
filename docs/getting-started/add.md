# Getting Started — `add`

`guisu add` copies a file or directory from your destination into the source repository under `<source>/home/` (the `[general] rootEntry`). It strips the `$HOME` prefix and preserves the rest of the path below that root. Set `rootEntry = ""` for a chezmoi-style layout (see [Guisu overview](../index.md)).

## Basic usage

```bash
guisu add ~/.bashrc                       # copy ~/.bashrc → source/home/.bashrc
guisu add ~/.config/nvim                 # copy a directory recursively
guisu add --encrypt ~/.ssh/id_rsa         # add as age-encrypted .age file
guisu add --template ~/.gitconfig         # add as a template (.j2)
guisu add ~/.config/nvim/init.vim         # add a single file inside a directory
```

`add` writes the file into the source repo but does not stage or commit it. Staging is your job.

## Re-adding an existing source file

```bash
guisu add --force ~/.bashrc
```

`--force` overwrites the source file with the destination's current content. The `--encrypt` and `--template` flags compose with `--force` to re-add with the same attributes.

> [!WARNING]
> **--force overwrites silently**
> `--force` does not prompt. If you have local changes in the source repo (template edits, secret rotations), they are lost. Use `guisu diff` first to see what would change.



## Common flags

| Flag | Effect |
| --- | --- |
| `--encrypt`, `-E` | Encrypt the file with age; store as `<name>.age`. |
| `--template`, `-t` | Store the file as `<name>.j2` for Jinja rendering. |
| `--autotemplate`, `-a` | Auto-detect template variables; store as `<name>.j2` (implies `--template`). |
| `--create`, `-c` | Create-once: only copy if the destination doesn't already exist. |
| `--force`, `-f` | Overwrite an existing source entry. |
| `--secrets {ignore\|warning\|error}` | How to handle files containing secrets (default `warning`). |

## Transformations you can expect

Paths below are relative to the source root (`rootEntry`, default `home`).

| Input | Source file | On apply |
| --- | --- | --- |
| `~/.bashrc` | `home/.bashrc` | `~/.bashrc` (verbatim) |
| `~/.ssh/config` | `home/.ssh/config` | `~/.ssh/config` (verbatim) |
| `~/.ssh/id_rsa` + `--encrypt` | `home/.ssh/id_rsa.age` | `~/.ssh/id_rsa` (decrypted, mode `0600`) |
| `~/.config/nvim/init.vim` + `--template` | `home/.config/nvim/init.vim.j2` | `~/.config/nvim/init.vim` (rendered) |

## Next step

[Getting Started — apply](apply.md).
