# Encryption

Guisu uses [age](https://age-encryption.org/) for symmetric and asymmetric encryption. Files marked with the `.age` suffix are decrypted on apply.

> [!WARNING]
> **Do not commit your age key**
> The age identity file is the only thing that can decrypt your secrets. Never commit it to the dotfiles repo. Keep it outside the source repository: the default location is `~/.config/guisu/key.txt`. A hardware token also works. If you lose the identity, the encrypted files are gone.



## Generate an identity

```bash
guisu age generate
```

This writes a post-quantum age identity to the identity configured in
`.guisu.toml` (`[age] identity`), or to `~/.config/guisu/key.txt` (the
default config directory) when no identity is configured, and prints the PQ
recipient. Pass `-o PATH` to write elsewhere.

> [!NOTE]
> `guisu age generate` never overwrites an existing key. Guisu now accepts only
> post-quantum age identities and recipients.

## Legacy identity location

Older releases wrote the default identity to
`~/.local/share/guisu/key.txt`. That directory is also the default source
repo, so an untracked key there can be published by a `git add`. Guisu still
reads that file when the new default does not exist and prints a warning
telling you to move it. Move it out of the repo:

```bash
mv ~/.local/share/guisu/key.txt ~/.config/guisu/key.txt
```

Guisu never moves or overwrites the identity for you.

## Add an encrypted file

```bash
guisu add --encrypt ~/.ssh/id_rsa
```

The source file is `id_rsa.age` (ASCII-armored). On apply, it is decrypted to `~/.ssh/id_rsa`. The destination mode is the source file's own mode — `chmod 600` the `.age` file in the source repo and `apply` propagates `0600` to the destination (see [File Attributes](file-attributes.md#file-permissions)).

## Edit an encrypted file

```bash
guisu edit ~/.ssh/id_rsa
```

Guisu decrypts to a temp file (mode `0600`), opens your `$EDITOR`, then re-encrypts and replaces the source on save. The temp file is securely deleted when the editor exits. `guisu edit` also handles files containing inline `age:` values — all inline values are decrypted for editing and re-encrypted on save. Pass `--apply`/`-a` (or set `[edit] apply = true`) to run `apply` automatically after a successful save.

> [!WARNING]
> **Editor backups and swap files**
> Your editor may leave backup files (`~/.ssh/id_rsa~`, `.swp`, etc.) on disk. Configure your editor to disable backups (`set nobackup nowritebackup noswapfile` in vim) or run `guisu edit` from a tmpfs-backed directory.



## Inline encryption in templates

For small secrets (API tokens, etc.) you can encrypt inline and embed in a template:

```jinja
export GITHUB_TOKEN="{{ 'age:base64,YWdl...' | decrypt }}"
```

Generate an inline value with:

```bash
guisu age encrypt 'ghp_xxxxxxxxxxxx'
```

`guisu age encrypt` always outputs the compact `age:base64,...` format — there
is no `--inline` flag. With no value (or `--interactive`/`-i`), it reads from
stdin. The output is safe to commit. Decryption happens at render time and the plaintext only ever exists in memory.

## Multiple recipients

```toml
[age]
recipients = [
    "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
    "age1pq...",
]
identity = "~/.config/guisu/key.txt"
```

Guisu encrypts to every recipient; any one identity can decrypt. Use this to give multiple machines access to the same secrets without sharing a private key.

## See also

- [Vault](vault.md) for fetching secrets from a password manager instead of committing them.
- [Reference — Configuration](../reference/configuration.md) for the `[age]` section.
