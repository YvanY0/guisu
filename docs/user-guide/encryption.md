# Encryption

Guisu uses [age](https://age-encryption.org/) for asymmetric encryption. Files marked with the `.age` suffix are decrypted on apply.

> [!WARNING]
> **Do not commit your age key**
> The age identity file is the only thing that can decrypt your secrets. Never commit it to the dotfiles repo. Keep it outside the source repository: the default location is `~/.config/guisu/key.txt`. Only native post-quantum age identities are supported; age plugin identities and hardware tokens are not. If you lose the identity, the encrypted files are gone.



## Generate an identity

```bash
guisu age generate
```

This writes a post-quantum age identity to the identity configured in
`.guisu.toml` (`[age] identity`), or to `~/.config/guisu/key.txt` (the
default config directory) when no identity is configured, and prints the PQ
recipient and its short fingerprint. Pass `-o PATH` to write elsewhere.

`guisu age show` prints a short fingerprint for each configured identity.
Pass `--full` to print the complete public keys, which is what you need when
sharing a recipient with another machine.

The default location is optional. If `~/.config/guisu/key.txt` does not
exist, guisu simply has no identity, which is the normal state for a
repository that holds no secrets and for a machine that has not generated a
key yet. A missing identity only becomes a failure when something actually
needs decrypting: `apply` then refuses to write the encrypted value to the
destination and says which file could not be decrypted. The key must stay
outside the source repository so a `git add` cannot publish it.

> [!NOTE]
> `guisu age generate` never overwrites an existing key. Guisu now accepts only
> post-quantum age identities and recipients.

## Add an encrypted file

```bash
guisu add --encrypt ~/.ssh/id_rsa
```

The source file is `id_rsa.age` (ASCII-armored). On apply, it is decrypted to `~/.ssh/id_rsa`. The destination mode is the source file's own mode — `chmod 600` the `.age` file in the source repo and `apply` propagates `0600` to the destination (see [File Attributes](file-attributes.md#file-permissions)).

## Edit an encrypted file

```bash
guisu edit ~/.ssh/id_rsa
```

Guisu decrypts to a temp file (mode `0600` inside an owner-only `0700` temporary directory under the system temp directory), opens your `$EDITOR`, then re-encrypts and replaces the source on save. The temp directory and file are removed when the editor exits. Source file permissions are preserved.

The editor command comes from `[general] editor` / `editorArgs`, then `$VISUAL`, then `$EDITOR`, then `vi` (or `notepad` on Windows). Environment values are split into a command and arguments like a shell, so `EDITOR="code --wait"` works.

`guisu edit` also handles files containing inline `age:` values. Each actual inline value is decrypted and wrapped in visible markers, for example:

```text
field = <<<GUISU_INLINE_SECRET_0>>>hunter2<<<END_GUISU_INLINE_SECRET_0>>>
```

Edit the text between the markers. On save every inline value is re-encrypted with the configured `[age]` recipients (or the identities' public keys when no recipients are configured). If markers are missing, duplicated, nested, reordered, malformed, or the count does not match, the edit aborts and the source file is left unchanged. Ordinary text such as `image:` or `message:` is not treated as an inline value.

Pass `--apply`/`-a` (or set `[edit] apply = true`) to run `apply` automatically after a successful save; configured hooks run around that apply.

> [!WARNING]
> **Editor backups and swap files**
> Your editor may leave backup files (`~/.ssh/id_rsa~`, `.swp`, etc.) on disk. Configure your editor to disable backups (`set nobackup nowritebackup noswapfile` in vim) or run `guisu edit` with `TMPDIR` pointing at a tmpfs-backed directory.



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

Inline values are detected conservatively: a candidate must sit at a word boundary and look like real base64 ciphertext. Ordinary text containing `image:`, `message:`, or a short `age:short` is not treated as ciphertext.

With `[age] failOnDecryptError = true` (the default), `apply` and `verify` fail if an actual inline value cannot be decrypted, including when no identity is configured or the configured identity is the wrong one. Plain text without inline values passes without an identity. With `failOnDecryptError = false`, a failed decryption logs a warning and leaves the `age:` value intact.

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

Configured `[age] recipient` / `[age] recipients` entries are the single recipient set used whenever guisu encrypts: `guisu add --encrypt`, `guisu edit` re-encryption, and `guisu age encrypt` (an explicit `--recipients` wins there). When no recipient is configured, `guisu edit` and `guisu age encrypt` fall back to the public keys of all configured identities, while `guisu add --encrypt` requires `[age] derive = true` to derive recipients from identities.

Templates only decrypt pre-encrypted values with configured identities, so generate them with `guisu age encrypt` to use the same recipients.

## See also

- [Vault](vault.md) for fetching secrets from a password manager instead of committing them.
- [Reference — Configuration](../reference/configuration.md) for the `[age]` section.
