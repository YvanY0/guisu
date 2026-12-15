# Crates

Detailed per-crate reference. The seven crates form a strict DAG; see [Architecture](architecture.md) for the diagram. Module paths below are `crates/<name>/src/...`.

## `guisu-core`

Foundation types shared by every other crate. The only non-`std` dependencies are `git2` (used by `Error::Git(#[from] git2::Error)`), `serde` / `serde_json` (for derive + JSON in a few enum variants), and `thiserror` (the `#[derive(Error)]` macro); everything else uses `std` types directly.

| Module | Types |
| --- | --- |
| `path.rs` | `AbsPath`, `RelPath` — newtype wrappers around `PathBuf` that cannot be mixed at compile time. |
| `platform.rs` | `Platform { os, arch }` and the `CURRENT_PLATFORM` constant. |
| `traits.rs` | Shared traits: `TemplateRenderer` (the single template-rendering trait in the workspace). |
| `error.rs` | `Error` enum with the variants every crate needs. |

```rust
let p = AbsPath::new("/home/user/.config/guisu")?;
let r = p.join(RelPath::new("dotfiles")?);
```

## `guisu-crypto`

age encryption, file and inline. Built on the `age` crate.

| Module | Public API |
| --- | --- |
| `age.rs` | `decrypt_file_content`, `decrypt_file_content_strict`, `encrypt_file_content`, `decrypt_inline`, `encrypt_inline`, `inline_encrypted_ranges`, `has_inline_encrypted_values`. |
| `identity.rs` | `load_identities(path)` — read post-quantum age identity files. |
| `recipient.rs` | Parse post-quantum recipient strings and derive recipients from identities. |

Encryption writes to all configured recipients; decryption tries each identity in order until one works. Inline detection only treats plausible ciphertext at a word boundary as an `age:` value, so ordinary text like `image:foo`, `message: secret`, or `age:short` passes through. `decrypt_file_content_strict` fails if any detected value cannot be decrypted, while `decrypt_file_content` leaves failures intact and warns.

## `guisu-vault`

Secret provider abstraction over password-manager CLIs.

```rust
pub trait SecretProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn execute(&self, cmd: VaultCommand<'_>) -> Result<serde_json::Value>;
    fn is_available(&self) -> bool;
    fn help(&self) -> &'static str;
}
```

| File | Provider |
| --- | --- |
| `bw.rs` | `BwCli` (Bitwarden CLI). |
| `bws.rs` | `BwsCli` (Bitwarden Secrets). |

The cache lives in `guisu-template` (process-lifetime singleton — one `apply` is one process), not here.

## `guisu-template`

minijinja environment with a curated function library.

| Module | What it contains |
| --- | --- |
| `engine.rs` | `TemplateEngine::new()` and the two `with_*` constructors. `add_function` / `add_filter` calls register every function. |
| `context.rs` | `TemplateContext` — the typed bag of variables injected into every render. |
| `functions/` | One file per category: `system.rs`, `vault.rs`, `strings.rs`, `data.rs`, `crypto.rs`, `files.rs`. |
| `info.rs` | Helper for `guisu info` to summarise the template engine state. |

```rust
let engine = TemplateEngine::with_identities_and_template_dir(
    identities,
    Some(template_dir),
);
let rendered = engine.render_str(template, &context)?;
```

## `guisu-config`

Loads and merges `.guisu.toml` plus platform-specific variable files.
Also owns the single entry point for environment-variable reads across
the workspace.

| Module | What it contains |
| --- | --- |
| `config.rs` | The `Config` struct and sub-configs (`GeneralConfig`, `AgeConfig`, `BitwardenConfig`, `UiConfig`, `IgnoreConfig`, `EditConfig`). `Config::age_encryption_recipients` resolves configured `[age]` recipients, falling back to identity public keys. |
| `dirs.rs` | XDG-compliant directory helpers: `data_dir`, `state_dir`, `default_source_dir`, `default_age_identity`. |
| `env.rs` | `Env` — typed read-only view of the process environment. Production code uses `Env::system()`; tests use `Env::with_overrides` to inject deterministic values without `unsafe`. Includes themed accessors (`editor`, `pager`, `username`) that bake the `VISUAL→EDITOR` and `USER→USERNAME` fallback chains into one place. `.clippy.toml`'s `disallowed-methods` lint bans raw `std::env::var*` calls in every other crate. |
| `ignores.rs` | `IgnoresConfig` and the loader for the single `.guisu/ignores.toml` file (with `global` / `darwin` / `linux` / `windows` arrays). |
| `patterns.rs` | `IgnoreMatcher` — gitignore-style pattern compilation. `IgnoreMatcher::from_config(source_dir, config)` merges the `[ignore]` table with `.guisu/ignores.toml` for the current platform. |
| `variables.rs` | Per-platform variable loading (`.guisu/variables/*.toml` and `.guisu/variables/<os>/*.toml`). |

```rust
let config = Config::load_from_source(source_dir)?;
let patterns = config.platform_ignore_patterns();

// Env: the only sanctioned way to read env vars outside guisu_config itself.
use guisu_config::Env;
let editor = Env::system().editor(); // VISUAL → EDITOR
```

## `guisu-engine`

The three-state model and the apply loop. The largest crate by line count.

| Module | What it contains |
| --- | --- |
| `state/` | `mod.rs`: `SourceState` (walks files, directories, and symlinks), `TargetState`, `DestinationState`, `PersistentState` trait, `EntryState`, `HookState`. `persistence.rs`: `RedbPersistentState` and the redb implementation; the state DB is restricted to `0600` on Unix. |
| `entry.rs` | `SourceEntry`, `TargetEntry`, `DestEntry`, `EntryKind`. |
| `attr.rs` | `FileAttributes` (plain struct: `is_template`, `is_encrypted`, `mode`). |
| `content.rs` | The raw byte pipeline: the `Decryptor` trait. Template rendering uses `guisu_core::TemplateRenderer`. |
| `processor.rs` | `ContentProcessor<D, R>` — generic decrypt + render pipeline. |
| `database.rs` | redb table definitions. |
| `hash.rs` | BLAKE3 helpers. |
| `system.rs` | Platform-specific destination state reads. |
| `validator.rs` | Cross-state validation. |
| `verify.rs` | Per-entry drift detection between target and destination; shared comparison primitive for `apply`/`verify`. |
| `git.rs` | In-process git operations (init, fetch, merge) using `git2`. |
| `hooks/` | Pre/post hook discovery and execution (modes: `always`/`once`/`onchange`). `cmd` strings are rendered as templates before execution, and `onchange` hashes the rendered command or script content. |
| `adapters/` | Alternative implementations (e.g. for tests). |

## `guisu-cli`

Binary + library. The binary entry point is `src/main.rs`, which delegates to `guisu::run(cli)`.

| Module | What it contains |
| --- | --- |
| `lib.rs` | `Cli` (clap derive) and `Commands` enum. |
| `cmd/` | One file per subcommand: `add.rs`, `age.rs`, `apply.rs`, `cat.rs`, `completion.rs`, `diff.rs`, `doctor.rs`, `edit.rs`, `hooks.rs`, `ignored.rs`, `info.rs`, `init.rs`, `status.rs`, `templates.rs`, `undo.rs`, `update.rs`, `variables.rs`, `verify.rs`. `edit.rs` also holds the marker parsing and rewriting helpers for marker-safe inline secret edits. |
| `backup.rs` | Run-directory layout, manifest validation, and capture/restore helpers for `apply --backup` and `undo`. |
| `lock.rs` | Cross-process advisory lock (`guisu.lock` in the state directory) held by mutating commands. |
| `command.rs` | The `Command` trait implemented by every subcommand. |
| `logging.rs` | `tracing` setup; `--log-file` is opened in append mode with `0600` permissions on Unix. |
| `common.rs` | `RuntimeContext` — shared state (config, paths, etc.) passed to every command. |
| `conflict.rs` | Change classification and the per-file apply review prompt. |
| `ui/` | Reusable TUI widgets: diff viewers, editors, progress indicators. |
| `stats.rs` | `ApplyStats` — counted output of an apply. |

```rust
impl Command for ApplyCommand {
    type Output = ApplyStats;
    fn execute(&self, ctx: &RuntimeContext) -> Result<ApplyStats> { ... }
}
```

## Public surface stability

The `guisu-cli` binary's command-line interface is stable. The library crates (`guisu-core`, `guisu-crypto`, `guisu-vault`, `guisu-template`, `guisu-config`, `guisu-engine`) are not yet API-stable; expect breaking changes before v1.0. The stabilisation timeline is tracked informally in `release-plz.toml`.

## See also

- [Architecture](architecture.md) — layer diagram.
- [Three-State Model](three-state-model.md) — the engine's core types.
