# Architecture

Guisu is a Cargo workspace with 7 crates organised in strict layers. Higher layers depend on lower layers, never the reverse. There are no circular dependencies; `cargo tree --workspace --no-dedupe` confirms it.

## Dependency table

The arrows below are read as "depends on". The table lists every cross-crate dependency; an absent row means the crate is fully self-contained.

| ↓ depends on → | `core` | `crypto` | `vault` | `template` | `config` | `engine` | `cli` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`core`** (Layer 0) | — | | | | | | |
| **`crypto`** (Layer 1) | ✓ | — | | | | | |
| **`vault`** (Layer 1) | ✓ | | — | | | | |
| **`template`** (Layer 2) | ✓ | ✓ | ✓ | — | ✓ | | |
| **`config`** (Layer 2) | ✓ | ✓ | | | — | | |
| **`engine`** (Layer 3) | ✓ | ✓ | ✓ | ✓ | ✓ | — | |
| **`cli`** (Layer 4) | ✓ | ✓ | | ✓ | ✓ | ✓ | — |

Read row-by-row:

- `core` has no first-party dependencies (only `std`, plus `git2`/`serde`/`serde_json`/`thiserror` for `Error` enum variants).
- `crypto` and `vault` depend only on `core`.
- `template` depends on `core`, `crypto`, `vault`, and `config` (so it can call encryption and vault lookups during rendering and use config types in its template context).
- `config` depends on `core` and `crypto` only. It does **not** depend on `template` — when it finds a `.guisu.toml.j2`, it emits a helpful error and lets the CLI layer do the rendering (see `Config::load_from_source` in `crates/config/src/config.rs`). The CLI renders the template, caches the result keyed by template hash in the state DB, then feeds the rendered TOML back to `Config::from_toml_str`.
- `config` also owns `Env` (see [`crates/config/src/env.rs`](../../crates/config/src/env.rs)) — every crate reads process environment through it; raw `std::env::var*` is banned by `disallowed-methods` in `.clippy.toml`.
- `engine` depends on all of `core`, `crypto`, `vault`, `template`, `config` (it orchestrates the apply pipeline).
- `cli` depends on every other crate (it is the user-facing binary).

## Layer responsibilities (one-line summary)

| Crate | Layer | Role |
| --- | --- | --- |
| `guisu-core` | 0 | Newtype path types, platform detection, error types. Only depends on `std`. |
| `guisu-crypto` | 1 | age identity loading, encryption, decryption, file + inline. |
| `guisu-vault` | 1 | `SecretProvider` trait; built-in `bw` and `rbw` in `bw.rs`, `bws` in `bws.rs`. |
| `guisu-template` | 2 | minijinja env, ~30 functions and filters, platform-aware context. |
| `guisu-config` | 2 | `.guisu.toml` loading, per-platform variables, path resolution. |
| `guisu-engine` | 3 | Three-state model, persistent redb state, parallel processing. |
| `guisu-cli` | 4 | clap argument parsing, command implementations, conflict TUI. |

## Module map

`guisu-engine` is the largest crate. Its `src/` layout is:

| File | What it contains |
| --- | --- |
| `state/` | `mod.rs`: `SourceState`, `TargetState`, `DestinationState`, and the `PersistentState` trait. `persistence.rs`: the redb-backed implementation. |
| `entry.rs` | `SourceEntry`, `TargetEntry`, `DestEntry`, `EntryKind` enums. |
| `attr.rs` | `FileAttributes` (plain struct: `is_template`, `is_encrypted`, `mode`). |
| `content.rs` | The raw byte pipeline: read, decrypt, render. |
| `processor.rs` | `ContentProcessor<D, R>` — generic decrypt + render pipeline. |
| `database.rs` | redb table definitions. |
| `hash.rs` | BLAKE3 helpers. |
| `system.rs` | Platform-specific destination state reads. |
| `validator.rs` | Cross-state validation (e.g. is the source well-formed?). |
| `verify.rs` | Per-entry drift detection between target and destination; shared comparison primitive for `apply`/`verify`. |
| `git.rs` | In-process git operations (init, fetch, merge) using `git2`. |
| `hooks/` | Pre/post hook discovery and execution (modes: `always`/`once`/`onchange`, set in TOML). |
| `adapters/` | Adapters to alternative implementations (e.g. an HTTP-based `SourceState` reader for tests). |

## Why strict layers?

The strict layering buys two things:

1. **Bounded compile time.** A change to `guisu-core` rebuilds the whole workspace; a change to `guisu-cli` rebuilds only `guisu-cli` and the libraries it transitively depends on (which is everything in practice, but the layer check still catches accidental layering violations).
2. **Substitutability.** Library users can pick a subset: a CI tool that just renders templates and never touches the engine can depend on `guisu-template` alone.

## See also

- [Three-State Model](three-state-model.md) — what the engine does.
- [Data Flow](data-flow.md) — how a request moves through the layers.
- [Crates](crates.md) — per-crate public API and responsibility.
