# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.3](https://github.com/YvanY0/guisu/compare/v0.5.2...v0.5.3) - 2026-12-26

### Added

- *(template)* add file and directory hash functions

### Fixed

- *(apply)* validate destinations before mutations and enforce directory modes

### Other

- update Cargo.toml dependencies

## [0.5.2](https://github.com/YvanY0/guisu/compare/v0.5.1...v0.5.2) - 2026-12-16

### Added

- *(cli)* show short age public key fingerprints
- add a [mode] table to state.toml and stop managing directory modes

### Fixed

- match path filters per component instead of a hardcoded slash
- drop the needless return in the non-Unix mode pass
- make the declared-mode pass compile cleanly on Windows
- make path fixtures portable across platforms in tests
- silence clippy on the Windows no-op variants
- clear the Windows clippy errors and the unused rustix dep
- compile cleanly on Windows with -D warnings
- harden state walking, verification, and inline editing
- make the config path tests platform-aware
- resolve the state directory on Windows
- gate remaining Unix-only test code and the xdg dependency
- compare the RelPath join doc example per path component
- make the core path serde and debug tests platform-aware
- compare platform script suffixes per path component
- look up template env vars case-insensitively as a fallback

## [0.5.1](https://github.com/YvanY0/guisu/compare/v0.5.0...v0.5.1) - 2026-12-15

### Fixed

- *(apply)* make source authoritative by default
- stop underflowing in layout maths and drop redundant clones
- replace unchecked production indexing
- *(cli)* keep the age identity warning to one line
- *(cli)* show the error chain as a chain
- stop silently doing the wrong thing on the apply path
- *(hooks)* report hook failures through the exit code only

### Other

- require stable iteration over hash collections
- tighten static checks and measure source walking
- *(core)* keep the cause of an error instead of flattening it
- *(apply)* read each destination file once
- *(core)* make the platform an enum
- *(conflict)* stop copying the target content to hash it
- *(cli)* return the exit code instead of exiting the process
- one template-rendering trait instead of three
- deny expect() and recover from poisoned locks
- *(status, diff)* stop serializing the read-only commands

## [0.5.0](https://github.com/YvanY0/guisu/compare/v0.4.0...v0.5.0) - 2026-12-12

### Added

- *(config)* [**breaking**] honour the --config flag and drop the unused default config path
- *(age)* [**breaking**] keep the default identity out of the dotfiles repo

### Fixed

- *(info)* omit unavailable build metadata

### Other

- *(nix)* drop vergen placeholder workarounds
- update Cargo.toml dependencies
- *(deps)* upgrade minijinja to 3.1

## [0.4.0](https://github.com/YvanY0/guisu/compare/v0.3.4...v0.4.0) - 2026-12-06

### Added

- *(crypto)* [**breaking**] make age encryption post-quantum only

## [0.3.4](https://github.com/YvanY0/guisu/compare/v0.3.3...v0.3.4) - 2026-12-02

### Added

- *(nix)* add non-Flake installation

### Fixed

- *(age)* report the configured identity instead of a default path
- *(deps)* upgrade age to 0.13.0 to resolve RUSTSEC-2026-0620

## [0.3.3](https://github.com/YvanY0/guisu/compare/v0.3.2...v0.3.3) - 2026-11-21

### Fixed

- *(cli)* fast-forward the current branch in guisu update
- *(cli)* disable application cursor keys around dialoguer prompts

### Other

- *(cli)* drop redundant package.homepage field

## [0.3.2](https://github.com/YvanY0/guisu/compare/v0.3.1...v0.3.2) - 2026-11-21

### Fixed

- *(dist)* upgrade to cargo-dist 0.34.0 for macos-15 runner

## [0.3.1](https://github.com/YvanY0/guisu/compare/v0.3.0...v0.3.1) - 2026-11-20

### Fixed

- *(deps)* resolve RUSTSEC-2026-0544 and RUSTSEC-2026-0543
- *(cli)* replace map().unwrap_or_default() with map_or_default

### Other

- adopt Rust 1.100 features and clean up manifest

## [0.3.0](https://github.com/YvanY0/guisu/compare/v0.2.12...v0.3.0) - 2026-10-12

### Added

- *(diff)* show script content diffs from persisted state
- *(hooks)* [**breaking**] resolve scripts from platform subdirectories
- *(vault)* accept a binary path for the Bitwarden provider

### Fixed

- *(reliability)* harden filesystem and persistence handling
- *(diff)* show hook script changes as hunks like file diffs
- *(status)* report hook content changes and hooks in empty repos
- *(hooks)* close temp script before exec to avoid ETXTBSY

### Other

- *(hooks)* consolidate hook selection and diffing into engine
- *(engine)* streamline hook execution and state access
- *(template)* [**breaking**] drop os()/arch()/hostname()/username()/home_dir() aliases

## [0.2.12](https://github.com/YvanY0/guisu/compare/v0.2.11...v0.2.12) - 2026-10-03

### Added

- *(apply)* multi-option conflict prompt with diff and batch overrides

### Other

- satisfy clippy 1.99 assert_is_empty pedantic lint
- update Cargo.toml dependencies

## [0.2.11](https://github.com/YvanY0/guisu/compare/v0.2.10...v0.2.11) - 2026-09-21

### Other

- update Cargo.lock dependencies

## [0.2.10](https://github.com/YvanY0/guisu/compare/v0.2.9...v0.2.10) - 2026-09-14

### Fixed

- *(error)* render anyhow chain via miette for native box-drawing
- *(ci)* cargo-shear removes 32 unused deps + drop '--all-features'

### Other

- *(cli)* share path resolution between cat and edit
- tighten build profiles, resolver, and test ergonomics
- route all env reads through guisu_config::Env
- *(vault)* abstract CLI syntax differences behind VaultCommand
- *(template)* remove rbw Bitwarden provider from vault functions
- sync documentation with current build/test/CI conventions

## [0.2.9](https://github.com/YvanY0/guisu/compare/v0.2.8...v0.2.9) - 2026-08-31

### Other

- update Cargo.lock dependencies

## [0.2.8](https://github.com/YvanY0/guisu/compare/v0.2.7...v0.2.8) - 2026-08-27

### Fixed

- *(cli)* drop database Arc clone before database_mut in apply
- *(init)* drop runtime panics in favor of anyhow errors
- *(init)* hint GUISU_SOURCE_DIR when initing to a non-default path
- *(template)* unify os() to darwin and render booleans lowercase

### Other

- collapse ConflictHandler::new call to one line (rustfmt 1.98)
- *(cli)* minor cleanups in apply.rs
- *(cli)* use unqualified Arc::new in cmd files
- *(cli)* make Command::execute take &self instead of &mut self
- *(cli)* let Command::execute take &mut self, &mut RuntimeContext
- *(engine,cli)* simplify crypto adapter identity ownership
- *(core)* drop ConfigProvider, EncryptionProvider, VaultProvider traits
- *(core)* remove legacy State and Database error variants
- *(core)* introduce structured error variants
- migrate state, db, git, template, vault errors to typed variants
- *(engine)* split monolithic state.rs into state module
- *(deps)* enable blake3 rayon feature for parallel hashing
- rewrite AI entry docs and fix stale reference content

## [0.2.7](https://github.com/YvanY0/guisu/compare/v0.2.6...v0.2.7) - 2026-08-10

### Fixed

- *(crypto)* handle non_exhaustive age::DecryptError

### Other

- update Cargo.toml dependencies

## [0.2.6](https://github.com/YvanY0/guisu/compare/v0.2.5...v0.2.6) - 2026-07-13

### Fixed

- *(cli)* replace manual_assert_eq in test code

### Other

- *(cli)* centralize path display formatting via PathFormatter

## [0.2.5](https://github.com/YvanY0/guisu/compare/v0.2.4...v0.2.5) - 2026-07-02

### Added

- *(cli)* add guisu verify subcommand
- *(command)* add default exit_code method to Command trait
- *(engine)* promote per-entry comparison into verify module

### Fixed

- *(apply)* correct dry-run polarity, surface remove ops in summary, rename is_single_file

### Other

- *(apply)* exhaustive match on MatchResult in entry_needs_update
- *(apply)* use engine verify module for drift detection

## [0.2.4](https://github.com/YvanY0/guisu/compare/v0.2.3...v0.2.4) - 2026-06-22

### Added

- *(cli)* accept positional HOOK arg for `hooks run` and trim verbose output

### Fixed

- *(cli,engine)* persist full hook collection so status reflects last run
- *(cli)* align diff/apply filter logic and make apply output deterministic

### Other

- *(agents)* add .claude/rules/ and update contributing.md pointer

## [0.2.3](https://github.com/YvanY0/guisu/compare/v0.2.2...v0.2.3) - 2026-06-18

### Fixed

- *(deps)* upgrade git2 to 0.21 to address RUSTSEC-2026-0183/0184
- *(engine)* annotate unreachable and unignore runnable doctests

### Other

- update Cargo.toml dependencies
