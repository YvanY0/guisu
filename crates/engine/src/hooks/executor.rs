//! Hook execution engine
//!
//! Provides parallel hook execution with template rendering support.

use super::config::{Hook, HookCollections, HookMode, HookStage};
use super::env;
use super::script;
use guisu_config::Env;
use guisu_core::platform::CURRENT_PLATFORM;
use guisu_core::{Error, Result};
use indexmap::IndexMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Result tuple from hook execution: (`cached_hash`, `rendered_content`, `execution_result`)
type HookExecutionResult = (Option<[u8; 32]>, Option<String>, Result<()>);

/// Outcome of running one hook stage.
///
/// The two failure kinds are kept apart because they need different
/// reporting: a script that exited non-zero already told the user what
/// went wrong on its own stderr, while a hook that could not run at all
/// produced no output at all.
#[derive(Debug, Default)]
pub struct StageOutcome {
    /// Hooks whose script ran and exited with a non-zero status.
    pub script_failures: usize,
    /// Hooks that could not run, with the reason why.
    pub errors: Vec<String>,
    /// Whether a `failfast` hook failed and the stage stopped early.
    pub aborted: bool,
}

impl StageOutcome {
    /// Whether any hook failed.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.script_failures > 0 || !self.errors.is_empty()
    }

    /// Fold another stage's outcome into this one.
    pub fn merge(&mut self, other: StageOutcome) {
        self.script_failures += other.script_failures;
        self.errors.extend(other.errors);
        self.aborted |= other.aborted;
    }
}

/// Result from skip check to avoid redundant recomputation
struct SkipCheckResult {
    should_skip: bool,
    reason: &'static str,
    cached_hash: Option<[u8; 32]>,
    rendered_content: Option<String>,
}

/// Template rendering trait for hook scripts
pub trait ScriptRenderer {
    /// Render a template string
    ///
    /// # Errors
    ///
    /// Returns an error if template rendering fails (e.g., syntax error, undefined variable)
    fn render(&self, input: &str) -> Result<String>;
}

/// No-op template renderer (returns input unchanged)
#[derive(Debug, Clone, Copy, Default)]
pub struct NoOpRenderer;

impl ScriptRenderer for NoOpRenderer {
    fn render(&self, input: &str) -> Result<String> {
        Ok(input.to_owned())
    }
}

/// Implement `ScriptRenderer` for closures
impl<F> ScriptRenderer for F
where
    F: Fn(&str) -> Result<String>,
{
    fn render(&self, input: &str) -> Result<String> {
        self(input)
    }
}

/// Lock a mutex, recovering from poisoning.
///
/// The locks in this module guard session state: which hooks have run,
/// their content hashes, their rendered bodies. A panic somewhere else
/// does not invalidate that state, and panicking here would turn one
/// failed hook into a failed run — with a message about poisoning that
/// says nothing about what actually went wrong.
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Hook execution runner with parallel execution support
///
/// Executes hooks in parallel within each order group, utilizing multi-core CPUs
/// for improved performance. Thread-safe state tracking ensures correct execution
/// for mode=once and mode=onchange hooks.
pub struct HookRunner<'a, R = NoOpRenderer>
where
    R: ScriptRenderer,
{
    collections: &'a HookCollections,
    source_dir: &'a Path,
    /// Shared environment variables (Arc to avoid cloning for each hook)
    env_vars: std::sync::Arc<IndexMap<String, String>>,
    template_renderer: R,
    /// Track which hooks with mode=once have been executed in this session (thread-safe)
    once_executed: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// State from persistent storage (for checking already executed once hooks)
    persistent_once: std::collections::HashSet<String>,
    /// Content hashes for onchange hooks from persistent storage (blake3 hashes, 32 bytes)
    persistent_onchange: std::collections::HashMap<String, [u8; 32]>,
    /// Content hashes for onchange hooks executed in this session (thread-safe, blake3 hashes, 32 bytes)
    onchange_hashes: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>>,
    /// Rendered (or raw) script content from the last run, per hook, for diff
    /// display (thread-safe; keeps the historical "onchange" name)
    onchange_rendered: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
}

impl<'a> HookRunner<'a, NoOpRenderer> {
    /// Create a new hook runner with no template renderer
    ///
    /// This is a convenience method that immediately builds a runner with default settings.
    /// For custom configuration, use [`HookRunner::builder`].
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let runner = HookRunner::new(&collections, source_dir.path());
    /// let _ = runner;
    /// ```
    #[must_use]
    pub fn new(collections: &'a HookCollections, source_dir: &'a Path) -> Self {
        Self::builder(collections, source_dir).build()
    }

    /// Create a builder for configuring a `HookRunner`
    ///
    /// This is the primary way to create a `HookRunner` with custom configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let runner = HookRunner::builder(&collections, source_dir.path())
    ///     .persistent_state(
    ///         std::collections::HashSet::new(),
    ///         std::collections::HashMap::new(),
    ///     )
    ///     .env("CUSTOM_VAR", "value")
    ///     .build();
    /// let _ = runner;
    /// ```
    #[must_use]
    pub fn builder(
        collections: &'a HookCollections,
        source_dir: &'a Path,
    ) -> HookRunnerBuilder<'a, NoOpRenderer> {
        HookRunnerBuilder::new(collections, source_dir)
    }
}

impl<R> HookRunner<'_, R>
where
    R: ScriptRenderer + Sync,
{
    /// Get the set of hooks with mode=once that were executed in this session
    ///
    /// This should be saved to persistent state after running hooks
    ///
    /// # Panics
    ///
    /// Panics if the mutex is poisoned (should never happen in normal operation)
    pub fn get_once_executed(&self) -> std::collections::HashSet<String> {
        lock_unpoisoned(&self.once_executed).clone()
    }

    /// Get the content hashes for hooks with mode=onchange from this session
    ///
    /// This should be saved to persistent state after running hooks
    ///
    /// # Panics
    ///
    /// Panics if the mutex is poisoned (should never happen in normal operation)
    pub fn get_onchange_hashes(&self) -> std::collections::HashMap<String, [u8; 32]> {
        lock_unpoisoned(&self.onchange_hashes).clone()
    }

    /// Get the script content used by hooks in this session, per hook name
    ///
    /// This should be saved to persistent state after running hooks for diff display
    ///
    /// # Panics
    ///
    /// Panics if the mutex is poisoned (should never happen in normal operation)
    pub fn get_onchange_rendered(&self) -> std::collections::HashMap<String, String> {
        lock_unpoisoned(&self.onchange_rendered).clone()
    }

    /// Check if a hook should be skipped based on its mode
    ///
    /// Returns `SkipCheckResult` containing skip decision and cached data for state tracking.
    /// The `cached_hash` and `rendered_content` are only computed for `OnChange` mode to avoid redundant work.
    #[tracing::instrument(skip(self), fields(hook_name = %hook.name, hook_mode = ?hook.mode))]
    fn should_skip_hook(&self, hook: &Hook) -> SkipCheckResult {
        match hook.mode {
            HookMode::Always => {
                tracing::trace!("Hook will run (mode=always)");
                SkipCheckResult {
                    should_skip: false,
                    reason: "",
                    cached_hash: None,
                    rendered_content: None,
                }
            }

            HookMode::Once => {
                if lock_unpoisoned(&self.once_executed).contains(hook.name.as_str()) {
                    tracing::debug!("Skipping hook: already executed in this session");
                    return SkipCheckResult {
                        should_skip: true,
                        reason: "already executed in this session (mode=once)",
                        cached_hash: None,
                        rendered_content: None,
                    };
                }

                if self.persistent_once.contains(hook.name.as_str()) {
                    tracing::debug!("Skipping hook: already executed previously");
                    return SkipCheckResult {
                        should_skip: true,
                        reason: "already executed previously (mode=once)",
                        cached_hash: None,
                        rendered_content: None,
                    };
                }

                tracing::trace!("Hook will run (mode=once, first execution)");
                SkipCheckResult {
                    should_skip: false,
                    reason: "",
                    cached_hash: None,
                    rendered_content: None,
                }
            }

            HookMode::OnChange => {
                let content_to_hash = self.onchange_content(hook);
                let current_hash = crate::hash::hash_content(content_to_hash.as_bytes());

                if let Some(session_hash) =
                    lock_unpoisoned(&self.onchange_hashes).get(hook.name.as_str())
                    && session_hash == &current_hash
                {
                    tracing::debug!("Skipping hook: content unchanged in this session");
                    return SkipCheckResult {
                        should_skip: true,
                        reason: "content unchanged in this session (mode=onchange)",
                        cached_hash: Some(current_hash),
                        rendered_content: Some(content_to_hash),
                    };
                }

                if let Some(stored_hash) = self.persistent_onchange.get(hook.name.as_str()) {
                    use subtle::ConstantTimeEq;
                    if bool::from(stored_hash.ct_eq(&current_hash)) {
                        tracing::debug!("Skipping hook: content unchanged from previous session");
                        return SkipCheckResult {
                            should_skip: true,
                            reason: "content unchanged (mode=onchange)",
                            cached_hash: Some(current_hash),
                            rendered_content: Some(content_to_hash),
                        };
                    }
                }

                tracing::trace!("Hook will run (mode=onchange, content changed)");
                SkipCheckResult {
                    should_skip: false,
                    reason: "",
                    cached_hash: Some(current_hash),
                    rendered_content: Some(content_to_hash),
                }
            }
        }
    }

    /// Mark a hook as executed based on its mode
    ///
    /// Accepts a `cached_hash` and `rendered_content` from `should_skip_hook` to avoid redundant work.
    /// The rendered (or raw) script content is persisted for ALL modes so
    /// `guisu diff` can show a real old-vs-new script diff; the state field
    /// keeps its historical `onchange_rendered` name.
    fn mark_hook_executed(
        &self,
        hook: &Hook,
        cached_hash: Option<[u8; 32]>,
        rendered_content: Option<String>,
    ) {
        match hook.mode {
            HookMode::Always => {
                // No tracking needed
            }

            HookMode::Once => {
                lock_unpoisoned(&self.once_executed).insert(hook.name.to_string());
            }

            HookMode::OnChange => {
                // Use cached hash if available, otherwise compute
                let content_hash = cached_hash.unwrap_or_else(|| {
                    let content = hook.get_content();
                    crate::hash::hash_content(content.as_bytes())
                });

                lock_unpoisoned(&self.onchange_hashes).insert(hook.name.to_string(), content_hash);
            }
        }

        // Save rendered/raw script content if available (for diff display),
        // regardless of mode.
        if let Some(content) = rendered_content {
            lock_unpoisoned(&self.onchange_rendered).insert(hook.name.to_string(), content);
        }
    }

    /// Run all hooks for a specific stage
    ///
    /// A hook that fails does not abort the stage on its own: `failfast`
    /// decides whether the remaining hooks of the stage still run. The
    /// failures are reported through the returned [`StageOutcome`] so the
    /// caller can decide what to do with them.
    ///
    /// A hook that fails is not recorded as executed, so the next run
    /// retries it.
    ///
    /// # Errors
    ///
    /// Returns an error only for failures that cannot be attributed to a
    /// single hook. A hook that fails is reported through the outcome.
    #[tracing::instrument(skip(self), fields(stage = %stage.name()))]
    #[allow(clippy::too_many_lines)]
    pub fn run_stage(&self, stage: HookStage) -> Result<StageOutcome> {
        use rayon::prelude::*;
        use std::collections::BTreeMap;

        let hooks = match stage {
            HookStage::Pre => &self.collections.pre,
            HookStage::Post => &self.collections.post,
        };

        if hooks.is_empty() {
            tracing::debug!("No hooks defined for stage");
            return Ok(StageOutcome::default());
        }

        tracing::debug!(hook_count = hooks.len(), "Running hooks for stage");

        let mut outcome = StageOutcome::default();

        // The order at which an invalid hook stops the stage: the groups
        // before it still run, the ones from there on do not.
        let mut abort_before: Option<i32> = None;

        // Get current platform
        let platform = CURRENT_PLATFORM.os.as_str();

        // Filter and validate hooks, then group by order
        // Store skip check results to avoid recomputation in parallel execution phase
        let mut hooks_by_order: BTreeMap<i32, Vec<(&Hook, SkipCheckResult)>> = BTreeMap::new();

        for hook in hooks {
            // Skip if not for this platform
            if !hook.should_run_on(platform) {
                tracing::debug!("Skipping hook '{}' (platform mismatch)", hook.name);
                continue;
            }

            // Check skip status and store result to avoid recomputation
            let skip_result = self.should_skip_hook(hook);
            if skip_result.should_skip {
                tracing::debug!("Skipping hook '{}' ({})", hook.name, skip_result.reason);
                // Save state even for skipped hooks (for diff display)
                self.mark_hook_executed(
                    hook,
                    skip_result.cached_hash,
                    skip_result.rendered_content,
                );
                continue;
            }

            // Validate hook
            if let Err(e) = hook.validate() {
                let message = format!("Invalid hook '{}': {}", hook.name, e);
                tracing::debug!("{message}");
                outcome.errors.push(message);
                if hook.failfast {
                    abort_before = Some(match abort_before {
                        Some(order) => order.min(hook.order),
                        None => hook.order,
                    });
                }
                continue;
            }

            hooks_by_order
                .entry(hook.order)
                .or_default()
                .push((hook, skip_result));
        }

        // Execute hooks in order, parallelizing within each order group
        for (order, order_hooks) in hooks_by_order {
            if let Some(abort_order) = abort_before
                && order >= abort_order
            {
                // An invalid hook with `failfast` stops the stage here.
                outcome.aborted = true;
                return Ok(outcome);
            }

            tracing::debug!(
                order = order,
                count = order_hooks.len(),
                "Executing hooks in parallel for order group"
            );

            // Parallel execution within same order group
            // Skip results are reused from filtering phase to avoid redundant hash/template work
            let results: Vec<HookExecutionResult> = order_hooks
                .par_iter()
                .map(|(hook, skip_result)| {
                    // Reuse cached hash and rendered content from skip check
                    let cached_hash = skip_result.cached_hash;
                    let skip_rendered = skip_result.rendered_content.clone();

                    // Create a span for this hook execution with structured fields
                    let span = tracing::info_span!(
                        "hook_execution",
                        hook_name = %hook.name,
                        hook_order = hook.order,
                        hook_mode = ?hook.mode,
                        timeout = hook.timeout,
                        failfast = hook.failfast,
                    );
                    let _guard = span.enter();

                    let start = std::time::Instant::now();
                    tracing::debug!("Starting hook execution");

                    // Execute hook; capture the content it ran with so it can
                    // be persisted for diff display on any mode.
                    let (result, executed_content) = match self.execute_hook(hook) {
                        Ok(content) => (Ok(()), content),
                        Err(e) => (Err(e), None),
                    };

                    let elapsed = start.elapsed();
                    match &result {
                        Ok(()) => {
                            tracing::debug!(
                                elapsed_ms = elapsed.as_millis(),
                                "Hook completed successfully"
                            );
                        }
                        Err(e) => {
                            // The script reported the failure itself, so the
                            // framework stays quiet about it.
                            tracing::debug!(
                                elapsed_ms = elapsed.as_millis(),
                                error = %e,
                                "Hook failed"
                            );
                        }
                    }

                    // Prefer the content computed during the skip check
                    // (OnChange); fall back to what execution actually used.
                    (cached_hash, skip_rendered.or(executed_content), result)
                })
                .collect();

            // Process results: mark the successful hooks as executed and
            // collect the failures
            let mut abort = false;
            for ((cached_hash, rendered_content, result), (hook, _skip_result)) in
                results.into_iter().zip(order_hooks.iter())
            {
                match result {
                    Ok(()) => {
                        // Mark hook as executed based on mode (with cached hash and rendered content)
                        self.mark_hook_executed(hook, cached_hash, rendered_content);
                    }
                    Err(e) => {
                        // A hook that failed is not recorded as executed, so
                        // the next run retries it.
                        match &e {
                            Error::HookScriptFailed(_) => outcome.script_failures += 1,
                            other => outcome.errors.push(describe_error(other)),
                        }
                        if hook.failfast {
                            abort = true;
                        }
                    }
                }
            }

            if abort {
                // A failfast hook failed: stop before the next order group.
                outcome.aborted = true;
                return Ok(outcome);
            }
        }

        Ok(outcome)
    }

    /// Render the content used for `mode=onchange` comparing.
    ///
    /// Command strings are rendered like script templates (matching
    /// execution and `guisu hooks plan`); a render failure logs a warning and
    /// falls back to the raw content so the hook still runs.
    fn onchange_content(&self, hook: &Hook) -> String {
        let content = hook.get_content();
        let is_template = match (&hook.cmd, &hook.script) {
            (Some(_), _) => true,
            (None, Some(script)) => script::is_template_script(script),
            (None, None) => false,
        };
        if !is_template {
            return content;
        }
        match self.template_renderer.render(&content) {
            Ok(rendered) => rendered,
            Err(e) => {
                tracing::warn!("Failed to render template for onchange detection: {}", e);
                content
            }
        }
    }

    /// Execute a single hook
    ///
    /// Returns the content used for execution (rendered for templates, raw
    /// for plain commands and scripts). The content is persisted in the state
    /// DB so `guisu diff` can show a real old-vs-new diff on the next run.
    fn execute_hook(&self, hook: &Hook) -> Result<Option<String>> {
        // If hook uses 'script' and is a template (.j2 extension), process it specially
        if let Some(script) = &hook.script
            && script::is_template_script(script)
        {
            return self.execute_template_script(hook).map(Some);
        }

        // Determine working directory
        // Working directory is always source_dir
        let working_dir = self.source_dir.to_path_buf();

        // Build environment variables (only clone if hook has custom env)
        let env = if hook.env.is_empty() {
            // No custom env vars, use shared Arc (just increment refcount)
            self.env_vars.clone()
        } else {
            // Clone-on-write: only allocate when hook has custom env vars
            let mut env = (*self.env_vars).clone();
            for (k, v) in &hook.env {
                let expanded_value = env::expand_env_vars(v, &self.env_vars);
                env.insert(k.clone(), expanded_value.into_owned());
            }
            std::sync::Arc::new(env)
        };

        // Execute based on hook type
        match (&hook.cmd, &hook.script) {
            (Some(cmd), None) => {
                // Direct command execution (no shell). Command strings are
                // templates, matching script templates and hooks plan.
                let rendered_cmd = self.template_renderer.render(cmd).map_err(|e| {
                    wrap_hook_error(
                        &format!("Hook '{}' command failed", hook.name),
                        Error::hook_execution("Failed to render command template").with_source(e),
                    )
                })?;
                self.execute_command(&rendered_cmd, &working_dir, &env, hook.timeout)
                    .map(|()| Some(rendered_cmd))
                    .map_err(|e| {
                        wrap_hook_error(&format!("Hook '{}' command failed", hook.name), e)
                    })
            }
            (None, Some(script_path)) => {
                // Script execution via shebang
                let script_abs = if script_path.starts_with('/') {
                    PathBuf::from(script_path)
                } else {
                    self.source_dir.join(script_path)
                };
                // Read the content so it can be persisted for diff display;
                // a failed read is reported by execute_script itself.
                let content = fs::read_to_string(&script_abs).ok();
                script::execute_script(
                    &script_abs,
                    Path::new(script_path),
                    &working_dir,
                    &env,
                    hook.timeout,
                )
                .map(|()| content)
                .map_err(|e| {
                    wrap_hook_error(
                        &format!("Hook '{}' script '{}' failed", hook.name, script_path),
                        e,
                    )
                })
            }
            (None, None) => Err(Error::hook_execution(format!(
                "Hook '{}' has neither cmd nor script (validation should have caught this)",
                hook.name
            ))),
            (Some(_), Some(_)) => Err(Error::hook_config(format!(
                "Hook '{}' has both cmd and script; configure only one",
                hook.name
            ))),
        }
    }

    /// Execute a command directly without shell
    ///
    /// Parses the command string into program and arguments, then executes
    /// without invoking a shell. This prevents shell injection vulnerabilities.
    ///
    /// Supports quoted arguments: `git commit -m "Initial commit"`
    #[tracing::instrument(skip(self, env), fields(cmd = %cmd, working_dir = %working_dir.display(), timeout))]
    fn execute_command(
        &self,
        cmd: &str,
        working_dir: &Path,
        env: &IndexMap<String, String>,
        timeout: u64,
    ) -> Result<()> {
        // Expand environment variables in command
        let expanded_cmd = env::expand_env_vars(cmd, &self.env_vars);

        // Parse command using shell-words for proper quote handling
        // Handles: git commit -m "Initial commit" → ["git", "commit", "-m", "Initial commit"]
        let parts = shell_words::split(&expanded_cmd).map_err(|e| {
            Error::hook_execution(format!("Failed to parse command '{cmd}'")).with_source(e)
        })?;

        if parts.is_empty() {
            return Err(Error::hook_execution("Empty command".to_owned()));
        }

        let (program, args) = parts
            .split_first()
            .ok_or_else(|| Error::hook_execution("Empty command"))?;

        tracing::debug!("Executing command: {} {:?}", program, args);
        tracing::debug!("Working directory: {}", working_dir.display());
        if timeout > 0 {
            tracing::debug!("Timeout: {} seconds", timeout);
        }

        let mut cmd_builder = duct::cmd(program, args).dir(working_dir);
        for (key, value) in env {
            cmd_builder = cmd_builder.env(key, value);
        }

        script::execute_hook_process(&cmd_builder, timeout, &format!("Command '{program}'"))
    }

    /// Execute a template script by rendering it first
    fn execute_template_script(&self, hook: &Hook) -> Result<String> {
        let script_path = hook
            .script
            .as_ref()
            .ok_or_else(|| Error::hook_execution("Template hook missing script path".to_owned()))?;

        // Resolve full script path
        let full_script_path = if script_path.starts_with('/') {
            PathBuf::from(script_path)
        } else {
            self.source_dir.join(script_path)
        };

        tracing::debug!("Reading template script: {}", full_script_path.display());

        // Read script content
        let content = fs::read_to_string(&full_script_path).map_err(|e| {
            Error::hook_execution(format!(
                "Failed to read script {}: {}",
                full_script_path.display(),
                e
            ))
        })?;

        // Render template using the renderer
        tracing::debug!("Rendering template for hook '{}'", hook.name);
        let processed_content = self
            .template_renderer
            .render(&content)
            .map_err(|e| Error::hook_execution("Failed to render template").with_source(e))?;

        // Execute the processed script
        let working_dir = self.source_dir.to_path_buf();

        // Build environment variables (only clone if hook has custom env)
        let env = if hook.env.is_empty() {
            self.env_vars.clone()
        } else {
            let mut env = (*self.env_vars).clone();
            for (k, v) in &hook.env {
                let expanded_value = env::expand_env_vars(v, &self.env_vars);
                env.insert(k.clone(), expanded_value.into_owned());
            }
            std::sync::Arc::new(env)
        };

        script::execute_processed_script(
            &processed_content,
            Path::new(script_path),
            &working_dir,
            &env,
            hook.timeout,
        )
        .map(|()| processed_content)
        .map_err(|e| {
            wrap_hook_error(
                &format!("Hook '{}' script '{}' failed", hook.name, script_path),
                e,
            )
        })
    }
}

/// Add the hook's identity to a failure.
///
/// A script that ran and exited non-zero keeps its own variant: the CLI
/// treats that failure as silent because the script already reported it.
fn wrap_hook_error(context: &str, error: Error) -> Error {
    match error {
        Error::HookScriptFailed(message) => {
            Error::HookScriptFailed(format!("{context}: {message}"))
        }
        other => Error::hook_execution(format!("{context}: {}", describe_error(&other))),
    }
}

/// Render a hook failure without the `Error` variant's own prefix.
///
/// `HookExecution` renders as "Hook execution failed: <message>", which
/// reads badly once the message already names the hook.
fn describe_error(error: &Error) -> String {
    match error {
        Error::HookExecution {
            message,
            source: None,
        }
        | Error::HookScriptFailed(message) => message.clone(),
        other => other.to_string(),
    }
}

// ======================================================================
// HookRunnerBuilder - Type-safe builder pattern for HookRunner
// ======================================================================

/// Builder for creating a `HookRunner` with custom configuration
///
/// This builder provides a fluent API for configuring a `HookRunner` before
/// creating it. It ensures all necessary configuration is provided while
/// making optional configuration clear.
///
/// # Examples
///
/// ```
/// use guisu_engine::hooks::{HookCollections, HookRunner, HookStage};
/// use tempfile::TempDir;
///
/// let collections = HookCollections::default();
/// let source_dir = TempDir::new().unwrap();
/// let runner = HookRunner::builder(&collections, source_dir.path())
///     .persistent_state(
///         std::collections::HashSet::new(),
///         std::collections::HashMap::new(),
///     )
///     .env("CUSTOM_VAR", "custom_value")
///     .build();
/// let _ = runner.run_stage(HookStage::Pre);
/// ```
pub struct HookRunnerBuilder<'a, R = NoOpRenderer>
where
    R: ScriptRenderer,
{
    collections: &'a HookCollections,
    source_dir: &'a Path,
    env_vars: IndexMap<String, String>,
    template_renderer: R,
    persistent_once: std::collections::HashSet<String>,
    persistent_onchange: std::collections::HashMap<String, [u8; 32]>,
}

impl<'a> HookRunnerBuilder<'a, NoOpRenderer> {
    /// Create a new builder with required parameters
    ///
    /// This is typically called via [`HookRunner::builder`].
    #[must_use]
    pub fn new(collections: &'a HookCollections, source_dir: &'a Path) -> Self {
        let mut env_vars = IndexMap::new();

        // Inherit all environment variables from parent shell (like chezmoi does)
        for (key, value) in Env::system().iter() {
            env_vars.insert(key, value);
        }

        // Override/add guisu-specific variables
        env_vars.insert("GUISU_SOURCE".to_owned(), source_dir.display().to_string());

        if let Some(home) = dirs::home_dir() {
            env_vars.insert("HOME".to_owned(), home.display().to_string());
        }

        Self {
            collections,
            source_dir,
            env_vars,
            template_renderer: NoOpRenderer,
            persistent_once: std::collections::HashSet::new(),
            persistent_onchange: std::collections::HashMap::new(),
        }
    }

    /// Set the template renderer for processing template scripts
    ///
    /// Transforms the builder to use a specific renderer type.
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use guisu_core::Result;
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let builder = HookRunner::builder(&collections, source_dir.path())
    ///     .template_renderer(|content: &str| -> Result<String> {
    ///         Ok(content.to_string())
    ///     });
    /// let _ = builder.build();
    /// ```
    pub fn template_renderer<F>(self, renderer: F) -> HookRunnerBuilder<'a, F>
    where
        F: ScriptRenderer,
    {
        HookRunnerBuilder {
            collections: self.collections,
            source_dir: self.source_dir,
            env_vars: self.env_vars,
            template_renderer: renderer,
            persistent_once: self.persistent_once,
            persistent_onchange: self.persistent_onchange,
        }
    }
}

impl<'a, R> HookRunnerBuilder<'a, R>
where
    R: ScriptRenderer,
{
    /// Set persistent state for mode=once and mode=onchange hooks
    ///
    /// This tells the runner which hooks have already been executed and
    /// what their content hashes were.
    ///
    /// # Parameters
    ///
    /// * `once_executed` - Set of hook names that have been executed with mode=once
    /// * `onchange_hashes` - Map of hook names to their content hashes for mode=onchange
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let runner = HookRunner::builder(&collections, source_dir.path())
    ///     .persistent_state(
    ///         std::collections::HashSet::from(["setup-once".to_string()]),
    ///         std::collections::HashMap::from([(
    ///             "config-update".to_string(),
    ///             [0u8; 32],
    ///         )]),
    ///     )
    ///     .build();
    /// let _ = runner;
    /// ```
    #[must_use]
    pub fn persistent_state(
        mut self,
        once_executed: std::collections::HashSet<String>,
        onchange_hashes: std::collections::HashMap<String, [u8; 32]>,
    ) -> Self {
        self.persistent_once = once_executed;
        self.persistent_onchange = onchange_hashes;
        self
    }

    /// Add a custom environment variable
    ///
    /// This environment variable will be available to all hooks.
    /// Can be called multiple times to add multiple variables.
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let runner = HookRunner::builder(&collections, source_dir.path())
    ///     .env("DEPLOY_ENV", "production")
    ///     .env("REGION", "us-west-2")
    ///     .build();
    /// let _ = runner;
    /// ```
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_vars.insert(key.into(), value.into());
        self
    }

    /// Add multiple environment variables at once
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use indexmap::IndexMap;
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let mut vars = IndexMap::new();
    /// vars.insert("VAR1".to_string(), "value1".to_string());
    /// vars.insert("VAR2".to_string(), "value2".to_string());
    ///
    /// let runner = HookRunner::builder(&collections, source_dir.path())
    ///     .env_vars(vars)
    ///     .build();
    /// let _ = runner;
    /// ```
    #[must_use]
    pub fn env_vars(mut self, vars: IndexMap<String, String>) -> Self {
        self.env_vars.extend(vars);
        self
    }

    /// Build the `HookRunner`
    ///
    /// Consumes the builder and creates a configured `HookRunner`.
    ///
    /// # Examples
    ///
    /// ```
    /// use guisu_engine::hooks::{HookCollections, HookRunner};
    /// use tempfile::TempDir;
    ///
    /// let collections = HookCollections::default();
    /// let source_dir = TempDir::new().unwrap();
    /// let runner = HookRunner::builder(&collections, source_dir.path())
    ///     .persistent_state(
    ///         std::collections::HashSet::new(),
    ///         std::collections::HashMap::new(),
    ///     )
    ///     .build();
    /// let _ = runner;
    /// ```
    pub fn build(self) -> HookRunner<'a, R> {
        HookRunner {
            collections: self.collections,
            source_dir: self.source_dir,
            env_vars: std::sync::Arc::new(self.env_vars),
            template_renderer: self.template_renderer,
            once_executed: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            persistent_once: self.persistent_once,
            persistent_onchange: self.persistent_onchange,
            onchange_hashes: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            onchange_rendered: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #![cfg_attr(
        unix,
        expect(
            clippy::indexing_slicing,
            reason = "tests use known fixture indexes; production code is checked"
        )
    )]
    use super::*;
    use crate::hooks::config::{Hook, HookCollections, HookMode};
    use crate::hooks::types::HookName;
    use indexmap::IndexMap;
    use std::collections::{HashMap, HashSet};
    use tempfile::TempDir;

    // ======================================================================
    // NoOpRenderer Tests
    // ======================================================================

    #[test]
    fn test_noop_renderer_returns_input_unchanged() {
        let renderer = NoOpRenderer;
        let input = "Hello, {{ name }}!";

        let result = renderer.render(input).expect("Render failed");
        assert_eq!(result, input);
    }

    #[test]
    fn test_noop_renderer_empty_string() {
        let renderer = NoOpRenderer;
        let result = renderer.render("").expect("Render failed");
        assert_eq!(result, "");
    }

    #[test]
    fn test_noop_renderer_with_special_chars() {
        let renderer = NoOpRenderer;
        let input = "#!/bin/bash\necho $VAR\n{{ template }}";

        let result = renderer.render(input).expect("Render failed");
        assert_eq!(result, input);
    }

    // ======================================================================
    // HookRunnerBuilder Tests
    // ======================================================================

    #[test]
    fn test_builder_new_creates_default_env() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let builder = HookRunnerBuilder::new(&collections, temp.path());

        // Should have GUISU_SOURCE env var
        assert!(builder.env_vars.contains_key("GUISU_SOURCE"));
        assert_eq!(
            builder.env_vars.get("GUISU_SOURCE").unwrap(),
            &temp.path().display().to_string()
        );

        // Should have HOME env var (if dirs::home_dir() returns Some)
        if dirs::home_dir().is_some() {
            assert!(builder.env_vars.contains_key("HOME"));
        }
    }

    #[test]
    fn test_builder_template_renderer() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let custom_renderer = |input: &str| -> Result<String> { Ok(format!("RENDERED: {input}")) };

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .template_renderer(custom_renderer)
            .build();

        // Verify renderer works
        let result = runner
            .template_renderer
            .render("test")
            .expect("Render failed");
        assert_eq!(result, "RENDERED: test");
    }

    #[test]
    fn test_builder_persistent_state() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let mut once_executed = HashSet::new();
        once_executed.insert("hook1".to_owned());

        let mut onchange_hashes = HashMap::new();
        let mut hash = [0u8; 32];
        hash[0] = 0x12;
        hash[1] = 0x34;
        onchange_hashes.insert("hook2".to_owned(), hash);

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .persistent_state(once_executed.clone(), onchange_hashes.clone())
            .build();

        assert_eq!(runner.persistent_once, once_executed);
        assert_eq!(runner.persistent_onchange, onchange_hashes);
    }

    #[test]
    fn test_builder_env() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .env("CUSTOM_VAR", "custom_value")
            .env("ANOTHER_VAR", "another_value")
            .build();

        assert_eq!(runner.env_vars.get("CUSTOM_VAR").unwrap(), "custom_value");
        assert_eq!(runner.env_vars.get("ANOTHER_VAR").unwrap(), "another_value");
    }

    #[test]
    fn test_builder_env_vars() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let mut custom_vars = IndexMap::new();
        custom_vars.insert("VAR1".to_owned(), "value1".to_owned());
        custom_vars.insert("VAR2".to_owned(), "value2".to_owned());

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .env_vars(custom_vars)
            .build();

        assert_eq!(runner.env_vars.get("VAR1").unwrap(), "value1");
        assert_eq!(runner.env_vars.get("VAR2").unwrap(), "value2");
    }

    #[test]
    fn test_builder_build_creates_runner() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let runner = HookRunnerBuilder::new(&collections, temp.path()).build();

        // Verify Arc-wrapped fields are initialized
        assert_eq!(runner.once_executed.lock().unwrap().len(), 0);
        assert_eq!(runner.onchange_hashes.lock().unwrap().len(), 0);
    }

    // ======================================================================
    // Hook Execution Mode Tests
    // ======================================================================

    fn create_test_hook(name: &str, mode: HookMode) -> Hook {
        Hook {
            name: HookName::new(name).unwrap(),
            order: 100,
            platforms: vec![],
            cmd: Some("echo test".to_owned()),
            script: None,
            script_content: None,
            env: IndexMap::new(),
            failfast: true,
            mode,
            timeout: 0,
        }
    }

    #[test]
    fn test_should_skip_hook_always() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::Always);
        let result = runner.should_skip_hook(&hook);

        assert!(!result.should_skip);
        assert!(result.cached_hash.is_none());
    }

    #[test]
    fn test_should_skip_hook_once_first_execution() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::Once);
        let result = runner.should_skip_hook(&hook);

        assert!(!result.should_skip);
        assert!(result.cached_hash.is_none());
    }

    #[test]
    fn test_should_skip_hook_once_already_in_session() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::Once);

        runner
            .once_executed
            .lock()
            .unwrap()
            .insert("test".to_owned());

        let result = runner.should_skip_hook(&hook);

        assert!(result.should_skip);
        assert!(result.reason.contains("already executed in this session"));
    }

    #[test]
    fn test_should_skip_hook_once_already_in_persistent() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let mut persistent_once = HashSet::new();
        persistent_once.insert("test".to_owned());

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .persistent_state(persistent_once, HashMap::new())
            .build();

        let hook = create_test_hook("test", HookMode::Once);
        let result = runner.should_skip_hook(&hook);

        assert!(result.should_skip);
        assert!(result.reason.contains("already executed previously"));
    }

    #[test]
    fn test_should_skip_hook_onchange_hashes_rendered_cmd_template() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let mut hook = create_test_hook("templated-cmd", HookMode::OnChange);
        hook.cmd = Some("echo {{name}}".to_owned());
        let expected_hash = crate::hash::hash_content(b"echo world");

        let renderer =
            |input: &str| -> crate::Result<String> { Ok(input.replace("{{name}}", "world")) };
        let runner = HookRunner::builder(&collections, temp.path())
            .template_renderer(renderer)
            .build();
        let result = runner.should_skip_hook(&hook);
        assert!(!result.should_skip);
        assert_eq!(result.cached_hash, Some(expected_hash));

        let mut persistent_hashes = HashMap::new();
        persistent_hashes.insert("templated-cmd".to_owned(), expected_hash);
        let renderer =
            |input: &str| -> crate::Result<String> { Ok(input.replace("{{name}}", "world")) };
        let runner = HookRunner::builder(&collections, temp.path())
            .template_renderer(renderer)
            .persistent_state(HashSet::new(), persistent_hashes)
            .build();
        let result = runner.should_skip_hook(&hook);
        assert!(result.should_skip);
        assert!(result.reason.contains("content unchanged"));
    }

    #[cfg(unix)]
    #[test]
    fn test_execute_hook_renders_cmd_template() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::builder(&collections, temp.path())
            .template_renderer(|input: &str| Ok(input.replace("{{cmd}}", "true")))
            .build();
        let mut hook = create_test_hook("rendered-cmd", HookMode::Always);
        hook.cmd = Some("{{cmd}}".to_owned());

        let content = runner.execute_hook(&hook).expect("render and execute hook");
        assert_eq!(content.as_deref(), Some("true"));
    }

    #[test]
    fn test_should_skip_hook_onchange_first_execution() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::OnChange);
        let result = runner.should_skip_hook(&hook);

        assert!(!result.should_skip);
        assert!(result.cached_hash.is_some());
    }

    #[test]
    fn test_should_skip_hook_onchange_unchanged_in_session() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::OnChange);

        let result = runner.should_skip_hook(&hook);
        let hash = result.cached_hash.unwrap();

        runner
            .onchange_hashes
            .lock()
            .unwrap()
            .insert("test".to_owned(), hash);

        let result = runner.should_skip_hook(&hook);

        assert!(result.should_skip);
        assert!(result.reason.contains("content unchanged in this session"));
    }

    #[test]
    fn test_should_skip_hook_onchange_unchanged_in_persistent() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let hook = create_test_hook("test", HookMode::OnChange);

        let expected_hash = crate::hash::hash_content(hook.get_content().as_bytes());

        let mut persistent_onchange = HashMap::new();
        persistent_onchange.insert("test".to_owned(), expected_hash);

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .persistent_state(HashSet::new(), persistent_onchange)
            .build();

        let result = runner.should_skip_hook(&hook);

        assert!(result.should_skip);
        assert!(result.reason.contains("content unchanged"));
    }

    #[test]
    fn test_should_skip_hook_onchange_content_changed() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let mut persistent_onchange = HashMap::new();
        let mut different_hash = [0u8; 32];
        different_hash[0] = 0x00;
        different_hash[1] = 0x11;
        different_hash[2] = 0x22;
        persistent_onchange.insert("test".to_owned(), different_hash);

        let runner = HookRunnerBuilder::new(&collections, temp.path())
            .persistent_state(HashSet::new(), persistent_onchange)
            .build();

        let hook = create_test_hook("test", HookMode::OnChange);
        let result = runner.should_skip_hook(&hook);

        assert!(!result.should_skip);
        assert!(result.cached_hash.is_some());
    }

    #[test]
    fn test_mark_hook_executed_always() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::Always);
        runner.mark_hook_executed(&hook, None, None);

        // Should not be tracked
        assert_eq!(runner.once_executed.lock().unwrap().len(), 0);
        assert_eq!(runner.onchange_hashes.lock().unwrap().len(), 0);
    }

    #[test]
    fn test_mark_hook_executed_once() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::Once);
        runner.mark_hook_executed(&hook, None, None);

        // Should be in once_executed
        assert!(runner.once_executed.lock().unwrap().contains("test"));
    }

    #[test]
    fn test_mark_hook_executed_onchange_with_cached_hash() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::OnChange);
        let mut cached_hash = [0u8; 32];
        cached_hash[0] = 0x12;
        cached_hash[1] = 0x34;
        cached_hash[2] = 0x56;

        runner.mark_hook_executed(&hook, Some(cached_hash), None);

        // Should be in onchange_hashes
        let hashes = runner.onchange_hashes.lock().unwrap();
        assert_eq!(hashes.get("test"), Some(&cached_hash));
    }

    #[test]
    fn test_mark_hook_executed_onchange_without_cached_hash() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let hook = create_test_hook("test", HookMode::OnChange);
        runner.mark_hook_executed(&hook, None, None);

        // Should compute and store hash
        let hashes = runner.onchange_hashes.lock().unwrap();
        assert!(hashes.contains_key("test"));
        assert_ne!(hashes.get("test").unwrap().len(), 0);
    }

    #[test]
    fn test_get_once_executed() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        runner
            .once_executed
            .lock()
            .unwrap()
            .insert("hook1".to_owned());
        runner
            .once_executed
            .lock()
            .unwrap()
            .insert("hook2".to_owned());

        let executed = runner.get_once_executed();
        assert_eq!(executed.len(), 2);
        assert!(executed.contains("hook1"));
        assert!(executed.contains("hook2"));
    }

    #[test]
    fn test_get_onchange_hashes() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        let mut hash1 = [0u8; 32];
        hash1[0] = 0x12;
        let mut hash2 = [0u8; 32];
        hash2[0] = 0x34;

        runner
            .onchange_hashes
            .lock()
            .unwrap()
            .insert("hook1".to_owned(), hash1);
        runner
            .onchange_hashes
            .lock()
            .unwrap()
            .insert("hook2".to_owned(), hash2);

        let hashes = runner.get_onchange_hashes();
        assert_eq!(hashes.len(), 2);
        assert_eq!(hashes.get("hook1"), Some(&hash1));
        assert_eq!(hashes.get("hook2"), Some(&hash2));
    }

    // ======================================================================
    // HookRunner Stage Tests
    // ======================================================================

    #[test]
    fn test_run_stage_empty_hooks() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();
        let runner = HookRunner::new(&collections, temp.path());

        // Should succeed with no hooks
        let result = runner.run_stage(HookStage::Pre);
        assert!(result.is_ok());

        let result = runner.run_stage(HookStage::Post);
        assert!(result.is_ok());
    }

    #[test]
    fn test_hook_runner_new() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let runner = HookRunner::new(&collections, temp.path());

        // Should have empty execution state
        assert_eq!(runner.once_executed.lock().unwrap().len(), 0);
        assert_eq!(runner.onchange_hashes.lock().unwrap().len(), 0);

        // Should have GUISU_SOURCE env var
        assert!(runner.env_vars.get("GUISU_SOURCE").is_some());
    }

    #[test]
    fn test_hook_runner_builder_creates_runner() {
        let temp = TempDir::new().unwrap();
        let collections = HookCollections::default();

        let runner = HookRunner::builder(&collections, temp.path()).build();

        // Should have env vars set
        assert!(runner.env_vars.get("GUISU_SOURCE").is_some());
    }

    // ======================================================================
    // Hook Failure Tests
    // ======================================================================

    /// Write an executable script into `dir`.
    #[cfg(unix)]
    fn write_script(dir: &std::path::Path, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A hook that runs `script` from the source directory.
    #[cfg(unix)]
    fn create_script_hook(
        name: &str,
        mode: HookMode,
        failfast: bool,
        order: i32,
        script: &str,
    ) -> Hook {
        Hook {
            name: HookName::new(name).unwrap(),
            order,
            platforms: vec![],
            cmd: None,
            script: Some(script.to_owned()),
            script_content: None,
            env: IndexMap::new(),
            failfast,
            mode,
            timeout: 0,
        }
    }

    /// A script that exits non-zero is a script failure: the script itself
    /// reported it, so the framework has nothing to add.
    #[cfg(unix)]
    #[test]
    fn test_run_stage_reports_script_failure() {
        let temp = TempDir::new().unwrap();
        write_script(temp.path(), "fail.sh", "#!/bin/sh\nexit 3\n");

        let collections = HookCollections {
            pre: vec![create_script_hook(
                "fail",
                HookMode::Always,
                true,
                10,
                "fail.sh",
            )],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        let outcome = runner.run_stage(HookStage::Pre).unwrap();

        assert_eq!(outcome.script_failures, 1);
        assert_eq!(outcome.errors, Vec::<String>::new());
        assert!(outcome.failed());
    }

    /// A failed hook is not recorded as executed, so the next run retries it.
    #[cfg(unix)]
    #[test]
    fn test_failed_hook_is_not_marked_as_executed() {
        let temp = TempDir::new().unwrap();
        write_script(temp.path(), "fail.sh", "#!/bin/sh\nexit 1\n");

        let collections = HookCollections {
            pre: vec![create_script_hook(
                "fail",
                HookMode::Once,
                true,
                10,
                "fail.sh",
            )],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        runner.run_stage(HookStage::Pre).unwrap();

        assert!(
            runner.get_once_executed().is_empty(),
            "a failed hook must not be recorded as executed"
        );
    }

    /// A `failfast` hook that fails stops the stage before the next order
    /// group runs.
    #[cfg(unix)]
    #[test]
    fn test_failfast_hook_stops_the_stage() {
        let temp = TempDir::new().unwrap();
        write_script(temp.path(), "fail.sh", "#!/bin/sh\nexit 1\n");
        write_script(temp.path(), "later.sh", "#!/bin/sh\ntouch later-marker\n");

        let collections = HookCollections {
            pre: vec![
                create_script_hook("fail", HookMode::Always, true, 10, "fail.sh"),
                create_script_hook("later", HookMode::Always, true, 20, "later.sh"),
            ],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        let outcome = runner.run_stage(HookStage::Pre).unwrap();

        assert!(outcome.aborted);
        assert!(!temp.path().join("later-marker").exists());
    }

    /// Without `failfast`, the remaining hooks still run, but the stage
    /// still reports the failure.
    #[cfg(unix)]
    #[test]
    fn test_non_failfast_hook_continues_the_stage() {
        let temp = TempDir::new().unwrap();
        write_script(temp.path(), "fail.sh", "#!/bin/sh\nexit 1\n");
        write_script(temp.path(), "later.sh", "#!/bin/sh\ntouch later-marker\n");

        let collections = HookCollections {
            pre: vec![
                create_script_hook("fail", HookMode::Always, false, 10, "fail.sh"),
                create_script_hook("later", HookMode::Always, true, 20, "later.sh"),
            ],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        let outcome = runner.run_stage(HookStage::Pre).unwrap();

        assert!(!outcome.aborted);
        assert_eq!(outcome.script_failures, 1);
        assert!(temp.path().join("later-marker").exists());
    }

    /// A hook that cannot run at all is reported by the framework: the
    /// script produced no output of its own.
    #[cfg(unix)]
    #[test]
    fn test_run_stage_reports_missing_script() {
        let temp = TempDir::new().unwrap();

        let collections = HookCollections {
            pre: vec![create_script_hook(
                "missing",
                HookMode::Always,
                true,
                10,
                "missing.sh",
            )],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        let outcome = runner.run_stage(HookStage::Pre).unwrap();

        assert_eq!(outcome.script_failures, 0);
        assert_eq!(outcome.errors.len(), 1);
        assert!(outcome.errors[0].contains("missing.sh"));
        assert!(outcome.failed());
    }

    /// An invalid hook with `failfast` stops the stage at its own order:
    /// the hooks before it still run, the ones after it do not.
    #[cfg(unix)]
    #[test]
    fn test_invalid_hook_stops_the_stage_at_its_order() {
        let temp = TempDir::new().unwrap();
        write_script(
            temp.path(),
            "earlier.sh",
            "#!/bin/sh\ntouch earlier-marker\n",
        );
        write_script(temp.path(), "later.sh", "#!/bin/sh\ntouch later-marker\n");

        // A hook with both a `cmd` and a `script` is invalid.
        let invalid = Hook {
            name: HookName::new("invalid").unwrap(),
            order: 20,
            platforms: vec![],
            cmd: Some("echo hi".to_owned()),
            script: Some("later.sh".to_owned()),
            script_content: None,
            env: IndexMap::new(),
            failfast: true,
            mode: HookMode::Always,
            timeout: 0,
        };

        let collections = HookCollections {
            pre: vec![
                create_script_hook("earlier", HookMode::Always, true, 10, "earlier.sh"),
                invalid,
                create_script_hook("later", HookMode::Always, true, 30, "later.sh"),
            ],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        let outcome = runner.run_stage(HookStage::Pre).unwrap();

        assert!(outcome.aborted);
        assert_eq!(outcome.errors.len(), 1);
        assert!(outcome.errors[0].contains("invalid"));
        assert!(
            temp.path().join("earlier-marker").exists(),
            "the hooks before the invalid one still run"
        );
        assert!(
            !temp.path().join("later-marker").exists(),
            "the hooks after the invalid one do not run"
        );
    }

    /// A failed `onchange` hook keeps its previous content hash, so the
    /// next run retries it.
    #[cfg(unix)]
    #[test]
    fn test_failed_onchange_hook_records_no_hash() {
        let temp = TempDir::new().unwrap();
        write_script(temp.path(), "fail.sh", "#!/bin/sh\nexit 1\n");

        let collections = HookCollections {
            pre: vec![create_script_hook(
                "fail",
                HookMode::OnChange,
                true,
                10,
                "fail.sh",
            )],
            post: vec![],
        };
        let runner = HookRunner::new(&collections, temp.path());

        runner.run_stage(HookStage::Pre).unwrap();

        assert!(
            runner.get_onchange_hashes().is_empty(),
            "a failed hook must not record a content hash"
        );
    }
}
