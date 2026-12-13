//! Core behavioral traits for guisu components
//!
//! This module defines the abstract interfaces that decouple high-level modules
//! from concrete implementations, following the Dependency Inversion Principle.
//!
//! By depending on these traits instead of concrete types, we achieve:
//! - **Reduced coupling**: Changes to implementations don't trigger recompilation of dependents
//! - **Better testability**: Easy to mock implementations for testing
//! - **Flexibility**: Can swap implementations at runtime if needed

use crate::Result;

/// Template renderer interface
///
/// Abstracts template rendering to decouple from specific template engines
/// (Jinja2, Handlebars, etc.).
///
/// Uses `serde_json::Value` for context to ensure trait object safety.
/// Any struct implementing `serde::Serialize` can be converted to `Value` with `serde_json::to_value()`.
///
/// This is the single template-rendering trait in the workspace. The
/// engine's content pipeline is generic over it, and the template crate
/// implements it for its engine.
///
/// # Examples
///
/// ```
/// use guisu_core::{Result, TemplateRenderer};
/// use serde_json::json;
///
/// fn render_greeting(renderer: &dyn TemplateRenderer) -> Result<String> {
///     let context = json!({"username": "Alice"});
///     renderer.render_str("Hello {{ username }}!", &context)
/// }
/// ```
pub trait TemplateRenderer {
    /// Render a template string with the given context
    ///
    /// # Arguments
    ///
    /// * `template` - The template source code
    /// * `context` - Context data as a JSON value
    ///
    /// # Errors
    ///
    /// Returns error if template syntax is invalid or rendering fails
    fn render_str(&self, template: &str, context: &serde_json::Value) -> Result<String>;
}
