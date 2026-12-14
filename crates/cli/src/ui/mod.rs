//! Terminal UI components for guisu
//!
//! This crate provides all terminal user interface components including:
//! - Diff viewers
//! - Text editors
//! - Progress indicators
//! - Icons

/// Diff viewer implementations
pub mod diffviewer;
/// Text editor integration
pub mod editor;
/// Shared hook list formatting
pub(crate) mod hooks;
/// Icon definitions and file type detection
pub mod icons;
/// Merge conflict resolution
pub mod merge;
/// Progress indicators
pub mod progress;
/// Interactive file viewer
pub mod viewer;

pub use diffviewer::{DiffFormat, DiffViewer};
pub use editor::{open_for_merge, open_in_editor};
pub use icons::{FileIconInfo, Icons, StatusIcon};
pub use merge::MergeResult;
pub use progress::{create_progress_bar, create_spinner};
pub use viewer::{FileDiff, FileStatus, InteractiveDiffViewer};
