//! Platform detection for cross-platform dotfile management
//!
//! Provides OS and architecture information using standard Unix conventions:
//! - macOS → `"darwin"` (kernel name)
//! - Linux → `"linux"`
//! - Windows → `"windows"`
//!
//! Platform info is cached on first access for optimal performance.

use std::sync::LazyLock;

/// Current platform information (cached)
///
/// # Example
/// ```
/// use guisu_core::platform::CURRENT_PLATFORM;
///
/// let platform_dir = format!(".guisu/{}/variables", CURRENT_PLATFORM.os);
/// ```
pub static CURRENT_PLATFORM: LazyLock<Platform> = LazyLock::new(Platform::detect);

/// The operating system guisu is running on.
///
/// The set of platforms is closed, so it is an enum rather than a
/// string. The name it is written as is the one used for the
/// platform-specific directories (`.guisu/variables/darwin/`, and so
/// on), and it is the name `uname` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Os {
    /// Linux.
    Linux,
    /// macOS. Named after the kernel, `darwin`.
    MacOs,
    /// Windows.
    Windows,
    /// A platform guisu does not know about.
    Other,
}

impl Os {
    /// The name this platform is written as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "darwin",
            Self::Windows => "windows",
            Self::Other => "unknown",
        }
    }
}

impl std::fmt::Display for Os {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Platform information
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// The operating system.
    pub os: Os,
    /// CPU architecture: `x86_64`, `aarch64`, etc.
    pub arch: &'static str,
}

impl Platform {
    /// Detect the current platform
    #[must_use]
    pub fn detect() -> Self {
        Self {
            os: Self::detect_os(),
            arch: std::env::consts::ARCH,
        }
    }

    const fn detect_os() -> Os {
        #[cfg(target_os = "macos")]
        {
            Os::MacOs
        }

        #[cfg(target_os = "linux")]
        {
            Os::Linux
        }

        #[cfg(target_os = "windows")]
        {
            Os::Windows
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Os::Other
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn os_names_are_stable() {
        // The name is a directory name (`.guisu/variables/<os>/`) and the
        // value of `{{ system.os }}`. Changing one is a breaking change.
        assert_eq!(Os::Linux.as_str(), "linux");
        assert_eq!(Os::MacOs.as_str(), "darwin");
        assert_eq!(Os::Windows.as_str(), "windows");
        assert_eq!(Os::Other.as_str(), "unknown");
    }

    #[test]
    fn os_displays_as_its_name() {
        assert_eq!(Os::MacOs.to_string(), "darwin");
    }

    #[test]
    fn detect_matches_the_compiled_target() {
        let platform = Platform::detect();

        #[cfg(target_os = "macos")]
        assert_eq!(platform.os, Os::MacOs);
        #[cfg(target_os = "linux")]
        assert_eq!(platform.os, Os::Linux);
        #[cfg(target_os = "windows")]
        assert_eq!(platform.os, Os::Windows);
    }
}
