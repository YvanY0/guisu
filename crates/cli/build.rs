//! Build script for guisu.
//!
//! Generates build-time metadata using vergen-git2:
//! - Build information (timestamp, target, etc.)
//! - Rustc version information
//! - Git commit SHA when repository metadata is available

use std::path::Path;
use vergen_git2::{Build, Emitter, Git2, Rustc};

fn main() -> anyhow::Result<()> {
    let build = Build::all_build();
    let rustc = Rustc::all_rustc();

    let mut emitter = Emitter::default();
    emitter.add_instructions(&build)?.add_instructions(&rustc)?;

    if let Some(sha) = option_env!("VERGEN_GIT_SHA") {
        println!("cargo:rustc-env=VERGEN_GIT_SHA={sha}");
        println!("cargo:rerun-if-env-changed=VERGEN_GIT_SHA");
    } else {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let has_git_metadata = Path::new(manifest_dir)
            .ancestors()
            .any(|path| path.join(".git").exists());

        if has_git_metadata {
            let git = Git2::builder().sha(false).build();
            emitter.add_instructions(&git)?;
        }
    }

    emitter.emit()?;
    Ok(())
}
