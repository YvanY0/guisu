//! Build script for guisu.
//!
//! The build timestamp follows `SOURCE_DATE_EPOCH`, and is left out when that
//! holds the placeholder nixpkgs uses, so builds stay reproducible.

use std::path::Path;

use vergen_git2::{Build, Emitter, Git2, Rustc};

const PLACEHOLDER_EPOCH: &str = "315532800";

fn main() -> anyhow::Result<()> {
    let mut emitter = Emitter::default();
    emitter.add_instructions(&Rustc::all_rustc())?;

    if option_env!("SOURCE_DATE_EPOCH") != Some(PLACEHOLDER_EPOCH) {
        emitter.add_instructions(&Build::all_build())?;
    }

    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    if Path::new(manifest_dir)
        .ancestors()
        .any(|path| path.join(".git").exists())
    {
        let git = Git2::builder().sha(false).build();
        emitter.add_instructions(&git)?;
    }

    emitter.emit()?;
    Ok(())
}
