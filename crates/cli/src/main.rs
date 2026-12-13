//! Guisu CLI application entry point
//!
//! This is the minimal main entry point that delegates to the library.

use clap::Parser;

/// One link of an error chain.
///
/// miette renders a diagnostic and walks its `source()` chain, while
/// `anyhow` keeps the chain in its own type. This is the bridge between
/// the two: each cause becomes a link, so miette can show one line per
/// cause instead of a single flattened string.
#[derive(Debug)]
struct ChainLink {
    /// The message of this cause.
    message: String,
    /// The cause below this one.
    source: Option<Box<ChainLink>>,
}

impl std::fmt::Display for ChainLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ChainLink {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|link| link.as_ref() as &(dyn std::error::Error + 'static))
    }
}

/// The error to hand to miette: the head of the chain, with the causes
/// hanging off it.
#[derive(Debug)]
struct ErrorDiagnostic {
    head: Box<ChainLink>,
}

impl std::fmt::Display for ErrorDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.head, f)
    }
}

impl std::error::Error for ErrorDiagnostic {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.head)
    }
}

impl miette::Diagnostic for ErrorDiagnostic {}

/// Turn an `anyhow` error into a linked chain of causes.
fn into_chain(error: &anyhow::Error) -> ErrorDiagnostic {
    // Build the list back to front: the innermost cause has no source, and
    // each one above it points at the one below.
    let mut causes = error.chain().rev();
    let mut link = Box::new(ChainLink {
        message: causes.next().map_or_else(String::new, ToString::to_string),
        source: None,
    });
    for cause in causes {
        link = Box::new(ChainLink {
            message: cause.to_string(),
            source: Some(link),
        });
    }

    ErrorDiagnostic { head: link }
}

fn main() -> std::process::ExitCode {
    // Fancy miette handler: box-drawing characters on, no URL links.
    // `set_hook` is best-effort and returns Err if a hook is already set
    // (e.g. by a test harness), which we ignore.
    miette::set_hook(Box::new(|_| {
        Box::new(
            miette::MietteHandlerOpts::new()
                .terminal_links(false)
                .unicode(true)
                .context_lines(2)
                .tab_width(4)
                .build(),
        )
    }))
    .ok();

    let cli = guisu::Cli::parse();

    match guisu::run(cli) {
        // The command reports its own outcome through the exit code, so
        // `run` returning normally does not mean success.
        Ok(exit_code) => exit_code,
        Err(e) => {
            // A hook script that failed reported the problem itself, so
            // the framework only signals the failure through the exit
            // code and stays quiet.
            if e.downcast_ref::<guisu::SilentFailure>().is_some() {
                return std::process::ExitCode::from(1);
            }
            // The chain is handed over as a chain. Formatting it with
            // `{e:#}` would collapse it into one line, and the cause of a
            // failure would never be shown as a cause.
            eprint!("{:?}", miette::Report::new(into_chain(&e)));
            std::process::ExitCode::from(1)
        }
    }
}
