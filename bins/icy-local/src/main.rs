#![forbid(unsafe_code)]

//! Binary entry point for `icy` (`icy-local`).

use clap::Parser;
use tracing_subscriber::{EnvFilter, fmt};

/// Stack for every thread that handles calls.
const STACK_SIZE: usize = 8 * 1024 * 1024;

fn main() {
    // On Windows, `icy` also acts as the launcher of its sandboxed child processes.
    #[cfg(windows)]
    icy_sandbox::init_launcher();
    // Windows gives the main thread 1 MB of stack. Checking a rule needs more in some builds, and
    // Cedar refuses the call when it runs short.
    let icy = std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_SIZE)
                .enable_all()
                .build()
                .expect("start the async runtime")
                .block_on(run());
        })
        .expect("start the main thread");
    if icy.join().is_err() {
        std::process::exit(101);
    }
}

async fn run() {
    let cli = icy_local::Cli::parse();
    let default_level = if matches!(cli.command, icy_local::Command::Hook { .. }) {
        "error"
    } else {
        "info"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    match icy_local::execute_cli(cli).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
        }
        Err(icy_local::LocalError::Exit { code, stderr }) => {
            if !stderr.is_empty() {
                eprintln!("{stderr}");
            }
            std::process::exit(code);
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
