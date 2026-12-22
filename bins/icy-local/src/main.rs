#![forbid(unsafe_code)]

//! Binary entry point for `icy` (`icy-local`).

use clap::Parser;
use tracing_subscriber::{EnvFilter, fmt};

fn main() {
    // On Windows, `icy` also acts as the launcher of its sandboxed child processes.
    #[cfg(windows)]
    icy_sandbox::init_launcher();
    run();
}

#[tokio::main]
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
