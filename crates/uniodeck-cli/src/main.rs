//! `uniodeck` headless thin-client binary.

use clap::Parser;
use uniodeck_cli::{Cli, execute};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            std::process::ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(rejected) = err.downcast_ref::<uniodeck_cli::commands::baseline::Rejected>()
            {
                println!("{rejected}");
            } else {
                eprintln!("error: {err:#}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}
