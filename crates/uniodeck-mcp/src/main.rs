//! `uniodeck-mcp` Stdio JSON-RPC 2.0 server binary.

use std::path::PathBuf;

use tokio::io::BufReader;
use tracing::error;
use uniodeck_core::resolve_state_dir;
use uniodeck_mcp::McpServer;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let state_dir = parse_state_dir_arg().unwrap_or_else(resolve_state_dir);
    let server = match McpServer::new(state_dir) {
        Ok(s) => s,
        Err(err) => {
            error!("failed to initialize uniodeck-mcp HTTP client: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    if let Err(err) = server.serve(stdin, stdout).await {
        error!("uniodeck-mcp stdio loop exited with error: {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

fn parse_state_dir_arg() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--state-dir" {
            return args.next().map(PathBuf::from);
        }
        if let Some(val) = arg.strip_prefix("--state-dir=") {
            return Some(PathBuf::from(val));
        }
    }
    None
}
