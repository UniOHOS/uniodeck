//! `uniodeck shell` subcommand (sentinel-wrapped shell execution).

use anyhow::Result;
use clap::Args;
use serde_json::json;

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct ShellArgs {
    /// Target device identifier.
    pub device_id: String,
    /// Shell command string to execute inside sentinel subshell wrapper.
    pub command: String,
    /// Per-command timeout in milliseconds.
    #[arg(long, default_value_t = 15_000)]
    pub timeout_ms: u64,
}

pub async fn run(ctx: &CliContext, args: ShellArgs) -> Result<String> {
    let val = ctx
        .post_json(
            &format!("/api/v1/devices/{}/shell", encode_segment(&args.device_id)),
            Some(json!({
                "command": args.command,
                "timeout_ms": args.timeout_ms,
            })),
            false,
        )
        .await?;
    let text = format!(
        "exit_code={} timed_out={}\nstdout: {}\nstderr: {}\nfull_output: {}",
        val["exit_code"].as_i64().unwrap_or(-1),
        val["timed_out"].as_bool().unwrap_or(false),
        val["stdout_summary"].as_str().unwrap_or("").trim_end(),
        val["stderr_summary"].as_str().unwrap_or("").trim_end(),
        val["full_output_path"].as_str().unwrap_or("-"),
    );
    ctx.render_output(&val, &text)
}
