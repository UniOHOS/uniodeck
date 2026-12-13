//! `uniodeck forensic` subcommand (one-click dual-directory forensic bundle).

use anyhow::Result;
use clap::Args;
use serde_json::json;

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct ForensicArgs {
    /// Target device identifier.
    pub device_id: String,
    /// Trailing lookback window in seconds (default 60s).
    #[arg(long, default_value_t = 60)]
    pub window_sec: u32,
    /// Human-readable trigger reason recorded in SUMMARY.md.
    #[arg(long, default_value = "cli_forensic_capture")]
    pub reason: String,
}

pub async fn run(ctx: &CliContext, args: ForensicArgs) -> Result<String> {
    let val = ctx
        .post_json(
            &format!(
                "/api/v1/devices/{}/forensic-bundle",
                encode_segment(&args.device_id)
            ),
            Some(json!({
                "window_sec": args.window_sec,
                "reason": args.reason,
            })),
            false,
        )
        .await?;
    let text = format!(
        "bundle_id={}\nbundle_dir={}\nsummary={}\nshareable={}\nsha256sums={}",
        val["bundle_id"].as_str().unwrap_or("-"),
        val["bundle_dir"].as_str().unwrap_or("-"),
        val["summary_path"].as_str().unwrap_or("-"),
        val["shareable_dir"].as_str().unwrap_or("-"),
        val["sha256sums_path"].as_str().unwrap_or("-"),
    );
    ctx.render_output(&val, &text)
}
