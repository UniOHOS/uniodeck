//! `uniodeck capture` subcommand (screenshot + optional UI tree capture to disk).

use anyhow::Result;
use clap::Args;
use serde_json::json;

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct CaptureArgs {
    /// Target device identifier.
    pub device_id: String,
    /// Logical display index (`0` = primary, `1` = secondary).
    #[arg(long, default_value_t = 0)]
    pub display_id: u8,
    /// Also dump UI hierarchy JSON alongside screenshot.
    #[arg(long)]
    pub include_ui_tree: bool,
}

pub async fn run(ctx: &CliContext, args: CaptureArgs) -> Result<String> {
    let val = ctx
        .post_json(
            &format!(
                "/api/v1/devices/{}/capture",
                encode_segment(&args.device_id)
            ),
            Some(json!({
                "display_id": args.display_id,
                "include_ui_tree": args.include_ui_tree,
            })),
            false,
        )
        .await?;
    let text = format!(
        "image={} size={}x{} privacy_blanked={} ui_tree={}",
        val["image_path"].as_str().unwrap_or("-"),
        val["width"].as_u64().unwrap_or(0),
        val["height"].as_u64().unwrap_or(0),
        val["privacy_blanked"].as_bool().unwrap_or(false),
        val["ui_tree_path"].as_str().unwrap_or("none"),
    );
    ctx.render_output(&val, &text)
}
