//! `uniodeck stage1` subcommands (early rescue serial inspection & commands).

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct Stage1Args {
    #[command(subcommand)]
    pub action: Stage1Action,
}

#[derive(Debug, Subcommand)]
pub enum Stage1Action {
    /// Inspect compiled Stage-1 serial extension capabilities.
    Capabilities,
    /// Request a Stage-1 early rescue log/file read via uniodeckd lifecycle endpoint.
    Read {
        device_id: String,
        #[arg(long)]
        path: String,
    },
    /// Request a Stage-1 rescue command via uniodeckd lifecycle endpoint.
    Exec { device_id: String, command: String },
}

/// Returns compile-time Stage-1 serial extension capabilities cleanly across build profiles.
#[must_use]
pub fn local_stage1_capabilities() -> Value {
    #[allow(unreachable_code)]
    {
        json!({
            "adapter_extension_compiled": false,
            "detail": "Stage-1 rescue serial adapter extension is not enabled in this build"
        })
    }
}

pub async fn run(ctx: &CliContext, args: Stage1Args) -> Result<String> {
    match args.action {
        Stage1Action::Capabilities => {
            let val = local_stage1_capabilities();
            let text = format!(
                "stage1_extension_compiled={}",
                val["adapter_extension_compiled"].as_bool().unwrap_or(false)
            );
            ctx.render_output(&val, &text)
        }
        Stage1Action::Read { device_id, path } => {
            let val = ctx
                .post_json(
                    &format!("/api/v1/devices/{}/lifecycle", encode_segment(&device_id)),
                    Some(json!({
                        "op": "stage1_read",
                        "params": { "path": path }
                    })),
                    false,
                )
                .await?;
            let text = format!(
                "stage1_read ok={} detail={}",
                val["ok"].as_bool().unwrap_or(false),
                val["detail"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
        Stage1Action::Exec { device_id, command } => {
            let val = ctx
                .post_json(
                    &format!("/api/v1/devices/{}/lifecycle", encode_segment(&device_id)),
                    Some(json!({
                        "op": "stage1_exec",
                        "params": { "command": command }
                    })),
                    false,
                )
                .await?;
            let text = format!(
                "stage1_exec ok={} detail={}",
                val["ok"].as_bool().unwrap_or(false),
                val["detail"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
    }
}
