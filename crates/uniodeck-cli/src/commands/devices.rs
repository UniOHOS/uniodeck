//! `uniodeck devices` subcommands (`list`, `status`).

use anyhow::Result;
use clap::{Args, Subcommand};

use crate::client::CliContext;

#[derive(Debug, Args)]
pub struct DevicesArgs {
    #[command(subcommand)]
    pub action: DevicesAction,
}

#[derive(Debug, Subcommand)]
pub enum DevicesAction {
    /// List all devices managed by uniodeckd.
    List,
    /// Show detailed status and telemetry for a single device.
    Status {
        /// Target device identifier.
        device_id: String,
    },
}

pub async fn run(ctx: &CliContext, args: DevicesArgs) -> Result<String> {
    match args.action {
        DevicesAction::List => {
            let val = ctx.get_json("/api/v1/devices", &[]).await?;
            let mut lines = Vec::new();
            if let Some(arr) = val.get("devices").and_then(|v| v.as_array()) {
                if arr.is_empty() {
                    lines.push("No devices registered.".to_owned());
                } else {
                    for d in arr {
                        lines.push(format!(
                            "{}\tadapter={}\tsubstate={}\tlease={}",
                            d["device_id"].as_str().unwrap_or("-"),
                            d["adapter"].as_str().unwrap_or("-"),
                            d["substate"].as_str().unwrap_or("-"),
                            d["lease_state"].as_str().unwrap_or("-"),
                        ));
                    }
                }
            }
            ctx.render_output(&val, &lines.join("\n"))
        }
        DevicesAction::Status { device_id } => {
            let val = ctx.status_snapshot(&device_id, false).await?;
            let live_read = val["live_read"].as_bool().unwrap_or(false);
            let text = format!(
                "live_read={} device={} adapter={} substate={} lease={} soc={}",
                live_read,
                val["device_id"].as_str().unwrap_or(&device_id),
                val["adapter"].as_str().unwrap_or("-"),
                val["substate"].as_str().unwrap_or("-"),
                val["lease_state"].as_str().unwrap_or("-"),
                val["telemetry"]["soc_pct"]
                    .as_u64()
                    .map_or_else(|| "unknown".into(), |n| format!("{n}%")),
            );
            ctx.render_output(&val, &text)
        }
    }
}
