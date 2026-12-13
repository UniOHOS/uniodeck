//! `uniodeck takeover` subcommands (`status`, `acquire`, `handback`, `force-unlock`).

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::json;

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct TakeoverArgs {
    #[command(subcommand)]
    pub action: TakeoverAction,
}

#[derive(Debug, Subcommand)]
pub enum TakeoverAction {
    /// Inspect LeaseGate state, external lease snapshot, and latest handback summary.
    Status { device_id: String },
    /// Acquire human takeover (`human_token` required; pauses AI mutations with HTTP 423).
    Acquire { device_id: String },
    /// Hand control back from human operator to AI and return zero-password summary.
    Handback {
        device_id: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Force-unlock a stuck `HUMAN_OWNED` or `DRAINING_ATOMIC` gate (`human_token` required).
    ForceUnlock {
        device_id: String,
        #[arg(long, default_value = "cli force-unlock")]
        reason: String,
    },
}

pub async fn run(ctx: &CliContext, args: TakeoverArgs) -> Result<String> {
    match args.action {
        TakeoverAction::Status { device_id } => {
            let val = ctx.status_snapshot(&device_id, true).await?;
            let live_read = val["live_read"].as_bool().unwrap_or(false);
            let text = format!(
                "live_read={} device={} gate_state={} active_atomic_ops={}",
                live_read,
                device_id,
                val["gate_state"].as_str().unwrap_or("-"),
                val["active_atomic_ops"]
                    .as_u64()
                    .map_or_else(|| "unknown".into(), |n| n.to_string()),
            );
            ctx.render_output(&val, &text)
        }
        TakeoverAction::Acquire { device_id } => {
            let val = ctx
                .post_json(
                    &format!("/api/v1/devices/{}/takeover", encode_segment(&device_id)),
                    Some(json!({})),
                    true,
                )
                .await?;
            let text = format!(
                "device={} gate_state={} drained_immediately={}",
                device_id,
                val["gate_state"].as_str().unwrap_or("-"),
                val["drained_immediately"].as_bool().unwrap_or(false),
            );
            ctx.render_output(&val, &text)
        }
        TakeoverAction::Handback { device_id, note } => {
            let val = ctx
                .post_json(
                    &format!("/api/v1/devices/{}/handback", encode_segment(&device_id)),
                    Some(json!({ "note": note })),
                    true,
                )
                .await?;
            let text = format!(
                "handback device={} duration_ms={} non_secret_inputs={} privacy_intervals={}",
                val["device_id"].as_str().unwrap_or(&device_id),
                val["duration_ms"].as_u64().unwrap_or(0),
                val["non_secret_input_count"].as_u64().unwrap_or(0),
                val["privacy_blanked_intervals"].as_u64().unwrap_or(0),
            );
            ctx.render_output(&val, &text)
        }
        TakeoverAction::ForceUnlock { device_id, reason } => {
            let val = ctx
                .post_json(
                    &format!(
                        "/api/v1/devices/{}/force-unlock",
                        encode_segment(&device_id)
                    ),
                    Some(json!({ "reason": reason })),
                    true,
                )
                .await?;
            let text = format!(
                "force_unlock device={} gate_state={}",
                device_id,
                val["gate_state"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
    }
}
