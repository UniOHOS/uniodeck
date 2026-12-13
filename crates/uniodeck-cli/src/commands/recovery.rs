//! `uniodeck recovery` subcommands (Recovery UI bridge capabilities and device probe).

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::client::CliContext;

#[derive(Debug, Args)]
pub struct RecoveryArgs {
    #[command(subcommand)]
    pub action: RecoveryAction,
}

#[derive(Debug, Subcommand)]
pub enum RecoveryAction {
    /// Inspect compiled Recovery UI framebuffer/PIN bridge extension capabilities.
    Capabilities,
    /// Query device Recovery substate and capabilities via uniodeckd.
    Status {
        /// Target device identifier.
        device_id: String,
    },
}

/// Returns compile-time Recovery UI bridge capabilities cleanly across build profiles.
#[must_use]
pub fn local_recovery_capabilities() -> Value {
    #[allow(unreachable_code)]
    {
        json!({
            "adapter_extension_compiled": false,
            "detail": "Recovery UI bridge adapter extension is not enabled in this build"
        })
    }
}

pub async fn run(ctx: &CliContext, args: RecoveryArgs) -> Result<String> {
    match args.action {
        RecoveryAction::Capabilities => {
            let val = local_recovery_capabilities();
            let text = format!(
                "recovery_extension_compiled={}",
                val["adapter_extension_compiled"].as_bool().unwrap_or(false)
            );
            ctx.render_output(&val, &text)
        }
        RecoveryAction::Status { device_id } => {
            let snapshot = ctx.status_snapshot(&device_id, false).await?;
            let live_read = snapshot["live_read"].as_bool().unwrap_or(false);
            let status = snapshot.get("device").unwrap_or(&snapshot);
            let payload = json!({
                "device_id": device_id,
                "live_read": live_read,
                "substate": status["substate"],
                "adapter": status["adapter"],
                "local_extension": local_recovery_capabilities(),
            });
            let text = format!(
                "live_read={} device={} substate={} adapter={}",
                live_read,
                device_id,
                status["substate"].as_str().unwrap_or("-"),
                status["adapter"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&payload, &text)
        }
    }
}
