//! `uniodeck flash-check` subcommand (declarative Fastboot flash plan policy validation).

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::json;
use uniodeck_adapters::{FlashPlan, FlashValidationOutcome};

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct FlashCheckArgs {
    /// Path to JSON file describing a `FlashPlan`.
    #[arg(long)]
    pub plan: PathBuf,
    /// Optional managed device ID to validate through uniodeckd lifecycle endpoint.
    #[arg(long)]
    pub device_id: Option<String>,
    /// Force local offline policy validation without contacting uniodeckd.
    #[arg(long)]
    pub offline: bool,
}

/// Validates a [`FlashPlan`] locally using enabled compile-time policy adapters (default-deny).
pub fn validate_plan_locally(plan: &FlashPlan) -> Result<FlashValidationOutcome> {
    #[allow(unreachable_code)]
    {
        let _ = plan;
        Ok(FlashValidationOutcome::denied(vec![
            "no vendor flash policy adapter enabled in this build (default-deny)".to_owned(),
        ]))
    }
}

pub async fn run(ctx: &CliContext, args: FlashCheckArgs) -> Result<String> {
    let raw = fs::read_to_string(&args.plan)
        .with_context(|| format!("failed to read flash plan '{}'", args.plan.display()))?;
    let plan: FlashPlan = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse FlashPlan JSON '{}'", args.plan.display()))?;

    if args.offline || args.device_id.is_none() {
        let outcome = validate_plan_locally(&plan)?;
        let val = serde_json::to_value(&outcome)?;
        let text = if outcome.allowed {
            format!("FLASH_CHECK=ALLOWED steps={}", outcome.ordered_steps.len())
        } else {
            format!(
                "FLASH_CHECK=DENIED reasons={}",
                outcome.blocked_reasons.join("; ")
            )
        };
        return ctx.render_output(&val, &text);
    }

    let device_id = args.device_id.unwrap_or_default();
    let val = ctx
        .post_json(
            &format!("/api/v1/devices/{}/lifecycle", encode_segment(&device_id)),
            Some(json!({
                "op": "flash_validate",
                "params": { "plan": plan },
            })),
            false,
        )
        .await?;
    let text = format!(
        "FLASH_CHECK ok={} detail={}",
        val["ok"].as_bool().unwrap_or(false),
        val["detail"].as_str().unwrap_or("-"),
    );
    ctx.render_output(&val, &text)
}
