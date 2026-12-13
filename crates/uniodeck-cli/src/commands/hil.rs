//! `uniodeck hil` subcommands (`status`, `usb-route`, `pd-profile`, `read-power`,
//! `emergency-cutoff`, `reset-cutoff`).

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::json;

use crate::client::CliContext;

#[derive(Debug, Args)]
pub struct HilArgs {
    #[command(subcommand)]
    pub action: HilAction,
}

#[derive(Debug, Subcommand)]
pub enum HilAction {
    /// Inspect HIL provider status, USB route, active PD profile, and fault flags.
    Status,
    /// Switch programmable Type-C / USB mux route (`host_pc|charger_only|external_peripheral|display_alt_mode|disconnected`).
    UsbRoute { route: String },
    /// Negotiate USB-PD / PPS profile (`5v_500ma|5v_3a|9v_3a|20v_3a|pps_90w`).
    PdProfile { profile: String },
    /// Sample instantaneous VBUS voltage, current, and power.
    ReadPower,
    /// Latch Fail-Closed emergency power & data cutoff immediately.
    EmergencyCutoff {
        #[arg(long, default_value = "cli_emergency_cutoff")]
        reason: String,
    },
    /// Clear latched emergency cutoff and restore safe 5V/500mA defaults.
    ResetCutoff,
}

pub async fn run(ctx: &CliContext, args: HilArgs) -> Result<String> {
    match args.action {
        HilAction::Status => {
            let val = ctx.get_json("/api/v1/hil/status", &[]).await?;
            let text = format!(
                "provider={} simulated={} route={} cutoff_active={}",
                val["provider_name"].as_str().unwrap_or("-"),
                val["simulated"].as_bool().unwrap_or(false),
                val["route"].as_str().unwrap_or("-"),
                val["cutoff_active"].as_bool().unwrap_or(false),
            );
            ctx.render_output(&val, &text)
        }
        HilAction::UsbRoute { route } => {
            let val = ctx
                .post_json(
                    "/api/v1/hil/control",
                    Some(json!({ "op": "set_usb_route", "route": route })),
                    false,
                )
                .await?;
            let text = format!(
                "hil usb_route={} ok={}",
                val["usb_route"].as_str().unwrap_or("-"),
                val["ok"].as_bool().unwrap_or(false),
            );
            ctx.render_output(&val, &text)
        }
        HilAction::PdProfile { profile } => {
            let val = ctx
                .post_json(
                    "/api/v1/hil/control",
                    Some(json!({ "op": "set_pd_profile", "profile": profile })),
                    false,
                )
                .await?;
            let text = format!(
                "hil pd_profile={}mV/{}mA pps={}",
                val["pd_profile"]["voltage_mv"].as_u64().unwrap_or(0),
                val["pd_profile"]["max_current_ma"].as_u64().unwrap_or(0),
                val["pd_profile"]["pps_enabled"].as_bool().unwrap_or(false),
            );
            ctx.render_output(&val, &text)
        }
        HilAction::ReadPower => {
            let val = ctx
                .post_json(
                    "/api/v1/hil/control",
                    Some(json!({ "op": "read_power" })),
                    false,
                )
                .await?;
            let text = format!(
                "vbus={}mV ibus={}mA power={}mW route={}",
                val["power_sample"]["vbus_mv"].as_u64().unwrap_or(0),
                val["power_sample"]["ibus_ma"].as_i64().unwrap_or(0),
                val["power_sample"]["power_mw"].as_u64().unwrap_or(0),
                val["usb_route"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
        HilAction::EmergencyCutoff { reason } => {
            let val = ctx
                .post_json(
                    "/api/v1/hil/control",
                    Some(json!({ "op": "emergency_cutoff", "reason": reason })),
                    false,
                )
                .await?;
            let text = format!(
                "hil emergency_cutoff active route={} fault={}",
                val["usb_route"].as_str().unwrap_or("-"),
                val["fault_state"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
        HilAction::ResetCutoff => {
            let val = ctx
                .post_json(
                    "/api/v1/hil/control",
                    Some(json!({ "op": "reset_cutoff" })),
                    false,
                )
                .await?;
            let text = format!(
                "hil cutoff reset route={}",
                val["usb_route"].as_str().unwrap_or("-"),
            );
            ctx.render_output(&val, &text)
        }
    }
}
