//! `uniodeck daemon` subcommands (`status`, `start`, `selftest`).

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::json;
use uniodeck_daemon::{DaemonLaunchConfig, run_selftest, start_daemon};

use crate::client::CliContext;

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub action: DaemonAction,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Inspect local daemon.json and probe /api/v1/health.
    Status,
    /// Start uniodeckd in the foreground on loopback.
    Start {
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: SocketAddr,
        #[arg(long)]
        registry_path: Option<PathBuf>,
        #[arg(long = "sidecar-port")]
        sidecar_ports: Vec<u16>,
        #[arg(long)]
        ui_dist: Option<PathBuf>,
    },
    /// Run built-in daemon self-test inside the state directory.
    Selftest,
}

pub async fn run(ctx: &CliContext, args: DaemonArgs) -> Result<String> {
    match args.action {
        DaemonAction::Status => {
            let info = ctx.load_daemon()?;
            let health = ctx.get_health(&info).await?;
            let payload = json!({
                "running": health.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                "pid": info.pid,
                "bind_addr": info.bind_addr,
                "version": info.version,
                "started_at_ms": info.started_at_ms,
                "health": health,
            });
            let text = format!(
                "uniodeckd RUNNING pid={} bind={} version={}",
                info.pid, info.bind_addr, info.version
            );
            ctx.render_output(&payload, &text)
        }
        DaemonAction::Start {
            bind,
            registry_path,
            sidecar_ports,
            ui_dist,
        } => {
            let cfg = DaemonLaunchConfig {
                bind_addr: bind,
                state_dir: ctx.state_dir.clone(),
                registry_path,
                sidecar_ports,
                ui_dist_dir: ui_dist,
                ..DaemonLaunchConfig::default()
            };
            let handle = start_daemon(cfg).await?;
            let payload = json!({
                "ok": true,
                "bind_addr": handle.bind_addr.to_string(),
                "daemon_json": handle.daemon_json_path.display().to_string(),
            });
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "uniodeckd listening on {} (state: {})",
                    handle.bind_addr,
                    handle.daemon_json_path.display()
                );
            }
            let _ = tokio::signal::ctrl_c().await;
            handle.shutdown().await;
            ctx.render_output(&payload, "uniodeckd stopped")
        }
        DaemonAction::Selftest => {
            let report = run_selftest(ctx.state_dir.clone()).await?;
            let text = format!(
                "SELFTEST ok={} bind={} version={}",
                report["ok"], report["bind_addr"], report["version"]
            );
            ctx.render_output(&report, &text)
        }
    }
}
