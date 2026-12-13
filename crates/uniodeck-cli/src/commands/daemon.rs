//! `uniodeck daemon` subcommands (`status`, `start`, `selftest`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::json;
use uniodeck_adapters::DeviceIdentity;
use uniodeck_core::ENV_DEVICE_LOCK_PATH;
use uniodeck_daemon::{DaemonLaunchConfig, DaemonProfile, run_selftest, start_daemon};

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
        /// Run explicit physical development control-plane mode (`live-dev-v2`).
        #[arg(long)]
        live_dev: bool,
        /// Explicit offline simulated workbench flag.
        #[arg(long)]
        offline_workbench: bool,
        /// Register a generic simulated device on offline startup.
        #[arg(long)]
        sim_device: Option<String>,
        /// Optional collaborative lock path inspected read-only via `/proc/locks` (`--live-dev`).
        #[arg(long)]
        device_lock_path: Option<PathBuf>,
        /// Auto-exit cleanly after N idle seconds with zero HTTP/WS activity (`--live-dev`).
        #[arg(long)]
        idle_exit_secs: Option<u64>,
        /// Disable physical device discovery loop (primarily for deterministic `--live-dev` tests).
        #[arg(long)]
        no_auto_discover: bool,
    },
    /// Run built-in daemon self-test inside the state directory.
    Selftest,
}

pub async fn run(ctx: &CliContext, args: DaemonArgs) -> Result<String> {
    match args.action {
        DaemonAction::Status => {
            let info = ctx.load_daemon()?;
            let health = ctx.get_health(&info).await?;
            let profile = health
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let payload = json!({
                "running": health.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                "pid": info.pid,
                "bind_addr": info.bind_addr,
                "version": info.version,
                "profile": profile,
                "started_at_ms": info.started_at_ms,
                "health": health,
            });
            let text = format!(
                "uniodeckd RUNNING pid={} bind={} version={} profile={}",
                info.pid, info.bind_addr, info.version, profile
            );
            ctx.render_output(&payload, &text)
        }
        DaemonAction::Start {
            bind,
            registry_path,
            sidecar_ports,
            ui_dist,
            live_dev,
            offline_workbench,
            sim_device,
            device_lock_path,
            idle_exit_secs,
            no_auto_discover,
        } => {
            let (cfg, sim_id_opt) = build_launch_config(
                bind,
                ctx.state_dir.clone(),
                registry_path,
                sidecar_ports,
                ui_dist,
                live_dev,
                offline_workbench,
                sim_device,
                device_lock_path,
                idle_exit_secs,
                no_auto_discover,
            )?;
            let profile_str = match cfg.profile {
                DaemonProfile::LiveDev => "live-dev-v2",
                DaemonProfile::OfflineSimulation => "offline-simulation-v2",
            };
            let mut handle = start_daemon(cfg).await?;
            if let Some(sim_id) = sim_id_opt {
                let identity = DeviceIdentity {
                    device_id: sim_id.clone(),
                    serial: sim_id,
                    alias: Some("Simulated OHOS Device".to_owned()),
                    product: Some("generic-ohos".to_owned()),
                    ..DeviceIdentity::default()
                };
                handle
                    .state
                    .devices
                    .register_offline_model(identity)
                    .await?;
            }
            let payload = json!({
                "ok": true,
                "profile": profile_str,
                "bind_addr": handle.bind_addr.to_string(),
                "daemon_json": handle.daemon_json_path.display().to_string(),
            });
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "uniodeckd ({profile_str}) listening on {} (state: {})",
                    handle.bind_addr,
                    handle.daemon_json_path.display()
                );
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                () = handle.wait_for_stop() => {},
            }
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

/// Validates dual-mode flags and constructs a [`DaemonLaunchConfig`] cleanly.
#[allow(clippy::too_many_arguments)]
pub fn build_launch_config(
    bind: SocketAddr,
    state_dir: PathBuf,
    registry_path: Option<PathBuf>,
    sidecar_ports: Vec<u16>,
    ui_dist: Option<PathBuf>,
    live_dev: bool,
    offline_workbench: bool,
    sim_device: Option<String>,
    device_lock_path: Option<PathBuf>,
    idle_exit_secs: Option<u64>,
    no_auto_discover: bool,
) -> Result<(DaemonLaunchConfig, Option<String>)> {
    if live_dev {
        anyhow::ensure!(
            !offline_workbench && sim_device.is_none(),
            "--live-dev cannot be combined with --offline-workbench or --sim-device"
        );
        let eff_registry = registry_path.or_else(|| {
            std::env::var_os("UNIODECK_REGISTRY_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let eff_lock = device_lock_path.or_else(|| {
            std::env::var_os(ENV_DEVICE_LOCK_PATH)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let mut cfg = DaemonLaunchConfig {
            profile: DaemonProfile::LiveDev,
            bind_addr: bind,
            state_dir,
            registry_path: eff_registry,
            device_lock_path: eff_lock,
            sidecar_ports,
            auto_discover: !no_auto_discover,
            idle_exit_timeout: idle_exit_secs.filter(|&s| s > 0).map(Duration::from_secs),
            ..DaemonLaunchConfig::default()
        };
        if let Some(dir) = ui_dist {
            cfg.ui_dist_dir = Some(dir);
        }
        Ok((cfg, None))
    } else {
        anyhow::ensure!(
            registry_path.is_none() && device_lock_path.is_none() && idle_exit_secs.is_none(),
            "--registry-path, --device-lock-path, and --idle-exit-secs require --live-dev"
        );
        let mut cfg = DaemonLaunchConfig {
            profile: DaemonProfile::OfflineSimulation,
            bind_addr: bind,
            state_dir,
            registry_path: None,
            device_lock_path: None,
            sidecar_ports,
            auto_discover: false,
            idle_exit_timeout: None,
            ..DaemonLaunchConfig::default()
        };
        if let Some(dir) = ui_dist {
            cfg.ui_dist_dir = Some(dir);
        }
        Ok((cfg, sim_device))
    }
}
