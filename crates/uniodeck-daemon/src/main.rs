//! `uniodeckd` local loopback control-plane daemon binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tracing::{error, info};
use uniodeck_adapters::DeviceIdentity;
use uniodeck_core::{ENV_DEVICE_LOCK_PATH, resolve_state_dir};
use uniodeck_daemon::{
    DaemonLaunchConfig, DaemonProfile, ENV_SIDECAR_WEB_PORT, discover_ui_dist_dir, run_selftest,
    start_daemon,
};

#[derive(Debug, Parser)]
#[command(
    name = "uniodeckd",
    version,
    about = "UnioDeck local loopback control-plane daemon"
)]
struct CliArgs {
    /// Loopback bind address (default: 127.0.0.1:0 ephemeral port).
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,

    /// Persistent state directory (defaults to $UNIODECK_STATE_DIR or ~/.local/state/uniodeck).
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Optional external SESSION-REGISTRY.md file watched strictly read-only (O_RDONLY).
    #[arg(long)]
    registry_path: Option<PathBuf>,

    /// Explicitly allowed Antigravity Sidecar local web port(s) for exact-port Origin allowlist.
    #[arg(long = "sidecar-port")]
    sidecar_ports: Vec<u16>,

    /// Directory containing built ui-web/dist/ static assets to host at '/'.
    #[arg(long)]
    ui_dist: Option<PathBuf>,

    /// Register a simulated generic device ID on startup for offline workbench demos/testing.
    #[arg(long)]
    sim_device: Option<String>,

    /// Open an empty simulated workbench. Never enables physical access.
    #[arg(long)]
    offline_workbench: bool,

    /// Explicit physical development control-plane mode (`live-dev-v2`).
    #[arg(long)]
    live_dev: bool,

    /// Optional external collaborative advisory lock file checked strictly read-only via `/proc/locks`.
    #[arg(long)]
    device_lock_path: Option<PathBuf>,

    /// Automatically shut down cleanly after N idle seconds with zero HTTP/WS activity.
    #[arg(long)]
    idle_exit_secs: Option<u64>,

    /// Compatibility flag (disables discovery in offline/live-dev when set).
    #[arg(long)]
    no_auto_discover: bool,

    /// Run built-in loopback self-test and exit.
    #[arg(long)]
    selftest: bool,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = CliArgs::parse();
    if !args.selftest && !launch_mode_allowed(&args) {
        error!(
            "explicit mode flag required (--offline-workbench, --sim-device, or --live-dev); registry/lock flags are valid only under --live-dev"
        );
        return std::process::ExitCode::FAILURE;
    }
    let state_dir = args.state_dir.unwrap_or_else(resolve_state_dir);

    if args.selftest {
        match run_selftest(state_dir).await {
            Ok(report) => {
                if let Ok(text) = serde_json::to_string_pretty(&report) {
                    println!("{text}");
                }
                return std::process::ExitCode::SUCCESS;
            }
            Err(err) => {
                error!("uniodeckd selftest failed: {err}");
                eprintln!("uniodeckd selftest failed: {err}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    let mut sidecar_ports = args.sidecar_ports;
    if let Ok(raw) = std::env::var(ENV_SIDECAR_WEB_PORT)
        && let Ok(port) = raw.trim().parse::<u16>()
        && port > 0
        && !sidecar_ports.contains(&port)
    {
        sidecar_ports.push(port);
    }

    let registry_path = if args.live_dev {
        args.registry_path.or_else(|| {
            std::env::var_os("UNIODECK_REGISTRY_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    } else {
        None
    };

    let device_lock_path = if args.live_dev {
        args.device_lock_path.or_else(|| {
            std::env::var_os(ENV_DEVICE_LOCK_PATH)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    } else {
        None
    };

    let ui_dist_dir = args.ui_dist.or_else(discover_ui_dist_dir);

    let profile = if args.live_dev {
        DaemonProfile::LiveDev
    } else {
        DaemonProfile::OfflineSimulation
    };
    let auto_discover = args.live_dev && !args.no_auto_discover;
    let idle_exit_timeout = args
        .idle_exit_secs
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs);

    let cfg = DaemonLaunchConfig {
        profile,
        bind_addr: args.bind,
        state_dir,
        registry_path,
        device_lock_path,
        sidecar_ports,
        ui_dist_dir,
        auto_discover,
        idle_exit_timeout,
        ..DaemonLaunchConfig::default()
    };

    let mut handle = match start_daemon(cfg).await {
        Ok(h) => h,
        Err(err) => {
            error!("failed to start uniodeckd: {err}");
            eprintln!("failed to start uniodeckd: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };

    if let Some(sim_id) = args.sim_device {
        let identity = DeviceIdentity {
            device_id: sim_id.clone(),
            serial: sim_id,
            alias: Some("Simulated OHOS Device".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        };
        if let Err(err) = handle.state.devices.register_offline_model(identity).await {
            error!("failed to register simulated device: {err}");
        }
    }

    info!(
        bind_addr = %handle.bind_addr,
        daemon_json = %handle.daemon_json_path.display(),
        profile = ?profile,
        adapters = ?handle.state.devices.registered_adapter_names(),
        "uniodeckd listening on loopback"
    );

    tokio::select! {
        () = wait_for_shutdown_signal() => {},
        () = handle.wait_for_stop() => {
            info!("uniodeckd idle-exit watchdog triggered clean shutdown");
        }
    }
    info!("uniodeckd shutting down");
    handle.shutdown().await;
    std::process::ExitCode::SUCCESS
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

fn offline_allowed(args: &CliArgs) -> bool {
    !args.live_dev
        && !(args.registry_path.is_some()
            || args.device_lock_path.is_some()
            || args.idle_exit_secs.is_some()
            || std::env::var_os("UNIODECK_REGISTRY_PATH").is_some()
            || (!args.selftest && !args.offline_workbench && args.sim_device.is_none()))
}

fn launch_mode_allowed(args: &CliArgs) -> bool {
    if args.live_dev {
        !args.offline_workbench && args.sim_device.is_none()
    } else {
        offline_allowed(args)
    }
}

#[test]
fn launch_contract() {
    for argv in [
        vec!["--offline-workbench"],
        vec!["--offline-workbench", "--sidecar-port", "1337"],
        vec!["--sim-device", "demo"],
    ] {
        let args = CliArgs::try_parse_from(std::iter::once("uniodeckd").chain(argv)).unwrap();
        assert!(offline_allowed(&args));
        assert!(launch_mode_allowed(&args));
    }
    assert!(!launch_mode_allowed(
        &CliArgs::try_parse_from(["uniodeckd"]).unwrap()
    ));
    let live_args = CliArgs::try_parse_from([
        "uniodeckd",
        "--live-dev",
        "--registry-path",
        "test_registry.md",
        "--idle-exit-secs",
        "300",
    ])
    .unwrap();
    assert!(!offline_allowed(&live_args));
    assert!(launch_mode_allowed(&live_args));
    let conflicting =
        CliArgs::try_parse_from(["uniodeckd", "--live-dev", "--offline-workbench"]).unwrap();
    assert!(!launch_mode_allowed(&conflicting));
}
