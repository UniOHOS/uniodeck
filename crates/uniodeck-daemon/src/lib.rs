//! UnioDeck host daemon (`uniodeckd`) composition root library.
//!
//! Exposes [`start_daemon`] so both the `uniodeckd` binary and downstream integration tests
//! (`uniodeck-daemon`, `uniodeck-mcp`, `uniodeck-cli`) can launch real ephemeral loopback servers
//! cleanly without touching `/tmp` or `/dev/shm`.

/// Compatibility namespace. No physical discovery task is exported.
pub mod discovery {
    use crate::live_collector::{FastbootTarget, Stage1SerialNode};
    use std::time::Duration;
    /// Default polling interval for background physical device discovery (`2 s`).
    pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(2);
    /// Refresh real hardware telemetry every N discovery ticks (`3 * 2s = 6s`).
    pub const DEFAULT_TELEMETRY_REFRESH_TICKS: u32 = 3;

    /// Configuration for the background device discovery supervisor.
    #[derive(Debug, Clone)]
    pub struct DiscoveryConfig {
        pub interval: Duration,
        pub hdc_bin: String,
        pub fastboot_bin: String,
        pub telemetry_refresh_ticks: u32,
    }

    impl Default for DiscoveryConfig {
        fn default() -> Self {
            Self {
                interval: DEFAULT_DISCOVERY_INTERVAL,
                hdc_bin: std::env::var("UNIODECK_HDC_BIN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "hdc".to_owned()),
                fastboot_bin: std::env::var("UNIODECK_FASTBOOT_BIN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "fastboot".to_owned()),
                telemetry_refresh_ticks: DEFAULT_TELEMETRY_REFRESH_TICKS,
            }
        }
    }

    /// Snapshot returned by a single discovery poll pass.
    #[derive(Debug, Clone, Default)]
    pub struct DiscoveryPollSnapshot {
        pub hdc_serials: Vec<String>,
        pub fastboot_targets: Vec<FastbootTarget>,
        pub stage1_serial_nodes: Vec<Stage1SerialNode>,
    }

    /// Compatibility interface for injected data. No backend is started.
    pub trait DiscoveryBackend: Send + Sync {
        fn poll(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = DiscoveryPollSnapshot> + Send + '_>>;
    }

    pub use crate::live_collector::{parse_fastboot_devices_output, parse_hdc_targets_output};
}
pub mod agent_session;
pub mod auth;
pub mod device_manager;
pub mod h264_mjpeg_bridge;
pub mod http_api;
pub mod lifecycle_exec;
pub mod live_collector;
pub mod live_streamer;
pub mod regression_runner;
pub mod ws_hub;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use uniodeck_core::{LeaseGateConfig, TokenConfig, is_forbidden_ram_tmp, resolve_state_dir};

pub use auth::{
    AuthIoError, AuthenticatedCaller, CALLER_SESSION_HEADER, DAEMON_VERSION, DaemonRuntimeInfo,
    ENV_SIDECAR_WEB_PORT, OriginAllowlist, TOKEN_HEX_LEN, cleanup_stale_daemon_json,
    constant_time_eq, generate_token_hex, read_daemon_json, write_daemon_json_atomic,
};
pub use device_manager::{
    BroadcastVideoFormat, CapabilityItemDto, CapabilityManifestDto, CaptureResponseDto,
    DeviceManager, DeviceManagerError, DeviceShellExecutor, DeviceStatusDto, DeviceSummaryDto,
    ForensicBundleResponseDto, LatestYuvFrame, LifecycleResponseDto, ManagedDevice,
    PrivacyStateDto, RegressionRequestDto, RegressionResponseDto, ShellResponseDto,
    TelemetrySnapshotDto, TransportStateDto, UiActRequestDto, UiActResponseDto, UiTreeResponseDto,
    WsBroadcastEvent, parse_substate, parse_usb_route, substate_to_str,
};
pub use h264_mjpeg_bridge::BridgeOutputFormat;
pub use http_api::build_router;
pub use ws_hub::{WS_AUTH_TIMEOUT, WS_SERVER_PING_INTERVAL, negotiate_video_mode};

/// Shared Axum application state.
pub struct AppState {
    pub tokens: TokenConfig,
    pub origin_allowlist: OriginAllowlist,
    pub devices: Arc<DeviceManager>,
    pub runtime_info: DaemonRuntimeInfo,
}

/// Configuration for launching a [`DaemonHandle`] instance.
#[derive(Debug, Clone)]
pub struct DaemonLaunchConfig {
    pub bind_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub registry_path: Option<PathBuf>,
    pub sidecar_ports: Vec<u16>,
    pub ui_dist_dir: Option<PathBuf>,
    pub lease_config: LeaseGateConfig,
    /// Retained for compatibility. Setting this requests unsupported physical access.
    /// Defaults to `false` in library/test configs so offline tests remain 100% deterministic.
    pub auto_discover: bool,
    pub discovery_interval: Duration,
}

impl Default for DaemonLaunchConfig {
    fn default() -> Self {
        let mut sidecar_ports = Vec::new();
        if let Ok(raw) = std::env::var(ENV_SIDECAR_WEB_PORT)
            && let Ok(port) = raw.trim().parse::<u16>()
            && port > 0
        {
            sidecar_ports.push(port);
        }
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            state_dir: resolve_state_dir(),
            registry_path: std::env::var_os("UNIODECK_REGISTRY_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            sidecar_ports,
            ui_dist_dir: discover_ui_dist_dir(),
            lease_config: LeaseGateConfig::default(),
            auto_discover: false,
            discovery_interval: Duration::from_secs(2),
        }
    }
}

/// Running `uniodeckd` server handle with graceful shutdown support.
pub struct DaemonHandle {
    pub bind_addr: SocketAddr,
    pub daemon_json_path: PathBuf,
    pub runtime_info: DaemonRuntimeInfo,
    pub state: Arc<AppState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
    discovery_shutdown_tx: Option<watch::Sender<bool>>,
    discovery_handle: Option<tokio::task::JoinHandle<()>>,
}

impl DaemonHandle {
    /// Returns the base HTTP URL (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.bind_addr)
    }

    /// Returns the base WebSocket URL (`ws://127.0.0.1:<port>`).
    #[must_use]
    pub fn ws_base_url(&self) -> String {
        format!("ws://{}", self.bind_addr)
    }

    /// Signals graceful shutdown and awaits server, discovery, and managed agent teardown.
    pub async fn shutdown(mut self) {
        if let Some(dtx) = self.discovery_shutdown_tx.take() {
            let _ = dtx.send(true);
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.state.devices.shutdown_all_agents_and_wait().await;
        if let Some(dhandle) = self.discovery_handle.take() {
            let _ = dhandle.await;
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.state.devices.shutdown_all_agents();
        if let Some(dtx) = self.discovery_shutdown_tx.take() {
            let _ = dtx.send(true);
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Errors returned when launching `uniodeckd`.
#[derive(Debug, thiserror::Error)]
pub enum DaemonStartError {
    #[error("bind address '{0}' must be loopback (127.0.0.1 or ::1)")]
    NonLoopbackBind(SocketAddr),

    #[error("state directory '{0}' must not reside inside /tmp or /dev/shm")]
    ForbiddenStateDir(PathBuf),

    #[error("failed to bind TCP listener on '{addr}': {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("auth/state persistence error: {0}")]
    Auth(#[from] AuthIoError),

    #[error("device manager initialization error: {0}")]
    DeviceManager(#[from] DeviceManagerError),
}

/// Starts a real loopback `uniodeckd` Axum HTTP/WebSocket server and atomically publishes
/// `$UNIODECK_STATE_DIR/daemon.json` (`0700` dir / `0600` file).
pub async fn start_daemon(config: DaemonLaunchConfig) -> Result<DaemonHandle, DaemonStartError> {
    start_offline_with_lease(
        config,
        Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
    )
    .await
}
/// Optional external exclusion for the isolated simulator. This provider
/// can only restrict simulation. It is never used by the single reader.
pub async fn start_offline_with_lease(
    config: DaemonLaunchConfig,
    restriction: Arc<dyn uniodeck_adapters::ExternalLeaseProvider>,
) -> Result<DaemonHandle, DaemonStartError> {
    if !config.bind_addr.ip().is_loopback() {
        return Err(DaemonStartError::NonLoopbackBind(config.bind_addr));
    }
    if is_forbidden_ram_tmp(&config.state_dir) {
        return Err(DaemonStartError::ForbiddenStateDir(config.state_dir));
    }

    if config.auto_discover
        || config.registry_path.is_some()
        || std::env::var_os("UNIODECK_REGISTRY_PATH").is_some()
    {
        return Err(DeviceManagerError::InvalidArgument(
            "physical access requires managed_status".into(),
        )
        .into());
    }
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|source| DaemonStartError::Bind {
            addr: config.bind_addr,
            source,
        })?;
    let actual_addr = listener
        .local_addr()
        .map_err(|source| DaemonStartError::Bind {
            addr: config.bind_addr,
            source,
        })?;

    let runtime_info = DaemonRuntimeInfo::generate_for_addr(actual_addr);
    let tokens = runtime_info.token_config();
    let origin_allowlist = OriginAllowlist::new(actual_addr.port(), &config.sidecar_ports);
    let devices = Arc::new(DeviceManager::offline_with_lease(
        config.state_dir.clone(),
        tokens.clone(),
        restriction,
        config.lease_config,
    )?);

    let _ = cleanup_stale_daemon_json(&config.state_dir);

    let (discovery_shutdown_tx, discovery_handle) = (None, None);
    let daemon_json_path = write_daemon_json_atomic(&config.state_dir, &runtime_info)?;

    let state = Arc::new(AppState {
        tokens,
        origin_allowlist,
        devices,
        runtime_info: runtime_info.clone(),
    });
    let router = build_router(Arc::clone(&state), config.ui_dist_dir.clone());

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let join_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(DaemonHandle {
        bind_addr: actual_addr,
        daemon_json_path,
        runtime_info,
        state,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
        discovery_shutdown_tx,
        discovery_handle,
    })
}

/// Auto-discovers `ui-web/dist/` from `UNIODECK_UI_DIST_DIR`, current working dir, or repo root.
#[must_use]
pub fn discover_ui_dist_dir() -> Option<PathBuf> {
    if let Some(env_dir) = std::env::var_os("UNIODECK_UI_DIST_DIR")
        && !env_dir.is_empty()
    {
        let p = PathBuf::from(env_dir);
        if p.join("index.html").is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(plugin_root) = exe.parent().and_then(Path::parent)
    {
        let plugin_dist = plugin_root.join("ui-dist");
        if plugin_dist.join("index.html").is_file() {
            return Some(plugin_dist);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("ui-web").join("dist");
        if local.join("index.html").is_file() {
            return Some(local);
        }
    }
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("ui-web")
        .join("dist");
    if manifest_root.join("index.html").is_file() {
        return Some(manifest_root);
    }
    None
}

/// Executes built-in daemon self-test inside `state_dir` without touching real devices.
pub async fn run_selftest(state_dir: PathBuf) -> Result<serde_json::Value, DaemonStartError> {
    let mut cfg = DaemonLaunchConfig {
        state_dir: state_dir.clone(),
        ..DaemonLaunchConfig::default()
    };
    cfg.sidecar_ports.push(48999);
    let handle = start_daemon(cfg).await?;
    let adapters = handle.state.devices.registered_adapter_names();
    let hil = handle.state.devices.hil_status().await.ok();
    let summary = serde_json::json!({
        "ok": true,
        "version": DAEMON_VERSION,
        "bind_addr": handle.bind_addr.to_string(),
        "daemon_json": handle.daemon_json_path.display().to_string(),
        "adapters": adapters,
        "hil_simulated": hil.map(|h| h.simulated).unwrap_or(false),
    });
    handle.shutdown().await;
    Ok(summary)
}
