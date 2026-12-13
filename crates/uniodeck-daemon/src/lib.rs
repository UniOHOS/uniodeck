//! UnioDeck host daemon (`uniodeckd`) composition root library.
//!
//! Exposes [`start_daemon`] so both the `uniodeckd` binary and downstream integration tests
//! (`uniodeck-daemon`, `uniodeck-mcp`, `uniodeck-cli`) can launch real ephemeral loopback servers
//! cleanly without touching `/tmp` or `/dev/shm`.

pub mod agent_session;
pub mod auth;
pub mod device_manager;
/// Controlled physical and mock device discovery loop.
pub mod discovery;
pub mod h264_mjpeg_bridge;
pub mod http_api;
pub mod lifecycle_exec;
pub mod live_collector;
pub mod live_streamer;
pub mod physical_optical;
pub mod regression_runner;
pub mod ws_hub;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use uniodeck_core::{
    ENV_DEVICE_LOCK_PATH, LeaseGateConfig, RegistryWatcher, TokenConfig, is_forbidden_ram_tmp,
    resolve_state_dir,
};

pub use auth::{
    AuthIoError, AuthenticatedCaller, CALLER_SESSION_HEADER, DAEMON_VERSION, DaemonRuntimeInfo,
    ENV_SIDECAR_WEB_PORT, OriginAllowlist, TOKEN_HEX_LEN, cleanup_stale_daemon_json,
    constant_time_eq, generate_token_hex, now_epoch_ms, read_daemon_json,
    remove_daemon_json_if_owned, write_daemon_json_atomic,
};
pub use device_manager::{
    BroadcastVideoFormat, CapabilityItemDto, CapabilityManifestDto, CaptureResponseDto,
    DaemonProfile, DeviceManager, DeviceManagerError, DeviceShellExecutor, DeviceStatusDto,
    DeviceSummaryDto, ForensicBundleResponseDto, LatestYuvFrame, LifecycleResponseDto,
    ManagedDevice, PrivacyStateDto, RegressionRequestDto, RegressionResponseDto, ShellResponseDto,
    TelemetrySnapshotDto, TransportStateDto, UiActRequestDto, UiActResponseDto, UiTreeResponseDto,
    WsBroadcastEvent, WsConnectionGuard, parse_substate, parse_usb_route, substate_to_str,
};
pub use h264_mjpeg_bridge::BridgeOutputFormat;
pub use http_api::build_router;
pub use physical_optical::{
    FfmpegOpticalSource, MemoryFixtureSource, OpticalCalibrationDto, OpticalCalibrationRequest,
    OpticalSnapshotRequest, OpticalSnapshotResponse, PhysicalCameraInfo, PhysicalCaptureSource,
    PhysicalOpticalManager,
};
pub use ws_hub::{WS_AUTH_TIMEOUT, WS_SERVER_PING_INTERVAL, negotiate_video_mode};

/// Shared Axum application state.
pub struct AppState {
    pub tokens: TokenConfig,
    pub origin_allowlist: OriginAllowlist,
    pub devices: Arc<DeviceManager>,
    pub runtime_info: DaemonRuntimeInfo,
}

/// Configuration for launching a [`DaemonHandle`] instance.
#[derive(Clone)]
pub struct DaemonLaunchConfig {
    pub profile: DaemonProfile,
    pub bind_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub registry_path: Option<PathBuf>,
    pub device_lock_path: Option<PathBuf>,
    pub sidecar_ports: Vec<u16>,
    pub ui_dist_dir: Option<PathBuf>,
    pub lease_config: LeaseGateConfig,
    /// Defaults to `false` in library/test configs so offline tests remain 100% deterministic;
    /// `start_live_dev_daemon` / `--live-dev` enables discovery unless disabled.
    pub auto_discover: bool,
    pub discovery_interval: Duration,
    pub idle_exit_timeout: Option<Duration>,
    pub discovery_backend: Option<Arc<dyn discovery::DiscoveryBackend>>,
    pub hdc_bin: Option<String>,
    pub fastboot_bin: Option<String>,
}

impl std::fmt::Debug for DaemonLaunchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonLaunchConfig")
            .field("profile", &self.profile)
            .field("bind_addr", &self.bind_addr)
            .field("state_dir", &self.state_dir)
            .field("registry_path", &self.registry_path)
            .field("device_lock_path", &self.device_lock_path)
            .field("sidecar_ports", &self.sidecar_ports)
            .field("ui_dist_dir", &self.ui_dist_dir)
            .field("lease_config", &self.lease_config)
            .field("auto_discover", &self.auto_discover)
            .field("discovery_interval", &self.discovery_interval)
            .field("idle_exit_timeout", &self.idle_exit_timeout)
            .field(
                "has_custom_discovery_backend",
                &self.discovery_backend.is_some(),
            )
            .finish()
    }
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
            profile: DaemonProfile::OfflineSimulation,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            state_dir: resolve_state_dir(),
            registry_path: std::env::var_os("UNIODECK_REGISTRY_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            device_lock_path: std::env::var_os(ENV_DEVICE_LOCK_PATH)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            sidecar_ports,
            ui_dist_dir: discover_ui_dist_dir(),
            lease_config: LeaseGateConfig::default(),
            auto_discover: false,
            discovery_interval: Duration::from_secs(2),
            idle_exit_timeout: None,
            discovery_backend: None,
            hdc_bin: None,
            fastboot_bin: None,
        }
    }
}

/// Running `uniodeckd` server handle with graceful shutdown support.
pub struct DaemonHandle {
    pub bind_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub daemon_json_path: PathBuf,
    pub runtime_info: DaemonRuntimeInfo,
    pub state: Arc<AppState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
    discovery_shutdown_tx: Option<watch::Sender<bool>>,
    discovery_handle: Option<tokio::task::JoinHandle<()>>,
    watchdog_handle: Option<tokio::task::JoinHandle<()>>,
    stopped_rx: watch::Receiver<bool>,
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

    /// Awaits natural daemon termination (e.g. when triggered by `--idle-exit-secs` watchdog).
    pub async fn wait_for_stop(&mut self) {
        if *self.stopped_rx.borrow() {
            return;
        }
        while self.stopped_rx.changed().await.is_ok() {
            if *self.stopped_rx.borrow() {
                break;
            }
        }
    }

    /// Signals graceful shutdown and awaits server, discovery, watchdog, and managed agent teardown.
    pub async fn shutdown(mut self) {
        if let Some(dtx) = self.discovery_shutdown_tx.take() {
            let _ = dtx.send(true);
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.state.devices.shutdown_all_agents_and_wait().await;
        if let Some(whandle) = self.watchdog_handle.take() {
            let _ = whandle.await;
        }
        if let Some(dhandle) = self.discovery_handle.take() {
            let _ = dhandle.await;
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let _ = remove_daemon_json_if_owned(
            &self.state_dir,
            self.runtime_info.pid,
            &self.runtime_info.bind_addr,
        );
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
        let _ = remove_daemon_json_if_owned(
            &self.state_dir,
            self.runtime_info.pid,
            &self.runtime_info.bind_addr,
        );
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
    match config.profile {
        DaemonProfile::OfflineSimulation => {
            start_offline_with_lease(
                config,
                Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            )
            .await
        }
        DaemonProfile::LiveDev => start_live_dev_daemon(config).await,
    }
}

/// Starts `uniodeckd` in explicit `live-dev-v2` mode with controlled discovery, live telemetry/agent
/// pipelines, read-only `SESSION-REGISTRY.md` watcher, collaborative `/proc/locks` flock inspection,
/// and optional idle-exit watchdog cleanup.
pub async fn start_live_dev_daemon(
    mut config: DaemonLaunchConfig,
) -> Result<DaemonHandle, DaemonStartError> {
    config.profile = DaemonProfile::LiveDev;
    if !config.bind_addr.ip().is_loopback() {
        return Err(DaemonStartError::NonLoopbackBind(config.bind_addr));
    }
    if is_forbidden_ram_tmp(&config.state_dir) {
        return Err(DaemonStartError::ForbiddenStateDir(config.state_dir));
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

    let external_lease: Arc<dyn uniodeck_adapters::ExternalLeaseProvider> =
        match &config.registry_path {
            Some(path) => match RegistryWatcher::new(path) {
                Ok(w) => Arc::new(w),
                Err(_) => Arc::new(uniodeck_core::FileRegistryLeaseProvider::new(path)),
            },
            None => Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
        };

    let mut mgr = DeviceManager::new_live_dev(
        config.state_dir.clone(),
        tokens.clone(),
        external_lease,
        config.lease_config,
        config.device_lock_path.clone(),
    )?;
    if config.hdc_bin.is_some() || config.fastboot_bin.is_some() {
        let hdc = config
            .hdc_bin
            .as_deref()
            .unwrap_or(mgr.hdc_bin())
            .to_owned();
        let fb = config
            .fastboot_bin
            .as_deref()
            .unwrap_or("fastboot")
            .to_owned();
        mgr.set_tool_bins_for_test(&hdc, &fb);
    }
    let devices = Arc::new(mgr);

    let _ = cleanup_stale_daemon_json(&config.state_dir);
    let daemon_json_path = write_daemon_json_atomic(&config.state_dir, &runtime_info)?;

    let (disc_tx, disc_rx) = watch::channel(false);
    devices.try_enable_live_agent_runtime(Arc::clone(&devices), disc_rx.clone())?;

    let (discovery_shutdown_tx, discovery_handle) = if config.auto_discover {
        let disc_cfg = discovery::DiscoveryConfig::default();
        let backend: Arc<dyn discovery::DiscoveryBackend> =
            config.discovery_backend.clone().unwrap_or_else(|| {
                Arc::new(discovery::SystemDiscoveryBackend {
                    hdc_bin: disc_cfg.hdc_bin,
                    fastboot_bin: disc_cfg.fastboot_bin,
                })
            });
        // Run one immediate poll pass so `/api/v1/devices` reflects connected targets immediately.
        let initial_snap = backend.poll().await;
        discovery::reconcile_discovery_snapshot(&devices, &initial_snap, false).await;
        let handle = discovery::spawn_discovery_loop(
            Arc::clone(&devices),
            backend,
            config.discovery_interval,
            disc_cfg.telemetry_refresh_ticks,
            disc_rx.clone(),
        );
        (Some(disc_tx), Some(handle))
    } else {
        (Some(disc_tx), None)
    };

    devices.touch_activity();
    let state = Arc::new(AppState {
        tokens,
        origin_allowlist,
        devices: Arc::clone(&devices),
        runtime_info: runtime_info.clone(),
    });
    let router = build_router(Arc::clone(&state), config.ui_dist_dir.clone());

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (internal_stop_tx, internal_stop_rx) = oneshot::channel::<()>();
    let (stopped_tx, stopped_rx) = watch::channel(false);
    let stopped_tx_srv = stopped_tx.clone();
    let wait_internal_stop = async move {
        if internal_stop_rx.await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let join_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                tokio::select! {
                    _ = shutdown_rx => {},
                    () = wait_internal_stop => {},
                }
            })
            .await;
        let _ = stopped_tx_srv.send(true);
    });

    let watchdog_handle = config.idle_exit_timeout.filter(|t| !t.is_zero()).map(|timeout| {
        let wd_devices = Arc::clone(&devices);
        let wd_state_dir = config.state_dir.clone();
        let wd_pid = runtime_info.pid;
        let wd_bind = runtime_info.bind_addr.clone();
        let wd_disc_tx = discovery_shutdown_tx.clone();
        let mut wd_stop_rx = stopped_rx.clone();
        let wd_stopped_tx = stopped_tx;
        let tick_dur = timeout
            .div_f64(4.0)
            .clamp(Duration::from_millis(20), Duration::from_secs(1));
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX).max(1);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_dur);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = wd_stop_rx.changed() => {
                        if *wd_stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let active_ws = wd_devices.active_ws_connections();
                        let now_ms = now_epoch_ms();
                        let last_ms = wd_devices.last_activity_ms();
                        if active_ws == 0 && now_ms.saturating_sub(last_ms) >= timeout_ms {
                            if let Some(dtx) = wd_disc_tx.as_ref() {
                                let _ = dtx.send(true);
                            }
                            let _ = internal_stop_tx.send(());
                            wd_devices.shutdown_all_agents_and_wait().await;
                            let _ = remove_daemon_json_if_owned(&wd_state_dir, wd_pid, &wd_bind);
                            let _ = wd_stopped_tx.send(true);
                            break;
                        }
                    }
                }
            }
        })
    });

    Ok(DaemonHandle {
        bind_addr: actual_addr,
        state_dir: config.state_dir,
        daemon_json_path,
        runtime_info,
        state,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
        discovery_shutdown_tx,
        discovery_handle,
        watchdog_handle,
        stopped_rx,
    })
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

    if config.profile == DaemonProfile::LiveDev {
        return Err(DeviceManagerError::InvalidArgument(
            "start_offline_with_lease requires OfflineSimulation profile".into(),
        )
        .into());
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
    let (stopped_tx, stopped_rx) = watch::channel(false);
    let join_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
        let _ = stopped_tx.send(true);
    });

    Ok(DaemonHandle {
        bind_addr: actual_addr,
        state_dir: config.state_dir,
        daemon_json_path,
        runtime_info,
        state,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
        discovery_shutdown_tx,
        discovery_handle,
        watchdog_handle: None,
        stopped_rx,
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
