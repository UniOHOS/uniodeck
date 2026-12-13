//! Controlled background physical device discovery and hotplug synchronization loop.
//!
//! Periodically probes `hdc list targets`, `fastboot devices`, and read-only Stage-1 USB serial
//! device presence (`/dev/ttyACM*` + `/sys/class/tty`), automatically registering physical
//! devices into [`DeviceManager`] and keeping substate/telemetry synchronized across hotplug
//! events without losing SQLite WAL history.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, info, warn};
use uniodeck_adapters::DeviceIdentity;
use uniodeck_proto::DeviceSubstate;

use crate::device_manager::DeviceManager;
use crate::live_collector::{
    FastbootTarget, Stage1SerialNode, probe_fastboot_targets, probe_hdc_targets,
    probe_stage1_serial_nodes_readonly,
};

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

/// Pluggable backend for physical device discovery (real OS binaries vs deterministic unit tests).
pub trait DiscoveryBackend: Send + Sync {
    fn poll(&self) -> Pin<Box<dyn Future<Output = DiscoveryPollSnapshot> + Send + '_>>;
}

/// Production host discovery backend querying `hdc`, `fastboot`, and read-only `/sys/class/tty`.
#[derive(Debug, Clone)]
pub struct SystemDiscoveryBackend {
    pub hdc_bin: String,
    pub fastboot_bin: String,
}

impl DiscoveryBackend for SystemDiscoveryBackend {
    fn poll(&self) -> Pin<Box<dyn Future<Output = DiscoveryPollSnapshot> + Send + '_>> {
        Box::pin(async move {
            let (hdc_serials, fastboot_targets) = tokio::join!(
                probe_hdc_targets(&self.hdc_bin),
                probe_fastboot_targets(&self.fastboot_bin),
            );
            let stage1_serial_nodes =
                tokio::task::spawn_blocking(probe_stage1_serial_nodes_readonly)
                    .await
                    .unwrap_or_default();
            DiscoveryPollSnapshot {
                hdc_serials,
                fastboot_targets,
                stage1_serial_nodes,
            }
        })
    }
}

/// Reconciles one [`DiscoveryPollSnapshot`] against [`DeviceManager`], handling new device
/// registration, adapter matching, Fastboot transitions, hotplug disconnects/reconnects, and
/// periodic real telemetry refresh.
pub async fn reconcile_discovery_snapshot(
    devices: &DeviceManager,
    snap: &DiscoveryPollSnapshot,
    refresh_telemetry: bool,
) {
    let mut online_physical: HashSet<String> = HashSet::new();

    // 1. Reconcile online `hdc` devices.
    for serial in &snap.hdc_serials {
        online_physical.insert(serial.clone());
        match devices.get_device(serial) {
            Ok(existing) => {
                if existing.is_simulated() {
                    continue;
                }
                let prev = existing.lifecycle.state();
                if prev != DeviceSubstate::SubstateHmosOnline {
                    let _ = existing
                        .lifecycle
                        .transition(DeviceSubstate::SubstateHmosOnline, "hdc target online");
                }
                let agent_online = existing.is_agent_connected();
                {
                    let mut tr = existing.transport_state.write();
                    tr.usb_connected = true;
                    if !agent_online {
                        tr.active_link = "usb".to_owned();
                    }
                }
                if (!agent_online && refresh_telemetry)
                    || prev != DeviceSubstate::SubstateHmosOnline
                {
                    let _ = devices.refresh_live_telemetry(serial, true).await;
                }
            }
            Err(_) => {
                // Newly discovered physical device: register with basic identity first, then
                // probe real `param get` identity so adapter selection matches accurately.
                let mut identity = DeviceIdentity {
                    device_id: serial.clone(),
                    serial: serial.clone(),
                    alias: None,
                    product: None,
                    ..DeviceIdentity::default()
                };
                // Attach USB VID/PID hint if a single Stage-1/gadget ACM node is present.
                if snap.stage1_serial_nodes.len() == 1 {
                    identity.usb_vid = snap.stage1_serial_nodes[0].usb_vid;
                    identity.usb_pid = snap.stage1_serial_nodes[0].usb_pid;
                }
                match devices.register_physical_discovered_device(identity).await {
                    Ok(dev) => {
                        info!(
                            device_id = %dev.identity.device_id,
                            adapter = %dev.adapter.name(),
                            "auto-discovered physical HDC device"
                        );
                    }
                    Err(err) => {
                        warn!(
                            serial = %serial,
                            error = %err,
                            "failed to register auto-discovered HDC device"
                        );
                    }
                }
            }
        }
    }

    // 2. Reconcile online `fastboot` devices.
    for fb in &snap.fastboot_targets {
        online_physical.insert(fb.serial.clone());
        let target_state = if fb.is_fastbootd {
            DeviceSubstate::SubstateFastbootd
        } else {
            DeviceSubstate::SubstateFastbootBootloader
        };
        match devices.get_device(&fb.serial) {
            Ok(existing) => {
                if existing.is_simulated() {
                    continue;
                }
                if existing.lifecycle.state() != target_state {
                    let _ = existing
                        .lifecycle
                        .transition(target_state, "fastboot target detected");
                }
                {
                    let mut tr = existing.transport_state.write();
                    tr.usb_connected = true;
                    tr.active_link = "fastboot".to_owned();
                }
            }
            Err(_) => {
                let identity = DeviceIdentity {
                    device_id: fb.serial.clone(),
                    serial: fb.serial.clone(),
                    alias: Some(format!("Fastboot ({})", fb.serial)),
                    ..DeviceIdentity::default()
                };
                if let Ok(dev) = devices.register_device(identity).await {
                    let _ = dev
                        .lifecycle
                        .transition(target_state, "auto-discovered fastboot device");
                    let mut tr = dev.transport_state.write();
                    tr.usb_connected = true;
                    tr.active_link = "fastboot".to_owned();
                    info!(
                        device_id = %dev.identity.device_id,
                        substate = ?target_state,
                        "auto-discovered Fastboot device"
                    );
                }
            }
        }
    }

    // 3. Detect hotplug detach for previously registered physical devices (preserve SQLite WAL).
    for id in devices.registered_device_ids() {
        if online_physical.contains(&id) {
            continue;
        }
        let Ok(dev) = devices.get_device(&id) else {
            continue;
        };
        if dev.is_simulated() {
            continue;
        }
        let cur = dev.lifecycle.state();
        // If Wi-Fi Noise_IK failover is actively serving this device, NEVER clobber it offline!
        if dev.is_agent_connected() && cur == DeviceSubstate::SubstateHmosUsbAbsentWifiOnly {
            let mut tr = dev.transport_state.write();
            tr.usb_connected = false;
            tr.wifi_connected = true;
            tr.active_link = "wifi_noise_ik".to_owned();
            continue;
        }
        if cur != DeviceSubstate::SubstateOffline {
            let _ = dev
                .lifecycle
                .transition(DeviceSubstate::SubstateOffline, "usb device detached");
            dev.reset_all_video_bridges();
            let mut tr = dev.transport_state.write();
            tr.usb_connected = false;
            if !tr.wifi_connected {
                tr.active_link = "none".to_owned();
            }
            debug!(device_id = %id, "physical device detached (history preserved)");
        }
    }
}

/// Spawns the background physical device discovery loop cleanly tied to `shutdown_rx`.
pub fn spawn_discovery_loop(
    devices: Arc<DeviceManager>,
    backend: Arc<dyn DiscoveryBackend>,
    interval: Duration,
    telemetry_refresh_ticks: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let refresh_every = telemetry_refresh_ticks.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(200)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately after spawn; initial scan may already have run synchronously.
        ticker.tick().await;
        let mut tick_count: u32 = 0;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    tick_count = tick_count.wrapping_add(1);
                    let snap = backend.poll().await;
                    let do_refresh = tick_count.is_multiple_of(refresh_every);
                    reconcile_discovery_snapshot(&devices, &snap, do_refresh).await;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uniodeck_core::{LeaseGateConfig, TokenConfig};

    fn test_state_dir(tag: &str) -> tempfile::TempDir {
        let base = std::env::var_os("UNIODECK_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(".build_tmp")
                    .join("test-discovery")
            });
        std::fs::create_dir_all(&base).expect("create test base");
        tempfile::Builder::new()
            .prefix(&format!("{tag}_"))
            .tempdir_in(&base)
            .expect("create tempdir")
    }

    #[tokio::test]
    async fn discovery_reconcile_handles_fastboot_detach_and_preserves_wal() {
        let dir = test_state_dir("disc_fb");
        let tokens = TokenConfig::new("a".repeat(64), "b".repeat(64));
        let mgr = DeviceManager::new_live_dev(
            dir.path().to_path_buf(),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .expect("live_dev device manager");

        // 1. Fastboot device appears
        let snap1 = DiscoveryPollSnapshot {
            hdc_serials: vec![],
            fastboot_targets: vec![FastbootTarget {
                serial: "MOCKFB001".to_owned(),
                is_fastbootd: false,
            }],
            stage1_serial_nodes: vec![],
        };
        reconcile_discovery_snapshot(&mgr, &snap1, false).await;
        let st1 = mgr.device_status("MOCKFB001").expect("registered fastboot");
        assert_eq!(st1.substate, "FASTBOOT_BOOTLOADER");
        assert!(st1.transport.usb_connected);

        // 2. Device detaches -> OFFLINE, record preserved in manager & SQLite WAL
        let snap2 = DiscoveryPollSnapshot::default();
        reconcile_discovery_snapshot(&mgr, &snap2, false).await;
        let st2 = mgr
            .device_status("MOCKFB001")
            .expect("still known after detach");
        assert_eq!(st2.substate, "OFFLINE");
        assert!(!st2.transport.usb_connected);

        // 3. Device reattaches in fastbootd
        let snap3 = DiscoveryPollSnapshot {
            hdc_serials: vec![],
            fastboot_targets: vec![FastbootTarget {
                serial: "MOCKFB001".to_owned(),
                is_fastbootd: true,
            }],
            stage1_serial_nodes: vec![],
        };
        reconcile_discovery_snapshot(&mgr, &snap3, false).await;
        let st3 = mgr
            .device_status("MOCKFB001")
            .expect("reconnected fastbootd");
        assert_eq!(st3.substate, "FASTBOOTD");
        assert!(st3.transport.usb_connected);
    }

    struct MockDiscoveryBackend {
        snap: std::sync::Mutex<DiscoveryPollSnapshot>,
    }

    impl DiscoveryBackend for MockDiscoveryBackend {
        fn poll(&self) -> Pin<Box<dyn Future<Output = DiscoveryPollSnapshot> + Send + '_>> {
            let s = self.snap.lock().expect("mock lock").clone();
            Box::pin(async move { s })
        }
    }

    #[tokio::test]
    async fn live_dev_discovery_loop_tracks_mock_hdc_target_without_physical_binary() {
        let dir = test_state_dir("disc_loop");
        let tokens = TokenConfig::new("a".repeat(64), "b".repeat(64));
        let mut mgr = DeviceManager::new_live_dev(
            dir.path().to_path_buf(),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .expect("live_dev manager");
        mgr.set_tool_bins_for_test(
            "/nonexistent-hdc-binary-for-unit-test",
            "/nonexistent-fastboot-binary-for-unit-test",
        );
        let mgr = Arc::new(mgr);

        let backend = Arc::new(MockDiscoveryBackend {
            snap: std::sync::Mutex::new(DiscoveryPollSnapshot {
                hdc_serials: vec!["MOCK-LIVE-HDC-01".to_owned()],
                fastboot_targets: vec![],
                stage1_serial_nodes: vec![],
            }),
        });
        let (tx, rx) = watch::channel(false);
        let handle =
            spawn_discovery_loop(Arc::clone(&mgr), backend, Duration::from_millis(50), 1, rx);

        let mut seen = false;
        for _ in 0..40 {
            if let Ok(st) = mgr.device_status("MOCK-LIVE-HDC-01") {
                assert!(!st.simulated);
                assert_eq!(st.substate, "HMOS_ONLINE");
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = tx.send(true);
        let _ = handle.await;
        assert!(
            seen,
            "expected mock discovery loop to register live physical device"
        );
    }
}
