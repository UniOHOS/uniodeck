//! Managed `uniodeck-agent` lifecycle over USB abstract UDS (`hdc fport`) with automatic
//! `PairUsbTofu` key exchange, `500 ms` `HeartbeatPing` / `2000 ms` dead-link detection, and
//! seamless `Noise_IK` encrypted Wi-Fi failover (`HMOS_USB_ABSENT_WIFI_ONLY`).

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use uniodeck_proto::{
    CapabilityManifest, ChannelId, ClipboardSync, ControlEnvelope, DeviceSubstate, FrameFlags,
    HandshakePayload, HeartbeatPing, Hello, InputEvent, LogEntry, MuxFrame, NOISE_KEY_LEN,
    NOISE_MSG2_LEN, NOISE_TRANSPORT_MAX_LEN, NoiseInitiator, NoiseTransport, PairUsbTofu,
    StreamControl, TelemetrySnapshot, UiTreeChunk, Utf8TextCommit, control_envelope,
};
use uniodeck_transport::hdc_tunnel::{
    ForwardBinding, HdcForwardController, HdcForwardSpec, SystemHdcForwardController,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::device_manager::{
    CapabilityManifestDto, DeviceManager, ManagedDevice, PrivacyStateDto, ensure_dir_0700,
    now_epoch_ms, write_file_0600,
};
use crate::live_collector::{parse_image_dimensions, run_host_cmd_timeout};
use crate::live_streamer::ingest_live_video_frame;

/// Remote device-side staging directory for managed `uniodeck-agent` (cleaned on shutdown).
pub const REMOTE_AGENT_DIR: &str = "/data/local/tmp/uniodeck_live";
/// Remote binary path inside [`REMOTE_AGENT_DIR`].
pub const REMOTE_AGENT_BIN: &str = "/data/local/tmp/uniodeck_live/uniodeck-agent";
/// Remote optional UI-test hardware-encoder extension DSO path inside [`REMOTE_AGENT_DIR`].
pub const REMOTE_UITEST_EXT_SO: &str = "/data/local/tmp/uniodeck_live/libuniodeck_uitest_ext.so";
/// Abstract Unix domain socket name exposed by `uniodeck-agent` for `hdcd localabstract:`.
pub const REMOTE_AGENT_ABSTRACT_SOCK: &str = "uniodeck_agent";

const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);
const DEAD_LINK_TIMEOUT: Duration = Duration::from_millis(2_000);
const PROTOCOL_VERSION: u32 = 1;
const MAX_RX_STREAM_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPeerTofu {
    device_pubkey_hex: String,
    wlan_ip: String,
    wlan_port: u16,
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTofuStore {
    host_privkey_hex: String,
    host_pubkey_hex: String,
    peers: BTreeMap<String, PersistedPeerTofu>,
}

/// Persistent host X25519 identity and paired device TOFU registry (`0600` under `$UNIODECK_STATE_DIR`).
#[derive(Debug)]
pub struct HostTofuStore {
    path: PathBuf,
    host_priv: [u8; NOISE_KEY_LEN],
    host_pub: [u8; NOISE_KEY_LEN],
    peers: Mutex<BTreeMap<String, PersistedPeerTofu>>,
}

impl HostTofuStore {
    /// Loads or initializes `$UNIODECK_STATE_DIR/tofu_host.json` with strict `0600` permissions.
    pub fn load_or_create(state_dir: &Path) -> Result<Self, String> {
        ensure_dir_0700(state_dir).map_err(|e| format!("state_dir 0700 failed: {e}"))?;
        let path = state_dir.join("tofu_host.json");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing non-regular tofu_host.json".to_owned());
            }
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(parsed) = serde_json::from_str::<PersistedTofuStore>(&raw)
                && let (Ok(priv_vec), Ok(pub_vec)) = (
                    hex::decode(&parsed.host_privkey_hex),
                    hex::decode(&parsed.host_pubkey_hex),
                )
                && let (Ok(host_priv), Ok(host_pub)) = (
                    <[u8; NOISE_KEY_LEN]>::try_from(priv_vec),
                    <[u8; NOISE_KEY_LEN]>::try_from(pub_vec),
                )
            {
                return Ok(Self {
                    path,
                    host_priv,
                    host_pub,
                    peers: Mutex::new(parsed.peers),
                });
            }
        }

        let mut priv_bytes = [0u8; NOISE_KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
        let secret = StaticSecret::from(priv_bytes);
        let pub_bytes = PublicKey::from(&secret).to_bytes();
        let store = Self {
            path,
            host_priv: priv_bytes,
            host_pub: pub_bytes,
            peers: Mutex::new(BTreeMap::new()),
        };
        store.save()?;
        Ok(store)
    }

    #[must_use]
    pub const fn host_priv(&self) -> &[u8; NOISE_KEY_LEN] {
        &self.host_priv
    }

    #[must_use]
    pub const fn host_pub(&self) -> &[u8; NOISE_KEY_LEN] {
        &self.host_pub
    }

    pub fn upsert_peer(
        &self,
        serial: &str,
        device_pubkey: [u8; NOISE_KEY_LEN],
        wlan_ip: String,
        wlan_port: u16,
    ) {
        {
            let mut map = self.peers.lock();
            map.insert(
                serial.to_owned(),
                PersistedPeerTofu {
                    device_pubkey_hex: hex::encode(device_pubkey),
                    wlan_ip,
                    wlan_port,
                    updated_at_ms: now_epoch_ms(),
                },
            );
        }
        let _ = self.save();
    }

    pub fn update_endpoint(&self, serial: &str, wlan_ip: String, wlan_port: u16) {
        {
            let mut map = self.peers.lock();
            if let Some(peer) = map.get_mut(serial) {
                if !wlan_ip.is_empty() {
                    peer.wlan_ip = wlan_ip;
                }
                if wlan_port > 0 {
                    peer.wlan_port = wlan_port;
                }
                peer.updated_at_ms = now_epoch_ms();
            }
        }
        let _ = self.save();
    }

    #[must_use]
    pub fn get_peer(&self, serial: &str) -> Option<([u8; NOISE_KEY_LEN], String, u16)> {
        let map = self.peers.lock();
        let peer = map.get(serial)?;
        let key_vec = hex::decode(&peer.device_pubkey_hex).ok()?;
        let key = <[u8; NOISE_KEY_LEN]>::try_from(key_vec).ok()?;
        if peer.wlan_ip.trim().is_empty() || peer.wlan_port == 0 {
            return None;
        }
        Some((key, peer.wlan_ip.clone(), peer.wlan_port))
    }

    fn save(&self) -> Result<(), String> {
        let persisted = PersistedTofuStore {
            host_privkey_hex: hex::encode(self.host_priv),
            host_pubkey_hex: hex::encode(self.host_pub),
            peers: self.peers.lock().clone(),
        };
        let bytes = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| format!("serialize tofu store: {e}"))?;
        let tmp_name = format!(
            ".tofu_host.tmp.{}.{}",
            std::process::id(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let tmp_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        write_file_0600(&tmp_path, &bytes).map_err(|e| format!("write tofu tmp: {e}"))?;
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename tofu store: {e}"));
        }
        Ok(())
    }
}

/// Outbound command queued for the active device-agent transport task.
pub enum AgentOutboundCmd {
    MuxFrame(MuxFrame),
    TriggerIdrWarmup(u8),
    ControlRpc {
        request_id: u32,
        envelope: ControlEnvelope,
        reply_tx: oneshot::Sender<Result<ControlEnvelope, String>>,
    },
    UiTreeRpc {
        request_id: u32,
        envelope: ControlEnvelope,
        reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentLinkKind {
    Disconnected,
    UsbUds,
    WifiNoiseIk,
}

impl AgentLinkKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::UsbUds => "usb_uds",
            Self::WifiNoiseIk => "wifi_noise_ik",
        }
    }
}

/// Shared runtime handle attached to a [`ManagedDevice`] for sending inputs, stream controls,
/// and RPCs over USB UDS or encrypted Wi-Fi `Noise_IK`.
pub struct AgentSessionHandle {
    tx: mpsc::Sender<AgentOutboundCmd>,
    link_kind: Mutex<AgentLinkKind>,
    connected: AtomicBool,
    bridge_2b_ready: AtomicBool,
    dev_tap_ready: AtomicBool,
    h264_stream_active: AtomicBool,
    next_req_id: AtomicU32,
    last_pts_us: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn build_stream_control_envelope(
    req_id: u32,
    primary: bool,
    secondary: bool,
    audio: bool,
    target_fps: u32,
    allow_human_lockscreen_preview: bool,
) -> ControlEnvelope {
    let clamped_pri = target_fps.clamp(1, 120);
    let max_br_pri = if clamped_pri >= 90 { 16_000 } else { 8_000 };
    ControlEnvelope::stream_control(
        req_id,
        StreamControl {
            enable_video_primary: Some(primary),
            enable_video_secondary: Some(secondary),
            enable_audio: Some(audio),
            target_fps_primary: Some(clamped_pri),
            max_bitrate_kbps_primary: Some(max_br_pri),
            target_fps_secondary: Some(clamped_pri.clamp(1, 60)),
            max_bitrate_kbps_secondary: Some(4_000),
            preferred_video_codec: None,
            preferred_audio_codec: None,
            allow_human_lockscreen_preview: Some(allow_human_lockscreen_preview),
        },
    )
}

impl AgentSessionHandle {
    #[cfg(test)]
    pub(crate) fn new_for_test() -> (Arc<Self>, mpsc::Receiver<AgentOutboundCmd>) {
        let (tx, rx) = mpsc::channel(64);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let handle = Arc::new(Self {
            tx,
            link_kind: Mutex::new(AgentLinkKind::UsbUds),
            connected: AtomicBool::new(true),
            bridge_2b_ready: AtomicBool::new(false),
            dev_tap_ready: AtomicBool::new(false),
            h264_stream_active: AtomicBool::new(false),
            next_req_id: AtomicU32::new(100),
            last_pts_us: AtomicU64::new(0),
            shutdown_tx,
            task_handle: Mutex::new(None),
        });
        (handle, rx)
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn link_kind(&self) -> AgentLinkKind {
        *self.link_kind.lock()
    }

    #[must_use]
    pub fn bridge_2b_ready(&self) -> bool {
        self.bridge_2b_ready.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn dev_tap_ready(&self) -> bool {
        self.dev_tap_ready.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn h264_stream_active(&self) -> bool {
        self.h264_stream_active.load(Ordering::Acquire)
    }

    fn alloc_req_id(&self) -> u32 {
        self.next_req_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends a 24-byte `CH_INPUT` event immediately over USB UDS or Wi-Fi `Noise_IK`.
    pub fn send_input(&self, event: &InputEvent) -> bool {
        if !self.is_connected() {
            return false;
        }
        let Ok(payload_arr) = event.encode() else {
            return false;
        };
        let payload = payload_arr.to_vec();
        let pts_us = now_epoch_ms().saturating_mul(1000);
        let Ok(frame) = MuxFrame::new(ChannelId::Input, FrameFlags::NONE, pts_us, payload) else {
            return false;
        };
        self.tx.try_send(AgentOutboundCmd::MuxFrame(frame)).is_ok()
    }

    /// Updates device-side on-demand video/audio stream toggles (`0` viewers => all `false`).
    pub fn set_stream_control(
        &self,
        primary: bool,
        secondary: bool,
        audio: bool,
        target_fps: u32,
        allow_human_lockscreen_preview: bool,
    ) -> bool {
        if !self.is_connected() {
            return false;
        }
        let req_id = self.alloc_req_id();
        let env = build_stream_control_envelope(
            req_id,
            primary,
            secondary,
            audio,
            target_fps,
            allow_human_lockscreen_preview,
        );
        let Ok(frame) = env.to_mux_frame(now_epoch_ms().saturating_mul(1000)) else {
            return false;
        };
        self.tx.try_send(AgentOutboundCmd::MuxFrame(frame)).is_ok()
    }

    /// Requests an immediate keyframe / forced refresh on `display_id`.
    pub fn request_idr(&self, display_id: u8) -> bool {
        if !self.is_connected() {
            return false;
        }
        let req_id = self.alloc_req_id();
        let env = ControlEnvelope::request_idr(req_id, u32::from(display_id));
        let Ok(frame) = env.to_mux_frame(now_epoch_ms().saturating_mul(1000)) else {
            return false;
        };
        self.tx.try_send(AgentOutboundCmd::MuxFrame(frame)).is_ok()
    }

    /// Requests an immediate IDR keyframe and throttled startup retries until primary frames flow.
    pub fn trigger_idr_warmup(&self, display_id: u8) -> bool {
        if !self.is_connected() {
            return false;
        }
        self.tx
            .try_send(AgentOutboundCmd::TriggerIdrWarmup(display_id))
            .is_ok()
    }

    /// Commits UTF-8 text via Tier 2B HelperBridge when connected.
    pub async fn commit_utf8_text(
        &self,
        text: &str,
        preserve_clipboard: bool,
    ) -> Result<(bool, String), String> {
        if !self.is_connected() {
            return Err("agent session disconnected".to_owned());
        }
        let req_id = self.alloc_req_id();
        let env = ControlEnvelope::utf8_text_commit(
            req_id,
            Utf8TextCommit {
                text: text.to_owned(),
                preserve_clipboard,
                ok: false,
                error: String::new(),
            },
        );
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(AgentOutboundCmd::ControlRpc {
                request_id: req_id,
                envelope: env,
                reply_tx,
            })
            .await
            .map_err(|_| "agent channel closed".to_owned())?;
        let resp = tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .map_err(|_| "utf8_text_commit RPC timed out".to_owned())?
            .map_err(|_| "utf8_text_commit RPC cancelled".to_owned())??;
        match resp.payload {
            Some(control_envelope::Payload::Utf8TextCommit(r)) => Ok((r.ok, r.error)),
            Some(control_envelope::Payload::ErrorReport(e)) => Err(e.message),
            _ => Err("unexpected control response for utf8_text_commit".to_owned()),
        }
    }

    /// Reads or writes device clipboard via Tier 2B HelperBridge when connected.
    pub async fn clipboard_sync(
        &self,
        is_set: bool,
        text: Option<&str>,
    ) -> Result<(bool, String), String> {
        if !self.is_connected() {
            return Err("agent session disconnected".to_owned());
        }
        let req_id = self.alloc_req_id();
        let env = ControlEnvelope::clipboard_sync(
            req_id,
            ClipboardSync {
                is_set,
                text: text.unwrap_or("").to_owned(),
                ok: false,
            },
        );
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(AgentOutboundCmd::ControlRpc {
                request_id: req_id,
                envelope: env,
                reply_tx,
            })
            .await
            .map_err(|_| "agent channel closed".to_owned())?;
        let resp = tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .map_err(|_| "clipboard_sync RPC timed out".to_owned())?
            .map_err(|_| "clipboard_sync RPC cancelled".to_owned())??;
        match resp.payload {
            Some(control_envelope::Payload::ClipboardSync(r)) => Ok((r.ok, r.text)),
            Some(control_envelope::Payload::ErrorReport(e)) => Err(e.message),
            _ => Err("unexpected control response for clipboard_sync".to_owned()),
        }
    }

    /// Requests a live ArkUI layout JSON dump directly over USB UDS or Wi-Fi `Noise_IK`.
    pub async fn request_ui_tree(&self) -> Result<Vec<u8>, String> {
        if !self.is_connected() {
            return Err("agent session disconnected".to_owned());
        }
        let req_id = self.alloc_req_id();
        let env = ControlEnvelope::ui_tree_chunk(
            req_id,
            UiTreeChunk {
                chunk_index: 0,
                total_chunks: 1,
                json_chunk: Vec::new(),
                is_request: true,
            },
        );
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(AgentOutboundCmd::UiTreeRpc {
                request_id: req_id,
                envelope: env,
                reply_tx,
            })
            .await
            .map_err(|_| "agent channel closed".to_owned())?;
        tokio::time::timeout(Duration::from_secs(10), reply_rx)
            .await
            .map_err(|_| "ui_tree RPC timed out".to_owned())?
            .map_err(|_| "ui_tree RPC cancelled".to_owned())?
    }

    /// Requests graceful agent shutdown & stops the session supervision loop.
    pub fn shutdown(&self) {
        let _ = self.tx.try_send(AgentOutboundCmd::Shutdown);
        let _ = self.shutdown_tx.send(true);
    }

    /// Requests graceful agent shutdown and awaits clean remote/fport teardown up to `timeout`.
    pub async fn shutdown_and_wait(&self, timeout: Duration) {
        self.shutdown();
        let jh = self.task_handle.lock().take();
        if let Some(handle) = jh {
            let _ = tokio::time::timeout(timeout, handle).await;
        }
    }
}

/// Discovers the prebuilt ARM64 `uniodeck-agent` executable on the host.
#[must_use]
pub(crate) fn discover_agent_arm64_binary() -> Option<PathBuf> {
    if let Ok(env_bin) = std::env::var("UNIODECK_AGENT_BIN") {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for name in ["uniodeck-agent-arm64", "uniodeck-agent"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        // Development tree: target/{debug,release}/uniodeckd -> ../../device-agent/out/uniodeck-agent
        if let Some(repo_root) = dir.parent().and_then(Path::parent) {
            let cand = repo_root.join("device-agent/out/uniodeck-agent");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let cwd_cand = PathBuf::from("device-agent/out/uniodeck-agent");
    if cwd_cand.is_file() {
        return Some(cwd_cand);
    }
    None
}

/// Discovers the optional prebuilt ARM64 `libuniodeck_uitest_ext.so` hardware-encoder extension
/// beside the resolved `uniodeck-agent` binary, under `device-agent/out/`, or in plugin `bin/`.
#[must_use]
pub(crate) fn discover_uitest_ext_so(agent_bin: Option<&Path>) -> Option<PathBuf> {
    const EXT_SO_NAME: &str = "libuniodeck_uitest_ext.so";

    if let Ok(env_so) = std::env::var("UNIODECK_UITEST_EXT_SO") {
        let p = PathBuf::from(env_so.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(bin) = agent_bin
        && let Some(dir) = bin.parent()
    {
        let sibling = dir.join(EXT_SO_NAME);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for cand in [dir.join(EXT_SO_NAME), dir.join("bin").join(EXT_SO_NAME)] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Some(parent) = dir.parent() {
            let cand = parent.join("bin").join(EXT_SO_NAME);
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Some(repo_root) = dir.parent().and_then(Path::parent) {
            for rel in [
                "device-agent/out/libuniodeck_uitest_ext.so",
                "bin/libuniodeck_uitest_ext.so",
            ] {
                let cand = repo_root.join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    for rel in [
        "device-agent/out/libuniodeck_uitest_ext.so",
        "bin/libuniodeck_uitest_ext.so",
    ] {
        let cand = PathBuf::from(rel);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Spawns the per-device managed `uniodeck-agent` session supervisor (USB UDS + Wi-Fi `Noise_IK`).
pub(crate) fn spawn_agent_session(
    manager: Arc<DeviceManager>,
    dev: Arc<ManagedDevice>,
    tofu: Arc<HostTofuStore>,
    mut global_shutdown_rx: watch::Receiver<bool>,
) -> Arc<AgentSessionHandle> {
    let (tx, mut rx) = mpsc::channel::<AgentOutboundCmd>(256);
    let (shutdown_tx, mut local_shutdown_rx) = watch::channel(false);

    let handle = Arc::new(AgentSessionHandle {
        tx,
        link_kind: Mutex::new(AgentLinkKind::Disconnected),
        connected: AtomicBool::new(false),
        bridge_2b_ready: AtomicBool::new(false),
        dev_tap_ready: AtomicBool::new(false),
        h264_stream_active: AtomicBool::new(false),
        next_req_id: AtomicU32::new(100),
        last_pts_us: AtomicU64::new(0),
        shutdown_tx,
        task_handle: Mutex::new(None),
    });

    let handle_task = Arc::clone(&handle);
    let join_handle = tokio::spawn(async move {
        let Some(agent_bin) = discover_agent_arm64_binary() else {
            tracing::info!(
                device_id = %dev.identity.device_id,
                "prebuilt ARM64 uniodeck-agent not found; device will use portable Tier 2A fallback"
            );
            return;
        };

        let hdc_bin = manager.hdc_bin().to_owned();
        let fport_ctrl = SystemHdcForwardController::new(hdc_bin.clone());
        let serial = dev.identity.serial.clone();
        let session_id = format!("sess_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let mut conn_epoch: u64 = 1;
        let mut active_binding: Option<ForwardBinding> = None;

        loop {
            if *global_shutdown_rx.borrow() || *local_shutdown_rx.borrow() {
                break;
            }

            // 1. Try USB UDS via `hdc fport` whenever device is in `HMOS_ONLINE`.
            let substate = dev.lifecycle.state();
            if substate == DeviceSubstate::SubstateHmosOnline {
                if let Err(err) = ensure_remote_agent_running(&hdc_bin, &dev, &agent_bin).await {
                    tracing::debug!(
                        device_id = %dev.identity.device_id,
                        error = %err,
                        "failed to start remote uniodeck-agent; retrying"
                    );
                } else if let Ok(port) = allocate_ephemeral_loopback_port() {
                    let spec = HdcForwardSpec {
                        serial: serial.clone(),
                        local_port: port,
                        remote_endpoint: format!("localabstract:{REMOTE_AGENT_ABSTRACT_SOCK}"),
                    };
                    if let Ok(binding) = fport_ctrl.create_forward(&spec).await {
                        active_binding = Some(binding.clone());
                        if let Ok(stream) =
                            connect_tcp_low_latency(&format!("127.0.0.1:{port}")).await
                        {
                            let mut conn = ActiveLink::Plain(stream);
                            let ok = run_connected_session(
                                &manager,
                                &dev,
                                &handle_task,
                                &tofu,
                                &mut conn,
                                AgentLinkKind::UsbUds,
                                &session_id,
                                conn_epoch,
                                conn_epoch > 1,
                                &mut rx,
                                &mut global_shutdown_rx,
                                &mut local_shutdown_rx,
                            )
                            .await;
                            conn_epoch = conn_epoch.saturating_add(1);
                            if !ok {
                                // Clean up dead fport immediately.
                                if let Some(b) = active_binding.take() {
                                    let _ = fport_ctrl.destroy_forward(&b).await;
                                }
                            }
                        }
                        if let Some(b) = active_binding.take() {
                            let _ = fport_ctrl.destroy_forward(&b).await;
                        }
                    }
                }
            }

            if *global_shutdown_rx.borrow() || *local_shutdown_rx.borrow() {
                break;
            }

            // 2. USB dead or disconnected -> attempt encrypted Wi-Fi `Noise_IK` seamless failover!
            if let Some((dev_pubkey, wlan_ip, wlan_port)) = tofu.get_peer(&serial) {
                match dial_wifi_noise_ik(
                    tofu.host_priv(),
                    &dev_pubkey,
                    &wlan_ip,
                    wlan_port,
                    conn_epoch,
                    &session_id,
                )
                .await
                {
                    Ok(mut wifi_conn) => {
                        let _ = dev.lifecycle.transition(
                            DeviceSubstate::SubstateHmosUsbAbsentWifiOnly,
                            "USB dead-link failover to Noise_IK Wi-Fi",
                        );
                        let _ = run_connected_session(
                            &manager,
                            &dev,
                            &handle_task,
                            &tofu,
                            &mut wifi_conn,
                            AgentLinkKind::WifiNoiseIk,
                            &session_id,
                            conn_epoch,
                            true,
                            &mut rx,
                            &mut global_shutdown_rx,
                            &mut local_shutdown_rx,
                        )
                        .await;
                        conn_epoch = conn_epoch.saturating_add(1);
                    }
                    Err(err) => {
                        tracing::debug!(
                            device_id = %dev.identity.device_id,
                            error = %err,
                            "Wi-Fi Noise_IK reconnect attempt did not succeed"
                        );
                    }
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = global_shutdown_rx.changed() => break,
                _ = local_shutdown_rx.changed() => break,
            }
        }

        // Teardown: remove fport and clean remote agent process/dir when daemon stops.
        handle_task.connected.store(false, Ordering::Release);
        *handle_task.link_kind.lock() = AgentLinkKind::Disconnected;
        if let Some(b) = active_binding.take() {
            let _ = fport_ctrl.destroy_forward(&b).await;
        }
        cleanup_remote_agent(&dev).await;
    });

    *handle.task_handle.lock() = Some(join_handle);
    handle
}

fn allocate_ephemeral_loopback_port() -> std::io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

async fn connect_tcp_low_latency(addr: &str) -> std::io::Result<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp connect timeout"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn short_file_blake2_hex(path: &Path) -> Option<String> {
    use blake2::{Blake2b512, Digest};
    let bytes = std::fs::read(path).ok()?;
    let digest = Blake2b512::digest(&bytes);
    Some(hex::encode(&digest[..16]))
}

async fn ensure_remote_agent_running(
    hdc_bin: &str,
    dev: &ManagedDevice,
    local_bin: &Path,
) -> Result<(), String> {
    let serial = dev.identity.serial.as_str();
    let local_ext = discover_uitest_ext_so(Some(local_bin));
    let agent_tag = short_file_blake2_hex(local_bin).unwrap_or_else(|| "unknown".to_owned());
    let ext_tag = local_ext
        .as_deref()
        .and_then(short_file_blake2_hex)
        .unwrap_or_else(|| "none".to_owned());
    let expected_ver = format!("VER={agent_tag}:{ext_tag}");
    let remote_ver_file = format!("{REMOTE_AGENT_DIR}/agent.ver");

    // Check if matching-version uniodeck-agent is already listening on @uniodeck_agent.
    let probe = dev
        .shell_executor
        .execute(
            &format!(
                "grep -q '@uniodeck_agent' /proc/net/unix 2>/dev/null && echo AGENT_UP || echo AGENT_DOWN; \
                 cat {remote_ver_file} 2>/dev/null || echo VER_NONE"
            ),
            Duration::from_secs(4),
        )
        .await
        .map_err(|e| format!("probe remote agent: {e}"))?;
    let is_up = probe.stdout.contains("AGENT_UP");
    let version_matches = probe.stdout.contains(&expected_ver);
    if is_up && version_matches {
        return Ok(());
    }
    if is_up && !version_matches {
        tracing::info!(
            device_id = %dev.identity.device_id,
            "stale remote uniodeck-agent detected; stopping and redeploying updated binary + extension"
        );
        let _ = dev
            .shell_executor
            .execute(
                &format!(
                    "pkill -f '{REMOTE_AGENT_BIN}' 2>/dev/null || true; \
                     pkill -f 'libuniodeck_uitest_ext.so' 2>/dev/null || true"
                ),
                Duration::from_secs(4),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    // Create remote directory & push binary.
    let _ = dev
        .shell_executor
        .execute(
            &format!("mkdir -p {REMOTE_AGENT_DIR} && chmod 700 {REMOTE_AGENT_DIR}"),
            Duration::from_secs(4),
        )
        .await;

    let local_str = local_bin
        .to_str()
        .ok_or_else(|| "non-UTF-8 agent binary path".to_owned())?;
    let push_out = run_host_cmd_timeout(
        hdc_bin,
        &["-t", serial, "file", "send", local_str, REMOTE_AGENT_BIN],
        Duration::from_secs(20),
    )
    .await
    .map_err(|e| format!("hdc file send agent failed: {e}"))?;
    if push_out.timed_out || push_out.exit_code != 0 {
        return Err(format!(
            "hdc file send agent rc={}: {}",
            push_out.exit_code,
            push_out.stderr.trim()
        ));
    }

    // Deploy optional sibling `libuniodeck_uitest_ext.so` for 60 FPS hardware H.264 capture.
    if let Some(ext_so) = local_ext.as_deref()
        && let Some(ext_str) = ext_so.to_str()
    {
        match run_host_cmd_timeout(
            hdc_bin,
            &["-t", serial, "file", "send", ext_str, REMOTE_UITEST_EXT_SO],
            Duration::from_secs(20),
        )
        .await
        {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let _ = dev
                    .shell_executor
                    .execute(
                        &format!("chmod 0755 {REMOTE_UITEST_EXT_SO}"),
                        Duration::from_secs(4),
                    )
                    .await;
                tracing::info!(
                    device_id = %dev.identity.device_id,
                    path = %ext_so.display(),
                    "deployed optional libuniodeck_uitest_ext.so alongside uniodeck-agent"
                );
            }
            Ok(out) => {
                tracing::warn!(
                    device_id = %dev.identity.device_id,
                    rc = out.exit_code,
                    stderr = %out.stderr.trim(),
                    "failed to push optional libuniodeck_uitest_ext.so; continuing with fallback"
                );
            }
            Err(err) => {
                tracing::warn!(
                    device_id = %dev.identity.device_id,
                    error = %err,
                    "failed to push optional libuniodeck_uitest_ext.so; continuing with fallback"
                );
            }
        }
    }

    // Stamp deployed version fingerprint so future upgrades auto-restart stale agents.
    let _ = dev
        .shell_executor
        .execute(
            &format!("printf '%s\\n' '{expected_ver}' > {remote_ver_file}"),
            Duration::from_secs(4),
        )
        .await;

    // Detect wlan0 IPv4 for Noise_IK Wi-Fi listener (optional if Wi-Fi is off).
    let ip_res = dev
        .shell_executor
        .execute(
            "ip -4 addr show wlan0 2>/dev/null | grep 'inet ' | head -n 1",
            Duration::from_secs(3),
        )
        .await
        .ok();
    let wlan_ip = ip_res.and_then(|r| parse_wlan_ipv4(&r.stdout));

    let launch_cmd = if let Some(ip) = wlan_ip {
        format!(
            "chmod 755 {REMOTE_AGENT_BIN} && \
             {REMOTE_AGENT_BIN} --serve-uds @{REMOTE_AGENT_ABSTRACT_SOCK} \
             --serve-wifi {ip}:0 --state-dir {REMOTE_AGENT_DIR} --live-collectors --daemon"
        )
    } else {
        format!(
            "chmod 755 {REMOTE_AGENT_BIN} && \
             {REMOTE_AGENT_BIN} --serve-uds @{REMOTE_AGENT_ABSTRACT_SOCK} \
             --state-dir {REMOTE_AGENT_DIR} --live-collectors --daemon"
        )
    };

    let res = dev
        .shell_executor
        .execute(&launch_cmd, Duration::from_secs(6))
        .await
        .map_err(|e| format!("launch remote agent failed: {e}"))?;
    if res.timed_out || res.exit_code != 0 {
        return Err(format!(
            "launch remote agent rc={}: {}",
            res.exit_code,
            res.stderr.trim()
        ));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

async fn cleanup_remote_agent(dev: &ManagedDevice) {
    if dev.is_simulated() || dev.lifecycle.state() != DeviceSubstate::SubstateHmosOnline {
        return;
    }
    let _ = dev
        .shell_executor
        .execute(
            &format!(
                "pkill -f '{REMOTE_AGENT_BIN}' 2>/dev/null || true; \
                 rm -f {REMOTE_UITEST_EXT_SO} {REMOTE_AGENT_BIN} 2>/dev/null || true; \
                 for f in {REMOTE_AGENT_DIR}/run/* {REMOTE_AGENT_DIR}/* /data/local/tmp/uniodeck_*; do \
                   [ -f \"$f\" ] && rm -f \"$f\" 2>/dev/null || true; \
                 done; \
                 rmdir {REMOTE_AGENT_DIR}/run {REMOTE_AGENT_DIR} 2>/dev/null || true"
            ),
            Duration::from_secs(4),
        )
        .await;
}

/// Parses `inet 192.168.1.42/24 ...` into `Some("192.168.1.42")`.
#[must_use]
pub fn parse_wlan_ipv4(output: &str) -> Option<String> {
    for token in output.split_whitespace() {
        if let Some(ip_cidr) = token.split('/').next()
            && ip_cidr.split('.').count() == 4
            && ip_cidr.parse::<std::net::Ipv4Addr>().is_ok()
            && !ip_cidr.starts_with("127.")
            && ip_cidr != "0.0.0.0"
        {
            return Some(ip_cidr.to_owned());
        }
    }
    None
}

enum ActiveLink {
    Plain(TcpStream),
    Noise {
        stream: TcpStream,
        transport: NoiseTransport,
    },
}

impl ActiveLink {
    async fn send_mux_frame(&mut self, frame: &MuxFrame) -> Result<(), String> {
        let raw = frame
            .encode()
            .map_err(|e| format!("encode mux frame failed: {e}"))?;
        match self {
            Self::Plain(s) => tokio::time::timeout(Duration::from_secs(3), s.write_all(&raw))
                .await
                .map_err(|_| "USB write timeout".to_owned())?
                .map_err(|e| format!("USB write failed: {e}")),
            Self::Noise { stream, transport } => {
                // Chunk large payloads cleanly under Noise 65000B limit matching device-agent.
                for chunk in raw.chunks(65_000) {
                    let ct = transport
                        .encrypt_message(chunk)
                        .map_err(|e| format!("Noise encrypt failed: {e}"))?;
                    let len_be = u16::try_from(ct.len())
                        .map_err(|_| "Noise ciphertext length overflow".to_owned())?
                        .to_be_bytes();
                    tokio::time::timeout(Duration::from_secs(3), async {
                        stream.write_all(&len_be).await?;
                        stream.write_all(&ct).await
                    })
                    .await
                    .map_err(|_| "Wi-Fi Noise write timeout".to_owned())?
                    .map_err(|e| format!("Wi-Fi Noise write failed: {e}"))?;
                }
                Ok(())
            }
        }
    }

    async fn read_chunk_into(&mut self, dst: &mut BytesMut) -> Result<usize, String> {
        match self {
            Self::Plain(s) => {
                let mut tmp = [0u8; 32 * 1024];
                let n = s
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("USB read error: {e}"))?;
                if n == 0 {
                    return Err("USB EOF".to_owned());
                }
                dst.extend_from_slice(&tmp[..n]);
                Ok(n)
            }
            Self::Noise { stream, transport } => {
                let mut len_buf = [0u8; 2];
                stream
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(|e| format!("Wi-Fi Noise len read error: {e}"))?;
                let ct_len = usize::from(u16::from_be_bytes(len_buf));
                if ct_len == 0 || ct_len > NOISE_TRANSPORT_MAX_LEN {
                    return Err(format!("invalid Noise wire len {ct_len}"));
                }
                let mut ct = vec![0u8; ct_len];
                stream
                    .read_exact(&mut ct)
                    .await
                    .map_err(|e| format!("Wi-Fi Noise body read error: {e}"))?;
                let pt = transport
                    .decrypt_message(&ct)
                    .map_err(|e| format!("Wi-Fi Noise decrypt failed: {e}"))?;
                let n = pt.len();
                dst.extend_from_slice(&pt);
                Ok(n)
            }
        }
    }
}

async fn dial_wifi_noise_ik(
    host_priv: &[u8; NOISE_KEY_LEN],
    device_pub: &[u8; NOISE_KEY_LEN],
    wlan_ip: &str,
    wlan_port: u16,
    conn_epoch: u64,
    session_id: &str,
) -> Result<ActiveLink, String> {
    let mut stream = connect_tcp_low_latency(&format!("{wlan_ip}:{wlan_port}"))
        .await
        .map_err(|e| format!("Wi-Fi dial failed: {e}"))?;

    let mut initiator = NoiseInitiator::new(host_priv, device_pub)
        .map_err(|e| format!("NoiseInitiator init: {e}"))?;
    let hs_payload = HandshakePayload::new(conn_epoch, session_id)
        .map_err(|e| format!("HandshakePayload: {e}"))?;
    let msg1_framed = initiator
        .write_msg1_framed(&hs_payload)
        .map_err(|e| format!("Noise msg1: {e}"))?;

    tokio::time::timeout(Duration::from_secs(3), stream.write_all(&msg1_framed))
        .await
        .map_err(|_| "Wi-Fi msg1 write timeout".to_owned())?
        .map_err(|e| format!("Wi-Fi msg1 write: {e}"))?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "Wi-Fi msg2 timeout".to_owned())?
        .map_err(|e| format!("Wi-Fi msg2 len read: {e}"))?;
    let m2_len = usize::from(u16::from_be_bytes(len_buf));
    if m2_len != NOISE_MSG2_LEN {
        return Err(format!("unexpected Noise msg2 len {m2_len}"));
    }
    let mut msg2 = vec![0u8; m2_len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut msg2))
        .await
        .map_err(|_| "Wi-Fi msg2 body timeout".to_owned())?
        .map_err(|e| format!("Wi-Fi msg2 body read: {e}"))?;

    let transport = initiator
        .read_msg2(&msg2)
        .map_err(|e| format!("Noise msg2 verify failed: {e}"))?;
    Ok(ActiveLink::Noise { stream, transport })
}

struct PendingUiTree {
    chunks: BTreeMap<u32, Vec<u8>>,
    total_chunks: u32,
    reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[allow(clippy::too_many_arguments)]
async fn run_connected_session(
    manager: &Arc<DeviceManager>,
    dev: &Arc<ManagedDevice>,
    handle: &Arc<AgentSessionHandle>,
    tofu: &Arc<HostTofuStore>,
    link: &mut ActiveLink,
    kind: AgentLinkKind,
    session_id: &str,
    conn_epoch: u64,
    is_resume: bool,
    cmd_rx: &mut mpsc::Receiver<AgentOutboundCmd>,
    global_shutdown_rx: &mut watch::Receiver<bool>,
    local_shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    let now_us = now_epoch_ms().saturating_mul(1000);
    let resume_pts = handle.last_pts_us.load(Ordering::Relaxed);

    // 1. Send Hello (+ PairUsbTofu on USB link to persist Wi-Fi failover credentials).
    let hello = ControlEnvelope::hello(
        1,
        Hello {
            protocol_version: PROTOCOL_VERSION,
            session_id: session_id.to_owned(),
            agent_version: "uniodeckd-0.1.0".to_owned(),
            device_serial: dev.identity.serial.clone(),
            tier: 0,
            substate: 0,
            is_resume,
            conn_epoch,
            resume_from_pts_us: resume_pts,
        },
    );
    let Ok(hello_frame) = hello.to_mux_frame(now_us) else {
        return false;
    };
    if link.send_mux_frame(&hello_frame).await.is_err() {
        return false;
    }

    if kind == AgentLinkKind::UsbUds {
        let pair_req = ControlEnvelope::pair_usb_tofu(
            2,
            PairUsbTofu {
                host_static_pubkey: tofu.host_pub().to_vec(),
                device_static_pubkey: Vec::new(),
                wlan_ip: String::new(),
                wlan_port: 0,
                paired_ok: false,
            },
        );
        if let Ok(pf) = pair_req.to_mux_frame(now_us)
            && link.send_mux_frame(&pf).await.is_err()
        {
            return false;
        }
    }

    handle.connected.store(true, Ordering::Release);
    *handle.link_kind.lock() = kind;
    let has_paired_wifi = tofu.get_peer(&dev.identity.serial).is_some();
    dev.set_active_transport(
        kind.as_str(),
        kind == AgentLinkKind::WifiNoiseIk || has_paired_wifi,
    );
    let summary = manager.summarize_device(dev);
    dev.broadcast_json(&serde_json::json!({
        "type": "device_status",
        "device": summary,
    }));

    // Immediately sync stream control state if viewers are already watching!
    let (v_pri, v_sec, v_aud) = dev.viewer_stream_requirements();
    let allow_preview = dev.stream_hub.allow_human_lockscreen_preview();
    let target_fps = dev.target_stream_fps();
    if v_pri || v_sec || v_aud {
        let sc = build_stream_control_envelope(3, v_pri, v_sec, v_aud, target_fps, allow_preview);
        if let Ok(scf) = sc.to_mux_frame(now_us) {
            let _ = link.send_mux_frame(&scf).await;
        }
        if v_pri && let Ok(idr) = ControlEnvelope::request_idr(4, 0).to_mux_frame(now_us) {
            let _ = link.send_mux_frame(&idr).await;
        }
    }

    let mut warmup_remaining: u8 = if v_pri { 6 } else { 0 };
    let mut warmup_display_id: u8 = 0;
    let mut warmup_baseline_frames = dev.inbound_primary_video_frames();
    let mut warmup_tick = tokio::time::interval(Duration::from_millis(400));
    warmup_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    warmup_tick.reset();

    let mut rx_buf = BytesMut::with_capacity(64 * 1024);
    let mut ping_seq: u64 = 1;
    let mut last_pong = Instant::now();
    let mut hb_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pending_rpcs: BTreeMap<u32, oneshot::Sender<Result<ControlEnvelope, String>>> =
        BTreeMap::new();
    let mut pending_ui_trees: BTreeMap<u32, PendingUiTree> = BTreeMap::new();
    let mut graceful_shutdown = false;

    loop {
        tokio::select! {
            _ = global_shutdown_rx.changed() => {
                if *global_shutdown_rx.borrow() {
                    graceful_shutdown = true;
                    break;
                }
            }
            _ = local_shutdown_rx.changed() => {
                if *local_shutdown_rx.borrow() {
                    graceful_shutdown = true;
                    break;
                }
            }
            _ = warmup_tick.tick(), if warmup_remaining > 0 => {
                if warmup_display_id == 0
                    && dev.inbound_primary_video_frames() > warmup_baseline_frames
                {
                    warmup_remaining = 0;
                } else {
                    warmup_remaining = warmup_remaining.saturating_sub(1);
                    let idr = ControlEnvelope::request_idr(
                        handle.alloc_req_id(),
                        u32::from(warmup_display_id),
                    );
                    if let Ok(frame) = idr.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                        && link.send_mux_frame(&frame).await.is_err()
                    {
                        break;
                    }
                }
            }
            _ = hb_tick.tick() => {
                if last_pong.elapsed() > DEAD_LINK_TIMEOUT {
                    tracing::warn!(
                        device_id = %dev.identity.device_id,
                        link = kind.as_str(),
                        "agent heartbeat dead-link (>2000ms); triggering failover/rebuild"
                    );
                    break;
                }
                let ping = ControlEnvelope::ping(
                    handle.alloc_req_id(),
                    HeartbeatPing {
                        seq: ping_seq,
                        host_ts_us: now_epoch_ms().saturating_mul(1000),
                    },
                );
                ping_seq = ping_seq.saturating_add(1);
                if let Ok(pf) = ping.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                    && link.send_mux_frame(&pf).await.is_err()
                {
                    break;
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    AgentOutboundCmd::MuxFrame(frame) => {
                        if link.send_mux_frame(&frame).await.is_err() {
                            break;
                        }
                    }
                    AgentOutboundCmd::TriggerIdrWarmup(display_id) => {
                        let idr = ControlEnvelope::request_idr(
                            handle.alloc_req_id(),
                            u32::from(display_id),
                        );
                        if let Ok(frame) = idr.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                            && link.send_mux_frame(&frame).await.is_err()
                        {
                            break;
                        }
                        warmup_display_id = display_id;
                        warmup_baseline_frames = dev.inbound_primary_video_frames();
                        warmup_remaining = 6;
                        warmup_tick.reset();
                    }
                    AgentOutboundCmd::ControlRpc { request_id, envelope, reply_tx } => {
                        pending_rpcs.insert(request_id, reply_tx);
                        if let Ok(frame) =
                            envelope.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                            && link.send_mux_frame(&frame).await.is_err()
                        {
                            break;
                        }
                    }
                    AgentOutboundCmd::UiTreeRpc { request_id, envelope, reply_tx } => {
                        pending_ui_trees.insert(request_id, PendingUiTree {
                            chunks: BTreeMap::new(),
                            total_chunks: 1,
                            reply_tx,
                        });
                        if let Ok(frame) =
                            envelope.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                            && link.send_mux_frame(&frame).await.is_err()
                        {
                            break;
                        }
                    }
                    AgentOutboundCmd::Shutdown => {
                        let shut = ControlEnvelope::shutdown_agent(
                            handle.alloc_req_id(),
                            false,
                            "daemon_shutdown",
                        );
                        if let Ok(sf) = shut.to_mux_frame(now_epoch_ms().saturating_mul(1000)) {
                            let _ = link.send_mux_frame(&sf).await;
                        }
                        graceful_shutdown = true;
                        break;
                    }
                }
            }
            read_res = link.read_chunk_into(&mut rx_buf) => {
                if read_res.is_err() || rx_buf.len() > MAX_RX_STREAM_BYTES {
                    break;
                }
                while let Some(frame) = try_pop_mux_frame(&mut rx_buf) {
                    last_pong = Instant::now();
                    if frame.header.pts_us > 0 {
                        // Monotonic high-watermark prevents replaying minutes-old logs on failover.
                        handle
                            .last_pts_us
                            .fetch_max(frame.header.pts_us, Ordering::AcqRel);
                    }
                    handle_inbound_agent_frame(
                        manager,
                        dev,
                        handle,
                        tofu,
                        frame,
                        &mut pending_rpcs,
                        &mut pending_ui_trees,
                    );
                }
            }
        }
    }

    // Fail any in-flight RPCs honestly on disconnect.
    for (_, tx) in pending_rpcs {
        let _ = tx.send(Err("agent link disconnected".to_owned()));
    }
    for (_, pending) in pending_ui_trees {
        let _ = pending
            .reply_tx
            .send(Err("agent link disconnected".to_owned()));
    }
    handle.connected.store(false, Ordering::Release);
    handle.h264_stream_active.store(false, Ordering::Release);
    *handle.link_kind.lock() = AgentLinkKind::Disconnected;
    dev.set_h264_stream_active(false);
    dev.live_mse_muxer.lock().reset();
    dev.human_preview_mse_muxer.lock().reset();
    dev.reset_all_video_bridges();
    dev.reset_live_capabilities_on_disconnect();
    dev.set_active_transport("hdc_shell", false);
    let summary = manager.summarize_device(dev);
    dev.broadcast_json(&serde_json::json!({
        "type": "device_status",
        "device": summary,
    }));
    graceful_shutdown
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundVideoPayloadKind {
    StillImage,
    AnnexBH264,
    Unknown,
}

/// Sniffs inbound `CH_VIDEO_*` payload magic bytes:
/// - JPEG (`FF D8`) or PNG (`89 50 4E 47`) => [`InboundVideoPayloadKind::StillImage`]
/// - Annex-B H.264 (`00 00 00 01` or `00 00 01`) => [`InboundVideoPayloadKind::AnnexBH264`]
#[must_use]
pub(crate) fn sniff_inbound_video_payload(payload: &[u8]) -> InboundVideoPayloadKind {
    if payload.len() >= 2 && payload[0] == 0xFF && payload[1] == 0xD8 {
        return InboundVideoPayloadKind::StillImage;
    }
    if payload.len() >= 4
        && payload[0] == 0x89
        && payload[1] == 0x50
        && payload[2] == 0x4E
        && payload[3] == 0x47
    {
        return InboundVideoPayloadKind::StillImage;
    }
    if (payload.len() >= 4
        && payload[0] == 0x00
        && payload[1] == 0x00
        && payload[2] == 0x00
        && payload[3] == 0x01)
        || (payload.len() >= 3 && payload[0] == 0x00 && payload[1] == 0x00 && payload[2] == 0x01)
    {
        return InboundVideoPayloadKind::AnnexBH264;
    }
    if parse_image_dimensions(payload).is_some() {
        return InboundVideoPayloadKind::StillImage;
    }
    InboundVideoPayloadKind::Unknown
}

fn try_pop_mux_frame(buf: &mut BytesMut) -> Option<MuxFrame> {
    match MuxFrame::decode_from_stream(buf) {
        Ok(opt) => opt,
        Err(_) => {
            buf.clear();
            None
        }
    }
}

fn handle_inbound_agent_frame(
    manager: &Arc<DeviceManager>,
    dev: &Arc<ManagedDevice>,
    handle: &Arc<AgentSessionHandle>,
    tofu: &Arc<HostTofuStore>,
    frame: MuxFrame,
    pending_rpcs: &mut BTreeMap<u32, oneshot::Sender<Result<ControlEnvelope, String>>>,
    pending_ui_trees: &mut BTreeMap<u32, PendingUiTree>,
) {
    match frame.header.channel {
        ChannelId::Control => {
            let Ok(env) = ControlEnvelope::decode_bounded(&frame.payload) else {
                return;
            };
            if let Some(reply_tx) = pending_rpcs.remove(&env.request_id) {
                let _ = reply_tx.send(Ok(env));
                return;
            }
            match env.payload {
                Some(control_envelope::Payload::Pong(_)) => {}
                Some(control_envelope::Payload::PairUsbTofu(pair)) => {
                    if pair.paired_ok
                        && let Ok(pubkey) =
                            <[u8; NOISE_KEY_LEN]>::try_from(pair.device_static_pubkey)
                    {
                        let port = u16::try_from(pair.wlan_port).unwrap_or(0);
                        let wifi_ready = !pair.wlan_ip.trim().is_empty() && port > 0;
                        tofu.upsert_peer(&dev.identity.serial, pubkey, pair.wlan_ip, port);
                        if wifi_ready {
                            dev.set_wifi_standby_ready(true);
                            let summary = manager.summarize_device(dev);
                            dev.broadcast_json(&serde_json::json!({
                                "type": "device_status",
                                "device": summary,
                            }));
                        }
                    }
                }
                Some(control_envelope::Payload::NetworkEndpoints(ep)) => {
                    let port = u16::try_from(ep.wlan_port).unwrap_or(0);
                    let wifi_ready = !ep.wlan_ipv4.trim().is_empty() && port > 0;
                    tofu.update_endpoint(&dev.identity.serial, ep.wlan_ipv4, port);
                    dev.set_wifi_standby_ready(wifi_ready);
                }
                Some(control_envelope::Payload::Capabilities(caps)) => {
                    handle_capabilities_update(manager, dev, handle, caps);
                }
                Some(control_envelope::Payload::PrivacyState(ps)) => {
                    let dto = PrivacyStateDto {
                        blanked: ps.blanked,
                        flag_secure: ps.flag_secure,
                        lockscreen_active: ps.lockscreen_active,
                        password_input_focused: ps.password_input_focused,
                        reason: if ps.reason.is_empty() {
                            None
                        } else {
                            Some(ps.reason)
                        },
                        updated_at_ms: now_epoch_ms(),
                    };
                    dev.set_privacy_state(dto);
                    manager
                        .lease_gates()
                        .gate_for(&dev.identity.device_id)
                        .record_privacy_state(ps.blanked);
                }
                Some(control_envelope::Payload::UiTreeChunk(chunk)) => {
                    if let Some(mut entry) = pending_ui_trees.remove(&env.request_id) {
                        entry.total_chunks = chunk.total_chunks.max(1);
                        entry.chunks.insert(chunk.chunk_index, chunk.json_chunk);
                        if entry.chunks.len() as u32 >= entry.total_chunks {
                            let mut merged = Vec::new();
                            for idx in 0..entry.total_chunks {
                                if let Some(part) = entry.chunks.get(&idx) {
                                    merged.extend_from_slice(part);
                                }
                            }
                            let _ = entry.reply_tx.send(Ok(merged));
                        } else {
                            pending_ui_trees.insert(env.request_id, entry);
                        }
                    }
                }
                Some(control_envelope::Payload::ErrorReport(err)) => {
                    if let Some(entry) = pending_ui_trees.remove(&env.request_id) {
                        let _ = entry.reply_tx.send(Err(err.message));
                    }
                }
                _ => {}
            }
        }
        ChannelId::VideoPrimary | ChannelId::VideoSecondary => {
            let is_blank = frame.header.flags.contains(FrameFlags::PRIVACY_BLANK);
            let kind = if is_blank || frame.payload.is_empty() {
                InboundVideoPayloadKind::Unknown
            } else {
                sniff_inbound_video_payload(&frame.payload)
            };
            let is_still_image = match kind {
                InboundVideoPayloadKind::StillImage => {
                    handle.h264_stream_active.store(false, Ordering::Release);
                    dev.set_h264_stream_active(false);
                    true
                }
                InboundVideoPayloadKind::AnnexBH264 => {
                    handle.h264_stream_active.store(true, Ordering::Release);
                    dev.set_h264_stream_active(true);
                    false
                }
                InboundVideoPayloadKind::Unknown => {
                    !handle.h264_stream_active.load(Ordering::Acquire)
                }
            };
            let display_id = if frame.header.channel == ChannelId::VideoSecondary {
                1
            } else {
                0
            };
            if display_id == 0 && !is_blank && !frame.payload.is_empty() {
                dev.record_inbound_primary_video_frame_bytes(frame.payload.len());
            }
            ingest_live_video_frame(dev, display_id, frame, is_still_image);
        }
        ChannelId::Audio => {
            if let Ok(encoded) = frame.encode() {
                dev.broadcast_mux_frame(Bytes::from(encoded));
            }
        }
        ChannelId::Telemetry => {
            if let Ok(snap) = TelemetrySnapshot::decode(&frame.payload) {
                dev.update_telemetry(snap, frame.header.pts_us);
                if let Ok(encoded) = frame.encode() {
                    dev.broadcast_mux_frame(Bytes::from(encoded));
                }
            }
        }
        ChannelId::Logs => {
            if let Ok(entry) = LogEntry::decode(&frame.payload) {
                let _ = dev.push_device_log(
                    frame.header.pts_us,
                    entry.wall_ts_ms,
                    entry.source,
                    entry.level,
                    entry.line,
                );
                if let Ok(encoded) = frame.encode() {
                    dev.broadcast_mux_frame(Bytes::from(encoded));
                }
            }
        }
        ChannelId::Input => {}
    }
}

fn handle_capabilities_update(
    manager: &Arc<DeviceManager>,
    dev: &Arc<ManagedDevice>,
    handle: &Arc<AgentSessionHandle>,
    caps: CapabilityManifest,
) {
    handle
        .bridge_2b_ready
        .store(caps.utf8_ime && caps.clipboard_bidi, Ordering::Release);
    handle.dev_tap_ready.store(
        caps.tier == uniodeck_proto::DeviceTier::TierDevNative1 as i32,
        Ordering::Release,
    );
    let prev_max_fps = dev.live_capabilities.read().max_fps;
    let dto = CapabilityManifestDto::from(&caps);
    let new_max_fps = dto.max_fps;
    dev.update_live_capabilities(dto);
    if new_max_fps != prev_max_fps && dev.stream_hub.active_viewers() > 0 {
        dev.sync_agent_stream_control();
    }
    let summary = manager.summarize_device(dev);
    dev.broadcast_json(&serde_json::json!({
        "type": "device_status",
        "device": summary,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wlan_ipv4_and_rejects_loopback() {
        assert_eq!(
            parse_wlan_ipv4("    inet 192.168.1.42/24 brd 192.168.1.255 scope global wlan0"),
            Some("192.168.1.42".to_owned())
        );
        assert_eq!(parse_wlan_ipv4("    inet 127.0.0.1/8 scope host lo"), None);
        assert_eq!(parse_wlan_ipv4("no ipv4"), None);
    }

    #[test]
    fn tofu_store_persists_0600_and_roundtrips_peer() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-app-state");
        fs::create_dir_all(&base).expect("create test base");
        let dir = tempfile::Builder::new()
            .prefix("agent_tofu_")
            .tempdir_in(&base)
            .expect("tempdir");
        let st = HostTofuStore::load_or_create(dir.path()).expect("create tofu");
        let dev_pub = [0x42u8; NOISE_KEY_LEN];
        st.upsert_peer("MOCKDEV00009", dev_pub, "192.168.1.99".to_owned(), 49200);

        let reloaded = HostTofuStore::load_or_create(dir.path()).expect("reload tofu");
        assert_eq!(reloaded.host_pub(), st.host_pub());
        assert_eq!(
            reloaded.get_peer("MOCKDEV00009"),
            Some((dev_pub, "192.168.1.99".to_owned(), 49200))
        );
    }

    #[test]
    fn sniffs_jpeg_png_and_annexb_h264_magic_accurately() {
        assert_eq!(
            sniff_inbound_video_payload(&[0xFF, 0xD8, 0xFF, 0xE0]),
            InboundVideoPayloadKind::StillImage
        );
        assert_eq!(
            sniff_inbound_video_payload(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]),
            InboundVideoPayloadKind::StillImage
        );
        assert_eq!(
            sniff_inbound_video_payload(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42]),
            InboundVideoPayloadKind::AnnexBH264
        );
        assert_eq!(
            sniff_inbound_video_payload(&[0x00, 0x00, 0x01, 0x65, 0x88]),
            InboundVideoPayloadKind::AnnexBH264
        );
        assert_eq!(
            sniff_inbound_video_payload(&[]),
            InboundVideoPayloadKind::Unknown
        );
    }

    #[test]
    fn discovers_sibling_libuniodeck_uitest_ext_so_beside_agent_binary() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-app-state");
        fs::create_dir_all(&base).expect("create test base");
        let dir = tempfile::Builder::new()
            .prefix("uitest_ext_disc_")
            .tempdir_in(&base)
            .expect("tempdir");
        let agent_bin = dir.path().join("uniodeck-agent-arm64");
        let ext_so = dir.path().join("libuniodeck_uitest_ext.so");
        fs::write(&agent_bin, b"elf-agent").expect("write agent");
        fs::write(&ext_so, b"elf-ext").expect("write ext so");

        let found = discover_uitest_ext_so(Some(&agent_bin));
        assert_eq!(found.as_deref(), Some(ext_so.as_path()));
    }
}
