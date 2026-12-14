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
    DeviceManager, ManagedDevice, PrivacyStateDto, ensure_dir_0700, now_epoch_ms, write_file_0600,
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
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const UI_TREE_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_CONTROL_RPCS: usize = 64;
const MAX_PENDING_UI_TREES: usize = 8;
const MAX_UI_TREE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_UI_TREE_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_UI_TREE_CHUNKS: u32 = 4096;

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
    Input {
        epoch: u64,
        queued: Instant,
        frame: MuxFrame,
    },
    TriggerIdrWarmup(u8),
    ControlRpc {
        request_id: u32,
        deadline: Instant,
        envelope: ControlEnvelope,
        reply_tx: oneshot::Sender<Result<ControlEnvelope, String>>,
    },
    UiTreeRpc {
        request_id: u32,
        deadline: Instant,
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
    connection_epoch: AtomicU64,
    input_epoch: AtomicU64,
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
    /// Creates an in-memory mock session handle + outbound command receiver for offline tests.
    #[doc(hidden)]
    #[must_use]
    pub fn new_for_test() -> (Arc<Self>, mpsc::Receiver<AgentOutboundCmd>) {
        let (tx, rx) = mpsc::channel(64);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let handle = Arc::new(Self {
            tx,
            link_kind: Mutex::new(AgentLinkKind::UsbUds),
            connected: AtomicBool::new(true),
            connection_epoch: AtomicU64::new(1),
            input_epoch: AtomicU64::new(1),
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

    #[cfg(test)]
    pub(crate) fn new_for_test_with_channel_cap(
        cap: usize,
    ) -> (Arc<Self>, mpsc::Receiver<AgentOutboundCmd>) {
        let (tx, rx) = mpsc::channel(cap.max(1));
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let handle = Arc::new(Self {
            tx,
            link_kind: Mutex::new(AgentLinkKind::UsbUds),
            connected: AtomicBool::new(true),
            connection_epoch: AtomicU64::new(1),
            input_epoch: AtomicU64::new(1),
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

    #[cfg(test)]
    pub(crate) fn set_connected_for_test(&self, connected: bool) {
        if connected {
            let next = self
                .connection_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            self.input_epoch.store(next.max(1), Ordering::Release);
            self.connected.store(true, Ordering::Release);
        } else {
            self.connected.store(false, Ordering::Release);
            self.input_epoch.store(0, Ordering::Release);
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_task(
        join_handle: tokio::task::JoinHandle<()>,
    ) -> (Arc<Self>, watch::Receiver<bool>) {
        let (tx, _rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = Arc::new(Self {
            tx,
            link_kind: Mutex::new(AgentLinkKind::UsbUds),
            connected: AtomicBool::new(true),
            connection_epoch: AtomicU64::new(1),
            input_epoch: AtomicU64::new(1),
            bridge_2b_ready: AtomicBool::new(false),
            dev_tap_ready: AtomicBool::new(false),
            h264_stream_active: AtomicBool::new(false),
            next_req_id: AtomicU32::new(100),
            last_pts_us: AtomicU64::new(0),
            shutdown_tx,
            task_handle: Mutex::new(Some(join_handle)),
        });
        (handle, shutdown_rx)
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Monotonic connection generation incremented every time an agent link becomes connected.
    #[must_use]
    pub fn connection_epoch(&self) -> u64 {
        self.connection_epoch.load(Ordering::Acquire)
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
        let epoch = self.input_epoch.load(Ordering::Acquire);
        if epoch == 0 {
            return false;
        }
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
        self.tx
            .try_send(AgentOutboundCmd::Input {
                epoch,
                queued: Instant::now(),
                frame,
            })
            .is_ok()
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
        self.commit_utf8_text_with_timeout(text, preserve_clipboard, CONTROL_RPC_TIMEOUT)
            .await
    }

    async fn commit_utf8_text_with_timeout(
        &self,
        text: &str,
        preserve_clipboard: bool,
        timeout: Duration,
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
        let deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        tokio::time::timeout_at(
            tokio_deadline,
            self.tx.send(AgentOutboundCmd::ControlRpc {
                request_id: req_id,
                deadline,
                envelope: env,
                reply_tx,
            }),
        )
        .await
        .map_err(|_| "utf8_text_commit RPC timed out".to_owned())?
        .map_err(|_| "agent channel closed".to_owned())?;
        let resp = tokio::time::timeout_at(tokio_deadline, reply_rx)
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
        self.clipboard_sync_with_timeout(is_set, text, CONTROL_RPC_TIMEOUT)
            .await
    }

    async fn clipboard_sync_with_timeout(
        &self,
        is_set: bool,
        text: Option<&str>,
        timeout: Duration,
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
        let deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        tokio::time::timeout_at(
            tokio_deadline,
            self.tx.send(AgentOutboundCmd::ControlRpc {
                request_id: req_id,
                deadline,
                envelope: env,
                reply_tx,
            }),
        )
        .await
        .map_err(|_| "clipboard_sync RPC timed out".to_owned())?
        .map_err(|_| "agent channel closed".to_owned())?;
        let resp = tokio::time::timeout_at(tokio_deadline, reply_rx)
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
        self.request_ui_tree_with_timeout(UI_TREE_RPC_TIMEOUT).await
    }

    async fn request_ui_tree_with_timeout(&self, timeout: Duration) -> Result<Vec<u8>, String> {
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
        let deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        tokio::time::timeout_at(
            tokio_deadline,
            self.tx.send(AgentOutboundCmd::UiTreeRpc {
                request_id: req_id,
                deadline,
                envelope: env,
                reply_tx,
            }),
        )
        .await
        .map_err(|_| "ui_tree RPC timed out".to_owned())?
        .map_err(|_| "agent channel closed".to_owned())?;
        tokio::time::timeout_at(tokio_deadline, reply_rx)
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
        connection_epoch: AtomicU64::new(0),
        input_epoch: AtomicU64::new(0),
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
            dev.stream_hub.notify_state_changed();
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

fn is_safe_socket_arg_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() >= 2
        && path.len() < 108
        && !path.split('/').any(|seg| seg == "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

fn resolve_remote_audio_tap_sock(dev: &ManagedDevice) -> Option<String> {
    if let Ok(env_val) = std::env::var("UNIODECK_AUDIO_TAP_SOCK") {
        let trimmed = env_val.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return None;
        }
        if is_safe_socket_arg_path(trimmed) {
            return Some(trimmed.to_owned());
        }
        return None;
    }
    dev.adapter
        .default_audio_tap_sock()
        .filter(|p| is_safe_socket_arg_path(p))
        .map(str::to_owned)
}

#[derive(Default)]
struct Deployment {
    main_installed: bool,
    extension_installed: bool,
    active: bool,
}
impl Deployment {
    fn confirmed(&self) -> bool {
        self.main_installed && self.extension_installed && self.active
    }
    fn matches(probe: &str, desired: &str) -> bool {
        let mut fields = probe.lines().map(str::trim);
        fields.next() == Some("AGENT_UP")
            && fields.next() == Some(desired)
            && fields.next().is_none()
    }
}

async fn ensure_remote_agent_running(
    hdc_bin: &str,
    dev: &ManagedDevice,
    local_bin: &Path,
) -> Result<(), String> {
    let serial = dev.identity.serial.as_str();
    let local_ext = discover_uitest_ext_so(Some(local_bin));
    let agent_tag = short_file_blake2_hex(local_bin).ok_or("agent fingerprint unavailable")?;
    let ext_tag = match local_ext.as_deref() {
        None => "none".to_owned(),
        Some(path) => short_file_blake2_hex(path).ok_or("extension fingerprint unavailable")?,
    };
    let mut installed = Deployment {
        extension_installed: local_ext.is_none(),
        ..Default::default()
    };
    let audio_tap_sock = resolve_remote_audio_tap_sock(dev);
    let audio_tag = audio_tap_sock.as_deref().unwrap_or("auto");
    let expected_ver = format!("VER=2:{agent_tag}:{ext_tag}:{audio_tag}");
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
    let version_matches = !probe.timed_out
        && probe.exit_code == 0
        && Deployment::matches(&probe.stdout, &expected_ver);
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

    // Invalidate any previous receipt and remove stale optional code before replacing the binary.
    let prepared = dev.shell_executor.execute(&format!(
        "mkdir -p {REMOTE_AGENT_DIR} && chmod 700 {REMOTE_AGENT_DIR} && rm -f {remote_ver_file} {REMOTE_UITEST_EXT_SO} && ! grep -q '@uniodeck_agent' /proc/net/unix"),Duration::from_secs(4)).await.map_err(|e|e.to_string())?;
    if prepared.timed_out || prepared.exit_code != 0 {
        return Err("agent preparation failed".into());
    }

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

    installed.main_installed = true;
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
                installed.extension_installed = dev.shell_executor.execute(
                    &format!("chmod 0755 {REMOTE_UITEST_EXT_SO} && test -s {REMOTE_UITEST_EXT_SO} && test -x {REMOTE_UITEST_EXT_SO}"),
                    Duration::from_secs(4)).await.is_ok_and(|out|!out.timed_out && out.exit_code==0);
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

    if !installed.extension_installed {
        let clean = dev
            .shell_executor
            .execute(
                &format!("rm -f {REMOTE_UITEST_EXT_SO}"),
                Duration::from_secs(4),
            )
            .await;
        if !clean.is_ok_and(|out| !out.timed_out && out.exit_code == 0) {
            return Err("extension cleanup failed".into());
        }
    }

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

    let audio_arg = audio_tap_sock
        .as_deref()
        .map(|p| format!(" --audio-tap-sock {p}"))
        .unwrap_or_default();
    let launch_cmd = if let Some(ip) = wlan_ip {
        format!(
            "chmod 755 {REMOTE_AGENT_BIN} && \
             {REMOTE_AGENT_BIN} --serve-uds @{REMOTE_AGENT_ABSTRACT_SOCK} \
             --serve-wifi {ip}:0 --state-dir {REMOTE_AGENT_DIR}{audio_arg} --live-collectors --daemon"
        )
    } else {
        format!(
            "chmod 755 {REMOTE_AGENT_BIN} && \
             {REMOTE_AGENT_BIN} --serve-uds @{REMOTE_AGENT_ABSTRACT_SOCK} \
             --state-dir {REMOTE_AGENT_DIR}{audio_arg} --live-collectors --daemon"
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
    installed.active = dev
        .shell_executor
        .execute(
            "grep -q '@uniodeck_agent' /proc/net/unix",
            Duration::from_secs(4),
        )
        .await
        .is_ok_and(|out| !out.timed_out && out.exit_code == 0);
    if !installed.active {
        return Err("agent listener not confirmed".into());
    }
    if installed.confirmed() {
        let receipt = dev
            .shell_executor
            .execute(
                &format!("printf '%s\\n' '{expected_ver}' > {remote_ver_file}"),
                Duration::from_secs(4),
            )
            .await;
        if !receipt.is_ok_and(|out| !out.timed_out && out.exit_code == 0) {
            tracing::warn!("agent receipt unavailable, retry on reconnect");
        }
    }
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

fn fresh_input(epoch: u64, active: u64, queued: Instant) -> bool {
    epoch != 0 && epoch == active && queued.elapsed() < Duration::from_millis(500)
}

// The connection retains consumed bytes across cancellations by heartbeat or outbound input.
async fn read_record<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 8192];
    loop {
        let need = if pending.len() < 2 {
            2
        } else {
            let size = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
            if size == 0 || size > NOISE_TRANSPORT_MAX_LEN {
                return Err("invalid record length".into());
            }
            2 + size
        };
        if pending.len() == need {
            let record = pending[2..].to_vec();
            pending.clear();
            return Ok(record);
        }
        let cap = buf.len().min(need - pending.len());
        let n = reader
            .read(&mut buf[..cap])
            .await
            .map_err(|_| "record read failed")?;
        if n == 0 {
            return Err("record EOF".into());
        }
        pending.extend_from_slice(&buf[..n]);
    }
}

enum ActiveLink {
    Plain(TcpStream),
    Noise {
        stream: TcpStream,
        transport: NoiseTransport,
        pending: Vec<u8>,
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
            Self::Noise {
                stream, transport, ..
            } => {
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
            Self::Noise {
                stream,
                transport,
                pending,
            } => {
                let ct = read_record(stream, pending).await?;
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
    Ok(ActiveLink::Noise {
        stream,
        transport,
        pending: Vec::new(),
    })
}

struct PendingControlRpc {
    deadline: Instant,
    reply_tx: oneshot::Sender<Result<ControlEnvelope, String>>,
}

struct PendingUiTree {
    deadline: Instant,
    chunks: BTreeMap<u32, Vec<u8>>,
    total_chunks: u32,
    buffered_bytes: usize,
    reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[derive(Default)]
struct PendingRpcTables {
    control: BTreeMap<u32, PendingControlRpc>,
    ui_trees: BTreeMap<u32, PendingUiTree>,
    ui_tree_cached_bytes: usize,
}

impl PendingRpcTables {
    fn reap_expired(&mut self, now: Instant) -> (usize, usize) {
        let mut reaped_control = 0usize;
        let expired_control: Vec<u32> = self
            .control
            .iter()
            .filter_map(|(&id, entry)| {
                if entry.deadline <= now || entry.reply_tx.is_closed() {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for id in expired_control {
            if let Some(entry) = self.control.remove(&id) {
                if !entry.reply_tx.is_closed() {
                    let _ = entry.reply_tx.send(Err("control RPC timed out".to_owned()));
                }
                reaped_control += 1;
            }
        }

        let mut reaped_ui = 0usize;
        let expired_ui: Vec<u32> = self
            .ui_trees
            .iter()
            .filter_map(|(&id, entry)| {
                if entry.deadline <= now || entry.reply_tx.is_closed() {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for id in expired_ui {
            if let Some(entry) = self.ui_trees.remove(&id) {
                self.ui_tree_cached_bytes = self
                    .ui_tree_cached_bytes
                    .saturating_sub(entry.buffered_bytes);
                if !entry.reply_tx.is_closed() {
                    let _ = entry.reply_tx.send(Err("ui_tree RPC timed out".to_owned()));
                }
                reaped_ui += 1;
            }
        }

        (reaped_control, reaped_ui)
    }

    fn insert_control(
        &mut self,
        request_id: u32,
        deadline: Instant,
        reply_tx: oneshot::Sender<Result<ControlEnvelope, String>>,
        now: Instant,
    ) -> bool {
        self.reap_expired(now);
        if reply_tx.is_closed() {
            return false;
        }
        if now >= deadline {
            let _ = reply_tx.send(Err("control RPC timed out".to_owned()));
            return false;
        }
        if self.control.len() >= MAX_PENDING_CONTROL_RPCS {
            let _ = reply_tx.send(Err("pending control RPC limit reached".to_owned()));
            return false;
        }
        if let Some(prev) = self
            .control
            .insert(request_id, PendingControlRpc { deadline, reply_tx })
        {
            let _ = prev
                .reply_tx
                .send(Err("duplicate control RPC request_id".to_owned()));
        }
        true
    }

    fn insert_ui_tree(
        &mut self,
        request_id: u32,
        deadline: Instant,
        reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
        now: Instant,
    ) -> bool {
        self.reap_expired(now);
        if reply_tx.is_closed() {
            return false;
        }
        if now >= deadline {
            let _ = reply_tx.send(Err("ui_tree RPC timed out".to_owned()));
            return false;
        }
        if self.ui_trees.len() >= MAX_PENDING_UI_TREES {
            let _ = reply_tx.send(Err("pending ui_tree RPC limit reached".to_owned()));
            return false;
        }
        if let Some(prev) = self.ui_trees.insert(
            request_id,
            PendingUiTree {
                deadline,
                chunks: BTreeMap::new(),
                total_chunks: 1,
                buffered_bytes: 0,
                reply_tx,
            },
        ) {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(prev.buffered_bytes);
            let _ = prev
                .reply_tx
                .send(Err("duplicate ui_tree RPC request_id".to_owned()));
        }
        true
    }

    fn complete_control(
        &mut self,
        env: ControlEnvelope,
        now: Instant,
    ) -> Result<(), ControlEnvelope> {
        if let Some(entry) = self.control.remove(&env.request_id) {
            if now >= entry.deadline || entry.reply_tx.is_closed() {
                if !entry.reply_tx.is_closed() {
                    let _ = entry.reply_tx.send(Err("control RPC timed out".to_owned()));
                }
                self.reap_expired(now);
                return Ok(());
            }
            let _ = entry.reply_tx.send(Ok(env));
            self.reap_expired(now);
            Ok(())
        } else {
            self.reap_expired(now);
            Err(env)
        }
    }

    fn ingest_ui_tree_chunk(&mut self, request_id: u32, chunk: UiTreeChunk, now: Instant) {
        self.reap_expired(now);
        let Some(mut entry) = self.ui_trees.remove(&request_id) else {
            return;
        };
        if now >= entry.deadline || entry.reply_tx.is_closed() {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            if !entry.reply_tx.is_closed() {
                let _ = entry.reply_tx.send(Err("ui_tree RPC timed out".to_owned()));
            }
            return;
        }
        let total = chunk.total_chunks;
        if total == 0 || total > MAX_UI_TREE_CHUNKS || chunk.chunk_index >= total {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            let _ = entry
                .reply_tx
                .send(Err("invalid ui_tree chunk index or total_chunks".to_owned()));
            return;
        }
        if !entry.chunks.is_empty() && entry.total_chunks != total {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            let _ = entry
                .reply_tx
                .send(Err("inconsistent ui_tree total_chunks".to_owned()));
            return;
        }
        entry.total_chunks = total;
        let replaced_len = entry.chunks.get(&chunk.chunk_index).map_or(0, Vec::len);
        let incoming_len = chunk.json_chunk.len();
        let next_tree_bytes = entry
            .buffered_bytes
            .saturating_sub(replaced_len)
            .saturating_add(incoming_len);
        let next_total_bytes = self
            .ui_tree_cached_bytes
            .saturating_sub(replaced_len)
            .saturating_add(incoming_len);
        if next_tree_bytes > MAX_UI_TREE_BYTES || next_total_bytes > MAX_TOTAL_UI_TREE_CACHE_BYTES {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            let _ = entry.reply_tx.send(Err(
                "ui_tree response exceeded 2 MiB bounded cache limit".to_owned()
            ));
            return;
        }
        entry.buffered_bytes = next_tree_bytes;
        self.ui_tree_cached_bytes = next_total_bytes;
        entry.chunks.insert(chunk.chunk_index, chunk.json_chunk);

        if entry.chunks.len() as u32 >= entry.total_chunks {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            let mut merged = Vec::with_capacity(entry.buffered_bytes);
            for idx in 0..entry.total_chunks {
                if let Some(part) = entry.chunks.get(&idx) {
                    merged.extend_from_slice(part);
                } else {
                    let _ = entry
                        .reply_tx
                        .send(Err("incomplete ui_tree chunk sequence".to_owned()));
                    return;
                }
            }
            let _ = entry.reply_tx.send(Ok(merged));
        } else {
            self.ui_trees.insert(request_id, entry);
        }
    }

    fn fail_ui_tree(&mut self, request_id: u32, message: String, now: Instant) {
        self.reap_expired(now);
        if let Some(entry) = self.ui_trees.remove(&request_id) {
            self.ui_tree_cached_bytes = self
                .ui_tree_cached_bytes
                .saturating_sub(entry.buffered_bytes);
            if !entry.reply_tx.is_closed() {
                if now >= entry.deadline {
                    let _ = entry.reply_tx.send(Err("ui_tree RPC timed out".to_owned()));
                } else {
                    let _ = entry.reply_tx.send(Err(message));
                }
            }
        }
    }

    fn fail_all(&mut self, reason: &str) {
        for (_, entry) in std::mem::take(&mut self.control) {
            let _ = entry.reply_tx.send(Err(reason.to_owned()));
        }
        for (_, entry) in std::mem::take(&mut self.ui_trees) {
            let _ = entry.reply_tx.send(Err(reason.to_owned()));
        }
        self.ui_tree_cached_bytes = 0;
    }
}

async fn dispatch_control_rpc(
    pending: &mut PendingRpcTables,
    link: &mut ActiveLink,
    request_id: u32,
    deadline: Instant,
    envelope: ControlEnvelope,
    reply_tx: oneshot::Sender<Result<ControlEnvelope, String>>,
    now: Instant,
) -> Result<bool, String> {
    if !pending.insert_control(request_id, deadline, reply_tx, now) {
        return Ok(false);
    }
    let Ok(frame) = envelope.to_mux_frame(now_epoch_ms().saturating_mul(1000)) else {
        if let Some(entry) = pending.control.remove(&request_id) {
            let _ = entry
                .reply_tx
                .send(Err("failed to encode control RPC frame".to_owned()));
        }
        return Ok(false);
    };
    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    match tokio::time::timeout_at(tokio_deadline, link.send_mux_frame(&frame)).await {
        Ok(Ok(())) => Ok(true),
        Ok(Err(err)) => {
            if let Some(entry) = pending.control.remove(&request_id) {
                let _ = entry.reply_tx.send(Err(err.clone()));
            }
            Err(err)
        }
        Err(_) => {
            if let Some(entry) = pending.control.remove(&request_id) {
                let _ = entry.reply_tx.send(Err("control RPC timed out".to_owned()));
            }
            Err("control RPC send timed out".to_owned())
        }
    }
}

async fn dispatch_ui_tree_rpc(
    pending: &mut PendingRpcTables,
    link: &mut ActiveLink,
    request_id: u32,
    deadline: Instant,
    envelope: ControlEnvelope,
    reply_tx: oneshot::Sender<Result<Vec<u8>, String>>,
    now: Instant,
) -> Result<bool, String> {
    if !pending.insert_ui_tree(request_id, deadline, reply_tx, now) {
        return Ok(false);
    }
    let Ok(frame) = envelope.to_mux_frame(now_epoch_ms().saturating_mul(1000)) else {
        pending.fail_ui_tree(
            request_id,
            "failed to encode ui_tree RPC frame".to_owned(),
            now,
        );
        return Ok(false);
    };
    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    match tokio::time::timeout_at(tokio_deadline, link.send_mux_frame(&frame)).await {
        Ok(Ok(())) => Ok(true),
        Ok(Err(err)) => {
            pending.fail_ui_tree(request_id, err.clone(), Instant::now());
            Err(err)
        }
        Err(_) => {
            pending.fail_ui_tree(
                request_id,
                "ui_tree RPC timed out".to_owned(),
                Instant::now(),
            );
            Err("ui_tree RPC send timed out".to_owned())
        }
    }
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

    dev.advance_stream_epoch();
    handle.connection_epoch.fetch_add(1, Ordering::AcqRel);
    handle.input_epoch.store(conn_epoch, Ordering::Release);
    handle.connected.store(true, Ordering::Release);
    dev.stream_hub.notify_state_changed();
    *handle.link_kind.lock() = kind;
    let has_paired_wifi = tofu.get_peer(&dev.identity.serial).is_some();
    dev.set_active_transport(
        kind.as_str(),
        kind == AgentLinkKind::WifiNoiseIk || has_paired_wifi,
    );
    let summary = manager.summarize_device(dev);
    let stream_stats = dev.stream_stats_snapshot();
    dev.broadcast_json(&serde_json::json!({
        "type": "device_status",
        "device": summary,
        "stream_stats": stream_stats,
    }));

    // Immediately sync stream control state if viewers are already watching!
    let (v_pri, v_sec, want_aud) = dev.viewer_stream_requirements();
    let v_aud = want_aud && dev.live_capabilities.read().audio_loopback;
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
    let mut pending = PendingRpcTables::default();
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
                pending.reap_expired(Instant::now());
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
                if ping_seq.is_multiple_of(4) && dev.stream_hub.active_viewers() > 0 {
                    let stream_stats = dev.stream_stats_snapshot();
                    if stream_stats.inbound_frames_total > 0 || stream_stats.audio_inbound_frames_total > 0 {
                        dev.broadcast_json(&serde_json::json!({
                            "type": "stream_stats",
                            "device_id": dev.identity.device_id,
                            "stream_stats": stream_stats,
                        }));
                    }
                }
                if let Ok(pf) = ping.to_mux_frame(now_epoch_ms().saturating_mul(1000))
                    && link.send_mux_frame(&pf).await.is_err()
                {
                    break;
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    AgentOutboundCmd::Input { epoch, queued, frame } => {
                        if fresh_input(epoch, conn_epoch, queued) && link.send_mux_frame(&frame).await.is_err() {break;}
                    }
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
                    AgentOutboundCmd::ControlRpc { request_id, deadline, envelope, reply_tx } => {
                        if dispatch_control_rpc(
                            &mut pending,
                            link,
                            request_id,
                            deadline,
                            envelope,
                            reply_tx,
                            Instant::now(),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    AgentOutboundCmd::UiTreeRpc { request_id, deadline, envelope, reply_tx } => {
                        if dispatch_ui_tree_rpc(
                            &mut pending,
                            link,
                            request_id,
                            deadline,
                            envelope,
                            reply_tx,
                            Instant::now(),
                        )
                        .await
                        .is_err()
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
                        &mut pending,
                    );
                }
            }
        }
    }

    // Fail any in-flight RPCs honestly on disconnect.
    pending.fail_all("agent link disconnected");
    handle.input_epoch.store(0, Ordering::Release);
    handle.connected.store(false, Ordering::Release);
    while cmd_rx.try_recv().is_ok() {}
    dev.advance_stream_epoch();
    dev.stream_hub.notify_state_changed();
    handle.h264_stream_active.store(false, Ordering::Release);
    *handle.link_kind.lock() = AgentLinkKind::Disconnected;
    dev.set_h264_stream_active(false);
    dev.live_mse_muxer.lock().reset();
    dev.human_preview_mse_muxer.lock().reset();
    dev.reset_all_video_bridges();
    dev.reset_live_capabilities_on_disconnect();
    dev.set_active_transport("hdc_shell", false);
    let summary = manager.summarize_device(dev);
    let stream_stats = dev.stream_stats_snapshot();
    dev.broadcast_json(&serde_json::json!({
        "type": "device_status",
        "device": summary,
        "stream_stats": stream_stats,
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
    pending: &mut PendingRpcTables,
) {
    match frame.header.channel {
        ChannelId::Control => {
            let Ok(env) = ControlEnvelope::decode_bounded(&frame.payload) else {
                return;
            };
            let now = Instant::now();
            let env = match pending.complete_control(env, now) {
                Ok(()) => return,
                Err(env) => env,
            };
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
                            let stream_stats = dev.stream_stats_snapshot();
                            dev.broadcast_json(&serde_json::json!({
                                "type": "device_status",
                                "device": summary,
                                "stream_stats": stream_stats,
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
                    pending.ingest_ui_tree_chunk(env.request_id, chunk, Instant::now());
                }
                Some(control_envelope::Payload::ErrorReport(err)) => {
                    pending.fail_ui_tree(env.request_id, err.message, Instant::now());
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
            dev.ingest_inbound_audio_frame(frame);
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
                dev.ingest_log(
                    frame.header.pts_us,
                    entry,
                    "device_mono",
                    frame.encode().ok().map(Bytes::from),
                );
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
    manager.apply_agent_capabilities_manifest(dev, caps);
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

#[cfg(test)]
mod deployment_tests {
    use super::Deployment;
    #[test]
    fn incomplete_installations_retry_until_confirmed() {
        let desired = "VER=2:main:ext:auto";
        for (sent, timed_out, chmod, started) in [
            (false, false, true, true),
            (true, true, true, true),
            (true, false, false, true),
            (true, false, true, false),
        ] {
            let mut receipt = "AGENT_UP\nVER=2:main:ext:auto-old".to_owned();
            let mut attempts = 0;
            for retry in [false, true, true] {
                if Deployment::matches(&receipt, desired) {
                    continue;
                }
                attempts += 1;
                let deployed = Deployment {
                    main_installed: true,
                    extension_installed: retry || (sent && !timed_out && chmod),
                    active: retry || started,
                };
                receipt = if deployed.confirmed() {
                    format!("AGENT_UP\n{desired}")
                } else {
                    "AGENT_UP\nVER_NONE".into()
                };
                assert_eq!(Deployment::matches(&receipt, desired), retry);
            }
            assert_eq!(attempts, 2);
        }
    }
}

#[tokio::test]
async fn partial_record_survives_selection_and_inputs_expire() {
    let (mut tx, mut rx) = tokio::io::duplex(32);
    let mut pending = Vec::new();
    for part in [&[0u8][..], &[3, 7][..]] {
        tx.write_all(part).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                read_record(&mut rx, &mut pending)
            )
            .await
            .is_err()
        );
    }
    tx.write_all(&[8, 9, 0, 1, 10]).await.unwrap();
    assert_eq!(read_record(&mut rx, &mut pending).await.unwrap(), [7, 8, 9]);
    assert_eq!(read_record(&mut rx, &mut pending).await.unwrap(), [10]);
    assert!(fresh_input(1, 1, Instant::now()));
    assert!(!fresh_input(1, 2, Instant::now()));
    assert!(!fresh_input(2, 2, Instant::now() - Duration::from_secs(1)));
}

#[tokio::test]
async fn wifi_noise_fragmented_records_survive_concurrent_select_cancellation() {
    use uniodeck_proto::{NoiseResponder, SessionCommitTracker, TofuAllowlist};

    let host_secret = StaticSecret::from([0x11u8; 32]);
    let host_pub = PublicKey::from(&host_secret).to_bytes();
    let dev_secret = StaticSecret::from([0x22u8; 32]);
    let dev_pub = PublicKey::from(&dev_secret).to_bytes();

    let mut initiator = NoiseInitiator::new(host_secret.as_bytes(), &dev_pub).unwrap();
    let hs = HandshakePayload::new(7, "sess_cancel_safety").unwrap();
    let msg1_framed = initiator.write_msg1_framed(&hs).unwrap();
    let allowlist = TofuAllowlist::from_pubkeys([host_pub]).unwrap();
    let mut responder = NoiseResponder::new(dev_secret.as_bytes()).unwrap();
    let _verified = responder
        .read_msg1_framed(&msg1_framed, &allowlist)
        .unwrap();
    let (msg2, pending_resp) = responder.write_msg2().unwrap();
    let mut init_rx = initiator.read_msg2(&msg2).unwrap();
    let first_ct = init_rx.encrypt_message(b"commit").unwrap();
    let mut tracker = SessionCommitTracker::new();
    let (_pt0, mut resp_tx) = pending_resp
        .decrypt_first_and_commit(&first_ct, &mut tracker, None, None)
        .unwrap();

    let (mut writer, mut reader) = tokio::io::duplex(256);
    let expected_messages: Vec<Vec<u8>> = (0..12)
        .map(|i| vec![(i as u8).wrapping_mul(17).wrapping_add(3); 300 + i * 37])
        .collect();
    let to_send: Vec<Vec<u8>> = expected_messages
        .iter()
        .map(|pt| {
            let ct = resp_tx.encrypt_message(pt).unwrap();
            let mut framed = Vec::with_capacity(2 + ct.len());
            framed.extend_from_slice(&u16::try_from(ct.len()).unwrap().to_be_bytes());
            framed.extend_from_slice(&ct);
            framed
        })
        .collect();

    let producer = tokio::spawn(async move {
        for framed in to_send {
            for piece in framed.chunks(5) {
                writer.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });

    let mut pending = Vec::new();
    let mut decoded = Vec::new();
    let mut cancel_ticks = tokio::time::interval(Duration::from_millis(2));
    let mut cancellations = 0usize;
    while decoded.len() < expected_messages.len() {
        tokio::select! {
            _ = cancel_ticks.tick() => {
                cancellations += 1;
            }
            rec = read_record(&mut reader, &mut pending) => {
                let ct = rec.expect("fragmented Noise record must survive cancellation");
                let pt = init_rx.decrypt_message(&ct).expect("Noise decrypt must stay aligned");
                decoded.push(pt);
            }
        }
    }
    producer.await.unwrap();
    assert!(
        cancellations > 0,
        "expected select! cancellations during fragmented reads"
    );
    assert_eq!(decoded, expected_messages);
}

#[test]
fn pending_rpc_tables_reap_expired_entries_and_enforce_2mib_ui_tree_cache_cap() {
    let mut tables = PendingRpcTables::default();
    let t0 = Instant::now();

    // 1. Control RPC expires and is reaped on deadline.
    let (ctrl_tx, mut ctrl_rx) = oneshot::channel();
    assert!(tables.insert_control(10, t0 + Duration::from_secs(5), ctrl_tx, t0));
    assert_eq!(tables.control.len(), 1);
    let (rc, ru) = tables.reap_expired(t0 + Duration::from_secs(6));
    assert_eq!((rc, ru), (1, 0));
    assert!(tables.control.is_empty());
    assert!(ctrl_rx.try_recv().unwrap().is_err());

    // 2. Partial UI tree chunks are reaped on timeout and cached bytes drop back to zero.
    let (ui_tx, mut ui_rx) = oneshot::channel();
    assert!(tables.insert_ui_tree(20, t0 + Duration::from_secs(10), ui_tx, t0));
    tables.ingest_ui_tree_chunk(
        20,
        UiTreeChunk {
            chunk_index: 0,
            total_chunks: 4,
            json_chunk: vec![b'a'; 512 * 1024],
            is_request: false,
        },
        t0 + Duration::from_secs(1),
    );
    assert_eq!(tables.ui_tree_cached_bytes, 512 * 1024);
    let (rc2, ru2) = tables.reap_expired(t0 + Duration::from_secs(11));
    assert_eq!((rc2, ru2), (0, 1));
    assert_eq!(tables.ui_tree_cached_bytes, 0);
    assert!(tables.ui_trees.is_empty());
    assert!(ui_rx.try_recv().unwrap().is_err());

    // 3. Combined in-flight UI tree cache strictly enforces the 2 MiB global cap and frees memory on rejection.
    let (u1_tx, _u1_rx) = oneshot::channel();
    let (u2_tx, mut u2_rx) = oneshot::channel();
    assert!(tables.insert_ui_tree(30, t0 + Duration::from_secs(30), u1_tx, t0));
    assert!(tables.insert_ui_tree(31, t0 + Duration::from_secs(30), u2_tx, t0));
    tables.ingest_ui_tree_chunk(
        30,
        UiTreeChunk {
            chunk_index: 0,
            total_chunks: 2,
            json_chunk: vec![b'x'; 1500 * 1024],
            is_request: false,
        },
        t0,
    );
    assert_eq!(tables.ui_tree_cached_bytes, 1500 * 1024);
    tables.ingest_ui_tree_chunk(
        31,
        UiTreeChunk {
            chunk_index: 0,
            total_chunks: 2,
            json_chunk: vec![b'y'; 700 * 1024],
            is_request: false,
        },
        t0,
    );
    assert!(
        u2_rx.try_recv().unwrap().unwrap_err().contains("2 MiB"),
        "second tree pushing cache past 2 MiB must fail closed"
    );
    assert_eq!(tables.ui_tree_cached_bytes, 1500 * 1024);
    assert!(!tables.ui_trees.contains_key(&31));
}

#[tokio::test]
async fn rpc_unified_deadline_bounds_backlogged_send_and_rejects_expired_or_cancelled_requests() {
    // 1. Unified timeout_at(deadline, ...) bounds `.send().await` when the outbound queue is full.
    let (handle, _rx_held) = AgentSessionHandle::new_for_test_with_channel_cap(1);
    assert!(handle.request_idr(0), "fill single outbound queue slot");

    let t0 = Instant::now();
    let err_utf8 = handle
        .commit_utf8_text_with_timeout("hello", true, Duration::from_millis(60))
        .await
        .expect_err("full outbound queue must time out under unified deadline");
    assert!(
        err_utf8.contains("timed out"),
        "unexpected error: {err_utf8}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(400),
        "send must not stall past unified deadline: {:?}",
        t0.elapsed()
    );

    let err_clip = handle
        .clipboard_sync_with_timeout(true, Some("abc"), Duration::from_millis(60))
        .await
        .expect_err("clipboard_sync must time out under unified deadline");
    assert!(err_clip.contains("timed out"));

    let err_ui = handle
        .request_ui_tree_with_timeout(Duration::from_millis(60))
        .await
        .expect_err("request_ui_tree must time out under unified deadline");
    assert!(err_ui.contains("timed out"));

    // 2. Backlogged expired / cancelled RPCs are rejected before table insertion and NEVER sent on wire.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let accept_task = tokio::spawn(async move { listener.accept().await.expect("accept").0 });
    let client = TcpStream::connect(addr).await.expect("connect");
    let mut server = accept_task.await.expect("join accept");
    let mut link = ActiveLink::Plain(client);
    let mut pending = PendingRpcTables::default();
    let now = Instant::now();

    // Expired control RPC
    let (exp_ctrl_tx, mut exp_ctrl_rx) = oneshot::channel();
    let sent_exp_ctrl = dispatch_control_rpc(
        &mut pending,
        &mut link,
        501,
        now - Duration::from_millis(1),
        ControlEnvelope::clipboard_sync(
            501,
            ClipboardSync {
                is_set: false,
                text: String::new(),
                ok: false,
            },
        ),
        exp_ctrl_tx,
        now,
    )
    .await
    .expect("dispatch expired control");
    assert!(!sent_exp_ctrl);
    assert!(
        exp_ctrl_rx
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("timed out")
    );

    // Cancelled control RPC (receiver dropped)
    let (can_ctrl_tx, can_ctrl_rx) = oneshot::channel();
    drop(can_ctrl_rx);
    let sent_can_ctrl = dispatch_control_rpc(
        &mut pending,
        &mut link,
        502,
        now + Duration::from_secs(5),
        ControlEnvelope::clipboard_sync(
            502,
            ClipboardSync {
                is_set: false,
                text: String::new(),
                ok: false,
            },
        ),
        can_ctrl_tx,
        now,
    )
    .await
    .expect("dispatch cancelled control");
    assert!(!sent_can_ctrl);

    // Expired UI tree RPC
    let (exp_ui_tx, mut exp_ui_rx) = oneshot::channel();
    let sent_exp_ui = dispatch_ui_tree_rpc(
        &mut pending,
        &mut link,
        503,
        now,
        ControlEnvelope::ui_tree_chunk(
            503,
            UiTreeChunk {
                chunk_index: 0,
                total_chunks: 1,
                json_chunk: Vec::new(),
                is_request: true,
            },
        ),
        exp_ui_tx,
        now,
    )
    .await
    .expect("dispatch expired ui_tree");
    assert!(!sent_exp_ui);
    assert!(
        exp_ui_rx
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("timed out")
    );

    // Cancelled UI tree RPC
    let (can_ui_tx, can_ui_rx) = oneshot::channel();
    drop(can_ui_rx);
    let sent_can_ui = dispatch_ui_tree_rpc(
        &mut pending,
        &mut link,
        504,
        now + Duration::from_secs(10),
        ControlEnvelope::ui_tree_chunk(
            504,
            UiTreeChunk {
                chunk_index: 0,
                total_chunks: 1,
                json_chunk: Vec::new(),
                is_request: true,
            },
        ),
        can_ui_tx,
        now,
    )
    .await
    .expect("dispatch cancelled ui_tree");
    assert!(!sent_can_ui);
    assert!(pending.control.is_empty());
    assert!(pending.ui_trees.is_empty());

    // Valid non-expired control RPC (req_id = 505) MUST be inserted and transmitted.
    let (ok_tx, mut ok_rx) = oneshot::channel();
    let ok_deadline = now + Duration::from_secs(2);
    let sent_ok = dispatch_control_rpc(
        &mut pending,
        &mut link,
        505,
        ok_deadline,
        ControlEnvelope::clipboard_sync(
            505,
            ClipboardSync {
                is_set: false,
                text: String::new(),
                ok: false,
            },
        ),
        ok_tx,
        now,
    )
    .await
    .expect("dispatch valid control");
    assert!(sent_ok);
    assert_eq!(pending.control.len(), 1);

    // Peer socket MUST receive ONLY request 505 (zero bytes from 501..504).
    let mut rx_buf = BytesMut::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(1), server.read(&mut chunk))
        .await
        .expect("read timeout")
        .expect("read ok");
    rx_buf.extend_from_slice(&chunk[..n]);
    let frame = try_pop_mux_frame(&mut rx_buf).expect("must decode exactly one mux frame");
    let env = ControlEnvelope::decode_bounded(&frame.payload).expect("decode control");
    assert_eq!(env.request_id, 505);
    assert!(try_pop_mux_frame(&mut rx_buf).is_none());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), server.read(&mut chunk))
            .await
            .is_err(),
        "no additional frames may be transmitted for expired/cancelled RPCs"
    );

    // 3. Response arriving after entry deadline MUST be discarded (never delivered as Ok).
    let late_reply = ControlEnvelope::clipboard_sync(
        505,
        ClipboardSync {
            is_set: false,
            text: "late-secret".to_owned(),
            ok: true,
        },
    );
    assert!(
        pending
            .complete_control(late_reply, ok_deadline + Duration::from_millis(1))
            .is_ok()
    );
    assert!(pending.control.is_empty());
    assert!(
        ok_rx.try_recv().unwrap().unwrap_err().contains("timed out"),
        "expired response must fail with timeout instead of returning Ok"
    );

    // 4. Late UI tree chunk arriving past entry deadline MUST also be discarded with zero leak.
    let (ui_late_tx, mut ui_late_rx) = oneshot::channel();
    let ui_dl = now + Duration::from_secs(1);
    assert!(pending.insert_ui_tree(506, ui_dl, ui_late_tx, now));
    pending.ingest_ui_tree_chunk(
        506,
        UiTreeChunk {
            chunk_index: 0,
            total_chunks: 1,
            json_chunk: b"{\"late\":true}".to_vec(),
            is_request: false,
        },
        ui_dl + Duration::from_millis(1),
    );
    assert!(pending.ui_trees.is_empty());
    assert_eq!(pending.ui_tree_cached_bytes, 0);
    assert!(
        ui_late_rx
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("timed out"),
        "expired ui_tree chunk must fail with timeout instead of returning Ok"
    );
}

#[tokio::test]
async fn shutdown_all_agents_runs_in_parallel_under_shared_deadline() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".build_tmp")
        .join("test-parallel-shutdown");
    fs::create_dir_all(&base).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("par_shut_")
        .tempdir_in(&base)
        .unwrap();
    let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
    let mgr = DeviceManager::new_live_dev(
        dir.path().to_path_buf(),
        tokens,
        Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
        uniodeck_core::LeaseGateConfig::default(),
        None,
    )
    .unwrap();

    for i in 0..3 {
        let dev = mgr
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: format!("MOCKPAR-{i}"),
                serial: format!("MOCKPAR-{i}"),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();
        let (done_tx, mut done_rx) = watch::channel(false);
        let jh = tokio::spawn(async move {
            let _ = done_rx.changed().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        });
        let (handle, mut local_rx) = AgentSessionHandle::new_for_test_with_task(jh);
        tokio::spawn(async move {
            let _ = local_rx.changed().await;
            let _ = done_tx.send(true);
        });
        dev.try_set_agent_session(handle).unwrap();
    }

    let started = Instant::now();
    mgr.shutdown_all_agents_and_wait_with_timeout(Duration::from_secs(2))
        .await;
    let elapsed = started.elapsed();
    // Serial 3 * 250ms = 750ms+; parallel finishes in ~250ms.
    assert!(
        elapsed < Duration::from_millis(600),
        "expected parallel shutdown (<600ms), took {elapsed:?}"
    );
}
