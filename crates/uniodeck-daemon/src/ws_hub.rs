//! WebSocket endpoint (`/ws/v1/devices/{id}`) with exact-port `Origin` validation,
//! mandatory 2-second first-frame JSON authentication, strict `spectator`/lock input blocking,
//! bidirectional JSON notifications + 16-byte `mux-frame-v1` binary multiplexing, and automatic
//! `LeaseGate` human WebSocket heartbeat refresh.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use uniodeck_adapters::ExternalLeaseSnapshot;
use uniodeck_core::{CallerAuth, LeaseGateState, PhysicalDisplayHealthSnapshot};
use uniodeck_proto::{ChannelId, DisplayId, FrameFlags, InputEvent, MUX_MAGIC, MuxFrame};

use crate::AppState;
use crate::auth::{ApiError, AuthenticatedCaller, authenticate_token, validate_origin_header};
use crate::device_manager::{
    BroadcastVideoFormat, CapabilityManifestDto, ManagedDevice, PrivacyStateDto,
    TelemetrySnapshotDto, VideoStreamStatsDto, WsBroadcastEvent,
};
use crate::live_streamer::ViewerSubscriptionGuard;

/// Mandatory first-frame JSON authentication deadline (`2000 ms`).
pub const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(2);

/// Periodic server-initiated WebSocket `Ping` interval (`20 s`).
pub const WS_SERVER_PING_INTERVAL: Duration = Duration::from_secs(20);

/// Per-frame WebSocket write deadline before a stalled slow consumer is disconnected (`5 s`).
pub const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded per-event deadline for offloaded physical fallback `CH_INPUT` / `request_idr` dispatch (`5 s`).
const WS_INPUT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);

const WS_CONTROL_QUEUE_CAP: usize = 64;
const WS_LOG_QUEUE_CAP: usize = 32;
const WS_AUDIO_QUEUE_CAP: usize = 32;
const WS_VIDEO_QUEUE_CAP: usize = 4;
const WS_INPUT_QUEUE_CAP: usize = 32;

struct QueuedVideoFrame {
    msg: Message,
    channel: ChannelId,
    is_keyframe: bool,
    reference_dependent: bool,
    video_epoch: u64,
    secondary_epoch: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct VideoPushOutcome {
    primary_needs_idr: bool,
    secondary_needs_idr: bool,
}

fn purge_orphaned_non_keyframes_for_channel(
    q: &mut VecDeque<QueuedVideoFrame>,
    target_ch: ChannelId,
) {
    let mut seen_keyframe = false;
    q.retain(|item| {
        if item.channel != target_ch || !item.reference_dependent {
            return true;
        }
        if seen_keyframe {
            return true;
        }
        if item.is_keyframe {
            seen_keyframe = true;
            true
        } else {
            false
        }
    });
}

fn has_intact_idr_for_channel(q: &VecDeque<QueuedVideoFrame>, target_ch: ChannelId) -> bool {
    q.iter()
        .any(|item| item.channel == target_ch && item.reference_dependent && item.is_keyframe)
}

struct VideoOutboundQueue {
    frames: Mutex<VecDeque<QueuedVideoFrame>>,
    notify: Notify,
    cap: usize,
    video_epoch: AtomicU64,
    secondary_video_epoch: AtomicU64,
}

impl VideoOutboundQueue {
    fn new(cap: usize) -> Self {
        Self {
            frames: Mutex::new(VecDeque::with_capacity(cap)),
            notify: Notify::new(),
            cap: cap.max(1),
            video_epoch: AtomicU64::new(1),
            secondary_video_epoch: AtomicU64::new(1),
        }
    }

    fn current_video_epoch(&self) -> u64 {
        self.video_epoch.load(Ordering::Acquire)
    }

    fn current_secondary_epoch(&self) -> u64 {
        self.secondary_video_epoch.load(Ordering::Acquire)
    }

    /// Atomically advances the video media epoch and clears all queued frames so no pre-switch
    /// frame can ever be emitted after a subsequent control acknowledgement or privacy curtain.
    fn invalidate_all(&self) -> u64 {
        let mut q = self.frames.lock();
        let next = self
            .video_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        q.clear();
        next
    }

    /// Atomically advances the secondary-display video epoch and purges queued secondary frames
    /// without disrupting the primary video stream.
    fn invalidate_secondary(&self) -> u64 {
        let mut q = self.frames.lock();
        let next = self
            .secondary_video_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        q.retain(|f| f.channel != ChannelId::VideoSecondary);
        next
    }

    /// Enqueues a video frame (either independent intra-coded JPEG/YUV or inter-frame-dependent
    /// H.264/fMP4). Whenever a full queue evicts a reference-dependent frame on a channel, every
    /// subsequent non-keyframe on that channel preceding a surviving IDR anchor is purged so no
    /// orphaned P-frames are ever sent; returns per-channel IDR resync flags.
    fn push_video(
        &self,
        channel: ChannelId,
        msg: Message,
        is_keyframe: bool,
        reference_dependent: bool,
    ) -> VideoPushOutcome {
        let mut q = self.frames.lock();
        let video_epoch = self.video_epoch.load(Ordering::Acquire);
        let secondary_epoch = if channel == ChannelId::VideoSecondary {
            Some(self.secondary_video_epoch.load(Ordering::Acquire))
        } else {
            None
        };

        let mut evicted_primary_ref = false;
        let mut evicted_secondary_ref = false;

        while q.len() >= self.cap {
            if let Some(evicted) = q.pop_front()
                && evicted.reference_dependent
            {
                if evicted.channel == ChannelId::VideoSecondary {
                    evicted_secondary_ref = true;
                } else {
                    evicted_primary_ref = true;
                }
                purge_orphaned_non_keyframes_for_channel(&mut q, evicted.channel);
            }
        }

        let evicted_incoming_ch = if channel == ChannelId::VideoSecondary {
            evicted_secondary_ref
        } else {
            evicted_primary_ref
        };
        let drop_incoming_orphan = reference_dependent
            && !is_keyframe
            && evicted_incoming_ch
            && !has_intact_idr_for_channel(&q, channel);

        if !drop_incoming_orphan {
            q.push_back(QueuedVideoFrame {
                msg,
                channel,
                is_keyframe: if reference_dependent {
                    is_keyframe
                } else {
                    true
                },
                reference_dependent,
                video_epoch,
                secondary_epoch,
            });
            self.notify.notify_one();
        }

        let outcome = VideoPushOutcome {
            primary_needs_idr: evicted_primary_ref
                && !has_intact_idr_for_channel(&q, ChannelId::VideoPrimary),
            secondary_needs_idr: evicted_secondary_ref
                && !has_intact_idr_for_channel(&q, ChannelId::VideoSecondary),
        };
        drop(q);
        outcome
    }

    fn pop_valid(&self) -> Option<(Message, u64, Option<u64>)> {
        let mut q = self.frames.lock();
        let cur_v = self.video_epoch.load(Ordering::Acquire);
        let cur_s = self.secondary_video_epoch.load(Ordering::Acquire);
        while let Some(item) = q.pop_front() {
            if item.video_epoch != cur_v {
                continue;
            }
            if item.secondary_epoch.is_some_and(|ep| ep != cur_s) {
                continue;
            }
            return Some((item.msg, item.video_epoch, item.secondary_epoch));
        }
        None
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

struct QueuedAudioFrame {
    msg: Message,
    epoch: u64,
}

struct AudioOutboundQueue {
    frames: Mutex<VecDeque<QueuedAudioFrame>>,
    notify: Notify,
    cap: usize,
    epoch: AtomicU64,
}

impl AudioOutboundQueue {
    fn new(cap: usize) -> Self {
        Self {
            frames: Mutex::new(VecDeque::with_capacity(cap)),
            notify: Notify::new(),
            cap: cap.max(1),
            epoch: AtomicU64::new(1),
        }
    }

    fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn invalidate(&self) -> u64 {
        let mut q = self.frames.lock();
        let next = self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        q.clear();
        next
    }

    fn push_drop_oldest(&self, msg: Message) {
        let mut q = self.frames.lock();
        let epoch = self.epoch.load(Ordering::Acquire);
        while q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(QueuedAudioFrame { msg, epoch });
        drop(q);
        self.notify.notify_one();
    }

    fn pop_valid(&self) -> Option<(Message, u64)> {
        let mut q = self.frames.lock();
        let cur = self.epoch.load(Ordering::Acquire);
        while let Some(item) = q.pop_front() {
            if item.epoch == cur {
                return Some((item.msg, item.epoch));
            }
        }
        None
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

#[derive(Clone)]
struct WsOutboundWriter {
    control_tx: mpsc::Sender<Message>,
    log_tx: mpsc::Sender<Message>,
    video_queue: Arc<VideoOutboundQueue>,
    audio_queue: Arc<AudioOutboundQueue>,
}

impl WsOutboundWriter {
    fn send_control(&self, msg: Message) -> bool {
        self.control_tx.try_send(msg).is_ok()
    }

    fn invalidate_video(&self) {
        let _ = self.video_queue.invalidate_all();
    }

    fn invalidate_secondary_video(&self) {
        let _ = self.video_queue.invalidate_secondary();
    }

    fn invalidate_audio(&self) {
        let _ = self.audio_queue.invalidate();
    }

    fn send_privacy_blank(&self, msg: Message) -> bool {
        // Atomically bump video epoch and clear queued frames before emitting privacy curtain.
        self.invalidate_video();
        self.send_control(msg)
    }

    fn send_video(
        &self,
        channel: ChannelId,
        msg: Message,
        is_keyframe: bool,
        reference_dependent: bool,
    ) -> VideoPushOutcome {
        self.video_queue
            .push_video(channel, msg, is_keyframe, reference_dependent)
    }

    /// Best-effort non-blocking enqueue for audio frames. Returns `Err(true)` if the writer task
    /// has already exited.
    fn send_audio(&self, msg: Message) -> Result<(), bool> {
        if self.control_tx.is_closed() {
            return Err(true);
        }
        self.audio_queue.push_drop_oldest(msg);
        Ok(())
    }

    /// Best-effort non-blocking enqueue for auxiliary log frames. Returns `Err(true)` if
    /// the writer task is closed, or `Err(false)` if full (frame dropped without blocking input).
    fn send_log(&self, msg: Message) -> Result<(), bool> {
        match self.log_tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(false),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(true),
        }
    }
}

enum WriterNextItem {
    Control(Message),
    Video(Message, u64, Option<u64>),
    Audio(Message, u64),
    Log(Message),
}

fn spawn_ws_writer(
    mut ws_sink: SplitSink<WebSocket, Message>,
    mut control_rx: mpsc::Receiver<Message>,
    mut log_rx: mpsc::Receiver<Message>,
    video_queue: Arc<VideoOutboundQueue>,
    audio_queue: Arc<AudioOutboundQueue>,
    send_timeout: Duration,
    writer_done_tx: watch::Sender<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let next_item = if let Ok(msg) = control_rx.try_recv() {
                Some(WriterNextItem::Control(msg))
            } else if let Some((msg, vep, sep)) = video_queue.pop_valid() {
                Some(WriterNextItem::Video(msg, vep, sep))
            } else if let Some((msg, aep)) = audio_queue.pop_valid() {
                Some(WriterNextItem::Audio(msg, aep))
            } else if let Ok(msg) = log_rx.try_recv() {
                Some(WriterNextItem::Log(msg))
            } else {
                let v_notified = video_queue.notified();
                let a_notified = audio_queue.notified();
                tokio::pin!(v_notified);
                tokio::pin!(a_notified);
                v_notified.as_mut().enable();
                a_notified.as_mut().enable();
                if let Some((msg, vep, sep)) = video_queue.pop_valid() {
                    Some(WriterNextItem::Video(msg, vep, sep))
                } else if let Some((msg, aep)) = audio_queue.pop_valid() {
                    Some(WriterNextItem::Audio(msg, aep))
                } else {
                    tokio::select! {
                        biased;
                        msg = control_rx.recv() => msg.map(WriterNextItem::Control),
                        _ = &mut v_notified => {
                            if let Some((msg, vep, sep)) = video_queue.pop_valid() {
                                Some(WriterNextItem::Video(msg, vep, sep))
                            } else {
                                continue;
                            }
                        }
                        _ = &mut a_notified => {
                            if let Some((msg, aep)) = audio_queue.pop_valid() {
                                Some(WriterNextItem::Audio(msg, aep))
                            } else {
                                continue;
                            }
                        }
                        msg = log_rx.recv() => msg.map(WriterNextItem::Log),
                    }
                }
            };
            let Some(item) = next_item else {
                break;
            };
            let msg = match item {
                WriterNextItem::Control(m) | WriterNextItem::Log(m) => m,
                WriterNextItem::Video(m, vep, sep) => {
                    if vep != video_queue.current_video_epoch()
                        || sep.is_some_and(|s| s != video_queue.current_secondary_epoch())
                    {
                        continue;
                    }
                    m
                }
                WriterNextItem::Audio(m, aep) => {
                    if aep != audio_queue.current_epoch() {
                        continue;
                    }
                    m
                }
            };
            let send_res = tokio::time::timeout(send_timeout, ws_sink.send(msg)).await;
            if !matches!(send_res, Ok(Ok(()))) {
                break;
            }
        }
        let _ = writer_done_tx.send(true);
    })
}

struct QueuedWsInput {
    input_event: InputEvent,
    pts_us: u64,
    is_human: bool,
}

fn spawn_ws_input_worker(
    mut input_rx: mpsc::Receiver<QueuedWsInput>,
    device: Arc<ManagedDevice>,
    gate: Arc<uniodeck_core::LeaseGate>,
    outbound: WsOutboundWriter,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(item) = input_rx.recv().await {
            match tokio::time::timeout(
                WS_INPUT_DISPATCH_TIMEOUT,
                device.dispatch_input_event(&item.input_event),
            )
            .await
            {
                Ok(Ok(_)) => {
                    if item.is_human {
                        let blanked = device.privacy_state.read().blanked;
                        gate.record_human_input(blanked);
                    }
                    let ack = serde_json::json!({
                        "type": "input_ack",
                        "pts_us": item.pts_us,
                    });
                    if !outbound.send_control(Message::Text(ack.to_string().into())) {
                        break;
                    }
                }
                Ok(Err(err)) => {
                    send_ws_error_outbound(
                        &outbound,
                        "error",
                        "ERR_INPUT_DISPATCH",
                        err.to_string(),
                    );
                }
                Err(_) => {
                    send_ws_error_outbound(
                        &outbound,
                        "error",
                        "ERR_INPUT_TIMEOUT",
                        format!(
                            "Input dispatch timed out after {} ms",
                            WS_INPUT_DISPATCH_TIMEOUT.as_millis()
                        ),
                    );
                }
            }
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsRole {
    Control,
    Spectator,
}

#[derive(Deserialize)]
struct WsAuthFrame {
    #[serde(rename = "type")]
    msg_type: String,
    token: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    codecs: Vec<String>,
    #[serde(default)]
    log_events: bool,
    #[serde(default)]
    caller_session_id: Option<String>,
    #[serde(default)]
    lockscreen_preview: Option<bool>,
}

impl std::fmt::Debug for WsAuthFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsAuthFrame")
            .field("msg_type", &self.msg_type)
            .field("token", &"[REDACTED]")
            .field("role", &self.role)
            .field("codecs", &self.codecs)
            .field("caller_session_id", &self.caller_session_id)
            .field("lockscreen_preview", &self.lockscreen_preview)
            .finish()
    }
}

fn default_role() -> String {
    "spectator".to_owned()
}

#[derive(Debug, Serialize)]
struct WsAuthOkFrame {
    #[serde(rename = "type")]
    msg_type: &'static str,
    negotiated_video: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    codec: Option<String>,
    gate_state: LeaseGateState,
    external_lease: ExternalLeaseSnapshot,
    capabilities: CapabilityManifestDto,
    privacy_state: PrivacyStateDto,
    telemetry: TelemetrySnapshotDto,
    stream_source: &'static str,
    lockscreen_preview: bool,
    physical_display_health: PhysicalDisplayHealthSnapshot,
    physical_stall_detected: bool,
    stream_stats: VideoStreamStatsDto,
}

#[derive(Debug)]
struct ViewerVideoState {
    active_mode: &'static str,
    active_codec_mime: Option<String>,
    mse_init_sent: bool,
    mse_awaiting_keyframe: bool,
    mse_last_human_preview: Option<bool>,
    raw_nal_awaiting_keyframe: bool,
    raw_nal_secondary_awaiting_keyframe: bool,
    mjpeg_h264_announced_source: Option<&'static str>,
    yuv_h264_announced_source: Option<&'static str>,
}

impl ViewerVideoState {
    fn new(initial_mode: &'static str, initial_codec_mime: Option<String>) -> Self {
        Self {
            active_mode: initial_mode,
            active_codec_mime: initial_codec_mime,
            mse_init_sent: false,
            mse_awaiting_keyframe: true,
            mse_last_human_preview: None,
            raw_nal_awaiting_keyframe: true,
            raw_nal_secondary_awaiting_keyframe: true,
            mjpeg_h264_announced_source: None,
            yuv_h264_announced_source: None,
        }
    }

    fn reset_mse_sync(&mut self) {
        self.mse_init_sent = false;
        self.mse_awaiting_keyframe = true;
        self.mse_last_human_preview = None;
        self.raw_nal_awaiting_keyframe = true;
        self.raw_nal_secondary_awaiting_keyframe = true;
    }
}

fn apply_video_push_outcome(
    viewer_state: &mut ViewerVideoState,
    device: &ManagedDevice,
    outcome: VideoPushOutcome,
) {
    if outcome.primary_needs_idr {
        viewer_state.raw_nal_awaiting_keyframe = true;
        viewer_state.mse_awaiting_keyframe = true;
        if let Some(agent) = device.agent_session() {
            let _ = agent.request_idr(0);
        }
    }
    if outcome.secondary_needs_idr {
        viewer_state.raw_nal_secondary_awaiting_keyframe = true;
        if let Some(agent) = device.agent_session() {
            let _ = agent.request_idr(1);
        }
    }
}

fn is_privacy_blank_mux_wire(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == MUX_MAGIC && (bytes[3] & FrameFlags::PRIVACY_BLANK.bits()) != 0
}

fn encode_init_mux_frame(channel: ChannelId, pts_us: u64, init_bytes: &[u8]) -> Option<Bytes> {
    let frame = MuxFrame::new(channel, FrameFlags::KEYFRAME, pts_us, init_bytes.to_vec()).ok()?;
    let wire = frame.encode().ok()?;
    Some(Bytes::from(wire))
}

fn send_stream_mode_json(
    outbound: &WsOutboundWriter,
    negotiated_video: &'static str,
    codec: Option<&str>,
    source: &'static str,
) -> bool {
    let payload = if let Some(mime) = codec {
        serde_json::json!({
            "type": "stream_mode",
            "negotiated_video": negotiated_video,
            "codec": mime,
            "source": source,
        })
    } else {
        serde_json::json!({
            "type": "stream_mode",
            "negotiated_video": negotiated_video,
            "source": source,
        })
    };
    outbound.send_control(Message::Text(payload.to_string().into()))
}

#[derive(Debug, Serialize)]
struct WsErrorFrame {
    #[serde(rename = "type")]
    msg_type: &'static str,
    code: &'static str,
    message: String,
}

/// Axum handler for `GET /ws/v1/devices/{id}`.
///
/// Validates exact `Origin` BEFORE upgrading so cross-port loopback origins receive HTTP 403.
pub async fn ws_device_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ApiError> {
    validate_origin_header(&headers, &state.origin_allowlist)?;
    let device = state.devices.get_device(&device_id).map_err(|_| {
        ApiError::not_found(
            "ERR_DEVICE_NOT_FOUND",
            format!("device '{device_id}' not found"),
        )
    })?;

    Ok(ws
        .max_frame_size(8 * 1024 * 1024)
        .max_message_size(8 * 1024 * 1024)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, device)))
}

async fn handle_ws_connection(socket: WebSocket, state: Arc<AppState>, device: Arc<ManagedDevice>) {
    handle_ws_connection_with_send_timeout(socket, state, device, WS_SEND_TIMEOUT).await;
}

async fn handle_ws_connection_with_send_timeout(
    mut socket: WebSocket,
    state: Arc<AppState>,
    device: Arc<ManagedDevice>,
    send_timeout: Duration,
) {
    let _ws_guard = state.devices.ws_connection_guard();
    state.devices.touch_activity();
    let device_id = device.identity.device_id.clone();

    // 1. Strict 2-second first-frame JSON authentication.
    let first_msg = match tokio::time::timeout(WS_AUTH_TIMEOUT, socket.recv()).await {
        Ok(Some(Ok(msg))) => msg,
        Ok(Some(Err(_))) | Ok(None) => {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        Err(_) => {
            send_ws_error(
                &mut socket,
                "auth_error",
                "ERR_AUTH_TIMEOUT",
                "WebSocket first-frame auth timed out after 2000 ms".to_owned(),
            )
            .await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4001,
                    reason: "auth_timeout".into(),
                })))
                .await;
            return;
        }
    };

    let raw_text = match first_msg {
        Message::Text(txt) => txt.to_string(),
        _ => {
            send_ws_error(
                &mut socket,
                "auth_error",
                "ERR_AUTH_PROTOCOL",
                "First WebSocket frame must be JSON auth text".to_owned(),
            )
            .await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4002,
                    reason: "expected_json_auth".into(),
                })))
                .await;
            return;
        }
    };

    let auth_frame: WsAuthFrame = match serde_json::from_str::<WsAuthFrame>(&raw_text) {
        Ok(frame) if frame.msg_type == "auth" => frame,
        _ => {
            send_ws_error(
                &mut socket,
                "auth_error",
                "ERR_AUTH_PROTOCOL",
                "Malformed first-frame auth payload".to_owned(),
            )
            .await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4002,
                    reason: "invalid_auth_frame".into(),
                })))
                .await;
            return;
        }
    };

    let role = match auth_frame.role.as_str() {
        "control" => WsRole::Control,
        "spectator" => WsRole::Spectator,
        other => {
            send_ws_error(
                &mut socket,
                "auth_error",
                "ERR_INVALID_ROLE",
                format!("Unsupported WebSocket role '{other}'"),
            )
            .await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4003,
                    reason: "invalid_role".into(),
                })))
                .await;
            return;
        }
    };

    let caller = match authenticate_token(
        &auth_frame.token,
        auth_frame.caller_session_id.clone(),
        &state.tokens,
    ) {
        Ok(c) => c,
        Err(_) => {
            send_ws_error(
                &mut socket,
                "auth_error",
                "ERR_UNAUTHORIZED",
                "Invalid WebSocket authentication token".to_owned(),
            )
            .await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4001,
                    reason: "unauthorized".into(),
                })))
                .await;
            return;
        }
    };

    let gate = state.devices.lease_gates().gate_for(&device_id);
    if let AuthenticatedCaller::Human { ref token } = caller {
        let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
            token: token.clone(),
        });
    }

    let gate_status = gate.status(caller.session_id_for_read()).await;
    let live_caps = device.live_capabilities.read().clone();
    let atomic_privacy =
        device.raw_capabilities.atomic_privacy_blank || live_caps.atomic_privacy_blank;
    let preferred_h264_mode = negotiate_video_mode(&auth_frame.codecs, atomic_privacy);
    let h264_active = device.is_h264_stream_active();
    let negotiated_video = if (!device.is_simulated()
        || device
            .deferred_video
            .load(std::sync::atomic::Ordering::Acquire))
        && !h264_active
    {
        "mjpeg-delta"
    } else {
        preferred_h264_mode
    };
    let init_privacy = device.privacy_state.read().clone();
    let (init_snap, init_pts) = *device.telemetry.read();
    let initial_lockscreen_preview =
        caller.is_human() && auth_frame.lockscreen_preview.unwrap_or(true);

    // Subscribe BEFORE snapshotting cached init / acquiring viewer guard so no IDR is missed.
    let mut rx = device.ws_tx.subscribe();
    let mut audio = device.audio_tx.subscribe();
    let mut status = device.status_tx.subscribe();
    let mut logs = device.log_tx.subscribe();
    let mut normal_yuv_rx = device.normal_yuv_tx.subscribe();
    let _ = normal_yuv_rx.borrow_and_update();
    // Agent WebSocket sessions NEVER even subscribe to `human_preview_yuv_tx`.
    let mut preview_yuv_rx = if caller.is_human() {
        let mut prx = device.human_preview_yuv_tx.subscribe();
        let _ = prx.borrow_and_update();
        Some(prx)
    } else {
        None
    };
    let mut last_normal_yuv_seq: u64 = 0;
    let mut last_preview_yuv_seq: u64 = 0;
    let mut secondary_normal_yuv_floor_seq: u64 = device.latest_normal_yuv_seq();
    let mut secondary_preview_yuv_floor_seq: u64 = device.latest_human_preview_yuv_seq();
    let mut preview_yuv_floor_seq: u64 = 0;

    let (initial_init_segment, initial_codec_mime, initial_init_human_preview) =
        if h264_active && negotiated_video == "fmp4-lowlatency" {
            if !init_privacy.blanked {
                let mux = device.live_mse_muxer.lock();
                (
                    mux.init_segment(),
                    mux.codec_mime().map(str::to_owned),
                    Some(false),
                )
            } else if initial_lockscreen_preview {
                let mux = device.human_preview_mse_muxer.lock();
                (
                    mux.init_segment(),
                    mux.codec_mime().map(str::to_owned),
                    Some(true),
                )
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

    let physical_display_health = device.physical_display_health_snapshot();
    let physical_stall_detected = physical_display_health.stall_detected;
    let stream_stats = device.stream_stats_snapshot();
    let auth_ok = WsAuthOkFrame {
        msg_type: "auth_ok",
        negotiated_video,
        codec: initial_codec_mime.clone(),
        gate_state: gate_status.gate_state,
        external_lease: gate_status.external_lease,
        capabilities: live_caps,
        privacy_state: init_privacy,
        telemetry: TelemetrySnapshotDto::from_proto(init_snap, init_pts),
        stream_source: device.stream_source_label(),
        lockscreen_preview: initial_lockscreen_preview,
        physical_display_health,
        physical_stall_detected,
        stream_stats,
    };
    if let Ok(encoded) = serde_json::to_string(&auth_ok)
        && !matches!(
            tokio::time::timeout(send_timeout, socket.send(Message::Text(encoded.into()))).await,
            Ok(Ok(()))
        )
    {
        return;
    }

    let mut viewer_state = ViewerVideoState::new(negotiated_video, initial_codec_mime);

    // Immediately push cached MSE `ftyp+moov` init segment for mid-stream H.264 joiners.
    if let Some(init_bytes) = initial_init_segment
        && let Some(wire) = encode_init_mux_frame(ChannelId::VideoPrimary, 0, &init_bytes)
    {
        if !matches!(
            tokio::time::timeout(send_timeout, socket.send(Message::Binary(wire))).await,
            Ok(Ok(()))
        ) {
            return;
        }
        viewer_state.mse_init_sent = true;
        viewer_state.mse_awaiting_keyframe = true;
        viewer_state.mse_last_human_preview = initial_init_human_preview;
    }

    // 2. Register active viewer (triggers on-demand live streaming & IDR; auto-stops on Drop).
    let wants_yuv_from_h264 = preferred_h264_mode == "yuv420p-webgl";
    let wants_mjpeg_from_h264 = preferred_h264_mode == "mjpeg-delta";
    let mut viewer_guard = ViewerSubscriptionGuard::acquire(
        Arc::clone(&device),
        caller.is_human(),
        initial_lockscreen_preview,
        wants_mjpeg_from_h264,
        wants_yuv_from_h264,
    );

    // Split WebSocket read/write halves so slow consumers NEVER block client CH_INPUT, Close, or
    // ViewerSubscriptionGuard teardown; enforce bounded media queues, synchronized epochs, and
    // per-send deadlines. Offload physical fallback CH_INPUT dispatch to a cancellable worker so
    // a stalled transport_lock never blocks viewer release after writer send timeout.
    let (ws_sink, mut ws_stream) = socket.split();
    let (control_tx, control_rx) = mpsc::channel::<Message>(WS_CONTROL_QUEUE_CAP);
    let (log_tx, log_rx) = mpsc::channel::<Message>(WS_LOG_QUEUE_CAP);
    let video_queue = Arc::new(VideoOutboundQueue::new(WS_VIDEO_QUEUE_CAP));
    let audio_queue = Arc::new(AudioOutboundQueue::new(WS_AUDIO_QUEUE_CAP));
    let (writer_done_tx, mut writer_done_rx) = watch::channel(false);
    let writer_handle = spawn_ws_writer(
        ws_sink,
        control_rx,
        log_rx,
        Arc::clone(&video_queue),
        Arc::clone(&audio_queue),
        send_timeout,
        writer_done_tx,
    );
    let outbound = WsOutboundWriter {
        control_tx,
        log_tx,
        video_queue,
        audio_queue,
    };
    let (input_tx, input_rx) = mpsc::channel::<QueuedWsInput>(WS_INPUT_QUEUE_CAP);
    let input_handle = spawn_ws_input_worker(
        input_rx,
        Arc::clone(&device),
        Arc::clone(&gate),
        outbound.clone(),
    );

    // 3. Maintain a 20-second server Ping interval alongside broadcast fanout & client input.
    let mut ping_interval = tokio::time::interval(WS_SERVER_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        if *writer_done_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = writer_done_rx.changed() => {
                if *writer_done_rx.borrow() {
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if !outbound.send_control(Message::Ping(Bytes::from_static(b"uniodeck-ping"))) {
                    break;
                }
            }
            event = status.recv() => {
                if let Ok(json) = event && !outbound.send_control(Message::Text(json.into())) {
                    break;
                }
            }
            event = audio.recv(), if viewer_guard.audio_subscribed() => {
                if let Ok(bytes) = event && outbound.send_audio(Message::Binary(bytes)) == Err(true) {
                    break;
                }
            }
            event = logs.recv() => {
                let msg = match event {
                    Ok((_, json)) if auth_frame.log_events => Message::Text(json.into()),
                    Ok((wire, _)) => Message::Binary(wire),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        Message::Text(serde_json::json!({"type": "log_gap", "missed": n}).to_string().into())
                    }
                    Err(_) => break,
                };
                if outbound.send_log(msg) == Err(true) {
                    break;
                }
            }
            bcast = rx.recv() => {
                match bcast {
                    Ok(WsBroadcastEvent::JsonText(txt)) => {
                        if !outbound.send_control(Message::Text(txt.into())) {
                            break;
                        }
                    }
                    Ok(WsBroadcastEvent::BinaryMuxFrame(bytes)) => {
                        if is_privacy_blank_mux_wire(&bytes) {
                            viewer_state.reset_mse_sync();
                            if !outbound.send_privacy_blank(Message::Binary(bytes)) {
                                break;
                            }
                        } else if !outbound.send_control(Message::Binary(bytes)) {
                            break;
                        }
                    }
                    Ok(WsBroadcastEvent::AudioMuxFrame(bytes)) => {
                        if !viewer_guard.audio_subscribed() {
                            continue;
                        }
                        if outbound.send_audio(Message::Binary(bytes)) == Err(true) {
                            break;
                        }
                    }
                    Ok(WsBroadcastEvent::HumanPreviewMuxFrame {
                        channel,
                        pts_us,
                        bytes,
                    }) => {
                        if channel == ChannelId::VideoSecondary
                            && !viewer_guard.secondary_subscribed()
                        {
                            continue;
                        }
                        if caller.is_human() && viewer_guard.human_preview_enabled() {
                            let outcome =
                                outbound.send_video(channel, Message::Binary(bytes), true, false);
                            apply_video_push_outcome(&mut viewer_state, &device, outcome);
                        } else {
                            viewer_state.reset_mse_sync();
                            if let Ok(blank) = MuxFrame::privacy_blank(channel, pts_us)
                                && let Ok(encoded) = blank.encode()
                                && !outbound.send_privacy_blank(Message::Binary(Bytes::from(encoded)))
                            {
                                break;
                            }
                        }
                    }
                    Ok(WsBroadcastEvent::VideoMuxFrame {
                        channel,
                        pts_us,
                        is_keyframe,
                        format,
                        bytes,
                        codec_mime,
                        human_preview_only,
                    }) => {
                        if channel == ChannelId::VideoSecondary
                            && !viewer_guard.secondary_subscribed()
                        {
                            continue;
                        }
                        // Strict zero-leak privacy isolation gate: Agent and masked Human WS
                        // NEVER receive a single H.264/fMP4/JPEG lockscreen byte.
                        if human_preview_only
                            && !(caller.is_human() && viewer_guard.human_preview_enabled())
                        {
                            if matches!(
                                format,
                                BroadcastVideoFormat::StillImage | BroadcastVideoFormat::RawH264
                            ) {
                                viewer_state.reset_mse_sync();
                                if let Ok(blank) = MuxFrame::privacy_blank(channel, pts_us)
                                    && let Ok(encoded) = blank.encode()
                                    && !outbound.send_privacy_blank(Message::Binary(Bytes::from(encoded)))
                                {
                                    break;
                                }
                            }
                            continue;
                        }

                        let cur_atomic_privacy = device.raw_capabilities.atomic_privacy_blank
                            || device.live_capabilities.read().atomic_privacy_blank;
                        let preferred_mode =
                            negotiate_video_mode(&auth_frame.codecs, cur_atomic_privacy);

                        match format {
                            BroadcastVideoFormat::StillImage => {
                                let src = device.stream_source_label();
                                let downgraded = viewer_state.active_mode != "mjpeg-delta"
                                    || viewer_state
                                        .mjpeg_h264_announced_source
                                        .is_some_and(|prev| prev != src);
                                if downgraded {
                                    viewer_state.active_mode = "mjpeg-delta";
                                    viewer_state.active_codec_mime = None;
                                    viewer_state.yuv_h264_announced_source = None;
                                    viewer_state.mjpeg_h264_announced_source = Some(src);
                                    viewer_state.reset_mse_sync();
                                    outbound.invalidate_video();
                                    if !send_stream_mode_json(&outbound, "mjpeg-delta", None, src) {
                                        break;
                                    }
                                }
                                let outcome = outbound.send_video(
                                    channel,
                                    Message::Binary(bytes),
                                    true,
                                    false,
                                );
                                apply_video_push_outcome(&mut viewer_state, &device, outcome);
                            }
                            BroadcastVideoFormat::MjpegFromH264 => {
                                // Only deliver H.264->MJPEG decoded frames to mjpeg-delta viewers
                                // (e.g., Linux WebKitGTK); never flood WebCodecs/MSE viewers.
                                if preferred_mode != "mjpeg-delta" {
                                    continue;
                                }
                                let src = device.stream_source_label();
                                if viewer_state.active_mode != "mjpeg-delta"
                                    || viewer_state.mjpeg_h264_announced_source != Some(src)
                                {
                                    viewer_state.active_mode = "mjpeg-delta";
                                    viewer_state.active_codec_mime = codec_mime.clone();
                                    viewer_state.mjpeg_h264_announced_source = Some(src);
                                    outbound.invalidate_video();
                                    if !send_stream_mode_json(
                                        &outbound,
                                        "mjpeg-delta",
                                        codec_mime.as_deref(),
                                        src,
                                    ) {
                                        break;
                                    }
                                }
                                let outcome = outbound.send_video(
                                    channel,
                                    Message::Binary(bytes),
                                    true,
                                    false,
                                );
                                apply_video_push_outcome(&mut viewer_state, &device, outcome);
                            }
                            BroadcastVideoFormat::RawH264 => {
                                let wants_raw = viewer_state.active_mode == "raw-nal"
                                    || (viewer_state.active_mode == "mjpeg-delta"
                                        && preferred_mode == "raw-nal");
                                if !wants_raw {
                                    continue;
                                }
                                if viewer_state.active_mode != "raw-nal" {
                                    viewer_state.active_mode = "raw-nal";
                                    viewer_state.active_codec_mime = codec_mime.clone();
                                    viewer_state.raw_nal_awaiting_keyframe = true;
                                    viewer_state.raw_nal_secondary_awaiting_keyframe = true;
                                    outbound.invalidate_video();
                                    if !send_stream_mode_json(
                                        &outbound,
                                        "raw-nal",
                                        codec_mime.as_deref(),
                                        device.stream_source_label(),
                                    ) {
                                        break;
                                    }
                                }
                                let awaiting = if channel == ChannelId::VideoSecondary {
                                    &mut viewer_state.raw_nal_secondary_awaiting_keyframe
                                } else {
                                    &mut viewer_state.raw_nal_awaiting_keyframe
                                };
                                if *awaiting {
                                    if !is_keyframe {
                                        continue;
                                    }
                                    *awaiting = false;
                                }
                                let outcome = outbound.send_video(
                                    channel,
                                    Message::Binary(bytes),
                                    is_keyframe,
                                    true,
                                );
                                apply_video_push_outcome(&mut viewer_state, &device, outcome);
                            }
                            BroadcastVideoFormat::Fmp4Init => {
                                let wants_fmp4 = viewer_state.active_mode == "fmp4-lowlatency"
                                    || (viewer_state.active_mode == "mjpeg-delta"
                                        && preferred_mode == "fmp4-lowlatency");
                                if !wants_fmp4 {
                                    continue;
                                }
                                let upgrading = viewer_state.active_mode != "fmp4-lowlatency";
                                let codec_changed = codec_mime.is_some()
                                    && viewer_state.active_codec_mime != codec_mime;
                                outbound.invalidate_video();
                                if upgrading || codec_changed {
                                    viewer_state.active_mode = "fmp4-lowlatency";
                                    viewer_state.active_codec_mime = codec_mime.clone();
                                    if !send_stream_mode_json(
                                        &outbound,
                                        "fmp4-lowlatency",
                                        codec_mime.as_deref(),
                                        device.stream_source_label(),
                                    ) {
                                        break;
                                    }
                                }
                                if !outbound.send_control(Message::Binary(bytes)) {
                                    break;
                                }
                                viewer_state.mse_init_sent = true;
                                viewer_state.mse_awaiting_keyframe = true;
                                viewer_state.mse_last_human_preview = Some(human_preview_only);
                            }
                            BroadcastVideoFormat::Fmp4Frag => {
                                let wants_fmp4 = viewer_state.active_mode == "fmp4-lowlatency"
                                    || (viewer_state.active_mode == "mjpeg-delta"
                                        && preferred_mode == "fmp4-lowlatency");
                                if !wants_fmp4 {
                                    continue;
                                }
                                let timeline_switched =
                                    viewer_state.mse_last_human_preview != Some(human_preview_only);
                                let need_init = !viewer_state.mse_init_sent
                                    || viewer_state.active_mode != "fmp4-lowlatency"
                                    || timeline_switched;
                                if need_init {
                                    let (cached_init, cached_mime) = if human_preview_only {
                                        let mux = device.human_preview_mse_muxer.lock();
                                        (mux.init_segment(), mux.codec_mime().map(str::to_owned))
                                    } else {
                                        let mux = device.live_mse_muxer.lock();
                                        (mux.init_segment(), mux.codec_mime().map(str::to_owned))
                                    };
                                    let Some(init_bytes) = cached_init else {
                                        continue;
                                    };
                                    let effective_mime = cached_mime.or_else(|| codec_mime.clone());
                                    let upgrading =
                                        viewer_state.active_mode != "fmp4-lowlatency";
                                    let codec_changed = effective_mime.is_some()
                                        && viewer_state.active_codec_mime != effective_mime;
                                    outbound.invalidate_video();
                                    if upgrading || codec_changed {
                                        viewer_state.active_mode = "fmp4-lowlatency";
                                        viewer_state.active_codec_mime = effective_mime.clone();
                                        if !send_stream_mode_json(
                                            &outbound,
                                            "fmp4-lowlatency",
                                            effective_mime.as_deref(),
                                            device.stream_source_label(),
                                        ) {
                                            break;
                                        }
                                    }
                                    if let Some(init_wire) =
                                        encode_init_mux_frame(channel, pts_us, &init_bytes)
                                    {
                                        if !outbound.send_control(Message::Binary(init_wire)) {
                                            break;
                                        }
                                        viewer_state.mse_init_sent = true;
                                        viewer_state.mse_awaiting_keyframe = true;
                                        viewer_state.mse_last_human_preview =
                                            Some(human_preview_only);
                                    } else {
                                        continue;
                                    }
                                }
                                if viewer_state.mse_awaiting_keyframe {
                                    if !is_keyframe {
                                        // Never forward orphan P-frames on fresh MSE start.
                                        continue;
                                    }
                                    viewer_state.mse_awaiting_keyframe = false;
                                }
                                let outcome = outbound.send_video(
                                    channel,
                                    Message::Binary(bytes),
                                    is_keyframe,
                                    true,
                                );
                                apply_video_push_outcome(&mut viewer_state, &device, outcome);
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Drop stale queued frames cleanly without stalling live view; resync on next IDR.
                        outbound.invalidate_video();
                        viewer_state.mse_awaiting_keyframe = true;
                        viewer_state.raw_nal_awaiting_keyframe = true;
                        viewer_state.raw_nal_secondary_awaiting_keyframe = true;
                        if let Some(agent) = device.agent_session() {
                            let _ = agent.request_idr(0);
                            if viewer_guard.secondary_subscribed() {
                                let _ = agent.request_idr(1);
                            }
                        }
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            res = normal_yuv_rx.changed(), if wants_yuv_from_h264 => {
                if res.is_err() {
                    break;
                }
                let maybe_frame = normal_yuv_rx.borrow_and_update().clone();
                if !device.privacy_state.read().blanked && maybe_frame.is_some() {
                    let burst = device.take_pending_normal_yuv_frames(
                        &mut last_normal_yuv_seq,
                        maybe_frame,
                    );
                    let mut write_failed = false;
                    for frame in burst {
                        if device.privacy_state.read().blanked {
                            break;
                        }
                        if frame.channel == ChannelId::VideoSecondary
                            && (!viewer_guard.secondary_subscribed()
                                || frame.seq <= secondary_normal_yuv_floor_seq)
                        {
                            continue;
                        }
                        if viewer_state.active_mode != "yuv420p-webgl"
                            || viewer_state.yuv_h264_announced_source != Some(frame.source)
                        {
                            viewer_state.active_mode = "yuv420p-webgl";
                            viewer_state.active_codec_mime = frame.codec_mime.clone();
                            viewer_state.yuv_h264_announced_source = Some(frame.source);
                            outbound.invalidate_video();
                            if !send_stream_mode_json(
                                &outbound,
                                "yuv420p-webgl",
                                frame.codec_mime.as_deref(),
                                frame.source,
                            ) {
                                write_failed = true;
                                break;
                            }
                        }
                        let outcome = outbound.send_video(
                            frame.channel,
                            Message::Binary(frame.wire),
                            true,
                            false,
                        );
                        apply_video_push_outcome(&mut viewer_state, &device, outcome);
                    }
                    if write_failed {
                        break;
                    }
                }
            }
            res = async {
                match preview_yuv_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            }, if wants_yuv_from_h264 && caller.is_human() && viewer_guard.human_preview_enabled() => {
                if res.is_err() {
                    break;
                }
                let maybe_frame = preview_yuv_rx
                    .as_mut()
                    .and_then(|rx| rx.borrow_and_update().clone());
                if caller.is_human()
                    && viewer_guard.human_preview_enabled()
                    && device.privacy_state.read().blanked
                    && maybe_frame.is_some()
                {
                    let burst = device.take_pending_human_preview_yuv_frames(
                        &mut last_preview_yuv_seq,
                        maybe_frame,
                    );
                    let mut write_failed = false;
                    for frame in burst {
                        if !device.privacy_state.read().blanked
                            || !viewer_guard.human_preview_enabled()
                        {
                            break;
                        }
                        if frame.seq <= preview_yuv_floor_seq {
                            continue;
                        }
                        if frame.channel == ChannelId::VideoSecondary
                            && (!viewer_guard.secondary_subscribed()
                                || frame.seq <= secondary_preview_yuv_floor_seq)
                        {
                            continue;
                        }
                        if viewer_state.active_mode != "yuv420p-webgl"
                            || viewer_state.yuv_h264_announced_source != Some(frame.source)
                        {
                            viewer_state.active_mode = "yuv420p-webgl";
                            viewer_state.active_codec_mime = frame.codec_mime.clone();
                            viewer_state.yuv_h264_announced_source = Some(frame.source);
                            outbound.invalidate_video();
                            if !send_stream_mode_json(
                                &outbound,
                                "yuv420p-webgl",
                                frame.codec_mime.as_deref(),
                                frame.source,
                            ) {
                                write_failed = true;
                                break;
                            }
                        }
                        let outcome = outbound.send_video(
                            frame.channel,
                            Message::Binary(frame.wire),
                            true,
                            false,
                        );
                        apply_video_push_outcome(&mut viewer_state, &device, outcome);
                    }
                    if write_failed {
                        break;
                    }
                }
            }
            incoming = ws_stream.next() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Binary(raw) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                        if !handle_client_binary(
                            &outbound,
                            &input_tx,
                            &gate,
                            &caller,
                            role,
                            &raw,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Message::Text(txt) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                        let was_sec = viewer_guard.secondary_subscribed();
                        let was_listening = viewer_guard.audio_subscribed();
                        let was_preview = viewer_guard.human_preview_enabled();
                        if !handle_client_text(
                            &outbound,
                            &device,
                            &gate,
                            &caller,
                            &mut viewer_guard,
                            &mut viewer_state,
                            &mut writer_done_rx,
                            &txt,
                        )
                        .await
                        {
                            break;
                        }
                        let now_sec = viewer_guard.secondary_subscribed();
                        let now_preview = viewer_guard.human_preview_enabled();
                        if was_sec != now_sec {
                            secondary_normal_yuv_floor_seq = secondary_normal_yuv_floor_seq
                                .max(last_normal_yuv_seq)
                                .max(device.latest_normal_yuv_seq());
                            secondary_preview_yuv_floor_seq = secondary_preview_yuv_floor_seq
                                .max(last_preview_yuv_seq)
                                .max(device.latest_human_preview_yuv_seq());
                            if normal_yuv_rx
                                .borrow()
                                .as_ref()
                                .is_some_and(|f| f.channel == ChannelId::VideoSecondary)
                            {
                                let _ = normal_yuv_rx.borrow_and_update();
                            }
                            if let Some(prx) = preview_yuv_rx.as_mut()
                                && prx
                                    .borrow()
                                    .as_ref()
                                    .is_some_and(|f| f.channel == ChannelId::VideoSecondary)
                            {
                                let _ = prx.borrow_and_update();
                            }
                        }
                        if !was_listening && viewer_guard.audio_subscribed() {
                            // Never replay audio captured for other viewers while this viewer was muted.
                            audio = device.audio_tx.subscribe();
                        }
                        if was_preview != now_preview {
                            preview_yuv_floor_seq = preview_yuv_floor_seq
                                .max(last_preview_yuv_seq)
                                .max(device.latest_human_preview_yuv_seq());
                            last_preview_yuv_seq = last_preview_yuv_seq.max(preview_yuv_floor_seq);
                            if let Some(prx) = preview_yuv_rx.as_mut() {
                                let _ = prx.borrow_and_update();
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                        if !outbound.send_control(Message::Pong(payload)) {
                            break;
                        }
                    }
                    Message::Pong(_) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                    }
                    Message::Close(_) => break,
                }
            }
        }
    }

    drop(input_tx);
    input_handle.abort();
    drop(outbound);
    writer_handle.abort();
    drop(viewer_guard);
}

async fn handle_client_binary(
    outbound: &WsOutboundWriter,
    input_tx: &mpsc::Sender<QueuedWsInput>,
    gate: &uniodeck_core::LeaseGate,
    caller: &AuthenticatedCaller,
    role: WsRole,
    raw: &[u8],
) -> bool {
    let frame = match MuxFrame::decode(raw) {
        Ok(f) => f,
        Err(err) => {
            send_ws_error_outbound(
                outbound,
                "error",
                "ERR_INVALID_MUX_FRAME",
                format!("Invalid 16B mux frame: {err}"),
            );
            return true;
        }
    };

    if frame.header.channel == ChannelId::Input {
        if role == WsRole::Spectator {
            send_ws_error_outbound(
                outbound,
                "error",
                "ERR_SPECTATOR_READONLY",
                "Spectator WebSocket sessions cannot inject input".to_owned(),
            );
            return true;
        }

        let current_gate = gate.state();
        match caller {
            AuthenticatedCaller::Human { .. } => {
                if matches!(
                    current_gate,
                    LeaseGateState::AiActive | LeaseGateState::DrainingAtomic
                ) {
                    send_ws_error_outbound(
                        outbound,
                        "error",
                        "ERR_INPUT_LOCKED",
                        format!(
                            "Input blocked while gate is {current_gate:?}; trigger takeover first"
                        ),
                    );
                    return true;
                }
            }
            AuthenticatedCaller::Agent { .. } => {
                let Ok(agent_auth) = caller.into_mutation_caller() else {
                    send_ws_error_outbound(
                        outbound,
                        "error",
                        "ERR_MISSING_CALLER_SESSION",
                        "Agent WebSocket input requires caller_session_id".to_owned(),
                    );
                    return true;
                };
                if let Err(err) = gate.authorize_mutation(&agent_auth).await {
                    send_ws_error_outbound(outbound, "error", err.error_code(), err.to_string());
                    return true;
                }
            }
        }

        let input_event = match InputEvent::decode(&frame.payload) {
            Ok(ev) => ev,
            Err(err) => {
                send_ws_error_outbound(
                    outbound,
                    "error",
                    "ERR_INVALID_INPUT_RECORD",
                    format!("Invalid 24B CH_INPUT payload: {err}"),
                );
                return true;
            }
        };

        match input_tx.try_send(QueuedWsInput {
            input_event,
            pts_us: frame.header.pts_us,
            is_human: caller.is_human(),
        }) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                send_ws_error_outbound(
                    outbound,
                    "error",
                    "ERR_INPUT_BACKPRESSURE",
                    "Input dispatch queue is full; dropping event without blocking session"
                        .to_owned(),
                );
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }

    let ack = serde_json::json!({
        "type": "mux_ack",
        "channel_id": frame.header.channel.as_u8(),
        "pts_us": frame.header.pts_us,
        "payload_len": frame.payload.len(),
    });
    outbound.send_control(Message::Text(ack.to_string().into()))
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_text(
    outbound: &WsOutboundWriter,
    device: &ManagedDevice,
    gate: &uniodeck_core::LeaseGate,
    caller: &AuthenticatedCaller,
    viewer_guard: &mut ViewerSubscriptionGuard,
    viewer_state: &mut ViewerVideoState,
    writer_done_rx: &mut watch::Receiver<bool>,
    raw_text: &str,
) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_text) else {
        send_ws_error_outbound(
            outbound,
            "error",
            "ERR_INVALID_JSON",
            "Malformed JSON text message".to_owned(),
        );
        return true;
    };
    let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match msg_type {
        "ping" | "heartbeat" => {
            if let AuthenticatedCaller::Human { token } = caller {
                let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                    token: token.clone(),
                });
            }
            let pong = serde_json::json!({
                "type": "pong",
                "gate_state": gate.state(),
            });
            outbound.send_control(Message::Text(pong.to_string().into()))
        }
        "request_idr" => {
            let display_raw = val
                .get("display_id")
                .and_then(|v| v.as_u64())
                .and_then(|n| u8::try_from(n).ok())
                .unwrap_or(0);
            let display_id = DisplayId::try_from(display_raw).unwrap_or(DisplayId::Primary);
            let idr_request_count = tokio::select! {
                _ = writer_done_rx.changed() => {
                    if *writer_done_rx.borrow() {
                        return false;
                    }
                    0
                }
                res = tokio::time::timeout(WS_INPUT_DISPATCH_TIMEOUT, device.request_idr(display_id)) => {
                    res.unwrap_or(0)
                }
            };
            let resp = serde_json::json!({
                "type": "idr_queued",
                "ok": true,
                "display_id": display_id.as_u8(),
                "idr_request_count": idr_request_count,
            });
            outbound.send_control(Message::Text(resp.to_string().into()))
        }
        "stream_control" => {
            let want_sec = val.get("secondary").and_then(|v| v.as_bool());
            let want_aud = val.get("audio").and_then(|v| v.as_bool());
            let want_lockscreen_preview = val.get("lockscreen_preview").and_then(|v| v.as_bool());
            let prev_sec = viewer_guard.secondary_subscribed();
            let prev_aud = viewer_guard.audio_subscribed();
            let prev_preview = viewer_guard.human_preview_enabled();
            viewer_guard.update_subscriptions(want_sec, want_aud, want_lockscreen_preview);
            let now_sec = viewer_guard.secondary_subscribed();
            let now_aud = viewer_guard.audio_subscribed();
            let now_preview = viewer_guard.human_preview_enabled();

            // Synchronously bump media epochs and purge queued frames BEFORE enqueueing
            // `stream_control_ack` so the writer NEVER emits stale video/audio after the ack.
            if prev_preview != now_preview {
                viewer_state.reset_mse_sync();
                outbound.invalidate_video();
            }
            if prev_sec && !now_sec {
                viewer_state.raw_nal_secondary_awaiting_keyframe = true;
                outbound.invalidate_secondary_video();
            }
            if prev_aud != now_aud {
                outbound.invalidate_audio();
            }
            let (pri, sec, _aud_any) = device.viewer_stream_requirements();
            let src = device.stream_source_label();
            let resp = serde_json::json!({
                "type": "stream_control_ack",
                "ok": true,
                "primary": pri,
                "secondary": sec,
                "audio": now_aud,
                "lockscreen_preview": now_preview,
                "source": src,
                "transport": src,
            });
            outbound.send_control(Message::Text(resp.to_string().into()))
        }
        _ => true,
    }
}

/// Negotiates the WebSocket video stream delivery mode strictly from advertised client codecs and
/// device `atomic_privacy_blank` support.
#[must_use]
pub fn negotiate_video_mode(codecs: &[String], atomic_privacy_blank: bool) -> &'static str {
    let offers_webcodecs = codecs.iter().any(|c| c == "webcodecs-h264");
    let offers_fmp4 = codecs.iter().any(|c| c == "mse-fmp4-h264");
    let offers_yuv = codecs.iter().any(|c| c == "webgl-yuv420p");
    if offers_webcodecs && atomic_privacy_blank {
        "raw-nal"
    } else if offers_fmp4 {
        "fmp4-lowlatency"
    } else if offers_yuv {
        "yuv420p-webgl"
    } else {
        "mjpeg-delta"
    }
}

async fn send_ws_error(
    socket: &mut WebSocket,
    msg_type: &'static str,
    code: &'static str,
    message: String,
) {
    let payload = WsErrorFrame {
        msg_type,
        code,
        message,
    };
    if let Ok(encoded) = serde_json::to_string(&payload) {
        let _ =
            tokio::time::timeout(WS_AUTH_TIMEOUT, socket.send(Message::Text(encoded.into()))).await;
    }
}

fn send_ws_error_outbound(
    outbound: &WsOutboundWriter,
    msg_type: &'static str,
    code: &'static str,
    message: String,
) {
    let payload = WsErrorFrame {
        msg_type,
        code,
        message,
    };
    if let Ok(encoded) = serde_json::to_string(&payload) {
        let _ = outbound.send_control(Message::Text(encoded.into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_video_mode_respects_codecs_and_atomic_privacy_blank() {
        let wc_only = vec!["webcodecs-h264".to_owned()];
        let fmp4_only = vec!["mse-fmp4-h264".to_owned()];
        let yuv_only = vec!["webgl-yuv420p".to_owned()];
        let both = vec!["webcodecs-h264".to_owned(), "mse-fmp4-h264".to_owned()];
        let wc_and_yuv = vec!["webcodecs-h264".to_owned(), "webgl-yuv420p".to_owned()];
        let fmp4_and_yuv = vec!["mse-fmp4-h264".to_owned(), "webgl-yuv420p".to_owned()];
        let yuv_and_mjpeg = vec!["webgl-yuv420p".to_owned(), "mjpeg".to_owned()];
        let mjpeg_only = vec!["mjpeg".to_owned()];

        assert_eq!(negotiate_video_mode(&wc_only, true), "raw-nal");
        // Pure webcodecs without atomic_privacy_blank MUST fall back to mjpeg-delta, not fmp4-lowlatency.
        assert_eq!(negotiate_video_mode(&wc_only, false), "mjpeg-delta");
        assert_eq!(negotiate_video_mode(&fmp4_only, false), "fmp4-lowlatency");
        assert_eq!(negotiate_video_mode(&fmp4_only, true), "fmp4-lowlatency");
        assert_eq!(negotiate_video_mode(&both, false), "fmp4-lowlatency");
        assert_eq!(negotiate_video_mode(&both, true), "raw-nal");
        assert_eq!(negotiate_video_mode(&yuv_only, false), "yuv420p-webgl");
        assert_eq!(negotiate_video_mode(&yuv_only, true), "yuv420p-webgl");
        assert_eq!(negotiate_video_mode(&wc_and_yuv, true), "raw-nal");
        assert_eq!(negotiate_video_mode(&wc_and_yuv, false), "yuv420p-webgl");
        assert_eq!(
            negotiate_video_mode(&fmp4_and_yuv, false),
            "fmp4-lowlatency"
        );
        assert_eq!(negotiate_video_mode(&yuv_and_mjpeg, false), "yuv420p-webgl");
        assert_eq!(negotiate_video_mode(&mjpeg_only, true), "mjpeg-delta");
        assert_eq!(negotiate_video_mode(&[], false), "mjpeg-delta");
    }

    #[test]
    fn ws_auth_frame_debug_redacts_token() {
        let frame = WsAuthFrame {
            log_events: false,
            msg_type: "auth".to_owned(),
            token: "secret_token_should_not_appear".to_owned(),
            role: "control".to_owned(),
            codecs: vec!["webcodecs-h264".to_owned()],
            caller_session_id: Some("sess-1".to_owned()),
            lockscreen_preview: Some(true),
        };
        let rendered = format!("{frame:?}");
        assert!(!rendered.contains("secret_token_should_not_appear"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn ws_yuv420p_watch_delivery_and_zero_leak_privacy_isolation() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message as TungMsg, client::IntoClientRequest, http::HeaderValue,
        };
        use uniodeck_adapters::DeviceIdentity;

        use crate::device_manager::LatestYuvFrame;
        use crate::h264_mjpeg_bridge::{YU12_FLAG_BT709_LIMITED, YU12_HEADER_LEN, YU12_MAGIC};
        use crate::{DaemonLaunchConfig, start_daemon};

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-app-state");
        std::fs::create_dir_all(&base).expect("create test base");
        let work = tempfile::Builder::new()
            .prefix("ws_yuv_priv_")
            .tempdir_in(&base)
            .expect("tempdir");

        let daemon = start_daemon(DaemonLaunchConfig {
            state_dir: work.path().join("state"),
            ..DaemonLaunchConfig::default()
        })
        .await
        .expect("start daemon");

        let dev = daemon
            .state
            .devices
            .register_simulated_device(DeviceIdentity {
                device_id: "yuv-ws-01".to_owned(),
                serial: "MOCKYUVWS01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");
        dev.set_h264_stream_active(true);

        let origin = format!("http://{}", daemon.bind_addr);
        let ws_url = format!("{}/ws/v1/devices/yuv-ws-01", daemon.ws_base_url());

        let connect_client =
            |token: String,
             role: &'static str,
             lockscreen_preview: bool,
             caller_session_id: Option<&'static str>| {
                let ws_url = ws_url.clone();
                let origin = origin.clone();
                async move {
                    let mut req = ws_url.into_client_request().expect("ws req");
                    req.headers_mut().insert(
                        "Origin",
                        HeaderValue::from_str(&origin).expect("origin header"),
                    );
                    let (mut ws, _) = tokio_tungstenite::connect_async(req)
                        .await
                        .expect("ws connect");
                    let auth = serde_json::json!({
                        "type": "auth",
                        "token": token,
                        "role": role,
                        "codecs": ["webgl-yuv420p", "mjpeg"],
                        "lockscreen_preview": lockscreen_preview,
                        "caller_session_id": caller_session_id,
                    });
                    ws.send(TungMsg::Text(auth.to_string().into()))
                        .await
                        .expect("send auth");
                    let first = tokio::time::timeout(Duration::from_secs(2), ws.next())
                        .await
                        .expect("auth_ok timeout")
                        .expect("auth_ok frame")
                        .expect("auth_ok ok");
                    let txt = first.into_text().expect("auth_ok text");
                    let val: serde_json::Value = serde_json::from_str(&txt).expect("auth_ok json");
                    assert_eq!(val["type"], "auth_ok");
                    assert_eq!(val["negotiated_video"], "yuv420p-webgl");
                    (ws, val)
                }
            };

        let (mut ws_human_preview, ok_hp) = connect_client(
            daemon.runtime_info.human_token.clone(),
            "control",
            true,
            None,
        )
        .await;
        assert_eq!(ok_hp["lockscreen_preview"], true);

        let (mut ws_human_masked, ok_hm) = connect_client(
            daemon.runtime_info.human_token.clone(),
            "spectator",
            false,
            None,
        )
        .await;
        assert_eq!(ok_hm["lockscreen_preview"], false);

        let (mut ws_agent, ok_ag) = connect_client(
            daemon.runtime_info.agent_token.clone(),
            "spectator",
            true, // Agent requesting lockscreen_preview MUST be forced false!
            Some("agent-sess-yuv"),
        )
        .await;
        assert_eq!(ok_ag["lockscreen_preview"], false);

        // Wait briefly for all 3 viewer guards to register.
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while (dev.stream_hub.yuv_viewers() != 3 || dev.stream_hub.human_yuv_preview_viewers() != 1)
            && tokio::time::Instant::now() < wait_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dev.stream_hub.yuv_viewers(), 3);
        assert_eq!(dev.stream_hub.human_yuv_preview_viewers(), 1);

        // A viewer joining an already-running audio stream must start at the live edge.
        dev.broadcast_audio_mux_frame(Bytes::from_static(b"before-subscription"));
        ws_human_preview
            .send(TungMsg::Text(
                serde_json::json!({
                    "type": "stream_control", "audio": true
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(2), ws_human_preview.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap();
        let ack: serde_json::Value = serde_json::from_str(&ack).unwrap();
        assert_eq!(ack["audio"], true);
        dev.broadcast_audio_mux_frame(Bytes::from_static(b"after-subscription"));
        let audio = tokio::time::timeout(Duration::from_secs(2), ws_human_preview.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data();
        assert_eq!(&audio[..], b"after-subscription");

        let make_yu12_wire = |pts_us: u64, fill: u8| -> Bytes {
            let w: u16 = 16;
            let h: u16 = 16;
            let raw_len = usize::from(w) * usize::from(h) * 3 / 2;
            let mut payload = vec![fill; YU12_HEADER_LEN + raw_len];
            payload[0..4].copy_from_slice(&YU12_MAGIC);
            payload[4..6].copy_from_slice(&w.to_le_bytes());
            payload[6..8].copy_from_slice(&h.to_le_bytes());
            payload[8..10].copy_from_slice(&w.to_le_bytes());
            payload[10..12].copy_from_slice(&YU12_FLAG_BT709_LIMITED.to_le_bytes());
            let mf = MuxFrame::new(
                ChannelId::VideoPrimary,
                FrameFlags::KEYFRAME,
                pts_us,
                payload,
            )
            .expect("yu12 mux");
            Bytes::from(mf.encode().expect("encode yu12 mux"))
        };

        // 1. Unlocked normal YU12 frame: delivered via depth-1 watch to all 3 YUV viewers.
        let unlocked_wire = make_yu12_wire(111_000, 0x2A);
        let _ = dev.normal_yuv_tx.send_replace(Some(LatestYuvFrame {
            seq: 1,
            channel: ChannelId::VideoPrimary,
            pts_us: 111_000,
            wire: unlocked_wire.clone(),
            codec_mime: Some("avc1.64002A".to_owned()),
            source: "simulated",
        }));

        for (label, ws) in [
            ("human_preview", &mut ws_human_preview),
            ("human_masked", &mut ws_human_masked),
            ("agent", &mut ws_agent),
        ] {
            let m1 = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("stream_mode timeout")
                .expect("stream_mode frame")
                .expect("stream_mode ok");
            let sm: serde_json::Value =
                serde_json::from_str(&m1.into_text().expect("stream_mode text"))
                    .expect("stream_mode json");
            assert_eq!(sm["type"], "stream_mode", "{label} expected stream_mode");
            assert_eq!(sm["negotiated_video"], "yuv420p-webgl");

            let m2 = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("yu12 bin timeout")
                .expect("yu12 bin frame")
                .expect("yu12 bin ok");
            let decoded = MuxFrame::decode(&m2.into_data()).expect("decode yu12 mux");
            assert_eq!(decoded.header.pts_us, 111_000);
            assert_eq!(&decoded.payload[0..4], &YU12_MAGIC);
            assert_eq!(decoded.payload[YU12_HEADER_LEN], 0x2A);
        }

        // 2. Enter privacy blanked state: normal watch MUST immediately clear to None.
        dev.set_privacy_state(PrivacyStateDto {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: false,
            reason: Some("lockscreen_active".to_owned()),
            updated_at_ms: 1_765_320_010_000,
        });
        assert!(
            dev.normal_yuv_tx.borrow().is_none(),
            "normal_yuv_tx MUST clear immediately on privacy blank"
        );

        // Publish a lockscreen YU12 preview frame + RawH264 privacy-curtain trigger.
        let lock_wire = make_yu12_wire(222_000, 0x7F);
        let _ = dev.human_preview_yuv_tx.send_replace(Some(LatestYuvFrame {
            seq: 2,
            channel: ChannelId::VideoPrimary,
            pts_us: 222_000,
            wire: lock_wire,
            codec_mime: Some("avc1.64002A".to_owned()),
            source: "simulated",
        }));
        let h264_trigger = MuxFrame::new(
            ChannelId::VideoPrimary,
            FrameFlags::KEYFRAME,
            222_000,
            vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88],
        )
        .expect("h264 mux");
        dev.broadcast_video_mux_frame(
            ChannelId::VideoPrimary,
            222_000,
            true,
            BroadcastVideoFormat::RawH264,
            Bytes::from(h264_trigger.encode().expect("encode")),
            Some("avc1.64002A".to_owned()),
            true,
        );

        // Human preview WS MUST receive the lockscreen YU12 frame (after privacy_state JSON).
        let mut preview_got_yu12 = false;
        let p_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !preview_got_yu12 && tokio::time::Instant::now() < p_deadline {
            let msg = tokio::time::timeout(Duration::from_secs(1), ws_human_preview.next())
                .await
                .expect("preview recv")
                .expect("msg")
                .expect("ws ok");
            if let TungMsg::Binary(bin) = msg {
                let mf = MuxFrame::decode(&bin).expect("decode preview bin");
                assert_eq!(&mf.payload[0..4], &YU12_MAGIC);
                assert_eq!(mf.payload[YU12_HEADER_LEN], 0x7F);
                preview_got_yu12 = true;
            }
        }
        assert!(
            preview_got_yu12,
            "Human preview WS must receive lockscreen YU12"
        );

        // Agent WS and Masked Human WS MUST receive ONLY 0-byte FLAG_PRIVACY_BLANK (ZERO YU12!).
        for (label, ws) in [
            ("agent", &mut ws_agent),
            ("human_masked", &mut ws_human_masked),
        ] {
            let mut saw_blank = false;
            let b_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !saw_blank && tokio::time::Instant::now() < b_deadline {
                let msg = tokio::time::timeout(Duration::from_secs(1), ws.next())
                    .await
                    .expect("masked recv")
                    .expect("msg")
                    .expect("ws ok");
                if let TungMsg::Binary(bin) = msg {
                    let mf = MuxFrame::decode(&bin).expect("decode masked bin");
                    assert!(
                        mf.header.flags.contains(FrameFlags::PRIVACY_BLANK),
                        "{label} MUST receive PRIVACY_BLANK, never YU12 pixels"
                    );
                    assert!(mf.payload.is_empty(), "{label} blank payload must be 0B");
                    saw_blank = true;
                }
            }
            assert!(saw_blank, "{label} must receive 0-byte privacy curtain");
        }

        // 3. Unblanking privacy MUST immediately wipe human_preview_yuv_tx to None.
        dev.set_privacy_state(PrivacyStateDto {
            blanked: false,
            flag_secure: false,
            lockscreen_active: false,
            password_input_focused: false,
            reason: None,
            updated_at_ms: 1_765_320_020_000,
        });
        assert!(
            dev.human_preview_yuv_tx.borrow().is_none(),
            "human_preview_yuv_tx MUST clear immediately upon unlock"
        );

        // 4. Close all viewers and verify RAII cleanup zeroes yuv_viewers and watches.
        let _ = ws_human_preview.close(None).await;
        let _ = ws_human_masked.close(None).await;
        let _ = ws_agent.close(None).await;
        let drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while dev.stream_hub.yuv_viewers() > 0 && tokio::time::Instant::now() < drop_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dev.stream_hub.yuv_viewers(), 0);
        assert_eq!(dev.stream_hub.human_yuv_preview_viewers(), 0);
        assert!(dev.normal_yuv_tx.borrow().is_none());
        assert!(dev.human_preview_yuv_tx.borrow().is_none());

        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn ws_slow_consumer_does_not_block_control_input_and_releases_viewer_on_send_deadline() {
        use axum::Router;
        use axum::routing::get;
        use std::sync::atomic::Ordering;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message as TungMsg;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use uniodeck_adapters::DeviceIdentity;
        use uniodeck_core::{LeaseGateConfig, TokenConfig};
        use uniodeck_proto::InputEventKind;

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-ws-slow");
        std::fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("slow_ws_")
            .tempdir_in(&base)
            .unwrap();

        let tokens = TokenConfig::new("a".repeat(64), "b".repeat(64));
        let devices = Arc::new(
            crate::device_manager::DeviceManager::new(
                dir.path().to_path_buf(),
                tokens.clone(),
                None,
                LeaseGateConfig::default(),
            )
            .unwrap(),
        );
        let dev = devices
            .register_simulated_device(DeviceIdentity {
                device_id: "SIM-SLOW-WS".to_owned(),
                serial: "SIM-SLOW-WS".to_owned(),
                product: Some("generic".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin_allowlist = crate::auth::OriginAllowlist::new(addr.port(), &[]);
        let state = Arc::new(AppState {
            devices: Arc::clone(&devices),
            tokens: tokens.clone(),
            origin_allowlist,
            runtime_info: crate::auth::DaemonRuntimeInfo {
                pid: std::process::id(),
                bind_addr: addr.to_string(),
                human_token: tokens.human_token.clone(),
                agent_token: tokens.agent_token.clone(),
                started_at_ms: 0,
                version: "test".to_owned(),
            },
        });

        let test_send_timeout = Duration::from_millis(350);
        let router = Router::new()
            .route(
                "/ws/v1/devices/{id}",
                get(
                    move |State(st): State<Arc<AppState>>,
                          Path(id): Path<String>,
                          ws: WebSocketUpgrade| async move {
                        let d = st.devices.get_device(&id).unwrap();
                        ws.on_upgrade(move |socket| {
                            handle_ws_connection_with_send_timeout(socket, st, d, test_send_timeout)
                        })
                    },
                ),
            )
            .with_state(state);

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let ws_url = format!("ws://127.0.0.1:{}/ws/v1/devices/SIM-SLOW-WS", addr.port());
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            "Origin",
            format!("http://127.0.0.1:{}", addr.port()).parse().unwrap(),
        );
        let (ws_client, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let (mut client_write, mut client_read) = ws_client.split();

        client_write
            .send(TungMsg::Text(
                serde_json::json!({
                    "type": "auth",
                    "token": tokens.human_token,
                    "role": "control",
                    "codecs": ["mjpeg"]
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let auth_ok = tokio::time::timeout(Duration::from_secs(2), client_read.next())
            .await
            .expect("auth_ok")
            .expect("frame")
            .expect("ok");
        assert!(matches!(auth_ok, TungMsg::Text(t) if t.contains("auth_ok")));

        // Wait until viewer guard is active.
        let active_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while dev.stream_hub.active_viewers() == 0 && tokio::time::Instant::now() < active_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dev.stream_hub.active_viewers(), 1);

        // Now STOP reading from `client_read` completely (simulating a frozen slow consumer),
        // and flood large 512 KiB still video frames continuously to saturate TCP send buffers.
        let dev_flood = Arc::clone(&dev);
        let flood_task = tokio::spawn(async move {
            let payload = Bytes::from(vec![0xABu8; 512 * 1024]);
            for seq in 1u64..=120 {
                dev_flood.broadcast_video_mux_frame(
                    ChannelId::VideoPrimary,
                    seq * 16_000,
                    true,
                    BroadcastVideoFormat::StillImage,
                    payload.clone(),
                    None,
                    false,
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        // Give the writer enough time to fill OS loopback buffers and stall on `ws_sink.send`.
        tokio::time::sleep(Duration::from_millis(120)).await;

        // While outbound writes are saturated, send a CH_INPUT frame from the client: the split
        // reader MUST process it promptly without being blocked by the slow video writer!
        let input_ev = InputEvent {
            event_kind: InputEventKind::KeyDown,
            display_id: DisplayId::Primary,
            pointer_or_slot: 0,
            x_or_keycode: 1,
            y_or_scancode: 0,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers: 0,
        };
        let input_frame = MuxFrame::new(
            ChannelId::Input,
            FrameFlags::NONE,
            12345,
            input_ev.encode().unwrap().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        client_write
            .send(TungMsg::Binary(Bytes::from(input_frame)))
            .await
            .unwrap();

        let input_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        while dev.input_events_dispatched.load(Ordering::Relaxed) == 0
            && tokio::time::Instant::now() < input_deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            dev.input_events_dispatched.load(Ordering::Relaxed) >= 1,
            "control CH_INPUT must be dispatched promptly even while video writer is stalled"
        );

        // Once the send deadline expires on the stalled TCP socket, the server MUST disconnect the
        // slow consumer and drop ViewerSubscriptionGuard so active_viewers returns to 0.
        let release_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while dev.stream_hub.active_viewers() > 0 && tokio::time::Instant::now() < release_deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            dev.stream_hub.active_viewers(),
            0,
            "slow consumer must be evicted after send deadline and release viewer count"
        );

        flood_task.abort();
        drop(client_read);
        drop(client_write);
        server.abort();
    }

    #[test]
    fn video_outbound_queue_purges_dependent_pframes_and_resyncs_on_idr() {
        let q = VideoOutboundQueue::new(4);
        let mk = |tag: &'static [u8]| Message::Binary(Bytes::from_static(tag));

        // Case 1: [IDR0, P1, P2, P3] + P4 -> drops IDR0, purges P1..P3, drops P4, signals primary IDR.
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR0"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P1"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P2"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P3"), false, true),
            VideoPushOutcome::default()
        );
        let out = q.push_video(ChannelId::VideoPrimary, mk(b"P4"), false, true);
        assert!(out.primary_needs_idr && !out.secondary_needs_idr);
        assert!(
            q.pop_valid().is_none(),
            "zero orphan P-frames may remain in queue after reference frame drop"
        );

        // Next IDR resyncs cleanly.
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR5"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P6"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"IDR5")));
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"P6")));

        // Case 2: [P1, P2, P3, P4] (IDR already popped) + P5 -> purges all orphan P-frames.
        for tag in [&b"P1"[..], &b"P2"[..], &b"P3"[..], &b"P4"[..]] {
            assert_eq!(
                q.push_video(
                    ChannelId::VideoPrimary,
                    Message::Binary(Bytes::copy_from_slice(tag)),
                    false,
                    true,
                ),
                VideoPushOutcome::default()
            );
        }
        assert!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P5"), false, true)
                .primary_needs_idr
        );
        assert!(q.pop_valid().is_none());

        // Case 3: [IDR0, P1, IDR2, P3] + P4 -> drops IDR0 + P1, preserves intact GOP [IDR2, P3, P4].
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR0"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P1"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR2"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P3"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P4"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"IDR2")));
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"P3")));
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"P4")));
        assert!(q.pop_valid().is_none());

        // Case 4: [IDR0, P1, P2, P3] + IDR4 -> purges old GOP, retains fresh IDR4 without extra resync.
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR0"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P1"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P2"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P3"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"IDR4"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"IDR4")));
        assert!(q.pop_valid().is_none());

        // Case 5: Interleaved dual-display [P_pri_1, IDR_sec_0, P_pri_2, P_pri_3] + P_pri_4 ->
        // evicts P_pri_1, purges dependent P_pri_2/P_pri_3 across the interleaved secondary frame,
        // preserves intact IDR_sec_0, drops P_pri_4, and requests primary IDR only!
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P_pri_1"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoSecondary, mk(b"IDR_sec_0"), true, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P_pri_2"), false, true),
            VideoPushOutcome::default()
        );
        assert_eq!(
            q.push_video(ChannelId::VideoPrimary, mk(b"P_pri_3"), false, true),
            VideoPushOutcome::default()
        );
        let interleaved_out = q.push_video(ChannelId::VideoPrimary, mk(b"P_pri_4"), false, true);
        assert!(interleaved_out.primary_needs_idr && !interleaved_out.secondary_needs_idr);
        assert_eq!(q.pop_valid().map(|(m, _, _)| m), Some(mk(b"IDR_sec_0")));
        assert!(q.pop_valid().is_none());
    }

    #[tokio::test]
    async fn ws_stream_control_unsubscribe_and_disable_lockscreen_preview_leaks_zero_stale_media() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message as TungMsg, client::IntoClientRequest, http::HeaderValue,
        };
        use uniodeck_adapters::DeviceIdentity;

        use crate::{DaemonLaunchConfig, start_daemon};

        // 1. Direct synchronous queue/epoch unit check across primary, secondary, and audio queues.
        let vq = VideoOutboundQueue::new(4);
        let aq = AudioOutboundQueue::new(8);
        let _ = vq.push_video(
            ChannelId::VideoPrimary,
            Message::Binary(Bytes::from_static(b"pri-frame")),
            true,
            false,
        );
        let _ = vq.push_video(
            ChannelId::VideoSecondary,
            Message::Binary(Bytes::from_static(b"sec-frame")),
            true,
            false,
        );
        aq.push_drop_oldest(Message::Binary(Bytes::from_static(b"aud-frame")));
        let _ = vq.invalidate_secondary();
        assert_eq!(
            vq.pop_valid().map(|(m, _, _)| m),
            Some(Message::Binary(Bytes::from_static(b"pri-frame")))
        );
        assert!(vq.pop_valid().is_none());
        let _ = vq.push_video(
            ChannelId::VideoPrimary,
            Message::Binary(Bytes::from_static(b"preview-frame")),
            true,
            false,
        );
        let _ = vq.invalidate_all();
        assert!(vq.pop_valid().is_none());
        let _ = aq.invalidate();
        assert!(aq.pop_valid().is_none());

        // 2. End-to-end WebSocket check: after stream_control disables audio, secondary, and
        // lockscreen_preview, ZERO stale preview/secondary/audio frames arrive after ack.
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-ws-media-epoch");
        std::fs::create_dir_all(&base).expect("create test base");
        let work = tempfile::Builder::new()
            .prefix("ws_epoch_")
            .tempdir_in(&base)
            .expect("tempdir");

        let daemon = start_daemon(DaemonLaunchConfig {
            state_dir: work.path().join("state"),
            ..DaemonLaunchConfig::default()
        })
        .await
        .expect("start daemon");

        let dev = daemon
            .state
            .devices
            .register_simulated_device(DeviceIdentity {
                device_id: "epoch-ws-01".to_owned(),
                serial: "MOCKEPOCH01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");

        dev.set_privacy_state(PrivacyStateDto {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: false,
            reason: Some("lockscreen".to_owned()),
            updated_at_ms: 1,
        });

        let ws_url = format!(
            "ws://{}/ws/v1/devices/epoch-ws-01",
            daemon.runtime_info.bind_addr
        );
        let origin = format!("http://{}", daemon.runtime_info.bind_addr);
        let mut req = ws_url.into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", HeaderValue::from_str(&origin).expect("origin"));
        let (mut ws, _) = tokio_tungstenite::connect_async(req)
            .await
            .expect("connect ws");

        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "auth",
                "token": daemon.runtime_info.human_token,
                "role": "control",
                "codecs": ["mjpeg"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send auth");
        let auth_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("auth timeout")
            .expect("auth frame")
            .expect("auth ok");
        assert!(matches!(auth_msg, TungMsg::Text(t) if t.contains("auth_ok")));

        // Subscribe to audio + secondary + lockscreen_preview first and confirm ack.
        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "audio": true,
                "secondary": true,
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("enable subscriptions");
        let mut saw_enable_ack = false;
        for _ in 0..16 {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("ack timeout")
                .expect("msg")
                .expect("ok");
            if let TungMsg::Text(t) = msg
                && t.contains("stream_control_ack")
                && t.contains("\"audio\":true")
                && t.contains("\"secondary\":true")
                && t.contains("\"lockscreen_preview\":true")
            {
                saw_enable_ack = true;
                break;
            }
        }
        assert!(saw_enable_ack);

        // Enqueue a burst of lockscreen preview video, secondary video, and audio frames, then
        // immediately unsubscribe from all three before draining.
        let preview_frame = Bytes::from(
            MuxFrame::new(
                ChannelId::VideoPrimary,
                FrameFlags::KEYFRAME,
                777_000,
                b"\xff\xd8PREVIEW_SECRET_PIXELS\xff\xd9".to_vec(),
            )
            .expect("preview mux")
            .encode()
            .expect("encode preview"),
        );
        let secondary_frame = Bytes::from(
            MuxFrame::new(
                ChannelId::VideoSecondary,
                FrameFlags::KEYFRAME,
                777_002,
                b"\xff\xd8SECONDARY_STALE_PIXELS\xff\xd9".to_vec(),
            )
            .expect("sec mux")
            .encode()
            .expect("encode sec"),
        );
        let audio_frame = Bytes::from(
            MuxFrame::new(
                ChannelId::Audio,
                FrameFlags::NONE,
                777_001,
                vec![0x5Au8; 160],
            )
            .expect("audio mux")
            .encode()
            .expect("encode audio"),
        );
        for i in 0u64..8 {
            let _ = dev.ws_tx.send(WsBroadcastEvent::HumanPreviewMuxFrame {
                channel: ChannelId::VideoPrimary,
                pts_us: 800_000 + i,
                bytes: preview_frame.clone(),
            });
            let _ = dev.ws_tx.send(WsBroadcastEvent::HumanPreviewMuxFrame {
                channel: ChannelId::VideoSecondary,
                pts_us: 801_000 + i,
                bytes: secondary_frame.clone(),
            });
            let _ = dev.audio_tx.send(audio_frame.clone());
        }

        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "audio": false,
                "secondary": false,
                "lockscreen_preview": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("disable subscriptions");

        let mut saw_disable_ack = false;
        let drain_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_disable_ack && tokio::time::Instant::now() < drain_dl {
            if let Ok(Some(Ok(TungMsg::Text(t)))) =
                tokio::time::timeout(Duration::from_millis(200), ws.next()).await
                && t.contains("stream_control_ack")
                && t.contains("\"audio\":false")
                && t.contains("\"secondary\":false")
                && t.contains("\"lockscreen_preview\":false")
            {
                saw_disable_ack = true;
            }
        }
        assert!(saw_disable_ack, "must receive disable stream_control_ack");

        ws.send(TungMsg::Text(
            serde_json::json!({"type": "ping"}).to_string().into(),
        ))
        .await
        .expect("send ping");

        let mut saw_pong = false;
        let verify_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_pong && tokio::time::Instant::now() < verify_dl {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("verify timeout")
                .expect("verify frame")
                .expect("verify ok");
            match msg {
                TungMsg::Text(t) if t.contains("\"type\":\"pong\"") => {
                    saw_pong = true;
                }
                TungMsg::Binary(raw) => {
                    let parsed = MuxFrame::decode(&raw).expect("valid mux frame");
                    assert_ne!(
                        parsed.header.channel,
                        ChannelId::Audio,
                        "zero old audio frames may leak after stream_control_ack(audio=false)"
                    );
                    assert_ne!(
                        parsed.header.channel,
                        ChannelId::VideoSecondary,
                        "zero old secondary frames may leak after stream_control_ack(secondary=false)"
                    );
                    if parsed.header.channel == ChannelId::VideoPrimary {
                        assert!(
                            parsed.header.flags.contains(FrameFlags::PRIVACY_BLANK)
                                && parsed.payload.is_empty(),
                            "zero old lockscreen preview pixels may leak after stream_control_ack(lockscreen_preview=false)"
                        );
                    }
                }
                _ => {}
            }
        }
        assert!(saw_pong);

        let _ = ws.close(None).await;
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn ws_blocked_physical_fallback_input_still_releases_viewer_on_send_deadline() {
        use axum::Router;
        use axum::routing::get;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message as TungMsg;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use uniodeck_adapters::DeviceIdentity;
        use uniodeck_core::{LeaseGateConfig, TokenConfig};
        use uniodeck_proto::InputEventKind;

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-ws-blocked-input");
        std::fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("blk_inp_")
            .tempdir_in(&base)
            .unwrap();

        let tokens = TokenConfig::new("c".repeat(64), "d".repeat(64));
        let mut mgr = crate::device_manager::DeviceManager::new_live_dev(
            dir.path().to_path_buf(),
            tokens.clone(),
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr.set_tool_bins_for_test("/bin/false", "/bin/false");
        let devices = Arc::new(mgr);
        let dev = devices
            .register_device(DeviceIdentity {
                device_id: "PHYS-BLK-WS".to_owned(),
                serial: "PHYS-BLK-WS".to_owned(),
                product: Some("generic".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .unwrap();

        // Hold transport_lock indefinitely to simulate a long blocking physical operation
        // while a client sends a CH_INPUT frame that hits the HDC fallback path.
        let held_transport_lock = dev.lifecycle.transport_lock().acquire("held_by_test").await;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin_allowlist = crate::auth::OriginAllowlist::new(addr.port(), &[]);
        let state = Arc::new(AppState {
            devices: Arc::clone(&devices),
            tokens: tokens.clone(),
            origin_allowlist,
            runtime_info: crate::auth::DaemonRuntimeInfo {
                pid: std::process::id(),
                bind_addr: addr.to_string(),
                human_token: tokens.human_token.clone(),
                agent_token: tokens.agent_token.clone(),
                started_at_ms: 0,
                version: "test".to_owned(),
            },
        });

        let test_send_timeout = Duration::from_millis(250);
        let router = Router::new()
            .route(
                "/ws/v1/devices/{id}",
                get(
                    move |State(st): State<Arc<AppState>>,
                          Path(id): Path<String>,
                          ws: WebSocketUpgrade| async move {
                        let d = st.devices.get_device(&id).unwrap();
                        ws.on_upgrade(move |socket| {
                            handle_ws_connection_with_send_timeout(socket, st, d, test_send_timeout)
                        })
                    },
                ),
            )
            .with_state(state);

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let ws_url = format!("ws://127.0.0.1:{}/ws/v1/devices/PHYS-BLK-WS", addr.port());
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            "Origin",
            format!("http://127.0.0.1:{}", addr.port()).parse().unwrap(),
        );
        let (ws_client, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let (mut client_write, mut client_read) = ws_client.split();

        client_write
            .send(TungMsg::Text(
                serde_json::json!({
                    "type": "auth",
                    "token": tokens.human_token,
                    "role": "control",
                    "codecs": ["mjpeg"]
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let auth_ok = tokio::time::timeout(Duration::from_secs(2), client_read.next())
            .await
            .expect("auth_ok")
            .expect("frame")
            .expect("ok");
        assert!(matches!(auth_ok, TungMsg::Text(t) if t.contains("auth_ok")));

        let active_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while dev.stream_hub.active_viewers() == 0 && tokio::time::Instant::now() < active_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dev.stream_hub.active_viewers(), 1);

        // Send a CH_INPUT key tap that blocks on the held transport_lock in the input worker.
        let key_down = InputEvent {
            event_kind: InputEventKind::KeyDown,
            display_id: DisplayId::Primary,
            pointer_or_slot: 0,
            x_or_keycode: 1,
            y_or_scancode: 0,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers: 0,
        };
        let input_frame = MuxFrame::new(
            ChannelId::Input,
            FrameFlags::NONE,
            999,
            key_down.encode().unwrap().to_vec(),
        )
        .unwrap()
        .encode()
        .unwrap();
        client_write
            .send(TungMsg::Binary(Bytes::from(input_frame)))
            .await
            .unwrap();

        // Stop reading from client_read and saturate TCP send buffers so the writer hits send_timeout.
        let dev_flood = Arc::clone(&dev);
        let flood_task = tokio::spawn(async move {
            let payload = Bytes::from(vec![0xCDu8; 512 * 1024]);
            for seq in 1u64..=120 {
                dev_flood.broadcast_video_mux_frame(
                    ChannelId::VideoPrimary,
                    seq * 16_000,
                    true,
                    BroadcastVideoFormat::StillImage,
                    payload.clone(),
                    None,
                    false,
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        // Viewer guard MUST be released promptly on writer send_timeout EVEN WHILE transport_lock is held!
        let release_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while dev.stream_hub.active_viewers() > 0 && tokio::time::Instant::now() < release_deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            dev.stream_hub.active_viewers(),
            0,
            "blocked physical fallback input must never delay viewer release after send timeout"
        );

        flood_task.abort();
        drop(held_transport_lock);
        drop(client_read);
        drop(client_write);
        server.abort();
    }

    #[tokio::test]
    async fn ws_normal_yuv_ring_unsubscribe_filters_and_invalidates_stale_secondary_then_resumes() {
        use axum::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message as TungMsg;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use uniodeck_adapters::DeviceIdentity;

        use crate::device_manager::LatestYuvFrame;
        use crate::{DaemonLaunchConfig, start_daemon};

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-ws-yuv-ring-sec-unsub");
        std::fs::create_dir_all(&base).expect("create test base");
        let work = tempfile::Builder::new()
            .prefix("ws_yuv_unsub_")
            .tempdir_in(&base)
            .expect("tempdir");

        let daemon = start_daemon(DaemonLaunchConfig {
            state_dir: work.path().join("state"),
            ..DaemonLaunchConfig::default()
        })
        .await
        .expect("start daemon");

        let dev = daemon
            .state
            .devices
            .register_simulated_device(DeviceIdentity {
                device_id: "yuv-unsub-01".to_owned(),
                serial: "MOCKYUV01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");

        let ws_url = format!(
            "ws://{}/ws/v1/devices/yuv-unsub-01",
            daemon.runtime_info.bind_addr
        );
        let origin = format!("http://{}", daemon.runtime_info.bind_addr);
        let mut req = ws_url.into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", HeaderValue::from_str(&origin).expect("origin"));
        let (mut ws, _) = tokio_tungstenite::connect_async(req)
            .await
            .expect("connect ws");

        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "auth",
                "token": daemon.runtime_info.human_token,
                "role": "control",
                "codecs": ["webgl-yuv420p"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send auth");
        let auth_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("auth timeout")
            .expect("auth frame")
            .expect("auth ok");
        assert!(matches!(auth_msg, TungMsg::Text(t) if t.contains("auth_ok")));

        let make_yuv_frame = |channel: ChannelId, pts_us: u64, tag: &[u8]| -> LatestYuvFrame {
            let mut payload = b"YU12".to_vec();
            payload.extend_from_slice(tag);
            let wire = Bytes::from(
                MuxFrame::new(channel, FrameFlags::KEYFRAME, pts_us, payload)
                    .expect("yuv mux")
                    .encode()
                    .expect("encode yuv"),
            );
            LatestYuvFrame {
                seq: dev.next_yuv_seq(),
                channel,
                pts_us,
                wire,
                codec_mime: Some("video/x-raw-yuv420p".to_owned()),
                source: "live_h264",
            }
        };

        // 1. Subscribe to secondary and verify a live secondary YUV frame arrives.
        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "secondary": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("enable secondary");
        let mut saw_enable_ack = false;
        let dl1 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_enable_ack && tokio::time::Instant::now() < dl1 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("enable ack timeout")
                .expect("frame")
                .expect("ok");
            if let TungMsg::Text(t) = msg
                && t.contains("stream_control_ack")
                && t.contains("\"secondary\":true")
            {
                saw_enable_ack = true;
            }
        }
        assert!(saw_enable_ack);

        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            100_000,
            b"LIVE_SEC_BEFORE_UNSUB",
        ));
        let mut saw_live_sec = false;
        let dl2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_live_sec && tokio::time::Instant::now() < dl2 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("live sec timeout")
                .expect("frame")
                .expect("ok");
            if let TungMsg::Binary(raw) = msg
                && let Ok(parsed) = MuxFrame::decode(&raw)
                && parsed.header.channel == ChannelId::VideoSecondary
                && parsed.payload.ends_with(b"LIVE_SEC_BEFORE_UNSUB")
            {
                saw_live_sec = true;
            }
        }
        assert!(
            saw_live_sec,
            "secondary YUV frame must arrive while subscribed"
        );

        // 2. Pre-populate normal_yuv_ring with stale secondary YUV frames BEFORE sending unsubscribe.
        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            130_000,
            b"STALE_SEC_YUV_RING_1",
        ));
        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            160_000,
            b"STALE_SEC_YUV_RING_2",
        ));

        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "secondary": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("disable secondary");

        let mut saw_disable_ack = false;
        let dl3 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_disable_ack && tokio::time::Instant::now() < dl3 {
            if let Ok(Some(Ok(TungMsg::Text(t)))) =
                tokio::time::timeout(Duration::from_millis(250), ws.next()).await
                && t.contains("stream_control_ack")
                && t.contains("\"secondary\":false")
            {
                saw_disable_ack = true;
            }
        }
        assert!(
            saw_disable_ack,
            "must receive stream_control_ack(secondary=false)"
        );

        // 3. After disable ack, push another secondary frame (must be filtered) AND a primary frame
        // (forces normal_yuv_rx.changed() to wake and drain the ring) plus ping/pong barrier.
        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            190_000,
            b"UNSUB_SEC_YUV_MUST_SKIP",
        ));
        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoPrimary,
            220_000,
            b"PRI_YUV_STILL_FLOWS",
        ));
        ws.send(TungMsg::Text(
            serde_json::json!({"type": "ping"}).to_string().into(),
        ))
        .await
        .expect("send ping");

        let mut saw_pong = false;
        let mut saw_pri_after_unsub = false;
        let dl4 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!saw_pong || !saw_pri_after_unsub) && tokio::time::Instant::now() < dl4 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("verify timeout")
                .expect("frame")
                .expect("ok");
            match msg {
                TungMsg::Text(t) if t.contains("\"type\":\"pong\"") => saw_pong = true,
                TungMsg::Binary(raw) => {
                    let parsed = MuxFrame::decode(&raw).expect("valid mux");
                    assert_ne!(
                        parsed.header.channel,
                        ChannelId::VideoSecondary,
                        "zero stale or unsubscribed secondary YUV frames may arrive after stream_control_ack(secondary=false)"
                    );
                    if parsed.header.channel == ChannelId::VideoPrimary
                        && parsed.payload.ends_with(b"PRI_YUV_STILL_FLOWS")
                    {
                        saw_pri_after_unsub = true;
                    }
                }
                _ => {}
            }
        }
        assert!(saw_pong);
        assert!(saw_pri_after_unsub);

        // 4. Push one more secondary frame while still unsubscribed, then re-subscribe:
        // stale pre-resubscribe frame MUST stay invalidated, while a fresh frame MUST arrive.
        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            250_000,
            b"PRE_RESUB_STALE_SEC",
        ));
        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "secondary": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("re-enable secondary");
        let mut saw_resub_ack = false;
        let dl5 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_resub_ack && tokio::time::Instant::now() < dl5 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("resub ack timeout")
                .expect("frame")
                .expect("ok");
            match msg {
                TungMsg::Text(t)
                    if t.contains("stream_control_ack") && t.contains("\"secondary\":true") =>
                {
                    saw_resub_ack = true;
                }
                TungMsg::Binary(raw) => {
                    let parsed = MuxFrame::decode(&raw).expect("valid mux");
                    assert!(
                        !parsed.payload.ends_with(b"PRE_RESUB_STALE_SEC"),
                        "pre-resubscribe stale secondary YUV frame must not leak"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_resub_ack);

        dev.push_normal_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            280_000,
            b"FRESH_SEC_AFTER_RESUB",
        ));
        let mut saw_fresh_sec = false;
        let dl6 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_fresh_sec && tokio::time::Instant::now() < dl6 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("fresh sec timeout")
                .expect("frame")
                .expect("ok");
            if let TungMsg::Binary(raw) = msg
                && let Ok(parsed) = MuxFrame::decode(&raw)
                && parsed.header.channel == ChannelId::VideoSecondary
            {
                assert!(
                    !parsed.payload.ends_with(b"PRE_RESUB_STALE_SEC")
                        && !parsed.payload.ends_with(b"STALE_SEC_YUV_RING_1")
                        && !parsed.payload.ends_with(b"STALE_SEC_YUV_RING_2")
                        && !parsed.payload.ends_with(b"UNSUB_SEC_YUV_MUST_SKIP"),
                    "no pre-unsubscribe/pre-resubscribe secondary YUV frame may leak after resubscribe"
                );
                if parsed.payload.ends_with(b"FRESH_SEC_AFTER_RESUB") {
                    saw_fresh_sec = true;
                }
            }
        }
        assert!(
            saw_fresh_sec,
            "fresh secondary YUV frame must resume cleanly after resubscribe"
        );

        // 5. Also verify preview_yuv_rx (lockscreen preview YUV ring) secondary unsubscribe &
        // lockscreen_preview disable never leak stale frames after stream_control_ack.
        dev.set_privacy_state(PrivacyStateDto {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: false,
            reason: Some("lockscreen".to_owned()),
            updated_at_ms: 2,
        });
        dev.push_human_preview_yuv_frame(make_yuv_frame(
            ChannelId::VideoSecondary,
            310_000,
            b"STALE_PREVIEW_SEC_YUV",
        ));
        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "secondary": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("disable secondary during preview");
        let mut saw_prev_sec_off = false;
        let dl7 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_prev_sec_off && tokio::time::Instant::now() < dl7 {
            if let Ok(Some(Ok(TungMsg::Text(t)))) =
                tokio::time::timeout(Duration::from_millis(250), ws.next()).await
                && t.contains("stream_control_ack")
                && t.contains("\"secondary\":false")
            {
                saw_prev_sec_off = true;
            }
        }
        assert!(saw_prev_sec_off);

        dev.push_human_preview_yuv_frame(make_yuv_frame(
            ChannelId::VideoPrimary,
            340_000,
            b"PREVIEW_PRI_STILL_FLOWS",
        ));
        ws.send(TungMsg::Text(
            serde_json::json!({"type": "ping"}).to_string().into(),
        ))
        .await
        .expect("send ping after preview sec off");
        let mut saw_pong2 = false;
        let mut saw_preview_pri = false;
        let dl8 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!saw_pong2 || !saw_preview_pri) && tokio::time::Instant::now() < dl8 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("preview verify timeout")
                .expect("frame")
                .expect("ok");
            match msg {
                TungMsg::Text(t) if t.contains("\"type\":\"pong\"") => saw_pong2 = true,
                TungMsg::Binary(raw) => {
                    let parsed = MuxFrame::decode(&raw).expect("valid mux");
                    assert_ne!(
                        parsed.header.channel,
                        ChannelId::VideoSecondary,
                        "zero stale secondary preview YUV frames may arrive after unsubscribe"
                    );
                    if parsed.header.channel == ChannelId::VideoPrimary
                        && parsed.payload.ends_with(b"PREVIEW_PRI_STILL_FLOWS")
                    {
                        saw_preview_pri = true;
                    }
                }
                _ => {}
            }
        }
        assert!(saw_pong2);
        assert!(saw_preview_pri);

        // Pre-populate preview YUV ring then disable lockscreen_preview -> zero stale preview pixels.
        dev.push_human_preview_yuv_frame(make_yuv_frame(
            ChannelId::VideoPrimary,
            370_000,
            b"STALE_PREVIEW_PRI_AFTER_DISABLE",
        ));
        ws.send(TungMsg::Text(
            serde_json::json!({
                "type": "stream_control",
                "lockscreen_preview": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("disable lockscreen_preview");
        let mut saw_prev_off = false;
        let dl9 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_prev_off && tokio::time::Instant::now() < dl9 {
            if let Ok(Some(Ok(TungMsg::Text(t)))) =
                tokio::time::timeout(Duration::from_millis(250), ws.next()).await
                && t.contains("stream_control_ack")
                && t.contains("\"lockscreen_preview\":false")
            {
                saw_prev_off = true;
            }
        }
        assert!(saw_prev_off);

        ws.send(TungMsg::Text(
            serde_json::json!({"type": "ping"}).to_string().into(),
        ))
        .await
        .expect("send final ping");
        let mut saw_pong3 = false;
        let dl10 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_pong3 && tokio::time::Instant::now() < dl10 {
            let msg = tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .expect("final ping timeout")
                .expect("frame")
                .expect("ok");
            match msg {
                TungMsg::Text(t) if t.contains("\"type\":\"pong\"") => saw_pong3 = true,
                TungMsg::Binary(raw) => {
                    let parsed = MuxFrame::decode(&raw).expect("valid mux");
                    assert!(
                        !parsed.payload.ends_with(b"STALE_PREVIEW_PRI_AFTER_DISABLE"),
                        "stale preview YUV frame must never arrive after lockscreen_preview=false ack"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_pong3);

        let _ = ws.close(None).await;
        daemon.shutdown().await;
    }
}
