//! WebSocket endpoint (`/ws/v1/devices/{id}`) with exact-port `Origin` validation,
//! mandatory 2-second first-frame JSON authentication, strict `spectator`/lock input blocking,
//! bidirectional JSON notifications + 16-byte `mux-frame-v1` binary multiplexing, and automatic
//! `LeaseGate` human WebSocket heartbeat refresh.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uniodeck_adapters::ExternalLeaseSnapshot;
use uniodeck_core::{CallerAuth, LeaseGateState, PhysicalDisplayHealthSnapshot};
use uniodeck_proto::{ChannelId, DisplayId, FrameFlags, InputEvent, MUX_MAGIC, MuxFrame};

use crate::AppState;
use crate::auth::{ApiError, AuthenticatedCaller, authenticate_token, validate_origin_header};
use crate::device_manager::{
    BroadcastVideoFormat, CapabilityManifestDto, ManagedDevice, PrivacyStateDto,
    TelemetrySnapshotDto, WsBroadcastEvent,
};
use crate::live_streamer::ViewerSubscriptionGuard;

/// Mandatory first-frame JSON authentication deadline (`2000 ms`).
pub const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(2);

/// Periodic server-initiated WebSocket `Ping` interval (`20 s`).
pub const WS_SERVER_PING_INTERVAL: Duration = Duration::from_secs(20);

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
}

#[derive(Debug)]
struct ViewerVideoState {
    active_mode: &'static str,
    active_codec_mime: Option<String>,
    mse_init_sent: bool,
    mse_awaiting_keyframe: bool,
    mse_last_human_preview: Option<bool>,
    raw_nal_awaiting_keyframe: bool,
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
            mjpeg_h264_announced_source: None,
            yuv_h264_announced_source: None,
        }
    }

    fn reset_mse_sync(&mut self) {
        self.mse_init_sent = false;
        self.mse_awaiting_keyframe = true;
        self.mse_last_human_preview = None;
        self.raw_nal_awaiting_keyframe = true;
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

async fn send_stream_mode_json(
    socket: &mut WebSocket,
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
    socket
        .send(Message::Text(payload.to_string().into()))
        .await
        .is_ok()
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

async fn handle_ws_connection(
    mut socket: WebSocket,
    state: Arc<AppState>,
    device: Arc<ManagedDevice>,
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
    };
    if let Ok(encoded) = serde_json::to_string(&auth_ok)
        && socket.send(Message::Text(encoded.into())).await.is_err()
    {
        return;
    }

    let mut viewer_state = ViewerVideoState::new(negotiated_video, initial_codec_mime);

    // Immediately push cached MSE `ftyp+moov` init segment for mid-stream H.264 joiners.
    if let Some(init_bytes) = initial_init_segment
        && let Some(wire) = encode_init_mux_frame(ChannelId::VideoPrimary, 0, &init_bytes)
    {
        if socket.send(Message::Binary(wire)).await.is_err() {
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

    // 3. Maintain a 20-second server Ping interval alongside broadcast fanout & client input.
    let mut ping_interval = tokio::time::interval(WS_SERVER_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if socket
                    .send(Message::Ping(Bytes::from_static(b"uniodeck-ping")))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            bcast = rx.recv() => {
                match bcast {
                    Ok(WsBroadcastEvent::JsonText(txt)) => {
                        if socket.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                    Ok(WsBroadcastEvent::BinaryMuxFrame(bytes)) => {
                        if is_privacy_blank_mux_wire(&bytes) {
                            viewer_state.reset_mse_sync();
                        }
                        if socket.send(Message::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Ok(WsBroadcastEvent::HumanPreviewMuxFrame {
                        channel,
                        pts_us,
                        bytes,
                    }) => {
                        if caller.is_human() && viewer_guard.human_preview_enabled() {
                            if socket.send(Message::Binary(bytes)).await.is_err() {
                                break;
                            }
                        } else {
                            viewer_state.reset_mse_sync();
                            if let Ok(blank) = MuxFrame::privacy_blank(channel, pts_us)
                                && let Ok(encoded) = blank.encode()
                                && socket
                                    .send(Message::Binary(Bytes::from(encoded)))
                                    .await
                                    .is_err()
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
                                    && socket
                                        .send(Message::Binary(Bytes::from(encoded)))
                                        .await
                                        .is_err()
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
                                    if !send_stream_mode_json(&mut socket, "mjpeg-delta", None, src)
                                        .await
                                    {
                                        break;
                                    }
                                }
                                if socket.send(Message::Binary(bytes)).await.is_err() {
                                    break;
                                }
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
                                    if !send_stream_mode_json(
                                        &mut socket,
                                        "mjpeg-delta",
                                        codec_mime.as_deref(),
                                        src,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                if socket.send(Message::Binary(bytes)).await.is_err() {
                                    break;
                                }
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
                                    if !send_stream_mode_json(
                                        &mut socket,
                                        "raw-nal",
                                        codec_mime.as_deref(),
                                        device.stream_source_label(),
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                if viewer_state.raw_nal_awaiting_keyframe {
                                    if !is_keyframe {
                                        continue;
                                    }
                                    viewer_state.raw_nal_awaiting_keyframe = false;
                                }
                                if socket.send(Message::Binary(bytes)).await.is_err() {
                                    break;
                                }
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
                                if upgrading || codec_changed {
                                    viewer_state.active_mode = "fmp4-lowlatency";
                                    viewer_state.active_codec_mime = codec_mime.clone();
                                    if !send_stream_mode_json(
                                        &mut socket,
                                        "fmp4-lowlatency",
                                        codec_mime.as_deref(),
                                        device.stream_source_label(),
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                if socket.send(Message::Binary(bytes)).await.is_err() {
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
                                    if upgrading || codec_changed {
                                        viewer_state.active_mode = "fmp4-lowlatency";
                                        viewer_state.active_codec_mime = effective_mime.clone();
                                        if !send_stream_mode_json(
                                            &mut socket,
                                            "fmp4-lowlatency",
                                            effective_mime.as_deref(),
                                            device.stream_source_label(),
                                        )
                                        .await
                                        {
                                            break;
                                        }
                                    }
                                    if let Some(init_wire) =
                                        encode_init_mux_frame(channel, pts_us, &init_bytes)
                                    {
                                        if socket.send(Message::Binary(init_wire)).await.is_err() {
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
                                if socket.send(Message::Binary(bytes)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Drop stale queued frames cleanly without stalling live view; resync on next IDR.
                        viewer_state.mse_awaiting_keyframe = true;
                        viewer_state.raw_nal_awaiting_keyframe = true;
                        if let Some(agent) = device.agent_session() {
                            let _ = agent.request_idr(0);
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
                        if viewer_state.active_mode != "yuv420p-webgl"
                            || viewer_state.yuv_h264_announced_source != Some(frame.source)
                        {
                            viewer_state.active_mode = "yuv420p-webgl";
                            viewer_state.active_codec_mime = frame.codec_mime.clone();
                            viewer_state.yuv_h264_announced_source = Some(frame.source);
                            if !send_stream_mode_json(
                                &mut socket,
                                "yuv420p-webgl",
                                frame.codec_mime.as_deref(),
                                frame.source,
                            )
                            .await
                            {
                                write_failed = true;
                                break;
                            }
                        }
                        if socket.send(Message::Binary(frame.wire)).await.is_err() {
                            write_failed = true;
                            break;
                        }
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
                        if viewer_state.active_mode != "yuv420p-webgl"
                            || viewer_state.yuv_h264_announced_source != Some(frame.source)
                        {
                            viewer_state.active_mode = "yuv420p-webgl";
                            viewer_state.active_codec_mime = frame.codec_mime.clone();
                            viewer_state.yuv_h264_announced_source = Some(frame.source);
                            if !send_stream_mode_json(
                                &mut socket,
                                "yuv420p-webgl",
                                frame.codec_mime.as_deref(),
                                frame.source,
                            )
                            .await
                            {
                                write_failed = true;
                                break;
                            }
                        }
                        if socket.send(Message::Binary(frame.wire)).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                    if write_failed {
                        break;
                    }
                }
            }
            incoming = socket.recv() => {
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
                        if !handle_client_binary(&mut socket, &device, &gate, &caller, role, &raw).await {
                            break;
                        }
                    }
                    Message::Text(txt) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                        if !handle_client_text(
                            &mut socket,
                            &device,
                            &gate,
                            &caller,
                            &mut viewer_guard,
                            &mut viewer_state,
                            &txt,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        if let AuthenticatedCaller::Human { ref token } = caller {
                            let _ = gate.human_ws_heartbeat(&CallerAuth::Human {
                                token: token.clone(),
                            });
                        }
                        if socket.send(Message::Pong(payload)).await.is_err() {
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
}

async fn handle_client_binary(
    socket: &mut WebSocket,
    device: &ManagedDevice,
    gate: &uniodeck_core::LeaseGate,
    caller: &AuthenticatedCaller,
    role: WsRole,
    raw: &[u8],
) -> bool {
    let frame = match MuxFrame::decode(raw) {
        Ok(f) => f,
        Err(err) => {
            send_ws_error(
                socket,
                "error",
                "ERR_INVALID_MUX_FRAME",
                format!("Invalid 16B mux frame: {err}"),
            )
            .await;
            return true;
        }
    };

    if frame.header.channel == ChannelId::Input {
        if role == WsRole::Spectator {
            send_ws_error(
                socket,
                "error",
                "ERR_SPECTATOR_READONLY",
                "Spectator WebSocket sessions cannot inject input".to_owned(),
            )
            .await;
            return true;
        }

        let current_gate = gate.state();
        match caller {
            AuthenticatedCaller::Human { .. } => {
                if matches!(
                    current_gate,
                    LeaseGateState::AiActive | LeaseGateState::DrainingAtomic
                ) {
                    send_ws_error(
                        socket,
                        "error",
                        "ERR_INPUT_LOCKED",
                        format!(
                            "Input blocked while gate is {current_gate:?}; trigger takeover first"
                        ),
                    )
                    .await;
                    return true;
                }
            }
            AuthenticatedCaller::Agent { .. } => {
                let Ok(agent_auth) = caller.into_mutation_caller() else {
                    send_ws_error(
                        socket,
                        "error",
                        "ERR_MISSING_CALLER_SESSION",
                        "Agent WebSocket input requires caller_session_id".to_owned(),
                    )
                    .await;
                    return true;
                };
                if let Err(err) = gate.authorize_mutation(&agent_auth).await {
                    send_ws_error(socket, "error", err.error_code(), err.to_string()).await;
                    return true;
                }
            }
        }

        let input_event = match InputEvent::decode(&frame.payload) {
            Ok(ev) => ev,
            Err(err) => {
                send_ws_error(
                    socket,
                    "error",
                    "ERR_INVALID_INPUT_RECORD",
                    format!("Invalid 24B CH_INPUT payload: {err}"),
                )
                .await;
                return true;
            }
        };

        if let Err(err) = device.dispatch_input_event(&input_event).await {
            send_ws_error(socket, "error", "ERR_INPUT_DISPATCH", err.to_string()).await;
            return true;
        }

        if caller.is_human() {
            let blanked = device.privacy_state.read().blanked;
            gate.record_human_input(blanked);
        }

        let ack = serde_json::json!({
            "type": "input_ack",
            "pts_us": frame.header.pts_us,
        });
        return socket
            .send(Message::Text(ack.to_string().into()))
            .await
            .is_ok();
    }

    let ack = serde_json::json!({
        "type": "mux_ack",
        "channel_id": frame.header.channel.as_u8(),
        "pts_us": frame.header.pts_us,
        "payload_len": frame.payload.len(),
    });
    socket
        .send(Message::Text(ack.to_string().into()))
        .await
        .is_ok()
}

async fn handle_client_text(
    socket: &mut WebSocket,
    device: &ManagedDevice,
    gate: &uniodeck_core::LeaseGate,
    caller: &AuthenticatedCaller,
    viewer_guard: &mut ViewerSubscriptionGuard,
    viewer_state: &mut ViewerVideoState,
    raw_text: &str,
) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_text) else {
        send_ws_error(
            socket,
            "error",
            "ERR_INVALID_JSON",
            "Malformed JSON text message".to_owned(),
        )
        .await;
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
            socket
                .send(Message::Text(pong.to_string().into()))
                .await
                .is_ok()
        }
        "request_idr" => {
            let display_raw = val
                .get("display_id")
                .and_then(|v| v.as_u64())
                .and_then(|n| u8::try_from(n).ok())
                .unwrap_or(0);
            let display_id = DisplayId::try_from(display_raw).unwrap_or(DisplayId::Primary);
            let idr_request_count = device.request_idr(display_id).await;
            let resp = serde_json::json!({
                "type": "idr_queued",
                "ok": true,
                "display_id": display_id.as_u8(),
                "idr_request_count": idr_request_count,
            });
            socket
                .send(Message::Text(resp.to_string().into()))
                .await
                .is_ok()
        }
        "stream_control" => {
            let want_sec = val.get("secondary").and_then(|v| v.as_bool());
            let want_aud = val.get("audio").and_then(|v| v.as_bool());
            let want_lockscreen_preview = val.get("lockscreen_preview").and_then(|v| v.as_bool());
            let prev_preview = viewer_guard.human_preview_enabled();
            viewer_guard.update_subscriptions(want_sec, want_aud, want_lockscreen_preview);
            if prev_preview != viewer_guard.human_preview_enabled() {
                viewer_state.reset_mse_sync();
            }
            let (pri, sec, aud) = device.viewer_stream_requirements();
            let src = device.stream_source_label();
            let resp = serde_json::json!({
                "type": "stream_control_ack",
                "ok": true,
                "primary": pri,
                "secondary": sec,
                "audio": aud,
                "lockscreen_preview": viewer_guard.human_preview_enabled(),
                "source": src,
                "transport": src,
            });
            socket
                .send(Message::Text(resp.to_string().into()))
                .await
                .is_ok()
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
        let _ = socket.send(Message::Text(encoded.into())).await;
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
}
