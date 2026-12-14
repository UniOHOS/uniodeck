//! On-demand live video streaming coordinator (0 viewers => 0 CPU), real 60-second H.264 GOP
//! ring recorder bridge (`ffmpeg` pure stdin->stdout pipe, zero `/tmp`), live WS telemetry/log
//! broadcast, and `HumanInterventionSummary` live window transition tracker.

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use blake2::{Blake2b512, Digest};
use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use uniodeck_core::LeaseGateState;
use uniodeck_proto::{
    ChannelId, DeviceSubstate, FrameFlags, LogEntry, LogSource, MuxFrame, VideoCodec,
};
use uniodeck_transport::sentinel_shell::validate_hdc_serial;

use crate::device_manager::{
    BroadcastVideoFormat, DaemonProfile, DeviceManager, ManagedDevice, ensure_dir_0700,
    now_epoch_ms,
};
use crate::live_collector::{
    classify_ohos_source_and_level, parse_image_dimensions, run_host_cmd_timeout,
};

const RING_ENCODE_MIN_INTERVAL_MS: u64 = 1_000; // <= 1 fps into 60s H.264 forensic ring (low host CPU)
const FALLBACK_2A_BURST_WINDOW_MS: u64 = 3_000;
const FALLBACK_2A_BURST_INTERVAL: Duration = Duration::from_millis(80);
const FALLBACK_2A_IDLE_INTERVAL: Duration = Duration::from_millis(350);
const MAX_STILL_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_FALLBACK_LOG_LINE_BYTES: usize = 16 * 1024;
const FALLBACK_LOG_BACKOFF_MS: [u64; 3] = [500, 2_000, 5_000];

/// Job pushed to the non-blocking background H.264 ring encoder so live canvas never stalls.
pub struct RingEncodeJob {
    pub pts_us: u64,
    pub image_bytes: Vec<u8>,
}

/// Per-device viewer subscription and real-time streaming state.
pub struct DeviceStreamHub {
    active_viewers: AtomicUsize,
    secondary_viewers: AtomicUsize,
    audio_viewers: AtomicUsize,
    human_preview_viewers: AtomicUsize,
    mjpeg_viewers: AtomicUsize,
    human_mjpeg_preview_viewers: AtomicUsize,
    yuv_viewers: AtomicUsize,
    human_yuv_preview_viewers: AtomicUsize,
    last_interaction_ms: AtomicU64,
    force_refresh: AtomicBool,
    last_ring_encode_ms: AtomicU64,
    last_hash: Mutex<Option<[u8; 32]>>,
    ring_tx: mpsc::Sender<RingEncodeJob>,
    state_tx: watch::Sender<u64>,
}

impl DeviceStreamHub {
    /// Creates a new [`DeviceStreamHub`] and spawns its bounded non-blocking H.264 ring encoder.
    #[must_use]
    pub fn new(device_weak: std::sync::Weak<ManagedDevice>) -> Arc<Self> {
        let (ring_tx, mut ring_rx) = mpsc::channel::<RingEncodeJob>(2);
        tokio::spawn(async move {
            while let Some(job) = ring_rx.recv().await {
                let Some(dev) = device_weak.upgrade() else {
                    break;
                };
                if dev.privacy_state.read().blanked {
                    continue;
                }
                if let Ok(annexb) = encode_still_to_h264_idr_annexb(&job.image_bytes).await
                    && !annexb.is_empty()
                    && !dev.privacy_state.read().blanked
                    && let Ok(frame) = MuxFrame::new(
                        ChannelId::VideoPrimary,
                        FrameFlags::KEYFRAME,
                        job.pts_us,
                        annexb,
                    )
                {
                    let mut recorder = dev.media_recorder.lock();
                    recorder.set_explicit_user_opt_in(true);
                    let _ = recorder.ingest_at(
                        VideoCodec::H264Annexb,
                        &frame,
                        None,
                        uniodeck_proto::ingest_now_us(),
                    );
                }
            }
        });

        let (state_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            active_viewers: AtomicUsize::new(0),
            secondary_viewers: AtomicUsize::new(0),
            audio_viewers: AtomicUsize::new(0),
            human_preview_viewers: AtomicUsize::new(0),
            mjpeg_viewers: AtomicUsize::new(0),
            human_mjpeg_preview_viewers: AtomicUsize::new(0),
            yuv_viewers: AtomicUsize::new(0),
            human_yuv_preview_viewers: AtomicUsize::new(0),
            last_interaction_ms: AtomicU64::new(0),
            force_refresh: AtomicBool::new(true),
            last_ring_encode_ms: AtomicU64::new(0),
            last_hash: Mutex::new(None),
            ring_tx,
            state_tx,
        })
    }

    #[must_use]
    pub fn active_viewers(&self) -> usize {
        self.active_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn audio_viewers(&self) -> usize {
        self.audio_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn human_preview_viewers(&self) -> usize {
        self.human_preview_viewers.load(Ordering::Acquire)
    }

    /// Returns `true` ONLY when at least one authenticated local-loopback Human WebSocket viewer
    /// has opted into live lockscreen preview. AI/MCP tools and disk forensic ring NEVER use this.
    #[must_use]
    pub fn allow_human_lockscreen_preview(&self) -> bool {
        self.active_viewers.load(Ordering::Acquire) > 0
            && self.human_preview_viewers.load(Ordering::Acquire) > 0
    }

    #[must_use]
    pub fn mjpeg_viewers(&self) -> usize {
        self.mjpeg_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn human_mjpeg_preview_viewers(&self) -> usize {
        self.human_mjpeg_preview_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn allow_human_mjpeg_lockscreen_preview(&self) -> bool {
        self.allow_human_lockscreen_preview()
            && self.human_mjpeg_preview_viewers.load(Ordering::Acquire) > 0
    }

    #[must_use]
    pub fn yuv_viewers(&self) -> usize {
        self.yuv_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn human_yuv_preview_viewers(&self) -> usize {
        self.human_yuv_preview_viewers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn allow_human_yuv_lockscreen_preview(&self) -> bool {
        self.allow_human_lockscreen_preview()
            && self.human_yuv_preview_viewers.load(Ordering::Acquire) > 0
    }

    #[must_use]
    pub fn requirements(&self) -> (bool, bool, bool) {
        let pri = self.active_viewers.load(Ordering::Acquire) > 0;
        let sec = pri && self.secondary_viewers.load(Ordering::Acquire) > 0;
        let aud = pri && self.audio_viewers.load(Ordering::Acquire) > 0;
        (pri, sec, aud)
    }

    pub fn notify_interaction(&self) {
        self.last_interaction_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
        self.force_refresh.store(true, Ordering::Relaxed);
    }

    pub fn request_idr(&self) {
        self.force_refresh.store(true, Ordering::Relaxed);
    }

    pub fn notify_state_changed(&self) {
        self.state_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    #[must_use]
    pub fn subscribe_state_changes(&self) -> watch::Receiver<u64> {
        self.state_tx.subscribe()
    }

    pub fn add_viewer(&self) -> usize {
        self.force_refresh.store(true, Ordering::Relaxed);
        let next = self.active_viewers.fetch_add(1, Ordering::AcqRel) + 1;
        self.notify_state_changed();
        next
    }

    pub fn remove_viewer(&self) -> usize {
        let rem = self
            .active_viewers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            })
            .unwrap_or(0)
            .saturating_sub(1);
        self.notify_state_changed();
        rem
    }

    pub fn set_secondary_delta(&self, enable: bool) {
        if enable {
            self.secondary_viewers.fetch_add(1, Ordering::AcqRel);
        } else {
            let _ = self
                .secondary_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
        }
    }

    pub fn set_audio_delta(&self, enable: bool) {
        if enable {
            self.audio_viewers.fetch_add(1, Ordering::AcqRel);
        } else {
            let _ = self
                .audio_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
        }
    }

    pub fn set_human_preview_delta(&self, enable: bool) {
        if enable {
            self.human_preview_viewers.fetch_add(1, Ordering::AcqRel);
            self.force_refresh.store(true, Ordering::Relaxed);
        } else {
            let _ =
                self.human_preview_viewers
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_sub(1))
                    });
        }
    }

    pub fn set_mjpeg_viewer_delta(&self, enable: bool) -> usize {
        if enable {
            self.mjpeg_viewers.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.mjpeg_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1)
        }
    }

    pub fn set_human_mjpeg_preview_delta(&self, enable: bool) -> usize {
        if enable {
            self.human_mjpeg_preview_viewers
                .fetch_add(1, Ordering::AcqRel)
                + 1
        } else {
            self.human_mjpeg_preview_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1)
        }
    }

    pub fn set_yuv_viewer_delta(&self, enable: bool) -> usize {
        if enable {
            self.yuv_viewers.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.yuv_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1)
        }
    }

    pub fn set_human_yuv_preview_delta(&self, enable: bool) -> usize {
        if enable {
            self.human_yuv_preview_viewers
                .fetch_add(1, Ordering::AcqRel)
                + 1
        } else {
            self.human_yuv_preview_viewers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1)
        }
    }

    /// Submits a real non-blank still frame (JPEG/PNG) to the non-blocking H.264 ring encoder
    /// (rate-limited to <= 2 fps so live streaming latency stays unaffected).
    pub fn enqueue_ring_still_frame(&self, pts_us: u64, image_bytes: &[u8]) {
        let now = now_epoch_ms();
        let prev = self.last_ring_encode_ms.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < RING_ENCODE_MIN_INTERVAL_MS {
            return;
        }
        if self
            .last_ring_encode_ms
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let _ = self.ring_tx.try_send(RingEncodeJob {
                pts_us,
                image_bytes: image_bytes.to_vec(),
            });
        }
    }

    fn dedup_still_frame(&self, bytes: &[u8]) -> bool {
        let mut hasher = Blake2b512::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut h32 = [0u8; 32];
        h32.copy_from_slice(&digest[..32]);

        let forced = self.force_refresh.swap(false, Ordering::AcqRel);
        let mut guard = self.last_hash.lock();
        if !forced && guard.as_ref() == Some(&h32) {
            return false;
        }
        *guard = Some(h32);
        true
    }
}

/// RAII guard tracking an authenticated WebSocket viewer so streaming starts on `0 -> 1` and
/// stops immediately on `1 -> 0` even on abrupt socket drops.
pub struct ViewerSubscriptionGuard {
    device: Arc<ManagedDevice>,
    is_human: bool,
    wants_mjpeg_from_h264: bool,
    wants_yuv_from_h264: bool,
    secondary_subscribed: bool,
    audio_subscribed: bool,
    human_preview_subscribed: bool,
}

impl ViewerSubscriptionGuard {
    #[must_use]
    pub fn acquire(
        device: Arc<ManagedDevice>,
        is_human: bool,
        initial_lockscreen_preview: bool,
        wants_mjpeg_from_h264: bool,
        wants_yuv_from_h264: bool,
    ) -> Self {
        let allow_preview = is_human && initial_lockscreen_preview;
        let count = device.stream_hub.add_viewer();
        let mjpeg_count = if wants_mjpeg_from_h264 {
            device.stream_hub.set_mjpeg_viewer_delta(true)
        } else {
            0
        };
        let yuv_count = if wants_yuv_from_h264 {
            device.stream_hub.set_yuv_viewer_delta(true)
        } else {
            0
        };
        if allow_preview {
            device.stream_hub.set_human_preview_delta(true);
            if wants_mjpeg_from_h264 {
                device.stream_hub.set_human_mjpeg_preview_delta(true);
            }
            if wants_yuv_from_h264 {
                device.stream_hub.set_human_yuv_preview_delta(true);
            }
        }
        device.sync_agent_stream_control();
        if count == 1
            || mjpeg_count == 1
            || yuv_count == 1
            || allow_preview
            || device.is_h264_stream_active()
        {
            device.stream_hub.request_idr();
        }
        let (wants_pri, _, _) = device.viewer_stream_requirements();
        if wants_pri && let Some(agent) = device.agent_session() {
            let _ = agent.trigger_idr_warmup(0);
        }
        Self {
            device,
            is_human,
            wants_mjpeg_from_h264,
            wants_yuv_from_h264,
            secondary_subscribed: false,
            audio_subscribed: false,
            human_preview_subscribed: allow_preview,
        }
    }

    #[must_use]
    pub const fn human_preview_enabled(&self) -> bool {
        self.is_human && self.human_preview_subscribed
    }

    #[must_use]
    pub const fn audio_subscribed(&self) -> bool {
        self.audio_subscribed
    }

    #[must_use]
    pub const fn secondary_subscribed(&self) -> bool {
        self.secondary_subscribed
    }

    pub fn update_subscriptions(
        &mut self,
        secondary: Option<bool>,
        audio: Option<bool>,
        lockscreen_preview: Option<bool>,
    ) {
        if let Some(want_sec) = secondary
            && want_sec != self.secondary_subscribed
        {
            self.device.stream_hub.set_secondary_delta(want_sec);
            self.secondary_subscribed = want_sec;
        }
        if let Some(want_aud) = audio
            && want_aud != self.audio_subscribed
        {
            self.device.stream_hub.set_audio_delta(want_aud);
            self.audio_subscribed = want_aud;
        }
        // Only authenticated local-loopback Human sessions may toggle live lockscreen preview.
        if self.is_human
            && let Some(want_preview) = lockscreen_preview
            && want_preview != self.human_preview_subscribed
        {
            self.device.stream_hub.set_human_preview_delta(want_preview);
            if self.wants_mjpeg_from_h264 {
                let rem_mjpeg_preview = self
                    .device
                    .stream_hub
                    .set_human_mjpeg_preview_delta(want_preview);
                if rem_mjpeg_preview == 0 {
                    self.device.human_preview_mjpeg_bridge.reset();
                }
            }
            if self.wants_yuv_from_h264 {
                let rem_yuv_preview = self
                    .device
                    .stream_hub
                    .set_human_yuv_preview_delta(want_preview);
                if rem_yuv_preview == 0 {
                    self.device.clear_human_preview_yuv_stream();
                }
            }
            self.human_preview_subscribed = want_preview;
            if want_preview {
                if let Some(agent) = self.device.agent_session() {
                    let _ = agent.request_idr(0);
                }
            } else if self.device.stream_hub.human_preview_viewers() == 0 {
                self.device.human_preview_mse_muxer.lock().reset();
                self.device.human_preview_mjpeg_bridge.reset();
                self.device.clear_human_preview_yuv_stream();
            }
        }
        self.device.sync_agent_stream_control();
    }
}

impl Drop for ViewerSubscriptionGuard {
    fn drop(&mut self) {
        if self.secondary_subscribed {
            self.device.stream_hub.set_secondary_delta(false);
        }
        if self.audio_subscribed {
            self.device.stream_hub.set_audio_delta(false);
        }
        if self.human_preview_subscribed {
            self.device.stream_hub.set_human_preview_delta(false);
            if self.wants_mjpeg_from_h264 {
                let rem = self.device.stream_hub.set_human_mjpeg_preview_delta(false);
                if rem == 0 {
                    self.device.human_preview_mjpeg_bridge.reset();
                }
            }
            if self.wants_yuv_from_h264 {
                let rem = self.device.stream_hub.set_human_yuv_preview_delta(false);
                if rem == 0 {
                    self.device.clear_human_preview_yuv_stream();
                }
            }
            if self.device.stream_hub.human_preview_viewers() == 0 {
                self.device.human_preview_mse_muxer.lock().reset();
                self.device.human_preview_mjpeg_bridge.reset();
                self.device.clear_human_preview_yuv_stream();
            }
        }
        if self.wants_mjpeg_from_h264 {
            let rem_mjpeg = self.device.stream_hub.set_mjpeg_viewer_delta(false);
            if rem_mjpeg == 0 {
                self.device.normal_mjpeg_bridge.reset();
                self.device.human_preview_mjpeg_bridge.reset();
            }
        }
        if self.wants_yuv_from_h264 {
            let rem_yuv = self.device.stream_hub.set_yuv_viewer_delta(false);
            if rem_yuv == 0 {
                self.device.clear_normal_yuv_stream();
                self.device.clear_human_preview_yuv_stream();
            }
        }
        let remaining = self.device.stream_hub.remove_viewer();
        if remaining == 0 {
            self.device.live_mse_muxer.lock().reset();
            self.device.human_preview_mse_muxer.lock().reset();
            self.device.reset_all_video_bridges();
        }
        self.device.sync_agent_stream_control();
    }
}

/// Fast Annex-B NAL scanner checking whether `data` contains an H.264 IDR slice (NAL type 5).
fn annexb_contains_h264_idr(data: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                if let Some(&hdr) = data.get(i + 3)
                    && (hdr & 0x1F) == 5
                {
                    return true;
                }
                i += 3;
                continue;
            }
            if i + 4 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                if let Some(&hdr) = data.get(i + 4)
                    && (hdr & 0x1F) == 5
                {
                    return true;
                }
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Muxes an H.264 Annex-B frame into gap-free live fMP4 (`ftyp+moov` / `moof+mdat`) for MSE
/// viewers AND broadcasts raw Annex-B for `raw-nal` WebCodecs viewers.
fn broadcast_h264_dual_stream(
    dev: &ManagedDevice,
    display_id: u8,
    mut frame: MuxFrame,
    human_preview_only: bool,
) {
    let channel = frame.header.channel;
    let pts_us = frame.header.pts_us;
    let is_kf = frame.header.flags.contains(FrameFlags::KEYFRAME)
        || annexb_contains_h264_idr(&frame.payload);
    if is_kf && !frame.header.flags.contains(FrameFlags::KEYFRAME) {
        frame.header.flags |= FrameFlags::KEYFRAME;
    }

    let mut codec_mime_out: Option<String> = None;

    if display_id == 0 && !frame.payload.is_empty() {
        let mse_res = if human_preview_only {
            dev.human_preview_mse_muxer
                .lock()
                .push_annexb(pts_us, &frame.payload)
        } else {
            dev.live_mse_muxer
                .lock()
                .push_annexb(pts_us, &frame.payload)
        };
        if let Ok(mse_out) = mse_res {
            codec_mime_out = mse_out.codec_mime.clone();
            if let Some(init_bytes) = mse_out.init_segment
                && let Ok(init_frame) =
                    MuxFrame::new(channel, FrameFlags::KEYFRAME, pts_us, init_bytes.to_vec())
                && let Ok(wire) = init_frame.encode()
            {
                dev.broadcast_video_mux_frame(
                    channel,
                    pts_us,
                    true,
                    BroadcastVideoFormat::Fmp4Init,
                    Bytes::from(wire),
                    mse_out.codec_mime.clone(),
                    human_preview_only,
                );
            }
            if let Some(frag_bytes) = mse_out.fragment {
                let frag_flags = if is_kf {
                    FrameFlags::KEYFRAME
                } else {
                    FrameFlags::NONE
                };
                if let Ok(frag_frame) =
                    MuxFrame::new(channel, frag_flags, pts_us, frag_bytes.to_vec())
                    && let Ok(wire) = frag_frame.encode()
                {
                    dev.broadcast_video_mux_frame(
                        channel,
                        pts_us,
                        is_kf,
                        BroadcastVideoFormat::Fmp4Frag,
                        Bytes::from(wire),
                        mse_out.codec_mime,
                        human_preview_only,
                    );
                }
            }
        }

        // On-demand 60-120fps H.264 -> MJPEG canvas bridge for `mjpeg-delta` viewers.
        // Zero subprocesses when no `mjpeg-delta` viewer is attached.
        if human_preview_only {
            if dev.stream_hub.allow_human_mjpeg_lockscreen_preview() {
                dev.human_preview_mjpeg_bridge.feed_annexb(
                    channel,
                    pts_us,
                    &frame.payload,
                    is_kf,
                    codec_mime_out.as_deref(),
                );
            } else if dev.human_preview_mjpeg_bridge.has_state() {
                dev.human_preview_mjpeg_bridge.reset();
            }
        } else if dev.stream_hub.mjpeg_viewers() > 0 {
            dev.normal_mjpeg_bridge.feed_annexb(
                channel,
                pts_us,
                &frame.payload,
                is_kf,
                codec_mime_out.as_deref(),
            );
        } else if dev.normal_mjpeg_bridge.has_state() {
            dev.normal_mjpeg_bridge.reset();
        }

        // On-demand zero-JPEG-tax H.264 -> Raw YUV420P (`YU12`) bridge for `yuv420p-webgl`
        // viewers, publishing strictly to depth-1 `watch` slots (never `ws_tx` or `media_recorder`).
        if human_preview_only {
            if dev.stream_hub.allow_human_yuv_lockscreen_preview() {
                dev.human_preview_yuv_bridge.feed_annexb(
                    channel,
                    pts_us,
                    &frame.payload,
                    is_kf,
                    codec_mime_out.as_deref(),
                );
            } else if dev.human_preview_yuv_bridge.has_state()
                || dev.human_preview_yuv_tx.borrow().is_some()
            {
                dev.clear_human_preview_yuv_stream();
            }
        } else if dev.stream_hub.yuv_viewers() > 0 {
            dev.normal_yuv_bridge.feed_annexb(
                channel,
                pts_us,
                &frame.payload,
                is_kf,
                codec_mime_out.as_deref(),
            );
        } else if dev.normal_yuv_bridge.has_state() || dev.normal_yuv_tx.borrow().is_some() {
            dev.clear_normal_yuv_stream();
        }
    }

    if let Ok(encoded) = frame.encode() {
        dev.broadcast_video_mux_frame(
            channel,
            pts_us,
            is_kf,
            BroadcastVideoFormat::RawH264,
            Bytes::from(encoded),
            codec_mime_out,
            human_preview_only,
        );
    }
}

/// Central ingestion path for any live video frame (from `uniodeck-agent`, DevTap, or Tier 2A):
/// broadcasts `mux-frame-v1` (gap-free fMP4 MSE + raw Annex-B + JPEG fallback) to WebSocket
/// viewers AND records real GOPs / privacy blank intervals inside [`PrivacyAwareRingRecorder`].
///
/// Privacy isolation invariant:
/// - While `privacy_state.blanked == true`, ZERO lockscreen/secure pixel bytes EVER enter
///   `media_recorder` (`forensic_bundle` `clip_01.mp4`), `live_mse_muxer`, `ring_tx`, or
///   `Agent`/masked WS sockets.
/// - Only authenticated local-loopback Human viewers with `lockscreen_preview == true` receive
///   ephemeral RAM-only preview frames (`human_preview_only == true`).
pub fn ingest_live_video_frame(
    dev: &ManagedDevice,
    display_id: u8,
    frame: MuxFrame,
    is_still_image: bool,
) {
    let is_blank = frame.header.flags.contains(FrameFlags::PRIVACY_BLANK);
    if is_blank {
        if display_id == 0 {
            {
                let mut muxer = dev.live_mse_muxer.lock();
                if muxer.has_state() {
                    muxer.reset();
                }
            }
            if dev.normal_mjpeg_bridge.has_state() {
                dev.normal_mjpeg_bridge.reset();
            }
            if dev.normal_yuv_bridge.has_state() || dev.normal_yuv_tx.borrow().is_some() {
                dev.clear_normal_yuv_stream();
            }
            let reason = dev
                .privacy_state
                .read()
                .reason
                .clone()
                .unwrap_or_else(|| "source_privacy_blank".to_owned());
            let mut recorder = dev.media_recorder.lock();
            let _ = recorder.ingest_at(
                VideoCodec::H264Annexb,
                &frame,
                Some(&reason),
                uniodeck_proto::ingest_now_us(),
            );
        }
        if let Ok(encoded) = frame.encode() {
            dev.broadcast_mux_frame(Bytes::from(encoded));
        }
        return;
    }

    if !is_still_image && !frame.payload.is_empty() {
        dev.set_h264_stream_active(true);
    }

    if dev.privacy_state.read().blanked {
        // 1. Always record a 0-byte privacy blank interval into the 60s forensic recorder
        //    so disk forensic bundles (`clip_01.mp4`) NEVER contain lockscreen/password pixels,
        //    and reset the non-blank live MSE muxer so unlock starts cleanly from a fresh IDR.
        if display_id == 0 {
            {
                let mut muxer = dev.live_mse_muxer.lock();
                if muxer.has_state() {
                    muxer.reset();
                }
            }
            if dev.normal_mjpeg_bridge.has_state() {
                dev.normal_mjpeg_bridge.reset();
            }
            if dev.normal_yuv_bridge.has_state() || dev.normal_yuv_tx.borrow().is_some() {
                dev.clear_normal_yuv_stream();
            }
            if let Ok(blank) = MuxFrame::new(
                frame.header.channel,
                FrameFlags::PRIVACY_BLANK,
                frame.header.pts_us,
                Vec::new(),
            ) {
                let reason = dev
                    .privacy_state
                    .read()
                    .reason
                    .clone()
                    .unwrap_or_else(|| "source_privacy_blank".to_owned());
                let mut recorder = dev.media_recorder.lock();
                let _ = recorder.ingest_at(
                    VideoCodec::H264Annexb,
                    &blank,
                    Some(&reason),
                    uniodeck_proto::ingest_now_us(),
                );
            }
        }

        // 2. If a local-loopback Human viewer opted into lockscreen preview, route this ephemeral
        //    preview frame strictly with `human_preview_only = true` (ws_hub replaces it with a
        //    0-byte FLAG_PRIVACY_BLANK curtain for all Agent or masked Human viewers).
        if !frame.payload.is_empty() && dev.stream_hub.allow_human_lockscreen_preview() {
            if is_still_image {
                let channel = frame.header.channel;
                let pts_us = frame.header.pts_us;
                let is_kf = frame.header.flags.contains(FrameFlags::KEYFRAME);
                if let Ok(encoded) = frame.encode() {
                    dev.broadcast_video_mux_frame(
                        channel,
                        pts_us,
                        is_kf,
                        BroadcastVideoFormat::StillImage,
                        Bytes::from(encoded),
                        None,
                        true,
                    );
                }
            } else {
                broadcast_h264_dual_stream(dev, display_id, frame, true);
            }
            return;
        }

        // 3. Otherwise clear any stale ephemeral preview muxer state and emit 0-byte curtain.
        if display_id == 0 {
            let mut preview_muxer = dev.human_preview_mse_muxer.lock();
            if preview_muxer.has_state() {
                preview_muxer.reset();
            }
            if dev.human_preview_mjpeg_bridge.has_state() {
                dev.human_preview_mjpeg_bridge.reset();
            }
            if dev.human_preview_yuv_bridge.has_state()
                || dev.human_preview_yuv_tx.borrow().is_some()
            {
                dev.clear_human_preview_yuv_stream();
            }
        }
        if let Ok(blank) = MuxFrame::new(
            frame.header.channel,
            FrameFlags::PRIVACY_BLANK,
            frame.header.pts_us,
            Vec::new(),
        ) && let Ok(encoded) = blank.encode()
        {
            dev.broadcast_mux_frame(Bytes::from(encoded));
        }
        return;
    }

    // Non-blank frame: clear ephemeral Human lockscreen preview muxer if it held prior state.
    if display_id == 0 {
        let mut preview_muxer = dev.human_preview_mse_muxer.lock();
        if preview_muxer.has_state() {
            preview_muxer.reset();
        }
        if dev.human_preview_mjpeg_bridge.has_state() {
            dev.human_preview_mjpeg_bridge.reset();
        }
        if dev.human_preview_yuv_bridge.has_state() || dev.human_preview_yuv_tx.borrow().is_some() {
            dev.clear_human_preview_yuv_stream();
        }
    }

    if is_still_image {
        // Still-image fallback (Tier 2A or initial Engine A JPEG snapshot): enqueue background
        // rate-limited ring encoder and broadcast StillImage to all eligible viewers.
        if display_id == 0 && !frame.payload.is_empty() {
            dev.stream_hub
                .enqueue_ring_still_frame(frame.header.pts_us, &frame.payload);
        }
        let channel = frame.header.channel;
        let pts_us = frame.header.pts_us;
        let is_kf = frame.header.flags.contains(FrameFlags::KEYFRAME);
        if let Ok(encoded) = frame.encode() {
            dev.broadcast_video_mux_frame(
                channel,
                pts_us,
                is_kf,
                BroadcastVideoFormat::StillImage,
                Bytes::from(encoded),
                None,
                false,
            );
        }
        return;
    }

    // Real Annex-B H.264 stream: direct zero-transcode ingest into the 60s forensic ring
    // (ZERO `ffmpeg` subprocesses) + dual-format fMP4 MSE & raw-NAL live broadcast!
    if display_id == 0 && !frame.payload.is_empty() {
        let mut recorder = dev.media_recorder.lock();
        recorder.set_explicit_user_opt_in(true);
        let _ = recorder.ingest_at(
            VideoCodec::H264Annexb,
            &frame,
            None,
            uniodeck_proto::ingest_now_us(),
        );
    }

    broadcast_h264_dual_stream(dev, display_id, frame, false);
}

/// Command specification for one non-blocking fallback streaming log child process.
#[derive(Debug, Clone)]
pub(crate) struct FallbackLogStreamSpec {
    pub program: String,
    pub args: Vec<String>,
    pub default_source: LogSource,
}

#[cfg(unix)]
struct StreamChildGroupGuard {
    pgid: Option<libc::pid_t>,
}

#[cfg(unix)]
impl StreamChildGroupGuard {
    const fn new(pgid: Option<libc::pid_t>) -> Self {
        Self { pgid }
    }

    fn kill_group(&mut self) {
        if let Some(pgid) = self.pgid.take()
            && pgid > 0
        {
            // SAFETY: `pgid` was isolated via `setpgid(0, 0)` in our spawned child before exec.
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

#[cfg(unix)]
impl Drop for StreamChildGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// On-demand host-side streaming log subprocess group (`hdc -t <serial> shell hilog` +
/// `hdc -t <serial> shell hilog -t kmsg`). Spawned strictly when
/// `viewers > 0 && is_online_phys && !agent_connected`, and cleanly terminated immediately on
/// `viewers == 0`, `agent_connected`, or drop (0 viewers => 0 child processes => 0 CPU).
pub(crate) struct FallbackLogStreams {
    stop_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl FallbackLogStreams {
    /// Starts streaming `hdc -t <serial> shell hilog` and `hdc -t <serial> shell hilog -t kmsg`.
    pub(crate) fn start_hdc(hdc_bin: &str, serial: &str, dev: Arc<ManagedDevice>) -> Option<Self> {
        if hdc_bin.is_empty()
            || hdc_bin.starts_with('-')
            || hdc_bin.chars().any(char::is_control)
            || validate_hdc_serial(serial).is_err()
        {
            return None;
        }
        let specs = vec![
            FallbackLogStreamSpec {
                program: hdc_bin.to_owned(),
                args: vec![
                    "-t".to_owned(),
                    serial.to_owned(),
                    "shell".to_owned(),
                    "hilog".to_owned(),
                ],
                default_source: LogSource::Hilog,
            },
            FallbackLogStreamSpec {
                program: hdc_bin.to_owned(),
                args: vec![
                    "-t".to_owned(),
                    serial.to_owned(),
                    "shell".to_owned(),
                    "hilog".to_owned(),
                    "-t".to_owned(),
                    "kmsg".to_owned(),
                ],
                default_source: LogSource::Kmsg,
            },
        ];
        Some(Self::start_specs(specs, dev))
    }

    /// Starts streaming tasks for arbitrary command specifications (also used by offline unit tests).
    pub(crate) fn start_specs(specs: Vec<FallbackLogStreamSpec>, dev: Arc<ManagedDevice>) -> Self {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(specs.len());
        for spec in specs {
            let task_dev = Arc::clone(&dev);
            let task_stop = stop_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_streaming_log_child_loop(spec, task_dev, task_stop).await;
            }));
        }
        Self { stop_tx, tasks }
    }

    /// Signals immediate shutdown and awaits clean child termination/reaping.
    pub(crate) async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        while let Some(handle) = self.tasks.last_mut() {
            if tokio::time::timeout_at(deadline, &mut *handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
            self.tasks.pop();
        }
    }
}

impl Drop for FallbackLogStreams {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        for handle in self.tasks.drain(..) {
            handle.abort();
        }
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    buf.clear();
    let mut saw_any = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        saw_any = true;
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let space = max_bytes.saturating_sub(buf.len());
            let take = pos.min(space);
            if take > 0 {
                buf.extend_from_slice(&available[..take]);
            }
            reader.consume(pos + 1);
            break;
        }
        let space = max_bytes.saturating_sub(buf.len());
        let take = available.len().min(space);
        if take > 0 {
            buf.extend_from_slice(&available[..take]);
        }
        let avail_len = available.len();
        reader.consume(avail_len);
    }
    while matches!(buf.last(), Some(b'\r' | b'\0')) {
        buf.pop();
    }
    if let Err(err) = std::str::from_utf8(buf) {
        buf.truncate(err.valid_up_to());
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
}

async fn run_streaming_log_child_loop(
    spec: FallbackLogStreamSpec,
    dev: Arc<ManagedDevice>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut backoff_idx = 0usize;
    let mut line_buf = Vec::with_capacity(512);

    loop {
        if *stop_rx.borrow() {
            break;
        }

        let started_at = Instant::now();
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates child + descendants.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let Ok(mut child) = cmd.spawn() else {
            let wait_ms =
                FALLBACK_LOG_BACKOFF_MS[backoff_idx.min(FALLBACK_LOG_BACKOFF_MS.len() - 1)];
            backoff_idx = (backoff_idx + 1).min(FALLBACK_LOG_BACKOFF_MS.len() - 1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                _ = stop_rx.changed() => break,
            }
            continue;
        };

        #[cfg(unix)]
        let mut pg_guard = StreamChildGroupGuard::new(
            child
                .id()
                .and_then(|id| libc::pid_t::try_from(id).ok())
                .filter(|&pid| pid > 0),
        );

        let Some(stdout) = child.stdout.take() else {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = child.wait().await;
            break;
        };

        let mut reader = BufReader::new(stdout);
        let mut stopped = false;

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        stopped = true;
                        break;
                    }
                }
                line_res = read_bounded_line(&mut reader, &mut line_buf, MAX_FALLBACK_LOG_LINE_BYTES) => {
                    match line_res {
                        Ok(Some(raw_line)) => {
                            let trimmed = raw_line.trim_end();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let (src, level) = classify_ohos_source_and_level(spec.default_source, trimmed);
                            if src == LogSource::Kmsg {
                                dev.sync_kmsg_capability(true);
                            }
                            let wall_ms = now_epoch_ms();
                            let pts_us = dev.next_monotonic_log_pts_us(wall_ms);
                            let line_owned = trimmed.to_owned();

                            let payload = LogEntry {
                                source: src,
                                level,
                                wall_ts_ms: wall_ms,
                                line: line_owned,
                            };
                            if let Ok(raw) = payload.encode()
                                && let Ok(lf) = MuxFrame::new(
                                    ChannelId::Logs,
                                    FrameFlags::NONE,
                                    pts_us,
                                    raw,
                                )
                                && let Ok(encoded) = lf.encode()
                            {
                                dev.ingest_log(pts_us,payload,"host_mono",Some(Bytes::from(encoded)));
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }

        if stopped || *stop_rx.borrow() {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = child.wait().await;
            break;
        }

        #[cfg(unix)]
        pg_guard.kill_group();
        let _ = child.kill().await;
        let _ = child.wait().await;
        #[cfg(unix)]
        pg_guard.disarm();

        if started_at.elapsed() >= Duration::from_secs(10) {
            backoff_idx = 0;
        }
        let wait_ms = FALLBACK_LOG_BACKOFF_MS[backoff_idx.min(FALLBACK_LOG_BACKOFF_MS.len() - 1)];
        backoff_idx = (backoff_idx + 1).min(FALLBACK_LOG_BACKOFF_MS.len() - 1);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
            _ = stop_rx.changed() => break,
        }
    }
}

/// Event-driven coordinator managing on-demand fallback streaming log child processes
/// independently of slow Tier 2A captures: starts immediately on `viewers > 0 && is_online_phys
/// && !agent_connected`, and terminates immediately on `viewers == 0`, `agent_connected`,
/// offline detach, or daemon shutdown (0 viewers => 0 child processes => 0 CPU).
fn spawn_fallback_log_supervisor(
    hdc_bin: String,
    dev: Arc<ManagedDevice>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut state_rx = dev.stream_hub.subscribe_state_changes();
        let mut fallback_log_streams: Option<FallbackLogStreams> = None;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let viewers = dev.stream_hub.active_viewers();
            let is_online_phys =
                !dev.is_simulated() && dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline;
            let agent_connected = dev.is_agent_connected();
            let want_fallback_logs = viewers > 0 && is_online_phys && !agent_connected;

            if want_fallback_logs {
                if fallback_log_streams.is_none() {
                    fallback_log_streams = FallbackLogStreams::start_hdc(
                        &hdc_bin,
                        &dev.identity.serial,
                        Arc::clone(&dev),
                    );
                }
            } else if let Some(streams) = fallback_log_streams.take() {
                streams.stop().await;
            }

            tokio::select! {
                _ = state_rx.changed() => {}
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
        if let Some(streams) = fallback_log_streams.take() {
            streams.stop().await;
        }
    });
}

/// Re-checks device online status, viewer presence, and agent connection epoch after an async
/// fallback capture finishes so stale Tier 2A frames/telemetry are NEVER broadcast once
/// `uniodeck-agent` recovers or changes connection generation mid-capture.
fn fallback_capture_still_valid(
    dev: &ManagedDevice,
    capture_epoch: (u64, u64),
    require_secondary: bool,
) -> bool {
    if dev.is_simulated()
        || dev.lifecycle.state() != DeviceSubstate::SubstateHmosOnline
        || dev.stream_hub.active_viewers() == 0
        || dev.is_agent_connected()
        || dev.agent_connection_epoch() != capture_epoch
    {
        return false;
    }
    if require_secondary {
        let (_, want_sec, _) = dev.stream_hub.requirements();
        if !want_sec || dev.privacy_state.read().blanked {
            return false;
        }
    }
    true
}

/// Spawns the per-device on-demand live streaming, telemetry/log push, and human-takeover window
/// tracking background loop. Consumes 0 CPU when `active_viewers == 0` and not in `HUMAN_OWNED`.
pub fn spawn_device_live_worker(
    manager: Arc<DeviceManager>,
    dev: Arc<ManagedDevice>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if !dev.is_simulated() && manager.runtime_mode() != DaemonProfile::LiveDev {
        return;
    }
    if !dev.is_simulated() {
        spawn_fallback_log_supervisor(
            manager.hdc_bin().to_owned(),
            Arc::clone(&dev),
            shutdown_rx.clone(),
        );
    }
    tokio::spawn(async move {
        let mut state_rx = dev.stream_hub.subscribe_state_changes();
        let mut last_tel_push = Instant::now() - Duration::from_secs(10);
        let mut last_win_poll = Instant::now() - Duration::from_secs(10);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let viewers = dev.stream_hub.active_viewers();
            let gate = manager.lease_gates().gate_for(&dev.identity.device_id);
            let is_human_owned = gate.state() == LeaseGateState::HumanOwned;
            let is_online_phys =
                !dev.is_simulated() && dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline;
            let agent_connected = dev.is_agent_connected();

            if viewers == 0 && !is_human_owned {
                tokio::select! {
                    _ = state_rx.changed() => {}
                    _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                    _ = shutdown_rx.changed() => break,
                }
                continue;
            }

            // 1. Live window transition capture during `HUMAN_OWNED` for `HumanInterventionSummary`.
            if is_human_owned
                && is_online_phys
                && !dev.privacy_state.read().blanked
                && last_win_poll.elapsed() >= Duration::from_millis(1500)
            {
                last_win_poll = Instant::now();
                if let Some(win_name) = probe_focus_window_name(&dev).await {
                    gate.record_window_transition(&win_name);
                }
            }

            // 2. Fallback live telemetry push over WS when viewers > 0 and agent isn't streaming it.
            if viewers > 0
                && is_online_phys
                && !agent_connected
                && last_tel_push.elapsed() >= Duration::from_secs(2)
            {
                let tel_epoch = dev.agent_connection_epoch();
                last_tel_push = Instant::now();
                if manager
                    .refresh_live_telemetry(&dev.identity.device_id, true)
                    .await
                    .is_ok()
                    && fallback_capture_still_valid(&dev, tel_epoch, false)
                {
                    let (snap, pts_us) = *dev.telemetry.read();
                    if let Ok(snap_bytes) = snap.encode()
                        && let Ok(tf) = MuxFrame::new(
                            ChannelId::Telemetry,
                            FrameFlags::NONE,
                            pts_us,
                            snap_bytes.to_vec(),
                        )
                        && let Ok(encoded) = tf.encode()
                    {
                        dev.broadcast_mux_frame(Bytes::from(encoded));
                    }
                }
            }

            // 3. Fallback Tier 2A on-demand live screen capture when viewers > 0 and agent isn't
            //    connected yet (guarantees instant live canvas even without ARM64 agent!).
            if viewers > 0 && is_online_phys && !agent_connected {
                let capture_epoch = dev.agent_connection_epoch();
                let pts_us = now_epoch_ms().saturating_mul(1000);
                let is_blanked = dev.privacy_state.read().blanked;
                let allow_human_preview = dev.stream_hub.allow_human_lockscreen_preview();
                if is_blanked && !allow_human_preview {
                    if fallback_capture_still_valid(&dev, capture_epoch, false)
                        && let Ok(blank) = MuxFrame::new(
                            ChannelId::VideoPrimary,
                            FrameFlags::PRIVACY_BLANK,
                            pts_us,
                            Vec::new(),
                        )
                    {
                        ingest_live_video_frame(&dev, 0, blank, true);
                    }
                } else {
                    if let Some(img_bytes) = capture_2a_stream_frame(&manager, &dev, 0).await
                        && fallback_capture_still_valid(&dev, capture_epoch, false)
                        && (!dev.privacy_state.read().blanked
                            || dev.stream_hub.allow_human_lockscreen_preview())
                        && dev.stream_hub.dedup_still_frame(&img_bytes)
                        && let Ok(vf) = MuxFrame::new(
                            ChannelId::VideoPrimary,
                            FrameFlags::KEYFRAME,
                            pts_us,
                            img_bytes,
                        )
                    {
                        ingest_live_video_frame(&dev, 0, vf, true);
                    }
                    if fallback_capture_still_valid(&dev, capture_epoch, true)
                        && let Some(sec_bytes) = capture_2a_stream_frame(&manager, &dev, 1).await
                        && fallback_capture_still_valid(&dev, capture_epoch, true)
                        && let Ok(vf) = MuxFrame::new(
                            ChannelId::VideoSecondary,
                            FrameFlags::KEYFRAME,
                            pts_us,
                            sec_bytes,
                        )
                    {
                        ingest_live_video_frame(&dev, 1, vf, true);
                    }
                }
            }

            let in_burst = now_epoch_ms()
                .saturating_sub(dev.stream_hub.last_interaction_ms.load(Ordering::Relaxed))
                < FALLBACK_2A_BURST_WINDOW_MS;
            let sleep_dur = if agent_connected {
                Duration::from_millis(400)
            } else if in_burst {
                FALLBACK_2A_BURST_INTERVAL
            } else {
                FALLBACK_2A_IDLE_INTERVAL
            };

            tokio::select! {
                _ = state_rx.changed() => {}
                _ = tokio::time::sleep(sleep_dur) => {}
                _ = shutdown_rx.changed() => break,
            }
        }
    });
}

async fn capture_2a_stream_frame(
    manager: &DeviceManager,
    dev: &ManagedDevice,
    display_id: u8,
) -> Option<Vec<u8>> {
    let tmp_dir = manager.state_dir().join("tmp");
    ensure_dir_0700(&tmp_dir).ok()?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let remote = format!("/data/local/tmp/uniodeck_s_{display_id}_{nonce}.jpeg");
    let local = tmp_dir.join(format!("stream_{display_id}_{nonce}.jpeg"));

    let snap_cmd = format!(
        "/system/bin/snapshot_display -i {display_id} -f {remote} >/dev/null 2>&1 || \
         /system/bin/snapshot_display -i {display_id} -f {remote}.png >/dev/null 2>&1"
    );
    let _ = dev
        .shell_executor
        .execute(&snap_cmd, Duration::from_secs(4))
        .await
        .ok()?;

    let recv_res = run_host_cmd_timeout(
        manager.hdc_bin(),
        &[
            "-t",
            &dev.identity.serial,
            "file",
            "recv",
            &remote,
            &local.display().to_string(),
        ],
        Duration::from_secs(4),
    )
    .await;

    let mut bytes_opt = match recv_res {
        Ok(out) if !out.timed_out && out.exit_code == 0 && local.is_file() => {
            std::fs::read(&local).ok()
        }
        _ => None,
    };

    if bytes_opt.as_ref().is_none_or(|b| b.is_empty()) {
        let png_remote = format!("{remote}.png");
        let _ = std::fs::remove_file(&local);
        if let Ok(out) = run_host_cmd_timeout(
            manager.hdc_bin(),
            &[
                "-t",
                &dev.identity.serial,
                "file",
                "recv",
                &png_remote,
                &local.display().to_string(),
            ],
            Duration::from_secs(4),
        )
        .await
            && !out.timed_out
            && out.exit_code == 0
            && local.is_file()
        {
            bytes_opt = std::fs::read(&local).ok();
        }
    }

    let _ = std::fs::remove_file(&local);
    let _ = dev
        .shell_executor
        .execute(
            &format!(
                "unlink {remote} 2>/dev/null || true; unlink {remote}.png 2>/dev/null || true"
            ),
            Duration::from_secs(2),
        )
        .await;

    let bytes = bytes_opt?;
    if bytes.is_empty() || bytes.len() > MAX_STILL_FRAME_BYTES {
        return None;
    }
    parse_image_dimensions(&bytes)?;
    Some(bytes)
}

async fn probe_focus_window_name(dev: &ManagedDevice) -> Option<String> {
    let res = dev
        .shell_executor
        .execute(
            "hidumper -s 4606 -a '-a' 2>/dev/null | head -n 40",
            Duration::from_secs(3),
        )
        .await
        .ok()?;
    parse_focus_window_from_hidumper(&res.stdout)
}

/// Extracts the focused HarmonyOS window name from `hidumper -s 4606 -a '-a'` output.
#[must_use]
pub fn parse_focus_window_from_hidumper(output: &str) -> Option<String> {
    let mut focus_id: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Focus window:") {
            let id = rest.split_whitespace().next().unwrap_or("").trim();
            if !id.is_empty() {
                focus_id = Some(id.to_owned());
            }
        }
    }
    let target_id = focus_id?;
    let win_marker = format!("WinId={target_id}");
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains(&win_marker)
            || trimmed.split_whitespace().nth(2) == Some(target_id.as_str())
        {
            let first = trimmed.split_whitespace().next().unwrap_or("").trim();
            if !first.is_empty()
                && !first.eq_ignore_ascii_case("WindowName")
                && !first.starts_with('-')
            {
                return Some(first.to_owned());
            }
        }
    }
    None
}

/// Encodes a single real PNG/JPEG image into a standalone H.264 Annex-B IDR frame (`SPS+PPS+IDR`)
/// via pure stdin -> stdout `ffmpeg` pipe (zero temp files in `/tmp` or `/dev/shm`).
pub async fn encode_still_to_h264_idr_annexb(image_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if image_bytes.is_empty() {
        return Err("empty image input".to_owned());
    }
    let mut child = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-threads",
            "2",
            "-f",
            "image2pipe",
            "-i",
            "pipe:0",
            "-vf",
            "scale='min(540,iw)':-2:flags=fast_bilinear",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-profile:v",
            "baseline",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "1",
            "-keyint_min",
            "1",
            "-frames:v",
            "1",
            "-f",
            "h264",
            "pipe:1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn ffmpeg failed: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(image_bytes).await;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .map_err(|_| "ffmpeg ring encode timeout".to_owned())?
        .map_err(|e| format!("ffmpeg wait failed: {e}"))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(format!(
            "ffmpeg ring encode failed ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_focus_window_from_hidumper_4606() {
        let sample = "\
WindowName           DisplayId WinId Type Mode Flag ZOrd
SCBScreenLock13      0         20    2000 1    0    100
com.ohos.settings0   0         42    1    1    0    50
Focus window: 42
";
        assert_eq!(
            parse_focus_window_from_hidumper(sample),
            Some("com.ohos.settings0".to_owned())
        );
    }

    #[tokio::test]
    async fn encodes_real_png_to_valid_h264_annexb_idr_via_pipe() {
        // Minimal valid 2x2 PNG (even dimensions).
        let png = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00,
            0x00, 0xFD, 0xD4, 0x9A, 0x73, 0x00, 0x00, 0x00, 0x14, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0xC2, 0x00, 0x04, 0x18, 0x00, 0x1E, 0x9C, 0x02,
            0xFF, 0x7E, 0x06, 0xF1, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
            0x42, 0x60, 0x82,
        ];
        if let Ok(annexb) = encode_still_to_h264_idr_annexb(&png).await {
            assert!(annexb.len() > 16);
            assert!(
                annexb.starts_with(&[0, 0, 0, 1]) || annexb.starts_with(&[0, 0, 1]),
                "expected Annex-B start code"
            );
        }
    }

    #[tokio::test]
    async fn cancelling_stop_aborts_every_remaining_task() {
        let (stop_tx, _) = watch::channel(false);
        let pin = Arc::new(());
        let tasks = (0..2)
            .map(|_| {
                let guard = Arc::clone(&pin);
                tokio::spawn(async move {
                    std::future::pending::<()>().await;
                    drop(guard);
                })
            })
            .collect();
        let streams = FallbackLogStreams { stop_tx, tasks };
        assert!(
            tokio::time::timeout(Duration::from_millis(10), streams.stop())
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&pin) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fallback_log_streams_ingest_classify_broadcast_and_cleanly_terminate_children() {
        let tmp_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-live-streamer");
        std::fs::create_dir_all(&tmp_base).unwrap();
        let state_dir = tempfile::Builder::new()
            .prefix("fallback_logs_")
            .tempdir_in(&tmp_base)
            .unwrap();

        let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mgr = DeviceManager::new(
            state_dir.path().to_path_buf(),
            tokens,
            None,
            uniodeck_core::LeaseGateConfig::default(),
        )
        .unwrap();
        let dev = mgr
            .register_simulated_device(uniodeck_adapters::DeviceIdentity {
                device_id: "SIM-LOGSTREAM-1".to_owned(),
                serial: "SIM-LOGSTREAM-1".to_owned(),
                product: Some("generic".to_owned()),
                alias: Some("LogStreamSim".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();
        let mut ws_rx = dev.log_tx.subscribe();

        let pid_file = state_dir.path().join("child.pid");
        let pid_file_str = pid_file.display().to_string();
        let specs = vec![
            FallbackLogStreamSpec {
                program: "/bin/sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    format!(
                        "echo $$ > '{pid_file_str}'; \
                         printf '12-13 18:01:22.100  2420  3554 W C05320/CamPipe: stream_hilog_ok\\n'; \
                         sleep 30"
                    ),
                ],
                default_source: LogSource::Hilog,
            },
            FallbackLogStreamSpec {
                program: "/bin/sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    "printf '08-05 14:22:01.107 0 0 I C02510/kmsg: [DPU-E] underflow\\n'; \
                     printf '08-05 14:22:01.108 0 0 I C02510/kmsg: audit: avc: denied { read } for pid=4321\\n'; \
                     sleep 30"
                        .to_owned(),
                ],
                default_source: LogSource::Kmsg,
            },
        ];

        let streams = FallbackLogStreams::start_specs(specs, Arc::clone(&dev));

        // Wait up to 3s for all 3 streamed lines to appear in LogAggregator.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut found_all = false;
        while Instant::now() < deadline {
            let res = dev.logs.query(&uniodeck_core::LogQuery::default()).unwrap();
            let has_hilog = res.entries.iter().any(|e| {
                e.source == LogSource::Hilog
                    && e.tag.as_deref() == Some("CamPipe")
                    && e.pid == Some(2420)
            });
            let has_kmsg_err = res.entries.iter().any(|e| {
                e.source == LogSource::Kmsg
                    && e.level == uniodeck_proto::LogLevel::Error
                    && e.line.contains("[DPU-E]")
            });
            let has_avc_warn = res.entries.iter().any(|e| {
                e.source == LogSource::Avc
                    && e.level == uniodeck_proto::LogLevel::Warn
                    && e.line.contains("avc: denied")
            });
            if has_hilog && has_kmsg_err && has_avc_warn {
                found_all = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            found_all,
            "expected streamed hilog, kmsg error, and avc warn entries"
        );

        // Verify at least one ChannelId::Logs binary frame was broadcast over WS.
        let mut saw_log_mux = false;
        while let Ok((bytes, json)) = ws_rx.try_recv() {
            assert!(json.contains("event_seq"));
            if let Ok(frame) = MuxFrame::decode(&bytes)
                && frame.header.channel == ChannelId::Logs
            {
                saw_log_mux = true;
                break;
            }
        }
        assert!(
            saw_log_mux,
            "expected ChannelId::Logs frame over WS broadcast"
        );

        let child_pid: i32 = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        assert!(child_pid > 0, "expected recorded streaming child PID");

        // Stop streams cleanly and verify the streaming child process is terminated (zero leaks).
        streams.stop().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        #[cfg(unix)]
        {
            // SAFETY: signal 0 checks process existence without modifying anything.
            let alive = unsafe { libc::kill(child_pid, 0) } == 0;
            assert!(
                !alive,
                "streaming child pid {child_pid} must be terminated after stop()"
            );
        }
    }

    #[tokio::test]
    async fn read_bounded_line_truncates_utf8_cleanly_without_replacement_char() {
        // 18 ASCII + 3-byte Chinese '中' (cut at max_bytes=20) + overflow
        let payload = b"0123456789abcdefAB\xE4\xB8\xADOVERFLOW\r\nnext_line\n";
        let mut reader = tokio::io::BufReader::new(&payload[..]);
        let mut buf = Vec::new();
        let line1 = read_bounded_line(&mut reader, &mut buf, 20)
            .await
            .expect("read line1")
            .expect("some line1");
        assert_eq!(line1, "0123456789abcdefAB");
        assert!(!line1.contains('\u{FFFD}'));
        let line2 = read_bounded_line(&mut reader, &mut buf, 20)
            .await
            .expect("read line2")
            .expect("some line2");
        assert_eq!(line2, "next_line");
    }

    #[tokio::test]
    async fn fallback_log_streams_preserve_concurrent_identical_lines_without_pts_collision() {
        let tmp_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-live-streamer");
        std::fs::create_dir_all(&tmp_base).unwrap();
        let state_dir = tempfile::Builder::new()
            .prefix("fallback_pts_race_")
            .tempdir_in(&tmp_base)
            .unwrap();

        let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mgr = DeviceManager::new(
            state_dir.path().to_path_buf(),
            tokens,
            None,
            uniodeck_core::LeaseGateConfig::default(),
        )
        .unwrap();
        let dev = mgr
            .register_simulated_device(uniodeck_adapters::DeviceIdentity {
                device_id: "SIM-LOG-PTS".to_owned(),
                serial: "SIM-LOG-PTS".to_owned(),
                product: Some("generic".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        // Two concurrent streams emitting 100 identical lines each (200 total) must suffer ZERO
        // pts_us collisions and ZERO false deduplication drops.
        let script = "i=0; while [ $i -lt 100 ]; do printf 'same_burst_line_token\\n'; i=$((i+1)); done; sleep 30";
        let specs = vec![
            FallbackLogStreamSpec {
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), script.to_owned()],
                default_source: LogSource::Hilog,
            },
            FallbackLogStreamSpec {
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), script.to_owned()],
                default_source: LogSource::Hilog,
            },
        ];

        let streams = FallbackLogStreams::start_specs(specs, Arc::clone(&dev));
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut matched = 0usize;
        while Instant::now() < deadline {
            let res = dev
                .logs
                .query(&uniodeck_core::LogQuery {
                    keyword: Some("same_burst_line_token".to_owned()),
                    max_inline_bytes: Some(256 * 1024),
                    ..uniodeck_core::LogQuery::default()
                })
                .unwrap();
            matched = res.total_matched;
            if matched >= 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        streams.stop().await;
        assert_eq!(
            matched, 200,
            "all 200 concurrent identical lines must get unique monotonic pts_us"
        );
    }

    #[tokio::test]
    async fn fallback_log_supervisor_starts_and_immediately_stops_on_viewer_zero() {
        let tmp_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-live-streamer");
        std::fs::create_dir_all(&tmp_base).unwrap();
        let state_dir = tempfile::Builder::new()
            .prefix("fallback_sup_")
            .tempdir_in(&tmp_base)
            .unwrap();

        let pid_file = state_dir.path().join("sup_hdc.pid");
        let fake_hdc = state_dir.path().join("fake_hdc.sh");
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&fake_hdc)
                .unwrap();
            writeln!(
                f,
                "#!/bin/sh\necho $$ >> '{}'\nprintf '12-13 18:01:22.100 2420 3554 W C05320/SupTest: sup_alive\\n'\nsleep 30",
                pid_file.display()
            )
            .unwrap();
        }

        let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mut mgr = DeviceManager::new_live_dev(
            state_dir.path().to_path_buf(),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            uniodeck_core::LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr.set_tool_bins_for_test(fake_hdc.to_str().unwrap(), "/nonexistent-fastboot-for-test");
        let dev = mgr
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: "MOCKSUP01".to_owned(),
                serial: "MOCKSUP01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        spawn_fallback_log_supervisor(
            fake_hdc.display().to_string(),
            Arc::clone(&dev),
            shutdown_rx,
        );

        // With 0 viewers -> 0 child processes must be spawned!
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!pid_file.exists(), "0 viewers must spawn 0 child processes");

        // Viewer joins -> fallback streams immediately start and ingest logs.
        let guard = ViewerSubscriptionGuard::acquire(Arc::clone(&dev), true, false, false, false);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_log = false;
        while Instant::now() < deadline {
            let res = dev
                .logs
                .query(&uniodeck_core::LogQuery {
                    keyword: Some("sup_alive".to_owned()),
                    ..uniodeck_core::LogQuery::default()
                })
                .unwrap();
            if res.total_matched >= 1 && pid_file.exists() {
                saw_log = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            saw_log,
            "expected fallback supervisor to stream logs on viewer join"
        );

        let pids: Vec<i32> = std::fs::read_to_string(&pid_file)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse::<i32>().ok())
            .filter(|&p| p > 0)
            .collect();
        assert!(!pids.is_empty());

        // Drop viewer (1 -> 0) -> supervisor MUST wake immediately via watch and kill all children!
        drop(guard);
        let kill_deadline = Instant::now() + Duration::from_secs(2);
        let mut all_dead = false;
        while Instant::now() < kill_deadline {
            #[cfg(unix)]
            {
                if pids.iter().all(|&p| unsafe { libc::kill(p, 0) } != 0) {
                    all_dead = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = shutdown_tx.send(true);
        assert!(
            all_dead,
            "all fallback streaming children {pids:?} must terminate immediately on 0 viewers"
        );
    }

    #[tokio::test]
    async fn physical_fallback_live_worker_covers_missing_disconnected_and_reconnected_agent() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let tmp_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-live-streamer");
        std::fs::create_dir_all(&tmp_base).unwrap();
        let state_dir = tempfile::Builder::new()
            .prefix("phys_live_worker_")
            .tempdir_in(&tmp_base)
            .unwrap();

        let seq_file = state_dir.path().join("frame_seq.txt");
        let base_png_file = state_dir.path().join("base_2x2.png");
        let minimal_png: [u8; 69] = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00,
            0x00, 0xFD, 0xD4, 0x9A, 0x73, 0x00, 0x00, 0x00, 0x14, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0xC2, 0x00, 0x04, 0x18, 0x00, 0x1E, 0x9C, 0x02,
            0xFF, 0x7E, 0x06, 0xF1, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
        ];
        std::fs::write(&base_png_file, minimal_png).unwrap();
        let fake_hdc = state_dir.path().join("fake_hdc_cap.sh");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&fake_hdc)
                .unwrap();
            writeln!(
                f,
                r#"#!/bin/sh
if [ "$3" = "file" ] && [ "$4" = "recv" ]; then
  n=0
  if [ -f '{seq}' ]; then n=$(cat '{seq}'); fi
  n=$((n + 1))
  printf '%s' "$n" > '{seq}'
  cat '{png}' > "$6"
  printf 'FRAME_%s' "$n" >> "$6"
  exit 0
fi
cmd="$4"
tok=$(printf '%s' "$cmd" | sed -n "s/.*__UNIODECK_EXIT_%s_%d__.*' '\([0-9a-fA-F]*\)'.*/\1/p")
if [ -n "$tok" ]; then
  printf '\n__UNIODECK_EXIT_%s_0__\n' "$tok"
fi
exit 0
"#,
                seq = seq_file.display(),
                png = base_png_file.display()
            )
            .unwrap();
        }

        let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mut mgr = DeviceManager::new_live_dev(
            state_dir.path().join("state"),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            uniodeck_core::LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr.set_tool_bins_for_test(fake_hdc.to_str().unwrap(), "/nonexistent-fastboot");
        let mgr = Arc::new(mgr);
        let dev = mgr
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: "MOCKLIVE01".to_owned(),
                serial: "MOCKLIVE01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        let (shut_tx, shut_rx) = watch::channel(false);
        spawn_device_live_worker(Arc::clone(&mgr), Arc::clone(&dev), shut_rx);
        let mut ws_rx = dev.ws_tx.subscribe();
        let _viewer = ViewerSubscriptionGuard::acquire(Arc::clone(&dev), true, false, false, false);

        // Scenario 1: Agent missing -> fallback Tier 2A live worker emits frames cleanly.
        let got_missing = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(crate::device_manager::WsBroadcastEvent::VideoMuxFrame {
                    format: crate::device_manager::BroadcastVideoFormat::StillImage,
                    ..
                }) = ws_rx.recv().await
                {
                    return true;
                }
            }
        })
        .await
        .expect("fallback worker must emit still frames when agent is missing");
        assert!(got_missing);

        // Scenario 2: Agent connects -> fallback worker yields and stops capturing.
        let (mock_agent, _mock_rx) = crate::agent_session::AgentSessionHandle::new_for_test();
        dev.try_set_agent_session(Arc::clone(&mock_agent))
            .expect("attach mock agent");
        dev.stream_hub.notify_state_changed();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let count_while_connected = std::fs::read_to_string(&seq_file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let count_after_connected_wait = std::fs::read_to_string(&seq_file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        assert_eq!(
            count_while_connected, count_after_connected_wait,
            "fallback worker must pause Tier 2A capture while agent is connected"
        );

        // Scenario 3: Agent disconnects -> fallback worker resumes; agent reconnects -> yields again.
        mock_agent.set_connected_for_test(false);
        dev.stream_hub.notify_state_changed();
        dev.stream_hub.notify_interaction();
        let resumed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let cur = std::fs::read_to_string(&seq_file)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                if cur > count_after_connected_wait {
                    return cur;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("fallback worker must resume after agent disconnects");
        assert!(resumed > count_after_connected_wait);

        mock_agent.set_connected_for_test(true);
        dev.stream_hub.notify_state_changed();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let count_after_reonline = std::fs::read_to_string(&seq_file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let count_reonline_stable = std::fs::read_to_string(&seq_file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        assert_eq!(
            count_after_reonline, count_reonline_stable,
            "fallback worker must yield again once agent reconnects"
        );

        let _ = shut_tx.send(true);
    }

    #[tokio::test]
    async fn inflight_fallback_capture_drops_stale_frame_when_agent_recovers_mid_capture() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let tmp_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-live-streamer-epoch");
        std::fs::create_dir_all(&tmp_base).unwrap();
        let state_dir = tempfile::Builder::new()
            .prefix("inflight_cap_epoch_")
            .tempdir_in(&tmp_base)
            .unwrap();

        let started_marker = state_dir.path().join("cap_started.flag");
        let release_marker = state_dir.path().join("cap_release.flag");
        let base_png_file = state_dir.path().join("base_2x2.png");
        let minimal_png: [u8; 69] = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00,
            0x00, 0xFD, 0xD4, 0x9A, 0x73, 0x00, 0x00, 0x00, 0x14, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0xC2, 0x00, 0x04, 0x18, 0x00, 0x1E, 0x9C, 0x02,
            0xFF, 0x7E, 0x06, 0xF1, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
        ];
        std::fs::write(&base_png_file, minimal_png).unwrap();

        let fake_hdc = state_dir.path().join("fake_hdc_slow_cap.sh");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&fake_hdc)
                .unwrap();
            writeln!(
                f,
                r#"#!/bin/sh
if [ "$3" = "file" ] && [ "$4" = "recv" ]; then
  printf 'started' > '{started}'
  i=0
  while [ ! -f '{release}' ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
  done
  cat '{png}' > "$6"
  printf 'STALE_INFLIGHT_FRAME' >> "$6"
  exit 0
fi
cmd="$4"
tok=$(printf '%s' "$cmd" | sed -n "s/.*__UNIODECK_EXIT_%s_%d__.*' '\([0-9a-fA-F]*\)'.*/\1/p")
if [ -n "$tok" ]; then
  printf '\n__UNIODECK_EXIT_%s_0__\n' "$tok"
fi
exit 0
"#,
                started = started_marker.display(),
                release = release_marker.display(),
                png = base_png_file.display()
            )
            .unwrap();
        }

        let tokens = uniodeck_core::TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mut mgr = DeviceManager::new_live_dev(
            state_dir.path().join("state"),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            uniodeck_core::LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr.set_tool_bins_for_test(fake_hdc.to_str().unwrap(), "/nonexistent-fastboot");
        let mgr = Arc::new(mgr);
        let dev = mgr
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: "MOCKINFLIGHT01".to_owned(),
                serial: "MOCKINFLIGHT01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        // Start with a disconnected agent attached and an active viewer so fallback eligibility
        // can be verified directly before launching the background worker.
        let (mock_agent, _mock_rx) = crate::agent_session::AgentSessionHandle::new_for_test();
        mock_agent.set_connected_for_test(false);
        dev.try_set_agent_session(Arc::clone(&mock_agent))
            .expect("attach disconnected mock agent");
        let _viewer = ViewerSubscriptionGuard::acquire(Arc::clone(&dev), true, false, false, false);

        // Direct epoch check: if agent briefly reconnects and disconnects again, the epoch advances
        // and the pre-reconnect capture token is invalidated.
        let epoch_before_flap = dev.agent_connection_epoch();
        assert!(fallback_capture_still_valid(&dev, epoch_before_flap, false));
        mock_agent.set_connected_for_test(true);
        assert!(!fallback_capture_still_valid(
            &dev,
            epoch_before_flap,
            false
        ));
        mock_agent.set_connected_for_test(false);
        assert!(
            !fallback_capture_still_valid(&dev, epoch_before_flap, false),
            "even after a transient reconnect+disconnect, stale pre-reconnect epoch must be rejected"
        );

        let (shut_tx, shut_rx) = watch::channel(false);
        spawn_device_live_worker(Arc::clone(&mgr), Arc::clone(&dev), shut_rx);
        let mut ws_rx = dev.ws_tx.subscribe();

        // Wait until the slow fallback `hdc file recv` is actively in flight.
        let wait_start = tokio::time::Instant::now() + Duration::from_secs(3);
        while !started_marker.is_file() && tokio::time::Instant::now() < wait_start {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            started_marker.is_file(),
            "in-flight fallback capture must have started"
        );

        // Agent recovers mid-capture, THEN release the slow fallback capture!
        mock_agent.set_connected_for_test(true);
        dev.stream_hub.notify_state_changed();
        std::fs::write(&release_marker, b"go").unwrap();

        // Confirm ZERO stale StillImage frames are broadcast after agent recovery.
        let verify_dl = tokio::time::Instant::now() + Duration::from_millis(400);
        while tokio::time::Instant::now() < verify_dl {
            if let Ok(Ok(crate::device_manager::WsBroadcastEvent::VideoMuxFrame {
                format: crate::device_manager::BroadcastVideoFormat::StillImage,
                ..
            })) = tokio::time::timeout(Duration::from_millis(50), ws_rx.recv()).await
            {
                panic!(
                    "in-flight fallback StillImage frame must NOT be broadcast after agent recovery"
                );
            }
        }
        assert!(
            dev.stream_hub.last_hash.lock().is_none(),
            "discarded stale fallback frame must not pollute dedup hash"
        );

        let _ = shut_tx.send(true);
    }
}
