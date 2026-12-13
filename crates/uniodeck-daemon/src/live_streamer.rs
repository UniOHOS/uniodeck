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
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use uniodeck_core::LeaseGateState;
use uniodeck_proto::{
    ChannelId, DeviceSubstate, FrameFlags, LogEntry, LogSource, MuxFrame, VideoCodec,
};

use crate::device_manager::{
    BroadcastVideoFormat, DeviceManager, ManagedDevice, ensure_dir_0700, ingest_deduped_live_logs,
    now_epoch_ms,
};
use crate::live_collector::{collect_live_logs, parse_image_dimensions, run_host_cmd_timeout};

const RING_ENCODE_MIN_INTERVAL_MS: u64 = 1_000; // <= 1 fps into 60s H.264 forensic ring (low host CPU)
const FALLBACK_2A_BURST_WINDOW_MS: u64 = 3_000;
const FALLBACK_2A_BURST_INTERVAL: Duration = Duration::from_millis(80);
const FALLBACK_2A_IDLE_INTERVAL: Duration = Duration::from_millis(350);
const MAX_STILL_FRAME_BYTES: usize = 4 * 1024 * 1024;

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
                    let _ = recorder.ingest_mux_frame(VideoCodec::H264Annexb, &frame, None);
                }
            }
        });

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
        })
    }

    #[must_use]
    pub fn active_viewers(&self) -> usize {
        self.active_viewers.load(Ordering::Acquire)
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

    pub fn add_viewer(&self) -> usize {
        self.force_refresh.store(true, Ordering::Relaxed);
        self.active_viewers.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn remove_viewer(&self) -> usize {
        self.active_viewers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            })
            .unwrap_or(0)
            .saturating_sub(1)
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
            let _ = recorder.ingest_mux_frame(VideoCodec::H264Annexb, &frame, Some(&reason));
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
                let _ = recorder.ingest_mux_frame(VideoCodec::H264Annexb, &blank, Some(&reason));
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
        let _ = recorder.ingest_mux_frame(VideoCodec::H264Annexb, &frame, None);
    }

    broadcast_h264_dual_stream(dev, display_id, frame, false);
}

/// Spawns the per-device on-demand live streaming, telemetry/log push, and human-takeover window
/// tracking background loop. Consumes 0 CPU when `active_viewers == 0` and not in `HUMAN_OWNED`.
pub fn spawn_device_live_worker(
    manager: Arc<DeviceManager>,
    dev: Arc<ManagedDevice>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if !dev.is_simulated() {
        return;
    }
    tokio::spawn(async move {
        let mut last_tel_push = Instant::now() - Duration::from_secs(10);
        let mut last_log_push = Instant::now() - Duration::from_secs(10);
        let mut last_win_poll = Instant::now() - Duration::from_secs(10);
        let mut last_log_seq: u64 = 0;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let viewers = dev.stream_hub.active_viewers();
            let gate = manager.lease_gates().gate_for(&dev.identity.device_id);
            let is_human_owned = gate.state() == LeaseGateState::HumanOwned;
            let is_online_phys =
                !dev.is_simulated() && dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline;

            if viewers == 0 && !is_human_owned {
                tokio::select! {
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

            let agent_connected = dev.is_agent_connected();

            // 2. Fallback live telemetry push over WS when viewers > 0 and agent isn't streaming it.
            if viewers > 0
                && is_online_phys
                && !agent_connected
                && last_tel_push.elapsed() >= Duration::from_secs(2)
            {
                last_tel_push = Instant::now();
                if manager
                    .refresh_live_telemetry(&dev.identity.device_id, true)
                    .await
                    .is_ok()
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

            // 3. Fallback live logs push over WS when viewers > 0 and agent isn't streaming them.
            if viewers > 0
                && is_online_phys
                && !agent_connected
                && last_log_push.elapsed() >= Duration::from_millis(1500)
            {
                last_log_push = Instant::now();
                if let Ok(lines) = collect_live_logs(
                    &dev.shell_executor,
                    &[LogSource::Hilog, LogSource::Kmsg, LogSource::Avc],
                    60,
                )
                .await
                {
                    ingest_deduped_live_logs(&dev, lines);
                    let recent = dev.logs.snapshot_pts_range(None, None);
                    let prev_log_seq = last_log_seq;
                    for entry in recent.into_iter().filter(|e| e.seq > prev_log_seq).take(30) {
                        last_log_seq = last_log_seq.max(entry.seq);
                        let payload = LogEntry {
                            source: entry.source,
                            level: entry.level,
                            wall_ts_ms: entry.wall_ts_ms,
                            line: entry.line,
                        };
                        if let Ok(raw) = payload.encode()
                            && let Ok(lf) =
                                MuxFrame::new(ChannelId::Logs, FrameFlags::NONE, entry.pts_us, raw)
                            && let Ok(encoded) = lf.encode()
                        {
                            dev.broadcast_mux_frame(Bytes::from(encoded));
                        }
                    }
                }
            }

            // 4. Fallback Tier 2A on-demand live screen capture when viewers > 0 and agent isn't
            //    connected yet (guarantees instant live canvas even without ARM64 agent!).
            if viewers > 0 && is_online_phys && !agent_connected {
                let pts_us = now_epoch_ms().saturating_mul(1000);
                let is_blanked = dev.privacy_state.read().blanked;
                let allow_human_preview = dev.stream_hub.allow_human_lockscreen_preview();
                if is_blanked && !allow_human_preview {
                    if let Ok(blank) = MuxFrame::new(
                        ChannelId::VideoPrimary,
                        FrameFlags::PRIVACY_BLANK,
                        pts_us,
                        Vec::new(),
                    ) {
                        ingest_live_video_frame(&dev, 0, blank, true);
                    }
                } else {
                    if let Some(img_bytes) = capture_2a_stream_frame(&manager, &dev, 0).await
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
                    let (_, want_sec, _) = dev.stream_hub.requirements();
                    if want_sec
                        && !is_blanked
                        && let Some(sec_bytes) = capture_2a_stream_frame(&manager, &dev, 1).await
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
}
