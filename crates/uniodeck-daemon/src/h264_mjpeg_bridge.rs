//! On-demand, ultra-low-latency persistent `ffmpeg` H.264 Annex-B -> MJPEG / Raw YUV420P (`YU12`)
//! streaming bridge.
//!
//! Why this exists:
//! - On physical HarmonyOS devices, `libuniodeck_uitest_ext.so` produces true 60-120 FPS hardware
//!   H.264 (`OH_VideoEncoder`) over USB UDS / Wi-Fi `Noise_IK`.
//! - Chromium / Edge clients decode raw Annex-B directly via WebCodecs (`raw-nal`), and
//!   macOS Safari / Windows WebView2 decode `fmp4-lowlatency` via MSE.
//! - Linux WebKitGTK 2.54+ (`uniodeck-desktop`) suffers from GStreamer/NVIDIA `nvh264dec` and
//!   `avdec_h264` caps-negotiation black-screen bugs on `<video>` MSE. Supporting raw planar
//!   `yuv420p` (`yuv4mpegpipe` -> `YU12` -> WebGL2 shader) eliminates BOTH host JPEG encoding and
//!   client CPU `createImageBitmap` JPEG decoding, while retaining MJPEG (`mjpeg-delta`) as a
//!   universal fallback when WebGL2 is unavailable.
//! - Runs a persistent low-delay host `ffmpeg` pipe ONLY when at least one matching viewer is
//!   connected (`0` viewers => `0` `ffmpeg` processes => `0%` CPU).
//!
//! Strict privacy isolation:
//! - Each [`ManagedDevice`](crate::ManagedDevice) owns SEPARATE normal vs Human-preview bridge
//!   instances for both MJPEG and YUV420P:
//!   1. Normal bridges (`human_preview_only = false`) for unlocked frames; killed & cleared
//!      immediately whenever `privacy_state.blanked == true`.
//!   2. Human-preview bridges (`human_preview_only = true`) strictly for authenticated
//!      local-loopback Human viewers with `lockscreen_preview == true`; killed & cleared
//!      immediately on unlock or when preview viewers drop to 0.
//! - A monotonic `generation` token guarantees that even an in-flight frame emerging from stdout
//!   during a `reset()`, privacy transition, or SPS resolution change is atomically discarded and
//!   NEVER broadcast.

use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Notify, watch};
use tracing::warn;
use uniodeck_proto::{ChannelId, MAX_FRAME_PAYLOAD};

use crate::auth::now_epoch_ms;

const MAX_PENDING_INPUTS: usize = 24;
const MAX_PENDING_PTS: usize = 64;
const MAX_STDOUT_JPEG_BUF_BYTES: usize = 8 * 1024 * 1024;
const MAX_Y4M_HEADER_LINE_BYTES: u64 = 4096;
const RESPAWN_BACKOFF_MS: u64 = 1_500;
const NEED_IDR_THROTTLE_MS: u64 = 250;

/// FourCC magic prefix (`b"YU12"`) for raw planar I420 payloads carried inside `MuxFrame`.
pub const YU12_MAGIC: [u8; 4] = *b"YU12";
/// Fixed 12-byte little-endian `YU12` header (`magic`, `width`, `height`, `stride_y`, `flags`).
pub const YU12_HEADER_LEN: usize = 12;
/// `YU12` `flags` bit 0: BT.709 limited range (`0` = BT.601 limited range).
pub const YU12_FLAG_BT709_LIMITED: u16 = 0x0001;

/// H.264 Access Unit Delimiter (AUD) appended after each access unit so `ffmpeg`'s raw H.264
/// parser flushes the current frame immediately instead of waiting for the next frame start code.
const H264_AUD_PRIMARY_PIC: [u8; 6] = [0x00, 0x00, 0x00, 0x01, 0x09, 0xF0];

/// Output payload format emitted by [`H264ToMjpegBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeOutputFormat {
    /// Complete ITU-T T.81 JPEG frames (`FF D8 .. FF D9`) for `mjpeg-delta` canvas viewers.
    Mjpeg,
    /// 12-byte `YU12` header + raw packed planar I420 (`yuv420p`) for `yuv420p-webgl` viewers.
    Yuv420p,
}

/// Callback invoked for each decoded frame produced by the bridge worker.
pub type FrameCallback = Arc<dyn Fn(ChannelId, u64, Vec<u8>, Option<String>) + Send + Sync>;

/// Throttled callback invoked when P-frames are dropped while awaiting an H.264 IDR keyframe.
pub type NeedIdrCallback = Arc<dyn Fn(ChannelId) + Send + Sync>;

struct WorkerTeardown {
    stop_tx: Option<watch::Sender<bool>>,
    handle: Option<tokio::task::JoinHandle<()>>,
    pid: Option<u32>,
}

struct BridgeInput {
    channel: ChannelId,
    pts_us: u64,
    data: Vec<u8>,
}

struct BridgeInner {
    cached_sps: Option<Vec<u8>>,
    cached_pps: Option<Vec<u8>>,
    cached_codec_mime: Option<String>,
    active_worker_sps: Option<Vec<u8>>,
    queue: VecDeque<BridgeInput>,
    awaiting_idr: bool,
    worker_running: bool,
    generation: u64,
    last_spawn_fail_ms: u64,
    last_need_idr_ms: u64,
    stop_tx: Option<watch::Sender<bool>>,
    worker_handle: Option<tokio::task::JoinHandle<()>>,
    child_pid: Option<u32>,
}

impl Default for BridgeInner {
    fn default() -> Self {
        Self {
            cached_sps: None,
            cached_pps: None,
            cached_codec_mime: None,
            active_worker_sps: None,
            queue: VecDeque::with_capacity(MAX_PENDING_INPUTS),
            awaiting_idr: true,
            worker_running: false,
            generation: 0,
            last_spawn_fail_ms: 0,
            last_need_idr_ms: 0,
            stop_tx: None,
            worker_handle: None,
            child_pid: None,
        }
    }
}

/// Persistent on-demand low-delay H.264 Annex-B -> MJPEG / Raw YUV420P (`YU12`) bridge.
pub struct H264ToMjpegBridge {
    format: BridgeOutputFormat,
    state: Arc<Mutex<BridgeInner>>,
    notify: Arc<Notify>,
    on_frame: FrameCallback,
    on_need_idr: Option<NeedIdrCallback>,
}

impl H264ToMjpegBridge {
    /// Creates a dormant MJPEG bridge (spawns zero subprocesses until [`Self::feed_annexb`]
    /// receives an H.264 IDR while a viewer needs MJPEG output).
    #[must_use]
    pub fn new(on_jpeg: FrameCallback) -> Self {
        Self::new_with_format(BridgeOutputFormat::Mjpeg, on_jpeg)
    }

    /// Creates a dormant bridge targeting the requested [`BridgeOutputFormat`].
    #[must_use]
    pub fn new_with_format(format: BridgeOutputFormat, on_frame: FrameCallback) -> Self {
        Self {
            format,
            state: Arc::new(Mutex::new(BridgeInner::default())),
            notify: Arc::new(Notify::new()),
            on_frame,
            on_need_idr: None,
        }
    }

    /// Attaches a throttled callback fired when non-IDR frames are dropped while awaiting IDR.
    #[must_use]
    pub fn with_need_idr_callback(mut self, on_need_idr: NeedIdrCallback) -> Self {
        self.on_need_idr = Some(on_need_idr);
        self
    }

    fn claim_need_idr_slot(&self, guard: &mut BridgeInner) -> Option<NeedIdrCallback> {
        let cb = self.on_need_idr.as_ref()?;
        let now_ms = now_epoch_ms();
        if now_ms.saturating_sub(guard.last_need_idr_ms) < NEED_IDR_THROTTLE_MS {
            return None;
        }
        guard.last_need_idr_ms = now_ms;
        Some(Arc::clone(cb))
    }

    /// Returns the configured output format of this bridge.
    #[must_use]
    pub const fn output_format(&self) -> BridgeOutputFormat {
        self.format
    }

    /// Returns `true` if a persistent `ffmpeg` worker is currently active or queued state exists.
    #[must_use]
    pub fn has_state(&self) -> bool {
        let guard = self.state.lock();
        guard.worker_running
            || guard.cached_sps.is_some()
            || guard.cached_pps.is_some()
            || !guard.queue.is_empty()
    }

    /// Non-blocking H.264 Annex-B ingest. Spawns the persistent `ffmpeg` worker lazily on the
    /// first IDR frame with cached/inline SPS+PPS and drops cleanly on backpressure without ever
    /// blocking the device-agent reader task.
    pub fn feed_annexb(
        &self,
        channel: ChannelId,
        pts_us: u64,
        data: &[u8],
        is_keyframe_hint: bool,
        codec_mime: Option<&str>,
    ) {
        if data.is_empty() {
            return;
        }

        let parsed = inspect_annexb_packet(data);
        let is_idr = is_keyframe_hint || parsed.has_idr;

        let mut should_notify = false;
        let mut stale_worker: Option<WorkerTeardown> = None;
        let mut need_idr_cb: Option<NeedIdrCallback> = None;
        {
            let mut guard = self.state.lock();
            if let Some(sps) = parsed.sps {
                guard.cached_sps = Some(sps);
            }
            if let Some(pps) = parsed.pps {
                guard.cached_pps = Some(pps);
            }
            if let Some(mime) = codec_mime {
                guard.cached_codec_mime = Some(mime.to_owned());
            }

            // In Yuv420p (`yuv4mpegpipe`) mode, the stream dimensions are locked into the single
            // leading `YUV4MPEG2 W<w> H<h>` header. When a new SPS arrives (e.g., portrait <->
            // landscape rotation), tear down the old worker cleanly so the next/current IDR
            // spawns a fresh worker emitting the updated dimensions.
            if self.format == BridgeOutputFormat::Yuv420p
                && guard.worker_running
                && guard.cached_sps.as_deref() != guard.active_worker_sps.as_deref()
            {
                guard.generation = guard.generation.wrapping_add(1);
                guard.worker_running = false;
                guard.awaiting_idr = true;
                guard.queue.clear();
                guard.active_worker_sps = None;
                stale_worker = Some(WorkerTeardown {
                    stop_tx: guard.stop_tx.take(),
                    handle: guard.worker_handle.take(),
                    pid: guard.child_pid.take(),
                });
            }

            // Pure SPS/PPS/SEI config packets are cached above; wait for actual VCL slice data.
            if !parsed.has_vcl && !is_idr {
                drop(guard);
                if let Some(teardown) = stale_worker {
                    teardown_worker(teardown, &self.notify);
                }
                return;
            }

            if !guard.worker_running {
                if !is_idr {
                    let cb = self.claim_need_idr_slot(&mut guard);
                    drop(guard);
                    if let Some(teardown) = stale_worker {
                        teardown_worker(teardown, &self.notify);
                    }
                    if let Some(cb) = cb {
                        cb(channel);
                    }
                    return;
                }
                let now_ms = now_epoch_ms();
                if stale_worker.is_none()
                    && now_ms.saturating_sub(guard.last_spawn_fail_ms) < RESPAWN_BACKOFF_MS
                {
                    drop(guard);
                    return;
                }
                let have_sps = parsed.has_sps_in_packet || guard.cached_sps.is_some();
                let have_pps = parsed.has_pps_in_packet || guard.cached_pps.is_some();
                if !have_sps || !have_pps {
                    drop(guard);
                    if let Some(teardown) = stale_worker {
                        teardown_worker(teardown, &self.notify);
                    }
                    return;
                }
                let Ok(rt) = tokio::runtime::Handle::try_current() else {
                    drop(guard);
                    if let Some(teardown) = stale_worker {
                        teardown_worker(teardown, &self.notify);
                    }
                    return;
                };
                let (stop_tx, stop_rx) = watch::channel(false);
                let my_gen = guard.generation;
                guard.worker_running = true;
                guard.awaiting_idr = true;
                guard.queue.clear();
                guard.active_worker_sps = guard.cached_sps.clone();
                guard.stop_tx = Some(stop_tx);

                let format = self.format;
                let state_arc = Arc::clone(&self.state);
                let notify_arc = Arc::clone(&self.notify);
                let on_frame = Arc::clone(&self.on_frame);
                let handle = rt.spawn(async move {
                    run_ffmpeg_bridge_worker(
                        format, state_arc, notify_arc, on_frame, my_gen, stop_rx,
                    )
                    .await;
                });
                guard.worker_handle = Some(handle);
            }

            if guard.awaiting_idr && !is_idr {
                let cb = self.claim_need_idr_slot(&mut guard);
                drop(guard);
                if let Some(teardown) = stale_worker {
                    teardown_worker(teardown, &self.notify);
                }
                if let Some(cb) = cb {
                    cb(channel);
                }
                return;
            }

            let mut framed = Vec::with_capacity(
                data.len()
                    + H264_AUD_PRIMARY_PIC.len()
                    + guard.cached_sps.as_ref().map_or(0, Vec::len)
                    + guard.cached_pps.as_ref().map_or(0, Vec::len),
            );
            if is_idr {
                if !parsed.has_sps_in_packet
                    && let Some(sps) = guard.cached_sps.as_ref()
                {
                    framed.extend_from_slice(sps);
                }
                if !parsed.has_pps_in_packet
                    && let Some(pps) = guard.cached_pps.as_ref()
                {
                    framed.extend_from_slice(pps);
                }
            }
            framed.extend_from_slice(data);
            framed.extend_from_slice(&H264_AUD_PRIMARY_PIC);

            if is_idr {
                if guard.queue.len() >= 2 {
                    // Jump cleanly to the freshest IDR rather than decoding stale frames.
                    guard.queue.clear();
                }
                guard.awaiting_idr = false;
                guard.queue.push_back(BridgeInput {
                    channel,
                    pts_us,
                    data: framed,
                });
                should_notify = true;
            } else if guard.queue.len() >= MAX_PENDING_INPUTS {
                // Drop remaining P-frames of the current GOP until next IDR so ffmpeg never
                // renders corrupted partial-GOP macroblocks, and request a fresh IDR immediately.
                guard.awaiting_idr = true;
                need_idr_cb = self.claim_need_idr_slot(&mut guard);
            } else {
                guard.queue.push_back(BridgeInput {
                    channel,
                    pts_us,
                    data: framed,
                });
                should_notify = true;
            }
        }

        if let Some(teardown) = stale_worker {
            teardown_worker(teardown, &self.notify);
        }
        if let Some(cb) = need_idr_cb {
            cb(channel);
        }
        if should_notify {
            self.notify.notify_one();
        }
    }

    /// Immediately terminates any running `ffmpeg` child, increments the epoch generation to
    /// discard any in-flight output, and clears all cached SPS/PPS/queued bytes from RAM.
    pub fn reset(&self) {
        let teardown = {
            let mut guard = self.state.lock();
            guard.generation = guard.generation.wrapping_add(1);
            guard.worker_running = false;
            guard.awaiting_idr = true;
            guard.last_need_idr_ms = 0;
            guard.queue.clear();
            guard.cached_sps = None;
            guard.cached_pps = None;
            guard.cached_codec_mime = None;
            guard.active_worker_sps = None;
            WorkerTeardown {
                stop_tx: guard.stop_tx.take(),
                handle: guard.worker_handle.take(),
                pid: guard.child_pid.take(),
            }
        };

        teardown_worker(teardown, &self.notify);
    }
}

fn teardown_worker(teardown: WorkerTeardown, notify: &Notify) {
    if let Some(tx) = teardown.stop_tx {
        let _ = tx.send(true);
    }
    notify.notify_waiters();

    #[cfg(unix)]
    if let Some(raw_pid) = teardown.pid
        && let Ok(c_pid) = i32::try_from(raw_pid)
        && c_pid > 0
    {
        // SAFETY: Sends SIGTERM to the child ffmpeg process we spawned for immediate teardown.
        unsafe {
            libc::kill(c_pid, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    let _ = teardown.pid;

    if let Some(h) = teardown.handle {
        h.abort();
    }
}

impl Drop for H264ToMjpegBridge {
    fn drop(&mut self) {
        self.reset();
    }
}

async fn run_ffmpeg_bridge_worker(
    format: BridgeOutputFormat,
    state: Arc<Mutex<BridgeInner>>,
    notify: Arc<Notify>,
    on_frame: FrameCallback,
    my_gen: u64,
    mut stop_rx: watch::Receiver<bool>,
) {
    let ffmpeg_args: &[&str] = match format {
        BridgeOutputFormat::Mjpeg => &[
            "-hide_banner",
            "-loglevel",
            "error",
            "-fflags",
            "flush_packets",
            "-flags",
            "low_delay",
            "-probesize",
            "4096",
            "-analyzeduration",
            "100000",
            "-fpsprobesize",
            "0",
            "-thread_type",
            "slice",
            "-threads",
            "4",
            "-f",
            "h264",
            "-i",
            "pipe:0",
            "-vf",
            "setpts=N/120/TB",
            "-fps_mode",
            "vfr",
            "-enc_time_base",
            "1/120",
            "-c:v",
            "mjpeg",
            "-q:v",
            "5",
            "-strict",
            "unofficial",
            "-threads",
            "2",
            "-f",
            "image2pipe",
            "-flush_packets",
            "1",
            "pipe:1",
        ],
        BridgeOutputFormat::Yuv420p => &[
            "-hide_banner",
            "-loglevel",
            "error",
            "-fflags",
            "flush_packets",
            "-flags",
            "low_delay",
            "-probesize",
            "4096",
            "-analyzeduration",
            "100000",
            "-fpsprobesize",
            "0",
            "-thread_type",
            "slice",
            "-threads",
            "4",
            "-f",
            "h264",
            "-i",
            "pipe:0",
            "-fps_mode",
            "passthrough",
            "-pix_fmt",
            "yuv420p",
            "-f",
            "yuv4mpegpipe",
            "-flush_packets",
            "1",
            "pipe:1",
        ],
    };

    let mut child = match Command::new("ffmpeg")
        .args(ffmpeg_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            warn!(format = ?format, "failed to spawn persistent ffmpeg H.264 bridge: {err}");
            let mut guard = state.lock();
            if guard.generation == my_gen {
                guard.worker_running = false;
                guard.active_worker_sps = None;
                guard.last_spawn_fail_ms = now_epoch_ms();
                guard.stop_tx = None;
                guard.worker_handle = None;
            }
            return;
        }
    };

    let child_pid = child.id();
    {
        let mut guard = state.lock();
        if guard.generation != my_gen || *stop_rx.borrow() {
            let _ = child.start_kill();
            return;
        }
        guard.child_pid = child_pid;
    }

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.start_kill();
        cleanup_worker_state(&state, my_gen, true);
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        cleanup_worker_state(&state, my_gen, true);
        return;
    };
    let stderr_task = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                match stderr.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) if buf.len() < 2048 => {
                        let keep = n.min(2048 - buf.len());
                        buf.extend_from_slice(&tmp[..keep]);
                    }
                    // Drain remaining bytes so ffmpeg never blocks on a full stderr pipe.
                    Ok(_) => {}
                }
            }
            String::from_utf8_lossy(&buf).trim().to_owned()
        })
    });

    let meta_queue: Arc<Mutex<VecDeque<(ChannelId, u64)>>> =
        Arc::new(Mutex::new(VecDeque::with_capacity(MAX_PENDING_PTS)));

    let reader_state = Arc::clone(&state);
    let reader_meta = Arc::clone(&meta_queue);
    let reader_cb = Arc::clone(&on_frame);
    let reader_stop = stop_rx.clone();
    let reader_task = match format {
        BridgeOutputFormat::Mjpeg => tokio::spawn(run_mjpeg_stdout_reader(
            stdout,
            reader_state,
            reader_meta,
            reader_cb,
            my_gen,
            reader_stop,
        )),
        BridgeOutputFormat::Yuv420p => tokio::spawn(run_yuv420p_stdout_reader(
            stdout,
            reader_state,
            reader_meta,
            reader_cb,
            my_gen,
            reader_stop,
        )),
    };

    // Writer loop: drains bounded input queue into ffmpeg stdin without blocking callers.
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let next_item = {
            let mut guard = state.lock();
            if guard.generation != my_gen {
                break;
            }
            guard.queue.pop_front()
        };
        if let Some(item) = next_item {
            {
                let mut mq = meta_queue.lock();
                while mq.len() >= MAX_PENDING_PTS {
                    mq.pop_front();
                }
                mq.push_back((item.channel, item.pts_us));
            }
            if stdin.write_all(&item.data).await.is_err() || stdin.flush().await.is_err() {
                break;
            }
            continue;
        }
        tokio::select! {
            () = notify.notified() => {}
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }

    drop(stdin);
    let stopped_intentionally = *stop_rx.borrow();
    if stopped_intentionally {
        let _ = child.start_kill();
    }
    let exit_status = tokio::time::timeout(Duration::from_millis(500), child.wait())
        .await
        .ok()
        .and_then(Result::ok);
    if exit_status.is_none() {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
    }
    reader_task.abort();
    let unexpected_exit = !stopped_intentionally && exit_status.is_some_and(|s| !s.success());
    if let Some(mut st) = stderr_task {
        if unexpected_exit {
            if let Ok(Ok(err_text)) =
                tokio::time::timeout(Duration::from_millis(200), &mut st).await
                && !err_text.is_empty()
            {
                warn!(
                    format = ?format,
                    status = ?exit_status,
                    stderr = %err_text,
                    "persistent ffmpeg H.264 bridge exited unexpectedly"
                );
            } else {
                st.abort();
            }
        } else {
            st.abort();
        }
    }
    cleanup_worker_state(&state, my_gen, unexpected_exit);
}

async fn run_mjpeg_stdout_reader(
    mut stdout: tokio::process::ChildStdout,
    reader_state: Arc<Mutex<BridgeInner>>,
    reader_meta: Arc<Mutex<VecDeque<(ChannelId, u64)>>>,
    reader_cb: FrameCallback,
    my_gen: u64,
    mut reader_stop: watch::Receiver<bool>,
) {
    let mut chunk = vec![0u8; 64 * 1024];
    let mut accum = Vec::<u8>::with_capacity(256 * 1024);
    loop {
        let n = tokio::select! {
            res = stdout.read(&mut chunk) => match res {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            },
            _ = reader_stop.changed() => break,
        };
        accum.extend_from_slice(&chunk[..n]);
        while let Some(jpeg) = extract_complete_jpeg(&mut accum) {
            let (still_valid, codec_mime) = {
                let guard = reader_state.lock();
                (guard.generation == my_gen, guard.cached_codec_mime.clone())
            };
            if !still_valid || *reader_stop.borrow() {
                return;
            }
            let (ch, pts_us) = reader_meta
                .lock()
                .pop_front()
                .unwrap_or((ChannelId::VideoPrimary, now_epoch_ms().saturating_mul(1000)));
            (reader_cb)(ch, pts_us, jpeg, codec_mime);
        }
        if accum.len() > MAX_STDOUT_JPEG_BUF_BYTES {
            accum.clear();
        }
    }
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let mut limited = reader.take(MAX_Y4M_HEADER_LINE_BYTES);
    limited.read_until(b'\n', line).await
}

async fn run_yuv420p_stdout_reader(
    stdout: tokio::process::ChildStdout,
    reader_state: Arc<Mutex<BridgeInner>>,
    reader_meta: Arc<Mutex<VecDeque<(ChannelId, u64)>>>,
    reader_cb: FrameCallback,
    my_gen: u64,
    mut reader_stop: watch::Receiver<bool>,
) {
    let mut reader = BufReader::with_capacity(256 * 1024, stdout);
    let mut line = Vec::<u8>::with_capacity(256);

    // 1. Parse `YUV4MPEG2 W<w> H<h> ...` stream header line.
    let hdr_bytes = tokio::select! {
        res = read_bounded_line(&mut reader, &mut line) => {
            match res {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            }
        }
        _ = reader_stop.changed() => return,
    };
    if hdr_bytes == 0 || !line.ends_with(b"\n") {
        return;
    }
    let Some(hdr) = parse_y4m_stream_header(&line) else {
        warn!(
            header = %String::from_utf8_lossy(&line).trim(),
            "skipping unsupported or oversized yuv4mpegpipe stream header"
        );
        return;
    };

    // 2. Read each `FRAME\n` + raw planar I420 frame directly into a pre-headered `YU12` buffer.
    loop {
        line.clear();
        let n = tokio::select! {
            res = read_bounded_line(&mut reader, &mut line) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            }
            _ = reader_stop.changed() => break,
        };
        if n == 0 || !line.ends_with(b"\n") {
            break;
        }
        let trimmed = line
            .strip_suffix(b"\n")
            .unwrap_or(&line)
            .strip_suffix(b"\r")
            .unwrap_or_else(|| line.strip_suffix(b"\n").unwrap_or(&line));
        if !(trimmed == b"FRAME" || trimmed.starts_with(b"FRAME ")) {
            break;
        }

        let mut yu12 = vec![0u8; YU12_HEADER_LEN + hdr.raw_len];
        write_yu12_header(&mut yu12[..YU12_HEADER_LEN], hdr);
        let body_res = tokio::select! {
            res = reader.read_exact(&mut yu12[YU12_HEADER_LEN..]) => res,
            _ = reader_stop.changed() => break,
        };
        if body_res.is_err() {
            break;
        }

        let (still_valid, codec_mime) = {
            let guard = reader_state.lock();
            (guard.generation == my_gen, guard.cached_codec_mime.clone())
        };
        if !still_valid || *reader_stop.borrow() {
            return;
        }
        let (ch, pts_us) = reader_meta
            .lock()
            .pop_front()
            .unwrap_or((ChannelId::VideoPrimary, now_epoch_ms().saturating_mul(1000)));
        (reader_cb)(ch, pts_us, yu12, codec_mime);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Y4mStreamHeader {
    width: u16,
    height: u16,
    raw_len: usize,
    flags: u16,
}

fn parse_y4m_stream_header(line: &[u8]) -> Option<Y4mStreamHeader> {
    let text = std::str::from_utf8(line)
        .ok()?
        .trim_end_matches(['\r', '\n']);
    let mut tokens = text.split_ascii_whitespace();
    if tokens.next()? != "YUV4MPEG2" {
        return None;
    }
    let mut width: Option<u16> = None;
    let mut height: Option<u16> = None;
    for tok in tokens {
        if let Some(w_str) = tok.strip_prefix('W') {
            width = w_str.parse::<u16>().ok();
        } else if let Some(h_str) = tok.strip_prefix('H') {
            height = h_str.parse::<u16>().ok();
        } else if let Some(c_str) = tok.strip_prefix('C')
            && !c_str.starts_with("420")
        {
            return None;
        }
    }
    let w = width?;
    let h = height?;
    if w == 0 || h == 0 || (w & 1) != 0 || (h & 1) != 0 {
        return None;
    }
    let raw_len = usize::from(w).checked_mul(usize::from(h))?.checked_mul(3)? / 2;
    if YU12_HEADER_LEN.checked_add(raw_len)? > MAX_FRAME_PAYLOAD {
        return None;
    }
    let flags = if w.max(h) >= 720 {
        YU12_FLAG_BT709_LIMITED
    } else {
        0x0000
    };
    Some(Y4mStreamHeader {
        width: w,
        height: h,
        raw_len,
        flags,
    })
}

fn write_yu12_header(dst: &mut [u8], hdr: Y4mStreamHeader) {
    dst[0..4].copy_from_slice(&YU12_MAGIC);
    dst[4..6].copy_from_slice(&hdr.width.to_le_bytes());
    dst[6..8].copy_from_slice(&hdr.height.to_le_bytes());
    dst[8..10].copy_from_slice(&hdr.width.to_le_bytes());
    dst[10..12].copy_from_slice(&hdr.flags.to_le_bytes());
}

fn cleanup_worker_state(state: &Mutex<BridgeInner>, my_gen: u64, record_backoff: bool) {
    let mut guard = state.lock();
    if guard.generation == my_gen {
        guard.worker_running = false;
        guard.awaiting_idr = true;
        guard.active_worker_sps = None;
        guard.child_pid = None;
        guard.stop_tx = None;
        guard.worker_handle = None;
        if record_backoff {
            guard.last_spawn_fail_ms = now_epoch_ms();
        }
    }
}

struct AnnexbPacketInfo {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    has_sps_in_packet: bool,
    has_pps_in_packet: bool,
    has_idr: bool,
    has_vcl: bool,
}

fn inspect_annexb_packet(data: &[u8]) -> AnnexbPacketInfo {
    let mut info = AnnexbPacketInfo {
        sps: None,
        pps: None,
        has_sps_in_packet: false,
        has_pps_in_packet: false,
        has_idr: false,
        has_vcl: false,
    };

    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 4 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    for idx in 0..starts.len() {
        let (_, payload_start) = starts[idx];
        let nal_end = starts.get(idx + 1).map_or(data.len(), |(s, _)| *s);
        if payload_start >= nal_end {
            continue;
        }
        let nal_type = data[payload_start] & 0x1F;
        match nal_type {
            7 => {
                let mut buf = Vec::with_capacity(4 + (nal_end - payload_start));
                buf.extend_from_slice(&[0, 0, 0, 1]);
                buf.extend_from_slice(&data[payload_start..nal_end]);
                info.sps = Some(buf);
                info.has_sps_in_packet = true;
            }
            8 => {
                let mut buf = Vec::with_capacity(4 + (nal_end - payload_start));
                buf.extend_from_slice(&[0, 0, 0, 1]);
                buf.extend_from_slice(&data[payload_start..nal_end]);
                info.pps = Some(buf);
                info.has_pps_in_packet = true;
            }
            5 => {
                info.has_idr = true;
                info.has_vcl = true;
            }
            1..=4 => {
                info.has_vcl = true;
            }
            _ => {}
        }
    }

    info
}

/// Extracts one complete ITU-T T.81 JPEG image (`FF D8 .. FF D9`) from `buf`, honoring marker
/// segment lengths and SOS byte-stuffing (`FF 00`) so embedded markers never truncate frames.
fn extract_complete_jpeg(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        let soi = buf.windows(2).position(|w| w == [0xFF, 0xD8]);
        let Some(soi_pos) = soi else {
            if buf.last() == Some(&0xFF) {
                buf.drain(..buf.len() - 1);
            } else {
                buf.clear();
            }
            return None;
        };
        if soi_pos > 0 {
            buf.drain(..soi_pos);
        }

        let mut pos = 2usize;
        let mut restart_scan = false;
        while pos + 1 < buf.len() {
            if buf[pos] != 0xFF {
                // Corrupt header before SOS; discard this SOI and resync on next FF D8.
                buf.drain(..2);
                restart_scan = true;
                break;
            }
            while pos < buf.len() && buf[pos] == 0xFF {
                pos += 1;
            }
            if pos >= buf.len() {
                return None;
            }
            let marker = buf[pos];
            pos += 1;

            if marker == 0xD9 {
                let frame = buf[..pos].to_vec();
                buf.drain(..pos);
                return Some(frame);
            }
            if marker == 0x00 || marker == 0x01 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker)
            {
                continue;
            }
            if pos + 2 > buf.len() {
                return None;
            }
            let seg_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            if seg_len < 2 {
                buf.drain(..2);
                restart_scan = true;
                break;
            }
            if pos + seg_len > buf.len() {
                return None;
            }
            pos += seg_len;

            if marker == 0xDA {
                // Entropy-coded scan: advance until unstuffed FF + non-00/non-RST marker.
                let mut i = pos;
                let mut found_next_marker = false;
                while i < buf.len() {
                    if buf[i] != 0xFF {
                        i += 1;
                        continue;
                    }
                    if i + 1 >= buf.len() {
                        return None;
                    }
                    let next = buf[i + 1];
                    if next == 0x00 {
                        i += 2;
                        continue;
                    }
                    if next == 0xFF {
                        i += 1;
                        continue;
                    }
                    if (0xD0..=0xD7).contains(&next) {
                        i += 2;
                        continue;
                    }
                    if next == 0xD9 {
                        let end = i + 2;
                        let frame = buf[..end].to_vec();
                        buf.drain(..end);
                        return Some(frame);
                    }
                    pos = i;
                    found_next_marker = true;
                    break;
                }
                if !found_next_marker {
                    return None;
                }
            }
        }
        if !restart_scan {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_scanner_handles_chunked_and_byte_stuffed_frames() {
        let mut fake_jpeg = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x06, 0xFF, 0xD9, 0x00, 0x00, // APP0 containing FF D9 payload!
            0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, // SOS
            0x12, 0xFF, 0x00, 0xD9, // Stuffed FF 00 followed by D9 inside scan
            0xFF, 0xD0, // RST0
            0x34, 0xFF, 0xD9, // Real EOI
        ];
        let expected = fake_jpeg.clone();
        let mut stream_buf = Vec::new();
        stream_buf.extend_from_slice(&[0x00, 0x11, 0x22]); // Leading noise
        stream_buf.extend_from_slice(&fake_jpeg[..12]);
        assert!(extract_complete_jpeg(&mut stream_buf).is_none());
        stream_buf.extend_from_slice(&fake_jpeg[12..]);
        fake_jpeg.clear();

        let extracted = extract_complete_jpeg(&mut stream_buf).expect("complete jpeg");
        assert_eq!(extracted, expected);
        assert!(stream_buf.is_empty());
    }

    #[tokio::test]
    async fn decodes_real_h264_stream_to_valid_jpegs_and_stops_cleanly_on_reset() {
        // Generate a realistic 720x1600 High-profile H.264 IDR + 14 frames with a 200B SEI prefix
        // (matching hardware OH_VideoEncoder streams that previously tripped probesize=32 RC=234).
        let out = match Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=duration=0.25:size=720x1600:rate=60",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-profile:v",
                "high",
                "-pix_fmt",
                "yuv420p",
                "-x264-params",
                "aud=1:sei=1:repeat-headers=1",
                "-g",
                "5",
                "-f",
                "h264",
                "pipe:1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
        {
            Ok(o) if o.status.success() && !o.stdout.is_empty() => o.stdout,
            _ => return, // Skip cleanly if ffmpeg/libx264 is unavailable in minimal CI.
        };

        let mut prefixed = Vec::with_capacity(200 + out.len());
        prefixed.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x06, 0x05, 0xC0]);
        prefixed.extend(std::iter::repeat_n(0x42u8, 192));
        prefixed.push(0x80);
        prefixed.extend_from_slice(&out);

        type DecodedJpegLog = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;
        let received: DecodedJpegLog = Arc::new(Mutex::new(Vec::new()));
        let recv_clone = Arc::clone(&received);
        let bridge = H264ToMjpegBridge::new(Arc::new(move |_ch, pts, jpeg, _mime| {
            recv_clone.lock().push((pts, jpeg));
        }));

        bridge.feed_annexb(
            ChannelId::VideoPrimary,
            100_000,
            &prefixed,
            true,
            Some("avc1.64002A"),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if received.lock().len() >= 10 || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let frames = received.lock().clone();
        assert!(
            frames.len() >= 10,
            "expected >= 10 decoded JPEGs from 720x1600 SEI-prefixed H.264 stream, got {}",
            frames.len()
        );
        for (_, jpeg) in &frames {
            assert!(jpeg.starts_with(&[0xFF, 0xD8]), "expected JPEG SOI");
            assert!(jpeg.ends_with(&[0xFF, 0xD9]), "expected JPEG EOI");
            assert!(jpeg.len() > 2000, "expected real 720x1600 JPEG payload");
        }

        bridge.reset();
        assert!(!bridge.has_state());
    }

    #[test]
    fn y4m_header_parser_validates_dimensions_flags_and_max_payload() {
        let hd = parse_y4m_stream_header(
            b"YUV4MPEG2 W720 H1600 F60:1 Ip A1:1 C420mpeg2 XYSCSS=420MPEG2\n",
        )
        .expect("720x1600 y4m header");
        assert_eq!(hd.width, 720);
        assert_eq!(hd.height, 1600);
        assert_eq!(hd.raw_len, 720 * 1600 * 3 / 2);
        assert_eq!(hd.flags, YU12_FLAG_BT709_LIMITED);

        let sd = parse_y4m_stream_header(b"YUV4MPEG2 W320 H480 F30:1 Ip C420\n")
            .expect("320x480 y4m header");
        assert_eq!(sd.width, 320);
        assert_eq!(sd.height, 480);
        assert_eq!(sd.raw_len, 320 * 480 * 3 / 2);
        assert_eq!(sd.flags, 0x0000);

        let fhd = parse_y4m_stream_header(b"YUV4MPEG2 W1080 H2400 C420jpeg\n")
            .expect("1080x2400 fits within 4 MiB");
        assert_eq!(fhd.raw_len, 1080 * 2400 * 3 / 2);
        assert!(YU12_HEADER_LEN + fhd.raw_len <= MAX_FRAME_PAYLOAD);

        // Oversized (> 4 MiB), zero, odd, non-420 chroma, or bad magic MUST be rejected cleanly.
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W1440 H3200 C420\n").is_none());
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W0 H720 C420\n").is_none());
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W720 H0 C420\n").is_none());
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W721 H1600 C420\n").is_none());
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W720 H1601 C420\n").is_none());
        assert!(parse_y4m_stream_header(b"YUV4MPEG2 W720 H1600 C444\n").is_none());
        assert!(parse_y4m_stream_header(b"NOTY4M W720 H1600 C420\n").is_none());
    }

    async fn synth_h264_annexb(size: &str, duration: &str, rate: &str) -> Option<Vec<u8>> {
        let src = format!("testsrc2=duration={duration}:size={size}:rate={rate}");
        let out = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                &src,
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-profile:v",
                "high",
                "-pix_fmt",
                "yuv420p",
                "-x264-params",
                "aud=1:sei=1:repeat-headers=1",
                "-g",
                "5",
                "-f",
                "h264",
                "pipe:1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .ok()?;
        (out.status.success() && !out.stdout.is_empty()).then_some(out.stdout)
    }

    #[tokio::test]
    async fn decodes_real_h264_stream_to_valid_yu12_frames_and_discards_after_reset() {
        let Some(out) = synth_h264_annexb("720x1600", "0.25", "60").await else {
            return; // Skip cleanly if ffmpeg/libx264 is unavailable in minimal CI.
        };

        let mut prefixed = Vec::with_capacity(200 + out.len());
        prefixed.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x06, 0x05, 0xC0]);
        prefixed.extend(std::iter::repeat_n(0x42u8, 192));
        prefixed.push(0x80);
        prefixed.extend_from_slice(&out);

        type DecodedYu12Log = Arc<Mutex<Vec<(ChannelId, u64, Vec<u8>)>>>;
        let received: DecodedYu12Log = Arc::new(Mutex::new(Vec::new()));
        let recv_clone = Arc::clone(&received);
        let bridge = H264ToMjpegBridge::new_with_format(
            BridgeOutputFormat::Yuv420p,
            Arc::new(move |ch, pts, yu12, _mime| {
                recv_clone.lock().push((ch, pts, yu12));
            }),
        );
        assert_eq!(bridge.output_format(), BridgeOutputFormat::Yuv420p);

        bridge.feed_annexb(
            ChannelId::VideoPrimary,
            200_000,
            &prefixed,
            true,
            Some("avc1.64002A"),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if received.lock().len() >= 10 || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let frames = received.lock().clone();
        assert!(
            frames.len() >= 10,
            "expected >= 10 decoded YU12 frames from 720x1600 H.264 stream, got {}",
            frames.len()
        );
        let expected_len = YU12_HEADER_LEN + 720 * 1600 * 3 / 2;
        for (ch, _pts, yu12) in &frames {
            assert_eq!(*ch, ChannelId::VideoPrimary);
            assert_eq!(yu12.len(), expected_len);
            assert_eq!(&yu12[0..4], &YU12_MAGIC);
            assert_eq!(u16::from_le_bytes([yu12[4], yu12[5]]), 720);
            assert_eq!(u16::from_le_bytes([yu12[6], yu12[7]]), 1600);
            assert_eq!(u16::from_le_bytes([yu12[8], yu12[9]]), 720);
            assert_eq!(
                u16::from_le_bytes([yu12[10], yu12[11]]),
                YU12_FLAG_BT709_LIMITED
            );
        }

        // Privacy reset MUST stop worker, clear state, and discard any in-flight output.
        bridge.reset();
        assert!(!bridge.has_state());
        let count_after_reset = received.lock().len();
        // Feed a non-IDR slice after reset; must NOT respawn or emit frames.
        bridge.feed_annexb(
            ChannelId::VideoPrimary,
            250_000,
            &[0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x24],
            false,
            None,
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            received.lock().len(),
            count_after_reset,
            "no YU12 frames may be emitted after reset()"
        );
        assert!(!bridge.has_state());
    }

    #[tokio::test]
    async fn yuv420p_bridge_respawns_cleanly_on_sps_resolution_change() {
        let Some(portrait) = synth_h264_annexb("320x640", "0.15", "30").await else {
            return;
        };
        let Some(landscape) = synth_h264_annexb("640x320", "0.15", "30").await else {
            return;
        };

        let dims: Arc<Mutex<Vec<(u16, u16, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let dims_clone = Arc::clone(&dims);
        let bridge = H264ToMjpegBridge::new_with_format(
            BridgeOutputFormat::Yuv420p,
            Arc::new(move |_ch, _pts, yu12, _mime| {
                if yu12.len() >= YU12_HEADER_LEN && yu12[0..4] == YU12_MAGIC {
                    let w = u16::from_le_bytes([yu12[4], yu12[5]]);
                    let h = u16::from_le_bytes([yu12[6], yu12[7]]);
                    let flags = u16::from_le_bytes([yu12[10], yu12[11]]);
                    dims_clone.lock().push((w, h, flags));
                }
            }),
        );

        bridge.feed_annexb(ChannelId::VideoPrimary, 10_000, &portrait, true, None);
        let d1 = tokio::time::Instant::now() + Duration::from_secs(3);
        while !dims.lock().iter().any(|&(w, h, _)| w == 320 && h == 640)
            && tokio::time::Instant::now() < d1
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dims.lock().contains(&(320, 640, 0x0000)),
            "expected portrait 320x640 BT.601 YU12 frame"
        );

        // Rotate without calling reset(): changed SPS must respawn yuv4mpegpipe worker cleanly.
        bridge.feed_annexb(ChannelId::VideoPrimary, 20_000, &landscape, true, None);
        let d2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while !dims.lock().iter().any(|&(w, h, _)| w == 640 && h == 320)
            && tokio::time::Instant::now() < d2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dims.lock().contains(&(640, 320, 0x0000)),
            "expected landscape 640x320 BT.601 YU12 frame after SPS rotation"
        );

        bridge.reset();
        assert!(!bridge.has_state());
    }

    #[tokio::test]
    async fn backpressure_awaiting_idr_triggers_throttled_need_idr_and_recovers_on_idr() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let idr_calls = Arc::new(AtomicUsize::new(0));
        let last_ch = Arc::new(Mutex::new(None));
        let idr_calls_cb = Arc::clone(&idr_calls);
        let last_ch_cb = Arc::clone(&last_ch);

        let bridge = H264ToMjpegBridge::new_with_format(
            BridgeOutputFormat::Yuv420p,
            Arc::new(|_ch, _pts, _bytes, _mime| {}),
        )
        .with_need_idr_callback(Arc::new(move |ch| {
            idr_calls_cb.fetch_add(1, Ordering::Relaxed);
            *last_ch_cb.lock() = Some(ch);
        }));

        {
            let mut guard = bridge.state.lock();
            guard.worker_running = true;
            guard.awaiting_idr = false;
            guard.cached_sps = Some(vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x1F]);
            guard.cached_pps = Some(vec![0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB]);
            for i in 0..MAX_PENDING_INPUTS {
                guard.queue.push_back(BridgeInput {
                    channel: ChannelId::VideoPrimary,
                    pts_us: (i as u64) * 8_333,
                    data: vec![0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x24],
                });
            }
        }

        // First P-frame after queue saturation enters awaiting_idr and fires on_need_idr.
        let p_slice = [0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x24];
        bridge.feed_annexb(ChannelId::VideoPrimary, 300_000, &p_slice, false, None);
        assert!(bridge.state.lock().awaiting_idr);
        assert_eq!(idr_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*last_ch.lock(), Some(ChannelId::VideoPrimary));

        // Subsequent P-frame dropped immediately within 250ms throttle without spamming RequestIdr.
        bridge.feed_annexb(ChannelId::VideoPrimary, 308_333, &p_slice, false, None);
        assert_eq!(idr_calls.load(Ordering::Relaxed), 1);

        // Fresh IDR clears awaiting_idr and replaces stale queued frames.
        let idr_slice = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21];
        bridge.feed_annexb(ChannelId::VideoPrimary, 316_666, &idr_slice, true, None);
        {
            let guard = bridge.state.lock();
            assert!(!guard.awaiting_idr);
            assert_eq!(guard.queue.len(), 1);
        }

        bridge.reset();
        assert!(!bridge.has_state());
    }
}
