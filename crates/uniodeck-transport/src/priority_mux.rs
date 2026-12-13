//! Strict priority-ordered sender multiplexer (`mux-frame-v1` Section 3), TCP socket tuning
//! (`TCP_NODELAY` + bounded `SO_SNDBUF`), and backpressure shedding of P-frames and non-error logs.

use std::collections::VecDeque;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use bytes::BytesMut;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use uniodeck_proto::{ChannelId, FrameError, FrameFlags, LogLevel, MuxFrame};

/// Minimum recommended `SO_SNDBUF` cap in bytes (`64 KiB`).
pub const MIN_SO_SNDBUF_BYTES: usize = 64 * 1024;
/// Maximum recommended `SO_SNDBUF` cap in bytes (`128 KiB`).
pub const MAX_SO_SNDBUF_BYTES: usize = 128 * 1024;
/// Default bounded `SO_SNDBUF` (`96 KiB`) to eliminate single-TCP bufferbloat.
pub const DEFAULT_SO_SNDBUF_BYTES: usize = 96 * 1024;
/// Default total queued payload budget across all channels (`8 MiB`).
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;

/// Errors returned by priority multiplexer or TCP socket tuning operations.
#[derive(Debug, Error)]
pub enum PriorityMuxError {
    #[error(
        "SO_SNDBUF size {requested} outside allowed range {MIN_SO_SNDBUF_BYTES}..={MAX_SO_SNDBUF_BYTES}"
    )]
    InvalidSndBuf { requested: usize },

    #[error("channel {channel:?} hard queue limit reached; frame dropped")]
    QueueFull { channel: ChannelId },

    #[error("mux frame encoding failed: {0}")]
    Frame(#[from] FrameError),

    #[error("socket I/O error: {0}")]
    Io(#[from] io::Error),
}

/// TCP socket tuning configuration per `mux-frame-v1` Section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpSocketTuning {
    pub nodelay: bool,
    pub sndbuf_bytes: usize,
}

impl Default for TcpSocketTuning {
    fn default() -> Self {
        Self {
            nodelay: true,
            sndbuf_bytes: DEFAULT_SO_SNDBUF_BYTES,
        }
    }
}

impl TcpSocketTuning {
    /// Creates a validated tuning configuration ensuring `SO_SNDBUF` lies in `64..=128 KiB`.
    pub fn new(nodelay: bool, sndbuf_bytes: usize) -> Result<Self, PriorityMuxError> {
        if !(MIN_SO_SNDBUF_BYTES..=MAX_SO_SNDBUF_BYTES).contains(&sndbuf_bytes) {
            return Err(PriorityMuxError::InvalidSndBuf {
                requested: sndbuf_bytes,
            });
        }
        Ok(Self {
            nodelay,
            sndbuf_bytes,
        })
    }
}

/// Kernel-confirmed TCP socket tuning result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpTuningApplied {
    pub nodelay: bool,
    pub requested_sndbuf: usize,
    /// Value returned by `getsockopt(SO_SNDBUF)` (Linux reports doubled kernel accounting value).
    pub kernel_sndbuf: usize,
}

/// Applies `TCP_NODELAY` and bounded `SO_SNDBUF` (`64..=128 KiB`) to a live Tokio `TcpStream`.
pub fn apply_tcp_tuning(
    stream: &TcpStream,
    tuning: &TcpSocketTuning,
) -> Result<TcpTuningApplied, PriorityMuxError> {
    if !(MIN_SO_SNDBUF_BYTES..=MAX_SO_SNDBUF_BYTES).contains(&tuning.sndbuf_bytes) {
        return Err(PriorityMuxError::InvalidSndBuf {
            requested: tuning.sndbuf_bytes,
        });
    }
    stream.set_nodelay(tuning.nodelay)?;
    let nodelay = stream.nodelay()?;

    let fd = stream.as_raw_fd();
    let req_val = libc::c_int::try_from(tuning.sndbuf_bytes).unwrap_or(libc::c_int::MAX);
    // SAFETY: `fd` is a live open socket descriptor owned by `stream`, and `req_val` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const req_val).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        )
    };
    if rc != 0 {
        return Err(PriorityMuxError::Io(io::Error::last_os_error()));
    }

    let mut actual_val: libc::c_int = 0;
    let mut actual_len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: `fd` is valid and `actual_val`/`actual_len` point to writable stack storage.
    let get_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw mut actual_val).cast::<libc::c_void>(),
            &raw mut actual_len,
        )
    };
    if get_rc != 0 {
        return Err(PriorityMuxError::Io(io::Error::last_os_error()));
    }

    Ok(TcpTuningApplied {
        nodelay,
        requested_sndbuf: tuning.sndbuf_bytes,
        kernel_sndbuf: usize::try_from(actual_val).unwrap_or(0),
    })
}

/// Bounded queue capacities and shedding policies for [`PriorityMuxQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityMuxConfig {
    pub max_control_frames: usize,
    pub max_input_frames: usize,
    pub max_telemetry_frames: usize,
    pub max_audio_frames: usize,
    pub max_video_primary_frames: usize,
    pub max_video_secondary_frames: usize,
    pub max_log_frames: usize,
    pub max_total_bytes: usize,
}

impl Default for PriorityMuxConfig {
    fn default() -> Self {
        Self {
            max_control_frames: 256,
            max_input_frames: 512,
            max_telemetry_frames: 64,
            max_audio_frames: 64,
            max_video_primary_frames: 60,
            max_video_secondary_frames: 60,
            max_log_frames: 1024,
            max_total_bytes: DEFAULT_MAX_QUEUED_BYTES,
        }
    }
}

/// Outcome of enqueueing a frame into [`PriorityMuxQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Frame was accepted into its channel queue.
    Queued,
    /// Frame was shed immediately (e.g., video P-frame while awaiting next IDR, or low-severity log under pressure).
    DroppedBackpressure,
}

/// Counters tracking traffic and backpressure shedding across all 7 logical channels.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PriorityMuxStats {
    pub enqueued_by_channel: [u64; 7],
    pub dequeued_by_channel: [u64; 7],
    pub dropped_p_frames: u64,
    pub dropped_non_error_logs: u64,
    pub dropped_error_logs_overflow: u64,
    pub dropped_audio_frames: u64,
    pub dropped_telemetry_frames: u64,
    pub backpressure_events: u64,
    pub queued_bytes: usize,
}

fn channel_index(ch: ChannelId) -> usize {
    usize::from(ch.as_u8())
}

fn frame_wire_size(frame: &MuxFrame) -> usize {
    uniodeck_proto::MUX_HEADER_LEN + frame.payload.len()
}

fn is_protected_video_frame(frame: &MuxFrame) -> bool {
    let flags = frame.header.flags;
    flags.contains(FrameFlags::KEYFRAME)
        || flags.contains(FrameFlags::PRIVACY_BLANK)
        || flags.contains(FrameFlags::EOS)
}

fn log_frame_is_non_error(frame: &MuxFrame) -> bool {
    // Per mux-frame-v1 Section 5: offset 1 is `level` (1=DEBUG, 2=INFO, 3=WARN, 4=ERROR, 5=FATAL).
    let Some(&level_byte) = frame.payload.get(1) else {
        return true;
    };
    match LogLevel::try_from(level_byte) {
        Ok(level) => level < LogLevel::Error,
        Err(_) => true,
    }
}

/// Strict 7-channel priority scheduling queue (`Control > Input > Telemetry > Audio > VideoPrimary > VideoSecondary > Logs`).
///
/// Under write backpressure, sheds video P-frames until the next IDR (never shedding
/// `FLAG_PRIVACY_BLANK`, `FLAG_EOS`, `CH_CONTROL`, or `CH_INPUT`) and drops oldest non-error
/// (`level < ERROR`) log entries first.
#[derive(Debug)]
pub struct PriorityMuxQueue {
    config: PriorityMuxConfig,
    queues: [VecDeque<MuxFrame>; 7],
    dropping_until_idr: [bool; 2], // [0]=VideoPrimary, [1]=VideoSecondary
    stats: PriorityMuxStats,
}

impl PriorityMuxQueue {
    #[must_use]
    pub fn new(config: PriorityMuxConfig) -> Self {
        Self {
            config,
            queues: std::array::from_fn(|_| VecDeque::new()),
            dropping_until_idr: [false; 2],
            stats: PriorityMuxStats::default(),
        }
    }

    #[must_use]
    pub fn stats(&self) -> &PriorityMuxStats {
        &self.stats
    }

    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.stats.queued_bytes
    }

    #[must_use]
    pub fn total_queued_frames(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    #[must_use]
    pub fn channel_len(&self, channel: ChannelId) -> usize {
        self.queues[channel_index(channel)].len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queues.iter().all(VecDeque::is_empty)
    }

    #[must_use]
    pub fn is_dropping_until_idr(&self, channel: ChannelId) -> bool {
        match channel {
            ChannelId::VideoPrimary => self.dropping_until_idr[0],
            ChannelId::VideoSecondary => self.dropping_until_idr[1],
            _ => false,
        }
    }

    fn channel_cap(&self, channel: ChannelId) -> usize {
        match channel {
            ChannelId::Control => self.config.max_control_frames,
            ChannelId::Input => self.config.max_input_frames,
            ChannelId::Telemetry => self.config.max_telemetry_frames,
            ChannelId::Audio => self.config.max_audio_frames,
            ChannelId::VideoPrimary => self.config.max_video_primary_frames,
            ChannelId::VideoSecondary => self.config.max_video_secondary_frames,
            ChannelId::Logs => self.config.max_log_frames,
        }
    }

    fn video_slot(channel: ChannelId) -> Option<usize> {
        match channel {
            ChannelId::VideoPrimary => Some(0),
            ChannelId::VideoSecondary => Some(1),
            _ => None,
        }
    }

    /// Signals socket write backpressure (`EAGAIN` / `WouldBlock` or congestion):
    /// - Sheds queued P-frames on both video channels and latches `dropping_until_idr = true`
    ///   (preserving `FLAG_KEYFRAME`, `FLAG_PRIVACY_BLANK`, and `FLAG_EOS`).
    /// - Drops oldest non-error (`level < ERROR`) log entries from `CH_LOGS`.
    /// - Never drops `CH_CONTROL` or `CH_INPUT`.
    pub fn on_backpressure(&mut self) {
        self.stats.backpressure_events = self.stats.backpressure_events.saturating_add(1);
        self.shed_video_p_frames(ChannelId::VideoPrimary);
        self.shed_video_p_frames(ChannelId::VideoSecondary);
        self.shed_all_non_error_logs();
    }

    fn shed_video_p_frames(&mut self, channel: ChannelId) {
        if let Some(slot) = Self::video_slot(channel) {
            self.dropping_until_idr[slot] = true;
        }
        let idx = channel_index(channel);
        let q = &mut self.queues[idx];
        let mut kept = VecDeque::with_capacity(q.len());
        while let Some(frame) = q.pop_front() {
            if is_protected_video_frame(&frame) {
                kept.push_back(frame);
            } else {
                self.stats.queued_bytes = self
                    .stats
                    .queued_bytes
                    .saturating_sub(frame_wire_size(&frame));
                self.stats.dropped_p_frames = self.stats.dropped_p_frames.saturating_add(1);
            }
        }
        *q = kept;
    }

    fn shed_oldest_non_error_log(&mut self) -> bool {
        let q = &mut self.queues[channel_index(ChannelId::Logs)];
        if let Some(pos) = q.iter().position(log_frame_is_non_error)
            && let Some(removed) = q.remove(pos)
        {
            self.stats.queued_bytes = self
                .stats
                .queued_bytes
                .saturating_sub(frame_wire_size(&removed));
            self.stats.dropped_non_error_logs = self.stats.dropped_non_error_logs.saturating_add(1);
            return true;
        }
        false
    }

    fn shed_all_non_error_logs(&mut self) {
        let q = &mut self.queues[channel_index(ChannelId::Logs)];
        let mut kept = VecDeque::with_capacity(q.len());
        while let Some(frame) = q.pop_front() {
            if log_frame_is_non_error(&frame) {
                self.stats.queued_bytes = self
                    .stats
                    .queued_bytes
                    .saturating_sub(frame_wire_size(&frame));
                self.stats.dropped_non_error_logs =
                    self.stats.dropped_non_error_logs.saturating_add(1);
            } else {
                kept.push_back(frame);
            }
        }
        *q = kept;
    }

    fn shed_oldest_video_p_frame(&mut self, channel: ChannelId) -> bool {
        let q = &mut self.queues[channel_index(channel)];
        if let Some(pos) = q.iter().position(|f| !is_protected_video_frame(f))
            && let Some(removed) = q.remove(pos)
        {
            self.stats.queued_bytes = self
                .stats
                .queued_bytes
                .saturating_sub(frame_wire_size(&removed));
            self.stats.dropped_p_frames = self.stats.dropped_p_frames.saturating_add(1);
            return true;
        }
        false
    }

    fn free_bytes_for_incoming(&mut self, incoming_channel: ChannelId, needed_bytes: usize) {
        while self.stats.queued_bytes.saturating_add(needed_bytes) > self.config.max_total_bytes {
            // 1. Shed non-error logs first.
            if self.shed_oldest_non_error_log() {
                continue;
            }
            // 2. Shed secondary, then primary P-frames.
            if self.shed_oldest_video_p_frame(ChannelId::VideoSecondary) {
                continue;
            }
            if self.shed_oldest_video_p_frame(ChannelId::VideoPrimary) {
                continue;
            }
            // 3. For high-priority Control/Input/Telemetry frames, also evict oldest lower-priority media/logs.
            if incoming_channel.priority() > ChannelId::Audio.priority() {
                let mut evicted = false;
                for victim in [
                    ChannelId::Logs,
                    ChannelId::VideoSecondary,
                    ChannelId::VideoPrimary,
                    ChannelId::Audio,
                ] {
                    let q = &mut self.queues[channel_index(victim)];
                    if let Some(pos) = q
                        .iter()
                        .position(|f| !f.header.flags.contains(FrameFlags::PRIVACY_BLANK))
                        && let Some(removed) = q.remove(pos)
                    {
                        self.stats.queued_bytes = self
                            .stats
                            .queued_bytes
                            .saturating_sub(frame_wire_size(&removed));
                        match victim {
                            ChannelId::Logs => {
                                self.stats.dropped_error_logs_overflow =
                                    self.stats.dropped_error_logs_overflow.saturating_add(1);
                            }
                            ChannelId::Audio => {
                                self.stats.dropped_audio_frames =
                                    self.stats.dropped_audio_frames.saturating_add(1);
                            }
                            ChannelId::VideoPrimary | ChannelId::VideoSecondary => {
                                self.stats.dropped_p_frames =
                                    self.stats.dropped_p_frames.saturating_add(1);
                            }
                            _ => {}
                        }
                        evicted = true;
                        break;
                    }
                }
                if evicted {
                    continue;
                }
            }
            break;
        }
    }

    /// Enqueues a validated [`MuxFrame`] subject to per-channel caps and backpressure shedding.
    pub fn enqueue(&mut self, frame: MuxFrame) -> Result<EnqueueOutcome, PriorityMuxError> {
        let ch = frame.header.channel;
        let idx = channel_index(ch);
        let wire_len = frame_wire_size(&frame);

        // Video GOP shedding latch: once triggered by backpressure, drop incoming P-frames
        // until the next IDR keyframe (or privacy blank / EOS marker) arrives.
        if let Some(slot) = Self::video_slot(ch)
            && self.dropping_until_idr[slot]
        {
            if is_protected_video_frame(&frame) {
                self.dropping_until_idr[slot] = false;
            } else {
                self.stats.dropped_p_frames = self.stats.dropped_p_frames.saturating_add(1);
                return Ok(EnqueueOutcome::DroppedBackpressure);
            }
        }

        // Enforce global byte budget without starving Control / Input / Telemetry.
        if self.stats.queued_bytes.saturating_add(wire_len) > self.config.max_total_bytes {
            self.free_bytes_for_incoming(ch, wire_len);
            if self.stats.queued_bytes.saturating_add(wire_len) > self.config.max_total_bytes {
                match ch {
                    ChannelId::VideoPrimary | ChannelId::VideoSecondary
                        if !is_protected_video_frame(&frame) =>
                    {
                        if let Some(slot) = Self::video_slot(ch) {
                            self.dropping_until_idr[slot] = true;
                        }
                        self.stats.dropped_p_frames = self.stats.dropped_p_frames.saturating_add(1);
                        return Ok(EnqueueOutcome::DroppedBackpressure);
                    }
                    ChannelId::Logs if log_frame_is_non_error(&frame) => {
                        self.stats.dropped_non_error_logs =
                            self.stats.dropped_non_error_logs.saturating_add(1);
                        return Ok(EnqueueOutcome::DroppedBackpressure);
                    }
                    ChannelId::Control | ChannelId::Input | ChannelId::Telemetry => {
                        // Never refuse Control/Input/Telemetry frames when media queues are drained.
                    }
                    _ => {}
                }
            }
        }

        // Enforce per-channel count cap.
        let cap = self.channel_cap(ch);
        if self.queues[idx].len() >= cap {
            match ch {
                ChannelId::VideoPrimary | ChannelId::VideoSecondary => {
                    if !is_protected_video_frame(&frame) {
                        if !self.shed_oldest_video_p_frame(ch) {
                            if let Some(slot) = Self::video_slot(ch) {
                                self.dropping_until_idr[slot] = true;
                            }
                            self.stats.dropped_p_frames =
                                self.stats.dropped_p_frames.saturating_add(1);
                            return Ok(EnqueueOutcome::DroppedBackpressure);
                        }
                    } else if !self.shed_oldest_video_p_frame(ch)
                        && let Some(old) = self.queues[idx].pop_front()
                    {
                        self.stats.queued_bytes = self
                            .stats
                            .queued_bytes
                            .saturating_sub(frame_wire_size(&old));
                    }
                }
                ChannelId::Logs => {
                    if !self.shed_oldest_non_error_log() {
                        if log_frame_is_non_error(&frame) {
                            self.stats.dropped_non_error_logs =
                                self.stats.dropped_non_error_logs.saturating_add(1);
                            return Ok(EnqueueOutcome::DroppedBackpressure);
                        }
                        if let Some(old) = self.queues[idx].pop_front() {
                            self.stats.queued_bytes = self
                                .stats
                                .queued_bytes
                                .saturating_sub(frame_wire_size(&old));
                            self.stats.dropped_error_logs_overflow =
                                self.stats.dropped_error_logs_overflow.saturating_add(1);
                        }
                    }
                }
                ChannelId::Audio => {
                    if let Some(old) = self.queues[idx].pop_front() {
                        self.stats.queued_bytes = self
                            .stats
                            .queued_bytes
                            .saturating_sub(frame_wire_size(&old));
                        self.stats.dropped_audio_frames =
                            self.stats.dropped_audio_frames.saturating_add(1);
                    }
                }
                ChannelId::Telemetry => {
                    // Keep freshest telemetry snapshot.
                    if let Some(old) = self.queues[idx].pop_front() {
                        self.stats.queued_bytes = self
                            .stats
                            .queued_bytes
                            .saturating_sub(frame_wire_size(&old));
                        self.stats.dropped_telemetry_frames =
                            self.stats.dropped_telemetry_frames.saturating_add(1);
                    }
                }
                ChannelId::Control | ChannelId::Input => {
                    return Err(PriorityMuxError::QueueFull { channel: ch });
                }
            }
        }

        self.queues[idx].push_back(frame);
        self.stats.queued_bytes = self.stats.queued_bytes.saturating_add(wire_len);
        self.stats.enqueued_by_channel[idx] = self.stats.enqueued_by_channel[idx].saturating_add(1);
        Ok(EnqueueOutcome::Queued)
    }

    /// Dequeues the next frame strictly following `ChannelId::PRIORITY_ORDER`:
    /// `Control > Input > Telemetry > Audio > VideoPrimary > VideoSecondary > Logs`.
    #[must_use]
    pub fn dequeue(&mut self) -> Option<MuxFrame> {
        for ch in ChannelId::PRIORITY_ORDER {
            let idx = channel_index(ch);
            if let Some(frame) = self.queues[idx].pop_front() {
                self.stats.queued_bytes = self
                    .stats
                    .queued_bytes
                    .saturating_sub(frame_wire_size(&frame));
                self.stats.dequeued_by_channel[idx] =
                    self.stats.dequeued_by_channel[idx].saturating_add(1);
                return Some(frame);
            }
        }
        None
    }
}

/// Concurrent async wrapper around [`PriorityMuxQueue`] for multi-producer, single-writer pumps.
#[derive(Clone)]
pub struct AsyncPriorityMux {
    inner: Arc<Mutex<PriorityMuxQueue>>,
    notify: Arc<Notify>,
}

impl AsyncPriorityMux {
    #[must_use]
    pub fn new(config: PriorityMuxConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PriorityMuxQueue::new(config))),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Enqueues a frame and wakes the writer task if queued.
    pub fn enqueue(&self, frame: MuxFrame) -> Result<EnqueueOutcome, PriorityMuxError> {
        let outcome = self.inner.lock().enqueue(frame)?;
        if outcome == EnqueueOutcome::Queued {
            self.notify.notify_one();
        }
        Ok(outcome)
    }

    /// Triggers backpressure shedding across video and log queues.
    pub fn on_backpressure(&self) {
        self.inner.lock().on_backpressure();
    }

    /// Returns a snapshot of current queue statistics.
    #[must_use]
    pub fn stats(&self) -> PriorityMuxStats {
        self.inner.lock().stats().clone()
    }

    /// Waits until at least one frame is queued, then pops the highest-priority frame.
    pub async fn next_frame(&self) -> MuxFrame {
        loop {
            let notified = self.notify.notified();
            if let Some(frame) = self.inner.lock().dequeue() {
                return frame;
            }
            notified.await;
        }
    }

    /// Pops and writes the next highest-priority wire frame to `writer`.
    pub async fn write_next_to<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<ChannelId, PriorityMuxError> {
        let frame = self.next_frame().await;
        let channel = frame.header.channel;
        let mut buf = BytesMut::with_capacity(frame_wire_size(&frame));
        frame.encode_into(&mut buf)?;
        if let Err(err) = writer.write_all(&buf).await {
            if err.kind() == io::ErrorKind::WouldBlock {
                self.on_backpressure();
            }
            return Err(PriorityMuxError::Io(err));
        }
        Ok(channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use uniodeck_proto::{
        ControlEnvelope, DisplayId, HeartbeatPing, InputEvent, LogEntry, LogSource,
        TelemetrySnapshot,
    };

    fn make_video_frame(ch: ChannelId, pts: u64, keyframe: bool, size: usize) -> MuxFrame {
        let flags = if keyframe {
            FrameFlags::KEYFRAME
        } else {
            FrameFlags::NONE
        };
        MuxFrame::new(ch, flags, pts, vec![0xAA; size]).unwrap()
    }

    fn make_log_frame(level: LogLevel, pts: u64, line: &str) -> MuxFrame {
        LogEntry::new(LogSource::Hilog, level, pts / 1000, line)
            .to_mux_frame(pts)
            .unwrap()
    }

    #[test]
    fn dequeues_in_strict_spec_priority_order() {
        let mut q = PriorityMuxQueue::new(PriorityMuxConfig::default());

        // Enqueue in reverse priority order.
        q.enqueue(make_log_frame(LogLevel::Info, 1, "log")).unwrap();
        q.enqueue(make_video_frame(ChannelId::VideoSecondary, 2, true, 64))
            .unwrap();
        q.enqueue(make_video_frame(ChannelId::VideoPrimary, 3, true, 64))
            .unwrap();
        q.enqueue(MuxFrame::new(ChannelId::Audio, FrameFlags::NONE, 4, vec![0u8; 32]).unwrap())
            .unwrap();
        q.enqueue(TelemetrySnapshot::default().to_mux_frame(5).unwrap())
            .unwrap();
        q.enqueue(
            InputEvent::touch_down(DisplayId::Primary, 0, 10, 20, 100)
                .to_mux_frame(6)
                .unwrap(),
        )
        .unwrap();
        let ping = ControlEnvelope::ping(
            1,
            HeartbeatPing {
                seq: 1,
                host_ts_us: 7,
            },
        )
        .to_mux_frame(7)
        .unwrap();
        q.enqueue(ping).unwrap();

        let mut order = Vec::new();
        while let Some(frame) = q.dequeue() {
            order.push(frame.header.channel);
        }
        assert_eq!(order, ChannelId::PRIORITY_ORDER);
    }

    #[test]
    fn zero_starvation_for_control_and_heartbeat_under_media_flood() {
        let mut q = PriorityMuxQueue::new(PriorityMuxConfig::default());

        // Flood video primary, video secondary, and logs continuously.
        for i in 0..50u64 {
            let _ = q.enqueue(make_video_frame(
                ChannelId::VideoPrimary,
                i * 16_666,
                i % 30 == 0,
                32 * 1024,
            ));
            let _ = q.enqueue(make_video_frame(
                ChannelId::VideoSecondary,
                i * 16_666,
                i % 30 == 0,
                16 * 1024,
            ));
            let _ = q.enqueue(make_log_frame(LogLevel::Debug, i * 1_000, "noisy debug"));
        }

        // Inject 5 control heartbeat pings and 5 input events amidst the flood.
        for seq in 1..=5u64 {
            let ping = ControlEnvelope::ping(
                seq as u32,
                HeartbeatPing {
                    seq,
                    host_ts_us: seq * 500_000,
                },
            )
            .to_mux_frame(seq * 500_000)
            .unwrap();
            assert_eq!(q.enqueue(ping).unwrap(), EnqueueOutcome::Queued);
            let input = InputEvent::touch_move(DisplayId::Primary, 0, seq as i32, 100, 50)
                .to_mux_frame(seq * 500_000 + 1)
                .unwrap();
            assert_eq!(q.enqueue(input).unwrap(), EnqueueOutcome::Queued);
        }

        // First 5 frames MUST be all 5 Control heartbeats; next 5 MUST be all 5 Input frames.
        for expected_seq in 1..=5u64 {
            let f = q.dequeue().unwrap();
            assert_eq!(f.header.channel, ChannelId::Control);
            let env = ControlEnvelope::from_mux_frame(&f).unwrap();
            assert_eq!(env.request_id, expected_seq as u32);
        }
        for _ in 0..5 {
            let f = q.dequeue().unwrap();
            assert_eq!(f.header.channel, ChannelId::Input);
        }
    }

    #[test]
    fn backpressure_drops_p_frames_and_non_error_logs_while_preserving_idr_privacy_and_errors() {
        let mut q = PriorityMuxQueue::new(PriorityMuxConfig::default());

        q.enqueue(make_video_frame(ChannelId::VideoPrimary, 100, true, 1024))
            .unwrap();
        q.enqueue(make_video_frame(ChannelId::VideoPrimary, 200, false, 1024))
            .unwrap();
        q.enqueue(MuxFrame::privacy_blank(ChannelId::VideoPrimary, 250).unwrap())
            .unwrap();
        q.enqueue(make_video_frame(ChannelId::VideoPrimary, 300, false, 1024))
            .unwrap();
        q.enqueue(make_log_frame(LogLevel::Debug, 10, "drop debug"))
            .unwrap();
        q.enqueue(make_log_frame(LogLevel::Info, 20, "drop info"))
            .unwrap();
        q.enqueue(make_log_frame(LogLevel::Warn, 30, "drop warn"))
            .unwrap();
        q.enqueue(make_log_frame(LogLevel::Error, 40, "keep error"))
            .unwrap();
        q.enqueue(make_log_frame(LogLevel::Fatal, 50, "keep fatal"))
            .unwrap();

        q.on_backpressure();

        assert!(q.is_dropping_until_idr(ChannelId::VideoPrimary));
        assert_eq!(q.stats().dropped_p_frames, 2);
        assert_eq!(q.stats().dropped_non_error_logs, 3);

        // Subsequent P-frame is dropped immediately until an IDR arrives.
        let p_after = make_video_frame(ChannelId::VideoPrimary, 400, false, 1024);
        assert_eq!(
            q.enqueue(p_after).unwrap(),
            EnqueueOutcome::DroppedBackpressure
        );
        assert_eq!(q.stats().dropped_p_frames, 3);

        // Next IDR clears the latch and is queued; P-frame after IDR is accepted again.
        let next_idr = make_video_frame(ChannelId::VideoPrimary, 500, true, 1024);
        assert_eq!(q.enqueue(next_idr).unwrap(), EnqueueOutcome::Queued);
        assert!(!q.is_dropping_until_idr(ChannelId::VideoPrimary));
        let next_p = make_video_frame(ChannelId::VideoPrimary, 600, false, 1024);
        assert_eq!(q.enqueue(next_p).unwrap(), EnqueueOutcome::Queued);

        // Verify surviving frames: VideoPrimary has [IDR@100, PRIVACY@250, IDR@500, P@600], Logs has [ERROR@40, FATAL@50].
        let mut video_pts = Vec::new();
        let mut log_levels = Vec::new();
        while let Some(f) = q.dequeue() {
            match f.header.channel {
                ChannelId::VideoPrimary => video_pts.push((f.header.pts_us, f.header.flags)),
                ChannelId::Logs => {
                    let entry = LogEntry::decode(&f.payload).unwrap();
                    log_levels.push(entry.level);
                }
                _ => {}
            }
        }
        assert_eq!(
            video_pts,
            vec![
                (100, FrameFlags::KEYFRAME),
                (250, FrameFlags::PRIVACY_BLANK),
                (500, FrameFlags::KEYFRAME),
                (600, FrameFlags::NONE),
            ]
        );
        assert_eq!(log_levels, vec![LogLevel::Error, LogLevel::Fatal]);
    }

    #[tokio::test]
    async fn applies_real_tcp_nodelay_and_bounded_sndbuf() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = accept_task.await.unwrap();

        assert!(TcpSocketTuning::new(true, 16 * 1024).is_err());
        assert!(TcpSocketTuning::new(true, 256 * 1024).is_err());

        let tuning = TcpSocketTuning::new(true, 96 * 1024).unwrap();
        let applied = apply_tcp_tuning(&client, &tuning).unwrap();
        assert!(applied.nodelay);
        assert_eq!(applied.requested_sndbuf, 96 * 1024);
        assert!(applied.kernel_sndbuf >= 96 * 1024);
    }
}
