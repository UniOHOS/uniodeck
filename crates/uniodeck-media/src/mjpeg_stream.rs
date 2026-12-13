//! Tier 2A MJPEG passthrough validator and `<= 96 MiB` dynamic-downsampling ring buffer
//! with honest covered-duration reporting.

use std::collections::VecDeque;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{FrameFlags, MuxFrame};

/// Hard memory cap for the 2A MJPEG ring (`96 MiB`).
pub const DEFAULT_MAX_MJPEG_RING_BYTES: usize = 96 * 1024 * 1024;
/// Target rolling duration (`60` seconds in microseconds).
pub const DEFAULT_MJPEG_WINDOW_US: u64 = 60 * 1_000_000;

/// Errors returned while validating or storing MJPEG frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MjpegError {
    #[error("invalid JPEG payload: missing SOI (0xFF 0xD8) or EOI (0xFF 0xD9) markers")]
    InvalidJpegMarkers,

    #[error("single MJPEG frame size {frame_bytes} exceeds ring hard cap {max_bytes}")]
    SingleFrameExceedsCap {
        frame_bytes: usize,
        max_bytes: usize,
    },

    #[error("invalid FLAG_PRIVACY_BLANK MJPEG frame: payload must be 0 bytes, got {actual}")]
    NonEmptyPrivacyBlank { actual: usize },
}

/// Validated MJPEG frame entry for passthrough streaming and ring storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjpegFrame {
    pub seq: u64,
    pub pts_us: u64,
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub privacy_blanked: bool,
    pub hash64: u64,
    pub jpeg_bytes: Bytes,
}

/// Outcome of pushing one frame into [`MjpegRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjpegPushResult {
    /// Passthrough frame to forward directly to live MJPEG clients (`None` if deduplicated).
    pub passthrough: Option<MjpegFrame>,
    pub deduplicated: bool,
    pub downsampled_evictions: usize,
    pub age_evictions: usize,
}

/// Honest coverage and eviction report for `SUMMARY.md` / forensic bundles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MjpegCoverageReport {
    pub target_window_secs: f64,
    pub actual_covered_secs: f64,
    pub frame_count: usize,
    pub effective_fps: f64,
    pub total_bytes: usize,
    pub max_bytes: usize,
    pub downsampled_dropped_frames: u64,
    pub age_evicted_frames: u64,
    pub memory_truncated_frames: u64,
    pub deduplicated_frames: u64,
    pub is_truncated_by_memory_cap: bool,
    pub honest_summary: String,
}

/// Validates JPEG SOI (`0xFF 0xD8`) and EOI (`0xFF 0xD9`) markers and extracts `(width, height)`
/// from SOF0/SOF2 segments if present.
pub fn validate_jpeg(bytes: &[u8]) -> Result<Option<(u16, u16)>, MjpegError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(MjpegError::InvalidJpegMarkers);
    }
    let trimmed_end = bytes
        .iter()
        .rposition(|&b| b != 0x00)
        .map_or(bytes.len(), |idx| idx + 1);
    if trimmed_end < 4 || bytes[trimmed_end - 2] != 0xFF || bytes[trimmed_end - 1] != 0xD9 {
        return Err(MjpegError::InvalidJpegMarkers);
    }

    // Best-effort SOF0 (0xC0) / SOF2 (0xC2) dimension scan.
    let mut i = 2usize;
    while i + 4 < trimmed_end {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < trimmed_end && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= trimmed_end {
            break;
        }
        let marker = bytes[i];
        i += 1;
        // Standalone markers without length field (SOI, EOI, RST0..7, TEM).
        if marker == 0xD9 || marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > trimmed_end {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        if seg_len < 2 || i + seg_len > trimmed_end {
            break;
        }
        if (marker == 0xC0 || marker == 0xC2) && seg_len >= 7 {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]);
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]);
            if w > 0 && h > 0 {
                return Ok(Some((w, h)));
            }
        }
        i += seg_len;
    }
    Ok(None)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Tier 2A MJPEG passthrough + `<= 96 MiB` dynamic-downsampling ring buffer.
#[derive(Debug)]
pub struct MjpegRingBuffer {
    max_bytes: usize,
    window_us: u64,
    dedup_consecutive: bool,
    frames: VecDeque<MjpegFrame>,
    total_bytes: usize,
    next_seq: u64,
    last_hash64: Option<u64>,
    latest_observed_pts_us: Option<u64>,
    downsampled_dropped_frames: u64,
    age_evicted_frames: u64,
    memory_truncated_frames: u64,
    deduplicated_frames: u64,
}

impl Default for MjpegRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MJPEG_RING_BYTES, DEFAULT_MJPEG_WINDOW_US, true)
    }
}

impl MjpegRingBuffer {
    #[must_use]
    pub fn new(max_bytes: usize, window_us: u64, dedup_consecutive: bool) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            window_us,
            dedup_consecutive,
            frames: VecDeque::new(),
            total_bytes: 0,
            next_seq: 1,
            last_hash64: None,
            latest_observed_pts_us: None,
            downsampled_dropped_frames: 0,
            age_evicted_frames: 0,
            memory_truncated_frames: 0,
            deduplicated_frames: 0,
        }
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub fn frames(&self) -> &VecDeque<MjpegFrame> {
        &self.frames
    }

    /// Ingests a video [`MuxFrame`] containing either a 0-byte `FLAG_PRIVACY_BLANK` marker
    /// or a JPEG snapshot payload.
    pub fn push_mux_frame(&mut self, frame: &MuxFrame) -> Result<MjpegPushResult, MjpegError> {
        if frame.header.flags.contains(FrameFlags::PRIVACY_BLANK) {
            if !frame.payload.is_empty() {
                return Err(MjpegError::NonEmptyPrivacyBlank {
                    actual: frame.payload.len(),
                });
            }
            self.last_hash64 = None;
            self.latest_observed_pts_us = Some(
                self.latest_observed_pts_us
                    .map_or(frame.header.pts_us, |p| p.max(frame.header.pts_us)),
            );
            let blank = MjpegFrame {
                seq: self.next_seq,
                pts_us: frame.header.pts_us,
                width: None,
                height: None,
                privacy_blanked: true,
                hash64: 0,
                jpeg_bytes: Bytes::new(),
            };
            self.next_seq = self.next_seq.saturating_add(1);
            return Ok(MjpegPushResult {
                passthrough: Some(blank),
                deduplicated: false,
                downsampled_evictions: 0,
                age_evictions: 0,
            });
        }
        self.push_jpeg(frame.header.pts_us, frame.payload.clone())
    }

    /// Validates, optionally deduplicates, passes through, and stores a JPEG frame under `<= max_bytes`.
    pub fn push_jpeg(
        &mut self,
        pts_us: u64,
        jpeg_bytes: impl Into<Bytes>,
    ) -> Result<MjpegPushResult, MjpegError> {
        let jpeg_bytes = jpeg_bytes.into();
        let dims = validate_jpeg(&jpeg_bytes)?;
        if jpeg_bytes.len() > self.max_bytes {
            return Err(MjpegError::SingleFrameExceedsCap {
                frame_bytes: jpeg_bytes.len(),
                max_bytes: self.max_bytes,
            });
        }

        self.latest_observed_pts_us = Some(
            self.latest_observed_pts_us
                .map_or(pts_us, |prev| prev.max(pts_us)),
        );

        let hash64 = fnv1a_64(&jpeg_bytes);
        if self.dedup_consecutive && self.last_hash64 == Some(hash64) {
            self.deduplicated_frames = self.deduplicated_frames.saturating_add(1);
            return Ok(MjpegPushResult {
                passthrough: None,
                deduplicated: true,
                downsampled_evictions: 0,
                age_evictions: 0,
            });
        }
        self.last_hash64 = Some(hash64);

        let frame = MjpegFrame {
            seq: self.next_seq,
            pts_us,
            width: dims.map(|(w, _)| w),
            height: dims.map(|(_, h)| h),
            privacy_blanked: false,
            hash64,
            jpeg_bytes,
        };
        self.next_seq = self.next_seq.saturating_add(1);

        let frame_len = frame.jpeg_bytes.len();
        self.frames.push_back(frame.clone());
        self.total_bytes = self.total_bytes.saturating_add(frame_len);

        let (age_evictions, downsampled_evictions) = self.enforce_limits(pts_us);

        Ok(MjpegPushResult {
            passthrough: Some(frame),
            deduplicated: false,
            downsampled_evictions,
            age_evictions,
        })
    }

    fn enforce_limits(&mut self, latest_pts_us: u64) -> (usize, usize) {
        let mut age_evictions = 0usize;
        let mut downsampled_evictions = 0usize;

        // 1. Evict frames strictly older than rolling window (`60s`).
        while self.frames.len() > 1 {
            let expired = self
                .frames
                .front()
                .is_some_and(|oldest| latest_pts_us.saturating_sub(oldest.pts_us) > self.window_us);
            if !expired {
                break;
            }
            if let Some(removed) = self.frames.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(removed.jpeg_bytes.len());
                self.age_evicted_frames = self.age_evicted_frames.saturating_add(1);
                age_evictions += 1;
            }
        }

        // 2. Dynamic downsampling: thin densest interior frame first to preserve maximum time span.
        while self.total_bytes > self.max_bytes && self.frames.len() >= 3 {
            let mut best_idx = 1usize;
            let mut smallest_span = u64::MAX;
            for idx in 1..(self.frames.len() - 1) {
                let span = self.frames[idx + 1]
                    .pts_us
                    .saturating_sub(self.frames[idx - 1].pts_us);
                if span < smallest_span {
                    smallest_span = span;
                    best_idx = idx;
                }
            }
            if let Some(removed) = self.frames.remove(best_idx) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.jpeg_bytes.len());
                self.downsampled_dropped_frames = self.downsampled_dropped_frames.saturating_add(1);
                downsampled_evictions += 1;
            }
        }

        // 3. Hard memory floor fallback when even 2 frames exceed `max_bytes`.
        while self.total_bytes > self.max_bytes && self.frames.len() > 1 {
            if let Some(removed) = self.frames.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(removed.jpeg_bytes.len());
                self.memory_truncated_frames = self.memory_truncated_frames.saturating_add(1);
            }
        }

        (age_evictions, downsampled_evictions)
    }

    /// Computes an honest coverage report stating exact retained seconds and any downsampling/truncation.
    #[must_use]
    pub fn coverage_report(&self) -> MjpegCoverageReport {
        let target_window_secs = (self.window_us as f64) / 1_000_000.0;
        let covered_us = match (self.frames.front(), self.frames.back()) {
            (Some(first), Some(last)) => {
                let end_pts = self
                    .latest_observed_pts_us
                    .unwrap_or(last.pts_us)
                    .max(last.pts_us);
                end_pts.saturating_sub(first.pts_us)
            }
            _ => 0,
        };
        let actual_covered_secs = (covered_us as f64) / 1_000_000.0;
        let frame_count = self.frames.len();
        let effective_fps = if actual_covered_secs > 0.0 {
            (frame_count as f64) / actual_covered_secs
        } else {
            0.0
        };
        let is_truncated_by_memory_cap = self.memory_truncated_frames > 0;

        let honest_summary = if is_truncated_by_memory_cap {
            format!(
                "MJPEG ring truncated by {} byte cap: covers {:.2}s of {:.0}s target ({} frames, {} downsampled, {} memory-truncated)",
                self.max_bytes,
                actual_covered_secs,
                target_window_secs,
                frame_count,
                self.downsampled_dropped_frames,
                self.memory_truncated_frames
            )
        } else if self.downsampled_dropped_frames > 0 {
            format!(
                "MJPEG ring dynamically downsampled within {} byte cap: covers {:.2}s ({} frames, {:.2} fps, {} interior frames thinned)",
                self.max_bytes,
                actual_covered_secs,
                frame_count,
                effective_fps,
                self.downsampled_dropped_frames
            )
        } else {
            format!(
                "MJPEG ring intact: covers {:.2}s ({} frames, {} bytes / {} cap)",
                actual_covered_secs, frame_count, self.total_bytes, self.max_bytes
            )
        };

        MjpegCoverageReport {
            target_window_secs,
            actual_covered_secs,
            frame_count,
            effective_fps,
            total_bytes: self.total_bytes,
            max_bytes: self.max_bytes,
            downsampled_dropped_frames: self.downsampled_dropped_frames,
            age_evicted_frames: self.age_evicted_frames,
            memory_truncated_frames: self.memory_truncated_frames,
            deduplicated_frames: self.deduplicated_frames,
            is_truncated_by_memory_cap,
            honest_summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_jpeg(width: u16, height: u16, payload_bytes: usize, seed: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload_bytes + 32);
        out.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // Minimal SOF0 header: marker FF C0, len 11, precision 8, height, width, 1 component
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        // Comment segment carrying deterministic unique payload
        let body_len = payload_bytes.max(4);
        out.extend_from_slice(&[0xFF, 0xFE]);
        let seg_len = u16::try_from(body_len + 2).unwrap();
        out.extend_from_slice(&seg_len.to_be_bytes());
        for i in 0..body_len {
            out.push(seed.wrapping_add((i & 0xFF) as u8));
        }
        out.extend_from_slice(&[0xFF, 0xD9]); // EOI
        out
    }

    #[test]
    fn validates_jpeg_markers_extracts_dimensions_and_deduplicates() {
        assert_eq!(
            validate_jpeg(&[0x00, 0x01, 0x02, 0x03]),
            Err(MjpegError::InvalidJpegMarkers)
        );
        let jpg = make_fake_jpeg(720, 1600, 512, 1);
        assert_eq!(validate_jpeg(&jpg).unwrap(), Some((720, 1600)));

        let mut ring = MjpegRingBuffer::new(1024 * 1024, 60_000_000, true);
        let r1 = ring.push_jpeg(1_000_000, jpg.clone()).unwrap();
        assert!(!r1.deduplicated);
        assert_eq!(r1.passthrough.unwrap().width, Some(720));

        let r2 = ring.push_jpeg(2_000_000, jpg).unwrap();
        assert!(r2.deduplicated);
        assert!(r2.passthrough.is_none());
        assert_eq!(ring.coverage_report().deduplicated_frames, 1);
    }

    #[test]
    fn dynamic_downsampling_enforces_memory_cap_while_preserving_time_coverage() {
        // 10 KiB cap, 60s window, 20 distinct 1 KiB frames across 0..57s -> must thin interior frames
        // while keeping ~57s covered and total_bytes <= 10 KiB!
        let cap = 10 * 1024;
        let mut ring = MjpegRingBuffer::new(cap, 60_000_000, true);

        for i in 0..20u64 {
            let jpg = make_fake_jpeg(320, 240, 1000, (i + 1) as u8);
            ring.push_jpeg(i * 3_000_000, jpg).unwrap();
            assert!(ring.total_bytes() <= cap);
        }

        let report = ring.coverage_report();
        assert!(report.total_bytes <= cap);
        assert!(report.downsampled_dropped_frames >= 10);
        assert!(!report.is_truncated_by_memory_cap);
        // Preserves first (t=0s) and last (t=57s) frames -> ~57s actual coverage!
        assert!(
            report.actual_covered_secs >= 56.5,
            "expected preserved span >= 56.5s, got {:.2}s",
            report.actual_covered_secs
        );
        assert!(report.honest_summary.contains("downsampled"));
    }

    #[test]
    fn honestly_reports_memory_truncation_when_single_frames_are_huge() {
        let cap = 2_048;
        let mut ring = MjpegRingBuffer::new(cap, 60_000_000, false);
        // Each frame is ~1500 bytes, so at most 1 frame fits under 2048 bytes.
        for i in 0..5u64 {
            let jpg = make_fake_jpeg(640, 480, 1500, i as u8);
            ring.push_jpeg(i * 5_000_000, jpg).unwrap();
            assert!(ring.total_bytes() <= cap);
        }
        let report = ring.coverage_report();
        assert!(report.is_truncated_by_memory_cap);
        assert!(report.actual_covered_secs < 1.0);
        assert!(report.honest_summary.contains("truncated"));
    }
}
