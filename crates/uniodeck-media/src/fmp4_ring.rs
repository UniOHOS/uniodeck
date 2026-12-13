//! Unified ISO BMFF (`ftyp + moov + [moof + mdat]*`) 60-second `<= 96 MiB` compressed GOP ring.
//!
//! Serves both:
//! 1. Low-latency fragmented MP4 (`moof + mdat`) live streaming chunks for browser MSE (`SourceBuffer`).
//! 2. Zero-transcode `< 500 ms` standards-compliant MP4 export strictly bounded by GOP boundaries
//!    and the `<= 96 MiB` hard memory ceiling.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::VideoCodec;

use crate::annexb::{AnnexBError, parse_access_unit};

/// Hard per-device ring memory ceiling (`96 MiB`).
pub const DEFAULT_MAX_RING_BYTES: usize = 96 * 1024 * 1024;
/// Default rolling forensic window duration (`60` seconds in microseconds).
pub const DEFAULT_RING_WINDOW_US: u64 = 60 * 1_000_000;
/// Standard MPEG/ISO BMFF video media timescale (`90 kHz`).
pub const VIDEO_TIMESCALE: u32 = 90_000;
/// Default frame duration when only a single frame exists in a fragment (`3000` ticks = 30 fps @ 90 kHz).
pub const DEFAULT_FRAME_DURATION_TICKS: u32 = 3_000;
/// Default frame duration for gap-free live MSE fragments (`1500` ticks = 16.67 ms @ 60 fps / 90 kHz).
pub const LIVE_MSE_DEFAULT_FRAME_DURATION_TICKS: u32 = 1_500;
/// Minimum clamped frame duration for gap-free live MSE fragments (`1000` ticks ~= 11.1 ms @ 90 kHz).
pub const LIVE_MSE_MIN_FRAME_DURATION_TICKS: u32 = 1_000;
/// Maximum clamped frame duration for gap-free live MSE fragments (`6000` ticks ~= 66.7 ms @ 90 kHz).
pub const LIVE_MSE_MAX_FRAME_DURATION_TICKS: u32 = 6_000;

const SAMPLE_FLAG_KEYFRAME: u32 = 0x0200_0000;
const SAMPLE_FLAG_NON_KEYFRAME: u32 = 0x0101_0000;

/// Errors returned by [`Fmp4RingBuffer`] and ISO BMFF muxing/export routines.
#[derive(Debug, Error)]
pub enum Fmp4Error {
    #[error("Annex-B parse error: {0}")]
    AnnexB(#[from] AnnexBError),

    #[error("codec configuration incomplete (missing SPS/PPS) before frame ingest")]
    MissingCodecConfig,

    #[error("ring contains no complete GOPs in the requested window")]
    NoExportableGops,

    #[error("single keyframe size {frame_bytes} exceeds ring hard cap {max_bytes}")]
    SingleFrameExceedsCap {
        frame_bytes: usize,
        max_bytes: usize,
    },

    #[error("unsupported codec for ISO BMFF muxing: {0:?}")]
    UnsupportedCodec(VideoCodec),

    #[error("I/O error writing exported MP4: {0}")]
    Io(#[from] std::io::Error),
}

/// Immutable codec parameter set identifying one ISO BMFF initialization segment (`ftyp + moov`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecConfig {
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub vps: Option<Vec<u8>>,
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

/// Single compressed video sample stored in AVCC/HVCC 4-byte length-prefixed format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSample {
    pub pts_us: u64,
    pub is_keyframe: bool,
    pub avcc_data: Bytes,
}

/// Single closed or active GOP starting with an IDR keyframe and sharing one [`CodecConfig`].
#[derive(Debug, Clone)]
pub struct GopEntry {
    pub gop_id: u64,
    pub config: CodecConfig,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub samples: Vec<StoredSample>,
    pub total_bytes: usize,
}

/// Output produced on each video frame ingested into [`Fmp4RingBuffer`].
#[derive(Debug, Clone)]
pub struct RingPushOutput {
    /// Emitted when the stream initializes or when SPS/PPS/resolution changes (feed to MSE first).
    pub init_segment: Option<Bytes>,
    /// Low-latency single-frame `moof + mdat` fragment ready for MSE `SourceBuffer.appendBuffer()`.
    pub mse_fragment: Option<Bytes>,
    /// True if the incoming non-keyframe was skipped while awaiting an initial IDR or due to cap.
    pub skipped_awaiting_idr: bool,
    /// Number of complete GOPs evicted by the 60s window or 96 MiB memory ceiling on this push.
    pub evicted_gops: usize,
}

/// Metadata & serialized bytes of an exported standalone fragmented MP4 clip.
#[derive(Debug, Clone)]
pub struct ExportedMp4 {
    pub bytes: Vec<u8>,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub duration_us: u64,
    pub frame_count: usize,
    pub gop_count: usize,
}

/// Runtime accounting snapshot of [`Fmp4RingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fmp4RingStats {
    pub gop_count: usize,
    pub frame_count: usize,
    pub total_bytes: usize,
    pub max_bytes: usize,
    pub window_us: u64,
    pub covered_duration_us: u64,
    pub evicted_gops_by_age: u64,
    pub evicted_gops_by_memory: u64,
    pub dropped_frames_pre_idr: u64,
}

/// Unified ISO BMFF 60-second `<= 96 MiB` compressed GOP ring buffer.
#[derive(Debug)]
pub struct Fmp4RingBuffer {
    max_bytes: usize,
    window_us: u64,
    current_config: Option<CodecConfig>,
    cached_init_segment: Option<Bytes>,
    gops: VecDeque<GopEntry>,
    total_bytes: usize,
    next_gop_id: u64,
    live_mse_seq: u32,
    live_base_pts_us: Option<u64>,
    last_live_pts_us: Option<u64>,
    evicted_gops_by_age: u64,
    evicted_gops_by_memory: u64,
    dropped_frames_pre_idr: u64,
    /// Set to true when a privacy barrier closes the current GOP so following P-frames wait for IDR.
    awaiting_idr: bool,
}

impl Default for Fmp4RingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RING_BYTES, DEFAULT_RING_WINDOW_US)
    }
}

impl Fmp4RingBuffer {
    #[must_use]
    pub fn new(max_bytes: usize, window_us: u64) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            window_us,
            current_config: None,
            cached_init_segment: None,
            gops: VecDeque::new(),
            total_bytes: 0,
            next_gop_id: 1,
            live_mse_seq: 1,
            live_base_pts_us: None,
            last_live_pts_us: None,
            evicted_gops_by_age: 0,
            evicted_gops_by_memory: 0,
            dropped_frames_pre_idr: 0,
            awaiting_idr: true,
        }
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub fn init_segment(&self) -> Option<Bytes> {
        self.cached_init_segment.clone()
    }

    #[must_use]
    pub fn gops(&self) -> &VecDeque<GopEntry> {
        &self.gops
    }

    /// Forces the ring to close the active GOP and require a fresh IDR keyframe before recording
    /// further frames (used on privacy blank transitions and stream resets).
    pub fn seal_current_gop_and_await_idr(&mut self) {
        self.awaiting_idr = true;
    }

    #[must_use]
    pub fn stats(&self) -> Fmp4RingStats {
        let frame_count = self.gops.iter().map(|g| g.samples.len()).sum();
        let covered_duration_us = match (self.gops.front(), self.gops.back()) {
            (Some(first), Some(last)) => last.end_pts_us.saturating_sub(first.start_pts_us),
            _ => 0,
        };
        Fmp4RingStats {
            gop_count: self.gops.len(),
            frame_count,
            total_bytes: self.total_bytes,
            max_bytes: self.max_bytes,
            window_us: self.window_us,
            covered_duration_us,
            evicted_gops_by_age: self.evicted_gops_by_age,
            evicted_gops_by_memory: self.evicted_gops_by_memory,
            dropped_frames_pre_idr: self.dropped_frames_pre_idr,
        }
    }

    /// Ingests one compressed Annex-B video access unit into the ring, returning an optional
    /// updated ISO BMFF init segment (`ftyp + moov`) and low-latency MSE `moof + mdat` fragment.
    pub fn push_annexb_frame(
        &mut self,
        codec: VideoCodec,
        pts_us: u64,
        annexb: &[u8],
    ) -> Result<RingPushOutput, Fmp4Error> {
        if !matches!(codec, VideoCodec::H264Annexb | VideoCodec::H265Annexb) {
            return Err(Fmp4Error::UnsupportedCodec(codec));
        }
        let parsed = parse_access_unit(codec, annexb)?;

        // Update codec configuration if SPS/PPS arrived.
        let mut emitted_init: Option<Bytes> = None;
        if let (Some(sps), Some(pps)) = (parsed.sps, parsed.pps) {
            let (width, height) = parsed
                .sps_info
                .map_or((1280, 720), |info| (info.width, info.height));
            let new_cfg = CodecConfig {
                codec,
                width,
                height,
                vps: parsed.vps,
                sps,
                pps,
            };
            if self.current_config.as_ref() != Some(&new_cfg) {
                let init_bytes = Bytes::from(build_init_segment(&new_cfg)?);
                self.current_config = Some(new_cfg);
                self.cached_init_segment = Some(init_bytes.clone());
                emitted_init = Some(init_bytes);
                self.awaiting_idr = true;
            }
        }

        if parsed.avcc_sample.is_empty() {
            return Ok(RingPushOutput {
                init_segment: emitted_init,
                mse_fragment: None,
                skipped_awaiting_idr: false,
                evicted_gops: 0,
            });
        }

        let Some(cfg) = self.current_config.clone() else {
            self.dropped_frames_pre_idr = self.dropped_frames_pre_idr.saturating_add(1);
            return Ok(RingPushOutput {
                init_segment: emitted_init,
                mse_fragment: None,
                skipped_awaiting_idr: true,
                evicted_gops: 0,
            });
        };

        if self.awaiting_idr && !parsed.is_keyframe {
            self.dropped_frames_pre_idr = self.dropped_frames_pre_idr.saturating_add(1);
            return Ok(RingPushOutput {
                init_segment: emitted_init,
                mse_fragment: None,
                skipped_awaiting_idr: true,
                evicted_gops: 0,
            });
        }

        let sample_len = parsed.avcc_sample.len();
        if sample_len > self.max_bytes {
            return Err(Fmp4Error::SingleFrameExceedsCap {
                frame_bytes: sample_len,
                max_bytes: self.max_bytes,
            });
        }

        let sample = StoredSample {
            pts_us,
            is_keyframe: parsed.is_keyframe,
            avcc_data: Bytes::from(parsed.avcc_sample),
        };

        // Emit low-latency single-frame MSE fragment (`moof + mdat`).
        let base_pts = *self.live_base_pts_us.get_or_insert(pts_us);
        let decode_ticks = pts_us_to_ticks(pts_us.saturating_sub(base_pts));
        let duration_ticks = self
            .last_live_pts_us
            .and_then(|prev| pts_us.checked_sub(prev))
            .filter(|&delta| delta > 0 && delta <= 1_000_000)
            .map_or(DEFAULT_FRAME_DURATION_TICKS, |delta| {
                u32::try_from(pts_us_to_ticks(delta))
                    .unwrap_or(DEFAULT_FRAME_DURATION_TICKS)
                    .max(1)
            });
        self.last_live_pts_us = Some(pts_us);

        let mse_frag = Bytes::from(build_media_fragment(
            self.live_mse_seq,
            decode_ticks,
            &[(
                sample.avcc_data.as_ref(),
                duration_ticks,
                sample.is_keyframe,
            )],
        ));
        self.live_mse_seq = self.live_mse_seq.wrapping_add(1).max(1);

        // Append to GOP ring.
        if sample.is_keyframe || self.gops.is_empty() {
            self.awaiting_idr = false;
            let gop_id = self.next_gop_id;
            self.next_gop_id = self.next_gop_id.saturating_add(1);
            self.gops.push_back(GopEntry {
                gop_id,
                config: cfg,
                start_pts_us: pts_us,
                end_pts_us: pts_us,
                samples: vec![sample],
                total_bytes: sample_len,
            });
            self.total_bytes = self.total_bytes.saturating_add(sample_len);
        } else {
            let is_sole_gop = self.gops.len() == 1;
            if is_sole_gop && self.total_bytes.saturating_add(sample_len) > self.max_bytes {
                self.awaiting_idr = true;
                return Ok(RingPushOutput {
                    init_segment: emitted_init,
                    mse_fragment: Some(mse_frag),
                    skipped_awaiting_idr: true,
                    evicted_gops: 0,
                });
            }
            if let Some(active_gop) = self.gops.back_mut() {
                active_gop.end_pts_us = active_gop.end_pts_us.max(pts_us);
                active_gop.total_bytes = active_gop.total_bytes.saturating_add(sample_len);
                active_gop.samples.push(sample);
                self.total_bytes = self.total_bytes.saturating_add(sample_len);
            }
        }

        let evicted_gops = self.enforce_eviction_limits(pts_us);

        Ok(RingPushOutput {
            init_segment: emitted_init,
            mse_fragment: Some(mse_frag),
            skipped_awaiting_idr: false,
            evicted_gops,
        })
    }

    fn enforce_eviction_limits(&mut self, latest_pts_us: u64) -> usize {
        let mut evicted = 0usize;

        // 1. Evict complete GOPs strictly outside the rolling window (keeping at least 1 GOP).
        while self.gops.len() > 1 {
            let should_evict_age = self.gops.front().is_some_and(|oldest| {
                latest_pts_us.saturating_sub(oldest.end_pts_us) > self.window_us
            });
            if !should_evict_age {
                break;
            }
            if let Some(popped) = self.gops.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(popped.total_bytes);
                self.evicted_gops_by_age = self.evicted_gops_by_age.saturating_add(1);
                evicted += 1;
            }
        }

        // 2. Enforce hard memory cap (`<= 96 MiB`) strictly at GOP boundaries.
        while self.total_bytes > self.max_bytes && self.gops.len() > 1 {
            if let Some(popped) = self.gops.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(popped.total_bytes);
                self.evicted_gops_by_memory = self.evicted_gops_by_memory.saturating_add(1);
                evicted += 1;
            }
        }

        evicted
    }

    /// Exports all GOPs (or those overlapping `[start_pts_us, end_pts_us]`) into a standalone
    /// standards-compliant fragmented MP4 (`ftyp + moov + [moof + mdat]*`) with zero transcoding.
    ///
    /// Note: if the selected range spans a codec/resolution switch, exports the longest trailing
    /// contiguous config group (use [`crate::privacy_splitter`] to emit separate clips per switch).
    pub fn export_mp4(
        &self,
        start_pts_us: Option<u64>,
        end_pts_us: Option<u64>,
    ) -> Result<ExportedMp4, Fmp4Error> {
        let selected: Vec<&GopEntry> = self
            .gops
            .iter()
            .filter(|gop| {
                let after_start = start_pts_us.is_none_or(|s| gop.end_pts_us >= s);
                let before_end = end_pts_us.is_none_or(|e| gop.start_pts_us <= e);
                after_start && before_end
            })
            .collect();
        if selected.is_empty() {
            return Err(Fmp4Error::NoExportableGops);
        }
        // Keep a single consistent CodecConfig (matching the newest GOP if resolution rotated).
        let Some(target_cfg) = selected.last().map(|g| &g.config) else {
            return Err(Fmp4Error::NoExportableGops);
        };
        let matching: Vec<&GopEntry> = selected
            .into_iter()
            .filter(|g| &g.config == target_cfg)
            .collect();
        export_gops_to_mp4(&matching)
    }

    /// Exports directly to disk at `path`.
    pub fn export_mp4_to_file(
        &self,
        path: &Path,
        start_pts_us: Option<u64>,
        end_pts_us: Option<u64>,
    ) -> Result<ExportedMp4, Fmp4Error> {
        let exported = self.export_mp4(start_pts_us, end_pts_us)?;
        let mut file = File::create(path)?;
        file.write_all(&exported.bytes)?;
        file.flush()?;
        Ok(exported)
    }
}

/// Output produced by [`LiveMseMuxer::push_annexb`] for low-latency MSE live playback.
#[derive(Debug, Clone)]
pub struct LiveMseOutput {
    /// Fresh ISO BMFF initialization segment (`ftyp + moov`) emitted on first SPS/PPS or codec/resolution change.
    pub init_segment: Option<Bytes>,
    /// RFC 6381 codec MIME string derived from SPS bytes (e.g. `video/mp4; codecs="avc1.640028"`).
    pub codec_mime: Option<String>,
    /// Gap-free single-frame ISO BMFF media fragment (`moof + mdat`) ready for MSE `SourceBuffer.appendBuffer()`.
    pub fragment: Option<Bytes>,
    /// Active video width decoded from SPS (`0` before SPS/PPS arrives).
    pub width: u32,
    /// Active video height decoded from SPS (`0` before SPS/PPS arrives).
    pub height: u32,
}

/// Computes the exact RFC 6381 `video/mp4; codecs="avc1.PPCCLL"` MIME string from an H.264 SPS NAL
/// unit (falling back to Constrained Baseline Level 3.1 when `sps.len() < 4`).
#[must_use]
pub fn format_avc1_codec_mime(sps: &[u8]) -> String {
    if sps.len() >= 4 {
        format!(
            "video/mp4; codecs=\"avc1.{:02X}{:02X}{:02X}\"",
            sps[1], sps[2], sps[3]
        )
    } else {
        "video/mp4; codecs=\"avc1.42E01F\"".to_owned()
    }
}

/// Dedicated zero-transcode live MSE fMP4 muxer that guarantees strictly continuous, gap-free
/// monotonic `tfdt` timelines even across arbitrarily long dirty-region static screen pauses.
///
/// Kept separate from forensic [`Fmp4RingBuffer`] (which preserves wall-clock PTS spacing for MP4 export)
/// so browser/WebKitGTK GStreamer MSE `<video>` playback NEVER stalls on unbuffered timeline holes.
#[derive(Debug)]
pub struct LiveMseMuxer {
    current_config: Option<CodecConfig>,
    cached_init_segment: Option<Bytes>,
    cached_codec_mime: Option<String>,
    pending_sps: Option<Vec<u8>>,
    pending_pps: Option<Vec<u8>>,
    pending_dimensions: Option<(u32, u32)>,
    next_decode_ticks: u64,
    seq: u32,
    last_pts_us: Option<u64>,
    awaiting_idr: bool,
}

impl Default for LiveMseMuxer {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveMseMuxer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_config: None,
            cached_init_segment: None,
            cached_codec_mime: None,
            pending_sps: None,
            pending_pps: None,
            pending_dimensions: None,
            next_decode_ticks: 0,
            seq: 1,
            last_pts_us: None,
            awaiting_idr: true,
        }
    }

    /// Returns the most recently built `ftyp + moov` initialization segment, if available.
    #[must_use]
    pub fn init_segment(&self) -> Option<Bytes> {
        self.cached_init_segment.clone()
    }

    /// Returns the cached RFC 6381 `video/mp4; codecs="avc1...."` MIME string, if available.
    #[must_use]
    pub fn codec_mime(&self) -> Option<&str> {
        self.cached_codec_mime.as_deref()
    }

    /// Returns `true` if this muxer holds any cached codec/init or timeline state.
    #[must_use]
    pub fn has_state(&self) -> bool {
        self.current_config.is_some()
            || self.cached_init_segment.is_some()
            || self.pending_sps.is_some()
            || self.pending_pps.is_some()
    }

    /// Clears all cached codec parameters, init segment, and monotonic timeline counters
    /// (used on privacy blank transitions and stream stops).
    pub fn reset(&mut self) {
        self.current_config = None;
        self.cached_init_segment = None;
        self.cached_codec_mime = None;
        self.pending_sps = None;
        self.pending_pps = None;
        self.pending_dimensions = None;
        self.next_decode_ticks = 0;
        self.seq = 1;
        self.last_pts_us = None;
        self.awaiting_idr = true;
    }

    /// Ingests one H.264 Annex-B access unit and returns an optional fresh `ftyp + moov` init
    /// segment plus a gap-free single-frame `moof + mdat` fragment.
    pub fn push_annexb(&mut self, pts_us: u64, annexb: &[u8]) -> Result<LiveMseOutput, Fmp4Error> {
        let parsed = parse_access_unit(VideoCodec::H264Annexb, annexb)?;

        let mut saw_param_set = false;
        if let Some(sps) = parsed.sps {
            self.pending_sps = Some(sps);
            self.pending_dimensions = parsed.sps_info.map(|info| (info.width, info.height));
            saw_param_set = true;
        }
        if let Some(pps) = parsed.pps {
            self.pending_pps = Some(pps);
            saw_param_set = true;
        }

        let mut emitted_init: Option<Bytes> = None;
        if saw_param_set
            && let (Some(sps), Some(pps)) = (self.pending_sps.clone(), self.pending_pps.clone())
        {
            let (width, height) = self.pending_dimensions.unwrap_or((1280, 720));
            let new_cfg = CodecConfig {
                codec: VideoCodec::H264Annexb,
                width,
                height,
                vps: None,
                sps,
                pps,
            };
            if self.current_config.as_ref() != Some(&new_cfg) {
                let codec_mime = format_avc1_codec_mime(&new_cfg.sps);
                let init_bytes = Bytes::from(build_init_segment(&new_cfg)?);
                self.current_config = Some(new_cfg);
                self.cached_init_segment = Some(init_bytes.clone());
                self.cached_codec_mime = Some(codec_mime);
                self.next_decode_ticks = 0;
                self.seq = 1;
                self.last_pts_us = None;
                self.awaiting_idr = true;
                emitted_init = Some(init_bytes);
            }
        }

        let (width, height) = self
            .current_config
            .as_ref()
            .map_or((0, 0), |cfg| (cfg.width, cfg.height));

        if parsed.avcc_sample.is_empty() || self.current_config.is_none() {
            return Ok(LiveMseOutput {
                init_segment: emitted_init,
                codec_mime: self.cached_codec_mime.clone(),
                fragment: None,
                width,
                height,
            });
        }

        if self.awaiting_idr && !parsed.is_keyframe {
            return Ok(LiveMseOutput {
                init_segment: emitted_init,
                codec_mime: self.cached_codec_mime.clone(),
                fragment: None,
                width,
                height,
            });
        }

        self.awaiting_idr = false;
        let dur_ticks = self
            .last_pts_us
            .and_then(|prev| pts_us.checked_sub(prev))
            .filter(|&delta| delta > 0)
            .map_or(LIVE_MSE_DEFAULT_FRAME_DURATION_TICKS, |delta| {
                let raw = pts_us_to_ticks(delta);
                u32::try_from(raw)
                    .unwrap_or(LIVE_MSE_MAX_FRAME_DURATION_TICKS)
                    .clamp(
                        LIVE_MSE_MIN_FRAME_DURATION_TICKS,
                        LIVE_MSE_MAX_FRAME_DURATION_TICKS,
                    )
            });
        self.last_pts_us = Some(pts_us);

        let decode_ticks = self.next_decode_ticks;
        let frag_bytes = Bytes::from(build_media_fragment(
            self.seq,
            decode_ticks,
            &[(parsed.avcc_sample.as_slice(), dur_ticks, parsed.is_keyframe)],
        ));
        self.next_decode_ticks = self.next_decode_ticks.saturating_add(u64::from(dur_ticks));
        self.seq = self.seq.wrapping_add(1).max(1);

        Ok(LiveMseOutput {
            init_segment: emitted_init,
            codec_mime: self.cached_codec_mime.clone(),
            fragment: Some(frag_bytes),
            width,
            height,
        })
    }
}

/// Zero-transcode concatenation of one or more homogeneous-config [`GopEntry`] records into a
/// standalone fragmented MP4 (`ftyp + moov + [moof + mdat]*`).
pub fn export_gops_to_mp4(gops: &[&GopEntry]) -> Result<ExportedMp4, Fmp4Error> {
    let Some(first_gop) = gops.first() else {
        return Err(Fmp4Error::NoExportableGops);
    };
    let config = &first_gop.config;
    let init_seg = build_init_segment(config)?;

    // Flatten samples while preserving GOP grouping for `moof + mdat` fragments.
    let total_payload: usize = gops.iter().map(|g| g.total_bytes).sum();
    let mut out = Vec::with_capacity(init_seg.len() + total_payload + gops.len() * 1024);
    out.extend_from_slice(&init_seg);

    // Estimate nominal frame duration across adjacent samples.
    let all_pts: Vec<u64> = gops
        .iter()
        .flat_map(|g| g.samples.iter().map(|s| s.pts_us))
        .collect();
    let Some(&origin_pts_us) = all_pts.first() else {
        return Err(Fmp4Error::NoExportableGops);
    };
    let last_pts_us = *all_pts.last().unwrap_or(&origin_pts_us);

    let default_delta_ticks = all_pts
        .windows(2)
        .filter_map(|w| w[1].checked_sub(w[0]).filter(|&d| d > 0 && d <= 1_000_000))
        .next()
        .map_or(DEFAULT_FRAME_DURATION_TICKS, |d| {
            u32::try_from(pts_us_to_ticks(d))
                .unwrap_or(DEFAULT_FRAME_DURATION_TICKS)
                .max(1)
        });

    let mut global_sample_idx = 0usize;
    let mut seq_num = 1u32;
    let mut running_decode_ticks = 0u64;

    for gop in gops {
        if gop.samples.is_empty() {
            continue;
        }
        let mut frag_samples: Vec<(&[u8], u32, bool)> = Vec::with_capacity(gop.samples.len());
        let frag_base_ticks = running_decode_ticks;

        for sample in &gop.samples {
            let next_pts = all_pts.get(global_sample_idx + 1).copied();
            let dur_ticks = next_pts
                .and_then(|n| n.checked_sub(sample.pts_us))
                .filter(|&d| d > 0 && d <= 2_000_000)
                .map_or(default_delta_ticks, |d| {
                    u32::try_from(pts_us_to_ticks(d))
                        .unwrap_or(default_delta_ticks)
                        .max(1)
                });
            frag_samples.push((sample.avcc_data.as_ref(), dur_ticks, sample.is_keyframe));
            running_decode_ticks = running_decode_ticks.saturating_add(u64::from(dur_ticks));
            global_sample_idx += 1;
        }

        let frag = build_media_fragment(seq_num, frag_base_ticks, &frag_samples);
        out.extend_from_slice(&frag);
        seq_num = seq_num.saturating_add(1);
    }

    let extra_last_frame_us = ticks_to_pts_us(u64::from(default_delta_ticks));
    let duration_us = last_pts_us
        .saturating_sub(origin_pts_us)
        .saturating_add(extra_last_frame_us);

    Ok(ExportedMp4 {
        bytes: out,
        codec: config.codec,
        width: config.width,
        height: config.height,
        start_pts_us: origin_pts_us,
        end_pts_us: last_pts_us,
        duration_us,
        frame_count: global_sample_idx,
        gop_count: gops.len(),
    })
}

fn pts_us_to_ticks(pts_us: u64) -> u64 {
    let scaled = u128::from(pts_us) * u128::from(VIDEO_TIMESCALE);
    u64::try_from((scaled + 500_000) / 1_000_000).unwrap_or(u64::MAX)
}

fn ticks_to_pts_us(ticks: u64) -> u64 {
    let scaled = u128::from(ticks) * 1_000_000u128;
    u64::try_from(scaled / u128::from(VIDEO_TIMESCALE)).unwrap_or(u64::MAX)
}

fn write_box(dst: &mut BytesMut, fourcc: &[u8; 4], payload: &[u8]) {
    let size = u32::try_from(8usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
    dst.put_u32(size);
    dst.put_slice(fourcc);
    dst.put_slice(payload);
}

fn write_full_box(dst: &mut BytesMut, fourcc: &[u8; 4], version: u8, flags: u32, payload: &[u8]) {
    let size = u32::try_from(12usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
    dst.put_u32(size);
    dst.put_slice(fourcc);
    let vf = (u32::from(version) << 24) | (flags & 0x00FF_FFFF);
    dst.put_u32(vf);
    dst.put_slice(payload);
}

/// Builds a standards-compliant ISO BMFF initialization segment (`ftyp + moov`) for `config`.
pub fn build_init_segment(config: &CodecConfig) -> Result<Vec<u8>, Fmp4Error> {
    if !matches!(
        config.codec,
        VideoCodec::H264Annexb | VideoCodec::H265Annexb
    ) {
        return Err(Fmp4Error::UnsupportedCodec(config.codec));
    }
    let mut out = BytesMut::with_capacity(1024);

    // 1. `ftyp`
    let mut ftyp = BytesMut::with_capacity(32);
    ftyp.put_slice(b"isom");
    ftyp.put_u32(0x0000_0200);
    ftyp.put_slice(b"isom");
    ftyp.put_slice(b"iso6");
    ftyp.put_slice(b"iso2");
    if config.codec == VideoCodec::H264Annexb {
        ftyp.put_slice(b"avc1");
    } else {
        ftyp.put_slice(b"hvc1");
    }
    ftyp.put_slice(b"mp41");
    write_box(&mut out, b"ftyp", &ftyp);

    // 2. `moov`
    let mut moov = BytesMut::with_capacity(1024);

    // 2a. `mvhd` v0
    let mut mvhd = BytesMut::with_capacity(96);
    mvhd.put_u32(0); // creation_time
    mvhd.put_u32(0); // modification_time
    mvhd.put_u32(VIDEO_TIMESCALE);
    mvhd.put_u32(0); // duration = 0 for fragmented mp4
    mvhd.put_u32(0x0001_0000); // rate = 1.0
    mvhd.put_u16(0x0100); // volume = 1.0
    mvhd.put_bytes(0, 10); // reserved
    put_unity_matrix(&mut mvhd);
    mvhd.put_bytes(0, 24); // pre_defined
    mvhd.put_u32(2); // next_track_ID
    write_full_box(&mut moov, b"mvhd", 0, 0, &mvhd);

    // 2b. `trak`
    let mut trak = BytesMut::with_capacity(768);
    // `tkhd` v0 (flags = 3: enabled + in_movie)
    let mut tkhd = BytesMut::with_capacity(80);
    tkhd.put_u32(0); // creation_time
    tkhd.put_u32(0); // modification_time
    tkhd.put_u32(1); // track_ID = 1
    tkhd.put_u32(0); // reserved
    tkhd.put_u32(0); // duration = 0
    tkhd.put_bytes(0, 8); // reserved
    tkhd.put_u16(0); // layer
    tkhd.put_u16(0); // alternate_group
    tkhd.put_u16(0); // volume (video = 0)
    tkhd.put_u16(0); // reserved
    put_unity_matrix(&mut tkhd);
    tkhd.put_u32(config.width.min(u32::from(u16::MAX)) << 16);
    tkhd.put_u32(config.height.min(u32::from(u16::MAX)) << 16);
    write_full_box(&mut trak, b"tkhd", 0, 0x0000_0003, &tkhd);

    // `mdia`
    let mut mdia = BytesMut::with_capacity(640);
    let mut mdhd = BytesMut::with_capacity(20);
    mdhd.put_u32(0); // creation_time
    mdhd.put_u32(0); // modification_time
    mdhd.put_u32(VIDEO_TIMESCALE);
    mdhd.put_u32(0); // duration
    mdhd.put_u16(0x55C4); // language = "und"
    mdhd.put_u16(0); // pre_defined
    write_full_box(&mut mdia, b"mdhd", 0, 0, &mdhd);

    let mut hdlr = BytesMut::with_capacity(36);
    hdlr.put_u32(0); // pre_defined
    hdlr.put_slice(b"vide");
    hdlr.put_bytes(0, 12); // reserved
    hdlr.put_slice(b"VideoHandler\0");
    write_full_box(&mut mdia, b"hdlr", 0, 0, &hdlr);

    // `minf`
    let mut minf = BytesMut::with_capacity(512);
    let mut vmhd = BytesMut::with_capacity(8);
    vmhd.put_u16(0); // graphicsmode
    vmhd.put_bytes(0, 6); // opcolor
    write_full_box(&mut minf, b"vmhd", 0, 1, &vmhd);

    let mut url_box = BytesMut::new();
    write_full_box(&mut url_box, b"url ", 0, 1, &[]);
    let mut dref = BytesMut::with_capacity(16);
    dref.put_u32(1);
    dref.put_slice(&url_box);
    let mut dinf = BytesMut::with_capacity(28);
    write_full_box(&mut dinf, b"dref", 0, 0, &dref);
    write_box(&mut minf, b"dinf", &dinf);

    // `stbl`
    let mut stbl = BytesMut::with_capacity(384);
    let sample_entry = build_visual_sample_entry(config)?;
    let mut stsd = BytesMut::with_capacity(4 + sample_entry.len());
    stsd.put_u32(1); // entry_count = 1
    stsd.put_slice(&sample_entry);
    write_full_box(&mut stbl, b"stsd", 0, 0, &stsd);

    // Empty required sample tables for fragmented MP4.
    let empty_u32 = 0u32.to_be_bytes();
    write_full_box(&mut stbl, b"stts", 0, 0, &empty_u32);
    write_full_box(&mut stbl, b"stsc", 0, 0, &empty_u32);
    write_full_box(&mut stbl, b"stsz", 0, 0, &[0u8; 8]);
    write_full_box(&mut stbl, b"stco", 0, 0, &empty_u32);

    write_box(&mut minf, b"stbl", &stbl);
    write_box(&mut mdia, b"minf", &minf);
    write_box(&mut trak, b"mdia", &mdia);
    write_box(&mut moov, b"trak", &trak);

    // 2c. `mvex` -> `trex`
    let mut mvex = BytesMut::with_capacity(40);
    let mut trex = BytesMut::with_capacity(20);
    trex.put_u32(1); // track_ID = 1
    trex.put_u32(1); // default_sample_description_index = 1
    trex.put_u32(DEFAULT_FRAME_DURATION_TICKS);
    trex.put_u32(0); // default_sample_size
    trex.put_u32(SAMPLE_FLAG_NON_KEYFRAME);
    write_full_box(&mut mvex, b"trex", 0, 0, &trex);
    write_box(&mut moov, b"mvex", &mvex);

    write_box(&mut out, b"moov", &moov);
    Ok(out.to_vec())
}

fn build_visual_sample_entry(config: &CodecConfig) -> Result<Vec<u8>, Fmp4Error> {
    let mut entry = BytesMut::with_capacity(128 + config.sps.len() + config.pps.len());
    entry.put_bytes(0, 6); // reserved
    entry.put_u16(1); // data_reference_index
    entry.put_u16(0); // pre_defined
    entry.put_u16(0); // reserved
    entry.put_bytes(0, 12); // pre_defined
    entry.put_u16(u16::try_from(config.width).unwrap_or(u16::MAX));
    entry.put_u16(u16::try_from(config.height).unwrap_or(u16::MAX));
    entry.put_u32(0x0048_0000); // horizresolution = 72 dpi
    entry.put_u32(0x0048_0000); // vertresolution = 72 dpi
    entry.put_u32(0); // reserved
    entry.put_u16(1); // frame_count
    entry.put_bytes(0, 32); // compressorname
    entry.put_u16(0x0018); // depth = 24-bit color
    entry.put_i16(-1); // pre_defined = -1

    match config.codec {
        VideoCodec::H264Annexb => {
            if config.sps.len() < 4 {
                return Err(Fmp4Error::MissingCodecConfig);
            }
            let mut avcc = BytesMut::with_capacity(16 + config.sps.len() + config.pps.len());
            avcc.put_u8(1); // configurationVersion
            avcc.put_u8(config.sps[1]); // AVCProfileIndication
            avcc.put_u8(config.sps[2]); // profile_compatibility
            avcc.put_u8(config.sps[3]); // AVCLevelIndication
            avcc.put_u8(0xFF); // 6 reserved '1' bits + lengthSizeMinusOne=3 (4-byte NAL length)
            avcc.put_u8(0xE1); // 3 reserved '1' bits + numOfSequenceParameterSets=1
            avcc.put_u16(u16::try_from(config.sps.len()).unwrap_or(u16::MAX));
            avcc.put_slice(&config.sps);
            avcc.put_u8(1); // numOfPictureParameterSets = 1
            avcc.put_u16(u16::try_from(config.pps.len()).unwrap_or(u16::MAX));
            avcc.put_slice(&config.pps);
            write_box(&mut entry, b"avcC", &avcc);

            let mut box_out = BytesMut::with_capacity(8 + entry.len());
            write_box(&mut box_out, b"avc1", &entry);
            Ok(box_out.to_vec())
        }
        VideoCodec::H265Annexb => {
            let mut hvcc = BytesMut::with_capacity(64 + config.sps.len() + config.pps.len());
            hvcc.put_u8(1); // configurationVersion
            hvcc.put_u8(1); // general_profile_idc = Main
            hvcc.put_u32(0x6000_0000); // general_profile_compatibility_flags
            hvcc.put_bytes(0, 6); // general_constraint_indicator_flags
            hvcc.put_u8(120); // general_level_idc
            hvcc.put_u16(0xF000); // min_spatial_segmentation_idc
            hvcc.put_u8(0xFC); // parallelismType
            hvcc.put_u8(0xFD); // chromaFormat = 4:2:0
            hvcc.put_u8(0xF8); // bitDepthLumaMinus8 = 0
            hvcc.put_u8(0xF8); // bitDepthChromaMinus8 = 0
            hvcc.put_u16(0); // avgFrameRate
            hvcc.put_u8(0x0F); // lengthSizeMinusOne = 3 (4 bytes)
            let mut arrays: Vec<(u8, &[u8])> = Vec::new();
            if let Some(ref vps) = config.vps {
                arrays.push((32, vps.as_slice()));
            }
            arrays.push((33, config.sps.as_slice()));
            arrays.push((34, config.pps.as_slice()));
            hvcc.put_u8(u8::try_from(arrays.len()).unwrap_or(2));
            for (nal_type, data) in arrays {
                hvcc.put_u8(0x80 | nal_type);
                hvcc.put_u16(1);
                hvcc.put_u16(u16::try_from(data.len()).unwrap_or(u16::MAX));
                hvcc.put_slice(data);
            }
            write_box(&mut entry, b"hvcC", &hvcc);

            let mut box_out = BytesMut::with_capacity(8 + entry.len());
            write_box(&mut box_out, b"hvc1", &entry);
            Ok(box_out.to_vec())
        }
        other => Err(Fmp4Error::UnsupportedCodec(other)),
    }
}

fn put_unity_matrix(dst: &mut BytesMut) {
    dst.put_u32(0x0001_0000);
    dst.put_u32(0);
    dst.put_u32(0);
    dst.put_u32(0);
    dst.put_u32(0x0001_0000);
    dst.put_u32(0);
    dst.put_u32(0);
    dst.put_u32(0);
    dst.put_u32(0x4000_0000);
}

/// Builds one `moof + mdat` ISO BMFF media fragment for `samples = &[(avcc_payload, duration_ticks, is_keyframe)]`.
#[must_use]
pub fn build_media_fragment(
    sequence_number: u32,
    base_decode_time_ticks: u64,
    samples: &[(&[u8], u32, bool)],
) -> Vec<u8> {
    // Build `mfhd`.
    let mut mfhd = BytesMut::with_capacity(16);
    write_full_box(&mut mfhd, b"mfhd", 0, 0, &sequence_number.to_be_bytes());

    // Build `tfhd` (flags = 0x020000 = default-base-is-moof).
    let mut tfhd = BytesMut::with_capacity(16);
    write_full_box(&mut tfhd, b"tfhd", 0, 0x020000, &1u32.to_be_bytes());

    // Build `tfdt` v1 (64-bit baseMediaDecodeTime).
    let mut tfdt = BytesMut::with_capacity(20);
    write_full_box(
        &mut tfdt,
        b"tfdt",
        1,
        0,
        &base_decode_time_ticks.to_be_bytes(),
    );

    // Compute exact `trun` size so `data_offset` points directly to the first byte of `mdat` payload.
    // trun flags = data-offset-present (0x000001) | duration (0x000100) | size (0x000200) | flags (0x000400) = 0x000701.
    let trun_payload_len = 4 + 4 + samples.len() * 12;
    let trun_box_len = 12 + trun_payload_len;
    let traf_box_len = 8 + tfhd.len() + tfdt.len() + trun_box_len;
    let moof_box_len = 8 + mfhd.len() + traf_box_len;
    let data_offset = i32::try_from(moof_box_len + 8).unwrap_or(i32::MAX);

    let mut trun_payload = BytesMut::with_capacity(trun_payload_len);
    trun_payload.put_u32(u32::try_from(samples.len()).unwrap_or(u32::MAX));
    trun_payload.put_i32(data_offset);
    let mut total_mdat_payload = 0usize;
    for &(data, dur_ticks, is_kf) in samples {
        trun_payload.put_u32(dur_ticks.max(1));
        trun_payload.put_u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
        trun_payload.put_u32(if is_kf {
            SAMPLE_FLAG_KEYFRAME
        } else {
            SAMPLE_FLAG_NON_KEYFRAME
        });
        total_mdat_payload = total_mdat_payload.saturating_add(data.len());
    }

    let mut trun = BytesMut::with_capacity(trun_box_len);
    write_full_box(&mut trun, b"trun", 0, 0x000701, &trun_payload);

    let mut traf_body = BytesMut::with_capacity(tfhd.len() + tfdt.len() + trun.len());
    traf_body.put_slice(&tfhd);
    traf_body.put_slice(&tfdt);
    traf_body.put_slice(&trun);

    let mut traf = BytesMut::with_capacity(traf_box_len);
    write_box(&mut traf, b"traf", &traf_body);

    let mut moof_body = BytesMut::with_capacity(mfhd.len() + traf.len());
    moof_body.put_slice(&mfhd);
    moof_body.put_slice(&traf);

    let mut out = BytesMut::with_capacity(moof_box_len + 8 + total_mdat_payload);
    write_box(&mut out, b"moof", &moof_body);

    // `mdat` box.
    let mdat_size = u32::try_from(8usize.saturating_add(total_mdat_payload)).unwrap_or(u32::MAX);
    out.put_u32(mdat_size);
    out.put_slice(b"mdat");
    for &(data, _, _) in samples {
        out.put_slice(data);
    }

    out.to_vec()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::annexb::H264TestSampleGenerator;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    pub(crate) fn test_tmp_dir(tag: &str) -> PathBuf {
        let base = std::env::var_os("UNIODECK_TMP_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.build_tmp/test-media-artifacts")
            });
        let uniq = format!(
            "{}-{}-{}",
            tag,
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let dir = base.join(uniq);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn enforces_60s_window_and_memory_cap_strictly_at_gop_boundaries() {
        let mut sample_gen = H264TestSampleGenerator::new(64, 64).unwrap();
        let idr_sample = sample_gen.generate_idr_annexb(100, 128, 128);
        let idr_avcc_len = parse_access_unit(VideoCodec::H264Annexb, &idr_sample)
            .unwrap()
            .avcc_sample
            .len();

        // Cap sized to hold at most 3 GOPs cleanly.
        let cap = idr_avcc_len * 3 + 512;
        let mut ring = Fmp4RingBuffer::new(cap, 60_000_000);

        for gop_idx in 0..6u64 {
            let base_pts = gop_idx * 1_000_000;
            let idr = sample_gen.generate_idr_annexb(60 + (gop_idx as u8) * 20, 128, 128);
            let res = ring
                .push_annexb_frame(VideoCodec::H264Annexb, base_pts, &idr)
                .unwrap();
            if gop_idx == 0 {
                assert!(res.init_segment.is_some());
            }
            assert!(res.mse_fragment.is_some());
            for p_idx in 1..=3u64 {
                let p = sample_gen.generate_p_frame_annexb();
                ring.push_annexb_frame(VideoCodec::H264Annexb, base_pts + p_idx * 33_333, &p)
                    .unwrap();
            }
            assert!(
                ring.total_bytes() <= cap,
                "ring total_bytes {} exceeded hard cap {}",
                ring.total_bytes(),
                cap
            );
        }

        let stats = ring.stats();
        assert!(stats.total_bytes <= cap);
        assert!(stats.evicted_gops_by_memory >= 3);
        // Every surviving GOP starts on an IDR keyframe!
        for gop in ring.gops() {
            assert!(gop.samples[0].is_keyframe);
        }
    }

    #[test]
    fn exported_fmp4_decodes_cleanly_with_real_ffmpeg_and_ffprobe_under_500ms() {
        let mut sample_gen = H264TestSampleGenerator::new(128, 96).unwrap();
        let mut ring = Fmp4RingBuffer::default();

        // Ingest 3 GOPs * 10 frames = 30 frames (1 second @ 30fps) with distinct colors per GOP.
        let colors = [(80u8, 128u8, 128u8), (150, 90, 200), (200, 200, 90)];
        let mut pts = 1_000_000u64;
        for &(y, cb, cr) in &colors {
            let idr = sample_gen.generate_idr_annexb(y, cb, cr);
            ring.push_annexb_frame(VideoCodec::H264Annexb, pts, &idr)
                .unwrap();
            pts += 33_333;
            for _ in 0..9 {
                let p = sample_gen.generate_p_frame_annexb();
                ring.push_annexb_frame(VideoCodec::H264Annexb, pts, &p)
                    .unwrap();
                pts += 33_333;
            }
        }

        let out_dir = test_tmp_dir("fmp4-decode");
        let mp4_path = out_dir.join("export_check.mp4");

        let t0 = Instant::now();
        let exported = ring.export_mp4_to_file(&mp4_path, None, None).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(
            elapsed_ms < 500,
            "zero-transcode export took {elapsed_ms} ms (>= 500 ms)"
        );
        assert_eq!(exported.frame_count, 30);
        assert_eq!(exported.gop_count, 3);
        assert_eq!(exported.width, 128);
        assert_eq!(exported.height, 96);

        // Verify with real `ffmpeg -v error -i <mp4> -f null -`!
        let ffmpeg_out = Command::new("ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(&mp4_path)
            .args(["-f", "null", "-"])
            .output()
            .expect("ffmpeg must be installed on host");
        assert!(
            ffmpeg_out.status.success(),
            "ffmpeg decode failed: stderr={}",
            String::from_utf8_lossy(&ffmpeg_out.stderr)
        );
        assert!(
            ffmpeg_out.stderr.is_empty(),
            "ffmpeg emitted errors/warnings: {}",
            String::from_utf8_lossy(&ffmpeg_out.stderr)
        );

        // Verify stream geometry, codec, AND exact decoded frame count with real `ffprobe -v error`!
        let probe_out = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-count_frames",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,width,height,nb_read_frames",
                "-of",
                "csv=p=0",
            ])
            .arg(&mp4_path)
            .output()
            .expect("ffprobe must be installed on host");
        assert!(probe_out.status.success());
        let probe_str = String::from_utf8_lossy(&probe_out.stdout);
        assert_eq!(probe_str.trim(), "h264,128,96,30");

        let _ = std::fs::remove_file(&mp4_path);
        let _ = std::fs::remove_dir(&out_dir);
    }

    #[test]
    fn live_mse_init_plus_fragments_decode_cleanly_in_ffmpeg_and_age_evicts_past_60s() {
        let mut sample_gen = H264TestSampleGenerator::new(64, 48).unwrap();
        let mut ring = Fmp4RingBuffer::new(DEFAULT_MAX_RING_BYTES, 60_000_000);

        let mut mse_stream = Vec::new();
        let mut total_emitted = 0usize;

        // Push 65 one-second GOPs (t = 0s..64s) to exercise 60s rolling age eviction + MSE fragments.
        for sec in 0..65u64 {
            let pts = sec * 1_000_000;
            let idr = sample_gen.generate_idr_annexb(50 + ((sec % 150) as u8), 128, 128);
            let out = ring
                .push_annexb_frame(VideoCodec::H264Annexb, pts, &idr)
                .unwrap();
            if let Some(init) = out.init_segment {
                mse_stream.extend_from_slice(&init);
            }
            if let Some(frag) = out.mse_fragment {
                mse_stream.extend_from_slice(&frag);
                total_emitted += 1;
            }
            let p = sample_gen.generate_p_frame_annexb();
            let out_p = ring
                .push_annexb_frame(VideoCodec::H264Annexb, pts + 500_000, &p)
                .unwrap();
            if let Some(frag_p) = out_p.mse_fragment {
                mse_stream.extend_from_slice(&frag_p);
                total_emitted += 1;
            }
        }

        // Old GOPs beyond 60s window must have been evicted strictly on GOP boundaries.
        let stats = ring.stats();
        assert!(stats.evicted_gops_by_age >= 4);
        assert!(stats.covered_duration_us <= 61_000_000);

        // Verify concatenated live MSE init + single-frame fragments decode 100% cleanly in ffmpeg!
        let out_dir = test_tmp_dir("mse-stream");
        let mse_path = out_dir.join("live_mse.mp4");
        std::fs::write(&mse_path, &mse_stream).unwrap();

        let ffmpeg_out = Command::new("ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(&mse_path)
            .args(["-f", "null", "-"])
            .output()
            .expect("ffmpeg must be available");
        assert!(
            ffmpeg_out.status.success() && ffmpeg_out.stderr.is_empty(),
            "ffmpeg rejected live MSE stream: {}",
            String::from_utf8_lossy(&ffmpeg_out.stderr)
        );

        let probe_out = Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-count_frames",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=codec_name,width,height,nb_read_frames",
                "-of",
                "csv=p=0",
            ])
            .arg(&mse_path)
            .output()
            .expect("ffprobe must be available");
        assert!(probe_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&probe_out.stdout).trim(),
            format!("h264,64,48,{total_emitted}")
        );

        let _ = std::fs::remove_file(&mse_path);
        let _ = std::fs::remove_dir(&out_dir);
    }

    fn parse_moof_seq_tfdt_dur(frag: &[u8]) -> (u32, u64, u32) {
        assert!(frag.len() >= 16, "fragment too short");
        let moof_len = u32::from_be_bytes([frag[0], frag[1], frag[2], frag[3]]) as usize;
        assert_eq!(&frag[4..8], b"moof");
        assert!(moof_len <= frag.len());
        let mut seq = 0u32;
        let mut tfdt = 0u64;
        let mut dur = 0u32;
        let mut pos = 8usize;
        while pos + 8 <= moof_len {
            let blen = u32::from_be_bytes([frag[pos], frag[pos + 1], frag[pos + 2], frag[pos + 3]])
                as usize;
            let btype = &frag[pos + 4..pos + 8];
            assert!(blen >= 8 && pos + blen <= moof_len);
            if btype == b"mfhd" {
                seq = u32::from_be_bytes([
                    frag[pos + 12],
                    frag[pos + 13],
                    frag[pos + 14],
                    frag[pos + 15],
                ]);
            } else if btype == b"traf" {
                let mut tpos = pos + 8;
                let tend = pos + blen;
                while tpos + 8 <= tend {
                    let tlen = u32::from_be_bytes([
                        frag[tpos],
                        frag[tpos + 1],
                        frag[tpos + 2],
                        frag[tpos + 3],
                    ]) as usize;
                    let ttype = &frag[tpos + 4..tpos + 8];
                    assert!(tlen >= 8 && tpos + tlen <= tend);
                    if ttype == b"tfdt" {
                        tfdt = u64::from_be_bytes([
                            frag[tpos + 12],
                            frag[tpos + 13],
                            frag[tpos + 14],
                            frag[tpos + 15],
                            frag[tpos + 16],
                            frag[tpos + 17],
                            frag[tpos + 18],
                            frag[tpos + 19],
                        ]);
                    } else if ttype == b"trun" {
                        // version+flags(4) + sample_count(4) + data_offset(4) => first sample dur at +20
                        dur = u32::from_be_bytes([
                            frag[tpos + 20],
                            frag[tpos + 21],
                            frag[tpos + 22],
                            frag[tpos + 23],
                        ]);
                    }
                    tpos += tlen;
                }
            }
            pos += blen;
        }
        (seq, tfdt, dur)
    }

    #[test]
    fn live_mse_muxer_produces_gap_free_tfdt_across_10s_static_pause() {
        let mut sample_gen = H264TestSampleGenerator::new(64, 48).expect("h264 gen");
        let mut muxer = LiveMseMuxer::new();

        let idr = sample_gen.generate_idr_annexb(120, 128, 128);
        let out1 = muxer.push_annexb(1_000_000, &idr).expect("push idr");
        assert!(out1.init_segment.is_some());
        assert_eq!(out1.width, 64);
        assert_eq!(out1.height, 48);
        let frag1 = out1.fragment.expect("frag1");
        let (seq1, tfdt1, dur1) = parse_moof_seq_tfdt_dur(&frag1);
        assert_eq!(seq1, 1);
        assert_eq!(tfdt1, 0);
        assert_eq!(dur1, LIVE_MSE_DEFAULT_FRAME_DURATION_TICKS);

        // Simulate 10-second static screen pause (dirty-region virtual screen sends nothing for 10s).
        let p1 = sample_gen.generate_p_frame_annexb();
        let out2 = muxer
            .push_annexb(11_000_000, &p1)
            .expect("push p after 10s pause");
        assert!(out2.init_segment.is_none());
        let frag2 = out2.fragment.expect("frag2");
        let (seq2, tfdt2, dur2) = parse_moof_seq_tfdt_dur(&frag2);
        assert_eq!(seq2, 2);
        assert_eq!(
            tfdt2,
            tfdt1 + u64::from(dur1),
            "tfdt MUST remain strictly contiguous with zero gap"
        );
        assert_eq!(dur2, LIVE_MSE_MAX_FRAME_DURATION_TICKS);

        // Resume at 60 FPS (16.667ms later) -> contiguous again!
        let p2 = sample_gen.generate_p_frame_annexb();
        let out3 = muxer.push_annexb(11_016_667, &p2).expect("push 60fps p");
        let frag3 = out3.fragment.expect("frag3");
        let (seq3, tfdt3, dur3) = parse_moof_seq_tfdt_dur(&frag3);
        assert_eq!(seq3, 3);
        assert_eq!(tfdt3, tfdt2 + u64::from(dur2));
        assert_eq!(dur3, 1_500);
    }

    #[test]
    fn live_mse_muxer_computes_dynamic_codec_mime_for_baseline_and_high_profile() {
        // 1. Constrained Baseline SPS from H264TestSampleGenerator (`0x42, 0xE0, ...`).
        let mut sample_gen = H264TestSampleGenerator::new(64, 64).expect("h264 gen");
        let baseline_idr = sample_gen.generate_idr_annexb(90, 128, 128);
        let parsed = parse_access_unit(VideoCodec::H264Annexb, &baseline_idr).expect("parse");
        let sps = parsed.sps.expect("baseline sps");
        let expected_baseline = format!(
            "video/mp4; codecs=\"avc1.{:02X}{:02X}{:02X}\"",
            sps[1], sps[2], sps[3]
        );
        let mut muxer = LiveMseMuxer::new();
        let out = muxer.push_annexb(100_000, &baseline_idr).expect("push");
        assert_eq!(out.codec_mime.as_deref(), Some(expected_baseline.as_str()));
        assert_eq!(muxer.codec_mime(), Some(expected_baseline.as_str()));

        // 2. High Profile Level 4.0 SPS (`0x64, 0x00, 0x28`) 64x64 + PPS + IDR slice.
        let high_sps: &[u8] = &[0x67, 0x64, 0x00, 0x28, 0xAC, 0xB4, 0x21, 0x32];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let idr_slice: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x10];
        let mut high_au = Vec::new();
        high_au.extend_from_slice(&[0, 0, 0, 1]);
        high_au.extend_from_slice(high_sps);
        high_au.extend_from_slice(&[0, 0, 0, 1]);
        high_au.extend_from_slice(pps);
        high_au.extend_from_slice(&[0, 0, 0, 1]);
        high_au.extend_from_slice(idr_slice);

        let out_high = muxer
            .push_annexb(200_000, &high_au)
            .expect("push high profile");
        assert!(out_high.init_segment.is_some());
        assert_eq!(
            out_high.codec_mime.as_deref(),
            Some("video/mp4; codecs=\"avc1.640028\"")
        );
        assert_eq!(
            muxer.codec_mime(),
            Some("video/mp4; codecs=\"avc1.640028\"")
        );
        assert_eq!(out_high.width, 64);
        assert_eq!(out_high.height, 64);

        // 3. Fallback when SPS has fewer than 4 bytes.
        assert_eq!(
            format_avc1_codec_mime(&[0x67, 0x42]),
            "video/mp4; codecs=\"avc1.42E01F\""
        );
    }

    #[test]
    fn live_mse_muxer_skips_pre_idr_non_keyframes_and_resets_on_resolution_change() {
        let mut gen_a = H264TestSampleGenerator::new(64, 48).expect("gen a");
        let mut gen_b = H264TestSampleGenerator::new(128, 96).expect("gen b");
        let mut muxer = LiveMseMuxer::new();

        // Non-keyframe before initial SPS/PPS + IDR MUST be skipped cleanly.
        let orphan_p = gen_a.generate_p_frame_annexb();
        let pre = muxer.push_annexb(10_000, &orphan_p).expect("skip orphan p");
        assert!(pre.init_segment.is_none());
        assert!(pre.fragment.is_none());

        // First IDR initializes stream at 64x48 with tfdt = 0.
        let idr_a = gen_a.generate_idr_annexb(100, 128, 128);
        let out_a1 = muxer.push_annexb(20_000, &idr_a).expect("push idr a");
        assert!(out_a1.init_segment.is_some());
        assert_eq!((out_a1.width, out_a1.height), (64, 48));
        let (seq_a1, tfdt_a1, dur_a1) = parse_moof_seq_tfdt_dur(&out_a1.fragment.expect("frag a1"));
        assert_eq!(seq_a1, 1);
        assert_eq!(tfdt_a1, 0);

        let p_a = gen_a.generate_p_frame_annexb();
        let out_a2 = muxer.push_annexb(36_667, &p_a).expect("push p a");
        let (seq_a2, tfdt_a2, _) = parse_moof_seq_tfdt_dur(&out_a2.fragment.expect("frag a2"));
        assert_eq!(seq_a2, 2);
        assert_eq!(tfdt_a2, u64::from(dur_a1));

        // Resolution change (64x48 -> 128x96) MUST emit fresh init_segment and reset tfdt = 0, seq = 1!
        let idr_b = gen_b.generate_idr_annexb(180, 100, 150);
        let out_b1 = muxer.push_annexb(53_333, &idr_b).expect("push idr b");
        assert!(out_b1.init_segment.is_some());
        assert_eq!((out_b1.width, out_b1.height), (128, 96));
        let (seq_b1, tfdt_b1, _) = parse_moof_seq_tfdt_dur(&out_b1.fragment.expect("frag b1"));
        assert_eq!(seq_b1, 1);
        assert_eq!(tfdt_b1, 0);

        // Explicit reset clears cached init_segment & codec_mime.
        muxer.reset();
        assert!(muxer.init_segment().is_none());
        assert!(muxer.codec_mime().is_none());
        assert!(!muxer.has_state());
        let post_reset_p = gen_b.generate_p_frame_annexb();
        let skipped = muxer
            .push_annexb(70_000, &post_reset_p)
            .expect("skip post-reset p");
        assert!(skipped.fragment.is_none());
    }
}
