//! Source-privacy blanking interval tracker, clip splitter (`clip_01.mp4`, `clip_02.mp4`, ...),
//! `redaction_timeline.json` writer, and strict Tier 2A non-atomic background ring opt-in guard.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{CapabilityManifest, DeviceTier, FrameFlags, MuxFrame, VideoCodec};

use crate::fmp4_ring::{
    DEFAULT_MAX_RING_BYTES, DEFAULT_RING_WINDOW_US, Fmp4Error, Fmp4RingBuffer, GopEntry,
    RingPushOutput, export_gops_to_mp4,
};

/// Schema version stamped into `redaction_timeline.json`.
pub const REDACTION_TIMELINE_SCHEMA_VERSION: u32 = 1;

/// Errors returned by [`PrivacyAwareRingRecorder`] and clip export operations.
#[derive(Debug, Error)]
pub enum PrivacySplitterError {
    #[error(
        "background ring recording is disabled for non-atomic privacy tier {tier:?} unless explicitly opted in"
    )]
    RecordingDisabledNonAtomicTier { tier: DeviceTier },

    #[error("invalid FLAG_PRIVACY_BLANK frame: payload must be empty (0 bytes), got {actual}")]
    NonEmptyPrivacyBlankPayload { actual: usize },

    #[error("fMP4 ring error: {0}")]
    Fmp4(#[from] Fmp4Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Recording policy enforcing that Tier 2A (`atomic_privacy_blank == false`) disables background
/// 60-second ring recording by default and enables it ONLY on explicit user opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingRecordingPolicy {
    pub tier: DeviceTier,
    pub atomic_privacy_blank: bool,
    pub explicit_user_opt_in: bool,
}

impl RingRecordingPolicy {
    /// Derives the default safe policy from a device's declared [`CapabilityManifest`].
    ///
    /// - When `atomic_privacy_blank == true` (Tier 1): enabled by default.
    /// - When `atomic_privacy_blank == false` (Tier 2A / non-atomic): disabled by default until
    ///   `explicit_user_opt_in` is set to `true`.
    #[must_use]
    pub fn from_manifest(manifest: &CapabilityManifest, explicit_user_opt_in: bool) -> Self {
        let tier = DeviceTier::try_from(manifest.tier).unwrap_or(DeviceTier::TierUnspecified);
        Self {
            tier,
            atomic_privacy_blank: manifest.atomic_privacy_blank,
            explicit_user_opt_in,
        }
    }

    /// Convenience constructor for Tier 1 native devices with atomic source privacy blanking.
    #[must_use]
    pub const fn tier1_atomic() -> Self {
        Self {
            tier: DeviceTier::TierDevNative1,
            atomic_privacy_blank: true,
            explicit_user_opt_in: false,
        }
    }

    /// Convenience constructor for Tier 2A portable devices (disabled unless `explicit_user_opt_in`).
    #[must_use]
    pub const fn tier2a_portable(explicit_user_opt_in: bool) -> Self {
        Self {
            tier: DeviceTier::TierPortable2a,
            atomic_privacy_blank: false,
            explicit_user_opt_in,
        }
    }

    /// Returns `true` iff silent background ring buffering is permitted under this policy.
    #[must_use]
    pub const fn is_background_ring_allowed(&self) -> bool {
        self.atomic_privacy_blank || self.explicit_user_opt_in
    }
}

/// Recorded source-privacy blanking interval (`FLAG_PRIVACY_BLANK` 0-byte frames).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedIntervalMeta {
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub duration_us: u64,
    pub blank_marker_count: u64,
    pub reason: String,
}

/// Metadata for one exported MP4 clip (`clip_01.mp4`, `clip_02.mp4`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedClipMeta {
    pub filename: String,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub duration_us: u64,
    pub frame_count: usize,
    pub gop_count: usize,
    pub byte_len: usize,
    pub width: u32,
    pub height: u32,
}

/// Full serialized structure written to `redaction_timeline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionTimeline {
    pub schema_version: u32,
    pub tier: String,
    pub atomic_privacy_blank: bool,
    pub background_ring_enabled: bool,
    pub window_start_pts_us: Option<u64>,
    pub window_end_pts_us: Option<u64>,
    pub total_exported_clips: usize,
    pub total_redacted_intervals: usize,
    pub clips: Vec<ExportedClipMeta>,
    pub redacted_intervals: Vec<RedactedIntervalMeta>,
    pub notes: Vec<String>,
}

/// Result of exporting a privacy-split forensic video set to an output directory.
#[derive(Debug, Clone)]
pub struct PrivacySplitExportResult {
    pub clip_paths: Vec<PathBuf>,
    pub timeline_path: PathBuf,
    pub timeline: RedactionTimeline,
}

/// Outcome of pushing one video mux frame into [`PrivacyAwareRingRecorder`].
#[derive(Debug)]
pub enum RecorderIngestOutcome {
    /// Background ring is disabled because `atomic_privacy_blank == false` and user has not opted in.
    RecordingDisabledNonAtomic,
    /// Frame was a 0-byte `FLAG_PRIVACY_BLANK` marker; privacy barrier is active and zero pixels entered the ring.
    PrivacyBlankRecorded { interval_start_pts_us: u64 },
    /// Normal compressed frame ingested into the unified fMP4 ring.
    MediaIngested(RingPushOutput),
}

/// Unified privacy-aware ring recorder combining [`Fmp4RingBuffer`], [`RingRecordingPolicy`],
/// and exact source `FLAG_PRIVACY_BLANK` interval tracking.
#[derive(Debug)]
pub struct PrivacyAwareRingRecorder {
    policy: RingRecordingPolicy,
    ring: Fmp4RingBuffer,
    active_blank: Option<RedactedIntervalMeta>,
    completed_blanks: Vec<RedactedIntervalMeta>,
}

impl PrivacyAwareRingRecorder {
    #[must_use]
    pub fn new(policy: RingRecordingPolicy) -> Self {
        Self::with_limits(policy, DEFAULT_MAX_RING_BYTES, DEFAULT_RING_WINDOW_US)
    }

    #[must_use]
    pub fn with_limits(policy: RingRecordingPolicy, max_bytes: usize, window_us: u64) -> Self {
        Self {
            policy,
            ring: Fmp4RingBuffer::new(max_bytes, window_us),
            active_blank: None,
            completed_blanks: Vec::new(),
        }
    }

    #[must_use]
    pub const fn policy(&self) -> RingRecordingPolicy {
        self.policy
    }

    #[must_use]
    pub const fn is_recording_enabled(&self) -> bool {
        self.policy.is_background_ring_allowed()
    }

    /// Explicitly updates user opt-in (required to enable background ring on Tier 2A).
    pub fn set_explicit_user_opt_in(&mut self, opt_in: bool) {
        self.policy.explicit_user_opt_in = opt_in;
    }

    /// Synchronizes live `atomic_privacy_blank` capability discovered from device/agent manifest.
    pub fn set_atomic_privacy_blank(&mut self, supported: bool) {
        self.policy.atomic_privacy_blank = supported;
    }

    #[must_use]
    pub fn ring(&self) -> &Fmp4RingBuffer {
        &self.ring
    }

    #[must_use]
    pub fn is_currently_blanked(&self) -> bool {
        self.active_blank.is_some()
    }

    /// Returns all tracked privacy blank intervals (completed + currently active, if any).
    #[must_use]
    pub fn all_blank_intervals(&self) -> Vec<RedactedIntervalMeta> {
        let mut all = self.completed_blanks.clone();
        if let Some(ref cur) = self.active_blank {
            all.push(cur.clone());
        }
        all
    }

    /// Ingests a video [`MuxFrame`] (`CH_VIDEO_PRIMARY` or `CH_VIDEO_SECONDARY`).
    ///
    /// - Rejects any non-empty `FLAG_PRIVACY_BLANK` frame.
    /// - Refuses buffering when `atomic_privacy_blank == false` and `!explicit_user_opt_in`.
    /// - Seals the active GOP immediately on `FLAG_PRIVACY_BLANK` so post-blank video begins on a
    ///   clean IDR and exports into a separate clip (`clip_01.mp4`, `clip_02.mp4`, ...).
    pub fn ingest_mux_frame(
        &mut self,
        codec: VideoCodec,
        frame: &MuxFrame,
        blank_reason: Option<&str>,
    ) -> Result<RecorderIngestOutcome, PrivacySplitterError> {
        self.ingest_at(codec, frame, blank_reason, frame.header.pts_us)
    }

    pub fn ingest_at(
        &mut self,
        codec: VideoCodec,
        frame: &MuxFrame,
        blank_reason: Option<&str>,
        pts_us: u64,
    ) -> Result<RecorderIngestOutcome, PrivacySplitterError> {
        if frame.header.flags.contains(FrameFlags::PRIVACY_BLANK) {
            if !frame.payload.is_empty() {
                return Err(PrivacySplitterError::NonEmptyPrivacyBlankPayload {
                    actual: frame.payload.len(),
                });
            }
            self.record_privacy_blank_marker(
                pts_us,
                blank_reason.unwrap_or("source_privacy_blank"),
            );
            return Ok(RecorderIngestOutcome::PrivacyBlankRecorded {
                interval_start_pts_us: self
                    .active_blank
                    .as_ref()
                    .map_or(pts_us, |b| b.start_pts_us),
            });
        }

        if !self.policy.is_background_ring_allowed() {
            return Ok(RecorderIngestOutcome::RecordingDisabledNonAtomic);
        }

        // Receiving a non-blank media frame closes any open privacy blank interval.
        self.close_active_blank_at(pts_us);

        let out = self.ring.push_annexb_frame(codec, pts_us, &frame.payload)?;
        Ok(RecorderIngestOutcome::MediaIngested(out))
    }

    /// Records a 0-byte `FLAG_PRIVACY_BLANK` marker at `pts_us` and seals the current GOP.
    pub fn record_privacy_blank_marker(&mut self, pts_us: u64, reason: &str) {
        self.ring.seal_current_gop_and_await_idr();
        match self.active_blank {
            Some(ref mut cur) => {
                cur.end_pts_us = cur.end_pts_us.max(pts_us);
                cur.duration_us = cur.end_pts_us.saturating_sub(cur.start_pts_us);
                cur.blank_marker_count = cur.blank_marker_count.saturating_add(1);
            }
            None => {
                self.active_blank = Some(RedactedIntervalMeta {
                    start_pts_us: pts_us,
                    end_pts_us: pts_us,
                    duration_us: 0,
                    blank_marker_count: 1,
                    reason: reason.to_owned(),
                });
            }
        }
    }

    fn close_active_blank_at(&mut self, resume_pts_us: u64) {
        if let Some(mut cur) = self.active_blank.take() {
            cur.end_pts_us = cur.end_pts_us.max(resume_pts_us);
            cur.duration_us = cur.end_pts_us.saturating_sub(cur.start_pts_us);
            self.completed_blanks.push(cur);
        }
    }

    /// Exports non-blanked GOPs into `clip_01.mp4`, `clip_02.mp4`, ... inside `output_dir`,
    /// splitting cleanly across every privacy blank interval (and across any resolution/codec
    /// change), and writes `redaction_timeline.json`.
    pub fn export_split_clips(
        &self,
        output_dir: &Path,
        window_start_pts_us: Option<u64>,
        window_end_pts_us: Option<u64>,
    ) -> Result<PrivacySplitExportResult, PrivacySplitterError> {
        fs::create_dir_all(output_dir)?;

        let all_blanks: Vec<RedactedIntervalMeta> = self
            .all_blank_intervals()
            .into_iter()
            .filter(|b| {
                let after_start = window_start_pts_us.is_none_or(|s| b.end_pts_us >= s);
                let before_end = window_end_pts_us.is_none_or(|e| b.start_pts_us <= e);
                after_start && before_end
            })
            .map(|mut iv| {
                iv.start_pts_us = iv.start_pts_us.max(window_start_pts_us.unwrap_or(0));
                iv.end_pts_us = iv.end_pts_us.min(window_end_pts_us.unwrap_or(u64::MAX));
                iv.duration_us = iv.end_pts_us.saturating_sub(iv.start_pts_us);
                iv
            })
            .collect();

        let candidate_gops: Vec<&GopEntry> = self
            .ring
            .gops()
            .iter()
            .filter(|g| {
                let after_start = window_start_pts_us.is_none_or(|s| g.start_pts_us >= s);
                let before_end = window_end_pts_us.is_none_or(|e| g.end_pts_us <= e);
                // Defense-in-depth: never include a GOP whose span lies wholly inside a blank interval.
                let inside_blank = all_blanks
                    .iter()
                    .any(|b| g.start_pts_us >= b.start_pts_us && g.end_pts_us <= b.end_pts_us);
                after_start && before_end && !inside_blank
            })
            .collect();

        // Partition candidate GOPs into contiguous non-blanked, homogeneous-config clip groups.
        let mut groups: Vec<Vec<&GopEntry>> = Vec::new();
        for gop in candidate_gops {
            let need_new_group = match groups.last().and_then(|grp| grp.last()) {
                None => true,
                Some(prev) => {
                    let config_changed = prev.config != gop.config;
                    let separated_by_blank = all_blanks.iter().any(|b| {
                        b.start_pts_us >= prev.end_pts_us && b.start_pts_us <= gop.start_pts_us
                    });
                    config_changed || separated_by_blank
                }
            };
            if need_new_group {
                groups.push(vec![gop]);
            } else if let Some(last_grp) = groups.last_mut() {
                last_grp.push(gop);
            }
        }

        let mut clip_paths = Vec::with_capacity(groups.len());
        let mut clip_metas = Vec::with_capacity(groups.len());

        for (idx, group) in groups.iter().enumerate() {
            let exported = export_gops_to_mp4(group)?;
            let filename = format!("clip_{:02}.mp4", idx + 1);
            let path = output_dir.join(&filename);
            let mut file = File::create(&path)?;
            file.write_all(&exported.bytes)?;
            file.flush()?;

            clip_metas.push(ExportedClipMeta {
                filename,
                start_pts_us: exported.start_pts_us,
                end_pts_us: exported.end_pts_us,
                duration_us: exported.duration_us,
                frame_count: exported.frame_count,
                gop_count: exported.gop_count,
                byte_len: exported.bytes.len(),
                width: exported.width,
                height: exported.height,
            });
            clip_paths.push(path);
        }

        let mut notes = vec![
            "Non-FLAG_SECURE pages (e.g. settings identifiers) may appear in exported video; review before external sharing.".to_owned(),
        ];
        if !self.policy.atomic_privacy_blank {
            notes.push(
                "Device declared atomic_privacy_blank=false; background ring recording requires explicit user opt-in."
                    .to_owned(),
            );
        }

        let observed_start = clip_metas
            .first()
            .map(|c| c.start_pts_us)
            .into_iter()
            .chain(all_blanks.first().map(|b| b.start_pts_us))
            .min();
        let observed_end = clip_metas
            .last()
            .map(|c| c.end_pts_us)
            .into_iter()
            .chain(all_blanks.last().map(|b| b.end_pts_us))
            .max();

        let timeline = RedactionTimeline {
            schema_version: REDACTION_TIMELINE_SCHEMA_VERSION,
            tier: self.policy.tier.as_str_name().to_owned(),
            atomic_privacy_blank: self.policy.atomic_privacy_blank,
            background_ring_enabled: self.policy.is_background_ring_allowed(),
            window_start_pts_us: window_start_pts_us.or(observed_start),
            window_end_pts_us: window_end_pts_us.or(observed_end),
            total_exported_clips: clip_metas.len(),
            total_redacted_intervals: all_blanks.len(),
            clips: clip_metas,
            redacted_intervals: all_blanks,
            notes,
        };

        let timeline_path = output_dir.join("redaction_timeline.json");
        let json = serde_json::to_string_pretty(&timeline)?;
        fs::write(&timeline_path, json)?;

        Ok(PrivacySplitExportResult {
            clip_paths,
            timeline_path,
            timeline,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annexb::H264TestSampleGenerator;
    use crate::fmp4_ring::tests::test_tmp_dir;
    use std::process::Command;
    use uniodeck_proto::ChannelId;

    #[test]
    fn tier2a_non_atomic_disables_background_ring_until_explicit_opt_in() {
        let manifest = CapabilityManifest {
            tier: DeviceTier::TierPortable2a as i32,
            atomic_privacy_blank: false,
            ..CapabilityManifest::default()
        };
        let default_policy = RingRecordingPolicy::from_manifest(&manifest, false);
        assert!(!default_policy.is_background_ring_allowed());

        let mut recorder = PrivacyAwareRingRecorder::new(default_policy);
        let mut sample_gen = H264TestSampleGenerator::new(64, 64).unwrap();
        let idr = sample_gen.generate_idr_annexb(120, 128, 128);
        let frame =
            MuxFrame::new(ChannelId::VideoPrimary, FrameFlags::KEYFRAME, 1_000, idr).unwrap();

        let outcome = recorder
            .ingest_mux_frame(VideoCodec::H264Annexb, &frame, None)
            .unwrap();
        assert!(matches!(
            outcome,
            RecorderIngestOutcome::RecordingDisabledNonAtomic
        ));
        assert_eq!(recorder.ring().stats().frame_count, 0);

        // Explicit opt-in enables recording.
        recorder.set_explicit_user_opt_in(true);
        assert!(recorder.is_recording_enabled());
        let outcome2 = recorder
            .ingest_mux_frame(VideoCodec::H264Annexb, &frame, None)
            .unwrap();
        assert!(matches!(outcome2, RecorderIngestOutcome::MediaIngested(_)));
        assert_eq!(recorder.ring().stats().frame_count, 1);
    }

    #[test]
    fn splits_clips_around_privacy_blank_and_verifies_both_mp4s_with_real_ffmpeg() {
        let mut recorder = PrivacyAwareRingRecorder::new(RingRecordingPolicy::tier1_atomic());
        let mut sample_gen = H264TestSampleGenerator::new(96, 64).unwrap();

        // Segment 1: 6 frames (t = 1.00s .. 1.167s)
        let idr1 = sample_gen.generate_idr_annexb(90, 128, 128);
        recorder
            .ingest_mux_frame(
                VideoCodec::H264Annexb,
                &MuxFrame::new(
                    ChannelId::VideoPrimary,
                    FrameFlags::KEYFRAME,
                    1_000_000,
                    idr1,
                )
                .unwrap(),
                None,
            )
            .unwrap();
        for i in 1..6u64 {
            let p = sample_gen.generate_p_frame_annexb();
            recorder
                .ingest_mux_frame(
                    VideoCodec::H264Annexb,
                    &MuxFrame::new(
                        ChannelId::VideoPrimary,
                        FrameFlags::NONE,
                        1_000_000 + i * 33_333,
                        p,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap();
        }

        // Privacy blank interval: 0-byte FLAG_PRIVACY_BLANK frames (t = 2.00s .. 3.00s)
        for &ts in &[2_000_000u64, 2_500_000, 3_000_000] {
            let blank = MuxFrame::privacy_blank(ChannelId::VideoPrimary, ts).unwrap();
            let outcome = recorder
                .ingest_mux_frame(VideoCodec::H264Annexb, &blank, Some("lockscreen_pin"))
                .unwrap();
            assert!(matches!(
                outcome,
                RecorderIngestOutcome::PrivacyBlankRecorded { .. }
            ));
        }

        // Segment 2: 6 frames after unlock (t = 4.00s .. 4.167s)
        let idr2 = sample_gen.generate_idr_annexb(180, 110, 150);
        recorder
            .ingest_mux_frame(
                VideoCodec::H264Annexb,
                &MuxFrame::new(
                    ChannelId::VideoPrimary,
                    FrameFlags::KEYFRAME,
                    4_000_000,
                    idr2,
                )
                .unwrap(),
                None,
            )
            .unwrap();
        for i in 1..6u64 {
            let p = sample_gen.generate_p_frame_annexb();
            recorder
                .ingest_mux_frame(
                    VideoCodec::H264Annexb,
                    &MuxFrame::new(
                        ChannelId::VideoPrimary,
                        FrameFlags::NONE,
                        4_000_000 + i * 33_333,
                        p,
                    )
                    .unwrap(),
                    None,
                )
                .unwrap();
        }

        let out_dir = test_tmp_dir("privacy-split");
        let export = recorder.export_split_clips(&out_dir, None, None).unwrap();

        assert_eq!(export.clip_paths.len(), 2);
        assert_eq!(export.timeline.total_exported_clips, 2);
        assert_eq!(export.timeline.total_redacted_intervals, 1);
        assert_eq!(export.timeline.clips[0].filename, "clip_01.mp4");
        assert_eq!(export.timeline.clips[1].filename, "clip_02.mp4");
        assert_eq!(
            export.timeline.redacted_intervals[0].start_pts_us,
            2_000_000
        );
        assert_eq!(export.timeline.redacted_intervals[0].end_pts_us, 4_000_000);
        assert_eq!(
            export.timeline.redacted_intervals[0].reason,
            "lockscreen_pin"
        );
        assert!(export.timeline_path.is_file());

        // Validate redaction_timeline.json parses back cleanly.
        let raw_json = fs::read_to_string(&export.timeline_path).unwrap();
        let reparsed: RedactionTimeline = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(reparsed, export.timeline);

        // Validate BOTH clip_01.mp4 and clip_02.mp4 decode 100% cleanly via real ffmpeg & ffprobe!
        for clip_path in &export.clip_paths {
            let ffmpeg_out = Command::new("ffmpeg")
                .args(["-v", "error", "-i"])
                .arg(clip_path)
                .args(["-f", "null", "-"])
                .output()
                .expect("ffmpeg must be available");
            assert!(
                ffmpeg_out.status.success() && ffmpeg_out.stderr.is_empty(),
                "ffmpeg failed for {:?}: {}",
                clip_path,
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
                .arg(clip_path)
                .output()
                .expect("ffprobe must be available");
            assert!(probe_out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&probe_out.stdout).trim(),
                "h264,96,64,6"
            );
        }

        let _ = fs::remove_file(&export.timeline_path);
        for p in &export.clip_paths {
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_dir(&out_dir);
    }
}
