//! One-click dual-directory forensic bundler with 18-category redaction, dual `SHA256SUMS`,
//! pure-Rust verification, and LRU disk quota cleanup.
//!
//! Directory layout under `$UNIODECK_STATE_DIR/bundles/<bundle_id>/` (never `/tmp` or `/dev/shm`):
//! - `raw_private/` (`chmod 0700` dir, `chmod 0600` files) + `raw_private/SHA256SUMS`
//! - `redacted_shareable/` (redacted logs, privacy-split MP4 clips, `redaction_timeline.json`,
//!   redacted UI tree, telemetry CSV, redaction stats JSON)
//! - `SUMMARY.md` (Chinese forensic summary: substate timeline, crash `+delta`, AVC delta,
//!   privacy intervals, and non-`FLAG_SECURE` manual review reminder)
//! - `SHA256SUMS` (outer checksum file covering ONLY `SUMMARY.md` and `redacted_shareable/`)

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uniodeck_media::PrivacySplitExportResult;
use uniodeck_proto::TelemetrySnapshot;
use uuid::Uuid;

use crate::anomaly_logs::{AvcDeltaReport, CrashDeltaReport};
use crate::log_aggregator::{AggregatedLogEntry, create_file_0600, ensure_dir_0700};
use crate::physical_display_health::PhysicalDisplayHealthSnapshot;
use crate::redactor::{RedactionCategory, RedactionStats, Redactor, is_forbidden_path};

/// Default LRU bundle retention count.
pub const DEFAULT_MAX_BUNDLES: usize = 32;

/// Default LRU bundle directory disk budget (`2 GiB`).
pub const DEFAULT_MAX_BUNDLES_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Errors returned during forensic bundling, verification, or quota cleanup.
#[derive(Debug, Error)]
pub enum ForensicError {
    #[error("refusing to write forensic bundle into memory-backed or unsafe path '{0}'")]
    UnsafeOutputDirectory(PathBuf),

    #[error("forbidden or unsafe relative asset path '{0}'")]
    ForbiddenAssetPath(String),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("malformed SHA256SUMS line {line_no}: '{content}'")]
    MalformedSha256Line { line_no: usize, content: String },

    #[error("permission check failed for '{path}': expected 0o{expected:04o}, got 0o{actual:04o}")]
    PermissionViolation {
        path: PathBuf,
        expected: u32,
        actual: u32,
    },
}

/// Recorded device substate transition for `SUMMARY.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubstateTimelineEvent {
    pub wall_ms: u64,
    pub from_state: String,
    pub to_state: String,
    pub reason: Option<String>,
}

/// Privacy blanked interval recorded in `redaction_timeline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyBlankInterval {
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub start_wall_ms: u64,
    pub end_wall_ms: u64,
    pub reason: String,
}

/// Single privacy-split media clip to place inside `redacted_shareable/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaClipArtifact {
    /// Clean filename such as `clip_01.mp4`.
    pub filename: String,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub bytes: Vec<u8>,
}

/// Metadata entry written into `redaction_timeline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineClipEntry {
    pub filename: String,
    pub start_pts_us: u64,
    pub end_pts_us: u64,
    pub size_bytes: usize,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindow {
    pub start_mono_us: u64,
    pub end_mono_us: u64,
    pub end_wall_ms: u64,
}
impl CaptureWindow {
    pub fn new(seconds: u32, end_mono_us: u64, end_wall_ms: u64) -> Self {
        Self {
            start_mono_us: end_mono_us.saturating_sub(u64::from(seconds) * 1_000_000),
            end_mono_us,
            end_wall_ms,
        }
    }
    pub fn contains(&self, stamp: u64) -> bool {
        (self.start_mono_us..=self.end_mono_us).contains(&stamp)
    }
    fn estimate_wall(&self, stamp: u64) -> u64 {
        self.end_wall_ms
            .saturating_sub(self.end_mono_us.saturating_sub(stamp) / 1000)
    }
}

/// Structured `redaction_timeline.json` emitted inside `redacted_shareable/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactionTimelineDoc {
    pub bundle_id: String,
    pub device_id: String,
    pub window_sec: u32,
    #[serde(default)]
    pub capture_window: CaptureWindow,
    #[serde(default)]
    pub media_status: String,
    #[serde(default)]
    pub pstore_status: String,
    pub media_error: Option<String>,
    pub actual_coverage_sec: f64,
    pub atomic_privacy_blank: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_empty_reason: Option<String>,
    pub privacy_intervals: Vec<PrivacyBlankInterval>,
    pub clips: Vec<TimelineClipEntry>,
}

/// Timestamped telemetry sample for `telemetry.csv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryRecord {
    pub pts_us: u64,
    pub wall_ms: u64,
    pub snapshot: TelemetrySnapshot,
}

/// Extra raw text artifact written exclusively into `raw_private/` (and optionally redacted into
/// `redacted_shareable/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraTextArtifact {
    pub filename: String,
    pub raw_content: String,
    pub include_redacted_copy: bool,
}

/// Desensitized L3 host optical loopback summary archived in forensic bundles when available.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicalOpticalForensicSummary {
    pub verdict: String,
    pub physical_anomaly_detected: bool,
    pub calibrated: bool,
    pub camera_name: String,
    pub camera_backend: String,
    pub norm_ssim: f64,
    pub edge_ncc: f64,
    pub dhash_hamming: u8,
    pub physical_mean_luma: f64,
    pub physical_frozen: bool,
    pub temporal_mad: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reprojection_error_px: Option<f64>,
    pub captured_at_ms: u64,
    pub reason: String,
}

/// Complete input payload for [`ForensicBundler::create_bundle`].
#[derive(Debug, Clone)]
pub struct ForensicBundleRequest {
    pub device_id: String,
    /// Optional raw hardware serial of a physical device to explicitly scrub from `bundle_id`,
    /// `SUMMARY.md`, `redaction_timeline.json`, and all `redacted_shareable/` artifacts.
    pub device_serial: Option<String>,
    pub reason: String,
    pub window_sec: u32,
    pub capture_window: CaptureWindow,
    pub media_status: String,
    pub pstore_status: String,
    pub media_error: Option<String>,
    pub actual_coverage_sec: f64,
    pub atomic_privacy_blank: bool,
    pub substate_timeline: Vec<SubstateTimelineEvent>,
    pub logs: Vec<AggregatedLogEntry>,
    pub telemetry: Vec<TelemetryRecord>,
    pub ui_tree_json: Option<serde_json::Value>,
    pub ui_tree_privacy_blanked: bool,
    pub media_clips: Vec<MediaClipArtifact>,
    pub privacy_intervals: Vec<PrivacyBlankInterval>,
    pub ring_empty_reason: Option<String>,
    pub crash_delta: CrashDeltaReport,
    pub avc_delta: AvcDeltaReport,
    pub physical_display_health: Option<PhysicalDisplayHealthSnapshot>,
    pub physical_optical_summary: Option<PhysicalOpticalForensicSummary>,
    /// Key last-boot Pstore (`ramoops`) diagnostic snippets archived in `SUMMARY.md` and
    /// `pstore_boot_redacted.log` even when boot happened earlier than the 60s log window.
    pub pstore_snippets: Vec<String>,
    pub extra_text_artifacts: Vec<ExtraTextArtifact>,
}

impl ForensicBundleRequest {
    /// Creates a minimal request skeleton for a device and trigger reason.
    #[must_use]
    pub fn minimal(device_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            device_serial: None,
            reason: reason.into(),
            window_sec: 60,
            capture_window: Default::default(),
            media_status: "unknown".into(),
            pstore_status: "unknown".into(),
            media_error: None,
            actual_coverage_sec: 0.0,
            atomic_privacy_blank: false,
            substate_timeline: Vec::new(),
            logs: Vec::new(),
            telemetry: Vec::new(),
            ui_tree_json: None,
            ui_tree_privacy_blanked: false,
            media_clips: Vec::new(),
            privacy_intervals: Vec::new(),
            ring_empty_reason: None,
            crash_delta: CrashDeltaReport::default(),
            avc_delta: AvcDeltaReport::default(),
            physical_display_health: None,
            physical_optical_summary: None,
            pstore_snippets: Vec::new(),
            extra_text_artifacts: Vec::new(),
        }
    }

    pub fn finish_media(&mut self, attached: Result<(), &'static str>, enabled: bool) {
        self.media_status = if let Err(code) = attached {
            self.media_clips.clear();
            self.actual_coverage_sec = 0.0;
            self.media_error = Some(code.into());
            self.ring_empty_reason = Some(code.into());
            "failed"
        } else if !self.media_clips.is_empty() {
            "complete"
        } else if !self.privacy_intervals.is_empty() {
            "redacted"
        } else if !enabled {
            "disabled"
        } else {
            "empty"
        }
        .into();
    }

    /// Attaches privacy-split MP4 clips and redaction intervals produced by
    /// `uniodeck_media::PrivacyAwareRingRecorder::export_split_clips` directly into this bundle request.
    pub fn attach_media_split_export(
        &mut self,
        export: &PrivacySplitExportResult,
    ) -> Result<(), ForensicError> {
        self.atomic_privacy_blank = export.timeline.atomic_privacy_blank;
        self.actual_coverage_sec = export
            .timeline
            .clips
            .iter()
            .map(|c| c.end_pts_us.saturating_sub(c.start_pts_us) as f64 / 1_000_000.0)
            .sum();
        for (meta, path) in export.timeline.clips.iter().zip(export.clip_paths.iter()) {
            validate_safe_single_filename(&meta.filename)?;
            let bytes = fs::read(path).map_err(|source| ForensicError::Io {
                path: path.clone(),
                source,
            })?;
            self.media_clips.push(MediaClipArtifact {
                filename: meta.filename.clone(),
                start_pts_us: meta.start_pts_us,
                end_pts_us: meta.end_pts_us,
                bytes,
            });
        }
        for iv in &export.timeline.redacted_intervals {
            self.privacy_intervals.push(PrivacyBlankInterval {
                start_pts_us: iv.start_pts_us,
                end_pts_us: iv.end_pts_us,
                start_wall_ms: self.capture_window.estimate_wall(iv.start_pts_us),
                end_wall_ms: self.capture_window.estimate_wall(iv.end_pts_us),
                reason: iv.reason.clone(),
            });
        }
        Ok(())
    }
}

/// Output paths and integrity metadata returned after creating a forensic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundleOutput {
    pub bundle_id: String,
    pub created_at_ms: u64,
    pub bundle_dir: PathBuf,
    pub raw_private_dir: PathBuf,
    pub raw_private_sha256sums_path: PathBuf,
    pub shareable_dir: PathBuf,
    pub summary_path: PathBuf,
    pub sha256sums_path: PathBuf,
    pub outer_sha256sums_hash: String,
    pub privacy_blanked_intervals: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_empty_reason: Option<String>,
    pub redaction_stats: RedactionStats,
}

/// Verification report returned by [`verify_sha256sums`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256VerifyReport {
    pub total_entries: usize,
    pub verified_entries: usize,
    pub missing_files: Vec<String>,
    pub mismatched_files: Vec<String>,
    pub listed_paths: Vec<String>,
    pub ok: bool,
}

/// LRU quota configuration for `$UNIODECK_STATE_DIR/bundles/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleQuotaPolicy {
    pub max_bundles: usize,
    pub max_total_bytes: u64,
}

impl Default for BundleQuotaPolicy {
    fn default() -> Self {
        Self {
            max_bundles: DEFAULT_MAX_BUNDLES,
            max_total_bytes: DEFAULT_MAX_BUNDLES_BYTES,
        }
    }
}

/// Summary of directories pruned during [`enforce_bundles_quota`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaCleanupReport {
    pub removed_bundles: Vec<String>,
    pub freed_bytes: u64,
    pub remaining_bundles: usize,
    pub remaining_bytes: u64,
}

/// One-click dual-directory forensic bundler.
#[derive(Debug, Clone)]
pub struct ForensicBundler {
    bundles_root: PathBuf,
    redactor: Redactor,
    quota_policy: Option<BundleQuotaPolicy>,
}

impl ForensicBundler {
    /// Creates a bundler rooted at `<state_dir>/bundles/`.
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self, ForensicError> {
        let bundles_root = state_dir.as_ref().join("bundles");
        validate_safe_output_dir(&bundles_root)?;
        Ok(Self {
            bundles_root,
            redactor: Redactor::new(),
            quota_policy: Some(BundleQuotaPolicy::default()),
        })
    }

    /// Configures or disables automatic LRU quota enforcement after creating each bundle.
    #[must_use]
    pub fn with_quota_policy(mut self, policy: Option<BundleQuotaPolicy>) -> Self {
        self.quota_policy = policy;
        self
    }

    /// Returns the root directory under which bundles are written.
    #[must_use]
    pub fn bundles_root(&self) -> &Path {
        &self.bundles_root
    }

    /// Builds a complete dual-directory forensic bundle and writes both `raw_private/SHA256SUMS`
    /// and outer `SHA256SUMS` (covering only `SUMMARY.md` and `redacted_shareable/`).
    pub fn create_bundle(
        &self,
        req: &ForensicBundleRequest,
    ) -> Result<ForensicBundleOutput, ForensicError> {
        validate_safe_output_dir(&self.bundles_root)?;
        fs::create_dir_all(&self.bundles_root).map_err(|source| ForensicError::Io {
            path: self.bundles_root.clone(),
            source,
        })?;

        let created_at_ms = now_epoch_ms();
        let dt: DateTime<Utc> =
            DateTime::from_timestamp_millis(i64::try_from(created_at_ms).unwrap_or(0))
                .unwrap_or_else(Utc::now);
        let short_id = Uuid::new_v4().simple().to_string();
        let known_serial = req
            .device_serial
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() >= 6);
        let safe_dev = if known_serial.is_some_and(|s| req.device_id.contains(s)) {
            "device".to_owned()
        } else {
            sanitize_id_component(&req.device_id)
        };
        let bundle_id = format!(
            "bundle_{}_{}_{}",
            safe_dev,
            dt.format("%Y%m%d_%H%M%S"),
            &short_id[..8]
        );

        let bundle_dir = self.bundles_root.join(&bundle_id);
        let raw_private_dir = bundle_dir.join("raw_private");
        let shareable_dir = bundle_dir.join("redacted_shareable");

        fs::create_dir(&bundle_dir).map_err(|source| ForensicError::Io {
            path: bundle_dir.clone(),
            source,
        })?;
        ensure_dir_0700(&raw_private_dir).map_err(|source| ForensicError::Io {
            path: raw_private_dir.clone(),
            source,
        })?;
        fs::create_dir(&shareable_dir).map_err(|source| ForensicError::Io {
            path: shareable_dir.clone(),
            source,
        })?;

        let mut total_stats = RedactionStats::default();
        let mut raw_hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut outer_hashes: BTreeMap<String, String> = BTreeMap::new();

        // 1. Logs (raw -> raw_private/0600, redacted -> redacted_shareable/)
        let mut raw_plain = String::new();
        let mut raw_jsonl = String::new();
        for entry in &req.logs {
            raw_plain.push_str(&entry.format_plain_line());
            raw_plain.push('\n');
            raw_jsonl.push_str(&serde_json::to_string(entry)?);
            raw_jsonl.push('\n');
        }
        write_raw_and_hash(
            &raw_private_dir,
            "raw_logs.log",
            raw_plain.as_bytes(),
            &mut raw_hashes,
        )?;
        write_raw_and_hash(
            &raw_private_dir,
            "raw_logs.jsonl",
            raw_jsonl.as_bytes(),
            &mut raw_hashes,
        )?;

        let (redacted_logs, log_stats) = self.redactor.redact_str(&raw_plain);
        total_stats.merge(&log_stats);
        let redacted_logs = scrub_known_serial(&redacted_logs, known_serial, &mut total_stats);
        write_shareable_and_hash(
            &bundle_dir,
            "redacted_shareable/logs_redacted.log",
            redacted_logs.as_bytes(),
            &mut outer_hashes,
        )?;

        // 2. Telemetry CSV (both raw_private and redacted_shareable; numeric only, zero PII)
        let telemetry_csv = render_telemetry_csv(&req.telemetry);
        write_raw_and_hash(
            &raw_private_dir,
            "telemetry_raw.csv",
            telemetry_csv.as_bytes(),
            &mut raw_hashes,
        )?;
        write_shareable_and_hash(
            &bundle_dir,
            "redacted_shareable/telemetry.csv",
            telemetry_csv.as_bytes(),
            &mut outer_hashes,
        )?;

        // 3. UI Tree JSON (raw_private + redacted_shareable, blanked if privacy active)
        if let Some(ref tree) = req.ui_tree_json {
            let raw_tree_bytes = serde_json::to_vec_pretty(tree)?;
            write_raw_and_hash(
                &raw_private_dir,
                "ui_tree_raw.json",
                &raw_tree_bytes,
                &mut raw_hashes,
            )?;

            let shareable_tree = if req.ui_tree_privacy_blanked {
                serde_json::json!({
                    "privacy_blanked": true,
                    "reason": "UI tree suppressed during privacy-protected interval",
                    "nodes": []
                })
            } else {
                let (mut clean_tree, tree_stats) = self.redactor.redact_json_value(tree);
                total_stats.merge(&tree_stats);
                scrub_known_serial_json(&mut clean_tree, known_serial, &mut total_stats);
                clean_tree
            };
            let shareable_tree_bytes = serde_json::to_vec_pretty(&shareable_tree)?;
            write_shareable_and_hash(
                &bundle_dir,
                "redacted_shareable/ui_tree_redacted.json",
                &shareable_tree_bytes,
                &mut outer_hashes,
            )?;
        }

        // 4. Privacy-split media clips & `redaction_timeline.json`
        let mut timeline_clips = Vec::with_capacity(req.media_clips.len());
        for clip in &req.media_clips {
            validate_safe_single_filename(&clip.filename)?;
            let rel = format!("redacted_shareable/{}", clip.filename);
            let sha = write_shareable_and_hash(&bundle_dir, &rel, &clip.bytes, &mut outer_hashes)?;
            timeline_clips.push(TimelineClipEntry {
                filename: clip.filename.clone(),
                start_pts_us: clip.start_pts_us,
                end_pts_us: clip.end_pts_us,
                size_bytes: clip.bytes.len(),
                sha256_hex: sha,
            });
        }

        let ring_empty_reason = if req.media_clips.is_empty() {
            let raw_reason = req.ring_empty_reason.as_deref().unwrap_or(
                "当前窗口无已编码视频帧（常见于持续息屏、未开启画面推流或非原子隐私默认关闭后台环录，并非编码器或文件损坏）",
            );
            let (clean, st) = self.redactor.redact_str(raw_reason);
            total_stats.merge(&st);
            let clean = scrub_known_serial(&clean, known_serial, &mut total_stats);
            Some(clean)
        } else {
            None
        };

        let shareable_device_id =
            scrub_known_serial(&req.device_id, known_serial, &mut total_stats);
        let timeline_doc = RedactionTimelineDoc {
            bundle_id: bundle_id.clone(),
            device_id: shareable_device_id.clone(),
            window_sec: req.window_sec,
            capture_window: req.capture_window,
            media_status: req.media_status.clone(),
            pstore_status: req.pstore_status.clone(),
            media_error: req.media_error.clone(),
            actual_coverage_sec: req.actual_coverage_sec,
            atomic_privacy_blank: req.atomic_privacy_blank,
            ring_empty_reason: ring_empty_reason.clone(),
            privacy_intervals: req.privacy_intervals.clone(),
            clips: timeline_clips,
        };
        let timeline_bytes = serde_json::to_vec_pretty(&timeline_doc)?;
        write_shareable_and_hash(
            &bundle_dir,
            "redacted_shareable/redaction_timeline.json",
            &timeline_bytes,
            &mut outer_hashes,
        )?;

        // 5. Optional physical display health probe report (raw_private + redacted_shareable)
        if let Some(ref health) = req.physical_display_health {
            let raw_health = serde_json::to_vec_pretty(health)?;
            write_raw_and_hash(
                &raw_private_dir,
                "physical_display_health.json",
                &raw_health,
                &mut raw_hashes,
            )?;
            let health_val = serde_json::to_value(health)?;
            let (mut clean_health, health_stats) = self.redactor.redact_json_value(&health_val);
            total_stats.merge(&health_stats);
            scrub_known_serial_json(&mut clean_health, known_serial, &mut total_stats);
            let shareable_health = serde_json::to_vec_pretty(&clean_health)?;
            write_shareable_and_hash(
                &bundle_dir,
                "redacted_shareable/physical_display_health.json",
                &shareable_health,
                &mut outer_hashes,
            )?;
        }

        // 5b. Optional L3 host optical loopback summary (raw_private + redacted_shareable)
        if let Some(ref optical) = req.physical_optical_summary {
            let raw_opt = serde_json::to_vec_pretty(optical)?;
            write_raw_and_hash(
                &raw_private_dir,
                "physical_optical_loopback.json",
                &raw_opt,
                &mut raw_hashes,
            )?;
            let opt_val = serde_json::to_value(optical)?;
            let (mut clean_opt, opt_stats) = self.redactor.redact_json_value(&opt_val);
            total_stats.merge(&opt_stats);
            scrub_known_serial_json(&mut clean_opt, known_serial, &mut total_stats);
            let shareable_opt = serde_json::to_vec_pretty(&clean_opt)?;
            write_shareable_and_hash(
                &bundle_dir,
                "redacted_shareable/physical_optical_loopback.json",
                &shareable_opt,
                &mut outer_hashes,
            )?;
        }

        // 5c. Optional Pstore last-boot diagnostic snippets (from `req.pstore_snippets`)
        let mut raw_pstore_lines: Vec<String> = Vec::new();
        for line in &req.pstore_snippets {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !raw_pstore_lines.iter().any(|existing| existing == trimmed) {
                raw_pstore_lines.push(trimmed.to_owned());
            }
        }
        let mut redacted_pstore_lines: Vec<String> = Vec::new();
        if !raw_pstore_lines.is_empty() {
            let raw_pstore_blob = format!("{}\n", raw_pstore_lines.join("\n"));
            write_raw_and_hash(
                &raw_private_dir,
                "pstore_boot.log",
                raw_pstore_blob.as_bytes(),
                &mut raw_hashes,
            )?;
            let (clean_pstore, pstore_stats) = self.redactor.redact_str(&raw_pstore_blob);
            total_stats.merge(&pstore_stats);
            let clean_pstore = scrub_known_serial(&clean_pstore, known_serial, &mut total_stats);
            write_shareable_and_hash(
                &bundle_dir,
                "redacted_shareable/pstore_boot_redacted.log",
                clean_pstore.as_bytes(),
                &mut outer_hashes,
            )?;
            redacted_pstore_lines = clean_pstore
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }

        // 6. Optional extra text artifacts
        for extra in &req.extra_text_artifacts {
            validate_safe_single_filename(&extra.filename)?;
            write_raw_and_hash(
                &raw_private_dir,
                &extra.filename,
                extra.raw_content.as_bytes(),
                &mut raw_hashes,
            )?;
            if extra.include_redacted_copy {
                let (clean, st) = self.redactor.redact_str(&extra.raw_content);
                total_stats.merge(&st);
                let clean = scrub_known_serial(&clean, known_serial, &mut total_stats);
                let rel = format!("redacted_shareable/{}", extra.filename);
                write_shareable_and_hash(&bundle_dir, &rel, clean.as_bytes(), &mut outer_hashes)?;
            }
        }

        // 6. Redaction stats summary JSON inside redacted_shareable/
        let stats_bytes = serde_json::to_vec_pretty(&total_stats)?;
        write_shareable_and_hash(
            &bundle_dir,
            "redacted_shareable/redaction_stats.json",
            &stats_bytes,
            &mut outer_hashes,
        )?;

        // 7. Chinese SUMMARY.md (sanitized reason + timeline + crash delta + AVC + privacy reminders)
        let (clean_reason, reason_stats) = self.redactor.redact_str(&req.reason);
        total_stats.merge(&reason_stats);
        let clean_reason = scrub_known_serial(&clean_reason, known_serial, &mut total_stats);
        let summary_md = render_summary_markdown(
            &bundle_id,
            &shareable_device_id,
            created_at_ms,
            &clean_reason,
            req,
            ring_empty_reason.as_deref(),
            &redacted_pstore_lines,
            &total_stats,
        );
        let summary_md = scrub_known_serial(&summary_md, known_serial, &mut total_stats);
        let summary_path = bundle_dir.join("SUMMARY.md");
        write_shareable_and_hash(
            &bundle_dir,
            "SUMMARY.md",
            summary_md.as_bytes(),
            &mut outer_hashes,
        )?;

        // 8. Inner `raw_private/SHA256SUMS` (0600, covering only raw_private files)
        let raw_private_sha256sums_path = raw_private_dir.join("SHA256SUMS");
        let raw_sums_text = format_sha256sums(&raw_hashes);
        {
            let mut f = create_file_0600(&raw_private_sha256sums_path).map_err(|source| {
                ForensicError::Io {
                    path: raw_private_sha256sums_path.clone(),
                    source,
                }
            })?;
            f.write_all(raw_sums_text.as_bytes())
                .and_then(|()| f.flush())
                .map_err(|source| ForensicError::Io {
                    path: raw_private_sha256sums_path.clone(),
                    source,
                })?;
        }

        // 9. Outer `SHA256SUMS` (covering ONLY `SUMMARY.md` and `redacted_shareable/`)
        let sha256sums_path = bundle_dir.join("SHA256SUMS");
        let outer_sums_text = format_sha256sums(&outer_hashes);
        write_new_file_nofollow(&sha256sums_path, outer_sums_text.as_bytes())?;
        let outer_sha256sums_hash = sha256_hex(outer_sums_text.as_bytes());

        // Enforce strict Unix permissions on raw_private/ after all writes.
        ensure_dir_0700(&raw_private_dir).map_err(|source| ForensicError::Io {
            path: raw_private_dir.clone(),
            source,
        })?;

        if let Some(policy) = self.quota_policy {
            let _ = enforce_bundles_quota(&self.bundles_root, policy, Some(&bundle_id));
        }

        Ok(ForensicBundleOutput {
            bundle_id,
            created_at_ms,
            bundle_dir,
            raw_private_dir,
            raw_private_sha256sums_path,
            shareable_dir,
            summary_path,
            sha256sums_path,
            outer_sha256sums_hash,
            privacy_blanked_intervals: req.privacy_intervals.len(),
            ring_empty_reason,
            redaction_stats: total_stats,
        })
    }
}

/// Pure-Rust standalone verifier for GNU coreutils-compatible `SHA256SUMS` manifests.
///
/// Uses `symlink_metadata` + `O_NOFOLLOW` to explicitly reject any symlinked manifest, intermediate
/// directory, or target file inside the bundle.
pub fn verify_sha256sums(
    root_dir: &Path,
    sums_path: &Path,
) -> Result<Sha256VerifyReport, ForensicError> {
    let sums_meta = fs::symlink_metadata(sums_path).map_err(|source| ForensicError::Io {
        path: sums_path.to_path_buf(),
        source,
    })?;
    if sums_meta.file_type().is_symlink() || !sums_meta.is_file() {
        return Err(ForensicError::ForbiddenAssetPath(format!(
            "SHA256SUMS path '{}' must be a regular non-symlink file",
            sums_path.display()
        )));
    }
    let text = read_regular_text_nofollow(sums_path)?;

    let mut total_entries = 0usize;
    let mut verified_entries = 0usize;
    let mut missing_files = Vec::new();
    let mut mismatched_files = Vec::new();
    let mut listed_paths = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hex, rel_path)) = parse_sha256sum_line(trimmed) else {
            return Err(ForensicError::MalformedSha256Line {
                line_no: idx + 1,
                content: raw_line.to_owned(),
            });
        };
        validate_safe_rel_path(rel_path)?;
        total_entries += 1;
        listed_paths.push(rel_path.to_owned());

        // Inspect every component from `root_dir` downwards via `symlink_metadata` to block symlinks.
        let mut cur = root_dir.to_path_buf();
        let mut missing = false;
        let comps: Vec<Component<'_>> = Path::new(rel_path).components().collect();
        for (c_idx, comp) in comps.iter().enumerate() {
            cur.push(comp.as_os_str());
            let meta = match fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing = true;
                    break;
                }
                Err(source) => {
                    return Err(ForensicError::Io { path: cur, source });
                }
            };
            if meta.file_type().is_symlink() {
                return Err(ForensicError::ForbiddenAssetPath(format!(
                    "symlink forbidden in forensic bundle path '{rel_path}'"
                )));
            }
            let is_last = c_idx + 1 == comps.len();
            if is_last && !meta.is_file() {
                missing = true;
                break;
            }
            if !is_last && !meta.is_dir() {
                missing = true;
                break;
            }
        }
        if missing {
            missing_files.push(rel_path.to_owned());
            continue;
        }

        let actual_hex = sha256_file_hex(&cur)?;
        if actual_hex.eq_ignore_ascii_case(expected_hex) {
            verified_entries += 1;
        } else {
            mismatched_files.push(rel_path.to_owned());
        }
    }

    let ok = total_entries > 0 && missing_files.is_empty() && mismatched_files.is_empty();
    Ok(Sha256VerifyReport {
        total_entries,
        verified_entries,
        missing_files,
        mismatched_files,
        listed_paths,
        ok,
    })
}

/// Verifies a full bundle: outer `SHA256SUMS` (asserting zero `raw_private/` references),
/// inner `raw_private/SHA256SUMS`, zero symlinks via `symlink_metadata`, and Unix `0700`/`0600`
/// permissions on `raw_private/`.
pub fn verify_forensic_bundle(
    bundle_dir: &Path,
) -> Result<(Sha256VerifyReport, Sha256VerifyReport), ForensicError> {
    let root_meta = fs::symlink_metadata(bundle_dir).map_err(|source| ForensicError::Io {
        path: bundle_dir.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(ForensicError::ForbiddenAssetPath(format!(
            "bundle directory '{}' must be a regular non-symlink directory",
            bundle_dir.display()
        )));
    }

    let outer = verify_sha256sums(bundle_dir, &bundle_dir.join("SHA256SUMS"))?;
    for listed in &outer.listed_paths {
        if listed.starts_with("raw_private/") || listed == "raw_private" {
            return Err(ForensicError::ForbiddenAssetPath(format!(
                "outer SHA256SUMS must never include raw_private entry '{listed}'"
            )));
        }
    }

    let raw_dir = bundle_dir.join("raw_private");
    let dir_meta = fs::symlink_metadata(&raw_dir).map_err(|source| ForensicError::Io {
        path: raw_dir.clone(),
        source,
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(ForensicError::ForbiddenAssetPath(format!(
            "raw_private path '{}' must be a regular non-symlink directory",
            raw_dir.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = dir_meta.permissions().mode() & 0o777;
        if dir_mode != 0o700 {
            return Err(ForensicError::PermissionViolation {
                path: raw_dir,
                expected: 0o700,
                actual: dir_mode,
            });
        }
    }

    for entry in fs::read_dir(&raw_dir).map_err(|source| ForensicError::Io {
        path: raw_dir.clone(),
        source,
    })? {
        let entry = entry.map_err(|source| ForensicError::Io {
            path: raw_dir.clone(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| ForensicError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(ForensicError::ForbiddenAssetPath(format!(
                "symlink forbidden inside raw_private: '{}'",
                path.display()
            )));
        }
        #[cfg(unix)]
        if meta.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let fmode = meta.permissions().mode() & 0o777;
            if fmode != 0o600 {
                return Err(ForensicError::PermissionViolation {
                    path,
                    expected: 0o600,
                    actual: fmode,
                });
            }
        }
    }

    // Also reject any stray symlinks under `redacted_shareable/`.
    let shareable_dir = bundle_dir.join("redacted_shareable");
    if let Ok(sh_meta) = fs::symlink_metadata(&shareable_dir) {
        if sh_meta.file_type().is_symlink() {
            return Err(ForensicError::ForbiddenAssetPath(format!(
                "symlink forbidden at '{}'",
                shareable_dir.display()
            )));
        }
        if sh_meta.is_dir() {
            for entry in fs::read_dir(&shareable_dir).map_err(|source| ForensicError::Io {
                path: shareable_dir.clone(),
                source,
            })? {
                let entry = entry.map_err(|source| ForensicError::Io {
                    path: shareable_dir.clone(),
                    source,
                })?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p).map_err(|source| ForensicError::Io {
                    path: p.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(ForensicError::ForbiddenAssetPath(format!(
                        "symlink forbidden inside redacted_shareable: '{}'",
                        p.display()
                    )));
                }
            }
        }
    }

    let inner = verify_sha256sums(&raw_dir, &raw_dir.join("SHA256SUMS"))?;
    Ok((outer, inner))
}

/// Prunes oldest bundle directories under `bundles_root` (LRU by mtime) until both count and
/// byte quotas are satisfied, never deleting `protected_bundle_id`.
pub fn enforce_bundles_quota(
    bundles_root: &Path,
    policy: BundleQuotaPolicy,
    protected_bundle_id: Option<&str>,
) -> Result<QuotaCleanupReport, ForensicError> {
    validate_safe_output_dir(bundles_root)?;
    if !bundles_root.is_dir() {
        return Ok(QuotaCleanupReport::default());
    }

    struct BundleStat {
        name: String,
        path: PathBuf,
        mtime: SystemTime,
        bytes: u64,
    }

    let mut items = Vec::new();
    let mut total_bytes = 0u64;

    for entry in fs::read_dir(bundles_root).map_err(|source| ForensicError::Io {
        path: bundles_root.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| ForensicError::Io {
            path: bundles_root.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let bytes = dir_size_bytes(&path);
        total_bytes = total_bytes.saturating_add(bytes);
        items.push(BundleStat {
            name,
            path,
            mtime,
            bytes,
        });
    }

    // Oldest first (LRU eviction order), tie-broken deterministically by name.
    items.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.name.cmp(&b.name)));

    let mut remaining_bundles = items.len();
    let mut remaining_bytes = total_bytes;
    let mut removed_bundles = Vec::new();
    let mut freed_bytes = 0u64;

    for item in items {
        if remaining_bundles <= policy.max_bundles && remaining_bytes <= policy.max_total_bytes {
            break;
        }
        if protected_bundle_id.is_some_and(|p| p == item.name) {
            continue;
        }
        if fs::remove_dir_all(&item.path).is_ok() {
            remaining_bundles = remaining_bundles.saturating_sub(1);
            remaining_bytes = remaining_bytes.saturating_sub(item.bytes);
            freed_bytes = freed_bytes.saturating_add(item.bytes);
            removed_bundles.push(item.name);
        }
    }

    Ok(QuotaCleanupReport {
        removed_bundles,
        freed_bytes,
        remaining_bundles,
        remaining_bytes,
    })
}

fn render_telemetry_csv(records: &[TelemetryRecord]) -> String {
    let mut out = String::from(
        "pts_us,wall_ms,battery_mv,current_ua,temp_c,soc_pct,dpms_flags,brightness_primary,fps_primary,fps_secondary,pd_mv,pd_ma,dropped_frames_total\n",
    );
    for r in records {
        let s = &r.snapshot;
        out.push_str(&format!(
            "{},{},{},{},{:.1},{},{},{},{:.1},{:.1},{},{},{}\n",
            r.pts_us,
            r.wall_ms,
            s.battery_mv,
            s.current_ua,
            s.temp_celsius(),
            s.soc_pct,
            s.dpms_flags,
            s.brightness_primary,
            f32::from(s.fps_x10_primary) / 10.0,
            f32::from(s.fps_x10_secondary) / 10.0,
            s.pd_mv,
            s.pd_ma,
            s.dropped_frames_total
        ));
    }
    out
}

fn scrub_known_serial(input: &str, serial: Option<&str>, stats: &mut RedactionStats) -> String {
    let Some(s) = serial.filter(|v| v.len() >= 6) else {
        return input.to_owned();
    };
    let mut hits = 0u64;
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(s) {
        out.push_str(&rest[..pos]);
        out.push_str(RedactionCategory::SerialSn.tag());
        rest = &rest[pos + s.len()..];
        hits = hits.saturating_add(1);
    }
    if hits == 0 {
        return input.to_owned();
    }
    out.push_str(rest);
    for _ in 0..hits {
        stats.record(RedactionCategory::SerialSn);
    }
    out
}

fn scrub_known_serial_json(
    value: &mut serde_json::Value,
    serial: Option<&str>,
    stats: &mut RedactionStats,
) {
    let Some(s) = serial.filter(|v| v.len() >= 6) else {
        return;
    };
    match value {
        serde_json::Value::String(text) => {
            if text.contains(s) {
                *text = scrub_known_serial(text, Some(s), stats);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_known_serial_json(item, Some(s), stats);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                scrub_known_serial_json(val, Some(s), stats);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn render_summary_markdown(
    bundle_id: &str,
    shareable_device_id: &str,
    created_at_ms: u64,
    clean_reason: &str,
    req: &ForensicBundleRequest,
    ring_empty_reason: Option<&str>,
    redacted_pstore_lines: &[String],
    stats: &RedactionStats,
) -> String {
    let mut md = String::new();
    md.push_str("# UnioDeck 故障取证摘要 (SUMMARY)\n\n");
    md.push_str(&format!(
        "- 媒体状态 {} {} / Pstore {} / 日志 {} / 遥测 {}\n",
        req.media_status,
        req.media_error.as_deref().unwrap_or(""),
        req.pstore_status,
        req.logs.len(),
        req.telemetry.len()
    ));
    md.push_str(&format!("- 取证包编号: `{bundle_id}`\n"));
    md.push_str(&format!("- 设备标识: `{shareable_device_id}`\n"));
    md.push_str(&format!("- 生成时间戳 (ms): `{created_at_ms}`\n"));
    md.push_str(&format!("- 触发原因: {clean_reason}\n"));
    md.push_str(&format!(
        "- 环录目标窗口: `{} s` / 实际覆盖时长: `{:.2} s`\n",
        req.window_sec, req.actual_coverage_sec
    ));
    if let Some(empty_note) = ring_empty_reason {
        md.push_str(&format!("- 环录空窗说明: {empty_note}\n"));
    }
    md.push_str(&format!(
        "- 源头原子隐私保护 (`atomic_privacy_blank`): `{}`\n\n",
        req.atomic_privacy_blank
    ));

    md.push_str("## 1. 隐私区间与非 FLAG_SECURE 复核提醒\n\n");
    md.push_str(&format!(
        "- 隐私黑幕切分区间数: **{}**\n",
        req.privacy_intervals.len()
    ));
    if !req.privacy_intervals.is_empty() {
        for (idx, iv) in req.privacy_intervals.iter().enumerate() {
            md.push_str(&format!(
                "  - 区间 #{}: pts `{}..{} us` (wall `{}..{} ms`), 原因: {}\n",
                idx + 1,
                iv.start_pts_us,
                iv.end_pts_us,
                iv.start_wall_ms,
                iv.end_wall_ms,
                iv.reason
            ));
        }
    }
    md.push_str("\n> **人工外发复核提醒（非 FLAG_SECURE 画面）**：\n");
    md.push_str("> 1. `redacted_shareable/` 内的文本日志与控件树已完成 18 类敏感信息与宿主机路径脱敏，隐私区间的视频已按片段切分并记录于 `redaction_timeline.json`。\n");
    md.push_str("> 2. 对于未标记 `FLAG_SECURE` 的普通系统界面（例如“关于手机”页面中的明文 IMEI/序列号、聊天窗口、通知预览等），像素画面可能仍包含可见个人信息。对外分享 `redacted_shareable/` 前请务必人工复核视频片段，并切勿外发 `raw_private/` 目录。\n");
    if !req.atomic_privacy_blank {
        md.push_str("> 3. 当前采集模式 `atomic_privacy_blank = false`（非原子隐私检测），切屏瞬间存在毫秒级竞态窗口，请额外复核解锁前后的首尾画面。\n");
    }
    md.push('\n');

    md.push_str("## 2. 子态时间轴\n\n");
    if req.substate_timeline.is_empty() {
        md.push_str("（本窗口内无设备子态迁移记录）\n\n");
    } else {
        md.push_str("| 时间戳 (ms) | 原状态 | 新状态 | 说明 |\n");
        md.push_str("| --- | --- | --- | --- |\n");
        for ev in &req.substate_timeline {
            md.push_str(&format!(
                "| {} | `{}` | `{}` | {} |\n",
                ev.wall_ms,
                ev.from_state,
                ev.to_state,
                ev.reason.as_deref().unwrap_or("-")
            ));
        }
        md.push('\n');
    }

    md.push_str("## 3. 崩溃增量 (+delta) 与 SELinux AVC 计数\n\n");
    md.push_str(&format!(
        "- 新增崩溃数: **+{}**（基线 `{}` -> 运行后 `{}`）\n",
        req.crash_delta.delta, req.crash_delta.baseline_count, req.crash_delta.after_count
    ));
    for c in &req.crash_delta.new_crashes {
        md.push_str(&format!("  - `{}` ({:?})\n", c.filename, c.kind));
    }
    md.push_str(&format!(
        "- SELinux AVC 增量: **+{}**（模式 `{:?}`，基线 `{}` -> 运行后 `{}`）\n\n",
        req.avc_delta.delta,
        req.avc_delta.mode,
        req.avc_delta.baseline_count,
        req.avc_delta.after_count
    ));

    md.push_str("## 4. 敏感信息脱敏统计\n\n");
    md.push_str(&format!(
        "- 累计脱敏条目数: **{}**\n",
        stats.total_redactions
    ));
    for &cat in RedactionCategory::ALL {
        let cnt = stats.count(cat);
        if cnt > 0 {
            md.push_str(&format!(
                "  - {} (`{}`): {}\n",
                cat.label_zh(),
                cat.key(),
                cnt
            ));
        }
    }
    md.push('\n');

    md.push_str("## 5. 完整性校验说明\n\n");
    md.push_str("- 外层 `SHA256SUMS` 仅覆盖 `SUMMARY.md` 与 `redacted_shareable/`，删除 `raw_private/` 后校验依然 100% 通过。\n");
    md.push_str("- 原始未脱敏现场隔离于 `raw_private/`（目录 `0700`、文件 `0600`），附独立 `raw_private/SHA256SUMS`。\n");

    if let Some(ref health) = req.physical_display_health {
        md.push_str("\n## 6. L1 物理屏健康探针 (PHYSICAL_DISPLAY_STALL)\n\n");
        md.push_str(&format!(
            "- 当前状态: `{}` (stall_detected=`{}`)\n",
            health.status.as_str(),
            health.stall_detected
        ));
        md.push_str(&format!(
            "- 疑似故障层: `{}`\n",
            health.suspected_layer.as_str()
        ));
        md.push_str(&format!(
            "- 统计窗口 (`{} s`): DPU 错误 `{}`, DPU 重启 `{}`, DSI ULPS `{}`, RS Jank `{}`, VSync `{}`, Fence `{}`, 背光异常爬升 `{}`\n",
            health.window_secs,
            health.dpu_error_count,
            health.dpu_restart_count,
            health.dsi_ulps_error_count,
            health.rs_jank_burst_count,
            health.vsync_error_count,
            health.fence_error_count,
            health.backlight_ramp_detected,
        ));
        if !health.reasons.is_empty() {
            md.push_str("- 诊断摘要:\n");
            for r in &health.reasons {
                md.push_str(&format!("  - {r}\n"));
            }
        }
        if !health.recent_evidence.is_empty() {
            md.push_str("- 最近触发证据行 (已脱敏):\n");
            for ev in &health.recent_evidence {
                md.push_str(&format!("  - `{ev}`\n"));
            }
        }
    }

    if let Some(ref optical) = req.physical_optical_summary {
        md.push_str("\n## L3 宿主机光学回环核验摘要 (Host Optical Loopback)\n\n");
        md.push_str(&format!(
            "- 光学裁决: `{}` (physical_anomaly_detected=`{}`, calibrated=`{}`)\n",
            optical.verdict, optical.physical_anomaly_detected, optical.calibrated
        ));
        md.push_str(&format!(
            "- 采集源: `{}` (`{}`)\n",
            optical.camera_name, optical.camera_backend
        ));
        md.push_str(&format!(
            "- 结构与冻结指标: norm_ssim=`{:.3}`, edge_ncc=`{:.3}`, dhash_hamming=`{}`, physical_mean_luma=`{:.1}`, physical_frozen=`{}`, temporal_mad=`{:.2}`\n",
            optical.norm_ssim,
            optical.edge_ncc,
            optical.dhash_hamming,
            optical.physical_mean_luma,
            optical.physical_frozen,
            optical.temporal_mad,
        ));
        md.push_str(&format!("- 结论说明: {}\n", optical.reason));
    }

    if !redacted_pstore_lines.is_empty() {
        md.push_str("\n## 7. Pstore 启动遗言摘要 (Last-Boot Ramoops)\n\n");
        md.push_str(&format!(
            "- 采集关键片段行数: **{}**（完整脱敏副本见 `redacted_shareable/pstore_boot_redacted.log`）\n",
            redacted_pstore_lines.len()
        ));
        for line in redacted_pstore_lines.iter().take(24) {
            let safe = line.replace('`', "'");
            md.push_str(&format!("  - `{safe}`\n"));
        }
    }
    md
}

fn write_raw_and_hash(
    raw_dir: &Path,
    filename: &str,
    bytes: &[u8],
    hashes: &mut BTreeMap<String, String>,
) -> Result<String, ForensicError> {
    validate_safe_single_filename(filename)?;
    let path = raw_dir.join(filename);
    let mut f = create_file_0600(&path).map_err(|source| ForensicError::Io {
        path: path.clone(),
        source,
    })?;
    f.write_all(bytes)
        .and_then(|()| f.flush())
        .map_err(|source| ForensicError::Io { path, source })?;
    let digest = sha256_hex(bytes);
    hashes.insert(filename.to_owned(), digest.clone());
    Ok(digest)
}

fn write_new_file_nofollow(path: &Path, bytes: &[u8]) -> Result<(), ForensicError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|source| ForensicError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes)
        .and_then(|()| file.flush())
        .map_err(|source| ForensicError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(())
}

fn read_regular_text_nofollow(path: &Path) -> Result<String, ForensicError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|source| ForensicError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ForensicError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ForensicError::ForbiddenAssetPath(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .map_err(|source| ForensicError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(buf)
}

fn write_shareable_and_hash(
    bundle_dir: &Path,
    rel_path: &str,
    bytes: &[u8],
    hashes: &mut BTreeMap<String, String>,
) -> Result<String, ForensicError> {
    validate_safe_rel_path(rel_path)?;
    let full = bundle_dir.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|source| ForensicError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    write_new_file_nofollow(&full, bytes)?;
    let digest = sha256_hex(bytes);
    hashes.insert(rel_path.to_owned(), digest.clone());
    Ok(digest)
}

fn format_sha256sums(hashes: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (rel, hex_digest) in hashes {
        out.push_str(hex_digest);
        out.push_str("  ");
        out.push_str(rel);
        out.push('\n');
    }
    out
}

fn parse_sha256sum_line(line: &str) -> Option<(&str, &str)> {
    let (hash, rest) = line.split_once("  ")?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let rel = rest.trim();
    if rel.is_empty() {
        return None;
    }
    Some((hash, rel))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sha256_file_hex(path: &Path) -> Result<String, ForensicError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file: File = opts.open(path).map_err(|source| ForensicError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ForensicError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ForensicError::ForbiddenAssetPath(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16_384];
    loop {
        let n = file.read(&mut buf).map_err(|source| ForensicError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn validate_safe_output_dir(path: &Path) -> Result<(), ForensicError> {
    if crate::is_forbidden_ram_tmp(path) {
        return Err(ForensicError::UnsafeOutputDirectory(path.to_path_buf()));
    }
    Ok(())
}

fn validate_safe_single_filename(name: &str) -> Result<(), ForensicError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
        || is_forbidden_path(name)
    {
        return Err(ForensicError::ForbiddenAssetPath(name.to_owned()));
    }
    Ok(())
}

fn validate_safe_rel_path(rel: &str) -> Result<(), ForensicError> {
    if rel.is_empty() || rel.contains('\\') || is_forbidden_path(rel) {
        return Err(ForensicError::ForbiddenAssetPath(rel.to_owned()));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(ForensicError::ForbiddenAssetPath(rel.to_owned()));
    }
    for comp in p.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ForensicError::ForbiddenAssetPath(rel.to_owned()));
        }
    }
    Ok(())
}

fn sanitize_id_component(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "device".to_owned()
    } else {
        clean
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        }
    }
    total
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;
    use uniodeck_proto::{DPMS_PRIMARY_ON, LogLevel, LogSource};

    #[test]
    fn creates_dual_dir_bundle_verifies_both_checksums_and_redacts_pii() {
        let state_dir = test_state_subdir("forensic_bundle_full");
        let bundler = ForensicBundler::new(state_dir.path()).unwrap();

        let mut req = ForensicBundleRequest::minimal("dev-forensic-1", "Observed frame stall");
        req.actual_coverage_sec = 58.4;
        req.atomic_privacy_blank = true;
        req.substate_timeline.push(SubstateTimelineEvent {
            wall_ms: 1_765_317_000_000,
            from_state: "REBOOTING_WAIT".to_owned(),
            to_state: "HMOS_ONLINE".to_owned(),
            reason: Some("agent online".to_owned()),
        });
        req.logs.push(AggregatedLogEntry {
            timing: Default::default(),
            seq: 1,
            pts_us: 1_000_000,
            wall_ts_ms: 1_765_317_000_100,
            source: LogSource::Hilog,
            level: LogLevel::Error,
            line: concat!(
                "auth failed user=alice@example.com phone=13812345678 password=TopSecret99 path=",
                "/",
                "home",
                "/tester/work"
            )
            .to_owned(),
            pid: None,
            tid: None,
            domain: None,
            tag: None,
        });
        req.telemetry.push(TelemetryRecord {
            pts_us: 1_000_000,
            wall_ms: 1_765_317_000_100,
            snapshot: TelemetrySnapshot {
                battery_mv: 4200,
                current_ua: -350_000,
                temp_decidegc: 335,
                soc_pct: 80,
                dpms_flags: DPMS_PRIMARY_ON,
                brightness_primary: 1200,
                fps_x10_primary: 600,
                fps_x10_secondary: 0,
                pd_mv: 9000,
                pd_ma: 2000,
                dropped_frames_total: 0,
            },
        });
        req.ui_tree_json = Some(serde_json::json!({
            "text": "contact bob@example.org",
            "password": "my_secret_value"
        }));
        req.media_clips.push(MediaClipArtifact {
            filename: "clip_01.mp4".to_owned(),
            start_pts_us: 0,
            end_pts_us: 10_000_000,
            bytes: b"FAKE_MP4_PAYLOAD_01".to_vec(),
        });
        req.privacy_intervals.push(PrivacyBlankInterval {
            start_pts_us: 10_000_000,
            end_pts_us: 18_000_000,
            start_wall_ms: 1_765_317_010_000,
            end_wall_ms: 1_765_317_018_000,
            reason: "lockscreen_pin".to_owned(),
        });

        let out = bundler.create_bundle(&req).unwrap();
        let (outer, inner) = verify_forensic_bundle(&out.bundle_dir).unwrap();
        assert!(outer.ok);
        assert!(inner.ok);
        assert!(outer.listed_paths.iter().any(|p| p == "SUMMARY.md"));
        assert!(
            outer
                .listed_paths
                .iter()
                .all(|p| !p.contains("raw_private"))
        );

        // Verify shareable artifacts have zero raw PII.
        let redacted_log = fs::read_to_string(out.shareable_dir.join("logs_redacted.log")).unwrap();
        assert!(!redacted_log.contains("alice@example.com"));
        assert!(!redacted_log.contains("13812345678"));
        assert!(!redacted_log.contains("TopSecret99"));
        assert!(!redacted_log.contains(concat!("/", "home", "/tester/")));

        let redacted_tree =
            fs::read_to_string(out.shareable_dir.join("ui_tree_redacted.json")).unwrap();
        assert!(!redacted_tree.contains("bob@example.org"));
        assert!(!redacted_tree.contains("my_secret_value"));

        let summary = fs::read_to_string(&out.summary_path).unwrap();
        assert!(summary.contains("FLAG_SECURE"));
        assert!(summary.contains("隐私黑幕切分区间数: **1**"));

        // Removing raw_private/ must keep outer SHA256SUMS 100% valid.
        fs::remove_dir_all(&out.raw_private_dir).unwrap();
        let outer_after = verify_sha256sums(&out.bundle_dir, &out.sha256sums_path).unwrap();
        assert!(outer_after.ok);

        // Tampering with any shareable file must be detected immediately.
        fs::write(out.shareable_dir.join("clip_01.mp4"), b"TAMPERED_BYTES").unwrap();
        let tampered = verify_sha256sums(&out.bundle_dir, &out.sha256sums_path).unwrap();
        assert!(!tampered.ok);
        assert_eq!(
            tampered.mismatched_files,
            vec!["redacted_shareable/clip_01.mp4".to_owned()]
        );
    }

    #[test]
    fn privacy_blanked_ui_tree_drops_all_nodes_and_summary_has_zero_middle_dots() {
        let state_dir = test_state_subdir("forensic_privacy_tree");
        let bundler = ForensicBundler::new(state_dir.path()).unwrap();
        let mut req = ForensicBundleRequest::minimal("dev-priv", "Lockscreen capture");
        req.ui_tree_json = Some(serde_json::json!({ "nodes": [{ "text": "987654" }] }));
        req.ui_tree_privacy_blanked = true;

        let out = bundler.create_bundle(&req).unwrap();
        let tree_txt = fs::read_to_string(out.shareable_dir.join("ui_tree_redacted.json")).unwrap();
        assert!(!tree_txt.contains("987654"));
        assert!(tree_txt.contains("\"privacy_blanked\": true"));

        let summary = fs::read_to_string(&out.summary_path).unwrap();
        assert!(!summary.contains('\u{00b7}'));
    }

    #[test]
    fn integrates_real_uniodeck_media_split_mp4_clips_and_decodes_cleanly() {
        use std::process::Command;
        use uniodeck_media::{
            H264TestSampleGenerator, PrivacyAwareRingRecorder, RingRecordingPolicy,
        };
        use uniodeck_proto::{ChannelId, FrameFlags, MuxFrame, VideoCodec};

        let state_dir = test_state_subdir("forensic_media_e2e");
        let media_stage = state_dir.path().join("media_stage");
        fs::create_dir_all(&media_stage).unwrap();

        let mut recorder = PrivacyAwareRingRecorder::new(RingRecordingPolicy::tier1_atomic());
        let mut sample_gen = H264TestSampleGenerator::new(96, 64).unwrap();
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
        for i in 1..4u64 {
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
        // Zero-byte source privacy blanking interval.
        for &ts in &[2_000_000u64, 2_500_000, 3_000_000] {
            let blank = MuxFrame::privacy_blank(ChannelId::VideoPrimary, ts).unwrap();
            recorder
                .ingest_mux_frame(VideoCodec::H264Annexb, &blank, Some("lockscreen_pin"))
                .unwrap();
        }
        let idr2 = sample_gen.generate_idr_annexb(160, 128, 128);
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
        for i in 1..4u64 {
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

        let split = recorder
            .export_split_clips(&media_stage, None, None)
            .unwrap();
        assert_eq!(split.clip_paths.len(), 2);

        let bundler = ForensicBundler::new(state_dir.path()).unwrap();
        let mut req = ForensicBundleRequest::minimal("dev-media-1", "Media split forensic e2e");
        req.attach_media_split_export(&split).unwrap();
        let out = bundler.create_bundle(&req).unwrap();

        let (outer, inner) = verify_forensic_bundle(&out.bundle_dir).unwrap();
        assert!(outer.ok);
        assert!(inner.ok);
        assert_eq!(out.privacy_blanked_intervals, 1);

        // Verify exported MP4 clips inside redacted_shareable/ decode with zero errors via ffmpeg.
        if Command::new("ffmpeg").arg("-version").output().is_ok() {
            for clip_name in ["clip_01.mp4", "clip_02.mp4"] {
                let clip_path = out.shareable_dir.join(clip_name);
                assert!(clip_path.is_file(), "missing {clip_path:?}");
                let status = Command::new("ffmpeg")
                    .args(["-v", "error", "-i"])
                    .arg(&clip_path)
                    .args(["-f", "null", "-"])
                    .output()
                    .unwrap();
                assert!(
                    status.status.success() && status.stderr.is_empty(),
                    "ffmpeg failed on {clip_name}: {}",
                    String::from_utf8_lossy(&status.stderr)
                );
            }
        }
    }

    #[test]
    fn rejects_tmp_and_dev_shm_and_enforces_lru_quota() {
        assert!(matches!(
            ForensicBundler::new("/tmp"),
            Err(ForensicError::UnsafeOutputDirectory(_))
        ));
        assert!(matches!(
            ForensicBundler::new("/dev/shm"),
            Err(ForensicError::UnsafeOutputDirectory(_))
        ));

        let state_dir = test_state_subdir("forensic_quota");
        let bundler = ForensicBundler::new(state_dir.path())
            .unwrap()
            .with_quota_policy(None);

        let mut ids = Vec::new();
        for i in 0..4 {
            let mut req = ForensicBundleRequest::minimal(format!("dev-q-{i}"), "quota test");
            req.media_clips.push(MediaClipArtifact {
                filename: "clip_01.mp4".to_owned(),
                start_pts_us: 0,
                end_pts_us: 1000,
                bytes: vec![b'A'; 4096],
            });
            let out = bundler.create_bundle(&req).unwrap();
            ids.push(out.bundle_id);
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        let report = enforce_bundles_quota(
            bundler.bundles_root(),
            BundleQuotaPolicy {
                max_bundles: 2,
                max_total_bytes: 1024 * 1024,
            },
            ids.last().map(String::as_str),
        )
        .unwrap();
        assert_eq!(report.removed_bundles.len(), 2);
        assert_eq!(report.remaining_bundles, 2);
        assert!(bundler.bundles_root().join(&ids[3]).is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_during_verification_and_symlinked_ram_tmp_dirs() {
        let state_dir = test_state_subdir("forensic_symlink_reject");
        let sneaky_tmp = state_dir.path().join("link_to_tmp");
        std::os::unix::fs::symlink("/tmp", &sneaky_tmp).expect("symlink /tmp");
        assert!(matches!(
            ForensicBundler::new(&sneaky_tmp),
            Err(ForensicError::UnsafeOutputDirectory(_))
        ));

        let bundler = ForensicBundler::new(state_dir.path()).expect("bundler");
        let req = ForensicBundleRequest::minimal("dev-sym", "symlink verification test");
        let out = bundler.create_bundle(&req).expect("create bundle");
        assert!(verify_forensic_bundle(&out.bundle_dir).is_ok());

        // Injecting a symlink inside raw_private/ MUST be rejected via symlink_metadata.
        let decoy = state_dir.path().join("decoy.txt");
        fs::write(&decoy, b"decoy").expect("write decoy");
        let evil_link = out.raw_private_dir.join("evil_link.log");
        std::os::unix::fs::symlink(&decoy, &evil_link).expect("create raw symlink");
        assert!(matches!(
            verify_forensic_bundle(&out.bundle_dir),
            Err(ForensicError::ForbiddenAssetPath(_))
        ));
        fs::remove_file(&evil_link).expect("remove raw symlink");
        assert!(verify_forensic_bundle(&out.bundle_dir).is_ok());

        // Replacing a verified file in redacted_shareable/ with a symlink MUST be rejected.
        let target_log = out.shareable_dir.join("logs_redacted.log");
        let orig_bytes = fs::read(&target_log).expect("read orig");
        let moved = state_dir.path().join("moved_logs.log");
        fs::write(&moved, orig_bytes).expect("write moved");
        fs::remove_file(&target_log).expect("rm target");
        std::os::unix::fs::symlink(&moved, &target_log).expect("symlink shareable");
        assert!(matches!(
            verify_sha256sums(&out.bundle_dir, &out.sha256sums_path),
            Err(ForensicError::ForbiddenAssetPath(_))
        ));
    }

    #[test]
    fn physical_device_serial_is_scrubbed_from_all_shareable_artifacts_and_bundle_id() {
        let state_dir = test_state_subdir("forensic_serial_scrub");
        let bundler = ForensicBundler::new(state_dir.path()).expect("bundler");
        let secret_serial = "SNMOCK9876543210";
        let mut req = ForensicBundleRequest::minimal(
            secret_serial,
            format!("diag capture for {secret_serial}"),
        );
        req.device_serial = Some(secret_serial.to_owned());
        req.logs.push(AggregatedLogEntry {
            timing: Default::default(),
            seq: 1,
            pts_us: 1_000,
            wall_ts_ms: 1_000,
            source: LogSource::Agent,
            level: LogLevel::Info,
            line: format!("device '{secret_serial}' registered"),
            pid: None,
            tid: None,
            domain: None,
            tag: None,
        });
        req.ui_tree_json = Some(serde_json::json!({
            "bundle": "com.example.settings",
            "nodes": [{"text": format!("Device {secret_serial}")}]
        }));
        req.physical_display_health = Some(crate::PhysicalDisplayHealthSnapshot {
            status: crate::PhysicalDisplayHealthStatus::PhysicalDisplayStall,
            stall_detected: true,
            suspected_layer: crate::PhysicalDisplaySuspectedLayer::KernelDpuDsi,
            window_secs: 30,
            dpu_error_count: 3,
            dpu_restart_count: 1,
            dsi_ulps_error_count: 1,
            rs_jank_burst_count: 0,
            vsync_error_count: 0,
            fence_error_count: 0,
            backlight_ramp_detected: true,
            reasons: vec![format!("DPU stall on {secret_serial}")],
            recent_evidence: vec![format!(
                "[DPU-E] serial={secret_serial} need_restart_dpu_display"
            )],
            evaluated_at_ms: 1_000,
        });
        let out = bundler.create_bundle(&req).expect("create bundle");
        assert!(!out.bundle_id.contains(secret_serial));
        assert!(verify_forensic_bundle(&out.bundle_dir).is_ok());

        assert!(
            out.raw_private_dir
                .join("physical_display_health.json")
                .is_file()
        );
        for path in [
            out.summary_path.clone(),
            out.shareable_dir.join("logs_redacted.log"),
            out.shareable_dir.join("redaction_timeline.json"),
            out.shareable_dir.join("ui_tree_redacted.json"),
            out.shareable_dir.join("physical_display_health.json"),
        ] {
            let text = fs::read_to_string(&path).expect("read shareable file");
            assert!(
                !text.contains(secret_serial),
                "raw physical serial leaked into {}",
                path.display()
            );
            assert!(text.contains(RedactionCategory::SerialSn.tag()));
        }
    }
}

#[test]
fn inclusive_capture_windows_share_one_anchor() {
    for seconds in [15, 30, 60] {
        let window = CaptureWindow::new(seconds, 90_000_000, 1_800_000_000_000);
        assert_eq!(
            (0..=100).filter(|s| window.contains(s * 1_000_000)).count(),
            seconds as usize + 1
        );
        assert_eq!(
            window.estimate_wall(window.start_mono_us),
            window.end_wall_ms - u64::from(seconds) * 1000
        );
    }
}

#[test]
fn failed_media_cannot_report_clean_empty() {
    for code in [
        "media_export_failed",
        "media_permissions_failed",
        "media_read_failed",
    ] {
        let mut req = ForensicBundleRequest::minimal("fixture", "capture");
        req.actual_coverage_sec = 12.0;
        req.finish_media(Err(code), true);
        assert_eq!(req.media_status, "failed");
        assert_eq!(req.media_error.as_deref(), Some(code));
        assert_eq!(req.actual_coverage_sec, 0.0);
    }
}
