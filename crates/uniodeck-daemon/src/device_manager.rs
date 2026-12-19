//! Multi-device registry, adapter composition root, transport/media/core/HIL wiring.
//!
//! Always registers [`uniodeck_adapter_generic::GenericOhosAdapter`]. Optional vendor adapters
//! are registered strictly behind Cargo feature gates so `--no-default-features` and OSS exports
//! build and pass all tests with zero vendor coupling.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use uniodeck_adapter_generic::{GenericOhosAdapter, Portable2aCommandBuilder};
use uniodeck_adapters::{
    DeviceAdapter, DeviceIdentity, ExternalLeaseProvider, ExternalLeaseSnapshot,
    FastbootCommandSpec, FlashPlan, FlashValidationOutcome, PowerGuardPolicy, ShellExecutionResult,
    StaticUnlockedLeaseProvider,
};
use uniodeck_core::forensic_bundler::CaptureWindow;
use uniodeck_core::{
    AnomalyLogError, AvcDeltaReport, BaselineDiffError, BaselineDiffReport, CrashDeltaReport,
    DEFAULT_INLINE_LIMIT_BYTES, DeviceRecord, ForensicBundleOutput, ForensicBundleRecord,
    ForensicBundleRequest, ForensicBundler, ForensicError, HumanInterventionSummary,
    LeaseGateConfig, LeaseGateManager, LeaseGateState, LogAggregator, LogAggregatorError, LogQuery,
    LogQueryResult, PhysicalDisplayHealthMonitor, PhysicalDisplayHealthSnapshot,
    PhysicalDisplayHealthStatus, PhysicalOpticalForensicSummary, SqliteStore, SqliteStoreError,
    SubstateTimelineEvent, TelemetryRecord, TokenConfig, diff_builds,
};
use uniodeck_hil::{
    FaultInjection, HilError, HilProvider, HilStatus, PdProfile, PowerSample, SimulatedHilProvider,
    SimulatorConfig, UsbRoute,
};
use uniodeck_media::{
    LiveMseMuxer, OwnedRgbFrame, PixelFormat, PixelFrame, PrivacyAwareRingRecorder,
    RingRecordingPolicy, VisualAnomalyDetector, VisualStatus,
};
use uniodeck_proto::{
    AvcMode, CapabilityManifest, ChannelId, DPMS_PRIMARY_ON, DeviceSubstate, DeviceTier, DisplayId,
    InputEvent, InputEventKind, LogLevel, LogSource, TelemetrySnapshot,
};
use uniodeck_transport::{
    DeviceLifecycleHandle, HdcShellTransport, SentinelError, SentinelShellExecutor,
    SimulatedShellTransport, is_valid_transition, shell_single_quote,
};
use uuid::Uuid;

use crate::agent_session::{AgentLinkKind, AgentSessionHandle, HostTofuStore, spawn_agent_session};
pub(crate) use crate::auth::now_epoch_ms;
use crate::auth::{AuthIoError, ensure_state_dir_0700};
use crate::h264_mjpeg_bridge::{BridgeOutputFormat, H264ToMjpegBridge};
use crate::lifecycle_exec::{
    execute_physical_flash_plan, execute_physical_power_guard, execute_physical_reboot,
    parse_reboot_target,
};
use crate::live_collector::{
    DEFAULT_FAULTLOG_LIST_LIMIT, FaultLogContentDto, FaultLogListResponseDto,
    MAX_FAULTLOG_LIST_LIMIT, PstoreFileDto, PstoreResponseDto, capture_live_screenshot,
    classify_ohos_log_level, collect_live_faultlogs, collect_live_logs, collect_live_pstore,
    collect_live_telemetry_and_privacy, dump_live_ui_tree, extract_pstore_key_lines,
    flatten_arkui_layout_json, parse_image_dimensions, probe_device_identity_via_hdc,
    read_live_faultlog_content, simulated_faultlog_content, simulated_faultlogs, simulated_pstore,
    validate_faultlog_filename,
};
use crate::live_streamer::{DeviceStreamHub, spawn_device_live_worker};
use crate::physical_optical::{
    OpticalCalibrationDto, OpticalCalibrationRequest, OpticalSnapshotRequest,
    OpticalSnapshotResponse, PhysicalCameraInfo, PhysicalCaptureSource, PhysicalOpticalManager,
};
use crate::regression_runner::{execute_regression_suite, suite_basename};

const MAX_TELEMETRY_HISTORY: usize = 2048;
const MAX_WS_BROADCAST_CAPACITY: usize = 512;
const MAX_REGRESSION_SUITE_BYTES: u64 = 1024 * 1024;
const WAIT_ELEMENT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const WAIT_ELEMENT_LIVE_POLL_INTERVAL: Duration = Duration::from_millis(300);
const WAIT_ELEMENT_MAX_TIMEOUT_MS: u64 = 60_000;

const MAX_LOG_DEDUP_HASHES: usize = 4096;
const LIVE_TELEMETRY_CACHE_TTL_MS: u64 = 1_500;

/// Explicit daemon operational profile selected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaemonProfile {
    #[default]
    OfflineSimulation,
    LiveDev,
}

/// RAII guard tracking active WebSocket sessions for idle-exit watchdog arbitration.
#[derive(Debug)]
pub struct WsConnectionGuard {
    active_ws: Arc<AtomicUsize>,
    last_activity_ms: Arc<AtomicU64>,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.active_ws.fetch_sub(1, Ordering::AcqRel);
        self.last_activity_ms
            .store(now_epoch_ms(), Ordering::Release);
    }
}

/// Encodes a valid 8-bit grayscale solid-black PNG of exact pixel dimensions `(width, height)`
/// using standard zlib/DEFLATE Fixed Huffman RLE encoding without external crates.
pub(crate) fn encode_solid_black_png(
    width: u32,
    height: u32,
) -> Result<Vec<u8>, DeviceManagerError> {
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "invalid solid-black PNG dimensions {width}x{height}"
        )));
    }
    let row_len = (width as usize)
        .checked_add(1)
        .ok_or_else(|| DeviceManagerError::Operation("PNG row width overflow".into()))?;
    let total_raw = (height as usize)
        .checked_mul(row_len)
        .ok_or_else(|| DeviceManagerError::Operation("PNG buffer size overflow".into()))?;

    let mut png = Vec::with_capacity(128 + (total_raw / 256).min(128 * 1024));
    png.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 0; // color type 0: grayscale
    ihdr[10] = 0; // compression 0
    ihdr[11] = 0; // filter 0
    ihdr[12] = 0; // interlace 0
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    let idat = deflate_zlib_all_zeros(total_raw);
    push_png_chunk(&mut png, b"IDAT", &idat);
    push_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let crc = crc32_png(tag, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_png(tag: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in tag.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn deflate_zlib_all_zeros(total_bytes: usize) -> Vec<u8> {
    struct BitWriter {
        out: Vec<u8>,
        acc: u32,
        bits: u8,
    }
    impl BitWriter {
        fn new(cap: usize) -> Self {
            Self {
                out: Vec::with_capacity(cap),
                acc: 0,
                bits: 0,
            }
        }
        fn push_lsb(&mut self, val: u32, count: u8) {
            self.acc |= (val & ((1u32 << count) - 1)) << self.bits;
            self.bits += count;
            while self.bits >= 8 {
                self.out.push((self.acc & 0xFF) as u8);
                self.acc >>= 8;
                self.bits -= 8;
            }
        }
        fn push_msb(&mut self, code: u16, count: u8) {
            for shift in (0..count).rev() {
                self.push_lsb(u32::from((code >> shift) & 1), 1);
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.out.push((self.acc & 0xFF) as u8);
            }
            self.out
        }
    }

    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];

    let mut bw = BitWriter::new(32 + (total_bytes / 258) * 3);
    // Standard zlib header (CMF=0x78, FLG=0x9C).
    bw.out.push(0x78);
    bw.out.push(0x9C);
    // BFINAL=1, BTYPE=01 (Fixed Huffman) in LSB-first order.
    bw.push_lsb(1, 1);
    bw.push_lsb(1, 2);

    if total_bytes > 0 {
        // First literal byte 0x00 (Fixed Huffman 8-bit code 0x30).
        bw.push_msb(0x30, 8);
        let mut remaining = total_bytes - 1;
        while remaining >= 3 {
            let chunk = remaining.min(258);
            let idx = LEN_BASE.partition_point(|&b| b <= chunk).saturating_sub(1);
            let sym = 257 + idx;
            if sym <= 279 {
                bw.push_msb((sym - 256) as u16, 7);
            } else {
                bw.push_msb((192 + (sym - 280)) as u16, 8);
            }
            let extra_bits = LEN_EXTRA[idx];
            if extra_bits > 0 {
                bw.push_lsb((chunk - LEN_BASE[idx]) as u32, extra_bits);
            }
            // Distance 1 in Fixed Huffman: 5-bit code 0, zero extra bits.
            bw.push_msb(0, 5);
            remaining -= chunk;
        }
        for _ in 0..remaining {
            bw.push_msb(0x30, 8);
        }
    }
    // End of block symbol 256: 7-bit code 0.
    bw.push_msb(0, 7);
    let mut out = bw.finish();

    // Adler-32 of `total_bytes` all-zero bytes: s1 = 1 constant, s2 = (total_bytes % 65521).
    // Verify with modular arithmetic for arbitrary byte counts: every 0x00 keeps s1=1 and increments s2 by 1.
    let s1 = 1u32;
    let s2 = (total_bytes % 65_521) as u32;
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

/// Wire-compatible transport summary matching `ui-web/src/api/client.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportStateDto {
    pub usb_connected: bool,
    pub wifi_connected: bool,
    pub active_link: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

impl Default for TransportStateDto {
    fn default() -> Self {
        Self {
            usb_connected: true,
            wifi_connected: false,
            active_link: "usb".to_owned(),
            wifi_endpoint: None,
            rtt_ms: Some(1),
        }
    }
}

/// Wire-compatible capability item matching `ui-web/src/api/client.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityItemDto {
    pub name: String,
    pub available: bool,
    pub reason: String,
}

/// Wire-compatible capability manifest using string `tier` / `avc_mode` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityManifestDto {
    pub tier: String,
    pub display_primary: bool,
    pub display_secondary: bool,
    pub max_fps: u32,
    pub primary_width: u32,
    pub primary_height: u32,
    pub secondary_width: u32,
    pub secondary_height: u32,
    pub audio_loopback: bool,
    pub input_uinput: bool,
    pub utf8_ime: bool,
    pub clipboard_bidi: bool,
    pub atomic_privacy_blank: bool,
    pub kmsg_pstore: bool,
    pub avc_mode: String,
    pub details: Vec<CapabilityItemDto>,
}

impl From<&CapabilityManifest> for CapabilityManifestDto {
    fn from(m: &CapabilityManifest) -> Self {
        let tier = match DeviceTier::try_from(m.tier).unwrap_or(DeviceTier::TierUnspecified) {
            DeviceTier::TierUnspecified => "TIER_UNSPECIFIED",
            DeviceTier::TierPortable2a => "TIER_PORTABLE_2A",
            DeviceTier::TierPortable2b => "TIER_PORTABLE_2B",
            DeviceTier::TierDevNative1 => "TIER_DEV_NATIVE_1",
        };
        let avc_mode = match AvcMode::try_from(m.avc_mode).unwrap_or(AvcMode::Unspecified) {
            AvcMode::Unspecified => "AVC_MODE_UNSPECIFIED",
            AvcMode::Phase1Ledger => "AVC_MODE_PHASE1_LEDGER",
            AvcMode::Phase2Enforcing => "AVC_MODE_PHASE2_ENFORCING",
        };
        Self {
            tier: tier.to_owned(),
            display_primary: m.display_primary,
            display_secondary: m.display_secondary,
            max_fps: m.max_fps,
            primary_width: m.primary_width,
            primary_height: m.primary_height,
            secondary_width: m.secondary_width,
            secondary_height: m.secondary_height,
            audio_loopback: m.audio_loopback,
            input_uinput: m.input_uinput,
            utf8_ime: m.utf8_ime,
            clipboard_bidi: m.clipboard_bidi,
            atomic_privacy_blank: m.atomic_privacy_blank,
            kmsg_pstore: m.kmsg_pstore,
            avc_mode: avc_mode.to_owned(),
            details: m
                .details
                .iter()
                .map(|d| CapabilityItemDto {
                    name: d.name.clone(),
                    available: d.available,
                    reason: d.reason.clone(),
                })
                .collect(),
        }
    }
}

/// Wire-compatible telemetry snapshot DTO matching `ui-web/src/api/client.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshotDto {
    pub battery_mv: u32,
    pub current_ua: i32,
    pub temp_decidegc: i16,
    pub soc_pct: u8,
    pub dpms_flags: u8,
    pub primary_dpms_on: bool,
    pub secondary_dpms_on: bool,
    pub brightness_primary: u16,
    pub fps_x10_primary: u16,
    pub fps_x10_secondary: u16,
    pub pd_mv: u32,
    pub pd_ma: u32,
    pub dropped_frames_total: u32,
    pub pts_us: u64,
}

impl TelemetrySnapshotDto {
    #[must_use]
    pub const fn from_proto(s: TelemetrySnapshot, pts_us: u64) -> Self {
        Self {
            battery_mv: s.battery_mv,
            current_ua: s.current_ua,
            temp_decidegc: s.temp_decidegc,
            soc_pct: s.soc_pct,
            dpms_flags: s.dpms_flags,
            primary_dpms_on: s.primary_dpms_on(),
            secondary_dpms_on: s.secondary_dpms_on(),
            brightness_primary: s.brightness_primary,
            fps_x10_primary: s.fps_x10_primary,
            fps_x10_secondary: s.fps_x10_secondary,
            pd_mv: s.pd_mv,
            pd_ma: s.pd_ma,
            dropped_frames_total: s.dropped_frames_total,
            pts_us,
        }
    }
}

/// Current device privacy blanking state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PrivacyStateDto {
    pub blanked: bool,
    pub flag_secure: bool,
    pub lockscreen_active: bool,
    pub password_input_focused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub updated_at_ms: u64,
}

/// Measured inbound stream rate and frame pacing counters exposed in `DeviceStatusDto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VideoStreamStatsDto {
    pub sample_seq: u64,
    pub sampled_at_ms: u64,
    pub stream_epoch: u64,
    pub sample_window_ms: u32,
    pub video_valid: bool,
    pub audio_valid: bool,
    pub stale: bool,
    pub inbound_bitrate_kbps: u32,
    pub frame_interval_ms_x10: u32,
    pub inbound_frames_total: u64,
    #[serde(default)]
    pub audio_inbound_kbps: u32,
    #[serde(default)]
    pub audio_inbound_frames_per_sec: u32,
    #[serde(default)]
    pub audio_inbound_frames_total: u64,
}

#[derive(Debug, Default)]
struct InboundAudioRateTracker {
    samples: VecDeque<(Instant, usize)>,
    last_arrival: Option<Instant>,
}

impl InboundAudioRateTracker {
    fn record_frame(&mut self, bytes: usize) {
        let now = Instant::now();
        self.last_arrival = Some(now);
        self.samples.push_back((now, bytes));
        let cutoff = now.checked_sub(Duration::from_millis(1_000));
        while let Some((ts, _)) = self.samples.front() {
            if cutoff.is_some_and(|c| *ts < c) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while self.samples.len() > 256 {
            self.samples.pop_front();
        }
    }

    fn snapshot(&mut self, now: Instant) -> (u32, u32) {
        let cutoff = now.checked_sub(Duration::from_millis(1_000));
        while let Some((ts, _)) = self.samples.front() {
            if cutoff.is_some_and(|c| *ts < c) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        let stale = self
            .last_arrival
            .is_none_or(|prev| now.saturating_duration_since(prev) > Duration::from_millis(2_500));
        if stale || self.samples.is_empty() {
            return (0, 0);
        }
        let total_bytes: usize = self.samples.iter().map(|(_, b)| *b).sum();
        let fps = u32::try_from(self.samples.len()).unwrap_or(u32::MAX);
        let span_ms = match self.samples.front() {
            Some((oldest, _)) => now.saturating_duration_since(*oldest).as_secs_f64() * 1_000.0,
            None => 0.0,
        }
        .max(200.0);
        let kbps = if total_bytes > 0 {
            ((total_bytes as f64) * 8.0 / span_ms).round() as u32
        } else {
            0
        };
        (kbps, fps)
    }
}

#[derive(Debug, Default)]
struct InboundVideoRateTracker {
    samples: VecDeque<(Instant, usize)>,
    last_arrival: Option<Instant>,
    ewma_interval_ms: Option<f64>,
}

impl InboundVideoRateTracker {
    fn record_frame(&mut self, bytes: usize) {
        let now = Instant::now();
        if let Some(prev) = self.last_arrival {
            let delta_ms = now.saturating_duration_since(prev).as_secs_f64() * 1_000.0;
            if (1.0..=2_500.0).contains(&delta_ms) {
                self.ewma_interval_ms = Some(match self.ewma_interval_ms {
                    Some(cur) => cur * 0.75 + delta_ms * 0.25,
                    None => delta_ms,
                });
            }
        }
        self.last_arrival = Some(now);
        if bytes > 0 {
            self.samples.push_back((now, bytes));
        }
        let cutoff = now.checked_sub(Duration::from_millis(1_000));
        while let Some((ts, _)) = self.samples.front() {
            if cutoff.is_some_and(|c| *ts < c) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while self.samples.len() > 256 {
            self.samples.pop_front();
        }
    }

    fn snapshot(&mut self, total_frames: u64, now: Instant) -> VideoStreamStatsDto {
        let cutoff = now.checked_sub(Duration::from_millis(1_000));
        while let Some((ts, _)) = self.samples.front() {
            if cutoff.is_some_and(|c| *ts < c) {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        let stale = self
            .last_arrival
            .is_none_or(|prev| now.saturating_duration_since(prev) > Duration::from_millis(2_500));
        if stale {
            self.ewma_interval_ms = None;
            return VideoStreamStatsDto {
                inbound_bitrate_kbps: 0,
                frame_interval_ms_x10: 0,
                inbound_frames_total: total_frames,
                ..VideoStreamStatsDto::default()
            };
        }
        let total_bytes: usize = self.samples.iter().map(|(_, b)| *b).sum();
        let span_ms = match self.samples.front() {
            Some((oldest, _)) => now.saturating_duration_since(*oldest).as_secs_f64() * 1_000.0,
            None => 0.0,
        }
        .max(250.0);
        let kbps = if total_bytes > 0 {
            ((total_bytes as f64) * 8.0 / span_ms).round() as u32
        } else {
            0
        };
        let interval_x10 = self.ewma_interval_ms.map_or(0, |ms| {
            (ms * 10.0).round().clamp(0.0, f64::from(u32::MAX)) as u32
        });
        VideoStreamStatsDto {
            inbound_bitrate_kbps: kbps,
            frame_interval_ms_x10: interval_x10,
            inbound_frames_total: total_frames,
            ..VideoStreamStatsDto::default()
        }
    }
}

const MAX_YUV_RING_FRAMES: usize = 3;
const LOW_FPS_BURST_MIN_AVG_PTS_US: u64 = 18_000;

/// Summary row returned by `GET /api/v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummaryDto {
    pub simulated: bool,
    pub device_id: String,
    pub alias: String,
    pub adapter: String,
    pub substate: String,
    pub transport: TransportStateDto,
    pub capabilities: CapabilityManifestDto,
    pub lease_state: LeaseGateState,
    pub telemetry: TelemetrySnapshotDto,
    pub physical_display_health: PhysicalDisplayHealthSnapshot,
    pub physical_stall_detected: bool,
}

/// Detailed device status returned by `GET /api/v1/devices/{id}/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatusDto {
    pub device: DeviceSummaryDto,
    pub simulated: bool,
    pub device_id: String,
    pub alias: String,
    pub adapter: String,
    pub substate: String,
    pub transport: TransportStateDto,
    pub capabilities: CapabilityManifestDto,
    pub lease_state: LeaseGateState,
    pub telemetry: TelemetrySnapshotDto,
    pub privacy_state: PrivacyStateDto,
    pub crash_count: u64,
    pub avc_count: u64,
    pub selinux_mode: String,
    pub physical_display_health: PhysicalDisplayHealthSnapshot,
    pub physical_stall_detected: bool,
    pub stream_stats: VideoStreamStatsDto,
}

/// Full HTTP REST response returned by `POST /api/v1/devices/{id}/forensic-bundle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicBundleResponseDto {
    pub partial: bool,
    pub bundle_id: String,
    pub bundle_dir: String,
    pub summary_path: String,
    pub summary_markdown: String,
    pub shareable_dir: String,
    pub raw_private_dir: String,
    pub sha256sums_path: String,
    pub outer_sha256sums_hash: String,
    pub privacy_blanked_intervals: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_empty_reason: Option<String>,
    pub redaction_timeline_path: String,
    pub redaction_timeline: serde_json::Value,
    pub physical_display_health: PhysicalDisplayHealthSnapshot,
    pub physical_stall_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_optical_summary: Option<PhysicalOpticalForensicSummary>,
}

/// Response returned by `POST /api/v1/devices/{id}/capture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureResponseDto {
    pub image_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    pub ui_tree_path: Option<String>,
    pub width: u32,
    pub height: u32,
    pub privacy_blanked: bool,
    pub visual_anomaly: Option<String>,
}

/// Response returned by `GET /api/v1/devices/{id}/ui-tree`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiTreeResponseDto {
    pub summary: serde_json::Value,
    pub total_nodes: usize,
    pub matched_nodes: Vec<serde_json::Value>,
    pub full_json_path: String,
    pub privacy_blanked: bool,
}

/// Request payload for `POST /api/v1/devices/{id}/ui-act`.
#[derive(Debug, Clone, Deserialize)]
pub struct UiActRequestDto {
    pub action: String,
    #[serde(default)]
    pub display_id: Option<u8>,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub x2: Option<i32>,
    #[serde(default)]
    pub y2: Option<i32>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub keycode: Option<i32>,
    #[serde(default)]
    pub modifiers: Option<u32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub preserve_clipboard: Option<bool>,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Response returned by `POST /api/v1/devices/{id}/ui-act`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiActResponseDto {
    pub ok: bool,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Response returned by `POST /api/v1/devices/{id}/shell`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellResponseDto {
    pub exit_code: i32,
    pub stdout_summary: String,
    pub stderr_summary: String,
    pub full_output_path: String,
    pub timed_out: bool,
}

/// Response returned by `POST /api/v1/devices/{id}/lifecycle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleResponseDto {
    pub ok: bool,
    pub substate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_verdict: Option<serde_json::Value>,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
}

mod power;
pub(crate) use power::{
    DEFAULT_POWER_BYPASS_SOC_PCT, PowerOutcome, power_outcome, power_policy, power_response,
};

/// Request payload for `POST /api/v1/devices/{id}/regression`.
#[derive(Debug, Clone, Deserialize)]
pub struct RegressionRequestDto {
    #[serde(default)]
    pub suite_path: Option<String>,
    #[serde(default)]
    pub suite_yaml: Option<String>,
    pub build_tag: String,
    #[serde(default)]
    pub cold_boot_ms: Option<i64>,
    #[serde(default)]
    pub crash_delta: Option<i64>,
    #[serde(default)]
    pub avc_delta: Option<i64>,
}

/// Response returned by `POST /api/v1/devices/{id}/regression`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegressionResponseDto {
    #[serde(flatten)]
    pub evidence: serde_json::Value,
    pub run_id: String,
    pub status: String,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub device_id: String,
    pub build_tag: String,
    pub suite_name: String,
    pub complete: bool,
    pub recovery: String,
    pub simulated: bool,
    pub crash_delta: i64,
    pub avc_delta: i64,
    pub report_path: String,
}

/// Format classification for broadcast live video frames so `ws_hub` can deliver each viewer
/// the exact framing negotiated for its decoder (`raw-nal`, `fmp4-lowlatency`, or `mjpeg-delta`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastVideoFormat {
    StillImage,
    MjpegFromH264,
    RawH264,
    Fmp4Init,
    Fmp4Frag,
}

/// Broadcast item pushed to active WebSocket sessions for a device.
#[derive(Debug, Clone)]
pub enum WsBroadcastEvent {
    JsonText(String),
    BinaryMuxFrame(Bytes),
    /// Raw 48 kHz S16LE stereo PCM `ChannelId::Audio` mux frame delivered ONLY to
    /// WebSocket viewers that explicitly subscribed with `audio == true`.
    AudioMuxFrame(Bytes),
    /// Ephemeral live lockscreen/protected preview frame strictly restricted to authenticated
    /// local-loopback Human WebSocket sessions (`lockscreen_preview == true`).
    HumanPreviewMuxFrame {
        channel: ChannelId,
        pts_us: u64,
        bytes: Bytes,
    },
    /// Format-tagged live video `mux-frame-v1` frame supporting dual `raw-nal` + `fmp4-lowlatency`
    /// + `mjpeg-delta` broadcast with strict Human-only lockscreen preview isolation.
    VideoMuxFrame {
        channel: ChannelId,
        pts_us: u64,
        is_keyframe: bool,
        format: BroadcastVideoFormat,
        bytes: Bytes,
        codec_mime: Option<String>,
        human_preview_only: bool,
    },
}

/// Latest decoded raw planar `yuv420p` (`YU12`) `MuxFrame` carried over a depth-1 `watch` slot.
///
/// Keeping `YU12` exclusively on depth-1 `watch::channel` (never `broadcast::channel(512)` or
/// `media_recorder`) caps total YUV RAM to `<= 3.3 MiB` regardless of FPS or slow clients.
#[derive(Debug, Clone)]
pub struct LatestYuvFrame {
    pub seq: u64,
    pub channel: ChannelId,
    pub pts_us: u64,
    pub wire: Bytes,
    pub codec_mime: Option<String>,
    pub source: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct FallbackTouchGesture {
    start_x: i32,
    start_y: i32,
    last_x: i32,
    last_y: i32,
    max_dist_sq: i64,
    started_at: std::time::Instant,
}

/// Errors produced by [`DeviceManager`] initialization or operations.
#[derive(Debug, thiserror::Error)]
pub enum DeviceManagerError {
    #[error("device '{0}' not found")]
    DeviceNotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("state/auth initialization error: {0}")]
    Auth(#[from] AuthIoError),

    #[error("SQLite baseline store error: {0}")]
    Sqlite(#[from] SqliteStoreError),

    #[error("forensic bundler error: {0}")]
    Forensic(#[from] ForensicError),

    #[error("log query error: {0}")]
    Logs(#[from] LogAggregatorError),

    #[error("baseline diff error: {0}")]
    BaselineDiff(#[from] BaselineDiffError),

    #[error("anomaly log error: {0}")]
    Anomaly(#[from] AnomalyLogError),

    #[error("HIL provider error: {0}")]
    Hil(#[from] HilError),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("privacy protection active: {0}")]
    PrivacyProtected(String),

    #[error("optical capture unavailable: {0}")]
    OpticalUnavailable(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("operation failed: {0}")]
    Operation(String),
}

/// Shell execution backend bound to a [`ManagedDevice`].
///
/// Simulated devices execute inside pure in-memory [`SimulatedShellTransport`] (never spawning
/// host `/bin/sh`), while `--live-dev` physical devices execute through validated [`HdcShellTransport`].
#[derive(Debug, Clone)]
pub enum DeviceShellExecutor {
    Simulated(SentinelShellExecutor<SimulatedShellTransport>),
    Hdc(SentinelShellExecutor<HdcShellTransport>),
}

impl DeviceShellExecutor {
    /// Returns `true` when backed by the pure in-memory simulator.
    #[must_use]
    pub const fn is_simulated(&self) -> bool {
        matches!(self, Self::Simulated(_))
    }

    /// Executes a sentinel-wrapped shell command with explicit timeout.
    pub async fn execute(
        &self,
        command: &str,
        timeout: Duration,
    ) -> Result<ShellExecutionResult, SentinelError> {
        match self {
            Self::Simulated(exec) => exec.execute(command, timeout).await,
            Self::Hdc(exec) => exec.execute(command, timeout).await,
        }
    }
}

pub(crate) type SimulationInput =
    Box<dyn FnOnce() -> (Instant, TelemetrySnapshot, u64, Option<bool>) + Send>;
/// Per-device runtime container uniting adapter, FSM, media ring, logs, telemetry, and WS fanout.
pub struct ManagedDevice {
    pub identity: DeviceIdentity,
    pub adapter: Arc<dyn DeviceAdapter>,
    pub raw_capabilities: CapabilityManifest,
    pub capabilities_dto: CapabilityManifestDto,
    pub lifecycle: DeviceLifecycleHandle,
    pub media_recorder: Mutex<PrivacyAwareRingRecorder>,
    /// Gap-free live MSE fMP4 muxer for normal (non-blank) H.264 streaming.
    pub live_mse_muxer: Mutex<LiveMseMuxer>,
    /// Ephemeral RAM-only live MSE fMP4 muxer strictly for local-loopback Human lockscreen preview.
    /// NEVER written to disk or `media_recorder`; reset whenever privacy unblanks or preview stops.
    pub human_preview_mse_muxer: Mutex<LiveMseMuxer>,
    /// On-demand persistent low-delay H.264 -> MJPEG bridge for unlocked `mjpeg-delta` viewers
    /// (such as Linux WebKitGTK). Zero subprocesses when `mjpeg_viewers == 0` or `blanked == true`.
    pub normal_mjpeg_bridge: H264ToMjpegBridge,
    /// Ephemeral RAM-only H.264 -> MJPEG bridge strictly for authenticated local-loopback Human
    /// `mjpeg-delta` viewers with `lockscreen_preview == true`. Killed & cleared on unlock or 0 preview viewers.
    pub human_preview_mjpeg_bridge: H264ToMjpegBridge,
    /// On-demand persistent low-delay H.264 -> Raw YUV420P (`YU12`) bridge for unlocked
    /// `yuv420p-webgl` viewers. Zero subprocesses when `yuv_viewers == 0` or `blanked == true`.
    pub normal_yuv_bridge: H264ToMjpegBridge,
    /// Ephemeral RAM-only H.264 -> Raw YUV420P (`YU12`) bridge strictly for authenticated
    /// local-loopback Human `yuv420p-webgl` viewers with `lockscreen_preview == true`.
    pub human_preview_yuv_bridge: H264ToMjpegBridge,
    /// Depth-1 latest-frame `watch` slot for normal unlocked `YU12` frames (`None` when blanked or idle).
    pub normal_yuv_tx: watch::Sender<Option<LatestYuvFrame>>,
    /// Depth-1 latest-frame `watch` slot strictly for Human lockscreen preview `YU12` frames.
    pub human_preview_yuv_tx: watch::Sender<Option<LatestYuvFrame>>,
    /// Bounded 3-slot burst buffer preserving low-FPS jitter bursts without dropping frames.
    normal_yuv_ring: Mutex<VecDeque<LatestYuvFrame>>,
    /// Bounded 3-slot burst buffer for Human lockscreen preview `YU12` frames.
    human_preview_yuv_ring: Mutex<VecDeque<LatestYuvFrame>>,
    yuv_frame_seq: AtomicU64,
    pub visual_detector: Mutex<VisualAnomalyDetector>,
    pub physical_display_health: Mutex<PhysicalDisplayHealthMonitor>,
    last_broadcast_display_health: Mutex<PhysicalDisplayHealthStatus>,
    sample_seq: AtomicU64,
    video_rate_tracker: Mutex<InboundVideoRateTracker>,
    audio_rate_tracker: Mutex<InboundAudioRateTracker>,
    pub logs: Arc<LogAggregator>,
    pub telemetry: RwLock<(TelemetrySnapshot, u64)>,
    pub(crate) regression_lock: tokio::sync::Mutex<()>,
    model: Mutex<Option<Instant>>,
    pub(crate) simulation_input: Mutex<Option<SimulationInput>>,
    pub telemetry_history: Mutex<VecDeque<(u64, TelemetryRecord)>>,
    pub privacy_state: RwLock<PrivacyStateDto>,
    pub clipboard: Mutex<String>,
    pub ui_tree: RwLock<serde_json::Value>,
    pub transport_state: RwLock<TransportStateDto>,
    pub shell_executor: DeviceShellExecutor,
    pub input_events_dispatched: AtomicU64,
    pub idr_requests: AtomicU64,
    inbound_primary_video_frames: AtomicU64,
    inbound_audio_frames: AtomicU64,
    pub crash_count: AtomicU64,
    pub avc_count: AtomicU64,
    baseline_crash_count: AtomicU64,
    baseline_avc_count: AtomicU64,
    baseline_initialized: AtomicBool,
    kmsg_probe_state: AtomicU8,
    pub selinux_mode: RwLock<String>,
    pub last_telemetry_refresh_ms: AtomicU64,
    pub recent_log_hashes: Mutex<VecDeque<u64>>,
    pub(crate) pstore: Mutex<BootEvidence>,
    pstore_read: tokio::sync::Mutex<()>,
    pub(crate) log_tx: broadcast::Sender<(Bytes, String)>,
    pub(crate) boot_epoch: AtomicU64,
    pub(crate) stream_epoch: AtomicU64,
    log_pts_seq: AtomicU64,
    pub stream_hub: Arc<DeviceStreamHub>,
    pub live_capabilities: RwLock<CapabilityManifestDto>,
    fallback_gestures: Mutex<BTreeMap<u16, FallbackTouchGesture>>,
    agent_session: RwLock<Option<Arc<AgentSessionHandle>>>,
    live_worker_started: AtomicBool,
    agent_session_claimed: AtomicBool,
    pub(crate) deferred_video: AtomicBool,
    h264_stream_active: AtomicBool,
    virtual_rgb_optical: Mutex<Option<OwnedRgbFrame>>,
    latest_optical_forensic: Mutex<Option<PhysicalOpticalForensicSummary>>,
    pub ws_tx: broadcast::Sender<WsBroadcastEvent>,
    pub(crate) audio_tx: broadcast::Sender<Bytes>,
    pub(crate) status_tx: broadcast::Sender<String>,
}

impl ManagedDevice {
    /// Optional, explicit battery simulation. Sample the model at execution,
    /// never promote a UI snapshot to a measured frame.
    pub(crate) fn model_sample(&self) -> Option<(Instant, TelemetrySnapshot, u64, Option<bool>)> {
        let origin = (*self.model.lock())?;
        let now = Instant::now();
        let elapsed = now.duration_since(origin);
        let soc = 85_u8.saturating_sub((elapsed.as_secs() / 60).min(85) as u8);
        Some((
            now,
            TelemetrySnapshot {
                soc_pct: soc,
                battery_mv: 3300 + u32::from(soc) * 9,
                ..Default::default()
            },
            elapsed.as_micros().try_into().ok()?,
            Some(false),
        ))
    }
    #[deprecated(note = "No agent attachment to an isolated device")]
    pub fn set_agent_session(&self, handle: Arc<AgentSessionHandle>) {
        if let Err(e) = self.try_set_agent_session(handle) {
            eprintln!(
                "set_agent_session rejected: {e}. Use try_set_agent_session to handle refusal."
            );
        }
    }
    pub fn try_set_agent_session(
        &self,
        handle: Arc<AgentSessionHandle>,
    ) -> Result<(), DeviceManagerError> {
        if self.is_simulated() {
            return Err(DeviceManagerError::InvalidArgument(
                "agent attachment disabled".into(),
            ));
        }
        *self.agent_session.write() = Some(handle);
        self.agent_session_claimed.store(true, Ordering::Release);
        self.advance_stream_epoch();
        Ok(())
    }

    pub(crate) fn claim_live_worker_start(&self) -> bool {
        self.live_worker_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_live_worker_started(&self) -> bool {
        self.live_worker_started.load(Ordering::Acquire)
    }

    pub(crate) fn claim_agent_session_start(&self) -> bool {
        self.agent_session_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn release_agent_session_claim(&self) {
        self.agent_session_claimed.store(false, Ordering::Release);
    }

    /// Diagnostic snapshot only. Pre-run frames cannot certify a run.
    /// Optional one-run simulation input from an embedded simulator, never from
    /// public request parameters. Some(bypass) supplies an observed daily-mode sample.
    pub fn supply_simulation(
        &self,
        snapshot: TelemetrySnapshot,
        pts_us: u64,
        daily_bypass: Option<bool>,
    ) {
        *self.simulation_input.lock() = Some({
            let supplied = Instant::now();
            Box::new(move || (supplied, snapshot, pts_us, daily_bypass))
        });
    }

    /// One-shot local battery model, sampled inside this device's next run.
    /// Only SOC and voltage are covered. No default panel or temperature evidence.
    pub fn model_next_battery(&self, soc_pct: u8, battery_mv: u32, daily_bypass: Option<bool>) {
        let origin = Instant::now();
        *self.simulation_input.lock() = Some(Box::new(move || {
            let now = Instant::now();
            (
                now,
                TelemetrySnapshot {
                    soc_pct,
                    battery_mv,
                    ..Default::default()
                },
                now.duration_since(origin)
                    .as_micros()
                    .try_into()
                    .unwrap_or(0),
                daily_bypass,
            )
        }));
    }

    /// Returns `true` if this device runs against the pure in-memory simulator.
    #[must_use]
    pub fn is_simulated(&self) -> bool {
        self.shell_executor.is_simulated()
    }

    /// Returns the attached `uniodeck-agent` session handle, if any.
    #[must_use]
    pub fn agent_session(&self) -> Option<Arc<AgentSessionHandle>> {
        self.agent_session.read().clone()
    }

    /// Returns `true` when `uniodeck-agent` is actively connected over USB UDS or Wi-Fi `Noise_IK`.
    #[must_use]
    pub fn is_agent_connected(&self) -> bool {
        self.agent_session
            .read()
            .as_ref()
            .is_some_and(|h| h.is_connected())
    }

    /// Returns a monotonic `(stream_epoch, agent_connection_epoch)` token that advances whenever
    /// an agent session is attached, connected, reconnected, or disconnected.
    #[must_use]
    pub fn agent_connection_epoch(&self) -> (u64, u64) {
        let stream_ep = self.stream_epoch.load(Ordering::Acquire);
        let agent_ep = self
            .agent_session
            .read()
            .as_ref()
            .map_or(0, |h| h.connection_epoch());
        (stream_ep, agent_ep)
    }

    /// Simulate delayed video negotiation, with no physical source.
    pub fn defer_simulated_video(&self) {
        if self.is_simulated() {
            self.deferred_video.store(true, Ordering::Release);
        }
    }

    /// Increments the count of non-blank inbound primary video frames received from `uniodeck-agent`.
    pub fn record_inbound_primary_video_frame(&self) {
        self.record_inbound_primary_video_frame_bytes(0);
    }

    /// Records a non-blank inbound primary video frame and its payload byte count for real bitrate telemetry.
    pub fn record_inbound_primary_video_frame_bytes(&self, payload_bytes: usize) {
        let mut tracker = self.video_rate_tracker.lock();
        self.inbound_primary_video_frames
            .fetch_add(1, Ordering::Relaxed);
        tracker.record_frame(payload_bytes);
    }

    /// Records an inbound `ChannelId::Audio` PCM frame and its payload byte count.
    pub fn record_inbound_audio_frame_bytes(&self, payload_bytes: usize) {
        let mut tracker = self.audio_rate_tracker.lock();
        self.inbound_audio_frames.fetch_add(1, Ordering::Relaxed);
        tracker.record_frame(payload_bytes);
    }

    /// Ingests an inbound `ChannelId::Audio` mux frame: updates audio stats and forwards
    /// strictly to WebSocket viewers that opted into `audio == true`.
    pub fn ingest_inbound_audio_frame(&self, frame: uniodeck_proto::MuxFrame) {
        self.record_inbound_audio_frame_bytes(frame.payload.len());
        if self.stream_hub.audio_viewers() > 0
            && let Ok(encoded) = frame.encode()
        {
            self.broadcast_audio_mux_frame(Bytes::from(encoded));
        }
    }

    pub(crate) fn advance_stream_epoch(&self) {
        let mut video = self.video_rate_tracker.lock();
        let mut audio = self.audio_rate_tracker.lock();
        self.stream_epoch.fetch_add(1, Ordering::Release);
        *video = Default::default();
        *audio = Default::default();
    }

    /// Returns measured inbound primary video and audio stream stats.
    #[must_use]
    pub fn stream_stats_snapshot(&self) -> VideoStreamStatsDto {
        let mut video = self.video_rate_tracker.lock();
        let mut audio = self.audio_rate_tracker.lock();
        let now = Instant::now();
        let mut stats = video.snapshot(self.inbound_primary_video_frames(), now);
        let (audio_kbps, audio_fps) = audio.snapshot(now);
        stats.sample_seq = self.sample_seq.fetch_add(1, Ordering::Relaxed) + 1;
        stats.sampled_at_ms = now_epoch_ms();
        stats.stream_epoch = self.stream_epoch.load(Ordering::Acquire);
        stats.sample_window_ms = 1000;
        stats.video_valid = !video.samples.is_empty();
        stats.audio_valid = !audio.samples.is_empty();
        stats.stale = !stats.video_valid && !stats.audio_valid;
        stats.audio_inbound_kbps = audio_kbps;
        stats.audio_inbound_frames_per_sec = audio_fps;
        stats.audio_inbound_frames_total = self.inbound_audio_frames.load(Ordering::Relaxed);
        stats
    }

    /// Returns the total inbound `ChannelId::Audio` frames observed on this device.
    #[must_use]
    pub fn inbound_audio_frames(&self) -> u64 {
        self.inbound_audio_frames.load(Ordering::Relaxed)
    }

    /// Returns the total non-blank inbound primary video frames observed on this device.
    #[must_use]
    pub fn inbound_primary_video_frames(&self) -> u64 {
        self.inbound_primary_video_frames.load(Ordering::Relaxed)
    }

    /// Allocates a strictly unique, monotonically increasing microsecond log timestamp (`pts_us`)
    /// safe across concurrent `hilog`/`kmsg` streaming tasks (zero duplicate-`pts_us` dedup drops).
    #[must_use]
    pub fn next_monotonic_log_pts_us(&self, _wall_ms: u64) -> u64 {
        let floor = uniodeck_core::log_aggregator::ingest_now_us();
        let mut cur = self.log_pts_seq.load(Ordering::Acquire);
        loop {
            let next = cur.max(floor).saturating_add(1);
            match self.log_pts_seq.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Appends a device log entry to [`LogAggregator`] and feeds the L1 physical display health probe.
    pub fn push_device_log(
        &self,
        pts_us: u64,
        wall_ts_ms: u64,
        source: LogSource,
        level: LogLevel,
        line: String,
    ) -> Option<u64> {
        self.ingest_log(
            pts_us,
            uniodeck_proto::LogEntry::new(source, level, wall_ts_ms, line),
            "host_mono",
            None,
        )
    }

    pub(crate) fn ingest_log(
        &self,
        pts_us: u64,
        entry: uniodeck_proto::LogEntry,
        clock: &str,
        wire: Option<Bytes>,
    ) -> Option<u64> {
        let source = entry.source;
        let level = entry.level;
        let line = &entry.line;
        let obs_ms = now_epoch_ms();
        let matched = {
            let mut mon = self.physical_display_health.lock();
            mon.set_virtual_stream_active(
                self.stream_hub.active_viewers() > 0 || self.inbound_primary_video_frames() > 0,
            );
            mon.observe_log(obs_ms, source, level, line)
        };
        let clock = if source == LogSource::Pstore {
            "historical"
        } else {
            clock
        };
        let stored = self.logs.ingest(
            pts_us,
            entry,
            clock,
            self.boot_epoch.load(Ordering::Acquire),
            self.stream_epoch.load(Ordering::Acquire),
        );
        let seq = Some(stored.seq);
        if let Some(bytes) = wire
            && self.log_tx.receiver_count() > 0
        {
            let text=serde_json::json!({"type":"log","entry":crate::http_api::WireLogEntryDto::from(stored)}).to_string();
            let _ = self.log_tx.send((bytes, text));
        }
        if matched {
            self.maybe_broadcast_physical_display_health(obs_ms);
        }
        seq
    }

    /// Evaluates current L1 physical display health using host monotonic observation time.
    #[must_use]
    pub fn physical_display_health_snapshot(&self) -> PhysicalDisplayHealthSnapshot {
        let mut mon = self.physical_display_health.lock();
        mon.set_virtual_stream_active(
            self.stream_hub.active_viewers() > 0 || self.inbound_primary_video_frames() > 0,
        );
        let eval_ms = now_epoch_ms().max(mon.last_observed_wall_ms());
        mon.evaluate_at(eval_ms)
    }

    fn maybe_broadcast_physical_display_health(&self, eval_ms: u64) {
        let snap = {
            let mut mon = self.physical_display_health.lock();
            mon.set_virtual_stream_active(
                self.stream_hub.active_viewers() > 0 || self.inbound_primary_video_frames() > 0,
            );
            let target_ms = eval_ms.max(mon.last_observed_wall_ms());
            mon.evaluate_at(target_ms)
        };
        let mut prev = self.last_broadcast_display_health.lock();
        if *prev != snap.status {
            let old_status = *prev;
            *prev = snap.status;
            drop(prev);
            let notable = matches!(
                old_status,
                PhysicalDisplayHealthStatus::Degraded
                    | PhysicalDisplayHealthStatus::PhysicalDisplayStall
            ) || matches!(
                snap.status,
                PhysicalDisplayHealthStatus::Degraded
                    | PhysicalDisplayHealthStatus::PhysicalDisplayStall
            );
            if notable {
                self.broadcast_json(&serde_json::json!({
                    "type": "physical_display_health",
                    "device_id": self.identity.device_id,
                    "physical_display_health": snap,
                    "physical_stall_detected": snap.stall_detected,
                }));
            }
        }
    }

    /// Updates whether the active live video stream is native H.264 Annex-B.
    pub fn set_h264_stream_active(&self, active: bool) {
        self.h264_stream_active.store(active, Ordering::Release);
    }

    /// Returns `true` when the active live video stream is native H.264 Annex-B (e.g., `libuniodeck_uitest_ext.so` or DevTap).
    #[must_use]
    pub fn is_h264_stream_active(&self) -> bool {
        self.h264_stream_active.load(Ordering::Acquire)
            || self
                .agent_session
                .read()
                .as_ref()
                .is_some_and(|h| h.h264_stream_active())
    }

    /// Returns the current viewer stream requirements `(primary, secondary, audio)`.
    #[must_use]
    pub fn viewer_stream_requirements(&self) -> (bool, bool, bool) {
        self.stream_hub.requirements()
    }

    /// Computes the dynamic primary stream target FPS from live device capabilities (`60..=120`).
    #[must_use]
    pub fn target_stream_fps(&self) -> u32 {
        let raw_max = self.live_capabilities.read().max_fps;
        if raw_max == 0 {
            120
        } else {
            raw_max.clamp(60, 120)
        }
    }

    /// Pushes current viewer subscription state (`0` viewers => stop streaming) to `uniodeck-agent`.
    pub fn sync_agent_stream_control(&self) {
        let (pri, sec, want_aud) = self.stream_hub.requirements();
        let aud = want_aud && self.live_capabilities.read().audio_loopback;
        let allow_preview = self.stream_hub.allow_human_lockscreen_preview();
        let target_fps = self.target_stream_fps();
        if let Some(agent) = self.agent_session() {
            let _ = agent.set_stream_control(pri, sec, aud, target_fps, allow_preview);
        }
    }

    pub(crate) fn next_yuv_seq(&self) -> u64 {
        self.yuv_frame_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Enqueues a normal unlocked `YU12` frame into the 3-slot burst buffer and updates `watch`.
    pub fn push_normal_yuv_frame(&self, frame: LatestYuvFrame) {
        {
            let mut ring = self.normal_yuv_ring.lock();
            while ring.len() >= MAX_YUV_RING_FRAMES {
                ring.pop_front();
            }
            ring.push_back(frame.clone());
        }
        let _ = self.normal_yuv_tx.send_replace(Some(frame));
    }

    /// Enqueues a Human lockscreen-preview `YU12` frame into the 3-slot burst buffer and updates `watch`.
    pub fn push_human_preview_yuv_frame(&self, frame: LatestYuvFrame) {
        {
            let mut ring = self.human_preview_yuv_ring.lock();
            while ring.len() >= MAX_YUV_RING_FRAMES {
                ring.pop_front();
            }
            ring.push_back(frame.clone());
        }
        let _ = self.human_preview_yuv_tx.send_replace(Some(frame));
    }

    /// Drains unseen normal `YU12` frames for one WebSocket consumer, preserving 2-3 frame bursts
    /// under low/medium FPS (`>= 18 ms` spacing) while coalescing high-FPS backpressure (`> 55 fps`).
    pub fn take_pending_normal_yuv_frames(
        &self,
        last_seq: &mut u64,
        watch_latest: Option<LatestYuvFrame>,
    ) -> Vec<LatestYuvFrame> {
        let frames: Vec<LatestYuvFrame> = self
            .normal_yuv_ring
            .lock()
            .iter()
            .filter(|f| f.seq > *last_seq)
            .cloned()
            .collect();
        select_yuv_burst_frames(frames, watch_latest, last_seq)
    }

    /// Drains unseen Human lockscreen-preview `YU12` frames for one Human preview consumer.
    pub fn take_pending_human_preview_yuv_frames(
        &self,
        last_seq: &mut u64,
        watch_latest: Option<LatestYuvFrame>,
    ) -> Vec<LatestYuvFrame> {
        let frames: Vec<LatestYuvFrame> = self
            .human_preview_yuv_ring
            .lock()
            .iter()
            .filter(|f| f.seq > *last_seq)
            .cloned()
            .collect();
        select_yuv_burst_frames(frames, watch_latest, last_seq)
    }

    /// Returns the highest sequence number currently present in the normal YUV burst ring or watch slot.
    #[must_use]
    pub fn latest_normal_yuv_seq(&self) -> u64 {
        let ring_max = self
            .normal_yuv_ring
            .lock()
            .iter()
            .map(|f| f.seq)
            .max()
            .unwrap_or(0);
        let watch_seq = self.normal_yuv_tx.borrow().as_ref().map_or(0, |f| f.seq);
        ring_max.max(watch_seq)
    }

    /// Returns the highest sequence number currently present in the Human preview YUV burst ring or watch slot.
    #[must_use]
    pub fn latest_human_preview_yuv_seq(&self) -> u64 {
        let ring_max = self
            .human_preview_yuv_ring
            .lock()
            .iter()
            .map(|f| f.seq)
            .max()
            .unwrap_or(0);
        let watch_seq = self
            .human_preview_yuv_tx
            .borrow()
            .as_ref()
            .map_or(0, |f| f.seq);
        ring_max.max(watch_seq)
    }

    /// Immediately resets the normal `YU12` bridge and clears the burst ring + watch slot to `None`.
    pub fn clear_normal_yuv_stream(&self) {
        self.normal_yuv_bridge.reset();
        self.normal_yuv_ring.lock().clear();
        let _ = self.normal_yuv_tx.send_replace(None);
    }

    /// Immediately resets the Human lockscreen-preview `YU12` bridge and clears ring + watch slot to `None`.
    pub fn clear_human_preview_yuv_stream(&self) {
        self.human_preview_yuv_bridge.reset();
        self.human_preview_yuv_ring.lock().clear();
        let _ = self.human_preview_yuv_tx.send_replace(None);
    }

    /// Resets all on-demand MJPEG and YUV420P decode bridges and clears both YUV watch slots.
    pub fn reset_all_video_bridges(&self) {
        self.normal_mjpeg_bridge.reset();
        self.human_preview_mjpeg_bridge.reset();
        self.clear_normal_yuv_stream();
        self.clear_human_preview_yuv_stream();
    }

    /// Updates active transport link metadata and broadcasts live `device_status` + `stream_control_ack`
    /// notices so open Web/Desktop UI clients immediately reflect USB UDS / Wi-Fi Noise_IK upgrades.
    pub fn set_active_transport(&self, active_link: &str, wifi_connected: bool) {
        {
            let mut tr = self.transport_state.write();
            tr.active_link = active_link.to_owned();
            if active_link == "usb_uds" || active_link == "usb" {
                tr.usb_connected = true;
            }
            if wifi_connected {
                tr.wifi_connected = true;
            }
        }
        let (pri, sec, aud) = self.viewer_stream_requirements();
        let src = self.stream_source_label();
        let ack = serde_json::json!({
            "type": "stream_control_ack",
            "ok": true,
            "primary": pri,
            "secondary": sec,
            "audio": aud,
            "source": src,
            "transport": src,
            "active_link": active_link,
        });
        self.broadcast_json(&ack);
        self.stream_hub.notify_state_changed();
    }

    /// Marks Wi-Fi `Noise_IK` standby readiness once TOFU pairing records a reachable `wlan_ip:port`.
    pub fn set_wifi_standby_ready(&self, ready: bool) {
        let mut tr = self.transport_state.write();
        tr.wifi_connected = ready;
    }

    /// Updates runtime negotiated capabilities reported by `uniodeck-agent`, preserving adapter
    /// high-DPI resolution metadata when the agent reports generic placeholders or zero dimensions,
    /// as well as host-verified `kmsg_pstore` probe results.
    pub fn update_live_capabilities(&self, mut caps: CapabilityManifestDto) {
        if caps.primary_width == 0
            || caps.primary_height == 0
            || (caps.primary_width == 1080
                && caps.primary_height == 2400
                && self.raw_capabilities.primary_width > 1080)
        {
            caps.primary_width = self.raw_capabilities.primary_width;
            caps.primary_height = self.raw_capabilities.primary_height;
        }
        if caps.secondary_width == 0 || caps.secondary_height == 0 {
            caps.secondary_width = self.raw_capabilities.secondary_width;
            caps.secondary_height = self.raw_capabilities.secondary_height;
        }
        match self.kmsg_probe_state.load(Ordering::Acquire) {
            1 => {
                caps.kmsg_pstore = false;
                upsert_kmsg_detail(&mut caps.details, false, "kmsg_permission_denied");
            }
            2 => {
                caps.kmsg_pstore = true;
                upsert_kmsg_detail(&mut caps.details, true, "kmsg_probe_verified");
            }
            _ => {}
        }
        self.media_recorder
            .lock()
            .set_atomic_privacy_blank(caps.atomic_privacy_blank);
        let kmsg_available = caps.kmsg_pstore;
        *self.live_capabilities.write() = caps;
        let obs_ms = now_epoch_ms();
        {
            self.physical_display_health
                .lock()
                .set_kmsg_pstore_available(kmsg_available);
        }
        self.maybe_broadcast_physical_display_health(obs_ms);
    }

    /// Reverts runtime capabilities on physical agent disconnect back to unverified baseline.
    pub fn reset_live_capabilities_on_disconnect(&self) {
        if self.is_simulated() {
            return;
        }
        let mut caps = unverified_physical_live_capabilities(&self.capabilities_dto);
        match self.kmsg_probe_state.load(Ordering::Acquire) {
            1 => {
                caps.kmsg_pstore = false;
                upsert_kmsg_detail(&mut caps.details, false, "kmsg_permission_denied");
            }
            2 => {
                caps.kmsg_pstore = true;
                upsert_kmsg_detail(&mut caps.details, true, "kmsg_probe_verified");
            }
            _ => {}
        }
        self.media_recorder.lock().set_atomic_privacy_blank(false);
        let kmsg_available = caps.kmsg_pstore;
        *self.live_capabilities.write() = caps;
        self.physical_display_health
            .lock()
            .set_kmsg_pstore_available(kmsg_available);
    }

    /// Synchronizes host-verified `kmsg_pstore` capability state into `live_capabilities`.
    pub fn sync_kmsg_capability(&self, available: bool) {
        self.kmsg_probe_state
            .store(if available { 2 } else { 1 }, Ordering::Release);
        {
            let mut caps = self.live_capabilities.write();
            caps.kmsg_pstore = available;
            upsert_kmsg_detail(
                &mut caps.details,
                available,
                if available {
                    "kmsg_probe_verified"
                } else {
                    "kmsg_permission_denied"
                },
            );
        }
        self.physical_display_health
            .lock()
            .set_kmsg_pstore_available(available);
        self.maybe_broadcast_physical_display_health(now_epoch_ms());
    }

    /// Latches the initial pre-run / connection-time crash and AVC inventory baseline once.
    pub fn capture_initial_anomaly_baseline(&self, crash_count: u64, avc_count: u64) {
        if self
            .baseline_initialized
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.baseline_crash_count
                .store(crash_count, Ordering::Release);
            self.baseline_avc_count.store(avc_count, Ordering::Release);
        }
    }

    /// Explicitly resets the crash and AVC inventory baseline snapshot.
    pub fn reset_anomaly_baseline(&self, crash_count: u64, avc_count: u64) {
        self.baseline_crash_count
            .store(crash_count, Ordering::Release);
        self.baseline_avc_count.store(avc_count, Ordering::Release);
        self.crash_count.store(crash_count, Ordering::Release);
        self.avc_count.store(avc_count, Ordering::Release);
        self.baseline_initialized.store(true, Ordering::Release);
    }

    /// Returns the latched baseline crash count (`0` if uninitialized).
    #[must_use]
    pub fn baseline_crash_count(&self) -> u64 {
        if self.baseline_initialized.load(Ordering::Acquire) {
            self.baseline_crash_count.load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// Returns the latched baseline SELinux AVC count (`0` if uninitialized).
    #[must_use]
    pub fn baseline_avc_count(&self) -> u64 {
        if self.baseline_initialized.load(Ordering::Acquire) {
            self.baseline_avc_count.load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// Returns a human-readable label for the active live video source.
    #[must_use]
    pub fn stream_source_label(&self) -> &'static str {
        if self.is_simulated() {
            return "simulated";
        }
        if let Some(agent) = self.agent_session()
            && agent.is_connected()
        {
            if agent.dev_tap_ready() {
                return "dev_tap";
            }
            let h264 = self.is_h264_stream_active();
            return match agent.link_kind() {
                AgentLinkKind::UsbUds => {
                    if h264 {
                        "agent_usb_h264"
                    } else {
                        "agent_usb"
                    }
                }
                AgentLinkKind::WifiNoiseIk => {
                    if h264 {
                        "agent_wifi_h264"
                    } else {
                        "agent_wifi"
                    }
                }
                AgentLinkKind::Disconnected => "portable_2a",
            };
        }
        "portable_2a"
    }

    /// Returns the canonical wire string for the current lifecycle substate.
    #[must_use]
    pub fn substate_str(&self) -> &'static str {
        substate_to_str(self.lifecycle.state())
    }

    /// Updates telemetry snapshot and appends to the bounded telemetry history ring.
    pub fn update_telemetry(&self, snapshot: TelemetrySnapshot, pts_us: u64) {
        let prev_awake = {
            let mut guard = self.telemetry.write();
            let prev = guard.0.primary_dpms_on() || guard.0.secondary_dpms_on();
            *guard = (snapshot, pts_us);
            prev
        };
        let obs_ms = now_epoch_ms();
        let mut hist = self.telemetry_history.lock();
        if hist.len() >= MAX_TELEMETRY_HISTORY {
            hist.pop_front();
        }
        hist.push_back((
            uniodeck_proto::ingest_now_us(),
            TelemetryRecord {
                pts_us,
                wall_ms: obs_ms,
                snapshot,
            },
        ));
        drop(hist);
        {
            let mut mon = self.physical_display_health.lock();
            mon.set_virtual_stream_active(
                self.stream_hub.active_viewers() > 0 || self.inbound_primary_video_frames() > 0,
            );
            mon.observe_telemetry(
                obs_ms,
                snapshot.primary_dpms_on(),
                snapshot.brightness_primary,
                snapshot.fps_x10_primary,
                snapshot.dropped_frames_total,
                self.inbound_primary_video_frames(),
            );
        }
        self.maybe_broadcast_physical_display_health(obs_ms);
        let now_awake = snapshot.primary_dpms_on() || snapshot.secondary_dpms_on();
        if !prev_awake && now_awake && !self.is_simulated() {
            let (pri, sec, _) = self.viewer_stream_requirements();
            if pri || sec {
                self.sync_agent_stream_control();
                if let Some(agent) = self.agent_session() {
                    if pri {
                        let _ = agent.trigger_idr_warmup(0);
                    } else if sec {
                        let _ = agent.request_idr(1);
                    }
                }
            }
        }
    }

    /// Sets current privacy blanking state and broadcasts a `privacy_state` WS JSON notification.
    pub fn set_privacy_state(&self, state: PrivacyStateDto) {
        let msg = serde_json::json!({
            "type": "privacy_state",
            "blanked": state.blanked,
            "flag_secure": state.flag_secure,
            "lockscreen_active": state.lockscreen_active,
            "password_input_focused": state.password_input_focused,
            "reason": state.reason,
        });
        let prev_blanked = {
            let mut guard = self.privacy_state.write();
            let prev = guard.blanked;
            *guard = state.clone();
            prev
        };
        if state.blanked && !prev_blanked {
            self.live_mse_muxer.lock().reset();
            self.normal_mjpeg_bridge.reset();
            self.clear_normal_yuv_stream();
        } else if !state.blanked && prev_blanked {
            self.human_preview_mse_muxer.lock().reset();
            self.human_preview_mjpeg_bridge.reset();
            self.clear_human_preview_yuv_stream();
            if let Some(agent) = self.agent_session() {
                let _ = agent.request_idr(0);
            }
        }
        let _ = self.status_tx.send(msg.to_string());
    }

    /// Updates the reported SELinux enforcement mode string (`Permissive` / `Enforcing`).
    pub fn set_selinux_mode(&self, mode: impl Into<String>) {
        *self.selinux_mode.write() = mode.into();
    }

    /// Increments the tracked device crash counter.
    pub fn record_crash(&self, delta: u64) {
        self.crash_count.fetch_add(delta, Ordering::Relaxed);
    }

    /// Increments the tracked SELinux AVC denial counter.
    pub fn record_avc(&self, delta: u64) {
        self.avc_count.fetch_add(delta, Ordering::Relaxed);
    }

    /// Computes total observed current-boot crash count combining explicit counter and aggregated
    /// fatal/crash logs (excluding historical previous-boot `LogSource::Pstore` ramoops entries).
    #[must_use]
    pub fn observed_crash_count(&self) -> u64 {
        let log_crashes = self
            .logs
            .snapshot_pts_range(None, None)
            .iter()
            .filter(|e| {
                e.source != LogSource::Pstore
                    && (e.level == LogLevel::Fatal || line_indicates_crash(&e.line))
            })
            .count() as u64;
        self.crash_count.load(Ordering::Relaxed).max(log_crashes)
    }

    /// Computes total observed AVC count combining explicit counter and aggregated AVC logs.
    #[must_use]
    pub fn observed_avc_count(&self) -> u64 {
        let log_avcs = self
            .logs
            .snapshot_pts_range(None, None)
            .iter()
            .filter(|e| e.source == LogSource::Avc)
            .count() as u64;
        self.avc_count.load(Ordering::Relaxed).max(log_avcs)
    }

    /// Dispatches a validated 24-byte `CH_INPUT` binary event to the target device transport:
    /// prefers connected `uniodeck-agent` (USB UDS `<1ms` or Wi-Fi `Noise_IK` `<5ms`), then
    /// falls back to `HdcShellTransport` `/system/bin/uinput` for physical devices.
    pub async fn dispatch_input_event(
        &self,
        event: &InputEvent,
    ) -> Result<String, DeviceManagerError> {
        self.stream_hub.notify_interaction();
        let normalized_event = normalize_input_event_for_ohos(*event);
        let argv = Portable2aCommandBuilder::uinput_from_event(&normalized_event)
            .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
        let detail = if self.shell_executor.is_simulated() {
            format!("simulated_uinput {}", argv.join(" "))
        } else if let Some(agent) = self.agent_session()
            && agent.send_input(&normalized_event)
        {
            format!(
                "agent_input({}) kind={:?}",
                agent.link_kind().as_str(),
                normalized_event.event_kind
            )
        } else {
            // Portable 2A HDC-shell fallback: synthesize valid single-process OHOS uinput commands
            // (click / long-press / 4-coordinate swipe / atomic key tap) so drags never invoke
            // invalid 2-arg `-T -m` or exit-code-2 orphan `-K -d`.
            let fallback_argv = self.synthesize_fallback_uinput_argv(&normalized_event)?;
            if let Some(cmd_argv) = fallback_argv {
                let cmdline = format_shell_argv(&cmd_argv);
                let _transport_guard = self.lifecycle.transport_lock().acquire("ws_ch_input").await;
                let res = self
                    .shell_executor
                    .execute(&cmdline, Duration::from_secs(5))
                    .await
                    .map_err(|e| {
                        DeviceManagerError::Operation(format!("uinput dispatch failed: {e}"))
                    })?;
                if res.timed_out || res.exit_code != 0 {
                    return Err(DeviceManagerError::Operation(format!(
                        "uinput exited with code {} (timed_out={})",
                        res.exit_code, res.timed_out
                    )));
                }
                format!("dispatched {}", cmd_argv.join(" "))
            } else {
                format!("queued_gesture kind={:?}", normalized_event.event_kind)
            }
        };

        self.input_events_dispatched.fetch_add(1, Ordering::Relaxed);
        if !self.privacy_state.read().blanked {
            let now_ms = now_epoch_ms();
            let _ = self.push_device_log(
                self.next_monotonic_log_pts_us(now_ms),
                now_ms,
                LogSource::Agent,
                LogLevel::Debug,
                format!("ws_ch_input kind={:?}", event.event_kind),
            );
        }
        Ok(detail)
    }

    /// Routes a WebSocket `request_idr` command to the active capture strategy, stream hub, and
    /// `uniodeck-agent` session.
    pub async fn request_idr(&self, display_id: DisplayId) -> u64 {
        let count = self.idr_requests.fetch_add(1, Ordering::Relaxed) + 1;
        self.stream_hub.request_idr();
        if let Some(agent) = self.agent_session() {
            let _ = agent.request_idr(display_id.as_u8());
        }
        if let Some(strategy) = self.adapter.capture_strategy() {
            let _ = strategy.request_keyframe(display_id).await;
        }
        let now_ms = now_epoch_ms();
        let _ = self.push_device_log(
            self.next_monotonic_log_pts_us(now_ms),
            now_ms,
            LogSource::Agent,
            LogLevel::Info,
            format!("request_idr display={} count={count}", display_id.as_u8()),
        );
        count
    }

    fn synthesize_fallback_uinput_argv(
        &self,
        ev: &InputEvent,
    ) -> Result<Option<Vec<String>>, DeviceManagerError> {
        match ev.event_kind {
            InputEventKind::TouchDown => {
                let mut map = self.fallback_gestures.lock();
                map.insert(
                    ev.pointer_or_slot,
                    FallbackTouchGesture {
                        start_x: ev.x_or_keycode,
                        start_y: ev.y_or_scancode,
                        last_x: ev.x_or_keycode,
                        last_y: ev.y_or_scancode,
                        max_dist_sq: 0,
                        started_at: std::time::Instant::now(),
                    },
                );
                Ok(None)
            }
            InputEventKind::TouchMove => {
                let mut map = self.fallback_gestures.lock();
                if let Some(g) = map.get_mut(&ev.pointer_or_slot) {
                    g.last_x = ev.x_or_keycode;
                    g.last_y = ev.y_or_scancode;
                    let dx = i64::from(ev.x_or_keycode) - i64::from(g.start_x);
                    let dy = i64::from(ev.y_or_scancode) - i64::from(g.start_y);
                    g.max_dist_sq = g.max_dist_sq.max(dx * dx + dy * dy);
                }
                Ok(None)
            }
            InputEventKind::TouchUp => {
                let gesture = self.fallback_gestures.lock().remove(&ev.pointer_or_slot);
                let Some(g) = gesture else {
                    return Portable2aCommandBuilder::uinput_touch_click(
                        ev.x_or_keycode.max(0),
                        ev.y_or_scancode.max(0),
                    )
                    .map(Some)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()));
                };
                let end_x = ev.x_or_keycode.max(0);
                let end_y = ev.y_or_scancode.max(0);
                let dx = i64::from(end_x) - i64::from(g.start_x);
                let dy = i64::from(end_y) - i64::from(g.start_y);
                let dist_sq = g.max_dist_sq.max(dx * dx + dy * dy);
                let dur_ms = u32::try_from(g.started_at.elapsed().as_millis()).unwrap_or(200);
                let argv = if dist_sq >= 18 * 18 {
                    Portable2aCommandBuilder::uinput_touch_swipe(
                        g.start_x.max(0),
                        g.start_y.max(0),
                        end_x,
                        end_y,
                        dur_ms.clamp(80, 1500),
                    )
                } else if dur_ms >= 450 {
                    Portable2aCommandBuilder::uinput_touch_long_press(
                        g.start_x.max(0),
                        g.start_y.max(0),
                        dur_ms.clamp(450, 3000),
                    )
                } else {
                    Portable2aCommandBuilder::uinput_touch_click(end_x, end_y)
                }
                .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                Ok(Some(argv))
            }
            InputEventKind::AbortAllTouch => {
                self.fallback_gestures.lock().clear();
                Ok(None)
            }
            InputEventKind::KeyDown => Portable2aCommandBuilder::uinput_key_tap(ev.x_or_keycode)
                .map(Some)
                .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string())),
            InputEventKind::KeyUp => Ok(None),
            InputEventKind::Scroll => Portable2aCommandBuilder::uinput_from_event(ev)
                .map(Some)
                .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string())),
        }
    }

    /// Broadcasts a raw binary `mux-frame-v1` frame to all connected WebSocket clients.
    pub fn broadcast_mux_frame(&self, frame_bytes: Bytes) {
        let _ = self
            .ws_tx
            .send(WsBroadcastEvent::BinaryMuxFrame(frame_bytes));
    }

    /// Broadcasts a `ChannelId::Audio` mux frame strictly to audio-subscribed WebSocket clients.
    pub fn broadcast_audio_mux_frame(&self, frame_bytes: Bytes) {
        let _ = self.audio_tx.send(frame_bytes);
    }

    /// Broadcasts an ephemeral live lockscreen preview frame strictly to local-loopback Human WS
    /// clients that opted into lockscreen preview (never to AI/Agent sockets or forensic disk).
    pub fn broadcast_human_preview_mux_frame(
        &self,
        channel: ChannelId,
        pts_us: u64,
        frame_bytes: Bytes,
    ) {
        let _ = self.ws_tx.send(WsBroadcastEvent::HumanPreviewMuxFrame {
            channel,
            pts_us,
            bytes: frame_bytes,
        });
    }

    /// Broadcasts a format-tagged live video `mux-frame-v1` frame (`StillImage`, `RawH264`,
    /// `Fmp4Init`, or `Fmp4Frag`) with explicit Human-only lockscreen preview isolation.
    #[allow(clippy::too_many_arguments)]
    pub fn broadcast_video_mux_frame(
        &self,
        channel: ChannelId,
        pts_us: u64,
        is_keyframe: bool,
        format: BroadcastVideoFormat,
        frame_bytes: Bytes,
        codec_mime: Option<String>,
        human_preview_only: bool,
    ) {
        let _ = self.ws_tx.send(WsBroadcastEvent::VideoMuxFrame {
            channel,
            pts_us,
            is_keyframe,
            format,
            bytes: frame_bytes,
            codec_mime,
            human_preview_only,
        });
    }

    /// Broadcasts a JSON text notification to all connected WebSocket clients.
    pub fn broadcast_json(&self, value: &serde_json::Value) {
        let _ = self.status_tx.send(value.to_string());
    }

    /// Injects or clears an explicit `Rgb888` virtual frame for offline L3 optical comparison.
    pub fn set_virtual_rgb_frame_for_optical(&self, frame: Option<OwnedRgbFrame>) {
        *self.virtual_rgb_optical.lock() = frame;
    }

    #[must_use]
    pub fn latest_virtual_rgb_for_optical(&self) -> Option<OwnedRgbFrame> {
        self.virtual_rgb_optical.lock().clone()
    }

    pub fn set_latest_optical_forensic_summary(&self, summary: PhysicalOpticalForensicSummary) {
        *self.latest_optical_forensic.lock() = Some(summary);
    }

    #[must_use]
    pub fn latest_optical_forensic_summary(&self) -> Option<PhysicalOpticalForensicSummary> {
        self.latest_optical_forensic.lock().clone()
    }
}

/// Central daemon composition root coordinating adapters, devices, LeaseGate, logs, SQLite, and HIL.
pub struct DeviceManager {
    runtime_mode: DaemonProfile,
    state_dir: PathBuf,
    hdc_bin: String,
    fastboot_bin: String,
    adapters: Vec<Arc<dyn DeviceAdapter>>,
    devices: RwLock<BTreeMap<String, Arc<ManagedDevice>>>,
    lease_gates: Arc<LeaseGateManager>,
    external_lease: Arc<dyn ExternalLeaseProvider>,
    bundler: Arc<ForensicBundler>,
    store: Arc<SqliteStore>,
    hil: Arc<SimulatedHilProvider>,
    tofu_store: Option<Arc<HostTofuStore>>,
    optical: Arc<PhysicalOpticalManager>,
    live_runtime_enabled: AtomicBool,
    live_runtime: RwLock<Option<(std::sync::Weak<DeviceManager>, watch::Receiver<bool>)>>,
    last_activity_ms: Arc<AtomicU64>,
    active_ws_connections: Arc<AtomicUsize>,
}

impl DeviceManager {
    #[deprecated(note = "Live agent runtime requires independent physical authority")]
    pub fn enable_live_agent_runtime(
        &self,
        manager: Arc<DeviceManager>,
        shutdown: watch::Receiver<bool>,
    ) {
        if let Err(e) = self.try_enable_live_agent_runtime(manager, shutdown) {
            eprintln!(
                "enable_live_agent_runtime rejected: {e}. Use try_enable_live_agent_runtime to handle refusal."
            );
        }
    }

    pub fn try_enable_live_agent_runtime(
        &self,
        manager: Arc<DeviceManager>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), DeviceManagerError> {
        if self.runtime_mode != DaemonProfile::LiveDev {
            return Err(DeviceManagerError::InvalidArgument(
                "live agent disabled".into(),
            ));
        }
        *self.live_runtime.write() = Some((Arc::downgrade(&manager), shutdown));
        self.live_runtime_enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// Returns active daemon operational profile (`OfflineSimulation` or `LiveDev`).
    #[must_use]
    pub const fn runtime_mode(&self) -> DaemonProfile {
        self.runtime_mode
    }

    /// Records HTTP/WS activity timestamp for `--idle-exit-secs` watchdog tracking.
    pub fn touch_activity(&self) {
        self.last_activity_ms
            .store(now_epoch_ms(), Ordering::Release);
    }

    /// Returns the most recent activity epoch millisecond timestamp.
    #[must_use]
    pub fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Acquire)
    }

    /// Returns the current number of connected WebSocket clients.
    #[must_use]
    pub fn active_ws_connections(&self) -> usize {
        self.active_ws_connections.load(Ordering::Acquire)
    }

    /// Acquires an RAII guard incrementing active WebSocket count until dropped.
    #[must_use]
    pub fn ws_connection_guard(&self) -> WsConnectionGuard {
        self.active_ws_connections.fetch_add(1, Ordering::AcqRel);
        self.touch_activity();
        WsConnectionGuard {
            active_ws: Arc::clone(&self.active_ws_connections),
            last_activity_ms: Arc::clone(&self.last_activity_ms),
        }
    }

    /// Overrides host `hdc` / `fastboot` binary paths inside offline unit tests.
    pub fn set_tool_bins_for_test(&mut self, hdc_bin: &str, fastboot_bin: &str) {
        self.hdc_bin = hdc_bin.to_owned();
        self.fastboot_bin = fastboot_bin.to_owned();
    }
    pub async fn register_offline_model(
        &self,
        identity: DeviceIdentity,
    ) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        let dev = self.register_simulated_device(identity).await?;
        *dev.model.lock() = Some(Instant::now());
        Ok(dev)
    }

    /// Builds the composition root, initializing SQLite WAL, ForensicBundler, LeaseGateManager,
    /// SimulatedHilProvider and offline adapter metadata only.
    pub fn new(
        state_dir: PathBuf,
        tokens: TokenConfig,
        registry_path: Option<PathBuf>,
        lease_config: LeaseGateConfig,
    ) -> Result<Self, DeviceManagerError> {
        if registry_path.is_some() || std::env::var_os("UNIODECK_REGISTRY_PATH").is_some() {
            return Err(DeviceManagerError::InvalidArgument(
                "managed reads require supervised entry".into(),
            ));
        }
        Self::offline_with_lease(
            state_dir,
            tokens,
            Arc::new(StaticUnlockedLeaseProvider),
            lease_config,
        )
    }

    pub(crate) fn offline_with_lease(
        state_dir: PathBuf,
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
        lease_config: LeaseGateConfig,
    ) -> Result<Self, DeviceManagerError> {
        ensure_state_dir_0700(&state_dir)?;
        let lease_gates = Arc::new(LeaseGateManager::isolated(
            tokens,
            Arc::clone(&external_lease),
            lease_config,
        ));
        let bundler = Arc::new(ForensicBundler::new(&state_dir)?);
        let store = Arc::new(SqliteStore::open_in_state_dir(&state_dir)?);
        let hil = Arc::new(SimulatedHilProvider::new(SimulatorConfig::default()));
        let optical = Arc::new(PhysicalOpticalManager::new(state_dir.clone())?);
        #[allow(unused_mut)]
        let mut adapters: Vec<Arc<dyn DeviceAdapter>> = vec![Arc::new(GenericOhosAdapter::new())];

        let hdc_bin = std::env::var("UNIODECK_HDC_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "hdc".to_owned());
        let fastboot_bin = std::env::var("UNIODECK_FASTBOOT_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "fastboot".to_owned());

        Ok(Self {
            runtime_mode: DaemonProfile::OfflineSimulation,
            state_dir,
            hdc_bin,
            fastboot_bin,
            adapters,
            devices: RwLock::new(BTreeMap::new()),
            lease_gates,
            external_lease,
            bundler,
            store,
            hil,
            tofu_store: None,
            optical,
            live_runtime_enabled: AtomicBool::new(false),
            live_runtime: RwLock::new(None),
            last_activity_ms: Arc::new(AtomicU64::new(now_epoch_ms())),
            active_ws_connections: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Builds a `live-dev-v2` composition root supporting controlled physical discovery,
    /// `HdcShellTransport`, TOFU keystore, `RegistryWatcher`, and `/proc/locks` flock inspection.
    pub fn new_live_dev(
        state_dir: PathBuf,
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
        lease_config: LeaseGateConfig,
        external_lock_path: Option<PathBuf>,
    ) -> Result<Self, DeviceManagerError> {
        ensure_state_dir_0700(&state_dir)?;
        let lease_gates = Arc::new(
            LeaseGateManager::isolated(tokens, Arc::clone(&external_lease), lease_config)
                .with_external_lock(external_lock_path, false),
        );
        let bundler = Arc::new(ForensicBundler::new(&state_dir)?);
        let store = Arc::new(SqliteStore::open_in_state_dir(&state_dir)?);
        let hil = Arc::new(SimulatedHilProvider::new(SimulatorConfig::default()));
        let tofu_store = Arc::new(
            HostTofuStore::load_or_create(&state_dir).map_err(DeviceManagerError::Operation)?,
        );
        let optical = Arc::new(PhysicalOpticalManager::new(state_dir.clone())?);
        #[allow(unused_mut)]
        let mut adapters: Vec<Arc<dyn DeviceAdapter>> = vec![Arc::new(GenericOhosAdapter::new())];

        let hdc_bin = std::env::var("UNIODECK_HDC_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "hdc".to_owned());
        let fastboot_bin = std::env::var("UNIODECK_FASTBOOT_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "fastboot".to_owned());

        Ok(Self {
            runtime_mode: DaemonProfile::LiveDev,
            state_dir,
            hdc_bin,
            fastboot_bin,
            adapters,
            devices: RwLock::new(BTreeMap::new()),
            lease_gates,
            external_lease,
            bundler,
            store,
            hil,
            tofu_store: Some(tofu_store),
            optical,
            live_runtime_enabled: AtomicBool::new(false),
            live_runtime: RwLock::new(None),
            last_activity_ms: Arc::new(AtomicU64::new(now_epoch_ms())),
            active_ws_connections: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Gracefully shuts down all managed device-agent sessions (non-blocking).
    pub fn shutdown_all_agents(&self) {
        let devs: Vec<Arc<ManagedDevice>> = self.devices.read().values().cloned().collect();
        for dev in devs {
            dev.reset_all_video_bridges();
            if let Some(agent) = dev.agent_session() {
                agent.shutdown();
            }
        }
    }

    /// Gracefully shuts down all managed device-agent sessions in parallel under a single shared
    /// deadline so multi-device cleanup completes cleanly inside desktop SIGTERM grace windows.
    pub async fn shutdown_all_agents_and_wait(&self) {
        const SHUTDOWN_ALL_AGENTS_DEADLINE: Duration = Duration::from_secs(3);
        self.shutdown_all_agents_and_wait_with_timeout(SHUTDOWN_ALL_AGENTS_DEADLINE)
            .await;
    }

    pub(crate) async fn shutdown_all_agents_and_wait_with_timeout(&self, total_timeout: Duration) {
        let devs: Vec<Arc<ManagedDevice>> = self.devices.read().values().cloned().collect();
        let mut agents = Vec::new();
        for dev in devs {
            dev.reset_all_video_bridges();
            if let Some(agent) = dev.agent_session() {
                agent.shutdown();
                agents.push(agent);
            }
        }
        if agents.is_empty() {
            return;
        }
        let deadline = Instant::now() + total_timeout;
        let wait_futs = agents.into_iter().map(|agent| async move {
            let rem = deadline.saturating_duration_since(Instant::now());
            agent.shutdown_and_wait(rem).await;
        });
        let _ =
            tokio::time::timeout(total_timeout, futures_util::future::join_all(wait_futs)).await;
    }

    /// Returns the configured host `hdc` binary path.
    #[must_use]
    pub fn hdc_bin(&self) -> &str {
        &self.hdc_bin
    }

    /// Returns the persistent state directory (`$UNIODECK_STATE_DIR`).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the names of all registered device adapters.
    #[must_use]
    pub fn registered_adapter_names(&self) -> Vec<&'static str> {
        self.adapters.iter().map(|a| a.name()).collect()
    }

    /// Returns the shared [`LeaseGateManager`].
    #[must_use]
    pub fn lease_gates(&self) -> &Arc<LeaseGateManager> {
        &self.lease_gates
    }

    /// Returns the read-only [`ExternalLeaseProvider`].
    #[must_use]
    pub fn external_lease(&self) -> &Arc<dyn ExternalLeaseProvider> {
        &self.external_lease
    }

    /// Returns the shared SQLite WAL baseline store.
    #[must_use]
    pub fn store(&self) -> &Arc<SqliteStore> {
        &self.store
    }

    /// Returns the simulated HIL provider.
    #[must_use]
    pub fn hil(&self) -> &Arc<SimulatedHilProvider> {
        &self.hil
    }

    /// Returns the host L3 optical loopback manager.
    #[must_use]
    pub fn optical(&self) -> &Arc<PhysicalOpticalManager> {
        &self.optical
    }

    /// Replaces the optical capture source backend (primarily for offline integration fixtures).
    pub fn set_physical_capture_source(&self, source: Arc<dyn PhysicalCaptureSource>) {
        self.optical.set_source(source);
    }

    /// Lists host optical cameras strictly via read-only enumeration.
    pub async fn list_physical_cameras(&self) -> Vec<PhysicalCameraInfo> {
        self.optical.list_cameras().await
    }

    /// Reads persisted 4-corner calibration for `(device_id, camera_id?)`.
    pub async fn get_physical_calibration(
        &self,
        device_id: &str,
        camera_id: Option<&str>,
    ) -> Result<Option<OpticalCalibrationDto>, DeviceManagerError> {
        let _ = self.get_device(device_id)?;
        self.optical.get_calibration(device_id, camera_id).await
    }

    /// Validates and persists 4-corner optical calibration for `device_id`.
    pub async fn save_physical_calibration(
        &self,
        device_id: &str,
        req: OpticalCalibrationRequest,
    ) -> Result<OpticalCalibrationDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        self.optical.save_calibration(device_id, &dev, req).await
    }

    /// Deletes persisted optical calibration for `device_id` (optionally scoped to `camera_id`).
    pub async fn delete_physical_calibration(
        &self,
        device_id: &str,
        camera_id: Option<&str>,
    ) -> Result<usize, DeviceManagerError> {
        let _ = self.get_device(device_id)?;
        self.optical.delete_calibration(device_id, camera_id).await
    }

    /// Captures and inspects a single physical frame, rectifies via saved calibration, and
    /// compares against the current virtual frame when enabled.
    pub async fn capture_physical_snapshot(
        &self,
        device_id: &str,
        req: &OpticalSnapshotRequest,
    ) -> Result<OpticalSnapshotResponse, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        if !dev.is_simulated() {
            let _ = self.refresh_live_telemetry(device_id, false).await;
        }
        self.optical.capture_and_inspect(device_id, &dev, req).await
    }

    /// Captures a single in-memory PNG frame (`raw` or `rectified`) for UI preview.
    pub async fn capture_physical_frame_png(
        &self,
        device_id: &str,
        camera_id: Option<&str>,
        rectified: bool,
    ) -> Result<Vec<u8>, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        self.optical
            .capture_frame_png_bytes(device_id, &dev, camera_id, rectified)
            .await
    }

    /// Selects the highest-priority adapter claiming `identity`, falling back to generic OHOS.
    #[must_use]
    pub fn select_adapter(&self, identity: &DeviceIdentity) -> Arc<dyn DeviceAdapter> {
        let mut best: Option<(u8, Arc<dyn DeviceAdapter>)> = None;
        for adapter in &self.adapters {
            if let Some(m) = adapter.supports_device(identity) {
                let replace = match &best {
                    None => true,
                    Some((prio, _)) => m.priority > *prio,
                };
                if replace {
                    best = Some((m.priority, Arc::clone(adapter)));
                }
            }
        }
        best.map(|(_, a)| a)
            .unwrap_or_else(|| Arc::new(GenericOhosAdapter::new()))
    }

    /// Registers (or replaces) a simulated device backed strictly by pure in-memory
    /// [`SimulatedShellTransport`] (never spawns host `/bin/sh`).
    pub async fn register_simulated_device(
        &self,
        identity: DeviceIdentity,
    ) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        self.register_device_with_mode(identity, true).await
    }

    /// Idempotently initializes the live streaming worker and managed device-agent supervisor
    /// for a physical device in `LiveDev` mode. Shared by initial discovery registration and
    /// Fastboot-to-HDC re-enumeration paths so workers and agents are never duplicated or omitted.
    pub(crate) fn ensure_physical_live_runtime(&self, dev: &Arc<ManagedDevice>) -> bool {
        if dev.is_simulated()
            || self.runtime_mode != DaemonProfile::LiveDev
            || !self.live_runtime_enabled.load(Ordering::Acquire)
        {
            return false;
        }
        let runtime_pair = self.live_runtime.read().clone();
        let Some((weak_mgr, shutdown_rx)) = runtime_pair else {
            return false;
        };
        let Some(mgr_arc) = weak_mgr.upgrade() else {
            return false;
        };
        let mut initialized_any = false;
        if dev.claim_live_worker_start() {
            spawn_device_live_worker(Arc::clone(&mgr_arc), Arc::clone(dev), shutdown_rx.clone());
            initialized_any = true;
        }
        if let Some(ref tofu) = self.tofu_store
            && dev.agent_session().is_none()
            && dev.claim_agent_session_start()
        {
            let agent_handle =
                spawn_agent_session(mgr_arc, Arc::clone(dev), Arc::clone(tofu), shutdown_rx);
            if dev.try_set_agent_session(Arc::clone(&agent_handle)).is_ok() {
                initialized_any = true;
            } else {
                agent_handle.shutdown();
                dev.release_agent_session_claim();
            }
        }
        initialized_any
    }

    /// Registers a newly auto-discovered physical HDC device in `LiveDev` mode; strictly rejected in `OfflineSimulation`.
    pub async fn register_physical_discovered_device(
        &self,
        mut identity: DeviceIdentity,
    ) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        if self.runtime_mode != DaemonProfile::LiveDev {
            return Err(DeviceManagerError::InvalidArgument(
                "physical registration disabled".into(),
            ));
        }
        if identity.serial.trim().is_empty() {
            identity.serial = identity.device_id.clone();
        }
        let hdc = HdcShellTransport::try_with_binary(&self.hdc_bin, &identity.serial)
            .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
        let probe_shell = DeviceShellExecutor::Hdc(SentinelShellExecutor::new(hdc));
        if let Ok(probed) = probe_device_identity_via_hdc(&probe_shell).await {
            if identity.product.is_none() {
                identity.product = probed.product;
            }
            if identity.alias.is_none() {
                identity.alias = probed.name.or(probed.model);
            }
        }
        let dev = self.register_device_with_mode(identity, false).await?;
        let _ = self
            .refresh_live_telemetry(&dev.identity.device_id, true)
            .await;
        self.schedule_live_pstore(&dev.identity.device_id);
        self.ensure_physical_live_runtime(&dev);
        Ok(dev)
    }

    /// Registers a device: in `OfflineSimulation`, only explicit `SIM-`/`SIM_` simulated identities
    /// are permitted; in `LiveDev`, physical identities bind [`HdcShellTransport`].
    pub async fn register_device(
        &self,
        identity: DeviceIdentity,
    ) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        if self.runtime_mode != DaemonProfile::LiveDev {
            let serial = identity.serial.to_ascii_uppercase();
            if !(serial.starts_with("SIM-") || serial.starts_with("SIM_")) || serial.len() <= 4 {
                return Err(DeviceManagerError::InvalidArgument(
                    "simulation only".into(),
                ));
            }
            return self.register_simulated_device(identity).await;
        }
        let simulated = is_simulated_identity(&identity);
        self.register_device_with_mode(identity, simulated).await
    }

    async fn register_device_with_mode(
        &self,
        mut identity: DeviceIdentity,
        simulated: bool,
    ) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        if !simulated && self.runtime_mode != DaemonProfile::LiveDev {
            return Err(DeviceManagerError::InvalidArgument(
                "physical registration disabled in offline-simulation mode".into(),
            ));
        }
        if identity.device_id.trim().is_empty() {
            return Err(DeviceManagerError::InvalidArgument(
                "device_id must not be empty".to_owned(),
            ));
        }
        if identity.serial.trim().is_empty() {
            identity.serial = identity.device_id.clone();
        }
        let shell_executor = if simulated {
            if identity.serial.starts_with('-') || identity.serial.chars().any(char::is_control) {
                return Err(DeviceManagerError::InvalidArgument(format!(
                    "invalid device serial '{}'",
                    identity.serial
                )));
            }
            DeviceShellExecutor::Simulated(SentinelShellExecutor::new(
                SimulatedShellTransport::new(),
            ))
        } else {
            let hdc = HdcShellTransport::try_with_binary(&self.hdc_bin, &identity.serial)
                .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
            DeviceShellExecutor::Hdc(SentinelShellExecutor::new(hdc))
        };
        let adapter = self.select_adapter(&identity);
        let raw_caps = adapter.default_capabilities();
        let caps_dto = CapabilityManifestDto::from(&raw_caps);
        let initial_selinux_mode =
            match AvcMode::try_from(raw_caps.avc_mode).unwrap_or(AvcMode::Unspecified) {
                AvcMode::Phase2Enforcing => "Enforcing".to_owned(),
                AvcMode::Phase1Ledger | AvcMode::Unspecified => "Permissive".to_owned(),
            };
        let probed = adapter
            .probe_substate(&identity)
            .await
            .unwrap_or(DeviceSubstate::SubstateHmosOnline);

        let lifecycle = DeviceLifecycleHandle::new(identity.device_id.clone());
        let _ = lifecycle.transition(probed, "initial adapter probe");

        let policy = RingRecordingPolicy::from_manifest(&raw_caps, false);
        let mut media_recorder = PrivacyAwareRingRecorder::new(policy);
        if !simulated {
            media_recorder.set_atomic_privacy_blank(false);
        }
        let logs = Arc::new(LogAggregator::new(
            identity.device_id.clone(),
            self.state_dir.clone(),
        ));
        let now_ms = now_epoch_ms();
        let _ = logs.push_line(
            uniodeck_core::log_aggregator::ingest_now_us(),
            now_ms,
            LogSource::Agent,
            LogLevel::Info,
            format!(
                "device '{}' registered via adapter '{}' (substate={})",
                identity.device_id,
                adapter.name(),
                substate_to_str(probed)
            ),
        );

        // Physical devices start with honest zeroed defaults until live hardware probes run;
        // simulated devices retain deterministic demo defaults for offline UI/SDK workflows.
        let initial_telemetry = if simulated {
            TelemetrySnapshot {
                battery_mv: 4180,
                current_ua: -320_000,
                temp_decidegc: 315,
                soc_pct: 82,
                dpms_flags: DPMS_PRIMARY_ON,
                brightness_primary: 1024,
                fps_x10_primary: 600,
                fps_x10_secondary: 0,
                pd_mv: 9000,
                pd_ma: 2000,
                dropped_frames_total: 0,
            }
        } else {
            TelemetrySnapshot::default()
        };

        let default_tree = if simulated {
            serde_json::json!({
                "bundle": "com.ohos.launcher",
                "nodes": [
                    {
                        "id": "root",
                        "type": "Root",
                        "text": "Home",
                        "bounds": [0, 0, raw_caps.primary_width.max(1080), raw_caps.primary_height.max(2400)]
                    }
                ]
            })
        } else {
            serde_json::json!({
                "bundle": "unknown",
                "nodes": []
            })
        };

        let (ws_tx, _rx) = broadcast::channel(MAX_WS_BROADCAST_CAPACITY);
        let (normal_yuv_tx, _normal_yuv_rx) = watch::channel::<Option<LatestYuvFrame>>(None);
        let (human_preview_yuv_tx, _human_preview_yuv_rx) =
            watch::channel::<Option<LatestYuvFrame>>(None);
        let live_caps_initial = if simulated {
            caps_dto.clone()
        } else {
            unverified_physical_live_capabilities(&caps_dto)
        };
        let managed = Arc::new_cyclic(|weak_dev: &std::sync::Weak<ManagedDevice>| ManagedDevice {
            identity: identity.clone(),
            adapter: Arc::clone(&adapter),
            raw_capabilities: raw_caps,
            capabilities_dto: caps_dto,
            lifecycle,
            media_recorder: Mutex::new(media_recorder),
            live_mse_muxer: Mutex::new(LiveMseMuxer::new()),
            human_preview_mse_muxer: Mutex::new(LiveMseMuxer::new()),
            normal_mjpeg_bridge: {
                let weak_normal = weak_dev.clone();
                H264ToMjpegBridge::new(Arc::new(move |channel, pts_us, jpeg_bytes, codec_mime| {
                    let Some(dev) = weak_normal.upgrade() else {
                        return;
                    };
                    if dev.privacy_state.read().blanked || dev.stream_hub.mjpeg_viewers() == 0 {
                        return;
                    }
                    if let Ok(frame) = uniodeck_proto::MuxFrame::new(
                        channel,
                        uniodeck_proto::FrameFlags::KEYFRAME,
                        pts_us,
                        jpeg_bytes,
                    ) && let Ok(wire) = frame.encode()
                    {
                        dev.broadcast_video_mux_frame(
                            channel,
                            pts_us,
                            true,
                            BroadcastVideoFormat::MjpegFromH264,
                            Bytes::from(wire),
                            codec_mime,
                            false,
                        );
                    }
                }))
                .with_need_idr_callback(make_bridge_need_idr_cb(weak_dev))
            },
            human_preview_mjpeg_bridge: {
                let weak_preview = weak_dev.clone();
                H264ToMjpegBridge::new(Arc::new(move |channel, pts_us, jpeg_bytes, codec_mime| {
                    let Some(dev) = weak_preview.upgrade() else {
                        return;
                    };
                    if !dev.privacy_state.read().blanked
                        || !dev.stream_hub.allow_human_mjpeg_lockscreen_preview()
                    {
                        return;
                    }
                    if let Ok(frame) = uniodeck_proto::MuxFrame::new(
                        channel,
                        uniodeck_proto::FrameFlags::KEYFRAME,
                        pts_us,
                        jpeg_bytes,
                    ) && let Ok(wire) = frame.encode()
                    {
                        dev.broadcast_video_mux_frame(
                            channel,
                            pts_us,
                            true,
                            BroadcastVideoFormat::MjpegFromH264,
                            Bytes::from(wire),
                            codec_mime,
                            true,
                        );
                    }
                }))
                .with_need_idr_callback(make_bridge_need_idr_cb(weak_dev))
            },
            normal_yuv_bridge: {
                let weak_normal = weak_dev.clone();
                H264ToMjpegBridge::new_with_format(
                    BridgeOutputFormat::Yuv420p,
                    Arc::new(move |channel, pts_us, yu12_bytes, codec_mime| {
                        let Some(dev) = weak_normal.upgrade() else {
                            return;
                        };
                        if dev.privacy_state.read().blanked || dev.stream_hub.yuv_viewers() == 0 {
                            return;
                        }
                        if let Ok(frame) = uniodeck_proto::MuxFrame::new(
                            channel,
                            uniodeck_proto::FrameFlags::KEYFRAME,
                            pts_us,
                            yu12_bytes,
                        ) && let Ok(wire) = frame.encode()
                        {
                            let source = dev.stream_source_label();
                            let privacy = dev.privacy_state.read();
                            if privacy.blanked || dev.stream_hub.yuv_viewers() == 0 {
                                return;
                            }
                            let seq = dev.next_yuv_seq();
                            dev.push_normal_yuv_frame(LatestYuvFrame {
                                seq,
                                channel,
                                pts_us,
                                wire: Bytes::from(wire),
                                codec_mime,
                                source,
                            });
                        }
                    }),
                )
                .with_need_idr_callback(make_bridge_need_idr_cb(weak_dev))
            },
            human_preview_yuv_bridge: {
                let weak_preview = weak_dev.clone();
                H264ToMjpegBridge::new_with_format(
                    BridgeOutputFormat::Yuv420p,
                    Arc::new(move |channel, pts_us, yu12_bytes, codec_mime| {
                        let Some(dev) = weak_preview.upgrade() else {
                            return;
                        };
                        if !dev.privacy_state.read().blanked
                            || !dev.stream_hub.allow_human_yuv_lockscreen_preview()
                        {
                            return;
                        }
                        if let Ok(frame) = uniodeck_proto::MuxFrame::new(
                            channel,
                            uniodeck_proto::FrameFlags::KEYFRAME,
                            pts_us,
                            yu12_bytes,
                        ) && let Ok(wire) = frame.encode()
                        {
                            let source = dev.stream_source_label();
                            let privacy = dev.privacy_state.read();
                            if !privacy.blanked
                                || !dev.stream_hub.allow_human_yuv_lockscreen_preview()
                            {
                                return;
                            }
                            let seq = dev.next_yuv_seq();
                            dev.push_human_preview_yuv_frame(LatestYuvFrame {
                                seq,
                                channel,
                                pts_us,
                                wire: Bytes::from(wire),
                                codec_mime,
                                source,
                            });
                        }
                    }),
                )
                .with_need_idr_callback(make_bridge_need_idr_cb(weak_dev))
            },
            normal_yuv_tx,
            human_preview_yuv_tx,
            normal_yuv_ring: Mutex::new(VecDeque::with_capacity(MAX_YUV_RING_FRAMES)),
            human_preview_yuv_ring: Mutex::new(VecDeque::with_capacity(MAX_YUV_RING_FRAMES)),
            yuv_frame_seq: AtomicU64::new(0),
            visual_detector: Mutex::new(VisualAnomalyDetector::default()),
            physical_display_health: Mutex::new({
                let mut mon = PhysicalDisplayHealthMonitor::default();
                if !simulated {
                    mon.set_known_serial(Some(&identity.serial));
                }
                mon.set_kmsg_pstore_available(live_caps_initial.kmsg_pstore);
                mon
            }),
            last_broadcast_display_health: Mutex::new({
                let mut mon = PhysicalDisplayHealthMonitor::default();
                if !simulated {
                    mon.set_known_serial(Some(&identity.serial));
                }
                mon.set_kmsg_pstore_available(live_caps_initial.kmsg_pstore);
                mon.evaluate_at(now_epoch_ms()).status
            }),
            sample_seq: AtomicU64::new(0),
            video_rate_tracker: Mutex::new(InboundVideoRateTracker::default()),
            audio_rate_tracker: Mutex::new(InboundAudioRateTracker::default()),
            logs,
            regression_lock: tokio::sync::Mutex::new(()),
            model: Mutex::new(None),
            simulation_input: Mutex::new(None),
            telemetry: RwLock::new((initial_telemetry, now_ms.saturating_mul(1000))),
            telemetry_history: Mutex::new(VecDeque::from([(
                uniodeck_proto::ingest_now_us(),
                TelemetryRecord {
                    pts_us: now_ms.saturating_mul(1000),
                    wall_ms: now_ms,
                    snapshot: initial_telemetry,
                },
            )])),
            privacy_state: RwLock::new(PrivacyStateDto {
                blanked: false,
                flag_secure: false,
                lockscreen_active: false,
                password_input_focused: false,
                reason: None,
                updated_at_ms: now_ms,
            }),
            clipboard: Mutex::new(String::new()),
            ui_tree: RwLock::new(default_tree),
            transport_state: RwLock::new(TransportStateDto::default()),
            shell_executor,
            input_events_dispatched: AtomicU64::new(0),
            idr_requests: AtomicU64::new(0),
            inbound_primary_video_frames: AtomicU64::new(0),
            inbound_audio_frames: AtomicU64::new(0),
            crash_count: AtomicU64::new(0),
            avc_count: AtomicU64::new(0),
            baseline_crash_count: AtomicU64::new(0),
            baseline_avc_count: AtomicU64::new(0),
            baseline_initialized: AtomicBool::new(false),
            kmsg_probe_state: AtomicU8::new(0),
            selinux_mode: RwLock::new(initial_selinux_mode),
            last_telemetry_refresh_ms: AtomicU64::new(0),
            recent_log_hashes: Mutex::new(VecDeque::with_capacity(MAX_LOG_DEDUP_HASHES)),
            pstore: Mutex::default(),
            pstore_read: tokio::sync::Mutex::new(()),
            log_tx: broadcast::channel(MAX_WS_BROADCAST_CAPACITY).0,
            boot_epoch: AtomicU64::new(1),
            stream_epoch: AtomicU64::new(1),
            log_pts_seq: AtomicU64::new(0),
            stream_hub: DeviceStreamHub::new(weak_dev.clone()),
            live_capabilities: RwLock::new(live_caps_initial),
            fallback_gestures: Mutex::new(BTreeMap::new()),
            agent_session: RwLock::new(None),
            live_worker_started: AtomicBool::new(false),
            agent_session_claimed: AtomicBool::new(false),
            deferred_video: AtomicBool::new(false),
            h264_stream_active: AtomicBool::new(false),
            virtual_rgb_optical: Mutex::new(None),
            latest_optical_forensic: Mutex::new(None),
            ws_tx,
            audio_tx: broadcast::channel(64).0,
            status_tx: broadcast::channel(64).0,
        });

        let alias = identity
            .alias
            .clone()
            .unwrap_or_else(|| identity.device_id.clone());
        self.store.upsert_device(&DeviceRecord {
            device_id: identity.device_id.clone(),
            alias,
            adapter: adapter.name().to_owned(),
            os_family: "harmonyos".to_owned(),
            last_seen_ms: i64::try_from(now_ms).unwrap_or(i64::MAX),
            peer_pubkey_hex: None,
            last_wifi_addr: None,
        })?;

        self.devices
            .write()
            .insert(identity.device_id.clone(), Arc::clone(&managed));
        if simulated {
            let sim_pstore = simulated_pstore(&identity.device_id);
            ingest_pstore_into_device(&managed, &sim_pstore.files);
        }
        // Ensure a LeaseGate instance exists for this device.
        let _ = self.lease_gates.gate_for(&identity.device_id);
        Ok(managed)
    }

    /// Looks up a registered device by ID.
    pub fn get_device(&self, device_id: &str) -> Result<Arc<ManagedDevice>, DeviceManagerError> {
        self.devices
            .read()
            .get(device_id)
            .cloned()
            .ok_or_else(|| DeviceManagerError::DeviceNotFound(device_id.to_owned()))
    }

    /// Lists IDs for all registered devices.
    #[must_use]
    pub fn registered_device_ids(&self) -> Vec<String> {
        self.devices.read().keys().cloned().collect()
    }

    /// Refreshes real hardware telemetry, privacy/DPMS state, `kmsg_pstore` probe capability,
    /// and initial anomaly baselines in `LiveDev` mode; rejected in `OfflineSimulation`.
    pub async fn refresh_live_telemetry(
        &self,
        device_id: &str,
        force: bool,
    ) -> Result<(), DeviceManagerError> {
        if self.runtime_mode != DaemonProfile::LiveDev {
            self.get_device(device_id)?;
            return Err(DeviceManagerError::InvalidArgument(
                "no live telemetry in simulator".into(),
            ));
        }
        let dev = self.get_device(device_id)?;
        if dev.is_simulated() || dev.lifecycle.state() != DeviceSubstate::SubstateHmosOnline {
            return Ok(());
        }
        let now_ms = now_epoch_ms();
        let last = dev.last_telemetry_refresh_ms.load(Ordering::Relaxed);
        if !force
            && dev.is_agent_connected()
            && dev.baseline_initialized.load(Ordering::Acquire)
            && now_ms.saturating_sub(last) < 30_000
        {
            return Ok(());
        }
        if !force && now_ms.saturating_sub(last) < LIVE_TELEMETRY_CACHE_TTL_MS {
            return Ok(());
        }
        let snap = collect_live_telemetry_and_privacy(&dev.shell_executor, now_ms).await?;
        dev.update_telemetry(snap.telemetry, now_ms.saturating_mul(1000));
        dev.set_privacy_state(snap.privacy);
        if let Some(mode) = snap.selinux_mode {
            dev.set_selinux_mode(mode);
        }
        if snap.crash_count.is_some() || snap.avc_count.is_some() {
            dev.capture_initial_anomaly_baseline(
                snap.crash_count.unwrap_or(0),
                snap.avc_count.unwrap_or(0),
            );
        }
        if let Some(crashes) = snap.crash_count {
            dev.crash_count.store(crashes, Ordering::Relaxed);
        }
        if let Some(avcs) = snap.avc_count {
            dev.avc_count.store(avcs, Ordering::Relaxed);
        }
        if let Some(kmsg_ok) = snap.kmsg_pstore_available {
            dev.sync_kmsg_capability(kmsg_ok);
        }
        dev.last_telemetry_refresh_ms
            .store(now_ms, Ordering::Relaxed);
        Ok(())
    }

    pub async fn list_devices_live(&self) -> Vec<DeviceSummaryDto> {
        if self.runtime_mode == DaemonProfile::LiveDev {
            let ids = self.registered_device_ids();
            for id in &ids {
                let _ = self.refresh_live_telemetry(id, false).await;
            }
        }
        self.list_devices()
    }

    pub async fn device_status_live(
        &self,
        device_id: &str,
    ) -> Result<DeviceStatusDto, DeviceManagerError> {
        if self.runtime_mode != DaemonProfile::LiveDev {
            self.get_device(device_id)?;
            return Err(DeviceManagerError::InvalidArgument(
                "live status requires supervisor".into(),
            ));
        }
        let _ = self.refresh_live_telemetry(device_id, false).await;
        self.device_status(device_id)
    }

    /// Lists summaries for all registered devices.
    #[must_use]
    pub fn list_devices(&self) -> Vec<DeviceSummaryDto> {
        let devices: Vec<Arc<ManagedDevice>> = self.devices.read().values().cloned().collect();
        devices.iter().map(|d| self.summarize_device(d)).collect()
    }

    /// Produces a [`DeviceSummaryDto`] for a managed device.
    #[must_use]
    pub fn summarize_device(&self, dev: &ManagedDevice) -> DeviceSummaryDto {
        let (snap, pts_us) = *dev.telemetry.read();
        let lease_state = self.lease_gates.gate_for(&dev.identity.device_id).state();
        let physical_display_health = dev.physical_display_health_snapshot();
        let physical_stall_detected = physical_display_health.stall_detected;
        DeviceSummaryDto {
            simulated: dev.is_simulated(),
            device_id: dev.identity.device_id.clone(),
            alias: dev
                .identity
                .alias
                .clone()
                .unwrap_or_else(|| dev.identity.device_id.clone()),
            adapter: dev.adapter.name().to_owned(),
            substate: dev.substate_str().to_owned(),
            transport: dev.transport_state.read().clone(),
            capabilities: dev.live_capabilities.read().clone(),
            lease_state,
            telemetry: TelemetrySnapshotDto::from_proto(snap, pts_us),
            physical_display_health,
            physical_stall_detected,
        }
    }

    /// Applies a live `CapabilityManifest` update from `uniodeck-agent`, auto-syncing
    /// `StreamControl` if FPS ceiling or `audio_loopback` changed while viewers are watching,
    /// and broadcasts the refreshed `device_status` snapshot.
    pub fn apply_agent_capabilities_manifest(
        &self,
        dev: &Arc<ManagedDevice>,
        caps: uniodeck_proto::CapabilityManifest,
    ) {
        let (prev_max_fps, prev_audio_loopback) = {
            let cur = dev.live_capabilities.read();
            (cur.max_fps, cur.audio_loopback)
        };
        let dto = CapabilityManifestDto::from(&caps);
        let new_max_fps = dto.max_fps;
        let new_audio_loopback = dto.audio_loopback;
        dev.update_live_capabilities(dto);
        if (new_max_fps != prev_max_fps || new_audio_loopback != prev_audio_loopback)
            && dev.stream_hub.active_viewers() > 0
        {
            dev.sync_agent_stream_control();
        }
        let summary = self.summarize_device(dev);
        let stream_stats = dev.stream_stats_snapshot();
        dev.broadcast_json(&serde_json::json!({
            "type": "device_status",
            "device": summary,
            "stream_stats": stream_stats,
        }));
    }

    /// Produces a detailed [`DeviceStatusDto`] for `device_id`.
    pub fn device_status(&self, device_id: &str) -> Result<DeviceStatusDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let summary = self.summarize_device(&dev);
        let privacy_state = dev.privacy_state.read().clone();
        let crash_count = dev.observed_crash_count();
        let avc_count = dev.observed_avc_count();
        let selinux_mode = dev.selinux_mode.read().clone();
        let physical_display_health = summary.physical_display_health.clone();
        let physical_stall_detected = summary.physical_stall_detected;
        let stream_stats = dev.stream_stats_snapshot();
        Ok(DeviceStatusDto {
            simulated: dev.is_simulated(),
            device_id: summary.device_id.clone(),
            alias: summary.alias.clone(),
            adapter: summary.adapter.clone(),
            substate: summary.substate.clone(),
            transport: summary.transport.clone(),
            capabilities: summary.capabilities.clone(),
            lease_state: summary.lease_state,
            telemetry: summary.telemetry,
            device: summary,
            privacy_state,
            crash_count,
            avc_count,
            selinux_mode,
            physical_display_health,
            physical_stall_detected,
            stream_stats,
        })
    }

    /// Captures a screenshot artifact to `$UNIODECK_STATE_DIR/captures/` (never inline Base64),
    /// correlates with `VisualAnomalyDetector`, and optionally dumps the UI hierarchy JSON.
    pub async fn capture_screen(
        &self,
        device_id: &str,
        display_id_raw: u8,
        include_ui_tree: bool,
    ) -> Result<CaptureResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let display_id = DisplayId::try_from(display_id_raw).map_err(|_| {
            DeviceManagerError::InvalidArgument(format!(
                "invalid display_id {display_id_raw} (expected 0 or 1)"
            ))
        })?;
        if !dev.is_simulated() {
            let _ = self.refresh_live_telemetry(device_id, true).await;
        }
        let privacy_blanked = dev.privacy_state.read().blanked;

        let captures_dir = self.state_dir.join("captures");
        ensure_dir_0700(&captures_dir)?;

        let safe_id = sanitize_path_component(device_id);
        let stamp = now_epoch_ms();
        let short_uuid = Uuid::new_v4().simple().to_string();
        let image_path = captures_dir.join(format!(
            "cap_{safe_id}_d{}_{stamp}_{}.png",
            display_id.as_u8(),
            &short_uuid[..8]
        ));

        let (mut width, mut height) = match display_id {
            DisplayId::Primary => (
                dev.raw_capabilities.primary_width.max(1080),
                dev.raw_capabilities.primary_height.max(2400),
            ),
            DisplayId::Secondary => (
                dev.raw_capabilities.secondary_width.max(1920),
                dev.raw_capabilities.secondary_height.max(1080),
            ),
        };

        let mut real_luma_frame: Option<(u32, u32, Vec<u8>)> = None;

        if privacy_blanked {
            // Privacy/lockscreen active: NEVER invoke snapshot_display on sensitive content,
            // and write a real solid-black PNG matching the declared pixel dimensions.
            let black_png = encode_solid_black_png(width, height)?;
            write_file_0600(&image_path, &black_png)?;
        } else if dev.is_simulated() {
            let mut frame_bytes = encode_solid_black_png(width, height)?;
            if let Some(strategy) = dev.adapter.capture_strategy()
                && let Ok(frame) = strategy.capture_single(display_id).await
                && !frame.privacy_blanked
                && !frame.data.is_empty()
            {
                if let Some((dw, dh)) = parse_image_dimensions(&frame.data) {
                    width = dw;
                    height = dh;
                } else if frame.width > 0 && frame.height > 0 {
                    width = frame.width;
                    height = frame.height;
                }
                frame_bytes = frame.data;
            }
            write_file_0600(&image_path, &frame_bytes)?;
        } else {
            // Physical non-privacy device: prefer adapter strategy only when it yields a real
            // PNG/JPEG still frame; otherwise run real `snapshot_display` + `hdc file recv`.
            // NEVER silently fall back to 1x1 placeholder on capture errors.
            let mut captured_via_strategy = false;
            if let Some(strategy) = dev.adapter.capture_strategy()
                && let Ok(frame) = strategy.capture_single(display_id).await
                && !frame.privacy_blanked
                && crate::live_collector::parse_image_dimensions(&frame.data).is_some()
            {
                if frame.width > 0 && frame.height > 0 {
                    width = frame.width;
                    height = frame.height;
                }
                write_file_0600(&image_path, &frame.data)?;
                real_luma_frame =
                    crate::live_collector::decode_image_to_luma8_64x64(&image_path).await;
                captured_via_strategy = true;
            }

            if !captured_via_strategy {
                let _transport_guard = dev
                    .lifecycle
                    .transport_lock()
                    .acquire("screen_capture")
                    .await;
                let live = capture_live_screenshot(
                    &self.hdc_bin,
                    &dev.shell_executor,
                    &dev.identity.serial,
                    display_id,
                    &image_path,
                )
                .await?;
                width = live.width;
                height = live.height;
                real_luma_frame = live.luma_frame;
            }
        }

        let visual_anomaly = if privacy_blanked {
            None
        } else if let Some((lw, lh, ref luma)) = real_luma_frame {
            let (telemetry, pts_us) = *dev.telemetry.read();
            let pframe = PixelFrame {
                width: lw,
                height: lh,
                format: PixelFormat::Luma8,
                data: luma,
            };
            let mut detector = dev.visual_detector.lock();
            match detector.inspect_with_telemetry(pts_us, &pframe, &telemetry, display_id) {
                Ok(report) if report.status == VisualStatus::AnomalyDetected => {
                    report.anomalies.first().map(|a| format!("{a:?}"))
                }
                _ => None,
            }
        } else if dev.is_simulated() {
            let (telemetry, pts_us) = *dev.telemetry.read();
            let sample_luma = [128u8; 16];
            let pframe = PixelFrame {
                width: 4,
                height: 4,
                format: PixelFormat::Luma8,
                data: &sample_luma,
            };
            let mut detector = dev.visual_detector.lock();
            match detector.inspect_with_telemetry(pts_us, &pframe, &telemetry, display_id) {
                Ok(report) if report.status == VisualStatus::AnomalyDetected => {
                    report.anomalies.first().map(|a| format!("{a:?}"))
                }
                _ => None,
            }
        } else {
            None
        };

        let ui_tree_path = if include_ui_tree {
            let tree = self.query_ui_tree_live(device_id, None, Some(32)).await?;
            Some(tree.full_json_path)
        } else {
            None
        };

        let image_filename = image_path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("capture.png");
        let image_url = Some(format!(
            "/api/v1/devices/{}/captures/{image_filename}",
            url_encode_path_segment(device_id)
        ));

        Ok(CaptureResponseDto {
            image_path: image_path.display().to_string(),
            image_url,
            ui_tree_path,
            width,
            height,
            privacy_blanked,
            visual_anomaly,
        })
    }

    /// Queries the live UI hierarchy on physical devices via `uitest dumpLayout` (honoring
    /// lockscreen/privacy blanking), or returns the in-memory tree for simulated devices.
    pub async fn query_ui_tree_live(
        &self,
        device_id: &str,
        query: Option<&str>,
        max_nodes: Option<usize>,
    ) -> Result<UiTreeResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        if dev.is_simulated() {
            return self.query_ui_tree(device_id, query, max_nodes);
        }
        let _ = self.refresh_live_telemetry(device_id, true).await;
        if dev.privacy_state.read().blanked {
            return self.query_ui_tree(device_id, query, max_nodes);
        }

        let tmp_dir = self.state_dir.join("tmp");
        ensure_dir_0700(&tmp_dir)?;
        let (raw_json, flattened) =
            if dev.lifecycle.state() == DeviceSubstate::SubstateHmosUsbAbsentWifiOnly
                && let Some(agent) = dev.agent_session()
                && agent.is_connected()
            {
                let bytes = agent.request_ui_tree().await.map_err(|e| {
                    DeviceManagerError::Operation(format!("agent ui_tree failed: {e}"))
                })?;
                let raw: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                    DeviceManagerError::Operation(format!("parse agent ui_tree JSON failed: {e}"))
                })?;
                let flat = flatten_arkui_layout_json(&raw);
                (raw, flat)
            } else {
                let _transport_guard = dev.lifecycle.transport_lock().acquire("ui_tree").await;
                dump_live_ui_tree(
                    &self.hdc_bin,
                    &dev.shell_executor,
                    &dev.identity.serial,
                    &tmp_dir,
                )
                .await?
            };
        *dev.ui_tree.write() = flattened.clone();

        // Spill full raw ArkUI JSON (`0600`) and return bounded searchable nodes from flattened tree.
        let spills_dir = self.state_dir.join("spills");
        ensure_dir_0700(&spills_dir)?;
        let safe_id = sanitize_path_component(device_id);
        let short_uuid = Uuid::new_v4().simple().to_string();
        let full_path = spills_dir.join(format!(
            "uitree_{safe_id}_{}_{}.json",
            now_epoch_ms(),
            &short_uuid[..8]
        ));
        let encoded = serde_json::to_vec_pretty(&raw_json)
            .map_err(|e| DeviceManagerError::Operation(format!("serialize ui_tree: {e}")))?;
        write_file_0600(&full_path, &encoded)?;

        let all_nodes = flattened
            .get("nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let total_nodes = all_nodes.len();
        let kw = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let cap = max_nodes.unwrap_or(50).min(200);
        let mut matched_nodes = Vec::new();
        let mut inline_bytes = 0usize;
        for node in all_nodes {
            let matches = match &kw {
                None => true,
                Some(k) => node.to_string().to_ascii_lowercase().contains(k),
            };
            if !matches {
                continue;
            }
            let est = node.to_string().len();
            if !matched_nodes.is_empty() && inline_bytes + est > DEFAULT_INLINE_LIMIT_BYTES {
                break;
            }
            inline_bytes += est;
            matched_nodes.push(node);
            if matched_nodes.len() >= cap {
                break;
            }
        }

        let summary = serde_json::json!({
            "bundle": flattened.get("bundle").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "total_nodes": total_nodes,
            "matched_count": matched_nodes.len(),
            "privacy_blanked": false,
        });

        Ok(UiTreeResponseDto {
            summary,
            total_nodes,
            matched_nodes,
            full_json_path: full_path.display().to_string(),
            privacy_blanked: false,
        })
    }

    /// Queries the device UI hierarchy, spills the full JSON to `$UNIODECK_STATE_DIR/spills/`,
    /// and returns a bounded summary.
    pub fn query_ui_tree(
        &self,
        device_id: &str,
        query: Option<&str>,
        max_nodes: Option<usize>,
    ) -> Result<UiTreeResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let privacy_blanked = dev.privacy_state.read().blanked;

        let tree_val = if privacy_blanked {
            serde_json::json!({
                "privacy_blanked": true,
                "nodes": []
            })
        } else {
            dev.ui_tree.read().clone()
        };

        let spills_dir = self.state_dir.join("spills");
        ensure_dir_0700(&spills_dir)?;
        let safe_id = sanitize_path_component(device_id);
        let short_uuid = Uuid::new_v4().simple().to_string();
        let full_path = spills_dir.join(format!(
            "uitree_{safe_id}_{}_{}.json",
            now_epoch_ms(),
            &short_uuid[..8]
        ));
        let encoded = serde_json::to_vec_pretty(&tree_val)
            .map_err(|e| DeviceManagerError::Operation(format!("serialize ui_tree: {e}")))?;
        write_file_0600(&full_path, &encoded)?;

        let all_nodes = tree_val
            .get("nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let total_nodes = all_nodes.len();
        let kw = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let cap = max_nodes.unwrap_or(50).min(200);
        let matched_nodes: Vec<serde_json::Value> = all_nodes
            .into_iter()
            .filter(|node| match &kw {
                None => true,
                Some(k) => node.to_string().to_ascii_lowercase().contains(k),
            })
            .take(cap)
            .collect();

        let summary = serde_json::json!({
            "total_nodes": total_nodes,
            "matched_count": matched_nodes.len(),
            "privacy_blanked": privacy_blanked,
        });

        Ok(UiTreeResponseDto {
            summary,
            total_nodes,
            matched_nodes,
            full_json_path: full_path.display().to_string(),
            privacy_blanked,
        })
    }

    /// Executes a structured UI interaction action against a managed device.
    pub async fn execute_ui_act(
        &self,
        device_id: &str,
        req: &UiActRequestDto,
        is_human: bool,
    ) -> Result<UiActResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let started = Instant::now();
        let privacy_blanked = dev.privacy_state.read().blanked;

        if let Some(mods) = req.modifiers
            && mods > 0x0f
        {
            return Err(DeviceManagerError::InvalidArgument(format!(
                "modifiers {mods} out of valid bitmask range 0..=15"
            )));
        }

        let mut returned_text: Option<String> = None;
        let detail: String = match req.action.as_str() {
            "tap" => {
                let x = req.x.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("tap requires x".to_owned())
                })?;
                let y = req.y.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("tap requires y".to_owned())
                })?;
                let argv = Portable2aCommandBuilder::uitest_click(x, y)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                if let Some(failed) = run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await? {
                    return Ok(failed);
                }
                format!("executed {}", argv.join(" "))
            }
            "double_tap" => {
                let x = req.x.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("double_tap requires x".to_owned())
                })?;
                let y = req.y.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("double_tap requires y".to_owned())
                })?;
                let argv = Portable2aCommandBuilder::uitest_double_click(x, y)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                if let Some(failed) = run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await? {
                    return Ok(failed);
                }
                format!("executed {}", argv.join(" "))
            }
            "long_press" => {
                let x = req.x.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("long_press requires x".to_owned())
                })?;
                let y = req.y.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("long_press requires y".to_owned())
                })?;
                let argv = Portable2aCommandBuilder::uitest_long_click(x, y)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                if let Some(failed) = run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await? {
                    return Ok(failed);
                }
                format!("executed {}", argv.join(" "))
            }
            "swipe" => {
                let x = req.x.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("swipe requires x".to_owned())
                })?;
                let y = req.y.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("swipe requires y".to_owned())
                })?;
                let x2 = req.x2.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("swipe requires x2".to_owned())
                })?;
                let y2 = req.y2.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("swipe requires y2".to_owned())
                })?;
                let argv = Portable2aCommandBuilder::uitest_swipe(x, y, x2, y2, None)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                if let Some(failed) = run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await? {
                    return Ok(failed);
                }
                format!("executed {}", argv.join(" "))
            }
            "key" => {
                let raw_kc = req.keycode.ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("key requires keycode".to_owned())
                })?;
                let kc = normalize_ohos_keycode(raw_kc);
                let argv = Portable2aCommandBuilder::uitest_key_event(kc)
                    .map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;
                if let Some(failed) = run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await? {
                    return Ok(failed);
                }
                format!("executed {}", argv.join(" "))
            }
            "utf8_text" => {
                let txt = req.text.as_deref().ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("utf8_text requires text".to_owned())
                })?;
                if txt.len() > 4096 {
                    return Err(DeviceManagerError::InvalidArgument(
                        "utf8_text exceeds 4096 bytes".to_owned(),
                    ));
                }
                if dev.is_simulated() {
                    if req.preserve_clipboard == Some(false) {
                        *dev.clipboard.lock() = txt.to_owned();
                    }
                    dev.input_events_dispatched.fetch_add(1, Ordering::Relaxed);
                    format!("committed utf8_text ({} bytes)", txt.len())
                } else if let Some(agent) = dev.agent_session()
                    && agent.is_connected()
                    && (agent.bridge_2b_ready() || dev.live_capabilities.read().utf8_ime)
                {
                    let via_label = if agent.bridge_2b_ready() {
                        "HelperBridge 2B"
                    } else {
                        "device-agent uitest"
                    };
                    let preserve = req.preserve_clipboard.unwrap_or(true);
                    match agent.commit_utf8_text(txt, preserve).await {
                        Ok((true, _)) => {
                            dev.input_events_dispatched.fetch_add(1, Ordering::Relaxed);
                            format!("committed utf8_text via {via_label} ({} bytes)", txt.len())
                        }
                        Ok((false, err)) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_UTF8_BRIDGE_REJECTED".to_owned()),
                                detail: Some(format!("{via_label} rejected utf8_text: {err}")),
                            });
                        }
                        Err(err) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_UTF8_BRIDGE_FAILED".to_owned()),
                                detail: Some(err),
                            });
                        }
                    }
                } else if let (Some(x), Some(y)) = (req.x, req.y)
                    && let Ok(argv) = Portable2aCommandBuilder::uitest_input_ascii(x, y, txt)
                {
                    if let Some(failed) =
                        run_ui_act_argv(&dev, &argv, req.timeout_ms, started).await?
                    {
                        return Ok(failed);
                    }
                    format!("committed ascii text via uitest ({} bytes)", txt.len())
                } else {
                    // Honest capability boundary on physical devices: NEVER silently fake
                    // UTF-8 Chinese/Emoji input into a host RAM mutex!
                    return Ok(UiActResponseDto {
                        ok: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        text: None,
                        error_code: Some("ERR_UTF8_BRIDGE_UNAVAILABLE".to_owned()),
                        detail: Some(
                            "Physical UTF-8/CJK text input requires optional Tier 2B HelperBridge HAP (not active on device); for pure ASCII provide x/y coordinates or send key events."
                                .to_owned(),
                        ),
                    });
                }
            }
            "clipboard_get" => {
                if dev.is_simulated() {
                    let current = dev.clipboard.lock().clone();
                    returned_text = Some(current);
                    "clipboard_get ok".to_owned()
                } else if let Some(agent) = dev.agent_session()
                    && agent.is_connected()
                    && agent.bridge_2b_ready()
                {
                    match agent.clipboard_sync(false, None).await {
                        Ok((true, text)) => {
                            returned_text = Some(text);
                            "clipboard_get via HelperBridge 2B ok".to_owned()
                        }
                        Ok((false, _)) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_CLIPBOARD_DENIED".to_owned()),
                                detail: Some(
                                    "HelperBridge 2B denied clipboard_get (privacy active or permission missing)"
                                        .to_owned(),
                                ),
                            });
                        }
                        Err(err) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_CLIPBOARD_BRIDGE_FAILED".to_owned()),
                                detail: Some(err),
                            });
                        }
                    }
                } else {
                    return Ok(UiActResponseDto {
                        ok: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        text: None,
                        error_code: Some("ERR_CLIPBOARD_BRIDGE_UNAVAILABLE".to_owned()),
                        detail: Some(
                            "Physical bidirectional clipboard requires optional Tier 2B HelperBridge HAP (not active on device)."
                                .to_owned(),
                        ),
                    });
                }
            }
            "clipboard_set" => {
                let txt = req.text.as_deref().ok_or_else(|| {
                    DeviceManagerError::InvalidArgument("clipboard_set requires text".to_owned())
                })?;
                if dev.is_simulated() {
                    *dev.clipboard.lock() = txt.to_owned();
                    format!("clipboard_set ({} bytes)", txt.len())
                } else if let Some(agent) = dev.agent_session()
                    && agent.is_connected()
                    && agent.bridge_2b_ready()
                {
                    match agent.clipboard_sync(true, Some(txt)).await {
                        Ok((true, _)) => {
                            format!("clipboard_set via HelperBridge 2B ({} bytes)", txt.len())
                        }
                        Ok((false, _)) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_CLIPBOARD_DENIED".to_owned()),
                                detail: Some("HelperBridge 2B denied clipboard_set".to_owned()),
                            });
                        }
                        Err(err) => {
                            return Ok(UiActResponseDto {
                                ok: false,
                                elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                text: None,
                                error_code: Some("ERR_CLIPBOARD_BRIDGE_FAILED".to_owned()),
                                detail: Some(err),
                            });
                        }
                    }
                } else {
                    return Ok(UiActResponseDto {
                        ok: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        text: None,
                        error_code: Some("ERR_CLIPBOARD_BRIDGE_UNAVAILABLE".to_owned()),
                        detail: Some(
                            "Physical bidirectional clipboard requires optional Tier 2B HelperBridge HAP (not active on device)."
                                .to_owned(),
                        ),
                    });
                }
            }
            "wait_element" => {
                if !dev.is_simulated() && dev.privacy_state.read().blanked {
                    return Ok(UiActResponseDto {
                        ok: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        text: None,
                        error_code: Some("ERR_PRIVACY_BLANKED".to_owned()),
                        detail: Some(
                            "wait_element refused while lockscreen/privacy blanking is active"
                                .to_owned(),
                        ),
                    });
                }
                let selector = req.selector.as_deref().unwrap_or("").trim();
                if selector.is_empty() {
                    return Err(DeviceManagerError::InvalidArgument(
                        "wait_element requires selector".to_owned(),
                    ));
                }
                let timeout_ms = req
                    .timeout_ms
                    .unwrap_or(5_000)
                    .min(WAIT_ELEMENT_MAX_TIMEOUT_MS);
                let selector_lower = selector.to_ascii_lowercase();
                let deadline = started + Duration::from_millis(timeout_ms);
                let mut matched = false;
                let poll_step = if dev.is_simulated() {
                    WAIT_ELEMENT_POLL_INTERVAL
                } else {
                    WAIT_ELEMENT_LIVE_POLL_INTERVAL
                };
                loop {
                    if !dev.is_simulated() && !dev.privacy_state.read().blanked {
                        let tmp_dir = self.state_dir.join("tmp");
                        if ensure_dir_0700(&tmp_dir).is_ok()
                            && let Ok((_raw, flat)) = dump_live_ui_tree(
                                &self.hdc_bin,
                                &dev.shell_executor,
                                &dev.identity.serial,
                                &tmp_dir,
                            )
                            .await
                        {
                            *dev.ui_tree.write() = flat;
                        }
                    }
                    if dev
                        .ui_tree
                        .read()
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&selector_lower)
                    {
                        matched = true;
                        break;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(remaining.min(poll_step)).await;
                }
                if !matched {
                    return Ok(UiActResponseDto {
                        ok: false,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        text: None,
                        error_code: Some("ERR_ELEMENT_NOT_FOUND".to_owned()),
                        detail: Some(format!(
                            "selector '{selector}' not found in UI tree within {timeout_ms} ms"
                        )),
                    });
                }
                format!("matched selector '{selector}'")
            }
            other => {
                return Err(DeviceManagerError::InvalidArgument(format!(
                    "unsupported ui_act action '{other}'"
                )));
            }
        };

        if is_human {
            self.lease_gates
                .gate_for(device_id)
                .record_human_input(privacy_blanked);
        }

        let now_ms = now_epoch_ms();
        let _ = dev.push_device_log(
            dev.next_monotonic_log_pts_us(now_ms),
            now_ms,
            LogSource::Agent,
            LogLevel::Info,
            format!("ui_act {}: {detail}", req.action),
        );

        Ok(UiActResponseDto {
            ok: true,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            text: returned_text,
            error_code: None,
            detail: Some(detail),
        })
    }

    /// Executes a sentinel-wrapped shell command via `SentinelShellExecutor`, spilling full output
    /// under `$UNIODECK_STATE_DIR/spills/` and capping inline summaries cleanly within `4096 B`.
    pub async fn execute_shell(
        &self,
        device_id: &str,
        command: &str,
        timeout_ms: u64,
    ) -> Result<ShellResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        if command.trim().is_empty() {
            return Err(DeviceManagerError::InvalidArgument(
                "shell command must not be empty".to_owned(),
            ));
        }

        let bounded_timeout = Duration::from_millis(timeout_ms.clamp(100, 300_000));
        let _transport_guard = dev.lifecycle.transport_lock().acquire("shell_exec").await;
        let res = dev
            .shell_executor
            .execute(command, bounded_timeout)
            .await
            .map_err(|e| DeviceManagerError::Operation(format!("sentinel shell failed: {e}")))?;

        let spills_dir = self.state_dir.join("spills");
        ensure_dir_0700(&spills_dir)?;
        let safe_id = sanitize_path_component(device_id);
        let short_uuid = Uuid::new_v4().simple().to_string();
        let full_output_path = spills_dir.join(format!(
            "shell_{safe_id}_{}_{}.log",
            now_epoch_ms(),
            &short_uuid[..8]
        ));
        let full_blob = format!(
            "exit_code={}\ntimed_out={}\nduration_ms={}\n--- STDOUT ---\n{}\n--- STDERR ---\n{}\n",
            res.exit_code, res.timed_out, res.duration_ms, res.stdout, res.stderr
        );
        write_file_0600(&full_output_path, full_blob.as_bytes())?;

        let stdout_summary = truncate_utf8(&res.stdout, 2048);
        let stderr_summary = truncate_utf8(&res.stderr, 1024);

        let now_ms = now_epoch_ms();
        let _ = dev.push_device_log(
            dev.next_monotonic_log_pts_us(now_ms),
            now_ms,
            LogSource::Agent,
            if res.exit_code == 0 {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            format!(
                "shell_exec exit_code={} timed_out={}",
                res.exit_code, res.timed_out
            ),
        );

        Ok(ShellResponseDto {
            exit_code: res.exit_code,
            stdout_summary,
            stderr_summary,
            full_output_path: full_output_path.display().to_string(),
            timed_out: res.timed_out,
        })
    }

    /// Pulls live logs from a physical device into [`LogAggregator`] (deduplicated) and queries them.
    pub async fn query_logs_live(
        &self,
        device_id: &str,
        query: &LogQuery,
    ) -> Result<LogQueryResult, DeviceManagerError> {
        query.validate()?;
        let dev = self.get_device(device_id)?;
        if query.before_seq.is_none()
            && !dev.is_simulated()
            && dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline
        {
            let sources = query.sources.as_deref().unwrap_or(&[]);
            let fetch_cap = query.limit.unwrap_or(200).clamp(50, 400);
            if let Ok(lines) = collect_live_logs(&dev.shell_executor, sources, fetch_cap).await {
                if lines.iter().any(|l| l.source == LogSource::Kmsg) {
                    dev.sync_kmsg_capability(true);
                }
                ingest_deduped_live_logs(&dev, lines);
            }
        }
        self.query_logs(device_id, query)
    }

    /// Queries device logs through [`LogAggregator`] (automatically spilling `> 4096 B` matches).
    pub fn query_logs(
        &self,
        device_id: &str,
        query: &LogQuery,
    ) -> Result<LogQueryResult, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        Ok(dev.logs.query(query)?)
    }

    /// Lists HarmonyOS FaultLogger reports (`cppcrash`, `jscrash`, `appfreeze`, `sysfreeze`,
    /// `sanitizer`) read-only; returns deterministic simulated fixtures in `offline-simulation-v2`.
    pub async fn list_faultlogs(
        &self,
        device_id: &str,
        limit: Option<usize>,
    ) -> Result<FaultLogListResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let cap = limit
            .unwrap_or(DEFAULT_FAULTLOG_LIST_LIMIT)
            .clamp(1, MAX_FAULTLOG_LIST_LIMIT);
        let live_read = self.runtime_mode == DaemonProfile::LiveDev && !dev.is_simulated();
        if !live_read {
            return Ok(simulated_faultlogs(device_id, cap));
        }
        let entries = if dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline {
            collect_live_faultlogs(&dev.shell_executor, cap, Some(&dev.identity.serial)).await?
        } else {
            return Err(DeviceManagerError::Operation("device offline".into()));
        };
        Ok(FaultLogListResponseDto {
            device_id: device_id.to_owned(),
            live_read: true,
            simulated: false,
            entries,
        })
    }

    /// Reads up to `256 KiB` of a single strictly validated FaultLogger file and redacts PII.
    pub async fn read_faultlog_content(
        &self,
        device_id: &str,
        filename: &str,
    ) -> Result<FaultLogContentDto, DeviceManagerError> {
        validate_faultlog_filename(filename)?;
        let dev = self.get_device(device_id)?;
        let live_read = self.runtime_mode == DaemonProfile::LiveDev && !dev.is_simulated();
        if !live_read {
            return simulated_faultlog_content(device_id, filename);
        }
        if dev.lifecycle.state() != DeviceSubstate::SubstateHmosOnline {
            return Err(DeviceManagerError::NotFound(format!(
                "device '{device_id}' is offline; cannot read faultlog '{filename}'"
            )));
        }
        read_live_faultlog_content(
            &dev.shell_executor,
            device_id,
            filename,
            Some(&dev.identity.serial),
        )
        .await
    }

    pub(crate) fn schedule_live_pstore(&self, device_id: &str) {
        let Ok(dev) = self.get_device(device_id) else {
            return;
        };
        if dev.is_simulated() || self.runtime_mode != DaemonProfile::LiveDev {
            return;
        }
        let epoch = dev.boot_epoch.load(Ordering::Acquire);
        {
            let mut cache = dev.pstore.lock();
            if dev.boot_epoch.load(Ordering::Acquire) != epoch
                || (cache.epoch == epoch
                    && matches!(
                        cache.status,
                        Some("queued" | "loading" | "complete" | "empty")
                    ))
            {
                return;
            }
            *cache = BootEvidence {
                epoch,
                status: Some("queued"),
                ..Default::default()
            };
        }
        tokio::spawn(async move {
            if dev.boot_epoch.load(Ordering::Acquire) == epoch {
                let _ = refresh_boot(&dev, false).await;
            }
        });
    }

    /// Refreshes `/sys/fs/pstore/` last-boot snippets for an online physical device in `LiveDev`
    /// mode (used on initial discovery and post-reboot online transitions).
    pub async fn refresh_live_pstore(&self, device_id: &str) {
        if self.runtime_mode != DaemonProfile::LiveDev {
            return;
        }
        let Ok(dev) = self.get_device(device_id) else {
            return;
        };
        if dev.is_simulated() || dev.lifecycle.state() != DeviceSubstate::SubstateHmosOnline {
            return;
        }
        let _ = refresh_boot(&dev, false).await;
    }

    pub async fn read_pstore(
        &self,
        device_id: &str,
    ) -> Result<PstoreResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        if dev.is_simulated() {
            let resp = simulated_pstore(device_id);
            ingest_pstore_into_device(&dev, &resp.files);
            return Ok(resp);
        }
        if self.runtime_mode != DaemonProfile::LiveDev {
            return Err(DeviceManagerError::Operation(
                "live diagnostics unavailable".into(),
            ));
        }
        refresh_boot(&dev, true).await
    }

    /// Creates a dual-directory forensic bundle (`raw_private/ 0700` + `redacted_shareable/` +
    /// Chinese `SUMMARY.md` + dual `SHA256SUMS`) and records it in SQLite WAL.
    pub fn create_forensic_bundle(
        &self,
        device_id: &str,
        window_sec: u32,
        reason: &str,
    ) -> Result<ForensicBundleOutput, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        self.bundle_at(&dev, reason, EvidenceCut::freeze(&dev, window_sec))
    }

    fn bundle_at(
        &self,
        dev: &ManagedDevice,
        reason: &str,
        cut: EvidenceCut,
    ) -> Result<ForensicBundleOutput, DeviceManagerError> {
        let device_id = dev.identity.device_id.as_str();
        let EvidenceCut {
            window,
            window_sec,
            boot_epoch,
        } = cut;
        let mut req = ForensicBundleRequest::minimal(
            device_id,
            if reason.trim().is_empty() {
                "manual_forensic_capture"
            } else {
                reason
            },
        );
        req.device_serial = (!dev.is_simulated()).then(|| dev.identity.serial.clone());
        req.window_sec = window_sec;
        req.capture_window = window;
        let live_atomic = dev.live_capabilities.read().atomic_privacy_blank;
        req.atomic_privacy_blank = live_atomic;

        let timeline: Vec<SubstateTimelineEvent> = dev
            .lifecycle
            .timeline()
            .into_iter()
            .filter(|r| window.contains(r.ingest_mono_us))
            .map(|r| SubstateTimelineEvent {
                wall_ms: r.timestamp_ms,
                from_state: substate_to_str(r.from).to_owned(),
                to_state: substate_to_str(r.to).to_owned(),
                reason: Some(r.reason),
            })
            .collect();
        req.substate_timeline = timeline;

        req.logs = dev
            .logs
            .snapshot_window(window.start_mono_us, window.end_mono_us);
        req.telemetry = dev
            .telemetry_history
            .lock()
            .iter()
            .filter(|(ts, _)| window.contains(*ts))
            .map(|(_, rec)| *rec)
            .collect();
        req.ui_tree_json = Some(dev.ui_tree.read().clone());
        req.ui_tree_privacy_blanked = dev.privacy_state.read().blanked;
        let observed_crashes = usize::try_from(dev.observed_crash_count()).unwrap_or(usize::MAX);
        let observed_avcs = usize::try_from(dev.observed_avc_count()).unwrap_or(usize::MAX);
        let baseline_crashes = usize::try_from(dev.baseline_crash_count()).unwrap_or(usize::MAX);
        let baseline_avcs = usize::try_from(dev.baseline_avc_count()).unwrap_or(usize::MAX);
        let avc_mode = if dev.selinux_mode.read().eq_ignore_ascii_case("enforcing") {
            AvcMode::Phase2Enforcing
        } else {
            AvcMode::Phase1Ledger
        };
        req.crash_delta = CrashDeltaReport {
            baseline_count: baseline_crashes,
            after_count: observed_crashes,
            delta: observed_crashes.saturating_sub(baseline_crashes),
            ..CrashDeltaReport::default()
        };
        req.avc_delta = AvcDeltaReport {
            mode: avc_mode,
            baseline_count: baseline_avcs,
            after_count: observed_avcs,
            delta: observed_avcs.saturating_sub(baseline_avcs),
            ..AvcDeltaReport::default()
        };
        req.physical_display_health = Some(dev.physical_display_health_snapshot());
        req.physical_optical_summary = dev.latest_optical_forensic_summary();
        {
            let boot = dev.pstore.lock();
            req.pstore_status = if boot.epoch == boot_epoch
                && boot_epoch == dev.boot_epoch.load(Ordering::Acquire)
            {
                boot.status.unwrap_or("unknown")
            } else {
                "stale"
            }
            .into();
            if req.pstore_status == "complete" {
                req.pstore_snippets = boot.snippets.clone();
            }
        }

        // Export any privacy-split media clips from the unified fMP4 ring under `<state_dir>/tmp/`
        // using a `0700` staging directory protected by an RAII Drop cleanup guard.
        let tmp_root = self.state_dir.join("tmp");
        let tmp_stage = tmp_root.join(format!("clip_stage_{}", Uuid::new_v4().simple()));
        let mut enabled = false;
        let attached = (|| {
            ensure_dir_0700(&tmp_root).map_err(|_| "media_staging_failed")?;
            ensure_dir_0700(&tmp_stage).map_err(|_| "media_staging_failed")?;
            let _stage_cleanup = TempDirCleanupGuard(tmp_stage.clone());
            let export = {
                let recorder = dev.media_recorder.lock();
                enabled = recorder.is_recording_enabled();
                recorder
                    .export_split_clips(
                        &tmp_stage,
                        Some(window.start_mono_us),
                        Some(window.end_mono_us),
                    )
                    .map_err(|_| "media_export_failed")?
            };
            for path in &export.clip_paths {
                tighten_existing_file_0600(path).map_err(|_| "media_permissions_failed")?;
            }
            req.attach_media_split_export(&export)
                .map_err(|_| "media_read_failed")
        })();
        req.atomic_privacy_blank = live_atomic;
        req.finish_media(attached, enabled);
        if req.media_clips.is_empty() && req.media_error.is_none() {
            let tel = dev.telemetry.read().0;
            let note = if !tel.primary_dpms_on() && !tel.secondary_dpms_on() {
                "息屏 DPMS=OFF"
            } else if !enabled {
                "atomic_privacy_blank=false"
            } else {
                "no recorded frames"
            };
            req.ring_empty_reason = Some(format!(
                "当前窗口无视频帧（0.00 s） {} / {note}",
                req.media_status
            ));
        }

        let output = self.bundler.create_bundle(&req)?;

        let _ = self.store.insert_forensic_bundle(&ForensicBundleRecord {
            bundle_id: output.bundle_id.clone(),
            run_id: None,
            device_id: device_id.to_owned(),
            created_at_ms: i64::try_from(output.created_at_ms).unwrap_or(i64::MAX),
            bundle_dir: output.bundle_dir.display().to_string(),
            sha256sums_hash: output.outer_sha256sums_hash.clone(),
            privacy_blanked_intervals: i64::try_from(output.privacy_blanked_intervals).unwrap_or(0),
        });

        Ok(output)
    }

    /// Capture the currently available evidence without moving the window for late probes.
    pub async fn create_forensic_bundle_dto_live(
        &self,
        device_id: &str,
        window_sec: u32,
        reason: &str,
    ) -> Result<ForensicBundleResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let cut = EvidenceCut::freeze(&dev, window_sec);
        // Join the discovery read without starting a competing collection or extending the capture.
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                let state = {
                    let cache = dev.pstore.lock();
                    if cache.epoch != cut.boot_epoch {
                        return;
                    }
                    cache.status
                };
                match state {
                    Some("queued") => tokio::time::sleep(Duration::from_millis(5)).await,
                    Some("loading") => {
                        drop(dev.pstore_read.lock().await);
                        return;
                    }
                    _ => return,
                }
            }
        })
        .await;
        self.bundle_dto_at(&dev, reason, cut)
    }

    /// Creates a forensic bundle and builds the enriched [`ForensicBundleResponseDto`] including
    /// `summary_markdown`, `redaction_timeline_path`, and parsed `redaction_timeline`.
    pub fn create_forensic_bundle_dto(
        &self,
        device_id: &str,
        window_sec: u32,
        reason: &str,
    ) -> Result<ForensicBundleResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        self.bundle_dto_at(&dev, reason, EvidenceCut::freeze(&dev, window_sec))
    }

    fn bundle_dto_at(
        &self,
        dev: &ManagedDevice,
        reason: &str,
        cut: EvidenceCut,
    ) -> Result<ForensicBundleResponseDto, DeviceManagerError> {
        let physical_display_health = dev.physical_display_health_snapshot();
        let physical_stall_detected = physical_display_health.stall_detected;
        let physical_optical_summary = dev.latest_optical_forensic_summary();
        let out = self.bundle_at(dev, reason, cut)?;
        let summary_markdown = fs::read_to_string(&out.summary_path)
            .map_err(|_| DeviceManagerError::Operation("summary_read_failed".into()))?;
        let redaction_timeline_path = out.shareable_dir.join("redaction_timeline.json");
        let redaction_timeline: serde_json::Value = fs::read(&redaction_timeline_path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .ok_or_else(|| DeviceManagerError::Operation("timeline_read_failed".into()))?;
        let partial = redaction_timeline["media_status"] == "failed"
            || !matches!(
                redaction_timeline["pstore_status"].as_str(),
                Some("complete" | "empty")
            );
        Ok(ForensicBundleResponseDto {
            partial,
            bundle_id: out.bundle_id,
            bundle_dir: out.bundle_dir.display().to_string(),
            summary_path: out.summary_path.display().to_string(),
            summary_markdown,
            shareable_dir: out.shareable_dir.display().to_string(),
            raw_private_dir: out.raw_private_dir.display().to_string(),
            sha256sums_path: out.sha256sums_path.display().to_string(),
            outer_sha256sums_hash: out.outer_sha256sums_hash,
            privacy_blanked_intervals: out.privacy_blanked_intervals,
            ring_empty_reason: out.ring_empty_reason,
            redaction_timeline_path: redaction_timeline_path.display().to_string(),
            redaction_timeline,
            physical_display_health,
            physical_stall_detected,
            physical_optical_summary,
        })
    }

    /// Executes an atomic lifecycle operation (caller MUST already hold an `AtomicOpGuard`).
    ///
    /// `caller_is_verified_human` MUST originate strictly from server-side [`AuthenticatedCaller`]
    /// verification and NEVER from untrusted request `metadata`.
    pub async fn execute_lifecycle(
        &self,
        device_id: &str,
        op: &str,
        params: &serde_json::Value,
        caller_is_verified_human: bool,
    ) -> Result<LifecycleResponseDto, DeviceManagerError> {
        let dev = self.get_device(device_id)?;
        let _transport_guard = dev
            .lifecycle
            .transport_lock()
            .acquire(format!("lifecycle:{op}"))
            .await;

        match op {
            "flash_validate" | "flash_exec" => {
                let single_cmd: Option<FastbootCommandSpec> =
                    if let Some(cmd_val) = params.get("command") {
                        Some(serde_json::from_value(cmd_val.clone()).map_err(|e| {
                            DeviceManagerError::InvalidArgument(format!(
                                "invalid fastboot command: {e}"
                            ))
                        })?)
                    } else {
                        None
                    };

                let plan: Option<FlashPlan> = if single_cmd.is_none() {
                    let plan_val = params
                        .get("plan")
                        .cloned()
                        .unwrap_or_else(|| params.clone());
                    Some(serde_json::from_value(plan_val).map_err(|e| {
                        DeviceManagerError::InvalidArgument(format!("invalid flash plan: {e}"))
                    })?)
                } else {
                    None
                };


                let _ = caller_is_verified_human;
                let fallback_plan = if let Some(p) = plan {
                    p
                } else if let Some(cmd) = single_cmd {
                    FlashPlan {
                        serial: cmd.serial.clone().unwrap_or_default(),
                        commands: vec![cmd],
                    }
                } else {
                    return Err(DeviceManagerError::InvalidArgument(
                        "flash_validate requires 'plan' or 'command'".to_owned(),
                    ));
                };
                let outcome = dev
                    .adapter
                    .validate_flash_plan(&fallback_plan)
                    .map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
                if op == "flash_exec" && outcome.allowed && !dev.is_simulated() {
                    let mut resp = execute_physical_flash_plan(
                        &self.fastboot_bin,
                        &dev,
                        &outcome.ordered_steps,
                        dev.identity.product.as_deref(),
                    )
                    .await?;
                    resp.guard_verdict = serde_json::to_value(&outcome).ok();
                    return Ok(resp);
                }
                build_flash_lifecycle_response(op, dev.substate_str(), outcome)
            }
            "reboot" => {
                let target_raw = params
                    .get("target")
                    .or_else(|| params.get("mode"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("rebooting_wait");
                let requested = parse_reboot_target(target_raw)?;
                let cur_state = dev.lifecycle.state();
                if !dev.is_simulated() {
                    if !is_valid_transition(cur_state, DeviceSubstate::SubstateRebootingWait) {
                        return Err(DeviceManagerError::Operation(format!(
                            "cannot reboot from substate {} (illegal transition to REBOOTING_WAIT)",
                            substate_to_str(cur_state)
                        )));
                    }
                    let exec_note = execute_physical_reboot(
                        &self.hdc_bin,
                        &self.fastboot_bin,
                        &dev,
                        target_raw,
                    )
                    .await?;
                    dev.lifecycle
                        .transition(
                            DeviceSubstate::SubstateRebootingWait,
                            format!("lifecycle reboot dispatched -> {}", requested.label()),
                        )
                        .map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
                    let summary = self.summarize_device(&dev);
                    let stream_stats = dev.stream_stats_snapshot();
                    dev.broadcast_json(&serde_json::json!({
                        "type": "device_status",
                        "device": summary,
                        "stream_stats": stream_stats,
                    }));
                    Ok(LifecycleResponseDto {
                        ok: true,
                        substate: dev.substate_str().to_owned(),
                        guard_verdict: None,
                        detail: format!(
                            "command dispatched ({exec_note}); state=REBOOTING_WAIT (rebooting); requested_target={} (unconfirmed until discovery/wait_substate)",
                            requested.label()
                        ),
                        artifact_path: None,
                    })
                } else {
                    let target_state =
                        parse_substate(target_raw).unwrap_or(DeviceSubstate::SubstateRebootingWait);
                    if cur_state != target_state {
                        if is_valid_transition(cur_state, target_state) {
                            dev.lifecycle
                                .transition(
                                    target_state,
                                    format!("simulated reboot -> {target_raw}"),
                                )
                                .map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
                        } else if is_valid_transition(
                            cur_state,
                            DeviceSubstate::SubstateRebootingWait,
                        ) && is_valid_transition(
                            DeviceSubstate::SubstateRebootingWait,
                            target_state,
                        ) {
                            dev.lifecycle
                                .transition(
                                    DeviceSubstate::SubstateRebootingWait,
                                    format!("simulated reboot intermediate -> {target_raw}"),
                                )
                                .map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
                            dev.lifecycle
                                .transition(
                                    target_state,
                                    format!("simulated reboot -> {target_raw}"),
                                )
                                .map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
                        } else {
                            return Err(DeviceManagerError::Operation(format!(
                                "illegal lifecycle reboot transition from {} to {}",
                                substate_to_str(cur_state),
                                substate_to_str(target_state)
                            )));
                        }
                    }
                    let summary = self.summarize_device(&dev);
                    let stream_stats = dev.stream_stats_snapshot();
                    dev.broadcast_json(&serde_json::json!({
                        "type": "device_status",
                        "device": summary,
                        "stream_stats": stream_stats,
                    }));
                    Ok(LifecycleResponseDto {
                        ok: true,
                        substate: dev.substate_str().to_owned(),
                        guard_verdict: None,
                        detail: format!(
                            "simulated reboot -> {}; target confirmed at {}",
                            requested.label(),
                            dev.substate_str()
                        ),
                        artifact_path: None,
                    })
                }
            }
            "wait_substate" => {
                let target_raw = params
                    .get("target_substate")
                    .or_else(|| params.get("target"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DeviceManagerError::InvalidArgument(
                            "wait_substate requires target_substate".to_owned(),
                        )
                    })?;
                let target = parse_substate(target_raw).ok_or_else(|| {
                    DeviceManagerError::InvalidArgument(format!(
                        "unknown target_substate '{target_raw}'"
                    ))
                })?;
                let timeout_ms = params
                    .get("timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5_000)
                    .clamp(50, 180_000);
                match dev
                    .lifecycle
                    .wait_for_substate(target, Duration::from_millis(timeout_ms))
                    .await
                {
                    Ok(()) => Ok(LifecycleResponseDto {
                        ok: true,
                        substate: dev.substate_str().to_owned(),
                        guard_verdict: None,
                        detail: format!("reached substate {}", substate_to_str(target)),
                        artifact_path: None,
                    }),
                    Err(e) => Ok(LifecycleResponseDto {
                        ok: false,
                        substate: dev.substate_str().to_owned(),
                        guard_verdict: None,
                        detail: e.to_string(),
                        artifact_path: None,
                    }),
                }
            }
            "power_guard" => {
                let policy = power_policy(params)?;
                let result = if dev.is_simulated() || self.runtime_mode != DaemonProfile::LiveDev {
                    dev.adapter.apply_power_guard(&dev.identity, &policy).await
                } else {
                    execute_physical_power_guard(&dev, &policy).await
                };
                Ok(power_response(dev.substate_str(), &policy, result))
            }
            "stage1_read" | "stage1_exec" => {
                if dev.is_simulated() || self.runtime_mode != DaemonProfile::LiveDev {
                    return Err(DeviceManagerError::InvalidArgument(
                        "physical operation disabled".into(),
                    ));
                }
                Ok(LifecycleResponseDto {
                    ok: false,
                    substate: dev.substate_str().to_owned(),
                    guard_verdict: None,
                    detail: format!(
                        "lifecycle op '{op}' requires a Stage-1 serial adapter (not enabled in this build)"
                    ),
                    artifact_path: None,
                })
            }
            "ms_bind" => {
                if dev.is_simulated() || self.runtime_mode != DaemonProfile::LiveDev {
                    return Err(DeviceManagerError::InvalidArgument(
                        "physical operation disabled".into(),
                    ));
                }
                Ok(LifecycleResponseDto {
                    ok: false,
                    substate: dev.substate_str().to_owned(),
                    guard_verdict: None,
                    detail: "lifecycle op 'ms_bind' requires a privileged overlay adapter (not enabled in this build)".to_owned(),
                    artifact_path: None,
                })
            }
            other => Err(DeviceManagerError::InvalidArgument(format!(
                "unsupported lifecycle op '{other}'"
            ))),
        }
    }

    /// Executes a declarative YAML regression suite step-by-step against the target device,
    /// computes real crash & AVC deltas, persists results in SQLite WAL, and writes a `0600` report.
    pub async fn run_regression(
        &self,
        device_id: &str,
        req: &RegressionRequestDto,
    ) -> Result<RegressionResponseDto, DeviceManagerError> {
        let _ = self.get_device(device_id)?;
        let suite_name = suite_basename(req.suite_path.as_deref());

        execute_regression_suite(self, device_id, req, &suite_name).await
    }
    pub(crate) async fn load_suite(
        &self,
        req: &RegressionRequestDto,
        suite_name: &str,
    ) -> Result<String, DeviceManagerError> {
        let suite_content = if let Some(ref yaml) = req.suite_yaml {
            if u64::try_from(yaml.len()).unwrap_or(u64::MAX) > MAX_REGRESSION_SUITE_BYTES {
                return Err(DeviceManagerError::InvalidArgument(format!(
                    "suite_yaml exceeds {} bytes limit",
                    MAX_REGRESSION_SUITE_BYTES
                )));
            }
            yaml.clone()
        } else if let Some(ref raw_path) = req.suite_path {
            validate_suite_path_syntax(raw_path)?;
            let name = Path::new(raw_path.trim());
            if name.components().count() != 1
                || !matches!(name.components().next(), Some(Component::Normal(_)))
            {
                return Err(DeviceManagerError::InvalidArgument(
                    "use a private suite filename or inline YAML".into(),
                ));
            }
            let dir = self.state_dir.join("suites");
            if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                return Err(DeviceManagerError::InvalidArgument(
                    "no local suite directory".into(),
                ));
            }
            let path_buf = dir.join(name);

            tokio::task::spawn_blocking(move || read_suite_path_safely(&path_buf))
                .await
                .map_err(|e| {
                    DeviceManagerError::Operation(format!("regression file task failed: {e}"))
                })??
        } else {
            format!("name: {suite_name}\nsteps: []\n")
        };

        Ok(suite_content)
    }

    /// Computes a structured cross-version baseline diff from SQLite WAL.
    pub fn baseline_diff(
        &self,
        device_id: &str,
        baseline_build: &str,
        candidate_build: &str,
    ) -> Result<BaselineDiffReport, DeviceManagerError> {
        Ok(diff_builds(
            &self.store,
            device_id,
            baseline_build,
            candidate_build,
        )?)
    }

    /// Reads current HIL status from the configured [`SimulatedHilProvider`].
    pub async fn hil_status(&self) -> Result<HilStatus, DeviceManagerError> {
        Ok(self.hil.status().await?)
    }

    /// Executes a HIL control operation (`status`, `set_usb_route`, `set_pd_profile`,
    /// `vbus_power_cycle`, `read_power`, `emergency_cutoff`, `reset_cutoff`, `inject_fault`).
    pub async fn hil_control(
        &self,
        op: &str,
        params: &serde_json::Value,
    ) -> Result<(HilStatus, Option<PowerSample>), DeviceManagerError> {
        let mut sample = None;
        match op {
            "status" => {}
            "set_usb_route" => {
                let raw = params
                    .get("route")
                    .or_else(|| params.get("usb_route"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DeviceManagerError::InvalidArgument(
                            "set_usb_route requires route".to_owned(),
                        )
                    })?;
                let route = parse_usb_route(raw).ok_or_else(|| {
                    DeviceManagerError::InvalidArgument(format!("unknown usb_route '{raw}'"))
                })?;
                self.hil.set_usb_route(route).await?;
            }
            "set_pd_profile" => {
                let profile = parse_pd_profile(params)?;
                let _ = self.hil.set_pd_profile(profile).await?;
            }
            "vbus_power_cycle" => {
                let prev_route = self.hil.status().await?.route;
                let off_ms = params
                    .get("off_ms")
                    .or_else(|| params.get("duration_ms"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(50)
                    .clamp(1, 10_000);
                let restore_route = match params
                    .get("restore_route")
                    .or_else(|| params.get("route"))
                    .and_then(|v| v.as_str())
                {
                    Some(raw) => parse_usb_route(raw).ok_or_else(|| {
                        DeviceManagerError::InvalidArgument(format!("unknown usb_route '{raw}'"))
                    })?,
                    None => {
                        if prev_route == UsbRoute::Disconnected {
                            UsbRoute::HostPc
                        } else {
                            prev_route
                        }
                    }
                };
                self.hil.set_usb_route(UsbRoute::Disconnected).await?;
                tokio::time::sleep(Duration::from_millis(off_ms)).await;
                self.hil.set_usb_route(restore_route).await?;
            }
            "read_power" => {
                sample = Some(self.hil.read_power_sample().await?);
            }
            "emergency_cutoff" => {
                let reason = params
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("operator_emergency_cutoff");
                self.hil.emergency_cutoff(reason).await?;
            }
            "reset_cutoff" => {
                self.hil.reset_cutoff();
            }
            "inject_fault" => {
                let fault: FaultInjection = serde_json::from_value(
                    params
                        .get("fault")
                        .cloned()
                        .unwrap_or_else(|| params.clone()),
                )
                .map_err(|e| {
                    DeviceManagerError::InvalidArgument(format!("invalid fault payload: {e}"))
                })?;
                self.hil.inject_fault(fault);
            }
            other => {
                return Err(DeviceManagerError::InvalidArgument(format!(
                    "unsupported hil op '{other}'"
                )));
            }
        }
        let status = self.hil.status().await?;
        Ok((status, sample))
    }

    /// Broadcasts a LeaseGate change notification over WS for a device including the real
    /// [`ExternalLeaseSnapshot`] so UI takeover banners stay accurate.
    pub fn broadcast_takeover_state(
        &self,
        device_id: &str,
        gate_state: LeaseGateState,
        external_lease: &ExternalLeaseSnapshot,
        last_summary: Option<&HumanInterventionSummary>,
    ) {
        if let Ok(dev) = self.get_device(device_id) {
            dev.broadcast_json(&serde_json::json!({
                "type": "takeover",
                "device_id": device_id,
                "gate_state": gate_state,
                "external_lease": external_lease,
                "last_summary": last_summary,
            }));
        }
    }
}

/// Converts a protobuf [`DeviceSubstate`] into the canonical uppercase API name matching `ui-web`.
#[must_use]
pub const fn substate_to_str(substate: DeviceSubstate) -> &'static str {
    match substate {
        DeviceSubstate::SubstateUnknown => "UNKNOWN",
        DeviceSubstate::SubstateOffline => "OFFLINE",
        DeviceSubstate::SubstateOfflineCharging => "OFFLINE_CHARGING",
        DeviceSubstate::SubstateFastbootBootloader => "FASTBOOT_BOOTLOADER",
        DeviceSubstate::SubstateFastbootd => "FASTBOOTD",
        DeviceSubstate::SubstateStage1Acm => "STAGE1_ACM",
        DeviceSubstate::SubstateRecovery => "RECOVERY",
        DeviceSubstate::SubstateRebootingWait => "REBOOTING_WAIT",
        DeviceSubstate::SubstateHmosUnauthorized => "HMOS_UNAUTHORIZED",
        DeviceSubstate::SubstateHmosDeploying => "HMOS_DEPLOYING",
        DeviceSubstate::SubstateHmosOnline => "HMOS_ONLINE",
        DeviceSubstate::SubstateHmosUsbAbsentWifiOnly => "HMOS_USB_ABSENT_WIFI_ONLY",
        DeviceSubstate::SubstateError => "ERROR",
    }
}

/// Parses a case-insensitive substate name into [`DeviceSubstate`].
#[must_use]
pub fn parse_substate(raw: &str) -> Option<DeviceSubstate> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "UNKNOWN" | "SUBSTATE_UNKNOWN" => Some(DeviceSubstate::SubstateUnknown),
        "OFFLINE" | "SUBSTATE_OFFLINE" => Some(DeviceSubstate::SubstateOffline),
        "OFFLINE_CHARGING" | "SUBSTATE_OFFLINE_CHARGING" => {
            Some(DeviceSubstate::SubstateOfflineCharging)
        }
        "FASTBOOT_BOOTLOADER" | "FASTBOOT" | "BOOTLOADER" | "SUBSTATE_FASTBOOT_BOOTLOADER" => {
            Some(DeviceSubstate::SubstateFastbootBootloader)
        }
        "FASTBOOTD" | "SUBSTATE_FASTBOOTD" => Some(DeviceSubstate::SubstateFastbootd),
        "STAGE1_ACM" | "STAGE1" | "SUBSTATE_STAGE1_ACM" => Some(DeviceSubstate::SubstateStage1Acm),
        "RECOVERY" | "SUBSTATE_RECOVERY" => Some(DeviceSubstate::SubstateRecovery),
        "REBOOTING_WAIT" | "REBOOTING" | "SUBSTATE_REBOOTING_WAIT" => {
            Some(DeviceSubstate::SubstateRebootingWait)
        }
        "HMOS_UNAUTHORIZED" | "SUBSTATE_HMOS_UNAUTHORIZED" => {
            Some(DeviceSubstate::SubstateHmosUnauthorized)
        }
        "HMOS_DEPLOYING" | "SUBSTATE_HMOS_DEPLOYING" => Some(DeviceSubstate::SubstateHmosDeploying),
        "HMOS_ONLINE" | "ONLINE" | "SUBSTATE_HMOS_ONLINE" => {
            Some(DeviceSubstate::SubstateHmosOnline)
        }
        "HMOS_USB_ABSENT_WIFI_ONLY" | "WIFI_ONLY" | "SUBSTATE_HMOS_USB_ABSENT_WIFI_ONLY" => {
            Some(DeviceSubstate::SubstateHmosUsbAbsentWifiOnly)
        }
        "ERROR" | "SUBSTATE_ERROR" => Some(DeviceSubstate::SubstateError),
        _ => None,
    }
}

/// Parses a case-insensitive USB route name into [`UsbRoute`].
#[must_use]
pub fn parse_usb_route(raw: &str) -> Option<UsbRoute> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "host" | "host_pc" | "pc" => Some(UsbRoute::HostPc),
        "charger" | "charger_only" => Some(UsbRoute::ChargerOnly),
        "external_peripheral" | "peripheral" | "otg" => Some(UsbRoute::ExternalPeripheral),
        "display_alt_mode" | "dp" | "display" => Some(UsbRoute::DisplayAltMode),
        "disconnected" | "none" | "off" => Some(UsbRoute::Disconnected),
        _ => None,
    }
}

fn parse_pd_profile(params: &serde_json::Value) -> Result<PdProfile, DeviceManagerError> {
    if let Some(preset) = params
        .get("profile")
        .or_else(|| params.get("pd_profile"))
        .and_then(|v| v.as_str())
    {
        return match preset.trim().to_ascii_lowercase().as_str() {
            "5v_500ma" | "safe" | "safe_5v" => Ok(PdProfile::safe_5v_500ma()),
            "5v_3a" => Ok(PdProfile {
                voltage_mv: 5_000,
                max_current_ma: 3_000,
                pps_enabled: false,
            }),
            "9v_3a" | "27w" => Ok(PdProfile::pd_9v_3a()),
            "20v_3a" | "60w" => Ok(PdProfile::pd_20v_3a()),
            "20v_4500ma" | "pps_90w" | "90w" => Ok(PdProfile::pps_20v_4500ma()),
            other => Err(DeviceManagerError::InvalidArgument(format!(
                "unknown pd_profile preset '{other}'"
            ))),
        };
    }
    let obj = params.get("profile").unwrap_or(params);
    if obj.get("voltage_mv").is_some() && obj.get("max_current_ma").is_some() {
        let voltage_mv = obj
            .get("voltage_mv")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| DeviceManagerError::InvalidArgument("invalid voltage_mv".to_owned()))?;
        let max_current_ma = obj
            .get("max_current_ma")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                DeviceManagerError::InvalidArgument("invalid max_current_ma".to_owned())
            })?;
        let pps_enabled = obj
            .get("pps_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        return Ok(PdProfile {
            voltage_mv,
            max_current_ma,
            pps_enabled,
        });
    }
    Err(DeviceManagerError::InvalidArgument(
        "set_pd_profile requires preset string or {voltage_mv, max_current_ma}".to_owned(),
    ))
}

/// Ensures a directory exists with `0700` permissions on Unix using `DirBuilderExt::mode(0o700)`
/// and `O_DIRECTORY | O_NOFOLLOW` fd-level `fchmod` (no symlink or chmod TOCTOU).
pub fn ensure_dir_0700(path: &Path) -> Result<(), DeviceManagerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut parent_builder = DirBuilder::new();
        parent_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            parent_builder.mode(0o700);
        }
        parent_builder
            .create(parent)
            .map_err(|source| DeviceManagerError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(|source| DeviceManagerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(DeviceManagerError::InvalidArgument(format!(
                    "refusing symlink or non-directory at '{}'",
                    path.display()
                )));
            }
        }
        Err(source) => {
            return Err(DeviceManagerError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|source| DeviceManagerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let meta = dir_fd.metadata().map_err(|source| DeviceManagerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        // SAFETY: `geteuid()` is a trivial read-only POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(DeviceManagerError::InvalidArgument(format!(
                "directory '{}' owner uid {} does not match current euid {euid}",
                path.display(),
                meta.uid()
            )));
        }
        if meta.mode() & 0o7777 != 0o700 {
            dir_fd
                .set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|source| DeviceManagerError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
    }
    Ok(())
}

/// Writes bytes to a freshly created file with `0600` permissions on Unix using
/// `create_new(true)` + `O_NOFOLLOW` + fd-level `fchmod(0o600)`.
pub fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), DeviceManagerError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|source| DeviceManagerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !file
            .metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o600)
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| DeviceManagerError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
    }
    file.write_all(bytes)
        .map_err(|source| DeviceManagerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(())
}

pub(crate) fn tighten_existing_file_0600(path: &Path) -> Result<(), DeviceManagerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| DeviceManagerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !file
            .metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o600)
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| DeviceManagerError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

struct TempDirCleanupGuard(PathBuf);

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_simulated_identity(identity: &DeviceIdentity) -> bool {
    let serial_lower = identity.serial.trim().to_ascii_lowercase();
    let id_lower = identity.device_id.trim().to_ascii_lowercase();
    serial_lower.starts_with("sim-")
        || serial_lower.starts_with("sim_")
        || id_lower.starts_with("sim-")
        || id_lower.starts_with("ohos-sim-")
}

fn unverified_physical_live_capabilities(base: &CapabilityManifestDto) -> CapabilityManifestDto {
    let mut caps = base.clone();
    caps.tier = "TIER_PORTABLE_2A".to_owned();
    caps.display_secondary = false;
    caps.audio_loopback = false;
    caps.utf8_ime = false;
    caps.clipboard_bidi = false;
    caps.atomic_privacy_blank = false;
    caps.kmsg_pstore = false;
    caps.avc_mode = "AVC_MODE_UNSPECIFIED".to_owned();
    for item in &mut caps.details {
        if item.available
            && matches!(
                item.name.as_str(),
                "dev_tap_dual_screen_audio"
                    | "kmsg_pstore"
                    | "atomic_privacy_blank"
                    | "helper_bridge_2b"
            )
        {
            item.available = false;
            item.reason = "pending live device-agent capability verification".to_owned();
        }
    }
    caps
}

fn make_bridge_need_idr_cb(
    weak_dev: &std::sync::Weak<ManagedDevice>,
) -> crate::h264_mjpeg_bridge::NeedIdrCallback {
    let weak = weak_dev.clone();
    Arc::new(move |channel| {
        let Some(dev) = weak.upgrade() else {
            return;
        };
        let display_id = if channel == ChannelId::VideoSecondary {
            1
        } else {
            0
        };
        if let Some(agent) = dev.agent_session() {
            let _ = agent.request_idr(display_id);
        }
    })
}

fn upsert_kmsg_detail(details: &mut Vec<CapabilityItemDto>, available: bool, reason: &str) {
    if let Some(item) = details.iter_mut().find(|it| it.name == "kmsg_pstore") {
        item.available = available;
        item.reason = reason.to_owned();
    } else {
        details.push(CapabilityItemDto {
            name: "kmsg_pstore".to_owned(),
            available,
            reason: reason.to_owned(),
        });
    }
}

fn format_shell_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_single_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

async fn run_ui_act_argv(
    dev: &ManagedDevice,
    argv: &[String],
    timeout_ms: Option<u64>,
    started: Instant,
) -> Result<Option<UiActResponseDto>, DeviceManagerError> {
    if dev.shell_executor.is_simulated() {
        dev.input_events_dispatched.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    let cmdline = format_shell_argv(argv);
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(5_000).clamp(500, 60_000));
    let _transport_guard = dev.lifecycle.transport_lock().acquire("ui_act").await;
    let res = dev
        .shell_executor
        .execute(&cmdline, timeout)
        .await
        .map_err(|e| {
            DeviceManagerError::Operation(format!("ui_act shell transport failed: {e}"))
        })?;
    dev.input_events_dispatched.fetch_add(1, Ordering::Relaxed);
    if res.timed_out || res.exit_code != 0 {
        return Ok(Some(UiActResponseDto {
            ok: false,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            text: None,
            error_code: Some("ERR_UI_ACT_FAILED".to_owned()),
            detail: Some(format!(
                "device ui command exited with code {} (timed_out={})",
                res.exit_code, res.timed_out
            )),
        }));
    }
    Ok(None)
}

fn fnv1a_64(source: LogSource, line: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    hash ^= u64::from(source.as_u8());
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in line.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn select_yuv_burst_frames(
    mut ring_frames: Vec<LatestYuvFrame>,
    watch_latest: Option<LatestYuvFrame>,
    last_seq: &mut u64,
) -> Vec<LatestYuvFrame> {
    if ring_frames.is_empty()
        && let Some(wf) = watch_latest
        && wf.seq > *last_seq
    {
        ring_frames.push(wf);
    }
    if let Some(max_seq) = ring_frames.iter().map(|f| f.seq).max() {
        *last_seq = (*last_seq).max(max_seq);
    }
    if ring_frames.len() <= 1 {
        return ring_frames;
    }
    let first_pts = ring_frames.first().map_or(0, |f| f.pts_us);
    let last_pts = ring_frames.last().map_or(0, |f| f.pts_us);
    let gaps = (ring_frames.len() - 1) as u64;
    let avg_pts_delta = last_pts.saturating_sub(first_pts) / gaps.max(1);
    if avg_pts_delta >= LOW_FPS_BURST_MIN_AVG_PTS_US {
        ring_frames
    } else if let Some(latest) = ring_frames.pop() {
        vec![latest]
    } else {
        Vec::new()
    }
}

struct EvidenceCut {
    window: CaptureWindow,
    window_sec: u32,
    boot_epoch: u64,
}
impl EvidenceCut {
    fn freeze(dev: &ManagedDevice, requested: u32) -> Self {
        let window_sec = requested.clamp(5, 600);
        let boot_epoch = dev.boot_epoch.load(Ordering::Acquire);
        let window =
            CaptureWindow::new(window_sec, uniodeck_proto::ingest_now_us(), now_epoch_ms());
        Self {
            window,
            window_sec,
            boot_epoch,
        }
    }
}

#[derive(Default, Debug)]
pub(crate) struct BootEvidence {
    epoch: u64,
    observed_at: u64,
    status: Option<&'static str>,
    files: Vec<PstoreFileDto>,
    pub(crate) snippets: Vec<String>,
}
impl ManagedDevice {
    pub(crate) fn invalidate_boot(&self) {
        let mut boot = self.pstore.lock();
        self.boot_epoch.fetch_add(1, Ordering::AcqRel);
        *boot = BootEvidence::default();
        self.recent_log_hashes.lock().clear();
        self.kmsg_probe_state.store(0, Ordering::Release);
        self.reset_live_capabilities_on_disconnect();
    }
}
async fn refresh_boot(
    dev: &ManagedDevice,
    force: bool,
) -> Result<PstoreResponseDto, DeviceManagerError> {
    let epoch = dev.boot_epoch.load(Ordering::Acquire);
    let started = uniodeck_proto::ingest_now_us();
    let _guard = dev.pstore_read.lock().await;
    let current = || {
        dev.boot_epoch.load(Ordering::Acquire) == epoch
            && dev.lifecycle.state() == DeviceSubstate::SubstateHmosOnline
    };
    if !current() {
        return Err(DeviceManagerError::Operation("device offline".into()));
    }
    let needs = {
        let mut b = dev.pstore.lock();
        if !current() {
            return Err(DeviceManagerError::Operation("stale boot".into()));
        }
        let needs = b.epoch != epoch
            || (force && b.observed_at < started)
            || !matches!(b.status, Some("complete" | "empty"));
        if needs {
            *b = BootEvidence {
                epoch,
                status: Some("loading"),
                ..Default::default()
            };
        }
        needs
    };
    if needs {
        let result = collect_live_pstore(&dev.shell_executor, Some(&dev.identity.serial)).await;
        if !current() {
            return Err(DeviceManagerError::Operation("stale boot".into()));
        }
        match result {
            Ok(files) => store_boot(dev, &files, epoch),
            Err(err) => {
                let mut b = dev.pstore.lock();
                if b.epoch == epoch {
                    b.status = Some("failed");
                }
                return Err(err);
            }
        }
    }
    let b = dev.pstore.lock();
    if b.epoch != epoch || !current() {
        return Err(DeviceManagerError::Operation("stale boot".into()));
    }
    Ok(PstoreResponseDto {
        device_id: dev.identity.device_id.clone(),
        live_read: true,
        simulated: false,
        available: !b.files.is_empty(),
        files: b.files.clone(),
        boot_epoch: epoch,
        pstore_read: true,
        kmsg_live: dev.kmsg_probe_state.load(Ordering::Acquire) == 2,
    })
}
fn ingest_pstore_into_device(dev: &ManagedDevice, files: &[PstoreFileDto]) {
    store_boot(dev, files, dev.boot_epoch.load(Ordering::Acquire));
}
fn store_boot(dev: &ManagedDevice, files: &[PstoreFileDto], epoch: u64) {
    let key_lines = extract_pstore_key_lines(files, 48);
    // A boot change must not relabel historical lines between cache and log publication.
    let mut boot = dev.pstore.lock();
    if dev.boot_epoch.load(Ordering::Acquire) != epoch {
        return;
    }
    *boot = BootEvidence {
        epoch,
        observed_at: uniodeck_proto::ingest_now_us(),
        status: Some(if files.is_empty() {
            "empty"
        } else if key_lines.is_empty() {
            "partial"
        } else {
            "complete"
        }),
        files: files.to_vec(),
        snippets: key_lines.clone(),
    };
    let collected = key_lines
        .into_iter()
        .map(|line| {
            let level = classify_ohos_log_level(LogSource::Pstore, &line);
            crate::live_collector::CollectedLogLine {
                source: LogSource::Pstore,
                level,
                line,
            }
        })
        .collect();
    ingest_deduped_live_logs(dev, collected);
    drop(boot);
}

pub(crate) fn ingest_deduped_live_logs(
    dev: &ManagedDevice,
    lines: Vec<crate::live_collector::CollectedLogLine>,
) {
    let now_ms = now_epoch_ms();
    let mut seen = dev.recent_log_hashes.lock();
    let mut previous = std::mem::take(&mut *seen);
    let mut pending = Vec::with_capacity(lines.len());
    for item in lines {
        let h = fnv1a_64(item.source, &item.line);

        if seen.len() >= MAX_LOG_DEDUP_HASHES {
            seen.pop_front();
        }
        seen.push_back(h);
        if let Some(idx) = previous.iter().position(|old| *old == h) {
            previous.remove(idx);
            continue;
        }
        pending.push(item);
    }
    drop(seen);
    for item in pending {
        let line_pts = dev.next_monotonic_log_pts_us(now_ms);
        let _ = dev.push_device_log(line_pts, now_ms, item.source, item.level, item.line);
    }
}

fn line_indicates_crash(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("cppcrash")
        || lower.contains("sigsegv")
        || lower.contains("sigabrt")
        || lower.contains("sigbus")
        || lower.contains("kernel panic")
        || lower.contains("faultlogger")
}

fn validate_suite_path_syntax(raw_path: &str) -> Result<(), DeviceManagerError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(DeviceManagerError::InvalidArgument(
            "suite_path must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DeviceManagerError::InvalidArgument(
            "suite_path must not contain control characters".to_owned(),
        ));
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DeviceManagerError::InvalidArgument(
            "suite_path must not contain '..' path traversal".to_owned(),
        ));
    }
    Ok(())
}

fn read_suite_path_safely(path: &Path) -> Result<String, DeviceManagerError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(DeviceManagerError::InvalidArgument(
            "regular local suite required".into(),
        ));
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(_) => {
            return Err(DeviceManagerError::InvalidArgument(
                "suite_path cannot be opened safely (symlink, special file, or inaccessible)"
                    .to_owned(),
            ));
        }
    };

    let meta = file.metadata().map_err(|_| {
        DeviceManagerError::InvalidArgument("suite_path metadata could not be verified".to_owned())
    })?;
    if !meta.is_file() {
        return Err(DeviceManagerError::InvalidArgument(
            "suite_path must refer to a regular file".to_owned(),
        ));
    }
    if meta.len() > MAX_REGRESSION_SUITE_BYTES {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "suite_path exceeds {} bytes size limit",
            MAX_REGRESSION_SUITE_BYTES
        )));
    }

    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_REGRESSION_SUITE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| {
            DeviceManagerError::InvalidArgument("suite_path could not be read safely".to_owned())
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_REGRESSION_SUITE_BYTES {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "suite_path exceeds {} bytes size limit",
            MAX_REGRESSION_SUITE_BYTES
        )));
    }
    String::from_utf8(buf).map_err(|_| {
        DeviceManagerError::InvalidArgument("suite_path must contain valid UTF-8 text".to_owned())
    })
}

fn build_flash_lifecycle_response(
    op: &str,
    substate: &str,
    outcome: FlashValidationOutcome,
) -> Result<LifecycleResponseDto, DeviceManagerError> {
    let verdict_json =
        serde_json::to_value(&outcome).map_err(|e| DeviceManagerError::Operation(e.to_string()))?;
    let detail = if outcome.allowed {
        if op == "flash_exec" {
            format!(
                "validated {} guarded flash step(s) (host dry-run boundary; physical runner not attached)",
                outcome.ordered_steps.len()
            )
        } else {
            format!(
                "flash plan ALLOWED with {} ordered step(s)",
                outcome.ordered_steps.len()
            )
        }
    } else {
        format!("flash plan DENIED: {}", outcome.blocked_reasons.join("; "))
    };
    Ok(LifecycleResponseDto {
        ok: outcome.allowed,
        substate: substate.to_owned(),
        guard_verdict: Some(verdict_json),
        detail,
        artifact_path: None,
    })
}


/// Truncates a UTF-8 string safely on char boundaries to fit within `max_bytes`.
#[must_use]
pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    let cap = max_bytes.min(DEFAULT_INLINE_LIMIT_BYTES);
    if input.len() <= cap {
        return input.to_owned();
    }
    let suffix = "...[truncated]";
    let keep = cap.saturating_sub(suffix.len());
    let mut end = keep.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &input[..end])
}

pub(crate) fn sanitize_path_component(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "device".to_owned() } else { s }
}

/// Maps unambiguous legacy Linux evdev hardware keys (e.g. `102=Home`, `158=Back`, `114=Vol-`,
/// `115=Vol+`, `116=Power`) to official HarmonyOS MultimodalInput `KEYCODE_*` while preserving
/// native HarmonyOS keycodes verbatim.
pub(crate) fn normalize_ohos_keycode(code: i32) -> i32 {
    match code {
        102 => 1,    // KEY_HOME -> KEYCODE_HOME
        158 => 2,    // KEY_BACK -> KEYCODE_BACK
        115 => 16,   // KEY_VOLUMEUP -> KEYCODE_VOLUME_UP
        114 => 17,   // KEY_VOLUMEDOWN -> KEYCODE_VOLUME_DOWN
        116 => 18,   // KEY_POWER -> KEYCODE_POWER
        103 => 2012, // KEY_UP -> KEYCODE_DPAD_UP
        108 => 2013, // KEY_DOWN -> KEYCODE_DPAD_DOWN
        105 => 2014, // KEY_LEFT -> KEYCODE_DPAD_LEFT
        106 => 2015, // KEY_RIGHT -> KEYCODE_DPAD_RIGHT
        111 => 2071, // KEY_DELETE -> KEYCODE_FORWARD_DEL
        other => other,
    }
}

fn normalize_input_event_for_ohos(mut ev: InputEvent) -> InputEvent {
    if matches!(
        ev.event_kind,
        InputEventKind::KeyDown | InputEventKind::KeyUp
    ) {
        ev.x_or_keycode = normalize_ohos_keycode(ev.x_or_keycode);
    }
    ev
}

fn url_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state_dir(tag: &str) -> tempfile::TempDir {
        let base = std::env::var_os("UNIODECK_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(".build_tmp")
                    .join("test-app-state")
            });
        fs::create_dir_all(&base).expect("create test base");
        tempfile::Builder::new()
            .prefix(&format!("{tag}_"))
            .tempdir_in(&base)
            .expect("create temp state dir")
    }

    fn make_manager(state_dir: PathBuf) -> DeviceManager {
        let tokens = TokenConfig::new("h".repeat(64), "a".repeat(64));
        DeviceManager::new(state_dir, tokens, None, LeaseGateConfig::default())
            .expect("create device manager")
    }

    #[tokio::test]
    async fn simulated_shell_never_executes_host_bin_sh_and_real_rejects_dash_serial() {
        let work = test_state_dir("dm_sim_shell");
        let mgr = make_manager(work.path().join("state"));

        // Simulated device uses pure in-memory SimulatedShellTransport.
        let sim = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: "sim-isolated".to_owned(),
                serial: "SIM-ISOLATED-01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");
        assert!(sim.shell_executor.is_simulated());

        let sentinel = work.path().join("host_pwned_sentinel");
        let cmd = format!("touch {}", sentinel.display());
        let res = mgr
            .execute_shell("sim-isolated", &cmd, 3_000)
            .await
            .expect("sim shell exec");
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout_summary.contains("[simulated]"));
        assert!(
            !sentinel.exists(),
            "SimulatedShellTransport MUST NEVER invoke host /bin/sh or touch host FS"
        );

        // Real device with option-injection serial starting with '-' MUST be rejected.
        let bad = mgr
            .register_device(DeviceIdentity {
                device_id: "real-bad".to_owned(),
                serial: "-t injected".to_owned(),
                ..DeviceIdentity::default()
            })
            .await;
        assert!(matches!(bad, Err(DeviceManagerError::InvalidArgument(_))));
    }


    #[tokio::test]
    async fn no_legacy_physical() {
        use std::os::unix::fs::PermissionsExt;
        let t = test_state_dir("counter");
        let mut mgr = make_manager(t.path().join("state"));
        let fake = t.path().join("fake");
        let log = t.path().join("calls");
        use std::os::unix::fs::OpenOptionsExt;
        let mut counter = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&fake)
            .unwrap();
        assert_eq!(
            counter.metadata().unwrap().permissions().mode() & 0o7777,
            0o700
        );
        counter
            .write_all(b"#!/bin/sh\necho x >> \"${0%/*}/calls\"\nexit 1\n")
            .unwrap();
        drop(counter);
        mgr.hdc_bin = fake.display().to_string();
        let count = || fs::read_to_string(&log).unwrap_or_default().lines().count();
        let startup = count();
        let phys = mgr
            .register_physical_discovered_device(DeviceIdentity {
                device_id: "PHYS".into(),
                serial: "PHYS".into(),
                ..Default::default()
            })
            .await;
        let registered = count();
        let _ = mgr.list_devices_live().await;
        let list = count();
        let _ = mgr.device_status_live("PHYS").await;
        let status = count();
        let identity = DeviceIdentity {
            device_id: "counter-sim".into(),
            serial: "PHYS".into(),
            ..Default::default()
        };
        assert!(mgr.register_device(identity.clone()).await.is_err());
        let sim = mgr.register_simulated_device(identity).await.unwrap();
        assert!(sim.is_simulated() && !sim.is_agent_connected());
        assert!(
            mgr.refresh_live_telemetry("counter-sim", true)
                .await
                .is_err()
        );
        assert!(mgr.device_status_live("counter-sim").await.is_err());
        assert!(mgr.device_status("counter-sim").unwrap().simulated);
        assert_eq!(mgr.list_devices_live().await.len(), 1);
        mgr.shutdown_all_agents();
        eprintln!(
            "startup={startup}, register={registered}, list={list}, status={status}, stop={}",
            count()
        );
        assert!(phys.is_err() && count() == 0);
    }
    #[tokio::test]
    async fn human_lockscreen_preview_isolates_forensic_ring_and_ai_from_human_ws() {
        let work = test_state_dir("lockscreen_iso");
        let mgr = make_manager(work.path().join("state"));
        let dev = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: "lock-iso-01".to_owned(),
                serial: "MOCKLOCK01".to_owned(),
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
            reason: Some("lockscreen_active".to_owned()),
            updated_at_ms: now_epoch_ms(),
        });

        // 1. Agent viewer requesting lockscreen_preview MUST be forced false.
        let agent_guard = crate::live_streamer::ViewerSubscriptionGuard::acquire(
            Arc::clone(&dev),
            false,
            true,
            true,
            false,
        );
        assert!(!agent_guard.human_preview_enabled());
        assert!(!dev.stream_hub.allow_human_lockscreen_preview());
        assert!(!dev.stream_hub.allow_human_mjpeg_lockscreen_preview());
        assert!(!dev.stream_hub.allow_human_yuv_lockscreen_preview());

        // 2. Human viewer with lockscreen_preview=true enables human-only ephemeral channel.
        let mut rx = dev.ws_tx.subscribe();
        let human_guard = crate::live_streamer::ViewerSubscriptionGuard::acquire(
            Arc::clone(&dev),
            true,
            true,
            true,
            false,
        );
        assert!(human_guard.human_preview_enabled());
        assert!(dev.stream_hub.allow_human_lockscreen_preview());
        assert!(dev.stream_hub.allow_human_mjpeg_lockscreen_preview());

        // 3. Ingest a non-empty JPEG frame while privacy_state.blanked == true.
        let fake_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
        let vf = uniodeck_proto::MuxFrame::new(
            ChannelId::VideoPrimary,
            uniodeck_proto::FrameFlags::KEYFRAME,
            1_234_000,
            fake_jpeg.clone(),
        )
        .expect("mux frame");
        crate::live_streamer::ingest_live_video_frame(&dev, 0, vf, true);

        // Broadcast MUST be tagged human_preview_only=true (so ws_hub strips it for Agent / masked viewers).
        let mut saw_human_preview = false;
        while let Ok(ev) = rx.try_recv() {
            if let WsBroadcastEvent::VideoMuxFrame {
                channel,
                pts_us,
                format,
                bytes,
                human_preview_only,
                ..
            } = ev
            {
                assert!(human_preview_only);
                assert_eq!(format, BroadcastVideoFormat::StillImage);
                assert_eq!(channel, ChannelId::VideoPrimary);
                assert_eq!(pts_us, 1_234_000);
                let decoded = uniodeck_proto::MuxFrame::decode(&bytes).expect("decode preview mux");
                assert_eq!(decoded.payload.as_ref(), fake_jpeg.as_slice());
                saw_human_preview = true;
            }
        }
        assert!(
            saw_human_preview,
            "expected human_preview_only VideoMuxFrame event"
        );

        // Forensic media_recorder MUST have recorded a privacy blank interval and ZERO video GOPs!
        {
            let rec = dev.media_recorder.lock();
            assert!(rec.ring().gops().is_empty());
            assert!(rec.is_currently_blanked());
            assert!(!rec.all_blank_intervals().is_empty());
        }

        // REST / AI screen_capture MUST STILL return privacy_blanked=true!
        let cap = mgr
            .capture_screen("lock-iso-01", 0, false)
            .await
            .expect("capture screen");
        assert!(cap.privacy_blanked);

        // Dropping human guard MUST immediately disable allow_human_lockscreen_preview.
        drop(human_guard);
        assert!(!dev.stream_hub.allow_human_lockscreen_preview());
        drop(agent_guard);
    }

    #[tokio::test]
    async fn fallback_gesture_synthesizes_valid_single_process_swipe_click_and_key_tap() {
        let work = test_state_dir("fallback_gesture");
        let mgr = make_manager(work.path().join("state"));
        let dev = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: "gest-01".to_owned(),
                serial: "MOCKGEST01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");

        // 1. Drag >18px: DOWN + MOVE + UP synthesizes a single 4-coord `-T -m x1 y1 x2 y2 dur`.
        let down = InputEvent::touch_down(DisplayId::Primary, 0, 900, 1600, 500);
        let mv = InputEvent::touch_move(DisplayId::Primary, 0, 500, 1600, 500);
        let up = InputEvent::touch_up(DisplayId::Primary, 0, 200, 1600);
        assert_eq!(dev.synthesize_fallback_uinput_argv(&down).unwrap(), None);
        assert_eq!(dev.synthesize_fallback_uinput_argv(&mv).unwrap(), None);
        let swipe = dev
            .synthesize_fallback_uinput_argv(&up)
            .unwrap()
            .expect("swipe argv");
        assert_eq!(swipe[0], "/system/bin/uinput");
        assert_eq!(&swipe[1..7], &["-T", "-m", "900", "1600", "200", "1600"]);
        assert_eq!(swipe.len(), 8);

        // 2. Short tap <18px synthesizes single-process `-T -c x y`.
        let tap_d = InputEvent::touch_down(DisplayId::Primary, 0, 420, 820, 500);
        let tap_u = InputEvent::touch_up(DisplayId::Primary, 0, 425, 822);
        assert_eq!(dev.synthesize_fallback_uinput_argv(&tap_d).unwrap(), None);
        assert_eq!(
            dev.synthesize_fallback_uinput_argv(&tap_u).unwrap(),
            Some(vec![
                "/system/bin/uinput".to_owned(),
                "-T".to_owned(),
                "-c".to_owned(),
                "425".to_owned(),
                "822".to_owned(),
            ])
        );

        // 3. Key tap synthesizes single-process `-K -d 18 -u 18` on KeyDown and skips KeyUp.
        let kd = InputEvent::key_down(DisplayId::Primary, 18, 0, 0);
        let ku = InputEvent::key_up(DisplayId::Primary, 18, 0, 0);
        assert_eq!(
            dev.synthesize_fallback_uinput_argv(&kd).unwrap(),
            Some(vec![
                "/system/bin/uinput".to_owned(),
                "-K".to_owned(),
                "-d".to_owned(),
                "18".to_owned(),
                "-u".to_owned(),
                "18".to_owned(),
            ])
        );
        assert_eq!(dev.synthesize_fallback_uinput_argv(&ku).unwrap(), None);
    }

    #[tokio::test]
    async fn target_stream_fps_and_yuv_watch_privacy_guards() {
        let work = test_state_dir("fps_yuv_guard");
        let mgr = make_manager(work.path().join("state"));
        let dev = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: "fps-yuv-01".to_owned(),
                serial: "MOCKFPSYUV01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");

        // Dynamic FPS clamping: 0 -> 120, <60 -> 60, 60..=120 -> exact, >120 -> 120.
        for (raw, expected) in [
            (0, 120),
            (30, 60),
            (60, 60),
            (90, 90),
            (120, 120),
            (240, 120),
        ] {
            dev.live_capabilities.write().max_fps = raw;
            assert_eq!(dev.target_stream_fps(), expected, "raw max_fps={raw}");
        }

        // YUV viewer guard increments/decrements counters and clears both watch slots on Drop.
        let guard = crate::live_streamer::ViewerSubscriptionGuard::acquire(
            Arc::clone(&dev),
            true,
            true,
            false,
            true,
        );
        assert_eq!(dev.stream_hub.yuv_viewers(), 1);
        assert_eq!(dev.stream_hub.human_yuv_preview_viewers(), 1);
        assert!(dev.stream_hub.allow_human_yuv_lockscreen_preview());

        let dummy = LatestYuvFrame {
            seq: dev.next_yuv_seq(),
            channel: ChannelId::VideoPrimary,
            pts_us: 1_000,
            wire: Bytes::from_static(b"YU12"),
            codec_mime: None,
            source: "simulated",
        };
        let _ = dev.normal_yuv_tx.send_replace(Some(dummy.clone()));
        assert!(dev.normal_yuv_tx.borrow().is_some());

        // Blanking privacy clears normal_yuv_tx immediately (even with 0 receivers!).
        dev.set_privacy_state(PrivacyStateDto {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: false,
            reason: Some("lockscreen_active".to_owned()),
            updated_at_ms: now_epoch_ms(),
        });
        assert!(dev.normal_yuv_tx.borrow().is_none());

        // Unblanking privacy clears human_preview_yuv_tx immediately (even with 0 receivers!).
        let _ = dev.human_preview_yuv_tx.send_replace(Some(dummy.clone()));
        assert!(dev.human_preview_yuv_tx.borrow().is_some());
        dev.set_privacy_state(PrivacyStateDto {
            blanked: false,
            flag_secure: false,
            lockscreen_active: false,
            password_input_focused: false,
            reason: None,
            updated_at_ms: now_epoch_ms(),
        });
        assert!(dev.human_preview_yuv_tx.borrow().is_none());

        // Dropping the last YUV viewer clears watches and zeroes counters.
        let _ = dev.normal_yuv_tx.send_replace(Some(dummy));
        drop(guard);
        assert_eq!(dev.stream_hub.yuv_viewers(), 0);
        assert_eq!(dev.stream_hub.human_yuv_preview_viewers(), 0);
        assert!(dev.normal_yuv_tx.borrow().is_none());
        assert!(dev.human_preview_yuv_tx.borrow().is_none());
    }

    #[tokio::test]
    async fn defect_2_3_4_5_6_audit_regressions() {
        let work = test_state_dir("audit_5defects");
        let mut mgr = DeviceManager::new_live_dev(
            work.path().join("state"),
            TokenConfig::new("h".repeat(64), "a".repeat(64)),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .expect("live_dev mgr");
        mgr.set_tool_bins_for_test(
            "/nonexistent-hdc-binary-for-unit-test",
            "/nonexistent-fastboot-binary-for-unit-test",
        );

        let dev = mgr
            .register_physical_discovered_device(DeviceIdentity {
                device_id: "MOCK-LIVE-AUDIT".to_owned(),
                serial: "MOCK-LIVE-AUDIT".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register physical device in live_dev mode");
        assert!(!dev.is_simulated());

        // Defect #2: `capabilities.kmsg_pstore` syncs with verified telemetry/log acquisition and
        // stays coherent across subsequent agent capability refreshes.
        assert!(
            !mgr.device_status("MOCK-LIVE-AUDIT")
                .unwrap()
                .capabilities
                .kmsg_pstore
        );
        dev.sync_kmsg_capability(true);
        let mut refreshed_caps = dev.live_capabilities.read().clone();
        refreshed_caps.kmsg_pstore = false; // simulate agent lacking direct /dev/kmsg read
        refreshed_caps.atomic_privacy_blank = false;
        dev.update_live_capabilities(refreshed_caps);
        let st_after_kmsg = mgr.device_status("MOCK-LIVE-AUDIT").unwrap();
        assert!(st_after_kmsg.capabilities.kmsg_pstore);
        assert!(
            st_after_kmsg
                .capabilities
                .details
                .iter()
                .any(|d| d.name == "kmsg_pstore" && d.available)
        );
        dev.sync_kmsg_capability(false);
        assert!(
            !mgr.device_status("MOCK-LIVE-AUDIT")
                .unwrap()
                .capabilities
                .kmsg_pstore
        );

        // Defect #3: `screen_capture` privacy-blanked PNG on disk IHDR MUST match JSON `width` & `height`.
        {
            let mut lc = dev.live_capabilities.write();
            lc.primary_width = 1440;
            lc.primary_height = 3200;
        }
        dev.set_privacy_state(PrivacyStateDto {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: false,
            reason: Some("lockscreen_active".to_owned()),
            updated_at_ms: now_epoch_ms(),
        });
        let cap = mgr
            .capture_screen("MOCK-LIVE-AUDIT", 0, false)
            .await
            .expect("blanked capture");
        assert!(cap.privacy_blanked);
        let png_bytes = fs::read(&cap.image_path).expect("read solid black PNG");
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        let ihdr_w = u32::from_be_bytes(png_bytes[16..20].try_into().unwrap());
        let ihdr_h = u32::from_be_bytes(png_bytes[20..24].try_into().unwrap());
        assert_eq!((ihdr_w, ihdr_h), (cap.width, cap.height));
        assert_eq!(
            parse_image_dimensions(&png_bytes),
            Some((cap.width, cap.height))
        );

        // Verify valid zlib/DEFLATE solid-black decode using Python zlib if available.
        let py_check = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sys, struct, zlib; b = open(sys.argv[1], 'rb').read(); p = 8; idat = bytearray()\nwhile p < len(b):\n  l, t = struct.unpack('>I4s', b[p:p+8]);\n  if t == b'IDAT': idat.extend(b[p+8:p+8+l])\n  p += 12 + l\nraw = zlib.decompress(bytes(idat)); assert len(raw) == int(sys.argv[3]) * (1 + int(sys.argv[2])) and raw == bytes(len(raw))")
            .arg(&cap.image_path)
            .arg(cap.width.to_string())
            .arg(cap.height.to_string())
            .output()
            .expect("run python3 zlib check");
        assert!(
            py_check.status.success(),
            "solid-black PNG failed standard zlib check: {}",
            String::from_utf8_lossy(&py_check.stderr)
        );

        // Defect #6: Crash & AVC baseline snapshot +delta computation (30 -> 30 => +0, 30 -> 32 => +2).
        dev.reset_anomaly_baseline(30, 12);
        // Simulate DPMS OFF for Defect #5 check.
        dev.update_telemetry(TelemetrySnapshot::default(), 1_000_000);

        // Defect #4 (atomic_privacy_blank = false) & Defect #5 (0.00s empty ring reason).
        {
            let mut lc = dev.live_capabilities.write();
            lc.atomic_privacy_blank = false;
            dev.media_recorder.lock().set_atomic_privacy_blank(false);
        }
        let fb_false = mgr
            .create_forensic_bundle_dto("MOCK-LIVE-AUDIT", 60, "audit_check")
            .expect("bundle with atomic=false");
        assert_eq!(fb_false.redaction_timeline["atomic_privacy_blank"], false);
        assert!(
            fb_false
                .summary_markdown
                .contains("`atomic_privacy_blank`): `false`")
        );
        assert!(
            fb_false
                .ring_empty_reason
                .as_deref()
                .is_some_and(|r| r.contains("息屏"))
        );
        assert!(
            fb_false.redaction_timeline["ring_empty_reason"]
                .as_str()
                .is_some_and(|r| r.contains("息屏"))
        );
        assert!(
            fb_false
                .summary_markdown
                .contains("新增崩溃数: **+0**（基线 `30` -> 运行后 `30`）")
        );
        assert!(
            fb_false
                .summary_markdown
                .contains("SELinux AVC 增量: **+0**")
        );

        // Now simulate 2 new crashes + 3 new AVCs AND atomic_privacy_blank = true.
        dev.record_crash(2);
        dev.record_avc(3);
        {
            let mut lc = dev.live_capabilities.write();
            lc.atomic_privacy_blank = true;
            dev.media_recorder.lock().set_atomic_privacy_blank(true);
        }
        let fb_true = mgr
            .create_forensic_bundle_dto("MOCK-LIVE-AUDIT", 60, "audit_check_true")
            .expect("bundle with atomic=true");
        assert_eq!(fb_true.redaction_timeline["atomic_privacy_blank"], true);
        assert!(
            fb_true
                .summary_markdown
                .contains("`atomic_privacy_blank`): `true`")
        );
        assert!(
            fb_true
                .summary_markdown
                .contains("新增崩溃数: **+2**（基线 `30` -> 运行后 `32`）")
        );
        assert!(
            fb_true
                .summary_markdown
                .contains("SELinux AVC 增量: **+3**")
        );
    }

    #[tokio::test]
    async fn physical_devices_avoid_false_capabilities_and_dpms_wake_requests_warmup_idr() {
        let work = test_state_dir("unverified_caps_and_wake_idr");
        let mut mgr = DeviceManager::new_live_dev(
            work.path().join("state"),
            TokenConfig::new("h".repeat(64), "a".repeat(64)),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .expect("live_dev mgr");
        mgr.set_tool_bins_for_test(
            "/nonexistent-hdc-binary-for-unit-test",
            "/nonexistent-fastboot-binary-for-unit-test",
        );

        let dev = mgr
            .register_device(DeviceIdentity {
                device_id: "PHYS-HONEST-01".to_owned(),
                serial: "PHYS-HONEST-01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register physical device");
        assert!(!dev.is_simulated());
        let initial_caps = mgr.device_status("PHYS-HONEST-01").unwrap().capabilities;
        assert_eq!(initial_caps.tier, "TIER_PORTABLE_2A");
        assert!(!initial_caps.display_secondary);
        assert!(!initial_caps.audio_loopback);
        assert!(!initial_caps.utf8_ime);
        assert!(!initial_caps.clipboard_bidi);
        assert!(!initial_caps.atomic_privacy_blank);

        // Even if adapter ceiling (or agent manifest) elevates live_capabilities, disconnect resets
        // physical capability claims honestly until the next live handshake.
        let synthetic_unverified = unverified_physical_live_capabilities(&CapabilityManifestDto {
            tier: "TIER_DEV_NATIVE_1".to_owned(),
            display_primary: true,
            display_secondary: true,
            max_fps: 120,
            primary_width: 1440,
            primary_height: 3200,
            secondary_width: 3840,
            secondary_height: 2160,
            audio_loopback: true,
            input_uinput: true,
            utf8_ime: true,
            clipboard_bidi: true,
            atomic_privacy_blank: true,
            kmsg_pstore: true,
            avc_mode: "AVC_MODE_PHASE1_LEDGER".to_owned(),
            details: vec![CapabilityItemDto {
                name: "dev_tap_dual_screen_audio".to_owned(),
                available: true,
                reason: "mock".to_owned(),
            }],
        });
        assert_eq!(synthetic_unverified.tier, "TIER_PORTABLE_2A");
        assert!(!synthetic_unverified.display_secondary);
        assert!(!synthetic_unverified.audio_loopback);
        assert!(!synthetic_unverified.utf8_ime);
        assert!(!synthetic_unverified.clipboard_bidi);
        assert!(!synthetic_unverified.atomic_privacy_blank);
        assert!(!synthetic_unverified.details[0].available);

        let mut elevated = initial_caps.clone();
        elevated.tier = "TIER_DEV_NATIVE_1".to_owned();
        elevated.display_secondary = true;
        elevated.audio_loopback = true;
        elevated.max_fps = 120;
        dev.update_live_capabilities(elevated);
        assert!(
            mgr.device_status("PHYS-HONEST-01")
                .unwrap()
                .capabilities
                .audio_loopback
        );

        // dpms_off -> dpms_on while a viewer is watching must push 16 Mbps StreamControl + IDR warmup.
        let (handle, mut cmd_rx) = AgentSessionHandle::new_for_test();
        dev.try_set_agent_session(handle).expect("attach agent");
        let _viewer = crate::live_streamer::ViewerSubscriptionGuard::acquire(
            Arc::clone(&dev),
            true,
            false,
            false,
            true,
        );
        while cmd_rx.try_recv().is_ok() {}

        dev.update_telemetry(TelemetrySnapshot::default(), 1_000_000);
        assert!(cmd_rx.try_recv().is_err());

        dev.update_telemetry(
            TelemetrySnapshot {
                dpms_flags: DPMS_PRIMARY_ON,
                ..TelemetrySnapshot::default()
            },
            2_000_000,
        );
        let sc_cmd = cmd_rx
            .try_recv()
            .expect("expected StreamControl on dpms wake");
        match sc_cmd {
            crate::agent_session::AgentOutboundCmd::MuxFrame(frame) => {
                let env = uniodeck_proto::ControlEnvelope::decode_bounded(&frame.payload)
                    .expect("decode control");
                match env.payload {
                    Some(uniodeck_proto::control_envelope::Payload::StreamControl(sc)) => {
                        assert_eq!(sc.enable_video_primary, Some(true));
                        assert_eq!(sc.max_bitrate_kbps_primary, Some(16_000));
                    }
                    other => panic!("expected StreamControl, got {other:?}"),
                }
            }
            _ => panic!("expected MuxFrame StreamControl on dpms wake"),
        }
        let idr_cmd = cmd_rx
            .try_recv()
            .expect("expected TriggerIdrWarmup(0) on dpms wake");
        assert!(matches!(
            idr_cmd,
            crate::agent_session::AgentOutboundCmd::TriggerIdrWarmup(0)
        ));

        dev.reset_live_capabilities_on_disconnect();
        let after_disconnect = mgr.device_status("PHYS-HONEST-01").unwrap().capabilities;
        assert_eq!(after_disconnect.tier, "TIER_PORTABLE_2A");
        assert!(!after_disconnect.audio_loopback);
        assert!(!after_disconnect.display_secondary);
    }

    #[tokio::test]
    async fn stale_pstore_is_rejected_and_unusable_media_staging_still_returns_evidence() {
        let work = test_state_dir("boot_media");
        let mgr = DeviceManager::offline_with_lease(
            work.path().join("state"),
            TokenConfig::new("h".repeat(64), "a".repeat(64)),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
        )
        .unwrap();
        let id = "SIM-BOOT";
        let dev = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: id.into(),
                serial: id.into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let epoch = dev.boot_epoch.load(Ordering::Acquire);
        let before = dev.logs.len();
        dev.invalidate_boot();
        store_boot(&dev, &simulated_pstore(id).files, epoch);
        assert!(dev.pstore.lock().snippets.is_empty());
        assert_eq!(dev.logs.len(), before);
        let guard = dev.pstore_read.lock().await;
        *dev.pstore.lock() = BootEvidence {
            epoch: epoch + 1,
            status: Some("loading"),
            ..Default::default()
        };
        let capture = mgr.create_forensic_bundle_dto_live(id, 30, "fixture");
        let publish = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let after = uniodeck_proto::ingest_now_us();
            store_boot(&dev, &[], epoch + 1);
            drop(guard);
            after
        };
        let (evidence, after) = tokio::join!(capture, publish);
        let timeline = evidence.unwrap().redaction_timeline;
        assert!(timeline["capture_window"]["end_mono_us"].as_u64().unwrap() < after);
        assert_eq!(timeline["pstore_status"], "empty");
        assert_eq!(dev.pstore.lock().status, Some("empty"));
        let staging = mgr.state_dir.join("tmp");
        if staging.is_dir() {
            fs::remove_dir(&staging).unwrap();
        }
        fs::write(staging, b"fixture").unwrap();
        let evidence = mgr.create_forensic_bundle_dto(id, 15, "fixture").unwrap();
        assert!(evidence.partial);
        assert_eq!(evidence.redaction_timeline["media_status"], "failed");
        assert_eq!(
            evidence.redaction_timeline["media_error"],
            "media_staging_failed"
        );
        assert_eq!(evidence.redaction_timeline["pstore_status"], "empty");
    }

    #[tokio::test]
    async fn burst_yuv_ring_preserves_low_fps_bursts_and_coalesces_high_fps() {
        let work = test_state_dir("burst_yuv_ring_and_rate_stats");
        let mgr = DeviceManager::offline_with_lease(
            work.path().join("state"),
            TokenConfig::new("h".repeat(64), "a".repeat(64)),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
        )
        .expect("offline mgr");
        let dev = mgr
            .register_simulated_device(DeviceIdentity {
                device_id: "SIM-BURST-01".to_owned(),
                serial: "SIM-BURST-01".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..DeviceIdentity::default()
            })
            .await
            .expect("register sim device");

        // 1. Low-FPS 12fps burst (83.33ms spacing) -> 3 queued frames must ALL be delivered without drops.
        let mut normal_seq = 0_u64;
        let mut preview_seq = 0_u64;
        for idx in 1..=3_u64 {
            let pts_us = idx * 83_333;
            dev.push_normal_yuv_frame(LatestYuvFrame {
                seq: dev.next_yuv_seq(),
                channel: uniodeck_proto::ChannelId::VideoPrimary,
                pts_us,
                wire: bytes::Bytes::from_static(b"YU12LOW"),
                codec_mime: Some("video/x-yuv420p".to_owned()),
                source: "h264-agent",
            });
            dev.push_human_preview_yuv_frame(LatestYuvFrame {
                seq: dev.next_yuv_seq(),
                channel: uniodeck_proto::ChannelId::VideoPrimary,
                pts_us,
                wire: bytes::Bytes::from_static(b"YU12PVW"),
                codec_mime: Some("video/x-yuv420p".to_owned()),
                source: "h264-agent",
            });
        }
        let low_normal = dev.take_pending_normal_yuv_frames(&mut normal_seq, None);
        let low_preview = dev.take_pending_human_preview_yuv_frames(&mut preview_seq, None);
        assert_eq!(
            low_normal.len(),
            3,
            "low-fps burst must preserve all 3 frames"
        );
        assert_eq!(
            low_normal.iter().map(|f| f.pts_us).collect::<Vec<_>>(),
            vec![83_333, 166_666, 249_999]
        );
        assert_eq!(
            low_preview.len(),
            3,
            "human lockscreen low-fps burst must preserve all 3 frames"
        );
        assert!(
            dev.take_pending_normal_yuv_frames(&mut normal_seq, None)
                .is_empty()
        );

        // 2. High-FPS 120fps burst (8.33ms spacing) -> coalesce to latest 1 frame to avoid UI lag.
        for idx in 1..=3_u64 {
            dev.push_normal_yuv_frame(LatestYuvFrame {
                seq: dev.next_yuv_seq(),
                channel: uniodeck_proto::ChannelId::VideoPrimary,
                pts_us: 1_000_000 + idx * 8_333,
                wire: bytes::Bytes::from_static(b"YU12HI"),
                codec_mime: Some("video/x-yuv420p".to_owned()),
                source: "h264-agent",
            });
        }
        let hi_normal = dev.take_pending_normal_yuv_frames(&mut normal_seq, None);
        assert_eq!(
            hi_normal.len(),
            1,
            "high-fps queue must coalesce to latest frame"
        );
        assert_eq!(hi_normal[0].pts_us, 1_000_000 + 3 * 8_333);

        // 3. Inbound rate tracker records measured kbps and frame interval.
        dev.record_inbound_primary_video_frame_bytes(24_000);
        tokio::time::sleep(Duration::from_millis(20)).await;
        dev.record_inbound_primary_video_frame_bytes(24_000);
        let stats = dev.stream_stats_snapshot();
        assert_eq!(stats.inbound_frames_total, 2);
        assert!(stats.inbound_bitrate_kbps > 0);
        assert!(stats.frame_interval_ms_x10 > 0);
        assert!(stats.video_valid && !stats.audio_valid);
        dev.advance_stream_epoch();
        assert!(dev.stream_stats_snapshot().stale);
        dev.record_inbound_audio_frame_bytes(1000);
        let audio = dev.stream_stats_snapshot();
        assert!(audio.audio_valid && !audio.video_valid && !audio.stale);
        assert!(audio.sample_seq > stats.sample_seq && audio.stream_epoch > stats.stream_epoch);
        let mut status = dev.status_tx.subscribe();
        let mut logs = dev.log_tx.subscribe();
        dev.broadcast_json(&serde_json::json!({"type":"fixture"}));
        for _ in 0..10000 {
            let _ = dev.log_tx.send((Bytes::new(), String::new()));
        }
        assert!(matches!(
            logs.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));
        assert!(status.try_recv().unwrap().contains("fixture"));
    }
}
