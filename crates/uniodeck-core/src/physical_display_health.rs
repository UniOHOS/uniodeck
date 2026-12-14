//! L1 physical display pipeline health probe (`PHYSICAL_DISPLAY_STALL` detector).
//!
//! Independently monitors real physical output telemetry and kernel/compositor/RenderService logs
//! alongside virtual display capture so silent physical panel freezes, DPU restarts, DSI ULPS
//! deadlocks, VDI commit failures, and fence timeouts are caught even when the virtual mirroring
//! stream keeps emitting frames ("virtual-alive / physical-stalled").

use std::collections::{BTreeSet, VecDeque};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use uniodeck_proto::{LogLevel, LogSource};

use crate::redactor::Redactor;

/// Default sliding observation window (`30 s`).
pub const DEFAULT_PHYSICAL_HEALTH_WINDOW_SECS: u32 = 30;

/// Quiet period (`15 s`) with zero new anomalies required to decay from stall into `Degraded`.
pub const DEFAULT_PHYSICAL_HEALTH_RECOVERY_QUIET_SECS: u32 = 15;

/// Maximum deduplicated & redacted trigger log lines retained in [`PhysicalDisplayHealthSnapshot`].
pub const MAX_PHYSICAL_HEALTH_EVIDENCE: usize = 5;

const MAX_STORED_EVENTS: usize = 512;
const MAX_STORED_TELEMETRY_SAMPLES: usize = 512;
const MAX_EVIDENCE_LINE_CHARS: usize = 240;

/// Operational health classification of the physical display output pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalDisplayHealthStatus {
    /// Physical diagnostic sources (`kmsg` / `pstore` / VDI / RS) are unavailable or unproven;
    /// never falsifies `healthy`.
    #[default]
    Unverified,
    Healthy,
    Degraded,
    PhysicalDisplayStall,
}

impl PhysicalDisplayHealthStatus {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::PhysicalDisplayStall => "physical_display_stall",
        }
    }
}

/// Suspected subsystem responsible for an active or degrading physical display fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalDisplaySuspectedLayer {
    #[default]
    None,
    KernelDpuDsi,
    ComposerVdi,
    RenderServicePhysical,
    Unknown,
}

impl PhysicalDisplaySuspectedLayer {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::KernelDpuDsi => "kernel_dpu_dsi",
            Self::ComposerVdi => "composer_vdi",
            Self::RenderServicePhysical => "render_service_physical",
            Self::Unknown => "unknown",
        }
    }
}

/// Structured L1 physical display health report surfaced by daemon APIs, MCP tools, UI badges,
/// and forensic bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalDisplayHealthSnapshot {
    pub status: PhysicalDisplayHealthStatus,
    pub stall_detected: bool,
    pub suspected_layer: PhysicalDisplaySuspectedLayer,
    pub window_secs: u32,
    pub dpu_error_count: u32,
    pub dpu_restart_count: u32,
    pub dsi_ulps_error_count: u32,
    pub rs_jank_burst_count: u32,
    pub vsync_error_count: u32,
    pub fence_error_count: u32,
    pub backlight_ramp_detected: bool,
    pub reasons: Vec<String>,
    pub recent_evidence: Vec<String>,
    pub evaluated_at_ms: u64,
}

impl Default for PhysicalDisplayHealthSnapshot {
    fn default() -> Self {
        Self {
            status: PhysicalDisplayHealthStatus::Unverified,
            stall_detected: false,
            suspected_layer: PhysicalDisplaySuspectedLayer::None,
            window_secs: DEFAULT_PHYSICAL_HEALTH_WINDOW_SECS,
            dpu_error_count: 0,
            dpu_restart_count: 0,
            dsi_ulps_error_count: 0,
            rs_jank_burst_count: 0,
            vsync_error_count: 0,
            fence_error_count: 0,
            backlight_ramp_detected: false,
            reasons: vec!["物理输出诊断源尚未就绪，当前状态未验证".to_owned()],
            recent_evidence: Vec::new(),
            evaluated_at_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnomalyKind {
    DpuRestart,
    DsiUlpsError,
    DpuError,
    KernelPresentFence,
    VdiCommitFailed,
    RsJankFrame,
    RsFenceError,
    VsyncError,
}

#[derive(Debug, Clone)]
struct RecordedAnomaly {
    wall_ms: u64,
    kind: AnomalyKind,
    evidence_line: String,
    jank_frames_hint: u32,
}

#[derive(Debug, Clone, Copy)]
struct TelemetryPoint {
    wall_ms: u64,
    screen_on: bool,
    brightness_primary: u16,
    fps_x10_primary: u16,
    dropped_frames_total: u32,
    virtual_frames_total: u64,
}

fn dpu_restart_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bneed_restart_dpu_display\b|\bdpu_core_perf_exception_prepare\b)")
            .expect("static dpu restart regex must compile")
    })
}

fn dsi_ulps_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bdsi_hw_check_ulps_state\b|need_enter_hw_ulps[^\n]*cannot\s+enter)")
            .expect("static dsi ulps regex must compile")
    })
}

fn dpu_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\[DPU-E\]|\bdsi_tmg_te_det_sel_force_update\b|\btimeline_sync_workqueue\b|(?:\bdpu\b|\bdsi\b|\bcrtc\b|\bovl\b|\bcomposer\b|\bdisplay\b)[^\n]*\bunderflow\b|\bunderflow\b[^\n]*(?:\bdpu\b|\bdsi\b|\bcrtc\b))",
        )
        .expect("static dpu error regex must compile")
    })
}

fn kmsg_underflow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bunderflow\b").expect("static underflow regex must compile")
    })
}

fn kernel_present_fence_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:present_fence[^\n]*(?:timeout|timed\s*out|expire|fail|stuck|err)|(?:timeout|timed\s*out|wait\s+failed)[^\n]*present_fence)",
        )
        .expect("static present_fence regex must compile")
    })
}

fn vdi_commit_fail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:composer[-_]vdi|\b[a-z0-9_]+-vdi\b)[^\n]*\bcommit\b[^\n]*\bfailed\b")
            .expect("static vdi commit failed regex must compile")
    })
}

fn rs_jank_stats_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)RSJankStats::SetJankStats[^\n]*\bjank\s+frames(?:\s*[:=]?\s*(\d+))?")
            .expect("static RSJankStats regex must compile")
    })
}

fn rs_fence_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ColorPicker:\s*fence\s+wait\s+failed|MergeMirrorFenceToHardwareEnabledDrawables[^\n]*acquireFence\s+not\s+valid)",
        )
        .expect("static rs fence regex must compile")
    })
}

fn vsync_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)UpdatePeriodLocked:\s*update\s+period\s+failed")
            .expect("static vsync error regex must compile")
    })
}

/// Sliding-window L1 physical display health monitor.
pub struct PhysicalDisplayHealthMonitor {
    window_ms: u64,
    recovery_quiet_ms: u64,
    kmsg_pstore_available: bool,
    observed_kmsg_source: bool,
    virtual_stream_active: bool,
    known_serial: Option<String>,
    redactor: Redactor,
    events: VecDeque<RecordedAnomaly>,
    telemetry: VecDeque<TelemetryPoint>,
    last_observed_wall_ms: u64,
}

impl std::fmt::Debug for PhysicalDisplayHealthMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhysicalDisplayHealthMonitor")
            .field("window_ms", &self.window_ms)
            .field("recovery_quiet_ms", &self.recovery_quiet_ms)
            .field("kmsg_pstore_available", &self.kmsg_pstore_available)
            .field("observed_kmsg_source", &self.observed_kmsg_source)
            .field("events_len", &self.events.len())
            .field("telemetry_len", &self.telemetry.len())
            .field("last_observed_wall_ms", &self.last_observed_wall_ms)
            .finish()
    }
}

impl Default for PhysicalDisplayHealthMonitor {
    fn default() -> Self {
        Self::new(
            DEFAULT_PHYSICAL_HEALTH_WINDOW_SECS,
            DEFAULT_PHYSICAL_HEALTH_RECOVERY_QUIET_SECS,
        )
    }
}

impl PhysicalDisplayHealthMonitor {
    /// Creates a monitor with custom sliding window and quiet-recovery durations.
    #[must_use]
    pub fn new(window_secs: u32, recovery_quiet_secs: u32) -> Self {
        let safe_window_secs = u64::from(window_secs.max(5));
        let safe_quiet_secs = u64::from(recovery_quiet_secs.max(1)).min(safe_window_secs);
        Self {
            window_ms: safe_window_secs * 1_000,
            recovery_quiet_ms: safe_quiet_secs * 1_000,
            kmsg_pstore_available: false,
            observed_kmsg_source: false,
            virtual_stream_active: false,
            known_serial: None,
            redactor: Redactor::new(),
            events: VecDeque::with_capacity(64),
            telemetry: VecDeque::with_capacity(64),
            last_observed_wall_ms: 0,
        }
    }

    /// Configures an optional physical hardware serial to explicitly scrub from any retained evidence.
    pub fn set_known_serial(&mut self, serial: Option<&str>) {
        self.known_serial = serial
            .map(str::trim)
            .filter(|s| s.len() >= 6)
            .map(str::to_owned);
    }

    /// Updates host-verified `kmsg_pstore` availability.
    pub fn set_kmsg_pstore_available(&mut self, available: bool) {
        self.kmsg_pstore_available = available;
    }

    /// Marks whether virtual screen capture/mirroring is actively producing frames.
    pub fn set_virtual_stream_active(&mut self, active: bool) {
        self.virtual_stream_active = active;
    }

    /// Returns the largest observation timestamp seen so far.
    #[must_use]
    pub const fn last_observed_wall_ms(&self) -> u64 {
        self.last_observed_wall_ms
    }

    /// Records a single log entry into the sliding window and returns `true` if a physical
    /// display anomaly fingerprint matched.
    pub fn observe_log(
        &mut self,
        wall_ms: u64,
        source: LogSource,
        _level: LogLevel,
        line: &str,
    ) -> bool {
        // Historical last-boot Pstore (`ramoops`) logs must never trigger live display stalls.
        if source == LogSource::Pstore {
            return false;
        }
        self.last_observed_wall_ms = self.last_observed_wall_ms.max(wall_ms);
        if source == LogSource::Kmsg {
            self.observed_kmsg_source = true;
        }
        let matches = classify_log_anomalies(source, line);
        if matches.is_empty() {
            return false;
        }
        let sanitized = sanitize_evidence_line(line, &self.redactor, self.known_serial.as_deref());
        for (kind, jank_hint) in matches {
            if self.events.len() >= MAX_STORED_EVENTS {
                self.events.pop_front();
            }
            self.events.push_back(RecordedAnomaly {
                wall_ms,
                kind,
                evidence_line: sanitized.clone(),
                jank_frames_hint: jank_hint,
            });
        }
        true
    }

    /// Records a hardware telemetry + virtual-stream frame sample into the sliding window.
    pub fn observe_telemetry(
        &mut self,
        wall_ms: u64,
        screen_on: bool,
        brightness_primary: u16,
        fps_x10_primary: u16,
        dropped_frames_total: u32,
        virtual_frames_total: u64,
    ) {
        self.last_observed_wall_ms = self.last_observed_wall_ms.max(wall_ms);
        if self.telemetry.len() >= MAX_STORED_TELEMETRY_SAMPLES {
            self.telemetry.pop_front();
        }
        self.telemetry.push_back(TelemetryPoint {
            wall_ms,
            screen_on,
            brightness_primary,
            fps_x10_primary,
            dropped_frames_total,
            virtual_frames_total,
        });
    }

    /// Evaluates the current health snapshot at explicit timestamp `now_ms`, pruning expired entries.
    pub fn evaluate_at(&mut self, now_ms: u64) -> PhysicalDisplayHealthSnapshot {
        let window_cutoff = now_ms.saturating_sub(self.window_ms);
        let active_cutoff = now_ms.saturating_sub(self.recovery_quiet_ms);

        while self
            .events
            .front()
            .is_some_and(|ev| ev.wall_ms < window_cutoff)
        {
            self.events.pop_front();
        }
        while self
            .telemetry
            .front()
            .is_some_and(|pt| pt.wall_ms < window_cutoff)
        {
            self.telemetry.pop_front();
        }

        let mut dpu_error_count = 0u32;
        let mut dpu_restart_count = 0u32;
        let mut dsi_ulps_error_count = 0u32;
        let mut rs_jank_raw_count = 0u32;
        let mut rs_jank_severe = false;
        let mut vsync_error_count = 0u32;
        let mut fence_error_count = 0u32;
        let mut vdi_commit_fail_count = 0u32;

        let mut active_dpu_error = 0u32;
        let mut active_dpu_restart = 0u32;
        let mut active_ulps = 0u32;
        let mut active_rs_jank_raw = 0u32;
        let mut active_rs_jank_severe = false;
        let mut active_vsync = 0u32;
        let mut active_fence = 0u32;
        let mut active_vdi_fail = 0u32;

        let mut has_kernel_layer = false;
        let mut has_vdi_layer = false;
        let mut has_rs_layer = false;

        for ev in &self.events {
            let is_active = ev.wall_ms >= active_cutoff;
            match ev.kind {
                AnomalyKind::DpuRestart => {
                    dpu_restart_count = dpu_restart_count.saturating_add(1);
                    dpu_error_count = dpu_error_count.saturating_add(1);
                    if is_active {
                        active_dpu_restart = active_dpu_restart.saturating_add(1);
                        active_dpu_error = active_dpu_error.saturating_add(1);
                    }
                    has_kernel_layer = true;
                }
                AnomalyKind::DsiUlpsError => {
                    dsi_ulps_error_count = dsi_ulps_error_count.saturating_add(1);
                    dpu_error_count = dpu_error_count.saturating_add(1);
                    if is_active {
                        active_ulps = active_ulps.saturating_add(1);
                        active_dpu_error = active_dpu_error.saturating_add(1);
                    }
                    has_kernel_layer = true;
                }
                AnomalyKind::DpuError => {
                    dpu_error_count = dpu_error_count.saturating_add(1);
                    if is_active {
                        active_dpu_error = active_dpu_error.saturating_add(1);
                    }
                    has_kernel_layer = true;
                }
                AnomalyKind::KernelPresentFence => {
                    fence_error_count = fence_error_count.saturating_add(1);
                    if is_active {
                        active_fence = active_fence.saturating_add(1);
                    }
                    has_kernel_layer = true;
                }
                AnomalyKind::VdiCommitFailed => {
                    vdi_commit_fail_count = vdi_commit_fail_count.saturating_add(1);
                    if is_active {
                        active_vdi_fail = active_vdi_fail.saturating_add(1);
                    }
                    has_vdi_layer = true;
                }
                AnomalyKind::RsJankFrame => {
                    rs_jank_raw_count = rs_jank_raw_count.saturating_add(1);
                    if ev.jank_frames_hint >= 15 {
                        rs_jank_severe = true;
                    }
                    if is_active {
                        active_rs_jank_raw = active_rs_jank_raw.saturating_add(1);
                        if ev.jank_frames_hint >= 15 {
                            active_rs_jank_severe = true;
                        }
                    }
                    has_rs_layer = true;
                }
                AnomalyKind::RsFenceError => {
                    fence_error_count = fence_error_count.saturating_add(1);
                    if is_active {
                        active_fence = active_fence.saturating_add(1);
                    }
                    has_rs_layer = true;
                }
                AnomalyKind::VsyncError => {
                    vsync_error_count = vsync_error_count.saturating_add(1);
                    if is_active {
                        active_vsync = active_vsync.saturating_add(1);
                    }
                    has_rs_layer = true;
                }
            }
        }

        let rs_jank_burst_count = if rs_jank_raw_count >= 2 || rs_jank_severe {
            rs_jank_raw_count
        } else {
            0
        };
        let active_rs_jank_burst = active_rs_jank_raw >= 2 || active_rs_jank_severe;

        let telemetry_sig = analyze_telemetry_window(&self.telemetry, active_cutoff);
        let any_window_log_anomaly = !self.events.is_empty();
        let any_active_log_anomaly = active_dpu_error > 0
            || active_vdi_fail > 0
            || active_fence > 0
            || active_vsync > 0
            || active_rs_jank_burst
            || active_ulps > 0;

        let backlight_ramp_detected =
            telemetry_sig.backlight_ramp && (telemetry_sig.fps_cliff || any_window_log_anomaly);

        // Stall thresholds apply only while anomalies occurred within the active quiet boundary
        // (or active telemetry correlation + recent active anomaly).
        let is_stall = active_dpu_restart >= 1
            || active_dpu_error >= 3
            || active_ulps >= 2
            || active_vdi_fail >= 2
            || (active_vdi_fail >= 1 && active_fence >= 1)
            || ((active_dpu_error >= 1
                || active_fence >= 2
                || active_vsync >= 2
                || active_rs_jank_burst)
                && (backlight_ramp_detected || telemetry_sig.fps_cliff));

        let status =
            if !self.kmsg_pstore_available && !self.observed_kmsg_source && !any_window_log_anomaly
            {
                PhysicalDisplayHealthStatus::Unverified
            } else if is_stall {
                PhysicalDisplayHealthStatus::PhysicalDisplayStall
            } else if any_window_log_anomaly {
                PhysicalDisplayHealthStatus::Degraded
            } else {
                PhysicalDisplayHealthStatus::Healthy
            };

        let suspected_layer = match status {
            PhysicalDisplayHealthStatus::Unverified | PhysicalDisplayHealthStatus::Healthy => {
                PhysicalDisplaySuspectedLayer::None
            }
            PhysicalDisplayHealthStatus::Degraded
            | PhysicalDisplayHealthStatus::PhysicalDisplayStall => {
                if has_kernel_layer {
                    PhysicalDisplaySuspectedLayer::KernelDpuDsi
                } else if has_vdi_layer {
                    PhysicalDisplaySuspectedLayer::ComposerVdi
                } else if has_rs_layer {
                    PhysicalDisplaySuspectedLayer::RenderServicePhysical
                } else {
                    PhysicalDisplaySuspectedLayer::Unknown
                }
            }
        };

        let mut reasons = Vec::new();
        let virtual_alive = self.virtual_stream_active
            || telemetry_sig.virtual_frames_growing
            || telemetry_sig.latest_fps_x10 > 0;

        match status {
            PhysicalDisplayHealthStatus::Unverified => {
                reasons.push(
                    "kmsg_pstore 权限未就绪且未观测到物理输出通道日志，物理屏健康状态未验证"
                        .to_owned(),
                );
            }
            PhysicalDisplayHealthStatus::Healthy => {
                reasons.push(
                    "窗口内物理显示输出链路健康，未检出 DPU/DSI、VDI 或 RenderService 停滞指纹"
                        .to_owned(),
                );
            }
            PhysicalDisplayHealthStatus::Degraded => {
                if !any_active_log_anomaly {
                    reasons.push(format!(
                        "最近 {} 秒无新增物理输出异常，处于窗口恢复观察期（历史累计: DPU {} / ULPS {} / VDI {} / Fence {}）",
                        self.recovery_quiet_ms / 1_000,
                        dpu_error_count,
                        dsi_ulps_error_count,
                        vdi_commit_fail_count,
                        fence_error_count
                    ));
                } else {
                    reasons.push(build_detail_reason(
                        dpu_error_count,
                        dpu_restart_count,
                        dsi_ulps_error_count,
                        vdi_commit_fail_count,
                        rs_jank_burst_count,
                        vsync_error_count,
                        fence_error_count,
                        backlight_ramp_detected,
                        telemetry_sig.fps_cliff,
                    ));
                }
            }
            PhysicalDisplayHealthStatus::PhysicalDisplayStall => {
                if virtual_alive {
                    reasons.push(
                        "虚活实死告警：检测到虚拟镜像仍在出帧，但物理输出链路停滞或正在重启"
                            .to_owned(),
                    );
                }
                reasons.push(build_detail_reason(
                    dpu_error_count,
                    dpu_restart_count,
                    dsi_ulps_error_count,
                    vdi_commit_fail_count,
                    rs_jank_burst_count,
                    vsync_error_count,
                    fence_error_count,
                    backlight_ramp_detected,
                    telemetry_sig.fps_cliff,
                ));
            }
        }

        let recent_evidence = collect_recent_evidence(&self.events);

        PhysicalDisplayHealthSnapshot {
            status,
            stall_detected: status == PhysicalDisplayHealthStatus::PhysicalDisplayStall,
            suspected_layer,
            window_secs: u32::try_from(self.window_ms / 1_000).unwrap_or(30),
            dpu_error_count,
            dpu_restart_count,
            dsi_ulps_error_count,
            rs_jank_burst_count,
            vsync_error_count,
            fence_error_count,
            backlight_ramp_detected,
            reasons,
            recent_evidence,
            evaluated_at_ms: now_ms,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_detail_reason(
    dpu_error_count: u32,
    dpu_restart_count: u32,
    dsi_ulps_error_count: u32,
    vdi_commit_fail_count: u32,
    rs_jank_burst_count: u32,
    vsync_error_count: u32,
    fence_error_count: u32,
    backlight_ramp: bool,
    fps_cliff: bool,
) -> String {
    let mut parts = Vec::new();
    if dpu_restart_count > 0 {
        parts.push(format!("DPU 重启异常 {dpu_restart_count} 次"));
    }
    if dpu_error_count > 0 {
        parts.push(format!("DPU/DSI 错误 {dpu_error_count} 条"));
    }
    if dsi_ulps_error_count > 0 {
        parts.push(format!("DSI ULPS 状态机异常 {dsi_ulps_error_count} 次"));
    }
    if vdi_commit_fail_count > 0 {
        parts.push(format!("VDI 提交失败 {vdi_commit_fail_count} 次"));
    }
    if fence_error_count > 0 {
        parts.push(format!("Fence 超时/失败 {fence_error_count} 次"));
    }
    if vsync_error_count > 0 {
        parts.push(format!("VSync 周期更新失败 {vsync_error_count} 次"));
    }
    if rs_jank_burst_count > 0 {
        parts.push(format!(
            "RenderService 连续丢帧突发 {rs_jank_burst_count} 次"
        ));
    }
    if backlight_ramp {
        parts.push("亮屏背光连续单调爬升".to_owned());
    }
    if fps_cliff {
        parts.push("帧率断崖跌落".to_owned());
    }
    if parts.is_empty() {
        "检测到物理显示输出链路降级信号".to_owned()
    } else {
        parts.join("；")
    }
}

#[derive(Debug, Default)]
struct TelemetryWindowSignals {
    backlight_ramp: bool,
    fps_cliff: bool,
    virtual_frames_growing: bool,
    latest_fps_x10: u16,
}

fn analyze_telemetry_window(
    points: &VecDeque<TelemetryPoint>,
    active_cutoff: u64,
) -> TelemetryWindowSignals {
    if points.is_empty() {
        return TelemetryWindowSignals::default();
    }
    let mut on_samples: Vec<&TelemetryPoint> = Vec::with_capacity(points.len());
    let mut first_vframes: Option<u64> = None;
    let mut last_vframes: Option<u64> = None;
    let mut latest_fps_x10 = 0u16;

    for pt in points {
        if first_vframes.is_none() {
            first_vframes = Some(pt.virtual_frames_total);
        }
        last_vframes = Some(pt.virtual_frames_total);
        latest_fps_x10 = pt.fps_x10_primary;
        if pt.screen_on {
            on_samples.push(pt);
        }
    }

    let virtual_frames_growing = match (first_vframes, last_vframes) {
        (Some(a), Some(b)) => b > a,
        _ => false,
    };

    // Detect strictly monotonic backlight increase >= 350 across >= 3 screen-on samples.
    let mut backlight_ramp = false;
    if on_samples.len() >= 3 {
        let mut inc_run_start = on_samples[0].brightness_primary;
        let mut inc_len = 1usize;
        for pair in on_samples.windows(2) {
            let prev = pair[0];
            let curr = pair[1];
            if curr.brightness_primary > prev.brightness_primary && curr.wall_ms >= prev.wall_ms {
                inc_len += 1;
                if inc_len >= 3 && curr.brightness_primary.saturating_sub(inc_run_start) >= 350 {
                    backlight_ramp = true;
                    break;
                }
            } else {
                inc_len = 1;
                inc_run_start = curr.brightness_primary;
            }
        }
    }

    // Detect FPS cliff from peak >= 40.0 fps down to <= 16.0 fps (or 0 fps with growing drops).
    let mut peak_fps_x10 = 0u16;
    let mut fps_cliff = false;
    for pt in &on_samples {
        if pt.fps_x10_primary > peak_fps_x10 {
            peak_fps_x10 = pt.fps_x10_primary;
        }
        if pt.wall_ms >= active_cutoff
            && peak_fps_x10 >= 400
            && pt.fps_x10_primary > 0
            && pt.fps_x10_primary <= 160
        {
            fps_cliff = true;
        }
    }
    if let Some(last) = on_samples.last()
        && last.wall_ms >= active_cutoff
        && peak_fps_x10 >= 400
        && last.fps_x10_primary == 0
    {
        let drop_delta = points.back().zip(points.front()).map_or(0, |(b, f)| {
            b.dropped_frames_total
                .saturating_sub(f.dropped_frames_total)
        });
        if drop_delta > 0 {
            fps_cliff = true;
        }
    }

    TelemetryWindowSignals {
        backlight_ramp,
        fps_cliff,
        virtual_frames_growing,
        latest_fps_x10,
    }
}

fn classify_log_anomalies(source: LogSource, line: &str) -> Vec<(AnomalyKind, u32)> {
    let mut hits = Vec::new();
    if dpu_restart_re().is_match(line) {
        hits.push((AnomalyKind::DpuRestart, 0));
    } else if dsi_ulps_re().is_match(line) {
        hits.push((AnomalyKind::DsiUlpsError, 0));
    } else if dpu_error_re().is_match(line)
        || (source == LogSource::Kmsg && kmsg_underflow_re().is_match(line))
    {
        hits.push((AnomalyKind::DpuError, 0));
    }

    if kernel_present_fence_re().is_match(line) {
        hits.push((AnomalyKind::KernelPresentFence, 0));
    }

    if vdi_commit_fail_re().is_match(line) {
        hits.push((AnomalyKind::VdiCommitFailed, 0));
    }

    if let Some(caps) = rs_jank_stats_re().captures(line) {
        let jank_count = caps
            .get(1)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0);
        hits.push((AnomalyKind::RsJankFrame, jank_count));
    }

    if rs_fence_error_re().is_match(line) {
        hits.push((AnomalyKind::RsFenceError, 0));
    }

    if vsync_error_re().is_match(line) {
        hits.push((AnomalyKind::VsyncError, 0));
    }

    hits
}

fn sanitize_evidence_line(line: &str, redactor: &Redactor, known_serial: Option<&str>) -> String {
    let (clean, _) = redactor.redact_str(line);
    let scrubbed = if let Some(serial) = known_serial.filter(|s| s.len() >= 6) {
        scrub_serial_case_insensitive(&clean, serial)
    } else {
        clean
    };
    let single_line = scrubbed.replace(['\r', '\n'], " ");
    let mut truncated: String = single_line.chars().take(MAX_EVIDENCE_LINE_CHARS).collect();
    if single_line.chars().count() > MAX_EVIDENCE_LINE_CHARS {
        truncated.push_str("...");
    }
    truncated
}

fn scrub_serial_case_insensitive(text: &str, serial: &str) -> String {
    let lower_text = text.to_ascii_lowercase();
    let lower_serial = serial.to_ascii_lowercase();
    if !lower_text.contains(&lower_serial) {
        return text.to_owned();
    }
    // Preserve exact byte alignment when ASCII lengths match.
    if text.len() == lower_text.len() {
        let mut out = String::with_capacity(text.len());
        let mut start = 0usize;
        while let Some(rel) = lower_text[start..].find(&lower_serial) {
            let idx = start + rel;
            out.push_str(&text[start..idx]);
            out.push_str("[REDACTED:SN]");
            start = idx + lower_serial.len();
        }
        out.push_str(&text[start..]);
        out
    } else {
        text.replace(serial, "[REDACTED:SN]")
    }
}

fn collect_recent_evidence(events: &VecDeque<RecordedAnomaly>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut rev = Vec::with_capacity(MAX_PHYSICAL_HEALTH_EVIDENCE);
    for ev in events.iter().rev() {
        if seen.insert(ev.evidence_line.clone()) {
            rev.push(ev.evidence_line.clone());
            if rev.len() >= MAX_PHYSICAL_HEALTH_EVIDENCE {
                break;
            }
        }
    }
    rev.reverse();
    rev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_unverified_honestly_without_kmsg_permission_or_physical_sources() {
        let mut mon = PhysicalDisplayHealthMonitor::default();
        mon.set_kmsg_pstore_available(false);
        mon.observe_telemetry(10_000, true, 1200, 600, 0, 10);
        let snap = mon.evaluate_at(12_000);
        assert_eq!(snap.status, PhysicalDisplayHealthStatus::Unverified);
        assert!(!snap.stall_detected);
        assert_eq!(snap.suspected_layer, PhysicalDisplaySuspectedLayer::None);
    }

    #[test]
    fn replays_2026_gallery_and_camera_kmsg_hilog_triggers_stall_and_redacts_serial() {
        let mut mon = PhysicalDisplayHealthMonitor::default();
        mon.set_kmsg_pstore_available(true);
        mon.set_known_serial(Some("SN987654321ABC"));
        mon.set_virtual_stream_active(true);

        let t0 = 1_765_500_000_000u64;
        // Backlight ramping while FPS drops from 60.0 to 11.4 fps on gallery/camera transition.
        mon.observe_telemetry(t0, true, 400, 600, 0, 100);
        mon.observe_telemetry(t0 + 1_000, true, 720, 320, 2, 120);
        mon.observe_telemetry(t0 + 2_000, true, 1180, 114, 6, 138);

        let kmsg_samples = [
            "<3>[ 1201.44] [DPU-E] [dsi_tmg_te_det_sel_force_update] crtc=0 serial=SN987654321ABC panel=primary",
            "<3>[ 1201.90] [DPU-E] need_restart_dpu_display: pipeline recovery triggered",
            "<4>[ 1202.10] dsi_hw_check_ulps_state: need_enter_hw_ulps: cannot enter ulps state",
            "<3>[ 1202.45] [DPU-E] dpu_core_perf_exception_prepare: timeline_sync_workqueue underflow",
        ];
        for (idx, line) in kmsg_samples.iter().enumerate() {
            assert!(mon.observe_log(
                t0 + 2_200 + (idx as u64) * 100,
                LogSource::Kmsg,
                LogLevel::Error,
                line
            ));
        }
        mon.observe_log(
            t0 + 2_700,
            LogSource::Hilog,
            LogLevel::Warn,
            "C01406/OHOS::Rosen: RSJankStats::SetJankStats jank frames 18",
        );
        mon.observe_log(
            t0 + 2_800,
            LogSource::Hilog,
            LogLevel::Error,
            "C01406/OHOS::Rosen: ColorPicker: fence wait failed dev=SN987654321ABC",
        );

        let snap = mon.evaluate_at(t0 + 3_000);
        assert_eq!(
            snap.status,
            PhysicalDisplayHealthStatus::PhysicalDisplayStall
        );
        assert!(snap.stall_detected);
        assert_eq!(
            snap.suspected_layer,
            PhysicalDisplaySuspectedLayer::KernelDpuDsi
        );
        assert!(snap.dpu_error_count >= 4);
        assert_eq!(snap.dpu_restart_count, 2);
        assert_eq!(snap.dsi_ulps_error_count, 1);
        assert_eq!(snap.rs_jank_burst_count, 1);
        assert_eq!(snap.fence_error_count, 1);
        assert!(snap.backlight_ramp_detected);
        assert!(snap.recent_evidence.len() <= MAX_PHYSICAL_HEALTH_EVIDENCE);
        for ev in &snap.recent_evidence {
            assert!(
                !ev.contains("SN987654321ABC"),
                "evidence leaked serial: {ev}"
            );
        }
        assert!(
            snap.reasons.iter().any(|r| r.contains("虚活实死")),
            "expected virtual-alive / physical-stall alert in reasons: {:?}",
            snap.reasons
        );

        // After 15s quiet period without new anomalies, status decays from stall to degraded.
        mon.observe_telemetry(t0 + 18_500, true, 1180, 600, 6, 300);
        let recovering = mon.evaluate_at(t0 + 18_500);
        assert_eq!(recovering.status, PhysicalDisplayHealthStatus::Degraded);
        assert!(!recovering.stall_detected);

        // After full 30s sliding window expiration, status recovers cleanly to healthy.
        let healthy = mon.evaluate_at(t0 + 35_000);
        assert_eq!(healthy.status, PhysicalDisplayHealthStatus::Healthy);
        assert!(!healthy.stall_detected);
        assert_eq!(healthy.suspected_layer, PhysicalDisplaySuspectedLayer::None);
        assert!(healthy.recent_evidence.is_empty());
    }

    #[test]
    fn detects_composer_vdi_and_renderservice_physical_stalls_separately() {
        let t0 = 2_000_000u64;
        let mut vdi_mon = PhysicalDisplayHealthMonitor::default();
        vdi_mon.observe_log(
            t0,
            LogSource::Hilog,
            LogLevel::Error,
            "C01400/composer: soc-vdi: commit crtc0 FAILED rc=-16",
        );
        vdi_mon.observe_log(
            t0 + 400,
            LogSource::Hilog,
            LogLevel::Error,
            "C01406/OHOS::Rosen: MergeMirrorFenceToHardwareEnabledDrawables acquireFence not valid",
        );
        let snap_vdi = vdi_mon.evaluate_at(t0 + 1_000);
        assert_eq!(
            snap_vdi.status,
            PhysicalDisplayHealthStatus::PhysicalDisplayStall
        );
        assert_eq!(
            snap_vdi.suspected_layer,
            PhysicalDisplaySuspectedLayer::ComposerVdi
        );

        let mut rs_mon = PhysicalDisplayHealthMonitor::default();
        rs_mon.set_kmsg_pstore_available(true);
        rs_mon.observe_telemetry(t0, true, 500, 600, 0, 10);
        rs_mon.observe_telemetry(t0 + 1_000, true, 900, 120, 4, 25);
        rs_mon.observe_log(
            t0 + 1_100,
            LogSource::Hilog,
            LogLevel::Error,
            "UpdatePeriodLocked: update period failed for display 0",
        );
        rs_mon.observe_log(
            t0 + 1_400,
            LogSource::Hilog,
            LogLevel::Error,
            "UpdatePeriodLocked: update period failed for display 0",
        );
        let snap_rs = rs_mon.evaluate_at(t0 + 2_000);
        assert_eq!(
            snap_rs.status,
            PhysicalDisplayHealthStatus::PhysicalDisplayStall
        );
        assert_eq!(
            snap_rs.suspected_layer,
            PhysicalDisplaySuspectedLayer::RenderServicePhysical
        );
        assert_eq!(snap_rs.vsync_error_count, 2);
    }

    #[test]
    fn historical_pstore_ramoops_lines_never_trigger_live_physical_display_stall() {
        let t0 = 3_000_000u64;
        let mut mon = PhysicalDisplayHealthMonitor::default();
        mon.set_kmsg_pstore_available(true);
        assert!(!mon.observe_log(
            t0,
            LogSource::Pstore,
            LogLevel::Error,
            "[console-ramoops-0] [ 412.105001] [DPU-E] need_restart_dpu_display pending during warm reset",
        ));
        assert!(!mon.observe_log(
            t0 + 100,
            LogSource::Pstore,
            LogLevel::Error,
            "[console-ramoops-0] [ 412.106000] [DPU-E] dsi_tmg_te_det_sel_force_update underflow",
        ));
        let snap = mon.evaluate_at(t0 + 500);
        assert_eq!(snap.status, PhysicalDisplayHealthStatus::Healthy);
        assert!(!snap.stall_detected);
        assert!(snap.recent_evidence.is_empty());
    }
}
