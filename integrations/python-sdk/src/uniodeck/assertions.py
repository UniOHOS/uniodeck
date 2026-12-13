"""Low-false-positive visual, crash-delta, SELinux AVC-delta, and shell assertions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .client import AssertionFailedError


@dataclass(frozen=True)
class TelemetrySnapshot:
    """Authoritative CH_TELEMETRY snapshot fields for visual anomaly gating."""

    dpms_flags: int = 0
    brightness_primary: int = 0
    display_id: int = 0
    dpms_on_override: bool | None = None

    @property
    def dpms_on(self) -> bool:
        if self.dpms_on_override is not None:
            return self.dpms_on_override
        return bool(self.dpms_flags & (1 << self.display_id))

    @property
    def is_screen_actively_lit(self) -> bool:
        """True only when target display DPMS is active AND brightness > 0."""
        return self.dpms_on and self.brightness_primary > 0

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any] | None,
        *,
        display_id: int = 0,
    ) -> TelemetrySnapshot:
        if not data:
            return cls(dpms_flags=0, brightness_primary=0, display_id=display_id)
        telemetry = data.get("telemetry") if isinstance(data.get("telemetry"), Mapping) else data
        dpms_flags = int(telemetry.get("dpms_flags", 0))
        dpms_override: bool | None = None
        if "dpms_on" in telemetry and "dpms_flags" not in telemetry:
            dpms_override = bool(telemetry["dpms_on"])
            dpms_flags = (1 << display_id) if dpms_override else 0
        brightness_raw = telemetry.get("brightness_primary", telemetry.get("brightness", 0))
        return cls(
            dpms_flags=dpms_flags,
            brightness_primary=int(brightness_raw),
            display_id=display_id,
            dpms_on_override=dpms_override,
        )


@dataclass(frozen=True)
class VisualFrameStats:
    """Quantitative frame summary used for low-false-positive visual anomaly checks."""

    mean_luma: float = 128.0
    p99_luma: float = 200.0
    duration_ms: int = 0
    frame_hash_unchanged_ms: int = 0
    recent_input_idle_ms: int | None = None
    color_bar_score: float = 0.0
    privacy_blanked: bool = False
    daemon_visual_anomaly: str | None = None

    @classmethod
    def from_capture(cls, capture: Mapping[str, Any] | None) -> VisualFrameStats:
        if not capture:
            return cls()
        stats = (
            capture.get("visual_stats")
            if isinstance(capture.get("visual_stats"), Mapping)
            else capture
        )
        anomaly_raw = capture.get("visual_anomaly")
        if isinstance(anomaly_raw, Mapping):
            daemon_anomaly = str(anomaly_raw.get("kind") or anomaly_raw.get("message") or anomaly_raw)
        elif anomaly_raw:
            daemon_anomaly = str(anomaly_raw)
        else:
            daemon_anomaly = None

        idle_raw = stats.get("recent_input_idle_ms")
        return cls(
            mean_luma=float(stats.get("mean_luma", 128.0)),
            p99_luma=float(stats.get("p99_luma", 200.0)),
            duration_ms=int(stats.get("duration_ms", 0)),
            frame_hash_unchanged_ms=int(stats.get("frame_hash_unchanged_ms", 0)),
            recent_input_idle_ms=int(idle_raw) if idle_raw is not None else None,
            color_bar_score=float(stats.get("color_bar_score", 0.0)),
            privacy_blanked=bool(capture.get("privacy_blanked", False)),
            daemon_visual_anomaly=daemon_anomaly,
        )


@dataclass(frozen=True)
class AssertionResult:
    """Structured outcome for any SDK regression assertion."""

    passed: bool
    kind: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.passed

    def require(self) -> AssertionResult:
        if not self.passed:
            raise AssertionFailedError(f"[{self.kind}] {self.message}")
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "kind": self.kind,
            "message": self.message,
            "details": self.details,
        }


def detect_visual_anomaly(
    telemetry: TelemetrySnapshot,
    frame_stats: VisualFrameStats,
    *,
    black_mean_threshold: float = 4.0,
    black_p99_threshold: float = 8.0,
    black_min_duration_ms: int = 2000,
    freeze_min_duration_ms: int = 5000,
    color_bar_threshold: float = 0.85,
) -> dict[str, Any] | None:
    """Evaluate visual anomalies strictly gated by dpms_on && brightness > 0.

    Prevents normal OLED screen-off / sleep states and intentional source-level
    Privacy Blanker intervals from being misreported as black-screen defects.
    """
    if not telemetry.is_screen_actively_lit:
        return None
    if frame_stats.privacy_blanked:
        return None

    if frame_stats.daemon_visual_anomaly:
        return {
            "kind": "daemon_visual_anomaly",
            "reason": frame_stats.daemon_visual_anomaly,
            "dpms_on": telemetry.dpms_on,
            "brightness_primary": telemetry.brightness_primary,
        }

    if (
        frame_stats.mean_luma < black_mean_threshold
        and frame_stats.p99_luma < black_p99_threshold
        and frame_stats.duration_ms >= black_min_duration_ms
    ):
        return {
            "kind": "black_screen",
            "mean_luma": frame_stats.mean_luma,
            "p99_luma": frame_stats.p99_luma,
            "duration_ms": frame_stats.duration_ms,
            "dpms_on": telemetry.dpms_on,
            "brightness_primary": telemetry.brightness_primary,
        }

    if frame_stats.color_bar_score >= color_bar_threshold:
        return {
            "kind": "color_bars",
            "color_bar_score": frame_stats.color_bar_score,
            "dpms_on": telemetry.dpms_on,
            "brightness_primary": telemetry.brightness_primary,
        }

    idle_ms = (
        frame_stats.recent_input_idle_ms
        if frame_stats.recent_input_idle_ms is not None
        else frame_stats.frame_hash_unchanged_ms
    )
    if (
        frame_stats.frame_hash_unchanged_ms >= freeze_min_duration_ms
        and idle_ms >= freeze_min_duration_ms
    ):
        return {
            "kind": "frozen_frame",
            "frame_hash_unchanged_ms": frame_stats.frame_hash_unchanged_ms,
            "recent_input_idle_ms": idle_ms,
            "dpms_on": telemetry.dpms_on,
            "brightness_primary": telemetry.brightness_primary,
        }

    return None


def assert_no_visual_anomaly(
    telemetry: TelemetrySnapshot | Mapping[str, Any] | None,
    frame_stats: VisualFrameStats | Mapping[str, Any] | None,
    *,
    display_id: int = 0,
    black_mean_threshold: float = 4.0,
    black_p99_threshold: float = 8.0,
    black_min_duration_ms: int = 2000,
    freeze_min_duration_ms: int = 5000,
    color_bar_threshold: float = 0.85,
    strict: bool = False,
) -> AssertionResult:
    """Assert that an actively lit display exhibits no black-screen, freeze, or color-bar fault."""
    tel = (
        telemetry
        if isinstance(telemetry, TelemetrySnapshot)
        else TelemetrySnapshot.from_mapping(telemetry, display_id=display_id)
    )
    stats = (
        frame_stats
        if isinstance(frame_stats, VisualFrameStats)
        else VisualFrameStats.from_capture(frame_stats)
    )

    if not tel.is_screen_actively_lit:
        result = AssertionResult(
            passed=True,
            kind="visual_anomaly",
            message="Skipped visual anomaly alert: screen is off (dpms_on=False or brightness=0)",
            details={
                "gated_off": True,
                "dpms_on": tel.dpms_on,
                "brightness_primary": tel.brightness_primary,
            },
        )
        return result

    if stats.privacy_blanked:
        result = AssertionResult(
            passed=True,
            kind="visual_anomaly",
            message="Skipped visual anomaly alert: source privacy blanking active",
            details={
                "privacy_blanked": True,
                "dpms_on": tel.dpms_on,
                "brightness_primary": tel.brightness_primary,
            },
        )
        return result

    anomaly = detect_visual_anomaly(
        tel,
        stats,
        black_mean_threshold=black_mean_threshold,
        black_p99_threshold=black_p99_threshold,
        black_min_duration_ms=black_min_duration_ms,
        freeze_min_duration_ms=freeze_min_duration_ms,
        color_bar_threshold=color_bar_threshold,
    )
    if anomaly is None:
        result = AssertionResult(
            passed=True,
            kind="visual_anomaly",
            message="No visual anomaly detected on active display",
            details={
                "dpms_on": tel.dpms_on,
                "brightness_primary": tel.brightness_primary,
                "mean_luma": stats.mean_luma,
                "p99_luma": stats.p99_luma,
            },
        )
    else:
        result = AssertionResult(
            passed=False,
            kind="visual_anomaly",
            message=f"Visual anomaly detected: {anomaly['kind']}",
            details={"anomaly": anomaly},
        )

    if strict:
        result.require()
    return result


def _compute_positive_delta(
    baseline: int | Iterable[str],
    current: int | Iterable[str],
) -> tuple[int, list[str]]:
    if isinstance(baseline, int) and isinstance(current, int):
        return max(0, current - baseline), []
    base_set = {str(item) for item in (baseline if not isinstance(baseline, int) else ())}
    curr_set = {str(item) for item in (current if not isinstance(current, int) else ())}
    added = sorted(curr_set - base_set)
    return len(added), added


def assert_crash_delta_zero(
    baseline_crashes: int | Iterable[str],
    current_crashes: int | Iterable[str],
    *,
    strict: bool = False,
) -> AssertionResult:
    """Assert strict +0 new crashes relative to pre-run baseline snapshot."""
    delta, added = _compute_positive_delta(baseline_crashes, current_crashes)
    passed = delta == 0
    msg = (
        "Crash delta is +0"
        if passed
        else f"Detected +{delta} new crash(es) relative to pre-run baseline"
    )
    result = AssertionResult(
        passed=passed,
        kind="crash_delta",
        message=msg,
        details={
            "crash_delta": delta,
            "new_crashes": added,
        },
    )
    if strict:
        result.require()
    return result


def assert_avc_delta(
    baseline_avc: int | Iterable[str],
    current_avc: int | Iterable[str],
    *,
    max_delta: int = 0,
    selinux_mode: str = "unknown",
    strict: bool = False,
) -> AssertionResult:
    """Assert SELinux AVC +delta does not exceed max_delta (supports Phase 1/2 modes)."""
    delta, added = _compute_positive_delta(baseline_avc, current_avc)
    passed = delta <= max_delta
    msg = (
        f"AVC delta +{delta} within threshold <= {max_delta} (mode={selinux_mode})"
        if passed
        else f"AVC delta +{delta} exceeded max_delta={max_delta} (mode={selinux_mode})"
    )
    result = AssertionResult(
        passed=passed,
        kind="avc_delta",
        message=msg,
        details={
            "avc_delta": delta,
            "max_delta": max_delta,
            "selinux_mode": selinux_mode,
            "new_avc_entries": added,
        },
    )
    if strict:
        result.require()
    return result


def assert_shell_exit(
    shell_response: Mapping[str, Any],
    *,
    expected_exit_code: int = 0,
    stdout_contains: str | None = None,
    stderr_empty: bool = False,
    strict: bool = False,
) -> AssertionResult:
    """Assert daemon sentinel-wrapped shell exit_code, timeout state, and output predicates."""
    timed_out = bool(shell_response.get("timed_out", False))
    actual_rc = int(shell_response.get("exit_code", -1))
    stdout_summary = str(shell_response.get("stdout_summary", ""))
    stderr_summary = str(shell_response.get("stderr_summary", ""))

    reasons: list[str] = []
    if timed_out:
        reasons.append("shell command timed out")
    if actual_rc != expected_exit_code:
        reasons.append(f"exit_code={actual_rc}, expected={expected_exit_code}")
    if stdout_contains is not None and stdout_contains not in stdout_summary:
        reasons.append(f"stdout missing expected substring {stdout_contains!r}")
    if stderr_empty and stderr_summary.strip():
        reasons.append(f"expected empty stderr, got {stderr_summary.strip()!r}")

    passed = not reasons
    msg = (
        f"Shell command exited with expected code {expected_exit_code}"
        if passed
        else "; ".join(reasons)
    )
    result = AssertionResult(
        passed=passed,
        kind="shell_exit",
        message=msg,
        details={
            "expected_exit_code": expected_exit_code,
            "actual_exit_code": actual_rc,
            "timed_out": timed_out,
            "full_output_path": shell_response.get("full_output_path"),
        },
    )
    if strict:
        result.require()
    return result
