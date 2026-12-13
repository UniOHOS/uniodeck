"""UnioDeck Python/YAML automation regression, recorder, assertion, and baseline SDK."""

from __future__ import annotations

from .assertions import (
    AssertionResult,
    TelemetrySnapshot,
    VisualFrameStats,
    assert_avc_delta,
    assert_crash_delta_zero,
    assert_no_visual_anomaly,
    assert_shell_exit,
    detect_visual_anomaly,
)
from .baseline import (
    BaselineDiffReport,
    BenchmarkMetric,
    MetricDiff,
    compute_baseline_diff,
    export_diff_report,
    format_diff_json,
    format_diff_markdown,
    parse_benchmark_json,
)
from .client import (
    AssertionFailedError,
    AuthenticationError,
    DaemonConfig,
    DaemonNotFoundError,
    DrainingAtomicError,
    ForbiddenError,
    HumanTakeoverError,
    LeaseHeldByOtherError,
    LockedByLeaseGateError,
    UnioDeckApiError,
    UnioDeckClient,
    UnioDeckError,
)
from .recorder import ActionRecorder, RecordedEvent, replay_yaml_file
from .yaml_runner import (
    StepResult,
    SuiteReport,
    YamlRegressionRunner,
    load_suite,
    run_yaml_suite,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ActionRecorder",
    "AssertionFailedError",
    "AssertionResult",
    "AuthenticationError",
    "BaselineDiffReport",
    "BenchmarkMetric",
    "DaemonConfig",
    "DaemonNotFoundError",
    "DrainingAtomicError",
    "ForbiddenError",
    "HumanTakeoverError",
    "LeaseHeldByOtherError",
    "LockedByLeaseGateError",
    "MetricDiff",
    "RecordedEvent",
    "StepResult",
    "SuiteReport",
    "TelemetrySnapshot",
    "UnioDeckApiError",
    "UnioDeckClient",
    "UnioDeckError",
    "VisualFrameStats",
    "YamlRegressionRunner",
    "assert_avc_delta",
    "assert_crash_delta_zero",
    "assert_no_visual_anomaly",
    "assert_shell_exit",
    "compute_baseline_diff",
    "detect_visual_anomaly",
    "export_diff_report",
    "format_diff_json",
    "format_diff_markdown",
    "load_suite",
    "parse_benchmark_json",
    "replay_yaml_file",
    "run_yaml_suite",
]
