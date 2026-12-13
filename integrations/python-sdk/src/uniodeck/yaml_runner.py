"""Declarative YAML regression runner with auto-forensic capture on failure."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

from .assertions import (
    AssertionResult,
    TelemetrySnapshot,
    VisualFrameStats,
    assert_avc_delta,
    assert_crash_delta_zero,
    assert_no_visual_anomaly,
    assert_shell_exit,
)
from .client import HumanTakeoverError, UnioDeckApiError, UnioDeckClient

SUPPORTED_ACTIONS = frozenset(
    {
        "tap",
        "double_tap",
        "long_press",
        "swipe",
        "key",
        "utf8_text",
        "clipboard_get",
        "clipboard_set",
        "wait_element",
        "shell",
        "capture",
        "wait_substate",
        "sleep",
        "assert_no_visual_anomaly",
        "assert_crash_delta_zero",
        "assert_avc_delta",
        "assert_shell_exit",
    }
)


@dataclass
class StepResult:
    """Execution result for a single YAML regression step."""

    index: int
    name: str
    action: str
    status: str
    elapsed_ms: int
    message: str = ""
    error_code: str | None = None
    response: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "action": self.action,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "message": self.message,
            "error_code": self.error_code,
            "response": self.response,
        }


@dataclass
class SuiteReport:
    """Structured execution report emitted by YamlRegressionRunner."""

    suite_name: str
    device_id: str
    build_tag: str
    status: str
    started_at_ms: int
    finished_at_ms: int
    passed_steps: int
    failed_steps: int
    crash_delta: int = 0
    avc_delta: int = 0
    error_code: str | None = None
    failure_reason: str | None = None
    forensic_bundle: dict[str, Any] | None = None
    steps: list[StepResult] = field(default_factory=list)
    report_path: str | None = None

    @property
    def duration_ms(self) -> int:
        return max(0, self.finished_at_ms - self.started_at_ms)

    @property
    def ok(self) -> bool:
        return (self.status == "pass" and self.passed_steps == len(self.steps) > 0
                and self.failed_steps == 0 and all(s.status == "pass" for s in self.steps))

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_name": self.suite_name,
            "device_id": self.device_id,
            "build_tag": self.build_tag,
            "status": self.status,
            "started_at_ms": self.started_at_ms,
            "finished_at_ms": self.finished_at_ms,
            "duration_ms": self.duration_ms,
            "passed_steps": self.passed_steps,
            "failed_steps": self.failed_steps,
            "crash_delta": self.crash_delta,
            "avc_delta": self.avc_delta,
            "error_code": self.error_code,
            "failure_reason": self.failure_reason,
            "forensic_bundle": self.forensic_bundle,
            "steps": [step.to_dict() for step in self.steps],
            "report_path": self.report_path,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent) + "\n"


def load_suite(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Load a YAML regression suite from file path, YAML string, or dict."""
    if isinstance(source, Mapping):
        suite = dict(source)
    elif isinstance(source, Path):
        suite = yaml.safe_load(source.read_text(encoding="utf-8"))
    else:
        path = Path(source)
        if "\n" not in source and path.is_file():
            suite = yaml.safe_load(path.read_text(encoding="utf-8"))
        else:
            suite = yaml.safe_load(source)

    if not isinstance(suite, dict):
        raise ValueError("YAML regression suite must be a mapping")
    if "steps" not in suite or not isinstance(suite["steps"], list):
        raise ValueError("YAML regression suite must define a 'steps' list")
    return suite


def _normalize_step(raw_step: Any, index: int) -> tuple[str, str, dict[str, Any]]:
    if not isinstance(raw_step, Mapping):
        raise ValueError(f"Step #{index} must be a mapping")
    if "action" in raw_step:
        action = str(raw_step["action"])
        name = str(raw_step.get("name") or f"step_{index}_{action}")
        params = {k: v for k, v in raw_step.items() if k not in ("action", "name")}
        return name, action, params

    # Support shorthand form: {tap: {x: 100, y: 200}}
    for key in raw_step:
        if key in SUPPORTED_ACTIONS:
            val = raw_step[key]
            params = dict(val) if isinstance(val, Mapping) else {}
            name = str(raw_step.get("name") or f"step_{index}_{key}")
            return name, str(key), params

    raise ValueError(f"Step #{index} missing supported 'action' key: {raw_step!r}")


class YamlRegressionRunner:
    """Execute declarative YAML regression suites against uniodeckd."""

    def __init__(
        self,
        client: UnioDeckClient,
        *,
        forensic_on_failure: bool = True,
        default_forensic_window_sec: int = 60,
        raise_on_takeover: bool = False,
    ) -> None:
        self.client = client
        self.forensic_on_failure = forensic_on_failure
        self.default_forensic_window_sec = default_forensic_window_sec
        self.raise_on_takeover = raise_on_takeover

    @staticmethod
    def _extract_selinux_mode(status: Mapping[str, Any]) -> str:
        if status.get("selinux_mode") is not None:
            return str(status["selinux_mode"])
        nested = status.get("device")
        if isinstance(nested, Mapping) and nested.get("selinux_mode") is not None:
            return str(nested["selinux_mode"])
        caps = status.get("capabilities")
        if not isinstance(caps, Mapping) and isinstance(nested, Mapping):
            caps = nested.get("capabilities")
        if isinstance(caps, Mapping) and caps.get("avc_mode"):
            avc_mode = str(caps["avc_mode"]).upper()
            if "ENFORCING" in avc_mode:
                return "Enforcing"
            if "LEDGER" in avc_mode or "PHASE1" in avc_mode:
                return "Permissive"
        return "unknown"

    def _snapshot_crashes(self, device_id: str) -> int | list[str]:
        status = self.client.device_status(device_id)
        if isinstance(status.get("crashes"), list):
            return [str(x) for x in status["crashes"]]
        if status.get("crash_count") is not None:
            return int(status["crash_count"])
        nested = status.get("device")
        if isinstance(nested, Mapping):
            if isinstance(nested.get("crashes"), list):
                return [str(x) for x in nested["crashes"]]
            if nested.get("crash_count") is not None:
                return int(nested["crash_count"])
        return 0

    def _snapshot_avc(self, device_id: str) -> tuple[int | list[str], str]:
        status = self.client.device_status(device_id)
        selinux_mode = self._extract_selinux_mode(status)
        if isinstance(status.get("avc_entries"), list):
            return [str(x) for x in status["avc_entries"]], selinux_mode
        if status.get("avc_count") is not None:
            return int(status["avc_count"]), selinux_mode
        nested = status.get("device")
        if isinstance(nested, Mapping):
            if isinstance(nested.get("avc_entries"), list):
                return [str(x) for x in nested["avc_entries"]], selinux_mode
            if nested.get("avc_count") is not None:
                return int(nested["avc_count"]), selinux_mode

        logs = self.client.logs(device_id, sources=["avc"])
        entries = logs.get("entries")
        if isinstance(entries, list):
            keys: list[str] = []
            for entry in entries:
                if isinstance(entry, Mapping):
                    if entry.get("seq") is not None:
                        keys.append(str(entry["seq"]))
                    elif entry.get("id") is not None:
                        keys.append(str(entry["id"]))
                    else:
                        keys.append(str(entry.get("line", entry)))
                else:
                    keys.append(str(entry))
            return keys, selinux_mode
        return int(logs.get("count", 0)), selinux_mode

    def run(
        self,
        suite_source: str | Path | Mapping[str, Any],
        *,
        device_id: str | None = None,
        build_tag: str | None = None,
        report_path: str | Path | None = None,
    ) -> SuiteReport:
        suite = load_suite(suite_source)
        suite_name = str(suite.get("name") or "unnamed_suite")
        resolved_device = str(device_id or suite.get("device_id") or "")
        if not resolved_device:
            raise ValueError("device_id must be provided either as argument or in YAML suite")
        resolved_build = str(
            build_tag if build_tag is not None else suite.get("build_tag", "unspecified")
        )
        forensic_enabled = bool(suite.get("forensic_on_failure", self.forensic_on_failure))
        forensic_window = int(
            suite.get("forensic_window_sec", self.default_forensic_window_sec)
        )

        started_at_ms = int(time.time() * 1000)
        baseline_crashes = self._snapshot_crashes(resolved_device)
        baseline_avc, _ = self._snapshot_avc(resolved_device)

        steps_out: list[StepResult] = []
        last_shell_result: dict[str, Any] | None = None
        last_crash_delta = 0
        last_avc_delta = 0
        overall_status = "pass" if suite["steps"] else "fail"
        error_code: str | None = None
        failure_reason: str | None = None
        forensic_info: dict[str, Any] | None = None

        for idx, raw_step in enumerate(suite["steps"], start=1):
            name, action, params = _normalize_step(raw_step, idx)
            if action not in SUPPORTED_ACTIONS:
                raise ValueError(f"Unsupported YAML regression action: {action!r}")

            t0 = time.monotonic()
            try:
                step_ok, msg, resp, extra_shell, c_delta, a_delta = self._execute_step(
                    device_id=resolved_device,
                    action=action,
                    params=params,
                    last_shell_result=last_shell_result,
                    baseline_crashes=baseline_crashes,
                    baseline_avc=baseline_avc,
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                if extra_shell is not None:
                    last_shell_result = extra_shell
                if c_delta is not None:
                    last_crash_delta = c_delta
                if a_delta is not None:
                    last_avc_delta = a_delta

                if step_ok:
                    steps_out.append(
                        StepResult(
                            index=idx,
                            name=name,
                            action=action,
                            status="pass",
                            elapsed_ms=elapsed_ms,
                            message=msg,
                            response=resp,
                        )
                    )
                else:
                    overall_status = "fail"
                    error_code = (
                        str(resp["error_code"])
                        if isinstance(resp, Mapping) and resp.get("error_code")
                        else "ASSERTION_FAILED"
                    )
                    failure_reason = f"Step {idx} ({name}) failed: {msg}"
                    steps_out.append(
                        StepResult(
                            index=idx,
                            name=name,
                            action=action,
                            status="fail",
                            elapsed_ms=elapsed_ms,
                            message=msg,
                            error_code=error_code,
                            response=resp,
                        )
                    )
                    if forensic_enabled:
                        forensic_info = self._capture_failure_forensics(
                            resolved_device, forensic_window, failure_reason
                        )
                    break

            except HumanTakeoverError as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                overall_status = "aborted"
                error_code = exc.code
                failure_reason = f"Step {idx} ({name}) interrupted by human takeover: {exc.message}"
                steps_out.append(
                    StepResult(
                        index=idx,
                        name=name,
                        action=action,
                        status="aborted",
                        elapsed_ms=elapsed_ms,
                        message=exc.message,
                        error_code=exc.code,
                        response=exc.payload,
                    )
                )
                if self.raise_on_takeover:
                    raise
                break

            except UnioDeckApiError as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                overall_status = "fail"
                error_code = exc.code
                failure_reason = f"Step {idx} ({name}) API error [{exc.code}]: {exc.message}"
                steps_out.append(
                    StepResult(
                        index=idx,
                        name=name,
                        action=action,
                        status="fail",
                        elapsed_ms=elapsed_ms,
                        message=exc.message,
                        error_code=exc.code,
                        response=exc.payload,
                    )
                )
                if forensic_enabled:
                    forensic_info = self._capture_failure_forensics(
                        resolved_device, forensic_window, failure_reason
                    )
                break

            except Exception as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                overall_status = "fail"
                error_code = type(exc).__name__
                failure_reason = f"Step {idx} ({name}) unexpected error: {exc}"
                steps_out.append(
                    StepResult(
                        index=idx,
                        name=name,
                        action=action,
                        status="fail",
                        elapsed_ms=elapsed_ms,
                        message=str(exc),
                        error_code=error_code,
                    )
                )
                if forensic_enabled:
                    forensic_info = self._capture_failure_forensics(
                        resolved_device, forensic_window, failure_reason
                    )
                break

        finished_at_ms = int(time.time() * 1000)
        passed_steps = sum(1 for s in steps_out if s.status == "pass")
        failed_steps = sum(1 for s in steps_out if s.status != "pass")

        report = SuiteReport(
            suite_name=suite_name,
            device_id=resolved_device,
            build_tag=resolved_build,
            status=overall_status,
            started_at_ms=started_at_ms,
            finished_at_ms=finished_at_ms,
            passed_steps=passed_steps,
            failed_steps=failed_steps,
            crash_delta=last_crash_delta,
            avc_delta=last_avc_delta,
            error_code=error_code,
            failure_reason=failure_reason,
            forensic_bundle=forensic_info,
            steps=steps_out,
        )

        if report_path is not None:
            out_path = Path(report_path)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(report.to_json(), encoding="utf-8")
            report.report_path = str(out_path)

        return report

    def _capture_failure_forensics(
        self,
        device_id: str,
        window_sec: int,
        reason: str,
    ) -> dict[str, Any]:
        try:
            return self.client.forensic_bundle(
                device_id,
                window_sec=window_sec,
                reason=reason[:256],
            )
        except Exception as exc:
            return {"error": f"forensic_bundle_failed: {exc}"}

    @staticmethod
    def _check_ui_act_result(
        action: str,
        resp: dict[str, Any],
    ) -> tuple[bool, str, dict[str, Any], dict[str, Any] | None, int | None, int | None]:
        if resp.get("ok") is False:
            err_code = str(resp.get("error_code") or resp.get("error") or "UI_ACT_FAILED")
            detail = str(resp.get("detail") or resp.get("message") or f"{action} returned ok=False")
            return False, f"{action} failed [{err_code}]: {detail}", resp, None, None, None
        return True, f"{action} ok", resp, None, None, None

    def _execute_step(
        self,
        *,
        device_id: str,
        action: str,
        params: Mapping[str, Any],
        last_shell_result: dict[str, Any] | None,
        baseline_crashes: int | list[str],
        baseline_avc: int | list[str],
    ) -> tuple[bool, str, dict[str, Any], dict[str, Any] | None, int | None, int | None]:
        if action == "tap":
            resp = self.client.tap(
                device_id,
                int(params["x"]),
                int(params["y"]),
                display_id=int(params.get("display_id", 0)),
            )
            return self._check_ui_act_result("tap", resp)

        if action == "double_tap":
            resp = self.client.double_tap(
                device_id,
                int(params["x"]),
                int(params["y"]),
                display_id=int(params.get("display_id", 0)),
            )
            return self._check_ui_act_result("double_tap", resp)

        if action == "long_press":
            resp = self.client.long_press(
                device_id,
                int(params["x"]),
                int(params["y"]),
                duration_ms=int(params.get("duration_ms", 600)),
                display_id=int(params.get("display_id", 0)),
            )
            return self._check_ui_act_result("long_press", resp)

        if action == "swipe":
            x1 = int(params["x1"] if "x1" in params else params["x"])
            y1 = int(params["y1"] if "y1" in params else params["y"])
            x2 = int(params["x2"])
            y2 = int(params["y2"])
            resp = self.client.swipe(
                device_id,
                x1,
                y1,
                x2,
                y2,
                duration_ms=int(params.get("duration_ms", 300)),
                display_id=int(params.get("display_id", 0)),
            )
            return self._check_ui_act_result("swipe", resp)

        if action == "key":
            resp = self.client.key(
                device_id,
                int(params["keycode"]),
                modifiers=int(params.get("modifiers", 0)),
            )
            return self._check_ui_act_result("key", resp)

        if action == "utf8_text":
            resp = self.client.utf8_text(
                device_id,
                str(params["text"]),
                preserve_clipboard=bool(params.get("preserve_clipboard", True)),
            )
            return self._check_ui_act_result("utf8_text", resp)

        if action == "clipboard_set":
            resp = self.client.clipboard_set(device_id, str(params["text"]))
            return self._check_ui_act_result("clipboard_set", resp)

        if action == "clipboard_get":
            resp = self.client.clipboard_get(device_id)
            return self._check_ui_act_result("clipboard_get", resp)

        if action == "wait_element":
            resp = self.client.wait_element(
                device_id,
                str(params["selector"]),
                timeout_ms=int(params.get("timeout_ms", 5000)),
            )
            return self._check_ui_act_result("wait_element", resp)

        if action == "capture":
            resp = self.client.capture(
                device_id,
                display_id=int(params.get("display_id", 0)),
                include_ui_tree=bool(params.get("include_ui_tree", False)),
            )
            return True, "capture ok", resp, None, None, None

        if action == "sleep":
            duration_ms = int(params.get("duration_ms", 0))
            if duration_ms > 0:
                time.sleep(min(duration_ms, 60_000) / 1000.0)
            return True, f"slept {duration_ms}ms", {"duration_ms": duration_ms}, None, None, None

        if action == "shell":
            resp = self.client.shell(
                device_id,
                str(params["command"]),
                timeout_ms=int(params.get("timeout_ms", 15000)),
            )
            if "expected_exit_code" in params or "stdout_contains" in params:
                res = assert_shell_exit(
                    resp,
                    expected_exit_code=int(params.get("expected_exit_code", 0)),
                    stdout_contains=(
                        str(params["stdout_contains"])
                        if params.get("stdout_contains") is not None
                        else None
                    ),
                    stderr_empty=bool(params.get("stderr_empty", False)),
                )
                return res.passed, res.message, resp, resp, None, None
            return True, f"shell exit_code={resp.get('exit_code')}", resp, resp, None, None

        if action == "wait_substate":
            target = str(params.get("target_substate") or params.get("substate") or "")
            if not target:
                raise ValueError("wait_substate requires 'target_substate'")
            timeout_ms = int(params.get("timeout_ms", 30000))
            resp = self.client.wait_substate(device_id, target, timeout_ms=timeout_ms)
            actual = str(resp.get("substate", ""))
            ok = bool(resp.get("ok", actual == target)) and (not actual or actual == target)
            msg = (
                f"Reached substate {target}"
                if ok
                else f"wait_substate failed: expected {target}, got {actual or resp!r}"
            )
            return ok, msg, resp, None, None, None

        if action == "assert_no_visual_anomaly":
            display_id = int(params.get("display_id", 0))
            status = self.client.device_status(device_id)
            capture = self.client.capture(device_id, display_id=display_id)
            telemetry = TelemetrySnapshot.from_mapping(status, display_id=display_id)
            stats = VisualFrameStats.from_capture(capture)
            res: AssertionResult = assert_no_visual_anomaly(
                telemetry,
                stats,
                display_id=display_id,
                black_mean_threshold=float(params.get("black_mean_threshold", 4.0)),
                black_p99_threshold=float(params.get("black_p99_threshold", 8.0)),
                black_min_duration_ms=int(params.get("black_min_duration_ms", 2000)),
                freeze_min_duration_ms=int(params.get("freeze_min_duration_ms", 5000)),
                color_bar_threshold=float(params.get("color_bar_threshold", 0.85)),
            )
            return (
                res.passed,
                res.message,
                {"assertion": res.to_dict(), "capture": capture},
                None,
                None,
                None,
            )

        if action == "assert_crash_delta_zero":
            current_crashes = self._snapshot_crashes(device_id)
            res = assert_crash_delta_zero(baseline_crashes, current_crashes)
            delta = int(res.details["crash_delta"])
            return res.passed, res.message, res.to_dict(), None, delta, None

        if action == "assert_avc_delta":
            current_avc, selinux_mode = self._snapshot_avc(device_id)
            max_delta = int(params.get("max_delta", 0))
            res = assert_avc_delta(
                baseline_avc,
                current_avc,
                max_delta=max_delta,
                selinux_mode=selinux_mode,
            )
            delta = int(res.details["avc_delta"])
            return res.passed, res.message, res.to_dict(), None, None, delta

        if action == "assert_shell_exit":
            shell_resp: dict[str, Any] | None = last_shell_result
            if "command" in params:
                shell_resp = self.client.shell(
                    device_id,
                    str(params["command"]),
                    timeout_ms=int(params.get("timeout_ms", 15000)),
                )
            if shell_resp is None:
                return (
                    False,
                    "assert_shell_exit invoked with no prior shell step and no inline command",
                    {},
                    None,
                    None,
                    None,
                )
            res = assert_shell_exit(
                shell_resp,
                expected_exit_code=int(params.get("expected_exit_code", 0)),
                stdout_contains=(
                    str(params["stdout_contains"])
                    if params.get("stdout_contains") is not None
                    else None
                ),
                stderr_empty=bool(params.get("stderr_empty", False)),
            )
            return res.passed, res.message, res.to_dict(), shell_resp, None, None

        raise ValueError(f"Unhandled action: {action!r}")


def run_yaml_suite(
    client: UnioDeckClient,
    suite_source: str | Path | Mapping[str, Any],
    *,
    device_id: str | None = None,
    build_tag: str | None = None,
    report_path: str | Path | None = None,
    forensic_on_failure: bool = True,
    forensic_window_sec: int = 60,
) -> SuiteReport:
    """Convenience entry point to execute a YAML regression suite."""
    runner = YamlRegressionRunner(
        client,
        forensic_on_failure=forensic_on_failure,
        default_forensic_window_sec=forensic_window_sec,
    )
    return runner.run(
        suite_source,
        device_id=device_id,
        build_tag=build_tag,
        report_path=report_path,
    )
