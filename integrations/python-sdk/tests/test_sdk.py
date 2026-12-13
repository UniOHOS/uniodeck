"""End-to-end test suite for the UnioDeck Python/YAML SDK using a local mock daemon."""

from __future__ import annotations

import importlib.util
import json
import secrets
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from uniodeck import (
    ActionRecorder,
    AuthenticationError,
    BaselineDiffReport,
    BenchmarkMetric,
    DaemonConfig,
    DaemonNotFoundError,
    DrainingAtomicError,
    ForbiddenError,
    HumanTakeoverError,
    LeaseHeldByOtherError,
    TelemetrySnapshot,
    UnioDeckClient,
    VisualFrameStats,
    YamlRegressionRunner,
    assert_avc_delta,
    assert_crash_delta_zero,
    assert_no_visual_anomaly,
    assert_shell_exit,
    compute_baseline_diff,
    detect_visual_anomaly,
    export_diff_report,
    format_diff_json,
    format_diff_markdown,
    parse_benchmark_json,
    replay_yaml_file,
    run_yaml_suite,
)


class MockDaemonState:
    """Mutable state backing the local HTTP mock uniodeckd server."""

    def __init__(self) -> None:
        self.human_token = secrets.token_hex(32)
        self.agent_token = secrets.token_hex(32)
        self.device_id = "ohos-generic-001"
        self.substate = "HMOS_ONLINE"
        self.gate_state = "AI_ACTIVE"
        self.external_lease_owner: str | None = None
        self.dpms_flags = 1
        self.brightness_primary = 1024
        self.privacy_blanked = False
        self.visual_stats: dict[str, Any] = {
            "mean_luma": 118.5,
            "p99_luma": 232.0,
            "duration_ms": 0,
            "frame_hash_unchanged_ms": 100,
            "recent_input_idle_ms": 100,
            "color_bar_score": 0.05,
        }
        self.daemon_visual_anomaly: str | None = None
        self.crashes: list[str] = ["preexisting_boot_crash_001.log"]
        self.avc_entries: list[str] = ["preexisting_avc_001"]
        self.avc_log_records: list[dict[str, Any]] = [
            {"seq": 101, "source": "AVC", "level": "WARN", "line": "avc: denied preexisting"}
        ]
        self.status_mode: str = "legacy_lists"  # or "counts_only" / "counts_and_avc_logs"
        self.selinux_mode = "Permissive"
        self.shell_exit_override: dict[str, tuple[int, str, str, bool]] = {}
        self.ui_act_override: dict[str, dict[str, Any]] = {}
        self.recorded_requests: list[dict[str, Any]] = []
        self.forensic_calls: list[dict[str, Any]] = []
        self.ui_actions: list[dict[str, Any]] = []
        self.hil_usb_route = "host"
        self.hil_pd_profile = "5v_3a"
        self.last_summary: dict[str, Any] | None = None


def _make_handler(state: MockDaemonState) -> type[BaseHTTPRequestHandler]:
    class MockUnioDeckHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def _auth_role(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            token = auth[len("Bearer ") :]
            if token == state.human_token:
                return "human"
            if token == state.agent_token:
                return "agent"
            return None

        def _check_mutation_gate(self, role: str) -> bool:
            if role == "human":
                return True
            caller = self.headers.get("X-UnioDeck-Caller", "")
            if state.external_lease_owner and caller != state.external_lease_owner:
                self._send_json(
                    403,
                    {
                        "code": "ERR_LEASE_HELD_BY_OTHER",
                        "message": f"Lease held by {state.external_lease_owner}",
                        "retryable": False,
                    },
                )
                return False
            if state.gate_state == "HUMAN_OWNED":
                self._send_json(
                    423,
                    {
                        "code": "ERR_PAUSED_BY_HUMAN_TAKEOVER",
                        "message": "Human takeover active",
                        "retryable": True,
                    },
                )
                return False
            if state.gate_state == "DRAINING_ATOMIC":
                self._send_json(
                    423,
                    {
                        "code": "ERR_DRAINING_ATOMIC",
                        "message": "Atomic transaction draining before human takeover",
                        "retryable": True,
                    },
                )
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            state.recorded_requests.append(
                {
                    "method": "GET",
                    "path": path,
                    "query": qs,
                    "caller": self.headers.get("X-UnioDeck-Caller"),
                }
            )

            if path == "/api/v1/health":
                self._send_json(200, {"ok": True, "version": "0.1.0"})
                return

            role = self._auth_role()
            if role is None:
                self._send_json(
                    401,
                    {"code": "ERR_UNAUTHORIZED", "message": "Invalid Bearer token", "retryable": False},
                )
                return

            if path == "/api/v1/devices":
                self._send_json(
                    200,
                    {
                        "devices": [
                            {
                                "device_id": state.device_id,
                                "alias": "Generic OHOS Portable",
                                "adapter": "generic-ohos",
                                "substate": state.substate,
                                "transport": "usb-fport",
                                "capabilities": {"tier": "2A", "atomic_privacy_blank": False},
                                "lease_state": state.gate_state,
                            }
                        ]
                    },
                )
                return

            dev_prefix = f"/api/v1/devices/{state.device_id}"
            if path == f"{dev_prefix}/status":
                status_payload: dict[str, Any] = {
                    "device_id": state.device_id,
                    "substate": state.substate,
                    "lease_state": state.gate_state,
                    "selinux_mode": state.selinux_mode,
                    "telemetry": {
                        "dpms_flags": state.dpms_flags,
                        "brightness_primary": state.brightness_primary,
                        "soc_pct": 80,
                        "temp_decidegc": 315,
                        "fps_x10_primary": 600,
                    },
                }
                if state.status_mode == "legacy_lists":
                    status_payload["crashes"] = list(state.crashes)
                    status_payload["avc_entries"] = list(state.avc_entries)
                elif state.status_mode == "counts_only":
                    status_payload["crash_count"] = len(state.crashes)
                    status_payload["avc_count"] = len(state.avc_entries)
                elif state.status_mode == "counts_and_avc_logs":
                    status_payload["crash_count"] = len(state.crashes)
                self._send_json(200, status_payload)
                return

            if path == f"{dev_prefix}/ui-tree":
                self._send_json(
                    200,
                    {
                        "summary": {"total_nodes": 12, "matched": qs.get("query", [""])[0]},
                        "full_json_path": "/var/lib/uniodeck/spills/ui_tree_001.json",
                    },
                )
                return

            if path == f"{dev_prefix}/logs":
                valid_sources = {
                    "hilog",
                    "kmsg",
                    "avc",
                    "pstore",
                    "uefilog",
                    "recovery",
                    "agent",
                    "adapter_diag",
                }
                raw_sources = [s.strip() for s in qs.get("sources", [""])[0].split(",") if s.strip()]
                lowered = [s.lower() for s in raw_sources]
                for src in lowered:
                    if src not in valid_sources:
                        self._send_json(
                            400,
                            {
                                "code": "ERR_INVALID_LOG_SOURCE",
                                "message": f"unknown log source '{src}'",
                                "retryable": False,
                            },
                        )
                        return
                if "avc" in lowered:
                    entries = list(state.avc_log_records)
                else:
                    entries = [{"seq": 1, "source": "HILOG", "level": "INFO", "line": "ok"}]
                self._send_json(
                    200,
                    {
                        "count": len(entries),
                        "entries": entries,
                        "spill_path": "/var/lib/uniodeck/spills/logs_001.jsonl",
                    },
                )
                return

            if path == f"{dev_prefix}/takeover":
                self._send_json(
                    200,
                    {
                        "device_id": state.device_id,
                        "gate_state": state.gate_state,
                        "external_lease": {"state": "held_by_other" if state.external_lease_owner else "unlocked", "holder_id": state.external_lease_owner},
                        "last_summary": state.last_summary,
                    },
                )
                return

            if path == "/api/v1/baselines/diff":
                self._send_json(
                    200,
                    {
                        "device_id": qs.get("device_id", [state.device_id])[0],
                        "baseline_build": qs.get("baseline_build", ["build-a"])[0],
                        "candidate_build": qs.get("candidate_build", ["build-b"])[0],
                        "verdict": "PASS",
                        "boot_crash_delta": 0,
                        "avc_delta": 0,
                        "regressions": [],
                        "warnings": [],
                        "metrics_diff": [
                            {
                                "name": "cold_boot_ms",
                                "baseline": 15000.0,
                                "candidate": 14600.0,
                                "abs_delta": -400.0,
                                "pct_delta": -2.67,
                                "unit": "ms",
                                "higher_is_better": False,
                                "verdict": "PASS",
                                "reason": "improved",
                            }
                        ],
                    },
                )
                return

            if path == "/api/v1/hil/status":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "usb_route": state.hil_usb_route,
                        "pd_profile": state.hil_pd_profile,
                        "fault_state": None,
                    },
                )
                return

            self._send_json(404, {"code": "ERR_NOT_FOUND", "message": path, "retryable": False})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()
            state.recorded_requests.append(
                {
                    "method": "POST",
                    "path": path,
                    "body": body,
                    "caller": self.headers.get("X-UnioDeck-Caller"),
                }
            )

            role = self._auth_role()
            if role is None:
                self._send_json(
                    401,
                    {"code": "ERR_UNAUTHORIZED", "message": "Invalid Bearer token", "retryable": False},
                )
                return

            dev_prefix = f"/api/v1/devices/{state.device_id}"
            if path == f"{dev_prefix}/capture":
                self._send_json(
                    200,
                    {
                        "image_path": "/var/lib/uniodeck/spills/frame_001.png",
                        "ui_tree_path": (
                            "/var/lib/uniodeck/spills/ui_001.json"
                            if body.get("include_ui_tree")
                            else None
                        ),
                        "width": 1080,
                        "height": 2400,
                        "privacy_blanked": state.privacy_blanked,
                        "visual_anomaly": state.daemon_visual_anomaly,
                        "visual_stats": dict(state.visual_stats),
                    },
                )
                return

            if path == f"{dev_prefix}/forensic-bundle":
                bundle_info = {
                    "bundle_id": f"fb-{len(state.forensic_calls) + 1:03d}",
                    "bundle_dir": "/var/lib/uniodeck/forensics/fb-001",
                    "summary_path": "/var/lib/uniodeck/forensics/fb-001/SUMMARY.md",
                    "shareable_dir": "/var/lib/uniodeck/forensics/fb-001/redacted_shareable",
                    "raw_private_dir": "/var/lib/uniodeck/forensics/fb-001/raw_private",
                    "sha256sums_path": "/var/lib/uniodeck/forensics/fb-001/SHA256SUMS",
                    "window_sec": body.get("window_sec", 60),
                    "reason": body.get("reason", ""),
                }
                state.forensic_calls.append(bundle_info)
                self._send_json(200, bundle_info)
                return

            if path == f"{dev_prefix}/takeover":
                if role != "human":
                    self._send_json(
                        403,
                        {
                            "code": "ERR_HUMAN_ONLY",
                            "message": "Only human_token may initiate takeover",
                            "retryable": False,
                        },
                    )
                    return
                state.gate_state = "HUMAN_OWNED"
                self._send_json(200, {"gate_state": state.gate_state})
                return

            if path == f"{dev_prefix}/handback":
                if role != "human":
                    self._send_json(
                        403,
                        {
                            "code": "ERR_HUMAN_ONLY",
                            "message": "Only human_token may handback control",
                            "retryable": False,
                        },
                    )
                    return
                state.gate_state = "AI_ACTIVE"
                summary = {
                    "device_id": state.device_id,
                    "started_at_ms": 1765317100000,
                    "ended_at_ms": 1765317145000,
                    "duration_ms": 45000,
                    "substate_before": state.substate,
                    "substate_after": state.substate,
                    "non_secret_input_count": 4,
                    "privacy_blanked_intervals": 1,
                    "window_transitions": ["com.ohos.launcher", "com.ohos.settings"],
                    "human_note": body.get("note", ""),
                }
                state.last_summary = summary
                self._send_json(200, summary)
                return

            if path == f"{dev_prefix}/force-unlock":
                if role != "human":
                    self._send_json(
                        403,
                        {
                            "code": "ERR_HUMAN_ONLY",
                            "message": "Only human_token may force-unlock",
                            "retryable": False,
                        },
                    )
                    return
                state.gate_state = "STANDALONE_IDLE"
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "gate_state": state.gate_state,
                        "reason": body.get("reason", ""),
                    },
                )
                return

            if path == f"{dev_prefix}/ui-act":
                if not self._check_mutation_gate(role):
                    return
                state.ui_actions.append(body)
                act = str(body.get("action", ""))
                if act in state.ui_act_override:
                    self._send_json(200, state.ui_act_override[act])
                    return
                self._send_json(200, {"ok": True, "action": act, "elapsed_ms": 12})
                return

            if path == f"{dev_prefix}/shell":
                if not self._check_mutation_gate(role):
                    return
                cmd = str(body.get("command", ""))
                if cmd in state.shell_exit_override:
                    rc, out, err, timed_out = state.shell_exit_override[cmd]
                elif cmd == "uname -s":
                    rc, out, err, timed_out = 0, "Linux\n", "", False
                else:
                    rc, out, err, timed_out = 0, f"executed:{cmd}\n", "", False
                self._send_json(
                    200,
                    {
                        "exit_code": rc,
                        "stdout_summary": out,
                        "stderr_summary": err,
                        "full_output_path": "/var/lib/uniodeck/spills/shell_001.log",
                        "timed_out": timed_out,
                    },
                )
                return

            if path == f"{dev_prefix}/lifecycle":
                if not self._check_mutation_gate(role):
                    return
                op = body.get("op")
                if op == "wait_substate":
                    target = body.get("target_substate", state.substate)
                    ok = state.substate == target
                    self._send_json(200, {"ok": ok, "substate": state.substate})
                    return
                self._send_json(200, {"ok": True, "op": op, "substate": state.substate})
                return

            if path == f"{dev_prefix}/regression":
                if not self._check_mutation_gate(role):
                    return
                self._send_json(
                    200,
                    {
                        "run_id": "run-mock-001",
                        "status": "pass",
                        "build_tag": body.get("build_tag", ""),
                    },
                )
                return

            if path == "/api/v1/hil/control":
                if not self._check_mutation_gate(role):
                    return
                op = body.get("op")
                if op == "set_usb_route":
                    state.hil_usb_route = str(body.get("route", "host"))
                elif op == "set_pd_profile":
                    state.hil_pd_profile = str(body.get("profile", "5v_3a"))
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "op": op,
                        "usb_route": state.hil_usb_route,
                        "pd_profile": state.hil_pd_profile,
                    },
                )
                return

            self._send_json(404, {"code": "ERR_NOT_FOUND", "message": path, "retryable": False})

    return MockUnioDeckHandler


@pytest.fixture()
def mock_daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[MockDaemonState, Path]:
    state = MockDaemonState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    state_dir = tmp_path / "uniodeck_state"
    state_dir.mkdir(mode=0o700, parents=True)
    daemon_json = state_dir / "daemon.json"
    daemon_json.write_text(
        json.dumps(
            {
                "pid": 99999,
                "bind_addr": f"127.0.0.1:{port}",
                "human_token": state.human_token,
                "agent_token": state.agent_token,
                "started_at_ms": 1765317000000,
                "version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    daemon_json.chmod(0o600)
    monkeypatch.setenv("UNIODECK_STATE_DIR", str(state_dir))
    monkeypatch.setenv("UNIODECK_TMP_DIR", str(tmp_path / "uniodeck_tmp"))

    try:
        yield state, state_dir
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


# --- 1. Client & DaemonConfig Tests ---


def test_daemon_config_missing_and_valid(mock_daemon: tuple[MockDaemonState, Path], tmp_path: Path) -> None:
    state, state_dir = mock_daemon
    cfg = DaemonConfig.from_state_dir(state_dir)
    assert cfg.agent_token == state.agent_token
    assert cfg.human_token == state.human_token
    assert cfg.base_url.startswith("http://127.0.0.1:")

    with pytest.raises(DaemonNotFoundError):
        DaemonConfig.from_state_dir(tmp_path / "nonexistent_dir")


def test_client_all_v1_endpoints_and_headers(mock_daemon: tuple[MockDaemonState, Path]) -> None:
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="sess-test-01")

    assert agent.health()["ok"] is True
    devices = agent.list_devices()
    assert len(devices) == 1
    assert devices[0]["device_id"] == state.device_id

    status = agent.device_status(state.device_id)
    assert status["substate"] == "HMOS_ONLINE"

    cap = agent.capture(state.device_id, display_id=0, include_ui_tree=True)
    assert cap["ui_tree_path"] is not None

    tree = agent.ui_tree(state.device_id, query="Settings", max_nodes=20)
    assert tree["summary"]["matched"] == "Settings"

    assert agent.tap(state.device_id, 100, 200)["ok"] is True
    assert agent.swipe(state.device_id, 100, 200, 500, 200, duration_ms=250)["ok"] is True
    assert agent.key(state.device_id, 102)["ok"] is True
    assert agent.utf8_text(state.device_id, "测试中文")["ok"] is True
    assert agent.clipboard_set(state.device_id, "hello")["ok"] is True
    assert agent.clipboard_get(state.device_id)["ok"] is True
    assert agent.wait_element(state.device_id, "text=Settings")["ok"] is True

    sh = agent.shell(state.device_id, "uname -s")
    assert sh["exit_code"] == 0
    assert "Linux" in sh["stdout_summary"]

    logs = agent.logs(state.device_id, sources=["HILOG"], min_level="INFO", limit=10)
    assert logs["count"] >= 1

    fb = agent.forensic_bundle(state.device_id, window_sec=60, reason="manual_test")
    assert fb["bundle_id"] == "fb-001"

    lc = agent.wait_substate(state.device_id, "HMOS_ONLINE", timeout_ms=5000)
    assert lc["ok"] is True

    tk_status = agent.takeover_status(state.device_id)
    assert tk_status["gate_state"] == "AI_ACTIVE"

    reg = agent.run_regression(state.device_id, suite_path="smoke.yaml", build_tag="v1")
    assert reg["status"] == "pass"
    assert reg["ok"] is False  # Legacy mock has no recovery evidence.

    diff = agent.baseline_diff(state.device_id, "build-a", "build-b")
    assert diff["verdict"] == "INCONCLUSIVE" and diff["ok"] is False

    assert agent.hil_status()["usb_route"] == "host"
    hil_res = agent.hil_control("set_usb_route", route="charger_only")
    assert hil_res["usb_route"] == "charger_only"

    mutation_reqs = [r for r in state.recorded_requests if r["path"].endswith("/ui-act")]
    assert mutation_reqs
    assert all(r["caller"] == "sess-test-01" for r in mutation_reqs)


def test_human_takeover_423_and_role_enforcement(mock_daemon: tuple[MockDaemonState, Path]) -> None:
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="ai-worker-1")
    human = UnioDeckClient.from_daemon_json(role="human", caller_session_id="human-ui")
    bad_client = UnioDeckClient(agent.base_url, token="invalid-token")

    # 401 on invalid token
    with pytest.raises(AuthenticationError) as exc_401:
        bad_client.list_devices()
    assert exc_401.value.status_code == 401

    # 403 when agent_token attempts human-only takeover/handback
    with pytest.raises(ForbiddenError) as exc_403:
        agent.takeover(state.device_id)
    assert exc_403.value.status_code == 403

    # Human initiates takeover
    assert human.takeover(state.device_id)["gate_state"] == "HUMAN_OWNED"

    # AI mutations blocked with strongly typed 423 HumanTakeoverError
    with pytest.raises(HumanTakeoverError) as exc_423:
        agent.tap(state.device_id, 50, 50)
    assert exc_423.value.status_code == 423
    assert exc_423.value.code == "ERR_PAUSED_BY_HUMAN_TAKEOVER"
    assert exc_423.value.retryable is True

    with pytest.raises(HumanTakeoverError):
        agent.shell(state.device_id, "uname -s")

    # Read-only endpoints remain accessible to AI during human takeover
    assert agent.device_status(state.device_id)["lease_state"] == "HUMAN_OWNED"
    assert agent.takeover_status(state.device_id)["gate_state"] == "HUMAN_OWNED"

    # Draining atomic state returns 423 DrainingAtomicError
    state.gate_state = "DRAINING_ATOMIC"
    with pytest.raises(DrainingAtomicError) as exc_drain:
        agent.lifecycle(state.device_id, "reboot")
    assert exc_drain.value.code == "ERR_DRAINING_ATOMIC"

    # External lease held by another session returns 403 LeaseHeldByOtherError
    state.gate_state = "AI_ACTIVE"
    state.external_lease_owner = "other-session-99"
    with pytest.raises(LeaseHeldByOtherError) as exc_lease:
        agent.tap(state.device_id, 10, 10)
    assert exc_lease.value.code == "ERR_LEASE_HELD_BY_OTHER"
    state.external_lease_owner = None

    # Human hands back with intervention summary; AI resumes smoothly
    summary = human.handback(state.device_id, note="Verified lockscreen transition")
    assert summary["human_note"] == "Verified lockscreen transition"
    assert summary["privacy_blanked_intervals"] == 1
    assert agent.tap(state.device_id, 50, 50)["ok"] is True


# --- 2. YAML Regression Runner & Auto-Forensics Tests ---


def test_yaml_runner_passes_generic_example_and_writes_report(
    mock_daemon: tuple[MockDaemonState, Path],
    tmp_path: Path,
) -> None:
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="test-runner")
    example_yaml = Path(__file__).resolve().parent.parent / "examples" / "smoke_generic_ohos.yaml"
    report_file = tmp_path / "reports" / "smoke_pass.json"

    report = run_yaml_suite(
        agent,
        example_yaml,
        device_id=state.device_id,
        report_path=report_file,
    )

    assert report.ok is True
    assert report.status == "pass"
    assert report.passed_steps == 10
    assert report.failed_steps == 0
    assert report.crash_delta == 0
    assert report.avc_delta == 0
    assert report.forensic_bundle is None
    assert report_file.is_file()
    persisted = json.loads(report_file.read_text(encoding="utf-8"))
    assert persisted["status"] == "pass"
    assert len(persisted["steps"]) == 10


def test_yaml_runner_failure_triggers_60s_forensic_bundle(
    mock_daemon: tuple[MockDaemonState, Path],
    tmp_path: Path,
) -> None:
    state, _ = mock_daemon
    state.shell_exit_override["false_cmd"] = (1, "", "boom", False)
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="test-runner")
    report_file = tmp_path / "reports" / "smoke_fail.json"

    suite = {
        "name": "failing_shell_suite",
        "build_tag": "cand-001",
        "steps": [
            {"name": "run failing command", "action": "shell", "command": "false_cmd"},
            {"name": "assert exit 0", "action": "assert_shell_exit", "expected_exit_code": 0},
        ],
    }
    report = run_yaml_suite(agent, suite, device_id=state.device_id, report_path=report_file)

    assert report.ok is False
    assert report.status == "fail"
    assert report.failed_steps == 1
    assert report.forensic_bundle is not None
    assert report.forensic_bundle["window_sec"] == 60
    assert len(state.forensic_calls) == 1
    persisted = json.loads(report_file.read_text(encoding="utf-8"))
    assert persisted["forensic_bundle"]["bundle_id"] == "fb-001"


def test_yaml_runner_visual_and_crash_and_takeover_failures(
    mock_daemon: tuple[MockDaemonState, Path],
) -> None:
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="test-runner")

    # Active lit black screen triggers failure + automatic 60s forensic bundle
    state.dpms_flags = 1
    state.brightness_primary = 1200
    state.visual_stats = {"mean_luma": 1.2, "p99_luma": 3.0, "duration_ms": 3000}
    rep_vis = run_yaml_suite(
        agent,
        {
            "name": "visual_fault_suite",
            "steps": [{"name": "check_screen", "action": "assert_no_visual_anomaly"}],
        },
        device_id=state.device_id,
    )
    assert rep_vis.status == "fail"
    assert rep_vis.forensic_bundle is not None
    assert "black_screen" in rep_vis.steps[0].message

    # New crash delta > 0 mid-suite fails and triggers forensic bundle
    state.visual_stats = {"mean_luma": 120.0, "p99_luma": 230.0, "duration_ms": 0}
    orig_tap = agent.tap
    fault_seq = [0]

    def tap_inducing_crash(*args: Any, **kwargs: Any) -> dict[str, Any]:
        fault_seq[0] += 1
        n = fault_seq[0]
        state.crashes.append(f"new_cppcrash_{n:03d}.log")
        state.avc_entries.append(f"new_avc_{n:03d}_a")
        state.avc_entries.append(f"new_avc_{n:03d}_b")
        return orig_tap(*args, **kwargs)

    agent.tap = tap_inducing_crash  # type: ignore[method-assign]
    rep_crash = run_yaml_suite(
        agent,
        {
            "name": "crash_delta_suite",
            "steps": [
                {"tap": {"x": 100, "y": 200}},
                {"action": "assert_crash_delta_zero"},
            ],
        },
        device_id=state.device_id,
    )
    assert rep_crash.status == "fail"
    assert rep_crash.crash_delta == 1
    assert rep_crash.forensic_bundle is not None

    # AVC delta exceeding max_delta mid-suite fails and triggers forensic bundle
    rep_avc = run_yaml_suite(
        agent,
        {
            "name": "avc_delta_suite",
            "steps": [
                {"tap": {"x": 100, "y": 200}},
                {"action": "assert_avc_delta", "max_delta": 1},
            ],
        },
        device_id=state.device_id,
    )
    assert rep_avc.status == "fail"
    assert rep_avc.avc_delta == 2
    assert rep_avc.forensic_bundle is not None
    agent.tap = orig_tap  # type: ignore[method-assign]

    # Takeover mid-suite produces aborted status (or raises when raise_on_takeover=True)
    state.gate_state = "HUMAN_OWNED"
    runner = YamlRegressionRunner(agent, raise_on_takeover=False)
    rep_tk = runner.run(
        {"name": "tk_suite", "steps": [{"action": "tap", "x": 10, "y": 20}]},
        device_id=state.device_id,
    )
    assert rep_tk.status == "aborted"
    assert rep_tk.error_code == "ERR_PAUSED_BY_HUMAN_TAKEOVER"

    strict_runner = YamlRegressionRunner(agent, raise_on_takeover=True)
    with pytest.raises(HumanTakeoverError):
        strict_runner.run(
            {"name": "tk_strict", "steps": [{"action": "tap", "x": 10, "y": 20}]},
            device_id=state.device_id,
        )


# --- 3. Recorder Export (YAML + Executable Python) & Replay Tests ---


def test_recorder_privacy_redaction_export_and_replay(
    mock_daemon: tuple[MockDaemonState, Path],
    tmp_path: Path,
) -> None:
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="test-runner")

    recorder = ActionRecorder()
    recorder.record_tap(300, 800, name="open_search")
    # Privacy-blanked sensitive input MUST be omitted from exported YAML/Python!
    recorder.record_utf8_text("TopSecretPIN9999", privacy_blanked=True)
    recorder.record_key(7, privacy_blanked=True)
    recorder.record_from_stream(
        [
            {"action": "swipe", "x1": 900, "y1": 1000, "x2": 100, "y2": 1000, "duration_ms": 220},
            {"action": "utf8_text", "text": "无线网络 Wi-Fi"},
            {"action": "key", "keycode": 28},
            {"action": "shell", "command": "uname -s", "expected_exit_code": 0},
        ]
    )

    assert recorder.redacted_count == 2
    assert len(recorder.events) == 5

    yaml_out = tmp_path / "exported_flow.yaml"
    py_out = tmp_path / "exported_flow.py"
    yaml_text = recorder.export_yaml(yaml_out, name="settings_search_flow")
    py_text = recorder.export_python(py_out, name="settings_search_flow", device_id=state.device_id)

    assert "TopSecretPIN9999" not in yaml_text
    assert "TopSecretPIN9999" not in py_text

    # Replay via exported YAML file and direct recorder.replay()
    state.ui_actions.clear()
    replay_report = replay_yaml_file(agent, state.device_id, yaml_out)
    assert replay_report.ok is True
    assert [a["action"] for a in state.ui_actions] == ["tap", "swipe", "utf8_text", "key"]

    state.ui_actions.clear()
    direct_replay = recorder.replay(agent, state.device_id)
    assert direct_replay.ok is True
    assert [a["action"] for a in state.ui_actions] == ["tap", "swipe", "utf8_text", "key"]

    # Dynamically load and execute the exported standalone Python test script
    state.ui_actions.clear()
    spec = importlib.util.spec_from_file_location("exported_flow_mod", py_out)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.run_settings_search_flow(agent, state.device_id)
    assert [a["action"] for a in state.ui_actions] == ["tap", "swipe", "utf8_text", "key"]


# --- 4. Low-False-Positive Assertions Tests ---


def test_low_false_positive_visual_assertions() -> None:
    # Case 1: Normal OLED screen-off (dpms_on=False) MUST NOT false-positive as black screen
    off_tel = TelemetrySnapshot(dpms_flags=0, brightness_primary=0)
    dark_stats = VisualFrameStats(mean_luma=0.0, p99_luma=0.0, duration_ms=10000)
    assert detect_visual_anomaly(off_tel, dark_stats) is None
    res_off = assert_no_visual_anomaly(off_tel, dark_stats)
    assert res_off.passed is True
    assert res_off.details["gated_off"] is True

    # Case 2: DPMS on but brightness == 0 MUST NOT false-positive
    dim_tel = TelemetrySnapshot(dpms_flags=1, brightness_primary=0)
    assert assert_no_visual_anomaly(dim_tel, dark_stats).passed is True

    # Case 3: Active lit screen under Privacy Blanker MUST NOT false-positive
    lit_tel = TelemetrySnapshot(dpms_flags=1, brightness_primary=1500)
    priv_stats = VisualFrameStats(
        mean_luma=0.0, p99_luma=0.0, duration_ms=5000, privacy_blanked=True
    )
    assert assert_no_visual_anomaly(lit_tel, priv_stats).passed is True

    # Case 4: Active lit screen dark for < 2s (normal transition) MUST NOT false-positive
    brief_dark = VisualFrameStats(mean_luma=1.0, p99_luma=2.0, duration_ms=1200)
    assert assert_no_visual_anomaly(lit_tel, brief_dark).passed is True

    # Case 5: Active lit screen genuinely black for >= 2s MUST FAIL
    true_black = VisualFrameStats(mean_luma=1.5, p99_luma=5.0, duration_ms=2500)
    res_black = assert_no_visual_anomaly(lit_tel, true_black)
    assert res_black.passed is False
    assert res_black.details["anomaly"]["kind"] == "black_screen"

    # Case 6: Active lit screen frozen without input for >= 5s MUST FAIL
    frozen = VisualFrameStats(
        mean_luma=120.0,
        p99_luma=230.0,
        frame_hash_unchanged_ms=6000,
        recent_input_idle_ms=6000,
    )
    res_frozen = assert_no_visual_anomaly(lit_tel, frozen)
    assert res_frozen.passed is False
    assert res_frozen.details["anomaly"]["kind"] == "frozen_frame"

    # Case 7: Active lit screen with four-color test bars MUST FAIL
    bars = VisualFrameStats(mean_luma=128.0, p99_luma=250.0, color_bar_score=0.92)
    res_bars = assert_no_visual_anomaly(lit_tel, bars)
    assert res_bars.passed is False
    assert res_bars.details["anomaly"]["kind"] == "color_bars"


def test_crash_avc_and_shell_delta_assertions() -> None:
    # Pre-existing crashes ignored; only +delta triggers failure
    assert assert_crash_delta_zero(["c1", "c2"], ["c1", "c2"]).passed is True
    fail_crash = assert_crash_delta_zero(["c1", "c2"], ["c1", "c2", "c3"])
    assert fail_crash.passed is False
    assert fail_crash.details["crash_delta"] == 1
    assert fail_crash.details["new_crashes"] == ["c3"]

    # AVC +delta with max_delta
    assert assert_avc_delta(10, 10, max_delta=0, selinux_mode="Enforcing").passed is True
    assert assert_avc_delta(10, 12, max_delta=2, selinux_mode="Permissive").passed is True
    fail_avc = assert_avc_delta(10, 13, max_delta=1, selinux_mode="Enforcing")
    assert fail_avc.passed is False
    assert fail_avc.details["avc_delta"] == 3

    # Shell exit code and timeout
    assert assert_shell_exit({"exit_code": 0, "stdout_summary": "OK", "stderr_summary": ""}, stdout_contains="OK", stderr_empty=True).passed is True
    assert assert_shell_exit({"exit_code": 0, "timed_out": True}).passed is False
    assert assert_shell_exit({"exit_code": 2, "stdout_summary": ""}).passed is False


# --- 5. Cross-Version Baseline Diff & Benchmark Importer Tests ---


class TestRegressionReceipt(unittest.TestCase):
    def test_no_secondary_device_representation(self) -> None:
        from uniodeck.outcome import _digest

        receipt = dict(
            device_id="D", build_tag="b", run_id="r", suite_name="battery",
            passed=1, failed=0, skipped=0, crash_delta=0, avc_delta=0,
            status="pass", complete=True, recovery="verified", simulated=True,
            stage_count=1, metric_count=2,
            steps=[dict(index=0, action="assert_telemetry", name="soc", ok=True, skipped=False)],
            capture=dict(
                source="battery-model-in-run-v1", start=1, end=2,
                stage=[0, "REGRESSION_START", "REGRESSION_DONE", 1],
                plan=[["assert_telemetry", "soc", {"min_soc_pct": "50"}]],
                samples={"soc_pct": [85000, 1, 1, 0], "battery_mv": [4065000, 1, 1, 0]},
            ),
        )
        receipt["result_sha256"] = _digest(receipt)

        class Fixture(UnioDeckClient):
            def __init__(self, response):
                self.response = response
                self.sent = []

            def _request(self, *args, **kwargs):
                self.sent.append(kwargs["json_body"]["build_tag"])
                return self.response

        client = Fixture(receipt)
        for device in ("A\x80B", "A\x9fB", " D", "D,E"):
            self.assertFalse(client.run_regression(device, build_tag="b")["ok"])
        self.assertFalse(client.run_regression("D", build_tag="  ")["ok"])
        self.assertEqual(client.sent, [])
        self.assertTrue(client.run_regression("D", build_tag="\x85 b ")["ok"])
        self.assertEqual(client.sent, ["b"])

        def run(response):
            return Fixture(response).run_regression("D", build_tag="b", suite_path="a.yaml")

        self.assertTrue(run(receipt)["ok"])
        self.assertFalse(run(dict(receipt, ok=False))["ok"])
        self.assertFalse(run([["device_id", "OTHER"], *receipt.items()])["ok"])
        for key in ("device", "devices"):
            for alias in (None, "D", "OTHER", [], {"device_id": "D"}):
                result = run({**receipt, key: alias})
                self.assertFalse(result["ok"])
                self.assertEqual(result[key], alias)


class TestBenchmarkRoundtrip(unittest.TestCase):
    def test_copy_preserves_direction_declaration(self) -> None:
        from dataclasses import replace

        def verdict(a, b):
            return compute_baseline_diff("d", "a", "b", [a], [b]).verdict

        for name, direction, expected in [
            ("lab.duration", None, "INCONCLUSIVE"),
            ("lab.unclassified", None, "INCONCLUSIVE"),
            ("lab.latency", None, "INCONCLUSIVE"),
            ("lab.duration", True, "PASS"),
            ("lab.duration", False, "REGRESSION"),
            ("lab.score", None, "PASS"),
            ("lab.fps_primary", None, "PASS"),
            ("lab.cold_boot_ms", None, "REGRESSION"),
        ]:
            a = BenchmarkMetric(name, 100, "pts", direction, 2, "lab")
            b = replace(a, value=200)
            for cycle in range(3):
                with self.subTest(name=name, direction=direction, cycle=cycle):
                    self.assertEqual(verdict(replace(a), replace(b)), expected)
                    for m in (a, b):
                        self.assertIs(replace(m).higher_is_better, m.higher_is_better)
                        self.assertEqual(replace(m).to_dict(), m.to_dict())
                        self.assertEqual((m.unit, m.display_id, m.source), ("pts", 2, "lab"))
                        if expected == "INCONCLUSIVE":
                            self.assertNotIn("higher_is_better", m.to_dict())
                if cycle < 2:
                    a, b = [parse_benchmark_json(json.dumps({"metrics": [replace(m).to_dict()]}))[0]
                            for m in (a, b)]

        missing = BenchmarkMetric("lab.duration", 100)
        up = replace(missing, higher_is_better=True)
        down = replace(missing, higher_is_better=False)
        self.assertNotEqual(missing, up)
        self.assertEqual(verdict(up, replace(up, value=200)), "PASS")
        self.assertEqual(verdict(down, replace(down, value=200)), "REGRESSION")
        self.assertEqual(verdict(up, replace(down, value=200)), "INCONCLUSIVE")
        self.assertEqual(verdict(up, replace(up, value=200, higher_is_better=None)), "INCONCLUSIVE")
        renamed = replace(BenchmarkMetric("cold_boot_ms", 100), name="lab.duration")
        self.assertIs(renamed.higher_is_better, True)
        self.assertNotIn("higher_is_better", renamed.to_dict())

    def test_different_units_prevent_comparison(self) -> None:
        from dataclasses import replace

        a = BenchmarkMetric("cold_boot_ms", 14000, "ms")
        for unit in ("", "s"):
            b = replace(a, value=16100, unit=unit)
            diff = compute_baseline_diff("d", "a", "b", [a], [b])
            self.assertEqual(diff.verdict, "INCONCLUSIVE")
            self.assertEqual(diff.metrics[0].verdict, "INCONCLUSIVE")

    def test_benchmark_direction_roundtrip(self) -> None:
        def sample(name, value, direction, shape):
            row = {"value": value, "source": "lab", "unit": "pts", "display_id": 2}
            if direction is not None:
                row["higher_is_better"] = direction
            if shape == "object":
                return [BenchmarkMetric(name, **row)]
            if shape == "list":
                return parse_benchmark_json({"metrics": [{"name": name, **row}]})
            if shape == "nested":
                group, leaf = name.split(".")
                return parse_benchmark_json({group: {leaf: row}})
            return parse_benchmark_json({name: row})

        def reload(rows):
            encoded = [m.to_dict() for m in rows]
            restored = parse_benchmark_json(json.dumps({"metrics": encoded}))
            assert [m.to_dict() for m in restored] == encoded
            return restored

        for name in ("lab.duration", "lab.unclassified", "lab.score", "lab.fps_primary", "lab.cold_boot_ms"):
            expected = "REGRESSION" if name.endswith("cold_boot_ms") else "PASS"
            if name in ("lab.duration", "lab.unclassified"):
                expected = "INCONCLUSIVE"
            for shape in ("object", "list", "nested", "flat"):
                cases = [(None, None, expected)]
                if not name.endswith(("cold_boot_ms", "fps_primary")):
                    cases += [(True, True, "PASS"), (False, False, "REGRESSION"),
                              (False, True, "INCONCLUSIVE"), (True, False, "INCONCLUSIVE")]
                if expected == "INCONCLUSIVE":
                    cases += [(None, True, expected), (True, None, expected)]
                for left, right, verdict in cases:
                    a, b = sample(name, 100, left, shape), sample(name, 200, right, shape)
                    for cycle in range(3):
                        assert compute_baseline_diff("d", "a", "b", a, b).verdict == verdict, (name, shape, cycle)
                        for rows, direction in ((a, left), (b, right)):
                            data = rows[0].to_dict()
                            assert (data["unit"], data["display_id"], data["source"]) == ("pts", 2, "lab")
                            if direction is not None:
                                assert data["higher_is_better"] is direction
                            elif expected == "INCONCLUSIVE":
                                assert "higher_is_better" not in data
                        if cycle < 2:
                            a, b = reload(a), reload(b)

    def test_benchmark_original_path_segments(self) -> None:
        for name in ("K.score", "g.K", "a-.score", "g.score-", "-a.score", "g.-score",
                     ".score", "a..score", "score.", "a. score", "x .score", "x.ſcore", "x.分"):
            rows = [BenchmarkMetric(name, 10, higher_is_better=True)]
            assert compute_baseline_diff("d", "a", "b", rows, rows).verdict == "INCONCLUSIVE"
            for payload in ({name: 10}, {"metrics": [rows[0].to_dict()]}):
                with self.assertRaises(ValueError):
                    parse_benchmark_json(payload)
        for name in ("a-b.score", "a--b.score", "A_1.score", "0.score", "_.score", "LaB.Score"):
            a = parse_benchmark_json({name: 10})
            assert compute_baseline_diff("d", "a", "b", a, a).verdict == "PASS"
        for payload in ({"a": 1, "a.score": 2}, {"a.Score": 1, "A.score": 2},
                        {"a": {"score-": 1}}, {"K": {"score": 1}}):
            with self.assertRaises(ValueError):
                parse_benchmark_json(payload)


def test_baseline_benchmark_import_and_diff_reports(
    mock_daemon: tuple[MockDaemonState, Path],
    tmp_path: Path,
) -> None:
    state, _ = mock_daemon
    # Generic benchmark JSON parsing (flat + nested + list formats)
    bench_base_path = tmp_path / "bench_base.json"
    bench_base_path.write_text(
        json.dumps(
            {
                "build_tag": "release-1.0",
                "cold_boot_ms": {"value": 14000, "unit": "ms"},
                "fps_primary": {"value": 119.5, "unit": "fps"},
                "cpu": {
                    "single_core": {"value": 2800, "unit": "pts"},
                    "multi_core": {"value": 8900, "unit": "pts"},
                },
            }
        ),
        encoding="utf-8",
    )
    base_metrics = parse_benchmark_json(bench_base_path)
    cand_metrics = parse_benchmark_json(
        {
            "metrics": [
                {"name": "cold_boot_ms", "value": 16100, "unit": "ms", "higher_is_better": False},
                {"name": "fps_primary", "value": 111.0, "unit": "fps", "higher_is_better": True},
                {"name": "cpu.single_core", "value": 2820, "unit": "pts", "higher_is_better": True},
                {"name": "cpu.multi_core", "value": 8950, "unit": "pts", "higher_is_better": True},
            ]
        }
    )

    report = compute_baseline_diff(
        device_id=state.device_id,
        baseline_build="release-1.0",
        candidate_build="release-1.1",
        baseline_metrics=base_metrics,
        candidate_metrics=cand_metrics,
        boot_crash_delta=1,
        avc_delta=2,
    )
    assert report.verdict == "REGRESSION"
    assert any("cold_boot_ms" in r for r in report.regressions)
    assert any("boot_crash_delta=+1" in r for r in report.regressions)
    assert any("fps_primary" in w for w in report.warnings)

    md_text = format_diff_markdown(report)
    assert "\u00b7" not in md_text
    assert "| `cold_boot_ms` |" in md_text
    assert "## Regressions" in md_text

    json_text = format_diff_json(report)
    parsed_json = json.loads(json_text)
    assert parsed_json["verdict"] == "REGRESSION"

    md_path = export_diff_report(report, tmp_path / "diff_report.md")
    json_path = export_diff_report(report, tmp_path / "diff_report.json")
    assert md_path.is_file() and json_path.is_file()

    # Round-trip from daemon /api/v1/baselines/diff response
    agent = UnioDeckClient.from_daemon_json(role="agent")
    api_report = BaselineDiffReport.from_api_response(
        agent.baseline_diff(state.device_id, "build-a", "build-b")
    )
    assert api_report.verdict == "INCONCLUSIVE"
    assert len(api_report.metrics) == 1


# --- 6. Cross-End Contract & Security Regression Tests (B5, B6, B7, M4, Sec M4/M5) ---


def test_baseline_diff_from_canonical_daemon_schema() -> None:
    """B5: Parse exact uniodeckd BaselineDiffReport JSON without KeyError or silent crash zeroing."""
    daemon_payload = {
        "device_id": "ohos-generic-001",
        "baseline_build": "build-130-base",
        "candidate_build": "build-130-cand",
        "baseline_run_id": "run-1",
        "candidate_run_id": "run-2",
        "verdict": "REGRESSION",
        "baseline_crash_delta": 0,
        "candidate_crash_delta": 2,
        "baseline_avc_delta": 0,
        "candidate_avc_delta": 3,
        "regressions": ["candidate_crash_delta=+2", "cold_boot_ms degraded by 15.0%"],
        "warnings": ["candidate_avc_delta=+3"],
        "metrics_diff": [
            {
                "metric_name": "cold_boot_ms",
                "polarity": "lower_is_better",
                "baseline_avg": 14000.0,
                "candidate_avg": 16100.0,
                "abs_delta": 2100.0,
                "pct_change": 15.0,
                "degradation_pct": 15.0,
                "verdict": "REGRESSION",
                "reason": "degraded > 10%",
            },
            {
                "metric_name": "fps_primary",
                "polarity": "higher_is_better",
                "baseline_avg": 120.0,
                "candidate_avg": 119.5,
                "abs_delta": -0.5,
                "pct_change": -0.42,
                "degradation_pct": 0.42,
                "verdict": "PASS",
            },
        ],
    }

    parsed = BaselineDiffReport.from_api_response(daemon_payload)
    # This legacy producer sent no run records. Keep diagnostics, but do
    # not attribute the reported crashes or degradation to a verified pair.
    assert daemon_payload["verdict"] == "REGRESSION"
    assert parsed.verdict == "INCONCLUSIVE"
    assert parsed.regressions == daemon_payload["regressions"]
    assert parsed.warnings == daemon_payload["warnings"]
    assert parsed.boot_crash_delta == 2
    assert parsed.avc_delta == 3
    assert len(parsed.metrics) == 2
    assert parsed.metrics[0].name == "cold_boot_ms"
    assert parsed.metrics[0].baseline == 14000.0
    assert parsed.metrics[0].candidate == 16100.0
    assert parsed.metrics[0].pct_delta == 15.0
    assert parsed.metrics[0].higher_is_better is False
    assert daemon_payload["metrics_diff"][0]["verdict"] == "REGRESSION"
    assert parsed.metrics[0].verdict == parsed.metrics[1].verdict == "INCONCLUSIVE"
    assert parsed.metrics[0].reason == "degraded > 10%"
    assert parsed.metrics[1].name == "fps_primary"
    assert parsed.metrics[1].higher_is_better is True


def test_yaml_runner_b6_no_faultlog_and_avc_seq_and_b7_ui_act_ok_false(
    mock_daemon: tuple[MockDaemonState, Path],
) -> None:
    """B6 & B7: Never send FAULTLOG, use sources=['avc'] + seq, fail immediately on ui_act ok=False."""
    state, _ = mock_daemon
    agent = UnioDeckClient.from_daemon_json(role="agent", caller_session_id="test-runner")

    # B6: status provides crash_count only, AVC falls back to GET /logs?sources=avc with seq keys.
    state.status_mode = "counts_and_avc_logs"
    state.recorded_requests.clear()

    orig_tap = agent.tap

    def tap_adds_avc(*args: Any, **kwargs: Any) -> dict[str, Any]:
        state.avc_log_records.append(
            {"seq": 102, "source": "AVC", "level": "WARN", "line": "avc: denied same_line"}
        )
        state.avc_log_records.append(
            {"seq": 103, "source": "AVC", "level": "WARN", "line": "avc: denied same_line"}
        )
        return orig_tap(*args, **kwargs)

    agent.tap = tap_adds_avc  # type: ignore[method-assign]
    rep = run_yaml_suite(
        agent,
        {
            "name": "avc_seq_suite",
            "steps": [
                {"action": "tap", "x": 10, "y": 20},
                {"action": "assert_crash_delta_zero"},
                {"action": "assert_avc_delta", "max_delta": 1},
            ],
        },
        device_id=state.device_id,
    )
    agent.tap = orig_tap  # type: ignore[method-assign]

    assert rep.status == "fail"
    # Distinct seq 102 & 103 with identical line text MUST count as delta == 2!
    assert rep.avc_delta == 2
    assert rep.forensic_bundle is not None

    log_reqs = [r for r in state.recorded_requests if r["path"].endswith("/logs")]
    assert log_reqs
    for req in log_reqs:
        sent_sources = req["query"].get("sources", [])
        assert all("FAULTLOG" not in s.upper() for s in sent_sources)
        assert sent_sources == ["avc"]

    # B7: wait_element returning ok=False MUST fail step and trigger forensic capture!
    state.forensic_calls.clear()
    state.ui_act_override["wait_element"] = {
        "ok": False,
        "elapsed_ms": 5002,
        "error_code": "ERR_WAIT_ELEMENT_TIMEOUT",
        "detail": "selector 'text=Missing' not found",
    }
    rep_wait = run_yaml_suite(
        agent,
        {
            "name": "wait_fail_suite",
            "steps": [
                {"action": "wait_element", "selector": "text=Missing", "timeout_ms": 100},
                {"action": "tap", "x": 5, "y": 5},
            ],
        },
        device_id=state.device_id,
    )
    assert rep_wait.ok is False
    assert rep_wait.status == "fail"
    assert rep_wait.error_code == "ERR_WAIT_ELEMENT_TIMEOUT"
    assert len(rep_wait.steps) == 1
    assert rep_wait.steps[0].status == "fail"
    assert rep_wait.forensic_bundle is not None
    assert len(state.forensic_calls) == 1


def test_client_m4_and_security_hardening(
    mock_daemon: tuple[MockDaemonState, Path],
    tmp_path: Path,
) -> None:
    """M4 & Sec M4/M5: force_unlock, preserve_clipboard, loopback bind_addr, role token isolation, repr redaction."""
    state, state_dir = mock_daemon
    cfg = DaemonConfig.from_state_dir(state_dir)

    # Sec M4: DaemonConfig.__repr__ and UnioDeckClient.__repr__ mask tokens as [REDACTED].
    cfg_repr = repr(cfg)
    assert "[REDACTED]" in cfg_repr
    assert state.human_token not in cfg_repr
    assert state.agent_token not in cfg_repr

    # Sec M5: role="agent" MUST NEVER retain or fall back to human_token.
    agent = UnioDeckClient.from_daemon_json(state_dir, role="agent", caller_session_id="ai-sec-1")
    assert agent.human_token is None
    assert agent.token == state.agent_token
    assert state.agent_token not in repr(agent)
    assert state.human_token not in repr(agent)

    direct_agent = UnioDeckClient(
        cfg.base_url,
        role="agent",
        human_token=state.human_token,
        agent_token=state.agent_token,
    )
    assert direct_agent.human_token is None
    assert direct_agent.token == state.agent_token

    direct_agent_no_agent_tok = UnioDeckClient(
        cfg.base_url,
        role="agent",
        human_token=state.human_token,
    )
    assert direct_agent_no_agent_tok.human_token is None
    assert direct_agent_no_agent_tok.token == ""

    # Agent calling takeover/force_unlock even with use_human_token=True MUST still get 403!
    with pytest.raises(ForbiddenError):
        agent.takeover(state.device_id, use_human_token=True)
    with pytest.raises(ForbiddenError):
        agent.force_unlock(state.device_id, reason="attempt", use_human_token=True)

    # Human can invoke force_unlock successfully.
    human = UnioDeckClient.from_daemon_json(state_dir, role="human")
    state.gate_state = "HUMAN_OWNED"
    unlock_res = human.force_unlock(state.device_id, reason="emergency release")
    assert unlock_res["ok"] is True
    assert unlock_res["gate_state"] == "STANDALONE_IDLE"

    # M4: utf8_text sends preserve_clipboard (default True, overridable to False).
    state.ui_actions.clear()
    agent.utf8_text(state.device_id, "默认保留剪贴板")
    agent.utf8_text(state.device_id, "允许覆盖", preserve_clipboard=False)
    assert state.ui_actions[0]["preserve_clipboard"] is True
    assert state.ui_actions[1]["preserve_clipboard"] is False

    # Sec M5: daemon.json bind_addr MUST be loopback with explicit port.
    for bad_addr in [
        "0.0.0.0:47291",
        "192.168.1.50:47291",
        "evil.example.com:47291",
        "127.0.0.1",
        "127.0.0.1:0",
        "http://user:pass@127.0.0.1:47291",
    ]:
        bad_dir = tmp_path / f"bad_{abs(hash(bad_addr))}"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "daemon.json").write_text(
            json.dumps(
                {
                    "pid": 123,
                    "bind_addr": bad_addr,
                    "human_token": state.human_token,
                    "agent_token": state.agent_token,
                    "started_at_ms": 1765317000000,
                    "version": "0.1.0",
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(DaemonNotFoundError):
            DaemonConfig.from_state_dir(bad_dir)
