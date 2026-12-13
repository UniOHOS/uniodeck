"""Action recorder that exports UI event streams to YAML suites and Python scripts."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml

from .client import UnioDeckClient
from .yaml_runner import SuiteReport, YamlRegressionRunner


@dataclass(frozen=True)
class RecordedEvent:
    """Single structured user or automation event captured for replay."""

    action: str
    params: dict[str, Any] = field(default_factory=dict)
    timestamp_ms: int = 0
    name: str | None = None
    privacy_blanked: bool = False


class ActionRecorder:
    """Record structured UnioDeck events and export to YAML or standalone Python."""

    def __init__(self) -> None:
        self._events: list[RecordedEvent] = []
        self._redacted_count: int = 0

    @property
    def events(self) -> list[RecordedEvent]:
        return list(self._events)

    @property
    def redacted_count(self) -> int:
        return self._redacted_count

    def record(
        self,
        action: str,
        *,
        params: Mapping[str, Any] | None = None,
        timestamp_ms: int | None = None,
        name: str | None = None,
        privacy_blanked: bool = False,
    ) -> RecordedEvent | None:
        """Append an event; strictly drops sensitive input captured under privacy blanking."""
        if privacy_blanked and action in ("utf8_text", "clipboard_set", "key", "tap"):
            self._redacted_count += 1
            return None

        ts = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
        event = RecordedEvent(
            action=str(action),
            params=dict(params) if params else {},
            timestamp_ms=ts,
            name=name,
            privacy_blanked=False,
        )
        self._events.append(event)
        return event

    def record_tap(
        self,
        x: int,
        y: int,
        *,
        display_id: int = 0,
        name: str | None = None,
        privacy_blanked: bool = False,
    ) -> RecordedEvent | None:
        return self.record(
            "tap",
            params={"x": int(x), "y": int(y), "display_id": int(display_id)},
            name=name,
            privacy_blanked=privacy_blanked,
        )

    def record_swipe(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        duration_ms: int = 300,
        display_id: int = 0,
        name: str | None = None,
    ) -> RecordedEvent | None:
        return self.record(
            "swipe",
            params={
                "x1": int(x1),
                "y1": int(y1),
                "x2": int(x2),
                "y2": int(y2),
                "duration_ms": int(duration_ms),
                "display_id": int(display_id),
            },
            name=name,
        )

    def record_key(
        self,
        keycode: int,
        *,
        modifiers: int = 0,
        name: str | None = None,
        privacy_blanked: bool = False,
    ) -> RecordedEvent | None:
        return self.record(
            "key",
            params={"keycode": int(keycode), "modifiers": int(modifiers)},
            name=name,
            privacy_blanked=privacy_blanked,
        )

    def record_utf8_text(
        self,
        text: str,
        *,
        name: str | None = None,
        privacy_blanked: bool = False,
    ) -> RecordedEvent | None:
        return self.record(
            "utf8_text",
            params={"text": text},
            name=name,
            privacy_blanked=privacy_blanked,
        )

    def record_shell(
        self,
        command: str,
        *,
        expected_exit_code: int = 0,
        timeout_ms: int = 15000,
        name: str | None = None,
    ) -> RecordedEvent | None:
        return self.record(
            "shell",
            params={
                "command": command,
                "expected_exit_code": int(expected_exit_code),
                "timeout_ms": int(timeout_ms),
            },
            name=name,
        )

    def record_from_stream(self, stream: Iterable[Mapping[str, Any]]) -> int:
        """Ingest an iterable of structured event dictionaries (e.g. from UI audit stream)."""
        added = 0
        for item in stream:
            action = str(item["action"])
            privacy_blanked = bool(item.get("privacy_blanked", False))
            ts = item.get("timestamp_ms")
            name = str(item["name"]) if item.get("name") else None
            if isinstance(item.get("params"), Mapping):
                params = dict(item["params"])
            else:
                params = {
                    k: v
                    for k, v in item.items()
                    if k not in ("action", "timestamp_ms", "name", "privacy_blanked")
                }
            if (
                self.record(
                    action,
                    params=params,
                    timestamp_ms=int(ts) if ts is not None else None,
                    name=name,
                    privacy_blanked=privacy_blanked,
                )
                is not None
            ):
                added += 1
        return added

    def to_suite_dict(
        self,
        *,
        name: str = "recorded_regression",
        description: str = "Auto-generated from UnioDeck ActionRecorder",
        device_id: str | None = None,
        build_tag: str = "recorded",
        include_post_assertions: bool = True,
        forensic_window_sec: int = 60,
    ) -> dict[str, Any]:
        """Convert recorded events into a YamlRegressionRunner-compatible suite dictionary."""
        steps: list[dict[str, Any]] = []
        for idx, ev in enumerate(self._events, start=1):
            step: dict[str, Any] = {
                "name": ev.name or f"step_{idx}_{ev.action}",
                "action": ev.action,
            }
            step.update(ev.params)
            steps.append(step)

        if include_post_assertions:
            steps.extend(
                [
                    {
                        "name": "verify_no_visual_anomaly",
                        "action": "assert_no_visual_anomaly",
                        "display_id": 0,
                    },
                    {
                        "name": "verify_crash_delta_zero",
                        "action": "assert_crash_delta_zero",
                    },
                    {
                        "name": "verify_avc_delta_zero",
                        "action": "assert_avc_delta",
                        "max_delta": 0,
                    },
                ]
            )

        suite: dict[str, Any] = {
            "name": name,
            "description": description,
            "build_tag": build_tag,
            "forensic_on_failure": True,
            "forensic_window_sec": int(forensic_window_sec),
            "redacted_privacy_events": self._redacted_count,
            "steps": steps,
        }
        if device_id:
            suite["device_id"] = device_id
        return suite

    def export_yaml(
        self,
        path: str | Path | None = None,
        *,
        name: str = "recorded_regression",
        description: str = "Auto-generated from UnioDeck ActionRecorder",
        device_id: str | None = None,
        build_tag: str = "recorded",
        include_post_assertions: bool = True,
    ) -> str:
        """Render recorded sequence as declarative YAML and optionally write to disk."""
        suite = self.to_suite_dict(
            name=name,
            description=description,
            device_id=device_id,
            build_tag=build_tag,
            include_post_assertions=include_post_assertions,
        )
        content = yaml.safe_dump(
            suite,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=False,
        )
        if path is not None:
            out = Path(path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(content, encoding="utf-8")
        return content

    def export_python(
        self,
        path: str | Path | None = None,
        *,
        name: str = "recorded_regression",
        device_id: str = "device-01",
        include_post_assertions: bool = True,
    ) -> str:
        """Render recorded sequence as a standalone executable Python test script."""
        func_name = "".join(ch if ch.isalnum() else "_" for ch in name).strip("_") or "recorded"
        lines: list[str] = [
            '"""Auto-generated UnioDeck replay test script (privacy-redacted)."""',
            "",
            "from __future__ import annotations",
            "",
            "import os",
            "from uniodeck import (",
            "    UnioDeckClient,",
            "    assert_avc_delta,",
            "    assert_crash_delta_zero,",
            "    assert_no_visual_anomaly,",
            "    assert_shell_exit,",
            ")",
            "",
            "",
            "def _snapshot_crashes(status: dict) -> int | list[str]:",
            '    if isinstance(status.get("crashes"), list):',
            '        return [str(x) for x in status["crashes"]]',
            '    if status.get("crash_count") is not None:',
            '        return int(status["crash_count"])',
            '    nested = status.get("device")',
            '    if isinstance(nested, dict) and nested.get("crash_count") is not None:',
            '        return int(nested["crash_count"])',
            "    return 0",
            "",
            "",
            "def _snapshot_avc(client: UnioDeckClient, device_id: str, status: dict) -> int | list[str]:",
            '    if isinstance(status.get("avc_entries"), list):',
            '        return [str(x) for x in status["avc_entries"]]',
            '    if status.get("avc_count") is not None:',
            '        return int(status["avc_count"])',
            '    logs = client.logs(device_id, sources=["avc"])',
            '    entries = logs.get("entries")',
            "    if isinstance(entries, list):",
            '        return [str(e["seq"]) if isinstance(e, dict) and e.get("seq") is not None else str(e) for e in entries]',
            '    return int(logs.get("count", 0))',
            "",
            "",
            f"def run_{func_name}(client: UnioDeckClient, device_id: str = {device_id!r}) -> None:",
            "    initial_status = client.device_status(device_id)",
            "    baseline_crashes = _snapshot_crashes(initial_status)",
            "    baseline_avc = _snapshot_avc(client, device_id, initial_status)",
        ]

        if self._redacted_count > 0:
            lines.append(
                f"    # {self._redacted_count} privacy-blanked event(s) omitted at record time."
            )

        for ev in self._events:
            p = ev.params
            if ev.action == "tap":
                lines.append(
                    f"    client.tap(device_id, {int(p['x'])}, {int(p['y'])}, "
                    f"display_id={int(p.get('display_id', 0))})"
                )
            elif ev.action == "double_tap":
                lines.append(
                    f"    client.double_tap(device_id, {int(p['x'])}, {int(p['y'])}, "
                    f"display_id={int(p.get('display_id', 0))})"
                )
            elif ev.action == "long_press":
                lines.append(
                    f"    client.long_press(device_id, {int(p['x'])}, {int(p['y'])}, "
                    f"duration_ms={int(p.get('duration_ms', 600))}, "
                    f"display_id={int(p.get('display_id', 0))})"
                )
            elif ev.action == "swipe":
                lines.append(
                    f"    client.swipe(device_id, {int(p['x1'])}, {int(p['y1'])}, "
                    f"{int(p['x2'])}, {int(p['y2'])}, "
                    f"duration_ms={int(p.get('duration_ms', 300))}, "
                    f"display_id={int(p.get('display_id', 0))})"
                )
            elif ev.action == "key":
                lines.append(
                    f"    client.key(device_id, {int(p['keycode'])}, "
                    f"modifiers={int(p.get('modifiers', 0))})"
                )
            elif ev.action == "utf8_text":
                preserve = bool(p.get("preserve_clipboard", True))
                lines.append(
                    f"    client.utf8_text(device_id, {str(p['text'])!r}, preserve_clipboard={preserve!r})"
                )
            elif ev.action == "clipboard_set":
                lines.append(f"    client.clipboard_set(device_id, {str(p['text'])!r})")
            elif ev.action == "wait_substate":
                target = str(p.get("target_substate", "HMOS_ONLINE"))
                timeout_ms = int(p.get("timeout_ms", 30000))
                lines.append(
                    f"    client.wait_substate(device_id, {target!r}, timeout_ms={timeout_ms})"
                )
            elif ev.action == "shell":
                cmd = str(p["command"])
                timeout_ms = int(p.get("timeout_ms", 15000))
                expected_rc = int(p.get("expected_exit_code", 0))
                lines.append(
                    f"    shell_res = client.shell(device_id, {cmd!r}, timeout_ms={timeout_ms})"
                )
                lines.append(
                    f"    assert_shell_exit(shell_res, expected_exit_code={expected_rc}, strict=True)"
                )
            else:
                lines.append(f"    client.ui_act(device_id, {ev.action!r}, **{p!r})")

        if include_post_assertions:
            lines.extend(
                [
                    "    final_status = client.device_status(device_id)",
                    "    capture = client.capture(device_id, display_id=0)",
                    "    assert_no_visual_anomaly(final_status, capture, strict=True)",
                    "    current_crashes = _snapshot_crashes(final_status)",
                    "    assert_crash_delta_zero(baseline_crashes, current_crashes, strict=True)",
                    "    current_avc = _snapshot_avc(client, device_id, final_status)",
                    '    assert_avc_delta(baseline_avc, current_avc, max_delta=0, selinux_mode=str(final_status.get("selinux_mode", "unknown")), strict=True)',
                ]
            )

        lines.extend(
            [
                "",
                "",
                'if __name__ == "__main__":',
                "    sdk_client = UnioDeckClient.from_daemon_json(caller_session_id=os.environ['UNIODECK_CALLER_SESSION_ID'])",
                f'    target_device = os.environ.get("UNIODECK_DEVICE_ID", {device_id!r})',
                f"    run_{func_name}(sdk_client, target_device)",
                "",
            ]
        )

        content = "\n".join(lines)
        if path is not None:
            out = Path(path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(content, encoding="utf-8")
        return content

    def replay(
        self,
        client: UnioDeckClient,
        device_id: str,
        *,
        name: str = "recorded_replay",
        build_tag: str = "replay",
        include_post_assertions: bool = True,
        report_path: str | Path | None = None,
    ) -> SuiteReport:
        """Replay the recorded event stream via YamlRegressionRunner and return a report."""
        suite = self.to_suite_dict(
            name=name,
            device_id=device_id,
            build_tag=build_tag,
            include_post_assertions=include_post_assertions,
        )
        runner = YamlRegressionRunner(client)
        return runner.run(suite, device_id=device_id, build_tag=build_tag, report_path=report_path)


def replay_yaml_file(
    client: UnioDeckClient,
    device_id: str,
    yaml_path: str | Path,
    *,
    build_tag: str | None = None,
    report_path: str | Path | None = None,
) -> SuiteReport:
    """Load an exported YAML recording and replay it against a target device."""
    runner = YamlRegressionRunner(client)
    return runner.run(
        Path(yaml_path),
        device_id=device_id,
        build_tag=build_tag,
        report_path=report_path,
    )
