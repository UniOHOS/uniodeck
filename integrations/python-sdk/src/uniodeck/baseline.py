"""Cross-version baseline diff formatter and generic benchmark JSON importer."""

from __future__ import annotations

import json
import math
import re
from .outcome import checked, diff_ok, row_ok
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping

Verdict = Literal["PASS", "WARN", "REGRESSION", "INCONCLUSIVE"]

_LOWER_IS_BETTER_TOKENS = (
    "_ms",
    "_us",
    "_ns",
    "latency",
    "cold_boot",
    "boot_time",
    "jank",
    "dropped",
    "temp",
    "power_mw",
    "drain",
    "crash",
    "avc",
    "freeze",
    "memory_mb",
    "rss_kb",
)


def infer_higher_is_better(metric_name: str) -> bool:
    """Infer metric directionality from canonical metric naming conventions."""
    lowered = metric_name.rsplit(".", 1)[-1].lower()
    return not any(token in lowered for token in _LOWER_IS_BETTER_TOKENS)


def _known_leaf(leaf: str) -> bool:
    return leaf.startswith("fps") or leaf in {
        "cold_boot_ms", "single_core", "multi_core", "seq_read_mbps", "seq_write_mbps", "score",
    }


_UNSET: Any = object()


@dataclass(frozen=True, init=False)
class BenchmarkMetric:
    """Keep the declared direction separate from the inferred public value."""

    name: str
    value: float
    unit: str = ""
    display_id: int = 0
    source: str = "benchmark"
    _declared_direction: bool | None = field(default=None, kw_only=True)
    __match_args__ = ("name", "value", "unit", "higher_is_better", "display_id", "source")

    def __init__(
        self, name: str, value: float, unit: str = "", higher_is_better: bool | None = _UNSET,
        display_id: int = 0, source: str = "benchmark", *, _declared_direction: bool | None = None,
    ) -> None:
        # dataclasses.replace forwards init fields, including the original declaration.
        # An explicit public override takes precedence, even None to clear it.
        direction = _declared_direction if higher_is_better is _UNSET else higher_is_better
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "value", value)
        object.__setattr__(self, "unit", unit)
        object.__setattr__(self, "display_id", display_id)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "_declared_direction", direction)

    @property
    def higher_is_better(self) -> bool:
        if self._declared_direction is None:
            return infer_higher_is_better(self.name)
        return self._declared_direction

    @property
    def _explicit(self) -> bool:
        return self._declared_direction is not None

    def to_dict(self) -> dict[str, Any]:
        row = {
            "name": self.name,
            "value": self.value,
            "unit": self.unit,
            "higher_is_better": self.higher_is_better,
            "display_id": self.display_id,
            "source": self.source,
        }
        # Keep the known-metric wire format without promoting a custom guess to evidence.
        if not self._explicit and not _known_leaf(self.name.rsplit(".", 1)[-1].lower()):
            del row["higher_is_better"]
        return row


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def _metric(name: str, row: Mapping[str, Any]) -> BenchmarkMetric:
    if not isinstance(name, str) or not name or name.strip() != name:
        raise ValueError("Invalid metric name")
    if set(row) - {"value", "unit", "source", "higher_is_better", "display_id"}:
        raise ValueError("Unexpected metric fields")
    direction = row.get("higher_is_better")
    if ("higher_is_better" in row and type(direction) is not bool) or "value" not in row:
        raise ValueError("Invalid direction or missing measurement")
    return BenchmarkMetric(name, row["value"], row.get("unit", ""), direction,
                           row.get("display_id", 0), row.get("source", "benchmark"))


def _flatten_numeric_mapping(mapping: Mapping[str, Any], prefix: str = "") -> list[BenchmarkMetric]:
    if not mapping:
        raise ValueError("Empty metric group")
    results = []
    for key, val in mapping.items():
        if not isinstance(key, str) or not key or key.strip() != key:
            raise ValueError("Invalid metric name")
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(val, Mapping):
            if "value" in val:
                results.append(_metric(name, val))
            else:
                results.extend(_flatten_numeric_mapping(val, name))
        else:
            results.append(_metric(name, {"value": val}))
    return results


def parse_benchmark_json(
    data: str | Path | Mapping[str, Any],
) -> list[BenchmarkMetric]:
    """Import generic benchmark metrics from a JSON file path, JSON string, or dict.

    Supports:
    1. Structured UnioDeck list: {"metrics": [{"name": "...", "value": 123.4, ...}]}
    2. Flat key-value JSON: {"cold_boot_ms": 14200, "fps_avg": 119.5}
    3. Nested category JSON: {"cpu": {"single_core": 2800}, "storage": {"seq_read_mbps": 4050}}
    """
    payload: Mapping[str, Any]
    if isinstance(data, Path):
        payload = json.loads(data.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    elif isinstance(data, str):
        stripped = data.strip()
        if stripped.startswith("{"):
            payload = json.loads(stripped, object_pairs_hook=_unique)
        else:
            payload = json.loads(Path(data).read_text(encoding="utf-8"), object_pairs_hook=_unique)
    else:
        payload = data

    if not isinstance(payload, Mapping):
        raise ValueError("Expected benchmark object")
    metadata = {"device_id", "build_tag", "suite_name", "timestamp_ms", "version", "notes"}
    fields = {k: v for k, v in payload.items() if k not in metadata}
    if "metrics" in fields:
        rows = fields["metrics"]
        if len(fields) != 1 or not isinstance(rows, list) or not rows:
            raise ValueError("Invalid metrics envelope")
        parsed = []
        for item in rows:
            if not isinstance(item, Mapping) or "name" not in item:
                raise ValueError("Expected a named metric")
            row = dict(item)
            parsed.append(_metric(row.pop("name"), row))
    else:
        parsed = _flatten_numeric_mapping(fields)
    # Validate the entire batch without dropping malformed rows or coercing types.
    return list(_normalize_metrics_map(parsed).values())


@dataclass(frozen=True)
class MetricDiff:
    """Single-metric cross-version comparison row."""

    name: str
    baseline: float
    candidate: float
    abs_delta: float
    pct_delta: float | None
    unit: str = ""
    higher_is_better: bool = True
    verdict: Verdict = "INCONCLUSIVE"
    reason: str = ""
    display_id: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "baseline": self.baseline,
            "candidate": self.candidate,
            "abs_delta": self.abs_delta,
            "pct_delta": self.pct_delta,
            "unit": self.unit,
            "higher_is_better": self.higher_is_better,
            "verdict": self.verdict,
            "reason": self.reason,
            "display_id": self.display_id,
        }


@dataclass(frozen=True)
class BaselineDiffReport:
    """Complete cross-version baseline comparison report."""

    device_id: str
    baseline_build: str
    candidate_build: str
    verdict: Verdict
    boot_crash_delta: int = 0
    avc_delta: int = 0
    metrics: list[MetricDiff] = field(default_factory=list)
    regressions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    performance_verdict: str = "INCONCLUSIVE"
    baseline_run: dict[str, Any] = field(default_factory=dict)
    candidate_run: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "baseline_build": self.baseline_build,
            "candidate_build": self.candidate_build,
            "performance_verdict": self.performance_verdict,
            "baseline_run": self.baseline_run,
            "candidate_run": self.candidate_run,
            "baseline_run_id": self.baseline_run.get("run_id"),
            "candidate_run_id": self.candidate_run.get("run_id"),
            "verdict": self.verdict,
            "boot_crash_delta": self.boot_crash_delta,
            "avc_delta": self.avc_delta,
            "regressions": list(self.regressions),
            "warnings": list(self.warnings),
            "metrics_diff": [m.to_dict() for m in self.metrics],
        }

    @classmethod
    def from_api_response(cls, payload: Mapping[str, Any]) -> BaselineDiffReport:
        """Build a BaselineDiffReport from GET /api/v1/baselines/diff JSON.

        Prioritizes canonical uniodeckd BaselineDiffReport fields (`metric_name`,
        `baseline_avg`, `candidate_avg`, `abs_delta`, `pct_change`, `polarity`,
        `verdict`, `reason`, `candidate_crash_delta`, `candidate_avc_delta`) while
        retaining backward compatibility with legacy test aliases.
        """
        identity = tuple(payload.get(k, "") for k in ("device_id", "baseline_build", "candidate_build"))
        accepted = diff_ok(payload, *identity)
        payload = checked(dict(payload), accepted, identity)
        raw_metrics = payload.get("metrics_diff")
        if raw_metrics is None:
            raw_metrics = payload.get("metrics", [])
        diffs: list[MetricDiff] = []
        for item in raw_metrics if isinstance(raw_metrics, list) else []:
            if not isinstance(item, Mapping):
                continue
            raw_name = item.get("metric_name")
            if raw_name is None:
                raw_name = item.get("name")
            if raw_name is None:
                raw_name = item.get("metric")
            if raw_name is None or not str(raw_name).strip():
                raise ValueError(f"Baseline metric entry missing metric_name/name: {item!r}")
            name = str(raw_name)

            raw_base = (
                item["baseline_avg"]
                if item.get("baseline_avg") is not None
                else (
                    item["baseline"]
                    if item.get("baseline") is not None
                    else item.get("baseline_value", 0.0)
                )
            )
            raw_cand = (
                item["candidate_avg"]
                if item.get("candidate_avg") is not None
                else (
                    item["candidate"]
                    if item.get("candidate") is not None
                    else item.get("candidate_value", 0.0)
                )
            )
            base_val = float(raw_base)
            cand_val = float(raw_cand)

            raw_abs = (
                item["abs_delta"]
                if item.get("abs_delta") is not None
                else item.get("delta_abs")
            )
            abs_delta = float(raw_abs) if raw_abs is not None else (cand_val - base_val)

            pct_key_present = any(k in item for k in ("pct_change", "pct_delta", "delta_pct"))
            pct_raw = (
                item["pct_change"]
                if "pct_change" in item
                else (item["pct_delta"] if "pct_delta" in item else item.get("delta_pct"))
            )
            if pct_raw is not None:
                pct_val: float | None = float(pct_raw)
            elif not pct_key_present and base_val != 0.0:
                pct_val = ((cand_val - base_val) / abs(base_val)) * 100.0
            else:
                pct_val = None

            polarity_raw = item.get("polarity")
            if polarity_raw is not None:
                pol_norm = str(polarity_raw).strip().lower()
                if pol_norm in ("higher_is_better", "higher"):
                    higher_is_better = True
                elif pol_norm in ("lower_is_better", "lower"):
                    higher_is_better = False
                else:
                    higher_is_better = infer_higher_is_better(name)
            elif "higher_is_better" in item and item["higher_is_better"] is not None:
                higher_is_better = bool(item["higher_is_better"])
            else:
                higher_is_better = infer_higher_is_better(name)

            verdict: Verdict = "PASS" if row_ok(item) else "INCONCLUSIVE"
            if item.get("verdict") in ("WARN", "REGRESSION"):
                verdict = item["verdict"]
            reason = str(item.get("reason") or item.get("detail") or "")
            diffs.append(
                MetricDiff(
                    name=name,
                    baseline=base_val,
                    candidate=cand_val,
                    abs_delta=abs_delta,
                    pct_delta=pct_val,
                    unit=str(item.get("unit", "")),
                    higher_is_better=higher_is_better,
                    verdict=verdict,
                    reason=reason,
                )
            )

        top_verdict: Verdict = "PASS" if accepted else "INCONCLUSIVE"
        if payload.get("verdict") in ("WARN", "REGRESSION"):
            top_verdict = payload["verdict"]

        def side(key: str) -> dict[str, Any]:
            run = payload.get(key + "_run")
            result = dict(run) if isinstance(run, Mapping) else {}
            result.setdefault("run_id", payload.get(key + "_run_id"))
            return result

        raw_crash_delta = (
            payload["candidate_crash_delta"]
            if payload.get("candidate_crash_delta") is not None
            else payload.get("boot_crash_delta", 0)
        )
        raw_avc_delta = (
            payload["candidate_avc_delta"]
            if payload.get("candidate_avc_delta") is not None
            else payload.get("avc_delta", 0)
        )

        return cls(
            device_id=str(payload.get("device_id", "")),
            baseline_build=str(payload.get("baseline_build", "")),
            candidate_build=str(payload.get("candidate_build", "")),
            verdict=top_verdict,
            performance_verdict=str(payload.get("performance_verdict", "INCONCLUSIVE")),
            baseline_run=side("baseline"),
            candidate_run=side("candidate"),
            boot_crash_delta=int(raw_crash_delta),
            avc_delta=int(raw_avc_delta),
            metrics=diffs,
            regressions=[str(x) for x in (payload.get("regressions") or [])],
            warnings=[str(x) for x in (payload.get("warnings") or [])],
        )


def _normalize_metrics_map(
    metrics: Mapping[str, float] | Iterable[BenchmarkMetric],
) -> dict[tuple[str, int], BenchmarkMetric]:
    rows = _flatten_numeric_mapping(metrics) if isinstance(metrics, Mapping) else metrics
    result = {}
    for m in rows:
        if not isinstance(m, BenchmarkMetric) or not isinstance(m.name, str):
            raise ValueError("Expected a named metric")
        # Unicode case conversion can turn non-ASCII characters into valid ASCII.
        raw = m.name.split(".")
        if any(not re.fullmatch(r"[A-Za-z0-9_-]+", part) or part.startswith("-") or part.endswith("-")
               for part in raw):
            raise ValueError("Invalid metric path")
        parts = [part.lower() for part in raw]
        leaf = parts[-1]
        reserved = {"cold_boot_ms", "battery_mv", "soc_pct"}
        if any(part in reserved or part.startswith("fps") for part in parts[:-1]):
            raise ValueError("Ambiguous category path")
        key = (m.name, m.display_id)
        if (not isinstance(m.name, str) or not m.name or m.name.strip() != m.name
                or type(m.display_id) is not int or m.display_id < 0 or key in result
                or not isinstance(m.unit, str) or not isinstance(m.source, str)
                or type(m.higher_is_better) is not bool
                or type(m.value) not in (int, float) or abs(m.value) > 1.7976931348623157e308
                or not math.isfinite(m.value)
                or leaf.startswith("fps") and not m.higher_is_better
                or leaf == "cold_boot_ms" and m.higher_is_better
                or leaf.startswith("fps") and not 0 < m.value <= 1000
                or leaf == "cold_boot_ms" and m.value <= 0
                or leaf == "soc_pct" and not 0 <= m.value <= 100
                or leaf == "battery_mv" and not 2000 <= m.value <= 5500):
            raise ValueError("Invalid metric or duplicate display sample")
        result[key] = m
    paths = {path.lower() for path, _ in result}
    if (len(paths) != len({path for path, _ in result})
            or any(".".join(path.split(".")[:i]) in paths
                   for path in paths for i in range(1, path.count(".") + 1))):
        raise ValueError("Ambiguous metric path")
    return result


def compute_baseline_diff(
    device_id: str,
    baseline_build: str,
    candidate_build: str,
    baseline_metrics: Mapping[str, float] | Iterable[BenchmarkMetric],
    candidate_metrics: Mapping[str, float] | Iterable[BenchmarkMetric],
    *,
    boot_crash_delta: int = 0,
    avc_delta: int = 0,
    regression_threshold_pct: float = 10.0,
    warn_threshold_pct: float = 5.0,
    avc_is_regression: bool = False,
) -> BaselineDiffReport:
    """Compute cross-version baseline diff and PASS/WARN/REGRESSION verdict."""
    try:
        base_map = _normalize_metrics_map(baseline_metrics)
        cand_map = _normalize_metrics_map(candidate_metrics)
    except (ValueError, OverflowError, TypeError, AttributeError):
        base_map, cand_map = {}, {}

    diffs: list[MetricDiff] = []
    regressions: list[str] = []
    warnings: list[str] = []

    crash_valid = type(boot_crash_delta) is int and 0 <= boot_crash_delta < 2**63
    avc_valid = type(avc_delta) is int and 0 <= avc_delta < 2**63
    if crash_valid and boot_crash_delta > 0:
        regressions.append(f"boot_crash_delta=+{boot_crash_delta} (must be 0)")
    if avc_valid and avc_delta > 0:
        msg = f"avc_delta=+{avc_delta}"
        if avc_is_regression:
            regressions.append(msg)
        else:
            warnings.append(msg)

    common_names = sorted(set(base_map.keys()) & set(cand_map.keys()))
    for key in common_names:
        name, display_id = key
        b = base_map[key]
        c = cand_map[key]
        abs_delta = c.value - b.value
        pct_delta = ((abs_delta / abs(b.value)) * 100.0) if b.value != 0.0 else None
        hib = c.higher_is_better if c.source == "benchmark" else b.higher_is_better

        # Positive degradation_pct means candidate got worse than baseline.
        if pct_delta is None:
            degradation_pct = 0.0
        elif hib:
            degradation_pct = -pct_delta
        else:
            degradation_pct = pct_delta

        verdict: Verdict = "PASS"
        reason = "within threshold"
        leaf = name.rsplit(".", 1)[-1].lower()
        known = _known_leaf(leaf)
        if (leaf in {"battery_mv", "soc_pct"} or not (known or b._explicit and c._explicit)
                or b.source != c.source or pct_delta is None or not math.isfinite(pct_delta) or not name.strip()
                or b.unit != c.unit or b.display_id != c.display_id or b.higher_is_better != c.higher_is_better):
            verdict = "INCONCLUSIVE"
            reason = "incompatible metric samples"
        elif degradation_pct > regression_threshold_pct:
            verdict = "REGRESSION"
            reason = f"degraded by {degradation_pct:.2f}% (> {regression_threshold_pct:.1f}%)"
            regressions.append(f"{name} [display {display_id}]: {reason}")
        elif degradation_pct >= warn_threshold_pct:
            verdict = "WARN"
            reason = f"degraded by {degradation_pct:.2f}% (> {warn_threshold_pct:.1f}%)"
            warnings.append(f"{name} [display {display_id}]: {reason}")

        diffs.append(
            MetricDiff(
                name=name, display_id=display_id,
                baseline=b.value,
                candidate=c.value,
                abs_delta=abs_delta,
                pct_delta=pct_delta,
                unit=c.unit or b.unit,
                higher_is_better=hib,
                verdict=verdict,
                reason=reason,
            )
        )

    overall: Verdict = "PASS"
    if (crash_valid and boot_crash_delta > 0) or (avc_valid and avc_is_regression is True and avc_delta > 0):
        overall = "REGRESSION"
    elif (not diffs or base_map.keys() != cand_map.keys() or any(m.verdict == "INCONCLUSIVE" for m in diffs)
          or not 0 < warn_threshold_pct <= regression_threshold_pct < math.inf
          or not crash_valid or not avc_valid or type(avc_is_regression) is not bool):
        overall = "INCONCLUSIVE"
    elif regressions:
        overall = "REGRESSION"
    elif warnings:
        overall = "WARN"

    return BaselineDiffReport(
        device_id=device_id,
        baseline_build=baseline_build,
        candidate_build=candidate_build,
        verdict=overall,
        performance_verdict=overall,
        boot_crash_delta=boot_crash_delta,
        avc_delta=avc_delta,
        metrics=diffs,
        regressions=regressions,
        warnings=warnings,
    )


def format_diff_markdown(report: BaselineDiffReport) -> str:
    """Format a BaselineDiffReport as a GitHub-Flavored Markdown table."""
    lines = [
        f"# Baseline Diff Report ({report.verdict})",
        "",
        f"- **Device**: `{report.device_id}`",
        f"- **Baseline Build**: `{report.baseline_build}`",
        f"- **Candidate Build**: `{report.candidate_build}`",
        f"- **Performance**: {report.performance_verdict}",
        *(f"- **{label} run**: {run.get('run_id')} status={run.get('status', 'unknown')} "
          f"skipped={run.get('skipped', 'unknown')} recovery={run.get('recovery', 'unknown')}"
          for label, run in (("Baseline", report.baseline_run), ("Candidate", report.candidate_run))),
        f"- **Overall Verdict**: **{report.verdict}**",
        f"- **Boot Crash Delta**: `+{report.boot_crash_delta}`",
        f"- **SELinux AVC Delta**: `+{report.avc_delta}`",
        "",
        "| Metric | Baseline | Candidate | Abs Delta | Pct Delta | Verdict | Note |",
        "| :--- | ---: | ---: | ---: | ---: | :---: | :--- |",
    ]

    multi = any(m.display_id != 0 for m in report.metrics)
    for m in report.metrics:
        display = f" (display {m.display_id})" if multi else ""
        unit_suffix = f" {m.unit}" if m.unit else ""
        pct_str = f"{m.pct_delta:+.2f}%" if m.pct_delta is not None else "N/A"
        lines.append(
            f"| `{m.name}`{display} | {m.baseline:.2f}{unit_suffix} | {m.candidate:.2f}{unit_suffix} "
            f"| {m.abs_delta:+.2f}{unit_suffix} | {pct_str} | {m.verdict} | {m.reason} |"
        )

    if report.regressions:
        lines.extend(["", "## Regressions"])
        for item in report.regressions:
            lines.append(f"- {item}")

    if report.warnings:
        lines.extend(["", "## Warnings"])
        for item in report.warnings:
            lines.append(f"- {item}")

    lines.append("")
    return "\n".join(lines)


def format_diff_json(report: BaselineDiffReport, *, indent: int = 2) -> str:
    """Format a BaselineDiffReport as deterministic UTF-8 JSON."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent) + "\n"


def export_diff_report(
    report: BaselineDiffReport,
    output_path: str | Path,
    *,
    fmt: Literal["markdown", "json"] | None = None,
) -> Path:
    """Write a BaselineDiffReport to disk in Markdown or JSON format."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    chosen = fmt
    if chosen is None:
        chosen = "json" if path.suffix.lower() == ".json" else "markdown"
    content = format_diff_json(report) if chosen == "json" else format_diff_markdown(report)
    path.write_text(content, encoding="utf-8")
    return path
