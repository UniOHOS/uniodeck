"""Conservative checks for daemon results. Keep execution and recovery distinct."""

from math import isclose, isfinite
from typing import Any, Mapping


def _identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _consistent(value: Mapping[str, Any]) -> bool:
    return (not any(str(k).startswith("reported_") for k in value) and value.get("success", True) is True and value.get("ok", True) is True and value.get("truncated", False) is False
            and value.get("error") is None)


_FIELDS = "device_id build_tag suite_name run_id status complete recovery passed failed skipped crash_delta avc_delta simulated steps stage_count metric_count capture".split()


def _digest(v: Mapping[str, Any]) -> str:
    import hashlib
    import json
    payload = json.dumps([v[k] for k in _FIELDS], ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def _coverage(v: Mapping[str, Any]) -> bool:
    try:
        if _digest(v) != v["result_sha256"] or type(v["simulated"]) is not bool:
            return False
        c = v["capture"]
        start, end, plan, samples = (c[k] for k in ("start", "end", "plan", "samples"))
        idx, before, after, duration = c["stage"]
        counts = v["stage_count"], v["metric_count"]
        if not all(type(n) is int and 0 <= n < 2**63 for n in (idx, start, end, duration, *counts)):
            return False
        if not (0 < start < end and 0 < duration <= end-start and counts == (1, len(samples))):
            return False
        if not isinstance(plan, list) or not plan or len(plan) != len(v["steps"]):
            return False
        for i, ((action, name, params), row) in enumerate(zip(plan, v["steps"])):
            if not _identifier(action) or not isinstance(name, str) or not isinstance(params, dict):
                return False
            if type(row["index"]) is not int or (i, action, name) != (row["index"], row["action"], row["name"]):
                return False
        if (before, after) == ("REGRESSION_START", "REGRESSION_DONE"):
            if c.get("source") != "battery-model-in-run-v1" or not v["simulated"] or set(samples) != {"soc_pct", "battery_mv"}:
                return False
            if samples["soc_pct"][1:] != samples["battery_mv"][1:] or v.get("duration_ms",duration) != duration:
                return False
            for (action, _, fields), row in zip(plan, v["steps"]):
                if len(fields) != 1:
                    return False
                key, raw = next(iter(fields.items()))
                if not isinstance(raw, str) or not raw.isascii() or not raw.isdecimal():
                    return False
                if (action, key) == ("sleep", "duration_ms") and int(raw) <= 30000:
                    continue
                if ((action, key) != ("assert_telemetry", "min_soc_pct") or int(raw) > 100
                        or row["ok"] is not (samples["soc_pct"][0] >= int(raw)*1000)):
                    return False
            if not any(x[0] == "assert_telemetry" and x[2] for x in plan):
                return False
        elif (before, after) != ("REBOOTING_WAIT", "HMOS_ONLINE") or set(samples) != {"fps_primary"} or not any(x[0] == "cold_boot" for x in plan):
            return False
        for key, (milli, wall, pts, display) in samples.items():
            if not all(type(n) is int and 0 <= n < 2**63 for n in (milli, wall, pts, display)):
                return False
            if display or pts <= 0 or not start <= wall <= end:
                return False
            if key == "fps_primary":
                if not 0 < milli <= 1000000:
                    return False
            elif milli % 1000 or not (milli <= 100000 if key == "soc_pct" else 2000000 <= milli <= 5500000):
                return False
        return True
    except (TypeError, KeyError, ValueError, IndexError, AttributeError, OverflowError):
        return False


def run_ok(value: Any, device: str, build: str) -> bool:
    if not isinstance(value, Mapping) or not _consistent(value) or not _coverage(value):
        return False
    if not all(_identifier(x) for x in (device, build, value.get("run_id"), value.get("suite_name"))):
        return False
    for key in ("passed", "failed", "skipped", "crash_delta", "avc_delta"):
        if type(value.get(key)) is not int or not 0 <= value[key] < 2**63:
            return False
    if "steps" in value:
        rows = value["steps"]
        if not isinstance(rows, list) or len(rows) != value["passed"] or not all(
            isinstance(r, Mapping) and r.get("ok") is True and r.get("skipped") is False for r in rows
        ):
            return False
    return (value.get("device_id") == device and value.get("build_tag") == build
            and value.get("status") == "pass" and value.get("complete") is True
            and value.get("recovery") in ("verified", "not_required")
            and value["passed"] > 0 and value["failed"] == value["skipped"] == value["crash_delta"] == 0)


def _number(x: Any) -> bool:
    return type(x) in (int, float) and abs(x) <= 1.7976931348623157e308 and isfinite(x)


def _same(x: Any, y: float) -> bool:
    return _number(x) and isclose(x, y, rel_tol=1e-8, abs_tol=1e-8)


def _change(a: Any, b: Any, p: Any) -> bool:
    return (_number(a) and _number(b) and abs(a) > 2**-52 and _same(p, (b-a)/abs(a)*100))


def _label(degradation: float) -> str:
    return "REGRESSION" if degradation > 10 else "WARN" if degradation >= 5 else "PASS"


def row_ok(row: Any, stage: bool = False) -> bool:
    return _valid_row(row, stage) and row["verdict"] == "PASS"


def _valid_row(row: Any, stage: bool) -> bool:
    if not isinstance(row, Mapping):
        return False
    if not _identifier(row.get("stage_key" if stage else "metric_name")):
        return False
    a = row.get("baseline_ms" if stage else "baseline_avg")
    b = row.get("candidate_ms" if stage else "candidate_avg")
    p = row.get("pct_change")
    if not _change(a, b, p) or not _same(row.get("abs_delta_ms" if stage else "abs_delta"), b-a):
        return False
    if stage:
        return a > 0 and b > 0 and row.get("verdict") == _label(p)
    polarity = row.get("polarity")
    return (polarity in ("higher_is_better", "lower_is_better")
            and _same(row.get("degradation_pct"), -p if polarity == "higher_is_better" else p)
            and row.get("verdict") == _label(row["degradation_pct"]))


def diff_ok(v: Mapping[str, Any], device: str, base: str, candidate: str) -> bool:
    return _consistent(v) and v.get("verdict") == "PASS" and _measured(v,device,base,candidate)


def _measured(v: Mapping[str, Any], device: str, base: str, candidate: str) -> bool:
    label = v.get("verdict")
    if (v.get("truncated", False) is not False or v.get("error") is not None
            or any(str(k).startswith("reported_") for k in v)
            or any(k in v and v[k] is not (label == "PASS") for k in ("ok", "success"))):
        return False
    if "cold_boot_ms" in v:
        boot = v["cold_boot_ms"]
        if (not isinstance(boot, Mapping) or set(boot) != {"baseline","candidate","pct_change"}
                or not all(_number(x) for x in boot.values())
                or boot != dict(baseline=v.get("baseline_cold_boot_ms"), candidate=v.get("candidate_cold_boot_ms"),
                                pct_change=v.get("cold_boot_pct_change"))):
            return False
    for key, fields in (
        ("metrics_diff", "metric_name polarity baseline_avg candidate_avg abs_delta pct_change degradation_pct verdict"),
        ("stage_diffs", "stage_key baseline_ms candidate_ms abs_delta_ms pct_change verdict"),
        ("metrics", "metric baseline_value candidate_value delta_abs delta_pct verdict"),
    ):
        rows = v.get(key, [])
        if not isinstance(rows, list) or any(not isinstance(r, Mapping) or set(r) - set(fields.split()) for r in rows):
            return False
    if (label not in ("PASS","WARN","REGRESSION") or v.get("overall_verdict",label) != label
            or v.get("performance_verdict") != label
            or not all(isinstance(v.get(k),list) and all(isinstance(t,str) for t in v[k])
                       for k in ("regressions","warnings"))
            or bool(v["regressions"]) != (label == "REGRESSION")
            or label == "WARN" and not v["warnings"] or label == "PASS" and v["warnings"]):
        return False
    for alias, field in (("boot_crash_delta","candidate_crash_delta"), ("avc_delta","candidate_avc_delta")):
        if alias in v and (type(v[alias]) is not int or v[alias] != v.get(field)):
            return False
    if v.get("device_id") != device or v.get("baseline_run_id") == v.get("candidate_run_id"):
        return False
    for side, build in (("baseline", base), ("candidate", candidate)):
        run = v.get(side + "_run")
        if not run_ok(run, device, build) or v.get(side + "_build") != build:
            return False
        if run["run_id"] != v.get(side + "_run_id"):
            return False
        for key in ("crash_delta", "avc_delta"):
            n = v.get(side + "_" + key)
            if type(n) is not int or n != run[key]:
                return False
    a, b, pct = (v.get(k) for k in ("baseline_cold_boot_ms", "candidate_cold_boot_ms", "cold_boot_pct_change"))
    if not _change(a, b, pct) or min(a, b) <= 0:
        return False
    for key in ("metrics_diff", "stage_diffs"):
        rows = v.get(key)
        if not isinstance(rows, list) or not rows or not all(_valid_row(r, key == "stage_diffs") for r in rows):
            return False
    if len(v["metrics_diff"]) != 1 or len(v["stage_diffs"]) != 1:
        return False
    metric, stage = v["metrics_diff"][0], v["stage_diffs"][0]
    if pct != stage["pct_change"] or v["baseline_run"]["capture"]["stage"][0] != v["candidate_run"]["capture"]["stage"][0]:
        return False
    if metric["metric_name"] != "fps_primary" or metric.get("polarity") != "higher_is_better" or stage["stage_key"] != "REBOOTING_WAIT->HMOS_ONLINE":
        return False
    if v["baseline_run"]["simulated"] != v["candidate_run"]["simulated"] or v["baseline_run"]["capture"]["plan"] != v["candidate_run"]["capture"]["plan"]:
        return False
    for side in ("baseline", "candidate"):
        capture = v[side+"_run"]["capture"]
        if not capture["stage"][3] == stage[side+"_ms"] == v[side+"_cold_boot_ms"]:
            return False
        if capture["samples"].get("fps_primary", [None])[0] != round(metric[side+"_avg"]*1000) or metric[side+"_avg"] != capture["samples"]["fps_primary"][0]/1000:
            return False
    if "metrics" in v:
        aliases = v["metrics"]
        if not isinstance(aliases, list) or len(aliases) != len(v["metrics_diff"]):
            return False
        for alias, row in zip(aliases, v["metrics_diff"]):
            if (not isinstance(alias, Mapping) or alias.get("metric") != row["metric_name"]
                    or alias.get("verdict") != row["verdict"]
                    or not all(_number(alias.get(k)) for k in ("baseline_value","candidate_value","delta_abs","delta_pct")) or alias.get("baseline_value") != row["baseline_avg"]
                    or alias.get("candidate_value") != row["candidate_avg"]
                    or alias.get("delta_abs") != row["abs_delta"] or alias.get("delta_pct") != row["pct_change"]):
                return False
    expected = max(metric["degradation_pct"],pct,5 if v["candidate_avc_delta"]>v["baseline_avc_delta"] else 0)
    return v["baseline_run"]["suite_name"] == v["candidate_run"]["suite_name"] and label == _label(expected)


def _independent_crash(v: Mapping[str, Any], device: str, build: str) -> bool:
    try:
        r = v["candidate_run"]
        n, start, end = r["crash_delta"], r["capture"]["start"], r["capture"]["end"]
        if not (all(_identifier(k) for k in (device,build,r["run_id"],r["suite_name"]))
                and r["device_id"] == v["device_id"] == device
                and r["build_tag"] == v["candidate_build"] == build
                and r["run_id"] == v["candidate_run_id"] != v.get("baseline_run_id")
                and all(type(i) is int and 0 < i < 2**63 for i in (n,start,end,v["candidate_crash_delta"],v.get("boot_crash_delta",n)))
                and start < end and n == v["candidate_crash_delta"] == v.get("boot_crash_delta",n)):
            return False
        # Store evidence may demote completeness if a sample disappeared.
        return (r["result_sha256"] == _digest(r) or r["complete"] is False
                and r["result_sha256"] == _digest(dict(r,complete=True)))
    except (TypeError, KeyError, ValueError, IndexError, OverflowError):
        return False


def checked(value: dict[str, Any], ok: bool,
            request: tuple[str,str,str] | None = None) -> dict[str, Any]:
    if not ok:
        if request is not None or "verdict" in value or "performance_verdict" in value:
            device,base,candidate = request or ("","","")
            if not (value.get("verdict") in ("REGRESSION","WARN") and _measured(value,device,base,candidate)):
                crash = value.get("verdict") in ("PASS","WARN","REGRESSION") and _independent_crash(value,device,candidate)
                if "reported_verdicts" in value:
                    value["wire_reported_verdicts"] = value["reported_verdicts"]
                value["reported_verdicts"] = [value.get(k) for k in ("verdict","performance_verdict","overall_verdict")]
                value["performance_verdict"] = "INCONCLUSIVE"
                value["verdict"] = "REGRESSION" if crash else "INCONCLUSIVE"
                if "overall_verdict" in value:
                    value["overall_verdict"] = value["verdict"]
                for key in ("metrics_diff","metrics","stage_diffs"):
                    if isinstance(value.get(key),list):
                        value[key] = [dict(row, reported_verdict=row.get("verdict"), verdict="INCONCLUSIVE",
                                          **({"wire_reported_verdict":row["reported_verdict"]} if "reported_verdict" in row else {}))
                                      if isinstance(row,Mapping) else row for row in value[key]]
        if "success" in value:
            value["success"] = False
        if value.get("overall_verdict") == "PASS":
            value["overall_verdict"] = "INCONCLUSIVE"
    value["ok"] = ok
    return value
