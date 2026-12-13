//! Business evidence checks shared by the CLI, MCP and baseline comparison.
//! Transport success alone never settles an operation.
use crate::{BaselineDiffReport, DiffVerdict, RunRecord, classify_degradation};
use serde_json::{Value, json};

fn valid_id(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.trim().is_empty())
}
fn clean(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|obj| obj.keys().all(|k| !k.starts_with("reported_")))
        && v.get("error").is_none_or(Value::is_null)
        && v.get("truncated").is_none_or(|x| x == false)
}

fn consistent(v: &Value) -> bool {
    clean(v) && v.get("success").is_none_or(|b| b == true) && v.get("ok").is_none_or(|b| b == true)
}
use crate::{MetricSampleRecord, StageTimingRecord};
use sha2::{Digest, Sha256};

/// Integrity and coverage checks, not authentication. Only use with a trusted
/// producer and a protected database. Numeric samples use integer milli-units.
fn digest(v: &Value) -> String {
    let mut v = v.clone();
    v.sort_all_objects();
    hex::encode(Sha256::digest(v.to_string().as_bytes()))
}
fn commitment(v: &Value) -> String {
    digest(&json!([
        v["device_id"],
        v["build_tag"],
        v["suite_name"],
        v["run_id"],
        v["status"],
        v["complete"],
        v["recovery"],
        v["passed"],
        v["failed"],
        v["skipped"],
        v["crash_delta"],
        v["avc_delta"],
        v["simulated"],
        v["steps"],
        v["stage_count"],
        v["metric_count"],
        v["capture"]
    ]))
}
fn capture(
    start: i64,
    end: i64,
    plan: &Value,
    stages: &[StageTimingRecord],
    metrics: &[MetricSampleRecord],
) -> Option<Value> {
    let [s] = stages else { return None };
    let mut rows = std::collections::BTreeMap::new();
    for m in metrics {
        let milli = (m.metric_value * 1000.).round() as i64;
        if milli as f64 / 1000. != m.metric_value
            || rows
                .insert(
                    &m.metric_name,
                    json!([milli, m.wall_ms, m.pts_us, m.display_id]),
                )
                .is_some()
        {
            return None;
        }
    }
    let mut result = json!({"start":start,"end":end,"plan":plan,"stage":[s.boot_index,s.from_state,s.to_state,s.elapsed_ms],"samples":rows});
    if s.from_state == "REGRESSION_START" && s.to_state == "REGRESSION_DONE" {
        result["source"] = "battery-model-in-run-v1".into();
    }
    Some(result)
}
fn coverage_ok(v: &Value) -> Option<()> {
    let c = &v["capture"];
    let start = c["start"].as_i64()?;
    let end = c["end"].as_i64()?;
    let stage = c["stage"].as_array()?;
    let samples = c["samples"].as_object()?;
    let plan = c["plan"].as_array()?;
    let steps = v["steps"].as_array()?;
    if start <= 0
        || end <= start
        || stage.len() != 4
        || stage[0].as_u64().is_none()
        || !(1..=end - start).contains(&stage[3].as_i64()?)
        || v["stage_count"] != 1
        || v["metric_count"] != samples.len()
        || plan.is_empty()
        || plan.len() != steps.len()
        || !v["simulated"].is_boolean()
    {
        return None;
    }
    let telemetry = stage[1] == "REGRESSION_START" && stage[2] == "REGRESSION_DONE";
    let boot = stage[1] == "REBOOTING_WAIT" && stage[2] == "HMOS_ONLINE";
    if !(telemetry
        && v["simulated"] == true
        && c["source"] == "battery-model-in-run-v1"
        && samples.len() == 2
        && samples.contains_key("soc_pct")
        && samples.contains_key("battery_mv")
        || boot && samples.len() == 1 && samples.contains_key("fps_primary"))
    {
        return None;
    }
    for (k, row) in samples {
        let n = row[0].as_i64()?;
        if row.as_array()?.len() != 4
            || !(start..=end).contains(&row[1].as_i64()?)
            || row[2].as_i64()? <= 0
            || row[3] != 0
            || !match k.as_str() {
                "soc_pct" => (0..=100000).contains(&n) && n % 1000 == 0,
                "battery_mv" => (2000000..=5500000).contains(&n) && n % 1000 == 0,
                "fps_primary" => (1..=1000000).contains(&n),
                _ => false,
            }
        {
            return None;
        }
    }
    for (i, (p, r)) in plan.iter().zip(steps).enumerate() {
        if telemetry {
            let fields = p[2].as_object()?;
            if fields.len() != 1 {
                return None;
            }
            let number = |key: &str| {
                let n = fields.get(key)?.as_str()?;
                n.bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| n.parse::<u64>().ok())?
            };
            match p[0].as_str()? {
                "sleep" if number("duration_ms")? <= 30000 => {}
                "assert_telemetry" => {
                    let min = number("min_soc_pct")?;
                    if min > 100 || r["ok"] != (samples["soc_pct"][0].as_u64()? >= min * 1000) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if p.as_array()?.len() != 3
            || !valid_id(&p[0])
            || p[1].as_str().is_none()
            || !p[2].is_object()
            || r["index"] != i
            || r["action"] != p[0]
            || r["name"] != p[1]
        {
            return None;
        }
    }
    if telemetry
        && (samples["soc_pct"][1] != samples["battery_mv"][1]
            || samples["soc_pct"][2] != samples["battery_mv"][2]
            || v.get("duration_ms").is_some_and(|ms| ms != &stage[3]))
    {
        return None;
    }
    if telemetry
        && !plan
            .iter()
            .any(|p| p[0] == "assert_telemetry" && p[2].as_object().is_some_and(|m| !m.is_empty()))
        || boot && !plan.iter().any(|p| p[0] == "cold_boot")
    {
        return None;
    }
    Some(())
}
/// Bind read-back records and the parsed action list to the suite content ID.
pub fn bind_capture(
    v: &mut Value,
    start: i64,
    end: i64,
    plan: Value,
    stages: &[StageTimingRecord],
    metrics: &[MetricSampleRecord],
) {
    v["capture"] = capture(start, end, &plan, stages, metrics).unwrap_or_default();
    if coverage_ok(v).is_none()
        || stages.iter().any(|r| v["run_id"] != r.run_id)
        || metrics.iter().any(|r| v["run_id"] != r.run_id)
    {
        v["complete"] = false.into();
    }
    v["result_sha256"] = commitment(v).into();
}

pub fn run_ok(v: &Value, device: &str, build: &str) -> bool {
    consistent(v)
        && coverage_ok(v).is_some()
        && v["result_sha256"] == commitment(v)
        && valid_id(&v["run_id"])
        && valid_id(&v["suite_name"])
        && !device.trim().is_empty()
        && !build.trim().is_empty()
        && v["device_id"] == device
        && v["build_tag"] == build
        && v["status"] == "pass"
        && v["complete"] == true
        && matches!(v["recovery"].as_str(), Some("verified" | "not_required"))
        && v["passed"].as_u64().is_some_and(|n| n > 0)
        && v["failed"] == 0
        && v["skipped"] == 0
        && v["crash_delta"] == 0
        && v["avc_delta"].as_u64().is_some()
        && v.get("steps").is_none_or(|rows| {
            rows.as_array().is_some_and(|a| {
                v["passed"] == a.len() && a.iter().all(|r| r["ok"] == true && r["skipped"] == false)
            })
        })
}

pub(crate) fn evidence(
    run: &RunRecord,
    stages: &[StageTimingRecord],
    metrics: &[MetricSampleRecord],
) -> Value {
    let mut s: Value = serde_json::from_str(&run.summary_json).unwrap_or_default();
    let complete = consistent(&s)
        && s["complete"] == true
        && s["run_id"] == run.run_id
        && s["device_id"] == run.device_id
        && s["build_tag"] == run.build_tag
        && s["suite_name"] == run.suite_name
        && s["status"] == run.status.as_str()
        && s["crash_delta"] == run.boot_crash_delta
        && s["avc_delta"] == run.avc_delta
        && run.finished_at_ms.is_some_and(|t| t >= run.started_at_ms)
        && coverage_ok(&s).is_some()
        && s["result_sha256"] == commitment(&s)
        && capture(
            run.started_at_ms,
            run.finished_at_ms.unwrap_or_default(),
            &s["capture"]["plan"],
            stages,
            metrics,
        )
        .is_some_and(|c| c == s["capture"])
        && s["steps"].as_array().is_some_and(|rows| {
            let mut counts = [0usize; 3];
            for row in rows {
                match (row["ok"].as_bool(), row["skipped"].as_bool()) {
                    (Some(true), Some(false)) => counts[0] += 1,
                    (Some(false), Some(false)) => counts[1] += 1,
                    (Some(false), Some(true)) => counts[2] += 1,
                    _ => return false,
                }
            }
            s["passed"] == counts[0] && s["failed"] == counts[1] && s["skipped"] == counts[2]
        });
    if !s.is_object() {
        s = json!({})
    }
    s["complete"] = complete.into();
    s["run_id"] = run.run_id.clone().into();
    s["status"] = run.status.as_str().into();
    s
}

fn same(a: f64, b: f64) -> bool {
    a.is_finite() && b.is_finite() && (a - b).abs() <= 1e-8 * a.abs().max(1.)
}
fn valid_change(b: f64, c: f64, p: Option<f64>) -> bool {
    b.abs() > f64::EPSILON && p.is_some_and(|x| same(x, (c - b) / b.abs() * 100.))
}

pub fn diff_ok(v: &Value, device: &str, base: &str, candidate: &str) -> bool {
    consistent(v) && v["verdict"] == "PASS" && measured(v, device, base, candidate)
}

// Shared validation for successful comparisons and reported degradation.
// A daemon may set ok=false precisely because a verified regression occurred.
fn measured(v: &Value, device: &str, base: &str, candidate: &str) -> bool {
    // Aliases are legal only in their own validated projection. Unknown
    // row fields cannot override the canonical sample or verdict.
    let fields = [
        (
            "metrics_diff",
            "metric_name polarity baseline_avg candidate_avg abs_delta pct_change degradation_pct verdict",
        ),
        (
            "stage_diffs",
            "stage_key baseline_ms candidate_ms abs_delta_ms pct_change verdict",
        ),
        (
            "metrics",
            "metric baseline_value candidate_value delta_abs delta_pct verdict",
        ),
    ];
    let expected_ok = v["verdict"] == "PASS";
    let bad_flags = ["ok", "success"]
        .iter()
        .any(|k| v.get(k).is_some_and(|x| x.as_bool() != Some(expected_ok)));
    let bad_rows = fields.iter().any(|(key, allowed)| {
        v[*key].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row.as_object().is_none_or(|obj| {
                    obj.keys()
                        .any(|k| !allowed.split_ascii_whitespace().any(|f| f == k))
                })
            })
        })
    });
    let bad_boot_alias = v.get("cold_boot_ms").is_some_and(|x| {
        *x != json!({
            "baseline": v["baseline_cold_boot_ms"],
            "candidate": v["candidate_cold_boot_ms"],
            "pct_change": v["cold_boot_pct_change"]
        })
    });
    if !clean(v) || bad_flags || bad_rows || bad_boot_alias {
        return false;
    }
    let Ok(r) = serde_json::from_value::<BaselineDiffReport>(v.clone()) else {
        return false;
    };
    let a = &r.baseline_run;
    let b = &r.candidate_run;
    let ([metric], [stage]) = (r.metrics_diff.as_slice(), r.stage_diffs.as_slice()) else {
        return false;
    };
    let mut expected = metric.verdict.max_severity(stage.verdict);
    if r.candidate_avc_delta > r.baseline_avc_delta {
        expected = expected.max_severity(DiffVerdict::Warn)
    }
    expected != DiffVerdict::Inconclusive
        && expected == r.verdict
        && expected == r.performance_verdict
        && counts_match(v)
        && v.get("metrics").is_none_or(|aliases| {
            aliases.as_array().is_some_and(|rows| {
                rows.len() == r.metrics_diff.len()
                    && rows.iter().zip(&r.metrics_diff).all(|(x, m)| {
                        x["metric"] == m.metric_name
                            && x["baseline_value"] == m.baseline_avg
                            && x["candidate_value"] == m.candidate_avg
                            && x["delta_abs"] == m.abs_delta
                            && x["delta_pct"].as_f64() == m.pct_change
                            && x["verdict"] == json!(m.verdict)
                    })
            })
        })
        && v.get("overall_verdict").is_none_or(|x| x == &v["verdict"])
        && r.device_id == device
        && r.baseline_build == base
        && r.candidate_build == candidate
        && r.baseline_run_id != r.candidate_run_id
        && a["run_id"] == r.baseline_run_id
        && b["run_id"] == r.candidate_run_id
        && a["suite_name"] == b["suite_name"]
        && run_ok(a, device, base)
        && run_ok(b, device, candidate)
        && (expected == DiffVerdict::Regression) != r.regressions.is_empty()
        && (expected != DiffVerdict::Pass || r.warnings.is_empty())
        && (expected != DiffVerdict::Warn || !r.warnings.is_empty())
        && r.cold_boot_pct_change == stage.pct_change
        && a["capture"]["stage"][0] == b["capture"]["stage"][0]
        && r.baseline_cold_boot_ms
            .zip(r.candidate_cold_boot_ms)
            .is_some_and(|(x, y)| x > 0. && y > 0. && valid_change(x, y, r.cold_boot_pct_change))
        && a["capture"]["plan"] == b["capture"]["plan"]
        && a["simulated"] == b["simulated"]
        && r.metrics_diff.len() == 1
        && r.stage_diffs.len() == 1
        && r.stage_diffs[0].stage_key == "REBOOTING_WAIT->HMOS_ONLINE"
        && r.metrics_diff[0].metric_name == "fps_primary"
        && r.metrics_diff[0].polarity == crate::MetricPolarity::HigherIsBetter
        && [
            (
                a,
                r.baseline_cold_boot_ms,
                r.stage_diffs[0].baseline_ms,
                r.metrics_diff[0].baseline_avg,
            ),
            (
                b,
                r.candidate_cold_boot_ms,
                r.stage_diffs[0].candidate_ms,
                r.metrics_diff[0].candidate_avg,
            ),
        ]
        .iter()
        .all(|(run, cold, stage, fps)| {
            *cold == Some(*stage)
                && run["capture"]["stage"][3].as_f64() == *cold
                && run["capture"]["samples"]["fps_primary"][0].as_f64()
                    == Some((*fps * 1000.).round())
                && *fps == (*fps * 1000.).round() / 1000.
        })
        && r.metrics_diff.iter().all(|m| {
            !m.metric_name.trim().is_empty()
                && m.verdict == classify_degradation(m.degradation_pct, Default::default())
                && valid_change(m.baseline_avg, m.candidate_avg, m.pct_change)
                && same(m.abs_delta, m.candidate_avg - m.baseline_avg)
                && m.pct_change.is_some_and(|p| {
                    same(
                        m.degradation_pct,
                        match m.polarity {
                            crate::MetricPolarity::LowerIsBetter => p,
                            crate::MetricPolarity::HigherIsBetter => -p,
                            crate::MetricPolarity::ContextOnly => return false,
                        },
                    )
                })
        })
        && r.stage_diffs.iter().all(|m| {
            !m.stage_key.trim().is_empty()
                && m.baseline_ms > 0.
                && m.candidate_ms > 0.
                && m.pct_change
                    .is_some_and(|p| m.verdict == classify_degradation(p, Default::default()))
                && valid_change(m.baseline_ms, m.candidate_ms, m.pct_change)
                && same(m.abs_delta_ms, m.candidate_ms - m.baseline_ms)
        })
}

fn counts_match(v: &Value) -> bool {
    ["baseline", "candidate"].into_iter().all(|side| {
        let run = &v[format!("{side}_run")];
        ["crash_delta", "avc_delta"].into_iter().all(|key| {
            let n = &run[key];
            n.as_i64().is_some_and(|x| x >= 0) && n == &v[format!("{side}_{key}")]
        })
    }) && v
        .get("boot_crash_delta")
        .is_none_or(|x| x == &v["candidate_crash_delta"])
        && v.get("avc_delta")
            .is_none_or(|x| x == &v["candidate_avc_delta"])
}

// SQLite may demote complete when stored samples are missing. The original
// commitment may still corroborate the crash counter, never a measurement.
fn independent_crash(v: &Value, device: &str, build: &str) -> bool {
    let r = &v["candidate_run"];
    if !(v["device_id"] == device
        && v["candidate_build"] == build
        && !device.trim().is_empty()
        && !build.trim().is_empty()
        && r["device_id"] == device
        && r["build_tag"] == build
        && valid_id(&r["run_id"])
        && r["run_id"] == v["candidate_run_id"]
        && r["run_id"] != v["baseline_run_id"]
        && valid_id(&r["suite_name"])
        && r["crash_delta"].as_i64().is_some_and(|n| n > 0)
        && r["crash_delta"] == v["candidate_crash_delta"]
        && v.get("boot_crash_delta")
            .is_none_or(|n| n == &r["crash_delta"])
        && matches!((r["capture"]["start"].as_i64(),r["capture"]["end"].as_i64()),(Some(a),Some(b)) if a>0 && a<b))
    {
        return false;
    }
    if r["result_sha256"] == commitment(r) {
        return true;
    }
    let mut original = r.clone();
    original["complete"] = true.into();
    r["complete"] == false && r["result_sha256"] == commitment(&original)
}

/// Preserve the request identity even on the error path.
pub fn checked_diff(value: Value, device: &str, base: &str, candidate: &str) -> Value {
    let ok = diff_ok(&value, device, base, candidate);
    finish(value, ok, Some((device, base, candidate)))
}

pub fn checked(value: Value, ok: bool) -> Value {
    finish(value, ok, None)
}
fn finish(mut value: Value, ok: bool, request: Option<(&str, &str, &str)>) -> Value {
    if !value.is_object() {
        value = json!({})
    }
    if !ok {
        if request.is_some()
            || value.get("verdict").is_some()
            || value.get("performance_verdict").is_some()
        {
            let (device, base, candidate) = request.unwrap_or(("", "", ""));
            let verified = matches!(value["verdict"].as_str(), Some("REGRESSION" | "WARN"))
                && measured(&value, device, base, candidate);
            if !verified {
                let crash = matches!(
                    value["verdict"].as_str(),
                    Some("REGRESSION" | "PASS" | "WARN")
                ) && independent_crash(&value, device, candidate);
                // Preserve untrusted diagnostics separately, never as effective labels.
                if let Some(old) = value.get("reported_verdicts").cloned() {
                    value["wire_reported_verdicts"] = old;
                }
                value["reported_verdicts"] = json!([
                    value["verdict"],
                    value["performance_verdict"],
                    value["overall_verdict"]
                ]);
                value["performance_verdict"] = json!("INCONCLUSIVE");
                value["verdict"] = json!(if crash { "REGRESSION" } else { "INCONCLUSIVE" });
                if value.get("overall_verdict").is_some() {
                    value["overall_verdict"] = value["verdict"].clone();
                }
                for key in ["metrics_diff", "metrics", "stage_diffs"] {
                    if let Some(rows) = value.get_mut(key).and_then(Value::as_array_mut) {
                        for row in rows.iter_mut().filter(|r| r.is_object()) {
                            if let Some(old) = row.get("reported_verdict").cloned() {
                                row["wire_reported_verdict"] = old;
                            }
                            row["reported_verdict"] = row["verdict"].take();
                            row["verdict"] = json!("INCONCLUSIVE");
                        }
                    }
                }
            }
        }
        if value.get("success").is_some() {
            value["success"] = json!(false)
        }
        if value["overall_verdict"] == "PASS" {
            value["overall_verdict"] = json!("INCONCLUSIVE")
        }
    }
    value["ok"] = json!(ok);
    value
}

/// Validate a single-device DTO, including any redundant nested copy.
/// Snapshot syntax is never evidence of a fresh physical read.
pub fn snapshot_ok(value: &Value, device: &str, takeover: bool) -> bool {
    fn gate(v: &Value) -> bool {
        matches!(
            v.as_str(),
            Some("STANDALONE_IDLE" | "AI_ACTIVE" | "DRAINING_ATOMIC" | "HUMAN_OWNED")
        )
    }
    fn lease(v: &Value) -> bool {
        matches!(
            v["state"].as_str(),
            Some(
                "unlocked"
                    | "held_by_self"
                    | "held_by_other"
                    | "parse_error_fail_closed"
                    | "UNLOCKED"
                    | "UNCLAIMED"
                    | "HELD_BY_SELF"
                    | "HELD_BY_OTHER"
                    | "PARSE_ERROR"
                    | "PARSE_ERROR_FAIL_CLOSED"
            )
        ) && ["holder_id", "device_serial", "source_path", "reason"]
            .iter()
            .all(|k| v[*k].is_null() || v[*k].is_string())
            && v.get("observed_at_ms").is_none_or(Value::is_u64)
    }
    let valid = |v: &Value| {
        consistent(v)
            && v["device_id"] == device
            && v.get("devices").is_none()
            && v.get("external_lease").is_none_or(lease)
            && v.get("gate_state").is_none_or(gate)
            && v.get("lease_state").is_none_or(gate)
            && (if takeover {
                gate(&v["gate_state"]) && lease(&v["external_lease"])
            } else {
                gate(&v["lease_state"])
                    && matches!(
                        v["substate"].as_str(),
                        Some(
                            "UNKNOWN"
                                | "OFFLINE"
                                | "OFFLINE_CHARGING"
                                | "FASTBOOT_BOOTLOADER"
                                | "FASTBOOTD"
                                | "STAGE1_ACM"
                                | "RECOVERY"
                                | "REBOOTING_WAIT"
                                | "HMOS_UNAUTHORIZED"
                                | "HMOS_DEPLOYING"
                                | "HMOS_ONLINE"
                                | "HMOS_USB_ABSENT_WIFI_ONLY"
                                | "ERROR"
                        )
                    )
            })
    };
    valid(value)
        && value.get("device").is_none_or(|nested| {
            !takeover
                && valid(nested)
                && nested["substate"] == value["substate"]
                && nested["lease_state"] == value["lease_state"]
        })
}
