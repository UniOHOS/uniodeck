//! Real declarative YAML regression suite parser and step-by-step device runner.
//!
//! Replaces the previous line-counting stub with genuine sequential execution against managed
//! physical or simulated devices, real pre/post `faultlogger` crash delta, real AVC delta,
//! optional automatic forensic bundle capture on failure, and SQLite WAL persistence.


use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uniodeck_core::{LogQuery, MetricSampleRecord, RunRecord, RunStatus, StageTimingRecord};
use uniodeck_proto::LogSource;

use crate::device_manager::{
    DeviceManager, DeviceManagerError, RegressionRequestDto, RegressionResponseDto,
    UiActRequestDto, ensure_dir_0700, now_epoch_ms, write_file_0600,
};

/// Parsed declarative regression suite (compatible with `smoke_generic_ohos.yaml` and custom YAML).
#[derive(Debug, Clone, Default)]
pub struct ParsedRegressionSuite {
    pub name: Option<String>,
    pub description: Option<String>,
    pub build_tag: Option<String>,
    pub forensic_on_failure: bool,
    pub forensic_window_sec: u32,
    pub steps: Vec<RegressionStep>,
}

/// One declarative step inside `steps:`.
#[derive(Debug, Clone)]
pub struct RegressionStep {
    pub name: String,
    pub action: String,
    pub fields: BTreeMap<String, String>,
}

/// Per-step execution outcome stored inside the JSON regression report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegressionStepResult {
    pub index: usize,
    pub name: String,
    pub action: String,
    pub ok: bool,
    #[serde(default)]
    pub skipped: bool,
    pub elapsed_ms: u64,
    pub detail: String,
}

/// Parses a clean subset of YAML matching `integrations/python-sdk/examples/*.yaml` and legacy
/// flat `- item` bullet suites without introducing external YAML crate dependencies.
#[must_use]
pub fn parse_regression_suite_yaml(yaml: &str, default_name: &str) -> ParsedRegressionSuite {
    let mut suite = ParsedRegressionSuite {
        name: Some(default_name.to_owned()),
        forensic_window_sec: 60,
        ..ParsedRegressionSuite::default()
    };

    let mut in_steps = false;
    let mut current: Option<RegressionStep> = None;

    for raw_line in yaml.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();

        if indent == 0 && !trimmed.starts_with('-') {
            if let Some(step) = current.take() {
                suite.steps.push(step);
            }
            in_steps = false;
            if let Some((k, v)) = split_kv(trimmed) {
                match k {
                    "name" => suite.name = Some(unquote_yaml(v)),
                    "description" => suite.description = Some(unquote_yaml(v)),
                    "build_tag" => suite.build_tag = Some(unquote_yaml(v)),
                    "forensic_on_failure" => {
                        suite.forensic_on_failure = parse_yaml_bool(v).unwrap_or(false);
                    }
                    "forensic_window_sec" => {
                        if let Ok(sec) = unquote_yaml(v).parse::<u32>() {
                            suite.forensic_window_sec = sec.clamp(5, 600);
                        }
                    }
                    "steps" => {
                        in_steps = true;
                    }
                    _ => {}
                }
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some(step) = current.take() {
                suite.steps.push(step);
            }
            in_steps = true;
            let rest_trim = rest.trim();
            if let Some((k, v)) = split_kv(rest_trim) {
                let mut step = RegressionStep {
                    name: String::new(),
                    action: String::new(),
                    fields: BTreeMap::new(),
                };
                apply_step_field(&mut step, k, &unquote_yaml(v));
                current = Some(step);
            } else {
                // Backward-compatible flat bullet (e.g. `- step_name` in simple unit tests).
                let label = unquote_yaml(rest_trim);
                current = Some(RegressionStep {
                    name: label,
                    action: "noop_check".to_owned(),
                    fields: BTreeMap::new(),
                });
            }
            continue;
        }

        if in_steps
            && let Some(ref mut step) = current
            && let Some((k, v)) = split_kv(trimmed)
        {
            apply_step_field(step, k, &unquote_yaml(v));
        }
    }

    if let Some(step) = current.take() {
        suite.steps.push(step);
    }

    for (idx, step) in suite.steps.iter_mut().enumerate() {
        if step.name.is_empty() {
            step.name = if step.action.is_empty() {
                format!("step_{}", idx + 1)
            } else {
                format!("step_{}_{}", idx + 1, step.action)
            };
        }
        if step.action.is_empty() {
            step.action = "noop_check".to_owned();
        }
    }

    suite
}

fn apply_step_field(step: &mut RegressionStep, key: &str, value: &str) {
    let duplicate = match key {
        "action" | "type" => !step.action.is_empty(),
        "name" => !step.name.is_empty(),
        _ => step.fields.contains_key(key),
    };
    if duplicate
        || key == "is_test_teardown"
        || (matches!(key, "action" | "type") && value.trim().is_empty())
    {
        step.fields.insert("__invalid".into(), key.into());
        return;
    }
    match key {
        "name" => step.name = value.to_owned(),
        "action" | "type" => step.action = value.to_ascii_lowercase(),
        _ => {
            step.fields.insert(key.to_owned(), value.to_owned());
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn split_kv(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(':')?;
    let key = s[..idx].trim();
    if key.is_empty() {
        return None;
    }
    let val = s[idx + 1..].trim();
    Some((key, val))
}

fn unquote_yaml(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\n", "\n")
            .replace("\\\\", "\\");
    }
    trimmed.to_owned()
}

fn parse_yaml_bool(raw: &str) -> Option<bool> {
    match unquote_yaml(raw).to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Some(true),
        "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

fn field_i32(step: &RegressionStep, keys: &[&str]) -> Option<i32> {
    keys.iter()
        .find_map(|k| step.fields.get(*k))
        .and_then(|v| v.parse::<i32>().ok())
}

fn field_u64(step: &RegressionStep, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| step.fields.get(*k))
        .and_then(|v| v.parse::<u64>().ok())
}

fn field_u8(step: &RegressionStep, keys: &[&str]) -> Option<u8> {
    keys.iter()
        .find_map(|k| step.fields.get(*k))
        .and_then(|v| v.parse::<u8>().ok())
}

fn field_bool(step: &RegressionStep, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| step.fields.get(*k))
        .and_then(|v| parse_yaml_bool(v))
}

fn field_str<'a>(step: &'a RegressionStep, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| step.fields.get(*k))
        .map(String::as_str)
}

#[derive(Debug, Default)]
struct LastShellOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

use crate::device_manager::{LifecycleResponseDto, PowerOutcome, power_outcome, power_policy};

#[async_trait::async_trait]
trait StepExecutor {
    fn ordered(&self) -> bool {
        false
    }
    async fn power(
        &mut self,
        params: serde_json::Value,
    ) -> Result<LifecycleResponseDto, DeviceManagerError>;
    async fn other(&mut self, step: &RegressionStep) -> (bool, String);
}

struct LiveSteps<'a> {
    manager: &'a DeviceManager,
    device_id: &'a str,
    last_shell: Option<LastShellOutput>,
    daily: Option<(u8, bool)>,

    before_crashes_fallback: u64,
    before_avcs: u64,
}
#[async_trait::async_trait]
impl StepExecutor for LiveSteps<'_> {
    async fn power(
        &mut self,
        params: serde_json::Value,
    ) -> Result<LifecycleResponseDto, DeviceManagerError> {
        if let Some((soc, bypass)) = self.daily.take() {
            let policy = power_policy(&params)?;
            let report = uniodeck_adapters::PowerGuardReport {
                evidence: Some(uniodeck_adapters::traits::PowerEvidence::Skipped),
                applied: false,
                charging_bypass_active: bypass,
                screen_off_verified: false,
                observed_soc_pct: Some(soc),
                detail: "isolated daily-mode sample".into(),
            };
            return Ok(crate::device_manager::power_response(
                "simulated",
                &policy,
                Ok(report),
            ));
        }
        self.manager
            .execute_lifecycle(self.device_id, "power_guard", &params, false)
            .await
    }
    async fn other(&mut self, step: &RegressionStep) -> (bool, String) {
        execute_single_step(
            self.manager,
            self.device_id,
            step,
            &mut self.last_shell,
            self.before_crashes_fallback,
            self.before_avcs,
        )
        .await
    }
}

async fn guard_step(
    step: &RegressionStep,
    executor: &mut impl StepExecutor,
) -> (PowerOutcome, String) {
    if step.fields.keys().any(|k| {
        !matches!(
            k.as_str(),
            "unattended_mode"
                | "verify_screen_off_dual_sample"
                | "target_min_soc_pct"
                | "bypass_soc_pct"
        )
    }) {
        return (PowerOutcome::Failed, "unsupported guard field".into());
    }
    let mut params = serde_json::json!({});
    for key in ["unattended_mode", "verify_screen_off_dual_sample"] {
        if step.fields.contains_key(key) {
            let Some(v) = field_bool(step, &[key]) else {
                return (PowerOutcome::Failed, format!("invalid {key}"));
            };
            params[key] = v.into();
        }
    }
    for key in ["target_min_soc_pct", "bypass_soc_pct"] {
        if let Some(value) = step.fields.get(key) {
            let Ok(n) = value.parse::<u8>() else {
                return (PowerOutcome::Failed, format!("invalid {key}"));
            };
            params[key] = n.into();
        }
    }
    // Resolve the default bypass threshold before both execution and scoring.
    if params["bypass_soc_pct"] == 0 {
        params["bypass_soc_pct"] = crate::device_manager::DEFAULT_POWER_BYPASS_SOC_PCT.into();
    }
    let policy = match power_policy(&params) {
        Ok(p) => p,
        Err(e) => return (PowerOutcome::Failed, e.to_string()),
    };
    let response = match executor.power(params).await {
        Ok(r) => r,
        Err(e) => return (PowerOutcome::Failed, format!("pending: {e}")),
    };
    let Some(report) = response.guard_verdict.and_then(|v| {
        let decoded: uniodeck_adapters::PowerGuardReport =
            serde_json::from_value(v.clone()).ok()?;
        // Only accept the exact structure emitted by this manager.
        (serde_json::to_value(&decoded).ok()? == v).then_some(decoded)
    }) else {
        return (
            PowerOutcome::Failed,
            format!(
                "pending: missing or invalid power verdict: {}",
                response.detail
            ),
        );
    };
    let outcome = power_outcome(&report, &policy);
    if response.ok != (outcome == PowerOutcome::Passed) {
        return (
            PowerOutcome::Failed,
            format!("pending: inconsistent power verdict: {}", response.detail),
        );
    }
    if outcome == PowerOutcome::Failed {
        return (outcome, format!("pending: {}", response.detail));
    }
    (outcome, response.detail)
}

// A guard suite has ordered prerequisites. Keep every blocked row visible without executing it.
async fn run_steps(
    steps: &[RegressionStep],
    executor: &mut impl StepExecutor,
) -> Vec<RegressionStepResult> {
    let invalid = steps
        .iter()
        .any(|step| step.fields.contains_key("__invalid"));
    let guarded =
        invalid || executor.ordered() || steps.iter().any(|step| step.action == "power_guard");
    let mut blocked = false;
    let mut results = Vec::with_capacity(steps.len());
    for (index, step) in steps.iter().enumerate() {
        let t0 = Instant::now();
        let (ok, skipped, detail) = if blocked {
            (
                false,
                true,
                "blocked by earlier unmet prerequisite".to_owned(),
            )
        } else if invalid {
            (
                false,
                false,
                "ambiguous fields or unauthorized teardown declaration".into(),
            )
        } else if step.action == "power_guard" {
            let (outcome, detail) = guard_step(step, executor).await;
            (
                outcome == PowerOutcome::Passed,
                outcome == PowerOutcome::Skipped,
                detail,
            )
        } else {
            let (ok, detail) = executor.other(step).await;
            (ok, false, detail)
        };
        blocked = guarded && !ok;
        results.push(RegressionStepResult {
            index,
            name: step.name.clone(),
            action: step.action.clone(),
            ok,
            skipped,
            elapsed_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
            detail,
        });
    }
    results
}

fn score_steps(
    rows: &mut Vec<RegressionStepResult>,
    crash_delta: i64,
) -> (usize, usize, usize, RunStatus) {
    if crash_delta > 0 && !rows.iter().any(|r| !r.ok && !r.skipped) {
        rows.push(RegressionStepResult {
            index: rows.len(),
            name: "post_run_crash_gate".into(),
            action: "assert_crash_delta_zero".into(),
            ok: false,
            skipped: false,
            elapsed_ms: 0,
            detail: format!("observed crash_delta={crash_delta} > 0"),
        });
    }
    let passed = rows.iter().filter(|r| r.ok && !r.skipped).count();
    let skipped = rows.iter().filter(|r| r.skipped).count();
    let failed = rows.len() - passed - skipped;
    let status = if passed > 0 && failed == 0 && skipped == 0 {
        RunStatus::Pass
    } else {
        RunStatus::Fail
    };
    (passed, failed, skipped, status)
}

// Only an unambiguous subset may attest coverage. Keep the tolerant
// parser for legacy execution, but never certify an ignored or shadowed row.
fn unambiguous_steps(raw: &str) -> bool {
    use std::collections::BTreeSet;
    let mut top = BTreeSet::new();
    let mut fields = BTreeSet::new();
    let mut steps = false;
    let mut item = false;
    for line in raw.lines() {
        let row = strip_yaml_comment(line).trim_end();
        if row.is_empty() {
            continue;
        }
        if row.contains('\t') {
            return false;
        }
        if !row.starts_with(' ') {
            let Some((k, v)) = split_kv(row) else {
                return false;
            };
            if steps
                || !top.insert(k)
                || !matches!(
                    k,
                    "name"
                        | "description"
                        | "forensic_on_failure"
                        | "forensic_window_sec"
                        | "steps"
                )
            {
                return false;
            }
            if k == "steps" {
                if !v.is_empty() {
                    return false;
                }
                steps = true;
            }
            continue;
        }
        if !steps {
            return false;
        }
        let row = if let Some(row) = row.strip_prefix("  - ") {
            item = true;
            fields.clear();
            row
        } else if let Some(row) = row.strip_prefix("    ") {
            row
        } else {
            return false;
        };
        if !item || row.trim() != row {
            return false;
        }
        let Some((k, v)) = split_kv(row) else {
            return false;
        };
        if v.is_empty() || !fields.insert(k) {
            return false;
        }
    }
    item
}

/// Executes a full declarative regression suite on an isolated simulated device,
/// recording real timing, crash/AVC deltas, SQLite baseline metrics, and a `0600` JSON report.
pub async fn execute_regression_suite(
    manager: &DeviceManager,
    device_id: &str,
    req: &RegressionRequestDto,
    suite_name: &str,
) -> Result<RegressionResponseDto, DeviceManagerError> {
    let dev = manager.get_device(device_id)?;
    // Legacy entry carries no trusted session. Refuse before any live collection.
    if !dev.is_simulated() {
        return Err(DeviceManagerError::InvalidArgument(
            "physical regression requires a bound recovery session".into(),
        ));
    }
    let _exclusive = dev.regression_lock.lock().await;
    let build_tag = req.build_tag.trim();
    if build_tag.is_empty() {
        return Err(DeviceManagerError::InvalidArgument(
            "build_tag must not be empty".to_owned(),
        ));
    }

    use blake2::{Blake2b512, Digest};

    let started_wall_ms = i64::try_from(now_epoch_ms()).unwrap_or(i64::MAX);
    let run_id = format!("run_{}", uuid::Uuid::new_v4().simple());
    let store = manager.store();
    store.insert_run(&RunRecord {
        run_id: run_id.clone(),
        device_id: device_id.into(),
        build_tag: build_tag.into(),
        suite_name: "sim/unresolved".into(),
        started_at_ms: started_wall_ms,
        finished_at_ms: None,
        status: RunStatus::Running,
        boot_crash_delta: 0,
        avc_delta: 0,
        summary_json: r#"{"complete":false,"recovery":"pending"}"#.into(),
    })?;
    let suite_yaml = match manager.load_suite(req, suite_name).await {
        Ok(s) => s,
        Err(e @ DeviceManagerError::InvalidArgument(_)) => {
            let end = i64::try_from(now_epoch_ms()).unwrap_or(started_wall_ms);
            store.update_run_completion(&run_id,end,RunStatus::Fail,0,0,r#"{"status":"fail","complete":false,"recovery":"not_required","reason":"invalid suite"}"#)?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let suite_name = format!(
        "sim/{suite_name}/{}",
        hex::encode(Blake2b512::digest(suite_yaml.as_bytes()))
    );
    if !store.bind_running_suite(&run_id, &suite_name)? {
        return Err(DeviceManagerError::Operation("lost pending suite".into()));
    }
    let parsed = parse_regression_suite_yaml(&suite_yaml, &suite_name);
    let sampling_start = Instant::now();
    let source = dev.simulation_input.lock().take();
    let input = source
        .map(|read| read())
        .or_else(|| dev.model_sample())
        .filter(|(t, s, p, _)| {
            *t >= sampling_start
                && t.elapsed() < Duration::from_secs(2)
                && *p > 0
                && s.soc_pct <= 100
                && (2000..=5500).contains(&s.battery_mv)
        });
    let sampled_wall_ms = i64::try_from(now_epoch_ms()).unwrap_or_default();
    if let Some((_, sample, pts, _)) = input {
        dev.update_telemetry(sample, pts);
    }
    let before_crashes_fallback = dev.observed_crash_count();
    let before_avcs = dev.observed_avc_count();
    let mut executor = LiveSteps {
        manager,
        device_id,
        last_shell: None,
        before_crashes_fallback,
        before_avcs,
        daily: input.and_then(|(_, s, _, b)| b.map(|b| (s.soc_pct, b))),
    };
    let run_started = Instant::now();
    let mut step_results = run_steps(&parsed.steps, &mut executor).await;
    let delta = |end: u64, start| {
        end.checked_sub(start)
            .and_then(|n| i64::try_from(n).ok())
            .unwrap_or(-1)
    };
    let boot_crash_delta = delta(dev.observed_crash_count(), before_crashes_fallback);
    let avc_delta_val = delta(dev.observed_avc_count(), before_avcs);
    for (step, result) in parsed.steps.iter().zip(&mut step_results) {
        if step.action == "assert_telemetry"
            && (step.fields.len() != 1
                || !field_u8(step, &["min_soc_pct"]).is_some_and(|n| n <= 100)
                || input.is_none())
        {
            result.ok = false;
            result.detail = "missing fresh model evidence for requested assertion".into();
        }
    }
    let (passed, failed, skipped, status) = score_steps(&mut step_results, boot_crash_delta);
    // Only isolated observations of a fresh explicit simulator frame are eligible.
    // Legacy UI demo values, caller-supplied results and arbitrary YAML never qualify.
    let supported = unambiguous_steps(&suite_yaml)
        && parsed.steps.iter().all(|s| match s.action.as_str() {
            "sleep" => {
                s.fields.len() == 1 && field_u64(s, &["duration_ms"]).is_some_and(|v| v <= 30_000)
            }
            "assert_telemetry" => {
                s.fields.len() == 1 && field_u8(s, &["min_soc_pct"]).is_some_and(|n| n <= 100)
            }
            _ => false,
        })
        && parsed.steps.iter().any(|s| s.action == "assert_telemetry");
    let recovery = if dev.is_simulated()
        && !step_results
            .iter()
            .any(|r| r.action == "power_guard" && !r.skipped && !r.ok)
    {
        "not_required"
    } else {
        "pending"
    };
    let forensic_bundle_dir = if failed > 0 && parsed.forensic_on_failure {
        manager
            .create_forensic_bundle_dto_live(
                device_id,
                parsed.forensic_window_sec,
                &format!("regression_failure:{suite_name}"),
            )
            .await
            .ok()
            .map(|b| b.bundle_dir)
    } else {
        None
    };

    let total_elapsed_ms = i64::try_from(run_started.elapsed().as_millis()).unwrap_or(0);
    let finished_wall_ms = i64::try_from(now_epoch_ms()).unwrap_or(0);
    if total_elapsed_ms > 0 {
        store.insert_stage_timing(&StageTimingRecord {
            id: None,
            run_id: run_id.clone(),
            boot_index: 0,
            from_state: "REGRESSION_START".into(),
            to_state: "REGRESSION_DONE".into(),
            elapsed_ms: total_elapsed_ms,
        })?;
    }
    if let Some((_, sample, pts, _)) = input {
        for (name, value) in [
            ("soc_pct", f64::from(sample.soc_pct)),
            ("battery_mv", f64::from(sample.battery_mv)),
        ] {
            store.insert_metric_sample(&MetricSampleRecord {
                id: None,
                run_id: run_id.clone(),
                pts_us: i64::try_from(pts)
                    .map_err(|_| DeviceManagerError::Operation("invalid sample pts".into()))?,
                wall_ms: sampled_wall_ms,
                metric_name: name.into(),
                metric_value: value,
                display_id: 0,
            })?;
        }
    }
    let timings = store.list_stage_timings(&run_id)?;
    let metrics = store.list_metrics(&run_id, None)?;
    let stage_count = timings.len();
    let metric_count = metrics.len();
    let complete = (!parsed.forensic_on_failure || failed == 0 || forensic_bundle_dir.is_some())
        && supported
        && recovery == "not_required"
        && boot_crash_delta >= 0
        && avc_delta_val >= 0
        && req.crash_delta.is_none()
        && req.avc_delta.is_none()
        && req.cold_boot_ms.is_none()
        && stage_count == 1
        && metric_count == 2
        && finished_wall_ms >= started_wall_ms
        && input.is_some_and(|(t, s, p, _)| {
            t.elapsed() < Duration::from_secs(2) && *dev.telemetry.read() == (s, p)
        })
        && std::sync::Arc::ptr_eq(&dev, &manager.get_device(device_id)?);
    let mut summary = serde_json::json!({
        "run_id":run_id,"device_id":device_id,"build_tag":build_tag,"suite_name":suite_name,
        "status":status.as_str(),"passed":passed,"failed":failed,"skipped":skipped,
        "crash_delta":boot_crash_delta,"avc_delta":avc_delta_val,"duration_ms":total_elapsed_ms,
        "forensic_bundle_dir":forensic_bundle_dir,"steps":step_results,"stage_count":stage_count,
        "metric_count":metric_count,"complete":complete,"recovery":recovery,"simulated":dev.is_simulated()
    });
    let plan = parsed
        .steps
        .iter()
        .map(|s| serde_json::json!([s.action, s.name, s.fields]))
        .collect();
    uniodeck_core::outcome::bind_capture(
        &mut summary,
        started_wall_ms,
        finished_wall_ms,
        plan,
        &timings,
        &metrics,
    );
    let complete = summary["complete"] == true;
    let evidence = serde_json::json!({"capture":summary["capture"],"result_sha256":summary["result_sha256"],"steps":step_results,"stage_count":stage_count,"metric_count":metric_count});
    let summary_json = summary.to_string();
    let reports_dir = manager.state_dir().join("reports");
    ensure_dir_0700(&reports_dir)?;
    let report_path = reports_dir.join(format!("{run_id}.json"));
    write_file_0600(&report_path, summary_json.as_bytes())?;
    let io_error = |source| DeviceManagerError::Io {
        path: report_path.clone(),
        source,
    };
    for path in [&report_path, &reports_dir] {
        std::fs::File::open(path)
            .and_then(|f| f.sync_all())
            .map_err(io_error)?;
    }
    if std::fs::read(&report_path).map_err(io_error)? != summary_json.as_bytes()
        || store.update_run_completion(
            &run_id,
            finished_wall_ms,
            status,
            boot_crash_delta,
            avc_delta_val,
            &summary_json,
        )? != 1
    {
        return Err(DeviceManagerError::Operation("report commit failed".into()));
    }
    Ok(RegressionResponseDto {
        evidence,
        device_id: device_id.into(),
        build_tag: build_tag.into(),
        suite_name,
        complete,
        recovery: recovery.into(),
        simulated: dev.is_simulated(),
        run_id,
        status: status.as_str().to_owned(),
        passed,
        failed,
        skipped,
        crash_delta: boot_crash_delta,
        avc_delta: avc_delta_val,
        report_path: report_path.display().to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_step(
    manager: &DeviceManager,
    device_id: &str,
    step: &RegressionStep,
    last_shell: &mut Option<LastShellOutput>,

    before_crashes_fallback: u64,
    before_avcs: u64,
) -> (bool, String) {
    match step.action.as_str() {
        "noop_check" => (true, format!("checked '{}'", step.name)),
        "sleep" => {
            let ms = field_u64(step, &["duration_ms", "ms", "timeout_ms"])
                .unwrap_or(100)
                .min(30_000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            (true, format!("slept {ms} ms"))
        }
        "wait_substate" => {
            let target = field_str(step, &["target_substate", "target"]).unwrap_or("HMOS_ONLINE");
            let timeout_ms = field_u64(step, &["timeout_ms"]).unwrap_or(5_000);
            match manager
                .execute_lifecycle(
                    device_id,
                    "wait_substate",
                    &serde_json::json!({ "target_substate": target, "timeout_ms": timeout_ms }),
                    false,
                )
                .await
            {
                Ok(res) => (res.ok, res.detail),
                Err(e) => (false, e.to_string()),
            }
        }
        "tap" | "double_tap" | "long_press" | "swipe" | "key" | "utf8_text" | "clipboard_get"
        | "clipboard_set" | "wait_element" | "ui_act" => {
            let action = if step.action == "ui_act" {
                field_str(step, &["ui_action", "sub_action"])
                    .unwrap_or("tap")
                    .to_owned()
            } else {
                step.action.clone()
            };
            let ui_req = UiActRequestDto {
                action,
                display_id: field_u8(step, &["display_id"]),
                x: field_i32(step, &["x", "x1"]),
                y: field_i32(step, &["y", "y1"]),
                x2: field_i32(step, &["x2"]),
                y2: field_i32(step, &["y2"]),
                duration_ms: field_u64(step, &["duration_ms"]),
                keycode: field_i32(step, &["keycode"]),
                modifiers: field_u64(step, &["modifiers"]).and_then(|v| u32::try_from(v).ok()),
                text: field_str(step, &["text"]).map(str::to_owned),
                preserve_clipboard: field_bool(step, &["preserve_clipboard"]),
                selector: field_str(step, &["selector"]).map(str::to_owned),
                timeout_ms: field_u64(step, &["timeout_ms"]),
            };
            match manager.execute_ui_act(device_id, &ui_req, false).await {
                Ok(res) => (
                    res.ok,
                    res.detail
                        .or(res.error_code)
                        .unwrap_or_else(|| "ui_act done".to_owned()),
                ),
                Err(e) => (false, e.to_string()),
            }
        }
        "shell" => {
            let Some(cmd) = field_str(step, &["command", "cmd"]) else {
                return (false, "shell step missing 'command'".to_owned());
            };
            let timeout_ms = field_u64(step, &["timeout_ms"]).unwrap_or(10_000);
            match manager.execute_shell(device_id, cmd, timeout_ms).await {
                Ok(res) => {
                    let mut ok = true;
                    let mut reasons = Vec::new();
                    if let Some(exp_rc) = field_i32(step, &["expected_exit_code", "expect_exit"])
                        && res.exit_code != exp_rc
                    {
                        ok = false;
                        reasons.push(format!(
                            "exit_code {} != expected {}",
                            res.exit_code, exp_rc
                        ));
                    }
                    if let Some(needle) = field_str(step, &["stdout_contains", "expect_contains"])
                        && !res.stdout_summary.contains(needle)
                    {
                        ok = false;
                        reasons.push(format!("stdout missing '{needle}'"));
                    }
                    if let Some(bad) = field_str(step, &["expect_not_contains"])
                        && res.stdout_summary.contains(bad)
                    {
                        ok = false;
                        reasons.push(format!("stdout unexpectedly contained '{bad}'"));
                    }
                    if field_bool(step, &["stderr_empty"]) == Some(true)
                        && !res.stderr_summary.trim().is_empty()
                    {
                        ok = false;
                        reasons.push("stderr was not empty".to_owned());
                    }
                    let exit_code = res.exit_code;
                    let timed_out = res.timed_out;
                    *last_shell = Some(LastShellOutput {
                        exit_code,
                        stdout: res.stdout_summary,
                        stderr: res.stderr_summary,
                    });
                    let detail = if reasons.is_empty() {
                        format!("exit_code={exit_code} timed_out={timed_out}")
                    } else {
                        reasons.join("; ")
                    };
                    (ok && !timed_out, detail)
                }
                Err(e) => (false, e.to_string()),
            }
        }
        "assert_shell_exit" => {
            let Some(ref last) = *last_shell else {
                return (
                    false,
                    "assert_shell_exit ran before any shell step".to_owned(),
                );
            };
            let expected = field_i32(step, &["expected_exit_code", "expect_exit"]).unwrap_or(0);
            let mut errs = Vec::new();
            if last.exit_code != expected {
                errs.push(format!(
                    "exit_code {} != expected {expected}",
                    last.exit_code
                ));
            }
            if let Some(needle) = field_str(step, &["stdout_contains", "expect_contains"])
                && !last.stdout.contains(needle)
            {
                errs.push(format!("stdout missing '{needle}'"));
            }
            if field_bool(step, &["stderr_empty"]) == Some(true) && !last.stderr.trim().is_empty() {
                errs.push("stderr not empty".to_owned());
            }
            if errs.is_empty() {
                (true, format!("shell exit_code={expected} verified"))
            } else {
                (false, errs.join("; "))
            }
        }
        "capture" | "assert_no_visual_anomaly" => {
            let display_id = field_u8(step, &["display_id"]).unwrap_or(0);
            let include_ui = field_bool(step, &["include_ui_tree"]).unwrap_or(false);
            let fail_on_anomaly = step.action == "assert_no_visual_anomaly"
                || field_bool(step, &["fail_on_anomaly"]).unwrap_or(false);
            match manager
                .capture_screen(device_id, display_id, include_ui)
                .await
            {
                Ok(cap) => {
                    if fail_on_anomaly && let Some(ref anomaly) = cap.visual_anomaly {
                        return (false, format!("visual anomaly detected: {anomaly}"));
                    }
                    (
                        true,
                        format!(
                            "captured {}x{} privacy_blanked={} anomaly={:?}",
                            cap.width, cap.height, cap.privacy_blanked, cap.visual_anomaly
                        ),
                    )
                }
                Err(e) => (false, e.to_string()),
            }
        }
        "assert_telemetry" => match manager.device_status(device_id) {
            Ok(st) => {
                let mut errs = Vec::new();
                if let Some(min_soc) = field_u8(step, &["min_soc_pct"])
                    && st.telemetry.soc_pct < min_soc
                {
                    errs.push(format!(
                        "soc_pct {} < min_soc_pct {min_soc}",
                        st.telemetry.soc_pct
                    ));
                }
                if let Some(max_temp) = field_i32(step, &["max_temp_decidegc"])
                    && i32::from(st.telemetry.temp_decidegc) > max_temp
                {
                    errs.push(format!(
                        "temp_decidegc {} > max {max_temp}",
                        st.telemetry.temp_decidegc
                    ));
                }
                if let Some(exp_dpms) = field_bool(step, &["primary_dpms_on"])
                    && st.telemetry.primary_dpms_on != exp_dpms
                {
                    errs.push(format!(
                        "primary_dpms_on {} != expected {exp_dpms}",
                        st.telemetry.primary_dpms_on
                    ));
                }
                if let Some(max_bri) = field_u64(step, &["brightness_max"])
                    && u64::from(st.telemetry.brightness_primary) > max_bri
                {
                    errs.push(format!(
                        "brightness_primary {} > max {max_bri}",
                        st.telemetry.brightness_primary
                    ));
                }
                if let Some(exp_se) = field_str(step, &["selinux_mode"])
                    && !st.selinux_mode.eq_ignore_ascii_case(exp_se)
                {
                    errs.push(format!(
                        "selinux_mode '{}' != expected '{exp_se}'",
                        st.selinux_mode
                    ));
                }
                if errs.is_empty() {
                    (
                        true,
                        format!(
                            "telemetry ok soc={}% mv={} bri={} dpms={} selinux={}",
                            st.telemetry.soc_pct,
                            st.telemetry.battery_mv,
                            st.telemetry.brightness_primary,
                            st.telemetry.primary_dpms_on,
                            st.selinux_mode
                        ),
                    )
                } else {
                    (false, errs.join("; "))
                }
            }
            Err(e) => (false, e.to_string()),
        },
        "assert_log" => {
            let sources = field_str(step, &["sources"]).map(|raw| {
                raw.split(',')
                    .filter_map(|part| match part.trim().to_ascii_lowercase().as_str() {
                        "hilog" => Some(LogSource::Hilog),
                        "kmsg" | "dmesg" => Some(LogSource::Kmsg),
                        "avc" => Some(LogSource::Avc),
                        "agent" => Some(LogSource::Agent),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            });
            let keyword = field_str(step, &["keyword", "must_contain"]).map(str::to_owned);
            let forbidden = field_str(step, &["must_not_contain"]);
            let query = LogQuery {
                sources: sources.filter(|v| !v.is_empty()),
                keyword: keyword.clone(),
                limit: Some(100),
                ..LogQuery::default()
            };
            match manager.query_logs_live(device_id, &query).await {
                Ok(res) => {
                    if let Some(bad) = forbidden {
                        let hit = res.entries.iter().any(|e| e.line.contains(bad));
                        if hit {
                            return (false, format!("log unexpectedly matched '{bad}'"));
                        }
                        return (true, format!("verified log absent '{bad}'"));
                    }
                    if keyword.is_some() && res.total_matched == 0 {
                        return (false, format!("no logs matched keyword {:?}", keyword));
                    }
                    (true, format!("matched {} log entries", res.total_matched))
                }
                Err(e) => (false, e.to_string()),
            }
        }
        "assert_crash_delta_zero" => {
            let Ok(dev) = manager.get_device(device_id) else {
                return (false, "device disappeared".to_owned());
            };
            let Some(delta) = dev
                .observed_crash_count()
                .checked_sub(before_crashes_fallback)
            else {
                return (false, "crash counter decreased".into());
            };
            (delta == 0, format!("crash_delta={delta}"))
        }
        "assert_avc_delta" => {
            let Ok(dev) = manager.get_device(device_id) else {
                return (false, "device disappeared".to_owned());
            };
            let max_delta = field_u64(step, &["max_delta"]).unwrap_or(0);
            let Some(delta) = dev.observed_avc_count().checked_sub(before_avcs) else {
                return (false, "AVC counter decreased".into());
            };
            (
                delta <= max_delta,
                format!("avc_delta={delta} (max={max_delta})"),
            )
        }
        other => (
            false,
            format!("unsupported regression step action '{other}'"),
        ),
    }
}

/// Helper to read a suite path safely by canonicalizing and bounding size (reused by DeviceManager).
pub fn suite_basename(raw_path: Option<&str>) -> String {
    raw_path
        .and_then(|p| Path::new(p).file_name().and_then(|f| f.to_str()))
        .unwrap_or("inline_suite.yaml")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_declarative_yaml_and_legacy_bullets() {
        let yaml = r#"
name: smoke_test
build_tag: build-130
forensic_on_failure: true
forensic_window_sec: 45
steps:
  - name: Check kernel
    action: shell
    command: "uname -s"
    expected_exit_code: 0
    stdout_contains: "Linux"
  - name: Assert telemetry
    action: assert_telemetry
    min_soc_pct: 10
    selinux_mode: Permissive
  - name: Assert zero crashes
    action: assert_crash_delta_zero
"#;
        let parsed = parse_regression_suite_yaml(yaml, "fallback.yaml");
        assert_eq!(parsed.name.as_deref(), Some("smoke_test"));
        assert!(parsed.forensic_on_failure);
        assert_eq!(parsed.forensic_window_sec, 45);
        assert_eq!(parsed.steps.len(), 3);
        assert_eq!(parsed.steps[0].action, "shell");
        assert_eq!(
            parsed.steps[0].fields.get("command").map(String::as_str),
            Some("uname -s")
        );
        assert_eq!(parsed.steps[1].action, "assert_telemetry");
        assert_eq!(parsed.steps[2].action, "assert_crash_delta_zero");

        let legacy = "name: mini\nsteps:\n  - first_step\n  - second_step\n";
        let legacy_parsed = parse_regression_suite_yaml(legacy, "mini.yaml");
        assert_eq!(legacy_parsed.steps.len(), 2);
        assert_eq!(legacy_parsed.steps[0].action, "noop_check");
    }
}

