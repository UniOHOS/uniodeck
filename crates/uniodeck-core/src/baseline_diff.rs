//! Cross-version baseline regression diff engine backed by [`SqliteStore`].
//!
//! Verdict rules:
//! - `REGRESSION`: cold-boot degradation `> 10%`, `boot_crash_delta > 0`, or any tracked metric
//!   degrading beyond `> 10%` in its unfavourable direction.
//! - `WARN`: mild degradation in `[5%..=10%]` (or newly increased SELinux AVC delta).
//! - `PASS`: both runs verified, all degradations below 5% and zero new crashes.
//! - `INCONCLUSIVE`: insufficient comparable evidence or unresolved execution/recovery.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sqlite_store::{
    MetricSampleRecord, RunRecord, SqliteStore, SqliteStoreError, StageTimingRecord,
};

/// Default threshold above which degradation is classified as `WARN` (`5.0%`).
pub const DEFAULT_WARN_DEGRADATION_PCT: f64 = 5.0;

/// Default threshold above which degradation is classified as `REGRESSION` (`10.0%`).
pub const DEFAULT_REGRESSION_DEGRADATION_PCT: f64 = 10.0;

/// Errors returned by [`diff_builds`].
#[derive(Debug, Error)]
pub enum BaselineDiffError {
    #[error("SQLite query failed: {0}")]
    Store(#[from] SqliteStoreError),

    #[error("no baseline run found for device '{device_id}' build '{build_tag}'")]
    BaselineNotFound {
        device_id: String,
        build_tag: String,
    },

    #[error("no candidate run found for device '{device_id}' build '{build_tag}'")]
    CandidateNotFound {
        device_id: String,
        build_tag: String,
    },
}

/// Inconclusive blocks acceptance when evidence is missing or inconsistent.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiffVerdict {
    Pass,
    Warn,
    Regression,
    #[default]
    Inconclusive,
}

impl DiffVerdict {
    /// Combines two verdicts, returning the more severe outcome.
    #[must_use]
    pub const fn max_severity(self, other: Self) -> Self {
        match (self, other) {
            (Self::Regression, _) | (_, Self::Regression) => Self::Regression,
            (Self::Inconclusive, _) | (_, Self::Inconclusive) => Self::Inconclusive,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            (Self::Pass, Self::Pass) => Self::Pass,
        }
    }
}

/// Direction in which a metric improves vs degrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricPolarity {
    HigherIsBetter,
    LowerIsBetter,
    ContextOnly,
}

/// Configurable thresholds for [`compute_baseline_diff`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiffThresholds {
    pub warn_degradation_pct: f64,
    pub regression_degradation_pct: f64,
}

impl Default for DiffThresholds {
    fn default() -> Self {
        Self {
            warn_degradation_pct: DEFAULT_WARN_DEGRADATION_PCT,
            regression_degradation_pct: DEFAULT_REGRESSION_DEGRADATION_PCT,
        }
    }
}

/// Per-stage cold-boot timing diff between baseline and candidate builds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageTimingDiff {
    pub stage_key: String,
    pub baseline_ms: f64,
    pub candidate_ms: f64,
    pub abs_delta_ms: f64,
    pub pct_change: Option<f64>,
    pub verdict: DiffVerdict,
}

/// Per-metric aggregated comparison entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDiffEntry {
    pub metric_name: String,
    pub polarity: MetricPolarity,
    pub baseline_avg: f64,
    pub candidate_avg: f64,
    pub abs_delta: f64,
    pub pct_change: Option<f64>,
    pub degradation_pct: f64,
    pub verdict: DiffVerdict,
}

/// Complete structured baseline comparison report for `GET /api/v1/baselines/diff` and
/// `mcp_uniodeck_ctl_baseline_diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineDiffReport {
    pub device_id: String,
    pub baseline_build: String,
    pub candidate_build: String,
    pub baseline_run_id: String,
    pub candidate_run_id: String,
    #[serde(default)]
    pub baseline_run: serde_json::Value,
    #[serde(default)]
    pub candidate_run: serde_json::Value,
    #[serde(default)]
    pub performance_verdict: DiffVerdict,
    pub verdict: DiffVerdict,
    pub baseline_cold_boot_ms: Option<f64>,
    pub candidate_cold_boot_ms: Option<f64>,
    pub cold_boot_pct_change: Option<f64>,
    pub baseline_crash_delta: i64,
    pub candidate_crash_delta: i64,
    pub baseline_avc_delta: i64,
    pub candidate_avc_delta: i64,
    pub regressions: Vec<String>,
    pub warnings: Vec<String>,
    pub stage_diffs: Vec<StageTimingDiff>,
    pub metrics_diff: Vec<MetricDiffEntry>,
}

/// Loads the latest runs for `baseline_build` and `candidate_build` from `store` and computes a
/// full [`BaselineDiffReport`].
pub fn diff_builds(
    store: &SqliteStore,
    device_id: &str,
    baseline_build: &str,
    candidate_build: &str,
) -> Result<BaselineDiffReport, BaselineDiffError> {
    diff_builds_with_thresholds(
        store,
        device_id,
        baseline_build,
        candidate_build,
        DiffThresholds::default(),
    )
}

/// Loads latest runs from `store` and diffs them using custom `thresholds`.
pub fn diff_builds_with_thresholds(
    store: &SqliteStore,
    device_id: &str,
    baseline_build: &str,
    candidate_build: &str,
    thresholds: DiffThresholds,
) -> Result<BaselineDiffReport, BaselineDiffError> {
    let [base, cand] = store.comparison_pair(device_id, [baseline_build, candidate_build])?;
    let base = base.ok_or_else(|| BaselineDiffError::BaselineNotFound {
        device_id: device_id.to_owned(),
        build_tag: baseline_build.to_owned(),
    })?;
    let cand = cand.ok_or_else(|| BaselineDiffError::CandidateNotFound {
        device_id: device_id.to_owned(),
        build_tag: candidate_build.to_owned(),
    })?;
    let mut report = compute_baseline_diff(
        &base.run,
        &cand.run,
        &base.stages,
        &cand.stages,
        &base.metrics,
        &cand.metrics,
        thresholds,
    );
    if !base.unambiguous || !cand.unambiguous {
        report.verdict = DiffVerdict::Inconclusive;
        report.performance_verdict = DiffVerdict::Inconclusive;
        report
            .warnings
            .push("ambiguous latest timestamp or truncated samples".into());
    }
    Ok(report)
}

type Coverage = (Vec<(i64, String, String)>, BTreeMap<String, i64>);

fn coverage(
    run: &RunRecord,
    stages: &[StageTimingRecord],
    metrics: &[MetricSampleRecord],
) -> Option<Coverage> {
    if !boot_stages(stages) || metrics.len() != 1 || metrics[0].metric_name != "fps_primary" {
        return None;
    }
    let mut keys = Vec::new();
    for s in stages {
        if s.run_id != run.run_id
            || s.elapsed_ms <= 0
            || s.boot_index < 0
            || s.from_state.trim().is_empty()
            || s.to_state.trim().is_empty()
        {
            return None;
        }
        keys.push((s.boot_index, s.from_state.clone(), s.to_state.clone()));
    }
    keys.sort();
    let mut names = BTreeMap::new();
    for m in metrics {
        if m.run_id != run.run_id
            || !m.metric_value.is_finite()
            || m.metric_name.trim().is_empty()
            || names
                .insert(m.metric_name.clone(), m.display_id)
                .is_some_and(|id| id != m.display_id)
        {
            return None;
        }
    }
    Some((keys, names))
}

/// Pure deterministic diff computation over loaded run metadata, stage timings, and metrics.
#[must_use]
pub fn compute_baseline_diff(
    base_run: &RunRecord,
    cand_run: &RunRecord,
    base_stages: &[StageTimingRecord],
    cand_stages: &[StageTimingRecord],
    base_metrics: &[MetricSampleRecord],
    cand_metrics: &[MetricSampleRecord],
    thresholds: DiffThresholds,
) -> BaselineDiffReport {
    let mut verdict = DiffVerdict::Pass;
    let mut regressions = Vec::new();
    let mut warnings = Vec::new();

    // 1. Crash +delta gate: any positive boot_crash_delta is an immediate REGRESSION.
    if cand_run.boot_crash_delta > 0 {
        verdict = verdict.max_severity(DiffVerdict::Regression);
        regressions.push(format!(
            "boot_crash_delta = +{} (must be 0)",
            cand_run.boot_crash_delta
        ));
    }

    // 2. SELinux AVC +delta check.
    if cand_run.avc_delta > base_run.avc_delta {
        verdict = verdict.max_severity(DiffVerdict::Warn);
        warnings.push(format!(
            "avc_delta increased from {} to {}",
            base_run.avc_delta, cand_run.avc_delta
        ));
    }

    let baseline_run = crate::outcome::evidence(base_run, base_stages, base_metrics);
    let candidate_run = crate::outcome::evidence(cand_run, cand_stages, cand_metrics);
    let comparable = base_run.device_id == cand_run.device_id
        && base_run.run_id != cand_run.run_id
        && base_run.suite_name == cand_run.suite_name
        && baseline_run["capture"]["plan"] == candidate_run["capture"]["plan"]
        && baseline_run["simulated"] == candidate_run["simulated"]
        && coverage(base_run, base_stages, base_metrics)
            .is_some_and(|a| Some(a) == coverage(cand_run, cand_stages, cand_metrics))
        && thresholds.warn_degradation_pct > 0.
        && thresholds.regression_degradation_pct.is_finite()
        && thresholds.warn_degradation_pct <= thresholds.regression_degradation_pct;
    // Do not classify invalid measurements, even when their raw delta
    // would have been severe. Crash evidence above is independent.
    let measured =
        comparable && baseline_run["complete"] == true && candidate_run["complete"] == true;
    let (base_stages, cand_stages, base_metrics, cand_metrics) = if measured {
        (base_stages, cand_stages, base_metrics, cand_metrics)
    } else {
        (&[][..], &[][..], &[][..], &[][..])
    };
    // 3. Cold-boot total duration comparison (average total elapsed_ms across boot_index).
    let baseline_cold_boot_ms = avg_boot_total_ms(base_stages);
    let candidate_cold_boot_ms = avg_boot_total_ms(cand_stages);
    let cold_boot_pct_change = match (baseline_cold_boot_ms, candidate_cold_boot_ms) {
        (Some(b), Some(c)) if b > 0.0 => {
            let pct = ((c - b) / b) * 100.0;
            let boot_verdict = classify_degradation(pct, thresholds);
            verdict = verdict.max_severity(boot_verdict);
            match boot_verdict {
                DiffVerdict::Regression => regressions.push(format!(
                    "cold_boot_ms regressed by +{pct:.2}% ({b:.1} ms -> {c:.1} ms)"
                )),
                DiffVerdict::Warn => warnings.push(format!(
                    "cold_boot_ms drifted by +{pct:.2}% ({b:.1} ms -> {c:.1} ms)"
                )),
                DiffVerdict::Pass | DiffVerdict::Inconclusive => {}
            }
            Some(pct)
        }
        _ => None,
    };

    // 4. Per-stage timing breakdown.
    let base_stage_avgs = avg_stage_ms_by_key(base_stages);
    let cand_stage_avgs = avg_stage_ms_by_key(cand_stages);
    let mut stage_diffs = Vec::new();
    for (stage_key, &b_ms) in &base_stage_avgs {
        if let Some(&c_ms) = cand_stage_avgs.get(stage_key) {
            let abs_delta_ms = c_ms - b_ms;
            let pct_change = if b_ms > 0.0 {
                Some((abs_delta_ms / b_ms) * 100.0)
            } else {
                None
            };
            let st_verdict = pct_change
                .map(|p| classify_degradation(p, thresholds))
                .unwrap_or(DiffVerdict::Inconclusive);
            verdict = verdict.max_severity(st_verdict);
            stage_diffs.push(StageTimingDiff {
                stage_key: stage_key.clone(),
                baseline_ms: b_ms,
                candidate_ms: c_ms,
                abs_delta_ms,
                pct_change,
                verdict: st_verdict,
            });
        }
    }

    // 5. General timeseries metric averages.
    let base_metric_avgs = avg_metrics_by_name(base_metrics);
    let cand_metric_avgs = avg_metrics_by_name(cand_metrics);
    let mut metrics_diff = Vec::new();
    for (metric_name, &b_val) in &base_metric_avgs {
        if let Some(&c_val) = cand_metric_avgs.get(metric_name) {
            let polarity = infer_metric_polarity(metric_name);
            let abs_delta = c_val - b_val;
            let pct_change = if b_val.abs() > f64::EPSILON {
                Some((abs_delta / b_val.abs()) * 100.0)
            } else {
                None
            };
            let degradation_pct = match (polarity, pct_change) {
                (MetricPolarity::LowerIsBetter, Some(p)) => p,
                (MetricPolarity::HigherIsBetter, Some(p)) => -p,
                _ => 0.0,
            };
            let m_verdict = if pct_change.is_some_and(f64::is_finite) {
                classify_degradation(degradation_pct, thresholds)
            } else {
                DiffVerdict::Inconclusive
            };
            verdict = verdict.max_severity(m_verdict);
            match m_verdict {
                DiffVerdict::Regression => regressions.push(format!(
                    "metric '{metric_name}' degraded by {degradation_pct:.2}% ({b_val:.2} -> {c_val:.2})"
                )),
                DiffVerdict::Warn => warnings.push(format!(
                    "metric '{metric_name}' drifted by {degradation_pct:.2}% ({b_val:.2} -> {c_val:.2})"
                )),
                DiffVerdict::Pass | DiffVerdict::Inconclusive => {}
            }
            metrics_diff.push(MetricDiffEntry {
                metric_name: metric_name.clone(),
                polarity,
                baseline_avg: b_val,
                candidate_avg: c_val,
                abs_delta,
                pct_change,
                degradation_pct,
                verdict: m_verdict,
            });
        }
    }

    let performance_verdict =
        if comparable && baseline_run["complete"] == true && candidate_run["complete"] == true {
            verdict
        } else {
            DiffVerdict::Inconclusive
        };
    if !comparable
        || !crate::outcome::run_ok(&baseline_run, &base_run.device_id, &base_run.build_tag)
        || !crate::outcome::run_ok(&candidate_run, &cand_run.device_id, &cand_run.build_tag)
    {
        warnings.push("run, recovery or sample evidence is incomplete or incompatible".into());
        if verdict != DiffVerdict::Regression {
            verdict = DiffVerdict::Inconclusive;
        }
    }
    BaselineDiffReport {
        baseline_run,
        candidate_run,
        performance_verdict,
        device_id: cand_run.device_id.clone(),
        baseline_build: base_run.build_tag.clone(),
        candidate_build: cand_run.build_tag.clone(),
        baseline_run_id: base_run.run_id.clone(),
        candidate_run_id: cand_run.run_id.clone(),
        verdict,
        baseline_cold_boot_ms,
        candidate_cold_boot_ms,
        cold_boot_pct_change,
        baseline_crash_delta: base_run.boot_crash_delta,
        candidate_crash_delta: cand_run.boot_crash_delta,
        baseline_avc_delta: base_run.avc_delta,
        candidate_avc_delta: cand_run.avc_delta,
        regressions,
        warnings,
        stage_diffs,
        metrics_diff,
    }
}

/// Classifies a directional degradation percentage against `thresholds`:
/// - `> 10%` -> `Regression`
/// - `>= 5%` and `<= 10%` -> `Warn`
/// - `< 5%` -> `Pass`
#[must_use]
pub fn classify_degradation(degradation_pct: f64, thresholds: DiffThresholds) -> DiffVerdict {
    if !degradation_pct.is_finite()
        || !thresholds.regression_degradation_pct.is_finite()
        || !(thresholds.warn_degradation_pct > 0.
            && thresholds.warn_degradation_pct <= thresholds.regression_degradation_pct)
    {
        DiffVerdict::Inconclusive
    } else if degradation_pct > thresholds.regression_degradation_pct {
        DiffVerdict::Regression
    } else if degradation_pct >= thresholds.warn_degradation_pct {
        DiffVerdict::Warn
    } else {
        DiffVerdict::Pass
    }
}

/// Infers whether higher or lower values are better from a canonical metric name.
#[must_use]
pub fn infer_metric_polarity(metric_name: &str) -> MetricPolarity {
    let lower = metric_name.to_ascii_lowercase();
    if matches!(lower.as_str(), "soc_pct" | "battery_mv") {
        return MetricPolarity::ContextOnly;
    }
    if lower.contains("fps")
        || lower.contains("throughput")
        || lower.contains("bandwidth")
        || lower.contains("mbps")
        || lower.contains("score")
        || lower.contains("iops")
    {
        MetricPolarity::HigherIsBetter
    } else {
        MetricPolarity::LowerIsBetter
    }
}

fn boot_stages(stages: &[StageTimingRecord]) -> bool {
    matches!(stages,[s] if s.from_state=="REBOOTING_WAIT" && s.to_state=="HMOS_ONLINE" && s.elapsed_ms>0)
}
fn avg_boot_total_ms(stages: &[StageTimingRecord]) -> Option<f64> {
    if !boot_stages(stages) {
        return None;
    }
    let mut totals_by_boot: BTreeMap<i64, i64> = BTreeMap::new();
    for s in stages {
        let entry = totals_by_boot.entry(s.boot_index).or_insert(0);
        *entry = entry.saturating_add(s.elapsed_ms);
    }
    if totals_by_boot.is_empty() {
        return None;
    }
    let sum: f64 = totals_by_boot.values().map(|&v| v as f64).sum();
    Some(sum / (totals_by_boot.len() as f64))
}

fn avg_stage_ms_by_key(stages: &[StageTimingRecord]) -> BTreeMap<String, f64> {
    let mut acc: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    for s in stages {
        if s.from_state == "REGRESSION_START" {
            continue;
        }
        let key = format!("{}->{}", s.from_state, s.to_state);
        let entry = acc.entry(key).or_insert((0.0, 0));
        entry.0 += s.elapsed_ms as f64;
        entry.1 += 1;
    }
    acc.into_iter()
        .map(|(k, (sum, cnt))| (k, sum / (cnt as f64)))
        .collect()
}

fn avg_metrics_by_name(metrics: &[MetricSampleRecord]) -> BTreeMap<String, f64> {
    let mut acc: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    for m in metrics {
        if m.metric_name != "fps_primary" {
            continue;
        }
        let entry = acc.entry(m.metric_name.clone()).or_insert((0.0, 0));
        entry.0 += m.metric_value;
        entry.1 += 1;
    }
    acc.into_iter()
        .map(|(k, (sum, cnt))| (k, sum / (cnt as f64)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_store::{DeviceRecord, RunStatus};
    use crate::test_support::test_state_subdir;

    fn seed_run(
        store: &SqliteStore,
        run_id: &str,
        build_tag: &str,
        boot_ms: i64,
        crash_delta: i64,
        fps: f64,
    ) {
        store
            .upsert_device(&DeviceRecord {
                device_id: "dev-diff".to_owned(),
                alias: "Diff Device".to_owned(),
                adapter: "generic-ohos".to_owned(),
                os_family: "HarmonyOS".to_owned(),
                last_seen_ms: 1000,
                peer_pubkey_hex: None,
                last_wifi_addr: None,
            })
            .unwrap();
        let stage = StageTimingRecord {
            id: None,
            run_id: run_id.to_owned(),
            boot_index: 1,
            from_state: "REBOOTING_WAIT".to_owned(),
            to_state: "HMOS_ONLINE".to_owned(),
            elapsed_ms: boot_ms,
        };
        let metric = MetricSampleRecord {
            id: None,
            run_id: run_id.to_owned(),
            pts_us: 1_000_000,
            wall_ms: 1500,
            metric_name: "fps_primary".to_owned(),
            metric_value: fps,
            display_id: 0,
        };
        let mut summary = serde_json::json!({
            "device_id":"dev-diff", "run_id":run_id, "build_tag":build_tag,
            "suite_name":"regression", "status":"pass", "complete":true,
            "recovery":"not_required", "passed":1, "failed":0, "skipped":0,
            "simulated":true,"steps":[{"index":0,"name":"boot","action":"cold_boot","ok":true,"skipped":false}], "crash_delta":crash_delta,
            "avc_delta":0, "stage_count":1, "metric_count":1
        });
        crate::outcome::bind_capture(
            &mut summary,
            1000,
            51000,
            serde_json::json!([["cold_boot", "boot", {}]]),
            std::slice::from_ref(&stage),
            std::slice::from_ref(&metric),
        );
        store
            .insert_run(&RunRecord {
                run_id: run_id.to_owned(),
                device_id: "dev-diff".to_owned(),
                build_tag: build_tag.to_owned(),
                suite_name: "regression".to_owned(),
                started_at_ms: 1000,
                finished_at_ms: Some(51000),
                status: RunStatus::Pass,
                boot_crash_delta: crash_delta,
                avc_delta: 0,
                summary_json: summary.to_string(),
            })
            .unwrap();
        store.insert_stage_timing(&stage).unwrap();
        store.insert_metric_sample(&metric).unwrap();
    }

    #[test]
    fn classifies_pass_warn_and_regression_correctly() {
        let dir = test_state_subdir("baseline_diff_verdicts");
        let store = SqliteStore::open_in_state_dir(dir.path()).unwrap();

        // Baseline: 40_000 ms boot, 0 crash, 60.0 fps
        seed_run(&store, "r-base", "v1.0", 40_000, 0, 60.0);
        // PASS candidate: 41_200 ms (+3%), 0 crash, 59.5 fps
        seed_run(&store, "r-pass", "v1.1-pass", 41_200, 0, 59.5);
        // WARN candidate: 43_000 ms (+7.5%), 0 crash, 58.0 fps
        seed_run(&store, "r-warn", "v1.2-warn", 43_000, 0, 58.0);
        // REGRESSION by boot time: 45_000 ms (+12.5%), 0 crash
        seed_run(&store, "r-reg-boot", "v1.3-slow", 45_000, 0, 60.0);
        // REGRESSION by crash delta > 0 even with faster boot!
        seed_run(&store, "r-reg-crash", "v1.4-crash", 38_000, 1, 60.0);

        let pass_rep = diff_builds(&store, "dev-diff", "v1.0", "v1.1-pass").unwrap();
        assert_eq!(pass_rep.verdict, DiffVerdict::Pass);
        assert!(pass_rep.regressions.is_empty());
        assert!(pass_rep.warnings.is_empty());

        let warn_rep = diff_builds(&store, "dev-diff", "v1.0", "v1.2-warn").unwrap();
        assert_eq!(warn_rep.verdict, DiffVerdict::Warn);
        assert!(warn_rep.regressions.is_empty());
        assert!(!warn_rep.warnings.is_empty());

        let reg_boot = diff_builds(&store, "dev-diff", "v1.0", "v1.3-slow").unwrap();
        assert_eq!(reg_boot.verdict, DiffVerdict::Regression);
        assert!(
            reg_boot
                .regressions
                .iter()
                .any(|r| r.contains("cold_boot_ms"))
        );

        let reg_crash = diff_builds(&store, "dev-diff", "v1.0", "v1.4-crash").unwrap();
        assert_eq!(reg_crash.verdict, DiffVerdict::Regression);
        assert!(
            reg_crash
                .regressions
                .iter()
                .any(|r| r.contains("boot_crash_delta"))
        );

        // Higher-is-better metric (fps_primary) dropping > 10% must trigger REGRESSION.
        seed_run(&store, "r-reg-fps", "v1.5-lowfps", 40_000, 0, 52.0);
        let reg_fps = diff_builds(&store, "dev-diff", "v1.0", "v1.5-lowfps").unwrap();
        assert_eq!(reg_fps.verdict, DiffVerdict::Regression);
        assert!(
            reg_fps
                .regressions
                .iter()
                .any(|r| r.contains("fps_primary"))
        );

        // Exact boundary checks: 4.99 -> PASS, 5.0 -> WARN, 10.0 -> WARN, 10.01 -> REGRESSION.
        let t = DiffThresholds::default();
        assert_eq!(classify_degradation(4.99, t), DiffVerdict::Pass);
        assert_eq!(classify_degradation(5.0, t), DiffVerdict::Warn);
        assert_eq!(classify_degradation(10.0, t), DiffVerdict::Warn);
        assert_eq!(classify_degradation(10.01, t), DiffVerdict::Regression);
    }
}
