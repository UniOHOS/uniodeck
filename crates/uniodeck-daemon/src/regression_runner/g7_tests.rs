// No manager, services or transport. Feed the adapter's real response through the
// same lifecycle mapping, YAML dispatch, dependency gate and scorer as the suite.
use super::*;
use crate::device_manager::power_response;
use serde_json::json;
use std::sync::{Arc, Mutex};

struct Mock {
    case: &'static str,
    frames: &'static [&'static str],
    writes: Arc<Mutex<Vec<&'static str>>>,
    calls: usize,
    other_calls: usize,
}
impl Mock {
    fn new(case: &'static str, frames: &'static [&'static str]) -> Self {
        Self {
            case,
            frames,
            writes: Default::default(),
            calls: 0,
            other_calls: 0,
        }
    }
}
#[async_trait::async_trait]
impl StepExecutor for Mock {
    async fn other(&mut self, _: &RegressionStep) -> (bool, String) {
        self.other_calls += 1;
        (self.case != "prior_error", "fixture".into())
    }
    async fn power(
        &mut self,
        params: serde_json::Value,
    ) -> Result<LifecycleResponseDto, DeviceManagerError> {
        self.calls += 1;
        let case = self.case;
        if case == "outer_error" {
            return Err(DeviceManagerError::InvalidArgument(
                "transport unavailable".into(),
            ));
        }
        let policy = power_policy(&params)?;
        let rows = Mutex::new(self.frames.iter());
        let writes = self.writes.clone();
        let shell = move |cmd: String, _| {
            let response = if cmd.contains("UNATTENDED=") {
                assert!(cmd.contains("end_mode="));
                match rows.lock().unwrap().next() {
                    None => Err("missing observation".into()),
                    Some(row) => {
                        let s = row.as_bytes();
                        let soc = match s[1] {
                            b'H' => 80,
                            b'L' => 79,
                            b'P' => 82,
                            _ => panic!(),
                        };
                        let out = format!(
                            "UNATTENDED={}\nSOC={soc}\nBRI={}\nSUSP={}\nDisplay Id=0 State={}",
                            s[0] as char, s[2] as char, s[3] as char, s[4] as char
                        );
                        Ok((0, out, String::new()))
                    }
                }
            } else {
                if cmd.contains("printf '0' >") {
                    return std::future::ready(Ok((0, String::new(), String::new())));
                }
                let panel = cmd.contains("power-shell");
                assert_eq!(cmd.matches("param get").count(), 1);
                let mut w = writes.lock().unwrap();
                w.push(if panel { "panel" } else { "power" });
                if case == "transport" {
                    Err("link lost".into())
                } else {
                    let rc = if case == "topup_err"
                        || case == "panel_err" && panel
                        || case == "retry_err" && w.len() == 3
                    {
                        9
                    } else {
                        0
                    };
                    Ok((rc, String::new(), String::new()))
                }
            };
            std::future::ready(response)
        };
        let result =
            VendorAdapter::enforce_power_guard_controlled("fixture", &policy, &FixtureFence, shell)
                .await;
        let mut dto = power_response("fixture", &policy, result);
        // Corrupt a *real* successful response at the serialization boundary.
        if case.starts_with("bad_") {
            assert!(dto.ok);
            dto.detail = "true verified".into();
            let v = dto.guard_verdict.as_mut().unwrap();
            match case {
                "bad_unknown" => v["extra"] = json!(true),
                "bad_missing" => dto.guard_verdict = None,
                "bad_string" => *v = json!("verified"),
                "bad_null" => *v = serde_json::Value::Null,
                "bad_applied" => *v = json!({"applied":true}),
                "bad_old" => {
                    v.as_object_mut().unwrap().remove("evidence");
                }
                "bad_disagree" => dto.ok = false,
                "bad_missing_soc" => v["observed_soc_pct"] = json!(null),
                "bad_readback" => v["evidence"]["observed_bypass"] = json!(false),
                "bad_last" => v["charging_bypass_active"] = json!(false),
                "bad_threshold" => v["evidence"]["threshold_pct"] = json!(79),
                "bad_screen" => v["evidence"]["screen"] = json!("verified"),
                "bad_injected" => v["evidence"]["status"] = json!("pass"),
                _ => panic!(),
            }
        }
        println!(
            "{case} dto.ok={} verdict={:?} detail={}",
            dto.ok, dto.guard_verdict, dto.detail
        );
        Ok(dto)
    }
}
async fn check(
    case: &'static str,
    verify: bool,
    frames: &'static [&'static str],
    expected: PowerOutcome,
    writes: &[&str],
) -> String {
    let mut fake = Mock::new(case, frames);
    let yaml = format!(
        "steps:\n  - action: power_guard\n    unattended_mode: true\n    verify_screen_off_dual_sample: {verify}\n  - action: followup"
    );
    let suite = parse_regression_suite_yaml(&yaml, "sim");
    let mut rows = run_steps(&suite.steps, &mut fake).await;
    let (p, f, s, status) = score_steps(&mut rows, 0);
    println!(
        "{case} score={p}/{f}/{s} status={} writes={:?}",
        status.as_str(),
        fake.writes.lock().unwrap()
    );
    assert_eq!(fake.calls, 1);
    assert_eq!(&*fake.writes.lock().unwrap(), writes);
    assert_eq!(p + f + s, 2);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].ok, expected == PowerOutcome::Passed);
    assert_eq!(rows[0].skipped, expected == PowerOutcome::Skipped);
    assert_eq!(
        fake.other_calls,
        usize::from(expected == PowerOutcome::Passed)
    );
    assert_eq!(rows[1].skipped, expected != PowerOutcome::Passed);
    match expected {
        PowerOutcome::Passed => {
            assert_eq!((p, f, s), (2, 0, 0));
            assert!(matches!(status, RunStatus::Pass));
        }
        PowerOutcome::Skipped => {
            assert_eq!((p, f, s), (0, 0, 2));
            assert!(matches!(status, RunStatus::Fail));
        }
        PowerOutcome::Failed => {
            assert_eq!((p, f, s), (0, 1, 1));
            assert!(matches!(status, RunStatus::Fail));
        }
    }
    rows.remove(0).detail
}
macro_rules! case {
    ($name:ident,$verify:expr,$rows:expr,$expected:ident,$writes:expr,$needle:expr) => {
        #[tokio::test]
        async fn $name() {
            let detail = check(
                stringify!($name),
                $verify,
                $rows,
                PowerOutcome::$expected,
                $writes,
            )
            .await;
            assert!(detail.contains($needle), "{detail}");
        }
    };
}
const P: &[&str] = &["power"];
const B: &[&str] = &["power", "panel"];
const R: &[&str] = &["power", "panel", "panel"];
const HIGH: &[&str] = &["1H011", "1H011", "1H011"];
const WAKE: &[&str] = &[
    "1H011", "1H011", "1H011", "1H010", "1H111", "1H111", "1H010", "1H111",
];
case!(
    high_drift,
    true,
    &["1H011", "1H011", "1H011", "1H010", "1H000"],
    Failed,
    B,
    "bypass readback mismatch"
);
case!(
    low_drift,
    true,
    &["1L001", "1L001", "1L001", "1L000", "1L010"],
    Failed,
    B,
    "bypass readback mismatch"
);
case!(
    second_wake,
    true,
    WAKE,
    Failed,
    R,
    "attempt=2 dual_sample_ok=false"
);
case!(daily, true, &["0H011"], Skipped, &[], "daily mode");
case!(
    late_daily,
    true,
    &["1H011", "1H011", "1H011", "1H010", "0H111"],
    Failed,
    B,
    "mode ended"
);
case!(panel_err, true, HIGH, Failed, B, "rc=9");
case!(topup_err, false, &["1L011", "1L011"], Failed, P, "rc=9");
case!(opt_out, false, HIGH, Passed, P, "post_write");
case!(state9, false, &["1H019"], Failed, &[], "ambiguous");
case!(
    no_post,
    false,
    &["1H011", "1H011"],
    Failed,
    P,
    "missing observation"
);
case!(
    drift_no_dual,
    false,
    &["1H011", "1H011", "1H001"],
    Failed,
    P,
    "mismatch"
);
case!(
    early_exit,
    true,
    &["1H011", "0H011"],
    Failed,
    &[],
    "mode ended"
);
case!(
    after_write,
    true,
    &["1H011", "1H011", "0H011"],
    Failed,
    P,
    "mode ended"
);
case!(
    before_retry,
    true,
    &["1H011", "1H011", "1H011", "1H010", "1H111", "0H111"],
    Failed,
    B,
    "mode ended"
);
case!(retry_err, true, WAKE, Failed, R, "rc=9");
case!(
    cross_up,
    false,
    &["1L001", "1L001", "1H001"],
    Failed,
    P,
    "threshold band"
);
case!(
    cross_down,
    true,
    &["1H011", "1H011", "1H011", "1L010"],
    Failed,
    B,
    "threshold band"
);
case!(
    cross_before,
    false,
    &["1H011", "1L011"],
    Failed,
    &[],
    "threshold band"
);
case!(
    same_band,
    true,
    &["1H011", "1H011", "1H011", "1H010", "1P010"],
    Passed,
    B,
    "soc_pct: 82"
);
case!(transport, true, HIGH, Failed, P, "link lost");
case!(outer_error, true, &[], Failed, &[], "transport unavailable");
#[tokio::test]
async fn invalid_verdicts() {
    for case in [
        "bad_unknown",
        "bad_missing",
        "bad_string",
        "bad_null",
        "bad_applied",
        "bad_old",
        "bad_disagree",
        "bad_missing_soc",
        "bad_readback",
        "bad_last",
        "bad_threshold",
        "bad_screen",
        "bad_injected",
    ] {
        check(case, false, HIGH, PowerOutcome::Failed, P).await;
    }
}
#[tokio::test]
async fn invalid_request_and_dependency() {
    for yaml in [
        "- action: power_guard\n  verify_screen_off_dual_sample: maybe\n- action: other",
        "- action: other\n- action: power_guard",
    ] {
        let mut fake = Mock::new("prior_error", &[]);
        let mut rows = run_steps(&parse_regression_suite_yaml(yaml, "sim").steps, &mut fake).await;
        assert_eq!(fake.calls, 0);
        assert_eq!(score_steps(&mut rows, 0).1, 1);
        assert!(rows[1].skipped);
    }
}
#[tokio::test]
async fn post_crash_count() {
    let mut fake = Mock::new("opt_out", HIGH);
    let mut rows = run_steps(
        &parse_regression_suite_yaml(
            "- action: power_guard\n  verify_screen_off_dual_sample: false",
            "sim",
        )
        .steps,
        &mut fake,
    )
    .await;
    let (p, f, s, status) = score_steps(&mut rows, 1);
    assert_eq!((p, f, s, rows.len()), (1, 1, 0, 2));
    assert!(matches!(status, RunStatus::Fail));
}

// Replay the untouched review traces too. Short inputs must not be silently repeated.
#[tokio::test]
async fn original_review_frames() {
    let cases: &[(&str, bool, &[&str])] = &[
        ("high_drift", true, &["1H011", "1H010", "1H000"]),
        ("low_drift", true, &["1L001", "1L000", "1L010"]),
        (
            "second_wake",
            true,
            &["1H011", "1H010", "1H111", "1H010", "1H111"],
        ),
        ("daily", true, &["0H011"]),
        ("late_daily", true, &["1H011", "1H010", "0H111"]),
        ("panel_err", true, &["1H011"]),
        ("topup_err", false, &["1L011"]),
        ("opt_out", false, &["1H011"]),
        ("state9", false, &["1H019"]),
    ];
    for &(name, verify, frames) in cases {
        let mut mock = Mock::new(name, frames);
        let response = mock
            .power(json!({"verify_screen_off_dual_sample":verify,"unattended_mode":true}))
            .await
            .unwrap();
        println!("original {name} ok={} {}", response.ok, response.detail);
        assert!(!response.ok);
    }
}
#[tokio::test]
async fn default_dual_cannot_accept_power_only() {
    let mut mock = Mock::new("default", HIGH);
    let steps = parse_regression_suite_yaml("- action: power_guard", "sim").steps;
    let mut rows = run_steps(&steps, &mut mock).await;
    assert_eq!(score_steps(&mut rows, 0).1, 1);
    assert_eq!(&*mock.writes.lock().unwrap(), B);
}

#[tokio::test]
async fn boundary_claims() {
    for fields in [
        "is_test_teardown: true",
        "verify_screen_off_dual_sample: true\n    verify_screen_off_dual_sample: false",
        "type: power_guard",
    ] {
        let suite = parse_regression_suite_yaml(
            &format!("steps:\n  - action: power_guard\n    {fields}\n  - action: followup"),
            "test",
        );
        let mut fake = Mock::new("claims", &["1H010"; 5]);
        let rows = run_steps(&suite.steps, &mut fake).await;
        println!("{fields} power={} tail={}", fake.calls, fake.other_calls);
        assert_eq!((fake.calls, fake.other_calls), (0, 0));
        assert!(!rows[0].ok);
    }
}

#[tokio::test]
async fn boundary_partial() {
    let suite = parse_regression_suite_yaml(
        "steps:\n  - action: power_guard\n    verify_screen_off_dual_sample: true\n  - action: followup",
        "test",
    );
    let mut fake = Mock::new("panel_err", &["1H010"; 3]);
    let rows = run_steps(&suite.steps, &mut fake).await;
    println!(
        "writes={:?} tail={} detail={}",
        fake.writes.lock().unwrap(),
        fake.other_calls,
        rows[0].detail
    );
    assert_eq!(fake.other_calls, 0);
    assert_eq!(fake.writes.lock().unwrap().len(), 2);
    assert!(rows[0].detail.contains("pending"));
}

struct FixtureFence;
#[async_trait::async_trait]
impl uniodeck_adapters::traits::PowerFence for FixtureFence {
    async fn begin(
        &self,
        _: &str,
        _: uniodeck_adapters::traits::PowerAction,
    ) -> uniodeck_adapters::AdapterResult<Box<dyn Send>> {
        Ok(Box::new(()))
    }
    fn acknowledged(
        &self,
        _: uniodeck_adapters::traits::PowerAction,
    ) -> uniodeck_adapters::AdapterResult<()> {
        Ok(())
    }
    fn observed(&self, _: &str) -> uniodeck_adapters::AdapterResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn default_threshold_is_bound_before_scoring() {
    let mut mock = Mock::new("bad_threshold", HIGH);
    let steps = parse_regression_suite_yaml(
        "- action: power_guard\n  bypass_soc_pct: 0\n  verify_screen_off_dual_sample: false",
        "sim",
    )
    .steps;
    let rows = run_steps(&steps, &mut mock).await;
    assert!(!rows[0].ok && rows[0].detail.contains("pending"));
}
