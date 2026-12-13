//! `uniodeck baseline` subcommands (`diff`, `regression`).

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use uniodeck_core::outcome;

#[derive(Debug)]
pub struct Rejected(pub String);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Rejected {}

fn finish(ctx: &CliContext, value: Value, text: String, ok: bool) -> Result<String> {
    let output = ctx.render_output(&value, &format!("ok={ok} {text}"))?;
    if ok {
        Ok(output)
    } else {
        Err(Rejected(output).into())
    }
}
fn summary(v: &Value) -> String {
    let count = |k: &str| {
        v[k].as_u64()
            .map_or_else(|| "unknown".into(), |n| n.to_string())
    };
    format!(
        "run_id={} status={} passed={} failed={} skipped={} recovery={}",
        v["run_id"].as_str().unwrap_or("-"),
        v["status"].as_str().unwrap_or("unknown"),
        count("passed"),
        count("failed"),
        count("skipped"),
        v["recovery"].as_str().unwrap_or("unknown")
    )
}

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub action: BaselineAction,
}

#[derive(Debug, Subcommand)]
pub enum BaselineAction {
    /// Compare candidate build against baseline build in SQLite WAL.
    Diff {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        candidate: String,
    },
    /// Execute a regression run and persist timing/metric records into SQLite WAL.
    Regression {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        build_tag: String,
        #[arg(long)]
        suite_path: Option<String>,
        #[arg(long)]
        cold_boot_ms: Option<i64>,
        #[arg(long)]
        crash_delta: Option<i64>,
        #[arg(long)]
        avc_delta: Option<i64>,
    },
}

// The regression HTTP envelope requires a single canonical device_id.
// Even null or matching aliases introduce a second representation.
fn valid_regression_request(device: &str, build: &str) -> bool {
    device.trim() == device
        && !matches!(device, "" | "." | ".." | "*")
        && !device.contains(',')
        && !device.chars().any(char::is_control)
        && !build.is_empty()
        && build.trim() == build
}

fn regression_target_matches(reply: &Value, device: &str, build: &str) -> bool {
    valid_regression_request(device, build)
        && reply["device_id"] == device
        && reply["build_tag"] == build
        && reply.get("device").is_none()
        && reply.get("devices").is_none()
}

pub async fn run(ctx: &CliContext, args: BaselineArgs) -> Result<String> {
    match args.action {
        BaselineAction::Diff {
            device_id,
            baseline,
            candidate,
        } => {
            let q = vec![
                ("device_id".to_owned(), device_id.clone()),
                ("baseline_build".to_owned(), baseline.clone()),
                ("candidate_build".to_owned(), candidate.clone()),
            ];
            let val = ctx.get_json("/api/v1/baselines/diff", &q).await?;
            let val = outcome::checked_diff(val, &device_id, &baseline, &candidate);
            let ok = val["ok"] == true;
            let text = format!(
                "verdict={} performance={} device={device_id} baseline={baseline} [{}] candidate={candidate} [{}] regressions={}",
                val["verdict"].as_str().unwrap_or("UNKNOWN"),
                val["performance_verdict"].as_str().unwrap_or("UNKNOWN"),
                summary(&val["baseline_run"]),
                summary(&val["candidate_run"]),
                val["regressions"]
                    .as_array()
                    .map_or_else(|| "unknown".into(), |v| v.len().to_string())
            );
            finish(ctx, val, text, ok)
        }
        BaselineAction::Regression {
            device_id,
            build_tag,
            suite_path,
            cold_boot_ms,
            crash_delta,
            avc_delta,
        } => {
            let build_tag = build_tag.trim();
            if !valid_regression_request(&device_id, build_tag) {
                let message = "Expected one canonical device and a nonempty build tag";
                return finish(
                    ctx,
                    json!({"ok": false, "code": "ERR_INVALID_PARAMS", "message": message}),
                    message.into(),
                    false,
                );
            }
            let val = ctx
                .post_json(
                    &format!("/api/v1/devices/{}/regression", encode_segment(&device_id)),
                    Some(json!({
                        "build_tag": build_tag,
                        "suite_path": suite_path,
                        "cold_boot_ms": cold_boot_ms,
                        "crash_delta": crash_delta,
                        "avc_delta": avc_delta,
                    })),
                    false,
                )
                .await?;
            let ok = regression_target_matches(&val, &device_id, build_tag)
                && outcome::run_ok(&val, &device_id, build_tag);
            let val = outcome::checked(val, ok);
            let text = format!(
                "{} report={}",
                summary(&val),
                val["report_path"].as_str().unwrap_or("-")
            );
            finish(ctx, val, text, ok)
        }
    }
}

#[test]
fn regression_target_requires_one_identity() {
    let reply = json!({"device_id":"D","build_tag":"v1","metadata":{"device":"unrelated"}});
    assert!(regression_target_matches(&reply, "D", "v1"));
    for id in [" D", "D ", "A\u{80}B", "A\u{9f}B", "D,E"] {
        assert!(!valid_regression_request(id, "v1"));
    }
    assert!(!valid_regression_request("D", ""));
    assert!(!regression_target_matches(&reply, "other", "v1"));
    assert!(!regression_target_matches(&reply, "D", "v2"));
    for key in ["device", "devices"] {
        for extra in [
            Value::Null,
            json!("D"),
            json!({"device_id":"other"}),
            json!([]),
        ] {
            let mut ambiguous = reply.clone();
            ambiguous[key] = extra;
            assert!(!regression_target_matches(&ambiguous, "D", "v1"));
        }
    }
}

#[test]
fn outcome_rejection_preserves_counts() {
    let v = json!({"run_id":"test","status":"fail","passed":0,"failed":0,"skipped":3,"recovery":"pending"});
    let ctx = CliContext::new(
        Default::default(),
        false,
        crate::client::CliRole::Agent,
        "test".into(),
    )
    .unwrap();
    let err = finish(&ctx, v.clone(), summary(&v), false).unwrap_err();
    let output = err.downcast_ref::<Rejected>().unwrap().to_string();
    assert!(
        output.contains("ok=false")
            && output.contains("skipped=3")
            && output.contains("recovery=pending")
    );
}
