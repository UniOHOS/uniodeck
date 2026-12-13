#![allow(clippy::unwrap_used)]
use serde_json::{Value, json};
use uniodeck_core::*;

fn seed(store: &SqliteStore, id: &str, build: &str, time: i64, mode: &str) {
    let fail = mode == "fail" || mode == "skip";
    let mut summary = json!({"run_id":id,"device_id":"d","build_tag":build,"suite_name":"suite",
 "status":if fail {"fail"}else{"pass"},"passed":usize::from(!fail),"failed":usize::from(mode=="fail"),"skipped":usize::from(mode=="skip"),
 "recovery":if mode=="pending" {"pending"} else {"verified"},"complete":true,"stage_count":1,"metric_count":1,
 "crash_delta":0,"avc_delta":0,"simulated":true,"steps":[{"index":0,"name":"boot","action":"cold_boot","ok":!fail,"skipped":mode=="skip"}]});
    if mode == "suite" {
        summary["suite_name"] = json!("different");
    }
    let stage = StageTimingRecord {
        id: None,
        run_id: id.into(),
        boot_index: 0,
        from_state: "REBOOTING_WAIT".into(),
        to_state: "HMOS_ONLINE".into(),
        elapsed_ms: 100,
    };
    let metric = MetricSampleRecord {
        id: None,
        run_id: id.into(),
        pts_us: 10,
        wall_ms: time,
        metric_name: "fps_primary".into(),
        metric_value: 60.,
        display_id: 0,
    };
    outcome::bind_capture(
        &mut summary,
        time,
        time + 100,
        json!([["cold_boot", "boot", {}]]),
        &[stage],
        &[metric],
    );
    if mode == "other_step" {
        summary["steps"][0]["action"] = json!("sleep");
    }
    if mode == "partial_count" {
        summary["metric_count"] = json!(2);
    }
    if mode == "missing_skipped" {
        summary.as_object_mut().unwrap().remove("skipped");
    }
    if mode == "legacy" {
        summary = json!({});
    }
    if mode == "conflict" {
        summary["steps"][0]["ok"] = json!(false);
    }
    if mode == "unknown" {
        summary["recovery"] = json!("other");
    }
    store
        .insert_run(&RunRecord {
            run_id: id.into(),
            device_id: "d".into(),
            build_tag: build.into(),
            suite_name: if mode == "suite" {
                "different"
            } else {
                "suite"
            }
            .into(),
            started_at_ms: time,
            finished_at_ms: Some(time + 100),
            status: if fail {
                RunStatus::Fail
            } else {
                RunStatus::Pass
            },
            boot_crash_delta: 0,
            avc_delta: 0,
            summary_json: summary.to_string(),
        })
        .unwrap();
    if mode == "empty" {
        return;
    }
    store
        .insert_stage_timing(&StageTimingRecord {
            id: None,
            run_id: id.into(),
            boot_index: 0,
            from_state: "REBOOTING_WAIT".into(),
            to_state: "HMOS_ONLINE".into(),
            elapsed_ms: 100,
        })
        .unwrap();
    if mode == "partial" {
        return;
    }
    store
        .insert_metric_sample(&MetricSampleRecord {
            id: None,
            run_id: id.into(),
            pts_us: 10,
            wall_ms: if mode == "outside" { 1 } else { time },
            metric_name: "fps_primary".into(),
            metric_value: if mode == "out_of_range" { -8. } else { 60. },
            display_id: 0,
        })
        .unwrap();
}
#[test]
fn latest_outcome() {
    let root = std::env::var_os("UNIODECK_STATE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.build_tmp/test-core-state")
        });
    assert!(!is_forbidden_ram_tmp(&root));
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let store = SqliteStore::open_in_state_dir(dir.path()).unwrap();
    store
        .upsert_device(&DeviceRecord {
            device_id: "d".into(),
            alias: "d".into(),
            adapter: "mock".into(),
            os_family: "test".into(),
            last_seen_ms: 0,
            peer_pubkey_hex: None,
            last_wifi_addr: None,
        })
        .unwrap();
    seed(&store, "base", "a", 1, "pass");
    let mut bad = 0;
    for mode in [
        "pass",
        "fail",
        "skip",
        "legacy",
        "pending",
        "unknown",
        "conflict",
        "partial",
        "empty",
        "tie",
        "suite",
        "other_step",
        "outside",
        "out_of_range",
        "partial_count",
        "missing_skipped",
    ] {
        seed(&store, &format!("old-{mode}"), mode, 2, "pass");
        seed(
            &store,
            mode,
            mode,
            if mode == "tie" { 2 } else { 3 },
            if mode == "tie" { "fail" } else { mode },
        );
        for (a, b) in [("a", mode), (mode, "a")] {
            let report: Value =
                serde_json::to_value(diff_builds(&store, "d", a, b).unwrap()).unwrap();
            let id = &report[if a == "a" {
                "candidate_run_id"
            } else {
                "baseline_run_id"
            }];
            println!(
                "case={mode} builds={a}/{b} latest={id} verdict={} performance={}",
                report["verdict"], report["performance_verdict"]
            );
            assert_eq!(outcome::diff_ok(&report, "d", a, b), mode == "pass");
            if matches!(mode, "fail" | "skip" | "pending") {
                assert_eq!(report["performance_verdict"], "PASS");
            }
            bad += usize::from(id != mode || (report["verdict"] == "PASS") != (mode == "pass"));
        }
    }
    println!("cases=32 wrong={bad}");
    assert_eq!(bad, 0);
}
