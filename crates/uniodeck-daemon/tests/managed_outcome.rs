#![allow(clippy::unwrap_used)]
//! In-memory HTTP only. No listener, discovery, registry file or physical transport.
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uniodeck_adapters::DeviceIdentity;
use uniodeck_core::outcome::{diff_ok, run_ok};
use uniodeck_daemon::*;
use uniodeck_proto::TelemetrySnapshot;
struct Fixture {
    _dir: tempfile::TempDir,
    app: Router,
    state: Arc<AppState>,
    dev: Arc<ManagedDevice>,
}
impl Fixture {
    async fn new() -> Self {
        let state_root = std::env::var_os("UNIODECK_STATE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.build_tmp/test-state")
            });
        assert!(!uniodeck_core::is_forbidden_ram_tmp(&state_root));
        std::fs::create_dir_all(&state_root).unwrap();
        let dir = tempfile::tempdir_in(state_root).unwrap();
        let runtime_info = DaemonRuntimeInfo::generate_for_addr("127.0.0.1:0".parse().unwrap());
        let tokens = runtime_info.token_config();
        let devices = Arc::new(
            DeviceManager::new(
                dir.path().join("state"),
                tokens.clone(),
                None,
                Default::default(),
            )
            .unwrap(),
        );
        let dev = devices
            .register_simulated_device(DeviceIdentity {
                device_id: "sim".into(),
                serial: "SIM-1".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let state = Arc::new(AppState {
            tokens,
            devices,
            runtime_info,
            origin_allowlist: OriginAllowlist::new(0, &[]),
        });
        Self {
            _dir: dir,
            dev,
            app: build_router(state.clone(), None),
            state,
        }
    }
    async fn call(&self, path: &str, data: Option<Value>) -> (u16, Value) {
        let req = Request::builder()
            .uri(path)
            .method(if data.is_some() { "POST" } else { "GET" })
            .header(
                "authorization",
                format!("Bearer {}", self.state.tokens.agent_token),
            )
            .header("x-uniodeck-caller", "orca_session_id:Case-A")
            .header("content-type", "application/json")
            .body(Body::from(data.map(|v| v.to_string()).unwrap_or_default()))
            .unwrap();
        let r = self.app.clone().oneshot(req).await.unwrap();
        let code = r.status().as_u16();
        let body = to_bytes(r.into_body(), 131072).await.unwrap();
        (code, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
    async fn suite(
        &self,
        build: &str,
        yaml: &str,
        soc: Option<u8>,
        override_delta: Option<i64>,
    ) -> Value {
        if let Some(soc_pct) = soc {
            self.dev.model_next_battery(soc_pct, 4070, Some(false));
        }
        let (code, v) = self
            .call(
                "/api/v1/devices/sim/regression",
                Some(json!({"build_tag":build,"suite_yaml":yaml,"crash_delta":override_delta})),
            )
            .await;
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["ok"], run_ok(&v, "sim", build));
        let db = self
            .state
            .devices
            .store()
            .get_run(v["run_id"].as_str().unwrap())
            .unwrap()
            .unwrap();
        let report: Value =
            serde_json::from_slice(&std::fs::read(v["report_path"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(
            report,
            serde_json::from_str::<Value>(&db.summary_json).unwrap()
        );
        for key in [
            "status",
            "complete",
            "recovery",
            "failed",
            "passed",
            "skipped",
            "suite_name",
        ] {
            assert_eq!(v[key], report[key]);
        }
        eprintln!(
            "{build} {} passed={} failed={} skipped={} complete={} recovery={} timings={} metrics={}",
            v["status"],
            v["passed"],
            v["failed"],
            v["skipped"],
            v["complete"],
            v["recovery"],
            report["stage_count"],
            report["metric_count"]
        );
        v
    }
    async fn diff(&self, pass: bool) {
        let (code, v) = self
            .call(
                "/api/v1/baselines/diff?device_id=sim&baseline_build=a&candidate_build=b",
                None,
            )
            .await;
        eprintln!("diff={} overall={}", v["verdict"], v["overall_verdict"]);
        assert_eq!(code, 200);
        if pass {
            eprintln!("BOOT_REPORT={v}");
        }
        assert_eq!(diff_ok(&v, "sim", "a", "b"), pass, "{v}");
    }
}
#[tokio::test]
async fn response_and_storage() {
    let f = Fixture::new().await;
    for path in ["/api/v1/devices/physical/status", "/ws/v1/devices/physical"] {
        assert!(f.call(path, None).await.0 >= 400);
    }
    assert_eq!(
        f.call("/api/v1/devices/sim/status?preflight=true", None)
            .await
            .0,
        403
    );
    let (_, list) = f.call("/api/v1/devices", None).await;
    assert_eq!(list["devices"][0]["simulated"], true);
    let yaml = "steps:\n  - action: sleep\n    duration_ms: 120\n  - action: assert_telemetry\n    min_soc_pct: 60";
    for build in ["a", "b"] {
        assert!(run_ok(
            &f.suite(build, yaml, Some(72), None).await,
            "sim",
            build
        ));
    }
    // Waiting and checking SOC cannot establish boot performance.
    f.diff(false).await;
    let (_, report) = f
        .call(
            "/api/v1/baselines/diff?device_id=sim&baseline_build=a&candidate_build=b",
            None,
        )
        .await;
    assert!(report["baseline_cold_boot_ms"].is_null());
    assert_eq!(report["metrics_diff"], json!([]));
    // Independent positive comparison with actual boot-shaped fixture records.
    for build in ["a", "b"] {
        boot(&f, build);
    }
    f.diff(true).await;
    let rejected = f
        .call(
            "/api/v1/devices/sim/regression",
            Some(json!({"build_tag":"b","suite_path":"missing.yaml"})),
        )
        .await;
    assert!(rejected.0 >= 400);
    let last = f
        .state
        .devices
        .store()
        .latest_run_for_build("sim", "b")
        .unwrap()
        .unwrap();
    assert_eq!(last.status, uniodeck_core::RunStatus::Fail);
    assert!(last.finished_at_ms.is_some());
    f.diff(false).await;
    for (suite, soc, delta) in [
        (yaml, Some(51), None),
        (yaml, None, None),
        (yaml, Some(72), Some(0)),
        ("steps: []", Some(72), None),
        ("steps:\n  - action: power_guard", Some(72), None),
    ] {
        let r = f.suite("b", suite, soc, delta).await;
        if suite.ends_with("power_guard") {
            assert_eq!(r["skipped"], 1);
            assert_eq!(r["failed"], 0);
        }
        assert!(!run_ok(&r, "sim", "b"));
        f.diff(false).await;
    }
}

#[tokio::test]
async fn status_headers() {
    let f = Fixture::new().await;
    for token in [&f.state.tokens.agent_token, &f.state.tokens.human_token] {
        for route in ["status", "takeover"] {
            for id in [
                "",
                "agent-readonly",
                "human-operator",
                "uniodeck-cli",
                "py-sdk-123",
                " bad",
                "bad ",
                "any:",
                "a,b",
                "double",
                "double_token",
                "a:b",
                "opaque",
            ] {
                let mut req = Request::builder()
                    .uri(format!("/api/v1/devices/sim/{route}"))
                    .header("authorization", format!("Bearer {token}"));
                if !id.is_empty() {
                    req = req.header("x-uniodeck-caller", id);
                }
                if id == "double" {
                    req = req.header("x-uniodeck-caller", "other");
                }
                if id == "double_token" {
                    req = req.header("authorization", format!("Bearer {token}"));
                }
                let r = f
                    .app
                    .clone()
                    .oneshot(req.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let good = matches!(id, "a:b" | "opaque");
                assert_eq!(r.status().is_success(), good, "{route} {id:?}");
                if good {
                    let v: Value =
                        serde_json::from_slice(&to_bytes(r.into_body(), 65536).await.unwrap())
                            .unwrap();
                    assert_eq!(v["live_read"], false);
                }
            }
        }
    }
}
#[tokio::test]
async fn stale_or_vacuous_simulation_is_incomplete() {
    let f = Fixture::new().await;
    f.dev.supply_simulation(
        TelemetrySnapshot {
            soc_pct: 85,
            battery_mv: 4100,
            ..Default::default()
        },
        73,
        Some(false),
    );
    let stale=f.suite("previous", "steps:\n  - action: sleep\n    duration_ms: 15\n  - action: assert_telemetry\n    min_soc_pct: 1", None,None).await;
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["metric_count"], 0);
    for yaml in [
        "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    primary_dpms_on: false",
        "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    max_temp_decidegc: 0",
        "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    brightness_max: 0",
        "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    min_soc_pct: 99\n    min_soc_pct: 1",
        "steps:\n  - action: sleep\n    duration_ms: 2050\n  - action: assert_telemetry\n    min_soc_pct: 60",
        "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry",
    ] {
        let result = f.suite("stale", yaml, Some(72), None).await;
        assert_eq!(result["complete"], false);
        assert_eq!(result["ok"], false);
    }
}

fn boot(f: &Fixture, build: &str) {
    use uniodeck_core::{MetricSampleRecord, RunRecord, RunStatus, StageTimingRecord, outcome};
    let store = f.state.devices.store();
    let time = store
        .latest_run_for_build("sim", build)
        .unwrap()
        .unwrap()
        .started_at_ms
        + 1;
    let id = format!("synthetic-{build}");
    let stage = StageTimingRecord {
        id: None,
        run_id: id.clone(),
        boot_index: 1,
        from_state: "REBOOTING_WAIT".into(),
        to_state: "HMOS_ONLINE".into(),
        elapsed_ms: 10,
    };
    let metric = MetricSampleRecord {
        id: None,
        run_id: id.clone(),
        pts_us: 10000,
        wall_ms: time + 10,
        metric_name: "fps_primary".into(),
        metric_value: 60.,
        display_id: 0,
    };
    let mut summary = json!({"simulated":true,"run_id":id,"device_id":"sim","build_tag":build,"suite_name":"boot-sequence","status":"pass","complete":true,"passed":1,"failed":0,"skipped":0,"recovery":"not_required","crash_delta":0,"avc_delta":0,"stage_count":1,"metric_count":1,"steps":[{"index":0,"name":"boot","action":"cold_boot","ok":true,"skipped":false}]});
    outcome::bind_capture(
        &mut summary,
        time,
        time + 10,
        json!([["cold_boot", "boot", {}]]),
        std::slice::from_ref(&stage),
        std::slice::from_ref(&metric),
    );
    store
        .insert_run(&RunRecord {
            run_id: id,
            device_id: "sim".into(),
            build_tag: build.into(),
            suite_name: "boot-sequence".into(),
            started_at_ms: time,
            finished_at_ms: Some(time + 10),
            status: RunStatus::Pass,
            boot_crash_delta: 0,
            avc_delta: 0,
            summary_json: summary.to_string(),
        })
        .unwrap();
    store.insert_stage_timing(&stage).unwrap();
    store.insert_metric_sample(&metric).unwrap();
}
#[tokio::test]
async fn offline_model_and_hil() {
    let f = Fixture::new().await;
    let dev = f
        .state
        .devices
        .register_offline_model(DeviceIdentity {
            device_id: "model".into(),
            serial: "offline".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(dev.is_simulated());
    for path in ["/api/v1/hil/status", "/api/v1/hil/status?q=x"] {
        assert_eq!(f.call(path, None).await.0, 200);
    }
    let (_,v)=f.call("/api/v1/devices/model/regression",Some(json!({"suite_yaml":"steps:\n  - action: sleep\n    duration_ms: 8\n  - action: assert_telemetry\n    min_soc_pct: 1","build_tag":"model"}))).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["simulated"], true);
}

#[tokio::test]
async fn migrated_simulation_registration() {
    let f = Fixture::new().await;
    for serial in ["SIM-T", "sim-lower", "SIM_U", "OFFLINEH26401"] {
        let identity = DeviceIdentity {
            device_id: format!("offline-{serial}"),
            serial: serial.into(),
            ..Default::default()
        };
        let legacy = f
            .state
            .devices
            .register_device(identity.clone())
            .await
            .is_ok();
        let explicit = f
            .state
            .devices
            .register_simulated_device(identity)
            .await
            .unwrap()
            .is_simulated();
        assert_eq!(legacy, serial != "OFFLINEH26401");
        assert!(explicit);
        eprintln!("{serial} legacy={legacy} explicit={explicit}");
    }
    let (code, _) = f
        .call(
            "/api/v1/devices/sim/regression",
            Some(json!({"build_tag":"local","suite_path":"samples/example.yaml"})),
        )
        .await;
    let row = f
        .state
        .devices
        .store()
        .latest_run_for_build("sim", "local")
        .unwrap()
        .unwrap();
    eprintln!(
        "nested path HTTP={code} latest={:?} finished={:?}",
        row.status, row.finished_at_ms
    );
    assert!(
        code >= 400 && row.finished_at_ms.is_some() && row.status == uniodeck_core::RunStatus::Fail
    );
}
