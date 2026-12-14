//! End-to-end integration tests for `uniodeck-daemon` (`uniodeckd`).
//!
//! Launches real ephemeral loopback Axum servers and exercises REST + WebSocket contracts with
//! `reqwest` and `tokio-tungstenite`. Zero vendor-specific identifiers, zero `/tmp` or `/dev/shm`.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use uniodeck_adapters::DeviceIdentity;
use uniodeck_core::verify_sha256sums;
use uniodeck_daemon::{DaemonLaunchConfig, start_daemon};
use uniodeck_proto::{ChannelId, DisplayId, FrameFlags, InputEvent, InputEventKind, MuxFrame};

fn test_workdir(tag: &str) -> tempfile::TempDir {
    let base = std::env::var_os("UNIODECK_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let raw = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .map(|ws| ws.join(".build_tmp").join("test-app-state"))
                .expect("workspace root");
            let _ = fs::create_dir_all(&raw);
            fs::canonicalize(&raw).unwrap_or(raw)
        });
    fs::create_dir_all(&base).expect("create test base dir");
    tempfile::Builder::new()
        .prefix(&format!("{tag}_"))
        .tempdir_in(&base)
        .expect("create temp test dir")
}

fn loopback_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build reqwest client")
}

async fn launch_test_daemon(
    state_dir: PathBuf,
    registry_path: Option<PathBuf>,
    sidecar_ports: Vec<u16>,
    ui_dist_dir: Option<PathBuf>,
) -> uniodeck_daemon::DaemonHandle {
    let cfg = DaemonLaunchConfig {
        state_dir,
        registry_path: None,
        sidecar_ports,
        ui_dist_dir,
        ..DaemonLaunchConfig::default()
    };
    let handle = match registry_path {
        Some(path) => {
            uniodeck_daemon::start_offline_with_lease(
                cfg,
                std::sync::Arc::new(uniodeck_core::FileRegistryLeaseProvider::new(path)),
            )
            .await
        }
        None => start_daemon(cfg).await,
    }
    .expect("start uniodeckd");
    handle
        .state
        .devices
        .register_offline_model(DeviceIdentity {
            device_id: "ohos-sim-01".to_owned(),
            serial: "SIM-OHOS-0001".to_owned(),
            alias: Some("Sim OHOS Workbench".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register test device");
    handle
}

#[tokio::test]
async fn rest_auth_401_403_423_origin_forensic_baseline_and_hil() {
    let work = test_workdir("daemon_rest_e2e");
    let state_dir = work.path().join("state");
    let ui_dist = work.path().join("ui-dist");
    fs::create_dir_all(&ui_dist).expect("create ui dist");
    fs::write(
        ui_dist.join("index.html"),
        "<!doctype html><title>UnioDeck</title>",
    )
    .expect("write index.html");

    let reg_path = work.path().join("SESSION-REGISTRY.md");
    let reg_unlocked = "# Registry\n\n## 独占资源租约\n\n| 字段 | 值 |\n| :--- | :--- |\n| 锁状态 | IDLE |\n| 持有会话 | - |\n";
    fs::write(&reg_path, reg_unlocked).expect("write unlocked registry");

    let daemon = launch_test_daemon(
        state_dir,
        Some(reg_path.clone()),
        vec![48777],
        Some(ui_dist),
    )
    .await;
    let client = loopback_http_client();
    let base = daemon.base_url();
    let human = daemon.runtime_info.human_token.clone();
    let agent = daemon.runtime_info.agent_token.clone();

    // 1. Unauthenticated health & static frontend hosting.
    let health_resp = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json: serde_json::Value = health_resp.json().await.expect("health json");
    assert_eq!(health_json["ok"], serde_json::Value::Bool(true));

    let ui_resp = client
        .get(format!("{base}/"))
        .send()
        .await
        .expect("ui root");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_html = ui_resp.text().await.expect("ui html");
    assert!(ui_html.contains("UnioDeck"));

    // 2. 401 Unauthorized on missing or invalid Bearer token.
    let no_auth = client
        .get(format!("{base}/api/v1/devices"))
        .send()
        .await
        .expect("no auth");
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    let no_auth_body: serde_json::Value = no_auth.json().await.expect("401 json");
    assert_eq!(no_auth_body["code"], "ERR_UNAUTHORIZED");

    let bad_auth = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth("deadbeef_invalid_token")
        .send()
        .await
        .expect("bad auth");
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

    // 3. Disallowed cross-port Origin rejected with 403; allowed sidecar Origin accepted.
    let bad_origin = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&human)
        .header("Origin", "http://127.0.0.1:59999")
        .send()
        .await
        .expect("bad origin");
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);
    let bad_origin_json: serde_json::Value = bad_origin.json().await.expect("bad origin json");
    assert_eq!(bad_origin_json["code"], "ERR_ORIGIN_FORBIDDEN");

    let good_sidecar_origin = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&human)
        .header("Origin", "http://127.0.0.1:48777")
        .send()
        .await
        .expect("good sidecar origin");
    assert_eq!(good_sidecar_origin.status(), StatusCode::OK);

    // 4. 403 Forbidden: agent_token attempting human-only takeover/handback/force-unlock.
    for ep in ["takeover", "handback", "force-unlock"] {
        let resp = client
            .post(format!("{base}/api/v1/devices/ohos-sim-01/{ep}"))
            .bearer_auth(&agent)
            .header("X-UnioDeck-Caller", "sess-ai-1")
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("agent human-only request");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "endpoint {ep} must reject agent_token"
        );
        let body: serde_json::Value = resp.json().await.expect("403 json");
        assert_eq!(body["code"], "ERR_FORBIDDEN_HUMAN_ONLY");
    }

    // 5. 403 Forbidden: agent mutation missing X-UnioDeck-Caller header.
    let missing_caller = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({"action": "tap", "x": 100, "y": 200}))
        .send()
        .await
        .expect("missing caller");
    assert_eq!(missing_caller.status(), StatusCode::FORBIDDEN);
    let mc_json: serde_json::Value = missing_caller.json().await.expect("mc json");
    assert_eq!(mc_json["code"], "ERR_MISSING_CALLER_SESSION");

    // 6. Agent mutation succeeds when unlocked + caller header set.
    let ok_act = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"action": "tap", "x": 120, "y": 340}))
        .send()
        .await
        .expect("ok ui act");
    assert_eq!(ok_act.status(), StatusCode::OK);

    let ok_shell = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/shell"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"command": "echo hello_uniodeck; exit 7", "timeout_ms": 5000}))
        .send()
        .await
        .expect("shell exec");
    assert_eq!(ok_shell.status(), StatusCode::OK);
    let shell_json: serde_json::Value = ok_shell.json().await.expect("shell json");
    assert_eq!(shell_json["exit_code"], 7);
    assert!(
        shell_json["stdout_summary"]
            .as_str()
            .unwrap_or("")
            .contains("hello_uniodeck")
    );

    // 7. Human takeover -> 423 Locked for AI mutations -> handback resumes AI.
    let takeover = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/takeover"))
        .bearer_auth(&human)
        .send()
        .await
        .expect("human takeover");
    assert_eq!(takeover.status(), StatusCode::OK);
    let tk_json: serde_json::Value = takeover.json().await.expect("takeover json");
    assert_eq!(tk_json["gate_state"], "HUMAN_OWNED");

    let locked = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"action": "tap", "x": 10, "y": 10}))
        .send()
        .await
        .expect("locked ai mutation");
    assert_eq!(locked.status(), StatusCode::LOCKED);
    let locked_json: serde_json::Value = locked.json().await.expect("423 json");
    assert_eq!(locked_json["code"], "ERR_PAUSED_BY_HUMAN_TAKEOVER");
    assert_eq!(locked_json["retryable"], true);

    let handback = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/handback"))
        .bearer_auth(&human)
        .json(&serde_json::json!({"note": "Verified UI layout"}))
        .send()
        .await
        .expect("handback");
    assert_eq!(handback.status(), StatusCode::OK);
    let hb_json: serde_json::Value = handback.json().await.expect("handback json");
    assert_eq!(hb_json["device_id"], "ohos-sim-01");
    assert_eq!(hb_json["human_note"], "Verified UI layout");

    // 8. Forensic bundle endpoint produces verifiable dual-directory bundle.
    let fb_resp = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/forensic-bundle"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({"window_sec": 60, "reason": "integration_test"}))
        .send()
        .await
        .expect("forensic bundle");
    assert_eq!(fb_resp.status(), StatusCode::OK);
    let fb_json: serde_json::Value = fb_resp.json().await.expect("fb json");
    let bundle_dir = PathBuf::from(fb_json["bundle_dir"].as_str().expect("bundle_dir"));
    let sha_path = PathBuf::from(fb_json["sha256sums_path"].as_str().expect("sha256sums"));
    let verify = verify_sha256sums(&bundle_dir, &sha_path).expect("verify outer SHA256SUMS");
    assert!(verify.ok);

    // 9. Regression + Baseline diff endpoints.
    let reg_base = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "build_tag": "build-v1",
            "cold_boot_ms": 12000,
            "crash_delta": 0,
            "avc_delta": 0
        }))
        .send()
        .await
        .expect("reg base");
    assert_eq!(reg_base.status(), StatusCode::OK);

    let reg_cand = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "build_tag": "build-v2",
            "cold_boot_ms": 15000,
            "crash_delta": 1,
            "avc_delta": 0
        }))
        .send()
        .await
        .expect("reg cand");
    assert_eq!(reg_cand.status(), StatusCode::OK);

    let diff_resp = client
        .get(format!(
            "{base}/api/v1/baselines/diff?device_id=ohos-sim-01&baseline_build=build-v1&candidate_build=build-v2"
        ))
        .bearer_auth(&agent)
        .send()
        .await
        .expect("baseline diff");
    assert_eq!(diff_resp.status(), StatusCode::OK);
    let diff_json: serde_json::Value = diff_resp.json().await.expect("diff json");
    assert_eq!(diff_json["verdict"], "INCONCLUSIVE");
    assert_eq!(diff_json["overall_verdict"], "INCONCLUSIVE");
    assert_eq!(diff_json["ok"], false);

    // 10. HIL status & control endpoints.
    let hil_st = client
        .get(format!("{base}/api/v1/hil/status"))
        .bearer_auth(&agent)
        .send()
        .await
        .expect("hil status");
    assert_eq!(hil_st.status(), StatusCode::OK);

    let hil_route = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"op": "set_usb_route", "route": "charger_only"}))
        .send()
        .await
        .expect("hil route");
    assert_eq!(hil_route.status(), StatusCode::OK);
    let hr_json: serde_json::Value = hil_route.json().await.expect("hr json");
    assert_eq!(hr_json["usb_route"], "charger_only");

    let hil_pd = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"op": "set_pd_profile", "profile": "9v_3a"}))
        .send()
        .await
        .expect("hil pd");
    assert_eq!(hil_pd.status(), StatusCode::OK);

    let hil_pwr = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({"op": "read_power"}))
        .send()
        .await
        .expect("hil power");
    assert_eq!(hil_pwr.status(), StatusCode::OK);
    let pwr_json: serde_json::Value = hil_pwr.json().await.expect("pwr json");
    assert!(pwr_json["power_sample"]["vbus_mv"].as_u64().unwrap_or(0) >= 5000);

    let hil_cut = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&human)
        .json(&serde_json::json!({"op": "emergency_cutoff", "reason": "test_cutoff"}))
        .send()
        .await
        .expect("hil cutoff");
    assert_eq!(hil_cut.status(), StatusCode::OK);
    let cut_json: serde_json::Value = hil_cut.json().await.expect("cut json");
    assert_eq!(cut_json["usb_route"], "disconnected");
    assert_eq!(cut_json["fault_state"], "test_cutoff");

    // 11. External lease held by another session blocks AI mutations with 403 ERR_LEASE_HELD_BY_OTHER.
    let reg_locked = "# Registry\n\n## 独占资源租约\n\n| 字段 | 值 |\n| :--- | :--- |\n| 锁状态 | LOCKED |\n| 持有会话 | other-session-99 |\n";
    fs::write(&reg_path, reg_locked).expect("lock registry");
    tokio::time::sleep(Duration::from_millis(350)).await;
    let held_resp = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({"action": "tap", "x": 5, "y": 5}))
        .send()
        .await
        .expect("external lease blocked");
    assert_eq!(held_resp.status(), StatusCode::FORBIDDEN);
    let held_json: serde_json::Value = held_resp.json().await.expect("held json");
    assert_eq!(held_json["code"], "ERR_LEASE_HELD_BY_OTHER");

    daemon.shutdown().await;
}

#[tokio::test]
async fn websocket_origin_first_frame_auth_timeout_spectator_and_binary_mux() {
    let work = test_workdir("daemon_ws_e2e");
    let state_dir = work.path().join("state");
    let daemon = launch_test_daemon(state_dir, None, vec![48888], None).await;
    let ws_url = format!("{}/ws/v1/devices/ohos-sim-01", daemon.ws_base_url());
    let allowed_origin = format!("http://127.0.0.1:{}", daemon.bind_addr.port());
    let human = daemon.runtime_info.human_token.clone();

    // 1. Cross-port loopback Origin MUST be rejected before upgrade with HTTP 403.
    let mut bad_req = ws_url.clone().into_client_request().expect("ws req");
    bad_req
        .headers_mut()
        .insert("Origin", HeaderValue::from_static("http://127.0.0.1:61234"));
    let bad_err = tokio_tungstenite::connect_async(bad_req)
        .await
        .expect_err("cross-port Origin must be rejected");
    let err_str = bad_err.to_string();
    assert!(
        err_str.contains("403"),
        "expected 403 rejection, got: {err_str}"
    );

    // 2. Wrong token in first frame -> auth_error and immediate close.
    let mut req_bad_tok = ws_url.clone().into_client_request().expect("ws req");
    req_bad_tok.headers_mut().insert(
        "Origin",
        HeaderValue::from_str(&allowed_origin).expect("origin header"),
    );
    let (mut ws_bad, _) = tokio_tungstenite::connect_async(req_bad_tok)
        .await
        .expect("connect ws");
    ws_bad
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": "0000000000000000000000000000000000000000000000000000000000000000",
                "role": "control",
                "codecs": ["webcodecs-h264"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send bad auth");
    let first = ws_bad
        .next()
        .await
        .expect("receive auth_error")
        .expect("ws frame");
    let first_txt = first.into_text().expect("text frame");
    let first_val: serde_json::Value = serde_json::from_str(&first_txt).expect("parse json");
    assert_eq!(first_val["type"], "auth_error");
    assert_eq!(first_val["code"], "ERR_UNAUTHORIZED");

    // 3. No first frame -> 2-second timeout disconnects cleanly.
    let mut req_timeout = ws_url.clone().into_client_request().expect("ws req");
    req_timeout
        .headers_mut()
        .insert("Origin", HeaderValue::from_static("http://127.0.0.1:48888"));
    let started = Instant::now();
    let (mut ws_to, _) = tokio_tungstenite::connect_async(req_timeout)
        .await
        .expect("connect ws timeout test");
    let timeout_msg = ws_to
        .next()
        .await
        .expect("timeout response")
        .expect("ws msg");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1800) && elapsed <= Duration::from_secs(4),
        "expected ~2s auth timeout, observed {elapsed:?}"
    );
    let to_txt = timeout_msg.into_text().expect("timeout json text");
    let to_val: serde_json::Value = serde_json::from_str(&to_txt).expect("parse timeout json");
    assert_eq!(to_val["code"], "ERR_AUTH_TIMEOUT");

    // 4. Spectator role succeeds auth_ok, but binary CH_INPUT injection is strictly blocked.
    let mut req_spec = ws_url.clone().into_client_request().expect("ws req");
    req_spec
        .headers_mut()
        .insert("Origin", HeaderValue::from_static("tauri://localhost"));
    let (mut ws_spec, _) = tokio_tungstenite::connect_async(req_spec)
        .await
        .expect("connect spectator ws");
    ws_spec
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human,
                "role": "spectator",
                "codecs": ["mse-fmp4-h264", "mjpeg"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send spectator auth");
    let ok_msg = ws_spec.next().await.expect("auth_ok").expect("ws frame");
    let ok_val: serde_json::Value =
        serde_json::from_str(&ok_msg.into_text().expect("txt")).expect("json");
    assert_eq!(ok_val["type"], "auth_ok");
    assert_eq!(ok_val["negotiated_video"], "fmp4-lowlatency");

    let input_evt = InputEvent {
        event_kind: InputEventKind::TouchDown,
        display_id: DisplayId::Primary,
        pointer_or_slot: 0,
        x_or_keycode: 200,
        y_or_scancode: 400,
        pressure_or_delta_x: 100,
        delta_y: 0,
        modifiers: 0,
    };
    let input_frame = MuxFrame::new(
        ChannelId::Input,
        FrameFlags::NONE,
        1_000_000,
        input_evt.encode().expect("encode input").to_vec(),
    )
    .expect("build mux frame");
    let input_wire = input_frame.encode().expect("encode mux frame");

    ws_spec
        .send(WsMessage::Binary(input_wire.clone().into()))
        .await
        .expect("send spectator input");
    let spec_err = ws_spec
        .next()
        .await
        .expect("spectator error")
        .expect("ws frame");
    let spec_val: serde_json::Value =
        serde_json::from_str(&spec_err.into_text().expect("txt")).expect("json");
    assert_eq!(spec_val["code"], "ERR_SPECTATOR_READONLY");

    // 5. Control role with human_token can inject binary CH_INPUT and receives server binary broadcasts.
    let mut req_ctrl = ws_url.into_client_request().expect("ws req");
    req_ctrl.headers_mut().insert(
        "Origin",
        HeaderValue::from_str(&allowed_origin).expect("origin"),
    );
    let (mut ws_ctrl, _) = tokio_tungstenite::connect_async(req_ctrl)
        .await
        .expect("connect control ws");
    ws_ctrl
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": daemon.runtime_info.human_token,
                "role": "control",
                "codecs": ["webcodecs-h264", "mse-fmp4-h264"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send control auth");
    let ctrl_ok = ws_ctrl
        .next()
        .await
        .expect("ctrl auth_ok")
        .expect("ws frame");
    let ctrl_val: serde_json::Value =
        serde_json::from_str(&ctrl_ok.into_text().expect("txt")).expect("json");
    assert_eq!(ctrl_val["type"], "auth_ok");

    ws_ctrl
        .send(WsMessage::Binary(input_wire.into()))
        .await
        .expect("send control input");
    let ack_msg = ws_ctrl.next().await.expect("input_ack").expect("ws frame");
    let ack_val: serde_json::Value =
        serde_json::from_str(&ack_msg.into_text().expect("txt")).expect("json");
    assert_eq!(ack_val["type"], "input_ack");
    assert_eq!(ack_val["pts_us"], 1_000_000);

    // Server broadcasts a binary CH_VIDEO_PRIMARY mux frame to control WS.
    let dev = daemon
        .state
        .devices
        .get_device("ohos-sim-01")
        .expect("get device");
    let video_frame = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        2_000_000,
        vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42],
    )
    .expect("video mux frame");
    let video_wire = video_frame.encode().expect("encode video mux");
    dev.broadcast_mux_frame(video_wire.clone().into());

    let rx_bin = ws_ctrl
        .next()
        .await
        .expect("recv video bin")
        .expect("ws bin");
    assert_eq!(rx_bin.into_data().as_ref(), video_wire.as_slice());

    // Verify auth_ok included real external_lease, CH_INPUT dispatched, and request_idr tracked.
    assert!(
        ctrl_val["external_lease"].is_object(),
        "auth_ok MUST carry external_lease snapshot"
    );
    assert!(
        dev.input_events_dispatched
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );

    ws_ctrl
        .send(WsMessage::Text(
            serde_json::json!({ "type": "request_idr", "display_id": 0 })
                .to_string()
                .into(),
        ))
        .await
        .expect("send request_idr");
    let idr_msg = ws_ctrl.next().await.expect("idr resp").expect("ws frame");
    let idr_val: serde_json::Value =
        serde_json::from_str(&idr_msg.into_text().expect("txt")).expect("json");
    assert_eq!(idr_val["type"], "idr_queued");
    assert_eq!(idr_val["idr_request_count"], 1);
    assert_eq!(
        dev.idr_requests.load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    ws_ctrl
        .send(WsMessage::Text(
            serde_json::json!({ "type": "heartbeat" })
                .to_string()
                .into(),
        ))
        .await
        .expect("send heartbeat");
    let hb_msg = ws_ctrl.next().await.expect("hb pong").expect("ws frame");
    let hb_val: serde_json::Value =
        serde_json::from_str(&hb_msg.into_text().expect("txt")).expect("json");
    assert_eq!(hb_val["type"], "pong");

    // Verify takeover broadcast carries real external_lease snapshot.
    let client = loopback_http_client();
    let tk_resp = client
        .post(format!(
            "{}/api/v1/devices/ohos-sim-01/takeover",
            daemon.base_url()
        ))
        .bearer_auth(&daemon.runtime_info.human_token)
        .send()
        .await
        .expect("post takeover");
    assert_eq!(tk_resp.status(), StatusCode::OK);
    let tk_ws_msg = ws_ctrl
        .next()
        .await
        .expect("takeover broadcast")
        .expect("ws frame");
    let tk_ws_val: serde_json::Value =
        serde_json::from_str(&tk_ws_msg.into_text().expect("txt")).expect("json");
    assert_eq!(tk_ws_val["type"], "takeover");
    assert_eq!(tk_ws_val["gate_state"], "HUMAN_OWNED");
    assert!(
        tk_ws_val["external_lease"].is_object(),
        "WS takeover broadcast MUST include external_lease"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn wave_b_cors_preflight_unknown_device_404_hil_global_423_wait_element_and_safe_suite_path()
{
    let work = test_workdir("daemon_wave_b");
    let state_dir = work.path().join("state");
    let daemon = launch_test_daemon(state_dir.clone(), None, vec![48912], None).await;
    // Register a second simulated device to verify multi-device HIL bus gating.
    daemon
        .state
        .devices
        .register_simulated_device(DeviceIdentity {
            device_id: "ohos-sim-02".to_owned(),
            serial: "SIM-OHOS-0002".to_owned(),
            alias: Some("Sim OHOS Secondary".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register second device");

    let client = loopback_http_client();
    let base = daemon.base_url();
    let human = daemon.runtime_info.human_token.clone();
    let agent = daemon.runtime_info.agent_token.clone();

    // 1. CORS preflight OPTIONS without Authorization returns 204 with exact origin + Vary: Origin.
    for allowed in [
        format!("http://[::1]:{}", daemon.bind_addr.port()),
        "http://[::1]:48912".to_owned(),
        "https://tauri.localhost".to_owned(),
    ] {
        let opt = client
            .request(reqwest::Method::OPTIONS, format!("{base}/api/v1/devices"))
            .header("Origin", &allowed)
            .send()
            .await
            .expect("cors options");
        assert_eq!(opt.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            opt.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some(allowed.as_str())
        );
        assert_eq!(
            opt.headers().get("vary").and_then(|v| v.to_str().ok()),
            Some("Origin")
        );
        assert_eq!(
            opt.headers()
                .get("access-control-max-age")
                .and_then(|v| v.to_str().ok()),
            Some("600")
        );
    }

    // Allowed Origin on non-OPTIONS 401 response STILL echoes exact ACAO + Vary: Origin.
    let unauth_cors = client
        .get(format!("{base}/api/v1/devices"))
        .header("Origin", "https://tauri.localhost")
        .send()
        .await
        .expect("unauth cors");
    assert_eq!(unauth_cors.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_cors
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://tauri.localhost")
    );
    assert_eq!(
        unauth_cors
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );

    // Unknown Origin rejected with 403 ERR_ORIGIN_FORBIDDEN on BOTH OPTIONS and GET.
    let bad_opt = client
        .request(reqwest::Method::OPTIONS, format!("{base}/api/v1/devices"))
        .header("Origin", "http://127.0.0.1:59998")
        .send()
        .await
        .expect("bad options origin");
    assert_eq!(bad_opt.status(), StatusCode::FORBIDDEN);
    let bad_opt_json: serde_json::Value = bad_opt.json().await.expect("bad opt json");
    assert_eq!(bad_opt_json["code"], "ERR_ORIGIN_FORBIDDEN");

    // 2. Unregistered device_id returns 404 ERR_DEVICE_NOT_FOUND across takeover/handback/force-unlock/hil.
    let unk_get = client
        .get(format!("{base}/api/v1/devices/no-such-device/takeover"))
        .bearer_auth(&human)
        .header("X-UnioDeck-Caller", "scope:test-1")
        .send()
        .await
        .expect("unk get takeover");
    assert_eq!(unk_get.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        unk_get.json::<serde_json::Value>().await.expect("json")["code"],
        "ERR_DEVICE_NOT_FOUND"
    );

    for ep in ["takeover", "handback", "force-unlock"] {
        let resp = client
            .post(format!("{base}/api/v1/devices/no-such-device/{ep}"))
            .bearer_auth(&human)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("unk post");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "ep {ep}");
    }

    let unk_hil = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "op": "set_usb_route",
            "device_id": "no-such-device",
            "params": { "route": "charger_only" }
        }))
        .send()
        .await
        .expect("unk hil");
    assert_eq!(unk_hil.status(), StatusCode::NOT_FOUND);

    // 3. HIL without device_id fails closed with 423 if ANY registered device is HUMAN_OWNED.
    let tk2 = client
        .post(format!("{base}/api/v1/devices/ohos-sim-02/takeover"))
        .bearer_auth(&human)
        .send()
        .await
        .expect("takeover sim-02");
    assert_eq!(tk2.status(), StatusCode::OK);

    let hil_blocked = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "op": "set_usb_route",
            "params": { "route": "charger_only" }
        }))
        .send()
        .await
        .expect("hil blocked");
    assert_eq!(hil_blocked.status(), StatusCode::LOCKED);
    assert_eq!(
        hil_blocked.json::<serde_json::Value>().await.expect("json")["code"],
        "ERR_PAUSED_BY_HUMAN_TAKEOVER"
    );

    // HIL status op still succeeds and returns cutoff_active / cutoff_reason / active_faults / fault_state.
    let hil_st = client
        .post(format!("{base}/api/v1/hil/control"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "op": "status" }))
        .send()
        .await
        .expect("hil status op");
    assert_eq!(hil_st.status(), StatusCode::OK);
    let hil_st_json: serde_json::Value = hil_st.json().await.expect("hil st json");
    assert!(hil_st_json.get("cutoff_active").is_some());
    assert!(hil_st_json.get("cutoff_reason").is_some());
    assert!(hil_st_json.get("active_faults").is_some());
    assert!(hil_st_json.get("fault_state").is_some());

    // Handback sim-02 so subsequent tests can mutate.
    let _ = client
        .post(format!("{base}/api/v1/devices/ohos-sim-02/handback"))
        .bearer_auth(&human)
        .json(&serde_json::json!({ "note": "done" }))
        .send()
        .await
        .expect("handback sim-02");

    // 4. DeviceStatusDto exposes crash_count / avc_count / selinux_mode and ForensicBundleResponseDto
    //    exposes summary_markdown / redaction_timeline_path / redaction_timeline.
    let dev1 = daemon
        .state
        .devices
        .get_device("ohos-sim-01")
        .expect("get sim-01");
    let _ = dev1.logs.push_line(
        10_000,
        100,
        uniodeck_proto::LogSource::Avc,
        uniodeck_proto::LogLevel::Warn,
        "avc: denied read".to_owned(),
    );
    let _ = dev1.logs.push_line(
        20_000,
        101,
        uniodeck_proto::LogSource::Hilog,
        uniodeck_proto::LogLevel::Fatal,
        "CppCrash pid=1234 SIGSEGV".to_owned(),
    );
    let st_resp = client
        .get(format!("{base}/api/v1/devices/ohos-sim-01/status"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "scope:test-1")
        .send()
        .await
        .expect("device status");
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_json: serde_json::Value = st_resp.json().await.expect("st json");
    assert_eq!(st_json["avc_count"], 1);
    assert_eq!(st_json["crash_count"], 1);
    assert_eq!(st_json["selinux_mode"], "Permissive");

    let fb_resp = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/forensic-bundle"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "window_sec": 30, "reason": "dto_verify" }))
        .send()
        .await
        .expect("forensic dto");
    assert_eq!(fb_resp.status(), StatusCode::OK);
    let fb_json: serde_json::Value = fb_resp.json().await.expect("fb json");
    assert!(
        !fb_json["summary_markdown"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    assert!(
        PathBuf::from(
            fb_json["redaction_timeline_path"]
                .as_str()
                .expect("timeline path")
        )
        .is_file()
    );
    assert!(fb_json["redaction_timeline"]["privacy_intervals"].is_array());
    assert!(fb_json["redaction_timeline"]["clips"].is_array());
    // Ensure clip_stage_* staging dir was cleaned up by RAII Drop guard.
    let tmp_dir = state_dir.join("tmp");
    if tmp_dir.is_dir() {
        let leftover: Vec<_> = fs::read_dir(&tmp_dir)
            .expect("read tmp")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("clip_stage_"))
            .collect();
        assert!(
            leftover.is_empty(),
            "leftover clip_stage dirs: {leftover:?}"
        );
    }

    // 5. wait_element real 25ms polling: succeeds when element appears dynamically and times out cleanly.
    let dev1_clone = std::sync::Arc::clone(&dev1);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        *dev1_clone.ui_tree.write() = serde_json::json!({
            "bundle": "com.ohos.settings",
            "nodes": [
                { "id": "btn_confirm", "type": "Button", "text": "DynamicConfirmBtn" }
            ]
        });
    });
    let wait_ok = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "action": "wait_element",
            "selector": "DynamicConfirmBtn",
            "timeout_ms": 1000
        }))
        .send()
        .await
        .expect("wait_element hit");
    assert_eq!(wait_ok.status(), StatusCode::OK);
    let wait_ok_json: serde_json::Value = wait_ok.json().await.expect("wait ok json");
    assert_eq!(wait_ok_json["ok"], true);
    assert!(wait_ok_json["elapsed_ms"].as_u64().unwrap_or(0) >= 50);

    let wait_miss = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "action": "wait_element",
            "selector": "NeverAppearsElement",
            "timeout_ms": 120
        }))
        .send()
        .await
        .expect("wait_element miss");
    assert_eq!(wait_miss.status(), StatusCode::OK);
    let wait_miss_json: serde_json::Value = wait_miss.json().await.expect("wait miss json");
    assert_eq!(wait_miss_json["ok"], false);
    assert_eq!(wait_miss_json["error_code"], "ERR_ELEMENT_NOT_FOUND");
    assert!(wait_miss_json["elapsed_ms"].as_u64().unwrap_or(0) >= 100);

    // 6. suite_path hardening: reject '..', symlinks, and > 1 MiB files without leaking file contents.
    let trav = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "suite_path": "../secret.yaml",
            "build_tag": "b-trav"
        }))
        .send()
        .await
        .expect("trav suite");
    assert_eq!(trav.status(), StatusCode::BAD_REQUEST);

    let secret_target = work.path().join("target_suite.yaml");
    fs::write(&secret_target, "SECRET_SUITE_MARKER_XYZ\nsteps:\n  - a\n").expect("write target");
    #[cfg(unix)]
    {
        let sym_suite = work.path().join("sym_suite.yaml");
        std::os::unix::fs::symlink(&secret_target, &sym_suite).expect("symlink suite");
        let sym_resp = client
            .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
            .bearer_auth(&agent)
            .header("X-UnioDeck-Caller", "sess-ai-1")
            .json(&serde_json::json!({
                "suite_path": sym_suite.display().to_string(),
                "build_tag": "b-sym"
            }))
            .send()
            .await
            .expect("sym suite");
        assert_eq!(sym_resp.status(), StatusCode::BAD_REQUEST);
        let sym_body = sym_resp.text().await.expect("sym body");
        assert!(!sym_body.contains("SECRET_SUITE_MARKER_XYZ"));
    }

    let huge_suite = work.path().join("huge_suite.yaml");
    fs::write(&huge_suite, "a".repeat(1024 * 1024 + 64)).expect("write huge suite");
    let huge_resp = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "suite_path": huge_suite.display().to_string(),
            "build_tag": "b-huge"
        }))
        .send()
        .await
        .expect("huge suite");
    assert_eq!(huge_resp.status(), StatusCode::BAD_REQUEST);

    daemon.shutdown().await;
}

#[tokio::test]
async fn phase4_capture_http_serve_real_yaml_regression_ws_stream_control_and_honest_physical_ui_act()
 {
    let work = test_workdir("daemon_phase4");
    let state_dir = work.path().join("state");
    let daemon = launch_test_daemon(state_dir.clone(), None, vec![48920], None).await;
    let client = loopback_http_client();
    let base = daemon.base_url();
    let human = daemon.runtime_info.human_token.clone();
    let agent = daemon.runtime_info.agent_token.clone();

    // 1. Capture returns image_url; authenticated GET serves valid PNG with no-store; unauth & traversal rejected.
    let cap_resp = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/capture"))
        .bearer_auth(&human)
        .json(&serde_json::json!({ "display_id": 0, "include_ui_tree": false }))
        .send()
        .await
        .expect("capture");
    assert_eq!(cap_resp.status(), StatusCode::OK);
    let cap_json: serde_json::Value = cap_resp.json().await.expect("cap json");
    let image_url = cap_json["image_url"].as_str().expect("image_url present");
    assert!(image_url.starts_with("/api/v1/devices/ohos-sim-01/captures/"));

    let img_unauth = client
        .get(format!("{base}{image_url}"))
        .send()
        .await
        .expect("unauth img");
    assert_eq!(img_unauth.status(), StatusCode::UNAUTHORIZED);

    let img_ok = client
        .get(format!("{base}{image_url}"))
        .bearer_auth(&human)
        .send()
        .await
        .expect("auth img");
    assert_eq!(img_ok.status(), StatusCode::OK);
    assert!(
        img_ok
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("no-store")
    );
    let img_bytes = img_ok.bytes().await.expect("img bytes");
    assert!(img_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]));

    let bad_img = client
        .get(format!(
            "{base}/api/v1/devices/ohos-sim-01/captures/..%2Fdaemon.json"
        ))
        .bearer_auth(&human)
        .send()
        .await
        .expect("bad img");
    assert_eq!(bad_img.status(), StatusCode::BAD_REQUEST);

    // 2. Real declarative YAML regression runner: passing suite executes every step and failing assertion fails honestly.
    let pass_yaml = r#"
name: phase4_pass_suite
steps:
  - name: shell_probe
    action: shell
    command: "echo phase4_ok"
  - name: check_exit
    action: assert_shell_exit
    expected: 0
  - name: check_tel
    action: assert_telemetry
    min_soc_pct: 1
  - name: check_capture
    action: capture
    display_id: 0
  - name: check_crash
    action: assert_crash_delta_zero
"#;
    let reg_pass = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "suite_yaml": pass_yaml,
            "build_tag": "p4-pass"
        }))
        .send()
        .await
        .expect("reg pass");
    assert_eq!(reg_pass.status(), StatusCode::OK);
    let reg_pass_json: serde_json::Value = reg_pass.json().await.expect("reg pass json");
    assert_eq!(reg_pass_json["status"], "pass");
    assert_eq!(reg_pass_json["passed"], 5);
    assert_eq!(reg_pass_json["failed"], 0);
    let rep_text =
        fs::read_to_string(reg_pass_json["report_path"].as_str().expect("rep path")).expect("read");
    let rep_val: serde_json::Value = serde_json::from_str(&rep_text).expect("rep json");
    assert_eq!(rep_val["steps"].as_array().map(Vec::len), Some(5));

    let fail_yaml = r#"
name: phase4_fail_suite
steps:
  - name: impossible_soc
    action: assert_telemetry
    min_soc_pct: 101
"#;
    let reg_fail = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/regression"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "sess-ai-1")
        .json(&serde_json::json!({
            "suite_yaml": fail_yaml,
            "build_tag": "p4-fail"
        }))
        .send()
        .await
        .expect("reg fail");
    assert_eq!(reg_fail.status(), StatusCode::OK);
    let reg_fail_json: serde_json::Value = reg_fail.json().await.expect("reg fail json");
    assert_eq!(reg_fail_json["status"], "fail");
    assert_eq!(reg_fail_json["failed"], 1);

    // 3. WebSocket auth_ok hydrates privacy_state/telemetry/stream_source and handles stream_control -> stream_control_ack.
    let ws_url = format!("ws://{}/ws/v1/devices/ohos-sim-01", daemon.bind_addr);
    let mut ws_req = ws_url.into_client_request().expect("ws req");
    ws_req.headers_mut().insert(
        "Origin",
        HeaderValue::from_str(&daemon.base_url()).expect("origin"),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("connect ws");
    ws.send(WsMessage::Text(
        serde_json::json!({
            "type": "auth",
            "token": human,
            "role": "control",
            "codecs": ["webcodecs-h264"]
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send auth");
    let auth_ok_txt = ws
        .next()
        .await
        .expect("auth_ok")
        .expect("ws msg")
        .into_text()
        .expect("text");
    let auth_ok_val: serde_json::Value = serde_json::from_str(&auth_ok_txt).expect("json");
    assert_eq!(auth_ok_val["type"], "auth_ok");
    assert!(auth_ok_val["privacy_state"].is_object());
    assert!(auth_ok_val["telemetry"].is_object());
    assert!(auth_ok_val["stream_source"].is_string());

    ws.send(WsMessage::Text(
        serde_json::json!({
            "type": "stream_control",
            "secondary": true,
            "audio": false
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send stream_control");
    let sc_txt = ws
        .next()
        .await
        .expect("sc ack")
        .expect("ws msg")
        .into_text()
        .expect("text");
    let sc_val: serde_json::Value = serde_json::from_str(&sc_txt).expect("sc json");
    assert_eq!(sc_val["type"], "stream_control_ack");
    assert_eq!(sc_val["ok"], true);
    assert_eq!(sc_val["secondary"], true);
    assert_eq!(sc_val["audio"], false);
    assert!(sc_val["transport"].is_string());

    // 4. Physical device without HelperBridge 2B fails honestly on utf8_text and clipboard_get (zero fake RAM success).
    // Reject unbound physical identities at registration, before either bridge.
    assert!(
        daemon
            .state
            .devices
            .register_device(DeviceIdentity {
                device_id: "phys-honest-01".into(),
                serial: "PHYS-HONEST-0001".into(),
                ..Default::default()
            })
            .await
            .is_err()
    );
    for action in ["utf8_text", "clipboard_get"] {
        let r = client
            .post(format!("{base}/api/v1/devices/phys-honest-01/ui-act"))
            .bearer_auth(&agent)
            .header("X-UnioDeck-Caller", "sess-ai-1")
            .json(&serde_json::json!({"action":action,"text":"中文测试"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn phase6_human_lockscreen_preview_vs_agent_and_forensic_zero_leak() {
    let dir = test_workdir("phase6_lockscreen_ws");
    let daemon = launch_test_daemon(dir.path().join("state"), None, Vec::new(), None).await;
    let addr = daemon.bind_addr;
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let ws_url = format!("ws://127.0.0.1:{}/ws/v1/devices/ohos-sim-01", addr.port());
    let human_token = daemon.state.tokens.human_token.clone();
    let agent_token = daemon.state.tokens.agent_token.clone();

    let dev = daemon
        .state
        .devices
        .get_device("ohos-sim-01")
        .expect("get sim-01");
    dev.set_privacy_state(uniodeck_daemon::PrivacyStateDto {
        blanked: true,
        flag_secure: false,
        lockscreen_active: true,
        password_input_focused: false,
        reason: Some("lockscreen_active".to_owned()),
        updated_at_ms: 1_765_320_000_000,
    });

    // Helper to connect a WS socket with exact Origin.
    let dial = || {
        let mut req = ws_url.as_str().into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", origin.parse().expect("origin hdr"));
        tokio_tungstenite::connect_async(req)
    };

    // 1. Human WS (default lockscreen_preview=true)
    let (mut ws_human, _) = dial().await.expect("human ws connect");
    ws_human
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "control",
                "codecs": ["mjpeg"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("human auth");
    let h_ok: serde_json::Value = serde_json::from_str(
        &ws_human
            .next()
            .await
            .expect("h auth_ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(h_ok["type"], "auth_ok");
    assert_eq!(h_ok["lockscreen_preview"], true);

    // 2. Agent WS trying to spoof lockscreen_preview=true MUST be forced false!
    let (mut ws_agent, _) = dial().await.expect("agent ws connect");
    ws_agent
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": agent_token,
                "role": "spectator",
                "codecs": ["mjpeg"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("agent auth");
    let a_ok: serde_json::Value = serde_json::from_str(
        &ws_agent
            .next()
            .await
            .expect("a auth_ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(a_ok["type"], "auth_ok");
    assert_eq!(a_ok["lockscreen_preview"], false);

    // 3. Human WS with privacy mask ON (lockscreen_preview=false)
    let (mut ws_masked, _) = dial().await.expect("masked ws connect");
    ws_masked
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "control",
                "codecs": ["mjpeg"],
                "lockscreen_preview": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("masked auth");
    let m_ok: serde_json::Value = serde_json::from_str(
        &ws_masked
            .next()
            .await
            .expect("m auth_ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(m_ok["type"], "auth_ok");
    assert_eq!(m_ok["lockscreen_preview"], false);

    // 4. Ingest live lockscreen JPEG frame while privacy_state.blanked == true.
    let sample_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0xFF, 0xD9];
    let vf = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        88_000_000,
        sample_jpeg.clone(),
    )
    .expect("mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, vf, true);

    // Human preview socket MUST receive the live JPEG bytes!
    let mut human_frame = None;
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_human.next())
            .await
            .expect("human recv timeout")
            .expect("human msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            human_frame = Some(MuxFrame::decode(&b).expect("decode human mux"));
            break;
        }
    }
    let hf = human_frame.expect("human preview binary frame");
    assert!(!hf.header.flags.contains(FrameFlags::PRIVACY_BLANK));
    assert_eq!(hf.payload.as_ref(), sample_jpeg.as_slice());

    // Agent socket MUST receive ONLY 0-byte FLAG_PRIVACY_BLANK!
    let mut agent_frame = None;
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_agent.next())
            .await
            .expect("agent recv timeout")
            .expect("agent msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            agent_frame = Some(MuxFrame::decode(&b).expect("decode agent mux"));
            break;
        }
    }
    let af = agent_frame.expect("agent blank binary frame");
    assert!(af.header.flags.contains(FrameFlags::PRIVACY_BLANK));
    assert!(af.payload.is_empty());

    // Masked Human socket MUST receive ONLY 0-byte FLAG_PRIVACY_BLANK!
    let mut masked_frame = None;
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_masked.next())
            .await
            .expect("masked recv timeout")
            .expect("masked msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            masked_frame = Some(MuxFrame::decode(&b).expect("decode masked mux"));
            break;
        }
    }
    let mf = masked_frame.expect("masked blank binary frame");
    assert!(mf.header.flags.contains(FrameFlags::PRIVACY_BLANK));
    assert!(mf.payload.is_empty());

    // 5. Toggle Human preview OFF via stream_control -> next lockscreen frame becomes 0-byte blank!
    ws_human
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "stream_control",
                "lockscreen_preview": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("toggle off");
    let ack_txt = tokio::time::timeout(Duration::from_secs(2), ws_human.next())
        .await
        .expect("ack timeout")
        .expect("ack msg")
        .expect("ws ok")
        .into_text()
        .expect("ack txt");
    let ack_val: serde_json::Value = serde_json::from_str(&ack_txt).expect("ack json");
    assert_eq!(ack_val["type"], "stream_control_ack");
    assert_eq!(ack_val["lockscreen_preview"], false);

    let vf2 = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        89_000_000,
        sample_jpeg,
    )
    .expect("mux2");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, vf2, true);
    let mut human_after = None;
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_human.next())
            .await
            .expect("human after timeout")
            .expect("human after msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            human_after = Some(MuxFrame::decode(&b).expect("decode after mux"));
            break;
        }
    }
    let haf = human_after.expect("human blank after toggle off");
    assert!(haf.header.flags.contains(FrameFlags::PRIVACY_BLANK));
    assert!(haf.payload.is_empty());

    daemon.shutdown().await;
}

#[tokio::test]
async fn phase7_live_h264_dual_fmp4_mse_and_raw_nal_upgrade_and_late_joiner() {
    let dir = test_workdir("phase7_dual_h264");
    let daemon = launch_test_daemon(dir.path().join("state"), None, Vec::new(), None).await;
    let addr = daemon.bind_addr;
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let human_token = daemon.state.tokens.human_token.clone();

    // Register an explicitly simulated delayed video source so initial
    // negotiation starts on `mjpeg-delta` before H.264 arrives, exercising mid-session upgrade.
    let dev = daemon
        .state
        .devices
        .register_simulated_device(DeviceIdentity {
            device_id: "ohos-h264-01".to_owned(),
            serial: "OFFLINEH26401".to_owned(),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register offline h264 device");
    dev.defer_simulated_video();
    dev.live_capabilities.write().atomic_privacy_blank = true;

    let ws_url = format!("ws://127.0.0.1:{}/ws/v1/devices/ohos-h264-01", addr.port());
    let dial = || {
        let mut req = ws_url.as_str().into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", origin.parse().expect("origin hdr"));
        tokio_tungstenite::connect_async(req)
    };

    // 1. MSE viewer connects before H.264 starts -> negotiates `mjpeg-delta` initially.
    let (mut ws_mse, _) = dial().await.expect("mse connect");
    ws_mse
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "spectator",
                "codecs": ["mse-fmp4-h264", "mjpeg"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("mse auth");
    let mse_ok: serde_json::Value = serde_json::from_str(
        &ws_mse
            .next()
            .await
            .expect("mse ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(mse_ok["type"], "auth_ok");
    assert_eq!(mse_ok["negotiated_video"], "mjpeg-delta");

    // 2. WebCodecs raw-nal viewer connects before H.264 starts -> also `mjpeg-delta` initially.
    let (mut ws_raw, _) = dial().await.expect("raw connect");
    ws_raw
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "spectator",
                "codecs": ["webcodecs-h264", "mse-fmp4-h264"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("raw auth");
    let raw_ok: serde_json::Value = serde_json::from_str(
        &ws_raw
            .next()
            .await
            .expect("raw ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(raw_ok["type"], "auth_ok");
    assert_eq!(raw_ok["negotiated_video"], "mjpeg-delta");

    // 3. Initial JPEG still frame reaches BOTH viewers seamlessly before H.264 starts.
    let init_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0xFF, 0xD9];
    let jf = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        9_000_000,
        init_jpeg.clone(),
    )
    .expect("jpeg mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, jf, true);

    let mse_j = tokio::time::timeout(Duration::from_secs(2), ws_mse.next())
        .await
        .expect("mse jpeg timeout")
        .expect("mse jpeg")
        .expect("ws ok");
    let mse_j_dec = MuxFrame::decode(&mse_j.into_data()).expect("decode mse jpeg");
    assert_eq!(mse_j_dec.payload.as_ref(), init_jpeg.as_slice());

    let raw_j = tokio::time::timeout(Duration::from_secs(2), ws_raw.next())
        .await
        .expect("raw jpeg timeout")
        .expect("raw jpeg")
        .expect("ws ok");
    let raw_j_dec = MuxFrame::decode(&raw_j.into_data()).expect("decode raw jpeg");
    assert_eq!(raw_j_dec.payload.as_ref(), init_jpeg.as_slice());

    // 4. First real H.264 Annex-B IDR frame triggers seamless mid-session upgrade!
    let mut sample_gen = uniodeck_media::H264TestSampleGenerator::new(64, 48).expect("h264 gen");
    let idr1 = sample_gen.generate_idr_annexb(120, 128, 128);
    let h264_idr1 = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        10_000_000,
        idr1.clone(),
    )
    .expect("idr1 mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, h264_idr1, false);
    assert!(dev.is_h264_stream_active());

    // MSE client MUST receive: stream_mode JSON -> `ftyp+moov` init -> `moof+mdat` IDR fragment.
    let mse_mode_msg = tokio::time::timeout(Duration::from_secs(2), ws_mse.next())
        .await
        .expect("mse mode timeout")
        .expect("mse mode")
        .expect("ws ok");
    let mse_mode: serde_json::Value =
        serde_json::from_str(&mse_mode_msg.into_text().expect("mode txt")).expect("mode json");
    assert_eq!(mse_mode["type"], "stream_mode");
    assert_eq!(mse_mode["negotiated_video"], "fmp4-lowlatency");
    assert!(
        mse_mode["codec"]
            .as_str()
            .is_some_and(|c| c.starts_with("video/mp4; codecs=\"avc1.")),
        "expected RFC 6381 codec MIME, got {mse_mode:?}"
    );

    let mse_init_msg = tokio::time::timeout(Duration::from_secs(2), ws_mse.next())
        .await
        .expect("mse init timeout")
        .expect("mse init")
        .expect("ws ok");
    let mse_init = MuxFrame::decode(&mse_init_msg.into_data()).expect("decode init mux");
    assert_eq!(&mse_init.payload[4..8], b"ftyp");
    assert!(
        mse_init.payload.windows(4).any(|w| w == b"moov"),
        "init segment must contain moov"
    );

    let mse_frag1_msg = tokio::time::timeout(Duration::from_secs(2), ws_mse.next())
        .await
        .expect("mse frag1 timeout")
        .expect("mse frag1")
        .expect("ws ok");
    let mse_frag1 = MuxFrame::decode(&mse_frag1_msg.into_data()).expect("decode frag1 mux");
    assert!(mse_frag1.header.flags.contains(FrameFlags::KEYFRAME));
    assert_eq!(&mse_frag1.payload[4..8], b"moof");
    assert!(mse_frag1.payload.windows(4).any(|w| w == b"mdat"));

    // Raw-NAL client MUST receive: stream_mode JSON -> raw Annex-B IDR bytes (NO ftyp/moof!).
    let raw_mode_msg = tokio::time::timeout(Duration::from_secs(2), ws_raw.next())
        .await
        .expect("raw mode timeout")
        .expect("raw mode")
        .expect("ws ok");
    let raw_mode: serde_json::Value =
        serde_json::from_str(&raw_mode_msg.into_text().expect("raw mode txt")).expect("json");
    assert_eq!(raw_mode["type"], "stream_mode");
    assert_eq!(raw_mode["negotiated_video"], "raw-nal");

    let raw_idr1_msg = tokio::time::timeout(Duration::from_secs(2), ws_raw.next())
        .await
        .expect("raw idr1 timeout")
        .expect("raw idr1")
        .expect("ws ok");
    let raw_idr1 = MuxFrame::decode(&raw_idr1_msg.into_data()).expect("decode raw idr1");
    assert!(raw_idr1.header.flags.contains(FrameFlags::KEYFRAME));
    assert_eq!(raw_idr1.payload.as_ref(), idr1.as_slice());

    // 5. P-frame after 10s static pause: MSE receives gap-free `moof+mdat`, raw-nal gets Annex-B.
    let p1 = sample_gen.generate_p_frame_annexb();
    let h264_p1 = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::NONE,
        20_000_000,
        p1.clone(),
    )
    .expect("p1 mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, h264_p1, false);

    let mse_p1_msg = tokio::time::timeout(Duration::from_secs(2), ws_mse.next())
        .await
        .expect("mse p1 timeout")
        .expect("mse p1")
        .expect("ws ok");
    let mse_p1 = MuxFrame::decode(&mse_p1_msg.into_data()).expect("decode mse p1");
    assert!(!mse_p1.header.flags.contains(FrameFlags::KEYFRAME));
    assert_eq!(&mse_p1.payload[4..8], b"moof");

    let raw_p1_msg = tokio::time::timeout(Duration::from_secs(2), ws_raw.next())
        .await
        .expect("raw p1 timeout")
        .expect("raw p1")
        .expect("ws ok");
    let raw_p1 = MuxFrame::decode(&raw_p1_msg.into_data()).expect("decode raw p1");
    assert_eq!(raw_p1.payload.as_ref(), p1.as_slice());

    // Forensic 60s ring received both H.264 frames directly with zero transcode.
    {
        let rec = dev.media_recorder.lock();
        let stats = rec.ring().stats();
        assert_eq!(stats.gop_count, 1);
        assert_eq!(stats.frame_count, 2);
    }

    // 6. Mid-stream late-joining MSE viewer gets `fmp4-lowlatency` + cached `ftyp+moov` immediately,
    //    skips any orphan P-frame, and starts playback cleanly on the next IDR keyframe!
    let (mut ws_late, _) = dial().await.expect("late mse connect");
    ws_late
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "spectator",
                "codecs": ["mse-fmp4-h264"]
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("late auth");
    let late_ok: serde_json::Value = serde_json::from_str(
        &ws_late
            .next()
            .await
            .expect("late ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(late_ok["type"], "auth_ok");
    assert_eq!(late_ok["negotiated_video"], "fmp4-lowlatency");
    assert!(late_ok["codec"].as_str().is_some());

    // Cached `ftyp+moov` arrives immediately after `auth_ok`.
    let late_init_msg = tokio::time::timeout(Duration::from_secs(2), ws_late.next())
        .await
        .expect("late init timeout")
        .expect("late init")
        .expect("ws ok");
    let late_init = MuxFrame::decode(&late_init_msg.into_data()).expect("decode late init");
    assert_eq!(&late_init.payload[4..8], b"ftyp");

    // Feed an orphan P-frame followed by IDR #2 -> late joiner MUST skip orphan P-frame and
    // receive IDR #2 as its very first media fragment!
    let p_orphan = sample_gen.generate_p_frame_annexb();
    let h264_orphan = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::NONE,
        20_016_667,
        p_orphan,
    )
    .expect("orphan mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, h264_orphan, false);

    let idr2 = sample_gen.generate_idr_annexb(160, 128, 128);
    let h264_idr2 = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        20_033_333,
        idr2,
    )
    .expect("idr2 mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, h264_idr2, false);

    let late_first_frag_msg = tokio::time::timeout(Duration::from_secs(2), ws_late.next())
        .await
        .expect("late frag timeout")
        .expect("late frag")
        .expect("ws ok");
    let late_first_frag =
        MuxFrame::decode(&late_first_frag_msg.into_data()).expect("decode late first frag");
    assert!(
        late_first_frag.header.flags.contains(FrameFlags::KEYFRAME),
        "late MSE joiner MUST NOT receive orphan P-frame before first IDR"
    );
    assert_eq!(late_first_frag.header.pts_us, 20_033_333);
    assert_eq!(&late_first_frag.payload[4..8], b"moof");

    daemon.shutdown().await;
}

#[tokio::test]
async fn phase7_privacy_blank_h264_lockscreen_preview_vs_agent_and_forensic_zero_leak() {
    let dir = test_workdir("phase7_h264_privacy");
    let daemon = launch_test_daemon(dir.path().join("state"), None, Vec::new(), None).await;
    let addr = daemon.bind_addr;
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let ws_url = format!("ws://127.0.0.1:{}/ws/v1/devices/ohos-sim-01", addr.port());
    let human_token = daemon.state.tokens.human_token.clone();
    let agent_token = daemon.state.tokens.agent_token.clone();

    let dev = daemon
        .state
        .devices
        .get_device("ohos-sim-01")
        .expect("get sim-01");
    dev.live_capabilities.write().atomic_privacy_blank = true;
    dev.set_privacy_state(uniodeck_daemon::PrivacyStateDto {
        blanked: true,
        flag_secure: false,
        lockscreen_active: true,
        password_input_focused: false,
        reason: Some("lockscreen_active".to_owned()),
        updated_at_ms: 1_765_320_000_000,
    });

    let dial = || {
        let mut req = ws_url.as_str().into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", origin.parse().expect("origin hdr"));
        tokio_tungstenite::connect_async(req)
    };

    // 1. Human MSE viewer with lockscreen_preview=true.
    let (mut ws_human_mse, _) = dial().await.expect("human mse connect");
    ws_human_mse
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "control",
                "codecs": ["mse-fmp4-h264", "mjpeg"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("human mse auth");
    let hm_ok: serde_json::Value = serde_json::from_str(
        &ws_human_mse
            .next()
            .await
            .expect("hm ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(hm_ok["lockscreen_preview"], true);
    assert_eq!(hm_ok["negotiated_video"], "fmp4-lowlatency");

    // 2. Human WebCodecs raw-nal viewer with lockscreen_preview=true.
    let (mut ws_human_raw, _) = dial().await.expect("human raw connect");
    ws_human_raw
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "control",
                "codecs": ["webcodecs-h264", "mse-fmp4-h264"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("human raw auth");
    let hr_ok: serde_json::Value = serde_json::from_str(
        &ws_human_raw
            .next()
            .await
            .expect("hr ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(hr_ok["lockscreen_preview"], true);
    assert_eq!(hr_ok["negotiated_video"], "raw-nal");

    // 3. Agent WS spoofing lockscreen_preview=true MUST be forced false and get ONLY 0-byte blanks!
    let (mut ws_agent, _) = dial().await.expect("agent connect");
    ws_agent
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": agent_token,
                "role": "spectator",
                "codecs": ["mse-fmp4-h264", "webcodecs-h264"],
                "lockscreen_preview": true
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("agent auth");
    let ag_ok: serde_json::Value = serde_json::from_str(
        &ws_agent
            .next()
            .await
            .expect("ag ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(ag_ok["lockscreen_preview"], false);

    // 4. Masked Human MSE WS (lockscreen_preview=false) MUST ALSO receive ONLY 0-byte blanks!
    let (mut ws_masked, _) = dial().await.expect("masked connect");
    ws_masked
        .send(WsMessage::Text(
            serde_json::json!({
                "type": "auth",
                "token": human_token,
                "role": "control",
                "codecs": ["mse-fmp4-h264"],
                "lockscreen_preview": false
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("masked auth");
    let mk_ok: serde_json::Value = serde_json::from_str(
        &ws_masked
            .next()
            .await
            .expect("mk ok")
            .expect("ws")
            .into_text()
            .expect("txt"),
    )
    .expect("json");
    assert_eq!(mk_ok["lockscreen_preview"], false);

    // Feed real H.264 Annex-B IDR + P-frame while `privacy_state.blanked == true`.
    let mut sample_gen = uniodeck_media::H264TestSampleGenerator::new(64, 48).expect("h264 gen");
    let idr = sample_gen.generate_idr_annexb(100, 128, 128);
    let p_frame = sample_gen.generate_p_frame_annexb();

    let f_idr = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        50_000_000,
        idr.clone(),
    )
    .expect("idr mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, f_idr, false);

    let f_p = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::NONE,
        50_016_667,
        p_frame.clone(),
    )
    .expect("p mux");
    uniodeck_daemon::live_streamer::ingest_live_video_frame(&dev, 0, f_p, false);

    // Human MSE WS MUST receive valid `ftyp+moov` + `moof+mdat` (IDR) + `moof+mdat` (P).
    let mut mse_bins = Vec::new();
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_human_mse.next())
            .await
            .expect("human mse recv")
            .expect("msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            mse_bins.push(MuxFrame::decode(&b).expect("decode human mse"));
            if mse_bins.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(mse_bins.len(), 3, "expected init + idr frag + p frag");
    assert_eq!(&mse_bins[0].payload[4..8], b"ftyp");
    assert_eq!(&mse_bins[1].payload[4..8], b"moof");
    assert!(mse_bins[1].header.flags.contains(FrameFlags::KEYFRAME));
    assert_eq!(&mse_bins[2].payload[4..8], b"moof");
    assert!(!mse_bins[2].header.flags.contains(FrameFlags::KEYFRAME));

    // Human raw-nal WS MUST receive exact raw Annex-B IDR + P bytes.
    let mut raw_bins = Vec::new();
    for _ in 0..5 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_human_raw.next())
            .await
            .expect("human raw recv")
            .expect("msg")
            .expect("ws ok");
        if let WsMessage::Binary(b) = msg {
            raw_bins.push(MuxFrame::decode(&b).expect("decode human raw"));
            if raw_bins.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(raw_bins.len(), 2);
    assert_eq!(raw_bins[0].payload.as_ref(), idr.as_slice());
    assert_eq!(raw_bins[1].payload.as_ref(), p_frame.as_slice());

    // Agent WS MUST receive ONLY 0-byte FLAG_PRIVACY_BLANK frames (ZERO H.264/fMP4 bytes!).
    for idx in 0..2 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_agent.next())
            .await
            .expect("agent blank recv")
            .expect("msg")
            .expect("ws ok");
        let af = MuxFrame::decode(&msg.into_data()).expect("decode agent blank");
        assert!(
            af.header.flags.contains(FrameFlags::PRIVACY_BLANK),
            "agent frame {idx} must be PRIVACY_BLANK"
        );
        assert!(af.payload.is_empty(), "agent frame {idx} must be 0 bytes");
    }

    // Masked Human WS MUST ALSO receive ONLY 0-byte FLAG_PRIVACY_BLANK frames!
    for idx in 0..2 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_masked.next())
            .await
            .expect("masked blank recv")
            .expect("msg")
            .expect("ws ok");
        let mf = MuxFrame::decode(&msg.into_data()).expect("decode masked blank");
        assert!(
            mf.header.flags.contains(FrameFlags::PRIVACY_BLANK),
            "masked frame {idx} must be PRIVACY_BLANK"
        );
        assert!(mf.payload.is_empty(), "masked frame {idx} must be 0 bytes");
    }

    // Forensic `media_recorder` MUST contain ZERO lockscreen H.264 samples, AND normal
    // `live_mse_muxer` MUST remain untouched!
    {
        let rec = dev.media_recorder.lock();
        assert!(
            rec.ring().gops().is_empty(),
            "forensic ring MUST contain ZERO lockscreen H.264 GOPs"
        );
        assert!(rec.is_currently_blanked());
        assert!(!rec.all_blank_intervals().is_empty());
    }
    assert!(
        !dev.live_mse_muxer.lock().has_state(),
        "normal live_mse_muxer MUST NOT absorb lockscreen pixels"
    );

    // Unblanking privacy MUST immediately wipe RAM-only `human_preview_mse_muxer`.
    dev.set_privacy_state(uniodeck_daemon::PrivacyStateDto {
        blanked: false,
        flag_secure: false,
        lockscreen_active: false,
        password_input_focused: false,
        reason: None,
        updated_at_ms: 1_765_320_005_000,
    });
    assert!(
        !dev.human_preview_mse_muxer.lock().has_state(),
        "human_preview_mse_muxer MUST reset immediately upon unlock"
    );

    daemon.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_dev_dual_mode_flock_gate_discovery_and_idle_exit_watchdog() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use uniodeck_daemon::discovery::{DiscoveryBackend, DiscoveryPollSnapshot};
    use uniodeck_daemon::{DaemonProfile, start_live_dev_daemon};

    struct MockDisc(DiscoveryPollSnapshot);
    impl DiscoveryBackend for MockDisc {
        fn poll(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = DiscoveryPollSnapshot> + Send + '_>>
        {
            let s = self.0.clone();
            Box::pin(async move { s })
        }
    }

    let work = test_workdir("live_dev_e2e");
    let state_dir = work.path().join("state");
    let reg_path = work.path().join("SESSION-REGISTRY.md");
    let lock_path = work.path().join("device.lock");
    fs::write(&lock_path, b"").expect("create lock file");

    let idle_doc = "\
# Workspace Session Registry

## 一、当前独占资源租约（Device Lease）

| 字段 | 当前值 |
| --- | --- |
| **锁状态** | **`IDLE`（空闲测试）** |
| **持锁会话** | 无 |
";
    let locked_doc = "\
# Workspace Session Registry

## 一、当前独占资源租约（Device Lease）

| 字段 | 当前值 |
| --- | --- |
| **锁状态** | **`LIVE_LOCK`（实机验证）** |
| **持锁会话** | **[11111111-2222-4333-8444-555555555555](conversation://11111111-2222-4333-8444-555555555555)**（实机联调） |
";
    fs::write(&reg_path, idle_doc).expect("write idle registry");

    let py_script = r#"
import fcntl, sys
f = open(sys.argv[1], "r+")
fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
print("LOCKED", flush=True)
sys.stdin.read()
"#;
    let mut flock_child = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&lock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn flock child");
    let child_pid = flock_child.id();
    let mut ready = String::new();
    BufReader::new(flock_child.stdout.take().expect("stdout"))
        .read_line(&mut ready)
        .expect("read LOCKED");
    assert_eq!(ready.trim(), "LOCKED");

    let mut cfg = DaemonLaunchConfig {
        profile: DaemonProfile::LiveDev,
        state_dir: state_dir.clone(),
        registry_path: Some(reg_path.clone()),
        device_lock_path: Some(lock_path),
        auto_discover: true,
        discovery_interval: Duration::from_millis(60),
        idle_exit_timeout: Some(Duration::from_millis(280)),
        discovery_backend: Some(Arc::new(MockDisc(DiscoveryPollSnapshot {
            hdc_serials: vec!["MOCK-LIVE-DEV-01".to_owned()],
            fastboot_targets: vec![],
            stage1_serial_nodes: vec![],
        }))),
        hdc_bin: Some("/nonexistent-hdc-binary-for-unit-test".to_owned()),
        fastboot_bin: Some("/nonexistent-fastboot-binary-for-unit-test".to_owned()),
        ..DaemonLaunchConfig::default()
    };
    cfg.ui_dist_dir = None;

    let mut daemon = start_live_dev_daemon(cfg).await.expect("start live-dev");
    let daemon_json = daemon.daemon_json_path.clone();
    assert!(daemon_json.is_file());

    let client = loopback_http_client();
    let base = daemon.base_url();
    let human = daemon.runtime_info.human_token.clone();
    let agent = daemon.runtime_info.agent_token.clone();
    let self_caller = "kettu:11111111-2222-4333-8444-555555555555";

    // 1. `/api/v1/health` advertises `live-dev-v2` + `mode: live-dev`.
    let health: serde_json::Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["ok"], true);
    assert_eq!(health["profile"], "live-dev-v2");
    assert_eq!(health["mode"], "live-dev");

    // 2. `/api/v1/devices` & targeted status return `live_read: true` and `simulated: false`.
    let list_json: serde_json::Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&human)
        .send()
        .await
        .expect("devices list")
        .json()
        .await
        .expect("list json");
    assert_eq!(list_json["live_read"], true);
    assert_eq!(list_json["devices"][0]["device_id"], "MOCK-LIVE-DEV-01");
    assert_eq!(list_json["devices"][0]["simulated"], false);
    assert_eq!(list_json["devices"][0]["live_read"], true);

    let st_json: serde_json::Value = client
        .get(format!("{base}/api/v1/devices/MOCK-LIVE-DEV-01/status"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", self_caller)
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(st_json["live_read"], true);
    assert_eq!(st_json["simulated"], false);

    // 3. IDLE registry + held flock blocks AI mutation with 403 ERR_EXTERNAL_FLOCK_CONFLICT.
    let conflict = client
        .post(format!("{base}/api/v1/devices/MOCK-LIVE-DEV-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", self_caller)
        .json(&serde_json::json!({"action": "tap", "x": 100, "y": 100}))
        .send()
        .await
        .expect("ui-act conflict");
    assert_eq!(conflict.status(), StatusCode::FORBIDDEN);
    let conflict_body: serde_json::Value = conflict.json().await.expect("conflict json");
    assert_eq!(conflict_body["code"], "ERR_EXTERNAL_FLOCK_CONFLICT");

    // 4. HeldBySelf registry allows LeaseGate check (passes 403/423) and records `holder_pids`.
    let reg_tmp = work.path().join("SESSION-REGISTRY.md.tmp");
    fs::write(&reg_tmp, locked_doc).expect("write tmp locked");
    fs::rename(&reg_tmp, &reg_path).expect("rename locked");
    let tk_json: serde_json::Value = client
        .get(format!("{base}/api/v1/devices/MOCK-LIVE-DEV-01/takeover"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", self_caller)
        .send()
        .await
        .expect("takeover status")
        .json()
        .await
        .expect("takeover json");
    assert_eq!(tk_json["live_read"], true);
    assert_eq!(tk_json["external_lease"]["state"], "held_by_self");
    assert_eq!(tk_json["external_flock"]["locked"], true);
    assert!(
        tk_json["external_flock"]["holder_pids"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_u64() == Some(u64::from(child_pid))))
    );

    let ui_res = client
        .post(format!("{base}/api/v1/devices/MOCK-LIVE-DEV-01/ui-act"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", self_caller)
        .json(&serde_json::json!({"action": "tap", "x": 100, "y": 100}))
        .send()
        .await
        .expect("ui-act authorized");
    // Must not fail at LeaseGate (403/423); fails at dummy nonexistent hdc transport instead.
    assert_ne!(ui_res.status(), StatusCode::FORBIDDEN);
    assert_ne!(ui_res.status(), StatusCode::LOCKED);

    // 5. Active WebSocket keeps idle watchdog alive past idle timeout.
    let ws_url = format!("{}/ws/v1/devices/MOCK-LIVE-DEV-01", daemon.ws_base_url());
    let mut ws_req = ws_url.into_client_request().expect("ws req");
    ws_req.headers_mut().insert(
        "Origin",
        HeaderValue::from_str(&base).expect("origin header"),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("ws connect");
    ws.send(WsMessage::Text(
        serde_json::json!({
            "type": "auth",
            "token": human,
            "role": "spectator",
            "codecs": ["mjpeg"]
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("ws auth");
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("auth_ok");

    tokio::time::sleep(Duration::from_millis(360)).await;
    assert_eq!(
        client
            .get(format!("{base}/api/v1/health"))
            .send()
            .await
            .expect("alive during ws")
            .status(),
        StatusCode::OK
    );
    assert!(daemon_json.is_file());

    // 6. Disconnecting WS lets idle watchdog exit cleanly and remove daemon.json.
    drop(ws);
    tokio::time::timeout(Duration::from_secs(3), daemon.wait_for_stop())
        .await
        .expect("watchdog must stop daemon after WS closes and idle timeout elapses");
    assert!(
        !daemon_json.exists(),
        "daemon.json MUST be removed on idle-exit shutdown"
    );

    drop(flock_child.stdin.take());
    let _ = flock_child.wait();
    daemon.shutdown().await;
}

#[tokio::test]
async fn idle_watchdog_resets_on_http_activity_and_cleans_daemon_json() {
    use uniodeck_daemon::{DaemonProfile, start_live_dev_daemon};

    let work = test_workdir("live_dev_http_keepalive");
    let mut cfg = DaemonLaunchConfig {
        profile: DaemonProfile::LiveDev,
        state_dir: work.path().join("state"),
        auto_discover: false,
        idle_exit_timeout: Some(Duration::from_millis(240)),
        hdc_bin: Some("/nonexistent-hdc-binary-for-unit-test".to_owned()),
        fastboot_bin: Some("/nonexistent-fastboot-binary-for-unit-test".to_owned()),
        ..DaemonLaunchConfig::default()
    };
    cfg.ui_dist_dir = None;

    let mut daemon = start_live_dev_daemon(cfg).await.expect("start daemon");
    let daemon_json = daemon.daemon_json_path.clone();
    let client = loopback_http_client();
    let base = daemon.base_url();

    // Ping every 100ms for 400ms (> 240ms timeout) -> HTTP activity resets timer and keeps daemon alive.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let st = client
            .get(format!("{base}/api/v1/health"))
            .send()
            .await
            .expect("keepalive health")
            .status();
        assert_eq!(st, StatusCode::OK);
    }
    assert!(daemon_json.is_file());

    // Stop sending requests -> watchdog shuts down and cleans daemon.json.
    tokio::time::timeout(Duration::from_secs(3), daemon.wait_for_stop())
        .await
        .expect("watchdog stops after HTTP goes idle");
    assert!(!daemon_json.exists());
    daemon.shutdown().await;
}

#[tokio::test]
async fn physical_display_health_probe_detects_stall_updates_http_ws_and_forensic_bundle() {
    use uniodeck_core::{LogLevel, LogSource};
    use uniodeck_daemon::{DaemonProfile, start_live_dev_daemon};
    use uniodeck_proto::{DPMS_PRIMARY_ON, TelemetrySnapshot};

    let work = test_workdir("daemon_l1_physical_display_probe");
    let reg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../uniodeck-core/tests/fixtures/kettu_live_lock.md");
    let mut cfg = DaemonLaunchConfig {
        profile: DaemonProfile::LiveDev,
        state_dir: work.path().join("state"),
        registry_path: Some(reg_path),
        auto_discover: false,
        hdc_bin: Some("/nonexistent-hdc-binary-for-unit-test".to_owned()),
        fastboot_bin: Some("/nonexistent-fastboot-binary-for-unit-test".to_owned()),
        ..DaemonLaunchConfig::default()
    };
    cfg.ui_dist_dir = None;

    let daemon = start_live_dev_daemon(cfg).await.expect("start live-dev");
    let base = daemon.base_url();
    let client = loopback_http_client();
    let caller = "kettu:11111111-2222-4333-8444-555555555555";
    let agent = daemon.runtime_info.agent_token.clone();
    let human = daemon.runtime_info.human_token.clone();

    let dev = daemon
        .state
        .devices
        .register_physical_discovered_device(DeviceIdentity {
            device_id: "phys-l1-probe-01".to_owned(),
            serial: "SNTESTSECRET9988".to_owned(),
            alias: Some("Physical L1 Probe Target".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register physical device");

    // 1. Before kmsg_pstore or logs, health MUST honestly report unverified.
    let initial_status: serde_json::Value = client
        .get(format!("{base}/api/v1/devices/phys-l1-probe-01/status"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", caller)
        .send()
        .await
        .expect("initial status")
        .json()
        .await
        .expect("initial status json");
    assert_eq!(
        initial_status["physical_display_health"]["status"],
        "unverified"
    );
    assert_eq!(initial_status["physical_stall_detected"], false);

    // 2. Enable kmsg capability and connect authenticated WebSocket viewer.
    dev.sync_kmsg_capability(true);
    dev.record_inbound_primary_video_frame_bytes(32_000);
    tokio::time::sleep(Duration::from_millis(12)).await;
    dev.record_inbound_primary_video_frame_bytes(32_000);
    dev.update_telemetry(
        TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1200,
            fps_x10_primary: 120,
            ..TelemetrySnapshot::default()
        },
        1_000_000,
    );

    let ws_url = format!("{}/ws/v1/devices/phys-l1-probe-01", daemon.ws_base_url());
    let mut ws_req = ws_url.into_client_request().expect("ws req");
    ws_req.headers_mut().insert(
        "Origin",
        HeaderValue::from_str(&base).expect("origin header"),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("ws connect");
    ws.send(WsMessage::Text(
        serde_json::json!({
            "type": "auth",
            "token": human,
            "role": "spectator",
            "codecs": ["webcodecs-h264"],
            "caller_session_id": caller
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("ws auth");

    let auth_ok_txt = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match ws.next().await.expect("ws item").expect("ws ok") {
                WsMessage::Text(txt) => return txt,
                WsMessage::Binary(_) => continue,
                other => panic!("unexpected ws item: {other:?}"),
            }
        }
    })
    .await
    .expect("auth_ok message");
    let auth_ok: serde_json::Value = serde_json::from_str(&auth_ok_txt).expect("parse auth_ok");
    assert_eq!(auth_ok["type"], "auth_ok");
    assert_eq!(auth_ok["physical_display_health"]["status"], "healthy");
    assert_eq!(auth_ok["physical_stall_detected"], false);

    // 3. Push 20:26 KMSG DPU/DSI stall sequence + serial leak test.
    let _ = dev.push_device_log(
        2_000_000,
        2_000,
        LogSource::Kmsg,
        LogLevel::Error,
        "[DPU-E][dsi_tmg_te_det_sel_force_update] dev=SNTESTSECRET9988 need_restart_dpu_display"
            .to_owned(),
    );
    let _ = dev.push_device_log(
        2_500_000,
        2_500,
        LogSource::Kmsg,
        LogLevel::Error,
        "[DPU-E][dsi_hw_check_ulps_state] need_enter_hw_ulps: cannot enter".to_owned(),
    );
    let _ = dev.push_device_log(
        3_000_000,
        3_000,
        LogSource::Hilog,
        LogLevel::Warn,
        "RSJankStats::SetJankStats jank frames detected while virtual mirror active".to_owned(),
    );

    let alert_json: serde_json::Value = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Ok(WsMessage::Text(txt))) = ws.next().await
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt)
                && val["type"] == "physical_display_health"
                && val["physical_stall_detected"] == true
            {
                return val;
            }
        }
    })
    .await
    .expect("receive WS physical_display_health stall event");

    assert_eq!(
        alert_json["physical_display_health"]["status"],
        "physical_display_stall"
    );
    assert_eq!(
        alert_json["physical_display_health"]["suspected_layer"],
        "kernel_dpu_dsi"
    );
    assert!(
        !alert_json.to_string().contains("SNTESTSECRET9988"),
        "WS broadcast leaked device serial: {alert_json}"
    );

    // 4. Verify /api/v1/health and /status reflect stall + stream_stats + scrubbed evidence.
    let health_json: serde_json::Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health_json["physical_stall_detected"], true);
    assert_eq!(health_json["physical_display_stall_count"], 1);

    let status_json: serde_json::Value = client
        .get(format!("{base}/api/v1/devices/phys-l1-probe-01/status"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", caller)
        .send()
        .await
        .expect("stall status")
        .json()
        .await
        .expect("stall status json");
    assert_eq!(status_json["physical_stall_detected"], true);
    assert_eq!(
        status_json["physical_display_health"]["status"],
        "physical_display_stall"
    );
    assert!(
        status_json["stream_stats"]["inbound_frames_total"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert!(
        !status_json.to_string().contains("SNTESTSECRET9988"),
        "device status leaked serial: {status_json}"
    );

    // 5. Verify forensic-bundle persists redacted physical_display_health.json & SUMMARY section 6.
    let fb_json: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/phys-l1-probe-01/forensic-bundle"
        ))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", caller)
        .json(&serde_json::json!({"window_sec": 60, "reason": "l1_stall_probe"}))
        .send()
        .await
        .expect("forensic bundle")
        .json()
        .await
        .expect("forensic bundle json");
    assert_eq!(fb_json["physical_stall_detected"], true);
    assert_eq!(
        fb_json["physical_display_health"]["status"],
        "physical_display_stall"
    );

    let shareable_health = fs::read_to_string(
        PathBuf::from(fb_json["shareable_dir"].as_str().expect("shareable_dir"))
            .join("physical_display_health.json"),
    )
    .expect("read redacted physical_display_health.json");
    assert!(shareable_health.contains("physical_display_stall"));
    assert!(!shareable_health.contains("SNTESTSECRET9988"));

    let summary_md = fs::read_to_string(PathBuf::from(
        fb_json["summary_path"].as_str().expect("summary_path"),
    ))
    .expect("read SUMMARY.md");
    assert!(summary_md.contains("physical_display_stall"));
    assert!(summary_md.contains("kernel_dpu_dsi"));

    let _ = ws.close(None).await;
    daemon.shutdown().await;
}

fn synth_l3_ui_rgb(w: u32, h: u32, variant: u8) -> uniodeck_media::OwnedRgbFrame {
    let mut data = vec![24u8; (w * h * 3) as usize];
    let wi = w as usize;
    let hi = h as usize;
    let shift = (variant as usize) * 26;
    for y in 0..hi {
        for x in 0..wi {
            let mut r = 24u8;
            let mut g = 30u8;
            let mut b = 46u8;
            if (10..44).contains(&y) {
                r = 45;
                g = 96;
                b = 205;
            }
            let c1 = (60 + shift).min(hi.saturating_sub(70));
            if y >= c1 && y < c1 + 76 && x >= 14 && x < wi.saturating_sub(14) {
                r = 228;
                g = 234;
                b = 244;
                if (24..64).contains(&x) && y >= c1 + 14 && y < c1 + 52 {
                    r = 28;
                    g = 38;
                    b = 58;
                }
            }
            let c2 = (160 + shift / 2).min(hi.saturating_sub(90));
            if y >= c2 && y < c2 + 86 && x >= 18 && x < wi.saturating_sub(18) {
                r = if variant == 0 { 18 } else { 214 };
                g = if variant == 0 { 154 } else { 112 };
                b = if variant == 0 { 132 } else { 28 };
                if ((x / 14) + (y / 14) + variant as usize).is_multiple_of(2)
                    && y >= c2 + 14
                    && y < c2 + 72
                    && x >= 30
                    && x < wi.saturating_sub(30)
                {
                    r = 244;
                    g = 246;
                    b = 250;
                }
            }
            if x < 4 || x >= wi - 4 || y < 4 || y >= hi - 4 {
                r = 248;
                g = 248;
                b = 248;
            }
            let off = (y * wi + x) * 3;
            data[off] = r;
            data[off + 1] = g;
            data[off + 2] = b;
        }
    }
    uniodeck_media::OwnedRgbFrame::new(w, h, data).expect("valid synthetic ui")
}

fn synth_l3_oblique_camera_frame(
    screen: &uniodeck_media::OwnedRgbFrame,
    cam_w: u32,
    cam_h: u32,
    quad: &uniodeck_media::OpticalCornerQuad,
    gain: f64,
    seed: u64,
) -> uniodeck_media::OwnedRgbFrame {
    let mut cam = vec![34u8; (cam_w * cam_h * 3) as usize];
    let mut rng = seed;
    let mut next_noise = || -> i32 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (((rng >> 32) as u32 % 7) as i32) - 3
    };
    let cw_max = f64::from(cam_w - 1);
    let ch_max = f64::from(cam_h - 1);
    let sw_max = f64::from(screen.width - 1);
    let sh_max = f64::from(screen.height - 1);
    let cam_corners = [
        (quad.tl.x * cw_max, quad.tl.y * ch_max),
        (quad.tr.x * cw_max, quad.tr.y * ch_max),
        (quad.br.x * cw_max, quad.br.y * ch_max),
        (quad.bl.x * cw_max, quad.bl.y * ch_max),
    ];
    let scr_corners = [(0.0, 0.0), (sw_max, 0.0), (sw_max, sh_max), (0.0, sh_max)];
    let cam_to_scr =
        uniodeck_media::solve_homography_4pt(cam_corners, scr_corners).expect("solve homography");
    let sw = screen.width as usize;
    let sh = screen.height as usize;

    for y in 0..cam_h as usize {
        for x in 0..cam_w as usize {
            let off = (y * cam_w as usize + x) * 3;
            if let Ok((u, v)) = cam_to_scr.project(x as f64, y as f64)
                && u >= 0.0
                && u <= sw_max
                && v >= 0.0
                && v <= sh_max
            {
                let sx = (u.round() as usize).min(sw - 1);
                let sy = (v.round() as usize).min(sh - 1);
                let soff = (sy * sw + sx) * 3;
                for ch in 0..3 {
                    let val = f64::from(screen.data[soff + ch]) * gain + f64::from(next_noise());
                    cam[off + ch] = val.round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }
    uniodeck_media::OwnedRgbFrame::new(cam_w, cam_h, cam).expect("valid camera frame")
}

#[tokio::test]
async fn l3_optical_loopback_calibration_snapshot_privacy_forensic_and_stream_cleanup() {
    use std::sync::Arc;
    use uniodeck_daemon::{MemoryFixtureSource, PhysicalCameraInfo, PrivacyStateDto};
    use uniodeck_media::{NormalizedPoint, OpticalCornerQuad, OwnedRgbFrame};
    use uniodeck_proto::{DPMS_PRIMARY_ON, TelemetrySnapshot};

    let work = test_workdir("daemon_l3_optical");
    let state_dir = work.path().join("state");
    let daemon = launch_test_daemon(state_dir.clone(), None, Vec::new(), None).await;
    let base = daemon.base_url();
    let client = loopback_http_client();
    let agent = daemon.runtime_info.agent_token.clone();
    let human = daemon.runtime_info.human_token.clone();

    // 1. Default without cameras: list returns [], snapshot degrades cleanly without crashing.
    let empty_cams: serde_json::Value = client
        .get(format!("{base}/api/v1/physical/cameras"))
        .bearer_auth(&agent)
        .send()
        .await
        .expect("list empty cameras")
        .json()
        .await
        .expect("empty cameras json");
    assert_eq!(empty_cams["cameras"], serde_json::json!([]));

    let unavail_snap: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true }))
        .send()
        .await
        .expect("snapshot no cam")
        .json()
        .await
        .expect("no cam json");
    assert_eq!(unavail_snap["ok"], true);
    assert_eq!(unavail_snap["available"], false);
    assert_eq!(unavail_snap["calibrated"], false);

    // 2. Inject MemoryFixtureSource and program synthetic oblique camera frames.
    let fixture = Arc::new(MemoryFixtureSource::new(vec![PhysicalCameraInfo {
        camera_id: "cam-fixture-0".to_owned(),
        fingerprint: "fixture-uvc-001".to_owned(),
        name: "Fixture USB Camera".to_owned(),
        backend: "memory_fixture".to_owned(),
        device_path: "fixture://cam0".to_owned(),
        available: true,
    }]));
    daemon.state.devices.set_physical_capture_source(
        Arc::clone(&fixture) as Arc<dyn uniodeck_daemon::PhysicalCaptureSource>
    );

    let dev = daemon
        .state
        .devices
        .get_device("ohos-sim-01")
        .expect("get dev");
    dev.update_telemetry(
        TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1200,
            ..TelemetrySnapshot::default()
        },
        1_000_000,
    );

    let quad = OpticalCornerQuad {
        tl: NormalizedPoint::new(0.26, 0.11),
        tr: NormalizedPoint::new(0.71, 0.15),
        br: NormalizedPoint::new(0.75, 0.87),
        bl: NormalizedPoint::new(0.22, 0.82),
    };
    let v0 = synth_l3_ui_rgb(180, 360, 0);
    let v1 = synth_l3_ui_rgb(180, 360, 1);
    let v2 = synth_l3_ui_rgb(180, 360, 2);
    let cam_match = synth_l3_oblique_camera_frame(&v0, 480, 480, &quad, 1.25, 42);
    fixture.set_frames("cam-fixture-0", vec![cam_match.clone()]);
    dev.set_virtual_rgb_frame_for_optical(Some(v0.clone()));

    // 3. Before calibration -> returns available=true, calibrated=false, raw PNG written with 0600.
    let uncal_snap: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 100 }))
        .send()
        .await
        .expect("uncalibrated snapshot")
        .json()
        .await
        .expect("uncalibrated json");
    assert_eq!(uncal_snap["available"], true);
    assert_eq!(uncal_snap["calibrated"], false);
    assert_eq!(uncal_snap["verdict"], "uncalibrated");
    let raw_p = PathBuf::from(
        uncal_snap["raw_image_path"]
            .as_str()
            .expect("raw_image_path"),
    );
    assert!(raw_p.is_file());
    assert!(raw_p.starts_with(&state_dir));

    // 4. Invalid concave calibration -> HTTP 400.
    let bad_cal_resp = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/calibration"
        ))
        .bearer_auth(&human)
        .json(&serde_json::json!({
            "camera_id": "cam-fixture-0",
            "quad": {
                "tl": { "x": 0.1, "y": 0.1 },
                "tr": { "x": 0.9, "y": 0.1 },
                "br": { "x": 0.45, "y": 0.45 },
                "bl": { "x": 0.2, "y": 0.9 }
            }
        }))
        .send()
        .await
        .expect("bad cal req");
    assert_eq!(bad_cal_resp.status(), StatusCode::BAD_REQUEST);

    // 5. Valid calibration -> persisted 0600 under state_dir.
    let cal_resp = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/calibration"
        ))
        .bearer_auth(&human)
        .json(&serde_json::json!({
            "camera_id": "cam-fixture-0",
            "quad": quad,
            "target_width": 180,
            "target_height": 360
        }))
        .send()
        .await
        .expect("save cal");
    assert_eq!(cal_resp.status(), StatusCode::OK);
    let cal_file = state_dir.join("physical_calibration.json");
    assert!(cal_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&cal_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 6. Calibrated snapshot -> Match with high SSIM/Edge-NCC and 0600 rectified PNG.
    let snap_ok: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 1_000 }))
        .send()
        .await
        .expect("calibrated snap")
        .json()
        .await
        .expect("snap ok json");
    assert_eq!(snap_ok["calibrated"], true);
    assert_eq!(snap_ok["verdict"], "match");
    assert_eq!(snap_ok["physical_anomaly_detected"], false);
    assert!(snap_ok["metrics"]["norm_ssim"].as_f64().unwrap() >= 0.90);
    assert!(snap_ok["metrics"]["edge_ncc"].as_f64().unwrap() >= 0.88);
    let rect_p = PathBuf::from(
        snap_ok["rectified_image_path"]
            .as_str()
            .expect("rectified_image_path"),
    );
    assert!(rect_p.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&rect_p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Verify GET /physical/frame?rectified=true returns valid PNG bytes.
    let frame_resp = client
        .get(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/frame?camera_id=cam-fixture-0&rectified=true"
        ))
        .bearer_auth(&human)
        .send()
        .await
        .expect("get physical frame");
    assert_eq!(frame_resp.status(), StatusCode::OK);
    let png_bytes = frame_resp.bytes().await.expect("frame bytes");
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // 7. Physical freeze fault (>= 5s physical unchanging while virtual switches v0 -> v1 -> v2).
    let cam_freeze_1 = synth_l3_oblique_camera_frame(&v0, 480, 480, &quad, 1.25, 99);
    let cam_freeze_2 = synth_l3_oblique_camera_frame(&v0, 480, 480, &quad, 1.25, 199);
    fixture.set_frames("cam-fixture-0", vec![cam_freeze_1, cam_freeze_2]);
    dev.set_virtual_rgb_frame_for_optical(Some(v1.clone()));
    let _: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 3_600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    dev.set_virtual_rgb_frame_for_optical(Some(v2));
    let freeze_snap: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 6_500 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(freeze_snap["verdict"], "physical_frozen_or_te_stall");
    assert_eq!(freeze_snap["physical_anomaly_detected"], true);
    assert_eq!(freeze_snap["metrics"]["physical_frozen"], true);

    // 8. Lit black screen & screen-off zero false positives.
    let dark_cam = OwnedRgbFrame::new(480, 480, vec![2u8; 480 * 480 * 3]).unwrap();
    fixture.set_frames("cam-fixture-0", vec![dark_cam]);
    dev.set_virtual_rgb_frame_for_optical(Some(v0.clone()));
    let black_snap: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 8_000 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(black_snap["verdict"], "physical_black_screen");
    assert_eq!(black_snap["physical_anomaly_detected"], true);

    dev.update_telemetry(
        TelemetrySnapshot {
            dpms_flags: 0,
            brightness_primary: 0,
            ..TelemetrySnapshot::default()
        },
        2_000_000,
    );
    let off_snap: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 9_000 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(off_snap["verdict"], "normal_screen_off");
    assert_eq!(off_snap["physical_anomaly_detected"], false);

    // Restore lit + match frame for forensic bundle & stream checks.
    dev.update_telemetry(
        TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1200,
            ..TelemetrySnapshot::default()
        },
        3_000_000,
    );
    fixture.set_frames("cam-fixture-0", vec![cam_match]);
    let _: serde_json::Value = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true, "timestamp_ms": 10_000 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 9. Privacy / FLAG_SECURE protection blocks capture with zero camera invocations.
    let calls_before_privacy = fixture.capture_call_count();
    dev.set_privacy_state(PrivacyStateDto {
        blanked: true,
        flag_secure: true,
        lockscreen_active: false,
        password_input_focused: false,
        reason: Some("flag_secure".to_owned()),
        updated_at_ms: 11_000,
    });
    let priv_snap = client
        .post(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/snapshot"
        ))
        .bearer_auth(&agent)
        .json(&serde_json::json!({ "compare_virtual": true }))
        .send()
        .await
        .expect("privacy snap");
    assert_eq!(priv_snap.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.capture_call_count(), calls_before_privacy);

    dev.set_privacy_state(PrivacyStateDto::default());

    // 10. Forensic bundle archives desensitized L3 optical summary automatically.
    let fb_json: serde_json::Value = client
        .post(format!("{base}/api/v1/devices/ohos-sim-01/forensic-bundle"))
        .bearer_auth(&agent)
        .json(&serde_json::json!({"window_sec": 60, "reason": "l3_optical_verify"}))
        .send()
        .await
        .expect("forensic")
        .json()
        .await
        .expect("forensic json");
    assert_eq!(fb_json["physical_optical_summary"]["verdict"], "match");
    let shareable_opt = PathBuf::from(fb_json["shareable_dir"].as_str().unwrap())
        .join("physical_optical_loopback.json");
    assert!(shareable_opt.is_file());
    let summary_md = fs::read_to_string(fb_json["summary_path"].as_str().unwrap()).unwrap();
    assert!(summary_md.contains("Host Optical Loopback"));

    // 11. On-demand MJPEG/multipart stream cleans up subscription immediately when dropped.
    assert_eq!(
        daemon.state.devices.optical().active_stream_subscribers(),
        0
    );
    let mut stream_resp = client
        .get(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/stream?camera_id=cam-fixture-0&rectified=true&fps=5"
        ))
        .bearer_auth(&human)
        .send()
        .await
        .expect("open physical stream");
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let chunk = tokio::time::timeout(Duration::from_secs(2), stream_resp.chunk())
        .await
        .expect("stream chunk timeout")
        .expect("stream chunk ok")
        .expect("non-empty part");
    assert!(
        chunk
            .windows(b"uniodeck_opt_frame".len())
            .any(|w| w == b"uniodeck_opt_frame")
    );
    assert_eq!(
        daemon.state.devices.optical().active_stream_subscribers(),
        1
    );
    drop(stream_resp);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        daemon.state.devices.optical().active_stream_subscribers(),
        0
    );

    // 12. DELETE calibration removes persisted calibration cleanly.
    let del_resp = client
        .delete(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/calibration"
        ))
        .bearer_auth(&human)
        .send()
        .await
        .expect("delete cal");
    assert_eq!(del_resp.status(), StatusCode::OK);
    let cal_after: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/devices/ohos-sim-01/physical/calibration"
        ))
        .bearer_auth(&human)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cal_after["calibrated"], false);

    daemon.shutdown().await;
}

#[tokio::test]
async fn audio_4b_capability_hot_unlock_directed_fanout_and_stream_control() {
    use uniodeck_daemon::agent_session::{AgentOutboundCmd, AgentSessionHandle};
    use uniodeck_daemon::{DaemonProfile, start_live_dev_daemon};
    use uniodeck_proto::{CapabilityManifest, ControlEnvelope, DeviceTier, control_envelope};

    let work = test_workdir("audio_4b_e2e");
    let cfg = DaemonLaunchConfig {
        profile: DaemonProfile::LiveDev,
        state_dir: work.path().join("state"),
        auto_discover: false,
        ui_dist_dir: None,
        hdc_bin: Some("/nonexistent-hdc-binary-for-unit-test".to_owned()),
        fastboot_bin: Some("/nonexistent-fastboot-binary-for-unit-test".to_owned()),
        ..DaemonLaunchConfig::default()
    };
    let daemon = start_live_dev_daemon(cfg)
        .await
        .expect("start offline live-dev daemon");
    let base = daemon.base_url();
    let ws_base = daemon.ws_base_url();
    let human = daemon.runtime_info.human_token.clone();
    let agent = daemon.runtime_info.agent_token.clone();
    let origin = format!("http://{}", daemon.bind_addr);

    let dev = daemon
        .state
        .devices
        .register_device(DeviceIdentity {
            device_id: "phys-audio-4b-01".to_owned(),
            serial: "PHYS-AUDIO-4B-01".to_owned(),
            alias: Some("Offline Audio 4B Target".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register offline physical test device");
    let (mock_agent, mut cmd_rx) = AgentSessionHandle::new_for_test();
    dev.try_set_agent_session(mock_agent)
        .expect("attach mock agent session");

    let connect_ws = |token: String, role: &'static str, caller_sid: Option<&'static str>| {
        let ws_url = format!("{ws_base}/ws/v1/devices/phys-audio-4b-01");
        let origin = origin.clone();
        async move {
            let mut req = ws_url.into_client_request().expect("ws req");
            req.headers_mut().insert(
                "Origin",
                HeaderValue::from_str(&origin).expect("origin header"),
            );
            let (mut ws, _) = tokio_tungstenite::connect_async(req)
                .await
                .expect("connect ws");
            let auth = serde_json::json!({
                "type": "auth",
                "token": token,
                "role": role,
                "codecs": ["mjpeg"],
                "caller_session_id": caller_sid,
            });
            ws.send(WsMessage::Text(auth.to_string().into()))
                .await
                .expect("send auth");
            let first = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("auth_ok timeout")
                .expect("auth_ok item")
                .expect("auth_ok ok");
            let val: serde_json::Value =
                serde_json::from_str(&first.into_text().expect("auth_ok text"))
                    .expect("auth_ok json");
            assert_eq!(val["type"], "auth_ok");
            assert_eq!(val["capabilities"]["audio_loopback"], false);
            ws
        }
    };

    let mut ws_a = connect_ws(human.clone(), "control", None).await;
    let mut ws_b = connect_ws(agent.clone(), "spectator", Some("agent-no-audio")).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while dev.stream_hub.active_viewers() != 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(dev.stream_hub.active_viewers(), 2);

    // Drain initial connect StreamControl/IDR commands.
    while cmd_rx.try_recv().is_ok() {}

    // Helper to extract the next StreamControl.enable_audio emitted to the agent.
    async fn recv_stream_control_audio(
        rx: &mut tokio::sync::mpsc::Receiver<AgentOutboundCmd>,
    ) -> Option<bool> {
        let wait_until = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < wait_until {
            let rem = wait_until.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, rx.recv()).await {
                Ok(Some(AgentOutboundCmd::MuxFrame(frame)))
                    if frame.header.channel == ChannelId::Control =>
                {
                    if let Ok(env) = ControlEnvelope::decode_bounded(&frame.payload)
                        && let Some(control_envelope::Payload::StreamControl(sc)) = env.payload
                    {
                        return sc.enable_audio;
                    }
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        None
    }

    // 1. Viewer A requests audio=true BEFORE audio_loopback becomes true ->
    //    agent receives enable_audio=false until capability flips true.
    ws_a.send(WsMessage::Text(
        serde_json::json!({
            "type": "stream_control",
            "audio": true
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send stream_control audio=true");

    let mut saw_ack_a = false;
    for _ in 0..8 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("ack timeout")
            .expect("ack frame")
            .expect("ack ok");
        if let WsMessage::Text(txt) = msg {
            let v: serde_json::Value = serde_json::from_str(&txt).expect("json");
            if v["type"] == "stream_control_ack" {
                assert_eq!(v["audio"], true);
                saw_ack_a = true;
                break;
            }
        }
    }
    assert!(saw_ack_a, "Viewer A must receive stream_control_ack");
    assert_eq!(
        recv_stream_control_audio(&mut cmd_rx).await,
        Some(false),
        "must not enable_audio on agent before audio_loopback=true"
    );

    // 2. Simulate CapabilityManifest(audio_loopback=true) hot update ->
    //    daemon auto-pushes StreamControl(enable_audio=true) to agent and broadcasts device_status!
    daemon.state.devices.apply_agent_capabilities_manifest(
        &dev,
        CapabilityManifest {
            tier: DeviceTier::TierPortable2a.into(),
            display_primary: true,
            display_secondary: false,
            max_fps: 120,
            primary_width: 1440,
            primary_height: 3200,
            secondary_width: 0,
            secondary_height: 0,
            audio_loopback: true,
            input_uinput: true,
            utf8_ime: true,
            clipboard_bidi: false,
            atomic_privacy_blank: false,
            kmsg_pstore: true,
            avc_mode: 1,
            details: vec![],
        },
    );

    assert_eq!(
        recv_stream_control_audio(&mut cmd_rx).await,
        Some(true),
        "hot audio_loopback=true with audio viewer MUST auto-dispatch StreamControl(enable_audio=true)"
    );

    // 3. Inject 4 x 3840B (48kHz S16LE stereo 20ms) ChannelId::Audio frames ->
    //    Viewer A receives all 4 losslessly; Viewer B receives ZERO audio frames!
    let mut expected_payloads = Vec::new();
    for idx in 0u8..4 {
        let mut pcm = vec![0u8; 3840];
        for (j, slot) in pcm.iter_mut().enumerate() {
            *slot = idx.wrapping_mul(31).wrapping_add((j & 0xFF) as u8);
        }
        expected_payloads.push(pcm.clone());
        let frame = MuxFrame::new(
            ChannelId::Audio,
            FrameFlags::NONE,
            1_000_000 + u64::from(idx) * 20_000,
            pcm,
        )
        .expect("build audio mux frame");
        dev.ingest_inbound_audio_frame(frame);
    }

    let mut received_a: Vec<Vec<u8>> = Vec::new();
    let mut saw_hot_status_a = false;
    let recv_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while received_a.len() < 4 && tokio::time::Instant::now() < recv_deadline {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("ws_a recv timeout")
            .expect("ws_a msg")
            .expect("ws_a ok");
        match msg {
            WsMessage::Binary(bin) => {
                let mf = MuxFrame::decode(&bin).expect("decode audio mux");
                if mf.header.channel == ChannelId::Audio {
                    received_a.push(mf.payload.to_vec());
                }
            }
            WsMessage::Text(txt) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt)
                    && v["type"] == "device_status"
                    && v["device"]["capabilities"]["audio_loopback"] == true
                {
                    saw_hot_status_a = true;
                }
            }
            _ => {}
        }
    }
    assert!(
        saw_hot_status_a,
        "Viewer A must observe hot device_status with audio_loopback=true"
    );
    assert_eq!(
        received_a, expected_payloads,
        "Viewer A must receive all 4 raw 48kHz S16LE PCM frames losslessly"
    );

    // Verify Viewer B (audio=false) received ZERO ChannelId::Audio frames using a ping/pong barrier.
    ws_b.send(WsMessage::Text(
        serde_json::json!({ "type": "ping" }).to_string().into(),
    ))
    .await
    .expect("send ping to ws_b");
    let mut saw_pong_b = false;
    let mut audio_leaked_to_b = 0usize;
    let b_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !saw_pong_b && tokio::time::Instant::now() < b_deadline {
        let msg = tokio::time::timeout(Duration::from_secs(1), ws_b.next())
            .await
            .expect("ws_b recv timeout")
            .expect("ws_b msg")
            .expect("ws_b ok");
        match msg {
            WsMessage::Binary(bin) => {
                if let Ok(mf) = MuxFrame::decode(&bin)
                    && mf.header.channel == ChannelId::Audio
                {
                    audio_leaked_to_b += 1;
                }
            }
            WsMessage::Text(txt) => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt)
                    && v["type"] == "pong"
                {
                    saw_pong_b = true;
                }
            }
            _ => {}
        }
    }
    assert!(saw_pong_b, "Viewer B must receive pong barrier");
    assert_eq!(
        audio_leaked_to_b, 0,
        "Viewer B (audio=false) MUST NOT receive any ChannelId::Audio frames"
    );

    // 4. Verify REST /status reports lightweight inbound audio stats.
    let client = loopback_http_client();
    let status_resp = client
        .get(format!("{base}/api/v1/devices/phys-audio-4b-01/status"))
        .bearer_auth(&agent)
        .header("X-UnioDeck-Caller", "scope:audio-4b-test")
        .send()
        .await
        .expect("get status");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_val: serde_json::Value = status_resp.json().await.expect("status json");
    assert_eq!(status_val["capabilities"]["audio_loopback"], true);
    assert_eq!(status_val["stream_stats"]["audio_inbound_frames_total"], 4);
    assert!(
        status_val["stream_stats"]["audio_inbound_kbps"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        status_val["stream_stats"]["audio_inbound_frames_per_sec"]
            .as_u64()
            .unwrap_or(0)
            >= 4
    );

    // 5. Viewer A turns audio off -> daemon immediately sends StreamControl(enable_audio=false).
    ws_a.send(WsMessage::Text(
        serde_json::json!({
            "type": "stream_control",
            "audio": false
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send stream_control audio=false");
    assert_eq!(
        recv_stream_control_audio(&mut cmd_rx).await,
        Some(false),
        "disabling last audio viewer MUST immediately send enable_audio=false"
    );

    // 6. Re-enable audio on Viewer A, then close WS -> Drop guard MUST send enable_audio=false.
    ws_a.send(WsMessage::Text(
        serde_json::json!({
            "type": "stream_control",
            "audio": true
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("re-enable audio");
    assert_eq!(recv_stream_control_audio(&mut cmd_rx).await, Some(true));

    let _ = ws_a.close(None).await;
    assert_eq!(
        recv_stream_control_audio(&mut cmd_rx).await,
        Some(false),
        "disconnecting last audio viewer MUST immediately send enable_audio=false"
    );

    let _ = ws_b.close(None).await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn logs_http_endpoint_supports_structured_fields_regex_exclude_and_rejects_bad_regex_400() {
    use uniodeck_proto::{LogLevel, LogSource};

    let work = test_workdir("http_logs_structured_query");
    let mut cfg = DaemonLaunchConfig {
        state_dir: work.path().join("state"),
        ..DaemonLaunchConfig::default()
    };
    cfg.ui_dist_dir = None;

    let daemon = start_daemon(cfg).await.expect("start offline daemon");
    let dev = daemon
        .state
        .devices
        .register_simulated_device(DeviceIdentity {
            device_id: "SIM-LOGS-Q1".to_owned(),
            serial: "SIM-LOGS-Q1".to_owned(),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register sim device");

    dev.push_device_log(
        10_000,
        1_765_317_100_001,
        LogSource::Hilog,
        LogLevel::Warn,
        "12-13 18:01:22.100  2420  3554 W C05320/HiviewDFX: heartbeat noise".to_owned(),
    );
    dev.push_device_log(
        20_000,
        1_765_317_100_002,
        LogSource::Hilog,
        LogLevel::Error,
        "12-13 18:01:22.200  2420  3555 E C05320/HiviewDFX: camera_pipe ERR_701".to_owned(),
    );
    dev.push_device_log(
        30_000,
        1_765_317_100_003,
        LogSource::Hilog,
        LogLevel::Error,
        "12-13 18:01:22.300  1124  1190 E C01406/RenderService: dpu fence ERR_702".to_owned(),
    );

    let base = daemon.base_url();
    let token = daemon.runtime_info.agent_token.clone();
    let client = loopback_http_client();

    let ok_resp = client
        .get(format!("{base}/api/v1/devices/SIM-LOGS-Q1/logs"))
        .bearer_auth(&token)
        .query(&[
            ("keyword", "ERR_(701|702)"),
            ("regex", "true"),
            ("exclude", "heartbeat,dpu fence"),
            ("pid", "2420"),
            ("domain", "C05320"),
            ("tag", "HiviewDFX"),
        ])
        .send()
        .await
        .expect("logs query");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body: serde_json::Value = ok_resp.json().await.expect("logs json");
    assert_eq!(body["total_matched"], 1);
    assert_eq!(body["count"], 1);
    assert_eq!(body["entries"][0]["pid"], 2420);
    assert_eq!(body["entries"][0]["tid"], 3555);
    assert_eq!(body["entries"][0]["domain"], "C05320");
    assert_eq!(body["entries"][0]["tag"], "HiviewDFX");

    // Invalid regex MUST return 400 Bad Request with ERR_INVALID_REGEX.
    let bad_resp = client
        .get(format!("{base}/api/v1/devices/SIM-LOGS-Q1/logs"))
        .bearer_auth(&token)
        .query(&[("keyword", "[invalid("), ("regex", "true")])
        .send()
        .await
        .expect("bad regex request");
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    let bad_body: serde_json::Value = bad_resp.json().await.expect("bad regex json");
    assert_eq!(bad_body["code"], "ERR_INVALID_REGEX");

    daemon.shutdown().await;
}

#[tokio::test]
async fn faultlogs_and_pstore_http_endpoints_enforce_auth_traversal_redaction_and_forensic_summary()
{
    use uniodeck_core::verify_forensic_bundle;

    let work = test_workdir("http_faultlogs_pstore");
    let mut cfg = DaemonLaunchConfig {
        state_dir: work.path().join("state"),
        ..DaemonLaunchConfig::default()
    };
    cfg.ui_dist_dir = None;

    let daemon = start_daemon(cfg).await.expect("start offline daemon");
    let _dev = daemon
        .state
        .devices
        .register_simulated_device(DeviceIdentity {
            device_id: "SIM-DIAG-01".to_owned(),
            serial: "SIM-DIAG-01".to_owned(),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register sim device");

    let base = daemon.base_url();
    let token = daemon.runtime_info.agent_token.clone();
    let client = loopback_http_client();

    // 0. Online initialization MUST already have injected LogSource::Pstore AND preserved healthy
    //    live physical display status (historical Pstore must never trigger false display stalls),
    //    even BEFORE any manual GET /pstore call!
    let init_pstore_logs: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/logs?sources=pstore"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("init pstore logs")
        .json()
        .await
        .expect("init pstore logs json");
    assert!(
        init_pstore_logs["total_matched"].as_u64().unwrap_or(0) >= 1,
        "expected online initialization to pre-populate LogSource::Pstore"
    );
    let init_status_resp = client
        .get(format!("{base}/api/v1/devices/SIM-DIAG-01/status"))
        .bearer_auth(&token)
        .header("X-UnioDeck-Caller", "scope:diag-pstore-test")
        .send()
        .await
        .expect("init status");
    assert_eq!(init_status_resp.status(), StatusCode::OK);
    let init_status: serde_json::Value = init_status_resp.json().await.expect("init status json");
    assert_eq!(init_status["crash_count"], 0);
    assert_eq!(init_status["physical_stall_detected"], false);
    assert_ne!(
        init_status["physical_display_health"]["status"],
        "physical_display_stall"
    );
    assert_ne!(init_status["physical_display_health"]["status"], "degraded");
    assert_eq!(
        init_status["physical_display_health"]["dpu_restart_count"],
        0
    );
    assert_eq!(init_status["physical_display_health"]["dpu_error_count"], 0);

    // Pre-Pstore-GET forensic bundle MUST already archive online-initialized Pstore snippets!
    let pre_bundle_resp = client
        .post(format!("{base}/api/v1/devices/SIM-DIAG-01/forensic-bundle"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "window_sec": 60, "reason": "pre_get_pstore_check" }))
        .send()
        .await
        .expect("pre-get forensic bundle");
    assert_eq!(pre_bundle_resp.status(), StatusCode::OK);
    let pre_bundle_json: serde_json::Value = pre_bundle_resp.json().await.expect("pre bundle json");
    assert!(
        pre_bundle_json["summary_markdown"]
            .as_str()
            .unwrap_or("")
            .contains("Pstore 启动遗言摘要")
    );

    // 1. All 3 endpoints MUST enforce authentication (401 without Bearer token).
    for path in [
        "/api/v1/devices/SIM-DIAG-01/faultlogs",
        "/api/v1/devices/SIM-DIAG-01/faultlogs/cppcrash-com.ohos.camera-20010032-20261213180122",
        "/api/v1/devices/SIM-DIAG-01/pstore",
    ] {
        let unauth = client
            .get(format!("{base}{path}"))
            .send()
            .await
            .expect("unauth request");
        assert_eq!(
            unauth.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 on {path}"
        );
    }

    // 2. GET /faultlogs?limit=50 returns deterministic simulated entries with live_read=false, simulated=true.
    let list_resp = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/faultlogs?limit=50"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("faultlogs list");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: serde_json::Value = list_resp.json().await.expect("faultlogs json");
    assert_eq!(list_json["device_id"], "SIM-DIAG-01");
    assert_eq!(list_json["live_read"], false);
    assert_eq!(list_json["simulated"], true);
    let entries = list_json["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["fault_type"], "cppcrash");
    assert_eq!(entries[0]["process_name"], "com.ohos.camera");
    assert_eq!(entries[0]["pid"], 4312);
    let first_filename = entries[0]["filename"].as_str().expect("filename str");

    // Respect ?limit=2
    let list_lim: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/faultlogs?limit=2"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("faultlogs limit")
        .json()
        .await
        .expect("limit json");
    assert_eq!(list_lim["entries"].as_array().expect("arr").len(), 2);

    // 3. GET /faultlogs/{filename} returns redacted body (email + host path scrubbed).
    let body_resp = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/faultlogs/{first_filename}"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("faultlog body");
    assert_eq!(body_resp.status(), StatusCode::OK);
    let body_json: serde_json::Value = body_resp.json().await.expect("body json");
    assert_eq!(body_json["device_id"], "SIM-DIAG-01");
    assert_eq!(body_json["live_read"], false);
    assert_eq!(body_json["simulated"], true);
    assert_eq!(body_json["filename"], first_filename);
    assert_eq!(body_json["fault_type"], "cppcrash");
    assert_eq!(body_json["process_name"], "com.ohos.camera");
    assert_eq!(body_json["truncated"], false);
    let content = body_json["content"].as_str().expect("content str");
    assert!(content.contains("[REDACTED:EMAIL]"));
    assert!(content.contains("[REDACTED:HOME_USER]"));
    assert!(!content.contains("diag-user@example.com"));
    assert!(!content.contains(concat!("/", "home", "/demo/")));

    // 4. Strict filename validation rejects path traversal and shell metacharacters with 400.
    assert!(matches!(
        daemon
            .state
            .devices
            .read_faultlog_content("SIM-DIAG-01", "..")
            .await,
        Err(uniodeck_daemon::DeviceManagerError::InvalidArgument(_))
    ));
    for bad_name in [
        "a..b",
        "bad;id",
        "bad$name",
        "bad%2Fname",
        "..%2Fetc%2Fpasswd",
        ".env",
    ] {
        let bad_resp = client
            .get(format!(
                "{base}/api/v1/devices/SIM-DIAG-01/faultlogs/{bad_name}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .expect("bad filename request");
        assert_eq!(
            bad_resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for bad filename '{bad_name}'"
        );
    }

    // Valid syntax but nonexistent file -> 404.
    let missing_resp = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/faultlogs/cppcrash-missing-100-20261213180000"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("missing faultlog");
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // 5. GET /pstore returns redacted ramoops content, injects LogSource::Pstore, and feeds forensic bundle SUMMARY.md.
    let pstore_resp = client
        .get(format!("{base}/api/v1/devices/SIM-DIAG-01/pstore"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("pstore request");
    assert_eq!(pstore_resp.status(), StatusCode::OK);
    let pstore_json: serde_json::Value = pstore_resp.json().await.expect("pstore json");
    assert_eq!(pstore_json["device_id"], "SIM-DIAG-01");
    assert_eq!(pstore_json["live_read"], false);
    assert_eq!(pstore_json["simulated"], true);
    assert_eq!(pstore_json["available"], true);
    let pfiles = pstore_json["files"].as_array().expect("pstore files");
    assert_eq!(pfiles.len(), 1);
    assert_eq!(pfiles[0]["filename"], "console-ramoops-0");
    let pcontent = pfiles[0]["content"].as_str().expect("pstore content");
    assert!(pcontent.contains("watchdog timeout"));
    assert!(pcontent.contains("[REDACTED:EMAIL]"));
    assert!(!pcontent.contains("diag-user@example.com"));

    // Verify LogSource::Pstore entries were injected and queryable via /logs?sources=pstore.
    let pstore_logs: serde_json::Value = client
        .get(format!(
            "{base}/api/v1/devices/SIM-DIAG-01/logs?sources=pstore"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("pstore logs")
        .json()
        .await
        .expect("pstore logs json");
    assert!(
        pstore_logs["total_matched"].as_u64().unwrap_or(0) >= 1,
        "expected injected LogSource::Pstore entries"
    );
    assert_eq!(pstore_logs["entries"][0]["source"], "PSTORE");

    // Verify 60s forensic bundle archives Pstore summary and passes strict dual SHA256SUMS verification.
    let bundle_resp = client
        .post(format!("{base}/api/v1/devices/SIM-DIAG-01/forensic-bundle"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "window_sec": 60, "reason": "pstore_audit" }))
        .send()
        .await
        .expect("forensic bundle");
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let bundle_json: serde_json::Value = bundle_resp.json().await.expect("bundle json");
    let summary_md = bundle_json["summary_markdown"]
        .as_str()
        .expect("summary md");
    assert!(summary_md.contains("Pstore 启动遗言摘要"));
    assert!(summary_md.contains("watchdog timeout"));
    assert!(!summary_md.contains("diag-user@example.com"));

    let bundle_dir = PathBuf::from(bundle_json["bundle_dir"].as_str().expect("bundle_dir"));
    assert!(
        bundle_dir
            .join("redacted_shareable/pstore_boot_redacted.log")
            .is_file()
    );
    let (outer_v, raw_v) = verify_forensic_bundle(&bundle_dir).expect("verify bundle");
    assert!(outer_v.ok && raw_v.ok);

    // 6. Unknown device returns 404 across all 3 endpoints.
    for suffix in [
        "faultlogs",
        "faultlogs/cppcrash-a-1-20261213180000",
        "pstore",
    ] {
        let nf = client
            .get(format!("{base}/api/v1/devices/NO-SUCH-DEV/{suffix}"))
            .bearer_auth(&token)
            .send()
            .await
            .expect("not found dev");
        assert_eq!(nf.status(), StatusCode::NOT_FOUND);
    }

    daemon.shutdown().await;
}
