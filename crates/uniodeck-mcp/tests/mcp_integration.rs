//! End-to-end Stdio JSON-RPC 2.0 integration tests for `uniodeck-mcp` against a real
//! in-process `uniodeckd` loopback daemon instance.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uniodeck_core::CallerAuth;
use uniodeck_daemon::{DaemonLaunchConfig, start_daemon};
use uniodeck_mcp::{
    MAX_MCP_INLINE_BYTES, MCP_TOOL_NAME_HARD_LIMIT, MCP_TOOL_NAME_SPEC_MAX, McpServer,
    contains_base64_image, qualified_tool_name,
};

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
    fs::create_dir_all(&base).expect("create test base");
    tempfile::Builder::new()
        .prefix(&format!("{tag}_"))
        .tempdir_in(&base)
        .expect("create temp dir")
}

async fn rpc_roundtrip(
    client_tx: &mut tokio::io::DuplexStream,
    client_rx: &mut BufReader<tokio::io::DuplexStream>,
    req: Value,
) -> Value {
    let line = format!("{}\n", serde_json::to_string(&req).expect("serialize req"));
    client_tx
        .write_all(line.as_bytes())
        .await
        .expect("write req");
    client_tx.flush().await.expect("flush req");

    let mut resp_line = String::new();
    let n = client_rx
        .read_line(&mut resp_line)
        .await
        .expect("read resp");
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(resp_line.trim()).expect("parse resp json")
}

#[tokio::test]
async fn mcp_stdio_e2e_against_embedded_uniodeckd() {
    let work = test_workdir("mcp_e2e");
    let state_dir = work.path().join("state");

    let cfg = DaemonLaunchConfig {
        state_dir: state_dir.clone(),
        ..DaemonLaunchConfig::default()
    };
    let daemon = start_daemon(cfg).await.expect("start embedded uniodeckd");

    // Register a device directly through the daemon's device manager.
    // Note: construct DeviceIdentity via JSON to avoid extra crate dependency in uniodeck-mcp.
    let dev_id = "ohos-mcp-01";
    let identity = serde_json::from_value(json!({
        "device_id": dev_id,
        "serial": "SIM-MCP-001",
        "alias": "MCP Test Device",
        "product": "generic-ohos"
    }))
    .expect("deserialize identity");
    let managed = daemon
        .state
        .devices
        .register_offline_model(identity)
        .await
        .expect("register device");

    // Populate plenty of logs to also exercise >4096B spill protection.
    for i in 0..80u64 {
        let _ = managed.logs.push_line(
            (i + 1) * 10_000,
            1_765_317_000_000 + i,
            serde_json::from_value(json!("Hilog")).expect("source"),
            serde_json::from_value(json!("Info")).expect("level"),
            format!("sample log line {i:03}: {}", "A".repeat(96)),
        );
    }

    // Wire MCP server to in-memory bidirectional pipes simulating Stdio.
    let (mut client_to_srv, srv_rx) = tokio::io::duplex(64 * 1024);
    let (srv_tx, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mcp = McpServer::new(state_dir.clone()).expect("create McpServer");
    let srv_task = tokio::spawn(async move { mcp.serve(BufReader::new(srv_rx), srv_tx).await });
    let mut client_rx = BufReader::new(client_from_srv);

    // 1. initialize + notifications/initialized + ping
    let init_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "uniodeck-mcp");

    client_to_srv
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .expect("send notification");
    client_to_srv.flush().await.expect("flush notification");

    let ping_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    )
    .await;
    assert_eq!(ping_resp["id"], 2);
    assert!(ping_resp["result"].is_object());

    // 2. tools/list: exact 13 tools, all qualified names <= 40 (and <= 64).
    let list_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    )
    .await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 13);
    for t in tools {
        let name = t["name"].as_str().expect("tool name");
        let full = qualified_tool_name(name);
        assert!(full.len() <= MCP_TOOL_NAME_SPEC_MAX);
        assert!(full.len() <= MCP_TOOL_NAME_HARD_LIMIT);
    }

    // 3. device_status
    let st_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "device_status",
            "arguments": { "device_id": dev_id, "caller_session_id": "mcp-sess-1" }
        }}),
    )
    .await;
    assert_eq!(st_resp["result"]["isError"], Value::Bool(false));
    let st_text = st_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(st_text.len() <= MAX_MCP_INLINE_BYTES);
    let st_json: Value = serde_json::from_str(st_text).expect("parse device_status");
    assert_eq!(st_json["devices"][0]["device_id"], dev_id);
    assert!(
        st_json["devices"][0]["privacy_state"].is_object(),
        "device_status with device_id MUST preserve privacy_state"
    );
    assert!(st_json["devices"][0]["crash_count"].is_u64());
    assert!(st_json["devices"][0]["avc_count"].is_u64());
    assert!(st_json["devices"][0]["selinux_mode"].is_string());

    // 4. screen_capture (zero Base64 image, file path returned on disk)
    let cap_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "screen_capture",
            "arguments": { "device_id": dev_id, "display_id": 0, "include_ui_tree": true }
        }}),
    )
    .await;
    assert_eq!(cap_resp["result"]["isError"], Value::Bool(false));
    let cap_text = cap_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("cap text");
    assert!(!contains_base64_image(cap_text));
    assert!(cap_text.len() <= MAX_MCP_INLINE_BYTES);
    let cap_json: Value = serde_json::from_str(cap_text).expect("parse cap");
    assert!(PathBuf::from(cap_json["image_path"].as_str().expect("image_path")).is_file());

    // 5. ui_tree + ui_act + shell_exec
    let tree_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "ui_tree",
            "arguments": { "device_id": dev_id, "max_nodes": 10 }
        }}),
    )
    .await;
    assert_eq!(tree_resp["result"]["isError"], Value::Bool(false));

    let act_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
            "name": "ui_act",
            "arguments": { "device_id": dev_id, "caller_session_id": "mcp-sess-1", "action": "tap", "x": 40, "y": 80 }
        }}),
    )
    .await;
    assert_eq!(act_resp["result"]["isError"], Value::Bool(false));

    let sh_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
            "name": "shell_exec",
            "arguments": { "device_id": dev_id, "caller_session_id": "mcp-sess-1", "command": "echo mcp_ok; exit 3" }
        }}),
    )
    .await;
    assert_eq!(sh_resp["result"]["isError"], Value::Bool(false));
    let sh_text = sh_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("sh text");
    let sh_json: Value = serde_json::from_str(sh_text).expect("sh json");
    assert_eq!(sh_json["exit_code"], 3);

    // 6. logs_query: must respect <= 4096 B inline limit and return spill_path!
    let logs_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
            "name": "logs_query",
            "arguments": { "device_id": dev_id }
        }}),
    )
    .await;
    assert_eq!(logs_resp["result"]["isError"], Value::Bool(false));
    let logs_text = logs_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("logs text");
    assert!(
        logs_text.len() <= MAX_MCP_INLINE_BYTES,
        "logs_query inline bytes {} exceeded {MAX_MCP_INLINE_BYTES}",
        logs_text.len()
    );
    let logs_json: Value = serde_json::from_str(logs_text).expect("logs json");
    assert!(logs_json["spill_path"].as_str().is_some());

    // 7. forensic_bundle + regression_run + baseline_diff + hil_control
    let fb_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
            "name": "forensic_bundle",
            "arguments": { "device_id": dev_id, "window_sec": 30, "reason": "mcp_test" }
        }}),
    )
    .await;
    assert_eq!(fb_resp["result"]["isError"], Value::Bool(false));

    let reg1 = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
            "name": "regression_run",
            "arguments": {
                "device_id": dev_id,
                "caller_session_id": "mcp-sess-1",
                "suite_yaml": "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    min_soc_pct: 1\n",
                "build_tag": "b1"
            }
        }}),
    )
    .await;
    assert_eq!(reg1["result"]["isError"], Value::Bool(false));

    let reg2 = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {
            "name": "regression_run",
            "arguments": {
                "device_id": dev_id,
                "caller_session_id": "mcp-sess-1",
                "suite_yaml": "steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    min_soc_pct: 1\n",
                "build_tag": "b2"
            }
        }}),
    )
    .await;
    assert_eq!(reg2["result"]["isError"], Value::Bool(false));

    let diff_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {
            "name": "baseline_diff",
            "arguments": { "device_id": dev_id, "baseline_build": "b1", "candidate_build": "b2" }
        }}),
    )
    .await;
    assert_eq!(diff_resp["result"]["isError"], Value::Bool(true));
    let diff_json: Value = serde_json::from_str(
        diff_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("diff"),
    )
    .expect("parse diff");
    assert_eq!(diff_json["verdict"], "INCONCLUSIVE");
    assert_eq!(diff_json["ok"], false);
    assert!(diff_json["warnings"].is_array());
    assert!(diff_json["cold_boot_ms"].is_object());
    assert!(diff_json["stage_diffs"].is_array());

    // Verify regression_run accepts inline suite_yaml without suite_path.
    let reg_inline = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 131, "method": "tools/call", "params": {
            "name": "regression_run",
            "arguments": {
                "device_id": dev_id,
                "caller_session_id": "mcp-sess-1",
                "suite_yaml": "name: inline\nsteps:\n  - action: tap\n",
                "build_tag": "b-inline"
            }
        }}),
    )
    .await;
    assert_eq!(reg_inline["result"]["isError"], Value::Bool(true));

    // Verify logs_query forwards until_ms upper bound.
    let logs_bounded = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 132, "method": "tools/call", "params": {
            "name": "logs_query",
            "arguments": {
                "device_id": dev_id,
                "since_ms": 1_765_317_000_000u64,
                "until_ms": 1_765_317_000_004u64
            }
        }}),
    )
    .await;
    assert_eq!(logs_bounded["result"]["isError"], Value::Bool(false));
    let logs_b_json: Value = serde_json::from_str(
        logs_bounded["result"]["content"][0]["text"]
            .as_str()
            .expect("logs bounded"),
    )
    .expect("parse logs bounded");
    assert_eq!(logs_b_json["total_matched"], 5);

    let hil_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": {
                "op": "set_usb_route",
                "device_id": dev_id,
                "caller_session_id": "mcp-sess-1",
                "params": { "route": "display_alt_mode" }
            }
        }}),
    )
    .await;
    assert_eq!(hil_resp["result"]["isError"], Value::Bool(false));
    let hil_json: Value = serde_json::from_str(
        hil_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("hil"),
    )
    .expect("parse hil");
    assert_eq!(hil_json["usb_route"], "display_alt_mode");

    // Verify hil_control inject_fault + status derives fault_state from active_faults & cutoff.
    let hil_fault = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 141, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": {
                "op": "inject_fault",
                "caller_session_id": "mcp-sess-1",
                "params": { "fault": { "kind": "usb_transient_drop", "remaining_ops": 1 } }
            }
        }}),
    )
    .await;
    assert_eq!(hil_fault["result"]["isError"], Value::Bool(false));

    let hil_status = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 142, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": { "op": "status" }
        }}),
    )
    .await;
    assert_eq!(hil_status["result"]["isError"], Value::Bool(false));
    let hil_st_json: Value = serde_json::from_str(
        hil_status["result"]["content"][0]["text"]
            .as_str()
            .expect("hil status"),
    )
    .expect("parse hil status");
    assert_eq!(hil_st_json["cutoff_active"], false);
    assert_eq!(hil_st_json["fault_state"], "usb_transient_drop");
    assert_eq!(hil_st_json["active_faults"], json!(["usb_transient_drop"]));

    // Clear fault via emergency_cutoff -> status -> reset_cutoff -> vbus_power_cycle.
    let hil_cut = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 143, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": {
                "op": "emergency_cutoff",
                "caller_session_id": "mcp-sess-1",
                "params": { "reason": "mcp_test_cutoff" }
            }
        }}),
    )
    .await;
    assert_eq!(hil_cut["result"]["isError"], Value::Bool(false));

    let hil_st_cut = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 144, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": { "op": "status" }
        }}),
    )
    .await;
    let hil_st_cut_json: Value = serde_json::from_str(
        hil_st_cut["result"]["content"][0]["text"]
            .as_str()
            .expect("hil cut status"),
    )
    .expect("parse hil cut status");
    assert_eq!(hil_st_cut_json["cutoff_active"], true);
    assert_eq!(hil_st_cut_json["cutoff_reason"], "mcp_test_cutoff");
    assert_eq!(hil_st_cut_json["fault_state"], "mcp_test_cutoff");

    let hil_reset = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 145, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": {
                "op": "reset_cutoff",
                "caller_session_id": "mcp-sess-1"
            }
        }}),
    )
    .await;
    assert_eq!(hil_reset["result"]["isError"], Value::Bool(false));

    // Clear the previously injected usb_transient_drop trigger before exercising vbus_power_cycle.
    daemon.state.devices.hil().clear_faults();
    let hil_cycle = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 146, "method": "tools/call", "params": {
            "name": "hil_control",
            "arguments": {
                "op": "vbus_power_cycle",
                "device_id": dev_id,
                "caller_session_id": "mcp-sess-1",
                "params": { "off_ms": 10, "restore_route": "host_pc" }
            }
        }}),
    )
    .await;
    assert_eq!(hil_cycle["result"]["isError"], Value::Bool(false));
    let hil_cycle_json: Value = serde_json::from_str(
        hil_cycle["result"]["content"][0]["text"]
            .as_str()
            .expect("hil cycle"),
    )
    .expect("parse hil cycle");
    assert_eq!(hil_cycle_json["usb_route"], "host_pc");

    // 8. Human takeover blocks MCP agent mutations with HTTP 423 + takeover_status reflects HUMAN_OWNED!
    let gate = daemon.state.devices.lease_gates().gate_for(dev_id);
    gate.request_takeover(
        &CallerAuth::Human {
            token: daemon.runtime_info.human_token.clone(),
        },
        "HMOS_ONLINE",
    )
    .expect("human takeover");

    let tk_status = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {
            "name": "takeover_status",
            "arguments": { "device_id": dev_id, "caller_session_id": "mcp-sess-1" }
        }}),
    )
    .await;
    assert_eq!(tk_status["result"]["isError"], Value::Bool(false));
    let tk_json: Value = serde_json::from_str(
        tk_status["result"]["content"][0]["text"]
            .as_str()
            .expect("tk text"),
    )
    .expect("parse tk");
    assert_eq!(tk_json["gate_state"], "HUMAN_OWNED");

    let blocked_act = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {
            "name": "ui_act",
            "arguments": { "device_id": dev_id, "caller_session_id": "mcp-sess-1", "action": "tap", "x": 1, "y": 1 }
        }}),
    )
    .await;
    assert_eq!(blocked_act["result"]["isError"], Value::Bool(true));
    let err_json: Value = serde_json::from_str(
        blocked_act["result"]["content"][0]["text"]
            .as_str()
            .expect("err text"),
    )
    .expect("parse err");
    assert_eq!(err_json["http_status"], 423);
    assert_eq!(err_json["code"], "ERR_PAUSED_BY_HUMAN_TAKEOVER");

    drop(client_to_srv);
    let _ = srv_task.await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn mcp_live_dev_allows_wildcard_device_status_while_offline_rejects_it() {
    let work = test_workdir("mcp_live_wildcard");
    let offline_state = work.path().join("offline_state");
    let offline_daemon = start_daemon(DaemonLaunchConfig {
        state_dir: offline_state.clone(),
        ..DaemonLaunchConfig::default()
    })
    .await
    .expect("start offline daemon");

    let (mut off_tx, off_srv_rx) = tokio::io::duplex(32 * 1024);
    let (off_srv_tx, off_rx) = tokio::io::duplex(32 * 1024);
    let off_mcp = McpServer::new(offline_state).expect("create offline mcp");
    let off_task =
        tokio::spawn(async move { off_mcp.serve(BufReader::new(off_srv_rx), off_srv_tx).await });
    let mut off_rx = BufReader::new(off_rx);

    let off_wild = rpc_roundtrip(
        &mut off_tx,
        &mut off_rx,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "device_status",
            "arguments": { "device_id": "*", "caller_session_id": "mcp:offline-check" }
        }}),
    )
    .await;
    assert_eq!(off_wild["result"]["isError"], Value::Bool(true));
    let off_err: Value =
        serde_json::from_str(off_wild["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(off_err["code"], "ERR_INVALID_PARAMS");
    drop(off_tx);
    let _ = off_task.await;
    offline_daemon.shutdown().await;

    // Now verify live-dev-v2 daemon allows `device_id: "*"` enumeration and reflects live_read.
    let live_state = work.path().join("live_state");
    let reg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../uniodeck-core/tests/fixtures/kettu_live_lock.md");
    let live_daemon = uniodeck_daemon::start_live_dev_daemon(DaemonLaunchConfig {
        profile: uniodeck_daemon::DaemonProfile::LiveDev,
        state_dir: live_state.clone(),
        registry_path: Some(reg_path),
        auto_discover: false,
        hdc_bin: Some("/nonexistent-offline-hdc".to_owned()),
        fastboot_bin: Some("/nonexistent-offline-fastboot".to_owned()),
        ..DaemonLaunchConfig::default()
    })
    .await
    .expect("start live-dev daemon");
    let dev_id = "ohos-live-enum-01";
    let identity = serde_json::from_value(json!({
        "device_id": dev_id,
        "serial": "LIVE-ENUM-001",
        "alias": "Live Enum Device",
        "product": "generic-ohos"
    }))
    .expect("identity");
    live_daemon
        .state
        .devices
        .register_physical_discovered_device(identity)
        .await
        .expect("register physical device");

    let (mut live_tx, live_srv_rx) = tokio::io::duplex(32 * 1024);
    let (live_srv_tx, live_rx) = tokio::io::duplex(32 * 1024);
    let live_mcp = McpServer::new(live_state).expect("create live mcp");
    let live_task = tokio::spawn(async move {
        live_mcp
            .serve(BufReader::new(live_srv_rx), live_srv_tx)
            .await
    });
    let mut live_rx = BufReader::new(live_rx);

    let wild_resp = rpc_roundtrip(
        &mut live_tx,
        &mut live_rx,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "device_status",
            "arguments": {
                "device_id": "*",
                "caller_session_id": "kettu:11111111-2222-4333-8444-555555555555"
            }
        }}),
    )
    .await;
    assert_eq!(
        wild_resp["result"]["isError"],
        Value::Bool(false),
        "wild_resp error: {wild_resp}"
    );
    let wild_json: Value =
        serde_json::from_str(wild_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(wild_json["live_read"], Value::Bool(true));
    let devs = wild_json["devices"].as_array().expect("devices array");
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0]["device_id"], dev_id);
    assert_eq!(devs[0]["live_read"], Value::Bool(true));

    drop(live_tx);
    let _ = live_task.await;
    live_daemon.shutdown().await;
}

#[cfg(unix)]
struct ProcessKiller(Option<std::process::Child>);

#[cfg(unix)]
impl Drop for ProcessKiller {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_hold_lock_autostart_fail_closed_matrix_and_success() {
    use std::os::unix::fs::PermissionsExt;

    let work = test_workdir("mcp_autostart");
    let fixtures_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../uniodeck-core/tests/fixtures");
    let idle_reg = fixtures_dir.join("kettu_idle.md");
    let live_reg = fixtures_dir.join("kettu_live_lock.md");
    let corrupt_reg = fixtures_dir.join("kettu_corrupt.md");
    let lock_file = work.path().join("isolated-device.lock");
    let spawn_log = work.path().join("mock_spawns.log");

    // Mock uniodeckd script purely in Python stdlib (never touches adb/hdc/fastboot).
    let mock_daemon = work.path().join("mock_uniodeckd.py");
    let mock_script = r#"#!/usr/bin/env python3
import http.server
import json
import os
import pathlib
import sys
import threading
import time

args = sys.argv[1:]
spawn_log = os.environ.get("MOCK_SPAWN_LOG", "")
if spawn_log:
    with open(spawn_log, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args) + "\n")

state_dir = pathlib.Path(os.environ["UNIODECK_STATE_DIR"])
state_dir.mkdir(parents=True, exist_ok=True)
human_tok = "a" * 64
agent_tok = "b" * 64

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass
    def do_GET(self):
        if self.path == "/api/v1/health":
            body = json.dumps({
                "ok": True,
                "profile": "live-dev-v2",
                "mode": "live-dev",
                "version": "0.1.0",
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/v1/devices":
            auth = self.headers.get("Authorization", "")
            caller = self.headers.get("X-UnioDeck-Caller", "")
            if auth != f"Bearer {agent_tok}" or not caller:
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({
                "devices": [{
                    "device_id": "mock-live-01",
                    "alias": "Mock Live Device",
                    "adapter": "generic-ohos",
                    "substate": "HMOS_ONLINE",
                    "transport": "usb",
                    "lease_state": "AI_ACTIVE",
                    "simulated": False,
                    "live_read": True,
                }],
                "live_read": True,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
info = {
    "pid": os.getpid(),
    "bind_addr": f"127.0.0.1:{port}",
    "human_token": human_tok,
    "agent_token": agent_tok,
    "started_at_ms": int(time.time() * 1000),
    "version": "0.1.0",
}
dj = state_dir / "daemon.json"
fd = os.open(dj, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(info, fh)
srv.serve_forever()
"#;
    fs::write(&mock_daemon, mock_script).expect("write mock daemon");
    fs::set_permissions(&mock_daemon, fs::Permissions::from_mode(0o755))
        .expect("chmod mock daemon");
    unsafe {
        std::env::set_var("MOCK_SPAWN_LOG", &spawn_log);
    }

    async fn call_once(mcp: McpServer, args: Value) -> (bool, Value) {
        let (mut tx, srv_rx) = tokio::io::duplex(16 * 1024);
        let (srv_tx, rx) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(async move { mcp.serve(BufReader::new(srv_rx), srv_tx).await });
        let mut rx = BufReader::new(rx);
        let resp = rpc_roundtrip(
            &mut tx,
            &mut rx,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "device_status",
                "arguments": args
            }}),
        )
        .await;
        drop(tx);
        let _ = task.await;
        let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        (is_err, payload)
    }

    // Case 1: IDLE registry without flock -> ERR_AUTOSTART_DENIED, zero spawns.
    let s1 = work.path().join("s_idle");
    let mcp1 = McpServer::new(s1)
        .unwrap()
        .with_registry_path(Some(idle_reg.clone()))
        .with_device_lock_path(Some(lock_file.clone()))
        .with_daemon_bin(Some(mock_daemon.clone()));
    let (is_err, payload) = call_once(
        mcp1,
        json!({"device_id": "*", "caller_session_id": "kettu:11111111-2222-4333-8444-555555555555"}),
    )
    .await;
    assert!(is_err);
    assert_eq!(payload["code"], "ERR_AUTOSTART_DENIED");
    assert!(!spawn_log.exists());

    // Case 2: HeldByOther -> ERR_LEASE_HELD_BY_OTHER, zero spawns.
    let s2 = work.path().join("s_other");
    let mcp2 = McpServer::new(s2)
        .unwrap()
        .with_registry_path(Some(live_reg.clone()))
        .with_device_lock_path(Some(lock_file.clone()))
        .with_daemon_bin(Some(mock_daemon.clone()));
    let (is_err, payload) = call_once(
        mcp2,
        json!({"device_id": "*", "caller_session_id": "kettu:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"}),
    )
    .await;
    assert!(is_err);
    assert_eq!(payload["code"], "ERR_LEASE_HELD_BY_OTHER");
    assert!(!spawn_log.exists());

    // Case 3: Corrupt registry -> ERR_REGISTRY_PARSE_ERROR, zero spawns.
    let s3 = work.path().join("s_corrupt");
    let mcp3 = McpServer::new(s3)
        .unwrap()
        .with_registry_path(Some(corrupt_reg))
        .with_device_lock_path(Some(lock_file.clone()))
        .with_daemon_bin(Some(mock_daemon.clone()));
    let (is_err, payload) = call_once(
        mcp3,
        json!({"device_id": "*", "caller_session_id": "kettu:11111111-2222-4333-8444-555555555555"}),
    )
    .await;
    assert!(is_err);
    assert_eq!(payload["code"], "ERR_REGISTRY_PARSE_ERROR");
    assert!(!spawn_log.exists());

    // Case 4: Missing/placeholder caller_session_id -> ERR_AUTOSTART_DENIED, zero spawns.
    let s4 = work.path().join("s_nocaller");
    let mcp4 = McpServer::new(s4)
        .unwrap()
        .with_registry_path(Some(live_reg.clone()))
        .with_device_lock_path(Some(lock_file.clone()))
        .with_daemon_bin(Some(mock_daemon.clone()));
    let (is_err, payload) = call_once(
        mcp4,
        json!({"device_id": "*", "caller_session_id": "agent-readonly"}),
    )
    .await;
    assert!(is_err);
    assert_eq!(payload["code"], "ERR_AUTOSTART_DENIED");
    assert!(!spawn_log.exists());

    // Spawn real isolated child process holding an exclusive flock on `lock_file`.
    let mut flock_child = std::process::Command::new("python3")
        .arg("-c")
        .arg("import fcntl,os,sys,time; fd=os.open(sys.argv[1], os.O_CREAT|os.O_RDWR, 0o600); fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB); print(os.getpid(), flush=True); time.sleep(30)")
        .arg(&lock_file)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn flock holder");
    let mut pid_line = String::new();
    {
        use std::io::BufRead;
        let out = flock_child.stdout.take().expect("flock child stdout");
        std::io::BufReader::new(out)
            .read_line(&mut pid_line)
            .expect("read flock pid");
    }
    let flock_pid: u32 = pid_line.trim().parse().expect("parse flock pid");
    let _flock_guard = ProcessKiller(Some(flock_child));

    // Case 5: IDLE registry + active external flock -> ERR_EXTERNAL_FLOCK_CONFLICT, zero spawns.
    let s5 = work.path().join("s_flock_conflict");
    let mcp5 = McpServer::new(s5)
        .unwrap()
        .with_registry_path(Some(idle_reg))
        .with_device_lock_path(Some(lock_file.clone()))
        .with_daemon_bin(Some(mock_daemon.clone()));
    let (is_err, payload) = call_once(
        mcp5,
        json!({"device_id": "*", "caller_session_id": "kettu:11111111-2222-4333-8444-555555555555"}),
    )
    .await;
    assert!(is_err);
    assert_eq!(payload["code"], "ERR_EXTERNAL_FLOCK_CONFLICT");
    assert!(
        payload["holder_pids"]
            .as_array()
            .unwrap()
            .contains(&json!(flock_pid))
    );
    assert!(!spawn_log.exists());

    // Case 6: HeldBySelf (matching Kettu conversation://<uuid> with caller kettu:<uuid>) + valid flock -> autostart succeeds ONCE!
    let s6 = work.path().join("s_success");
    let mcp6 = McpServer::new(s6.clone())
        .unwrap()
        .with_registry_path(Some(live_reg))
        .with_device_lock_path(Some(lock_file))
        .with_daemon_bin(Some(mock_daemon))
        .with_idle_exit_secs(Some(120));
    let (is_err, payload) = call_once(
        mcp6,
        json!({"device_id": "*", "caller_session_id": "kettu:11111111-2222-4333-8444-555555555555"}),
    )
    .await;
    assert!(!is_err, "HeldBySelf autostart failed: {payload}");
    assert_eq!(payload["live_read"], Value::Bool(true));
    assert_eq!(payload["devices"][0]["device_id"], "mock-live-01");

    let log_text = fs::read_to_string(&spawn_log).expect("read spawn log");
    let spawn_lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(spawn_lines.len(), 1);
    assert!(spawn_lines[0].contains("--live-dev"));
    assert!(spawn_lines[0].contains("--idle-exit-secs 120"));
    assert!(spawn_lines[0].contains("--device-lock-path"));

    // Cleanly stop mock daemon spawned process.
    if let Ok(info) = uniodeck_daemon::read_daemon_json(&s6)
        && let Ok(pid) = i32::try_from(info.pid)
    {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
}

#[tokio::test]
async fn mcp_device_status_and_forensic_bundle_surface_physical_display_health() {
    use uniodeck_core::{LogLevel, LogSource};

    let work = test_workdir("mcp_l1_physical_health");
    let state_dir = work.path().join("live_state");
    let reg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../uniodeck-core/tests/fixtures/kettu_live_lock.md");
    let live_daemon = uniodeck_daemon::start_live_dev_daemon(DaemonLaunchConfig {
        profile: uniodeck_daemon::DaemonProfile::LiveDev,
        state_dir: state_dir.clone(),
        registry_path: Some(reg_path),
        auto_discover: false,
        hdc_bin: Some("/nonexistent-offline-hdc".to_owned()),
        fastboot_bin: Some("/nonexistent-offline-fastboot".to_owned()),
        ..DaemonLaunchConfig::default()
    })
    .await
    .expect("start live-dev daemon");

    let dev_id = "phys-mcp-l1-01";
    let identity = serde_json::from_value(json!({
        "device_id": dev_id,
        "serial": "MCPSECRET12345",
        "alias": "MCP L1 Probe Target",
        "product": "generic-ohos"
    }))
    .expect("identity");
    let dev = live_daemon
        .state
        .devices
        .register_physical_discovered_device(identity)
        .await
        .expect("register physical device");

    dev.sync_kmsg_capability(true);
    dev.record_inbound_primary_video_frame_bytes(28_000);
    tokio::time::sleep(std::time::Duration::from_millis(12)).await;
    dev.record_inbound_primary_video_frame_bytes(28_000);

    let _ = dev.push_device_log(
        1_500_000,
        1_500,
        LogSource::Kmsg,
        LogLevel::Error,
        "[DPU-E][dsi_tmg_te_det_sel_force_update] target=MCPSECRET12345 need_restart_dpu_display"
            .to_owned(),
    );
    let _ = dev.push_device_log(
        1_800_000,
        1_800,
        LogSource::Kmsg,
        LogLevel::Error,
        "[DPU-E][dsi_hw_check_ulps_state] need_enter_hw_ulps: cannot enter".to_owned(),
    );

    let (mut client_tx, srv_rx) = tokio::io::duplex(32 * 1024);
    let (srv_tx, rx) = tokio::io::duplex(32 * 1024);
    let mcp = McpServer::new(state_dir).expect("create mcp");
    let srv_task = tokio::spawn(async move { mcp.serve(BufReader::new(srv_rx), srv_tx).await });
    let mut client_rx = BufReader::new(rx);
    let caller = "kettu:11111111-2222-4333-8444-555555555555";

    let single_resp = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "device_status",
            "arguments": { "device_id": dev_id, "caller_session_id": caller }
        }}),
    )
    .await;
    assert_eq!(single_resp["result"]["isError"], Value::Bool(false));
    let single_text = single_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("device_status text");
    assert!(single_text.len() <= MAX_MCP_INLINE_BYTES);
    assert!(!single_text.contains("MCPSECRET12345"));
    let single_json: Value = serde_json::from_str(single_text).expect("parse device_status");
    assert_eq!(single_json["devices"][0]["physical_stall_detected"], true);
    assert_eq!(
        single_json["devices"][0]["physical_display_health"]["status"],
        "physical_display_stall"
    );
    assert_eq!(
        single_json["devices"][0]["physical_display_health"]["suspected_layer"],
        "kernel_dpu_dsi"
    );
    assert!(
        single_json["devices"][0]["stream_stats"]["inbound_frames_total"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );

    let wild_resp = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "device_status",
            "arguments": { "device_id": "*", "caller_session_id": caller }
        }}),
    )
    .await;
    assert_eq!(wild_resp["result"]["isError"], Value::Bool(false));
    let wild_text = wild_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("wildcard text");
    assert!(wild_text.len() <= MAX_MCP_INLINE_BYTES);
    let wild_json: Value = serde_json::from_str(wild_text).expect("parse wildcard");
    assert_eq!(wild_json["devices"][0]["physical_stall_detected"], true);

    let fb_resp = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "forensic_bundle",
            "arguments": { "device_id": dev_id, "window_sec": 60, "reason": "mcp_l1_probe" }
        }}),
    )
    .await;
    assert_eq!(fb_resp["result"]["isError"], Value::Bool(false));
    let fb_text = fb_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("fb text");
    assert!(fb_text.len() <= MAX_MCP_INLINE_BYTES);
    assert!(!fb_text.contains("MCPSECRET12345"));
    let fb_json: Value = serde_json::from_str(fb_text).expect("parse fb");
    assert_eq!(fb_json["physical_stall_detected"], true);
    assert_eq!(
        fb_json["physical_display_health"]["status"],
        "physical_display_stall"
    );

    drop(client_tx);
    let _ = srv_task.await;
    live_daemon.shutdown().await;
}

#[tokio::test]
async fn mcp_physical_snapshot_tool_e2e_zero_base64_and_bounded_payload() {
    use std::sync::Arc;
    use uniodeck_daemon::{MemoryFixtureSource, PhysicalCameraInfo, PrivacyStateDto};
    use uniodeck_media::{NormalizedPoint, OpticalCornerQuad, OwnedRgbFrame, solve_homography_4pt};
    use uniodeck_proto::{DPMS_PRIMARY_ON, TelemetrySnapshot};

    let work = test_workdir("mcp_l3_optical");
    let state_dir = work.path().join("state");

    let cfg = DaemonLaunchConfig {
        state_dir: state_dir.clone(),
        ..DaemonLaunchConfig::default()
    };
    let daemon = start_daemon(cfg).await.expect("start embedded daemon");
    let dev_id = "ohos-mcp-l3-01";
    let identity = serde_json::from_value(json!({
        "device_id": dev_id,
        "serial": "SIM-MCP-L3-01",
        "alias": "MCP L3 Optical Target",
        "product": "generic-ohos"
    }))
    .expect("identity");
    let dev = daemon
        .state
        .devices
        .register_offline_model(identity)
        .await
        .expect("register device");
    dev.update_telemetry(
        TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1200,
            ..TelemetrySnapshot::default()
        },
        1_000_000,
    );

    let (mut client_tx, srv_rx) = tokio::io::duplex(64 * 1024);
    let (srv_tx, rx) = tokio::io::duplex(64 * 1024);
    let mcp = McpServer::new(state_dir.clone()).expect("create mcp");
    let srv_task = tokio::spawn(async move { mcp.serve(BufReader::new(srv_rx), srv_tx).await });
    let mut client_rx = BufReader::new(rx);

    // 1. Without host camera, physical_snapshot degrades honestly without failing.
    let unavail = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "physical_snapshot",
            "arguments": { "device_id": dev_id, "compare_virtual": true }
        }}),
    )
    .await;
    assert_eq!(unavail["result"]["isError"], Value::Bool(false));
    let unavail_text = unavail["result"]["content"][0]["text"].as_str().unwrap();
    assert!(unavail_text.len() <= MAX_MCP_INLINE_BYTES);
    assert!(!contains_base64_image(unavail_text));
    let unavail_json: Value = serde_json::from_str(unavail_text).unwrap();
    assert_eq!(unavail_json["ok"], true);
    assert_eq!(unavail_json["available"], false);
    assert_eq!(unavail_json["calibrated"], false);

    // 2. Attach MemoryFixtureSource + oblique frame + calibration.
    let fixture = Arc::new(MemoryFixtureSource::new(vec![PhysicalCameraInfo {
        camera_id: "cam-mcp-0".to_owned(),
        fingerprint: "mcp-fixture-0".to_owned(),
        name: "MCP Fixture Camera".to_owned(),
        backend: "memory_fixture".to_owned(),
        device_path: "fixture://mcp0".to_owned(),
        available: true,
    }]));
    daemon.state.devices.set_physical_capture_source(
        Arc::clone(&fixture) as Arc<dyn uniodeck_daemon::PhysicalCaptureSource>
    );

    let virt_w = 120u32;
    let virt_h = 240u32;
    let mut vdata = vec![24u8; (virt_w * virt_h * 3) as usize];
    for y in 0..virt_h as usize {
        for x in 0..virt_w as usize {
            let off = (y * virt_w as usize + x) * 3;
            if (20..70).contains(&y) && (16..104).contains(&x) {
                vdata[off] = 240;
                vdata[off + 1] = 240;
                vdata[off + 2] = 244;
            } else if (90..190).contains(&y) && (16..104).contains(&x) {
                vdata[off] = 20;
                vdata[off + 1] = 160;
                vdata[off + 2] = 140;
            }
            if x < 3 || x >= virt_w as usize - 3 || y < 3 || y >= virt_h as usize - 3 {
                vdata[off] = 250;
                vdata[off + 1] = 250;
                vdata[off + 2] = 250;
            }
        }
    }
    let virt_frame = OwnedRgbFrame::new(virt_w, virt_h, vdata).unwrap();
    let quad = OpticalCornerQuad {
        tl: NormalizedPoint::new(0.24, 0.12),
        tr: NormalizedPoint::new(0.72, 0.16),
        br: NormalizedPoint::new(0.76, 0.88),
        bl: NormalizedPoint::new(0.21, 0.83),
    };
    let cam_w = 320u32;
    let cam_h = 320u32;
    let mut cam_buf = vec![30u8; (cam_w * cam_h * 3) as usize];
    let cam_to_scr = solve_homography_4pt(
        [
            (quad.tl.x * 319.0, quad.tl.y * 319.0),
            (quad.tr.x * 319.0, quad.tr.y * 319.0),
            (quad.br.x * 319.0, quad.br.y * 319.0),
            (quad.bl.x * 319.0, quad.bl.y * 319.0),
        ],
        [(0.0, 0.0), (119.0, 0.0), (119.0, 239.0), (0.0, 239.0)],
    )
    .unwrap();
    for y in 0..cam_h as usize {
        for x in 0..cam_w as usize {
            if let Ok((u, v)) = cam_to_scr.project(x as f64, y as f64)
                && (0.0..=119.0).contains(&u)
                && (0.0..=239.0).contains(&v)
            {
                let sx = (u.round() as usize).min(119);
                let sy = (v.round() as usize).min(239);
                let soff = (sy * 120 + sx) * 3;
                let doff = (y * 320 + x) * 3;
                cam_buf[doff..doff + 3].copy_from_slice(&virt_frame.data[soff..soff + 3]);
            }
        }
    }
    let cam_frame = OwnedRgbFrame::new(cam_w, cam_h, cam_buf).unwrap();
    fixture.set_frames("cam-mcp-0", vec![cam_frame]);
    dev.set_virtual_rgb_frame_for_optical(Some(virt_frame));

    daemon
        .state
        .devices
        .save_physical_calibration(
            dev_id,
            uniodeck_daemon::OpticalCalibrationRequest {
                camera_id: Some("cam-mcp-0".to_owned()),
                quad,
                target_width: Some(120),
                target_height: Some(240),
            },
        )
        .await
        .expect("save calibration");

    let snap_resp = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "physical_snapshot",
            "arguments": { "device_id": dev_id, "camera_id": "cam-mcp-0", "compare_virtual": true, "display_id": 0 }
        }}),
    )
    .await;
    assert_eq!(snap_resp["result"]["isError"], Value::Bool(false));
    let snap_text = snap_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(snap_text.len() <= MAX_MCP_INLINE_BYTES);
    assert!(!contains_base64_image(snap_text));
    assert!(!snap_text.contains("/tmp/"));
    assert!(!snap_text.contains("/dev/shm/"));

    let snap_json: Value = serde_json::from_str(snap_text).unwrap();
    assert_eq!(snap_json["ok"], true);
    assert_eq!(snap_json["available"], true);
    assert_eq!(snap_json["calibrated"], true);
    assert_eq!(snap_json["verdict"], "match");
    assert_eq!(snap_json["physical_anomaly_detected"], false);
    assert!(snap_json["metrics"]["norm_ssim"].as_f64().unwrap() >= 0.90);

    for key in [
        "raw_image_path",
        "rectified_image_path",
        "virtual_image_path",
    ] {
        let path = PathBuf::from(snap_json[key].as_str().expect("path string"));
        assert!(path.is_file(), "{key} missing: {}", path.display());
        assert!(path.starts_with(&state_dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    // 3. Privacy active blocks MCP physical_snapshot cleanly with zero extra camera reads.
    let before_priv = fixture.capture_call_count();
    dev.set_privacy_state(PrivacyStateDto {
        blanked: true,
        flag_secure: true,
        lockscreen_active: false,
        password_input_focused: false,
        reason: Some("flag_secure".to_owned()),
        updated_at_ms: 2_000_000,
    });
    let blocked = rpc_roundtrip(
        &mut client_tx,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "physical_snapshot",
            "arguments": { "device_id": dev_id }
        }}),
    )
    .await;
    assert_eq!(blocked["result"]["isError"], Value::Bool(true));
    let blocked_json: Value =
        serde_json::from_str(blocked["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(blocked_json["code"], "ERR_PRIVACY_PROTECTED");
    assert_eq!(fixture.capture_call_count(), before_priv);

    drop(client_tx);
    let _ = srv_task.await;
    daemon.shutdown().await;
}
