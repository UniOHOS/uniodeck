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
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(".build_tmp")
                .join("test-app-state")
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

    // 2. tools/list: exact 12 tools, all qualified names <= 32 (and <= 64).
    let list_resp = rpc_roundtrip(
        &mut client_to_srv,
        &mut client_rx,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    )
    .await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 12);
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
