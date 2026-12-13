//! End-to-end integration tests for `uniodeck-cli` subcommands against an embedded `uniodeckd`.
//!
//! Zero vendor identifiers, zero `/tmp` or `/dev/shm`; compiles and passes both with default
//! features and with `--no-default-features`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use clap::Parser;
use serde_json::Value;
use uniodeck_adapters::{DeviceIdentity, FastbootCommandSpec, FlashPlan, FlashVerb};
use uniodeck_cli::{Cli, execute};
use uniodeck_daemon::{DaemonLaunchConfig, start_daemon};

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

async fn run_cli(state_dir: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut argv = vec!["uniodeck", "--state-dir", state_dir];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv)?;
    execute(cli).await
}

#[tokio::test]
async fn cli_commands_end_to_end_including_ui_url_and_json_mode() {
    let work = test_workdir("cli_e2e");
    let state_dir = work.path().join("state");
    let state_str = state_dir.display().to_string();

    let cfg = DaemonLaunchConfig {
        state_dir: state_dir.clone(),
        ..DaemonLaunchConfig::default()
    };
    let daemon = start_daemon(cfg).await.expect("start daemon");
    daemon
        .state
        .devices
        .register_offline_model(DeviceIdentity {
            device_id: "ohos-cli-01".to_owned(),
            serial: "SIM-CLI-01".to_owned(),
            alias: Some("CLI Sim Device".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register device");

    assert!(run_cli(&state_str, &["ui"]).await.is_err());
    let ui_url = run_cli(&state_str, &["--caller-session-id", "test:ui", "ui"])
        .await
        .expect("uniodeck ui");
    let expected_url = format!(
        "http://{}/#token={}&caller=test%3Aui",
        daemon.runtime_info.bind_addr, daemon.runtime_info.human_token
    );
    assert_eq!(ui_url, expected_url);

    let ui_json_out = run_cli(
        &state_str,
        &[
            "--caller-session-id",
            "test:ui",
            "--json",
            "ui",
            "--role",
            "spectator",
        ],
    )
    .await
    .expect("uniodeck ui json");
    let ui_val: Value = serde_json::from_str(&ui_json_out).expect("parse ui json");
    assert_eq!(ui_val["role"], "spectator");
    assert!(
        ui_val["url"]
            .as_str()
            .expect("url")
            .ends_with("&role=spectator")
    );

    // 2. `uniodeck daemon status --json`
    let dm_out = run_cli(&state_str, &["--json", "daemon", "status"])
        .await
        .expect("daemon status");
    let dm_val: Value = serde_json::from_str(&dm_out).expect("parse daemon status");
    assert_eq!(dm_val["running"], Value::Bool(true));

    // 3. `uniodeck devices list` & `status`
    let devs_out = run_cli(&state_str, &["--json", "devices", "list"])
        .await
        .expect("devices list");
    let devs_val: Value = serde_json::from_str(&devs_out).expect("parse devices");
    assert_eq!(devs_val["devices"][0]["device_id"], "ohos-cli-01");

    for group in ["devices", "takeover", "recovery"] {
        let snapshot = run_cli(
            &state_str,
            &[
                "--json",
                "--caller-session-id",
                "test:ui",
                group,
                "status",
                "ohos-cli-01",
            ],
        )
        .await
        .expect("offline snapshot");
        assert_eq!(
            serde_json::from_str::<Value>(&snapshot).unwrap()["live_read"],
            false
        );
    }

    // 4. `uniodeck shell`, `capture`, `logs`, `forensic`
    let sh_out = run_cli(
        &state_str,
        &["--json", "shell", "ohos-cli-01", "echo cli_ok"],
    )
    .await
    .expect("cli shell");
    let sh_val: Value = serde_json::from_str(&sh_out).expect("parse shell");
    assert_eq!(sh_val["exit_code"], 0);
    assert!(
        sh_val["stdout_summary"]
            .as_str()
            .unwrap_or("")
            .contains("cli_ok")
    );

    let cap_out = run_cli(&state_str, &["--json", "capture", "ohos-cli-01"])
        .await
        .expect("cli capture");
    let cap_val: Value = serde_json::from_str(&cap_out).expect("parse capture");
    assert!(PathBuf::from(cap_val["image_path"].as_str().expect("img")).is_file());

    let logs_out = run_cli(
        &state_str,
        &["--json", "logs", "ohos-cli-01", "--limit", "5"],
    )
    .await
    .expect("cli logs");
    let logs_val: Value = serde_json::from_str(&logs_out).expect("parse logs");
    assert!(logs_val["count"].as_u64().unwrap_or(0) >= 1);

    let fb_out = run_cli(
        &state_str,
        &["--json", "forensic", "ohos-cli-01", "--window-sec", "30"],
    )
    .await
    .expect("cli forensic");
    let fb_val: Value = serde_json::from_str(&fb_out).expect("parse forensic");
    assert!(PathBuf::from(fb_val["sha256sums_path"].as_str().expect("sha")).is_file());

    // 5. `uniodeck flash-check --offline` (default-deny / dangerous verb denied)
    let bad_plan = FlashPlan {
        serial: "SIM-CLI-01".to_owned(),
        commands: vec![FastbootCommandSpec {
            serial: Some("SIM-CLI-01".to_owned()),
            verb: FlashVerb::RebootRecovery,
            partition: None,
            arg: None,
            image_path: None,
            human_confirm_token: None,
            metadata: BTreeMap::new(),
        }],
    };
    let plan_path = work.path().join("bad_plan.json");
    fs::write(
        &plan_path,
        serde_json::to_string_pretty(&bad_plan).expect("serialize plan"),
    )
    .expect("write plan");
    let fc_out = run_cli(
        &state_str,
        &[
            "--json",
            "flash-check",
            "--offline",
            "--plan",
            &plan_path.display().to_string(),
        ],
    )
    .await
    .expect("flash-check");
    let fc_val: Value = serde_json::from_str(&fc_out).expect("parse flash-check");
    assert_eq!(fc_val["allowed"], Value::Bool(false));

    // 6. `stage1 capabilities` & `recovery capabilities`
    let s1_out = run_cli(&state_str, &["--json", "stage1", "capabilities"])
        .await
        .expect("stage1 cap");
    let s1_val: Value = serde_json::from_str(&s1_out).expect("parse stage1");
    assert!(s1_val["adapter_extension_compiled"].is_boolean());

    let rec_out = run_cli(&state_str, &["--json", "recovery", "capabilities"])
        .await
        .expect("recovery cap");
    let rec_val: Value = serde_json::from_str(&rec_out).expect("parse recovery");
    assert!(rec_val["adapter_extension_compiled"].is_boolean());

    // 7. `takeover` acquire -> status -> handback
    let tk_acq = run_cli(
        &state_str,
        &["--json", "takeover", "acquire", "ohos-cli-01"],
    )
    .await
    .expect("takeover acquire");
    let tk_val: Value = serde_json::from_str(&tk_acq).expect("parse takeover");
    assert_eq!(tk_val["gate_state"], "HUMAN_OWNED");

    let tk_hb = run_cli(
        &state_str,
        &[
            "--json",
            "takeover",
            "handback",
            "ohos-cli-01",
            "--note",
            "cli handback test",
        ],
    )
    .await
    .expect("takeover handback");
    let hb_val: Value = serde_json::from_str(&tk_hb).expect("parse handback");
    assert_eq!(hb_val["human_note"], "cli handback test");

    std::fs::create_dir_all(state_dir.join("suites")).unwrap();
    std::fs::write(state_dir.join("suites/smoke.yaml"),"steps:\n  - action: sleep\n    duration_ms: 20\n  - action: assert_telemetry\n    min_soc_pct: 1\n").unwrap();
    // 8. `baseline regression` + `baseline diff`
    let _ = run_cli(
        &state_str,
        &[
            "--json",
            "baseline",
            "regression",
            "--device-id",
            "ohos-cli-01",
            "--build-tag",
            "cli-b1",
            "--suite-path",
            "smoke.yaml",
        ],
    )
    .await
    .expect("reg b1");
    let _ = run_cli(
        &state_str,
        &[
            "--json",
            "baseline",
            "regression",
            "--device-id",
            "ohos-cli-01",
            "--build-tag",
            "cli-b2",
            "--suite-path",
            "smoke.yaml",
        ],
    )
    .await
    .expect("reg b2");
    let diff_out = run_cli(
        &state_str,
        &[
            "--json",
            "baseline",
            "diff",
            "--device-id",
            "ohos-cli-01",
            "--baseline",
            "cli-b1",
            "--candidate",
            "cli-b2",
        ],
    )
    .await
    .expect_err("sleep and battery context do not prove cold boot")
    .to_string();
    let diff_val: Value = serde_json::from_str(&diff_out).expect("parse diff");
    assert_eq!(diff_val["verdict"], "INCONCLUSIVE");
    assert_eq!(diff_val["ok"], false);

    // 9. `hil status` & `hil usb-route`
    let hil_out = run_cli(&state_str, &["--json", "hil", "usb-route", "charger_only"])
        .await
        .expect("hil usb-route");
    let hil_val: Value = serde_json::from_str(&hil_out).expect("parse hil");
    assert_eq!(hil_val["usb_route"], "charger_only");

    daemon.shutdown().await;
}

#[tokio::test]
async fn cli_require_human_blocks_agent_role_locally_before_network() {
    let work = test_workdir("cli_require_human");
    // Intentionally point to an empty state dir with NO daemon.json and NO running server;
    // require_human MUST reject --auth-role agent locally before loading daemon.json or connecting.
    let empty_state = work.path().join("no_daemon_state");
    let state_str = empty_state.display().to_string();

    for sub in [
        vec!["--auth-role", "agent", "takeover", "acquire", "ohos-cli-01"],
        vec![
            "--auth-role",
            "agent",
            "takeover",
            "handback",
            "ohos-cli-01",
            "--note",
            "nope",
        ],
        vec![
            "--auth-role",
            "agent",
            "takeover",
            "force-unlock",
            "ohos-cli-01",
        ],
    ] {
        let err = run_cli(&state_str, &sub)
            .await
            .expect_err("agent role must be blocked locally on require_human command");
        let msg = err.to_string();
        assert!(
            msg.contains("ERR_HUMAN_TOKEN_REQUIRED"),
            "expected ERR_HUMAN_TOKEN_REQUIRED, got: {msg}"
        );
    }

    // Verify CliContext Debug masks credentials.
    let ctx = uniodeck_cli::CliContext::new(
        empty_state,
        true,
        uniodeck_cli::CliRole::Agent,
        "sess-cli-test".to_owned(),
    )
    .expect("create CliContext");
    let dbg = format!("{ctx:?}");
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn missing_or_malformed_snapshot_identity_fails_before_state_access() {
    for group in ["recovery", "devices", "takeover"] {
        for caller in ["", "bad", "a::b", "x:", " ns:x"] {
            let error = run_cli(
                "absent-synthetic-state",
                &["--caller-session-id", caller, group, "status", "demo"],
            )
            .await
            .expect_err("invalid identity");
            eprintln!("{group} {caller:?} {error}");
            assert!(error.to_string().contains("explicit --caller-session-id"));
        }
    }
}

#[tokio::test]
async fn cli_supports_live_dev_daemon_flags_live_read_status_and_ui() {
    let work = test_workdir("cli_live_dev");
    let state_dir = work.path().join("state");
    let state_str = state_dir.display().to_string();
    let reg_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../uniodeck-core/tests/fixtures/kettu_live_lock.md");

    // Verify `--live-dev` CLI parsing succeeds and rejects conflicting offline flags.
    let parsed_live = Cli::try_parse_from([
        "uniodeck",
        "--state-dir",
        &state_str,
        "daemon",
        "start",
        "--live-dev",
        "--registry-path",
        &reg_path.display().to_string(),
        "--device-lock-path",
        &work.path().join("dev.lock").display().to_string(),
        "--idle-exit-secs",
        "120",
        "--no-auto-discover",
    ])
    .expect("parse live-dev start");
    match parsed_live.command {
        uniodeck_cli::Commands::Daemon(da) => match da.action {
            uniodeck_cli::commands::daemon::DaemonAction::Start {
                bind,
                registry_path,
                sidecar_ports,
                ui_dist,
                live_dev,
                offline_workbench,
                sim_device,
                device_lock_path,
                idle_exit_secs,
                no_auto_discover,
            } => {
                assert!(live_dev);
                let (cfg, _) = uniodeck_cli::commands::daemon::build_launch_config(
                    bind,
                    state_dir.clone(),
                    registry_path,
                    sidecar_ports,
                    ui_dist,
                    live_dev,
                    offline_workbench,
                    sim_device,
                    device_lock_path,
                    idle_exit_secs,
                    no_auto_discover,
                )
                .expect("build live-dev launch cfg");
                assert_eq!(cfg.profile, uniodeck_daemon::DaemonProfile::LiveDev);
                assert!(!cfg.auto_discover);
                assert_eq!(
                    cfg.idle_exit_timeout,
                    Some(std::time::Duration::from_secs(120))
                );
            }
            _ => panic!("expected Start"),
        },
        _ => panic!("expected Daemon"),
    }

    assert!(
        uniodeck_cli::commands::daemon::build_launch_config(
            "127.0.0.1:0".parse().unwrap(),
            state_dir.clone(),
            Some(reg_path.clone()),
            vec![],
            None,
            false,
            false,
            None,
            None,
            None,
            false,
        )
        .is_err(),
        "offline daemon start must reject --registry-path"
    );
    assert!(
        uniodeck_cli::commands::daemon::build_launch_config(
            "127.0.0.1:0".parse().unwrap(),
            state_dir.clone(),
            None,
            vec![],
            None,
            true,
            true,
            None,
            None,
            None,
            false,
        )
        .is_err(),
        "--live-dev must reject --offline-workbench"
    );

    // Spin up in-process live-dev daemon (zero physical hdc) and verify CLI `status`, `devices status`, `takeover status`, and `ui`.
    let cfg = DaemonLaunchConfig {
        profile: uniodeck_daemon::DaemonProfile::LiveDev,
        state_dir: state_dir.clone(),
        registry_path: Some(reg_path),
        auto_discover: false,
        hdc_bin: Some("/nonexistent-offline-hdc".to_owned()),
        fastboot_bin: Some("/nonexistent-offline-fastboot".to_owned()),
        ..DaemonLaunchConfig::default()
    };
    let daemon = uniodeck_daemon::start_live_dev_daemon(cfg)
        .await
        .expect("start live-dev daemon");
    daemon
        .state
        .devices
        .register_physical_discovered_device(DeviceIdentity {
            device_id: "ohos-cli-live-01".to_owned(),
            serial: "LIVE-CLI-01".to_owned(),
            alias: Some("CLI Live Device".to_owned()),
            product: Some("generic-ohos".to_owned()),
            ..DeviceIdentity::default()
        })
        .await
        .expect("register physical device");

    let dm_status = run_cli(&state_str, &["--json", "daemon", "status"])
        .await
        .expect("daemon status");
    let dm_json: Value = serde_json::from_str(&dm_status).unwrap();
    assert_eq!(dm_json["profile"], "live-dev-v2");

    let dev_st = run_cli(
        &state_str,
        &[
            "--json",
            "--caller-session-id",
            "test:ui",
            "devices",
            "status",
            "ohos-cli-live-01",
        ],
    )
    .await
    .expect("live devices status");
    let dev_json: Value = serde_json::from_str(&dev_st).unwrap();
    assert_eq!(dev_json["live_read"], Value::Bool(true));

    let tk_st = run_cli(
        &state_str,
        &[
            "--json",
            "--caller-session-id",
            "test:ui",
            "takeover",
            "status",
            "ohos-cli-live-01",
        ],
    )
    .await
    .expect("live takeover status");
    let tk_json: Value = serde_json::from_str(&tk_st).unwrap();
    assert_eq!(tk_json["live_read"], Value::Bool(true));

    let ui_out = run_cli(
        &state_str,
        &["--json", "--caller-session-id", "test:ui", "ui"],
    )
    .await
    .expect("ui under live-dev-v2");
    let ui_json: Value = serde_json::from_str(&ui_out).unwrap();
    assert_eq!(ui_json["profile"], "live-dev-v2");
    assert!(ui_json["url"].as_str().unwrap().contains("#token="));

    daemon.shutdown().await;
}
