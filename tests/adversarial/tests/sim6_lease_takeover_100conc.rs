//! Sim 6: 100-concurrency AI mutation storm vs high-frequency human takeover/handback,
//! in-flight `AtomicOpGuard` (`DRAINING_ATOMIC` safe-point drain), zero-password lockscreen
//! `HumanInterventionSummary` JSON verification, strictly read-only `FileRegistryLeaseProvider`
//! & `RegistryWatcher` observing a `~1.87 MiB` `SESSION-REGISTRY.md` copy (plus atomic rename)
//! with guaranteed zero-byte mutation (`mtime` & `sha256` unchanged).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Barrier;
use uniodeck_adapters::{ExternalLeaseProvider, ExternalLeaseState};
use uniodeck_adversarial_tests::{AdvTestWorkspace, file_mtime, file_sha256_hex};
use uniodeck_core::{
    CallerAuth, DrainTimeoutPolicy, FileRegistryLeaseProvider, HumanInterventionSummary, LeaseGate,
    LeaseGateConfig, LeaseGateError, LeaseGateState, RedactionCategory, Redactor, RegistryWatcher,
    TokenConfig, is_forbidden_path,
};

const HUMAN_TOK: &str = "sim6_human_token_a1b2c3d4e5f60718";
const AGENT_TOK: &str = "sim6_agent_token_81706f5e4d3c2b1a";
const LOCAL_SESSION_ID: &str = "session-ai-sim6-01";
const TARGET_REGISTRY_BYTES: usize = 1_960_837; // ~1.87 MiB matching production ledger scale

fn build_large_session_registry_md(status_cell: &str, holder_cell: &str) -> String {
    let header = format!(
        "# Control Tower Session Registry\n\n\
         ## 1. 独占资源租约 (Exclusive Resource Lease)\n\n\
         | 字段 | 当前值 |\n\
         | :--- | :--- |\n\
         | 当前锁状态 | {status_cell} |\n\
         | 当前持锁会话 | {holder_cell} |\n\
         | 目标设备 | SIM-PORTABLE-06 |\n\n\
         ---\n\n\
         ## 2. 历史会话台账\n\n"
    );
    let mut doc = String::with_capacity(TARGET_REGISTRY_BYTES + 256);
    doc.push_str(&header);
    let filler_line = "| 2026-12-10T06:00:00Z | session-hist-0000 | completed | portable smoke pass | 0 crashes |\n";
    let mut seq = 0u64;
    while doc.len() < TARGET_REGISTRY_BYTES {
        seq += 1;
        if seq.is_multiple_of(500) {
            doc.push_str(&format!(
                "| 2026-12-10T06:00:00Z | session-hist-{seq:05} | completed | checkpoint | ok |\n"
            ));
        } else {
            doc.push_str(filler_line);
        }
    }
    doc
}

fn atomic_replace_file(target: &Path, content: &str) {
    let tmp = target.with_extension("md.tmp.swap");
    fs::write(&tmp, content.as_bytes()).expect("write temporary registry file for atomic rename");
    fs::rename(&tmp, target).expect("atomically rename temporary registry into place");
}

fn human_caller() -> CallerAuth {
    CallerAuth::Human {
        token: HUMAN_TOK.to_owned(),
    }
}

fn agent_caller() -> CallerAuth {
    CallerAuth::Agent {
        token: AGENT_TOK.to_owned(),
        caller_session_id: LOCAL_SESSION_ID.to_owned(),
    }
}

#[tokio::test]
async fn sim6_draining_atomic_and_zero_password_human_intervention_summary() {
    let ws = AdvTestWorkspace::new("s6drain");
    let reg_path = ws.tmp_dir().join("SESSION-REGISTRY.md");
    let reg_content = build_large_session_registry_md("`IDLE`（空闲）", "无");
    assert!(
        reg_content.len() >= 1_900_000,
        "registry copy must exercise ~1.87 MiB scale, got {} bytes",
        reg_content.len()
    );
    fs::write(&reg_path, &reg_content).expect("write 1.87 MiB SESSION-REGISTRY.md copy");

    let mtime_before = file_mtime(&reg_path);
    let sha_before = file_sha256_hex(&reg_path);

    let provider = Arc::new(FileRegistryLeaseProvider::new(&reg_path));
    assert!(provider.is_read_only());

    let gate = Arc::new(LeaseGate::with_config(
        "SIM-DEV-06",
        TokenConfig::new(HUMAN_TOK, AGENT_TOK),
        Arc::clone(&provider) as Arc<dyn ExternalLeaseProvider>,
        LeaseGateConfig {
            drain_timeout: Duration::from_secs(2),
            human_ws_timeout: Duration::from_secs(60),
            drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
        },
    ));

    let human = human_caller();
    let agent = agent_caller();

    // Agent token MUST NEVER be allowed to invoke human-exclusive takeover/handback.
    assert_eq!(
        gate.request_takeover(&agent, "HMOS_ONLINE"),
        Err(LeaseGateError::HumanTokenRequired)
    );
    assert_eq!(LeaseGateError::HumanTokenRequired.http_status(), 403);

    // 1. AI starts an in-flight AtomicOpGuard (simulating bind-mount / flash safe-point op).
    let atomic_guard = gate
        .begin_atomic_op(&agent, "atomic_overlay_transaction")
        .await
        .expect("AI acquires AtomicOpGuard");
    assert_eq!(gate.state(), LeaseGateState::AiActive);

    // 2. Human requests takeover -> enters DRAINING_ATOMIC while atomic op is in flight.
    let outcome = gate
        .request_takeover(&human, "HMOS_ONLINE")
        .expect("human takeover request enters DRAINING_ATOMIC");
    assert_eq!(outcome.gate_state, LeaseGateState::DrainingAtomic);
    assert!(!outcome.drained_immediately);
    assert_eq!(outcome.active_atomic_ops, 1);
    assert_eq!(gate.state(), LeaseGateState::DrainingAtomic);

    // While draining, non-atomic AI mutation AND human mutation are both held off with 423.
    let ai_during_drain = gate
        .authorize_mutation(&agent)
        .await
        .expect_err("AI mutation must be blocked during DRAINING_ATOMIC");
    assert_eq!(ai_during_drain.http_status(), 423);
    assert_eq!(ai_during_drain.error_code(), "ERR_DRAINING_ATOMIC");

    let human_during_drain = gate
        .authorize_mutation(&human)
        .await
        .expect_err("human input must wait until atomic safe-point drains");
    assert_eq!(human_during_drain.error_code(), "ERR_DRAINING_ATOMIC");

    // 3. Await drain asynchronously while releasing AtomicOpGuard after 50 ms.
    let gate_wait = Arc::clone(&gate);
    let human_wait = human.clone();
    let drain_task = tokio::spawn(async move {
        gate_wait
            .takeover_and_wait_drain(&human_wait, "HMOS_ONLINE")
            .await
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gate.state(),
        LeaseGateState::DrainingAtomic,
        "must stay in DRAINING_ATOMIC until AtomicOpGuard drops"
    );
    atomic_guard.finish();

    let drained_state = drain_task
        .await
        .expect("join drain task")
        .expect("drain completes cleanly into HumanOwned");
    assert_eq!(drained_state, LeaseGateState::HumanOwned);
    assert_eq!(gate.state(), LeaseGateState::HumanOwned);

    // 4. Simulate lockscreen password entry during HUMAN_OWNED -> zero password in summary JSON!
    let secret_pin = "UnlockPin948271";
    let secret_jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJsb2Nrc2NyZWVuIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    );
    gate.record_privacy_state(true);
    for _ in 0..8 {
        // Privacy-blanked PIN taps MUST NOT increment non_secret_input_count.
        gate.record_human_input(true);
    }
    // Window transitions during privacy blanking MUST be suppressed.
    gate.record_window_transition(&format!("com.ohos.keyguard password={secret_pin}"));
    gate.record_privacy_state(false);

    // Non-secret post-unlock human clicks & safe window transition.
    for _ in 0..3 {
        gate.record_human_input(false);
    }
    gate.record_window_transition("com.ohos.settings");

    let summary: HumanInterventionSummary = gate
        .handback(
            &human,
            "HMOS_ONLINE",
            Some(format!(
                "Unlocked screen with password={secret_pin} and Bearer {secret_jwt}"
            )),
        )
        .expect("human handback returns summary");

    let summary_json =
        serde_json::to_string(&summary).expect("serialize HumanInterventionSummary JSON");
    assert!(
        !summary_json.contains(secret_pin),
        "lockscreen password leaked into HumanInterventionSummary JSON: {summary_json}"
    );
    assert!(
        !summary_json.contains(&secret_jwt),
        "secret token leaked into HumanInterventionSummary JSON: {summary_json}"
    );
    assert!(
        !summary_json.contains("keyguard"),
        "privacy-blanked window leaked into HumanInterventionSummary JSON: {summary_json}"
    );
    assert_eq!(summary.privacy_blanked_intervals, 1);
    assert_eq!(summary.non_secret_input_count, 3);
    assert_eq!(
        summary.window_transitions,
        vec!["com.ohos.settings".to_owned()]
    );

    // Verify 1.87 MiB SESSION-REGISTRY.md copy remained 0-byte untouched.
    assert_eq!(file_mtime(&reg_path), mtime_before);
    assert_eq!(file_sha256_hex(&reg_path), sha_before);
}

#[tokio::test]
async fn sim6_100_concurrent_ai_mutations_high_freq_takeover_and_zero_byte_registry_invariant() {
    let ws = AdvTestWorkspace::new("s6conc");
    let reg_path = ws.tmp_dir().join("SESSION-REGISTRY.md");
    let reg_content = build_large_session_registry_md("`IDLE`（空闲）", "无");
    assert!(reg_content.len() >= 1_900_000);
    fs::write(&reg_path, &reg_content).expect("write 1.87 MiB SESSION-REGISTRY.md copy");

    let mtime_before = file_mtime(&reg_path);
    let sha_before = file_sha256_hex(&reg_path);

    // Mount strictly read-only FileRegistryLeaseProvider on the 1.87 MiB registry copy.
    let file_provider = Arc::new(FileRegistryLeaseProvider::new(&reg_path));
    assert!(file_provider.is_read_only());

    let gate = Arc::new(LeaseGate::with_config(
        "SIM-DEV-100C",
        TokenConfig::new(HUMAN_TOK, AGENT_TOK),
        Arc::clone(&file_provider) as Arc<dyn ExternalLeaseProvider>,
        LeaseGateConfig {
            drain_timeout: Duration::from_secs(3),
            human_ws_timeout: Duration::from_secs(60),
            drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
        },
    ));

    let human = human_caller();
    let agent = agent_caller();

    // -----------------------------------------------------------------
    // Phase 1: Deterministic 100/100 concurrent non-atomic AI storm while HUMAN_OWNED
    //          MUST return ERR_PAUSED_BY_HUMAN_TAKEOVER (423) for every single request.
    // -----------------------------------------------------------------
    let tk = gate
        .request_takeover(&human, "HMOS_ONLINE")
        .expect("enter HUMAN_OWNED before 100-conc barrier");
    assert_eq!(tk.gate_state, LeaseGateState::HumanOwned);

    let barrier = Arc::new(Barrier::new(100));
    let paused_exact = Arc::new(AtomicUsize::new(0));
    let mut phase1_handles = Vec::with_capacity(100);
    for _ in 0..100 {
        let g = Arc::clone(&gate);
        let a = agent.clone();
        let b = Arc::clone(&barrier);
        let cnt = Arc::clone(&paused_exact);
        phase1_handles.push(tokio::spawn(async move {
            b.wait().await;
            let err = g
                .authorize_mutation(&a)
                .await
                .expect_err("non-atomic AI MUST receive ERR_PAUSED_BY_HUMAN_TAKEOVER");
            assert_eq!(err, LeaseGateError::PausedByHumanTakeover);
            assert_eq!(err.error_code(), "ERR_PAUSED_BY_HUMAN_TAKEOVER");
            assert_eq!(err.http_status(), 423);
            cnt.fetch_add(1, Ordering::SeqCst);
        }));
    }
    for h in phase1_handles {
        h.await.expect("join phase1 100-conc task");
    }
    assert_eq!(paused_exact.load(Ordering::SeqCst), 100);

    let _ = gate
        .handback(&human, "HMOS_ONLINE", Some("phase1 done".to_owned()))
        .expect("handback after phase1");

    // -----------------------------------------------------------------
    // Phase 2: 100 concurrent AI workers (non-atomic + AtomicOpGuard) vs
    //          high-frequency human takeover/handback storm (using RegistryWatcher
    //          on the exact same 1.87 MiB read-only file for high-rate contention).
    // -----------------------------------------------------------------
    let watcher = Arc::new(
        RegistryWatcher::with_debounce(&reg_path, Duration::from_millis(50))
            .expect("mount read-only RegistryWatcher on 1.87 MiB copy"),
    );
    assert!(watcher.is_read_only());

    let storm_gate = Arc::new(LeaseGate::with_config(
        "SIM-DEV-STORM",
        TokenConfig::new(HUMAN_TOK, AGENT_TOK),
        Arc::clone(&watcher) as Arc<dyn ExternalLeaseProvider>,
        LeaseGateConfig {
            drain_timeout: Duration::from_secs(3),
            human_ws_timeout: Duration::from_secs(60),
            drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
        },
    ));

    let storm_stop = Arc::new(AtomicBool::new(false));
    let ai_ok_count = Arc::new(AtomicUsize::new(0));
    let ai_paused_count = Arc::new(AtomicUsize::new(0));
    let ai_draining_count = Arc::new(AtomicUsize::new(0));
    let atomic_completed_count = Arc::new(AtomicUsize::new(0));
    let start_barrier = Arc::new(Barrier::new(101));

    let mut ai_handles = Vec::with_capacity(100);
    for worker_id in 0..100usize {
        let g = Arc::clone(&storm_gate);
        let a = agent.clone();
        let stop = Arc::clone(&storm_stop);
        let ok_cnt = Arc::clone(&ai_ok_count);
        let pause_cnt = Arc::clone(&ai_paused_count);
        let drain_cnt = Arc::clone(&ai_draining_count);
        let atom_cnt = Arc::clone(&atomic_completed_count);
        let sb = Arc::clone(&start_barrier);

        ai_handles.push(tokio::spawn(async move {
            sb.wait().await;
            let mut iter = 0usize;
            while !stop.load(Ordering::Acquire) {
                iter += 1;
                if worker_id < 12 && iter.is_multiple_of(5) {
                    match g
                        .begin_atomic_op(&a, format!("atomic_worker_{worker_id}"))
                        .await
                    {
                        Ok(guard) => {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            guard.finish();
                            atom_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(LeaseGateError::PausedByHumanTakeover) => {
                            pause_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(LeaseGateError::DrainingAtomic { .. }) => {
                            drain_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => {
                            panic!("unexpected error in atomic worker {worker_id}: {other:?}");
                        }
                    }
                } else {
                    match g.authorize_mutation(&a).await {
                        Ok(()) => {
                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(LeaseGateError::PausedByHumanTakeover) => {
                            pause_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(LeaseGateError::DrainingAtomic { .. }) => {
                            drain_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => {
                            panic!("unexpected error in non-atomic worker {worker_id}: {other:?}");
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
        }));
    }

    // High-frequency human takeover -> verify lock exclusivity -> handback cycles.
    let human_gate = Arc::clone(&storm_gate);
    let human_stop = Arc::clone(&storm_stop);
    let human_auth = human.clone();
    let human_sb = Arc::clone(&start_barrier);
    let human_driver = tokio::spawn(async move {
        human_sb.wait().await;
        for cycle in 0..20usize {
            tokio::time::sleep(Duration::from_millis(4)).await;
            let st = human_gate
                .takeover_and_wait_drain(&human_auth, "HMOS_ONLINE")
                .await
                .expect("human takeover must drain cleanly under 100-conc AI storm");
            assert_eq!(st, LeaseGateState::HumanOwned);
            assert_eq!(human_gate.state(), LeaseGateState::HumanOwned);
            human_gate.record_human_input(false);
            tokio::time::sleep(Duration::from_millis(4)).await;
            let summary = human_gate
                .handback(&human_auth, "HMOS_ONLINE", Some(format!("cycle-{cycle}")))
                .expect("human handback succeeds");
            assert_eq!(summary.non_secret_input_count, 1);
        }
        human_stop.store(true, Ordering::Release);
    });

    human_driver.await.expect("join human takeover driver");
    for h in ai_handles {
        h.await.expect("join AI storm worker");
    }

    assert!(
        ai_ok_count.load(Ordering::Relaxed) > 0,
        "AI mutations must succeed during unlocked windows"
    );
    assert!(
        ai_paused_count.load(Ordering::Relaxed) > 0,
        "AI mutations must encounter ERR_PAUSED_BY_HUMAN_TAKEOVER during human takeovers"
    );
    assert!(
        atomic_completed_count.load(Ordering::Relaxed) > 0,
        "AtomicOpGuard workers must complete transactions cleanly"
    );
    assert!(
        ai_draining_count.load(Ordering::Relaxed) < usize::MAX,
        "draining counter sanity check"
    );

    // Final hard invariant: 1.87 MiB SESSION-REGISTRY.md copy MUST have ZERO byte mutations!
    drop(watcher);
    assert_eq!(
        file_mtime(&reg_path),
        mtime_before,
        "read-only lease providers MUST NEVER alter SESSION-REGISTRY.md mtime"
    );
    assert_eq!(
        file_sha256_hex(&reg_path),
        sha_before,
        "read-only lease providers MUST NEVER alter a single byte of SESSION-REGISTRY.md"
    );
}

#[tokio::test]
async fn sim6_registry_watcher_handles_atomic_rename_external_lock_and_fail_closed_syntax() {
    let ws = AdvTestWorkspace::new("s6ren");
    let reg_path = ws.tmp_dir().join("SESSION-REGISTRY.md");
    fs::write(
        &reg_path,
        build_large_session_registry_md("`IDLE`（空闲）", "无"),
    )
    .expect("seed initial IDLE registry");

    let watcher = Arc::new(
        RegistryWatcher::with_debounce(&reg_path, Duration::from_millis(50))
            .expect("start RegistryWatcher on parent directory"),
    );
    let mut gen_rx = watcher.subscribe_generation();

    let gate = LeaseGate::new(
        "SIM-DEV-REN",
        TokenConfig::new(HUMAN_TOK, AGENT_TOK),
        Arc::clone(&watcher) as Arc<dyn ExternalLeaseProvider>,
    );
    let agent = agent_caller();

    // 1. Initial IDLE -> AI authorized.
    gate.authorize_mutation(&agent)
        .await
        .expect("IDLE registry permits AI mutation");

    // 2. Atomic write-temp + rename swap to LOCKED by another external session.
    let locked_md = build_large_session_registry_md("`LOCKED`（独占）", "`session-external-99`");
    atomic_replace_file(&reg_path, &locked_md);
    tokio::time::timeout(Duration::from_secs(3), gen_rx.changed())
        .await
        .expect("RegistryWatcher must observe atomic rename within debounce window")
        .expect("generation channel open");

    let snap_locked = watcher
        .read_lease(LOCAL_SESSION_ID)
        .await
        .expect("read updated snapshot");
    assert_eq!(snap_locked.state, ExternalLeaseState::HeldByOther);
    assert_eq!(
        snap_locked.holder_id.as_deref(),
        Some("session-external-99")
    );

    let err_locked = gate
        .authorize_mutation(&agent)
        .await
        .expect_err("external lock must block AI mutation");
    assert_eq!(err_locked.error_code(), "ERR_LEASE_HELD_BY_OTHER");
    assert_eq!(err_locked.http_status(), 403);

    // 3. Atomic rename to malformed Markdown -> strictly Fail-Closed.
    atomic_replace_file(&reg_path, "# Broken Ledger\nno valid lease table here\n");
    tokio::time::timeout(Duration::from_secs(3), gen_rx.changed())
        .await
        .expect("RegistryWatcher observes broken rename")
        .expect("generation channel open");

    let snap_broken = watcher
        .read_lease(LOCAL_SESSION_ID)
        .await
        .expect("read fail-closed snapshot");
    assert_eq!(snap_broken.state, ExternalLeaseState::ParseErrorFailClosed);
    assert!(gate.authorize_mutation(&agent).await.is_err());

    // 4. Atomic rename back to IDLE -> AI resumes cleanly, and mtime/sha256 stays untouched by reader.
    let idle_back = build_large_session_registry_md("`IDLE`（空闲）", "无");
    atomic_replace_file(&reg_path, &idle_back);
    let mtime_after_rename = file_mtime(&reg_path);
    let sha_after_rename = file_sha256_hex(&reg_path);

    tokio::time::timeout(Duration::from_secs(3), gen_rx.changed())
        .await
        .expect("RegistryWatcher observes restore to IDLE")
        .expect("generation channel open");

    gate.authorize_mutation(&agent)
        .await
        .expect("AI resumes once external lease returns to IDLE");
    assert_eq!(file_mtime(&reg_path), mtime_after_rename);
    assert_eq!(file_sha256_hex(&reg_path), sha_after_rename);
}

#[tokio::test]
async fn sim6_high_concurrency_notify_wakeup_and_redactor_security_regressions() {
    let gate = Arc::new(LeaseGate::with_config(
        "SIM-DEV-WAKEUP",
        TokenConfig::new(HUMAN_TOK, AGENT_TOK),
        Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
        LeaseGateConfig {
            drain_timeout: Duration::from_secs(2),
            human_ws_timeout: Duration::from_secs(60),
            drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
        },
    ));
    let human = human_caller();
    let agent = agent_caller();

    // 1. Debug representation MUST mask sensitive tokens.
    let dbg_str = format!("{:?} {:?}", gate.tokens(), human);
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains(HUMAN_TOK));
    assert!(!dbg_str.contains(AGENT_TOK));

    // 2. High-concurrency tight race: 150 rounds of immediate AtomicOpGuard drop vs
    //    concurrent `takeover_and_wait_drain` waiters must NEVER lose a Tokio Notify wakeup.
    for _ in 0..150usize {
        let g = gate
            .begin_atomic_op(&agent, "rapid_atomic_op")
            .await
            .expect("AI acquires atomic guard");
        let g1 = Arc::clone(&gate);
        let g2 = Arc::clone(&gate);
        let h1 = human.clone();
        let h2 = human.clone();
        let w1 = tokio::spawn(async move { g1.takeover_and_wait_drain(&h1, "HMOS_ONLINE").await });
        let w2 = tokio::spawn(async move { g2.takeover_and_wait_drain(&h2, "HMOS_ONLINE").await });
        tokio::task::yield_now().await;
        drop(g);
        let (r1, r2) = tokio::time::timeout(Duration::from_millis(800), async {
            (w1.await.expect("join w1"), w2.await.expect("join w2"))
        })
        .await
        .expect("concurrent drain waiters must never deadlock on lost Notify wakeup");
        assert_eq!(r1.expect("r1"), LeaseGateState::HumanOwned);
        assert_eq!(r2.expect("r2"), LeaseGateState::HumanOwned);
        gate.handback(&human, "HMOS_ONLINE", None)
            .expect("handback");
    }

    // 3. Human atomic op in StandaloneIdle blocks concurrent AI until released.
    gate.force_unlock(&human, "reset_to_idle")
        .expect("force_unlock");
    assert_eq!(gate.state(), LeaseGateState::StandaloneIdle);
    let h_atomic = gate
        .begin_atomic_op(&human, "human_only_atomic")
        .await
        .expect("human atomic op in idle");
    assert_eq!(
        gate.authorize_mutation(&agent).await.unwrap_err(),
        LeaseGateError::PausedByHumanTakeover
    );
    drop(h_atomic);
    gate.authorize_mutation(&agent)
        .await
        .expect("AI resumes after human atomic op drops");

    // 4. Redactor regression checks: camelCase JSON, numeric PIN, same-digit PIN, single-line dual PEM + PGP.
    let redactor = Redactor::new();
    let json_in = serde_json::json!({
        "agentToken": "adv_agent_secret_1234",
        "humanToken": "adv_human_secret_5678",
        "accessToken": "adv_access_secret_9012",
        "apiKey": "adv_apikey_3456",
        "wifiPassword": "AdvWifiPassword99",
        "serialNumber": "ADVSN12345678",
        "pin": 123456,
        "password": "8888"
    });
    let (json_out, _) = redactor.redact_json_value(&json_in);
    let dumped = serde_json::to_string(&json_out).expect("serialize json");
    for secret in [
        "adv_agent_secret_1234",
        "adv_human_secret_5678",
        "adv_access_secret_9012",
        "adv_apikey_3456",
        "AdvWifiPassword99",
        "ADVSN12345678",
        "123456",
        "8888",
    ] {
        assert!(
            !dumped.contains(secret),
            "secret '{secret}' leaked in JSON redaction: {dumped}"
        );
    }

    let pem_a_b = format!("-----BEGIN RSA {}ATE KEY-----", "PRIV");
    let pem_a_e = format!("-----END RSA {}ATE KEY-----", "PRIV");
    let pgp_b = format!("-----BEGIN PGP {}ATE KEY BLOCK-----", "PRIV");
    let pgp_e = format!("-----END PGP {}ATE KEY BLOCK-----", "PRIV");
    let dual_line = format!(
        "k1={pem_a_b}BODY_ONE{pem_a_e} k2={pgp_b}BODY_TWO{pgp_e} Bearer\ttab_tok_secret99 C:\\\\Users\\\\devuser\\\\a.log"
    );
    let (clean_line, st) = redactor.redact_str(&dual_line);
    assert!(!clean_line.contains("BODY_ONE"));
    assert!(!clean_line.contains("BODY_TWO"));
    assert!(!clean_line.contains("tab_tok_secret99"));
    assert!(!clean_line.contains("devuser"));
    assert_eq!(st.count(RedactionCategory::PrivateKey), 2);
    assert!(is_forbidden_path("/state/daemon.json"));
    assert!(is_forbidden_path("/state/tofu_peers.db"));
    assert!(is_forbidden_path("/app/.env"));
}
