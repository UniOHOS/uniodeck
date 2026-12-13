//! Sim 5: Generic portable HarmonyOS Tier 2A/2B UTF-8 & 4-byte Emoji IME commit,
//! non-destructive clipboard preservation, and inverted self-healing IME watchdog
//! (`<= 300 ms` automatic default IME restoration across all 4 failure modes:
//! normal graceful disconnect, 2B bridge crash, real OS child process `SIGKILL`, and reboot).

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uniodeck_adapter_generic::{
    BRIDGE_2B_RESTORE_DEADLINE_MS, GenericOhosAdapter, HelperBridgeClient, HelperBridgeImeGuard,
    ImeRestoreReason, Portable2aCommandBuilder, SimulatedSystemImeState,
};
use uniodeck_adapters::{AdapterError, DeviceAdapter};
use uniodeck_adversarial_tests::{AdvTestWorkspace, spawn_host_agent};
use uniodeck_proto::DeviceTier;

const ORIG_IME: &str = "com.ohos.ime.default";
const HELPER_IME: &str = "org.uniodeck.helper.ime";
const INITIAL_CLIPBOARD: &str = "用户原剪贴板_Preserve_🔐_中英123";
const MIXED_UTF8_4BYTE: &str = "你好，鸿蒙 UnioDeck 🚀🔥🎉 𠀀 Mixed-UTF8 测试!";
const BRIDGE_AUTH_TOKEN: &str = "sim5_test_token_0123456789abcdef";

/// Local Unix socket mock implementing the Tier 2B HelperBridge wire protocol.
struct LocalHelperBridge2bServer {
    sock_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl LocalHelperBridge2bServer {
    async fn start(
        sock_path: PathBuf,
        required_token: Option<String>,
        system: Arc<Mutex<SimulatedSystemImeState>>,
    ) -> Self {
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path).expect("bind local 2B helper bridge socket");
        let (tx, mut rx) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let tok = required_token.clone();
                        let sys = Arc::clone(&system);
                        tokio::spawn(async move {
                            serve_bridge_2b_conn(stream, tok, sys).await;
                        });
                    }
                }
            }
        });
        Self {
            sock_path,
            shutdown_tx: Some(tx),
            join: Some(join),
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

async fn serve_bridge_2b_conn(
    stream: UnixStream,
    required_token: Option<String>,
    system: Arc<Mutex<SimulatedSystemImeState>>,
) {
    let mut reader = BufReader::new(stream);
    let mut authed = required_token.is_none();

    loop {
        let mut line = String::new();
        let Ok(n) = reader.read_line(&mut line).await else {
            return;
        };
        if n == 0 {
            return;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if let Some(cand) = trimmed.strip_prefix("AUTH ") {
            if required_token.as_deref() == Some(cand) {
                authed = true;
                let _ = reader.get_mut().write_all(b"OK\n").await;
            } else {
                let _ = reader.get_mut().write_all(b"ERR unauthorized\n").await;
                return;
            }
            continue;
        }

        if !authed {
            let _ = reader.get_mut().write_all(b"ERR auth_required\n").await;
            return;
        }

        if trimmed == "PING" {
            let _ = reader.get_mut().write_all(b"PONG\n").await;
            return;
        } else if let Some(rest) = trimmed.strip_prefix("COMMIT_UTF8 ") {
            let mut parts = rest.split_whitespace();
            let preserve = parts.next().unwrap_or("1") == "1";
            let len: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut buf = vec![0u8; len];
            if len > 0 && reader.read_exact(&mut buf).await.is_err() {
                let _ = reader.get_mut().write_all(b"ERR truncated\n").await;
                return;
            }
            let Ok(text) = String::from_utf8(buf) else {
                let _ = reader.get_mut().write_all(b"ERR invalid_utf8\n").await;
                return;
            };
            if let Ok(mut g) = system.lock() {
                g.committed_texts.push(text.clone());
                if !preserve {
                    g.clipboard = text;
                }
            }
            let _ = reader.get_mut().write_all(b"OK\n").await;
            return;
        } else if trimmed == "CLIP_GET" {
            let clip = system
                .lock()
                .map(|g| g.clipboard.clone())
                .unwrap_or_default();
            let hdr = format!("OK {}\n", clip.len());
            let _ = reader.get_mut().write_all(hdr.as_bytes()).await;
            if !clip.is_empty() {
                let _ = reader.get_mut().write_all(clip.as_bytes()).await;
            }
            return;
        } else if let Some(len_str) = trimmed.strip_prefix("CLIP_SET ") {
            let len: usize = len_str.parse().unwrap_or(0);
            let mut buf = vec![0u8; len];
            if len > 0 && reader.read_exact(&mut buf).await.is_err() {
                let _ = reader.get_mut().write_all(b"ERR truncated\n").await;
                return;
            }
            let Ok(text) = String::from_utf8(buf) else {
                let _ = reader.get_mut().write_all(b"ERR invalid_utf8\n").await;
                return;
            };
            if let Ok(mut g) = system.lock() {
                g.clipboard = text;
            }
            let _ = reader.get_mut().write_all(b"OK\n").await;
            return;
        } else if trimmed == "STATUS" {
            let active = system
                .lock()
                .map(|g| g.active_ime.clone())
                .unwrap_or_else(|_| ORIG_IME.to_owned());
            let helper_active = if active == HELPER_IME { 1 } else { 0 };
            let resp =
                format!("OK active={active} orig={ORIG_IME} helper_active={helper_active}\n");
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            return;
        } else if trimmed == "RESTORE_IME" {
            if let Ok(mut g) = system.lock() {
                g.active_ime = ORIG_IME.to_owned();
                g.switch_history.push(ORIG_IME.to_owned());
            }
            let _ = reader.get_mut().write_all(b"OK\n").await;
            return;
        } else {
            let _ = reader.get_mut().write_all(b"ERR unknown_cmd\n").await;
            return;
        }
    }
}

#[tokio::test]
async fn sim5_generic_adapter_2b_utf8_4byte_emoji_and_non_destructive_clipboard() {
    // Sanity check: test string truly contains 4-byte UTF-8 Emoji & CJK Extension B characters.
    assert!(
        MIXED_UTF8_4BYTE.chars().any(|c| c.len_utf8() == 4),
        "test sample must include 4-byte UTF-8 codepoints"
    );

    // 1. Tier 2A zero-install honesty: explicitly rejects non-ASCII and reports atomic_privacy_blank=false.
    let adapter_2a = GenericOhosAdapter::new();
    let caps_2a = adapter_2a.default_capabilities();
    assert_eq!(caps_2a.tier, DeviceTier::TierPortable2a as i32);
    assert!(!caps_2a.atomic_privacy_blank);
    assert!(!caps_2a.utf8_ime);
    assert!(!caps_2a.clipboard_bidi);
    assert!(matches!(
        Portable2aCommandBuilder::uitest_input_ascii(320, 640, MIXED_UTF8_4BYTE),
        Err(AdapterError::UnsupportedCapability { ref capability, .. }) if capability == "utf8_ime"
    ));

    // 2. Tier 2B HelperBridge end-to-end UTF-8 / Emoji commit + non-destructive clipboard sync.
    let ws = AdvTestWorkspace::new("s5b2b");
    let sock = ws.short_socket_path("b2b.sock");
    let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
        ORIG_IME,
        INITIAL_CLIPBOARD,
    )));

    let srv = LocalHelperBridge2bServer::start(
        sock.clone(),
        Some(BRIDGE_AUTH_TOKEN.to_owned()),
        Arc::clone(&sys),
    )
    .await;

    // Anti-forgery check: missing or wrong token must be denied.
    let unauth_client = HelperBridgeClient::new(&sock, Duration::from_millis(250));
    assert!(unauth_client.ping().await.is_err());

    let wrong_client = HelperBridgeClient::new(&sock, Duration::from_millis(250))
        .with_auth_token("sim5_wrong_token_999999999999");
    assert!(matches!(
        wrong_client.ping().await,
        Err(AdapterError::AuthenticationRequired(_))
    ));

    // Attach authenticated 2B bridge to GenericOhosAdapter.
    let client = HelperBridgeClient::new(&sock, Duration::from_millis(300))
        .with_auth_token(BRIDGE_AUTH_TOKEN);
    let adapter_2b = GenericOhosAdapter::with_helper_bridge(client);
    let caps_2b = adapter_2b.default_capabilities();
    assert_eq!(caps_2b.tier, DeviceTier::TierPortable2b as i32);
    assert!(caps_2b.utf8_ime);
    assert!(caps_2b.clipboard_bidi);

    let bridge = adapter_2b
        .helper_bridge()
        .expect("Tier 2B adapter must expose HelperBridgeClient");
    assert!(bridge.ping().await.expect("2B PING must return PONG"));

    // Commit mixed Chinese + English + 4-byte Emoji with preserve_clipboard = true.
    bridge
        .commit_utf8(MIXED_UTF8_4BYTE, true)
        .await
        .expect("commit mixed UTF-8 + 4-byte Emoji");

    // Verify committed text exact match AND original user clipboard 100% preserved!
    assert_eq!(
        bridge
            .clipboard_get()
            .await
            .expect("read clipboard after non-destructive commit"),
        INITIAL_CLIPBOARD
    );
    assert_eq!(
        sys.lock().expect("lock sim state").committed_texts,
        vec![MIXED_UTF8_4BYTE.to_owned()]
    );

    // Bidirectional clipboard sync with 4-byte UTF-8 Emoji, then restore original clipboard.
    let new_clip = "双向剪贴板同步 ✅🌈 𠀀";
    bridge
        .clipboard_set(new_clip)
        .await
        .expect("CLIP_SET 4-byte UTF-8");
    assert_eq!(bridge.clipboard_get().await.expect("CLIP_GET"), new_clip);
    bridge
        .clipboard_set(INITIAL_CLIPBOARD)
        .await
        .expect("restore original clipboard");
    assert_eq!(
        bridge.clipboard_get().await.expect("verify restored clip"),
        INITIAL_CLIPBOARD
    );

    let st = bridge.status().await.expect("query 2B STATUS");
    assert_eq!(st.original_ime, ORIG_IME);

    srv.stop().await;
}

#[tokio::test]
async fn sim5_inverted_ime_watchdog_restores_within_300ms_across_all_4_failure_modes() {
    // -----------------------------------------------------------------
    // Failure Mode 1: Normal graceful disconnect
    // -----------------------------------------------------------------
    {
        let ws = AdvTestWorkspace::new("s5m1");
        let state_file = ws.state_dir().join("ime_m1.state");
        let liveness_sock = ws.short_socket_path("live1.sock");
        let _listener = UnixListener::bind(&liveness_sock).expect("bind liveness sock m1");
        let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
            ORIG_IME,
            INITIAL_CLIPBOARD,
        )));

        let mut guard = HelperBridgeImeGuard::new(
            &state_file,
            &liveness_sock,
            ORIG_IME,
            HELPER_IME,
            Arc::clone(&sys),
        )
        .expect("init IME guard m1");
        guard
            .activate_helper()
            .await
            .expect("activate helper IME m1");
        assert_eq!(sys.lock().expect("lock sys").active_ime, HELPER_IME);

        guard
            .commit_utf8(MIXED_UTF8_4BYTE, true)
            .await
            .expect("commit UTF-8 m1");

        let outcome = guard
            .disconnect_gracefully()
            .expect("graceful disconnect restore");
        assert_eq!(outcome.reason, ImeRestoreReason::GracefulDisconnect);
        assert!(
            outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS,
            "graceful disconnect restore took {} ms (> 300 ms)",
            outcome.elapsed_ms
        );
        assert!(outcome.clipboard_preserved);
        let snap = sys.lock().expect("lock sys").clone();
        assert_eq!(snap.active_ime, ORIG_IME);
        assert_eq!(snap.clipboard, INITIAL_CLIPBOARD);
        assert_eq!(snap.committed_texts, vec![MIXED_UTF8_4BYTE.to_owned()]);
    }

    // -----------------------------------------------------------------
    // Failure Mode 2: 2B HelperBridge crash (in-memory guard dropped abruptly,
    //                 new instance recovers from persisted 0600 state file)
    // -----------------------------------------------------------------
    {
        let ws = AdvTestWorkspace::new("s5m2");
        let state_file = ws.state_dir().join("ime_m2.state");
        let liveness_sock = ws.short_socket_path("live2.sock");
        let listener = UnixListener::bind(&liveness_sock).expect("bind liveness sock m2");
        let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
            ORIG_IME,
            INITIAL_CLIPBOARD,
        )));

        {
            let mut guard = HelperBridgeImeGuard::new(
                &state_file,
                &liveness_sock,
                ORIG_IME,
                HELPER_IME,
                Arc::clone(&sys),
            )
            .expect("init IME guard m2");
            guard
                .activate_helper()
                .await
                .expect("activate helper IME m2");
            guard
                .commit_utf8("崩溃前中英混排输入 💥", true)
                .await
                .expect("commit UTF-8 before crash");
            assert_eq!(sys.lock().expect("lock sys").active_ime, HELPER_IME);
            // Simulate abrupt HelperBridge process crash without calling disconnect_gracefully().
        }
        drop(listener);
        let _ = fs::remove_file(&liveness_sock);

        let wall = Instant::now();
        let (recovered, outcome_opt) = HelperBridgeImeGuard::recover_from_persisted_state(
            &state_file,
            &liveness_sock,
            HELPER_IME,
            Arc::clone(&sys),
            ImeRestoreReason::BridgeCrashRecovery,
        )
        .await
        .expect("recover from persisted state after 2B bridge crash");
        let wall_ms = u64::try_from(wall.elapsed().as_millis()).unwrap_or(u64::MAX);

        let outcome = outcome_opt.expect("2B bridge crash recovery must restore default IME");
        assert_eq!(outcome.reason, ImeRestoreReason::BridgeCrashRecovery);
        assert!(wall_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
        assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
        assert!(outcome.clipboard_preserved);
        assert!(!recovered.is_helper_active());
        let snap = sys.lock().expect("lock sys").clone();
        assert_eq!(snap.active_ime, ORIG_IME);
        assert_eq!(snap.clipboard, INITIAL_CLIPBOARD);
    }

    // -----------------------------------------------------------------
    // Failure Mode 3: Real OS child process `SIGKILL` (live C11 `device-agent`
    //                 killed with POSIX `SIGKILL`, zero graceful cleanup)
    // -----------------------------------------------------------------
    {
        let ws = AdvTestWorkspace::new("s5m3");
        let state_file = ws.state_dir().join("ime_m3.state");
        let (_agent_state_abs, agent_state_leaf) = ws.create_agent_short_state_dir("da_s5");
        let uds_rel = format!("{agent_state_leaf}/live.sock");
        let uds_abs = ws.tmp_dir().join(&uds_rel);
        let uds_for_guard = ws.short_socket_path(&uds_rel);

        let mut live_c11_agent = spawn_host_agent(
            ws.tmp_dir(),
            &[
                "--serve-uds",
                &uds_rel,
                "--state-dir",
                &agent_state_leaf,
                "--allow-caller-uid",
            ],
        );

        // Wait until live C11 device-agent binds its UDS socket inside .build_tmp/.
        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while !uds_abs.exists() && Instant::now() < ready_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            uds_abs.exists(),
            "live C11 device-agent UDS socket failed to appear for SIGKILL test"
        );

        let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
            ORIG_IME,
            INITIAL_CLIPBOARD,
        )));
        let mut guard = HelperBridgeImeGuard::new(
            &state_file,
            &uds_for_guard,
            ORIG_IME,
            HELPER_IME,
            Arc::clone(&sys),
        )
        .expect("init IME guard m3");

        guard
            .activate_helper()
            .await
            .expect("activate helper IME against live C11 device-agent");
        assert_eq!(sys.lock().expect("lock sys").active_ime, HELPER_IME);

        guard
            .commit_utf8(MIXED_UTF8_4BYTE, true)
            .await
            .expect("commit 4-byte UTF-8 before SIGKILL");

        // Deliver hard POSIX SIGKILL to the real C11 child PID (no unlink, no cleanup!).
        let kill_status = live_c11_agent.sigkill_and_wait();
        assert!(
            !kill_status.success(),
            "SIGKILLed C11 process must exit abnormally"
        );

        let detect_wall = Instant::now();
        let outcome = guard
            .wait_for_autonomous_restore(Duration::from_millis(1_000))
            .await
            .expect("inverted watchdog must detect SIGKILL and restore default IME");
        let wall_ms = u64::try_from(detect_wall.elapsed().as_millis()).unwrap_or(u64::MAX);

        assert_eq!(outcome.reason, ImeRestoreReason::AgentLivenessLost);
        assert!(
            wall_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS,
            "SIGKILL autonomous IME restore took {wall_ms} ms (> {BRIDGE_2B_RESTORE_DEADLINE_MS} ms)"
        );
        assert!(
            outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS,
            "guard reported elapsed_ms={} (> {BRIDGE_2B_RESTORE_DEADLINE_MS} ms)",
            outcome.elapsed_ms
        );
        assert!(outcome.clipboard_preserved);
        let snap = sys.lock().expect("lock sys").clone();
        assert_eq!(snap.active_ime, ORIG_IME);
        assert_eq!(snap.clipboard, INITIAL_CLIPBOARD);
    }

    // -----------------------------------------------------------------
    // Failure Mode 4: Simulated device reboot (volatile runtime & socket gone,
    //                 persisted 0600 state file survives reboot)
    // -----------------------------------------------------------------
    {
        let ws = AdvTestWorkspace::new("s5m4");
        let state_file = ws.state_dir().join("ime_m4.state");
        let liveness_sock = ws.short_socket_path("live4.sock");
        let listener = UnixListener::bind(&liveness_sock).expect("bind volatile socket m4");
        let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
            ORIG_IME,
            INITIAL_CLIPBOARD,
        )));

        let mut pre_reboot = HelperBridgeImeGuard::new(
            &state_file,
            &liveness_sock,
            ORIG_IME,
            HELPER_IME,
            Arc::clone(&sys),
        )
        .expect("init IME guard m4");
        pre_reboot
            .activate_helper()
            .await
            .expect("activate helper IME pre-reboot");
        pre_reboot
            .commit_utf8("重启前 4 字节 Emoji 🔄🌟", true)
            .await
            .expect("commit UTF-8 pre-reboot");
        assert_eq!(sys.lock().expect("lock sys").active_ime, HELPER_IME);

        // Simulate abrupt reboot: drop all runtime state and wipe volatile socket while
        // persisted `state_file` and system active IME survive across reboot.
        drop(pre_reboot);
        drop(listener);
        let _ = fs::remove_file(&liveness_sock);

        let wall = Instant::now();
        let (post_reboot, outcome_opt) = HelperBridgeImeGuard::recover_from_persisted_state(
            &state_file,
            &liveness_sock,
            HELPER_IME,
            Arc::clone(&sys),
            ImeRestoreReason::RebootRecovery,
        )
        .await
        .expect("post-reboot recovery must succeed");
        let wall_ms = u64::try_from(wall.elapsed().as_millis()).unwrap_or(u64::MAX);

        let outcome = outcome_opt.expect("post-reboot recovery must restore default IME");
        assert_eq!(outcome.reason, ImeRestoreReason::RebootRecovery);
        assert!(wall_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
        assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
        assert!(outcome.clipboard_preserved);
        assert!(!post_reboot.is_helper_active());
        let snap = sys.lock().expect("lock sys").clone();
        assert_eq!(snap.active_ime, ORIG_IME);
        assert_eq!(snap.clipboard, INITIAL_CLIPBOARD);
    }
}
