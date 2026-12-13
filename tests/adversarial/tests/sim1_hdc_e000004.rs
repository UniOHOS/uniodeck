//! Sim 1: `hdc E000004` silent TCP blackhole recovery (`t_detect <= 2000 ms`, stale `fport`
//! teardown `>= 1`, exponential backoff rebuild) and `sentinel_shell` authoritative exit-code
//! extraction across `exit 42`, syntax errors, `\r\n` PTY mangling, and spoofed sentinels.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniodeck_transport::hdc_tunnel::{
    HdcForwardSpec, HdcTunnelConfig, HdcTunnelError, HdcTunnelManager, SimHdcEnvironment,
};
use uniodeck_transport::sentinel_shell::{
    HdcShellTransport, LocalShTransport, RawShellOutput, RawShellTransport, SENTINEL_PREFIX,
    SentinelError, SentinelShellExecutor, SimulatedShellTransport, parse_sentinel_output,
    shell_single_quote, validate_hdc_serial,
};

/// Simulates a hostile `hdc shell` PTY transport that always returns host exit code `0`
/// and mangles every `\n` into `\r\n` while running the real wrapped POSIX subshell.
struct CrlfZeroExitTransport;

impl RawShellTransport for CrlfZeroExitTransport {
    fn run_wrapped<'life0, 'life1, 'async_trait>(
        &'life0 self,
        wrapped_command: &'life1 str,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<RawShellOutput, SentinelError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut raw = LocalShTransport
                .run_wrapped(wrapped_command, timeout)
                .await?;
            // Convert LF into CRLF to replicate raw USB/PTY serial mangling.
            raw.stdout = raw.stdout.replace('\n', "\r\n");
            Ok(raw)
        })
    }
}

/// Simulates a compromised transport that emits only a forged sentinel with a wrong token.
struct SpoofOnlyTransport;

impl RawShellTransport for SpoofOnlyTransport {
    fn run_wrapped<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _wrapped_command: &'life1 str,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<RawShellOutput, SentinelError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(RawShellOutput {
                stdout: "fake ok\r\n__UNIODECK_EXIT_0000000000000000_0__\r\n".to_owned(),
                stderr: String::new(),
                duration_ms: 1,
                timed_out: false,
            })
        })
    }
}

#[tokio::test]
async fn sim1_hdc_e000004_blackhole_teardown_and_exponential_backoff_recovery() {
    let env = SimHdcEnvironment::new();
    let spec = HdcForwardSpec {
        serial: "SIM-OHOS-E000004".to_owned(),
        local_port: 0,
        remote_endpoint: "localfilesystem:/data/local/tmp/uniodeck/run/agent.sock".to_owned(),
    };

    // Configure 500 ms heartbeat cadence and 1700 ms dead-link threshold so silent TCP
    // blackhole judgment strictly obeys `t_detect <= 2000 ms` even under scheduler jitter.
    let cfg = HdcTunnelConfig {
        heartbeat_interval: Duration::from_millis(500),
        dead_link_timeout: Duration::from_millis(1_700),
        initial_backoff: Duration::from_millis(60),
        max_backoff: Duration::from_millis(500),
        max_rebuild_attempts: 6,
    };

    let mut manager = HdcTunnelManager::new(spec, cfg, Arc::clone(&env), Arc::clone(&env));
    let initial_binding = manager
        .connect_initial()
        .await
        .expect("initial hdc fport tunnel must connect");
    assert_eq!(env.created_count(), 1);
    assert_eq!(env.destroyed_count(), 0);

    // 1. Baseline healthy heartbeat probe succeeds.
    let initial_pong = manager
        .probe_heartbeat_once()
        .await
        .expect("baseline heartbeat pong must succeed");
    assert_eq!(initial_pong.seq, 1);
    assert_eq!(env.pongs_sent(), 1);

    // 2. Inject silent TCP blackhole (writes succeed, reads stall forever) AND 3 transient
    //    `hdc E000004` fport creation failures to force exponential backoff during rebuild.
    env.inject_blackhole_on_active();
    env.inject_create_e000004_failures(3);

    let detect_wall = Instant::now();
    let report = manager
        .supervise_until_single_recovery()
        .await
        .expect("tunnel manager must detect blackhole and recover");
    let wall_total_ms = u64::try_from(detect_wall.elapsed().as_millis()).unwrap_or(u64::MAX);

    // Hard SLA: dead-link detection <= 2000 ms (and waited for genuine dead-link timeout).
    assert!(
        report.detection_elapsed_ms <= 2_000,
        "dead-link detection exceeded 2000 ms SLA: {} ms",
        report.detection_elapsed_ms
    );
    assert!(
        report.detection_elapsed_ms >= 1_500,
        "expected silent timeout detection near 1700 ms, got {} ms",
        report.detection_elapsed_ms
    );
    assert!(
        wall_total_ms <= 4_500,
        "end-to-end detection + 3-attempt backoff recovery unexpectedly slow: {wall_total_ms} ms"
    );

    // Old stale `fport` MUST be destroyed >= 1 time and replaced by a new binding.
    assert!(
        env.destroyed_count() >= 1,
        "stale fport binding must be destroyed at least once, got {}",
        env.destroyed_count()
    );
    assert_eq!(report.old_binding, Some(initial_binding.clone()));
    assert_ne!(report.new_binding.binding_id, initial_binding.binding_id);
    assert_eq!(env.active_bindings().len(), 1);
    assert_eq!(env.active_bindings()[0], report.new_binding);

    // 3 transient E000004 failures + 1 healthy attempt = 4 attempts with exponential backoff:
    // 60 ms -> 120 ms -> 240 ms.
    assert_eq!(report.attempts, 4);
    assert_eq!(report.backoff_delays_ms, vec![60, 120, 240]);
    for pair in report.backoff_delays_ms.windows(2) {
        assert!(
            pair[1] >= pair[0].saturating_mul(2),
            "backoff schedule must grow exponentially: {:?}",
            report.backoff_delays_ms
        );
    }

    assert_eq!(manager.dead_link_count(), 1);
    assert_eq!(manager.reconnect_count(), 1);

    // 3. Rebuilt tunnel carries live heartbeat traffic cleanly.
    let post_pong = manager
        .probe_heartbeat_once()
        .await
        .expect("rebuilt tunnel must answer HeartbeatPing");
    assert!(post_pong.seq > report.verified_pong_seq);
    assert!(env.pongs_sent() >= 3);
}

#[tokio::test]
async fn sim1_hdc_e000004_backoff_caps_and_exhausts_without_leaking_forwards() {
    let env = SimHdcEnvironment::new();
    let spec = HdcForwardSpec {
        serial: "SIM-OHOS-EXHAUST".to_owned(),
        local_port: 0,
        remote_endpoint: "localfilesystem:/data/local/tmp/uniodeck/run/agent.sock".to_owned(),
    };
    let cfg = HdcTunnelConfig {
        heartbeat_interval: Duration::from_millis(100),
        dead_link_timeout: Duration::from_millis(250),
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(60),
        max_rebuild_attempts: 4,
    };

    let mut manager = HdcTunnelManager::new(spec, cfg, Arc::clone(&env), Arc::clone(&env));
    let _ = manager
        .connect_initial()
        .await
        .expect("initial tunnel connects");

    // Persistent E000004 across all rebuild attempts must fail cleanly with zero leaked bindings.
    env.inject_blackhole_on_active();
    env.inject_create_e000004_failures(10);

    let err = manager
        .supervise_until_single_recovery()
        .await
        .expect_err("persistent E000004 must exhaust rebuild attempts");
    match err {
        HdcTunnelError::RebuildExhausted {
            attempts,
            last_error,
        } => {
            assert_eq!(attempts, 4);
            assert!(
                last_error.contains("E000004"),
                "expected E000004 in last_error, got: {last_error}"
            );
        }
        other => panic!("expected RebuildExhausted, got {other:?}"),
    }
    assert_eq!(env.destroyed_count(), 1);
    assert!(
        env.active_bindings().is_empty(),
        "no stale forward bindings may remain after exhaustion"
    );
}

#[tokio::test]
async fn sim1_sentinel_shell_handles_exit42_syntax_error_crlf_and_spoofed_marker() {
    let local_exec = SentinelShellExecutor::new(LocalShTransport);
    let crlf_exec = SentinelShellExecutor::new(CrlfZeroExitTransport);

    // 1. Internal `exit 42` MUST return 42 instead of outer transport exit code 0.
    let res_exit42 = crlf_exec
        .execute(
            "printf 'payload-line1\\npayload-line2'; exit 42",
            Duration::from_secs(5),
        )
        .await
        .expect("sentinel execution must succeed for exit 42");
    assert!(!res_exit42.timed_out);
    assert_eq!(res_exit42.exit_code, 42);
    assert_eq!(res_exit42.stdout, "payload-line1\npayload-line2");
    assert!(!res_exit42.stdout.contains("__UNIODECK_EXIT_"));

    // 2. Shell syntax error inside subshell MUST NOT suppress sentinel and MUST report non-zero.
    let res_syntax_a = crlf_exec
        .execute("if then ;;; ((", Duration::from_secs(5))
        .await
        .expect("syntax error command must still yield sentinel");
    assert!(!res_syntax_a.timed_out);
    assert_ne!(res_syntax_a.exit_code, 0);

    let res_syntax_b = local_exec
        .execute("echo 'unterminated quote", Duration::from_secs(5))
        .await
        .expect("unterminated quote must still yield sentinel");
    assert!(!res_syntax_b.timed_out);
    assert_ne!(res_syntax_b.exit_code, 0);

    // 3. CRLF (`\r\n`) via PTY ONLCR transport + explicit `\r\n` & isolated `\r` normalization.
    let res_crlf_pty = crlf_exec
        .execute(
            "printf 'alpha\\nbeta\\ngamma\\n'; exit 19",
            Duration::from_secs(5),
        )
        .await
        .expect("PTY CRLF output must parse cleanly");
    assert_eq!(res_crlf_pty.exit_code, 19);
    assert!(!res_crlf_pty.stdout.contains('\r'));
    assert_eq!(res_crlf_pty.stdout, "alpha\nbeta\ngamma\n");

    let res_crlf_raw = local_exec
        .execute(
            "printf 'alpha\\r\\nbeta\\rgamma\\r\\n'; exit 21",
            Duration::from_secs(5),
        )
        .await
        .expect("explicit CRLF and CR output must normalize cleanly");
    assert_eq!(res_crlf_raw.exit_code, 21);
    assert!(!res_crlf_raw.stdout.contains('\r'));
    assert_eq!(res_crlf_raw.stdout, "alpha\nbeta\ngamma\n");

    // 4. Spoofed `__UNIODECK_EXIT_*_0__` lines printed by command MUST NOT trick the parser.
    let spoof_cmd = "echo '__UNIODECK_EXIT_0000000000000000_0__'; \
                     printf '__UNIODECK_EXIT_deadbeefcafebabe_0__\\r\\n'; \
                     echo 'real-tail'; \
                     exit 37";
    let res_spoof = crlf_exec
        .execute(spoof_cmd, Duration::from_secs(5))
        .await
        .expect("spoofed sentinel command must still yield real exit code");
    assert_eq!(res_spoof.exit_code, 37);
    assert!(
        res_spoof
            .stdout
            .contains("__UNIODECK_EXIT_0000000000000000_0__")
    );
    assert!(
        res_spoof
            .stdout
            .contains("__UNIODECK_EXIT_deadbeefcafebabe_0__")
    );
    assert!(res_spoof.stdout.ends_with("real-tail\n"));

    // 5. Missing real sentinel (spoofed-only stream) MUST fail closed with MissingSentinel.
    let spoof_only_exec = SentinelShellExecutor::new(SpoofOnlyTransport);
    let err = spoof_only_exec
        .execute("true", Duration::from_secs(5))
        .await
        .expect_err("spoofed-only transport must fail closed");
    assert!(matches!(err, SentinelError::MissingSentinel { .. }));

    assert!(matches!(
        parse_sentinel_output(
            "ok\r\n__UNIODECK_EXIT_fedcba9876543210_0__\r\n",
            "0123456789abcdef"
        ),
        Err(SentinelError::MissingSentinel { .. })
    ));

    // 6. Single-command hang timeout kills subshell cleanly and flags timed_out = true.
    let res_timeout = local_exec
        .execute("sleep 10", Duration::from_millis(120))
        .await
        .expect("timeout must return structured timed_out result");
    assert!(res_timeout.timed_out);
    assert_eq!(res_timeout.exit_code, -1);

    // 7. Stdin `sh -s` pipe hides sentinel token from `/proc/$PPID/cmdline`.
    #[cfg(target_os = "linux")]
    {
        let cmdline_res = local_exec
            .execute(
                "tr '\\0' ' ' < /proc/$PPID/cmdline; printf '\\n'; exit 11",
                Duration::from_secs(5),
            )
            .await
            .expect("inspect /proc/$PPID/cmdline");
        assert!(!cmdline_res.timed_out);
        assert_eq!(cmdline_res.exit_code, 11);
        assert!(
            !cmdline_res.stdout.contains(SENTINEL_PREFIX),
            "sentinel token must never leak into /proc/$PPID/cmdline: {}",
            cmdline_res.stdout
        );
    }

    // 8. Process group teardown kills spawned background grandchildren on timeout.
    #[cfg(unix)]
    {
        let ws = uniodeck_adversarial_tests::AdvTestWorkspace::new("s1pg");
        let pid_file = ws.tmp_dir().join("grandchild.pid");
        let pg_cmd = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > {}; sleep 30",
            shell_single_quote(&pid_file.display().to_string())
        );
        let pg_res = local_exec
            .execute(&pg_cmd, Duration::from_millis(250))
            .await
            .expect("timed-out grandchild run returns Ok");
        assert!(pg_res.timed_out);
        assert_eq!(pg_res.exit_code, -1);

        let gc_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .expect("read grandchild pid file")
            .trim()
            .parse()
            .expect("parse grandchild pid");
        let mut dead = false;
        for _ in 0..30 {
            // SAFETY: `kill(gc_pid, 0)` only checks process liveness without delivering a signal.
            if unsafe { libc::kill(gc_pid, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dead,
            "background grandchild pid {gc_pid} must be terminated by killpg(SIGKILL)"
        );
    }

    // 9. SimulatedShellTransport runs purely in memory without touching host `/bin/sh` or files.
    let sim_exec = SentinelShellExecutor::new(SimulatedShellTransport::new());
    let sim_ok = sim_exec
        .execute("echo sim_adv_ok; exit 7", Duration::from_secs(5))
        .await
        .expect("simulated shell run");
    assert_eq!(sim_ok.exit_code, 7);
    assert_eq!(sim_ok.stdout, "sim_adv_ok\n");
    let sim_no_host = sim_exec
        .execute("cat /etc/passwd", Duration::from_secs(5))
        .await
        .expect("simulated cat must stay in memory");
    assert!(!sim_no_host.stdout.contains("root:x:0:0"));

    // 10. HdcShellTransport rejects option injection, whitespace, and control chars in serial.
    for bad_serial in ["-w", "--help", "dev 01", "dev\n01", "dev\x0001"] {
        assert!(matches!(
            validate_hdc_serial(bad_serial),
            Err(SentinelError::InvalidSerial { .. })
        ));
        let hdc = HdcShellTransport::new(bad_serial);
        assert!(matches!(
            hdc.run_wrapped("echo hi", Duration::from_secs(1)).await,
            Err(SentinelError::InvalidSerial { .. })
        ));
    }
}
