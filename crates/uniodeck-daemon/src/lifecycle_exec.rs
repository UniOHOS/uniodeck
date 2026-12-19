//! Real physical execution backends for `lifecycle_op`:
//! - `flash_exec`: mandatory double-sentinel alignment + real `fastboot` execution after passing
//!   100% of the adapter's brick-guard validation (plus mandatory post-`super`/`set_active` sync).
//! - `reboot`: real `hdc target boot` / `hdc shell reboot` / `fastboot reboot` dispatch with
//!   brick-guard protection against forbidden fastboot verbs.
//! - `power_guard`: real device power guard execution honoring stock daily-driver mode (`0`).
//! - `stage1_read` / `stage1_exec`: real `/dev/ttyACM*` serial execution via `LinuxSerialModemControl`
//!   (`TIOCM_DTR | TIOCM_RTS`) and adapter Stage-1 protocol framing.
//! - `ms_bind`: real reversible single-file `MS_BIND` execution via the adapter overlay planner.

#![allow(dead_code)]

use std::time::Duration;

use uniodeck_adapters::{AdapterError, PowerGuardPolicy, PowerGuardReport, ValidatedFlashStep};
use uniodeck_proto::DeviceSubstate;


use crate::device_manager::{DeviceManagerError, LifecycleResponseDto, ManagedDevice};
use crate::live_collector::run_host_cmd_timeout;

const FASTBOOT_SENTINEL_TIMEOUT: Duration = Duration::from_secs(8);

/// Verifies double-sentinel fastboot product alignment (`getvar product` twice, zero `FAILED (`).
pub(crate) async fn verify_fastboot_double_sentinel(
    fastboot_bin: &str,
    serial: &str,
    expected_product: Option<&str>,
) -> Result<String, DeviceManagerError> {
    let mut observed = String::new();
    for attempt in 1..=2 {
        let out = run_host_cmd_timeout(
            fastboot_bin,
            &["-s", serial, "getvar", "product"],
            FASTBOOT_SENTINEL_TIMEOUT,
        )
        .await
        .map_err(|e| {
            DeviceManagerError::Operation(format!("fastboot sentinel #{attempt} failed: {e}"))
        })?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if out.timed_out || out.exit_code != 0 || combined.contains("FAILED (") {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot sentinel #{attempt} rejected (rc={} timed_out={}): {}",
                out.exit_code,
                out.timed_out,
                combined.trim()
            )));
        }
        let prod = combined
            .lines()
            .find_map(|l| l.trim().strip_prefix("product:"))
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        if prod.is_empty() {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot sentinel #{attempt} returned empty product"
            )));
        }
        if let Some(exp) = expected_product
            && !prod.eq_ignore_ascii_case(exp)
        {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot sentinel #{attempt} product mismatch: got '{prod}', expected '{exp}'"
            )));
        }
        if attempt == 2 && prod != observed {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot double-sentinel drift: '{observed}' vs '{prod}'"
            )));
        }
        observed = prod;
    }
    Ok(observed)
}

/// Validate every binding before dispatching even the first write.
fn check_steps(steps: &[ValidatedFlashStep], serial: &str) -> Result<(), DeviceManagerError> {
    if serial.is_empty()
        || steps.is_empty()
        || steps.iter().any(|step| {
            step.argv.len() < 4
                || step.argv[0] != "fastboot"
                || step.argv[1] != "-s"
                || step.argv[2] != serial
                || step.timeout_secs == 0
        })
    {
        return Err(DeviceManagerError::InvalidArgument(
            "invalid validated step or device binding".into(),
        ));
    }
    Ok(())
}

async fn run_steps<
    F: Future<Output = Result<crate::live_collector::HostCmdOutput, DeviceManagerError>>,
>(
    steps: &[ValidatedFlashStep],
    product: &str,
    mut run: impl FnMut(Vec<String>, Duration) -> F,
) -> Result<(), DeviceManagerError> {
    for (index, step) in steps.iter().enumerate() {
        let args = &step.argv[1..];
        let out = run(args.to_vec(), Duration::from_secs(step.timeout_secs)).await?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if out.timed_out || out.exit_code != 0 || combined.contains("FAILED (") {
            return Err(DeviceManagerError::Operation(format!(
                "validated step {index} failed (rc={} timed_out={})",
                out.exit_code, out.timed_out
            )));
        }
        if args[2..] == ["getvar", "product"]
            && combined
                .lines()
                .find_map(|l| l.trim().strip_prefix("product:"))
                .map(str::trim)
                .is_none_or(|observed| !observed.eq_ignore_ascii_case(product))
        {
            return Err(DeviceManagerError::Operation(format!(
                "product drift at step {index}"
            )));
        }
    }
    Ok(())
}

pub(crate) async fn execute_physical_flash_plan(
    fastboot_bin: &str,
    dev: &ManagedDevice,
    steps: &[ValidatedFlashStep],
    expected_product: Option<&str>,
) -> Result<LifecycleResponseDto, DeviceManagerError> {
    let serial = dev.identity.serial.as_str();
    check_steps(steps, serial)?;
    let product = verify_fastboot_double_sentinel(fastboot_bin, serial, expected_product).await?;
    run_steps(steps, &product, |args, timeout| async move {
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        let out = run_host_cmd_timeout(fastboot_bin, &refs, timeout)
            .await
            .map_err(|e| {
                DeviceManagerError::Operation(format!("validated step spawn failed: {e}"))
            })?;
        if args[2] == "reboot-bootloader" && out.exit_code == 0 && !out.timed_out {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        Ok(out)
    })
    .await?;
    Ok(LifecycleResponseDto {
        ok: true,
        substate: dev.substate_str().to_owned(),
        guard_verdict: None,
        detail: format!("flash_exec succeeded ({} validated steps)", steps.len()),
        artifact_path: None,
    })
}

/// Canonicalized reboot target requested via `lifecycle_op("reboot")`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RebootTarget {
    Normal,
    Bootloader,
    Recovery,
    Fastbootd,
}

impl RebootTarget {
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Normal => "HMOS_ONLINE",
            Self::Bootloader => "FASTBOOT_BOOTLOADER",
            Self::Recovery => "RECOVERY",
            Self::Fastbootd => "FASTBOOTD",
        }
    }
}

/// Parses and validates a reboot target string, rejecting unknown or malformed modes.
pub(crate) fn parse_reboot_target(raw: &str) -> Result<RebootTarget, DeviceManagerError> {
    let lowered = raw.trim().to_ascii_lowercase();
    match lowered.as_str() {
        ""
        | "normal"
        | "os"
        | "system"
        | "reboot"
        | "rebooting_wait"
        | "substate_rebooting_wait"
        | "hmos_online"
        | "substate_hmos_online" => Ok(RebootTarget::Normal),
        "bootloader" | "fastboot" | "fastboot_bootloader" | "substate_fastboot_bootloader" => {
            Ok(RebootTarget::Bootloader)
        }
        "recovery" | "substate_recovery" => Ok(RebootTarget::Recovery),
        "fastbootd" | "substate_fastbootd" => Ok(RebootTarget::Fastbootd),
        _ => Err(DeviceManagerError::InvalidArgument(format!(
            "unsupported reboot target '{raw}'"
        ))),
    }
}

fn output_indicates_hdc_error(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();
    lower.contains("[fail]")
        || lower.contains("executecommand need connect-key")
        || lower.contains("connect server failed")
        || lower.contains("target not found")
        || lower.contains("device not found")
        || lower.contains("permission denied")
        || lower.contains("not found")
        || lower.contains("operation not permitted")
}

/// Dispatches a real reboot on a physical device via `hdc` or `fastboot`, enforcing strict blocks
/// against forbidden fastboot recovery/fastbootd transitions and verifying both primary and fallback
/// exit codes and outputs so failures can NEVER report success.
pub(crate) async fn execute_physical_reboot(
    hdc_bin: &str,
    fastboot_bin: &str,
    dev: &ManagedDevice,
    mode: &str,
) -> Result<String, DeviceManagerError> {
    let target = parse_reboot_target(mode)?;
    let substate = dev.lifecycle.state();
    let serial = dev.identity.serial.as_str();

    if matches!(
        substate,
        DeviceSubstate::SubstateFastbootBootloader | DeviceSubstate::SubstateFastbootd
    ) {
        if matches!(target, RebootTarget::Recovery | RebootTarget::Fastbootd) {
            return Err(DeviceManagerError::InvalidArgument(
                "fastboot reboot recovery/fastbootd is blocked by brick-guard".to_owned(),
            ));
        }
        let fb_arg = match target {
            RebootTarget::Bootloader => "reboot-bootloader",
            RebootTarget::Normal => "reboot",
            RebootTarget::Recovery | RebootTarget::Fastbootd => unreachable!(),
        };
        let out = run_host_cmd_timeout(
            fastboot_bin,
            &["-s", serial, fb_arg],
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("fastboot {fb_arg} failed: {e}")))?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if out.timed_out || out.exit_code != 0 || combined.contains("FAILED (") {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot {fb_arg} failed (rc={} timed_out={}): {}",
                out.exit_code,
                out.timed_out,
                combined.trim()
            )));
        }
        return Ok(format!("dispatched fastboot {fb_arg}"));
    }

    // HarmonyOS / Recovery online -> use `hdc -t <serial> target boot` (or `reboot` shell cmd).
    let target_args: Vec<&str> = match target {
        RebootTarget::Bootloader => vec!["-t", serial, "target", "boot", "-bootloader"],
        RebootTarget::Recovery => vec!["-t", serial, "target", "boot", "-recovery"],
        RebootTarget::Fastbootd => vec!["-t", serial, "target", "boot", "-fastboot"],
        RebootTarget::Normal => vec!["-t", serial, "target", "boot"],
    };
    let primary_err =
        match run_host_cmd_timeout(hdc_bin, &target_args, Duration::from_secs(10)).await {
            Ok(out) => {
                if !out.timed_out
                    && out.exit_code == 0
                    && !output_indicates_hdc_error(&out.stdout, &out.stderr)
                {
                    return Ok(format!("dispatched hdc {}", target_args[2..].join(" ")));
                }
                format!(
                    "rc={} timed_out={} out='{}' err='{}'",
                    out.exit_code,
                    out.timed_out,
                    out.stdout.trim(),
                    out.stderr.trim()
                )
            }
            Err(e) => e.to_string(),
        };

    // Fallback via sentinel shell `reboot`.
    let shell_cmd = match target {
        RebootTarget::Bootloader => "reboot bootloader",
        RebootTarget::Recovery => "reboot recovery",
        RebootTarget::Fastbootd => "reboot fastboot",
        RebootTarget::Normal => "reboot",
    };
    let fallback = dev
        .shell_executor
        .execute(shell_cmd, Duration::from_secs(5))
        .await
        .map_err(|e| {
            DeviceManagerError::Operation(format!(
                "both reboot attempts failed (hdc: {primary_err}; shell: {e})"
            ))
        })?;
    if fallback.timed_out
        || fallback.exit_code != 0
        || output_indicates_hdc_error(&fallback.stdout, &fallback.stderr)
    {
        return Err(DeviceManagerError::Operation(format!(
            "both reboot attempts failed (hdc: {primary_err}; shell: rc={} timed_out={} out='{}' err='{}')",
            fallback.exit_code,
            fallback.timed_out,
            fallback.stdout.trim(),
            fallback.stderr.trim()
        )));
    }
    Ok(format!("dispatched shell '{shell_cmd}'"))
}


/// Runs real adapter power guard on a physical device when the vendor adapter is compiled in.
pub(crate) async fn execute_physical_power_guard(
    dev: &ManagedDevice,
    policy: &PowerGuardPolicy,
) -> Result<PowerGuardReport, AdapterError> {
    dev.adapter.apply_power_guard(&dev.identity, policy).await
}



#[cfg(test)]
mod step_tests {
    use super::*;

    #[tokio::test]
    async fn validated_order_and_deadlines_are_exact_and_drift_stops_execution() {
        let commands = [
            ("flash super demo.img", 600),
            ("reboot-bootloader", 180),
            ("getvar product", 15),
            ("getvar product", 15),
            ("set_active b", 30),
            ("reboot-bootloader", 180),
            ("getvar product", 15),
            ("getvar product", 15),
            ("reboot", 180),
        ];
        let steps: Vec<_> = commands
            .iter()
            .map(|(cmd, timeout)| ValidatedFlashStep {
                argv: format!("fastboot -s DEMO {cmd}")
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect(),
                description: String::new(),
                requires_post_reboot_sync: *cmd == "reboot-bootloader",
                timeout_secs: *timeout,
            })
            .collect();
        assert!(check_steps(&steps, "OTHER").is_err());
        check_steps(&steps, "DEMO").unwrap();
        for drift in [false, true] {
            let mut seen = Vec::new();
            let result = run_steps(&steps, "demo", |args, timeout| {
                seen.push((args.to_vec(), timeout.as_secs()));
                std::future::ready(Ok(crate::live_collector::HostCmdOutput {
                    exit_code: 0,
                    timed_out: false,
                    stdout: String::new(),
                    stderr: if drift && seen.len() == 4 {
                        "product: other"
                    } else {
                        "product: demo"
                    }
                    .into(),
                }))
            })
            .await;
            assert_eq!(result.is_err(), drift);
            assert_eq!(
                seen,
                steps
                    .iter()
                    .take(if drift { 4 } else { steps.len() })
                    .map(|s| (s.argv[1..].to_vec(), s.timeout_secs))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[tokio::test]
    async fn physical_reboot_fails_closed_when_primary_and_fallback_fail_and_enters_rebooting_wait_on_success()
     {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::Arc;
        use uniodeck_core::{LeaseGateConfig, TokenConfig};

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-lifecycle-reboot");
        std::fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("reboot_exec_")
            .tempdir_in(&base)
            .unwrap();

        let make_script = |name: &str, body: &str| {
            let p = dir.path().join(name);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&p)
                .unwrap();
            writeln!(f, "#!/bin/sh\n{body}").unwrap();
            p
        };

        // Case 1: Both primary (`hdc target boot` returns rc=0 with `[Fail]`) and fallback (`shell reboot` rc=1) fail.
        let fail_hdc = make_script(
            "fail_hdc.sh",
            r#"
if [ "$3" = "target" ]; then
  printf '[Fail]ExecuteCommand need connect-key\n'
  exit 0
fi
cmd="$4"
tok=$(printf '%s' "$cmd" | sed -n "s/.*__UNIODECK_EXIT_%s_%d__.*' '\([0-9a-fA-F]*\)'.*/\1/p")
printf 'reboot: Permission denied\n'
if [ -n "$tok" ]; then
  printf '\n__UNIODECK_EXIT_%s_1__\n' "$tok"
fi
exit 0
"#,
        );

        let tokens = TokenConfig::new("h".repeat(64), "a".repeat(64));
        let mut mgr = crate::device_manager::DeviceManager::new_live_dev(
            dir.path().join("state_fail"),
            tokens.clone(),
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr.set_tool_bins_for_test(fail_hdc.to_str().unwrap(), "/nonexistent-fastboot");
        let dev = mgr
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: "MOCKRBT-FAIL".to_owned(),
                serial: "MOCKRBT-FAIL".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        let err = mgr
            .execute_lifecycle(
                "MOCKRBT-FAIL",
                "reboot",
                &serde_json::json!({ "target": "FASTBOOT_BOOTLOADER" }),
                true,
            )
            .await
            .expect_err("reboot must never report ok=true when primary and fallback both fail");
        assert!(
            err.to_string().contains("both reboot attempts failed"),
            "{err}"
        );
        assert_eq!(dev.lifecycle.state(), DeviceSubstate::SubstateHmosOnline);

        // Case 2: Primary fails, fallback shell succeeds -> enters REBOOTING_WAIT (unconfirmed target), NEVER lies as FASTBOOT_BOOTLOADER.
        let fallback_ok_hdc = make_script(
            "fallback_ok_hdc.sh",
            r#"
if [ "$3" = "target" ]; then
  printf '[Fail]Target not found\n' >&2
  exit 1
fi
cmd="$4"
tok=$(printf '%s' "$cmd" | sed -n "s/.*__UNIODECK_EXIT_%s_%d__.*' '\([0-9a-fA-F]*\)'.*/\1/p")
if [ -n "$tok" ]; then
  printf '\n__UNIODECK_EXIT_%s_0__\n' "$tok"
fi
exit 0
"#,
        );
        let mut mgr_ok = crate::device_manager::DeviceManager::new_live_dev(
            dir.path().join("state_ok"),
            tokens,
            Arc::new(uniodeck_adapters::StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
            None,
        )
        .unwrap();
        mgr_ok.set_tool_bins_for_test(fallback_ok_hdc.to_str().unwrap(), "/nonexistent-fastboot");
        let dev_ok = mgr_ok
            .register_device(uniodeck_adapters::DeviceIdentity {
                device_id: "MOCKRBT-OK".to_owned(),
                serial: "MOCKRBT-OK".to_owned(),
                product: Some("generic-ohos".to_owned()),
                ..uniodeck_adapters::DeviceIdentity::default()
            })
            .await
            .unwrap();

        let resp = mgr_ok
            .execute_lifecycle(
                "MOCKRBT-OK",
                "reboot",
                &serde_json::json!({ "target": "FASTBOOT_BOOTLOADER" }),
                true,
            )
            .await
            .expect("fallback reboot succeeds");
        assert!(resp.ok);
        assert_eq!(resp.substate, "REBOOTING_WAIT");
        assert_eq!(
            dev_ok.lifecycle.state(),
            DeviceSubstate::SubstateRebootingWait
        );
        assert!(resp.detail.contains("FASTBOOT_BOOTLOADER"));
        assert!(resp.detail.contains("unconfirmed"));

        // Case 3: Illegal starting state (OFFLINE) must reject reboot instead of swallowing FSM error.
        dev_ok
            .lifecycle
            .transition(DeviceSubstate::SubstateOffline, "detached")
            .unwrap();
        let offline_err = mgr_ok
            .execute_lifecycle(
                "MOCKRBT-OK",
                "reboot",
                &serde_json::json!({ "target": "normal" }),
                true,
            )
            .await
            .expect_err("offline device must reject reboot");
        assert!(
            offline_err.to_string().contains("illegal")
                || offline_err.to_string().contains("OFFLINE"),
            "{offline_err}"
        );
    }
}
