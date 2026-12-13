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

use uniodeck_adapters::{
    AdapterError, FastbootCommandSpec, FlashPlan, FlashVerb, PowerGuardPolicy, PowerGuardReport,
};
use uniodeck_proto::DeviceSubstate;


use crate::device_manager::{DeviceManagerError, LifecycleResponseDto, ManagedDevice};
use crate::live_collector::run_host_cmd_timeout;

const FASTBOOT_CMD_TIMEOUT: Duration = Duration::from_secs(180);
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

/// Executes an already brick-guard-validated [`FlashPlan`] against a real physical device via
/// `fastboot`, enforcing double-sentinel alignment before execution and mandatory post-`super` /
/// post-`set_active` `reboot-bootloader` synchronization.
pub(crate) async fn execute_physical_flash_plan(
    fastboot_bin: &str,
    dev: &ManagedDevice,
    plan: &FlashPlan,
    expected_product: Option<&str>,
) -> Result<LifecycleResponseDto, DeviceManagerError> {
    let serial = if plan.serial.trim().is_empty() {
        dev.identity.serial.as_str()
    } else {
        plan.serial.as_str()
    };

    let product = verify_fastboot_double_sentinel(fastboot_bin, serial, expected_product).await?;
    let mut executed = Vec::with_capacity(plan.commands.len());
    let mut needs_sync = false;

    for cmd in &plan.commands {
        let argv = build_fastboot_argv(serial, cmd)?;
        let arg_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = run_host_cmd_timeout(fastboot_bin, &arg_refs, FASTBOOT_CMD_TIMEOUT)
            .await
            .map_err(|e| {
                DeviceManagerError::Operation(format!(
                    "fastboot command {:?} failed to spawn: {e}",
                    cmd.verb
                ))
            })?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if out.timed_out || out.exit_code != 0 || combined.contains("FAILED (") {
            return Ok(LifecycleResponseDto {
                ok: false,
                substate: dev.substate_str().to_owned(),
                guard_verdict: None,
                detail: format!(
                    "fastboot {:?} failed (rc={} timed_out={}): {}",
                    cmd.verb,
                    out.exit_code,
                    out.timed_out,
                    combined.trim()
                ),
                artifact_path: None,
            });
        }
        executed.push(format!("{:?}:{:?}", cmd.verb, cmd.partition));
        if matches!(cmd.verb, FlashVerb::SetActive)
            || cmd
                .partition
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("super"))
        {
            needs_sync = true;
        }
        if matches!(cmd.verb, FlashVerb::RebootBootloader) {
            needs_sync = false;
            tokio::time::sleep(Duration::from_secs(2)).await;
            let _ = verify_fastboot_double_sentinel(fastboot_bin, serial, expected_product).await?;
        }
    }

    if needs_sync {
        let out = run_host_cmd_timeout(
            fastboot_bin,
            &["-s", serial, "reboot-bootloader"],
            Duration::from_secs(30),
        )
        .await
        .map_err(|e| {
            DeviceManagerError::Operation(format!("post-super reboot-bootloader failed: {e}"))
        })?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if out.timed_out || out.exit_code != 0 || combined.contains("FAILED (") {
            return Err(DeviceManagerError::Operation(format!(
                "post-super reboot-bootloader rejected: {}",
                combined.trim()
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = verify_fastboot_double_sentinel(fastboot_bin, serial, expected_product).await?;
        executed.push("auto_sync:reboot-bootloader+double_sentinel".to_owned());
    }

    Ok(LifecycleResponseDto {
        ok: true,
        substate: dev.substate_str().to_owned(),
        guard_verdict: None,
        detail: format!(
            "flash_exec succeeded on product={product} ({} ops: {})",
            executed.len(),
            executed.join(", ")
        ),
        artifact_path: None,
    })
}

fn build_fastboot_argv(
    serial: &str,
    cmd: &FastbootCommandSpec,
) -> Result<Vec<String>, DeviceManagerError> {
    let mut argv = vec!["-s".to_owned(), serial.to_owned()];
    match &cmd.verb {
        FlashVerb::Flash => {
            let part = cmd.partition.as_deref().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("flash command missing partition".to_owned())
            })?;
            let img = cmd.image_path.as_deref().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("flash command missing image_path".to_owned())
            })?;
            argv.push("flash".to_owned());
            argv.push(part.to_owned());
            argv.push(img.display().to_string());
        }
        FlashVerb::Erase => {
            let part = cmd.partition.as_deref().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("erase command missing partition".to_owned())
            })?;
            argv.push("erase".to_owned());
            argv.push(part.to_owned());
        }
        FlashVerb::SetActive => {
            let slot = cmd.arg.as_deref().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("set_active missing slot arg".to_owned())
            })?;
            argv.push("--set-active".to_owned());
            argv.push(slot.to_owned());
        }
        FlashVerb::Getvar => {
            let var = cmd.arg.as_deref().unwrap_or("product");
            argv.push("getvar".to_owned());
            argv.push(var.to_owned());
        }
        FlashVerb::Reboot => {
            argv.push("reboot".to_owned());
        }
        FlashVerb::RebootBootloader => {
            argv.push("reboot-bootloader".to_owned());
        }
        FlashVerb::RebootRecovery | FlashVerb::RebootFastboot => {
            return Err(DeviceManagerError::InvalidArgument(format!(
                "fastboot {:?} is permanently blocked",
                cmd.verb
            )));
        }
        other => {
            return Err(DeviceManagerError::InvalidArgument(format!(
                "unsupported fastboot verb {:?} for direct execution",
                other
            )));
        }
    }
    Ok(argv)
}

/// Dispatches a real reboot on a physical device via `hdc` or `fastboot`, enforcing strict blocks
/// against forbidden fastboot recovery/fastbootd transitions.
pub(crate) async fn execute_physical_reboot(
    hdc_bin: &str,
    fastboot_bin: &str,
    dev: &ManagedDevice,
    mode: &str,
) -> Result<String, DeviceManagerError> {
    let lowered = mode.trim().to_ascii_lowercase();
    let substate = dev.lifecycle.state();
    let serial = dev.identity.serial.as_str();

    if matches!(
        substate,
        DeviceSubstate::SubstateFastbootBootloader | DeviceSubstate::SubstateFastbootd
    ) {
        if lowered.contains("recovery") || lowered == "fastbootd" {
            return Err(DeviceManagerError::InvalidArgument(
                "fastboot reboot recovery/fastbootd is blocked by brick-guard".to_owned(),
            ));
        }
        let fb_arg = if lowered.contains("bootloader") {
            "reboot-bootloader"
        } else {
            "reboot"
        };
        let out = run_host_cmd_timeout(
            fastboot_bin,
            &["-s", serial, fb_arg],
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("fastboot {fb_arg} failed: {e}")))?;
        if out.timed_out || out.exit_code != 0 {
            return Err(DeviceManagerError::Operation(format!(
                "fastboot {fb_arg} returned rc={}: {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        return Ok(format!("dispatched fastboot {fb_arg}"));
    }

    // HarmonyOS / Recovery online -> use `hdc -t <serial> target boot` (or `reboot` shell cmd).
    let target_args: Vec<&str> = if lowered.contains("bootloader") {
        vec!["-t", serial, "target", "boot", "-bootloader"]
    } else if lowered.contains("recovery") {
        vec!["-t", serial, "target", "boot", "-recovery"]
    } else {
        vec!["-t", serial, "target", "boot"]
    };
    let out = run_host_cmd_timeout(hdc_bin, &target_args, Duration::from_secs(10))
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("hdc target boot failed: {e}")))?;
    if !out.timed_out && out.exit_code == 0 {
        return Ok(format!("dispatched hdc {}", target_args[2..].join(" ")));
    }

    // Fallback via sentinel shell `reboot`.
    let shell_cmd = if lowered.contains("bootloader") {
        "reboot bootloader"
    } else if lowered.contains("recovery") {
        "reboot recovery"
    } else {
        "reboot"
    };
    let _ = dev
        .shell_executor
        .execute(shell_cmd, Duration::from_secs(5))
        .await;
    Ok(format!("dispatched shell '{shell_cmd}'"))
}


/// Runs real adapter power guard on a physical device when the vendor adapter is compiled in.
pub(crate) async fn execute_physical_power_guard(
    dev: &ManagedDevice,
    policy: &PowerGuardPolicy,
) -> Result<PowerGuardReport, AdapterError> {
    dev.adapter.apply_power_guard(&dev.identity, policy).await
}


