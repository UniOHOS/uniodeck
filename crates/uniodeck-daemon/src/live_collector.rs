//! Live physical OpenHarmony / HarmonyOS device collectors (`hdc`, `fastboot`, read-only sysfs,
//! `hidumper`, `snapshot_display`, `uitest dumpLayout`, `hilog`, and `faultlogger`).
//!
//! Strictly 100% generic OpenHarmony / Linux interfaces with zero vendor-specific keywords so both
//! private monorepo builds and `--no-default-features` open-source exports remain clean.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use uniodeck_core::{Redactor, is_forbidden_path};
use uniodeck_proto::{
    DPMS_PRIMARY_ON, DPMS_SECONDARY_ON, DisplayId, LogLevel, LogSource, MAX_BRIGHTNESS_PRIMARY,
    TelemetrySnapshot,
};
use uniodeck_transport::sentinel_shell::validate_hdc_serial;
use uuid::Uuid;

use crate::device_manager::{
    DeviceManagerError, DeviceShellExecutor, PrivacyStateDto, tighten_existing_file_0600,
};

/// Default timeout for quick host-side device discovery commands (`hdc list targets`, `fastboot devices`).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(2_500);
/// Default timeout for compound device-side telemetry/privacy read-only queries.
pub const DEFAULT_TELEMETRY_TIMEOUT: Duration = Duration::from_secs(8);
/// Default timeout for device screenshot capture or `uitest dumpLayout`.
pub const DEFAULT_CAPTURE_TIMEOUT: Duration = Duration::from_secs(12);
/// Default timeout for `hdc file recv` pull of captures or layout JSON.
pub const DEFAULT_FILE_RECV_TIMEOUT: Duration = Duration::from_secs(12);
/// Maximum lines fetched per source in a single live `logs_query` pull.
pub const MAX_LIVE_LOG_LINES_PER_SOURCE: usize = 400;
/// Default entry cap for `GET /api/v1/devices/{id}/faultlogs`.
pub const DEFAULT_FAULTLOG_LIST_LIMIT: usize = 50;
/// Maximum entry cap for `GET /api/v1/devices/{id}/faultlogs`.
pub const MAX_FAULTLOG_LIST_LIMIT: usize = 200;
/// Hard per-file read truncation cap for `GET /api/v1/devices/{id}/faultlogs/{filename}` (`256 KiB`).
pub const MAX_FAULTLOG_CONTENT_BYTES: usize = 256 * 1024;
/// Hard per-file read truncation cap for `GET /api/v1/devices/{id}/pstore` (`128 KiB`).
pub const MAX_PSTORE_FILE_BYTES: usize = 128 * 1024;
/// Supported HarmonyOS FaultLogger filename prefixes.
pub const FAULTLOG_ALLOWED_PREFIXES: &[&str] =
    &["cppcrash", "jscrash", "appfreeze", "sysfreeze", "sanitizer"];

/// Host subprocess output with timeout indicator.
#[derive(Debug, Clone)]
pub struct HostCmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

#[cfg(unix)]
struct ProcessGroupGuard {
    pgid: Option<libc::pid_t>,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    const fn new(pgid: Option<libc::pid_t>) -> Self {
        Self { pgid }
    }

    fn kill_group(&mut self) {
        if let Some(pgid) = self.pgid.take()
            && pgid > 0
        {
            // SAFETY: `pgid` was isolated via `setpgid(0, 0)` in our spawned child before exec.
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// Runs a host subprocess (`hdc`, `fastboot`, `ffmpeg`) with `Stdio::null()` stdin, strict wall
/// timeout, and Unix process-group (`setpgid`/`killpg`) cleanup preventing zombie or orphan children.
pub(crate) async fn run_host_cmd_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<HostCmdOutput, DeviceManagerError> {
    if program.is_empty() || program.starts_with('-') || program.chars().any(char::is_control) {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "invalid host binary path '{program}'"
        )));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates child + descendants into PGID.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| DeviceManagerError::Operation(format!("spawn '{program}': {e}")))?;

    #[cfg(unix)]
    let mut pg_guard = ProcessGroupGuard::new(
        child
            .id()
            .and_then(|id| libc::pid_t::try_from(id).ok())
            .filter(|&pid| pid > 0),
    );

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();

    let io_fut = async {
        let stdout_fut = async {
            let mut buf = Vec::new();
            if let Some(mut out) = child_stdout.take() {
                out.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let stderr_fut = async {
            let mut buf = Vec::new();
            if let Some(mut err) = child_stderr.take() {
                err.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let (out_res, err_res) = tokio::join!(stdout_fut, stderr_fut);
        let stdout_bytes = out_res?;
        let stderr_bytes = err_res?;
        let status = child.wait().await?;
        Ok::<(i32, Vec<u8>, Vec<u8>), std::io::Error>((
            status.code().unwrap_or(-1),
            stdout_bytes,
            stderr_bytes,
        ))
    };

    match tokio::time::timeout(timeout, io_fut).await {
        Ok(Ok((exit_code, stdout_bytes, stderr_bytes))) => {
            #[cfg(unix)]
            pg_guard.disarm();
            Ok(HostCmdOutput {
                exit_code,
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                timed_out: false,
            })
        }
        Ok(Err(err)) => {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(DeviceManagerError::Operation(format!(
                "host cmd '{program}' I/O error: {err}"
            )))
        }
        Err(_) => {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = child.wait().await;
            Ok(HostCmdOutput {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("'{program}' timed out after {} ms", timeout.as_millis()),
                timed_out: true,
            })
        }
    }
}

/// Discovered USB serial rescue node (read-only sysfs probe; never opens or writes `/dev/ttyACM*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage1SerialNode {
    pub dev_path: PathBuf,
    pub usb_vid: Option<u16>,
    pub usb_pid: Option<u16>,
}

/// Discovered Fastboot device entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastbootTarget {
    pub serial: String,
    pub is_fastbootd: bool,
}

/// Parses `hdc list targets` output, filtering `[Empty]` and validating serials.
#[must_use]
pub fn parse_hdc_targets_output(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("[empty]")
            || trimmed.starts_with('[')
            || trimmed.contains("Fail")
            || trimmed.contains("Error")
        {
            continue;
        }
        // Take first whitespace token in case `-v` style columns appear.
        let candidate = trimmed.split_whitespace().next().unwrap_or("");
        if validate_hdc_serial(candidate).is_ok() && !out.iter().any(|s| s == candidate) {
            out.push(candidate.to_owned());
        }
    }
    out
}

/// Parses `fastboot devices` output (`<serial>\tfastboot` or `<serial>\tfastbootd`).
#[must_use]
pub fn parse_fastboot_devices_output(raw: &str) -> Vec<FastbootTarget> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(mode) = parts.next() else {
            continue;
        };
        if !mode.to_ascii_lowercase().starts_with("fastboot") {
            continue;
        }
        if validate_hdc_serial(serial).is_ok()
            && !out.iter().any(|t: &FastbootTarget| t.serial == serial)
        {
            out.push(FastbootTarget {
                serial: serial.to_owned(),
                is_fastbootd: mode.eq_ignore_ascii_case("fastbootd"),
            });
        }
    }
    out
}

/// Probes online OpenHarmony devices via `hdc list targets`.
pub(crate) async fn probe_hdc_targets(hdc_bin: &str) -> Vec<String> {
    match run_host_cmd_timeout(hdc_bin, &["list", "targets"], DEFAULT_PROBE_TIMEOUT).await {
        Ok(out) if !out.timed_out && out.exit_code == 0 => parse_hdc_targets_output(&out.stdout),
        _ => Vec::new(),
    }
}

/// Probes Fastboot devices via `fastboot devices`.
pub(crate) async fn probe_fastboot_targets(fastboot_bin: &str) -> Vec<FastbootTarget> {
    match run_host_cmd_timeout(fastboot_bin, &["devices"], DEFAULT_PROBE_TIMEOUT).await {
        Ok(out) if !out.timed_out && out.exit_code == 0 => {
            parse_fastboot_devices_output(&out.stdout)
        }
        _ => Vec::new(),
    }
}

/// Strictly read-only scan of Linux `/dev/ttyACM*` nodes and their USB VID/PID from `/sys/class/tty`.
/// Never opens `/dev/ttyACM*` or transmits any serial bytes.
#[must_use]
pub(crate) fn probe_stage1_serial_nodes_readonly() -> Vec<Stage1SerialNode> {
    let mut nodes = Vec::new();
    let Ok(entries) = fs::read_dir("/dev") else {
        return nodes;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("ttyACM") {
            continue;
        }
        let sys_usb = PathBuf::from("/sys/class/tty")
            .join(name_str)
            .join("device")
            .join("..");
        let usb_vid = fs::read_to_string(sys_usb.join("idVendor"))
            .ok()
            .and_then(|s| u16::from_str_radix(s.trim(), 16).ok());
        let usb_pid = fs::read_to_string(sys_usb.join("idProduct"))
            .ok()
            .and_then(|s| u16::from_str_radix(s.trim(), 16).ok());
        nodes.push(Stage1SerialNode {
            dev_path: PathBuf::from("/dev").join(name_str),
            usb_vid,
            usb_pid,
        });
    }
    nodes.sort_by(|a, b| a.dev_path.cmp(&b.dev_path));
    nodes
}

/// Probed identity fields read via read-only `param get` and `getenforce`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbedDeviceIdentity {
    pub product: Option<String>,
    pub name: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub selinux_mode: Option<String>,
}

/// Parses key=value output produced by the read-only identity probe command.
#[must_use]
pub fn parse_identity_probe_output(raw: &str) -> ProbedDeviceIdentity {
    let mut id = ProbedDeviceIdentity::default();
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() || val.contains("Get parameter") || val.contains("fail!") {
            continue;
        }
        match k.trim() {
            "PRODUCT" => id.product = Some(val.to_owned()),
            "NAME" => id.name = Some(val.to_owned()),
            "MODEL" => id.model = Some(val.to_owned()),
            "OSVER" => id.os_version = Some(val.to_owned()),
            "SELINUX" => id.selinux_mode = Some(val.to_owned()),
            _ => {}
        }
    }
    id
}

/// Executes a single read-only compound `param get` + `getenforce` probe via `hdc shell`.
pub(crate) async fn probe_device_identity_via_hdc(
    shell: &DeviceShellExecutor,
) -> Result<ProbedDeviceIdentity, DeviceManagerError> {
    let cmd = concat!(
        "echo PRODUCT=$(param get const.build.product 2>/dev/null); ",
        "echo NAME=$(param get const.product.name 2>/dev/null); ",
        "echo MODEL=$(param get const.product.model 2>/dev/null); ",
        "echo OSVER=$(param get const.ohos.fullname 2>/dev/null); ",
        "echo SELINUX=$(getenforce 2>/dev/null)"
    );
    let out = shell
        .execute(cmd, DEFAULT_TELEMETRY_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("identity probe failed: {e}")))?;
    Ok(parse_identity_probe_output(&out.stdout))
}

/// Combined real hardware telemetry, privacy/lockscreen state, SELinux mode, and crash count.
#[derive(Debug, Clone)]
pub struct LiveDeviceSnapshot {
    pub telemetry: TelemetrySnapshot,
    pub privacy: PrivacyStateDto,
    pub selinux_mode: Option<String>,
    pub crash_count: Option<u64>,
    pub avc_count: Option<u64>,
    pub kmsg_pstore_available: Option<bool>,
}

/// Normalizes a panel backlight reading from `0..=max_brightness` into the protocol's
/// `0..=MAX_BRIGHTNESS_PRIMARY` (`0..=4095`) range, strictly preserving `0 -> 0`.
#[must_use]
pub fn normalize_backlight_u16(raw: u32, max_brightness: Option<u32>) -> u16 {
    if raw == 0 {
        return 0;
    }
    let max_b = max_brightness.unwrap_or(u32::from(MAX_BRIGHTNESS_PRIMARY));
    if max_b == 0 || max_b <= u32::from(MAX_BRIGHTNESS_PRIMARY) {
        return u16::try_from(raw.min(u32::from(MAX_BRIGHTNESS_PRIMARY)))
            .unwrap_or(MAX_BRIGHTNESS_PRIMARY);
    }
    let scaled = (u64::from(raw) * u64::from(MAX_BRIGHTNESS_PRIMARY)) / u64::from(max_b);
    u16::try_from(scaled.clamp(1, u64::from(MAX_BRIGHTNESS_PRIMARY)))
        .unwrap_or(MAX_BRIGHTNESS_PRIMARY)
}

fn parse_kv_pairs(line: &str) -> BTreeMap<&str, &str> {
    let mut map = BTreeMap::new();
    for tok in line.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            map.insert(k, v);
        }
    }
    map
}

/// Parses the structured read-only telemetry + DPMS + ScreenlockService + WMS output from a
/// real OpenHarmony / HarmonyOS device.
#[must_use]
pub fn parse_live_telemetry_and_privacy(raw: &str, now_ms: u64) -> LiveDeviceSnapshot {
    let mut telemetry = TelemetrySnapshot::default();
    let mut selinux_mode: Option<String> = None;
    let mut crash_count: Option<u64> = None;
    let mut avc_count: Option<u64> = None;
    let mut kmsg_pstore_available: Option<bool> = None;

    let mut battery_seen = false;
    let mut usb_pd_seen = false;
    let mut actual_bri: Option<u32> = None;
    let mut req_bri: Option<u32> = None;
    let mut max_bri: Option<u32> = None;

    let mut dpms_primary_state: Option<i32> = None;
    let mut dpms_secondary_state: Option<i32> = None;

    let mut screen_locked = false;
    let mut device_locked = false;
    let mut flag_secure = false;
    let mut password_focused = false;
    let mut focus_win_id: Option<String> = None;
    let mut window_names: BTreeMap<String, (String, u32)> = BTreeMap::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("PS ") {
            let kv = parse_kv_pairs(rest);
            let ptype = kv.get("type").copied().unwrap_or("").to_ascii_lowercase();
            let pname = kv.get("name").copied().unwrap_or("").to_ascii_lowercase();
            if !battery_seen && (ptype == "battery" || pname == "battery") {
                battery_seen = true;
                if let Some(cap) = kv.get("cap").and_then(|v| v.parse::<u8>().ok()) {
                    telemetry.soc_pct = cap.min(100);
                }
                if let Some(uv) = kv.get("uV").and_then(|v| v.parse::<i64>().ok()) {
                    let mv = if uv > 100_000 { uv / 1000 } else { uv };
                    telemetry.battery_mv = u32::try_from(mv.max(0)).unwrap_or(0);
                }
                if let Some(ua) = kv.get("uA").and_then(|v| v.parse::<i32>().ok()) {
                    telemetry.current_ua = ua;
                }
                if let Some(temp) = kv.get("temp").and_then(|v| v.parse::<i16>().ok()) {
                    telemetry.temp_decidegc = temp;
                }
            } else if !usb_pd_seen && (ptype.contains("usb") || pname == "usb") {
                usb_pd_seen = true;
                if let Some(uv) = kv.get("uV").and_then(|v| v.parse::<i64>().ok()) {
                    let mv = if uv > 100_000 { uv / 1000 } else { uv };
                    telemetry.pd_mv = u32::try_from(mv.max(0)).unwrap_or(0);
                }
                if let Some(ua) = kv.get("uA").and_then(|v| v.parse::<i64>().ok()) {
                    let ma = (ua.abs()) / 1000;
                    telemetry.pd_ma = u32::try_from(ma).unwrap_or(0);
                }
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("BL ") {
            let kv = parse_kv_pairs(rest);
            if actual_bri.is_none() {
                req_bri = kv.get("bri").and_then(|v| v.parse::<u32>().ok());
                actual_bri = kv.get("act").and_then(|v| v.parse::<u32>().ok());
                max_bri = kv.get("max").and_then(|v| v.parse::<u32>().ok());
            }
            continue;
        }

        if let Some(v) = trimmed.strip_prefix("SELINUX=") {
            let val = v.trim();
            if !val.is_empty() {
                selinux_mode = Some(val.to_owned());
            }
            continue;
        }

        if let Some(v) = trimmed.strip_prefix("CRASH_COUNT=") {
            if let Ok(cnt) = v.trim().parse::<u64>() {
                crash_count = Some(cnt);
            }
            continue;
        }

        if let Some(v) = trimmed.strip_prefix("AVC_COUNT=") {
            if let Ok(cnt) = v.trim().parse::<u64>() {
                avc_count = Some(cnt);
            }
            continue;
        }

        if let Some(v) = trimmed.strip_prefix("KMSG_OK=") {
            let val = v.trim();
            if val == "1" || val.eq_ignore_ascii_case("true") {
                kmsg_pstore_available = Some(true);
            } else if val == "0" || val.eq_ignore_ascii_case("false") {
                kmsg_pstore_available = Some(false);
            }
            continue;
        }

        // `Display Id=0 State=0 Discount=1.000000 Brightness=19`
        if trimmed.contains("Display Id=") && trimmed.contains("State=") {
            let kv = parse_kv_pairs(trimmed);
            let id = kv.get("Id").and_then(|v| v.parse::<u8>().ok());
            let state = kv.get("State").and_then(|v| v.parse::<i32>().ok());
            if let (Some(0), Some(s)) = (id, state) {
                dpms_primary_state = Some(s);
            } else if let (Some(1), Some(s)) = (id, state) {
                dpms_secondary_state = Some(s);
            }
            continue;
        }

        // `hidumper -s 3704 -a "-all"`: `* screenLocked  true  100` / `* deviceLocked  true`
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("screenlocked") && lower.contains("true") {
            screen_locked = true;
            continue;
        }
        if lower.contains("devicelocked") && lower.contains("true") {
            device_locked = true;
            continue;
        }

        // `hidumper -s 4606 -a "-a"` Focus window line
        if let Some(rest) = trimmed.strip_prefix("Focus window:") {
            let wid = rest.trim();
            if !wid.is_empty() {
                focus_win_id = Some(wid.to_owned());
            }
            continue;
        }

        // WMS window table row: `WindowName DisplayId Pid WinId Type Mode Flag ZOrd ...`
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 7
            && cols[0] != "WindowName"
            && cols[1].parse::<u32>().is_ok()
            && cols[2].parse::<u32>().is_ok()
            && cols[3].parse::<u32>().is_ok()
        {
            let wname = cols[0].to_owned();
            let wid = cols[3].to_owned();
            let flag = cols[6].parse::<u32>().unwrap_or(0);
            window_names.insert(wid, (wname, flag));
        }
    }

    // Backlight brightness: prefer `actual_brightness`, fallback to `brightness`.
    let eff_bri = actual_bri.or(req_bri).unwrap_or(0);
    telemetry.brightness_primary = normalize_backlight_u16(eff_bri, max_bri);

    // DPMS primary state: authoritative `Display Id=0 State` (`State == 0` => OFF);
    // fall back to `eff_bri > 0` only when `hidumper -s 3308` did not report State.
    let primary_on = match dpms_primary_state {
        Some(0) => false,
        Some(_) => eff_bri > 0 || req_bri.unwrap_or(0) > 0,
        None => eff_bri > 0,
    };
    let secondary_on = matches!(dpms_secondary_state, Some(s) if s != 0);
    telemetry.dpms_flags = (if primary_on { DPMS_PRIMARY_ON } else { 0 })
        | (if secondary_on { DPMS_SECONDARY_ON } else { 0 });

    // Inspect focused window for Lockscreen / Password / Privacy / FLAG_SECURE.
    let mut lockscreen_active = screen_locked || device_locked;
    if let Some(ref fwid) = focus_win_id
        && let Some((wname, flag)) = window_names.get(fwid)
    {
        let wl = wname.to_ascii_lowercase();
        if wl.contains("screenlock") || wl.contains("keyguard") {
            lockscreen_active = true;
        }
        if wl.contains("password") || wl.contains("authwidget") || wl.contains("pininput") {
            password_focused = true;
        }
        // OHOS WindowFlag privacy/security bit (bit 1 = WINDOW_FLAG_IS_PRIVACY_MODE / secure)
        if (flag & 0x02) != 0 || wl.contains("secure") {
            flag_secure = true;
        }
    }

    let blanked = lockscreen_active || flag_secure || password_focused;
    let reason = if lockscreen_active {
        Some("lockscreen_active".to_owned())
    } else if password_focused {
        Some("password_input_focused".to_owned())
    } else if flag_secure {
        Some("flag_secure_window".to_owned())
    } else {
        None
    };

    let privacy = PrivacyStateDto {
        blanked,
        flag_secure,
        lockscreen_active,
        password_input_focused: password_focused,
        reason,
        updated_at_ms: now_ms,
    };

    LiveDeviceSnapshot {
        telemetry,
        privacy,
        selinux_mode,
        crash_count,
        avc_count,
        kmsg_pstore_available,
    }
}

/// Collects real hardware telemetry, DPMS state, lockscreen/privacy state, SELinux mode, and
/// faultlogger crash count in a single non-destructive read-only shell invocation.
pub(crate) async fn collect_live_telemetry_and_privacy(
    shell: &DeviceShellExecutor,
    now_ms: u64,
) -> Result<LiveDeviceSnapshot, DeviceManagerError> {
    let cmd = concat!(
        "for d in /sys/class/power_supply/*; do ",
        "[ -d \"$d\" ] || continue; ",
        "echo \"PS name=$(basename \"$d\") type=$(cat \"$d/type\" 2>/dev/null) ",
        "cap=$(cat \"$d/capacity\" 2>/dev/null) ",
        "uV=$(cat \"$d/voltage_now\" 2>/dev/null) ",
        "uA=$(cat \"$d/current_now\" 2>/dev/null) ",
        "temp=$(cat \"$d/temp\" 2>/dev/null)\"; ",
        "done; ",
        "for b in /sys/class/backlight/*; do ",
        "[ -d \"$b\" ] || continue; ",
        "echo \"BL name=$(basename \"$b\") bri=$(cat \"$b/brightness\" 2>/dev/null) ",
        "act=$(cat \"$b/actual_brightness\" 2>/dev/null) ",
        "max=$(cat \"$b/max_brightness\" 2>/dev/null)\"; ",
        "done; ",
        "echo \"SELINUX=$(getenforce 2>/dev/null)\"; ",
        "echo \"CRASH_COUNT=$(ls -1 /data/log/faultlog/faultlogger 2>/dev/null | grep -cE '^(cppcrash|jscrash|appfreeze|sysfreeze)-' || true)\"; ",
        "echo \"AVC_COUNT=$(hilog -x -t kmsg 2>/dev/null | grep -ci 'avc:' || true)\"; ",
        "if [ -r /dev/kmsg ] || hilog -x -t kmsg >/dev/null 2>&1; then echo \"KMSG_OK=1\"; else echo \"KMSG_OK=0\"; fi; ",
        "hidumper -s 3308 -a \"-a\" 2>/dev/null | grep -E 'Display Id='; ",
        "hidumper -s 3704 -a \"-all\" 2>/dev/null | grep -iE 'screenLocked|deviceLocked'; ",
        "hidumper -s 4606 -a \"-a\" 2>/dev/null | grep -E 'Focus window:|SCB|^[A-Za-z0-9_.-]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+' | head -n 40"
    );

    let out = shell
        .execute(cmd, DEFAULT_TELEMETRY_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("telemetry probe failed: {e}")))?;
    if out.timed_out {
        return Err(DeviceManagerError::Operation(
            "device telemetry probe timed out".to_owned(),
        ));
    }
    Ok(parse_live_telemetry_and_privacy(&out.stdout, now_ms))
}

/// Parses exact `(width, height)` from a PNG IHDR or JPEG SOF header without external crates.
#[must_use]
pub fn parse_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + 4-byte length + "IHDR" + 4-byte big-endian width + 4-byte height
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() >= 24 && &bytes[0..8] == PNG_SIG && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }

    // JPEG: SOI (FF D8), scan markers for SOF0..SOF3 / SOF5..SOF7 / SOF9..SOF11 / SOF13..SOF15
    if bytes.len() >= 11 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 4 < bytes.len() {
            if bytes[i] != 0xFF {
                i += 1;
                continue;
            }
            while i < bytes.len() && bytes[i] == 0xFF {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let marker = bytes[i];
            i += 1;
            if matches!(marker, 0xD8 | 0xD9 | 0x01 | 0xD0..=0xD7) {
                continue;
            }
            if i + 2 > bytes.len() {
                break;
            }
            let seg_len = usize::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            if seg_len < 2 || i + seg_len > bytes.len() {
                break;
            }
            let is_sof = matches!(
                marker,
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
            );
            if is_sof && seg_len >= 7 {
                let h = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
                let w = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            i += seg_len;
        }
    }
    None
}

/// Decodes an image file (`PNG`/`JPEG`) into a downsampled `64x64` Luma8 pixel buffer via host
/// `ffmpeg` for real `VisualAnomalyDetector` analysis. Returns `None` if `ffmpeg` is unavailable.
pub(crate) async fn decode_image_to_luma8_64x64(image_path: &Path) -> Option<(u32, u32, Vec<u8>)> {
    let path_str = image_path.to_str()?;
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-v",
        "error",
        "-i",
        path_str,
        "-vf",
        "scale=64:64,format=gray",
        "-f",
        "rawvideo",
        "-frames:v",
        "1",
        "-",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);

    let child = cmd.spawn().ok()?;
    let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if out.status.success() && out.stdout.len() == 64 * 64 {
        Some((64, 64, out.stdout))
    } else {
        None
    }
}

/// Real screenshot capture result from a physical device.
#[derive(Debug, Clone)]
pub struct LiveScreenshotCapture {
    pub width: u32,
    pub height: u32,
    pub bytes_len: usize,
    pub luma_frame: Option<(u32, u32, Vec<u8>)>,
}

/// Captures a real screenshot on a physical HarmonyOS device via `snapshot_display`, pulls it to
/// `local_dest_path` (`0600`) via `hdc file recv`, and ALWAYS deletes the device temp file.
///
/// Fails honestly on capture/pull errors and NEVER substitutes a fake 1x1 placeholder PNG.
pub(crate) async fn capture_live_screenshot(
    hdc_bin: &str,
    shell: &DeviceShellExecutor,
    serial: &str,
    display_id: DisplayId,
    local_dest_path: &Path,
) -> Result<LiveScreenshotCapture, DeviceManagerError> {
    validate_hdc_serial(serial).map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;

    let token = &Uuid::new_v4().simple().to_string()[..12];
    let remote_path = format!("/data/local/tmp/uniodeck_cap_{token}.png");
    let cap_cmd = format!(
        "snapshot_display -i {} -f {remote_path}",
        display_id.as_u8()
    );

    let capture_res = shell.execute(&cap_cmd, DEFAULT_CAPTURE_TIMEOUT).await;
    let pull_res = match capture_res {
        Ok(ref out) if !out.timed_out && out.exit_code == 0 => {
            let dest_str = local_dest_path.to_str().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("non-UTF-8 capture path".to_owned())
            })?;
            run_host_cmd_timeout(
                hdc_bin,
                &["-t", serial, "file", "recv", &remote_path, dest_str],
                DEFAULT_FILE_RECV_TIMEOUT,
            )
            .await
        }
        Ok(out) => {
            let _ = shell
                .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
                .await;
            return Err(DeviceManagerError::Operation(format!(
                "snapshot_display failed (exit_code={}, timed_out={}): {}",
                out.exit_code,
                out.timed_out,
                out.stderr.trim()
            )));
        }
        Err(err) => {
            let _ = shell
                .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
                .await;
            return Err(DeviceManagerError::Operation(format!(
                "snapshot_display exec error: {err}"
            )));
        }
    };

    // Always clean up remote temp file regardless of pull outcome.
    let _ = shell
        .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
        .await;

    let pull = pull_res?;
    if pull.timed_out || pull.exit_code != 0 {
        let _ = fs::remove_file(local_dest_path);
        return Err(DeviceManagerError::Operation(format!(
            "hdc file recv failed (exit_code={}, timed_out={}): {} {}",
            pull.exit_code,
            pull.timed_out,
            pull.stdout.trim(),
            pull.stderr.trim()
        )));
    }

    let bytes = fs::read(local_dest_path).map_err(|e| {
        DeviceManagerError::Operation(format!(
            "read pulled screenshot '{}': {e}",
            local_dest_path.display()
        ))
    })?;
    let Some((width, height)) = parse_image_dimensions(&bytes) else {
        let _ = fs::remove_file(local_dest_path);
        return Err(DeviceManagerError::Operation(format!(
            "pulled screenshot ({} bytes) is not a valid PNG/JPEG image",
            bytes.len()
        )));
    };
    tighten_existing_file_0600(local_dest_path)?;

    let luma_frame = decode_image_to_luma8_64x64(local_dest_path).await;
    Ok(LiveScreenshotCapture {
        width,
        height,
        bytes_len: bytes.len(),
        luma_frame,
    })
}

/// Recursively flattens a real HarmonyOS `uitest dumpLayout` JSON document (`attributes` +
/// `children`) into UnioDeck's normalized `{ bundle, nodes: [...] }` searchable hierarchy.
#[must_use]
pub fn flatten_arkui_layout_json(raw: &serde_json::Value) -> serde_json::Value {
    fn walk(
        node: &serde_json::Value,
        out: &mut Vec<serde_json::Value>,
        detected_bundle: &mut Option<String>,
    ) {
        if let Some(attrs) = node.get("attributes").and_then(|v| v.as_object()) {
            let bundle = attrs
                .get("bundleName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            if detected_bundle.is_none()
                && let Some(b) = bundle
            {
                *detected_bundle = Some(b.to_owned());
            }
            let id = attrs
                .get("id")
                .or_else(|| attrs.get("accessibilityId"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ntype = attrs.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let text = attrs.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let desc = attrs
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let bounds = attrs
                .get("bounds")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let clickable = attrs
                .get("clickable")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("true"))
                .or_else(|| attrs.get("clickable").and_then(|v| v.as_bool()))
                .unwrap_or(false);
            let enabled = attrs
                .get("enabled")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("true"))
                .or_else(|| attrs.get("enabled").and_then(|v| v.as_bool()))
                .unwrap_or(true);
            let focused = attrs
                .get("focused")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("true"))
                .or_else(|| attrs.get("focused").and_then(|v| v.as_bool()))
                .unwrap_or(false);

            if !id.is_empty() || !ntype.is_empty() || !text.is_empty() || !desc.is_empty() {
                out.push(serde_json::json!({
                    "id": id,
                    "type": ntype,
                    "text": text,
                    "description": desc,
                    "bounds": bounds,
                    "clickable": clickable,
                    "enabled": enabled,
                    "focused": focused,
                }));
            }
        }
        if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
            for child in children {
                walk(child, out, detected_bundle);
            }
        }
    }

    // Already normalized `{ nodes: [...] }` format passes straight through.
    if raw.get("nodes").and_then(|v| v.as_array()).is_some() {
        return raw.clone();
    }

    let mut nodes = Vec::new();
    let mut bundle: Option<String> = None;
    walk(raw, &mut nodes, &mut bundle);

    serde_json::json!({
        "bundle": bundle.unwrap_or_else(|| "unknown".to_owned()),
        "nodes": nodes,
    })
}

/// Dumps the real ArkUI hierarchy via `uitest dumpLayout -p ...`, pulls it via `hdc file recv`,
/// deletes the device temp file, and returns both the raw JSON value and flattened searchable tree.
pub(crate) async fn dump_live_ui_tree(
    hdc_bin: &str,
    shell: &DeviceShellExecutor,
    serial: &str,
    local_tmp_dir: &Path,
) -> Result<(serde_json::Value, serde_json::Value), DeviceManagerError> {
    validate_hdc_serial(serial).map_err(|e| DeviceManagerError::InvalidArgument(e.to_string()))?;

    let token = &Uuid::new_v4().simple().to_string()[..12];
    let remote_path = format!("/data/local/tmp/uniodeck_layout_{token}.json");
    let local_tmp = local_tmp_dir.join(format!("layout_{token}.json"));
    let dump_cmd = format!("uitest dumpLayout -p {remote_path}");

    let dump_res = shell.execute(&dump_cmd, DEFAULT_CAPTURE_TIMEOUT).await;
    let pull_res = match dump_res {
        Ok(ref out) if !out.timed_out && out.exit_code == 0 => {
            let dest_str = local_tmp.to_str().ok_or_else(|| {
                DeviceManagerError::InvalidArgument("non-UTF-8 layout path".to_owned())
            })?;
            run_host_cmd_timeout(
                hdc_bin,
                &["-t", serial, "file", "recv", &remote_path, dest_str],
                DEFAULT_FILE_RECV_TIMEOUT,
            )
            .await
        }
        Ok(out) => {
            let _ = shell
                .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
                .await;
            return Err(DeviceManagerError::Operation(format!(
                "uitest dumpLayout failed (exit_code={}, timed_out={}): {} {}",
                out.exit_code,
                out.timed_out,
                out.stdout.trim(),
                out.stderr.trim()
            )));
        }
        Err(err) => {
            let _ = shell
                .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
                .await;
            return Err(DeviceManagerError::Operation(format!(
                "uitest dumpLayout exec error: {err}"
            )));
        }
    };

    // Always clean up remote temp layout file.
    let _ = shell
        .execute(&format!("rm -f {remote_path}"), Duration::from_secs(5))
        .await;

    let pull = pull_res?;
    if pull.timed_out || pull.exit_code != 0 {
        let _ = fs::remove_file(&local_tmp);
        return Err(DeviceManagerError::Operation(format!(
            "hdc file recv layout failed (exit_code={}, timed_out={}): {}",
            pull.exit_code,
            pull.timed_out,
            pull.stderr.trim()
        )));
    }

    let raw_bytes = fs::read(&local_tmp)
        .map_err(|e| DeviceManagerError::Operation(format!("read pulled layout JSON: {e}")))?;
    let _ = fs::remove_file(&local_tmp);

    let raw_json: serde_json::Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| DeviceManagerError::Operation(format!("parse uitest dumpLayout JSON: {e}")))?;
    let flattened = flatten_arkui_layout_json(&raw_json);
    Ok((raw_json, flattened))
}

fn contains_icase(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_valid_ohos_date_tok(tok: &str) -> bool {
    tok.len() >= 3
        && tok.contains('-')
        && tok.bytes().any(|b| b.is_ascii_digit())
        && tok.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

fn is_valid_ohos_time_tok(tok: &str) -> bool {
    tok.len() >= 5
        && tok.contains(':')
        && tok.bytes().any(|b| b.is_ascii_digit())
        && tok
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'))
}

fn extract_ohos_col5_level(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    let date = parts.next()?;
    let time = parts.next()?;
    let pid = parts.next()?;
    let tid = parts.next()?;
    let col5 = parts.next()?;
    if col5.len() == 1
        && is_valid_ohos_date_tok(date)
        && is_valid_ohos_time_tok(time)
        && !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !tid.is_empty()
        && tid.bytes().all(|b| b.is_ascii_digit())
    {
        Some(col5)
    } else {
        None
    }
}

fn has_syslog_prio(line: &str, digit: u8) -> bool {
    let h = line.as_bytes();
    if h.len() < 3 {
        return false;
    }
    for i in 0..=(h.len() - 3) {
        if h[i] == b'<'
            && h[i + 1] == digit
            && h[i + 2] == b'>'
            && (i == 0 || !is_ident_byte(h[i - 1]))
        {
            return true;
        }
    }
    false
}

fn contains_word_prefix_icase(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if i > 0 && is_ident_byte(h[i - 1]) {
            continue;
        }
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
    }
    false
}

fn classify_kmsg_keywords(line: &str) -> LogLevel {
    if contains_icase(line, "Kernel panic")
        || contains_word_prefix_icase(line, "BUG:")
        || contains_word_prefix_icase(line, "Oops:")
        || contains_icase(line, "Unable to handle kernel")
        || contains_icase(line, "watchdog timeout")
        || contains_icase(line, "hung_task")
    {
        return LogLevel::Fatal;
    }
    if contains_icase(line, "[DPU-E]")
        || contains_icase(line, "underflow")
        || contains_icase(line, "need_restart_dpu_display")
        || contains_icase(line, "dsi_tmg_te_det")
        || contains_icase(line, "fence wait failed")
        || contains_word_prefix_icase(line, "ERR:")
    {
        return LogLevel::Error;
    }
    LogLevel::Info
}

/// Parses a HarmonyOS `hilog` or `hilog -t kmsg` line to infer `(LogSource, LogLevel)`.
///
/// Strictly aligned with C11 `device-agent/src/log_stream.c`:
/// - `avc:` inside `Kmsg` splits into `(LogSource::Avc, LogLevel::Warn)`
/// - KMSG severity priority: `<0>..<2>/<3>/<4..5>/<7>` -> OHOS 5th column single-letter ->
///   high-risk kernel FATAL/ERROR keywords.
#[must_use]
pub fn classify_ohos_source_and_level(source: LogSource, line: &str) -> (LogSource, LogLevel) {
    if source == LogSource::Kmsg && contains_word_prefix_icase(line, "avc:") {
        return (LogSource::Avc, LogLevel::Warn);
    }
    (source, classify_ohos_log_level(source, line))
}

/// Parses a HarmonyOS `hilog` or `hilog -t kmsg` line to infer [`LogLevel`].
#[must_use]
pub fn classify_ohos_log_level(source: LogSource, line: &str) -> LogLevel {
    if source == LogSource::Avc {
        return LogLevel::Warn;
    }
    if matches!(source, LogSource::Kmsg | LogSource::Pstore) {
        if source == LogSource::Kmsg && contains_word_prefix_icase(line, "avc:") {
            return LogLevel::Warn;
        }
        // Priority 1: syslog angle-bracket priorities (guarded against mid-identifier false hits).
        if has_syslog_prio(line, b'0') || has_syslog_prio(line, b'1') || has_syslog_prio(line, b'2')
        {
            return LogLevel::Fatal;
        }
        if has_syslog_prio(line, b'3') {
            return LogLevel::Error;
        }
        if has_syslog_prio(line, b'4') || has_syslog_prio(line, b'5') {
            return LogLevel::Warn;
        }
        if has_syslog_prio(line, b'7') {
            return LogLevel::Debug;
        }
        // Priority 2: OHOS `hilog -t kmsg` standard 5th-column single-letter severity.
        if let Some(col5) = extract_ohos_col5_level(line) {
            match col5 {
                "F" => return LogLevel::Fatal,
                "E" => return LogLevel::Error,
                "W" => return LogLevel::Warn,
                "D" => return LogLevel::Debug,
                "I" => return classify_kmsg_keywords(line),
                _ => {}
            }
        }
        // Priority 3: high-risk kernel keyword fallback.
        return classify_kmsg_keywords(line);
    }

    // Known benign HarmonyOS initialization lines logged at `E` despite `init succ`.
    if contains_icase(line, "ffrt_hcs_init") && contains_icase(line, "init succ") {
        return LogLevel::Info;
    }

    // Standard hilog format: `12-10 13:11:32.327  2420  3554 W C05320/...`
    if let Some(col5) = extract_ohos_col5_level(line) {
        return match col5 {
            "F" => LogLevel::Fatal,
            "E" => LogLevel::Error,
            "W" => LogLevel::Warn,
            "D" => LogLevel::Debug,
            _ => LogLevel::Info,
        };
    }
    LogLevel::Info
}

/// Collected real device log record ready for ingestion into `LogAggregator`.
#[derive(Debug, Clone)]
pub struct CollectedLogLine {
    pub source: LogSource,
    pub level: LogLevel,
    pub line: String,
}

/// Pulls real non-blocking snapshots of requested log sources (`hilog`, `kmsg`, `avc`) via
/// `hdc shell` without touching privileged `dmesg` (`uid=2000` uses `hilog -x -t kmsg`).
pub(crate) async fn collect_live_logs(
    shell: &DeviceShellExecutor,
    requested_sources: &[LogSource],
    max_lines_per_source: usize,
) -> Result<Vec<CollectedLogLine>, DeviceManagerError> {
    let cap = max_lines_per_source.clamp(10, MAX_LIVE_LOG_LINES_PER_SOURCE);
    let want_hilog = requested_sources.is_empty() || requested_sources.contains(&LogSource::Hilog);
    let want_kmsg = requested_sources.is_empty() || requested_sources.contains(&LogSource::Kmsg);
    let want_avc = requested_sources.is_empty() || requested_sources.contains(&LogSource::Avc);

    if !want_hilog && !want_kmsg && !want_avc {
        return Ok(Vec::new());
    }

    let mut script = String::new();
    if want_hilog {
        script.push_str(&format!(
            "echo __UD_SEC_HILOG__; hilog -x 2>/dev/null | tail -n {cap}; "
        ));
    }
    if want_kmsg {
        script.push_str(&format!(
            "echo __UD_SEC_KMSG__; hilog -x -t kmsg 2>/dev/null | tail -n {cap}; "
        ));
    }
    if want_avc {
        script.push_str(&format!(
            "echo __UD_SEC_AVC__; hilog -x -t kmsg 2>/dev/null | grep -i 'avc:' | tail -n {cap}; "
        ));
    }

    let out = shell
        .execute(&script, DEFAULT_CAPTURE_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("live log pull failed: {e}")))?;
    if out.timed_out {
        return Err(DeviceManagerError::Operation(
            "live log pull timed out".to_owned(),
        ));
    }

    let mut results = Vec::new();
    let mut cur_source: Option<LogSource> = None;
    for raw_line in out.stdout.lines() {
        let trimmed = raw_line.trim_end();
        match trimmed {
            "__UD_SEC_HILOG__" => {
                cur_source = Some(LogSource::Hilog);
                continue;
            }
            "__UD_SEC_KMSG__" => {
                cur_source = Some(LogSource::Kmsg);
                continue;
            }
            "__UD_SEC_AVC__" => {
                cur_source = Some(LogSource::Avc);
                continue;
            }
            _ => {}
        }
        if trimmed.is_empty() {
            continue;
        }
        if let Some(src) = cur_source {
            if src == LogSource::Avc && !contains_word_prefix_icase(trimmed, "avc:") {
                continue;
            }
            let (resolved_src, level) = classify_ohos_source_and_level(src, trimmed);
            if requested_sources.is_empty() || requested_sources.contains(&resolved_src) {
                results.push(CollectedLogLine {
                    source: resolved_src,
                    level,
                    line: trimmed.to_owned(),
                });
            }
        }
    }
    Ok(results)
}

/// Summary metadata for a single HarmonyOS FaultLogger file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultLogEntryDto {
    pub id: String,
    pub filename: String,
    pub fault_type: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub timestamp_text: String,
    pub size_bytes: u64,
    pub summary: String,
}

/// Response payload for `GET /api/v1/devices/{id}/faultlogs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultLogListResponseDto {
    pub device_id: String,
    pub live_read: bool,
    pub simulated: bool,
    pub entries: Vec<FaultLogEntryDto>,
}

/// Response payload for `GET /api/v1/devices/{id}/faultlogs/{filename}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultLogContentDto {
    pub device_id: String,
    pub live_read: bool,
    pub simulated: bool,
    pub filename: String,
    pub fault_type: String,
    pub process_name: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub content: String,
}

/// Single redacted Pstore (`ramoops`) file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstoreFileDto {
    pub filename: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub content: String,
}

/// Response payload for `GET /api/v1/devices/{id}/pstore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PstoreResponseDto {
    pub boot_epoch: u64,
    pub pstore_read: bool,
    pub kmsg_live: bool,
    pub device_id: String,
    pub live_read: bool,
    pub simulated: bool,
    pub available: bool,
    pub files: Vec<PstoreFileDto>,
}

/// Strictly validates a single FaultLogger/Pstore filename against `^[A-Za-z0-9._-]+$`
/// while explicitly rejecting `.`, `..`, embedded `..`, control bytes, and forbidden paths.
pub fn validate_faultlog_filename(filename: &str) -> Result<(), DeviceManagerError> {
    if filename.is_empty()
        || filename.len() > 255
        || filename == "."
        || filename == ".."
        || filename.contains("..")
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || is_forbidden_path(filename)
    {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "invalid faultlog filename '{filename}': must match ^[A-Za-z0-9._-]+$ without path traversal"
        )));
    }
    Ok(())
}

/// Checks whether a validated filename starts with a supported HarmonyOS FaultLogger prefix.
#[must_use]
pub fn is_supported_faultlog_filename(filename: &str) -> bool {
    filename.split_once('-').is_some_and(|(prefix, rest)| {
        !rest.is_empty() && FAULTLOG_ALLOWED_PREFIXES.contains(&prefix)
    })
}

/// Checks whether a filename matches the read-only `/sys/fs/pstore/` ramoops allowlist.
#[must_use]
pub fn is_supported_pstore_filename(filename: &str) -> bool {
    validate_faultlog_filename(filename).is_ok()
        && (filename.starts_with("console-ramoops")
            || filename.starts_with("dmesg-ramoops")
            || filename.starts_with("pmsg-ramoops"))
}

fn format_faultlog_timestamp(raw_digits: &str) -> String {
    if raw_digits.len() >= 14 && raw_digits.bytes().all(|b| b.is_ascii_digit()) {
        let base = format!(
            "{}-{}-{} {}:{}:{}",
            &raw_digits[0..4],
            &raw_digits[4..6],
            &raw_digits[6..8],
            &raw_digits[8..10],
            &raw_digits[10..12],
            &raw_digits[12..14]
        );
        if raw_digits.len() >= 17 {
            return format!("{base}.{}", &raw_digits[14..17]);
        }
        return base;
    }
    raw_digits.to_owned()
}

/// Parses `(fault_type, process_name, fallback_numeric_id, timestamp_text)` from a FaultLogger filename.
#[must_use]
pub fn parse_faultlog_filename_meta(filename: &str) -> (String, String, Option<u32>, String) {
    let (fault_type, rest) = match filename.split_once('-') {
        Some((prefix, tail)) if FAULTLOG_ALLOWED_PREFIXES.contains(&prefix) => {
            (prefix.to_owned(), tail)
        }
        _ => ("unknown".to_owned(), filename),
    };

    let stem = rest
        .strip_suffix(".log")
        .or_else(|| rest.strip_suffix(".txt"))
        .unwrap_or(rest);

    let segments: Vec<&str> = stem.split('-').collect();
    let mut end_idx = segments.len();
    let mut timestamp_text = String::new();
    let mut fallback_pid: Option<u32> = None;

    if end_idx >= 2
        && segments[end_idx - 1].len() >= 8
        && segments[end_idx - 1].bytes().all(|b| b.is_ascii_digit())
    {
        timestamp_text = format_faultlog_timestamp(segments[end_idx - 1]);
        end_idx -= 1;
    }
    if end_idx >= 2
        && !segments[end_idx - 1].is_empty()
        && segments[end_idx - 1].bytes().all(|b| b.is_ascii_digit())
    {
        fallback_pid = segments[end_idx - 1].parse::<u32>().ok();
        end_idx -= 1;
    }

    let process_name = if end_idx > 0 {
        segments[..end_idx].join("-")
    } else {
        "unknown".to_owned()
    };

    (fault_type, process_name, fallback_pid, timestamp_text)
}

/// Extracts `(pid, process_name, timestamp_text, summary)` from the leading lines of a FaultLogger report.
#[must_use]
pub fn parse_faultlog_header_snippet(
    snippet: &str,
) -> (Option<u32>, Option<String>, Option<String>, Option<String>) {
    let mut pid: Option<u32> = None;
    let mut process_name: Option<String> = None;
    let mut timestamp_text: Option<String> = None;
    let mut summary: Option<String> = None;

    for raw_line in snippet.lines().take(24) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if pid.is_none()
            && let Some(val) = line
                .strip_prefix("Pid:")
                .or_else(|| line.strip_prefix("PID:"))
        {
            pid = val.split_whitespace().next().and_then(|s| s.parse().ok());
            continue;
        }
        if process_name.is_none()
            && let Some(val) = line
                .strip_prefix("Process name:")
                .or_else(|| line.strip_prefix("Module name:"))
        {
            let v = val.trim();
            if !v.is_empty() {
                process_name = Some(v.to_owned());
            }
            continue;
        }
        if timestamp_text.is_none()
            && let Some(val) = line.strip_prefix("Timestamp:")
        {
            let v = val.trim();
            if !v.is_empty() {
                timestamp_text = Some(v.to_owned());
            }
            continue;
        }
        if summary.is_none()
            && (line.starts_with("Reason:")
                || line.starts_with("Signal:")
                || line.starts_with("Error message:")
                || line.starts_with("Summary:"))
        {
            summary = Some(truncate_utf8_clean(line, 200));
        }
    }

    (pid, process_name, timestamp_text, summary)
}

fn truncate_utf8_clean(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn redact_diagnostic_text(raw: &str, device_serial: Option<&str>) -> String {
    let redactor = Redactor::new();
    let (mut clean, _) = redactor.redact_str(raw);
    if let Some(serial) = device_serial.map(str::trim).filter(|s| s.len() >= 6)
        && clean.contains(serial)
    {
        clean = clean.replace(serial, "[REDACTED:SN]");
    }
    clean
}

/// Parses compound read-only shell listing output from `/data/log/faultlog/faultlogger`.
#[must_use]
pub fn parse_faultlog_list_output(raw: &str, device_serial: Option<&str>) -> Vec<FaultLogEntryDto> {
    parse_faultlog_list_output_with_marker(raw, "__UD_FL_ITEM__ ", device_serial)
}

/// Parses compound FaultLogger shell listing output delimited by an explicit item prefix marker.
#[must_use]
pub fn parse_faultlog_list_output_with_marker(
    raw: &str,
    item_prefix: &str,
    device_serial: Option<&str>,
) -> Vec<FaultLogEntryDto> {
    let mut entries = Vec::new();
    let mut cur_meta: Option<(String, u64)> = None;
    let mut cur_snippet = String::new();

    let flush_item = |entries: &mut Vec<FaultLogEntryDto>,
                      meta: (String, u64),
                      snippet: &str,
                      serial: Option<&str>| {
        let (filename, size_bytes) = meta;
        if validate_faultlog_filename(&filename).is_err()
            || !is_supported_faultlog_filename(&filename)
        {
            return;
        }
        let (fault_type, fname_proc, fname_pid, fname_ts) = parse_faultlog_filename_meta(&filename);
        let (hdr_pid, hdr_proc, hdr_ts, hdr_summary) = parse_faultlog_header_snippet(snippet);
        let process_name = hdr_proc.unwrap_or(fname_proc);
        let pid = hdr_pid.or(fname_pid);
        let timestamp_text = hdr_ts.unwrap_or(fname_ts);
        let raw_summary = hdr_summary.unwrap_or_else(|| format!("{fault_type} in {process_name}"));
        let summary = redact_diagnostic_text(&raw_summary, serial);
        entries.push(FaultLogEntryDto {
            id: filename.clone(),
            filename,
            fault_type,
            process_name,
            pid,
            timestamp_text,
            size_bytes,
            summary,
        });
    };

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(item_prefix) {
            if let Some(prev) = cur_meta.take() {
                flush_item(&mut entries, prev, &cur_snippet, device_serial);
                cur_snippet.clear();
            }
            let mut parts = rest.split_whitespace();
            if let Some(fname) = parts.next() {
                let sz = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cur_meta = Some((fname.to_owned(), sz));
            }
        } else if cur_meta.is_some() {
            cur_snippet.push_str(line);
            cur_snippet.push('\n');
        }
    }
    if let Some(prev) = cur_meta.take() {
        flush_item(&mut entries, prev, &cur_snippet, device_serial);
    }
    entries
}

/// Scans `/data/log/faultlog/faultlogger` read-only for supported FaultLogger files and headers.
pub(crate) async fn collect_live_faultlogs(
    shell: &DeviceShellExecutor,
    limit: usize,
    device_serial: Option<&str>,
) -> Result<Vec<FaultLogEntryDto>, DeviceManagerError> {
    let cap = limit.clamp(1, MAX_FAULTLOG_LIST_LIMIT);
    let nonce = &Uuid::new_v4().simple().to_string()[..12];
    let item_tag = format!("__UD_FL_{nonce}_ITEM__");
    let item_prefix = format!("{item_tag} ");
    let cmd = format!(
        "dir=/data/log/faultlog/faultlogger; [ -r $dir ] && [ -x $dir ] || exit 1; \
         ls -1t \"$dir\" 2>/dev/null \
         | grep -E '^(cppcrash|jscrash|appfreeze|sysfreeze|sanitizer)-' \
         | head -n {cap} \
         | while IFS= read -r name; do \
             f=\"$dir/$name\"; \
             [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; \
             sz=$(wc -c < \"$f\" 2>/dev/null | tr -dc '0-9'); \
             printf '%s %s %s\\n' '{item_tag}' \"$name\" \"${{sz:-0}}\"; \
             head -n 16 \"$f\" 2>/dev/null || exit 1; \
             printf '\\n'; \
           done"
    );
    let out = shell
        .execute(&cmd, DEFAULT_CAPTURE_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("faultlogger scan failed: {e}")))?;
    if out.exit_code != 0 {
        return Err(DeviceManagerError::Operation(
            "diagnostics read failed or permission denied".into(),
        ));
    }
    if out.timed_out {
        return Err(DeviceManagerError::Operation(
            "faultlogger scan timed out".to_owned(),
        ));
    }
    Ok(parse_faultlog_list_output_with_marker(
        &out.stdout,
        &item_prefix,
        device_serial,
    ))
}

/// Parses the structured stdout of the read-only FaultLogger body command, enforcing the `256 KiB`
/// UTF-8 truncation cap and PII + device-serial redaction.
pub fn parse_live_faultlog_body_output(
    stdout: &str,
    device_id: &str,
    filename: &str,
    device_serial: Option<&str>,
) -> Result<FaultLogContentDto, DeviceManagerError> {
    parse_live_faultlog_body_output_with_markers(
        stdout,
        "__UD_FL_NOT_FOUND__",
        "__UD_FL_SIZE__=",
        "__UD_FL_BODY__",
        device_id,
        filename,
        device_serial,
    )
}

/// Parses FaultLogger body stdout using explicit sentinel markers, strictly restricting
/// `not_found_marker` and `size_prefix` checks to the header BEFORE `body_marker` so file
/// contents can never spoof a 404 or corrupt leading newlines.
pub fn parse_live_faultlog_body_output_with_markers(
    stdout: &str,
    not_found_marker: &str,
    size_prefix: &str,
    body_marker: &str,
    device_id: &str,
    filename: &str,
    device_serial: Option<&str>,
) -> Result<FaultLogContentDto, DeviceManagerError> {
    let mut size_bytes: Option<u64> = None;
    let mut body_start: Option<usize> = None;
    let mut offset = 0usize;

    for raw_seg in stdout.split_inclusive('\n') {
        let next_offset = offset + raw_seg.len();
        let line = raw_seg.trim_end_matches(['\r', '\n']);
        if line == not_found_marker {
            return Err(DeviceManagerError::NotFound(format!(
                "faultlog '{filename}' not found"
            )));
        }
        if let Some(sz) = line.strip_prefix(size_prefix) {
            size_bytes = sz.trim().parse::<u64>().ok();
        } else if line == body_marker {
            body_start = Some(next_offset);
            break;
        }
        offset = next_offset;
    }

    let Some(start_idx) = body_start else {
        return Err(DeviceManagerError::NotFound(format!(
            "faultlog '{filename}' not found"
        )));
    };
    let body = &stdout[start_idx..];

    let actual_size = size_bytes.unwrap_or(body.len() as u64);
    let truncated =
        actual_size > MAX_FAULTLOG_CONTENT_BYTES as u64 || body.len() > MAX_FAULTLOG_CONTENT_BYTES;
    let bounded = truncate_utf8_clean(body, MAX_FAULTLOG_CONTENT_BYTES);
    let redacted = redact_diagnostic_text(&bounded, device_serial);
    let (fault_type, fname_proc, _, _) = parse_faultlog_filename_meta(filename);
    let (_, hdr_proc, _, _) = parse_faultlog_header_snippet(&redacted);

    Ok(FaultLogContentDto {
        device_id: device_id.to_owned(),
        live_read: true,
        simulated: false,
        filename: filename.to_owned(),
        fault_type,
        process_name: hdr_proc.unwrap_or(fname_proc),
        size_bytes: actual_size,
        truncated,
        content: redacted,
    })
}

/// Safely reads up to `256 KiB` of a single validated FaultLogger file and redacts PII.
pub(crate) async fn read_live_faultlog_content(
    shell: &DeviceShellExecutor,
    device_id: &str,
    filename: &str,
    device_serial: Option<&str>,
) -> Result<FaultLogContentDto, DeviceManagerError> {
    validate_faultlog_filename(filename)?;
    if !is_supported_faultlog_filename(filename) {
        return Err(DeviceManagerError::NotFound(format!(
            "faultlog '{filename}' not found"
        )));
    }

    let nonce = &Uuid::new_v4().simple().to_string()[..12];
    let nf_marker = format!("__UD_FL_{nonce}_NOT_FOUND__");
    let sz_prefix = format!("__UD_FL_{nonce}_SIZE__=");
    let body_marker = format!("__UD_FL_{nonce}_BODY__");

    let cmd = format!(
        "f='/data/log/faultlog/faultlogger/{filename}'; \
         if [ ! -f \"$f\" ] || [ -L \"$f\" ]; then printf '%s\\n' '{nf_marker}'; exit 0; fi; \
         sz=$(wc -c < \"$f\" 2>/dev/null | tr -dc '0-9'); \
         printf '%s%s\\n' '{sz_prefix}' \"${{sz:-0}}\"; \
         printf '%s\\n' '{body_marker}'; \
         head -c {MAX_FAULTLOG_CONTENT_BYTES} \"$f\" 2>/dev/null"
    );
    let out = shell
        .execute(&cmd, DEFAULT_CAPTURE_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("faultlog read failed: {e}")))?;
    if out.exit_code != 0 {
        return Err(DeviceManagerError::Operation("faultlog read failed".into()));
    }
    if out.timed_out {
        return Err(DeviceManagerError::Operation(
            "faultlog read timed out".to_owned(),
        ));
    }
    parse_live_faultlog_body_output_with_markers(
        &out.stdout,
        &nf_marker,
        &sz_prefix,
        &body_marker,
        device_id,
        filename,
        device_serial,
    )
}

/// Parses structured read-only `/sys/fs/pstore/` dump output, truncating each file at `128 KiB`
/// and redacting all PII.
#[must_use]
pub fn parse_pstore_dump_output(raw: &str, device_serial: Option<&str>) -> Vec<PstoreFileDto> {
    parse_pstore_dump_output_with_markers(
        raw,
        "__UD_PSTORE_FILE__ ",
        "__UD_PSTORE_END__",
        device_serial,
    )
}

/// Parses structured `/sys/fs/pstore/` dump output using explicit per-invocation sentinel markers.
/// Strips at most the single framing newline inserted before `end_marker` so exact `128 KiB` files
/// are never falsely flagged as truncated and original file newlines are preserved cleanly.
#[must_use]
pub fn parse_pstore_dump_output_with_markers(
    raw: &str,
    file_prefix: &str,
    end_marker: &str,
    device_serial: Option<&str>,
) -> Vec<PstoreFileDto> {
    let mut files = Vec::new();
    let mut cur_meta: Option<(String, u64, usize)> = None;

    let flush_file = |files: &mut Vec<PstoreFileDto>,
                      filename: String,
                      size_bytes: u64,
                      raw_body: &str,
                      has_framing_nl: bool,
                      serial: Option<&str>| {
        if !is_supported_pstore_filename(&filename) {
            return;
        }
        let body = if has_framing_nl {
            raw_body
                .strip_suffix("\r\n")
                .or_else(|| raw_body.strip_suffix('\n'))
                .unwrap_or(raw_body)
        } else {
            raw_body
        };
        let truncated =
            size_bytes > MAX_PSTORE_FILE_BYTES as u64 || body.len() > MAX_PSTORE_FILE_BYTES;
        let bounded = truncate_utf8_clean(body, MAX_PSTORE_FILE_BYTES);
        let content = redact_diagnostic_text(&bounded, serial);
        files.push(PstoreFileDto {
            filename,
            size_bytes,
            truncated,
            content,
        });
    };

    let mut offset = 0usize;
    for raw_seg in raw.split_inclusive('\n') {
        let next_offset = offset + raw_seg.len();
        let line = raw_seg.trim_end_matches(['\r', '\n']);
        if let Some(rest) = line.strip_prefix(file_prefix) {
            if let Some((prev_name, prev_sz, body_start)) = cur_meta.take() {
                flush_file(
                    &mut files,
                    prev_name,
                    prev_sz,
                    &raw[body_start..offset],
                    true,
                    device_serial,
                );
            }
            let mut parts = rest.split_whitespace();
            if let Some(fname) = parts.next() {
                let sz = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cur_meta = Some((fname.to_owned(), sz, next_offset));
            }
        } else if line == end_marker
            && let Some((prev_name, prev_sz, body_start)) = cur_meta.take()
        {
            flush_file(
                &mut files,
                prev_name,
                prev_sz,
                &raw[body_start..offset],
                true,
                device_serial,
            );
        }
        offset = next_offset;
    }
    if let Some((prev_name, prev_sz, body_start)) = cur_meta.take() {
        flush_file(
            &mut files,
            prev_name,
            prev_sz,
            &raw[body_start..],
            false,
            device_serial,
        );
    }
    files
}

/// Strictly read-only scan of `/sys/fs/pstore/` for `console-ramoops*`, `dmesg-ramoops*`, and
/// `pmsg-ramoops*`, each capped at `128 KiB` and redacted.
pub(crate) async fn collect_live_pstore(
    shell: &DeviceShellExecutor,
    device_serial: Option<&str>,
) -> Result<Vec<PstoreFileDto>, DeviceManagerError> {
    let nonce = &Uuid::new_v4().simple().to_string()[..12];
    let file_tag = format!("__UD_PSTORE_{nonce}_FILE__");
    let file_prefix = format!("{file_tag} ");
    let end_marker = format!("__UD_PSTORE_{nonce}_END__");
    let cmd = format!(
        "[ -r /sys/fs/pstore ] && [ -x /sys/fs/pstore ] || exit 1; for f in /sys/fs/pstore/console-ramoops* /sys/fs/pstore/dmesg-ramoops* /sys/fs/pstore/pmsg-ramoops*; do \
           [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; \
           name=$(basename \"$f\"); \
           sz=$(wc -c < \"$f\" 2>/dev/null | tr -dc '0-9'); \
           printf '%s %s %s\\n' '{file_tag}' \"$name\" \"${{sz:-0}}\"; \
           head -c {MAX_PSTORE_FILE_BYTES} \"$f\" 2>/dev/null || exit 1; \
           printf '\\n%s\\n' '{end_marker}'; \
         done"
    );
    let out = shell
        .execute(&cmd, DEFAULT_CAPTURE_TIMEOUT)
        .await
        .map_err(|e| DeviceManagerError::Operation(format!("pstore read failed: {e}")))?;
    if out.exit_code != 0 {
        return Err(DeviceManagerError::Operation(
            "diagnostics read failed or permission denied".into(),
        ));
    }
    if out.timed_out {
        return Err(DeviceManagerError::Operation(
            "pstore read timed out".to_owned(),
        ));
    }
    Ok(parse_pstore_dump_output_with_markers(
        &out.stdout,
        &file_prefix,
        &end_marker,
        device_serial,
    ))
}

/// Extracts non-empty high-signal last-boot snippets from Pstore files for `LogSource::Pstore`
/// injection and 60-second forensic bundle summaries.
#[must_use]
pub fn extract_pstore_key_lines(files: &[PstoreFileDto], max_lines: usize) -> Vec<String> {
    let cap = max_lines.max(1);
    let mut out = Vec::new();
    for file in files {
        let non_empty: Vec<&str> = file
            .content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if non_empty.is_empty() {
            continue;
        }
        // First collect high-priority crash/reboot indicator lines.
        for &line in &non_empty {
            let important = contains_icase(line, "Kernel panic")
                || contains_word_prefix_icase(line, "BUG:")
                || contains_word_prefix_icase(line, "Oops:")
                || contains_icase(line, "Unable to handle kernel")
                || contains_icase(line, "watchdog")
                || contains_icase(line, "hung_task")
                || contains_icase(line, "reset reason")
                || contains_icase(line, "call trace")
                || contains_icase(line, "pc is at")
                || contains_icase(line, "[DPU-E]")
                || contains_word_prefix_icase(line, "ERR:");
            if important {
                let tagged = format!("[{}] {}", file.filename, truncate_utf8_clean(line, 320));
                if !out.contains(&tagged) {
                    out.push(tagged);
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
        }
        // Always include trailing tail lines from each non-empty ramoops file for boot context.
        let tail_start = non_empty.len().saturating_sub(6);
        for &line in &non_empty[tail_start..] {
            let tagged = format!("[{}] {}", file.filename, truncate_utf8_clean(line, 320));
            if !out.contains(&tagged) {
                out.push(tagged);
                if out.len() >= cap {
                    return out;
                }
            }
        }
    }
    out
}

struct SimulatedFaultFixture {
    filename: &'static str,
    fault_type: &'static str,
    process_name: &'static str,
    pid: u32,
    timestamp_text: &'static str,
    summary: &'static str,
    raw_content: &'static str,
}

const SIMULATED_FAULT_FIXTURES: &[SimulatedFaultFixture] = &[
    SimulatedFaultFixture {
        filename: "cppcrash-com.ohos.camera-20010032-20261213180122",
        fault_type: "cppcrash",
        process_name: "com.ohos.camera",
        pid: 4312,
        timestamp_text: "2026-12-13 18:01:22",
        summary: "Reason:Signal:SIGSEGV(SEGV_MAPERR)@0x0000000000000018",
        raw_content: concat!(
            "Build info:OpenHarmony 5.1.0 Simulated\n",
            "Timestamp:2026-12-13 18:01:22.120\n",
            "Pid:4312\n",
            "Uid:20010032\n",
            "Process name:com.ohos.camera\n",
            "Reason:Signal:SIGSEGV(SEGV_MAPERR)@0x0000000000000018\n",
            "Contact: diag-user@example.com\n",
            "SourcePath: ",
            "/",
            "home",
            "/demo/ohos/camera_pipeline.cpp:412\n",
            "Fault thread Info:\n",
            "#00 pc 000000000004a1b0 /system/lib64/libcamera_pipeline.z.so(StreamNode::SubmitBuffer+0x48)\n",
            "#01 pc 0000000000051c20 /system/lib64/libcamera_pipeline.z.so(PipelineCore::Flush+0x90)\n",
        ),
    },
    SimulatedFaultFixture {
        filename: "appfreeze-com.ohos.launcher-20010011-20261213175500",
        fault_type: "appfreeze",
        process_name: "com.ohos.launcher",
        pid: 2810,
        timestamp_text: "2026-12-13 17:55:00",
        summary: "Reason:THREAD_BLOCK_6S main thread blocked on IPC reply",
        raw_content: concat!(
            "Timestamp:2026-12-13 17:55:00.400\n",
            "Pid:2810\n",
            "Uid:20010011\n",
            "Process name:com.ohos.launcher\n",
            "Reason:THREAD_BLOCK_6S main thread blocked on IPC reply\n",
            "EventId:APP_INPUT_BLOCK\n",
            "Stacktrace:\n",
            "#00 pc 0000000000012440 /system/lib64/libipc_core.z.so(BinderConnector::WriteBinder+0x34)\n",
        ),
    },
    SimulatedFaultFixture {
        filename: "sysfreeze-render_service-1003-20261213174210",
        fault_type: "sysfreeze",
        process_name: "render_service",
        pid: 1124,
        timestamp_text: "2026-12-13 17:42:10",
        summary: "Reason:SERVICE_TIMEOUT RenderService VSync commit stalled > 3000ms",
        raw_content: concat!(
            "Timestamp:2026-12-13 17:42:10.055\n",
            "Pid:1124\n",
            "Uid:1003\n",
            "Process name:render_service\n",
            "Reason:SERVICE_TIMEOUT RenderService VSync commit stalled > 3000ms\n",
            "Stacktrace:\n",
            "#00 pc 0000000000088100 /system/lib64/librender_service.z.so(RSMainThread::Render+0x120)\n",
        ),
    },
];

/// Deterministic simulated FaultLogger listing for `offline-simulation-v2`.
#[must_use]
pub fn simulated_faultlogs(device_id: &str, limit: usize) -> FaultLogListResponseDto {
    let cap = limit.clamp(1, MAX_FAULTLOG_LIST_LIMIT);
    let entries = SIMULATED_FAULT_FIXTURES
        .iter()
        .take(cap)
        .map(|f| FaultLogEntryDto {
            id: f.filename.to_owned(),
            filename: f.filename.to_owned(),
            fault_type: f.fault_type.to_owned(),
            process_name: f.process_name.to_owned(),
            pid: Some(f.pid),
            timestamp_text: f.timestamp_text.to_owned(),
            size_bytes: f.raw_content.len() as u64,
            summary: redact_diagnostic_text(f.summary, None),
        })
        .collect();
    FaultLogListResponseDto {
        device_id: device_id.to_owned(),
        live_read: false,
        simulated: true,
        entries,
    }
}

/// Deterministic simulated FaultLogger body reader for `offline-simulation-v2` (redacted).
pub fn simulated_faultlog_content(
    device_id: &str,
    filename: &str,
) -> Result<FaultLogContentDto, DeviceManagerError> {
    validate_faultlog_filename(filename)?;
    let Some(fixture) = SIMULATED_FAULT_FIXTURES
        .iter()
        .find(|f| f.filename == filename)
    else {
        return Err(DeviceManagerError::NotFound(format!(
            "simulated faultlog '{filename}' not found"
        )));
    };
    let size_bytes = fixture.raw_content.len() as u64;
    let truncated = fixture.raw_content.len() > MAX_FAULTLOG_CONTENT_BYTES;
    let bounded = truncate_utf8_clean(fixture.raw_content, MAX_FAULTLOG_CONTENT_BYTES);
    let content = redact_diagnostic_text(&bounded, None);
    Ok(FaultLogContentDto {
        device_id: device_id.to_owned(),
        live_read: false,
        simulated: true,
        filename: fixture.filename.to_owned(),
        fault_type: fixture.fault_type.to_owned(),
        process_name: fixture.process_name.to_owned(),
        size_bytes,
        truncated,
        content,
    })
}

/// Deterministic simulated Pstore boot last-words payload for `offline-simulation-v2` (redacted).
#[must_use]
pub fn simulated_pstore(device_id: &str) -> PstoreResponseDto {
    let raw = concat!(
        "[  412.104512] sched: watchdog timeout detected on cpu2 (simulated ramoops)\n",
        "[  412.105001] [DPU-E] need_restart_dpu_display pending during warm reset\n",
        "[  412.105880] Reset reason: watchdog_bark owner=diag-user@example.com\n",
        "[  412.106120] Rebooting into HarmonyOS recovery check\n",
    );
    let content = redact_diagnostic_text(raw, None);
    PstoreResponseDto {
        boot_epoch: 1,
        pstore_read: true,
        kmsg_live: false,
        device_id: device_id.to_owned(),
        live_read: false,
        simulated: true,
        available: true,
        files: vec![PstoreFileDto {
            filename: "console-ramoops-0".to_owned(),
            size_bytes: raw.len() as u64,
            truncated: false,
            content,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hdc_and_fastboot_targets_and_rejects_empty_or_malicious_serials() {
        let hdc_raw = "\n[Empty]\nMOCKDEV00001\n-malicious\nMOCKDEV00001\n";
        assert_eq!(parse_hdc_targets_output(hdc_raw), vec!["MOCKDEV00001"]);
        assert!(parse_hdc_targets_output("[Empty]\n").is_empty());

        let fb_raw = "MOCKDEV00001\tfastboot\nABCD1234\tfastbootd\n-bad\tfastboot\n";
        let fbs = parse_fastboot_devices_output(fb_raw);
        assert_eq!(fbs.len(), 2);
        assert_eq!(fbs[0].serial, "MOCKDEV00001");
        assert!(!fbs[0].is_fastbootd);
        assert_eq!(fbs[1].serial, "ABCD1234");
        assert!(fbs[1].is_fastbootd);
    }

    #[test]
    fn parses_real_ohos_sysfs_dpms_and_screenlock_snapshot() {
        let sample = concat!(
            "PS name=battery type=Battery cap=100 uV=4444000 uA=0 temp=204\n",
            "PS name=usb type=USB_PD cap= uV=4961250 uA=267500 temp=\n",
            "BL name=panel0-backlight bri=0 act=0 max=16383\n",
            "SELINUX=Permissive\n",
            "CRASH_COUNT=29\n",
            "AVC_COUNT=42\n",
            "Display Id=0 State=0 Discount=1.000000 Brightness=19\n",
            " * deviceLocked  true  100\n",
            " * screenLocked  true  100\n",
            "SCBScreenLock13 0 4035 20 2110 1 0 2000 0\n",
            "Focus window: 20\n",
        );
        let snap = parse_live_telemetry_and_privacy(sample, 1_700_000_000_000);
        assert_eq!(snap.telemetry.soc_pct, 100);
        assert_eq!(snap.telemetry.battery_mv, 4444);
        assert_eq!(snap.telemetry.current_ua, 0);
        assert_eq!(snap.telemetry.temp_decidegc, 204);
        assert_eq!(snap.telemetry.pd_mv, 4961);
        assert_eq!(snap.telemetry.pd_ma, 267);
        assert_eq!(snap.telemetry.brightness_primary, 0);
        assert_eq!(snap.telemetry.dpms_flags, 0);
        assert!(!snap.telemetry.primary_dpms_on());
        assert!(snap.privacy.blanked);
        assert!(snap.privacy.lockscreen_active);
        assert_eq!(snap.selinux_mode.as_deref(), Some("Permissive"));
        assert_eq!(snap.crash_count, Some(29));
        assert_eq!(snap.avc_count, Some(42));
    }

    #[test]
    fn normalizes_16383_backlight_and_detects_screen_on_unlocked() {
        assert_eq!(normalize_backlight_u16(0, Some(16383)), 0);
        assert_eq!(normalize_backlight_u16(16383, Some(16383)), 4095);
        assert_eq!(normalize_backlight_u16(8192, Some(16383)), 2047);

        let sample = concat!(
            "PS name=battery type=Battery cap=73 uV=4012000 uA=-410000 temp=312\n",
            "BL name=panel0-backlight bri=4096 act=4096 max=16383\n",
            "Display Id=0 State=2 Discount=1.000000 Brightness=100\n",
            " * screenLocked  false  100\n",
            " * deviceLocked  false  100\n",
            "LauncherWindow 0 4035 12 2000 1 0 100 0\n",
            "Focus window: 12\n",
        );
        let snap = parse_live_telemetry_and_privacy(sample, 1_700_000_000_001);
        assert!(snap.telemetry.primary_dpms_on());
        assert_eq!(snap.telemetry.brightness_primary, 1023);
        assert!(!snap.privacy.blanked);
        assert!(!snap.privacy.lockscreen_active);
        assert_eq!(snap.kmsg_pstore_available, None);

        let with_kmsg = parse_live_telemetry_and_privacy("SELINUX=Enforcing\nKMSG_OK=1\n", 42);
        assert_eq!(with_kmsg.kmsg_pstore_available, Some(true));
        let without_kmsg = parse_live_telemetry_and_privacy("SELINUX=Enforcing\nKMSG_OK=0\n", 42);
        assert_eq!(without_kmsg.kmsg_pstore_available, Some(false));
    }

    #[test]
    fn flattens_nested_arkui_layout_json() {
        let raw = serde_json::json!({
            "attributes": {
                "bundleName": "com.ohos.settings",
                "type": "root",
                "bounds": "[0,0][1440,3200]"
            },
            "children": [
                {
                    "attributes": {
                        "id": "btn_wifi",
                        "type": "Button",
                        "text": "WLAN",
                        "clickable": "true",
                        "enabled": "true",
                        "bounds": "[40,300][1400,450]"
                    },
                    "children": []
                }
            ]
        });
        let flat = flatten_arkui_layout_json(&raw);
        assert_eq!(flat["bundle"], "com.ohos.settings");
        let nodes = flat["nodes"].as_array().expect("nodes array");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1]["id"], "btn_wifi");
        assert_eq!(nodes[1]["text"], "WLAN");
        assert_eq!(nodes[1]["clickable"], true);
    }

    #[test]
    fn parses_png_and_jpeg_dimensions() {
        // Minimal 1x1 PNG
        let png: [u8; 24] = [
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x0C, 0x80,
        ];
        assert_eq!(parse_image_dimensions(&png), Some((1440, 3200)));

        // Minimal JPEG SOI + SOF0 (1080x2400)
        let jpeg: [u8; 13] = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x09, 0x08, 0x09, 0x60, 0x04, 0x38, 0x01, 0x01,
        ];
        assert_eq!(parse_image_dimensions(&jpeg), Some((1080, 2400)));
    }

    #[test]
    fn reclassifies_benign_ffrt_hcs_init_succ_error_tag_as_info() {
        let benign = "12-13 10:00:01.123  1200  1201 E C01719/ffrt_hcs_init: hcs init succ";
        assert_eq!(
            classify_ohos_log_level(LogSource::Hilog, benign),
            LogLevel::Info
        );
        let real_err = "12-13 10:00:01.124  1200  1201 E C01719/ffrt_hcs_init: hcs init failed";
        assert_eq!(
            classify_ohos_log_level(LogSource::Hilog, real_err),
            LogLevel::Error
        );
    }

    #[test]
    fn classifies_kmsg_levels_and_avc_split_matching_c11_agent() {
        let cases: &[(&str, LogSource, LogLevel)] = &[
            // Priority 1: syslog angle brackets
            (
                "<0>[ 1.00] emergency halt",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "<1>[ 1.01] alert condition",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "<2>[ 1.02] critical thermal",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "<3>[ 1.03] regulator failed",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "<4>[ 1.04] irq latency warn",
                LogSource::Kmsg,
                LogLevel::Warn,
            ),
            ("<5>[ 1.05] notice event", LogSource::Kmsg, LogLevel::Warn),
            ("<7>[ 1.07] verbose trace", LogSource::Kmsg, LogLevel::Debug),
            (
                "08-05 14:22:01.100 0 0 I C02510/kmsg: <3>[ 12.1] prio1 beats col5",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            // Priority 2: OHOS hilog -t kmsg 5th-column single letter
            (
                "08-05 14:22:01.101 0 0 F C02510/kmsg: fatal kmsg",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "08-05 14:22:01.102 0 0 E C02510/kmsg: error kmsg",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "08-05 14:22:01.103 0 0 W C02510/kmsg: warn kmsg",
                LogSource::Kmsg,
                LogLevel::Warn,
            ),
            (
                "08-05 14:22:01.104 0 0 D C02510/kmsg: debug kmsg",
                LogSource::Kmsg,
                LogLevel::Debug,
            ),
            (
                "08-05 14:22:01.105 0 0 I C02510/kmsg: ordinary boot info",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            // Priority 3: high-risk FATAL kernel keywords
            (
                "[ 42.10] Kernel panic - not syncing: Attempted to kill init!",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "08-05 14:22:01.106 0 0 I C02510/kmsg: [ 42.11] BUG: KASAN slab-out-of-bounds",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "[ 42.12] Internal error: Oops: 96000004 [#1] PREEMPT SMP",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "[ 42.13] Unable to handle kernel NULL pointer dereference",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "[ 42.14] sched: watchdog timeout on cpu3",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "[ 42.15] INFO: task render_service blocked; hung_task_timeout_secs=120",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            // Priority 3: high-risk ERROR kernel keywords
            (
                "08-05 14:22:01.107 0 0 I C02510/kmsg: [ 50.0] [DPU-E] pipe0 irq fail",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 50.1] dpu_drv: underflow detected on layer 2",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 50.2] display: need_restart_dpu_display triggered",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 50.3] dsi_tmg_te_det timeout wait",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 50.4] drm_atomic: fence wait failed ret=-110",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 50.5] [cam_isp] ERR: failed to power on sensor",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            // Negative boundary checks
            (
                "[ 51.0] debug: calibration ok",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            (
                "[ 51.1] stderr: redirected cleanly",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            (
                "[ 51.2] whoops: harmless metric",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            (
                "[ 51.3] h264avc: decoder init ok",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            // Raw kmsg lines whose 5th token is a single uppercase letter MUST NOT match OHOS col5!
            (
                "[ 51.4] usb port D Kernel panic - not syncing",
                LogSource::Kmsg,
                LogLevel::Fatal,
            ),
            (
                "[ 51.5] dpu pipe W underflow detected",
                LogSource::Kmsg,
                LogLevel::Error,
            ),
            (
                "[ 51.6] drm crtc F nominal init ok",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            (
                "[ 51.7] template vec<3> normal",
                LogSource::Kmsg,
                LogLevel::Info,
            ),
            ("[ 51.8] reg<0> value ok", LogSource::Kmsg, LogLevel::Info),
            // AVC split
            (
                "08-05 14:22:01.108 0 0 I C02510/kmsg: audit: type=1400 avc: denied { read } for pid=4321",
                LogSource::Avc,
                LogLevel::Warn,
            ),
            (
                "<5>[ 52.0] type=1400 avc: denied { open } comm=\"camera_host\"",
                LogSource::Avc,
                LogLevel::Warn,
            ),
        ];

        for &(line, exp_src, exp_lvl) in cases {
            let (got_src, got_lvl) = classify_ohos_source_and_level(LogSource::Kmsg, line);
            assert_eq!(got_src, exp_src, "source mismatch for: {line}");
            assert_eq!(got_lvl, exp_lvl, "level mismatch for: {line}");
        }
        // LogSource::Pstore also classifies kernel panic / DPU errors accurately.
        assert_eq!(
            classify_ohos_log_level(LogSource::Pstore, "[ 42.0] Kernel panic - not syncing"),
            LogLevel::Fatal
        );
        assert_eq!(
            classify_ohos_log_level(LogSource::Pstore, "[ 42.1] [DPU-E] underflow"),
            LogLevel::Error
        );
    }

    #[test]
    fn validates_faultlog_filenames_and_parses_faultlog_and_pstore_dumps() {
        assert!(
            validate_faultlog_filename("cppcrash-com.ohos.camera-20010032-20261213180122").is_ok()
        );
        assert!(validate_faultlog_filename("sanitizer-media-srv_1.log").is_ok());
        assert!(validate_faultlog_filename("../etc/passwd").is_err());
        assert!(validate_faultlog_filename("..").is_err());
        assert!(validate_faultlog_filename("a..b").is_err());
        assert!(validate_faultlog_filename("foo/bar").is_err());
        assert!(validate_faultlog_filename("foo;id").is_err());
        assert!(validate_faultlog_filename("foo$bar").is_err());
        assert!(validate_faultlog_filename("").is_err());
        assert!(validate_faultlog_filename(".env").is_err());

        let (ft, proc_name, fpid, ts) =
            parse_faultlog_filename_meta("cppcrash-camera-daemon-20010032-20261213180122");
        assert_eq!(ft, "cppcrash");
        assert_eq!(proc_name, "camera-daemon");
        assert_eq!(fpid, Some(20010032));
        assert_eq!(ts, "2026-12-13 18:01:22");

        let raw_list = concat!(
            "__UD_FL_ITEM__ cppcrash-com.ohos.camera-20010032-20261213180122 2048\n",
            "Pid:4312\n",
            "Process name:com.ohos.camera\n",
            "Reason:Signal:SIGSEGV contact=ops@example.com serial=SNMOCK123456\n",
            "__UD_FL_ITEM__ sanitizer-audio_srv-1013-20261213180200 1024\n",
            "Pid:1900\n",
            "Reason:ASan heap-buffer-overflow\n",
        );
        let parsed = parse_faultlog_list_output(raw_list, Some("SNMOCK123456"));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].fault_type, "cppcrash");
        assert_eq!(parsed[0].pid, Some(4312));
        assert_eq!(parsed[0].size_bytes, 2048);
        assert!(parsed[0].summary.contains("[REDACTED:EMAIL]"));
        assert!(!parsed[0].summary.contains("SNMOCK123456"));
        assert_eq!(parsed[1].fault_type, "sanitizer");
        assert_eq!(parsed[1].pid, Some(1900));

        let raw_pstore = concat!(
            "__UD_PSTORE_FILE__ console-ramoops-0 200000\n",
            "[ 99.1] Kernel panic - not syncing: watchdog timeout user=ops@example.com\n",
            "[ 99.2] Rebooting now\n",
            "__UD_PSTORE_END__\n",
            "__UD_PSTORE_FILE__ unrelated-file 10\n",
            "ignored\n",
            "__UD_PSTORE_END__\n",
        );
        let pfiles = parse_pstore_dump_output(raw_pstore, None);
        assert_eq!(pfiles.len(), 1);
        assert_eq!(pfiles[0].filename, "console-ramoops-0");
        assert!(pfiles[0].truncated);
        assert!(pfiles[0].content.contains("[REDACTED:EMAIL]"));
        let key_lines = extract_pstore_key_lines(&pfiles, 16);
        assert!(key_lines.iter().any(|l| l.contains("Kernel panic")));

        // Verify 256 KiB UTF-8 safe truncation + redaction + missing marker on live body parser.
        let big_zh = "鸿蒙崩溃堆栈诊断".repeat(12_000); // > 288 KiB multi-byte UTF-8
        let big_stdout = format!(
            "__UD_FL_SIZE__={}\n__UD_FL_BODY__\nProcess name:com.ohos.cam\nEmail:dev@example.com Serial:SNMOCK998877\n{}",
            big_zh.len() + 64,
            big_zh
        );
        let parsed_body = parse_live_faultlog_body_output(
            &big_stdout,
            "phys-01",
            "cppcrash-com.ohos.cam-20010032-20261213180122",
            Some("SNMOCK998877"),
        )
        .expect("parse big body");
        assert!(parsed_body.truncated);
        assert!(parsed_body.live_read);
        assert!(!parsed_body.simulated);
        assert!(parsed_body.content.len() <= MAX_FAULTLOG_CONTENT_BYTES + 64);
        assert!(parsed_body.content.contains("[REDACTED:EMAIL]"));
        assert!(!parsed_body.content.contains("dev@example.com"));
        assert!(!parsed_body.content.contains("SNMOCK998877"));

        let missing = parse_live_faultlog_body_output(
            "__UD_FL_NOT_FOUND__\n",
            "phys-01",
            "cppcrash-missing-1-20261213180000",
            None,
        );
        assert!(matches!(missing, Err(DeviceManagerError::NotFound(_))));

        // Body containing literal `__UD_FL_NOT_FOUND__` + leading blank line + CRLF MUST return Ok!
        let spoof_body = concat!(
            "__UD_FL_SIZE__=110\r\n",
            "__UD_FL_BODY__\r\n",
            "\r\n",
            "Process name:uniodeck-daemon\r\n",
            "__UD_FL_NOT_FOUND__\r\n",
            "#00 pc 00001234\r\n",
        );
        let parsed_spoof = parse_live_faultlog_body_output(
            spoof_body,
            "phys-01",
            "cppcrash-uniodeck-daemon-1000-20261213180122",
            None,
        )
        .expect("literal marker inside body must NOT trigger 404");
        assert!(parsed_spoof.content.starts_with("\r\n"));
        assert!(parsed_spoof.content.contains("__UD_FL_NOT_FOUND__"));
        assert_eq!(parsed_spoof.process_name, "uniodeck-daemon");

        // Exact 128 KiB Pstore file with framing `\n__UD_PSTORE_END__\n` MUST NOT be falsely truncated!
        let exact_128k = format!("{}\n", "A".repeat(MAX_PSTORE_FILE_BYTES - 1));
        assert_eq!(exact_128k.len(), MAX_PSTORE_FILE_BYTES);
        let raw_exact_pstore = format!(
            "__UD_PSTORE_FILE__ console-ramoops-0 {MAX_PSTORE_FILE_BYTES}\n{exact_128k}\n__UD_PSTORE_END__\n"
        );
        let exact_files = parse_pstore_dump_output(&raw_exact_pstore, None);
        assert_eq!(exact_files.len(), 1);
        assert_eq!(exact_files[0].size_bytes, MAX_PSTORE_FILE_BYTES as u64);
        assert!(
            !exact_files[0].truncated,
            "exact 128 KiB pstore file must not be marked truncated"
        );
        assert_eq!(exact_files[0].content.len(), MAX_PSTORE_FILE_BYTES);

        // Nonced pstore framing ignores literal `__UD_PSTORE_END__` inside file body.
        let nonced_raw = concat!(
            "__UD_PSTORE_abc123_FILE__ dmesg-ramoops-0 42\n",
            "line1\n__UD_PSTORE_END__\nline2\n",
            "\n__UD_PSTORE_abc123_END__\n",
        );
        let nonced_files = parse_pstore_dump_output_with_markers(
            nonced_raw,
            "__UD_PSTORE_abc123_FILE__ ",
            "__UD_PSTORE_abc123_END__",
            None,
        );
        assert_eq!(nonced_files.len(), 1);
        assert!(nonced_files[0].content.contains("__UD_PSTORE_END__"));
        assert!(nonced_files[0].content.contains("line2"));
    }
}
