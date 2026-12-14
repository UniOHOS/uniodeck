//! Stdio JSON-RPC 2.0 MCP server dispatching the 13 UnioDeck tools to `uniodeckd` using
//! strictly `agent_token` from `$UNIODECK_STATE_DIR/daemon.json`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child as AsyncChild, Command as AsyncCommand};
use uniodeck_adapters::ExternalLeaseState;
use uniodeck_core::{ENV_DEVICE_LOCK_PATH, inspect_external_flock, read_session_registry_readonly};
use uniodeck_daemon::{CALLER_SESSION_HEADER, DaemonRuntimeInfo, read_daemon_json};

const DAEMON_BIN_NAME: &str = if cfg!(windows) {
    "uniodeckd.exe"
} else {
    "uniodeckd"
};

use crate::tools::{build_tool_descriptors, format_bounded_mcp_text};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Default per-request HTTP timeout when no tool-level `timeout_ms` is specified (`60 s`).
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 60_000;

/// Safety margin added on top of tool-requested `timeout_ms` (`15 s`).
pub const TIMEOUT_SAFETY_MARGIN_MS: u64 = 15_000;

/// Hard upper bound for any single MCP-to-daemon HTTP request timeout (`360 s`).
pub const MAX_HTTP_TIMEOUT_MS: u64 = 360_000;

/// Computes the dynamic per-request HTTP timeout (`timeout_ms + 15_000 ms`, capped at `360 s`).
#[must_use]
pub fn compute_request_timeout(requested_timeout_ms: Option<u64>) -> Duration {
    match requested_timeout_ms {
        Some(ms) => Duration::from_millis(
            ms.saturating_add(TIMEOUT_SAFETY_MARGIN_MS)
                .clamp(TIMEOUT_SAFETY_MARGIN_MS, MAX_HTTP_TIMEOUT_MS),
        ),
        None => Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS),
    }
}

fn compact_single_health_evidence(health: &mut Value, max_lines: usize, max_chars: usize) {
    let Some(obj) = health.as_object_mut() else {
        return;
    };
    if let Some(arr) = obj
        .get_mut("recent_evidence")
        .and_then(|v| v.as_array_mut())
    {
        arr.truncate(max_lines);
        for item in arr.iter_mut() {
            if let Some(s) = item.as_str()
                && s.chars().count() > max_chars
            {
                let truncated: String = s.chars().take(max_chars.saturating_sub(3)).collect();
                *item = json!(format!("{truncated}..."));
            }
        }
    }
}

/// Ensures `physical_display_health` evidence lines do not push inline MCP JSON past `4096 B`.
fn compact_physical_display_health_for_mcp(payload: &mut Value) {
    let encoded_len = serde_json::to_string(payload).map_or(0, |s| s.len());
    if encoded_len <= 3_500 {
        return;
    }
    let apply_pass = |root: &mut Value, max_lines: usize, max_chars: usize| {
        if let Some(health) = root.get_mut("physical_display_health") {
            compact_single_health_evidence(health, max_lines, max_chars);
        }
        if let Some(devices) = root.get_mut("devices").and_then(|v| v.as_array_mut()) {
            for dev in devices.iter_mut() {
                if let Some(health) = dev.get_mut("physical_display_health") {
                    compact_single_health_evidence(health, max_lines, max_chars);
                }
            }
        }
    };
    apply_pass(payload, 2, 120);
    if serde_json::to_string(payload).map_or(0, |s| s.len()) > 3_900 {
        apply_pass(payload, 0, 0);
    }
}

/// Default idle shutdown timeout (seconds) when `uniodeck-mcp` auto-starts `uniodeckd --live-dev`.
pub const DEFAULT_MCP_IDLE_EXIT_SECS: u64 = 300;

/// Environment variable overriding the idle auto-exit timeout for auto-started `uniodeckd --live-dev`.
pub const ENV_MCP_IDLE_EXIT_SECS: &str = "UNIODECK_MCP_IDLE_EXIT_SECS";

/// Environment variable enabling strict external flock presence verification even in `HeldBySelf`.
pub const ENV_STRICT_EXTERNAL_FLOCK: &str = "UNIODECK_STRICT_EXTERNAL_FLOCK";

/// Stdio JSON-RPC 2.0 server backed by a local `uniodeckd` instance.
pub struct McpServer {
    state_dir: PathBuf,
    http: reqwest::Client,
    registry_path_override: Option<PathBuf>,
    device_lock_path_override: Option<PathBuf>,
    daemon_bin_override: Option<PathBuf>,
    idle_exit_secs_override: Option<u64>,
    autostart_lock: tokio::sync::Mutex<()>,
}

impl McpServer {
    /// Creates an MCP server reading `$UNIODECK_STATE_DIR/daemon.json` on demand.
    ///
    /// Does not set a global 60 s request cutoff; each request computes its own dynamic timeout
    /// via [`compute_request_timeout`].
    pub fn new(state_dir: PathBuf) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            state_dir,
            http,
            registry_path_override: None,
            device_lock_path_override: None,
            daemon_bin_override: None,
            idle_exit_secs_override: None,
            autostart_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Overrides the read-only `SESSION-REGISTRY.md` path for hold-lock `live-dev` autostart.
    #[must_use]
    pub fn with_registry_path(mut self, path: Option<PathBuf>) -> Self {
        self.registry_path_override = path.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// Overrides the read-only `/proc/locks` external collaborative lock path.
    #[must_use]
    pub fn with_device_lock_path(mut self, path: Option<PathBuf>) -> Self {
        self.device_lock_path_override = path.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// Overrides the `uniodeckd` binary path used by hold-lock autostart (primarily for offline tests).
    #[must_use]
    pub fn with_daemon_bin(mut self, path: Option<PathBuf>) -> Self {
        self.daemon_bin_override = path.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// Overrides `--idle-exit-secs` passed when `uniodeck-mcp` auto-starts `uniodeckd --live-dev`.
    #[must_use]
    pub fn with_idle_exit_secs(mut self, secs: Option<u64>) -> Self {
        self.idle_exit_secs_override = secs.filter(|&n| n > 0);
        self
    }

    /// Runs the line-delimited JSON-RPC 2.0 loop over arbitrary async streams (stdin/stdout or
    /// in-memory duplex streams for end-to-end integration tests).
    pub async fn serve<R, W>(&self, mut reader: R, mut writer: W) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_raw_line(trimmed).await {
                let encoded = serde_json::to_string(&resp).unwrap_or_else(|_| {
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialize error"}}"#
                        .to_owned()
                });
                writer.write_all(encoded.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    /// Parses and dispatches a single JSON-RPC 2.0 line. Returns `None` for notifications.
    pub async fn handle_raw_line(&self, raw: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {err}")
                    }
                }));
            }
        };
        self.handle_request(req).await
    }

    /// Dispatches a parsed JSON-RPC 2.0 request object.
    pub async fn handle_request(&self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and MUST NOT emit a response.
        if method == "notifications/initialized"
            || (method.starts_with("notifications/") && id.is_none())
        {
            return None;
        }

        let req_id = id?;

        match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "uniodeck-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })),
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": build_tool_descriptors()
                }
            })),
            "tools/call" => {
                let tool_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let (payload, mut is_error) = self.dispatch_tool(tool_name, &args).await;
                let text = match format_bounded_mcp_text(tool_name, payload, &self.state_dir) {
                    Ok(t) => {
                        if matches!(tool_name, "baseline_diff" | "regression_run") {
                            is_error |=
                                !serde_json::from_str::<Value>(&t).is_ok_and(|v| v["ok"] == true);
                        }
                        t
                    }
                    Err(err) => {
                        is_error = true;
                        json!({
                            "ok": false,
                            "code": "ERR_SPILL_IO",
                            "message": err.to_string(),
                        })
                        .to_string()
                    }
                };
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": is_error
                    }
                }))
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                }
            })),
        }
    }

    fn load_daemon_info(&self) -> Result<DaemonRuntimeInfo, Value> {
        read_daemon_json(&self.state_dir).map_err(|err| {
            json!({
                "ok": false,
                "code": "ERR_DAEMON_UNAVAILABLE",
                "message": format!("failed to load daemon.json from '{}': {err}", self.state_dir.display()),
                "retryable": true
            })
        })
    }

    fn effective_registry_path(&self) -> Option<PathBuf> {
        self.registry_path_override.clone().or_else(|| {
            std::env::var_os("UNIODECK_REGISTRY_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    }

    fn effective_device_lock_path(&self) -> Option<PathBuf> {
        self.device_lock_path_override.clone().or_else(|| {
            std::env::var_os(ENV_DEVICE_LOCK_PATH)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
    }

    fn effective_idle_exit_secs(&self) -> u64 {
        self.idle_exit_secs_override
            .or_else(|| {
                std::env::var(ENV_MCP_IDLE_EXIT_SECS)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|&n| n > 0)
            })
            .unwrap_or(DEFAULT_MCP_IDLE_EXIT_SECS)
    }

    async fn probe_daemon(&self) -> Result<(DaemonRuntimeInfo, bool), Value> {
        let info = self.load_daemon_info()?;
        if !is_pid_alive(info.pid) {
            return Err(json!({
                "ok": false,
                "code": "ERR_DAEMON_UNAVAILABLE",
                "message": format!("stale daemon.json in '{}' (pid {} is not alive)", self.state_dir.display(), info.pid),
                "retryable": true
            }));
        }
        let url = format!("{}/api/v1/health", info.base_url());
        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|err| {
                json!({
                    "ok": false,
                    "code": "ERR_DAEMON_CONNECT",
                    "message": format!("failed to probe daemon /api/v1/health: {err}"),
                    "retryable": true
                })
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() || body.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(json!({
                "ok": false,
                "code": "ERR_DAEMON_UNAVAILABLE",
                "message": format!("unhealthy daemon /api/v1/health HTTP {}", status.as_u16()),
                "retryable": true
            }));
        }
        let profile = body.get("profile").and_then(|v| v.as_str()).unwrap_or("");
        match profile {
            "offline-simulation-v2" => Ok((info, false)),
            "live-dev-v2" => Ok((info, true)),
            other => Err(json!({
                "ok": false,
                "code": "ERR_PROFILE_MISMATCH",
                "message": format!("unsupported daemon profile '{other}'"),
                "retryable": false
            })),
        }
    }

    async fn resolve_live_daemon(&self, args: &Value) -> Result<(DaemonRuntimeInfo, bool), Value> {
        let probe_err = match self.probe_daemon().await {
            Ok(found) => return Ok(found),
            Err(err) => err,
        };

        let _guard = self.autostart_lock.lock().await;
        if let Ok(found) = self.probe_daemon().await {
            return Ok(found);
        }

        let Some(registry_path) = self.effective_registry_path() else {
            return Err(probe_err);
        };

        let raw_caller = args.get("caller_session_id").and_then(|v| v.as_str());
        let caller = raw_caller
            .map(str::trim)
            .filter(|s| raw_caller == Some(*s) && valid_explicit_caller(s))
            .ok_or_else(|| {
                json!({
                    "ok": false,
                    "http_status": 403,
                    "code": "ERR_AUTOSTART_DENIED",
                    "message": format!(
                        "Fail-Closed: explicit non-placeholder caller_session_id is required to verify hold-lock ownership before auto-starting uniodeckd --live-dev (manual fallback: uniodeck daemon start --live-dev --registry-path '{}')",
                        registry_path.display()
                    ),
                    "retryable": false
                })
            })?;

        let lease = read_session_registry_readonly(&registry_path, caller);
        let device_lock_path = self.effective_device_lock_path();
        let flock = inspect_external_flock(device_lock_path.as_deref());

        match lease.state {
            ExternalLeaseState::Unlocked => {
                if flock.locked || flock.error.is_some() {
                    return Err(json!({
                        "ok": false,
                        "http_status": 403,
                        "code": "ERR_EXTERNAL_FLOCK_CONFLICT",
                        "holder_pids": flock.holder_pids,
                        "message": format!(
                            "Fail-Closed: external registry '{}' is IDLE but external collaborative flock is held or unreadable (pids={:?}, err={:?}); refusing live-dev autostart",
                            registry_path.display(),
                            flock.holder_pids,
                            flock.error
                        ),
                        "retryable": true
                    }));
                }
                return Err(json!({
                    "ok": false,
                    "http_status": 403,
                    "code": "ERR_AUTOSTART_DENIED",
                    "message": format!(
                        "Fail-Closed: external registry '{}' is IDLE (unclaimed); session '{}' does not hold the lock so live-dev autostart is refused (manual fallback: uniodeck daemon start --live-dev --registry-path '{}')",
                        registry_path.display(),
                        caller,
                        registry_path.display()
                    ),
                    "retryable": false
                }));
            }
            ExternalLeaseState::HeldByOther => {
                return Err(json!({
                    "ok": false,
                    "http_status": 403,
                    "code": "ERR_LEASE_HELD_BY_OTHER",
                    "holder_id": lease.holder_id,
                    "message": format!(
                        "Fail-Closed: external registry '{}' is held by '{}' (not '{}'); refusing live-dev autostart",
                        registry_path.display(),
                        lease.holder_id.as_deref().unwrap_or("unknown"),
                        caller
                    ),
                    "retryable": true
                }));
            }
            ExternalLeaseState::ParseErrorFailClosed => {
                return Err(json!({
                    "ok": false,
                    "http_status": 403,
                    "code": "ERR_REGISTRY_PARSE_ERROR",
                    "message": format!(
                        "Fail-Closed: external registry '{}' parse error ({}); refusing live-dev autostart",
                        registry_path.display(),
                        lease.reason.as_deref().unwrap_or("malformed")
                    ),
                    "retryable": false
                }));
            }
            ExternalLeaseState::HeldBySelf => {
                if let Some(ref err_msg) = flock.error {
                    return Err(json!({
                        "ok": false,
                        "http_status": 403,
                        "code": "ERR_EXTERNAL_FLOCK_CONFLICT",
                        "holder_pids": flock.holder_pids,
                        "message": format!(
                            "Fail-Closed: collaborative flock probe error ({err_msg}); refusing live-dev autostart"
                        ),
                        "retryable": true
                    }));
                }
                let strict_flock = std::env::var(ENV_STRICT_EXTERNAL_FLOCK)
                    .ok()
                    .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
                if strict_flock && flock.configured && !flock.locked {
                    return Err(json!({
                        "ok": false,
                        "http_status": 403,
                        "code": "ERR_EXTERNAL_FLOCK_CONFLICT",
                        "holder_pids": flock.holder_pids,
                        "message": "Fail-Closed: strict external flock enforcement requires active external flock under HeldBySelf",
                        "retryable": true
                    }));
                }
            }
        }

        let daemon_bin = discover_daemon_binary(self.daemon_bin_override.as_deref()).ok_or_else(|| {
            json!({
                "ok": false,
                "code": "ERR_DAEMON_BIN_NOT_FOUND",
                "message": format!("could not locate executable '{DAEMON_BIN_NAME}' for hold-lock live-dev autostart (build with 'cargo build --release -p uniodeck-daemon' or set UNIODECK_DAEMON_BIN)"),
                "retryable": false
            })
        })?;

        std::fs::create_dir_all(&self.state_dir).map_err(|err| {
            json!({
                "ok": false,
                "code": "ERR_DAEMON_START_FAILED",
                "message": format!("failed to prepare state dir '{}': {err}", self.state_dir.display()),
                "retryable": false
            })
        })?;

        let idle_exit_secs = self.effective_idle_exit_secs();
        let mut cmd = AsyncCommand::new(&daemon_bin);
        cmd.arg("--live-dev")
            .arg("--state-dir")
            .arg(&self.state_dir)
            .arg("--registry-path")
            .arg(&registry_path)
            .arg("--idle-exit-secs")
            .arg(idle_exit_secs.to_string())
            .env("UNIODECK_STATE_DIR", &self.state_dir)
            .env("UNIODECK_REGISTRY_PATH", &registry_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(false);
        if let Some(ref lock_path) = device_lock_path {
            cmd.arg("--device-lock-path").arg(lock_path);
            cmd.env(ENV_DEVICE_LOCK_PATH, lock_path);
        }
        if let Some(tmp_dir) = std::env::var_os("UNIODECK_TMP_DIR").filter(|v| !v.is_empty()) {
            cmd.env("UNIODECK_TMP_DIR", tmp_dir);
        }

        let mut child = cmd.spawn().map_err(|err| {
            json!({
                "ok": false,
                "code": "ERR_DAEMON_START_FAILED",
                "message": format!("failed to spawn '{} --live-dev': {err}", daemon_bin.display()),
                "retryable": true
            })
        })?;

        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Ok((info, is_live_dev)) = self.probe_daemon().await {
                if !is_live_dev {
                    terminate_and_reap_child(child);
                    return Err(json!({
                        "ok": false,
                        "code": "ERR_PROFILE_MISMATCH",
                        "message": "auto-started daemon reported unexpected profile (expected live-dev-v2)",
                        "retryable": false
                    }));
                }
                reap_child_in_background(child);
                return Ok((info, true));
            }
            if let Ok(Some(exit_status)) = child.try_wait() {
                return Err(json!({
                    "ok": false,
                    "code": "ERR_DAEMON_START_FAILED",
                    "message": format!("auto-started '{} --live-dev' exited early with status {exit_status}", daemon_bin.display()),
                    "retryable": true
                }));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        terminate_and_reap_child(child);
        Err(json!({
            "ok": false,
            "code": "ERR_DAEMON_START_FAILED",
            "message": format!("timed out waiting for auto-started '{} --live-dev' in '{}'", daemon_bin.display(), self.state_dir.display()),
            "retryable": true
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_daemon(
        &self,
        info: &DaemonRuntimeInfo,
        method: Method,
        path: &str,
        query: &[(String, String)],
        caller_session_id: Option<&str>,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, Value> {
        let url = format!("{}{}", info.base_url(), path);
        // Strictly use agent_token; uniodeck-mcp never uses human_token.
        let mut req = self
            .http
            .request(method, &url)
            .timeout(timeout)
            .bearer_auth(&info.agent_token);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(sid) = caller_session_id
            && !sid.trim().is_empty()
        {
            req = req.header(CALLER_SESSION_HEADER, sid.trim());
        }
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }

        let resp = req.send().await.map_err(|err| {
            json!({
                "ok": false,
                "code": "ERR_DAEMON_CONNECT",
                "message": err.to_string(),
                "retryable": true
            })
        })?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let parsed =
            serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));

        if status.is_success() {
            Ok(parsed)
        } else {
            Err(json!({
                "ok": false,
                "http_status": status.as_u16(),
                "code": parsed.get("code").cloned().unwrap_or_else(|| json!(format!("HTTP_{}", status.as_u16()))),
                "message": parsed.get("message").cloned().unwrap_or_else(|| json!(text)),
                "retryable": parsed.get("retryable").cloned().unwrap_or_else(|| json!(status.as_u16() == 423 || status.is_server_error()))
            }))
        }
    }

    async fn dispatch_tool(&self, tool_name: &str, args: &Value) -> (Value, bool) {
        let (info, is_live_dev) = match self.resolve_live_daemon(args).await {
            Ok(pair) => pair,
            Err(err_val) => return (err_val, true),
        };

        let result = match tool_name {
            "device_status" => self.tool_device_status(&info, args, is_live_dev).await,
            "screen_capture" => self.tool_screen_capture(&info, args).await,
            "ui_tree" => self.tool_ui_tree(&info, args).await,
            "ui_act" => self.tool_ui_act(&info, args).await,
            "shell_exec" => self.tool_shell_exec(&info, args).await,
            "logs_query" => self.tool_logs_query(&info, args).await,
            "forensic_bundle" => self.tool_forensic_bundle(&info, args).await,
            "lifecycle_op" => self.tool_lifecycle_op(&info, args).await,
            "regression_run" => self.tool_regression_run(&info, args).await,
            "baseline_diff" => self.tool_baseline_diff(&info, args).await,
            "takeover_status" => self.tool_takeover_status(&info, args, is_live_dev).await,
            "hil_control" => self.tool_hil_control(&info, args).await,
            "physical_snapshot" => self.tool_physical_snapshot(&info, args).await,
            other => Err(json!({
                "ok": false,
                "code": "ERR_UNKNOWN_TOOL",
                "message": format!("Unknown MCP tool '{other}'"),
                "retryable": false
            })),
        };

        match result {
            Ok(val) if matches!(tool_name, "baseline_diff" | "regression_run") => {
                let arg = |k: &str| args[k].as_str().unwrap_or("");
                let val = if tool_name == "baseline_diff" {
                    uniodeck_core::outcome::checked_diff(
                        val,
                        arg("device_id"),
                        arg("baseline_build"),
                        arg("candidate_build"),
                    )
                } else {
                    let device = arg("device_id");
                    let build = arg("build_tag").trim();
                    let ok = regression_target_matches(&val, device, build)
                        && uniodeck_core::outcome::run_ok(&val, device, build);
                    uniodeck_core::outcome::checked(val, ok)
                };
                let error = val["ok"] != true;
                (val, error)
            }
            Ok(val) => (val, false),
            Err(err_val) => (err_val, true),
        }
    }

    async fn tool_device_status(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
        is_live_dev: bool,
    ) -> Result<Value, Value> {
        let (device_id, caller) = status_args_for_mode(args, is_live_dev)?;
        if is_live_dev && device_id == "*" {
            let resp = self
                .call_daemon(
                    info,
                    Method::GET,
                    "/api/v1/devices",
                    &[],
                    Some(caller),
                    None,
                    compute_request_timeout(None),
                )
                .await?;
            let devices = resp
                .get("devices")
                .and_then(|v| v.as_array())
                .cloned()
                .ok_or_else(invalid_snapshot)?;
            let live_read = resp
                .get("live_read")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    devices.is_empty()
                        || devices
                            .iter()
                            .any(|d| d.get("simulated").and_then(|s| s.as_bool()) == Some(false))
                });
            let mut out = json!({"devices": devices, "live_read": live_read});
            compact_physical_display_health_for_mcp(&mut out);
            return Ok(out);
        }

        let status = self
            .call_daemon(
                info,
                Method::GET,
                &format!("/api/v1/devices/{}/status", encode_segment(device_id)),
                &[],
                Some(caller),
                None,
                compute_request_timeout(None),
            )
            .await?;
        check_target(&status, device_id, false)?;
        let mut dev = status
            .get("device")
            .cloned()
            .unwrap_or_else(|| status.clone());
        if !dev["substate"]
            .as_str()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Err(invalid_snapshot());
        }
        for key in [
            "privacy_state",
            "crash_count",
            "avc_count",
            "selinux_mode",
            "physical_display_health",
            "physical_stall_detected",
            "stream_stats",
        ] {
            if let Some(value) = status.get(key) {
                dev[key] = value.clone();
            }
        }
        // In offline-simulation-v2, keep strict false; in live-dev-v2, reflect server truth.
        let live_read = if is_live_dev {
            status
                .get("live_read")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| dev.get("simulated").and_then(|v| v.as_bool()) == Some(false))
        } else {
            false
        };
        dev["live_read"] = json!(live_read);
        let mut out = json!({"devices":[dev],"live_read":live_read});
        compact_physical_display_health_for_mcp(&mut out);
        Ok(out)
    }

    async fn tool_screen_capture(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let display_id = args.get("display_id").and_then(|v| v.as_u64()).unwrap_or(0);
        let include_ui_tree = args
            .get("include_ui_tree")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        self.call_daemon(
            info,
            Method::POST,
            &format!("/api/v1/devices/{}/capture", encode_segment(device_id)),
            &[],
            None,
            Some(json!({
                "display_id": display_id,
                "include_ui_tree": include_ui_tree
            })),
            compute_request_timeout(None),
        )
        .await
    }

    async fn tool_ui_tree(&self, info: &DaemonRuntimeInfo, args: &Value) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let mut q = Vec::new();
        if let Some(query) = args.get("query").and_then(|v| v.as_str()) {
            q.push(("query".to_owned(), query.to_owned()));
        }
        if let Some(max_nodes) = args.get("max_nodes").and_then(|v| v.as_u64()) {
            q.push(("max_nodes".to_owned(), max_nodes.to_string()));
        }
        let resp = self
            .call_daemon(
                info,
                Method::GET,
                &format!("/api/v1/devices/{}/ui-tree", encode_segment(device_id)),
                &q,
                None,
                None,
                compute_request_timeout(None),
            )
            .await?;
        Ok(json!({
            "total_nodes": resp.get("total_nodes").cloned().unwrap_or_else(|| json!(0)),
            "matched_nodes": resp.get("matched_nodes").cloned().unwrap_or_else(|| json!([])),
            "full_json_path": resp.get("full_json_path").cloned().unwrap_or_else(|| json!("")),
            "privacy_blanked": resp.get("privacy_blanked").cloned().unwrap_or(Value::Bool(false)),
        }))
    }

    async fn tool_ui_act(&self, info: &DaemonRuntimeInfo, args: &Value) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let caller = required_str(args, "caller_session_id")?;
        let action = required_str(args, "action")?;
        let mut body = serde_json::Map::new();
        body.insert("action".to_owned(), json!(action));
        for key in [
            "display_id",
            "x",
            "y",
            "x2",
            "y2",
            "duration_ms",
            "keycode",
            "modifiers",
            "text",
            "selector",
            "timeout_ms",
            "preserve_clipboard",
        ] {
            if let Some(v) = args.get(key) {
                body.insert(key.to_owned(), v.clone());
            }
        }
        let timeout = compute_request_timeout(args.get("timeout_ms").and_then(|v| v.as_u64()));
        self.call_daemon(
            info,
            Method::POST,
            &format!("/api/v1/devices/{}/ui-act", encode_segment(device_id)),
            &[],
            Some(caller),
            Some(Value::Object(body)),
            timeout,
        )
        .await
    }

    async fn tool_shell_exec(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let caller = required_str(args, "caller_session_id")?;
        let command = required_str(args, "command")?;
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(15_000);
        self.call_daemon(
            info,
            Method::POST,
            &format!("/api/v1/devices/{}/shell", encode_segment(device_id)),
            &[],
            Some(caller),
            Some(json!({
                "command": command,
                "timeout_ms": timeout_ms
            })),
            compute_request_timeout(Some(timeout_ms)),
        )
        .await
    }

    async fn tool_logs_query(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let mut q = Vec::new();
        if let Some(arr) = args.get("sources").and_then(|v| v.as_array()) {
            let joined: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            if !joined.is_empty() {
                q.push(("sources".to_owned(), joined.join(",")));
            }
        }
        if let Some(since_ms) = args.get("since_ms").and_then(|v| v.as_u64()) {
            q.push(("since_ms".to_owned(), since_ms.to_string()));
        }
        if let Some(until_ms) = args.get("until_ms").and_then(|v| v.as_u64()) {
            q.push(("until_ms".to_owned(), until_ms.to_string()));
        }
        if let Some(min_level) = args.get("min_level").and_then(|v| v.as_str()) {
            q.push(("min_level".to_owned(), min_level.to_owned()));
        }
        if let Some(keyword) = args.get("keyword").and_then(|v| v.as_str()) {
            q.push(("keyword".to_owned(), keyword.to_owned()));
        }
        if let Some(limit) = args.get("limit").and_then(|v| v.as_u64()) {
            q.push(("limit".to_owned(), limit.to_string()));
        }
        let resp = self
            .call_daemon(
                info,
                Method::GET,
                &format!("/api/v1/devices/{}/logs", encode_segment(device_id)),
                &q,
                None,
                None,
                compute_request_timeout(None),
            )
            .await?;
        let sample_lines = resp.get("entries").cloned().unwrap_or_else(|| json!([]));
        Ok(json!({
            "total_matched": resp.get("total_matched").cloned().unwrap_or_else(|| json!(0)),
            "sample_lines": sample_lines,
            "spill_path": resp.get("spill_path").cloned().unwrap_or(Value::Null),
        }))
    }

    async fn tool_forensic_bundle(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let window_sec = args
            .get("window_sec")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp_forensic_bundle");
        let resp = self
            .call_daemon(
                info,
                Method::POST,
                &format!(
                    "/api/v1/devices/{}/forensic-bundle",
                    encode_segment(device_id)
                ),
                &[],
                None,
                Some(json!({
                    "window_sec": window_sec,
                    "reason": reason
                })),
                compute_request_timeout(None),
            )
            .await?;
        // Keep MCP payload lean (file paths + integrity hashes, never huge inline markdown).
        let mut out = json!({
            "bundle_id": resp.get("bundle_id").cloned().unwrap_or(Value::Null),
            "bundle_dir": resp.get("bundle_dir").cloned().unwrap_or(Value::Null),
            "summary_path": resp.get("summary_path").cloned().unwrap_or(Value::Null),
            "shareable_dir": resp.get("shareable_dir").cloned().unwrap_or(Value::Null),
            "raw_private_dir": resp.get("raw_private_dir").cloned().unwrap_or(Value::Null),
            "sha256sums_path": resp.get("sha256sums_path").cloned().unwrap_or(Value::Null),
            "outer_sha256sums_hash": resp.get("outer_sha256sums_hash").cloned().unwrap_or(Value::Null),
            "privacy_blanked_intervals": resp.get("privacy_blanked_intervals").cloned().unwrap_or_else(|| json!(0)),
            "redaction_timeline_path": resp.get("redaction_timeline_path").cloned().unwrap_or(Value::Null),
            "physical_display_health": resp.get("physical_display_health").cloned().unwrap_or(Value::Null),
            "physical_stall_detected": resp.get("physical_stall_detected").cloned().unwrap_or(Value::Bool(false)),
        });
        compact_physical_display_health_for_mcp(&mut out);
        if let Some(reason) = resp.get("ring_empty_reason").filter(|v| !v.is_null())
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("ring_empty_reason".to_owned(), reason.clone());
        }
        Ok(out)
    }

    async fn tool_lifecycle_op(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let caller = required_str(args, "caller_session_id")?;
        let op = required_str(args, "op")?;
        let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
        let timeout = compute_request_timeout(params.get("timeout_ms").and_then(|v| v.as_u64()));
        self.call_daemon(
            info,
            Method::POST,
            &format!("/api/v1/devices/{}/lifecycle", encode_segment(device_id)),
            &[],
            Some(caller),
            Some(json!({
                "op": op,
                "params": params
            })),
            timeout,
        )
        .await
    }

    async fn tool_regression_run(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let caller = required_str(args, "caller_session_id")?;
        let build_tag = required_str(args, "build_tag")?;
        if args["device_id"] != device_id || !valid_regression_request(device_id, build_tag) {
            return Err(json!({
                "ok": false, "code": "ERR_INVALID_PARAMS",
                "message": "Expected one canonical device and a nonempty build tag",
                "retryable": false
            }));
        }
        let suite_path = args
            .get("suite_path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let suite_yaml = args
            .get("suite_yaml")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if suite_path.is_none() && suite_yaml.is_none() {
            return Err(json!({
                "ok": false,
                "code": "ERR_INVALID_PARAMS",
                "message": "regression_run requires either non-empty 'suite_path' or 'suite_yaml'",
                "retryable": false
            }));
        }
        let mut body = serde_json::Map::new();
        if let Some(sp) = suite_path {
            body.insert("suite_path".to_owned(), json!(sp));
        }
        body.insert("build_tag".to_owned(), json!(build_tag));
        for key in ["suite_yaml", "cold_boot_ms", "crash_delta", "avc_delta"] {
            if let Some(v) = args.get(key) {
                body.insert(key.to_owned(), v.clone());
            }
        }
        self.call_daemon(
            info,
            Method::POST,
            &format!("/api/v1/devices/{}/regression", encode_segment(device_id)),
            &[],
            Some(caller),
            Some(Value::Object(body)),
            compute_request_timeout(None),
        )
        .await
    }

    async fn tool_baseline_diff(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let baseline_build = required_str(args, "baseline_build")?;
        let candidate_build = required_str(args, "candidate_build")?;
        let q = vec![
            ("device_id".to_owned(), device_id.to_owned()),
            ("baseline_build".to_owned(), baseline_build.to_owned()),
            ("candidate_build".to_owned(), candidate_build.to_owned()),
        ];
        let resp = self
            .call_daemon(
                info,
                Method::GET,
                "/api/v1/baselines/diff",
                &q,
                None,
                None,
                compute_request_timeout(None),
            )
            .await?;
        let mut resp = resp;
        if resp.is_object() && resp.get("cold_boot_ms").is_none() {
            resp["cold_boot_ms"] = json!({"baseline":resp["baseline_cold_boot_ms"],"candidate":resp["candidate_cold_boot_ms"],"pct_change":resp["cold_boot_pct_change"]});
        }
        Ok(resp)
    }

    async fn tool_takeover_status(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
        is_live_dev: bool,
    ) -> Result<Value, Value> {
        let (device_id, caller) = status_args(args)?;
        let mut resp = self
            .call_daemon(
                info,
                Method::GET,
                &format!("/api/v1/devices/{}/takeover", encode_segment(device_id)),
                &[],
                Some(caller),
                None,
                compute_request_timeout(None),
            )
            .await?;
        check_target(&resp, device_id, true)?;
        let live_read = if is_live_dev {
            resp.get("live_read")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        } else {
            false
        };
        resp["live_read"] = json!(live_read);
        Ok(resp)
    }

    async fn tool_hil_control(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let op = required_str(args, "op")?;
        let caller = args.get("caller_session_id").and_then(|v| v.as_str());
        let device_id = args
            .get("device_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let params = args.get("params").cloned().unwrap_or_else(|| json!({}));

        if op == "status" {
            let st = self
                .call_daemon(
                    info,
                    Method::GET,
                    "/api/v1/hil/status",
                    &[],
                    caller,
                    None,
                    compute_request_timeout(None),
                )
                .await?;
            let cutoff_active = st
                .get("cutoff_active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let cutoff_reason = st.get("cutoff_reason").cloned().unwrap_or(Value::Null);
            let active_faults = st
                .get("active_faults")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let fault_state = derive_hil_fault_state(cutoff_active, &cutoff_reason, &active_faults);
            return Ok(json!({
                "ok": true,
                "usb_route": st.get("route").cloned().unwrap_or(Value::Null),
                "pd_profile": st.get("active_pd_profile").cloned().unwrap_or(Value::Null),
                "power_sample": st.get("last_sample").cloned().unwrap_or(Value::Null),
                "cutoff_active": cutoff_active,
                "cutoff_reason": cutoff_reason,
                "active_faults": active_faults,
                "fault_state": fault_state,
            }));
        }

        let mut body = serde_json::Map::new();
        body.insert("op".to_owned(), json!(op));
        body.insert("params".to_owned(), params.clone());
        if let Some(dev_id) = device_id {
            body.insert("device_id".to_owned(), json!(dev_id));
        }
        let req_timeout_ms = params
            .get("off_ms")
            .or_else(|| params.get("timeout_ms"))
            .and_then(|v| v.as_u64());
        let resp = self
            .call_daemon(
                info,
                Method::POST,
                "/api/v1/hil/control",
                &[],
                caller,
                Some(Value::Object(body)),
                compute_request_timeout(req_timeout_ms),
            )
            .await?;
        Ok(json!({
            "ok": resp.get("ok").cloned().unwrap_or(Value::Bool(true)),
            "usb_route": resp.get("usb_route").cloned().unwrap_or(Value::Null),
            "pd_profile": resp.get("pd_profile").cloned().unwrap_or(Value::Null),
            "power_sample": resp.get("power_sample").cloned().unwrap_or(Value::Null),
            "cutoff_active": resp.get("cutoff_active").cloned().unwrap_or(Value::Bool(false)),
            "cutoff_reason": resp.get("cutoff_reason").cloned().unwrap_or(Value::Null),
            "active_faults": resp.get("active_faults").cloned().unwrap_or_else(|| json!([])),
            "fault_state": resp.get("fault_state").cloned().unwrap_or(Value::Null),
        }))
    }

    async fn tool_physical_snapshot(
        &self,
        info: &DaemonRuntimeInfo,
        args: &Value,
    ) -> Result<Value, Value> {
        let device_id = required_str(args, "device_id")?;
        let compare_virtual = args
            .get("compare_virtual")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let display_id = args.get("display_id").and_then(|v| v.as_u64()).unwrap_or(0);
        if display_id > 1 {
            return Err(json!({
                "ok": false,
                "code": "ERR_INVALID_PARAMS",
                "message": format!("invalid display_id {display_id} (expected 0 or 1)"),
                "retryable": false
            }));
        }

        let mut body = serde_json::Map::new();
        body.insert("compare_virtual".to_owned(), json!(compare_virtual));
        body.insert("display_id".to_owned(), json!(display_id));
        if let Some(cam) = args
            .get("camera_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("camera_id".to_owned(), json!(cam));
        }

        let resp = self
            .call_daemon(
                info,
                Method::POST,
                &format!(
                    "/api/v1/devices/{}/physical/snapshot",
                    encode_segment(device_id)
                ),
                &[],
                None,
                Some(Value::Object(body)),
                compute_request_timeout(None),
            )
            .await?;

        let mut out = json!({
            "ok": resp.get("ok").cloned().unwrap_or(Value::Bool(true)),
            "available": resp.get("available").cloned().unwrap_or(Value::Bool(false)),
            "calibrated": resp.get("calibrated").cloned().unwrap_or(Value::Bool(false)),
            "raw_image_path": resp.get("raw_image_path").cloned().unwrap_or(Value::Null),
            "rectified_image_path": resp.get("rectified_image_path").cloned().unwrap_or(Value::Null),
            "metrics": resp.get("metrics").cloned().unwrap_or(Value::Null),
            "verdict": resp.get("verdict").cloned().unwrap_or_else(|| json!("uncalibrated")),
            "physical_anomaly_detected": resp.get("physical_anomaly_detected").cloned().unwrap_or(Value::Bool(false)),
            "reason": resp.get("reason").cloned().unwrap_or_else(|| json!("")),
        });
        if let Some(vp) = resp.get("virtual_image_path").filter(|v| !v.is_null())
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("virtual_image_path".to_owned(), vp.clone());
        }
        Ok(out)
    }
}

fn derive_hil_fault_state(
    cutoff_active: bool,
    cutoff_reason: &Value,
    active_faults: &Value,
) -> Value {
    if cutoff_active {
        cutoff_reason
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| json!(s))
            .unwrap_or_else(|| json!("cutoff_active"))
    } else if let Some(arr) = active_faults.as_array()
        && !arr.is_empty()
    {
        let names: Vec<String> = arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect();
        json!(names.join(","))
    } else {
        Value::Null
    }
}

// Preserve the complete opaque caller declaration. Only the daemon can verify it.
// The regression HTTP envelope requires a single canonical device_id.
// Even null or matching aliases introduce a second representation.
fn valid_regression_request(device: &str, build: &str) -> bool {
    device.trim() == device
        && !matches!(device, "" | "." | ".." | "*")
        && !device.contains(',')
        && !device.chars().any(char::is_control)
        && !build.is_empty()
        && build.trim() == build
}

fn regression_target_matches(reply: &Value, device: &str, build: &str) -> bool {
    valid_regression_request(device, build)
        && reply["device_id"] == device
        && reply["build_tag"] == build
        && reply.get("device").is_none()
        && reply.get("devices").is_none()
}

fn valid_explicit_caller(caller: &str) -> bool {
    !caller.is_empty()
        && !caller.ends_with(':')
        && caller.bytes().all(|c| c.is_ascii_graphic() && c != b',')
        && !matches!(caller, "agent-readonly" | "human-operator" | "uniodeck-cli")
        && caller
            .strip_prefix("py-sdk-")
            .is_none_or(|s| !s.bytes().all(|b| b.is_ascii_digit()))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn discover_daemon_binary(explicit_override: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit_override.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(p.to_path_buf());
    }
    if let Some(env_bin) = std::env::var_os("UNIODECK_DAEMON_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(env_bin));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(DAEMON_BIN_NAME));
        if dir.file_name().is_some_and(|n| n == "deps")
            && let Some(parent) = dir.parent()
        {
            candidates.push(parent.join(DAEMON_BIN_NAME));
        }
    }
    if let Some(repo) = std::env::var_os("UNIODECK_REPO_ROOT").filter(|v| !v.is_empty()) {
        let root = PathBuf::from(repo);
        candidates.push(root.join("target").join("release").join(DAEMON_BIN_NAME));
        candidates.push(root.join("target").join("debug").join(DAEMON_BIN_NAME));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let h = PathBuf::from(home);
        candidates.push(h.join(".local").join("bin").join(DAEMON_BIN_NAME));
        candidates.push(h.join(".cargo").join("bin").join(DAEMON_BIN_NAME));
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join(DAEMON_BIN_NAME));
        }
    }
    candidates.into_iter().find(|p| is_executable_file(p))
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: kill(pid, 0) only probes process existence without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

#[cfg(not(unix))]
fn is_pid_alive(pid: u32) -> bool {
    pid > 0
}

fn status_args(args: &Value) -> Result<(&str, &str), Value> {
    status_args_for_mode(args, false)
}

fn status_args_for_mode(args: &Value, allow_wildcard: bool) -> Result<(&str, &str), Value> {
    let device = required_str(args, "device_id")?;
    let caller = required_str(args, "caller_session_id")?;
    let bad_device = matches!(device, "." | "..") || (!allow_wildcard && device == "*");
    if !args.as_object().is_some_and(|o| o.len() == 2)
        || args["device_id"] != device
        || args["caller_session_id"] != caller
        || bad_device
        || device.contains(',')
        || device.chars().any(char::is_control)
        || !valid_explicit_caller(caller)
    {
        return Err(
            json!({"ok":false,"code":"ERR_INVALID_PARAMS","message":"Expected one device_id and explicit caller_session_id","retryable":false}),
        );
    }
    Ok((device, caller))
}

fn invalid_snapshot() -> Value {
    json!({"ok":false,"code":"ERR_STATUS_SNAPSHOT","message":"Missing or inconsistent device snapshot","retryable":false})
}

fn check_target(v: &Value, device: &str, takeover: bool) -> Result<(), Value> {
    if !uniodeck_core::outcome::snapshot_ok(v, device, takeover) {
        return Err(invalid_snapshot());
    }
    Ok(())
}

fn required_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, Value> {
    args.get(field)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            json!({
                "ok": false,
                "code": "ERR_INVALID_PARAMS",
                "message": format!("Missing required non-empty string parameter '{field}'"),
                "retryable": false
            })
        })
}

fn encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Spawns a non-blocking async reaper task (`tokio::process::Child::wait().await`) so an
/// auto-started `uniodeckd` child never lingers as a zombie (`<defunct>`) while `uniodeck-mcp`
/// stays alive, AND never blocks Tokio runtime shutdown when MCP stdin closes while the 300s
/// idle daemon continues running in the background (`kill_on_drop(false)`).
fn reap_child_in_background(mut child: AsyncChild) {
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
}

/// Terminates and asynchronously reaps an auto-started child whose startup failed or timed out.
fn terminate_and_reap_child(mut child: AsyncChild) {
    tokio::spawn(async move {
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill().await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_target_requires_one_identity() {
        let reply = json!({"device_id":"D","build_tag":"v1","metadata":{"device":"unrelated"}});
        assert!(regression_target_matches(&reply, "D", "v1"));
        for id in [" D", "D ", "A\u{80}B", "A\u{9f}B", "D,E"] {
            assert!(!valid_regression_request(id, "v1"));
        }
        assert!(!valid_regression_request("D", ""));
        assert!(!regression_target_matches(&reply, "other", "v1"));
        assert!(!regression_target_matches(&reply, "D", "v2"));
        for key in ["device", "devices"] {
            for extra in [
                Value::Null,
                json!("D"),
                json!({"device_id":"other"}),
                json!([]),
            ] {
                let mut ambiguous = reply.clone();
                ambiguous[key] = extra;
                assert!(!regression_target_matches(&ambiguous, "D", "v1"));
            }
        }
    }

    #[test]
    fn targeted_status_never_supplies_an_identity() {
        for args in [
            json!({}),
            json!({"device_id":"d"}),
            json!({"caller_session_id":"s"}),
            json!({"device_id":"d","caller_session_id":"s","devices":["d"]}),
            json!({"device_id":"d","caller_session_id":"agent-readonly"}),
        ] {
            assert!(status_args(&args).is_err());
        }
        for caller in ["generic", "one:session", "two:session"] {
            let args = json!({"device_id":"d","caller_session_id":caller});
            assert_eq!(status_args(&args).unwrap(), ("d", caller));
        }
    }

    #[test]
    fn dynamic_request_timeout_adds_margin_and_caps_at_360s() {
        assert_eq!(compute_request_timeout(None), Duration::from_secs(60));
        assert_eq!(
            compute_request_timeout(Some(10_000)),
            Duration::from_millis(25_000)
        );
        assert_eq!(
            compute_request_timeout(Some(120_000)),
            Duration::from_millis(135_000)
        );
        assert_eq!(
            compute_request_timeout(Some(300_000)),
            Duration::from_millis(315_000)
        );
        assert_eq!(
            compute_request_timeout(Some(500_000)),
            Duration::from_secs(360)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reap_child_in_background_prevents_zombie_process() {
        let child = AsyncCommand::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(false)
            .spawn()
            .expect("spawn short-lived child");
        let pid = child.id().expect("child pid");
        reap_child_in_background(child);

        let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut reaped = false;
        while Instant::now() < deadline {
            match std::fs::read_to_string(&stat_path) {
                Err(_) => {
                    reaped = true;
                    break;
                }
                Ok(content) => {
                    if !content.contains(") Z ") {
                        // Still running briefly; wait a little more.
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            reaped,
            "background reaper must reap child pid {pid} without zombie residue"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reap_child_in_background_does_not_block_runtime_shutdown_on_long_lived_child() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build isolated runtime");

        let child_pid: u32 = rt.block_on(async {
            let child = AsyncCommand::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(false)
                .spawn()
                .expect("spawn long-lived child");
            let pid = child.id().expect("child pid");
            reap_child_in_background(child);
            tokio::task::yield_now().await;
            pid
        });

        let drop_start = Instant::now();
        drop(rt);
        let drop_elapsed = drop_start.elapsed();

        let raw_pid = i32::try_from(child_pid).expect("pid fits i32");
        let still_alive = unsafe { libc::kill(raw_pid, 0) } == 0;
        // Clean up the long-lived test process immediately so zero stray sleep processes remain.
        unsafe {
            let _ = libc::kill(raw_pid, libc::SIGKILL);
            let mut status: libc::c_int = 0;
            let _ = libc::waitpid(raw_pid, &mut status, 0);
        }

        assert!(
            drop_elapsed < Duration::from_millis(500),
            "Tokio runtime drop (parent MCP exit on stdin EOF) must not be stalled by a 30s child; took {drop_elapsed:?}"
        );
        assert!(
            still_alive,
            "detached daemon child must remain alive when MCP runtime shuts down"
        );
    }
}
