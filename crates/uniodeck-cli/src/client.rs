//! Thin HTTP client context shared by all `uniodeck` CLI subcommands.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use reqwest::Method;
use serde_json::Value;
use uniodeck_daemon::{CALLER_SESSION_HEADER, DaemonRuntimeInfo, read_daemon_json};

/// Authentication role used by CLI requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CliRole {
    #[default]
    Human,
    Agent,
}

/// Shared execution context passed into every CLI subcommand handler.
#[derive(Clone)]
pub struct CliContext {
    pub state_dir: PathBuf,
    pub json: bool,
    pub role: CliRole,
    pub caller_session_id: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for CliContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliContext")
            .field("state_dir", &self.state_dir)
            .field("json", &self.json)
            .field("role", &self.role)
            .field("caller_session_id", &self.caller_session_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl CliContext {
    /// Creates a loopback-safe HTTP client context (explicitly bypassing host proxies).
    pub fn new(
        state_dir: PathBuf,
        json: bool,
        role: CliRole,
        caller_session_id: String,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .context("failed to initialize HTTP client")?;
        Ok(Self {
            state_dir,
            json,
            role,
            caller_session_id,
            http,
        })
    }

    /// Reads and validates `$UNIODECK_STATE_DIR/daemon.json`.
    pub fn load_daemon(&self) -> Result<DaemonRuntimeInfo> {
        read_daemon_json(&self.state_dir).with_context(|| {
            format!(
                "failed to read daemon.json under '{}' (is uniodeckd running?)",
                self.state_dir.display()
            )
        })
    }

    /// Sends an unauthenticated `GET /api/v1/health` probe against `info`.
    pub async fn get_health(&self, info: &DaemonRuntimeInfo) -> Result<Value> {
        let url = format!("{}/api/v1/health", info.base_url());
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failed to connect to {url}"))?;
        parse_http_json_response(resp).await
    }

    /// Sends an authenticated `GET` request to `uniodeckd`.
    pub async fn get_json(&self, path: &str, query: &[(String, String)]) -> Result<Value> {
        let info = self.load_daemon()?;
        self.request_json(&info, Method::GET, path, query, None, false)
            .await
    }

    /// Single-target snapshot. A caller declaration cannot certify freshness or a lease.
    pub async fn status_snapshot(&self, device: &str, takeover: bool) -> Result<Value> {
        let caller = &self.caller_session_id;
        if device.trim() != device
            || matches!(device, "" | "." | ".." | "*")
            || device.contains(',')
            || device.chars().any(char::is_control)
            || !DaemonRuntimeInfo::valid_ui_session(caller)
        {
            bail!("Expected a single device ID and explicit --caller-session-id");
        }
        let endpoint = if takeover { "takeover" } else { "status" };
        let info = self.load_daemon()?;
        let is_live_dev = self
            .get_health(&info)
            .await
            .ok()
            .and_then(|h| {
                h.get("profile")
                    .and_then(Value::as_str)
                    .map(|p| p == "live-dev-v2")
            })
            .unwrap_or(false);
        let mut value = self
            .request_json(
                &info,
                Method::GET,
                &format!("/api/v1/devices/{}/{endpoint}", encode_segment(device)),
                &[],
                None,
                false,
            )
            .await?;
        if !uniodeck_core::outcome::snapshot_ok(&value, device, takeover) {
            bail!("Missing or inconsistent device snapshot");
        }
        let effective_live = if is_live_dev {
            value["live_read"].as_bool().unwrap_or(false)
        } else {
            false
        };
        if let Some(dev) = value.get_mut("device") {
            dev["live_read"] = Value::Bool(effective_live);
        }
        value["live_read"] = Value::Bool(effective_live);
        Ok(value)
    }

    /// Sends an authenticated `POST` request to `uniodeckd`.
    ///
    /// When `require_human` is `true`, strictly requires `CliRole::Human` (`human_token`) and
    /// immediately fails locally with `ERR_HUMAN_TOKEN_REQUIRED` if the caller is in `Agent` role.
    pub async fn post_json(
        &self,
        path: &str,
        body: Option<Value>,
        require_human: bool,
    ) -> Result<Value> {
        if require_human && self.role != CliRole::Human {
            bail!(
                "ERR_HUMAN_TOKEN_REQUIRED: operation '{path}' requires human_token (--auth-role human), refusing --auth-role agent"
            );
        }
        let info = self.load_daemon()?;
        self.request_json(&info, Method::POST, path, &[], body, require_human)
            .await
    }

    async fn request_json(
        &self,
        info: &DaemonRuntimeInfo,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<Value>,
        require_human: bool,
    ) -> Result<Value> {
        if require_human {
            if self.role != CliRole::Human {
                bail!(
                    "ERR_HUMAN_TOKEN_REQUIRED: operation '{path}' requires human_token (--auth-role human), refusing --auth-role agent"
                );
            }
            if info.human_token.trim().is_empty() {
                bail!("ERR_HUMAN_TOKEN_REQUIRED: human_token is missing from daemon.json");
            }
        }
        let token = match self.role {
            CliRole::Human => &info.human_token,
            CliRole::Agent => &info.agent_token,
        };

        let url = format!("{}{}", info.base_url(), path);
        let status_get = method == Method::GET
            && path.starts_with("/api/v1/devices/")
            && (path.ends_with("/status") || path.ends_with("/takeover"));
        let mut req = self.http.request(method, &url).bearer_auth(token);
        if !query.is_empty() {
            req = req.query(query);
        }
        if (self.role == CliRole::Agent || status_get) && !self.caller_session_id.trim().is_empty()
        {
            req = req.header(CALLER_SESSION_HEADER, self.caller_session_id.trim());
        }
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("request failed: {url}"))?;
        parse_http_json_response(resp).await
    }

    /// Formats a result either as pretty JSON (`--json`) or human-readable text.
    pub fn render_output(&self, json_val: &Value, human_text: &str) -> Result<String> {
        if self.json {
            Ok(serde_json::to_string_pretty(json_val)?)
        } else {
            Ok(human_text.to_owned())
        }
    }
}

async fn parse_http_json_response(resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "raw": text }));
    if status.is_success() {
        Ok(parsed)
    } else {
        let code = parsed
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("HTTP_ERROR");
        let message = parsed
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or(&text);
        bail!("HTTP {} [{}]: {}", status.as_u16(), code, message);
    }
}

/// Percent-encodes a single URL path segment safely.
#[must_use]
pub fn encode_segment(raw: &str) -> String {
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
