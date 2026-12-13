//! Scoped authentication (`human_token` / `agent_token`), atomic `daemon.json` persistence,
//! constant-time Bearer token verification, exact-port `Origin` allowlist, and structured HTTP
//! error responses matching `protocol/spec/daemon-api-v1.md`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_core::{CallerAuth, LeaseGateError, TokenConfig, is_forbidden_ram_tmp};

/// Current control-plane daemon version published in `daemon.json` and `/api/v1/health`.
pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Required ASCII hex length for 256-bit `human_token` and `agent_token`.
pub const TOKEN_HEX_LEN: usize = 64;

/// Maximum permitted size in bytes for `$UNIODECK_STATE_DIR/daemon.json` (`64 KiB`).
pub const MAX_DAEMON_JSON_BYTES: u64 = 64 * 1024;

/// HTTP header carrying the AI agent caller session identifier.
pub const CALLER_SESSION_HEADER: &str = "x-uniodeck-caller";

/// Environment variable registering an Antigravity Sidecar local web port.
pub const ENV_SIDECAR_WEB_PORT: &str = "ANTIGRAVITY_SIDECAR_WEB_PORT";

/// Errors returned while loading, persisting, or validating daemon auth state.
#[derive(Debug, Error)]
pub enum AuthIoError {
    #[error("refusing to use memory-backed temp path '{0}' for UnioDeck state")]
    ForbiddenRamTmp(PathBuf),

    #[error("daemon bind address '{0}' must be a loopback address")]
    NonLoopbackBind(SocketAddr),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse or serialize daemon.json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid daemon.json contract: {0}")]
    InvalidContract(String),
}

/// Exact runtime metadata persisted at `$UNIODECK_STATE_DIR/daemon.json`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRuntimeInfo {
    pub pid: u32,
    pub bind_addr: String,
    pub human_token: String,
    pub agent_token: String,
    pub started_at_ms: u64,
    pub version: String,
}

impl std::fmt::Debug for DaemonRuntimeInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonRuntimeInfo")
            .field("pid", &self.pid)
            .field("bind_addr", &self.bind_addr)
            .field("human_token", &"[REDACTED]")
            .field("agent_token", &"[REDACTED]")
            .field("started_at_ms", &self.started_at_ms)
            .field("version", &self.version)
            .finish()
    }
}

impl DaemonRuntimeInfo {
    /// Generates fresh distinct 256-bit hex tokens for a bound loopback socket address.
    #[must_use]
    pub fn generate_for_addr(bind_addr: SocketAddr) -> Self {
        let human_token = generate_token_hex();
        let mut agent_token = generate_token_hex();
        while constant_time_eq(human_token.as_bytes(), agent_token.as_bytes()) {
            agent_token = generate_token_hex();
        }
        Self {
            pid: std::process::id(),
            bind_addr: bind_addr.to_string(),
            human_token,
            agent_token,
            started_at_ms: now_epoch_ms().max(1),
            version: DAEMON_VERSION.to_owned(),
        }
    }

    /// Converts the runtime token pair into a [`TokenConfig`] for `LeaseGateManager`.
    #[must_use]
    pub fn token_config(&self) -> TokenConfig {
        TokenConfig::new(self.human_token.clone(), self.agent_token.clone())
    }

    /// Returns the `http://<bind_addr>` base URL.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.bind_addr)
    }

    /// Legacy launchers must explicitly migrate. Never emit a bearer-only URL.
    #[deprecated(note = "Use ui_bootstrap_for with a qualified caller session")]
    #[must_use]
    pub fn ui_bootstrap_url(&self) -> String {
        eprintln!("UI bootstrap refused: use ui_bootstrap_for with a qualified session");
        String::new()
    }

    pub fn valid_ui_session(id: &str) -> bool {
        id.split_once(':')
            .is_some_and(|(ns, name)| !ns.is_empty() && !name.is_empty())
            && !id.ends_with(':')
            && !id.contains("::")
            && id.bytes().all(|c| c.is_ascii_graphic() && c != b',')
    }

    pub fn ui_bootstrap_for(&self, caller: &str) -> Result<String, AuthIoError> {
        if !Self::valid_ui_session(caller) {
            return Err(AuthIoError::InvalidContract(
                "explicit namespace:session required".into(),
            ));
        }
        let mut url = format!("{}/#token={}&caller=", self.base_url(), self.human_token);
        for b in caller.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                url.push(char::from(b))
            } else {
                url.push_str(&format!("%{b:02X}"))
            }
        }
        Ok(url)
    }

    /// Validates all fields against `daemon-api-v1.md` Section 1.
    pub fn validate(&self) -> Result<(), AuthIoError> {
        if self.pid == 0 {
            return Err(AuthIoError::InvalidContract(
                "pid must be positive".to_owned(),
            ));
        }
        let sock = self.bind_addr.parse::<SocketAddr>().map_err(|_| {
            AuthIoError::InvalidContract(format!("invalid bind_addr '{}'", self.bind_addr))
        })?;
        if !sock.ip().is_loopback() || sock.port() == 0 {
            return Err(AuthIoError::InvalidContract(format!(
                "bind_addr '{}' must be non-zero loopback",
                self.bind_addr
            )));
        }
        validate_hex_token("human_token", &self.human_token)?;
        validate_hex_token("agent_token", &self.agent_token)?;
        if constant_time_eq(self.human_token.as_bytes(), self.agent_token.as_bytes()) {
            return Err(AuthIoError::InvalidContract(
                "human_token and agent_token must be distinct".to_owned(),
            ));
        }
        if self.started_at_ms == 0 {
            return Err(AuthIoError::InvalidContract(
                "started_at_ms must be non-zero".to_owned(),
            ));
        }
        if self.version.trim().is_empty() {
            return Err(AuthIoError::InvalidContract(
                "version must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_hex_token(field: &str, value: &str) -> Result<(), AuthIoError> {
    if value.len() != TOKEN_HEX_LEN || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuthIoError::InvalidContract(format!(
            "{field} must be exactly {TOKEN_HEX_LEN} ASCII hex characters"
        )));
    }
    Ok(())
}

/// Generates a cryptographically random 256-bit token encoded as 64 lowercase hex characters.
#[must_use]
pub fn generate_token_hex() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time byte slice equality preventing token timing side channels.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Ensures `state_dir` exists on persistent storage (never `/tmp` or `/dev/shm`) with `0700` mode,
/// rejecting symlinks and non-owner directories without path-based chmod TOCTOU.
pub fn ensure_state_dir_0700(state_dir: &Path) -> Result<(), AuthIoError> {
    if is_forbidden_ram_tmp(state_dir) {
        return Err(AuthIoError::ForbiddenRamTmp(state_dir.to_path_buf()));
    }
    if let Some(parent) = state_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut parent_builder = DirBuilder::new();
        parent_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            parent_builder.mode(0o700);
        }
        parent_builder
            .create(parent)
            .map_err(|source| AuthIoError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(state_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(state_dir).map_err(|source| AuthIoError::Io {
                path: state_dir.to_path_buf(),
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AuthIoError::InvalidContract(format!(
                    "state_dir '{}' must be a real directory (not a symlink or file)",
                    state_dir.display()
                )));
            }
        }
        Err(source) => {
            return Err(AuthIoError::Io {
                path: state_dir.to_path_buf(),
                source,
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(state_dir)
            .map_err(|source| AuthIoError::Io {
                path: state_dir.to_path_buf(),
                source,
            })?;
        let meta = dir_fd.metadata().map_err(|source| AuthIoError::Io {
            path: state_dir.to_path_buf(),
            source,
        })?;
        // SAFETY: `geteuid()` is a trivial read-only POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(AuthIoError::InvalidContract(format!(
                "state_dir '{}' owner uid {} does not match current euid {euid}",
                state_dir.display(),
                meta.uid()
            )));
        }
        if meta.mode() & 0o7777 == 0o700 {
            return Ok(());
        }
        dir_fd
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|source| AuthIoError::Io {
                path: state_dir.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

/// Cleans up a stale `daemon.json` left behind by a dead `uniodeckd` process so a new daemon
/// instance can start cleanly without tripping over stale metadata.
///
/// Returns `Ok(true)` if a stale file was removed, `Ok(false)` if none existed or its PID is alive.
pub fn cleanup_stale_daemon_json(state_dir: &Path) -> Result<bool, AuthIoError> {
    let path = state_dir.join("daemon.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(AuthIoError::Io { path, source }),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AuthIoError::InvalidContract(format!(
            "refusing to overwrite non-regular daemon.json '{}'",
            path.display()
        )));
    }

    let stale = match read_daemon_json(state_dir) {
        Ok(info) => !is_pid_alive(info.pid),
        Err(_) => true,
    };
    if stale {
        let _ = fs::remove_file(&path);
        return Ok(true);
    }
    Ok(false)
}

/// Removes `daemon.json` only if it is a regular non-symlink file owned by the matching daemon PID and bind address.
pub fn remove_daemon_json_if_owned(
    state_dir: &Path,
    expected_pid: u32,
    expected_bind_addr: &str,
) -> Result<bool, AuthIoError> {
    let path = state_dir.join("daemon.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(AuthIoError::Io { path, source }),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    let Ok(info) = read_daemon_json(state_dir) else {
        return Ok(false);
    };
    if info.pid == expected_pid && info.bind_addr == expected_bind_addr {
        let _ = fs::remove_file(&path);
        return Ok(true);
    }
    Ok(false)
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs a pure signal-0 liveness check without delivering any signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn is_pid_alive(pid: u32) -> bool {
    pid > 0
}

/// Atomically writes `daemon.json` (`0600`) inside `state_dir` (`0700`) via `O_NOFOLLOW` +
/// `create_new` temp file + fd-level `fchmod(0o600)` + `sync_all` + atomic `rename`.
pub fn write_daemon_json_atomic(
    state_dir: &Path,
    info: &DaemonRuntimeInfo,
) -> Result<PathBuf, AuthIoError> {
    info.validate()?;
    ensure_state_dir_0700(state_dir)?;

    let target_path = state_dir.join("daemon.json");
    let nonce = &generate_token_hex()[..12];
    let tmp_path = state_dir.join(format!(".daemon.json.tmp.{}.{nonce}", std::process::id()));
    let encoded = serde_json::to_vec_pretty(info)?;

    let write_res = (|| -> Result<(), AuthIoError> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp_path).map_err(|source| AuthIoError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| AuthIoError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
        }
        file.write_all(&encoded).map_err(|source| AuthIoError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(b"\n").map_err(|source| AuthIoError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| AuthIoError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(file);

        fs::rename(&tmp_path, &target_path).map_err(|source| AuthIoError::Io {
            path: target_path.clone(),
            source,
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(target_path)
}

/// Reads and validates `$UNIODECK_STATE_DIR/daemon.json` with `O_NOFOLLOW` + `fstat`
/// verification (`is_file()`, `st_uid == geteuid()`, `(mode & 0o077) == 0`, `<= 64 KiB`).
pub fn read_daemon_json(state_dir: &Path) -> Result<DaemonRuntimeInfo, AuthIoError> {
    let path = state_dir.join("daemon.json");
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&path).map_err(|source| AuthIoError::Io {
        path: path.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| AuthIoError::Io {
        path: path.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(AuthIoError::InvalidContract(format!(
            "daemon.json '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_DAEMON_JSON_BYTES {
        return Err(AuthIoError::InvalidContract(format!(
            "daemon.json '{}' exceeds {} bytes limit",
            path.display(),
            MAX_DAEMON_JSON_BYTES
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` is a trivial read-only POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(AuthIoError::InvalidContract(format!(
                "daemon.json '{}' owner uid {} does not match current euid {euid}",
                path.display(),
                meta.uid()
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(AuthIoError::InvalidContract(format!(
                "daemon.json '{}' mode 0o{:04o} grants group/other access (expected 0o0600)",
                path.display(),
                meta.mode() & 0o777
            )));
        }
    }

    let mut raw_bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_DAEMON_JSON_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|source| AuthIoError::Io {
            path: path.clone(),
            source,
        })?;
    if u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX) > MAX_DAEMON_JSON_BYTES {
        return Err(AuthIoError::InvalidContract(format!(
            "daemon.json '{}' exceeds {} bytes limit",
            path.display(),
            MAX_DAEMON_JSON_BYTES
        )));
    }
    let raw = String::from_utf8(raw_bytes)
        .map_err(|_| AuthIoError::InvalidContract("daemon.json must be valid UTF-8".to_owned()))?;
    let info: DaemonRuntimeInfo = serde_json::from_str(&raw)?;
    info.validate()?;
    Ok(info)
}

/// Exact-port `Origin` allowlist protecting HTTP and WebSocket upgrades from cross-port loopback CSRF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginAllowlist {
    allowed: Vec<String>,
}

impl OriginAllowlist {
    /// Builds the exact allowlist for `daemon_port` plus explicitly registered `sidecar_ports`.
    #[must_use]
    pub fn new(daemon_port: u16, sidecar_ports: &[u16]) -> Self {
        let mut allowed = Vec::new();
        Self::push_port_origins(&mut allowed, daemon_port);
        for tauri_origin in [
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ] {
            allowed.push(tauri_origin.to_owned());
        }
        for &port in sidecar_ports {
            Self::push_port_origins(&mut allowed, port);
        }
        Self { allowed }
    }

    fn push_port_origins(allowed: &mut Vec<String>, port: u16) {
        if port == 0 {
            return;
        }
        for origin in [
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
            format!("http://[::1]:{port}"),
        ] {
            if !allowed.contains(&origin) {
                allowed.push(origin);
            }
        }
    }

    /// Returns `true` strictly if `origin` matches one of the allowed exact origins.
    #[must_use]
    pub fn is_allowed(&self, origin: &str) -> bool {
        let trimmed = origin.trim();
        self.allowed
            .iter()
            .any(|cand| cand.eq_ignore_ascii_case(trimmed))
    }

    /// Returns the exact list of allowed origins.
    #[must_use]
    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed
    }
}

/// Authenticated caller identity extracted from HTTP `Authorization: Bearer ...` and `X-UnioDeck-Caller`.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthenticatedCaller {
    Human {
        token: String,
    },
    Agent {
        token: String,
        caller_session_id: Option<String>,
    },
}

impl std::fmt::Debug for AuthenticatedCaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Human { .. } => f
                .debug_struct("Human")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Agent {
                caller_session_id, ..
            } => f
                .debug_struct("Agent")
                .field("token", &"[REDACTED]")
                .field("caller_session_id", caller_session_id)
                .finish(),
        }
    }
}

impl AuthenticatedCaller {
    /// Returns `true` if authenticated with `human_token`.
    #[must_use]
    pub const fn is_human(&self) -> bool {
        matches!(self, Self::Human { .. })
    }

    /// Converts into [`CallerAuth`] for human-only endpoints (returns 403 for agent tokens).
    pub fn require_human(&self) -> Result<CallerAuth, ApiError> {
        match self {
            Self::Human { token } => Ok(CallerAuth::Human {
                token: token.clone(),
            }),
            Self::Agent { .. } => Err(ApiError::from_lease_gate(
                LeaseGateError::HumanTokenRequired,
            )),
        }
    }

    /// Converts into [`CallerAuth`] for mutation endpoints (requires non-empty `X-UnioDeck-Caller` for agents).
    pub fn into_mutation_caller(&self) -> Result<CallerAuth, ApiError> {
        match self {
            Self::Human { token } => Ok(CallerAuth::Human {
                token: token.clone(),
            }),
            Self::Agent {
                token,
                caller_session_id,
            } => {
                let sid = caller_session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ApiError::from_lease_gate(LeaseGateError::MissingCallerSessionId)
                    })?;
                Ok(CallerAuth::Agent {
                    token: token.clone(),
                    caller_session_id: sid.to_owned(),
                })
            }
        }
    }

    /// Returns a session id string suitable for read-only external lease inspection.
    #[must_use]
    pub fn session_id_for_read(&self) -> &str {
        match self {
            Self::Human { .. } => "human-operator",
            Self::Agent {
                caller_session_id, ..
            } => caller_session_id.as_deref().unwrap_or("agent-readonly"),
        }
    }
}

/// Verifies the `Origin` header (when present) against [`OriginAllowlist`].
pub fn validate_origin_header(
    headers: &HeaderMap,
    allowlist: &OriginAllowlist,
) -> Result<(), ApiError> {
    let Some(raw) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let origin = raw.to_str().map_err(|_| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_ORIGIN_FORBIDDEN",
            "Malformed Origin header",
            false,
        )
    })?;
    if !allowlist.is_allowed(origin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_ORIGIN_FORBIDDEN",
            format!("Origin '{origin}' is not in the exact loopback allowlist"),
            false,
        ));
    }
    Ok(())
}

/// Verifies `Authorization: Bearer <token>` in constant time and parses optional `X-UnioDeck-Caller`.
pub fn authenticate_headers(
    headers: &HeaderMap,
    tokens: &TokenConfig,
    allowlist: &OriginAllowlist,
) -> Result<AuthenticatedCaller, ApiError> {
    validate_origin_header(headers, allowlist)?;

    let raw_auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::from_lease_gate(LeaseGateError::Unauthorized))?;
    let token = raw_auth
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::from_lease_gate(LeaseGateError::Unauthorized))?;

    let caller_session_id = headers
        .get(CALLER_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    authenticate_token(token, caller_session_id, tokens)
}

/// Verifies a raw token string in constant time against `human_token` and `agent_token`.
pub fn authenticate_token(
    token: &str,
    caller_session_id: Option<String>,
    tokens: &TokenConfig,
) -> Result<AuthenticatedCaller, ApiError> {
    if !tokens.human_token.is_empty()
        && constant_time_eq(token.as_bytes(), tokens.human_token.as_bytes())
    {
        return Ok(AuthenticatedCaller::Human {
            token: token.to_owned(),
        });
    }
    if !tokens.agent_token.is_empty()
        && constant_time_eq(token.as_bytes(), tokens.agent_token.as_bytes())
    {
        return Ok(AuthenticatedCaller::Agent {
            token: token.to_owned(),
            caller_session_id,
        });
    }
    Err(ApiError::from_lease_gate(LeaseGateError::Unauthorized))
}

/// Structured HTTP JSON error body matching `daemon-api-v1.md` Section 1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

/// Unified HTTP error type returning exact status codes and JSON error payloads.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl ApiError {
    /// Creates an explicit HTTP API error.
    #[must_use]
    pub fn new(
        status: StatusCode,
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }

    /// Maps a [`LeaseGateError`] to its exact frozen HTTP status (`401`/`403`/`423`/`409`/`504`)
    /// and machine code (`ERR_*`).
    #[must_use]
    pub fn from_lease_gate(err: LeaseGateError) -> Self {
        let status =
            StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self {
            status,
            code: err.error_code().to_owned(),
            message: err.to_string(),
            retryable: err.retryable(),
        }
    }

    #[must_use]
    pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message, false)
    }

    #[must_use]
    pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message, false)
    }

    #[must_use]
    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message, false)
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ERR_INTERNAL",
            message,
            true,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ApiErrorBody {
            code: self.code,
            message: self.message,
            retryable: self.retryable,
        };
        (self.status, Json(body)).into_response()
    }
}

/// Current wall-clock time in epoch milliseconds.
#[must_use]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Status declarations identify the requested principal for both roles. They
/// grant no authority. Validate before legacy header parsing can trim values.
pub(crate) fn authenticate_status<'a>(
    h: &'a HeaderMap,
    tokens: &TokenConfig,
    allow: &OriginAllowlist,
) -> Result<(AuthenticatedCaller, &'a str), ApiError> {
    let invalid = || ApiError::from_lease_gate(LeaseGateError::Unauthorized);
    let one = |key: &str| {
        let mut values = h.get_all(key).iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    };
    let exact = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b',');
    let id = one(CALLER_SESSION_HEADER).ok_or_else(invalid)?;
    let token = one("authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(invalid)?;
    if tokens.agent_token == tokens.human_token
        || !exact(token)
        || !exact(id)
        || id.ends_with(':')
        || matches!(id, "agent-readonly" | "human-operator" | "uniodeck-cli")
        || id
            .strip_prefix("py-sdk-")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        || h.get_all(header::ORIGIN).iter().count() > 1
    {
        return Err(invalid());
    }
    validate_origin_header(h, allow)?;
    Ok((authenticate_token(token, Some(id.to_owned()), tokens)?, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_state_dir(tag: &str) -> tempfile::TempDir {
        let base = std::env::var_os("UNIODECK_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(".build_tmp")
                    .join("test-app-state")
            });
        fs::create_dir_all(&base).expect("create test state base");
        tempfile::Builder::new()
            .prefix(&format!("{tag}_"))
            .tempdir_in(&base)
            .expect("create temp state dir")
    }

    #[test]
    fn generates_valid_tokens_and_writes_daemon_json_with_0700_0600() {
        let dir = test_state_dir("auth_daemon_json");
        let state_dir = dir.path().join("state");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47291);
        let info = DaemonRuntimeInfo::generate_for_addr(addr);
        assert_eq!(info.human_token.len(), 64);
        assert_eq!(info.agent_token.len(), 64);
        assert_ne!(info.human_token, info.agent_token);

        let path = write_daemon_json_atomic(&state_dir, &info).expect("write daemon.json");
        assert!(path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&state_dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&path).expect("file meta").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded = read_daemon_json(&state_dir).expect("read daemon.json");
        assert_eq!(loaded, info);
    }

    #[test]
    fn rejects_ram_tmp_paths() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47291);
        let info = DaemonRuntimeInfo::generate_for_addr(addr);
        let err = write_daemon_json_atomic(Path::new("/tmp/uniodeck-bad"), &info)
            .expect_err("must reject /tmp");
        assert!(matches!(err, AuthIoError::ForbiddenRamTmp(_)));
        let err2 = write_daemon_json_atomic(Path::new("/dev/shm/uniodeck-bad"), &info)
            .expect_err("must reject /dev/shm");
        assert!(matches!(err2, AuthIoError::ForbiddenRamTmp(_)));
    }

    #[test]
    fn origin_allowlist_enforces_exact_ports() {
        let allowlist = OriginAllowlist::new(47291, &[48111]);
        assert!(allowlist.is_allowed("http://127.0.0.1:47291"));
        assert!(allowlist.is_allowed("http://localhost:47291"));
        assert!(allowlist.is_allowed("http://[::1]:47291"));
        assert!(allowlist.is_allowed("tauri://localhost"));
        assert!(allowlist.is_allowed("http://tauri.localhost"));
        assert!(allowlist.is_allowed("https://tauri.localhost"));
        assert!(allowlist.is_allowed("http://127.0.0.1:48111"));
        assert!(allowlist.is_allowed("http://localhost:48111"));
        assert!(allowlist.is_allowed("http://[::1]:48111"));

        // Arbitrary loopback ports and external origins MUST be rejected.
        assert!(!allowlist.is_allowed("http://127.0.0.1:47292"));
        assert!(!allowlist.is_allowed("http://[::1]:47292"));
        assert!(!allowlist.is_allowed("http://localhost:9999"));
        assert!(!allowlist.is_allowed("http://127.0.0.1:47291/path"));
        assert!(!allowlist.is_allowed("https://127.0.0.1:47291"));
        assert!(!allowlist.is_allowed("https://evil.example"));
    }

    #[test]
    fn debug_redacts_tokens_and_read_daemon_json_rejects_symlinks_and_loose_perms() {
        let dir = test_state_dir("auth_hardening");
        let state_dir = dir.path().join("state");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47291);
        let info = DaemonRuntimeInfo::generate_for_addr(addr);

        let dbg_info = format!("{info:?}");
        assert!(!dbg_info.contains(&info.human_token));
        assert!(!dbg_info.contains(&info.agent_token));
        assert!(dbg_info.contains("[REDACTED]"));

        let caller_h = AuthenticatedCaller::Human {
            token: info.human_token.clone(),
        };
        let caller_a = AuthenticatedCaller::Agent {
            token: info.agent_token.clone(),
            caller_session_id: Some("sess-1".to_owned()),
        };
        assert!(!format!("{caller_h:?}").contains(&info.human_token));
        assert!(!format!("{caller_a:?}").contains(&info.agent_token));
        assert!(format!("{caller_a:?}").contains("[REDACTED]"));

        let path = write_daemon_json_atomic(&state_dir, &info).expect("write daemon.json");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            // Loose permissions (0644) MUST be rejected.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
            let err = read_daemon_json(&state_dir).expect_err("must reject 0644 daemon.json");
            assert!(matches!(err, AuthIoError::InvalidContract(_)));

            // Symlink daemon.json MUST be rejected by O_NOFOLLOW.
            let sym_dir = dir.path().join("sym_state");
            ensure_state_dir_0700(&sym_dir).expect("sym dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
            symlink(&path, sym_dir.join("daemon.json")).expect("create symlink");
            let sym_err = read_daemon_json(&sym_dir).expect_err("must reject symlink");
            assert!(matches!(sym_err, AuthIoError::Io { .. }));
        }

        // Oversized (> 64 KiB) daemon.json MUST be rejected.
        let big_dir = dir.path().join("big_state");
        ensure_state_dir_0700(&big_dir).expect("big dir");
        let big_path = big_dir.join("daemon.json");
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&big_path).expect("create big");
        f.write_all(&vec![b' '; (MAX_DAEMON_JSON_BYTES as usize) + 128])
            .expect("write big");
        drop(f);
        let big_err = read_daemon_json(&big_dir).expect_err("must reject >64KiB daemon.json");
        assert!(matches!(big_err, AuthIoError::InvalidContract(_)));
    }

    #[test]
    fn cleanup_stale_daemon_json_removes_dead_pid_preserves_live_pid_and_refuses_symlink() {
        let dir = test_state_dir("auth_stale_cleanup");
        let state_dir = dir.path().join("state");
        ensure_state_dir_0700(&state_dir).expect("create state dir");

        // Absent daemon.json -> Ok(false).
        assert!(!cleanup_stale_daemon_json(&state_dir).expect("absent cleanup"));

        // Live PID (current process) -> preserved, returns Ok(false).
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47292);
        let live_info = DaemonRuntimeInfo::generate_for_addr(addr);
        let daemon_path = write_daemon_json_atomic(&state_dir, &live_info).expect("write live");
        assert!(!cleanup_stale_daemon_json(&state_dir).expect("live pid cleanup"));
        assert!(daemon_path.is_file());

        // Spawn and reap a trivial child to obtain a guaranteed-dead PID -> cleaned up.
        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("/bin/true")
                .spawn()
                .expect("spawn /bin/true");
            let dead_pid = child.id();
            let _ = child.wait();
            let mut dead_info = live_info.clone();
            dead_info.pid = dead_pid;
            write_daemon_json_atomic(&state_dir, &dead_info).expect("write dead");
            assert!(cleanup_stale_daemon_json(&state_dir).expect("dead pid cleanup"));
            assert!(!daemon_path.exists());

            // Symlink daemon.json MUST be refused without deleting target.
            use std::os::unix::fs::symlink;
            let target = dir.path().join("do_not_delete.txt");
            fs::write(&target, b"keep").expect("write target");
            symlink(&target, &daemon_path).expect("symlink daemon.json");
            let err = cleanup_stale_daemon_json(&state_dir)
                .expect_err("symlink daemon.json must be refused");
            assert!(matches!(err, AuthIoError::InvalidContract(_)));
            assert!(target.is_file());
        }
    }
}
