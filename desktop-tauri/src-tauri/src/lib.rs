use std::env;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const DAEMON_BIN_NAME: &str = "uniodeckd";
const EXPECTED_PRODUCT_NAME: &str = "UnioDeck";
/// Shared bootstrap readiness timeout aligned with frontend Tauri IPC bootstrap wait.
pub const DAEMON_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(8);

/// Grace period after sending SIGTERM to an owned `uniodeckd` child during desktop exit.
/// Strictly exceeds daemon's parallel 3s agent cleanup deadline so cleanup finishes cleanly.
const DAEMON_SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(5);
const EXPECTED_IDENTIFIER: &str = "org.paeoniaos.uniodeck";
const TOKEN_HEX_LEN: usize = 64;
const MAX_DAEMON_JSON_BYTES: u64 = 64 * 1024;
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;

/// Dual runtime modes supported by `uniodeck-desktop` when attaching to or managing `uniodeckd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DaemonMode {
    /// Physical development control plane (`--live-dev`, `/api/v1/health` `profile: "live-dev-v2"`).
    #[default]
    LiveDev,
    /// Pure offline simulation workbench (`--offline-workbench`, `profile: "offline-simulation-v2"`).
    OfflineSimulation,
}

impl DaemonMode {
    #[must_use]
    pub const fn expected_profile(self) -> &'static str {
        match self {
            Self::LiveDev => "live-dev-v2",
            Self::OfflineSimulation => "offline-simulation-v2",
        }
    }
}

#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("runtime path '{0}' must not reside inside /tmp or /dev/shm")]
    ForbiddenTempPath(String),

    #[error("unable to determine user home directory for default UNIODECK_STATE_DIR")]
    MissingHomeDir,

    #[error("failed to read or write '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid daemon.json contract: {0}")]
    InvalidDaemonContract(String),

    #[error("unable to locate '{0}' binary in override, sibling, workspace target, or PATH")]
    DaemonBinaryNotFound(String),

    #[error("failed to spawn uniodeckd from '{path}': {source}")]
    DaemonSpawnFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("timed out waiting for uniodeckd to publish valid daemon.json at '{0}'")]
    DaemonStartTimeout(String),

    #[error("selftest check failed: {0}")]
    SelftestFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePaths {
    pub state_dir: PathBuf,
    pub tmp_dir: PathBuf,
}

impl RuntimePaths {
    pub fn daemon_json_path(&self) -> PathBuf {
        self.state_dir.join("daemon.json")
    }

    pub fn validate(&self) -> Result<(), DesktopError> {
        if is_forbidden_tmp_path(&self.state_dir) {
            return Err(DesktopError::ForbiddenTempPath(
                self.state_dir.display().to_string(),
            ));
        }
        if is_forbidden_tmp_path(&self.tmp_dir) {
            return Err(DesktopError::ForbiddenTempPath(
                self.tmp_dir.display().to_string(),
            ));
        }
        Ok(())
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_longest_existing_ancestor(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let lexical = normalize_lexical(&abs);

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor: &Path = &lexical;
    loop {
        if let Ok(canon) = fs::canonicalize(cursor) {
            let mut resolved = canon;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return normalize_lexical(&resolved);
        }
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent,
            _ => return lexical,
        }
    }
}

fn matches_forbidden_tmp_prefix(path: &Path) -> bool {
    path == Path::new("/tmp")
        || path.starts_with("/tmp/")
        || path == Path::new("/dev/shm")
        || path.starts_with("/dev/shm/")
}

pub fn is_forbidden_tmp_path(path: &Path) -> bool {
    let lexical = normalize_lexical(path);
    if matches_forbidden_tmp_prefix(&lexical) {
        return true;
    }
    let resolved = canonicalize_longest_existing_ancestor(path);
    matches_forbidden_tmp_prefix(&resolved)
}

pub fn resolve_runtime_paths() -> Result<RuntimePaths, DesktopError> {
    let state_override = env::var_os("UNIODECK_STATE_DIR").map(PathBuf::from);
    let tmp_override = env::var_os("UNIODECK_TMP_DIR").map(PathBuf::from);
    let home_dir = env::var_os("HOME").map(PathBuf::from);
    resolve_runtime_paths_from(
        state_override.as_deref(),
        tmp_override.as_deref(),
        home_dir.as_deref(),
    )
}

pub fn resolve_runtime_paths_from(
    state_override: Option<&Path>,
    tmp_override: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<RuntimePaths, DesktopError> {
    let state_dir = match state_override.filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.to_path_buf(),
        None => {
            let home = home_dir.ok_or(DesktopError::MissingHomeDir)?;
            home.join(".local").join("state").join("uniodeck")
        }
    };

    let tmp_dir = match tmp_override.filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.to_path_buf(),
        None => state_dir.join("tmp"),
    };

    let paths = RuntimePaths { state_dir, tmp_dir };
    paths.validate()?;
    Ok(paths)
}

/// Exact runtime metadata file written by `uniodeckd` (`daemon-api-v1.md` Section 1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRuntimeInfo {
    pub pid: u32,
    pub bind_addr: String,
    pub human_token: String,
    pub agent_token: String,
    pub started_at_ms: u64,
    pub version: String,
}

impl fmt::Debug for DaemonRuntimeInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// Bootstrap object injected into `ui-web` (`InjectedBootstrapConfig`).
/// Intentionally omits `agent_token` so human UI never holds agent credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendBootstrapConfig {
    pub caller_session_id: Option<String>,
    pub base_url: String,
    pub ws_base_url: String,
    pub token: String,
    pub role: String,
    pub daemon_version: String,
    pub daemon_pid: u32,
}

impl fmt::Debug for FrontendBootstrapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrontendBootstrapConfig")
            .field("base_url", &self.base_url)
            .field("ws_base_url", &self.ws_base_url)
            .field("token", &"[REDACTED]")
            .field("role", &self.role)
            .field("daemon_version", &self.daemon_version)
            .field("daemon_pid", &self.daemon_pid)
            .finish()
    }
}

impl DaemonRuntimeInfo {
    pub fn validate(&self) -> Result<(), DesktopError> {
        if self.pid == 0 {
            return Err(DesktopError::InvalidDaemonContract(
                "pid must be greater than 0".to_string(),
            ));
        }
        validate_loopback_bind_addr(&self.bind_addr)?;
        validate_hex_token("human_token", &self.human_token)?;
        validate_hex_token("agent_token", &self.agent_token)?;
        if self.human_token == self.agent_token {
            return Err(DesktopError::InvalidDaemonContract(
                "human_token and agent_token must be distinct".to_string(),
            ));
        }
        if self.started_at_ms == 0 {
            return Err(DesktopError::InvalidDaemonContract(
                "started_at_ms must be non-zero".to_string(),
            ));
        }
        if self.version.trim().is_empty() {
            return Err(DesktopError::InvalidDaemonContract(
                "version must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    pub fn to_frontend_bootstrap(&self) -> FrontendBootstrapConfig {
        self.to_frontend_bootstrap_for_mode(DaemonMode::OfflineSimulation)
    }

    /// Builds frontend bootstrap configuration using human credentials ONLY (never `agent_token`).
    /// Under `LiveDev`, automatically synthesizes `desktop:human-<pid>` if `UNIODECK_CALLER_SESSION_ID` is unset.
    #[must_use]
    pub fn to_frontend_bootstrap_for_mode(&self, mode: DaemonMode) -> FrontendBootstrapConfig {
        let caller_session_id = env::var("UNIODECK_CALLER_SESSION_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                (mode == DaemonMode::LiveDev)
                    .then(|| format!("desktop:human-{}", std::process::id()))
            });
        FrontendBootstrapConfig {
            caller_session_id,
            base_url: format!("http://{}", self.bind_addr),
            ws_base_url: format!("ws://{}", self.bind_addr),
            token: self.human_token.clone(),
            role: "control".to_string(),
            daemon_version: self.version.clone(),
            daemon_pid: self.pid,
        }
    }
}

fn validate_loopback_bind_addr(bind_addr: &str) -> Result<(), DesktopError> {
    if let Ok(sock) = bind_addr.parse::<SocketAddr>() {
        if !sock.ip().is_loopback() {
            return Err(DesktopError::InvalidDaemonContract(format!(
                "bind_addr '{bind_addr}' is not a loopback IP"
            )));
        }
        if sock.port() == 0 {
            return Err(DesktopError::InvalidDaemonContract(
                "bind_addr port must be non-zero".to_string(),
            ));
        }
        return Ok(());
    }

    if let Some(port_str) = bind_addr.strip_prefix("localhost:") {
        let port: u16 = port_str.parse().map_err(|_| {
            DesktopError::InvalidDaemonContract(format!("invalid port in bind_addr '{bind_addr}'"))
        })?;
        if port == 0 {
            return Err(DesktopError::InvalidDaemonContract(
                "bind_addr port must be non-zero".to_string(),
            ));
        }
        return Ok(());
    }

    Err(DesktopError::InvalidDaemonContract(format!(
        "bind_addr '{bind_addr}' must be a loopback host:port"
    )))
}

fn validate_hex_token(field: &str, value: &str) -> Result<(), DesktopError> {
    if value.len() != TOKEN_HEX_LEN || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DesktopError::InvalidDaemonContract(format!(
            "{field} must be exactly {TOKEN_HEX_LEN} hex characters"
        )));
    }
    Ok(())
}

pub fn parse_daemon_json(raw: &str) -> Result<DaemonRuntimeInfo, DesktopError> {
    let info: DaemonRuntimeInfo = serde_json::from_str(raw)
        .map_err(|err| DesktopError::InvalidDaemonContract(err.to_string()))?;
    info.validate()?;
    Ok(info)
}

pub fn read_daemon_json(path: &Path) -> Result<DaemonRuntimeInfo, DesktopError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(path).map_err(|source| DesktopError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let meta = file.metadata().map_err(|source| DesktopError::Io {
        path: path.display().to_string(),
        source,
    })?;

    if !meta.is_file() {
        return Err(DesktopError::InvalidDaemonContract(format!(
            "daemon.json '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_DAEMON_JSON_BYTES {
        return Err(DesktopError::InvalidDaemonContract(format!(
            "daemon.json '{}' exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            MAX_DAEMON_JSON_BYTES
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(DesktopError::InvalidDaemonContract(format!(
                "daemon.json '{}' permissions must be 0600, got {:04o}",
                path.display(),
                mode
            )));
        }
        // SAFETY: geteuid() is always safe and returns the effective UID of this process.
        let expected_uid = unsafe { libc::geteuid() };
        if meta.uid() != expected_uid {
            return Err(DesktopError::InvalidDaemonContract(format!(
                "daemon.json '{}' owner uid {} does not match current euid {}",
                path.display(),
                meta.uid(),
                expected_uid
            )));
        }
    }

    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|source| DesktopError::Io {
            path: path.display().to_string(),
            source,
        })?;
    parse_daemon_json(&raw)
}

fn resolve_loopback_socket_addr(bind_addr: &str) -> Option<SocketAddr> {
    if let Ok(sock) = bind_addr.parse::<SocketAddr>() {
        if sock.ip().is_loopback() && sock.port() > 0 {
            return Some(sock);
        }
        return None;
    }
    if let Some(port_str) = bind_addr.strip_prefix("localhost:")
        && let Ok(port) = port_str.parse::<u16>()
        && port > 0
    {
        return Some(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    None
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = raw;
    loop {
        let crlf = cursor.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&cursor[..crlf]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        cursor = &cursor[crlf + 2..];
        if size == 0 {
            return Some(out);
        }
        if cursor.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&cursor[..size]);
        if &cursor[size..size + 2] != b"\r\n" {
            return None;
        }
        cursor = &cursor[size + 2..];
    }
}

pub fn probe_daemon_health(bind_addr: &str, timeout: Duration) -> bool {
    probe_daemon_health_for_mode(bind_addr, timeout, DaemonMode::OfflineSimulation)
}

pub fn probe_daemon_health_for_mode(bind_addr: &str, timeout: Duration, mode: DaemonMode) -> bool {
    let Some(sock_addr) = resolve_loopback_socket_addr(bind_addr) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET /api/v1/health HTTP/1.1\r\nHost: {bind_addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }

    let mut resp = Vec::new();
    let mut limited = stream.take(MAX_HEALTH_RESPONSE_BYTES as u64);
    if limited.read_to_end(&mut resp).is_err() {
        return false;
    }

    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head_str) = std::str::from_utf8(&resp[..sep]) else {
        return false;
    };
    let Some(status_line) = head_str.lines().next() else {
        return false;
    };
    let status_ok =
        status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    if !status_ok {
        return false;
    }

    let is_chunked = head_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &resp[sep + 4..];
    let decoded_buf;
    let body_bytes = if is_chunked {
        let Some(decoded) = decode_chunked_body(raw_body) else {
            return false;
        };
        decoded_buf = decoded;
        decoded_buf.as_slice()
    } else {
        raw_body
    };

    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body_bytes) else {
        return false;
    };
    val.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
        && val.get("profile").and_then(serde_json::Value::as_str) == Some(mode.expected_profile())
        && val.get("error").is_none_or(serde_json::Value::is_null)
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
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
pub fn is_pid_alive(pid: u32) -> bool {
    pid > 0
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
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

pub fn discover_daemon_binary(
    override_bin: Option<&Path>,
    exe_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    home_dir: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Some(explicit) = override_bin.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(explicit.to_path_buf());
    }
    if let Some(dir) = exe_dir {
        candidates.push(dir.join(DAEMON_BIN_NAME));
    }
    if let Some(root) = workspace_root {
        candidates.push(root.join("target").join("release").join(DAEMON_BIN_NAME));
        candidates.push(root.join("target").join("debug").join(DAEMON_BIN_NAME));
    }
    if let Some(home) = home_dir {
        candidates.push(home.join(".local").join("bin").join(DAEMON_BIN_NAME));
        candidates.push(home.join(".cargo").join("bin").join(DAEMON_BIN_NAME));
    }
    if let Some(path_list) = path_env {
        for dir in env::split_paths(path_list) {
            candidates.push(dir.join(DAEMON_BIN_NAME));
        }
    }

    candidates.into_iter().find(|p| is_executable_file(p))
}

fn ensure_private_dir(path: &Path) -> Result<(), DesktopError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|source| DesktopError::Io {
        path: path.display().to_string(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms).map_err(|source| DesktopError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }
    Ok(())
}

pub fn discover_workspace_registry_path(start_dir: Option<&Path>) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_ancestors = |root: PathBuf| {
        let mut cur = Some(root);
        for _ in 0..4 {
            let Some(d) = cur else { break };
            if d == Path::new("/") {
                break;
            }
            if !dirs.contains(&d) {
                dirs.push(d.clone());
            }
            cur = d.parent().map(Path::to_path_buf);
        }
    };
    if let Some(s) = start_dir {
        push_ancestors(s.to_path_buf());
    }
    if let Ok(cwd) = env::current_dir() {
        push_ancestors(cwd);
    }
    for dir in dirs {
        let research = dir.join("research").join("SESSION-REGISTRY.md");
        if research.is_file() {
            return Some(research);
        }
        let agents = dir.join(".agents").join("SESSION-REGISTRY.md");
        if agents.is_file() {
            return Some(agents);
        }
    }
    None
}

pub fn discover_workspace_lock_path(
    registry_path: &Path,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    let home = home_dir?;
    let parent = registry_path.parent()?;
    let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ws_root = if matches!(parent_name, "research" | ".agents") {
        parent.parent()?
    } else {
        parent
    };
    let ws_name = ws_root.file_name().and_then(|n| n.to_str())?;
    if ws_name.is_empty() {
        return None;
    }
    let lock_dir = home
        .join(".local")
        .join("state")
        .join("orca-workspace-locks");
    let candidate = lock_dir.join(format!("{ws_name}-device.lock"));
    (lock_dir.is_dir() || candidate.exists()).then_some(candidate)
}

struct SpawnRequest {
    mode: DaemonMode,
    daemon_bin: PathBuf,
    state_dir: PathBuf,
    tmp_dir: PathBuf,
    agent_bin: Option<PathBuf>,
    registry_path: Option<PathBuf>,
    device_lock_path: Option<PathBuf>,
    reply_tx: std::sync::mpsc::SyncSender<Result<Child, DesktopError>>,
}

struct SupervisorInner {
    owned_child: Option<Child>,
    spawner_tx: Option<std::sync::mpsc::Sender<SpawnRequest>>,
    spawner_thread: Option<thread::JoinHandle<()>>,
}

pub struct DaemonSupervisor {
    paths: RuntimePaths,
    mode: DaemonMode,
    inner: Mutex<SupervisorInner>,
}

fn configure_daemon_command(cmd: &mut Command, req: &SpawnRequest) {
    match req.mode {
        DaemonMode::LiveDev => {
            cmd.arg("--live-dev");
            if let Some(reg_path) = &req.registry_path {
                cmd.arg("--registry-path")
                    .arg(reg_path)
                    .env("UNIODECK_REGISTRY_PATH", reg_path);
            }
            if let Some(lock_path) = &req.device_lock_path {
                cmd.arg("--device-lock-path")
                    .arg(lock_path)
                    .env("UNIODECK_DEVICE_LOCK_PATH", lock_path);
            }
        }
        DaemonMode::OfflineSimulation => {
            cmd.arg("--offline-workbench")
                .env_remove("UNIODECK_REGISTRY_PATH")
                .env_remove("UNIODECK_DEVICE_LOCK_PATH");
        }
    }
    cmd.env("UNIODECK_STATE_DIR", &req.state_dir)
        .env("UNIODECK_TMP_DIR", &req.tmp_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(agent_bin) = &req.agent_bin {
        cmd.env("UNIODECK_AGENT_BIN", agent_bin);
    }
}

fn spawn_daemon_child(req: &SpawnRequest) -> Result<Child, DesktopError> {
    let mut cmd = Command::new(&req.daemon_bin);
    configure_daemon_command(&mut cmd, req);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: getpid() is always safe. pre_exec runs in the forked child before exec, and
        // prctl(PR_SET_PDEATHSIG) / getppid / _exit are async-signal-safe. Because this function
        // is invoked exclusively from the dedicated long-lived spawner thread owned by
        // DaemonSupervisor, PR_SET_PDEATHSIG(SIGTERM) fires ONLY when uniodeck-desktop terminates
        // (including SIGTERM / SIGKILL), preventing orphaned uniodeckd daemons without false
        // signals from transient thread-pool workers.
        let parent_pid = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(0);
                }
                Ok(())
            });
        }
    }
    cmd.spawn()
        .map_err(|source| DesktopError::DaemonSpawnFailed {
            path: req.daemon_bin.display().to_string(),
            source,
        })
}

fn discover_agent_binary_hint(
    daemon_bin: &Path,
    exe_dir: Option<&Path>,
    workspace_root: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("UNIODECK_AGENT_BIN")
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    let mut candidates = Vec::new();
    if let Some(d) = daemon_bin.parent() {
        candidates.push(d.join("uniodeck-agent-arm64"));
    }
    if let Some(d) = exe_dir {
        candidates.push(d.join("uniodeck-agent-arm64"));
    }
    if let Some(root) = workspace_root {
        candidates.push(root.join("device-agent").join("out").join("uniodeck-agent"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

impl DaemonSupervisor {
    pub fn new(paths: RuntimePaths) -> Self {
        Self::new_with_mode(paths, DaemonMode::OfflineSimulation)
    }

    pub fn new_with_mode(paths: RuntimePaths, mode: DaemonMode) -> Self {
        Self {
            paths,
            mode,
            inner: Mutex::new(SupervisorInner {
                owned_child: None,
                spawner_tx: None,
                spawner_thread: None,
            }),
        }
    }

    pub fn from_env() -> Result<Self, DesktopError> {
        Self::from_env_with_mode(DaemonMode::LiveDev)
    }

    pub fn from_env_with_mode(mode: DaemonMode) -> Result<Self, DesktopError> {
        Ok(Self::new_with_mode(resolve_runtime_paths()?, mode))
    }

    #[must_use]
    pub fn mode(&self) -> DaemonMode {
        self.mode
    }

    pub fn runtime_paths(&self) -> &RuntimePaths {
        &self.paths
    }

    pub fn read_live_config(&self) -> Result<Option<FrontendBootstrapConfig>, DesktopError> {
        let daemon_json = self.paths.daemon_json_path();
        match fs::symlink_metadata(&daemon_json) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(DesktopError::Io {
                    path: daemon_json.display().to_string(),
                    source,
                });
            }
        }
        let info = read_daemon_json(&daemon_json)?;
        if is_pid_alive(info.pid) {
            if !probe_daemon_health_for_mode(&info.bind_addr, HEALTH_PROBE_TIMEOUT, self.mode) {
                return Err(DesktopError::InvalidDaemonContract(format!(
                    "live PID with unavailable or incompatible '{}' profile",
                    self.mode.expected_profile()
                )));
            }
            Ok(Some(info.to_frontend_bootstrap_for_mode(self.mode)))
        } else {
            Ok(None)
        }
    }

    pub fn ensure_running(
        &self,
        wait_timeout: Duration,
    ) -> Result<FrontendBootstrapConfig, DesktopError> {
        if let Some(live) = self.read_live_config()? {
            return Ok(live);
        }

        ensure_private_dir(&self.paths.state_dir)?;
        ensure_private_dir(&self.paths.tmp_dir)?;

        let override_bin = env::var_os("UNIODECK_DAEMON_BIN").map(PathBuf::from);
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf);
        let home_dir = env::var_os("HOME").map(PathBuf::from);
        let path_env = env::var_os("PATH");

        let daemon_bin = discover_daemon_binary(
            override_bin.as_deref(),
            exe_dir.as_deref(),
            workspace_root.as_deref(),
            home_dir.as_deref(),
            path_env.as_deref(),
        )
        .ok_or_else(|| DesktopError::DaemonBinaryNotFound(DAEMON_BIN_NAME.to_string()))?;

        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| DesktopError::SelftestFailed("supervisor mutex poisoned".into()))?;
            let child_running = match guard.owned_child.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(None)),
                None => false,
            };

            if !child_running {
                if guard.spawner_tx.is_none() {
                    let (tx, rx) = std::sync::mpsc::channel::<SpawnRequest>();
                    let handle = thread::Builder::new()
                        .name("uniodeck-daemon-spawner".to_string())
                        .spawn(move || {
                            while let Ok(req) = rx.recv() {
                                let res = spawn_daemon_child(&req);
                                let _ = req.reply_tx.send(res);
                            }
                        })
                        .map_err(|source| DesktopError::DaemonSpawnFailed {
                            path: daemon_bin.display().to_string(),
                            source,
                        })?;
                    guard.spawner_tx = Some(tx);
                    guard.spawner_thread = Some(handle);
                }

                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                let (registry_path, device_lock_path) = match self.mode {
                    DaemonMode::LiveDev => {
                        let reg = env::var_os("UNIODECK_REGISTRY_PATH")
                            .filter(|v| !v.is_empty())
                            .map(PathBuf::from)
                            .or_else(|| {
                                discover_workspace_registry_path(workspace_root.as_deref())
                            });
                        let lock = env::var_os("UNIODECK_DEVICE_LOCK_PATH")
                            .filter(|v| !v.is_empty())
                            .map(PathBuf::from)
                            .or_else(|| {
                                reg.as_deref().and_then(|r| {
                                    discover_workspace_lock_path(r, home_dir.as_deref())
                                })
                            });
                        (reg, lock)
                    }
                    DaemonMode::OfflineSimulation => (None, None),
                };
                let req = SpawnRequest {
                    mode: self.mode,
                    daemon_bin: daemon_bin.clone(),
                    state_dir: self.paths.state_dir.clone(),
                    tmp_dir: self.paths.tmp_dir.clone(),
                    agent_bin: discover_agent_binary_hint(
                        &daemon_bin,
                        exe_dir.as_deref(),
                        workspace_root.as_deref(),
                    ),
                    registry_path,
                    device_lock_path,
                    reply_tx,
                };
                if let Some(tx) = guard.spawner_tx.as_ref() {
                    tx.send(req).map_err(|_| {
                        DesktopError::SelftestFailed("daemon spawner channel closed".into())
                    })?;
                }
                let child = reply_rx.recv().map_err(|_| {
                    DesktopError::SelftestFailed("daemon spawner thread terminated".into())
                })??;
                guard.owned_child = Some(child);
            }
        }

        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            if let Ok(Some(live)) = self.read_live_config() {
                return Ok(live);
            }
            thread::sleep(Duration::from_millis(50));
        }

        Err(DesktopError::DaemonStartTimeout(
            self.paths.daemon_json_path().display().to_string(),
        ))
    }

    /// Gracefully stops the daemon child process ONLY if this desktop instance spawned it
    /// itself (never touches a pre-existing external `uniodeckd` owned by MCP or CLI).
    pub fn shutdown_owned_daemon(&self) {
        let (owned_child, spawner_tx, spawner_thread) = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            (
                guard.owned_child.take(),
                guard.spawner_tx.take(),
                guard.spawner_thread.take(),
            )
        };
        if let Some(mut child) = owned_child
            && matches!(child.try_wait(), Ok(None))
        {
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(child.id())
                && pid > 0
            {
                // SAFETY: SIGTERM requests graceful zero-residual daemon shutdown.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            let deadline = Instant::now() + DAEMON_SHUTDOWN_GRACE_TIMEOUT;
            let mut exited = false;
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        drop(spawner_tx);
        if let Some(handle) = spawner_thread {
            let _ = handle.join();
        }
    }
}

impl Drop for DaemonSupervisor {
    fn drop(&mut self) {
        self.shutdown_owned_daemon();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelftestReport {
    pub ok: bool,
    pub product_name: String,
    pub identifier: String,
    pub embedded_mode: String,
    pub index_html_bytes: usize,
    pub verified_assets: Vec<String>,
    pub daemon_contract_checks_passed: bool,
    pub state_dir: String,
    pub tmp_dir: String,
    pub discovered_daemon: Option<String>,
}

fn extract_referenced_asset_paths(index_html: &str) -> Vec<String> {
    let mut found = Vec::new();
    for attr in ["src=\"", "href=\""] {
        let mut cursor = index_html;
        while let Some(pos) = cursor.find(attr) {
            let after = &cursor[pos + attr.len()..];
            if let Some(end) = after.find('"') {
                let raw = &after[..end];
                let normalized = raw.trim_start_matches("./").trim_start_matches('/');
                if normalized.starts_with("assets/") {
                    found.push(normalized.to_string());
                }
                cursor = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    found
}

/// Headless CLI self-test (`uniodeck-desktop --selftest`) safe without DISPLAY/WAYLAND.
pub fn run_selftest() -> Result<SelftestReport, DesktopError> {
    let context: tauri::Context<tauri::Wry> = tauri::generate_context!();
    let cfg = context.config();

    let product_name = cfg.product_name.clone().unwrap_or_default();
    if product_name != EXPECTED_PRODUCT_NAME {
        return Err(DesktopError::SelftestFailed(format!(
            "unexpected productName '{product_name}'"
        )));
    }
    if cfg.identifier != EXPECTED_IDENTIFIER {
        return Err(DesktopError::SelftestFailed(format!(
            "unexpected identifier '{}'",
            cfg.identifier
        )));
    }
    if !cfg.app.windows.iter().any(|w| w.label == "main") {
        return Err(DesktopError::SelftestFailed(
            "tauri.conf.json must define a 'main' window".to_string(),
        ));
    }

    // 1. Validate embedded frontend assets (or on-disk dist fallback in cfg(dev) test runs).
    let (embedded_mode, index_html_bytes, verified_assets) =
        if let Some(index_asset) = context.assets().get(&"index.html".into()) {
            let html = std::str::from_utf8(index_asset.as_ref()).map_err(|err| {
                DesktopError::SelftestFailed(format!("embedded index.html is not UTF-8: {err}"))
            })?;
            if !html.contains("UnioDeck") {
                return Err(DesktopError::SelftestFailed(
                    "embedded index.html missing UnioDeck marker".to_string(),
                ));
            }
            let refs = extract_referenced_asset_paths(html);
            if refs.is_empty() {
                return Err(DesktopError::SelftestFailed(
                    "embedded index.html references no bundled assets".to_string(),
                ));
            }
            let mut verified = vec!["index.html".to_string()];
            for rel in refs {
                let asset = context.assets().get(&rel.as_str().into()).ok_or_else(|| {
                    DesktopError::SelftestFailed(format!(
                        "referenced frontend asset '{rel}' missing from embedded bundle"
                    ))
                })?;
                if asset.as_ref().is_empty() {
                    return Err(DesktopError::SelftestFailed(format!(
                        "embedded asset '{rel}' is empty"
                    )));
                }
                verified.push(rel);
            }
            ("embedded".to_string(), index_asset.as_ref().len(), verified)
        } else if cfg!(debug_assertions) {
            // In debug `cargo test`, tauri-build uses devUrl mode instead of embedding dist.
            let dist_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("ui-web")
                .join("dist");
            let index_path = dist_dir.join("index.html");
            let html = fs::read_to_string(&index_path).map_err(|err| {
                DesktopError::SelftestFailed(format!(
                    "ui-web/dist/index.html missing for debug selftest ({}): {err}",
                    index_path.display()
                ))
            })?;
            if !html.contains("UnioDeck") {
                return Err(DesktopError::SelftestFailed(
                    "ui-web/dist/index.html missing UnioDeck marker".to_string(),
                ));
            }
            let refs = extract_referenced_asset_paths(&html);
            let mut verified = vec!["index.html".to_string()];
            for rel in refs {
                let p = dist_dir.join(&rel);
                let meta = fs::metadata(&p).map_err(|err| {
                    DesktopError::SelftestFailed(format!(
                        "referenced dist asset '{}' missing: {err}",
                        p.display()
                    ))
                })?;
                if meta.len() == 0 {
                    return Err(DesktopError::SelftestFailed(format!(
                        "dist asset '{}' is empty",
                        p.display()
                    )));
                }
                verified.push(rel);
            }
            ("dev-dist-fallback".to_string(), html.len(), verified)
        } else {
            return Err(DesktopError::SelftestFailed(
                "release binary is missing embedded index.html asset".to_string(),
            ));
        };

    // 2. Validate daemon.json protocol contract (positive + negative cases).
    verify_daemon_contract_invariants()?;

    // 3. Validate runtime path isolation (never /tmp or /dev/shm) and daemon discovery.
    let paths = resolve_runtime_paths()?;
    let override_bin = env::var_os("UNIODECK_DAEMON_BIN").map(PathBuf::from);
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    let home_dir = env::var_os("HOME").map(PathBuf::from);
    let path_env = env::var_os("PATH");
    let discovered = discover_daemon_binary(
        override_bin.as_deref(),
        exe_dir.as_deref(),
        workspace_root.as_deref(),
        home_dir.as_deref(),
        path_env.as_deref(),
    )
    .map(|p| p.display().to_string());

    Ok(SelftestReport {
        ok: true,
        product_name,
        identifier: cfg.identifier.clone(),
        embedded_mode,
        index_html_bytes,
        verified_assets,
        daemon_contract_checks_passed: true,
        state_dir: paths.state_dir.display().to_string(),
        tmp_dir: paths.tmp_dir.display().to_string(),
        discovered_daemon: discovered,
    })
}

fn verify_daemon_contract_invariants() -> Result<(), DesktopError> {
    let valid_json = format!(
        r#"{{
            "pid": 12345,
            "bind_addr": "127.0.0.1:47291",
            "human_token": "{human}",
            "agent_token": "{agent}",
            "started_at_ms": 1765317000000,
            "version": "0.1.0"
        }}"#,
        human = "a".repeat(64),
        agent = "b".repeat(64),
    );
    let parsed = parse_daemon_json(&valid_json)?;
    let bootstrap = parsed.to_frontend_bootstrap();
    if bootstrap.base_url != "http://127.0.0.1:47291"
        || bootstrap.ws_base_url != "ws://127.0.0.1:47291"
        || bootstrap.token != parsed.human_token
    {
        return Err(DesktopError::SelftestFailed(
            "frontend bootstrap mapping mismatch".to_string(),
        ));
    }

    let bootstrap_json = serde_json::to_string(&bootstrap)
        .map_err(|err| DesktopError::SelftestFailed(err.to_string()))?;
    if bootstrap_json.contains(&parsed.agent_token) {
        return Err(DesktopError::SelftestFailed(
            "frontend bootstrap must never expose agent_token".to_string(),
        ));
    }

    let bad_non_loopback = valid_json.replace("127.0.0.1:47291", "0.0.0.0:47291");
    if parse_daemon_json(&bad_non_loopback).is_ok() {
        return Err(DesktopError::SelftestFailed(
            "non-loopback bind_addr must be rejected".to_string(),
        ));
    }

    let bad_short_token = valid_json.replace(&"a".repeat(64), "deadbeef");
    if parse_daemon_json(&bad_short_token).is_ok() {
        return Err(DesktopError::SelftestFailed(
            "short human_token must be rejected".to_string(),
        ));
    }

    Ok(())
}

/// Builds a safe, CSP-independent WebView initialization script that injects
/// `window.__UNIODECK_BOOTSTRAP__` before any application module executes.
pub fn build_bootstrap_init_script(cfg: &FrontendBootstrapConfig) -> Result<String, DesktopError> {
    let json = serde_json::to_string(cfg).map_err(|err| {
        DesktopError::SelftestFailed(format!("bootstrap json encode failed: {err}"))
    })?;
    let escaped = json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    Ok(format!(
        "window.__UNIODECK_BOOTSTRAP__ = Object.freeze({escaped});"
    ))
}

#[tauri::command]
async fn get_daemon_config(
    supervisor: tauri::State<'_, Arc<DaemonSupervisor>>,
) -> Result<Option<FrontendBootstrapConfig>, String> {
    let sup = Arc::clone(&supervisor);
    tauri::async_runtime::spawn_blocking(move || sup.read_live_config())
        .await
        .map_err(|err| format!("daemon probe task failed: {err}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ensure_daemon_running(
    supervisor: tauri::State<'_, Arc<DaemonSupervisor>>,
) -> Result<FrontendBootstrapConfig, String> {
    let sup = Arc::clone(&supervisor);
    tauri::async_runtime::spawn_blocking(move || sup.ensure_running(DAEMON_BOOTSTRAP_TIMEOUT))
        .await
        .map_err(|err| format!("daemon supervisor task failed: {err}"))?
        .map_err(|e| e.to_string())
}

pub fn run_gui() {
    run_gui_with_mode(DaemonMode::LiveDev);
}

pub fn run_gui_with_mode(mode: DaemonMode) {
    use tauri::Manager;

    let supervisor = match DaemonSupervisor::from_env_with_mode(mode) {
        Ok(sup) => Arc::new(sup),
        Err(err) => {
            eprintln!("uniodeck-desktop initialization error: {err}");
            std::process::exit(1);
        }
    };

    let app = match tauri::Builder::default()
        .manage(supervisor)
        .setup(|app| {
            let main_cfg = app
                .config()
                .app
                .windows
                .iter()
                .find(|w| w.label == "main")
                .cloned()
                .ok_or("tauri.conf.json is missing 'main' window configuration")?;
            let sup = app.state::<Arc<DaemonSupervisor>>();
            let mut builder = tauri::WebviewWindowBuilder::from_config(app.handle(), &main_cfg)?;
            match sup.ensure_running(DAEMON_BOOTSTRAP_TIMEOUT) {
                Ok(cfg) => match build_bootstrap_init_script(&cfg) {
                    Ok(script) => {
                        builder = builder.initialization_script(&script);
                    }
                    Err(err) => {
                        eprintln!("uniodeck-desktop warning: bootstrap script error: {err}");
                    }
                },
                Err(err) => {
                    eprintln!("uniodeck-desktop warning: daemon pre-start deferred: {err}");
                }
            }
            builder.build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_daemon_config,
            ensure_daemon_running
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => {
            eprintln!("uniodeck-desktop initialization error: {err}");
            std::process::exit(1);
        }
    };

    app.run(|app_handle, event| {
        if matches!(
            event,
            tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }
        ) {
            let sup = app_handle.state::<Arc<DaemonSupervisor>>();
            sup.shutdown_owned_daemon();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn test_scratch_parent() -> PathBuf {
        let dir = env::var_os("UNIODECK_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("desktop-tauri-tests"))
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join(".build_tmp")
                    .join("desktop-tauri-tests")
            });
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn runtime_paths_default_and_reject_tmp_and_symlink_escape() {
        let base = test_scratch_parent();
        let fake_home = base.join("fake-home");
        let paths =
            resolve_runtime_paths_from(None, None, Some(&fake_home)).expect("default paths");
        assert_eq!(
            paths.state_dir,
            fake_home.join(".local").join("state").join("uniodeck")
        );
        assert_eq!(paths.tmp_dir, paths.state_dir.join("tmp"));

        assert!(resolve_runtime_paths_from(Some(Path::new("/tmp/uniodeck")), None, None).is_err());
        assert!(
            resolve_runtime_paths_from(Some(&base), Some(Path::new("/dev/shm/uniodeck")), None)
                .is_err()
        );
        assert!(is_forbidden_tmp_path(Path::new(
            "/var/run/../../tmp/uniodeck"
        )));
        assert!(is_forbidden_tmp_path(Path::new("/dev/shm/sub/../leaf")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let tmp = tempfile::Builder::new()
                .prefix("symlink-tmp-")
                .tempdir_in(&base)
                .expect("tempdir");
            let link_to_tmp = tmp.path().join("escape_tmp");
            symlink("/tmp", &link_to_tmp).expect("symlink to /tmp");
            let nested_nonexistent = link_to_tmp.join("does-not-exist").join("state");
            assert!(is_forbidden_tmp_path(&nested_nonexistent));
            assert!(resolve_runtime_paths_from(Some(&nested_nonexistent), None, None).is_err());
        }
    }

    #[test]
    fn debug_impl_redacts_tokens() {
        let human = "a".repeat(64);
        let agent = "b".repeat(64);
        let raw = format!(
            r#"{{"pid":999,"bind_addr":"127.0.0.1:47291","human_token":"{human}","agent_token":"{agent}","started_at_ms":1765317000000,"version":"0.1.0"}}"#
        );
        let info = parse_daemon_json(&raw).expect("valid daemon json");
        let info_dbg = format!("{info:?}");
        assert!(info_dbg.contains("[REDACTED]"));
        assert!(!info_dbg.contains(&human));
        assert!(!info_dbg.contains(&agent));

        let boot = info.to_frontend_bootstrap();
        let boot_dbg = format!("{boot:?}");
        assert!(boot_dbg.contains("[REDACTED]"));
        assert!(!boot_dbg.contains(&human));
    }

    #[test]
    fn daemon_json_contract_validates_strictly() {
        let human = "1".repeat(64);
        let agent = "2".repeat(64);
        let raw = format!(
            r#"{{"pid":999,"bind_addr":"127.0.0.1:47291","human_token":"{human}","agent_token":"{agent}","started_at_ms":1765317000000,"version":"0.1.0"}}"#
        );
        let info = parse_daemon_json(&raw).unwrap();
        let boot = info.to_frontend_bootstrap();
        assert_eq!(boot.base_url, "http://127.0.0.1:47291");
        assert_eq!(boot.ws_base_url, "ws://127.0.0.1:47291");
        assert_eq!(boot.token, human);

        // Same token for human and agent must fail.
        let dup = raw.replace(&agent, &human);
        assert!(parse_daemon_json(&dup).is_err());

        // Non-loopback bind_addr must fail.
        let non_local = raw.replace("127.0.0.1:47291", "192.168.1.50:47291");
        assert!(parse_daemon_json(&non_local).is_err());

        // Zero pid must fail.
        let zero_pid = raw.replace("999", "0");
        assert!(parse_daemon_json(&zero_pid).is_err());
    }

    #[test]
    fn discovers_placeholder_daemon_binary_in_isolated_temp_dir() {
        let tmp = tempfile::Builder::new()
            .prefix("discover-")
            .tempdir_in(test_scratch_parent())
            .unwrap();
        let fake_bin = tmp.path().join(DAEMON_BIN_NAME);
        fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let found = discover_daemon_binary(Some(&fake_bin), None, None, None, Some(OsStr::new("")));
        assert_eq!(found, Some(fake_bin.clone()));

        let via_path = discover_daemon_binary(None, None, None, None, Some(tmp.path().as_os_str()));
        assert_eq!(via_path, Some(fake_bin));
    }

    fn write_mode_0600(path: &Path, content: &str) {
        fs::write(path, content).expect("write file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
    }

    #[test]
    fn supervisor_reads_live_daemon_json_with_health_and_security_checks() {
        let tmp = tempfile::Builder::new()
            .prefix("live-daemon-")
            .tempdir_in(test_scratch_parent())
            .expect("tempdir");
        let state_dir = tmp.path().join("state");
        let tmp_dir = tmp.path().join("tmp");
        fs::create_dir_all(&state_dir).expect("create state");
        fs::create_dir_all(&tmp_dir).expect("create tmp");

        // Spawn a minimal one-shot loopback HTTP health responder.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server_handle = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = conn.read(&mut buf);
                let body = r#"{"ok":true,"version":"0.1.0","profile":"offline-simulation-v2"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = conn.write_all(resp.as_bytes());
            }
        });

        let my_pid = std::process::id();
        let human = "a".repeat(64);
        let agent = "b".repeat(64);
        let raw = format!(
            r#"{{"pid":{my_pid},"bind_addr":"{addr}","human_token":"{human}","agent_token":"{agent}","started_at_ms":1765317000000,"version":"0.1.0"}}"#
        );
        let daemon_json = state_dir.join("daemon.json");
        write_mode_0600(&daemon_json, &raw);

        let supervisor = DaemonSupervisor::new(RuntimePaths {
            state_dir: state_dir.clone(),
            tmp_dir: tmp_dir.clone(),
        });
        let cfg = supervisor
            .ensure_running(Duration::from_millis(200))
            .expect("live daemon config");
        assert_eq!(cfg.daemon_pid, my_pid);
        assert_eq!(cfg.token, human);
        assert_eq!(cfg.base_url, format!("http://{addr}"));
        let _ = server_handle.join();

        // A live PID with an unverified profile must block replacement.
        assert!(matches!(
            supervisor.read_live_config(),
            Err(DesktopError::InvalidDaemonContract(_))
        ));

        // Non-0600 permissions MUST be rejected.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&daemon_json, fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(supervisor.read_live_config().is_err());

            // Symlink daemon.json MUST be rejected via O_NOFOLLOW.
            let target_file = tmp.path().join("real_daemon.json");
            write_mode_0600(&target_file, &raw);
            fs::remove_file(&daemon_json).expect("remove regular file");
            symlink(&target_file, &daemon_json).expect("create symlink");
            assert!(supervisor.read_live_config().is_err());
        }
    }

    #[test]
    fn selftest_succeeds_headlessly() {
        let report = run_selftest().unwrap();
        assert!(report.ok);
        assert_eq!(report.product_name, "UnioDeck");
        assert_eq!(report.identifier, "org.paeoniaos.uniodeck");
        assert!(report.daemon_contract_checks_passed);
        assert!(report.index_html_bytes > 0);
        assert!(report.verified_assets.iter().any(|a| a == "index.html"));
    }

    #[test]
    fn bootstrap_init_script_escapes_html_and_omits_agent_token() {
        let human = "c".repeat(64);
        let agent = "d".repeat(64);
        let raw = format!(
            r#"{{"pid":4242,"bind_addr":"127.0.0.1:47291","human_token":"{human}","agent_token":"{agent}","started_at_ms":1765317000000,"version":"0.1.0<script>&"}}"#
        );
        let info = parse_daemon_json(&raw).expect("valid daemon json");
        let script = build_bootstrap_init_script(&info.to_frontend_bootstrap())
            .expect("bootstrap init script");
        assert!(script.starts_with("window.__UNIODECK_BOOTSTRAP__ = Object.freeze("));
        assert!(script.contains(&human));
        assert!(!script.contains(&agent));
        assert!(!script.contains("<script>"));
        assert!(script.contains("\\u003cscript\\u003e\\u0026"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_daemon_spawned_via_dedicated_thread_exits_cleanly_on_shutdown() {
        let tmp = tempfile::Builder::new()
            .prefix("spawn-pdeathsig-")
            .tempdir_in(test_scratch_parent())
            .expect("tempdir");
        let state_dir = tmp.path().join("state");
        let tmp_dir = tmp.path().join("tmp");
        fs::create_dir_all(&state_dir).expect("create state");
        fs::create_dir_all(&tmp_dir).expect("create tmp");

        let fake_daemon = tmp.path().join("fake_uniodeckd.sh");
        fs::write(
            &fake_daemon,
            "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 30\n",
        )
        .expect("write fake daemon");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_daemon, fs::Permissions::from_mode(0o755))
                .expect("chmod fake daemon");
        }

        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let req = SpawnRequest {
            mode: DaemonMode::OfflineSimulation,
            daemon_bin: fake_daemon,
            state_dir: state_dir.clone(),
            tmp_dir: tmp_dir.clone(),
            agent_bin: None,
            registry_path: None,
            device_lock_path: None,
            reply_tx,
        };
        let (tx, rx) = std::sync::mpsc::channel::<SpawnRequest>();
        let spawner = thread::spawn(move || {
            while let Ok(r) = rx.recv() {
                let res = spawn_daemon_child(&r);
                let _ = r.reply_tx.send(res);
            }
        });
        tx.send(req).expect("send spawn req");
        let child = reply_rx
            .recv()
            .expect("recv spawn reply")
            .expect("spawn child");
        let pid = child.id();
        assert!(is_pid_alive(pid));

        let supervisor = DaemonSupervisor {
            paths: RuntimePaths { state_dir, tmp_dir },
            mode: DaemonMode::OfflineSimulation,
            inner: Mutex::new(SupervisorInner {
                owned_child: Some(child),
                spawner_tx: Some(tx),
                spawner_thread: Some(spawner),
            }),
        };
        supervisor.shutdown_owned_daemon();
        assert!(
            !is_pid_alive(pid),
            "owned child must exit cleanly on shutdown"
        );
    }

    #[test]
    fn live_dev_mode_synthesizes_human_caller_and_configures_spawn_args() {
        let human = "1".repeat(64);
        let agent = "2".repeat(64);
        let raw = format!(
            r#"{{"pid":999,"bind_addr":"127.0.0.1:47291","human_token":"{human}","agent_token":"{agent}","started_at_ms":1765317000000,"version":"0.1.0"}}"#
        );
        let info = parse_daemon_json(&raw).unwrap();

        let boot_live = info.to_frontend_bootstrap_for_mode(DaemonMode::LiveDev);
        let live_caller = boot_live
            .caller_session_id
            .clone()
            .expect("LiveDev synthesizes caller_session_id when unset");
        assert!(live_caller.starts_with("desktop:human-"));
        assert_eq!(boot_live.token, human);
        let boot_json = serde_json::to_string(&boot_live).unwrap();
        assert!(!boot_json.contains(&agent), "must never leak agent_token");

        // Probe live-dev-v2 health profile works while offline rejects it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = conn.read(&mut buf);
                    let body = r#"{"ok":true,"profile":"live-dev-v2","mode":"live-dev","version":"0.1.0"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = conn.write_all(resp.as_bytes());
                }
            }
        });
        assert!(probe_daemon_health_for_mode(
            &addr.to_string(),
            Duration::from_millis(500),
            DaemonMode::LiveDev
        ));
        assert!(!probe_daemon_health_for_mode(
            &addr.to_string(),
            Duration::from_millis(500),
            DaemonMode::OfflineSimulation
        ));
        let _ = srv.join();

        // Verify spawn command args for LiveDev vs OfflineSimulation.
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        let live_req = SpawnRequest {
            mode: DaemonMode::LiveDev,
            daemon_bin: PathBuf::from("/usr/bin/true"),
            state_dir: PathBuf::from("/var/tmp/state"),
            tmp_dir: PathBuf::from("/var/tmp/tmp"),
            agent_bin: None,
            registry_path: Some(PathBuf::from("/ws/research/SESSION-REGISTRY.md")),
            device_lock_path: Some(PathBuf::from("/locks/ws-device.lock")),
            reply_tx: tx.clone(),
        };
        let mut live_cmd = Command::new(&live_req.daemon_bin);
        configure_daemon_command(&mut live_cmd, &live_req);
        let live_args: Vec<String> = live_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            live_args,
            vec![
                "--live-dev",
                "--registry-path",
                "/ws/research/SESSION-REGISTRY.md",
                "--device-lock-path",
                "/locks/ws-device.lock",
            ]
        );

        let off_req = SpawnRequest {
            mode: DaemonMode::OfflineSimulation,
            daemon_bin: PathBuf::from("/usr/bin/true"),
            state_dir: PathBuf::from("/var/tmp/state"),
            tmp_dir: PathBuf::from("/var/tmp/tmp"),
            agent_bin: None,
            registry_path: None,
            device_lock_path: None,
            reply_tx: tx,
        };
        let mut off_cmd = Command::new(&off_req.daemon_bin);
        configure_daemon_command(&mut off_cmd, &off_req);
        let off_args: Vec<String> = off_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(off_args, vec!["--offline-workbench"]);
    }

    #[test]
    fn bootstrap_and_shutdown_timeouts_match_frontend_and_daemon_budgets() {
        assert_eq!(DAEMON_BOOTSTRAP_TIMEOUT, Duration::from_secs(8));
        assert!(DAEMON_SHUTDOWN_GRACE_TIMEOUT >= Duration::from_secs(5));
    }
}
