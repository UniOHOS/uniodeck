//! Sentinel-wrapped shell executor (`__UNIODECK_EXIT_<TOK>_<RC>__`) solving `hdc shell`'s
//! always-zero host exit status, CRLF PTY mangling, spoofing, `exit`, syntax errors, and hangs.

use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rand::RngCore;
use rand::rngs::OsRng;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use uniodeck_adapters::ShellExecutionResult;

/// Fixed sentinel prefix.
pub const SENTINEL_PREFIX: &str = "__UNIODECK_EXIT_";
/// Fixed sentinel suffix.
pub const SENTINEL_SUFFIX: &str = "__";
/// Default per-command execution timeout (`15s`).
pub const DEFAULT_SHELL_TIMEOUT: Duration = Duration::from_secs(15);

/// Errors produced while wrapping, executing, or parsing sentinel shell commands.
#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("invalid sentinel token '{token}': must be non-empty ASCII alphanumeric")]
    InvalidToken { token: String },

    #[error("invalid hdc target serial '{serial}': {reason}")]
    InvalidSerial { serial: String, reason: String },

    #[error("sentinel marker for token '{expected_token}' not found in shell output")]
    MissingSentinel { expected_token: String },

    #[error("sentinel exit code '{raw_code}' could not be parsed as i32")]
    InvalidExitCode { raw_code: String },

    #[error("command timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },

    #[error("shell process I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed clean stdout and authoritative remote exit code extracted from a sentinel-wrapped run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSentinelOutput {
    pub exit_code: i32,
    pub stdout: String,
}

/// Generates a cryptographically random 16-hex-character (64-bit) anti-spoof sentinel token.
#[must_use]
pub fn generate_sentinel_token() -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut token = String::with_capacity(16);
    for b in bytes {
        token.push(char::from(LUT[usize::from(b >> 4)]));
        token.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    token
}

fn validate_token(token: &str) -> Result<(), SentinelError> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(SentinelError::InvalidToken {
            token: token.to_owned(),
        });
    }
    Ok(())
}

/// Safely wraps an arbitrary string in POSIX single quotes (`'` -> `'\''`).
#[must_use]
pub fn shell_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Wraps `command` inside an isolated `sh -c '<escaped>'` subshell so that `exit N` or shell
/// syntax errors inside `command` cannot abort emission of `__UNIODECK_EXIT_<TOK>_<RC>__`.
pub fn wrap_shell_command(command: &str, token: &str) -> Result<String, SentinelError> {
    validate_token(token)?;
    let quoted_cmd = shell_single_quote(command);
    Ok(format!(
        "sh -c {quoted_cmd}; __udk_rc=$?; printf '\\n{SENTINEL_PREFIX}%s_%d{SENTINEL_SUFFIX}\\n' '{token}' \"$__udk_rc\""
    ))
}

/// Normalizes `\r\n` (and isolated `\r` line breaks from PTY/serial channels) into `\n`.
#[must_use]
pub fn normalize_line_endings(raw: &str) -> String {
    let crlf_normalized = raw.replace("\r\n", "\n");
    crlf_normalized.replace('\r', "\n")
}

/// Parses and strips `__UNIODECK_EXIT_<TOK>_<RC>__` from the tail of `raw_stdout`.
///
/// Any spoofed sentinel carrying a different token or appearing earlier in user output is ignored.
pub fn parse_sentinel_output(
    raw_stdout: &str,
    expected_token: &str,
) -> Result<ParsedSentinelOutput, SentinelError> {
    validate_token(expected_token)?;
    let normalized = normalize_line_endings(raw_stdout);
    let prefix = format!("{SENTINEL_PREFIX}{expected_token}_");

    // Trim only trailing newlines after the final sentinel line emitted by our wrapper.
    let trimmed_end = normalized.trim_end_matches('\n');
    let last_line_start = trimmed_end.rfind('\n').map_or(0, |pos| pos + 1);
    let last_line = &trimmed_end[last_line_start..];

    let Some(after_prefix) = last_line.strip_prefix(&prefix) else {
        return Err(SentinelError::MissingSentinel {
            expected_token: expected_token.to_owned(),
        });
    };
    let Some(rc_str) = after_prefix.strip_suffix(SENTINEL_SUFFIX) else {
        return Err(SentinelError::MissingSentinel {
            expected_token: expected_token.to_owned(),
        });
    };

    let exit_code = rc_str
        .parse::<i32>()
        .map_err(|_| SentinelError::InvalidExitCode {
            raw_code: rc_str.to_owned(),
        })?;

    // Strip the sentinel line plus the single leading `\n` emitted by `printf '\n__UNIODECK_EXIT_...'`.
    let clean_stdout = if last_line_start > 0 {
        trimmed_end[..last_line_start - 1].to_owned()
    } else {
        String::new()
    };

    Ok(ParsedSentinelOutput {
        exit_code,
        stdout: clean_stdout,
    })
}

/// Raw stdout/stderr result returned by an underlying shell transport prior to sentinel parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

/// Pluggable async shell transport (local `/bin/sh`, `hdc -t <serial> shell`, or mock).
#[async_trait]
pub trait RawShellTransport: Send + Sync {
    async fn run_wrapped(
        &self,
        wrapped_command: &str,
        timeout: Duration,
    ) -> Result<RawShellOutput, SentinelError>;
}

/// Local POSIX `/bin/sh -s` transport for offline crate/integration tests only.
///
/// Feeds the wrapped sentinel script strictly over `stdin` (never via `-c <script>`) so the
/// anti-spoof sentinel token never appears in `/proc/$PPID/cmdline`, and isolates each child
/// inside its own process group (`setpgid(0, 0)`) for deterministic `killpg(..., SIGKILL)`
/// teardown of background grandchildren on timeout or drop.
///
/// Production simulated daemon devices MUST use [`SimulatedShellTransport`] instead of executing
/// host `/bin/sh`.
#[derive(Debug, Clone, Default)]
pub struct LocalShTransport;

#[async_trait]
impl RawShellTransport for LocalShTransport {
    async fn run_wrapped(
        &self,
        wrapped_command: &str,
        timeout: Duration,
    ) -> Result<RawShellOutput, SentinelError> {
        run_process_with_stdin_timeout("/bin/sh", &["-s"], Some(wrapped_command), timeout).await
    }
}

/// Pure in-memory deterministic shell simulator for daemon simulated devices.
///
/// Never spawns host `/bin/sh`, never forks OS processes, and never accesses the host filesystem.
/// Evaluates a tiny deterministic command subset (`echo`, `printf`, `exit`, `true`, `false`,
/// `pwd`, `id`, `uname`, `whoami`) and echoes all other commands safely in memory.
#[derive(Debug, Clone, Default)]
pub struct SimulatedShellTransport;

impl SimulatedShellTransport {
    /// Creates a new pure in-memory simulated shell transport.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RawShellTransport for SimulatedShellTransport {
    async fn run_wrapped(
        &self,
        wrapped_command: &str,
        _timeout: Duration,
    ) -> Result<RawShellOutput, SentinelError> {
        let started = Instant::now();
        let (stdout, stderr) =
            if let Some((inner_cmd, token)) = extract_wrapped_command_and_token(wrapped_command) {
                let (out, err, rc) = eval_simulated_script(&inner_cmd);
                let framed = format!("{out}\n{SENTINEL_PREFIX}{token}_{rc}{SENTINEL_SUFFIX}\n");
                (framed, err)
            } else {
                (format!("[simulated] {wrapped_command}\n"), String::new())
            };
        Ok(RawShellOutput {
            stdout,
            stderr,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            timed_out: false,
        })
    }
}

/// Validates an `hdc -t <serial>` target identifier against option injection (`-...`),
/// whitespace, control characters, and disallowed punctuation.
pub fn validate_hdc_serial(serial: &str) -> Result<(), SentinelError> {
    if serial.is_empty() || serial.len() > 128 {
        return Err(SentinelError::InvalidSerial {
            serial: serial.to_owned(),
            reason: "serial must be 1..=128 bytes".to_owned(),
        });
    }
    if serial.starts_with('-') {
        return Err(SentinelError::InvalidSerial {
            serial: serial.to_owned(),
            reason: "serial must not start with '-' (option injection)".to_owned(),
        });
    }
    if serial.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SentinelError::InvalidSerial {
            serial: serial.to_owned(),
            reason: "serial must not contain whitespace or control characters".to_owned(),
        });
    }
    if !serial
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'[' | b']'))
    {
        return Err(SentinelError::InvalidSerial {
            serial: serial.to_owned(),
            reason: "serial contains disallowed characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_hdc_bin(hdc_bin: &str) -> Result<(), SentinelError> {
    if hdc_bin.is_empty() || hdc_bin.starts_with('-') || hdc_bin.chars().any(char::is_control) {
        return Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid hdc binary path: '{hdc_bin}'"),
        )));
    }
    Ok(())
}

/// Host `hdc -t <serial> shell <wrapped_command>` transport (OpenHarmony `hdc shell <cmd>` is
/// non-interactive one-shot and does not forward host stdin pipes to remote `sh -s`).
#[derive(Debug, Clone)]
pub struct HdcShellTransport {
    pub hdc_bin: String,
    pub serial: String,
}

impl HdcShellTransport {
    #[must_use]
    pub fn new(serial: impl Into<String>) -> Self {
        Self {
            hdc_bin: "hdc".to_owned(),
            serial: serial.into(),
        }
    }

    #[must_use]
    pub fn with_binary(hdc_bin: impl Into<String>, serial: impl Into<String>) -> Self {
        Self {
            hdc_bin: hdc_bin.into(),
            serial: serial.into(),
        }
    }

    /// Validated constructor rejecting leading `-`, whitespace, and control characters in `serial`.
    pub fn try_new(serial: impl Into<String>) -> Result<Self, SentinelError> {
        let serial = serial.into();
        validate_hdc_serial(&serial)?;
        Ok(Self {
            hdc_bin: "hdc".to_owned(),
            serial,
        })
    }

    /// Validated constructor with custom `hdc` binary path.
    pub fn try_with_binary(
        hdc_bin: impl Into<String>,
        serial: impl Into<String>,
    ) -> Result<Self, SentinelError> {
        let hdc_bin = hdc_bin.into();
        let serial = serial.into();
        validate_hdc_bin(&hdc_bin)?;
        validate_hdc_serial(&serial)?;
        Ok(Self { hdc_bin, serial })
    }
}

#[async_trait]
impl RawShellTransport for HdcShellTransport {
    async fn run_wrapped(
        &self,
        wrapped_command: &str,
        timeout: Duration,
    ) -> Result<RawShellOutput, SentinelError> {
        validate_hdc_bin(&self.hdc_bin)?;
        validate_hdc_serial(&self.serial)?;
        // OpenHarmony `hdc shell <cmd>` does not pipe host stdin to remote non-interactive
        // commands (`sh -s` hangs waiting for PTY input); pass the single-line wrapped script
        // directly with `Stdio::null()` stdin and process-group timeout cleanup.
        run_process_with_stdin_timeout(
            &self.hdc_bin,
            &["-t", &self.serial, "shell", wrapped_command],
            None,
            timeout,
        )
        .await
    }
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
            // SAFETY: `pgid` was created by `setpgid(0, 0)` in our freshly spawned child and has
            // not yet been reaped. `killpg(pgid, SIGKILL)` (positive pgid, equivalent to
            // `kill(-pgid, SIGKILL)`) terminates the entire process group including grandchildren.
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

async fn run_process_with_stdin_timeout(
    program: &str,
    args: &[&str],
    stdin_script: Option<&str>,
    timeout: Duration,
) -> Result<RawShellOutput, SentinelError> {
    let started = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_script.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and isolates the spawned shell and all
        // descendants into their own process group (PGID == child PID).
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    #[cfg(unix)]
    let mut pg_guard = ProcessGroupGuard::new(
        child
            .id()
            .and_then(|id| libc::pid_t::try_from(id).ok())
            .filter(|&pid| pid > 0),
    );

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();

    let script_bytes: Option<Vec<u8>> = stdin_script.map(|s| {
        let mut buf = Vec::with_capacity(s.len() + 1);
        buf.extend_from_slice(s.as_bytes());
        if !s.ends_with('\n') {
            buf.push(b'\n');
        }
        buf
    });

    let io_fut = async {
        let write_fut = async {
            if let (Some(mut stdin), Some(bytes)) = (child_stdin.take(), script_bytes.as_deref()) {
                if let Err(err) = stdin.write_all(bytes).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                let _ = stdin.shutdown().await;
                drop(stdin);
            }
            Ok::<(), std::io::Error>(())
        };
        let stdout_fut = async {
            let mut buf = Vec::new();
            if let Some(mut out) = child_stdout.take() {
                out.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let stderr_fut = async {
            let mut buf = Vec::new();
            if let Some(mut err_r) = child_stderr.take() {
                err_r.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };

        let (write_res, stdout_res, stderr_res) = tokio::join!(write_fut, stdout_fut, stderr_fut);
        write_res?;
        let stdout_bytes = stdout_res?;
        let stderr_bytes = stderr_res?;
        let _status = child.wait().await?;
        Ok::<(Vec<u8>, Vec<u8>), std::io::Error>((stdout_bytes, stderr_bytes))
    };

    match tokio::time::timeout(timeout, io_fut).await {
        Ok(Ok((stdout_bytes, stderr_bytes))) => {
            #[cfg(unix)]
            pg_guard.disarm();
            Ok(RawShellOutput {
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: normalize_line_endings(&String::from_utf8_lossy(&stderr_bytes)),
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                timed_out: false,
            })
        }
        Ok(Err(io_err)) => {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            Err(SentinelError::Io(io_err))
        }
        Err(_) => {
            #[cfg(unix)]
            pg_guard.kill_group();
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            Ok(RawShellOutput {
                stdout: String::new(),
                stderr: format!("command timed out after {} ms", timeout.as_millis()),
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                timed_out: true,
            })
        }
    }
}

fn extract_wrapped_command_and_token(wrapped: &str) -> Option<(String, String)> {
    let rest = wrapped.strip_prefix("sh -c ")?;
    let (inner_cmd, after_cmd) = unquote_posix_single_quoted_prefix(rest)?;
    let marker = format!("printf '\\n{SENTINEL_PREFIX}%s_%d{SENTINEL_SUFFIX}\\n' '");
    let tok_start = after_cmd.find(&marker)? + marker.len();
    let tok_rest = &after_cmd[tok_start..];
    let tok_end = tok_rest.find('\'')?;
    let token = &tok_rest[..tok_end];
    validate_token(token).ok()?;
    Some((inner_cmd, token.to_owned()))
}

fn unquote_posix_single_quoted_prefix(s: &str) -> Option<(String, &str)> {
    let mut rest = s.strip_prefix('\'')?;
    let mut out = String::new();
    loop {
        let quote_pos = rest.find('\'')?;
        out.push_str(&rest[..quote_pos]);
        rest = &rest[quote_pos + 1..];
        if let Some(after_esc) = rest.strip_prefix("\\''") {
            out.push('\'');
            rest = after_esc;
        } else {
            return Some((out, rest));
        }
    }
}

fn eval_simulated_script(script: &str) -> (String, String, i32) {
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut last_rc = 0i32;

    let statements = match split_simulated_statements(script) {
        Ok(stmts) => stmts,
        Err(msg) => {
            stderr.push_str(&msg);
            stderr.push('\n');
            return (stdout, stderr, 2);
        }
    };

    for stmt in statements {
        let trimmed = stmt.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens = match tokenize_simulated_statement(trimmed) {
            Ok(toks) => toks,
            Err(msg) => {
                stderr.push_str(&msg);
                stderr.push('\n');
                return (stdout, stderr, 2);
            }
        };
        let Some(cmd) = tokens.first().map(String::as_str) else {
            continue;
        };
        let args = &tokens[1..];
        match cmd {
            "exit" => {
                last_rc = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(last_rc);
                break;
            }
            "true" | ":" => {
                last_rc = 0;
            }
            "false" => {
                last_rc = 1;
            }
            "echo" => {
                let (no_nl, print_args) = if args.first().map(String::as_str) == Some("-n") {
                    (true, &args[1..])
                } else {
                    (false, args)
                };
                stdout.push_str(&print_args.join(" "));
                if !no_nl {
                    stdout.push('\n');
                }
                last_rc = 0;
            }
            "printf" => {
                if let Some(fmt) = args.first() {
                    stdout.push_str(&format_simulated_printf(fmt, &args[1..]));
                }
                last_rc = 0;
            }
            "pwd" => {
                stdout.push_str("/data/local/tmp\n");
                last_rc = 0;
            }
            "id" => {
                stdout.push_str("uid=2000(shell) gid=2000(shell) groups=2000(shell)\n");
                last_rc = 0;
            }
            "whoami" => {
                stdout.push_str("shell\n");
                last_rc = 0;
            }
            "uname" => {
                if args.iter().any(|a| a == "-a") {
                    stdout.push_str("Linux uniodeck-sim 6.18.0 #1 SMP aarch64 GNU/Linux\n");
                } else {
                    stdout.push_str("Linux\n");
                }
                last_rc = 0;
            }
            _ => {
                stdout.push_str("[simulated] ");
                stdout.push_str(trimmed);
                stdout.push('\n');
                last_rc = 0;
            }
        }
    }

    (stdout, stderr, last_rc)
}

fn split_simulated_statements(script: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = script.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            cur.push(c);
        } else if in_double {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                cur.push(c);
                cur.push(next);
                continue;
            }
            if c == '"' {
                in_double = false;
            }
            cur.push(c);
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    cur.push(c);
                }
                '"' => {
                    in_double = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push(c);
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                ';' | '\n' => {
                    out.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    if in_single || in_double {
        return Err("simulated sh: unterminated quote".to_owned());
    }
    out.push(cur);
    Ok(out)
}

fn tokenize_simulated_statement(stmt: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = stmt.chars();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == '"' {
                in_double = false;
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                '\\' => {
                    has_token = true;
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_ascii_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                }
                _ => {
                    has_token = true;
                    cur.push(c);
                }
            }
        }
    }
    if in_single || in_double {
        return Err("simulated sh: unterminated quote".to_owned());
    }
    if has_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn format_simulated_printf(fmt: &str, args: &[String]) -> String {
    let mut out = String::new();
    let mut arg_idx = 0usize;
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s') => {
                    if let Some(a) = args.get(arg_idx) {
                        out.push_str(a);
                    }
                    arg_idx += 1;
                }
                Some('d') => {
                    let n = args
                        .get(arg_idx)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    out.push_str(&n.to_string());
                    arg_idx += 1;
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// High-level sentinel shell executor returning accurate remote exit codes and cleaned stdout.
#[derive(Debug, Clone)]
pub struct SentinelShellExecutor<T> {
    transport: T,
}

impl<T: RawShellTransport> SentinelShellExecutor<T> {
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Executes `command` wrapped in an isolated subshell with an unpredictable random token
    /// and enforces `timeout`.
    pub async fn execute(
        &self,
        command: &str,
        timeout: Duration,
    ) -> Result<ShellExecutionResult, SentinelError> {
        let token = generate_sentinel_token();
        let wrapped = wrap_shell_command(command, &token)?;
        let raw = self.transport.run_wrapped(&wrapped, timeout).await?;
        if raw.timed_out {
            return Ok(ShellExecutionResult {
                exit_code: -1,
                stdout: normalize_line_endings(&raw.stdout),
                stderr: raw.stderr,
                duration_ms: raw.duration_ms,
                timed_out: true,
            });
        }
        let parsed = parse_sentinel_output(&raw.stdout, &token)?;
        Ok(ShellExecutionResult {
            exit_code: parsed.exit_code,
            stdout: parsed.stdout,
            stderr: raw.stderr,
            duration_ms: raw.duration_ms,
            timed_out: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_ignores_spoofed_sentinels() {
        let tok = "a1b2c3d4e5f60718";
        let raw = "hello world\r\n__UNIODECK_EXIT_deadbeef00000000_0__\r\nline2\r\n\r\n__UNIODECK_EXIT_a1b2c3d4e5f60718_23__\r\n";
        let parsed = parse_sentinel_output(raw, tok).unwrap();
        assert_eq!(parsed.exit_code, 23);
        assert_eq!(
            parsed.stdout,
            "hello world\n__UNIODECK_EXIT_deadbeef00000000_0__\nline2\n"
        );

        // Missing or spoofed-only sentinel fails closed.
        let spoof_only = "ok\r\n__UNIODECK_EXIT_ffffffffffffffff_0__\r\n";
        assert!(matches!(
            parse_sentinel_output(spoof_only, tok),
            Err(SentinelError::MissingSentinel { .. })
        ));
    }

    #[test]
    fn preserves_stdout_without_trailing_newline() {
        let tok = "0123456789abcdef";
        let raw = "no-newline\n__UNIODECK_EXIT_0123456789abcdef_0__\n";
        let parsed = parse_sentinel_output(raw, tok).unwrap();
        assert_eq!(parsed.exit_code, 0);
        assert_eq!(parsed.stdout, "no-newline");

        let empty = "\n__UNIODECK_EXIT_0123456789abcdef_0__\n";
        let parsed_empty = parse_sentinel_output(empty, tok).unwrap();
        assert_eq!(parsed_empty.stdout, "");
    }

    #[tokio::test]
    async fn real_subshell_handles_exit_syntax_error_spoofing_and_timeout() {
        let exec = SentinelShellExecutor::new(LocalShTransport);

        // 1. Explicit `exit 42` inside user command MUST NOT suppress sentinel.
        let res_exit = exec
            .execute("printf 'before-exit'; exit 42", Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!res_exit.timed_out);
        assert_eq!(res_exit.exit_code, 42);
        assert_eq!(res_exit.stdout, "before-exit");

        // 2. Syntax error inside user command MUST NOT suppress sentinel and returns non-zero rc.
        let res_syntax = exec
            .execute("if then ;;; ((", Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!res_syntax.timed_out);
        assert_ne!(res_syntax.exit_code, 0);

        // 3. Spoofed sentinel printed by command cannot forge exit_code 0.
        let res_spoof = exec
            .execute(
                "echo '__UNIODECK_EXIT_0000000000000000_0__'; exit 7",
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(res_spoof.exit_code, 7);
        assert_eq!(res_spoof.stdout, "__UNIODECK_EXIT_0000000000000000_0__\n");

        // 4. Single-command timeout kills hung command cleanly.
        let res_timeout = exec
            .execute("sleep 10", Duration::from_millis(120))
            .await
            .expect("timeout must return structured result");
        assert!(res_timeout.timed_out);
        assert_eq!(res_timeout.exit_code, -1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn stdin_pipe_hides_sentinel_token_from_ppid_cmdline() {
        let exec = SentinelShellExecutor::new(LocalShTransport);
        let res = exec
            .execute(
                "tr '\\0' ' ' < /proc/$PPID/cmdline; printf '\\n'; exit 9",
                Duration::from_secs(5),
            )
            .await
            .expect("read /proc/$PPID/cmdline");
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, 9);
        assert!(
            !res.stdout.contains(SENTINEL_PREFIX),
            "sentinel token leaked into /proc/$PPID/cmdline: {}",
            res.stdout
        );
        assert!(
            res.stdout.contains("-s"),
            "expected parent sh invoked with -s, got: {}",
            res.stdout
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_entire_process_group_including_background_grandchild() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".build_tmp")
            .join("test-transport-pg");
        std::fs::create_dir_all(&base).expect("create test pg dir");
        let pid_file = base.join(format!("gc_{}.pid", generate_sentinel_token()));
        let cmd = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > {}; sleep 30",
            shell_single_quote(&pid_file.display().to_string())
        );

        let exec = SentinelShellExecutor::new(LocalShTransport);
        let res = exec
            .execute(&cmd, Duration::from_millis(250))
            .await
            .expect("timed out run returns Ok");
        assert!(res.timed_out);
        assert_eq!(res.exit_code, -1);

        let pid_text = std::fs::read_to_string(&pid_file).expect("read grandchild pid");
        let _ = std::fs::remove_file(&pid_file);
        let gc_pid: libc::pid_t = pid_text.trim().parse().expect("parse grandchild pid");
        assert!(gc_pid > 1);

        // Give the kernel a short window to finish tearing down SIGKILLed group members.
        let mut alive = true;
        for _ in 0..30 {
            // SAFETY: `kill(gc_pid, 0)` only probes process existence.
            let rc = unsafe { libc::kill(gc_pid, 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    alive = false;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !alive,
            "background grandchild pid {gc_pid} survived timeout killpg cleanup"
        );
    }

    #[tokio::test]
    async fn simulated_shell_transport_is_pure_in_memory_and_deterministic() {
        let exec = SentinelShellExecutor::new(SimulatedShellTransport::new());

        let r1 = exec
            .execute("echo hello_uniodeck; exit 7", Duration::from_secs(5))
            .await
            .expect("sim echo + exit");
        assert!(!r1.timed_out);
        assert_eq!(r1.exit_code, 7);
        assert_eq!(r1.stdout, "hello_uniodeck\n");

        let r2 = exec
            .execute("printf 'line1\\nline2'; exit 3", Duration::from_secs(5))
            .await
            .expect("sim printf + exit");
        assert_eq!(r2.exit_code, 3);
        assert_eq!(r2.stdout, "line1\nline2");

        // Must never execute host binaries or read host files.
        let r3 = exec
            .execute("cat /etc/passwd", Duration::from_secs(5))
            .await
            .expect("sim non-builtin");
        assert_eq!(r3.exit_code, 0);
        assert!(!r3.stdout.contains("root:x:0:0"));
        assert!(r3.stdout.contains("[simulated] cat /etc/passwd"));
    }

    #[tokio::test]
    async fn hdc_shell_transport_rejects_malicious_serials() {
        for bad in [
            "",
            "-w",
            "--version",
            "abc def",
            "abc\tdef",
            "abc\ndef",
            "abc\x00def",
            "abc;rm",
            "../dev",
        ] {
            assert!(
                matches!(
                    validate_hdc_serial(bad),
                    Err(SentinelError::InvalidSerial { .. })
                ),
                "expected InvalidSerial for {bad:?}"
            );
            assert!(matches!(
                HdcShellTransport::try_new(bad),
                Err(SentinelError::InvalidSerial { .. })
            ));
            let t = HdcShellTransport::new(bad);
            assert!(matches!(
                t.run_wrapped("echo hi", Duration::from_secs(1)).await,
                Err(SentinelError::InvalidSerial { .. })
            ));
        }

        for good in ["SIM-DEV-01", "192.168.1.50:5555", "[::1]:5555", "DEV_01.a"] {
            assert!(
                validate_hdc_serial(good).is_ok(),
                "expected valid serial for {good:?}"
            );
        }
    }
}
