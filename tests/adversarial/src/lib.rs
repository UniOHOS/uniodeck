//! Shared test harness and NVMe-isolated fixtures for UnioDeck's 6 mandatory adversarial
//! fault-injection and cross-language (Rust <-> C11 `device-agent`) integration tests.
//!
//! All temporary state, Unix domain sockets, media exports, and compiled C11 host test binaries
//! are placed strictly under `$UNIODECK_TMP_DIR` / `$UNIODECK_STATE_DIR` or `<repo>/.build_tmp/`
//! on disk, never under `/tmp` or `/dev/shm`.

use std::fs::{self, File};
use std::io::Read;
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use uniodeck_core::{ENV_STATE_DIR, ENV_TMP_DIR, is_forbidden_ram_tmp};

/// Maximum safe Unix domain socket `sun_path` length on Linux (leaving headroom below 108 B).
const MAX_SAFE_UNIX_SOCK_PATH_BYTES: usize = 94;

static HOST_AGENT_BIN: OnceLock<PathBuf> = OnceLock::new();

/// Resolves the canonical repository root containing `Cargo.toml` and `device-agent/`.
#[must_use]
pub fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .expect("tests/adversarial must live two levels below repository root");
    fs::canonicalize(&root).unwrap_or(root)
}

/// Resolves the NVMe-backed temporary directory root for adversarial tests
/// (`$UNIODECK_TMP_DIR` or `<repo_root>/.build_tmp/test-adv-tmp`).
#[must_use]
pub fn adv_tmp_root() -> PathBuf {
    let base = match std::env::var_os(ENV_TMP_DIR) {
        Some(val) if !val.is_empty() => PathBuf::from(val),
        _ => repo_root().join(".build_tmp").join("test-adv-tmp"),
    };
    assert!(
        !is_forbidden_ram_tmp(&base),
        "adversarial temp directory must never live in /tmp or /dev/shm: {base:?}"
    );
    fs::create_dir_all(&base).expect("create adversarial temp root under .build_tmp");
    fs::canonicalize(&base).unwrap_or(base)
}

/// Resolves the NVMe-backed persistent state directory root for adversarial tests
/// (`$UNIODECK_STATE_DIR` or `<repo_root>/.build_tmp/test-adv-state`).
#[must_use]
pub fn adv_state_root() -> PathBuf {
    let base = match std::env::var_os(ENV_STATE_DIR) {
        Some(val) if !val.is_empty() => PathBuf::from(val),
        _ => repo_root().join(".build_tmp").join("test-adv-state"),
    };
    assert!(
        !is_forbidden_ram_tmp(&base),
        "adversarial state directory must never live in /tmp or /dev/shm: {base:?}"
    );
    fs::create_dir_all(&base).expect("create adversarial state root under .build_tmp");
    fs::canonicalize(&base).unwrap_or(base)
}

/// Isolated RAII workspace rooted strictly inside `.build_tmp/` (or `$UNIODECK_TMP_DIR` /
/// `$UNIODECK_STATE_DIR`) with automatic cleanup on drop.
#[derive(Debug)]
pub struct AdvTestWorkspace {
    tmp_dir: TempDir,
    state_dir: TempDir,
}

impl AdvTestWorkspace {
    /// Allocates isolated temporary and state subdirectories for one adversarial test.
    #[must_use]
    pub fn new(short_prefix: &str) -> Self {
        let tmp_root = adv_tmp_root();
        let state_root = adv_state_root();
        let prefix = format!("{short_prefix}_");
        let tmp_dir = tempfile::Builder::new()
            .prefix(&prefix)
            .rand_bytes(5)
            .tempdir_in(&tmp_root)
            .expect("create isolated adversarial tmp dir");
        let state_dir = tempfile::Builder::new()
            .prefix(&prefix)
            .rand_bytes(5)
            .tempdir_in(&state_root)
            .expect("create isolated adversarial state dir");

        assert!(!is_forbidden_ram_tmp(tmp_dir.path()));
        assert!(!is_forbidden_ram_tmp(state_dir.path()));

        Self { tmp_dir, state_dir }
    }

    /// Returns the isolated temporary scratch directory (on NVMe `.build_tmp/`).
    #[must_use]
    pub fn tmp_dir(&self) -> &Path {
        self.tmp_dir.path()
    }

    /// Returns the isolated persistent state directory (on NVMe `.build_tmp/`).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        self.state_dir.path()
    }

    /// Returns a Unix domain socket path inside this isolated `.build_tmp/` workspace that
    /// stays safely below Linux's 108-byte `sun_path` limit even inside deep OSS preview trees.
    #[must_use]
    pub fn short_socket_path(&self, filename: &str) -> PathBuf {
        let abs = self.tmp_dir.path().join(filename);
        if abs.as_os_str().len() <= MAX_SAFE_UNIX_SOCK_PATH_BYTES {
            return abs;
        }
        if let Ok(cwd) = std::env::current_dir()
            && let Some(rel) = relative_path_from(&cwd, &abs)
            && rel.as_os_str().len() <= MAX_SAFE_UNIX_SOCK_PATH_BYTES
        {
            return rel;
        }
        abs
    }

    /// Creates a short subdirectory (`0700`) directly inside `tmp_dir()` so C11 `device-agent`
    /// launched with `.current_dir(ws.tmp_dir())` and `--state-dir <leaf>` stays well under
    /// `ud_config_init_defaults`'s 63-byte path limit while residing strictly under `.build_tmp/`.
    #[must_use]
    pub fn create_agent_short_state_dir(&self, leaf: &str) -> (PathBuf, String) {
        assert!(
            leaf.len() <= 24 && !leaf.contains('/') && !leaf.contains(".."),
            "agent short state dir leaf must be a short single segment: {leaf}"
        );
        let full = self.tmp_dir.path().join(leaf);
        fs::create_dir_all(&full).expect("create short agent state dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&full, fs::Permissions::from_mode(0o700))
                .expect("set 0700 permissions on agent state dir");
        }
        (full, leaf.to_owned())
    }
}

fn relative_path_from(from: &Path, to: &Path) -> Option<PathBuf> {
    let from_c = fs::canonicalize(from).ok()?;
    let to_parent = to.parent()?;
    let to_name = to.file_name()?;
    let to_parent_c = fs::canonicalize(to_parent).ok()?;
    let to_c = to_parent_c.join(to_name);

    let from_comps: Vec<Component<'_>> = from_c.components().collect();
    let to_comps: Vec<Component<'_>> = to_c.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }
    if common == 0 {
        return None;
    }

    let mut rel = PathBuf::new();
    for _ in common..from_comps.len() {
        rel.push("..");
    }
    for comp in &to_comps[common..] {
        rel.push(comp.as_os_str());
    }
    Some(rel)
}

/// Compiles (once per test binary process) and returns the host native C11 `uniodeck-agent`
/// binary placed strictly inside `.build_tmp/` (never mutating `device-agent/`).
#[must_use]
pub fn ensure_host_device_agent_bin() -> &'static Path {
    HOST_AGENT_BIN
        .get_or_init(build_host_device_agent_into_tmp)
        .as_path()
}

fn resolve_third_party_root(repo_root: &Path) -> PathBuf {
    let direct = repo_root.join("third_party");
    if direct.join("monocypher/monocypher.c").is_file()
        && direct.join("nanopb/pb_common.c").is_file()
    {
        return direct;
    }
    if let Some(env_dir) = std::env::var_os("UNIODECK_THIRD_PARTY_DIR") {
        let cand = PathBuf::from(env_dir);
        if cand.join("monocypher/monocypher.c").is_file()
            && cand.join("nanopb/pb_common.c").is_file()
        {
            return cand;
        }
    }
    for anc in repo_root.ancestors().skip(1) {
        let cand = anc.join("third_party");
        if cand.join("monocypher/monocypher.c").is_file()
            && cand.join("nanopb/pb_common.c").is_file()
        {
            return cand;
        }
    }
    direct
}

fn build_host_device_agent_into_tmp() -> PathBuf {
    let root = repo_root();
    let agent_dir = root.join("device-agent");
    let third_party_dir = resolve_third_party_root(&root);
    let out_dir = adv_tmp_root().join("host-agent-bin");
    fs::create_dir_all(&out_dir).expect("create host-agent-bin directory under .build_tmp");

    let final_bin = out_dir.join("uniodeck-agent-host-testing");
    let mut sources: Vec<PathBuf> = [
        "device-agent/src/main.c",
        "device-agent/src/daemonize.c",
        "device-agent/src/uds_peercred.c",
        "device-agent/src/proto_mux.c",
        "device-agent/src/proto_control.c",
        "device-agent/src/noise_ik.c",
        "device-agent/src/tofu_store.c",
        "device-agent/src/flight_ring.c",
        "device-agent/src/transport_loop.c",
        "device-agent/src/capability.c",
        "device-agent/src/capture_portable2a.c",
        "device-agent/src/input_portable2a.c",
        "device-agent/src/bridge_2b_client.c",
        "device-agent/src/dev_tap_ingest.c",
        "device-agent/src/privacy_blanker.c",
        "device-agent/src/log_collector.c",
        "device-agent/src/log_stream.c",
        "device-agent/src/telemetry.c",
        "device-agent/src/uitest_bridge.c",
        "protocol/generated/control.pb.c",
    ]
    .iter()
    .map(|rel| root.join(rel))
    .collect();
    sources.extend([
        third_party_dir.join("nanopb/pb_common.c"),
        third_party_dir.join("nanopb/pb_encode.c"),
        third_party_dir.join("nanopb/pb_decode.c"),
        third_party_dir.join("monocypher/monocypher.c"),
    ]);

    for src in &sources {
        assert!(
            src.is_file(),
            "required C11 device-agent source missing: {}",
            src.display()
        );
    }

    // Reuse an already-fresh host binary if newer than all C sources & headers.
    if is_binary_up_to_date(&final_bin, &sources, &agent_dir.join("include")) {
        return final_bin;
    }

    let compiler = std::env::var("CC").unwrap_or_else(|_| "clang".to_owned());
    let pid = std::process::id();
    let nonce = rand::random::<u32>();
    let tmp_bin = out_dir.join(format!("uniodeck-agent-host.tmp.{pid}.{nonce}"));

    let mut cmd = Command::new(&compiler);
    cmd.args([
        "-std=c11",
        "-O2",
        "-DUNIODECK_TESTING=1",
        "-fno-builtin-bcmp",
        "-fstack-protector-strong",
        "-Wall",
        "-Wextra",
        "-Werror",
    ])
    .arg(format!("-I{}", agent_dir.join("include").display()))
    .arg(format!("-I{}", root.join("protocol/generated").display()))
    .arg(format!("-I{}", third_party_dir.join("nanopb").display()))
    .arg(format!(
        "-I{}",
        third_party_dir.join("monocypher").display()
    ))
    .args(&sources)
    .arg("-lpthread")
    .arg("-o")
    .arg(&tmp_bin);

    let output = cmd
        .output()
        .expect("failed to invoke C compiler to build host device-agent");
    assert!(
        output.status.success(),
        "host device-agent C11 compilation failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    fs::rename(&tmp_bin, &final_bin).expect("atomically publish compiled host device-agent binary");
    final_bin
}

fn is_binary_up_to_date(bin: &Path, sources: &[PathBuf], include_dir: &Path) -> bool {
    let Ok(bin_meta) = fs::metadata(bin) else {
        return false;
    };
    if !bin_meta.is_file() {
        return false;
    }
    let Ok(bin_mtime) = bin_meta.modified() else {
        return false;
    };
    for src in sources {
        let Ok(meta) = fs::metadata(src) else {
            return false;
        };
        let Ok(mtime) = meta.modified() else {
            return false;
        };
        if mtime > bin_mtime {
            return false;
        }
    }
    if let Ok(entries) = fs::read_dir(include_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata()
                && let Ok(mtime) = meta.modified()
                && mtime > bin_mtime
            {
                return false;
            }
        }
    }
    true
}

/// Allocates an ephemeral free loopback TCP port on `127.0.0.1`.
#[must_use]
pub fn pick_unused_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener
        .local_addr()
        .expect("query ephemeral local_addr")
        .port()
}

/// Computes lowercase hex SHA-256 of a local file.
#[must_use]
pub fn file_sha256_hex(path: &Path) -> String {
    let mut file = File::open(path).expect("open file for sha256");
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf).expect("read file for sha256");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

/// Returns the modification timestamp of `path`.
#[must_use]
pub fn file_mtime(path: &Path) -> SystemTime {
    fs::metadata(path)
        .expect("read file metadata for mtime")
        .modified()
        .expect("extract mtime from metadata")
}

/// RAII wrapper ensuring spawned background child processes (such as host `device-agent`)
/// are always terminated and reaped even if an assertion fails mid-test.
pub struct ChildProcessGuard {
    child: Option<Child>,
}

impl ChildProcessGuard {
    /// Wraps a spawned [`Child`] process.
    #[must_use]
    pub const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    /// Returns the OS PID of the managed child process.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.child.as_ref().expect("child process still owned").id()
    }

    /// Sends `SIGKILL` to the child process and reaps it immediately.
    pub fn sigkill_and_wait(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("child process still owned");
        let pid = child.id() as libc::pid_t;
        // SAFETY: `pid` belongs to our own live child process spawned in this test.
        let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(rc, 0, "POSIX SIGKILL delivery to child pid {pid} failed");
        child.wait().expect("reap SIGKILLed child process")
    }

    /// Waits up to `timeout` for the child to exit cleanly; kills and reaps it on timeout.
    pub fn wait_exit_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Option<std::process::ExitStatus> {
        let mut child = self.child.take()?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Spawns the host C11 `device-agent` process in `work_dir` with stdout/stderr piped to null.
#[must_use]
pub fn spawn_host_agent(work_dir: &Path, args: &[&str]) -> ChildProcessGuard {
    let bin = ensure_host_device_agent_bin();
    let child = Command::new(bin)
        .current_dir(work_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host C11 device-agent process");
    ChildProcessGuard::new(child)
}
