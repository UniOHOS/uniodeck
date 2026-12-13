//! Strictly non-intrusive, read-only observer for external advisory `flock` lock files via Linux `/proc/locks`.
//!
//! Guarantees:
//! - Opens any configured target lock file with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` solely to read
//!   `(dev, ino)` from `fstat`.
//! - NEVER calls `flock()`, `O_CREAT`, `write`, `unlink`, or `rename` on external lock files so it can
//!   never deadlock against or corrupt an active lock holder.
//! - Parses `/proc/locks` strictly read-only to identify `FLOCK` holder PIDs for that `(major:minor:ino)`.
//! - Fail-Closed on unexpected I/O, symlink, or `/proc/locks` read failures.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Environment variable overriding the external advisory lock file path to probe read-only.
pub const ENV_DEVICE_LOCK_PATH: &str = "UNIODECK_DEVICE_LOCK_PATH";

/// Read-only path to the Linux kernel active file locks procfs table.
const DEFAULT_PROC_LOCKS_PATH: &str = "/proc/locks";

/// Hard upper bound (`2 MiB`) when reading `/proc/locks`.
const MAX_PROC_LOCKS_BYTES: usize = 2 * 1024 * 1024;

/// Structured snapshot produced by read-only inspection of an optional external advisory `flock` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalFlockSnapshot {
    pub configured: bool,
    pub path_exists: bool,
    pub locked: bool,
    pub holder_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ExternalFlockSnapshot {
    /// Snapshot emitted when no external collaborative lock file path is configured.
    #[must_use]
    pub const fn unconfigured() -> Self {
        Self {
            configured: false,
            path_exists: false,
            locked: false,
            holder_pids: Vec::new(),
            error: None,
        }
    }
}

/// Inspects an optional external advisory `flock` file without ever acquiring, creating, or mutating locks.
#[must_use]
pub fn inspect_external_flock(path: Option<&Path>) -> ExternalFlockSnapshot {
    inspect_external_flock_with_proc_locks(path, Path::new(DEFAULT_PROC_LOCKS_PATH))
}

/// Deterministic helper accepting a custom `/proc/locks` source path for offline unit tests.
#[must_use]
pub fn inspect_external_flock_with_proc_locks(
    path: Option<&Path>,
    proc_locks_path: &Path,
) -> ExternalFlockSnapshot {
    let Some(lock_path) = path.filter(|p| !p.as_os_str().is_empty()) else {
        return ExternalFlockSnapshot::unconfigured();
    };

    #[cfg(not(unix))]
    {
        let _ = (lock_path, proc_locks_path);
        return ExternalFlockSnapshot {
            configured: true,
            path_exists: false,
            locked: false,
            holder_pids: Vec::new(),
            error: Some(
                "external flock probe via /proc/locks is only supported on Unix".to_owned(),
            ),
        };
    }

    #[cfg(unix)]
    {
        inspect_unix_flock(lock_path, proc_locks_path)
    }
}

#[cfg(unix)]
fn inspect_unix_flock(lock_path: &Path, proc_locks_path: &Path) -> ExternalFlockSnapshot {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(false)
        .create(false)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return ExternalFlockSnapshot {
                configured: true,
                path_exists: false,
                locked: false,
                holder_pids: Vec::new(),
                error: None,
            };
        }
        Err(err) => {
            let reason = if err.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "refusing symlink external lock path '{}' (O_NOFOLLOW)",
                    lock_path.display()
                )
            } else {
                format!(
                    "failed to open external lock path '{}' read-only: {err}",
                    lock_path.display()
                )
            };
            return ExternalFlockSnapshot {
                configured: true,
                path_exists: true,
                locked: false,
                holder_pids: Vec::new(),
                error: Some(reason),
            };
        }
    };

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            return ExternalFlockSnapshot {
                configured: true,
                path_exists: true,
                locked: false,
                holder_pids: Vec::new(),
                error: Some(format!(
                    "failed to stat external lock path '{}': {err}",
                    lock_path.display()
                )),
            };
        }
    };

    if !meta.is_file() {
        return ExternalFlockSnapshot {
            configured: true,
            path_exists: true,
            locked: false,
            holder_pids: Vec::new(),
            error: Some(format!(
                "external lock path '{}' is not a regular file",
                lock_path.display()
            )),
        };
    }

    let dev = meta.dev();
    let ino = meta.ino();
    // On Linux subvolume filesystems (e.g. Btrfs), `stat().st_dev` reports an anonymous subvolume
    // virtual dev whereas `/proc/locks` reports `inode->i_sb->s_dev`, which matches `mountinfo` column 3
    // indexed by `mnt_id` from `/proc/self/fdinfo/<fd>`.
    let (target_major, target_minor) = resolve_superblock_major_minor(file.as_raw_fd(), dev);
    drop(file);

    let mut proc_opts = OpenOptions::new();
    proc_opts
        .read(true)
        .write(false)
        .create(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut proc_file = match proc_opts.open(proc_locks_path) {
        Ok(f) => f,
        Err(err) => {
            return ExternalFlockSnapshot {
                configured: true,
                path_exists: true,
                locked: false,
                holder_pids: Vec::new(),
                error: Some(format!(
                    "failed to open proc locks table '{}' read-only: {err}",
                    proc_locks_path.display()
                )),
            };
        }
    };

    let mut raw = Vec::with_capacity(4096);
    if let Err(err) = proc_file
        .by_ref()
        .take((MAX_PROC_LOCKS_BYTES + 1) as u64)
        .read_to_end(&mut raw)
    {
        return ExternalFlockSnapshot {
            configured: true,
            path_exists: true,
            locked: false,
            holder_pids: Vec::new(),
            error: Some(format!(
                "failed to read proc locks table '{}': {err}",
                proc_locks_path.display()
            )),
        };
    }
    if raw.len() > MAX_PROC_LOCKS_BYTES {
        return ExternalFlockSnapshot {
            configured: true,
            path_exists: true,
            locked: false,
            holder_pids: Vec::new(),
            error: Some(format!(
                "proc locks table '{}' exceeded {MAX_PROC_LOCKS_BYTES} bytes limit",
                proc_locks_path.display()
            )),
        };
    }

    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(err) => {
            return ExternalFlockSnapshot {
                configured: true,
                path_exists: true,
                locked: false,
                holder_pids: Vec::new(),
                error: Some(format!(
                    "proc locks table '{}' is not valid UTF-8: {err}",
                    proc_locks_path.display()
                )),
            };
        }
    };

    let holder_pids = parse_proc_locks_for_inode(&text, target_major, target_minor, ino);
    ExternalFlockSnapshot {
        configured: true,
        path_exists: true,
        locked: !holder_pids.is_empty(),
        holder_pids,
        error: None,
    }
}

#[cfg(unix)]
fn resolve_superblock_major_minor(raw_fd: std::os::fd::RawFd, fallback_dev: u64) -> (u32, u32) {
    if let Ok(fdinfo) = std::fs::read_to_string(format!("/proc/self/fdinfo/{raw_fd}"))
        && let Some(mnt_id) = parse_fdinfo_mnt_id(&fdinfo)
        && let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo")
        && let Some(maj_min) = parse_mountinfo_sb_dev(&mountinfo, mnt_id)
    {
        return maj_min;
    }
    (dev_major(fallback_dev), dev_minor(fallback_dev))
}

#[cfg(any(unix, test))]
fn parse_fdinfo_mnt_id(fdinfo: &str) -> Option<u64> {
    for line in fdinfo.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:")
            && let Ok(id) = rest.trim().parse::<u64>()
        {
            return Some(id);
        }
    }
    None
}

#[cfg(any(unix, test))]
fn parse_mountinfo_sb_dev(mountinfo: &str, target_mnt_id: u64) -> Option<(u32, u32)> {
    for line in mountinfo.lines() {
        let mut cols = line.split_whitespace();
        let Some(id_str) = cols.next() else {
            continue;
        };
        let Ok(mnt_id) = id_str.parse::<u64>() else {
            continue;
        };
        if mnt_id != target_mnt_id {
            continue;
        }
        let _parent_id = cols.next()?;
        let dev_col = cols.next()?;
        let (maj_s, min_s) = dev_col.split_once(':')?;
        let maj = maj_s.parse::<u32>().ok()?;
        let min = min_s.parse::<u32>().ok()?;
        return Some((maj, min));
    }
    None
}

/// Decodes Linux `dev_t` major device number matching glibc `gnu_dev_major`.
#[must_use]
pub const fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0x0fff) as u32) | (((dev >> 32) as u32) & !0x0fffu32)
}

/// Decodes Linux `dev_t` minor device number matching glibc `gnu_dev_minor`.
#[must_use]
pub const fn dev_minor(dev: u64) -> u32 {
    ((dev & 0x00ff) as u32) | (((dev >> 12) as u32) & !0x00ffu32)
}

/// Parses Linux `/proc/locks` contents and returns sorted unique PIDs holding `FLOCK` on `(major, minor, ino)`.
///
/// Blocked waiter rows containing `"->"` are strictly excluded because they wait on the lock rather than hold it.
#[must_use]
pub fn parse_proc_locks_for_inode(
    proc_locks_text: &str,
    target_major: u32,
    target_minor: u32,
    target_ino: u64,
) -> Vec<u32> {
    let mut pids = BTreeSet::new();
    for line in proc_locks_text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 7 {
            continue;
        }
        // Waiters appear as `<num>: -> FLOCK ...`; ignore blocked waiter rows.
        if parts.contains(&"->") {
            continue;
        }
        if !parts[1].eq_ignore_ascii_case("FLOCK") {
            continue;
        }
        let Ok(pid) = parts[4].parse::<i64>() else {
            continue;
        };
        let Ok(pid_u32) = u32::try_from(pid) else {
            continue;
        };
        if pid_u32 == 0 {
            continue;
        }
        let mut dev_ino = parts[5].split(':');
        let (Some(maj_hex), Some(min_hex), Some(ino_dec), None) = (
            dev_ino.next(),
            dev_ino.next(),
            dev_ino.next(),
            dev_ino.next(),
        ) else {
            continue;
        };
        let Ok(maj) = u32::from_str_radix(maj_hex, 16) else {
            continue;
        };
        let Ok(min) = u32::from_str_radix(min_hex, 16) else {
            continue;
        };
        let Ok(ino) = ino_dec.parse::<u64>() else {
            continue;
        };
        if maj == target_major && min == target_minor && ino == target_ino {
            pids.insert(pid_u32);
        }
    }
    pids.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    #[test]
    fn parses_proc_locks_and_excludes_waiters_and_other_inodes() {
        let sample = "\
1: FLOCK  ADVISORY  WRITE 12345 103:02:987654 0 EOF
2: -> FLOCK  ADVISORY  WRITE 12346 103:02:987654 0 EOF
3: POSIX  ADVISORY  WRITE 22222 103:02:987654 0 EOF
4: FLOCK  ADVISORY  READ  33333 103:02:987654 0 EOF
5: FLOCK  ADVISORY  WRITE 44444 103:02:111111 0 EOF
6: FLOCK  ADVISORY  WRITE -1    103:02:987654 0 EOF
";
        let pids = parse_proc_locks_for_inode(sample, 0x103, 0x02, 987_654);
        assert_eq!(pids, vec![12345, 33333]);

        // Verify mountinfo + fdinfo subvolume superblock resolution matches kernel `/proc/locks`.
        let fdinfo = "pos:\t0\nflags:\t02100000\nmnt_id:\t56\nino:\t173955709\n";
        let mountinfo = "56 42 0:36 /@home /home rw,noatime - btrfs /dev/nvme0n1p2 rw\n";
        assert_eq!(parse_fdinfo_mnt_id(fdinfo), Some(56));
        assert_eq!(parse_mountinfo_sb_dev(mountinfo, 56), Some((0, 36)));
    }

    #[test]
    fn unconfigured_and_missing_lock_files_behave_safely() {
        assert_eq!(
            inspect_external_flock(None),
            ExternalFlockSnapshot::unconfigured()
        );
        let dir = test_state_subdir("flock_missing");
        let missing = dir.path().join("nonexistent.lock");
        let snap = inspect_external_flock(Some(&missing));
        assert!(snap.configured);
        assert!(!snap.path_exists);
        assert!(!snap.locked);
        assert!(snap.holder_pids.is_empty());
        assert!(snap.error.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_lock_path_is_rejected_fail_closed() {
        let dir = test_state_subdir("flock_symlink");
        let real = dir.path().join("real.lock");
        let link = dir.path().join("sym.lock");
        fs::write(&real, "").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let snap = inspect_external_flock(Some(&link));
        assert!(snap.configured);
        assert!(snap.path_exists);
        assert!(!snap.locked);
        assert!(snap.error.as_deref().is_some_and(|e| e.contains("symlink")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_child_process_flock_is_detected_without_acquiring_lock() {
        let dir = test_state_subdir("flock_real_child");
        let lock_file = dir.path().join("device.lock");
        fs::write(&lock_file, b"lock-marker\n").unwrap();

        let py_script = r#"
import fcntl, sys
f = open(sys.argv[1], "r+")
fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
print("LOCKED", flush=True)
sys.stdin.read()
"#;
        let mut child = Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .arg(&lock_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn python3 flock holder");

        let child_pid = child.id();
        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line).expect("read LOCKED line");
        assert_eq!(ready_line.trim(), "LOCKED");

        let snap_locked = inspect_external_flock(Some(&lock_file));
        assert!(snap_locked.configured);
        assert!(snap_locked.path_exists);
        assert!(snap_locked.locked);
        assert!(snap_locked.error.is_none());
        assert!(
            snap_locked.holder_pids.contains(&child_pid),
            "expected child pid {child_pid} in {:?}",
            snap_locked.holder_pids
        );
        // Probing must never modify the lock file bytes.
        assert_eq!(fs::read(&lock_file).unwrap(), b"lock-marker\n");

        // Release by closing child's stdin and waiting for clean exit.
        drop(child.stdin.take());
        let status = child.wait().expect("wait child");
        assert!(status.success());

        let snap_released = inspect_external_flock(Some(&lock_file));
        assert!(snap_released.configured);
        assert!(snap_released.path_exists);
        assert!(!snap_released.locked);
        assert!(snap_released.holder_pids.is_empty());
        assert!(snap_released.error.is_none());
    }
}
