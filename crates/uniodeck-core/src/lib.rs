//! UnioDeck host core domain engine.
//!
//! Zero vendor-specific device identifiers; strictly isolated from hardware adapters.
//!
//! Modules:
//! - [`lease_gate`]: Per-device atomic 4-state `LeaseGate`, dual-role token auth, RAII
//!   `AtomicOpGuard`, drain timeout, human WS disconnect auto-release, and zero-password
//!   `HumanInterventionSummary`.
//! - [`registry_watcher`]: Strictly `O_RDONLY` `ExternalLeaseProvider` watching parent directories
//!   with `200 ms` debounce and Fail-Closed syntax enforcement.
//! - [`log_aggregator`]: Multi-source monotonic `pts_us` ring buffer with `> 4096 B` spill to
//!   `$UNIODECK_STATE_DIR/spills/`.
//! - [`redactor`]: Linear-time (zero ReDoS) 18-category PII + host home path redactor and
//!   35-segment forbidden path guard.
//! - [`forensic_bundler`]: One-click dual-directory forensic bundler (`raw_private/ 0700` +
//!   `redacted_shareable/` + Chinese `SUMMARY.md` + dual `SHA256SUMS` + pure-Rust verifier + LRU
//!   quota cleanup).
//! - [`sqlite_store`]: Multi-device SQLite WAL store with `PRAGMA user_version` migrations and
//!   atomic `VACUUM INTO 'baselines.db.bak.<ver>'` backups.
//! - [`baseline_diff`]: Cross-version regression diff engine (`PASS` / `WARN` / `REGRESSION`).
//! - [`anomaly_logs`]: Pre-run baseline crash `+delta` and dual-phase SELinux AVC delta analyzer.

pub mod anomaly_logs;
pub mod baseline_diff;
pub mod external_flock;
pub mod forensic_bundler;
pub mod lease_gate;
pub mod log_aggregator;
pub mod outcome;
pub mod physical_display_health;
pub mod redactor;
pub mod registry_watcher;
pub mod sqlite_store;

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

pub use anomaly_logs::{
    AdaptiveAvcBaseline, AnomalyLogError, AvcDeltaReport, AvcDenial, AvcPhase1Baseline,
    AvcPhase2Baseline, CrashBaselineSnapshot, CrashDeltaReport, CrashEntry, CrashKind,
    classify_crash_filename, detect_avc_mode, parse_avc_denial_line,
};
pub use baseline_diff::{
    BaselineDiffError, BaselineDiffReport, DEFAULT_REGRESSION_DEGRADATION_PCT,
    DEFAULT_WARN_DEGRADATION_PCT, DiffThresholds, DiffVerdict, MetricDiffEntry, MetricPolarity,
    StageTimingDiff, classify_degradation, compute_baseline_diff, diff_builds,
    diff_builds_with_thresholds, infer_metric_polarity,
};
pub use external_flock::{
    ENV_DEVICE_LOCK_PATH, ExternalFlockSnapshot, dev_major, dev_minor, inspect_external_flock,
    inspect_external_flock_with_proc_locks, parse_proc_locks_for_inode,
};
pub use forensic_bundler::{
    BundleQuotaPolicy, DEFAULT_MAX_BUNDLES, DEFAULT_MAX_BUNDLES_BYTES, ExtraTextArtifact,
    ForensicBundleOutput, ForensicBundleRequest, ForensicBundler, ForensicError, MediaClipArtifact,
    PhysicalOpticalForensicSummary, PrivacyBlankInterval, QuotaCleanupReport, RedactionTimelineDoc,
    Sha256VerifyReport, SubstateTimelineEvent, TelemetryRecord, TimelineClipEntry,
    enforce_bundles_quota, verify_forensic_bundle, verify_sha256sums,
};
pub use lease_gate::{
    AtomicOpGuard, CallerAuth, DEFAULT_DRAIN_TIMEOUT, DEFAULT_HUMAN_WS_TIMEOUT, DrainTimeoutPolicy,
    HumanInterventionSummary, LeaseGate, LeaseGateConfig, LeaseGateError, LeaseGateManager,
    LeaseGateState, LeaseGateStatus, TakeoverOutcome, TokenConfig,
};
pub use log_aggregator::{
    AggregatedLogEntry, DEFAULT_INLINE_LIMIT_BYTES, DEFAULT_RING_CAPACITY, DEFAULT_RING_MAX_BYTES,
    LogAggregator, LogAggregatorError, LogQuery, LogQueryResult, ParsedOhosLogFields,
    parse_ohos_log_fields,
};
pub use physical_display_health::{
    DEFAULT_PHYSICAL_HEALTH_RECOVERY_QUIET_SECS, DEFAULT_PHYSICAL_HEALTH_WINDOW_SECS,
    MAX_PHYSICAL_HEALTH_EVIDENCE, PhysicalDisplayHealthMonitor, PhysicalDisplayHealthSnapshot,
    PhysicalDisplayHealthStatus, PhysicalDisplaySuspectedLayer,
};
pub use redactor::{
    CORE_REDACTION_CATEGORIES, FORBIDDEN_PATH_SEGMENTS, RedactionCategory, RedactionStats,
    RedactionStream, Redactor, RedactorConfig, is_forbidden_path,
};
pub use registry_watcher::{
    DEFAULT_REGISTRY_DEBOUNCE, FileRegistryLeaseProvider, RegistryWatcher, RegistryWatcherError,
    parse_session_registry, read_session_registry_readonly,
};
pub use sqlite_store::{
    AnomalyRecord, DEFAULT_MIGRATIONS, DeviceRecord, ForensicBundleRecord, LATEST_SCHEMA_VERSION,
    MIGRATION_V1_SQL, MetricSampleRecord, MigrationStep, RunRecord, RunStatus, SqliteStore,
    SqliteStoreError, StageTimingRecord, backup_path_for_version,
};
pub use uniodeck_proto::{LogLevel, LogSource};

/// Environment variable overriding the UnioDeck persistent state directory.
pub const ENV_STATE_DIR: &str = "UNIODECK_STATE_DIR";

/// Environment variable overriding the UnioDeck large temporary directory (never `/tmp` or `/dev/shm`).
pub const ENV_TMP_DIR: &str = "UNIODECK_TMP_DIR";

/// Resolves the active UnioDeck state directory from `UNIODECK_STATE_DIR` or
/// `$HOME/.local/state/uniodeck` (never falling back to `/tmp` or `/dev/shm`).
#[must_use]
pub fn resolve_state_dir() -> PathBuf {
    if let Some(val) = std::env::var_os(ENV_STATE_DIR)
        && !val.is_empty()
    {
        return PathBuf::from(val);
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("uniodeck");
    }
    PathBuf::from(".uniodeck_state")
}

/// Resolves the large temporary directory from `UNIODECK_TMP_DIR` or `<state_dir>/tmp`
/// (never `/tmp` or `/dev/shm`).
#[must_use]
pub fn resolve_tmp_dir() -> PathBuf {
    if let Some(val) = std::env::var_os(ENV_TMP_DIR)
        && !val.is_empty()
    {
        return PathBuf::from(val);
    }
    resolve_state_dir().join("tmp")
}

/// Returns `true` when `path` targets a memory-backed temporary directory (`/tmp` or `/dev/shm`),
/// resolving symlinks on the longest existing ancestor and applying lexical normalization (`..`, `.`)
/// to any non-existent trailing path segments.
#[must_use]
pub fn is_forbidden_ram_tmp(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let lex = lexical_normalize(&abs);
    if is_ram_tmp_normalized(&lex) {
        return true;
    }

    let resolved = canonicalize_longest_ancestor_and_normalize(&abs);
    is_ram_tmp_normalized(&resolved)
}

fn is_ram_tmp_normalized(p: &Path) -> bool {
    const FORBIDDEN_ROOTS: &[&str] = &["/tmp", "/dev/shm", "/private/tmp", "/run/shm"];
    FORBIDDEN_ROOTS.iter().any(|root| {
        let r = Path::new(root);
        p == r || p.starts_with(r)
    })
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut rooted = false;
    let mut stack: Vec<OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => stack.push(p.as_os_str().to_os_string()),
            Component::RootDir => rooted = true,
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = stack.last()
                    && last != ".."
                {
                    stack.pop();
                } else if !rooted {
                    stack.push(OsString::from(".."));
                }
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if rooted {
        out.push(Path::new("/"));
    }
    for seg in stack {
        out.push(seg);
    }
    out
}

fn canonicalize_longest_ancestor_and_normalize(abs: &Path) -> PathBuf {
    let comps: Vec<Component<'_>> = abs.components().collect();
    for split in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..split].iter().collect();
        if let Ok(canon) = std::fs::canonicalize(&prefix) {
            let mut combined = canon;
            for comp in &comps[split..] {
                combined.push(comp.as_os_str());
            }
            return lexical_normalize(&combined);
        }
    }
    lexical_normalize(abs)
}

#[cfg(test)]
mod path_guard_tests {
    use super::*;

    #[test]
    fn detects_direct_lexical_and_symlinked_ram_tmp_paths() {
        assert!(is_forbidden_ram_tmp(Path::new("/tmp")));
        assert!(is_forbidden_ram_tmp(Path::new("/tmp/foo/bar")));
        assert!(is_forbidden_ram_tmp(Path::new("/dev/shm")));
        assert!(is_forbidden_ram_tmp(Path::new("/dev/shm/uniodeck")));
        assert!(is_forbidden_ram_tmp(Path::new(
            "/var/nonexistent/../../tmp/sub"
        )));
        assert!(is_forbidden_ram_tmp(Path::new("/tmp/./sub/../other")));

        let dir = test_support::test_state_subdir("ram_tmp_symlink");
        assert!(!is_forbidden_ram_tmp(dir.path()));

        #[cfg(unix)]
        {
            let link_tmp = dir.path().join("sneaky_tmp");
            std::os::unix::fs::symlink("/tmp", &link_tmp).expect("create symlink to /tmp");
            assert!(is_forbidden_ram_tmp(&link_tmp));
            assert!(is_forbidden_ram_tmp(
                &link_tmp.join("nonexistent_sub/file.db")
            ));

            let link_shm = dir.path().join("sneaky_shm");
            std::os::unix::fs::symlink("/dev/shm", &link_shm).expect("create symlink to /dev/shm");
            assert!(is_forbidden_ram_tmp(&link_shm.join("nested/state")));
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::TempDir;

    /// Creates an isolated test directory strictly under `$UNIODECK_STATE_DIR` or the repository's
    /// `.build_tmp/test-core-state`, never touching `/tmp` or `/dev/shm`.
    pub(crate) fn test_state_subdir(prefix: &str) -> TempDir {
        let base = if let Some(val) = std::env::var_os(super::ENV_STATE_DIR)
            && !val.is_empty()
        {
            PathBuf::from(val)
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(".build_tmp")
                .join("test-core-state")
        };
        assert!(
            !super::is_forbidden_ram_tmp(&base),
            "test state base must never be inside /tmp or /dev/shm: {base:?}"
        );
        fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix(&format!("{prefix}_"))
            .tempdir_in(&base)
            .unwrap()
    }
}
