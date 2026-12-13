//! Multi-source monotonic `pts_us` log ring buffer, query engine, and `> 4096 B` disk spiller.
//!
//! All spilled outputs are written exclusively under `$UNIODECK_STATE_DIR/spills/` (never `/tmp`
//! or `/dev/shm`) with restrictive `0700`/`0600` permissions on Unix.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{LogEntry, LogLevel, LogSource};
use uuid::Uuid;

/// Hard inline payload budget (`4096 B`) aligned with `mcp-tools-v1.md`.
pub const DEFAULT_INLINE_LIMIT_BYTES: usize = 4096;

/// Default maximum number of buffered log entries per device ring.
pub const DEFAULT_RING_CAPACITY: usize = 16_384;

/// Default maximum buffered text memory per device ring (`32 MiB`).
pub const DEFAULT_RING_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Errors returned by [`LogAggregator`].
#[derive(Debug, Error)]
pub enum LogAggregatorError {
    #[error("failed to spill query results under '{path}': {source}")]
    SpillIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to serialize log entries: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Single log line indexed by monotonic device `pts_us` and host arrival sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedLogEntry {
    pub seq: u64,
    pub pts_us: u64,
    pub wall_ts_ms: u64,
    pub source: LogSource,
    pub level: LogLevel,
    pub line: String,
}

impl AggregatedLogEntry {
    /// Converts a wire [`LogEntry`] with its frame `pts_us` into an [`AggregatedLogEntry`].
    #[must_use]
    pub fn from_proto(seq: u64, pts_us: u64, entry: LogEntry) -> Self {
        Self {
            seq,
            pts_us,
            wall_ts_ms: entry.wall_ts_ms,
            source: entry.source,
            level: entry.level,
            line: entry.line,
        }
    }

    /// Formats a concise human-readable line for forensic `.log` exports.
    #[must_use]
    pub fn format_plain_line(&self) -> String {
        format!(
            "[pts={}ms wall={}ms {} {}] {}",
            self.pts_us / 1000,
            self.wall_ts_ms,
            self.source.as_str(),
            self.level.as_str(),
            self.line
        )
    }
}

/// Filter parameters for [`LogAggregator::query`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQuery {
    pub sources: Option<Vec<LogSource>>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub since_pts_us: Option<u64>,
    pub until_pts_us: Option<u64>,
    pub min_level: Option<LogLevel>,
    pub keyword: Option<String>,
    pub limit: Option<usize>,
    /// Override for inline JSON byte cap (defaults to [`DEFAULT_INLINE_LIMIT_BYTES`], i.e. 4096 B).
    pub max_inline_bytes: Option<usize>,
}

/// Result returned by [`LogAggregator::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQueryResult {
    /// Total entries matching the query before inline byte capping.
    pub total_matched: usize,
    /// Number of entries returned inline in [`entries`](Self::entries).
    pub count: usize,
    /// Inline log entries bounded within `max_inline_bytes`.
    pub entries: Vec<AggregatedLogEntry>,
    /// Byte size of the inline `entries` JSON representation.
    pub inline_bytes: usize,
    /// `true` when the full result exceeded `max_inline_bytes` and was spilled to disk.
    pub truncated: bool,
    /// Path under `$UNIODECK_STATE_DIR/spills/` containing all matched entries in JSONL format.
    pub spill_path: Option<PathBuf>,
}

#[derive(Debug)]
struct RingInner {
    entries: VecDeque<AggregatedLogEntry>,
    total_line_bytes: usize,
    next_seq: u64,
    highest_pts_us: u64,
    dropped_total: u64,
}

/// Multi-source monotonic `pts_us` ring buffer and query engine.
#[derive(Debug)]
pub struct LogAggregator {
    device_id: String,
    state_dir: PathBuf,
    max_entries: usize,
    max_bytes: usize,
    inner: RwLock<RingInner>,
}

impl LogAggregator {
    /// Creates a new aggregator bound to `device_id` and `state_dir`.
    #[must_use]
    pub fn new(device_id: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        Self::with_limits(
            device_id,
            state_dir,
            DEFAULT_RING_CAPACITY,
            DEFAULT_RING_MAX_BYTES,
        )
    }

    /// Creates a new aggregator with custom entry and byte limits.
    #[must_use]
    pub fn with_limits(
        device_id: impl Into<String>,
        state_dir: impl Into<PathBuf>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        let cap = max_entries.max(1);
        Self {
            device_id: device_id.into(),
            state_dir: state_dir.into(),
            max_entries: cap,
            max_bytes: max_bytes.max(1024),
            inner: RwLock::new(RingInner {
                entries: VecDeque::with_capacity(cap.min(1024)),
                total_line_bytes: 0,
                next_seq: 1,
                highest_pts_us: 0,
                dropped_total: 0,
            }),
        }
    }

    /// Returns the device identifier associated with this aggregator.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Returns the highest observed monotonic `pts_us` (for `resume_from_pts_us` failover replay).
    #[must_use]
    pub fn highest_pts_us(&self) -> u64 {
        self.inner.read().highest_pts_us
    }

    /// Returns the current number of buffered entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// Returns `true` when the ring contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.read().entries.is_empty()
    }

    /// Returns how many oldest entries have been evicted by ring capacity limits.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.inner.read().dropped_total
    }

    /// Inserts a log entry maintaining monotonic `pts_us` order and deduplicating failover replays.
    ///
    /// Returns `Some(seq)` if inserted, or `None` if dropped as an exact duplicate of an existing
    /// entry with identical `(pts_us, source, level, line)`.
    pub fn push(&self, pts_us: u64, entry: LogEntry) -> Option<u64> {
        let mut guard = self.inner.write();

        // Deduplicate exact replay frames (e.g. USB -> Wi-Fi flight ring overlap).
        if guard.entries.iter().rev().take(256).any(|existing| {
            existing.pts_us == pts_us
                && existing.source == entry.source
                && existing.level == entry.level
                && existing.line == entry.line
        }) {
            return None;
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.highest_pts_us = guard.highest_pts_us.max(pts_us);

        let line_bytes = entry.line.len();
        let item = AggregatedLogEntry::from_proto(seq, pts_us, entry);

        let is_in_order = guard
            .entries
            .back()
            .is_none_or(|back| back.pts_us <= item.pts_us);
        if is_in_order {
            guard.entries.push_back(item);
        } else {
            // Insert into monotonic `pts_us` order (stable by `seq`).
            let insert_idx = guard.entries.partition_point(|e| e.pts_us <= item.pts_us);
            guard.entries.insert(insert_idx, item);
        }
        guard.total_line_bytes = guard.total_line_bytes.saturating_add(line_bytes);

        while guard.entries.len() > self.max_entries
            || (guard.entries.len() > 1 && guard.total_line_bytes > self.max_bytes)
        {
            if let Some(evicted) = guard.entries.pop_front() {
                guard.total_line_bytes = guard.total_line_bytes.saturating_sub(evicted.line.len());
                guard.dropped_total = guard.dropped_total.saturating_add(1);
            } else {
                break;
            }
        }

        Some(seq)
    }

    /// Convenience helper to push fields directly without constructing [`LogEntry`].
    pub fn push_line(
        &self,
        pts_us: u64,
        wall_ts_ms: u64,
        source: LogSource,
        level: LogLevel,
        line: impl Into<String>,
    ) -> Option<u64> {
        self.push(pts_us, LogEntry::new(source, level, wall_ts_ms, line))
    }

    /// Returns a monotonic snapshot of all entries within an optional `pts_us` range.
    #[must_use]
    pub fn snapshot_pts_range(
        &self,
        since_pts_us: Option<u64>,
        until_pts_us: Option<u64>,
    ) -> Vec<AggregatedLogEntry> {
        let guard = self.inner.read();
        guard
            .entries
            .iter()
            .filter(|e| since_pts_us.is_none_or(|s| e.pts_us >= s))
            .filter(|e| until_pts_us.is_none_or(|u| e.pts_us <= u))
            .cloned()
            .collect()
    }

    /// Queries buffered logs with filters and automatically spills full matches to
    /// `$UNIODECK_STATE_DIR/spills/` whenever the serialized output exceeds `max_inline_bytes`
    /// (`4096 B` by default).
    pub fn query(&self, q: &LogQuery) -> Result<LogQueryResult, LogAggregatorError> {
        let keyword_lower = q
            .keyword
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let matched: Vec<AggregatedLogEntry> = {
            let guard = self.inner.read();
            let mut out = Vec::new();
            for entry in &guard.entries {
                if let Some(ref srcs) = q.sources
                    && !srcs.is_empty()
                    && !srcs.contains(&entry.source)
                {
                    continue;
                }
                if let Some(since_ms) = q.since_ms
                    && entry.wall_ts_ms < since_ms
                {
                    continue;
                }
                if let Some(until_ms) = q.until_ms
                    && entry.wall_ts_ms > until_ms
                {
                    continue;
                }
                if let Some(since_pts) = q.since_pts_us
                    && entry.pts_us < since_pts
                {
                    continue;
                }
                if let Some(until_pts) = q.until_pts_us
                    && entry.pts_us > until_pts
                {
                    continue;
                }
                if let Some(min_lvl) = q.min_level
                    && entry.level < min_lvl
                {
                    continue;
                }
                if let Some(ref kw) = keyword_lower
                    && !entry.line.to_ascii_lowercase().contains(kw)
                {
                    continue;
                }
                out.push(entry.clone());
            }
            if let Some(limit) = q.limit
                && out.len() > limit
            {
                let start = out.len() - limit;
                out.drain(..start);
            }
            out
        };

        let total_matched = matched.len();
        let inline_cap = q.max_inline_bytes.unwrap_or(DEFAULT_INLINE_LIMIT_BYTES);
        let full_json_len = serde_json::to_vec(&matched)?.len();

        if full_json_len <= inline_cap {
            return Ok(LogQueryResult {
                total_matched,
                count: matched.len(),
                entries: matched,
                inline_bytes: full_json_len,
                truncated: false,
                spill_path: None,
            });
        }

        // Exceeds inline budget -> spill full matched results to `$UNIODECK_STATE_DIR/spills/`.
        let spill_path = self.write_spill_file(&matched)?;

        // Fit as many trailing (most recent) or leading entries as possible inside `inline_cap`.
        let mut inline_entries: Vec<AggregatedLogEntry> = Vec::new();
        let mut running_bytes = 2usize; // "[]"
        for entry in &matched {
            let item_len = serde_json::to_vec(entry)?.len();
            let sep = usize::from(!inline_entries.is_empty());
            if running_bytes + sep + item_len <= inline_cap {
                running_bytes += sep + item_len;
                inline_entries.push(entry.clone());
            } else {
                break;
            }
        }

        // If even the first single entry exceeded `inline_cap`, include a safely truncated preview.
        if inline_entries.is_empty()
            && let Some(first) = matched.first()
            && inline_cap >= 256
        {
            let mut preview = first.clone();
            let budget = inline_cap.saturating_sub(180);
            preview.line = truncate_utf8_with_ellipsis(&preview.line, budget);
            let item_len = serde_json::to_vec(&preview)?.len();
            if item_len + 2 <= inline_cap {
                inline_entries.push(preview);
            }
        }

        let inline_bytes = serde_json::to_vec(&inline_entries)?.len();
        Ok(LogQueryResult {
            total_matched,
            count: inline_entries.len(),
            entries: inline_entries,
            inline_bytes,
            truncated: true,
            spill_path: Some(spill_path),
        })
    }

    fn write_spill_file(
        &self,
        entries: &[AggregatedLogEntry],
    ) -> Result<PathBuf, LogAggregatorError> {
        let spills_dir = self.state_dir.join("spills");
        if crate::is_forbidden_ram_tmp(&spills_dir) {
            return Err(LogAggregatorError::SpillIo {
                path: spills_dir,
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to write spill file into /tmp or /dev/shm",
                ),
            });
        }
        ensure_dir_0700(&spills_dir).map_err(|source| LogAggregatorError::SpillIo {
            path: spills_dir.clone(),
            source,
        })?;

        let safe_dev: String = self
            .device_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe_dev = if safe_dev.is_empty() {
            "device".to_owned()
        } else {
            safe_dev
        };
        let ts = now_epoch_ms();
        let short_id = Uuid::new_v4().simple().to_string();
        let filename = format!("logs_{safe_dev}_{ts}_{}.jsonl", &short_id[..8]);
        let path = spills_dir.join(filename);

        let mut file = create_file_0600(&path).map_err(|source| LogAggregatorError::SpillIo {
            path: path.clone(),
            source,
        })?;
        for entry in entries {
            let line = serde_json::to_string(entry)?;
            file.write_all(line.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .map_err(|source| LogAggregatorError::SpillIo {
                    path: path.clone(),
                    source,
                })?;
        }
        file.flush().map_err(|source| LogAggregatorError::SpillIo {
            path: path.clone(),
            source,
        })?;
        Ok(path)
    }
}

fn truncate_utf8_with_ellipsis(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let keep = max_bytes.saturating_sub(3);
    let mut end = keep.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn ensure_dir_0700(dir: &Path) -> std::io::Result<()> {
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    match builder.create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing symlink or non-directory at '{}'", dir.display()),
                ));
            }
        }
        Err(err) => return Err(err),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn create_file_0600(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // `File::set_permissions` uses `fchmod(fd, ...)` on Unix (never follows symlinks).
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;

    #[test]
    fn maintains_monotonic_pts_order_dedups_and_filters() {
        let dir = test_state_subdir("log_agg_order");
        let agg = LogAggregator::new("dev-01", dir.path());

        assert!(
            agg.push_line(2000, 1002, LogSource::Hilog, LogLevel::Info, "second frame")
                .is_some()
        );
        assert!(
            agg.push_line(
                1000,
                1001,
                LogSource::Kmsg,
                LogLevel::Warn,
                "first kernel warn"
            )
            .is_some()
        );
        // Exact duplicate replay must be deduplicated.
        assert!(
            agg.push_line(
                1000,
                1001,
                LogSource::Kmsg,
                LogLevel::Warn,
                "first kernel warn"
            )
            .is_none()
        );
        assert!(
            agg.push_line(
                3000,
                1003,
                LogSource::Avc,
                LogLevel::Error,
                "avc: denied write"
            )
            .is_some()
        );

        assert_eq!(agg.len(), 3);
        assert_eq!(agg.highest_pts_us(), 3000);

        let all = agg.query(&LogQuery::default()).unwrap();
        assert_eq!(all.count, 3);
        assert!(!all.truncated);
        assert!(all.spill_path.is_none());
        assert_eq!(all.entries[0].pts_us, 1000);
        assert_eq!(all.entries[1].pts_us, 2000);
        assert_eq!(all.entries[2].pts_us, 3000);

        let filtered = agg
            .query(&LogQuery {
                sources: Some(vec![LogSource::Kmsg, LogSource::Avc]),
                since_ms: Some(1001),
                until_ms: Some(1003),
                min_level: Some(LogLevel::Error),
                keyword: Some("DENIED".to_owned()),
                ..LogQuery::default()
            })
            .unwrap();
        assert_eq!(filtered.count, 1);
        assert_eq!(filtered.entries[0].source, LogSource::Avc);
    }

    #[test]
    fn spills_to_state_dir_when_exceeding_4096_bytes() {
        let dir = test_state_subdir("log_agg_spill");
        let agg = LogAggregator::new("dev-spill", dir.path());

        for i in 0..80u64 {
            agg.push_line(
                (i + 1) * 1000,
                1_700_000_000_000 + i,
                LogSource::Hilog,
                LogLevel::Info,
                format!("log entry #{i:03}: payload={}", "x".repeat(80)),
            );
        }

        let res = agg.query(&LogQuery::default()).unwrap();
        assert_eq!(res.total_matched, 80);
        assert!(res.truncated);
        assert!(res.inline_bytes <= DEFAULT_INLINE_LIMIT_BYTES);
        assert!(res.count < 80);

        let spill = res.spill_path.expect("expected spill file path");
        assert!(spill.starts_with(dir.path().join("spills")));
        let content = fs::read_to_string(&spill).unwrap();
        assert_eq!(content.lines().count(), 80);
    }

    #[test]
    fn evicts_oldest_entries_beyond_capacity() {
        let dir = test_state_subdir("log_agg_evict");
        let agg = LogAggregator::with_limits("dev-ring", dir.path(), 5, 64 * 1024);

        for i in 1..=10u64 {
            agg.push_line(
                i * 100,
                i,
                LogSource::Agent,
                LogLevel::Debug,
                format!("m{i}"),
            );
        }
        assert_eq!(agg.len(), 5);
        assert_eq!(agg.dropped_total(), 5);
        let res = agg.query(&LogQuery::default()).unwrap();
        assert_eq!(res.entries.first().unwrap().pts_us, 600);
        assert_eq!(res.entries.last().unwrap().pts_us, 1000);
    }

    #[test]
    fn truncates_oversized_utf8_single_line_safely_and_spills_full_entry() {
        let dir = test_state_subdir("log_agg_utf8_spill");
        let agg = LogAggregator::new("dev-utf8", dir.path());
        let big_zh = "鸿蒙系统图形帧超时诊断".repeat(400); // > 12 KiB multi-byte UTF-8
        agg.push_line(100, 1000, LogSource::Hilog, LogLevel::Error, &big_zh);

        let res = agg.query(&LogQuery::default()).unwrap();
        assert!(res.truncated);
        assert!(res.inline_bytes <= DEFAULT_INLINE_LIMIT_BYTES);
        assert_eq!(res.count, 1);
        assert!(res.entries[0].line.ends_with("..."));
        let spill = res.spill_path.expect("expected spill path");
        let spilled = fs::read_to_string(&spill).unwrap();
        assert!(spilled.contains(&big_zh));
    }
}
