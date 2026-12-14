//! Multi-source monotonic `pts_us` log ring buffer, query engine, and `> 4096 B` disk spiller.
//!
//! All spilled outputs are written exclusively under `$UNIODECK_STATE_DIR/spills/` (never `/tmp`
//! or `/dev/shm`) with restrictive `0700`/`0600` permissions on Unix.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{LogEntry, LogLevel, LogSource};
use uuid::Uuid;

/// Hard inline payload budget (`4096 B`) aligned with `mcp-tools-v1.md`.
pub const DEFAULT_INLINE_LIMIT_BYTES: usize = 4096;

/// Default maximum number of buffered log entries per device ring.
pub const DEFAULT_RING_CAPACITY: usize = 65_536;

/// Default maximum buffered text memory per device ring (`64 MiB`).
pub const DEFAULT_RING_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Maximum compiled regex NFA/DFA size budget (`1 MiB`) preventing memory-bomb patterns.
const REGEX_MAX_SIZE_BYTES: usize = 1024 * 1024;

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

    #[error("invalid regex pattern: {0}")]
    InvalidRegex(String),
}

/// Optional structured metadata extracted from a HarmonyOS HiLog or KMSG line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedOhosLogFields {
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub domain: Option<String>,
    pub tag: Option<String>,
}

/// Pure-Rust structured parser extracting optional `pid`, `tid`, `domain`, and `tag` from
/// HarmonyOS HiLog (`MM-DD HH:MM:SS.mmm PID TID LVL DOMAIN/TAG: ...`) and KMSG/AVC lines.
#[must_use]
pub fn parse_ohos_log_fields(source: LogSource, line: &str) -> ParsedOhosLogFields {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return ParsedOhosLogFields::default();
    }

    // 1. Standard OHOS HiLog / `hilog -t kmsg` header:
    //    `12-10 13:11:32.327  2420  3554 W C05320/HiviewDFX: message`
    //    `2026-12-10 13:11:32.327  2420  3554 E C01406/OHOS::RS/RenderService: msg`
    let mut parts = trimmed.split_whitespace();
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    let dated = first.contains('-')
        && first.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        && second.contains(':')
        && second
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'));
    let (pid_s, tid_s) = if dated {
        (parts.next(), parts.next())
    } else {
        (Some(first), Some(second))
    };
    if let (Some(pid_s), Some(tid_s), Some("D" | "I" | "W" | "E" | "F")) =
        (pid_s, tid_s, parts.next())
        && let (Ok(pid), Ok(tid)) = (pid_s.parse::<u32>(), tid_s.parse::<u32>())
    {
        let mut fields = ParsedOhosLogFields {
            pid: Some(pid),
            tid: Some(tid),
            domain: None,
            tag: None,
        };
        if let Some(dom_tag_tok) = parts.next() {
            let (clean, has_colon) = split_single_colon_prefix(dom_tag_tok);
            if let Some((dom, tag_rest)) = clean.split_once('/') {
                if !dom.is_empty() && dom.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    fields.domain = Some(dom.to_owned());
                }
                let tag_clean = tag_rest.trim_end_matches(':').trim();
                if !tag_clean.is_empty() {
                    fields.tag = Some(tag_clean.to_owned());
                }
            } else if has_colon && !clean.is_empty() {
                fields.tag = Some(clean.to_owned());
            }
        }
        return fields;
    }

    // 2. Raw kernel KMSG / AVC / Pstore fallback without HiLog prefix:
    //    `<3>[  123.456] [pid=1234,cpu0,composer] [DPU-E] underflow`
    //    `[  123.456] dpu_drm: underflow detected`
    //    `audit: type=1400 avc: denied { read } for pid=4321 comm="camera_host"`
    if matches!(source, LogSource::Kmsg | LogSource::Avc | LogSource::Pstore) {
        let mut rest = trimmed;
        // Strip optional `<N>` syslog priority prefix.
        if rest.starts_with('<')
            && let Some(close) = rest.find('>')
            && (2..=4).contains(&close)
            && rest[1..close].bytes().all(|b| b.is_ascii_digit())
        {
            rest = rest[close + 1..].trim_start();
        }
        // Strip optional `[ 123.456789]` monotonic kernel timestamp prefix.
        if rest.starts_with('[')
            && let Some(close) = rest.find(']')
        {
            let inner = rest[1..close].trim();
            if !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b' '))
            {
                rest = rest[close + 1..].trim_start();
            }
        }

        let pid = extract_kv_u32(rest, "pid=");
        let tid = extract_kv_u32(rest, "tid=");
        let tag = extract_kmsg_tag(rest);
        return ParsedOhosLogFields {
            pid,
            tid,
            domain: None,
            tag,
        };
    }

    ParsedOhosLogFields::default()
}

fn split_single_colon_prefix(tok: &str) -> (&str, bool) {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                i += 2;
                continue;
            }
            return (&tok[..i], true);
        }
        i += 1;
    }
    (tok, false)
}

fn extract_kv_u32(s: &str, key: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    let kbytes = key.as_bytes();
    if bytes.len() < kbytes.len() {
        return None;
    }
    for i in 0..=(bytes.len() - kbytes.len()) {
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            continue;
        }
        if bytes[i..i + kbytes.len()].eq_ignore_ascii_case(kbytes) {
            let start = i + kbytes.len();
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(val) = s[start..end].parse::<u32>()
            {
                return Some(val);
            }
        }
    }
    None
}

fn extract_kmsg_tag(rest: &str) -> Option<String> {
    let mut cur = rest.trim_start();
    // Skip `[pid=...,cpu0,...]` metadata block if present.
    if cur.starts_with("[pid=")
        && let Some(close) = cur.find(']')
    {
        cur = cur[close + 1..].trim_start();
    }
    // Bracketed subsystem tag such as `[DPU-E]` or `[cam_isp]`.
    if cur.starts_with('[')
        && let Some(close) = cur.find(']')
    {
        let inner = cur[1..close].trim();
        if !inner.is_empty()
            && inner.len() <= 64
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        {
            return Some(inner.to_owned());
        }
    }
    // Colon-terminated subsystem prefix such as `dpu_drm:` or `binder:` or `audit:`.
    let first = cur.split_whitespace().next()?;
    if let Some(prefix) = first.strip_suffix(':')
        && !prefix.is_empty()
        && prefix.len() <= 64
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Some(prefix.to_owned());
    }
    None
}

pub use uniodeck_proto::ingest_now_us;
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogTiming {
    pub event_seq: u64,
    pub stream_epoch: u64,
    pub boot_epoch: u64,
    pub source_pts_us: u64,
    pub source_clock: String,
    pub ingest_mono_us: u64,
    pub time_quality: String,
}

/// Single log line indexed by monotonic device `pts_us` and host arrival sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedLogEntry {
    #[serde(flatten, default)]
    pub timing: LogTiming,
    pub seq: u64,
    pub pts_us: u64,
    pub wall_ts_ms: u64,
    pub source: LogSource,
    pub level: LogLevel,
    pub line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl AggregatedLogEntry {
    /// Converts a wire [`LogEntry`] with its frame `pts_us` into an [`AggregatedLogEntry`].
    #[must_use]
    pub fn from_proto(seq: u64, pts_us: u64, entry: LogEntry) -> Self {
        let parsed = parse_ohos_log_fields(entry.source, &entry.line);
        Self {
            timing: LogTiming {
                event_seq: seq,
                source_pts_us: pts_us,
                ingest_mono_us: ingest_now_us(),
                source_clock: "legacy".into(),
                time_quality: "unknown".into(),
                ..Default::default()
            },
            seq,
            pts_us,
            wall_ts_ms: entry.wall_ts_ms,
            source: entry.source,
            level: entry.level,
            line: entry.line,
            pid: parsed.pid,
            tid: parsed.tid,
            domain: parsed.domain,
            tag: parsed.tag,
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
    pub before_seq: Option<u64>,
    #[serde(default)]
    pub browse: bool,
    pub sources: Option<Vec<LogSource>>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub since_pts_us: Option<u64>,
    pub until_pts_us: Option<u64>,
    pub min_level: Option<LogLevel>,
    pub keyword: Option<String>,
    /// When `Some(true)`, compile `keyword` as a bounded case-insensitive regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<bool>,
    /// Comma-separated case-insensitive exclusion terms; matching lines are omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    pub exclude_tag: Option<String>,
    /// Case-insensitive substring filter against parsed OHOS `tag`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// Exact numeric filter against parsed OHOS `pid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Case-insensitive substring filter against parsed OHOS `domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub limit: Option<usize>,
    /// Override for inline JSON byte cap (defaults to [`DEFAULT_INLINE_LIMIT_BYTES`], i.e. 4096 B).
    pub max_inline_bytes: Option<usize>,
}

impl LogQuery {
    /// Validates query parameters (notably safe regex compilation when `regex == Some(true)`).
    pub fn validate(&self) -> Result<(), LogAggregatorError> {
        let _ = self.compile_keyword_regex()?;
        Ok(())
    }

    fn compile_keyword_regex(&self) -> Result<Option<regex::Regex>, LogAggregatorError> {
        if self.regex != Some(true) {
            return Ok(None);
        }
        let Some(pat) = self
            .keyword
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        RegexBuilder::new(pat)
            .case_insensitive(true)
            .size_limit(REGEX_MAX_SIZE_BYTES)
            .dfa_size_limit(REGEX_MAX_SIZE_BYTES)
            .build()
            .map(Some)
            .map_err(|e| LogAggregatorError::InvalidRegex(e.to_string()))
    }
}

/// Result returned by [`LogAggregator::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQueryResult {
    #[serde(default)]
    pub limited_count: usize,
    pub next_before_seq: Option<u64>,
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
    entries: VecDeque<Arc<AggregatedLogEntry>>,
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

    /// Live input is ordered by receipt. Never compare producer clocks or fold occurrences.
    pub fn ingest(
        &self,
        source_pts_us: u64,
        entry: LogEntry,
        clock: &str,
        epoch: u64,
        stream: u64,
    ) -> AggregatedLogEntry {
        let mut guard = self.inner.write();
        let seq = guard.next_seq;
        guard.next_seq += 1;
        let mut item = AggregatedLogEntry::from_proto(seq, source_pts_us, entry);
        item.timing.source_clock = clock.to_owned();
        item.timing.boot_epoch = epoch;
        item.timing.stream_epoch = stream;
        item.timing.time_quality = "received".into();
        item.pts_us = item.timing.ingest_mono_us;
        guard.highest_pts_us = guard.highest_pts_us.max(item.pts_us);
        guard.total_line_bytes += item.line.len();
        guard.entries.push_back(Arc::new(item.clone()));
        self.trim(&mut guard);
        item
    }

    pub fn snapshot_window(&self, start: u64, end: u64) -> Vec<AggregatedLogEntry> {
        self.inner
            .read()
            .entries
            .iter()
            .filter(|e| {
                e.source != LogSource::Pstore && (start..=end).contains(&e.timing.ingest_mono_us)
            })
            .map(|e| e.as_ref().clone())
            .collect()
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
            guard.entries.push_back(Arc::new(item));
        } else {
            // Insert into monotonic `pts_us` order (stable by `seq`).
            let insert_idx = guard.entries.partition_point(|e| e.pts_us <= item.pts_us);
            guard.entries.insert(insert_idx, Arc::new(item));
        }
        guard.total_line_bytes = guard.total_line_bytes.saturating_add(line_bytes);

        self.trim(&mut guard);
        Some(seq)
    }

    fn trim(&self, guard: &mut RingInner) {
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
            .map(|e| e.as_ref().clone())
            .collect()
    }

    /// Queries buffered logs with filters and automatically spills full matches to
    /// `$UNIODECK_STATE_DIR/spills/` whenever the serialized output exceeds `max_inline_bytes`
    /// (`4096 B` by default).
    pub fn query(&self, q: &LogQuery) -> Result<LogQueryResult, LogAggregatorError> {
        let keyword_regex = q.compile_keyword_regex()?;
        let keyword_lower = if keyword_regex.is_some() {
            None
        } else {
            q.keyword
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        };
        let excluded_tags: Vec<_> = q
            .exclude_tag
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let exclude_terms: Vec<String> = q
            .exclude
            .as_deref()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default();
        let tag_filter = q
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let domain_filter = q
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let snapshot: Vec<_> = self.inner.read().entries.iter().cloned().collect();
        let mut matches = Vec::new();
        for entry in snapshot {
            if q.before_seq.is_some_and(|before| entry.seq >= before) {
                continue;
            }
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
            if let Some(want_pid) = q.pid
                && entry.pid != Some(want_pid)
            {
                continue;
            }
            if let Some(ref want_tag) = tag_filter
                && !entry
                    .tag
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains(want_tag))
            {
                continue;
            }
            if let Some(ref want_dom) = domain_filter
                && !entry
                    .domain
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(want_dom))
            {
                continue;
            }
            if let Some(ref re) = keyword_regex {
                if !re.is_match(&entry.line) {
                    continue;
                }
            } else if let Some(ref kw) = keyword_lower
                && !entry.line.to_ascii_lowercase().contains(kw)
            {
                continue;
            }
            if !excluded_tags.is_empty()
                && entry.tag.as_ref().is_some_and(|tag| {
                    let tag = tag.to_lowercase();
                    excluded_tags.iter().any(|t| tag.contains(t))
                })
            {
                continue;
            }
            if !exclude_terms.is_empty() {
                let lower = entry.line.to_ascii_lowercase();
                if exclude_terms.iter().any(|term| lower.contains(term)) {
                    continue;
                }
            }
            matches.push(entry);
        }
        if q.browse {
            matches.sort_unstable_by_key(|e| e.seq);
        }
        let total_matched = matches.len();
        let limited_count = total_matched.min(q.limit.unwrap_or(usize::MAX));
        let inline_cap = q.max_inline_bytes.unwrap_or(DEFAULT_INLINE_LIMIT_BYTES);
        if q.browse {
            let mut entries = Vec::new();
            let mut inline_bytes = 2;
            for item in matches.iter().rev().take(limited_count) {
                let size =
                    serde_json::to_vec(item.as_ref())?.len() + usize::from(!entries.is_empty());
                if inline_bytes + size > inline_cap {
                    break;
                }
                inline_bytes += size;
                entries.push(item.as_ref().clone());
            }
            entries.reverse();
            let truncated = entries.len() < total_matched;
            let next_before_seq = entries.first().filter(|_| truncated).map(|e| e.seq);
            return Ok(LogQueryResult {
                total_matched,
                limited_count,
                next_before_seq,
                count: entries.len(),
                entries,
                inline_bytes,
                truncated,
                spill_path: None,
            });
        }
        let matched: Vec<_> = matches
            .into_iter()
            .skip(total_matched - limited_count)
            .map(|item| item.as_ref().clone())
            .collect();
        let full_json_len = serde_json::to_vec(&matched)?.len();

        if full_json_len <= inline_cap {
            return Ok(LogQueryResult {
                total_matched,
                limited_count,
                next_before_seq: None,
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
            let line = std::mem::take(&mut preview.line);
            let budget = inline_cap.saturating_sub(serde_json::to_vec(&preview)?.len() + 2);
            preview.line = truncate_utf8_with_ellipsis(&line, budget);
            let item_len = serde_json::to_vec(&preview)?.len();
            if item_len + 2 <= inline_cap {
                inline_entries.push(preview);
            }
        }

        let inline_bytes = serde_json::to_vec(&inline_entries)?.len();
        Ok(LogQueryResult {
            total_matched,
            limited_count,
            next_before_seq: None,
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

    #[test]
    fn parses_structured_ohos_hilog_and_kmsg_fields_and_filters_accurately() {
        assert_eq!(DEFAULT_RING_CAPACITY, 65_536);
        assert_eq!(DEFAULT_RING_MAX_BYTES, 64 * 1024 * 1024);

        let f_hilog = parse_ohos_log_fields(
            LogSource::Hilog,
            "12-10 13:11:32.327  2420  3554 W C05320/HiviewDFX: dump started",
        );
        assert_eq!(f_hilog.pid, Some(2420));
        assert_eq!(f_hilog.tid, Some(3554));
        assert_eq!(f_hilog.domain.as_deref(), Some("C05320"));
        assert_eq!(f_hilog.tag.as_deref(), Some("HiviewDFX"));

        let f_nested = parse_ohos_log_fields(
            LogSource::Hilog,
            "2026-12-10 13:11:32.327  1124  1190 E C01406/OHOS::RS/RenderService: vsync drop",
        );
        assert_eq!(f_nested.pid, Some(1124));
        assert_eq!(f_nested.tid, Some(1190));
        assert_eq!(f_nested.domain.as_deref(), Some("C01406"));
        assert_eq!(f_nested.tag.as_deref(), Some("OHOS::RS/RenderService"));

        let f_nospace = parse_ohos_log_fields(
            LogSource::Hilog,
            "12-10 13:11:32.327  2420  3554 E C01510/Binder:err=-1",
        );
        assert_eq!(f_nospace.domain.as_deref(), Some("C01510"));
        assert_eq!(f_nospace.tag.as_deref(), Some("Binder"));

        let f_nested_nospace = parse_ohos_log_fields(
            LogSource::Hilog,
            "12-10 13:11:32.327  1124  1190 E C01406/OHOS::RS/RenderService:vsync_drop",
        );
        assert_eq!(f_nested_nospace.domain.as_deref(), Some("C01406"));
        assert_eq!(
            f_nested_nospace.tag.as_deref(),
            Some("OHOS::RS/RenderService")
        );

        let f_tag_only_nospace = parse_ohos_log_fields(
            LogSource::Hilog,
            "12-10 13:11:32.327  1124  1190 W MyTag:compact_payload",
        );
        assert_eq!(f_tag_only_nospace.domain, None);
        assert_eq!(f_tag_only_nospace.tag.as_deref(), Some("MyTag"));

        let f_kmsg = parse_ohos_log_fields(
            LogSource::Kmsg,
            "<3>[  123.456] [pid=4321,cpu0,composer] [DPU-E] underflow detected",
        );
        assert_eq!(f_kmsg.pid, Some(4321));
        assert_eq!(f_kmsg.domain, None);
        assert_eq!(f_kmsg.tag.as_deref(), Some("DPU-E"));

        let f_avc = parse_ohos_log_fields(
            LogSource::Avc,
            "audit: type=1400 avc: denied { read } for pid=7777 comm=\"camera_host\"",
        );
        assert_eq!(f_avc.pid, Some(7777));
        assert_eq!(f_avc.tag.as_deref(), Some("audit"));

        let f_plain = parse_ohos_log_fields(LogSource::Agent, "plain agent message");
        assert_eq!(f_plain, ParsedOhosLogFields::default());

        let dir = test_state_subdir("log_agg_structured_query");
        let agg = LogAggregator::new("dev-struct", dir.path());
        agg.push_line(
            1000,
            1001,
            LogSource::Hilog,
            LogLevel::Warn,
            "12-10 13:11:32.327  2420  3554 W C05320/HiviewDFX: heartbeat ok",
        );
        agg.push_line(
            2000,
            1002,
            LogSource::Hilog,
            LogLevel::Error,
            "12-10 13:11:33.001  2420  3555 E C05320/HiviewDFX: fault_code=ERR_404",
        );
        agg.push_line(
            3000,
            1003,
            LogSource::Hilog,
            LogLevel::Error,
            "12-10 13:11:34.001  1124  1190 E C01406/RenderService: fence timeout ERR_503",
        );
        agg.push_line(
            4000,
            1004,
            LogSource::Agent,
            LogLevel::Info,
            "plain unstructured status",
        );

        // Verify skip_serializing_if backward compatibility on unstructured entries.
        let plain_res = agg
            .query(&LogQuery {
                sources: Some(vec![LogSource::Agent]),
                ..LogQuery::default()
            })
            .unwrap();
        let plain_json = serde_json::to_value(&plain_res.entries[0]).unwrap();
        assert!(plain_json.get("pid").is_none());
        assert!(plain_json.get("tid").is_none());
        assert!(plain_json.get("domain").is_none());
        assert!(plain_json.get("tag").is_none());

        // Regex + multi-exclude + pid + domain + tag filter.
        let res = agg
            .query(&LogQuery {
                keyword: Some("ERR_(404|503)".to_owned()),
                regex: Some(true),
                exclude: Some("heartbeat, fence timeout".to_owned()),
                pid: Some(2420),
                domain: Some("C05320".to_owned()),
                tag: Some("hiview".to_owned()),
                ..LogQuery::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, 1);
        assert_eq!(res.entries[0].pid, Some(2420));
        assert_eq!(res.entries[0].tid, Some(3555));
        assert_eq!(res.entries[0].domain.as_deref(), Some("C05320"));
        assert_eq!(res.entries[0].tag.as_deref(), Some("HiviewDFX"));

        // Invalid regex must return LogAggregatorError::InvalidRegex.
        let bad_re = agg.query(&LogQuery {
            keyword: Some("[unclosed(".to_owned()),
            regex: Some(true),
            ..LogQuery::default()
        });
        assert!(matches!(bad_re, Err(LogAggregatorError::InvalidRegex(_))));
    }
}

#[test]
fn live_clock_and_occurrence_isolation() {
    let agg = LogAggregator::with_limits("demo", ".", 200, 1_000_000);
    for n in 0..201 {
        agg.ingest(
            if n % 2 == 0 {
                30_000_000
            } else {
                1_800_000_000_000_000
            },
            LogEntry::new(LogSource::Hilog, LogLevel::Info, 10, "same"),
            "device_mono",
            1,
            1,
        );
    }
    let end = ingest_now_us();
    let rows = agg.snapshot_window(0, end);
    assert_eq!(rows.len(), 200);
    assert_eq!(rows[0].seq, 2);
    assert_eq!(rows[199].seq, 201);
    assert!(agg.snapshot_window(end + 1, end + 100).is_empty());
}

#[test]
fn browse_pages_return_newest_without_writing_archives() {
    let agg = LogAggregator::new("fixture", ".");
    for i in 0..500 {
        agg.push_line(
            i,
            0,
            LogSource::Hilog,
            LogLevel::Info,
            format!("2420 3000 I C01000/Test: {}", "x".repeat(800)),
        );
    }
    let mut q = LogQuery {
        browse: true,
        limit: Some(250),
        pid: Some(2420),
        tag: Some("test".into()),
        ..Default::default()
    };
    let mut upper = 501;
    loop {
        let page = agg.query(&q).unwrap();
        assert_eq!(page.total_matched as u64, upper - 1);
        assert_eq!(page.entries.last().unwrap().seq, upper - 1);
        assert!(page.spill_path.is_none());
        if !page.truncated {
            assert_eq!(page.entries[0].seq, 1);
            break;
        }
        upper = page.next_before_seq.unwrap();
        q.before_seq = Some(upper);
    }
}
