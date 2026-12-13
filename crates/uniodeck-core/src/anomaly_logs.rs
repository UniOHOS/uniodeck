//! Crash `+delta` detector and auto-adaptive dual-phase SELinux AVC delta analyzer.
//!
//! - Captures a pre-run baseline snapshot of crash files so regression verdicts count strictly
//!   newly introduced crashes (`+delta`), never pre-existing artifacts.
//! - Automatically adapts between:
//!   - **SELinux Phase 1 (`AvcMode::Phase1Ledger`)**: Permissive mode JSONL audit ledger delta
//!     (supports append-only growth and graceful rotation recovery).
//!   - **SELinux Phase 2 (`AvcMode::Phase2Enforcing`)**: Enforcing mode incremental `dmesg`/`hilog`
//!     `avc: denied` parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uniodeck_proto::AvcMode;

use crate::log_aggregator::AggregatedLogEntry;

/// Errors returned by [`anomaly_logs`](self) snapshot/parsing routines.
#[derive(Debug, Error)]
pub enum AnomalyLogError {
    #[error("I/O error reading anomaly source '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Classification of device crash artifacts under faultlogger / pstore directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashKind {
    CppCrash,
    JsCrash,
    AppFreeze,
    SysFreeze,
    KernelPanic,
    Other,
}

/// Metadata for a single observed crash artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashEntry {
    pub filename: String,
    pub kind: CrashKind,
    pub process: Option<String>,
    pub size_bytes: u64,
    pub mtime_ms: Option<u64>,
}

impl CrashEntry {
    /// Classifies a filename into a [`CrashEntry`].
    #[must_use]
    pub fn from_filename(
        filename: impl Into<String>,
        size_bytes: u64,
        mtime_ms: Option<u64>,
    ) -> Self {
        let filename = filename.into();
        let (kind, process) = classify_crash_filename(&filename);
        Self {
            filename,
            kind,
            process,
            size_bytes,
            mtime_ms,
        }
    }
}

/// Pre-run or post-run snapshot of crash files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashBaselineSnapshot {
    pub entries: BTreeMap<String, CrashEntry>,
}

impl CrashBaselineSnapshot {
    /// Builds a snapshot from an iterator of crash filenames (e.g. from remote `ls`).
    #[must_use]
    pub fn from_filenames<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut entries = BTreeMap::new();
        for name in names {
            let s = name.into();
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry = CrashEntry::from_filename(trimmed.to_owned(), 0, None);
            entries.insert(entry.filename.clone(), entry);
        }
        Self { entries }
    }

    /// Snapshots all regular files inside `dir` strictly read-only.
    pub fn from_dir(dir: &Path) -> Result<Self, AnomalyLogError> {
        let mut entries = BTreeMap::new();
        let read_dir = fs::read_dir(dir).map_err(|source| AnomalyLogError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        for item in read_dir {
            let dir_entry = item.map_err(|source| AnomalyLogError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let meta = match dir_entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !meta.is_file() {
                continue;
            }
            let fname = dir_entry.file_name().to_string_lossy().into_owned();
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let entry = CrashEntry::from_filename(fname.clone(), meta.len(), mtime_ms);
            entries.insert(fname, entry);
        }
        Ok(Self { entries })
    }

    /// Returns total crash files in this snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero crash files were captured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Computes strict `+delta` new crashes introduced between `self` (baseline) and `after`.
    #[must_use]
    pub fn diff_against(&self, after: &CrashBaselineSnapshot) -> CrashDeltaReport {
        let mut new_crashes = Vec::new();
        let mut by_kind: BTreeMap<CrashKind, usize> = BTreeMap::new();

        for (fname, entry) in &after.entries {
            if !self.entries.contains_key(fname) {
                *by_kind.entry(entry.kind).or_insert(0) += 1;
                new_crashes.push(entry.clone());
            }
        }

        CrashDeltaReport {
            baseline_count: self.entries.len(),
            after_count: after.entries.len(),
            delta: new_crashes.len(),
            new_crashes,
            by_kind,
        }
    }
}

/// Strict `+delta` crash comparison report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashDeltaReport {
    pub baseline_count: usize,
    pub after_count: usize,
    pub delta: usize,
    pub new_crashes: Vec<CrashEntry>,
    pub by_kind: BTreeMap<CrashKind, usize>,
}

/// Classifies a faultlogger/pstore filename into `(CrashKind, Option<process_name>)`.
#[must_use]
pub fn classify_crash_filename(filename: &str) -> (CrashKind, Option<String>) {
    let lower = filename.to_ascii_lowercase();
    let kind = if lower.starts_with("cppcrash-") {
        CrashKind::CppCrash
    } else if lower.starts_with("jscrash-") {
        CrashKind::JsCrash
    } else if lower.starts_with("appfreeze-") {
        CrashKind::AppFreeze
    } else if lower.starts_with("sysfreeze-") {
        CrashKind::SysFreeze
    } else if lower.contains("ramoops") || lower.contains("panic") || lower.starts_with("kpanic") {
        CrashKind::KernelPanic
    } else {
        CrashKind::Other
    };

    // Standard OHOS format: `<kind>-<process_name>-<uid>-<timestamp>`
    let process = if matches!(
        kind,
        CrashKind::CppCrash | CrashKind::JsCrash | CrashKind::AppFreeze | CrashKind::SysFreeze
    ) {
        let parts: Vec<&str> = filename.split('-').collect();
        if parts.len() >= 2 && !parts[1].is_empty() {
            Some(parts[1].to_owned())
        } else {
            None
        }
    } else {
        None
    };

    (kind, process)
}

/// Detects the active SELinux AVC collection mode from `getenforce` output and Phase 1 ledger
/// availability.
#[must_use]
pub fn detect_avc_mode(getenforce_output: &str, phase1_ledger_exists: bool) -> AvcMode {
    let norm = getenforce_output.trim().to_ascii_lowercase();
    if norm == "enforcing" || norm == "1" {
        AvcMode::Phase2Enforcing
    } else if norm == "permissive" || norm == "0" || phase1_ledger_exists {
        AvcMode::Phase1Ledger
    } else {
        AvcMode::Phase2Enforcing
    }
}

/// Structured SELinux `avc: denied` event.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AvcDenial {
    pub permissions: Vec<String>,
    pub comm: Option<String>,
    pub scontext: String,
    pub tcontext: String,
    pub tclass: String,
    pub permissive: Option<bool>,
    pub raw_line: String,
}

impl AvcDenial {
    /// Returns a canonical deduplication signature `(scontext, tcontext, tclass, perms)`.
    #[must_use]
    pub fn signature(&self) -> String {
        let perms = self.permissions.join(" ");
        format!(
            "{} -> {} : {} {{ {} }}",
            self.scontext, self.tcontext, self.tclass, perms
        )
    }
}

/// Pre-run baseline for SELinux Phase 1 JSONL audit ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcPhase1Baseline {
    pub file_len_bytes: u64,
    pub line_count: usize,
    pub seen_line_hashes: BTreeSet<String>,
}

impl AvcPhase1Baseline {
    /// Builds a Phase 1 baseline from ledger text already read in memory.
    #[must_use]
    pub fn from_jsonl(content: &str) -> Self {
        let mut seen = BTreeSet::new();
        let mut count = 0usize;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            count += 1;
            seen.insert(sha256_short(trimmed.as_bytes()));
        }
        Self {
            file_len_bytes: content.len() as u64,
            line_count: count,
            seen_line_hashes: seen,
        }
    }

    /// Builds a Phase 1 baseline from a JSONL file opened strictly read-only.
    pub fn from_file(path: &Path) -> Result<Self, AnomalyLogError> {
        let text = read_file_readonly(path)?;
        Ok(Self::from_jsonl(&text))
    }

    /// Computes strict `+delta` new AVC entries from updated JSONL ledger content.
    #[must_use]
    pub fn diff_jsonl(&self, after_content: &str) -> AvcDeltaReport {
        let non_empty: Vec<&str> = after_content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let after_count = non_empty.len();

        let new_lines: Vec<&str> = if (after_content.len() as u64) >= self.file_len_bytes
            && after_count >= self.line_count
        {
            // Fast append path: take strictly lines appended after `self.line_count`.
            non_empty[self.line_count..].to_vec()
        } else {
            // File rotated or truncated: fall back to content-hash exclusion against baseline.
            non_empty
                .into_iter()
                .filter(|line| {
                    !self
                        .seen_line_hashes
                        .contains(&sha256_short(line.as_bytes()))
                })
                .collect()
        };

        let mut new_denials = Vec::new();
        let mut unique_signatures: BTreeMap<String, usize> = BTreeMap::new();
        for line in new_lines {
            if let Some(denial) = parse_phase1_jsonl_line(line) {
                *unique_signatures.entry(denial.signature()).or_insert(0) += 1;
                new_denials.push(denial);
            }
        }

        AvcDeltaReport {
            mode: AvcMode::Phase1Ledger,
            baseline_count: self.line_count,
            after_count,
            delta: new_denials.len(),
            new_denials,
            unique_signatures,
        }
    }
}

/// Pre-run baseline for SELinux Phase 2 (`dmesg`/`hilog` `avc: denied` stream).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcPhase2Baseline {
    pub baseline_avc_count: usize,
    pub seen_line_hashes: BTreeSet<String>,
}

impl AvcPhase2Baseline {
    /// Captures all pre-existing `avc: denied` lines from raw log lines.
    #[must_use]
    pub fn from_lines<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut seen = BTreeSet::new();
        let mut count = 0usize;
        for line in lines {
            let s = line.as_ref();
            if parse_avc_denial_line(s).is_some() {
                count += 1;
                seen.insert(sha256_short(s.trim().as_bytes()));
            }
        }
        Self {
            baseline_avc_count: count,
            seen_line_hashes: seen,
        }
    }

    /// Captures baseline from [`AggregatedLogEntry`] slices.
    #[must_use]
    pub fn from_aggregated_entries(entries: &[AggregatedLogEntry]) -> Self {
        Self::from_lines(entries.iter().map(|e| e.line.as_str()))
    }

    /// Computes strict `+delta` new `avc: denied` denials from post-run log lines.
    #[must_use]
    pub fn diff_lines<I, S>(&self, after_lines: I) -> AvcDeltaReport
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut after_count = 0usize;
        let mut new_denials = Vec::new();
        let mut unique_signatures: BTreeMap<String, usize> = BTreeMap::new();

        for line in after_lines {
            let s = line.as_ref();
            if let Some(denial) = parse_avc_denial_line(s) {
                after_count += 1;
                let h = sha256_short(s.trim().as_bytes());
                if !self.seen_line_hashes.contains(&h) {
                    *unique_signatures.entry(denial.signature()).or_insert(0) += 1;
                    new_denials.push(denial);
                }
            }
        }

        AvcDeltaReport {
            mode: AvcMode::Phase2Enforcing,
            baseline_count: self.baseline_avc_count,
            after_count,
            delta: new_denials.len(),
            new_denials,
            unique_signatures,
        }
    }

    /// Computes strict `+delta` new denials from [`AggregatedLogEntry`] slices.
    #[must_use]
    pub fn diff_aggregated_entries(&self, entries: &[AggregatedLogEntry]) -> AvcDeltaReport {
        self.diff_lines(entries.iter().map(|e| e.line.as_str()))
    }
}

/// Unified auto-adaptive SELinux AVC delta report (Phase 1 or Phase 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcDeltaReport {
    pub mode: AvcMode,
    pub baseline_count: usize,
    pub after_count: usize,
    pub delta: usize,
    pub new_denials: Vec<AvcDenial>,
    pub unique_signatures: BTreeMap<String, usize>,
}

impl Default for AvcDeltaReport {
    fn default() -> Self {
        Self {
            mode: AvcMode::Unspecified,
            baseline_count: 0,
            after_count: 0,
            delta: 0,
            new_denials: Vec::new(),
            unique_signatures: BTreeMap::new(),
        }
    }
}

/// Unified dual-phase baseline holder that dispatches automatically based on detected [`AvcMode`].
#[derive(Debug, Clone)]
pub enum AdaptiveAvcBaseline {
    Phase1(AvcPhase1Baseline),
    Phase2(AvcPhase2Baseline),
}

impl AdaptiveAvcBaseline {
    /// Creates an adaptive baseline from `getenforce` output plus either Phase 1 JSONL ledger or
    /// Phase 2 `dmesg`/`hilog` lines.
    #[must_use]
    pub fn capture(
        getenforce_output: &str,
        phase1_jsonl: Option<&str>,
        phase2_lines: &[&str],
    ) -> Self {
        match detect_avc_mode(getenforce_output, phase1_jsonl.is_some()) {
            AvcMode::Phase1Ledger => {
                let text = phase1_jsonl.unwrap_or("");
                Self::Phase1(AvcPhase1Baseline::from_jsonl(text))
            }
            AvcMode::Phase2Enforcing | AvcMode::Unspecified => {
                Self::Phase2(AvcPhase2Baseline::from_lines(phase2_lines.iter().copied()))
            }
        }
    }

    /// Returns the active [`AvcMode`].
    #[must_use]
    pub const fn mode(&self) -> AvcMode {
        match self {
            Self::Phase1(_) => AvcMode::Phase1Ledger,
            Self::Phase2(_) => AvcMode::Phase2Enforcing,
        }
    }

    /// Computes the incremental AVC delta against post-run inputs.
    #[must_use]
    pub fn compute_delta(
        &self,
        phase1_jsonl_after: Option<&str>,
        phase2_lines_after: &[&str],
    ) -> AvcDeltaReport {
        match self {
            Self::Phase1(base) => base.diff_jsonl(phase1_jsonl_after.unwrap_or("")),
            Self::Phase2(base) => base.diff_lines(phase2_lines_after.iter().copied()),
        }
    }
}

/// Parses a standard kernel/hilog `avc: denied` line into a structured [`AvcDenial`].
#[must_use]
pub fn parse_avc_denial_line(line: &str) -> Option<AvcDenial> {
    if !line.contains("avc:") || !line.contains("denied") {
        return None;
    }

    let perms_re = Regex::new(r"avc:\s+denied\s+\{\s*([^}]+)\s*\}").ok()?;
    let perms_str = perms_re.captures(line)?.get(1)?.as_str();
    let permissions: Vec<String> = perms_str.split_whitespace().map(str::to_owned).collect();
    if permissions.is_empty() {
        return None;
    }

    let comm = Regex::new(r#"comm="([^"]+)""#)
        .ok()
        .and_then(|re| re.captures(line))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned());

    let scontext = extract_kv_token(line, "scontext=")?;
    let tcontext = extract_kv_token(line, "tcontext=")?;
    let tclass = extract_kv_token(line, "tclass=")?;
    let permissive = extract_kv_token(line, "permissive=").and_then(|v| match v.as_str() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    });

    Some(AvcDenial {
        permissions,
        comm,
        scontext,
        tcontext,
        tclass,
        permissive,
        raw_line: line.trim().to_owned(),
    })
}

fn parse_phase1_jsonl_line(line: &str) -> Option<AvcDenial> {
    let val: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return parse_avc_denial_line(line),
    };
    let obj = val.as_object()?;

    // If the JSON object embeds a raw audit line, parse it directly when structured fields are absent.
    let raw_embedded = obj
        .get("raw")
        .or_else(|| obj.get("line"))
        .or_else(|| obj.get("message"))
        .and_then(serde_json::Value::as_str);

    let scontext = obj
        .get("scontext")
        .or_else(|| obj.get("sctx"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let tcontext = obj
        .get("tcontext")
        .or_else(|| obj.get("tctx"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let tclass = obj
        .get("tclass")
        .or_else(|| obj.get("class"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    if let (Some(scontext), Some(tcontext), Some(tclass)) = (scontext, tcontext, tclass) {
        let permissions: Vec<String> = if let Some(arr) = obj
            .get("permissions")
            .or_else(|| obj.get("perms"))
            .and_then(serde_json::Value::as_array)
        {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        } else if let Some(p) = obj
            .get("perm")
            .or_else(|| obj.get("perms"))
            .or_else(|| obj.get("permissions"))
            .and_then(serde_json::Value::as_str)
        {
            p.split_whitespace().map(str::to_owned).collect()
        } else {
            vec!["unknown".to_owned()]
        };
        let comm = obj
            .get("comm")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let permissive = obj
            .get("permissive")
            .and_then(|v| v.as_bool().or_else(|| v.as_u64().map(|n| n != 0)));
        return Some(AvcDenial {
            permissions,
            comm,
            scontext,
            tcontext,
            tclass,
            permissive,
            raw_line: raw_embedded.unwrap_or(line).to_owned(),
        });
    }

    raw_embedded.and_then(parse_avc_denial_line)
}

fn extract_kv_token(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    let tok = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')'))
        .next()?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_owned())
    }
}

fn sha256_short(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(&digest[..16])
}

fn read_file_readonly(path: &Path) -> Result<String, AnomalyLogError> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(false)
        .open(path)
        .map_err(|source| AnomalyLogError::Io {
            path: path.display().to_string(),
            source,
        })?;
    let mut s = String::new();
    f.read_to_string(&mut s)
        .map_err(|source| AnomalyLogError::Io {
            path: path.display().to_string(),
            source,
        })?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;

    #[test]
    fn crash_delta_counts_only_new_files() {
        let dir = test_state_subdir("crash_delta");
        fs::write(
            dir.path().join("cppcrash-old_proc-1000-20261209010101"),
            "old",
        )
        .unwrap();
        let before = CrashBaselineSnapshot::from_dir(dir.path()).unwrap();
        assert_eq!(before.len(), 1);

        // No new crashes -> +0 delta.
        let same = CrashBaselineSnapshot::from_dir(dir.path()).unwrap();
        assert_eq!(before.diff_against(&same).delta, 0);

        // Add two new crash files -> +2 delta.
        fs::write(
            dir.path()
                .join("cppcrash-render_service-1003-20261210060000"),
            "new1",
        )
        .unwrap();
        fs::write(
            dir.path()
                .join("appfreeze-com.demo.app-20010001-20261210060005"),
            "new2",
        )
        .unwrap();
        let after = CrashBaselineSnapshot::from_dir(dir.path()).unwrap();
        let diff = before.diff_against(&after);
        assert_eq!(diff.baseline_count, 1);
        assert_eq!(diff.after_count, 3);
        assert_eq!(diff.delta, 2);
        assert_eq!(diff.by_kind.get(&CrashKind::CppCrash), Some(&1));
        assert_eq!(diff.by_kind.get(&CrashKind::AppFreeze), Some(&1));
    }

    #[test]
    fn adaptive_avc_handles_phase1_jsonl_and_phase2_enforcing_logs() {
        // Phase 1: Permissive JSONL ledger append + rotation fallback.
        let base_jsonl = r#"{"scontext":"u:r:init:s0","tcontext":"u:object_r:sys_file:s0","tclass":"file","perms":["read"],"permissive":1}
"#;
        let after_jsonl = format!(
            "{base_jsonl}{{\"scontext\":\"u:r:media_svc:s0\",\"tcontext\":\"u:object_r:gpu_dev:s0\",\"tclass\":\"chr_file\",\"perms\":[\"ioctl\",\"read\"],\"comm\":\"media\",\"permissive\":1}}\n"
        );
        let p1 = AdaptiveAvcBaseline::capture("Permissive", Some(base_jsonl), &[]);
        assert_eq!(p1.mode(), AvcMode::Phase1Ledger);
        let p1_rep = p1.compute_delta(Some(&after_jsonl), &[]);
        assert_eq!(p1_rep.baseline_count, 1);
        assert_eq!(p1_rep.after_count, 2);
        assert_eq!(p1_rep.delta, 1);
        assert_eq!(p1_rep.new_denials[0].scontext, "u:r:media_svc:s0");
        assert_eq!(p1_rep.new_denials[0].permissions, vec!["ioctl", "read"]);

        // Phase 2: Enforcing dmesg/hilog incremental parsing.
        let old_avc = "[   12.345] audit: type=1400 avc:  denied  { getattr } for  pid=101 comm=\"old\" scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=dir permissive=0";
        let new_avc = "[   98.765] audit: type=1400 avc:  denied  { write open } for  pid=202 comm=\"worker\" scontext=u:r:worker:s0 tcontext=u:object_r:data_file:s0 tclass=file permissive=0";
        let p2 = AdaptiveAvcBaseline::capture("Enforcing", None, &[old_avc, "normal kmsg line"]);
        assert_eq!(p2.mode(), AvcMode::Phase2Enforcing);
        let p2_rep = p2.compute_delta(None, &[old_avc, "normal kmsg line", new_avc]);
        assert_eq!(p2_rep.baseline_count, 1);
        assert_eq!(p2_rep.after_count, 2);
        assert_eq!(p2_rep.delta, 1);
        assert_eq!(p2_rep.new_denials[0].comm.as_deref(), Some("worker"));
        assert_eq!(p2_rep.new_denials[0].permissive, Some(false));

        // Phase 1 rotation fallback: ledger shrinks after rotation, keeping 1 old + 2 new entries.
        let rotated_jsonl = format!(
            "{base_jsonl}\
             {{\"scontext\":\"u:r:svc_a:s0\",\"tcontext\":\"u:object_r:cfg:s0\",\"tclass\":\"file\",\"perm\":\"read\"}}\n\
             {{\"scontext\":\"u:r:svc_b:s0\",\"tcontext\":\"u:object_r:dev:s0\",\"tclass\":\"chr_file\",\"perm\":\"ioctl\"}}\n"
        );
        // Simulate baseline having larger byte size than rotated file so rotation branch triggers.
        let mut larger_base = AvcPhase1Baseline::from_jsonl(base_jsonl);
        larger_base.file_len_bytes = (rotated_jsonl.len() as u64) + 500;
        let rot_rep = larger_base.diff_jsonl(&rotated_jsonl);
        assert_eq!(rot_rep.delta, 2);
    }
}
