//! Strictly read-only (`O_RDONLY`) observer for external `SESSION-REGISTRY.md` device lease files.
//!
//! Guarantees:
//! - Never opens the target registry file with write/create/truncate flags (`O_RDONLY` only).
//! - Watches the parent directory via `notify` (`NonRecursive`) so atomic `write-temp + rename`
//!   replacements that swap inodes are always observed reliably.
//! - Coalesces burst filesystem events with a configurable debounce window (default `200 ms`).
//! - Compatible with real workspace control-tower Markdown tables (both 2-column KV tables and
//!   multi-column tables), recognizing section headings matching
//!   `独占资源租约|Exclusive Resource Lease|独占设备与环境锁|独占锁` and idle regex
//!   `/\bIDLE\b|\bUNLOCKED\b|\bFREE\b|空闲|无独占|未锁定|已释放/i`.
//! - Strictly **Fail-Closed**: any missing section, broken table syntax, ambiguous lock status,
//!   or I/O error produces [`ExternalLeaseState::ParseErrorFailClosed`], blocking AI mutations.

#[cfg(target_os = "linux")]
pub(crate) mod slot;
use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use regex::Regex;
use thiserror::Error;
use tokio::sync::watch;
use uniodeck_adapters::{
    AdapterError, AdapterResult, ExternalLeaseProvider, ExternalLeaseSnapshot, ExternalLeaseState,
};

/// Default parent-directory event debounce duration (`200 ms`).
pub const DEFAULT_REGISTRY_DEBOUNCE: Duration = Duration::from_millis(200);

/// Hard upper bound (`4 MiB`) on read-only `SESSION-REGISTRY.md` ingestion.
pub const MAX_REGISTRY_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatcherSignal {
    FsEvent,
    Shutdown,
}

fn section_heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(#{1,6})\s+(?:(?:一、|1[.、])\s*)?(?:当前)?(?:独占资源租约|Exclusive Resource Lease|独占设备与环境锁|独占锁)",
        )
        .expect("static section heading regex must compile")
    })
}

fn idle_status_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bIDLE\b|\bUNLOCKED\b|\bFREE\b|空闲|无独占|未锁定|已释放)")
            .expect("static idle status regex must compile")
    })
}

fn locked_status_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bACTIVE_LIVE_LOCK\b|\bACTIVE_LOCK\b|\bLIVE_LOCK\b|\bLOCKED\b|\bHELD\b|\bBUSY\b|\bACTIVE\b|已锁定|持锁|独占中|占用)",
        )
        .expect("static locked status regex must compile")
    })
}

fn clause_contradiction_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:实已|实际|仍在|仍持|(?-u:\bstill\b)|正在|当前\s*(?:持锁|占用|已锁定|独占)|占用中|独占中|尚未|未释|未解|->|=>|\bactually\b|\bnot\s+released\b|\bremain(?:s|ed)?\b)",
        )
        .expect("static contradiction regex must compile")
    })
}

fn negated_lock_phrase_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:零|0|无|未|非|没有)\s*(?:进程|会话|任务|实例|客户端|任何)?\s*(?:持有|持锁|占用|独占中?|已锁定|锁定)",
        )
        .expect("static negated lock phrase regex must compile")
    })
}

fn completed_release_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:即释锁|已释锁|释锁归还|已释放|已解锁|\breleased\b|\bunlocked\b|(?:完成|结束)[^\n；;，,。]{0,40}(?:释锁|释放|解锁))",
        )
        .expect("static completed release regex must compile")
    })
}

fn release_action_tokens_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bACTIVE_LIVE_LOCK\b|\bACTIVE_LOCK\b|\bLIVE_LOCK\b|持锁)")
            .expect("static release action tokens regex must compile")
    })
}

fn leading_idle_prefix_end(s: &str) -> Option<usize> {
    for kw in ["IDLE", "UNLOCKED", "FREE"] {
        if let Some(head) = s.get(..kw.len())
            && head.eq_ignore_ascii_case(kw)
        {
            let next_ok = s[kw.len()..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
            if next_ok {
                return Some(kw.len());
            }
        }
    }
    for kw in ["空闲", "无独占", "未锁定", "已释放"] {
        if s.starts_with(kw) {
            return Some(kw.len());
        }
    }
    None
}

fn extract_trailing_parenthetical(rest: &str) -> Option<&str> {
    let trimmed = rest.trim_start();
    let mut chars = trimmed.char_indices();
    let (_, first) = chars.next()?;
    if !matches!(first, '(' | '（') {
        return None;
    }
    let mut depth = 1usize;
    let inner_start = first.len_utf8();
    let mut close_idx = None;
    for (idx, ch) in chars {
        if matches!(ch, '(' | '（') {
            depth += 1;
        } else if matches!(ch, ')' | '）') {
            depth -= 1;
            if depth == 0 {
                close_idx = Some((idx, ch.len_utf8()));
                break;
            }
        }
    }
    let (end_idx, close_len) = close_idx?;
    if !trimmed[end_idx + close_len..].trim().is_empty() {
        return None;
    }
    Some(&trimmed[inner_start..end_idx])
}

/// Disambiguates parenthetical release/zero-holder notes when a status cell begins with an
/// explicit `IDLE`/`UNLOCKED`/`FREE` token followed ONLY by a balanced `( ... )` or `（ ... ）`
/// explanation. Conflicting transitions (`IDLE -> LOCKED`), non-parenthetical prose
/// (`未锁定：实已锁定`), and contradictory clauses (`IDLE（实已持锁）`) remain untouched so
/// Fail-Closed classification continues to mark them `Ambiguous`.
fn scrub_trailing_idle_release_note(cleaned: &str) -> Cow<'_, str> {
    let Some(prefix_end) = leading_idle_prefix_end(cleaned) else {
        return Cow::Borrowed(cleaned);
    };
    let rest = &cleaned[prefix_end..];
    let Some(inner) = extract_trailing_parenthetical(rest) else {
        return Cow::Borrowed(cleaned);
    };

    let contradiction_re = clause_contradiction_re();
    let negated_re = negated_lock_phrase_re();
    let completed_re = completed_release_re();
    let action_re = release_action_tokens_re();

    let mut out = String::with_capacity(cleaned.len());
    out.push_str(&cleaned[..prefix_end]);
    out.push_str(" (");
    for (idx, raw_clause) in inner.split(['；', ';', '，', ',', '。']).enumerate() {
        if idx > 0 {
            out.push_str("; ");
        }
        let clause = raw_clause.trim();
        if clause.is_empty() || contradiction_re.is_match(clause) {
            out.push_str(clause);
            continue;
        }
        let step1 = negated_re.replace_all(clause, " ");
        if completed_re.is_match(clause) {
            let step2 = action_re.replace_all(&step1, " ");
            out.push_str(&step2);
        } else {
            out.push_str(&step1);
        }
    }
    out.push(')');
    Cow::Owned(out)
}

/// Errors returned while constructing a [`RegistryWatcher`].
#[derive(Debug, Error)]
pub enum RegistryWatcherError {
    #[error("registry path '{0}' has no parent directory to watch")]
    MissingParentDir(PathBuf),

    #[error("failed to initialize filesystem watcher: {0}")]
    Notify(#[from] notify::Error),

    #[error("failed to spawn debounce worker thread: {0}")]
    SpawnThread(#[from] std::io::Error),
}

/// Internal parsed status independent of `local_session_id`, so a single `O_RDONLY` parse serves
/// arbitrary caller sessions concurrently without re-reading disk.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedLease {
    Unlocked {
        device_serial: Option<String>,
        reason: Option<String>,
    },
    Locked {
        holder_id: Option<String>,
        device_serial: Option<String>,
        reason: Option<String>,
    },
    ParseErrorFailClosed {
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct CachedRegistryState {
    parsed: ParsedLease,
    observed_at_ms: u64,
}

impl CachedRegistryState {
    fn to_snapshot(&self, local_session_id: &str, source_path: &Path) -> ExternalLeaseSnapshot {
        match &self.parsed {
            ParsedLease::Unlocked {
                device_serial,
                reason,
            } => ExternalLeaseSnapshot {
                state: ExternalLeaseState::Unlocked,
                holder_id: None,
                device_serial: device_serial.clone(),
                source_path: Some(source_path.to_path_buf()),
                observed_at_ms: self.observed_at_ms,
                reason: reason.clone(),
            },
            ParsedLease::Locked {
                holder_id,
                device_serial,
                reason,
            } => {
                let state = match (holder_id.as_deref(), local_session_id.is_empty()) {
                    (Some(holder), false) if holder_matches_caller(holder, local_session_id) => {
                        ExternalLeaseState::HeldBySelf
                    }
                    _ => ExternalLeaseState::HeldByOther,
                };
                ExternalLeaseSnapshot {
                    state,
                    holder_id: holder_id.clone(),
                    device_serial: device_serial.clone(),
                    source_path: Some(source_path.to_path_buf()),
                    observed_at_ms: self.observed_at_ms,
                    reason: reason.clone(),
                }
            }
            ParsedLease::ParseErrorFailClosed { reason } => ExternalLeaseSnapshot {
                state: ExternalLeaseState::ParseErrorFailClosed,
                holder_id: None,
                device_serial: None,
                source_path: Some(source_path.to_path_buf()),
                observed_at_ms: self.observed_at_ms,
                reason: Some(reason.clone()),
            },
        }
    }
}

/// Strictly read-only on-demand reader for `SESSION-REGISTRY.md` (no background watcher thread).
#[derive(Debug, Clone)]
pub struct FileRegistryLeaseProvider {
    path: PathBuf,
}

impl FileRegistryLeaseProvider {
    /// Creates an on-demand `O_RDONLY` lease provider targeting `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the watched registry path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[async_trait]
impl ExternalLeaseProvider for FileRegistryLeaseProvider {
    fn provider_name(&self) -> &'static str {
        "session-registry-file-ro"
    }

    async fn read_lease(&self, local_session_id: &str) -> AdapterResult<ExternalLeaseSnapshot> {
        let cached = read_and_parse_readonly(&self.path);
        Ok(cached.to_snapshot(local_session_id, &self.path))
    }
}

/// Parent-directory `notify` watcher + `200 ms` debouncer implementing [`ExternalLeaseProvider`].
pub struct RegistryWatcher {
    path: PathBuf,
    cache: Arc<RwLock<CachedRegistryState>>,
    reload_count: Arc<AtomicU64>,
    generation_tx: watch::Sender<u64>,
    stop_flag: Arc<AtomicBool>,
    stop_tx: mpsc::Sender<WatcherSignal>,
    _watcher: RecommendedWatcher,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for RegistryWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryWatcher")
            .field("path", &self.path)
            .field("reload_count", &self.reload_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl RegistryWatcher {
    /// Creates a watcher targeting `path` using the default `200 ms` debounce window.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, RegistryWatcherError> {
        Self::with_debounce(path, DEFAULT_REGISTRY_DEBOUNCE)
    }

    /// Creates a watcher targeting `path` with a custom debounce window.
    pub fn with_debounce(
        path: impl Into<PathBuf>,
        debounce: Duration,
    ) -> Result<Self, RegistryWatcherError> {
        let path = path.into();
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| RegistryWatcherError::MissingParentDir(path.clone()))?;
        let target_file_name = path.file_name().map(|s| s.to_os_string());

        // Perform initial strictly O_RDONLY read synchronously before starting the watcher.
        let initial = read_and_parse_readonly(&path);
        let cache = Arc::new(RwLock::new(initial));
        let reload_count = Arc::new(AtomicU64::new(1));
        let (generation_tx, _rx) = watch::channel(1u64);
        let stop_flag = Arc::new(AtomicBool::new(false));

        let (evt_tx, evt_rx) = mpsc::channel::<WatcherSignal>();
        let stop_tx = evt_tx.clone();
        let target_for_cb = target_file_name.clone();
        let mut watcher =
            notify::recommended_watcher(move |res: notify::Result<Event>| match res {
                Ok(event) => {
                    // Ignore our own read-only activity, retain close-after-write events.
                    use notify::event::{AccessKind, AccessMode, EventKind};
                    if matches!(
                        event.kind,
                        EventKind::Access(
                            AccessKind::Read
                                | AccessKind::Open(_)
                                | AccessKind::Close(AccessMode::Read)
                        )
                    ) {
                        return;
                    }
                    let relevant = event.paths.is_empty()
                        || target_for_cb.as_ref().is_none_or(|fname| {
                            event
                                .paths
                                .iter()
                                .any(|p| p.file_name() == Some(fname.as_os_str()))
                        });
                    if relevant {
                        let _ = evt_tx.send(WatcherSignal::FsEvent);
                    }
                }
                Err(_) => {
                    // On watcher error, force a safe re-read.
                    let _ = evt_tx.send(WatcherSignal::FsEvent);
                }
            })?;

        watcher.watch(&parent_dir, RecursiveMode::NonRecursive)?;

        let path_clone = path.clone();
        let cache_clone = Arc::clone(&cache);
        let reload_clone = Arc::clone(&reload_count);
        let gen_tx_clone = generation_tx.clone();
        let stop_clone = Arc::clone(&stop_flag);

        let worker = thread::Builder::new()
            .name("uniodeck-registry-watcher".to_owned())
            .spawn(move || {
                debounce_loop(
                    evt_rx,
                    debounce,
                    &stop_clone,
                    &path_clone,
                    &cache_clone,
                    &reload_clone,
                    &gen_tx_clone,
                );
            })?;

        Ok(Self {
            path,
            cache,
            reload_count,
            generation_tx,
            stop_flag,
            stop_tx,
            _watcher: watcher,
            worker: Some(worker),
        })
    }

    /// Returns the watched file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns how many times the registry file has been parsed (starts at 1 after initial load).
    #[must_use]
    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Acquire)
    }

    /// Subscribes to generation updates emitted after every debounced reload.
    #[must_use]
    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.generation_tx.subscribe()
    }

    /// Signals the background watcher thread to shut down immediately without blocking.
    pub fn notify_shutdown(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.stop_tx.send(WatcherSignal::Shutdown);
    }

    /// Forces an immediate `O_RDONLY` re-read and updates the cached state.
    pub fn refresh_now(&self) -> u64 {
        let fresh = read_and_parse_readonly(&self.path);
        *self.cache.write() = fresh;
        let generation = self.reload_count.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.generation_tx.send(generation);
        generation
    }

    /// Returns a snapshot built from the currently cached `O_RDONLY` parse.
    #[must_use]
    pub fn snapshot(&self, local_session_id: &str) -> ExternalLeaseSnapshot {
        self.cache.read().to_snapshot(local_session_id, &self.path)
    }
}

impl Drop for RegistryWatcher {
    fn drop(&mut self) {
        self.notify_shutdown();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[async_trait]
impl ExternalLeaseProvider for RegistryWatcher {
    fn provider_name(&self) -> &'static str {
        "session-registry-watcher-ro"
    }

    async fn read_lease(&self, local_session_id: &str) -> AdapterResult<ExternalLeaseSnapshot> {
        if local_session_id.contains('\0') {
            return Err(AdapterError::InvalidArgument(
                "local_session_id must not contain NUL bytes".to_owned(),
            ));
        }
        // Event debounce must never extend an old grant. Cache is for display only.
        Ok(read_and_parse_readonly(&self.path).to_snapshot(local_session_id, &self.path))
    }
}

fn debounce_loop(
    evt_rx: mpsc::Receiver<WatcherSignal>,
    debounce: Duration,
    stop_flag: &AtomicBool,
    path: &Path,
    cache: &RwLock<CachedRegistryState>,
    reload_count: &AtomicU64,
    gen_tx: &watch::Sender<u64>,
) {
    let mut pending_since: Option<Instant> = None;

    while !stop_flag.load(Ordering::Acquire) {
        let recv_res = match pending_since {
            None => match evt_rx.recv() {
                Ok(sig) => Ok(sig),
                Err(_) => break,
            },
            Some(since) => {
                let elapsed = since.elapsed();
                if elapsed >= debounce {
                    Err(mpsc::RecvTimeoutError::Timeout)
                } else {
                    evt_rx.recv_timeout(debounce - elapsed)
                }
            }
        };

        match recv_res {
            Ok(WatcherSignal::Shutdown) => break,
            Ok(WatcherSignal::FsEvent) => {
                // Record ONLY the first event timestamp so sustained event floods can NEVER
                // starve debounced reloads.
                if pending_since.is_none() {
                    pending_since = Some(Instant::now());
                }
                let mut shutdown_requested = false;
                while let Ok(sig) = evt_rx.try_recv() {
                    if sig == WatcherSignal::Shutdown {
                        shutdown_requested = true;
                        break;
                    }
                }
                if shutdown_requested || stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Some(since) = pending_since
                    && since.elapsed() >= debounce
                {
                    pending_since = None;
                    let fresh = read_and_parse_readonly(path);
                    *cache.write() = fresh;
                    let generation = reload_count.fetch_add(1, Ordering::AcqRel) + 1;
                    let _ = gen_tx.send(generation);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(since) = pending_since
                    && since.elapsed() >= debounce
                {
                    pending_since = None;
                    let fresh = read_and_parse_readonly(path);
                    *cache.write() = fresh;
                    let generation = reload_count.fetch_add(1, Ordering::AcqRel) + 1;
                    let _ = gen_tx.send(generation);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Opens `path` strictly read-only (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`), enforces regular-file
/// and `<= 4 MiB` bounds, and parses Section 1 lease state.
///
/// Any I/O, symlink, size, or syntax error produces [`ParsedLease::ParseErrorFailClosed`].
fn read_and_parse_readonly(path: &Path) -> CachedRegistryState {
    let observed_at_ms = now_epoch_ms();
    let mut opts = OpenOptions::new();
    opts.read(true).write(false).create(false).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => {
            return CachedRegistryState {
                parsed: ParsedLease::ParseErrorFailClosed {
                    reason: format!("failed to open registry read-only (O_NOFOLLOW): {err}"),
                },
                observed_at_ms,
            };
        }
    };

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            return CachedRegistryState {
                parsed: ParsedLease::ParseErrorFailClosed {
                    reason: format!("failed to fstat registry file: {err}"),
                },
                observed_at_ms,
            };
        }
    };
    if !meta.is_file() {
        return CachedRegistryState {
            parsed: ParsedLease::ParseErrorFailClosed {
                reason: "registry path is not a regular file".to_owned(),
            },
            observed_at_ms,
        };
    }
    if meta.len() > MAX_REGISTRY_FILE_BYTES {
        return CachedRegistryState {
            parsed: ParsedLease::ParseErrorFailClosed {
                reason: format!(
                    "registry file size ({} B) exceeds {} B limit",
                    meta.len(),
                    MAX_REGISTRY_FILE_BYTES
                ),
            },
            observed_at_ms,
        };
    }

    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(65_536));
    if let Err(err) = file
        .take(MAX_REGISTRY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
    {
        return CachedRegistryState {
            parsed: ParsedLease::ParseErrorFailClosed {
                reason: format!("failed to read registry read-only: {err}"),
            },
            observed_at_ms,
        };
    }
    if raw.len() as u64 > MAX_REGISTRY_FILE_BYTES {
        return CachedRegistryState {
            parsed: ParsedLease::ParseErrorFailClosed {
                reason: format!(
                    "registry file exceeded {} B limit during read",
                    MAX_REGISTRY_FILE_BYTES
                ),
            },
            observed_at_ms,
        };
    }

    let content = match String::from_utf8(raw) {
        Ok(text) => text,
        Err(err) => {
            return CachedRegistryState {
                parsed: ParsedLease::ParseErrorFailClosed {
                    reason: format!("registry is not valid UTF-8: {err}"),
                },
                observed_at_ms,
            };
        }
    };

    let parsed = parse_registry_markdown(&content);
    CachedRegistryState {
        parsed,
        observed_at_ms,
    }
}

/// Pure function to parse `SESSION-REGISTRY.md` text into an [`ExternalLeaseSnapshot`].
#[must_use]
pub fn parse_session_registry(
    content: &str,
    local_session_id: &str,
    source_path: Option<PathBuf>,
) -> ExternalLeaseSnapshot {
    let cached = CachedRegistryState {
        parsed: parse_registry_markdown(content),
        observed_at_ms: now_epoch_ms(),
    };
    let path_ref = source_path.as_deref().unwrap_or_else(|| Path::new(""));
    let mut snap = cached.to_snapshot(local_session_id, path_ref);
    if source_path.is_none() {
        snap.source_path = None;
    }
    snap
}

/// Performs a single strictly `O_RDONLY | O_NOFOLLOW` read of `path` and returns the parsed lease snapshot.
#[must_use]
pub fn read_session_registry_readonly(
    path: &Path,
    local_session_id: &str,
) -> ExternalLeaseSnapshot {
    read_and_parse_readonly(path).to_snapshot(local_session_id, path)
}

fn parse_registry_markdown(content: &str) -> ParsedLease {
    if content.trim().is_empty() {
        return ParsedLease::ParseErrorFailClosed {
            reason: "registry document is empty".to_owned(),
        };
    }

    let section_re = section_heading_re();

    let lines: Vec<&str> = content.lines().collect();
    let mut section_start: Option<(usize, usize)> = None;
    let mut active_fence: Option<(u8, usize)> = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed_start = line.trim_start();
        if update_code_fence_state(trimmed_start, &mut active_fence) {
            continue;
        }
        if section_start.is_none()
            && trimmed_start.starts_with("## ")
            && !section_re.is_match(trimmed_start)
        {
            return ambiguous();
        }
        if let Some(caps) = section_re.captures(trimmed_start)
            && let Some(hashes) = caps.get(1)
            && section_start
                .replace((idx + 1, hashes.as_str().len()))
                .is_some()
        {
            return ambiguous();
        }
    }

    let Some((start_idx, heading_level)) = section_start else {
        return ParsedLease::ParseErrorFailClosed {
            reason: "missing Section 1 exclusive resource lease heading".to_owned(),
        };
    };

    // Collect Section 1 lines until next heading of same/higher level or horizontal rule after table,
    // skipping fenced code blocks so embedded examples cannot corrupt table extraction.
    let mut section_lines: Vec<&str> = Vec::new();
    let mut saw_table = false;
    let mut sec_fence: Option<(u8, usize)> = None;
    for &line in &lines[start_idx..] {
        let trimmed = line.trim();
        if update_code_fence_state(trimmed, &mut sec_fence) {
            continue;
        }
        if is_heading_at_or_above(trimmed, heading_level) {
            break;
        }
        if saw_table && is_horizontal_rule(trimmed) {
            break;
        }
        if trimmed.starts_with('|') {
            saw_table = true;
        }
        section_lines.push(line);
    }

    // Extract Markdown pipe table rows inside Section 1.
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut saw_separator = false;
    let mut expected_cols: Option<usize> = None;

    let mut ended = false;
    for raw_line in &section_lines {
        let trimmed = raw_line.trim();
        if !trimmed.starts_with('|') {
            ended |= !table_rows.is_empty();
            continue;
        }
        if ended {
            return ambiguous();
        }
        let Some(cells) = split_markdown_row(trimmed) else {
            return ParsedLease::ParseErrorFailClosed {
                reason: format!("malformed Markdown table row: '{trimmed}'"),
            };
        };
        if cells.len() < 2 {
            return ParsedLease::ParseErrorFailClosed {
                reason: format!("table row has fewer than 2 columns: '{trimmed}'"),
            };
        }
        if is_separator_row(&cells) {
            if saw_separator || table_rows.len() != 1 || expected_cols != Some(cells.len()) {
                return ambiguous();
            }
            saw_separator = true;
            continue;
        }
        if let Some(exp) = expected_cols {
            if cells.len() != exp {
                return ParsedLease::ParseErrorFailClosed {
                    reason: format!(
                        "inconsistent table column count: expected {exp}, got {}",
                        cells.len()
                    ),
                };
            }
        } else {
            expected_cols = Some(cells.len());
        }
        table_rows.push(cells);
    }

    if !saw_separator || table_rows.len() < 2 {
        return ParsedLease::ParseErrorFailClosed {
            reason: "Section 1 does not contain a valid Markdown lease table".to_owned(),
        };
    }

    let header = &table_rows[0];
    let data_rows = &table_rows[1..];

    // Mode A: horizontal table (e.g. `| 状态 | 持锁会话 | 设备 |` with data rows beneath).
    if let Some((status_col, holder_col, device_col)) = detect_horizontal_table(header) {
        if data_rows.len() != 1
            || header.iter().enumerate().any(|(i, cell)| {
                let key = strip_markdown_decorations(cell).to_ascii_lowercase();
                !is_historical_key(&key)
                    && ((is_status_key(&key) && i != status_col)
                        || (is_holder_key(&key) && Some(i) != holder_col)
                        || (is_device_key(&key) && Some(i) != device_col))
            })
        {
            return ambiguous();
        }
        return parse_horizontal_rows(data_rows, status_col, holder_col, device_col);
    }

    // Mode B: vertical 2-column KV table (standard control-tower layout: `| 字段 | 当前值 |`).
    parse_vertical_kv_rows(data_rows)
}

fn update_code_fence_state(trimmed: &str, active_fence: &mut Option<(u8, usize)>) -> bool {
    let bytes = trimmed.as_bytes();
    if let Some((fence_ch, fence_len)) = *active_fence {
        let run = bytes.iter().take_while(|&&b| b == fence_ch).count();
        if run >= fence_len && bytes[run..].iter().all(|b| b.is_ascii_whitespace()) {
            *active_fence = None;
        }
        return true;
    }
    if let Some(&first) = bytes.first()
        && matches!(first, b'`' | b'~')
    {
        let run = bytes.iter().take_while(|&&b| b == first).count();
        if run >= 3 {
            *active_fence = Some((first, run));
            return true;
        }
    }
    false
}

fn is_heading_at_or_above(trimmed: &str, level: usize) -> bool {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    hashes > 0 && hashes <= level && trimmed.as_bytes().get(hashes) == Some(&b' ')
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    trimmed.len() >= 3
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'-' | b'*' | b'_' | b' '))
}

fn split_markdown_row(trimmed: &str) -> Option<Vec<String>> {
    if !trimmed.starts_with('|') || !trimmed.ends_with('|') || trimmed.len() < 3 {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'|') {
            let _ = chars.next();
            cur.push('|');
        } else if c == '|' {
            cells.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    cells.push(cur.trim().to_owned());
    Some(cells)
}

fn is_separator_row(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells.iter().all(|cell| {
            let c = cell.trim();
            !c.is_empty() && c.bytes().all(|b| matches!(b, b'-' | b':' | b' ')) && c.contains('-')
        })
}

fn strip_markdown_decorations(s: &str) -> String {
    s.replace("**", "")
        .replace("__", "")
        .replace('`', "")
        .trim()
        .to_owned()
}

fn detect_horizontal_table(header: &[String]) -> Option<(usize, Option<usize>, Option<usize>)> {
    if header.len() < 2 {
        return None;
    }
    let mut status_col = None;
    let mut holder_col = None;
    let mut device_col = None;

    for (idx, cell) in header.iter().enumerate() {
        let norm = strip_markdown_decorations(cell).to_ascii_lowercase();
        if status_col.is_none()
            && (norm.contains("锁状态")
                || norm.contains("租约状态")
                || norm == "状态"
                || norm.contains("lock status")
                || norm.contains("lock state")
                || norm.contains("lease state")
                || norm.contains("lease status")
                || norm == "status"
                || norm == "state")
        {
            status_col = Some(idx);
        } else if holder_col.is_none()
            && !is_historical_key(&norm)
            && (norm.contains("持锁")
                || norm.contains("持有会话")
                || norm.contains("占用会话")
                || norm.contains("holder")
                || norm.contains("owner")
                || norm.contains("session"))
        {
            holder_col = Some(idx);
        } else if device_col.is_none()
            && (norm.contains("设备") || norm.contains("device") || norm.contains("serial"))
        {
            device_col = Some(idx);
        }
    }

    status_col.map(|sc| (sc, holder_col, device_col))
}

fn parse_horizontal_rows(
    rows: &[Vec<String>],
    status_col: usize,
    holder_col: Option<usize>,
    device_col: Option<usize>,
) -> ParsedLease {
    if rows.is_empty() {
        return ParsedLease::ParseErrorFailClosed {
            reason: "horizontal lease table contains zero data rows".to_owned(),
        };
    }

    let mut locked_rows: Vec<(Option<String>, Option<String>, Option<String>)> = Vec::new();
    let mut unlocked_device: Option<String> = None;
    let mut unlocked_reason: Option<String> = None;

    // Scan ALL rows before deciding so a leading `Locked` row can never swallow a subsequent
    // `Ambiguous` or corrupted row.
    for row in rows {
        let Some(status_cell) = row.get(status_col) else {
            return ParsedLease::ParseErrorFailClosed {
                reason: "missing status cell in horizontal lease table".to_owned(),
            };
        };
        let holder_cell = holder_col.and_then(|c| row.get(c)).map(String::as_str);
        let device_cell = device_col
            .and_then(|c| row.get(c))
            .map(|s| strip_markdown_decorations(s))
            .filter(|s| !s.is_empty() && s != "-" && s != "无");

        match classify_status_cell(status_cell) {
            StatusClassification::Locked => {
                let holder = holder_cell.and_then(extract_session_id);
                locked_rows.push((
                    holder,
                    device_cell,
                    Some(strip_markdown_decorations(status_cell)),
                ));
            }
            StatusClassification::Idle => {
                unlocked_device = device_cell;
                unlocked_reason = Some(strip_markdown_decorations(status_cell));
            }
            StatusClassification::Ambiguous(msg) => {
                return ParsedLease::ParseErrorFailClosed { reason: msg };
            }
        }
    }

    match locked_rows.len() {
        0 => ParsedLease::Unlocked {
            device_serial: unlocked_device,
            reason: unlocked_reason,
        },
        1 => {
            let (holder_id, device_serial, reason) = locked_rows.remove(0);
            ParsedLease::Locked {
                holder_id,
                device_serial,
                reason,
            }
        }
        n => ParsedLease::ParseErrorFailClosed {
            reason: format!(
                "ambiguous horizontal lease table: {n} simultaneous locked rows detected"
            ),
        },
    }
}

fn parse_vertical_kv_rows(rows: &[Vec<String>]) -> ParsedLease {
    let mut status_cell: Option<&str> = None;
    let mut holder_cell: Option<&str> = None;
    let mut device_serial: Option<String> = None;

    for row in rows {
        if row.len() < 2 {
            continue;
        }
        let key_norm = strip_markdown_decorations(&row[0]).to_ascii_lowercase();
        let val = row[1].as_str();

        if is_historical_key(&key_norm) || key_norm.contains("登记人") {
            continue;
        }
        if is_status_key(&key_norm) {
            if status_cell.is_some() {
                return ambiguous();
            }
            status_cell = Some(val);
        } else if is_holder_key(&key_norm) {
            if holder_cell.is_some() {
                return ambiguous();
            }
            holder_cell = Some(val);
        } else if is_device_key(&key_norm) {
            if device_serial.is_some() {
                return ambiguous();
            }
            let cleaned = strip_markdown_decorations(val);
            if !cleaned.is_empty() && cleaned != "-" && cleaned != "无" {
                device_serial = Some(cleaned);
            }
        }
    }

    let Some(status_raw) = status_cell else {
        return ParsedLease::ParseErrorFailClosed {
            reason: "Section 1 KV table missing lock status row".to_owned(),
        };
    };

    match classify_status_cell(status_raw) {
        StatusClassification::Idle => ParsedLease::Unlocked {
            device_serial,
            reason: Some(strip_markdown_decorations(status_raw)),
        },
        StatusClassification::Locked => {
            let holder = holder_cell.and_then(extract_session_id);
            ParsedLease::Locked {
                holder_id: holder,
                device_serial,
                reason: Some(strip_markdown_decorations(status_raw)),
            }
        }
        StatusClassification::Ambiguous(msg) => ParsedLease::ParseErrorFailClosed { reason: msg },
    }
}

fn is_historical_key(norm: &str) -> bool {
    norm.contains("最近")
        || norm.contains("上次")
        || norm.contains("前一")
        || norm.contains("历史")
        || norm.contains("previous")
        || norm.contains("last")
        || norm.contains("released")
}

fn is_status_key(norm: &str) -> bool {
    norm == "锁状态"
        || norm == "当前锁状态"
        || norm == "租约状态"
        || norm == "状态"
        || norm == "lock state"
        || norm == "lock status"
        || norm == "lease state"
        || norm == "lease status"
        || norm == "status"
        || norm == "state"
        || norm.contains("锁状态")
        || norm.contains("租约状态")
}

fn is_holder_key(norm: &str) -> bool {
    norm.contains("持锁会话")
        || norm.contains("持有会话")
        || norm.contains("当前持锁")
        || norm.contains("持锁者")
        || norm.contains("占用会话")
        || norm.contains("holder")
        || norm.contains("lease owner")
        || norm == "owner"
        || norm == "session"
}

fn is_device_key(norm: &str) -> bool {
    norm == "设备"
        || norm == "目标设备"
        || norm == "设备序列号"
        || norm == "device"
        || norm == "device_serial"
        || norm == "device serial"
        || norm == "serial"
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StatusClassification {
    Idle,
    Locked,
    Ambiguous(String),
}

fn classify_status_cell(raw: &str) -> StatusClassification {
    let cleaned = strip_markdown_decorations(raw);
    if cleaned.is_empty() {
        return StatusClassification::Ambiguous("lock status cell is empty".to_owned());
    }

    let evaluated = scrub_trailing_idle_release_note(&cleaned);
    let idle_re = idle_status_re();
    let locked_re = locked_status_re();

    // Strictly Fail-Closed: if the evaluated cell contains conflicting idle AND locked indicators
    // (e.g. "`IDLE` -> `LOCKED`", "未锁定：实已锁定", or "`IDLE`（实已持锁）"), NEVER trust a
    // leading token; return Ambiguous.
    let full_locked = locked_re.is_match(evaluated.as_ref());
    let full_idle = idle_re.is_match(evaluated.as_ref());
    match (full_locked, full_idle) {
        (true, false) => StatusClassification::Locked,
        (false, true) => StatusClassification::Idle,
        (true, true) => StatusClassification::Ambiguous(format!(
            "ambiguous lock status containing both locked and idle indicators: '{cleaned}'"
        )),
        (false, false) => {
            StatusClassification::Ambiguous(format!("unrecognized lock status value: '{cleaned}'"))
        }
    }
}

fn ambiguous() -> ParsedLease {
    ParsedLease::ParseErrorFailClosed {
        reason: "ambiguous lease fields".into(),
    }
}

// Preserve a single opaque ID. Never mine a UUID, prefix or first token out of prose.
fn extract_session_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.matches("conversation://").count() > 1 {
        return None;
    }
    let (bold_wrapped, after_link_open) = if let Some(rest) = raw.strip_prefix("**[") {
        (true, Some(rest))
    } else if let Some(rest) = raw.strip_prefix('[') {
        (false, Some(rest))
    } else {
        (false, None)
    };
    if let Some(link) = after_link_open {
        let (label_raw, after_scheme) = link.split_once("](conversation://")?;
        let (id, after_paren) = after_scheme.split_once(')')?;
        let label = label_raw
            .strip_prefix('`')
            .and_then(|s| s.strip_suffix('`'))
            .unwrap_or(label_raw);
        let rest = if bold_wrapped {
            after_paren.strip_prefix("**")?
        } else {
            after_paren
        };
        let trailing = rest.trim();
        if !trailing.is_empty() {
            if !(trailing.starts_with('（') || trailing.starts_with('(')) {
                return None;
            }
            if trailing.contains('[')
                || trailing.contains(']')
                || trailing.contains("conversation://")
                || trailing.contains("http://")
                || trailing.contains("https://")
            {
                return None;
            }
        }
        return (id == label && valid_part(id)).then(|| format!("conversation://{id}"));
    }
    let unwrapped = if let Some(s) = raw.strip_prefix("**").and_then(|s| s.strip_suffix("**")) {
        s.trim()
    } else {
        raw
    };
    let id = if let Some(s) = unwrapped.strip_prefix('`') {
        s.strip_suffix('`')?
    } else {
        unwrapped
    };
    let valid = if let Some(s) = id.strip_prefix("conversation://") {
        valid_part(s)
    } else {
        id.split(':').all(valid_part)
    };
    (valid && !is_non_holder_token(id)).then(|| id.to_owned())
}

fn parse_standard_hyphenated_uuid(s: &str) -> Option<uuid::Uuid> {
    if s.len() != 36 {
        return None;
    }
    let bytes = s.as_bytes();
    for &idx in &[8usize, 13, 18, 23] {
        if bytes[idx] != b'-' {
            return None;
        }
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
    {
        return None;
    }
    let parsed = uuid::Uuid::parse_str(s).ok()?;
    (!parsed.is_nil()).then_some(parsed)
}

/// Only matches registry holders without a custom namespace (`conversation://<uuid>` or bare `<uuid>`).
/// Namespaced registry holders such as `alpha:<uuid>` deliberately return `None` so bare UUIDs never match them.
fn parse_unnamespaced_uuid(holder: &str) -> Option<uuid::Uuid> {
    if let Some(rest) = holder.strip_prefix("conversation://") {
        return parse_standard_hyphenated_uuid(rest);
    }
    if holder.contains(':') {
        return None;
    }
    parse_standard_hyphenated_uuid(holder)
}

fn valid_caller_namespace(ns: &str) -> bool {
    !ns.is_empty()
        && !ns.eq_ignore_ascii_case("conversation")
        && ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_caller_uuid(caller: &str) -> Option<uuid::Uuid> {
    if caller.is_empty()
        || caller
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if let Some(rest) = caller.strip_prefix("conversation://") {
        return parse_standard_hyphenated_uuid(rest);
    }
    if let Some((ns, id)) = caller.split_once(':') {
        if !valid_caller_namespace(ns) || id.contains(':') {
            return None;
        }
        return parse_standard_hyphenated_uuid(id);
    }
    parse_standard_hyphenated_uuid(caller)
}

fn holder_matches_caller(holder: &str, caller: &str) -> bool {
    if caller.is_empty() {
        return false;
    }
    if holder == caller {
        return true;
    }
    let Some(holder_uuid) = parse_unnamespaced_uuid(holder) else {
        return false;
    };
    let Some(caller_uuid) = parse_caller_uuid(caller) else {
        return false;
    };
    holder_uuid == caller_uuid
}

fn valid_part(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_non_holder_token(tok: &str) -> bool {
    tok.is_empty()
        || tok.eq_ignore_ascii_case("none")
        || tok.eq_ignore_ascii_case("null")
        || tok.eq_ignore_ascii_case("idle")
        || tok.eq_ignore_ascii_case("unlocked")
        || tok.eq_ignore_ascii_case("free")
        || tok.eq_ignore_ascii_case("n/a")
        || tok == "-"
        || tok == "无"
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;
    use sha2::{Digest, Sha256};
    use std::fs;

    #[test]
    fn parses_real_control_tower_kv_table_locked_and_idle() {
        let locked_doc = "\
# Workspace Session Registry

## 一、当前独占资源租约（Device Lease — 全局唯一槽位）

| 字段 | 当前值 |
| --- | --- |
| **锁状态** | **`LOCKED`（执行离线验毕后释锁！）** |
| **持锁会话** | [d6f53431-e94f-45ec-bb98-35b752616e88](conversation://d6f53431-e94f-45ec-bb98-35b752616e88)（`LIVE_LOCK`） |
| **最近释放会话** | [541ebe9f-54c2-49b4-a85d-ca0a59ff05c9](conversation://541ebe9f-54c2-49b4-a85d-ca0a59ff05c9) |

---
";
        let snap_other = parse_session_registry(locked_doc, "aaaa-bbbb", None);
        assert_eq!(snap_other.state, ExternalLeaseState::HeldByOther);
        assert_eq!(
            snap_other.holder_id.as_deref(),
            Some("conversation://d6f53431-e94f-45ec-bb98-35b752616e88")
        );

        let snap_self = parse_session_registry(
            locked_doc,
            "conversation://d6f53431-e94f-45ec-bb98-35b752616e88",
            None,
        );
        assert_eq!(snap_self.state, ExternalLeaseState::HeldBySelf);

        let idle_doc = "\
## Exclusive Resource Lease

| Field | Value |
| --- | --- |
| **Status** | `IDLE` (released after smoke test) |
| **Holder** | 无 |
";
        let snap_idle = parse_session_registry(idle_doc, "any-session", None);
        assert_eq!(snap_idle.state, ExternalLeaseState::Unlocked);
        assert!(snap_idle.holder_id.is_none());
    }

    #[test]
    fn parses_horizontal_table_and_backtick_session_ids() {
        let doc = "\
## 独占设备与环境锁

| 锁状态 | 持锁会话 | 设备 |
| --- | --- | --- |
| 占用 | `sess-worker-42` | `DEV-99` |
";
        let snap = parse_session_registry(doc, "sess-worker-42", None);
        assert_eq!(snap.state, ExternalLeaseState::HeldBySelf);
        assert_eq!(snap.holder_id.as_deref(), Some("sess-worker-42"));
        assert_eq!(snap.device_serial.as_deref(), Some("DEV-99"));

        let snap_other = parse_session_registry(doc, "sess-other", None);
        assert_eq!(snap_other.state, ExternalLeaseState::HeldByOther);
    }

    #[test]
    fn corrupted_or_missing_registry_is_strictly_fail_closed() {
        for bad in [
            "",
            "# Wrong Heading Only\nno lease table\n",
            "## 独占锁\n| 字段 | 当前值 |\n| 锁状态 | IDLE |\n", // missing separator
            "## 独占锁\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | ???garbage??? |\n",
            "## 独占锁\n| 字段 | 当前值 |\n| --- | --- |\n| broken row without closing pipe",
        ] {
            let snap = parse_session_registry(bad, "sess-1", None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::ParseErrorFailClosed,
                "expected Fail-Closed for input: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn watcher_detects_atomic_rename_and_never_mutates_file() {
        let dir = test_state_subdir("registry_watcher_rename");
        let reg_path = dir.path().join("SESSION-REGISTRY.md");
        let initial = "\
## 独占资源租约
| 字段 | 当前值 |
| --- | --- |
| **锁状态** | `IDLE` |
| **持锁会话** | 无 |
";
        fs::write(&reg_path, initial).unwrap();

        let watcher =
            Arc::new(RegistryWatcher::with_debounce(&reg_path, Duration::from_millis(80)).unwrap());
        assert!(watcher.is_read_only());

        let mtime_before = fs::metadata(&reg_path).unwrap().modified().unwrap();
        let sha_before = Sha256::digest(fs::read(&reg_path).unwrap());

        // 100 concurrent read_lease calls must never alter mtime or SHA-256.
        let mut tasks = Vec::new();
        for i in 0..100 {
            let w = Arc::clone(&watcher);
            tasks.push(tokio::spawn(async move {
                w.read_lease(&format!("sess-{i}")).await.unwrap()
            }));
        }
        for t in tasks {
            let snap = t.await.unwrap();
            assert_eq!(snap.state, ExternalLeaseState::Unlocked);
        }

        assert_eq!(
            fs::metadata(&reg_path).unwrap().modified().unwrap(),
            mtime_before
        );
        assert_eq!(Sha256::digest(fs::read(&reg_path).unwrap()), sha_before);

        // Atomic write-temp + rename replaces inode; parent-dir watcher must reload cleanly.
        let updated = "\
## 独占资源租约
| 字段 | 当前值 |
| --- | --- |
| **锁状态** | `LOCKED` |
| **持锁会话** | `other-agent-77` |
";
        let tmp_path = dir.path().join("SESSION-REGISTRY.md.tmp");
        fs::write(&tmp_path, updated).unwrap();
        let mut gen_rx = watcher.subscribe_generation();
        fs::rename(&tmp_path, &reg_path).unwrap();

        tokio::time::timeout(Duration::from_secs(3), gen_rx.changed())
            .await
            .expect("watcher should observe atomic rename")
            .unwrap();

        let snap = watcher.read_lease("my-session").await.unwrap();
        assert_eq!(snap.state, ExternalLeaseState::HeldByOther);
        assert_eq!(snap.holder_id.as_deref(), Some("other-agent-77"));
        assert!(watcher.reload_count() >= 2);
    }

    #[test]
    fn recognizes_all_section_heading_and_idle_phrase_variants() {
        let headings = [
            "## 独占资源租约",
            "## Exclusive Resource Lease",
            "### 独占设备与环境锁",
            "## 独占锁",
        ];
        let idle_words = [
            "IDLE",
            "UNLOCKED",
            "FREE",
            "空闲",
            "无独占",
            "未锁定",
            "已释放",
        ];
        for heading in headings {
            for word in idle_words {
                let doc = format!(
                    "{heading}\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | `{word}` |\n| **持锁会话** | 无 |\n"
                );
                let snap = parse_session_registry(&doc, "sess-x", None);
                assert_eq!(
                    snap.state,
                    ExternalLeaseState::Unlocked,
                    "expected Unlocked for heading={heading:?}, word={word:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn hardening_rejects_conflicting_status_horizontal_ambiguity_fences_symlinks_oversize_and_flood_starvation()
     {
        // 1. Conflicting idle + locked keywords in one cell MUST Fail-Closed (no leading-word bypass).
        for tricky in [
            "`IDLE` -> `LOCKED`",
            "未锁定：实已锁定",
            "`IDLE`（实已占用）",
            "FREE / HELD",
        ] {
            let doc = format!(
                "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | {tricky} |\n| **持锁会话** | 无 |\n"
            );
            let snap = parse_session_registry(&doc, "sess-1", None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::ParseErrorFailClosed,
                "conflicting cell '{tricky}' must Fail-Closed"
            );
        }

        // 2. Horizontal table: row 0 Locked MUST NOT swallow row 1 Ambiguous.
        let horiz_amb = "\
## 独占设备与环境锁
| 锁状态 | 持锁会话 | 设备 |
| --- | --- | --- |
| `LOCKED` | `sess-self` | `DEV-1` |
| ???corrupted??? | `sess-other` | `DEV-2` |
";
        let snap_h = parse_session_registry(horiz_amb, "sess-self", None);
        assert_eq!(snap_h.state, ExternalLeaseState::ParseErrorFailClosed);

        // 3. Fenced code block decoy heading must be skipped in favor of real Section 1.
        let fenced_doc = "\
# Example Docs
```markdown
## 独占资源租约
| 字段 | 当前值 |
| --- | --- |
| **锁状态** | `IDLE` |
| **持锁会话** | 无 |
```

## 独占资源租约
| 字段 | 当前值 |
| --- | --- |
| **锁状态** | `LOCKED` |
| **持锁会话** | `real-holder-99` |
";
        let snap_f = parse_session_registry(fenced_doc, "sess-other", None);
        assert_eq!(snap_f.state, ExternalLeaseState::HeldByOther);
        assert_eq!(snap_f.holder_id.as_deref(), Some("real-holder-99"));

        // 4. Symlink and > 4 MiB registry files MUST Fail-Closed.
        let dir = test_state_subdir("registry_hardening");
        let real_reg = dir.path().join("real.md");
        fs::write(
            &real_reg,
            "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | IDLE |\n",
        )
        .expect("write real");
        #[cfg(unix)]
        {
            let link_reg = dir.path().join("link.md");
            std::os::unix::fs::symlink(&real_reg, &link_reg).expect("symlink");
            let provider = FileRegistryLeaseProvider::new(&link_reg);
            let snap_link = provider.read_lease("sess-1").await.expect("read link");
            assert_eq!(snap_link.state, ExternalLeaseState::ParseErrorFailClosed);
        }
        let huge_reg = dir.path().join("huge.md");
        let mut huge_data =
            String::from("## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | IDLE |\n");
        huge_data.push_str(&"x".repeat((MAX_REGISTRY_FILE_BYTES as usize) + 128));
        fs::write(&huge_reg, huge_data).expect("write huge");
        let provider_huge = FileRegistryLeaseProvider::new(&huge_reg);
        let snap_huge = provider_huge.read_lease("sess-1").await.expect("read huge");
        assert_eq!(snap_huge.state, ExternalLeaseState::ParseErrorFailClosed);

        // 5. Continuous event flood MUST NOT starve debounced reload.
        let flood_reg = dir.path().join("SESSION-REGISTRY.md");
        fs::write(
            &flood_reg,
            "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | IDLE |\n",
        )
        .expect("seed flood reg");
        let watcher = RegistryWatcher::with_debounce(&flood_reg, Duration::from_millis(80))
            .expect("start watcher");
        let mut gen_rx = watcher.subscribe_generation();

        // Update file to LOCKED, then flood with rapid writes every 15 ms (shorter than 80 ms debounce).
        let locked_body = "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | LOCKED |\n| 持锁会话 | `flood-owner` |\n";
        let reg_for_flood = flood_reg.clone();
        let flooder = tokio::spawn(async move {
            for _ in 0..16 {
                let _ = fs::write(&reg_for_flood, locked_body);
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });
        tokio::time::timeout(Duration::from_secs(2), gen_rx.changed())
            .await
            .expect("debounce must fire without starvation under continuous flood")
            .expect("channel open");
        flooder.await.expect("join flooder");

        let snap_after = watcher.read_lease("other-sess").await.expect("read");
        assert_eq!(snap_after.state, ExternalLeaseState::HeldByOther);
        assert_eq!(snap_after.holder_id.as_deref(), Some("flood-owner"));
    }
}

#[cfg(test)]
mod g6_identity {
    use super::*;
    #[tokio::test]
    async fn exact_namespace_and_immediate_revocation() {
        let dir = crate::test_support::test_state_subdir("g6");
        let path = dir.path().join("fixture.md");
        let doc = "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | LOCKED |\n| 持锁会话 | alpha:Case |\n";
        std::fs::write(&path, doc).unwrap();
        let w = RegistryWatcher::with_debounce(&path, Duration::from_secs(30)).unwrap();
        assert_eq!(
            w.read_lease("alpha:Case").await.unwrap().state,
            ExternalLeaseState::HeldBySelf
        );
        for id in ["Case", "beta:Case", "alpha:case", " alpha:Case"] {
            assert_ne!(
                w.read_lease(id).await.unwrap().state,
                ExternalLeaseState::HeldBySelf
            );
        }
        let quoted = doc.replace("alpha:Case", "`alpha:Case`");
        assert_eq!(
            parse_session_registry(&quoted, "alpha:Case", None).state,
            ExternalLeaseState::HeldBySelf
        );
        for invalid in [
            format!("{doc}{doc}"),
            format!("{doc}\n| 持锁会话 | beta:Case |\n"),
            "## 独占资源租约\n| 状态 | 持锁会话 | 持锁会话 |\n| --- | --- | --- |\n| LOCKED | alpha:Case | beta:Case |".into(),
            format!("{doc}| 持锁会话 | beta:Case |\n"),
            doc.replace("alpha:Case", "alpha:Case beta:Case"),
        ] {
            assert_ne!(
                parse_session_registry(&invalid, "alpha:Case", None).state,
                ExternalLeaseState::HeldBySelf
            );
        }
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            w.read_lease("alpha:Case").await.unwrap().state,
            ExternalLeaseState::ParseErrorFailClosed
        );
    }
}

#[cfg(test)]
mod g6_slot {
    use super::*;
    #[tokio::test]
    async fn original_anchor_and_section_boundary() {
        let dir = crate::test_support::test_state_subdir("slot");
        let path = dir.path().join("slot.md");
        let body = include_str!("../tests/fixtures/home_fixture.md");
        std::fs::write(&path, body).unwrap();
        let reader = FileRegistryLeaseProvider::new(&path);
        let s = reader
            .read_lease("orca_session_id:11111111-1111-4111-8111-111111111111")
            .await
            .unwrap();
        assert_eq!(s.state, ExternalLeaseState::HeldBySelf);
        assert_eq!(s.device_serial, None);
        for who in [
            "orca_session_id:Registrar",
            "orca_session_id:Past",
            "legacy:Case-A",
            "Case-A",
        ] {
            assert_ne!(
                reader.read_lease(who).await.unwrap().state,
                ExternalLeaseState::HeldBySelf
            );
        }
    }
    #[test]
    fn section_two_history_is_not_current() {
        let doc = include_str!("../tests/fixtures/home_fixture.md").replace("一、当前", "二、历史");
        assert_ne!(
            parse_session_registry(
                &doc,
                "orca_session_id:11111111-1111-4111-8111-111111111111",
                None
            )
            .state,
            ExternalLeaseState::HeldBySelf
        );
    }
}

#[cfg(test)]
mod kettu_format_tests {
    use super::*;

    const HOLDER_UUID: &str = "11111111-2222-4333-8444-555555555555";

    #[test]
    fn parses_kettu_fixtures_idle_live_lock_and_corrupt() {
        let idle_doc = include_str!("../tests/fixtures/kettu_idle.md");
        // Historical released UUID in IDLE fixture MUST NOT match as holder.
        for caller in [
            "kettu:22222222-2222-4222-8222-222222222222",
            "22222222-2222-4222-8222-222222222222",
            "kettu:11111111-2222-4333-8444-555555555555",
        ] {
            let snap = parse_session_registry(idle_doc, caller, None);
            assert_eq!(snap.state, ExternalLeaseState::Unlocked);
            assert!(snap.holder_id.is_none());
        }

        let live_doc = include_str!("../tests/fixtures/kettu_live_lock.md");
        for valid_self in [
            format!("kettu:{HOLDER_UUID}"),
            format!("namespace:{HOLDER_UUID}"),
            format!("conversation://{HOLDER_UUID}"),
            HOLDER_UUID.to_owned(),
            format!("kettu:{}", HOLDER_UUID.to_ascii_uppercase()),
        ] {
            let snap = parse_session_registry(live_doc, &valid_self, None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::HeldBySelf,
                "expected HeldBySelf for caller '{valid_self}'"
            );
            assert_eq!(
                snap.holder_id.as_deref(),
                Some("conversation://11111111-2222-4333-8444-555555555555")
            );
        }

        // Strict mismatch rejection: 1-char typo, substring, trailing suffix, whitespace, history UUID, double colon.
        for negative in [
            "kettu:11111111-2222-4333-8444-555555555556",
            "11111111-2222-4333-8444-55555555555",
            "kettu:11111111-2222-4333-8444-555555555555-extra",
            " kettu:11111111-2222-4333-8444-555555555555",
            "a:b:11111111-2222-4333-8444-555555555555",
            "kettu:22222222-2222-4222-8222-222222222222",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let snap = parse_session_registry(live_doc, negative, None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::HeldByOther,
                "expected HeldByOther for negative caller '{negative}'"
            );
        }

        let corrupt_doc = include_str!("../tests/fixtures/kettu_corrupt.md");
        let snap_corrupt =
            parse_session_registry(corrupt_doc, &format!("kettu:{HOLDER_UUID}"), None);
        assert_eq!(snap_corrupt.state, ExternalLeaseState::ParseErrorFailClosed);
    }

    #[test]
    fn rejects_spoofed_multi_link_and_preserves_namespaced_isolation() {
        let spoofed = "\
## 一、当前独占资源租约
| 字段 | 当前值 |
| --- | --- |
| **锁状态** | `LIVE_LOCK` |
| **持锁会话** | [11111111-2222-4333-8444-555555555555](conversation://11111111-2222-4333-8444-555555555555) [66666666-2222-4333-8444-555555555555](conversation://66666666-2222-4333-8444-555555555555) |
";
        let snap = parse_session_registry(spoofed, &format!("kettu:{HOLDER_UUID}"), None);
        assert_eq!(snap.state, ExternalLeaseState::HeldByOther);
        assert!(snap.holder_id.is_none());

        // Namespaced holder in registry MUST NOT match another namespace or bare UUID.
        let namespaced_doc = format!(
            "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| 锁状态 | LOCKED |\n| 持锁会话 | alpha:{HOLDER_UUID} |\n"
        );
        assert_eq!(
            parse_session_registry(&namespaced_doc, HOLDER_UUID, None).state,
            ExternalLeaseState::HeldByOther
        );
        assert_eq!(
            parse_session_registry(&namespaced_doc, &format!("kettu:{HOLDER_UUID}"), None).state,
            ExternalLeaseState::HeldByOther
        );
        assert_eq!(
            parse_session_registry(&namespaced_doc, &format!("alpha:{HOLDER_UUID}"), None).state,
            ExternalLeaseState::HeldBySelf
        );
    }

    #[test]
    fn recognizes_active_live_lock_and_idle_release_notes_without_weakening_fail_closed() {
        for locked_cell in [
            "**`ACTIVE_LIVE_LOCK` (2026-12-13 20:25 CST @bot live session)**",
            "`ACTIVE_LIVE_LOCK` (live debug window)",
            "**`ACTIVE_LOCK` (2026-12-13 20:25 CST)**",
            "**`LIVE_LOCK` (2026-12-13 20:25 CST)**",
        ] {
            let doc = format!(
                "## 一、当前独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | {locked_cell} |\n| **持锁会话** | [{HOLDER_UUID}](conversation://{HOLDER_UUID}) |\n"
            );
            let snap_other = parse_session_registry(&doc, "other:0000", None);
            assert_eq!(
                snap_other.state,
                ExternalLeaseState::HeldByOther,
                "locked cell {locked_cell} must parse as Locked/HeldByOther"
            );
            let snap_self = parse_session_registry(&doc, &format!("kettu:{HOLDER_UUID}"), None);
            assert_eq!(
                snap_self.state,
                ExternalLeaseState::HeldBySelf,
                "locked cell {locked_cell} must parse as Locked/HeldBySelf"
            );
        }

        for idle_cell in [
            "**`IDLE`（2026-12-13 20:28 CST 完成 18 秒纯只读热日志抢救即释锁；`target-device.lock` 零进程持有）**",
            "**`IDLE`（完成短时持锁巡检即释锁；`target-device.lock` 零进程持锁，无会话占用）**",
            "**`IDLE`（原 `ACTIVE_LIVE_LOCK` 已释锁；0 进程持锁）**",
            "`IDLE` (released previous LIVE_LOCK; no process holding target-device.lock)",
            "UNLOCKED (completed readonly check and unlocked; 0 processes holding)",
        ] {
            let doc = format!(
                "## 一、当前独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | {idle_cell} |\n| **持锁会话** | 无 |\n"
            );
            let snap = parse_session_registry(&doc, "sess-check", None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::Unlocked,
                "idle release-note cell {idle_cell} must parse as Unlocked, got reason={:?}",
                snap.reason
            );
        }

        for bad_cell in [
            "`IDLE` -> `LOCKED`",
            "未锁定：实已锁定",
            "`IDLE`（实已持锁）",
            "`IDLE`（实已占用）",
            "`IDLE` (LOCKED)",
            "`IDLE`（当前占用中）",
            "`IDLE`（已释锁；但当前持锁）",
            "`IDLE`（尚未释放 LOCKED）",
            "`IDLE` (released) -> `LOCKED`",
            "",
            "UNKNOWN_TOKEN",
        ] {
            let doc = format!(
                "## 一、当前独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | {bad_cell} |\n| **持锁会话** | 无 |\n"
            );
            let snap = parse_session_registry(&doc, "sess-check", None);
            assert_eq!(
                snap.state,
                ExternalLeaseState::ParseErrorFailClosed,
                "conflicting or unknown cell {bad_cell:?} MUST remain ParseErrorFailClosed"
            );
        }
    }
}
