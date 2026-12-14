// Apple Console.app grade virtualized multi-source log console (50k ring buffer):
// Structured query syntax (tag:, -tag:, pid:, domain:, source:, level:), regex mode,
// pause/resume buffering, bookmark dividers (Mark), .log/.jsonl export, multi-column layout,
// search match highlighting, and bottom Detail Drawer with one-click filter actions.

import {
  LOG_LEVEL_RANK,
  parseLogLineMetadata,
  type LogEntry,
  type LogLevelName,
  type LogSourceName,
  type LogsQueryParams,
} from '../api/client';
import { formatLocalTime, onLocaleChange, t } from '../i18n';
import { createIcon, setButtonIconLabel } from './icons';

const ALL_SOURCES: readonly LogSourceName[] = [
  'HILOG',
  'KMSG',
  'AVC',
  'PSTORE',
  'UEFILOG',
  'RECOVERY',
  'AGENT',
  'ADAPTER_DIAG',
];

const ALL_LEVELS: readonly LogLevelName[] = ['DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL'];
const MAX_STORED_LOGS = 50_000;
const LOG_BYTES = 32 * 1024 * 1024;
const encoder = new TextEncoder();
const sizes = new WeakMap<StoredLogEntry, number>();
function lineBytes(entry: StoredLogEntry): number {
  let bytes = sizes.get(entry);
  if (bytes === undefined) {
    bytes = encoder.encode(entry.line).byteLength;
    sizes.set(entry, bytes);
  }
  return bytes;
}

class LogRing {
  private slots: (StoredLogEntry | undefined)[] = [];
  private head = 0;
  length = 0;
  bytes = 0;
  constructor(entries: Iterable<StoredLogEntry> = []) {
    for (const entry of entries) this.push(entry);
  }
  at(i: number): StoredLogEntry | undefined {
    return i < 0 || i >= this.length ? undefined : this.slots[(this.head + i) % MAX_STORED_LOGS];
  }
  *[Symbol.iterator](): IterableIterator<StoredLogEntry> {
    for (let i = 0; i < this.length; ++i) yield this.at(i)!;
  }
  removeFirst(): StoredLogEntry {
    const old = this.slots[this.head]!;
    this.bytes -= lineBytes(old);
    this.slots[this.head] = undefined;
    this.head = (this.head + 1) % MAX_STORED_LOGS;
    this.length--;
    return old;
  }
  push(entry: StoredLogEntry, onEvict?: (old: StoredLogEntry) => void): void {
    const size = lineBytes(entry);
    if (size > LOG_BYTES) return;
    while (this.length && (this.length === MAX_STORED_LOGS || this.bytes + size > LOG_BYTES)) {
      const old = this.removeFirst();
      onEvict?.(old);
    }
    this.slots[(this.head + this.length++) % MAX_STORED_LOGS] = entry;
    this.bytes += size;
  }
}
export const LOG_RENDER_THROTTLE_MS = 200;
const RENDER_THROTTLE_MS = LOG_RENDER_THROTTLE_MS;
const ROW_HEIGHT_PX = 24;
const OVERSCAN_ROWS = 10;
export function logEventKey(e: LogEntry): string {
  return e.event_seq ? [e.boot_epoch, e.stream_epoch, e.event_seq].join('/')
    : [e.source, e.level, e.pts_us, e.wall_ts_ms, e.line].join('|');
}

export function compareLogEvents(a: LogEntry, b: LogEntry): number {
  if (a.event_seq && b.event_seq) return a.event_seq - b.event_seq;
  return (a.ingest_mono_us ?? 0) - (b.ingest_mono_us ?? 0);
}
export const MAX_WRAPPED_RENDER_ROWS = 500;

export type LogViewMode = 'all' | 'key';

interface StoredLogEntry extends LogEntry {
  isBookmark?: boolean;
  bookmarkIndex?: number;
}

export interface ParsedLogQuery {
  includeTags: string[];
  excludeTags: string[];
  pids: number[];
  domains: string[];
  sources: LogSourceName[];
  minLevel?: LogLevelName;
  excludeTerms: string[];
  textTerms: string[];
  rawTextPattern: string;
  regex: RegExp | null;
  regexError: string | null;
}

const KERNEL_FAULT_GUARD_RE =
  /panic|oops|\bbug:|oom|out of memory|segfault|watchdog timeout|hung_task|avc:|thermal shutdown|kernel_reset|soft lockup|hard lockup/i;

const DISPLAY_AND_HW_FAULT_GUARD_RE =
  /\[DPU-E\]|need_restart_dpu_display|dsi_tmg_te_det|dsi_hw_check_ulps|dpu_core_perf_exception|timeline_sync_workqueue|underflow|present_fence|RenderService|RSJankStats|ColorPicker:\s*fence wait failed|MergeMirrorFence|UpdatePeriodLocked|acquireFence not valid|VBST|voltage has dropped|commit\b.*\bFAILED/i;

const HAPTIC_ROUTINE_SPAM_RE = /\b[a-z0-9_]+-haptic\b/i;
const HAPTIC_FAULT_RE =
  /\b(fail(?:ed)?|err(?:or)?|drop(?:ped)?|timeout|vbst|fault|underflow|overcurrent|uvlo|ovp)\b/i;

const KERNEL_ROUTINE_POLLING_NOISE_RE =
  /\b(mca_[a-z0-9_]+|fuelgauge[a-z0-9_]*|sc6601a_[a-z0-9_]*|nu2115[a-z0-9_]*|ln8410[a-z0-9_]*|bq2597[a-z0-9_]*|dw_wdt.*feed wdt|feed wdt|batt_thermal\s+temp:|battery_temp|fg_read_[a-z0-9_]*|chg_status_poll)|\[mca\]\s*pd_class_sysfs_show/i;

const SYSTEM_ROUTINE_NOISE_RE =
  /GEXFrostedGlassBlurShaderFilter|ffrt_hcs_init.*init succ|(?:hidumper|ffrt_acc).*DevFFTS(?:Open|Init)|\bDevFFTS(?:Open|Init)\b|WMS:\s*GetAllSessionDumpInfo|HistogramClient.*initializeSharedMe|\[mdr\]:\s*mdr_recv_nl|\bmdr_recv_nl\b|\bwifiUTC\b/i;

const LEADING_DUPLICATE_TS_RE = /^(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+/;

// Hide only a parsed and corroborated HiLog header. The stored event stays verbatim.
function compactLine(entry: LogEntry): string {
  const line = entry.line.replace(LEADING_DUPLICATE_TS_RE, '');
  const match = /^(\d+)\s+(\d+)\s+[DIWEF]\s+/.exec(line);
  if (!match || +match[1]! !== entry.pid || +match[2]! !== entry.tid || !entry.tag) return line;
  const rest = line.slice(match[0].length);
  const name = entry.domain ? entry.domain + '/' + entry.tag : entry.tag;
  return rest.startsWith(name + ':') ? rest.slice(name.length + 1).trimStart() : line;
}

function isHapticRoutineDebugSpam(entry: LogEntry): boolean {
  if (entry.source !== 'KMSG' && entry.source !== 'HILOG') {
    return false;
  }
  if (entry.level !== 'DEBUG' && entry.level !== 'INFO') {
    return false;
  }
  if (!HAPTIC_ROUTINE_SPAM_RE.test(entry.line)) {
    return false;
  }
  return !HAPTIC_FAULT_RE.test(entry.line) && !DISPLAY_AND_HW_FAULT_GUARD_RE.test(entry.line);
}

export function isKernelRoutinePollingNoise(entry: LogEntry): boolean {
  if (entry.source !== 'KMSG') {
    return false;
  }
  if (
    entry.level === 'FATAL' ||
    KERNEL_FAULT_GUARD_RE.test(entry.line) ||
    DISPLAY_AND_HW_FAULT_GUARD_RE.test(entry.line)
  ) {
    return false;
  }
  if (isHapticRoutineDebugSpam(entry)) {
    return true;
  }
  return KERNEL_ROUTINE_POLLING_NOISE_RE.test(entry.line);
}

export function isRoutineSystemNoise(entry: LogEntry): boolean {
  if (
    entry.level === 'FATAL' ||
    entry.source === 'AVC' ||
    entry.source === 'PSTORE' ||
    entry.source === 'AGENT' ||
    entry.source === 'ADAPTER_DIAG'
  ) {
    return false;
  }
  if (
    KERNEL_FAULT_GUARD_RE.test(entry.line) ||
    DISPLAY_AND_HW_FAULT_GUARD_RE.test(entry.line)
  ) {
    return false;
  }
  if (isHapticRoutineDebugSpam(entry)) {
    return true;
  }
  if (isKernelRoutinePollingNoise(entry)) {
    return true;
  }
  if (entry.source === 'HILOG' || entry.source === 'KMSG') {
    return SYSTEM_ROUTINE_NOISE_RE.test(entry.line);
  }
  return false;
}

const STRUCTURED_TOKEN_RE = /^(-)?(tag|pid|domain|source|level):(.+)$/i;

function tokenizeQuery(raw: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) {
    out.push(cur);
  }
  return out;
}

export function parseStructuredLogQuery(rawQuery: string, regexMode: boolean): ParsedLogQuery {
  const trimmed = rawQuery.trim();
  const result: ParsedLogQuery = {
    includeTags: [],
    excludeTags: [],
    pids: [],
    domains: [],
    sources: [],
    excludeTerms: [],
    textTerms: [],
    rawTextPattern: '',
    regex: null,
    regexError: null,
  };
  if (!trimmed) {
    return result;
  }

  // If pure pipe-OR filter without structured tokens (e.g. "[dpu-e]|rsjankstats"), keep intact
  if (!regexMode && trimmed.includes('|') && !/(?:^|\s)-?(?:tag|pid|domain|source|level):/i.test(trimmed)) {
    result.rawTextPattern = trimmed.toLowerCase();
    result.textTerms = trimmed
      .split('|')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    return result;
  }

  if (regexMode && !/(?:^|\s)-?(?:tag|pid|domain|source|level):/i.test(trimmed)) {
    result.rawTextPattern = trimmed;
    try {
      result.regex = new RegExp(trimmed, 'i');
    } catch (err) {
      result.regexError = err instanceof Error ? err.message : String(err);
    }
    return result;
  }

  const tokens = tokenizeQuery(trimmed);
  const freeTerms: string[] = [];

  for (const tok of tokens) {
    const m = STRUCTURED_TOKEN_RE.exec(tok);
    if (m) {
      const neg = m[1] === '-';
      const field = m[2]!.toLowerCase();
      const val = m[3]!.trim();
      if (!val) continue;

      if (field === 'tag') {
        if (neg) result.excludeTags.push(val.toLowerCase());
        else result.includeTags.push(val.toLowerCase());
      } else if (field === 'pid') {
        const pidNum = Number.parseInt(val, 10);
        if (Number.isSafeInteger(pidNum)) result.pids.push(pidNum);
      } else if (field === 'domain') {
        result.domains.push(val.toLowerCase());
      } else if (field === 'source') {
        const upper = val.toUpperCase() as LogSourceName;
        if (ALL_SOURCES.includes(upper)) result.sources.push(upper);
      } else if (field === 'level') {
        const upper = val.toUpperCase() as LogLevelName;
        if (ALL_LEVELS.includes(upper)) result.minLevel = upper;
      }
      continue;
    }

    if (tok.startsWith('-') && tok.length > 1 && !regexMode) {
      result.excludeTerms.push(tok.slice(1).toLowerCase());
    } else {
      freeTerms.push(tok);
    }
  }

  if (freeTerms.length > 0) {
    const joined = freeTerms.join(' ');
    result.rawTextPattern = regexMode ? joined : joined.toLowerCase();
    if (regexMode) {
      try {
        result.regex = new RegExp(joined, 'i');
      } catch (err) {
        result.regexError = err instanceof Error ? err.message : String(err);
      }
    } else {
      result.textTerms = freeTerms.map((s) => s.toLowerCase());
    }
  }
  return result;
}

export function exportLogsAsText(entries: readonly LogEntry[]): string {
  return entries
    .map((e) => {
      const ts = formatLocalTime(e.wall_ts_ms, true);
      const pidTid = e.pid !== undefined ? (e.tid !== undefined ? `${e.pid}/${e.tid}` : String(e.pid)) : '-';
      const tagDomain = [e.domain, e.tag].filter(Boolean).join('/') || '-';
      return `${ts} [${e.source}] [${e.level}] [${pidTid}] [${tagDomain}] ${e.line}`;
    })
    .join('\n');
}

export function exportLogsAsJsonl(entries: readonly LogEntry[]): string {
  return entries
    .map((e) =>
      JSON.stringify({
        wall_ts_ms: e.wall_ts_ms,
        event_seq: e.event_seq, stream_epoch: e.stream_epoch, boot_epoch: e.boot_epoch,
        source_clock: e.source_clock, source_pts_us: e.source_pts_us,
        ingest_mono_us: e.ingest_mono_us, time_quality: e.time_quality,
        time: formatLocalTime(e.wall_ts_ms, true),
        source: e.source,
        level: e.level,
        pid: e.pid ?? null,
        tid: e.tid ?? null,
        domain: e.domain ?? null,
        tag: e.tag ?? null,
        line: e.line,
      }),
    )
    .join('\n');
}

function enrichEntryMetadata(entry: LogEntry): StoredLogEntry {
  if (entry.pid !== undefined || entry.tag !== undefined || entry.domain !== undefined) {
    return entry;
  }
  const parsed = parseLogLineMetadata(entry.source, entry.line);
  if (
    parsed.pid === undefined &&
    parsed.tid === undefined &&
    parsed.domain === undefined &&
    parsed.tag === undefined
  ) {
    return entry;
  }
  return { ...entry, ...parsed };
}

function appendHighlightedText(
  container: HTMLElement,
  text: string,
  query: ParsedLogQuery,
): void {
  let re: RegExp | null = null;
  if (query.regex) {
    const flags = query.regex.flags.includes('g') ? query.regex.flags : `${query.regex.flags}g`;
    re = new RegExp(query.regex.source, flags);
  } else if (query.textTerms.length > 0) {
    const escaped = query.textTerms
      .filter((term) => term.length > 0)
      .map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (escaped.length > 0) {
      re = new RegExp(`(${escaped.join('|')})`, 'gi');
    }
  }
  if (!re) {
    container.textContent = text;
    return;
  }

  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let safety = 0;
  while ((match = re.exec(text)) !== null && safety < 40) {
    safety += 1;
    if (match[0].length === 0) {
      re.lastIndex += 1;
      continue;
    }
    if (match.index > lastIdx) {
      container.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
    }
    const mark = document.createElement('mark');
    mark.className = 'log-hl';
    mark.textContent = match[0];
    container.appendChild(mark);
    lastIdx = match.index + match[0].length;
  }
  if (lastIdx === 0) {
    container.textContent = text;
    return;
  }
  if (lastIdx < text.length) {
    container.appendChild(document.createTextNode(text.slice(lastIdx)));
  }
}

export interface LogConsoleOptions {
  onRefresh?: (beforeSeq?: number) => Promise<void> | void;
  onEntryCountChange?: (total: number, errorCount: number) => void;
  onDetailDrawerVisibilityChange?: (open: boolean, drawerHeight: number) => void;
}

export class LogConsole {
  readonly element: HTMLElement;

  private readonly viewportEl: HTMLDivElement;
  private readonly spacerEl: HTMLDivElement;
  private readonly rowsLayerEl: HTMLDivElement;
  private readonly colHeaderEl: HTMLDivElement;
  private readonly more = document.createElement('details');
  private readonly moreLabel = document.createElement('summary');
  private readonly countBadgeEl: HTMLSpanElement;
  private readonly noiseCollapsedPillEl: HTMLSpanElement;
  private readonly sourceBannerEl: HTMLDivElement;
  private readonly sourceChipButtons = new Map<LogSourceName, HTMLButtonElement>();
  private readonly sourceDropdownBtn: HTMLButtonElement;
  private readonly sourceDropdownEl: HTMLDivElement;
  private readonly sourceCheckboxes = new Map<LogSourceName, HTMLInputElement>();
  private readonly levelSelectEl: HTMLSelectElement;
  focusSearch(): void { this.keywordInputEl.focus(); }

  private readonly keywordInputEl: HTMLInputElement;
  private readonly regexBtn: HTMLButtonElement;
  private readonly viewModeBtn: HTMLButtonElement;
  private readonly autoScrollBtn: HTMLButtonElement;
  private readonly pauseBtn: HTMLButtonElement;
  private readonly markBtn: HTMLButtonElement;
  private readonly exportBtn: HTMLButtonElement;
  private readonly exportMenuEl: HTMLDivElement;
  private readonly exportLogBtn: HTMLButtonElement;
  private readonly exportJsonlBtn: HTMLButtonElement;
  private readonly noiseFilterBtn: HTMLButtonElement;
  private readonly wrapBtn: HTMLButtonElement;
  private readonly olderBtn = document.createElement('button');
  private nextBefore?: number;
  private historyTotal = 0;
  private readonly refreshBtn: HTMLButtonElement;
  private readonly clearBtn: HTMLButtonElement;

  // Apple Console.app Bottom Detail Drawer
  private readonly detailDrawerEl: HTMLDivElement;
  private readonly detailTitleEl: HTMLSpanElement;
  private readonly detailMetaEl: HTMLDivElement;
  private readonly detailActionsEl: HTMLDivElement;
  private readonly detailBodyEl: HTMLPreElement;

  private readonly options: LogConsoleOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly onDocumentPointerdown: (event: Event) => void;

  private allEntries = new LogRing();
  private filteredEntries = new LogRing();
  private pausedBuffer = new LogRing();
  private seenKeys = new Set<string>();
  private expandedKeys = new Set<string>();
  private selectedKey: string | null = null;
  private selectedEntry: StoredLogEntry | null = null;

  private activeSources = new Set<LogSourceName>(ALL_SOURCES);
  private minLevel: LogLevelName = 'DEBUG';
  private viewMode: LogViewMode = 'all';
  private rawKeyword = '';
  private regexEnabled = false;
  private parsedQuery: ParsedLogQuery = parseStructuredLogQuery('', false);
  private autoScroll = true;
  private paused = false;
  private bookmarkSeq = 0;
  private noiseFilterEnabled = true;
  private collapsedNoiseCount = 0;
  private nonNoiseErrorCount = 0;
  private lastNotifiedTotal = -1;
  private lastNotifiedErrors = -1;
  private wrapLines = false;
  private wrapWindowEnd: number | null = null;
  private renderedWrapSlice: {
    startIdx: number;
    endIdx: number;
    firstEntry: StoredLogEntry | null;
    lastEntry: StoredLogEntry | null;
    selectedKey: string | null;
    querySig: string;
    localeRevision: number;
  } | null = null;
  private localeRevision = 0;
  private pipAvoidance = false;
  private sourcesMenuOpen = false;
  private exportMenuOpen = false;
  private lastRenderAtMs = 0;
  private pendingRenderTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: LogConsoleOptions = {}) {
    this.options = options;
    this.element = document.createElement('section');
    this.element.className = 'log-console';

    const toolbar = document.createElement('div');
    toolbar.className = 'log-toolbar';

    // Legacy source chip strip (kept hidden in 2.0 full console in favor of compact dropdown; synced 1:1)
    const sourceStrip = document.createElement('div');
    sourceStrip.className = 'log-source-strip';
    for (const src of ALL_SOURCES) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-toggle active';
      btn.dataset['source'] = src;
      btn.textContent = src;
      btn.addEventListener('click', () => {
        this.toggleSource(src);
      });
      this.sourceChipButtons.set(src, btn);
      sourceStrip.appendChild(btn);
    }

    const filterControls = document.createElement('div');
    filterControls.className = 'log-filter-controls';

    // Search + Regex (.*) integrated box
    const searchGroup = document.createElement('div');
    searchGroup.className = 'log-search-box';
    const searchIcon = createIcon('search', 14);
    searchIcon.classList.add('log-search-icon');

    this.keywordInputEl = document.createElement('input');
    this.keywordInputEl.type = 'search';
    this.keywordInputEl.className = 'input-compact log-keyword-input';
    this.keywordInputEl.addEventListener('input', () => {
      this.rawKeyword = this.keywordInputEl.value;
      clearTimeout(this.searchTimer);
      if (this.allEntries.length < 2000) this.reparseQueryAndRebuild();
      else this.searchTimer = setTimeout(() => this.reparseQueryAndRebuild(), 45);
    });

    this.regexBtn = document.createElement('button');
    this.regexBtn.type = 'button';
    this.regexBtn.className = 'log-regex-toggle';
    this.regexBtn.dataset['action'] = 'toggle-regex';
    this.regexBtn.setAttribute('aria-pressed', 'false');
    this.regexBtn.textContent = '.*';
    this.regexBtn.addEventListener('click', () => {
      this.setRegexEnabled(!this.regexEnabled);
    });
    searchGroup.append(searchIcon, this.keywordInputEl, this.regexBtn);

    // Compact Source multi-select dropdown (matches .select-compact Apple styling + chevron)
    const srcWrap = document.createElement('div');
    srcWrap.className = 'log-dropdown-wrap';
    this.sourceDropdownBtn = document.createElement('button');
    this.sourceDropdownBtn.type = 'button';
    this.sourceDropdownBtn.className = 'log-src-dropdown-btn';
    this.sourceDropdownBtn.dataset['action'] = 'toggle-sources-menu';
    this.sourceDropdownBtn.setAttribute('aria-expanded', 'false');
    this.sourceDropdownBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setSourcesMenuOpen(!this.sourcesMenuOpen);
    });

    this.sourceDropdownEl = document.createElement('div');
    this.sourceDropdownEl.className = 'sources-dropdown-popover';
    this.sourceDropdownEl.hidden = true;
    for (const src of ALL_SOURCES) {
      const item = document.createElement('label');
      item.className = 'sources-dropdown-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = true;
      cb.dataset['sourceCheckbox'] = src;
      cb.addEventListener('change', () => {
        this.toggleSource(src, cb.checked);
      });
      const txt = document.createElement('span');
      txt.textContent = src;
      item.append(cb, txt);
      this.sourceCheckboxes.set(src, cb);
      this.sourceDropdownEl.appendChild(item);
    }
    srcWrap.append(this.sourceDropdownBtn, this.sourceDropdownEl);

    this.levelSelectEl = document.createElement('select');
    this.levelSelectEl.className = 'select-compact';
    for (const lvl of ALL_LEVELS) {
      const opt = document.createElement('option');
      opt.value = lvl;
      opt.textContent = `>= ${lvl}`;
      this.levelSelectEl.appendChild(opt);
    }
    this.levelSelectEl.addEventListener('change', () => {
      this.minLevel = this.levelSelectEl.value as LogLevelName;
      this.rebuildFilter();
    });

    this.autoScrollBtn = document.createElement('button');
    this.autoScrollBtn.type = 'button';
    this.autoScrollBtn.className = 'btn btn-ghost btn-xs active';
    this.autoScrollBtn.dataset['action'] = 'follow-tail';
    this.autoScrollBtn.addEventListener('click', () => {
      this.autoScroll = !this.autoScroll;
      this.autoScrollBtn.classList.toggle('active', this.autoScroll);
      if (this.autoScroll) {
        this.wrapWindowEnd = null;
        this.scrollToBottom();
      } else if (this.wrapLines && this.wrapWindowEnd === null && this.filteredEntries.length > 0) {
        this.wrapWindowEnd = this.filteredEntries.length;
      }
    });

    this.pauseBtn = document.createElement('button');
    this.pauseBtn.type = 'button';
    this.pauseBtn.className = 'btn btn-ghost btn-xs';
    this.pauseBtn.dataset['action'] = 'toggle-pause';
    this.pauseBtn.setAttribute('aria-pressed', 'false');
    this.pauseBtn.addEventListener('click', () => {
      this.setPaused(!this.paused);
    });

    this.markBtn = document.createElement('button');
    this.markBtn.type = 'button';
    this.markBtn.className = 'btn btn-ghost btn-xs';
    this.markBtn.dataset['action'] = 'insert-mark';
    this.markBtn.addEventListener('click', () => {
      this.insertBookmark();
    });

    this.noiseFilterBtn = document.createElement('button');
    this.noiseFilterBtn.type = 'button';
    this.noiseFilterBtn.className = 'btn btn-ghost btn-xs active';
    this.noiseFilterBtn.dataset['action'] = 'toggle-noise-filter';
    this.noiseFilterBtn.dataset['noiseFilter'] = 'true';
    this.noiseFilterBtn.addEventListener('click', () => {
      this.setNoiseFilterEnabled(!this.noiseFilterEnabled);
    });

    this.viewModeBtn = document.createElement('button');
    this.viewModeBtn.type = 'button';
    this.viewModeBtn.className = 'btn btn-ghost btn-xs log-view-mode-btn';
    this.viewModeBtn.dataset['action'] = 'toggle-view-mode';
    this.viewModeBtn.dataset['logViewMode'] = 'all';
    this.viewModeBtn.addEventListener('click', () => {
      this.setViewMode(this.viewMode === 'all' ? 'key' : 'all');
    });

    this.wrapBtn = document.createElement('button');
    this.wrapBtn.type = 'button';
    this.wrapBtn.className = 'btn btn-ghost btn-xs';
    this.wrapBtn.dataset['action'] = 'toggle-wrap';
    this.wrapBtn.dataset['wrapEnabled'] = 'false';
    this.wrapBtn.addEventListener('click', () => {
      this.setWrapLines(!this.wrapLines);
    });

    // Export dropdown (.log / .jsonl)
    const exportWrap = document.createElement('div');
    exportWrap.className = 'log-dropdown-wrap';
    this.exportBtn = document.createElement('button');
    this.exportBtn.type = 'button';
    this.exportBtn.className = 'btn btn-ghost btn-xs';
    this.exportBtn.dataset['action'] = 'export-logs';
    this.exportBtn.setAttribute('aria-expanded', 'false');
    this.exportBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setExportMenuOpen(!this.exportMenuOpen);
    });

    this.exportMenuEl = document.createElement('div');
    this.exportMenuEl.className = 'sources-dropdown-popover export-dropdown-popover';
    this.exportMenuEl.hidden = true;

    this.exportLogBtn = document.createElement('button');
    this.exportLogBtn.type = 'button';
    this.exportLogBtn.className = 'popover-menu-item';
    this.exportLogBtn.dataset['action'] = 'export-log-text';
    this.exportLogBtn.addEventListener('click', () => {
      this.setExportMenuOpen(false);
      this.downloadExport('log');
    });

    this.exportJsonlBtn = document.createElement('button');
    this.exportJsonlBtn.type = 'button';
    this.exportJsonlBtn.className = 'popover-menu-item';
    this.exportJsonlBtn.dataset['action'] = 'export-log-jsonl';
    this.exportJsonlBtn.addEventListener('click', () => {
      this.setExportMenuOpen(false);
      this.downloadExport('jsonl');
    });

    this.exportMenuEl.append(this.exportLogBtn, this.exportJsonlBtn);
    exportWrap.append(this.exportBtn, this.exportMenuEl);

    this.olderBtn.type = 'button';
    this.olderBtn.className = 'btn btn-ghost btn-xs';
    this.olderBtn.dataset['action'] = 'older-logs';
    this.olderBtn.hidden = true;
    this.olderBtn.addEventListener('click', async () => {
      if (!this.nextBefore || this.olderBtn.disabled) return;
      this.olderBtn.disabled = true;
      try { await this.options.onRefresh?.(this.nextBefore); }
      finally { this.olderBtn.disabled = false; }
    });
    this.refreshBtn = document.createElement('button');
    this.refreshBtn.type = 'button';
    this.refreshBtn.className = 'btn btn-ghost btn-xs';
    this.refreshBtn.dataset['action'] = 'refresh-logs';
    this.refreshBtn.addEventListener('click', () => {
      void this.triggerRefresh();
    });

    this.clearBtn = document.createElement('button');
    this.clearBtn.type = 'button';
    this.clearBtn.className = 'btn btn-ghost btn-xs';
    this.clearBtn.dataset['action'] = 'clear-logs';
    this.clearBtn.addEventListener('click', () => {
      this.clear();
    });

    this.noiseCollapsedPillEl = document.createElement('span');
    this.noiseCollapsedPillEl.className = 'log-noise-pill';
    this.noiseCollapsedPillEl.dataset['noiseCollapsed'] = '0';
    this.noiseCollapsedPillEl.hidden = true;

    this.countBadgeEl = document.createElement('span');
    this.countBadgeEl.className = 'log-count-badge';
    this.countBadgeEl.textContent = '0 / 0';

    const makeToolbarSep = (): HTMLSpanElement => {
      const sep = document.createElement('span');
      sep.className = 'log-toolbar-sep';
      sep.setAttribute('aria-hidden', 'true');
      return sep;
    };

    this.more.className = 'log-dropdown-wrap log-more';
    this.moreLabel.className = 'btn btn-ghost btn-xs';
    this.moreLabel.append(createIcon('ellipsis', 16));
    const actions = document.createElement('div');
    actions.className = 'sources-dropdown-popover';
    actions.append(this.wrapBtn, this.refreshBtn, this.clearBtn);
    this.more.append(this.moreLabel, actions);
    this.more.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        this.more.open = false;
        this.moreLabel.focus();
        event.stopPropagation();
      }
    });
    actions.addEventListener('click', () => {
      this.more.open = false;
      this.moreLabel.focus();
    });
    filterControls.append(
      searchGroup, srcWrap, this.levelSelectEl, makeToolbarSep(),
      this.pauseBtn, this.markBtn, this.autoScrollBtn, makeToolbarSep(),
      this.noiseFilterBtn, this.viewModeBtn, makeToolbarSep(),
      exportWrap, this.more, this.olderBtn, this.noiseCollapsedPillEl, this.countBadgeEl,
    );

    this.sourceBannerEl = document.createElement('div');
    this.sourceBannerEl.className = 'log-source-banner';

    toolbar.append(sourceStrip, filterControls, this.sourceBannerEl);

    // Sticky Structured Multi-Column Header
    this.colHeaderEl = document.createElement('div');
    this.colHeaderEl.className = 'log-table-header';
    this.colHeaderEl.setAttribute('aria-hidden', 'true');

    this.viewportEl = document.createElement('div');
    this.viewportEl.className = 'log-viewport';
    this.viewportEl.addEventListener('scroll', () => {
      if (this.wrapLines) {
        return;
      }
      this.renderVisibleSlice();
    });

    this.spacerEl = document.createElement('div');
    this.spacerEl.className = 'log-virtual-spacer';

    this.rowsLayerEl = document.createElement('div');
    this.rowsLayerEl.className = 'log-virtual-rows';
    this.rowsLayerEl.addEventListener('click', (event: MouseEvent) => {
      const selection = window.getSelection?.()?.toString();
      if (selection && selection.length > 0) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const row = target?.closest('.log-row') as HTMLDivElement | null;
      if (row) {
        this.handleRowActivate(row);
      }
    });
    this.rowsLayerEl.addEventListener('keydown', (event: KeyboardEvent) => {
      if (!['Enter', ' ', 'ArrowUp', 'ArrowDown'].includes(event.key)) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const row = target?.closest('.log-row') as HTMLDivElement | null;
      if (!row) {
        return;
      }
      event.preventDefault();
      if (event.key.startsWith('Arrow')) {
        const step = event.key === 'ArrowUp' ? -1 : 1;
        let i = Number(row.dataset['entryIdx']) + step;
        while (this.filteredEntries.at(i)?.isBookmark && i >= 0) i += step;
        if (i < 0 || i >= this.filteredEntries.length) return;
        if (!this.wrapLines) {
          const { scrollTop, clientHeight } = this.viewportEl;
          this.viewportEl.scrollTop = Math.max((i + 1) * ROW_HEIGHT_PX - clientHeight, Math.min(i * ROW_HEIGHT_PX, scrollTop));
          this.renderVisibleSlice();
        }
        this.rowsLayerEl.querySelector<HTMLElement>('[data-entry-idx="' + i + '"]')?.focus();
        return;
      }
      this.handleRowActivate(row);
    });

    this.rowsLayerEl.addEventListener('focusin', event => {
      const row = (event.target as HTMLElement).closest<HTMLElement>('.log-row');
      if (!row) return;
      const old = this.rowsLayerEl.querySelector<HTMLElement>('.log-row[tabindex="0"]');
      if (old) old.tabIndex = -1;
      row.tabIndex = 0;
    });
    this.spacerEl.appendChild(this.rowsLayerEl);
    this.viewportEl.appendChild(this.spacerEl);

    // Apple Console.app Bottom Detail Drawer
    this.detailDrawerEl = document.createElement('div');
    this.detailDrawerEl.className = 'log-detail-drawer';
    this.detailDrawerEl.dataset['logDetailDrawer'] = 'true';
    this.detailDrawerEl.hidden = true;

    const detailHead = document.createElement('div');
    detailHead.className = 'log-detail-head';
    this.detailTitleEl = document.createElement('span');
    this.detailTitleEl.className = 'log-detail-title';
    this.detailActionsEl = document.createElement('div');
    this.detailActionsEl.className = 'log-detail-actions';
    detailHead.append(this.detailTitleEl, this.detailActionsEl);

    this.detailMetaEl = document.createElement('div');
    this.detailMetaEl.className = 'log-detail-meta';

    this.detailBodyEl = document.createElement('pre');
    this.detailBodyEl.className = 'log-detail-body';

    this.detailDrawerEl.append(detailHead, this.detailMetaEl, this.detailBodyEl);

    this.element.append(toolbar, this.colHeaderEl, this.viewportEl, this.detailDrawerEl);

    this.onDocumentPointerdown = (event: Event) => {
      const target = event.target as Node | null;
      if (!this.more.contains(target)) this.more.open = false;
      if (this.sourcesMenuOpen) {
        if (!target || (!this.sourceDropdownEl.contains(target) && !this.sourceDropdownBtn.contains(target))) {
          this.setSourcesMenuOpen(false);
        }
      }
      if (this.exportMenuOpen) {
        if (!target || (!this.exportMenuEl.contains(target) && !this.exportBtn.contains(target))) {
          this.setExportMenuOpen(false);
        }
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isWrapEnabled(): boolean {
    return this.wrapLines;
  }

  get isPipAvoidanceEnabled(): boolean {
    return this.pipAvoidance;
  }

  get isDetailDrawerOpen(): boolean {
    return !this.detailDrawerEl.hidden;
  }

  get detailDrawerHeight(): number {
    if (this.detailDrawerEl.hidden) {
      return 0;
    }
    return this.detailDrawerEl.offsetHeight || 182;
  }

  setPipAvoidance(enabled: boolean): void {
    const next = Boolean(enabled);
    this.pipAvoidance = next;
    this.detailDrawerEl.classList.toggle('has-pip-avoidance', next);
    this.detailDrawerEl.dataset['pipAvoidance'] = String(next);
  }

  get isNoiseFilterEnabled(): boolean {
    return this.noiseFilterEnabled;
  }

  get isPaused(): boolean {
    return this.paused;
  }

  get isRegexEnabled(): boolean {
    return this.regexEnabled;
  }

  get currentViewMode(): LogViewMode {
    return this.viewMode;
  }

  getCollapsedNoiseCount(): number {
    return this.collapsedNoiseCount;
  }

  getFilteredEntries(): readonly LogEntry[] {
    return [...this.filteredEntries].filter((e) => !e.isBookmark);
  }

  setRegexEnabled(enabled: boolean): void {
    this.regexEnabled = Boolean(enabled);
    this.regexBtn.classList.toggle('active', this.regexEnabled);
    this.regexBtn.setAttribute('aria-pressed', String(this.regexEnabled));
    this.reparseQueryAndRebuild();
  }

  setPaused(paused: boolean): void {
    const next = Boolean(paused);
    if (next === this.paused) return;
    this.paused = next;
    this.pauseBtn.classList.toggle('active', this.paused);
    this.pauseBtn.setAttribute('aria-pressed', String(this.paused));
    if (!this.paused && this.pausedBuffer.length > 0) {
      const queued = this.pausedBuffer;
      this.pausedBuffer = new LogRing();
      this.appendBatch([...queued]);
    }
    this.syncPauseButtonLabel();
  }

  insertBookmark(): void {
    this.bookmarkSeq += 1;
    const now = Date.now();
    const markEntry: StoredLogEntry = {
      source_id: 7,
      source: 'AGENT',
      level_id: 2,
      level: 'INFO',
      wall_ts_ms: now,
      pts_us: 0n,
      line: t('console.markLine', {
        index: this.bookmarkSeq,
        time: formatLocalTime(now, false),
      }),
      isBookmark: true,
      bookmarkIndex: this.bookmarkSeq,
    };
    this.allEntries.push(markEntry, this.evict);
    this.filteredEntries.push(markEntry);
    this.syncViewportHeight();
    if (this.autoScroll) {
      this.scrollToBottom();
    } else {
      this.renderVisibleSlice();
    }
  }

  private syncNoiseButton(): void {
    this.noiseFilterBtn.setAttribute('aria-pressed', String(this.noiseFilterEnabled));
    setButtonIconLabel(this.noiseFilterBtn, 'filter', t('logs.noiseFilter'), {
      variant: this.noiseFilterEnabled ? 'filled' : 'outline',
    });
  }

  setNoiseFilterEnabled(enabled: boolean): void {
    const next = Boolean(enabled);
    if (next === this.noiseFilterEnabled) {
      return;
    }
    this.noiseFilterEnabled = next;
    this.noiseFilterBtn.classList.toggle('active', next);
    this.syncNoiseButton();
    this.noiseFilterBtn.dataset['noiseFilter'] = String(next);
    this.rebuildFilter();
  }

  setViewMode(mode: LogViewMode): void {
    const next: LogViewMode = mode === 'key' ? 'key' : 'all';
    if (next === this.viewMode) {
      return;
    }
    this.viewMode = next;
    this.viewModeBtn.classList.toggle('active', next === 'key');
    this.viewModeBtn.dataset['logViewMode'] = next;
    this.viewModeBtn.textContent = next === 'key' ? t('logs.viewKey') : t('logs.viewAll');
    this.rebuildFilter();
  }

  setWrapLines(enabled: boolean): void {
    const next = Boolean(enabled);
    const prevWrapStart = this.renderedWrapSlice?.startIdx ?? 0;
    let resetWrapScrollTop = false;
    let restoreVirtualScrollTop: number | null = null;
    if (next && !this.wrapLines) {
      if (this.autoScroll) {
        this.wrapWindowEnd = null;
      } else {
        const currentFirst = Math.max(0, Math.floor(this.viewportEl.scrollTop / ROW_HEIGHT_PX));
        const anchorEnd = Math.min(
          this.filteredEntries.length,
          currentFirst + MAX_WRAPPED_RENDER_ROWS,
        );
        this.wrapWindowEnd = this.filteredEntries.length > 0 ? anchorEnd : null;
        resetWrapScrollTop = true;
      }
    } else if (!next && this.wrapLines) {
      this.wrapWindowEnd = null;
      if (!this.autoScroll && prevWrapStart > 0) {
        restoreVirtualScrollTop = prevWrapStart * ROW_HEIGHT_PX;
      }
    }
    this.wrapLines = next;
    this.renderedWrapSlice = null;
    this.wrapBtn.classList.toggle('active', this.wrapLines);
    this.wrapBtn.dataset['wrapEnabled'] = String(this.wrapLines);
    this.element.classList.toggle('is-wrap', this.wrapLines);
    this.element.dataset['wrap'] = String(this.wrapLines);
    this.viewportEl.classList.toggle('is-wrap', this.wrapLines);
    this.syncViewportHeight();
    if (this.autoScroll) {
      this.scrollToBottom();
    } else {
      if (restoreVirtualScrollTop !== null) {
        this.viewportEl.scrollTop = restoreVirtualScrollTop;
      }
      this.renderVisibleSlice();
      if (resetWrapScrollTop) {
        this.viewportEl.scrollTop = 0;
      }
    }
  }

  private isCountedErrorEntry(entry: StoredLogEntry): boolean {
    return (
      !entry.isBookmark &&
      (entry.level === 'ERROR' || entry.level === 'FATAL') &&
      !isRoutineSystemNoise(entry)
    );
  }

  private formatQueryToken(prefix: string, rawVal: string): string {
    const val = rawVal.trim();
    if (!val) return '';
    return /\s/.test(val) ? `${prefix}"${val.replace(/"/g, '')}"` : `${prefix}${val}`;
  }

  getActiveBackendQueryParams(limit = 500): LogsQueryParams {
    const q = this.parsedQuery;
    const sources =
      q.sources.length > 0
        ? q.sources
        : this.activeSources.size < ALL_SOURCES.length
          ? Array.from(this.activeSources)
          : undefined;
    const effectiveMinLevel =
      q.minLevel && LOG_LEVEL_RANK[q.minLevel] > LOG_LEVEL_RANK[this.minLevel]
        ? q.minLevel
        : this.minLevel !== 'DEBUG'
          ? this.minLevel
          : undefined;
    // Multi-term, regular expression and metadata matches are refined locally.
    return {
      limit,
      ...(sources && sources.length > 0 ? { sources } : {}),
      ...(effectiveMinLevel ? { min_level: effectiveMinLevel } : {}),
      ...(q.excludeTags.length ? { exclude_tag: q.excludeTags.join(',') } : {}),
      ...(q.includeTags.length === 1 ? { tag: q.includeTags[0] } : {}),
      ...(q.pids.length === 1 ? { pid: q.pids[0] } : {}),
      ...(q.domains.length === 1 ? { domain: q.domains[0] } : {}),
    };
  }

  append(rawEntry: LogEntry): void {
    const entry = enrichEntryMetadata(rawEntry);
    if (lineBytes(entry) > LOG_BYTES) return;
    const key = this.makeDedupKey(entry);
    if (this.seenKeys.has(key)) {
      return;
    }
    if (this.paused) {
      this.pausedBuffer.push(entry);
      this.scheduleLiveRender();
      return;
    }

    this.seenKeys.add(key);
    this.allEntries.push(entry, this.evict);
    if (this.isCountedErrorEntry(entry)) this.nonNoiseErrorCount++;
    if (this.matchesBaseFilter(entry)) {
      if (this.noiseFilterEnabled && isRoutineSystemNoise(entry)) this.collapsedNoiseCount++;
      else {
        this.filteredEntries.push(entry);
        if (this.filteredEntries.length === 1) this.lastRenderAtMs = 0;
      }
    }
    if (!this.batching) {
      if (this.allEntries.length <= 50 && !this.element.closest('[hidden]')) this.updateCountBadge();
      if (this.lastNotifiedErrors !== this.nonNoiseErrorCount) this.notifyCountChange();
      this.scheduleLiveRender();
    }
  }

  private readonly evict = (old: StoredLogEntry): void => {
    const key = this.makeDedupKey(old);
    this.seenKeys.delete(key);
    this.expandedKeys.delete(key);
    if (this.selectedKey === key) {
      this.selectedKey = this.selectedEntry = null;
      this.renderDetailDrawer();
    }
    if (this.isCountedErrorEntry(old)) this.nonNoiseErrorCount--;
    if (this.filteredEntries.at(0) === old) {
      this.filteredEntries.removeFirst();
      if (this.wrapWindowEnd !== null) this.wrapWindowEnd = Math.max(1, this.wrapWindowEnd - 1);
      if (!this.autoScroll && !this.wrapLines) this.viewportEl.scrollTop = Math.max(0, this.viewportEl.scrollTop - ROW_HEIGHT_PX);
    } else if (this.noiseFilterEnabled && this.matchesBaseFilter(old) && isRoutineSystemNoise(old)) {
      this.collapsedNoiseCount--;
    }
  };

  private batching = false;
  appendBatch(entries: readonly LogEntry[]): void {
    this.batching = true;
    try { for (const entry of entries) this.append(entry); }
    finally { this.batching = false; }
    this.flushView();
  }

  setHistoryPage(total: number, next: number | null | undefined, older: boolean): void {
    if (!older) this.historyTotal = total;
    this.nextBefore = next ?? undefined;
    this.olderBtn.hidden = !next;
    this.updateCountBadge();
  }

  mergeHistory(entries: readonly LogEntry[]): void {
    if (entries.length === 0) {
      return;
    }
    const combined = [...entries.map(enrichEntryMetadata), ...this.allEntries];
    const seen = new Set<string>();
    const deduped: StoredLogEntry[] = [];
    for (const item of combined) {
      if (item.isBookmark) {
        deduped.push(item);
        continue;
      }
      const key = this.makeDedupKey(item);
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(item);
      }
    }
    deduped.sort(compareLogEvents);
    if (deduped.length > MAX_STORED_LOGS) {
      deduped.splice(0, deduped.length - MAX_STORED_LOGS);
    }
    this.allEntries = new LogRing(deduped);
    this.rebuildDedupIndex();
    this.rebuildFilter();
    this.notifyCountChange();
  }

  clear(): void {
    this.setHistoryPage(0, undefined, false);
    clearTimeout(this.searchTimer);
    this.cancelPendingRender();
    this.allEntries = new LogRing();
    this.filteredEntries = new LogRing();
    this.pausedBuffer = new LogRing();
    this.seenKeys.clear();
    this.expandedKeys.clear();
    this.selectedKey = null;
    this.selectedEntry = null;
    const wasDrawerOpen = !this.detailDrawerEl.hidden;
    this.detailDrawerEl.hidden = true;
    if (wasDrawerOpen) {
      this.options.onDetailDrawerVisibilityChange?.(false, 0);
    }
    this.collapsedNoiseCount = 0;
    this.nonNoiseErrorCount = 0;

    this.lastRenderAtMs = 0;
    this.wrapWindowEnd = null;
    this.renderedWrapSlice = null;
    this.syncPauseButtonLabel();
    this.syncViewportHeight();
    this.renderVisibleSlice();
    this.notifyCountChange();
  }

  getFilteredCount(): number {
    return this.filteredEntries.length;
  }

  getTotalCount(): number {
    return this.allEntries.length;
  }

  setFilter(opts: {
    sources?: LogSourceName[];
    minLevel?: LogLevelName;
    keyword?: string;
    regex?: boolean;
  }): void {
    if (opts.sources) {
      this.activeSources = new Set(opts.sources);
      this.syncSourceControls();
    }
    if (opts.minLevel) {
      this.minLevel = opts.minLevel;
      this.levelSelectEl.value = opts.minLevel;
    }
    if (opts.regex !== undefined) {
      this.regexEnabled = Boolean(opts.regex);
      this.regexBtn.classList.toggle('active', this.regexEnabled);
      this.regexBtn.setAttribute('aria-pressed', String(this.regexEnabled));
    }
    if (opts.keyword !== undefined) {
      this.rawKeyword = opts.keyword;
      this.keywordInputEl.value = opts.keyword;
    }
    this.reparseQueryAndRebuild();
  }

  appendQueryToken(token: string): void {
    const cleanTok = token.trim();
    if (!cleanTok) return;
    const existing = this.rawKeyword.trim();
    let parts = existing ? tokenizeQuery(existing) : [];
    const normalized = cleanTok.toLowerCase();
    // Remove direct opposite tag conflict (e.g., adding -tag:Foo drops tag:Foo)
    if (normalized.startsWith('-tag:')) {
      const positive = normalized.slice(1);
      parts = parts.filter((p) => p.toLowerCase() !== positive);
    } else if (normalized.startsWith('tag:')) {
      const negative = `-${normalized}`;
      parts = parts.filter((p) => p.toLowerCase() !== negative);
    }
    const formattedParts = parts.map((p) => (/\s/.test(p) ? `"${p}"` : p));
    if (!parts.some((p) => p.toLowerCase() === normalized)) {
      formattedParts.push(cleanTok);
    }
    this.setFilter({ keyword: formattedParts.join(' ') });
  }

  selectRowByIndex(index: number): void {
    const entry = this.filteredEntries.at(index);
    if (!entry || entry.isBookmark) return;
    this.selectedKey = this.makeDedupKey(entry);
    this.selectedEntry = entry;
    this.renderDetailDrawer();
    this.renderVisibleSlice();
  }

  closeDetailDrawer(): void {
    const wasOpen = !this.detailDrawerEl.hidden;
    this.selectedKey = null;
    this.selectedEntry = null;
    this.detailDrawerEl.hidden = true;
    if (wasOpen) {
      this.options.onDetailDrawerVisibilityChange?.(false, 0);
    }
    this.renderVisibleSlice();
  }

  dispose(): void {
    clearTimeout(this.searchTimer);
    this.cancelPendingRender();
    this.unsubscribeLocale();
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
  }

  private notifyCountChange(): void {
    if (!this.options.onEntryCountChange) return;
    const total = this.allEntries.length;
    const errCount = this.nonNoiseErrorCount;
    if (total === this.lastNotifiedTotal && errCount === this.lastNotifiedErrors) {
      return;
    }
    this.lastNotifiedTotal = total;
    this.lastNotifiedErrors = errCount;
    this.options.onEntryCountChange(total, errCount);
  }

  private toggleSource(src: LogSourceName, force?: boolean): void {
    const next = force !== undefined ? force : !this.activeSources.has(src);
    if (next) {
      this.activeSources.add(src);
    } else {
      this.activeSources.delete(src);
    }
    this.syncSourceControls();
    this.rebuildFilter();
  }

  private syncSourceControls(): void {
    for (const [src, btn] of this.sourceChipButtons.entries()) {
      btn.classList.toggle('active', this.activeSources.has(src));
    }
    for (const [src, cb] of this.sourceCheckboxes.entries()) {
      cb.checked = this.activeSources.has(src);
    }
    const count = this.activeSources.size;
    const labelSpan = document.createElement('span');
    labelSpan.className = 'log-src-dropdown-label';
    labelSpan.textContent =
      count === ALL_SOURCES.length ? t('console.sourcesAll') : t('console.sourcesBtn', { count });
    const caret = createIcon('chevron-down', 12);
    caret.classList.add('log-src-dropdown-caret');
    this.sourceDropdownBtn.replaceChildren(labelSpan, caret);
  }

  private setSourcesMenuOpen(open: boolean): void {
    this.sourcesMenuOpen = Boolean(open);
    this.sourceDropdownEl.hidden = !this.sourcesMenuOpen;
    this.sourceDropdownBtn.classList.toggle('active', this.sourcesMenuOpen);
    this.sourceDropdownBtn.setAttribute('aria-expanded', String(this.sourcesMenuOpen));
  }

  private setExportMenuOpen(open: boolean): void {
    this.exportMenuOpen = Boolean(open);
    this.exportMenuEl.hidden = !this.exportMenuOpen;
    this.exportBtn.classList.toggle('active', this.exportMenuOpen);
    this.exportBtn.setAttribute('aria-expanded', String(this.exportMenuOpen));
  }

  private downloadExport(format: 'log' | 'jsonl'): void {
    const entries = this.getFilteredEntries();
    const content = format === 'jsonl' ? exportLogsAsJsonl(entries) : exportLogsAsText(entries);
    const mime = format === 'jsonl' ? 'application/x-ndjson' : 'text/plain;charset=utf-8';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = `uniodeck-logs-${Date.now()}.${format}`;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      setTimeout(() => {
        try {
          URL.revokeObjectURL(url);
        } catch {
          // Ignore revoke failure in synthetic DOM environments.
        }
      }, 200);
    }
  }

  private reparseQueryAndRebuild(): void {
    this.nextBefore = undefined;
    this.olderBtn.hidden = true;
    this.parsedQuery = parseStructuredLogQuery(this.rawKeyword, this.regexEnabled);
    const hasRegexError = Boolean(this.parsedQuery.regexError);
    this.keywordInputEl.classList.toggle('is-invalid', hasRegexError);
    this.keywordInputEl.title = hasRegexError
      ? `${t('console.regexInvalid')}: ${this.parsedQuery.regexError}`
      : '';
    this.rebuildFilter();
  }

  private searchTimer?: ReturnType<typeof setTimeout>;
  refreshVisible(): void {
    if (!this.element.closest('[hidden]')) this.flushView();
  }

  private flushView(): void {
    this.notifyCountChange();
    if (this.element.closest('[hidden]')) return;
    if (this.paused) { this.syncPauseButtonLabel(); return; }
    this.syncViewportHeight();
    if (this.autoScroll) this.scrollToBottom();
    else this.renderVisibleSlice();
  }

  private cancelPendingRender(): void {
    if (this.pendingRenderTimer !== null) {
      clearTimeout(this.pendingRenderTimer);
      this.pendingRenderTimer = null;
    }
  }

  private scheduleLiveRender(): void {
    const now = performance.now();
    if (this.lastRenderAtMs === 0 || now - this.lastRenderAtMs >= RENDER_THROTTLE_MS) {
      this.cancelPendingRender();
      this.lastRenderAtMs = now;
      this.flushView();
      return;
    }
    if (this.pendingRenderTimer === null) {
      const waitMs = Math.max(16, Math.ceil(RENDER_THROTTLE_MS - (now - this.lastRenderAtMs)));
      this.pendingRenderTimer = setTimeout(() => {
        this.pendingRenderTimer = null;
        this.lastRenderAtMs = performance.now();
        this.flushView();
      }, waitMs);
    }
  }

  private syncPauseButtonLabel(): void {
    if (this.paused) {
      const label =
        this.pausedBuffer.length > 0
          ? t('console.pausedBadge', { count: this.pausedBuffer.length })
          : t('console.resume');
      setButtonIconLabel(this.pauseBtn, 'play', label, { size: 14, variant: 'filled' });
    } else {
      setButtonIconLabel(this.pauseBtn, 'pause', t('console.pause'), { size: 14, variant: 'filled' });
    }
  }

  private renderColumnHeader(): void {
    const cols: Array<[string, string]> = [
      ['log-head-ts', t('console.colTime')],
      ['log-head-src', t('console.colSource')],
      ['log-head-pid', t('console.colPidTid')],
      ['log-head-tag', t('console.colTagDomain')],
      ['log-head-lvl', t('console.colLevel')],
      ['log-head-msg', t('console.colMessage')],
    ];
    this.colHeaderEl.replaceChildren();
    for (const [cls, label] of cols) {
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = label;
      this.colHeaderEl.appendChild(span);
    }
  }

  private applyLocale(): void {
    this.moreLabel.title = t('logs.more');
    this.moreLabel.setAttribute('aria-label', this.moreLabel.title);
    this.localeRevision += 1;
    this.element.setAttribute('aria-label', t('logs.ariaLabel'));
    this.levelSelectEl.setAttribute('aria-label', t('logs.minLevelAria'));
    this.keywordInputEl.placeholder = t('console.searchPlaceholder');
    this.keywordInputEl.setAttribute('aria-label', t('logs.keywordAria'));
    this.regexBtn.title = t('console.regexTitle');
    this.autoScrollBtn.textContent = t('logs.followTail');
    this.syncPauseButtonLabel();
    setButtonIconLabel(this.markBtn, 'bookmark', t('console.mark'), { size: 12 });
    setButtonIconLabel(this.exportBtn, 'download', t('console.export'), { size: 12 });
    this.exportLogBtn.textContent = t('console.exportLog');
    this.exportJsonlBtn.textContent = t('console.exportJsonl');
    this.syncNoiseButton();
    this.noiseFilterBtn.title = t('logs.noiseFilterTitle');
    this.viewModeBtn.textContent = this.viewMode === 'key' ? t('logs.viewKey') : t('logs.viewAll');
    this.viewModeBtn.title = t('logs.viewModeTitle');
    this.sourceBannerEl.textContent = t('logs.sourceNotice');
    this.wrapBtn.textContent = t('logs.wrap');
    this.wrapBtn.title = t('logs.wrapTitle');
    this.olderBtn.textContent = t('logs.older');
    this.refreshBtn.textContent = t('logs.refresh');
    this.clearBtn.textContent = t('logs.clear');
    this.syncSourceControls();
    this.renderColumnHeader();
    this.updateCountBadge();
    if (this.selectedEntry) {
      this.renderDetailDrawer();
    }
    if (this.filteredEntries.length === 0 || (this.wrapLines && this.filteredEntries.length > MAX_WRAPPED_RENDER_ROWS)) {
      this.renderVisibleSlice();
    }
  }

  private makeDedupKey(entry: StoredLogEntry): string {
    if (entry.isBookmark) {
      return `bookmark|${entry.bookmarkIndex ?? entry.wall_ts_ms}`;
    }
    return logEventKey(entry);
  }

  private rebuildDedupIndex(): void {
    this.seenKeys.clear();

    let errCount = 0;
    for (const item of this.allEntries) {
      this.seenKeys.add(this.makeDedupKey(item));
      if (this.isCountedErrorEntry(item)) {
        errCount += 1;
      }
    }

    this.nonNoiseErrorCount = errCount;
  }

  private async triggerRefresh(): Promise<void> {
    if (!this.options.onRefresh) {
      return;
    }
    this.refreshBtn.disabled = true;
    try {
      await this.options.onRefresh();
    } finally {
      this.refreshBtn.disabled = false;
    }
  }

  private matchesBaseFilter(entry: StoredLogEntry): boolean {
    if (entry.isBookmark) {
      return true;
    }
    if (!this.activeSources.has(entry.source)) {
      return false;
    }
    if (LOG_LEVEL_RANK[entry.level] < LOG_LEVEL_RANK[this.minLevel]) {
      return false;
    }
    if (this.viewMode === 'key') {
      const isKeySource =
        entry.source === 'AGENT' ||
        entry.source === 'ADAPTER_DIAG' ||
        entry.source === 'AVC' ||
        entry.source === 'PSTORE';
      const isKeyLevel =
        entry.level === 'FATAL' || (entry.level === 'ERROR' && !isRoutineSystemNoise(entry));
      const isFaultLine =
        KERNEL_FAULT_GUARD_RE.test(entry.line) || DISPLAY_AND_HW_FAULT_GUARD_RE.test(entry.line);
      if (!isKeySource && !isKeyLevel && !isFaultLine) {
        return false;
      }
    }

    const q = this.parsedQuery;
    if (q.sources.length > 0 && !q.sources.includes(entry.source)) {
      return false;
    }
    if (q.minLevel && LOG_LEVEL_RANK[entry.level] < LOG_LEVEL_RANK[q.minLevel]) {
      return false;
    }
    if (q.pids.length > 0) {
      if (entry.pid === undefined || !q.pids.includes(entry.pid)) {
        return false;
      }
    }
    const needsDomainOrTag =
      q.domains.length > 0 || q.includeTags.length > 0 || q.excludeTags.length > 0;
    const needsHay = q.excludeTerms.length > 0 || (!q.regex && q.textTerms.length > 0);
    if (!needsDomainOrTag && !needsHay && !q.regex) {
      return true;
    }

    if (needsDomainOrTag) {
      const tagLower = (entry.tag ?? '').toLowerCase();
      const domainLower = (entry.domain ?? '').toLowerCase();
      if (q.domains.length > 0) {
        if (!domainLower || !q.domains.some((d) => domainLower.includes(d))) {
          return false;
        }
      }
      if (q.includeTags.length > 0) {
        if (!tagLower || !q.includeTags.some((tg) => tagLower.includes(tg))) {
          return false;
        }
      }
      if (q.excludeTags.length > 0) {
        if (tagLower && q.excludeTags.some((tg) => tagLower.includes(tg))) {
          return false;
        }
      }
    }

    if (needsHay) {
      const hay = `${entry.source} ${entry.level} ${entry.domain ?? ''} ${entry.tag ?? ''} ${entry.line}`.toLowerCase();
      if (q.excludeTerms.length > 0) {
        if (q.excludeTerms.some((term) => entry.line.toLowerCase().includes(term))) {
          return false;
        }
      }
      if (!q.regex && q.textTerms.length > 0) {
        if (q.rawTextPattern.includes('|')) {
          if (!q.textTerms.some((part) => hay.includes(part))) {
            return false;
          }
        } else {
          if (!q.textTerms.every((part) => hay.includes(part))) {
            return false;
          }
        }
      }
    }

    if (q.regex) {
      const rawHay = `${entry.source} ${entry.level} ${entry.domain ?? ''} ${entry.tag ?? ''} ${entry.line}`;
      if (!q.regex.test(rawHay)) {
        return false;
      }
    }
    return true;
  }

  private handleRowActivate(row: HTMLDivElement): void {
    const rowKey = row.dataset['rowKey'];
    if (!rowKey || row.classList.contains('log-bookmark-row')) {
      return;
    }

    // Preserve standalone click-to-expand contract on collapsed rows
    if (!this.wrapLines) {
      const nextExpanded = !this.expandedKeys.has(rowKey);
      if (nextExpanded) {
        this.expandedKeys.add(rowKey);
        row.classList.add('is-expanded');
        row.style.height = ROW_HEIGHT_PX + 'px';
      } else {
        this.expandedKeys.delete(rowKey);
        row.classList.remove('is-expanded');
        row.style.height = `${ROW_HEIGHT_PX}px`;
      }
      row.setAttribute('aria-expanded', String(nextExpanded));
      row.dataset['expanded'] = String(nextExpanded);
      this.syncViewportHeight();
    }

    // Select entry and open Apple Console.app bottom detail drawer
    const idx = Number.parseInt(row.dataset['entryIdx'] ?? '-1', 10);
    const candidate = this.filteredEntries.at(idx);
    const entry = candidate && this.makeDedupKey(candidate) === rowKey ? candidate :
      Array.from(this.filteredEntries).find(item => this.makeDedupKey(item) === rowKey);
    if (entry && !entry.isBookmark) {
      this.selectedKey = rowKey;
      this.selectedEntry = entry;
      if (this.renderedWrapSlice) {
        this.renderedWrapSlice.selectedKey = rowKey;
      }
      this.renderDetailDrawer();
      const prevSelected = this.rowsLayerEl.querySelector('.log-row.is-selected');
      if (prevSelected && prevSelected !== row) {
        prevSelected.classList.remove('is-selected');
      }
      row.classList.add('is-selected');
    }
  }

  private renderDetailDrawer(): void {
    const entry = this.selectedEntry;
    const wasOpen = !this.detailDrawerEl.hidden;
    if (!entry) {
      this.detailDrawerEl.hidden = true;
      if (wasOpen) {
        this.options.onDetailDrawerVisibilityChange?.(false, 0);
      }
      return;
    }
    this.detailDrawerEl.hidden = false;
    if (!wasOpen) {
      this.options.onDetailDrawerVisibilityChange?.(true, this.detailDrawerHeight);
    }
    this.detailTitleEl.textContent = t('console.detailTitle');

    this.detailActionsEl.replaceChildren();
    if (entry.tag) {
      const onlyTagBtn = document.createElement('button');
      onlyTagBtn.type = 'button';
      onlyTagBtn.className = 'btn btn-ghost btn-xs';
      onlyTagBtn.dataset['action'] = 'detail-only-tag';
      onlyTagBtn.textContent = `${t('console.detailOnlyTag')}: ${entry.tag}`;
      onlyTagBtn.addEventListener('click', () => {
        this.setFilter({ keyword: this.formatQueryToken('tag:', entry.tag!) });
      });

      const exclTagBtn = document.createElement('button');
      exclTagBtn.type = 'button';
      exclTagBtn.className = 'btn btn-ghost btn-xs';
      exclTagBtn.dataset['action'] = 'detail-exclude-tag';
      exclTagBtn.textContent = `${t('console.detailExcludeTag')}: ${entry.tag}`;
      exclTagBtn.addEventListener('click', () => {
        this.appendQueryToken(this.formatQueryToken('-tag:', entry.tag!));
      });

      this.detailActionsEl.append(onlyTagBtn, exclTagBtn);
    }
    if (entry.pid !== undefined) {
      const onlyPidBtn = document.createElement('button');
      onlyPidBtn.type = 'button';
      onlyPidBtn.className = 'btn btn-ghost btn-xs';
      onlyPidBtn.dataset['action'] = 'detail-only-pid';
      onlyPidBtn.textContent = `${t('console.detailOnlyPid')}: ${entry.pid}`;
      onlyPidBtn.addEventListener('click', () => {
        this.setFilter({ keyword: `pid:${entry.pid}` });
      });
      this.detailActionsEl.appendChild(onlyPidBtn);
    }

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-secondary btn-xs';
    copyBtn.dataset['action'] = 'detail-copy-line';
    setButtonIconLabel(copyBtn, 'copy', t('console.detailCopy'), { size: 12 });
    copyBtn.addEventListener('click', () => {
      void navigator.clipboard?.writeText?.(entry.line).catch(() => {});
      setButtonIconLabel(copyBtn, 'check', t('console.detailCopied'), { size: 12 });
      setTimeout(() => {
        setButtonIconLabel(copyBtn, 'copy', t('console.detailCopy'), { size: 12 });
      }, 1500);
    });

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs';
    closeBtn.dataset['action'] = 'detail-close';
    closeBtn.setAttribute('aria-label', t('console.detailClose'));
    closeBtn.appendChild(createIcon('x', 13));
    closeBtn.addEventListener('click', () => {
      this.closeDetailDrawer();
    });

    this.detailActionsEl.append(copyBtn, closeBtn);

    // Metadata chips
    this.detailMetaEl.replaceChildren();
    const metaPairs: Array<[string, string]> = [
      [t('console.colTime'), formatLocalTime(entry.wall_ts_ms, true)],
      ['event_seq', String(entry.event_seq ?? '-')],
      ['source_pts_us', (entry.source_clock ?? 'legacy') + ' ' + (entry.source_pts_us ?? entry.pts_us)],
      ['ingest_mono_us', String(entry.ingest_mono_us ?? '-')],
      [t('console.colSource'), entry.source],
      [t('console.colLevel'), entry.level],
    ];
    if (entry.pid !== undefined) {
      metaPairs.push([
        t('console.colPidTid'),
        entry.tid !== undefined ? `${entry.pid} / ${entry.tid}` : String(entry.pid),
      ]);
    }
    if (entry.domain) {
      metaPairs.push(['Domain', entry.domain]);
    }
    if (entry.tag) {
      metaPairs.push(['Tag', entry.tag]);
    }
    for (const [k, v] of metaPairs) {
      const chip = document.createElement('span');
      chip.className = 'log-detail-chip';
      const keySpan = document.createElement('span');
      keySpan.className = 'log-detail-chip-k';
      keySpan.textContent = k;
      const valSpan = document.createElement('span');
      valSpan.className = 'log-detail-chip-v';
      valSpan.textContent = v;
      chip.append(keySpan, valSpan);
      this.detailMetaEl.appendChild(chip);
    }

    this.detailBodyEl.textContent = entry.line;
  }

  private recomputeFilteredAndNoiseCount(): void {
    const nextFiltered = new LogRing();
    let collapsed = 0;
    for (const entry of this.allEntries) {
      if (!this.matchesBaseFilter(entry)) {
        continue;
      }
      if (!entry.isBookmark && this.noiseFilterEnabled && isRoutineSystemNoise(entry)) {
        collapsed += 1;
        continue;
      }
      nextFiltered.push(entry);
    }
    this.filteredEntries = nextFiltered;
    this.collapsedNoiseCount = collapsed;
  }

  private rebuildFilter(): void {
    this.wrapWindowEnd = null;
    this.expandedKeys.clear();
    this.renderedWrapSlice = null;
    this.recomputeFilteredAndNoiseCount();
    if (this.selectedEntry && !this.matchesBaseFilter(this.selectedEntry)) {
      this.selectedEntry = this.selectedKey = null;
      this.renderDetailDrawer();
    }
    if (this.element.closest('[hidden]')) return;
    this.syncViewportHeight();
    if (this.autoScroll) {
      this.scrollToBottom();
    } else {
      this.renderVisibleSlice();
    }
  }

  private syncViewportHeight(): void {
    if (this.wrapLines) {
      this.spacerEl.style.height = 'auto';
    } else {
      const bottomBufferPx = this.filteredEntries.length > 0 ? 56 : 0;
      this.spacerEl.style.height = `${this.filteredEntries.length * ROW_HEIGHT_PX + bottomBufferPx}px`;
    }
    this.updateCountBadge();
  }

  private updateCountBadge(): void {
    this.countBadgeEl.title = t('logs.historyCount', { count: this.historyTotal });
    this.countBadgeEl.textContent = t('logs.count', {
      shown: this.filteredEntries.length, loaded: this.allEntries.length,
    }) + (this.nextBefore ? ' + ' + t('logs.older') : '');
    this.noiseCollapsedPillEl.dataset['noiseCollapsed'] = String(this.collapsedNoiseCount);
    this.noiseCollapsedPillEl.hidden = this.collapsedNoiseCount === 0;
    this.noiseCollapsedPillEl.textContent = t('logs.noiseCollapsed', {
      count: this.collapsedNoiseCount,
    });
    this.noiseCollapsedPillEl.title = t('logs.noiseCollapsedTitle', {
      count: this.collapsedNoiseCount,
    });
  }

  private scrollToBottom(): void {
    if (this.wrapLines) {
      this.renderVisibleSlice();
      this.viewportEl.scrollTop = this.viewportEl.scrollHeight;
      return;
    }
    const maxScroll = Math.max(
      0,
      this.filteredEntries.length * ROW_HEIGHT_PX - this.viewportEl.clientHeight,
    );
    this.viewportEl.scrollTop = maxScroll;
    this.renderVisibleSlice();
  }

  private buildWrapWindowNotice(startIdx: number, endIdx: number, total: number): HTMLDivElement {
    const notice = document.createElement('div');
    notice.className = 'log-wrap-window-notice';
    notice.dataset['wrapWindowNotice'] = 'true';

    const textEl = document.createElement('span');
    textEl.className = 'log-wrap-window-text';
    textEl.textContent = t('logs.wrapWindowNotice', {
      start: startIdx + 1,
      end: endIdx,
      total,
    });

    const actionsEl = document.createElement('div');
    actionsEl.className = 'log-wrap-window-actions';

    if (startIdx > 0) {
      const earlierBtn = document.createElement('button');
      earlierBtn.type = 'button';
      earlierBtn.className = 'btn btn-ghost btn-xs';
      earlierBtn.dataset['action'] = 'wrap-load-earlier';
      earlierBtn.textContent = t('logs.wrapLoadEarlier', {
        count: Math.min(MAX_WRAPPED_RENDER_ROWS, startIdx),
      });
      earlierBtn.addEventListener('click', () => {
        this.autoScroll = false;
        this.autoScrollBtn.classList.remove('active');
        this.wrapWindowEnd = startIdx;
        this.renderVisibleSlice();
        this.viewportEl.scrollTop = 0;
      });
      actionsEl.appendChild(earlierBtn);
    }

    if (endIdx < total) {
      const newerBtn = document.createElement('button');
      newerBtn.type = 'button';
      newerBtn.className = 'btn btn-ghost btn-xs';
      newerBtn.dataset['action'] = 'wrap-load-newer';
      newerBtn.textContent = t('logs.wrapLoadNewer', {
        count: Math.min(MAX_WRAPPED_RENDER_ROWS, total - endIdx),
      });
      newerBtn.addEventListener('click', () => {
        const nextEnd = Math.min(total, endIdx + MAX_WRAPPED_RENDER_ROWS);
        this.wrapWindowEnd = this.autoScroll && nextEnd >= total ? null : nextEnd;
        this.renderVisibleSlice();
        this.viewportEl.scrollTop = 0;
      });

      const latestBtn = document.createElement('button');
      latestBtn.type = 'button';
      latestBtn.className = 'btn btn-ghost btn-xs';
      latestBtn.dataset['action'] = 'wrap-jump-latest';
      latestBtn.textContent = t('logs.wrapJumpLatest');
      latestBtn.addEventListener('click', () => {
        this.wrapWindowEnd = null;
        this.autoScroll = true;
        this.autoScrollBtn.classList.add('active');
        this.scrollToBottom();
      });

      actionsEl.append(newerBtn, latestBtn);
    }

    notice.append(textEl, actionsEl);
    return notice;
  }

  private renderVisibleSlice(): void {
    if (this.element.closest('[hidden]')) return;
    const total = this.filteredEntries.length;
    if (total === 0) {
      this.renderedWrapSlice = null;
      const emptyEl = document.createElement('div');
      emptyEl.className = 'log-empty-state';
      emptyEl.textContent =
        this.allEntries.length === 0 ? t('logs.emptyDevice') : t('logs.emptyFiltered');
      this.rowsLayerEl.replaceChildren(emptyEl);
      this.rowsLayerEl.style.transform = this.wrapLines ? 'none' : 'translateY(0px)';
      return;
    }

    let startIdx: number;
    let endIdx: number;
    const querySig = `${this.rawKeyword}|${this.regexEnabled}`;
    if (this.wrapLines) {
      const effectiveEnd =
        this.wrapWindowEnd === null
          ? total
          : Math.min(total, Math.max(Math.min(total, MAX_WRAPPED_RENDER_ROWS), this.wrapWindowEnd));
      endIdx = effectiveEnd;
      startIdx = Math.max(0, endIdx - MAX_WRAPPED_RENDER_ROWS);
      this.rowsLayerEl.style.transform = 'none';

      const firstEntry = this.filteredEntries.at(startIdx) ?? null;
      const lastEntry = this.filteredEntries.at(endIdx - 1) ?? null;
      const prev = this.renderedWrapSlice;
      if (
        prev &&
        prev.startIdx === startIdx &&
        prev.endIdx === endIdx &&
        prev.firstEntry === firstEntry &&
        prev.lastEntry === lastEntry &&
        prev.selectedKey === this.selectedKey &&
        prev.querySig === querySig &&
        prev.localeRevision === this.localeRevision
      ) {
        // Rendered wrap rows are identical: update only the notice bar in place (zero row DOM churn).
        const firstChild = this.rowsLayerEl.firstElementChild as HTMLElement | null;
        const existingNotice =
          firstChild && firstChild.dataset['wrapWindowNotice'] === 'true' ? firstChild : null;
        if (total > MAX_WRAPPED_RENDER_ROWS) {
          const nextNotice = this.buildWrapWindowNotice(startIdx, endIdx, total);
          if (existingNotice) {
            existingNotice.replaceWith(nextNotice);
          } else {
            this.rowsLayerEl.prepend(nextNotice);
          }
        } else if (existingNotice) {
          existingNotice.remove();
        }
        return;
      }
      this.renderedWrapSlice = {
        startIdx,
        endIdx,
        firstEntry,
        lastEntry,
        selectedKey: this.selectedKey,
        querySig,
        localeRevision: this.localeRevision,
      };
    } else {
      this.renderedWrapSlice = null;
      const viewportH = this.viewportEl.clientHeight || 360;
      const scrollTop = this.viewportEl.scrollTop;
      startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT_PX) - OVERSCAN_ROWS);
      const visibleCount = Math.ceil(viewportH / ROW_HEIGHT_PX) + OVERSCAN_ROWS * 2;
      endIdx = Math.min(total, startIdx + visibleCount);
      this.rowsLayerEl.style.transform = `translateY(${startIdx * ROW_HEIGHT_PX}px)`;
    }

    const frag = document.createDocumentFragment();
    if (this.wrapLines && total > MAX_WRAPPED_RENDER_ROWS) {
      frag.appendChild(this.buildWrapWindowNotice(startIdx, endIdx, total));
    }
    const focused = this.rowsLayerEl.querySelector<HTMLElement>('.log-row:focus')?.dataset['rowKey'];
    let firstRow: HTMLElement | undefined;
    let focusTarget: HTMLElement | undefined;
    for (let i = startIdx; i < endIdx; i += 1) {
      const entry = this.filteredEntries.at(i);
      if (!entry) continue;

      if (entry.isBookmark) {
        const markRow = document.createElement('div');
        markRow.className = 'log-row log-bookmark-row';
        markRow.dataset['bookmark'] = 'true';
        if (!this.wrapLines) {
          markRow.style.height = `${ROW_HEIGHT_PX}px`;
        }
        const label = document.createElement('span');
        label.className = 'log-bookmark-label';
        label.textContent = entry.line;
        markRow.append(createIcon('bookmark', 14, { variant: 'filled' }), label);
        frag.appendChild(markRow);
        continue;
      }

      const rowKey = this.makeDedupKey(entry);
      const isExpanded = !this.wrapLines && this.expandedKeys.has(rowKey);
      const isSelected = this.selectedKey === rowKey;
      const row = document.createElement('div');
      row.className = `log-row log-lvl-${entry.level.toLowerCase()}${isExpanded ? ' is-expanded' : ''}${isSelected ? ' is-selected' : ''}`;
      row.setAttribute('data-row-key', rowKey);
      row.setAttribute('data-entry-idx', String(i));
      row.setAttribute('data-expanded', String(isExpanded));
      firstRow ??= row;
      if (rowKey === focused) focusTarget = row;
      row.tabIndex = -1;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-expanded', String(isExpanded));
      row.title = entry.line;
      if (!this.wrapLines) {
        row.style.height = `${ROW_HEIGHT_PX}px`;
      }

      const ts = document.createElement('span');
      ts.className = 'log-col-ts';
      ts.textContent = formatLocalTime(entry.wall_ts_ms, true);

      const src = document.createElement('span');
      src.className = 'log-col-src';
      src.textContent = entry.source;

      const pid = document.createElement('span');
      pid.className = 'log-col-pid';
      pid.textContent =
        entry.pid !== undefined
          ? entry.tid !== undefined
            ? `${entry.pid}/${entry.tid}`
            : String(entry.pid)
          : '';

      const tag = document.createElement('span');
      tag.className = 'log-col-tag';
      const tagText = [entry.tag, entry.domain].filter(Boolean).join(' / ');
      tag.title = tagText;
      appendHighlightedText(tag, tagText, this.parsedQuery);

      const lvl = document.createElement('span');
      lvl.className = 'log-col-lvl';
      lvl.textContent = entry.level;

      const msg = document.createElement('span');
      msg.className = 'log-col-msg';
      const displayLine = this.wrapLines ? entry.line : compactLine(entry);
      appendHighlightedText(msg, displayLine, this.parsedQuery);

      row.append(ts, src, pid, tag, lvl, msg);
      frag.appendChild(row);
    }

    if (firstRow) (focusTarget ?? firstRow).tabIndex = 0;
    this.rowsLayerEl.replaceChildren(frag);
    focusTarget?.focus({ preventScroll: true });
  }
}
