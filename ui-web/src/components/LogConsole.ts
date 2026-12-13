// Virtualized multi-source log console with source, minimum level, keyword filters,
// local-timezone timestamps, and full reactive i18n.

import {
  LOG_LEVEL_RANK,
  type LogEntry,
  type LogLevelName,
  type LogSourceName,
} from '../api/client';
import { formatLocalTime, onLocaleChange, t } from '../i18n';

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
const MAX_STORED_LOGS = 5000;
const EVICT_BATCH_LOGS = 1000;
export const LOG_RENDER_THROTTLE_MS = 200;
const RENDER_THROTTLE_MS = LOG_RENDER_THROTTLE_MS;
const ROW_HEIGHT_PX = 24;
const OVERSCAN_ROWS = 8;
const STALE_BACKFILL_THRESHOLD_MS = 5000;
const MAX_WRAPPED_RENDER_ROWS = 500;

export type LogViewMode = 'all' | 'key';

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

export interface LogConsoleOptions {
  onRefresh?: () => Promise<void> | void;
}

export class LogConsole {
  readonly element: HTMLElement;

  private readonly viewportEl: HTMLDivElement;
  private readonly spacerEl: HTMLDivElement;
  private readonly rowsLayerEl: HTMLDivElement;
  private readonly countBadgeEl: HTMLSpanElement;
  private readonly noiseCollapsedPillEl: HTMLSpanElement;
  private readonly sourceBannerEl: HTMLDivElement;
  private readonly levelSelectEl: HTMLSelectElement;
  private readonly keywordInputEl: HTMLInputElement;
  private readonly viewModeBtn: HTMLButtonElement;
  private readonly autoScrollBtn: HTMLButtonElement;
  private readonly noiseFilterBtn: HTMLButtonElement;
  private readonly wrapBtn: HTMLButtonElement;
  private readonly refreshBtn: HTMLButtonElement;
  private readonly clearBtn: HTMLButtonElement;
  private readonly options: LogConsoleOptions;
  private readonly unsubscribeLocale: () => void;

  private allEntries: LogEntry[] = [];
  private filteredEntries: LogEntry[] = [];
  private seenKeys = new Set<string>();
  private expandedKeys = new Set<string>();
  private latestWallTsMs = 0;
  private activeSources = new Set<LogSourceName>(ALL_SOURCES);
  private minLevel: LogLevelName = 'DEBUG';
  private viewMode: LogViewMode = 'all';
  private keyword = '';
  private autoScroll = true;
  private noiseFilterEnabled = true;
  private collapsedNoiseCount = 0;
  private wrapLines = false;
  private lastRenderAtMs = 0;
  private pendingRenderTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: LogConsoleOptions = {}) {
    this.options = options;
    this.element = document.createElement('section');
    this.element.className = 'log-console';

    const toolbar = document.createElement('div');
    toolbar.className = 'log-toolbar';

    const sourceStrip = document.createElement('div');
    sourceStrip.className = 'log-source-strip';
    for (const src of ALL_SOURCES) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-toggle active';
      btn.dataset['source'] = src;
      btn.textContent = src;
      btn.addEventListener('click', () => {
        if (this.activeSources.has(src)) {
          this.activeSources.delete(src);
          btn.classList.remove('active');
        } else {
          this.activeSources.add(src);
          btn.classList.add('active');
        }
        this.rebuildFilter();
      });
      sourceStrip.appendChild(btn);
    }

    const filterControls = document.createElement('div');
    filterControls.className = 'log-filter-controls';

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

    this.keywordInputEl = document.createElement('input');
    this.keywordInputEl.type = 'search';
    this.keywordInputEl.className = 'input-compact log-keyword-input';
    this.keywordInputEl.addEventListener('input', () => {
      this.keyword = this.keywordInputEl.value.trim().toLowerCase();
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
        this.scrollToBottom();
      }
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

    filterControls.append(
      this.levelSelectEl,
      this.keywordInputEl,
      this.autoScrollBtn,
      this.noiseFilterBtn,
      this.viewModeBtn,
      this.wrapBtn,
      this.refreshBtn,
      this.clearBtn,
      this.noiseCollapsedPillEl,
      this.countBadgeEl,
    );

    this.sourceBannerEl = document.createElement('div');
    this.sourceBannerEl.className = 'log-source-banner';

    toolbar.append(sourceStrip, filterControls, this.sourceBannerEl);

    this.viewportEl = document.createElement('div');
    this.viewportEl.className = 'log-viewport';
    this.viewportEl.addEventListener('scroll', () => {
      this.renderVisibleSlice();
    });

    this.spacerEl = document.createElement('div');
    this.spacerEl.className = 'log-virtual-spacer';

    this.rowsLayerEl = document.createElement('div');
    this.rowsLayerEl.className = 'log-virtual-rows';
    this.rowsLayerEl.addEventListener('click', (event: MouseEvent) => {
      if (this.wrapLines) {
        return;
      }
      const selection = window.getSelection?.()?.toString();
      if (selection && selection.length > 0) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const row = target?.closest('.log-row') as HTMLDivElement | null;
      if (row) {
        this.toggleRowExpanded(row);
      }
    });
    this.rowsLayerEl.addEventListener('keydown', (event: KeyboardEvent) => {
      if (this.wrapLines || (event.key !== 'Enter' && event.key !== ' ')) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const row = target?.closest('.log-row') as HTMLDivElement | null;
      if (!row) {
        return;
      }
      event.preventDefault();
      this.toggleRowExpanded(row);
    });

    this.spacerEl.appendChild(this.rowsLayerEl);
    this.viewportEl.appendChild(this.spacerEl);

    this.element.append(toolbar, this.viewportEl);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isWrapEnabled(): boolean {
    return this.wrapLines;
  }

  get isNoiseFilterEnabled(): boolean {
    return this.noiseFilterEnabled;
  }

  getCollapsedNoiseCount(): number {
    return this.collapsedNoiseCount;
  }

  setNoiseFilterEnabled(enabled: boolean): void {
    const next = Boolean(enabled);
    if (next === this.noiseFilterEnabled) {
      return;
    }
    this.noiseFilterEnabled = next;
    this.noiseFilterBtn.classList.toggle('active', next);
    this.noiseFilterBtn.dataset['noiseFilter'] = String(next);
    this.rebuildFilter();
  }

  get currentViewMode(): LogViewMode {
    return this.viewMode;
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
    this.wrapLines = Boolean(enabled);
    this.wrapBtn.classList.toggle('active', this.wrapLines);
    this.wrapBtn.dataset['wrapEnabled'] = String(this.wrapLines);
    this.element.classList.toggle('is-wrap', this.wrapLines);
    this.element.dataset['wrap'] = String(this.wrapLines);
    this.viewportEl.classList.toggle('is-wrap', this.wrapLines);
    this.syncViewportHeight();
    if (this.autoScroll) {
      this.scrollToBottom();
    } else {
      this.renderVisibleSlice();
    }
  }

  append(entry: LogEntry): void {
    const key = this.makeDedupKey(entry);
    if (this.seenKeys.has(key)) {
      return;
    }
    if (
      this.allEntries.length > 0 &&
      entry.wall_ts_ms > 0 &&
      this.latestWallTsMs > 0 &&
      entry.wall_ts_ms < this.latestWallTsMs - STALE_BACKFILL_THRESHOLD_MS
    ) {
      // Ignore stale ring-buffer backfill lines that would jump backwards in live stream.
      if (this.seenKeys.size < MAX_STORED_LOGS * 2) {
        this.seenKeys.add(key);
      }
      return;
    }

    this.seenKeys.add(key);
    if (entry.wall_ts_ms > this.latestWallTsMs) {
      this.latestWallTsMs = entry.wall_ts_ms;
    }

    this.allEntries.push(entry);
    if (this.allEntries.length >= MAX_STORED_LOGS + EVICT_BATCH_LOGS) {
      // Amortized O(1) batch eviction prevents O(N^2) churn & WebKit GC bloat during high-rate hilog.
      this.allEntries.splice(0, this.allEntries.length - MAX_STORED_LOGS);
      this.rebuildDedupIndex();
      this.recomputeFilteredAndNoiseCount();
      this.scheduleLiveRender();
      return;
    }

    if (this.matchesBaseFilter(entry)) {
      if (this.noiseFilterEnabled && isRoutineSystemNoise(entry)) {
        this.collapsedNoiseCount += 1;
        this.updateCountBadge();
      } else {
        this.filteredEntries.push(entry);
        this.scheduleLiveRender();
      }
    } else {
      this.updateCountBadge();
    }
  }

  appendBatch(entries: readonly LogEntry[]): void {
    if (entries.length === 0) {
      return;
    }
    let added = false;
    for (const entry of entries) {
      const key = this.makeDedupKey(entry);
      if (this.seenKeys.has(key)) {
        continue;
      }
      this.seenKeys.add(key);
      if (entry.wall_ts_ms > this.latestWallTsMs) {
        this.latestWallTsMs = entry.wall_ts_ms;
      }
      this.allEntries.push(entry);
      added = true;
    }
    if (!added) {
      return;
    }
    if (this.allEntries.length > MAX_STORED_LOGS) {
      this.allEntries.splice(0, this.allEntries.length - MAX_STORED_LOGS);
      this.rebuildDedupIndex();
    }
    this.rebuildFilter();
  }

  mergeHistory(entries: readonly LogEntry[]): void {
    if (entries.length === 0) {
      return;
    }
    const combined = [...entries, ...this.allEntries];
    const seen = new Set<string>();
    const deduped: LogEntry[] = [];
    for (const item of combined) {
      const key = this.makeDedupKey(item);
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(item);
      }
    }
    deduped.sort((a, b) => a.wall_ts_ms - b.wall_ts_ms);
    if (deduped.length > MAX_STORED_LOGS) {
      deduped.splice(0, deduped.length - MAX_STORED_LOGS);
    }
    this.allEntries = deduped;
    this.rebuildDedupIndex();
    this.rebuildFilter();
  }

  clear(): void {
    this.cancelPendingRender();
    this.allEntries = [];
    this.filteredEntries = [];
    this.seenKeys.clear();
    this.expandedKeys.clear();
    this.collapsedNoiseCount = 0;
    this.latestWallTsMs = 0;
    this.lastRenderAtMs = 0;
    this.syncViewportHeight();
    this.renderVisibleSlice();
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
  }): void {
    if (opts.sources) {
      this.activeSources = new Set(opts.sources);
    }
    if (opts.minLevel) {
      this.minLevel = opts.minLevel;
      this.levelSelectEl.value = opts.minLevel;
    }
    if (opts.keyword !== undefined) {
      this.keyword = opts.keyword.trim().toLowerCase();
      this.keywordInputEl.value = opts.keyword;
    }
    this.rebuildFilter();
  }

  dispose(): void {
    this.cancelPendingRender();
    this.unsubscribeLocale();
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
      this.syncViewportHeight();
      if (this.autoScroll) {
        this.scrollToBottom();
      } else {
        this.renderVisibleSlice();
      }
      return;
    }
    if (this.pendingRenderTimer === null) {
      const waitMs = Math.max(16, Math.ceil(RENDER_THROTTLE_MS - (now - this.lastRenderAtMs)));
      this.pendingRenderTimer = setTimeout(() => {
        this.pendingRenderTimer = null;
        this.lastRenderAtMs = performance.now();
        this.syncViewportHeight();
        if (this.autoScroll) {
          this.scrollToBottom();
        } else {
          this.renderVisibleSlice();
        }
      }, waitMs);
    }
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('logs.ariaLabel'));
    this.levelSelectEl.setAttribute('aria-label', t('logs.minLevelAria'));
    this.keywordInputEl.placeholder = t('logs.keywordPlaceholder');
    this.keywordInputEl.setAttribute('aria-label', t('logs.keywordAria'));
    this.autoScrollBtn.textContent = t('logs.followTail');
    this.noiseFilterBtn.textContent = t('logs.noiseFilter');
    this.noiseFilterBtn.title = t('logs.noiseFilterTitle');
    this.viewModeBtn.textContent = this.viewMode === 'key' ? t('logs.viewKey') : t('logs.viewAll');
    this.viewModeBtn.title = t('logs.viewModeTitle');
    this.sourceBannerEl.textContent = t('logs.sourceNotice');
    this.wrapBtn.textContent = t('logs.wrap');
    this.wrapBtn.title = t('logs.wrapTitle');
    this.refreshBtn.textContent = t('logs.refresh');
    this.clearBtn.textContent = t('logs.clear');
    this.updateCountBadge();
    if (this.filteredEntries.length === 0) {
      this.renderVisibleSlice();
    }
  }

  private makeDedupKey(entry: LogEntry): string {
    return `${entry.wall_ts_ms}|${entry.source}|${entry.line}`;
  }

  private rebuildDedupIndex(): void {
    this.seenKeys.clear();
    let maxTs = 0;
    for (const item of this.allEntries) {
      this.seenKeys.add(this.makeDedupKey(item));
      if (item.wall_ts_ms > maxTs) {
        maxTs = item.wall_ts_ms;
      }
    }
    this.latestWallTsMs = maxTs;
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

  private matchesBaseFilter(entry: LogEntry): boolean {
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
    if (this.keyword) {
      const hay = `${entry.source} ${entry.level} ${entry.line}`.toLowerCase();
      const parts = this.keyword.includes('|')
        ? this.keyword
            .split('|')
            .map((part) => part.trim())
            .filter((part) => part.length > 0)
        : [this.keyword];
      if (parts.length > 0 && !parts.some((part) => hay.includes(part))) {
        return false;
      }
    }
    return true;
  }

  private toggleRowExpanded(row: HTMLDivElement): void {
    const rowKey = row.dataset['rowKey'];
    if (!rowKey) {
      return;
    }
    const nextExpanded = !this.expandedKeys.has(rowKey);
    if (nextExpanded) {
      this.expandedKeys.add(rowKey);
      row.classList.add('is-expanded');
      row.style.height = 'auto';
    } else {
      this.expandedKeys.delete(rowKey);
      row.classList.remove('is-expanded');
      row.style.height = `${ROW_HEIGHT_PX}px`;
    }
    row.setAttribute('aria-expanded', String(nextExpanded));
    row.dataset['expanded'] = String(nextExpanded);
    this.syncViewportHeight();
  }

  private recomputeFilteredAndNoiseCount(): void {
    const nextFiltered: LogEntry[] = [];
    let collapsed = 0;
    for (const entry of this.allEntries) {
      if (!this.matchesBaseFilter(entry)) {
        continue;
      }
      if (this.noiseFilterEnabled && isRoutineSystemNoise(entry)) {
        collapsed += 1;
        continue;
      }
      nextFiltered.push(entry);
    }
    this.filteredEntries = nextFiltered;
    this.collapsedNoiseCount = collapsed;
  }

  private rebuildFilter(): void {
    this.recomputeFilteredAndNoiseCount();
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
      const extraPx = this.expandedKeys.size > 0 ? this.expandedKeys.size * ROW_HEIGHT_PX * 3 : 0;
      this.spacerEl.style.height = `${this.filteredEntries.length * ROW_HEIGHT_PX + extraPx}px`;
    }
    this.updateCountBadge();
  }

  private updateCountBadge(): void {
    this.countBadgeEl.textContent = `${this.filteredEntries.length} / ${this.allEntries.length}`;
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

  private renderVisibleSlice(): void {
    const total = this.filteredEntries.length;
    if (total === 0) {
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
    if (this.wrapLines) {
      startIdx = Math.max(0, total - MAX_WRAPPED_RENDER_ROWS);
      endIdx = total;
      this.rowsLayerEl.style.transform = 'none';
    } else {
      const viewportH = this.viewportEl.clientHeight || 260;
      const scrollTop = this.viewportEl.scrollTop;
      startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT_PX) - OVERSCAN_ROWS);
      const visibleCount = Math.ceil(viewportH / ROW_HEIGHT_PX) + OVERSCAN_ROWS * 2;
      endIdx = Math.min(total, startIdx + visibleCount);
      this.rowsLayerEl.style.transform = `translateY(${startIdx * ROW_HEIGHT_PX}px)`;
    }

    const frag = document.createDocumentFragment();
    for (let i = startIdx; i < endIdx; i += 1) {
      const entry = this.filteredEntries[i];
      if (!entry) continue;

      const rowKey = this.makeDedupKey(entry);
      const isExpanded = !this.wrapLines && this.expandedKeys.has(rowKey);
      const row = document.createElement('div');
      row.className = `log-row log-lvl-${entry.level.toLowerCase()}${isExpanded ? ' is-expanded' : ''}`;
      row.dataset['rowKey'] = rowKey;
      row.dataset['expanded'] = String(isExpanded);
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-expanded', String(isExpanded));
      row.title = entry.line;
      if (!this.wrapLines) {
        row.style.height = isExpanded ? 'auto' : `${ROW_HEIGHT_PX}px`;
      }

      const ts = document.createElement('span');
      ts.className = 'log-col-ts';
      ts.textContent = formatLocalTime(entry.wall_ts_ms, true);

      const src = document.createElement('span');
      src.className = 'log-col-src';
      src.textContent = entry.source;

      const lvl = document.createElement('span');
      lvl.className = 'log-col-lvl';
      lvl.textContent = entry.level;

      const msg = document.createElement('span');
      msg.className = 'log-col-msg';
      msg.textContent = entry.line;

      row.append(ts, src, lvl, msg);
      frag.appendChild(row);
    }

    this.rowsLayerEl.replaceChildren(frag);
  }
}
