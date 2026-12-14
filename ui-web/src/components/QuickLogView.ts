// Compact Inspector Quick Logs view (single-row filter + 23px left-accent rows + Open Full Console CTA).

import {
  LOG_LEVEL_RANK,
  parseLogLineMetadata,
  type LogEntry,
  type LogLevelName,
  type LogSourceName,
} from '../api/client';
import { formatLocalTime, onLocaleChange, t } from '../i18n';
import { createIcon } from './icons';
import { compareLogEvents, logEventKey, isRoutineSystemNoise } from './LogConsole';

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
const MAX_QUICK_ROWS = 260;

export interface QuickLogViewOptions {
  onOpenFullConsole?: (filter: {
    sources: LogSourceName[];
    minLevel: LogLevelName;
    keyword: string;
  }) => void;
}

const LEADING_TS_RE = /^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+/;

export class QuickLogView {
  readonly element: HTMLElement;

  private readonly searchInputEl: HTMLInputElement;
  private readonly sourcesBtn: HTMLButtonElement;
  private readonly sourcesPopoverEl: HTMLDivElement;
  private readonly levelSelectEl: HTMLSelectElement;
  private readonly listEl: HTMLDivElement;
  private readonly openFullBtn: HTMLButtonElement;
  private readonly options: QuickLogViewOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly onDocumentPointerdown: (event: Event) => void;

  private entries: LogEntry[] = [];
  private seenKeys = new Set<string>();
  private activeSources = new Set<LogSourceName>(ALL_SOURCES);
  private minLevel: LogLevelName = 'DEBUG';
  private keyword = '';
  private sourcesOpen = false;
  private renderTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: QuickLogViewOptions = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'quick-log-view';

    // Single compact filter row: Search + Sources multi-select dropdown + Level select
    const bar = document.createElement('div');
    bar.className = 'quick-log-bar';

    const searchWrap = document.createElement('div');
    searchWrap.className = 'quick-log-search-wrap';
    searchWrap.appendChild(createIcon('search', 13));

    this.searchInputEl = document.createElement('input');
    this.searchInputEl.type = 'search';
    this.searchInputEl.className = 'quick-log-search';
    this.searchInputEl.addEventListener('input', () => {
      this.keyword = this.searchInputEl.value.trim().toLowerCase();
      this.renderList();
    });
    searchWrap.appendChild(this.searchInputEl);

    this.sourcesBtn = document.createElement('button');
    this.sourcesBtn.type = 'button';
    this.sourcesBtn.className = 'btn btn-ghost btn-xs quick-log-src-btn';
    this.sourcesBtn.dataset['action'] = 'quick-log-sources';
    this.sourcesBtn.setAttribute('aria-expanded', 'false');
    this.sourcesBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setSourcesOpen(!this.sourcesOpen);
    });

    this.sourcesPopoverEl = document.createElement('div');
    this.sourcesPopoverEl.className = 'sources-dropdown-popover';
    this.sourcesPopoverEl.hidden = true;
    for (const src of ALL_SOURCES) {
      const label = document.createElement('label');
      label.className = 'sources-dropdown-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = true;
      cb.dataset['source'] = src;
      cb.addEventListener('change', () => {
        if (cb.checked) {
          this.activeSources.add(src);
        } else {
          this.activeSources.delete(src);
        }
        this.syncSourcesBtnLabel();
        this.renderList();
      });
      const span = document.createElement('span');
      span.textContent = src;
      label.append(cb, span);
      this.sourcesPopoverEl.appendChild(label);
    }

    this.levelSelectEl = document.createElement('select');
    this.levelSelectEl.className = 'select-compact quick-log-level';
    for (const lvl of ALL_LEVELS) {
      const opt = document.createElement('option');
      opt.value = lvl;
      opt.textContent = lvl;
      this.levelSelectEl.appendChild(opt);
    }
    this.levelSelectEl.addEventListener('change', () => {
      this.minLevel = this.levelSelectEl.value as LogLevelName;
      this.renderList();
    });

    bar.append(searchWrap, this.sourcesBtn, this.levelSelectEl, this.sourcesPopoverEl);

    this.listEl = document.createElement('div');
    this.listEl.className = 'quick-log-list';

    const footer = document.createElement('div');
    footer.className = 'quick-log-footer';
    this.openFullBtn = document.createElement('button');
    this.openFullBtn.type = 'button';
    this.openFullBtn.className = 'quick-log-open-full-btn';
    this.openFullBtn.dataset['action'] = 'open-full-console';
    this.openFullBtn.addEventListener('click', () => {
      this.options.onOpenFullConsole?.({
        sources: Array.from(this.activeSources),
        minLevel: this.minLevel,
        keyword: this.searchInputEl.value.trim(),
      });
    });
    footer.appendChild(this.openFullBtn);

    this.element.append(bar, this.listEl, footer);

    this.onDocumentPointerdown = (event: Event) => {
      const target = event.target as Node | null;
      if (this.sourcesOpen) {
        if (!target || (!this.sourcesPopoverEl.contains(target) && !this.sourcesBtn.contains(target))) {
          this.setSourcesOpen(false);
        }
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.applyLocale();
    this.renderList();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
      this.renderList();
    });
  }

  append(rawEntry: LogEntry): void {
    const entry = this.enrichEntry(rawEntry);
    const key = this.makeKey(entry);
    if (this.seenKeys.has(key)) return;
    this.seenKeys.add(key);
    this.entries.push(entry);
    if (this.entries.length > 2000) {
      this.entries.splice(0, this.entries.length - 1500);
      this.rebuildSeenKeys();
    }
    this.scheduleRender();
  }

  mergeHistory(entries: readonly LogEntry[]): void {
    if (entries.length === 0) return;
    const combined = [...entries.map((e) => this.enrichEntry(e)), ...this.entries];
    const seen = new Set<string>();
    const deduped: LogEntry[] = [];
    for (const item of combined) {
      const key = this.makeKey(item);
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(item);
      }
    }
    deduped.sort(compareLogEvents);
    this.entries = deduped.slice(-1500);
    this.rebuildSeenKeys();
    this.renderList();
  }

  clear(): void {
    if (this.renderTimer !== null) {
      clearTimeout(this.renderTimer);
      this.renderTimer = null;
    }
    this.entries = [];
    this.seenKeys.clear();
    this.renderList();
  }

  dispose(): void {
    if (this.renderTimer !== null) {
      clearTimeout(this.renderTimer);
      this.renderTimer = null;
    }
    this.unsubscribeLocale();
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
  }

  private enrichEntry(entry: LogEntry): LogEntry {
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

  private makeKey(entry: LogEntry): string {
    return logEventKey(entry);
  }

  private rebuildSeenKeys(): void {
    this.seenKeys.clear();
    for (const item of this.entries) {
      this.seenKeys.add(this.makeKey(item));
    }
  }

  private setSourcesOpen(open: boolean): void {
    this.sourcesOpen = Boolean(open);
    this.sourcesPopoverEl.hidden = !this.sourcesOpen;
    this.sourcesBtn.setAttribute('aria-expanded', String(this.sourcesOpen));
    this.sourcesBtn.classList.toggle('active', this.sourcesOpen);
  }

  private applyLocale(): void {
    this.searchInputEl.placeholder = t('logs.keywordPlaceholder');
    this.searchInputEl.setAttribute('aria-label', t('logs.keywordAria'));
    this.levelSelectEl.setAttribute('aria-label', t('logs.minLevelAria'));
    this.syncSourcesBtnLabel();
    const labelSpan = document.createElement('span');
    labelSpan.textContent = t('nav.openFullConsole');
    this.openFullBtn.replaceChildren(labelSpan, createIcon('arrow-up-right', 13));
  }

  private syncSourcesBtnLabel(): void {
    const count = this.activeSources.size;
    this.sourcesBtn.textContent =
      count === ALL_SOURCES.length ? t('console.sourcesAll') : t('console.sourcesBtn', { count });
  }

  refreshVisible(): void { this.renderList(); }

  private scheduleRender(): void {
    if (this.element.closest('[hidden]')) return;
    if (this.renderTimer !== null) return;
    this.renderTimer = setTimeout(() => {
      this.renderTimer = null;
      this.renderList();
    }, 180);
  }

  private renderList(): void {
    if (this.element.closest('[hidden]')) return;
    const matched: LogEntry[] = [];
    for (let i = this.entries.length - 1; i >= 0 && matched.length < MAX_QUICK_ROWS; i -= 1) {
      const entry = this.entries[i]!;
      if (!this.activeSources.has(entry.source)) continue;
      if (LOG_LEVEL_RANK[entry.level] < LOG_LEVEL_RANK[this.minLevel]) continue;
      if (isRoutineSystemNoise(entry)) continue;
      if (this.keyword) {
        const hay = `${entry.source} ${entry.tag ?? ''} ${entry.domain ?? ''} ${entry.line}`.toLowerCase();
        if (!hay.includes(this.keyword)) continue;
      }
      matched.push(entry);
    }
    matched.reverse();

    if (matched.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'quick-log-empty';
      empty.textContent = this.entries.length === 0 ? t('logs.emptyDevice') : t('logs.emptyFiltered');
      this.listEl.replaceChildren(empty);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const entry of matched) {
      const row = document.createElement('div');
      row.className = `quick-log-row log-lvl-${entry.level.toLowerCase()}`;
      row.title = entry.line;

      const ts = document.createElement('span');
      ts.className = 'quick-log-ts';
      ts.textContent = formatLocalTime(entry.wall_ts_ms, false);

      const tag = document.createElement('span');
      tag.className = 'quick-log-tag';
      tag.textContent = entry.tag || entry.source;

      const msg = document.createElement('span');
      msg.className = 'quick-log-msg';
      msg.textContent = entry.line.replace(LEADING_TS_RE, '');

      row.append(ts, tag, msg);
      frag.appendChild(row);
    }
    this.listEl.replaceChildren(frag);
    this.listEl.scrollTop = this.listEl.scrollHeight;
  }
}
