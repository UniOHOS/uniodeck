import { connectTab } from './focus';
// UnioDeck 2.0 Full-Width Console & Faults Workspace:
// Top Apple Segmented Control: Live Logs | FaultLogger (Master-Detail) | Pstore (Boot Postmortem)

import type {
  FaultLogDetailResponse,
  FaultLogEntry,
  FaultLogListResponse,
  FaultLogType,
  PstoreFileEntry,
  PstoreResponse,
} from '../api/client';
import { onLocaleChange, t } from '../i18n';
import { createIcon, setButtonIconLabel } from './icons';
import type { LogConsole } from './LogConsole';

export type ConsoleSubTab = 'live' | 'faults' | 'pstore';

export interface ConsoleFaultsWorkspaceOptions {
  logConsole: LogConsole;
  onListFaultLogs?: (deviceId: string) => Promise<FaultLogListResponse>;
  onGetFaultLog?: (deviceId: string, filename: string) => Promise<FaultLogDetailResponse | null>;
  onGetPstore?: (deviceId: string) => Promise<PstoreResponse>;
  onFaultCountChange?: (count: number) => void;
  onSubTabChange?: (tab: ConsoleSubTab) => void;
}

const FAULT_FILTER_TYPES: readonly ('all' | FaultLogType)[] = [
  'all',
  'cppcrash',
  'jscrash',
  'appfreeze',
  'sysfreeze',
  'sanitizer',
  'other',
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const STACK_CRITICAL_RE =
  /(Reason:|Signal:|SIGSEGV|SIGABRT|SIGBUS|SIGFPE|SIGILL|Fault thread info:|Kernel panic|Internal error:|Oops:|BUG:|Call trace:|PC is at|\[ cut here \]|\bFATAL\b)/;
const STACK_FRAME_RE = /^\s*#\d+\s+(?:pc|at)\b/i;

const STACK_TOKEN_RE =
  /(#\d+\b|\b(?:SIGSEGV|SIGABRT|SIGBUS|SIGFPE|SIGILL|SEGV_MAPERR|FATAL|ERROR|Kernel panic|TypeError)\b|\b(?:0x)?[0-9a-fA-F]{8,16}\b|\/(?:system|vendor|data|apex)\/[^\s()]+)/g;

function appendHighlightedStackTokens(target: HTMLElement, text: string): void {
  if (!text) {
    target.textContent = ' ';
    return;
  }
  let lastIdx = 0;
  STACK_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null = null;
  while ((match = STACK_TOKEN_RE.exec(text)) !== null) {
    if (match.index > lastIdx) {
      target.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
    }
    const tok = match[0];
    const span = document.createElement('span');
    if (tok.startsWith('#')) {
      span.className = 'stack-tok-frame';
    } else if (tok.startsWith('/')) {
      span.className = 'stack-tok-path';
    } else if (/^(?:0x)?[0-9a-fA-F]{8,16}$/.test(tok)) {
      span.className = 'stack-tok-addr';
    } else {
      span.className = 'stack-tok-err';
    }
    span.textContent = tok;
    target.appendChild(span);
    lastIdx = match.index + tok.length;
  }
  if (lastIdx < text.length) {
    target.appendChild(document.createTextNode(text.slice(lastIdx)));
  }
}

function renderHighlightedCodeLines(container: HTMLElement, content: string, start = 0, raw = false): void {
  const lines = content.split('\n');
  const frag = document.createDocumentFragment();
  const end = Math.min(start + 400, lines.length);
  const page = (next: number, label: string) => {
    const btn = document.createElement('button');
    btn.textContent = label;
    btn.addEventListener('click', () => {
      renderHighlightedCodeLines(container, content, next, raw);
      container.parentElement?.scrollTo?.(0, 0);
    });
    frag.appendChild(btn);
  };
  if (start) page(start - 400, '↑ ' + start);
  for (let i = start; i < end; i += 1) {
    const lineText = lines[i]!;
    const row = document.createElement('div');
    row.className = 'stack-code-line';
    if (STACK_CRITICAL_RE.test(lineText)) {
      row.classList.add('is-critical');
    } else if (STACK_FRAME_RE.test(lineText)) {
      row.classList.add('is-frame');
    }

    const num = document.createElement('span');
    num.className = 'stack-line-num';
    num.textContent = String(i + 1);

    const code = document.createElement('span');
    code.className = 'stack-line-text';
    if (raw) code.textContent = lineText || ' ';
    else appendHighlightedStackTokens(code, lineText);

    row.append(num, code);
    frag.appendChild(row);
  }
  if (end < lines.length) page(end, '↓ ' + (end + 1) + ' / ' + lines.length);
  container.replaceChildren(frag);
}

function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore in synthetic DOM.
      }
    }, 200);
  }
}

export class ConsoleFaultsWorkspace {
  readonly element: HTMLElement;

  private readonly segButtons = new Map<ConsoleSubTab, HTMLButtonElement>();
  private readonly livePaneEl: HTMLDivElement;
  private readonly faultsPaneEl: HTMLDivElement;
  private readonly pstorePaneEl: HTMLDivElement;

  // FaultLogger Master-Detail DOM
  private readonly faultFilterBarEl: HTMLDivElement;
  private readonly faultRefreshBtn: HTMLButtonElement;
  private readonly faultRetryBtn = document.createElement('button');
  private readonly faultListEl: HTMLDivElement;
  private readonly faultDetailHeadEl: HTMLDivElement;
  private readonly faultDetailBodyEl: HTMLDivElement;

  // Pstore DOM
  private readonly pstoreTabsEl: HTMLDivElement;
  private readonly pstoreActionsEl: HTMLDivElement;
  private readonly pstoreRefreshBtn: HTMLButtonElement;
  private readonly pstoreCopyBtn: HTMLButtonElement;
  private readonly pstoreDownloadBtn: HTMLButtonElement;
  private readonly pstoreContentEl: HTMLDivElement;

  private readonly options: ConsoleFaultsWorkspaceOptions;
  private readonly unsubscribeLocale: () => void;

  private activeSubTab: ConsoleSubTab = 'live';
  private activeDeviceId: string | null = null;
  private faultListSeq = 0;
  private faultDetailSeq = 0;
  private pstoreSeq = 0;

  private faultEntries: FaultLogEntry[] = [];
  private faultTypeFilter: 'all' | 'crashes' | 'freezes' | 'others' | FaultLogType = 'all';
  private selectedFaultFilename: string | null = null;
  private selectedFaultDetail: FaultLogDetailResponse | null = null;
  private faultStatus: 'unknown' | 'failed' | 'unsupported' | 'complete' = 'unknown';
  private faultsLoading = false;
  private faultDetailLoading = false;

  private pstoreData: PstoreResponse | null = null;
  private selectedPstoreFilename: string | null = null;
  private pstoreLoading = false;

  constructor(options: ConsoleFaultsWorkspaceOptions) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'console-faults-workspace';

    // Top compact segmented bar
    const topBar = document.createElement('div');
    topBar.className = 'workspace-subbar';

    const seg = document.createElement('div');
    seg.className = 'apple-segmented';
    seg.setAttribute('role', 'tablist');

    const tabs: ConsoleSubTab[] = ['live', 'faults', 'pstore'];
    for (const id of tabs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'apple-seg-btn';
      btn.setAttribute('role', 'tab');
      btn.dataset['consoleSubtab'] = id;
      btn.addEventListener('click', () => {
        this.activateSubTab(id);
      });
      this.segButtons.set(id, btn);
      seg.appendChild(btn);
    }

    topBar.appendChild(seg);

    // 1. Live Logs Pane
    this.livePaneEl = document.createElement('div');
    this.livePaneEl.className = 'console-subpane console-subpane-live';
    this.livePaneEl.appendChild(options.logConsole.element);

    // 2. FaultLogger Master-Detail Pane
    this.faultsPaneEl = document.createElement('div');
    this.faultsPaneEl.className = 'console-subpane console-subpane-faults';
    this.faultsPaneEl.hidden = true;

    const faultMaster = document.createElement('div');
    faultMaster.className = 'fault-master-pane';

    const faultMasterTop = document.createElement('div');
    faultMasterTop.className = 'fault-master-top';
    this.faultFilterBarEl = document.createElement('div');
    this.faultFilterBarEl.className = 'fault-filter-pills';

    this.faultRefreshBtn = document.createElement('button');
    this.faultRefreshBtn.type = 'button';
    this.faultRefreshBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs';
    this.faultRefreshBtn.dataset['action'] = 'refresh-faultlogs';
    this.faultRefreshBtn.appendChild(createIcon('refresh', 13));
    this.faultRetryBtn.type = 'button';
    this.faultRetryBtn.className = 'btn btn-secondary btn-xs';
    this.faultRetryBtn.dataset['action'] = 'retry-faultlogs';
    const refreshFaults = () => void this.refreshFaultLogs();
    this.faultRefreshBtn.addEventListener('click', refreshFaults);
    this.faultRetryBtn.addEventListener('click', refreshFaults);

    faultMasterTop.append(this.faultFilterBarEl, this.faultRefreshBtn);

    this.faultListEl = document.createElement('div');
    this.faultListEl.className = 'fault-list-scroll';
    faultMaster.append(faultMasterTop, this.faultListEl);

    const faultDetail = document.createElement('div');
    faultDetail.className = 'fault-detail-pane';
    this.faultDetailHeadEl = document.createElement('div');
    this.faultDetailHeadEl.className = 'fault-detail-header';
    this.faultDetailHeadEl.hidden = true;
    this.faultDetailBodyEl = document.createElement('div');
    this.faultDetailBodyEl.className = 'fault-detail-reader';
    faultDetail.append(this.faultDetailHeadEl, this.faultDetailBodyEl);

    this.faultsPaneEl.append(faultMaster, faultDetail);

    // 3. Pstore Pane
    this.pstorePaneEl = document.createElement('div');
    this.pstorePaneEl.className = 'console-subpane console-subpane-pstore';
    this.pstorePaneEl.hidden = true;

    const pstoreTop = document.createElement('div');
    pstoreTop.className = 'pstore-header-bar';
    this.pstoreTabsEl = document.createElement('div');
    this.pstoreTabsEl.className = 'pstore-file-tabs';

    this.pstoreActionsEl = document.createElement('div');
    this.pstoreActionsEl.className = 'pstore-actions';

    this.pstoreCopyBtn = document.createElement('button');
    this.pstoreCopyBtn.type = 'button';
    this.pstoreCopyBtn.className = 'btn btn-ghost btn-xs';
    this.pstoreCopyBtn.dataset['action'] = 'copy-pstore';
    this.pstoreCopyBtn.addEventListener('click', () => {
      const file = this.getSelectedPstoreFile();
      if (!file) return;
      void navigator.clipboard?.writeText?.(file.content).catch(() => {});
      setButtonIconLabel(this.pstoreCopyBtn, 'check', t('console.detailCopied'), { size: 12 });
      setTimeout(() => {
        setButtonIconLabel(this.pstoreCopyBtn, 'copy', t('pstore.copy'), { size: 12 });
      }, 1400);
    });

    this.pstoreDownloadBtn = document.createElement('button');
    this.pstoreDownloadBtn.type = 'button';
    this.pstoreDownloadBtn.className = 'btn btn-ghost btn-xs';
    this.pstoreDownloadBtn.dataset['action'] = 'download-pstore';
    this.pstoreDownloadBtn.addEventListener('click', () => {
      const file = this.getSelectedPstoreFile();
      if (!file) return;
      downloadTextFile(file.filename, file.content);
    });

    this.pstoreRefreshBtn = document.createElement('button');
    this.pstoreRefreshBtn.type = 'button';
    this.pstoreRefreshBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs';
    this.pstoreRefreshBtn.dataset['action'] = 'refresh-pstore';
    this.pstoreRefreshBtn.appendChild(createIcon('refresh', 13));
    this.pstoreRefreshBtn.addEventListener('click', () => {
      void this.refreshPstore();
    });

    this.pstoreActionsEl.append(this.pstoreCopyBtn, this.pstoreDownloadBtn, this.pstoreRefreshBtn);
    pstoreTop.append(this.pstoreTabsEl, this.pstoreActionsEl);

    this.pstoreContentEl = document.createElement('div');
    this.pstoreContentEl.className = 'pstore-reader';

    this.pstorePaneEl.append(pstoreTop, this.pstoreContentEl);

    this.element.append(topBar, this.livePaneEl, this.faultsPaneEl, this.pstorePaneEl);

    this.applyLocale();
    for (const id of tabs) connectTab(this.segButtons.get(id)!, { live: this.livePaneEl, faults: this.faultsPaneEl, pstore: this.pstorePaneEl }[id], 'console-' + id);
    this.activateSubTab('live');

    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
      this.renderFaultFilterBar();
      this.renderFaultList();
      this.renderFaultDetail();
      this.renderPstore();
    });
  }

  get currentSubTab(): ConsoleSubTab {
    return this.activeSubTab;
  }

  setTargetDevice(deviceId: string | null): void {
    ++this.faultListSeq;
    ++this.faultDetailSeq;
    ++this.pstoreSeq;
    this.activeDeviceId = deviceId;
    this.faultStatus = 'unknown';
    this.faultEntries = [];
    this.faultTypeFilter = 'all';
    this.selectedFaultFilename = null;
    this.selectedFaultDetail = null;
    this.faultsLoading = false;
    this.faultDetailLoading = false;
    this.pstoreData = null;
    this.selectedPstoreFilename = null;
    this.pstoreLoading = false;
    this.renderFaultFilterBar();
    this.renderFaultList();
    this.renderFaultDetail();
    this.renderPstore();
    this.syncSubTabLabels();
    this.options.onFaultCountChange?.(0);
    if (deviceId) {
      if (this.activeSubTab === 'faults') {
        void this.refreshFaultLogs();
      } else if (this.activeSubTab === 'pstore') {
        void this.refreshPstore();
      }
    }
  }

  async prefetchFaultLogs(): Promise<void> {
    if (!this.activeDeviceId || !this.options.onListFaultLogs || this.faultsLoading) {
      return;
    }
    const seq = ++this.faultListSeq;
    const deviceId = this.activeDeviceId;
    try {
      const res = await this.options.onListFaultLogs(deviceId);
      if (seq !== this.faultListSeq || deviceId !== this.activeDeviceId) return;
      this.faultStatus = res.status ?? (res.simulated || res.live_read ? 'complete' : 'failed');
      this.faultEntries = res.entries ?? [];
      this.syncSubTabLabels();
      this.options.onFaultCountChange?.(this.faultEntries.length);
      if (this.activeSubTab === 'faults') {
        this.renderFaultList();
        await this.syncFaultSelection();
      }
    } catch {
      if (seq === this.faultListSeq) this.faultStatus = 'failed';
    }
  }

  activateSubTab(tab: ConsoleSubTab): void {
    this.activeSubTab = tab;
    for (const [id, btn] of this.segButtons.entries()) {
      const active = id === tab;
      btn.classList.toggle('active', active);
      btn.tabIndex = active ? 0 : -1;
      btn.setAttribute('aria-selected', String(active));
    }
    this.livePaneEl.hidden = tab !== 'live';
    if (tab === 'live') this.options.logConsole.refreshVisible();
    this.faultsPaneEl.hidden = tab !== 'faults';
    this.pstorePaneEl.hidden = tab !== 'pstore';
    this.options.onSubTabChange?.(tab);

    if (tab === 'faults' && this.activeDeviceId) {
      if (this.faultEntries.length === 0 && !this.faultsLoading) {
        void this.refreshFaultLogs();
      } else if (this.faultEntries.length > 0) {
        this.renderFaultList();
        void this.syncFaultSelection();
      }
    } else if (tab === 'pstore' && this.activeDeviceId && this.pstoreData === null && !this.pstoreLoading) {
      void this.refreshPstore();
    }
  }

  async refreshFaultLogs(): Promise<void> {
    if (!this.activeDeviceId || !this.options.onListFaultLogs) {
      this.faultEntries = [];
      this.faultsLoading = false;
      this.renderFaultList();
      this.renderFaultDetail();
      return;
    }
    const seq = ++this.faultListSeq;
    const deviceId = this.activeDeviceId;
    this.faultsLoading = true;
    this.renderFaultList();
    try {
      const res = await this.options.onListFaultLogs(deviceId);
      if (seq !== this.faultListSeq || deviceId !== this.activeDeviceId) return;
      this.faultStatus = res.status ?? (res.simulated || res.live_read ? 'complete' : 'failed');
      this.faultEntries = res.entries ?? [];
      this.syncSubTabLabels();
      this.options.onFaultCountChange?.(this.faultEntries.length);
      await this.syncFaultSelection(true);
    } catch {
      if (seq !== this.faultListSeq || deviceId !== this.activeDeviceId) return;
      this.faultEntries = [];
      this.faultStatus = 'failed';
      ++this.faultDetailSeq;
      this.selectedFaultFilename = null;
      this.selectedFaultDetail = null;
      this.faultDetailLoading = false;
      this.syncSubTabLabels();
      this.options.onFaultCountChange?.(0);
    } finally {
      if (seq === this.faultListSeq) {
        this.faultsLoading = false;
        this.renderFaultList();
        this.renderFaultDetail();
      }
    }
  }

  private async syncFaultSelection(refresh = false): Promise<void> {
    const visible = this.visibleFaults();
    const next = visible.find(e => e.filename === this.selectedFaultFilename) ?? visible[0];
    if (!refresh && next && next.filename === this.selectedFaultFilename && (this.selectedFaultDetail || this.faultDetailLoading)) return;
    ++this.faultDetailSeq;
    this.faultDetailLoading = false;
    this.selectedFaultDetail = null;
    this.selectedFaultFilename = null;
    this.renderFaultDetail();
    if (next && this.faultStatus === 'complete') await this.selectFault(next.filename);
  }

  async selectFault(filename: string): Promise<void> {
    if (!this.activeDeviceId || !this.options.onGetFaultLog) return;
    const seq = ++this.faultDetailSeq;
    const deviceId = this.activeDeviceId;
    this.selectedFaultFilename = filename;
    this.selectedFaultDetail = null;
    this.faultDetailLoading = true;
    this.renderFaultList();
    this.renderFaultDetail();
    try {
      const detail = await this.options.onGetFaultLog(deviceId, filename);
      if (seq !== this.faultDetailSeq || deviceId !== this.activeDeviceId) return;
      this.selectedFaultDetail = detail?.filename === filename && detail.device_id === deviceId ? detail : null;
    } catch {
      if (seq !== this.faultDetailSeq || deviceId !== this.activeDeviceId) return;
      this.selectedFaultDetail = null;
    } finally {
      if (seq === this.faultDetailSeq) {
        this.faultDetailLoading = false;
        this.renderFaultDetail();
      }
    }
  }

  async refreshPstore(): Promise<void> {
    if (!this.activeDeviceId || !this.options.onGetPstore) {
      this.pstoreData = null;
      this.pstoreLoading = false;
      this.renderPstore();
      return;
    }
    const seq = ++this.pstoreSeq;
    const deviceId = this.activeDeviceId;
    this.pstoreLoading = true;
    this.renderPstore();
    try {
      const res = await this.options.onGetPstore(deviceId);
      if (seq !== this.pstoreSeq || deviceId !== this.activeDeviceId) return;
      this.pstoreData = res;
      this.selectedPstoreFilename = res.files[0]?.filename ?? null;
      this.syncSubTabLabels();
    } catch {
      if (seq !== this.pstoreSeq || deviceId !== this.activeDeviceId) return;
      this.pstoreData = { status: 'failed', device_id: deviceId, live_read: false, simulated: false, available: false, files: [] };
      this.selectedPstoreFilename = null;
    } finally {
      if (seq === this.pstoreSeq) {
        this.pstoreLoading = false;
        this.renderPstore();
      }
    }
  }

  dispose(): void {
    this.setTargetDevice(null);
    this.unsubscribeLocale();
  }

  private getSelectedPstoreFile(): PstoreFileEntry | null {
    if (!this.pstoreData || !this.selectedPstoreFilename) return null;
    return this.pstoreData.files.find((f) => f.filename === this.selectedPstoreFilename) ?? null;
  }

  private applyLocale(): void {
    this.syncSubTabLabels();
    this.faultRefreshBtn.title = t('deviceBar.refresh');
    setButtonIconLabel(this.faultRetryBtn, 'refresh', t('diagnostics.retry'), { size: 12 });
    this.pstoreRefreshBtn.title = t('deviceBar.refresh');
    setButtonIconLabel(this.pstoreCopyBtn, 'copy', t('pstore.copy'), { size: 12 });
    setButtonIconLabel(this.pstoreDownloadBtn, 'download', t('pstore.download'), { size: 12 });
    this.renderFaultFilterBar();
    this.renderFaultList();
    this.renderFaultDetail();
    this.renderPstore();
  }

  private syncSubTabLabels(): void {
    const liveBtn = this.segButtons.get('live');
    if (liveBtn) liveBtn.textContent = t('console.segLive');

    const faultsBtn = this.segButtons.get('faults');
    if (faultsBtn) {
      const suffix = this.faultEntries.length > 0 ? ` (${this.faultEntries.length})` : '';
      faultsBtn.textContent = `${t('console.segFaults')}${suffix}`;
    }

    const pstoreBtn = this.segButtons.get('pstore');
    if (pstoreBtn) {
      const cnt = this.pstoreData?.files.length ?? 0;
      const suffix = cnt > 0 ? ` (${cnt})` : '';
      pstoreBtn.textContent = `${t('console.segPstore')}${suffix}`;
    }
  }

  private visibleFaults(): FaultLogEntry[] {
    const type = this.faultTypeFilter;
    return this.faultEntries.filter(e => {
      if (type === 'all') return true;
      if (type === 'crashes') return e.fault_type.endsWith('crash');
      if (type === 'freezes') return e.fault_type.endsWith('freeze');
      if (type === 'others') return ['sanitizer', 'other'].includes(e.fault_type);
      return e.fault_type === type;
    });
  }

  private renderFaultFilterBar(): void {
    this.faultFilterBarEl.replaceChildren();
    const setFilter = (type: typeof this.faultTypeFilter) => {
      this.faultTypeFilter = type;
      void this.syncFaultSelection();
      this.renderFaultFilterBar();
      this.renderFaultList();
    };
    for (const type of ['all', 'crashes', 'freezes', 'others'] as const) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'fault-filter-pill';
      btn.classList.toggle('active', this.faultTypeFilter === type);
      btn.setAttribute('aria-pressed', String(this.faultTypeFilter === type));
      btn.dataset['faultFilter'] = type;
      btn.textContent = type === 'all' ? t('faults.filterAll') : t(`faults.${type}`);
      btn.addEventListener('click', () => {
        setFilter(type);
        this.faultFilterBarEl.querySelector<HTMLButtonElement>('.active')?.focus();
      });
      this.faultFilterBarEl.appendChild(btn);
    }
    const detail = document.createElement('select');
    detail.className = 'select-compact fault-detail-filter';
    detail.setAttribute('aria-label', t('faults.type'));
    for (const type of FAULT_FILTER_TYPES) {
      const option = document.createElement('option');
      option.textContent = type === 'all' ? t('faults.type') : t(`faults.${type}`) + ' / ' + type;
      option.value = type;
      option.selected = type === this.faultTypeFilter;
      detail.append(option);
    }
    detail.addEventListener('change', () => {
      setFilter(detail.value as FaultLogType | 'all');
      this.faultFilterBarEl.querySelector('select')?.focus();
    });
    this.faultFilterBarEl.append(detail);
  }

  private diagnosticNotice(text: string): HTMLElement {
    const notice = document.createElement('div');
    notice.className = 'workspace-empty-centered diagnostic-notice';
    notice.setAttribute('role', 'status');
    notice.append(createIcon('shield-alert', 28, { variant: 'duotone' }), text);
    return notice;
  }

  private renderFaultList(): void {
    this.faultListEl.replaceChildren();
    if (this.faultsLoading) {
      const loading = document.createElement('div');
      loading.className = 'workspace-empty-centered';
      loading.textContent = t('faults.loading');
      this.faultListEl.appendChild(loading);
      return;
    }
    if (this.faultStatus !== 'complete') {
      const notice = this.diagnosticNotice(t(`diagnostics.${this.faultStatus}`));
      if (this.faultStatus === 'failed') notice.append(this.faultRetryBtn);
      this.faultListEl.append(notice);
      return;
    }


    const visible = this.visibleFaults();
    if (!visible.length && this.faultEntries.length) {
      this.faultListEl.textContent = t('faults.filtered');
      return;
    }
    if (visible.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'workspace-empty-centered';
      const iconWrap = document.createElement('div');
      iconWrap.className = 'empty-icon-circle';
      iconWrap.appendChild(createIcon('shield-check', 22));
      const title = document.createElement('div');
      title.className = 'empty-title';
      title.textContent = t('faults.emptyTitle');
      const desc = document.createElement('div');
      desc.className = 'empty-desc';
      desc.textContent = t('faults.emptyDesc');
      empty.append(iconWrap, title, desc);
      this.faultListEl.appendChild(empty);
      return;
    }

    for (const entry of visible) {
      const selected = entry.filename === this.selectedFaultFilename;
      const item = document.createElement('button');
      item.type = 'button';
      item.className = `fault-list-item${selected ? ' active' : ''}`;
      item.dataset['faultFilename'] = entry.filename;

      const head = document.createElement('div');
      head.className = 'fault-item-head';
      const badge = document.createElement('span');
      badge.className = `fault-type-badge fault-type-${entry.fault_type}`;
      badge.textContent = t(`faults.${entry.fault_type}`);
      badge.title = entry.fault_type;
      item.setAttribute('aria-pressed', String(selected));
      const ts = document.createElement('span');
      ts.className = 'fault-item-ts';
      ts.textContent = entry.timestamp_text;
      head.append(badge, ts);

      const procRow = document.createElement('div');
      procRow.className = 'fault-item-proc';
      const procName = document.createElement('span');
      procName.className = 'fault-proc-name';
      procName.textContent = entry.process_name;
      const pidEl = document.createElement('span');
      pidEl.className = 'fault-proc-pid';
      pidEl.textContent =
        typeof entry.pid === 'number' && Number.isSafeInteger(entry.pid)
          ? `PID ${entry.pid}`
          : 'PID --';
      procRow.append(procName, pidEl);

      const summary = document.createElement('div');
      summary.className = 'fault-item-summary';
      summary.textContent = entry.summary || entry.filename;

      item.append(head, procRow, summary);
      item.addEventListener('click', () => {
        void this.selectFault(entry.filename);
      });
      this.faultListEl.appendChild(item);
    }
  }

  private renderFaultDetail(): void {
    if (this.faultStatus !== 'complete' || this.faultsLoading ||
        (this.selectedFaultFilename && !this.selectedFaultDetail && !this.faultDetailLoading)) {
      this.faultDetailHeadEl.hidden = true;
      this.faultDetailBodyEl.textContent = this.faultsLoading ? t('faults.loading') :
        this.faultStatus === 'complete' ? t('diagnostics.failed') : '';
      return;
    }
    if (this.faultDetailLoading) {
      this.faultDetailHeadEl.hidden = true;
      const loading = document.createElement('div');
      loading.className = 'workspace-empty-centered';
      loading.textContent = t('faults.loadingDetail');
      this.faultDetailBodyEl.replaceChildren(loading);
      return;
    }

    const detail = this.selectedFaultDetail;
    if (!detail) {
      this.faultDetailHeadEl.hidden = true;
      const empty = document.createElement('div');
      empty.className = 'workspace-empty-centered';
      const hint = document.createElement('div');
      hint.className = 'empty-desc';
      hint.textContent = t(this.faultEntries.length ? 'faults.selectHint' : 'faults.emptyDetail');
      empty.append(hint);
      this.faultDetailBodyEl.replaceChildren(empty);
      return;
    }

    this.faultDetailHeadEl.hidden = false;
    const meta = document.createElement('div');
    meta.className = 'fault-detail-meta';

    const badge = document.createElement('span');
    badge.className = `fault-type-badge fault-type-${detail.fault_type}`;
    badge.textContent = t(`faults.${detail.fault_type}`);
    badge.title = detail.fault_type;

    const fname = document.createElement('span');
    fname.className = 'fault-detail-filename';
    fname.textContent = detail.filename;

    const sizeEl = document.createElement('span');
    sizeEl.className = 'fault-detail-size';


    const entry = this.faultEntries.find(e => e.filename === detail.filename);
    sizeEl.textContent = [entry?.timestamp_text, 'PID ' + (entry?.pid ?? '—'), formatBytes(detail.size_bytes)].join(' / ');
    const proc = document.createElement('strong');
    proc.textContent = detail.process_name;
    fname.title = detail.filename;
    const copyName = document.createElement('button');
    copyName.className = 'btn btn-ghost btn-xs';
    copyName.title = t('faults.copyName');
    copyName.setAttribute('aria-label', copyName.title);
    copyName.append(createIcon('copy', 14));
    copyName.addEventListener('click', () => void navigator.clipboard?.writeText?.(detail.filename).catch(() => {}));
    meta.append(badge, proc, sizeEl, fname, copyName);
    if (detail.truncated) {
      const trunc = document.createElement('span');
      trunc.className = 'badge badge-warn';
      trunc.textContent = t('faults.truncated');
      meta.appendChild(trunc);
    }

    const actions = document.createElement('div');
    actions.className = 'fault-detail-actions';

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-ghost btn-xs';
    copyBtn.dataset['action'] = 'copy-faultlog';
    setButtonIconLabel(copyBtn, 'copy', t('faults.copy'), { size: 12 });
    copyBtn.addEventListener('click', () => {
      void navigator.clipboard?.writeText?.(detail.content).catch(() => {});
      setButtonIconLabel(copyBtn, 'check', t('console.detailCopied'), { size: 12 });
      setTimeout(() => {
        setButtonIconLabel(copyBtn, 'copy', t('faults.copy'), { size: 12 });
      }, 1400);
    });

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.className = 'btn btn-secondary btn-xs';
    dlBtn.dataset['action'] = 'download-faultlog';
    setButtonIconLabel(dlBtn, 'download', t('faults.download'), { size: 12 });
    dlBtn.addEventListener('click', () => {
      downloadTextFile(detail.filename, detail.content);
    });

    const toggle = document.createElement('button');
    toggle.className = 'btn btn-ghost btn-xs';
    toggle.textContent = t('faults.raw');
    toggle.setAttribute('aria-pressed', 'false');
    toggle.addEventListener('click', () => {
      const raw = toggle.getAttribute('aria-pressed') !== 'true';
      toggle.setAttribute('aria-pressed', String(raw));
      codeWrap.classList.toggle('is-raw', raw);
      renderHighlightedCodeLines(codeWrap, detail.content, 0, raw);
      this.faultDetailBodyEl.scrollTop = 0;
    });
    actions.append(toggle, copyBtn, dlBtn);
    this.faultDetailHeadEl.replaceChildren(meta, actions);

    const codeWrap = document.createElement('div');
    codeWrap.className = 'stack-code-viewer';
    renderHighlightedCodeLines(codeWrap, detail.content);
    this.faultDetailBodyEl.replaceChildren(codeWrap);
  }

  private renderPstore(): void {
    this.pstoreTabsEl.replaceChildren();
    if (this.pstoreLoading) {
      this.pstoreCopyBtn.disabled = true;
      this.pstoreDownloadBtn.disabled = true;
      const loading = document.createElement('div');
      loading.className = 'workspace-empty-centered';
      loading.textContent = t('pstore.loading');
      this.pstoreContentEl.replaceChildren(loading);
      return;
    }

    const status = this.pstoreData?.status ?? (!this.pstoreData ? 'unknown' :
      this.pstoreData.live_read || this.pstoreData.simulated ? 'complete' : 'failed');
    if (status !== 'complete') {
      this.pstoreCopyBtn.disabled = this.pstoreDownloadBtn.disabled = true;
      this.pstoreContentEl.replaceChildren(this.diagnosticNotice(t('diagnostics.' + status as 'diagnostics.failed')));
      return;
    }
    const files = this.pstoreData?.available ? this.pstoreData.files : [];
    if (files.length === 0) {
      this.pstoreCopyBtn.disabled = true;
      this.pstoreDownloadBtn.disabled = true;
      const empty = document.createElement('div');
      empty.className = 'workspace-empty-centered';
      const iconWrap = document.createElement('div');
      iconWrap.className = 'empty-icon-circle';
      iconWrap.appendChild(createIcon('hard-drive', 22));
      const title = document.createElement('div');
      title.className = 'empty-title';
      title.textContent = t('pstore.emptyTitle');
      const desc = document.createElement('div');
      desc.className = 'empty-desc';
      desc.textContent = t('pstore.emptyDesc');
      empty.append(iconWrap, title, desc);
      this.pstoreContentEl.replaceChildren(empty);
      return;
    }

    this.pstoreCopyBtn.disabled = false;
    this.pstoreDownloadBtn.disabled = false;

    for (const file of files) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `pstore-file-tab${file.filename === this.selectedPstoreFilename ? ' active' : ''}`;
      btn.dataset['pstoreFile'] = file.filename;
      btn.textContent = `${file.filename} (${formatBytes(file.size_bytes)})`;
      btn.addEventListener('click', () => {
        this.selectedPstoreFilename = file.filename;
        this.renderPstore();
      });
      this.pstoreTabsEl.appendChild(btn);
    }

    const active = this.getSelectedPstoreFile() ?? files[0]!;
    if (active.truncated) {
      const truncBadge = document.createElement('span');
      truncBadge.className = 'badge badge-warn';
      truncBadge.textContent = t('faults.truncated');
      this.pstoreTabsEl.appendChild(truncBadge);
    }
    const codeWrap = document.createElement('div');
    codeWrap.className = 'stack-code-viewer';
    renderHighlightedCodeLines(codeWrap, active.content);
    this.pstoreContentEl.replaceChildren(codeWrap);
  }
}
