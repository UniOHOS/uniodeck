// UnioDeck 2.0 Full-Width Master-Detail Forensic Archive Workspace:
// Clean empty hero state (zero nested empty black boxes), copyable paths,
// rendered SUMMARY.md reader, and visual privacy redaction timeline strip.

import type { ForensicBundleResponse, RedactionTimeline } from '../api/client';
import { formatLocalDateTime, onLocaleChange, t } from '../i18n';
import { createIcon, setButtonIconLabel } from './icons';

export function formatMiddleEllipsisPath(fullPath: string, maxChars = 34): string {
  const trimmed = fullPath.trim();
  if (trimmed.length <= maxChars || !trimmed.includes('/')) {
    return trimmed;
  }
  const leadingSlash = trimmed.startsWith('/');
  const parts = trimmed.split('/').filter((s) => s.length > 0);
  if (parts.length < 3) {
    return trimmed;
  }
  const leaf = parts[parts.length - 1]!;
  const twoPrefix = `${leadingSlash ? '/' : ''}${parts[0]}/${parts[1]}`;
  const candidateTwo = `${twoPrefix}/.../${leaf}`;
  if (candidateTwo.length <= maxChars) {
    return candidateTwo;
  }
  const onePrefix = `${leadingSlash ? '/' : ''}${parts[0]}`;
  const candidateOne = `${onePrefix}/.../${leaf}`;
  if (candidateOne.length <= maxChars) {
    return candidateOne;
  }
  const shortCandidate = `.../${leaf}`;
  if (shortCandidate.length <= maxChars) {
    return shortCandidate;
  }
  return `.../${leaf.slice(Math.max(0, leaf.length - Math.max(8, maxChars - 4)))}`;
}

function renderSummaryMarkdown(target: HTMLElement, markdown: string): void {
  const lines = markdown.split('\n');
  const frag = document.createDocumentFragment();
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (i > 0) {
      frag.appendChild(document.createTextNode('\n'));
    }
    if (/^#{1,3}\s+/.test(line)) {
      const span = document.createElement('span');
      span.className = 'md-summary-heading';
      span.textContent = line;
      frag.appendChild(span);
      continue;
    }
    const bulletMatch = /^(\s*-\s+)([^:]+:)(\s*.*)$/.exec(line);
    if (bulletMatch) {
      const bullet = document.createElement('span');
      bullet.className = 'md-summary-bullet';
      bullet.textContent = bulletMatch[1]!;
      const key = document.createElement('span');
      key.className = 'md-summary-key';
      key.textContent = bulletMatch[2]!;
      const val = document.createElement('span');
      val.className = 'md-summary-val';
      val.textContent = bulletMatch[3]!;
      frag.append(bullet, key, val);
      continue;
    }
    frag.appendChild(document.createTextNode(line));
  }
  target.replaceChildren(frag);
}

export interface ForensicDrawerOptions {
  onCaptureBundle?: (
    windowSec: number,
    reason: string,
  ) => Promise<ForensicBundleResponse>;
  onWindowChange?: (seconds: number) => void;
  onHeroVisibilityChange?: (heroVisible: boolean) => void;
}

type ForensicStatusState =
  | { kind: 'idle' }
  | { kind: 'capturing'; sec: number }
  | { kind: 'ready'; id: string }
  | { kind: 'failed'; err: string };

export class ForensicDrawer {
  readonly element: HTMLElement;

  private readonly reasonInputEl: HTMLInputElement;
  private readonly windowSelectEl: HTMLSelectElement;
  private readonly windowOptionEls: Array<{ sec: number; el: HTMLOptionElement }> = [];
  private readonly captureBtn: HTMLButtonElement;
  private readonly statusEl: HTMLDivElement;

  private readonly emptyHeroEl: HTMLDivElement;
  private readonly emptyTitleEl: HTMLDivElement;
  private readonly emptyDescEl: HTMLDivElement;
  private readonly emptyCaptureBtn: HTMLButtonElement;

  private readonly bodyGridEl: HTMLDivElement;
  private readonly pathsTitleEl: HTMLHeadingElement;
  private readonly pathsEl: HTMLDListElement;
  private readonly summaryTitleEl: HTMLHeadingElement;
  private readonly summaryPreEl: HTMLPreElement;
  private readonly timelineTitleEl: HTMLHeadingElement;
  private readonly timelineBarWrapEl: HTMLDivElement;
  private readonly timelineListEl: HTMLDivElement;
  private readonly options: ForensicDrawerOptions;
  private readonly unsubscribeLocale: () => void;

  private busy = false;
  private captureSeq = 0;
  private currentBundle: ForensicBundleResponse | null = null;
  private statusState: ForensicStatusState = { kind: 'idle' };

  constructor(options: ForensicDrawerOptions = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'forensic-drawer';

    const controls = document.createElement('div');
    controls.className = 'forensic-controls';

    this.windowSelectEl = document.createElement('select');
    this.windowSelectEl.className = 'select-compact';
    for (const sec of [15, 30, 60]) {
      const opt = document.createElement('option');
      opt.value = String(sec);
      if (sec === 60) opt.selected = true;
      this.windowSelectEl.appendChild(opt);
      this.windowOptionEls.push({ sec, el: opt });
    }
    this.windowSelectEl.addEventListener('change', () => {
      this.options.onWindowChange?.(Number(this.windowSelectEl.value));
      this.syncCaptureButtonLabel();
    });

    this.reasonInputEl = document.createElement('input');
    this.reasonInputEl.type = 'text';
    this.reasonInputEl.className = 'input-compact forensic-reason-input';

    this.captureBtn = document.createElement('button');
    this.captureBtn.type = 'button';
    this.captureBtn.className = 'btn btn-secondary';
    this.captureBtn.dataset['action'] = 'capture-forensic';
    this.captureBtn.addEventListener('click', () => {
      void this.triggerCapture();
    });

    this.statusEl = document.createElement('div');
    this.statusEl.className = 'forensic-status';
    this.statusEl.setAttribute('role', 'status');

    controls.append(this.windowSelectEl, this.reasonInputEl, this.captureBtn, this.statusEl);

    // Clean empty state hero (shown when currentBundle === null; zero nested empty boxes!)
    this.emptyHeroEl = document.createElement('div');
    this.emptyHeroEl.className = 'forensic-empty-hero';

    const heroIcon = document.createElement('div');
    heroIcon.className = 'empty-icon-circle empty-icon-circle-lg';
    heroIcon.appendChild(createIcon('archive', 28));

    this.emptyTitleEl = document.createElement('div');
    this.emptyTitleEl.className = 'empty-title';

    this.emptyDescEl = document.createElement('div');
    this.emptyDescEl.className = 'empty-desc';

    this.emptyCaptureBtn = document.createElement('button');
    this.emptyCaptureBtn.type = 'button';
    this.emptyCaptureBtn.className = 'btn btn-accent forensic-hero-cta';
    this.emptyCaptureBtn.dataset['action'] = 'capture-forensic-hero';
    this.emptyCaptureBtn.addEventListener('click', () => {
      void this.triggerCapture();
    });

    this.emptyHeroEl.append(heroIcon, this.emptyTitleEl, this.emptyDescEl, this.emptyCaptureBtn);

    // Master-Detail grid (shown only once a bundle exists)
    this.bodyGridEl = document.createElement('div');
    this.bodyGridEl.className = 'forensic-grid';
    this.bodyGridEl.hidden = true;

    const pathsCard = document.createElement('div');
    pathsCard.className = 'forensic-card forensic-paths-card';
    this.pathsTitleEl = document.createElement('h3');
    this.pathsTitleEl.className = 'subpanel-title';
    this.pathsEl = document.createElement('dl');
    this.pathsEl.className = 'kv-paths';
    pathsCard.append(this.pathsTitleEl, this.pathsEl);

    const rightStack = document.createElement('div');
    rightStack.className = 'forensic-right-stack';

    const summaryCard = document.createElement('div');
    summaryCard.className = 'forensic-card';
    this.summaryTitleEl = document.createElement('h3');
    this.summaryTitleEl.className = 'subpanel-title';
    this.summaryPreEl = document.createElement('pre');
    this.summaryPreEl.className = 'code-preview';
    summaryCard.append(this.summaryTitleEl, this.summaryPreEl);

    const timelineCard = document.createElement('div');
    timelineCard.className = 'forensic-card';
    this.timelineTitleEl = document.createElement('h3');
    this.timelineTitleEl.className = 'subpanel-title';
    this.timelineBarWrapEl = document.createElement('div');
    this.timelineBarWrapEl.className = 'redaction-timeline-bar-wrap';
    this.timelineListEl = document.createElement('div');
    this.timelineListEl.className = 'timeline-list';
    timelineCard.append(this.timelineTitleEl, this.timelineBarWrapEl, this.timelineListEl);

    rightStack.append(summaryCard, timelineCard);
    this.bodyGridEl.append(pathsCard, rightStack);
    this.element.append(controls, this.emptyHeroEl, this.bodyGridEl);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isEmptyHeroVisible(): boolean {
    return this.currentBundle === null;
  }

  setHeroCtaDemoted(demoted: boolean): void {
    const next = Boolean(demoted);
    this.emptyCaptureBtn.classList.toggle('btn-accent', !next);
    this.emptyCaptureBtn.classList.toggle('btn-secondary', next);
  }

  getBundle(): ForensicBundleResponse | null {
    return this.currentBundle;
  }

  setBundle(bundle: ForensicBundleResponse): void {
    this.currentBundle = bundle;
    this.statusState = { kind: 'ready', id: bundle.bundle_id };
    this.emptyHeroEl.hidden = true;
    this.bodyGridEl.hidden = false;
    this.syncCaptureButtonLabel();
    this.renderStatus();
    this.renderBundle(bundle);
    this.options.onHeroVisibilityChange?.(false);
  }

  clear(): void {
    ++this.captureSeq;
    this.busy = false;
    this.captureBtn.disabled = false;
    this.emptyCaptureBtn.disabled = false;
    this.currentBundle = null;
    this.statusState = { kind: 'idle' };
    this.emptyHeroEl.hidden = false;
    this.bodyGridEl.hidden = true;
    this.pathsEl.replaceChildren();
    this.summaryPreEl.replaceChildren();
    this.timelineBarWrapEl.replaceChildren();
    this.timelineListEl.replaceChildren();
    this.syncCaptureButtonLabel();
    this.renderStatus();
    this.options.onHeroVisibilityChange?.(true);
  }

  dispose(): void {
    this.clear();
    this.unsubscribeLocale();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('forensic.ariaLabel'));
    this.windowSelectEl.setAttribute('aria-label', t('forensic.windowAria'));
    for (const item of this.windowOptionEls) {
      item.el.textContent = t('forensic.windowOption', { sec: item.sec });
    }
    this.reasonInputEl.placeholder = t('forensic.reasonPlaceholder');
    this.reasonInputEl.setAttribute('aria-label', t('forensic.reasonAria'));
    this.syncCaptureButtonLabel();
    this.emptyTitleEl.textContent = t('forensic.emptyTitle');
    this.emptyDescEl.textContent = t('forensic.emptyDesc');
    this.pathsTitleEl.textContent = t('forensic.pathsTitle');
    this.summaryTitleEl.textContent = t('forensic.summaryTitle');
    this.timelineTitleEl.textContent = t('forensic.timelineTitle');
    this.renderStatus();

    if (this.currentBundle) {
      this.emptyHeroEl.hidden = true;
      this.bodyGridEl.hidden = false;
      this.renderBundle(this.currentBundle);
    } else {
      this.emptyHeroEl.hidden = false;
      this.bodyGridEl.hidden = true;
    }
  }

  private syncCaptureButtonLabel(): void {
    const sec = Number(this.windowSelectEl.value) || 60;
    const heroLabel = t('forensic.captureBtn', { sec });
    const inlineLabel = this.currentBundle ? t('forensic.rearchiveBtn') : heroLabel;
    setButtonIconLabel(this.captureBtn, 'archive', inlineLabel, { size: 13 });
    setButtonIconLabel(this.emptyCaptureBtn, 'archive', heroLabel, { size: 14 });
  }

  private renderStatus(): void {
    switch (this.statusState.kind) {
      case 'idle':
        this.statusEl.textContent = t('forensic.defaultStatus');
        this.statusEl.dataset['tone'] = 'idle';
        break;
      case 'capturing':
        this.statusEl.textContent = t('forensic.capturing', { sec: this.statusState.sec });
        this.statusEl.dataset['tone'] = 'info';
        break;
      case 'ready':
        if (this.currentBundle?.partial || this.currentBundle?.redaction_timeline?.media_status === 'failed') {
          const timeline = this.currentBundle.redaction_timeline;
          this.statusEl.textContent = t('forensic.partial', { id: this.statusState.id,
            err: timeline?.media_error || (timeline?.media_status === 'failed' ? t('forensic.mediaFailure') :
              timeline?.pstore_status ? 'Pstore ' + timeline.pstore_status : t('forensic.unknown')) });
          this.statusEl.dataset['tone'] = 'warning';
          break;
        }
        this.statusEl.textContent = t('forensic.ready', { id: this.statusState.id });
        this.statusEl.dataset['tone'] = 'ok';
        break;
      case 'failed':
        this.statusEl.textContent = t('forensic.failed', { err: this.statusState.err });
        this.statusEl.dataset['tone'] = 'danger';
        break;
    }
  }

  private renderBundle(bundle: ForensicBundleResponse): void {
    this.pathsEl.replaceChildren();
    const rows: Array<[string, string]> = [
      [t('forensic.pathRoot'), bundle.bundle_dir],
      [t('forensic.pathSummary'), bundle.summary_path],
      [t('forensic.pathShareable'), bundle.shareable_dir],
      [t('forensic.pathPrivate'), bundle.raw_private_dir],
      [t('forensic.pathSha'), bundle.sha256sums_path],
    ];
    if (bundle.redaction_timeline_path) {
      rows.push([t('forensic.pathTimeline'), bundle.redaction_timeline_path]);
    }
    if (bundle.outer_sha256sums_hash) {
      rows.push([t('forensic.pathOuterSha'), bundle.outer_sha256sums_hash]);
    }
    for (const [k, v] of rows) {
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.className = 'kv-path-dd';

      const valSpan = document.createElement('span');
      valSpan.className = 'kv-path-val';
      valSpan.textContent = formatMiddleEllipsisPath(v);
      valSpan.title = v;
      valSpan.dataset['fullPath'] = v;
      valSpan.setAttribute('role', 'button');
      valSpan.tabIndex = 0;
      valSpan.setAttribute('aria-label', t('forensic.expand') + ' ' + v);
      valSpan.setAttribute('aria-expanded', 'false');
      valSpan.addEventListener('click', () => {
        const open = valSpan.classList.toggle('expanded');
        valSpan.textContent = open ? v : formatMiddleEllipsisPath(v);
        valSpan.setAttribute('aria-expanded', String(open));
      });
      valSpan.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          valSpan.click();
        }
      });

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-ghost btn-xs kv-copy-btn';
      copyBtn.dataset['action'] = 'copy-forensic-path';
      setButtonIconLabel(copyBtn, 'copy', t('forensic.copyPath'), { size: 11 });
      copyBtn.addEventListener('click', () => {
        void navigator.clipboard?.writeText?.(v).catch(() => {});
        setButtonIconLabel(copyBtn, 'check', t('forensic.copied'), { size: 11 });
        setTimeout(() => {
          setButtonIconLabel(copyBtn, 'copy', t('forensic.copyPath'), { size: 11 });
        }, 1200);
      });

      dd.append(valSpan, copyBtn);
      this.pathsEl.append(dt, dd);
    }

    const summaryText =
      bundle.summary_markdown ??
      t('forensic.summaryFallback', {
        id: bundle.bundle_id,
        path: bundle.summary_path,
        count: bundle.privacy_blanked_intervals ?? 0,
      });
    renderSummaryMarkdown(this.summaryPreEl, summaryText);

    this.renderTimeline(bundle.redaction_timeline, bundle.privacy_blanked_intervals);
  }

  async triggerCapture(): Promise<void> {
    if (this.busy || !this.options.onCaptureBundle) {
      return;
    }
    const seq = ++this.captureSeq;
    const windowSec = Number(this.windowSelectEl.value) || 60;
    const reason = this.reasonInputEl.value.trim() || 'manual_ui_capture';
    this.busy = true;
    this.captureBtn.disabled = true;
    this.emptyCaptureBtn.disabled = true;
    this.statusState = { kind: 'capturing', sec: windowSec };
    this.renderStatus();
    try {
      const bundle = await this.options.onCaptureBundle(windowSec, reason);
      if (seq !== this.captureSeq) return;
      this.setBundle(bundle);
    } catch (err) {
      if (seq !== this.captureSeq) return;
      this.statusState = {
        kind: 'failed',
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderStatus();
    } finally {
      if (seq === this.captureSeq) {
        this.busy = false;
        this.captureBtn.disabled = false;
        this.emptyCaptureBtn.disabled = false;
      }
    }
  }

  private renderTimeline(
    timeline?: RedactionTimeline,
    fallbackBlankedCount?: number,
  ): void {
    this.timelineBarWrapEl.replaceChildren();
    this.timelineListEl.replaceChildren();
    if (!timeline) {
      const pre = document.createElement('div');
      pre.className = 'muted-note';
      pre.textContent =
        fallbackBlankedCount !== undefined
          ? t('forensic.timelineNoInlineCount', { count: fallbackBlankedCount })
          : t('forensic.timelineNoInline');
      this.timelineListEl.appendChild(pre);
      return;
    }

    const intervals = timeline.privacy_intervals ?? timeline.blanked_intervals ?? [];
    const clips = timeline.clips ?? [];
    const allStarts = [
      ...intervals.map((iv) => iv.start_pts_us),
      ...clips.map((c) => c.start_pts_us),
    ].filter((v) => Number.isFinite(v));
    const allEnds = [
      ...intervals.map((iv) => iv.end_pts_us),
      ...clips.map((c) => c.end_pts_us),
    ].filter((v) => Number.isFinite(v));
    const configuredWindowUs = Math.max(1, (timeline.window_sec ?? 60) * 1_000_000);
    const minPts = allStarts.length > 0 ? Math.min(...allStarts) : 0;
    const maxPts = allEnds.length > 0 ? Math.max(...allEnds) : configuredWindowUs;
    const spanUs = configuredWindowUs;
    // Support both 0-based relative timelines and real monotonic device uptime pts_us.
    const originUs = timeline.capture_window?.start_mono_us ?? (maxPts <= spanUs ? 0 : Math.min(minPts, Math.max(0, maxPts - spanUs)));

    // Visual proportional Privacy Redaction Timeline Bar
    const barCaption = document.createElement('div');
    barCaption.className = 'redaction-bar-caption';
    const failed = timeline.media_status === 'failed';
    const summary = document.createElement('div');
    summary.className = 'bundle-coverage';
    summary.textContent = t('forensic.coverage', {
      sec: timeline.window_sec ?? '—', coverage: timeline.actual_coverage_sec ?? '—',
      clips: clips.length, count: intervals.length,
    }) + ' / ' + formatLocalDateTime(timeline.capture_window?.end_wall_ms ?? 0);
    barCaption.textContent = failed ? t('forensic.mediaFailure') :
      intervals.length === 0 && !clips.length ? t('forensic.mediaAbsent') :
      intervals.length === 0
        ? t('forensic.timelineBarClean')
        : t('forensic.timelineBarRedacted', { count: intervals.length });

    const track = document.createElement('div');
    track.className = 'redaction-bar-track';
    track.dataset['redactionTrack'] = 'true';

    const position = (pts: number) => Math.max(0, Math.min(100, (pts - originUs) / spanUs * 100));
    const segment = (start: number, end: number, className: string) => {
      const seg = document.createElement('div');
      seg.className = className;
      seg.style.left = position(start) + '%';
      seg.style.width = Math.max(0, position(end) - position(start)) + '%';
      return seg;
    };
    if (!failed) for (const clip of clips) {
      track.appendChild(segment(clip.start_pts_us, clip.end_pts_us, 'media-segment'));
    }
    for (const iv of intervals) {
      if (iv.end_pts_us <= originUs || iv.start_pts_us >= originUs + spanUs) continue;
      const seg = segment(iv.start_pts_us, iv.end_pts_us, 'redaction-bar-seg');
      const durMs = Math.max(0, Math.round((iv.end_pts_us - iv.start_pts_us) / 1000));
      seg.title = `${iv.reason} (${durMs} ms)`;
      track.appendChild(seg);
    }

    const ticks = document.createElement('div');
    ticks.className = 'timeline-axis';
    for (const fraction of [1, .75, .5, .25, 0]) {
      const tick = document.createElement('span');
      tick.textContent = fraction ? '−' + fraction * spanUs / 1e6 + 's' : t('forensic.now');
      ticks.append(tick);
    }
    this.timelineBarWrapEl.append(summary, barCaption, track, ticks);

    if (!failed && clips.length && intervals.length === 0) {
      const clean = document.createElement('div');
      clean.className = 'timeline-clean';
      clean.textContent = t('forensic.timelineClean');
      this.timelineListEl.appendChild(clean);
    } else {
      for (const iv of intervals) {
        const item = document.createElement('div');
        item.className = 'timeline-item';
        const durMs = Math.max(0, Math.round((iv.end_pts_us - iv.start_pts_us) / 1000));
        item.textContent = t('forensic.timelineBlankItem', {
          start: iv.start_pts_us,
          end: iv.end_pts_us,
          dur: durMs,
          reason: iv.reason,
        });
        this.timelineListEl.appendChild(item);
      }
    }

    if (timeline.clips && timeline.clips.length > 0) {
      const clipsHead = document.createElement('div');
      clipsHead.className = 'timeline-subhead';
      clipsHead.textContent = t('forensic.timelineClips', { count: timeline.clips.length });
      this.timelineListEl.appendChild(clipsHead);

      for (const clip of timeline.clips) {
        const c = document.createElement('div');
        c.className = 'timeline-clip';
        const clipName = clip.filename ?? clip.clip_file ?? 'unknown_clip.mp4';
        c.textContent = `${clipName} (${clip.start_pts_us} .. ${clip.end_pts_us} us)`;
        this.timelineListEl.appendChild(c);
      }
    }
  }
}
