// 60-second forensic bundle drawer showing paths, SUMMARY.md, and redaction_timeline.json
// with full reactive i18n.

import type { ForensicBundleResponse, RedactionTimeline } from '../api/client';
import { onLocaleChange, t } from '../i18n';

export interface ForensicDrawerOptions {
  onCaptureBundle?: (
    windowSec: number,
    reason: string,
  ) => Promise<ForensicBundleResponse>;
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
  private readonly pathsTitleEl: HTMLHeadingElement;
  private readonly pathsEl: HTMLDListElement;
  private readonly summaryTitleEl: HTMLHeadingElement;
  private readonly summaryPreEl: HTMLPreElement;
  private readonly timelineTitleEl: HTMLHeadingElement;
  private readonly timelineListEl: HTMLDivElement;
  private readonly options: ForensicDrawerOptions;
  private readonly unsubscribeLocale: () => void;

  private busy = false;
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
      this.syncCaptureButtonLabel();
    });

    this.reasonInputEl = document.createElement('input');
    this.reasonInputEl.type = 'text';
    this.reasonInputEl.className = 'input-compact forensic-reason-input';

    this.captureBtn = document.createElement('button');
    this.captureBtn.type = 'button';
    this.captureBtn.className = 'btn btn-accent';
    this.captureBtn.dataset['action'] = 'capture-forensic';
    this.captureBtn.addEventListener('click', () => {
      void this.triggerCapture();
    });

    controls.append(this.windowSelectEl, this.reasonInputEl, this.captureBtn);

    this.statusEl = document.createElement('div');
    this.statusEl.className = 'forensic-status';

    const bodyGrid = document.createElement('div');
    bodyGrid.className = 'forensic-grid';

    const pathsCard = document.createElement('div');
    pathsCard.className = 'forensic-card';
    this.pathsTitleEl = document.createElement('h3');
    this.pathsTitleEl.className = 'subpanel-title';
    this.pathsEl = document.createElement('dl');
    this.pathsEl.className = 'kv-paths';
    pathsCard.append(this.pathsTitleEl, this.pathsEl);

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
    this.timelineListEl = document.createElement('div');
    this.timelineListEl.className = 'timeline-list';
    timelineCard.append(this.timelineTitleEl, this.timelineListEl);

    bodyGrid.append(pathsCard, summaryCard, timelineCard);
    this.element.append(controls, this.statusEl, bodyGrid);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  getBundle(): ForensicBundleResponse | null {
    return this.currentBundle;
  }

  setBundle(bundle: ForensicBundleResponse): void {
    this.currentBundle = bundle;
    this.statusState = { kind: 'ready', id: bundle.bundle_id };
    this.renderStatus();
    this.renderBundle(bundle);
  }

  dispose(): void {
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
    this.pathsTitleEl.textContent = t('forensic.pathsTitle');
    this.summaryTitleEl.textContent = t('forensic.summaryTitle');
    this.timelineTitleEl.textContent = t('forensic.timelineTitle');
    this.renderStatus();

    if (this.currentBundle) {
      this.renderBundle(this.currentBundle);
    } else {
      this.summaryPreEl.textContent = t('forensic.summaryEmpty');
      this.timelineListEl.textContent = t('forensic.timelineEmpty');
    }
  }

  private syncCaptureButtonLabel(): void {
    const sec = Number(this.windowSelectEl.value) || 60;
    this.captureBtn.textContent = t('forensic.captureBtn', { sec });
  }

  private renderStatus(): void {
    switch (this.statusState.kind) {
      case 'idle':
        this.statusEl.textContent = t('forensic.defaultStatus');
        break;
      case 'capturing':
        this.statusEl.textContent = t('forensic.capturing', { sec: this.statusState.sec });
        break;
      case 'ready':
        this.statusEl.textContent = t('forensic.ready', { id: this.statusState.id });
        break;
      case 'failed':
        this.statusEl.textContent = t('forensic.failed', { err: this.statusState.err });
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
      dd.textContent = v;
      this.pathsEl.append(dt, dd);
    }

    this.summaryPreEl.textContent =
      bundle.summary_markdown ??
      t('forensic.summaryFallback', {
        id: bundle.bundle_id,
        path: bundle.summary_path,
        count: bundle.privacy_blanked_intervals ?? 0,
      });

    this.renderTimeline(bundle.redaction_timeline, bundle.privacy_blanked_intervals);
  }

  private async triggerCapture(): Promise<void> {
    if (this.busy || !this.options.onCaptureBundle) {
      return;
    }
    const windowSec = Number(this.windowSelectEl.value) || 60;
    const reason = this.reasonInputEl.value.trim() || 'manual_ui_capture';
    this.busy = true;
    this.captureBtn.disabled = true;
    this.statusState = { kind: 'capturing', sec: windowSec };
    this.renderStatus();
    try {
      const bundle = await this.options.onCaptureBundle(windowSec, reason);
      this.setBundle(bundle);
    } catch (err) {
      this.statusState = {
        kind: 'failed',
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderStatus();
    } finally {
      this.busy = false;
      this.captureBtn.disabled = false;
    }
  }

  private renderTimeline(
    timeline?: RedactionTimeline,
    fallbackBlankedCount?: number,
  ): void {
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
    if (intervals.length === 0) {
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
