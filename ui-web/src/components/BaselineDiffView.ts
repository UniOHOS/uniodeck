// Cross-version SQLite WAL baseline comparison table with PASS/WARN/REGRESSION verdicts
// and full reactive i18n.

import type {
  BaselineDiffResponse,
  BaselineMetricDiff,
  BaselineVerdict,
} from '../api/client';
import { onLocaleChange, t, type TranslationKey } from '../i18n';

export interface BaselineDiffViewOptions {
  onCompare?: (baselineBuild: string, candidateBuild: string) => Promise<BaselineDiffResponse>;
}

const VERDICT_CLASS: Readonly<Record<BaselineVerdict, string>> = {
  PASS: 'verdict-pass',
  INCONCLUSIVE: 'verdict-muted',
  WARN: 'verdict-warn',
  REGRESSION: 'verdict-regression',
};

const VERDICT_LABEL_KEY: Readonly<Record<BaselineVerdict, TranslationKey>> = {
  PASS: 'verdict.PASS',
  INCONCLUSIVE: 'verdict.INCONCLUSIVE',
  WARN: 'verdict.WARN',
  REGRESSION: 'verdict.REGRESSION',
};

type BaselineStatusState =
  | { kind: 'idle' }
  | { kind: 'need_both' }
  | { kind: 'comparing'; base: string; cand: string }
  | { kind: 'compared'; device: string; base: string; cand: string; count: number }
  | { kind: 'failed'; err: string };

export class BaselineDiffView {
  readonly element: HTMLElement;

  private readonly baselineInputEl: HTMLInputElement;
  private readonly candidateInputEl: HTMLInputElement;
  private readonly compareBtn: HTMLButtonElement;
  private readonly overallBadgeEl: HTMLSpanElement;
  private readonly statusEl: HTMLSpanElement;
  private readonly headerCells: Array<{ key: TranslationKey; el: HTMLTableCellElement }> = [];
  private readonly tbodyEl: HTMLTableSectionElement;
  private readonly options: BaselineDiffViewOptions;
  private readonly unsubscribeLocale: () => void;

  private busy = false;
  private compareSeq = 0;
  private currentDiff: BaselineDiffResponse | null = null;
  private statusState: BaselineStatusState = { kind: 'idle' };

  constructor(options: BaselineDiffViewOptions = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'baseline-diff-view';

    const controls = document.createElement('div');
    controls.className = 'baseline-controls';

    this.baselineInputEl = document.createElement('input');
    this.baselineInputEl.type = 'text';
    this.baselineInputEl.className = 'input-compact baseline-build-input';

    this.candidateInputEl = document.createElement('input');
    this.candidateInputEl.type = 'text';
    this.candidateInputEl.className = 'input-compact baseline-build-input';

    this.compareBtn = document.createElement('button');
    this.compareBtn.type = 'button';
    this.compareBtn.className = 'btn btn-secondary';
    this.compareBtn.dataset['action'] = 'compare-baselines';
    this.compareBtn.addEventListener('click', () => {
      void this.triggerCompare();
    });

    this.overallBadgeEl = document.createElement('span');
    this.overallBadgeEl.className = 'verdict-badge verdict-muted';

    this.statusEl = document.createElement('span');
    this.statusEl.className = 'muted-note';

    controls.append(
      this.baselineInputEl,
      this.candidateInputEl,
      this.compareBtn,
      this.overallBadgeEl,
      this.statusEl,
    );

    const tableWrap = document.createElement('div');
    tableWrap.className = 'baseline-table-wrap';

    const table = document.createElement('table');
    table.className = 'baseline-table';

    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    const cols: TranslationKey[] = [
      'baseline.colMetric',
      'baseline.colBaseline',
      'baseline.colCandidate',
      'baseline.colDelta',
      'baseline.colVerdict',
    ];
    for (const key of cols) {
      const th = document.createElement('th');
      headRow.appendChild(th);
      this.headerCells.push({ key, el: th });
    }
    thead.appendChild(headRow);

    this.tbodyEl = document.createElement('tbody');
    table.append(thead, this.tbodyEl);
    tableWrap.appendChild(table);
    this.element.append(controls, tableWrap);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  getDiff(): BaselineDiffResponse | null {
    return this.currentDiff;
  }

  setDiff(diff: BaselineDiffResponse): void {
    this.currentDiff = diff;
    this.baselineInputEl.value = diff.baseline_build;
    this.candidateInputEl.value = diff.candidate_build;
    this.statusState = {
      kind: 'compared',
      device: diff.device_id,
      base: diff.baseline_build,
      cand: diff.candidate_build,
      count: diff.metrics.length,
    };
    this.renderStatus();
    this.renderDiffTable(diff);
  }

  clear(): void {
    ++this.compareSeq;
    this.busy = false;
    this.compareBtn.disabled = false;
    this.currentDiff = null;
    this.statusState = { kind: 'idle' };
    this.overallBadgeEl.className = 'verdict-badge verdict-muted';
    this.overallBadgeEl.textContent = t('baseline.noDiff');
    delete this.overallBadgeEl.dataset['verdict'];
    this.renderStatus();
    this.renderEmptyRow(t('baseline.emptyHint'));
  }

  dispose(): void {
    this.clear();
    this.unsubscribeLocale();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('baseline.ariaLabel'));
    this.baselineInputEl.placeholder = t('baseline.basePlaceholder');
    this.baselineInputEl.setAttribute('aria-label', t('baseline.baseAria'));
    this.candidateInputEl.placeholder = t('baseline.candPlaceholder');
    this.candidateInputEl.setAttribute('aria-label', t('baseline.candAria'));
    this.compareBtn.textContent = t('baseline.compareBtn');
    for (const col of this.headerCells) {
      col.el.textContent = t(col.key);
    }
    this.renderStatus();
    if (this.currentDiff) {
      this.renderDiffTable(this.currentDiff);
    } else {
      this.overallBadgeEl.className = 'verdict-badge verdict-muted';
      this.overallBadgeEl.textContent = t('baseline.noDiff');
      delete this.overallBadgeEl.dataset['verdict'];
      this.renderEmptyRow(t('baseline.emptyHint'));
    }
  }

  private renderStatus(): void {
    switch (this.statusState.kind) {
      case 'idle':
        this.statusEl.textContent = t('baseline.defaultStatus');
        break;
      case 'need_both':
        this.statusEl.textContent = t('baseline.needBoth');
        break;
      case 'comparing':
        this.statusEl.textContent = t('baseline.comparing', {
          base: this.statusState.base,
          cand: this.statusState.cand,
        });
        break;
      case 'compared':
        this.statusEl.textContent = t('baseline.compared', {
          device: this.statusState.device,
          base: this.statusState.base,
          cand: this.statusState.cand,
          count: this.statusState.count,
        });
        break;
      case 'failed':
        this.statusEl.textContent = t('baseline.failed', { err: this.statusState.err });
        break;
    }
  }

  private renderEmptyRow(text: string): void {
    this.tbodyEl.replaceChildren();
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted-note';
    td.textContent = text;
    tr.appendChild(td);
    this.tbodyEl.appendChild(tr);
  }

  private renderDiffTable(diff: BaselineDiffResponse): void {
    const overall = safeVerdict(diff.overall_verdict, diff.ok);
    this.overallBadgeEl.className = `verdict-badge ${VERDICT_CLASS[overall]}`;
    this.overallBadgeEl.dataset['verdict'] = overall;
    this.overallBadgeEl.textContent = t(VERDICT_LABEL_KEY[overall]);

    this.tbodyEl.replaceChildren();
    if (diff.metrics.length === 0) {
      this.renderEmptyRow(t('baseline.noMetrics'));
      return;
    }

    for (const row of diff.metrics) {
      this.tbodyEl.appendChild(this.renderRow(row));
    }
  }

  private renderRow(m: BaselineMetricDiff): HTMLTableRowElement {
    const tr = document.createElement('tr');
    const unit = m.unit ? ` ${m.unit}` : '';

    const tdMetric = document.createElement('td');
    tdMetric.className = 'metric-name-cell';
    tdMetric.textContent = m.metric;
    if (m.detail) {
      tdMetric.title = m.detail;
    }

    const tdBase = document.createElement('td');
    tdBase.className = 'num-cell';
    tdBase.textContent = `${formatNum(m.baseline_value)}${unit}`;

    const tdCand = document.createElement('td');
    tdCand.className = 'num-cell';
    tdCand.textContent = `${formatNum(m.candidate_value)}${unit}`;

    const tdDelta = document.createElement('td');
    tdDelta.className = 'num-cell';
    const verdict = safeVerdict(m.verdict, true);
    const arrow = m.delta_abs > 0 ? '↑' : m.delta_abs < 0 ? '↓' : '→';
    const sign = m.delta_abs > 0 ? '+' : '';
    const pctText =
      m.delta_pct !== null && Number.isFinite(m.delta_pct)
        ? ` (${m.delta_pct > 0 ? '+' : ''}${m.delta_pct.toFixed(1)}%)`
        : '';
    const deltaPill = document.createElement('span');
    const deltaTone =
      verdict === 'REGRESSION'
        ? 'delta-regression'
        : verdict === 'WARN'
          ? 'delta-warn'
          : verdict === 'INCONCLUSIVE' || m.delta_abs === 0
            ? 'delta-neutral'
            : 'delta-improve';
    deltaPill.className = `delta-pill ${deltaTone}`;
    deltaPill.textContent = `${arrow} ${sign}${formatNum(m.delta_abs)}${unit}${pctText}`;
    tdDelta.appendChild(deltaPill);

    const tdVerdict = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = `verdict-badge ${VERDICT_CLASS[verdict]}`;
    badge.dataset['verdict'] = verdict;
    badge.textContent = t(VERDICT_LABEL_KEY[verdict]);
    tdVerdict.appendChild(badge);

    tr.append(tdMetric, tdBase, tdCand, tdDelta, tdVerdict);
    return tr;
  }

  private async triggerCompare(): Promise<void> {
    if (this.busy || !this.options.onCompare) {
      return;
    }
    const base = this.baselineInputEl.value.trim();
    const cand = this.candidateInputEl.value.trim();
    if (!base || !cand) {
      this.statusState = { kind: 'need_both' };
      this.renderStatus();
      return;
    }
    const seq = ++this.compareSeq;
    this.busy = true;
    this.compareBtn.disabled = true;
    this.statusState = { kind: 'comparing', base, cand };
    this.renderStatus();
    try {
      const diff = await this.options.onCompare(base, cand);
      if (seq !== this.compareSeq) return;
      this.setDiff(diff);
    } catch (err) {
      if (seq !== this.compareSeq) return;
      this.statusState = {
        kind: 'failed',
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderStatus();
    } finally {
      if (seq === this.compareSeq) {
        this.busy = false;
        this.compareBtn.disabled = false;
      }
    }
  }
}

function formatNum(value: number): string {
  if (Number.isInteger(value)) {
    return String(value);
  }
  return value.toFixed(2);
}

function safeVerdict(value: unknown, ok?: boolean): BaselineVerdict {
  if (value === 'PASS' && ok === true) return value;
  if (value === 'WARN' || value === 'REGRESSION') return value;
  return 'INCONCLUSIVE';
}
