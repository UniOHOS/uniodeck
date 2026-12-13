// Regression suite runner and device lifecycle control inspector panel with full reactive i18n.

import {
  ALL_DEVICE_SUBSTATES,
  checkedRegression,
  regressionBuildTag,
  validRegressionTarget,
  type DeviceSubstate,
  type LifecycleOpName,
  type LifecycleResponse,
  type RegressionRequest,
  type RegressionResponse,
} from '../api/client';
import { onLocaleChange, t, type TranslationKey } from '../i18n';

function verdict(res: RegressionResponse): TranslationKey {
  if (res.ok === true) return 'verdict.PASS';
  return res.status === 'fail' || (Number.isSafeInteger(res.crash_delta) && res.crash_delta > 0)
    ? 'verdict.REGRESSION' : 'verdict.INCONCLUSIVE';
}

export const DEFAULT_MINIMAL_REGRESSION_YAML = `name: uniodeck_quick_smoke
steps:
  - name: settle
    action: sleep
    duration_ms: 25
  - name: check_battery
    action: assert_telemetry
    min_soc_pct: 1
`;

export interface RegressionLifecyclePanelOptions {
  onRunRegression?: (req: RegressionRequest) => Promise<RegressionResponse>;
  onLifecycleOp?: (
    op: LifecycleOpName | string,
    params: Record<string, unknown>,
  ) => Promise<LifecycleResponse>;
}

type RegStatusState =
  | { kind: 'idle' }
  | { kind: 'need_tag' }
  | { kind: 'running'; tag: string }
  | { kind: 'done'; res: RegressionResponse }
  | { kind: 'failed'; err: string };

type LifeStatusState =
  | { kind: 'idle' }
  | { kind: 'running'; op: string }
  | { kind: 'done'; op: string; res: LifecycleResponse }
  | { kind: 'failed'; op: string; err: string };

export class RegressionLifecyclePanel {
  readonly element: HTMLElement;

  private readonly regTitleEl: HTMLHeadingElement;
  private readonly resetYamlBtn: HTMLButtonElement;
  private readonly buildTagInputEl: HTMLInputElement;
  private readonly suiteYamlInputEl: HTMLTextAreaElement;
  private readonly runRegressionBtn: HTMLButtonElement;
  private readonly regressionStatusEl: HTMLDivElement;
  private readonly regressionResultEl: HTMLDivElement;

  private readonly lifeTitleEl: HTMLHeadingElement;
  private readonly unattendedCheckboxEl: HTMLInputElement;
  private readonly unattendedSpanEl: HTMLSpanElement;
  private readonly powerGuardBtn: HTMLButtonElement;
  private readonly waitSubstateSelectEl: HTMLSelectElement;
  private readonly waitTimeoutInputEl: HTMLInputElement;
  private readonly waitSubstateBtn: HTMLButtonElement;
  private readonly rebootTargetSelectEl: HTMLSelectElement;
  private readonly rebootOptionEls: Array<{ key: TranslationKey; el: HTMLOptionElement }> = [];
  private readonly rebootBtn: HTMLButtonElement;
  private readonly rebootConfirmBarEl: HTMLDivElement;
  private readonly rebootConfirmTextEl: HTMLSpanElement;
  private readonly rebootConfirmYesBtn: HTMLButtonElement;
  private readonly rebootConfirmCancelBtn: HTMLButtonElement;
  private readonly lifecycleStatusEl: HTMLDivElement;
  private readonly lifecycleResultEl: HTMLDivElement;

  private readonly options: RegressionLifecyclePanelOptions;
  private readonly unsubscribeLocale: () => void;

  private target: string | null = null;
  private selection = 0;
  private request = 0;
  private regressionBusy = false;
  private lifecycleBusy = false;
  private regStatusState: RegStatusState = { kind: 'idle' };
  private lifeStatusState: LifeStatusState = { kind: 'idle' };
  private lastRegressionResult: RegressionResponse | null = null;
  private lastLifecycleResult: { op: string; res: LifecycleResponse } | null = null;

  constructor(options: RegressionLifecyclePanelOptions = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'regression-lifecycle-panel';

    // Card 1: Regression runner
    const regCard = document.createElement('div');
    regCard.className = 'rl-card';

    const regHead = document.createElement('div');
    regHead.className = 'rl-card-head';
    this.regTitleEl = document.createElement('h3');
    this.regTitleEl.className = 'subpanel-title';

    this.resetYamlBtn = document.createElement('button');
    this.resetYamlBtn.type = 'button';
    this.resetYamlBtn.className = 'btn btn-ghost btn-xs';
    this.resetYamlBtn.dataset['action'] = 'default-yaml';
    this.resetYamlBtn.addEventListener('click', () => {
      this.suiteYamlInputEl.value = DEFAULT_MINIMAL_REGRESSION_YAML;
    });
    regHead.append(this.regTitleEl, this.resetYamlBtn);

    const regTopRow = document.createElement('div');
    regTopRow.className = 'rl-row';

    this.buildTagInputEl = document.createElement('input');
    this.buildTagInputEl.type = 'text';
    this.buildTagInputEl.className = 'input-compact rl-build-input';
    this.buildTagInputEl.value = 'build-local-check';

    this.runRegressionBtn = document.createElement('button');
    this.runRegressionBtn.type = 'button';
    this.runRegressionBtn.className = 'btn btn-accent';
    this.runRegressionBtn.dataset['action'] = 'run-regression';
    this.runRegressionBtn.addEventListener('click', () => {
      void this.triggerRegression();
    });

    regTopRow.append(this.buildTagInputEl, this.runRegressionBtn);

    this.suiteYamlInputEl = document.createElement('textarea');
    this.suiteYamlInputEl.className = 'rl-textarea';
    this.suiteYamlInputEl.rows = 7;
    this.suiteYamlInputEl.value = DEFAULT_MINIMAL_REGRESSION_YAML;

    this.regressionStatusEl = document.createElement('div');
    this.regressionStatusEl.className = 'muted-note';

    this.regressionResultEl = document.createElement('div');
    this.regressionResultEl.className = 'rl-result-box';
    this.regressionResultEl.hidden = true;

    regCard.append(
      regHead,
      regTopRow,
      this.suiteYamlInputEl,
      this.regressionStatusEl,
      this.regressionResultEl,
    );

    // Card 2: Lifecycle operations
    const lifeCard = document.createElement('div');
    lifeCard.className = 'rl-card';

    this.lifeTitleEl = document.createElement('h3');
    this.lifeTitleEl.className = 'subpanel-title';

    // 2A) power_guard
    const powerRow = document.createElement('div');
    powerRow.className = 'rl-row';

    const unattendedLabel = document.createElement('label');
    unattendedLabel.className = 'checkbox-inline';
    this.unattendedCheckboxEl = document.createElement('input');
    this.unattendedCheckboxEl.type = 'checkbox';
    this.unattendedCheckboxEl.checked = false;
    this.unattendedCheckboxEl.setAttribute('aria-label', 'unattended_mode');
    this.unattendedSpanEl = document.createElement('span');
    unattendedLabel.append(this.unattendedCheckboxEl, this.unattendedSpanEl);

    this.powerGuardBtn = document.createElement('button');
    this.powerGuardBtn.type = 'button';
    this.powerGuardBtn.className = 'btn btn-ghost';
    this.powerGuardBtn.dataset['action'] = 'power-guard';
    this.powerGuardBtn.addEventListener('click', () => {
      void this.triggerLifecycle('power_guard', {
        unattended_mode: this.unattendedCheckboxEl.checked,
      });
    });

    powerRow.append(unattendedLabel, this.powerGuardBtn);

    // 2B) wait_substate
    const waitRow = document.createElement('div');
    waitRow.className = 'rl-row';

    this.waitSubstateSelectEl = document.createElement('select');
    this.waitSubstateSelectEl.className = 'select-compact';
    for (const sub of ALL_DEVICE_SUBSTATES) {
      const opt = document.createElement('option');
      opt.value = sub;
      opt.textContent = sub;
      if (sub === 'HMOS_ONLINE') {
        opt.selected = true;
      }
      this.waitSubstateSelectEl.appendChild(opt);
    }

    this.waitTimeoutInputEl = document.createElement('input');
    this.waitTimeoutInputEl.type = 'number';
    this.waitTimeoutInputEl.className = 'input-compact rl-timeout-input';
    this.waitTimeoutInputEl.value = '15000';
    this.waitTimeoutInputEl.min = '50';
    this.waitTimeoutInputEl.max = '180000';

    this.waitSubstateBtn = document.createElement('button');
    this.waitSubstateBtn.type = 'button';
    this.waitSubstateBtn.className = 'btn btn-ghost';
    this.waitSubstateBtn.dataset['action'] = 'wait-substate';
    this.waitSubstateBtn.addEventListener('click', () => {
      const targetSubstate = this.waitSubstateSelectEl.value as DeviceSubstate;
      const timeoutMs = Number(this.waitTimeoutInputEl.value) || 15000;
      void this.triggerLifecycle('wait_substate', {
        target_substate: targetSubstate,
        timeout_ms: timeoutMs,
      });
    });

    waitRow.append(this.waitSubstateSelectEl, this.waitTimeoutInputEl, this.waitSubstateBtn);

    // 2C) reboot with mandatory secondary confirmation bar
    const rebootRow = document.createElement('div');
    rebootRow.className = 'rl-row';

    this.rebootTargetSelectEl = document.createElement('select');
    this.rebootTargetSelectEl.className = 'select-compact';
    const rebootTargets: Array<{ value: string; key: TranslationKey }> = [
      { value: 'REBOOTING_WAIT', key: 'rl.rebootNormal' },
      { value: 'RECOVERY', key: 'rl.rebootRecovery' },
      { value: 'FASTBOOT_BOOTLOADER', key: 'rl.rebootBootloader' },
    ];
    for (const item of rebootTargets) {
      const opt = document.createElement('option');
      opt.value = item.value;
      this.rebootTargetSelectEl.appendChild(opt);
      this.rebootOptionEls.push({ key: item.key, el: opt });
    }

    this.rebootBtn = document.createElement('button');
    this.rebootBtn.type = 'button';
    this.rebootBtn.className = 'btn btn-warning';
    this.rebootBtn.dataset['action'] = 'reboot';
    this.rebootBtn.addEventListener('click', () => {
      const target = this.rebootTargetSelectEl.value;
      this.rebootConfirmTextEl.textContent = t('rl.rebootConfirmText', { target });
      this.rebootConfirmBarEl.hidden = false;
    });

    rebootRow.append(this.rebootTargetSelectEl, this.rebootBtn);

    this.rebootConfirmBarEl = document.createElement('div');
    this.rebootConfirmBarEl.className = 'rl-confirm-bar';
    this.rebootConfirmBarEl.hidden = true;

    this.rebootConfirmTextEl = document.createElement('span');
    this.rebootConfirmTextEl.className = 'rl-confirm-text';

    this.rebootConfirmYesBtn = document.createElement('button');
    this.rebootConfirmYesBtn.type = 'button';
    this.rebootConfirmYesBtn.className = 'btn btn-danger btn-xs';
    this.rebootConfirmYesBtn.dataset['action'] = 'confirm-reboot';
    this.rebootConfirmYesBtn.addEventListener('click', () => {
      const target = this.rebootTargetSelectEl.value;
      this.rebootConfirmBarEl.hidden = true;
      void this.triggerLifecycle('reboot', { target });
    });

    this.rebootConfirmCancelBtn = document.createElement('button');
    this.rebootConfirmCancelBtn.type = 'button';
    this.rebootConfirmCancelBtn.className = 'btn btn-ghost btn-xs';
    this.rebootConfirmCancelBtn.dataset['action'] = 'cancel-reboot';
    this.rebootConfirmCancelBtn.addEventListener('click', () => {
      this.rebootConfirmBarEl.hidden = true;
    });

    this.rebootConfirmBarEl.append(
      this.rebootConfirmTextEl,
      this.rebootConfirmYesBtn,
      this.rebootConfirmCancelBtn,
    );

    this.lifecycleStatusEl = document.createElement('div');
    this.lifecycleStatusEl.className = 'muted-note';

    this.lifecycleResultEl = document.createElement('div');
    this.lifecycleResultEl.className = 'rl-result-box';
    this.lifecycleResultEl.hidden = true;

    lifeCard.append(
      this.lifeTitleEl,
      powerRow,
      waitRow,
      rebootRow,
      this.rebootConfirmBarEl,
      this.lifecycleStatusEl,
      this.lifecycleResultEl,
    );

    this.element.append(regCard, lifeCard);
    this.setTarget(null);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  // Rebinding the same ID also starts a new selection (refresh or A → B → A).
  setTarget(deviceId: string | null): void {
    ++this.selection;
    this.target = deviceId;
    this.regressionBusy = false;
    this.lifecycleBusy = false;
    this.regStatusState = { kind: 'idle' };
    this.lifeStatusState = { kind: 'idle' };
    this.lastLifecycleResult = null;
    this.clearRegression();
    this.lifecycleResultEl.replaceChildren();
    this.lifecycleResultEl.hidden = true;
    this.rebootConfirmBarEl.hidden = true;
    this.runRegressionBtn.disabled = !deviceId;
    this.syncLifecycleButtons();
    this.renderRegStatus();
    this.renderLifeStatus();
  }

  private clearRegression(): void {
    this.lastRegressionResult = null;
    this.regressionResultEl.replaceChildren();
    this.regressionResultEl.hidden = true;
  }

  private setRegressionResult(res: RegressionResponse): void {
    this.lastRegressionResult = res;
    this.renderRegressionResult(res);
  }

  setLifecycleResult(op: string, res: LifecycleResponse): void {
    this.lastLifecycleResult = { op, res };
    this.renderLifecycleResult(op, res);
  }

  dispose(): void {
    this.setTarget(null);
    this.unsubscribeLocale();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('rl.ariaLabel'));
    this.regTitleEl.textContent = t('rl.regTitle');
    this.resetYamlBtn.textContent = t('rl.defaultYaml');
    this.buildTagInputEl.placeholder = t('rl.buildPlaceholder');
    this.buildTagInputEl.setAttribute('aria-label', t('rl.buildAria'));
    this.runRegressionBtn.textContent = t('rl.runBtn');
    this.suiteYamlInputEl.setAttribute('aria-label', t('rl.yamlAria'));

    this.lifeTitleEl.textContent = t('rl.lifeTitle');
    this.unattendedSpanEl.textContent = t('rl.unattendedLabel');
    this.powerGuardBtn.textContent = t('rl.powerGuardBtn');
    this.waitSubstateSelectEl.setAttribute('aria-label', t('rl.waitSubstateAria'));
    this.waitTimeoutInputEl.setAttribute('aria-label', t('rl.waitTimeoutAria'));
    this.waitSubstateBtn.textContent = t('rl.waitSubstateBtn');
    this.rebootTargetSelectEl.setAttribute('aria-label', t('rl.rebootTargetAria'));
    for (const item of this.rebootOptionEls) {
      item.el.textContent = t(item.key);
    }
    this.rebootBtn.textContent = t('rl.rebootBtn');
    if (!this.rebootConfirmBarEl.hidden) {
      this.rebootConfirmTextEl.textContent = t('rl.rebootConfirmText', {
        target: this.rebootTargetSelectEl.value,
      });
    }
    this.rebootConfirmYesBtn.textContent = t('rl.rebootConfirmYes');
    this.rebootConfirmCancelBtn.textContent = t('rl.rebootConfirmCancel');

    this.renderRegStatus();
    this.renderLifeStatus();
    if (this.lastRegressionResult) {
      this.renderRegressionResult(this.lastRegressionResult);
    }
    if (this.lastLifecycleResult) {
      this.renderLifecycleResult(this.lastLifecycleResult.op, this.lastLifecycleResult.res);
    }
  }

  private renderRegStatus(): void {
    switch (this.regStatusState.kind) {
      case 'idle':
        this.regressionStatusEl.textContent = t('rl.regDefaultStatus');
        break;
      case 'need_tag':
        this.regressionStatusEl.textContent = t('rl.regNeedTag');
        break;
      case 'running':
        this.regressionStatusEl.textContent = t('rl.regRunning', { tag: this.regStatusState.tag });
        break;
      case 'done':
        this.regressionStatusEl.textContent = t('rl.regDone', {
          runId: this.regStatusState.res.run_id,
          status: t(verdict(this.regStatusState.res)),
          passed: this.regStatusState.res.passed,
          failed: this.regStatusState.res.failed,
        });
        break;
      case 'failed':
        this.regressionStatusEl.textContent = t('rl.regFailed', { err: this.regStatusState.err });
        break;
    }
  }

  private renderLifeStatus(): void {
    switch (this.lifeStatusState.kind) {
      case 'idle':
        this.lifecycleStatusEl.textContent = t('rl.lifeDefaultStatus');
        break;
      case 'running':
        this.lifecycleStatusEl.textContent = t('rl.lifeRunning', { op: this.lifeStatusState.op });
        break;
      case 'done':
        this.lifecycleStatusEl.textContent = t('rl.lifeDone', {
          op: this.lifeStatusState.op,
          ok: String(this.lifeStatusState.res.ok),
          substate: this.lifeStatusState.res.substate,
        });
        break;
      case 'failed':
        this.lifecycleStatusEl.textContent = t('rl.lifeFailed', {
          op: this.lifeStatusState.op,
          err: this.lifeStatusState.err,
        });
        break;
    }
  }

  private renderRegressionResult(res: RegressionResponse): void {
    this.regressionResultEl.hidden = false;
    this.regressionResultEl.replaceChildren();

    const head = document.createElement('div');
    head.className = 'rl-result-head';

    const statusBadge = document.createElement('span');
    const key = verdict(res);
    statusBadge.className = `verdict-badge ${key === 'verdict.PASS' ? 'verdict-pass' : 'verdict-regression'}`;
    statusBadge.textContent = t(key);

    const runIdEl = document.createElement('span');
    runIdEl.className = 'rl-run-id';
    runIdEl.textContent = t('rl.runLabel', { runId: res.run_id });

    head.append(statusBadge, runIdEl);

    const grid = document.createElement('div');
    grid.className = 'rl-metrics-grid';
    const items: Array<[string, string]> = [
      [t('rl.metricPassed'), String(res.passed)],
      [t('rl.metricFailed'), String(res.failed)],
      [t('rl.metricCrash'), String(res.crash_delta)],
      [t('rl.metricAvc'), String(res.avc_delta)],
    ];
    for (const [label, value] of items) {
      const box = document.createElement('div');
      box.className = 'rl-metric-box';
      const l = document.createElement('div');
      l.className = 'telemetry-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'rl-metric-val';
      v.textContent = value;
      box.append(l, v);
      grid.appendChild(box);
    }

    const reportEl = document.createElement('div');
    reportEl.className = 'rl-report-path';
    reportEl.textContent = t('rl.reportLabel', { path: res.report_path });

    this.regressionResultEl.append(head, grid, reportEl);
  }

  private renderLifecycleResult(op: string, res: LifecycleResponse): void {
    this.lifecycleResultEl.hidden = false;
    this.lifecycleResultEl.replaceChildren();

    const head = document.createElement('div');
    head.className = 'rl-result-head';

    const okBadge = document.createElement('span');
    okBadge.className = `verdict-badge ${res.ok ? 'verdict-pass' : 'verdict-regression'}`;
    okBadge.textContent = res.ok
      ? t('rl.opOk', { op: op.toUpperCase() })
      : t('rl.opFailed', { op: op.toUpperCase() });

    const subEl = document.createElement('span');
    subEl.className = 'badge badge-info';
    subEl.textContent = res.substate;

    head.append(okBadge, subEl);

    const detailEl = document.createElement('div');
    detailEl.className = 'rl-detail-text';
    detailEl.textContent = res.detail;

    this.lifecycleResultEl.append(head, detailEl);

    if (res.artifact_path) {
      const artEl = document.createElement('div');
      artEl.className = 'rl-report-path';
      artEl.textContent = t('rl.artifactLabel', { path: res.artifact_path });
      this.lifecycleResultEl.appendChild(artEl);
    }

    if (res.guard_verdict !== undefined && res.guard_verdict !== null) {
      const pre = document.createElement('pre');
      pre.className = 'code-preview';
      pre.textContent = JSON.stringify(res.guard_verdict, null, 2);
      this.lifecycleResultEl.appendChild(pre);
    }
  }

  private async triggerRegression(): Promise<void> {
    if (!this.target || this.regressionBusy || !this.options.onRunRegression) {
      return;
    }
    this.clearRegression();
    const selection = this.selection;
    const request = ++this.request;
    const current = () => selection === this.selection && request === this.request;
    const buildTag = regressionBuildTag(this.buildTagInputEl.value);
    const suiteYaml = this.suiteYamlInputEl.value;
    if (!buildTag) {
      this.regStatusState = { kind: 'need_tag' };
      this.renderRegStatus();
      return;
    }

    this.regressionBusy = true;
    this.runRegressionBtn.disabled = true;
    this.regStatusState = { kind: 'running', tag: buildTag };
    this.renderRegStatus();
    try {
      if (!validRegressionTarget(this.target)) throw new Error('Invalid regression target');
      const result = await this.options.onRunRegression({
        build_tag: buildTag,
        suite_yaml: suiteYaml,
      });
      if (!current()) return;
      const res = await checkedRegression(result, this.target, buildTag);
      if (!current()) return;
      this.setRegressionResult(res);
      this.regStatusState = { kind: 'done', res };
      this.renderRegStatus();
    } catch (err) {
      if (!current()) return;
      this.regStatusState = {
        kind: 'failed',
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderRegStatus();
    } finally {
      if (current()) {
        this.regressionBusy = false;
        this.runRegressionBtn.disabled = false;
      }
    }
  }

  private async triggerLifecycle(
    op: LifecycleOpName,
    params: Record<string, unknown>,
  ): Promise<void> {
    if (!this.target || this.lifecycleBusy || !this.options.onLifecycleOp) {
      return;
    }
    const selection = this.selection;
    this.lifecycleBusy = true;
    this.syncLifecycleButtons();
    this.lifeStatusState = { kind: 'running', op };
    this.renderLifeStatus();
    try {
      const res = await this.options.onLifecycleOp(op, params);
      if (selection !== this.selection) return;
      this.setLifecycleResult(op, res);
      this.lifeStatusState = { kind: 'done', op, res };
      this.renderLifeStatus();
    } catch (err) {
      if (selection !== this.selection) return;
      this.lifeStatusState = {
        kind: 'failed',
        op,
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderLifeStatus();
    } finally {
      if (selection === this.selection) {
        this.lifecycleBusy = false;
        this.syncLifecycleButtons();
      }
    }
  }

  private syncLifecycleButtons(): void {
    this.powerGuardBtn.disabled = !this.target || this.lifecycleBusy;
    this.waitSubstateBtn.disabled = !this.target || this.lifecycleBusy;
    this.rebootBtn.disabled = !this.target || this.lifecycleBusy;
    this.rebootConfirmYesBtn.disabled = !this.target || this.lifecycleBusy;
  }
}
