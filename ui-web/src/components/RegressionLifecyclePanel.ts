import { isolateDialog } from './focus';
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
import { setButtonIconLabel } from './icons';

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
    deviceId?: string,
  ) => Promise<LifecycleResponse>;
  onLifecycleSheetOpenChange?: (open: boolean) => void;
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
  private readonly openLifecycleBtn: HTMLButtonElement;
  private readonly buildTagInputEl: HTMLInputElement;
  private readonly yamlGutterEl: HTMLDivElement;
  private readonly suiteYamlInputEl: HTMLTextAreaElement;
  private readonly runRegressionBtn: HTMLButtonElement;
  private readonly regressionStatusEl: HTMLDivElement;
  private readonly regressionResultEl: HTMLDivElement;

  private readonly lifecycleSheetBackdropEl: HTMLDivElement;
  private readonly lifecycleSheetCloseBtn: HTMLButtonElement;
  private readonly lifeTitleEl: HTMLHeadingElement;
  private readonly sectionPowerTitleEl: HTMLDivElement;
  private readonly sectionDestructiveTitleEl: HTMLDivElement;
  private readonly unattendedCheckboxEl: HTMLInputElement;
  private readonly unattendedSpanEl: HTMLSpanElement;
  private readonly unattendedDescEl: HTMLSpanElement;
  private readonly powerGuardBtn: HTMLButtonElement;
  private readonly waitSubstateLabelEl: HTMLSpanElement;
  private readonly waitTimeoutLabelEl: HTMLSpanElement;
  private readonly waitSubstateSelectEl: HTMLSelectElement;
  private readonly waitTimeoutInputEl: HTMLInputElement;
  private readonly waitSubstateBtn: HTMLButtonElement;
  private readonly rebootModeLabelEl: HTMLSpanElement;
  private readonly rebootDangerDescEl: HTMLSpanElement;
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
  private readonly onWindowKeydown: (event: KeyboardEvent) => void;

  private target: string | null = null;
  private selection = 0;
  private lifecycleSeq = 0;
  private confirmation: Readonly<{
    selection: number; deviceId: string; target: string; operation: 'reboot'; createdAt: number; consumed: boolean;
  }> | null = null;

  revokeConfirmation(): void {
    this.confirmation = null;
    this.rebootConfirmBarEl.hidden = true;
    this.rebootTargetSelectEl.disabled = this.lifecycleBusy || !this.target;
  }

  private translateConfirmation(): void {
    if (this.confirmation) {
      const { deviceId, target } = this.confirmation;
      const choice = this.rebootOptionEls.find(item => item.el.value === target);
      const label = choice ? t(choice.key) : target;
      this.rebootConfirmTextEl.textContent = (this.deviceAlias === deviceId ? deviceId : this.deviceAlias + ' (' + deviceId + ')') + ' / ' + t('rl.rebootConfirmText', {
        target: label.includes(target) ? label : label + ' (' + target + ')',
      });
    }
  }
  private request = 0;
  private regressionBusy = false;
  private lifecycleBusy = false;
  private releaseFocus?: () => void;
  private readonly targetLabel = document.createElement('div');
  private deviceAlias = '';
  private substate: DeviceSubstate = 'UNKNOWN';
  private lifecycleSheetOpen = false;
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
      this.syncYamlLineNumbers();
    });

    this.openLifecycleBtn = document.createElement('button');
    this.openLifecycleBtn.type = 'button';
    this.openLifecycleBtn.className = 'btn btn-ghost btn-xs';
    this.openLifecycleBtn.dataset['action'] = 'open-lifecycle-sheet';
    this.openLifecycleBtn.addEventListener('click', () => {
      this.openLifecycleSheet();
    });

    const regHeadActions = document.createElement('div');
    regHeadActions.className = 'rl-head-actions';
    regHeadActions.append(this.resetYamlBtn, this.openLifecycleBtn);
    regHead.append(this.regTitleEl, regHeadActions);

    const regTopRow = document.createElement('div');
    regTopRow.className = 'rl-row';

    this.buildTagInputEl = document.createElement('input');
    this.buildTagInputEl.type = 'text';
    this.buildTagInputEl.className = 'input-compact rl-build-input';
    this.buildTagInputEl.value = 'build-local-check';

    this.runRegressionBtn = document.createElement('button');
    this.runRegressionBtn.type = 'button';
    this.runRegressionBtn.className = 'btn btn-secondary';
    this.runRegressionBtn.dataset['action'] = 'run-regression';
    this.runRegressionBtn.addEventListener('click', () => {
      void this.triggerRegression();
    });

    regTopRow.append(this.buildTagInputEl, this.runRegressionBtn);

    // Line-numbered YAML Editor
    const yamlEditorWrap = document.createElement('div');
    yamlEditorWrap.className = 'yaml-editor-wrap';

    this.yamlGutterEl = document.createElement('div');
    this.yamlGutterEl.className = 'yaml-line-gutter';
    this.yamlGutterEl.setAttribute('aria-hidden', 'true');

    this.suiteYamlInputEl = document.createElement('textarea');
    this.suiteYamlInputEl.className = 'rl-textarea';
    this.suiteYamlInputEl.rows = 12;
    this.suiteYamlInputEl.spellcheck = false;
    this.suiteYamlInputEl.value = DEFAULT_MINIMAL_REGRESSION_YAML;
    this.suiteYamlInputEl.addEventListener('input', () => {
      this.syncYamlLineNumbers();
    });
    this.suiteYamlInputEl.addEventListener('scroll', () => {
      this.yamlGutterEl.scrollTop = this.suiteYamlInputEl.scrollTop;
    });
    this.syncYamlLineNumbers();

    yamlEditorWrap.append(this.yamlGutterEl, this.suiteYamlInputEl);

    this.regressionStatusEl = document.createElement('div');
    this.regressionStatusEl.className = 'muted-note';

    this.regressionResultEl = document.createElement('div');
    this.regressionResultEl.className = 'rl-result-box';
    this.regressionResultEl.hidden = true;

    regCard.append(
      regHead,
      regTopRow,
      yamlEditorWrap,
      this.regressionStatusEl,
      this.regressionResultEl,
    );

    // Card 2: High-risk Lifecycle & Power Operations isolated inside a dedicated Apple Safety Sheet
    this.lifecycleSheetBackdropEl = document.createElement('div');
    this.lifecycleSheetBackdropEl.className = 'lifecycle-sheet-backdrop';
    this.lifecycleSheetBackdropEl.dataset['lifecycleSheet'] = 'true';
    this.lifecycleSheetBackdropEl.setAttribute('role', 'dialog');
    this.lifecycleSheetBackdropEl.setAttribute('aria-modal', 'true');
    this.lifecycleSheetBackdropEl.hidden = true;
    this.lifecycleSheetBackdropEl.addEventListener('click', (event: MouseEvent) => {
      if (event.target === this.lifecycleSheetBackdropEl && !this.lifecycleBusy) {
        this.closeLifecycleSheet();
      }
    });

    const lifeCard = document.createElement('div');
    lifeCard.className = 'rl-card lifecycle-sheet-card';

    const lifeHead = document.createElement('div');
    lifeHead.className = 'rl-card-head';
    this.lifeTitleEl = document.createElement('h3');
    this.lifeTitleEl.className = 'subpanel-title';
    this.lifecycleSheetCloseBtn = document.createElement('button');
    this.lifecycleSheetCloseBtn.type = 'button';
    this.lifecycleSheetCloseBtn.className = 'btn btn-ghost btn-xs';
    this.lifecycleSheetCloseBtn.dataset['action'] = 'close-lifecycle-sheet';
    this.lifecycleSheetCloseBtn.addEventListener('click', () => {
      this.closeLifecycleSheet();
    });
    lifeHead.append(this.lifeTitleEl, this.lifecycleSheetCloseBtn);

    // Group 1: macOS System Settings Inset Grouped Power & State Controls
    const powerSection = document.createElement('div');
    powerSection.className = 'sheet-group-section';
    this.sectionPowerTitleEl = document.createElement('div');
    this.sectionPowerTitleEl.className = 'sheet-group-title';

    const powerGroup = document.createElement('div');
    powerGroup.className = 'apple-sheet-group';

    // 2A) power_guard with macOS Toggle Switch
    const powerRow = document.createElement('div');
    powerRow.className = 'sheet-setting-row';

    const powerText = document.createElement('div');
    powerText.className = 'sheet-setting-label-col';
    this.unattendedSpanEl = document.createElement('span');
    this.unattendedSpanEl.className = 'sheet-setting-label';
    this.unattendedDescEl = document.createElement('span');
    this.unattendedDescEl.className = 'sheet-setting-desc';
    powerText.append(this.unattendedSpanEl, this.unattendedDescEl);

    const powerControlCol = document.createElement('div');
    powerControlCol.className = 'sheet-setting-control-col';

    const switchLabel = document.createElement('label');
    switchLabel.className = 'apple-toggle-switch';
    this.unattendedCheckboxEl = document.createElement('input');
    this.unattendedCheckboxEl.type = 'checkbox';
    this.unattendedCheckboxEl.className = 'apple-toggle-input';
    this.unattendedCheckboxEl.checked = false;
    this.unattendedCheckboxEl.setAttribute('aria-label', 'unattended_mode');
    const switchTrack = document.createElement('span');
    switchTrack.className = 'apple-toggle-track';
    switchTrack.setAttribute('aria-hidden', 'true');
    switchLabel.append(this.unattendedCheckboxEl, switchTrack);

    this.powerGuardBtn = document.createElement('button');
    this.powerGuardBtn.type = 'button';
    this.powerGuardBtn.className = 'btn btn-secondary btn-xs sheet-row-btn';
    this.powerGuardBtn.dataset['action'] = 'power-guard';
    this.powerGuardBtn.addEventListener('click', () => {
      void this.triggerLifecycle('power_guard', {
        unattended_mode: this.unattendedCheckboxEl.checked,
      });
    });

    powerControlCol.append(switchLabel, this.powerGuardBtn);
    powerRow.append(powerText, powerControlCol);

    // 2B-1) wait_substate target row
    const substateRow = document.createElement('div');
    substateRow.className = 'sheet-setting-row';
    this.waitSubstateLabelEl = document.createElement('span');
    this.waitSubstateLabelEl.className = 'sheet-setting-label';

    this.waitSubstateSelectEl = document.createElement('select');
    this.waitSubstateSelectEl.className = 'select-compact sheet-select';
    for (const sub of ALL_DEVICE_SUBSTATES) {
      const opt = document.createElement('option');
      opt.value = sub;
      opt.textContent = sub;
      if (sub === 'HMOS_ONLINE') {
        opt.selected = true;
      }
      this.waitSubstateSelectEl.appendChild(opt);
    }
    substateRow.append(this.waitSubstateLabelEl, this.waitSubstateSelectEl);

    // 2B-2) wait_substate timeout + ms unit + execute
    const timeoutRow = document.createElement('div');
    timeoutRow.className = 'sheet-setting-row';
    this.waitTimeoutLabelEl = document.createElement('span');
    this.waitTimeoutLabelEl.className = 'sheet-setting-label';

    const timeoutControlCol = document.createElement('div');
    timeoutControlCol.className = 'sheet-setting-control-col';

    const timeoutUnitWrap = document.createElement('div');
    timeoutUnitWrap.className = 'rl-unit-input-wrap';
    this.waitTimeoutInputEl = document.createElement('input');
    this.waitTimeoutInputEl.type = 'number';
    this.waitTimeoutInputEl.className = 'input-compact rl-timeout-input';
    this.waitTimeoutInputEl.value = '15000';
    this.waitTimeoutInputEl.min = '50';
    this.waitTimeoutInputEl.max = '180000';
    const msSuffix = document.createElement('span');
    msSuffix.className = 'rl-unit-suffix';
    msSuffix.textContent = 'ms';
    msSuffix.setAttribute('aria-hidden', 'true');
    timeoutUnitWrap.append(this.waitTimeoutInputEl, msSuffix);

    this.waitSubstateBtn = document.createElement('button');
    this.waitSubstateBtn.type = 'button';
    this.waitSubstateBtn.className = 'btn btn-secondary btn-xs sheet-row-btn';
    this.waitSubstateBtn.dataset['action'] = 'wait-substate';
    this.waitSubstateBtn.addEventListener('click', () => {
      const targetSubstate = this.waitSubstateSelectEl.value as DeviceSubstate;
      const timeoutMs = Number(this.waitTimeoutInputEl.value) || 15000;
      void this.triggerLifecycle('wait_substate', {
        target_substate: targetSubstate,
        timeout_ms: timeoutMs,
      });
    });

    timeoutControlCol.append(timeoutUnitWrap, this.waitSubstateBtn);
    timeoutRow.append(this.waitTimeoutLabelEl, timeoutControlCol);

    powerGroup.append(powerRow, substateRow, timeoutRow);
    powerSection.append(this.sectionPowerTitleEl, powerGroup);

    // Group 2: Dedicated Destructive Reboot Group below divider
    const destructiveDivider = document.createElement('div');
    destructiveDivider.className = 'sheet-section-divider';

    const destructiveSection = document.createElement('div');
    destructiveSection.className = 'sheet-group-section';
    this.sectionDestructiveTitleEl = document.createElement('div');
    this.sectionDestructiveTitleEl.className = 'sheet-group-title sheet-group-title-danger';

    const destructiveGroup = document.createElement('div');
    destructiveGroup.className = 'apple-sheet-group is-destructive';

    const rebootModeRow = document.createElement('div');
    rebootModeRow.className = 'sheet-setting-row';
    this.rebootModeLabelEl = document.createElement('span');
    this.rebootModeLabelEl.className = 'sheet-setting-label';

    this.rebootTargetSelectEl = document.createElement('select');
    this.rebootTargetSelectEl.className = 'select-compact sheet-select';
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
    rebootModeRow.append(this.rebootModeLabelEl, this.rebootTargetSelectEl);

    const rebootActionRow = document.createElement('div');
    rebootActionRow.className = 'sheet-setting-row';
    this.rebootDangerDescEl = document.createElement('span');
    this.rebootDangerDescEl.className = 'sheet-setting-desc';

    this.rebootBtn = document.createElement('button');
    this.rebootBtn.type = 'button';
    this.rebootBtn.className = 'btn btn-danger btn-xs rl-reboot-destructive-btn';
    this.rebootBtn.dataset['action'] = 'reboot';
    this.rebootBtn.addEventListener('click', () => {
      if (!this.target || this.lifecycleBusy || this.confirmation) return;
      this.confirmation = Object.freeze({ selection: this.selection, deviceId: this.target,
        target: this.rebootTargetSelectEl.value, operation: 'reboot', createdAt: Date.now(), consumed: false });
      this.rebootTargetSelectEl.disabled = true;
      this.translateConfirmation();
      this.rebootConfirmBarEl.hidden = false;
      this.rebootConfirmCancelBtn.focus();
    });
    this.rebootTargetSelectEl.addEventListener('change', () => this.revokeConfirmation());
    rebootActionRow.append(this.rebootDangerDescEl, this.rebootBtn);
    destructiveGroup.append(rebootModeRow, rebootActionRow);
    destructiveSection.append(this.sectionDestructiveTitleEl, destructiveGroup);

    this.rebootConfirmBarEl = document.createElement('div');
    this.rebootConfirmBarEl.className = 'rl-confirm-bar';
    this.rebootConfirmBarEl.setAttribute('role', 'alert');
    this.rebootConfirmBarEl.addEventListener('keydown', event => {
      if (event.key === 'Enter' && (event.repeat || event.target === this.rebootConfirmYesBtn)) event.preventDefault();
    });
    this.rebootConfirmBarEl.hidden = true;

    this.rebootConfirmTextEl = document.createElement('span');
    this.rebootConfirmTextEl.className = 'rl-confirm-text';

    this.rebootConfirmYesBtn = document.createElement('button');
    this.rebootConfirmYesBtn.type = 'button';
    this.rebootConfirmYesBtn.className = 'btn btn-danger btn-xs';
    this.rebootConfirmYesBtn.dataset['action'] = 'confirm-reboot';
    this.rebootConfirmYesBtn.addEventListener('click', () => {
      const ctx = this.confirmation;
      if (!ctx || ctx.consumed || ctx.selection !== this.selection || ctx.deviceId !== this.target ||
          ctx.target !== this.rebootTargetSelectEl.value) {
        this.revokeConfirmation();
        return;
      }
      this.confirmation = Object.freeze({ ...ctx, consumed: true });
      void this.triggerLifecycle(ctx.operation, { target: ctx.target }, ctx.deviceId);
    });

    this.rebootConfirmCancelBtn = document.createElement('button');
    this.rebootConfirmCancelBtn.type = 'button';
    this.rebootConfirmCancelBtn.className = 'btn btn-ghost btn-xs';
    this.rebootConfirmCancelBtn.dataset['action'] = 'cancel-reboot';
    this.rebootConfirmCancelBtn.addEventListener('click', () => {
      this.revokeConfirmation();
      this.rebootBtn.focus();
    });

    this.rebootConfirmBarEl.append(
      this.rebootConfirmTextEl,
      this.rebootConfirmYesBtn,
      this.rebootConfirmCancelBtn,
    );

    this.lifecycleStatusEl = document.createElement('div');
    this.lifecycleStatusEl.className = 'muted-note sheet-footer-note';

    this.lifecycleResultEl = document.createElement('div');
    this.lifecycleResultEl.className = 'rl-result-box';
    this.lifecycleResultEl.hidden = true;

    lifeCard.append(
      lifeHead, this.targetLabel,
      powerSection,
      destructiveDivider,
      destructiveSection,
      this.rebootConfirmBarEl,
      this.lifecycleStatusEl,
      this.lifecycleResultEl,
    );
    this.lifecycleSheetBackdropEl.appendChild(lifeCard);

    this.element.append(regCard, this.lifecycleSheetBackdropEl);
    this.setTarget(null);

    this.onWindowKeydown = (event: KeyboardEvent) => {
      if (this.lifecycleSheetOpen && !this.lifecycleBusy && event.key === 'Escape') {
        event.preventDefault();
        this.closeLifecycleSheet();
      }
    };
    window.addEventListener('keydown', this.onWindowKeydown);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isLifecycleSheetOpen(): boolean {
    return this.lifecycleSheetOpen;
  }

  get lifecycleSheetElement(): HTMLDivElement {
    return this.lifecycleSheetBackdropEl;
  }

  openLifecycleSheet(): void {
    const wasOpen = this.lifecycleSheetOpen;
    this.lifecycleSheetOpen = true;
    this.lifecycleSheetBackdropEl.hidden = false;
    if (!wasOpen) {
      this.options.onLifecycleSheetOpenChange?.(true);
      this.releaseFocus = isolateDialog(this.lifecycleSheetBackdropEl, this.lifecycleSheetCloseBtn);
    }
  }

  closeLifecycleSheet(): void {
    const wasOpen = this.lifecycleSheetOpen;
    this.lifecycleSheetOpen = false;
    this.lifecycleSheetBackdropEl.hidden = true;
    ++this.lifecycleSeq;
    this.lifecycleBusy = false;
    this.revokeConfirmation();
    this.syncLifecycleButtons();
    this.lifeStatusState = { kind: 'idle' };
    this.renderLifeStatus();
    if (wasOpen) {
      this.releaseFocus?.();
      this.releaseFocus = undefined;
      this.options.onLifecycleSheetOpenChange?.(false);
    }
  }

  private syncYamlLineNumbers(): void {
    const lineCount = Math.max(12, this.suiteYamlInputEl.value.split('\n').length);
    const nums: string[] = [];
    for (let i = 1; i <= lineCount; i += 1) {
      nums.push(String(i));
    }
    this.yamlGutterEl.textContent = nums.join('\n');
  }

  // Rebinding the same ID also starts a new selection (refresh or A → B → A).
  setTarget(deviceId: string | null, alias = '', substate: DeviceSubstate = 'UNKNOWN'): void {
    this.deviceAlias = alias || deviceId || '—';
    this.substate = substate;
    this.syncTargetLabel();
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
    this.revokeConfirmation();
    this.runRegressionBtn.disabled = !deviceId;
    this.syncLifecycleButtons();
    this.renderRegStatus();
    this.renderLifeStatus();
  }

  private syncTargetLabel(): void {
    this.targetLabel.className = 'sheet-target';
    this.targetLabel.textContent = [t('nav.linkState'), this.deviceAlias, t(`substate.${this.substate}`)].join(' / ');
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
    window.removeEventListener('keydown', this.onWindowKeydown);
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('rl.ariaLabel'));
    this.regTitleEl.textContent = t('rl.regTitle');
    this.resetYamlBtn.textContent = t('rl.defaultYaml');
    setButtonIconLabel(this.openLifecycleBtn, 'shield-alert', t('lab.lifecycleSheetBtn'), { size: 12 });
    this.lifecycleSheetCloseBtn.textContent = t('rl.rebootConfirmCancel');
    this.lifecycleSheetCloseBtn.title = t('lab.lifecycleSheetClose');
    this.buildTagInputEl.placeholder = t('rl.buildPlaceholder');
    this.buildTagInputEl.setAttribute('aria-label', t('rl.buildAria'));
    this.runRegressionBtn.textContent = t('rl.runBtn');
    this.suiteYamlInputEl.setAttribute('aria-label', t('rl.yamlAria'));

    this.lifeTitleEl.textContent = t('lab.lifecycleSheetTitle');
    this.lifecycleSheetBackdropEl.setAttribute('aria-label', this.lifeTitleEl.textContent);
    this.syncTargetLabel();
    for (const opt of this.waitSubstateSelectEl.options) {
      opt.textContent = t(('substate.' + opt.value) as TranslationKey);
      opt.title = opt.value;
    }
    this.sectionPowerTitleEl.textContent = t('rl.sectionPowerState');
    this.sectionDestructiveTitleEl.textContent = t('rl.sectionDestructive');
    this.unattendedSpanEl.textContent = t('rl.unattendedTitle');
    this.unattendedDescEl.textContent = t('rl.unattendedDesc');
    this.powerGuardBtn.textContent = t('rl.powerGuardApply');
    this.waitSubstateLabelEl.textContent = t('rl.waitSubstateLabel');
    this.waitTimeoutLabelEl.textContent = t('rl.waitTimeoutLabel');
    this.waitSubstateSelectEl.setAttribute('aria-label', t('rl.waitSubstateAria'));
    this.waitTimeoutInputEl.setAttribute('aria-label', t('rl.waitTimeoutAria'));
    this.waitSubstateBtn.textContent = t('rl.waitSubstateBtn');
    this.rebootModeLabelEl.textContent = t('rl.rebootModeLabel');
    this.rebootDangerDescEl.textContent = t('rl.rebootDangerDesc');
    this.rebootTargetSelectEl.setAttribute('aria-label', t('rl.rebootTargetAria'));
    for (const item of this.rebootOptionEls) {
      item.el.textContent = t(item.key).split(' (')[0]!;
      item.el.title = item.el.value;
    }
    this.rebootBtn.textContent = t('rl.rebootBtn');
    this.translateConfirmation();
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
    frozenDevice?: string,
  ): Promise<void> {
    this.revokeConfirmation();
    if (!this.target || this.lifecycleBusy || !this.options.onLifecycleOp) {
      return;
    }
    const selection = this.selection;
    const seq = ++this.lifecycleSeq;
    this.lifecycleBusy = true;
    this.syncLifecycleButtons();
    this.lifeStatusState = { kind: 'running', op };
    this.renderLifeStatus();
    try {
      const res = frozenDevice ? await this.options.onLifecycleOp(op, params, frozenDevice)
        : await this.options.onLifecycleOp(op, params);
      if (seq !== this.lifecycleSeq || selection !== this.selection) return;
      this.setLifecycleResult(op, res);
      this.lifeStatusState = { kind: 'done', op, res };
      this.renderLifeStatus();
    } catch (err) {
      if (seq !== this.lifecycleSeq || selection !== this.selection) return;
      this.lifeStatusState = {
        kind: 'failed',
        op,
        err: err instanceof Error ? err.message : String(err),
      };
      this.renderLifeStatus();
    } finally {
      if (seq === this.lifecycleSeq && selection === this.selection) {
        this.lifecycleBusy = false;
        this.syncLifecycleButtons();
      }
    }
  }

  private syncLifecycleButtons(): void {
    this.rebootTargetSelectEl.disabled = !!this.confirmation || this.lifecycleBusy || !this.target;
    this.powerGuardBtn.disabled = !this.target || this.lifecycleBusy;
    this.waitSubstateBtn.disabled = !this.target || this.lifecycleBusy;
    this.rebootBtn.disabled = !this.target || this.lifecycleBusy;
    this.rebootConfirmYesBtn.disabled = !this.target || this.lifecycleBusy;
  }
}
