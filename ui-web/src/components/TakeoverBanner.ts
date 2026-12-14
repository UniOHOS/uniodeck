// LeaseGate 4-state takeover banner, one-click takeover, centered handback modal,
// and HumanInterventionSummary display with full reactive i18n.

import type {
  ClientRole,
  ExternalLeaseInfo,
  HumanInterventionSummary,
  LeaseGateState,
  TakeoverStatusResponse,
} from '../api/client';
import { onLocaleChange, t, type Locale } from '../i18n';

export interface GatePresentation {
  state: LeaseGateState;
  badgeText: string;
  description: string;
  tone: 'idle' | 'ai' | 'draining' | 'human';
  inputAllowed: boolean;
}

export function isInputAllowedForGate(
  gateState: LeaseGateState,
  role: ClientRole,
  externalLeaseState?: string | null,
): boolean {
  if (role === 'spectator') {
    return false;
  }
  const normalizedExternal = externalLeaseState?.trim().toUpperCase();
  if (normalizedExternal === 'HELD_BY_OTHER' && gateState !== 'HUMAN_OWNED') {
    return false;
  }
  return gateState === 'STANDALONE_IDLE' || gateState === 'HUMAN_OWNED';
}

export function describeGateState(
  gateState: LeaseGateState,
  role: ClientRole,
  locale?: Locale,
  externalLease?: ExternalLeaseInfo,
): GatePresentation {
  const inputAllowed = isInputAllowedForGate(gateState, role, externalLease?.state);
  switch (gateState) {
    case 'STANDALONE_IDLE':
      if (externalLease?.state?.trim().toUpperCase() === 'HELD_BY_OTHER') {
        const holder = externalLease.holder_id?.trim() || 'unknown';
        return {
          state: gateState,
          badgeText: t('takeover.state.STANDALONE_IDLE', undefined, locale),
          description: t('takeover.desc.heldByOtherSpectator', { holder }, locale),
          tone: 'ai',
          inputAllowed: false,
        };
      }
      return {
        state: gateState,
        badgeText: t('takeover.state.STANDALONE_IDLE', undefined, locale),
        description:
          role === 'spectator'
            ? t('takeover.desc.idleSpectator', undefined, locale)
            : t('takeover.desc.idleControl', undefined, locale),
        tone: 'idle',
        inputAllowed,
      };
    case 'AI_ACTIVE':
      return {
        state: gateState,
        badgeText: t('takeover.state.AI_ACTIVE', undefined, locale),
        description: t('takeover.desc.aiActive', undefined, locale),
        tone: 'ai',
        inputAllowed: false,
      };
    case 'DRAINING_ATOMIC':
      return {
        state: gateState,
        badgeText: t('takeover.state.DRAINING_ATOMIC', undefined, locale),
        description: t('takeover.desc.draining', undefined, locale),
        tone: 'draining',
        inputAllowed: false,
      };
    case 'HUMAN_OWNED':
      return {
        state: gateState,
        badgeText: t('takeover.state.HUMAN_OWNED', undefined, locale),
        description:
          role === 'spectator'
            ? t('takeover.desc.humanSpectator', undefined, locale)
            : t('takeover.desc.humanControl', undefined, locale),
        tone: 'human',
        inputAllowed,
      };
  }
}

export interface TakeoverBannerOptions {
  initialRole?: ClientRole;
  onTakeover?: () => Promise<void> | void;
  onHandback?: (note: string) => Promise<void> | void;
  onInputPolicyChange?: (inputAllowed: boolean, reason: string) => void;
}

export class TakeoverBanner {
  readonly element: HTMLElement;

  private readonly badgeEl: HTMLSpanElement;
  private readonly descEl: HTMLSpanElement;
  private readonly externalLeaseEl: HTMLSpanElement;
  private readonly takeoverBtn: HTMLButtonElement;
  private readonly handbackTriggerBtn: HTMLButtonElement;
  private readonly handbackModalBackdropEl: HTMLDivElement;
  private readonly modalTitleEl: HTMLHeadingElement;
  private readonly modalDescEl: HTMLParagraphElement;
  private readonly noteInputEl: HTMLInputElement;
  private readonly modalCancelBtn: HTMLButtonElement;
  private readonly modalConfirmBtn: HTMLButtonElement;
  private readonly summaryCardEl: HTMLDivElement;
  private readonly options: TakeoverBannerOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly handleWindowKeyDown: (event: KeyboardEvent) => void;

  private selection = 0;
  private gateState: LeaseGateState | null = 'STANDALONE_IDLE';
  private role: ClientRole;
  private externalLease: ExternalLeaseInfo | undefined;
  private lastSummary: HumanInterventionSummary | null = null;
  private busy = false;
  private modalOpen = false;

  constructor(options: TakeoverBannerOptions = {}) {
    this.options = options;
    this.role = options.initialRole ?? 'control';

    this.element = document.createElement('section');
    this.element.className = 'takeover-banner tone-idle';

    const mainRow = document.createElement('div');
    mainRow.className = 'takeover-main-row';

    const left = document.createElement('div');
    left.className = 'takeover-status-block';

    this.badgeEl = document.createElement('span');
    this.badgeEl.className = 'takeover-state-badge';

    this.descEl = document.createElement('span');
    this.descEl.className = 'takeover-desc';

    this.externalLeaseEl = document.createElement('span');
    this.externalLeaseEl.className = 'external-lease-pill';
    this.externalLeaseEl.hidden = true;

    left.append(this.badgeEl, this.descEl, this.externalLeaseEl);

    const controls = document.createElement('div');
    controls.className = 'takeover-controls';

    this.takeoverBtn = document.createElement('button');
    this.takeoverBtn.type = 'button';
    this.takeoverBtn.className = 'btn btn-warning';
    this.takeoverBtn.dataset['action'] = 'takeover';
    this.takeoverBtn.hidden = true;
    this.takeoverBtn.addEventListener('click', () => {
      void this.triggerTakeover();
    });

    this.handbackTriggerBtn = document.createElement('button');
    this.handbackTriggerBtn.type = 'button';
    this.handbackTriggerBtn.className = 'btn btn-success';
    this.handbackTriggerBtn.dataset['action'] = 'open-handback';
    this.handbackTriggerBtn.hidden = true;
    this.handbackTriggerBtn.addEventListener('click', () => {
      this.openHandbackModal();
    });

    controls.append(this.takeoverBtn, this.handbackTriggerBtn);
    mainRow.append(left, controls);

    this.summaryCardEl = document.createElement('div');
    this.summaryCardEl.className = 'intervention-summary';
    this.summaryCardEl.hidden = true;

    // Lightweight centered modal for optional handback note (never crammed into top bar).
    this.handbackModalBackdropEl = document.createElement('div');
    this.handbackModalBackdropEl.className = 'handback-modal-backdrop';
    this.handbackModalBackdropEl.hidden = true;
    this.handbackModalBackdropEl.setAttribute('role', 'dialog');
    this.handbackModalBackdropEl.setAttribute('aria-modal', 'true');

    const modalCard = document.createElement('div');
    modalCard.className = 'handback-modal';

    this.modalTitleEl = document.createElement('h3');
    this.modalTitleEl.className = 'handback-modal-title';

    this.modalDescEl = document.createElement('p');
    this.modalDescEl.className = 'handback-modal-desc';

    this.noteInputEl = document.createElement('input');
    this.noteInputEl.type = 'text';
    this.noteInputEl.className = 'input-compact handback-note-input';
    this.noteInputEl.addEventListener('keydown', (e: KeyboardEvent) => {
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault();
        void this.triggerHandback();
      }
    });

    const modalActions = document.createElement('div');
    modalActions.className = 'handback-modal-actions';

    this.modalCancelBtn = document.createElement('button');
    this.modalCancelBtn.type = 'button';
    this.modalCancelBtn.className = 'btn btn-ghost';
    this.modalCancelBtn.dataset['action'] = 'cancel-handback';
    this.modalCancelBtn.addEventListener('click', () => {
      this.closeHandbackModal();
    });

    this.modalConfirmBtn = document.createElement('button');
    this.modalConfirmBtn.type = 'button';
    this.modalConfirmBtn.className = 'btn btn-success';
    this.modalConfirmBtn.dataset['action'] = 'confirm-handback';
    this.modalConfirmBtn.addEventListener('click', () => {
      void this.triggerHandback();
    });

    modalActions.append(this.modalCancelBtn, this.modalConfirmBtn);
    modalCard.append(this.modalTitleEl, this.modalDescEl, this.noteInputEl, modalActions);
    this.handbackModalBackdropEl.appendChild(modalCard);

    this.handbackModalBackdropEl.addEventListener('click', (event: MouseEvent) => {
      if (event.target === this.handbackModalBackdropEl && !this.busy) {
        this.closeHandbackModal();
      }
    });

    this.handleWindowKeyDown = (event: KeyboardEvent) => {
      if (this.modalOpen && !this.busy && event.key === 'Escape') {
        event.preventDefault();
        this.closeHandbackModal();
      }
    };
    window.addEventListener('keydown', this.handleWindowKeyDown);

    this.element.append(mainRow, this.summaryCardEl, this.handbackModalBackdropEl);
    this.render();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.render();
    });
  }

  beginSelection(): void {
    ++this.selection;
    this.busy = false;
    this.noteInputEl.value = '';
    this.gateState = null;
    this.externalLease = undefined;
    this.lastSummary = null;
    this.setRole('spectator');
  }

  get state(): LeaseGateState | null {
    return this.gateState;
  }

  get inputAllowed(): boolean {
    return (
      this.gateState !== null &&
      isInputAllowedForGate(this.gateState, this.role, this.externalLease?.state)
    );
  }

  get isHandbackModalOpen(): boolean {
    return this.modalOpen;
  }

  setRole(role: ClientRole): void {
    this.role = role;
    if (role === 'spectator') {
      this.closeHandbackModal();
    }
    this.render();
  }

  setStatus(status: TakeoverStatusResponse): void {
    this.gateState = status.gate_state;
    if (this.gateState !== 'HUMAN_OWNED') {
      this.closeHandbackModal();
    }
    if (status.external_lease !== undefined) {
      this.externalLease = status.external_lease;
    }
    if (status.last_summary !== undefined) {
      this.lastSummary = status.last_summary;
    }
    this.render();
  }

  setSummary(summary: HumanInterventionSummary | null): void {
    this.lastSummary = summary;
    this.render();
  }

  dispose(): void {
    this.unsubscribeLocale();
    window.removeEventListener('keydown', this.handleWindowKeyDown);
  }

  private openHandbackModal(): void {
    if (this.busy || this.role === 'spectator' || this.gateState !== 'HUMAN_OWNED') {
      return;
    }
    this.modalOpen = true;
    this.handbackModalBackdropEl.hidden = false;
    this.noteInputEl.focus();
  }

  private closeHandbackModal(): void {
    this.modalOpen = false;
    this.handbackModalBackdropEl.hidden = true;
  }

  private async triggerTakeover(): Promise<void> {
    if (!this.gateState || this.busy || this.role === 'spectator') {
      return;
    }
    const selection = this.selection;
    this.busy = true;
    this.render();
    try {
      await this.options.onTakeover?.();
    } finally {
      if (selection === this.selection) {
        this.busy = false;
        this.render();
      }
    }
  }

  private async triggerHandback(): Promise<void> {
    if (!this.gateState || this.busy || this.role === 'spectator') {
      return;
    }
    const note = this.noteInputEl.value.trim();
    const selection = this.selection;
    this.busy = true;
    this.render();
    try {
      await this.options.onHandback?.(note);
      if (selection !== this.selection) return;
      this.noteInputEl.value = '';
      this.closeHandbackModal();
    } finally {
      if (selection === this.selection) {
        this.busy = false;
        this.render();
      }
    }
  }

  private render(): void {
    const info = this.gateState === null
      ? { tone: 'idle', badgeText: t('takeover.waiting'), description: '', inputAllowed: false }
      : describeGateState(this.gateState, this.role, undefined, this.externalLease);
    const extState = this.externalLease?.state?.trim().toUpperCase();
    const externalAlert =
      extState === 'HELD_BY_OTHER' ||
      extState === 'PARSE_ERROR' ||
      extState === 'PARSE_ERROR_FAIL_CLOSED';
    const isQuiet =
      this.gateState === 'STANDALONE_IDLE' &&
      this.role === 'control' &&
      !externalAlert &&
      !this.lastSummary;

    this.element.className = `takeover-banner tone-${info.tone}${isQuiet ? ' is-quiet' : ''}`;
    this.element.setAttribute('aria-label', t('takeover.ariaLabel'));
    this.element.dataset['gateState'] = this.gateState ?? 'UNKNOWN';
    this.element.dataset['inputAllowed'] = String(info.inputAllowed);
    this.element.dataset['quiet'] = String(isQuiet);

    this.badgeEl.textContent = info.badgeText;
    // Zero tutorial boilerplate during quiet direct idle control
    this.descEl.textContent = isQuiet ? '' : info.description;
    this.descEl.hidden = isQuiet || info.description.length === 0;

    this.handbackModalBackdropEl.setAttribute('aria-label', t('takeover.modal.title'));
    this.modalTitleEl.textContent = t('takeover.modal.title');
    this.modalDescEl.textContent = t('takeover.modal.desc');
    this.noteInputEl.placeholder = t('takeover.modal.placeholder');
    this.noteInputEl.setAttribute('aria-label', t('takeover.modal.noteAria'));
    this.modalCancelBtn.textContent = t('takeover.modal.cancel');
    this.modalConfirmBtn.textContent = this.busy
      ? t('takeover.btn.handingBack')
      : t('takeover.modal.confirm');

    if (this.externalLease) {
      const normalizedState = this.externalLease.state.toUpperCase();
      this.externalLeaseEl.hidden = false;
      if (normalizedState === 'HELD_BY_OTHER') {
        const holder = this.externalLease.holder_id ?? 'unknown';
        this.externalLeaseEl.dataset['leaseState'] = 'HELD_BY_OTHER';
        this.externalLeaseEl.textContent = t('takeover.lease.heldByOther', { holder });
      } else if (normalizedState === 'HELD_BY_SELF') {
        const holder = this.externalLease.holder_id ?? 'self';
        this.externalLeaseEl.dataset['leaseState'] = 'HELD_BY_SELF';
        this.externalLeaseEl.textContent = t('takeover.lease.heldBySelf', { holder });
      } else if (
        normalizedState === 'PARSE_ERROR' ||
        normalizedState === 'PARSE_ERROR_FAIL_CLOSED'
      ) {
        const reason = this.externalLease.reason?.trim() || 'Fail-Closed';
        this.externalLeaseEl.dataset['leaseState'] = 'PARSE_ERROR';
        this.externalLeaseEl.textContent = t('takeover.lease.parseError', { reason });
      } else {
        this.externalLeaseEl.dataset['leaseState'] = 'UNCLAIMED';
        this.externalLeaseEl.textContent = t('takeover.lease.unclaimed');
      }
    } else {
      this.externalLeaseEl.textContent = '';
      this.externalLeaseEl.hidden = true;
      delete this.externalLeaseEl.dataset['leaseState'];
    }

    const canControl = this.role === 'control';
    const heldByOtherLocked =
      this.externalLease?.state?.trim().toUpperCase() === 'HELD_BY_OTHER' &&
      this.gateState !== 'HUMAN_OWNED';
    if (
      this.gateState === 'AI_ACTIVE' ||
      (this.gateState === 'STANDALONE_IDLE' && heldByOtherLocked)
    ) {
      this.takeoverBtn.hidden = false;
      this.takeoverBtn.disabled = this.busy || !canControl;
      this.takeoverBtn.textContent = this.busy
        ? t('takeover.btn.requesting')
        : t('takeover.btn.takeover');
      this.handbackTriggerBtn.hidden = true;
    } else if (this.gateState === 'DRAINING_ATOMIC') {
      this.takeoverBtn.hidden = false;
      this.takeoverBtn.disabled = true;
      this.takeoverBtn.textContent = t('takeover.btn.draining');
      this.handbackTriggerBtn.hidden = true;
    } else if (this.gateState === 'HUMAN_OWNED') {
      this.takeoverBtn.hidden = true;
      this.handbackTriggerBtn.hidden = false;
      this.handbackTriggerBtn.disabled = this.busy || !canControl;
      this.handbackTriggerBtn.textContent = this.busy
        ? t('takeover.btn.handingBack')
        : t('takeover.btn.handback');
    } else {
      this.takeoverBtn.hidden = true;
      this.handbackTriggerBtn.hidden = true;
    }

    this.noteInputEl.disabled = this.busy || !canControl;
    this.modalConfirmBtn.disabled = this.busy || !canControl;
    this.modalCancelBtn.disabled = this.busy;

    this.renderSummary();
    this.options.onInputPolicyChange?.(info.inputAllowed, info.description);
  }

  private renderSummary(): void {
    this.summaryCardEl.replaceChildren();
    if (!this.lastSummary) {
      this.summaryCardEl.hidden = true;
      return;
    }
    const s = this.lastSummary;
    this.summaryCardEl.hidden = false;

    const title = document.createElement('div');
    title.className = 'summary-title';
    title.textContent = t('takeover.summary.title', { sec: (s.duration_ms / 1000).toFixed(1) });

    const meta = document.createElement('div');
    meta.className = 'summary-meta';

    const items = [
      t('takeover.summary.state', {
        before: String(s.substate_before),
        after: String(s.substate_after),
      }),
      t('takeover.summary.inputs', { count: s.non_secret_input_count }),
      t('takeover.summary.privacy', { count: s.privacy_blanked_intervals }),
      t('takeover.summary.windows', {
        windows:
          s.window_transitions.length > 0
            ? s.window_transitions.join(' -> ')
            : t('takeover.summary.none'),
      }),
    ];
    for (const text of items) {
      const span = document.createElement('span');
      span.className = 'summary-chip';
      span.textContent = text;
      meta.appendChild(span);
    }

    this.summaryCardEl.append(title, meta);

    if (s.human_note) {
      const noteEl = document.createElement('div');
      noteEl.className = 'summary-note';
      noteEl.textContent = t('takeover.summary.note', { note: s.human_note });
      this.summaryCardEl.appendChild(noteEl);
    }
  }
}
