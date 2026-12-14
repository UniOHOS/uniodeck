// Raycast-style Floating Glass Text & Clipboard Command Palette (Cmd+K / Cmd+Shift+V)
// Preserves full standalone InputBarUtf8 capability collapse & API compatibility.

import type { CapabilityManifest } from '../api/client';
import { onLocaleChange, t } from '../i18n';
import { createIcon, setButtonIconLabel } from './icons';

export interface InputBarUtf8Options {
  floating?: boolean;
  onSendUtf8?: (text: string, preserveClipboard: boolean) => Promise<void> | void;
  onPullClipboard?: () => Promise<string | null> | string | null;
  onPushClipboard?: (text: string) => Promise<void> | void;
  onSentToast?: (count: number) => void;
  onPaletteOpenChange?: (open: boolean) => void;
}

type FeedbackState =
  | { kind: 'default' }
  | { kind: 'sent'; count: number }
  | { kind: 'send_failed'; err: string }
  | { kind: 'pulled'; count: number }
  | { kind: 'pull_empty' }
  | { kind: 'pull_failed'; err: string }
  | { kind: 'push_need_text' }
  | { kind: 'pushed'; count: number }
  | { kind: 'push_failed'; err: string };

export class InputBarUtf8 {
  readonly element: HTMLElement;

  private readonly compactBarEl: HTMLDivElement;
  private readonly compactTextEl: HTMLSpanElement;
  private readonly fullWrapEl: HTMLDivElement;
  private readonly textInputEl: HTMLInputElement;
  private readonly preserveCbEl: HTMLInputElement;
  private readonly preserveLabelTextEl: HTMLSpanElement;
  private readonly sendBtn: HTMLButtonElement;
  private readonly pullClipBtn: HTMLButtonElement;
  private readonly pushClipBtn: HTMLButtonElement;
  private readonly closeBtn: HTMLButtonElement;
  private readonly feedbackEl: HTMLSpanElement;
  private readonly options: InputBarUtf8Options;
  private readonly floatingMode: boolean;
  private readonly unsubscribeLocale: () => void;
  private readonly onDocumentPointerdown: (event: Event) => void;
  private readonly onWindowKeydown: (event: KeyboardEvent) => void;

  private interactive = true;
  private utf8Available = false;
  private clipboardAvailable = false;
  private busy = false;
  private generation = 0;
  private deviceId: string | null = null;

  bindDevice(id: string | null): void {
    ++this.generation;
    this.deviceId = id;
    this.busy = false;
    this.textInputEl.value = '';
    this.feedbackState = { kind: 'default' };
    this.closePalette();
    this.syncControls();
  }

  private beginOperation(): () => boolean {
    const generation = ++this.generation;
    const id = this.deviceId;
    this.busy = true;
    this.syncControls();
    return () => generation === this.generation && id === this.deviceId;
  }
  private paletteOpen = false;
  private focusRafId: number | null = null;
  private feedbackState: FeedbackState = { kind: 'default' };

  constructor(options: InputBarUtf8Options = {}) {
    this.options = options;
    this.floatingMode = Boolean(options.floating);

    this.element = document.createElement('section');
    this.element.className = this.floatingMode
      ? 'input-bar-utf8 cmdk-palette is-floating is-palette-closed'
      : 'input-bar-utf8';
    this.element.dataset['collapsed'] = 'false';
    this.element.dataset['paletteOpen'] = 'false';
    if (this.floatingMode) {
      this.element.setAttribute('role', 'dialog');
    }

    // Compact strip shown in standalone mode when utf8_ime === false && clipboard_bidi === false
    this.compactBarEl = document.createElement('div');
    this.compactBarEl.className = 'utf8-compact-bar';
    this.compactBarEl.hidden = true;
    const dot = document.createElement('span');
    dot.className = 'utf8-compact-dot';
    dot.setAttribute('aria-hidden', 'true');
    this.compactTextEl = document.createElement('span');
    this.compactBarEl.append(dot, this.compactTextEl);

    // Full UTF-8 & clipboard palette
    this.fullWrapEl = document.createElement('div');
    this.fullWrapEl.className = 'utf8-full-wrap';

    const inputRow = document.createElement('div');
    inputRow.className = 'utf8-row cmdk-input-row';

    if (this.floatingMode) {
      const leadIcon = document.createElement('span');
      leadIcon.className = 'cmdk-lead-icon';
      leadIcon.appendChild(createIcon('command', 16));
      inputRow.appendChild(leadIcon);
    }

    this.textInputEl = document.createElement('input');
    this.textInputEl.type = 'text';
    this.textInputEl.className = 'utf8-input';
    this.textInputEl.addEventListener('keydown', (e: KeyboardEvent) => {
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault();
        void this.handleSend();
      } else if (e.key === 'Escape' && this.floatingMode) {
        e.preventDefault();
        this.closePalette();
      }
    });

    this.sendBtn = document.createElement('button');
    this.sendBtn.type = 'button';
    this.sendBtn.className = this.floatingMode
      ? 'btn btn-secondary btn-xs cmdk-send-btn cmdk-return-btn'
      : 'btn btn-accent btn-xs cmdk-send-btn';
    this.sendBtn.dataset['action'] = 'send-utf8';
    this.sendBtn.addEventListener('click', () => {
      void this.handleSend();
    });

    this.closeBtn = document.createElement('button');
    this.closeBtn.type = 'button';
    this.closeBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs cmdk-close-btn';
    this.closeBtn.dataset['action'] = 'close-cmdk';
    this.closeBtn.hidden = !this.floatingMode;
    this.closeBtn.appendChild(createIcon('x', 13));
    this.closeBtn.addEventListener('click', () => {
      this.closePalette();
    });

    inputRow.append(this.textInputEl, this.sendBtn, this.closeBtn);

    const actionsRow = document.createElement('div');
    actionsRow.className = 'cmdk-actions-row';

    const preserveWrap = document.createElement('label');
    preserveWrap.className = 'checkbox-inline';
    this.preserveCbEl = document.createElement('input');
    this.preserveCbEl.type = 'checkbox';
    this.preserveCbEl.checked = true;
    this.preserveLabelTextEl = document.createElement('span');
    preserveWrap.append(this.preserveCbEl, this.preserveLabelTextEl);

    const clipGroup = document.createElement('div');
    clipGroup.className = 'cmdk-clip-group';

    this.pullClipBtn = document.createElement('button');
    this.pullClipBtn.type = 'button';
    this.pullClipBtn.className = 'btn btn-ghost btn-xs';
    this.pullClipBtn.dataset['action'] = 'pull-clipboard';
    this.pullClipBtn.addEventListener('click', () => {
      void this.handlePullClipboard();
    });

    this.pushClipBtn = document.createElement('button');
    this.pushClipBtn.type = 'button';
    this.pushClipBtn.className = 'btn btn-ghost btn-xs';
    this.pushClipBtn.dataset['action'] = 'push-clipboard';
    this.pushClipBtn.addEventListener('click', () => {
      void this.handlePushClipboard();
    });

    clipGroup.append(this.pullClipBtn, this.pushClipBtn);
    actionsRow.append(preserveWrap, clipGroup);

    this.feedbackEl = document.createElement('span');
    this.feedbackEl.className = 'utf8-feedback';

    this.fullWrapEl.append(inputRow, actionsRow, this.feedbackEl);
    this.element.append(this.compactBarEl, this.fullWrapEl);

    this.onDocumentPointerdown = (event: Event) => {
      if (!this.floatingMode || !this.paletteOpen) return;
      const target = event.target as HTMLElement | null;
      if (target?.closest('[data-action="open-cmdk"]')) return;
      if (!target || !this.element.contains(target)) {
        this.closePalette();
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.onWindowKeydown = (event: KeyboardEvent) => {
      if (!this.floatingMode) return;
      if (this.paletteOpen && event.key === 'Escape') {
        event.preventDefault();
        this.closePalette();
      }
    };
    window.addEventListener('keydown', this.onWindowKeydown);

    this.applyLocale();
    this.syncControls();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
      this.syncControls();
    });
  }

  get isCollapsed(): boolean {
    return !this.utf8Available && !this.clipboardAvailable;
  }

  get isPaletteOpen(): boolean {
    return this.paletteOpen;
  }

  openPalette(): void {
    if (!this.floatingMode) return;
    this.paletteOpen = true;
    this.element.classList.remove('is-palette-closed');
    this.element.dataset['paletteOpen'] = 'true';
    this.syncControls();
    this.options.onPaletteOpenChange?.(true);
    this.cancelPendingFocusRaf();
    this.focusRafId = requestAnimationFrame(() => {
      this.focusRafId = null;
      if (!this.paletteOpen || !this.textInputEl.isConnected) return;
      this.textInputEl.focus();
      this.textInputEl.select();
    });
  }

  closePalette(): void {
    if (!this.floatingMode) return;
    this.cancelPendingFocusRaf();
    const wasOpen = this.paletteOpen;
    this.paletteOpen = false;
    this.element.classList.add('is-palette-closed');
    this.element.dataset['paletteOpen'] = 'false';
    if (wasOpen) {
      this.options.onPaletteOpenChange?.(false);
    }
  }

  togglePalette(): void {
    if (this.paletteOpen) {
      this.closePalette();
    } else {
      this.openPalette();
    }
  }

  setSendButtonDemoted(demoted: boolean): void {
    if (this.floatingMode) {
      // Floating Cmd+K palette uses a refined secondary return icon button so toolbar CTA never flickers gray.
      this.sendBtn.classList.remove('btn-accent');
      this.sendBtn.classList.add('btn-secondary', 'cmdk-return-btn');
      return;
    }
    const next = Boolean(demoted);
    this.sendBtn.classList.toggle('btn-accent', !next);
    this.sendBtn.classList.toggle('btn-secondary', next);
  }

  setInteractive(allowed: boolean): void {
    if (this.interactive && !allowed) this.bindDevice(this.deviceId);
    this.interactive = allowed;
    this.syncControls();
  }

  setCapabilities(manifest?: CapabilityManifest): void {
    if (!manifest) {
      this.utf8Available = false;
      this.clipboardAvailable = false;
    } else {
      this.utf8Available = Boolean(manifest.utf8_ime);
      this.clipboardAvailable = Boolean(manifest.clipboard_bidi);
    }
    this.syncControls();
  }

  dispose(): void {
    this.bindDevice(null);
    this.cancelPendingFocusRaf();
    this.unsubscribeLocale();
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
    window.removeEventListener('keydown', this.onWindowKeydown);
  }

  private cancelPendingFocusRaf(): void {
    if (this.focusRafId !== null) {
      cancelAnimationFrame(this.focusRafId);
      this.focusRafId = null;
    }
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('inputBar.ariaLabel'));
    this.textInputEl.placeholder = t('inputBar.placeholder');
    this.textInputEl.setAttribute('aria-label', t('inputBar.inputAria'));
    this.preserveLabelTextEl.textContent = t('inputBar.preserveClipboard');
    if (this.floatingMode) {
      this.sendBtn.replaceChildren(createIcon('corner-down-left', 14));
      this.sendBtn.title = t('inputBar.sendShort');
      this.sendBtn.setAttribute('aria-label', t('inputBar.sendShort'));
    } else {
      setButtonIconLabel(this.sendBtn, 'send', t('inputBar.send'), { size: 13 });
    }
    setButtonIconLabel(this.pullClipBtn, 'clipboard-download', t('inputBar.pullClipboard'), { size: 13 });
    setButtonIconLabel(this.pushClipBtn, 'clipboard-upload', t('inputBar.pushClipboard'), { size: 13 });
    this.closeBtn.setAttribute('aria-label', t('snapshot.close'));
  }

  private async handleSend(): Promise<void> {
    if (!this.interactive || !this.utf8Available || this.busy) {
      return;
    }
    const text = this.textInputEl.value;
    if (!text) {
      return;
    }
    const current = this.beginOperation();
    try {
      await this.options.onSendUtf8?.(text, this.preserveCbEl.checked);
      if (!current()) return;
      const count = Array.from(text).length;
      this.textInputEl.value = '';
      this.feedbackState = { kind: 'sent', count };
      this.options.onSentToast?.(count);
      if (this.floatingMode) {
        this.closePalette();
      }
    } catch (err) {
      if (!current()) return;
      this.feedbackState = {
        kind: 'send_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      if (current()) { this.busy = false; this.syncControls(); }
    }
  }

  private async handlePullClipboard(): Promise<void> {
    if (!this.clipboardAvailable || this.busy) {
      return;
    }
    const current = this.beginOperation();
    try {
      const value = await this.options.onPullClipboard?.();
      if (!current()) return;
      if (typeof value === 'string') {
        this.textInputEl.value = value;
        if (navigator.clipboard?.writeText) {
          try {
            await navigator.clipboard.writeText(value);
          } catch {
            // Host clipboard permission may be denied in headless contexts.
          }
          if (!current()) return;
        }
        this.feedbackState = { kind: 'pulled', count: value.length };
      } else {
        this.feedbackState = { kind: 'pull_empty' };
      }
    } catch (err) {
      if (!current()) return;
      this.feedbackState = {
        kind: 'pull_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      if (current()) { this.busy = false; this.syncControls(); }
    }
  }

  private async handlePushClipboard(): Promise<void> {
    if (!this.interactive || !this.clipboardAvailable || this.busy) {
      return;
    }
    const current = this.beginOperation();
    try {
      let payload = this.textInputEl.value;
      if (!payload && navigator.clipboard?.readText) {
        payload = await navigator.clipboard.readText();
        if (!current()) return;
      }
      if (!payload) {
        this.feedbackState = { kind: 'push_need_text' };
        return;
      }
      await this.options.onPushClipboard?.(payload);
      if (!current()) return;
      this.feedbackState = { kind: 'pushed', count: payload.length };
    } catch (err) {
      if (!current()) return;
      this.feedbackState = {
        kind: 'push_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      if (current()) { this.busy = false; this.syncControls(); }
    }
  }

  private renderFeedbackText(): string {
    if (!this.interactive) {
      return t('inputBar.readonly');
    }
    switch (this.feedbackState.kind) {
      case 'sent':
        return t('inputBar.sent', { count: this.feedbackState.count });
      case 'send_failed':
        return t('inputBar.sendFailed', { err: this.feedbackState.err });
      case 'pulled':
        return t('inputBar.pulled', { count: this.feedbackState.count });
      case 'pull_empty':
        return t('inputBar.pullEmpty');
      case 'pull_failed':
        return t('inputBar.pullFailed', { err: this.feedbackState.err });
      case 'push_need_text':
        return t('inputBar.pushNeedText');
      case 'pushed':
        return t('inputBar.pushed', { count: this.feedbackState.count });
      case 'push_failed':
        return t('inputBar.pushFailed', { err: this.feedbackState.err });
      case 'default':
        if (!this.utf8Available || !this.clipboardAvailable) {
          return t('inputBar.partial2b');
        }
        return this.floatingMode ? t('nav.cmdkHint') : t('inputBar.ready');
    }
  }

  private syncControls(): void {
    const collapsed = this.isCollapsed;
    this.element.classList.toggle('is-collapsed', collapsed);
    this.element.dataset['collapsed'] = collapsed ? 'true' : 'false';
    // In floating Cmd+K palette mode, always show full wrap when user explicitly opens palette.
    const showCompact = collapsed && !this.floatingMode;
    this.compactBarEl.hidden = !showCompact;
    this.fullWrapEl.hidden = showCompact;

    this.compactTextEl.textContent = this.interactive
      ? t('inputBar.compactReady')
      : t('inputBar.compactReadonly');

    const canUtf8 = this.interactive && this.utf8Available && !this.busy;
    const canPushClip = this.interactive && this.clipboardAvailable && !this.busy;
    const canPullClip = this.clipboardAvailable && !this.busy;

    this.textInputEl.disabled = !canUtf8 && !canPushClip;
    this.preserveCbEl.disabled = !canUtf8;
    this.sendBtn.disabled = !canUtf8;
    this.pushClipBtn.disabled = !canPushClip;
    this.pullClipBtn.disabled = !canPullClip;

    this.feedbackEl.textContent = this.renderFeedbackText();
  }
}
