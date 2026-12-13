// UTF-8 CJK/Emoji text commit bar and bidirectional clipboard controls.
// Automatically collapses into a compact single-line status strip when 2B capabilities are absent.

import type { CapabilityManifest } from '../api/client';
import { onLocaleChange, t } from '../i18n';

export interface InputBarUtf8Options {
  onSendUtf8?: (text: string, preserveClipboard: boolean) => Promise<void> | void;
  onPullClipboard?: () => Promise<string | null> | string | null;
  onPushClipboard?: (text: string) => Promise<void> | void;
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
  private readonly feedbackEl: HTMLSpanElement;
  private readonly options: InputBarUtf8Options;
  private readonly unsubscribeLocale: () => void;

  private interactive = true;
  private utf8Available = false;
  private clipboardAvailable = false;
  private busy = false;
  private feedbackState: FeedbackState = { kind: 'default' };

  constructor(options: InputBarUtf8Options = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'input-bar-utf8';
    this.element.dataset['collapsed'] = 'false';

    // Compact collapsed strip shown when utf8_ime === false && clipboard_bidi === false
    this.compactBarEl = document.createElement('div');
    this.compactBarEl.className = 'utf8-compact-bar';
    this.compactBarEl.hidden = true;
    const dot = document.createElement('span');
    dot.className = 'utf8-compact-dot';
    dot.setAttribute('aria-hidden', 'true');
    this.compactTextEl = document.createElement('span');
    this.compactBarEl.append(dot, this.compactTextEl);

    // Full UTF-8 & clipboard bar shown when 2B capabilities are active
    this.fullWrapEl = document.createElement('div');
    this.fullWrapEl.className = 'utf8-full-wrap';

    const row = document.createElement('div');
    row.className = 'utf8-row';

    this.textInputEl = document.createElement('input');
    this.textInputEl.type = 'text';
    this.textInputEl.className = 'utf8-input';
    this.textInputEl.addEventListener('keydown', (e: KeyboardEvent) => {
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault();
        void this.handleSend();
      }
    });

    const preserveWrap = document.createElement('label');
    preserveWrap.className = 'checkbox-inline';
    this.preserveCbEl = document.createElement('input');
    this.preserveCbEl.type = 'checkbox';
    this.preserveCbEl.checked = true;
    this.preserveLabelTextEl = document.createElement('span');
    preserveWrap.append(this.preserveCbEl, this.preserveLabelTextEl);

    this.sendBtn = document.createElement('button');
    this.sendBtn.type = 'button';
    this.sendBtn.className = 'btn btn-accent';
    this.sendBtn.dataset['action'] = 'send-utf8';
    this.sendBtn.addEventListener('click', () => {
      void this.handleSend();
    });

    this.pullClipBtn = document.createElement('button');
    this.pullClipBtn.type = 'button';
    this.pullClipBtn.className = 'btn btn-ghost';
    this.pullClipBtn.dataset['action'] = 'pull-clipboard';
    this.pullClipBtn.addEventListener('click', () => {
      void this.handlePullClipboard();
    });

    this.pushClipBtn = document.createElement('button');
    this.pushClipBtn.type = 'button';
    this.pushClipBtn.className = 'btn btn-ghost';
    this.pushClipBtn.dataset['action'] = 'push-clipboard';
    this.pushClipBtn.addEventListener('click', () => {
      void this.handlePushClipboard();
    });

    row.append(
      this.textInputEl,
      preserveWrap,
      this.sendBtn,
      this.pullClipBtn,
      this.pushClipBtn,
    );

    this.feedbackEl = document.createElement('span');
    this.feedbackEl.className = 'utf8-feedback';

    this.fullWrapEl.append(row, this.feedbackEl);
    this.element.append(this.compactBarEl, this.fullWrapEl);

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

  setInteractive(allowed: boolean): void {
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
    this.unsubscribeLocale();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('inputBar.ariaLabel'));
    this.textInputEl.placeholder = t('inputBar.placeholder');
    this.textInputEl.setAttribute('aria-label', t('inputBar.inputAria'));
    this.preserveLabelTextEl.textContent = t('inputBar.preserveClipboard');
    this.sendBtn.textContent = t('inputBar.send');
    this.pullClipBtn.textContent = t('inputBar.pullClipboard');
    this.pushClipBtn.textContent = t('inputBar.pushClipboard');
  }

  private async handleSend(): Promise<void> {
    if (!this.interactive || !this.utf8Available || this.busy) {
      return;
    }
    const text = this.textInputEl.value;
    if (!text) {
      return;
    }
    this.busy = true;
    this.syncControls();
    try {
      await this.options.onSendUtf8?.(text, this.preserveCbEl.checked);
      this.textInputEl.value = '';
      this.feedbackState = { kind: 'sent', count: Array.from(text).length };
    } catch (err) {
      this.feedbackState = {
        kind: 'send_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      this.busy = false;
      this.syncControls();
    }
  }

  private async handlePullClipboard(): Promise<void> {
    if (!this.clipboardAvailable || this.busy) {
      return;
    }
    this.busy = true;
    this.syncControls();
    try {
      const value = await this.options.onPullClipboard?.();
      if (typeof value === 'string') {
        this.textInputEl.value = value;
        if (navigator.clipboard?.writeText) {
          try {
            await navigator.clipboard.writeText(value);
          } catch {
            // Host clipboard permission may be denied in headless contexts.
          }
        }
        this.feedbackState = { kind: 'pulled', count: value.length };
      } else {
        this.feedbackState = { kind: 'pull_empty' };
      }
    } catch (err) {
      this.feedbackState = {
        kind: 'pull_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      this.busy = false;
      this.syncControls();
    }
  }

  private async handlePushClipboard(): Promise<void> {
    if (!this.interactive || !this.clipboardAvailable || this.busy) {
      return;
    }
    let payload = this.textInputEl.value;
    if (!payload && navigator.clipboard?.readText) {
      try {
        payload = await navigator.clipboard.readText();
      } catch {
        // Fallback to input field only.
      }
    }
    if (!payload) {
      this.feedbackState = { kind: 'push_need_text' };
      this.syncControls();
      return;
    }
    this.busy = true;
    this.syncControls();
    try {
      await this.options.onPushClipboard?.(payload);
      this.feedbackState = { kind: 'pushed', count: payload.length };
    } catch (err) {
      this.feedbackState = {
        kind: 'push_failed',
        err: err instanceof Error ? err.message : String(err),
      };
    } finally {
      this.busy = false;
      this.syncControls();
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
        return t('inputBar.ready');
    }
  }

  private syncControls(): void {
    const collapsed = this.isCollapsed;
    this.element.classList.toggle('is-collapsed', collapsed);
    this.element.dataset['collapsed'] = collapsed ? 'true' : 'false';
    this.compactBarEl.hidden = !collapsed;
    this.fullWrapEl.hidden = collapsed;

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
