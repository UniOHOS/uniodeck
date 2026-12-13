// Zoomable single-frame snapshot preview modal with strict objectURL cleanup,
// privacy notice, and full reactive i18n.

import type { CaptureResponse } from '../api/client';
import { onLocaleChange, t } from '../i18n';

export interface SnapshotModalDisplayOptions {
  blob: Blob;
  capture: CaptureResponse;
  deviceId: string;
}

type ModalDisplayState =
  | { kind: 'closed' }
  | { kind: 'snapshot'; deviceId: string; capture: CaptureResponse }
  | { kind: 'privacy'; customMessage?: string };

export class SnapshotModal {
  readonly element: HTMLDivElement;

  private readonly titleEl: HTMLSpanElement;
  private readonly metaEl: HTMLSpanElement;
  private readonly anomalyBadgeEl: HTMLSpanElement;
  private readonly zoomOutBtn: HTMLButtonElement;
  private readonly fitBtn: HTMLButtonElement;
  private readonly zoomInBtn: HTMLButtonElement;
  private readonly zoomLabelEl: HTMLSpanElement;
  private readonly zoomControlsEl: HTMLDivElement;
  private readonly downloadBtn: HTMLButtonElement;
  private readonly closeBtn: HTMLButtonElement;
  private readonly imageWrapEl: HTMLDivElement;
  private readonly imageEl: HTMLImageElement;
  private readonly privacyNoticeEl: HTMLDivElement;
  private readonly unsubscribeLocale: () => void;

  private currentObjectUrl: string | null = null;
  private currentFilename = 'snapshot.png';
  private zoomMode: 'fit' | 'scale' = 'fit';
  private zoomScale = 1;
  private displayState: ModalDisplayState = { kind: 'closed' };
  private readonly handleKeyDown: (e: KeyboardEvent) => void;

  constructor() {
    this.element = document.createElement('div');
    this.element.className = 'snapshot-modal-backdrop';
    this.element.hidden = true;
    this.element.setAttribute('role', 'dialog');
    this.element.setAttribute('aria-modal', 'true');

    const dialog = document.createElement('div');
    dialog.className = 'snapshot-modal';

    const header = document.createElement('div');
    header.className = 'snapshot-modal-header';

    const titleGroup = document.createElement('div');
    titleGroup.className = 'snapshot-title-group';

    this.titleEl = document.createElement('span');
    this.titleEl.className = 'snapshot-modal-title';

    this.metaEl = document.createElement('span');
    this.metaEl.className = 'badge badge-info';

    this.anomalyBadgeEl = document.createElement('span');
    this.anomalyBadgeEl.className = 'badge badge-ok';

    titleGroup.append(this.titleEl, this.metaEl, this.anomalyBadgeEl);

    const actions = document.createElement('div');
    actions.className = 'snapshot-modal-actions';

    this.zoomControlsEl = document.createElement('div');
    this.zoomControlsEl.className = 'snapshot-zoom-controls';

    this.zoomOutBtn = document.createElement('button');
    this.zoomOutBtn.type = 'button';
    this.zoomOutBtn.className = 'btn btn-ghost btn-xs';
    this.zoomOutBtn.textContent = '-';
    this.zoomOutBtn.addEventListener('click', () => this.stepZoom(-0.25));

    this.fitBtn = document.createElement('button');
    this.fitBtn.type = 'button';
    this.fitBtn.className = 'btn btn-ghost btn-xs';
    this.fitBtn.addEventListener('click', () => this.setFitMode());

    const oneToOneBtn = document.createElement('button');
    oneToOneBtn.type = 'button';
    oneToOneBtn.className = 'btn btn-ghost btn-xs';
    oneToOneBtn.textContent = '100%';
    oneToOneBtn.addEventListener('click', () => this.setScale(1));

    this.zoomInBtn = document.createElement('button');
    this.zoomInBtn.type = 'button';
    this.zoomInBtn.className = 'btn btn-ghost btn-xs';
    this.zoomInBtn.textContent = '+';
    this.zoomInBtn.addEventListener('click', () => this.stepZoom(0.25));

    this.zoomLabelEl = document.createElement('span');
    this.zoomLabelEl.className = 'snapshot-zoom-label';

    this.zoomControlsEl.append(
      this.zoomOutBtn,
      this.fitBtn,
      oneToOneBtn,
      this.zoomInBtn,
      this.zoomLabelEl,
    );

    this.downloadBtn = document.createElement('button');
    this.downloadBtn.type = 'button';
    this.downloadBtn.className = 'btn btn-accent btn-xs';
    this.downloadBtn.addEventListener('click', () => this.triggerDownload());

    this.closeBtn = document.createElement('button');
    this.closeBtn.type = 'button';
    this.closeBtn.className = 'btn btn-ghost btn-xs snapshot-close-btn';
    this.closeBtn.addEventListener('click', () => this.close());

    actions.append(this.zoomControlsEl, this.downloadBtn, this.closeBtn);
    header.append(titleGroup, actions);

    const body = document.createElement('div');
    body.className = 'snapshot-modal-body';

    this.imageWrapEl = document.createElement('div');
    this.imageWrapEl.className = 'snapshot-image-wrap';

    this.imageEl = document.createElement('img');
    this.imageEl.className = 'snapshot-preview-img fit-mode';
    this.imageEl.addEventListener('click', () => {
      if (this.zoomMode === 'fit') {
        this.setScale(1);
      } else {
        this.setFitMode();
      }
    });
    this.imageWrapEl.appendChild(this.imageEl);

    this.privacyNoticeEl = document.createElement('div');
    this.privacyNoticeEl.className = 'snapshot-privacy-notice';
    this.privacyNoticeEl.hidden = true;

    body.append(this.imageWrapEl, this.privacyNoticeEl);
    dialog.append(header, body);
    this.element.appendChild(dialog);

    this.element.addEventListener('click', (event: MouseEvent) => {
      if (event.target === this.element) {
        this.close();
      }
    });

    this.handleKeyDown = (event: KeyboardEvent) => {
      if (!this.element.hidden && event.key === 'Escape') {
        event.preventDefault();
        this.close();
      }
    };
    window.addEventListener('keydown', this.handleKeyDown);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isOpen(): boolean {
    return !this.element.hidden;
  }

  get activeObjectUrl(): string | null {
    return this.currentObjectUrl;
  }

  showSnapshot(opts: SnapshotModalDisplayOptions): void {
    this.revokeCurrentObjectUrl();

    const objectUrl = URL.createObjectURL(opts.blob);
    this.currentObjectUrl = objectUrl;

    const rawPath = opts.capture.image_path || '';
    const segments = rawPath.split(/[/\\]+/).filter((part) => part.length > 0);
    const baseName = segments[segments.length - 1];
    this.currentFilename =
      baseName && baseName.toLowerCase().endsWith('.png')
        ? baseName
        : `${opts.deviceId || 'device'}_snapshot.png`;

    this.displayState = {
      kind: 'snapshot',
      deviceId: opts.deviceId,
      capture: opts.capture,
    };

    this.metaEl.hidden = false;
    this.metaEl.textContent = `${opts.capture.width}x${opts.capture.height}`;
    this.anomalyBadgeEl.hidden = false;

    this.zoomControlsEl.hidden = false;
    this.downloadBtn.hidden = false;
    this.imageWrapEl.hidden = false;
    this.privacyNoticeEl.hidden = true;

    this.imageEl.src = objectUrl;
    this.setFitMode();
    this.syncDynamicText();
    this.element.hidden = false;
  }

  showPrivacyNotice(message?: string): void {
    this.revokeCurrentObjectUrl();
    this.imageEl.removeAttribute('src');
    this.displayState = { kind: 'privacy', customMessage: message };

    this.metaEl.hidden = true;
    this.anomalyBadgeEl.hidden = false;
    this.anomalyBadgeEl.className = 'badge badge-warn';

    this.zoomControlsEl.hidden = true;
    this.downloadBtn.hidden = true;
    this.imageWrapEl.hidden = true;

    this.privacyNoticeEl.hidden = false;
    this.syncDynamicText();
    this.element.hidden = false;
  }

  close(): void {
    this.displayState = { kind: 'closed' };
    this.element.hidden = true;
    this.imageEl.removeAttribute('src');
    this.revokeCurrentObjectUrl();
  }

  dispose(): void {
    this.unsubscribeLocale();
    this.close();
    window.removeEventListener('keydown', this.handleKeyDown);
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('snapshot.ariaLabel'));
    this.zoomOutBtn.setAttribute('aria-label', t('snapshot.zoomOutAria'));
    this.zoomInBtn.setAttribute('aria-label', t('snapshot.zoomInAria'));
    this.fitBtn.textContent = t('snapshot.fit');
    this.downloadBtn.textContent = t('snapshot.download');
    this.closeBtn.textContent = t('snapshot.close');
    this.imageEl.alt = t('snapshot.imgAlt');
    if (this.zoomMode === 'fit') {
      this.zoomLabelEl.textContent = t('snapshot.fit');
    }
    this.syncDynamicText();
  }

  private syncDynamicText(): void {
    if (this.displayState.kind === 'snapshot') {
      const { deviceId, capture } = this.displayState;
      this.titleEl.textContent = t('snapshot.titleDevice', { device: deviceId });
      if (capture.visual_anomaly) {
        this.anomalyBadgeEl.className = 'badge badge-warn';
        this.anomalyBadgeEl.textContent = t('snapshot.visualAnomaly', {
          detail: capture.visual_anomaly,
        });
      } else {
        this.anomalyBadgeEl.className = 'badge badge-ok';
        this.anomalyBadgeEl.textContent = t('snapshot.visualOk');
      }
    } else if (this.displayState.kind === 'privacy') {
      this.titleEl.textContent = t('snapshot.titleProtected');
      this.anomalyBadgeEl.textContent = t('snapshot.privacyBadge');
      this.privacyNoticeEl.textContent =
        this.displayState.customMessage ?? t('snapshot.privacyDefault');
    } else {
      this.titleEl.textContent = t('snapshot.titleDefault');
    }
  }

  private setFitMode(): void {
    this.zoomMode = 'fit';
    this.zoomScale = 1;
    this.imageEl.classList.add('fit-mode');
    this.imageEl.style.transform = '';
    this.zoomLabelEl.textContent = t('snapshot.fit');
  }

  private setScale(scale: number): void {
    const clamped = Math.min(3, Math.max(0.25, Number(scale.toFixed(2))));
    this.zoomMode = 'scale';
    this.zoomScale = clamped;
    this.imageEl.classList.remove('fit-mode');
    this.imageEl.style.transform = `scale(${clamped})`;
    this.zoomLabelEl.textContent = `${Math.round(clamped * 100)}%`;
  }

  private stepZoom(delta: number): void {
    const base = this.zoomMode === 'fit' ? 1 : this.zoomScale;
    this.setScale(base + delta);
  }

  private triggerDownload(): void {
    if (!this.currentObjectUrl) {
      return;
    }
    const anchor = document.createElement('a');
    anchor.href = this.currentObjectUrl;
    anchor.download = this.currentFilename;
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  }

  private revokeCurrentObjectUrl(): void {
    if (this.currentObjectUrl) {
      try {
        URL.revokeObjectURL(this.currentObjectUrl);
      } catch {
        // Ignore URL cleanup errors in synthetic DOM environments.
      }
      this.currentObjectUrl = null;
    }
  }
}
