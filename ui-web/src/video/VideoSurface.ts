// Polymorphic VideoSurface with dynamic codec probing and Source Privacy Blanker overlay.

import {
  FLAG_KEYFRAME,
  FLAG_PRIVACY_BLANK,
  type CodecOffer,
  type MuxFrame,
  type NegotiatedVideoMode,
  type PrivacyState,
} from '../api/client';
import { formatLocalDateTime, onLocaleChange, t } from '../i18n';
import {
  Fmp4VideoDecoder,
  isIsoBmffBox,
  normalizeMseMimeType,
  probeMseFmp4H264,
} from './fmp4_decoder';
import { MjpegVideoDecoder, sniffImageMimeType } from './mjpeg_decoder';
import {
  probeWebCodecsH264,
  WebCodecsVideoDecoder,
  type VideoFrameDecoder,
} from './webcodecs_decoder';
import {
  isYuv420pFrame,
  probeWebGlYuv420p,
  WebGlYuvVideoDecoder,
} from './webgl_yuv_decoder';

export { isIsoBmffBox, isYuv420pFrame };

export function isAnnexBH264(payload: Uint8Array): boolean {
  if (payload.byteLength < 4) {
    return false;
  }
  if (
    payload[0] === 0x00 &&
    payload[1] === 0x00 &&
    payload[2] === 0x00 &&
    payload[3] === 0x01
  ) {
    return true;
  }
  return payload[0] === 0x00 && payload[1] === 0x00 && payload[2] === 0x01;
}

function extractRawCodecString(codecOrMime: string): string {
  const trimmed = codecOrMime.trim();
  const match = /codecs\s*=\s*["']?([^"';]+)["']?/i.exec(trimmed);
  if (match && match[1]) {
    return match[1].trim();
  }
  return trimmed.replace(/^["']|["']$/g, '');
}

export type VideoLoadingStage = 'connecting' | 'starting-agent' | 'waiting-keyframe' | 'ready';

export interface VideoSurfaceStats {
  mode: NegotiatedVideoMode;
  width: number;
  height: number;
  frameWidth: number;
  frameHeight: number;
  fps: number;
  fpsSampled?: boolean;
  bitrateSampled?: boolean;
  bitrateKbps: number;
  frameIntervalMs: number;
  decodeRenderMs: number;
  decodedFrames: number;
  droppedFrames: number;
  privacyBlanked: boolean;
  privacyReason: string;
  lockscreenPreviewActive: boolean;
}

export interface VideoSurfaceOptions {
  displayId: 0 | 1;
  label?: string;
  initialWidth?: number;
  initialHeight?: number;
  hideOverlayHud?: boolean;
  onModeChange?: (mode: NegotiatedVideoMode) => void;
  onPrivacyChange?: (blanked: boolean, reason: string) => void;
  onLockscreenPreviewChange?: (active: boolean) => void;
  onResolutionChange?: (width: number, height: number) => void;
  onStatsChange?: (stats: VideoSurfaceStats) => void;
  onFpsChange?: (fps: number) => void;
  onWakeScreen?: () => void;
  onScreenOffChange?: (visible: boolean) => void;
}

export async function probeSupportedCodecs(): Promise<{
  codecs: CodecOffer[];
  webCodecsHardwarePreferred: boolean;
}> {
  const codecs: CodecOffer[] = [];
  const wc = await probeWebCodecsH264();
  if (wc.supported) {
    codecs.push('webcodecs-h264');
  }
  if (probeMseFmp4H264()) {
    codecs.push('mse-fmp4-h264');
  }
  if (probeWebGlYuv420p()) {
    codecs.push('webgl-yuv420p');
  }
  codecs.push('mjpeg');
  return {
    codecs,
    webCodecsHardwarePreferred: wc.hardwarePreferred,
  };
}

export function negotiateVideoMode(
  offered: readonly CodecOffer[],
  serverHint?: NegotiatedVideoMode,
): NegotiatedVideoMode {
  const hasWebCodecs = offered.includes('webcodecs-h264');
  const hasMse = offered.includes('mse-fmp4-h264');
  const hasWebGlYuv = offered.includes('webgl-yuv420p');

  if (serverHint === 'raw-nal' && hasWebCodecs) {
    return 'raw-nal';
  }
  if (serverHint === 'fmp4-lowlatency' && hasMse) {
    return 'fmp4-lowlatency';
  }
  if (serverHint === 'yuv420p-webgl' && hasWebGlYuv) {
    return 'yuv420p-webgl';
  }
  if (serverHint === 'mjpeg-delta') {
    return 'mjpeg-delta';
  }

  if (hasWebCodecs) {
    return 'raw-nal';
  }
  if (hasMse) {
    return 'fmp4-lowlatency';
  }
  if (hasWebGlYuv) {
    return 'yuv420p-webgl';
  }
  return 'mjpeg-delta';
}

export function formatPrivacyTimestamp(wallMs: number, ptsUs?: bigint | number): string {
  const local = formatLocalDateTime(wallMs);
  if (ptsUs !== undefined) {
    let ptsBig: bigint | null = null;
    if (typeof ptsUs === 'bigint') {
      ptsBig = ptsUs;
    } else if (typeof ptsUs === 'number' && Number.isFinite(ptsUs)) {
      ptsBig = BigInt(Math.trunc(Number(ptsUs)));
    }
    if (ptsBig !== null && ptsBig > 0n) {
      const sec = Number(ptsBig / 1000n) / 1000;
      return `${local} | PTS ${sec.toFixed(3)}s`;
    }
  }
  return local;
}

function createLockShieldSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '24');
  svg.setAttribute('height', '24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const shield = document.createElementNS(ns, 'path');
  shield.setAttribute('d', 'M12 2.5L4.5 5.5v5.8c0 5 3.2 9.4 7.5 10.7 4.3-1.3 7.5-5.7 7.5-10.7V5.5L12 2.5z');

  const lockBody = document.createElementNS(ns, 'rect');
  lockBody.setAttribute('x', '9');
  lockBody.setAttribute('y', '11');
  lockBody.setAttribute('width', '6');
  lockBody.setAttribute('height', '4.8');
  lockBody.setAttribute('rx', '1');

  const lockArc = document.createElementNS(ns, 'path');
  lockArc.setAttribute('d', 'M10 11V9.5a2 2 0 1 1 4 0V11');

  svg.append(shield, lockBody, lockArc);
  return svg;
}

function createPowerIconSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '24');
  svg.setAttribute('height', '24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.9');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const stem = document.createElementNS(ns, 'path');
  stem.setAttribute('d', 'M12 3.5v8');

  const arc = document.createElementNS(ns, 'path');
  arc.setAttribute('d', 'M6.8 6.8a7.5 7.5 0 1 0 10.4 0');

  svg.append(stem, arc);
  return svg;
}

export class VideoSurface {
  readonly displayId: 0 | 1;
  readonly element: HTMLDivElement;
  readonly canvasElement: HTMLCanvasElement;
  readonly webglCanvasElement: HTMLCanvasElement;
  readonly videoElement: HTMLVideoElement;
  readonly curtainElement: HTMLDivElement;
  readonly screenOffOverlayElement: HTMLDivElement;

  private readonly hudElement: HTMLDivElement;
  private readonly hudLabelEl: HTMLSpanElement;
  private readonly hudModeEl: HTMLSpanElement;
  private readonly hudMetricsEl: HTMLSpanElement;
  private readonly curtainBadgeEl: HTMLDivElement;
  private readonly curtainReasonEl: HTMLDivElement;
  private readonly curtainDetailEl: HTMLDivElement;
  private readonly curtainTsEl: HTMLDivElement;
  private readonly screenOffTitleEl: HTMLDivElement;
  private readonly screenOffDescEl: HTMLDivElement;
  private readonly screenOffWakeBtn: HTMLButtonElement;
  private readonly options: VideoSurfaceOptions;
  private readonly unsubscribeLocale: () => void;

  private activeMode: NegotiatedVideoMode = 'mjpeg-delta';
  private initializedMode = false;
  private offeredCodecs: CodecOffer[] = ['mjpeg'];
  private webCodecsHwPreferred = false;
  private preferredMimeType: string | undefined = undefined;
  private preferredWebCodecsCodec: string | undefined = undefined;
  private disposed = false;
  private generation = 0;
  private pendingStillGen = 0;
  private decoder: VideoFrameDecoder | null = null;
  private pendingStillDecoder: MjpegVideoDecoder | null = null;
  private hasCanvasStillFrame = false;
  private canvasStillPending = false;
  private fmp4VisualReady = false;
  private localPrivacyMaskEnabled = true;
  private controlPrivacyBlanked = false;
  private framePrivacyBlanked = false;
  private privacyReason = '';
  private lastPrivacyState: PrivacyState | null = null;
  private displayDpmsOn: boolean | null = null;
  private displayBrightness: number | null = null;
  private screenOffVisible = false;
  private wakeButtonDemoted = false;
  private logicalWidth: number;
  private logicalHeight: number;
  private frameWidth: number;
  private frameHeight: number;
  private hasExplicitLogicalResolution = false;
  private decodedFrames = 0;
  private droppedFrames = 0;
  private fpsSampled = false;
  private bitrateSampled = false;
  private fps = 0;
  private bitrateKbps = 0;
  private frameIntervalMs = 0;
  private decodeRenderMs = NaN;
  private lastRenderAtMs: number | null = null;
  private readonly inboundRateSamples: Array<{ atMs: number; bytes: number }> = [];
  private loadingStage: VideoLoadingStage = 'ready';
  private yuvVisualReady = false;
  private readonly loadingOverlayElement: HTMLDivElement;
  private readonly loadingTitleEl: HTMLDivElement;
  private readonly loadingDetailEl: HTMLDivElement;
  private fpsWindowStart: number | null = null;
  private fpsWindowFrames = 0;

  constructor(options: VideoSurfaceOptions) {
    this.displayId = options.displayId;
    this.options = options;
    this.logicalWidth = options.initialWidth ?? (options.displayId === 0 ? 1080 : 1920);
    this.logicalHeight = options.initialHeight ?? (options.displayId === 0 ? 2400 : 1080);
    this.frameWidth = this.logicalWidth;
    this.frameHeight = this.logicalHeight;

    this.element = document.createElement('div');
    this.element.className = 'video-surface';
    this.element.dataset['displayId'] = String(options.displayId);
    this.element.dataset['privacyBlanked'] = 'false';
    this.element.dataset['screenOff'] = 'false';

    this.canvasElement = document.createElement('canvas');
    this.canvasElement.className = 'video-canvas';
    this.canvasElement.draggable = false;
    this.canvasElement.width = this.logicalWidth;
    this.canvasElement.height = this.logicalHeight;
    this.canvasElement.style.aspectRatio = `${this.logicalWidth} / ${this.logicalHeight}`;
    this.element.appendChild(this.canvasElement);

    // Dedicated WebGL canvas kept strictly separate from 2D canvasElement because
    // HTML5 forbids binding both '2d' and 'webgl2'/'webgl' contexts on the same canvas.
    this.webglCanvasElement = document.createElement('canvas');
    this.webglCanvasElement.className = 'video-canvas video-canvas-webgl';
    this.webglCanvasElement.draggable = false;
    this.webglCanvasElement.width = this.logicalWidth;
    this.webglCanvasElement.height = this.logicalHeight;
    this.webglCanvasElement.style.aspectRatio = `${this.logicalWidth} / ${this.logicalHeight}`;
    this.webglCanvasElement.hidden = true;
    this.element.appendChild(this.webglCanvasElement);

    this.videoElement = document.createElement('video');
    this.videoElement.className = 'video-mse';
    this.videoElement.draggable = false;
    this.videoElement.controls = false;
    this.videoElement.style.aspectRatio = `${this.logicalWidth} / ${this.logicalHeight}`;
    this.videoElement.muted = true;
    this.videoElement.playsInline = true;
    this.videoElement.setAttribute('playsinline', '');
    this.videoElement.autoplay = true;
    this.videoElement.hidden = true;
    this.element.appendChild(this.videoElement);

    // Cold-start loading overlay hidden immediately upon first frame, screen-off, or privacy curtain.
    this.loadingOverlayElement = document.createElement('div');
    this.loadingOverlayElement.className = 'video-loading-overlay';
    this.loadingOverlayElement.hidden = true;
    this.loadingOverlayElement.setAttribute('role', 'status');
    this.loadingOverlayElement.setAttribute('aria-live', 'polite');

    const loadingSpinner = document.createElement('div');
    loadingSpinner.className = 'video-loading-spinner';
    loadingSpinner.setAttribute('aria-hidden', 'true');

    this.loadingTitleEl = document.createElement('div');
    this.loadingTitleEl.className = 'video-loading-title';

    this.loadingDetailEl = document.createElement('div');
    this.loadingDetailEl.className = 'video-loading-detail';

    this.loadingOverlayElement.append(loadingSpinner, this.loadingTitleEl, this.loadingDetailEl);
    this.element.appendChild(this.loadingOverlayElement);

    // Friendly display-off overlay with one-click Power wake button.
    this.screenOffOverlayElement = document.createElement('div');
    this.screenOffOverlayElement.className = 'screen-off-overlay';
    this.screenOffOverlayElement.hidden = true;
    this.screenOffOverlayElement.setAttribute('role', 'status');
    this.screenOffOverlayElement.setAttribute('aria-live', 'polite');

    const powerIconWrap = document.createElement('div');
    powerIconWrap.className = 'screen-off-icon';
    powerIconWrap.appendChild(createPowerIconSvg());

    this.screenOffTitleEl = document.createElement('div');
    this.screenOffTitleEl.className = 'screen-off-title';

    this.screenOffDescEl = document.createElement('div');
    this.screenOffDescEl.className = 'screen-off-desc';

    this.screenOffWakeBtn = document.createElement('button');
    this.screenOffWakeBtn.type = 'button';
    this.screenOffWakeBtn.className = 'btn btn-accent screen-off-wake-btn';
    this.screenOffWakeBtn.dataset['action'] = 'wake-screen';
    this.screenOffWakeBtn.addEventListener('pointerdown', (event: PointerEvent) => {
      // Keep wake button interaction isolated from underlying touch canvas.
      event.stopPropagation();
    });
    this.screenOffWakeBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.options.onWakeScreen?.();
    });

    this.screenOffOverlayElement.append(
      powerIconWrap,
      this.screenOffTitleEl,
      this.screenOffDescEl,
      this.screenOffWakeBtn,
    );
    this.element.appendChild(this.screenOffOverlayElement);

    // Privacy protection curtain overlay (canvas underneath is always painted pure #000000).
    this.curtainElement = document.createElement('div');
    this.curtainElement.className = 'privacy-curtain';
    this.curtainElement.hidden = true;
    this.curtainElement.setAttribute('role', 'status');
    this.curtainElement.setAttribute('aria-live', 'polite');

    const iconWrap = document.createElement('div');
    iconWrap.className = 'privacy-curtain-icon';
    iconWrap.appendChild(createLockShieldSvg());

    this.curtainBadgeEl = document.createElement('div');
    this.curtainBadgeEl.className = 'privacy-curtain-badge';

    this.curtainReasonEl = document.createElement('div');
    this.curtainReasonEl.className = 'privacy-curtain-reason';

    this.curtainDetailEl = document.createElement('div');
    this.curtainDetailEl.className = 'privacy-curtain-detail';
    this.curtainDetailEl.hidden = true;

    this.curtainTsEl = document.createElement('div');
    this.curtainTsEl.className = 'privacy-curtain-ts';
    this.curtainTsEl.textContent = '';

    this.curtainElement.append(
      iconWrap,
      this.curtainBadgeEl,
      this.curtainReasonEl,
      this.curtainDetailEl,
      this.curtainTsEl,
    );
    this.element.appendChild(this.curtainElement);

    this.hudElement = document.createElement('div');
    this.hudElement.className = 'video-hud';
    this.hudElement.hidden = Boolean(options.hideOverlayHud);

    this.hudLabelEl = document.createElement('span');
    this.hudLabelEl.className = 'video-hud-label';

    this.hudModeEl = document.createElement('span');
    this.hudModeEl.className = 'video-hud-mode';

    this.hudMetricsEl = document.createElement('span');
    this.hudMetricsEl.className = 'video-hud-metrics';
    this.hudMetricsEl.textContent = `${this.logicalWidth}x${this.logicalHeight}`;

    this.hudElement.append(this.hudLabelEl, this.hudModeEl, this.hudMetricsEl);
    this.element.appendChild(this.hudElement);

    this.applyLocale();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get mode(): NegotiatedVideoMode {
    return this.activeMode;
  }

  get codecs(): readonly CodecOffer[] {
    return this.offeredCodecs;
  }

  get isLocalPrivacyMaskEnabled(): boolean {
    return this.localPrivacyMaskEnabled;
  }

  get isPrivacyBlanked(): boolean {
    return this.framePrivacyBlanked || (this.controlPrivacyBlanked && this.localPrivacyMaskEnabled);
  }

  get isLockscreenPreviewActive(): boolean {
    return this.controlPrivacyBlanked && !this.isPrivacyBlanked;
  }

  get isScreenOffOverlayVisible(): boolean {
    return !this.screenOffOverlayElement.hidden;
  }

  get resolution(): { width: number; height: number } {
    return { width: this.logicalWidth, height: this.logicalHeight };
  }

  get frameResolution(): { width: number; height: number } {
    return { width: this.frameWidth, height: this.frameHeight };
  }

  setOverlayHudHidden(hidden: boolean): void {
    this.hudElement.hidden = hidden;
  }

  setLocalPrivacyMaskEnabled(enabled: boolean): void {
    const next = Boolean(enabled);
    if (next === this.localPrivacyMaskEnabled) {
      return;
    }
    const wasBlanked = this.isPrivacyBlanked;
    const wasPreview = this.isLockscreenPreviewActive;
    this.localPrivacyMaskEnabled = next;
    if (this.isPrivacyBlanked && !wasBlanked) {
      this.paintPureBlack();
    }
    this.syncPrivacyCurtain();
    if (wasBlanked !== this.isPrivacyBlanked) {
      this.options.onPrivacyChange?.(
        this.isPrivacyBlanked,
        this.isPrivacyBlanked ? this.privacyReason : '',
      );
    }
    if (wasPreview !== this.isLockscreenPreviewActive) {
      this.options.onLockscreenPreviewChange?.(this.isLockscreenPreviewActive);
    }
    this.options.onStatsChange?.(this.getStats());
  }

  setDisplayPowerState(dpmsOn: boolean, brightness: number): void {
    this.displayDpmsOn = Boolean(dpmsOn);
    this.displayBrightness = Number.isFinite(brightness) ? Math.max(0, Math.trunc(brightness)) : 0;
    this.syncScreenOffOverlay();
  }

  resetDisplayPowerState(): void {
    this.displayDpmsOn = null;
    this.displayBrightness = null;
    this.yuvVisualReady = false;
    this.hasCanvasStillFrame = false;
    this.fmp4VisualReady = false;
    this.decodedFrames = 0;
    this.fpsSampled = this.bitrateSampled = false;
    this.fpsWindowStart = null;
    this.fpsWindowFrames = 0;
    this.fps = 0;
    this.bitrateKbps = 0;
    this.frameIntervalMs = 0;
    this.decodeRenderMs = NaN;
    this.lastRenderAtMs = null;
    this.inboundRateSamples.length = 0;
    this.syncScreenOffOverlay();
    this.syncLoadingOverlay();
    this.syncHudMetrics();
    this.options.onStatsChange?.(this.getStats());
  }

  setLoadingStage(stage: VideoLoadingStage): void {
    this.loadingStage = stage;
    if (stage === 'connecting') {
      this.decodedFrames = 0;
      this.yuvVisualReady = false;
      this.hasCanvasStillFrame = false;
      this.fmp4VisualReady = false;
    }
    this.syncLoadingOverlay();
  }

  setWakeButtonEnabled(enabled: boolean): void {
    this.screenOffWakeBtn.disabled = !enabled;
  }

  setWakeButtonDemoted(demoted: boolean): void {
    const next = Boolean(demoted);
    if (next === this.wakeButtonDemoted) {
      return;
    }
    this.wakeButtonDemoted = next;
    this.screenOffWakeBtn.classList.toggle('btn-accent', !next);
    this.screenOffWakeBtn.classList.toggle('btn-secondary', next);
  }

  setExpectedResolution(width: number, height: number): void {
    if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
      return;
    }
    const nextW = Math.trunc(width);
    const nextH = Math.trunc(height);
    const changed = nextW !== this.logicalWidth || nextH !== this.logicalHeight;
    this.hasExplicitLogicalResolution = true;
    this.logicalWidth = nextW;
    this.logicalHeight = nextH;
    if (this.decodedFrames === 0) {
      this.frameWidth = nextW;
      this.frameHeight = nextH;
      this.canvasElement.width = nextW;
      this.canvasElement.height = nextH;
      this.canvasElement.style.aspectRatio = `${nextW} / ${nextH}`;
      this.webglCanvasElement.width = nextW;
      this.webglCanvasElement.height = nextH;
      this.webglCanvasElement.style.aspectRatio = `${nextW} / ${nextH}`;
      this.videoElement.style.aspectRatio = `${nextW} / ${nextH}`;
    }
    this.syncHudMetrics();
    if (changed) {
      this.options.onResolutionChange?.(nextW, nextH);
    }
    this.options.onStatsChange?.(this.getStats());
  }

  getStats(): VideoSurfaceStats {
    return {
      mode: this.activeMode,
      width: this.logicalWidth,
      height: this.logicalHeight,
      frameWidth: this.frameWidth,
      frameHeight: this.frameHeight,
      fps: this.fps,
      fpsSampled: this.fpsSampled,
      bitrateSampled: this.bitrateSampled,
      bitrateKbps: this.bitrateKbps,
      frameIntervalMs: this.frameIntervalMs,
      decodeRenderMs: this.decodeRenderMs,
      decodedFrames: this.decodedFrames,
      droppedFrames: this.droppedFrames,
      privacyBlanked: this.isPrivacyBlanked,
      privacyReason: this.privacyReason,
      lockscreenPreviewActive: this.isLockscreenPreviewActive,
    };
  }

  get frameDimensions(): { width: number; height: number } {
    return {
      width: this.frameWidth > 0 ? this.frameWidth : this.logicalWidth,
      height: this.frameHeight > 0 ? this.frameHeight : this.logicalHeight,
    };
  }

  get stageFitDimensions(): { width: number; height: number } {
    return {
      width: this.logicalWidth,
      height: this.logicalHeight,
    };
  }

  async initialize(serverHint?: NegotiatedVideoMode): Promise<NegotiatedVideoMode> {
    const generation = ++this.generation;
    const probe = await probeSupportedCodecs();
    if (this.disposed || generation !== this.generation) return this.activeMode;
    this.offeredCodecs = probe.codecs;
    this.webCodecsHwPreferred = probe.webCodecsHardwarePreferred;
    const selected = negotiateVideoMode(this.offeredCodecs, serverHint);
    this.activateMode(selected);
    return selected;
  }

  setStreamMode(mode: NegotiatedVideoMode, codec?: string): void {
    const cleanCodec = codec?.trim();
    if (mode === 'fmp4-lowlatency') {
      if (cleanCodec) {
        this.preferredMimeType = normalizeMseMimeType(cleanCodec);
      }
      if (!probeMseFmp4H264(this.preferredMimeType)) {
        if (this.activeMode !== 'mjpeg-delta' || !this.decoder) {
          this.activateMode('mjpeg-delta');
        }
        return;
      }
      if (!this.offeredCodecs.includes('mse-fmp4-h264')) {
        this.offeredCodecs = [...this.offeredCodecs, 'mse-fmp4-h264'];
      }
      if (this.activeMode === 'fmp4-lowlatency' && this.decoder instanceof Fmp4VideoDecoder) {
        if (this.preferredMimeType) {
          this.decoder.setMimeType(this.preferredMimeType);
        }
        return;
      }
      this.activateMode('fmp4-lowlatency');
      return;
    }

    if (mode === 'raw-nal') {
      if (cleanCodec) {
        this.preferredWebCodecsCodec = extractRawCodecString(cleanCodec);
      }
      if (this.activeMode === 'raw-nal' && this.decoder instanceof WebCodecsVideoDecoder) {
        if (this.preferredWebCodecsCodec) {
          this.decoder.setCodec(this.preferredWebCodecsCodec);
        }
        return;
      }
      this.activateMode('raw-nal');
      return;
    }

    if (mode === 'yuv420p-webgl') {
      if (!this.offeredCodecs.includes('webgl-yuv420p') && !probeWebGlYuv420p()) {
        if (this.activeMode !== 'mjpeg-delta' || !this.decoder) {
          this.activateMode('mjpeg-delta');
        }
        return;
      }
      if (!this.offeredCodecs.includes('webgl-yuv420p')) {
        this.offeredCodecs = [...this.offeredCodecs, 'webgl-yuv420p'];
      }
      if (this.activeMode === 'yuv420p-webgl' && this.decoder instanceof WebGlYuvVideoDecoder) {
        return;
      }
      this.activateMode('yuv420p-webgl');
      return;
    }

    if (this.activeMode !== 'mjpeg-delta' || !this.decoder) {
      this.activateMode('mjpeg-delta');
    }
  }

  activateMode(mode: NegotiatedVideoMode): void {
    if (this.disposed) return;
    const modeGen = ++this.generation;
    const preserveInFlightStill =
      mode === 'fmp4-lowlatency' &&
      this.canvasStillPending &&
      this.decoder instanceof MjpegVideoDecoder;

    if (preserveInFlightStill) {
      this.disposePendingStillDecoder();
      this.pendingStillDecoder = this.decoder as MjpegVideoDecoder;
      this.decoder = null;
    } else {
      this.disposePendingStillDecoder();
      this.decoder?.dispose();
      this.decoder = null;
    }

    // A completed frame alone carries no decode duration (MSE and WebCodecs).
    this.decodeRenderMs = NaN;
    this.activeMode = mode;
    this.initializedMode = true;
    this.element.dataset['decoderMode'] = mode;

    if (mode === 'raw-nal') {
      this.fmp4VisualReady = false;
      delete this.videoElement.dataset['warmingUp'];
      this.canvasElement.hidden = false;
      this.webglCanvasElement.hidden = true;
      this.videoElement.hidden = true;
      this.hudModeEl.textContent = t('video.modeWebCodecs');
      this.decoder = new WebCodecsVideoDecoder(
        this.canvasElement,
        {
          codec: this.preferredWebCodecsCodec,
          hardwarePreferred: this.webCodecsHwPreferred,
        },
        {
          onFrameRendered: (w: number, h: number, _ptsUs: bigint) => {
            if (this.disposed || modeGen !== this.generation) return;
            this.hasCanvasStillFrame = true;
            this.recordRenderedFrame(w, h);
          },
          onFrameDropped: (delta: number) => {
            if (this.disposed || modeGen !== this.generation) return;
            this.recordDroppedFrames(delta);
          },
          onError: () => {
            if (this.disposed || modeGen !== this.generation) return;
            this.fallbackToNextDecoder();
          },
        },
      );
    } else if (mode === 'fmp4-lowlatency') {
      this.fmp4VisualReady = false;
      this.webglCanvasElement.hidden = true;
      const keepStillCanvasVisible =
        (this.hasCanvasStillFrame || this.canvasStillPending) && !this.isPrivacyBlanked;
      if (keepStillCanvasVisible) {
        this.canvasElement.hidden = false;
        this.videoElement.hidden = true;
        this.videoElement.dataset['warmingUp'] = 'true';
      } else {
        this.canvasElement.hidden = true;
        delete this.videoElement.dataset['warmingUp'];
        this.videoElement.hidden = this.isPrivacyBlanked;
      }
      this.hudModeEl.textContent = t('video.modeMse');
      this.decoder = new Fmp4VideoDecoder(
        this.videoElement,
        this.canvasElement,
        { mimeType: this.preferredMimeType },
        {
          onFirstVisualFrame: () => {
            if (this.disposed || modeGen !== this.generation || this.activeMode !== 'fmp4-lowlatency') {
              return;
            }
            this.fmp4VisualReady = true;
            this.canvasStillPending = false;
            this.disposePendingStillDecoder();
            delete this.videoElement.dataset['warmingUp'];
            if (!this.isPrivacyBlanked) {
              this.videoElement.hidden = false;
              this.canvasElement.hidden = true;
              this.webglCanvasElement.hidden = true;
            }
          },
          onFrameRendered: (w: number, h: number, _ptsUs: bigint) => {
            if (this.disposed || modeGen !== this.generation) return;
            this.recordRenderedFrame(w, h);
          },
          onError: () => {
            if (this.disposed || modeGen !== this.generation) return;
            this.fallbackToNextDecoder();
          },
        },
      );
    } else if (mode === 'yuv420p-webgl') {
      this.fmp4VisualReady = false;
      this.yuvVisualReady = false;
      delete this.videoElement.dataset['warmingUp'];
      const keepStillCanvas = this.hasCanvasStillFrame && !this.isPrivacyBlanked;
      this.canvasElement.hidden = !keepStillCanvas;
      this.videoElement.hidden = true;
      this.webglCanvasElement.hidden = this.isPrivacyBlanked || keepStillCanvas;
      this.hudModeEl.textContent = t('video.modeWebGl');
      this.decoder = new WebGlYuvVideoDecoder(this.webglCanvasElement, {
        onFrameRendered: (w: number, h: number, _ptsUs: bigint) => {
          if (
            this.disposed ||
            modeGen !== this.generation ||
            this.activeMode !== 'yuv420p-webgl' ||
            this.isPrivacyBlanked
          ) {
            return;
          }
          if (!this.yuvVisualReady) {
            this.yuvVisualReady = true;
            this.hasCanvasStillFrame = false;
            this.syncPrivacyCurtain();
          }
          this.recordRenderedFrame(w, h);
        },
        onFrameTiming: (decodeMs: number) => {
          if (!this.disposed && modeGen === this.generation && this.activeMode === 'yuv420p-webgl') {
            this.recordFrameTiming(decodeMs);
          }
        },
        onFrameDropped: (delta: number) => {
          if (this.disposed || modeGen !== this.generation) return;
          this.recordDroppedFrames(delta);
        },
        onError: () => {
          if (this.disposed || modeGen !== this.generation) return;
          this.fallbackToNextDecoder();
        },
      });
    } else {
      this.fmp4VisualReady = false;
      delete this.videoElement.dataset['warmingUp'];
      this.canvasElement.hidden = false;
      this.webglCanvasElement.hidden = true;
      this.videoElement.hidden = true;
      this.hudModeEl.textContent = t('video.modeMjpeg');
      const stillGen = this.pendingStillGen;
      let mjpegRef: MjpegVideoDecoder | null = null;
      const mjpegDecoder = new MjpegVideoDecoder(this.canvasElement, {
        onFrameRendered: (w: number, h: number, _ptsUs: bigint) => {
          if (this.disposed) return;
          if (mjpegRef && this.pendingStillDecoder === mjpegRef) {
            if (stillGen !== this.pendingStillGen) return;
            this.canvasStillPending = false;
            this.disposePendingStillDecoder();
            if (this.isPrivacyBlanked || this.fmp4VisualReady) {
              return;
            }
            this.hasCanvasStillFrame = true;
            this.recordRenderedFrame(w, h);
            return;
          }
          if (modeGen !== this.generation || this.decoder !== mjpegRef || this.isPrivacyBlanked) {
            return;
          }
          this.hasCanvasStillFrame = true;
          this.canvasStillPending = false;
          this.recordRenderedFrame(w, h);
        },
        onFrameTiming: (decodeMs: number) => {
          if (!this.disposed && modeGen === this.generation && this.decoder === mjpegRef) {
            this.recordFrameTiming(decodeMs);
          }
        },
        onFrameDropped: (delta: number) => {
          if (this.disposed || modeGen !== this.generation || this.decoder !== mjpegRef) return;
          this.recordDroppedFrames(delta);
        },
        onError: () => {
          if (this.disposed) return;
          if (mjpegRef && this.pendingStillDecoder === mjpegRef) {
            if (stillGen !== this.pendingStillGen) return;
            this.canvasStillPending = false;
            this.disposePendingStillDecoder();
            return;
          }
          if (modeGen !== this.generation || this.decoder !== mjpegRef) return;
          this.fallbackToNextDecoder();
        },
      });
      mjpegRef = mjpegDecoder;
      this.decoder = mjpegDecoder;
    }

    this.decoder.start();
    this.syncPrivacyCurtain();
    this.options.onModeChange?.(mode);
    this.options.onStatsChange?.(this.getStats());
  }

  handleMuxFrame(frame: MuxFrame): void {
    const isPrivacyFrame = (frame.flags & FLAG_PRIVACY_BLANK) !== 0;
    if (isPrivacyFrame) {
      const wasBlanked = this.isPrivacyBlanked;
      const wasPreview = this.isLockscreenPreviewActive;
      this.framePrivacyBlanked = true;
      this.privacyReason = this.privacyReason || 'FLAG_PRIVACY_BLANK';
      this.paintPureBlack();
      this.curtainTsEl.textContent = formatPrivacyTimestamp(Date.now(), frame.ptsUs);
      this.syncPrivacyCurtain();
      if (!wasBlanked) {
        this.options.onPrivacyChange?.(true, this.privacyReason);
      }
      if (wasPreview !== this.isLockscreenPreviewActive) {
        this.options.onLockscreenPreviewChange?.(this.isLockscreenPreviewActive);
      }
      return;
    }

    if (this.framePrivacyBlanked) {
      const wasBlanked = this.isPrivacyBlanked;
      const wasPreview = this.isLockscreenPreviewActive;
      this.framePrivacyBlanked = false;
      if (!this.controlPrivacyBlanked) {
        this.privacyReason = '';
        this.lastPrivacyState = null;
      }
      this.syncPrivacyCurtain();
      if (wasBlanked !== this.isPrivacyBlanked) {
        this.options.onPrivacyChange?.(
          this.isPrivacyBlanked,
          this.isPrivacyBlanked ? this.privacyReason : '',
        );
      }
      if (wasPreview !== this.isLockscreenPreviewActive) {
        this.options.onLockscreenPreviewChange?.(this.isLockscreenPreviewActive);
      }
    }

    if (this.isPrivacyBlanked) {
      // Privacy mask is active (either control plane + local mask, or 0-byte privacy frame).
      return;
    }

    if (frame.payload.byteLength > 0) {
      const isRawYuv = isYuv420pFrame(frame.payload);
      if (isRawYuv) {
        // Uncompressed localhost I420 frames (~6.9 MB/frame) must never pollute compressed
        // network/USB video bitrate; clear stale client rate samples and rely on server stream_stats.
        if (this.inboundRateSamples.length > 0 || this.bitrateKbps !== 0) {
          this.inboundRateSamples.length = 0;
          this.bitrateSampled = false;
          this.bitrateKbps = 0;
        }
      } else {
        const sampleAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
        this.inboundRateSamples.push({ atMs: sampleAt, bytes: frame.payload.byteLength });
        const cutoff = sampleAt - 2_000;
        while (this.inboundRateSamples.length > 0 && this.inboundRateSamples[0]!.atMs < cutoff) {
          this.inboundRateSamples.shift();
        }
        if (this.inboundRateSamples.length >= 2) {
          const firstAt = this.inboundRateSamples[0]!.atMs;
          const spanMs = sampleAt - firstAt;
          if (spanMs >= 150) {
            const totalBytes = this.inboundRateSamples.reduce((acc, s) => acc + s.bytes, 0);
            this.bitrateSampled = true;
            this.bitrateKbps = Math.round((totalBytes * 8) / spanMs);
          }
        }
      }
      if (sniffImageMimeType(frame.payload) !== null) {
        if (this.activeMode !== 'mjpeg-delta') {
          this.activateMode('mjpeg-delta');
        }
        this.canvasStillPending = true;
      } else if (isRawYuv) {
        if (this.activeMode !== 'yuv420p-webgl') {
          if (!this.offeredCodecs.includes('webgl-yuv420p') && !probeWebGlYuv420p()) {
            return;
          }
          if (!this.offeredCodecs.includes('webgl-yuv420p')) {
            this.offeredCodecs = [...this.offeredCodecs, 'webgl-yuv420p'];
          }
          this.activateMode('yuv420p-webgl');
        }
      } else if (isIsoBmffBox(frame.payload)) {
        if (this.activeMode !== 'fmp4-lowlatency') {
          if (!probeMseFmp4H264(this.preferredMimeType)) {
            return;
          }
          if (!this.offeredCodecs.includes('mse-fmp4-h264')) {
            this.offeredCodecs = [...this.offeredCodecs, 'mse-fmp4-h264'];
          }
          this.activateMode('fmp4-lowlatency');
        }
      } else if (isAnnexBH264(frame.payload)) {
        if (this.activeMode !== 'raw-nal') {
          if (this.offeredCodecs.includes('webcodecs-h264')) {
            this.activateMode('raw-nal');
          } else {
            return;
          }
        }
      }
    }

    if (!this.decoder) {
      this.activateMode(this.activeMode);
    }
    const isKeyframe = (frame.flags & FLAG_KEYFRAME) !== 0;
    this.decoder?.decode(frame.payload, frame.ptsUs, isKeyframe);
  }

  setPrivacyState(state: PrivacyState): void {
    const wasBlanked = this.isPrivacyBlanked;
    const wasPreview = this.isLockscreenPreviewActive;
    this.controlPrivacyBlanked = Boolean(state.blanked);
    if (!state.blanked) {
      this.framePrivacyBlanked = false;
      this.privacyReason = '';
      this.lastPrivacyState = null;
    } else {
      this.lastPrivacyState = { ...state };
      const tags: string[] = [];
      if (state.flag_secure) tags.push('FLAG_SECURE');
      if (state.lockscreen_active) tags.push('LOCKSCREEN');
      if (state.password_input_focused) tags.push('PASSWORD_INPUT');
      const derivedReason = state.reason?.trim() || tags.join(' / ') || 'PRIVACY_BLANK';
      this.privacyReason = derivedReason;
      this.curtainTsEl.textContent = formatPrivacyTimestamp(
        state.updated_at_ms ?? Date.now(),
        state.pts_us,
      );
      if (this.isPrivacyBlanked) {
        this.paintPureBlack();
      }
    }
    this.syncPrivacyCurtain();
    if (wasBlanked !== this.isPrivacyBlanked) {
      this.options.onPrivacyChange?.(
        this.isPrivacyBlanked,
        this.isPrivacyBlanked ? this.privacyReason : '',
      );
    }
    if (wasPreview !== this.isLockscreenPreviewActive) {
      this.options.onLockscreenPreviewChange?.(this.isLockscreenPreviewActive);
    }
    this.options.onStatsChange?.(this.getStats());
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.unsubscribeLocale();
    this.resetStream();
  }

  resetStream(): void {
    ++this.generation;
    ++this.pendingStillGen;
    this.paintPureBlack();
    this.decoder?.dispose();
    this.decoder = null;
    try {
      this.videoElement.removeAttribute('src');
    } catch {
      // Ignore headless DOM cleanup limitations.
    }
    this.initializedMode = false;
    this.activeMode = 'mjpeg-delta';
    this.hasExplicitLogicalResolution = false;
    this.controlPrivacyBlanked = false;
    this.framePrivacyBlanked = false;
    this.privacyReason = '';
    this.lastPrivacyState = null;
    this.droppedFrames = 0;
    this.resetDisplayPowerState();
    this.syncPrivacyCurtain();
  }

  private recordDroppedFrames(delta: number): void {
    if (!Number.isFinite(delta) || delta <= 0) {
      return;
    }
    this.droppedFrames += Math.trunc(delta);
    this.syncHudMetrics();
    this.options.onStatsChange?.(this.getStats());
  }

  private disposePendingStillDecoder(): void {
    if (this.pendingStillDecoder) {
      this.pendingStillDecoder.dispose();
      this.pendingStillDecoder = null;
    }
  }

  private applyLocale(): void {
    this.hudLabelEl.textContent =
      this.options.label ??
      (this.displayId === 0 ? t('video.primaryLabel') : t('video.secondaryLabel'));

    if (!this.initializedMode) {
      this.hudModeEl.textContent = t('video.modeInit');
    } else if (this.activeMode === 'raw-nal') {
      this.hudModeEl.textContent = t('video.modeWebCodecs');
    } else if (this.activeMode === 'fmp4-lowlatency') {
      this.hudModeEl.textContent = t('video.modeMse');
    } else if (this.activeMode === 'yuv420p-webgl') {
      this.hudModeEl.textContent = t('video.modeWebGl');
    } else {
      this.hudModeEl.textContent = t('video.modeMjpeg');
    }

    this.curtainBadgeEl.textContent = t('privacy.badge');
    this.screenOffTitleEl.textContent = t('stage.screenOff.title');
    this.screenOffDescEl.textContent = t('stage.screenOff.desc');
    this.screenOffWakeBtn.textContent = t('stage.screenOff.wakeBtn');
    this.syncLoadingOverlay();
    this.syncPrivacyCurtainCopy();
  }

  private resolvePrivacyGuidance(): { message: string; detail: string } {
    const st = this.lastPrivacyState;
    const rawReason = this.privacyReason.trim();
    const lowerReason = rawReason.toLowerCase();

    let message: string;
    if (st?.lockscreen_active || lowerReason.includes('lockscreen')) {
      message = t('privacy.lockscreen');
    } else if (st?.password_input_focused || lowerReason.includes('password')) {
      message = t('privacy.password');
    } else if (st?.flag_secure || lowerReason.includes('flag_secure')) {
      message = t('privacy.flagSecure');
    } else {
      message = t('privacy.default');
    }

    const detail =
      rawReason && rawReason !== 'PRIVACY_BLANK' && rawReason !== 'FLAG_PRIVACY_BLANK'
        ? rawReason
        : '';
    return { message, detail };
  }

  private syncPrivacyCurtainCopy(): void {
    const { message, detail } = this.resolvePrivacyGuidance();
    this.curtainReasonEl.textContent = message;
    if (detail) {
      this.curtainDetailEl.textContent = detail;
      this.curtainDetailEl.hidden = false;
    } else {
      this.curtainDetailEl.textContent = '';
      this.curtainDetailEl.hidden = true;
    }
  }

  private fallbackToNextDecoder(): void {
    if (this.activeMode === 'raw-nal') {
      if (this.offeredCodecs.includes('mse-fmp4-h264')) {
        this.activateMode('fmp4-lowlatency');
      } else if (this.offeredCodecs.includes('webgl-yuv420p')) {
        this.activateMode('yuv420p-webgl');
      } else {
        this.activateMode('mjpeg-delta');
      }
    } else if (this.activeMode === 'fmp4-lowlatency') {
      if (this.offeredCodecs.includes('webgl-yuv420p')) {
        this.activateMode('yuv420p-webgl');
      } else {
        this.activateMode('mjpeg-delta');
      }
    } else if (this.activeMode === 'yuv420p-webgl') {
      this.activateMode('mjpeg-delta');
    }
  }

  private pauseVideoElementIfActive(): void {
    if (
      this.activeMode !== 'fmp4-lowlatency' &&
      this.videoElement.paused &&
      !this.videoElement.hasAttribute('src')
    ) {
      return;
    }
    try {
      this.videoElement.pause();
    } catch {
      // Ignore headless jsdom pause stub limitations.
    }
  }

  private paintPureBlack(): void {
    this.disposePendingStillDecoder();
    this.hasCanvasStillFrame = false;
    this.canvasStillPending = false;
    this.fmp4VisualReady = false;
    delete this.videoElement.dataset['warmingUp'];
    this.pauseVideoElementIfActive();
    this.videoElement.hidden = true;
    this.webglCanvasElement.hidden = true;
    this.decoder?.clearCanvasToBlack();
    const ctx = this.canvasElement.getContext('2d');
    if (ctx && typeof ctx.fillRect === 'function') {
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, this.canvasElement.width || 1, this.canvasElement.height || 1);
    }
  }

  private syncPrivacyCurtain(): void {
    const blanked = this.isPrivacyBlanked;
    this.element.dataset['privacyBlanked'] = blanked ? 'true' : 'false';
    this.element.dataset['lockscreenPreview'] = this.isLockscreenPreviewActive ? 'true' : 'false';
    this.curtainElement.hidden = !blanked;
    if (blanked) {
      this.syncPrivacyCurtainCopy();
      if (!this.curtainTsEl.textContent) {
        this.curtainTsEl.textContent = formatPrivacyTimestamp(Date.now());
      }
      delete this.videoElement.dataset['warmingUp'];
      this.pauseVideoElementIfActive();
      this.videoElement.hidden = true;
      this.webglCanvasElement.hidden = true;
    } else if (this.activeMode === 'yuv420p-webgl') {
      delete this.videoElement.dataset['warmingUp'];
      this.videoElement.hidden = true;
      const keepStillCanvas = !this.yuvVisualReady && this.hasCanvasStillFrame;
      this.canvasElement.hidden = !keepStillCanvas;
      this.webglCanvasElement.hidden = keepStillCanvas;
    } else if (this.activeMode === 'fmp4-lowlatency') {
      this.webglCanvasElement.hidden = true;
      const keepStillCanvasVisible =
        !this.fmp4VisualReady && (this.hasCanvasStillFrame || this.canvasStillPending);
      if (keepStillCanvasVisible) {
        this.videoElement.dataset['warmingUp'] = 'true';
        this.videoElement.hidden = true;
        this.canvasElement.hidden = false;
      } else {
        delete this.videoElement.dataset['warmingUp'];
        this.videoElement.hidden = false;
        this.canvasElement.hidden = true;
        if (this.videoElement.paused && this.videoElement.readyState >= 2) {
          const playPromise = this.videoElement.play?.();
          if (playPromise && typeof playPromise.catch === 'function') {
            void playPromise.catch(() => {
              // Ignore autoplay restriction errors.
            });
          }
        }
      }
    } else {
      delete this.videoElement.dataset['warmingUp'];
      this.videoElement.hidden = true;
      this.webglCanvasElement.hidden = true;
      this.canvasElement.hidden = false;
    }
    this.syncScreenOffOverlay();
  }

  private syncScreenOffOverlay(): void {
    const isScreenOff = this.displayDpmsOn === false && this.displayBrightness === 0;
    const showOverlay = isScreenOff && !this.isPrivacyBlanked;
    const changed = showOverlay !== this.screenOffVisible;
    this.screenOffVisible = showOverlay;
    this.screenOffOverlayElement.hidden = !showOverlay;
    this.element.dataset['screenOff'] = showOverlay ? 'true' : 'false';
    this.syncLoadingOverlay();
    if (changed) {
      this.options.onScreenOffChange?.(showOverlay);
    }
  }

  private syncLoadingOverlay(): void {
    const isScreenOff = this.displayDpmsOn === false && this.displayBrightness === 0;
    const visible =
      this.loadingStage !== 'ready' &&
      this.decodedFrames === 0 &&
      !this.hasCanvasStillFrame &&
      !this.isPrivacyBlanked &&
      !isScreenOff;
    this.loadingOverlayElement.hidden = !visible;
    this.element.dataset['loadingStage'] = visible ? this.loadingStage : 'ready';
    if (!visible) {
      return;
    }
    this.loadingTitleEl.textContent =
      this.loadingStage === 'connecting'
        ? t('video.loadingConnecting')
        : this.loadingStage === 'starting-agent'
          ? t('video.loadingStartingAgent')
          : t('video.loadingWaitingKeyframe');
    this.loadingDetailEl.textContent = t('video.loadingDetail');
  }

  private syncHudMetrics(): void {
    const roundedFps = Math.round(this.fps);
    this.hudMetricsEl.textContent =
      roundedFps > 0
        ? `${this.logicalWidth}x${this.logicalHeight} | ${roundedFps} fps`
        : `${this.logicalWidth}x${this.logicalHeight}`;
  }

  private recordFrameTiming(decodeRenderMs: number): void {
    if (!Number.isFinite(decodeRenderMs) || decodeRenderMs < 0) {
      return;
    }
    this.decodeRenderMs =
      Number.isFinite(this.decodeRenderMs)
        ? Math.round((this.decodeRenderMs * 0.7 + decodeRenderMs * 0.3) * 100) / 100
        : Math.round(decodeRenderMs * 100) / 100;
    this.options.onStatsChange?.(this.getStats());
  }

  private recordRenderedFrame(width: number, height: number): void {
    this.decodedFrames += 1;
    if (this.loadingStage !== 'ready') {
      this.loadingStage = 'ready';
    }
    this.syncLoadingOverlay();
    const renderAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
    if (this.lastRenderAtMs !== null) {
      const gap = renderAt - this.lastRenderAtMs;
      if (gap >= 2 && gap <= 2500) {
        this.frameIntervalMs =
          this.frameIntervalMs > 0
            ? Math.round((this.frameIntervalMs * 0.7 + gap * 0.3) * 10) / 10
            : Math.round(gap * 10) / 10;
      }
    }
    this.lastRenderAtMs = renderAt;
    if (width > 0 && height > 0) {
      const prevFrameW = this.frameWidth;
      const prevFrameH = this.frameHeight;
      this.frameWidth = width;
      this.frameHeight = height;
      this.canvasElement.style.aspectRatio = `${width} / ${height}`;
      this.webglCanvasElement.style.aspectRatio = `${width} / ${height}`;
      this.videoElement.style.aspectRatio = `${width} / ${height}`;

      const prevLogicalW = this.logicalWidth;
      const prevLogicalH = this.logicalHeight;
      if (!this.hasExplicitLogicalResolution) {
        this.logicalWidth = width;
        this.logicalHeight = height;
      } else {
        const frameMax = Math.max(width, height);
        const frameMin = Math.min(width, height);
        const logicalMax = Math.max(this.logicalWidth, this.logicalHeight);
        const logicalMin = Math.min(this.logicalWidth, this.logicalHeight);
        if (frameMax > logicalMax && frameMin > logicalMin) {
          // Accept genuine higher physical frame resolution over smaller fallback defaults.
          this.logicalWidth = width;
          this.logicalHeight = height;
        } else if (
          width !== height &&
          this.logicalWidth !== this.logicalHeight &&
          (width > height) !== (this.logicalWidth > this.logicalHeight)
        ) {
          // Preserve full logical touch coordinates while mirroring orientation flips.
          const swappedW = this.logicalHeight;
          const swappedH = this.logicalWidth;
          this.logicalWidth = swappedW;
          this.logicalHeight = swappedH;
        }
      }

      if (
        this.logicalWidth !== prevLogicalW ||
        this.logicalHeight !== prevLogicalH ||
        width !== prevFrameW ||
        height !== prevFrameH
      ) {
        this.options.onResolutionChange?.(this.logicalWidth, this.logicalHeight);
      }
    }

    const now = performance.now();
    if (this.fpsWindowStart === null) {
      this.fpsWindowStart = now;
      this.fpsWindowFrames = 0;
    } else {
      this.fpsWindowFrames += 1;
      const elapsed = now - this.fpsWindowStart;
      if (elapsed >= 500) {
        this.fpsSampled = true;
        this.fps = Math.round(((this.fpsWindowFrames * 1000) / elapsed) * 10) / 10;
        this.fpsWindowStart = now;
        this.fpsWindowFrames = 0;
        this.options.onFpsChange?.(this.fps);
      }
    }
    this.syncHudMetrics();
    this.options.onStatsChange?.(this.getStats());
  }
}
