// Real-time hardware telemetry readout (Battery, USB-PD, Thermal, FPS, Display/Backlight, Dropped)
// with full reactive i18n and dark/light theme-aware sparkline rendering.

import type {
  PhysicalDisplayHealthSnapshot,
  TelemetrySnapshot,
  VideoStreamStats,
} from '../api/client';
import { onLocaleChange, t, type TranslationKey } from '../i18n';
import { getTheme, onThemeChange } from '../theme';

const SPARKLINE_POINTS = 60;

export interface TelemetryPanelOptions {
  onFilterPhysicalHealthLogs?: () => void;
}

interface MetricCardRefs {
  labelEl: HTMLDivElement;
  valueEl: HTMLDivElement;
  subEl: HTMLDivElement;
}

export class TelemetryPanel {
  readonly element: HTMLElement;

  private readonly titleEl: HTMLHeadingElement;
  private readonly physicalHealthBtn: HTMLButtonElement;
  private readonly physicalHealthPopoverEl: HTMLDivElement;
  private readonly batteryCard: MetricCardRefs;
  private readonly pdCard: MetricCardRefs;
  private readonly thermalCard: MetricCardRefs;
  private readonly fpsCard: MetricCardRefs;
  private readonly displayCard: MetricCardRefs;
  private readonly droppedCard: MetricCardRefs;
  private readonly streamBarEl: HTMLDivElement;
  private readonly sparkLabelEl: HTMLDivElement;
  private readonly sparkCanvas: HTMLCanvasElement;
  private readonly options: TelemetryPanelOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly unsubscribeTheme: () => void;

  private fpsHistory: number[] = [];
  private latest: TelemetrySnapshot | null = null;
  private clientPrimaryFps = 0;
  private clientSecondaryFps = 0;
  private clientDroppedFrames = 0;
  private clientBitrateKbps = 0;
  private clientFrameIntervalMs = 0;
  private clientDecodeRenderMs = 0;
  private serverStreamStats: VideoStreamStats | null = null;
  private physicalHealth: PhysicalDisplayHealthSnapshot | null = null;
  private physicalPopoverOpen = false;
  private secondarySupported = false;

  constructor(options: TelemetryPanelOptions = {}) {
    this.options = options;
    this.element = document.createElement('section');
    this.element.className = 'telemetry-panel';

    const header = document.createElement('div');
    header.className = 'panel-header';
    this.titleEl = document.createElement('h2');
    this.titleEl.className = 'panel-title';

    this.physicalHealthBtn = document.createElement('button');
    this.physicalHealthBtn.type = 'button';
    this.physicalHealthBtn.className = 'physical-health-pill';
    this.physicalHealthBtn.dataset['action'] = 'telemetry-physical-health';
    this.physicalHealthBtn.setAttribute('aria-expanded', 'false');
    this.physicalHealthBtn.addEventListener('click', () => {
      this.physicalPopoverOpen = !this.physicalPopoverOpen;
      this.renderPhysicalHealth();
    });

    header.append(this.titleEl, this.physicalHealthBtn);

    this.physicalHealthPopoverEl = document.createElement('div');
    this.physicalHealthPopoverEl.className = 'physical-health-popover';
    this.physicalHealthPopoverEl.hidden = true;

    const grid = document.createElement('div');
    grid.className = 'telemetry-grid';

    this.batteryCard = this.createCard(grid, '--%', '-- mV | -- mA');
    this.pdCard = this.createCard(grid, '-- W', '-- V / -- A');
    this.thermalCard = this.createCard(grid, '--.- °C', '');
    this.fpsCard = this.createCard(grid, '--.- fps', '');
    this.displayCard = this.createCard(grid, '', '');
    this.droppedCard = this.createCard(grid, '0', '');

    this.streamBarEl = document.createElement('div');
    this.streamBarEl.className = 'telemetry-stream-bar';

    const sparkWrap = document.createElement('div');
    sparkWrap.className = 'telemetry-spark-wrap';
    this.sparkLabelEl = document.createElement('div');
    this.sparkLabelEl.className = 'spark-label';

    this.sparkCanvas = document.createElement('canvas');
    this.sparkCanvas.className = 'telemetry-sparkline';
    this.sparkCanvas.width = 280;
    this.sparkCanvas.height = 44;
    sparkWrap.append(this.sparkLabelEl, this.sparkCanvas);

    this.element.append(header, this.physicalHealthPopoverEl, grid, this.streamBarEl, sparkWrap);

    this.applyLocale();
    this.drawSparkline();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
    this.unsubscribeTheme = onThemeChange(() => {
      this.drawSparkline();
    });
  }

  getSnapshot(): TelemetrySnapshot | null {
    return this.latest;
  }

  setSecondarySupported(supported: boolean): void {
    const next = Boolean(supported);
    if (next === this.secondarySupported) {
      return;
    }
    this.secondarySupported = next;
    if (this.latest) {
      this.renderSnapshot(this.latest);
    } else {
      this.applyLocale();
    }
  }

  update(snapshot: TelemetrySnapshot): void {
    this.latest = snapshot;
    this.renderSnapshot(snapshot);

    const serverFps1 = snapshot.fps_x10_primary / 10;
    const effectiveFps1 = serverFps1 > 0 ? serverFps1 : this.clientPrimaryFps;
    this.pushFpsSample(effectiveFps1);
  }

  updateClientFps(displayId: 0 | 1, fps: number): void {
    if (!Number.isFinite(fps) || fps < 0) {
      return;
    }
    const normalized = Math.round(fps * 10) / 10;
    if (displayId === 0) {
      this.clientPrimaryFps = normalized;
    } else {
      this.clientSecondaryFps = normalized;
    }

    this.renderFpsCard();

    const serverFps1 = this.latest ? this.latest.fps_x10_primary / 10 : 0;
    if (displayId === 0 && serverFps1 === 0) {
      this.pushFpsSample(this.clientPrimaryFps);
    }
  }

  setClientRenderStats(stats: {
    renderFps?: number;
    clientDroppedFrames: number;
    bitrateKbps?: number;
    frameIntervalMs?: number;
    decodeRenderMs?: number;
  }): void {
    const nextDrops =
      Number.isFinite(stats.clientDroppedFrames) && stats.clientDroppedFrames >= 0
        ? Math.trunc(stats.clientDroppedFrames)
        : 0;
    const dropsChanged = nextDrops !== this.clientDroppedFrames;
    this.clientDroppedFrames = nextDrops;
    if (typeof stats.bitrateKbps === 'number' && Number.isFinite(stats.bitrateKbps) && stats.bitrateKbps >= 0) {
      this.clientBitrateKbps = stats.bitrateKbps;
    }
    if (
      typeof stats.frameIntervalMs === 'number' &&
      Number.isFinite(stats.frameIntervalMs) &&
      stats.frameIntervalMs >= 0
    ) {
      this.clientFrameIntervalMs = stats.frameIntervalMs;
    }
    if (
      typeof stats.decodeRenderMs === 'number' &&
      Number.isFinite(stats.decodeRenderMs) &&
      stats.decodeRenderMs >= 0
    ) {
      this.clientDecodeRenderMs = stats.decodeRenderMs;
    }
    if (
      typeof stats.renderFps === 'number' &&
      Number.isFinite(stats.renderFps) &&
      stats.renderFps >= 0
    ) {
      this.clientPrimaryFps = Math.round(stats.renderFps * 10) / 10;
      this.renderFpsCard();
    }
    if (dropsChanged) {
      this.renderDroppedCard();
    }
    this.renderStreamStatsBar();
  }

  setServerStreamStats(stats?: VideoStreamStats | null): void {
    this.serverStreamStats = stats ?? null;
    this.renderStreamStatsBar();
  }

  setPhysicalDisplayHealth(health?: PhysicalDisplayHealthSnapshot | null): void {
    this.physicalHealth = health ?? null;
    this.renderPhysicalHealth();
  }

  clearSnapshot(): void {
    this.latest = null;
    this.batteryCard.valueEl.textContent = '--%';
    this.pdCard.valueEl.textContent = '-- W';
    this.thermalCard.valueEl.textContent = '--.- °C';
    this.clientDroppedFrames = 0;
    this.clientBitrateKbps = 0;
    this.clientFrameIntervalMs = 0;
    this.clientDecodeRenderMs = 0;
    this.serverStreamStats = null;
    this.physicalHealth = null;
    this.physicalPopoverOpen = false;
    this.droppedCard.valueEl.textContent = '0';
    this.resetClientFps();
    this.applyLocale();
  }

  resetClientFps(): void {
    this.clientPrimaryFps = 0;
    this.clientSecondaryFps = 0;
    this.clientDroppedFrames = 0;
    this.clientBitrateKbps = 0;
    this.clientFrameIntervalMs = 0;
    this.clientDecodeRenderMs = 0;
    this.fpsHistory = [];
    if (this.latest) {
      this.renderSnapshot(this.latest);
    } else {
      this.renderFpsCard();
      this.renderDroppedCard();
      this.renderStreamStatsBar();
    }
    this.drawSparkline();
  }

  getFpsHistory(): readonly number[] {
    return this.fpsHistory;
  }

  dispose(): void {
    this.unsubscribeLocale();
    this.unsubscribeTheme();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('telemetry.ariaLabel'));
    this.titleEl.textContent = t('telemetry.title');
    this.batteryCard.labelEl.textContent = t('telemetry.battery');
    this.pdCard.labelEl.textContent = t('telemetry.usbPd');
    this.thermalCard.labelEl.textContent = t('telemetry.thermal');
    this.fpsCard.labelEl.textContent = t('telemetry.fps');
    this.displayCard.labelEl.textContent = t('telemetry.display');
    this.droppedCard.labelEl.textContent = t('telemetry.dropped');
    this.sparkLabelEl.textContent = t('telemetry.sparkLabel');

    if (this.latest) {
      this.renderSnapshot(this.latest);
    } else {
      this.batteryCard.subEl.textContent = t('telemetry.batteryInitSub');
      this.pdCard.subEl.textContent = t('telemetry.usbPdInitSub');
      this.thermalCard.subEl.textContent = t('telemetry.thermalInitSub');
      this.renderFpsCard();
      this.displayCard.valueEl.textContent = this.secondarySupported
        ? t('telemetry.displayInitVal')
        : t('telemetry.displayOff');
      this.displayCard.subEl.textContent = t('telemetry.displayInitSub');
      this.renderDroppedCard();
    }
    this.renderStreamStatsBar();
    this.renderPhysicalHealth();
  }

  private renderDroppedCard(): void {
    const serverDrops = this.latest?.dropped_frames_total ?? 0;
    const totalDrops = serverDrops + this.clientDroppedFrames;
    this.droppedCard.valueEl.textContent = String(totalDrops);
    this.droppedCard.valueEl.dataset['hot'] = totalDrops > 0 ? 'true' : 'false';
    if (!this.latest && totalDrops === 0) {
      this.droppedCard.subEl.textContent = t('telemetry.droppedInitSub');
    } else {
      this.droppedCard.subEl.textContent = t('telemetry.droppedSplit', {
        device: serverDrops,
        desktop: this.clientDroppedFrames,
      });
    }
  }

  private renderStreamStatsBar(): void {
    const kbps =
      this.clientBitrateKbps > 0
        ? this.clientBitrateKbps
        : (this.serverStreamStats?.inbound_bitrate_kbps ?? 0);
    const bitrateText =
      kbps >= 1000
        ? `${(kbps / 1000).toFixed(2)} Mbps`
        : kbps > 0
          ? `${kbps} kbps`
          : '--';
    const intervalMs =
      this.clientFrameIntervalMs > 0
        ? this.clientFrameIntervalMs
        : this.serverStreamStats && this.serverStreamStats.frame_interval_ms_x10 > 0
          ? this.serverStreamStats.frame_interval_ms_x10 / 10
          : 0;
    const intervalText = intervalMs > 0 ? `${intervalMs.toFixed(1)} ms` : '--';
    const decodeText = this.clientDecodeRenderMs > 0 ? `${this.clientDecodeRenderMs.toFixed(2)} ms` : '--';
    this.streamBarEl.textContent = `${t('telemetry.streamBitrate')}: ${bitrateText} | ${t('telemetry.streamInterval')}: ${intervalText} | ${t('telemetry.streamDecode')}: ${decodeText}`;
  }

  private renderPhysicalHealth(): void {
    const h = this.physicalHealth;
    const status = h?.status ?? 'unverified';
    const layerKey = (`physicalHealth.layer.${h?.suspected_layer ?? 'none'}` as TranslationKey);
    const layerText = t(layerKey);
    this.physicalHealthBtn.dataset['healthStatus'] = status;
    this.physicalHealthBtn.dataset['stallDetected'] = h?.stall_detected ? 'true' : 'false';
    this.physicalHealthBtn.setAttribute('aria-expanded', String(this.physicalPopoverOpen));
    this.physicalHealthBtn.textContent =
      status === 'physical_display_stall'
        ? t('physicalHealth.stall', { layer: layerText })
        : status === 'degraded'
          ? t('physicalHealth.degraded')
          : status === 'healthy'
            ? t('physicalHealth.healthy')
            : t('physicalHealth.unverified');
    const summaryReason =
      h?.reasons && h.reasons.length > 0
        ? h.reasons.join('; ')
        : status === 'healthy'
          ? t('physicalHealth.healthyHint')
          : t('physicalHealth.unverifiedHint');
    this.physicalHealthBtn.title = summaryReason;

    this.physicalHealthPopoverEl.hidden = !this.physicalPopoverOpen;
    if (!this.physicalPopoverOpen) {
      return;
    }
    const head = document.createElement('div');
    head.className = 'physical-health-popover-head';
    const title = document.createElement('span');
    title.textContent = t('physicalHealth.popoverTitle');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-xs';
    closeBtn.textContent = 'x';
    closeBtn.addEventListener('click', () => {
      this.physicalPopoverOpen = false;
      this.renderPhysicalHealth();
    });
    head.append(title, closeBtn);

    const meta = document.createElement('div');
    meta.className = 'physical-health-meta';
    meta.textContent = `${t('physicalHealth.layerLabel', { layer: layerText })} | ${t('physicalHealth.counters', {
      dpu: h?.dpu_error_count ?? 0,
      restart: h?.dpu_restart_count ?? 0,
      ulps: h?.dsi_ulps_error_count ?? 0,
      jank: h?.rs_jank_burst_count ?? 0,
      fence: (h?.vsync_error_count ?? 0) + (h?.fence_error_count ?? 0),
    })}`;

    const reasonsList = document.createElement('ul');
    reasonsList.className = 'physical-health-reasons';
    for (const r of h?.reasons && h.reasons.length > 0 ? h.reasons : [summaryReason]) {
      const li = document.createElement('li');
      li.textContent = r;
      reasonsList.appendChild(li);
    }

    const evBox = document.createElement('div');
    evBox.className = 'physical-health-evidence-list';
    evBox.textContent =
      h?.recent_evidence && h.recent_evidence.length > 0
        ? h.recent_evidence.join('\n')
        : t('physicalHealth.noEvidence');

    const filterBtn = document.createElement('button');
    filterBtn.type = 'button';
    filterBtn.className = 'btn btn-ghost btn-xs';
    filterBtn.dataset['action'] = 'filter-physical-health-logs';
    filterBtn.textContent = t('physicalHealth.filterLogsBtn');
    filterBtn.addEventListener('click', () => {
      this.options.onFilterPhysicalHealthLogs?.();
    });

    this.physicalHealthPopoverEl.replaceChildren(head, meta, reasonsList, evBox, filterBtn);
  }

  private renderFpsCard(): void {
    const serverFps1 = this.latest ? this.latest.fps_x10_primary / 10 : 0;
    const serverFps2 = this.latest ? this.latest.fps_x10_secondary / 10 : 0;
    const effectiveFps1 = serverFps1 > 0 ? serverFps1 : this.clientPrimaryFps;
    const fps2 = serverFps2 > 0 ? serverFps2 : this.clientSecondaryFps;
    const isSingleScreen = !this.secondarySupported && fps2 === 0;

    if (isSingleScreen) {
      if (!this.latest && this.clientPrimaryFps === 0) {
        this.fpsCard.valueEl.textContent = '--.- fps';
        this.fpsCard.subEl.textContent = t('telemetry.fpsDesktopInitSub');
      } else {
        this.fpsCard.valueEl.textContent = t('telemetry.fpsDeviceVal', {
          fps: effectiveFps1.toFixed(1),
        });
        this.fpsCard.subEl.textContent = t('telemetry.fpsDesktopSub', {
          fps: this.clientPrimaryFps.toFixed(1),
        });
      }
      return;
    }

    if (!this.latest && this.clientPrimaryFps === 0 && this.clientSecondaryFps === 0) {
      this.fpsCard.valueEl.textContent = '--.- fps';
      this.fpsCard.subEl.textContent = t('telemetry.fpsInitSub');
      return;
    }
    this.fpsCard.valueEl.textContent = `${effectiveFps1.toFixed(1)} fps`;
    this.fpsCard.subEl.textContent = t('telemetry.fpsSub', { fps: fps2.toFixed(1) });
  }

  private renderSnapshot(snapshot: TelemetrySnapshot): void {
    const currentMa = snapshot.current_ua / 1000;
    const chargeSign = currentMa >= 0 ? '+' : '';
    this.batteryCard.valueEl.textContent = `${snapshot.soc_pct}%`;
    this.batteryCard.subEl.textContent = `${snapshot.battery_mv} mV | ${chargeSign}${currentMa.toFixed(0)} mA`;

    const pdV = snapshot.pd_mv / 1000;
    const pdA = snapshot.pd_ma / 1000;
    const pdW = pdV * pdA;
    this.pdCard.valueEl.textContent = `${pdW.toFixed(1)} W`;
    this.pdCard.subEl.textContent = `${pdV.toFixed(2)} V / ${pdA.toFixed(2)} A`;

    const tempC = snapshot.temp_decidegc / 10;
    this.thermalCard.valueEl.textContent = `${tempC.toFixed(1)} °C`;
    this.thermalCard.valueEl.dataset['hot'] = tempC >= 43 ? 'true' : 'false';
    this.thermalCard.subEl.textContent =
      tempC >= 43 ? t('telemetry.thermalHot') : t('telemetry.thermalNormal');

    this.renderFpsCard();

    const briPct = Math.round((snapshot.brightness_primary / 4095) * 100);
    const showSingleDisplay = !this.secondarySupported && !snapshot.secondary_dpms_on;
    if (showSingleDisplay) {
      if (!snapshot.primary_dpms_on) {
        this.displayCard.valueEl.textContent = t('telemetry.displayOff');
      } else if (snapshot.brightness_primary > 0 && briPct <= 5) {
        this.displayCard.valueEl.textContent = t('telemetry.displayDimStandby', { pct: briPct });
      } else {
        this.displayCard.valueEl.textContent = t('telemetry.displayOn');
      }
    } else {
      this.displayCard.valueEl.textContent = t('telemetry.displayDpms', {
        p: snapshot.primary_dpms_on ? t('telemetry.dpmsOn') : t('telemetry.dpmsOff'),
        s: snapshot.secondary_dpms_on ? t('telemetry.dpmsOn') : t('telemetry.dpmsOff'),
      });
    }
    this.displayCard.subEl.textContent = t('telemetry.displayBri', {
      bri: snapshot.brightness_primary,
      pct: briPct,
    });

    this.renderDroppedCard();
  }

  private pushFpsSample(fps: number): void {
    this.fpsHistory.push(fps);
    if (this.fpsHistory.length > SPARKLINE_POINTS) {
      this.fpsHistory.shift();
    }
    this.drawSparkline();
  }

  private createCard(
    parent: HTMLElement,
    initialValue: string,
    initialSub: string,
  ): MetricCardRefs {
    const card = document.createElement('div');
    card.className = 'telemetry-card';

    const labelEl = document.createElement('div');
    labelEl.className = 'telemetry-label';

    const valueEl = document.createElement('div');
    valueEl.className = 'telemetry-value';
    valueEl.textContent = initialValue;

    const subEl = document.createElement('div');
    subEl.className = 'telemetry-sub';
    subEl.textContent = initialSub;

    card.append(labelEl, valueEl, subEl);
    parent.appendChild(card);
    return { labelEl, valueEl, subEl };
  }

  private drawSparkline(): void {
    const ctx = this.sparkCanvas.getContext('2d');
    if (!ctx) {
      return;
    }
    const w = this.sparkCanvas.width;
    const h = this.sparkCanvas.height;
    const isLight = getTheme() === 'light';

    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = isLight ? '#f5f5f7' : '#161618';
    ctx.fillRect(0, 0, w, h);

    // Subtle horizontal reference guides at 50% height.
    ctx.strokeStyle = isLight ? 'rgba(0, 0, 0, 0.06)' : 'rgba(255, 255, 255, 0.06)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, Math.round(h * 0.5) + 0.5);
    ctx.lineTo(w, Math.round(h * 0.5) + 0.5);
    ctx.stroke();

    if (this.fpsHistory.length < 2) {
      return;
    }

    const maxVal = Math.max(60, ...this.fpsHistory);
    const padTop = 6;
    const padBottom = 5;
    const usableH = Math.max(4, h - padTop - padBottom);
    const stepX = w / (SPARKLINE_POINTS - 1);
    const points = this.fpsHistory.map((val, idx) => ({
      x: idx * stepX,
      y: padTop + (1 - Math.min(val, maxVal) / maxVal) * usableH,
    }));

    const strokeSmoothPath = () => {
      const first = points[0]!;
      ctx.moveTo(first.x, first.y);
      if (points.length === 2 || typeof ctx.quadraticCurveTo !== 'function') {
        for (let i = 1; i < points.length; i += 1) {
          const pt = points[i]!;
          ctx.lineTo(pt.x, pt.y);
        }
        return;
      }
      for (let i = 1; i < points.length - 1; i += 1) {
        const curr = points[i]!;
        const next = points[i + 1]!;
        const midX = (curr.x + next.x) * 0.5;
        const midY = (curr.y + next.y) * 0.5;
        ctx.quadraticCurveTo(curr.x, curr.y, midX, midY);
      }
      const last = points[points.length - 1]!;
      ctx.lineTo(last.x, last.y);
    };

    // Soft Apple Blue vertical area gradient fill beneath the curve.
    if (
      typeof ctx.createLinearGradient === 'function' &&
      typeof ctx.closePath === 'function' &&
      typeof ctx.fill === 'function'
    ) {
      const grad = ctx.createLinearGradient(0, padTop, 0, h);
      if (isLight) {
        grad.addColorStop(0, 'rgba(0, 122, 255, 0.26)');
        grad.addColorStop(1, 'rgba(0, 122, 255, 0.0)');
      } else {
        grad.addColorStop(0, 'rgba(10, 132, 255, 0.34)');
        grad.addColorStop(1, 'rgba(10, 132, 255, 0.0)');
      }
      const first = points[0]!;
      const last = points[points.length - 1]!;
      ctx.beginPath();
      strokeSmoothPath();
      ctx.lineTo(last.x, h);
      ctx.lineTo(first.x, h);
      ctx.closePath();
      ctx.fillStyle = grad as unknown as string;
      ctx.fill();
    }

    // Crisp Apple System Blue trend stroke.
    ctx.strokeStyle = isLight ? '#007aff' : '#0a84ff';
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    strokeSmoothPath();
    ctx.stroke();

    // Subtle glowing anchor dot on the latest FPS sample.
    if (typeof ctx.arc === 'function' && typeof ctx.fill === 'function') {
      const latest = points[points.length - 1]!;
      ctx.beginPath();
      ctx.arc(latest.x, latest.y, 2.4, 0, Math.PI * 2);
      ctx.fillStyle = isLight ? '#007aff' : '#5ac8fa';
      ctx.fill();
    }
  }
}
