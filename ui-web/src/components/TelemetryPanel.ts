// UnioDeck 2.0 Refined Inspector Telemetry View:
// Top 2.5:1 HiDPI real-time FPS waveform + Apple Inset Grouped metric rows (Power/Thermal + Display/Stream)
// Prioritizes server compressed stream_stats bitrate over client rate estimates.

import type {
  PhysicalDisplayHealthSnapshot,
  TelemetrySnapshot,
  VideoStreamStats,
} from '../api/client';
import { missing, streamMetrics } from './streamMetrics';
import { formatLocalTime, onLocaleChange, t, type TranslationKey } from '../i18n';
import { getTheme, onThemeChange } from '../theme';
import { createIcon, setButtonIconLabel } from './icons';

const SPARKLINE_POINTS = 60;

export interface TelemetryPanelOptions {
  onFilterPhysicalHealthLogs?: () => void;
}

interface MetricRowRefs {
  labelEl: HTMLDivElement;
  valueEl: HTMLDivElement;
  subEl: HTMLDivElement;
}

export class TelemetryPanel {
  readonly element: HTMLElement;

  private readonly titleEl: HTMLHeadingElement;
  private readonly physicalHealthBtn: HTMLButtonElement;
  private readonly physicalHealthPopoverEl: HTMLDivElement;
  private readonly sparkLabelEl: HTMLDivElement;
  private readonly sparkPeakEl: HTMLSpanElement;
  private readonly sparkNowEl: HTMLSpanElement;
  private readonly sparkCanvas: HTMLCanvasElement;
  private readonly powerGroupTitleEl: HTMLDivElement;
  private readonly displayGroupTitleEl: HTMLDivElement;
  private readonly batteryCard: MetricRowRefs;
  private readonly pdCard: MetricRowRefs;
  private readonly thermalCard: MetricRowRefs;
  private readonly fpsCard: MetricRowRefs;
  private readonly displayCard: MetricRowRefs;
  private readonly droppedCard: MetricRowRefs;
  private readonly streamBarEl: HTMLDivElement;
  private readonly streamBitrateK: HTMLSpanElement;
  private readonly streamBitrateV: HTMLSpanElement;
  private readonly streamIntervalK: HTMLSpanElement;
  private readonly streamIntervalV: HTMLSpanElement;
  private readonly streamDecodeK: HTMLSpanElement;
  private readonly streamDecodeV: HTMLSpanElement;
  private readonly options: TelemetryPanelOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly unsubscribeTheme: () => void;

  private fpsHistory: number[] = [];
  private sampleTimes: number[] = [];
  private readonly sparkAxis = document.createElement('div');
  private latest: TelemetrySnapshot | null = null;
  private clientPrimaryFps = NaN;
  private clientSecondaryFps = NaN;
  private clientDroppedFrames = 0;
  private clientBitrateKbps = NaN;
  private clientFrameIntervalMs = NaN;
  private clientDecodeRenderMs = NaN;
  private serverStreamStats: VideoStreamStats | null = null;
  private physicalHealth: PhysicalDisplayHealthSnapshot | null = null;
  private physicalPopoverOpen = false;
  private secondarySupported = false;

  constructor(options: TelemetryPanelOptions = {}) {
    this.options = options;
    this.element = document.createElement('section');
    this.element.className = 'telemetry-panel';

    // Compact header (hidden duplicate title/L1 pill inside 2.0 shell; preserved for standalone unit tests)
    const header = document.createElement('div');
    header.className = 'panel-header telemetry-standalone-header';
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

    // Hero 2.5:1 HiDPI Real-time FPS Waveform Card
    const sparkWrap = document.createElement('div');
    sparkWrap.className = 'telemetry-spark-wrap';

    const sparkHead = document.createElement('div');
    sparkHead.className = 'spark-header-row';

    this.sparkLabelEl = document.createElement('div');
    this.sparkLabelEl.className = 'spark-label';

    const sparkMeta = document.createElement('div');
    sparkMeta.className = 'spark-meta-nums';
    this.sparkNowEl = document.createElement('span');
    this.sparkNowEl.className = 'spark-now-val';
    this.sparkNowEl.textContent = '-- fps';
    this.sparkPeakEl = document.createElement('span');
    this.sparkPeakEl.className = 'spark-peak-val';
    sparkMeta.append(this.sparkNowEl);

    sparkHead.append(this.sparkLabelEl, sparkMeta);

    this.sparkCanvas = document.createElement('canvas');
    this.sparkCanvas.className = 'telemetry-sparkline';
    this.sparkCanvas.width = 600;
    this.sparkCanvas.height = 240;
    this.sparkAxis.className = 'spark-axis';
    sparkWrap.append(sparkHead, this.sparkCanvas, this.sparkAxis, this.sparkPeakEl);

    // Apple Inset Grouped Section 1: Power & Thermal
    const powerSection = document.createElement('div');
    powerSection.className = 'inset-group-section';
    this.powerGroupTitleEl = document.createElement('div');
    this.powerGroupTitleEl.className = 'inset-group-title';
    const powerList = document.createElement('div');
    powerList.className = 'inset-group-list';

    this.batteryCard = this.createGroupedRow(powerList, '--%', '-- mV | -- mA');
    this.pdCard = this.createGroupedRow(powerList, '-- W', '-- V / -- A');
    this.thermalCard = this.createGroupedRow(powerList, '--.- °C', '');
    powerSection.append(this.powerGroupTitleEl, powerList);

    // Apple Inset Grouped Section 2: Display & Stream
    const displaySection = document.createElement('div');
    displaySection.className = 'inset-group-section';
    this.displayGroupTitleEl = document.createElement('div');
    this.displayGroupTitleEl.className = 'inset-group-title';
    const displayList = document.createElement('div');
    displayList.className = 'inset-group-list';

    this.fpsCard = this.createGroupedRow(displayList, '--.- fps', '');
    this.fpsCard.labelEl.closest('.telemetry-card')?.classList.add('fps-card');
    this.displayCard = this.createGroupedRow(displayList, '', '');
    this.droppedCard = this.createGroupedRow(displayList, '0', '');
    displaySection.append(this.displayGroupTitleEl, displayList);

    this.streamBarEl = document.createElement('div');
    this.streamBarEl.className = 'telemetry-stream-bar';

    const makeStreamItem = (metricKey: string) => {
      const item = document.createElement('span');
      item.className = 'telemetry-stream-item';
      item.tabIndex = 0;
      item.dataset['streamMetric'] = metricKey;
      const k = document.createElement('span');
      k.className = 'telemetry-stream-k';
      const v = document.createElement('span');
      v.className = 'telemetry-stream-v';
      item.append(k, document.createTextNode(' '), v);
      return { item, k, v };
    };
    const makeSep = () => {
      const sep = document.createElement('span');
      sep.className = 'telemetry-stream-sep';
      sep.setAttribute('aria-hidden', 'true');
      return sep;
    };
    const bitrateItem = makeStreamItem('bitrate');
    const intervalItem = makeStreamItem('interval');
    const decodeItem = makeStreamItem('decode');
    this.streamBitrateK = bitrateItem.k;
    this.streamBitrateV = bitrateItem.v;
    this.streamIntervalK = intervalItem.k;
    this.streamIntervalV = intervalItem.v;
    this.streamDecodeK = decodeItem.k;
    this.streamDecodeV = decodeItem.v;
    this.streamBarEl.append(
      bitrateItem.item,
      makeSep(),
      intervalItem.item,
      makeSep(),
      decodeItem.item,
    );

    this.element.append(
      header,
      this.physicalHealthPopoverEl,
      sparkWrap,
      powerSection,
      displaySection,
      this.streamBarEl,
    );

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

    const fps = snapshot.fps_x10_primary / 10;
    if (Number.isFinite(fps) && fps >= 0) this.pushFpsSample(fps);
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
    if (stats.bitrateKbps !== undefined) {
      this.clientBitrateKbps = stats.bitrateKbps;
    }
    // Undefined leaves a partial update untouched. NaN explicitly clears a missing sample.
    if (stats.frameIntervalMs !== undefined) this.clientFrameIntervalMs = stats.frameIntervalMs;
    if (stats.decodeRenderMs !== undefined) this.clientDecodeRenderMs = stats.decodeRenderMs;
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
    this.clientBitrateKbps = NaN;
    this.clientFrameIntervalMs = NaN;
    this.clientDecodeRenderMs = NaN;
    this.serverStreamStats = null;
    this.physicalHealth = null;
    this.physicalPopoverOpen = false;
    this.droppedCard.valueEl.textContent = t('telemetry.droppedVal', { count: 0 });
    this.resetClientFps();
    this.applyLocale();
  }

  resetClientFps(): void {
    this.clientPrimaryFps = NaN;
    this.clientSecondaryFps = NaN;
    this.clientDroppedFrames = 0;
    this.clientBitrateKbps = NaN;
    this.clientFrameIntervalMs = NaN;
    this.clientDecodeRenderMs = NaN;
    this.fpsHistory = [];
    this.sampleTimes = [];
    if (this.latest) {
      this.renderSnapshot(this.latest);
    } else {
      this.renderFpsCard();
      this.renderDroppedCard();
      this.renderStreamStatsBar();
    }
    this.syncSparkHeader();
    this.drawSparkline();
  }

  getFpsHistory(): readonly number[] {
    return this.fpsHistory;
  }

  getLatestPrimaryFps(): number {
    return this.latest ? this.latest.fps_x10_primary / 10 : 0;
  }

  dispose(): void {
    this.unsubscribeLocale();
    this.unsubscribeTheme();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('telemetry.ariaLabel'));
    this.titleEl.textContent = t('telemetry.title');
    this.powerGroupTitleEl.textContent = t('nav.powerThermalGroup');
    this.displayGroupTitleEl.textContent = t('nav.displayStreamGroup');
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
    this.syncSparkHeader();
    this.renderStreamStatsBar();
    this.renderPhysicalHealth();
  }

  private syncSparkHeader(): void {
    const fps = this.fpsHistory.at(-1);
    this.sparkNowEl.textContent = fps === undefined ? missing : fps.toFixed(1) + ' fps';
    this.sparkPeakEl.textContent = fps === undefined ? '' : t('telemetry.range', {
      min: Math.min(...this.fpsHistory).toFixed(1), max: Math.max(...this.fpsHistory).toFixed(1),
      count: this.fpsHistory.length,
    });
    this.sparkAxis.textContent = fps === undefined ? '' :
      formatLocalTime(this.sampleTimes[0]!) + ' – ' + formatLocalTime(this.sampleTimes.at(-1)!);
  }

  private renderDroppedCard(): void {
    const serverDrops = this.latest?.dropped_frames_total ?? 0;
    const totalDrops = serverDrops + this.clientDroppedFrames;
    this.droppedCard.valueEl.textContent = !this.latest && !totalDrops ? missing : t(totalDrops === 1 ? 'telemetry.oneDropped' : 'telemetry.droppedVal', { count: totalDrops });
    this.droppedCard.valueEl.dataset['hot'] = totalDrops > 0 ? 'true' : 'false';
    if (!this.latest && totalDrops === 0) {
      this.droppedCard.subEl.textContent = t('telemetry.droppedInitSub');
    } else {
      this.droppedCard.subEl.textContent = t('telemetry.droppedSplit', {
        device: this.latest ? serverDrops : missing,
        desktop: this.clientDroppedFrames,
      });
    }
  }

  private renderStreamStatsBar(): void {
    const { rate, interval, decode, source } = streamMetrics(this.serverStreamStats, {
      bitrateKbps: this.clientBitrateKbps, frameIntervalMs: this.clientFrameIntervalMs,
      decodeRenderMs: this.clientDecodeRenderMs,
    });
    [this.streamBitrateK.textContent, this.streamBitrateV.textContent] = rate;
    [this.streamIntervalK.textContent, this.streamIntervalV.textContent] = interval;
    [this.streamDecodeK.textContent, this.streamDecodeV.textContent] = decode;
    this.streamBarEl.title = source + ' / ' + t('telemetry.frameHint');
    this.streamBarEl.setAttribute('aria-label', this.streamBarEl.title);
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
    closeBtn.className = 'btn btn-ghost btn-xs popover-close-btn';
    closeBtn.setAttribute('aria-label', t('physicalHealth.closeAria'));
    closeBtn.appendChild(createIcon('x', 13));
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
    filterBtn.className = 'btn btn-secondary btn-xs';
    filterBtn.dataset['action'] = 'filter-physical-health-logs';
    setButtonIconLabel(filterBtn, 'filter', t('physicalHealth.filterLogsBtn'), { size: 12 });
    filterBtn.addEventListener('click', () => {
      this.options.onFilterPhysicalHealthLogs?.();
    });

    this.physicalHealthPopoverEl.replaceChildren(head, meta, reasonsList, evBox, filterBtn);
  }

  private renderFpsCard(): void {
    const decimal = (n: number) => Number.isFinite(n) && n >= 0 ? n.toFixed(1) : missing;
    const primary = decimal((this.latest?.fps_x10_primary ?? NaN) / 10);
    const secondary = decimal((this.latest?.fps_x10_secondary ?? NaN) / 10);
    const desktop = t('telemetry.fpsDesktopSub', { fps: decimal(this.clientPrimaryFps) });
    this.fpsCard.valueEl.textContent = t('telemetry.fpsDeviceVal', { fps: primary });
    this.fpsCard.subEl.textContent = desktop;
    this.fpsCard.subEl.title = t('telemetry.frameHint');
    if (this.secondarySupported) {
      this.fpsCard.valueEl.textContent += ' / ' + t('telemetry.fpsSub', { fps: secondary });
      this.fpsCard.subEl.textContent += ' / ' + t('telemetry.fpsSub', { fps: decimal(this.clientSecondaryFps) });
    }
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
    this.sampleTimes.push(Date.now());
    this.fpsHistory.push(fps);
    if (this.fpsHistory.length > SPARKLINE_POINTS) {
      this.sampleTimes.shift();
      this.fpsHistory.shift();
    }
    this.syncSparkHeader();
    this.drawSparkline();
  }

  private createGroupedRow(
    parent: HTMLElement,
    initialValue: string,
    initialSub: string,
  ): MetricRowRefs {
    const row = document.createElement('div');
    row.className = 'telemetry-card inset-group-row';

    const left = document.createElement('div');
    left.className = 'inset-row-left';

    const labelEl = document.createElement('div');
    labelEl.className = 'telemetry-label';

    const subEl = document.createElement('div');
    subEl.className = 'telemetry-sub';
    subEl.textContent = initialSub;

    left.append(labelEl, subEl);

    const valueEl = document.createElement('div');
    valueEl.className = 'telemetry-value';
    valueEl.textContent = initialValue;

    row.append(left, valueEl);
    parent.appendChild(row);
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
    ctx.fillStyle = isLight ? '#ffffff' : '#161618';
    ctx.fillRect(0, 0, w, h);

    // Subtle horizontal hairline grid at 25%, 50%, 75%
    ctx.strokeStyle = isLight ? 'rgba(0, 0, 0, 0.055)' : 'rgba(255, 255, 255, 0.055)';
    ctx.lineWidth = 1;
    for (const frac of [0.25, 0.5, 0.75]) {
      const y = Math.round(h * frac) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    if (this.fpsHistory.length < 2) {
      return;
    }

    const maxVal = Math.max(...this.fpsHistory) + 2;
    const minVal = Math.max(0, Math.min(...this.fpsHistory) - 2);
    const padTop = 20;
    const padBottom = 16;
    const usableH = Math.max(12, h - padTop - padBottom);
    const start = this.sampleTimes[0]!;
    const span = Math.max(1, this.sampleTimes.at(-1)! - start);
    const points = this.fpsHistory.map((val, idx) => ({
      x: 8 + (w - 16) * (this.sampleTimes[idx]! - start) / span,
      y: padTop + (maxVal - val) / (maxVal - minVal) * usableH,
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

    if (
      typeof ctx.createLinearGradient === 'function' &&
      typeof ctx.closePath === 'function' &&
      typeof ctx.fill === 'function'
    ) {
      const grad = ctx.createLinearGradient(0, padTop, 0, h);
      if (isLight) {
        grad.addColorStop(0, 'rgba(0, 122, 255, 0.24)');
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

    ctx.strokeStyle = isLight ? '#007aff' : '#0a84ff';
    ctx.lineWidth = 3;
    ctx.beginPath();
    strokeSmoothPath();
    ctx.stroke();

    if (typeof ctx.arc === 'function' && typeof ctx.fill === 'function') {
      const latest = points[points.length - 1]!;
      ctx.beginPath();
      ctx.arc(latest.x, latest.y, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = isLight ? '#007aff' : '#5ac8fa';
      ctx.fill();
    }
  }
}
