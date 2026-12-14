// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  decodeLogPayload,
  parseLogLineMetadata,
  UnioDeckClient,
  type CapabilityManifest,
  type DeviceSummary,
  type LogEntry,
  type TelemetrySnapshot,
} from '../src/api/client';
import { BaselineDiffView } from '../src/components/BaselineDiffView';
import { ConsoleFaultsWorkspace } from '../src/components/ConsoleFaultsWorkspace';
import { DeviceBar } from '../src/components/DeviceBar';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { ForensicDrawer, formatMiddleEllipsisPath } from '../src/components/ForensicDrawer';
import { InputBarUtf8 } from '../src/components/InputBarUtf8';
import {
  exportLogsAsJsonl,
  exportLogsAsText,
  LogConsole,
  MAX_WRAPPED_RENDER_ROWS,
  parseStructuredLogQuery,
} from '../src/components/LogConsole';
import { MiniPipDock } from '../src/components/MiniPipDock';
import { OpticalCalibrationOverlay } from '../src/components/OpticalCalibrationOverlay';
import { QuickLogView } from '../src/components/QuickLogView';
import { RegressionLifecyclePanel } from '../src/components/RegressionLifecyclePanel';
import { SidebarNav } from '../src/components/SidebarNav';
import { TakeoverBanner } from '../src/components/TakeoverBanner';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { setLocale } from '../src/i18n';
import { UnioDeckApp } from '../src/main';
import { setTheme } from '../src/theme';

const FULL_CAPS: CapabilityManifest = {
  tier: 'TIER_PORTABLE_2B',
  display_primary: true,
  display_secondary: false,
  max_fps: 120,
  primary_width: 1440,
  primary_height: 3200,
  secondary_width: 0,
  secondary_height: 0,
  audio_loopback: true,
  input_uinput: true,
  utf8_ime: true,
  clipboard_bidi: true,
  atomic_privacy_blank: true,
  kmsg_pstore: true,
  avc_mode: 'permissive',
  details: [],
};

const MOCK_DEVICE: DeviceSummary = {
  device_id: 'dev-alpha-01',
  alias: 'Harmony Lab Phone',
  adapter: 'portable_2b',
  substate: 'HMOS_ONLINE',
  lease_state: 'STANDALONE_IDLE',
  transport: { usb_connected: true, wifi_connected: true, active_link: 'usb_uds' },
  capabilities: FULL_CAPS,
};

function makeLog(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    source_id: 1,
    source: 'HILOG',
    level_id: 4,
    level: 'ERROR',
    wall_ts_ms: Date.UTC(2026, 3, 12, 6, 33, 2, 456),
    pts_us: 1000n,
    pid: 2420,
    tid: 2489,
    domain: 'C01400',
    tag: 'DPU',
    line: '04-12 14:33:02.456  2420  2489 E C01400/DPU: fence wait failed ret=-110',
    ...overrides,
  };
}

function makeTelemetry(overrides: Partial<TelemetrySnapshot> = {}): TelemetrySnapshot {
  return {
    battery_mv: 4180,
    current_ua: -450000,
    temp_decidegc: 315,
    soc_pct: 86,
    dpms_flags: 1,
    primary_dpms_on: true,
    secondary_dpms_on: false,
    brightness_primary: 2400,
    fps_x10_primary: 1200,
    fps_x10_secondary: 0,
    pd_mv: 9000,
    pd_ma: 1800,
    dropped_frames_total: 2,
    pts_us: 5000n,
    ...overrides,
  };
}

describe('UnioDeck 2.0 Architecture, Kernel Fixes, Track 1 APIs & UX Regression Suite', () => {
  beforeEach(() => {
    window.getSelection?.()?.removeAllRanges?.();
    document.body.innerHTML = '';
    setLocale('zh-CN');
    setTheme('dark');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('parses HiLog, KMSG, and AVC metadata synchronously on both raw lines and binary WS frames', () => {
    const hilogMeta = parseLogLineMetadata(
      'HILOG',
      '04-12 14:33:02.456  2420  2489 E C01400/DPU: [dpu-e] fence wait failed',
    );
    expect(hilogMeta).toEqual({
      pid: 2420,
      tid: 2489,
      domain: 'C01400',
      tag: 'DPU',
    });

    const kmsgMeta = parseLogLineMetadata('KMSG', '[  123.456789] dpu_dsi: underflow irq');
    expect(kmsgMeta.tag).toBe('dpu_dsi');

    const avcMeta = parseLogLineMetadata(
      'AVC',
      'type=1400 audit(1712903582.123:45): avc: denied { read } for pid=3120 comm="render_service"',
    );
    expect(avcMeta.pid).toBe(3120);
    expect(avcMeta.tag).toBe('render_service');

    // Binary WS frame decoding enriches LogEntry immediately without REST roundtrip.
    const text = new TextEncoder().encode(
      '04-12 14:33:02.456  8812  8820 W C02B00/RSJankStats: frame drop 22ms',
    );
    const buf = new Uint8Array(12 + text.length);
    const view = new DataView(buf.buffer);
    buf[0] = 1; // HILOG
    buf[1] = 3; // WARN
    view.setUint16(2, 0, true); // reserved = 0
    view.setBigUint64(4, BigInt(Date.UTC(2026, 3, 12, 6, 33, 2, 456)), true);
    buf.set(text, 12);

    const decoded = decodeLogPayload(buf, 42n);
    expect(decoded.pid).toBe(8812);
    expect(decoded.tid).toBe(8820);
    expect(decoded.domain).toBe('C02B00');
    expect(decoded.tag).toBe('RSJankStats');
  });

  it('supports Track 1 FaultLogger/Pstore/extended queryLogs APIs with graceful 404 degradation', async () => {
    const requestedUrls: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.includes('/faultlogs/cppcrash-render-2026.log')) {
        return new Response(
          JSON.stringify({
            device_id: 'dev-1',
            live_read: true,
            simulated: false,
            filename: 'cppcrash-render-2026.log',
            fault_type: 'cppcrash',
            process_name: 'render_service',
            size_bytes: 1200,
            truncated: false,
            content: 'Signal:SIGSEGV(SEGV_MAPERR)\n#00 pc 0001a2b4 /system/lib64/librender.z.so',
          }),
          { status: 200 },
        );
      }
      if (url.includes('/faultlogs?')) {
        return new Response(
          JSON.stringify({
            device_id: 'dev-1',
            live_read: true,
            simulated: false,
            entries: [
              {
                id: 'f1',
                filename: 'cppcrash-render-2026.log',
                fault_type: 'cppcrash',
                process_name: 'render_service',
                pid: 2420,
                timestamp_text: '2026-04-12 14:33:02',
                size_bytes: 1200,
                summary: 'SIGSEGV in librender.z.so',
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('/pstore')) {
        return new Response('not found', { status: 404 });
      }
      if (url.includes('/logs?')) {
        return new Response(JSON.stringify({ count: 0, entries: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    });

    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:17700',
      token: 'tok-test',
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const listRes = await client.listFaultLogs('dev-1', 25);
    expect(listRes.entries).toHaveLength(1);
    expect(listRes.entries[0]?.fault_type).toBe('cppcrash');

    const detailRes = await client.getFaultLog('dev-1', 'cppcrash-render-2026.log');
    expect(detailRes?.content).toContain('SIGSEGV');

    // Old daemon returning 404 on /pstore degrades silently to clean empty response.
    const pstoreRes = await client.getPstore('dev-1');
    expect(pstoreRes.available).toBe(false);
    expect(pstoreRes.files).toEqual([]);

    await client.queryLogs('dev-1', {
      keyword: 'fence',
      regex: true,
      exclude: 'haptic',
      tag: 'DPU',
      pid: 2420,
      domain: 'C01400',
    });
    const logQueryUrl = requestedUrls.find((u) => u.includes('/logs?')) ?? '';
    expect(logQueryUrl).toContain('regex=true');
    expect(logQueryUrl).toContain('exclude=haptic');
    expect(logQueryUrl).toContain('tag=DPU');
    expect(logQueryUrl).toContain('pid=2420');
    expect(logQueryUrl).toContain('domain=C01400');

    // Old daemon returning 404 on /faultlogs list and detail also degrades cleanly.
    const oldClient = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:17700',
      token: 'tok-test',
      fetchImpl: (async () => new Response('missing', { status: 404 })) as unknown as typeof fetch,
    });
    const emptyFaults = await oldClient.listFaultLogs('dev-1');
    expect(emptyFaults.entries).toEqual([]);
    const missingDetail = await oldClient.getFaultLog('dev-1', 'nope.log');
    expect(missingDetail).toBeNull();
  });

  it('keeps OpticalCalibrationOverlay corner viewBox pixel-proportional and circles round', () => {
    const holder: { fire: (() => void) | null } = { fire: null };
    const origRO = globalThis.ResizeObserver;
    globalThis.ResizeObserver = class MockRO {
      constructor(cb: ResizeObserverCallback) {
        holder.fire = () => cb([], this as unknown as ResizeObserver);
      }
      observe(): void {}
      unobserve(): void {}
      disconnect(): void {}
    } as unknown as typeof ResizeObserver;

    try {
      const overlay = new OpticalCalibrationOverlay();
      document.body.appendChild(overlay.element);
      Object.defineProperty(overlay.element, 'clientWidth', { value: 480, configurable: true });
      Object.defineProperty(overlay.element, 'clientHeight', { value: 270, configurable: true });
      holder.fire?.();
      overlay.setImageUrl('blob:frame');
      const svg = overlay.element.querySelector('svg');
      expect(svg?.getAttribute('viewBox')).toBe('0 0 480 270');
      const circles = overlay.element.querySelectorAll('circle');
      expect(circles.length).toBeGreaterThanOrEqual(4);
      overlay.dispose();
    } finally {
      globalThis.ResizeObserver = origRO;
    }
  });

  it('prioritizes server stream_stats bitrate in TelemetryPanel and renders 2.5:1 sparkline + Inset Groups', () => {
    const panel = new TelemetryPanel();
    document.body.appendChild(panel.element);

    const canvas = panel.element.querySelector('canvas.telemetry-sparkline') as HTMLCanvasElement;
    expect(canvas).not.toBeNull();
    expect(canvas.width / canvas.height).toBeCloseTo(2.5, 2);

    expect(panel.element.querySelectorAll('.inset-group-section')).toHaveLength(2);

    panel.update(makeTelemetry());
    panel.setClientRenderStats({
      clientDroppedFrames: 0,
      bitrateKbps: 120000, // raw uncompressed fallback must never win over server stream_stats
      frameIntervalMs: 8.3,
      decodeRenderMs: 1.4,
    });
    panel.setServerStreamStats({
      inbound_bitrate_kbps: 8420,
      frame_interval_ms_x10: 83,
      inbound_frames_total: 1200,
    });

    const barText = panel.element.querySelector('.telemetry-stream-bar')?.textContent ?? '';
    expect(barText).toContain('8.42 Mbps');
    expect(barText).not.toContain('120.00');
  });

  it('renders single-row Unified Toolbar with centered Telemetry Pulse Pill, Liquid Glass HUD, and single Apple Blue CTA', () => {
    const bar = new DeviceBar({
      onCaptureScreenshot: vi.fn(),
      onToggleForensic: vi.fn(),
      onToggleSidebar: vi.fn(),
      onToggleInspector: vi.fn(),
    });
    document.body.appendChild(bar.element);

    bar.setDevices([MOCK_DEVICE], MOCK_DEVICE.device_id);
    bar.updateTelemetry(makeTelemetry());
    bar.updateRenderMeta({
      rendererLabel: 'WebGL H.264',
      resolution: '1440x3200',
      clientFps: 120,
      clientBitrateKbps: 8420,
      frameIntervalMs: 8.3,
      decodeRenderMs: 1.2,
      clientDroppedFrames: 0,
    });

    // Strictly ONE solid Apple Blue primary CTA in toolbar.
    const primaryCtas = bar.element.querySelectorAll('.toolbar-right .btn-accent');
    expect(primaryCtas).toHaveLength(1);

    // Centered Telemetry Pulse Pill shows 4 core metrics.
    const pulseBtn = bar.element.querySelector('[data-action="toggle-pulse-hud"]') as HTMLButtonElement;
    expect(pulseBtn.textContent).toContain('120 fps');
    expect(pulseBtn.textContent).toContain('86%');
    expect(pulseBtn.textContent).toContain('31.5°C');
    expect(pulseBtn.textContent).toContain('16.2W');

    // Click toggles Liquid Glass Render HUD.
    const hud = bar.element.querySelector('[data-pulse-hud="true"]') as HTMLElement;
    expect(hud.hidden).toBe(true);
    pulseBtn.click();
    expect(hud.hidden).toBe(false);
    expect(hud.textContent).toContain('WebGL H.264');
    expect(hud.textContent).toContain('1440x3200');
    expect(hud.textContent).toContain('8.42 Mbps');

    // Option/Alt hold opens HUD when closed and closes on keyup.
    pulseBtn.click();
    expect(hud.hidden).toBe(true);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Alt', bubbles: true }));
    expect(hud.hidden).toBe(false);
    window.dispatchEvent(new KeyboardEvent('keyup', { key: 'Alt', bubbles: true }));
    expect(hud.hidden).toBe(true);

    // More (...) popover opens cleanly.
    const moreBtn = bar.element.querySelector('[data-action="more-menu"]') as HTMLButtonElement;
    const morePop = bar.element.querySelector('[data-more-menu="true"]') as HTMLElement;
    expect(morePop.hidden).toBe(true);
    moreBtn.click();
    expect(morePop.hidden).toBe(false);

    bar.dispose();
  });

  it('hides TakeoverBanner quietly in STANDALONE_IDLE control mode and surfaces it during active leases', () => {
    const banner = new TakeoverBanner();
    document.body.appendChild(banner.element);

    banner.setStatus({ gate_state: 'STANDALONE_IDLE' });
    expect(banner.element.classList.contains('is-quiet')).toBe(true);

    banner.setStatus({ gate_state: 'HUMAN_OWNED' });
    expect(banner.element.classList.contains('is-quiet')).toBe(false);

    banner.setStatus({
      gate_state: 'STANDALONE_IDLE',
      external_lease: {
        state: 'held_by_other',
        device_serial: 'dev-alpha-01',
        holder_id: 'ci-runner-42',
        observed_at_ms: Date.now(),
        reason: 'nightly',
        source_path: null,
      },
    });
    expect(banner.element.classList.contains('is-quiet')).toBe(false);
    banner.dispose();
  });

  it('mounts physical right-edge titanium side buttons, compact 3-key dock, and floating Cmd+K palette', async () => {
    const keycodes: number[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => {
        keycodes.push(rec.xOrKeycode);
      },
    });
    stage.setInteractive(true);
    document.body.appendChild(stage.element);

    // Physical right-edge buttons mounted inside .phone-bezel.
    const sideBtns = stage.element.querySelectorAll('.phone-bezel .phone-side-btn');
    expect(sideBtns).toHaveLength(3);
    const volUp = stage.element.querySelector('.phone-side-btn[data-hw-action="vol-up"]') as HTMLButtonElement;
    const power = stage.element.querySelector('.phone-side-btn[data-hw-action="power"]') as HTMLButtonElement;
    volUp.click();
    power.click();
    expect(keycodes).toContain(16);
    expect(keycodes).toContain(18);

    // Bottom 3-key dock has strictly 3 buttons (back, home, recent).
    const dockBtns = stage.element.querySelectorAll('.stage-hw-dock-3key .hw-dock-btn');
    expect(dockBtns).toHaveLength(3);
    expect(Array.from(dockBtns).map((b) => (b as HTMLElement).dataset['hwAction'])).toEqual([
      'back',
      'home',
      'recent',
    ]);

    // Floating Raycast Cmd+K palette starts closed, sends on Enter, and auto-dismisses.
    const sent: string[] = [];
    const palette = new InputBarUtf8({
      floating: true,
      onSendUtf8: async (text: string) => {
        sent.push(text);
      },
    });
    palette.setCapabilities(FULL_CAPS);
    palette.setInteractive(true);
    document.body.appendChild(palette.element);
    expect(palette.element.classList.contains('is-palette-closed')).toBe(true);
    palette.openPalette();
    expect(palette.element.classList.contains('is-palette-closed')).toBe(false);
    const input = palette.element.querySelector('.utf8-input') as HTMLInputElement;
    input.value = '你好 UnioDeck 2.0';
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await vi.waitFor(() => expect(sent).toEqual(['你好 UnioDeck 2.0']));
    expect(palette.element.classList.contains('is-palette-closed')).toBe(true);

    stage.dispose();
    palette.dispose();
  });

  it('supports structured LogConsole queries, regex guard, pause buffering, bookmark Mark, export, and detail drawer', () => {
    const parsed = parseStructuredLogQuery(
      'tag:DPU -tag:haptic pid:2420 domain:C01400 source:hilog level:error fence -ignore',
      false,
    );
    expect(parsed.includeTags).toEqual(['dpu']);
    expect(parsed.excludeTags).toEqual(['haptic']);
    expect(parsed.pids).toEqual([2420]);
    expect(parsed.domains).toEqual(['c01400']);
    expect(parsed.sources).toEqual(['HILOG']);
    expect(parsed.minLevel).toBe('ERROR');
    expect(parsed.textTerms).toEqual(['fence']);
    expect(parsed.excludeTerms).toEqual(['ignore']);

    const consoleComp = new LogConsole();
    document.body.appendChild(consoleComp.element);

    const e1 = makeLog();
    const e2 = makeLog({
      pid: 999,
      tag: 'AudioPolicy',
      level: 'INFO',
      level_id: 2,
      line: '04-12 14:33:03.100 999 999 I C01400/AudioPolicy: route speaker active',
    });
    consoleComp.mergeHistory([e1, e2]);
    expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(2);

    // Filter by tag:DPU -> only e1 remains.
    consoleComp.setFilter({ keyword: 'tag:DPU' });
    expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(1);

    // Invalid regex triggers error ring without throwing.
    const regexBtn = consoleComp.element.querySelector('[data-action="toggle-regex"]') as HTMLButtonElement;
    regexBtn.click();
    consoleComp.setFilter({ keyword: '[unclosed' });
    expect(consoleComp.element.querySelector('.log-keyword-input')?.classList.contains('is-invalid')).toBe(true);
    regexBtn.click();
    consoleComp.setFilter({ keyword: '' });

    // Pause buffers new logs and releases them on Resume.
    const pauseBtn = consoleComp.element.querySelector('[data-action="toggle-pause"]') as HTMLButtonElement;
    pauseBtn.click();
    consoleComp.append(makeLog({ tag: 'WhilePaused', line: 'buffered entry' }));
    expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(2);
    pauseBtn.click();
    expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(3);

    // Bookmark divider inserts a visual separator row.
    const markBtn = consoleComp.element.querySelector('[data-action="insert-mark"]') as HTMLButtonElement;
    markBtn.click();
    expect(consoleComp.element.querySelectorAll('.log-bookmark-row')).toHaveLength(1);

    // Export formatters produce valid .log and .jsonl strings.
    const txt = exportLogsAsText([e1]);
    expect(txt).toContain('HILOG');
    expect(txt).toContain('DPU');
    const jsonl = exportLogsAsJsonl([e1]);
    expect(JSON.parse(jsonl).tag).toBe('DPU');

    // Clicking first row opens Apple Console.app bottom Detail Drawer with one-click tag filter.
    const firstRow = consoleComp.element.querySelector('.log-row:not(.log-bookmark-row)') as HTMLElement;
    firstRow.click();
    const drawer = consoleComp.element.querySelector('[data-log-detail-drawer="true"]') as HTMLElement;
    expect(drawer.hidden).toBe(false);
    const onlyTagBtn = drawer.querySelector('[data-action="detail-only-tag"]') as HTMLButtonElement;
    onlyTagBtn.click();
    expect((consoleComp.element.querySelector('.log-keyword-input') as HTMLInputElement).value).toContain('tag:DPU');

    consoleComp.dispose();
  });

  it('renders FaultLogger Master-Detail, Pstore reader, Forensics redaction bar, Baseline arrow pills, and Lab Safety Sheet', async () => {
    const consoleComp = new LogConsole();
    const ws = new ConsoleFaultsWorkspace({
      logConsole: consoleComp,
      onListFaultLogs: async () => ({
        device_id: 'dev-1',
        live_read: true,
        simulated: false,
        entries: [
          {
            id: 'f1',
            filename: 'cppcrash-render-2026.log',
            fault_type: 'cppcrash',
            process_name: 'render_service',
            pid: 2420,
            timestamp_text: '2026-04-12 14:33:02',
            size_bytes: 2048,
            summary: 'SIGSEGV in librender.z.so',
          },
        ],
      }),
      onGetFaultLog: async () => ({
        device_id: 'dev-1',
        live_read: true,
        simulated: false,
        filename: 'cppcrash-render-2026.log',
        fault_type: 'cppcrash',
        process_name: 'render_service',
        size_bytes: 2048,
        truncated: false,
        content: 'Signal:SIGSEGV(SEGV_MAPERR)\n#00 pc 0x001a2b40 /system/lib64/librender.z.so',
      }),
      onGetPstore: async () => ({
        device_id: 'dev-1',
        live_read: true,
        simulated: false,
        available: true,
        files: [
          {
            filename: 'console-ramoops-0',
            size_bytes: 512,
            truncated: false,
            content: '[ 12.345] Kernel panic - not syncing: Fatal exception',
          },
        ],
      }),
    });
    document.body.appendChild(ws.element);
    ws.setTargetDevice('dev-1');
    ws.activateSubTab('faults');
    await vi.waitFor(() => {
      expect(ws.element.querySelectorAll('.fault-list-item')).toHaveLength(1);
    });
    await vi.waitFor(() => {
      expect(ws.element.querySelector('.fault-detail-reader')?.textContent).toContain('SIGSEGV');
    });

    ws.activateSubTab('pstore');
    await vi.waitFor(() => {
      expect(ws.element.querySelector('.pstore-reader')?.textContent).toContain('Kernel panic');
    });

    // ForensicDrawer empty hero -> populated with proportional visual redaction segments.
    const forensic = new ForensicDrawer();
    document.body.appendChild(forensic.element);
    expect((forensic.element.querySelector('.forensic-empty-hero') as HTMLElement).hidden).toBe(false);
    forensic.setBundle({
      bundle_id: 'fb-01',
      bundle_dir: '/var/lib/uniodeck/bundles/fb-01',
      summary_path: '/var/lib/uniodeck/bundles/fb-01/SUMMARY.md',
      shareable_dir: '/var/lib/uniodeck/bundles/fb-01/shareable',
      raw_private_dir: '/var/lib/uniodeck/bundles/fb-01/raw_private',
      sha256sums_path: '/var/lib/uniodeck/bundles/fb-01/SHA256SUMS',
      summary_markdown: '# Forensic Summary\nNo thermal throttling.',
      redaction_timeline: {
        window_sec: 60,
        actual_coverage_sec: 60,
        privacy_intervals: [
          {
            start_pts_us: 10_000_000,
            end_pts_us: 22_000_000,
            reason: 'password_field',
          },
        ],
      },
    });
    expect((forensic.element.querySelector('.forensic-empty-hero') as HTMLElement).hidden).toBe(true);
    expect(forensic.element.querySelectorAll('.redaction-bar-seg')).toHaveLength(1);

    // BaselineDiffView semantic arrow Delta pills.
    const baseline = new BaselineDiffView();
    document.body.appendChild(baseline.element);
    baseline.setDiff({
      device_id: 'dev-1',
      baseline_build: 'build-100',
      candidate_build: 'build-101',
      overall_verdict: 'REGRESSION',
      metrics: [
        {
          metric: 'avg_fps',
          unit: 'fps',
          baseline_value: 120,
          candidate_value: 92,
          delta_abs: -28,
          delta_pct: -23.3,
          verdict: 'REGRESSION',
        },
        {
          metric: 'temp_c',
          unit: '°C',
          baseline_value: 34.0,
          candidate_value: 31.2,
          delta_abs: -2.8,
          delta_pct: -8.2,
          verdict: 'PASS',
        },
      ],
    });
    const pills = baseline.element.querySelectorAll('.delta-pill');
    expect(pills).toHaveLength(2);
    expect(pills[0]?.textContent).toContain('↓');

    // RegressionLifecyclePanel YAML line gutter + dedicated Apple Safety Lifecycle Sheet.
    const rl = new RegressionLifecyclePanel();
    document.body.appendChild(rl.element);
    const gutterLines = (rl.element.querySelector('.yaml-line-gutter')?.textContent ?? '').split('\n');
    expect(gutterLines.length).toBeGreaterThanOrEqual(5);
    const sheet = rl.element.querySelector('[data-lifecycle-sheet="true"]') as HTMLElement;
    expect(sheet.hidden).toBe(true);
    rl.openLifecycleSheet();
    expect(sheet.hidden).toBe(false);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(sheet.hidden).toBe(true);

    // MiniPipDock collapse/expand and QuickLogView open-full callback.
    const pip = new MiniPipDock();
    document.body.appendChild(pip.element);
    pip.setVisible(true);
    pip.updateFps(120);
    expect(pip.element.textContent).toContain('120 fps');
    pip.setCollapsed(true);
    expect(pip.isCollapsed).toBe(true);

    const jumped: Array<unknown> = [];
    const ql = new QuickLogView({ onOpenFullConsole: (f) => jumped.push(f) });
    document.body.appendChild(ql.element);
    ql.append(makeLog());
    (ql.element.querySelector('[data-action="open-full-console"]') as HTMLButtonElement).click();
    expect(jumped).toHaveLength(1);

    ws.dispose();
    consoleComp.dispose();
    forensic.dispose();
    baseline.dispose();
    rl.dispose();
    pip.dispose();
    ql.dispose();
  });

  it('wires UnioDeckApp workspace switching, Mini-PiP reparenting, global shortcuts, and Sidebar Preferences cleanly', async () => {
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        callerSessionId: 'test:ui20',
        baseUrl: 'http://127.0.0.1:17700',
        wsBaseUrl: 'ws://127.0.0.1:17700',
        token: 'a'.repeat(64),
        role: 'control',
      };
      class MockWs extends EventTarget {
        static OPEN = 1;
        static CLOSED = 3;
        readyState = 1;
        binaryType = 'arraybuffer';
        send(): void {}
        close(): void {
          this.readyState = 3;
        }
      }
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '2.0.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [MOCK_DEVICE] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: MOCK_DEVICE, device_id: MOCK_DEVICE.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(
            JSON.stringify({
              gate_state: 'STANDALONE_IDLE',
              device_id: MOCK_DEVICE.device_id,
              external_lease: {
                state: 'unlocked',
                device_serial: null,
                holder_id: null,
                observed_at_ms: 0,
                reason: null,
                source_path: null,
              },
              live_read: false,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/logs')) {
          return new Response(JSON.stringify({ count: 0, entries: [] }), { status: 200 });
        }
        if (url.includes('/faultlogs')) {
          return new Response(JSON.stringify({ device_id: MOCK_DEVICE.device_id, live_read: false, simulated: true, entries: [] }), { status: 200 });
        }
        if (url.includes('/pstore')) {
          return new Response(JSON.stringify({ device_id: MOCK_DEVICE.device_id, live_read: false, simulated: true, available: false, files: [] }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();

      // Default workspace is Mirror with Inspector collapsed and Mini-PiP hidden.
      expect(app.currentWorkspace).toBe('mirror');
      expect(app.isInspectorOpen).toBe(false);
      expect((root.querySelector('.mini-pip-dock') as HTMLElement).hidden).toBe(true);

      // Cmd+2 jumps to Console & Faults and mounts live VideoSurface inside Mini-PiP!
      window.dispatchEvent(new KeyboardEvent('keydown', { key: '2', metaKey: true, bubbles: true }));
      expect(app.currentWorkspace).toBe('console');
      const pipEl = root.querySelector('.mini-pip-dock') as HTMLElement;
      expect(pipEl.hidden).toBe(false);
      expect(pipEl.querySelector('.video-surface')).not.toBeNull();

      // Cmd+1 returns to Mirror and reparents VideoSurface back inside .phone-bezel!
      window.dispatchEvent(new KeyboardEvent('keydown', { key: '1', metaKey: true, bubbles: true }));
      expect(app.currentWorkspace).toBe('mirror');
      expect(pipEl.hidden).toBe(true);
      expect(root.querySelector('.phone-bezel .video-surface')).not.toBeNull();

      // Cmd+Opt+I toggles Right Inspector.
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'i', metaKey: true, altKey: true, bubbles: true }));
      expect(app.isInspectorOpen).toBe(true);

      // Ctrl+B collapses Sidebar.
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'b', ctrlKey: true, bubbles: true }));
      expect(root.querySelector('.workbench-sidebar')?.classList.contains('is-collapsed')).toBe(true);

      // Cmd+K toggles floating Raycast palette.
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      expect((root.querySelector('.cmdk-palette') as HTMLElement).classList.contains('is-palette-closed')).toBe(false);

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });

  it('guarantees zero U+00B7 middle-dot characters across SidebarNav and all i18n source strings', () => {
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    const i18nSrc = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/i18n/index.ts`, 'utf8');
    expect(i18nSrc).not.toContain('\u00b7');

    const sidebar = new SidebarNav();
    sidebar.setDevices([MOCK_DEVICE], MOCK_DEVICE.device_id);
    expect(sidebar.element.textContent).not.toContain('\u00b7');
    sidebar.dispose();
  });

  it('matches Track 1 Rust log parser on 4-digit years, C++ :: namespaces, domain-less tags, KMSG [pid=...], and null FaultLog pid', async () => {
    expect(
      parseLogLineMetadata(
        'HILOG',
        '2026-12-10 13:11:32.327  1124  1190 E C01406/OHOS::RS/RenderService: vsync drop',
      ),
    ).toEqual({
      pid: 1124,
      tid: 1190,
      domain: 'C01406',
      tag: 'OHOS::RS/RenderService',
    });

    expect(
      parseLogLineMetadata(
        'HILOG',
        '12-10 13:11:32.327  1124  1190 E C01406/OHOS::RS/RenderService:vsync_drop',
      ),
    ).toEqual({
      pid: 1124,
      tid: 1190,
      domain: 'C01406',
      tag: 'OHOS::RS/RenderService',
    });

    expect(
      parseLogLineMetadata(
        'HILOG',
        '12-10 13:11:32.327  1124  1190 W MyTag:compact_payload',
      ),
    ).toEqual({
      pid: 1124,
      tid: 1190,
      tag: 'MyTag',
    });

    expect(
      parseLogLineMetadata(
        'KMSG',
        '<3>[  123.456] [pid=4321,cpu0,composer] [DPU-E] underflow detected',
      ),
    ).toEqual({
      pid: 4321,
      tag: 'DPU-E',
    });

    // Track 1 FaultLogEntryDto has `pid: Option<u32>` -> null must render "PID --", never "PID null".
    const consoleComp = new LogConsole();
    let resolveSlowFaults!: (v: {
      device_id: string;
      live_read: boolean;
      simulated: boolean;
      entries: Array<{
        id: string;
        filename: string;
        fault_type: 'sysfreeze';
        process_name: string;
        pid: number | null;
        timestamp_text: string;
        size_bytes: number;
        summary: string;
      }>;
    }) => void;
    let faultCallCount = 0;
    const ws = new ConsoleFaultsWorkspace({
      logConsole: consoleComp,
      onListFaultLogs: () => {
        faultCallCount += 1;
        if (faultCallCount === 1) {
          return new Promise((resolve) => {
            resolveSlowFaults = resolve;
          });
        }
        return Promise.resolve({
          device_id: 'dev-1',
          live_read: true,
          simulated: false,
          entries: [
            {
              id: 'sf-1',
              filename: 'sysfreeze-foundation-2026.log',
              fault_type: 'sysfreeze',
              process_name: 'foundation',
              pid: null,
              timestamp_text: '2026-04-12 15:00:00',
              size_bytes: 512,
              summary: 'Watchdog timeout',
            },
          ],
        });
      },
      onGetFaultLog: async () => null,
      onGetPstore: async () => ({
        device_id: 'dev-1',
        live_read: true,
        simulated: false,
        available: true,
        files: [
          {
            filename: 'console-ramoops-0',
            size_bytes: 128,
            truncated: true,
            content: 'Kernel panic',
          },
        ],
      }),
    });
    document.body.appendChild(ws.element);
    ws.setTargetDevice('dev-1');
    // Rapidly switch faults -> pstore while faults request #1 is still in flight
    ws.activateSubTab('faults');
    ws.activateSubTab('pstore');
    await vi.waitFor(() => {
      expect(ws.element.querySelector('.pstore-reader')?.textContent).toContain('Kernel panic');
    });
    // Truncated badge rendered on Pstore too
    expect(ws.element.querySelector('.pstore-file-tabs .badge-warn')).not.toBeNull();

    // Now resolve slow faults request #1 — separate faultListSeq must settle cleanly and not leave faultsLoading stuck!
    resolveSlowFaults({
      device_id: 'dev-1',
      live_read: true,
      simulated: false,
      entries: [
        {
          id: 'sf-1',
          filename: 'sysfreeze-foundation-2026.log',
          fault_type: 'sysfreeze',
          process_name: 'foundation',
          pid: null,
          timestamp_text: '2026-04-12 15:00:00',
          size_bytes: 512,
          summary: 'Watchdog timeout',
        },
      ],
    });
    ws.activateSubTab('faults');
    await vi.waitFor(() => {
      expect(ws.element.querySelectorAll('.fault-list-item')).toHaveLength(1);
    });
    const listText = ws.element.querySelector('.fault-list-scroll')?.textContent ?? '';
    expect(listText).toContain('PID --');
    expect(listText).not.toContain('PID null');

    ws.dispose();
    consoleComp.dispose();
  });

  it('keeps LogConsole tag:/-tag:/domain: strictly field-scoped, resolves tag conflicts, and sustains O(1) append throughput', () => {
    let lastErrorCount = 0;
    const consoleComp = new LogConsole({
      onEntryCountChange: (_total, errors) => {
        lastErrorCount = errors;
      },
    });
    document.body.appendChild(consoleComp.element);

    const e1 = makeLog({
      tag: 'WindowMgr',
      domain: 'C02B00',
      level: 'INFO',
      level_id: 2,
      line: '04-12 14:33:01.000 100 101 I C02B00/WindowMgr: calling Binder proxy on audio route',
    });
    const e2 = makeLog({
      tag: 'Binder',
      domain: 'C01510',
      level: 'ERROR',
      level_id: 4,
      line: '04-12 14:33:02.000 200 201 E C01510/Binder: transaction failed',
    });
    const e3 = makeLog({
      tag: 'AudioPolicy',
      domain: 'C02B2B',
      level: 'INFO',
      level_id: 2,
      line: '04-12 14:33:03.000 300 301 I C02B2B/AudioPolicy: route updated',
    });
    consoleComp.mergeHistory([e1, e2, e3]);

    // tag:Binder must ONLY match e2, NOT e1 whose body mentions "Binder".
    consoleComp.setFilter({ keyword: 'tag:Binder' });
    expect(consoleComp.getFilteredCount()).toBe(1);
    expect(consoleComp.getFilteredEntries()[0]?.tag).toBe('Binder');

    // -tag:Audio must ONLY exclude e3 (AudioPolicy), NOT e1 whose body mentions "audio".
    consoleComp.setFilter({ keyword: '-tag:Audio' });
    expect(consoleComp.getFilteredCount()).toBe(2);
    expect(consoleComp.getFilteredEntries().map((e) => e.tag)).toEqual(['WindowMgr', 'Binder']);

    // domain:C01510 must strictly match domain field.
    consoleComp.setFilter({ keyword: 'domain:C01510' });
    expect(consoleComp.getFilteredCount()).toBe(1);

    // Appending -tag:Binder removes conflicting positive tag:Binder token.
    consoleComp.setFilter({ keyword: 'tag:Binder' });
    consoleComp.appendQueryToken('-tag:Binder');
    const kwVal = (consoleComp.element.querySelector('.log-keyword-input') as HTMLInputElement).value;
    expect(kwVal).toBe('-tag:Binder');

    // High-volume O(1) streaming stress test: 6,000 entries must complete rapidly without O(N^2) stall.
    consoleComp.clear();
    consoleComp.setFilter({ keyword: '' });
    const t0 = performance.now();
    const baseTs = Date.UTC(2026, 3, 12, 7, 0, 0);
    for (let i = 0; i < 6000; i += 1) {
      consoleComp.append({
        source_id: 1,
        source: 'HILOG',
        level_id: i % 10 === 0 ? 4 : 2,
        level: i % 10 === 0 ? 'ERROR' : 'INFO',
        wall_ts_ms: baseTs + i,
        pts_us: BigInt(i * 1000),
        pid: 1000 + (i % 50),
        tid: 1001,
        domain: 'C01400',
        tag: 'StressTag',
        line: `stress log entry #${i}`,
      });
    }
    const elapsedMs = performance.now() - t0;
    expect(consoleComp.getTotalCount()).toBe(6000);
    expect(lastErrorCount).toBe(600);
    expect(elapsedMs).toBeLessThan(2000);

    consoleComp.dispose();
  });

  it('prevents DualScreenStage from leaking Back/Power shortcuts when hidden or when external dialogs/menus are open, and auto-unmutes 4B audio slider', () => {
    const sentKeycodes: number[] = [];
    const mutedChanges: boolean[] = [];
    const wrapper = document.createElement('div');
    const stage = new DualScreenStage({
      onInput: (rec) => sentKeycodes.push(rec.xOrKeycode),
      onAudioMuteChange: (muted) => mutedChanges.push(muted),
    });
    stage.setInteractive(true);
    wrapper.appendChild(stage.element);
    document.body.appendChild(wrapper);

    // When an external dialog (e.g. Pulse HUD) is open, Escape must NOT inject Back (2) to phone.
    const extDialog = document.createElement('div');
    extDialog.setAttribute('role', 'dialog');
    document.body.appendChild(extDialog);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }));
    expect(sentKeycodes).toEqual([]);
    extDialog.remove();

    // When DualScreenStage sits inside a hidden workspace pane, Escape & Alt+P must NOT reach phone.
    wrapper.hidden = true;
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }));
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'p', code: 'KeyP', altKey: true, bubbles: true }));
    expect(sentKeycodes).toEqual([]);

    // When visible with no external overlay, Escape sends Back (2).
    wrapper.hidden = false;
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }));
    expect(sentKeycodes).toContain(2);

    // Raising audio volume from muted state automatically unmutes.
    stage.setAudioMuted(true);
    expect(stage.isAudioMuted).toBe(true);
    stage.setAudioVolume(0.72);
    expect(stage.isAudioMuted).toBe(false);
    expect(mutedChanges).toContain(false);

    stage.dispose();
  });

  it('keeps SidebarNav segmented controls idempotent, shows Wi-Fi transport in Pulse HUD, dismisses Alt-peek on blur, and updates TakeoverBanner quiet state on setSummary', () => {
    const sidebar = new SidebarNav();
    document.body.appendChild(sidebar.element);
    const lightBtn = sidebar.element.querySelector('[data-theme-option="light"]') as HTMLButtonElement;
    const enBtn = sidebar.element.querySelector('[data-locale-option="en"]') as HTMLButtonElement;
    lightBtn.click();
    expect(document.documentElement.dataset['theme']).toBe('light');
    lightBtn.click();
    expect(document.documentElement.dataset['theme']).toBe('light');
    enBtn.click();
    expect(document.documentElement.lang).toBe('en');
    enBtn.click();
    expect(document.documentElement.lang).toBe('en');
    sidebar.dispose();

    setLocale('zh-CN');
    setTheme('dark');

    const bar = new DeviceBar();
    document.body.appendChild(bar.element);
    bar.setDevices([
      {
        ...MOCK_DEVICE,
        device_id: 'wifi-dev',
        transport: { usb_connected: false, wifi_connected: true, active_link: 'wifi_noise_ik', rtt_ms: 2 },
      },
    ]);
    // Alt opens HUD, window blur dismisses unpinned HUD (prevents Alt+Tab stuck HUD).
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Alt', bubbles: true }));
    const hud = bar.element.querySelector('[data-pulse-hud="true"]') as HTMLElement;
    expect(hud.hidden).toBe(false);
    expect(hud.textContent).toContain('Wi-Fi');
    expect(hud.textContent).not.toContain('USB 未接入');
    window.dispatchEvent(new Event('blur'));
    expect(hud.hidden).toBe(true);
    bar.dispose();

    const banner = new TakeoverBanner();
    document.body.appendChild(banner.element);
    banner.setStatus({ gate_state: 'STANDALONE_IDLE' });
    expect(banner.element.classList.contains('is-quiet')).toBe(true);
    banner.setSummary({
      device_id: 'dev-1',
      started_at_ms: 1000,
      ended_at_ms: 4000,
      duration_ms: 3000,
      substate_before: 'HMOS_ONLINE',
      substate_after: 'HMOS_ONLINE',
      non_secret_input_count: 3,
      privacy_blanked_intervals: 0,
      window_transitions: [],
      human_note: 'done',
    });
    expect(banner.element.classList.contains('is-quiet')).toBe(false);
    banner.setSummary(null);
    expect(banner.element.classList.contains('is-quiet')).toBe(true);
    banner.dispose();
  });

  it('positions monotonic uptime pts_us redaction segments proportionally, deduplicates QuickLogView history, clamps MiniPipDock on resize, and enforces single Apple Blue CTA', () => {
    // 1) Monotonic device uptime (3h = 10,800s) redaction timeline must NOT crush segments at 99.5%.
    const forensic = new ForensicDrawer();
    document.body.appendChild(forensic.element);
    forensic.setBundle({
      bundle_id: 'fb-uptime',
      bundle_dir: '/var/lib/uniodeck/fb-uptime',
      summary_path: '/var/lib/uniodeck/fb-uptime/SUMMARY.md',
      shareable_dir: '/var/lib/uniodeck/fb-uptime/shareable',
      raw_private_dir: '/var/lib/uniodeck/fb-uptime/raw_private',
      sha256sums_path: '/var/lib/uniodeck/fb-uptime/SHA256SUMS',
      redaction_timeline: {
        window_sec: 60,
        clips: [{ start_pts_us: 10_800_000_000, end_pts_us: 10_860_000_000 }],
        privacy_intervals: [
          { start_pts_us: 10_810_000_000, end_pts_us: 10_822_000_000, reason: 'password_field' },
        ],
      },
    });
    const seg = forensic.element.querySelector('.redaction-bar-seg') as HTMLElement;
    const leftVal = Number.parseFloat(seg.style.left);
    const widthVal = Number.parseFloat(seg.style.width);
    expect(leftVal).toBeCloseTo(16.67, 0);
    expect(widthVal).toBeCloseTo(20.0, 0);
    expect(leftVal + widthVal).toBeLessThanOrEqual(100);
    forensic.dispose();

    // 2) QuickLogView mergeHistory deduplicates repeated history pulls.
    const ql = new QuickLogView();
    document.body.appendChild(ql.element);
    const logItem = makeLog();
    ql.mergeHistory([logItem]);
    ql.mergeHistory([logItem]);
    expect(ql.element.querySelectorAll('.quick-log-row')).toHaveLength(1);
    ql.dispose();

    // 3) MiniPipDock re-clamps dragged coordinates when viewport shrinks.
    const pip = new MiniPipDock();
    document.body.appendChild(pip.element);
    pip.setVisible(true);
    // Supply a deliberately non-standard CSS footprint in the layout-free DOM.
    pip.element.getBoundingClientRect = () => new DOMRect(0, 0, 172, 344);
    pip.element.style.left = '1700px';
    pip.element.style.top = '900px';
    Object.defineProperty(window, 'innerWidth', { value: 1024, configurable: true });
    Object.defineProperty(window, 'innerHeight', { value: 640, configurable: true });
    window.dispatchEvent(new Event('resize'));
    expect(Number.parseFloat(pip.element.style.left)).toBe(1024 - 172 - 12);
    expect(Number.parseFloat(pip.element.style.top)).toBe(640 - 344 - 12);
    pip.dispose();

    // 4) Critical CSS rules integrity check (Optical SVG, LogConsole virtual/wrap, Baseline delta pills, Capabilities scroll).
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    const cssSrc = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/styles/workbench.css`, 'utf8');
    for (const selector of [
      '.optical-quad-polygon',
      '.optical-corner-ring',
      '.optical-grid-line',
      '.touch-pointer-dot',
      '.log-virtual-rows',
      '.log-console.is-wrap .log-row',
      '.delta-pill.delta-regression',
      '.delta-pill.delta-improve',
      '.capability-grid',
      '.timeline-list',
    ]) {
      expect(cssSrc).toContain(selector);
    }
  });

  it('enforces Iron Rule 3 (<=1 visible solid Apple Blue CTA), triggers Forensics capture from toolbar CTA, forwards Track 1 /logs query params, and clears device state on switch', async () => {
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    const fetchedUrls: string[] = [];
    const devA: typeof MOCK_DEVICE = {
      ...MOCK_DEVICE,
      device_id: 'dev-alpha',
      alias: 'Alpha Phone',
    };
    const devB: typeof MOCK_DEVICE = {
      ...MOCK_DEVICE,
      device_id: 'dev-beta',
      alias: 'Beta Phone',
      transport: { usb_connected: false, wifi_connected: true, active_link: 'wifi_noise_ik', rtt_ms: 3 },
    };

    const countVisibleAccentButtons = (container: HTMLElement): number => {
      const btns = Array.from(container.querySelectorAll<HTMLElement>('.btn-accent'));
      return btns.filter((el) => {
        if (el.closest('[hidden]') !== null) return false;
        if (el.closest('.is-palette-closed') !== null) return false;
        return true;
      }).length;
    };

    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        callerSessionId: 'test:ui20-integ',
        baseUrl: 'http://127.0.0.1:17700',
        wsBaseUrl: 'ws://127.0.0.1:17700',
        token: 'a'.repeat(64),
        role: 'control',
      };
      class MockWs extends EventTarget {
        static OPEN = 1;
        static CLOSED = 3;
        readyState = 1;
        binaryType = 'arraybuffer';
        send(): void {}
        close(): void {
          this.readyState = 3;
        }
      }
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        fetchedUrls.push(url);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '2.0.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [devA, devB] }), { status: 200 });
        }
        if (url.includes('/status')) {
          const target = url.includes('dev-beta') ? devB : devA;
          return new Response(JSON.stringify({ device: target, device_id: target.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(
            JSON.stringify({
              gate_state: 'STANDALONE_IDLE',
              device_id: devA.device_id,
              external_lease: {
                state: 'unlocked',
                device_serial: null,
                holder_id: null,
                observed_at_ms: 0,
                reason: null,
                source_path: null,
              },
              live_read: false,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/forensic-bundle')) {
          return new Response(
            JSON.stringify({
              bundle_id: 'fb-alpha-01',
              bundle_dir: '/var/lib/uniodeck/fb-alpha-01',
              summary_path: '/var/lib/uniodeck/fb-alpha-01/SUMMARY.md',
              shareable_dir: '/var/lib/uniodeck/fb-alpha-01/shareable',
              raw_private_dir: '/var/lib/uniodeck/fb-alpha-01/raw_private',
              sha256sums_path: '/var/lib/uniodeck/fb-alpha-01/SHA256SUMS',
              summary_markdown: '# Alpha Forensic Summary',
              redaction_timeline: { window_sec: 60, privacy_intervals: [] },
            }),
            { status: 200 },
          );
        }
        if (url.includes('/baselines/diff')) {
          return new Response(
            JSON.stringify({
              ok: true,
              device_id: devA.device_id,
              baseline_build: 'b1',
              candidate_build: 'b2',
              overall_verdict: 'PASS',
              metrics: [
                {
                  metric: 'avg_fps',
                  unit: 'fps',
                  baseline_value: 118,
                  candidate_value: 120,
                  delta_abs: 2,
                  delta_pct: 1.7,
                  verdict: 'PASS',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/logs')) {
          return new Response(JSON.stringify({ count: 0, entries: [] }), { status: 200 });
        }
        if (url.includes('/faultlogs')) {
          return new Response(JSON.stringify({ device_id: devA.device_id, live_read: false, simulated: true, entries: [] }), { status: 200 });
        }
        if (url.includes('/pstore')) {
          return new Response(JSON.stringify({ device_id: devA.device_id, live_read: false, simulated: true, available: false, files: [] }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();

      // Mirror default: exactly 1 visible solid Apple Blue CTA (toolbar forensic button).
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Opening Cmd+K demotes toolbar CTA so strictly <= 1 solid Apple Blue button stays visible.
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      expect(countVisibleAccentButtons(root)).toBe(1);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Switching to Forensics empty hero demotes toolbar CTA -> still strictly 1 visible .btn-accent.
      app.activateWorkspace('forensics');
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Clicking toolbar CTA while already on Forensics triggers capture immediately and restores toolbar CTA.
      const toolbarCta = root.querySelector('.toolbar-primary-cta') as HTMLButtonElement;
      toolbarCta.click();
      await vi.waitFor(() => {
        expect((root.querySelector('.forensic-empty-hero') as HTMLElement).hidden).toBe(true);
      });
      expect(fetchedUrls.some((u) => u.includes('/forensic-bundle'))).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Console structured query refresh forwards tag/pid/domain/exclude to Track 1 /logs endpoint.
      app.activateWorkspace('console');
      const kwInput = root.querySelector('.log-keyword-input') as HTMLInputElement;
      kwInput.value = 'tag:DPU -tag:Noise pid:2420 domain:C01400';
      kwInput.dispatchEvent(new Event('input', { bubbles: true }));
      const refreshBtn = root.querySelector('[data-action="refresh-logs"]') as HTMLButtonElement;
      refreshBtn.click();
      await vi.waitFor(() => {
        expect(
          fetchedUrls.some(
            (u) =>
              u.includes('/logs?') &&
              u.includes('tag=dpu') &&
              u.includes('exclude_tag=noise') && !u.includes('exclude=noise') &&
              u.includes('pid=2420') &&
              u.includes('domain=c01400'),
          ),
        ).toBe(true);
      });

      // Open Lab Safety Sheet, run baseline diff, then leave Lab -> sheet must auto-close.
      app.activateWorkspace('lab');
      const baseInputs = root.querySelectorAll<HTMLInputElement>('.baseline-build-input');
      if (baseInputs[0]) baseInputs[0].value = 'b1';
      if (baseInputs[1]) baseInputs[1].value = 'b2';
      (root.querySelector('.baseline-controls button') as HTMLButtonElement).click();
      await vi.waitFor(() => {
        expect(root.querySelectorAll('.delta-pill').length).toBeGreaterThan(0);
      });
      (root.querySelector('[data-action="lab-open-lifecycle-sheet"]') as HTMLButtonElement).click();
      expect((root.querySelector('[data-lifecycle-sheet="true"]') as HTMLElement).hidden).toBe(false);
      app.activateWorkspace('mirror');
      expect((root.querySelector('[data-lifecycle-sheet="true"]') as HTMLElement).hidden).toBe(true);

      // Switching devices clears ForensicDrawer & BaselineDiffView so Alpha's artifacts never leak onto Beta.
      const betaItem = root.querySelector('[data-device-id="dev-beta"]') as HTMLButtonElement;
      betaItem.click();
      await vi.waitFor(() => {
        expect((root.querySelector('.forensic-empty-hero') as HTMLElement).hidden).toBe(false);
        expect(root.querySelectorAll('.delta-pill')).toHaveLength(0);
      });

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });

  it('guards 50,000-row LogConsole wrap mode against full DOM explosion, avoids scroll churn, and supports sliding window navigation', () => {
    const consoleComp = new LogConsole();
    document.body.appendChild(consoleComp.element);

    const baseTs = Date.UTC(2026, 3, 12, 8, 0, 0);
    const bulk: LogEntry[] = new Array(50_000);
    for (let i = 0; i < 50_000; i += 1) {
      bulk[i] = {
        source_id: 1,
        source: 'HILOG',
        level_id: 2,
        level: 'INFO',
        wall_ts_ms: baseTs + i,
        pts_us: BigInt(i * 1000),
        pid: 2420,
        tid: 2489,
        domain: 'C01400',
        tag: 'DPU',
        line: `wrapped bulk entry #${i} with extra diagnostic detail for multiline wrap validation`,
      };
    }
    consoleComp.appendBatch(bulk);
    expect(consoleComp.getFilteredCount()).toBe(50_000);

    // Enabling wrap mode must strictly cap rendered DOM rows to MAX_WRAPPED_RENDER_ROWS (500).
    const t0 = performance.now();
    consoleComp.setWrapLines(true);
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(2000);

    const rowsInitial = consoleComp.element.querySelectorAll<HTMLDivElement>('.log-row');
    expect(rowsInitial).toHaveLength(MAX_WRAPPED_RENDER_ROWS);
    expect(rowsInitial[0]?.dataset['entryIdx']).toBe(String(50_000 - MAX_WRAPPED_RENDER_ROWS));
    expect(rowsInitial[MAX_WRAPPED_RENDER_ROWS - 1]?.dataset['entryIdx']).toBe('49999');

    const notice = consoleComp.element.querySelector('[data-wrap-window-notice="true"]') as HTMLElement;
    expect(notice).not.toBeNull();
    expect(notice.textContent).toContain('49501');
    expect(notice.textContent).toContain('50000');

    // Scrolling viewport in wrap mode must NOT rebuild the 500 DOM rows on every scroll tick.
    const firstRowRef = rowsInitial[0];
    const viewport = consoleComp.element.querySelector('.log-viewport') as HTMLElement;
    viewport.scrollTop = 120;
    viewport.dispatchEvent(new Event('scroll'));
    expect(consoleComp.element.querySelector('.log-row')).toBe(firstRowRef);

    // Stepping earlier shifts the sliding window cleanly while keeping DOM count capped at 500.
    const earlierBtn = consoleComp.element.querySelector('[data-action="wrap-load-earlier"]') as HTMLButtonElement;
    expect(earlierBtn).not.toBeNull();
    earlierBtn.click();
    const rowsEarlier = consoleComp.element.querySelectorAll<HTMLDivElement>('.log-row');
    expect(rowsEarlier).toHaveLength(MAX_WRAPPED_RENDER_ROWS);
    expect(rowsEarlier[0]?.dataset['entryIdx']).toBe(String(50_000 - MAX_WRAPPED_RENDER_ROWS * 2));
    expect(rowsEarlier[MAX_WRAPPED_RENDER_ROWS - 1]?.dataset['entryIdx']).toBe(
      String(50_000 - MAX_WRAPPED_RENDER_ROWS - 1),
    );
    expect(consoleComp.element.querySelector('[data-action="wrap-load-newer"]')).not.toBeNull();

    // Jumping back to latest restores tail window and selecting last row opens the exact entry in detail drawer.
    (consoleComp.element.querySelector('[data-action="wrap-jump-latest"]') as HTMLButtonElement).click();
    const rowsTail = consoleComp.element.querySelectorAll<HTMLDivElement>('.log-row');
    expect(rowsTail).toHaveLength(MAX_WRAPPED_RENDER_ROWS);
    const lastRow = rowsTail[MAX_WRAPPED_RENDER_ROWS - 1]!;
    expect(lastRow.dataset['entryIdx']).toBe('49999');
    lastRow.click();
    const detailBody = consoleComp.element.querySelector('.log-detail-body') as HTMLElement;
    expect(detailBody.textContent).toContain('wrapped bulk entry #49999');

    // Datasets <= MAX_WRAPPED_RENDER_ROWS show no window guard notice.
    consoleComp.clear();
    consoleComp.append(makeLog({ line: 'small single wrapped entry' }));
    expect(consoleComp.element.querySelector('[data-wrap-window-notice="true"]')).toBeNull();
    expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(1);

    consoleComp.dispose();
  });

  it('coordinates DPMS screen-off wake CTA under Iron Rule 3, dynamically adapts LogConsole Mini-PiP avoidance, and validates CSS polish contracts', async () => {
    // 1) TelemetryPanel renders 3 single-row structured metric items without losing server stream_stats priority.
    const panel = new TelemetryPanel();
    document.body.appendChild(panel.element);
    panel.setClientRenderStats({
      clientDroppedFrames: 0,
      bitrateKbps: 120000,
      frameIntervalMs: 8.3,
      decodeRenderMs: 1.74,
    });
    panel.setServerStreamStats({
      inbound_bitrate_kbps: 8420,
      frame_interval_ms_x10: 83,
      inbound_frames_total: 2048,
    });
    const streamItems = panel.element.querySelectorAll('.telemetry-stream-bar .telemetry-stream-item');
    expect(streamItems).toHaveLength(3);
    expect(streamItems[0]?.textContent).toContain('8.42 Mbps');
    expect(streamItems[1]?.textContent).toContain('8.3 ms');
    expect(streamItems[2]?.textContent).toContain('1.74 ms');
    setLocale('en');
    expect(panel.element.querySelectorAll('.telemetry-stream-bar .telemetry-stream-item')).toHaveLength(3);
    expect(Array.from(streamItems, item => item.querySelector('.telemetry-stream-k')?.textContent))
      .toEqual(['Inbound bitrate', 'Inbound interval', 'Decode & draw']);
    setLocale('zh-CN');
    panel.dispose();

    // 2) CSS integrity checks for light/dark selected log contrast, single-row stream bar, workspace-scoped Lab Sheet, and dynamic PiP avoidance.
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    const cssSrc = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/styles/workbench.css`, 'utf8');
    for (const snippet of [
      '--log-selected-meta: #1e3a5f;',
      '.log-row.is-selected .log-col-ts,',
      '.log-row.is-selected .log-col-src {',
      '.telemetry-stream-item {',
      '.log-detail-drawer.has-pip-avoidance {',
      '.log-wrap-window-notice {',
    ]) {
      expect(cssSrc).toContain(snippet);
    }
    const sheetBlockMatch = /\.lifecycle-sheet-backdrop\s*\{[^}]+\}/.exec(cssSrc);
    expect(sheetBlockMatch).not.toBeNull();
    expect(sheetBlockMatch![0]).toContain('position: absolute;');
    expect(sheetBlockMatch![0]).not.toContain('position: fixed;');

    // 3) Full UnioDeckApp integration: DPMS screen-off CTA coordination + dynamic Mini-PiP detail drawer avoidance.
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    let wsInstance: (EventTarget & { readyState: number; send: (d: unknown) => void; close: () => void }) | null = null;
    const countVisibleAccentButtons = (container: HTMLElement): number => {
      const btns = Array.from(container.querySelectorAll<HTMLElement>('.btn-accent'));
      return btns.filter((el) => {
        if (el.closest('[hidden]') !== null) return false;
        if (el.closest('.is-palette-closed') !== null) return false;
        return true;
      }).length;
    };

    try {
      Object.defineProperty(window, 'innerWidth', { value: 1440, configurable: true });
      Object.defineProperty(window, 'innerHeight', { value: 900, configurable: true });
      window.__UNIODECK_BOOTSTRAP__ = {
        callerSessionId: 'test:ui20-dpms-pip',
        baseUrl: 'http://127.0.0.1:17700',
        wsBaseUrl: 'ws://127.0.0.1:17700',
        token: 'a'.repeat(64),
        role: 'control',
      };
      class MockWs extends EventTarget {
        static OPEN = 1;
        static CLOSED = 3;
        readyState = 1;
        binaryType = 'arraybuffer';
        constructor() {
          super();
          wsInstance = this;
          queueMicrotask(() => {
            this.dispatchEvent(new Event('open'));
          });
        }
        send(): void {
          queueMicrotask(() => {
            this.dispatchEvent(
              new MessageEvent('message', {
                data: JSON.stringify({
                  type: 'auth_ok',
                  negotiated_video: 'mjpeg-delta',
                  gate_state: 'STANDALONE_IDLE',
                }),
              }),
            );
          });
        }
        close(): void {
          this.readyState = 3;
        }
      }
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '2.0.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [MOCK_DEVICE] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: MOCK_DEVICE, device_id: MOCK_DEVICE.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(
            JSON.stringify({
              gate_state: 'STANDALONE_IDLE',
              device_id: MOCK_DEVICE.device_id,
              external_lease: {
                state: 'unlocked',
                device_serial: null,
                holder_id: null,
                observed_at_ms: 0,
                reason: null,
                source_path: null,
              },
              live_read: false,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/logs')) {
          return new Response(JSON.stringify({ count: 1, entries: [makeLog()] }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();
      await vi.waitFor(() => expect(wsInstance).not.toBeNull());

      const toolbarCta = root.querySelector('.toolbar-primary-cta') as HTMLButtonElement;
      const wakeBtn = root.querySelector('[data-action="wake-screen"]') as HTMLButtonElement;
      const detailDrawer = root.querySelector('[data-log-detail-drawer="true"]') as HTMLElement;

      // Baseline Mirror awake: toolbar CTA is the sole .btn-accent; Mini-PiP hidden -> no drawer avoidance.
      expect(countVisibleAccentButtons(root)).toBe(1);
      expect(toolbarCta.classList.contains('btn-accent')).toBe(true);
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(false);

      // Push DPMS screen-off telemetry over WS device_status -> wake overlay shows & toolbar CTA auto-demotes!
      wsInstance!.dispatchEvent(
        new MessageEvent('message', {
          data: JSON.stringify({
            type: 'device_status',
            device: MOCK_DEVICE,
            telemetry: {
              ...makeTelemetry({ primary_dpms_on: false, brightness_primary: 0 }),
              pts_us: 5000,
            },
          }),
        }),
      );
      expect((root.querySelector('.screen-off-overlay') as HTMLElement).hidden).toBe(false);
      expect(wakeBtn.classList.contains('btn-accent')).toBe(true);
      expect(toolbarCta.classList.contains('btn-accent')).toBe(false);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Opening Cmd+K while screen-off keeps Cmd+K Send as a refined non-accent return icon button -> strictly 1 .btn-accent remains (wakeBtn).
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      const cmdkSendBtn = root.querySelector('[data-action="send-utf8"]') as HTMLButtonElement;
      expect(cmdkSendBtn.classList.contains('btn-accent')).toBe(false);
      expect(cmdkSendBtn.classList.contains('cmdk-return-btn')).toBe(true);
      expect(wakeBtn.classList.contains('btn-accent')).toBe(true);
      expect(toolbarCta.classList.contains('btn-accent')).toBe(false);
      expect((root.querySelector('.stage-column') as HTMLElement).classList.contains('is-cmdk-open')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect((root.querySelector('.stage-column') as HTMLElement).classList.contains('is-cmdk-open')).toBe(false);
      expect(wakeBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Switching to Console while screen-off reparents surface into Mini-PiP: wake button demotes, toolbar regains sole accent.
      app.activateWorkspace('console');
      expect(wakeBtn.classList.contains('btn-accent')).toBe(false);
      expect(toolbarCta.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Detail drawer Mini-PiP dynamic avoidance:
      // 1) Expanded & docked at bottom-right -> avoidance enabled.
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(true);
      // 2) Collapsed -> releases full width!
      (root.querySelector('[data-action="pip-collapse"]') as HTMLButtonElement).click();
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(false);
      // 3) Re-expanded -> snaps back to bottom-right -> avoidance re-enabled.
      (root.querySelector('[data-action="pip-expand"]') as HTMLButtonElement).click();
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(true);
      // 4) Dragged away from bottom-right to top-left -> releases full width!
      const dragHandle = root.querySelector('[data-pip-drag-handle="true"]') as HTMLElement;
      const pipDock = root.querySelector('.mini-pip-dock') as HTMLElement;
      pipDock.getBoundingClientRect = () =>
        ({ left: 1260, top: 560, right: 1418, bottom: 878, width: 158, height: 318, x: 1260, y: 560, toJSON: () => ({}) }) as DOMRect;
      dragHandle.dispatchEvent(new MouseEvent('pointerdown', { clientX: 1280, clientY: 575, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointermove', { clientX: 140, clientY: 95, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointerup', { clientX: 140, clientY: 95, bubbles: true }));
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(false);
      // 5) Dragged back into bottom-right zone -> avoidance re-enabled!
      pipDock.getBoundingClientRect = () =>
        ({ left: 120, top: 80, right: 278, bottom: 398, width: 158, height: 318, x: 120, y: 80, toJSON: () => ({}) }) as DOMRect;
      dragHandle.dispatchEvent(new MouseEvent('pointerdown', { clientX: 140, clientY: 95, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointermove', { clientX: 1280, clientY: 575, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointerup', { clientX: 1280, clientY: 575, bubbles: true }));
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(true);

      // Switching to Forensics empty hero while screen-off -> only hero CTA has .btn-accent.
      app.activateWorkspace('forensics');
      expect(countVisibleAccentButtons(root)).toBe(1);

      // Returning to Mirror & waking DPMS restores toolbar CTA cleanly.
      app.activateWorkspace('mirror');
      expect(wakeBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);
      wsInstance!.dispatchEvent(
        new MessageEvent('message', {
          data: JSON.stringify({
            type: 'device_status',
            device: MOCK_DEVICE,
            telemetry: {
              ...makeTelemetry({ primary_dpms_on: true, brightness_primary: 2400 }),
              pts_us: 6000,
            },
          }),
        }),
      );
      expect((root.querySelector('.screen-off-overlay') as HTMLElement).hidden).toBe(true);
      expect(toolbarCta.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });

  it('prevents LogConsole wrap-mode scroll jump, DOM churn on live append, paused-tail drift, and ring-buffer eviction jumps', () => {
    vi.useFakeTimers();
    try {
      const consoleComp = new LogConsole();
      document.body.appendChild(consoleComp.element);

      const baseTs = Date.UTC(2026, 3, 12, 9, 0, 0);
      const initial: LogEntry[] = [];
      for (let i = 0; i < 1200; i += 1) {
        initial.push({
          source_id: 1,
          source: 'HILOG',
          level_id: 2,
          level: 'INFO',
          wall_ts_ms: baseTs + i * 10,
          pts_us: BigInt(i * 1000),
          pid: 2420,
          tid: 2489,
          domain: 'C01400',
          tag: 'DPU',
          line: `wrap-edge entry #${i} https://example.com/${'a'.repeat(160)}`,
        });
      }
      consoleComp.appendBatch(initial);

      const viewport = consoleComp.element.querySelector('.log-viewport') as HTMLElement;
      const followBtn = consoleComp.element.querySelector('[data-action="follow-tail"]') as HTMLButtonElement;

      // 1) Turn off follow-tail, scroll to row 200 (scrollTop=4800), toggle wrap ON -> scrollTop resets to 0 & anchors at 201..700.
      followBtn.click();
      viewport.scrollTop = 4800;
      viewport.dispatchEvent(new Event('scroll'));
      consoleComp.setWrapLines(true);

      expect(viewport.scrollTop).toBe(0);
      const midNotice = consoleComp.element.querySelector('[data-wrap-window-notice="true"]') as HTMLElement;
      expect(midNotice.textContent).toContain('201');
      expect(midNotice.textContent).toContain('700');
      expect(consoleComp.element.querySelectorAll('.log-row')).toHaveLength(MAX_WRAPPED_RENDER_ROWS);

      // 2) Live append while reading frozen mid window keeps ALL 500 .log-row DOM nodes identical (zero DOM churn) and updates total in notice.
      const firstRowBefore = consoleComp.element.querySelector('.log-row') as HTMLDivElement;
      vi.advanceTimersByTime(300);
      for (let k = 0; k < 5; k += 1) {
        consoleComp.append({
          source_id: 1,
          source: 'HILOG',
          level_id: 2,
          level: 'INFO',
          wall_ts_ms: baseTs + 20_000 + k * 10,
          pts_us: BigInt(20_000 + k),
          line: `live_while_reading_mid_${k}`,
        });
      }
      vi.advanceTimersByTime(300);
      expect(consoleComp.element.querySelector('.log-row')).toBe(firstRowBefore);
      expect(
        (consoleComp.element.querySelector('[data-wrap-window-notice="true"]') as HTMLElement).textContent,
      ).toContain('1205');

      // 3) Turning wrap OFF while !autoScroll restores virtual scrollTop back to row 200 (4800px).
      consoleComp.setWrapLines(false);
      expect(viewport.scrollTop).toBe(200 * 24);

      // 4) Jump to latest in wrap mode, then disable follow-tail -> incoming live logs must NOT drift the tail window!
      consoleComp.setWrapLines(true);
      (consoleComp.element.querySelector('[data-action="wrap-jump-latest"]') as HTMLButtonElement).click();
      expect(followBtn.classList.contains('active')).toBe(true);
      followBtn.click();
      expect(followBtn.classList.contains('active')).toBe(false);
      const lastRowBefore = consoleComp.element.querySelector('.log-row:last-child') as HTMLDivElement;
      const lastTextBefore = lastRowBefore.textContent;

      vi.advanceTimersByTime(300);
      for (let k = 0; k < 4; k += 1) {
        consoleComp.append({
          source_id: 1,
          source: 'HILOG',
          level_id: 2,
          level: 'INFO',
          wall_ts_ms: baseTs + 30_000 + k * 10,
          pts_us: BigInt(30_000 + k),
          line: `live_tail_paused_${k}`,
        });
      }
      vi.advanceTimersByTime(300);
      expect(consoleComp.element.querySelector('.log-row:last-child')).toBe(lastRowBefore);
      expect(consoleComp.element.querySelector('.log-row:last-child')?.textContent).toBe(lastTextBefore);
      expect(consoleComp.element.querySelector('[data-action="wrap-load-newer"]')).not.toBeNull();

      // 5) Ring-buffer front eviction (50,000 + 5,000) preserves frozen wrap anchor instead of jumping 5,000 rows forward.
      consoleComp.setWrapLines(false);
      consoleComp.clear();
      const bulk50k: LogEntry[] = new Array(50_000);
      for (let i = 0; i < 50_000; i += 1) {
        bulk50k[i] = {
          source_id: 1,
          source: 'HILOG',
          level_id: 2,
          level: 'INFO',
          wall_ts_ms: baseTs + 100_000 + i,
          pts_us: BigInt(100_000 + i),
          line: `evict_entry_${i}`,
        };
      }
      consoleComp.appendBatch(bulk50k);
      if (followBtn.classList.contains('active')) followBtn.click();
      viewport.scrollTop = 10_000 * 24;
      viewport.dispatchEvent(new Event('scroll'));
      consoleComp.setWrapLines(true);
      expect(consoleComp.element.querySelector('.log-row')?.textContent).toContain('evict_entry_10000');
      // Push 5,000 more entries to trigger front eviction of entries 0..4999.
      for (let i = 50_000; i < 55_000; i += 1) {
        consoleComp.append({
          source_id: 1,
          source: 'HILOG',
          level_id: 2,
          level: 'INFO',
          wall_ts_ms: baseTs + 100_000 + i,
          pts_us: BigInt(100_000 + i),
          line: `evict_entry_${i}`,
        });
      }
      vi.advanceTimersByTime(300);
      // Anchor must remain on evict_entry_10000 (now shifted to index 5000), NOT jump to evict_entry_15000!
      expect(consoleComp.element.querySelector('.log-row')?.textContent).toContain('evict_entry_10000');

      consoleComp.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it('enforces Iron Rule 3 across Optical Calibrate + Cmd+K + SnapshotModal + Secondary DPMS, clamps Mini-PiP after hidden resize, and guards CSS z-index and WCAG contrast', async () => {
    // 1) CSS z-index layering & WCAG AA selected log level contrast tokens.
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    const cssSrc = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/styles/workbench.css`, 'utf8');
    for (const snippet of [
      '--log-selected-lvl-info: #156d2c;',
      '--log-selected-lvl-warn: #944200;',
      '--log-selected-lvl-error: #b80012;',
      '--log-selected-lvl-error: #ff968e;',
      '.log-row.is-selected.log-lvl-info .log-col-lvl {',
      'overflow-wrap: anywhere;',
    ]) {
      expect(cssSrc).toContain(snippet);
    }
    const toolbarMatch = /\.unified-toolbar\s*\{[^}]+\}/.exec(cssSrc);
    const sidebarMatch = /\.workbench-sidebar\s*\{[^}]+\}/.exec(cssSrc);
    const sheetMatch = /\.lifecycle-sheet-backdrop\s*\{[^}]+\}/.exec(cssSrc);
    const pipMatch = /\.mini-pip-dock\s*\{[^}]+\}/.exec(cssSrc);
    const takeoverMatch = /\.takeover-banner\s*\{[^}]+\}/.exec(cssSrc);
    const zOf = (block: string) => Number(/z-index:\s*(\d+)/.exec(block)?.[1] ?? -1);
    expect(zOf(toolbarMatch![0])).toBeGreaterThan(zOf(sheetMatch![0]));
    expect(zOf(sidebarMatch![0])).toBeGreaterThan(zOf(sheetMatch![0]));
    expect(zOf(sheetMatch![0])).toBeGreaterThan(zOf(pipMatch![0]));
    expect(takeoverMatch![0]).not.toContain('z-index:');

    // 2) Full UnioDeckApp integration: Optical Calibrate + Cmd+K + SnapshotModal + Mini-PiP hidden resize.
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    const origCreateUrl = URL.createObjectURL;
    const origRevokeUrl = URL.revokeObjectURL;
    let wsInstance: (EventTarget & { readyState: number; send: (d: unknown) => void; close: () => void }) | null = null;
    const countVisibleAccentButtons = (container: HTMLElement): number => {
      const btns = Array.from(container.querySelectorAll<HTMLElement>('.btn-accent, .btn-primary'));
      return btns.filter((el) => {
        if (el.closest('[hidden]') !== null) return false;
        if (el.closest('.is-palette-closed') !== null) return false;
        return true;
      }).length;
    };

    try {
      URL.createObjectURL = vi.fn(() => 'blob:mock-snap');
      URL.revokeObjectURL = vi.fn();
      Object.defineProperty(window, 'innerWidth', { value: 1440, configurable: true });
      Object.defineProperty(window, 'innerHeight', { value: 900, configurable: true });
      window.__UNIODECK_BOOTSTRAP__ = {
        callerSessionId: 'test:ui20-cta-matrix',
        baseUrl: 'http://127.0.0.1:17701',
        wsBaseUrl: 'ws://127.0.0.1:17701',
        token: 'a'.repeat(64),
        role: 'control',
      };
      class MockWs extends EventTarget {
        static OPEN = 1;
        static CLOSED = 3;
        readyState = 1;
        binaryType = 'arraybuffer';
        constructor() {
          super();
          wsInstance = this;
          queueMicrotask(() => this.dispatchEvent(new Event('open')));
        }
        send(): void {
          queueMicrotask(() => {
            this.dispatchEvent(
              new MessageEvent('message', {
                data: JSON.stringify({
                  type: 'auth_ok',
                  negotiated_video: 'mjpeg-delta',
                  gate_state: 'STANDALONE_IDLE',
                }),
              }),
            );
          });
        }
        close(): void {
          this.readyState = 3;
        }
      }
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '2.0.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [MOCK_DEVICE] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: MOCK_DEVICE, device_id: MOCK_DEVICE.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(JSON.stringify({ gate_state: 'STANDALONE_IDLE', device_id: MOCK_DEVICE.device_id, external_lease: { state: 'unlocked' }, live_read: false }), { status: 200 });
        }
        if (url.endsWith('/api/v1/physical/cameras')) {
          return new Response(JSON.stringify({ cameras: [{ camera_id: 'cam-0', name: 'Cam 0', available: true, width: 1920, height: 1080 }] }), { status: 200 });
        }
        if (url.includes('/physical/calibration')) {
          return new Response(JSON.stringify({ ok: true, device_id: MOCK_DEVICE.device_id, camera_id: 'cam-0', calibration: null }), { status: 200 });
        }
        if (url.includes('/physical/snapshot')) {
          return new Response(JSON.stringify({ ok: true, available: true, calibrated: false, camera_id: 'cam-0', verdict: 'uncalibrated' }), { status: 200 });
        }
        if (url.endsWith('/capture')) {
          return new Response(
            JSON.stringify({
              ok: true,
              image_path: '/var/lib/uniodeck/snap.png',
              image_url: '/api/v1/devices/dev-01/capture/image?path=snap.png',
              width: 1440,
              height: 3200,
              privacy_blanked: false,
            }),
            { status: 200 },
          );
        }
        if (url.includes('/capture/image')) {
          return new Response(new Uint8Array([137, 80, 78, 71]), { status: 200, headers: { 'Content-Type': 'image/png' } });
        }
        if (url.includes('/logs')) {
          return new Response(JSON.stringify({ count: 1, entries: [makeLog()] }), { status: 200 });
        }
        return new Response('{}', { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();
      await vi.waitFor(() => expect(wsInstance).not.toBeNull());

      // A) Optical Calibrate + Cmd+K simultaneously must stay strictly <= 1 visible .btn-accent!
      (root.querySelector('[data-action="more-menu"]') as HTMLButtonElement).click();
      (root.querySelector('[data-action="more-optical"]') as HTMLButtonElement).click();
      (root.querySelector('[data-optical-mode="calibrate"]') as HTMLButtonElement).click();
      const saveCalBtn = root.querySelector('[data-action="optical-save-calibration"]') as HTMLButtonElement;
      const sendBtn = root.querySelector('[data-action="send-utf8"]') as HTMLButtonElement;
      expect(saveCalBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      expect(sendBtn.classList.contains('btn-accent')).toBe(false);
      expect(sendBtn.classList.contains('cmdk-return-btn')).toBe(true);
      expect(saveCalBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect(saveCalBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // B) Opening SnapshotModal while Optical Calibrate is active demotes saveCalBtn -> only download CTA is blue!
      (root.querySelector('[data-action="snapshot"]') as HTMLButtonElement).click();
      await vi.waitFor(() =>
        expect((root.querySelector('.snapshot-modal-backdrop') as HTMLElement).hidden).toBe(false),
      );
      expect(saveCalBtn.classList.contains('btn-accent')).toBe(false);
      expect(countVisibleAccentButtons(root)).toBe(1);
      // Pressing Cmd+K while SnapshotModal is open must be ignored and keep visible accents === 1.
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      expect(countVisibleAccentButtons(root)).toBe(1);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect(saveCalBtn.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // C) Forensics empty hero + SnapshotModal -> hero demotes, restores on close.
      app.activateWorkspace('forensics');
      const heroCta = root.querySelector('.forensic-hero-cta') as HTMLButtonElement;
      expect(heroCta.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);
      (root.querySelector('[data-action="snapshot"]') as HTMLButtonElement).click();
      await vi.waitFor(() =>
        expect((root.querySelector('.snapshot-modal-backdrop') as HTMLElement).hidden).toBe(false),
      );
      expect(heroCta.classList.contains('btn-accent')).toBe(false);
      expect(countVisibleAccentButtons(root)).toBe(1);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect(heroCta.classList.contains('btn-accent')).toBe(true);
      expect(countVisibleAccentButtons(root)).toBe(1);

      // D) Dual-screen secondary surface DPMS screen-off must never create a second solid blue CTA.
      const dualStage = new DualScreenStage();
      document.body.appendChild(dualStage.element);
      dualStage.setCapabilities({
        tier: 'TIER_PORTABLE_2B',
        display_primary: true,
        display_secondary: true,
        max_fps: 120,
        primary_width: 1440,
        primary_height: 3200,
        secondary_width: 1080,
        secondary_height: 1920,
        audio_loopback: false,
        input_uinput: true,
        utf8_ime: true,
        clipboard_bidi: true,
        atomic_privacy_blank: true,
        kmsg_pstore: false,
        avc_mode: 'permissive',
        details: [],
      });
      dualStage.toggleSecondary();
      dualStage.setPrimaryDisplayPowerState(false, 0);
      dualStage.setSecondaryDisplayPowerState(false, 0);
      expect(dualStage.isPrimaryScreenOffVisible).toBe(true);
      expect(dualStage.isSecondaryScreenOffVisible).toBe(true);
      // Secondary surface wake button starts demoted so primary + secondary off has at most 1 .btn-accent.
      expect(countVisibleAccentButtons(dualStage.element)).toBe(1);
      dualStage.dispose();

      // E) Mini-PiP dragged to top-right at 1440x900, hidden on Mirror, window shrinks to 960x700 -> re-clamped on Console!
      app.activateWorkspace('console');
      const dragHandle = root.querySelector('[data-pip-drag-handle="true"]') as HTMLElement;
      const pipDock = root.querySelector('.mini-pip-dock') as HTMLElement;
      pipDock.getBoundingClientRect = () =>
        ({ left: 1260, top: 560, right: 1418, bottom: 878, width: 158, height: 318, x: 1260, y: 560, toJSON: () => ({}) }) as DOMRect;
      dragHandle.dispatchEvent(new MouseEvent('pointerdown', { clientX: 1280, clientY: 575, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointermove', { clientX: 1260, clientY: 85, bubbles: true }));
      window.dispatchEvent(new MouseEvent('pointerup', { clientX: 1260, clientY: 85, bubbles: true }));
      expect(Number.parseFloat(pipDock.style.left)).toBe(1240);

      app.activateWorkspace('mirror');
      Object.defineProperty(window, 'innerWidth', { value: 960, configurable: true });
      Object.defineProperty(window, 'innerHeight', { value: 700, configurable: true });
      window.dispatchEvent(new Event('resize'));
      app.activateWorkspace('console');
      expect(Number.parseFloat(pipDock.style.left)).toBe(960 - 158 - 12);

      app.dispose();
    } finally {
      URL.createObjectURL = origCreateUrl;
      URL.revokeObjectURL = origRevokeUrl;
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });

  it('verifies all 8 Apple Design Director polish upgrades (Pulse HUD, Optical footer, Cmd+K blue stability, Lab Inset Grouped sheet, Mini-PiP drawer lift, Forensics paths, Fault prefetch badge, Log toolbar unity)', async () => {
    // 1) Forensics smart middle-ellipsis paths & re-archive secondary button + Markdown summary highlighting
    expect(formatMiddleEllipsisPath('/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/SUMMARY.md')).toBe(
      '/var/lib/.../SUMMARY.md',
    );
    expect(formatMiddleEllipsisPath('/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/shareable')).toBe(
      '/var/lib/.../shareable',
    );
    expect(formatMiddleEllipsisPath('/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/raw_private')).toBe(
      '/var/lib/.../raw_private',
    );
    expect(formatMiddleEllipsisPath('/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/SHA256SUMS')).toBe(
      '/var/lib/.../SHA256SUMS',
    );

    const forensic = new ForensicDrawer();
    const inlineBtn = forensic.element.querySelector('[data-action="capture-forensic"]') as HTMLButtonElement;
    expect(inlineBtn.textContent).toContain('60 秒取证');
    forensic.setBundle({
      bundle_id: 'fb-20260412-144120-a91c',
      bundle_dir: '/var/lib/uniodeck/forensics/fb-20260412-144120-a91c',
      summary_path: '/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/SUMMARY.md',
      shareable_dir: '/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/shareable',
      raw_private_dir: '/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/raw_private',
      sha256sums_path: '/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/SHA256SUMS',
      summary_markdown: '# UnioDeck 60s Forensic Archive Summary\n- Device: Reference Pro 5G',
    });
    expect(inlineBtn.textContent).toContain('按窗口重新归档');
    const pathVals = Array.from(forensic.element.querySelectorAll<HTMLElement>('.kv-path-val')).map((el) => ({
      text: el.textContent,
      full: el.dataset['fullPath'],
    }));
    expect(new Set(pathVals.map((p) => p.text)).size).toBe(pathVals.length);
    expect(pathVals[1]?.text).toBe('/var/lib/.../SUMMARY.md');
    expect(pathVals[1]?.full).toBe('/var/lib/uniodeck/forensics/fb-20260412-144120-a91c/SUMMARY.md');
    expect(forensic.element.querySelector('.md-summary-heading')?.textContent).toContain('# UnioDeck');
    expect(forensic.element.querySelector('.md-summary-key')?.textContent).toBe('Device:');
    forensic.dispose();

    // 2) Lab Lifecycle Safety Sheet: macOS Toggle Switch, ms suffix unit, destructive crimson reboot button
    const rl = new RegressionLifecyclePanel();
    const toggle = rl.element.querySelector('.apple-toggle-switch input[aria-label="unattended_mode"]') as HTMLInputElement;
    expect(toggle).not.toBeNull();
    expect(rl.element.querySelector('.rl-unit-suffix')?.textContent).toBe('ms');
    const rebootBtn = rl.element.querySelector('[data-action="reboot"]') as HTMLButtonElement;
    expect(rebootBtn.classList.contains('btn-danger')).toBe(true);
    expect(rebootBtn.classList.contains('btn-warning')).toBe(false);
    rl.dispose();

    // 3) LogConsole toolbar unity (chevron source button, 3 vertical dividers, concise placeholder)
    const lc = new LogConsole();
    expect(lc.element.querySelectorAll('.log-toolbar-sep')).toHaveLength(3);
    expect(lc.element.querySelector('.log-src-dropdown-btn .log-src-dropdown-caret')).not.toBeNull();
    const searchInput = lc.element.querySelector('.log-keyword-input') as HTMLInputElement;
    expect(searchInput.placeholder.length).toBeLessThanOrEqual(36);
    lc.dispose();

    // 4) DualScreenStage: optical metrics moved from top toolbar into optical-side-footer
    const stage = new DualScreenStage();
    const topToolbar = stage.element.querySelector('.optical-loopback-toolbar') as HTMLElement;
    const sidePane = stage.element.querySelector('.optical-side-pane') as HTMLElement;
    expect(topToolbar.querySelector('[data-optical-metrics="true"]')).toBeNull();
    expect(sidePane.querySelector('.optical-side-footer [data-optical-metrics="true"]')).not.toBeNull();
    stage.dispose();

    // 5) CSS contract verification for high-opacity Pulse HUD, optical offset, dark inspector lift, wide TAG col, light PiP icon contrast
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    const cssSrc = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/styles/workbench.css`, 'utf8');
    for (const snippet of [
      'background: rgba(24, 24, 28, 0.985);',
      'background: rgba(255, 255, 255, 0.985);',
      '.workbench-main-area.is-optical-active .pulse-hud-popover {',
      '.apple-toggle-switch {',
      '.log-toolbar-sep {',
      '--log-grid-cols: 88px 66px 86px 196px 52px minmax(0, 1fr);',
      ":root[data-theme='light'] .mini-pip-btn {",
      '@media (max-width: 1480px) {',
      'background: #1c1c21;',
      'min-height: 100%;',
    ]) {
      expect(cssSrc).toContain(snippet);
    }

    // 6) Full UnioDeckApp integration: Cmd+K keeps toolbar blue, silent fault prefetch reconciles sidebar badge, Mini-PiP lifts above detail drawer
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        callerSessionId: 'test:ui20-director-polish',
        baseUrl: 'http://127.0.0.1:17702',
        wsBaseUrl: 'ws://127.0.0.1:17702',
        token: 'a'.repeat(64),
        role: 'control',
      };
      class MockWs extends EventTarget {
        static OPEN = 1;
        static CLOSED = 3;
        readyState = 1;
        binaryType = 'arraybuffer';
        constructor() {
          super();
          queueMicrotask(() => this.dispatchEvent(new Event('open')));
        }
        send(): void {
          queueMicrotask(() => {
            this.dispatchEvent(
              new MessageEvent('message', {
                data: JSON.stringify({
                  type: 'auth_ok',
                  negotiated_video: 'mjpeg-delta',
                  gate_state: 'STANDALONE_IDLE',
                }),
              }),
            );
          });
        }
        close(): void {
          this.readyState = 3;
        }
      }
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '2.0.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [MOCK_DEVICE] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: MOCK_DEVICE, device_id: MOCK_DEVICE.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(JSON.stringify({ gate_state: 'STANDALONE_IDLE', device_id: MOCK_DEVICE.device_id, external_lease: { state: 'unlocked' }, live_read: false }), { status: 200 });
        }
        if (url.includes('/faultlogs')) {
          return new Response(
            JSON.stringify({
              device_id: MOCK_DEVICE.device_id,
              live_read: true,
              simulated: false,
              entries: [
                { id: 'f1', filename: 'cppcrash-a.log', fault_type: 'cppcrash', process_name: 'rs', pid: 100, timestamp_text: '2026-04-12 10:00:00', size_bytes: 100, summary: 'crash 1' },
                { id: 'f2', filename: 'appfreeze-b.log', fault_type: 'appfreeze', process_name: 'gal', pid: 200, timestamp_text: '2026-04-12 10:01:00', size_bytes: 120, summary: 'freeze 2' },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/logs')) {
          return new Response(
            JSON.stringify({
              count: 2,
              entries: [
                {
                  source_id: 1,
                  source: 'HILOG',
                  level_id: 4,
                  level: 'ERROR',
                  wall_ts_ms: Date.UTC(2026, 3, 12, 6, 41, 10),
                  line: '04-12 14:41:10.850 2420 2489 E C01400/DPU: fence timeout',
                },
                {
                  source_id: 1,
                  source: 'HILOG',
                  level_id: 2,
                  level: 'INFO',
                  wall_ts_ms: Date.UTC(2026, 3, 12, 6, 41, 12),
                  line: '04-12 14:41:12.000 2420 2489 I C01400/DPU: recovered',
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response('{}', { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();

      // Silent prefetch reconciles sub-tab (2) & sidebar badge (1 error / 2 faults) immediately without visiting Faults!
      await vi.waitFor(() => {
        const faultsTab = root.querySelector('[data-console-subtab="faults"]') as HTMLButtonElement;
        expect(faultsTab.textContent).toContain('(2)');
      });
      const sidebarBadge = root.querySelector('.sidebar-nav-badge') as HTMLElement;
      expect(sidebarBadge.textContent).toBe('1 / 2');
      expect(sidebarBadge.dataset['liveErrors']).toBe('1');
      expect(sidebarBadge.dataset['faultCount']).toBe('2');

      // Opening Cmd+K in Mirror mode keeps toolbar 60s Forensics solid Apple Blue!
      const toolbarCta = root.querySelector('.toolbar-primary-cta') as HTMLButtonElement;
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true }));
      expect(toolbarCta.classList.contains('btn-accent')).toBe(true);
      expect((root.querySelector('[data-action="send-utf8"]') as HTMLElement).classList.contains('btn-accent')).toBe(false);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));

      // Opening detail drawer in Console lifts docked Mini-PiP 12px above drawer & releases drawer padding!
      app.activateWorkspace('console');
      const pipDock = root.querySelector('.mini-pip-dock') as HTMLElement;
      const detailDrawer = root.querySelector('[data-log-detail-drawer="true"]') as HTMLElement;
      (root.querySelector('.log-row') as HTMLElement).click();
      expect(detailDrawer.hidden).toBe(false);
      expect(pipDock.dataset['liftedForDrawer']).toBe('true');
      expect(pipDock.style.bottom).toBe('194px');
      expect(detailDrawer.classList.contains('has-pip-avoidance')).toBe(false);

      // Closing detail drawer settles Mini-PiP back to default bottom dock
      (root.querySelector('[data-action="detail-close"]') as HTMLButtonElement).click();
      expect(detailDrawer.hidden).toBe(true);
      expect(pipDock.dataset['liftedForDrawer']).toBe('false');
      expect(pipDock.style.bottom).toBe('');

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });
});
