// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FLAG_KEYFRAME,
  MuxChannel,
  UnioDeckClient,
  type CapabilityManifest,
  type LogEntry,
  type PhysicalDisplayHealthSnapshot,
  type TelemetrySnapshot,
} from '../src/api/client';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { InputBarUtf8 } from '../src/components/InputBarUtf8';
import {
  isKernelRoutinePollingNoise,
  isRoutineSystemNoise,
  LogConsole,
} from '../src/components/LogConsole';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { setLocale, t } from '../src/i18n';
import { MjpegVideoDecoder } from '../src/video/mjpeg_decoder';
import {
  WebGlYuvVideoDecoder,
  YUV420P_FLAG_BT709,
  YUV420P_HEADER_LEN,
} from '../src/video/webgl_yuv_decoder';

function buildYuv420pFrame(width: number, height: number, fillY = 0xeb): Uint8Array {
  const uvW = width >> 1;
  const uvH = height >> 1;
  const yLen = width * height;
  const uvLen = uvW * uvH;
  const buf = new Uint8Array(YUV420P_HEADER_LEN + yLen + uvLen * 2);
  buf[0] = 0x59;
  buf[1] = 0x55;
  buf[2] = 0x31;
  buf[3] = 0x32;
  const view = new DataView(buf.buffer);
  view.setUint16(4, width, true);
  view.setUint16(6, height, true);
  view.setUint16(8, width, true);
  view.setUint16(10, YUV420P_FLAG_BT709, true);
  buf.fill(fillY, YUV420P_HEADER_LEN, YUV420P_HEADER_LEN + yLen);
  buf.fill(0x80, YUV420P_HEADER_LEN + yLen);
  return buf;
}

function createMockWebGlContext() {
  return {
    VERTEX_SHADER: 0x8b31,
    FRAGMENT_SHADER: 0x8b30,
    COMPILE_STATUS: 0x8b81,
    LINK_STATUS: 0x8b82,
    ARRAY_BUFFER: 0x8892,
    STATIC_DRAW: 0x88e4,
    FLOAT: 0x1406,
    TEXTURE_2D: 0x0de1,
    TEXTURE0: 0x84c0,
    TEXTURE_MIN_FILTER: 0x2801,
    TEXTURE_MAG_FILTER: 0x2800,
    TEXTURE_WRAP_S: 0x2802,
    TEXTURE_WRAP_T: 0x2803,
    LINEAR: 0x2601,
    CLAMP_TO_EDGE: 0x812f,
    UNPACK_ALIGNMENT: 0x0cf5,
    UNSIGNED_BYTE: 0x1401,
    TRIANGLE_STRIP: 0x0005,
    COLOR_BUFFER_BIT: 0x4000,
    R8: 0x8229,
    RED: 0x1903,
    LUMINANCE: 0x1909,
    createShader: vi.fn(() => ({})),
    shaderSource: vi.fn(),
    compileShader: vi.fn(),
    getShaderParameter: vi.fn(() => true),
    getShaderInfoLog: vi.fn(() => ''),
    deleteShader: vi.fn(),
    createProgram: vi.fn(() => ({})),
    attachShader: vi.fn(),
    linkProgram: vi.fn(),
    getProgramParameter: vi.fn(() => true),
    getProgramInfoLog: vi.fn(() => ''),
    deleteProgram: vi.fn(),
    useProgram: vi.fn(),
    createBuffer: vi.fn(() => ({})),
    bindBuffer: vi.fn(),
    bufferData: vi.fn(),
    deleteBuffer: vi.fn(),
    getAttribLocation: vi.fn(() => 0),
    enableVertexAttribArray: vi.fn(),
    vertexAttribPointer: vi.fn(),
    createTexture: vi.fn(() => ({})),
    activeTexture: vi.fn(),
    bindTexture: vi.fn(),
    texParameteri: vi.fn(),
    texImage2D: vi.fn(),
    texSubImage2D: vi.fn(),
    deleteTexture: vi.fn(),
    getUniformLocation: vi.fn((_p: unknown, name: string) => ({ name })),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    pixelStorei: vi.fn(),
    viewport: vi.fn(),
    clearColor: vi.fn(),
    clear: vi.fn(),
    drawArrays: vi.fn(),
    flush: vi.fn(),
  };
}

function makeLog(
  source: LogEntry['source'],
  level: LogEntry['level'],
  line: string,
  wallTsMs = 1765620000000,
): LogEntry {
  return {
    source_id: source === 'KMSG' ? 2 : 1,
    source,
    level_id:
      level === 'FATAL'
        ? 5
        : level === 'ERROR'
          ? 4
          : level === 'WARN'
            ? 3
            : level === 'INFO'
              ? 2
              : 1,
    level,
    wall_ts_ms: wallTsMs,
    pts_us: BigInt(wallTsMs) * 1000n,
    line,
  };
}

const SAMPLE_CAPS: CapabilityManifest = {
  tier: 'TIER_DEV_NATIVE_1',
  display_primary: true,
  display_secondary: false,
  primary_width: 1440,
  primary_height: 3200,
  secondary_width: 0,
  secondary_height: 0,
  max_fps: 120,
  audio_loopback: true,
  input_uinput: true,
  utf8_ime: true,
  clipboard_bidi: true,
  atomic_privacy_blank: false,
  kmsg_pstore: true,
  avc_mode: 'AVC_MODE_PHASE1_LEDGER',
  details: [],
};

function makeTelemetry(overrides: Partial<TelemetrySnapshot> = {}): TelemetrySnapshot {
  return {
    battery_mv: 4180,
    current_ua: -320_000,
    temp_decidegc: 352,
    soc_pct: 84,
    dpms_flags: 0x01,
    primary_dpms_on: true,
    secondary_dpms_on: false,
    brightness_primary: 2048,
    fps_x10_primary: 120,
    fps_x10_secondary: 0,
    pd_mv: 9000,
    pd_ma: 1500,
    dropped_frames_total: 0,
    pts_us: 1_000_000n,
    ...overrides,
  };
}

describe('Station 1 UX fixes and L1 physical display health UI', () => {
  const originalRaf = globalThis.requestAnimationFrame;
  const originalCancelRaf = globalThis.cancelAnimationFrame;
  const originalGetContext = HTMLCanvasElement.prototype.getContext;
  const originalResizeObserver = globalThis.ResizeObserver;
  const originalCreateImageBitmap = globalThis.createImageBitmap;

  beforeEach(() => {
    setLocale('zh-CN');
    document.body.innerHTML = '';
    const mock2d = {
      fillStyle: '#000000',
      fillRect: vi.fn(),
      drawImage: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      closePath: vi.fn(),
      stroke: vi.fn(),
      fill: vi.fn(),
      createLinearGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
      strokeStyle: '',
      lineWidth: 1,
    };
    const mockGl = createMockWebGlContext();
    HTMLCanvasElement.prototype.getContext = ((kind: string) => {
      if (kind === 'webgl2') return mockGl;
      if (kind === '2d') return mock2d;
      return null;
    }) as unknown as typeof HTMLCanvasElement.prototype.getContext;
  });

  afterEach(() => {
    document.body.innerHTML = '';
    globalThis.requestAnimationFrame = originalRaf;
    globalThis.cancelAnimationFrame = originalCancelRaf;
    HTMLCanvasElement.prototype.getContext = originalGetContext;
    globalThis.ResizeObserver = originalResizeObserver;
    globalThis.createImageBitmap = originalCreateImageBitmap;
    vi.restoreAllMocks();
  });

  it('Task 2: avoids orphan | truncation and exposes full tooltip in lockscreen single-line toolbar', () => {
    const stage = new DualScreenStage();
    document.body.appendChild(stage.element);

    stage.setStreamMode('yuv420p-webgl', 'yu12', 'agent_usb_h264');
    stage.setCapabilities(SAMPLE_CAPS);
    stage.setPrivacyState({
      blanked: true,
      flag_secure: false,
      lockscreen_active: true,
      password_input_focused: false,
      reason: 'LOCKSCREEN',
    });

    const previewPill = stage.element.querySelector('.stage-lockscreen-preview-pill') as HTMLSpanElement;
    const metricsEl = stage.element.querySelector('.stage-stream-metrics') as HTMLSpanElement;
    const segs = Array.from(metricsEl.querySelectorAll('.stage-metric-seg')) as HTMLSpanElement[];

    expect(previewPill.hidden).toBe(false);
    expect(previewPill.textContent).toBe('锁屏预览中 (AI 与取证已屏蔽)');
    expect(previewPill.title).toContain('AI 截屏');
    expect(segs.length).toBe(4);
    expect(segs[0]?.classList.contains('is-shrinkable')).toBe(true);
    expect(segs[1]?.classList.contains('is-shrinkable')).toBe(true);
    expect(segs[2]?.classList.contains('is-pinned')).toBe(true);
    expect(segs[3]?.classList.contains('is-pinned')).toBe(true);
    expect(metricsEl.textContent).not.toContain('|');
    expect(segs[2]?.hidden).toBe(true);
    expect(segs[3]?.hidden).toBe(true);

    stage.dispose();
  });

  it('Task 3: preserves 12fps burst frames with 0 drops, coalesces 120fps cleanly, and splits Device vs Desktop drops', async () => {
    let nowMs = 100;
    vi.spyOn(performance, 'now').mockImplementation(() => nowMs);

    const rafQueue: Array<{ id: number; cb: FrameRequestCallback }> = [];
    let rafSeq = 1;
    globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
      const id = rafSeq++;
      rafQueue.push({ id, cb });
      return id;
    }) as typeof requestAnimationFrame;
    globalThis.cancelAnimationFrame = ((id: number) => {
      const idx = rafQueue.findIndex((item) => item.id === id);
      if (idx >= 0) rafQueue.splice(idx, 1);
    }) as typeof cancelAnimationFrame;

    const flushNextRaf = (dtMs: number) => {
      nowMs += dtMs;
      const item = rafQueue.shift();
      item?.cb(nowMs);
    };

    const canvas = document.createElement('canvas');
    const renderedPts: bigint[] = [];
    const droppedCounts: number[] = [];
    const timings: number[] = [];
    const decoder = new WebGlYuvVideoDecoder(
      canvas,
      {
        onFrameRendered: (_w, _h, ptsUs) => renderedPts.push(ptsUs),
        onFrameTiming: (ms) => timings.push(ms),
        onFrameDropped: (_delta, total) => droppedCounts.push(total),
      },
      { highFpsScheduling: 'auto' },
    );
    decoder.start();

    // Feed a 3-frame 12fps burst arriving inside one rAF tick (~83.3ms apart).
    const frame = buildYuv420pFrame(8, 4);
    decoder.decode(frame, 83_333n, false);
    nowMs += 1.0;
    decoder.decode(frame, 166_666n, false);
    nowMs += 1.0;
    decoder.decode(frame, 249_999n, false);

    flushNextRaf(16.7);
    flushNextRaf(16.7);
    flushNextRaf(16.7);

    expect(renderedPts).toEqual([83_333n, 166_666n, 249_999n]);
    expect(droppedCounts).toEqual([]);
    expect(timings).toHaveLength(3);

    // High-FPS (~8.3ms / 120fps) frames stay coalesced with bounded 1-slot latest-wins queue.
    let basePts = 1_000_000n;
    for (let i = 0; i < 6; i += 1) {
      nowMs += 8.3;
      basePts += 8_333n;
      decoder.decode(frame, basePts, false);
      if (i % 2 === 1) {
        flushNextRaf(0.1);
      }
    }
    expect(renderedPts.length).toBeGreaterThanOrEqual(4);
    expect(droppedCounts.length).toBeGreaterThanOrEqual(1);
    decoder.dispose();

    // MJPEG low-FPS 2-frame burst also avoids drops while tight bursts stay coalesced.
    let resolveBitmap!: (v: { width: number; height: number; close: () => void }) => void;
    let firstLocked = true;
    globalThis.createImageBitmap = (() => {
      if (firstLocked) {
        firstLocked = false;
        return new Promise((resolve) => {
          resolveBitmap = resolve;
        });
      }
      return Promise.resolve({ width: 320, height: 640, close: vi.fn() });
    }) as unknown as typeof createImageBitmap;
    const mjpegCanvas = document.createElement('canvas');
    const mjpegRendered: bigint[] = [];
    const mjpegDropped: number[] = [];
    const mjpeg = new MjpegVideoDecoder(mjpegCanvas, {
      onFrameRendered: (_w, _h, ptsUs) => mjpegRendered.push(ptsUs),
      onFrameDropped: (d) => mjpegDropped.push(d),
    });
    const jpegHdr = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    mjpeg.decode(jpegHdr, 100_000n, true);
    mjpeg.decode(jpegHdr, 183_333n, false);
    mjpeg.decode(jpegHdr, 266_666n, false);
    resolveBitmap({ width: 320, height: 640, close: vi.fn() });
    await vi.waitFor(() => expect(mjpegRendered).toEqual([100_000n, 183_333n, 266_666n]));
    expect(mjpegDropped).toEqual([]);
    mjpeg.dispose();

    // TelemetryPanel splits server Device drops vs Desktop drops while keeping card[5] value = sum.
    const panel = new TelemetryPanel();
    panel.update(makeTelemetry({ dropped_frames_total: 4 }));
    panel.setClientRenderStats({ clientDroppedFrames: 2 });
    const cards = Array.from(panel.element.querySelectorAll('.telemetry-card'));
    expect(cards[5]?.querySelector('.telemetry-value')?.textContent).toBe('6 帧');
    expect(cards[5]?.querySelector('.telemetry-sub')?.textContent).toBe('设备 4 / 桌面 2');
    panel.dispose();
  });

  it('Task 4: displays 3-stage cold-start loading overlay, holds zero bezel jump, and renders Dim Standby <=5%', async () => {
    const resizeCallbacks: Array<() => void> = [];
    globalThis.ResizeObserver = class {
      constructor(cb: () => void) {
        resizeCallbacks.push(cb);
      }
      observe() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;

    const stage = new DualScreenStage();
    const inputBar = new InputBarUtf8();
    document.body.append(stage.element, inputBar.element);
    stage.setCapabilities(SAMPLE_CAPS);
    inputBar.setCapabilities({ ...SAMPLE_CAPS, utf8_ime: false, clipboard_bidi: false });
    expect(inputBar.isCollapsed).toBe(true);
    inputBar.setCapabilities(SAMPLE_CAPS);
    expect(inputBar.isCollapsed).toBe(false);

    const stageGrid = stage.element.querySelector('.stage-grid') as HTMLDivElement;
    Object.defineProperty(stageGrid, 'clientWidth', { value: 1200, configurable: true });
    Object.defineProperty(stageGrid, 'clientHeight', { value: 820, configurable: true });
    for (const cb of resizeCallbacks) cb();

    const wInit = stage.primarySurface.element.style.width;
    const hInit = stage.primarySurface.element.style.height;

    const overlay = stage.primarySurface.element.querySelector('.video-loading-overlay') as HTMLDivElement;
    const loadingTitle = stage.primarySurface.element.querySelector('.video-loading-title') as HTMLDivElement;

    stage.setLoadingStage('connecting');
    expect(overlay.hidden).toBe(false);
    expect(loadingTitle.textContent).toContain('建立设备连接');

    stage.setLoadingStage('starting-agent');
    expect(loadingTitle.textContent).toContain('原生 H.264 视频代理');

    stage.setLoadingStage('waiting-keyframe');
    expect(loadingTitle.textContent).toContain('等待首个关键帧');

    globalThis.createImageBitmap = (async () => ({
      width: 720,
      height: 1600,
      close: vi.fn(),
    })) as unknown as typeof createImageBitmap;
    stage.primarySurface.activateMode('mjpeg-delta');
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 500_000n,
      payload: new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]),
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(1));
    expect(overlay.hidden).toBe(true);
    expect(stage.primarySurface.stageFitDimensions).toEqual({ width: 1440, height: 3200 });
    expect(stage.primarySurface.element.style.width).toBe(wInit);
    expect(stage.primarySurface.element.style.height).toBe(hInit);

    // Upgrade to native yuv420p-webgl: canvas stays visible until first GL frame renders; macroblock 720x1608 causes 0px jump!
    stage.setStreamMode('yuv420p-webgl', 'yu12', 'agent_usb_h264');
    expect(stage.primarySurface.canvasElement.hidden).toBe(false);
    expect(stage.primarySurface.webglCanvasElement.hidden).toBe(true);

    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1_000_000n,
      payload: buildYuv420pFrame(720, 1608),
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(2));
    expect(stage.primarySurface.webglCanvasElement.hidden).toBe(false);
    expect(stage.primarySurface.canvasElement.hidden).toBe(true);
    expect(stage.primarySurface.element.style.width).toBe(wInit);
    expect(stage.primarySurface.element.style.height).toBe(hInit);
    stage.dispose();
    inputBar.dispose();

    const panel = new TelemetryPanel();
    panel.setSecondarySupported(false);
    panel.update(makeTelemetry({ primary_dpms_on: true, brightness_primary: 123 }));
    const dispVal = panel.element.querySelectorAll('.telemetry-card .telemetry-value')[4];
    expect(dispVal?.textContent).toBe('微亮待机 (3%)');
    panel.update(makeTelemetry({ primary_dpms_on: true, brightness_primary: 2048 }));
    expect(dispVal?.textContent).toBe('亮屏');
    panel.dispose();
  });

  it('Task 5: filters 4 new spam classes without hiding VBST/[DPU-E]/RS faults, expands rows cleanly, and reports stream pacing', () => {
    expect(isRoutineSystemNoise(makeLog('HILOG', 'INFO', 'DevFFTSInit runtime ok'))).toBe(true);
    expect(
      isRoutineSystemNoise(makeLog('KMSG', 'WARN', '<6>[ 12.1] [mca]pd_class_sysfs_show type=0')),
    ).toBe(true);
    expect(
      isKernelRoutinePollingNoise(
        makeLog('KMSG', 'WARN', '<6>[ 12.1] [mca]pd_class_sysfs_show type=0'),
      ),
    ).toBe(true);
    expect(isRoutineSystemNoise(makeLog('HILOG', 'INFO', 'wifiUTC sync tick=100'))).toBe(true);
    expect(
      isRoutineSystemNoise(
        makeLog('KMSG', 'INFO', '<6>[ 15.2] soc-haptic: mailbox pm runtime_suspend ok'),
      ),
    ).toBe(true);

    for (const errLine of [
      '<3>[ 20.1] soc-haptic: VBST voltage has dropped below threshold',
      '<3>[ 20.2] [DPU-E][dsi_tmg_te_det_sel_force_update] need_restart_dpu_display',
      'C01400/RenderService: RSJankStats::SetJankStats jank frames 18',
      'C01400/RenderService: ColorPicker: fence wait failed after 80ms',
    ]) {
      expect(isRoutineSystemNoise(makeLog('KMSG', 'ERROR', errLine)), errLine).toBe(false);
      expect(isKernelRoutinePollingNoise(makeLog('KMSG', 'ERROR', errLine)), errLine).toBe(false);
    }
    expect(
      isRoutineSystemNoise(makeLog('KMSG', 'WARN', 'soc-haptic: VBST voltage has dropped')),
    ).toBe(false);

    const consoleView = new LogConsole();
    document.body.appendChild(consoleView.element);
    const longDpuLine =
      '[DPU-E][dsi_tmg_te_det_sel_force_update] long diagnostic tail: need_restart_dpu_display count=9';
    consoleView.append(makeLog('KMSG', 'ERROR', longDpuLine, 1765620001000));
    consoleView.append(makeLog('HILOG', 'INFO', 'wifiUTC tick=2', 1765620001010));
    consoleView.setFilter({
      minLevel: 'DEBUG',
      keyword: '[dpu-e]|rsjankstats',
    });
    expect(consoleView.getFilteredCount()).toBe(1);

    const row = consoleView.element.querySelector('.log-row') as HTMLDivElement;
    expect(row.getAttribute('aria-expanded')).toBe('false');
    row.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    expect(row.classList.contains('is-expanded')).toBe(true);
    expect(row.getAttribute('aria-expanded')).toBe('true');
    row.click();
    expect(row.classList.contains('is-expanded')).toBe(false);
    consoleView.dispose();

    const panel = new TelemetryPanel();
    panel.setClientRenderStats({
      clientDroppedFrames: 0,
      bitrateKbps: 2450,
      frameIntervalMs: 83.4,
      decodeRenderMs: 1.75,
    });
    const streamBar = panel.element.querySelector('.telemetry-stream-bar') as HTMLDivElement;
    expect(streamBar.textContent).toContain('2.45 Mbps');
    expect(streamBar.textContent).toContain('83.4 ms');
    expect(streamBar.textContent).toContain('1.75 ms');
    panel.dispose();
  });

  it('Task 6: renders unverified -> physical_display_stall over WS, opens evidence popover, and jumps to LogConsole filter', () => {
    const receivedHealth: PhysicalDisplayHealthSnapshot[] = [];
    const onFilter = vi.fn();
    const stage = new DualScreenStage({ onFilterPhysicalHealthLogs: onFilter });
    const panel = new TelemetryPanel({ onFilterPhysicalHealthLogs: onFilter });
    document.body.append(stage.element, panel.element);

    const stagePill = stage.element.querySelector(
      '[data-action="stage-physical-health"]',
    ) as HTMLButtonElement;
    const panelPill = panel.element.querySelector(
      '[data-action="telemetry-physical-health"]',
    ) as HTMLButtonElement;
    expect(stagePill.dataset['healthStatus']).toBe('unverified');
    expect(stagePill.textContent).toBe('物理屏: 未验证');
    expect(panelPill.textContent).toBe('物理屏: 未验证');

    let wsInstance: { dispatchEvent: (e: Event) => void; close: () => void; send: () => void } | null = null;
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:19999',
      wsBaseUrl: 'ws://127.0.0.1:19999',
      token: 't'.repeat(64),
      role: 'spectator',
    });
    client.connectDeviceStream('dev-l1-01', {
      codecs: ['mjpeg'],
      webSocketFactory: () => {
        const target = new EventTarget();
        wsInstance = {
          dispatchEvent: (e: Event) => target.dispatchEvent(e),
          close: vi.fn(),
          send: vi.fn(),
          addEventListener: target.addEventListener.bind(target),
        } as unknown as { dispatchEvent: (e: Event) => void; close: () => void; send: () => void };
        return wsInstance as unknown as WebSocket;
      },
      callbacks: {
        onPhysicalDisplayHealth: (health) => {
          receivedHealth.push(health);
          stage.setPhysicalDisplayHealth(health);
          panel.setPhysicalDisplayHealth(health);
        },
      },
    });

    (wsInstance as unknown as EventTarget).dispatchEvent(new Event('open'));
    (wsInstance as unknown as EventTarget).dispatchEvent(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'auth_ok',
          negotiated_video: 'mjpeg-delta',
          gate_state: 'STANDALONE_IDLE',
        }),
      }),
    );

    const stallSnapshot: PhysicalDisplayHealthSnapshot = {
      status: 'physical_display_stall',
      stall_detected: true,
      suspected_layer: 'kernel_dpu_dsi',
      window_secs: 20,
      dpu_error_count: 3,
      dpu_restart_count: 2,
      dsi_ulps_error_count: 1,
      rs_jank_burst_count: 1,
      vsync_error_count: 0,
      fence_error_count: 0,
      backlight_ramp_detected: true,
      reasons: ['[DPU-E] 与 DSI 超时连续触发物理屏重启循环'],
      recent_evidence: ['KMSG [DPU-E][dsi_tmg_te_det_sel_force_update] need_restart_dpu_display'],
    };
    (wsInstance as unknown as EventTarget).dispatchEvent(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'physical_display_health',
          device_id: 'dev-l1-01',
          physical_display_health: stallSnapshot,
          physical_stall_detected: true,
        }),
      }),
    );

    expect(receivedHealth).toHaveLength(1);
    expect(stagePill.dataset['healthStatus']).toBe('physical_display_stall');
    expect(stagePill.dataset['stallDetected']).toBe('true');
    expect(stagePill.textContent).toBe('物理屏异常(DPU/DSI)');
    expect(panelPill.textContent).toBe('物理屏异常(DPU/DSI)');

    panelPill.click();
    const popover = panel.element.querySelector('.physical-health-popover') as HTMLDivElement;
    expect(popover.hidden).toBe(false);
    expect(popover.textContent).toContain('need_restart_dpu_display');
    const filterBtn = popover.querySelector(
      '[data-action="filter-physical-health-logs"]',
    ) as HTMLButtonElement;
    filterBtn.click();
    expect(onFilter).toHaveBeenCalledTimes(1);

    stage.dispose();
    panel.dispose();

    setLocale('en');
    expect(t('physicalHealth.stall', { layer: 'DPU/DSI' })).not.toContain('\u00b7');
    setLocale('zh-CN');
    expect(t('telemetry.droppedSplit', { device: 1, desktop: 2 })).not.toContain('\u00b7');
  });
});
