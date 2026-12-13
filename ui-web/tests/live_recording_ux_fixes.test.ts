// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  decodeMuxFrame,
  encodeMuxFrame,
  FLAG_KEYFRAME,
  InputEventKind,
  MuxChannel,
  type CapabilityManifest,
  type InputEventRecord,
  type LogEntry,
} from '../src/api/client';
import { computeStageSurfaceFit, DualScreenStage } from '../src/components/DualScreenStage';
import { InputBarUtf8 } from '../src/components/InputBarUtf8';
import {
  isKernelRoutinePollingNoise,
  isRoutineSystemNoise,
  LOG_RENDER_THROTTLE_MS,
  LogConsole,
} from '../src/components/LogConsole';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { setLocale } from '../src/i18n';
import { VideoSurface } from '../src/video/VideoSurface';
import {
  WebGlYuvVideoDecoder,
  YUV420P_FLAG_BT709,
  YUV420P_HEADER_LEN,
} from '../src/video/webgl_yuv_decoder';

function buildYuv420pFrame(width: number, height: number, flags = YUV420P_FLAG_BT709): Uint8Array {
  const uvW = width >> 1;
  const uvH = height >> 1;
  const yLen = width * height;
  const uvLen = uvW * uvH;
  const buf = new Uint8Array(YUV420P_HEADER_LEN + yLen + uvLen * 2);
  buf[0] = 0x59; // Y
  buf[1] = 0x55; // U
  buf[2] = 0x31; // 1
  buf[3] = 0x32; // 2
  const view = new DataView(buf.buffer);
  view.setUint16(4, width, true);
  view.setUint16(6, height, true);
  view.setUint16(8, width, true);
  view.setUint16(10, flags, true);
  buf.fill(0xeb, YUV420P_HEADER_LEN, YUV420P_HEADER_LEN + yLen);
  buf.fill(0x80, YUV420P_HEADER_LEN + yLen);
  return buf;
}

function createMockWebGlContext() {
  const uniformLocations = new Map<string, object>();
  const uploadedYBuffers: ArrayBufferLike[] = [];
  const gl = {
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
    texImage2D: vi.fn(
      (
        _target: number,
        _level: number,
        _internal: number,
        _w: number,
        _h: number,
        _border: number,
        _fmt: number,
        _type: number,
        data: ArrayBufferView | null,
      ) => {
        if (data) uploadedYBuffers.push(data.buffer);
      },
    ),
    texSubImage2D: vi.fn(
      (
        _target: number,
        _level: number,
        _x: number,
        _y: number,
        _w: number,
        _h: number,
        _fmt: number,
        _type: number,
        data: ArrayBufferView | null,
      ) => {
        if (data) uploadedYBuffers.push(data.buffer);
      },
    ),
    deleteTexture: vi.fn(),
    getUniformLocation: vi.fn((_p: unknown, name: string) => {
      const tok = { name };
      uniformLocations.set(name, tok);
      return tok;
    }),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    pixelStorei: vi.fn(),
    viewport: vi.fn(),
    clearColor: vi.fn(),
    clear: vi.fn(),
    drawArrays: vi.fn(),
    flush: vi.fn(),
  };
  return { gl, uploadedYBuffers };
}

function makeLog(
  source: LogEntry['source'],
  level: LogEntry['level'],
  line: string,
  wallTsMs = 1765500000000,
): LogEntry {
  return {
    source_id: source === 'HILOG' ? 1 : source === 'KMSG' ? 2 : source === 'AVC' ? 3 : 7,
    source,
    level_id: level === 'FATAL' ? 5 : level === 'ERROR' ? 4 : level === 'WARN' ? 3 : 2,
    level,
    wall_ts_ms: wallTsMs,
    pts_us: BigInt(wallTsMs) * 1000n,
    line,
  };
}

describe('live screen-recording UX fixes and regression guards', () => {
  const origRaf = globalThis.requestAnimationFrame;
  const origCancelRaf = globalThis.cancelAnimationFrame;
  const origResizeObserver = globalThis.ResizeObserver;

  beforeEach(() => {
    setLocale('zh-CN');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    globalThis.requestAnimationFrame = origRaf;
    globalThis.cancelAnimationFrame = origCancelRaf;
    globalThis.ResizeObserver = origResizeObserver;
    vi.restoreAllMocks();
    setLocale('zh-CN');
    document.body.innerHTML = '';
  });

  it('computes exact inscribed surface fit across viewports with zero clipping or aspect distortion', () => {
    const viewports = [
      { label: '1920x1080 standard portrait', stageW: 1360, stageH: 820, fw: 1440, fh: 3200, sec: false },
      { label: '4K scale=2 CSS viewport portrait', stageW: 1320, stageH: 850, fw: 1440, fh: 3200, sec: false },
      { label: '4K scale=1 full viewport portrait', stageW: 3200, stageH: 1920, fw: 1440, fh: 3200, sec: false },
      { label: 'narrow window portrait', stageW: 380, stageH: 820, fw: 1440, fh: 3200, sec: false },
      { label: 'short window portrait', stageW: 1280, stageH: 480, fw: 1440, fh: 3200, sec: false },
      { label: 'landscape 3200x1440 in 1920x1080', stageW: 1360, stageH: 820, fw: 3200, fh: 1440, sec: false },
      { label: 'landscape 3200x1440 in short window', stageW: 1280, stageH: 420, fw: 3200, fh: 1440, sec: false },
      { label: 'dual-screen side-by-side', stageW: 1560, stageH: 880, fw: 1440, fh: 3200, sec: true },
      { label: 'dual-screen narrow stacked', stageW: 520, stageH: 880, fw: 1440, fh: 3200, sec: true },
    ];

    for (const vp of viewports) {
      const fit = computeStageSurfaceFit({
        stageWidth: vp.stageW,
        stageHeight: vp.stageH,
        primaryFrame: { width: vp.fw, height: vp.fh },
        secondaryVisible: vp.sec,
        secondaryFrame: { width: 3840, height: 2160 },
      });
      expect(fit.primary.width, vp.label).toBeLessThanOrEqual(fit.primary.availW);
      expect(fit.primary.height, vp.label).toBeLessThanOrEqual(fit.primary.availH);
      const targetAspect = vp.fw / vp.fh;
      const actualAspect = fit.primary.width / fit.primary.height;
      expect(Math.abs(actualAspect - targetAspect), vp.label).toBeLessThan(0.005);

      if (vp.sec) {
        expect(fit.secondary).not.toBeNull();
        expect(fit.secondary!.width).toBeLessThanOrEqual(fit.secondary!.availW);
        expect(fit.secondary!.height).toBeLessThanOrEqual(fit.secondary!.availH);
        const secTarget = 3840 / 2160;
        const secActual = fit.secondary!.width / fit.secondary!.height;
        expect(Math.abs(secActual - secTarget)).toBeLessThan(0.005);
      }
    }
  });

  it('removes 100vh-238px hardcoded max-height, keeps toolbar single-line nowrap, and preserves full y=0..3199 touch reachability', () => {
    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    expect(fsMod).toBeDefined();
    const cwd = proc?.cwd?.() ?? '';
    const cssText = fsMod!.readFileSync(`${cwd}/src/styles/workbench.css`, 'utf8');
    expect(cssText).not.toContain('calc(100vh - 238px)');
    expect(cssText).toMatch(/\.stage-toolbar\s*\{[^}]*flex-wrap:\s*nowrap/s);

    const roTrigger: { fire: (() => void) | null } = { fire: null };
    globalThis.ResizeObserver = class MockResizeObserver {
      constructor(cb: ResizeObserverCallback) {
        roTrigger.fire = () => cb([], this as unknown as ResizeObserver);
      }
      observe(): void {}
      unobserve(): void {}
      disconnect(): void {}
    } as unknown as typeof ResizeObserver;

    const inputs: InputEventRecord[] = [];
    const stage = new DualScreenStage({
      onInput: (r) => inputs.push(r),
    });
    document.body.appendChild(stage.element);

    const caps: CapabilityManifest = {
      tier: 'TIER_PORTABLE_2B',
      display_primary: true,
      display_secondary: false,
      max_fps: 120,
      primary_width: 1440,
      primary_height: 3200,
      secondary_width: 0,
      secondary_height: 0,
      audio_loopback: false,
      input_uinput: true,
      utf8_ime: false,
      clipboard_bidi: false,
      atomic_privacy_blank: true,
      kmsg_pstore: false,
      details: [],
    };
    stage.setCapabilities(caps);

    const stageGrid = stage.element.querySelector('.stage-grid') as HTMLDivElement;
    let mockW = 1360;
    let mockH = 820;
    Object.defineProperty(stageGrid, 'clientWidth', { get: () => mockW, configurable: true });
    Object.defineProperty(stageGrid, 'clientHeight', { get: () => mockH, configurable: true });
    roTrigger.fire?.();

    const fitW = Number.parseFloat(stage.primarySurface.element.style.width);
    const fitH = Number.parseFloat(stage.primarySurface.element.style.height);
    expect(fitH).toBe(778);
    expect(fitW).toBe(350);
    expect(Math.abs(fitW / fitH - 1440 / 3200)).toBeLessThan(0.005);

    // Toggle lockscreen preview pill while verifying ResizeObserver re-fits on viewport shrink.
    stage.setPrivacyState({
      blanked: true,
      flag_secure: false,
      lockscreen_active: true,
      password_input_focused: false,
      reason: 'lockscreen_active',
    });
    const previewPill = stage.element.querySelector('.stage-lockscreen-preview-pill') as HTMLSpanElement;
    expect(previewPill.hidden).toBe(false);

    mockW = 900;
    mockH = 600;
    roTrigger.fire?.();
    const resizedW = Number.parseFloat(stage.primarySurface.element.style.width);
    const resizedH = Number.parseFloat(stage.primarySurface.element.style.height);
    expect(resizedH).toBe(558);
    expect(Math.abs(resizedW / resizedH - 1440 / 3200)).toBeLessThan(0.005);

    // Top status bar pull-down (y=0..20) and bottom nav bar (y=3180..3199) are fully reachable.
    vi.spyOn(stage.primarySurface.element, 'getBoundingClientRect').mockReturnValue({
      left: 100,
      top: 50,
      width: resizedW,
      height: resizedH,
      right: 100 + resizedW,
      bottom: 50 + resizedH,
      x: 100,
      y: 50,
      toJSON: () => ({}),
    });

    const downTop = new MouseEvent('pointerdown', {
      bubbles: true,
      button: 0,
      clientX: 100 + resizedW / 2,
      clientY: 50 + 1,
    });
    stage.primarySurface.element.dispatchEvent(downTop);
    const downBottom = new MouseEvent('pointerdown', {
      bubbles: true,
      button: 0,
      clientX: 100 + resizedW / 2,
      clientY: 50 + resizedH - 1,
    });
    stage.primarySurface.element.dispatchEvent(downBottom);

    const touches = inputs.filter((ev) => ev.eventKind === InputEventKind.TOUCH_DOWN);
    expect(touches).toHaveLength(2);
    expect(touches[0]?.yOrScancode).toBeLessThanOrEqual(20);
    expect(touches[1]?.yOrScancode).toBeGreaterThanOrEqual(3180);

    stage.dispose();
  });

  it('uses zero-copy MuxFrame+WebGL2 buffers, counts real dropped frames into TelemetryPanel, and bypasses 60Hz rAF under >65Hz streams', async () => {
    // 1) decodeMuxFrame from ArrayBuffer creates a zero-copy view without duplicating heap buffer.
    const yu12 = buildYuv420pFrame(8, 4);
    const wire = encodeMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 123_456n,
      payload: yu12,
    });
    const exactBuf = new Uint8Array(wire).buffer;
    const decoded = decodeMuxFrame(exactBuf);
    expect(decoded.payload.buffer).toBe(exactBuf);
    expect(decoded.payload.byteOffset).toBe(16);

    // 2) WebGlYuvVideoDecoder zero-copy upload, real dropped frame counter, and MessageChannel fast-path.
    const { gl, uploadedYBuffers } = createMockWebGlContext();
    const canvas = document.createElement('canvas');
    vi.spyOn(canvas, 'getContext').mockImplementation((kind: string) =>
      kind === 'webgl2' ? (gl as unknown as WebGL2RenderingContext) : null,
    );

    const rafQueue: FrameRequestCallback[] = [];
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      rafQueue.push(cb);
      return rafQueue.length;
    });
    globalThis.cancelAnimationFrame = vi.fn();

    let fakeNow = 100;
    vi.spyOn(performance, 'now').mockImplementation(() => fakeNow);

    const dropCounts: number[] = [];
    const telemetry = new TelemetryPanel();

    const decoder = new WebGlYuvVideoDecoder(
      canvas,
      {
        onFrameRendered: (_w, _h) => {},
        onFrameDropped: (_delta, total) => {
          dropCounts.push(total);
          telemetry.setClientRenderStats({ clientDroppedFrames: total });
        },
      },
      { minFastIntervalMs: 4 },
    );
    decoder.start();

    // Drive realistic timeline: 120fps frames arrive every 8.3ms while VSync rAF ticks every 16.7ms.
    let dropObserved = false;
    const stepTime = (t: number) => {
      fakeNow = t;
    };

    // Frame 1 at t=100, superseded by Frame 2 at t=108.3 before first rAF tick at t=116.7.
    stepTime(100);
    decoder.decode(buildYuv420pFrame(8, 4), 1000n, true);
    stepTime(108.3);
    const frameBuf = buildYuv420pFrame(8, 4);
    decoder.decode(frameBuf, 1001n, false);
    expect(decoder.getDroppedFrames()).toBe(1);
    dropObserved = true;
    stepTime(116.7);
    rafQueue.shift()!(fakeNow); // renderedFrames=1
    expect(uploadedYBuffers[0]).toBe(frameBuf.buffer);

    // Continue 8.3ms arrivals vs 16.7ms rAF ticks up to t=166.8 (4 rAF renders -> measures ewmaRaf~16.7ms, ewmaArrival~8.3ms).
    const events: Array<{ t: number; kind: 'frame' | 'raf'; pts: bigint }> = [
      { t: 116.6, kind: 'frame', pts: 1002n },
      { t: 124.9, kind: 'frame', pts: 1003n },
      { t: 133.2, kind: 'frame', pts: 1004n },
      { t: 133.4, kind: 'raf', pts: 0n }, // renderedFrames=2, rafDelta=16.7ms
      { t: 141.5, kind: 'frame', pts: 1005n },
      { t: 149.8, kind: 'frame', pts: 1006n },
      { t: 150.1, kind: 'raf', pts: 0n }, // renderedFrames=3, rafDelta=16.7ms
      { t: 158.1, kind: 'frame', pts: 1007n },
      { t: 166.4, kind: 'frame', pts: 1008n },
      { t: 166.8, kind: 'raf', pts: 0n }, // renderedFrames=4, rafDelta=16.7ms
    ];
    for (const ev of events) {
      stepTime(ev.t);
      if (ev.kind === 'frame') {
        decoder.decode(buildYuv420pFrame(8, 4), ev.pts, false);
      } else if (rafQueue.length > 0) {
        rafQueue.shift()!(fakeNow);
      }
    }

    expect(dropObserved).toBe(true);
    expect(dropCounts[0]).toBe(1);
    const droppedCardVal = telemetry.element.querySelectorAll('.telemetry-card .telemetry-value')[5];
    expect(Number.parseInt(droppedCardVal?.textContent ?? '0', 10)).toBeGreaterThanOrEqual(1);

    // Next 8.3ms arrival now that renderedFrames >= 4, ewmaArrival <= 11.5ms, ewmaRaf >= 13ms -> switches to fast MessageChannel!
    stepTime(174.7);
    decoder.decode(buildYuv420pFrame(8, 4), 2000n, false);
    expect(decoder.isFastScheduleActive()).toBe(true);
    // Notice fast-path bypassed requestAnimationFrame completely and schedules via MessageChannel!
    expect(rafQueue.length).toBe(0);
    stepTime(190);
    await new Promise((r) => setTimeout(r, 20));
    expect(gl.flush).toHaveBeenCalled();

    decoder.dispose();
    telemetry.dispose();

    // Also ensure VideoSurface surfaces onFrameDropped in getStats().
    const g = globalThis as unknown as Record<string, unknown>;
    delete g['MediaSource'];
    const surf = new VideoSurface({ displayId: 0 });
    vi.spyOn(surf.webglCanvasElement, 'getContext').mockImplementation((kind: string) =>
      kind === 'webgl2' ? (gl as unknown as WebGL2RenderingContext) : null,
    );
    surf.activateMode('yuv420p-webgl');
    surf.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 10n,
      payload: buildYuv420pFrame(8, 4),
    });
    surf.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: 0,
      ptsUs: 20n,
      payload: buildYuv420pFrame(8, 4),
    });
    expect(surf.getStats().droppedFrames).toBe(1);
    surf.dispose();
  });

  it('starts DualScreenStage and InputBarUtf8 conservatively disabled until real capabilities arrive', () => {
    const stage = new DualScreenStage();
    const audioBtn = stage.element.querySelector('[data-audio-available]') as HTMLButtonElement;
    const secBtn = stage.element.querySelector('[data-action="toggle-secondary"]') as HTMLButtonElement;
    expect(audioBtn.disabled).toBe(true);
    expect(audioBtn.dataset['audioAvailable']).toBe('false');
    expect(audioBtn.textContent).toBe('音频: 不可用');
    expect(secBtn.hidden).toBe(true);

    const inputBar = new InputBarUtf8();
    expect(inputBar.isCollapsed).toBe(true);
    expect(inputBar.element.dataset['collapsed']).toBe('true');

    stage.setCapabilities({
      tier: 'TIER_PORTABLE_2B',
      display_primary: true,
      display_secondary: false,
      max_fps: 120,
      primary_width: 1440,
      primary_height: 3200,
      secondary_width: 0,
      secondary_height: 0,
      audio_loopback: false,
      input_uinput: true,
      utf8_ime: true,
      clipboard_bidi: true,
      atomic_privacy_blank: false,
      kmsg_pstore: false,
      details: [],
    });
    expect(audioBtn.disabled).toBe(true);
    expect(secBtn.hidden).toBe(true);

    inputBar.setCapabilities({
      tier: 'TIER_PORTABLE_2B',
      display_primary: true,
      display_secondary: false,
      max_fps: 120,
      primary_width: 1440,
      primary_height: 3200,
      secondary_width: 0,
      secondary_height: 0,
      audio_loopback: false,
      input_uinput: true,
      utf8_ime: true,
      clipboard_bidi: true,
      atomic_privacy_blank: false,
      kmsg_pstore: false,
      details: [],
    });
    expect(inputBar.isCollapsed).toBe(false);

    stage.dispose();
    inputBar.dispose();
  });

  it('throttles LogConsole at 200ms, suppresses extended HILOG/KMSG noise without hiding faults, supports Key-Only mode, and displays device-source hint', () => {
    expect(LOG_RENDER_THROTTLE_MS).toBe(200);

    const systemSpam = [
      ['HILOG', 'INFO', 'C01406/GEXFrostedGlassBlurShaderFilter: Draw blur pass'],
      ['HILOG', 'ERROR', 'C01719/ffrt_hcs_init: hcs init succ'],
      ['HILOG', 'WARN', 'C02900/hidumper/ffrt_acc: DevFFTSOpen failed errno=13'],
      ['HILOG', 'INFO', 'C04200/WMS: GetAllSessionDumpInfo count=12'],
      ['HILOG', 'WARN', 'C01400/HistogramClient: initializeSharedMem ok'],
      ['KMSG', 'WARN', '<4>[ 100.0] [dfx][mdr]:mdr_recv_nl seq=42'],
    ] as const;

    for (const [src, lvl, line] of systemSpam) {
      expect(isRoutineSystemNoise(makeLog(src, lvl, line)), line).toBe(true);
    }
    // Preserve contract: isKernelRoutinePollingNoise still only targets KMSG polling spam.
    expect(isKernelRoutinePollingNoise(makeLog('HILOG', 'ERROR', 'C01719/ffrt_hcs_init: hcs init succ'))).toBe(false);

    // Fault guard MUST NEVER hide critical errors even when spam pattern is adjacent.
    for (const guardLine of [
      'Kernel panic in GEXFrostedGlassBlurShaderFilter thread',
      'Internal error: Oops during mdr_recv_nl handler',
      'segfault at 0x0 in WMS: GetAllSessionDumpInfo',
      'avc: denied { read } for hidumper/ffrt_acc DevFFTSOpen',
      'Out of memory while HistogramClient initializeSharedMe',
      'watchdog timeout in ffrt_hcs_init init succ check',
    ]) {
      expect(isRoutineSystemNoise(makeLog('HILOG', 'ERROR', guardLine)), guardLine).toBe(false);
    }

    const consoleView = new LogConsole();
    document.body.appendChild(consoleView.element);

    // Empty state explains logs originate from target device, not UnioDeck host errors.
    const banner = consoleView.element.querySelector('.log-source-banner') as HTMLDivElement;
    expect(banner.textContent).toContain('被测设备系统实时日志');
    expect(banner.textContent).not.toContain('\u00b7');
    const emptyHint = consoleView.element.querySelector('.log-empty-state') as HTMLDivElement;
    expect(emptyHint.textContent).toContain('等待被测设备上报系统日志');

    const t0 = 1765500000000;
    consoleView.append(makeLog('HILOG', 'INFO', 'C01406/GEXFrostedGlassBlurShaderFilter: Draw blur pass', t0 + 1));
    consoleView.append(makeLog('HILOG', 'ERROR', 'C01719/ffrt_hcs_init: hcs init succ', t0 + 2));
    consoleView.append(makeLog('HILOG', 'INFO', 'wms normal foreground transition', t0 + 3));
    consoleView.append(makeLog('AGENT', 'INFO', 'uniodeck-agent stream ready 120fps', t0 + 4));
    consoleView.append(makeLog('HILOG', 'ERROR', 'real compositor crash segfault at 0x18', t0 + 5));
    consoleView.append(makeLog('AVC', 'WARN', 'avc: denied { read } for uinput', t0 + 6));

    expect(consoleView.getTotalCount()).toBe(6);
    expect(consoleView.getCollapsedNoiseCount()).toBe(2);
    expect(consoleView.getFilteredCount()).toBe(4);

    // View mode toggle -> 'key' shows only AGENT / ADAPTER_DIAG / AVC / PSTORE / critical ERROR & FATAL.
    const viewBtn = consoleView.element.querySelector('[data-action="toggle-view-mode"]') as HTMLButtonElement;
    expect(viewBtn.textContent).toBe('全部日志');
    viewBtn.click();
    expect(consoleView.currentViewMode).toBe('key');
    expect(viewBtn.textContent).toBe('仅 UnioDeck 与关键故障');
    expect(consoleView.getFilteredCount()).toBe(3);

    // Switching back + disabling noise filter reveals 100% raw logs.
    viewBtn.click();
    consoleView.setNoiseFilterEnabled(false);
    expect(consoleView.getFilteredCount()).toBe(6);

    setLocale('en');
    expect(banner.textContent).toContain('target-device system logs');
    expect(banner.textContent).not.toContain('\u00b7');

    consoleView.dispose();
  });
});
