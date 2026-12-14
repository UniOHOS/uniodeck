import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FLAG_KEYFRAME,
  FLAG_PRIVACY_BLANK,
  INPUT_MOD_CTRL,
  INPUT_MOD_SHIFT,
  InputEventKind,
  MuxChannel,
  UnioDeckClient,
  type CapabilityManifest,
  type InputEventRecord,
  type LogEntry,
  type TelemetrySnapshot,
  type WsStreamModeMessage,
} from '../src/api/client';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { isKernelRoutinePollingNoise, LogConsole } from '../src/components/LogConsole';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { setLocale } from '../src/i18n';
import {
  negotiateVideoMode,
  probeSupportedCodecs,
  VideoSurface,
} from '../src/video/VideoSurface';
import {
  isYuv420pFrame,
  parseYuv420pHeader,
  probeWebGlYuv420p,
  WebGlYuvVideoDecoder,
  YUV420P_FLAG_BT709,
  YUV420P_FLAG_FULL_RANGE,
  YUV420P_HEADER_LEN,
} from '../src/video/webgl_yuv_decoder';

function buildYuv420pFrame(
  width: number,
  height: number,
  opts: { strideY?: number; flags?: number; fillY?: number; fillU?: number; fillV?: number } = {},
): Uint8Array {
  const strideY = opts.strideY ?? width;
  const effectiveStrideY = strideY === 0 ? width : strideY;
  const uvHeight = height >>> 1;
  const strideUV = effectiveStrideY >>> 1;
  const yLen = effectiveStrideY * height;
  const uvLen = strideUV * uvHeight;
  const buf = new Uint8Array(YUV420P_HEADER_LEN + yLen + uvLen * 2);
  buf[0] = 0x59; // 'Y'
  buf[1] = 0x55; // 'U'
  buf[2] = 0x31; // '1'
  buf[3] = 0x32; // '2'
  const view = new DataView(buf.buffer);
  view.setUint16(4, width, true);
  view.setUint16(6, height, true);
  view.setUint16(8, strideY, true);
  view.setUint16(10, opts.flags ?? YUV420P_FLAG_BT709, true);
  buf.fill(opts.fillY ?? 0x80, YUV420P_HEADER_LEN, YUV420P_HEADER_LEN + yLen);
  buf.fill(opts.fillU ?? 0x80, YUV420P_HEADER_LEN + yLen, YUV420P_HEADER_LEN + yLen + uvLen);
  buf.fill(opts.fillV ?? 0x80, YUV420P_HEADER_LEN + yLen + uvLen);
  return buf;
}

interface MockWebGlContext {
  VERTEX_SHADER: number;
  FRAGMENT_SHADER: number;
  COMPILE_STATUS: number;
  LINK_STATUS: number;
  ARRAY_BUFFER: number;
  STATIC_DRAW: number;
  FLOAT: number;
  TEXTURE0: number;
  TEXTURE_2D: number;
  TEXTURE_MIN_FILTER: number;
  TEXTURE_MAG_FILTER: number;
  TEXTURE_WRAP_S: number;
  TEXTURE_WRAP_T: number;
  LINEAR: number;
  CLAMP_TO_EDGE: number;
  UNPACK_ALIGNMENT: number;
  UNSIGNED_BYTE: number;
  LUMINANCE: number;
  R8?: number;
  RED?: number;
  TRIANGLE_STRIP: number;
  COLOR_BUFFER_BIT: number;
  loseContextSpy: ReturnType<typeof vi.fn>;
  uniformLocations: Map<string, { name: string }>;
  createShader: ReturnType<typeof vi.fn>;
  shaderSource: ReturnType<typeof vi.fn>;
  compileShader: ReturnType<typeof vi.fn>;
  getShaderParameter: ReturnType<typeof vi.fn>;
  getShaderInfoLog: ReturnType<typeof vi.fn>;
  deleteShader: ReturnType<typeof vi.fn>;
  createProgram: ReturnType<typeof vi.fn>;
  attachShader: ReturnType<typeof vi.fn>;
  linkProgram: ReturnType<typeof vi.fn>;
  getProgramParameter: ReturnType<typeof vi.fn>;
  getProgramInfoLog: ReturnType<typeof vi.fn>;
  useProgram: ReturnType<typeof vi.fn>;
  deleteProgram: ReturnType<typeof vi.fn>;
  createBuffer: ReturnType<typeof vi.fn>;
  bindBuffer: ReturnType<typeof vi.fn>;
  bufferData: ReturnType<typeof vi.fn>;
  deleteBuffer: ReturnType<typeof vi.fn>;
  getAttribLocation: ReturnType<typeof vi.fn>;
  enableVertexAttribArray: ReturnType<typeof vi.fn>;
  vertexAttribPointer: ReturnType<typeof vi.fn>;
  createTexture: ReturnType<typeof vi.fn>;
  activeTexture: ReturnType<typeof vi.fn>;
  bindTexture: ReturnType<typeof vi.fn>;
  texParameteri: ReturnType<typeof vi.fn>;
  texImage2D: ReturnType<typeof vi.fn>;
  texSubImage2D: ReturnType<typeof vi.fn>;
  deleteTexture: ReturnType<typeof vi.fn>;
  getUniformLocation: ReturnType<typeof vi.fn>;
  uniform1i: ReturnType<typeof vi.fn>;
  uniform1f: ReturnType<typeof vi.fn>;
  pixelStorei: ReturnType<typeof vi.fn>;
  viewport: ReturnType<typeof vi.fn>;
  clearColor: ReturnType<typeof vi.fn>;
  clear: ReturnType<typeof vi.fn>;
  drawArrays: ReturnType<typeof vi.fn>;
  getExtension: ReturnType<typeof vi.fn>;
}

function createMockWebGlContext(webgl2 = true): MockWebGlContext {
  const loseContextSpy = vi.fn();
  const uniformLocations = new Map<string, { name: string }>();
  const ctx: MockWebGlContext = {
    VERTEX_SHADER: 0x8b31,
    FRAGMENT_SHADER: 0x8b30,
    COMPILE_STATUS: 0x8b81,
    LINK_STATUS: 0x8b82,
    ARRAY_BUFFER: 0x8892,
    STATIC_DRAW: 0x88e4,
    FLOAT: 0x1406,
    TEXTURE0: 0x84c0,
    TEXTURE_2D: 0x0de1,
    TEXTURE_MIN_FILTER: 0x2801,
    TEXTURE_MAG_FILTER: 0x2800,
    TEXTURE_WRAP_S: 0x2802,
    TEXTURE_WRAP_T: 0x2803,
    LINEAR: 0x2601,
    CLAMP_TO_EDGE: 0x812f,
    UNPACK_ALIGNMENT: 0x0cf5,
    UNSIGNED_BYTE: 0x1401,
    LUMINANCE: 0x1909,
    TRIANGLE_STRIP: 0x0005,
    COLOR_BUFFER_BIT: 0x4000,
    loseContextSpy,
    uniformLocations,
    createShader: vi.fn((type: number) => ({ kind: 'shader', type })),
    shaderSource: vi.fn(),
    compileShader: vi.fn(),
    getShaderParameter: vi.fn(() => true),
    getShaderInfoLog: vi.fn(() => ''),
    deleteShader: vi.fn(),
    createProgram: vi.fn(() => ({ kind: 'program' })),
    attachShader: vi.fn(),
    linkProgram: vi.fn(),
    getProgramParameter: vi.fn(() => true),
    getProgramInfoLog: vi.fn(() => ''),
    useProgram: vi.fn(),
    deleteProgram: vi.fn(),
    createBuffer: vi.fn(() => ({ kind: 'buffer' })),
    bindBuffer: vi.fn(),
    bufferData: vi.fn(),
    deleteBuffer: vi.fn(),
    getAttribLocation: vi.fn((_prog: unknown, name: string) => (name === 'aPos' ? 0 : 1)),
    enableVertexAttribArray: vi.fn(),
    vertexAttribPointer: vi.fn(),
    createTexture: vi.fn(() => ({ kind: 'texture' })),
    activeTexture: vi.fn(),
    bindTexture: vi.fn(),
    texParameteri: vi.fn(),
    texImage2D: vi.fn(),
    texSubImage2D: vi.fn(),
    deleteTexture: vi.fn(),
    getUniformLocation: vi.fn((_prog: unknown, name: string) => {
      const loc = { name };
      uniformLocations.set(name, loc);
      return loc;
    }),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    pixelStorei: vi.fn(),
    viewport: vi.fn(),
    clearColor: vi.fn(),
    clear: vi.fn(),
    drawArrays: vi.fn(),
    getExtension: vi.fn((name: string) =>
      name === 'WEBGL_lose_context' ? { loseContext: loseContextSpy } : null,
    ),
  };
  if (webgl2) {
    ctx.R8 = 0x8229;
    ctx.RED = 0x1903;
  }
  return ctx;
}

function makePointerEvent(
  type: string,
  x: number,
  y: number,
  opts: { pointerId?: number; button?: number; ctrlKey?: boolean; shiftKey?: boolean } = {},
): PointerEvent {
  const ev = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: x,
    clientY: y,
    button: opts.button ?? 0,
    ctrlKey: opts.ctrlKey ?? false,
    shiftKey: opts.shiftKey ?? false,
  }) as unknown as PointerEvent;
  Object.defineProperty(ev, 'pointerId', { value: opts.pointerId ?? 5 });
  Object.defineProperty(ev, 'pressure', { value: 0.65 });
  return ev;
}

const SINGLE_SCREEN_CAPS: CapabilityManifest = {
  tier: 'TIER_DEV_NATIVE_1',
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
  details: [],
};

const SAMPLE_TELEMETRY: TelemetrySnapshot = {
  battery_mv: 4210,
  current_ua: -380000,
  temp_decidegc: 356,
  soc_pct: 84,
  dpms_flags: 1,
  primary_dpms_on: true,
  secondary_dpms_on: false,
  brightness_primary: 2048,
  fps_x10_primary: 600,
  fps_x10_secondary: 0,
  pd_mv: 9000,
  pd_ma: 2000,
  dropped_frames_total: 0,
  pts_us: 1000n,
};

function makeLogEntry(
  source: LogEntry['source'],
  level: LogEntry['level'],
  line: string,
  wallTsMs = 1765317000000,
): LogEntry {
  return {
    source_id: source === 'KMSG' ? 2 : source === 'AVC' ? 3 : 1,
    source,
    level_id: level === 'FATAL' ? 5 : level === 'ERROR' ? 4 : level === 'WARN' ? 3 : 2,
    level,
    wall_ts_ms: wallTsMs,
    pts_us: 0n,
    line,
  };
}

describe('Phase 8: WebGL YUV420P decoder, scrcpy controls, single-screen telemetry polish, and kernel log noise filter', () => {
  const origVideoDecoder = (globalThis as Record<string, unknown>)['VideoDecoder'];
  const origMediaSource = (globalThis as Record<string, unknown>)['MediaSource'];
  const origRaf = globalThis.requestAnimationFrame;
  const origCancelRaf = globalThis.cancelAnimationFrame;

  beforeEach(() => {
    setLocale('zh-CN');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    setLocale('zh-CN');
    document.body.replaceChildren();
    const g = globalThis as Record<string, unknown>;
    if (origVideoDecoder === undefined) delete g['VideoDecoder'];
    else g['VideoDecoder'] = origVideoDecoder;
    if (origMediaSource === undefined) delete g['MediaSource'];
    else g['MediaSource'] = origMediaSource;
    globalThis.requestAnimationFrame = origRaf;
    globalThis.cancelAnimationFrame = origCancelRaf;
  });

  it('parses YU12 headers, renders planar YUV420P on WebGL2 & WebGL1, drops superseded frames, and separates webglCanvasElement from 2D canvas with seamless fallback', async () => {
    // 1) YU12 wire format parsing & validation
    const frameBt709 = buildYuv420pFrame(8, 4, { flags: YUV420P_FLAG_BT709 });
    expect(isYuv420pFrame(frameBt709)).toBe(true);
    const parsed709 = parseYuv420pHeader(frameBt709);
    expect(parsed709).toMatchObject({
      width: 8,
      height: 4,
      strideY: 8,
      strideUV: 4,
      uvWidth: 4,
      uvHeight: 2,
      bt709: true,
      fullRange: false,
      yOffset: 12,
      yLength: 32,
      uOffset: 44,
      uLength: 8,
      vOffset: 52,
      vLength: 8,
      expectedBytes: 60,
    });

    const frameBt601Full = buildYuv420pFrame(6, 4, {
      strideY: 8,
      flags: YUV420P_FLAG_FULL_RANGE,
    });
    const parsed601 = parseYuv420pHeader(frameBt601Full);
    expect(parsed601).toMatchObject({
      width: 6,
      height: 4,
      strideY: 8,
      strideUV: 4,
      bt709: false,
      fullRange: true,
      expectedBytes: 12 + 32 + 8 + 8,
    });

    // Reject bad magic, short buffers, odd dimensions, stride < width
    expect(isYuv420pFrame(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe(false);
    expect(parseYuv420pHeader(new Uint8Array([0x59, 0x55, 0x31, 0x32, 8, 0]))).toBeNull();
    const oddBuf = new Uint8Array(12);
    oddBuf.set([0x59, 0x55, 0x31, 0x32], 0);
    new DataView(oddBuf.buffer).setUint16(4, 7, true);
    new DataView(oddBuf.buffer).setUint16(6, 4, true);
    expect(parseYuv420pHeader(oddBuf)).toBeNull();

    // 2) Probe returns false when WebGL unavailable (2D-only mock)
    const mock2d = {
      fillStyle: '',
      fillRect: vi.fn(),
      drawImage: vi.fn(),
      clearRect: vi.fn(),
    };
    const getCtxSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext');
    getCtxSpy.mockReturnValue(mock2d as unknown as CanvasRenderingContext2D);
    expect(probeWebGlYuv420p()).toBe(false);

    // 3) Probe returns true with mock WebGL2 context, cleans up via loseContext(),
    //    and probeSupportedCodecs() inserts 'webgl-yuv420p' after MSE and before MJPEG!
    const mockGl2 = createMockWebGlContext(true);
    const canvasContextBindings = new WeakMap<HTMLCanvasElement, string>();
    getCtxSpy.mockImplementation(function (this: HTMLCanvasElement, kind: string) {
      const existing = canvasContextBindings.get(this);
      if (existing && existing !== kind) {
        // Enforce real HTML5 single-context-type-per-canvas rule!
        return null;
      }
      if (kind === 'webgl2') {
        canvasContextBindings.set(this, 'webgl2');
        return mockGl2 as unknown as WebGL2RenderingContext;
      }
      if (kind === '2d') {
        canvasContextBindings.set(this, '2d');
        return mock2d as unknown as CanvasRenderingContext2D;
      }
      return null;
    } as unknown as typeof HTMLCanvasElement.prototype.getContext);

    expect(probeWebGlYuv420p()).toBe(true);
    expect(mockGl2.loseContextSpy).toHaveBeenCalledTimes(1);

    const g = globalThis as Record<string, unknown>;
    delete g['VideoDecoder'];
    g['MediaSource'] = class extends EventTarget {
      static isTypeSupported = vi.fn(() => true);
      addSourceBuffer = vi.fn();
    };
    const probeWithMse = await probeSupportedCodecs();
    expect(probeWithMse.codecs).toEqual(['mse-fmp4-h264', 'webgl-yuv420p', 'mjpeg']);
    expect(negotiateVideoMode(['webgl-yuv420p', 'mjpeg'])).toBe('yuv420p-webgl');
    expect(negotiateVideoMode(probeWithMse.codecs, 'yuv420p-webgl')).toBe('yuv420p-webgl');

    // 4) Direct WebGlYuvVideoDecoder: drops superseded frames before rAF, uses texImage2D -> texSubImage2D,
    //    passes uBt709 uniform, and clears to pure black!
    const rafCallbacks = new Map<number, FrameRequestCallback>();
    let nextRafId = 1;
    const flushRaf = (ts = 16) => {
      const pending = Array.from(rafCallbacks.entries());
      rafCallbacks.clear();
      for (const [, cb] of pending) {
        cb(ts);
      }
    };
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      const id = nextRafId++;
      rafCallbacks.set(id, cb);
      return id;
    });
    globalThis.cancelAnimationFrame = vi.fn((id: number) => {
      rafCallbacks.delete(id);
    });

    const glCanvas = document.createElement('canvas');
    const rendered: Array<{ w: number; h: number; pts: bigint }> = [];
    const decoder = new WebGlYuvVideoDecoder(glCanvas, {
      onFrameRendered: (w, h, pts) => rendered.push({ w, h, pts }),
    });
    decoder.start();

    // Push 2 frames back-to-back before rAF -> only latest (pts 200n) is uploaded & rendered!
    decoder.decode(buildYuv420pFrame(8, 4, { flags: YUV420P_FLAG_BT709 }), 100n, true);
    decoder.decode(buildYuv420pFrame(8, 4, { flags: YUV420P_FLAG_BT709 }), 200n, false);
    expect(rafCallbacks.size).toBe(1);
    flushRaf(16);

    expect(rendered).toEqual([{ w: 8, h: 4, pts: 200n }]);
    expect(mockGl2.pixelStorei).toHaveBeenCalledWith(mockGl2.UNPACK_ALIGNMENT, 1);
    expect(mockGl2.texImage2D).toHaveBeenCalledTimes(3); // Y, U, V allocated with R8/RED
    expect(mockGl2.texImage2D.mock.calls[0]?.[2]).toBe(mockGl2.R8);
    expect(mockGl2.texImage2D.mock.calls[0]?.[6]).toBe(mockGl2.RED);
    expect(mockGl2.drawArrays).toHaveBeenCalledWith(mockGl2.TRIANGLE_STRIP, 0, 4);
    expect(mockGl2.uniform1f).toHaveBeenCalledWith(mockGl2.uniformLocations.get('uBt709'), 1.0);

    // Same-dimension next frame -> uses fast texSubImage2D instead of reallocating textures!
    decoder.decode(buildYuv420pFrame(8, 4, { flags: 0 }), 300n, false);
    flushRaf(32);
    expect(mockGl2.texImage2D).toHaveBeenCalledTimes(3);
    expect(mockGl2.texSubImage2D).toHaveBeenCalledTimes(3);
    expect(mockGl2.uniform1f).toHaveBeenCalledWith(mockGl2.uniformLocations.get('uBt709'), 0.0);

    // Truncated frame is cleanly ignored
    decoder.decode(frameBt709.subarray(0, 20), 400n, false);
    expect(rafCallbacks.size).toBe(0);

    // clearCanvasToBlack clears GL buffer and discards any queued frame
    decoder.decode(frameBt709, 500n, false);
    decoder.clearCanvasToBlack();
    expect(mockGl2.clearColor).toHaveBeenCalledWith(0, 0, 0, 1);
    expect(mockGl2.clear).toHaveBeenCalledWith(mockGl2.COLOR_BUFFER_BIT);
    expect(globalThis.cancelAnimationFrame).toHaveBeenCalled();
    expect(rafCallbacks.size).toBe(0);

    decoder.dispose();

    // 5) WebGL1 fallback uses LUMINANCE textures
    const mockGl1 = createMockWebGlContext(false);
    const gl1Canvas = document.createElement('canvas');
    vi.spyOn(gl1Canvas, 'getContext').mockImplementation((kind: string) =>
      kind === 'webgl' ? (mockGl1 as unknown as WebGLRenderingContext) : null,
    );
    const gl1Rendered = vi.fn();
    const gl1Decoder = new WebGlYuvVideoDecoder(gl1Canvas, { onFrameRendered: gl1Rendered });
    gl1Decoder.start();
    gl1Decoder.decode(frameBt709, 999n, true);
    flushRaf(48);
    expect(gl1Rendered).toHaveBeenCalledWith(8, 4, 999n);
    expect(mockGl1.texImage2D.mock.calls[0]?.[2]).toBe(mockGl1.LUMINANCE);
    gl1Decoder.dispose();

    // 6) VideoSurface dedicated webglCanvasElement separation, YU12 sniff, privacy curtain, and context-loss fallback!
    delete g['MediaSource'];
    const modeHistory: string[] = [];
    const surface = new VideoSurface({
      displayId: 0,
      onModeChange: (m) => modeHistory.push(m),
    });
    expect(surface.webglCanvasElement).not.toBe(surface.canvasElement);
    expect(surface.webglCanvasElement.classList.contains('video-canvas-webgl')).toBe(true);
    expect(surface.webglCanvasElement.draggable).toBe(false);

    // First activate mjpeg-delta (binds 2D context on canvasElement ONLY), then sniff incoming YU12!
    surface.activateMode('mjpeg-delta');
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.webglCanvasElement.hidden).toBe(true);

    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 10_000n,
      payload: frameBt709,
    });
    expect(surface.mode).toBe('yuv420p-webgl');
    expect(surface.webglCanvasElement.hidden).toBe(false);
    expect(surface.canvasElement.hidden).toBe(true);
    expect(surface.videoElement.hidden).toBe(true);

    flushRaf(64);
    expect(surface.getStats().decodedFrames).toBe(1);

    // FLAG_PRIVACY_BLANK hides webglCanvasElement and clears GL + 2D canvases
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_PRIVACY_BLANK,
      ptsUs: 12_000n,
      payload: new Uint8Array(0),
    });
    expect(surface.webglCanvasElement.hidden).toBe(true);
    expect(surface.curtainElement.hidden).toBe(false);

    // Resume YU12 frame restores webglCanvasElement
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 14_000n,
      payload: frameBt709,
    });
    expect(surface.webglCanvasElement.hidden).toBe(false);
    expect(surface.curtainElement.hidden).toBe(true);

    // webglcontextlost gracefully falls back to mjpeg-delta on 2D canvasElement!
    surface.webglCanvasElement.dispatchEvent(new Event('webglcontextlost', { cancelable: true }));
    expect(surface.mode).toBe('mjpeg-delta');
    expect(surface.webglCanvasElement.hidden).toBe(true);
    expect(surface.canvasElement.hidden).toBe(false);
    expect(modeHistory).toContain('yuv420p-webgl');

    surface.dispose();

    // 7) DeviceStreamSession accepts stream_mode negotiated_video='yuv420p-webgl'
    class MockWs extends EventTarget {
      readyState = 1;
      binaryType: BinaryType = 'arraybuffer';
      send = vi.fn();
      close = vi.fn();
    }
    let mockWs: MockWs | null = null;
    const modes: WsStreamModeMessage[] = [];
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'a'.repeat(64),
      webSocketFactory: () => {
        mockWs = new MockWs();
        return mockWs as unknown as WebSocket;
      },
    });
    const session = client.connectDeviceStream('dev-webgl-01', {
      codecs: ['webgl-yuv420p', 'mjpeg'],
      callbacks: { onStreamMode: (m) => modes.push(m) },
    });
    mockWs!.dispatchEvent(new Event('open'));
    mockWs!.dispatchEvent(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'auth_ok',
          negotiated_video: 'mjpeg-delta',
          gate_state: 'STANDALONE_IDLE',
        }),
      }),
    );
    await session.ready;
    mockWs!.dispatchEvent(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'stream_mode',
          negotiated_video: 'yuv420p-webgl',
          stream_source: 'agent_usb_h264',
        }),
      }),
    );
    expect(modes[0]?.negotiated_video).toBe('yuv420p-webgl');
    expect(session.currentNegotiatedVideo).toBe('yuv420p-webgl');
    session.close();
  });

  it('implements scrcpy mouse buttons, Ctrl+Drag mirrored pinch, Shift+Drag parallel 2-finger, global keyboard shortcuts, cheat sheet popover, and single-screen secondary hide', async () => {
    vi.useFakeTimers();
    const inputs: InputEventRecord[] = [];
    const pastedTexts: string[] = [];

    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
      onPasteText: (text) => {
        pastedTexts.push(text);
      },
    });
    document.body.appendChild(stage.element);
    stage.setCapabilities(SINGLE_SCREEN_CAPS);

    const rect = {
      left: 0,
      top: 0,
      width: 360,
      height: 800,
      right: 360,
      bottom: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect;
    vi.spyOn(stage.primarySurface.element, 'getBoundingClientRect').mockReturnValue(rect);
    const target = stage.primarySurface.element;

    // 1) Single-screen polish: secondaryToggleBtn auto-hides when display_secondary === false,
    //    auto-unhides on display_secondary === true OR when frame arrives on displayId 1!
    const secBtn = stage.element.querySelector('[data-action="toggle-secondary"]') as HTMLButtonElement;
    expect(secBtn.hidden).toBe(true);
    stage.setCapabilities({ ...SINGLE_SCREEN_CAPS, display_secondary: true });
    expect(secBtn.hidden).toBe(false);
    stage.setCapabilities(SINGLE_SCREEN_CAPS);
    expect(secBtn.hidden).toBe(true);
    stage.handleVideoFrame(1, {
      channelId: MuxChannel.CH_VIDEO_SECONDARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 100n,
      payload: new Uint8Array(0),
    });
    expect(secBtn.hidden).toBe(false);
    stage.setSecondaryVisible(false);
    expect(secBtn.hidden).toBe(true);

    // 2) Mouse buttons: auxclick/mousedown prevented; right=Back (or Power when screen off), middle=Home, side 3=Back, side 4=Recent(2078)
    for (const btnCode of [1, 2, 3, 4]) {
      const aux = new MouseEvent('auxclick', { bubbles: true, cancelable: true, button: btnCode });
      target.dispatchEvent(aux);
      expect(aux.defaultPrevented).toBe(true);

      const md = new MouseEvent('mousedown', { bubbles: true, cancelable: true, button: btnCode });
      target.dispatchEvent(md);
      expect(md.defaultPrevented).toBe(true);
    }

    // Right-click while screen ON -> Back (2), NO TOUCH_DOWN!
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 180, 400, { button: 2 }));
    expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
      { kind: InputEventKind.KEY_DOWN, key: 2 },
      { kind: InputEventKind.KEY_UP, key: 2 },
    ]);

    // Right-click while screen OFF overlay visible -> Power wake (18)!
    stage.setPrimaryDisplayPowerState(false, 0);
    expect(stage.primarySurface.isScreenOffOverlayVisible).toBe(true);
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 180, 400, { button: 2 }));
    expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
      { kind: InputEventKind.KEY_DOWN, key: 18 },
      { kind: InputEventKind.KEY_UP, key: 18 },
    ]);
    stage.setPrimaryDisplayPowerState(true, 1800);

    // Middle-click -> Home (1)
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 180, 400, { button: 1 }));
    expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
      { kind: InputEventKind.KEY_DOWN, key: 1 },
      { kind: InputEventKind.KEY_UP, key: 1 },
    ]);

    // Side button 3 -> Back (2); Side button 4 -> Recent Apps (2078)
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 180, 400, { button: 3 }));
    target.dispatchEvent(makePointerEvent('pointerdown', 180, 400, { button: 4 }));
    expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
      { kind: InputEventKind.KEY_DOWN, key: 2 },
      { kind: InputEventKind.KEY_UP, key: 2 },
      { kind: InputEventKind.KEY_DOWN, key: 2078 },
      { kind: InputEventKind.KEY_UP, key: 2078 },
    ]);

    // 3) Ctrl + Left-Drag: synchronized 2-finger mirrored pinch across screen center + dual dots + center anchor!
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 270, 200, { pointerId: 30, ctrlKey: true }));
    expect(inputs).toHaveLength(2);
    expect(inputs[0]).toMatchObject({
      eventKind: InputEventKind.TOUCH_DOWN,
      pointerOrSlot: 0,
      xOrKeycode: 1079,
      yOrScancode: 800,
      modifiers: INPUT_MOD_CTRL,
    });
    expect(inputs[1]).toMatchObject({
      eventKind: InputEventKind.TOUCH_DOWN,
      pointerOrSlot: 1,
      xOrKeycode: 361,
      yOrScancode: 2400,
      modifiers: INPUT_MOD_CTRL,
    });
    expect(target.querySelectorAll('.touch-pointer-dot')).toHaveLength(2);
    expect(target.querySelector('.touch-pointer-dot-virtual')).not.toBeNull();
    expect(target.querySelector('.touch-pinch-anchor')).not.toBeNull();

    vi.advanceTimersByTime(10);
    target.dispatchEvent(makePointerEvent('pointermove', 300, 160, { pointerId: 30, ctrlKey: true }));
    expect(inputs).toHaveLength(4);
    expect(inputs[2]).toMatchObject({ eventKind: InputEventKind.TOUCH_MOVE, pointerOrSlot: 0 });
    expect(inputs[3]).toMatchObject({ eventKind: InputEventKind.TOUCH_MOVE, pointerOrSlot: 1 });

    target.dispatchEvent(makePointerEvent('pointerup', 300, 160, { pointerId: 30, ctrlKey: true }));
    expect(inputs.slice(-2)).toMatchObject([
      { eventKind: InputEventKind.TOUCH_UP, pointerOrSlot: 0 },
      { eventKind: InputEventKind.TOUCH_UP, pointerOrSlot: 1 },
    ]);
    expect(target.querySelectorAll('.touch-pointer-dot')).toHaveLength(0);
    expect(target.querySelector('.touch-pinch-anchor')).toBeNull();

    // 4) Shift + Left-Drag: synchronized 2-finger parallel drag with +14% width offset!
    inputs.length = 0;
    target.dispatchEvent(makePointerEvent('pointerdown', 90, 400, { pointerId: 31, shiftKey: true }));
    const expectedOffsetX = Math.round(1440 * 0.14); // 202
    expect(inputs).toHaveLength(2);
    expect(inputs[0]).toMatchObject({
      eventKind: InputEventKind.TOUCH_DOWN,
      pointerOrSlot: 0,
      xOrKeycode: 360,
      yOrScancode: 1600,
      modifiers: INPUT_MOD_SHIFT,
    });
    expect(inputs[1]).toMatchObject({
      eventKind: InputEventKind.TOUCH_DOWN,
      pointerOrSlot: 1,
      xOrKeycode: 360 + expectedOffsetX,
      yOrScancode: 1600,
      modifiers: INPUT_MOD_SHIFT,
    });
    expect(target.querySelectorAll('.touch-pointer-dot')).toHaveLength(2);
    expect(target.querySelector('.touch-pinch-anchor')).toBeNull();

    target.dispatchEvent(makePointerEvent('pointerup', 90, 300, { pointerId: 31, shiftKey: true }));
    expect(inputs.slice(-2)).toMatchObject([
      { eventKind: InputEventKind.TOUCH_UP, pointerOrSlot: 0 },
      { eventKind: InputEventKind.TOUCH_UP, pointerOrSlot: 1 },
    ]);

    // 5) Global scrcpy keyboard shortcuts (Escape, Alt+H/B/S/P/Up/Down, Alt+N double-tap -> 2800/2801)
    const primaryPane = stage.element.querySelector('.screen-pane-primary') as HTMLDivElement;
    primaryPane.focus();

    const expectedShortcuts: Array<[KeyboardEventInit, number]> = [
      [{ key: 'Escape', code: 'Escape' }, 2],
      [{ key: 'h', code: 'KeyH', altKey: true }, 1],
      [{ key: 'b', code: 'KeyB', altKey: true }, 2],
      [{ key: 's', code: 'KeyS', altKey: true }, 2078],
      [{ key: 'p', code: 'KeyP', altKey: true }, 18],
      [{ key: 'ArrowUp', code: 'ArrowUp', altKey: true }, 16],
      [{ key: 'ArrowDown', code: 'ArrowDown', altKey: true }, 17],
    ];
    for (const [evInit, expectedKeycode] of expectedShortcuts) {
      inputs.length = 0;
      const ev = new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...evInit });
      primaryPane.dispatchEvent(ev);
      expect(ev.defaultPrevented).toBe(true);
      expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
        { kind: InputEventKind.KEY_DOWN, key: expectedKeycode },
        { kind: InputEventKind.KEY_UP, key: expectedKeycode },
      ]);
    }

    // Alt+N once -> Notification Shade (2800); second time within 1800ms -> Control Center (2801);
    // after > 1800ms -> Notification Shade (2800) again!
    inputs.length = 0;
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', code: 'KeyN', altKey: true, cancelable: true }));
    vi.advanceTimersByTime(500);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', code: 'KeyN', altKey: true, cancelable: true }));
    vi.advanceTimersByTime(2000);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'n', code: 'KeyN', altKey: true, cancelable: true }));
    expect(inputs.filter((i) => i.eventKind === InputEventKind.KEY_DOWN).map((i) => i.xOrKeycode)).toEqual([
      2800,
      2801,
      2800,
    ]);

    // Ctrl+V when stage pane focused reads clipboard and calls onPasteText
    const origClipboard = navigator.clipboard;
    Object.defineProperty(navigator, 'clipboard', {
      value: { readText: vi.fn(async () => '你好 UnioDeck') },
      configurable: true,
    });
    try {
      primaryPane.focus();
      primaryPane.dispatchEvent(
        new KeyboardEvent('keydown', {
          bubbles: true,
          cancelable: true,
          key: 'v',
          code: 'KeyV',
          ctrlKey: true,
        }),
      );
      await Promise.resolve();
      await Promise.resolve();
      expect(pastedTexts).toEqual(['你好 UnioDeck']);
    } finally {
      Object.defineProperty(navigator, 'clipboard', {
        value: origClipboard,
        configurable: true,
      });
    }

    // 6) Shortcut Cheat Sheet toggle via toolbar button, F1, ?, and Escape close (without firing Back!)
    const helpBtn = stage.element.querySelector('[data-action="toggle-shortcuts"]') as HTMLButtonElement;
    const popover = stage.element.querySelector('[data-shortcuts-popover="true"]') as HTMLDivElement;
    expect(helpBtn.textContent).toBe('键鼠快捷键');
    expect(popover.hidden).toBe(true);

    helpBtn.click();
    expect(stage.isShortcutsOpen).toBe(true);
    expect(popover.hidden).toBe(false);

    // Escape closes popover and MUST NOT emit Back keycode!
    inputs.length = 0;
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', cancelable: true }));
    expect(stage.isShortcutsOpen).toBe(false);
    expect(popover.hidden).toBe(true);
    expect(inputs).toHaveLength(0);

    // F1 opens and ? closes
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'F1', code: 'F1', cancelable: true }));
    expect(stage.isShortcutsOpen).toBe(true);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '?', code: 'Slash', shiftKey: true, cancelable: true }));
    expect(stage.isShortcutsOpen).toBe(false);

    // Locale switch updates cheat sheet labels
    setLocale('en');
    expect(helpBtn.textContent).toBe('Shortcuts');
    expect(popover.textContent).toContain('Mouse & Keyboard Shortcuts');
    setLocale('zh-CN');

    // 7) Shortcuts MUST be completely skipped when focus is inside <input> or <textarea>!
    const textInput = document.createElement('input');
    document.body.appendChild(textInput);
    textInput.focus();
    inputs.length = 0;
    textInput.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, key: 'Escape', code: 'Escape' }));
    textInput.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, key: 'h', code: 'KeyH', altKey: true }));
    textInput.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, key: '?', code: 'Slash', shiftKey: true }));
    expect(inputs).toHaveLength(0);
    expect(stage.isShortcutsOpen).toBe(false);

    // 8) Stream metrics show WebGL 直绘 + 桌面 XX fps label
    const mockGl2 = createMockWebGlContext(true);
    vi.spyOn(stage.primarySurface.webglCanvasElement, 'getContext').mockReturnValue(
      mockGl2 as unknown as WebGL2RenderingContext,
    );
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      mockGl2 as unknown as WebGL2RenderingContext,
    );
    stage.setStreamMode('yuv420p-webgl', 'yu12', 'agent_usb_h264');
    const metricsEl = stage.element.querySelector('.stage-stream-metrics') as HTMLSpanElement;
    expect(metricsEl.textContent).toContain('WebGL 直绘');
    expect(metricsEl.textContent).toContain('H.264 硬件流');

    stage.dispose();
  });

  it('displays clear device stream FPS vs desktop render FPS and single-screen DPMS label in TelemetryPanel', () => {
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      fillStyle: '',
      strokeStyle: '',
      lineWidth: 1,
      fillRect: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
    } as unknown as CanvasRenderingContext2D);

    const panel = new TelemetryPanel();
    panel.setSecondarySupported(false);
    panel.update(SAMPLE_TELEMETRY);
    panel.updateClientFps(0, 48.5);

    const cards = Array.from(panel.element.querySelectorAll('.telemetry-card'));
    const fpsCard = cards[3]!;
    const displayCard = cards[4]!;

    // Single-screen zh-CN: crystal clear Device stream vs Desktop render FPS, and 亮屏 instead of 主:亮 副:灭!
    expect(fpsCard.querySelector('.telemetry-value')?.textContent).toBe('设备采集 60.0 fps');
    expect(fpsCard.querySelector('.telemetry-sub')?.textContent).toBe('桌面呈现 48.5 fps');
    expect(fpsCard.textContent).not.toContain('副屏');
    expect(displayCard.querySelector('.telemetry-value')?.textContent).toBe('亮屏');
    expect(displayCard.textContent).not.toContain('副:');

    // Screen off on single-screen shows 熄屏
    panel.update({ ...SAMPLE_TELEMETRY, primary_dpms_on: false, brightness_primary: 0 });
    expect(displayCard.querySelector('.telemetry-value')?.textContent).toBe('熄屏');

    // English locale single-screen labels
    setLocale('en');
    panel.update(SAMPLE_TELEMETRY);
    expect(fpsCard.querySelector('.telemetry-value')?.textContent).toBe('Device capture 60.0 fps');
    expect(fpsCard.querySelector('.telemetry-sub')?.textContent).toBe('Desktop presentation 48.5 fps');
    expect(displayCard.querySelector('.telemetry-value')?.textContent).toBe('Screen On');
    setLocale('zh-CN');

    // Dual-screen device restores secondary FPS & P/S DPMS readout!
    panel.setSecondarySupported(true);
    expect(fpsCard.querySelector('.telemetry-value')?.textContent).toBe('设备采集 60.0 fps / 副屏: 0.0 fps');
    expect(fpsCard.querySelector('.telemetry-sub')?.textContent).toBe('桌面呈现 48.5 fps / 副屏: — fps');
    expect(displayCard.querySelector('.telemetry-value')?.textContent).toBe('主:亮 副:灭');

    panel.dispose();
  });

  it('collapses repetitive kernel polling spam by default in LogConsole without ever hiding HILOG, AVC, FATAL, or kernel faults, and supports click-to-expand', () => {
    const pollingSamples = [
      '<3>[ 120.11] mca_subpmic: poll vbus=5000mV',
      '<3>[ 121.11] mca_strategy_fg: fg_read_soc=85',
      '<3>[ 122.11] sc6601a_charger: ibat=1200mA',
      '<4>[ 123.11] dw_wdt: feed wdt ok',
      '<6>[ 124.11] batt_thermal temp: 342',
      '<3>[ 125.11] mca_cp_master: status=0x00',
      '<3>[ 126.11] [mca_connector_antiburn] temp=240',
      '<3>[ 127.11] [mca_strategy_buckchg] status=normal',
      '<3>[ 128.11] [mca_panel] poll_ok=1',
      '<3>[ 129.11] [fuelgauge_drv] rsoc=98',
    ];
    for (const line of pollingSamples) {
      expect(isKernelRoutinePollingNoise(makeLogEntry('KMSG', 'ERROR', line))).toBe(true);
      // Non-KMSG sources MUST NEVER be collapsed!
      expect(isKernelRoutinePollingNoise(makeLogEntry('HILOG', 'ERROR', line))).toBe(false);
      expect(isKernelRoutinePollingNoise(makeLogEntry('AVC', 'ERROR', line))).toBe(false);
      // FATAL KMSG MUST NEVER be collapsed!
      expect(isKernelRoutinePollingNoise(makeLogEntry('KMSG', 'FATAL', line))).toBe(false);
    }

    // Real kernel crash / fault keywords MUST NEVER be hidden even if polling token appears!
    const criticalLines = [
      'Kernel panic - not syncing: mca_subpmic bus hang',
      'Internal error: Oops: 96000004 in mca_smart_charge',
      'BUG: soft lockup - CPU#3 stuck for 22s during feed wdt',
      'dw_wdt: watchdog timeout triggered reset',
      'audit: avc: denied { read } for sc6601a_node',
      'Out of memory: Killed process 1234',
      'thermal shutdown imminent batt_thermal temp: 980',
    ];
    for (const line of criticalLines) {
      expect(isKernelRoutinePollingNoise(makeLogEntry('KMSG', 'ERROR', line))).toBe(false);
    }

    const consoleView = new LogConsole();
    document.body.appendChild(consoleView.element);

    const filterBtn = consoleView.element.querySelector(
      '[data-action="toggle-noise-filter"]',
    ) as HTMLButtonElement;
    const collapsedPill = consoleView.element.querySelector(
      '.log-noise-pill',
    ) as HTMLSpanElement;

    expect(consoleView.isNoiseFilterEnabled).toBe(true);
    expect(filterBtn.classList.contains('active')).toBe(true);
    expect(filterBtn.dataset['noiseFilter']).toBe('true');
    expect(filterBtn.textContent).toBe('内核降噪');

    const t0 = 1765317000000;
    consoleView.append(makeLogEntry('KMSG', 'ERROR', 'mca_subpmic: poll 1', t0 + 1));
    consoleView.append(makeLogEntry('KMSG', 'ERROR', 'dw_wdt: feed wdt', t0 + 2));
    consoleView.append(makeLogEntry('KMSG', 'WARN', 'batt_thermal temp: 330', t0 + 3));
    consoleView.append(makeLogEntry('KMSG', 'ERROR', 'Kernel panic - not syncing: fatal fault', t0 + 4));
    consoleView.append(makeLogEntry('HILOG', 'INFO', 'WindowManager ready with very long diagnostic payload for click-to-expand', t0 + 5));
    consoleView.append(makeLogEntry('AVC', 'WARN', 'avc: denied ioctl on mca_subpmic_dev', t0 + 6));

    expect(consoleView.getTotalCount()).toBe(6);
    expect(consoleView.getFilteredCount()).toBe(3);
    expect(consoleView.getCollapsedNoiseCount()).toBe(3);
    expect(collapsedPill.hidden).toBe(false);
    expect(collapsedPill.dataset['noiseCollapsed']).toBe('3');
    expect(collapsedPill.textContent).toBe('折叠 3 条');

    // Click-to-expand on a single row when !wrapLines
    const firstVisibleRow = consoleView.element.querySelector('.log-row') as HTMLDivElement;
    expect(firstVisibleRow.classList.contains('is-expanded')).toBe(false);
    firstVisibleRow.click();
    expect(firstVisibleRow.classList.contains('is-expanded')).toBe(true);
    firstVisibleRow.click();
    expect(firstVisibleRow.classList.contains('is-expanded')).toBe(false);

    // Toggle noise filter OFF reveals all 6 entries and hides collapsed pill
    filterBtn.click();
    expect(consoleView.isNoiseFilterEnabled).toBe(false);
    expect(filterBtn.dataset['noiseFilter']).toBe('false');
    expect(consoleView.getFilteredCount()).toBe(6);
    expect(consoleView.getCollapsedNoiseCount()).toBe(0);
    expect(collapsedPill.hidden).toBe(true);

    // English labels work cleanly when re-enabled
    consoleView.setNoiseFilterEnabled(true);
    setLocale('en');
    expect(filterBtn.textContent).toBe('Kernel Filter');
    expect(collapsedPill.textContent).toBe('3 hidden');
    setLocale('zh-CN');

    consoleView.dispose();
  });
});
