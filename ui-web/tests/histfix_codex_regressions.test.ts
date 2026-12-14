import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  encodeMuxFrame,
  FLAG_KEYFRAME,
  MuxChannel,
  resolveRuntimeConfig,
  TAURI_BOOTSTRAP_TIMEOUT_MS,
  UnioDeckClient,
  WsTransportError,
} from '../src/api/client';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { RegressionLifecyclePanel } from '../src/components/RegressionLifecyclePanel';
import { setLocale } from '../src/i18n';
import { UnioDeckApp } from '../src/main';
import { MjpegVideoDecoder } from '../src/video/mjpeg_decoder';
import { YUV420P_HEADER_LEN } from '../src/video/webgl_yuv_decoder';

class ControlledWebSocket extends EventTarget {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readyState = ControlledWebSocket.CONNECTING;
  binaryType: BinaryType = 'arraybuffer';
  readonly sent: Array<string | ArrayBuffer> = [];
  closed = false;
  closeCode: number | undefined;

  constructor(readonly url: string) {
    super();
  }

  send(data: string | ArrayBuffer): void {
    this.sent.push(data);
  }

  close(code = 1000, reason = ''): void {
    if (this.closed) return;
    this.closed = true;
    this.closeCode = code;
    this.readyState = ControlledWebSocket.CLOSED;
    this.dispatchEvent(new CloseEvent('close', { code, reason }));
  }

  emitOpen(): void {
    this.readyState = ControlledWebSocket.OPEN;
    this.dispatchEvent(new Event('open'));
  }

  emitJson(payload: unknown): void {
    this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
  }

  emitError(): void {
    this.dispatchEvent(new Event('error'));
  }

  emitRemoteClose(code: number, reason = ''): void {
    this.closed = true;
    this.closeCode = code;
    this.readyState = ControlledWebSocket.CLOSED;
    this.dispatchEvent(new CloseEvent('close', { code, reason }));
  }
}

function makeYuv420pPayload(width: number, height: number): Uint8Array {
  const yLen = width * height;
  const uvLen = (width >> 1) * (height >> 1);
  const buf = new Uint8Array(YUV420P_HEADER_LEN + yLen + uvLen * 2);
  buf[0] = 0x59; // 'Y'
  buf[1] = 0x55; // 'U'
  buf[2] = 0x31; // '1'
  buf[3] = 0x32; // '2'
  const view = new DataView(buf.buffer);
  view.setUint16(4, width, true);
  view.setUint16(6, height, true);
  view.setUint16(8, width, true);
  view.setUint16(10, 0, true);
  buf.fill(0x80, YUV420P_HEADER_LEN);
  return buf;
}

function makeFakeWebGlContext() {
  const drawCalls = vi.fn();
  const clearCalls = vi.fn();
  const gl = {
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
    LUMINANCE: 0x1909,
    UNSIGNED_BYTE: 0x1401,
    TRIANGLE_STRIP: 0x0005,
    COLOR_BUFFER_BIT: 0x4000,
    R8: 0x8229,
    RED: 0x1903,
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
    deleteTexture: vi.fn(),
    getUniformLocation: vi.fn(() => ({})),
    uniform1i: vi.fn(),
    uniform1f: vi.fn(),
    pixelStorei: vi.fn(),
    viewport: vi.fn(),
    texImage2D: vi.fn(),
    texSubImage2D: vi.fn(),
    clearColor: vi.fn(),
    clear: clearCalls,
    drawArrays: drawCalls,
    flush: vi.fn(),
    getExtension: vi.fn(() => ({ loseContext: vi.fn() })),
  };
  return { gl, drawCalls, clearCalls };
}

describe('HistFix Codex regressions (P1-04, P1-10, P1-11, P2-03)', () => {
  const originalFetch = globalThis.fetch;
  const originalWs = globalThis.WebSocket;
  const originalResizeObserver = globalThis.ResizeObserver;
  const originalCreateImageBitmap = globalThis.createImageBitmap;
  const originalRaf = globalThis.requestAnimationFrame;
  const originalCancelRaf = globalThis.cancelAnimationFrame;

  beforeEach(() => {
    setLocale('zh-CN');
    document.body.replaceChildren();
    globalThis.ResizeObserver = class {
      observe() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWs;
    globalThis.ResizeObserver = originalResizeObserver;
    globalThis.createImageBitmap = originalCreateImageBitmap;
    globalThis.requestAnimationFrame = originalRaf;
    globalThis.cancelAnimationFrame = originalCancelRaf;
    delete window.__UNIODECK_BOOTSTRAP__;
    delete window.__TAURI_INTERNALS__;
    document.body.replaceChildren();
  });

  it('P1-04: freezes reboot confirmation deviceId/selection/target and cancels on target or device change', async () => {
    const lifecycleCalls: Array<{ op: string; params: Record<string, unknown>; deviceId?: string }> = [];
    const panel = new RegressionLifecyclePanel({
      onLifecycleOp: async (op, params, deviceId) => {
        lifecycleCalls.push({ op, params, deviceId });
        return {
          ok: true,
          op,
          substate: 'REBOOTING_WAIT',
          detail: 'dispatched',
        };
      },
    });
    document.body.appendChild(panel.element);

    const targetSelect = panel.lifecycleSheetElement.querySelector(
      '.is-destructive select.sheet-select',
    ) as HTMLSelectElement;
    const rebootBtn = panel.lifecycleSheetElement.querySelector(
      '[data-action="reboot"]',
    ) as HTMLButtonElement;
    const confirmBar = panel.lifecycleSheetElement.querySelector('.rl-confirm-bar') as HTMLDivElement;
    const confirmYes = panel.lifecycleSheetElement.querySelector(
      '[data-action="confirm-reboot"]',
    ) as HTMLButtonElement;

    // Without target, reboot selector and button must remain disabled.
    expect(targetSelect.disabled).toBe(true);
    expect(rebootBtn.disabled).toBe(true);

    panel.setTarget('dev-a', 'Device A', 'HMOS_ONLINE');
    expect(targetSelect.disabled).toBe(false);
    targetSelect.value = 'RECOVERY';

    // Opening confirmation freezes target and disables the dropdown.
    rebootBtn.click();
    expect(confirmBar.hidden).toBe(false);
    expect(targetSelect.disabled).toBe(true);
    expect(confirmBar.textContent).toContain('dev-a');

    // Programmatic target change cancels pending confirmation.
    targetSelect.value = 'FASTBOOT_BOOTLOADER';
    targetSelect.dispatchEvent(new Event('change'));
    expect(confirmBar.hidden).toBe(true);
    expect(targetSelect.disabled).toBe(false);

    // Re-open confirmation, then re-bind device (even same device ID increments selection epoch).
    targetSelect.value = 'RECOVERY';
    rebootBtn.click();
    expect(confirmBar.hidden).toBe(false);
    panel.setTarget('dev-a', 'Device A', 'HMOS_ONLINE');
    expect(confirmBar.hidden).toBe(true);
    confirmYes.click();
    await Promise.resolve();
    expect(lifecycleCalls).toHaveLength(0);

    // Valid confirmation dispatches frozen deviceId & target exactly once.
    targetSelect.value = 'FASTBOOT_BOOTLOADER';
    rebootBtn.click();
    confirmYes.click();
    confirmYes.click();
    await vi.waitFor(() => expect(lifecycleCalls).toHaveLength(1));
    expect(lifecycleCalls[0]).toEqual({
      op: 'reboot',
      params: { target: 'FASTBOOT_BOOTLOADER' },
      deviceId: 'dev-a',
    });

    // Client lifecycleOp rejects invalid target IDs fail-closed.
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'a'.repeat(64),
    });
    await expect(client.lifecycleOp(' ', 'reboot')).rejects.toThrow(/Single target required/);

    panel.dispose();
  });

  it('P1-10: distinguishes transient pre-auth/post-auth WS disconnect (auto-recoverable) from invalid snapshot', async () => {
    vi.useFakeTimers();
    const sockets: ControlledWebSocket[] = [];
    globalThis.WebSocket = class extends ControlledWebSocket {
      constructor(url: string) {
        super(url);
        sockets.push(this);
      }
    } as unknown as typeof WebSocket;

    window.__UNIODECK_BOOTSTRAP__ = {
      baseUrl: 'http://127.0.0.1:47333',
      token: 'b'.repeat(64),
      callerSessionId: 'desktop:p1-10-test',
      role: 'control',
    };

    const devA = {
      device_id: 'dev-alpha',
      alias: 'Alpha',
      adapter: 'generic-ohos',
      substate: 'HMOS_ONLINE',
      transport: 'usb',
      lease_state: 'STANDALONE_IDLE',
      simulated: true,
    };

    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith('/health')) {
        return Response.json({ ok: true, profile: 'offline-simulation-v2', version: '0.1.0' });
      }
      if (url.endsWith('/devices')) {
        return Response.json({ devices: [devA] });
      }
      if (url.endsWith('/status')) {
        return Response.json({
          device_id: devA.device_id,
          device: devA,
          live_read: false,
          simulated: true,
        });
      }
      if (url.endsWith('/takeover')) {
        return Response.json({
          device_id: devA.device_id,
          live_read: false,
          gate_state: 'STANDALONE_IDLE',
          external_lease: { state: 'unlocked' },
        });
      }
      return Response.json({ count: 0, entries: [] });
    }) as typeof fetch;

    const root = document.createElement('div');
    document.body.appendChild(root);
    const app = new UnioDeckApp(root);

    try {
      await app.start();
      expect(sockets).toHaveLength(1);
      expect(root.childElementCount).toBe(1);

      // 1. Pre-auth transient transport error + 1006 drop must NOT destroy workbench shell.
      sockets[0]!.emitError();
      sockets[0]!.emitRemoteClose(1006, 'network_reset');
      await vi.advanceTimersByTimeAsync(10);
      expect(root.childElementCount).toBe(1);

      // 2. Reconnect watcher automatically recovers original device after 4s interval.
      await vi.advanceTimersByTimeAsync(4_100);
      expect(sockets).toHaveLength(2);
      expect(sockets[1]!.url).toContain('/dev-alpha');

      // Authenticate second socket, then simulate post-auth 1006 disconnect and recovery.
      sockets[1]!.emitOpen();
      sockets[1]!.emitJson({ type: 'auth_ok', gate_state: 'STANDALONE_IDLE' });
      await vi.advanceTimersByTimeAsync(10);
      sockets[1]!.emitRemoteClose(1006, 'daemon_restarting');
      await vi.advanceTimersByTimeAsync(10);
      expect(root.childElementCount).toBe(1);

      await vi.advanceTimersByTimeAsync(4_100);
      expect(sockets).toHaveLength(3);
      expect(sockets[2]!.url).toContain('/dev-alpha');

      // 3. Invalid offline snapshot (live_read=true in offline-simulation-v2) MUST still fail-closed.
      sockets[2]!.emitOpen();
      sockets[2]!.emitJson({ type: 'auth_ok', gate_state: 'STANDALONE_IDLE', live_read: true });
      await vi.advanceTimersByTimeAsync(10);
      expect(root.childElementCount).toBe(0);
      expect(sockets[2]!.closeCode).toBe(4002);

      // Ensure no further reconnect occurs after snapshot invalidation.
      await vi.advanceTimersByTimeAsync(8_500);
      expect(sockets).toHaveLength(3);
    } finally {
      app.dispose();
    }

    // Verify DeviceStreamSession directly classifies pre-auth 1006 as WsTransportError without onAuthError.
    let rawWs: ControlledWebSocket | null = null;
    const onAuthError = vi.fn();
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47333',
      token: 'c'.repeat(64),
      webSocketFactory: (url) => {
        rawWs = new ControlledWebSocket(url);
        return rawWs as unknown as WebSocket;
      },
    });
    const session = client.connectDeviceStream('dev-alpha', {
      codecs: ['mjpeg'],
      callbacks: { onAuthError },
    });
    const readyPromise = session.ready.catch((err: unknown) => err);
    rawWs!.emitRemoteClose(1006, 'dropped');
    const err = await readyPromise;
    expect(err).toBeInstanceOf(WsTransportError);
    expect(onAuthError).not.toHaveBeenCalled();
  });

  it('P1-11: cancels pending MJPEG createImageBitmap & WebGL RAF frames and resets secondary pane on device switch', async () => {
    // Part A: MJPEG async createImageBitmap race across reset().
    const canvas = document.createElement('canvas');
    const drawImage = vi.fn();
    const fillRect = vi.fn();
    const ctx2d = {
      fillStyle: '#000000',
      fillRect,
      drawImage,
    };
    vi.spyOn(canvas, 'getContext').mockReturnValue(ctx2d as unknown as CanvasRenderingContext2D);

    let resolveOldBitmap!: (bmp: ImageBitmap) => void;
    const oldBitmapClose = vi.fn();
    const newBitmapClose = vi.fn();
    let callIdx = 0;
    globalThis.createImageBitmap = vi.fn(() => {
      callIdx += 1;
      if (callIdx === 1) {
        return new Promise<ImageBitmap>((resolve) => {
          resolveOldBitmap = resolve;
        });
      }
      return Promise.resolve({
        width: 720,
        height: 1280,
        close: newBitmapClose,
      } as unknown as ImageBitmap);
    }) as typeof createImageBitmap;

    const renderedPts: bigint[] = [];
    const decoder = new MjpegVideoDecoder(canvas, {
      onFrameRendered: (_w, _h, ptsUs) => renderedPts.push(ptsUs),
    });

    const pngStub = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    decoder.decode(pngStub, 100n, true);
    decoder.decode(pngStub, 200n, true); // queued for old device

    // Device switch clears canvas and bumps decodeEpoch while old bitmap is still in flight.
    decoder.clearCanvasToBlack();
    decoder.reset();

    // New device sends frame before old bitmap resolves.
    decoder.decode(pngStub, 900n, true);
    await Promise.resolve();
    await Promise.resolve();

    // Old device bitmap finally resolves late: MUST close without drawing or emitting callback.
    resolveOldBitmap({
      width: 1080,
      height: 2400,
      close: oldBitmapClose,
    } as unknown as ImageBitmap);
    await new Promise((resolve) => setTimeout(resolve, 10));

    expect(oldBitmapClose).toHaveBeenCalledTimes(1);
    expect(newBitmapClose).toHaveBeenCalledTimes(1);
    expect(renderedPts).toEqual([900n]);
    expect(drawImage).toHaveBeenCalledTimes(1);
    expect(fillRect).toHaveBeenCalled();
    decoder.dispose();

    // Part B: DualScreenStage WebGL RAF cancellation + secondary pane reset on device switch.
    const { gl: glPrimary, drawCalls: drawPrimary } = makeFakeWebGlContext();
    const { gl: glSecondary, drawCalls: drawSecondary } = makeFakeWebGlContext();
    const queuedRafCallbacks = new Map<number, FrameRequestCallback>();
    let nextRafId = 1;
    const cancelSpy = vi.fn((id: number) => {
      queuedRafCallbacks.delete(id);
    });
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      const id = nextRafId++;
      queuedRafCallbacks.set(id, cb);
      return id;
    });
    globalThis.cancelAnimationFrame = cancelSpy;

    const stage = new DualScreenStage();
    document.body.appendChild(stage.element);

    const webglCanvases = Array.from(stage.element.querySelectorAll('canvas.video-canvas-webgl'));
    expect(webglCanvases).toHaveLength(2);
    const { gl: glProbe } = makeFakeWebGlContext();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(function (
      this: HTMLCanvasElement,
      kind: string,
    ) {
      if (kind === 'webgl2' || kind === 'webgl') {
        if (this === webglCanvases[0]) return glPrimary as unknown as WebGL2RenderingContext;
        if (this === webglCanvases[1]) return glSecondary as unknown as WebGL2RenderingContext;
        return glProbe as unknown as WebGL2RenderingContext;
      }
      if (kind === '2d') {
        return {
          fillStyle: '#000000',
          fillRect: vi.fn(),
          drawImage: vi.fn(),
        } as unknown as CanvasRenderingContext2D;
      }
      return null;
    } as HTMLCanvasElement['getContext']);

    stage.setStreamMode('yuv420p-webgl', 'yuv420p', 'scrcpy-h264');
    const yuvBytes = makeYuv420pPayload(16, 16);
    const frame0 = {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1000n,
      payload: yuvBytes,
    };
    const frame1 = {
      channelId: MuxChannel.CH_VIDEO_SECONDARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1000n,
      payload: yuvBytes,
    };
    expect(encodeMuxFrame(frame0).byteLength).toBeGreaterThan(16);

    stage.handleVideoFrame(0, frame0);
    stage.handleVideoFrame(1, frame1);
    expect(stage.isSecondaryVisible).toBe(true);
    const staleRafCallbacks = Array.from(queuedRafCallbacks.values());
    expect(staleRafCallbacks.length).toBeGreaterThanOrEqual(2);

    // Switch device before RAF fires: cancels queued RAFs, hides secondary pane, clears state.
    stage.resetSelection();
    expect(stage.isSecondaryVisible).toBe(false);
    expect(stage.activeDisplay).toBe(0);
    expect(cancelSpy).toHaveBeenCalled();

    // Even if a browser fires captured stale RAF callbacks after reset, zero old frames may render.
    for (const cb of staleRafCallbacks) {
      cb(performance.now());
    }
    expect(drawPrimary).not.toHaveBeenCalled();
    expect(drawSecondary).not.toHaveBeenCalled();
    expect(stage.primarySurface.getStats().decodedFrames).toBe(0);
    expect(stage.secondarySurface.getStats().decodedFrames).toBe(0);

    stage.dispose();
  });

  it('P2-03: aligns Tauri bootstrap timeout above desktop 8s daemon wait', async () => {
    vi.useFakeTimers();
    expect(TAURI_BOOTSTRAP_TIMEOUT_MS).toBeGreaterThanOrEqual(8_000);

    window.__TAURI_INTERNALS__ = {
      invoke: vi.fn(
        () =>
          new Promise((resolve) => {
            setTimeout(() => {
              resolve({
                baseUrl: 'http://127.0.0.1:47999',
                token: 'e'.repeat(64),
                callerSessionId: 'desktop:tauri-slow-start',
                role: 'control',
              });
            }, 7_200);
          }),
      ) as unknown as NonNullable<typeof window.__TAURI_INTERNALS__>['invoke'],
    };

    const cfgPromise = resolveRuntimeConfig(window);
    await vi.advanceTimersByTimeAsync(7_250);
    const cfg = await cfgPromise;
    expect(cfg.source).toBe('tauri');
    expect(cfg.baseUrl).toBe('http://127.0.0.1:47999');
    expect(cfg.token).toBe('e'.repeat(64));
  });
});
