import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FLAG_KEYFRAME,
  FLAG_PRIVACY_BLANK,
  InputEventKind,
  MuxChannel,
  UnioDeckClient,
  type CapabilityManifest,
  type DeviceSummary,
  type InputEventRecord,
  type StreamControlOptions,
  type TelemetrySnapshot,
} from '../src/api/client';
import { DeviceBar } from '../src/components/DeviceBar';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { LogConsole } from '../src/components/LogConsole';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { setLocale } from '../src/i18n';
import { UnioDeckApp } from '../src/main';
import { VideoSurface } from '../src/video/VideoSurface';

function makePointerEvent(type: string, x: number, y: number, pointerId = 11): PointerEvent {
  const ev = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: x,
    clientY: y,
  }) as unknown as PointerEvent;
  Object.defineProperty(ev, 'pointerId', { value: pointerId });
  Object.defineProperty(ev, 'pressure', { value: 0.7 });
  return ev;
}

class MockWs extends EventTarget {
  static readonly OPEN = 1;
  static readonly CLOSED = 3;
  static latest: MockWs | null = null;
  readonly url: string;
  binaryType: BinaryType = 'arraybuffer';
  readyState = 0;
  sent: Array<string | Uint8Array | ArrayBuffer> = [];

  constructor(url: string) {
    super();
    this.url = url;
    MockWs.latest = this;
  }

  send(data: string | Uint8Array | ArrayBuffer): void {
    this.sent.push(data);
  }

  close(): void {
    this.readyState = MockWs.CLOSED;
  }

  triggerOpen(): void {
    this.readyState = MockWs.OPEN;
    this.dispatchEvent(new Event('open'));
  }

  triggerJson(payload: unknown): void {
    this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
  }
}

const FLAGSHIP_CAPS: CapabilityManifest = {
  tier: 'TIER_PORTABLE_2A',
  display_primary: true,
  display_secondary: false,
  max_fps: 60,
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

describe('Stage interaction polish, resolution decoupling, lockscreen preview, wake overlay, FPS backfill, and log hygiene', () => {
  const originalCreateImageBitmap = (globalThis as Record<string, unknown>)['createImageBitmap'];

  beforeEach(() => {
    setLocale('zh-CN');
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
      drawImage: vi.fn(),
    } as unknown as CanvasRenderingContext2D);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    setLocale('zh-CN');
    document.body.replaceChildren();
    const g = globalThis as Record<string, unknown>;
    if (originalCreateImageBitmap === undefined) {
      delete g['createImageBitmap'];
    } else {
      g['createImageBitmap'] = originalCreateImageBitmap;
    }
  });

  it('blocks browser dragstart, selectstart, contextmenu, pointerdown defaults and disables canvas/video draggable', () => {
    const stage = new DualScreenStage();
    expect(stage.primarySurface.canvasElement.draggable).toBe(false);
    expect(stage.primarySurface.videoElement.draggable).toBe(false);
    expect(stage.secondarySurface.canvasElement.draggable).toBe(false);
    expect(stage.secondarySurface.videoElement.draggable).toBe(false);

    const target = stage.primarySurface.element;
    for (const evType of ['dragstart', 'selectstart', 'contextmenu']) {
      const ev = new Event(evType, { bubbles: true, cancelable: true });
      target.dispatchEvent(ev);
      expect(ev.defaultPrevented).toBe(true);
    }

    const downEv = makePointerEvent('pointerdown', 100, 200, 1);
    target.dispatchEvent(downEv);
    expect(downEv.defaultPrevented).toBe(true);

    stage.setInteractive(false, 'locked');
    const lockedDown = makePointerEvent('pointerdown', 100, 200, 2);
    target.dispatchEvent(lockedDown);
    expect(lockedDown.defaultPrevented).toBe(true);

    stage.dispose();
  });

  it('throttles high-frequency pointermove to 8ms (120Hz) while updating pointer dot immediately and flushing final release point', () => {
    vi.useFakeTimers();
    const inputs: InputEventRecord[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
    });
    stage.setCapabilities(FLAGSHIP_CAPS);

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

    // t=0ms: pointerdown
    target.dispatchEvent(makePointerEvent('pointerdown', 90, 200, 21));
    expect(inputs).toHaveLength(1);
    expect(inputs[0]?.eventKind).toBe(InputEventKind.TOUCH_DOWN);

    // t=2ms: first pointermove fires immediately (zero initial drag latency)
    vi.advanceTimersByTime(2);
    target.dispatchEvent(makePointerEvent('pointermove', 110, 220, 21));
    expect(inputs).toHaveLength(2);
    expect(inputs[1]?.eventKind).toBe(InputEventKind.TOUCH_MOVE);

    // t=4ms and t=6ms: within 8ms (120Hz) window -> throttled on wire, but local pointer dot moves immediately!
    vi.advanceTimersByTime(2);
    target.dispatchEvent(makePointerEvent('pointermove', 150, 300, 21));
    expect(inputs).toHaveLength(2);
    const dot = target.querySelector('.touch-pointer-dot') as HTMLSpanElement;
    expect(dot).not.toBeNull();
    expect(dot.style.left).toBe('150px');
    expect(dot.style.top).toBe('300px');

    vi.advanceTimersByTime(2);
    target.dispatchEvent(makePointerEvent('pointermove', 180, 400, 21));
    expect(inputs).toHaveLength(2);
    expect(dot.style.left).toBe('180px');
    expect(dot.style.top).toBe('400px');

    // t=8ms (6ms after first move): fast pointerup at (270, 600) MUST unconditionally flush final coordinate before TOUCH_UP and clear dot.
    vi.advanceTimersByTime(2);
    target.dispatchEvent(makePointerEvent('pointerup', 270, 600, 21));

    expect(inputs.map((i) => i.eventKind)).toEqual([
      InputEventKind.TOUCH_DOWN,
      InputEventKind.TOUCH_MOVE,
      InputEventKind.TOUCH_MOVE,
      InputEventKind.TOUCH_UP,
    ]);
    expect(inputs[2]).toMatchObject({ xOrKeycode: 1079, yOrScancode: 2399 });
    expect(inputs[3]).toMatchObject({ xOrKeycode: 1079, yOrScancode: 2399 });
    expect(target.querySelector('.touch-pointer-dot')).toBeNull();

    stage.dispose();
  });

  it('decouples logical 1440x3200 touch resolution from half-res 720x1600 preview frames, flips on landscape rotation, and moves HUD out of screen', async () => {
    let bitmapDims = { width: 720, height: 1600 };
    (globalThis as Record<string, unknown>)['createImageBitmap'] = vi.fn(async () => ({
      width: bitmapDims.width,
      height: bitmapDims.height,
      close: vi.fn(),
    }));

    const inputs: InputEventRecord[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
    });
    stage.setCapabilities(FLAGSHIP_CAPS);
    stage.primarySurface.activateMode('mjpeg-delta');

    // In-bezel .video-hud must be hidden so it never covers the phone status bar clock.
    const innerHud = stage.primarySurface.element.querySelector('.video-hud') as HTMLDivElement;
    expect(innerHud.hidden).toBe(true);

    const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);

    // 1) Half-res portrait preview (720x1600) MUST NOT shrink logical touch resolution (1440x3200).
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(1));

    expect(stage.primarySurface.resolution).toEqual({ width: 1440, height: 3200 });
    expect(stage.primarySurface.canvasElement.width).toBe(720);
    expect(stage.primarySurface.canvasElement.height).toBe(1600);
    expect(stage.primarySurface.canvasElement.style.aspectRatio).toBe('720 / 1600');
    expect(stage.element.querySelector('.stage-stream-metrics')?.textContent).toContain('1440x3200');

    // Verify tap at center maps to full logical 1440x3200 (720, 1600), not half-res (360, 800).
    vi.spyOn(stage.primarySurface.element, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 360,
      height: 800,
      right: 360,
      bottom: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect);
    stage.primarySurface.element.dispatchEvent(makePointerEvent('pointerdown', 180, 400, 5));
    expect(inputs[0]).toMatchObject({ xOrKeycode: 720, yOrScancode: 1600 });

    // 2) Landscape half-res frame (1600x720) auto-swaps logical resolution to 3200x1440.
    bitmapDims = { width: 1600, height: 720 };
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 2_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(2));

    expect(stage.primarySurface.resolution).toEqual({ width: 3200, height: 1440 });
    expect(stage.primarySurface.canvasElement.width).toBe(1600);
    expect(stage.primarySurface.canvasElement.height).toBe(720);
    expect(stage.element.querySelector('.stage-stream-metrics')?.textContent).toContain('3200x1440');

    // 3) Returning to portrait half-res (720x1600) swaps back to 1440x3200.
    bitmapDims = { width: 720, height: 1600 };
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 3_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(3));
    expect(stage.primarySurface.resolution).toEqual({ width: 1440, height: 3200 });

    // 4) DeviceBar stays synchronized with stream_control_ack transport hints (zero top/stage conflict).
    const bar = new DeviceBar();
    bar.setDevices([
      {
        device_id: 'dev-sync-01',
        alias: 'Harmony Phone',
        adapter: 'portable',
        substate: 'HMOS_ONLINE',
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
        capabilities: FLAGSHIP_CAPS,
        lease_state: 'STANDALONE_IDLE',
      },
    ]);
    expect(bar.element.querySelector('.tier-pill')?.textContent).toBe('兼容 2A');
    bar.applyStreamControlAck({ type: 'stream_control_ack', transport: 'agent_usb' });
    expect(bar.element.textContent).toContain('USB 高速代理');
    expect(bar.element.querySelector('.tier-pill')?.textContent).toBe('原生代理');

    bar.dispose();
    stage.dispose();
  });

  it('shows local lockscreen preview without black curtain by default, toggles privacy mask via stream_control, and handles wake-screen overlay', async () => {
    (globalThis as Record<string, unknown>)['createImageBitmap'] = vi.fn(async () => ({
      width: 720,
      height: 1600,
      close: vi.fn(),
    }));

    const inputs: InputEventRecord[] = [];
    const controls: StreamControlOptions[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
      onStreamControl: (opts) => controls.push(opts),
    });
    stage.primarySurface.activateMode('mjpeg-delta');

    const maskBtn = stage.element.querySelector(
      '[data-privacy-mask-toggle="true"]',
    ) as HTMLButtonElement;
    const previewPill = stage.element.querySelector(
      '.stage-lockscreen-preview-pill',
    ) as HTMLSpanElement;

    expect(maskBtn.textContent).toBe('隐私遮罩: 关');
    expect(stage.isPrivacyMaskEnabled).toBe(false);
    expect(previewPill.hidden).toBe(true);

    // 1) Control plane reports lockscreen blanked -> local human preview stays visible (no black curtain).
    stage.setPrivacyState({ blanked: true, lockscreen_active: true, reason: 'LOCKSCREEN' });
    expect(stage.primarySurface.isPrivacyBlanked).toBe(false);
    expect(stage.primarySurface.curtainElement.hidden).toBe(true);
    expect(previewPill.hidden).toBe(false);
    expect(previewPill.textContent).toBe('锁屏预览中 (AI 与取证已屏蔽)');

    // Real preview JPEG frame renders normally during local lockscreen preview.
    const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(1));

    // Switch locale to EN to verify localized labels.
    setLocale('en');
    expect(maskBtn.textContent).toBe('Mask: Off');
    expect(previewPill.textContent).toBe('Lockscreen Preview (AI & Forensic Blocked)');
    setLocale('zh-CN');

    // 2) Toggle local privacy mask ON -> sends lockscreen_preview: false and engages solid black curtain.
    maskBtn.click();
    expect(stage.isPrivacyMaskEnabled).toBe(true);
    expect(maskBtn.textContent).toBe('隐私遮罩: 开');
    expect(controls[0]).toMatchObject({ lockscreen_preview: false });
    expect(stage.primarySurface.isPrivacyBlanked).toBe(true);
    expect(stage.primarySurface.curtainElement.hidden).toBe(false);
    expect(previewPill.hidden).toBe(true);

    // Toggle back OFF -> sends lockscreen_preview: true and lifts local curtain.
    maskBtn.click();
    expect(stage.isPrivacyMaskEnabled).toBe(false);
    expect(maskBtn.textContent).toBe('隐私遮罩: 关');
    expect(controls[1]).toMatchObject({ lockscreen_preview: true });
    expect(stage.primarySurface.curtainElement.hidden).toBe(true);
    expect(previewPill.hidden).toBe(false);

    // 3) 0-byte FLAG_PRIVACY_BLANK frame still shows curtain even when local mask is off,
    //    and unlocks automatically once real frames resume.
    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_PRIVACY_BLANK,
      ptsUs: 2_000_000n,
      payload: new Uint8Array(0),
    });
    expect(stage.primarySurface.isPrivacyBlanked).toBe(true);
    expect(stage.primarySurface.curtainElement.hidden).toBe(false);

    stage.handleVideoFrame(0, {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 3_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(stage.primarySurface.getStats().decodedFrames).toBe(2));
    expect(stage.primarySurface.curtainElement.hidden).toBe(true);

    // 4) Display off (dpms=false, brightness=0) shows friendly wake overlay and button emits KEYCODE_POWER (18).
    stage.setPrivacyState({ blanked: false });
    stage.setPrimaryDisplayPowerState(false, 0);
    const wakeOverlay = stage.primarySurface.screenOffOverlayElement;
    const wakeBtn = wakeOverlay.querySelector('[data-action="wake-screen"]') as HTMLButtonElement;
    expect(wakeOverlay.hidden).toBe(false);
    expect(wakeOverlay.textContent).toContain('屏幕已熄灭');
    expect(wakeBtn.textContent).toBe('点亮屏幕');

    inputs.length = 0;
    wakeBtn.dispatchEvent(makePointerEvent('pointerdown', 100, 100, 3));
    wakeBtn.click();
    expect(inputs.map((i) => ({ kind: i.eventKind, key: i.xOrKeycode }))).toEqual([
      { kind: InputEventKind.KEY_DOWN, key: 18 },
      { kind: InputEventKind.KEY_UP, key: 18 },
    ]);

    // When screen turns on, wake overlay disappears.
    stage.setPrimaryDisplayPowerState(true, 1280);
    expect(wakeOverlay.hidden).toBe(true);

    // Standalone VideoSurface still defaults localPrivacyMaskEnabled = true for backward compatibility.
    const standalone = new VideoSurface({ displayId: 0 });
    expect(standalone.isLocalPrivacyMaskEnabled).toBe(true);
    standalone.dispose();
    stage.dispose();
  });

  it('sends lockscreen_preview in WS auth for control clients and forwards lockscreen_preview in stream_control', async () => {
    let createdWs: MockWs | null = null;
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'a'.repeat(64),
      role: 'control',
      webSocketFactory: (url) => {
        createdWs = new MockWs(url);
        return createdWs as unknown as WebSocket;
      },
    });

    const session = client.connectDeviceStream('dev-lock-01', { codecs: ['mjpeg'] });
    createdWs!.triggerOpen();
    expect(JSON.parse(String(createdWs!.sent[0]))).toMatchObject({
      type: 'auth',
      role: 'control',
      lockscreen_preview: true,
    });

    createdWs!.triggerJson({
      type: 'auth_ok',
      negotiated_video: 'mjpeg-delta',
      gate_state: 'STANDALONE_IDLE',
    });
    await session.ready;

    expect(session.sendStreamControl({ lockscreen_preview: false })).toBe(true);
    expect(JSON.parse(String(createdWs!.sent[1]))).toEqual({
      type: 'stream_control',
      primary: true,
      secondary: false,
      audio: false,
      lockscreen_preview: false,
    });

    session.close();
  });

  it('backfills TelemetryPanel FPS from client decoder when server fps_x10_primary is 0, and surfaces stage toasts on abort-touch and WS errors', async () => {
    vi.useFakeTimers();

    // 1) TelemetryPanel client FPS backfill vs server override.
    const panel = new TelemetryPanel();
    const zeroFpsSnapshot: TelemetrySnapshot = {
      battery_mv: 4120,
      current_ua: -250000,
      temp_decidegc: 345,
      soc_pct: 77,
      dpms_flags: 1,
      primary_dpms_on: true,
      secondary_dpms_on: false,
      brightness_primary: 1800,
      fps_x10_primary: 0,
      fps_x10_secondary: 0,
      pd_mv: 5000,
      pd_ma: 1500,
      dropped_frames_total: 0,
      pts_us: 100n,
    };
    panel.update(zeroFpsSnapshot);
    expect(panel.element.textContent).toContain('0.0 fps');

    panel.updateClientFps(0, 15.2);
    expect(panel.element.textContent).toContain('15.2 fps');
    expect(panel.getFpsHistory().at(-1)).toBe(15.2);

    // Next server snapshot still reports 0 -> keeps using client 15.2 fps.
    panel.update(zeroFpsSnapshot);
    expect(panel.element.textContent).toContain('15.2 fps');

    // Once server reports non-zero FPS -> server takes precedence.
    panel.update({ ...zeroFpsSnapshot, fps_x10_primary: 600 });
    expect(panel.element.textContent).toContain('60.0 fps');

    // 2) Abort Touch emits ABORT_ALL_TOUCH + shows toast + press feedback + auto-hides after 2.5s.
    const inputs: InputEventRecord[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
    });
    const abortBtn = stage.element.querySelector('[data-hw-action="abort-touch"]') as HTMLButtonElement;
    abortBtn.click();
    expect(inputs.at(-1)?.eventKind).toBe(InputEventKind.ABORT_ALL_TOUCH);
    expect(abortBtn.classList.contains('is-pressed')).toBe(true);
    expect(stage.toastElement.hidden).toBe(false);
    expect(stage.toastElement.textContent).toBe('已重置全部触控点');

    vi.advanceTimersByTime(2600);
    expect(stage.toastElement.hidden).toBe(true);
    expect(abortBtn.classList.contains('is-pressed')).toBe(false);

    // English toast verification.
    setLocale('en');
    abortBtn.click();
    expect(stage.toastElement.textContent).toBe('All active touches cleared');
    setLocale('zh-CN');

    // 3) UnioDeckApp surfaces WS error events in stage toast so critical errors are never buried by logs.
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    const sampleDev: DeviceSummary = {
      device_id: 'dev-toast-01',
      alias: 'Phone',
      adapter: 'portable',
      substate: 'HMOS_ONLINE',
      transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
      capabilities: FLAGSHIP_CAPS,
      lease_state: 'STANDALONE_IDLE',
    };
    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        baseUrl: 'http://127.0.0.1:47291',
        token: 'a'.repeat(64),
        callerSessionId: 'test:ui',
        role: 'control',
      };
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '0.2.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [sampleDev] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: sampleDev, device_id: sampleDev.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(JSON.stringify({ gate_state: 'STANDALONE_IDLE', device_id: sampleDev.device_id, external_lease: { state: 'unlocked', device_serial: null, holder_id: null, observed_at_ms: 0, reason: null, source_path: null }, live_read: false }), { status: 200 });
        }
        return new Response(JSON.stringify({ count: 0, entries: [] }), { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();

      const ws = MockWs.latest!;
      ws.triggerOpen();
      ws.triggerJson({
        type: 'auth_ok',
        negotiated_video: 'mjpeg-delta',
        gate_state: 'STANDALONE_IDLE',
      });
      ws.triggerJson({
        type: 'error',
        code: 'ERR_INPUT_DISPATCH',
        message: 'input injection failed',
      });

      const appToast = root.querySelector('.stage-toast') as HTMLDivElement;
      expect(appToast.hidden).toBe(false);
      expect(appToast.textContent).toContain('ERR_INPUT_DISPATCH');
      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }

    panel.dispose();
    stage.dispose();
  });

  it('deduplicates replayed logs, drops stale >5000ms backwards backfill lines, toggles line wrap, and sets row title tooltip', () => {
    const logs = new LogConsole();
    const tLatest = new Date(2026, 11, 10, 15, 18, 0, 0).getTime();
    const tStaleTwoMinAgo = tLatest - 120_000;
    const tMinorJitter = tLatest - 2_000;

    logs.append({
      source_id: 2,
      source: 'KMSG',
      level_id: 3,
      level: 'WARN',
      wall_ts_ms: tLatest,
      pts_us: 100n,
      line: 'ERR_INPUT_DISPATCH detailed diagnostic payload for hover tooltip',
    });
    // Exact duplicate replay (same wall_ts_ms|source|line) must be dropped.
    logs.append({
      source_id: 2,
      source: 'KMSG',
      level_id: 3,
      level: 'WARN',
      wall_ts_ms: tLatest,
      pts_us: 101n,
      line: 'ERR_INPUT_DISPATCH detailed diagnostic payload for hover tooltip',
    });
    expect(logs.getTotalCount()).toBe(1);

    // Stale 2-minute-older backfill line must not be appended backwards under 15:18.
    logs.append({
      source_id: 2,
      source: 'KMSG',
      level_id: 2,
      level: 'INFO',
      wall_ts_ms: tStaleTwoMinAgo,
      pts_us: 50n,
      line: 'stale 15:16 backfill line',
    });
    expect(logs.getTotalCount()).toBe(1);

    // Small <=5000ms jitter across multi-source log streams is still accepted.
    logs.append({
      source_id: 1,
      source: 'HILOG',
      level_id: 2,
      level: 'INFO',
      wall_ts_ms: tMinorJitter,
      pts_us: 90n,
      line: 'within 5s window hilog line',
    });
    expect(logs.getTotalCount()).toBe(2);

    // Row carries full raw line as hover title tooltip.
    const firstRow = logs.element.querySelector('.log-row') as HTMLDivElement;
    expect(firstRow.title).toBe('ERR_INPUT_DISPATCH detailed diagnostic payload for hover tooltip');

    // Wrap toggle switches class and localized button label.
    const wrapBtn = logs.element.querySelector('[data-action="toggle-wrap"]') as HTMLButtonElement;
    expect(wrapBtn.textContent).toBe('换行');
    expect(logs.isWrapEnabled).toBe(false);
    wrapBtn.click();
    expect(logs.isWrapEnabled).toBe(true);
    expect(logs.element.classList.contains('is-wrap')).toBe(true);
    expect(wrapBtn.classList.contains('active')).toBe(true);

    setLocale('en');
    expect(wrapBtn.textContent).toBe('Wrap');
    setLocale('zh-CN');

    logs.dispose();
  });
});
