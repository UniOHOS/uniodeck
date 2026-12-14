import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  decodeInputRecord,
  decodeLogPayload,
  decodeMuxFrame,
  decodeTelemetryPayload,
  encodeInputMuxFrame,
  encodeInputRecord,
  encodeMuxFrame,
  extractAndClearHashToken,
  FLAG_KEYFRAME,
  FLAG_PRIVACY_BLANK,
  INPUT_MOD_CTRL,
  INPUT_MOD_SHIFT,
  InputEventKind,
  MAX_LOG_PAYLOAD_LEN,
  MUX_HEADER_LEN,
  MuxChannel,
  MuxFrameError,
  resolveCaptureImageUrl,
  resolveRuntimeConfig,
  UnioDeckClient,
  validateLoopbackBaseUrl,
  WS_HEARTBEAT_INTERVAL_MS,
} from '../src/api/client';

class MockWebSocket extends EventTarget {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readonly url: string;
  binaryType: BinaryType = 'blob';
  readyState = MockWebSocket.CONNECTING;
  readonly sent: Array<string | Uint8Array | ArrayBuffer> = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(url: string) {
    super();
    this.url = url;
  }

  send(data: string | Uint8Array | ArrayBuffer): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.readyState = MockWebSocket.CLOSED;
    this.closeCalls.push({ code, reason });
    this.dispatchEvent(new CloseEvent('close', { code: code ?? 1000, reason: reason ?? '' }));
  }

  triggerOpen(): void {
    this.readyState = MockWebSocket.OPEN;
    this.dispatchEvent(new Event('open'));
  }

  triggerMessage(data: string | ArrayBuffer): void {
    this.dispatchEvent(new MessageEvent('message', { data }));
  }
}

describe('Auth bootstrap, URL #token scrubbing, WS first-frame auth, and Mux codecs', () => {
  afterEach(() => {
    vi.useRealTimers();
    delete window.__UNIODECK_BOOTSTRAP__;
    delete window.__TAURI_INTERNALS__;
    window.history.replaceState(null, '', '/');
  });

  it('extracts #token from window.location.hash and immediately scrubs it via history.replaceState', async () => {
    const secretHex = 'a'.repeat(64);
    window.history.replaceState(null, '', `/?view=lab#token=${secretHex}&role=spectator`);
    expect(window.location.hash).toContain(secretHex);

    const replaceSpy = vi.spyOn(window.history, 'replaceState');
    const extracted = extractAndClearHashToken(window);

    expect(extracted).not.toBeNull();
    expect(extracted?.token).toBe(secretHex);
    expect(extracted?.role).toBe('spectator');
    expect(replaceSpy).toHaveBeenCalledWith(null, '', '/?view=lab');
    expect(window.location.hash).toBe('');

    // Re-running after scrub returns null (token only lives in memory).
    expect(extractAndClearHashToken(window)).toBeNull();
  });

  it('allows valid loopback #base origins and rejects non-loopback or portless #base origins while still scrubbing hash', () => {
    const secretHex = 'f'.repeat(64);
    for (const valid of [
      'http://127.0.0.1:47291',
      'https://localhost:8443',
      'http://[::1]:47291',
      'http://127.0.0.1:47291/',
    ]) {
      window.history.replaceState(
        null,
        '',
        `/#token=${secretHex}&base=${encodeURIComponent(valid)}`,
      );
      const res = extractAndClearHashToken(window);
      expect(res?.token).toBe(secretHex);
      expect(res?.baseUrl).toBe(valid.replace(/\/+$/, ''));
      expect(window.location.hash).toBe('');
    }

    const rejectedOrigins = [
      'https://evil.example.com:443',
      'http://attacker.tld:47291',
      'http://192.168.1.50:47291',
      'http://127.0.0.2:47291',
      'http://0.0.0.0:47291',
      'http://127.0.0.1',
      'http://localhost',
      'http://[::1]',
      'http://127.0.0.1:0',
      'http://127.0.0.1:70000',
      'http://user:pass@127.0.0.1:47291',
      'http://127.0.0.1:47291/steal',
      'http://localhost.evil.com:47291',
      'javascript:alert(1)',
    ];

    for (const bad of rejectedOrigins) {
      window.history.replaceState(
        null,
        '',
        `/#token=${secretHex}&base=${encodeURIComponent(bad)}`,
      );
      expect(() => extractAndClearHashToken(window)).toThrow();
      expect(window.location.hash).toBe('');
      expect(() => validateLoopbackBaseUrl(bad)).toThrow();
    }
  });

  it('resolves Tauri injected config when URL hash is absent', async () => {
    const token = 'b'.repeat(64);
    window.__UNIODECK_BOOTSTRAP__ = {
      baseUrl: 'http://127.0.0.1:47291',
      token,
      role: 'control',
      daemonVersion: '0.1.0',
      daemonPid: 4321,
    };

    const cfg = await resolveRuntimeConfig(window);
    expect(cfg.source).toBe('injected');
    expect(cfg.baseUrl).toBe('http://127.0.0.1:47291');
    expect(cfg.wsBaseUrl).toBe('ws://127.0.0.1:47291');
    expect(cfg.token).toBe(token);
    expect(cfg.daemonPid).toBe(4321);
  });

  it('sends first-frame JSON auth immediately on WS open and enforces spectator input block', async () => {
    let createdWs: MockWebSocket | null = null;
    const token = 'c'.repeat(64);
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token,
      role: 'spectator',
      webSocketFactory: (url) => {
        createdWs = new MockWebSocket(url);
        return createdWs as unknown as WebSocket;
      },
    });

    const session = client.connectDeviceStream('dev-01', {
      codecs: ['webcodecs-h264', 'mse-fmp4-h264', 'mjpeg'],
    });

    expect(createdWs).not.toBeNull();
    // Token MUST NOT appear in WS URL query string.
    expect(createdWs!.url).toBe('ws://127.0.0.1:47291/ws/v1/devices/dev-01');
    expect(createdWs!.url).not.toContain(token);
    expect(createdWs!.binaryType).toBe('arraybuffer');

    createdWs!.triggerOpen();
    expect(createdWs!.sent.length).toBe(1);
    const firstFrame = JSON.parse(String(createdWs!.sent[0])) as Record<string, unknown>;
    expect(firstFrame).toEqual({
      type: 'auth',
      log_events: true,
      token,
      role: 'spectator',
      codecs: ['webcodecs-h264', 'mse-fmp4-h264', 'mjpeg'],
    });

    createdWs!.triggerMessage(
      JSON.stringify({
        type: 'auth_ok',
        negotiated_video: 'raw-nal',
        gate_state: 'AI_ACTIVE',
      }),
    );

    const authOk = await session.ready;
    expect(authOk.negotiated_video).toBe('raw-nal');
    expect(authOk.gate_state).toBe('AI_ACTIVE');
    expect(session.isAuthenticated).toBe(true);

    // Spectator role MUST block CH_INPUT binary frames even if caller invokes sendInput.
    const sent = session.sendInput({
      eventKind: InputEventKind.TOUCH_DOWN,
      displayId: 0,
      pointerOrSlot: 0,
      xOrKeycode: 500,
      yOrScancode: 1000,
      pressureOrDeltaX: 500,
      deltaY: 0,
      modifiers: 0,
    });
    expect(sent).toBe(false);
    expect(createdWs!.sent.length).toBe(1);

    session.close();
  });

  it('closes and rejects WS session when auth_ok does not arrive within 2000ms', async () => {
    vi.useFakeTimers();
    let createdWs: MockWebSocket | null = null;
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'd'.repeat(64),
      webSocketFactory: (url) => {
        createdWs = new MockWebSocket(url);
        return createdWs as unknown as WebSocket;
      },
    });

    const session = client.connectDeviceStream('dev-timeout', {
      codecs: ['mjpeg'],
      authTimeoutMs: 2000,
    });

    const rejected = expect(session.ready).rejects.toThrow(/auth_ok timeout/i);
    createdWs!.triggerOpen();
    await vi.advanceTimersByTimeAsync(2005);
    await rejected;

    expect(createdWs!.closeCalls[0]?.code).toBe(4001);
  });

  it('starts 15s periodic heartbeat after auth_ok and clears interval on close/disconnect', async () => {
    vi.useFakeTimers();
    let createdWs: MockWebSocket | null = null;
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'a'.repeat(64),
      webSocketFactory: (url) => {
        createdWs = new MockWebSocket(url);
        return createdWs as unknown as WebSocket;
      },
    });

    const session = client.connectDeviceStream('dev-hb', {
      codecs: ['mjpeg'],
    });
    createdWs!.triggerOpen();
    expect(createdWs!.sent.length).toBe(1); // auth frame only

    // Before auth_ok, no heartbeat is emitted.
    await vi.advanceTimersByTimeAsync(1000);
    expect(createdWs!.sent.length).toBe(1);

    createdWs!.triggerMessage(
      JSON.stringify({
        type: 'auth_ok',
        negotiated_video: 'mjpeg-delta',
        gate_state: 'HUMAN_OWNED',
      }),
    );
    await session.ready;

    await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_INTERVAL_MS);
    expect(createdWs!.sent.length).toBe(2);
    expect(JSON.parse(String(createdWs!.sent[1]))).toEqual({ type: 'heartbeat' });

    await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_INTERVAL_MS * 2);
    expect(createdWs!.sent.length).toBe(4);
    expect(JSON.parse(String(createdWs!.sent[2]))).toEqual({ type: 'heartbeat' });
    expect(JSON.parse(String(createdWs!.sent[3]))).toEqual({ type: 'heartbeat' });

    // Closing session clears the heartbeat interval.
    session.close();
    await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_INTERVAL_MS * 4);
    expect(createdWs!.sent.length).toBe(4);

    // Remote socket close also clears the heartbeat interval.
    let ws2: MockWebSocket | null = null;
    const session2 = client.connectDeviceStream('dev-hb-2', {
      codecs: ['mjpeg'],
      webSocketFactory: (url) => {
        ws2 = new MockWebSocket(url);
        return ws2 as unknown as WebSocket;
      },
    });
    ws2!.triggerOpen();
    ws2!.triggerMessage(
      JSON.stringify({
        type: 'auth_ok',
        negotiated_video: 'mjpeg-delta',
        gate_state: 'HUMAN_OWNED',
      }),
    );
    await session2.ready;
    await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_INTERVAL_MS);
    expect(ws2!.sent.length).toBe(2);
    ws2!.readyState = MockWebSocket.CLOSED;
    ws2!.dispatchEvent(new CloseEvent('close', { code: 1006, reason: 'network_drop' }));
    await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_INTERVAL_MS * 3);
    expect(ws2!.sent.length).toBe(2);
  });

  it('encodes/decodes 16-byte mux frames, 24-byte CH_INPUT, 12-byte CH_LOGS, and 32-byte CH_TELEMETRY', () => {
    const inputRec = {
      eventKind: InputEventKind.KEY_DOWN,
      displayId: 1 as const,
      pointerOrSlot: 2,
      xOrKeycode: 28,
      yOrScancode: 0,
      pressureOrDeltaX: -12,
      deltaY: 120,
      modifiers: INPUT_MOD_SHIFT | INPUT_MOD_CTRL,
    };

    const rawInput = encodeInputRecord(inputRec);
    expect(rawInput.byteLength).toBe(24);
    expect(decodeInputRecord(rawInput)).toEqual(inputRec);

    const muxInput = encodeInputMuxFrame(inputRec, 987654321n);
    expect(muxInput.byteLength).toBe(MUX_HEADER_LEN + 24);
    const decodedMux = decodeMuxFrame(muxInput);
    expect(decodedMux.channelId).toBe(MuxChannel.CH_INPUT);
    expect(decodedMux.ptsUs).toBe(987654321n);
    expect(decodeInputRecord(decodedMux.payload)).toEqual(inputRec);

    // Reject invalid magic, bad version, unknown channel, reserved flags, non-zero privacy blank payload.
    const badMagic = muxInput.slice();
    badMagic[0] = 0x54;
    expect(() => decodeMuxFrame(badMagic)).toThrow(MuxFrameError);

    const badFlags = muxInput.slice();
    badFlags[3] = 0x08;
    expect(() => decodeMuxFrame(badFlags)).toThrow(/Reserved flag/);

    expect(() =>
      encodeMuxFrame({
        channelId: MuxChannel.CH_VIDEO_PRIMARY,
        flags: FLAG_PRIVACY_BLANK,
        ptsUs: 100n,
        payload: new Uint8Array([1]),
      }),
    ).toThrow(/payload_len == 0/);

    const validBlank = encodeMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_PRIVACY_BLANK,
      ptsUs: 100n,
      payload: new Uint8Array(0),
    });
    expect(decodeMuxFrame(validBlank).flags).toBe(FLAG_PRIVACY_BLANK);

    // CH_LOGS 12B subheader + UTF-8 text.
    const msgBytes = new TextEncoder().encode('hilog test 中文 🚀');
    const logPayload = new Uint8Array(12 + msgBytes.byteLength);
    const logView = new DataView(logPayload.buffer);
    logView.setUint8(0, 1); // HILOG
    logView.setUint8(1, 4); // ERROR
    logView.setBigUint64(4, 1765317000123n, true);
    logPayload.set(msgBytes, 12);
    const parsedLog = decodeLogPayload(logPayload, 555n);
    expect(parsedLog.source).toBe('HILOG');
    expect(parsedLog.level).toBe('ERROR');
    expect(parsedLog.wall_ts_ms).toBe(1765317000123);
    expect(parsedLog.line).toBe('hilog test 中文 🚀');

    // CH_LOGS validation: non-zero reserved, > 65536 B, and trailing NUL MUST fail.
    const badReserved = logPayload.slice();
    new DataView(badReserved.buffer).setUint16(2, 1, true);
    expect(() => decodeLogPayload(badReserved, 555n)).toThrow(/reserved/i);

    const trailingNul = new Uint8Array(12 + 4);
    const nulView = new DataView(trailingNul.buffer);
    nulView.setUint8(0, 1);
    nulView.setUint8(1, 2);
    trailingNul.set([0x61, 0x62, 0x63, 0x00], 12);
    expect(() => decodeLogPayload(trailingNul, 555n)).toThrow(/trailing NUL/i);

    const exactMaxLog = new Uint8Array(MAX_LOG_PAYLOAD_LEN);
    exactMaxLog.fill(0x61, 12);
    new DataView(exactMaxLog.buffer).setUint8(0, 1);
    new DataView(exactMaxLog.buffer).setUint8(1, 2);
    expect(decodeLogPayload(exactMaxLog, 555n).line.length).toBe(MAX_LOG_PAYLOAD_LEN - 12);

    const oversizedLog = new Uint8Array(MAX_LOG_PAYLOAD_LEN + 1);
    oversizedLog.fill(0x61, 12);
    new DataView(oversizedLog.buffer).setUint8(0, 1);
    new DataView(oversizedLog.buffer).setUint8(1, 2);
    expect(() => decodeLogPayload(oversizedLog, 555n)).toThrow(/exceeds max 65536/i);

    // CH_TELEMETRY 32B LE snapshot.
    const telBuf = new Uint8Array(32);
    const telView = new DataView(telBuf.buffer);
    telView.setUint32(0, 4215, true); // battery_mv
    telView.setInt32(4, -540000, true); // current_ua
    telView.setInt16(8, 365, true); // 36.5 C
    telView.setUint8(10, 84); // soc_pct
    telView.setUint8(11, 0x03); // both dpms on
    telView.setUint16(12, 2048, true); // brightness
    telView.setUint16(14, 1200, true); // 120.0 fps
    telView.setUint16(16, 600, true); // 60.0 fps
    telView.setUint32(20, 9000, true); // 9V
    telView.setUint32(24, 3000, true); // 3A
    telView.setUint32(28, 2, true); // dropped_frames
    const tel = decodeTelemetryPayload(telBuf, 777n);
    expect(tel.battery_mv).toBe(4215);
    expect(tel.current_ua).toBe(-540000);
    expect(tel.temp_decidegc).toBe(365);
    expect(tel.soc_pct).toBe(84);
    expect(tel.primary_dpms_on).toBe(true);
    expect(tel.secondary_dpms_on).toBe(true);
    expect(tel.brightness_primary).toBe(2048);
    expect(tel.fps_x10_primary).toBe(1200);
    expect(tel.pd_mv).toBe(9000);
    expect(tel.pd_ma).toBe(3000);
    expect(tel.dropped_frames_total).toBe(2);

    // Normal keyframe mux roundtrip.
    const keyPayload = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x65]);
    const encKey = encodeMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 42n,
      payload: keyPayload,
    });
    const decKey = decodeMuxFrame(encKey);
    expect(decKey.flags).toBe(FLAG_KEYFRAME);
    expect(Array.from(decKey.payload)).toEqual([0x00, 0x00, 0x00, 0x01, 0x65]);
  });

  it('propagates Bearer token and structured 423 ApiError from daemon REST API', async () => {
    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          code: 'ERR_PAUSED_BY_HUMAN_TAKEOVER',
          message: 'Human takeover active',
          retryable: true,
        }),
        { status: 423, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'e'.repeat(64),
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    await expect(
      client.uiAct('dev-01', { action: 'tap', x: 100, y: 200 }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      status: 423,
      code: 'ERR_PAUSED_BY_HUMAN_TAKEOVER',
      retryable: true,
    } satisfies Partial<ApiError>);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const callInit = (fetchMock.mock.calls[0] as unknown[])[1] as RequestInit;
    expect((callInit.headers as Record<string, string>)['Authorization']).toBe(
      `Bearer ${'e'.repeat(64)}`,
    );
  });

  it('preserves UiActResponse (error_code/detail/elapsed_ms) and ShellResponse (timed_out) fields', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            ok: false,
            elapsed_ms: 5012,
            error_code: 'ERR_WAIT_ELEMENT_TIMEOUT',
            detail: 'selector "text=Save" not found within 5000 ms',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            exit_code: -1,
            stdout_summary: '',
            stderr_summary: 'command timed out',
            full_output_path: '/state/spills/sh_01.txt',
            timed_out: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'e'.repeat(64),
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const act = await client.uiAct('dev-01', { action: 'wait_element', selector: 'text=Save', timeout_ms: 5000 });
    expect(act.ok).toBe(false);
    expect(act.elapsed_ms).toBe(5012);
    expect(act.error_code).toBe('ERR_WAIT_ELEMENT_TIMEOUT');
    expect(act.detail).toContain('text=Save');

    const sh = await client.execShell('dev-01', { command: 'sleep 99', timeout_ms: 100 });
    expect(sh.exit_code).toBe(-1);
    expect(sh.timed_out).toBe(true);
  });

  it('fetches capture PNG blobs with Authorization Bearer header only (never query token) and rejects cross-origin URLs', async () => {
    const pngPayload = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const fetchMock = vi.fn(async () => {
      return new Response(pngPayload, {
        status: 200,
        headers: { 'Content-Type': 'image/png' },
      });
    });

    const token = '9'.repeat(64);
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const fallbackUrl = resolveCaptureImageUrl('dev-01', {
      image_path: '/state/captures/cap_1440x3200.png',
    });
    expect(fallbackUrl).toBe('/api/v1/devices/dev-01/captures/cap_1440x3200.png');
    expect(
      resolveCaptureImageUrl('dev-01', {
        image_path: '/state/captures/ignored.png',
        image_url: '/api/v1/devices/dev-01/captures/explicit.png',
      }),
    ).toBe('/api/v1/devices/dev-01/captures/explicit.png');

    const blob = await client.fetchCaptureBlob(fallbackUrl!);
    expect(blob.size).toBe(pngPayload.byteLength);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [calledUrl, callInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(calledUrl).toBe('http://127.0.0.1:47291/api/v1/devices/dev-01/captures/cap_1440x3200.png');
    expect(calledUrl).not.toContain(token);
    expect(calledUrl).not.toContain('token=');
    expect((callInit.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${token}`);

    await expect(
      client.fetchCaptureBlob('https://evil.example.com/steal.png'),
    ).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'ERR_CROSS_ORIGIN_CAPTURE',
    });
  });

  it('calls regression and lifecycle REST endpoints and exchanges WS stream_control / request_idr / stream_control_ack', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            device_id: 'dev-01',
            build_tag: 'build-130-r4',
            run_id: 'run_abc123',
            status: 'PASS',
            passed: 2,
            failed: 0,
            crash_delta: 0,
            avc_delta: 0,
            report_path: '/state/reports/run_abc123.json',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            ok: true,
            substate: 'HMOS_ONLINE',
            detail: 'power_guard applied (unattended_mode=false)',
            guard_verdict: { applied: true, unattended_mode: false },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    let createdWs: MockWebSocket | null = null;
    const token = '8'.repeat(64);
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token,
      fetchImpl: fetchMock as unknown as typeof fetch,
      webSocketFactory: (url) => {
        createdWs = new MockWebSocket(url);
        return createdWs as unknown as WebSocket;
      },
    });

    const reg = await client.runRegression('dev-01', {
      build_tag: 'build-130-r4',
      suite_yaml: 'name: smoke\nsteps:\n  - action: capture\n',
    });
    expect(reg.run_id).toBe('run_abc123');
    expect(reg.passed).toBe(2);
    expect(reg.failed).toBe(0);
    const [regUrl, regInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(regUrl).toBe('http://127.0.0.1:47291/api/v1/devices/dev-01/regression');
    expect(regInit.method).toBe('POST');
    expect(JSON.parse(String(regInit.body))).toMatchObject({
      build_tag: 'build-130-r4',
    });

    const life = await client.lifecycleOp('dev-01', 'power_guard', { unattended_mode: false });
    expect(life.ok).toBe(true);
    expect(life.substate).toBe('HMOS_ONLINE');
    const [lifeUrl, lifeInit] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(lifeUrl).toBe('http://127.0.0.1:47291/api/v1/devices/dev-01/lifecycle');
    expect(JSON.parse(String(lifeInit.body))).toEqual({
      op: 'power_guard',
      params: { unattended_mode: false },
    });

    const ackEvents: unknown[] = [];
    const session = client.connectDeviceStream('dev-01', {
      codecs: ['mjpeg'],
      callbacks: {
        onStreamControlAck: (ack) => ackEvents.push(ack),
      },
    });
    createdWs!.triggerOpen();
    createdWs!.triggerMessage(
      JSON.stringify({
        type: 'auth_ok',
        negotiated_video: 'mjpeg-delta',
        gate_state: 'STANDALONE_IDLE',
      }),
    );
    await session.ready;

    expect(session.sendStreamControl({ primary: true, secondary: true, audio: false })).toBe(true);
    expect(session.requestIdr(1)).toBe(true);
    expect(JSON.parse(String(createdWs!.sent[1]))).toEqual({
      type: 'stream_control',
      primary: true,
      secondary: true,
      audio: false,
    });
    expect(JSON.parse(String(createdWs!.sent[2]))).toEqual({
      type: 'request_idr',
      display_id: 1,
    });

    createdWs!.triggerMessage(
      JSON.stringify({
        type: 'stream_control_ack',
        ok: true,
        primary: true,
        secondary: true,
        audio: false,
        active_link: 'wifi',
      }),
    );
    expect(ackEvents).toHaveLength(1);
    expect(ackEvents[0]).toMatchObject({
      type: 'stream_control_ack',
      secondary: true,
      active_link: 'wifi',
    });

    session.close();
  });
});
