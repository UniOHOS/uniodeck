import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FLAG_KEYFRAME,
  FLAG_PRIVACY_BLANK,
  MuxChannel,
  type MuxFrame,
} from '../src/api/client';
import {
  MjpegVideoDecoder,
  sniffImageMimeType,
} from '../src/video/mjpeg_decoder';
import {
  formatPrivacyTimestamp,
  negotiateVideoMode,
  probeSupportedCodecs,
  VideoSurface,
} from '../src/video/VideoSurface';
import { isLinuxWebKitGtk, probeWebCodecsH264 } from '../src/video/webcodecs_decoder';

interface MockCanvasCtx {
  fillStyle: string;
  fillRect: ReturnType<typeof vi.fn>;
  drawImage: ReturnType<typeof vi.fn>;
  clearRect: ReturnType<typeof vi.fn>;
}

function createMockCanvasContext(): MockCanvasCtx {
  return {
    fillStyle: '',
    fillRect: vi.fn(),
    drawImage: vi.fn(),
    clearRect: vi.fn(),
  };
}

describe('VideoSurface polymorphic negotiation and Source Privacy Blanker', () => {
  const originalVideoDecoder = (globalThis as Record<string, unknown>)['VideoDecoder'];
  const originalEncodedChunk = (globalThis as Record<string, unknown>)['EncodedVideoChunk'];
  const originalMediaSource = (globalThis as Record<string, unknown>)['MediaSource'];
  const originalCreateImageBitmap = (globalThis as Record<string, unknown>)['createImageBitmap'];
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;

  let mockCtx: MockCanvasCtx;

  beforeEach(() => {
    mockCtx = createMockCanvasContext();
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      mockCtx as unknown as CanvasRenderingContext2D,
    );
    URL.createObjectURL = vi.fn(() => 'blob:mock-mse');
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    const g = globalThis as Record<string, unknown>;
    if (originalVideoDecoder === undefined) {
      delete g['VideoDecoder'];
    } else {
      g['VideoDecoder'] = originalVideoDecoder;
    }
    if (originalEncodedChunk === undefined) {
      delete g['EncodedVideoChunk'];
    } else {
      g['EncodedVideoChunk'] = originalEncodedChunk;
    }
    if (originalMediaSource === undefined) {
      delete g['MediaSource'];
    } else {
      g['MediaSource'] = originalMediaSource;
    }
    if (originalCreateImageBitmap === undefined) {
      delete g['createImageBitmap'];
    } else {
      g['createImageBitmap'] = originalCreateImageBitmap;
    }
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it('negotiates WebCodecs raw-nal when VideoDecoder.isConfigSupported succeeds', async () => {
    const decodedChunks: unknown[] = [];
    const configured: unknown[] = [];
    let outputCb: ((frame: { displayWidth: number; displayHeight: number; timestamp: number; close: () => void }) => void) | null = null;

    class MockVideoDecoder {
      state = 'unconfigured';
      static isConfigSupported = vi.fn(async () => ({ supported: true }));

      constructor(init: { output: typeof outputCb }) {
        outputCb = init.output;
      }
      configure(cfg: unknown): void {
        this.state = 'configured';
        configured.push(cfg);
      }
      decode(chunk: unknown): void {
        decodedChunks.push(chunk);
        outputCb?.({
          displayWidth: 1080,
          displayHeight: 2400,
          timestamp: 123456,
          close: vi.fn(),
        });
      }
      flush = vi.fn(async () => {});
      reset = vi.fn();
      close = vi.fn(() => {
        this.state = 'closed';
      });
    }

    class MockEncodedVideoChunk {
      readonly init: unknown;
      constructor(init: unknown) {
        this.init = init;
      }
    }

    const g = globalThis as Record<string, unknown>;
    g['VideoDecoder'] = MockVideoDecoder;
    g['EncodedVideoChunk'] = MockEncodedVideoChunk;
    delete g['MediaSource'];

    const probe = await probeSupportedCodecs();
    expect(probe.codecs).toEqual(['webcodecs-h264', 'mjpeg']);

    const surface = new VideoSurface({ displayId: 0 });
    const mode = await surface.initialize();
    expect(mode).toBe('raw-nal');
    expect(surface.mode).toBe('raw-nal');
    expect(configured.length).toBe(1);

    const keyFrame: MuxFrame = {
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 123456n,
      payload: new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x67, 0x42]),
    };
    surface.handleMuxFrame(keyFrame);

    expect(decodedChunks.length).toBe(1);
    expect(mockCtx.drawImage).toHaveBeenCalledTimes(1);
    expect(surface.getStats().decodedFrames).toBe(1);
    expect(surface.getStats().decodeRenderMs).toBeNaN();

    surface.dispose();
  });

  it('auto-falls back to fmp4-lowlatency MSE when WebCodecs is unsupported', async () => {
    const g = globalThis as Record<string, unknown>;
    g['VideoDecoder'] = class {
      static isConfigSupported = vi.fn(async () => ({ supported: false }));
    };
    g['MediaSource'] = class extends EventTarget {
      static isTypeSupported = vi.fn((mime: string) => mime.includes('avc1'));
      addSourceBuffer = vi.fn();
    };

    const probe = await probeSupportedCodecs();
    expect(probe.codecs).toEqual(['mse-fmp4-h264', 'mjpeg']);

    const surface = new VideoSurface({ displayId: 0 });
    const mode = await surface.initialize();
    expect(mode).toBe('fmp4-lowlatency');
    expect(surface.videoElement.hidden).toBe(false);
    expect(surface.canvasElement.hidden).toBe(true);

    surface.dispose();
  });

  it('auto-falls back to mjpeg-delta when neither WebCodecs nor MSE is available', async () => {
    const g = globalThis as Record<string, unknown>;
    delete g['VideoDecoder'];
    delete g['MediaSource'];

    const probe = await probeSupportedCodecs();
    expect(probe.codecs).toEqual(['mjpeg']);
    expect(negotiateVideoMode(probe.codecs, 'raw-nal')).toBe('mjpeg-delta');

    const surface = new VideoSurface({ displayId: 0 });
    const mode = await surface.initialize();
    expect(mode).toBe('mjpeg-delta');
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);

    surface.dispose();
  });

  it('overlays solid black privacy curtain with timestamp on FLAG_PRIVACY_BLANK and PrivacyState.blanked', async () => {
    const g = globalThis as Record<string, unknown>;
    delete g['VideoDecoder'];
    delete g['MediaSource'];

    const privacyEvents: Array<{ blanked: boolean; reason: string }> = [];
    const surface = new VideoSurface({
      displayId: 0,
      onPrivacyChange: (blanked, reason) => {
        privacyEvents.push({ blanked, reason });
      },
    });
    await surface.initialize();

    expect(surface.isPrivacyBlanked).toBe(false);
    expect(surface.curtainElement.hidden).toBe(true);

    // 1) Binary 0-byte FLAG_PRIVACY_BLANK mux frame triggers immediate pure-black curtain.
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_PRIVACY_BLANK,
      ptsUs: 4_500_000n,
      payload: new Uint8Array(0),
    });

    expect(surface.isPrivacyBlanked).toBe(true);
    expect(surface.curtainElement.hidden).toBe(false);
    expect(surface.element.dataset['privacyBlanked']).toBe('true');
    expect(mockCtx.fillStyle).toBe('#000000');
    expect(mockCtx.fillRect).toHaveBeenCalled();
    expect(surface.curtainElement.textContent).toContain('PTS 4.500s');

    // 2) Normal video frame lifts frame-level blank when control plane is not pinned.
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 5_000_000n,
      payload: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
    });
    expect(surface.isPrivacyBlanked).toBe(false);
    expect(surface.curtainElement.hidden).toBe(true);

    // 3) Control plane PrivacyState.blanked = true pins the curtain even if frames arrive.
    surface.setPrivacyState({
      blanked: true,
      flag_secure: true,
      password_input_focused: true,
      reason: 'LOCKSCREEN_PIN',
      pts_us: 9_250_000n,
      updated_at_ms: 1765317000000,
    });
    expect(surface.isPrivacyBlanked).toBe(true);
    expect(surface.curtainElement.hidden).toBe(false);
    expect(surface.curtainElement.textContent).toContain('LOCKSCREEN_PIN');
    expect(surface.curtainElement.textContent).toContain('9.250s');

    // Stray frame while control PrivacyState.blanked == true must stay blanked.
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 9_300_000n,
      payload: new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
    });
    expect(surface.isPrivacyBlanked).toBe(true);
    expect(surface.curtainElement.hidden).toBe(false);

    // Explicitly unblank from control plane.
    surface.setPrivacyState({ blanked: false });
    expect(surface.isPrivacyBlanked).toBe(false);
    expect(surface.curtainElement.hidden).toBe(true);
    expect(privacyEvents.map((e) => e.blanked)).toEqual([true, false, true, false]);

    // 4) JSON numeric pts_us (number instead of bigint) MUST NOT throw TypeError.
    surface.setPrivacyState({
      blanked: true,
      flag_secure: true,
      reason: 'JSON_NUMERIC_PTS',
      pts_us: 12_345_678.9,
      updated_at_ms: 1765317000000,
    });
    expect(surface.curtainElement.textContent).toContain('PTS 12.345s');

    const tsFormatted = formatPrivacyTimestamp(1765317000000, 4_500_000);
    expect(tsFormatted).toContain('PTS 4.500s');
    expect(tsFormatted).not.toContain('UTC');
    expect(formatPrivacyTimestamp(1765317000000, 4_500_000n)).toContain('PTS 4.500s');
    expect(formatPrivacyTimestamp(1765317000000, 0)).not.toContain('PTS');
    expect(formatPrivacyTimestamp(1765317000000, 0)).not.toContain('UTC');
    expect(formatPrivacyTimestamp(1765317000000, Number.NaN)).not.toContain('PTS');

    surface.dispose();
  });

  it('sniffs PNG and JPEG magic bytes in MjpegVideoDecoder and auto-switches raw-nal/fmp4 to mjpeg-delta without black screen', async () => {
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    const h264Bytes = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x67, 0x42]);

    expect(sniffImageMimeType(pngBytes)).toBe('image/png');
    expect(sniffImageMimeType(jpegBytes)).toBe('image/jpeg');
    expect(sniffImageMimeType(h264Bytes)).toBeNull();

    const receivedBlobs: Blob[] = [];
    const createImageBitmapMock = vi.fn(async (blob: Blob) => {
      receivedBlobs.push(blob);
      return {
        width: 1440,
        height: 3200,
        close: vi.fn(),
      };
    });

    class MockVideoDecoder {
      state = 'unconfigured';
      static isConfigSupported = vi.fn(async () => ({ supported: true }));
      configure(): void {
        this.state = 'configured';
      }
      decode = vi.fn(() => {
        throw new Error('raw-nal decoder must not receive PNG/JPEG frames');
      });
      flush = vi.fn(async () => {});
      reset = vi.fn();
      close = vi.fn(() => {
        this.state = 'closed';
      });
    }

    const g = globalThis as Record<string, unknown>;
    g['VideoDecoder'] = MockVideoDecoder;
    g['EncodedVideoChunk'] = class {};
    g['createImageBitmap'] = createImageBitmapMock;

    const modeChanges: string[] = [];
    const resChanges: Array<{ width: number; height: number }> = [];
    const surface = new VideoSurface({
      displayId: 0,
      onModeChange: (m) => modeChanges.push(m),
      onResolutionChange: (width, height) => resChanges.push({ width, height }),
    });

    // 1) Pre-set expected resolution from capabilities before first frame arrives.
    surface.setExpectedResolution(1440, 3200);
    expect(surface.resolution).toEqual({ width: 1440, height: 3200 });
    expect(surface.canvasElement.width).toBe(1440);
    expect(surface.canvasElement.height).toBe(3200);
    expect(resChanges).toEqual([{ width: 1440, height: 3200 }]);

    // Reset to default to also verify dynamic resolution change on rendered PNG frame.
    surface.setExpectedResolution(1080, 2400);
    resChanges.length = 0;

    // 2) Initialize in raw-nal, then push a PNG frame: must auto-switch to mjpeg-delta and render!
    const initialMode = await surface.initialize('raw-nal');
    expect(initialMode).toBe('raw-nal');

    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 2_000_000n,
      payload: pngBytes,
    });
    await vi.waitFor(() => {
      expect(surface.getStats().decodedFrames).toBe(1);
    });

    expect(surface.mode).toBe('mjpeg-delta');
    expect(modeChanges).toContain('mjpeg-delta');
    expect(receivedBlobs[0]?.type).toBe('image/png');
    expect(surface.resolution).toEqual({ width: 1440, height: 3200 });
    expect(resChanges).toEqual([{ width: 1440, height: 3200 }]);
    expect(surface.element.querySelector('.video-hud-metrics')?.textContent).toContain('1440x3200');
    expect(mockCtx.drawImage).toHaveBeenCalledTimes(1);

    expect(surface.getStats().decodeRenderMs).toBeGreaterThanOrEqual(0);

    // 3) Also verify fmp4-lowlatency auto-switches to mjpeg-delta on JPEG payload.
    g['MediaSource'] = class extends EventTarget {
      static isTypeSupported = vi.fn(() => true);
      addSourceBuffer = vi.fn();
    };
    surface.activateMode('fmp4-lowlatency');
    expect(surface.getStats().decodeRenderMs).toBeNaN();
    expect(surface.mode).toBe('fmp4-lowlatency');

    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 3_000_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => {
      expect(surface.getStats().decodedFrames).toBe(2);
    });

    expect(surface.mode).toBe('mjpeg-delta');
    expect(receivedBlobs[1]?.type).toBe('image/jpeg');

    // Direct MjpegVideoDecoder test with PNG blob MIME sniffing.
    const canvas = document.createElement('canvas');
    const directRendered = vi.fn();
    const decoder = new MjpegVideoDecoder(canvas, { onFrameRendered: directRendered });
    decoder.decode(pngBytes, 10n, true);
    await vi.waitFor(() => {
      expect(directRendered).toHaveBeenCalledWith(1440, 3200, 10n);
    });
    expect(receivedBlobs[2]?.type).toBe('image/png');

    decoder.dispose();
    surface.dispose();
  });

  it('skips WebCodecs probe on Linux WebKitGTK to prevent GStreamer GL SIGABRT while keeping Chromium enabled', async () => {
    expect(
      isLinuxWebKitGtk(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
      ),
    ).toBe(true);
    expect(
      isLinuxWebKitGtk(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      ),
    ).toBe(false);
    expect(
      isLinuxWebKitGtk(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
      ),
    ).toBe(false);
    expect(
      isLinuxWebKitGtk(
        'Mozilla/5.0 (linux) AppleWebKit/537.36 (KHTML, like Gecko) jsdom/25.0.1',
      ),
    ).toBe(false);

    const g = globalThis as Record<string, unknown>;
    const isConfigSupported = vi.fn().mockResolvedValue({ supported: true });
    g['VideoDecoder'] = class {
      static isConfigSupported = isConfigSupported;
    };

    const uaGetter = vi
      .spyOn(navigator, 'userAgent', 'get')
      .mockReturnValue(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Safari/605.1.15',
      );
    try {
      const result = await probeWebCodecsH264();
      expect(result.supported).toBe(false);
      expect(isConfigSupported).not.toHaveBeenCalled();
    } finally {
      uaGetter.mockRestore();
    }
  });
});
