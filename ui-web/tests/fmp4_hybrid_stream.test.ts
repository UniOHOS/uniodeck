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
  type WsStreamModeMessage,
} from '../src/api/client';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { setLocale } from '../src/i18n';
import { UnioDeckApp } from '../src/main';
import {
  DEFAULT_MSE_MIME,
  extractAvcCodecFromInitSegment,
  Fmp4VideoDecoder,
  isFtypInitSegment,
  isIsoBmffBox,
  MAX_PENDING_SEGMENTS,
  normalizeMseMimeType,
  probeMseFmp4H264,
} from '../src/video/fmp4_decoder';
import { isAnnexBH264, VideoSurface } from '../src/video/VideoSurface';

function writeU32BE(out: Uint8Array, offset: number, val: number): void {
  out[offset] = (val >>> 24) & 0xff;
  out[offset + 1] = (val >>> 16) & 0xff;
  out[offset + 2] = (val >>> 8) & 0xff;
  out[offset + 3] = val & 0xff;
}

function makeBox(fourcc: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(8 + payload.byteLength);
  writeU32BE(out, 0, out.byteLength);
  for (let i = 0; i < 4; i += 1) {
    out[4 + i] = fourcc.charCodeAt(i);
  }
  out.set(payload, 8);
  return out;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function makeInitSegment(profile: number, compat: number, level: number): Uint8Array {
  // ftyp box: brand 'isom'
  const ftyp = makeBox('ftyp', new Uint8Array([0x69, 0x73, 0x6f, 0x6d, 0, 0, 2, 0]));
  // avcC payload: configurationVersion=1, profile, compat, level, 0xFF, 0xE0, 0x00
  const avcC = makeBox('avcC', new Uint8Array([0x01, profile, compat, level, 0xff, 0xe0, 0x00]));
  // avc1 VisualSampleEntry has 78 fixed bytes before child boxes
  const avc1Header = new Uint8Array(78);
  const avc1 = makeBox('avc1', concatBytes(avc1Header, avcC));
  // stsd FullBox has 4 bytes version/flags + 4 bytes entry_count
  const stsdHeader = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]);
  const stsd = makeBox('stsd', concatBytes(stsdHeader, avc1));
  const stbl = makeBox('stbl', stsd);
  const minf = makeBox('minf', stbl);
  const mdia = makeBox('mdia', minf);
  const trak = makeBox('trak', mdia);
  const moov = makeBox('moov', trak);
  return concatBytes(ftyp, moov);
}

function makeMoofSegment(tagByte: number): Uint8Array {
  const moof = makeBox('moof', new Uint8Array([0x00, 0x00, 0x00, tagByte]));
  const mdat = makeBox('mdat', new Uint8Array([0x00, 0x00, 0x00, 0x02, 0x65, tagByte]));
  return concatBytes(moof, mdat);
}

function makeTimeRanges(ranges: Array<[number, number]>): TimeRanges {
  return {
    length: ranges.length,
    start(index: number): number {
      return ranges[index]![0];
    },
    end(index: number): number {
      return ranges[index]![1];
    },
  };
}

class MockSourceBuffer extends EventTarget {
  mode: AppendMode = 'segments';
  updating = false;
  buffered: TimeRanges = makeTimeRanges([]);
  appended: Uint8Array[] = [];
  removed: Array<[number, number]> = [];
  mimeType: string;

  constructor(mimeType: string) {
    super();
    this.mimeType = mimeType;
  }

  appendBuffer(data: BufferSource): void {
    const bytes =
      data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    this.appended.push(bytes.slice());
    this.updating = true;
  }

  remove(start: number, end: number): void {
    this.removed.push([start, end]);
    this.updating = true;
  }

  finishUpdate(): void {
    this.updating = false;
    this.dispatchEvent(new Event('updateend'));
  }
}

class MockMediaSource extends EventTarget {
  static instances: MockMediaSource[] = [];
  static supportedPredicate: (mime: string) => boolean = (mime) => mime.includes('avc1');
  static isTypeSupported = vi.fn((mime: string) => MockMediaSource.supportedPredicate(mime));

  sourceBuffers: MockSourceBuffer[] = [];

  constructor() {
    super();
    MockMediaSource.instances.push(this);
  }

  addSourceBuffer = vi.fn((mimeType: string): SourceBuffer => {
    const sb = new MockSourceBuffer(mimeType);
    this.sourceBuffers.push(sb);
    return sb as unknown as SourceBuffer;
  });

  triggerOpen(): void {
    this.dispatchEvent(new Event('sourceopen'));
  }
}

function makePointerEvent(type: string, x: number, y: number, pointerId = 9): PointerEvent {
  const ev = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: x,
    clientY: y,
  }) as unknown as PointerEvent;
  Object.defineProperty(ev, 'pointerId', { value: pointerId });
  Object.defineProperty(ev, 'pressure', { value: 0.65 });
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

const SAMPLE_CAPS: CapabilityManifest = {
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

describe('Ultra-low-latency MSE fMP4 decoder, hybrid VideoSurface handoff, and 60Hz touch', () => {
  const origMediaSource = (globalThis as Record<string, unknown>)['MediaSource'];
  const origVideoDecoder = (globalThis as Record<string, unknown>)['VideoDecoder'];
  const origEncodedChunk = (globalThis as Record<string, unknown>)['EncodedVideoChunk'];
  const origCreateImageBitmap = (globalThis as Record<string, unknown>)['createImageBitmap'];
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  let mockCanvasCtx: {
    fillStyle: string;
    strokeStyle: string;
    lineWidth: number;
    fillRect: ReturnType<typeof vi.fn>;
    drawImage: ReturnType<typeof vi.fn>;
    clearRect: ReturnType<typeof vi.fn>;
    beginPath: ReturnType<typeof vi.fn>;
    moveTo: ReturnType<typeof vi.fn>;
    lineTo: ReturnType<typeof vi.fn>;
    stroke: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    setLocale('zh-CN');
    MockMediaSource.instances = [];
    MockMediaSource.supportedPredicate = (mime) => mime.includes('avc1');
    MockMediaSource.isTypeSupported.mockClear();

    mockCanvasCtx = {
      fillStyle: '',
      strokeStyle: '',
      lineWidth: 1,
      fillRect: vi.fn(),
      drawImage: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
    };
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      mockCanvasCtx as unknown as CanvasRenderingContext2D,
    );
    vi.spyOn(HTMLMediaElement.prototype, 'play').mockImplementation(() => Promise.resolve());
    vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => {});

    (globalThis as Record<string, unknown>)['MediaSource'] = MockMediaSource;
    delete (globalThis as Record<string, unknown>)['VideoDecoder'];
    delete (globalThis as Record<string, unknown>)['EncodedVideoChunk'];
    URL.createObjectURL = vi.fn(() => 'blob:mock-fmp4-stream');
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    setLocale('zh-CN');
    document.body.replaceChildren();
    const g = globalThis as Record<string, unknown>;
    if (origMediaSource === undefined) delete g['MediaSource'];
    else g['MediaSource'] = origMediaSource;
    if (origVideoDecoder === undefined) delete g['VideoDecoder'];
    else g['VideoDecoder'] = origVideoDecoder;
    if (origEncodedChunk === undefined) delete g['EncodedVideoChunk'];
    else g['EncodedVideoChunk'] = origEncodedChunk;
    if (origCreateImageBitmap === undefined) delete g['createImageBitmap'];
    else g['createImageBitmap'] = origCreateImageBitmap;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('extracts avcC profile/compat/level dynamically, supports setMimeType reset, and falls back to avc1.42E01E when unsupported', () => {
    const baseline31 = makeInitSegment(0x42, 0xe0, 0x1f);
    const high42 = makeInitSegment(0x64, 0x00, 0x2a);

    expect(isFtypInitSegment(baseline31)).toBe(true);
    expect(extractAvcCodecFromInitSegment(baseline31)).toBe('avc1.42E01F');
    expect(extractAvcCodecFromInitSegment(high42)).toBe('avc1.64002A');
    expect(normalizeMseMimeType('avc1.64002A')).toBe('video/mp4; codecs="avc1.64002A"');

    const video = document.createElement('video');
    const canvas = document.createElement('canvas');
    const decoder = new Fmp4VideoDecoder(video, canvas);

    decoder.start();
    expect(MockMediaSource.instances).toHaveLength(1);
    expect(decoder.currentMimeType).toBe(DEFAULT_MSE_MIME);

    // 1) Explicit setMimeType before first append resets MediaSource with exact new MIME.
    decoder.setMimeType('video/mp4; codecs="avc1.64002A"');
    expect(decoder.currentMimeType).toBe('video/mp4; codecs="avc1.64002A"');
    expect(MockMediaSource.instances).toHaveLength(2);

    const ms2 = MockMediaSource.instances[1]!;
    ms2.triggerOpen();
    expect(ms2.addSourceBuffer).toHaveBeenCalledWith('video/mp4; codecs="avc1.64002A"');

    // 2) Incoming ftyp+moov carrying a different avcC profile (avc1.42E01F) cleanly resets MediaSource!
    decoder.decode(baseline31, 1000n, true);
    expect(decoder.currentMimeType).toBe('video/mp4; codecs="avc1.42E01F"');
    expect(MockMediaSource.instances).toHaveLength(3);

    const ms3 = MockMediaSource.instances[2]!;
    ms3.triggerOpen();
    expect(ms3.addSourceBuffer).toHaveBeenCalledWith('video/mp4; codecs="avc1.42E01F"');
    expect(ms3.sourceBuffers[0]!.appended).toHaveLength(1);
    expect(isFtypInitSegment(ms3.sourceBuffers[0]!.appended[0]!)).toBe(true);

    // 3) Unsupported high profile falls back cleanly to DEFAULT_MSE_MIME (avc1.42E01E).
    MockMediaSource.supportedPredicate = (mime) => mime === DEFAULT_MSE_MIME;
    decoder.decode(high42, 2000n, true);
    expect(decoder.currentMimeType).toBe(DEFAULT_MSE_MIME);
    expect(MockMediaSource.instances).toHaveLength(4);

    decoder.dispose();
  });

  it('chases live edge whenever lag exceeds 80ms (jumping to end - 15ms) and trims buffers older than 3.0s', () => {
    const video = document.createElement('video');
    const canvas = document.createElement('canvas');
    Object.defineProperty(video, 'paused', { value: false, configurable: true });
    let currentTimeVal = 0;
    Object.defineProperty(video, 'currentTime', {
      get: () => currentTimeVal,
      set: (v: number) => {
        currentTimeVal = v;
      },
      configurable: true,
    });

    const rafCallbacks: FrameRequestCallback[] = [];
    const origRaf = globalThis.requestAnimationFrame;
    const origCancelRaf = globalThis.cancelAnimationFrame;
    globalThis.requestAnimationFrame = vi.fn((cb: FrameRequestCallback) => {
      rafCallbacks.push(cb);
      return rafCallbacks.length;
    });
    globalThis.cancelAnimationFrame = vi.fn();

    try {
      const decoder = new Fmp4VideoDecoder(video, canvas);
      decoder.start();
      const ms = MockMediaSource.instances[0]!;
      ms.triggerOpen();
      const sb = ms.sourceBuffers[0]!;

      // Lag = 50ms (<= 80ms): must NOT seek.
      sb.buffered = makeTimeRanges([[0, 1.0]]);
      currentTimeVal = 0.95;
      decoder.decode(makeMoofSegment(1), 1_000_000n, true);
      sb.finishUpdate();
      expect(currentTimeVal).toBeCloseTo(0.95, 4);

      // Lag = 120ms (> 80ms): MUST immediately jump to end - 0.015 (15ms behind live edge).
      sb.buffered = makeTimeRanges([[0, 2.0]]);
      currentTimeVal = 1.88;
      decoder.decode(makeMoofSegment(2), 2_000_000n, false);
      sb.finishUpdate();
      expect(currentTimeVal).toBeCloseTo(1.985, 4);

      // timeupdate chase when drift grows again (> 80ms).
      sb.buffered = makeTimeRanges([[0, 2.5]]);
      currentTimeVal = 2.35;
      video.dispatchEvent(new Event('timeupdate'));
      expect(currentTimeVal).toBeCloseTo(2.485, 4);

      // rAF live-edge chase while playing.
      sb.buffered = makeTimeRanges([[0, 2.9]]);
      currentTimeVal = 2.75;
      const tick = rafCallbacks.shift();
      tick?.(16);
      expect(currentTimeVal).toBeCloseTo(2.885, 4);

      // Multi-range TimeRanges: seek MUST stay within the latest buffered range (`buffered.start(len - 1)`),
      // never jumping back into an unbuffered gap before the latest range!
      sb.buffered = makeTimeRanges([
        [0, 1.0],
        [2.5, 2.51],
      ]);
      currentTimeVal = 0.9;
      video.dispatchEvent(new Event('timeupdate'));
      expect(currentTimeVal).toBeCloseTo(2.5, 4);

      // Buffer span > 3.0s triggers sb.remove(start, end - 1.5).
      sb.buffered = makeTimeRanges([[0, 3.6]]);
      currentTimeVal = 3.59;
      decoder.decode(makeMoofSegment(3), 3_600_000n, false);
      sb.finishUpdate();
      expect(sb.removed).toHaveLength(1);
      expect(sb.removed[0]![0]).toBeCloseTo(0, 4);
      expect(sb.removed[0]![1]).toBeCloseTo(2.1, 4);

      decoder.dispose();
    } finally {
      globalThis.requestAnimationFrame = origRaf;
      globalThis.cancelAnimationFrame = origCancelRaf;
    }
  });

  it('bounds pending queue without mid-GOP holes while preserving ftyp init and jumping cleanly on fresh keyframes', () => {
    const video = document.createElement('video');
    const canvas = document.createElement('canvas');
    const decoder = new Fmp4VideoDecoder(video, canvas);

    const initSeg = makeInitSegment(0x42, 0xe0, 0x1e);
    decoder.decode(initSeg, 0n, true);
    // Push 1 keyframe + (MAX_PENDING_SEGMENTS + 4) delta moof fragments BEFORE sourceopen so queue overflows.
    decoder.decode(makeMoofSegment(10), 10_000n, true);
    for (let i = 1; i <= MAX_PENDING_SEGMENTS + 4; i += 1) {
      decoder.decode(makeMoofSegment(20 + i), BigInt(10_000 + i * 16_000), false);
    }

    expect(decoder.pendingQueueLength).toBe(MAX_PENDING_SEGMENTS);

    const ms = MockMediaSource.instances[0]!;
    ms.triggerOpen();
    const sb = ms.sourceBuffers[0]!;

    while (sb.updating) {
      sb.finishUpdate();
    }

    expect(sb.appended).toHaveLength(MAX_PENDING_SEGMENTS);
    // First appended segment MUST still be the ftyp init segment!
    expect(isFtypInitSegment(sb.appended[0]!)).toBe(true);
    // Remaining segments MUST be a contiguous GOP prefix starting at keyframe 10 with ZERO mid-GOP holes!
    const tags = sb.appended.slice(1).map((buf) => buf[11]);
    expect(tags[0]).toBe(10);
    for (let idx = 1; idx < tags.length; idx += 1) {
      expect(tags[idx]).toBe(20 + idx);
    }

    // Also test overflow when a brand-new keyframe arrives while SourceBuffer is busy.
    const decoder2 = new Fmp4VideoDecoder(video, canvas);
    decoder2.decode(initSeg, 0n, true);
    for (let i = 1; i < MAX_PENDING_SEGMENTS; i += 1) {
      decoder2.decode(makeMoofSegment(i), BigInt(i * 16_000), i === 1);
    }
    expect(decoder2.pendingQueueLength).toBe(MAX_PENDING_SEGMENTS);
    // Fresh keyframe arrives on full queue -> drops stale old GOP deltas, preserves ftyp + new keyframe!
    decoder2.decode(makeMoofSegment(99), 200_000n, true);
    expect(decoder2.pendingQueueLength).toBe(2);

    const ms2 = MockMediaSource.instances[1]!;
    ms2.triggerOpen();
    const sb2 = ms2.sourceBuffers[0]!;
    while (sb2.updating) {
      sb2.finishUpdate();
    }
    expect(isFtypInitSegment(sb2.appended[0]!)).toBe(true);
    expect(sb2.appended[1]![11]).toBe(99);

    decoder.dispose();
    decoder2.dispose();
  });

  it('skips MSE fMP4 on Linux WebKitGTK (routing cleanly to host H.264->Canvas bridge) and never fabricates FPS when totalVideoFrames == 0', () => {
    const uaGetter = vi
      .spyOn(navigator, 'userAgent', 'get')
      .mockReturnValue(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Safari/605.1.15',
      );
    try {
      expect(probeMseFmp4H264()).toBe(false);
    } finally {
      uaGetter.mockRestore();
    }

    // When getVideoPlaybackQuality() reports totalVideoFrames == 0, onFrameRendered MUST stay 0.
    const video = document.createElement('video');
    const canvas = document.createElement('canvas');
    Object.defineProperty(video, 'readyState', { value: 2, configurable: true });
    Object.defineProperty(video, 'videoWidth', { value: 720, configurable: true });
    Object.defineProperty(video, 'videoHeight', { value: 1600, configurable: true });
    (video as unknown as { getVideoPlaybackQuality: () => { totalVideoFrames: number } }).getVideoPlaybackQuality = () => ({
      totalVideoFrames: 0,
    });
    const rendered = vi.fn();
    const decoder = new Fmp4VideoDecoder(video, canvas, {}, { onFrameRendered: rendered });
    decoder.start();
    const ms = MockMediaSource.instances.at(-1)!;
    ms.triggerOpen();
    const sb = ms.sourceBuffers[0]!;
    decoder.decode(makeMoofSegment(1), 16_000n, true);
    sb.finishUpdate();
    expect(rendered).not.toHaveBeenCalled();
    decoder.dispose();

    // DualScreenStage renders "画布直绘 (H.264 硬件流)" when mjpeg-delta receives host-decoded H.264 HW stream.
    const stage = new DualScreenStage();
    stage.setStreamMode('mjpeg-delta', 'avc1.64002A', 'agent_usb_h264');
    const metrics = stage.element.querySelector('.stage-stream-metrics') as HTMLSpanElement;
    expect(metrics.textContent).toContain('画布直绘');
    expect(metrics.textContent).toContain('H.264 硬件流');
    expect(metrics.dataset['h264Active']).toBe('true');
    stage.dispose();
  });

  it('fires onFirstVisualFrame only once video has decoded pixels (readyState >= 2 & videoWidth > 0) and reports accurate rVFC / playback-quality FPS', () => {
    const video = document.createElement('video');
    const canvas = document.createElement('canvas');
    let readyStateVal = 0;
    let videoWidthVal = 0;
    let videoHeightVal = 0;
    Object.defineProperty(video, 'readyState', { get: () => readyStateVal, configurable: true });
    Object.defineProperty(video, 'videoWidth', { get: () => videoWidthVal, configurable: true });
    Object.defineProperty(video, 'videoHeight', { get: () => videoHeightVal, configurable: true });

    let totalFrames = 0;
    (video as unknown as { getVideoPlaybackQuality: () => { totalVideoFrames: number } }).getVideoPlaybackQuality = () => ({
      totalVideoFrames: totalFrames,
    });

    const firstVisual = vi.fn();
    const rendered: Array<{ w: number; h: number; pts: bigint }> = [];
    const decoder = new Fmp4VideoDecoder(
      video,
      canvas,
      {},
      {
        onFirstVisualFrame: firstVisual,
        onFrameRendered: (w, h, pts) => rendered.push({ w, h, pts }),
      },
    );
    decoder.start();
    const ms = MockMediaSource.instances[0]!;
    ms.triggerOpen();
    const sb = ms.sourceBuffers[0]!;

    // Premature loadeddata with videoWidth=0 must NOT fire onFirstVisualFrame (prevents black flash).
    video.dispatchEvent(new Event('loadeddata'));
    expect(firstVisual).not.toHaveBeenCalled();

    // Once real frame decoded (readyState >= 2 && videoWidth > 0), loadeddata fires onFirstVisualFrame once!
    readyStateVal = 2;
    videoWidthVal = 1080;
    videoHeightVal = 2400;
    video.dispatchEvent(new Event('loadeddata'));
    video.dispatchEvent(new Event('playing'));
    expect(firstVisual).toHaveBeenCalledTimes(1);

    // Media append + playback quality delta reports exact decoded frames.
    totalFrames = 2;
    decoder.decode(makeMoofSegment(1), 500_000n, true);
    sb.finishUpdate();
    expect(rendered).toHaveLength(2);
    expect(rendered[0]).toEqual({ w: 1080, h: 2400, pts: 500_000n });

    decoder.dispose();

    // Also test requestVideoFrameCallback primary path.
    const videoRvfc = document.createElement('video');
    let rvfcCb: ((now: number, meta: { width: number; height: number; mediaTime: number }) => void) | null = null;
    (videoRvfc as unknown as { requestVideoFrameCallback: (cb: typeof rvfcCb) => number }).requestVideoFrameCallback = vi.fn((cb) => {
      rvfcCb = cb;
      return 1;
    });
    (videoRvfc as unknown as { cancelVideoFrameCallback: (id: number) => void }).cancelVideoFrameCallback = vi.fn();

    const firstVisualRvfc = vi.fn();
    const renderedRvfc: Array<{ w: number; h: number; pts: bigint }> = [];
    const decoderRvfc = new Fmp4VideoDecoder(
      videoRvfc,
      canvas,
      {},
      {
        onFirstVisualFrame: firstVisualRvfc,
        onFrameRendered: (w, h, pts) => renderedRvfc.push({ w, h, pts }),
      },
    );
    decoderRvfc.start();
    expect(rvfcCb).not.toBeNull();
    rvfcCb!(16.6, { width: 1440, height: 3200, mediaTime: 0.033 });
    expect(firstVisualRvfc).toHaveBeenCalledTimes(1);
    expect(renderedRvfc).toEqual([{ w: 1440, h: 3200, pts: 33_000n }]);

    decoderRvfc.dispose();
  });

  it('sniffs ISO BMFF & Annex-B magic, upgrades hybrid JPEG -> fmp4 with ZERO black flash, and immediately hides <video> on FLAG_PRIVACY_BLANK', async () => {
    const ftypSeg = makeInitSegment(0x42, 0xe0, 0x1f);
    const moofSeg = makeMoofSegment(7);
    const stypSeg = makeBox('styp', new Uint8Array([0x6d, 0x73, 0x64, 0x68]));
    const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    const annexB4 = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1f]);
    const annexB3 = new Uint8Array([0x00, 0x00, 0x01, 0x65, 0x88]);

    // 1) Magic sniffer matrix
    expect(isIsoBmffBox(ftypSeg)).toBe(true);
    expect(isIsoBmffBox(moofSeg)).toBe(true);
    expect(isIsoBmffBox(stypSeg)).toBe(true);
    expect(isIsoBmffBox(jpegBytes)).toBe(false);
    expect(isIsoBmffBox(annexB4)).toBe(false);
    expect(isIsoBmffBox(new Uint8Array([0, 0, 0, 4]))).toBe(false);

    expect(isAnnexBH264(annexB4)).toBe(true);
    expect(isAnnexBH264(annexB3)).toBe(true);
    expect(isAnnexBH264(ftypSeg)).toBe(false);
    expect(isAnnexBH264(jpegBytes)).toBe(false);
    expect(isAnnexBH264(new Uint8Array([0, 0, 1]))).toBe(false);

    // 2) Hybrid initial static JPEG -> ftyp+moof seamless upgrade without black flash
    (globalThis as Record<string, unknown>)['createImageBitmap'] = vi.fn(async () => ({
      width: 1440,
      height: 3200,
      close: vi.fn(),
    }));

    const fpsSamples: number[] = [];
    const surface = new VideoSurface({
      displayId: 0,
      onFpsChange: (fps) => fpsSamples.push(fps),
    });
    surface.activateMode('mjpeg-delta');

    // Initial static JPEG paints onto canvasElement immediately.
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 100_000n,
      payload: jpegBytes,
    });
    await vi.waitFor(() => expect(surface.getStats().decodedFrames).toBe(1));
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);

    // Now ISO BMFF ftyp+moov arrives -> seamlessly upgrades to fmp4-lowlatency while KEEPING JPEG canvas visible!
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 200_000n,
      payload: ftypSeg,
    });
    expect(surface.mode).toBe('fmp4-lowlatency');
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);
    expect(surface.videoElement.dataset['warmingUp']).toBe('true');

    // Open MSE SourceBuffer and feed moof+mdat media fragment.
    const ms = MockMediaSource.instances.at(-1)!;
    ms.triggerOpen();
    const sb = ms.sourceBuffers[0]!;
    while (sb.updating) sb.finishUpdate();

    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 216_000n,
      payload: moofSeg,
    });
    sb.finishUpdate();

    // Still waiting for <video> first decoded pixel -> canvas stays visible (ZERO black flash!).
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);

    // First decoded H.264 frame arrives on <video> -> atomic flip to videoElement!
    Object.defineProperty(surface.videoElement, 'readyState', { value: 2, configurable: true });
    Object.defineProperty(surface.videoElement, 'videoWidth', { value: 1440, configurable: true });
    Object.defineProperty(surface.videoElement, 'videoHeight', { value: 3200, configurable: true });
    surface.videoElement.dispatchEvent(new Event('playing'));

    expect(surface.videoElement.hidden).toBe(false);
    expect(surface.canvasElement.hidden).toBe(true);
    expect(surface.videoElement.dataset['warmingUp']).toBeUndefined();

    // 3) Verify FPS reporting updates cleanly in fmp4-lowlatency mode!
    const perfSpy = vi.spyOn(performance, 'now');
    let nowMs = 10_000;
    perfSpy.mockImplementation(() => nowMs);
    for (let i = 0; i < 31; i += 1) {
      surface.handleMuxFrame({
        channelId: MuxChannel.CH_VIDEO_PRIMARY,
        flags: 0,
        ptsUs: BigInt(300_000 + i * 16_667),
        payload: makeMoofSegment(i + 1),
      });
      sb.finishUpdate();
      nowMs += 17;
    }
    expect(fpsSamples.length).toBeGreaterThan(0);
    expect(fpsSamples.at(-1)!).toBeGreaterThan(45);
    perfSpy.mockRestore();

    // 4) FLAG_PRIVACY_BLANK MUST immediately pause & hide <video>, paint black canvas, and show curtain!
    const pauseSpy = vi.spyOn(surface.videoElement, 'pause');
    mockCanvasCtx.fillRect.mockClear();
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_PRIVACY_BLANK,
      ptsUs: 999_000n,
      payload: new Uint8Array(0),
    });

    expect(pauseSpy).toHaveBeenCalled();
    expect(surface.videoElement.hidden).toBe(true);
    expect(surface.curtainElement.hidden).toBe(false);
    expect(mockCanvasCtx.fillStyle).toBe('#000000');
    expect(mockCanvasCtx.fillRect).toHaveBeenCalled();

    surface.dispose();
  });

  it('handles in-flight async JPEG -> ftyp race without black flash and upgrades JPEG -> raw-nal Annex-B seamlessly', async () => {
    // 1) In-flight async JPEG decode completes AFTER ftyp arrives: still paints poster underneath warming-up <video>!
    let resolveBitmap!: (val: { width: number; height: number; close: () => void }) => void;
    (globalThis as Record<string, unknown>)['createImageBitmap'] = vi.fn(
      () =>
        new Promise<{ width: number; height: number; close: () => void }>((res) => {
          resolveBitmap = res;
        }),
    );

    const surface = new VideoSurface({ displayId: 0 });
    surface.activateMode('mjpeg-delta');

    // t=0ms: initial static JPEG starts decoding asynchronously.
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 1000n,
      payload: new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]),
    });

    // t=5ms: ftyp+moov arrives BEFORE createImageBitmap resolves!
    surface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 2000n,
      payload: makeInitSegment(0x42, 0xe0, 0x1f),
    });
    expect(surface.mode).toBe('fmp4-lowlatency');
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);

    // t=10ms: initial JPEG resolves -> still paints onto visible canvasElement!
    resolveBitmap({ width: 1080, height: 2400, close: vi.fn() });
    await vi.waitFor(() => expect(mockCanvasCtx.drawImage).toHaveBeenCalledTimes(1));
    expect(surface.canvasElement.hidden).toBe(false);
    expect(surface.videoElement.hidden).toBe(true);

    // t=30ms: <video> decodes first H.264 frame -> atomic switch to videoElement!
    Object.defineProperty(surface.videoElement, 'readyState', { value: 2, configurable: true });
    Object.defineProperty(surface.videoElement, 'videoWidth', { value: 1080, configurable: true });
    Object.defineProperty(surface.videoElement, 'videoHeight', { value: 2400, configurable: true });
    surface.videoElement.dispatchEvent(new Event('loadeddata'));
    expect(surface.videoElement.hidden).toBe(false);
    expect(surface.canvasElement.hidden).toBe(true);

    surface.dispose();

    // 2) WebCodecs Annex-B raw-nal seamless upgrade after initial JPEG still frame.
    let outputCb: ((frame: { displayWidth: number; displayHeight: number; timestamp: number; close: () => void }) => void) | null = null;
    const decodedChunks: unknown[] = [];
    class MockWebCodecsDecoder {
      state = 'unconfigured';
      static isConfigSupported = vi.fn(async () => ({ supported: true }));
      constructor(init: { output: typeof outputCb }) {
        outputCb = init.output;
      }
      configure(): void {
        this.state = 'configured';
      }
      decode(chunk: unknown): void {
        decodedChunks.push(chunk);
        outputCb?.({
          displayWidth: 1440,
          displayHeight: 3200,
          timestamp: 50_000,
          close: vi.fn(),
        });
      }
      flush = vi.fn(async () => {});
      reset = vi.fn();
      close = vi.fn(() => {
        this.state = 'closed';
      });
    }
    const g = globalThis as Record<string, unknown>;
    g['VideoDecoder'] = MockWebCodecsDecoder;
    g['EncodedVideoChunk'] = class {
      constructor(readonly init: unknown) {}
    };
    g['createImageBitmap'] = vi.fn(async () => ({
      width: 1440,
      height: 3200,
      close: vi.fn(),
    }));

    const wcSurface = new VideoSurface({ displayId: 0 });
    await wcSurface.initialize('raw-nal');
    // Initial JPEG switches to mjpeg-delta and paints canvas.
    wcSurface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 10_000n,
      payload: new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]),
    });
    await vi.waitFor(() => expect(wcSurface.mode).toBe('mjpeg-delta'));

    // Annex-B H.264 IDR arrives -> auto-upgrades back to raw-nal onto the same canvas!
    wcSurface.handleMuxFrame({
      channelId: MuxChannel.CH_VIDEO_PRIMARY,
      flags: FLAG_KEYFRAME,
      ptsUs: 50_000n,
      payload: new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1f]),
    });
    expect(wcSurface.mode).toBe('raw-nal');
    expect(decodedChunks).toHaveLength(1);
    expect(wcSurface.canvasElement.hidden).toBe(false);
    expect(wcSurface.videoElement.hidden).toBe(true);
    wcSurface.dispose();
  });

  it('flushes final un-throttled coordinates on short flick pointerup, forwards DualScreenStage.setStreamMode, and wires WS stream_mode end-to-end', async () => {
    vi.useFakeTimers();

    // 1) Crisp 60Hz touch: pointerdown (0ms) -> throttled pointermove (16ms) -> un-throttled final coord flush on pointerup!
    const inputs: InputEventRecord[] = [];
    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
    });
    stage.setCapabilities(SAMPLE_CAPS);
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

    const surfaceEl = stage.primarySurface.element;
    surfaceEl.dispatchEvent(makePointerEvent('pointerdown', 180, 600, 7));
    expect(inputs).toHaveLength(1);
    expect(inputs[0]).toMatchObject({ eventKind: InputEventKind.TOUCH_DOWN, xOrKeycode: 720, yOrScancode: 2399 });

    // First move fires immediately; second move 3ms later is throttled within 8ms (120Hz) window.
    vi.advanceTimersByTime(1);
    surfaceEl.dispatchEvent(makePointerEvent('pointermove', 180, 560, 7));
    expect(inputs).toHaveLength(2);

    vi.advanceTimersByTime(3);
    surfaceEl.dispatchEvent(makePointerEvent('pointermove', 180, 500, 7));
    expect(inputs).toHaveLength(2);

    // Quick flick release at y=400 (only 6ms after first move): MUST flush (720, 1600) MOVE then UP!
    vi.advanceTimersByTime(3);
    surfaceEl.dispatchEvent(makePointerEvent('pointerup', 180, 400, 7));
    expect(inputs.map((i) => i.eventKind)).toEqual([
      InputEventKind.TOUCH_DOWN,
      InputEventKind.TOUCH_MOVE,
      InputEventKind.TOUCH_MOVE,
      InputEventKind.TOUCH_UP,
    ]);
    expect(inputs[2]).toMatchObject({ xOrKeycode: 720, yOrScancode: 1600 });
    expect(inputs[3]).toMatchObject({ xOrKeycode: 720, yOrScancode: 1600 });

    // 2) DualScreenStage.setStreamMode forwards mode + codec to both surfaces and highlights H.264 HW stream.
    stage.setStreamMode('fmp4-lowlatency', 'avc1.64002A', 'agent_usb_h264');
    expect(stage.primarySurface.mode).toBe('fmp4-lowlatency');
    expect(stage.secondarySurface.mode).toBe('fmp4-lowlatency');
    const metricsEl = stage.element.querySelector('.stage-stream-metrics') as HTMLSpanElement;
    expect(metricsEl.textContent).toContain('MSE fMP4');
    expect(metricsEl.textContent).toContain('H.264 硬件流');
    expect(metricsEl.dataset['codec']).toBe('avc1.64002A');
    expect(metricsEl.dataset['h264Active']).toBe('true');

    stage.dispose();
    vi.useRealTimers();

    // 3) DeviceStreamSession parses WsStreamModeMessage cleanly.
    let createdWs: MockWs | null = null;
    const receivedModes: WsStreamModeMessage[] = [];
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token: 'a'.repeat(64),
      role: 'control',
      webSocketFactory: (url) => {
        createdWs = new MockWs(url);
        return createdWs as unknown as WebSocket;
      },
    });
    const session = client.connectDeviceStream('dev-stream-01', {
      codecs: ['mse-fmp4-h264', 'mjpeg'],
      callbacks: {
        onStreamMode: (msg) => receivedModes.push(msg),
      },
    });
    createdWs!.triggerOpen();
    createdWs!.triggerJson({
      type: 'auth_ok',
      negotiated_video: 'mjpeg-delta',
      gate_state: 'STANDALONE_IDLE',
    });
    await session.ready;

    createdWs!.triggerJson({
      type: 'stream_mode',
      negotiated_video: 'fmp4-lowlatency',
      codec: 'avc1.64002A',
      stream_source: 'agent_usb_h264',
    });
    createdWs!.triggerJson({
      type: 'stream_mode',
      negotiated_video: 'fmp4-lowlatency',
      codec: 'video/mp4; codecs="avc1.42E01F"',
      source: 'agent_wifi_h264',
    });
    expect(receivedModes).toEqual([
      {
        type: 'stream_mode',
        negotiated_video: 'fmp4-lowlatency',
        codec: 'avc1.64002A',
        stream_source: 'agent_usb_h264',
        detail: undefined,
      },
      {
        type: 'stream_mode',
        negotiated_video: 'fmp4-lowlatency',
        codec: 'video/mp4; codecs="avc1.42E01F"',
        stream_source: 'agent_wifi_h264',
        detail: undefined,
      },
    ]);
    expect(session.currentNegotiatedVideo).toBe('fmp4-lowlatency');
    session.close();

    // 4) UnioDeckApp wires incoming stream_mode JSON to stage.setStreamMode + transport badge!
    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    const sampleDev: DeviceSummary = {
      device_id: 'dev-h264-01',
      alias: 'Harmony Phone',
      adapter: 'portable',
      substate: 'HMOS_ONLINE',
      transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
      capabilities: SAMPLE_CAPS,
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
        type: 'stream_mode',
        negotiated_video: 'fmp4-lowlatency',
        codec: 'avc1.64002A',
        stream_source: 'agent_usb_h264',
      });

      const appMetrics = root.querySelector('.stage-stream-metrics') as HTMLSpanElement;
      const appTransport = root.querySelector('.transport-link-badge') as HTMLSpanElement;
      expect(appMetrics.textContent).toContain('MSE fMP4');
      expect(appMetrics.textContent).toContain('H.264 硬件流');
      expect(appTransport.textContent).toBe('USB 高速代理');
      expect(appTransport.dataset['h264Active']).toBe('true');

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });
});
