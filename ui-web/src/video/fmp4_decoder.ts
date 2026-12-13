// Low-latency fragmented MP4 (ISO BMFF) Media Source Extensions decoder
// with dynamic avcC MIME detection, scrcpy-grade live-edge chasing (<80ms lag),
// bounded init/keyframe-preserving queue, and true decoded frame/first-visual reporting.

import {
  isLinuxWebKitGtk,
  type VideoDecoderHooks,
  type VideoFrameDecoder,
} from './webcodecs_decoder';

export const DEFAULT_MSE_MIME = 'video/mp4; codecs="avc1.42E01E"';
export const MAX_PENDING_SEGMENTS = 30;
export const LIVE_EDGE_MAX_LAG_SEC = 0.08;
export const LIVE_EDGE_TARGET_OFFSET_SEC = 0.015;
export const MAX_BUFFER_SPAN_SEC = 3.0;
export const KEEP_BUFFER_TAIL_SEC = 1.5;

interface MediaSourceConstructorLike {
  new (): MediaSource;
  isTypeSupported(mimeType: string): boolean;
}

interface VideoFrameCallbackMetadataLike {
  width?: number;
  height?: number;
  mediaTime?: number;
  presentedFrames?: number;
}

interface RvfcVideoMethods {
  requestVideoFrameCallback?: (
    callback: (now: number, metadata: VideoFrameCallbackMetadataLike) => void,
  ) => number;
  cancelVideoFrameCallback?: (handle: number) => void;
}

interface QueuedSegment {
  data: Uint8Array;
  isInit: boolean;
  isKeyframe: boolean;
  ptsUs: bigint;
}

const CONTAINER_BOX_CHILD_OFFSET: Readonly<Record<string, number>> = {
  moov: 0,
  trak: 0,
  mdia: 0,
  minf: 0,
  stbl: 0,
  stsd: 8, // FullBox (version+flags=4) + entry_count(4)
  avc1: 78, // VisualSampleEntry fixed fields
  avc3: 78,
};

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) >>> 0) +
    ((bytes[offset + 1]! << 16) >>> 0) +
    ((bytes[offset + 2]! << 8) >>> 0) +
    (bytes[offset + 3]! >>> 0)
  );
}

function readFourCC(bytes: Uint8Array, offset: number): string {
  return String.fromCharCode(
    bytes[offset]!,
    bytes[offset + 1]!,
    bytes[offset + 2]!,
    bytes[offset + 3]!,
  );
}

function hex2Upper(byte: number): string {
  return (byte & 0xff).toString(16).toUpperCase().padStart(2, '0');
}

export function isIsoBmffBox(payload: Uint8Array): boolean {
  if (payload.byteLength < 8) {
    return false;
  }
  const type = readFourCC(payload, 4);
  return type === 'ftyp' || type === 'moov' || type === 'moof' || type === 'styp';
}

export function isFtypInitSegment(payload: Uint8Array): boolean {
  if (payload.byteLength < 8) {
    return false;
  }
  return (
    payload[4] === 0x66 &&
    payload[5] === 0x74 &&
    payload[6] === 0x79 &&
    payload[7] === 0x70
  );
}

function parseAvcCAt(bytes: Uint8Array, payloadStart: number, boxEnd: number): string | null {
  if (payloadStart + 4 > boxEnd) {
    return null;
  }
  const version = bytes[payloadStart]!;
  const profile = bytes[payloadStart + 1]!;
  const compat = bytes[payloadStart + 2]!;
  const level = bytes[payloadStart + 3]!;
  if (version !== 1 || profile === 0 || level === 0) {
    return null;
  }
  return `avc1.${hex2Upper(profile)}${hex2Upper(compat)}${hex2Upper(level)}`;
}

function walkBoxesForAvcC(bytes: Uint8Array, start: number, end: number, depth: number): string | null {
  if (depth > 12) {
    return null;
  }
  let offset = start;
  while (offset + 8 <= end) {
    const rawSize = readU32BE(bytes, offset);
    const boxType = readFourCC(bytes, offset + 4);
    let headerSize = 8;
    let boxEnd: number;

    if (rawSize === 0) {
      boxEnd = end;
    } else if (rawSize === 1) {
      if (offset + 16 > end) {
        break;
      }
      const hi = readU32BE(bytes, offset + 8);
      const lo = readU32BE(bytes, offset + 12);
      const extSize = hi * 0x1_0000_0000 + lo;
      if (extSize < 16) {
        break;
      }
      headerSize = 16;
      boxEnd = Math.min(end, offset + extSize);
    } else if (rawSize < 8) {
      break;
    } else {
      boxEnd = Math.min(end, offset + rawSize);
    }

    const payloadStart = offset + headerSize;
    if (boxType === 'avcC') {
      const codec = parseAvcCAt(bytes, payloadStart, boxEnd);
      if (codec) {
        return codec;
      }
    } else if (boxType in CONTAINER_BOX_CHILD_OFFSET) {
      const childStart = payloadStart + CONTAINER_BOX_CHILD_OFFSET[boxType]!;
      if (childStart + 8 <= boxEnd) {
        const nested = walkBoxesForAvcC(bytes, childStart, boxEnd, depth + 1);
        if (nested) {
          return nested;
        }
      }
    }

    if (boxEnd <= offset) {
      break;
    }
    offset = boxEnd;
  }
  return null;
}

function scanSliceForAvcC(bytes: Uint8Array, start: number, end: number): string | null {
  // Fallback bounded scan inside moov when container headers have non-standard padding.
  for (let i = Math.max(start + 4, 4); i + 8 <= end; i += 1) {
    if (
      bytes[i] === 0x61 &&
      bytes[i + 1] === 0x76 &&
      bytes[i + 2] === 0x63 &&
      bytes[i + 3] === 0x43
    ) {
      const boxStart = i - 4;
      const boxSize = readU32BE(bytes, boxStart);
      if (boxSize >= 12 && boxStart + boxSize <= end) {
        const codec = parseAvcCAt(bytes, i + 4, boxStart + boxSize);
        if (codec) {
          return codec;
        }
      }
    }
  }
  return null;
}

/**
 * Inspects an ISO BMFF `ftyp+moov` (or `moov`) init segment and extracts the
 * exact AVC codec string (e.g. `avc1.42E01F` or `avc1.64002A`) from `avcC`.
 */
export function extractAvcCodecFromInitSegment(payload: Uint8Array): string | null {
  if (payload.byteLength < 16) {
    return null;
  }
  const structured = walkBoxesForAvcC(payload, 0, payload.byteLength, 0);
  if (structured) {
    return structured;
  }
  // Locate top-level moov slice for bounded fallback scan.
  let offset = 0;
  while (offset + 8 <= payload.byteLength) {
    const rawSize = readU32BE(payload, offset);
    const boxType = readFourCC(payload, offset + 4);
    const boxEnd =
      rawSize === 0
        ? payload.byteLength
        : rawSize >= 8
          ? Math.min(payload.byteLength, offset + rawSize)
          : offset;
    if (boxEnd <= offset) {
      break;
    }
    if (boxType === 'moov') {
      const scanned = scanSliceForAvcC(payload, offset + 8, boxEnd);
      if (scanned) {
        return scanned;
      }
    }
    offset = boxEnd;
  }
  return null;
}

export function normalizeMseMimeType(codecOrMime: string): string {
  const trimmed = codecOrMime.trim();
  if (!trimmed) {
    return DEFAULT_MSE_MIME;
  }
  if (/^video\//i.test(trimmed) && /codecs\s*=/i.test(trimmed)) {
    return trimmed;
  }
  const cleanCodec = trimmed.replace(/^["']|["']$/g, '');
  return `video/mp4; codecs="${cleanCodec}"`;
}

function getMediaSourceCtor(): MediaSourceConstructorLike | null {
  const g = globalThis as unknown as {
    MediaSource?: MediaSourceConstructorLike;
    ManagedMediaSource?: MediaSourceConstructorLike;
  };
  if (typeof g.MediaSource === 'function') {
    return g.MediaSource;
  }
  if (typeof g.ManagedMediaSource === 'function') {
    return g.ManagedMediaSource;
  }
  return null;
}

export function resolveSupportedMseMimeType(preferred: string): string {
  const normalized = normalizeMseMimeType(preferred);
  const ctor = getMediaSourceCtor();
  if (!ctor || typeof ctor.isTypeSupported !== 'function') {
    return normalized;
  }
  try {
    if (ctor.isTypeSupported(normalized)) {
      return normalized;
    }
    if (normalized !== DEFAULT_MSE_MIME && ctor.isTypeSupported(DEFAULT_MSE_MIME)) {
      return DEFAULT_MSE_MIME;
    }
  } catch {
    // Fall through to normalized MIME so start() reports clean error.
  }
  return normalized;
}

export function probeMseFmp4H264(mimeType = DEFAULT_MSE_MIME): boolean {
  // Linux WebKitGTK 2.54+ suffers from GStreamer/NVIDIA nvh264dec & avdec_h264 black-screen
  // bugs on live MSE <video>. Returning false routes Linux WebKitGTK cleanly to `mjpeg-delta`,
  // which uniodeckd feeds from the device's hardware H.264 stream via its 446fps host bridge.
  if (isLinuxWebKitGtk()) {
    return false;
  }
  const ctor = getMediaSourceCtor();
  if (!ctor || typeof ctor.isTypeSupported !== 'function') {
    return false;
  }
  const normalized = normalizeMseMimeType(mimeType);
  try {
    if (ctor.isTypeSupported(normalized)) {
      return true;
    }
    if (normalized !== DEFAULT_MSE_MIME) {
      return Boolean(ctor.isTypeSupported(DEFAULT_MSE_MIME));
    }
    return false;
  } catch {
    return false;
  }
}

export class Fmp4VideoDecoder implements VideoFrameDecoder {
  readonly name = 'fmp4' as const;

  private readonly video: HTMLVideoElement;
  private readonly canvas: HTMLCanvasElement;
  private mimeType: string;
  private readonly hooks: VideoDecoderHooks;
  private mediaSource: MediaSource | null = null;
  private sourceBuffer: SourceBuffer | null = null;
  private objectUrl: string | null = null;
  private queue: QueuedSegment[] = [];
  private hasAppended = false;
  private waitingForInit = false;
  private awaitingKeyframeAfterOverflow = false;
  private pendingAppendKind: 'none' | 'init' | 'media' = 'none';
  private lastAppendedPtsUs = 0n;
  private lastReportedPlaybackFrames = 0;
  private firstVisualFrameEmitted = false;
  private usingRvfc = false;
  private rvfcHandle: number | null = null;
  private rafHandle: number | null = null;
  private videoCleanupFns: Array<() => void> = [];
  private disposed = false;

  constructor(
    video: HTMLVideoElement,
    canvas: HTMLCanvasElement,
    options: { mimeType?: string } = {},
    hooks: VideoDecoderHooks = {},
  ) {
    this.video = video;
    this.canvas = canvas;
    this.mimeType = resolveSupportedMseMimeType(options.mimeType ?? DEFAULT_MSE_MIME);
    this.hooks = hooks;
  }

  get currentMimeType(): string {
    return this.mimeType;
  }

  get pendingQueueLength(): number {
    return this.queue.length;
  }

  setMimeType(mimeType: string): void {
    if (this.disposed) {
      return;
    }
    const resolved = resolveSupportedMseMimeType(mimeType);
    if (resolved === this.mimeType) {
      return;
    }
    this.mimeType = resolved;
    if (!this.mediaSource) {
      return;
    }
    if (!this.hasAppended) {
      // Changed before first append: keep any queued init segment and reopen MediaSource cleanly.
      this.queue = this.queue.filter((seg) => seg.isInit);
      this.start();
    } else {
      // Profile changed mid-stream: cleanly reset MediaSource and await fresh ftyp init segment.
      this.queue = [];
      this.hasAppended = false;
      this.waitingForInit = true;
      this.start();
    }
  }

  start(): void {
    if (this.disposed) {
      return;
    }
    const Ctor = getMediaSourceCtor();
    const resolvedMime = resolveSupportedMseMimeType(this.mimeType);
    this.mimeType = resolvedMime;
    if (!Ctor || !Ctor.isTypeSupported(this.mimeType)) {
      this.hooks.onError?.(new Error(`MSE codec unsupported: ${this.mimeType}`));
      return;
    }
    this.teardownMediaSource();
    this.hasAppended = false;
    this.pendingAppendKind = 'none';
    this.lastReportedPlaybackFrames = 0;

    try {
      const ms = new Ctor();
      this.mediaSource = ms;
      this.objectUrl = URL.createObjectURL(ms);
      this.video.muted = true;
      this.video.playsInline = true;
      this.video.autoplay = true;
      this.video.controls = false;
      this.video.src = this.objectUrl;
      this.attachVideoListeners(ms);

      ms.addEventListener('sourceopen', () => {
        if (this.disposed || this.mediaSource !== ms) {
          return;
        }
        try {
          const sb = ms.addSourceBuffer(this.mimeType);
          sb.mode = 'segments';
          this.sourceBuffer = sb;
          sb.addEventListener('updateend', () => {
            if (this.disposed || this.sourceBuffer !== sb) {
              return;
            }
            const completedKind = this.pendingAppendKind;
            this.pendingAppendKind = 'none';
            this.maybeEmitFirstVisualFrame(false);
            this.trimAndSeekLiveEdge();
            if (completedKind === 'media' && !this.usingRvfc) {
              this.reportFallbackRenderedFrames();
            }
            this.flushQueue();
          });
          sb.addEventListener('error', () => {
            if (this.disposed || this.sourceBuffer !== sb) {
              return;
            }
            this.pendingAppendKind = 'none';
            this.hooks.onError?.(new Error('MSE SourceBuffer append error'));
          });
          this.flushQueue();
        } catch (err) {
          this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
        }
      });
    } catch (err) {
      this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  decode(payload: Uint8Array, ptsUs: bigint, isKeyframe: boolean): void {
    if (this.disposed || payload.byteLength === 0) {
      return;
    }

    const isInit = isFtypInitSegment(payload);
    if (isInit) {
      this.waitingForInit = false;
      const detectedCodec = extractAvcCodecFromInitSegment(payload);
      if (detectedCodec) {
        const resolvedMime = resolveSupportedMseMimeType(normalizeMseMimeType(detectedCodec));
        if (resolvedMime !== this.mimeType) {
          this.mimeType = resolvedMime;
          this.queue = [];
          this.hasAppended = false;
          if (this.mediaSource) {
            this.start();
          }
        }
      }
    } else if (this.waitingForInit) {
      // Discard orphaned segments from previous profile until the fresh ftyp arrives.
      return;
    }

    if (!this.mediaSource) {
      this.start();
    }
    if (!this.mediaSource) {
      return;
    }

    const segment: QueuedSegment = {
      data: payload.slice(),
      isInit,
      isKeyframe: isKeyframe || isInit,
      ptsUs,
    };

    if (isInit) {
      // A brand-new ftyp supersedes older queued segments from an earlier init sequence.
      this.awaitingKeyframeAfterOverflow = false;
      this.queue = [segment];
    } else {
      this.enqueueBoundedMediaSegment(segment);
    }

    this.flushQueue();
  }

  clearCanvasToBlack(): void {
    this.firstVisualFrameEmitted = false;
    try {
      this.video.pause();
    } catch {
      // Ignore headless jsdom pause stub limitations.
    }
    const ctx = this.canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#000000';
      ctx.fillRect(0, 0, this.canvas.width || 1, this.canvas.height || 1);
    }
  }

  reset(): void {
    this.queue = [];
    this.firstVisualFrameEmitted = false;
    this.waitingForInit = false;
    this.awaitingKeyframeAfterOverflow = false;
    this.start();
  }

  dispose(): void {
    this.disposed = true;
    this.queue = [];
    this.firstVisualFrameEmitted = false;
    this.awaitingKeyframeAfterOverflow = false;
    this.teardownMediaSource();
  }

  private enqueueBoundedMediaSegment(segment: QueuedSegment): void {
    if (segment.isKeyframe) {
      this.awaitingKeyframeAfterOverflow = false;
      if (this.queue.length >= MAX_PENDING_SEGMENTS) {
        // Fresh keyframe on full queue: drop all older GOP fragments while preserving ftyp init.
        this.queue = this.queue.filter((seg) => seg.isInit);
        if (this.queue.length >= MAX_PENDING_SEGMENTS) {
          this.queue = this.queue.slice(-(MAX_PENDING_SEGMENTS - 1));
        }
      }
      this.queue.push(segment);
      return;
    }

    if (this.awaitingKeyframeAfterOverflow) {
      // Never punch a mid-GOP timestamp hole in MSE `segments` mode; wait for next keyframe.
      return;
    }

    if (this.queue.length >= MAX_PENDING_SEGMENTS) {
      // Check if an older complete GOP precedes a newer queued keyframe; if so, drop that older GOP.
      const firstNonInitIdx = this.queue.findIndex((seg) => !seg.isInit);
      let latestKeyIdx = -1;
      for (let i = this.queue.length - 1; i >= 0; i -= 1) {
        const seg = this.queue[i]!;
        if (!seg.isInit && seg.isKeyframe) {
          latestKeyIdx = i;
          break;
        }
      }
      if (firstNonInitIdx !== -1 && latestKeyIdx > firstNonInitIdx) {
        this.queue.splice(firstNonInitIdx, latestKeyIdx - firstNonInitIdx);
      }
    }

    if (this.queue.length >= MAX_PENDING_SEGMENTS) {
      // Queue holds a single active GOP that is full; drop tail deltas cleanly until next keyframe
      // rather than removing middle P-frames (which causes TrackBuffer unbuffered gaps).
      this.awaitingKeyframeAfterOverflow = true;
      return;
    }

    this.queue.push(segment);
  }

  private flushQueue(): void {
    if (this.disposed || !this.sourceBuffer || this.sourceBuffer.updating || this.queue.length === 0) {
      return;
    }
    const next = this.queue.shift();
    if (!next) {
      return;
    }
    try {
      const buf = next.data.buffer.slice(
        next.data.byteOffset,
        next.data.byteOffset + next.data.byteLength,
      ) as ArrayBuffer;
      this.pendingAppendKind = next.isInit ? 'init' : 'media';
      this.lastAppendedPtsUs = next.ptsUs;
      this.sourceBuffer.appendBuffer(buf);
      this.hasAppended = true;
      const playPromise = this.video.play?.();
      if (playPromise && typeof playPromise.catch === 'function') {
        void playPromise.catch(() => {
          // Autoplay may be suppressed before user interaction.
        });
      }
    } catch (err) {
      this.pendingAppendKind = 'none';
      if (
        err &&
        typeof err === 'object' &&
        'name' in err &&
        (err as { name?: unknown }).name === 'QuotaExceededError' &&
        this.tryEmergencyTrim()
      ) {
        // Re-enqueue at head so flushQueue retries once emergency trim finishes.
        this.queue.unshift(next);
        return;
      }
      this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private tryEmergencyTrim(): boolean {
    const sb = this.sourceBuffer;
    if (!sb || sb.updating) {
      return false;
    }
    try {
      const buffered = sb.buffered;
      if (buffered.length === 0) {
        return false;
      }
      const start = buffered.start(0);
      const end = buffered.end(buffered.length - 1);
      const removeEnd = Math.max(start, end - 0.5);
      if (removeEnd > start) {
        sb.remove(start, removeEnd);
        return true;
      }
    } catch {
      // Ignore transient SourceBuffer errors.
    }
    return false;
  }

  private getBufferedRanges(): TimeRanges | null {
    try {
      const sbRanges = this.sourceBuffer?.buffered;
      if (sbRanges && sbRanges.length > 0) {
        return sbRanges;
      }
    } catch {
      // SourceBuffer may be detached mid-teardown.
    }
    try {
      const vidRanges = this.video.buffered;
      if (vidRanges && vidRanges.length > 0) {
        return vidRanges;
      }
    } catch {
      // Ignore buffered getter errors.
    }
    return null;
  }

  private seekToLiveEdge(): void {
    try {
      const buffered = this.getBufferedRanges();
      if (!buffered || buffered.length === 0) {
        return;
      }
      const latestRangeIdx = buffered.length - 1;
      const end = buffered.end(latestRangeIdx);
      const start = buffered.start(latestRangeIdx);
      if (!Number.isFinite(end) || !Number.isFinite(start)) {
        return;
      }
      if (this.video.currentTime < start || end - this.video.currentTime > LIVE_EDGE_MAX_LAG_SEC) {
        this.video.currentTime = Math.max(start, end - LIVE_EDGE_TARGET_OFFSET_SEC);
      }
    } catch {
      // Ignore transient seek errors while SourceBuffer updates.
    }
  }

  private trimAndSeekLiveEdge(): void {
    this.seekToLiveEdge();
    const sb = this.sourceBuffer;
    if (!sb || sb.updating) {
      return;
    }
    try {
      const buffered = sb.buffered;
      if (buffered.length === 0) {
        return;
      }
      const end = buffered.end(buffered.length - 1);
      const start = buffered.start(0);
      if (end - start > MAX_BUFFER_SPAN_SEC && !sb.updating) {
        const removeEnd = Math.max(start, end - KEEP_BUFFER_TAIL_SEC);
        if (removeEnd > start) {
          sb.remove(start, removeEnd);
        }
      }
    } catch {
      // Ignore transient SourceBuffer range states.
    }
  }

  private attachVideoListeners(ms: MediaSource): void {
    const onVisualCheck = () => {
      if (this.disposed || this.mediaSource !== ms) {
        return;
      }
      this.maybeEmitFirstVisualFrame(false);
    };

    const onTimeUpdate = () => {
      if (this.disposed || this.mediaSource !== ms) {
        return;
      }
      this.maybeEmitFirstVisualFrame(false);
      this.seekToLiveEdge();
      if (!this.usingRvfc) {
        this.reportPlaybackQualityDeltaOnly();
      }
    };

    this.video.addEventListener('loadeddata', onVisualCheck);
    this.video.addEventListener('playing', onVisualCheck);
    this.video.addEventListener('resize', onVisualCheck);
    this.video.addEventListener('timeupdate', onTimeUpdate);
    this.videoCleanupFns.push(() => {
      this.video.removeEventListener('loadeddata', onVisualCheck);
      this.video.removeEventListener('playing', onVisualCheck);
      this.video.removeEventListener('resize', onVisualCheck);
      this.video.removeEventListener('timeupdate', onTimeUpdate);
    });

    // Primary true-FPS path: HTMLVideoElement.requestVideoFrameCallback when available.
    const rvfcVideo = this.video as unknown as RvfcVideoMethods;
    if (typeof rvfcVideo.requestVideoFrameCallback === 'function') {
      this.usingRvfc = true;
      const scheduleRvfc = () => {
        if (this.disposed || this.mediaSource !== ms || !rvfcVideo.requestVideoFrameCallback) {
          return;
        }
        this.rvfcHandle = rvfcVideo.requestVideoFrameCallback((_now, metadata) => {
          this.rvfcHandle = null;
          if (this.disposed || this.mediaSource !== ms) {
            return;
          }
          const w = metadata?.width || this.video.videoWidth || this.canvas.width || 0;
          const h = metadata?.height || this.video.videoHeight || this.canvas.height || 0;
          const ptsUs =
            typeof metadata?.mediaTime === 'number' && Number.isFinite(metadata.mediaTime)
              ? BigInt(Math.max(0, Math.round(metadata.mediaTime * 1_000_000)))
              : this.lastAppendedPtsUs;
          if (w > 0 && h > 0) {
            this.maybeEmitFirstVisualFrame(true);
            this.hooks.onFrameRendered?.(w, h, ptsUs);
          }
          this.seekToLiveEdge();
          scheduleRvfc();
        });
      };
      scheduleRvfc();
    } else {
      this.usingRvfc = false;
    }

    // Continuous rAF live-edge chase while playing so WebKitGTK/GStreamer never accumulates drift.
    if (typeof globalThis.requestAnimationFrame === 'function') {
      const tickRaf = () => {
        this.rafHandle = null;
        if (this.disposed || this.mediaSource !== ms) {
          return;
        }
        if (!this.video.paused) {
          this.seekToLiveEdge();
        }
        this.rafHandle = globalThis.requestAnimationFrame(tickRaf);
      };
      this.rafHandle = globalThis.requestAnimationFrame(tickRaf);
    }
  }

  private maybeEmitFirstVisualFrame(force: boolean): void {
    if (this.firstVisualFrameEmitted || this.disposed) {
      return;
    }
    const ready = this.video.readyState >= 2 && this.video.videoWidth > 0;
    if (force || ready) {
      this.firstVisualFrameEmitted = true;
      this.hooks.onFirstVisualFrame?.();
    }
  }

  private reportPlaybackQualityDeltaOnly(): void {
    if (typeof this.video.getVideoPlaybackQuality !== 'function') {
      return;
    }
    try {
      const quality = this.video.getVideoPlaybackQuality();
      const total = quality?.totalVideoFrames;
      if (typeof total !== 'number' || total <= this.lastReportedPlaybackFrames) {
        return;
      }
      const delta = Math.min(total - this.lastReportedPlaybackFrames, 8);
      this.lastReportedPlaybackFrames = total;
      const w = this.video.videoWidth || this.canvas.width || 1080;
      const h = this.video.videoHeight || this.canvas.height || 2400;
      for (let i = 0; i < delta; i += 1) {
        this.hooks.onFrameRendered?.(w, h, this.lastAppendedPtsUs);
      }
    } catch {
      // Ignore playback quality stub errors.
    }
  }

  private reportFallbackRenderedFrames(): void {
    const w = this.video.videoWidth || this.canvas.width || 1080;
    const h = this.video.videoHeight || this.canvas.height || 2400;
    if (typeof this.video.getVideoPlaybackQuality === 'function') {
      try {
        const quality = this.video.getVideoPlaybackQuality();
        const total = quality?.totalVideoFrames;
        if (typeof total === 'number') {
          if (total > this.lastReportedPlaybackFrames) {
            const delta = Math.min(total - this.lastReportedPlaybackFrames, 8);
            this.lastReportedPlaybackFrames = total;
            for (let i = 0; i < delta; i += 1) {
              this.hooks.onFrameRendered?.(w, h, this.lastAppendedPtsUs);
            }
          }
          // Never fabricate FPS from appendBuffer `updateend` when totalVideoFrames == 0.
          return;
        }
      } catch {
        // Fall through to headless/jsdom fallback.
      }
    }
    // Headless / jsdom fallback (no rVFC and no getVideoPlaybackQuality).
    this.hooks.onFrameRendered?.(w, h, this.lastAppendedPtsUs);
  }

  private teardownMediaSource(): void {
    if (this.rafHandle !== null && typeof globalThis.cancelAnimationFrame === 'function') {
      globalThis.cancelAnimationFrame(this.rafHandle);
      this.rafHandle = null;
    }
    const rvfcVideo = this.video as unknown as RvfcVideoMethods;
    if (this.rvfcHandle !== null && typeof rvfcVideo.cancelVideoFrameCallback === 'function') {
      try {
        rvfcVideo.cancelVideoFrameCallback(this.rvfcHandle);
      } catch {
        // Ignore cancelVideoFrameCallback teardown errors.
      }
      this.rvfcHandle = null;
    }
    for (const cleanup of this.videoCleanupFns) {
      cleanup();
    }
    this.videoCleanupFns = [];
    this.usingRvfc = false;
    this.sourceBuffer = null;
    this.mediaSource = null;
    if (this.objectUrl) {
      try {
        URL.revokeObjectURL(this.objectUrl);
      } catch {
        // Ignore URL cleanup errors.
      }
      this.objectUrl = null;
    }
    if (this.video.hasAttribute('src')) {
      this.video.removeAttribute('src');
    }
  }
}
