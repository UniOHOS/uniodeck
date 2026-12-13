// Universal image-frame (JPEG/PNG) fallback decoder (Tier 2A and adaptive fallback path).

import type { VideoDecoderHooks, VideoFrameDecoder } from './webcodecs_decoder';

export type SniffedImageMime = 'image/png' | 'image/jpeg';

export function sniffImageMimeType(payload: Uint8Array): SniffedImageMime | null {
  if (
    payload.byteLength >= 4 &&
    payload[0] === 0x89 &&
    payload[1] === 0x50 &&
    payload[2] === 0x4e &&
    payload[3] === 0x47
  ) {
    return 'image/png';
  }
  if (payload.byteLength >= 2 && payload[0] === 0xff && payload[1] === 0xd8) {
    return 'image/jpeg';
  }
  return null;
}

export class MjpegVideoDecoder implements VideoFrameDecoder {
  readonly name = 'mjpeg' as const;

  private readonly canvas: HTMLCanvasElement;
  private readonly hooks: VideoDecoderHooks;
  private decoding = false;
  private pendingQueue: Array<{ payload: Uint8Array; ptsUs: bigint }> = [];
  private lastEnqueuedPtsUs: bigint | null = null;
  private droppedFrames = 0;
  private disposed = false;

  constructor(canvas: HTMLCanvasElement, hooks: VideoDecoderHooks = {}) {
    this.canvas = canvas;
    this.hooks = hooks;
  }

  start(): void {
    // Ready immediately with zero external pipeline initialization.
  }

  decode(payload: Uint8Array, ptsUs: bigint, _isKeyframe: boolean): void {
    if (this.disposed || payload.byteLength === 0) {
      return;
    }
    if (this.decoding) {
      const ptsDeltaUs =
        this.lastEnqueuedPtsUs !== null && ptsUs >= this.lastEnqueuedPtsUs
          ? ptsUs - this.lastEnqueuedPtsUs
          : 0n;
      const maxPending = ptsDeltaUs >= 18_000n ? 2 : 1;
      while (this.pendingQueue.length >= maxPending) {
        this.pendingQueue.shift();
        this.droppedFrames += 1;
        this.hooks.onFrameDropped?.(1, this.droppedFrames);
      }
      this.lastEnqueuedPtsUs = ptsUs;
      this.pendingQueue.push({ payload: payload.slice(), ptsUs });
      return;
    }
    this.lastEnqueuedPtsUs = ptsUs;
    void this.decodeSingle(payload.slice(), ptsUs);
  }

  clearCanvasToBlack(): void {
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
    const ctx = this.canvas.getContext('2d');
    if (!ctx) {
      return;
    }
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, this.canvas.width || 1, this.canvas.height || 1);
  }

  reset(): void {
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
    this.droppedFrames = 0;
  }

  dispose(): void {
    this.disposed = true;
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
  }

  private async decodeSingle(payload: Uint8Array, ptsUs: bigint): Promise<void> {
    this.decoding = true;
    const startMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      const copy = new Uint8Array(payload.byteLength);
      copy.set(payload);
      const mimeType = sniffImageMimeType(copy) ?? 'image/jpeg';
      const blob = new Blob([copy.buffer], { type: mimeType });
      if (typeof globalThis.createImageBitmap === 'function') {
        const bitmap = await globalThis.createImageBitmap(blob);
        try {
          if (!this.disposed) {
            const elapsedMs = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startMs;
            this.paintBitmap(bitmap.width, bitmap.height, bitmap, ptsUs, elapsedMs);
          }
        } finally {
          bitmap.close();
        }
      } else {
        await this.decodeWithImageElement(blob, mimeType, ptsUs, startMs);
      }
    } catch (err) {
      if (!this.disposed) {
        this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      this.decoding = false;
      const next = this.pendingQueue.shift();
      if (next && !this.disposed) {
        void this.decodeSingle(next.payload, next.ptsUs);
      }
    }
  }

  private decodeWithImageElement(
    blob: Blob,
    mimeType: SniffedImageMime,
    ptsUs: bigint,
    startMs: number,
  ): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      if (typeof URL.createObjectURL !== 'function') {
        resolve();
        return;
      }
      const url = URL.createObjectURL(blob);
      const img = new Image();
      img.onload = () => {
        try {
          if (!this.disposed) {
            const elapsedMs = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startMs;
            this.paintBitmap(img.naturalWidth || img.width, img.naturalHeight || img.height, img, ptsUs, elapsedMs);
          }
          resolve();
        } finally {
          URL.revokeObjectURL(url);
        }
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error(`Failed to decode ${mimeType} frame`));
      };
      img.src = url;
    });
  }

  private paintBitmap(
    width: number,
    height: number,
    source: CanvasImageSource,
    ptsUs: bigint,
    decodeRenderMs?: number,
  ): void {
    if (width > 0 && height > 0 && (this.canvas.width !== width || this.canvas.height !== height)) {
      this.canvas.width = width;
      this.canvas.height = height;
    }
    const ctx = this.canvas.getContext('2d');
    if (ctx) {
      ctx.drawImage(source, 0, 0, this.canvas.width, this.canvas.height);
    }
    const cleanDecodeMs =
      decodeRenderMs !== undefined && Number.isFinite(decodeRenderMs) && decodeRenderMs >= 0
        ? Math.round(decodeRenderMs * 100) / 100
        : undefined;
    this.hooks.onFrameRendered?.(width, height, ptsUs);
    if (cleanDecodeMs !== undefined) {
      this.hooks.onFrameTiming?.(cleanDecodeMs);
    }
  }
}
