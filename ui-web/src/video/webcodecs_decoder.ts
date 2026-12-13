// WebCodecs raw Annex-B H.264 hardware-preferred decoder.

export interface VideoFrameLike {
  readonly displayWidth?: number;
  readonly displayHeight?: number;
  readonly codedWidth?: number;
  readonly codedHeight?: number;
  readonly timestamp?: number;
  close(): void;
}

export interface WebCodecsDecoderConfig {
  codec: string;
  hardwareAcceleration?: 'no-preference' | 'prefer-hardware' | 'prefer-software';
  optimizeForLatency?: boolean;
}

export interface WebCodecsSupportResult {
  supported?: boolean;
}

export interface WebCodecsVideoDecoderLike {
  readonly state: string;
  configure(config: WebCodecsDecoderConfig): void;
  decode(chunk: unknown): void;
  flush(): Promise<void>;
  reset(): void;
  close(): void;
}

export interface WebCodecsVideoDecoderConstructor {
  new (init: {
    output: (frame: VideoFrameLike) => void;
    error: (err: unknown) => void;
  }): WebCodecsVideoDecoderLike;
  isConfigSupported(config: WebCodecsDecoderConfig): Promise<WebCodecsSupportResult>;
}

export interface EncodedVideoChunkConstructor {
  new (init: {
    type: 'key' | 'delta';
    timestamp: number;
    data: BufferSource;
  }): unknown;
}

export interface WebCodecsProbeResult {
  supported: boolean;
  hardwarePreferred: boolean;
  codec: string;
}

export interface VideoDecoderHooks {
  onFrameRendered?: (width: number, height: number, ptsUs: bigint) => void;
  onFrameTiming?: (decodeRenderMs: number) => void;
  onFirstVisualFrame?: () => void;
  onFrameDropped?: (delta: number, total: number) => void;
  onError?: (err: Error) => void;
}

export interface VideoFrameDecoder {
  readonly name: 'webcodecs' | 'fmp4' | 'webgl-yuv' | 'mjpeg';
  start(): void;
  decode(payload: Uint8Array, ptsUs: bigint, isKeyframe: boolean): void;
  clearCanvasToBlack(): void;
  reset(): void;
  dispose(): void;
}

function getWebCodecsCtor(): WebCodecsVideoDecoderConstructor | null {
  const g = globalThis as unknown as {
    VideoDecoder?: WebCodecsVideoDecoderConstructor;
  };
  return typeof g.VideoDecoder === 'function' ? g.VideoDecoder : null;
}

function getEncodedChunkCtor(): EncodedVideoChunkConstructor | null {
  const g = globalThis as unknown as {
    EncodedVideoChunk?: EncodedVideoChunkConstructor;
  };
  return typeof g.EncodedVideoChunk === 'function' ? g.EncodedVideoChunk : null;
}

function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise<T>((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(fallback);
      }
    }, ms);
    promise.then(
      (val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      },
      () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(fallback);
        }
      },
    );
  });
}

/**
 * WebKitGTK 4.1 on Linux triggers an upstream GStreamer GL assertion (`SIGABRT` in
 * `WebCore::setGstElementGLContext`) when `VideoDecoder.isConfigSupported()` is called
 * in headless/Wayland/no-DMABUF WebViews. Detect Linux WebKitGTK (excluding Chromium,
 * Electron, and jsdom) so desktop WebViews safely fall back to MSE fMP4 / MJPEG instead
 * of aborting the WebKitWebProcess.
 */
export function isLinuxWebKitGtk(userAgent?: string): boolean {
  const ua =
    userAgent ??
    (typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string'
      ? navigator.userAgent
      : '');
  return (
    /Linux/i.test(ua) &&
    /AppleWebKit/i.test(ua) &&
    !/Chrome\/|Chromium\/|CriOS\/|Edg\/|Electron\/|jsdom\//i.test(ua)
  );
}

export async function probeWebCodecsH264(codec = 'avc1.42E01E'): Promise<WebCodecsProbeResult> {
  if (isLinuxWebKitGtk()) {
    return { supported: false, hardwarePreferred: false, codec };
  }
  const ctor = getWebCodecsCtor();
  if (!ctor || typeof ctor.isConfigSupported !== 'function') {
    return { supported: false, hardwarePreferred: false, codec };
  }
  try {
    const hw = await withTimeout(
      ctor.isConfigSupported({
        codec,
        hardwareAcceleration: 'prefer-hardware',
      }),
      600,
      { supported: false },
    );
    if (hw?.supported) {
      return { supported: true, hardwarePreferred: true, codec };
    }
    const fallback = await withTimeout(
      ctor.isConfigSupported({
        codec,
        hardwareAcceleration: 'no-preference',
      }),
      600,
      { supported: false },
    );
    return {
      supported: Boolean(fallback?.supported),
      hardwarePreferred: false,
      codec,
    };
  } catch {
    return { supported: false, hardwarePreferred: false, codec };
  }
}

export class WebCodecsVideoDecoder implements VideoFrameDecoder {
  readonly name = 'webcodecs' as const;

  private readonly canvas: HTMLCanvasElement;
  private codec: string;
  private readonly hardwarePreferred: boolean;
  private readonly hooks: VideoDecoderHooks;
  private decoder: WebCodecsVideoDecoderLike | null = null;
  private waitingForKeyframe = true;
  private firstVisualFrameEmitted = false;
  private disposed = false;

  constructor(
    canvas: HTMLCanvasElement,
    options: { codec?: string; hardwarePreferred?: boolean } = {},
    hooks: VideoDecoderHooks = {},
  ) {
    this.canvas = canvas;
    this.codec = options.codec ?? 'avc1.42E01E';
    this.hardwarePreferred = options.hardwarePreferred ?? true;
    this.hooks = hooks;
  }

  start(): void {
    if (this.disposed) {
      return;
    }
    const VideoDecoderCtor = getWebCodecsCtor();
    if (!VideoDecoderCtor) {
      this.hooks.onError?.(new Error('WebCodecs VideoDecoder API is unavailable'));
      return;
    }
    this.closeDecoder();
    try {
      this.decoder = new VideoDecoderCtor({
        output: (frame: VideoFrameLike) => {
          this.renderFrame(frame);
        },
        error: (err: unknown) => {
          const wrapped = err instanceof Error ? err : new Error(String(err));
          this.hooks.onError?.(wrapped);
        },
      });
      this.decoder.configure({
        codec: this.codec,
        optimizeForLatency: true,
        hardwareAcceleration: this.hardwarePreferred ? 'prefer-hardware' : 'no-preference',
      });
      this.waitingForKeyframe = true;
    } catch (err) {
      this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  decode(payload: Uint8Array, ptsUs: bigint, isKeyframe: boolean): void {
    if (this.disposed || payload.byteLength === 0) {
      return;
    }
    if (!this.decoder || this.decoder.state === 'closed') {
      this.start();
    }
    if (!this.decoder || this.decoder.state !== 'configured') {
      return;
    }
    if (this.waitingForKeyframe && !isKeyframe) {
      return;
    }
    const ChunkCtor = getEncodedChunkCtor();
    if (!ChunkCtor) {
      this.hooks.onError?.(new Error('EncodedVideoChunk constructor is unavailable'));
      return;
    }
    try {
      this.waitingForKeyframe = false;
      const chunkData = payload.slice().buffer;
      const chunk = new ChunkCtor({
        type: isKeyframe ? 'key' : 'delta',
        timestamp: Number(ptsUs),
        data: chunkData,
      });
      this.decoder.decode(chunk);
    } catch (err) {
      this.waitingForKeyframe = true;
      this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  clearCanvasToBlack(): void {
    const ctx = this.canvas.getContext('2d');
    if (!ctx) {
      return;
    }
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, this.canvas.width || 1, this.canvas.height || 1);
  }

  setCodec(codec: string): void {
    const trimmed = codec.trim();
    if (!trimmed || trimmed === this.codec) {
      return;
    }
    this.codec = trimmed;
    if (this.decoder && !this.disposed) {
      this.reset();
    }
  }

  reset(): void {
    this.waitingForKeyframe = true;
    this.firstVisualFrameEmitted = false;
    if (this.decoder && this.decoder.state !== 'closed') {
      try {
        this.decoder.reset();
        this.decoder.configure({
          codec: this.codec,
          optimizeForLatency: true,
          hardwareAcceleration: this.hardwarePreferred ? 'prefer-hardware' : 'no-preference',
        });
      } catch {
        this.start();
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    this.closeDecoder();
  }

  private renderFrame(frame: VideoFrameLike): void {
    try {
      if (this.disposed) {
        return;
      }
      const w = frame.displayWidth ?? frame.codedWidth ?? this.canvas.width;
      const h = frame.displayHeight ?? frame.codedHeight ?? this.canvas.height;
      if (w > 0 && h > 0 && (this.canvas.width !== w || this.canvas.height !== h)) {
        this.canvas.width = w;
        this.canvas.height = h;
      }
      const ctx = this.canvas.getContext('2d');
      if (ctx) {
        ctx.drawImage(frame as unknown as CanvasImageSource, 0, 0, this.canvas.width, this.canvas.height);
      }
      if (!this.firstVisualFrameEmitted && w > 0 && h > 0) {
        this.firstVisualFrameEmitted = true;
        this.hooks.onFirstVisualFrame?.();
      }
      this.hooks.onFrameRendered?.(
        w,
        h,
        BigInt(Math.max(0, Math.trunc(frame.timestamp ?? 0))),
      );
    } finally {
      frame.close();
    }
  }

  private closeDecoder(): void {
    if (this.decoder) {
      try {
        if (this.decoder.state !== 'closed') {
          this.decoder.close();
        }
      } catch {
        // Ignore teardown errors.
      }
      this.decoder = null;
    }
  }
}
