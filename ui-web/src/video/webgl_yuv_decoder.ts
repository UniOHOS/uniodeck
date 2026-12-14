// Zero-JPEG-Tax WebGL2 / WebGL1 planar YUV420P (YU12) GPU shader renderer.
// Drops superseded frames before paint with zero Blob / createImageBitmap overhead.

import type { VideoDecoderHooks, VideoFrameDecoder } from './webcodecs_decoder';

export const YUV420P_HEADER_LEN = 12;
export const YUV420P_FLAG_BT709 = 0x01;
export const YUV420P_FLAG_FULL_RANGE = 0x02;

export interface Yuv420pHeader {
  width: number;
  height: number;
  strideY: number;
  strideUV: number;
  uvWidth: number;
  uvHeight: number;
  flags: number;
  bt709: boolean;
  fullRange: boolean;
  yOffset: number;
  yLength: number;
  uOffset: number;
  uLength: number;
  vOffset: number;
  vLength: number;
  expectedBytes: number;
}

const VERTEX_SHADER_SRC = `
attribute vec2 aPos;
attribute vec2 aTexCoord;
varying vec2 vTexCoord;
void main() {
  gl_Position = vec4(aPos, 0.0, 1.0);
  vTexCoord = aTexCoord;
}
`;

const FRAGMENT_SHADER_SRC = `
precision mediump float;
varying vec2 vTexCoord;
uniform sampler2D uTexY;
uniform sampler2D uTexU;
uniform sampler2D uTexV;
uniform float uBt709;
uniform float uFullRange;
uniform float uCropX;

void main() {
  vec2 uv = vec2(vTexCoord.x * uCropX, vTexCoord.y);
  float yRaw = texture2D(uTexY, uv).r;
  float uRaw = texture2D(uTexU, uv).r;
  float vRaw = texture2D(uTexV, uv).r;

  float y;
  float u;
  float v;
  if (uFullRange > 0.5) {
    y = yRaw;
    u = uRaw - (128.0 / 255.0);
    v = vRaw - (128.0 / 255.0);
  } else {
    y = (yRaw - (16.0 / 255.0)) * (255.0 / 219.0);
    u = (uRaw - (128.0 / 255.0)) * (255.0 / 224.0);
    v = (vRaw - (128.0 / 255.0)) * (255.0 / 224.0);
  }

  vec3 rgb;
  if (uBt709 > 0.5) {
    rgb.r = y + 1.5748 * v;
    rgb.g = y - 0.187324 * u - 0.468124 * v;
    rgb.b = y + 1.8556 * u;
  } else {
    rgb.r = y + 1.402 * v;
    rgb.g = y - 0.344136 * u - 0.714136 * v;
    rgb.b = y + 1.772 * u;
  }

  gl_FragColor = vec4(clamp(rgb, 0.0, 1.0), 1.0);
}
`;

export function isYuv420pFrame(payload: Uint8Array): boolean {
  return (
    payload.byteLength >= YUV420P_HEADER_LEN &&
    payload[0] === 0x59 &&
    payload[1] === 0x55 &&
    payload[2] === 0x31 &&
    payload[3] === 0x32
  );
}

export function parseYuv420pHeader(payload: Uint8Array): Yuv420pHeader | null {
  if (!isYuv420pFrame(payload)) {
    return null;
  }
  const view = new DataView(payload.buffer, payload.byteOffset, YUV420P_HEADER_LEN);
  const width = view.getUint16(4, true);
  const height = view.getUint16(6, true);
  const rawStrideY = view.getUint16(8, true);
  const flags = view.getUint16(10, true);

  if (width < 2 || height < 2 || (width & 1) !== 0 || (height & 1) !== 0) {
    return null;
  }

  const strideY = rawStrideY === 0 ? width : rawStrideY;
  if (strideY < width || (strideY & 1) !== 0) {
    return null;
  }

  const uvWidth = width >>> 1;
  const uvHeight = height >>> 1;
  const strideUV = strideY >>> 1;
  const yOffset = YUV420P_HEADER_LEN;
  const yLength = strideY * height;
  const uOffset = yOffset + yLength;
  const uLength = strideUV * uvHeight;
  const vOffset = uOffset + uLength;
  const vLength = uLength;
  const expectedBytes = vOffset + vLength;

  return {
    width,
    height,
    strideY,
    strideUV,
    uvWidth,
    uvHeight,
    flags,
    bt709: (flags & YUV420P_FLAG_BT709) !== 0,
    fullRange: (flags & YUV420P_FLAG_FULL_RANGE) !== 0,
    yOffset,
    yLength,
    uOffset,
    uLength,
    vOffset,
    vLength,
    expectedBytes,
  };
}

type GlContext = WebGL2RenderingContext | WebGLRenderingContext;

function isWebGl2Context(gl: GlContext): gl is WebGL2RenderingContext {
  const candidate = gl as Partial<WebGL2RenderingContext>;
  return typeof candidate.R8 === 'number' && typeof candidate.RED === 'number';
}

function isUsableWebGlContext(ctx: unknown): ctx is GlContext {
  if (!ctx || typeof ctx !== 'object') {
    return false;
  }
  const gl = ctx as Partial<GlContext>;
  return (
    typeof gl.createShader === 'function' &&
    typeof gl.createProgram === 'function' &&
    typeof gl.createTexture === 'function' &&
    typeof gl.texImage2D === 'function' &&
    typeof gl.drawArrays === 'function'
  );
}

export function probeWebGlYuv420p(): boolean {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
    return false;
  }
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 2;
    canvas.height = 2;
    const rawGl =
      canvas.getContext('webgl2', { antialias: false, depth: false, stencil: false }) ??
      canvas.getContext('webgl', { antialias: false, depth: false, stencil: false });
    if (!isUsableWebGlContext(rawGl)) {
      return false;
    }
    try {
      const loseExt =
        typeof rawGl.getExtension === 'function'
          ? (rawGl.getExtension('WEBGL_lose_context') as { loseContext?: () => void } | null)
          : null;
      loseExt?.loseContext?.();
    } catch {
      // Ignore cleanup errors on probe context.
    }
    return true;
  } catch {
    return false;
  }
}

interface PendingYuvFrame {
  payload: Uint8Array;
  header: Yuv420pHeader;
  ptsUs: bigint;
}

export type WebGlHighFpsScheduleMode = 'auto' | 'fast' | 'raf';

export interface WebGlYuvDecoderOptions {
  highFpsScheduling?: WebGlHighFpsScheduleMode;
  minFastIntervalMs?: number;
}

const DEFAULT_MIN_FAST_INTERVAL_MS = 4;

export class WebGlYuvVideoDecoder implements VideoFrameDecoder {
  readonly name = 'webgl-yuv' as const;

  private readonly canvas: HTMLCanvasElement;
  private readonly hooks: VideoDecoderHooks;
  private readonly scheduleMode: WebGlHighFpsScheduleMode;
  private readonly minFastIntervalMs: number;
  private readonly onContextLostListener: (event: Event) => void;

  private gl: GlContext | null = null;
  private isWebGl2 = false;
  private program: WebGLProgram | null = null;
  private vertexShader: WebGLShader | null = null;
  private fragmentShader: WebGLShader | null = null;
  private quadBuffer: WebGLBuffer | null = null;
  private texY: WebGLTexture | null = null;
  private texU: WebGLTexture | null = null;
  private texV: WebGLTexture | null = null;
  private locPos = -1;
  private locTexCoord = -1;
  private locBt709: WebGLUniformLocation | null = null;
  private locFullRange: WebGLUniformLocation | null = null;
  private locCropX: WebGLUniformLocation | null = null;

  private allocatedStrideY = 0;
  private allocatedHeight = 0;
  private pendingQueue: PendingYuvFrame[] = [];
  private lastEnqueuedPtsUs: bigint | null = null;
  private rafHandle: number | null = null;
  private fastChannel: MessageChannel | null = null;
  private fastMessagePending = false;
  private fastMessageEpoch = 0;
  private fastDelayTimer: ReturnType<typeof setTimeout> | null = null;
  private scheduleEpoch = 0;
  private droppedFrames = 0;
  private renderedFrames = 0;
  private lastArrivalAtMs = 0;
  private ewmaArrivalMs: number | null = null;
  private lastRafRenderAtMs = 0;
  private ewmaRafMs: number | null = null;
  private lastRenderEndAtMs = 0;
  private useFastSchedule = false;
  private disposed = false;

  constructor(
    canvas: HTMLCanvasElement,
    hooks: VideoDecoderHooks = {},
    options: WebGlYuvDecoderOptions = {},
  ) {
    this.canvas = canvas;
    this.hooks = hooks;
    this.scheduleMode = options.highFpsScheduling ?? 'auto';
    this.minFastIntervalMs = Math.max(0, options.minFastIntervalMs ?? DEFAULT_MIN_FAST_INTERVAL_MS);
    this.useFastSchedule = this.scheduleMode === 'fast';
    this.onContextLostListener = (event: Event) => {
      event.preventDefault();
      this.pendingQueue = [];
      this.lastEnqueuedPtsUs = null;
      this.cancelPendingSchedule();
      this.gl = null;
      if (!this.disposed) {
        this.hooks.onError?.(new Error('WebGL context lost'));
      }
    };
    this.canvas.addEventListener('webglcontextlost', this.onContextLostListener);
  }

  getDroppedFrames(): number {
    return this.droppedFrames;
  }

  isFastScheduleActive(): boolean {
    return this.useFastSchedule;
  }

  start(): void {
    if (this.disposed) {
      return;
    }
    if (this.gl && this.program) {
      return;
    }
    this.releaseGlResources();
    try {
      const attrs: WebGLContextAttributes = {
        alpha: false,
        antialias: false,
        depth: false,
        stencil: false,
        preserveDrawingBuffer: false,
        powerPreference: 'high-performance',
      };
      const rawGl =
        this.canvas.getContext('webgl2', attrs) ?? this.canvas.getContext('webgl', attrs);
      if (!isUsableWebGlContext(rawGl)) {
        this.hooks.onError?.(new Error('WebGL context unavailable for YUV420P rendering'));
        return;
      }

      this.gl = rawGl;
      this.isWebGl2 = isWebGl2Context(rawGl);
      this.initPipeline(rawGl);
    } catch (err) {
      this.releaseGlResources();
      this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  }

  decode(payload: Uint8Array, ptsUs: bigint, _isKeyframe: boolean): void {
    if (this.disposed || payload.byteLength === 0) {
      return;
    }
    const header = parseYuv420pHeader(payload);
    if (!header || payload.byteLength !== header.expectedBytes) {
      return;
    }
    if (!this.gl || !this.program) {
      this.start();
    }
    if (!this.gl || !this.program) {
      return;
    }

    const now = typeof performance !== 'undefined' ? performance.now() : Date.now();
    if (this.lastArrivalAtMs > 0) {
      const arrivalDelta = now - this.lastArrivalAtMs;
      if (arrivalDelta >= 2 && arrivalDelta <= 250) {
        this.ewmaArrivalMs =
          this.ewmaArrivalMs === null
            ? arrivalDelta
            : this.ewmaArrivalMs * 0.7 + arrivalDelta * 0.3;
      }
    }
    this.lastArrivalAtMs = now;

    if (this.scheduleMode === 'fast') {
      this.useFastSchedule = true;
    } else if (this.scheduleMode === 'raf') {
      this.useFastSchedule = false;
    } else if (
      this.ewmaArrivalMs !== null &&
      this.ewmaArrivalMs <= 11.5 &&
      this.renderedFrames >= 4 &&
      this.ewmaRafMs !== null &&
      this.ewmaRafMs >= 13.0
    ) {
      this.useFastSchedule = true;
    } else if (this.useFastSchedule && this.ewmaArrivalMs !== null && this.ewmaArrivalMs > 18.0) {
      this.useFastSchedule = false;
    }

    const ptsDeltaUs =
      this.lastEnqueuedPtsUs !== null && ptsUs >= this.lastEnqueuedPtsUs
        ? ptsUs - this.lastEnqueuedPtsUs
        : 0n;
    // Preserve burst-arriving low/medium FPS frames (>=18ms PTS delta) instead of cutting 12fps down to ~6fps.
    // Keep 1-slot latest-wins under >55fps streams or sub-18ms bursts to keep latency minimal.
    const maxPending = ptsDeltaUs >= 18_000n ? 3 : 1;
    while (this.pendingQueue.length >= maxPending) {
      this.pendingQueue.shift();
      this.droppedFrames += 1;
      this.hooks.onFrameDropped?.(1, this.droppedFrames);
    }
    this.lastEnqueuedPtsUs = ptsUs;
    this.pendingQueue.push({
      payload,
      header,
      ptsUs,
    });

    if (typeof globalThis.requestAnimationFrame !== 'function') {
      while (this.pendingQueue.length > 0) {
        this.renderPendingFrame(false);
      }
      return;
    }
    if (this.useFastSchedule) {
      this.scheduleFastRender(now);
      return;
    }
    if (this.rafHandle === null) {
      const epoch = this.scheduleEpoch;
      this.rafHandle = globalThis.requestAnimationFrame(() => {
        this.rafHandle = null;
        if (this.disposed || epoch !== this.scheduleEpoch) {
          return;
        }
        this.renderPendingFrame(true);
      });
    }
  }

  clearCanvasToBlack(): void {
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
    this.cancelPendingSchedule();
    if (!this.gl) {
      return;
    }
    try {
      this.gl.clearColor(0, 0, 0, 1);
      this.gl.clear(this.gl.COLOR_BUFFER_BIT);
      (this.gl as { flush?: () => void }).flush?.();
    } catch {
      // Ignore context-lost clear errors.
    }
  }

  reset(): void {
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
    this.cancelPendingSchedule();
    this.allocatedStrideY = 0;
    this.allocatedHeight = 0;
    this.lastArrivalAtMs = 0;
    this.ewmaArrivalMs = null;
    this.lastRafRenderAtMs = 0;
    this.ewmaRafMs = null;
    this.lastRenderEndAtMs = 0;
    if (this.scheduleMode === 'auto') {
      this.useFastSchedule = false;
    }
  }

  dispose(): void {
    this.disposed = true;
    this.pendingQueue = [];
    this.lastEnqueuedPtsUs = null;
    this.cancelPendingSchedule();
    if (this.fastChannel) {
      try {
        this.fastChannel.port1.onmessage = null;
        this.fastChannel.port1.close();
        this.fastChannel.port2.close();
      } catch {
        // Ignore teardown cleanup errors.
      }
      this.fastChannel = null;
    }
    this.canvas.removeEventListener('webglcontextlost', this.onContextLostListener);
    this.releaseGlResources();
  }

  private scheduleFastRender(now: number): void {
    if (this.rafHandle !== null || this.fastMessagePending || this.fastDelayTimer !== null) {
      return;
    }
    const epoch = this.scheduleEpoch;
    const elapsed = this.lastRenderEndAtMs > 0 ? now - this.lastRenderEndAtMs : this.minFastIntervalMs;
    const waitMs = elapsed < this.minFastIntervalMs ? Math.ceil(this.minFastIntervalMs - elapsed) : 0;
    if (waitMs > 0) {
      this.fastDelayTimer = setTimeout(() => {
        this.fastDelayTimer = null;
        if (!this.disposed && epoch === this.scheduleEpoch && this.pendingQueue.length > 0) {
          this.renderPendingFrame(false);
        }
      }, waitMs);
      return;
    }
    if (typeof MessageChannel === 'function') {
      if (!this.fastChannel) {
        this.fastChannel = new MessageChannel();
        this.fastChannel.port1.onmessage = () => {
          if (!this.fastMessagePending) {
            return;
          }
          const msgEpoch = this.fastMessageEpoch;
          this.fastMessagePending = false;
          if (!this.disposed && msgEpoch === this.scheduleEpoch && this.pendingQueue.length > 0) {
            this.renderPendingFrame(false);
          }
        };
      }
      this.fastMessageEpoch = epoch;
      this.fastMessagePending = true;
      this.fastChannel.port2.postMessage(undefined);
      return;
    }
    this.fastDelayTimer = setTimeout(() => {
      this.fastDelayTimer = null;
      if (!this.disposed && epoch === this.scheduleEpoch && this.pendingQueue.length > 0) {
        this.renderPendingFrame(false);
      }
    }, 0);
  }

  private cancelPendingSchedule(): void {
    this.scheduleEpoch += 1;
    if (this.rafHandle !== null) {
      if (typeof globalThis.cancelAnimationFrame === 'function') {
        globalThis.cancelAnimationFrame(this.rafHandle);
      }
      this.rafHandle = null;
    }
    this.fastMessagePending = false;
    if (this.fastDelayTimer !== null) {
      clearTimeout(this.fastDelayTimer);
      this.fastDelayTimer = null;
    }
  }

  private initPipeline(gl: GlContext): void {
    const vs = this.compileShader(gl, gl.VERTEX_SHADER, VERTEX_SHADER_SRC);
    const fs = this.compileShader(gl, gl.FRAGMENT_SHADER, FRAGMENT_SHADER_SRC);
    const program = gl.createProgram();
    if (!program) {
      throw new Error('Failed to create WebGL shader program');
    }
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      const log = gl.getProgramInfoLog(program) || 'unknown link error';
      throw new Error(`WebGL program link failed: ${log}`);
    }

    this.vertexShader = vs;
    this.fragmentShader = fs;
    this.program = program;

    gl.useProgram(program);

    const buffer = gl.createBuffer();
    if (!buffer) {
      throw new Error('Failed to create WebGL quad buffer');
    }
    this.quadBuffer = buffer;
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    // Interleaved [x, y, u, v] full-screen TRIANGLE_STRIP quad (top-down image orientation).
    const quadData = new Float32Array([
      -1, -1, 0, 1,
      1, -1, 1, 1,
      -1, 1, 0, 0,
      1, 1, 1, 0,
    ]);
    gl.bufferData(gl.ARRAY_BUFFER, quadData, gl.STATIC_DRAW);

    this.locPos = gl.getAttribLocation(program, 'aPos');
    this.locTexCoord = gl.getAttribLocation(program, 'aTexCoord');
    if (this.locPos >= 0) {
      gl.enableVertexAttribArray(this.locPos);
      gl.vertexAttribPointer(this.locPos, 2, gl.FLOAT, false, 16, 0);
    }
    if (this.locTexCoord >= 0) {
      gl.enableVertexAttribArray(this.locTexCoord);
      gl.vertexAttribPointer(this.locTexCoord, 2, gl.FLOAT, false, 16, 8);
    }

    this.texY = this.createPlaneTexture(gl, 0);
    this.texU = this.createPlaneTexture(gl, 1);
    this.texV = this.createPlaneTexture(gl, 2);

    const locY = gl.getUniformLocation(program, 'uTexY');
    const locU = gl.getUniformLocation(program, 'uTexU');
    const locV = gl.getUniformLocation(program, 'uTexV');
    if (locY) gl.uniform1i(locY, 0);
    if (locU) gl.uniform1i(locU, 1);
    if (locV) gl.uniform1i(locV, 2);

    this.locBt709 = gl.getUniformLocation(program, 'uBt709');
    this.locFullRange = gl.getUniformLocation(program, 'uFullRange');
    this.locCropX = gl.getUniformLocation(program, 'uCropX');

    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
    gl.clearColor(0, 0, 0, 1);
    this.allocatedStrideY = 0;
    this.allocatedHeight = 0;
  }

  private compileShader(gl: GlContext, type: number, source: string): WebGLShader {
    const shader = gl.createShader(type);
    if (!shader) {
      throw new Error('Failed to create WebGL shader');
    }
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      const log = gl.getShaderInfoLog(shader) || 'unknown compile error';
      gl.deleteShader(shader);
      throw new Error(`WebGL shader compile failed: ${log}`);
    }
    return shader;
  }

  private createPlaneTexture(gl: GlContext, unit: number): WebGLTexture {
    const tex = gl.createTexture();
    if (!tex) {
      throw new Error(`Failed to create WebGL plane texture ${unit}`);
    }
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    return tex;
  }

  private renderPendingFrame(renderedViaRaf = false): void {
    if (this.disposed || !this.gl || !this.program || this.pendingQueue.length === 0) {
      return;
    }
    const frame = this.pendingQueue.shift()!;

    const nowStart = typeof performance !== 'undefined' ? performance.now() : Date.now();
    if (renderedViaRaf) {
      if (this.lastRafRenderAtMs > 0) {
        const rafDelta = nowStart - this.lastRafRenderAtMs;
        if (rafDelta >= 4 && rafDelta <= 100) {
          this.ewmaRafMs =
            this.ewmaRafMs === null ? rafDelta : this.ewmaRafMs * 0.7 + rafDelta * 0.3;
        }
      }
      this.lastRafRenderAtMs = nowStart;
    }

    const gl = this.gl;
    const h = frame.header;
    try {
      if (this.canvas.width !== h.width || this.canvas.height !== h.height) {
        this.canvas.width = h.width;
        this.canvas.height = h.height;
      }
      gl.viewport(0, 0, h.width, h.height);
      gl.useProgram(this.program);
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);

      const internalFormat = this.isWebGl2
        ? (gl as WebGL2RenderingContext).R8
        : gl.LUMINANCE;
      const format = this.isWebGl2
        ? (gl as WebGL2RenderingContext).RED
        : gl.LUMINANCE;
      const needsRealloc =
        this.allocatedStrideY !== h.strideY || this.allocatedHeight !== h.height;

      const yPlane = frame.payload.subarray(h.yOffset, h.yOffset + h.yLength);
      const uPlane = frame.payload.subarray(h.uOffset, h.uOffset + h.uLength);
      const vPlane = frame.payload.subarray(h.vOffset, h.vOffset + h.vLength);

      this.uploadPlane(gl, 0, this.texY, h.strideY, h.height, internalFormat, format, yPlane, needsRealloc);
      this.uploadPlane(gl, 1, this.texU, h.strideUV, h.uvHeight, internalFormat, format, uPlane, needsRealloc);
      this.uploadPlane(gl, 2, this.texV, h.strideUV, h.uvHeight, internalFormat, format, vPlane, needsRealloc);

      if (needsRealloc) {
        this.allocatedStrideY = h.strideY;
        this.allocatedHeight = h.height;
      }

      if (this.locBt709) {
        gl.uniform1f(this.locBt709, h.bt709 ? 1.0 : 0.0);
      }
      if (this.locFullRange) {
        gl.uniform1f(this.locFullRange, h.fullRange ? 1.0 : 0.0);
      }
      if (this.locCropX) {
        const cropX = h.strideY > h.width ? (h.width - 0.5) / h.strideY : 1.0;
        gl.uniform1f(this.locCropX, cropX);
      }

      if (this.quadBuffer) {
        gl.bindBuffer(gl.ARRAY_BUFFER, this.quadBuffer);
      }
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      (gl as { flush?: () => void }).flush?.();
      this.renderedFrames += 1;
      this.lastRenderEndAtMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
      const renderMs = Math.max(0, Math.round((this.lastRenderEndAtMs - nowStart) * 100) / 100);
      this.hooks.onFrameRendered?.(h.width, h.height, frame.ptsUs);
      this.hooks.onFrameTiming?.(renderMs);
      if (
        !this.disposed &&
        this.pendingQueue.length > 0 &&
        typeof globalThis.requestAnimationFrame === 'function'
      ) {
        if (this.useFastSchedule) {
          this.scheduleFastRender(this.lastRenderEndAtMs);
        } else if (this.rafHandle === null) {
          const nextEpoch = this.scheduleEpoch;
          this.rafHandle = globalThis.requestAnimationFrame(() => {
            this.rafHandle = null;
            if (this.disposed || nextEpoch !== this.scheduleEpoch) {
              return;
            }
            this.renderPendingFrame(true);
          });
        }
      }
    } catch (err) {
      if (!this.disposed) {
        this.hooks.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    }
  }

  private uploadPlane(
    gl: GlContext,
    unit: number,
    tex: WebGLTexture | null,
    width: number,
    height: number,
    internalFormat: number,
    format: number,
    data: Uint8Array,
    reallocate: boolean,
  ): void {
    if (!tex) {
      return;
    }
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    if (reallocate) {
      gl.texImage2D(gl.TEXTURE_2D, 0, internalFormat, width, height, 0, format, gl.UNSIGNED_BYTE, data);
    } else {
      gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, width, height, format, gl.UNSIGNED_BYTE, data);
    }
  }

  private releaseGlResources(): void {
    const gl = this.gl;
    if (gl) {
      try {
        if (this.texY) gl.deleteTexture(this.texY);
        if (this.texU) gl.deleteTexture(this.texU);
        if (this.texV) gl.deleteTexture(this.texV);
        if (this.quadBuffer) gl.deleteBuffer(this.quadBuffer);
        if (this.program) gl.deleteProgram(this.program);
        if (this.vertexShader) gl.deleteShader(this.vertexShader);
        if (this.fragmentShader) gl.deleteShader(this.fragmentShader);
      } catch {
        // Ignore teardown errors on lost context.
      }
    }
    this.gl = null;
    this.isWebGl2 = false;
    this.program = null;
    this.vertexShader = null;
    this.fragmentShader = null;
    this.quadBuffer = null;
    this.texY = null;
    this.texU = null;
    this.texV = null;
    this.locPos = -1;
    this.locTexCoord = -1;
    this.locBt709 = null;
    this.locFullRange = null;
    this.locCropX = null;
    this.allocatedStrideY = 0;
    this.allocatedHeight = 0;
  }
}
