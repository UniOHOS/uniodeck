// Low-latency Web Audio API player for CH_AUDIO 48 kHz 16-bit signed LE stereo PCM frames.

export const PCM_SAMPLE_RATE = 48000;
export const PCM_CHANNELS = 2;
export const PCM_BYTES_PER_FRAME = PCM_CHANNELS * 2;

export interface DecodedStereoPcm {
  left: Float32Array;
  right: Float32Array;
  frameCount: number;
}

export function decodePcmS16LeStereo(payload: Uint8Array): DecodedStereoPcm {
  const frameCount = Math.floor(payload.byteLength / PCM_BYTES_PER_FRAME);
  const left = new Float32Array(frameCount);
  const right = new Float32Array(frameCount);
  if (frameCount === 0) {
    return { left, right, frameCount: 0 };
  }
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  for (let i = 0; i < frameCount; i += 1) {
    const offset = i * PCM_BYTES_PER_FRAME;
    left[i] = view.getInt16(offset, true) / 32768;
    right[i] = view.getInt16(offset + 2, true) / 32768;
  }
  return { left, right, frameCount };
}

export interface PcmAudioPlayerOptions {
  sampleRate?: number;
  jitterBufferSec?: number;
  maxLeadSec?: number;
  audioContextFactory?: (sampleRate: number) => AudioContext;
}

function getDefaultAudioContextCtor(): typeof AudioContext | null {
  const g = globalThis as unknown as {
    AudioContext?: typeof AudioContext;
    webkitAudioContext?: typeof AudioContext;
  };
  if (typeof g.AudioContext === 'function') {
    return g.AudioContext;
  }
  if (typeof g.webkitAudioContext === 'function') {
    return g.webkitAudioContext;
  }
  return null;
}

export class PcmAudioPlayer {
  private readonly sampleRate: number;
  private readonly jitterBufferSec: number;
  private readonly maxLeadSec: number;
  private readonly audioContextFactory?: (sampleRate: number) => AudioContext;

  private ctx: AudioContext | null = null;
  private enabled = false;
  private nextPlayTime = 0;
  private readonly activeSources = new Set<AudioBufferSourceNode>();
  private playedFrames = 0;

  constructor(options: PcmAudioPlayerOptions = {}) {
    this.sampleRate = options.sampleRate ?? PCM_SAMPLE_RATE;
    this.jitterBufferSec = options.jitterBufferSec ?? 0.04;
    this.maxLeadSec = options.maxLeadSec ?? 0.25;
    this.audioContextFactory = options.audioContextFactory;
  }

  static isSupported(): boolean {
    return getDefaultAudioContextCtor() !== null;
  }

  isSupported(): boolean {
    return this.audioContextFactory !== undefined || getDefaultAudioContextCtor() !== null;
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  get totalFramesPlayed(): number {
    return this.playedFrames;
  }

  async setEnabled(nextEnabled: boolean): Promise<boolean> {
    if (!nextEnabled) {
      this.enabled = false;
      this.stopActiveSources();
      this.nextPlayTime = 0;
      if (this.ctx && this.ctx.state === 'running') {
        try {
          await this.ctx.suspend();
        } catch {
          // Ignore suspend failures during teardown.
        }
      }
      return false;
    }

    if (!this.ctx) {
      if (this.audioContextFactory) {
        this.ctx = this.audioContextFactory(this.sampleRate);
      } else {
        const Ctor = getDefaultAudioContextCtor();
        if (!Ctor) {
          this.enabled = false;
          return false;
        }
        try {
          this.ctx = new Ctor({ sampleRate: this.sampleRate });
        } catch {
          this.ctx = new Ctor();
        }
      }
    }

    try {
      if (this.ctx.state === 'suspended') {
        await this.ctx.resume();
      }
      this.nextPlayTime = 0;
      this.enabled = true;
      return true;
    } catch {
      this.enabled = false;
      return false;
    }
  }

  pushPcmS16Le(payload: Uint8Array): boolean {
    if (!this.enabled || !this.ctx || payload.byteLength < PCM_BYTES_PER_FRAME) {
      return false;
    }

    const decoded = decodePcmS16LeStereo(payload);
    if (decoded.frameCount === 0) {
      return false;
    }

    try {
      const buffer = this.ctx.createBuffer(PCM_CHANNELS, decoded.frameCount, this.sampleRate);
      buffer.getChannelData(0).set(decoded.left);
      buffer.getChannelData(1).set(decoded.right);

      const source = this.ctx.createBufferSource();
      source.buffer = buffer;
      source.connect(this.ctx.destination);

      const now = this.ctx.currentTime;
      if (
        this.nextPlayTime < now + 0.01 ||
        this.nextPlayTime > now + this.maxLeadSec
      ) {
        this.nextPlayTime = now + this.jitterBufferSec;
      }

      const startAt = this.nextPlayTime;
      this.nextPlayTime += buffer.duration;
      this.playedFrames += decoded.frameCount;

      this.activeSources.add(source);
      source.onended = () => {
        this.activeSources.delete(source);
      };
      source.start(startAt);
      return true;
    } catch {
      return false;
    }
  }

  dispose(): void {
    this.enabled = false;
    this.stopActiveSources();
    this.nextPlayTime = 0;
    if (this.ctx) {
      const ctx = this.ctx;
      this.ctx = null;
      void ctx.close().catch(() => {
        // Ignore close errors in headless contexts.
      });
    }
  }

  private stopActiveSources(): void {
    for (const source of this.activeSources) {
      try {
        source.onended = null;
        source.stop();
        source.disconnect();
      } catch {
        // Ignore already-stopped source errors.
      }
    }
    this.activeSources.clear();
  }
}
