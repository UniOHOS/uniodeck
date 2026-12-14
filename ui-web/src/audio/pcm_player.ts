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

export interface PcmAudioPlayerState {
  enabled: boolean;
  volume: number;
  muted: boolean;
  contextState: AudioContextState | 'uninitialized';
  needsUserResume: boolean;
  underrunCount: number;
  resyncCount: number;
  totalFramesPlayed: number;
}

export interface PcmAudioPlayerOptions {
  sampleRate?: number;
  jitterBufferSec?: number;
  maxLeadSec?: number;
  initialVolume?: number;
  initialMuted?: boolean;
  onStateChange?: (state: PcmAudioPlayerState) => void;
  audioContextFactory?: (sampleRate: number) => AudioContext;
}

const GAIN_RAMP_TIME_CONSTANT_SEC = 0.015;
const MIN_UNDERRUN_GUARD_SEC = 0.008;

function clampUnitVolume(v: number): number {
  if (!Number.isFinite(v)) {
    return 1;
  }
  return Math.min(1, Math.max(0, v));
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
  private readonly onStateChange?: (state: PcmAudioPlayerState) => void;
  private readonly audioContextFactory?: (sampleRate: number) => AudioContext;

  private ctx: AudioContext | null = null;
  private gainNode: GainNode | null = null;
  private enabled = false;
  private volumeLevel: number;
  private mutedState: boolean;
  private nextPlayTime = 0;
  private readonly activeSources = new Set<AudioBufferSourceNode>();
  private playedFrames = 0;
  private underruns = 0;
  private resyncs = 0;
  private suspendedNeedsGesture = false;
  private generation = 0;
  private disposed = false;
  private resumeInFlight = false;

  constructor(options: PcmAudioPlayerOptions = {}) {
    this.sampleRate = options.sampleRate ?? PCM_SAMPLE_RATE;
    this.jitterBufferSec = options.jitterBufferSec ?? 0.04;
    this.maxLeadSec = options.maxLeadSec ?? 0.25;
    this.volumeLevel = clampUnitVolume(options.initialVolume ?? 1);
    this.mutedState = Boolean(options.initialMuted ?? false);
    this.onStateChange = options.onStateChange;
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

  get volume(): number {
    return this.volumeLevel;
  }

  get muted(): boolean {
    return this.mutedState;
  }

  get contextState(): AudioContextState | 'uninitialized' {
    return this.ctx ? this.ctx.state : 'uninitialized';
  }

  get needsUserResume(): boolean {
    return this.enabled && this.suspendedNeedsGesture;
  }

  get underrunCount(): number {
    return this.underruns;
  }

  get resyncCount(): number {
    return this.resyncs;
  }

  get totalFramesPlayed(): number {
    return this.playedFrames;
  }

  getState(): PcmAudioPlayerState {
    return {
      enabled: this.enabled,
      volume: this.volumeLevel,
      muted: this.mutedState,
      contextState: this.contextState,
      needsUserResume: this.needsUserResume,
      underrunCount: this.underruns,
      resyncCount: this.resyncs,
      totalFramesPlayed: this.playedFrames,
    };
  }

  setVolume(nextVolume: number): number {
    this.volumeLevel = clampUnitVolume(nextVolume);
    this.applyGain(true);
    this.emitState();
    return this.volumeLevel;
  }

  setMuted(nextMuted: boolean): boolean {
    this.mutedState = Boolean(nextMuted);
    this.applyGain(true);
    this.emitState();
    return this.mutedState;
  }

  async tryResume(): Promise<boolean> {
    const generation = this.generation;
    if (!this.ctx || !this.enabled) {
      return false;
    }
    if (this.ctx.state === 'running') {
      if (this.suspendedNeedsGesture) {
        this.suspendedNeedsGesture = false;
        this.emitState();
      }
      return true;
    }
    try {
      await this.ctx.resume();
      if (generation !== this.generation) return false;
      const stateAfter = this.ctx.state as AudioContextState;
      const running = stateAfter === 'running';
      this.suspendedNeedsGesture = !running;
      if (running) {
        this.nextPlayTime = 0;
        this.applyGain(true);
      }
      this.emitState();
      return running;
    } catch {
      if (generation !== this.generation) return false;
      this.suspendedNeedsGesture = true;
      this.emitState();
      return false;
    }
  }

  async setEnabled(nextEnabled: boolean): Promise<boolean> {
    if (this.disposed) return false;
    const generation = ++this.generation;
    this.resumeInFlight = false;
    if (!nextEnabled) {
      this.enabled = false;
      this.suspendedNeedsGesture = false;
      this.stopActiveSources();
      this.nextPlayTime = 0;
      if (this.ctx && this.ctx.state === 'running') {
        try {
          await this.ctx.suspend();
        } catch {
          // Ignore suspend failures during teardown.
        }
      }
      if (generation === this.generation) this.emitState();
      return false;
    }

    if (!this.ctx) {
      if (this.audioContextFactory) {
        this.ctx = this.audioContextFactory(this.sampleRate);
      } else {
        const Ctor = getDefaultAudioContextCtor();
        if (!Ctor) {
          this.enabled = false;
          this.emitState();
          return false;
        }
        try {
          this.ctx = new Ctor({ sampleRate: this.sampleRate });
        } catch {
          this.ctx = new Ctor();
        }
      }
      this.ensureGainNode();
    } else if (!this.gainNode) {
      this.ensureGainNode();
    }

    try {
      if (this.ctx.state === 'suspended') {
        await this.ctx.resume();
      if (generation !== this.generation) return false;
      }
      this.nextPlayTime = 0;
      this.enabled = true;
      this.suspendedNeedsGesture = this.ctx.state === 'suspended';
      this.applyGain(false);
      this.emitState();
      return true;
    } catch {
      if (generation !== this.generation) return false;
      this.enabled = false;
      this.suspendedNeedsGesture = true;
      this.emitState();
      return false;
    }
  }

  pushPcmS16Le(payload: Uint8Array): boolean {
    if (!this.enabled || !this.ctx || payload.byteLength < PCM_BYTES_PER_FRAME) {
      return false;
    }

    if (this.ctx.state === 'suspended') {
      this.kickAutoResume();
      return false;
    }
    if (this.suspendedNeedsGesture) {
      this.suspendedNeedsGesture = false;
      this.emitState();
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
      source.connect(this.gainNode ?? this.ctx.destination);

      const now = this.ctx.currentTime;
      if (this.nextPlayTime === 0) {
        this.nextPlayTime = now + this.jitterBufferSec;
      } else if (this.nextPlayTime < now + MIN_UNDERRUN_GUARD_SEC) {
        this.underruns += 1;
        this.resyncs += 1;
        this.nextPlayTime = now + this.jitterBufferSec;
      } else if (this.nextPlayTime > now + this.maxLeadSec) {
        // Re-anchor excessive ahead-of-real-time backlog without overlapping queued sources.
        this.stopActiveSources();
        this.resyncs += 1;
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
    if (this.disposed) return;
    this.disposed = true;
    ++this.generation;
    this.enabled = false;
    this.suspendedNeedsGesture = false;
    this.resumeInFlight = false;
    this.stopActiveSources();
    this.nextPlayTime = 0;
    if (this.gainNode) {
      try {
        this.gainNode.disconnect();
      } catch {
        // Ignore disconnect failures during teardown.
      }
      this.gainNode = null;
    }
    if (this.ctx) {
      const ctx = this.ctx;
      this.ctx = null;
      void ctx.close().catch(() => {
        // Ignore close errors in headless contexts.
      });
    }
    this.emitState();
  }

  private ensureGainNode(): void {
    if (!this.ctx || typeof this.ctx.createGain !== 'function') {
      this.gainNode = null;
      return;
    }
    try {
      const gain = this.ctx.createGain();
      gain.connect(this.ctx.destination);
      this.gainNode = gain;
      this.applyGain(false);
    } catch {
      this.gainNode = null;
    }
  }

  private applyGain(ramp: boolean): void {
    if (!this.gainNode || !this.ctx) {
      return;
    }
    const target = this.mutedState ? 0 : this.volumeLevel;
    const param = this.gainNode.gain;
    try {
      if (ramp && typeof param.setTargetAtTime === 'function') {
        const now = this.ctx.currentTime;
        if (typeof param.cancelScheduledValues === 'function') {
          param.cancelScheduledValues(now);
        }
        param.setTargetAtTime(target, now, GAIN_RAMP_TIME_CONSTANT_SEC);
      } else {
        param.value = target;
      }
    } catch {
      param.value = target;
    }
  }

  private kickAutoResume(): void {
    if (!this.ctx || !this.enabled || this.resumeInFlight) {
      return;
    }
    const generation = this.generation;
    this.resumeInFlight = true;
    if (!this.suspendedNeedsGesture) {
      this.suspendedNeedsGesture = true;
      this.emitState();
    }
    void this.ctx
      .resume()
      .then(() => {
        if (generation !== this.generation) return;
        this.resumeInFlight = false;
        const stillSuspended = this.ctx?.state === 'suspended';
        if (this.suspendedNeedsGesture !== stillSuspended) {
          this.suspendedNeedsGesture = Boolean(stillSuspended);
          if (!stillSuspended) {
            this.nextPlayTime = 0;
          }
          this.emitState();
        }
      })
      .catch(() => {
        if (generation !== this.generation) return;
        this.resumeInFlight = false;
        if (!this.suspendedNeedsGesture) {
          this.suspendedNeedsGesture = true;
          this.emitState();
        }
      });
  }

  private emitState(): void {
    this.onStateChange?.(this.getState());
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
