// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CapabilityManifest, StreamControlOptions } from '../src/api/client';
import { PcmAudioPlayer, type PcmAudioPlayerState } from '../src/audio/pcm_player';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { setLocale, t } from '../src/i18n';

function makePcmBlock(frameCount: number, leftVal = 12000, rightVal = -12000): Uint8Array {
  const buf = new Uint8Array(frameCount * 4);
  const view = new DataView(buf.buffer);
  for (let i = 0; i < frameCount; i += 1) {
    view.setInt16(i * 4, leftVal, true);
    view.setInt16(i * 4 + 2, rightVal, true);
  }
  return buf;
}

interface MockGainParam {
  value: number;
  cancelScheduledValues: ReturnType<typeof vi.fn>;
  setTargetAtTime: ReturnType<typeof vi.fn>;
}

interface MockAudioEnv {
  ctx: AudioContext;
  state: AudioContextState;
  setTime: (tSec: number) => void;
  setState: (s: AudioContextState) => void;
  gainParam: MockGainParam;
  gainNode: { gain: MockGainParam; connect: ReturnType<typeof vi.fn>; disconnect: ReturnType<typeof vi.fn> };
  startedAt: number[];
  stoppedCount: () => number;
  connectedTargets: unknown[];
  resumeMock: ReturnType<typeof vi.fn>;
  suspendMock: ReturnType<typeof vi.fn>;
  closeMock: ReturnType<typeof vi.fn>;
}

function createFullMockAudioEnv(initialState: AudioContextState = 'running'): MockAudioEnv {
  let state: AudioContextState = initialState;
  let nowSec = 1.0;
  let stopped = 0;
  const startedAt: number[] = [];
  const connectedTargets: unknown[] = [];

  const gainParam: MockGainParam = {
    value: 1,
    cancelScheduledValues: vi.fn(),
    setTargetAtTime: vi.fn((target: number) => {
      gainParam.value = target;
    }),
  };
  const gainNode = {
    gain: gainParam,
    connect: vi.fn(),
    disconnect: vi.fn(),
  };

  const resumeMock = vi.fn(async () => {
    state = 'running';
  });
  const suspendMock = vi.fn(async () => {
    state = 'suspended';
  });
  const closeMock = vi.fn(async () => {
    state = 'closed';
  });

  const ctx = {
    get state() {
      return state;
    },
    get currentTime() {
      return nowSec;
    },
    destination: { kind: 'destination' },
    resume: resumeMock,
    suspend: suspendMock,
    close: closeMock,
    createGain: vi.fn(() => gainNode),
    createBuffer: vi.fn((_ch: number, frames: number, sr: number) => {
      const ch0 = new Float32Array(frames);
      const ch1 = new Float32Array(frames);
      return {
        duration: frames / sr,
        getChannelData: (idx: number) => (idx === 0 ? ch0 : ch1),
      };
    }),
    createBufferSource: vi.fn(() => ({
      buffer: null,
      onended: null as (() => void) | null,
      connect: vi.fn((dest: unknown) => {
        connectedTargets.push(dest);
      }),
      disconnect: vi.fn(),
      start: vi.fn((when: number) => {
        startedAt.push(when);
      }),
      stop: vi.fn(() => {
        stopped += 1;
      }),
    })),
  } as unknown as AudioContext;

  return {
    ctx,
    get state() {
      return state;
    },
    setTime: (tSec: number) => {
      nowSec = tSec;
    },
    setState: (s: AudioContextState) => {
      state = s;
    },
    gainParam,
    gainNode,
    startedAt,
    stoppedCount: () => stopped,
    connectedTargets,
    resumeMock,
    suspendMock,
    closeMock,
  };
}

const BASE_CAPS: CapabilityManifest = {
  tier: 'TIER_PORTABLE_2B',
  display_primary: true,
  display_secondary: false,
  primary_width: 1440,
  primary_height: 3200,
  secondary_width: 0,
  secondary_height: 0,
  max_fps: 120,
  audio_loopback: false,
  input_uinput: true,
  utf8_ime: true,
  clipboard_bidi: true,
  atomic_privacy_blank: false,
  kmsg_pstore: true,
  details: [],
};

function createMemoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.has(key) ? (map.get(key) ?? null) : null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

describe('4B Audio PcmAudioPlayer and DualScreenStage controls', () => {
  let memoryStorage: Storage;
  let origStorageDescriptor: PropertyDescriptor | undefined;

  beforeEach(() => {
    memoryStorage = createMemoryStorage();
    origStorageDescriptor = Object.getOwnPropertyDescriptor(window, 'localStorage');
    Object.defineProperty(window, 'localStorage', {
      value: memoryStorage,
      configurable: true,
      writable: true,
    });
    setLocale('zh-CN');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    setLocale('zh-CN');
    document.body.innerHTML = '';
    if (origStorageDescriptor) {
      Object.defineProperty(window, 'localStorage', origStorageDescriptor);
    }
    vi.restoreAllMocks();
  });

  it('routes PCM through GainNode with click-free volume/mute ramps and handles underrun/overshoot resync', async () => {
    const env = createFullMockAudioEnv('running');
    const states: PcmAudioPlayerState[] = [];
    const player = new PcmAudioPlayer({
      jitterBufferSec: 0.04,
      maxLeadSec: 0.12,
      initialVolume: 0.8,
      initialMuted: false,
      onStateChange: (s) => states.push(s),
      audioContextFactory: () => env.ctx,
    });

    expect(await player.setEnabled(true)).toBe(true);
    expect(env.gainNode.connect).toHaveBeenCalledWith(env.ctx.destination);
    expect(env.gainParam.value).toBeCloseTo(0.8, 4);

    // 960 frames @ 48 kHz = 20ms block.
    const block20ms = makePcmBlock(960);
    expect(player.pushPcmS16Le(block20ms)).toBe(true);
    expect(env.connectedTargets[0]).toBe(env.gainNode);
    expect(env.startedAt[0]).toBeCloseTo(1.04, 4);

    // Volume clamp + click-free setTargetAtTime ramp.
    expect(player.setVolume(1.4)).toBe(1);
    expect(player.setVolume(0.5)).toBe(0.5);
    expect(env.gainParam.cancelScheduledValues).toHaveBeenCalled();
    expect(env.gainParam.setTargetAtTime).toHaveBeenLastCalledWith(0.5, 1.0, 0.015);

    // Mute ramps to 0; unmute restores 0.5.
    expect(player.setMuted(true)).toBe(true);
    expect(env.gainParam.setTargetAtTime).toHaveBeenLastCalledWith(0, 1.0, 0.015);
    expect(player.setMuted(false)).toBe(false);
    expect(env.gainParam.setTargetAtTime).toHaveBeenLastCalledWith(0.5, 1.0, 0.015);

    // Trigger underrun: advance currentTime beyond nextPlayTime - 8ms guard.
    env.setTime(1.2);
    expect(player.pushPcmS16Le(block20ms)).toBe(true);
    expect(player.underrunCount).toBe(1);
    expect(player.resyncCount).toBe(1);
    expect(env.startedAt[1]).toBeCloseTo(1.24, 4);

    // Trigger overshoot resync: push enough 20ms blocks without advancing time past maxLeadSec (0.12s).
    for (let i = 0; i < 6; i += 1) {
      expect(player.pushPcmS16Le(block20ms)).toBe(true);
    }
    expect(player.resyncCount).toBeGreaterThanOrEqual(2);
    expect(env.stoppedCount()).toBeGreaterThanOrEqual(1);
    expect(states.length).toBeGreaterThan(0);

    player.dispose();
    expect(env.gainNode.disconnect).toHaveBeenCalledTimes(1);
    expect(env.closeMock).toHaveBeenCalledTimes(1);
  });

  it('detects suspended AudioContext, kicks auto-resume, and clears warning on tryResume()', async () => {
    const env = createFullMockAudioEnv('suspended');
    // First two resume() calls keep context suspended (simulating WebKitGTK autoplay policy).
    env.resumeMock
      .mockImplementationOnce(async () => {
        env.setState('suspended');
      })
      .mockImplementationOnce(async () => {
        env.setState('suspended');
      })
      .mockImplementationOnce(async () => {
        env.setState('running');
      });

    const states: PcmAudioPlayerState[] = [];
    const player = new PcmAudioPlayer({
      onStateChange: (s) => states.push(s),
      audioContextFactory: () => env.ctx,
    });

    expect(await player.setEnabled(true)).toBe(true);
    expect(player.needsUserResume).toBe(true);

    // Pushing PCM while suspended returns false and kicks non-blocking auto-resume.
    const block = makePcmBlock(480);
    expect(player.pushPcmS16Le(block)).toBe(false);
    await Promise.resolve();
    expect(env.resumeMock).toHaveBeenCalledTimes(2);
    expect(player.needsUserResume).toBe(true);

    // Explicit user gesture calls tryResume() and unblocks playback.
    expect(await player.tryResume()).toBe(true);
    expect(player.needsUserResume).toBe(false);
    expect(player.pushPcmS16Le(block)).toBe(true);
    expect(player.totalFramesPlayed).toBe(480);
    expect(states.some((s) => s.needsUserResume)).toBe(true);

    player.dispose();
  });

  it('handles audio_loopback hot-unlock (false -> true -> false), volume popover persistence, and zero lockscreen toolbar truncation', async () => {
    memoryStorage.setItem('uniodeck.audio.volume', '0.65');
    memoryStorage.setItem('uniodeck.audio.muted', 'false');

    const audioToggles: boolean[] = [];
    const volumeChanges: number[] = [];
    const muteChanges: boolean[] = [];
    const streamControls: StreamControlOptions[] = [];
    const onAudioResume = vi.fn(async () => true);

    const stage = new DualScreenStage({
      onAudioToggle: (enabled) => {
        audioToggles.push(enabled);
        return enabled;
      },
      onAudioVolumeChange: (v) => volumeChanges.push(v),
      onAudioMuteChange: (m) => muteChanges.push(m),
      onAudioResume,
      onStreamControl: (opts) => streamControls.push(opts),
    });
    document.body.appendChild(stage.element);

    const toolbar = stage.element.querySelector('.stage-toolbar') as HTMLDivElement;
    const audioBtn = stage.element.querySelector('[data-audio-available]') as HTMLButtonElement;
    const volBtn = stage.element.querySelector(
      '[data-action="audio-volume-popover"]',
    ) as HTMLButtonElement;
    const popover = stage.element.querySelector('[data-audio-popover="true"]') as HTMLDivElement;
    const muteBtn = stage.element.querySelector(
      '[data-action="audio-mute-toggle"]',
    ) as HTMLButtonElement;
    const slider = stage.element.querySelector(
      '[data-audio-volume-slider="true"]',
    ) as HTMLInputElement;
    const suspendedBar = stage.element.querySelector(
      '[data-audio-suspended-banner="true"]',
    ) as HTMLDivElement;
    const resumeBtn = stage.element.querySelector(
      '[data-action="audio-resume"]',
    ) as HTMLButtonElement;

    // 1. Initial false: disabled audio toggle, hidden volume button and popover.
    stage.setCapabilities(BASE_CAPS);
    expect(audioBtn.disabled).toBe(true);
    expect(audioBtn.textContent).toBe('音频: 不可用');
    expect(volBtn.hidden).toBe(true);
    expect(popover.hidden).toBe(true);

    // 2. Hot transition false -> true: unlocks audio button while keeping volume button hidden until enabled.
    stage.setCapabilities({ ...BASE_CAPS, audio_loopback: true });
    expect(audioBtn.disabled).toBe(false);
    expect(audioBtn.textContent).toBe('音频: 关');
    expect(volBtn.hidden).toBe(true);

    // 3. Turn audio ON: compact volume trigger appears with persisted 65% value.
    audioBtn.click();
    await Promise.resolve();
    expect(audioToggles).toEqual([true]);
    expect(audioBtn.textContent).toBe('音频: 开');
    expect(volBtn.hidden).toBe(false);
    expect(volBtn.textContent).toBe('65%');
    expect(streamControls[0]).toEqual({ primary: true, secondary: false, audio: true });

    // 4. Open popover (must sit outside .stage-toolbar in .stage-grid to prevent toolbar reflow).
    expect(toolbar.contains(popover)).toBe(false);
    volBtn.click();
    expect(stage.isAudioPopoverOpen).toBe(true);
    expect(popover.hidden).toBe(false);

    // Toggle mute -> saves muted=true and updates trigger text.
    muteBtn.click();
    expect(stage.isAudioMuted).toBe(true);
    expect(muteChanges).toEqual([true]);
    expect(memoryStorage.getItem('uniodeck.audio.muted')).toBe('true');
    expect(volBtn.textContent).toBe('静音');

    // Drag slider to 42 -> auto-unmutes and persists 0.42.
    slider.value = '42';
    slider.dispatchEvent(new Event('input', { bubbles: true }));
    expect(stage.isAudioMuted).toBe(false);
    expect(stage.audioVolume).toBeCloseTo(0.42, 2);
    expect(memoryStorage.getItem('uniodeck.audio.volume')).toBe('0.42');
    expect(memoryStorage.getItem('uniodeck.audio.muted')).toBe('false');
    expect(volumeChanges.at(-1)).toBeCloseTo(0.42, 2);
    expect(volBtn.textContent).toBe('42%');

    // Suspended warning inside popover + resume button clears suspended state.
    stage.setAudioContextSuspended(true);
    expect(volBtn.classList.contains('is-suspended')).toBe(true);
    expect(volBtn.textContent).toBe('42% !');
    expect(suspendedBar.hidden).toBe(false);
    resumeBtn.click();
    await Promise.resolve();
    expect(onAudioResume).toHaveBeenCalledTimes(1);
    expect(suspendedBar.hidden).toBe(true);
    expect(volBtn.textContent).toBe('42%');

    // Lockscreen preview + active audio MUST preserve Station 1 single-line zero-truncation invariants.
    stage.setStreamMode('yuv420p-webgl', 'yu12', 'agent_usb_h264');
    stage.setPrivacyState({
      blanked: true,
      flag_secure: false,
      lockscreen_active: true,
      password_input_focused: false,
      reason: 'LOCKSCREEN',
    });
    const previewPill = stage.element.querySelector('.stage-lockscreen-preview-pill') as HTMLSpanElement;
    const metricsEl = stage.element.querySelector('.stage-stream-metrics') as HTMLSpanElement;
    expect(previewPill.hidden).toBe(false);
    expect(metricsEl.textContent).not.toContain('|');

    const proc = (globalThis as unknown as {
      process?: {
        cwd?: () => string;
        getBuiltinModule?: (id: string) => { readFileSync: (p: string, enc: string) => string };
      };
    }).process;
    const fsMod = proc?.getBuiltinModule?.('node:fs');
    expect(fsMod).toBeDefined();
    const cssText = fsMod!.readFileSync(`${proc?.cwd?.() ?? ''}/src/styles/workbench.css`, 'utf8');
    expect(cssText).toMatch(/\.stage-toolbar\s*\{[^}]*flex-wrap:\s*nowrap/s);
    expect(cssText).toMatch(/\.stage-audio-popover\s*\{[^}]*position:\s*absolute/s);

    // Escape closes popover cleanly.
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(stage.isAudioPopoverOpen).toBe(false);
    expect(popover.hidden).toBe(true);

    // 5. Hot transition true -> false: disables audio cleanly and hides volume controls.
    stage.setCapabilities({ ...BASE_CAPS, audio_loopback: false });
    expect(audioToggles).toEqual([true, false]);
    expect(stage.isAudioEnabled).toBe(false);
    expect(audioBtn.disabled).toBe(true);
    expect(audioBtn.textContent).toBe('音频: 不可用');
    expect(volBtn.hidden).toBe(true);
    expect(popover.hidden).toBe(true);

    // Verify zero U+00B7 middle dots across all audio i18n keys in zh-CN and en.
    const audioKeys = [
      'stage.audioOn',
      'stage.audioOff',
      'stage.audioNa',
      'stage.audioOnTitle',
      'stage.audioOffTitle',
      'stage.audioNaTitle',
      'stage.audioVolumeLabel',
      'stage.audioVolumeTitle',
      'stage.audioMute',
      'stage.audioUnmute',
      'stage.audioSuspendedHint',
      'stage.audioResumeBtn',
    ] as const;
    for (const loc of ['zh-CN', 'en'] as const) {
      setLocale(loc);
      for (const k of audioKeys) {
        expect(t(k), `${loc}:${k}`).not.toContain('\u00b7');
      }
    }

    stage.dispose();
  });
});
