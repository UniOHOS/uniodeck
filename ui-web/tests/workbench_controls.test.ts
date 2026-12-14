import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  InputEventKind,
  type CapabilityManifest,
  type InputEventRecord,
  type StreamControlOptions,
} from '../src/api/client';
import { decodePcmS16LeStereo, PcmAudioPlayer } from '../src/audio/pcm_player';
import {
  DOM_CODE_TO_OHOS_KEYCODE,
  DualScreenStage,
  mapClientPointToDisplay,
  mapKeyboardEventToLinuxKeycode,
  mapKeyboardEventToOhosKeycode,
  resolveTransportLinkLabel,
} from '../src/components/DualScreenStage';
import {
  DEFAULT_MINIMAL_REGRESSION_YAML,
  RegressionLifecyclePanel,
} from '../src/components/RegressionLifecyclePanel';
import { SnapshotModal } from '../src/components/SnapshotModal';
import { setLocale } from '../src/i18n';

function makePointerEvent(type: string, x: number, y: number, pointerId = 7): PointerEvent {
  const ev = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: x,
    clientY: y,
  }) as unknown as PointerEvent;
  Object.defineProperty(ev, 'pointerId', { value: pointerId });
  Object.defineProperty(ev, 'pressure', { value: 0.6 });
  return ev;
}

describe('OHOS MultimodalInput keycodes, 1440x3200 stage controls, PCM audio, SnapshotModal, and RegressionLifecyclePanel', () => {
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    setLocale('zh-CN');
  });

  afterEach(() => {
    setLocale('zh-CN');
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it('maps DOM keyboard codes to official HarmonyOS MultimodalInput keycodes and keeps compat export alias', () => {
    expect(mapKeyboardEventToLinuxKeycode).toBe(mapKeyboardEventToOhosKeycode);

    // Digits 0..9 -> 2000..2009
    for (let i = 0; i <= 9; i += 1) {
      expect(DOM_CODE_TO_OHOS_KEYCODE[`Digit${i}`]).toBe(2000 + i);
      expect(mapKeyboardEventToOhosKeycode(new KeyboardEvent('keydown', { code: `Digit${i}` }))).toBe(
        2000 + i,
      );
    }

    // Letters A..Z -> 2017..2042
    for (let idx = 0; idx < 26; idx += 1) {
      const ch = String.fromCharCode(65 + idx);
      expect(DOM_CODE_TO_OHOS_KEYCODE[`Key${ch}`]).toBe(2017 + idx);
    }

    const expectedSpecials: Record<string, number> = {
      Enter: 2054,
      Backspace: 2055,
      Space: 2050,
      Escape: 2070,
      Tab: 2049,
      ArrowUp: 2012,
      ArrowDown: 2013,
      ArrowLeft: 2014,
      ArrowRight: 2015,
      Delete: 2071,
      Comma: 2043,
      Period: 2044,
      Minus: 2057,
      Equal: 2058,
      BracketLeft: 2059,
      BracketRight: 2060,
      Backslash: 2061,
      Semicolon: 2062,
      Quote: 2063,
      Slash: 2064,
      Backquote: 2056,
      Home: 1,
      Back: 2,
      VolumeUp: 16,
      VolumeDown: 17,
      Power: 18,
    };
    for (const [code, ohosCode] of Object.entries(expectedSpecials)) {
      expect(mapKeyboardEventToOhosKeycode(new KeyboardEvent('keydown', { code }))).toBe(ohosCode);
    }
  });

  it('maps 1440x3200 coordinates precisely, emits OHOS hw buttons, pointer-captures drags, and wires stream controls', async () => {
    const inputs: InputEventRecord[] = [];
    const streamControls: StreamControlOptions[] = [];
    const idrRequests: number[] = [];
    const audioToggles: boolean[] = [];

    const stage = new DualScreenStage({
      onInput: (rec) => inputs.push(rec),
      onStreamControl: (opts) => streamControls.push(opts),
      onRequestIdr: (displayId) => idrRequests.push(displayId),
      onAudioToggle: (enabled) => {
        audioToggles.push(enabled);
        return enabled;
      },
    });

    const flagshipCaps: CapabilityManifest = {
      tier: 'TIER_DEV_NATIVE_1',
      display_primary: true,
      display_secondary: true,
      max_fps: 120,
      primary_width: 1440,
      primary_height: 3200,
      secondary_width: 3840,
      secondary_height: 2160,
      audio_loopback: false,
      input_uinput: true,
      utf8_ime: true,
      clipboard_bidi: true,
      atomic_privacy_blank: true,
      kmsg_pstore: true,
      details: [],
    };
    stage.setCapabilities(flagshipCaps);
    stage.setTransportState({ usb_connected: true, wifi_connected: false, active_link: 'usb' });

    expect(stage.primarySurface.resolution).toEqual({ width: 1440, height: 3200 });
    expect(stage.secondarySurface.resolution).toEqual({ width: 3840, height: 2160 });

    // Secondary display pane MUST be strictly hidden by default.
    const secondaryPane = stage.element.querySelector('.screen-pane-secondary') as HTMLDivElement;
    expect(stage.isSecondaryVisible).toBe(false);
    expect(secondaryPane.hidden).toBe(true);

    // Transport badge resolves accurately across links and acks (default zh-CN).
    const transportEl = stage.element.querySelector('.transport-link-badge') as HTMLSpanElement;
    expect(transportEl.textContent).toBe('DevTap 直通');
    stage.applyStreamControlAck({ type: 'stream_control_ack', active_link: 'wifi' });
    expect(transportEl.textContent).toBe('Wi-Fi 加密');
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
        tier: 'TIER_PORTABLE_2A',
      }).label,
    ).toBe('兼容 2A');
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
        tier: 'TIER_PORTABLE_2B',
      }).label,
    ).toBe('USB 高速代理');
    // agent_usb / usb_uds MUST always resolve to USB high-speed agent even if tier is TIER_PORTABLE_2A.
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        tier: 'TIER_PORTABLE_2A',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB 高速代理' });
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'en',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB UDS' });

    // Audio button disabled and labeled unavailable when audio_loopback === false.
    const audioBtn = stage.element.querySelector('[data-audio-available]') as HTMLButtonElement;
    expect(audioBtn.disabled).toBe(true);
    expect(audioBtn.textContent).toBe('音频: 不可用');

    // Enable audio capability and verify click toggles audio + sends stream_control.
    stage.setCapabilities({ ...flagshipCaps, audio_loopback: true });
    expect(audioBtn.disabled).toBe(false);
    expect(audioBtn.textContent).toBe('音频: 关');
    audioBtn.click();
    await Promise.resolve();
    expect(audioToggles).toEqual([true]);
    expect(audioBtn.textContent).toBe('音频: 开');
    expect(streamControls[0]).toEqual({ primary: true, secondary: false, audio: true });

    // Secondary toggle sends stream_control with secondary: true.
    const secBtn = stage.element.querySelector('[data-action="toggle-secondary"]') as HTMLButtonElement;
    expect(secBtn.textContent).toBe('展开副屏');
    secBtn.click();
    expect(stage.isSecondaryVisible).toBe(true);
    expect(secondaryPane.hidden).toBe(false);
    expect(secBtn.textContent).toBe('隐藏副屏');
    expect(streamControls[1]).toEqual({ primary: true, secondary: true, audio: true });

    // Request IDR button sends active display id.
    const idrBtn = stage.element.querySelector('[data-action="request-idr"]') as HTMLButtonElement;
    expect(idrBtn.textContent).toBe('刷新关键帧');
    idrBtn.click();
    expect(idrRequests).toEqual([0]);

    // Hardware shortcut buttons in floating dock emit official OHOS keycodes.
    const expectedHwButtons: Array<[string, number]> = [
      ['返回', 2],
      ['主页', 1],
      ['多任务', 2078],
      ['音量-', 17],
      ['音量+', 16],
      ['电源', 18],
    ];
    const buttons = Array.from(stage.element.querySelectorAll('button'));
    for (const [label, keycode] of expectedHwButtons) {
      inputs.length = 0;
      const btn = buttons.find((b) => b.textContent === label)!;
      expect(btn).toBeDefined();
      btn.click();
      expect(inputs).toHaveLength(2);
      expect(inputs[0]).toMatchObject({ eventKind: InputEventKind.KEY_DOWN, xOrKeycode: keycode });
      expect(inputs[1]).toMatchObject({ eventKind: InputEventKind.KEY_UP, xOrKeycode: keycode });
    }

    // 1440x3200 precise coordinate mapping + pointer capture drag outside canvas.
    inputs.length = 0;
    const rect = {
      left: 10,
      top: 20,
      width: 360,
      height: 800,
      right: 370,
      bottom: 820,
      x: 10,
      y: 20,
      toJSON: () => ({}),
    } as DOMRect;
    expect(mapClientPointToDisplay(190, 420, rect, 1440, 3200)).toEqual({ x: 720, y: 1600 });
    expect(mapClientPointToDisplay(370, 820, rect, 1440, 3200)).toEqual({ x: 1439, y: 3199 });

    vi.spyOn(stage.primarySurface.element, 'getBoundingClientRect').mockReturnValue(rect);
    const captureSpy = vi.fn(() => {
      throw new Error('simulated jsdom capture error');
    });
    (stage.primarySurface.element as unknown as { setPointerCapture: unknown }).setPointerCapture =
      captureSpy;

    stage.primarySurface.element.dispatchEvent(makePointerEvent('pointerdown', 190, 420, 9));
    stage.primarySurface.element.dispatchEvent(makePointerEvent('pointermove', 450, 900, 9));
    stage.primarySurface.element.dispatchEvent(makePointerEvent('pointerup', 450, 900, 9));

    expect(captureSpy).toHaveBeenCalledWith(9);
    expect(inputs.map((i) => i.eventKind)).toEqual([
      InputEventKind.TOUCH_DOWN,
      InputEventKind.TOUCH_MOVE,
      InputEventKind.TOUCH_UP,
    ]);
    expect(inputs[0]).toMatchObject({ xOrKeycode: 720, yOrScancode: 1600 });
    expect(inputs[1]).toMatchObject({ xOrKeycode: 1439, yOrScancode: 3199 });
    expect(inputs[2]).toMatchObject({ xOrKeycode: 1439, yOrScancode: 3199 });
    expect(stage.primarySurface.element.querySelectorAll('.touch-ripple').length).toBeGreaterThan(0);

    stage.dispose();
  });

  it('decodes 48 kHz S16LE stereo PCM frames and schedules them on Web Audio API', async () => {
    const pcm = new Uint8Array(8); // 2 stereo sample frames
    const view = new DataView(pcm.buffer);
    view.setInt16(0, 16384, true); // L0 = 0.5
    view.setInt16(2, -16384, true); // R0 = -0.5
    view.setInt16(4, 32767, true); // L1 ~ 1.0
    view.setInt16(6, -32768, true); // R1 = -1.0

    const decoded = decodePcmS16LeStereo(pcm);
    expect(decoded.frameCount).toBe(2);
    expect(decoded.left[0]).toBeCloseTo(0.5, 4);
    expect(decoded.right[0]).toBeCloseTo(-0.5, 4);
    expect(decoded.right[1]).toBeCloseTo(-1.0, 4);

    const startedAt: number[] = [];
    const mockCtx = {
      state: 'running',
      currentTime: 1.0,
      destination: {},
      resume: vi.fn(async () => {}),
      suspend: vi.fn(async () => {}),
      close: vi.fn(async () => {}),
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
        onended: null,
        connect: vi.fn(),
        disconnect: vi.fn(),
        start: vi.fn((when: number) => startedAt.push(when)),
        stop: vi.fn(),
      })),
    };

    const player = new PcmAudioPlayer({
      audioContextFactory: () => mockCtx as unknown as AudioContext,
    });
    expect(player.pushPcmS16Le(pcm)).toBe(false); // disabled initially

    expect(await player.setEnabled(true)).toBe(true);
    expect(player.pushPcmS16Le(pcm)).toBe(true);
    expect(startedAt.length).toBe(1);
    expect(player.totalFramesPlayed).toBe(2);

    player.dispose();
    expect(mockCtx.close).toHaveBeenCalledTimes(1);
  });

  it('opens SnapshotModal with objectURL cleanup on close and displays privacy notice when blanked', () => {
    const createMock = vi.fn(() => 'blob:mock-snapshot-url');
    const revokeMock = vi.fn();
    URL.createObjectURL = createMock;
    URL.revokeObjectURL = revokeMock;

    const modal = new SnapshotModal();
    document.body.appendChild(modal.element);

    modal.showSnapshot({
      blob: new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: 'image/png' }),
      capture: {
        image_path: '/state/captures/snap_01.png',
        image_url: '/api/v1/devices/ohos-dev-01/captures/snap_01.png',
        ui_tree_path: null,
        width: 1440,
        height: 3200,
        privacy_blanked: false,
        visual_anomaly: null,
      },
      deviceId: 'ohos-dev-01',
    });

    expect(modal.isOpen).toBe(true);
    expect(modal.activeObjectUrl).toBe('blob:mock-snapshot-url');
    expect(modal.element.textContent).toContain('1440x3200');
    expect(modal.element.textContent).toContain('画面检测: 正常');

    setLocale('en');
    expect(modal.element.textContent).toContain('Visual Check: OK');
    setLocale('zh-CN');

    modal.close();
    expect(modal.isOpen).toBe(false);
    expect(modal.activeObjectUrl).toBeNull();
    expect(revokeMock).toHaveBeenCalledWith('blob:mock-snapshot-url');

    modal.showPrivacyNotice();
    expect(modal.isOpen).toBe(true);
    expect(modal.element.textContent).toContain('当前处于锁屏/隐私保护态，未暴露画面');

    modal.dispose();
  });

  it('runs regression YAML, executes power_guard/wait_substate, and requires secondary confirmation before reboot', async () => {
    const onRunRegression = vi.fn(async () => ({
      device_id: 'demo',
      build_tag: 'build-local-check',
      run_id: 'run_ui_01',
      status: 'PASS',
      passed: 2,
      failed: 0,
      crash_delta: 0,
      avc_delta: 0,
      report_path: '/state/reports/run_ui_01.json',
    }));
    const onLifecycleOp = vi.fn(async (op: string) => ({
      ok: true,
      substate: op === 'reboot' ? 'REBOOTING_WAIT' : 'HMOS_ONLINE',
      detail: `${op} executed`,
    }));

    const panel = new RegressionLifecyclePanel({ onRunRegression, onLifecycleOp });
    panel.setTarget('demo');
    document.body.appendChild(panel.element);

    const textarea = panel.element.querySelector('textarea') as HTMLTextAreaElement;
    expect(textarea.value).toBe(DEFAULT_MINIMAL_REGRESSION_YAML);

    const runBtn = panel.element.querySelector('[data-action="run-regression"]') as HTMLButtonElement;
    expect(runBtn.textContent).toBe('运行回归测试');
    runBtn.click();
    await vi.waitFor(() => expect(panel.element.textContent).toContain('run_ui_01'));
    expect(onRunRegression).toHaveBeenCalledTimes(1);
    expect(panel.element.textContent).toContain('/state/reports/run_ui_01.json');

    // power_guard defaults unattended_mode to false.
    const cb = panel.element.querySelector('input[type="checkbox"]') as HTMLInputElement;
    expect(cb.checked).toBe(false);
    (panel.element.querySelector('[data-action="power-guard"]') as HTMLButtonElement).click();
    await vi.waitFor(() => expect(onLifecycleOp).toHaveBeenCalledTimes(1));
    expect(onLifecycleOp).toHaveBeenLastCalledWith('power_guard', { unattended_mode: false });

    // wait_substate
    (panel.element.querySelector('[data-action="wait-substate"]') as HTMLButtonElement).click();
    await vi.waitFor(() => expect(onLifecycleOp).toHaveBeenCalledTimes(2));
    expect(onLifecycleOp).toHaveBeenLastCalledWith('wait_substate', {
      target_substate: 'HMOS_ONLINE',
      timeout_ms: 15000,
    });

    // Reboot MUST show secondary confirmation bar and NOT invoke onLifecycleOp on first click.
    (panel.element.querySelector('[data-action="reboot"]') as HTMLButtonElement).click();
    expect(onLifecycleOp).toHaveBeenCalledTimes(2);
    const confirmBar = panel.element.querySelector('.rl-confirm-bar') as HTMLDivElement;
    expect(confirmBar.hidden).toBe(false);

    (panel.element.querySelector('[data-action="confirm-reboot"]') as HTMLButtonElement).click();
    await vi.waitFor(() => expect(onLifecycleOp).toHaveBeenCalledTimes(3));
    expect(onLifecycleOp).toHaveBeenLastCalledWith('reboot', { target: 'REBOOTING_WAIT' }, 'demo');
    expect(confirmBar.hidden).toBe(true);

    panel.dispose();
  });
});

for (const scenario of ['normal', 'target', 'switch', 'return', 'language', 'double', 'close', 'failure']) {
  it('binds reboot confirmation to its snapshot / ' + scenario, async () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const onLifecycleOp = vi.fn(async () => {
      await pending;
      if (scenario === 'failure') throw new Error('failed');
      return { ok: true, substate: 'REBOOTING_WAIT', detail: 'late response' };
    });
    const panel = new RegressionLifecyclePanel({ onLifecycleOp });
    panel.setTarget('A');
    panel.openLifecycleSheet();
    const sheet = panel.lifecycleSheetElement;
    const click = (name: string) => sheet.querySelector<HTMLButtonElement>('[data-action="' + name + '"]')!.click();
    click('reboot');
    const select = sheet.querySelector<HTMLSelectElement>('select:disabled')!;
    expect(select.value).toBe('REBOOTING_WAIT');
    if (scenario === 'target') { select.value = 'RECOVERY'; select.dispatchEvent(new Event('change')); }
    if (scenario === 'switch' || scenario === 'return') panel.setTarget('B');
    if (scenario === 'return') panel.setTarget('A');
    if (scenario === 'language') {
      const confirmation = sheet.querySelector('.rl-confirm-text')!;
      expect(confirmation.textContent).toMatch(/确认继续？$/);
      setLocale('en');
      expect(confirmation.textContent).toContain('REBOOTING_WAIT');
      expect(confirmation.textContent).toMatch(/Continue\?$/);
    }
    click('confirm-reboot');
    if (scenario === 'double') click('confirm-reboot');
    if (scenario === 'close') panel.closeLifecycleSheet();
    finish(); await pending; await Promise.resolve();
    if (scenario === 'failure') click('confirm-reboot');
    if (['switch', 'return', 'target'].includes(scenario)) expect(onLifecycleOp).not.toHaveBeenCalled();
    else {
      expect(onLifecycleOp).toHaveBeenCalledTimes(1);
      expect(onLifecycleOp).toHaveBeenCalledWith('reboot', { target: 'REBOOTING_WAIT' }, 'A');
    }
    if (scenario === 'close') expect(sheet.textContent).not.toContain('late response');
    panel.dispose(); setLocale('zh-CN');
  });
}
