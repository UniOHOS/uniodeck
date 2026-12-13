import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  InputEventKind,
  type BaselineDiffResponse,
  type ForensicBundleResponse,
  type HumanInterventionSummary,
  type InputEventRecord,
} from '../src/api/client';
import { BaselineDiffView } from '../src/components/BaselineDiffView';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { ForensicDrawer } from '../src/components/ForensicDrawer';
import { LogConsole } from '../src/components/LogConsole';
import { isInputAllowedForGate, TakeoverBanner } from '../src/components/TakeoverBanner';
import { setLocale } from '../src/i18n';

function createPointerEvent(type: string, x: number, y: number, pointerId = 1): PointerEvent {
  const ev = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: x,
    clientY: y,
  }) as unknown as PointerEvent;
  Object.defineProperty(ev, 'pointerId', { value: pointerId });
  Object.defineProperty(ev, 'pressure', { value: 0.75 });
  return ev;
}

describe('TakeoverBanner LeaseGate transitions and DualScreenStage read-only enforcement', () => {
  beforeEach(() => {
    setLocale('zh-CN');
  });

  afterEach(() => {
    setLocale('zh-CN');
  });

  it('enforces exact input permission policy across all 4 LeaseGate states and roles', () => {
    expect(isInputAllowedForGate('STANDALONE_IDLE', 'control')).toBe(true);
    expect(isInputAllowedForGate('HUMAN_OWNED', 'control')).toBe(true);
    expect(isInputAllowedForGate('AI_ACTIVE', 'control')).toBe(false);
    expect(isInputAllowedForGate('DRAINING_ATOMIC', 'control')).toBe(false);

    // Spectator role MUST disable input in every gate state.
    expect(isInputAllowedForGate('STANDALONE_IDLE', 'spectator')).toBe(false);
    expect(isInputAllowedForGate('HUMAN_OWNED', 'spectator')).toBe(false);
    expect(isInputAllowedForGate('AI_ACTIVE', 'spectator')).toBe(false);
    expect(isInputAllowedForGate('DRAINING_ATOMIC', 'spectator')).toBe(false);
  });

  it('blocks all stage inputs during AI_ACTIVE and DRAINING_ATOMIC, and unlocks on HUMAN_OWNED', async () => {
    const emittedInputs: InputEventRecord[] = [];
    const onTakeover = vi.fn();
    const onHandback = vi.fn();

    const stage = new DualScreenStage({
      onInput: (rec) => emittedInputs.push(rec),
    });

    vi.spyOn(stage.primarySurface.element, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 540,
      height: 1200,
      right: 540,
      bottom: 1200,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect);

    const banner = new TakeoverBanner({
      initialRole: 'control',
      onTakeover,
      onHandback,
      onInputPolicyChange: (allowed, reason) => {
        stage.setInteractive(allowed, reason);
      },
    });

    document.body.replaceChildren(banner.element, stage.element);

    // 0) STANDALONE_IDLE -> compact status bar only, no handback input or modal visible.
    const handbackModal = banner.element.querySelector('.handback-modal-backdrop') as HTMLDivElement;
    const handbackTriggerBtn = banner.element.querySelector('[data-action="open-handback"]') as HTMLButtonElement;
    expect(banner.element.dataset['gateState']).toBe('STANDALONE_IDLE');
    expect(handbackTriggerBtn.hidden).toBe(true);
    expect(handbackModal.hidden).toBe(true);

    // 1) AI_ACTIVE -> read-only spectator mode; pointer, wheel, keyboard, and buttons MUST emit 0 events.
    banner.setStatus({
      gate_state: 'AI_ACTIVE',
      external_lease: {
        state: 'held_by_other',
        holder_id: 'session-auto-01',
        device_serial: 'dev-01',
        source_path: '/workspace/research/SESSION-REGISTRY.md',
        observed_at_ms: 1765317000000,
        reason: null,
      },
    });
    const leaseEl = banner.element.querySelector('.external-lease-pill') as HTMLSpanElement;
    expect(leaseEl.hidden).toBe(false);
    expect(leaseEl.dataset['leaseState']).toBe('HELD_BY_OTHER');
    expect(leaseEl.textContent).toContain('其他会话占用');
    expect(leaseEl.textContent).toContain('session-auto-01');
    expect(banner.element.dataset['gateState']).toBe('AI_ACTIVE');
    expect(stage.isInteractive).toBe(false);
    expect(stage.element.dataset['inputLocked']).toBe('true');

    stage.primarySurface.element.dispatchEvent(createPointerEvent('pointerdown', 270, 600));
    stage.primarySurface.element.dispatchEvent(
      new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: 120 }),
    );
    const primaryPane = stage.element.querySelector('.screen-pane-primary') as HTMLElement;
    primaryPane.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, code: 'Enter' }));
    expect(emittedInputs.length).toBe(0);

    // Clicking "Take Over Control" triggers onTakeover callback.
    const takeoverBtn = banner.element.querySelector('button.btn-warning') as HTMLButtonElement;
    expect(takeoverBtn.hidden).toBe(false);
    expect(takeoverBtn.disabled).toBe(false);
    takeoverBtn.click();
    await Promise.resolve();
    expect(onTakeover).toHaveBeenCalledTimes(1);

    // 2) DRAINING_ATOMIC -> still strictly locked while waiting for atomic safe point.
    // WS event omits external_lease; previously observed external_lease MUST NOT be erased!
    banner.setStatus({ gate_state: 'DRAINING_ATOMIC' });
    expect(leaseEl.hidden).toBe(false);
    expect(leaseEl.dataset['leaseState']).toBe('HELD_BY_OTHER');
    expect(leaseEl.textContent).toContain('session-auto-01');
    expect(stage.isInteractive).toBe(false);
    expect(takeoverBtn.disabled).toBe(true);
    stage.primarySurface.element.dispatchEvent(createPointerEvent('pointerdown', 270, 600));
    expect(emittedInputs.length).toBe(0);

    // Verify all remaining ExternalLeaseSnapshot states render accurately.
    banner.setStatus({
      gate_state: 'AI_ACTIVE',
      external_lease: {
        state: 'HELD_BY_SELF',
        holder_id: 'sess-self-42',
        device_serial: 'dev-01',
        source_path: '/workspace/research/SESSION-REGISTRY.md',
        observed_at_ms: 1765317001000,
        reason: null,
      },
    });
    expect(leaseEl.dataset['leaseState']).toBe('HELD_BY_SELF');
    expect(leaseEl.textContent).toContain('sess-self-42');

    banner.setStatus({
      gate_state: 'STANDALONE_IDLE',
      external_lease: {
        state: 'unlocked',
        holder_id: null,
        device_serial: 'dev-01',
        source_path: '/workspace/research/SESSION-REGISTRY.md',
        observed_at_ms: 1765317002000,
        reason: null,
      },
    });
    expect(leaseEl.dataset['leaseState']).toBe('UNCLAIMED');
    expect(leaseEl.textContent).toContain('未占用');

    banner.setStatus({
      gate_state: 'AI_ACTIVE',
      external_lease: {
        state: 'parse_error_fail_closed',
        holder_id: null,
        device_serial: null,
        source_path: '/workspace/research/SESSION-REGISTRY.md',
        observed_at_ms: 1765317003000,
        reason: 'malformed markdown table',
      },
    });
    expect(leaseEl.dataset['leaseState']).toBe('PARSE_ERROR');
    expect(leaseEl.textContent).toContain('malformed markdown table');

    // 3) HUMAN_OWNED -> unlocks stage inputs and renders single handback trigger button (modal starts hidden).
    banner.setStatus({ gate_state: 'HUMAN_OWNED' });
    expect(stage.isInteractive).toBe(true);
    expect(stage.element.dataset['inputLocked']).toBe('false');
    expect(handbackTriggerBtn.hidden).toBe(false);
    expect(handbackModal.hidden).toBe(true);

    stage.primarySurface.element.dispatchEvent(createPointerEvent('pointerdown', 270, 600));
    stage.primarySurface.element.dispatchEvent(createPointerEvent('pointerup', 270, 600));
    primaryPane.dispatchEvent(
      new KeyboardEvent('keydown', { bubbles: true, code: 'Enter', ctrlKey: true }),
    );

    expect(emittedInputs.length).toBe(3);
    expect(emittedInputs[0]).toMatchObject({
      eventKind: InputEventKind.TOUCH_DOWN,
      displayId: 0,
      xOrKeycode: 540,
      yOrScancode: 1200,
    });
    expect(emittedInputs[1]?.eventKind).toBe(InputEventKind.TOUCH_UP);
    expect(emittedInputs[2]).toMatchObject({
      eventKind: InputEventKind.KEY_DOWN,
      xOrKeycode: 2054,
      modifiers: 2,
    });

    // Click "交还给 AI" to open centered handback modal, enter note, and confirm submission.
    handbackTriggerBtn.click();
    expect(handbackModal.hidden).toBe(false);
    const noteInput = banner.element.querySelector('.handback-note-input') as HTMLInputElement;
    const confirmHandbackBtn = banner.element.querySelector('[data-action="confirm-handback"]') as HTMLButtonElement;
    noteInput.value = 'Verified gallery scroll recovery';
    confirmHandbackBtn.click();
    await Promise.resolve();
    expect(onHandback).toHaveBeenCalledWith('Verified gallery scroll recovery');
    expect(handbackModal.hidden).toBe(true);

    const summary: HumanInterventionSummary = {
      device_id: 'dev-01',
      started_at_ms: 1765317100000,
      ended_at_ms: 1765317145000,
      duration_ms: 45000,
      substate_before: 'HMOS_ONLINE',
      substate_after: 'HMOS_ONLINE',
      non_secret_input_count: 14,
      privacy_blanked_intervals: 1,
      window_transitions: ['com.ohos.launcher', 'com.ohos.settings'],
      human_note: 'Verified gallery scroll recovery',
    };
    banner.setSummary(summary);
    const summaryEl = banner.element.querySelector('.intervention-summary') as HTMLDivElement;
    expect(summaryEl.hidden).toBe(false);
    expect(summaryEl.textContent).toContain('45.0s');
    expect(summaryEl.textContent).toContain('非敏输入: 14');
    expect(summaryEl.textContent).toContain('隐私遮蔽时段: 1');
    expect(summaryEl.textContent).toContain('com.ohos.launcher -> com.ohos.settings');

    banner.dispose();
    stage.dispose();
  });

  it('filters virtualized logs, renders forensic bundle paths/timeline, and renders baseline diff verdicts', () => {
    const consoleView = new LogConsole();
    consoleView.appendBatch([
      {
        source_id: 1,
        source: 'HILOG',
        level_id: 2,
        level: 'INFO',
        wall_ts_ms: 1765317000000,
        pts_us: 1000n,
        line: 'Launcher frame ready',
      },
      {
        source_id: 3,
        source: 'AVC',
        level_id: 4,
        level: 'ERROR',
        wall_ts_ms: 1765317001000,
        pts_us: 2000n,
        line: 'avc: denied read on sensor_node',
      },
    ]);
    expect(consoleView.getFilteredCount()).toBe(2);
    consoleView.setFilter({ sources: ['AVC'], minLevel: 'WARN', keyword: 'denied' });
    expect(consoleView.getFilteredCount()).toBe(1);

    const forensic = new ForensicDrawer();
    const backendBundle: ForensicBundleResponse = {
      bundle_id: 'fb-20261210-001',
      bundle_dir: '/state/forensic/fb-20261210-001',
      summary_path: '/state/forensic/fb-20261210-001/SUMMARY.md',
      shareable_dir: '/state/forensic/fb-20261210-001/redacted_shareable',
      raw_private_dir: '/state/forensic/fb-20261210-001/raw_private',
      sha256sums_path: '/state/forensic/fb-20261210-001/SHA256SUMS',
      outer_sha256sums_hash: 'deadbeef1234',
      privacy_blanked_intervals: 1,
      summary_markdown: '# Forensic Summary\n- Crash delta: +0',
      redaction_timeline: {
        bundle_id: 'fb-20261210-001',
        device_id: 'dev-01',
        window_sec: 60,
        actual_coverage_sec: 59.8,
        atomic_privacy_blank: true,
        privacy_intervals: [
          { start_pts_us: 10_000_000, end_pts_us: 14_500_000, reason: 'LOCKSCREEN_PIN' },
        ],
        clips: [
          { filename: 'clip_01.mp4', start_pts_us: 0, end_pts_us: 10_000_000, size_bytes: 1024, sha256_hex: 'aa' },
          { filename: 'clip_02.mp4', start_pts_us: 14_500_000, end_pts_us: 60_000_000, size_bytes: 2048, sha256_hex: 'bb' },
        ],
      },
    };
    forensic.setBundle(backendBundle);
    expect(forensic.element.textContent).toContain('SUMMARY.md');
    expect(forensic.element.textContent).toContain('deadbeef1234');
    expect(forensic.element.textContent).toContain('LOCKSCREEN_PIN');
    expect(forensic.element.textContent).toContain('clip_02.mp4');

    // Backward compatibility fallback for legacy blanked_intervals / clip_file fields.
    forensic.setBundle({
      ...backendBundle,
      bundle_id: 'fb-legacy-002',
      redaction_timeline: {
        blanked_intervals: [
          { start_pts_us: 1_000_000, end_pts_us: 2_000_000, reason: 'LEGACY_BLANK' },
        ],
        clips: [{ clip_file: 'legacy_clip.mp4', start_pts_us: 0, end_pts_us: 1_000_000 }],
      },
    });
    expect(forensic.element.textContent).toContain('LEGACY_BLANK');
    expect(forensic.element.textContent).toContain('legacy_clip.mp4');

    const diffView = new BaselineDiffView();
    const diff: BaselineDiffResponse = {
      device_id: 'dev-01',
      baseline_build: 'build-130-s3.8',
      candidate_build: 'build-130-r4',
      overall_verdict: 'REGRESSION',
      metrics: [
        {
          metric: 'cold_boot_ms',
          unit: 'ms',
          baseline_value: 14200,
          candidate_value: 16800,
          delta_abs: 2600,
          delta_pct: 18.3,
          verdict: 'REGRESSION',
        },
        {
          metric: 'primary_fps_avg',
          unit: 'fps',
          baseline_value: 119.4,
          candidate_value: 119.2,
          delta_abs: -0.2,
          delta_pct: -0.2,
          verdict: 'PASS',
        },
        {
          metric: 'avc_delta',
          baseline_value: 0,
          candidate_value: 1,
          delta_abs: 1,
          delta_pct: null,
          verdict: 'WARN',
        },
      ],
    };
    diffView.setDiff(diff);
    expect(diffView.element.querySelector('.verdict-regression')?.textContent).toBe('退化');
    expect(diffView.element.querySelector('.verdict-pass')?.textContent).toBe('通过');
    expect(diffView.element.querySelector('.verdict-warn')?.textContent).toBe('警告');
    expect((diffView.element.querySelector('.verdict-regression') as HTMLElement)?.dataset['verdict']).toBe('REGRESSION');

    // Switching to English updates all verdicts live.
    setLocale('en');
    expect(diffView.element.querySelector('.verdict-regression')?.textContent).toBe('REGRESSION');
    expect(diffView.element.querySelector('.verdict-pass')?.textContent).toBe('PASS');
    expect(diffView.element.querySelector('.verdict-warn')?.textContent).toBe('WARN');

    consoleView.dispose();
    forensic.dispose();
    diffView.dispose();
  });
});
