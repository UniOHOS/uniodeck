import { expect, it } from 'vitest';
import { setLocale } from '../src/i18n';
import { streamMetrics } from '../src/components/streamMetrics';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import { LogConsole } from '../src/components/LogConsole';
import { updateIcon } from '../src/components/icons';

function luminance(hex: string) {
  const rgb = hex.match(/[0-9a-f]{2}/ig)!.map(v => parseInt(v, 16) / 255)
    .map(x => x <= .04045 ? x / 12.92 : ((x + .055) / 1.055) ** 2.4);
  return .2126 * rgb[0]! + .7152 * rgb[1]! + .0722 * rgb[2]!;
}

it('keeps ordinary text and action states legible on both palettes', () => {
  const proc = (globalThis as unknown as { process: { getBuiltinModule: (name: string) => {
    readFileSync: (path: string, encoding: string) => string;
  } } }).process;
  const css = proc.getBuiltinModule('node:fs').readFileSync('src/styles/workbench.css', 'utf8');
  const colors = new Map<string, string>();
  for (const root of [':root {', ":root[data-theme='light'] {"]) {
    const block = css.split(root)[1]!.split('}')[0]!;
    for (const [, key, value] of block.matchAll(/--([\w-]+): (#[0-9a-f]{6});/gi)) colors.set(key!, value!);
    const check = (text: string, bg: string) => {
      const a = luminance(colors.get(text)!), b = luminance(colors.get(bg)!);
      expect((Math.max(a, b) + .05) / (Math.min(a, b) + .05), root + text + '/' + bg).toBeGreaterThanOrEqual(4.5);
    };
    for (const bg of ['bg-canvas', 'bg-surface-1', 'bg-surface-2', 'bg-surface-3']) {
      for (const key of ['text-primary', 'text-secondary', 'text-tertiary', 'green', 'red', 'amber', 'accent-text']) check(key, bg);
    }
    for (const state of ['fill', 'hover', 'pressed']) check('action-on-fill', 'action-' + state);
  }
});

it('does not replace invalid or stale inbound telemetry with plausible local numbers', () => {
  const local = { bitrateKbps: 3000, frameIntervalMs: 22, decodeRenderMs: 0 };
  const server = { inbound_bitrate_kbps: 0, inbound_frames_total: 0, frame_interval_ms_x10: 0 };
  for (const lang of ['en', 'zh-CN'] as const) {
    setLocale(lang);
    expect(streamMetrics(null, local).rate).toEqual([lang === 'en' ? 'Local estimate' : '本地估算', '3.00 Mbps']);
    const bad = streamMetrics({ ...server, video_valid: false }, local);
    expect([bad.rate[1], bad.interval[1], bad.decode[1]]).toEqual(['—', '—', '0.00 ms']);
    expect(streamMetrics(server, local).interval[1]).toBe('0.0 ms');
    expect(streamMetrics({ ...server, stale: true }, local).rate[1]).toMatch(/^0 kbps \(.+\)$/);
  }
});

it('preserves the focused accessible control across icon changes', () => {
  const button = document.createElement('button');
  button.setAttribute('aria-label', 'Capture');
  document.body.append(button);
  button.focus();
  for (const variant of ['outline', 'filled', 'duotone'] as const) {
    updateIcon(button, 'camera', 18, variant);
    expect(document.activeElement).toBe(button);
    expect(button.querySelectorAll('svg[aria-hidden=true]')).toHaveLength(1);
    expect(button.getAttribute('aria-label')).toBe('Capture');
  }
  button.remove();
});

it('uses one tab stop, preserves the original event and moves keyboard focus by row', () => {
  const logs = new LogConsole();
  document.body.append(logs.element);
  const line = '04-12 14:41:10.130  2420  2489 I C01400/DPU: VSync';
  logs.appendBatch([1, 2].map(i => ({ line, wall_ts_ms: i, event_seq: i, pts_us: BigInt(i),
    source: 'HILOG', level: 'INFO', source_id: 1, level_id: 2 })));
  const stop = () => logs.element.querySelectorAll<HTMLElement>('.log-row[tabindex="0"]');
  expect(stop()).toHaveLength(1);
  expect(stop()[0]!.querySelector('.log-col-msg')?.textContent).toBe('VSync');
  expect(stop()[0]!.title).toBe(line);
  stop()[0]!.focus();
  stop()[0]!.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
  expect(stop()).toHaveLength(1);
  expect(document.activeElement).toBe(stop()[0]);
  expect(stop()[0]!.dataset['entryIdx']).toBe('1');
  logs.dispose();
  logs.element.remove();
});

it('clears the inspector timing when the next decoder does not report a duration', () => {
  const panel = new TelemetryPanel();
  const timing = panel.element.querySelectorAll('.telemetry-stream-item')[2]!;
  panel.setClientRenderStats({ clientDroppedFrames: 0, decodeRenderMs: 0 });
  expect(timing.textContent).toContain('0.00 ms');
  panel.setClientRenderStats({ clientDroppedFrames: 0, decodeRenderMs: NaN });
  expect(timing.textContent).toContain('—');
  expect(timing.textContent).not.toContain('0.00 ms');
  panel.dispose();
});
