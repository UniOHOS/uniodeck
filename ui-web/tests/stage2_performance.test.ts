// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { LogConsole } from '../src/components/LogConsole';
import { DeviceBar } from '../src/components/DeviceBar';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { InputBarUtf8 } from '../src/components/InputBarUtf8';
import type { CapabilityManifest } from '../src/api/client';

const event = (i: number) => ({source_id: 1, source: 'HILOG' as const, level: 'INFO' as const,
  level_id: 2, event_seq: i+1, pts_us: BigInt(i), wall_ts_ms: i, pid: 100, line: 'message ' + i});

it('keeps the 50k viewport bounded and coalesces rapid input after hidden ingestion', async () => {
  const logs = new LogConsole();
  logs.element.hidden = true;
  const start = performance.now();
  logs.appendBatch(Array.from({length: 50000}, (_,i) => event(i)));
  expect(logs.element.querySelectorAll('.log-row')).toHaveLength(0);
  logs.element.hidden = false;
  logs.refreshVisible();
  logs.selectRowByIndex(24999);
  expect(logs.element.textContent).toContain('message 24999');
  expect(logs.element.querySelectorAll('.log-row').length).toBeLessThan(100);
  const input = logs.element.querySelector<HTMLInputElement>('.log-keyword-input')!;
  const loaded = performance.now();
  for (const value of ['m','me','mes','message','message 49999']) {
    input.value = value;
    input.dispatchEvent(new Event('input'));
  }
  expect(logs.getFilteredCount()).toBe(50000);
  await vi.waitFor(() => expect(logs.getFilteredCount()).toBe(1));
  const end = performance.now();
  console.info('50k load ms', Math.round(loaded-start), 'filter ms', Math.round(end-loaded));
  expect(end-start).toBeLessThan(4000);
  logs.dispose();
});

it('bounds stored UTF-8 bytes and passes the history cursor', () => {
  const refresh = vi.fn();
  const logs = new LogConsole({onRefresh:refresh});
  const line = '测'.repeat(20000);
  logs.appendBatch(Array.from({length:600},(_,i)=>({...event(i),line})));
  expect(logs.getTotalCount()).toBe(Math.floor(32*1024*1024/60000));
  logs.setHistoryPage(1000, 400, false);
  logs.element.querySelector<HTMLButtonElement>('[data-action=older-logs]')!.click();
  expect(refresh).toHaveBeenCalledWith(400);
  logs.dispose();
});

it('preserves pulse nodes while updating samples', () => {
  const bar = new DeviceBar();
  bar.setPulseHudOpen(true);
  const first = bar.element.querySelector('.pulse-hud-val');
  expect(first).not.toBeNull();
  bar.updateServerStreamStats({inbound_bitrate_kbps:2300,frame_interval_ms_x10:100,inbound_frames_total:7});
  expect(bar.element.querySelector('.pulse-hud-val')).toBe(first);
  expect(bar.element.textContent).toContain('2.30 Mbps');
  bar.updateRenderMeta({clientBitrateKbps: 2300});
  bar.updateServerStreamStats({inbound_bitrate_kbps:0,frame_interval_ms_x10:0,inbound_frames_total:7,
    video_valid:false,audio_valid:true,audio_inbound_kbps:0});
  expect(bar.element.textContent).not.toContain('2.30 Mbps');
  expect(bar.element.textContent).toContain('0 kbps');
  bar.resetRenderMeta();
  bar.updateServerStreamStats(null);
  expect(bar.element.textContent).not.toContain('0 kbps');
  expect(bar.element.textContent).not.toContain('2.30 Mbps');
  bar.dispose();
});

it('drops delayed clipboard and audio results across A to B to A selection', async () => {
  let finish!: (value:string)=>void;
  let activate!: (value:boolean)=>void;
  const caps = {clipboard_bidi:true,audio_loopback:true} as CapabilityManifest;
  const input = new InputBarUtf8({onPullClipboard:()=>new Promise(resolve=>{finish=resolve;})});
  input.bindDevice('fixture-A'); input.setCapabilities(caps);
  input.element.querySelector<HTMLButtonElement>('[data-action=pull-clipboard]')!.click();
  input.bindDevice('fixture-B'); input.bindDevice('fixture-A');
  finish('stale'); await Promise.resolve();
  expect(input.element.querySelector('input')!.value).toBe('');
  const stage = new DualScreenStage({onAudioToggle:()=>new Promise<boolean>(resolve=>{activate=resolve;})});
  stage.setCapabilities(caps);
  const pending = stage.toggleAudio();
  stage.resetSelection(); stage.setCapabilities(caps);
  activate(true); await pending;
  expect(stage.isAudioEnabled).toBe(false);
  stage.dispose(); input.dispose();
});
