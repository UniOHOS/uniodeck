// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { LogConsole } from '../src/components/LogConsole';
import { ForensicDrawer } from '../src/components/ForensicDrawer';
import { ConsoleFaultsWorkspace } from '../src/components/ConsoleFaultsWorkspace';
import { setLocale } from '../src/i18n';

it('merges history with live delivery without losing any same-tick occurrences', () => {
  const logs = new LogConsole();
  const events = Array.from({ length: 200 }, (_, i) => ({
    source: 'KMSG' as const, source_id: 2, level_id: 2, level: 'INFO' as const,
    event_seq: i + 1, stream_epoch: 1, pts_us: 1n, wall_ts_ms: 50, line: 'duplicate',
  }));
  events.slice(100).forEach(e => logs.append(e));
  logs.mergeHistory(events);
  expect(logs.getFilteredEntries().map(e => e.event_seq)).toEqual(events.map(e => e.event_seq));
  logs.dispose();
});

it('does not display a clean diagnostic for failed reads or partial archives', async () => {
  setLocale('en');
  const logs = new LogConsole();
  const failed = async () => { throw new Error('denied'); };
  const workspace = new ConsoleFaultsWorkspace({ logConsole: logs, onListFaultLogs: failed, onGetPstore: failed });
  workspace.setTargetDevice('fixture');
  await workspace.refreshFaultLogs();
  await workspace.refreshPstore();
  expect(workspace.element.textContent?.match(/access denied/g)).toHaveLength(2);
  expect(workspace.element.textContent).not.toContain('No Crashes');
  const drawer = new ForensicDrawer();
  drawer.setBundle({ partial: true, bundle_id: 'mock', bundle_dir: '', summary_path: '', shareable_dir: '',
    raw_private_dir: '', sha256sums_path: '', redaction_timeline: {media_status: 'failed', media_error: 'media_export_failed'} });
  expect(drawer.element.textContent).toContain('media_export_failed');
  drawer.dispose(); workspace.dispose(); logs.dispose();
  setLocale('zh-CN');
});

it('retries a failed fault list once after locale changes and shows one empty state', async () => {
  const logs = new LogConsole();
  const read = vi.fn(async () => ({ device_id: 'fixture', live_read: false, simulated: true, entries: [] }))
    .mockRejectedValueOnce(new Error('denied'));
  const workspace = new ConsoleFaultsWorkspace({ logConsole: logs, onListFaultLogs: read });
  workspace.setTargetDevice('fixture');
  await workspace.refreshFaultLogs();
  const list = workspace.element.querySelector('.fault-list-scroll')!;
  const retry = list.querySelector<HTMLButtonElement>('.diagnostic-notice button')!;
  setLocale('en');
  expect(retry.textContent).toBe('Retry');
  setLocale('zh-CN');
  expect(retry.textContent).toBe('重试');
  retry.click();
  expect(list.contains(retry)).toBe(false);
  await vi.waitFor(() => expect(list.querySelector('.empty-title')).not.toBeNull());
  expect(read).toHaveBeenCalledTimes(2);
  expect(workspace.element.querySelector('.fault-detail-reader .empty-title')).toBeNull();
  expect(workspace.element.querySelector('.fault-detail-reader .empty-desc')?.textContent).toContain('堆栈');
  workspace.dispose(); logs.dispose();
});
