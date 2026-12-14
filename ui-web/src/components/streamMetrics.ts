import type { VideoStreamStats } from '../api/client';
import { formatLocalTime, t } from '../i18n';

export const missing = '—';
const measured = (n?: number): n is number => n !== undefined && Number.isFinite(n) && n >= 0;

/** A missing server sample can show a separately labelled local estimate. An invalid
 * server sample must never inherit another stream's numbers. */
export function streamMetrics(server: VideoStreamStats | null, local: {
  bitrateKbps?: number; frameIntervalMs?: number; decodeRenderMs?: number;
}) {
  const valid = server?.video_valid !== false;
  const kbps = server ? server.inbound_bitrate_kbps : local.bitrateKbps;
  const interval = server ? server.frame_interval_ms_x10 / 10 : local.frameIntervalMs;
  const rateText = valid && measured(kbps) ? (kbps >= 1000 ? (kbps / 1000).toFixed(2) + ' Mbps' : kbps + ' kbps') : missing;
  const intervalText = valid && measured(interval) ? interval.toFixed(1) + ' ms' : missing;
  const decodeText = measured(local.decodeRenderMs) ? local.decodeRenderMs.toFixed(2) + ' ms' : missing;
  const stale = server?.stale ? ' (' + t('telemetry.stale') + ')' : '';
  const source = server ? t('telemetry.sample', {
    time: formatLocalTime(server.sampled_at_ms ?? 0), window: server.sample_window_ms ?? missing,
  }) : t('telemetry.local');
  return {
    rate: [t(server ? 'telemetry.streamBitrate' : 'telemetry.local'), rateText + stale],
    interval: [t(server ? 'telemetry.streamInterval' : 'telemetry.localInterval'), intervalText + stale],
    decode: [t('telemetry.streamDecode'), decodeText],
    source,
  } as const;
}
