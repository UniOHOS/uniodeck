// UnioDeck Daemon REST + Binary Multiplexed WebSocket Client (v1.1)
// Conforms to protocol/spec/daemon-api-v1.md and protocol/spec/mux-frame-v1.md.

export const MUX_MAGIC = 0x55;
export const MUX_VERSION = 0x01;
export const MUX_HEADER_LEN = 16;
export const MAX_FRAME_PAYLOAD = 4 * 1024 * 1024;
export const MAX_CONTROL_PAYLOAD = 16 * 1024;
export const INPUT_RECORD_LEN = 24;
export const LOG_SUBHEADER_LEN = 12;
export const MAX_LOG_PAYLOAD_LEN = 65536;
export const TELEMETRY_PAYLOAD_LEN = 32;
export const WS_AUTH_TIMEOUT_MS = 2000;
export const WS_HEARTBEAT_INTERVAL_MS = 15000;

export const FLAG_KEYFRAME = 0x01;
export const FLAG_PRIVACY_BLANK = 0x02;
export const FLAG_EOS = 0x04;
export const VALID_FLAGS_MASK = FLAG_KEYFRAME | FLAG_PRIVACY_BLANK | FLAG_EOS;

export enum MuxChannel {
  CH_CONTROL = 0x00,
  CH_VIDEO_PRIMARY = 0x01,
  CH_VIDEO_SECONDARY = 0x02,
  CH_AUDIO = 0x03,
  CH_INPUT = 0x04,
  CH_LOGS = 0x05,
  CH_TELEMETRY = 0x06,
}

export enum InputEventKind {
  TOUCH_DOWN = 1,
  TOUCH_MOVE = 2,
  TOUCH_UP = 3,
  KEY_DOWN = 4,
  KEY_UP = 5,
  SCROLL = 6,
  ABORT_ALL_TOUCH = 7,
}

export const INPUT_MOD_SHIFT = 1 << 0;
export const INPUT_MOD_CTRL = 1 << 1;
export const INPUT_MOD_ALT = 1 << 2;
export const INPUT_MOD_META = 1 << 3;

export type DeviceTier =
  | 'TIER_UNSPECIFIED'
  | 'TIER_PORTABLE_2A'
  | 'TIER_PORTABLE_2B'
  | 'TIER_DEV_NATIVE_1';

export type DeviceSubstate =
  | 'UNKNOWN'
  | 'OFFLINE'
  | 'OFFLINE_CHARGING'
  | 'FASTBOOT_BOOTLOADER'
  | 'FASTBOOTD'
  | 'STAGE1_ACM'
  | 'RECOVERY'
  | 'REBOOTING_WAIT'
  | 'HMOS_UNAUTHORIZED'
  | 'HMOS_DEPLOYING'
  | 'HMOS_ONLINE'
  | 'HMOS_USB_ABSENT_WIFI_ONLY'
  | 'ERROR';

export const ALL_DEVICE_SUBSTATES: readonly DeviceSubstate[] = [
  'UNKNOWN',
  'OFFLINE',
  'OFFLINE_CHARGING',
  'FASTBOOT_BOOTLOADER',
  'FASTBOOTD',
  'STAGE1_ACM',
  'RECOVERY',
  'REBOOTING_WAIT',
  'HMOS_UNAUTHORIZED',
  'HMOS_DEPLOYING',
  'HMOS_ONLINE',
  'HMOS_USB_ABSENT_WIFI_ONLY',
  'ERROR',
] as const;

export type LeaseGateState =
  | 'STANDALONE_IDLE'
  | 'AI_ACTIVE'
  | 'DRAINING_ATOMIC'
  | 'HUMAN_OWNED';

export type ClientRole = 'control' | 'spectator';

export type CodecOffer = 'webcodecs-h264' | 'mse-fmp4-h264' | 'webgl-yuv420p' | 'mjpeg';

export type NegotiatedVideoMode = 'raw-nal' | 'fmp4-lowlatency' | 'yuv420p-webgl' | 'mjpeg-delta';

export type LogSourceName =
  | 'HILOG'
  | 'KMSG'
  | 'AVC'
  | 'PSTORE'
  | 'UEFILOG'
  | 'RECOVERY'
  | 'AGENT'
  | 'ADAPTER_DIAG';

export const LOG_SOURCE_BY_ID: Readonly<Record<number, LogSourceName>> = {
  1: 'HILOG',
  2: 'KMSG',
  3: 'AVC',
  4: 'PSTORE',
  5: 'UEFILOG',
  6: 'RECOVERY',
  7: 'AGENT',
  8: 'ADAPTER_DIAG',
};

export type LogLevelName = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR' | 'FATAL';

export const LOG_LEVEL_BY_ID: Readonly<Record<number, LogLevelName>> = {
  1: 'DEBUG',
  2: 'INFO',
  3: 'WARN',
  4: 'ERROR',
  5: 'FATAL',
};

export const LOG_LEVEL_RANK: Readonly<Record<LogLevelName, number>> = {
  DEBUG: 1,
  INFO: 2,
  WARN: 3,
  ERROR: 4,
  FATAL: 5,
};

export interface CapabilityItem {
  name: string;
  available: boolean;
  reason: string;
}

export interface CapabilityManifest {
  tier: DeviceTier;
  display_primary: boolean;
  display_secondary: boolean;
  max_fps: number;
  primary_width: number;
  primary_height: number;
  secondary_width: number;
  secondary_height: number;
  audio_loopback: boolean;
  input_uinput: boolean;
  utf8_ime: boolean;
  clipboard_bidi: boolean;
  atomic_privacy_blank: boolean;
  kmsg_pstore: boolean;
  avc_mode?: string;
  details: CapabilityItem[];
}

export interface TransportState {
  usb_connected: boolean;
  wifi_connected: boolean;
  active_link:
    | 'usb'
    | 'usb_uds'
    | 'agent_usb'
    | 'wifi'
    | 'wifi_noise_ik'
    | 'agent_wifi'
    | 'dev_tap'
    | 'serial'
    | 'fastboot'
    | 'none'
    | (string & {});
  wifi_endpoint?: string;
  rtt_ms?: number;
}

export interface PhysicalDisplayHealthSnapshot {
  status: 'unverified' | 'healthy' | 'degraded' | 'physical_display_stall' | (string & {});
  stall_detected: boolean;
  suspected_layer:
    | 'none'
    | 'kernel_dpu_dsi'
    | 'composer_vdi'
    | 'render_service_physical'
    | 'unknown'
    | (string & {});
  window_secs: number;
  dpu_error_count: number;
  dpu_restart_count: number;
  dsi_ulps_error_count: number;
  rs_jank_burst_count: number;
  vsync_error_count: number;
  fence_error_count: number;
  backlight_ramp_detected: boolean;
  virtual_stream_active?: boolean;
  kmsg_pstore_available?: boolean;
  reasons: string[];
  recent_evidence: string[];
}

export interface VideoStreamStats {
  sample_seq?: number;
  sampled_at_ms?: number;
  stream_epoch?: number;
  sample_window_ms?: number;
  video_valid?: boolean;
  audio_valid?: boolean;
  stale?: boolean;
  audio_inbound_kbps?: number;
  audio_inbound_frames_per_sec?: number;
  audio_inbound_frames_total?: number;
  inbound_bitrate_kbps: number;
  frame_interval_ms_x10: number;
  inbound_frames_total: number;
}

export interface DeviceSummary {
  simulated?: boolean;
  device_id: string;
  alias: string;
  adapter: string;
  substate: DeviceSubstate;
  transport: TransportState | string;
  capabilities?: CapabilityManifest;
  lease_state: LeaseGateState;
  physical_display_health?: PhysicalDisplayHealthSnapshot;
  physical_stall_detected?: boolean;
}

export interface TelemetrySnapshot {
  battery_mv: number;
  current_ua: number;
  temp_decidegc: number;
  soc_pct: number;
  dpms_flags: number;
  primary_dpms_on: boolean;
  secondary_dpms_on: boolean;
  brightness_primary: number;
  fps_x10_primary: number;
  fps_x10_secondary: number;
  pd_mv: number;
  pd_ma: number;
  dropped_frames_total: number;
  pts_us: bigint;
}

export interface DeviceStatusResponse {
  device_id?: string;
  simulated?: boolean;
  live_read?: boolean;
  device: DeviceSummary;
  telemetry?: TelemetrySnapshot;
  privacy_state?: PrivacyState;
  physical_display_health?: PhysicalDisplayHealthSnapshot;
  physical_stall_detected?: boolean;
  stream_stats?: VideoStreamStats;
}

export interface PrivacyState {
  blanked: boolean;
  flag_secure?: boolean;
  lockscreen_active?: boolean;
  password_input_focused?: boolean;
  reason?: string;
  pts_us?: bigint | number;
  updated_at_ms?: number;
}

export interface LogEntry {
  event_seq?: number;
  stream_epoch?: number;
  boot_epoch?: number;
  source_clock?: string;
  source_pts_us?: number;
  ingest_mono_us?: number;
  time_quality?: string;
  source_id: number;
  source: LogSourceName;
  level_id: number;
  level: LogLevelName;
  wall_ts_ms: number;
  pts_us: bigint;
  line: string;
  pid?: number;
  tid?: number;
  domain?: string;
  tag?: string;
}

export type FaultLogType =
  | 'cppcrash'
  | 'jscrash'
  | 'appfreeze'
  | 'sysfreeze'
  | 'sanitizer'
  | 'other';

export interface FaultLogEntry {
  id: string;
  filename: string;
  fault_type: FaultLogType;
  process_name: string;
  pid: number | null;
  timestamp_text: string;
  size_bytes: number;
  summary: string;
}

export interface FaultLogListResponse {
  status?: 'complete' | 'unsupported' | 'failed';
  device_id: string;
  live_read: boolean;
  simulated: boolean;
  entries: FaultLogEntry[];
}

export interface FaultLogDetailResponse {
  device_id: string;
  live_read: boolean;
  simulated: boolean;
  filename: string;
  fault_type: FaultLogType;
  process_name: string;
  size_bytes: number;
  truncated: boolean;
  content: string;
}

export interface PstoreFileEntry {
  filename: string;
  size_bytes: number;
  truncated: boolean;
  content: string;
}

export interface PstoreResponse {
  status?: 'complete' | 'unsupported' | 'failed' | 'partial';
  boot_epoch?: number;
  pstore_read?: boolean;
  kmsg_live?: boolean;
  device_id: string;
  live_read: boolean;
  simulated: boolean;
  available: boolean;
  files: PstoreFileEntry[];
}

export type ExternalLeaseState =
  | 'unlocked'
  | 'held_by_self'
  | 'held_by_other'
  | 'parse_error_fail_closed'
  | 'UNLOCKED'
  | 'UNCLAIMED'
  | 'HELD_BY_SELF'
  | 'HELD_BY_OTHER'
  | 'PARSE_ERROR'
  | 'PARSE_ERROR_FAIL_CLOSED';

function validGate(state: unknown): state is LeaseGateState {
  return typeof state === 'string' &&
    ['STANDALONE_IDLE', 'AI_ACTIVE', 'DRAINING_ATOMIC', 'HUMAN_OWNED'].includes(state);
}

function validLease(lease: unknown): lease is ExternalLeaseInfo {
  if (!lease || typeof lease !== 'object' || Array.isArray(lease)) return false;
  const v = lease as Record<string, unknown>;
  return typeof v.state === 'string' && [
    'unlocked', 'held_by_self', 'held_by_other', 'parse_error_fail_closed',
    'UNLOCKED', 'UNCLAIMED', 'HELD_BY_SELF', 'HELD_BY_OTHER',
    'PARSE_ERROR', 'PARSE_ERROR_FAIL_CLOSED',
  ].includes(v.state) && ['reason', 'holder_id', 'source_path', 'device_serial']
    .every(k => v[k] == null || typeof v[k] === 'string') &&
    (v.observed_at_ms === undefined || (typeof v.observed_at_ms === 'number' &&
      Number.isSafeInteger(v.observed_at_ms) && v.observed_at_ms >= 0));
}

function validTarget(id: unknown): id is string {
  return typeof id === 'string' && !!id && id.trim() === id &&
    !['.', '..', '*'].includes(id) && !/[,\x00-\x1f\x7f]/.test(id);
}

export type DaemonProfile = 'offline-simulation-v2' | 'live-dev-v2';

function validSnapshot(value: unknown, deviceId: string, allowLiveRead = false): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const liveReadOk = allowLiveRead
    ? !('live_read' in v) || typeof v.live_read === 'boolean'
    : !('live_read' in v) || v.live_read === false;
  const simulatedOk = allowLiveRead
    ? !('simulated' in v) || typeof v.simulated === 'boolean'
    : !('simulated' in v) || v.simulated === true;
  return (v.device_id === undefined || v.device_id === deviceId) &&
    (v.ok === undefined || v.ok === true) && (v.success === undefined || v.success === true) &&
    v.error == null && (v.truncated === undefined || v.truncated === false) && !('devices' in v) &&
    liveReadOk && simulatedOk &&
    (!('external_lease' in v) || validLease(v.external_lease)) &&
    (!('substate' in v) || ALL_DEVICE_SUBSTATES.includes(v.substate as DeviceSubstate)) &&
    (!('gate_state' in v) || validGate(v.gate_state)) &&
    (!('lease_state' in v) || (validGate(v.lease_state) &&
      (!('gate_state' in v) || v.lease_state === v.gate_state)));
}

function validTelemetry(v: unknown, id: string, allowLiveRead = false): boolean {
  return v == null || (typeof v === 'object' && validSnapshot(v, id, allowLiveRead) &&
    !('device' in v || 'telemetry' in v || 'gate_state' in v || 'lease_state' in v || 'external_lease' in v));
}

function validSummary(v: DeviceSummary, id: string, allowLiveRead = false): boolean {
  return validTarget(id) && validSnapshot(v, id, allowLiveRead) && v.device_id === id && !('device' in v) &&
    validGate(v.lease_state) && ALL_DEVICE_SUBSTATES.includes(v.substate) &&
    (!('telemetry' in v) || validTelemetry(v.telemetry, id, allowLiveRead));
}

// The daemon flattens its summary and also sends a nested copy. Compare
// the scalar telemetry fields independently of JSON property order.
function sameTelemetry(a: object, b: object): boolean {
  return Object.keys(a).length === Object.keys(b).length &&
    Object.entries(a).every(([key, value]) => Object.hasOwn(b, key) && Reflect.get(b, key) === value);
}

function validStatus(v: DeviceStatusResponse, id: string, allowLiveRead = false): boolean {
  return validSnapshot(v, id, allowLiveRead) && validSummary(v.device, id, allowLiveRead) &&
    validTelemetry(v.telemetry, id, allowLiveRead) &&
    (!v.telemetry || !('telemetry' in v.device) || !v.device.telemetry ||
      sameTelemetry(v.telemetry, v.device.telemetry as object)) &&
    !('external_lease' in v && 'external_lease' in v.device) &&
    (!('substate' in v) || v.substate === v.device.substate) &&
    (!('gate_state' in v) || v.gate_state === v.device.lease_state) &&
    (!('lease_state' in v) || v.lease_state === v.device.lease_state);
}

function validTakeover(v: TakeoverStatusResponse, id: string, allowLiveRead = false): boolean {
  return validTarget(id) && validSnapshot(v, id, allowLiveRead) && v.device_id === id &&
    !('device' in v || 'telemetry' in v) && validGate(v.gate_state) && validLease(v.external_lease);
}

export interface ExternalLeaseInfo {
  state: ExternalLeaseState;
  holder_id?: string | null;
  device_serial?: string | null;
  source_path?: string | null;
  observed_at_ms?: number;
  reason?: string | null;
}

export interface HumanInterventionSummary {
  device_id: string;
  started_at_ms: number;
  ended_at_ms: number;
  duration_ms: number;
  substate_before: DeviceSubstate | string;
  substate_after: DeviceSubstate | string;
  non_secret_input_count: number;
  privacy_blanked_intervals: number;
  window_transitions: string[];
  human_note: string;
}

export interface TakeoverStatusResponse {
  live_read?: boolean;
  device_id?: string;
  gate_state: LeaseGateState;
  active_atomic_ops?: number;
  drained_immediately?: boolean;
  external_lease?: ExternalLeaseInfo;
  last_summary?: HumanInterventionSummary | null;
}

export interface RedactionInterval {
  start_pts_us: number;
  end_pts_us: number;
  start_wall_ms?: number;
  end_wall_ms?: number;
  reason: string;
}

export interface RedactionClip {
  filename?: string;
  clip_file?: string;
  start_pts_us: number;
  end_pts_us: number;
  duration_ms?: number;
  size_bytes?: number;
  sha256_hex?: string;
}

export interface RedactionTimeline {
  capture_window?: { start_mono_us: number; end_mono_us: number; end_wall_ms: number };
  media_status?: 'complete' | 'failed' | 'empty' | 'redacted' | 'disabled';
  media_error?: string | null;
  pstore_status?: string;
  bundle_id?: string;
  device_id?: string;
  window_sec?: number;
  actual_coverage_sec?: number;
  ring_empty_reason?: string | null;
  atomic_privacy_blank?: boolean;
  privacy_intervals?: RedactionInterval[];
  blanked_intervals?: RedactionInterval[];
  clips?: RedactionClip[];
}

export interface ForensicBundleResponse {
  partial?: boolean;
  bundle_id: string;
  bundle_dir: string;
  summary_path: string;
  shareable_dir: string;
  raw_private_dir: string;
  sha256sums_path: string;
  outer_sha256sums_hash?: string;
  privacy_blanked_intervals?: number;
  physical_display_health?: PhysicalDisplayHealthSnapshot;
  physical_stall_detected?: boolean;
  ring_empty_reason?: string | null;
  summary_markdown?: string;
  redaction_timeline_path?: string;
  redaction_timeline?: RedactionTimeline;
  physical_optical_summary?: Record<string, unknown> | null;
}

export interface PhysicalCameraInfo {
  camera_id: string;
  fingerprint: string;
  name: string;
  backend: string;
  device_path: string;
  available: boolean;
}

export interface NormalizedPoint {
  x: number;
  y: number;
}

export interface OpticalCornerQuad {
  tl: NormalizedPoint;
  tr: NormalizedPoint;
  br: NormalizedPoint;
  bl: NormalizedPoint;
}

export interface OpticalCalibration {
  device_id: string;
  camera_id: string;
  camera_fingerprint: string;
  quad: OpticalCornerQuad;
  target_width: number;
  target_height: number;
  area_ratio: number;
  updated_at_ms: number;
}

export interface OpticalCalibrationResponse {
  ok?: boolean;
  calibrated: boolean;
  calibration: OpticalCalibration | null;
}

export type OpticalVerdict =
  | 'normal_screen_off'
  | 'uncalibrated'
  | 'match'
  | 'physical_black_screen'
  | 'physical_frozen_or_te_stall'
  | 'physical_artifact_or_mismatch';

export interface OpticalInspectionMetrics {
  norm_ssim: number;
  edge_ncc: number;
  dhash_hamming: number;
  physical_mean_luma: number;
  physical_frozen: boolean;
  temporal_mad: number;
  temporal_dhash_hamming: number;
  temporal_ssim: number;
  reprojection_error_px?: number | null;
}

export interface OpticalSnapshotResponse {
  ok: boolean;
  available: boolean;
  calibrated: boolean;
  camera_id?: string | null;
  camera_name?: string | null;
  camera_backend?: string | null;
  raw_image_path: string;
  raw_image_url?: string | null;
  rectified_image_path: string;
  rectified_image_url?: string | null;
  virtual_image_path?: string | null;
  virtual_image_url?: string | null;
  metrics?: OpticalInspectionMetrics | null;
  verdict: OpticalVerdict;
  physical_anomaly_detected: boolean;
  reason: string;
}

export type BaselineVerdict = 'PASS' | 'WARN' | 'REGRESSION' | 'INCONCLUSIVE';

export interface BaselineMetricDiff {
  metric: string;
  category?: string;
  unit?: string;
  baseline_value: number;
  candidate_value: number;
  delta_abs: number;
  delta_pct: number | null;
  verdict: BaselineVerdict;
  detail?: string;
}

export interface BaselineDiffResponse {
  ok?: boolean;
  simulated?: boolean;
  device_id: string;
  baseline_build: string;
  candidate_build: string;
  overall_verdict: BaselineVerdict;
  generated_at_ms?: number;
  metrics: BaselineMetricDiff[];
}

export interface UiActRequest {
  action:
    | 'tap'
    | 'double_tap'
    | 'long_press'
    | 'swipe'
    | 'key'
    | 'utf8_text'
    | 'clipboard_get'
    | 'clipboard_set'
    | 'wait_element';
  display_id?: number;
  x?: number;
  y?: number;
  x2?: number;
  y2?: number;
  duration_ms?: number;
  keycode?: number;
  text?: string;
  preserve_clipboard?: boolean;
  selector?: string;
  timeout_ms?: number;
}

export interface UiActResponse {
  ok: boolean;
  elapsed_ms?: number;
  text?: string;
  error_code?: string;
  detail?: string;
  error?: string;
}

export interface ShellRequest {
  command: string;
  timeout_ms?: number;
}

export interface ShellResponse {
  exit_code: number;
  stdout_summary: string;
  stderr_summary: string;
  full_output_path?: string;
  timed_out?: boolean;
}

export interface CaptureRequest {
  display_id?: number;
  include_ui_tree?: boolean;
}

export interface CaptureResponse {
  image_path: string;
  image_url?: string;
  ui_tree_path: string | null;
  width: number;
  height: number;
  privacy_blanked: boolean;
  visual_anomaly: string | null;
}

export interface RegressionRequest {
  suite_path?: string;
  suite_yaml?: string;
  build_tag: string;
  cold_boot_ms?: number;
  crash_delta?: number;
  avc_delta?: number;
}

export interface RegressionResponse {
  suite_name?: string;
  steps?: unknown[];
  capture?: unknown;
  stage_count?: number;
  metric_count?: number;
  result_sha256?: string;
  duration_ms?: number;
  device_id: string;
  build_tag: string;
  complete?: boolean;
  skipped?: number;
  recovery?: string;
  ok?: boolean;
  simulated?: boolean;
  run_id: string;
  status: string;
  passed: number;
  failed: number;
  crash_delta: number;
  avc_delta: number;
  report_path: string;
}

type Evidence = Record<string, unknown>;
function recordOf(value: unknown): value is Evidence {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}
function sample(row: unknown, start: number, end: number): row is [number, number, number, number] {
  if (!Array.isArray(row) || row.length !== 4) return false;
  const [value, wall, pts, display] = row;
  return count(value) && count(wall) && start <= wall && wall <= end && count(pts) && pts > 0 && display === 0;
}

// Mirrors core outcome::coverage_ok. A modeled battery observation cannot
// stand in for a boot measurement, or vice versa.
function covered(r: RegressionResponse): boolean {
  const { capture: c, steps } = r;
  if (!recordOf(c) || !Array.isArray(steps) || !steps.length ||
      steps.length !== r.passed || r.stage_count !== 1 || typeof r.simulated !== 'boolean') return false;
  const { start, end, stage, samples, plan } = c;
  if (!count(start) || !start || !count(end) || end <= start ||
      !Array.isArray(stage) || stage.length !== 4 || !count(stage[0]) ||
      !count(stage[3]) || !stage[3] || stage[3] > end - start ||
      !recordOf(samples) || Object.keys(samples).length !== r.metric_count ||
      !Array.isArray(plan) || plan.length !== steps.length) return false;

  const battery = stage[1] === 'REGRESSION_START' && stage[2] === 'REGRESSION_DONE';
  let soc = 0;
  if (battery) {
    const { soc_pct: charge, battery_mv: voltage } = samples;
    if (!r.simulated || c.source !== 'battery-model-in-run-v1' || r.metric_count !== 2 ||
        !sample(charge, start, end) || !sample(voltage, start, end) ||
        charge[1] !== voltage[1] || charge[2] !== voltage[2] ||
        ('duration_ms' in r && r.duration_ms !== stage[3])) return false;
    soc = charge[0];
    const mv = voltage[0];
    if (soc > 100000 || soc % 1000 || mv < 2000000 || mv > 5500000 || mv % 1000) return false;
  } else {
    const fps = samples.fps_primary;
    if (stage[1] !== 'REBOOTING_WAIT' || stage[2] !== 'HMOS_ONLINE' || r.metric_count !== 1 ||
        !sample(fps, start, end) || !fps[0] || fps[0] > 1000000) return false;
  }
  let observed = false;
  for (const [i, entry] of plan.entries()) {
    const row = steps[i];
    if (!Array.isArray(entry) || entry.length !== 3 || !recordOf(row)) return false;
    const [action, name, fields] = entry;
    if (typeof action !== 'string' || !action.trim() || typeof name !== 'string' ||
        !recordOf(fields) || row.index !== i || row.name !== name || row.action !== action ||
        row.ok !== true || row.skipped !== false ||
        ('elapsed_ms' in row && !count(row.elapsed_ms))) return false;
    if (!battery) {
      if (action === 'cold_boot') observed = true;
      continue;
    }
    if (Object.keys(fields).length !== 1) return false;
    const raw = action === 'sleep' ? fields.duration_ms : fields.min_soc_pct;
    if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) return false;
    if (action === 'sleep' && Number(raw) <= 30000) continue;
    if (action !== 'assert_telemetry' || Number(raw) * 1000 > soc) return false;
    observed = true;
  }
  return observed;
}

// core outcome::commitment sorts object keys recursively, including numeric
// keys. Serialize directly so JS property enumeration cannot reorder them.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (recordOf(value)) {
    // Rust string order follows Unicode scalar values, not UTF-16 code units.
    const keys = Object.keys(value).sort((a, b) => {
      const left = Array.from(a), right = Array.from(b);
      for (let i = 0; i < Math.min(left.length, right.length); i++) {
        const delta = left[i]!.codePointAt(0)! - right[i]!.codePointAt(0)!;
        if (delta) return delta;
      }
      return left.length - right.length;
    });
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}

async function verifiedRun(r: RegressionResponse): Promise<boolean> {
  if (Object.keys(r).some(k => k.startsWith('reported_')) ||
      ('ok' in r && r.ok !== true) || r.status !== 'pass' || r.complete !== true ||
      !['verified', 'not_required'].includes(r.recovery ?? '') ||
      typeof r.run_id !== 'string' || !r.run_id.trim() ||
      typeof r.suite_name !== 'string' || !r.suite_name.trim() ||
      !count(r.passed) || !r.passed || r.failed !== 0 || r.skipped !== 0 ||
      r.crash_delta !== 0 || !count(r.avc_delta) || typeof r.result_sha256 !== 'string' ||
      !covered(r)) return false;
  const fields = [r.device_id, r.build_tag, r.suite_name, r.run_id, r.status, r.complete,
    r.recovery, r.passed, r.failed, r.skipped, r.crash_delta, r.avc_delta,
    r.simulated, r.steps, r.stage_count, r.metric_count, r.capture];
  try {
    const bytes = new TextEncoder().encode(canonical(fields));
    const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('') === r.result_sha256;
  } catch {
    return false; // No Web Crypto or unsupported input. Never trust the wire flag alone.
  }
}

// Use the daemon's Unicode White_Space set (including U+0085).
export function regressionBuildTag(raw: string): string {
  return typeof raw === 'string' ? raw.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '') : '';
}

export function validRegressionTarget(id: unknown): id is string {
  return validTarget(id) && !/[\x80-\x9f]/.test(id);
}

// Also used for direct component callbacks. Snapshot before awaiting the digest.
export async function checkedRegression(result: RegressionResponse, id: string, tag: string): Promise<RegressionResponse> {
  if (!validRegressionTarget(id) || !tag || tag !== regressionBuildTag(tag) || !result || result.device_id !== id || result.build_tag !== tag ||
      'device' in result || 'devices' in result || ('error' in result && result.error != null) ||
      ('truncated' in result && result.truncated !== false) ||
      ('success' in result && result.success !== true)) {
    throw new Error('Invalid regression response');
  }
  const copy = structuredClone(result);
  copy.ok = await verifiedRun(copy);
  return copy;
}

export type LifecycleOpName =
  | 'flash_validate'
  | 'flash_exec'
  | 'reboot'
  | 'wait_substate'
  | 'stage1_read'
  | 'stage1_exec'
  | 'ms_bind'
  | 'power_guard';

export interface LifecycleResponse {
  ok: boolean;
  substate: string;
  guard_verdict?: unknown;
  detail: string;
  artifact_path?: string | null;
}

export interface StreamControlOptions {
  primary?: boolean;
  secondary?: boolean;
  audio?: boolean;
  lockscreen_preview?: boolean;
}

export interface WsStreamControlAckMessage {
  type: 'stream_control_ack';
  ok?: boolean;
  primary?: boolean;
  secondary?: boolean;
  audio?: boolean;
  lockscreen_preview?: boolean;
  transport?: string;
  active_link?: string;
  link_mode?: string;
  capture_backend?: string;
  detail?: string;
}

export interface WsStreamModeMessage {
  type: 'stream_mode';
  negotiated_video: NegotiatedVideoMode;
  codec?: string;
  stream_source?: string;
  detail?: string;
}

export interface LogsQueryParams {
  before_seq?: number;
  exclude_tag?: string;
  sources?: LogSourceName[];
  since_ms?: number;
  until_ms?: number;
  min_level?: LogLevelName;
  keyword?: string;
  limit?: number;
  regex?: boolean;
  exclude?: string;
  tag?: string;
  pid?: number;
  domain?: string;
}

export interface LogsQueryResponse {
  total_matched?: number;
  limited_count?: number;
  next_before_seq?: number | null;
  truncated?: boolean;
  count: number;
  entries: LogEntry[];
  spill_path?: string;
}

export interface HealthResponse {
  profile?: string;
  mode?: string;
  ok: boolean;
  version: string;
}

export interface MuxFrame {
  channelId: MuxChannel;
  flags: number;
  ptsUs: bigint;
  payload: Uint8Array;
}

export interface InputEventRecord {
  eventKind: InputEventKind;
  displayId: 0 | 1;
  pointerOrSlot: number;
  xOrKeycode: number;
  yOrScancode: number;
  pressureOrDeltaX: number;
  deltaY: number;
  modifiers: number;
}

export interface WsAuthRequest {
  log_events?: boolean;
  type: 'auth';
  token: string;
  role: ClientRole;
  codecs: CodecOffer[];
  lockscreen_preview?: boolean;
}

export interface WsAuthOkMessage {
  type: 'auth_ok';
  external_lease?: ExternalLeaseInfo;
  negotiated_video: NegotiatedVideoMode;
  gate_state: LeaseGateState;
  capabilities?: CapabilityManifest;
  codec?: string;
  stream_source?: string;
  physical_display_health?: PhysicalDisplayHealthSnapshot;
  physical_stall_detected?: boolean;
  stream_stats?: VideoStreamStats;
}

export interface RuntimeConfig {
  callerSessionId?: string;
  baseUrl: string;
  wsBaseUrl: string;
  token: string;
  role: ClientRole;
  source: 'hash' | 'injected' | 'tauri' | 'browser';
  daemonVersion?: string;
  daemonPid?: number;
}

export interface InjectedBootstrapConfig {
  callerSessionId?: string;
  baseUrl?: string;
  wsBaseUrl?: string;
  token?: string;
  role?: ClientRole;
  daemonVersion?: string;
  daemonPid?: number;
}

interface TauriInternalsLike {
  invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __UNIODECK_BOOTSTRAP__?: InjectedBootstrapConfig;
    __UNIODECK_CONFIG__?: InjectedBootstrapConfig;
    __TAURI_INTERNALS__?: TauriInternalsLike;
  }
}

export class MuxFrameError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'MuxFrameError';
    this.code = code;
  }
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;

  constructor(status: number, code: string, message: string, retryable = false) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

export function isValidMuxChannel(channelId: number): channelId is MuxChannel {
  return Number.isInteger(channelId) && channelId >= 0x00 && channelId <= 0x06;
}

export function encodeMuxFrame(frame: MuxFrame): Uint8Array {
  if (!isValidMuxChannel(frame.channelId)) {
    throw new MuxFrameError('UNKNOWN_CHANNEL', `Unknown channel_id: ${String(frame.channelId)}`);
  }
  if ((frame.flags & ~VALID_FLAGS_MASK) !== 0) {
    throw new MuxFrameError('RESERVED_FLAGS_SET', `Non-zero reserved flags: 0x${frame.flags.toString(16)}`);
  }
  const payloadLen = frame.payload.byteLength;
  const maxPayload =
    frame.channelId === MuxChannel.CH_CONTROL ? MAX_CONTROL_PAYLOAD : MAX_FRAME_PAYLOAD;
  if (payloadLen > maxPayload) {
    throw new MuxFrameError(
      'PAYLOAD_TOO_LARGE',
      `Payload ${payloadLen} exceeds cap ${maxPayload} for channel ${frame.channelId}`,
    );
  }
  if ((frame.flags & FLAG_PRIVACY_BLANK) !== 0 && payloadLen !== 0) {
    throw new MuxFrameError(
      'INVALID_PRIVACY_BLANK_LEN',
      `FLAG_PRIVACY_BLANK requires payload_len == 0, got ${payloadLen}`,
    );
  }

  const out = new Uint8Array(MUX_HEADER_LEN + payloadLen);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint8(0, MUX_MAGIC);
  view.setUint8(1, MUX_VERSION);
  view.setUint8(2, frame.channelId);
  view.setUint8(3, frame.flags & VALID_FLAGS_MASK);
  view.setUint32(4, payloadLen, true);
  view.setBigUint64(8, frame.ptsUs, true);
  if (payloadLen > 0) {
    out.set(frame.payload, MUX_HEADER_LEN);
  }
  return out;
}

export function decodeMuxFrame(raw: ArrayBuffer | Uint8Array): MuxFrame {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < MUX_HEADER_LEN) {
    throw new MuxFrameError(
      'FRAME_TOO_SHORT',
      `Expected at least ${MUX_HEADER_LEN} bytes, got ${bytes.byteLength}`,
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint8(0);
  if (magic !== MUX_MAGIC) {
    throw new MuxFrameError('INVALID_MAGIC', `Invalid magic 0x${magic.toString(16)}`);
  }

  const version = view.getUint8(1);
  if (version !== MUX_VERSION) {
    throw new MuxFrameError('UNSUPPORTED_VERSION', `Unsupported version ${version}`);
  }

  const channelId = view.getUint8(2);
  if (!isValidMuxChannel(channelId)) {
    throw new MuxFrameError('UNKNOWN_CHANNEL', `Unknown channel_id ${channelId}`);
  }

  const flags = view.getUint8(3);
  if ((flags & ~VALID_FLAGS_MASK) !== 0) {
    throw new MuxFrameError('RESERVED_FLAGS_SET', `Reserved flag bits set: 0x${flags.toString(16)}`);
  }

  const payloadLen = view.getUint32(4, true);
  const maxPayload =
    channelId === MuxChannel.CH_CONTROL ? MAX_CONTROL_PAYLOAD : MAX_FRAME_PAYLOAD;
  if (payloadLen > maxPayload) {
    throw new MuxFrameError(
      'PAYLOAD_TOO_LARGE',
      `Payload length ${payloadLen} exceeds cap ${maxPayload}`,
    );
  }

  if ((flags & FLAG_PRIVACY_BLANK) !== 0 && payloadLen !== 0) {
    throw new MuxFrameError(
      'INVALID_PRIVACY_BLANK_LEN',
      `FLAG_PRIVACY_BLANK frame must carry 0 payload bytes, got ${payloadLen}`,
    );
  }

  if (bytes.byteLength !== MUX_HEADER_LEN + payloadLen) {
    throw new MuxFrameError(
      'LENGTH_MISMATCH',
      `Header payload_len=${payloadLen} does not match buffer length ${bytes.byteLength - MUX_HEADER_LEN}`,
    );
  }

  const ptsUs = view.getBigUint64(8, true);
  const payload =
    raw instanceof ArrayBuffer
      ? new Uint8Array(raw, MUX_HEADER_LEN, payloadLen)
      : bytes.slice(MUX_HEADER_LEN);
  return {
    channelId,
    flags,
    ptsUs,
    payload,
  };
}

export function encodeInputRecord(record: InputEventRecord): Uint8Array {
  const out = new Uint8Array(INPUT_RECORD_LEN);
  const view = new DataView(out.buffer);
  view.setUint8(0, record.eventKind);
  view.setUint8(1, record.displayId);
  view.setUint16(2, record.pointerOrSlot & 0xffff, true);
  view.setInt32(4, Math.trunc(record.xOrKeycode), true);
  view.setInt32(8, Math.trunc(record.yOrScancode), true);
  view.setInt32(12, Math.trunc(record.pressureOrDeltaX), true);
  view.setInt32(16, Math.trunc(record.deltaY), true);
  view.setUint32(20, record.modifiers >>> 0, true);
  return out;
}

export function decodeInputRecord(bytes: Uint8Array): InputEventRecord {
  if (bytes.byteLength !== INPUT_RECORD_LEN) {
    throw new MuxFrameError(
      'INVALID_INPUT_LEN',
      `CH_INPUT requires ${INPUT_RECORD_LEN} bytes, got ${bytes.byteLength}`,
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const displayRaw = view.getUint8(1);
  return {
    eventKind: view.getUint8(0) as InputEventKind,
    displayId: displayRaw === 1 ? 1 : 0,
    pointerOrSlot: view.getUint16(2, true),
    xOrKeycode: view.getInt32(4, true),
    yOrScancode: view.getInt32(8, true),
    pressureOrDeltaX: view.getInt32(12, true),
    deltaY: view.getInt32(16, true),
    modifiers: view.getUint32(20, true),
  };
}

export function encodeInputMuxFrame(record: InputEventRecord, ptsUs?: bigint): Uint8Array {
  const timestampUs = ptsUs ?? BigInt(Math.max(0, Math.round(performance.now() * 1000)));
  return encodeMuxFrame({
    channelId: MuxChannel.CH_INPUT,
    flags: 0,
    ptsUs: timestampUs,
    payload: encodeInputRecord(record),
  });
}

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });

export interface ParsedLogMetadata {
  pid?: number;
  tid?: number;
  domain?: string;
  tag?: string;
}

const HILOG_DATE_RE = /^(?:\d{4}-)?\d{2}-\d{2}$/;
const HILOG_TIME_RE = /^\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?$/;
const HILOG_LEVEL_SET = new Set(['D', 'I', 'W', 'E', 'F']);
const ASCII_ALNUM_RE = /^[A-Za-z0-9]+$/;
const KMSG_TAG_CHAR_RE = /^[A-Za-z0-9_.\-/]+$/;
const HILOG_DOMAIN_TAG_FALLBACK_RE = /\b([CA0-9][0-9A-Fa-f]{4,6})\/((?:[^:\s]|::)+):/;
const PID_TOKEN_RE = /(?:^|[^A-Za-z0-9_])pid[=:\s]+(\d+)\b/i;
const TID_TOKEN_RE = /(?:^|[^A-Za-z0-9_])tid[=:\s]+(\d+)\b/i;
const AVC_COMM_RE = /\bcomm="([^"]+)"/;

function splitSingleColonPrefix(token: string): { prefix: string; hasColon: boolean } {
  for (let i = 0; i < token.length; i += 1) {
    if (token[i] === ':') {
      if (i + 1 < token.length && token[i + 1] === ':') {
        i += 1;
        continue;
      }
      return { prefix: token.slice(0, i), hasColon: true };
    }
  }
  return { prefix: token, hasColon: false };
}

function extractKmsgTag(rest: string): string | undefined {
  let cur = rest.trimStart();
  if (cur.startsWith('[pid=')) {
    const close = cur.indexOf(']');
    if (close >= 0) {
      cur = cur.slice(close + 1).trimStart();
    }
  }
  if (cur.startsWith('[')) {
    const close = cur.indexOf(']');
    if (close > 1) {
      const inner = cur.slice(1, close).trim();
      if (inner.length > 0 && inner.length <= 64 && KMSG_TAG_CHAR_RE.test(inner)) {
        return inner;
      }
    }
  }
  const first = cur.split(/\s+/, 1)[0] ?? '';
  if (first.endsWith(':') && first.length > 1) {
    const prefix = first.slice(0, -1);
    if (prefix.length > 0 && prefix.length <= 64 && KMSG_TAG_CHAR_RE.test(prefix)) {
      return prefix;
    }
  }
  return undefined;
}

export function parseLogLineMetadata(source: LogSourceName, line: string): ParsedLogMetadata {
  const trimmed = line.trim();
  if (!trimmed) {
    return {};
  }

  // 1. Standard HarmonyOS HiLog / `hilog -t kmsg` header (MM-DD or YYYY-MM-DD, with or without date/time):
  //    `12-10 13:11:32.327  2420  3554 W C05320/HiviewDFX: dump started`
  //    `2026-12-10 13:11:32.327  1124  1190 E C01406/OHOS::RS/RenderService: vsync drop`
  //    `12-10 13:11:32.327  1124  1190 W MyTag:compact_payload`
  const parts = trimmed.split(/\s+/);
  let headerOffset = -1;
  if (parts.length >= 6 && HILOG_DATE_RE.test(parts[0]!) && HILOG_TIME_RE.test(parts[1]!)) {
    headerOffset = 2;
  } else if (parts.length >= 4 && /^\d+$/.test(parts[0]!) && /^\d+$/.test(parts[1]!) && HILOG_LEVEL_SET.has(parts[2]!)) {
    headerOffset = 0;
  }

  if (headerOffset >= 0) {
    const pidTok = parts[headerOffset]!;
    const tidTok = parts[headerOffset + 1]!;
    const lvlTok = parts[headerOffset + 2]!;
    const domTagTok = parts[headerOffset + 3];
    if (/^\d+$/.test(pidTok) && /^\d+$/.test(tidTok) && HILOG_LEVEL_SET.has(lvlTok)) {
      const pid = Number.parseInt(pidTok, 10);
      const tid = Number.parseInt(tidTok, 10);
      const out: ParsedLogMetadata = {
        ...(Number.isSafeInteger(pid) ? { pid } : {}),
        ...(Number.isSafeInteger(tid) ? { tid } : {}),
      };
      if (domTagTok) {
        const { prefix, hasColon } = splitSingleColonPrefix(domTagTok);
        const slashIdx = prefix.indexOf('/');
        if (slashIdx > 0) {
          const dom = prefix.slice(0, slashIdx);
          const tagRest = prefix.slice(slashIdx + 1).replace(/:+$/, '').trim();
          if (dom && ASCII_ALNUM_RE.test(dom)) {
            out.domain = dom;
          }
          if (tagRest) {
            out.tag = tagRest;
          }
        } else if (hasColon && prefix.trim().length > 0) {
          out.tag = prefix.trim();
        }
      }
      return out;
    }
  }

  const domainTagMatch = HILOG_DOMAIN_TAG_FALLBACK_RE.exec(trimmed);
  if (domainTagMatch) {
    const domain = domainTagMatch[1]!.trim();
    const tag = domainTagMatch[2]!.replace(/:+$/, '').trim();
    const pidMatch = PID_TOKEN_RE.exec(trimmed);
    const tidMatch = TID_TOKEN_RE.exec(trimmed);
    const pid = pidMatch ? Number.parseInt(pidMatch[1]!, 10) : undefined;
    const tid = tidMatch ? Number.parseInt(tidMatch[1]!, 10) : undefined;
    return {
      ...(pid !== undefined && Number.isSafeInteger(pid) ? { pid } : {}),
      ...(tid !== undefined && Number.isSafeInteger(tid) ? { tid } : {}),
      domain,
      ...(tag ? { tag } : {}),
    };
  }

  // 2. Raw kernel KMSG / AVC / PSTORE / UEFILOG / RECOVERY fallback without HiLog prefix
  if (source === 'AVC') {
    const pidMatch = PID_TOKEN_RE.exec(trimmed);
    const tidMatch = TID_TOKEN_RE.exec(trimmed);
    const commMatch = AVC_COMM_RE.exec(trimmed);
    const pid = pidMatch ? Number.parseInt(pidMatch[1]!, 10) : undefined;
    const tid = tidMatch ? Number.parseInt(tidMatch[1]!, 10) : undefined;
    const kmsgTag = extractKmsgTag(trimmed);
    return {
      ...(pid !== undefined && Number.isSafeInteger(pid) ? { pid } : {}),
      ...(tid !== undefined && Number.isSafeInteger(tid) ? { tid } : {}),
      tag: commMatch?.[1] || kmsgTag || 'SELinux',
    };
  }

  if (source === 'KMSG' || source === 'PSTORE' || source === 'UEFILOG' || source === 'RECOVERY') {
    let rest = trimmed;
    // Strip optional `<N>` syslog priority prefix.
    if (rest.startsWith('<')) {
      const close = rest.indexOf('>');
      if (close >= 2 && close <= 4 && /^\d+$/.test(rest.slice(1, close))) {
        rest = rest.slice(close + 1).trimStart();
      }
    }
    // Strip optional `[ 123.456789]` monotonic kernel timestamp prefix.
    if (rest.startsWith('[')) {
      const close = rest.indexOf(']');
      if (close > 1) {
        const inner = rest.slice(1, close).trim();
        if (inner.length > 0 && /^[\d.\s]+$/.test(inner)) {
          rest = rest.slice(close + 1).trimStart();
        }
      }
    }
    const pidMatch = PID_TOKEN_RE.exec(rest);
    const tidMatch = TID_TOKEN_RE.exec(rest);
    const pid = pidMatch ? Number.parseInt(pidMatch[1]!, 10) : undefined;
    const tid = tidMatch ? Number.parseInt(tidMatch[1]!, 10) : undefined;
    const tag = extractKmsgTag(rest);
    return {
      ...(pid !== undefined && Number.isSafeInteger(pid) ? { pid } : {}),
      ...(tid !== undefined && Number.isSafeInteger(tid) ? { tid } : {}),
      ...(tag ? { tag } : {}),
    };
  }

  const pidMatch = PID_TOKEN_RE.exec(trimmed);
  const tidMatch = TID_TOKEN_RE.exec(trimmed);
  const pid = pidMatch ? Number.parseInt(pidMatch[1]!, 10) : undefined;
  const tid = tidMatch ? Number.parseInt(tidMatch[1]!, 10) : undefined;
  const genericTag = /^\[([A-Za-z0-9_.\-]+)\]/.exec(trimmed)?.[1];
  return {
    ...(pid !== undefined && Number.isSafeInteger(pid) ? { pid } : {}),
    ...(tid !== undefined && Number.isSafeInteger(tid) ? { tid } : {}),
    ...(genericTag ? { tag: genericTag } : {}),
  };
}

export function decodeLogPayload(bytes: Uint8Array, ptsUs = 0n): LogEntry {
  if (bytes.byteLength < LOG_SUBHEADER_LEN) {
    throw new MuxFrameError(
      'INVALID_LOG_LEN',
      `CH_LOGS requires at least ${LOG_SUBHEADER_LEN} bytes, got ${bytes.byteLength}`,
    );
  }
  if (bytes.byteLength > MAX_LOG_PAYLOAD_LEN) {
    throw new MuxFrameError(
      'LOG_PAYLOAD_TOO_LARGE',
      `CH_LOGS payload ${bytes.byteLength} exceeds max ${MAX_LOG_PAYLOAD_LEN} bytes`,
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const sourceId = view.getUint8(0);
  const levelId = view.getUint8(1);
  const reserved = view.getUint16(2, true);
  if (reserved !== 0) {
    throw new MuxFrameError(
      'INVALID_LOG_RESERVED',
      `CH_LOGS subheader reserved must be 0, got 0x${reserved.toString(16)}`,
    );
  }
  const wallTsMs = Number(view.getBigUint64(4, true));
  const textBytes = bytes.subarray(LOG_SUBHEADER_LEN);
  if (textBytes.byteLength > 0 && textBytes[textBytes.byteLength - 1] === 0x00) {
    throw new MuxFrameError(
      'TRAILING_NUL_IN_LOG',
      'CH_LOGS utf8_line must not contain trailing NUL byte',
    );
  }
  const line = utf8Decoder.decode(textBytes);
  const source = LOG_SOURCE_BY_ID[sourceId] ?? 'AGENT';
  const parsedMeta = parseLogLineMetadata(source, line);
  return {
    source_id: sourceId,
    source,
    level_id: levelId,
    level: LOG_LEVEL_BY_ID[levelId] ?? 'INFO',
    wall_ts_ms: wallTsMs,
    pts_us: ptsUs,
    line,
    ...parsedMeta,
  };
}

export function decodeTelemetryPayload(bytes: Uint8Array, ptsUs = 0n): TelemetrySnapshot {
  if (bytes.byteLength !== TELEMETRY_PAYLOAD_LEN) {
    throw new MuxFrameError(
      'INVALID_TELEMETRY_LEN',
      `CH_TELEMETRY requires ${TELEMETRY_PAYLOAD_LEN} bytes, got ${bytes.byteLength}`,
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const dpmsFlags = view.getUint8(11);
  return {
    battery_mv: view.getUint32(0, true),
    current_ua: view.getInt32(4, true),
    temp_decidegc: view.getInt16(8, true),
    soc_pct: view.getUint8(10),
    dpms_flags: dpmsFlags,
    primary_dpms_on: (dpmsFlags & 0x01) !== 0,
    secondary_dpms_on: (dpmsFlags & 0x02) !== 0,
    brightness_primary: view.getUint16(12, true),
    fps_x10_primary: view.getUint16(14, true),
    fps_x10_secondary: view.getUint16(16, true),
    pd_mv: view.getUint32(20, true),
    pd_ma: view.getUint32(24, true),
    dropped_frames_total: view.getUint32(28, true),
    pts_us: ptsUs,
  };
}

export function toWsBaseUrl(httpBaseUrl: string): string {
  const normalized = httpBaseUrl.replace(/\/+$/, '');
  if (normalized.startsWith('https://')) {
    return `wss://${normalized.slice('https://'.length)}`;
  }
  if (normalized.startsWith('http://')) {
    return `ws://${normalized.slice('http://'.length)}`;
  }
  return normalized;
}

export interface HashBootstrapResult {
  callerSessionId?: string;
  token: string;
  role?: ClientRole;
  baseUrl?: string;
}

const LOOPBACK_ORIGIN_RE = /^(https?):\/\/(127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})\/?$/i;

export function validateLoopbackBaseUrl(rawBase: string): string {
  const trimmed = rawBase.trim();
  const match = LOOPBACK_ORIGIN_RE.exec(trimmed);
  if (!match) {
    throw new Error(
      `Invalid #base origin "${trimmed}": only loopback http(s)://(127.0.0.1|localhost|[::1]):<port> is allowed`,
    );
  }
  const protocol = match[1]!.toLowerCase();
  const host = match[2]!.toLowerCase();
  const port = Number(match[3]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid #base port "${match[3]}" in origin "${trimmed}"`);
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Malformed #base URL "${trimmed}"`);
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    parsed.pathname !== '/'
  ) {
    throw new Error(`Rejected #base origin "${trimmed}": credentials, path, query, or fragment not allowed`);
  }
  const parsedHost = parsed.hostname.toLowerCase();
  if (
    parsedHost !== '127.0.0.1' &&
    parsedHost !== 'localhost' &&
    parsedHost !== '[::1]' &&
    parsedHost !== '::1'
  ) {
    throw new Error(`Rejected non-loopback #base host "${parsed.hostname}"`);
  }
  return `${protocol}://${host}:${port}`;
}

export function extractAndClearHashToken(win: Window = window): HashBootstrapResult | null {
  const rawHash = win.location.hash;
  if (!rawHash || rawHash === '#') {
    return null;
  }
  const trimmed = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;
  const params = new URLSearchParams(trimmed);
  const token = params.get('token')?.trim() ?? '';
  if (!token) {
    return null;
  }

  const roleParam = params.get('role');
  const role: ClientRole | undefined =
    roleParam === 'spectator' || roleParam === 'control' ? roleParam : undefined;
  const rawBaseParam = params.get('base')?.trim() || undefined;

  // Immediately clear URL fragment so token never lingers in address bar or history,
  // even when #base validation rejects a malicious redirect target.
  const cleanUrl = `${win.location.pathname}${win.location.search}`;
  try {
    win.history.replaceState(null, '', cleanUrl);
  } catch {
    // Ignore restricted history environments after reading token into memory.
  }

  const baseUrl = rawBaseParam !== undefined ? validateLoopbackBaseUrl(rawBaseParam) : undefined;
  const ids = params.getAll('caller');
  return { token, role, baseUrl, callerSessionId: ids.length === 1 ? ids[0] : undefined };
}

export const TAURI_BOOTSTRAP_TIMEOUT_MS = 9_000;

export class WsTransportError extends Error {
  readonly kind = 'transport' as const;

  constructor(message: string) {
    super(message);
    this.name = 'WsTransportError';
  }
}

export async function resolveRuntimeConfig(win: Window = window): Promise<RuntimeConfig> {
  const defaultOrigin =
    win.location.origin && win.location.origin !== 'null'
      ? win.location.origin
      : 'http://127.0.0.1:47291';

  const hashInfo = extractAndClearHashToken(win);
  if (hashInfo) {
    const baseUrl = (hashInfo.baseUrl ?? defaultOrigin).replace(/\/+$/, '');
    return {
      baseUrl,
      wsBaseUrl: toWsBaseUrl(baseUrl),
      token: hashInfo.token, callerSessionId: hashInfo.callerSessionId,
      role: hashInfo.role ?? 'control',
      source: 'hash',
    };
  }

  const injected = win.__UNIODECK_BOOTSTRAP__ ?? win.__UNIODECK_CONFIG__;
  if (injected && injected.token) {
    const baseUrl = (injected.baseUrl ?? defaultOrigin).replace(/\/+$/, '');
    return {
      baseUrl,
      wsBaseUrl: (injected.wsBaseUrl ?? toWsBaseUrl(baseUrl)).replace(/\/+$/, ''),
      token: injected.token, callerSessionId: injected.callerSessionId,
      role: injected.role ?? 'control',
      source: 'injected',
      daemonVersion: injected.daemonVersion,
      daemonPid: injected.daemonPid,
    };
  }

  const tauriInvoke = win.__TAURI_INTERNALS__?.invoke;
  if (typeof tauriInvoke === 'function') {
    let timerId: ReturnType<typeof setTimeout> | null = null;
    try {
      const cfg = await Promise.race<InjectedBootstrapConfig | null>([
        tauriInvoke<InjectedBootstrapConfig>('ensure_daemon_running'),
        new Promise<null>((resolve) => {
          timerId = setTimeout(() => resolve(null), TAURI_BOOTSTRAP_TIMEOUT_MS);
        }),
      ]);
      if (cfg && cfg.token && cfg.baseUrl) {
        const baseUrl = cfg.baseUrl.replace(/\/+$/, '');
        return {
          baseUrl,
          wsBaseUrl: (cfg.wsBaseUrl ?? toWsBaseUrl(baseUrl)).replace(/\/+$/, ''),
          token: cfg.token, callerSessionId: cfg.callerSessionId,
          role: cfg.role ?? 'control',
          source: 'tauri',
          daemonVersion: cfg.daemonVersion,
          daemonPid: cfg.daemonPid,
        };
      }
    } catch {
      // Fall through to browser loopback defaults if daemon is still initializing.
    } finally {
      if (timerId !== null) {
        clearTimeout(timerId);
      }
    }
  }

  const baseUrl = defaultOrigin.replace(/\/+$/, '');
  return {
    baseUrl,
    wsBaseUrl: toWsBaseUrl(baseUrl),
    token: '',
    role: 'control',
    source: 'browser',
  };
}

export function resolveCaptureImageUrl(
  deviceId: string,
  capture: Pick<CaptureResponse, 'image_url' | 'image_path'>,
): string | null {
  const explicit = capture.image_url?.trim();
  if (explicit) {
    return explicit;
  }
  const rawPath = capture.image_path?.trim();
  if (!rawPath) {
    return null;
  }
  const segments = rawPath.split(/[/\\]+/).filter((part) => part.length > 0);
  const basename = segments[segments.length - 1];
  if (!basename || basename === '.' || basename === '..') {
    return null;
  }
  return `/api/v1/devices/${encodeURIComponent(deviceId)}/captures/${encodeURIComponent(basename)}`;
}

function normalizeJsonLogEntry(raw: Record<string, unknown>): LogEntry {
  const rawSource = String(raw['source'] ?? 'AGENT').toUpperCase();
  const source: LogSourceName = (
    ['HILOG', 'KMSG', 'AVC', 'PSTORE', 'UEFILOG', 'RECOVERY', 'AGENT', 'ADAPTER_DIAG'] as const
  ).includes(rawSource as LogSourceName)
    ? (rawSource as LogSourceName)
    : 'AGENT';

  const rawLevel = String(raw['level'] ?? 'INFO').toUpperCase();
  const level: LogLevelName = (
    ['DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL'] as const
  ).includes(rawLevel as LogLevelName)
    ? (rawLevel as LogLevelName)
    : 'INFO';

  const sourceId =
    typeof raw['source_id'] === 'number' && Number.isFinite(raw['source_id'])
      ? raw['source_id']
      : Number(
          Object.entries(LOG_SOURCE_BY_ID).find(([, name]) => name === source)?.[0] ?? 7,
        );
  const levelId =
    typeof raw['level_id'] === 'number' && Number.isFinite(raw['level_id'])
      ? raw['level_id']
      : Number(
          Object.entries(LOG_LEVEL_BY_ID).find(([, name]) => name === level)?.[0] ?? 2,
        );

  const rawPts = raw['pts_us'];
  let ptsUs = 0n;
  if (typeof rawPts === 'bigint') {
    ptsUs = rawPts;
  } else if (typeof rawPts === 'number' && Number.isFinite(rawPts)) {
    ptsUs = BigInt(Math.max(0, Math.trunc(rawPts)));
  } else if (typeof rawPts === 'string' && /^\d+$/.test(rawPts)) {
    ptsUs = BigInt(rawPts);
  }

  const line = typeof raw['line'] === 'string' ? raw['line'] : String(raw['message'] ?? '');
  const fallbackMeta = parseLogLineMetadata(source, line);
  const pid =
    typeof raw['pid'] === 'number' && Number.isSafeInteger(raw['pid'])
      ? raw['pid']
      : fallbackMeta.pid;
  const tid =
    typeof raw['tid'] === 'number' && Number.isSafeInteger(raw['tid'])
      ? raw['tid']
      : fallbackMeta.tid;
  const domain =
    typeof raw['domain'] === 'string' && raw['domain'].trim().length > 0
      ? raw['domain'].trim()
      : fallbackMeta.domain;
  const tag =
    typeof raw['tag'] === 'string' && raw['tag'].trim().length > 0
      ? raw['tag'].trim()
      : fallbackMeta.tag;

  return {
    event_seq: Number(raw['event_seq'] ?? raw['seq']) || undefined,
    stream_epoch: Number(raw['stream_epoch'] ?? 0),
    boot_epoch: Number(raw['boot_epoch'] ?? 0),
    source_clock: String(raw['source_clock'] ?? 'legacy'),
    source_pts_us: Number(raw['source_pts_us'] ?? ptsUs),
    ingest_mono_us: Number(raw['ingest_mono_us'] ?? 0),
    time_quality: String(raw['time_quality'] ?? 'unknown'),
    source_id: sourceId,
    source,
    level_id: levelId,
    level,
    wall_ts_ms:
      typeof raw['wall_ts_ms'] === 'number' && Number.isFinite(raw['wall_ts_ms'])
        ? raw['wall_ts_ms']
        : Date.now(),
    pts_us: ptsUs,
    line,
    ...(pid !== undefined ? { pid } : {}),
    ...(tid !== undefined ? { tid } : {}),
    ...(domain !== undefined ? { domain } : {}),
    ...(tag !== undefined ? { tag } : {}),
  };
}

export interface StreamSessionCallbacks {
  onAuthOk?: (msg: WsAuthOkMessage) => void;
  onAuthError?: (err: Error) => void;
  onVideoFrame?: (displayId: 0 | 1, frame: MuxFrame) => void;
  onAudioFrame?: (frame: MuxFrame) => void;
  onLogGap?: (missed: number) => void;
  onLogEntry?: (entry: LogEntry) => void;
  onTelemetry?: (snapshot: TelemetrySnapshot) => void;
  onStreamStats?: (stats: VideoStreamStats) => void;
  onPhysicalDisplayHealth?: (health: PhysicalDisplayHealthSnapshot, stallDetected?: boolean) => void;
  onPrivacyState?: (state: PrivacyState) => void;
  onInvalidSnapshot?: () => void;
  onTakeoverChange?: (status: TakeoverStatusResponse) => void;
  onDeviceStatus?: (
    status: DeviceSummary,
    telemetry?: TelemetrySnapshot,
    streamStats?: VideoStreamStats,
  ) => void;
  onStreamControlAck?: (ack: WsStreamControlAckMessage) => void;
  onStreamMode?: (msg: WsStreamModeMessage) => void;
  onClose?: (event: CloseEvent) => void;
  onError?: (err: Error) => void;
}

export interface ConnectStreamOptions {
  role: ClientRole;
  codecs: CodecOffer[];
  allowLiveRead?: boolean;
  lockscreenPreview?: boolean;
  authTimeoutMs?: number;
  heartbeatIntervalMs?: number;
  webSocketFactory?: (url: string) => WebSocket;
  callbacks?: StreamSessionCallbacks;
}

export class DeviceStreamSession {
  readonly deviceId: string;
  readonly role: ClientRole;
  readonly codecs: CodecOffer[];

  private readonly ws: WebSocket;
  private readonly token: string;
  private readonly allowLiveRead: boolean;
  private readonly initialLockscreenPreview: boolean | undefined;
  private readonly authTimeoutMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly callbacks: StreamSessionCallbacks;
  private authTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private authenticated = false;
  private inputAllowed = true;
  private negotiatedVideo: NegotiatedVideoMode | null = null;
  private gateState: LeaseGateState = 'STANDALONE_IDLE';
  private closed = false;
  private readySettled = false;

  readonly ready: Promise<WsAuthOkMessage>;
  private resolveReady!: (msg: WsAuthOkMessage) => void;
  private rejectReady!: (err: Error) => void;

  constructor(
    wsBaseUrl: string,
    deviceId: string,
    token: string,
    options: ConnectStreamOptions,
  ) {
    if (!validTarget(deviceId)) throw new Error('Single target required');
    this.deviceId = deviceId;
    this.token = token;
    this.role = options.role;
    this.allowLiveRead = options.allowLiveRead === true;
    this.codecs = [...options.codecs];
    this.initialLockscreenPreview =
      options.lockscreenPreview !== undefined
        ? options.lockscreenPreview
        : this.role === 'control'
          ? true
          : undefined;
    this.authTimeoutMs = options.authTimeoutMs ?? WS_AUTH_TIMEOUT_MS;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? WS_HEARTBEAT_INTERVAL_MS;
    this.callbacks = options.callbacks ?? {};
    this.inputAllowed = this.role === 'control';

    this.ready = new Promise<WsAuthOkMessage>((resolve, reject) => {
      this.resolveReady = resolve;
      this.rejectReady = reject;
    });

    const wsUrl = `${wsBaseUrl.replace(/\/+$/, '')}/ws/v1/devices/${encodeURIComponent(deviceId)}`;
    const factory = options.webSocketFactory ?? ((url: string) => new WebSocket(url));
    this.ws = factory(wsUrl);
    this.ws.binaryType = 'arraybuffer';

    this.ws.addEventListener('open', () => {
      if (!this.closed) this.handleOpen();
    });
    this.ws.addEventListener('message', (event: MessageEvent) => {
      this.handleMessage(event);
    });
    this.ws.addEventListener('close', (event: CloseEvent) => {
      this.handleClose(event);
    });
    this.ws.addEventListener('error', () => {
      if (this.closed) return;
      const err = new WsTransportError('WebSocket transport error');
      this.callbacks.onError?.(err);
      if (!this.authenticated) {
        this.failTransport(err);
      }
    });
  }

  get isAuthenticated(): boolean {
    return this.authenticated;
  }

  get currentNegotiatedVideo(): NegotiatedVideoMode | null {
    return this.negotiatedVideo;
  }

  get currentGateState(): LeaseGateState {
    return this.gateState;
  }

  setInputAllowed(allowed: boolean): void {
    this.inputAllowed = this.role === 'control' && allowed;
  }

  sendInput(record: InputEventRecord, ptsUs?: bigint): boolean {
    if (this.closed || !this.authenticated || this.role !== 'control' || !this.inputAllowed) {
      return false;
    }
    if (this.ws.readyState !== 1) {
      return false;
    }
    const frameBytes = encodeInputMuxFrame(record, ptsUs);
    this.ws.send(frameBytes);
    return true;
  }

  sendJson(payload: Record<string, unknown>): boolean {
    if (this.closed || this.ws.readyState !== 1) {
      return false;
    }
    this.ws.send(JSON.stringify(payload));
    return true;
  }

  sendStreamControl(opts: StreamControlOptions): boolean {
    if (this.closed || !this.authenticated || this.ws.readyState !== 1) {
      return false;
    }
    const payload: Record<string, unknown> = {
      type: 'stream_control',
      primary: opts.primary ?? true,
      secondary: opts.secondary ?? false,
      audio: opts.audio ?? false,
    };
    if (typeof opts.lockscreen_preview === 'boolean') {
      payload['lockscreen_preview'] = opts.lockscreen_preview;
    }
    return this.sendJson(payload);
  }

  requestIdr(displayId: 0 | 1 = 0): boolean {
    if (this.closed || !this.authenticated || this.ws.readyState !== 1) {
      return false;
    }
    return this.sendJson({
      type: 'request_idr',
      display_id: displayId,
    });
  }

  close(code = 1000, reason = 'client_close'): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.clearAuthTimer();
    this.clearHeartbeatTimer();
    try {
      this.ws.close(code, reason);
    } catch {
      // Ignore already-closed socket errors.
    }
  }

  private handleOpen(): void {
    const authPayload: WsAuthRequest = {
      type: 'auth',
      token: this.token,
      role: this.role,
      codecs: this.codecs,
      log_events: true,
      ...(this.initialLockscreenPreview !== undefined
        ? { lockscreen_preview: this.initialLockscreenPreview }
        : {}),
    };
    this.ws.send(JSON.stringify(authPayload));
    this.clearAuthTimer();
    this.authTimer = setTimeout(() => {
      if (!this.authenticated) {
        const err = new Error(`WebSocket auth_ok timeout after ${this.authTimeoutMs} ms`);
        this.failAuth(err);
        try {
          this.ws.close(4001, 'auth_timeout');
        } catch {
          // Ignore close error.
        }
      }
    }, this.authTimeoutMs);
  }

  private handleMessage(event: MessageEvent): void {
    if (this.closed) return;
    const { data } = event;
    if (!this.authenticated && typeof data !== 'string') return;
    if (data instanceof ArrayBuffer) {
      this.handleBinaryFrame(data);
      return;
    }
    if (ArrayBuffer.isView(data)) {
      const copy = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      this.handleBinaryFrame(copy);
      return;
    }
    if (typeof data === 'string') {
      this.handleTextMessage(data);
    }
  }

  private handleBinaryFrame(raw: ArrayBuffer | Uint8Array): void {
    let frame: MuxFrame;
    try {
      frame = decodeMuxFrame(raw);
    } catch (err) {
      this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    switch (frame.channelId) {
      case MuxChannel.CH_VIDEO_PRIMARY:
        this.callbacks.onVideoFrame?.(0, frame);
        break;
      case MuxChannel.CH_VIDEO_SECONDARY:
        this.callbacks.onVideoFrame?.(1, frame);
        break;
      case MuxChannel.CH_AUDIO:
        this.callbacks.onAudioFrame?.(frame);
        break;
      case MuxChannel.CH_LOGS:
        try {
          this.callbacks.onLogEntry?.(decodeLogPayload(frame.payload, frame.ptsUs));
        } catch (err) {
          this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
        }
        break;
      case MuxChannel.CH_TELEMETRY:
        try {
          this.callbacks.onTelemetry?.(decodeTelemetryPayload(frame.payload, frame.ptsUs));
        } catch (err) {
          this.callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
        }
        break;
      case MuxChannel.CH_CONTROL:
      case MuxChannel.CH_INPUT:
        break;
    }
  }

  private handleTextMessage(rawText: string): void {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      this.callbacks.onError?.(new Error('Invalid JSON frame received on WebSocket'));
      return;
    }

    if (this.closed) return;
    const msgType = parsed?.type;
    const update = msgType === 'lease_gate' || msgType === 'takeover';
    const id = this.deviceId;
    const snapshot = update || msgType === 'auth_ok' || msgType === 'telemetry';
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
        ('device_id' in parsed && parsed.device_id !== id) ||
        (msgType === 'device_status' && !validStatus(parsed as unknown as DeviceStatusResponse, id, this.allowLiveRead)) ||
        (snapshot && (!validSnapshot(parsed, id, this.allowLiveRead) || 'device' in parsed ||
          !validTelemetry(parsed.telemetry, id, this.allowLiveRead))) ||
        (msgType === 'auth_ok' && (this.authenticated || !validGate(parsed.gate_state))) ||
        (msgType === 'auth_error' && this.authenticated) ||
        (!this.authenticated && (msgType === 'device_status' || update || msgType === 'telemetry' || msgType === 'physical_display_health' || msgType === 'stream_stats')) ||
        (update && ('telemetry' in parsed || 'lease_state' in parsed ||
          !('gate_state' in parsed || 'external_lease' in parsed)))) {
      this.close(4002, 'invalid_snapshot');
      this.callbacks.onInvalidSnapshot?.();
      if (!this.readySettled) {
        this.readySettled = true;
        this.rejectReady(new Error('WebSocket closed: invalid_snapshot'));
      }
      return;
    }
    if (msgType === 'auth_ok') {
      this.clearAuthTimer();
      const msg: WsAuthOkMessage = {
        type: 'auth_ok',
        external_lease: parsed.external_lease as ExternalLeaseInfo | undefined,
        negotiated_video:
          (parsed['negotiated_video'] as NegotiatedVideoMode | undefined) ?? 'mjpeg-delta',
        gate_state: parsed['gate_state'] as LeaseGateState,
        capabilities: parsed['capabilities'] as CapabilityManifest | undefined,
        codec:
          typeof parsed['codec'] === 'string' && parsed['codec'].trim().length > 0
            ? parsed['codec'].trim()
            : undefined,
        stream_source:
          typeof parsed['stream_source'] === 'string' && parsed['stream_source'].trim().length > 0
            ? parsed['stream_source'].trim()
            : typeof parsed['source'] === 'string' && parsed['source'].trim().length > 0
              ? parsed['source'].trim()
              : undefined,
        physical_display_health:
          typeof parsed['physical_display_health'] === 'object' && parsed['physical_display_health'] !== null
            ? (parsed['physical_display_health'] as PhysicalDisplayHealthSnapshot)
            : undefined,
        physical_stall_detected:
          typeof parsed['physical_stall_detected'] === 'boolean'
            ? parsed['physical_stall_detected']
            : undefined,
        stream_stats:
          typeof parsed['stream_stats'] === 'object' && parsed['stream_stats'] !== null
            ? (parsed['stream_stats'] as VideoStreamStats)
            : undefined,
      };
      this.authenticated = true;
      this.negotiatedVideo = msg.negotiated_video;
      this.gateState = msg.gate_state;
      this.startHeartbeatTimer();
      this.callbacks.onAuthOk?.(msg);
      if (msg.physical_display_health) {
        this.callbacks.onPhysicalDisplayHealth?.(
          msg.physical_display_health,
          msg.physical_stall_detected,
        );
      }
      if (typeof parsed['privacy_state'] === 'object' && parsed['privacy_state']) {
        const ps = parsed['privacy_state'] as Record<string, unknown>;
        this.callbacks.onPrivacyState?.({
          blanked: Boolean(ps['blanked']),
          flag_secure: Boolean(ps['flag_secure']),
          lockscreen_active: Boolean(ps['lockscreen_active']),
          password_input_focused: Boolean(ps['password_input_focused']),
          reason: typeof ps['reason'] === 'string' ? ps['reason'] : undefined,
          updated_at_ms: typeof ps['updated_at_ms'] === 'number' ? ps['updated_at_ms'] : Date.now(),
        });
      }
      if (typeof parsed['telemetry'] === 'object' && parsed['telemetry']) {
        this.callbacks.onTelemetry?.(parsed['telemetry'] as TelemetrySnapshot);
      }
      if (typeof parsed['stream_source'] === 'string') {
        this.callbacks.onStreamControlAck?.({
          type: 'stream_control_ack',
          ok: true,
          transport: parsed['stream_source'],
        });
      }
      if (!this.readySettled) {
        this.readySettled = true;
        this.resolveReady(msg);
      }
      return;
    }

    if (msgType === 'auth_error' || msgType === 'error') {
      const code = String(parsed['code'] ?? 'WS_ERROR');
      const message = String(parsed['message'] ?? 'WebSocket protocol error');
      const err = new Error(`${code}: ${message}`);
      if (!this.authenticated) {
        this.failAuth(err);
      } else {
        this.callbacks.onError?.(err);
      }
      return;
    }

    if (msgType === 'privacy_state') {
      const rawPts = parsed['pts_us'];
      const ptsUs =
        typeof rawPts === 'bigint' || typeof rawPts === 'number' ? rawPts : undefined;
      const state: PrivacyState = {
        blanked: Boolean(parsed['blanked']),
        flag_secure: Boolean(parsed['flag_secure']),
        lockscreen_active: Boolean(parsed['lockscreen_active']),
        password_input_focused: Boolean(parsed['password_input_focused']),
        reason: typeof parsed['reason'] === 'string' ? parsed['reason'] : undefined,
        pts_us: ptsUs,
        updated_at_ms:
          typeof parsed['updated_at_ms'] === 'number' ? parsed['updated_at_ms'] : Date.now(),
      };
      this.callbacks.onPrivacyState?.(state);
      return;
    }

    if (msgType === 'takeover' || msgType === 'lease_gate') {
      const status: TakeoverStatusResponse = {
        gate_state: (parsed['gate_state'] as LeaseGateState | undefined) ?? this.gateState,
      };
      if (parsed['external_lease'] !== undefined) {
        status.external_lease = parsed['external_lease'] as ExternalLeaseInfo;
      }
      if (parsed['last_summary'] !== undefined) {
        status.last_summary = parsed['last_summary'] as HumanInterventionSummary | null;
      }
      this.gateState = status.gate_state;
      this.callbacks.onTakeoverChange?.(status);
      return;
    }

    if (msgType === 'telemetry' && typeof parsed['telemetry'] === 'object' && parsed['telemetry']) {
      this.callbacks.onTelemetry?.(parsed['telemetry'] as TelemetrySnapshot);
      return;
    }

    if (
      msgType === 'stream_stats' &&
      typeof parsed['stream_stats'] === 'object' &&
      parsed['stream_stats'] !== null
    ) {
      this.callbacks.onStreamStats?.(parsed['stream_stats'] as VideoStreamStats);
      return;
    }

    if (
      msgType === 'physical_display_health' &&
      typeof parsed['physical_display_health'] === 'object' &&
      parsed['physical_display_health'] !== null
    ) {
      this.callbacks.onPhysicalDisplayHealth?.(
        parsed['physical_display_health'] as PhysicalDisplayHealthSnapshot,
        typeof parsed['physical_stall_detected'] === 'boolean'
          ? parsed['physical_stall_detected']
          : undefined,
      );
      return;
    }

    if (msgType === 'log_gap') { this.callbacks.onLogGap?.(Number(parsed['missed'])); return; }
    if (msgType === 'log') {
      const candidate =
        typeof parsed['entry'] === 'object' && parsed['entry'] !== null
          ? (parsed['entry'] as Record<string, unknown>)
          : parsed;
      this.callbacks.onLogEntry?.(normalizeJsonLogEntry(candidate));
      return;
    }

    if (msgType === 'stream_mode') {
      const rawMode = parsed['negotiated_video'];
      const negotiatedVideo: NegotiatedVideoMode =
        rawMode === 'raw-nal' ||
        rawMode === 'fmp4-lowlatency' ||
        rawMode === 'yuv420p-webgl' ||
        rawMode === 'mjpeg-delta'
          ? rawMode
          : (this.negotiatedVideo ?? 'mjpeg-delta');
      const msg: WsStreamModeMessage = {
        type: 'stream_mode',
        negotiated_video: negotiatedVideo,
        codec:
          typeof parsed['codec'] === 'string' && parsed['codec'].trim().length > 0
            ? parsed['codec'].trim()
            : undefined,
        stream_source:
          typeof parsed['stream_source'] === 'string' && parsed['stream_source'].trim().length > 0
            ? parsed['stream_source'].trim()
            : typeof parsed['source'] === 'string' && parsed['source'].trim().length > 0
              ? parsed['source'].trim()
              : undefined,
        detail: typeof parsed['detail'] === 'string' ? parsed['detail'] : undefined,
      };
      this.negotiatedVideo = negotiatedVideo;
      this.callbacks.onStreamMode?.(msg);
      return;
    }

    if (msgType === 'stream_control_ack') {
      const ack: WsStreamControlAckMessage = {
        type: 'stream_control_ack',
        ok: typeof parsed['ok'] === 'boolean' ? parsed['ok'] : undefined,
        primary: typeof parsed['primary'] === 'boolean' ? parsed['primary'] : undefined,
        secondary: typeof parsed['secondary'] === 'boolean' ? parsed['secondary'] : undefined,
        audio: typeof parsed['audio'] === 'boolean' ? parsed['audio'] : undefined,
        lockscreen_preview:
          typeof parsed['lockscreen_preview'] === 'boolean'
            ? parsed['lockscreen_preview']
            : undefined,
        transport:
          typeof parsed['transport'] === 'string'
            ? parsed['transport']
            : typeof parsed['source'] === 'string'
              ? parsed['source']
              : undefined,
        active_link: typeof parsed['active_link'] === 'string' ? parsed['active_link'] : undefined,
        link_mode: typeof parsed['link_mode'] === 'string' ? parsed['link_mode'] : undefined,
        capture_backend:
          typeof parsed['capture_backend'] === 'string' ? parsed['capture_backend'] : undefined,
        detail: typeof parsed['detail'] === 'string' ? parsed['detail'] : undefined,
      };
      this.callbacks.onStreamControlAck?.(ack);
      return;
    }

    if (msgType === 'device_status' && typeof parsed['device'] === 'object' && parsed['device']) {
      const telemetry =
        typeof parsed['telemetry'] === 'object' && parsed['telemetry'] !== null
          ? (parsed['telemetry'] as TelemetrySnapshot)
          : undefined;
      const streamStats =
        typeof parsed['stream_stats'] === 'object' && parsed['stream_stats'] !== null
          ? (parsed['stream_stats'] as VideoStreamStats)
          : undefined;
      this.callbacks.onDeviceStatus?.(parsed['device'] as DeviceSummary, telemetry, streamStats);
    }
  }

  private handleClose(event: CloseEvent): void {
    this.closed = true;
    this.clearAuthTimer();
    this.clearHeartbeatTimer();
    if (!this.authenticated && !this.readySettled) {
      if (event.code === 4001 || event.code === 4003) {
        this.failAuth(new Error(`WebSocket auth closed before auth_ok (code=${event.code})`));
      } else if (event.code === 4002) {
        this.readySettled = true;
        this.rejectReady(new Error(`WebSocket closed due to invalid snapshot (code=${event.code})`));
      } else {
        this.failTransport(
          new WsTransportError(`WebSocket closed before auth_ok (code=${event.code})`),
        );
      }
    }
    this.callbacks.onClose?.(event);
  }

  private failAuth(err: Error): void {
    this.clearAuthTimer();
    this.clearHeartbeatTimer();
    this.callbacks.onAuthError?.(err);
    if (!this.readySettled) {
      this.readySettled = true;
      this.rejectReady(err);
    }
  }

  private failTransport(err: WsTransportError): void {
    this.clearAuthTimer();
    this.clearHeartbeatTimer();
    if (!this.readySettled) {
      this.readySettled = true;
      this.rejectReady(err);
    }
  }

  private clearAuthTimer(): void {
    if (this.authTimer !== null) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }
  }

  private startHeartbeatTimer(): void {
    this.clearHeartbeatTimer();
    if (this.closed || this.heartbeatIntervalMs <= 0) {
      return;
    }
    this.heartbeatTimer = setInterval(() => {
      this.sendJson({ type: 'heartbeat' });
    }, this.heartbeatIntervalMs);
  }

  private clearHeartbeatTimer(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }
}

export interface UnioDeckClientOptions {
  callerSessionId?: string;
  baseUrl: string;
  wsBaseUrl?: string;
  token: string;
  role?: ClientRole;
  fetchImpl?: typeof fetch;
  webSocketFactory?: (url: string) => WebSocket;
}

export function validCaller(id: unknown): id is string {
  return typeof id === 'string' && /^[^:]+:.+$/.test(id) && !id.includes('::') && /^[!-~]+$/.test(id) && !id.includes(',') && !id.endsWith(':') &&
    !/^(agent-readonly|human-operator|uniodeck-cli|py-sdk-[0-9]*)$/.test(id);
}

export class UnioDeckClient {
  private readonly caller?: string;
  private baseUrl: string;
  private wsBaseUrl: string;
  private token: string;
  private role: ClientRole;
  private daemonProfile: DaemonProfile = 'offline-simulation-v2';
  private readonly fetchImpl: typeof fetch;
  private readonly webSocketFactory?: (url: string) => WebSocket;

  constructor(options: UnioDeckClientOptions) {
    this.caller = options.callerSessionId;
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.wsBaseUrl = (options.wsBaseUrl ?? toWsBaseUrl(this.baseUrl)).replace(/\/+$/, '');
    this.token = options.token;
    this.role = options.role ?? 'control';
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.webSocketFactory = options.webSocketFactory;
  }

  get currentBaseUrl(): string {
    return this.baseUrl;
  }

  get currentRole(): ClientRole {
    return this.role;
  }

  get isLiveDev(): boolean {
    return this.daemonProfile === 'live-dev-v2';
  }

  get profile(): DaemonProfile {
    return this.daemonProfile;
  }

  setDaemonProfile(profile: DaemonProfile): void {
    this.daemonProfile = profile;
  }

  get hasToken(): boolean {
    return this.token.length > 0;
  }

  updateConfig(patch: Partial<Pick<RuntimeConfig, 'baseUrl' | 'wsBaseUrl' | 'token' | 'role'>>): void {
    if (patch.baseUrl !== undefined) {
      this.baseUrl = patch.baseUrl.replace(/\/+$/, '');
      this.wsBaseUrl = (patch.wsBaseUrl ?? toWsBaseUrl(this.baseUrl)).replace(/\/+$/, '');
    } else if (patch.wsBaseUrl !== undefined) {
      this.wsBaseUrl = patch.wsBaseUrl.replace(/\/+$/, '');
    }
    if (patch.token !== undefined) {
      this.token = patch.token;
    }
    if (patch.role !== undefined) {
      this.role = patch.role;
    }
  }

  connectDeviceStream(deviceId: string, options: Omit<ConnectStreamOptions, 'role'> & { role?: ClientRole }): DeviceStreamSession {
    return new DeviceStreamSession(this.wsBaseUrl, deviceId, this.token, {
      role: options.role ?? this.role,
      allowLiveRead: options.allowLiveRead ?? this.isLiveDev,
      codecs: options.codecs,
      lockscreenPreview: options.lockscreenPreview,
      authTimeoutMs: options.authTimeoutMs,
      heartbeatIntervalMs: options.heartbeatIntervalMs,
      webSocketFactory: options.webSocketFactory ?? this.webSocketFactory,
      callbacks: options.callbacks,
    });
  }

  async getHealth(): Promise<HealthResponse> {
    const health = await this.request<HealthResponse>('GET', '/api/v1/health', undefined, false);
    const allowLive = health?.profile === 'live-dev-v2';
    if (!validSnapshot(health, '', allowLive)) throw new Error('Invalid health response');
    if (health.profile === 'live-dev-v2' || health.profile === 'offline-simulation-v2') {
      this.daemonProfile = health.profile;
    }
    return health;
  }

  async listDevices(): Promise<DeviceSummary[]> {
    const res = await this.request<DeviceSummary[] | { devices: DeviceSummary[] }>('GET', '/api/v1/devices');
    const allowLive = this.isLiveDev;
    if (!Array.isArray(res)) {
      if (!res || typeof res !== 'object') throw new Error('Invalid device list');
      const { devices, ...meta } = res;
      if (!validSnapshot(meta, '', allowLive) || 'device' in meta || 'device_id' in meta ||
          'gate_state' in meta || 'lease_state' in meta || !Array.isArray(devices)) {
        throw new Error('Invalid device list');
      }
    }
    const rows = Array.isArray(res) ? res : res.devices;
    const seen = new Set<string>();
    for (const row of rows) {
      if (!validSummary(row, row?.device_id, allowLive) || seen.has(row.device_id)) {
        throw new Error('Invalid or duplicate device');
      }
      seen.add(row.device_id);
    }
    return rows;
  }

  async getDeviceStatus(deviceId: string): Promise<DeviceStatusResponse> {
    if (!validCaller(this.caller) || !validTarget(deviceId)) {
      throw new Error('Single target and explicit session required');
    }
    const v = await this.request<DeviceStatusResponse>(
      'GET',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/status`,
    );
    const allowLive = this.isLiveDev;
    if (!validStatus(v, deviceId, allowLive) || v.device_id !== deviceId) {
      throw new Error('Invalid device status snapshot');
    }
    if (!allowLive) {
      if (v.live_read !== false || v.simulated !== true) {
        throw new Error('Invalid offline snapshot');
      }
    } else if (typeof v.live_read !== 'boolean' || typeof v.simulated !== 'boolean') {
      throw new Error('Invalid live-dev status snapshot');
    }
    return v;
  }

  async capture(deviceId: string, req: CaptureRequest = {}): Promise<CaptureResponse> {
    return this.request<CaptureResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/capture`,
      {
        display_id: req.display_id ?? 0,
        include_ui_tree: req.include_ui_tree ?? false,
      },
    );
  }

  async fetchCaptureBlob(imageUrl: string): Promise<Blob> {
    const trimmed = imageUrl.trim();
    if (!trimmed) {
      throw new ApiError(400, 'ERR_INVALID_CAPTURE_URL', 'Capture image URL is empty', false);
    }
    let resolved: URL;
    let baseOrigin: string;
    try {
      resolved = new URL(trimmed, `${this.baseUrl}/`);
      baseOrigin = new URL(`${this.baseUrl}/`).origin;
    } catch {
      throw new ApiError(400, 'ERR_INVALID_CAPTURE_URL', `Malformed capture URL: ${trimmed}`, false);
    }
    if (resolved.origin !== baseOrigin) {
      throw new ApiError(
        403,
        'ERR_CROSS_ORIGIN_CAPTURE',
        `Refused to send Bearer auth to cross-origin capture URL: ${resolved.origin}`,
        false,
      );
    }
    // Never propagate auth tokens via query string; only use Authorization Bearer header.
    const headers: Record<string, string> = {
      Accept: 'image/png, image/jpeg, image/*;q=0.8',
    };
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }
    const resp = await this.fetchImpl(resolved.toString(), {
      method: 'GET',
      headers,
    });
    if (!resp.ok) {
      let code = `HTTP_${resp.status}`;
      let message = resp.statusText || `Capture fetch failed (${resp.status})`;
      let retryable = resp.status >= 500 || resp.status === 423;
      try {
        const errBody = (await resp.json()) as Record<string, unknown>;
        if (typeof errBody['code'] === 'string') code = errBody['code'];
        if (typeof errBody['message'] === 'string') message = errBody['message'];
        if (typeof errBody['retryable'] === 'boolean') retryable = errBody['retryable'];
      } catch {
        // Non-JSON error body; keep status defaults.
      }
      throw new ApiError(resp.status, code, message, retryable);
    }
    return await resp.blob();
  }

  async uiAct(deviceId: string, req: UiActRequest): Promise<UiActResponse> {
    return this.request<UiActResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/ui-act`,
      req,
    );
  }

  async execShell(deviceId: string, req: ShellRequest): Promise<ShellResponse> {
    return this.request<ShellResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/shell`,
      req,
    );
  }

  async queryLogs(deviceId: string, params: LogsQueryParams = {}): Promise<LogsQueryResponse> {
    const query = new URLSearchParams();
    if (params.sources && params.sources.length > 0) {
      query.set('sources', params.sources.join(','));
    }
    if (params.since_ms !== undefined) query.set('since_ms', String(params.since_ms));
    if (params.until_ms !== undefined) query.set('until_ms', String(params.until_ms));
    if (params.min_level) query.set('min_level', params.min_level);
    if (params.before_seq) query.set('before_seq', String(params.before_seq));
    if (params.exclude_tag) query.set('exclude_tag', params.exclude_tag);
    if (params.keyword) query.set('keyword', params.keyword);
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    if (params.regex === true) query.set('regex', 'true');
    if (params.exclude) query.set('exclude', params.exclude);
    if (params.tag) query.set('tag', params.tag);
    if (params.pid !== undefined && Number.isSafeInteger(params.pid)) {
      query.set('pid', String(params.pid));
    }
    if (params.domain) query.set('domain', params.domain);
    const qs = query.toString();
    const path = `/api/v1/devices/${encodeURIComponent(deviceId)}/logs${qs ? `?${qs}` : ''}`;
    const raw = await this.request<{
      count?: number;
      total_matched?: number; limited_count?: number; next_before_seq?: number | null; truncated?: boolean;
      entries?: Array<Record<string, unknown>>;
      spill_path?: string;
    }>('GET', path);
    const entries = Array.isArray(raw.entries)
      ? raw.entries.map((item) => normalizeJsonLogEntry(item))
      : [];
    return {
      count: typeof raw.count === 'number' ? raw.count : entries.length,
      entries,
      total_matched: raw.total_matched, limited_count: raw.limited_count,
      next_before_seq: raw.next_before_seq, truncated: raw.truncated,
      spill_path: raw.spill_path,
    };
  }

  async listFaultLogs(deviceId: string, limit = 50): Promise<FaultLogListResponse> {
    const qs = new URLSearchParams({ limit: String(limit) });
    try {
      const res = await this.request<FaultLogListResponse>(
        'GET',
        `/api/v1/devices/${encodeURIComponent(deviceId)}/faultlogs?${qs.toString()}`,
      );
      if (res.device_id !== deviceId || !Array.isArray(res.entries)) throw new Error('Invalid diagnostic response');
      return {
        ...res,
        status: res.status ?? (res.live_read || res.simulated ? 'complete' : 'failed'),
        device_id: res.device_id ?? deviceId,
        live_read: Boolean(res.live_read),
        simulated: Boolean(res.simulated),
        entries: Array.isArray(res.entries) ? res.entries : [],
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return {
          status: 'unsupported',
          device_id: deviceId,
          live_read: false,
          simulated: false,
          entries: [],
        };
      }
      throw err;
    }
  }

  async getFaultLog(deviceId: string, filename: string): Promise<FaultLogDetailResponse | null> {
    try {
      return await this.request<FaultLogDetailResponse>(
        'GET',
        `/api/v1/devices/${encodeURIComponent(deviceId)}/faultlogs/${encodeURIComponent(filename)}`,
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  async getPstore(deviceId: string): Promise<PstoreResponse> {
    try {
      const res = await this.request<PstoreResponse>(
        'GET',
        `/api/v1/devices/${encodeURIComponent(deviceId)}/pstore`,
      );
      if (res.device_id !== deviceId || !Array.isArray(res.files)) throw new Error('Invalid diagnostic response');
      return {
        ...res,
        status: res.status ?? (res.live_read || res.simulated ? 'complete' : 'failed'),
        device_id: res.device_id ?? deviceId,
        live_read: Boolean(res.live_read),
        simulated: Boolean(res.simulated),
        available: Boolean(res.available),
        files: Array.isArray(res.files) ? res.files : [],
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        return {
          status: 'unsupported',
          device_id: deviceId,
          live_read: false,
          simulated: false,
          available: false,
          files: [],
        };
      }
      throw err;
    }
  }

  async runRegression(deviceId: string, req: RegressionRequest): Promise<RegressionResponse> {
    const tag = regressionBuildTag(req.build_tag);
    if (!validRegressionTarget(deviceId) || !tag) throw new Error('Missing regression target or build');
    const result = await this.request<RegressionResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/regression`,
      { ...req, build_tag: tag },
    );
    return checkedRegression(result, deviceId, tag);
  }

  async lifecycleOp(
    deviceId: string,
    op: LifecycleOpName | string,
    params: Record<string, unknown> = {},
  ): Promise<LifecycleResponse> {
    if (!validTarget(deviceId)) {
      throw new Error('Single target required');
    }
    return this.request<LifecycleResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/lifecycle`,
      { op, params },
    );
  }

  async createForensicBundle(
    deviceId: string,
    windowSec = 60,
    reason = 'manual_ui_capture',
  ): Promise<ForensicBundleResponse> {
    return this.request<ForensicBundleResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/forensic-bundle`,
      { window_sec: windowSec, reason },
    );
  }

  async getTakeoverStatus(deviceId: string): Promise<TakeoverStatusResponse> {
    if (!validCaller(this.caller) || !validTarget(deviceId)) {
      throw new Error('Single target and explicit session required');
    }
    const v = await this.request<TakeoverStatusResponse>(
      'GET',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/takeover`,
    );
    const allowLive = this.isLiveDev;
    if (!validTakeover(v, deviceId, allowLive)) {
      throw new Error('Invalid takeover status snapshot');
    }
    if (!allowLive) {
      if (v.live_read !== false) {
        throw new Error('Invalid offline snapshot');
      }
    } else if (v.live_read !== undefined && typeof v.live_read !== 'boolean') {
      throw new Error('Invalid live-dev takeover snapshot');
    }
    return v;
  }

  async requestTakeover(deviceId: string): Promise<TakeoverStatusResponse> {
    if (!validTarget(deviceId)) throw new Error('Single target required');
    const status = await this.request<TakeoverStatusResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/takeover`,
      {},
    );
    if (!validTakeover(status, deviceId, this.isLiveDev)) throw new Error('Invalid takeover');
    return status;
  }

  async requestHandback(deviceId: string, note = ''): Promise<HumanInterventionSummary> {
    return this.request<HumanInterventionSummary>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/handback`,
      { note },
    );
  }

  async getBaselineDiff(
    deviceId: string,
    baselineBuild: string,
    candidateBuild: string,
  ): Promise<BaselineDiffResponse> {
    const qs = new URLSearchParams({
      device_id: deviceId,
      baseline_build: baselineBuild,
      candidate_build: candidateBuild,
    });
    return this.request<BaselineDiffResponse>('GET', `/api/v1/baselines/diff?${qs.toString()}`);
  }

  async listPhysicalCameras(): Promise<PhysicalCameraInfo[]> {
    const res = await this.request<{ cameras?: PhysicalCameraInfo[] }>(
      'GET',
      '/api/v1/physical/cameras',
    );
    return Array.isArray(res.cameras) ? res.cameras : [];
  }

  async getPhysicalCalibration(
    deviceId: string,
    cameraId?: string,
  ): Promise<OpticalCalibrationResponse> {
    const qs = new URLSearchParams();
    if (cameraId) qs.set('camera_id', cameraId);
    const suffix = qs.toString();
    return this.request<OpticalCalibrationResponse>(
      'GET',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/physical/calibration${suffix ? `?${suffix}` : ''}`,
    );
  }

  async savePhysicalCalibration(
    deviceId: string,
    req: {
      camera_id?: string;
      quad: OpticalCornerQuad;
      target_width?: number;
      target_height?: number;
    },
  ): Promise<OpticalCalibrationResponse> {
    return this.request<OpticalCalibrationResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/physical/calibration`,
      req,
    );
  }

  async deletePhysicalCalibration(
    deviceId: string,
    cameraId?: string,
  ): Promise<{ ok: boolean; removed: number }> {
    const qs = new URLSearchParams();
    if (cameraId) qs.set('camera_id', cameraId);
    const suffix = qs.toString();
    return this.request<{ ok: boolean; removed: number }>(
      'DELETE',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/physical/calibration${suffix ? `?${suffix}` : ''}`,
    );
  }

  async capturePhysicalSnapshot(
    deviceId: string,
    req: {
      camera_id?: string;
      compare_virtual?: boolean;
      display_id?: 0 | 1;
    } = {},
  ): Promise<OpticalSnapshotResponse> {
    return this.request<OpticalSnapshotResponse>(
      'POST',
      `/api/v1/devices/${encodeURIComponent(deviceId)}/physical/snapshot`,
      {
        camera_id: req.camera_id,
        compare_virtual: req.compare_virtual ?? true,
        display_id: req.display_id ?? 0,
      },
    );
  }

  async fetchPhysicalFrameBlob(
    deviceId: string,
    opts: {
      cameraId?: string;
      rectified?: boolean;
      imageUrl?: string;
    } = {},
  ): Promise<Blob> {
    if (opts.imageUrl) {
      return this.fetchCaptureBlob(opts.imageUrl);
    }
    const qs = new URLSearchParams();
    if (opts.cameraId) qs.set('camera_id', opts.cameraId);
    if (opts.rectified !== undefined) qs.set('rectified', String(opts.rectified));
    const suffix = qs.toString();
    return this.fetchCaptureBlob(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/physical/frame${suffix ? `?${suffix}` : ''}`,
    );
  }

  private async request<T>(
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    body?: unknown,
    requireAuth = true,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (requireAuth && this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }
    if (method === 'GET' && /^\/api\/v1\/devices\/[^/]+\/(status|takeover)$/.test(path)) {
      if (!validCaller(this.caller)) throw new Error('Missing caller');
      headers['X-UnioDeck-Caller'] = this.caller;
    }
    let encodedBody: string | undefined;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      encodedBody = JSON.stringify(body);
    }

    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: encodedBody,
      redirect: 'error',
    }).catch((error: unknown) => {
      if (error instanceof TypeError) throw new ApiError(0, 'TRANSPORT', 'Connection unavailable', true);
      throw error;
    });

    if (!resp.ok) {
      // A regression 401 revokes the current selection even if the response
      // body never finishes. Let the request owner check its generation now.
      if (resp.status === 401 && method === 'POST' && /^\/api\/v1\/devices\/[^/]+\/regression$/.test(path)) {
        throw new ApiError(401, 'HTTP_401', resp.statusText || 'Request failed (401)');
      }
      let code = `HTTP_${resp.status}`;
      let message = resp.statusText || `Request failed (${resp.status})`;
      let retryable = resp.status >= 500 || resp.status === 423;
      try {
        const errBody = (await resp.json()) as Record<string, unknown>;
        if (typeof errBody['code'] === 'string') code = errBody['code'];
        if (typeof errBody['message'] === 'string') message = errBody['message'];
        if (typeof errBody['retryable'] === 'boolean') retryable = errBody['retryable'];
      } catch {
        // Non-JSON error body; keep status defaults.
      }
      throw new ApiError(resp.status, code, message, retryable);
    }

    return (await resp.json()) as T;
  }
}
