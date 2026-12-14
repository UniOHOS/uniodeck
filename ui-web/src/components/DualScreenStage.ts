// Dual-display VideoSurface stage with centered modern phone bezel,
// floating hardware dock, 24-byte CH_INPUT mapping, OHOS keycodes,
// pointer-capture touch ripples, stream controls, and strict read-only lock.

import {
  INPUT_MOD_ALT,
  INPUT_MOD_CTRL,
  INPUT_MOD_META,
  INPUT_MOD_SHIFT,
  InputEventKind,
  type CapabilityManifest,
  type DeviceTier,
  type InputEventRecord,
  type MuxFrame,
  type NegotiatedVideoMode,
  type OpticalCalibrationResponse,
  type OpticalCornerQuad,
  type OpticalSnapshotResponse,
  type PhysicalCameraInfo,
  type PhysicalDisplayHealthSnapshot,
  type PrivacyState,
  type StreamControlOptions,
  type TransportState,
  type WsStreamControlAckMessage,
} from '../api/client';
import { formatLocalTime, onLocaleChange, t, type Locale, type TranslationKey } from '../i18n';
import {
  VideoSurface,
  type VideoLoadingStage,
  type VideoSurfaceStats,
} from '../video/VideoSurface';
import {
  DEFAULT_OPTICAL_QUAD,
  OpticalCalibrationOverlay,
  cloneOpticalQuad,
  formatOpticalMetricsText,
  resolveOpticalVerdictMeta,
  validateOpticalQuad,
  type QuadValidationResult,
} from './OpticalCalibrationOverlay';
import { createIcon, setButtonIconLabel, type IconName } from './icons';

export type OpticalViewMode = 'side-by-side' | 'pip' | 'calibrate';

// Official HarmonyOS MultimodalInput keycodes (aligned with oh_key_code.h).
export const DOM_CODE_TO_OHOS_KEYCODE: Readonly<Record<string, number>> = {
  Digit0: 2000,
  Digit1: 2001,
  Digit2: 2002,
  Digit3: 2003,
  Digit4: 2004,
  Digit5: 2005,
  Digit6: 2006,
  Digit7: 2007,
  Digit8: 2008,
  Digit9: 2009,
  KeyA: 2017,
  KeyB: 2018,
  KeyC: 2019,
  KeyD: 2020,
  KeyE: 2021,
  KeyF: 2022,
  KeyG: 2023,
  KeyH: 2024,
  KeyI: 2025,
  KeyJ: 2026,
  KeyK: 2027,
  KeyL: 2028,
  KeyM: 2029,
  KeyN: 2030,
  KeyO: 2031,
  KeyP: 2032,
  KeyQ: 2033,
  KeyR: 2034,
  KeyS: 2035,
  KeyT: 2036,
  KeyU: 2037,
  KeyV: 2038,
  KeyW: 2039,
  KeyX: 2040,
  KeyY: 2041,
  KeyZ: 2042,
  Enter: 2054,
  NumpadEnter: 2054,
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
  ContextMenu: 2067,
};

export function mapKeyboardEventToOhosKeycode(event: KeyboardEvent): number {
  const byCode = DOM_CODE_TO_OHOS_KEYCODE[event.code];
  if (byCode !== undefined) {
    return byCode;
  }
  if (event.key === 'Enter') return 2054;
  if (event.key === 'Backspace') return 2055;
  if (event.key === 'Escape') return 2070;
  if (event.key === ' ') return 2050;
  if (event.key === 'Tab') return 2049;
  if (event.key === 'Delete') return 2071;
  return 0;
}

// Backward-compatible export alias retained for existing callers.
export const mapKeyboardEventToLinuxKeycode = mapKeyboardEventToOhosKeycode;

export function extractModifierMask(event: {
  shiftKey?: boolean;
  ctrlKey?: boolean;
  altKey?: boolean;
  metaKey?: boolean;
}): number {
  let mask = 0;
  if (event.shiftKey) mask |= INPUT_MOD_SHIFT;
  if (event.ctrlKey) mask |= INPUT_MOD_CTRL;
  if (event.altKey) mask |= INPUT_MOD_ALT;
  if (event.metaKey) mask |= INPUT_MOD_META;
  return mask;
}

export function mapClientPointToDisplay(
  clientX: number,
  clientY: number,
  rect: DOMRect,
  displayWidth: number,
  displayHeight: number,
): { x: number; y: number } {
  const safeW = rect.width > 0 ? rect.width : 1;
  const safeH = rect.height > 0 ? rect.height : 1;
  const relX = Math.min(1, Math.max(0, (clientX - rect.left) / safeW));
  const relY = Math.min(1, Math.max(0, (clientY - rect.top) / safeH));
  return {
    x: Math.min(Math.max(0, displayWidth - 1), Math.round(relX * (displayWidth - 1))),
    y: Math.min(Math.max(0, displayHeight - 1), Math.round(relY * (displayHeight - 1))),
  };
}

export type TransportLinkKind = 'usb' | 'wifi' | 'portable' | 'devtap' | 'off';

export interface ResolvedTransportLink {
  kind: TransportLinkKind;
  label: string;
  tone: TransportLinkKind;
}

function makeLinkResult(kind: TransportLinkKind, locale?: Locale): ResolvedTransportLink {
  const keyMap: Readonly<Record<TransportLinkKind, TranslationKey>> = {
    usb: 'transport.usb',
    wifi: 'transport.wifi',
    portable: 'transport.portable',
    devtap: 'transport.devtap',
    off: 'transport.standby',
  };
  return {
    kind,
    tone: kind,
    label: t(keyMap[kind], undefined, locale),
  };
}

export function resolveTransportLinkLabel(opts: {
  transport?: TransportState | string;
  tier?: DeviceTier;
  ack?: WsStreamControlAckMessage;
  locale?: Locale;
}): ResolvedTransportLink {
  const hintParts = [
    opts.ack?.capture_backend,
    opts.ack?.link_mode,
    opts.ack?.transport,
    opts.ack?.active_link,
    typeof opts.transport === 'string' ? opts.transport : opts.transport?.active_link,
  ]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim().toLowerCase());

  const combined = hintParts.join(' ');
  const activeLink =
    typeof opts.transport === 'object' && opts.transport !== null
      ? opts.transport.active_link.toLowerCase()
      : undefined;

  // Priority 1: DevTap direct high-privilege tap
  if (
    combined.includes('devtap') ||
    combined.includes('dev_tap') ||
    combined.includes('dev-tap') ||
    activeLink === 'dev_tap'
  ) {
    return makeLinkResult('devtap', opts.locale);
  }

  // Priority 2: Encrypted Wi-Fi (agent_wifi / wifi_noise_ik / wifi)
  if (
    combined.includes('agent_wifi') ||
    combined.includes('wifi_noise_ik') ||
    combined.includes('noise_ik') ||
    combined.includes('noise') ||
    combined.includes('wifi') ||
    activeLink === 'wifi' ||
    activeLink === 'wifi_noise_ik' ||
    activeLink === 'agent_wifi'
  ) {
    return makeLinkResult('wifi', opts.locale);
  }

  // Priority 3: High-speed USB agent (agent_usb / usb_uds) MUST NEVER downgrade to Portable 2A
  if (
    combined.includes('agent_usb') ||
    combined.includes('usb_uds') ||
    combined.includes('uds') ||
    activeLink === 'usb_uds' ||
    activeLink === 'agent_usb'
  ) {
    return makeLinkResult('usb', opts.locale);
  }

  // Priority 4: Explicit portable_2a / portable fallback
  if (combined.includes('portable_2a') || combined.includes('portable') || combined.includes('2a')) {
    return makeLinkResult('portable', opts.locale);
  }

  // Priority 5: Generic 'usb' link without explicit uds/agent hint -> refine by tier
  if (activeLink === 'usb' || combined.includes('usb')) {
    if (opts.tier === 'TIER_DEV_NATIVE_1') {
      return makeLinkResult('devtap', opts.locale);
    }
    if (opts.tier === 'TIER_PORTABLE_2A') {
      return makeLinkResult('portable', opts.locale);
    }
    return makeLinkResult('usb', opts.locale);
  }

  // Priority 6: Tier-only fallback before link hint arrives
  if (opts.tier === 'TIER_DEV_NATIVE_1') {
    return makeLinkResult('devtap', opts.locale);
  }
  if (opts.tier === 'TIER_PORTABLE_2A') {
    return makeLinkResult('portable', opts.locale);
  }

  return makeLinkResult('off', opts.locale);
}

export type StageToastTone = 'info' | 'warn' | 'ok';

export interface StageFitDimensions {
  width: number;
  height: number;
}

export interface StageSurfaceFitInput {
  stageWidth: number;
  stageHeight: number;
  primaryFrame: StageFitDimensions;
  secondaryVisible?: boolean;
  secondaryFrame?: StageFitDimensions;
  paddingHorizontal?: number;
  paddingVertical?: number;
  bezelChromeHorizontal?: number;
  bezelChromeVertical?: number;
  dualGap?: number;
  dualStackedBreakpointWidth?: number;
}

export interface FittedSurfaceSize {
  width: number;
  height: number;
  availW: number;
  availH: number;
}

export interface StageSurfaceFitResult {
  primary: FittedSurfaceSize;
  secondary: FittedSurfaceSize | null;
  layoutMode: 'single' | 'dual-row' | 'dual-column';
}

function fitInscribedSurface(
  availW: number,
  availH: number,
  frame: StageFitDimensions,
): FittedSurfaceSize {
  const safeAvailW = Math.max(1, Math.floor(availW));
  const safeAvailH = Math.max(1, Math.floor(availH));
  const fw = Number.isFinite(frame.width) && frame.width > 0 ? frame.width : 1080;
  const fh = Number.isFinite(frame.height) && frame.height > 0 ? frame.height : 2400;
  const aspect = fw / fh;

  let width = safeAvailW;
  let height = Math.round(width / aspect);
  if (height > safeAvailH) {
    height = safeAvailH;
    const lowW = Math.max(1, Math.min(safeAvailW, Math.floor(height * aspect)));
    const highW = Math.max(1, Math.min(safeAvailW, Math.ceil(height * aspect)));
    width = Math.abs(lowW / height - aspect) <= Math.abs(highW / height - aspect) ? lowW : highW;
  } else {
    const lowH = Math.max(1, Math.min(safeAvailH, Math.floor(width / aspect)));
    const highH = Math.max(1, Math.min(safeAvailH, Math.ceil(width / aspect)));
    height = Math.abs(width / lowH - aspect) <= Math.abs(width / highH - aspect) ? lowH : highH;
  }

  return {
    width: Math.max(1, Math.min(safeAvailW, width)),
    height: Math.max(1, Math.min(safeAvailH, height)),
    availW: safeAvailW,
    availH: safeAvailH,
  };
}

export function computeStageSurfaceFit(input: StageSurfaceFitInput): StageSurfaceFitResult {
  const padH = input.paddingHorizontal ?? 40;
  const padV = input.paddingVertical ?? 26;
  const bezelH = input.bezelChromeHorizontal ?? 16;
  const bezelV = input.bezelChromeVertical ?? 16;
  const dualGap = input.dualGap ?? 20;
  const stackedBreakpoint = input.dualStackedBreakpointWidth ?? 640;

  const innerW = Math.max(1, input.stageWidth - padH);
  const innerH = Math.max(1, input.stageHeight - padV);

  if (!input.secondaryVisible) {
    const availW = Math.max(1, innerW - bezelH);
    const availH = Math.max(1, innerH - bezelV);
    return {
      primary: fitInscribedSurface(availW, availH, input.primaryFrame),
      secondary: null,
      layoutMode: 'single',
    };
  }

  const secFrame = input.secondaryFrame ?? { width: 1920, height: 1080 };
  const stacked = innerW < stackedBreakpoint;
  if (stacked) {
    const paneAvailW = Math.max(1, innerW - bezelH);
    const paneAvailH = Math.max(1, Math.floor((innerH - dualGap) / 2) - bezelV);
    return {
      primary: fitInscribedSurface(paneAvailW, paneAvailH, input.primaryFrame),
      secondary: fitInscribedSurface(paneAvailW, paneAvailH, secFrame),
      layoutMode: 'dual-column',
    };
  }

  const paneAvailW = Math.max(1, Math.floor((innerW - dualGap) / 2) - bezelH);
  const paneAvailH = Math.max(1, innerH - bezelV);
  return {
    primary: fitInscribedSurface(paneAvailW, paneAvailH, input.primaryFrame),
    secondary: fitInscribedSurface(paneAvailW, paneAvailH, secFrame),
    layoutMode: 'dual-row',
  };
}

export interface DualScreenStageOptions {
  onInput?: (record: InputEventRecord) => void;
  onDisplayFocusChange?: (displayId: 0 | 1) => void;
  onStreamControl?: (opts: StreamControlOptions) => void;
  onRequestIdr?: (displayId: 0 | 1) => void;
  onAudioToggle?: (enabled: boolean) => Promise<boolean> | boolean | void;
  onAudioVolumeChange?: (volume: number) => void;
  onAudioMuteChange?: (muted: boolean) => void;
  onAudioResume?: () => Promise<boolean> | boolean | void;
  onSurfaceFps?: (displayId: 0 | 1, fps: number) => void;
  onStatsChange?: (displayId: 0 | 1, stats: VideoSurfaceStats) => void;
  onPasteText?: (text: string) => Promise<void> | void;
  onFilterPhysicalHealthLogs?: () => void;
  onWideStageChange?: (wide: boolean) => void;
  onOpenCommandPalette?: () => void;
  onControlsStateChange?: () => void;
  onOpticalListCameras?: () => Promise<PhysicalCameraInfo[]>;
  onOpticalGetCalibration?: (
    deviceId: string,
    cameraId?: string,
  ) => Promise<OpticalCalibrationResponse>;
  onOpticalSaveCalibration?: (
    deviceId: string,
    req: {
      camera_id?: string;
      quad: OpticalCornerQuad;
      target_width?: number;
      target_height?: number;
    },
  ) => Promise<OpticalCalibrationResponse>;
  onOpticalResetCalibration?: (deviceId: string, cameraId?: string) => Promise<void>;
  onOpticalSnapshot?: (
    deviceId: string,
    opts: { cameraId?: string; compareVirtual: boolean; displayId: 0 | 1 },
  ) => Promise<OpticalSnapshotResponse>;
  onOpticalFetchFrameBlob?: (
    deviceId: string,
    opts: { cameraId?: string; rectified: boolean; imageUrl?: string },
  ) => Promise<Blob>;
}

const POINTER_MOVE_THROTTLE_MS = 8;
const STAGE_TOAST_DURATION_MS = 2500;
const ALT_N_DOUBLE_TAP_WINDOW_MS = 1800;
const AUDIO_VOLUME_STORAGE_KEY = 'uniodeck.audio.volume';
const AUDIO_MUTED_STORAGE_KEY = 'uniodeck.audio.muted';
const DEFAULT_AUDIO_VOLUME = 0.85;

function getAudioStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && typeof window.localStorage?.getItem === 'function') {
      return window.localStorage;
    }
  } catch {
    // Ignore storage unavailability in sandboxed contexts.
  }
  return null;
}

function loadSavedAudioVolume(): number {
  try {
    const raw = getAudioStorage()?.getItem(AUDIO_VOLUME_STORAGE_KEY);
    if (raw === null || raw === undefined) return DEFAULT_AUDIO_VOLUME;
    const parsed = Number.parseFloat(raw);
    if (!Number.isFinite(parsed)) return DEFAULT_AUDIO_VOLUME;
    return Math.min(1, Math.max(0, parsed));
  } catch {
    return DEFAULT_AUDIO_VOLUME;
  }
}

function saveAudioVolume(volume: number): void {
  try {
    getAudioStorage()?.setItem(AUDIO_VOLUME_STORAGE_KEY, volume.toFixed(2));
  } catch {
    // Ignore storage unavailability in sandboxed contexts.
  }
}

function loadSavedAudioMuted(): boolean {
  try {
    return getAudioStorage()?.getItem(AUDIO_MUTED_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

function saveAudioMuted(muted: boolean): void {
  try {
    getAudioStorage()?.setItem(AUDIO_MUTED_STORAGE_KEY, muted ? 'true' : 'false');
  } catch {
    // Ignore storage unavailability in sandboxed contexts.
  }
}
const KEYCODE_RECENT_APPS = 2078;
const KEYCODE_NOTIFICATION_SHADE = 2800;
const KEYCODE_CONTROL_CENTER = 2801;

type VirtualGestureMode = 'none' | 'pinch' | 'parallel';

interface ActivePointerState {
  slot: number;
  virtualSlot: number | null;
  virtualMode: VirtualGestureMode;
  virtualModifiers: number;
  displayId: 0 | 1;
  lastSentAt: number;
  lastSentX: number;
  lastSentY: number;
  lastSentVirtualX: number;
  lastSentVirtualY: number;
  pendingMove: { primary: InputEventRecord; virtual: InputEventRecord | null } | null;
  flushTimer: ReturnType<typeof setTimeout> | null;
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!target || !(target instanceof Element)) {
    return false;
  }
  const tag = target.tagName.toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
    return true;
  }
  if (target instanceof HTMLElement && target.isContentEditable) {
    return true;
  }
  const ce = target.getAttribute('contenteditable');
  return ce !== null && ce !== 'false';
}

function clampDisplayCoord(val: number, maxExclusive: number): number {
  const maxVal = Math.max(0, maxExclusive - 1);
  return Math.min(maxVal, Math.max(0, Math.round(val)));
}

function computeVirtualSecondPoint(
  mode: Exclude<VirtualGestureMode, 'none'>,
  pt: { x: number; y: number },
  width: number,
  height: number,
): { x: number; y: number } {
  if (mode === 'pinch') {
    const cx = width / 2;
    const cy = height / 2;
    return {
      x: clampDisplayCoord(2 * cx - pt.x, width),
      y: clampDisplayCoord(2 * cy - pt.y, height),
    };
  }
  const offsetX = Math.round(width * 0.14);
  return {
    x: clampDisplayCoord(pt.x + offsetX, width),
    y: clampDisplayCoord(pt.y, height),
  };
}

function computeVirtualSecondVisualPos(
  mode: Exclude<VirtualGestureMode, 'none'>,
  relX: number,
  relY: number,
  rect: DOMRect,
): { x: number; y: number } {
  const safeW = Math.max(0, rect.width);
  const safeH = Math.max(0, rect.height);
  if (mode === 'pinch') {
    return {
      x: Math.min(safeW, Math.max(0, safeW - relX)),
      y: Math.min(safeH, Math.max(0, safeH - relY)),
    };
  }
  return {
    x: Math.min(safeW, Math.max(0, relX + Math.round(safeW * 0.14))),
    y: Math.min(safeH, Math.max(0, relY)),
  };
}

function makeVirtualDotKey(pointerId: number): number {
  return -(pointerId + 1000);
}

interface ShortcutRowSpec {
  keyLabel: TranslationKey;
  descLabel: TranslationKey;
}

const MOUSE_SHORTCUT_ROWS: readonly ShortcutRowSpec[] = [
  { keyLabel: 'stage.shortcuts.mLeft', descLabel: 'stage.shortcuts.mLeftDesc' },
  { keyLabel: 'stage.shortcuts.mRight', descLabel: 'stage.shortcuts.mRightDesc' },
  { keyLabel: 'stage.shortcuts.mMiddle', descLabel: 'stage.shortcuts.mMiddleDesc' },
  { keyLabel: 'stage.shortcuts.mSide', descLabel: 'stage.shortcuts.mSideDesc' },
  { keyLabel: 'stage.shortcuts.mCtrlDrag', descLabel: 'stage.shortcuts.mCtrlDragDesc' },
  { keyLabel: 'stage.shortcuts.mShiftDrag', descLabel: 'stage.shortcuts.mShiftDragDesc' },
];

const KEYBOARD_SHORTCUT_ROWS: readonly ShortcutRowSpec[] = [
  { keyLabel: 'stage.shortcuts.kEsc', descLabel: 'stage.shortcuts.kEscDesc' },
  { keyLabel: 'stage.shortcuts.kAltH', descLabel: 'stage.shortcuts.kAltHDesc' },
  { keyLabel: 'stage.shortcuts.kAltB', descLabel: 'stage.shortcuts.kAltBDesc' },
  { keyLabel: 'stage.shortcuts.kAltS', descLabel: 'stage.shortcuts.kAltSDesc' },
  { keyLabel: 'stage.shortcuts.kAltP', descLabel: 'stage.shortcuts.kAltPDesc' },
  { keyLabel: 'stage.shortcuts.kAltVol', descLabel: 'stage.shortcuts.kAltVolDesc' },
  { keyLabel: 'stage.shortcuts.kAltN', descLabel: 'stage.shortcuts.kAltNDesc' },
  { keyLabel: 'stage.shortcuts.kCtrlV', descLabel: 'stage.shortcuts.kCtrlVDesc' },
  { keyLabel: 'stage.shortcuts.kHelp', descLabel: 'stage.shortcuts.kHelpDesc' },
];

interface QuickKeyBinding {
  btn: HTMLButtonElement;
  icon?: IconName;
  labelKey: TranslationKey;
  titleKey: TranslationKey;
  isSideButton?: boolean;
}

export class DualScreenStage {
  readonly element: HTMLElement;
  readonly primarySurface: VideoSurface;
  readonly secondarySurface: VideoSurface;
  readonly toastElement: HTMLDivElement;

  private readonly stageGridEl: HTMLDivElement;
  private readonly primaryPane: HTMLDivElement;
  private readonly secondaryPane: HTMLDivElement;
  private primaryBezelEl!: HTMLDivElement;
  private readonly abortTouchHiddenBtn: HTMLButtonElement;
  private readonly cmdkTriggerBtn: HTMLButtonElement;
  private readonly connectionEl = document.createElement('div');
  private readonly lockPillEl: HTMLSpanElement;
  private readonly lockTextEl: HTMLSpanElement;
  private readonly streamMetricsEl: HTMLSpanElement;
  private readonly metricModeEl: HTMLSpanElement;
  private readonly metricResEl: HTMLSpanElement;
  private readonly metricFpsEl: HTMLSpanElement;
  private readonly metricDropsEl: HTMLSpanElement;
  private readonly lockscreenPreviewPillEl: HTMLSpanElement;
  private readonly physicalHealthBtn: HTMLButtonElement;
  private readonly physicalHealthPopoverEl: HTMLDivElement;
  private readonly transportBadgeEl: HTMLSpanElement;
  private readonly privacyMaskBtn: HTMLButtonElement;
  private readonly secondaryToggleBtn: HTMLButtonElement;
  private readonly requestIdrBtn: HTMLButtonElement;
  private readonly audioToggleBtn: HTMLButtonElement;
  private readonly audioVolumeBtn: HTMLButtonElement;
  private readonly audioPopoverEl: HTMLDivElement;
  private readonly audioPopoverTitleEl: HTMLSpanElement;
  private readonly audioPopoverPctEl: HTMLSpanElement;
  private readonly audioMuteBtn: HTMLButtonElement;
  private readonly audioVolumeSliderEl: HTMLInputElement;
  private readonly audioSuspendedBarEl: HTMLDivElement;
  private readonly audioSuspendedTextEl: HTMLSpanElement;
  private readonly audioResumeBtn: HTMLButtonElement;
  private readonly opticalToggleBtn: HTMLButtonElement;
  private readonly shortcutsToggleBtn: HTMLButtonElement;
  private readonly opticalToolbarPaneEl: HTMLDivElement;
  private readonly opticalCameraLabelEl: HTMLSpanElement;
  private readonly opticalCameraSelectEl: HTMLSelectElement;
  private readonly opticalRefreshCamerasBtn: HTMLButtonElement;
  private readonly opticalEmptyNoticeEl: HTMLDivElement;
  private readonly opticalModeSideBtn: HTMLButtonElement;
  private readonly opticalModePipBtn: HTMLButtonElement;
  private readonly opticalModeCalBtn: HTMLButtonElement;
  private readonly opticalVerifyBtn: HTMLButtonElement;
  private opticalReceived = 0;
  private linkReceived = 0;
  private readonly linkEvidence = document.createElement('span');
  private readonly opticalVerdictEl: HTMLSpanElement;
  private readonly opticalMetricsEl: HTMLSpanElement;
  private readonly opticalStatusEl: HTMLSpanElement;
  private readonly opticalSidePaneEl: HTMLDivElement;
  private readonly opticalSideTitleEl: HTMLSpanElement;
  private readonly opticalCalControlsEl: HTMLDivElement;
  private readonly opticalQuadStatusEl: HTMLDivElement;
  private readonly opticalSaveCalBtn: HTMLButtonElement;
  private readonly opticalResetCalBtn: HTMLButtonElement;
  private readonly opticalRectifiedImgEl: HTMLImageElement;
  private readonly opticalSideEmptyEl: HTMLDivElement;
  private readonly opticalOverlay: OpticalCalibrationOverlay;
  private readonly opticalPipCardEl: HTMLDivElement;
  private readonly opticalPipTitleEl: HTMLSpanElement;
  private readonly opticalPipVerdictEl: HTMLSpanElement;
  private readonly opticalPipImgEl: HTMLImageElement;
  private readonly opticalPipEmptyEl: HTMLDivElement;
  private readonly opticalPipMetricsEl: HTMLDivElement;
  private readonly shortcutsPopoverEl: HTMLDivElement;
  private readonly shortcutsTitleEl: HTMLDivElement;
  private readonly shortcutsCloseBtn: HTMLButtonElement;
  private readonly shortcutsBodyEl: HTMLDivElement;
  private readonly hwDockEl: HTMLDivElement;
  private readonly quickActionButtons: HTMLButtonElement[] = [];
  private readonly quickKeyBindings: QuickKeyBinding[] = [];
  private readonly options: DualScreenStageOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly onWindowKeydown: (event: KeyboardEvent) => void;
  private readonly onDocumentPointerdown: (event: Event) => void;
  private readonly onWindowResize: () => void;
  private readonly stageResizeObserver: ResizeObserver | null;

  private interactive = true;
  private lockReason = '';
  private activeDisplayId: 0 | 1 = 0;
  private secondarySupported = false;
  private secondaryVisible = false;
  private shortcutsOpen = false;
  private audioEnabled = false;
  private audioGeneration = 0;
  private selection = 0;
  private readonly pressed = new Set<number>();
  readonly clearPressed = () => { this.pressed.clear(); };

  resetSelection(): void {
    ++this.selection;
    ++this.audioGeneration;
    this.activeDisplayId = 0;
    this.clearPressed();
    this.setAudioEnabled(false);
    this.setAudioContextSuspended(false);
    this.setAudioPopoverOpen(false);
    this.setCapabilities();
    this.currentTier = undefined;
    this.lastStreamAck = undefined;
    this.setTransportState();
    this.setPhysicalDisplayHealth(null);
    this.currentCodec = this.currentStreamSource = '';
    this.primarySurface.resetStream();
    this.secondarySurface.resetStream();
    this.resetPrimaryDisplayPowerState();
    this.secondarySurface.resetDisplayPowerState();
    if (this.secondaryVisible) {
      this.setSecondaryVisible(false);
    }
    this.syncStreamMetrics();
  }
  private audioVolumeLevel = loadSavedAudioVolume();
  private audioMutedState = loadSavedAudioMuted();
  private audioPopoverOpen = false;
  private audioContextSuspended = false;
  private privacyMaskEnabled = false;
  private audioLoopbackAvailable: boolean | null = null;
  private currentTransport: TransportState | string | undefined;
  private currentTier: DeviceTier | undefined;
  private lastStreamAck: WsStreamControlAckMessage | undefined;
  private currentStreamSource = '';
  private currentCodec = '';
  private lastAltNAtMs = 0;
  private physicalHealth: PhysicalDisplayHealthSnapshot | null = null;
  private physicalHealthOpen = false;
  private lastPhysicalPopoverKey = '';
  private opticalEnabled = false;
  private opticalViewMode: OpticalViewMode = 'side-by-side';
  private opticalDeviceId: string | null = null;
  private opticalCameras: PhysicalCameraInfo[] = [];
  private opticalSelectedCameraId: string | null = null;
  private opticalSnapshot: OpticalSnapshotResponse | null = null;
  private opticalStatusCustom: string | null = null;
  private opticalFrameObjectUrl: string | null = null;
  private opticalReqSeq = 0;

  private activePointers = new Map<number, ActivePointerState>();
  private pointerDots = new Map<number, HTMLSpanElement>();
  private pinchAnchorDots = new Map<0 | 1, HTMLSpanElement>();
  private rippleLayers = new Map<0 | 1, HTMLDivElement>();
  private rippleTimers = new Set<ReturnType<typeof setTimeout>>();
  private toastTimer: ReturnType<typeof setTimeout> | null = null;
  private buttonPressTimers = new Set<ReturnType<typeof setTimeout>>();
  private handledKeyEvents = new WeakSet<KeyboardEvent>();

  constructor(options: DualScreenStageOptions = {}) {
    this.options = options;

    this.element = document.createElement('section');
    this.element.className = 'dual-stage';
    this.element.dataset['inputLocked'] = 'false';

    // Top compact toolbar (status + stream metrics + privacy preview + display/keyframe/audio actions)
    const toolbar = document.createElement('div');
    toolbar.className = 'stage-toolbar';

    const leftTools = document.createElement('div');
    leftTools.className = 'stage-toolbar-group';

    this.lockPillEl = document.createElement('span');
    this.lockPillEl.className = 'input-policy-pill input-policy-open';
    const liveDot = document.createElement('span');
    liveDot.className = 'status-dot';
    liveDot.setAttribute('aria-hidden', 'true');
    this.lockTextEl = document.createElement('span');
    this.lockPillEl.append(liveDot, this.lockTextEl);

    this.streamMetricsEl = document.createElement('span');
    this.streamMetricsEl.className = 'stage-stream-metrics';

    this.metricModeEl = document.createElement('span');
    this.metricModeEl.className = 'stage-metric-seg is-shrinkable';
    this.metricResEl = document.createElement('span');
    this.metricResEl.className = 'stage-metric-seg is-shrinkable';
    this.metricFpsEl = document.createElement('span');
    this.metricFpsEl.className = 'stage-metric-seg is-pinned';
    this.metricFpsEl.hidden = true;
    this.metricDropsEl = document.createElement('span');
    this.metricDropsEl.className = 'stage-metric-seg is-pinned';
    this.metricDropsEl.hidden = true;
    this.streamMetricsEl.append(
      this.metricModeEl,
      this.metricResEl,
      this.metricFpsEl,
      this.metricDropsEl,
    );

    this.lockscreenPreviewPillEl = document.createElement('span');
    this.lockscreenPreviewPillEl.className = 'stage-lockscreen-preview-pill';
    this.lockscreenPreviewPillEl.dataset['lockscreenPreview'] = 'false';
    this.lockscreenPreviewPillEl.hidden = true;

    this.physicalHealthBtn = document.createElement('button');
    this.physicalHealthBtn.type = 'button';
    this.physicalHealthBtn.className = 'physical-health-pill stage-physical-health-pill';
    this.physicalHealthBtn.dataset['action'] = 'stage-physical-health';
    this.physicalHealthBtn.setAttribute('aria-expanded', 'false');
    this.physicalHealthBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.physicalHealthOpen = !this.physicalHealthOpen;
      this.syncPhysicalHealthUi();
    });

    // Synchronized transport metadata retained for accessibility and diagnostics;
    // DeviceBar owns the visible channel pill to prevent top/stage duplication.
    this.transportBadgeEl = document.createElement('span');
    this.transportBadgeEl.className = 'transport-link-badge stage-transport-sr link-tone-off';

    leftTools.append(
      this.lockPillEl,
      this.streamMetricsEl,
      this.lockscreenPreviewPillEl,
      this.physicalHealthBtn,
      this.transportBadgeEl,
    );

    const rightTools = document.createElement('div');
    rightTools.className = 'stage-toolbar-group';

    this.privacyMaskBtn = document.createElement('button');
    this.privacyMaskBtn.type = 'button';
    this.privacyMaskBtn.className = 'btn btn-ghost btn-xs';
    this.privacyMaskBtn.dataset['privacyMaskToggle'] = 'true';
    this.privacyMaskBtn.dataset['privacyMaskEnabled'] = 'false';
    this.privacyMaskBtn.addEventListener('click', () => {
      const nextMask = !this.privacyMaskEnabled;
      this.setLocalPrivacyMaskEnabled(nextMask);
      this.options.onStreamControl?.({
        primary: true,
        secondary: this.secondaryVisible,
        audio: this.audioLoopbackAvailable !== true ? false : this.audioEnabled,
        lockscreen_preview: !nextMask,
      });
    });

    this.secondaryToggleBtn = document.createElement('button');
    this.secondaryToggleBtn.type = 'button';
    this.secondaryToggleBtn.className = 'btn btn-ghost btn-xs';
    this.secondaryToggleBtn.dataset['action'] = 'toggle-secondary';
    this.secondaryToggleBtn.addEventListener('click', () => {
      const nextVisible = !this.secondaryVisible;
      this.setSecondaryVisible(nextVisible);
      this.emitStreamControl();
    });

    this.requestIdrBtn = document.createElement('button');
    this.requestIdrBtn.type = 'button';
    this.requestIdrBtn.className = 'btn btn-ghost btn-xs';
    this.requestIdrBtn.dataset['action'] = 'request-idr';
    this.requestIdrBtn.addEventListener('click', () => {
      this.options.onRequestIdr?.(this.activeDisplayId);
    });

    this.audioToggleBtn = document.createElement('button');
    this.audioToggleBtn.type = 'button';
    this.audioToggleBtn.className = 'btn btn-ghost btn-xs';
    this.audioToggleBtn.dataset['audioAvailable'] = 'unknown';
    this.audioToggleBtn.addEventListener('click', () => {
      void this.handleAudioToggleClick();
    });

    this.audioVolumeBtn = document.createElement('button');
    this.audioVolumeBtn.type = 'button';
    this.audioVolumeBtn.className = 'btn btn-ghost btn-xs stage-audio-volume-btn';
    this.audioVolumeBtn.dataset['action'] = 'audio-volume-popover';
    this.audioVolumeBtn.setAttribute('aria-expanded', 'false');
    this.audioVolumeBtn.hidden = true;
    this.audioVolumeBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setAudioPopoverOpen(!this.audioPopoverOpen);
    });

    this.audioPopoverEl = document.createElement('div');
    this.audioPopoverEl.className = 'stage-audio-popover';
    this.audioPopoverEl.dataset['audioPopover'] = 'true';
    this.audioPopoverEl.setAttribute('role', 'dialog');
    this.audioPopoverEl.hidden = true;

    const audioPopHead = document.createElement('div');
    audioPopHead.className = 'stage-audio-popover-head';
    this.audioPopoverTitleEl = document.createElement('span');
    this.audioPopoverTitleEl.className = 'stage-audio-popover-title';
    this.audioPopoverPctEl = document.createElement('span');
    this.audioPopoverPctEl.className = 'stage-audio-popover-pct';
    audioPopHead.append(this.audioPopoverTitleEl, this.audioPopoverPctEl);

    const audioPopRow = document.createElement('div');
    audioPopRow.className = 'stage-audio-popover-row';
    this.audioMuteBtn = document.createElement('button');
    this.audioMuteBtn.type = 'button';
    this.audioMuteBtn.className = 'btn btn-ghost btn-xs';
    this.audioMuteBtn.dataset['action'] = 'audio-mute-toggle';
    this.audioMuteBtn.addEventListener('click', () => {
      this.setAudioMuted(!this.audioMutedState);
    });

    this.audioVolumeSliderEl = document.createElement('input');
    this.audioVolumeSliderEl.type = 'range';
    this.audioVolumeSliderEl.min = '0';
    this.audioVolumeSliderEl.max = '100';
    this.audioVolumeSliderEl.step = '1';
    this.audioVolumeSliderEl.className = 'stage-audio-slider';
    this.audioVolumeSliderEl.dataset['audioVolumeSlider'] = 'true';
    this.audioVolumeSliderEl.value = String(Math.round(this.audioVolumeLevel * 100));
    this.audioVolumeSliderEl.addEventListener('input', () => {
      const pct = Number.parseFloat(this.audioVolumeSliderEl.value);
      const vol = Number.isFinite(pct) ? Math.min(1, Math.max(0, pct / 100)) : this.audioVolumeLevel;
      if (vol > 0 && this.audioMutedState) {
        this.audioMutedState = false;
        saveAudioMuted(false);
        this.options.onAudioMuteChange?.(false);
      }
      this.setAudioVolume(vol);
    });
    audioPopRow.append(this.audioMuteBtn, this.audioVolumeSliderEl);

    this.audioSuspendedBarEl = document.createElement('div');
    this.audioSuspendedBarEl.className = 'stage-audio-suspended-bar';
    this.audioSuspendedBarEl.dataset['audioSuspendedBanner'] = 'true';
    this.audioSuspendedBarEl.hidden = true;
    this.audioSuspendedTextEl = document.createElement('span');
    this.audioSuspendedTextEl.className = 'stage-audio-suspended-text';
    this.audioResumeBtn = document.createElement('button');
    this.audioResumeBtn.type = 'button';
    this.audioResumeBtn.className = 'btn btn-secondary btn-xs';
    this.audioResumeBtn.dataset['action'] = 'audio-resume';
    this.audioResumeBtn.addEventListener('click', () => {
      void this.handleAudioResumeClick();
    });
    this.audioSuspendedBarEl.append(this.audioSuspendedTextEl, this.audioResumeBtn);

    this.audioPopoverEl.append(audioPopHead, audioPopRow, this.audioSuspendedBarEl);

    this.opticalToggleBtn = document.createElement('button');
    this.opticalToggleBtn.type = 'button';
    this.opticalToggleBtn.className = 'btn btn-ghost btn-xs';
    this.opticalToggleBtn.dataset['action'] = 'toggle-optical-loopback';
    this.opticalToggleBtn.setAttribute('aria-pressed', 'false');
    this.opticalToggleBtn.addEventListener('click', () => {
      this.setOpticalEnabled(!this.opticalEnabled);
    });

    this.shortcutsToggleBtn = document.createElement('button');
    this.shortcutsToggleBtn.type = 'button';
    this.shortcutsToggleBtn.className = 'btn btn-ghost btn-xs';
    this.shortcutsToggleBtn.dataset['action'] = 'toggle-shortcuts';
    this.shortcutsToggleBtn.setAttribute('aria-expanded', 'false');
    this.shortcutsToggleBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setShortcutsOpen(!this.shortcutsOpen);
    });

    rightTools.append(
      this.privacyMaskBtn,
      this.secondaryToggleBtn,
      this.requestIdrBtn,
      this.audioToggleBtn,
      this.audioVolumeBtn,
      this.opticalToggleBtn,
      this.shortcutsToggleBtn,
    );
    toolbar.append(leftTools, rightTools);

    this.opticalToolbarPaneEl = document.createElement('div');
    this.opticalToolbarPaneEl.className = 'optical-loopback-toolbar';
    this.opticalToolbarPaneEl.dataset['opticalPane'] = 'true';
    this.opticalToolbarPaneEl.hidden = true;

    const optCamGroup = document.createElement('div');
    optCamGroup.className = 'optical-toolbar-group';

    this.opticalCameraLabelEl = document.createElement('span');
    this.opticalCameraLabelEl.className = 'field-label';

    this.opticalCameraSelectEl = document.createElement('select');
    this.opticalCameraSelectEl.className = 'select-compact';
    this.opticalCameraSelectEl.dataset['opticalCameraSelect'] = 'true';
    this.opticalCameraSelectEl.addEventListener('change', () => {
      const next = this.opticalCameraSelectEl.value || null;
      this.opticalSelectedCameraId = next;
      if (this.opticalEnabled) {
        void this.loadSelectedCameraCalibrationAndVerify();
      }
    });

    this.opticalRefreshCamerasBtn = document.createElement('button');
    this.opticalRefreshCamerasBtn.type = 'button';
    this.opticalRefreshCamerasBtn.className = 'btn btn-ghost btn-xs';
    this.opticalRefreshCamerasBtn.dataset['action'] = 'optical-refresh-cameras';
    this.opticalRefreshCamerasBtn.addEventListener('click', () => {
      void this.refreshOpticalWorkspace();
    });

    this.opticalVerifyBtn = document.createElement('button');
    this.opticalVerifyBtn.type = 'button';
    this.opticalVerifyBtn.className = 'btn btn-secondary btn-xs';
    this.opticalVerifyBtn.dataset['action'] = 'optical-verify-now';
    this.opticalVerifyBtn.addEventListener('click', () => {
      void this.verifyOpticalNow();
    });

    optCamGroup.append(
      this.opticalCameraLabelEl,
      this.opticalCameraSelectEl,
      this.opticalRefreshCamerasBtn,
      this.opticalVerifyBtn,
    );

    const optModeGroup = document.createElement('div');
    optModeGroup.className = 'optical-toolbar-group apple-segmented apple-segmented-sm';

    const makeModeBtn = (mode: OpticalViewMode) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'apple-seg-btn';
      btn.dataset['opticalMode'] = mode;
      btn.setAttribute('aria-pressed', mode === this.opticalViewMode ? 'true' : 'false');
      btn.addEventListener('click', () => {
        this.setOpticalViewMode(mode);
      });
      return btn;
    };

    this.opticalModeSideBtn = makeModeBtn('side-by-side');
    this.opticalModePipBtn = makeModeBtn('pip');
    this.opticalModeCalBtn = makeModeBtn('calibrate');
    optModeGroup.append(this.opticalModeSideBtn, this.opticalModePipBtn, this.opticalModeCalBtn);

    const optStatusGroup = document.createElement('div');
    optStatusGroup.className = 'optical-toolbar-group';

    this.opticalVerdictEl = document.createElement('span');
    this.opticalVerdictEl.className = 'badge badge-muted optical-verdict-pill';
    this.opticalVerdictEl.dataset['opticalVerdict'] = 'uncalibrated';

    this.opticalMetricsEl = document.createElement('span');
    this.opticalMetricsEl.className = 'optical-metrics-strip';
    this.opticalMetricsEl.dataset['opticalMetrics'] = 'true';

    this.opticalStatusEl = document.createElement('span');
    this.opticalStatusEl.className = 'optical-status-text';
    this.opticalStatusEl.dataset['opticalStatus'] = 'true';

    this.linkEvidence.className = 'link-evidence';
    optStatusGroup.append(this.linkEvidence, this.opticalVerdictEl);

    this.opticalEmptyNoticeEl = document.createElement('div');
    this.opticalEmptyNoticeEl.className = 'optical-empty-notice';
    this.opticalEmptyNoticeEl.dataset['opticalEmptyNotice'] = 'true';
    this.opticalEmptyNoticeEl.hidden = true;

    this.opticalToolbarPaneEl.append(
      optCamGroup,
      optModeGroup,
      optStatusGroup,
      this.opticalEmptyNoticeEl,
    );

    // Center stage grid (phone bezel centered horizontally and vertically)
    this.stageGridEl = document.createElement('div');
    this.stageGridEl.className = 'stage-grid';
    this.connectionEl.className = 'stage-connection';
    this.connectionEl.setAttribute('role', 'status');
    this.connectionEl.hidden = true;
    this.element.append(this.connectionEl);

    this.toastElement = document.createElement('div');
    this.toastElement.className = 'stage-toast stage-toast-info';
    this.toastElement.hidden = true;
    this.toastElement.setAttribute('role', 'status');
    this.toastElement.setAttribute('aria-live', 'polite');

    // Floating Apple Liquid Glass shortcut cheat sheet popover
    this.shortcutsPopoverEl = document.createElement('div');
    this.shortcutsPopoverEl.className = 'stage-shortcuts-popover';
    this.shortcutsPopoverEl.dataset['shortcutsPopover'] = 'true';
    this.shortcutsPopoverEl.setAttribute('role', 'dialog');
    this.shortcutsPopoverEl.hidden = true;

    const shortcutsHead = document.createElement('div');
    shortcutsHead.className = 'stage-shortcuts-head';

    this.shortcutsTitleEl = document.createElement('div');
    this.shortcutsTitleEl.className = 'stage-shortcuts-title';

    this.shortcutsCloseBtn = document.createElement('button');
    this.shortcutsCloseBtn.type = 'button';
    this.shortcutsCloseBtn.className = 'btn btn-ghost btn-xs stage-shortcuts-close popover-close-btn';
    this.shortcutsCloseBtn.dataset['action'] = 'close-shortcuts';
    this.shortcutsCloseBtn.appendChild(createIcon('x', 13));
    this.shortcutsCloseBtn.addEventListener('click', () => {
      this.setShortcutsOpen(false);
    });
    shortcutsHead.append(this.shortcutsTitleEl, this.shortcutsCloseBtn);

    this.shortcutsBodyEl = document.createElement('div');
    this.shortcutsBodyEl.className = 'stage-shortcuts-body';

    this.shortcutsPopoverEl.append(shortcutsHead, this.shortcutsBodyEl);

    this.physicalHealthPopoverEl = document.createElement('div');
    this.physicalHealthPopoverEl.className = 'physical-health-popover stage-physical-health-popover';
    this.physicalHealthPopoverEl.setAttribute('role', 'dialog');
    this.physicalHealthPopoverEl.hidden = true;

    this.primarySurface = new VideoSurface({
      displayId: 0,
      initialWidth: 1080,
      initialHeight: 2400,
      hideOverlayHud: true,
      onResolutionChange: () => {
        this.applyStageSurfaceFit();
      },
      onStatsChange: (stats) => {
        this.syncStreamMetrics();
        this.options.onStatsChange?.(0, stats);
      },
      onFpsChange: (fps) => {
        this.options.onSurfaceFps?.(0, fps);
      },
      onLockscreenPreviewChange: () => {
        this.syncLockscreenPreviewPill();
      },
      onWakeScreen: () => {
        this.emitKeyTap(18);
      },
      onScreenOffChange: () => {
        this.options.onControlsStateChange?.();
      },
    });
    this.secondarySurface = new VideoSurface({
      displayId: 1,
      initialWidth: 1920,
      initialHeight: 1080,
      hideOverlayHud: true,
      onResolutionChange: () => {
        this.applyStageSurfaceFit();
      },
      onStatsChange: (stats) => {
        this.syncStreamMetrics();
        this.options.onStatsChange?.(1, stats);
      },
      onFpsChange: (fps) => {
        this.options.onSurfaceFps?.(1, fps);
      },
      onLockscreenPreviewChange: () => {
        this.syncLockscreenPreviewPill();
      },
      onScreenOffChange: () => {
        this.options.onControlsStateChange?.();
      },
    });

    // Local human control stage defaults to lockscreen preview visible (mask off).
    this.primarySurface.setLocalPrivacyMaskEnabled(false);
    this.secondarySurface.setLocalPrivacyMaskEnabled(false);
    // Secondary surface wake button starts demoted so Iron Rule 3 stays <= 1 accent CTA.
    this.secondarySurface.setWakeButtonDemoted(true);

    this.primaryPane = this.createSurfacePane(this.primarySurface, 0);
    this.secondaryPane = this.createSurfacePane(this.secondarySurface, 1);
    this.secondaryPane.hidden = true;

    this.opticalSidePaneEl = document.createElement('div');
    this.opticalSidePaneEl.className = 'screen-pane optical-side-pane';
    this.opticalSidePaneEl.dataset['opticalSidePane'] = 'true';
    this.opticalSidePaneEl.hidden = true;

    const opticalSideHeader = document.createElement('div');
    opticalSideHeader.className = 'optical-side-header';
    const opticalBadgeDot = document.createElement('span');
    opticalBadgeDot.className = 'optical-side-dot';
    opticalBadgeDot.setAttribute('aria-hidden', 'true');
    this.opticalSideTitleEl = document.createElement('span');
    this.opticalSideTitleEl.className = 'optical-side-title';
    opticalSideHeader.append(opticalBadgeDot, this.opticalSideTitleEl);

    const opticalSideBody = document.createElement('div');
    opticalSideBody.className = 'optical-side-body';

    this.opticalRectifiedImgEl = document.createElement('img');
    this.opticalRectifiedImgEl.className = 'optical-rectified-img';
    this.opticalRectifiedImgEl.dataset['opticalRectifiedImg'] = 'true';
    this.opticalRectifiedImgEl.hidden = true;

    this.opticalSideEmptyEl = document.createElement('div');
    this.opticalSideEmptyEl.className = 'optical-empty-preview';

    this.opticalOverlay = new OpticalCalibrationOverlay({
      onChange: (_quad, validation) => {
        this.syncOpticalQuadValidationUi(validation);
      },
    });
    this.opticalOverlay.element.hidden = true;

    const opticalSideFooter = document.createElement('div');
    opticalSideFooter.className = 'optical-side-footer';
    opticalSideFooter.append(this.opticalMetricsEl, this.opticalStatusEl);

    opticalSideBody.append(
      opticalSideHeader,
      this.opticalSideEmptyEl,
      this.opticalRectifiedImgEl,
      this.opticalOverlay.element,
      opticalSideFooter,
    );

    this.opticalCalControlsEl = document.createElement('div');
    this.opticalCalControlsEl.className = 'optical-cal-controls';
    this.opticalCalControlsEl.hidden = true;

    this.opticalQuadStatusEl = document.createElement('div');
    this.opticalQuadStatusEl.className = 'optical-quad-status';
    this.opticalQuadStatusEl.dataset['opticalQuadStatus'] = 'true';

    this.opticalSaveCalBtn = document.createElement('button');
    this.opticalSaveCalBtn.type = 'button';
    this.opticalSaveCalBtn.className = 'btn btn-accent btn-xs';
    this.opticalSaveCalBtn.dataset['action'] = 'optical-save-calibration';
    this.opticalSaveCalBtn.addEventListener('click', () => {
      void this.saveOpticalCalibration();
    });

    this.opticalResetCalBtn = document.createElement('button');
    this.opticalResetCalBtn.type = 'button';
    this.opticalResetCalBtn.className = 'btn btn-ghost btn-xs';
    this.opticalResetCalBtn.dataset['action'] = 'optical-reset-calibration';
    this.opticalResetCalBtn.addEventListener('click', () => {
      void this.resetOpticalCalibration();
    });

    this.opticalCalControlsEl.append(
      this.opticalQuadStatusEl,
      this.opticalSaveCalBtn,
      this.opticalResetCalBtn,
    );

    this.opticalSidePaneEl.append(opticalSideBody, this.opticalCalControlsEl);

    this.opticalPipCardEl = document.createElement('div');
    this.opticalPipCardEl.className = 'optical-pip-card';
    this.opticalPipCardEl.dataset['opticalPipCard'] = 'true';
    this.opticalPipCardEl.hidden = true;

    const pipHeader = document.createElement('div');
    pipHeader.className = 'optical-pip-header';
    this.opticalPipTitleEl = document.createElement('span');
    this.opticalPipTitleEl.className = 'optical-pip-title';
    this.opticalPipVerdictEl = document.createElement('span');
    this.opticalPipVerdictEl.className = 'badge badge-muted';
    pipHeader.append(this.opticalPipTitleEl, this.opticalPipVerdictEl);

    this.opticalPipImgEl = document.createElement('img');
    this.opticalPipImgEl.className = 'optical-pip-img';
    this.opticalPipImgEl.dataset['opticalPipImg'] = 'true';
    this.opticalPipImgEl.hidden = true;

    this.opticalPipEmptyEl = document.createElement('div');
    this.opticalPipEmptyEl.className = 'optical-empty-preview';

    this.opticalPipMetricsEl = document.createElement('div');
    this.opticalPipMetricsEl.className = 'optical-pip-metrics';

    this.opticalPipCardEl.append(
      pipHeader,
      this.opticalPipEmptyEl,
      this.opticalPipImgEl,
      this.opticalPipMetricsEl,
    );

    this.stageGridEl.append(
      this.toastElement,
      this.shortcutsPopoverEl,
      this.physicalHealthPopoverEl,
      this.audioPopoverEl,
      this.primaryPane,
      this.secondaryPane,
      this.opticalSidePaneEl,
      this.opticalPipCardEl,
    );

    // Bottom centered compact 3-key micro-capsule navigation bar (strictly narrower than phone bezel)
    const dockWrap = document.createElement('div');
    dockWrap.className = 'stage-hw-dock-wrap';

    this.hwDockEl = document.createElement('div');
    this.hwDockEl.className = 'stage-hw-dock stage-hw-dock-3key';
    this.hwDockEl.setAttribute('role', 'toolbar');

    const navKeys: Array<{
      id: string;
      icon: IconName;
      labelKey: TranslationKey;
      titleKey: TranslationKey;
      keycode: number;
    }> = [
      { id: 'back', icon: 'chevron-left', labelKey: 'stage.hw.back', titleKey: 'stage.hw.backTitle', keycode: 2 },
      { id: 'home', icon: 'home', labelKey: 'stage.hw.home', titleKey: 'stage.hw.homeTitle', keycode: 1 },
      {
        id: 'recent',
        icon: 'layers',
        labelKey: 'stage.hw.recent',
        titleKey: 'stage.hw.recentTitle',
        keycode: KEYCODE_RECENT_APPS,
      },
    ];

    for (const item of navKeys) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'hw-dock-btn';
      btn.dataset['keycode'] = String(item.keycode);
      btn.dataset['hwAction'] = item.id;
      btn.addEventListener('click', () => {
        this.triggerButtonPressFeedback(btn);
        this.emitKeyTap(item.keycode);
      });
      this.quickActionButtons.push(btn);
      this.quickKeyBindings.push({
        btn,
        icon: item.icon,
        labelKey: item.labelKey,
        titleKey: item.titleKey,
      });
      this.hwDockEl.appendChild(btn);
    }

    // Abort-touch kept accessible for standalone stage tests; in 2.0 shell it is invoked via More (...) menu.
    this.abortTouchHiddenBtn = document.createElement('button');
    this.abortTouchHiddenBtn.type = 'button';
    this.abortTouchHiddenBtn.className = 'hw-dock-btn hw-dock-btn-danger stage-abort-hidden-btn';
    this.abortTouchHiddenBtn.dataset['hwAction'] = 'abort-touch';
    this.abortTouchHiddenBtn.addEventListener('click', () => {
      this.abortAllTouch(this.abortTouchHiddenBtn);
    });
    this.quickActionButtons.push(this.abortTouchHiddenBtn);
    this.quickKeyBindings.push({
      btn: this.abortTouchHiddenBtn,
      icon: 'hand',
      labelKey: 'stage.hw.abortTouch',
      titleKey: 'stage.hw.abortTouchTitle',
    });

    // Subtle whisper-quiet Cmd+K keyboard trigger in bottom-right corner of Mirror stage
    this.cmdkTriggerBtn = document.createElement('button');
    this.cmdkTriggerBtn.type = 'button';
    this.cmdkTriggerBtn.className = 'stage-cmdk-fab';
    this.cmdkTriggerBtn.dataset['action'] = 'open-cmdk';
    this.cmdkTriggerBtn.appendChild(createIcon('keyboard', 14));
    this.cmdkTriggerBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.options.onOpenCommandPalette?.();
    });

    dockWrap.append(this.hwDockEl, this.abortTouchHiddenBtn, this.cmdkTriggerBtn);
    this.element.append(toolbar, this.opticalToolbarPaneEl, this.stageGridEl, dockWrap);

    this.onWindowKeydown = (event: KeyboardEvent) => {
      const paneFocused =
        document.activeElement === this.primaryPane ||
        document.activeElement === this.secondaryPane;
      this.tryHandleShortcut(event, paneFocused);
    };
    window.addEventListener('blur', this.clearPressed);
    window.addEventListener('keydown', this.onWindowKeydown, true);

    this.onDocumentPointerdown = (event: Event) => {
      const target = event.target as Node | null;
      if (this.shortcutsOpen) {
        if (
          !target ||
          (!this.shortcutsPopoverEl.contains(target) && !this.shortcutsToggleBtn.contains(target))
        ) {
          this.setShortcutsOpen(false);
        }
      }
      if (this.physicalHealthOpen) {
        if (
          !target ||
          (!this.physicalHealthPopoverEl.contains(target) && !this.physicalHealthBtn.contains(target))
        ) {
          this.physicalHealthOpen = false;
          this.syncPhysicalHealthUi();
        }
      }
      if (this.audioPopoverOpen) {
        if (
          !target ||
          (!this.audioPopoverEl.contains(target) && !this.audioVolumeBtn.contains(target))
        ) {
          this.setAudioPopoverOpen(false);
        }
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.onWindowResize = () => {
      this.applyStageSurfaceFit();
    };
    window.addEventListener('resize', this.onWindowResize);

    if (typeof ResizeObserver === 'function') {
      this.stageResizeObserver = new ResizeObserver(() => {
        this.applyStageSurfaceFit();
      });
      this.stageResizeObserver.observe(this.stageGridEl);
    } else {
      this.stageResizeObserver = null;
    }

    this.applyLocale();
    this.syncSecondaryToggleVisibility();
    this.syncAudioButton();
    this.applyStageSurfaceFit();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
    });
  }

  get isShortcutsOpen(): boolean {
    return this.shortcutsOpen;
  }

  setCommandPaletteOpen(open: boolean): void {
    this.element.classList.toggle('is-cmdk-open', Boolean(open));
  }

  get isOpticalLoopbackEnabled(): boolean {
    return this.opticalEnabled;
  }

  get currentOpticalViewMode(): OpticalViewMode {
    return this.opticalViewMode;
  }

  setOpticalDeviceContext(deviceId: string | null): void {
    ++this.opticalReqSeq;
    this.opticalDeviceId = deviceId;
    this.opticalSnapshot = null;
    this.opticalStatusCustom = null;
    this.revokeOpticalFrameUrl();
    if (!deviceId) {
      this.opticalCameras = [];
      this.opticalSelectedCameraId = null;
      this.setOpticalEnabled(false);
      return;
    }
    this.syncOpticalUi();
    if (this.opticalEnabled) {
      void this.refreshOpticalWorkspace();
    }
  }

  setOpticalEnabled(enabled: boolean): void {
    const next = Boolean(enabled);
    if (next === this.opticalEnabled) {
      this.syncOpticalUi();
      return;
    }
    this.opticalEnabled = next;
    ++this.opticalReqSeq;
    if (!next) {
      this.opticalStatusCustom = null;
      this.revokeOpticalFrameUrl();
      this.syncOpticalUi();
      this.applyStageSurfaceFit();
      return;
    }
    this.syncOpticalUi();
    this.applyStageSurfaceFit();
    void this.refreshOpticalWorkspace();
  }

  setOpticalViewMode(mode: OpticalViewMode): void {
    if (this.opticalViewMode === mode) return;
    this.opticalViewMode = mode;
    this.syncOpticalUi();
    this.applyStageSurfaceFit();
    if (this.opticalEnabled && this.opticalDeviceId && this.opticalSelectedCameraId) {
      const seq = ++this.opticalReqSeq;
      void this.refreshOpticalFrameForCurrentMode(seq);
    }
  }

  async refreshOpticalWorkspace(): Promise<void> {
    if (!this.opticalEnabled) return;
    const seq = ++this.opticalReqSeq;
    this.opticalStatusCustom = null;
    let cameras: PhysicalCameraInfo[] = [];
    try {
      cameras = (await this.options.onOpticalListCameras?.()) ?? [];
    } catch (err) {
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      this.opticalCameras = [];
      this.opticalSelectedCameraId = null;
      this.opticalSnapshot = null;
      this.opticalStatusCustom = t('stage.optical.error', {
        err: err instanceof Error ? err.message : String(err),
      });
      this.revokeOpticalFrameUrl();
      this.syncOpticalUi();
      return;
    }
    if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;

    this.opticalCameras = cameras;
    if (cameras.length === 0) {
      this.opticalSelectedCameraId = null;
      this.opticalSnapshot = null;
      this.revokeOpticalFrameUrl();
      this.syncOpticalUi();
      return;
    }

    const stillPresent = cameras.some((c) => c.camera_id === this.opticalSelectedCameraId);
    if (!stillPresent) {
      this.opticalSelectedCameraId = cameras[0]?.camera_id ?? null;
    }
    this.syncOpticalUi();
    await this.loadSelectedCameraCalibrationAndVerify(seq);
  }

  async verifyOpticalNow(parentSeq?: number): Promise<void> {
    if (!this.opticalEnabled) return;
    if (!this.opticalDeviceId) {
      this.opticalStatusCustom = t('stage.optical.needDevice');
      this.syncOpticalUi();
      return;
    }
    if (this.opticalCameras.length === 0 || !this.opticalSelectedCameraId) {
      this.syncOpticalUi();
      return;
    }
    const seq = parentSeq ?? ++this.opticalReqSeq;
    const deviceId = this.opticalDeviceId;
    const cameraId = this.opticalSelectedCameraId;
    if (this.options.onOpticalSnapshot) {
      try {
        const snap = await this.options.onOpticalSnapshot(deviceId, {
          cameraId,
          compareVirtual: true,
          displayId: this.activeDisplayId,
        });
        if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
        this.opticalReceived = Date.now();
        this.opticalSnapshot = snap;
        this.opticalStatusCustom = null;
      } catch (err) {
        if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
        this.opticalStatusCustom = t('stage.optical.error', {
          err: err instanceof Error ? err.message : String(err),
        });
        this.syncOpticalUi();
        return;
      }
    }
    await this.refreshOpticalFrameForCurrentMode(seq);
    if (seq === this.opticalReqSeq && this.opticalEnabled) {
      this.syncOpticalUi();
    }
  }

  async saveOpticalCalibration(): Promise<void> {
    const validation = this.opticalOverlay.getValidation();
    this.syncOpticalQuadValidationUi(validation);
    if (!validation.valid || !this.opticalDeviceId || !this.opticalSelectedCameraId) {
      return;
    }
    const seq = ++this.opticalReqSeq;
    try {
      const res = await this.options.onOpticalSaveCalibration?.(this.opticalDeviceId, {
        camera_id: this.opticalSelectedCameraId,
        quad: this.opticalOverlay.getQuad(),
      });
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      if (res?.calibration?.quad) {
        this.opticalOverlay.setQuad(res.calibration.quad);
      }
      this.opticalStatusCustom = t('stage.optical.calSaved');
      this.showToast(t('stage.optical.calSaved'), 'ok');
      await this.verifyOpticalNow(seq);
    } catch (err) {
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      const msg = t('stage.optical.error', {
        err: err instanceof Error ? err.message : String(err),
      });
      this.opticalStatusCustom = msg;
      this.showToast(msg, 'warn');
      this.syncOpticalUi();
    }
  }

  async resetOpticalCalibration(): Promise<void> {
    if (!this.opticalDeviceId) return;
    const seq = ++this.opticalReqSeq;
    try {
      await this.options.onOpticalResetCalibration?.(
        this.opticalDeviceId,
        this.opticalSelectedCameraId ?? undefined,
      );
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      this.opticalOverlay.setQuad(cloneOpticalQuad(DEFAULT_OPTICAL_QUAD));
      this.opticalSnapshot = null;
      this.opticalStatusCustom = t('stage.optical.calReset');
      this.showToast(t('stage.optical.calReset'), 'info');
      await this.verifyOpticalNow(seq);
    } catch (err) {
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      this.opticalStatusCustom = t('stage.optical.error', {
        err: err instanceof Error ? err.message : String(err),
      });
      this.syncOpticalUi();
    }
  }

  setShortcutsOpen(open: boolean): void {
    this.shortcutsOpen = Boolean(open);
    this.shortcutsPopoverEl.hidden = !this.shortcutsOpen;
    this.shortcutsToggleBtn.classList.toggle('active', this.shortcutsOpen);
    this.shortcutsToggleBtn.setAttribute('aria-expanded', String(this.shortcutsOpen));
  }

  get isInteractive(): boolean {
    return this.interactive;
  }

  get isSecondaryVisible(): boolean {
    return this.secondaryVisible;
  }

  get isAudioEnabled(): boolean {
    return this.audioEnabled;
  }

  get audioVolume(): number {
    return this.audioVolumeLevel;
  }

  get isAudioMuted(): boolean {
    return this.audioMutedState;
  }

  get isAudioPopoverOpen(): boolean {
    return this.audioPopoverOpen;
  }

  get isSecondarySupported(): boolean {
    return this.secondarySupported;
  }

  get isAudioAvailable(): boolean {
    return this.audioLoopbackAvailable === true;
  }

  get isAudioContextSuspended(): boolean {
    return this.audioContextSuspended;
  }

  toggleOptical(): void {
    this.setOpticalEnabled(!this.opticalEnabled);
  }

  togglePrivacyMask(): void {
    const nextMask = !this.privacyMaskEnabled;
    this.setLocalPrivacyMaskEnabled(nextMask);
    this.options.onStreamControl?.({
      primary: true,
      secondary: this.secondaryVisible,
      audio: this.audioLoopbackAvailable !== true ? false : this.audioEnabled,
      lockscreen_preview: !nextMask,
    });
  }

  toggleSecondary(): void {
    const nextVisible = !this.secondaryVisible;
    this.setSecondaryVisible(nextVisible);
    this.emitStreamControl();
  }

  requestIdr(): void {
    this.options.onRequestIdr?.(this.activeDisplayId);
  }

  async toggleAudio(): Promise<void> {
    await this.handleAudioToggleClick();
  }

  toggleAudioMute(): void {
    this.setAudioMuted(!this.audioMutedState);
  }

  async resumeAudio(): Promise<void> {
    await this.handleAudioResumeClick();
  }

  abortAllTouch(sourceBtn?: HTMLButtonElement): void {
    this.clearAllPointerDots();
    this.clearAllActivePointers();
    if (sourceBtn) {
      this.triggerButtonPressFeedback(sourceBtn);
    }
    this.emitInput({
      eventKind: InputEventKind.ABORT_ALL_TOUCH,
      displayId: this.activeDisplayId,
      pointerOrSlot: 0,
      xOrKeycode: 0,
      yOrScancode: 0,
      pressureOrDeltaX: 0,
      deltaY: 0,
      modifiers: 0,
    });
    this.showToast(t('stage.toast.touchesCleared'), 'ok');
  }

  reparentPrimarySurfaceTo(container: HTMLElement | null): void {
    const target = container ?? this.primaryBezelEl;
    if (!target) return;
    if (this.primarySurface.element.parentElement !== target) {
      if (container) {
        this.primarySurface.element.style.width = '100%';
        this.primarySurface.element.style.height = '100%';
        target.appendChild(this.primarySurface.element);
      } else {
        target.prepend(this.primarySurface.element);
        this.applyStageSurfaceFit();
      }
    }
  }

  getRenderMeta(): {
    rendererLabel: string;
    resolution: string;
    clientFps: number;
    clientBitrateKbps: number;
    frameIntervalMs: number;
    decodeRenderMs: number;
    clientDroppedFrames: number;
  } {
    const stats = this.primarySurface.getStats();
    const h264HwActive = this.currentStreamSource.toLowerCase().includes('h264');
    const baseModeLabel =
      stats.mode === 'raw-nal'
        ? t('video.modeWebCodecs')
        : stats.mode === 'fmp4-lowlatency'
          ? t('video.modeMse')
          : stats.mode === 'yuv420p-webgl'
            ? t('video.modeWebGl')
            : h264HwActive
              ? t('video.modeCanvas')
              : t('video.modeMjpeg');
    return {
      rendererLabel: h264HwActive ? `${baseModeLabel} (${t('video.h264Hw')})` : baseModeLabel,
      resolution: `${stats.width}x${stats.height}`,
      clientFps: stats.fpsSampled ? stats.fps : NaN,
      clientBitrateKbps: stats.bitrateSampled ? stats.bitrateKbps : NaN,
      frameIntervalMs: stats.frameIntervalMs || NaN,
      decodeRenderMs: stats.decodeRenderMs,
      clientDroppedFrames: stats.droppedFrames,
    };
  }

  setAudioVolume(volume: number): void {
    const clamped = Number.isFinite(volume) ? Math.min(1, Math.max(0, volume)) : DEFAULT_AUDIO_VOLUME;
    this.audioVolumeLevel = clamped;
    saveAudioVolume(clamped);
    if (clamped > 0 && this.audioMutedState) {
      this.audioMutedState = false;
      saveAudioMuted(false);
      this.options.onAudioMuteChange?.(false);
    }
    this.options.onAudioVolumeChange?.(clamped);
    this.syncAudioButton();
  }

  setAudioMuted(muted: boolean): void {
    this.audioMutedState = Boolean(muted);
    saveAudioMuted(this.audioMutedState);
    this.options.onAudioMuteChange?.(this.audioMutedState);
    this.syncAudioButton();
  }

  setAudioContextSuspended(suspended: boolean): void {
    this.audioContextSuspended = Boolean(suspended);
    this.syncAudioButton();
  }

  setAudioPopoverOpen(open: boolean): void {
    const canOpen = this.audioEnabled && this.audioLoopbackAvailable === true;
    this.audioPopoverOpen = Boolean(open) && canOpen;
    this.syncAudioButton();
  }

  get isPrivacyMaskEnabled(): boolean {
    return this.privacyMaskEnabled;
  }

  get activeDisplay(): 0 | 1 {
    return this.activeDisplayId;
  }

  showToast(message: string, tone: StageToastTone = 'info'): void {
    const text = message.trim();
    if (!text) {
      return;
    }
    if (this.toastTimer !== null) {
      clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    this.toastElement.textContent = text;
    this.toastElement.dataset['tone'] = tone;
    this.toastElement.className = `stage-toast stage-toast-${tone} is-visible`;
    this.toastElement.hidden = false;
    this.toastTimer = setTimeout(() => {
      this.toastElement.classList.remove('is-visible');
      this.toastElement.hidden = true;
      this.toastTimer = null;
    }, STAGE_TOAST_DURATION_MS);
  }

  setLocalPrivacyMaskEnabled(enabled: boolean): void {
    this.privacyMaskEnabled = Boolean(enabled);
    this.primarySurface.setLocalPrivacyMaskEnabled(this.privacyMaskEnabled);
    this.secondarySurface.setLocalPrivacyMaskEnabled(this.privacyMaskEnabled);
    this.syncPrivacyMaskButton();
    this.syncLockscreenPreviewPill();
  }

  get isPrimaryScreenOffVisible(): boolean {
    return this.primarySurface.isScreenOffOverlayVisible;
  }

  get isSecondaryScreenOffVisible(): boolean {
    return this.secondaryVisible && this.secondarySurface.isScreenOffOverlayVisible;
  }

  setPrimaryWakeButtonDemoted(demoted: boolean): void {
    this.primarySurface.setWakeButtonDemoted(demoted);
  }

  setSecondaryWakeButtonDemoted(demoted: boolean): void {
    this.secondarySurface.setWakeButtonDemoted(demoted);
  }

  setOpticalSaveButtonDemoted(demoted: boolean): void {
    const next = Boolean(demoted);
    this.opticalSaveCalBtn.classList.toggle('btn-accent', !next);
    this.opticalSaveCalBtn.classList.toggle('btn-secondary', next);
  }

  setPrimaryDisplayPowerState(dpmsOn: boolean, brightness: number): void {
    this.primarySurface.setDisplayPowerState(dpmsOn, brightness);
  }

  setSecondaryDisplayPowerState(dpmsOn: boolean, brightness: number): void {
    this.secondarySurface.setDisplayPowerState(dpmsOn, brightness);
  }

  setLoadingStage(stage: VideoLoadingStage): void {
    this.primarySurface.setLoadingStage(stage);
  }

  setPhysicalDisplayHealth(health?: PhysicalDisplayHealthSnapshot | null): void {
    this.linkReceived = health ? Date.now() : 0;
    this.physicalHealth = health ?? null;
    this.syncPhysicalHealthUi();
  }

  resetPrimaryDisplayPowerState(): void {
    this.primarySurface.resetDisplayPowerState();
    this.currentStreamSource = '';
    this.currentCodec = '';
    this.physicalHealth = null;
    this.physicalHealthOpen = false;
    this.syncPhysicalHealthUi();
    this.syncStreamMetrics();
    this.syncTransportBadge();
  }

  async initializeDecoders(serverHint?: NegotiatedVideoMode): Promise<NegotiatedVideoMode> {
    const sel = this.selection;
    const primaryMode = await this.primarySurface.initialize(serverHint);
    if (sel !== this.selection) {
      return primaryMode;
    }
    await this.secondarySurface.initialize(serverHint);
    return primaryMode;
  }

  setStreamMode(mode: NegotiatedVideoMode, codec?: string, streamSource?: string): void {
    if (codec !== undefined) {
      this.currentCodec = codec.trim();
    } else if (mode === 'mjpeg-delta') {
      this.currentCodec = '';
    }
    if (streamSource !== undefined) {
      this.currentStreamSource = streamSource.trim();
    }
    this.primarySurface.setStreamMode(mode, codec);
    this.secondarySurface.setStreamMode(mode, codec);
    this.syncStreamMetrics();
    this.syncTransportBadge();
  }

  setCapabilities(manifest?: CapabilityManifest): void {
    if (!manifest) {
      this.secondarySupported = false;
      this.audioLoopbackAvailable = null;
      this.currentTier = undefined;
      this.syncSecondaryToggleVisibility();
      this.syncAudioButton();
      this.syncTransportBadge();
      return;
    }

    this.currentTier = manifest.tier;
    this.secondarySupported = Boolean(manifest.display_secondary);
    if (manifest.primary_width > 0 && manifest.primary_height > 0) {
      this.primarySurface.setExpectedResolution(manifest.primary_width, manifest.primary_height);
    }
    if (manifest.secondary_width > 0 && manifest.secondary_height > 0) {
      this.secondarySurface.setExpectedResolution(
        manifest.secondary_width,
        manifest.secondary_height,
      );
    }

    this.audioLoopbackAvailable = manifest.audio_loopback;
    if (!manifest.audio_loopback) ++this.audioGeneration;
    if (!manifest.audio_loopback && this.audioEnabled) {
      this.audioEnabled = false;
      void this.options.onAudioToggle?.(false);
    }
    this.syncSecondaryToggleVisibility();
    this.syncAudioButton();
    this.syncTransportBadge();
    this.applyStageSurfaceFit();
  }

  setTransportState(transport?: TransportState | string, tier?: DeviceTier): void {
    this.currentTransport = transport;
    if (transport !== undefined) {
      // Fresh device_status transport supersedes stale stream_control_ack transport hints.
      this.lastStreamAck = undefined;
    }
    if (tier !== undefined) {
      this.currentTier = tier;
    }
    this.syncTransportBadge();
  }

  applyStreamControlAck(ack: WsStreamControlAckMessage): void {
    this.lastStreamAck = ack;
    if (typeof ack.secondary === 'boolean') {
      this.setSecondaryVisible(ack.secondary);
    }
    if (typeof ack.audio === 'boolean' && this.audioLoopbackAvailable === true) {
      this.audioEnabled = ack.audio;
      this.syncAudioButton();
    }
    if (typeof ack.lockscreen_preview === 'boolean') {
      this.setLocalPrivacyMaskEnabled(!ack.lockscreen_preview);
    }
    this.syncTransportBadge();
  }

  setAudioEnabled(enabled: boolean): void {
    if (this.audioLoopbackAvailable !== true) {
      this.audioEnabled = false;
    } else {
      this.audioEnabled = enabled;
    }
    this.syncAudioButton();
  }

  setDisconnected(disconnected: boolean): void {
    this.connectionEl.hidden = !disconnected;
    this.connectionEl.textContent = t('app.disconnected');
  }

  setInteractive(allowed: boolean, reason = ''): void {
    if (!allowed) { this.clearPressed(); ++this.selection; }
    this.interactive = allowed;
    this.lockReason = reason;
    this.element.dataset['inputLocked'] = allowed ? 'false' : 'true';
    this.syncLockPill();
    this.primarySurface.setWakeButtonEnabled(allowed);

    for (const btn of this.quickActionButtons) {
      btn.disabled = !allowed;
    }

    if (!allowed) {
      this.clearAllActivePointers();
      this.clearAllPointerDots();
    }
  }

  setSecondaryVisible(visible: boolean): void {
    this.secondaryVisible = visible;
    this.secondaryPane.hidden = !visible;
    this.stageGridEl.classList.toggle('dual-active', visible);
    this.secondaryToggleBtn.classList.toggle('active', visible);
    this.secondaryToggleBtn.textContent = visible
      ? t('stage.hideSecondary')
      : t('stage.showSecondary');
    this.syncSecondaryToggleVisibility();
    this.notifyWideStageChange();
    this.applyStageSurfaceFit();
    this.options.onControlsStateChange?.();
  }

  private notifyWideStageChange(): void {
    const opticalSideActive =
      this.opticalEnabled &&
      (this.opticalViewMode === 'side-by-side' || this.opticalViewMode === 'calibrate');
    this.options.onWideStageChange?.(this.secondaryVisible || opticalSideActive);
  }

  private syncSecondaryToggleVisibility(): void {
    this.secondaryToggleBtn.hidden = !this.secondarySupported && !this.secondaryVisible;
  }

  handleVideoFrame(displayId: 0 | 1, frame: MuxFrame): void {
    if (displayId === 1) {
      if (!this.secondaryVisible) {
        this.setSecondaryVisible(true);
      }
      this.secondarySurface.handleMuxFrame(frame);
    } else {
      this.primarySurface.handleMuxFrame(frame);
    }
  }

  setPrivacyState(state: PrivacyState): void {
    this.primarySurface.setPrivacyState(state);
    this.secondarySurface.setPrivacyState(state);
    this.syncLockscreenPreviewPill();
  }

  dispose(): void {
    ++this.selection;
    ++this.audioGeneration;
    ++this.opticalReqSeq;
    window.removeEventListener('blur', this.clearPressed);
    window.removeEventListener('keydown', this.onWindowKeydown, true);
    window.removeEventListener('resize', this.onWindowResize);
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
    this.stageResizeObserver?.disconnect();
    this.unsubscribeLocale();
    if (this.toastTimer !== null) {
      clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    for (const timer of this.buttonPressTimers) {
      clearTimeout(timer);
    }
    this.buttonPressTimers.clear();
    for (const timer of this.rippleTimers) {
      clearTimeout(timer);
    }
    this.rippleTimers.clear();
    this.clearAllActivePointers();
    this.clearAllPointerDots();
    ++this.opticalReqSeq;
    this.revokeOpticalFrameUrl();
    this.opticalOverlay.dispose();
    this.primarySurface.dispose();
    this.secondarySurface.dispose();
  }

  private applyLocale(): void {
    this.setDisconnected(!this.connectionEl.hidden);
    this.syncLockPill();
    this.syncStreamMetrics();
    this.syncLockscreenPreviewPill();
    this.lastPhysicalPopoverKey = '';
    this.syncPhysicalHealthUi();
    this.syncOpticalUi();
    this.syncTransportBadge();
    this.syncPrivacyMaskButton();
    this.secondaryToggleBtn.textContent = this.secondaryVisible
      ? t('stage.hideSecondary')
      : t('stage.showSecondary');
    this.requestIdrBtn.textContent = t('stage.requestIdr');
    this.requestIdrBtn.title = t('stage.requestIdrTitle');
    this.shortcutsToggleBtn.textContent = t('stage.shortcutsBtn');
    this.shortcutsToggleBtn.title = t('stage.shortcutsBtnTitle');
    this.renderShortcutsPopover();
    this.syncAudioButton();
    this.hwDockEl.setAttribute('aria-label', t('stage.hwDockAria'));
    this.cmdkTriggerBtn.title = t('nav.cmdkOpen');
    this.cmdkTriggerBtn.dataset['tooltip'] = t('nav.cmdkOpen');
    this.cmdkTriggerBtn.setAttribute('aria-label', t('nav.cmdkOpen'));
    for (const item of this.quickKeyBindings) {
      const label = t(item.labelKey);
      const tip = t(item.titleKey);
      if (item.isSideButton) {
        const sr = document.createElement('span');
        sr.className = 'sr-only';
        sr.textContent = label;
        item.btn.replaceChildren(sr);
        item.btn.dataset['tooltip'] = label;
        item.btn.setAttribute('aria-label', tip);
        item.btn.removeAttribute('title');
      } else if (item.icon) {
        setButtonIconLabel(item.btn, item.icon, label, {
          size: 16,
          labelClass: 'sr-only',
        });
        item.btn.dataset['tooltip'] = label;
        item.btn.setAttribute('aria-label', tip);
        item.btn.removeAttribute('title');
      } else {
        item.btn.textContent = label;
        item.btn.title = tip;
      }
    }
  }

  private renderShortcutsPopover(): void {
    this.shortcutsTitleEl.textContent = t('stage.shortcuts.title');
    this.shortcutsCloseBtn.setAttribute('aria-label', t('stage.shortcuts.close'));
    this.shortcutsPopoverEl.setAttribute('aria-label', t('stage.shortcuts.title'));

    const buildSection = (titleKey: TranslationKey, rows: readonly ShortcutRowSpec[]) => {
      const section = document.createElement('div');
      section.className = 'stage-shortcuts-section';

      const heading = document.createElement('div');
      heading.className = 'stage-shortcuts-heading';
      heading.textContent = t(titleKey);
      section.appendChild(heading);

      const list = document.createElement('div');
      list.className = 'stage-shortcuts-list';
      for (const spec of rows) {
        const row = document.createElement('div');
        row.className = 'stage-shortcut-row';

        const kbd = document.createElement('kbd');
        kbd.className = 'stage-shortcut-kbd';
        kbd.textContent = t(spec.keyLabel);

        const desc = document.createElement('span');
        desc.className = 'stage-shortcut-desc';
        desc.textContent = t(spec.descLabel);

        row.append(kbd, desc);
        list.appendChild(row);
      }
      section.appendChild(list);
      return section;
    };

    this.shortcutsBodyEl.replaceChildren(
      buildSection('stage.shortcuts.secMouse', MOUSE_SHORTCUT_ROWS),
      buildSection('stage.shortcuts.secKeys', KEYBOARD_SHORTCUT_ROWS),
    );
  }

  private isConsumedShortcutKey(event: KeyboardEvent): boolean {
    if (
      !event.ctrlKey &&
      !event.altKey &&
      !event.metaKey &&
      !event.shiftKey &&
      (event.code === 'Escape' || event.key === 'Escape')
    ) {
      return true;
    }
    if (event.code === 'F1' || event.key === 'F1') {
      return true;
    }
    if (
      !event.ctrlKey &&
      !event.altKey &&
      !event.metaKey &&
      (event.key === '?' || (event.code === 'Slash' && event.shiftKey))
    ) {
      return true;
    }
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      const k = event.key.toLowerCase();
      if (
        event.code === 'KeyH' ||
        k === 'h' ||
        event.code === 'KeyB' ||
        k === 'b' ||
        event.code === 'KeyS' ||
        k === 's' ||
        event.code === 'KeyP' ||
        k === 'p' ||
        event.code === 'KeyN' ||
        k === 'n' ||
        event.code === 'ArrowUp' ||
        event.key === 'ArrowUp' ||
        event.code === 'ArrowDown' ||
        event.key === 'ArrowDown'
      ) {
        return true;
      }
    }
    if (
      (event.ctrlKey || event.metaKey) &&
      !event.altKey &&
      !event.shiftKey &&
      (event.code === 'KeyV' || event.key.toLowerCase() === 'v')
    ) {
      return true;
    }
    return false;
  }

  private isStageVisible(): boolean {
    return this.element.closest('[hidden]') === null;
  }

  private hasExternalOpenOverlay(): boolean {
    if (typeof document === 'undefined') return false;
    const candidates = document.querySelectorAll(
      '[role="dialog"]:not([hidden]), [role="menu"]:not([hidden]), .cmdk-palette:not(.is-palette-closed)',
    );
    for (const el of candidates) {
      if (
        el === this.shortcutsPopoverEl ||
        el === this.physicalHealthPopoverEl ||
        el === this.audioPopoverEl
      ) {
        continue;
      }
      if (el.closest('[hidden]') === null) {
        return true;
      }
    }
    return false;
  }

  private tryHandleShortcut(event: KeyboardEvent, paneFocused: boolean): boolean {
    if (this.handledKeyEvents.has(event)) {
      return true;
    }
    if (event.isComposing || event.defaultPrevented || !this.isStageVisible() || this.hasExternalOpenOverlay()) {
      return false;
    }

    // 0) Escape ALWAYS closes popovers when open, regardless of focus.
    if (
      (this.shortcutsOpen || this.physicalHealthOpen || this.audioPopoverOpen) &&
      !event.ctrlKey &&
      !event.altKey &&
      !event.metaKey &&
      !event.shiftKey &&
      (event.code === 'Escape' || event.key === 'Escape' || event.key === 'Esc')
    ) {
      this.handledKeyEvents.add(event);
      event.preventDefault();
      event.stopPropagation();
      if (this.shortcutsOpen) {
        this.setShortcutsOpen(false);
      }
      if (this.physicalHealthOpen) {
        this.physicalHealthOpen = false;
        this.syncPhysicalHealthUi();
      }
      if (this.audioPopoverOpen) {
        this.setAudioPopoverOpen(false);
      }
      return true;
    }

    if (isEditableElement(document.activeElement) || isEditableElement(event.target)) {
      return false;
    }

    // 1) Escape sends Back when interactive and all popovers/dialogs/menus are closed.
    if (
      !event.ctrlKey &&
      !event.altKey &&
      !event.metaKey &&
      !event.shiftKey &&
      (event.code === 'Escape' || event.key === 'Escape' || event.key === 'Esc')
    ) {
      if (!this.interactive || this.hasExternalOpenOverlay()) {
        return false;
      }
      this.handledKeyEvents.add(event);
      event.preventDefault();
      this.emitKeyTap(2);
      return true;
    }

    // 2) F1 or ? toggles Shortcut Cheat Sheet popover.
    if (
      event.code === 'F1' ||
      event.key === 'F1' ||
      (!event.ctrlKey &&
        !event.altKey &&
        !event.metaKey &&
        (event.key === '?' || (event.code === 'Slash' && event.shiftKey)))
    ) {
      this.handledKeyEvents.add(event);
      event.preventDefault();
      this.setShortcutsOpen(!this.shortcutsOpen);
      return true;
    }

    if (!this.interactive) {
      return false;
    }

    // 3) Alt + key scrcpy navigation & system shortcuts.
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      const k = event.key.toLowerCase();
      if (event.code === 'KeyH' || k === 'h') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(1);
        return true;
      }
      if (event.code === 'KeyB' || k === 'b') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(2);
        return true;
      }
      if (event.code === 'KeyS' || k === 's') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(KEYCODE_RECENT_APPS);
        return true;
      }
      if (event.code === 'KeyP' || k === 'p') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(18);
        return true;
      }
      if (event.code === 'ArrowUp' || event.key === 'ArrowUp') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(16);
        return true;
      }
      if (event.code === 'ArrowDown' || event.key === 'ArrowDown') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        this.emitKeyTap(17);
        return true;
      }
      if (event.code === 'KeyN' || k === 'n') {
        this.handledKeyEvents.add(event);
        event.preventDefault();
        const now = performance.now();
        if (this.lastAltNAtMs > 0 && now - this.lastAltNAtMs <= ALT_N_DOUBLE_TAP_WINDOW_MS) {
          this.lastAltNAtMs = 0;
          this.emitKeyTap(KEYCODE_CONTROL_CENTER);
        } else {
          this.lastAltNAtMs = now;
          this.emitKeyTap(KEYCODE_NOTIFICATION_SHADE);
        }
        return true;
      }
    }

    // 4) Ctrl + V or Cmd + V pastes host clipboard text directly to phone when stage pane is focused.
    if (
      paneFocused &&
      (event.ctrlKey || event.metaKey) &&
      !event.altKey &&
      !event.shiftKey &&
      (event.code === 'KeyV' || event.key.toLowerCase() === 'v')
    ) {
      this.handledKeyEvents.add(event);
      event.preventDefault();
      void this.triggerHostClipboardPaste();
      return true;
    }

    return false;
  }

  private async triggerHostClipboardPaste(): Promise<void> {
    const generation = this.selection;
    const readText = navigator.clipboard?.readText;
    if (typeof readText !== 'function') {
      return;
    }
    try {
      const text = await readText.call(navigator.clipboard);
      if (text && generation === this.selection && this.interactive) {
        await this.options.onPasteText?.(text);
      }
    } catch {
      // Ignore clipboard permission denials cleanly.
    }
  }

  private syncStreamMetrics(): void {
    const surface =
      this.activeDisplayId === 1 && this.secondaryVisible
        ? this.secondarySurface
        : this.primarySurface;
    const stats = surface.getStats();
    const h264HwActive = this.currentStreamSource.toLowerCase().includes('h264');
    const baseModeLabel =
      stats.mode === 'raw-nal'
        ? t('video.modeWebCodecs')
        : stats.mode === 'fmp4-lowlatency'
          ? t('video.modeMse')
          : stats.mode === 'yuv420p-webgl'
            ? t('video.modeWebGl')
            : h264HwActive
              ? t('video.modeCanvas')
              : t('video.modeMjpeg');
    const modeLabel = h264HwActive ? `${baseModeLabel} (${t('video.h264Hw')})` : baseModeLabel;
    const roundedFps = Math.round(stats.fps);
    this.streamMetricsEl.dataset['decoderMode'] = stats.mode;
    this.streamMetricsEl.dataset['h264Active'] = h264HwActive ? 'true' : 'false';
    if (this.currentStreamSource) {
      this.streamMetricsEl.dataset['streamSource'] = this.currentStreamSource;
    } else {
      delete this.streamMetricsEl.dataset['streamSource'];
    }
    if (this.currentCodec) {
      this.streamMetricsEl.dataset['codec'] = this.currentCodec;
    } else {
      delete this.streamMetricsEl.dataset['codec'];
    }
    const resText = `${stats.width}x${stats.height}`;
    const fpsText = roundedFps > 0 ? t('stage.desktopFps', { fps: roundedFps }) : '';
    const dropsText =
      stats.droppedFrames > 0 ? t('stage.droppedFrames', { count: stats.droppedFrames }) : '';

    this.metricModeEl.textContent = modeLabel;
    this.metricResEl.textContent = ` ${resText}`;
    this.metricFpsEl.hidden = fpsText.length === 0;
    this.metricFpsEl.textContent = fpsText ? ` ${fpsText}` : '';
    this.metricDropsEl.hidden = dropsText.length === 0;
    this.metricDropsEl.textContent = dropsText ? ` ${dropsText}` : '';
    this.streamMetricsEl.title = [modeLabel, resText, fpsText, dropsText].filter(Boolean).join(' / ');
  }

  private syncPhysicalHealthUi(): void {
    const h = this.physicalHealth;
    const status = h?.status ?? 'unverified';
    const layerText = t(`physicalHealth.layer.${h?.suspected_layer ?? 'none'}` as TranslationKey);
    this.physicalHealthBtn.dataset['healthStatus'] = status;
    this.physicalHealthBtn.dataset['stallDetected'] = h?.stall_detected ? 'true' : 'false';
    this.physicalHealthBtn.setAttribute('aria-expanded', String(this.physicalHealthOpen));
    this.physicalHealthBtn.textContent =
      status === 'physical_display_stall'
        ? t('physicalHealth.stall', { layer: layerText })
        : status === 'degraded'
          ? t('physicalHealth.degraded')
          : status === 'healthy'
            ? t('physicalHealth.healthy')
            : t('physicalHealth.unverified');
    const summaryReason =
      h?.reasons && h.reasons.length > 0
        ? h.reasons.join('; ')
        : status === 'healthy'
          ? t('physicalHealth.healthyHint')
          : t('physicalHealth.unverifiedHint');
    this.physicalHealthBtn.title = summaryReason;
    this.linkEvidence.dataset['status'] = status;
    this.linkEvidence.textContent = t('stage.linkEvidence', {
      result: this.physicalHealthBtn.textContent, sec: h?.window_secs ?? '—',
      time: formatLocalTime(h ? this.linkReceived : 0),
    });
    this.linkEvidence.title = summaryReason;

    this.physicalHealthPopoverEl.hidden = !this.physicalHealthOpen;
    if (!this.physicalHealthOpen) {
      this.lastPhysicalPopoverKey = '';
      return;
    }
    const popoverKey = JSON.stringify({
      status,
      layerText,
      dpu: h?.dpu_error_count ?? 0,
      restart: h?.dpu_restart_count ?? 0,
      ulps: h?.dsi_ulps_error_count ?? 0,
      jank: h?.rs_jank_burst_count ?? 0,
      fence: (h?.vsync_error_count ?? 0) + (h?.fence_error_count ?? 0),
      reasons: h?.reasons ?? [summaryReason],
      evidence: h?.recent_evidence ?? [],
      title: t('physicalHealth.popoverTitle'),
      btn: t('physicalHealth.filterLogsBtn'),
    });
    if (popoverKey === this.lastPhysicalPopoverKey && this.physicalHealthPopoverEl.childElementCount > 0) {
      this.positionPhysicalHealthPopover();
      return;
    }
    this.lastPhysicalPopoverKey = popoverKey;
    const head = document.createElement('div');
    head.className = 'physical-health-popover-head';
    const title = document.createElement('span');
    title.textContent = t('physicalHealth.popoverTitle');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-xs popover-close-btn';
    closeBtn.setAttribute('aria-label', t('physicalHealth.closeAria'));
    closeBtn.appendChild(createIcon('x', 13));
    closeBtn.addEventListener('click', () => {
      this.physicalHealthOpen = false;
      this.syncPhysicalHealthUi();
    });
    head.append(title, closeBtn);

    const meta = document.createElement('div');
    meta.className = 'physical-health-meta';
    meta.textContent = `${t('physicalHealth.layerLabel', { layer: layerText })} | ${t('physicalHealth.counters', {
      dpu: h?.dpu_error_count ?? 0,
      restart: h?.dpu_restart_count ?? 0,
      ulps: h?.dsi_ulps_error_count ?? 0,
      jank: h?.rs_jank_burst_count ?? 0,
      fence: (h?.vsync_error_count ?? 0) + (h?.fence_error_count ?? 0),
    })}`;

    const reasonsList = document.createElement('ul');
    reasonsList.className = 'physical-health-reasons';
    for (const r of h?.reasons && h.reasons.length > 0 ? h.reasons : [summaryReason]) {
      const li = document.createElement('li');
      li.textContent = r;
      reasonsList.appendChild(li);
    }

    const evBox = document.createElement('div');
    evBox.className = 'physical-health-evidence-list';
    evBox.textContent =
      h?.recent_evidence && h.recent_evidence.length > 0
        ? h.recent_evidence.join('\n')
        : t('physicalHealth.noEvidence');

    const filterBtn = document.createElement('button');
    filterBtn.type = 'button';
    filterBtn.className = 'btn btn-secondary btn-xs';
    filterBtn.dataset['action'] = 'stage-filter-physical-health-logs';
    setButtonIconLabel(filterBtn, 'filter', t('physicalHealth.filterLogsBtn'), { size: 12 });
    filterBtn.addEventListener('click', () => {
      this.physicalHealthOpen = false;
      this.syncPhysicalHealthUi();
      this.options.onFilterPhysicalHealthLogs?.();
    });

    this.physicalHealthPopoverEl.replaceChildren(head, meta, reasonsList, evBox, filterBtn);
    this.positionPhysicalHealthPopover();
  }

  private positionPhysicalHealthPopover(): void {
    if (!this.physicalHealthOpen) return;
    const gridRect = this.stageGridEl.getBoundingClientRect();
    const bezelRect = this.primaryBezelEl?.getBoundingClientRect() ?? null;
    const popEl = this.physicalHealthPopoverEl;
    if (gridRect.width <= 0) {
      popEl.style.position = '';
      popEl.style.left = '';
      popEl.style.right = '12px';
      popEl.style.top = '10px';
      popEl.style.maxWidth = '';
      popEl.dataset['anchorSide'] = 'top-right';
      return;
    }
    const rightGutter = bezelRect && bezelRect.width > 0 ? gridRect.right - bezelRect.right : 0;
    const leftGutter = bezelRect && bezelRect.width > 0 ? bezelRect.left - gridRect.left : 0;
    const viewportW = typeof window !== 'undefined' ? window.innerWidth : 0;
    const viewportRightSpace =
      bezelRect && bezelRect.width > 0 && viewportW > 0 ? viewportW - bezelRect.right : 0;

    if (rightGutter >= 270) {
      popEl.style.position = '';
      popEl.style.top = '10px';
      popEl.style.left = '';
      popEl.style.right = '12px';
      popEl.style.maxWidth = `${Math.min(340, Math.floor(rightGutter - 16))}px`;
      popEl.dataset['anchorSide'] = 'right-gutter';
    } else if (bezelRect && bezelRect.width > 0 && viewportRightSpace >= 320) {
      const leftPx = Math.round(bezelRect.right + 14);
      const topPx = Math.max(56, Math.round(gridRect.top + 10));
      const maxW = Math.min(344, Math.max(260, Math.floor(viewportW - leftPx - 16)));
      popEl.style.position = 'fixed';
      popEl.style.top = `${topPx}px`;
      popEl.style.left = `${leftPx}px`;
      popEl.style.right = 'auto';
      popEl.style.maxWidth = `${maxW}px`;
      popEl.dataset['anchorSide'] = 'beside-phone-right';
    } else if (leftGutter >= 270) {
      popEl.style.position = '';
      popEl.style.top = '10px';
      popEl.style.right = '';
      popEl.style.left = '12px';
      popEl.style.maxWidth = `${Math.min(340, Math.floor(leftGutter - 16))}px`;
      popEl.dataset['anchorSide'] = 'left-gutter';
    } else {
      popEl.style.position = '';
      popEl.style.top = '10px';
      popEl.style.left = '';
      popEl.style.right = '12px';
      popEl.style.maxWidth = `${Math.min(340, Math.max(240, Math.floor(gridRect.width - 24)))}px`;
      popEl.dataset['anchorSide'] = 'top-right';
    }
  }

  applyStageSurfaceFit(): void {
    const stageW = this.stageGridEl.clientWidth;
    const stageH = this.stageGridEl.clientHeight;
    if (stageW <= 0 || stageH <= 0) {
      this.primarySurface.element.style.width = '';
      this.primarySurface.element.style.height = '';
      this.secondarySurface.element.style.width = '';
      this.secondarySurface.element.style.height = '';
      return;
    }

    const csStage =
      typeof window.getComputedStyle === 'function' ? window.getComputedStyle(this.stageGridEl) : null;
    const parsePx = (raw: string | undefined, fallback: number): number => {
      const n = raw ? Number.parseFloat(raw) : Number.NaN;
      return Number.isFinite(n) && n >= 0 ? n : fallback;
    };
    const padH = csStage
      ? parsePx(csStage.paddingLeft, 20) + parsePx(csStage.paddingRight, 20)
      : 40;
    const padV = csStage
      ? parsePx(csStage.paddingTop, 16) + parsePx(csStage.paddingBottom, 10)
      : 26;
    const dualGap = csStage ? parsePx(csStage.gap, 20) : 20;

    const opticalSideActive =
      this.opticalEnabled &&
      (this.opticalViewMode === 'side-by-side' || this.opticalViewMode === 'calibrate');
    const opticalReservedW = opticalSideActive
      ? Math.min(
          this.secondaryVisible ? 300 : 410,
          Math.max(220, Math.round(stageW * (this.secondaryVisible ? 0.3 : 0.44))),
        ) + dualGap
      : 0;
    const effectiveStageW = opticalSideActive
      ? Math.max(220, stageW - opticalReservedW)
      : stageW;

    const fit = computeStageSurfaceFit({
      stageWidth: effectiveStageW,
      stageHeight: stageH,
      primaryFrame: this.primarySurface.stageFitDimensions,
      secondaryVisible: this.secondaryVisible,
      secondaryFrame: this.secondarySurface.stageFitDimensions,
      paddingHorizontal: padH,
      paddingVertical: padV,
      dualGap,
      dualStackedBreakpointWidth: opticalSideActive && this.secondaryVisible ? 420 : 640,
    });

    this.stageGridEl.style.flexDirection = fit.layoutMode === 'dual-column' ? 'column' : '';
    if (this.primarySurface.element.parentElement === this.primaryBezelEl) {
      this.primarySurface.element.style.width = `${fit.primary.width}px`;
      this.primarySurface.element.style.height = `${fit.primary.height}px`;
    }
    if (opticalSideActive) {
      const bezelOuterH = Math.max(320, Math.min(stageH - 12, fit.primary.height + 20));
      const matchedW = Math.min(408, Math.max(296, fit.primary.width + 20));
      this.opticalSidePaneEl.style.height = `${bezelOuterH}px`;
      this.opticalSidePaneEl.style.width = `${matchedW}px`;
      this.opticalSidePaneEl.style.flexBasis = `${matchedW}px`;
    } else {
      this.opticalSidePaneEl.style.height = '';
      this.opticalSidePaneEl.style.width = '';
      this.opticalSidePaneEl.style.flexBasis = '';
    }
    if (fit.secondary && this.secondaryVisible) {
      this.secondarySurface.element.style.width = `${fit.secondary.width}px`;
      this.secondarySurface.element.style.height = `${fit.secondary.height}px`;
    } else {
      this.secondarySurface.element.style.width = '';
      this.secondarySurface.element.style.height = '';
    }
    if (this.physicalHealthOpen) {
      this.positionPhysicalHealthPopover();
    }
  }

  private syncPrivacyMaskButton(): void {
    this.privacyMaskBtn.dataset['privacyMaskEnabled'] = String(this.privacyMaskEnabled);
    this.privacyMaskBtn.classList.toggle('active', this.privacyMaskEnabled);
    this.privacyMaskBtn.classList.toggle('btn-mask-on', this.privacyMaskEnabled);
    this.privacyMaskBtn.textContent = this.privacyMaskEnabled
      ? t('stage.privacyMaskOn')
      : t('stage.privacyMaskOff');
    this.privacyMaskBtn.title = this.privacyMaskEnabled
      ? t('stage.privacyMaskOnTitle')
      : t('stage.privacyMaskOffTitle');
    this.options.onControlsStateChange?.();
  }

  private syncLockscreenPreviewPill(): void {
    const active =
      this.primarySurface.isLockscreenPreviewActive ||
      this.secondarySurface.isLockscreenPreviewActive;
    this.lockscreenPreviewPillEl.hidden = !active;
    this.lockscreenPreviewPillEl.dataset['lockscreenPreview'] = active ? 'true' : 'false';
    this.lockscreenPreviewPillEl.textContent = t('stage.lockscreenPreviewPill');
    this.lockscreenPreviewPillEl.title = t('stage.lockscreenPreviewTitle');
  }

  private syncLockPill(): void {
    this.lockPillEl.className = `input-policy-pill ${
      this.interactive ? 'input-policy-open' : 'input-policy-locked'
    }`;
    this.lockTextEl.textContent = this.interactive
      ? t('stage.inputLive')
      : t('stage.inputLocked');
    this.lockPillEl.title =
      this.lockReason ||
      (this.interactive ? t('stage.inputLiveTitle') : t('stage.inputLockedTitle'));
  }

  private async loadSelectedCameraCalibrationAndVerify(parentSeq?: number): Promise<void> {
    const seq = parentSeq ?? ++this.opticalReqSeq;
    if (!this.opticalDeviceId || !this.opticalSelectedCameraId || !this.opticalEnabled) {
      this.syncOpticalUi();
      return;
    }
    if (this.options.onOpticalGetCalibration) {
      try {
        const res = await this.options.onOpticalGetCalibration(
          this.opticalDeviceId,
          this.opticalSelectedCameraId,
        );
        if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
        if (res.calibrated && res.calibration?.quad) {
          this.opticalOverlay.setQuad(res.calibration.quad);
        } else {
          this.opticalOverlay.setQuad(cloneOpticalQuad(DEFAULT_OPTICAL_QUAD));
        }
      } catch {
        // Keep current quad if calibration read fails cleanly.
      }
    }
    await this.verifyOpticalNow(seq);
  }

  private async refreshOpticalFrameForCurrentMode(seq: number): Promise<void> {
    if (
      !this.opticalEnabled ||
      !this.opticalDeviceId ||
      !this.opticalSelectedCameraId ||
      !this.options.onOpticalFetchFrameBlob
    ) {
      return;
    }
    const wantRectified =
      this.opticalViewMode !== 'calibrate' && Boolean(this.opticalSnapshot?.calibrated);
    const preferredUrl = wantRectified
      ? (this.opticalSnapshot?.rectified_image_url ?? undefined)
      : (this.opticalSnapshot?.raw_image_url ?? undefined);
    try {
      const blob = await this.options.onOpticalFetchFrameBlob(this.opticalDeviceId, {
        cameraId: this.opticalSelectedCameraId,
        rectified: wantRectified,
        imageUrl: preferredUrl,
      });
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      this.setOpticalFrameBlob(blob);
    } catch {
      if (seq !== this.opticalReqSeq || !this.opticalEnabled) return;
      this.revokeOpticalFrameUrl();
    }
    this.syncOpticalUi();
  }

  private setOpticalFrameBlob(blob: Blob): void {
    this.revokeOpticalFrameUrl();
    const url = URL.createObjectURL(blob);
    this.opticalFrameObjectUrl = url;
    this.opticalRectifiedImgEl.src = url;
    this.opticalRectifiedImgEl.hidden = false;
    this.opticalPipImgEl.src = url;
    this.opticalPipImgEl.hidden = false;
    this.opticalOverlay.setImageUrl(url);
  }

  private revokeOpticalFrameUrl(): void {
    if (this.opticalFrameObjectUrl) {
      try {
        URL.revokeObjectURL(this.opticalFrameObjectUrl);
      } catch {
        // Ignore synthetic URL revocation failures.
      }
      this.opticalFrameObjectUrl = null;
    }
    this.opticalRectifiedImgEl.removeAttribute('src');
    this.opticalRectifiedImgEl.hidden = true;
    this.opticalPipImgEl.removeAttribute('src');
    this.opticalPipImgEl.hidden = true;
    this.opticalOverlay.setImageUrl(null);
  }

  private syncOpticalQuadValidationUi(validation: QuadValidationResult): void {
    const canSave =
      validation.valid && Boolean(this.opticalDeviceId) && Boolean(this.opticalSelectedCameraId);
    this.opticalSaveCalBtn.disabled = !canSave;
    this.opticalResetCalBtn.disabled = !this.opticalDeviceId;
    this.opticalQuadStatusEl.classList.toggle('is-invalid', !validation.valid);
    if (validation.valid) {
      this.opticalQuadStatusEl.textContent = t('stage.optical.quadValid', {
        pct: (validation.areaRatio * 100).toFixed(1),
      });
    } else {
      const reasonKey: TranslationKey = `stage.optical.quadInvalid.${validation.reason}` as TranslationKey;
      this.opticalQuadStatusEl.textContent = t(reasonKey);
    }
  }

  private syncOpticalUi(): void {
    this.opticalToggleBtn.textContent = t('stage.optical.toggle');
    this.opticalToggleBtn.title = t('stage.optical.toggleTitle');
    this.opticalToggleBtn.setAttribute('aria-pressed', String(this.opticalEnabled));
    this.opticalToggleBtn.classList.toggle('active', this.opticalEnabled);

    this.opticalToolbarPaneEl.hidden = !this.opticalEnabled;
    this.opticalCameraLabelEl.textContent = t('stage.optical.cameraLabel');
    this.opticalRefreshCamerasBtn.textContent = t('stage.optical.refreshCameras');
    this.opticalModeSideBtn.textContent = t('stage.optical.mode.sideBySide');
    setButtonIconLabel(this.opticalModePipBtn, 'pip', t('stage.optical.mode.pip'), {
      variant: this.opticalViewMode === 'pip' ? 'filled' : 'outline',
    });
    this.opticalModeCalBtn.textContent = t('stage.optical.mode.calibrate');
    this.opticalVerifyBtn.textContent = t('stage.optical.verifyNow');
    this.opticalSideTitleEl.textContent = t('stage.optical.sideTitle');
    this.opticalPipTitleEl.textContent = t('stage.optical.pipTitle');
    this.opticalSaveCalBtn.textContent = t('stage.optical.saveCal');
    this.opticalResetCalBtn.textContent = t('stage.optical.resetCal');
    this.opticalRectifiedImgEl.alt = t('stage.optical.rawAlt');
    this.opticalPipImgEl.alt = t('stage.optical.rawAlt');
    this.opticalOverlay.setEmptyText(t('stage.optical.noPreview'));
    this.opticalEmptyNoticeEl.textContent = t('stage.optical.emptyNotice');

    this.opticalModeSideBtn.classList.toggle('active', this.opticalViewMode === 'side-by-side');
    this.opticalModeSideBtn.setAttribute('aria-pressed', String(this.opticalViewMode === 'side-by-side'));
    this.opticalModePipBtn.classList.toggle('active', this.opticalViewMode === 'pip');
    this.opticalModePipBtn.setAttribute('aria-pressed', String(this.opticalViewMode === 'pip'));
    this.opticalModeCalBtn.classList.toggle('active', this.opticalViewMode === 'calibrate');
    this.opticalModeCalBtn.setAttribute('aria-pressed', String(this.opticalViewMode === 'calibrate'));

    if (this.opticalCameras.length === 0) {
      const placeholderText = t('stage.optical.noCameraOption');
      const currentOpt = this.opticalCameraSelectEl.options[0];
      if (
        this.opticalCameraSelectEl.options.length !== 1 ||
        currentOpt?.value !== '' ||
        currentOpt?.textContent !== placeholderText
      ) {
        this.opticalCameraSelectEl.replaceChildren();
        const opt = document.createElement('option');
        opt.value = '';
        opt.disabled = true;
        opt.selected = true;
        opt.textContent = placeholderText;
        this.opticalCameraSelectEl.appendChild(opt);
      }
    } else {
      const select = this.opticalCameraSelectEl;
      const names = this.opticalCameras.map(cam => cam.name?.trim() || cam.camera_id);
      this.opticalCameras.forEach((cam, i) => {
        const opt = select.options[i] ?? select.appendChild(document.createElement('option'));
        const name = names[i]!;
        const label = names.indexOf(name) === names.lastIndexOf(name) ? name : name + ' #' + (i + 1);
        if (opt.value !== cam.camera_id) opt.value = cam.camera_id;
        if (opt.textContent !== label) opt.textContent = label;
        opt.title = name + ' / ' + cam.camera_id;
      });
      select.options.length = names.length;
      if (this.opticalSelectedCameraId) select.value = this.opticalSelectedCameraId;
    }
    this.opticalCameraSelectEl.title = this.opticalCameraSelectEl.selectedOptions[0]?.title ?? '';

    const noCameras = this.opticalEnabled && this.opticalCameras.length === 0;
    this.opticalEmptyNoticeEl.hidden = !noCameras;
    this.opticalCameraSelectEl.disabled = this.opticalCameras.length === 0;
    this.opticalVerifyBtn.disabled = !this.opticalDeviceId || this.opticalCameras.length === 0;

    const showSide =
      this.opticalEnabled &&
      (this.opticalViewMode === 'side-by-side' || this.opticalViewMode === 'calibrate');
    const showPip = this.opticalEnabled && this.opticalViewMode === 'pip';
    const isCal = this.opticalEnabled && this.opticalViewMode === 'calibrate';

    this.stageGridEl.classList.toggle('optical-side-active', showSide);
    this.opticalSidePaneEl.hidden = !showSide;
    this.opticalPipCardEl.hidden = !showPip;
    this.opticalOverlay.element.hidden = !isCal;
    this.opticalCalControlsEl.hidden = !isCal;
    this.notifyWideStageChange();
    this.options.onControlsStateChange?.();

    const hasImg = this.opticalFrameObjectUrl !== null;
    this.opticalRectifiedImgEl.hidden = isCal || !hasImg;
    this.opticalSideEmptyEl.hidden = isCal || hasImg;
    this.opticalSideEmptyEl.textContent = noCameras
      ? t('stage.optical.emptyNotice')
      : t('stage.optical.noPreview');
    this.opticalPipImgEl.hidden = !hasImg;
    this.opticalPipEmptyEl.hidden = hasImg;
    this.opticalPipEmptyEl.textContent = noCameras
      ? t('stage.optical.emptyNotice')
      : t('stage.optical.noPreview');

    const verdict = this.opticalSnapshot?.verdict ?? 'uncalibrated';
    const meta = resolveOpticalVerdictMeta(verdict);
    this.opticalVerdictEl.className = `${meta.badgeClass} optical-verdict-pill`;
    this.opticalVerdictEl.dataset['opticalVerdict'] = verdict;
    this.opticalVerdictEl.textContent = t('stage.optical.checked', {
      result: t(meta.labelKey), time: formatLocalTime(this.opticalSnapshot ? this.opticalReceived : 0),
    });
    this.opticalPipVerdictEl.className = meta.badgeClass;
    this.opticalPipVerdictEl.dataset['opticalVerdict'] = verdict;
    this.opticalPipVerdictEl.textContent = t(meta.labelKey);

    const metricsText = formatOpticalMetricsText(this.opticalSnapshot?.metrics);
    if (this.opticalMetricsEl.textContent !== metricsText) {
      this.opticalMetricsEl.replaceChildren();
      for (const metric of metricsText.split(' | ')) {
        const item = document.createElement('span');
        item.textContent = metric;
        if (this.opticalMetricsEl.childElementCount) this.opticalMetricsEl.append(' | ');
        this.opticalMetricsEl.append(item);
      }
    }
    this.opticalPipMetricsEl.textContent = metricsText;
    this.opticalStatusEl.textContent =
      this.opticalStatusCustom ?? this.opticalSnapshot?.reason ?? '';

    this.syncOpticalQuadValidationUi(validateOpticalQuad(this.opticalOverlay.getQuad()));
  }

  private async handleAudioResumeClick(): Promise<void> {
    if (!this.options.onAudioResume) {
      return;
    }
    try {
      const generation = ++this.audioGeneration;
      const resumed = await this.options.onAudioResume();
      if (generation !== this.audioGeneration) return;
      if (resumed === true) {
        this.audioContextSuspended = false;
        this.syncAudioButton();
      }
    } catch {
      // Keep suspended notice visible on failure.
    }
  }

  private async handleAudioToggleClick(): Promise<void> {
    if (this.audioLoopbackAvailable !== true) {
      return;
    }
    const generation = ++this.audioGeneration;
    const desired = !this.audioEnabled;
    let effective = desired;
    if (this.options.onAudioToggle) {
      try {
        const res = await this.options.onAudioToggle(desired);
        if (typeof res === 'boolean') {
          effective = res;
        }
      } catch {
        effective = false;
      }
    }
    if (generation !== this.audioGeneration || !this.audioLoopbackAvailable) return;
    this.audioEnabled = effective;
    if (!effective) {
      this.audioPopoverOpen = false;
      this.audioContextSuspended = false;
    }
    this.syncAudioButton();
    this.emitStreamControl();
  }

  private emitStreamControl(): void {
    this.options.onStreamControl?.({
      primary: true,
      secondary: this.secondaryVisible,
      audio: this.audioLoopbackAvailable !== true ? false : this.audioEnabled,
    });
  }

  private syncAudioButton(): void {
    if (this.audioLoopbackAvailable !== true) {
      this.audioPopoverOpen = false;
      this.audioContextSuspended = false;
      this.audioToggleBtn.disabled = true;
      this.audioToggleBtn.classList.remove('active');
      this.audioToggleBtn.classList.add('btn-audio-na');
      this.audioToggleBtn.textContent = t('stage.audioNa');
      this.audioToggleBtn.dataset['audioAvailable'] = 'false';
      this.audioToggleBtn.title = t('stage.audioNaTitle');
      this.audioVolumeBtn.hidden = true;
      this.audioVolumeBtn.setAttribute('aria-expanded', 'false');
      this.audioPopoverEl.hidden = true;
      this.options.onControlsStateChange?.();
      return;
    }
    this.audioToggleBtn.disabled = false;
    this.audioToggleBtn.classList.remove('btn-audio-na');
    this.audioToggleBtn.classList.toggle('active', this.audioEnabled);
    this.audioToggleBtn.textContent = this.audioEnabled
      ? t('stage.audioOn')
      : t('stage.audioOff');
    this.audioToggleBtn.dataset['audioAvailable'] = 'true';
    this.audioToggleBtn.title = this.audioEnabled
      ? t('stage.audioOnTitle')
      : t('stage.audioOffTitle');

    const showVolumeControl = this.audioEnabled;
    if (!showVolumeControl) {
      this.audioPopoverOpen = false;
    }
    const pct = Math.round(this.audioVolumeLevel * 100);
    this.audioVolumeBtn.hidden = !showVolumeControl;
    this.audioVolumeBtn.setAttribute('aria-expanded', this.audioPopoverOpen ? 'true' : 'false');
    this.audioVolumeBtn.classList.toggle('active', this.audioPopoverOpen);
    this.audioVolumeBtn.classList.toggle('is-muted', this.audioMutedState);
    this.audioVolumeBtn.classList.toggle('is-suspended', this.audioContextSuspended);
    this.audioVolumeBtn.title = this.audioContextSuspended
      ? t('stage.audioSuspendedHint')
      : t('stage.audioVolumeTitle');
    this.audioVolumeBtn.textContent = this.audioMutedState
      ? t('stage.audioMute')
      : this.audioContextSuspended
        ? `${pct}% !`
        : `${pct}%`;

    this.audioPopoverTitleEl.textContent = t('stage.audioVolumeLabel');
    this.audioPopoverPctEl.textContent = this.audioMutedState ? '0%' : `${pct}%`;
    this.audioMuteBtn.textContent = this.audioMutedState
      ? t('stage.audioUnmute')
      : t('stage.audioMute');
    this.audioMuteBtn.classList.toggle('active', this.audioMutedState);
    this.audioVolumeSliderEl.value = String(pct);
    this.audioVolumeSliderEl.setAttribute('aria-label', t('stage.audioVolumeLabel'));
    this.audioSuspendedTextEl.textContent = t('stage.audioSuspendedHint');
    this.audioResumeBtn.textContent = t('stage.audioResumeBtn');
    this.audioSuspendedBarEl.hidden = !this.audioContextSuspended;
    this.audioPopoverEl.hidden = !this.audioPopoverOpen;
    this.options.onControlsStateChange?.();
  }

  private syncTransportBadge(): void {
    const resolved = resolveTransportLinkLabel({
      transport: this.currentTransport,
      tier: this.currentTier,
      ack: this.lastStreamAck,
    });
    this.transportBadgeEl.className = `transport-link-badge stage-transport-sr link-tone-${resolved.tone}`;
    this.transportBadgeEl.textContent = resolved.label;
    this.transportBadgeEl.dataset['transportLink'] = resolved.label;
    this.transportBadgeEl.dataset['transportKind'] = resolved.kind;
    const h264Active = this.currentStreamSource.toLowerCase().includes('h264');
    this.transportBadgeEl.dataset['h264Active'] = h264Active ? 'true' : 'false';
    if (this.currentStreamSource) {
      this.transportBadgeEl.dataset['streamSource'] = this.currentStreamSource;
    } else {
      delete this.transportBadgeEl.dataset['streamSource'];
    }
    const detailParts: string[] = [];
    if (h264Active) {
      detailParts.push(t('video.h264Hw'));
    }
    if (this.lastStreamAck?.detail) {
      detailParts.push(this.lastStreamAck.detail);
    }
    const detail = detailParts.length > 0 ? ` (${detailParts.join(', ')})` : '';
    this.transportBadgeEl.title = t('transport.tooltip', { label: resolved.label, detail });
  }

  private createSurfacePane(surface: VideoSurface, displayId: 0 | 1): HTMLDivElement {
    const pane = document.createElement('div');
    pane.className = `screen-pane screen-pane-${displayId === 0 ? 'primary' : 'secondary'}`;
    pane.tabIndex = 0;
    pane.dataset['displayId'] = String(displayId);

    const rippleLayer = document.createElement('div');
    rippleLayer.className = 'touch-ripple-layer';
    rippleLayer.setAttribute('aria-hidden', 'true');
    surface.element.appendChild(rippleLayer);
    this.rippleLayers.set(displayId, rippleLayer);

    if (displayId === 0) {
      const bezel = document.createElement('div');
      bezel.className = 'phone-bezel';
      this.primaryBezelEl = bezel;

      // Tactile physical titanium side hardware buttons mounted along the right bezel edge
      const sideCluster = document.createElement('div');
      sideCluster.className = 'phone-side-buttons';
      sideCluster.setAttribute('role', 'group');

      const sideSpecs: Array<{
        id: string;
        cls: string;
        labelKey: TranslationKey;
        titleKey: TranslationKey;
        keycode: number;
      }> = [
        {
          id: 'vol-up',
          cls: 'phone-side-btn phone-side-btn-vol-up',
          labelKey: 'stage.hw.volUp',
          titleKey: 'stage.hw.volUpTitle',
          keycode: 16,
        },
        {
          id: 'vol-down',
          cls: 'phone-side-btn phone-side-btn-vol-down',
          labelKey: 'stage.hw.volDown',
          titleKey: 'stage.hw.volDownTitle',
          keycode: 17,
        },
        {
          id: 'power',
          cls: 'phone-side-btn phone-side-btn-power',
          labelKey: 'stage.hw.power',
          titleKey: 'stage.hw.powerTitle',
          keycode: 18,
        },
      ];

      for (const spec of sideSpecs) {
        const sideBtn = document.createElement('button');
        sideBtn.type = 'button';
        sideBtn.className = spec.cls;
        sideBtn.dataset['hwAction'] = spec.id;
        sideBtn.dataset['keycode'] = String(spec.keycode);
        sideBtn.addEventListener('click', (event: MouseEvent) => {
          event.stopPropagation();
          this.triggerButtonPressFeedback(sideBtn);
          this.emitKeyTap(spec.keycode);
        });
        this.quickActionButtons.push(sideBtn);
        this.quickKeyBindings.push({
          btn: sideBtn,
          labelKey: spec.labelKey,
          titleKey: spec.titleKey,
          isSideButton: true,
        });
        sideCluster.appendChild(sideBtn);
      }

      bezel.append(surface.element, sideCluster);
      pane.appendChild(bezel);
    } else {
      const bezel = document.createElement('div');
      bezel.className = 'secondary-bezel';
      bezel.appendChild(surface.element);
      pane.appendChild(bezel);
    }

    const target = surface.element;

    target.addEventListener('dragstart', (event: Event) => {
      event.preventDefault();
    });
    target.addEventListener('selectstart', (event: Event) => {
      event.preventDefault();
    });
    target.addEventListener('contextmenu', (event: Event) => {
      event.preventDefault();
    });
    target.addEventListener('auxclick', (event: MouseEvent) => {
      if (event.button === 1 || event.button === 2 || event.button === 3 || event.button === 4) {
        event.preventDefault();
      }
    });
    target.addEventListener('mousedown', (event: MouseEvent) => {
      if (event.button === 1 || event.button === 2 || event.button === 3 || event.button === 4) {
        event.preventDefault();
      }
    });

    target.addEventListener('pointerdown', (event: PointerEvent) => {
      // Unconditionally block native browser drag ghost image and text selection.
      event.preventDefault();
      if (!this.interactive) {
        return;
      }
      this.focusDisplay(displayId);
      pane.focus();

      const rect = target.getBoundingClientRect();

      // scrcpy-grade mouse button bindings (never emit TOUCH_DOWN for non-left buttons).
      if (event.button === 2) {
        this.spawnTouchRipple(displayId, event.clientX - rect.left, event.clientY - rect.top);
        if (surface.isScreenOffOverlayVisible) {
          this.emitKeyTap(18);
        } else {
          this.emitKeyTap(2);
        }
        return;
      }
      if (event.button === 1) {
        this.emitKeyTap(1);
        return;
      }
      if (event.button === 3) {
        this.emitKeyTap(2);
        return;
      }
      if (event.button === 4) {
        this.emitKeyTap(KEYCODE_RECENT_APPS);
        return;
      }

      try {
        target.setPointerCapture?.(event.pointerId);
      } catch {
        // Ignore pointer capture errors in headless/jsdom environments.
      }

      const { width, height } = surface.resolution;
      const pt = mapClientPointToDisplay(event.clientX, event.clientY, rect, width, height);
      const virtualMode: VirtualGestureMode = event.ctrlKey
        ? 'pinch'
        : event.shiftKey
          ? 'parallel'
          : 'none';
      const baseMods = extractModifierMask(event);
      const effectiveMods =
        virtualMode === 'pinch'
          ? baseMods | INPUT_MOD_CTRL
          : virtualMode === 'parallel'
            ? baseMods | INPUT_MOD_SHIFT
            : baseMods;
      const virtualPt =
        virtualMode !== 'none' ? computeVirtualSecondPoint(virtualMode, pt, width, height) : null;
      const { slot, virtualSlot } = this.allocateSlot(
        event.pointerId,
        displayId,
        pt.x,
        pt.y,
        virtualMode,
        effectiveMods,
        virtualPt,
      );

      const relX = event.clientX - rect.left;
      const relY = event.clientY - rect.top;
      this.spawnTouchRipple(displayId, relX, relY);
      this.upsertPointerDot(displayId, event.pointerId, relX, relY);

      const pressure = Math.max(1, Math.round((event.pressure || 0.5) * 1000));
      this.emitInput({
        eventKind: InputEventKind.TOUCH_DOWN,
        displayId,
        pointerOrSlot: slot,
        xOrKeycode: pt.x,
        yOrScancode: pt.y,
        pressureOrDeltaX: pressure,
        deltaY: 0,
        modifiers: effectiveMods,
      });

      if (virtualMode !== 'none' && virtualSlot !== null && virtualPt !== null) {
        const vVis = computeVirtualSecondVisualPos(virtualMode, relX, relY, rect);
        this.upsertPointerDot(displayId, makeVirtualDotKey(event.pointerId), vVis.x, vVis.y, true);
        if (virtualMode === 'pinch') {
          this.showPinchAnchorDot(displayId, rect.width / 2, rect.height / 2);
        }
        this.emitInput({
          eventKind: InputEventKind.TOUCH_DOWN,
          displayId,
          pointerOrSlot: virtualSlot,
          xOrKeycode: virtualPt.x,
          yOrScancode: virtualPt.y,
          pressureOrDeltaX: pressure,
          deltaY: 0,
          modifiers: effectiveMods,
        });
      }
    });

    target.addEventListener('pointermove', (event: PointerEvent) => {
      if (!this.interactive) {
        return;
      }
      const active = this.activePointers.get(event.pointerId);
      if (!active || active.displayId !== displayId) {
        return;
      }
      const rect = target.getBoundingClientRect();
      const { width, height } = surface.resolution;
      const pt = mapClientPointToDisplay(event.clientX, event.clientY, rect, width, height);
      const clampedRelX = Math.min(rect.width, Math.max(0, event.clientX - rect.left));
      const clampedRelY = Math.min(rect.height, Math.max(0, event.clientY - rect.top));

      // Always update local pointer dot(s) immediately for zero visual latency.
      this.upsertPointerDot(displayId, event.pointerId, clampedRelX, clampedRelY);
      let virtualPt: { x: number; y: number } | null = null;
      if (active.virtualMode !== 'none' && active.virtualSlot !== null) {
        virtualPt = computeVirtualSecondPoint(active.virtualMode, pt, width, height);
        const vVis = computeVirtualSecondVisualPos(active.virtualMode, clampedRelX, clampedRelY, rect);
        this.upsertPointerDot(displayId, makeVirtualDotKey(event.pointerId), vVis.x, vVis.y, true);
      }

      const primaryChanged = pt.x !== active.lastSentX || pt.y !== active.lastSentY;
      const virtualChanged =
        virtualPt !== null &&
        (virtualPt.x !== active.lastSentVirtualX || virtualPt.y !== active.lastSentVirtualY);
      if (!primaryChanged && !virtualChanged && !active.pendingMove) {
        return;
      }

      const pressure = Math.max(1, Math.round((event.pressure || 0.5) * 1000));
      const effectiveMods =
        active.virtualMode !== 'none'
          ? extractModifierMask(event) | active.virtualModifiers
          : extractModifierMask(event);
      const moveRecord: InputEventRecord = {
        eventKind: InputEventKind.TOUCH_MOVE,
        displayId,
        pointerOrSlot: active.slot,
        xOrKeycode: pt.x,
        yOrScancode: pt.y,
        pressureOrDeltaX: pressure,
        deltaY: 0,
        modifiers: effectiveMods,
      };
      const virtualMoveRecord: InputEventRecord | null =
        virtualPt !== null && active.virtualSlot !== null
          ? {
              eventKind: InputEventKind.TOUCH_MOVE,
              displayId,
              pointerOrSlot: active.virtualSlot,
              xOrKeycode: virtualPt.x,
              yOrScancode: virtualPt.y,
              pressureOrDeltaX: pressure,
              deltaY: 0,
              modifiers: effectiveMods,
            }
          : null;

      const now = performance.now();
      const elapsed = active.lastSentAt > 0 ? now - active.lastSentAt : POINTER_MOVE_THROTTLE_MS;
      if (elapsed >= POINTER_MOVE_THROTTLE_MS) {
        if (active.flushTimer !== null) {
          clearTimeout(active.flushTimer);
          active.flushTimer = null;
        }
        active.pendingMove = null;
        if (primaryChanged || virtualChanged) {
          active.lastSentAt = now;
          active.lastSentX = pt.x;
          active.lastSentY = pt.y;
          this.emitInput(moveRecord);
          if (virtualMoveRecord && virtualPt) {
            active.lastSentVirtualX = virtualPt.x;
            active.lastSentVirtualY = virtualPt.y;
            this.emitInput(virtualMoveRecord);
          }
        }
        return;
      }

      active.pendingMove = { primary: moveRecord, virtual: virtualMoveRecord };
      if (active.flushTimer === null) {
        const waitMs = Math.max(1, Math.ceil(POINTER_MOVE_THROTTLE_MS - elapsed));
        active.flushTimer = setTimeout(() => {
          active.flushTimer = null;
          const pending = active.pendingMove;
          active.pendingMove = null;
          if (!this.interactive || !pending || this.activePointers.get(event.pointerId) !== active) {
            return;
          }
          const pChanged =
            pending.primary.xOrKeycode !== active.lastSentX ||
            pending.primary.yOrScancode !== active.lastSentY;
          const vChanged =
            pending.virtual !== null &&
            (pending.virtual.xOrKeycode !== active.lastSentVirtualX ||
              pending.virtual.yOrScancode !== active.lastSentVirtualY);
          if (pChanged || vChanged) {
            active.lastSentAt = performance.now();
            active.lastSentX = pending.primary.xOrKeycode;
            active.lastSentY = pending.primary.yOrScancode;
            this.emitInput(pending.primary);
            if (pending.virtual) {
              active.lastSentVirtualX = pending.virtual.xOrKeycode;
              active.lastSentVirtualY = pending.virtual.yOrScancode;
              this.emitInput(pending.virtual);
            }
          }
        }, waitMs);
      }
    });

    const endPointer = (event: PointerEvent) => {
      const active = this.activePointers.get(event.pointerId);
      if (!active || active.displayId !== displayId) {
        return;
      }
      if (active.flushTimer !== null) {
        clearTimeout(active.flushTimer);
        active.flushTimer = null;
      }
      const pending = active.pendingMove;
      active.pendingMove = null;
      this.activePointers.delete(event.pointerId);
      this.removePointerDot(event.pointerId);
      if (active.virtualSlot !== null) {
        this.removePointerDot(makeVirtualDotKey(event.pointerId));
      }
      if (active.virtualMode === 'pinch') {
        this.maybeRemovePinchAnchorDot(displayId);
      }
      try {
        if (target.hasPointerCapture?.(event.pointerId)) {
          target.releasePointerCapture?.(event.pointerId);
        }
      } catch {
        // Ignore release errors.
      }
      if (!this.interactive) {
        return;
      }
      const { width, height } = surface.resolution;
      const pt = mapClientPointToDisplay(
        event.clientX,
        event.clientY,
        target.getBoundingClientRect(),
        width,
        height,
      );
      const effectiveMods =
        active.virtualMode !== 'none'
          ? extractModifierMask(event) | active.virtualModifiers
          : extractModifierMask(event);
      const virtualPt =
        active.virtualMode !== 'none' && active.virtualSlot !== null
          ? computeVirtualSecondPoint(active.virtualMode, pt, width, height)
          : null;
      const pressure = Math.max(1, Math.round((event.pressure || 0.5) * 1000));

      // Guarantee final drag coordinate(s) are flushed before TOUCH_UP.
      const primaryMoved = pt.x !== active.lastSentX || pt.y !== active.lastSentY;
      const virtualMoved =
        virtualPt !== null &&
        (virtualPt.x !== active.lastSentVirtualX || virtualPt.y !== active.lastSentVirtualY);
      if (primaryMoved || virtualMoved) {
        this.emitInput({
          eventKind: InputEventKind.TOUCH_MOVE,
          displayId,
          pointerOrSlot: active.slot,
          xOrKeycode: pt.x,
          yOrScancode: pt.y,
          pressureOrDeltaX: pressure,
          deltaY: 0,
          modifiers: effectiveMods,
        });
        if (virtualPt !== null && active.virtualSlot !== null) {
          this.emitInput({
            eventKind: InputEventKind.TOUCH_MOVE,
            displayId,
            pointerOrSlot: active.virtualSlot,
            xOrKeycode: virtualPt.x,
            yOrScancode: virtualPt.y,
            pressureOrDeltaX: pressure,
            deltaY: 0,
            modifiers: effectiveMods,
          });
        }
      } else if (pending) {
        const pDiff =
          pending.primary.xOrKeycode !== active.lastSentX ||
          pending.primary.yOrScancode !== active.lastSentY;
        const vDiff =
          pending.virtual !== null &&
          (pending.virtual.xOrKeycode !== active.lastSentVirtualX ||
            pending.virtual.yOrScancode !== active.lastSentVirtualY);
        if (pDiff || vDiff) {
          this.emitInput(pending.primary);
          if (pending.virtual) {
            this.emitInput(pending.virtual);
          }
        }
      }

      this.emitInput({
        eventKind: InputEventKind.TOUCH_UP,
        displayId,
        pointerOrSlot: active.slot,
        xOrKeycode: pt.x,
        yOrScancode: pt.y,
        pressureOrDeltaX: 0,
        deltaY: 0,
        modifiers: effectiveMods,
      });
      if (virtualPt !== null && active.virtualSlot !== null) {
        this.emitInput({
          eventKind: InputEventKind.TOUCH_UP,
          displayId,
          pointerOrSlot: active.virtualSlot,
          xOrKeycode: virtualPt.x,
          yOrScancode: virtualPt.y,
          pressureOrDeltaX: 0,
          deltaY: 0,
          modifiers: effectiveMods,
        });
      }
    };

    target.addEventListener('pointerup', endPointer);
    target.addEventListener('pointercancel', endPointer);

    target.addEventListener(
      'wheel',
      (event: WheelEvent) => {
        if (!this.interactive) {
          event.preventDefault();
          return;
        }
        event.preventDefault();
        const { width, height } = surface.resolution;
        const pt = mapClientPointToDisplay(
          event.clientX,
          event.clientY,
          target.getBoundingClientRect(),
          width,
          height,
        );
        this.emitInput({
          eventKind: InputEventKind.SCROLL,
          displayId,
          pointerOrSlot: 0,
          xOrKeycode: pt.x,
          yOrScancode: pt.y,
          pressureOrDeltaX: Math.round(event.deltaX),
          deltaY: Math.round(event.deltaY),
          modifiers: extractModifierMask(event),
        });
      },
      { passive: false },
    );

    pane.addEventListener('keydown', (event: KeyboardEvent) => {
      if (event.isComposing || event.defaultPrevented || !this.isStageVisible() ||
          this.hasExternalOpenOverlay() || isEditableElement(event.target) || ((event.metaKey || event.ctrlKey) && ['b','s','1','2','3','4','k','f','i','v',','].includes(event.key.toLowerCase()))) return;
      if (this.tryHandleShortcut(event, true)) {
        return;
      }
      if (!this.interactive) {
        event.preventDefault();
        return;
      }
      const keycode = mapKeyboardEventToOhosKeycode(event);
      if (keycode <= 0) {
        return;
      }
      event.preventDefault();
      this.pressed.add(keycode);
      this.emitInput({
        eventKind: InputEventKind.KEY_DOWN,
        displayId,
        pointerOrSlot: 0,
        xOrKeycode: keycode,
        yOrScancode: 0,
        pressureOrDeltaX: 0,
        deltaY: 0,
        modifiers: extractModifierMask(event),
      });
    });

    pane.addEventListener('keyup', (event: KeyboardEvent) => {
      if (!this.pressed.delete(mapKeyboardEventToOhosKeycode(event)) || !this.interactive || event.isComposing || this.hasExternalOpenOverlay() || this.isConsumedShortcutKey(event)) {
        return;
      }
      const keycode = mapKeyboardEventToOhosKeycode(event);
      if (keycode <= 0) {
        return;
      }
      event.preventDefault();
      this.emitInput({
        eventKind: InputEventKind.KEY_UP,
        displayId,
        pointerOrSlot: 0,
        xOrKeycode: keycode,
        yOrScancode: 0,
        pressureOrDeltaX: 0,
        deltaY: 0,
        modifiers: extractModifierMask(event),
      });
    });

    return pane;
  }

  private spawnTouchRipple(displayId: 0 | 1, relX: number, relY: number): void {
    const layer = this.rippleLayers.get(displayId);
    if (!layer) {
      return;
    }
    const ripple = document.createElement('span');
    ripple.className = 'touch-ripple';
    ripple.style.left = `${Math.round(relX)}px`;
    ripple.style.top = `${Math.round(relY)}px`;
    layer.appendChild(ripple);

    const cleanup = () => {
      ripple.remove();
    };
    ripple.addEventListener('animationend', cleanup, { once: true });
    const timer = setTimeout(() => {
      this.rippleTimers.delete(timer);
      cleanup();
    }, 420);
    this.rippleTimers.add(timer);
  }

  private upsertPointerDot(
    displayId: 0 | 1,
    pointerId: number,
    relX: number,
    relY: number,
    isVirtual = false,
  ): void {
    const layer = this.rippleLayers.get(displayId);
    if (!layer) {
      return;
    }
    let dot = this.pointerDots.get(pointerId);
    if (!dot) {
      dot = document.createElement('span');
      dot.className = isVirtual ? 'touch-pointer-dot touch-pointer-dot-virtual' : 'touch-pointer-dot';
      layer.appendChild(dot);
      this.pointerDots.set(pointerId, dot);
    }
    dot.style.left = `${Math.round(relX)}px`;
    dot.style.top = `${Math.round(relY)}px`;
  }

  private showPinchAnchorDot(displayId: 0 | 1, relX: number, relY: number): void {
    const layer = this.rippleLayers.get(displayId);
    if (!layer) {
      return;
    }
    let anchor = this.pinchAnchorDots.get(displayId);
    if (!anchor) {
      anchor = document.createElement('span');
      anchor.className = 'touch-pinch-anchor';
      layer.appendChild(anchor);
      this.pinchAnchorDots.set(displayId, anchor);
    }
    anchor.style.left = `${Math.round(relX)}px`;
    anchor.style.top = `${Math.round(relY)}px`;
  }

  private maybeRemovePinchAnchorDot(displayId: 0 | 1): void {
    for (const active of this.activePointers.values()) {
      if (active.displayId === displayId && active.virtualMode === 'pinch') {
        return;
      }
    }
    const anchor = this.pinchAnchorDots.get(displayId);
    if (anchor) {
      anchor.remove();
      this.pinchAnchorDots.delete(displayId);
    }
  }

  private removePointerDot(pointerId: number): void {
    const dot = this.pointerDots.get(pointerId);
    if (dot) {
      dot.remove();
      this.pointerDots.delete(pointerId);
    }
  }

  private clearAllPointerDots(): void {
    for (const dot of this.pointerDots.values()) {
      dot.remove();
    }
    this.pointerDots.clear();
    for (const anchor of this.pinchAnchorDots.values()) {
      anchor.remove();
    }
    this.pinchAnchorDots.clear();
  }

  private clearAllActivePointers(): void {
    for (const active of this.activePointers.values()) {
      if (active.flushTimer !== null) {
        clearTimeout(active.flushTimer);
        active.flushTimer = null;
      }
      active.pendingMove = null;
    }
    this.activePointers.clear();
  }

  private triggerButtonPressFeedback(btn: HTMLButtonElement): void {
    btn.classList.add('is-pressed');
    const timer = setTimeout(() => {
      this.buttonPressTimers.delete(timer);
      btn.classList.remove('is-pressed');
    }, 220);
    this.buttonPressTimers.add(timer);
  }

  private allocateSlot(
    pointerId: number,
    displayId: 0 | 1,
    x: number,
    y: number,
    virtualMode: VirtualGestureMode,
    virtualModifiers: number,
    virtualPt: { x: number; y: number } | null,
  ): { slot: number; virtualSlot: number | null } {
    const existing = this.activePointers.get(pointerId);
    if (existing) {
      if (existing.flushTimer !== null) {
        clearTimeout(existing.flushTimer);
        existing.flushTimer = null;
      }
      existing.displayId = displayId;
      existing.lastSentAt = 0;
      existing.lastSentX = x;
      existing.lastSentY = y;
      existing.virtualMode = virtualMode;
      existing.virtualModifiers = virtualModifiers;
      existing.lastSentVirtualX = virtualPt?.x ?? 0;
      existing.lastSentVirtualY = virtualPt?.y ?? 0;
      existing.pendingMove = null;
      if (virtualMode !== 'none' && existing.virtualSlot === null) {
        existing.virtualSlot = this.findFreeSlot(existing.slot);
      } else if (virtualMode === 'none') {
        existing.virtualSlot = null;
      }
      return { slot: existing.slot, virtualSlot: existing.virtualSlot };
    }

    const slot = this.findFreeSlot();
    const virtualSlot = virtualMode !== 'none' ? this.findFreeSlot(slot) : null;
    this.activePointers.set(pointerId, {
      slot,
      virtualSlot,
      virtualMode,
      virtualModifiers,
      displayId,
      lastSentAt: 0,
      lastSentX: x,
      lastSentY: y,
      lastSentVirtualX: virtualPt?.x ?? 0,
      lastSentVirtualY: virtualPt?.y ?? 0,
      pendingMove: null,
      flushTimer: null,
    });
    return { slot, virtualSlot };
  }

  private findFreeSlot(excludeSlot?: number): number {
    const usedSlots = new Set<number>();
    for (const v of this.activePointers.values()) {
      usedSlots.add(v.slot);
      if (v.virtualSlot !== null) {
        usedSlots.add(v.virtualSlot);
      }
    }
    if (excludeSlot !== undefined) {
      usedSlots.add(excludeSlot);
    }
    let slot = 0;
    while (usedSlots.has(slot) && slot < 9) {
      slot += 1;
    }
    return slot;
  }

  private focusDisplay(displayId: 0 | 1): void {
    if (this.activeDisplayId !== displayId) {
      this.activeDisplayId = displayId;
      this.syncStreamMetrics();
      this.options.onDisplayFocusChange?.(displayId);
    }
  }

  private emitKeyTap(keycode: number): void {
    if (!this.interactive) {
      return;
    }
    this.emitInput({
      eventKind: InputEventKind.KEY_DOWN,
      displayId: this.activeDisplayId,
      pointerOrSlot: 0,
      xOrKeycode: keycode,
      yOrScancode: 0,
      pressureOrDeltaX: 0,
      deltaY: 0,
      modifiers: 0,
    });
    this.emitInput({
      eventKind: InputEventKind.KEY_UP,
      displayId: this.activeDisplayId,
      pointerOrSlot: 0,
      xOrKeycode: keycode,
      yOrScancode: 0,
      pressureOrDeltaX: 0,
      deltaY: 0,
      modifiers: 0,
    });
  }

  private emitInput(record: InputEventRecord): void {
    if (!this.interactive) {
      void this.lockReason;
      return;
    }
    this.options.onInput?.(record);
  }
}
