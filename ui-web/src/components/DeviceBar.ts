// UnioDeck 2.0 Single-Row macOS Unified Toolbar (48px)
// Left: Sidebar toggle + active device name + 6px status dot + synced hidden .device-select
// Center: Frameless Telemetry Pulse Pill + click/Alt Liquid Glass Render & L1 Health HUD
// Right: Snapshot icon + single Apple Blue 60s Forensic CTA + More (...) menu + Inspector toggle

import type {
  CapabilityItem,
  CapabilityManifest,
  DeviceSubstate,
  DeviceSummary,
  DeviceTier,
  PhysicalDisplayHealthSnapshot,
  TelemetrySnapshot,
  TransportState,
  VideoStreamStats,
  WsStreamControlAckMessage,
} from '../api/client';
import {
  getLocale,
  onLocaleChange,
  t,
  toggleLocale,
  type Locale,
  type TranslationKey,
} from '../i18n';
import { getTheme, onThemeChange, toggleTheme } from '../theme';
import { missing, streamMetrics } from './streamMetrics';
import { createIcon, updateIcon, setButtonIconLabel } from './icons';

export interface SubstateMeta {
  tone: 'ok' | 'info' | 'warn' | 'danger' | 'boot' | 'muted';
  labelKey: TranslationKey;
}

export const SUBSTATE_META: Readonly<Record<DeviceSubstate, SubstateMeta>> = {
  UNKNOWN: { labelKey: 'substate.UNKNOWN', tone: 'muted' },
  OFFLINE: { labelKey: 'substate.OFFLINE', tone: 'muted' },
  OFFLINE_CHARGING: { labelKey: 'substate.OFFLINE_CHARGING', tone: 'warn' },
  FASTBOOT_BOOTLOADER: { labelKey: 'substate.FASTBOOT_BOOTLOADER', tone: 'boot' },
  FASTBOOTD: { labelKey: 'substate.FASTBOOTD', tone: 'boot' },
  STAGE1_ACM: { labelKey: 'substate.STAGE1_ACM', tone: 'boot' },
  RECOVERY: { labelKey: 'substate.RECOVERY', tone: 'boot' },
  REBOOTING_WAIT: { labelKey: 'substate.REBOOTING_WAIT', tone: 'warn' },
  HMOS_UNAUTHORIZED: { labelKey: 'substate.HMOS_UNAUTHORIZED', tone: 'warn' },
  HMOS_DEPLOYING: { labelKey: 'substate.HMOS_DEPLOYING', tone: 'info' },
  HMOS_ONLINE: { labelKey: 'substate.HMOS_ONLINE', tone: 'ok' },
  HMOS_USB_ABSENT_WIFI_ONLY: { labelKey: 'substate.HMOS_USB_ABSENT_WIFI_ONLY', tone: 'info' },
  ERROR: { labelKey: 'substate.ERROR', tone: 'danger' },
};

export interface PulseRenderMeta {
  rendererLabel: string;
  resolution: string;
  clientFps: number;
  clientBitrateKbps: number;
  frameIntervalMs: number;
  decodeRenderMs: number;
  clientDroppedFrames: number;
}

export interface MoreMenuState {
  opticalEnabled: boolean;
  privacyMaskEnabled: boolean;
  secondarySupported: boolean;
  secondaryVisible: boolean;
  audioAvailable: boolean;
  audioEnabled: boolean;
  audioMuted: boolean;
  audioVolume: number;
  audioSuspended: boolean;
}

export interface DeviceBarOptions {
  onSelectDevice?: (deviceId: string) => void;
  onRefresh?: () => void;
  onCaptureScreenshot?: () => void;
  onToggleForensic?: () => void;
  onToggleSidebar?: () => void;
  onToggleInspector?: () => void;
  onToggleOptical?: () => void;
  onTogglePrivacyMask?: () => void;
  onRequestIdr?: () => void;
  onToggleSecondary?: () => void;
  onToggleAudio?: () => void;
  onAudioVolumeChange?: (volume: number) => void;
  onAudioMuteToggle?: () => void;
  onAudioResume?: () => void;
  onAbortTouch?: () => void;
  onOpenShortcuts?: () => void;
  onFilterPhysicalHealthLogs?: () => void;
}

function normalizeTransport(transport: TransportState | string): TransportState {
  if (typeof transport !== 'string') {
    return transport;
  }
  const lower = transport.toLowerCase();
  if (lower.includes('wifi_noise_ik') || lower.includes('agent_wifi') || lower.includes('noise')) {
    return { usb_connected: false, wifi_connected: true, active_link: 'wifi_noise_ik' };
  }
  if (lower.includes('wifi')) {
    return { usb_connected: false, wifi_connected: true, active_link: 'wifi' };
  }
  if (lower.includes('usb_uds') || lower.includes('agent_usb') || lower.includes('uds')) {
    return { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' };
  }
  if (lower.includes('usb')) {
    return { usb_connected: true, wifi_connected: false, active_link: 'usb' };
  }
  if (lower.includes('serial') || lower.includes('acm')) {
    return { usb_connected: true, wifi_connected: false, active_link: 'serial' };
  }
  if (lower.includes('fastboot')) {
    return { usb_connected: true, wifi_connected: false, active_link: 'fastboot' };
  }
  return { usb_connected: false, wifi_connected: false, active_link: 'none' };
}

function applyAckTransportHint(
  base: TransportState,
  ack?: WsStreamControlAckMessage,
): TransportState {
  if (!ack) {
    return base;
  }
  const combined = [ack.capture_backend, ack.link_mode, ack.transport, ack.active_link]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim().toLowerCase())
    .join(' ');
  if (!combined) {
    return base;
  }
  if (combined.includes('devtap') || combined.includes('dev_tap') || combined.includes('dev-tap')) {
    return { ...base, usb_connected: true, active_link: 'dev_tap' };
  }
  if (
    combined.includes('agent_wifi') ||
    combined.includes('wifi_noise_ik') ||
    combined.includes('noise_ik') ||
    combined.includes('wifi')
  ) {
    return { ...base, wifi_connected: true, active_link: 'wifi_noise_ik' };
  }
  if (combined.includes('agent_usb') || combined.includes('usb_uds') || combined.includes('uds')) {
    return { ...base, usb_connected: true, active_link: 'usb_uds' };
  }
  return base;
}

export function resolveTierBadgeLabel(
  tier: DeviceTier,
  transport: TransportState,
  locale?: Locale,
): string {
  const link = (transport.active_link ?? 'none').toLowerCase();
  const highSpeedAgentOnline =
    link === 'usb_uds' ||
    link === 'agent_usb' ||
    link === 'wifi_noise_ik' ||
    link === 'agent_wifi';

  if (tier === 'TIER_DEV_NATIVE_1') {
    return t('tier.devNative1', undefined, locale);
  }
  if (tier === 'TIER_PORTABLE_2B') {
    return t('tier.portable2b', undefined, locale);
  }
  if (highSpeedAgentOnline && (tier === 'TIER_PORTABLE_2A' || tier === 'TIER_UNSPECIFIED')) {
    return t('tier.nativeAgent', undefined, locale);
  }
  if (tier === 'TIER_PORTABLE_2A') {
    return t('tier.portable2a', undefined, locale);
  }
  return t('tier.unspecified', undefined, locale);
}

export function buildCapabilityChecklist(manifest?: CapabilityManifest): CapabilityItem[] {
  if (!manifest) {
    return [];
  }
  const core: CapabilityItem[] = [
    {
      name: t('cap.primaryDisplay'),
      available: manifest.display_primary,
      reason: manifest.display_primary
        ? t('cap.primaryDisplay.ok', {
            width: manifest.primary_width,
            height: manifest.primary_height,
            fps: manifest.max_fps,
          })
        : t('cap.primaryDisplay.na'),
    },
    {
      name: t('cap.secondaryDisplay'),
      available: manifest.display_secondary,
      reason: manifest.display_secondary
        ? t('cap.secondaryDisplay.ok', {
            width: manifest.secondary_width,
            height: manifest.secondary_height,
          })
        : t('cap.secondaryDisplay.na'),
    },
    {
      name: t('cap.audioLoopback'),
      available: manifest.audio_loopback,
      reason: manifest.audio_loopback ? t('cap.audioLoopback.ok') : t('cap.audioLoopback.na'),
    },
    {
      name: t('cap.uinput'),
      available: manifest.input_uinput,
      reason: manifest.input_uinput ? t('cap.uinput.ok') : t('cap.uinput.na'),
    },
    {
      name: t('cap.utf8Ime'),
      available: manifest.utf8_ime,
      reason: manifest.utf8_ime ? t('cap.utf8Ime.ok') : t('cap.utf8Ime.na'),
    },
    {
      name: t('cap.clipboard'),
      available: manifest.clipboard_bidi,
      reason: manifest.clipboard_bidi ? t('cap.clipboard.ok') : t('cap.clipboard.na'),
    },
    {
      name: t('cap.privacyBlank'),
      available: manifest.atomic_privacy_blank,
      reason: manifest.atomic_privacy_blank ? t('cap.privacyBlank.ok') : t('cap.privacyBlank.na'),
    },
    {
      name: t('cap.kmsgPstore'),
      available: manifest.kmsg_pstore,
      reason: manifest.kmsg_pstore ? t('cap.kmsgPstore.ok') : t('cap.kmsgPstore.na'),
    },
  ];

  const byName = new Map<string, CapabilityItem>();
  for (const item of core) {
    byName.set(item.name.toLowerCase(), item);
  }
  for (const detail of manifest.details ?? []) {
    if (!detail || typeof detail.name !== 'string' || !detail.name.trim()) continue;
    byName.set(detail.name.toLowerCase(), detail);
  }
  return Array.from(byName.values());
}

type DaemonStateSnapshot =
  | { kind: 'standby' }
  | { kind: 'offline' }
  | { kind: 'auth_required' }
  | { kind: 'online'; version?: string }
  | { kind: 'custom'; connected: boolean; label: string };

export class DeviceBar {
  readonly element: HTMLElement;

  // Kept for snapshot_isolation.mjs and DeviceBar API parity
  private devices: DeviceSummary[] = [];
  private activeDeviceId: string | null = null;

  private readonly sidebarToggleBtn: HTMLButtonElement;
  private readonly selectEl: HTMLSelectElement;
  private readonly activeNameEl: HTMLSpanElement;
  private readonly statusDotEl: HTMLSpanElement;
  private readonly substateBadgeEl: HTMLSpanElement;
  private readonly usbPillEl: HTMLSpanElement;
  private readonly wifiPillEl: HTMLSpanElement;
  private readonly tierPillEl: HTMLSpanElement;
  private readonly daemonPillEl: HTMLSpanElement;

  // Center Telemetry Pulse Pill + Liquid Glass Render & L1 HUD
  private readonly pulseBtn: HTMLButtonElement;
  private readonly pulseFpsEl: HTMLSpanElement;
  private readonly pulseSocEl: HTMLSpanElement;
  private readonly pulseTempEl: HTMLSpanElement;
  private readonly pulsePowerEl: HTMLSpanElement;
  private readonly pulseAlertEl: HTMLSpanElement;
  private readonly pulseHudEl: HTMLDivElement;

  // Right 4 Actions: Snapshot, 60s Forensic (sole Apple Blue CTA), More (...), Inspector Toggle
  private readonly captureBtn: HTMLButtonElement;
  private readonly forensicBtn: HTMLButtonElement;
  private readonly moreBtn: HTMLButtonElement;
  private readonly inspectorToggleBtn: HTMLButtonElement;

  // Floating Popovers (More Menu + Capabilities Sheet)
  private readonly moreMenuEl: HTMLDivElement;
  private readonly moreStageHeadingEl: HTMLDivElement;
  private readonly moreDeviceHeadingEl: HTMLDivElement;
  private readonly moreOpticalBtn: HTMLButtonElement;
  private readonly morePrivacyBtn: HTMLButtonElement;
  private readonly moreIdrBtn: HTMLButtonElement;
  private readonly moreSecondaryBtn: HTMLButtonElement;
  private readonly moreAudioBtn: HTMLButtonElement;
  private readonly moreAudioControlsEl: HTMLDivElement;
  private readonly moreAudioMuteBtn: HTMLButtonElement;
  private readonly moreAudioSliderEl: HTMLInputElement;
  private readonly moreAudioPctEl: HTMLSpanElement;
  private readonly moreAudioResumeBtn: HTMLButtonElement;
  private readonly moreAbortTouchBtn: HTMLButtonElement;
  private readonly refreshBtn: HTMLButtonElement;
  private readonly capToggleBtn: HTMLButtonElement;
  private readonly moreShortcutsBtn: HTMLButtonElement;
  private readonly localeHiddenBtn: HTMLButtonElement;
  private readonly themeHiddenBtn: HTMLButtonElement;

  private readonly capDrawerEl: HTMLDivElement;
  private readonly capTitleEl: HTMLSpanElement;
  private readonly capCloseBtn: HTMLButtonElement;
  private readonly capListEl: HTMLDivElement;

  private readonly options: DeviceBarOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly unsubscribeTheme: () => void;
  private readonly onDocumentPointerdown: (event: Event) => void;
  private readonly onWindowKeydown: (event: KeyboardEvent) => void;
  private readonly onWindowKeyup: (event: KeyboardEvent) => void;
  private readonly onWindowBlur: () => void;

  private capabilitiesExpanded = false;
  private moreMenuOpen = false;
  private pulseHudOpen = false;
  private pulseHudPinned = false;
  private primaryCtaDemoted = false;
  private inspectorOpen = false;
  private sidebarCollapsed = false;
  private daemonState: DaemonStateSnapshot = { kind: 'standby' };
  private lastStreamAck: WsStreamControlAckMessage | undefined;

  private telemetry: TelemetrySnapshot | null = null;
  private serverStreamStats: VideoStreamStats | null = null;
  private physicalHealth: PhysicalDisplayHealthSnapshot | null = null;
  private renderMeta: PulseRenderMeta = {
    rendererLabel: 'WebGL',
    resolution: '--',
    clientFps: NaN,
    clientBitrateKbps: NaN,
    frameIntervalMs: NaN,
    decodeRenderMs: NaN,
    clientDroppedFrames: 0,
  };
  private moreState: MoreMenuState = {
    opticalEnabled: false,
    privacyMaskEnabled: false,
    secondarySupported: false,
    secondaryVisible: false,
    audioAvailable: false,
    audioEnabled: false,
    audioMuted: false,
    audioVolume: 0.85,
    audioSuspended: false,
  };

  constructor(options: DeviceBarOptions = {}) {
    this.options = options;
    this.element = document.createElement('header');
    this.element.className = 'device-bar unified-toolbar';

    const topRow = document.createElement('div');
    topRow.className = 'device-bar-row';

    // === LEFT CLUSTER: Sidebar toggle + Active Device + 6px status dot + synced hidden select ===
    const leftCluster = document.createElement('div');
    leftCluster.className = 'toolbar-left';

    this.sidebarToggleBtn = document.createElement('button');
    this.sidebarToggleBtn.type = 'button';
    this.sidebarToggleBtn.className = 'toolbar-icon-btn';
    this.sidebarToggleBtn.dataset['action'] = 'toggle-sidebar';
    this.sidebarToggleBtn.setAttribute('aria-pressed', 'true');
    this.sidebarToggleBtn.appendChild(createIcon('panel-left', 16, { variant: 'filled' }));
    this.sidebarToggleBtn.addEventListener('click', () => {
      this.options.onToggleSidebar?.();
    });

    const deviceIdentity = document.createElement('div');
    deviceIdentity.className = 'toolbar-device-identity';

    this.statusDotEl = document.createElement('span');
    this.statusDotEl.className = 'toolbar-status-dot tone-muted';
    this.statusDotEl.dataset['substate'] = 'UNKNOWN';
    this.statusDotEl.setAttribute('aria-hidden', 'true');

    this.activeNameEl = document.createElement('span');
    this.activeNameEl.className = 'toolbar-device-name';

    // Subtle transport metadata pill (clean single micro-label; legacy status elements kept synced & sr-only)
    this.usbPillEl = document.createElement('span');
    this.usbPillEl.className = 'channel-pill toolbar-link-micro channel-off';

    this.wifiPillEl = document.createElement('span');
    this.wifiPillEl.className = 'channel-pill toolbar-link-micro channel-off';
    this.wifiPillEl.hidden = true;

    this.substateBadgeEl = document.createElement('span');
    this.substateBadgeEl.className = 'badge badge-muted toolbar-sr-meta';
    this.substateBadgeEl.dataset['substate'] = 'UNKNOWN';

    this.tierPillEl = document.createElement('span');
    this.tierPillEl.className = 'tier-pill toolbar-sr-meta';

    this.daemonPillEl = document.createElement('span');
    this.daemonPillEl.className = 'daemon-pill daemon-disconnected toolbar-sr-meta';

    // Hidden native <select class="device-select"> synced 1:1 for snapshot_isolation.mjs & selection.mjs
    this.selectEl = document.createElement('select');
    this.selectEl.className = 'device-select sr-only-select';
    this.selectEl.tabIndex = -1;
    this.selectEl.addEventListener('change', () => {
      const nextId = this.selectEl.value;
      if (nextId) {
        this.activeDeviceId = nextId;
        this.renderActiveMetadata();
        this.options.onSelectDevice?.(nextId);
      }
    });

    deviceIdentity.append(
      this.statusDotEl,
      this.activeNameEl,
      this.usbPillEl,
      this.wifiPillEl,
      this.substateBadgeEl,
      this.tierPillEl,
      this.daemonPillEl,
      this.selectEl,
    );

    leftCluster.append(this.sidebarToggleBtn, deviceIdentity);

    // === CENTER CLUSTER: Frameless Telemetry Pulse Pill ===
    const centerCluster = document.createElement('div');
    centerCluster.className = 'toolbar-center';

    this.pulseBtn = document.createElement('button');
    this.pulseBtn.type = 'button';
    this.pulseBtn.className = 'telemetry-pulse-pill';
    this.pulseBtn.dataset['action'] = 'toggle-pulse-hud';
    this.pulseBtn.setAttribute('aria-expanded', 'false');

    this.pulseFpsEl = document.createElement('span');
    this.pulseFpsEl.className = 'pulse-seg pulse-fps';
    this.pulseSocEl = document.createElement('span');
    this.pulseSocEl.className = 'pulse-seg pulse-soc';
    this.pulseTempEl = document.createElement('span');
    this.pulseTempEl.className = 'pulse-seg pulse-temp';
    this.pulsePowerEl = document.createElement('span');
    this.pulsePowerEl.className = 'pulse-seg pulse-power';
    this.pulseAlertEl = document.createElement('span');
    this.pulseAlertEl.className = 'pulse-alert-chip';
    this.pulseAlertEl.dataset['healthStatus'] = 'unverified';
    this.pulseAlertEl.hidden = true;

    const makeSep = () => {
      const sep = document.createElement('span');
      sep.className = 'pulse-sep';
      sep.setAttribute('aria-hidden', 'true');
      return sep;
    };

    this.pulseBtn.append(
      this.pulseFpsEl,
      makeSep(),
      this.pulseSocEl,
      makeSep(),
      this.pulseTempEl,
      makeSep(),
      this.pulsePowerEl,
      this.pulseAlertEl,
    );
    this.pulseBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      const next = !this.pulseHudPinned;
      this.pulseHudPinned = next;
      this.setPulseHudOpen(next);
    });
    centerCluster.appendChild(this.pulseBtn);

    // === RIGHT CLUSTER: Strictly 4 controls ===
    const actions = document.createElement('div');
    actions.className = 'toolbar-right device-actions';

    // 1. Snapshot (linear icon button)
    this.captureBtn = document.createElement('button');
    this.captureBtn.type = 'button';
    this.captureBtn.className = 'toolbar-icon-btn';
    this.captureBtn.dataset['action'] = 'snapshot';
    this.captureBtn.addEventListener('click', () => {
      if (this.captureBtn.getAttribute('aria-busy') !== 'true') this.options.onCaptureScreenshot?.();
    });

    // 2. 60s Forensic (ONLY solid Apple Blue CTA in toolbar)
    this.forensicBtn = document.createElement('button');
    this.forensicBtn.type = 'button';
    this.forensicBtn.className = 'btn btn-accent toolbar-primary-cta';
    this.forensicBtn.dataset['action'] = 'forensic';
    this.forensicBtn.addEventListener('click', () => this.options.onToggleForensic?.());

    // 3. More (...) popover button
    this.moreBtn = document.createElement('button');
    this.moreBtn.type = 'button';
    this.moreBtn.className = 'toolbar-icon-btn';
    this.moreBtn.dataset['action'] = 'more-menu';
    this.moreBtn.setAttribute('aria-expanded', 'false');
    this.moreBtn.appendChild(createIcon('ellipsis', 16));
    this.moreBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setMoreMenuOpen(!this.moreMenuOpen);
    });

    // 4. Inspector toggle button
    this.inspectorToggleBtn = document.createElement('button');
    this.inspectorToggleBtn.type = 'button';
    this.inspectorToggleBtn.className = 'toolbar-icon-btn';
    this.inspectorToggleBtn.dataset['action'] = 'toggle-inspector';
    this.inspectorToggleBtn.setAttribute('aria-pressed', 'false');
    this.inspectorToggleBtn.appendChild(createIcon('panel-right', 16));
    this.inspectorToggleBtn.addEventListener('click', () => {
      this.options.onToggleInspector?.();
    });

    actions.append(this.captureBtn, this.forensicBtn, this.moreBtn, this.inspectorToggleBtn);
    topRow.append(leftCluster, centerCluster, actions);

    // === LIQUID GLASS PULSE RENDER & L1 HEALTH HUD ===
    this.pulseHudEl = document.createElement('div');
    this.pulseHudEl.className = 'pulse-hud-popover';
    this.pulseHudEl.dataset['pulseHud'] = 'true';
    this.pulseHudEl.setAttribute('role', 'dialog');
    this.pulseHudEl.hidden = true;

    // === MORE (...) POPOVER MENU ===
    this.moreMenuEl = document.createElement('div');
    this.moreMenuEl.className = 'toolbar-more-popover';
    this.moreMenuEl.dataset['moreMenu'] = 'true';
    this.moreMenuEl.setAttribute('role', 'menu');
    this.moreMenuEl.hidden = true;

    this.moreStageHeadingEl = document.createElement('div');
    this.moreStageHeadingEl.className = 'popover-section-title';

    this.moreOpticalBtn = this.makeMenuButton('more-optical', () => {
      this.setMoreMenuOpen(false);
      this.options.onToggleOptical?.();
    });
    this.morePrivacyBtn = this.makeMenuButton('more-privacy', () => {
      this.options.onTogglePrivacyMask?.();
    });
    this.moreIdrBtn = this.makeMenuButton('more-idr', () => {
      this.setMoreMenuOpen(false);
      this.options.onRequestIdr?.();
    });
    this.moreSecondaryBtn = this.makeMenuButton('more-secondary', () => {
      this.setMoreMenuOpen(false);
      this.options.onToggleSecondary?.();
    });
    this.moreSecondaryBtn.hidden = true;

    this.moreAudioBtn = this.makeMenuButton('more-audio', () => {
      this.options.onToggleAudio?.();
    });

    // Inline 4B Audio GainNode volume slider inside More menu when audio is active
    this.moreAudioControlsEl = document.createElement('div');
    this.moreAudioControlsEl.className = 'more-audio-controls';
    this.moreAudioControlsEl.hidden = true;

    const audioRow = document.createElement('div');
    audioRow.className = 'more-audio-row';

    this.moreAudioMuteBtn = document.createElement('button');
    this.moreAudioMuteBtn.type = 'button';
    this.moreAudioMuteBtn.className = 'btn btn-ghost btn-xs';
    this.moreAudioMuteBtn.dataset['action'] = 'more-audio-mute';
    this.moreAudioMuteBtn.addEventListener('click', () => {
      this.options.onAudioMuteToggle?.();
    });

    this.moreAudioSliderEl = document.createElement('input');
    this.moreAudioSliderEl.type = 'range';
    this.moreAudioSliderEl.min = '0';
    this.moreAudioSliderEl.max = '100';
    this.moreAudioSliderEl.step = '1';
    this.moreAudioSliderEl.className = 'stage-audio-slider';
    this.moreAudioSliderEl.value = '85';
    this.moreAudioSliderEl.addEventListener('input', () => {
      const pct = Number.parseFloat(this.moreAudioSliderEl.value);
      if (Number.isFinite(pct)) {
        this.options.onAudioVolumeChange?.(Math.min(1, Math.max(0, pct / 100)));
      }
    });

    this.moreAudioPctEl = document.createElement('span');
    this.moreAudioPctEl.className = 'more-audio-pct';
    this.moreAudioPctEl.textContent = '85%';

    audioRow.append(this.moreAudioMuteBtn, this.moreAudioSliderEl, this.moreAudioPctEl);

    this.moreAudioResumeBtn = document.createElement('button');
    this.moreAudioResumeBtn.type = 'button';
    this.moreAudioResumeBtn.className = 'btn btn-secondary btn-xs more-audio-resume';
    this.moreAudioResumeBtn.hidden = true;
    this.moreAudioResumeBtn.addEventListener('click', () => {
      this.options.onAudioResume?.();
    });

    this.moreAudioControlsEl.append(audioRow, this.moreAudioResumeBtn);

    const moreDivider = document.createElement('div');
    moreDivider.className = 'popover-divider';

    this.moreDeviceHeadingEl = document.createElement('div');
    this.moreDeviceHeadingEl.className = 'popover-section-title';

    this.moreAbortTouchBtn = this.makeMenuButton('more-abort-touch', () => {
      this.setMoreMenuOpen(false);
      this.options.onAbortTouch?.();
    });
    this.refreshBtn = this.makeMenuButton('refresh', () => {
      this.setMoreMenuOpen(false);
      this.options.onRefresh?.();
    });
    this.capToggleBtn = this.makeMenuButton('capabilities', () => {
      this.setMoreMenuOpen(false);
      this.setCapabilitiesOpen(!this.capabilitiesExpanded);
    });
    this.moreShortcutsBtn = this.makeMenuButton('more-shortcuts', () => {
      this.setMoreMenuOpen(false);
      this.options.onOpenShortcuts?.();
    });

    // Standalone compatibility hooks (hidden in 2.0 shell since Sidebar owns Preferences)
    this.localeHiddenBtn = document.createElement('button');
    this.localeHiddenBtn.type = 'button';
    this.localeHiddenBtn.className = 'sr-only-select';
    this.localeHiddenBtn.dataset['localeToggle'] = 'true';
    this.localeHiddenBtn.textContent = '中文 / EN';
    this.localeHiddenBtn.addEventListener('click', () => toggleLocale());

    this.themeHiddenBtn = document.createElement('button');
    this.themeHiddenBtn.type = 'button';
    this.themeHiddenBtn.className = 'sr-only-select';
    this.themeHiddenBtn.dataset['themeToggle'] = 'true';
    this.themeHiddenBtn.addEventListener('click', () => toggleTheme());

    this.moreMenuEl.append(
      this.moreStageHeadingEl,
      this.moreOpticalBtn,
      this.morePrivacyBtn,
      this.moreIdrBtn,
      this.moreSecondaryBtn,
      this.moreAudioBtn,
      this.moreAudioControlsEl,
      moreDivider,
      this.moreDeviceHeadingEl,
      this.moreAbortTouchBtn,
      this.refreshBtn,
      this.capToggleBtn,
      this.moreShortcutsBtn,
    );

    // === FLOATING CAPABILITIES SHEET POPOVER ===
    this.capDrawerEl = document.createElement('div');
    this.capDrawerEl.className = 'capability-strip capability-popover';
    this.capDrawerEl.setAttribute('role', 'dialog');
    this.capDrawerEl.hidden = true;

    const capHead = document.createElement('div');
    capHead.className = 'capability-popover-head';
    this.capTitleEl = document.createElement('span');
    this.capTitleEl.className = 'capability-popover-title';
    this.capCloseBtn = document.createElement('button');
    this.capCloseBtn.type = 'button';
    this.capCloseBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs';
    this.capCloseBtn.appendChild(createIcon('x', 13));
    this.capCloseBtn.addEventListener('click', () => this.setCapabilitiesOpen(false));
    capHead.append(this.capTitleEl, this.capCloseBtn);

    this.capListEl = document.createElement('div');
    this.capListEl.className = 'capability-grid';
    this.capDrawerEl.append(capHead, this.capListEl);

    this.element.append(
      topRow,
      this.pulseHudEl,
      this.moreMenuEl,
      this.capDrawerEl,
      this.localeHiddenBtn,
      this.themeHiddenBtn,
    );

    this.onDocumentPointerdown = (event: Event) => {
      const target = event.target as Node | null;
      if (this.moreMenuOpen) {
        if (!target || (!this.moreMenuEl.contains(target) && !this.moreBtn.contains(target))) {
          this.setMoreMenuOpen(false);
        }
      }
      if (this.pulseHudOpen) {
        if (!target || (!this.pulseHudEl.contains(target) && !this.pulseBtn.contains(target))) {
          this.pulseHudPinned = false;
          this.setPulseHudOpen(false);
        }
      }
      if (this.capabilitiesExpanded) {
        if (!target || (!this.capDrawerEl.contains(target) && !this.capToggleBtn.contains(target))) {
          this.setCapabilitiesOpen(false);
        }
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.onWindowKeydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (this.moreMenuOpen) this.setMoreMenuOpen(false);
        if (this.pulseHudOpen) {
          this.pulseHudPinned = false;
          this.setPulseHudOpen(false);
        }
        if (this.capabilitiesExpanded) this.setCapabilitiesOpen(false);
        return;
      }
      // Dismiss temporary Alt-peek HUD if user presses a shortcut combo (e.g. Alt+H or Cmd+Opt+I)
      if (!this.pulseHudPinned && this.pulseHudOpen && event.key !== 'Alt') {
        this.setPulseHudOpen(false);
        return;
      }
      // Hold Option/Alt to peek at Render Details HUD (when not typing in inputs)
      if (
        !this.element.closest('[inert]') && !document.querySelector('.stage-column.is-cmdk-open') &&
        event.key === 'Alt' &&
        !event.repeat &&
        !event.ctrlKey &&
        !event.metaKey &&
        !event.shiftKey &&
        !this.pulseHudPinned
      ) {
        const activeEl = document.activeElement as HTMLElement | null;
        const activeTag = activeEl?.tagName?.toUpperCase() ?? '';
        if (
          activeTag !== 'INPUT' &&
          activeTag !== 'TEXTAREA' &&
          activeTag !== 'SELECT' &&
          !activeEl?.isContentEditable
        ) {
          this.setPulseHudOpen(true);
        }
      }
    };
    this.onWindowKeyup = (event: KeyboardEvent) => {
      if (event.key === 'Alt' && !this.pulseHudPinned && this.pulseHudOpen) {
        this.setPulseHudOpen(false);
      }
    };
    this.onWindowBlur = () => {
      if (!this.pulseHudPinned && this.pulseHudOpen) {
        this.setPulseHudOpen(false);
      }
    };
    window.addEventListener('keydown', this.onWindowKeydown);
    window.addEventListener('keyup', this.onWindowKeyup);
    window.addEventListener('blur', this.onWindowBlur);

    this.applyLocale();
    this.syncThemeButton();
    this.renderDeviceList();
    this.renderActiveMetadata();
    this.renderPulse();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.pulseHudEl.replaceChildren();
      if (this.pulseHudOpen) this.renderPulseHud();
      this.applyLocale();
      this.syncThemeButton();
      this.renderDeviceList();
      this.renderActiveMetadata();
      this.renderPulse();
    });
    this.unsubscribeTheme = onThemeChange(() => {
      this.syncThemeButton();
    });
  }

  get isPulseHudOpen(): boolean {
    return this.pulseHudOpen;
  }

  get isMoreMenuOpen(): boolean {
    return this.moreMenuOpen;
  }

  private forensicSeconds = 60;

  setForensicWindow(sec: number): void {
    this.forensicSeconds = sec;
    setButtonIconLabel(this.forensicBtn, 'archive', t('deviceBar.forensic', { sec }), {
      size: 16, variant: this.primaryCtaDemoted ? 'outline' : 'filled',
    });
  }

  setCapturing(busy: boolean): void {
    this.captureBtn.setAttribute('aria-disabled', String(busy));
    this.captureBtn.setAttribute('aria-busy', String(busy));
    updateIcon(this.captureBtn, 'camera', 16, busy ? 'duotone' : 'outline');
  }

  setPrimaryCtaDemoted(demoted: boolean): void {
    const next = Boolean(demoted);
    if (next === this.primaryCtaDemoted) return;
    this.primaryCtaDemoted = next;
    updateIcon(this.forensicBtn, 'archive', 16, next ? 'outline' : 'filled');
    this.forensicBtn.classList.toggle('btn-accent', !next);
    this.forensicBtn.classList.toggle('btn-secondary', next);
  }

  setSidebarCollapsed(collapsed: boolean): void {
    this.sidebarCollapsed = Boolean(collapsed);
    updateIcon(this.sidebarToggleBtn, 'panel-left', 16, this.sidebarCollapsed ? 'outline' : 'filled');
    this.sidebarToggleBtn.classList.toggle('active', !this.sidebarCollapsed);
    this.sidebarToggleBtn.setAttribute('aria-pressed', String(!this.sidebarCollapsed));
  }

  setInspectorOpen(open: boolean, visible = true): void {
    this.inspectorOpen = Boolean(open);
    this.inspectorToggleBtn.hidden = !visible;
    updateIcon(this.inspectorToggleBtn, 'panel-right', 16, this.inspectorOpen ? 'filled' : 'outline');
    this.inspectorToggleBtn.classList.toggle('active', this.inspectorOpen);
    this.inspectorToggleBtn.setAttribute('aria-pressed', String(this.inspectorOpen));
  }

  setCapabilitiesOpen(open: boolean): void {
    this.capabilitiesExpanded = Boolean(open);
    this.capDrawerEl.hidden = !this.capabilitiesExpanded;
    this.capToggleBtn.classList.toggle('active', this.capabilitiesExpanded);
    this.capToggleBtn.setAttribute('aria-expanded', String(this.capabilitiesExpanded));
  }

  setMoreMenuOpen(open: boolean): void {
    this.moreMenuOpen = Boolean(open);
    this.moreMenuEl.hidden = !this.moreMenuOpen;
    this.moreBtn.classList.toggle('active', this.moreMenuOpen);
    this.moreBtn.setAttribute('aria-expanded', String(this.moreMenuOpen));
    if (this.moreMenuOpen) {
      this.renderMoreMenu();
    }
  }

  setPulseHudOpen(open: boolean): void {
    if (open && (this.element.closest('[inert]') || document.querySelector('.stage-column.is-cmdk-open'))) return;
    this.pulseHudOpen = Boolean(open);
    if (!open) this.pulseHudPinned = false;
    this.pulseHudEl.hidden = !this.pulseHudOpen;
    this.pulseBtn.classList.toggle('active', this.pulseHudOpen);
    this.pulseBtn.setAttribute('aria-expanded', String(this.pulseHudOpen));
    if (this.pulseHudOpen) {
      this.renderPulseHud();
    }
  }

  updateMoreMenuState(patch: Partial<MoreMenuState>): void {
    this.moreState = { ...this.moreState, ...patch };
    this.renderMoreMenu();
  }

  updateTelemetry(snapshot: TelemetrySnapshot | null): void {
    this.telemetry = snapshot;
    this.renderPulse();
    if (this.pulseHudOpen) this.renderPulseHud();
  }

  updateServerStreamStats(stats: VideoStreamStats | null): void {
    this.serverStreamStats = stats;
    if (this.pulseHudOpen) this.renderPulseHud();
  }

  resetRenderMeta(): void {
    this.lastStreamAck = undefined;
    this.updateRenderMeta({ rendererLabel: '--', resolution: '--', clientFps: NaN,
      clientBitrateKbps: NaN, frameIntervalMs: NaN, decodeRenderMs: NaN, clientDroppedFrames: 0 });
  }

  updateRenderMeta(patch: Partial<PulseRenderMeta>): void {
    this.renderMeta = { ...this.renderMeta, ...patch };
    this.renderPulse();
    if (this.pulseHudOpen) this.renderPulseHud();
  }

  setPhysicalDisplayHealth(health: PhysicalDisplayHealthSnapshot | null): void {
    this.physicalHealth = health;
    this.renderPulse();
    if (this.pulseHudOpen) this.renderPulseHud();
  }

  setDaemonStatus(connected: boolean, label?: string): void {
    if (label) {
      this.daemonState = { kind: 'custom', connected, label };
    } else if (connected) {
      this.daemonState = { kind: 'online' };
    } else {
      this.daemonState = { kind: 'standby' };
    }
    this.renderDaemonPill();
  }

  setDaemonHealth(state: 'online' | 'offline' | 'auth_required' | 'standby', version?: string): void {
    if (state === 'online') {
      this.daemonState = { kind: 'online', version };
    } else if (state === 'offline') {
      this.daemonState = { kind: 'offline' };
    } else if (state === 'auth_required') {
      this.daemonState = { kind: 'auth_required' };
    } else {
      this.daemonState = { kind: 'standby' };
    }
    this.renderDaemonPill();
  }

  setDevices(devices: DeviceSummary[], selectedId?: string): void {
    const prevActiveId = this.activeDeviceId;
    this.devices = [...devices];
    if (selectedId && this.devices.some((d) => d.device_id === selectedId)) {
      this.activeDeviceId = selectedId;
    } else if (
      !this.activeDeviceId ||
      !this.devices.some((d) => d.device_id === this.activeDeviceId)
    ) {
      this.activeDeviceId = this.devices[0]?.device_id ?? null;
    }
    if (this.activeDeviceId !== prevActiveId) {
      this.lastStreamAck = undefined;
    }
    this.renderDeviceList();
    this.renderActiveMetadata();
  }

  updateDevice(updated: DeviceSummary): void {
    const idx = this.devices.findIndex((d) => d.device_id === updated.device_id);
    if (idx >= 0) {
      this.devices[idx] = updated;
    } else {
      this.devices.push(updated);
    }
    if (!this.activeDeviceId) {
      this.activeDeviceId = updated.device_id;
    }
    if (updated.device_id === this.activeDeviceId) {
      this.lastStreamAck = undefined;
    }
    this.renderDeviceList();
    this.renderActiveMetadata();
  }

  applyStreamControlAck(ack: WsStreamControlAckMessage): void {
    this.lastStreamAck = ack;
    this.renderActiveMetadata();
    if (this.pulseHudOpen) this.renderPulseHud();
  }

  updateActiveCapabilities(capabilities: CapabilityManifest, deviceId?: string): void {
    const targetId = deviceId ?? this.activeDeviceId;
    if (!targetId) {
      return;
    }
    const idx = this.devices.findIndex((d) => d.device_id === targetId);
    if (idx < 0) {
      return;
    }
    this.devices[idx] = {
      ...this.devices[idx]!,
      capabilities,
    };
    if (targetId === this.activeDeviceId) {
      this.renderActiveMetadata();
    }
  }

  getActiveDevice(): DeviceSummary | null {
    return this.devices.find((d) => d.device_id === this.activeDeviceId) ?? null;
  }

  getDevices(): readonly DeviceSummary[] {
    return this.devices;
  }

  dispose(): void {
    this.unsubscribeLocale();
    this.unsubscribeTheme();
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
    window.removeEventListener('keydown', this.onWindowKeydown);
    window.removeEventListener('keyup', this.onWindowKeyup);
    window.removeEventListener('blur', this.onWindowBlur);
  }

  private makeMenuButton(action: string, onClick: () => void): HTMLButtonElement {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'popover-menu-item';
    btn.dataset['action'] = action;
    btn.setAttribute('role', 'menuitem');
    btn.addEventListener('click', onClick);
    return btn;
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('deviceBar.ariaLabel'));
    this.selectEl.setAttribute('aria-label', t('deviceBar.deviceSelectAria'));
    this.sidebarToggleBtn.title = `${t('nav.sidebarToggle')} (Ctrl+B)`;
    this.sidebarToggleBtn.setAttribute('aria-label', t('nav.sidebarToggle'));

    setButtonIconLabel(this.captureBtn, 'camera', t('deviceBar.snapshot'), {
      size: 16,
      labelClass: 'sr-only',
    });
    this.captureBtn.title = t('deviceBar.snapshot');
    this.captureBtn.dataset['tooltip'] = t('deviceBar.snapshot');
    this.captureBtn.setAttribute('aria-label', t('deviceBar.snapshot'));

    this.setForensicWindow(this.forensicSeconds);

    this.moreBtn.title = t('nav.moreActions');
    this.moreBtn.setAttribute('aria-label', t('nav.moreActions'));

    this.inspectorToggleBtn.title = `${t('nav.inspectorToggle')} (Cmd+Opt+I)`;
    this.inspectorToggleBtn.setAttribute('aria-label', t('nav.inspectorToggle'));

    this.pulseBtn.setAttribute('aria-label', t('nav.pulseHudAria'));
    this.pulseBtn.title = t('nav.pulseHudTitle');

    this.capTitleEl.textContent = t('deviceBar.capabilities');
    this.capCloseBtn.setAttribute('aria-label', t('snapshot.close'));
    this.moreStageHeadingEl.textContent = t('nav.moreSectionStage');
    this.moreDeviceHeadingEl.textContent = t('nav.moreSectionDevice');

    this.localeHiddenBtn.dataset['currentLocale'] = getLocale();
    this.renderMoreMenu();
    this.renderDaemonPill();
  }

  private syncThemeButton(): void {
    this.themeHiddenBtn.dataset['currentTheme'] = getTheme();
  }

  private renderMoreMenu(): void {
    const st = this.moreState;

    const setMenuItem = (
      btn: HTMLButtonElement,
      icon: Parameters<typeof createIcon>[0],
      label: string,
      checked = false,
      disabled = false,
    ) => {
      btn.disabled = disabled;
      btn.classList.toggle('active', checked);
      const children: Node[] = [createIcon(icon, 16, { variant: checked ? 'duotone' : 'outline' })];
      const txt = document.createElement('span');
      txt.className = 'popover-menu-label';
      txt.textContent = label;
      children.push(txt);
      if (checked) {
        const chk = document.createElement('span');
        chk.className = 'popover-menu-check';
        chk.appendChild(createIcon('check', 13));
        children.push(chk);
      }
      btn.replaceChildren(...children);
    };

    setMenuItem(this.moreOpticalBtn, 'aperture', t('stage.optical.toggle'), st.opticalEnabled);
    setMenuItem(
      this.morePrivacyBtn,
      st.privacyMaskEnabled ? 'eye-off' : 'eye',
      st.privacyMaskEnabled ? t('stage.privacyMaskOn') : t('stage.privacyMaskOff'),
      st.privacyMaskEnabled,
    );
    setMenuItem(this.moreIdrBtn, 'zap', t('stage.requestIdr'));
    this.moreSecondaryBtn.hidden = !st.secondarySupported && !st.secondaryVisible;
    setMenuItem(
      this.moreSecondaryBtn,
      'monitor',
      st.secondaryVisible ? t('stage.hideSecondary') : t('stage.showSecondary'),
      st.secondaryVisible,
    );

    const audioIcon = !st.audioAvailable || !st.audioEnabled || st.audioMuted ? 'volume-x' : 'volume-2';
    const audioLabel = !st.audioAvailable
      ? t('stage.audioNa')
      : st.audioEnabled
        ? t('stage.audioOn')
        : t('stage.audioOff');
    setMenuItem(this.moreAudioBtn, audioIcon, audioLabel, st.audioEnabled, !st.audioAvailable);

    const showAudioControls = st.audioAvailable && st.audioEnabled;
    this.moreAudioControlsEl.hidden = !showAudioControls;
    if (showAudioControls) {
      const pct = Math.round(st.audioVolume * 100);
      this.moreAudioSliderEl.value = String(pct);
      this.moreAudioSliderEl.setAttribute('aria-label', t('stage.audioVolumeLabel'));
      this.moreAudioPctEl.textContent = st.audioMuted ? '0%' : `${pct}%`;
      this.moreAudioMuteBtn.textContent = st.audioMuted
        ? t('stage.audioUnmute')
        : t('stage.audioMute');
      this.moreAudioMuteBtn.classList.toggle('active', st.audioMuted);
      this.moreAudioResumeBtn.hidden = !st.audioSuspended;
      this.moreAudioResumeBtn.textContent = t('stage.audioResumeBtn');
    }

    setMenuItem(this.moreAbortTouchBtn, 'hand', t('stage.hw.abortTouch'));
    setMenuItem(this.refreshBtn, 'refresh', t('deviceBar.refresh'));
    setMenuItem(this.capToggleBtn, 'sliders', t('deviceBar.capabilities'), this.capabilitiesExpanded);
    setMenuItem(this.moreShortcutsBtn, 'keyboard', t('stage.shortcutsBtn'));
  }

  private renderPulse(): void {
    const snap = this.telemetry;
    const fps = (snap?.fps_x10_primary ?? NaN) / 10;
    this.pulseFpsEl.title = t('telemetry.sparkLabel');
    this.pulseFpsEl.textContent = Number.isFinite(fps) ? (fps === 0 ? '0.0' : Math.round(fps)) + ' fps' : missing;
    this.pulseSocEl.textContent = snap ? `${snap.soc_pct}%` : '--%';

    const tempC = snap ? snap.temp_decidegc / 10 : null;
    this.pulseTempEl.textContent = tempC !== null ? `${tempC.toFixed(1)}°C` : '--°C';
    this.pulseTempEl.dataset['hot'] = tempC !== null && tempC >= 43 ? 'true' : 'false';

    if (snap) {
      const pdW = (snap.pd_mv / 1000) * (snap.pd_ma / 1000);
      this.pulsePowerEl.textContent = `${pdW.toFixed(1)}W`;
    } else {
      this.pulsePowerEl.textContent = '--W';
    }

    const h = this.physicalHealth;
    const status = h?.status ?? 'unverified';
    this.pulseAlertEl.dataset['healthStatus'] = status;
    if (status === 'physical_display_stall' || status === 'degraded') {
      const layerText = t(`physicalHealth.layer.${h?.suspected_layer ?? 'none'}` as TranslationKey);
      this.pulseAlertEl.hidden = false;
      this.pulseAlertEl.textContent =
        status === 'physical_display_stall'
          ? t('physicalHealth.stall', { layer: layerText })
          : t('physicalHealth.degraded');
    } else {
      this.pulseAlertEl.hidden = true;
      this.pulseAlertEl.textContent = '';
    }
  }

  private hudHealthKey?: string;
  private renderPulseHud(): void {
    const { rate, interval, decode, source } = streamMetrics(this.serverStreamStats, {
      bitrateKbps: this.renderMeta.clientBitrateKbps, frameIntervalMs: this.renderMeta.frameIntervalMs,
      decodeRenderMs: this.renderMeta.decodeRenderMs,
    });
    this.pulseHudEl.title = source + ' / ' + t('telemetry.frameHint');
    const fps = this.renderMeta.clientFps;
    const deviceDrops = this.telemetry?.dropped_frames_total ?? missing;
    const droppedText = t('telemetry.droppedSplit', {
      device: deviceDrops,
      desktop: this.renderMeta.clientDroppedFrames,
    });

    const activeTransportLabel =
      !this.wifiPillEl.hidden && this.wifiPillEl.classList.contains('channel-active')
        ? this.wifiPillEl.textContent || '--'
        : this.usbPillEl.classList.contains('channel-active')
          ? this.usbPillEl.textContent || '--'
          : !this.wifiPillEl.hidden && this.wifiPillEl.textContent
            ? this.wifiPillEl.textContent
            : this.usbPillEl.textContent || '--';

    const rows: Array<[string, string]> = [
      [t('nav.pulseDecoder'), this.renderMeta.rendererLabel || '--'],
      [t('nav.pulseResolution'), this.renderMeta.resolution || '--'],
      [t('telemetry.sparkLabel'), this.pulseFpsEl.textContent ?? missing],
      [t('telemetry.desktop'), Number.isFinite(fps) ? fps.toFixed(1) + ' fps' : missing],
      [...rate], [...interval], [...decode],
      [t('nav.pulseDropped'), droppedText],
      [t('cap.audioLoopback'), this.serverStreamStats?.audio_valid && !this.serverStreamStats.stale &&
        this.serverStreamStats.audio_inbound_kbps !== undefined
        ? String(this.serverStreamStats.audio_inbound_kbps) + ' kbps' : '--'],
      [t('nav.pulseTransport'), activeTransportLabel],
    ];

    const cells = this.pulseHudEl.querySelectorAll<HTMLElement>('.pulse-hud-val');
    if (cells.length === rows.length) {
      cells.forEach((cell, idx) => {
        const [label, value] = rows[idx]!;
        const key = cell.previousElementSibling;
        if (key && key.textContent !== label) key.textContent = label;
        if (cell.textContent !== value) cell.textContent = value;
      });
      this.syncHudHealth();
      return;
    }
    const head = document.createElement('div');
    head.className = 'pulse-hud-head';
    const title = document.createElement('span');
    title.className = 'pulse-hud-title';
    title.textContent = t('nav.pulseHudTitle');
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'toolbar-icon-btn toolbar-icon-btn-xs';
    closeBtn.setAttribute('aria-label', t('physicalHealth.closeAria'));
    closeBtn.appendChild(createIcon('x', 13));
    closeBtn.addEventListener('click', () => {
      this.pulseHudPinned = false;
      this.setPulseHudOpen(false);
    });
    head.append(title, closeBtn);

    const grid = document.createElement('div');
    grid.className = 'pulse-hud-grid';
    rows.forEach(([k, v]) => {
      const cell = document.createElement('div');
      cell.className = 'pulse-hud-cell';
      const label = document.createElement('div');
      label.className = 'pulse-hud-label';
      label.textContent = k;
      const val = document.createElement('div');
      val.className = 'pulse-hud-val';
      val.textContent = v;
      cell.append(label, val);
      grid.appendChild(cell);
    });

    this.pulseHudEl.replaceChildren(head, grid);
    this.syncHudHealth();
  }

  private syncHudHealth(): void {
    const h = this.physicalHealth;
    const status = h?.status ?? 'unverified';
    const layerText = t(`physicalHealth.layer.${h?.suspected_layer ?? 'none'}` as TranslationKey);

    const current = this.pulseHudEl.querySelector<HTMLElement>('.pulse-hud-physical');
    const key = JSON.stringify(h);
    if (current && this.hudHealthKey === key) return;
    this.hudHealthKey = key;
    const physBox = document.createElement('div');
    physBox.className = `pulse-hud-physical tone-${status}`;

    const physHead = document.createElement('div');
    physHead.className = 'pulse-hud-phys-head';
    const physTitle = document.createElement('span');
    physTitle.textContent =
      status === 'physical_display_stall'
        ? t('physicalHealth.stall', { layer: layerText })
        : status === 'degraded'
          ? t('physicalHealth.degraded')
          : status === 'healthy'
            ? t('physicalHealth.healthy')
            : t('physicalHealth.unverified');
    physHead.appendChild(physTitle);

    const physMeta = document.createElement('div');
    physMeta.className = 'pulse-hud-phys-meta';
    physMeta.textContent = t('physicalHealth.counters', {
      dpu: h?.dpu_error_count ?? 0,
      restart: h?.dpu_restart_count ?? 0,
      ulps: h?.dsi_ulps_error_count ?? 0,
      jank: h?.rs_jank_burst_count ?? 0,
      fence: (h?.vsync_error_count ?? 0) + (h?.fence_error_count ?? 0),
    });

    physBox.append(physHead, physMeta);

    if (h?.recent_evidence && h.recent_evidence.length > 0) {
      const ev = document.createElement('div');
      ev.className = 'physical-health-evidence-list';
      ev.textContent = h.recent_evidence.join('\n');
      physBox.appendChild(ev);
    }

    const filterBtn = document.createElement('button');
    filterBtn.type = 'button';
    filterBtn.className = 'btn btn-secondary btn-xs pulse-hud-filter-btn';
    filterBtn.dataset['action'] = 'pulse-filter-physical-health-logs';
    setButtonIconLabel(filterBtn, 'filter', t('physicalHealth.filterLogsBtn'), { size: 12 });
    filterBtn.addEventListener('click', () => {
      this.pulseHudPinned = false;
      this.setPulseHudOpen(false);
      this.options.onFilterPhysicalHealthLogs?.();
    });
    physBox.appendChild(filterBtn);

    if (current) current.replaceWith(physBox);
    else this.pulseHudEl.appendChild(physBox);
  }

  private renderDaemonPill(): void {
    const st = this.daemonState;
    if (st.kind === 'custom') {
      this.daemonPillEl.className = `daemon-pill toolbar-sr-meta ${st.connected ? 'daemon-connected' : 'daemon-disconnected'}`;
      this.daemonPillEl.textContent = st.label;
      return;
    }
    if (st.kind === 'online') {
      this.daemonPillEl.className = 'daemon-pill toolbar-sr-meta daemon-connected';
      this.daemonPillEl.textContent = st.version
        ? t('deviceBar.daemonVersion', { version: st.version })
        : t('deviceBar.daemonOnline');
      return;
    }
    this.daemonPillEl.className = 'daemon-pill toolbar-sr-meta daemon-disconnected';
    if (st.kind === 'offline') {
      this.daemonPillEl.textContent = t('deviceBar.daemonOffline');
    } else if (st.kind === 'auth_required') {
      this.daemonPillEl.textContent = t('deviceBar.daemonAuthRequired');
    } else {
      this.daemonPillEl.textContent = t('deviceBar.daemonStandby');
    }
  }

  private renderDeviceList(): void {
    this.selectEl.replaceChildren();
    if (this.devices.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = t('deviceBar.noDevices');
      this.selectEl.appendChild(opt);
      this.selectEl.disabled = true;
      return;
    }
    this.selectEl.disabled = false;
    for (const dev of this.devices) {
      const opt = document.createElement('option');
      opt.value = dev.device_id;
      opt.textContent = `${dev.alias || dev.device_id} [${dev.adapter}]`;
      if (dev.device_id === this.activeDeviceId) {
        opt.selected = true;
      }
      this.selectEl.appendChild(opt);
    }
  }

  private renderActiveMetadata(): void {
    const active = this.getActiveDevice();
    if (!active) {
      this.activeNameEl.title = this.activeNameEl.textContent = t('deviceBar.noDevices');
      this.statusDotEl.className = 'toolbar-status-dot tone-muted';
      this.statusDotEl.dataset['substate'] = 'OFFLINE';
      this.substateBadgeEl.className = 'badge badge-muted toolbar-sr-meta';
      this.substateBadgeEl.dataset['substate'] = 'OFFLINE';
      this.substateBadgeEl.textContent = t('substate.OFFLINE');
      this.usbPillEl.className = 'channel-pill toolbar-link-micro channel-off';
      this.usbPillEl.textContent = t('deviceBar.usbOff');
      this.wifiPillEl.hidden = true;
      this.tierPillEl.textContent = t('deviceBar.noCapabilities');
      this.capListEl.replaceChildren();
      return;
    }

    const meta = SUBSTATE_META[active.substate] ?? SUBSTATE_META.UNKNOWN;
    this.activeNameEl.title = this.activeNameEl.textContent = active.alias || active.device_id;
    this.statusDotEl.className = `toolbar-status-dot tone-${meta.tone}`;
    this.statusDotEl.dataset['substate'] = active.substate;
    this.statusDotEl.title = t(meta.labelKey);

    this.substateBadgeEl.className = `badge badge-${meta.tone} toolbar-sr-meta`;
    this.substateBadgeEl.dataset['substate'] = active.substate;
    this.substateBadgeEl.textContent = t(meta.labelKey);

    const transport = applyAckTransportHint(
      normalizeTransport(active.transport),
      this.lastStreamAck,
    );
    const activeLink = (transport.active_link ?? 'none').toLowerCase();
    const isDevTap = activeLink === 'dev_tap';
    const isUsbAgent = activeLink === 'usb_uds' || activeLink === 'agent_usb';
    const isUsbActive = isDevTap || isUsbAgent || activeLink === 'usb';
    const isWifiActive =
      activeLink === 'wifi_noise_ik' || activeLink === 'agent_wifi' || activeLink === 'wifi';

    this.usbPillEl.className = `channel-pill toolbar-link-micro ${
      isUsbActive
        ? 'channel-active'
        : transport.usb_connected
          ? 'channel-ready'
          : 'channel-off'
    }`;
    if (isDevTap) {
      this.usbPillEl.textContent = t('transport.devtap');
    } else if (isUsbAgent) {
      this.usbPillEl.textContent = t('transport.usb');
    } else if (activeLink === 'usb') {
      this.usbPillEl.textContent = t('deviceBar.usbActive');
    } else if (transport.usb_connected) {
      this.usbPillEl.textContent = t('deviceBar.usbStandby');
    } else {
      this.usbPillEl.textContent = t('deviceBar.usbOff');
    }

    const rttText = transport.rtt_ms !== undefined ? ` ${transport.rtt_ms}ms` : '';
    if (isWifiActive) {
      this.wifiPillEl.hidden = false;
      this.wifiPillEl.className = 'channel-pill toolbar-link-micro channel-active';
      this.wifiPillEl.textContent = `${t('transport.wifi')}${rttText}`;
    } else if (transport.wifi_connected) {
      this.wifiPillEl.hidden = false;
      this.wifiPillEl.className = 'channel-pill toolbar-link-micro channel-ready';
      this.wifiPillEl.textContent = `${t('deviceBar.wifiStandby')}${rttText}`;
    } else {
      this.wifiPillEl.hidden = true;
      this.wifiPillEl.className = 'channel-pill toolbar-link-micro channel-off';
      this.wifiPillEl.textContent = '';
    }
    if (transport.wifi_endpoint) {
      this.wifiPillEl.title = t('deviceBar.wifiEndpointTitle', {
        endpoint: transport.wifi_endpoint,
      });
    } else {
      this.wifiPillEl.removeAttribute('title');
    }

    const tier = active.capabilities?.tier ?? 'TIER_UNSPECIFIED';
    this.tierPillEl.textContent = resolveTierBadgeLabel(tier, transport);
    this.tierPillEl.dataset['tier'] = tier;

    this.renderCapabilities(active.capabilities);
  }

  private renderCapabilities(manifest?: CapabilityManifest): void {
    this.capListEl.replaceChildren();
    const items = buildCapabilityChecklist(manifest);
    if (items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted-note';
      empty.textContent = t('deviceBar.waitingCapabilities');
      this.capListEl.appendChild(empty);
      return;
    }

    for (const item of items) {
      const card = document.createElement('div');
      card.className = `cap-item ${item.available ? 'cap-ok' : 'cap-unavailable'}`;
      card.title = item.reason;

      const head = document.createElement('div');
      head.className = 'cap-item-head';
      const nameEl = document.createElement('span');
      nameEl.className = 'cap-name';
      nameEl.textContent = item.name;
      const stateEl = document.createElement('span');
      stateEl.className = 'cap-state';
      stateEl.textContent = item.available
        ? t('deviceBar.capAvailable')
        : t('deviceBar.capUnavailable');
      head.append(nameEl, stateEl);

      const reasonEl = document.createElement('div');
      reasonEl.className = 'cap-reason';
      reasonEl.textContent = item.reason;

      card.append(head, reasonEl);
      this.capListEl.appendChild(card);
    }
  }
}
