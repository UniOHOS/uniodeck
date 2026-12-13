// Multi-device switcher, 12+1 substate badge, USB/Wi-Fi channel state,
// CapabilityManifest drawer, locale switcher (zh-CN / EN), and dark/light theme toggle.

import type {
  CapabilityItem,
  CapabilityManifest,
  DeviceSubstate,
  DeviceSummary,
  DeviceTier,
  TransportState,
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
import { getTheme, onThemeChange, toggleTheme, type ThemeMode } from '../theme';
import brandIconUrl from '../assets/uniodeck-icon.png';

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

export interface DeviceBarOptions {
  onSelectDevice?: (deviceId: string) => void;
  onRefresh?: () => void;
  onCaptureScreenshot?: () => void;
  onToggleForensic?: () => void;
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
    byName.set(detail.name.toLowerCase(), detail);
  }
  return Array.from(byName.values());
}

function createThemeIconSvg(theme: ThemeMode): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  if (theme === 'dark') {
    // Sun icon indicating switch to light mode
    const circle = document.createElementNS(ns, 'circle');
    circle.setAttribute('cx', '12');
    circle.setAttribute('cy', '12');
    circle.setAttribute('r', '4');
    const rays = document.createElementNS(ns, 'path');
    rays.setAttribute(
      'd',
      'M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41',
    );
    svg.append(circle, rays);
  } else {
    // Moon icon indicating switch to dark mode
    const moon = document.createElementNS(ns, 'path');
    moon.setAttribute('d', 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z');
    svg.append(moon);
  }
  return svg;
}

type DaemonStateSnapshot =
  | { kind: 'standby' }
  | { kind: 'offline' }
  | { kind: 'auth_required' }
  | { kind: 'online'; version?: string }
  | { kind: 'custom'; connected: boolean; label: string };

export class DeviceBar {
  readonly element: HTMLElement;

  private readonly brandTagEl: HTMLSpanElement;
  private readonly selectLabelEl: HTMLSpanElement;
  private readonly selectEl: HTMLSelectElement;
  private readonly substateBadgeEl: HTMLSpanElement;
  private readonly usbPillEl: HTMLSpanElement;
  private readonly wifiPillEl: HTMLSpanElement;
  private readonly tierPillEl: HTMLSpanElement;
  private readonly daemonPillEl: HTMLSpanElement;
  private readonly capToggleBtn: HTMLButtonElement;
  private readonly captureBtn: HTMLButtonElement;
  private readonly forensicBtn: HTMLButtonElement;
  private readonly refreshBtn: HTMLButtonElement;
  private readonly localeToggleBtn: HTMLButtonElement;
  private readonly themeToggleBtn: HTMLButtonElement;
  private readonly capDrawerEl: HTMLDivElement;
  private readonly capListEl: HTMLDivElement;
  private readonly unsubscribeLocale: () => void;
  private readonly unsubscribeTheme: () => void;

  private devices: DeviceSummary[] = [];
  private activeDeviceId: string | null = null;
  private capabilitiesExpanded = false;
  private daemonState: DaemonStateSnapshot = { kind: 'standby' };
  private lastStreamAck: WsStreamControlAckMessage | undefined;

  constructor(options: DeviceBarOptions = {}) {
    this.element = document.createElement('header');
    this.element.className = 'device-bar';

    const topRow = document.createElement('div');
    topRow.className = 'device-bar-row';

    const leftCluster = document.createElement('div');
    leftCluster.className = 'device-bar-left';

    const brand = document.createElement('div');
    brand.className = 'brand-lockup';
    const iconImg = document.createElement('img');
    iconImg.className = 'brand-logo-img';
    iconImg.src = brandIconUrl;
    iconImg.alt = '';
    iconImg.width = 24;
    iconImg.height = 24;
    iconImg.draggable = false;
    iconImg.setAttribute('aria-hidden', 'true');
    const title = document.createElement('span');
    title.className = 'brand-title';
    title.textContent = 'UnioDeck';
    this.brandTagEl = document.createElement('span');
    this.brandTagEl.className = 'brand-tag';
    brand.append(iconImg, title, this.brandTagEl);

    const selectorWrap = document.createElement('label');
    selectorWrap.className = 'device-select-wrap';
    this.selectLabelEl = document.createElement('span');
    this.selectLabelEl.className = 'field-label';
    this.selectEl = document.createElement('select');
    this.selectEl.className = 'device-select';
    this.selectEl.addEventListener('change', () => {
      const nextId = this.selectEl.value;
      if (nextId) {
        this.activeDeviceId = nextId;
        this.renderActiveMetadata();
        options.onSelectDevice?.(nextId);
      }
    });
    selectorWrap.append(this.selectLabelEl, this.selectEl);

    const statusGroup = document.createElement('div');
    statusGroup.className = 'device-status-group';

    this.substateBadgeEl = document.createElement('span');
    this.substateBadgeEl.className = 'badge badge-muted';
    this.substateBadgeEl.dataset['substate'] = 'UNKNOWN';

    this.usbPillEl = document.createElement('span');
    this.usbPillEl.className = 'channel-pill channel-off';

    this.wifiPillEl = document.createElement('span');
    this.wifiPillEl.className = 'channel-pill channel-off';
    this.wifiPillEl.hidden = true;

    this.tierPillEl = document.createElement('span');
    this.tierPillEl.className = 'tier-pill';

    this.daemonPillEl = document.createElement('span');
    this.daemonPillEl.className = 'daemon-pill daemon-disconnected';

    statusGroup.append(
      this.substateBadgeEl,
      this.usbPillEl,
      this.wifiPillEl,
      this.tierPillEl,
      this.daemonPillEl,
    );

    leftCluster.append(brand, selectorWrap, statusGroup);

    const actions = document.createElement('div');
    actions.className = 'device-actions';

    this.capToggleBtn = document.createElement('button');
    this.capToggleBtn.type = 'button';
    this.capToggleBtn.className = 'btn btn-ghost';
    this.capToggleBtn.dataset['action'] = 'capabilities';
    this.capToggleBtn.addEventListener('click', () => {
      this.capabilitiesExpanded = !this.capabilitiesExpanded;
      this.capDrawerEl.hidden = !this.capabilitiesExpanded;
      this.capToggleBtn.classList.toggle('active', this.capabilitiesExpanded);
      this.capToggleBtn.setAttribute('aria-expanded', String(this.capabilitiesExpanded));
    });

    this.captureBtn = document.createElement('button');
    this.captureBtn.type = 'button';
    this.captureBtn.className = 'btn btn-ghost';
    this.captureBtn.dataset['action'] = 'snapshot';
    this.captureBtn.addEventListener('click', () => options.onCaptureScreenshot?.());

    this.forensicBtn = document.createElement('button');
    this.forensicBtn.type = 'button';
    this.forensicBtn.className = 'btn btn-accent';
    this.forensicBtn.dataset['action'] = 'forensic';
    this.forensicBtn.addEventListener('click', () => options.onToggleForensic?.());

    this.refreshBtn = document.createElement('button');
    this.refreshBtn.type = 'button';
    this.refreshBtn.className = 'btn btn-ghost';
    this.refreshBtn.dataset['action'] = 'refresh';
    this.refreshBtn.addEventListener('click', () => options.onRefresh?.());

    const divider = document.createElement('span');
    divider.className = 'device-actions-divider';
    divider.setAttribute('aria-hidden', 'true');

    this.localeToggleBtn = document.createElement('button');
    this.localeToggleBtn.type = 'button';
    this.localeToggleBtn.className = 'btn btn-ghost btn-locale';
    this.localeToggleBtn.dataset['localeToggle'] = 'true';
    this.localeToggleBtn.textContent = '中文 / EN';
    this.localeToggleBtn.addEventListener('click', () => {
      toggleLocale();
    });

    this.themeToggleBtn = document.createElement('button');
    this.themeToggleBtn.type = 'button';
    this.themeToggleBtn.className = 'btn btn-ghost btn-icon';
    this.themeToggleBtn.dataset['themeToggle'] = 'true';
    this.themeToggleBtn.addEventListener('click', () => {
      toggleTheme();
    });

    actions.append(
      this.capToggleBtn,
      this.captureBtn,
      this.forensicBtn,
      this.refreshBtn,
      divider,
      this.localeToggleBtn,
      this.themeToggleBtn,
    );
    topRow.append(leftCluster, actions);

    this.capDrawerEl = document.createElement('div');
    this.capDrawerEl.className = 'capability-strip';
    this.capDrawerEl.hidden = true;
    this.capListEl = document.createElement('div');
    this.capListEl.className = 'capability-grid';
    this.capDrawerEl.appendChild(this.capListEl);

    this.element.append(topRow, this.capDrawerEl);

    this.applyLocale();
    this.syncThemeButton();
    this.renderDeviceList();
    this.renderActiveMetadata();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
      this.syncThemeButton();
      this.renderDeviceList();
      this.renderActiveMetadata();
    });
    this.unsubscribeTheme = onThemeChange(() => {
      this.syncThemeButton();
    });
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
      // Fresh device_status transport supersedes stale stream_control_ack hints.
      this.lastStreamAck = undefined;
    }
    this.renderDeviceList();
    this.renderActiveMetadata();
  }

  applyStreamControlAck(ack: WsStreamControlAckMessage): void {
    this.lastStreamAck = ack;
    this.renderActiveMetadata();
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

  dispose(): void {
    this.unsubscribeLocale();
    this.unsubscribeTheme();
  }

  private applyLocale(): void {
    this.element.setAttribute('aria-label', t('deviceBar.ariaLabel'));
    this.brandTagEl.textContent = t('brand.tag');
    this.selectLabelEl.textContent = t('deviceBar.device');
    this.selectEl.setAttribute('aria-label', t('deviceBar.deviceSelectAria'));
    this.capToggleBtn.textContent = t('deviceBar.capabilities');
    this.captureBtn.textContent = t('deviceBar.snapshot');
    this.forensicBtn.textContent = t('deviceBar.forensic');
    this.refreshBtn.textContent = t('deviceBar.refresh');
    this.localeToggleBtn.title = t('deviceBar.langSwitchTitle');
    this.localeToggleBtn.dataset['currentLocale'] = getLocale();
    this.renderDaemonPill();
  }

  private syncThemeButton(): void {
    const theme = getTheme();
    this.themeToggleBtn.replaceChildren(createThemeIconSvg(theme));
    const tip = theme === 'dark' ? t('deviceBar.themeToLight') : t('deviceBar.themeToDark');
    this.themeToggleBtn.title = tip;
    this.themeToggleBtn.setAttribute('aria-label', tip);
    this.themeToggleBtn.dataset['currentTheme'] = theme;
  }

  private renderDaemonPill(): void {
    const st = this.daemonState;
    if (st.kind === 'custom') {
      this.daemonPillEl.className = `daemon-pill ${st.connected ? 'daemon-connected' : 'daemon-disconnected'}`;
      this.daemonPillEl.textContent = st.label;
      return;
    }
    if (st.kind === 'online') {
      this.daemonPillEl.className = 'daemon-pill daemon-connected';
      this.daemonPillEl.textContent = st.version
        ? t('deviceBar.daemonVersion', { version: st.version })
        : t('deviceBar.daemonOnline');
      return;
    }
    this.daemonPillEl.className = 'daemon-pill daemon-disconnected';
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
      this.substateBadgeEl.className = 'badge badge-muted';
      this.substateBadgeEl.dataset['substate'] = 'OFFLINE';
      this.substateBadgeEl.textContent = t('substate.OFFLINE');
      this.usbPillEl.className = 'channel-pill channel-off';
      this.usbPillEl.textContent = t('deviceBar.usbOff');
      this.wifiPillEl.hidden = true;
      this.tierPillEl.textContent = t('deviceBar.noCapabilities');
      this.capListEl.replaceChildren();
      return;
    }

    const meta = SUBSTATE_META[active.substate] ?? SUBSTATE_META.UNKNOWN;
    this.substateBadgeEl.className = `badge badge-${meta.tone}`;
    this.substateBadgeEl.dataset['substate'] = active.substate;
    this.substateBadgeEl.textContent = t(meta.labelKey);
    this.substateBadgeEl.title = `DeviceSubstate: ${active.substate}`;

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

    this.usbPillEl.className = `channel-pill ${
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
      this.wifiPillEl.className = 'channel-pill channel-active';
      this.wifiPillEl.textContent = `${t('transport.wifi')}${rttText}`;
    } else if (transport.wifi_connected) {
      this.wifiPillEl.hidden = false;
      this.wifiPillEl.className = 'channel-pill channel-ready';
      this.wifiPillEl.textContent = `${t('deviceBar.wifiStandby')}${rttText}`;
    } else {
      // Hide Wi-Fi pill cleanly when not paired/connected to avoid top-bar noise.
      this.wifiPillEl.hidden = true;
      this.wifiPillEl.className = 'channel-pill channel-off';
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
