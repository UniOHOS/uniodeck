// macOS Native Frosted-Glass Collapsible Sidebar (Devices + 4 Workspaces + Preferences Popover).

import type { DeviceSubstate, DeviceSummary, TransportState, WsStreamControlAckMessage } from '../api/client';
import brandIconUrl from '../assets/uniodeck-icon.png';
import { getLocale, onLocaleChange, setLocale, t, type TranslationKey } from '../i18n';
import { getTheme, onThemeChange, setTheme } from '../theme';
import { createIcon, updateIcon, type IconName } from './icons';

export type WorkspaceId = 'mirror' | 'console' | 'forensics' | 'lab';

export interface SidebarNavOptions {
  onSelectDevice?: (deviceId: string) => void;
  onSelectWorkspace?: (workspace: WorkspaceId) => void;
  onOpenCapabilities?: () => void;
  onOpenShortcuts?: () => void;
}

interface WorkspaceNavItem {
  id: WorkspaceId;
  icon: IconName;
  labelKey: TranslationKey;
  shortcut: string;
}

const WORKSPACE_ITEMS: readonly WorkspaceNavItem[] = [
  { id: 'mirror', icon: 'smartphone', labelKey: 'nav.mirror', shortcut: '1' },
  { id: 'console', icon: 'terminal', labelKey: 'nav.console', shortcut: '2' },
  { id: 'forensics', icon: 'archive', labelKey: 'nav.forensics', shortcut: '3' },
  { id: 'lab', icon: 'flask', labelKey: 'nav.lab', shortcut: '4' },
];

function resolveSubstateTone(substate: DeviceSubstate): 'ok' | 'info' | 'warn' | 'danger' | 'muted' {
  switch (substate) {
    case 'HMOS_ONLINE':
      return 'ok';
    case 'HMOS_DEPLOYING':
    case 'HMOS_USB_ABSENT_WIFI_ONLY':
    case 'FASTBOOT_BOOTLOADER':
    case 'FASTBOOTD':
    case 'RECOVERY':
    case 'STAGE1_ACM':
      return 'info';
    case 'REBOOTING_WAIT':
    case 'HMOS_UNAUTHORIZED':
    case 'OFFLINE_CHARGING':
      return 'warn';
    case 'ERROR':
      return 'danger';
    default:
      return 'muted';
  }
}

function formatDeviceSubtitle(dev: DeviceSummary, ack?: WsStreamControlAckMessage): string {
  const transport: TransportState | undefined =
    typeof dev.transport === 'object' && dev.transport !== null ? dev.transport : undefined;
  const rawLink = (
    ack?.active_link ??
    ack?.transport ??
    (typeof dev.transport === 'string' ? dev.transport : transport?.active_link) ??
    'none'
  ).toLowerCase();

  if (dev.substate !== 'HMOS_ONLINE' && dev.substate !== 'HMOS_USB_ABSENT_WIFI_ONLY') {
    const key = `substate.${dev.substate}` as TranslationKey;
    return t(key);
  }
  if (rawLink.includes('devtap') || rawLink.includes('dev_tap')) {
    return t('transport.devtap');
  }
  if (rawLink.includes('wifi') || rawLink.includes('noise')) {
    const rtt = transport?.rtt_ms !== undefined ? ` ${transport.rtt_ms}ms` : '';
    return `${t('transport.wifi')}${rtt}`;
  }
  if (rawLink.includes('usb_uds') || rawLink.includes('agent_usb') || rawLink.includes('usb')) {
    return t('transport.usb');
  }
  return t('substate.HMOS_ONLINE');
}

export class SidebarNav {
  readonly element: HTMLElement;

  private readonly devicesHeadingEl: HTMLDivElement;
  private readonly deviceListEl: HTMLDivElement;
  private readonly workspaceHeadingEl: HTMLDivElement;
  private readonly workspaceButtons = new Map<WorkspaceId, HTMLButtonElement>();
  private readonly workspaceLabels = new Map<WorkspaceId, HTMLSpanElement>();
  private readonly consoleBadgeEl: HTMLSpanElement;

  private readonly prefsBtn: HTMLButtonElement;
  private readonly prefsPopoverEl: HTMLDivElement;
  private readonly prefsTitleEl: HTMLDivElement;
  private readonly themeLabelEl: HTMLSpanElement;
  private readonly themeDarkBtn: HTMLButtonElement;
  private readonly themeLightBtn: HTMLButtonElement;
  private readonly langLabelEl: HTMLSpanElement;
  private readonly langZhBtn: HTMLButtonElement;
  private readonly langEnBtn: HTMLButtonElement;
  private readonly capsLinkBtn: HTMLButtonElement;
  private readonly shortcutsLinkBtn: HTMLButtonElement;
  private readonly daemonVersionEl: HTMLSpanElement;
  private readonly runtimeProfileEl: HTMLSpanElement;

  private readonly options: SidebarNavOptions;
  private readonly unsubscribeLocale: () => void;
  private readonly unsubscribeTheme: () => void;
  private readonly onDocumentPointerdown: (event: Event) => void;
  private readonly onWindowKeydown: (event: KeyboardEvent) => void;

  private devices: DeviceSummary[] = [];
  private activeDeviceId: string | null = null;
  private activeWorkspace: WorkspaceId = 'mirror';
  private collapsed = false;
  private prefsOpen = false;
  private daemonVersion = '';
  private daemonOnline = false;
  private runtimeProfileText = '';
  private consoleErrorCount = 0;
  private consoleFaultCount = 0;
  private lastAck: WsStreamControlAckMessage | undefined;

  constructor(options: SidebarNavOptions = {}) {
    this.options = options;

    this.element = document.createElement('aside');
    this.element.className = 'workbench-sidebar';
    this.element.dataset['collapsed'] = 'false';

    // Top macOS app brand header
    const brandHeader = document.createElement('div');
    brandHeader.className = 'sidebar-brand';
    const iconImg = document.createElement('img');
    iconImg.className = 'sidebar-brand-icon';
    iconImg.src = brandIconUrl;
    iconImg.alt = '';
    iconImg.width = 22;
    iconImg.height = 22;
    iconImg.draggable = false;
    iconImg.setAttribute('aria-hidden', 'true');
    const brandName = document.createElement('span');
    brandName.className = 'sidebar-brand-name';
    brandName.textContent = 'UnioDeck';
    brandHeader.append(iconImg, brandName);

    // Scrollable body
    const body = document.createElement('div');
    body.className = 'sidebar-scroll';

    // Section 1: DEVICES
    const devicesSection = document.createElement('div');
    devicesSection.className = 'sidebar-section';
    this.devicesHeadingEl = document.createElement('div');
    this.devicesHeadingEl.className = 'sidebar-section-label';
    this.deviceListEl = document.createElement('div');
    this.deviceListEl.className = 'sidebar-device-list';
    this.deviceListEl.setAttribute('role', 'listbox');
    devicesSection.append(this.devicesHeadingEl, this.deviceListEl);

    // Section 2: WORKSPACE
    const wsSection = document.createElement('div');
    wsSection.className = 'sidebar-section';
    this.workspaceHeadingEl = document.createElement('div');
    this.workspaceHeadingEl.className = 'sidebar-section-label';

    const wsList = document.createElement('nav');
    wsList.className = 'sidebar-nav-list';
    this.consoleBadgeEl = document.createElement('span');
    this.consoleBadgeEl.className = 'sidebar-nav-badge';
    this.consoleBadgeEl.hidden = true;

    for (const item of WORKSPACE_ITEMS) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sidebar-nav-item';
      btn.dataset['workspace'] = item.id;
      btn.setAttribute('aria-current', item.id === this.activeWorkspace ? 'page' : 'false');

      const iconWrap = document.createElement('span');
      iconWrap.className = 'sidebar-nav-icon';
      iconWrap.appendChild(createIcon(item.icon, 18));

      const labelEl = document.createElement('span');
      labelEl.className = 'sidebar-nav-label';

      btn.append(iconWrap, labelEl);
      if (item.id === 'console') {
        btn.appendChild(this.consoleBadgeEl);
      }
      btn.addEventListener('click', () => {
        this.setActiveWorkspace(item.id);
        this.options.onSelectWorkspace?.(item.id);
      });
      this.workspaceButtons.set(item.id, btn);
      this.workspaceLabels.set(item.id, labelEl);
      wsList.appendChild(btn);
    }

    wsSection.append(this.workspaceHeadingEl, wsList);
    body.append(devicesSection, wsSection);

    // Footer: Preferences gear + daemon version + subtle runtime profile badge
    const footer = document.createElement('div');
    footer.className = 'sidebar-footer';

    this.prefsBtn = document.createElement('button');
    this.prefsBtn.type = 'button';
    this.prefsBtn.className = 'sidebar-icon-btn';
    this.prefsBtn.dataset['action'] = 'open-preferences';
    this.prefsBtn.setAttribute('aria-expanded', 'false');
    this.prefsBtn.appendChild(createIcon('settings', 18));
    this.prefsBtn.addEventListener('click', (event: MouseEvent) => {
      event.stopPropagation();
      this.setPreferencesOpen(!this.prefsOpen);
    });

    const footerMeta = document.createElement('div');
    footerMeta.className = 'sidebar-footer-meta';

    this.daemonVersionEl = document.createElement('span');
    this.daemonVersionEl.className = 'sidebar-daemon-ver';

    this.runtimeProfileEl = document.createElement('span');
    this.runtimeProfileEl.className = 'sidebar-runtime-profile';
    this.runtimeProfileEl.setAttribute('role', 'status');
    this.runtimeProfileEl.hidden = true;

    footerMeta.append(this.runtimeProfileEl, this.daemonVersionEl);
    footer.append(this.prefsBtn, footerMeta);

    // Floating Preferences Popover (Theme + Language + Capabilities + Shortcuts)
    this.prefsPopoverEl = document.createElement('div');
    this.prefsPopoverEl.className = 'sidebar-prefs-popover';
    this.prefsPopoverEl.dataset['preferencesPopover'] = 'true';
    this.prefsPopoverEl.setAttribute('role', 'dialog');
    this.prefsPopoverEl.hidden = true;

    this.prefsTitleEl = document.createElement('div');
    this.prefsTitleEl.className = 'popover-section-title';

    const themeRow = document.createElement('div');
    themeRow.className = 'prefs-row';
    this.themeLabelEl = document.createElement('span');
    this.themeLabelEl.className = 'prefs-label';
    const themeSeg = document.createElement('div');
    themeSeg.className = 'apple-segmented apple-segmented-sm';

    this.themeDarkBtn = document.createElement('button');
    this.themeDarkBtn.type = 'button';
    this.themeDarkBtn.className = 'apple-seg-btn';
    this.themeDarkBtn.dataset['themeOption'] = 'dark';
    this.themeDarkBtn.addEventListener('click', () => setTheme('dark'));

    this.themeLightBtn = document.createElement('button');
    this.themeLightBtn.type = 'button';
    this.themeLightBtn.className = 'apple-seg-btn';
    this.themeLightBtn.dataset['themeOption'] = 'light';
    this.themeLightBtn.addEventListener('click', () => setTheme('light'));
    themeSeg.append(this.themeDarkBtn, this.themeLightBtn);
    themeRow.append(this.themeLabelEl, themeSeg);

    const langRow = document.createElement('div');
    langRow.className = 'prefs-row';
    this.langLabelEl = document.createElement('span');
    this.langLabelEl.className = 'prefs-label';
    const langSeg = document.createElement('div');
    langSeg.className = 'apple-segmented apple-segmented-sm';

    this.langZhBtn = document.createElement('button');
    this.langZhBtn.type = 'button';
    this.langZhBtn.className = 'apple-seg-btn';
    this.langZhBtn.dataset['localeOption'] = 'zh-CN';
    this.langZhBtn.addEventListener('click', () => setLocale('zh-CN'));

    this.langEnBtn = document.createElement('button');
    this.langEnBtn.type = 'button';
    this.langEnBtn.className = 'apple-seg-btn';
    this.langEnBtn.dataset['localeOption'] = 'en';
    this.langEnBtn.addEventListener('click', () => setLocale('en'));
    langSeg.append(this.langZhBtn, this.langEnBtn);
    langRow.append(this.langLabelEl, langSeg);

    const prefsDivider = document.createElement('div');
    prefsDivider.className = 'popover-divider';

    this.capsLinkBtn = document.createElement('button');
    this.capsLinkBtn.type = 'button';
    this.capsLinkBtn.className = 'popover-menu-item';
    this.capsLinkBtn.dataset['action'] = 'prefs-capabilities';
    this.capsLinkBtn.addEventListener('click', () => {
      this.setPreferencesOpen(false);
      this.options.onOpenCapabilities?.();
    });

    this.shortcutsLinkBtn = document.createElement('button');
    this.shortcutsLinkBtn.type = 'button';
    this.shortcutsLinkBtn.className = 'popover-menu-item';
    this.shortcutsLinkBtn.dataset['action'] = 'prefs-shortcuts';
    this.shortcutsLinkBtn.addEventListener('click', () => {
      this.setPreferencesOpen(false);
      this.options.onOpenShortcuts?.();
    });

    this.prefsPopoverEl.append(
      this.prefsTitleEl,
      themeRow,
      langRow,
      prefsDivider,
      this.capsLinkBtn,
      this.shortcutsLinkBtn,
    );

    this.element.append(brandHeader, body, footer, this.prefsPopoverEl);

    this.onDocumentPointerdown = (event: Event) => {
      const target = event.target as Node | null;
      if (this.prefsOpen) {
        if (!target || (!this.prefsPopoverEl.contains(target) && !this.prefsBtn.contains(target))) {
          this.setPreferencesOpen(false);
        }
      }
    };
    document.addEventListener('pointerdown', this.onDocumentPointerdown);

    this.onWindowKeydown = (event: KeyboardEvent) => {
      if (this.prefsOpen && event.key === 'Escape') {
        event.preventDefault();
        this.setPreferencesOpen(false);
      }
    };
    window.addEventListener('keydown', this.onWindowKeydown);

    this.applyLocale();
    this.syncThemeSelection();
    this.syncWorkspaceButtons();
    this.renderDevices();

    this.unsubscribeLocale = onLocaleChange(() => {
      this.applyLocale();
      this.renderDevices();
    });
    this.unsubscribeTheme = onThemeChange(() => {
      this.syncThemeSelection();
    });
  }

  get isCollapsed(): boolean {
    return this.collapsed;
  }

  get isPreferencesOpen(): boolean {
    return this.prefsOpen;
  }

  get currentWorkspace(): WorkspaceId {
    return this.activeWorkspace;
  }

  setCollapsed(collapsed: boolean): void {
    this.collapsed = Boolean(collapsed);
    this.element.classList.toggle('is-collapsed', this.collapsed);
    this.element.dataset['collapsed'] = String(this.collapsed);
    if (this.collapsed) {
      this.setPreferencesOpen(false);
    }
  }

  setPreferencesOpen(open: boolean): void {
    this.prefsOpen = Boolean(open);
    this.prefsPopoverEl.hidden = !this.prefsOpen;
    updateIcon(this.prefsBtn, 'settings', 18, this.prefsOpen ? 'duotone' : 'outline');
    this.prefsBtn.classList.toggle('active', this.prefsOpen);
    this.prefsBtn.setAttribute('aria-expanded', String(this.prefsOpen));
  }

  setActiveWorkspace(workspace: WorkspaceId): void {
    this.activeWorkspace = workspace;
    this.syncWorkspaceButtons();
  }

  setDevices(devices: readonly DeviceSummary[], activeDeviceId: string | null): void {
    if (!activeDeviceId || activeDeviceId !== this.activeDeviceId) this.lastAck = undefined;
    this.devices = [...devices];
    this.activeDeviceId = activeDeviceId;
    this.renderDevices();
  }

  applyStreamControlAck(ack?: WsStreamControlAckMessage): void {
    this.lastAck = ack;
    this.renderDevices();
  }

  setDaemonInfo(online: boolean, version?: string): void {
    this.daemonOnline = online;
    this.daemonVersion = version?.trim() ?? '';
    this.renderDaemonMeta();
  }

  setRuntimeProfile(text: string | null): void {
    this.runtimeProfileText = text?.trim() ?? '';
    this.runtimeProfileEl.textContent = this.runtimeProfileText;
    this.runtimeProfileEl.hidden = this.runtimeProfileText.length === 0;
  }

  setConsoleBadgeCount(errorCount: number, faultCount?: number): void {
    this.consoleErrorCount = Math.max(0, Math.trunc(errorCount));
    if (faultCount !== undefined) {
      this.consoleFaultCount = Math.max(0, Math.trunc(faultCount));
    }
    this.syncConsoleBadge();
  }

  setConsoleFaultCount(faultCount: number): void {
    this.consoleFaultCount = Math.max(0, Math.trunc(faultCount));
    this.syncConsoleBadge();
  }

  private syncConsoleBadge(): void {
    const total = this.consoleErrorCount + this.consoleFaultCount;
    this.consoleBadgeEl.hidden = total === 0;
    const count = (n: number) => n > 99 ? '99+' : String(n);
    this.consoleBadgeEl.textContent = [count(this.consoleErrorCount), count(this.consoleFaultCount)].join(' / ');
    this.consoleBadgeEl.dataset['liveErrors'] = String(this.consoleErrorCount);
    this.consoleBadgeEl.dataset['faultCount'] = String(this.consoleFaultCount);

    let tip = '';
    if (this.consoleErrorCount > 0 && this.consoleFaultCount > 0) {
      tip = t('nav.consoleBadgeTip', {
        errors: this.consoleErrorCount,
        faults: this.consoleFaultCount,
      });
    } else if (this.consoleErrorCount > 0) {
      tip = t('nav.consoleBadgeErrorsOnly', { errors: this.consoleErrorCount });
    } else if (this.consoleFaultCount > 0) {
      tip = t('nav.consoleBadgeFaultsOnly', { faults: this.consoleFaultCount });
    }
    this.consoleBadgeEl.title = tip;
    this.consoleBadgeEl.setAttribute('aria-label', tip);
    const consoleBtn = this.workspaceButtons.get('console');
    if (consoleBtn) {
      const baseTitle = `${t('nav.console')} (Cmd+2)`;
      consoleBtn.title = tip ? `${baseTitle} - ${tip}` : baseTitle;
    }
  }

  dispose(): void {
    this.unsubscribeLocale();
    this.unsubscribeTheme();
    document.removeEventListener('pointerdown', this.onDocumentPointerdown);
    window.removeEventListener('keydown', this.onWindowKeydown);
  }

  private applyLocale(): void {
    this.devicesHeadingEl.textContent = t('nav.devicesSection');
    this.workspaceHeadingEl.textContent = t('nav.workspaceSection');
    for (const item of WORKSPACE_ITEMS) {
      const labelEl = this.workspaceLabels.get(item.id);
      if (labelEl) {
        labelEl.textContent = t(item.labelKey);
      }
      const btn = this.workspaceButtons.get(item.id);
      if (btn) {
        btn.title = `${t(item.labelKey)} (Cmd+${item.shortcut})`;
      }
    }
    this.prefsBtn.title = `${t('nav.preferences')} (Cmd+,)`;
    this.prefsBtn.setAttribute('aria-label', t('nav.preferences'));
    this.prefsTitleEl.textContent = t('nav.preferences');
    this.themeLabelEl.textContent = t('nav.appearance');
    this.themeDarkBtn.textContent = t('nav.themeDark');
    this.themeLightBtn.textContent = t('nav.themeLight');
    this.langLabelEl.textContent = t('nav.language');
    this.langZhBtn.textContent = t('nav.langZh');
    this.langEnBtn.textContent = t('nav.langEn');

    const loc = getLocale();
    this.langZhBtn.classList.toggle('active', loc === 'zh-CN');
    this.langEnBtn.classList.toggle('active', loc === 'en');
    this.langEnBtn.dataset['currentLocale'] = loc;

    this.capsLinkBtn.replaceChildren(
      createIcon('sliders', 14),
      document.createTextNode(t('deviceBar.capabilities')),
    );
    this.shortcutsLinkBtn.replaceChildren(
      createIcon('keyboard', 14),
      document.createTextNode(t('stage.shortcutsBtn')),
    );
    this.renderDaemonMeta();
    this.syncConsoleBadge();
  }

  private syncThemeSelection(): void {
    const theme = getTheme();
    this.themeDarkBtn.classList.toggle('active', theme === 'dark');
    this.themeLightBtn.classList.toggle('active', theme === 'light');
    this.themeLightBtn.dataset['currentTheme'] = theme;
  }

  private syncWorkspaceButtons(): void {
    for (const { id, icon } of WORKSPACE_ITEMS) {
      const btn = this.workspaceButtons.get(id)!;
      const variant = id === 'forensics' ? 'duotone' : 'filled';
      updateIcon(btn.querySelector('.sidebar-nav-icon')!, icon, 18, id === this.activeWorkspace ? variant : 'outline');
      const active = id === this.activeWorkspace;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-current', active ? 'page' : 'false');
    }
  }

  private renderDaemonMeta(): void {
    if (!this.daemonOnline) {
      this.daemonVersionEl.textContent = t('deviceBar.daemonOffline');
      this.daemonVersionEl.dataset['online'] = 'false';
      return;
    }
    this.daemonVersionEl.dataset['online'] = 'true';
    this.daemonVersionEl.textContent = this.daemonVersion
      ? `v${this.daemonVersion}`
      : t('deviceBar.daemonOnline');
  }

  private renderDevices(): void {
    this.deviceListEl.replaceChildren();
    if (this.devices.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'sidebar-device-empty';
      empty.textContent = t('deviceBar.noDevices');
      this.deviceListEl.appendChild(empty);
      return;
    }

    for (const dev of this.devices) {
      const active = dev.device_id === this.activeDeviceId;
      const row = document.createElement('button');
      row.type = 'button';
      row.className = `sidebar-device-row${active ? ' active' : ''}`;
      row.dataset['deviceId'] = dev.device_id;
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', String(active));

      const iconWrap = document.createElement('span');
      iconWrap.className = 'sidebar-device-icon';
      iconWrap.appendChild(createIcon('smartphone', 16));

      const info = document.createElement('div');
      info.className = 'sidebar-device-info';

      const nameEl = document.createElement('div');
      nameEl.className = 'sidebar-device-name';
      nameEl.title = nameEl.textContent = dev.alias || dev.device_id;

      const subEl = document.createElement('div');
      subEl.className = 'sidebar-device-sub';
      subEl.textContent = formatDeviceSubtitle(dev, active ? this.lastAck : undefined);

      info.append(nameEl, subEl);

      const dot = document.createElement('span');
      dot.className = `sidebar-status-dot tone-${resolveSubstateTone(dev.substate)}`;
      dot.dataset['substate'] = dev.substate;
      dot.setAttribute('aria-hidden', 'true');

      row.append(iconWrap, info, dot);
      row.addEventListener('click', () => {
        if (dev.device_id !== this.activeDeviceId) {
          this.activeDeviceId = dev.device_id;
          this.renderDevices();
          this.options.onSelectDevice?.(dev.device_id);
        }
      });

      this.deviceListEl.appendChild(row);
    }
  }
}
