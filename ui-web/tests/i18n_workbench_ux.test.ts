import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CapabilityManifest, DeviceSummary, TelemetrySnapshot } from '../src/api/client';
import { DeviceBar, resolveTierBadgeLabel } from '../src/components/DeviceBar';
import { DualScreenStage, resolveTransportLinkLabel } from '../src/components/DualScreenStage';
import { InputBarUtf8 } from '../src/components/InputBarUtf8';
import { LogConsole } from '../src/components/LogConsole';
import { TakeoverBanner } from '../src/components/TakeoverBanner';
import { TelemetryPanel } from '../src/components/TelemetryPanel';
import {
  formatLocalDateTime,
  formatLocalTime,
  getLocale,
  LOCALE_STORAGE_KEY,
  setLocale,
} from '../src/i18n';
import { UnioDeckApp } from '../src/main';
import { getTheme, initTheme, setTheme, THEME_STORAGE_KEY } from '../src/theme';
import { formatPrivacyTimestamp, VideoSurface } from '../src/video/VideoSurface';

const BASE_PORTABLE_CAPS: CapabilityManifest = {
  tier: 'TIER_PORTABLE_2A',
  display_primary: true,
  display_secondary: false,
  max_fps: 60,
  primary_width: 1440,
  primary_height: 3200,
  secondary_width: 0,
  secondary_height: 0,
  audio_loopback: false,
  input_uinput: true,
  utf8_ime: false,
  clipboard_bidi: false,
  atomic_privacy_blank: true,
  kmsg_pstore: false,
  details: [],
};

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? (store.get(key) ?? null) : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

describe('i18n (zh-CN default + live toggle), theme switch, transport link priority, and layout UX', () => {
  let memoryStorage: Storage;

  beforeEach(() => {
    memoryStorage = createMemoryStorage();
    Object.defineProperty(window, 'localStorage', {
      value: memoryStorage,
      configurable: true,
      writable: true,
    });
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      fillStyle: '',
      strokeStyle: '',
      lineWidth: 1,
      fillRect: vi.fn(),
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
      drawImage: vi.fn(),
    } as unknown as CanvasRenderingContext2D);
    setLocale('zh-CN');
    setTheme('dark');
    initTheme();
  });

  afterEach(() => {
    setLocale('zh-CN');
    setTheme('dark');
    document.body.replaceChildren();
  });

  it('renders Simplified Chinese by default and reactively switches all components between en and zh-CN', () => {
    expect(getLocale()).toBe('zh-CN');
    expect(document.documentElement.lang).toBe('zh-CN');
    expect(document.title).toBe('UnioDeck 设备工作台');

    const deviceBar = new DeviceBar();
    const banner = new TakeoverBanner();
    const stage = new DualScreenStage();
    const telemetry = new TelemetryPanel();
    const logs = new LogConsole();
    const inputBar = new InputBarUtf8();

    const sampleDevice: DeviceSummary = {
      device_id: 'dev-usb-01',
      alias: 'Harmony Phone',
      adapter: 'portable',
      substate: 'HMOS_ONLINE',
      transport: {
        usb_connected: true,
        wifi_connected: true,
        active_link: 'usb_uds',
      },
      capabilities: BASE_PORTABLE_CAPS,
      lease_state: 'STANDALONE_IDLE',
    };

    deviceBar.setDevices([sampleDevice]);
    stage.setCapabilities(sampleDevice.capabilities);
    stage.setTransportState(sampleDevice.transport, sampleDevice.capabilities?.tier);
    inputBar.setCapabilities(sampleDevice.capabilities);

    // Verify default zh-CN labels across workbench components.
    expect(deviceBar.element.textContent).toContain('在线');
    expect(deviceBar.element.textContent).toContain('USB 高速代理');
    expect(deviceBar.element.textContent).toContain('Wi-Fi 待命');
    expect(deviceBar.element.textContent).toContain('原生代理');
    expect(deviceBar.element.textContent).toContain('设备能力');
    expect(deviceBar.element.textContent).toContain('单张截屏');
    expect(deviceBar.element.textContent).toContain('60 秒取证');
    expect(deviceBar.element.textContent).toContain('刷新');

    expect(banner.element.textContent).toContain('自由操控');
    expect(stage.element.textContent).toContain('实时画面');
    expect(stage.element.textContent).toContain('USB 高速代理');
    expect(stage.element.textContent).toContain('展开副屏');
    expect(stage.element.textContent).toContain('刷新关键帧');
    expect(stage.element.textContent).toContain('终止触控');

    expect(telemetry.element.textContent).toContain('设备遥测');
    expect(telemetry.element.textContent).toContain('电池电量');
    expect(telemetry.element.textContent).toContain('USB 供电');
    expect(telemetry.element.textContent).toContain('机身温度');
    expect(telemetry.element.textContent).toContain('实时帧率');
    expect(telemetry.element.textContent).toContain('屏幕与背光');
    expect(telemetry.element.textContent).toContain('丢帧统计');

    expect(logs.element.textContent).toContain('跟随最新');
    expect(logs.element.textContent).toContain('清空');

    // Click top-bar "中文 / EN" toggle -> instant reactive switch to English.
    const localeBtn = deviceBar.element.querySelector('[data-locale-toggle="true"]') as HTMLButtonElement;
    expect(localeBtn).not.toBeNull();
    expect(localeBtn.textContent).toBe('中文 / EN');
    localeBtn.click();

    expect(getLocale()).toBe('en');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('en');
    expect(document.documentElement.lang).toBe('en');
    expect(document.title).toBe('UnioDeck Device Workbench');

    expect(deviceBar.element.textContent).toContain('Online');
    expect(deviceBar.element.textContent).toContain('USB UDS');
    expect(deviceBar.element.textContent).toContain('Wi-Fi Standby');
    expect(deviceBar.element.textContent).toContain('Native Agent');
    expect(deviceBar.element.textContent).toContain('Capabilities');
    expect(banner.element.textContent).toContain('Direct Control');
    expect(stage.element.textContent).toContain('Live View');
    expect(stage.element.textContent).toContain('USB UDS');
    expect(stage.element.textContent).toContain('Show Secondary');
    expect(telemetry.element.textContent).toContain('Device Telemetry');
    expect(logs.element.textContent).toContain('Follow Tail');

    // Click again -> seamlessly restores zh-CN.
    localeBtn.click();
    expect(getLocale()).toBe('zh-CN');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('zh-CN');
    expect(stage.element.textContent).toContain('USB 高速代理');
    expect(telemetry.element.textContent).toContain('设备遥测');

    // Theme toggle persists to localStorage and updates documentElement.dataset.theme.
    const themeBtn = deviceBar.element.querySelector('[data-theme-toggle="true"]') as HTMLButtonElement;
    expect(getTheme()).toBe('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');
    themeBtn.click();
    expect(getTheme()).toBe('light');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
    expect(document.documentElement.dataset['theme']).toBe('light');
    themeBtn.click();
    expect(getTheme()).toBe('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');

    deviceBar.dispose();
    banner.dispose();
    stage.dispose();
    telemetry.dispose();
    logs.dispose();
    inputBar.dispose();
  });

  it('never downgrades agent_usb or usb_uds to Portable 2A even when tier is TIER_PORTABLE_2A', () => {
    // 1) transport.active_link = usb_uds with TIER_PORTABLE_2A -> MUST be USB high-speed agent.
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'zh-CN',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB 高速代理' });

    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'en',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB UDS' });

    // 2) stream_control_ack transport = agent_usb with TIER_PORTABLE_2A -> MUST be USB high-speed agent.
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
        tier: 'TIER_PORTABLE_2A',
        ack: { type: 'stream_control_ack', transport: 'agent_usb', active_link: 'usb_uds' },
        locale: 'zh-CN',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB 高速代理' });

    // 3) Stale portable_2a ack combined with fresh usb_uds transport MUST still prefer usb_uds.
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        tier: 'TIER_PORTABLE_2A',
        ack: { type: 'stream_control_ack', transport: 'portable_2a' },
        locale: 'en',
      }),
    ).toEqual({ kind: 'usb', tone: 'usb', label: 'USB UDS' });

    // 4) Full priority order: dev_tap > wifi_noise_ik > agent_usb/usb_uds > portable_2a > generic usb by tier.
    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: true, active_link: 'usb_uds' },
        ack: { type: 'stream_control_ack', transport: 'dev_tap' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'zh-CN',
      }),
    ).toEqual({ kind: 'devtap', tone: 'devtap', label: 'DevTap 直通' });

    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: false, wifi_connected: true, active_link: 'wifi_noise_ik' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'zh-CN',
      }),
    ).toEqual({ kind: 'wifi', tone: 'wifi', label: 'Wi-Fi 加密' });

    expect(
      resolveTransportLinkLabel({
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
        tier: 'TIER_PORTABLE_2A',
        locale: 'zh-CN',
      }),
    ).toEqual({ kind: 'portable', tone: 'portable', label: '兼容 2A' });

    // 5) DeviceBar tier pill shows "原生代理" / "Native Agent" when usb_uds/wifi_noise_ik is active,
    //    and hides the Wi-Fi pill completely when wifi_connected === false.
    expect(
      resolveTierBadgeLabel(
        'TIER_PORTABLE_2A',
        { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        'zh-CN',
      ),
    ).toBe('原生代理');
    expect(
      resolveTierBadgeLabel(
        'TIER_PORTABLE_2A',
        { usb_connected: false, wifi_connected: true, active_link: 'wifi_noise_ik' },
        'en',
      ),
    ).toBe('Native Agent');

    const bar = new DeviceBar();
    bar.setDevices([
      {
        device_id: 'dev-no-wifi',
        alias: 'USB Only',
        adapter: 'portable',
        substate: 'HMOS_ONLINE',
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        capabilities: BASE_PORTABLE_CAPS,
        lease_state: 'STANDALONE_IDLE',
      },
    ]);
    const pills = Array.from(bar.element.querySelectorAll('.channel-pill')) as HTMLSpanElement[];
    const wifiPill = pills[1]!;
    expect(wifiPill.hidden).toBe(true);
    expect(bar.element.textContent).not.toContain('WI-FI OFF');
    expect(bar.element.textContent).toContain('原生代理');
    bar.dispose();
  });

  it('keeps secondary screen hidden by default and collapses InputBarUtf8 when 2B bridge is absent', () => {
    const stage = new DualScreenStage();
    const secondaryPane = stage.element.querySelector('.screen-pane-secondary') as HTMLDivElement;
    const phoneBezel = stage.element.querySelector('.phone-bezel') as HTMLDivElement;
    expect(stage.isSecondaryVisible).toBe(false);
    expect(secondaryPane.hidden).toBe(true);
    expect(phoneBezel).not.toBeNull();

    const inputBar = new InputBarUtf8();
    const compactEl = inputBar.element.querySelector('.utf8-compact-bar') as HTMLDivElement;
    const fullEl = inputBar.element.querySelector('.utf8-full-wrap') as HTMLDivElement;

    // When utf8_ime === false && clipboard_bidi === false -> compact collapsed bar.
    inputBar.setCapabilities(BASE_PORTABLE_CAPS);
    expect(inputBar.isCollapsed).toBe(true);
    expect(inputBar.element.dataset['collapsed']).toBe('true');
    expect(inputBar.element.classList.contains('is-collapsed')).toBe(true);
    expect(compactEl.hidden).toBe(false);
    expect(fullEl.hidden).toBe(true);
    expect(compactEl.textContent).toContain(
      '基础键鼠与触控已就绪（安装可选 2B 辅助桥接后可解锁中文直输与剪贴板同步）',
    );

    // When 2B capabilities become available -> automatically expands to full bar.
    inputBar.setCapabilities({
      ...BASE_PORTABLE_CAPS,
      tier: 'TIER_PORTABLE_2B',
      utf8_ime: true,
      clipboard_bidi: true,
    });
    expect(inputBar.isCollapsed).toBe(false);
    expect(inputBar.element.dataset['collapsed']).toBe('false');
    expect(compactEl.hidden).toBe(true);
    expect(fullEl.hidden).toBe(false);

    stage.dispose();
    inputBar.dispose();
  });

  it('formats all timestamps in local timezone without UTC and shows localized privacy guidance', () => {
    const sampleMs = new Date(2026, 11, 10, 14, 33, 2, 456).getTime();
    expect(formatLocalTime(sampleMs)).toBe('14:33:02');
    expect(formatLocalTime(sampleMs, true)).toBe('14:33:02.456');
    expect(formatLocalDateTime(sampleMs)).toBe('2026-12-10 14:33:02');

    const privacyTs = formatPrivacyTimestamp(sampleMs, 2_500_000n);
    expect(privacyTs).toBe('2026-12-10 14:33:02 | PTS 2.500s');
    expect(privacyTs).not.toContain('UTC');

    const logs = new LogConsole();
    logs.append({
      source_id: 1,
      source: 'HILOG',
      level_id: 2,
      level: 'INFO',
      wall_ts_ms: sampleMs,
      pts_us: 0n,
      line: 'local time check',
    });
    const tsCell = logs.element.querySelector('.log-col-ts') as HTMLSpanElement;
    expect(tsCell.textContent).toBe('14:33:02.456');
    expect(tsCell.textContent).not.toContain('UTC');

    const surface = new VideoSurface({ displayId: 0 });
    surface.setPrivacyState({
      blanked: true,
      lockscreen_active: true,
      updated_at_ms: sampleMs,
    });
    expect(surface.curtainElement.hidden).toBe(false);
    expect(surface.curtainElement.textContent).toContain('隐私保护已启用');
    expect(surface.curtainElement.textContent).toContain(
      '设备处于锁屏状态，解锁手机后自动显示实时画面',
    );
    expect(surface.curtainElement.textContent).toContain('2026-12-10 14:33:02');
    expect(surface.curtainElement.textContent).not.toContain('UTC');

    logs.dispose();
    surface.dispose();
  });

  it('stops before listing devices when bootstrap lacks a session', async () => {
    const original = globalThis.fetch;
    window.__UNIODECK_BOOTSTRAP__ = { baseUrl: 'http://127.0.0.1:47291', token: 'a'.repeat(64), role: 'control' };
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ ok: true, profile: 'offline-simulation-v2' })));
    const app = new UnioDeckApp(document.createElement('div'));
    try {
      await app.start();
      expect(globalThis.fetch).toHaveBeenCalledTimes(1);
      expect(vi.mocked(globalThis.fetch).mock.calls[0]?.[0]?.toString()).toContain('/health');
    } finally {
      app.dispose();
      globalThis.fetch = original;
      delete window.__UNIODECK_BOOTSTRAP__;
    }
  });

  it('syncs DeviceBar, DualScreenStage, InputBarUtf8, and TelemetryPanel immediately on WS device_status', async () => {
    class MockWs extends EventTarget {
      static readonly OPEN = 1;
      static readonly CLOSED = 3;
      static latest: MockWs | null = null;
      readonly url: string;
      binaryType: BinaryType = 'arraybuffer';
      readyState = 0;
      sent: Array<string | Uint8Array | ArrayBuffer> = [];

      constructor(url: string) {
        super();
        this.url = url;
        MockWs.latest = this;
      }
      send(data: string | Uint8Array | ArrayBuffer): void {
        this.sent.push(data);
      }
      close(): void {
        this.readyState = MockWs.CLOSED;
      }
      triggerOpen(): void {
        this.readyState = MockWs.OPEN;
        this.dispatchEvent(new Event('open'));
      }
      triggerJson(payload: unknown): void {
        this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
      }
    }

    const origFetch = globalThis.fetch;
    const origWs = globalThis.WebSocket;
    const initialDevice: DeviceSummary = {
      device_id: 'dev-live-01',
      alias: 'Primary Phone',
      adapter: 'portable',
      substate: 'HMOS_ONLINE',
      transport: { usb_connected: true, wifi_connected: false, active_link: 'usb' },
      capabilities: { ...BASE_PORTABLE_CAPS, utf8_ime: true, clipboard_bidi: true },
      lease_state: 'STANDALONE_IDLE',
    };

    try {
      window.__UNIODECK_BOOTSTRAP__ = {
        baseUrl: 'http://127.0.0.1:47291',
        token: 'a'.repeat(64),
        callerSessionId: 'test:ui',
        role: 'control',
      };
      globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
      globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/health')) {
          return new Response(JSON.stringify({ ok: true, version: '0.2.0', profile: 'offline-simulation-v2' }), { status: 200 });
        }
        if (url.endsWith('/api/v1/devices')) {
          return new Response(JSON.stringify({ devices: [initialDevice] }), { status: 200 });
        }
        if (url.includes('/status')) {
          return new Response(JSON.stringify({ device: initialDevice, device_id: initialDevice.device_id, simulated: true, live_read: false }), { status: 200 });
        }
        if (url.includes('/takeover')) {
          return new Response(JSON.stringify({ gate_state: 'STANDALONE_IDLE', device_id: initialDevice.device_id, external_lease: { state: 'unlocked', device_serial: null, holder_id: null, observed_at_ms: 0, reason: null, source_path: null }, live_read: false }), { status: 200 });
        }
        if (url.includes('/logs')) {
          return new Response(JSON.stringify({ count: 0, entries: [] }), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }) as unknown as typeof fetch;

      const root = document.createElement('div');
      document.body.appendChild(root);
      const app = new UnioDeckApp(root);
      await app.start();

      // Verify Chinese 2.0 sidebar workspace labels & Lab sub-tabs on initial mount.
      const wsTexts = Array.from(root.querySelectorAll('[data-workspace] .sidebar-nav-label')).map(
        (el) => el.textContent,
      );
      expect(wsTexts).toEqual(['实时镜像', '日志与崩溃', '取证归档', '基线与回归']);
      const labTabTexts = Array.from(root.querySelectorAll('.tab-btn')).map((el) => el.textContent);
      expect(labTabTexts).toEqual(['基线对比', '回归测试']);

      const ws = MockWs.latest;
      expect(ws).not.toBeNull();
      ws!.triggerOpen();
      ws!.triggerJson({
        type: 'auth_ok',
        negotiated_video: 'mjpeg-delta',
        gate_state: 'STANDALONE_IDLE',
        stream_source: 'portable_2a',
      });

      const upgradedDevice: DeviceSummary = {
        ...initialDevice,
        transport: { usb_connected: true, wifi_connected: false, active_link: 'usb_uds' },
        capabilities: BASE_PORTABLE_CAPS,
      };
      const liveTelemetry: Omit<TelemetrySnapshot, 'pts_us'> & { pts_us: number } = {
        battery_mv: 4180,
        current_ua: -320000,
        temp_decidegc: 352,
        soc_pct: 88,
        dpms_flags: 1,
        primary_dpms_on: true,
        secondary_dpms_on: false,
        brightness_primary: 2048,
        fps_x10_primary: 600,
        fps_x10_secondary: 0,
        pd_mv: 9000,
        pd_ma: 2000,
        dropped_frames_total: 0,
        pts_us: 1000,
      };

      ws!.triggerJson({
        type: 'device_status',
        device: upgradedDevice,
        telemetry: liveTelemetry,
      });

      expect(root.querySelector('.transport-link-badge')?.textContent).toBe('USB 高速代理');
      expect(root.querySelector('.tier-pill')?.textContent).toBe('原生代理');
      expect((root.querySelector('.input-bar-utf8') as HTMLElement)?.dataset['collapsed']).toBe('true');
      expect(root.querySelector('.telemetry-panel')?.textContent).toContain('88%');
      expect(root.querySelector('.telemetry-panel')?.textContent).toContain('60.0 fps');

      // Toggling locale updates sidebar workspaces & Lab sub-tabs too.
      (root.querySelector('[data-locale-toggle="true"]') as HTMLButtonElement).click();
      const enWsTexts = Array.from(root.querySelectorAll('[data-workspace] .sidebar-nav-label')).map(
        (el) => el.textContent,
      );
      expect(enWsTexts).toEqual(['Live Mirror', 'Console & Faults', 'Forensics', 'Lab & Diff']);
      const enLabTexts = Array.from(root.querySelectorAll('.tab-btn')).map((el) => el.textContent);
      expect(enLabTexts).toEqual(['Baseline Diff', 'Regression']);

      app.dispose();
    } finally {
      delete window.__UNIODECK_BOOTSTRAP__;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = origWs;
    }
  });
});
