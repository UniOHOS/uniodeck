import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { UnioDeckClient, type DeviceSummary } from '../src/api/client';
import { isInputAllowedForGate, TakeoverBanner } from '../src/components/TakeoverBanner';
import { DualScreenStage } from '../src/components/DualScreenStage';
import { setLocale } from '../src/i18n';
import { UnioDeckApp } from '../src/main';

class MockWebSocket extends EventTarget {
  readonly sentFrames: string[] = [];
  closed = false;

  constructor(readonly url: string) {
    super();
  }

  send(data: string | ArrayBuffer): void {
    if (typeof data === 'string') {
      this.sentFrames.push(data);
    }
  }

  close(): void {
    this.closed = true;
    this.dispatchEvent(new CloseEvent('close', { code: 1000 }));
  }

  pushJson(obj: unknown): void {
    this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(obj) }));
  }
}

describe('dual-mode live-dev-v2 and external held_by_other spectator policy', () => {
  const originalFetch = globalThis.fetch;
  const originalWs = globalThis.WebSocket;
  const originalResizeObserver = globalThis.ResizeObserver;

  beforeEach(() => {
    setLocale('zh-CN');
    document.body.replaceChildren();
    globalThis.ResizeObserver = class {
      observe() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWs;
    globalThis.ResizeObserver = originalResizeObserver;
    delete window.__UNIODECK_BOOTSTRAP__;
    document.body.replaceChildren();
  });

  it('enforces read-only spectator mode when external lease is held_by_other until HUMAN_OWNED', async () => {
    expect(isInputAllowedForGate('STANDALONE_IDLE', 'control', 'held_by_other')).toBe(false);
    expect(isInputAllowedForGate('AI_ACTIVE', 'control', 'held_by_other')).toBe(false);
    expect(isInputAllowedForGate('HUMAN_OWNED', 'control', 'held_by_other')).toBe(true);
    expect(isInputAllowedForGate('STANDALONE_IDLE', 'control', 'unlocked')).toBe(true);

    const onTakeover = vi.fn().mockResolvedValue(undefined);
    const stage = new DualScreenStage();
    const banner = new TakeoverBanner({
      initialRole: 'control',
      onTakeover,
      onInputPolicyChange: (allowed, reason) => {
        stage.setInteractive(allowed, reason);
      },
    });
    document.body.replaceChildren(banner.element, stage.element);

    banner.setStatus({
      gate_state: 'STANDALONE_IDLE',
      external_lease: {
        state: 'held_by_other',
        holder_id: 'kettu:other-holder-uuid',
      },
    });
    expect(banner.inputAllowed).toBe(false);
    expect(stage.isInteractive).toBe(false);
    expect(banner.element.textContent).toContain('kettu:other-holder-uuid');

    const takeoverBtn = banner.element.querySelector('button.btn-warning') as HTMLButtonElement;
    expect(takeoverBtn.hidden).toBe(false);
    expect(takeoverBtn.disabled).toBe(false);
    takeoverBtn.click();
    await Promise.resolve();
    expect(onTakeover).toHaveBeenCalledTimes(1);

    banner.setStatus({
      gate_state: 'HUMAN_OWNED',
      external_lease: {
        state: 'held_by_other',
        holder_id: 'kettu:other-holder-uuid',
      },
    });
    expect(banner.inputAllowed).toBe(true);
    expect(stage.isInteractive).toBe(true);
  });

  it('keeps offline-simulation-v2 rejection of live_read=true and simulated=false', async () => {
    const token = 'a'.repeat(64);
    const client = new UnioDeckClient({
      baseUrl: 'http://127.0.0.1:47291',
      token,
      callerSessionId: 'desktop:human-1',
      fetchImpl: (async (url: string | URL) => {
        const u = String(url);
        if (u.endsWith('/health')) {
          return Response.json({ ok: true, profile: 'offline-simulation-v2', version: '0.1.0' });
        }
        return Response.json({
          device_id: 'dev-1',
          live_read: true,
          simulated: false,
          device: {
            device_id: 'dev-1',
            alias: 'Dev 1',
            adapter: 'generic-ohos',
            substate: 'HMOS_ONLINE',
            transport: 'usb',
            lease_state: 'STANDALONE_IDLE',
            simulated: false,
          },
        });
      }) as typeof fetch,
    });
    await client.getHealth();
    expect(client.isLiveDev).toBe(false);
    await expect(client.getDeviceStatus('dev-1')).rejects.toThrow();
  });

  it('revalidates the original selection after transient disconnects and stops on invalid health', async () => {
    const sockets: MockWebSocket[] = [];
    globalThis.WebSocket = class extends MockWebSocket {
      constructor(url: string) { super(url); sockets.push(this); }
    } as unknown as typeof WebSocket;
    window.__UNIODECK_BOOTSTRAP__ = {
      baseUrl: 'http://127.0.0.1:47333', token: crypto.randomUUID(),
      callerSessionId: 'fixture:reconnect', role: 'control',
    };
    const device = (device_id: string) => ({ device_id, alias: device_id, simulated: true,
      transport: 'usb', adapter: 'portable', substate: 'HMOS_ONLINE', lease_state: 'STANDALONE_IDLE' });
    let ids = ['A', 'B'];
    let mode = 'online';
    let release!: () => void;
    const pendingHistory = new Promise<void>(resolve => { release = resolve; });
    globalThis.fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/health')) {
        if (mode === 'offline') throw new TypeError('offline');
        return Response.json({ ok: mode !== 'invalid', profile: 'live-dev-v2' });
      }
      if (url.endsWith('/devices')) return Response.json({ devices: ids.map(device) });
      const id = url.includes('/A/') ? 'A' : 'B';
      if (url.endsWith('/status')) return Response.json({device_id:id,device:device(id),live_read:false,simulated:true});
      if (url.endsWith('/takeover')) return Response.json({ device_id:id,live_read:false,
        gate_state:'STANDALONE_IDLE',external_lease:{state:'unlocked'} });
      if (url.includes('/logs')) await pendingHistory;
      return Response.json({device_id:id,entries:[],count:0});
    };
    const root = document.createElement('div');
    document.body.appendChild(root);
    const app = new UnioDeckApp(root);
    try {
      await app.start();
      expect(sockets).toHaveLength(1);
      release();
      sockets[0]!.pushJson({type:'auth_ok',gate_state:'STANDALONE_IDLE'});
      sockets[0]!.close();
      const refresh = root.querySelector<HTMLButtonElement>('[data-action=refresh]')!;
      mode = 'offline';
      refresh.click();
      await new Promise(resolve => setTimeout(resolve, 10));
      expect(root.childElementCount).toBe(1);
      mode = 'online';
      ids = ['B'];
      refresh.click();
      await new Promise(resolve => setTimeout(resolve, 10));
      expect(sockets).toHaveLength(1);
      ids = ['B','A'];
      refresh.click();
      await vi.waitFor(() => expect(sockets).toHaveLength(2));
      expect(sockets[1]!.url).toMatch(/\/A$/);
      mode = 'invalid';
      refresh.click();
      await vi.waitFor(() => expect(root.childElementCount).toBe(0));
      expect(sockets[1]!.closed).toBe(true);
    } finally { release(); app.dispose(); }
  });

  it('supports live-dev-v2 multi-device switching, live_read=true, and zero-device standby in UnioDeckApp', async () => {
    const token = 'b'.repeat(64);
    const sockets: MockWebSocket[] = [];
    globalThis.WebSocket = class extends MockWebSocket {
      constructor(url: string) {
        super(url);
        sockets.push(this);
      }
    } as unknown as typeof WebSocket;

    window.__UNIODECK_BOOTSTRAP__ = {
      baseUrl: 'http://127.0.0.1:47333',
      token,
      callerSessionId: 'desktop:human-99',
      role: 'control',
      daemonVersion: '0.1.0',
      daemonPid: 99,
    };

    const devA: DeviceSummary = {
      device_id: 'ohos-live-a',
      alias: 'Device A',
      adapter: 'generic-ohos',
      substate: 'HMOS_ONLINE',
      transport: 'usb',
      lease_state: 'STANDALONE_IDLE',
      simulated: false,
    };
    const devB: DeviceSummary = {
      device_id: 'ohos-live-b',
      alias: 'Device B',
      adapter: 'generic-ohos',
      substate: 'HMOS_ONLINE',
      transport: 'usb',
      lease_state: 'STANDALONE_IDLE',
      simulated: false,
    };

    let currentDevices: DeviceSummary[] = [devA, devB];
    let gateMap: Record<string, 'STANDALONE_IDLE' | 'HUMAN_OWNED'> = {
      'ohos-live-a': 'STANDALONE_IDLE',
      'ohos-live-b': 'STANDALONE_IDLE',
    };

    globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/health')) {
        return Response.json({
          ok: true,
          profile: 'live-dev-v2',
          mode: 'live-dev',
          version: '0.1.0',
        });
      }
      if (url.endsWith('/api/v1/devices')) {
        return Response.json({ devices: currentDevices, live_read: true });
      }
      const id = url.includes('ohos-live-b') ? 'ohos-live-b' : 'ohos-live-a';
      const summary = id === 'ohos-live-b' ? devB : devA;
      if (url.endsWith('/status')) {
        return Response.json({
          device_id: id,
          live_read: true,
          simulated: false,
          device: { ...summary, lease_state: gateMap[id] },
        });
      }
      if (url.endsWith('/takeover') && init?.method === 'POST') {
        gateMap[id] = 'HUMAN_OWNED';
        return Response.json({
          device_id: id,
          live_read: true,
          gate_state: 'HUMAN_OWNED',
          external_lease: { state: 'held_by_other', holder_id: 'kettu:ai-1' },
        });
      }
      if (url.endsWith('/takeover')) {
        return Response.json({
          device_id: id,
          live_read: true,
          gate_state: gateMap[id],
          external_lease: { state: 'held_by_other', holder_id: 'kettu:ai-1' },
        });
      }
      if (url.includes('/logs')) {
        return Response.json({ count: 0, entries: [] });
      }
      return Response.json({ ok: true });
    }) as typeof fetch;

    const root = document.createElement('div');
    document.body.appendChild(root);
    const app = new UnioDeckApp(root);
    await app.start();

    expect(root.querySelector('.device-select')).not.toBeNull();
    expect(document.body.textContent).toContain('实机开发');
    expect(sockets.length).toBe(1);
    expect(sockets[0]?.url).toContain('ohos-live-a');

    // Held by another AI session defaults to read-only spectator until user takes over.
    const takeoverBtn = root.querySelector('button.btn-warning') as HTMLButtonElement;
    expect(takeoverBtn.hidden).toBe(false);
    expect(root.querySelector('.takeover-banner')?.getAttribute('data-input-allowed')).toBe('false');
    takeoverBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    expect(root.querySelector('.takeover-banner')?.getAttribute('data-input-allowed')).toBe('true');

    // Zero devices in live-dev-v2 retains workbench shell cleanly for hot-plug polling.
    currentDevices = [];
    const refreshBtn = root.querySelector('[data-action="refresh"]') as HTMLButtonElement;
    refreshBtn.click();
    await new Promise((r) => setTimeout(r, 20));
    expect(root.childElementCount).toBe(1);
    expect(sockets[0]?.closed).toBe(true);

    app.dispose();
  });
});
