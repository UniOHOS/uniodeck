import { ApiError, validCaller } from './api/client';
// UnioDeck Device Workbench entrypoint (shared by Tauri v2 Desktop and Browser).

import './styles/workbench.css';
import {
  resolveCaptureImageUrl,
  resolveRuntimeConfig,
  UnioDeckClient,
  type DaemonProfile,
  type DeviceStreamSession,
  type DeviceSummary,
  type RuntimeConfig,
  type TelemetrySnapshot,
} from './api/client';
import { PcmAudioPlayer } from './audio/pcm_player';
import { BaselineDiffView } from './components/BaselineDiffView';
import { DeviceBar } from './components/DeviceBar';
import { DualScreenStage } from './components/DualScreenStage';
import { ForensicDrawer } from './components/ForensicDrawer';
import { InputBarUtf8 } from './components/InputBarUtf8';
import { LogConsole } from './components/LogConsole';
import { RegressionLifecyclePanel } from './components/RegressionLifecyclePanel';
import { SnapshotModal } from './components/SnapshotModal';
import { TakeoverBanner } from './components/TakeoverBanner';
import { TelemetryPanel } from './components/TelemetryPanel';
import { initLocale, onLocaleChange, t, type TranslationKey } from './i18n';
import { initTheme } from './theme';
import { probeSupportedCodecs } from './video/VideoSurface';

type InspectorTab = 'logs' | 'forensic' | 'baseline' | 'regression';

const PHYSICAL_DISPLAY_LOG_FILTER =
  '[dpu-e]|need_restart_dpu_display|dsi_tmg_te_det|dsi_hw_check_ulps|rsjankstats|fence wait failed|underflow|vdi';

const TAB_LABEL_KEYS: Readonly<Record<InspectorTab, TranslationKey>> = {
  logs: 'tabs.logs',
  forensic: 'tabs.forensic',
  baseline: 'tabs.baseline',
  regression: 'tabs.regression',
};

export class UnioDeckApp {
  private readonly root: HTMLElement;
  private client: UnioDeckClient | null = null;
  private config: RuntimeConfig | null = null;
  private stream: DeviceStreamSession | null = null;
  private activeDeviceId: string | null = null;
  private daemonProfile: DaemonProfile = 'offline-simulation-v2';
  private selectionSeq = 0;
  private refreshSeq = 0;
  private banner: HTMLElement | null = null;
  private reconnectTimer: ReturnType<typeof setInterval> | null = null;
  private lastHealthFailed = false;

  private readonly audioPlayer: PcmAudioPlayer;
  private readonly deviceBar: DeviceBar;
  private readonly takeoverBanner: TakeoverBanner;
  private readonly stage: DualScreenStage;
  private readonly inputBar: InputBarUtf8;
  private readonly telemetryPanel: TelemetryPanel;
  private readonly logConsole: LogConsole;
  private readonly forensicDrawer: ForensicDrawer;
  private readonly baselineDiffView: BaselineDiffView;
  private readonly regressionLifecyclePanel: RegressionLifecyclePanel;
  private readonly snapshotModal: SnapshotModal;
  private readonly unsubscribeLocale: () => void;

  private readonly tabButtons = new Map<InspectorTab, HTMLButtonElement>();
  private readonly tabPanes = new Map<InspectorTab, HTMLElement>();

  constructor(root: HTMLElement) {
    initLocale();
    initTheme();

    this.root = root;
    this.audioPlayer = new PcmAudioPlayer();

    this.deviceBar = new DeviceBar({
      onSelectDevice: (deviceId) => {
        const selected = this.deviceBar.getActiveDevice();
        void this.selectDevice(deviceId, selected ?? undefined);
      },
      onRefresh: () => {
        void this.refreshDevices();
      },
      onCaptureScreenshot: () => {
        void this.captureSnapshot();
      },
      onToggleForensic: () => {
        this.activateTab('forensic');
      },
    });

    const focusPhysicalLogs = () => {
      this.activateTab('logs');
      this.logConsole.setFilter({
        sources: ['KMSG', 'HILOG', 'AVC', 'PSTORE', 'ADAPTER_DIAG', 'AGENT'],
        minLevel: 'DEBUG',
        keyword: PHYSICAL_DISPLAY_LOG_FILTER,
      });
    };

    this.telemetryPanel = new TelemetryPanel({
      onFilterPhysicalHealthLogs: focusPhysicalLogs,
    });

    this.stage = new DualScreenStage({
      onFilterPhysicalHealthLogs: focusPhysicalLogs,
      onInput: (record) => {
        this.stream?.sendInput(record);
      },
      onStreamControl: (opts) => {
        this.stream?.sendStreamControl(opts);
      },
      onRequestIdr: (displayId) => {
        this.stream?.requestIdr(displayId);
      },
      onAudioToggle: async (enabled) => {
        const active = await this.audioPlayer.setEnabled(enabled);
        return active;
      },
      onSurfaceFps: (displayId, fps) => {
        this.telemetryPanel.updateClientFps(displayId, fps);
      },
      onStatsChange: (displayId, stats) => {
        if (displayId === 0) {
          this.telemetryPanel.setClientRenderStats({
            clientDroppedFrames: stats.droppedFrames,
            bitrateKbps: stats.bitrateKbps,
            frameIntervalMs: stats.frameIntervalMs,
            decodeRenderMs: stats.decodeRenderMs,
          });
        }
      },
      onPasteText: async (text) => {
        if (!this.client || !this.activeDeviceId || !text) {
          return;
        }
        try {
          await this.client.uiAct(this.activeDeviceId, {
            action: 'utf8_text',
            text,
            preserve_clipboard: true,
          });
          this.stage.showToast(
            t('stage.toast.pasted', { count: Array.from(text).length }),
            'ok',
          );
        } catch (err) {
          this.stage.showToast(
            t('stage.toast.pasteFailed', {
              err: err instanceof Error ? err.message : String(err),
            }),
            'warn',
          );
        }
      },
      onOpticalListCameras: () =>
        this.client ? this.client.listPhysicalCameras() : Promise.resolve([]),
      onOpticalGetCalibration: (deviceId, cameraId) => {
        if (!this.client) return Promise.reject(new Error(t('app.noDeviceError')));
        return this.client.getPhysicalCalibration(deviceId, cameraId);
      },
      onOpticalSaveCalibration: (deviceId, req) => {
        if (!this.client) return Promise.reject(new Error(t('app.noDeviceError')));
        return this.client.savePhysicalCalibration(deviceId, req);
      },
      onOpticalResetCalibration: async (deviceId, cameraId) => {
        if (!this.client) throw new Error(t('app.noDeviceError'));
        await this.client.deletePhysicalCalibration(deviceId, cameraId);
      },
      onOpticalSnapshot: (deviceId, opts) => {
        if (!this.client) return Promise.reject(new Error(t('app.noDeviceError')));
        return this.client.capturePhysicalSnapshot(deviceId, {
          camera_id: opts.cameraId,
          compare_virtual: opts.compareVirtual,
          display_id: opts.displayId,
        });
      },
      onOpticalFetchFrameBlob: (deviceId, opts) => {
        if (!this.client) return Promise.reject(new Error(t('app.noDeviceError')));
        return this.client.fetchPhysicalFrameBlob(deviceId, {
          cameraId: opts.cameraId,
          rectified: opts.rectified,
          imageUrl: opts.imageUrl,
        });
      },
    });

    this.inputBar = new InputBarUtf8({
      onSendUtf8: async (text, preserveClipboard) => {
        if (!this.client || !this.activeDeviceId) return;
        await this.client.uiAct(this.activeDeviceId, {
          action: 'utf8_text',
          text,
          preserve_clipboard: preserveClipboard,
        });
      },
      onPullClipboard: async () => {
        if (!this.client || !this.activeDeviceId) return null;
        const res = await this.client.uiAct(this.activeDeviceId, { action: 'clipboard_get' });
        return res.text ?? null;
      },
      onPushClipboard: async (text) => {
        if (!this.client || !this.activeDeviceId) return;
        await this.client.uiAct(this.activeDeviceId, { action: 'clipboard_set', text });
      },
    });

    this.takeoverBanner = new TakeoverBanner({
      onTakeover: () => this.changeGate(),
      onHandback: (note) => this.changeGate(note),
      onInputPolicyChange: (allowed, reason) => {
        this.stage.setInteractive(allowed, reason);
        this.inputBar.setInteractive(allowed);
        this.stream?.setInputAllowed(allowed);
      },
    });

    this.logConsole = new LogConsole({
      onRefresh: async () => {
        if (!this.activeDeviceId) return;
        await this.loadInitialLogs(this.activeDeviceId, this.selectionSeq);
      },
    });

    this.forensicDrawer = new ForensicDrawer({
      onCaptureBundle: async (windowSec, reason) => {
        if (!this.client || !this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        return this.client.createForensicBundle(this.activeDeviceId, windowSec, reason);
      },
    });

    this.baselineDiffView = new BaselineDiffView({
      onCompare: async (baselineBuild, candidateBuild) => {
        if (!this.client || !this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        return this.client.getBaselineDiff(this.activeDeviceId, baselineBuild, candidateBuild);
      },
    });

    this.regressionLifecyclePanel = new RegressionLifecyclePanel({
      onRunRegression: async (req) => {
        if (!this.client || !this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        const id = this.activeDeviceId;
        const seq = this.selectionSeq;
        const client = this.client;
        const current = () => client === this.client && seq === this.selectionSeq && id === this.activeDeviceId;
        try {
          const result = await client.runRegression(id, req);
          if (!current()) throw new Error(t('app.snapshotUnavailable'));
          return result;
        } catch (err) {
          if (current() && err instanceof ApiError && err.status === 401) this.invalidateProfile();
          throw err;
        }
      },
      onLifecycleOp: async (op, params) => {
        if (!this.client || !this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        return this.client.lifecycleOp(this.activeDeviceId, op, params);
      },
    });

    this.snapshotModal = new SnapshotModal({
      onFetchOpticalComparison: async (deviceId) => {
        if (!this.client) {
          throw new Error(t('app.noDeviceError'));
        }
        const snapshot = await this.client.capturePhysicalSnapshot(deviceId, {
          compare_virtual: true,
          display_id: this.stage.activeDisplay,
        });
        let frameBlob: Blob | null = null;
        if (snapshot.available) {
          const url = snapshot.calibrated
            ? (snapshot.rectified_image_url ?? undefined)
            : (snapshot.raw_image_url ?? undefined);
          try {
            frameBlob = await this.client.fetchPhysicalFrameBlob(deviceId, {
              cameraId: snapshot.camera_id ?? undefined,
              rectified: snapshot.calibrated,
              imageUrl: url,
            });
          } catch {
            frameBlob = null;
          }
        }
        return { snapshot, frameBlob };
      },
    });

    this.mountLayout();
    this.unsubscribeLocale = onLocaleChange(() => {
      this.syncTabLabels();
      if (this.banner && this.client) {
        this.banner.textContent =
          this.daemonProfile === 'live-dev-v2' ? t('app.liveDev') : t('app.offline');
      }
    });
  }

  private async changeGate(note?: string): Promise<void> {
    const seq = this.selectionSeq;
    const id = this.activeDeviceId;
    const client = this.client;
    if (!id || !client) return;
    try {
      if (note === undefined) {
        const status = await client.requestTakeover(id);
        if (seq === this.selectionSeq) this.takeoverBanner.setStatus(status);
      } else {
        const summary = await client.requestHandback(id, note);
        if (seq !== this.selectionSeq) return;
        const status = await client.getTakeoverStatus(id);
        if (seq !== this.selectionSeq) return;
        this.takeoverBanner.setSummary(summary);
        this.takeoverBanner.setStatus(status);
      }
    } catch {
      if (seq === this.selectionSeq) this.invalidateProfile();
    }
  }

  async start(): Promise<void> {
    const seq = ++this.refreshSeq;
    const config = await resolveRuntimeConfig(window);
    if (seq !== this.refreshSeq) return;
    this.config = config;
    this.regressionLifecyclePanel.setTarget(null);
    this.takeoverBanner.beginSelection();
    // Local human desktop control defaults to lockscreen preview enabled (mask off);
    // spectator clients keep local privacy mask strictly enabled.
    this.stage.setLocalPrivacyMaskEnabled(this.config.role !== 'control');
    this.client = new UnioDeckClient({
      baseUrl: this.config.baseUrl,
      wsBaseUrl: this.config.wsBaseUrl,
      token: this.config.token,
      callerSessionId: this.config.callerSessionId,
      role: this.config.role,
    });

    const banner = document.createElement('div');
    banner.className = 'badge badge-info';
    banner.setAttribute('role', 'status');
    banner.style.cssText = 'position:fixed;top:0;left:50%;z-index:10000';
    this.banner = banner;
    document.body.prepend(banner);
    const health = await this.client.getHealth().catch(() => null);
    if (seq !== this.refreshSeq) return;
    const validProfile =
      health?.profile === 'offline-simulation-v2' || health?.profile === 'live-dev-v2';
    if (health?.ok !== true || !validProfile || !validCaller(this.config.callerSessionId)) {
      this.invalidateProfile();
      return;
    }
    this.daemonProfile = health.profile as DaemonProfile;
    banner.textContent =
      this.daemonProfile === 'live-dev-v2' ? t('app.liveDev') : t('app.offline');
    await Promise.allSettled([this.stage.initializeDecoders(), this.refreshDevices()]);
    if (this.client) this.startReconnectWatcher();
  }

  private invalidateProfile(): void {
    ++this.selectionSeq;
    ++this.refreshSeq;
    this.client = null;
    this.config = null;
    this.activeDeviceId = null;
    if (this.reconnectTimer !== null) clearInterval(this.reconnectTimer);
    this.reconnectTimer = null;
    this.stream?.close();
    this.stream = null;
    void this.audioPlayer.setEnabled(false);
    this.inputBar.setInteractive(false);
    this.snapshotModal.close();
    this.telemetryPanel.clearSnapshot();
    this.regressionLifecyclePanel.setTarget(null);
    this.takeoverBanner.beginSelection();
    this.deviceBar.setDevices([]);
    this.deviceBar.setDaemonHealth('offline');
    this.logConsole.clear();
    this.stage.setOpticalDeviceContext(null);
    this.stage.setLocalPrivacyMaskEnabled(true);
    this.stage.setInteractive(false, t('app.snapshotUnavailable'));
    // Remove the entire snapshot, including stale decoded frames, telemetry
    // and verdicts. A new explicit bootstrap is required to start again.
    this.root.replaceChildren();
    if (this.banner) this.banner.textContent = t('app.snapshotUnavailable');
  }

  dispose(): void {
    ++this.selectionSeq;
    ++this.refreshSeq;
    this.client = null;
    this.banner?.remove();
    this.banner = null;
    if (this.reconnectTimer !== null) {
      clearInterval(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.unsubscribeLocale();
    this.stream?.close();
    this.stream = null;
    this.audioPlayer.dispose();
    this.deviceBar.dispose();
    this.takeoverBanner.dispose();
    this.stage.dispose();
    this.inputBar.dispose();
    this.telemetryPanel.dispose();
    this.logConsole.dispose();
    this.forensicDrawer.dispose();
    this.baselineDiffView.dispose();
    this.regressionLifecyclePanel.dispose();
    this.snapshotModal.dispose();
  }

  private mountLayout(): void {
    const shell = document.createElement('div');
    shell.className = 'workbench-shell';

    const main = document.createElement('main');
    main.className = 'workbench-main';

    const stageCol = document.createElement('div');
    stageCol.className = 'stage-column';
    stageCol.append(this.stage.element, this.inputBar.element);

    const inspectorCol = document.createElement('aside');
    inspectorCol.className = 'inspector-column';

    const tabBarWrap = document.createElement('div');
    tabBarWrap.className = 'inspector-tabs-bar';

    const tabBar = document.createElement('div');
    tabBar.className = 'inspector-tabs';
    tabBar.setAttribute('role', 'tablist');
    tabBarWrap.appendChild(tabBar);

    const tabs: Array<{ id: InspectorTab; pane: HTMLElement }> = [
      { id: 'logs', pane: this.logConsole.element },
      { id: 'forensic', pane: this.forensicDrawer.element },
      { id: 'baseline', pane: this.baselineDiffView.element },
      { id: 'regression', pane: this.regressionLifecyclePanel.element },
    ];

    const body = document.createElement('div');
    body.className = 'inspector-body';

    for (const tab of tabs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tab-btn';
      btn.setAttribute('role', 'tab');
      btn.dataset['tabId'] = tab.id;
      btn.textContent = t(TAB_LABEL_KEYS[tab.id]);
      btn.addEventListener('click', () => this.activateTab(tab.id));
      this.tabButtons.set(tab.id, btn);
      tabBar.appendChild(btn);

      const paneWrap = document.createElement('div');
      paneWrap.className = 'inspector-pane';
      paneWrap.appendChild(tab.pane);
      this.tabPanes.set(tab.id, paneWrap);
      body.appendChild(paneWrap);
    }

    inspectorCol.append(this.telemetryPanel.element, tabBarWrap, body);
    main.append(stageCol, inspectorCol);
    shell.append(
      this.deviceBar.element,
      this.takeoverBanner.element,
      main,
      this.snapshotModal.element,
    );

    this.root.replaceChildren(shell);
    this.activateTab('logs');
  }

  private syncTabLabels(): void {
    for (const [id, btn] of this.tabButtons.entries()) {
      btn.textContent = t(TAB_LABEL_KEYS[id]);
    }
  }

  private activateTab(tab: InspectorTab): void {
    for (const [id, btn] of this.tabButtons.entries()) {
      const active = id === tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    }
    for (const [id, pane] of this.tabPanes.entries()) {
      pane.hidden = id !== tab;
    }
  }

  private startReconnectWatcher(): void {
    if (this.reconnectTimer !== null) {
      return;
    }
    this.reconnectTimer = setInterval(() => {
      if (!this.client) {
        return;
      }
      if (this.lastHealthFailed || !this.activeDeviceId) {
        void this.refreshDevices();
      }
    }, 4000);
  }

  private async refreshDevices(): Promise<void> {
    if (!this.client) return;
    const seq = ++this.refreshSeq;
    const client = this.client;
    try {
      const health = await client.getHealth();
      if (seq !== this.refreshSeq) return;
      const validProfile =
        health?.profile === 'offline-simulation-v2' || health?.profile === 'live-dev-v2';
      if (
        health?.ok !== true ||
        !validProfile ||
        health.profile !== this.daemonProfile ||
        !client.hasToken
      ) {
        this.invalidateProfile();
        return;
      }
      const devices = await client.listDevices();
      if (seq !== this.refreshSeq) return;
      if (this.daemonProfile === 'live-dev-v2') {
        this.lastHealthFailed = false;
        this.deviceBar.setDaemonHealth('online', health.version);
        if (devices.length === 0) {
          ++this.selectionSeq;
          this.activeDeviceId = null;
          this.stream?.close();
          this.stream = null;
          this.takeoverBanner.beginSelection();
          this.deviceBar.setDevices([]);
          this.inputBar.setInteractive(false);
          this.stage.setInteractive(false, t('deviceBar.noDevices'));
          return;
        }
        const next =
          this.activeDeviceId === null
            ? devices[0]
            : devices.find(d => d.device_id === this.activeDeviceId) ?? devices[0];
        if (!next) return;
        this.deviceBar.setDevices(devices, next.device_id);
        return this.selectDevice(next.device_id, next);
      }
      // `offline-simulation-v2`: never let default-first selection replace a lost target.
      const next = this.activeDeviceId === null ? devices[0] :
        devices.find(d => d.device_id === this.activeDeviceId);
      if (!next) {
        this.invalidateProfile();
        return;
      }
      this.lastHealthFailed = false;
      this.deviceBar.setDaemonHealth('online', health.version);
      this.deviceBar.setDevices(devices, next.device_id);
      return this.selectDevice(next.device_id, next);
    } catch {
      if (seq === this.refreshSeq) this.invalidateProfile();
    }
  }

  private async selectDevice(deviceId: string, summary?: DeviceSummary): Promise<void> {
    if (!this.client) return;
    if (!summary || summary.device_id !== deviceId) {
      this.invalidateProfile();
      return;
    }
    ++this.refreshSeq;
    const seq = ++this.selectionSeq;
    const switchedDevice = this.activeDeviceId !== deviceId;
    this.activeDeviceId = deviceId;
    this.stream?.close();
    this.stream = null;
    void this.audioPlayer.setEnabled(false);
    this.stage.setAudioEnabled(false);

    this.snapshotModal.close();
    this.stage.setOpticalDeviceContext(deviceId);
    this.regressionLifecyclePanel.setTarget(null);
    this.takeoverBanner.beginSelection();
    this.inputBar.setInteractive(false);
    this.stage.setInteractive(false, t('app.snapshotUnavailable'));
    if (switchedDevice) {
      this.logConsole.clear();
      this.telemetryPanel.clearSnapshot();
      this.stage.resetPrimaryDisplayPowerState();
      this.stage.setLoadingStage('connecting');
    }

    if (summary) {
      this.inputBar.setCapabilities(summary.capabilities);
      this.stage.setCapabilities(summary.capabilities);
      this.telemetryPanel.setSecondarySupported(Boolean(summary.capabilities?.display_secondary));
      this.stage.setTransportState(summary.transport, summary.capabilities?.tier);
      this.stage.setPhysicalDisplayHealth(summary.physical_display_health ?? null);
      this.telemetryPanel.setPhysicalDisplayHealth(summary.physical_display_health ?? null);
    }

    // Preload recent historical logs in parallel with status and takeover state.
    const logsPreloadPromise = this.loadInitialLogs(deviceId, seq);

    try {
      const [status, takeover] = await Promise.all([
        this.client.getDeviceStatus(deviceId),
        this.client.getTakeoverStatus(deviceId),
      ]);
      if (this.selectionSeq !== seq) {
        return;
      }
      if (status.device.lease_state !== takeover.gate_state) {
        this.invalidateProfile();
        return;
      }
      this.applyDeviceStatusUpdate(status.device, status.telemetry);
      const initialHealth =
        status.physical_display_health ?? status.device.physical_display_health ?? null;
      this.stage.setPhysicalDisplayHealth(initialHealth);
      this.telemetryPanel.setPhysicalDisplayHealth(initialHealth);
      this.telemetryPanel.setServerStreamStats(status.stream_stats ?? null);
      if (status.privacy_state) {
        this.stage.setPrivacyState(status.privacy_state);
      }
      this.takeoverBanner.setStatus(takeover);
      this.regressionLifecyclePanel.setTarget(deviceId);
      this.takeoverBanner.setRole(this.config?.role ?? 'spectator');
    } catch {
      if (this.selectionSeq === seq) {
        this.invalidateProfile();
      }
      return;
    }

    await logsPreloadPromise;
    if (this.selectionSeq !== seq) {
      return;
    }

    try {
      const { codecs } = await probeSupportedCodecs();
      if (this.selectionSeq !== seq) {
        return;
      }

      const selected = () => this.selectionSeq === seq && this.activeDeviceId === deviceId;
      const stop = () => { if (selected()) this.invalidateProfile(); };
      this.stream = this.client.connectDeviceStream(deviceId, {
        codecs,
        lockscreenPreview:
          this.config?.role === 'control' ? !this.stage.isPrivacyMaskEnabled : undefined,
        callbacks: {
          onAuthOk: (msg) => {
            if (!selected()) return;
            this.stage.setStreamMode(msg.negotiated_video, msg.codec, msg.stream_source);
            if (msg.negotiated_video !== 'mjpeg-delta') {
              this.stage.setLoadingStage(
                msg.stream_source?.toLowerCase().includes('h264')
                  ? 'waiting-keyframe'
                  : 'starting-agent',
              );
            } else {
              this.stage.setLoadingStage('waiting-keyframe');
            }
            if (msg.physical_display_health) {
              this.stage.setPhysicalDisplayHealth(msg.physical_display_health);
              this.telemetryPanel.setPhysicalDisplayHealth(msg.physical_display_health);
            }
            this.takeoverBanner.setStatus({ gate_state: msg.gate_state, external_lease: msg.external_lease });
            if (msg.capabilities) {
              this.deviceBar.updateActiveCapabilities(msg.capabilities, deviceId);
              this.inputBar.setCapabilities(msg.capabilities);
              this.stage.setCapabilities(msg.capabilities);
              this.telemetryPanel.setSecondarySupported(Boolean(msg.capabilities.display_secondary));
            }
            this.stream?.setInputAllowed(this.takeoverBanner.inputAllowed);
          },
          onStreamMode: (msg) => {
            if (!selected()) return;
            this.stage.setStreamMode(msg.negotiated_video, msg.codec, msg.stream_source);
            if (this.stage.primarySurface.getStats().decodedFrames === 0) {
              this.stage.setLoadingStage('waiting-keyframe');
            }
            if (msg.stream_source) {
              const ack = {
                type: 'stream_control_ack' as const,
                ok: true,
                transport: msg.stream_source,
                capture_backend: msg.stream_source,
                detail: msg.codec ?? msg.detail,
              };
              this.deviceBar.applyStreamControlAck(ack);
              this.stage.applyStreamControlAck(ack);
            }
          },
          onVideoFrame: (displayId, frame) => {
            if (!selected()) return;
            this.stage.handleVideoFrame(displayId, frame);
          },
          onAudioFrame: (frame) => {
            if (!selected()) return;
            this.audioPlayer.pushPcmS16Le(frame.payload);
          },
          onLogEntry: (entry) => {
            if (!selected()) return;
            this.logConsole.append(entry);
          },
          onTelemetry: (snapshot) => {
            if (!selected()) return;
            this.telemetryPanel.update(snapshot);
            this.stage.setPrimaryDisplayPowerState(
              snapshot.primary_dpms_on,
              snapshot.brightness_primary,
            );
          },
          onPhysicalDisplayHealth: (health) => {
            if (!selected()) return;
            this.stage.setPhysicalDisplayHealth(health);
            this.telemetryPanel.setPhysicalDisplayHealth(health);
          },
          onPrivacyState: (privacyState) => {
            if (!selected()) return;
            this.stage.setPrivacyState(privacyState);
          },
          onInvalidSnapshot: stop,
          onAuthError: stop,
          onClose: stop,
          onTakeoverChange: (takeoverStatus) => {
            if (!selected()) return;
            this.takeoverBanner.setStatus(takeoverStatus);
          },
          onDeviceStatus: (device, telemetry) => {
            if (!selected()) return;
            this.applyDeviceStatusUpdate(device, telemetry);
          },
          onStreamControlAck: (ack) => {
            if (!selected()) return;
            this.deviceBar.applyStreamControlAck(ack);
            this.stage.applyStreamControlAck(ack);
          },
          onError: (err) => {
            if (!selected()) return;
            const notice = t('app.streamNotice', { msg: err.message });
            this.logConsole.append({
              source_id: 7,
              source: 'AGENT',
              level_id: 3,
              level: 'WARN',
              wall_ts_ms: Date.now(),
              pts_us: 0n,
              line: notice,
            });
            this.stage.showToast(notice, 'warn');
          },
        },
      });
      void this.stream.ready.catch(stop);
    } catch {
      if (seq === this.selectionSeq) this.invalidateProfile();
    }
  }

  private applyDeviceStatusUpdate(device: DeviceSummary, telemetry?: TelemetrySnapshot): void {
    if (device.device_id !== this.activeDeviceId) {
      this.invalidateProfile();
      return;
    }
    this.deviceBar.updateDevice(device);
    this.inputBar.setCapabilities(device.capabilities);
    this.stage.setCapabilities(device.capabilities);
    this.telemetryPanel.setSecondarySupported(Boolean(device.capabilities?.display_secondary));
    this.stage.setTransportState(device.transport, device.capabilities?.tier);
    this.stage.setPhysicalDisplayHealth(device.physical_display_health ?? null);
    this.telemetryPanel.setPhysicalDisplayHealth(device.physical_display_health ?? null);
    const effectiveTelemetry =
      telemetry ?? (device as DeviceSummary & { telemetry?: TelemetrySnapshot }).telemetry;
    if (effectiveTelemetry) {
      this.telemetryPanel.update(effectiveTelemetry);
      this.stage.setPrimaryDisplayPowerState(
        effectiveTelemetry.primary_dpms_on,
        effectiveTelemetry.brightness_primary,
      );
    }
  }

  private async loadInitialLogs(deviceId: string, seq: number): Promise<void> {
    if (!this.client) return;
    try {
      const res = await this.client.queryLogs(deviceId, { limit: 80 });
      if (this.selectionSeq !== seq) {
        return;
      }
      if (res.entries.length > 0) {
        this.logConsole.mergeHistory(res.entries);
      }
    } catch {
      // Do not block live streaming if initial history fetch fails.
    }
  }

  private async captureSnapshot(): Promise<void> {
    if (!this.client || !this.activeDeviceId) return;
    const seq = this.selectionSeq;
    const deviceId = this.activeDeviceId;
    try {
      const cap = await this.client.capture(deviceId, {
        display_id: this.stage.activeDisplay,
        include_ui_tree: false,
      });
      if (seq !== this.selectionSeq) return;
      this.logConsole.append({
        source_id: 7,
        source: 'AGENT',
        level_id: 2,
        level: 'INFO',
        wall_ts_ms: Date.now(),
        pts_us: 0n,
        line: t('app.snapshotSaved', {
          path: cap.image_path,
          w: cap.width,
          h: cap.height,
          blanked: String(cap.privacy_blanked),
        }),
      });

      if (cap.privacy_blanked) {
        this.snapshotModal.showPrivacyNotice();
        return;
      }

      const imageUrl = resolveCaptureImageUrl(deviceId, cap);
      if (!imageUrl) {
        if (seq !== this.selectionSeq) return;
      this.logConsole.append({
          source_id: 7,
          source: 'AGENT',
          level_id: 3,
          level: 'WARN',
          wall_ts_ms: Date.now(),
          pts_us: 0n,
          line: t('app.snapshotNoUrl'),
        });
        return;
      }

      const blob = await this.client.fetchCaptureBlob(imageUrl);
      if (seq !== this.selectionSeq) return;
      this.snapshotModal.showSnapshot({
        blob,
        capture: cap,
        deviceId,
      });
    } catch (err) {
      if (seq !== this.selectionSeq) return;
      this.logConsole.append({
        source_id: 7,
        source: 'AGENT',
        level_id: 4,
        level: 'ERROR',
        wall_ts_ms: Date.now(),
        pts_us: 0n,
        line: t('app.snapshotFailed', {
          err: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  }
}

const mountEl = document.getElementById('app');
if (mountEl) {
  const app = new UnioDeckApp(mountEl);
  void app.start();
}
