import { connectTab } from './components/focus';
import { ApiError, validCaller, WsTransportError } from './api/client';
// UnioDeck 2.0 macOS Native Three-Part Desktop Workbench Entrypoint
// (Shared by Tauri v2 Desktop and Browser).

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
  type VideoStreamStats,
} from './api/client';
import { PcmAudioPlayer } from './audio/pcm_player';
import { BaselineDiffView } from './components/BaselineDiffView';
import { ConsoleFaultsWorkspace } from './components/ConsoleFaultsWorkspace';
import { DeviceBar } from './components/DeviceBar';
import { DualScreenStage } from './components/DualScreenStage';
import { ForensicDrawer } from './components/ForensicDrawer';
import { setButtonIconLabel } from './components/icons';
import { InputBarUtf8 } from './components/InputBarUtf8';
import { LogConsole } from './components/LogConsole';
import { MiniPipDock } from './components/MiniPipDock';
import { QuickLogView } from './components/QuickLogView';
import { RegressionLifecyclePanel } from './components/RegressionLifecyclePanel';
import { SidebarNav, type WorkspaceId } from './components/SidebarNav';
import { SnapshotModal } from './components/SnapshotModal';
import { TakeoverBanner } from './components/TakeoverBanner';
import { TelemetryPanel } from './components/TelemetryPanel';
import { initLocale, onLocaleChange, t } from './i18n';
import { initTheme } from './theme';
import { probeSupportedCodecs } from './video/VideoSurface';

type LegacyOrWorkspaceTab =
  | 'logs'
  | 'forensic'
  | 'baseline'
  | 'regression'
  | WorkspaceId;

type InspectorSegment = 'telemetry' | 'logs';
type LabSubTab = 'baseline' | 'regression';

const PHYSICAL_DISPLAY_LOG_FILTER =
  '[dpu-e]|need_restart_dpu_display|dsi_tmg_te_det|dsi_hw_check_ulps|rsjankstats|fence wait failed|underflow|vdi';

function isTypingContext(target: EventTarget | null): boolean {
  if (!target || !(target instanceof Element)) return false;
  const tag = target.tagName.toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (target as HTMLElement).isContentEditable;
}

export class UnioDeckApp {
  private readonly root: HTMLElement;
  private client: UnioDeckClient | null = null;
  private config: RuntimeConfig | null = null;
  private stream: DeviceStreamSession | null = null;
  private activeDeviceId: string | null = null;
  private daemonProfile: DaemonProfile = 'offline-simulation-v2';
  private selectionSeq = 0;
  private disposed = false;
  private policy = '';

  private selectionGuard(): () => boolean {
    const { client, activeDeviceId, selectionSeq } = this;
    return () => !!client && !!activeDeviceId && client === this.client &&
      activeDeviceId === this.activeDeviceId && selectionSeq === this.selectionSeq;
  }
  private refreshSeq = 0;
  private reconnectTimer: ReturnType<typeof setInterval> | null = null;
  private stageFitRafId: number | null = null;
  private lastHealthFailed = false;
  private disconnectedTarget: string | null = null;

  private activeWorkspace: WorkspaceId = 'mirror';
  private inspectorOpen = false;
  private inspectorSegment: InspectorSegment = 'telemetry';
  private labSubTab: LabSubTab = 'baseline';

  private readonly audioPlayer: PcmAudioPlayer;
  private readonly sidebarNav: SidebarNav;
  private readonly deviceBar: DeviceBar;
  private readonly takeoverBanner: TakeoverBanner;
  private readonly stage: DualScreenStage;
  private readonly inputBar: InputBarUtf8;
  private readonly telemetryPanel: TelemetryPanel;
  private readonly quickLogView: QuickLogView;
  private readonly logConsole: LogConsole;
  private readonly consoleWorkspace: ConsoleFaultsWorkspace;
  private readonly forensicDrawer: ForensicDrawer;
  private readonly baselineDiffView: BaselineDiffView;
  private readonly regressionLifecyclePanel: RegressionLifecyclePanel;
  private readonly miniPip: MiniPipDock;
  private readonly snapshotModal: SnapshotModal;
  private readonly unsubscribeLocale: () => void;
  private readonly onGlobalKeydown: (event: KeyboardEvent) => void;

  private mainAreaEl!: HTMLElement;
  private stageColEl!: HTMLElement;
  private inspectorColEl!: HTMLElement;
  private readonly workspacePanes = new Map<WorkspaceId, HTMLElement>();
  private readonly inspectorSegBtns = new Map<InspectorSegment, HTMLButtonElement>();
  private readonly inspectorSegPanes = new Map<InspectorSegment, HTMLElement>();
  private readonly labSegBtns = new Map<LabSubTab, HTMLButtonElement>();
  private readonly labSegPanes = new Map<LabSubTab, HTMLElement>();
  private labLifecycleTriggerBtn!: HTMLButtonElement;

  constructor(root: HTMLElement) {
    initLocale();
    initTheme();

    this.root = root;
    this.audioPlayer = new PcmAudioPlayer({
      onStateChange: (state) => {
        this.stage?.setAudioContextSuspended(state.needsUserResume);
        this.syncMoreMenuFromStage();
      },
    });

    const focusPhysicalLogs = () => {
      this.activateWorkspace('console');
      this.consoleWorkspace.activateSubTab('live');
      this.logConsole.setFilter({
        sources: ['KMSG', 'HILOG', 'AVC', 'PSTORE', 'ADAPTER_DIAG', 'AGENT'],
        minLevel: 'DEBUG',
        keyword: PHYSICAL_DISPLAY_LOG_FILTER,
      });
    };

    this.sidebarNav = new SidebarNav({
      onSelectDevice: (deviceId) => {
        const match = this.deviceBar.getDevices().find((d) => d.device_id === deviceId);
        if (match) {
          this.deviceBar.setDevices([...this.deviceBar.getDevices()], deviceId);
          void this.selectDevice(deviceId, match);
        }
      },
      onSelectWorkspace: (ws) => {
        this.activateWorkspace(ws);
      },
      onOpenCapabilities: () => {
        this.deviceBar.setCapabilitiesOpen(true);
      },
      onOpenShortcuts: () => {
        if (this.activeWorkspace !== 'mirror') {
          this.activateWorkspace('mirror');
        }
        this.stage.setShortcutsOpen(true);
      },
    });

    this.deviceBar = new DeviceBar({
      onSelectDevice: (deviceId) => {
        const selected = this.deviceBar.getActiveDevice();
        this.sidebarNav.setDevices(this.deviceBar.getDevices(), deviceId);
        void this.selectDevice(deviceId, selected ?? undefined);
      },
      onRefresh: () => {
        void this.refreshDevices();
      },
      onCaptureScreenshot: () => {
        void this.captureSnapshot();
      },
      onToggleForensic: () => {
        if (this.activeWorkspace === 'forensics') {
          void this.forensicDrawer.triggerCapture();
        } else {
          this.activateWorkspace('forensics');
        }
      },
      onToggleSidebar: () => {
        this.toggleSidebar();
      },
      onToggleInspector: () => {
        this.toggleInspector();
      },
      onToggleOptical: () => {
        if (this.activeWorkspace !== 'mirror') {
          this.activateWorkspace('mirror');
        }
        this.stage.toggleOptical();
        this.syncMoreMenuFromStage();
      },
      onTogglePrivacyMask: () => {
        this.stage.togglePrivacyMask();
        this.syncMoreMenuFromStage();
      },
      onRequestIdr: () => {
        this.stage.requestIdr();
      },
      onToggleSecondary: () => {
        if (this.activeWorkspace !== 'mirror') {
          this.activateWorkspace('mirror');
        }
        this.stage.toggleSecondary();
        this.syncMoreMenuFromStage();
      },
      onToggleAudio: () => {
        void this.stage.toggleAudio().then(() => {
          this.syncMoreMenuFromStage();
        });
      },
      onAudioVolumeChange: (vol) => {
        this.stage.setAudioVolume(vol);
        this.syncMoreMenuFromStage();
      },
      onAudioMuteToggle: () => {
        this.stage.toggleAudioMute();
        this.syncMoreMenuFromStage();
      },
      onAudioResume: () => {
        void this.stage.resumeAudio().then(() => {
          this.syncMoreMenuFromStage();
        });
      },
      onAbortTouch: () => {
        this.stage.abortAllTouch();
      },
      onOpenShortcuts: () => {
        if (this.activeWorkspace !== 'mirror') {
          this.activateWorkspace('mirror');
        }
        this.stage.setShortcutsOpen(true);
      },
      onFilterPhysicalHealthLogs: focusPhysicalLogs,
    });

    this.telemetryPanel = new TelemetryPanel({
      onFilterPhysicalHealthLogs: focusPhysicalLogs,
    });

    this.logConsole = new LogConsole({
      onRefresh: async (before_seq) => {
        if (!this.activeDeviceId) return;
        await this.loadInitialLogs(
          this.activeDeviceId,
          this.selectionSeq,
          { ...this.logConsole.getActiveBackendQueryParams(500), before_seq },
        );
      },
      onEntryCountChange: (_total, errorCount) => {
        this.sidebarNav.setConsoleBadgeCount(errorCount);
      },
      onDetailDrawerVisibilityChange: () => {
        this.syncMiniPipDrawerLift();
      },
    });

    this.quickLogView = new QuickLogView({
      onOpenFullConsole: (filter) => {
        this.activateWorkspace('console');
        this.consoleWorkspace.activateSubTab('live');
        this.logConsole.setFilter({
          sources: filter.sources,
          minLevel: filter.minLevel,
          keyword: filter.keyword,
        });
      },
    });

    this.consoleWorkspace = new ConsoleFaultsWorkspace({
      logConsole: this.logConsole,
      onListFaultLogs: (deviceId) => {
        if (!this.client) {
          return Promise.resolve({ device_id: deviceId, live_read: false, simulated: false, entries: [] });
        }
        return this.client.listFaultLogs(deviceId, 50);
      },
      onGetFaultLog: (deviceId, filename) => {
        if (!this.client) return Promise.resolve(null);
        return this.client.getFaultLog(deviceId, filename);
      },
      onGetPstore: (deviceId) => {
        if (!this.client) {
          return Promise.resolve({
            device_id: deviceId,
            live_read: false,
            simulated: false,
            available: false,
            files: [],
          });
        }
        return this.client.getPstore(deviceId);
      },
      onFaultCountChange: (count) => {
        this.sidebarNav.setConsoleFaultCount(count);
      },
      onSubTabChange: () => {
        this.syncMiniPipDrawerLift();
      },
    });

    this.stage = new DualScreenStage({
      onFilterPhysicalHealthLogs: focusPhysicalLogs,
      onOpenCommandPalette: () => {
        this.inputBar.togglePalette();
      },
      onControlsStateChange: () => {
        if (this.stage) {
          this.mainAreaEl?.classList.toggle('is-optical-active', this.stage.isOpticalLoopbackEnabled);
          this.syncMoreMenuFromStage();
          this.syncPrimaryCtaRule();
        }
      },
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
        const current = this.selectionGuard();
        this.audioPlayer.setVolume(this.stage.audioVolume);
        this.audioPlayer.setMuted(this.stage.isAudioMuted);
        const active = await this.audioPlayer.setEnabled(enabled);
        if (!current()) return false;
        this.stage.setAudioContextSuspended(this.audioPlayer.needsUserResume);
        return active;
      },
      onAudioVolumeChange: (volume) => {
        this.audioPlayer.setVolume(volume);
      },
      onAudioMuteChange: (muted) => {
        this.audioPlayer.setMuted(muted);
      },
      onAudioResume: async () => {
        return this.audioPlayer.tryResume();
      },
      onSurfaceFps: (displayId, fps) => {
        this.telemetryPanel?.updateClientFps(displayId, fps);
        if (displayId === 0) {
          this.miniPip?.updateFps(fps);
          if (this.stage) {
            this.deviceBar.updateRenderMeta(this.stage.getRenderMeta());
          }
        }
      },
      onStatsChange: (displayId, stats) => {
        if (displayId === 0) {
          const now = performance.now();
          const timed = Number.isFinite(stats.decodeRenderMs);
          if (now - this.lastRenderUpdate < 250 && stats.droppedFrames === this.lastDrops && timed === this.lastTimed) return;
          this.lastTimed = timed;
          this.lastDrops = stats.droppedFrames;
          this.lastRenderUpdate = now;
          this.telemetryPanel?.setClientRenderStats({
            clientDroppedFrames: stats.droppedFrames,
            bitrateKbps: stats.bitrateSampled ? stats.bitrateKbps : NaN,
            frameIntervalMs: stats.frameIntervalMs || NaN,
            decodeRenderMs: stats.decodeRenderMs,
          });
          if (this.stage) {
            this.deviceBar.updateRenderMeta(this.stage.getRenderMeta());
          }
        }
      },
      onPasteText: async (text) => {
        const current = this.selectionGuard();
        if (!this.client || !this.activeDeviceId || !text) {
          return;
        }
        try {
          await this.client.uiAct(this.activeDeviceId, {
            action: 'utf8_text',
            text,
            preserve_clipboard: true,
          });
          if (!current()) return;
          this.stage.showToast(
            t('stage.toast.pasted', { count: Array.from(text).length }),
            'ok',
          );
        } catch (err) {
          if (!current()) return;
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
      floating: true,
      onSendUtf8: async (text, preserveClipboard) => {
        if (!this.client || !this.activeDeviceId) return;
        await this.client.uiAct(this.activeDeviceId, {
          action: 'utf8_text',
          text,
          preserve_clipboard: preserveClipboard,
        });
      },
      onSentToast: (count) => {
        this.stage.showToast(t('inputBar.sent', { count }), 'ok');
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
      onPaletteOpenChange: (open) => {
        if (open) {
          this.deviceBar.setPulseHudOpen(false);
          this.deviceBar.setMoreMenuOpen(false);
          this.deviceBar.setCapabilitiesOpen(false);
          this.sidebarNav.setPreferencesOpen(false);
        }
        this.stage.setCommandPaletteOpen(open);
        this.stageColEl?.classList.toggle('is-cmdk-open', open);
        this.syncPrimaryCtaRule();
      },
    });

    this.takeoverBanner = new TakeoverBanner({
      onTakeover: () => this.changeGate(),
      onHandback: (note) => this.changeGate(note),
      onInputPolicyChange: (allowed, reason) => {
        const policy = String(this.takeoverBanner?.state) + '/' + String(allowed);
        if (policy !== this.policy) this.regressionLifecyclePanel?.revokeConfirmation();
        this.policy = policy;
        this.stage.setInteractive(allowed, reason);
        this.inputBar.setInteractive(allowed);
        this.stream?.setInputAllowed(allowed);
      },
    });

    this.forensicDrawer = new ForensicDrawer({
      onWindowChange: sec => this.deviceBar.setForensicWindow(sec),
      onCaptureBundle: async (windowSec, reason) => {
        if (!this.client || !this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        return this.client.createForensicBundle(this.activeDeviceId, windowSec, reason);
      },
      onHeroVisibilityChange: () => {
        this.syncPrimaryCtaRule();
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
        const current = () =>
          client === this.client && seq === this.selectionSeq && id === this.activeDeviceId;
        try {
          const result = await client.runRegression(id, req);
          if (!current()) throw new Error(t('app.snapshotUnavailable'));
          return result;
        } catch (err) {
          if (current() && err instanceof ApiError && err.status === 401) this.invalidateProfile();
          throw err;
        }
      },
      onLifecycleOp: async (op, params, id = this.activeDeviceId ?? undefined) => {
        if (!this.client || !id || id !== this.activeDeviceId) {
          throw new Error(t('app.noDeviceError'));
        }
        const seq = this.selectionSeq;
        const client = this.client;
        const current = () =>
          client === this.client && seq === this.selectionSeq && id === this.activeDeviceId;
        try {
          const result = await client.lifecycleOp(id, op, params);
          if (!current()) throw new Error(t('app.snapshotUnavailable'));
          return result;
        } catch (err) {
          if (current() && err instanceof ApiError && err.status === 401) this.invalidateProfile();
          throw err;
        }
      },
      onLifecycleSheetOpenChange: (open) => {
        this.miniPip.setSuspended(open);
        if (open) this.deviceBar.setPulseHudOpen(false);
      },
    });

    this.miniPip = new MiniPipDock({
      onReturnToMirror: () => {
        this.activateWorkspace('mirror');
      },
      onLayoutChange: ({ occupiesBottomRight }) => {
        this.logConsole.setPipAvoidance(occupiesBottomRight);
      },
    });

    this.snapshotModal = new SnapshotModal({
      onVisibilityChange: (open) => {
        if (open) this.regressionLifecyclePanel.closeLifecycleSheet();
        this.miniPip.setSuspended(open);
        this.syncPrimaryCtaRule();
      },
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

    // Global macOS desktop workbench shortcuts
    this.onGlobalKeydown = (event: KeyboardEvent) => {
      if (event.isComposing || event.defaultPrevented || this.snapshotModal.isOpen ||
          this.regressionLifecyclePanel.isLifecycleSheetOpen || this.inputBar.isPaletteOpen ||
          isTypingContext(event.target) || isTypingContext(document.activeElement)) return;
      const mod = event.metaKey || event.ctrlKey;
      if (!mod) return;
      const key = event.key.toLowerCase();

      if (key === 'f' && !event.altKey && !event.shiftKey) {
        event.preventDefault();
        this.activateWorkspace('console');
        this.consoleWorkspace.activateSubTab('live');
        this.logConsole.focusSearch();
        return;
      }
      // Cmd+K / Ctrl+K or Cmd+Shift+V -> Raycast floating text & clipboard palette
      if ((key === 'k' && !event.altKey && !event.shiftKey) || (key === 'v' && event.shiftKey && !event.altKey)) {
        event.preventDefault();
        if (this.snapshotModal.isOpen) {
          return;
        }
        if (this.activeWorkspace !== 'mirror') {
          this.activateWorkspace('mirror');
        }
        this.inputBar.togglePalette();
        return;
      }

      // Cmd+Opt+I / Ctrl+Alt+I -> Toggle right Inspector
      if (event.altKey && (key === 'i' || event.code === 'KeyI')) {
        event.preventDefault();
        this.toggleInspector();
        return;
      }

      // Cmd+, / Ctrl+, -> Sidebar Preferences Popover
      if (key === ',' && !event.altKey && !event.shiftKey) {
        event.preventDefault();
        if (this.sidebarNav.isCollapsed) {
          this.setSidebarCollapsed(false);
        }
        this.sidebarNav.setPreferencesOpen(!this.sidebarNav.isPreferencesOpen);
        return;
      }

      if (isTypingContext(event.target)) return;

      // Ctrl+B / Cmd+S -> Toggle Sidebar
      if (
        (key === 'b' && !event.altKey && !event.shiftKey) ||
        (event.metaKey && key === 's' && !event.altKey && !event.shiftKey)
      ) {
        event.preventDefault();
        this.toggleSidebar();
        return;
      }

      // Cmd+1..4 -> Workspace switching
      if (!event.altKey && !event.shiftKey) {
        if (key === '1') {
          event.preventDefault();
          this.activateWorkspace('mirror');
        } else if (key === '2') {
          event.preventDefault();
          this.activateWorkspace('console');
        } else if (key === '3') {
          event.preventDefault();
          this.activateWorkspace('forensics');
        } else if (key === '4') {
          event.preventDefault();
          this.activateWorkspace('lab');
        }
      }
    };
    window.addEventListener('keydown', this.onGlobalKeydown, true);

    this.unsubscribeLocale = onLocaleChange(() => {
      this.syncChromeLabels();
      if (this.client) {
        this.sidebarNav.setRuntimeProfile(
          this.daemonProfile === 'live-dev-v2' ? t('app.liveDev') : t('app.offline'),
        );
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
    this.stage.setLocalPrivacyMaskEnabled(this.config.role !== 'control');
    this.client = new UnioDeckClient({
      baseUrl: this.config.baseUrl,
      wsBaseUrl: this.config.wsBaseUrl,
      token: this.config.token,
      callerSessionId: this.config.callerSessionId,
      role: this.config.role,
    });

    const health = await this.client.getHealth().catch(() => null);
    if (seq !== this.refreshSeq) return;
    const validProfile =
      health?.profile === 'offline-simulation-v2' || health?.profile === 'live-dev-v2';
    if (health?.ok !== true || !validProfile || !validCaller(this.config.callerSessionId)) {
      this.invalidateProfile();
      return;
    }
    this.daemonProfile = health.profile as DaemonProfile;
    this.sidebarNav.setRuntimeProfile(
      this.daemonProfile === 'live-dev-v2' ? t('app.liveDev') : t('app.offline'),
    );
    await Promise.allSettled([this.stage.initializeDecoders(), this.refreshDevices()]);
    if (this.client) this.startReconnectWatcher();
  }

  private resetSelectionState(deviceId: string | null): number {
    const seq = ++this.selectionSeq;
    this.activeDeviceId = deviceId;
    this.stream?.close();
    this.stream = null;
    void this.audioPlayer.setEnabled(false);
    this.inputBar.bindDevice(deviceId);
    this.inputBar.setCapabilities();
    this.inputBar.setInteractive(false);
    this.deviceBar.setCapturing(false);
    this.snapshotModal.close();
    this.stage.resetSelection();
    this.stage.setOpticalDeviceContext(deviceId);
    this.stage.setInteractive(false, t('app.snapshotUnavailable'));
    this.stage.setLoadingStage('connecting');
    this.telemetryPanel.clearSnapshot();
    this.telemetryPanel.setPhysicalDisplayHealth(null);
    this.deviceBar.updateTelemetry(null);
    this.deviceBar.resetRenderMeta();
    this.lastSample = undefined;
    this.lastRenderUpdate = -Infinity;
    this.telemetryPanel.setServerStreamStats(null);
    this.deviceBar.updateServerStreamStats(null);
    this.deviceBar.setPhysicalDisplayHealth(null);
    this.sidebarNav.applyStreamControlAck();
    this.regressionLifecyclePanel.setTarget(null);
    this.regressionLifecyclePanel.closeLifecycleSheet();
    this.forensicDrawer.clear();
    this.baselineDiffView.clear();
    this.miniPip.updateFps(null);
    this.takeoverBanner.beginSelection();
    this.logConsole.clear();
    this.quickLogView.clear();
    this.consoleWorkspace.setTargetDevice(deviceId);
    this.syncMoreMenuFromStage();
    return seq;
  }

  private handleRefreshError(error: unknown): void {
    if (error instanceof ApiError && error.status === 0 && error.code === 'TRANSPORT') {
      this.disconnect();
    } else {
      this.invalidateProfile();
    }
  }

  private disconnect(): void {
    this.stage.setDisconnected(true);
    this.disconnectedTarget = this.activeDeviceId ?? this.disconnectedTarget;
    ++this.refreshSeq;
    this.resetSelectionState(null);
    this.lastHealthFailed = true;
    this.deviceBar.setDevices([]);
    this.sidebarNav.setDevices([], null);
    this.sidebarNav.setDaemonInfo(false);
    this.deviceBar.setDaemonHealth('offline');
    this.stage.setInteractive(false, t('app.disconnected'));
  }

  private invalidateProfile(): void {
    if (this.disposed) return;
    this.config = null;
    this.disconnectedTarget = null;
    this.deviceBar.setDevices([]);
    this.deviceBar.setDaemonHealth('offline');
    this.sidebarNav.setDevices([], null);
    this.sidebarNav.setDaemonInfo(false);
    this.sidebarNav.setRuntimeProfile(t('app.snapshotUnavailable'));
    this.stage.setLocalPrivacyMaskEnabled(true);
    this.dispose();
    // Remove entire snapshot cleanly (root.childElementCount === 0).
    this.root.replaceChildren();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.resetSelectionState(null);
    ++this.refreshSeq;
    this.client = null;
    if (this.reconnectTimer !== null) {
      clearInterval(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.stageFitRafId !== null) {
      cancelAnimationFrame(this.stageFitRafId);
      this.stageFitRafId = null;
    }
    window.removeEventListener('keydown', this.onGlobalKeydown, true);
    this.unsubscribeLocale();
    this.stream?.close();
    this.stream = null;
    this.audioPlayer.dispose();
    this.sidebarNav.dispose();
    this.deviceBar.dispose();
    this.takeoverBanner.dispose();
    this.stage.dispose();
    this.inputBar.dispose();
    this.telemetryPanel.dispose();
    this.quickLogView.dispose();
    this.logConsole.dispose();
    this.consoleWorkspace.dispose();
    this.forensicDrawer.dispose();
    this.baselineDiffView.dispose();
    this.regressionLifecyclePanel.dispose();
    this.miniPip.dispose();
    this.snapshotModal.dispose();
  }

  private scheduleStageSurfaceFit(): void {
    if (this.stageFitRafId !== null) {
      cancelAnimationFrame(this.stageFitRafId);
    }
    this.stageFitRafId = requestAnimationFrame(() => {
      this.stageFitRafId = null;
      this.stage.applyStageSurfaceFit();
    });
  }

  setSidebarCollapsed(collapsed: boolean): void {
    this.sidebarNav.setCollapsed(collapsed);
    this.deviceBar.setSidebarCollapsed(collapsed);
    this.scheduleStageSurfaceFit();
  }

  toggleSidebar(): void {
    this.setSidebarCollapsed(!this.sidebarNav.isCollapsed);
  }

  setInspectorOpen(open: boolean): void {
    this.inspectorOpen = Boolean(open);
    const showInspector = this.activeWorkspace === 'mirror' && this.inspectorOpen;
    this.inspectorColEl.hidden = !showInspector;
    if (showInspector) this.quickLogView.refreshVisible();
    this.deviceBar.setInspectorOpen(this.inspectorOpen, this.activeWorkspace === 'mirror');
    this.scheduleStageSurfaceFit();
  }

  toggleInspector(): void {
    if (this.activeWorkspace !== 'mirror') {
      this.activateWorkspace('mirror');
      this.setInspectorOpen(true);
      return;
    }
    this.setInspectorOpen(!this.inspectorOpen);
  }

  setInspectorSegment(seg: InspectorSegment): void {
    this.inspectorSegment = seg;
    for (const [id, btn] of this.inspectorSegBtns.entries()) {
      const active = id === seg;
      btn.classList.toggle('active', active);
      btn.tabIndex = active ? 0 : -1;
      btn.setAttribute('aria-selected', String(active));
    }
    for (const [id, pane] of this.inspectorSegPanes.entries()) {
      pane.hidden = id !== seg;
    }
    if (seg === 'logs') this.quickLogView.refreshVisible();
  }

  setLabSubTab(tab: LabSubTab): void {
    this.labSubTab = tab;
    for (const [id, btn] of this.labSegBtns.entries()) {
      const active = id === tab;
      btn.classList.toggle('active', active);
      btn.tabIndex = active ? 0 : -1;
      btn.setAttribute('aria-selected', String(active));
    }
    for (const [id, pane] of this.labSegPanes.entries()) {
      pane.hidden = id !== tab;
    }
  }

  activateWorkspace(workspace: WorkspaceId): void {
    this.stage.clearPressed();
    this.activeWorkspace = workspace;
    this.sidebarNav.setActiveWorkspace(workspace);
    for (const [id, pane] of this.workspacePanes.entries()) {
      pane.hidden = id !== workspace;
    }

    const isMirror = workspace === 'mirror';
    this.inspectorColEl.hidden = !(isMirror && this.inspectorOpen);
    this.logConsole.refreshVisible();
    this.quickLogView.refreshVisible();
    this.deviceBar.setInspectorOpen(this.inspectorOpen, isMirror);
    if (workspace !== 'lab') {
      this.regressionLifecyclePanel.closeLifecycleSheet();
    }

    if (isMirror) {
      this.miniPip.setVisible(false);
      this.stage.reparentPrimarySurfaceTo(null);
      this.scheduleStageSurfaceFit();
    } else {
      this.inputBar.closePalette();
      this.stage.reparentPrimarySurfaceTo(this.miniPip.surfaceContainer);
      this.miniPip.setVisible(true);
    }
    this.syncMiniPipDrawerLift();
    this.syncPrimaryCtaRule();
  }

  private syncMiniPipDrawerLift(): void {
    if (!this.miniPip || !this.logConsole || !this.consoleWorkspace) return;
    const shouldLift =
      this.activeWorkspace === 'console' &&
      this.consoleWorkspace.currentSubTab === 'live' &&
      this.logConsole.isDetailDrawerOpen;
    this.miniPip.setBottomClearance(shouldLift ? this.logConsole.detailDrawerHeight + 12 : 0);
  }

  // Iron Rule 3: strictly <= 1 visible solid Apple Blue CTA across the entire viewport.
  // Floating Cmd+K uses a refined secondary return icon button so toolbar CTA remains consistent Apple Blue.
  private syncPrimaryCtaRule(): void {
    if (!this.deviceBar || !this.stage || !this.inputBar || !this.forensicDrawer) return;
    const snapshotCtaVisible = Boolean(this.snapshotModal?.isDownloadCtaVisible);
    if (snapshotCtaVisible && this.inputBar.isPaletteOpen) {
      this.inputBar.closePalette();
    }
    const isMirror = this.activeWorkspace === 'mirror';
    const opticalCalActive =
      !snapshotCtaVisible &&
      isMirror &&
      this.stage.isOpticalLoopbackEnabled &&
      this.stage.currentOpticalViewMode === 'calibrate';
    const primaryWakeActive =
      !snapshotCtaVisible &&
      !opticalCalActive &&
      isMirror &&
      this.stage.isPrimaryScreenOffVisible;
    const secondaryWakeActive =
      !snapshotCtaVisible &&
      !opticalCalActive &&
      !primaryWakeActive &&
      isMirror &&
      this.stage.isSecondaryScreenOffVisible;
    const forensicHeroActive =
      !snapshotCtaVisible &&
      this.activeWorkspace === 'forensics' &&
      this.forensicDrawer.isEmptyHeroVisible;

    this.inputBar.setSendButtonDemoted(true);
    this.stage.setOpticalSaveButtonDemoted(!opticalCalActive);
    this.stage.setPrimaryWakeButtonDemoted(!primaryWakeActive);
    this.stage.setSecondaryWakeButtonDemoted(!secondaryWakeActive);
    this.forensicDrawer.setHeroCtaDemoted(!forensicHeroActive);
    this.deviceBar.setPrimaryCtaDemoted(
      snapshotCtaVisible ||
        opticalCalActive ||
        primaryWakeActive ||
        secondaryWakeActive ||
        forensicHeroActive,
    );
  }

  // Backward-compatible method invoked by selection.mjs (`app.activateTab('regression')`)
  activateTab(tab: LegacyOrWorkspaceTab): void {
    switch (tab) {
      case 'mirror':
        this.activateWorkspace('mirror');
        break;
      case 'logs':
      case 'console':
        this.activateWorkspace('console');
        this.consoleWorkspace.activateSubTab('live');
        break;
      case 'forensic':
      case 'forensics':
        this.activateWorkspace('forensics');
        break;
      case 'baseline':
        this.activateWorkspace('lab');
        this.setLabSubTab('baseline');
        break;
      case 'regression':
        this.activateWorkspace('lab');
        this.setLabSubTab('regression');
        break;
      case 'lab':
        this.activateWorkspace('lab');
        break;
    }
  }

  private mountLayout(): void {
    const shell = document.createElement('div');
    shell.className = 'workbench-shell';

    const rightColumn = document.createElement('div');
    rightColumn.className = 'workbench-main-area';
    this.mainAreaEl = rightColumn;

    const contentArea = document.createElement('main');
    contentArea.className = 'workbench-content';

    // === WORKSPACE 1: LIVE MIRROR ===
    const mirrorWs = document.createElement('div');
    mirrorWs.className = 'workspace-pane workspace-mirror';
    mirrorWs.dataset['workspacePane'] = 'mirror';

    const stageCol = document.createElement('div');
    stageCol.className = 'stage-column';
    this.stageColEl = stageCol;
    stageCol.append(this.stage.element, this.inputBar.element);

    // Collapsible Refined Right Inspector (348px)
    this.inspectorColEl = document.createElement('aside');
    this.inspectorColEl.className = 'inspector-column';
    this.inspectorColEl.dataset['inspector'] = 'true';
    this.inspectorColEl.hidden = true;

    const inspectorHeader = document.createElement('div');
    inspectorHeader.className = 'inspector-seg-header';

    const inspectorSeg = document.createElement('div');
    inspectorSeg.className = 'apple-segmented inspector-segmented';
    inspectorSeg.setAttribute('role', 'tablist');

    for (const segId of ['telemetry', 'logs'] as const) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'apple-seg-btn';
      btn.setAttribute('role', 'tab');
      btn.dataset['inspectorTab'] = segId;
      btn.addEventListener('click', () => this.setInspectorSegment(segId));
      this.inspectorSegBtns.set(segId, btn);
      inspectorSeg.appendChild(btn);
    }
    inspectorHeader.appendChild(inspectorSeg);

    const inspectorBody = document.createElement('div');
    inspectorBody.className = 'inspector-body';

    const telPane = document.createElement('div');
    telPane.className = 'inspector-pane inspector-pane-scroll';
    telPane.appendChild(this.telemetryPanel.element);
    this.inspectorSegPanes.set('telemetry', telPane);

    const quickLogPane = document.createElement('div');
    quickLogPane.className = 'inspector-pane';
    quickLogPane.hidden = true;
    quickLogPane.appendChild(this.quickLogView.element);
    this.inspectorSegPanes.set('logs', quickLogPane);

    inspectorBody.append(telPane, quickLogPane);
    this.inspectorColEl.append(inspectorHeader, inspectorBody);

    mirrorWs.append(stageCol, this.inspectorColEl);
    this.workspacePanes.set('mirror', mirrorWs);

    // === WORKSPACE 2: CONSOLE & FAULTS ===
    const consoleWs = document.createElement('div');
    consoleWs.className = 'workspace-pane workspace-full';
    consoleWs.dataset['workspacePane'] = 'console';
    consoleWs.hidden = true;
    consoleWs.appendChild(this.consoleWorkspace.element);
    this.workspacePanes.set('console', consoleWs);

    // === WORKSPACE 3: FORENSICS ===
    const forensicsWs = document.createElement('div');
    forensicsWs.className = 'workspace-pane workspace-full workspace-forensics';
    forensicsWs.dataset['workspacePane'] = 'forensics';
    forensicsWs.hidden = true;
    forensicsWs.appendChild(this.forensicDrawer.element);
    this.workspacePanes.set('forensics', forensicsWs);

    // === WORKSPACE 4: LAB (BASELINE DIFF + REGRESSION + LIFECYCLE SHEET) ===
    const labWs = document.createElement('div');
    labWs.className = 'workspace-pane workspace-full workspace-lab';
    labWs.dataset['workspacePane'] = 'lab';
    labWs.hidden = true;

    const labBar = document.createElement('div');
    labBar.className = 'workspace-subbar lab-subbar';

    const labSeg = document.createElement('div');
    labSeg.className = 'apple-segmented';
    labSeg.setAttribute('role', 'tablist');

    for (const subId of ['baseline', 'regression'] as const) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'apple-seg-btn tab-btn';
      btn.setAttribute('role', 'tab');
      btn.dataset['labSubtab'] = subId;
      btn.addEventListener('click', () => this.setLabSubTab(subId));
      this.labSegBtns.set(subId, btn);
      labSeg.appendChild(btn);
    }

    this.labLifecycleTriggerBtn = document.createElement('button');
    this.labLifecycleTriggerBtn.type = 'button';
    this.labLifecycleTriggerBtn.className = 'btn btn-secondary btn-xs lab-lifecycle-btn';
    this.labLifecycleTriggerBtn.dataset['action'] = 'lab-open-lifecycle-sheet';
    this.labLifecycleTriggerBtn.addEventListener('click', () => {
      this.regressionLifecyclePanel.openLifecycleSheet();
    });

    labBar.append(labSeg, this.labLifecycleTriggerBtn);

    const labBody = document.createElement('div');
    labBody.className = 'lab-workspace-body';

    const basePane = document.createElement('div');
    basePane.className = 'lab-subpane';
    basePane.appendChild(this.baselineDiffView.element);
    this.labSegPanes.set('baseline', basePane);

    const regPane = document.createElement('div');
    regPane.className = 'lab-subpane';
    regPane.hidden = true;
    regPane.appendChild(this.regressionLifecyclePanel.element);
    this.labSegPanes.set('regression', regPane);

    labBody.append(basePane, regPane);
    labWs.append(labBar, labBody, this.regressionLifecyclePanel.lifecycleSheetElement);
    this.workspacePanes.set('lab', labWs);

    contentArea.append(mirrorWs, consoleWs, forensicsWs, labWs, this.miniPip.element);
    rightColumn.append(this.deviceBar.element, this.takeoverBanner.element, contentArea);

    shell.append(this.sidebarNav.element, rightColumn, this.snapshotModal.element);
    for (const [key, btn] of this.inspectorSegBtns) connectTab(btn, this.inspectorSegPanes.get(key)!, 'inspector-' + key);
    for (const [key, btn] of this.labSegBtns) connectTab(btn, this.labSegPanes.get(key)!, 'lab-' + key);
    this.root.replaceChildren(shell);

    this.syncChromeLabels();
    this.setInspectorSegment('telemetry');
    this.setLabSubTab('baseline');
    this.activateWorkspace('mirror');
    this.logConsole.setPipAvoidance(this.miniPip.occupiesBottomRight);
    this.syncMoreMenuFromStage();
  }

  private syncChromeLabels(): void {
    const telBtn = this.inspectorSegBtns.get('telemetry');
    if (telBtn) telBtn.textContent = t('nav.inspectorTelemetry');
    const logBtn = this.inspectorSegBtns.get('logs');
    if (logBtn) logBtn.textContent = t('nav.inspectorLogs');

    const baseBtn = this.labSegBtns.get('baseline');
    if (baseBtn) baseBtn.textContent = t('lab.segBaseline');
    const regBtn = this.labSegBtns.get('regression');
    if (regBtn) regBtn.textContent = t('lab.segRegression');

    setButtonIconLabel(this.labLifecycleTriggerBtn, 'shield-alert', t('lab.lifecycleSheetBtn'), {
      size: 13,
    });
  }

  private syncMoreMenuFromStage(): void {
    this.deviceBar.updateMoreMenuState({
      opticalEnabled: this.stage.isOpticalLoopbackEnabled,
      privacyMaskEnabled: this.stage.isPrivacyMaskEnabled,
      secondarySupported: this.stage.isSecondarySupported,
      secondaryVisible: this.stage.isSecondaryVisible,
      audioAvailable: this.stage.isAudioAvailable,
      audioEnabled: this.stage.isAudioEnabled,
      audioMuted: this.stage.isAudioMuted,
      audioVolume: this.stage.audioVolume,
      audioSuspended: this.stage.isAudioContextSuspended,
    });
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
      const intended = this.activeDeviceId ?? this.disconnectedTarget;
      if (this.daemonProfile === 'live-dev-v2') {
        this.lastHealthFailed = false;
        this.deviceBar.setDaemonHealth('online', health.version);
        this.sidebarNav.setDaemonInfo(true, health.version);
        if (devices.length === 0 || (intended && !devices.some(d => d.device_id === intended))) {
          this.disconnectedTarget = intended;
          this.resetSelectionState(null);
          this.deviceBar.setDevices(devices);
          this.sidebarNav.setDevices(devices, null);
          this.consoleWorkspace.setTargetDevice(null);
          this.inputBar.setInteractive(false);
          this.stage.setInteractive(false, t(devices.length ? 'app.disconnected' : 'deviceBar.noDevices'));
          return;
        }
        const next =
          intended === null ? devices[0] : devices.find((d) => d.device_id === intended);
        if (!next) return;
        this.deviceBar.setDevices(devices, next.device_id);
        this.sidebarNav.setDevices(devices, next.device_id);
        return this.selectDevice(next.device_id, next);
      }
      // `offline-simulation-v2`: never let default-first selection replace a lost target.
      const next =
        intended === null ? devices[0] : devices.find((d) => d.device_id === intended);
      if (!next) {
        this.invalidateProfile();
        return;
      }
      this.lastHealthFailed = false;
      this.deviceBar.setDaemonHealth('online', health.version);
      this.sidebarNav.setDaemonInfo(true, health.version);
      this.deviceBar.setDevices(devices, next.device_id);
      this.sidebarNav.setDevices(devices, next.device_id);
      return this.selectDevice(next.device_id, next);
    } catch (error) {
      if (seq === this.refreshSeq) this.handleRefreshError(error);
    }
  }

  private async selectDevice(deviceId: string, summary?: DeviceSummary): Promise<void> {
    if (!this.client) return;
    if (!summary || summary.device_id !== deviceId) {
      this.invalidateProfile();
      return;
    }
    ++this.refreshSeq;
    this.disconnectedTarget = null;
    const seq = this.resetSelectionState(deviceId);
    this.sidebarNav.setDevices(this.deviceBar.getDevices(), deviceId);

    if (summary) {
      this.inputBar.setCapabilities(summary.capabilities);
      this.stage.setCapabilities(summary.capabilities);
      this.telemetryPanel.setSecondarySupported(Boolean(summary.capabilities?.display_secondary));
      this.stage.setTransportState(summary.transport, summary.capabilities?.tier);
      this.stage.setPhysicalDisplayHealth(summary.physical_display_health ?? null);
      this.telemetryPanel.setPhysicalDisplayHealth(summary.physical_display_health ?? null);
      this.deviceBar.setPhysicalDisplayHealth(summary.physical_display_health ?? null);
      this.syncMoreMenuFromStage();
    }

    void this.loadInitialLogs(deviceId, seq);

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
      this.applyDeviceStatusUpdate(status.device, status.telemetry, status.stream_stats);
      const initialHealth =
        status.physical_display_health ?? status.device.physical_display_health ?? null;
      this.stage.setPhysicalDisplayHealth(initialHealth);
      this.telemetryPanel.setPhysicalDisplayHealth(initialHealth);
      this.deviceBar.setPhysicalDisplayHealth(initialHealth);
      if (status.privacy_state) {
        this.stage.setPrivacyState(status.privacy_state);
      }
      this.takeoverBanner.setStatus(takeover);
      this.regressionLifecyclePanel.setTarget(deviceId, status.device.alias, status.device.substate);
      this.takeoverBanner.setRole(this.config?.role ?? 'spectator');
      // Non-blocking background FaultLogger count prefetch so subtab & sidebar badges stay immediately consistent.
      void this.consoleWorkspace.prefetchFaultLogs();
    } catch (error) {
      if (this.selectionSeq === seq) {
        this.handleRefreshError(error);
      }
      return;
    }


    if (this.selectionSeq !== seq) {
      return;
    }

    try {
      const { codecs } = await probeSupportedCodecs();
      if (this.selectionSeq !== seq) {
        return;
      }

      const selected = () => this.selectionSeq === seq && this.activeDeviceId === deviceId;
      const stop = () => {
        if (selected()) this.invalidateProfile();
      };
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
              this.deviceBar.setPhysicalDisplayHealth(msg.physical_display_health);
            }
            if (msg.stream_stats) {
              this.acceptSample(msg.stream_stats);
            }
            this.takeoverBanner.setStatus({
              gate_state: msg.gate_state,
              external_lease: msg.external_lease,
            });
            if (msg.capabilities) {
              this.deviceBar.updateActiveCapabilities(msg.capabilities, deviceId);
              this.inputBar.setCapabilities(msg.capabilities);
              this.stage.setCapabilities(msg.capabilities);
              this.telemetryPanel.setSecondarySupported(Boolean(msg.capabilities.display_secondary));
              this.syncMoreMenuFromStage();
            }
            this.deviceBar.updateRenderMeta(this.stage.getRenderMeta());
            this.stage.setDisconnected(false);
            this.stream?.setInputAllowed(this.takeoverBanner.inputAllowed);
          },
          onStreamMode: (msg) => {
            if (!selected()) return;
            this.stage.setStreamMode(msg.negotiated_video, msg.codec, msg.stream_source);
            this.deviceBar.updateRenderMeta(this.stage.getRenderMeta());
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
              this.sidebarNav.applyStreamControlAck(ack);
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
          onLogGap: () => { if (selected()) void this.loadInitialLogs(deviceId, seq); },
          onLogEntry: (entry) => {
            if (!selected()) return;
            this.logConsole.append(entry);
            this.quickLogView.append(entry);
          },
          onTelemetry: (snapshot) => {
            if (!selected()) return;
            this.telemetryPanel.update(snapshot);
            this.deviceBar.updateTelemetry(snapshot);
            this.stage.setPrimaryDisplayPowerState(
              snapshot.primary_dpms_on,
              snapshot.brightness_primary,
            );
          },
          onStreamStats: (stats) => {
            if (!selected()) return;
            this.acceptSample(stats);
          },
          onPhysicalDisplayHealth: (health) => {
            if (!selected()) return;
            this.stage.setPhysicalDisplayHealth(health);
            this.telemetryPanel.setPhysicalDisplayHealth(health);
            this.deviceBar.setPhysicalDisplayHealth(health);
          },
          onPrivacyState: (privacyState) => {
            if (!selected()) return;
            this.stage.setPrivacyState(privacyState);
          },
          onInvalidSnapshot: stop,
          onAuthError: stop,
          onClose: (event) => {
            if (!selected()) return;
            if (event.code === 4001 || event.code === 4002 || event.code === 4003) {
              this.invalidateProfile();
            } else {
              this.disconnect();
            }
          },
          onTakeoverChange: (takeoverStatus) => {
            if (!selected()) return;
            this.takeoverBanner.setStatus(takeoverStatus);
          },
          onDeviceStatus: (device, telemetry, streamStats) => {
            if (!selected()) return;
            this.applyDeviceStatusUpdate(device, telemetry, streamStats);
          },
          onStreamControlAck: (ack) => {
            if (!selected()) return;
            this.deviceBar.applyStreamControlAck(ack);
            this.sidebarNav.applyStreamControlAck(ack);
            this.stage.applyStreamControlAck(ack);
            this.syncMoreMenuFromStage();
          },
          onError: (err) => {
            if (!selected()) return;
            const notice = t('app.streamNotice', { msg: err.message });
            const entry = {
              source_id: 7,
              source: 'AGENT' as const,
              level_id: 3,
              level: 'WARN' as const,
              wall_ts_ms: Date.now(),
              pts_us: 0n,
              line: notice,
            };
            this.logConsole.append(entry);
            this.quickLogView.append(entry);
            this.stage.showToast(notice, 'warn');
          },
        },
      });
      void this.stream.ready.catch((err: unknown) => {
        if (!selected()) return;
        if (err instanceof WsTransportError) {
          this.disconnect();
        } else {
          this.invalidateProfile();
        }
      });
    } catch {
      if (seq === this.selectionSeq) this.invalidateProfile();
    }
  }

  private applyDeviceStatusUpdate(
    device: DeviceSummary,
    telemetry?: TelemetrySnapshot,
    streamStats?: VideoStreamStats,
  ): void {
    if (device.device_id !== this.activeDeviceId) {
      this.invalidateProfile();
      return;
    }
    this.deviceBar.updateDevice(device);
    this.sidebarNav.setDevices(this.deviceBar.getDevices(), device.device_id);
    this.inputBar.setCapabilities(device.capabilities);
    this.stage.setCapabilities(device.capabilities);
    this.telemetryPanel.setSecondarySupported(Boolean(device.capabilities?.display_secondary));
    this.stage.setTransportState(device.transport, device.capabilities?.tier);
    this.stage.setPhysicalDisplayHealth(device.physical_display_health ?? null);
    this.telemetryPanel.setPhysicalDisplayHealth(device.physical_display_health ?? null);
    this.deviceBar.setPhysicalDisplayHealth(device.physical_display_health ?? null);
    if (streamStats !== undefined) {
      this.acceptSample(streamStats);
    }
    this.syncMoreMenuFromStage();
    const effectiveTelemetry =
      telemetry ?? (device as DeviceSummary & { telemetry?: TelemetrySnapshot }).telemetry;
    if (effectiveTelemetry) {
      this.telemetryPanel.update(effectiveTelemetry);
      this.deviceBar.updateTelemetry(effectiveTelemetry);
      this.stage.setPrimaryDisplayPowerState(
        effectiveTelemetry.primary_dpms_on,
        effectiveTelemetry.brightness_primary,
      );
    }
  }

  private lastTimed = false;
  private lastDrops = 0;
  private lastRenderUpdate = -Infinity;
  private lastSample?: VideoStreamStats;

  private acceptSample(stats: VideoStreamStats): void {
    const prev = this.lastSample;
    if (prev?.stream_epoch !== undefined && (stats.stream_epoch ?? 0) < prev.stream_epoch) return;
    if (prev && prev.stream_epoch === stats.stream_epoch && prev.sample_seq && (stats.sample_seq ?? 0) <= prev.sample_seq) return;
    if (prev && prev.stream_epoch !== stats.stream_epoch) {
      this.deviceBar.resetRenderMeta();
      this.telemetryPanel.resetClientFps();
    }
    this.lastSample = stats;
    this.telemetryPanel.setServerStreamStats(stats);
    this.deviceBar.updateServerStreamStats(stats);
  }

  private logRequest = 0;

  private async loadInitialLogs(
    deviceId: string,
    seq: number,
    params: import('./api/client').LogsQueryParams = { limit: 250 },
  ): Promise<void> {
    if (!this.client) return;
    try {
      const request = ++this.logRequest;
      const res = await this.client.queryLogs(deviceId, params);
      if (this.selectionSeq !== seq || request !== this.logRequest) {
        return;
      }
      this.logConsole.setHistoryPage(res.total_matched ?? res.count, res.next_before_seq, !!params.before_seq);
      if (res.entries.length > 0) {
        this.logConsole.mergeHistory(res.entries);
        this.quickLogView.mergeHistory(res.entries);
      }
    } catch {
      // Do not block live streaming if initial history fetch fails.
    }
  }

  get currentWorkspace(): WorkspaceId {
    return this.activeWorkspace;
  }

  get currentInspectorSegment(): InspectorSegment {
    return this.inspectorSegment;
  }

  get currentLabSubTab(): LabSubTab {
    return this.labSubTab;
  }

  get isInspectorOpen(): boolean {
    return this.inspectorOpen;
  }

  private async captureSnapshot(): Promise<void> {
    if (!this.client || !this.activeDeviceId) return;
    const seq = this.selectionSeq;
    const deviceId = this.activeDeviceId;
    this.deviceBar.setCapturing(true);
    try {
      const cap = await this.client.capture(deviceId, {
        display_id: this.stage.activeDisplay,
        include_ui_tree: false,
      });
      if (seq !== this.selectionSeq) return;
      const savedEntry = {
        source_id: 7,
        source: 'AGENT' as const,
        level_id: 2,
        level: 'INFO' as const,
        wall_ts_ms: Date.now(),
        pts_us: 0n,
        line: t('app.snapshotSaved', {
          path: cap.image_path,
          w: cap.width,
          h: cap.height,
          blanked: String(cap.privacy_blanked),
        }),
      };
      this.logConsole.append(savedEntry);
      this.quickLogView.append(savedEntry);

      if (cap.privacy_blanked) {
        this.snapshotModal.showPrivacyNotice();
        return;
      }

      const imageUrl = resolveCaptureImageUrl(deviceId, cap);
      if (!imageUrl) {
        if (seq !== this.selectionSeq) return;
        const noUrlEntry = {
          source_id: 7,
          source: 'AGENT' as const,
          level_id: 3,
          level: 'WARN' as const,
          wall_ts_ms: Date.now(),
          pts_us: 0n,
          line: t('app.snapshotNoUrl'),
        };
        this.logConsole.append(noUrlEntry);
        this.quickLogView.append(noUrlEntry);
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
      const failEntry = {
        source_id: 7,
        source: 'AGENT' as const,
        level_id: 4,
        level: 'ERROR' as const,
        wall_ts_ms: Date.now(),
        pts_us: 0n,
        line: t('app.snapshotFailed', {
          err: err instanceof Error ? err.message : String(err),
        }),
      };
      this.logConsole.append(failEntry);
      this.quickLogView.append(failEntry);
    } finally {
      if (seq === this.selectionSeq) this.deviceBar.setCapturing(false);
    }
  }
}

const mountEl = document.getElementById('app');
if (mountEl) {
  const app = new UnioDeckApp(mountEl);
  void app.start();
}
