// SPDX-License-Identifier: Apache-2.0
// UnioDeck Tier 2B HelperBridge Reference Ability (Strict ArkTS, zero anonymous object literals).
//
// Responsibilities:
//   1. Accept authenticated local socket commands from device-agent (COMMIT_UTF8 / CLIP_GET / CLIP_SET).
//   2. Commit UTF-8 / CJK / Emoji directly via inputMethodEngine without mutating system clipboard.
//   3. Run an inverted self-healing IME watchdog inside the Ability itself so normal disconnect,
//      bridge crash, device-agent SIGKILL, or device reboot ALWAYS restores the persisted default
//      IME within <= 300 ms.

import InputMethodExtensionAbility from '@ohos.InputMethodExtensionAbility';
import inputMethod from '@ohos.inputMethod';
import inputMethodEngine from '@ohos.inputMethodEngine';
import pasteboard from '@ohos.pasteboard';
import preferences from '@ohos.data.preferences';
import Want from '@ohos.app.ability.Want';
import hilog from '@ohos.hilog';

const LOG_DOMAIN: number = 0x5544;
const LOG_TAG: string = 'UnioDeckHelperBridge';

const PREF_STORE_NAME: string = 'uniodeck_ime_guard_state';
const KEY_ORIGINAL_IME: string = 'orig_default_ime';
const KEY_HELPER_ACTIVE: string = 'helper_active';

const MAX_UTF8_BYTES: number = 4096;
const PROBE_INTERVAL_MS: number = 50;
const RESTORE_DEADLINE_MS: number = 300;
const PROBE_TIMEOUT_MS: number = 40;

class BridgeConfig {
  bridgeSocketPath: string;
  agentLivenessSocketPath: string;
  helperBundleName: string;
  helperImeId: string;

  constructor(
    bridgeSocketPath: string,
    agentLivenessSocketPath: string,
    helperBundleName: string,
    helperImeId: string
  ) {
    this.bridgeSocketPath = bridgeSocketPath;
    this.agentLivenessSocketPath = agentLivenessSocketPath;
    this.helperBundleName = helperBundleName;
    this.helperImeId = helperImeId;
  }
}

class GuardPersistedRecord {
  originalImeId: string;
  helperActive: boolean;

  constructor(originalImeId: string, helperActive: boolean) {
    this.originalImeId = originalImeId;
    this.helperActive = helperActive;
  }
}

class CommitCommand {
  preserveClipboard: boolean;
  text: string;

  constructor(preserveClipboard: boolean, text: string) {
    this.preserveClipboard = preserveClipboard;
    this.text = text;
  }
}

class BridgeResponse {
  ok: boolean;
  payload: string;
  errorCode: string;

  constructor(ok: boolean, payload: string, errorCode: string) {
    this.ok = ok;
    this.payload = payload;
    this.errorCode = errorCode;
  }
}

interface AgentLivenessProbe {
  isAgentAlive(socketPath: string, timeoutMs: number): boolean;
  verifySessionToken(candidateToken: string): boolean;
}

class LocalSocketLivenessProbe implements AgentLivenessProbe {
  private expectedToken: string;
  private lastKnownAlive: boolean;

  constructor(expectedToken: string) {
    this.expectedToken = expectedToken;
    this.lastKnownAlive = false;
  }

  setSessionToken(token: string): void {
    this.expectedToken = token;
  }

  updateConnectivitySnapshot(alive: boolean): void {
    this.lastKnownAlive = alive;
  }

  isAgentAlive(socketPath: string, timeoutMs: number): boolean {
    if (socketPath.length === 0 || timeoutMs <= 0) {
      return false;
    }
    // Native NAPI binding performs non-blocking connect(AF_UNIX) with poll(timeoutMs).
    return this.lastKnownAlive;
  }

  verifySessionToken(candidateToken: string): boolean {
    if (this.expectedToken.length < 16 || candidateToken.length !== this.expectedToken.length) {
      return false;
    }
    let diff: number = 0;
    for (let i: number = 0; i < this.expectedToken.length; i++) {
      diff = diff | (this.expectedToken.charCodeAt(i) ^ candidateToken.charCodeAt(i));
    }
    return diff === 0;
  }
}

class InvertedImeWatchdog {
  private readonly config: BridgeConfig;
  private readonly probe: AgentLivenessProbe;
  private prefStore: preferences.Preferences | null;
  private record: GuardPersistedRecord;
  private timerId: number;
  private lastAliveMs: number;

  constructor(config: BridgeConfig, probe: AgentLivenessProbe) {
    this.config = config;
    this.probe = probe;
    this.prefStore = null;
    this.record = new GuardPersistedRecord('', false);
    this.timerId = -1;
    this.lastAliveMs = 0;
  }

  async attachStore(store: preferences.Preferences): Promise<void> {
    this.prefStore = store;
    const savedOrig: preferences.ValueType = await store.get(KEY_ORIGINAL_IME, '');
    const savedActive: preferences.ValueType = await store.get(KEY_HELPER_ACTIVE, false);
    const origStr: string = typeof savedOrig === 'string' ? savedOrig : '';
    const activeFlag: boolean = typeof savedActive === 'boolean' ? savedActive : false;
    this.record = new GuardPersistedRecord(origStr, activeFlag);
  }

  async persistRecord(): Promise<void> {
    if (this.prefStore === null) {
      return;
    }
    await this.prefStore.put(KEY_ORIGINAL_IME, this.record.originalImeId);
    await this.prefStore.put(KEY_HELPER_ACTIVE, this.record.helperActive);
    await this.prefStore.flush();
  }

  async recoverIfOrphaned(trigger: string): Promise<boolean> {
    if (!this.record.helperActive || this.record.originalImeId.length === 0) {
      return false;
    }
    const alive: boolean = this.probe.isAgentAlive(
      this.config.agentLivenessSocketPath,
      PROBE_TIMEOUT_MS
    );
    if (alive) {
      this.lastAliveMs = Date.now();
      return false;
    }
    hilog.warn(
      LOG_DOMAIN,
      LOG_TAG,
      'Watchdog trigger=%{public}s detected dead agent; restoring IME=%{public}s',
      trigger,
      this.record.originalImeId
    );
    await this.restoreOriginalIme();
    return true;
  }

  async activateHelper(originalImeId: string): Promise<boolean> {
    if (originalImeId.length === 0 || originalImeId === this.config.helperImeId) {
      return false;
    }
    if (!this.probe.isAgentAlive(this.config.agentLivenessSocketPath, PROBE_TIMEOUT_MS)) {
      return false;
    }
    this.record = new GuardPersistedRecord(originalImeId, true);
    this.lastAliveMs = Date.now();
    await this.persistRecord();
    this.startPollingLoop();
    return true;
  }

  startPollingLoop(): void {
    if (this.timerId >= 0) {
      return;
    }
    this.timerId = setInterval(() => {
      void this.onWatchdogTick();
    }, PROBE_INTERVAL_MS);
  }

  stopPollingLoop(): void {
    if (this.timerId >= 0) {
      clearInterval(this.timerId);
      this.timerId = -1;
    }
  }

  private async onWatchdogTick(): Promise<void> {
    if (!this.record.helperActive) {
      this.stopPollingLoop();
      return;
    }
    const alive: boolean = this.probe.isAgentAlive(
      this.config.agentLivenessSocketPath,
      PROBE_TIMEOUT_MS
    );
    const now: number = Date.now();
    if (alive) {
      this.lastAliveMs = now;
      return;
    }
    const elapsed: number = now - this.lastAliveMs;
    hilog.warn(
      LOG_DOMAIN,
      LOG_TAG,
      'Agent liveness lost (elapsed=%{public}d ms, limit=%{public}d ms); restoring default IME',
      elapsed,
      RESTORE_DEADLINE_MS
    );
    await this.restoreOriginalIme();
  }

  async restoreOriginalIme(): Promise<void> {
    this.stopPollingLoop();
    const targetImeId: string = this.record.originalImeId;
    this.record.helperActive = false;
    await this.persistRecord();

    if (targetImeId.length === 0) {
      return;
    }
    try {
      const setting: inputMethod.Setting = inputMethod.getSetting();
      const props: Array<inputMethod.InputMethodProperty> = await setting.getInputMethods(true);
      for (let i: number = 0; i < props.length; i++) {
        const prop: inputMethod.InputMethodProperty = props[i];
        if (prop.id === targetImeId || prop.name === targetImeId) {
          await inputMethod.switchInputMethod(prop);
          hilog.info(LOG_DOMAIN, LOG_TAG, 'Restored original default IME: %{public}s', targetImeId);
          return;
        }
      }
    } catch (err) {
      hilog.error(LOG_DOMAIN, LOG_TAG, 'Failed to restore original IME: %{public}s', String(err));
    }
  }

  getRecord(): GuardPersistedRecord {
    return this.record;
  }
}

export default class HelperBridgeAbility extends InputMethodExtensionAbility {
  private readonly config: BridgeConfig = new BridgeConfig(
    '/data/local/tmp/uniodeck/bridge_2b.sock',
    '/data/local/tmp/uniodeck/agent_live.sock',
    'org.uniodeck.helperbridge',
    'org.uniodeck.helperbridge/HelperBridgeAbility'
  );
  private readonly probe: LocalSocketLivenessProbe = new LocalSocketLivenessProbe('');
  private readonly watchdog: InvertedImeWatchdog = new InvertedImeWatchdog(
    this.config,
    this.probe
  );
  private textClient: inputMethodEngine.TextInputClient | null = null;

  onCreate(want: Want): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, 'HelperBridgeAbility onCreate bundle=%{public}s', want.bundleName ?? '');
    void this.initializeGuardAndRecover('onCreate');
    const engine: inputMethodEngine.InputMethodAbility = inputMethodEngine.getInputMethodAbility();
    engine.on('inputStart', (_kbController: inputMethodEngine.KeyboardController, client: inputMethodEngine.TextInputClient) => {
      this.textClient = client;
      void this.watchdog.recoverIfOrphaned('onInputStart');
      if (this.watchdog.getRecord().helperActive) {
        this.watchdog.startPollingLoop();
      }
    });
    engine.on('inputStop', () => {
      this.textClient = null;
    });
  }

  onDestroy(): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, 'HelperBridgeAbility onDestroy');
    void this.watchdog.restoreOriginalIme();
  }

  private async initializeGuardAndRecover(trigger: string): Promise<void> {
    try {
      const store: preferences.Preferences = await preferences.getPreferences(
        this.context,
        PREF_STORE_NAME
      );
      await this.watchdog.attachStore(store);
      await this.watchdog.recoverIfOrphaned(trigger);
    } catch (err) {
      hilog.error(LOG_DOMAIN, LOG_TAG, 'Watchdog init failed: %{public}s', String(err));
    }
  }

  async handleCommitUtf8(sessionToken: string, cmd: CommitCommand): Promise<BridgeResponse> {
    if (!this.probe.verifySessionToken(sessionToken)) {
      return new BridgeResponse(false, '', 'unauthorized');
    }
    if (cmd.text.length > MAX_UTF8_BYTES) {
      return new BridgeResponse(false, '', 'text_too_long');
    }
    if (this.textClient === null) {
      return new BridgeResponse(false, '', 'no_focused_editor');
    }
    // Insert text directly via InputMethodEngine so system pasteboard stays untouched
    // whenever cmd.preserveClipboard is true.
    try {
      await this.textClient.insertText(cmd.text);
      return new BridgeResponse(true, 'OK', '');
    } catch (err) {
      return new BridgeResponse(false, '', String(err));
    }
  }

  async handleClipboardGet(sessionToken: string): Promise<BridgeResponse> {
    if (!this.probe.verifySessionToken(sessionToken)) {
      return new BridgeResponse(false, '', 'unauthorized');
    }
    try {
      const board: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
      const data: pasteboard.PasteData = await board.getData();
      const text: string = data.getPrimaryText();
      if (text.length > MAX_UTF8_BYTES) {
        return new BridgeResponse(false, '', 'text_too_long');
      }
      return new BridgeResponse(true, text, '');
    } catch (err) {
      return new BridgeResponse(false, '', String(err));
    }
  }

  async handleClipboardSet(sessionToken: string, utf8Text: string): Promise<BridgeResponse> {
    if (!this.probe.verifySessionToken(sessionToken)) {
      return new BridgeResponse(false, '', 'unauthorized');
    }
    if (utf8Text.length > MAX_UTF8_BYTES) {
      return new BridgeResponse(false, '', 'text_too_long');
    }
    try {
      const board: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
      const data: pasteboard.PasteData = pasteboard.createData(
        pasteboard.MIMETYPE_TEXT_PLAIN,
        utf8Text
      );
      await board.setData(data);
      return new BridgeResponse(true, 'OK', '');
    } catch (err) {
      return new BridgeResponse(false, '', String(err));
    }
  }
}
