# UnioDeck Tier 2B Optional HelperBridge HAP (Reference Implementation)

`HelperBridgeAbility` is an **optional**, explicitly user-installed HarmonyOS / OpenHarmony `InputMethodExtensionAbility` companion for UnioDeck's **Tier 2B** portable mode.

## Why Tier 2B Is Optional

Unmodified HarmonyOS devices already work out of the box in **Tier 2A** zero-install mode (`/system/bin/uitest`, `/system/bin/uinput`, `/system/bin/snapshot_display`, `/system/bin/wukong`), which covers:
- Deduplicated primary display snapshots (`1 fps` idle, `5-10 fps` input burst)
- Touch, swipe, scroll, keycode injection, and printable 7-bit ASCII text input
- UI layout hierarchy dumps and `hilog` collection

However, unmodified retail images restrict two capabilities for shell-launched agents:
1. Direct non-ASCII UTF-8 / CJK / Emoji text injection without an Input Method Engine.
2. Bidirectional pasteboard access (`ohos.permission.READ_PASTEBOARD`).

Installing the optional HelperBridge HAP unlocks UTF-8 / Emoji commit and non-destructive clipboard sync without modifying any system partition.

## Inverted `<= 300 ms` Self-Healing IME Watchdog

A classic failure mode of remote IME bridges is leaving the user stuck on a headless helper keyboard if the host disconnects, `device-agent` receives `SIGKILL`, or the phone reboots.

UnioDeck eliminates this by placing the watchdog **inside `HelperBridgeAbility` itself**:
1. Before switching active input method to `HelperBridgeAbility`, the bridge durably persists the original default IME and active flag:
   - **C11 host watchdog / simulator (`bridge_2b_client.c`)**: atomically writes `ORIG=<original_default_ime>` and `HELPER_ACTIVE=1` via `.tmp` + `fsync` + `rename` (mode `0600`).
   - **ArkTS `HelperBridgeAbility`**: persists `orig_default_ime` and `helper_active` in `@ohos.data.preferences` store `uniodeck_ime_guard_state` (flushed before activating).
2. On `onCreate()`, `onInputStart()`, and every `50 ms` timer tick, `HelperBridgeAbility` probes the local `device-agent` liveness Unix Domain Socket with a strict `<= 40 ms` timeout.
3. If the probe fails (normal disconnect, bridge crash recovery, agent `SIGKILL`, or device reboot), `HelperBridgeAbility` autonomously switches the system input method back to the persisted original IME (`orig_default_ime` / `ORIG`) within **`<= 300 ms`** and clears the active flag (`helper_active = false` / `HELPER_ACTIVE=0`).
4. All UTF-8 commits invoke `inputMethodEngine.TextInputClient.insertText()` directly and never overwrite the system pasteboard when `preserve_clipboard=1`.

## Security & Anti-Forgery Model

- The local Unix Domain Socket lives inside a `0700` private directory with socket mode `0600`.
- Peer credentials (`SO_PEERCRED`) restrict connections to `uid == 0` (root), `uid == 2000` (shell), or the bridge's own UID.
- Sensitive operations require a per-session anti-forgery `AUTH <token>` handshake using a 256-bit random hex token exchanged through a `0600` rendezvous file, preventing unauthorized local apps from injecting keystrokes or reading clipboard contents.
- **Current implementation note**: the Rust host adapter (`adapters/generic-ohos/src/lib.rs`) implements the `AUTH <token>` handshake, whereas the current C11 client (`device-agent/src/bridge_2b_client.c`) does not yet send `AUTH <token>` before `COMMIT_UTF8`, `CLIP_GET`, or `CLIP_SET`.

## Packaging Status

This directory delivers the frozen local socket protocol specification (`protocol.md`) and strict ArkTS reference source (`ets/HelperBridgeAbility.ets`). On-device HAP compilation and signing are deferred to the target device deployment window.
