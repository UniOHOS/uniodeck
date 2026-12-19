# Tier 2B HelperBridge Local Socket Protocol Specification (v1)

## 1. Transport & Endpoint Isolation

- **Transport**: Local `AF_UNIX` stream socket (`SOCK_STREAM | SOCK_CLOEXEC`).
- **Default Bridge Socket Path**: `/data/local/tmp/uniodeck/bridge_2b.sock` (directory mode `0700`, socket mode `0600`).
- **Agent Liveness Probe Path**: `/data/local/tmp/uniodeck/agent_live.sock` (owned by `device-agent`; vanishes or refuses connections immediately when `device-agent` exits, crashes, or receives `SIGKILL`).
- **State Persistence**: ArkTS `HelperBridgeAbility` persists `orig_default_ime` and `helper_active` in `@ohos.data.preferences` store `uniodeck_ime_guard_state`; the C11/Rust host watchdog and simulator persist `ORIG=` / `HELPER_ACTIVE=` to `ime_guard.state` (mode `0600`, atomic `.tmp` + `fsync` + `rename`).

## 2. Anti-Forgery Authentication

Every inbound connection to `bridge_2b.sock` is validated in two layers before any verb is executed:

1. **Kernel Peer Credential Gate (`SO_PEERCRED`)**:
   - Accept only callers whose `cred.uid` is in `{0, 2000, bridge_own_uid}`.
   - Any other UID is closed immediately without returning protocol banners.
2. **Per-Session Shared Secret Handshake (`AUTH`)** *(frozen wire grammar; implemented in the Rust host adapter and `verifySessionToken()` in `HelperBridgeAbility.ets`; the current C11 client in `device-agent/src/bridge_2b_client.c` does not yet send `AUTH <token>`)*:
   - When `device-agent` starts a Tier 2B session, it writes a fresh 32-byte random hex token (`64` lowercase hex chars) to a `0600` token file readable only by the authorized peer pair.
   - The client MUST send `AUTH <token>\n` as the first line on a connection whenever token authentication is enabled:
     - Request: `AUTH <16..128 URL-safe ASCII token>\n`
     - Response (valid): `OK\n`
     - Response (invalid): `ERR unauthorized\n` (server immediately closes connection)
   - Connections that omit `AUTH` when required receive `ERR auth_required\n` and are closed immediately.
   - Constant-time byte comparison MUST be used when comparing tokens.

## 3. Command Wire Grammar

All commands are UTF-8 line-delimited (`\n`) headers optionally followed by an exact byte-counted raw UTF-8 body. Maximum text payload size is **`4096` bytes** (C11 `UD_BRIDGE_2B_MAX_TEXT` / ArkTS `MAX_UTF8_BYTES`).

Implementation status across components:
- `PING`, `COMMIT_UTF8`, `CLIP_GET`, `CLIP_SET`: implemented in `device-agent/src/bridge_2b_client.c` and the Rust host adapter (`adapters/generic-ohos/src/lib.rs`); `HelperBridgeAbility.ets` provides the corresponding ArkTS handler methods (`handleCommitUtf8`, `handleClipboardGet`, `handleClipboardSet`) without a native socket parser yet.
- `AUTH`, `STATUS`, `RESTORE_IME`: frozen wire grammar implemented in the Rust host adapter (and token verification / IME restore helper methods in `HelperBridgeAbility.ets`); not yet emitted by `device-agent/src/bridge_2b_client.c`.

### 3.1 `PING`
Probes HelperBridge liveness.
- Request: `PING\n`
- Response: `PONG\n`

### 3.2 `COMMIT_UTF8`
Commits arbitrary UTF-8 (including CJK and multi-codepoint Emoji) directly into the focused text field through `inputMethodEngine.TextInputClient.insertText()`.
- Request:
  ```text
  COMMIT_UTF8 <preserve_clipboard:0|1> <byte_len>\n
  <exactly byte_len raw UTF-8 bytes>
  ```
- Rules:
  - `byte_len` MUST be `0..=4096`.
  - When `preserve_clipboard == 1`, the bridge MUST NOT read, modify, or clear the system pasteboard.
  - The bridge validates UTF-8 integrity before calling `insertText()`.
- Response:
  - Success: `OK\n`
  - Failure: `ERR <reason>\n` (e.g. `ERR invalid_utf8`, `ERR text_too_long`, `ERR no_focused_editor`, `ERR agent_unhealthy`)

### 3.3 `CLIP_GET`
Reads the current plain-text system pasteboard content.
- Request: `CLIP_GET\n`
- Response:
  - Success:
    ```text
    OK <byte_len>\n
    <exactly byte_len raw UTF-8 bytes>
    ```
  - Failure: `ERR <reason>\n` (e.g. `ERR permission_denied`, `ERR empty_or_non_text`)

### 3.4 `CLIP_SET`
Writes UTF-8 plain text into the system pasteboard.
- Request:
  ```text
  CLIP_SET <byte_len>\n
  <exactly byte_len raw UTF-8 bytes>
  ```
- Rules: `byte_len` MUST be `0..=4096`.
- Response: `OK\n` or `ERR <reason>\n`.

### 3.5 `STATUS` *(frozen wire grammar; implemented in Rust host adapter, not yet emitted by C11 client)*
Reports the current inverted watchdog state.
- Request: `STATUS\n`
- Response:
  ```text
  OK active=<active_ime_id> orig=<original_ime_id> helper_active=<0|1>\n
  ```

### 3.6 `RESTORE_IME` *(frozen wire grammar; implemented in Rust host adapter, not yet emitted by C11 client)*
Explicitly triggers immediate restoration of the persisted original default IME.
- Request: `RESTORE_IME\n`
- Response: `OK\n` or `ERR <reason>\n`.

## 4. Inverted Watchdog Contract (`<= 300 ms` SLA)

Persisted state format:
- **C11 host watchdog / simulator (`ime_guard.state`, mode `0600`)**:
  ```text
  ORIG=<original_default_ime_id>
  HELPER_ACTIVE=<0|1>
  ```
- **ArkTS `HelperBridgeAbility` (`@ohos.data.preferences` store `uniodeck_ime_guard_state`)**:
  - `orig_default_ime`: `string` (original default IME ID)
  - `helper_active`: `boolean` (`true` while `HelperBridgeAbility` is active, cleared to `false` on restore)

Mandatory recovery triggers inside `HelperBridgeAbility`:

| Failure Mode | Detection Mechanism | Required Outcome | Latency SLA |
| :--- | :--- | :--- | :--- |
| Normal disconnect | Explicit `RESTORE_IME` or agent socket close | Switch back to `orig_default_ime` (C11: `ORIG`), set `helper_active = false` (C11: `HELPER_ACTIVE=0`), clipboard untouched | `<= 300 ms` |
| HelperBridge crash | `onCreate()` reads `helper_active = true` (C11: `HELPER_ACTIVE=1`) from `@ohos.data.preferences` store `uniodeck_ime_guard_state` (C11: `ime_guard.state`) and probes agent socket | If agent absent, switch back to `orig_default_ime` (C11: `ORIG`) immediately and set `helper_active = false` (C11: `HELPER_ACTIVE=0`) | `<= 300 ms` |
| `device-agent` `SIGKILL` | `50 ms` periodic probe to `agent_live.sock` fails (`ECONNREFUSED` / `ENOENT` / `40 ms` timeout) | Autonomous switch back to `orig_default_ime` (C11: `ORIG`), set `helper_active = false` (C11: `HELPER_ACTIVE=0`) | `<= 300 ms` |
| Device reboot | First `onCreate()` / `onInputStart()` after boot finds `helper_active = true` (C11: `HELPER_ACTIVE=1`) and absent volatile `agent_live.sock` | Autonomous switch back to `orig_default_ime` (C11: `ORIG`), set `helper_active = false` (C11: `HELPER_ACTIVE=0`) | `<= 300 ms` |
