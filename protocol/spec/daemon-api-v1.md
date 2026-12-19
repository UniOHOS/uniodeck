# UnioDeck Local Daemon Control-Plane API Specification (v1.2)

## 1. Runtime State, Profiles & Scoped Authentication

*   **Explicit Runtime Profiles** (bare `uniodeckd` with no mode flag ALWAYS refuses startup):
    *   `offline-simulation-v2` (`--offline-workbench` or `--sim-device <id>`): Pure in-memory simulation; zero physical discovery, zero `hdc`/`fastboot`/serial execution; all device snapshots carry `simulated: true` and `live_read: false`; wildcard `"*"` enumeration is rejected. Passing `--registry-path`, `--device-lock-path`, or `--idle-exit-secs` is rejected.
    *   `live-dev-v2` (`--live-dev` with optional `--registry-path`, `--device-lock-path`, `--idle-exit-secs`): Physical development control plane with controlled discovery (`discovery.rs`), live `DeviceShellExecutor::Hdc`/agent/telemetry pipelines, read-only `RegistryWatcher`, and non-intrusive `/proc/locks` collaborative flock inspection; physical devices report `simulated: false` and `live_read: true`; supports desktop human local identity (`desktop:human-<pid>`), hold-lock `uniodeck-mcp` on-demand autostart with idle-exit watchdog cleanup, and authorized device enumeration.
*   `GET /api/v1/health` JSON responses (unified schema):
    *   Offline profile (`offline-simulation-v2`):
        ```json
        {
          "ok": true,
          "version": "0.1.0",
          "profile": "offline-simulation-v2",
          "physical_stall_detected": false,
          "physical_display_stall_count": 0
        }
        ```
    *   Live profile (`live-dev-v2`):
        ```json
        {
          "ok": true,
          "profile": "live-dev-v2",
          "mode": "live-dev",
          "version": "0.1.0",
          "physical_stall_detected": false,
          "physical_display_stall_count": 0
        }
        ```
*   State directory override: `UNIODECK_STATE_DIR` (default: `$HOME/.local/state/uniodeck`).
*   Large temporary directory override: `UNIODECK_TMP_DIR` (default: `$UNIODECK_STATE_DIR/tmp`; NEVER `/tmp` or `/dev/shm`).
*   External registry override: `UNIODECK_REGISTRY_PATH` (read-only `O_RDONLY | O_NOFOLLOW` `SESSION-REGISTRY.md` path).
*   External advisory lock override: `UNIODECK_DEVICE_LOCK_PATH` (read-only `/proc/locks` target flock file).
*   Runtime file: `$UNIODECK_STATE_DIR/daemon.json` (`0600` file inside `0700` directory):
    ```json
    {
      "pid": 12345,
      "bind_addr": "127.0.0.1:47291",
      "human_token": "<64-hex-256bit>",
      "agent_token": "<64-hex-256bit>",
      "started_at_ms": 1765317000000,
      "version": "0.1.0"
    }
    ```
*   **Role Enforcement**:
    *   `human_token`: Human interactive controls including takeover, handback, and force-unlock (in `offline-simulation-v2` applies only to simulated devices; in `live-dev-v2` uses local identity such as `desktop:human-<pid>`).
    *   `agent_token`: Used by `uniodeck-mcp` and `python-sdk`; mutation endpoints require `X-UnioDeck-Caller: <session_id>` and are strictly gated by `LeaseGate` + read-only `ExternalLeaseProvider` + read-only `/proc/locks` flock conflict detection.
*   **HTTP Error Format** (`application/json`):
    ```json
    { "code": "ERR_PAUSED_BY_HUMAN_TAKEOVER", "message": "Human takeover active", "retryable": true }
    ```
    *   `401 Unauthorized`: Invalid or missing Bearer token, or missing/ambiguous caller on a targeted status GET.
    *   `403 Forbidden`: `agent_token` attempting human-only endpoint, external lease held by another session or parse error (`ERR_LEASE_HELD_BY_OTHER`), or unsynchronized OS advisory flock held while registry is `IDLE` (`ERR_EXTERNAL_FLOCK_CONFLICT`).
    *   `423 Locked`: AI mutation blocked by `LeaseGate` (`ERR_PAUSED_BY_HUMAN_TAKEOVER` or `ERR_DRAINING_ATOMIC`).

## 2. HTTP REST Endpoints (`/api/v1`)

*   `GET /api/v1/health` -> unauthenticated loopback liveness; returns the profile-specific JSON schema defined in Section 1 (`ok`, `version`, `profile`, optional `mode`, `physical_stall_detected`, `physical_display_stall_count`).
*   `GET /api/v1/devices` -> in `offline-simulation-v2`: isolated snapshots only (`live_read=false`); in `live-dev-v2` (with valid caller/Bearer): live device list with per-device `simulated`/`live_read`, `physical_display_health`, and `physical_stall_detected`.
*   `GET /api/v1/devices/{id}/status` -> single device detail + telemetry snapshot (`live_read=false` in `offline-simulation-v2`; `live_read=true` for connected physical targets in `live-dev-v2`) + L1 `physical_display_health` (`status`: `unverified | healthy | degraded | physical_display_stall`, `stall_detected`, `suspected_layer`: `none | kernel_dpu_dsi | composer_vdi | render_service_physical | unknown`, counters, `reasons`, `recent_evidence`), `physical_stall_detected`, and `stream_stats` (`sample_seq`, `sampled_at_ms`, `stream_epoch`, `sample_window_ms`, `video_valid`, `audio_valid`, `stale`, `inbound_bitrate_kbps`, `frame_interval_ms_x10`, `inbound_frames_total`, `audio_inbound_kbps`, `audio_inbound_frames_per_sec`, `audio_inbound_frames_total`).
*   `POST /api/v1/devices/{id}/capture` -> `{ "display_id": 0, "include_ui_tree": false }` -> `{ "image_path": "...", "image_url"?: "...", "ui_tree_path": null, "width": <pixel_w>, "height": <pixel_h>, "privacy_blanked": false, "visual_anomaly": null }` (when `privacy_blanked=true`, on-disk PNG IHDR dimensions MUST match `width`/`height`).
*   `GET /api/v1/devices/{id}/captures/{filename}` -> Bearer-authenticated single-segment image preview (`[A-Za-z0-9._-]+`, max `160` chars, no `/` / `\` / `..`, `.png`/`.jpg`/`.jpeg` only, `O_NOFOLLOW | O_NONBLOCK`, `<= 16 MiB`); returns raw `image/png` or `image/jpeg` bytes.
*   `GET /api/v1/devices/{id}/ui-tree` -> query params `query?`, `max_nodes?` -> `{ "summary": {...}, "total_nodes": <usize>, "matched_nodes": [...], "full_json_path": "...", "privacy_blanked": bool }`.
*   `POST /api/v1/devices/{id}/ui-act` (`LeaseGate`-gated) -> `{ "action": "tap|double_tap|long_press|swipe|key|utf8_text|clipboard_get|clipboard_set|wait_element", ... }` -> `{ "ok": bool, "elapsed_ms": u64, "text"?: "...", "error_code"?: "...", "detail"?: "..." }`.
*   `POST /api/v1/devices/{id}/shell` (`LeaseGate`-gated) -> `{ "command": "...", "timeout_ms": 15000 }` -> `{ "exit_code": 0, "stdout_summary": "...", "stderr_summary": "...", "full_output_path": "...", "timed_out": bool }`.
*   `GET /api/v1/devices/{id}/logs` -> query params `before_seq` (exclusive upper bound for older history pages), `sources`, `since_ms`, `until_ms`, `min_level`, `keyword`, `regex` (`true` compiles bounded regex; invalid pattern returns `400 ERR_INVALID_REGEX`), `exclude` (comma-separated case-insensitive line exclusion terms), `exclude_tag` (tag-only case-insensitive exclusion), `tag`, `pid`, `domain`, `limit` (clamped `1..=1000`, default `250`) -> `{ "total_matched": N, "limited_count": N, "next_before_seq": u64 | null, "count": N, "entries": [{ ..., "pid"?: u32, "tid"?: u32, "domain"?: string, "tag"?: string }], "truncated": bool, "spill_path": "..." | null }`.
*   `GET /api/v1/devices/{id}/faultlogs?limit=50` -> strictly read-only authenticated listing of `/data/log/faultlog/faultlogger` entries matching `^(cppcrash|jscrash|appfreeze|sysfreeze|sanitizer)-` (deterministic simulated fixtures in `offline-simulation-v2` with `simulated: true, live_read: false`) -> `{ "device_id", "live_read", "simulated", "entries": [{ "id", "filename", "fault_type", "process_name", "pid", "timestamp_text", "size_bytes", "summary" }] }`.
*   `GET /api/v1/devices/{id}/faultlogs/{filename}` -> strictly read-only authenticated body reader; validates `{filename}` against `^[A-Za-z0-9._-]+$` without `..` or forbidden segments (returns `400` on invalid syntax, `404` if missing), truncates safely at `256 KiB`, and redacts PII via `uniodeck_core::redactor` -> `{ "device_id", "live_read", "simulated", "filename", "fault_type", "process_name", "size_bytes", "truncated", "content" }`.
*   `GET /api/v1/devices/{id}/pstore` -> strictly read-only authenticated reader of `/sys/fs/pstore/` (`console-ramoops*`, `dmesg-ramoops*`, `pmsg-ramoops*`, `<= 128 KiB` per file, redacted via `uniodeck_core::redactor`); injects non-empty last-boot key snippets into `LogSource::Pstore` on online initialization and archives them into 60-second forensic bundle `SUMMARY.md` + `redacted_shareable/pstore_boot_redacted.log` -> `{ "device_id", "live_read", "simulated", "available", "boot_epoch": u64, "pstore_read": bool, "kmsg_live": bool, "files": [{ "filename", "size_bytes", "truncated", "content" }] }`.
*   `POST /api/v1/devices/{id}/forensic-bundle` -> `{ "window_sec": 60, "reason": "..." }` -> `{ "partial": bool, "bundle_id": "...", "bundle_dir": "...", "summary_path": "...", "summary_markdown": "...", "shareable_dir": "...", "raw_private_dir": "...", "sha256sums_path": "...", "outer_sha256sums_hash": "...", "privacy_blanked_intervals": <usize>, "ring_empty_reason"?: "...", "redaction_timeline_path": "...", "redaction_timeline": {...}, "physical_display_health": {...}, "physical_stall_detected": bool, "physical_optical_summary"?: {...} }` (also archives `physical_display_health.json` and optional `physical_optical_loopback.json` in both `raw_private/` and `redacted_shareable/`, plus optional `raw_private/pstore_boot.log` and `redacted_shareable/pstore_boot_redacted.log`, and appends summary sections to `SUMMARY.md`).
*   `GET /api/v1/physical/cameras` -> `{ "cameras": [{ camera_id, fingerprint, name, backend, device_path, available }] }` (strictly read-only `/sys/class/video4linux` sysfs scan; returns `[]` when no camera is attached).
*   `GET /api/v1/devices/{id}/physical/calibration` -> `{ "calibrated": bool, "calibration": {...} | null }`.
*   `POST /api/v1/devices/{id}/physical/calibration` -> `{ "camera_id"?: string, "quad": { tl, tr, br, bl }, "target_width"?: int, "target_height"?: int }` -> validates strict convex quad (`area >= 2%`) and persists to `$UNIODECK_STATE_DIR/physical_calibration.json` (`0600`).
*   `DELETE /api/v1/devices/{id}/physical/calibration` -> removes stored calibration for `device_id` (optionally scoped to `?camera_id=`).
*   `POST /api/v1/devices/{id}/physical/snapshot` -> `{ "camera_id"?: string, "compare_virtual"?: bool, "display_id"?: 0|1 }` (`compare_virtual` defaults to `true`) -> captures & perspective-rectifies physical frame (`0600` PNGs under `$UNIODECK_STATE_DIR/captures/`), evaluates exposure-normalized `norm_ssim` / `edge_ncc` / `dhash_hamming` / temporal freeze, returns 4-quadrant `verdict` (rejects with `403 ERR_PRIVACY_PROTECTED` when privacy blanked / `FLAG_SECURE`).
*   `GET /api/v1/devices/{id}/physical/frame` -> query `?camera_id=&rectified=true|false` -> returns single `image/png` frame (or `403 ERR_PRIVACY_PROTECTED` / `404 ERR_OPTICAL_CAMERA_UNAVAILABLE`).
*   `GET /api/v1/devices/{id}/physical/stream` -> query `?camera_id=&rectified=true|false&fps=5` -> on-demand `multipart/x-mixed-replace` stream (0 subscribers => 0 `ffmpeg` processes).
*   `POST /api/v1/devices/{id}/lifecycle` (`LeaseGate` atomic-gated) -> `{ "op": "flash_validate|flash_exec|reboot|wait_substate|stage1_read|stage1_exec|ms_bind|power_guard", ... }`.
*   `POST /api/v1/devices/{id}/takeover` (`human_token` only) -> transitions `LeaseGate` to `DRAINING_ATOMIC` / `HUMAN_OWNED`.
*   `POST /api/v1/devices/{id}/handback` (`human_token` only) -> `{ "note": "..." }` -> returns `HumanInterventionSummary`.
*   `POST /api/v1/devices/{id}/force-unlock` (`human_token` only) -> optional `{ "reason"?: string }` (defaults to `"operator force-unlock"`) -> `{ "ok": true, "gate_state": "...", "external_lease": {...}, "summary": {...} | null }`.
*   `GET /api/v1/devices/{id}/takeover` -> `{ "device_id": "...", "live_read": <bool>, "gate_state": "STANDALONE_IDLE|AI_ACTIVE|DRAINING_ATOMIC|HUMAN_OWNED", "active_atomic_ops": <usize>, "external_lease": {...}, "external_flock"?: {...}, "last_summary": {...} | null }`.
*   `POST /api/v1/devices/{id}/regression` -> runs YAML suite, persists run in SQLite WAL.
*   `GET /api/v1/baselines/diff` -> query `device_id`, `baseline_build`, `candidate_build` -> structured diff & verdict (`PASS|WARN|REGRESSION|INCONCLUSIVE`).
*   `GET /api/v1/hil/status` & `POST /api/v1/hil/control` -> `{ "op": "status|set_usb_route|set_pd_profile|vbus_power_cycle|read_power|emergency_cutoff|reset_cutoff|inject_fault", ... }`.

## 3. WebSocket Endpoint (`/ws/v1/devices/{id}`)

*   **Origin Validation**: Strict exact match against `http://127.0.0.1:<daemon_port>`, `http://localhost:<daemon_port>`, `http://[::1]:<daemon_port>`, `tauri://localhost`, `http://tauri.localhost`, `https://tauri.localhost`, or explicitly registered local UI port origins. Arbitrary loopback ports are rejected.
*   **First-Frame Authentication (2-second timeout)**: Because standard browser WebSockets cannot set `Authorization` headers, the client MUST send an auth JSON frame within `2000 ms` of open:
    ```json
    {
      "type": "auth",
      "token": "<human_token|agent_token>",
      "role": "control|spectator",
      "codecs": ["webcodecs-h264", "mse-fmp4-h264", "webgl-yuv420p", "mjpeg"],
      "log_events": false,
      "caller_session_id": "<optional>",
      "lockscreen_preview": true
    }
    ```
    *   `log_events` (optional, default `false`): when `true`, streams structured JSON log events matching the HTTP log schema instead of binary mux frames.
    *   `caller_session_id` (optional): explicit caller identity associated with the WebSocket session.
    *   `lockscreen_preview` (optional, default `true` for `human_token`; forced `false` for `agent_token`): human-only loopback preview toggle.
    Daemon validates token + role (`spectator` disables all input injection) and replies:
    ```json
    {
      "type": "auth_ok",
      "negotiated_video": "raw-nal|fmp4-lowlatency|yuv420p-webgl|mjpeg-delta",
      "codec": "<optional mime>",
      "gate_state": "...",
      "external_lease": {...},
      "capabilities": {...},
      "privacy_state": {...},
      "telemetry": {...},
      "stream_source": "...",
      "lockscreen_preview": true,
      "physical_display_health": {...},
      "physical_stall_detected": false,
      "stream_stats": {...}
    }
    ```
    *   `lockscreen_preview` reflects the effective setting (`true` by default for `human_token` when omitted; always `false` for `agent_token`).
    *   Standalone browser & desktop UI: `uniodeck --caller-session-id "$UNIODECK_CALLER_SESSION_ID" ui` (or standalone `uniodeck-desktop`, which defaults to `desktop:human-<pid>` in `live-dev-v2`) prints/loads `http://127.0.0.1:<port>/#token=<human_token>&caller=<percent_encoded_session>`; `ui-web` reads `window.location.hash` on load, stores token strictly in memory, and immediately clears the URL hash via `history.replaceState`.
*   **WebSocket Multiplexing**:
    *   Text frames: JSON control/status/log/takeover notifications (JSON telemetry snapshots are embedded in `auth_ok` and status payloads rather than pushed as standalone text frames), plus `physical_display_health` alerts (`{ "type": "physical_display_health", "device_id": "...", "physical_display_health": {...}, "physical_stall_detected": bool }`) when physical output degrades, stalls, or recovers.
    *   Binary frames: Exact 16-byte `mux-frame-v1` header + payload for video (`CH_VIDEO_PRIMARY`, `CH_VIDEO_SECONDARY`), audio (`CH_AUDIO`), input (`CH_INPUT`), telemetry (`CH_TELEMETRY`), and logs (`CH_LOGS` when `log_events` is `false`).

## 4. `HumanInterventionSummary` Schema (Zero Password Data)

```json
{
  "device_id": "...",
  "started_at_ms": 1765317100000,
  "ended_at_ms": 1765317145000,
  "duration_ms": 45000,
  "substate_before": "HMOS_ONLINE",
  "substate_after": "HMOS_ONLINE",
  "non_secret_input_count": 14,
  "privacy_blanked_intervals": 1,
  "window_transitions": ["com.ohos.launcher", "com.ohos.settings"],
  "human_note": "Checked notification animation"
}
```

## 5. Supervised In-Process Read Host

*   **Caller Header Discipline**:
    *   Under `offline-simulation-v2`, the daemon runs strictly in isolated simulation (see Section 1 for `live-dev-v2`). Both single-device status and takeover `GET` requests require exactly one `Authorization` header and one `X-UnioDeck-Caller` header for **either** role, with no query parameters.
    *   Caller values must be visible ASCII, untrimmed, without commas or trailing colons. Placeholder identities (`agent-readonly`, `human-operator`, `uniodeck-cli`, `py-sdk-<digits>`) and requests omitting `X-UnioDeck-Caller` are rejected. Transport-level whitespace normalization may precede the HTTP header map, and caller declarations never grant physical access.
*   **In-Process Host API (`uniodeck_daemon::managed_status::SupervisedHost`)**:
    *   Available in the Linux adapter build only; do **not** mount it on the HTTP router. No public endpoint provisions its supervisor, transport owner, or authoritative store.
    *   A trusted supervisor constructs one reader with the independently verified physical entity, task, original registry path, recovery directory, and distinct role tokens, launching it with an owner-only `mpsc::Sender<Challenge>` retained inside the owner process.
    *   Construct a `GET Request<()>` carrying the exact two headers above and one of:
        *   `/supervised/v1/devices/{entity}/power?preflight=true` (scope `status.preflight`): opens no stream; verifies current authorization and recovery checks only; returns empty samples.
        *   `/supervised/v1/devices/{entity}/power` (scope `status.dual`): authorizes one authenticated open and two fixed reads; returns two nonce-framed power observations with start/finish milliseconds separated by at least 3 seconds (`PANEL_ON`/`PANEL_OFF` describes DPMS only).
*   **Execution & Verification Contract**:
    *   Invoke `host.preflight(transaction, request)` or `host.sample(transaction, request, opener)` on a dedicated blocking thread using a fresh owner-issued UUID and strictly increasing revision per call.
    *   `sample` always executes full admission and internal preflight within its own operation. The `FnOnce` opener must consume its `OpenPermit` to open only that peer and return the verified entity plus a new exclusive raw `UnixStream` (never capture a pre-opened stream or probe other targets).
    *   Enforce bounded authentication time, echo disabled, deduplication by transaction, and drain on cancellation. Disallow discovery, implicit startup, retries, multiplexing, and agent installation; a local serial selector alone never authenticates a device.
    *   Match every `Challenge` to the independently authenticated transaction, entity, and exact scope, replying once with newly verified `ReadEvidence` and the independent `Anchor`. Verify continuous ownership, cancellation, trusted time, current original version/full digest, exact Home terms, and executor role at every challenge.
    *   Stop replying on uncertainty, retain the lock until the frame drains, enforce anti-replay revisions across restarts outside the process, and record the transaction, scope, revision, original SHA-256, history BLAKE2b, and samples in the trusted audit trail. Neither a serialized result nor an earlier preflight authorizes another read.
    *   On a failed supervised operation, keep exclusion active until the owner independently confirms safe drain, continuity, and journal reconciliation. Never derive a clean anchor from a directory or historical outcome, and never reinitialize as a retry mechanism.

## 6. Evidence, Outcome & Regression Invariants

### 6.1 Offline Simulation & Suite Execution Rules

*   Under `offline-simulation-v2`, `GET /api/v1/health` advertises `profile: "offline-simulation-v2"`, device snapshots report `simulated=true` and `live_read=false`, and only `--offline-workbench` or `--sim-device ID` are accepted. Human pause may only tighten access.
*   Simulated regression suites use either a single filename under the private state directory's `suites` subdirectory or inline `suite_yaml`. A nonempty `steps` list (two-space list indentation, four-space property indentation) may include `sleep` (with only `duration_ms`) and must include a supported telemetry assertion.
*   The simulation battery profile covers only `assert_telemetry` with one `min_soc_pct` decimal field (`0..=100`). Only a battery model sampled during the run may emit `capture.source = "battery-model-in-run-v1"`, included in the result commitment; never relabel earlier observations or treat default temperature, display power, or brightness as coverage.
*   Caller-supplied results, unknown actions, ambiguous keys, missing samples, and nonpositive elapsed time cannot certify a run. Missing evidence and pending recovery block comparable success.
*   Ordered capture plans contain `(action, name, fields)` triples; stage tuples contain `(boot_index, source, destination, elapsed_ms)`. Unique samples carry milli-units, wall ms, positive PTS in microseconds, and display ID, with sample wall times bounded inside capture start and end.
*   The SHA-256 result commitment covers the ordered fields in `uniodeck_core::outcome::commitment` with recursively sorted JSON keys and no whitespace (a consistency check on protected records, never a cryptographic signature).
*   Only one evidenced `REBOOTING_WAIT` to `HMOS_ONLINE` interval with a corresponding `cold_boot` action and a primary FPS sample supports performance comparison. Context fields (SOC, battery voltage) and suite wait time are excluded; missing, conflicting, or stale evidence yields `INCONCLUSIVE`.

### 6.2 Bootstrap, Embedders & Workbench Selection

*   UI launchers require an explicit current `namespace:session` (`UNIODECK_CALLER_SESSION_ID`, or `desktop:human-<pid>` for local human desktop sessions under `live-dev-v2`). Empty segments, commas, non-graphic bytes, and implicit identities are rejected. Use `DaemonRuntimeInfo::ui_bootstrap_for`; the argument-free helper returns an empty string and records refusal.
*   Desktop and standalone UI bootstrap require an explicit expected profile (`offline-simulation-v2` when offline, `live-dev-v2` by default for `--live-dev`). A live PID with unavailable or incompatible health blocks automatic replacement.
*   On any health mismatch or malformed takeover snapshot, the UI discards its view, closes the session, and stops reconnecting until explicit bootstrap. Healthy active selections do not poll health periodically.
*   Embedders register isolated devices with `register_simulated_device` or repeatable battery sampling with `register_offline_model` (`model_next_battery` sets the next local run parameters). Deprecated agent attachment/runtime APIs are replaced by fallible `try_set_agent_session` and `try_enable_live_agent_runtime`. Under `offline-simulation-v2`, only the simulated shell variant is enabled; no system discovery driver, physical agent launcher, installer, or auto-reconnect runs.
*   Only initial bootstrap may default to the first valid device; refreshes preserve the selected `device_id` even if list order changes. Empty, denied, malformed, or duplicate lists, or loss of the selected ID, clear the workbench.
*   For CLI `devices status`, `recovery status`, `takeover status`, and `ui`, pass `--caller-session-id` explicitly.

### 6.3 `DiffVerdict::Inconclusive` & `MetricPolarity::ContextOnly`

*   `DiffVerdict` has four variants (`Pass`, `Warn`, `Regression`, `Inconclusive`); consumers must match all four explicitly (`E0004` otherwise). `MetricPolarity::ContextOnly` must be handled separately from `HigherIsBetter` and `LowerIsBetter`, and unknown verdicts must never be coerced to `PASS`.

```rust
use uniodeck_core::DiffVerdict;

fn classify(x: DiffVerdict) -> u8 {
    match x {
        DiffVerdict::Pass => 0,
        DiffVerdict::Warn => 1,
        DiffVerdict::Regression => 2,
        DiffVerdict::Inconclusive => 3,
    }
}

#[test]
fn missing_evidence_blocks_acceptance() {
    assert_eq!(classify(DiffVerdict::default()), 3);
}
```

*   Call `outcome::checked_diff` with the requested device and builds, and accept only `ok=true`. Rejected comparisons retain original diagnostics in `reported_verdicts` (overall canonical, performance, optional overall alias) and per-row `reported_verdict`; any supplied values of those keys are untrusted `wire_reported_*` data.
*   Independent candidate crash evidence can block acceptance even when performance evidence is missing. Canonical metric/stage rows stay separate from the daemon `metrics` projection; extra aliases, conflicting flags, errors, truncation, or prefilled `reported_*` labels preclude a performance verdict.

### 6.4 Python Import & Snapshot Validation Rules

*   The Python importer rejects an entire malformed batch with `ValueError`. Supply either a nonempty `metrics` list or numeric mappings with optional value envelopes (never mixed), using JSON numbers, explicit boolean direction, nonnegative integer display IDs, unique `(metric, display)` pairs, and nonnegative integer fault counts.
*   Use dotted ASCII metric segments (letters, digits, underscores, internal hyphens); the leaf determines FPS / cold-boot bounds and direction (cold boot lower-is-better, FPS higher-is-better, matching units). SOC and battery voltage are context only. Missing direction on an unclassified custom metric yields `INCONCLUSIVE`. Reject mixtures of a metric and its subpaths, duplicate paths on the same display, and conflicting case variants.
*   Historical response rows lacking runs and capture commitments are diagnostic only.
*   A status snapshot must identify the requested device with defined `substate` and `lease_state`; nested `device` copies must agree with outer fields and telemetry. A takeover snapshot requires `gate_state` (`STANDALONE_IDLE`, `AI_ACTIVE`, `DRAINING_ATOMIC`, `HUMAN_OWNED`) and `external_lease.state` (`unlocked`, `held_by_self`, `held_by_other`, `parse_error_fail_closed`; uppercase spellings plus `UNCLAIMED` and `PARSE_ERROR` remain readable without granting authority). Never embed a `device` copy inside `takeover`.
*   A WebSocket `device_status` message requires `device.device_id`, `device.lease_state`, and `device.substate` (outer ID optional on the device-bound stream). Partial `lease_gate` or `takeover` events may omit `external_lease` or `gate_state`, but not both.
*   In `offline-simulation-v2`, snapshots cannot claim `live_read=true`; in `live-dev-v2`, live physical targets report `live_read=true` while simulated targets keep `live_read=false`.

### 6.5 Registry Grammar Constraints

*   The Linux reader accepts the two-column registrar fixture and the ordered list profile (one prefixed registrar distinct from the current holder, a five-column historical table, then sections 3 through 5 with 6, 4, and 4 columns). Only the first section identifies the current holder.
*   Code spans and escaped pipes in historical cells cannot create fields. Registrar declarations outside the structured registrar field invalidate the entire document (including maintenance quotes or historical prose). Neutral prose and typed historical identities confer no authority.
*   HTTPS fragments in approved preamble links are supported; historical `file:` URLs with fragments fall outside the grammar. No links are followed. A shorter syntactically complete history cannot prove no record was lost; compare the exact full document and version on every challenge and never edit the authority file to fit this grammar.

## 7. Log, Stream & Archive Completeness

### 7.1 Log Identity & Time Domains

*   The optional WebSocket `auth` field `log_events` (default `false`) selects JSON log events matching the HTTP log schema, preserving binary mux frames when unset.
*   A `log_gap` message reports `missed` (count of overwritten events); fetch history pages to repair gaps. Within a device, merge by `(boot_epoch, stream_epoch, event_seq)` and order by `event_seq` (identical payloads may share a timestamp; historical records without sequence metadata lack reliable identity).
*   Time fields:
    *   `source_pts_us`: original time in `source_clock` (device, host monotonic, historical, or legacy).
    *   `ingest_mono_us` (and live HTTP alias `pts_us`): receipt microseconds on the daemon monotonic clock.
    *   `wall_ts_ms`: wall-clock display value.
    *   `time_quality`: timestamp provenance. Never order events using producer clock comparisons.

### 7.2 Diagnostic & Archive Completeness

*   `GET /api/v1/devices/{id}/pstore` reports `boot_epoch`, `pstore_read`, and `kmsg_live` separately. A failed read is an error; a successful empty list means no supported records; an unsupported endpoint does not imply a clean scan.
*   Forensic responses expose `partial`. The `redaction_timeline` includes `capture_window` with inclusive `start_mono_us`, `end_mono_us`, and corresponding `end_wall_ms`. Only complete media groups inside this interval are exported, and `actual_coverage_sec` sums clip durations.
*   `media_status` is one of `complete`, `empty`, `redacted`, `disabled`, or `failed` (`media_error` gives a bounded reason code on failure). `pstore_status` describes separate previous-boot evidence outside the capture window.
*   Capture waits up to `250 ms` for a pending read from the same boot; a queued, loading, stale, or failed read produces a `partial` bundle preserving the original capture boundary. Unavailable media staging yields `media_staging_failed`.

### 7.3 Stream Samples

*   `sample_seq` increases per device; `sampled_at_ms` records the host wall clock; `stream_epoch` changes when the active link changes; `sample_window_ms` covers both video and audio rates.
*   `video_valid`, `audio_valid`, and `stale` distinguish missing observations from measured zeros. Cumulative frame counters (`inbound_frames_total`, `audio_inbound_frames_total`) span reconnects.
*   `audio_inbound_kbps`, `audio_inbound_frames_per_sec`, and `audio_inbound_frames_total` may be present even when no video stream is active.

### 7.4 Log History Pages

*   HTTP browsing returns the newest complete records in ascending `event_seq` order within `512 KiB`, with `limit` clamped to `1..=1000`.
*   Pass `next_before_seq` as the exclusive `before_seq` cursor for the next older page.
*   `total_matched` counts matching retained events before `limit`; `limited_count` applies the row limit; `count` reflects the inline result; `truncated` signals more records. Browsing produces no spill files.
*   `exclude_tag` filters `tag` only, while `exclude` filters the full line. The workbench refines multi-word, alternative, multi-PID, and regex predicates locally over loaded pages.
