# UnioDeck Local Daemon Control-Plane API Specification (v1.2)

## 1. Runtime State, Profiles & Scoped Authentication

*   **Explicit Runtime Profiles** (bare `uniodeckd` with no mode flag ALWAYS refuses startup):
    *   `offline-simulation-v2` (`--offline-workbench` or `--sim-device <id>`): Pure in-memory simulation; zero physical discovery, zero `hdc`/`fastboot`/serial execution; `GET /api/v1/health` returns `{"ok": true, "version": "0.1.0", "profile": "offline-simulation-v2"}`; all device snapshots carry `simulated: true` and `live_read: false`; wildcard `"*"` enumeration is rejected.
    *   `live-dev-v2` (`--live-dev` with optional `--registry-path`, `--device-lock-path`, `--idle-exit-secs`): Physical development control plane with controlled discovery (`discovery.rs`), live `DeviceShellExecutor::Hdc`/agent/telemetry pipelines, read-only `RegistryWatcher`, and non-intrusive `/proc/locks` collaborative flock inspection; `GET /api/v1/health` returns `{"ok": true, "profile": "live-dev-v2", "mode": "live-dev", "version": "0.1.0"}`; physical devices report `simulated: false` and `live_read: true`; supports desktop human local identity (`desktop:human-<pid>`), hold-lock `uniodeck-mcp` on-demand autostart with idle-exit watchdog cleanup, and authorized device enumeration.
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

*   `GET /api/v1/health` (unauthenticated loopback liveness; returns `"profile": "offline-simulation-v2"` or `"profile": "live-dev-v2", "mode": "live-dev"`, plus `"physical_stall_detected": bool` and `"physical_display_stall_count": u64`)
*   `GET /api/v1/devices` -> in `offline-simulation-v2`: isolated snapshots only (`live_read=false`); in `live-dev-v2` (with valid caller/Bearer): live device list with per-device `simulated`/`live_read`, `physical_display_health`, and `physical_stall_detected`
*   `GET /api/v1/devices/{id}/status` -> single device detail + telemetry snapshot (`live_read=false` in `offline-simulation-v2`; `live_read=true` for connected physical targets in `live-dev-v2`) + L1 `physical_display_health` (`status`: `unverified | healthy | degraded | physical_display_stall`, `stall_detected`, `suspected_layer`: `none | kernel_dpu_dsi | composer_vdi | render_service_physical | unknown`, counters, `reasons`, `recent_evidence`), `physical_stall_detected`, and `stream_stats` (`inbound_bitrate_kbps`, `frame_interval_ms_x10`)
*   `POST /api/v1/devices/{id}/capture` -> `{ "display_id": 0, "include_ui_tree": false }` -> `{ "image_path": "...", "ui_tree_path": null, "width": <pixel_w>, "height": <pixel_h>, "privacy_blanked": false, "visual_anomaly": null }` (when `privacy_blanked=true`, on-disk PNG IHDR dimensions MUST match `width`/`height`)
*   `GET /api/v1/devices/{id}/captures/{filename}` -> Bearer-authenticated single-segment image preview (`[A-Za-z0-9._-]+`, max `160` chars, no `/` / `\` / `..`, `.png`/`.jpg`/`.jpeg` only, `O_NOFOLLOW | O_NONBLOCK`, `<= 16 MiB`); returns raw `image/png` or `image/jpeg` bytes
*   `GET /api/v1/devices/{id}/ui-tree` -> `{ "summary": {...}, "full_json_path": "..." }`
*   `POST /api/v1/devices/{id}/ui-act` (`LeaseGate`-gated) -> `{ "action": "tap|double_tap|long_press|swipe|key|utf8_text|clipboard_get|clipboard_set|wait_element", ... }`
*   `POST /api/v1/devices/{id}/shell` (`LeaseGate`-gated) -> `{ "command": "...", "timeout_ms": 15000 }` -> `{ "exit_code": 0, "stdout_summary": "...", "stderr_summary": "...", "full_output_path": "..." }`
*   `GET /api/v1/devices/{id}/logs` -> query params `before_seq` (exclusive upper bound for older history pages), `sources`, `since_ms`, `until_ms`, `min_level`, `keyword`, `regex` (`true` compiles bounded regex; invalid pattern returns `400 ERR_INVALID_REGEX`), `exclude` (comma-separated case-insensitive line exclusion terms), `exclude_tag` (tag-only case-insensitive exclusion), `tag`, `pid`, `domain`, `limit` (clamped `1..=1000`, default `250`) -> `{ "total_matched": N, "limited_count": N, "next_before_seq": u64 | null, "count": N, "entries": [{ ..., "pid"?: u32, "tid"?: u32, "domain"?: string, "tag"?: string }], "truncated": bool, "spill_path": "..." | null }`
*   `GET /api/v1/devices/{id}/faultlogs?limit=50` -> strictly read-only authenticated listing of `/data/log/faultlog/faultlogger` entries matching `^(cppcrash|jscrash|appfreeze|sysfreeze|sanitizer)-` (deterministic simulated fixtures in `offline-simulation-v2` with `simulated: true, live_read: false`) -> `{ "device_id", "live_read", "simulated", "entries": [{ "id", "filename", "fault_type", "process_name", "pid", "timestamp_text", "size_bytes", "summary" }] }`
*   `GET /api/v1/devices/{id}/faultlogs/{filename}` -> strictly read-only authenticated body reader; validates `{filename}` against `^[A-Za-z0-9._-]+$` without `..` or forbidden segments (returns `400` on invalid syntax, `404` if missing), truncates safely at `256 KiB`, and redacts PII via `uniodeck_core::redactor` -> `{ "device_id", "live_read", "simulated", "filename", "fault_type", "process_name", "size_bytes", "truncated", "content" }`
*   `GET /api/v1/devices/{id}/pstore` -> strictly read-only authenticated reader of `/sys/fs/pstore/` (`console-ramoops*`, `dmesg-ramoops*`, `pmsg-ramoops*`, `<= 128 KiB` per file, redacted via `uniodeck_core::redactor`); injects non-empty last-boot key snippets into `LogSource::Pstore` on online initialization and archives them into 60-second forensic bundle `SUMMARY.md` + `redacted_shareable/pstore_boot_redacted.log` -> `{ "device_id", "live_read", "simulated", "available", "files": [{ "filename", "size_bytes", "truncated", "content" }] }`
*   `POST /api/v1/devices/{id}/forensic-bundle` -> `{ "window_sec": 60, "reason": "..." }` -> `{ "bundle_id": "...", "bundle_dir": "...", "summary_path": "...", "shareable_dir": "...", "raw_private_dir": "...", "sha256sums_path": "...", "physical_display_health": {...}, "physical_stall_detected": bool, "physical_optical_summary"?: {...}, "ring_empty_reason"?: "..." }` (also archives `physical_display_health.json`, optional `physical_optical_loopback.json`, and optional `pstore_boot_redacted.log` in `raw_private/` and `redacted_shareable/` and appends summary sections to `SUMMARY.md`)
*   `GET /api/v1/physical/cameras` -> `{ "cameras": [{ camera_id, fingerprint, name, backend, device_path, available }] }` (strictly read-only `/sys/class/video4linux` sysfs scan; returns `[]` when no camera is attached)
*   `GET /api/v1/devices/{id}/physical/calibration` -> `{ "calibrated": bool, "calibration": {...} | null }`
*   `POST /api/v1/devices/{id}/physical/calibration` -> `{ "camera_id"?: string, "quad": { tl, tr, br, bl }, "target_width"?: int, "target_height"?: int }` -> validates strict convex quad (`area >= 2%`) and persists to `$UNIODECK_STATE_DIR/physical_calibration.json` (`0600`)
*   `DELETE /api/v1/devices/{id}/physical/calibration` -> removes stored calibration for `device_id` (optionally scoped to `?camera_id=`)
*   `POST /api/v1/devices/{id}/physical/snapshot` -> `{ "camera_id"?: string, "compare_virtual"?: bool, "display_id"?: 0|1 }` -> captures & perspective-rectifies physical frame (`0600` PNGs under `$UNIODECK_STATE_DIR/captures/`), evaluates exposure-robust `norm_ssim` / `edge_ncc` / `dhash_hamming` / temporal freeze, returns 4-quadrant `verdict` (rejects with `403 ERR_PRIVACY_PROTECTED` when privacy blanked / `FLAG_SECURE`)
*   `GET /api/v1/devices/{id}/physical/frame` -> query `?camera_id=&rectified=true|false` -> returns single `image/png` frame (or `403 ERR_PRIVACY_PROTECTED` / `404 ERR_OPTICAL_CAMERA_UNAVAILABLE`)
*   `GET /api/v1/devices/{id}/physical/stream` -> query `?camera_id=&rectified=true|false&fps=5` -> on-demand `multipart/x-mixed-replace` stream (0 subscribers => 0 `ffmpeg` processes)
*   `POST /api/v1/devices/{id}/lifecycle` (`LeaseGate` atomic-gated) -> `{ "op": "flash_validate|flash_exec|reboot|wait_substate|stage1_read|stage1_exec|ms_bind|power_guard", ... }`
*   `POST /api/v1/devices/{id}/takeover` (`human_token` only) -> transitions `LeaseGate` to `DRAINING_ATOMIC` / `HUMAN_OWNED`
*   `POST /api/v1/devices/{id}/handback` (`human_token` only) -> `{ "note": "..." }` -> returns `HumanInterventionSummary`
*   `POST /api/v1/devices/{id}/force-unlock` (`human_token` only) -> optional `{ "reason"?: string }` (defaults to `"operator force-unlock"`) -> `{ "ok": true, "gate_state": "...", "external_lease": {...}, "summary": {...} | null }`
*   `GET /api/v1/devices/{id}/takeover` -> `{ "device_id": "...", "live_read": <bool>, "gate_state": "STANDALONE_IDLE|AI_ACTIVE|DRAINING_ATOMIC|HUMAN_OWNED", "external_lease": {...}, "external_flock"?: {...}, "last_summary": {...} }`
*   `POST /api/v1/devices/{id}/regression` -> runs YAML suite, persists run in SQLite WAL
*   `GET /api/v1/baselines/diff` -> query `device_id`, `baseline_build`, `candidate_build` -> structured diff & verdict (`PASS|WARN|REGRESSION|INCONCLUSIVE`)
*   `GET /api/v1/hil/status` & `POST /api/v1/hil/control` -> `{ "op": "set_usb_route|set_pd_profile|read_power|emergency_cutoff", ... }`

## 3. WebSocket Endpoint (`/ws/v1/devices/{id}`)

*   **Origin Validation**: Strict exact match against `http://127.0.0.1:<daemon_port>`, `http://localhost:<daemon_port>`, `tauri://localhost`, `http://tauri.localhost`, or legacy explicit local UI port origins. Arbitrary loopback ports are rejected.
*   **First-Frame Authentication (2-second timeout)**: Because standard browser WebSockets cannot set `Authorization` headers, the client MUST send an auth JSON frame within `2000 ms` of open:
    ```json
    { "type": "auth", "token": "<human_token|agent_token>", "role": "control|spectator", "codecs": ["webcodecs-h264", "mse-fmp4-h264", "mjpeg"] }
    ```
    Daemon validates token + role (`spectator` disables all input injection) and replies:
    ```json
    { "type": "auth_ok", "negotiated_video": "raw-nal|fmp4-lowlatency|mjpeg-delta", "gate_state": "...", "capabilities": {...} }
    ```
    *   Standalone browser & desktop UI: `uniodeck --caller-session-id "$UNIODECK_CALLER_SESSION_ID" ui` (or standalone `uniodeck-desktop`, which defaults to `desktop:human-<pid>` in `live-dev-v2`) prints/loads `http://127.0.0.1:<port>/#token=<human_token>&caller=<percent_encoded_session>`; `ui-web` reads `window.location.hash` on load, stores token strictly in memory, and immediately clears the URL hash via `history.replaceState`.
*   **WebSocket Multiplexing**:
    *   Text frames: JSON control/status/telemetry/log/takeover notifications, plus `physical_display_health` alerts (`{ "type": "physical_display_health", "device_id": "...", "physical_display_health": {...}, "physical_stall_detected": bool }`) when physical output degrades, stalls, or recovers.
    *   Binary frames: Exact 16-byte `mux-frame-v1` header + payload for video (`CH_VIDEO_PRIMARY`, `CH_VIDEO_SECONDARY`), audio (`CH_AUDIO`), and input (`CH_INPUT`).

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

## Supervised read profile

Under the `offline-simulation-v2` profile, the daemon runs strictly in isolated simulation (see Section 1 for `live-dev-v2`). Both single-device status and takeover GET require one Authorization and one X-UnioDeck-Caller for **either** role. Omit queries. Caller values must arrive as visible ASCII, untrimmed, without commas or trailing colon. Default identities agent-readonly, human-operator, uniodeck-cli and py-sdk-<digits> are rejected. Transport-level whitespace normalization may precede the HTTP header map. These declarations cannot grant physical access. Legacy callers omitting the header will fail.

The Linux adapter build exposes the in-process `uniodeck_daemon::managed_status::SupervisedHost`. Do not mount it on the HTTP router. A trusted supervisor creates one reader with the independently verified physical entity, task, original registry path, recovery directory and distinct role tokens. Use launch with an owner-only mpsc::Sender<Challenge> and retain the host inside the owner process. Construct a GET Request<()> with the two exact headers above and one of the following paths.

* `/supervised/v1/devices/{entity}/power?preflight=true` requires no stream. Success covers the current authorization and recovery checks only. Samples are empty.
* `/supervised/v1/devices/{entity}/power` requires scope status.dual, including permission for one authenticated open and two fixed reads. Success returns two nonce-framed power observations with start and finish milliseconds, separated by at least three seconds. PANEL_ON/OFF describes DPMS only.

Call `host.preflight(transaction, request)` (scope status.preflight) or `host.sample(transaction, request, opener)` on a dedicated blocking thread. Use a new owner-issued UUID and strictly increasing revision for each invocation. A sample always performs full admission and internal preflight under its own operation. The FnOnce opener must use its consumed OpenPermit to open only that peer, returning the verified entity and a new exclusive raw UnixStream. Never capture a pre-opened stream or probe other targets. Bound authentication time, disable echo, deduplicate by transaction and drain on cancellation. No discovery, implicit server startup, retries, multiplexing or agent installation. A local serial selector alone cannot authenticate a device. Match each Challenge to the independently authenticated transaction, entity and exact scope. Through its private one-use reply return newly verified ReadEvidence and the independent Anchor. Verify continuous ownership, cancellation, trusted time, current original version and full digest, exact Home terms and executor role at every challenge. Stop replying on uncertainty and retain the lock until the frame has drained. Require increasing revisions across requests and enforce anti-replay across restarts outside the process. Record the returned transaction, scope, revision, original SHA256, history BLAKE2b and samples in the trusted audit trail. Neither a serialized result nor an earlier preflight authorizes another read. The supervisor, transport owner and authoritative store must be provided independently. No public endpoint provisions them.

For simulated regression results consume `ok` and the full evidence. Execution status alone cannot certify completeness. The run record includes step counts including skipped, suite content identity, completeness, recovery and actual timing and metric counts in its summary. Missing evidence and pending recovery block comparable success.

Under the `offline-simulation-v2` profile, the server advertises profile `offline-simulation-v2` on health. Device snapshots have `simulated=true` and `live_read=false`. Explicit startup flags are `--offline-workbench` or `--sim-device ID`. No real registration through either mode. Human pause can only tighten access. On a failed supervised operation keep exclusion until the owner independently confirms safe drain, continuity and journal reconciliation. Never derive a clean anchor from a directory or a historical business outcome. Do not reinitialize after a failed operation as a retry mechanism.

For simulated runs use a single filename under the private state directory's suites subdirectory or inline YAML. A nonempty steps list with two-space list indentation and four-space property indentation may include sleep and must include a supported telemetry assertion. Caller results, unknown actions, ambiguous keys, missing samples and nonpositive elapsed time cannot certify a run. The ordered capture plan contains triples of action, name and fields. Stage tuples contain boot index, source, destination and elapsed ms. Each unique sample contains milli-units, wall ms, positive PTS in microseconds and display ID. Sample wall times must lie within capture start and end. The SHA-256 result commitment covers the ordered fields in core outcome::commitment with recursively sorted JSON keys and no whitespace. This is a consistency check for protected records, never a signature. Only one evidenced REBOOTING_WAIT to HMOS_ONLINE interval with a corresponding cold_boot action and a primary FPS sample can currently support comparison. Ordinary modeled battery runs do not produce boot evidence. Context (SOC, battery voltage) and suite waiting time are excluded. Missing, conflicting or stale evidence yields INCONCLUSIVE.

### Offline migration and evidence

Supply an explicit current `namespace:session` to UI launchers. Empty segments, commas, non-graphic bytes and implicit identities are rejected. The fragment carries credentials and must be protected. Use `DaemonRuntimeInfo::ui_bootstrap_for`. The deprecated argument-free helper reports refusal and returns an empty string. Missing identity or a missing offline profile blocks bootstrap. A failed profile refresh discards the view and connection. Restart the UI explicitly after checking the service and credentials.

The simulation battery profile only covers `assert_telemetry` with one `min_soc_pct` decimal field (0–100). Use a short `sleep` with only `duration_ms` to obtain a measurable suite interval. The default panel runs this pair. Only a battery model sampled during the run can issue `capture.source = battery-model-in-run-v1`, included in the result commitment. Never migrate earlier observations by relabeling them. Old snapshots, default temperature, display power and brightness cannot prove coverage. A successful capture or state wait remains a diagnostic. Python local benchmark comparisons require unique (metric, display) pairs. Invalid values or duplicate pairs are inconclusive.

For embedders, register only isolated devices with `register_simulated_device`, or use `register_offline_model` for repeatable battery sampling. `model_next_battery` sets the next run's local model parameters. A supplied snapshot cannot certify that run. Device summaries and status now include `simulated`. Read regression responses from the producer with the flattened evidence and recovery fields intact. Update exhaustive verdict matches for INCONCLUSIVE. Under `offline-simulation-v2`, only the simulated shell variant is available. No system discovery driver, exported physical agent launcher, built-in device installer or automatic reconnect is enabled in this profile. The compatibility discovery types carry data only. Replace deprecated agent attachment and runtime calls with fallible `try_set_agent_session` and `try_enable_live_agent_runtime` and handle denial. Physical authorization is external to this API.

### Compatibility boundary for `DiffVerdict::Inconclusive`

Earlier 3-variant `DiffVerdict` builds and current 4-variant builds (`Pass`, `Warn`, `Regression`, `Inconclusive`) both declare package version `0.1.0`. Identify the source revision, not just the package version. Three-case Rust matches fail to compile with `E0004` against current revisions because a fourth verdict is required to distinguish insufficient evidence from acceptance, warning, and measured regression. Migrate consumers before switching the dependency. The integers below are example application exit statuses.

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

For diffs call outcome::checked_diff with the requested device and builds. The generic checked helper lacks the request binding and cannot corroborate a negative label by itself. Only accept ok=true. Rejected comparisons retain original diagnostics and, when reclassified, reported_verdicts (overall canonical, performance, optional overall alias) and per-row reported_verdict. These are unverified claims. Independent candidate crash evidence may block acceptance despite missing performance evidence. A digest checks consistency of protected records and cannot authenticate an untrusted sender.

The Python importer rejects an entire malformed batch with ValueError. Use either a nonempty metrics list or numeric mappings with optional value envelopes. Do not mix forms. Supply JSON numbers, boolean direction, nonnegative integer display IDs, unique metric/display pairs and nonnegative integer fault counts. Cold boot duration is lower-is-better and FPS higher-is-better. Use matching units. A missing benchmark direction uses name inference. Historical response rows without runs and capture commitments are diagnostic only.

On the next detected health mismatch the UI discards its view and stops reconnecting. Active healthy selections do not poll health periodically. A malformed takeover snapshot also invalidates bootstrap. The offline simulator supplies external_lease.state as unlocked. This field never authorizes hardware.

The Linux reader recognizes the earlier two-column registrar fixture and a separately ordered list profile. The latter requires a single prefixed registrar distinct from the current holder, a five-column historical table, then sections three through five with six, four and four columns. Only the first section can identify the current holder. Code spans and escaped pipes in historical cells cannot create fields. Other shapes require independent review. A syntactically complete shorter history cannot prove that no record was lost. Compare the exact current full document and version on every challenge and require the independent recovery anchor. Never edit the authority to fit this grammar.

### Offline validation changes after the 0.1.0 baseline

A status snapshot must identify the requested device and contain a defined substate and lease_state. Where the daemon includes a nested device, both copies must agree. The UI also accepts its simulator projection with only a nested state pair. A takeover snapshot requires gate_state and external_lease.state. Allowed gates are STANDALONE_IDLE, AI_ACTIVE, DRAINING_ATOMIC and HUMAN_OWNED. The lease state uses unlocked, held_by_self, held_by_other or parse_error_fail_closed. Uppercase spellings plus UNCLAIMED and PARSE_ERROR remain readable. These names have no authority. An error body, mismatched target, missing required state or invalid supplied lease fails the read. For lease_gate and takeover push events a gate alone or lease alone updates only that field. An invalid update closes the session and clears the UI until explicit bootstrap. Health changes without an event are detected at the next check.

Comparison clients keep canonical metric and stage rows separate from the daemon metrics projection. Extra aliases inside those rows, conflicting flags, errors, truncation or prefilled reported_* labels preclude a performance verdict. Rejected responses retain the original labels in reported_verdicts and per-row reported_verdict. Any supplied values of those diagnostic keys are untrusted wire_reported_* data. A separately corroborated crash still blocks acceptance. Only PASS with valid evidence may pass.

In local Python imports use dotted ASCII segments made from letters, digits, underscores or internal hyphens. Full path and display number identify a sample. The leaf determines FPS and cold boot bounds and direction. SOC and battery voltage are context only. Missing direction on an unclassified custom metric makes comparison inconclusive. Supply an explicit boolean direction on both inputs. Reject mixtures of a metric and its subpaths, duplicate paths on the same display and conflicting case variants.

Registrar declarations outside the one structured registrar field invalidate the entire document, including declarations in maintenance quotes or historical descriptions. Neutral maintenance prose and typed historical identities confer no authority. HTTPS fragments in approved preamble links are supported. A historical file URL containing a fragment is outside this grammar. No links are followed.

### Selecting an offline snapshot in the workbench

Desktop and standalone UI bootstrap require an explicit expected profile (`offline-simulation-v2` when offline, or `live-dev-v2` by default for `--live-dev`). A live PID with unavailable or incompatible health blocks automatic replacement. Resolve the conflicting process separately. Set UNIODECK_CALLER_SESSION_ID to the current full namespace:session before launching (or rely on `desktop:human-<pid>` for local human desktop sessions in `live-dev-v2`). For CLI devices status, recovery status, takeover status and ui, supply --caller-session-id explicitly. A caller declaration alone carries no grant.

Only initial bootstrap can default to the first valid device. Refresh retains the selected ID even if list order changes. An empty, denied, malformed or duplicate list, or loss of that ID, clears the workbench and requires explicit bootstrap. Select other listed devices explicitly. A WS device_status requires device.device_id, device.lease_state and device.substate. The outer ID is optional on this device-bound stream. Duplicated IDs, states and telemetry must agree. Never embed a device copy in takeover. A partial gate event may omit external_lease or gate_state but cannot omit both. In `offline-simulation-v2`, snapshots cannot claim `live_read=true` (under `live-dev-v2`, live physical targets report `live_read=true` while simulated targets keep `live_read=false`).

Pin matching source revisions for the entire toolchain. In addition to DiffVerdict::Inconclusive, handle MetricPolarity::ContextOnly separately from both directions. Do not grade contextual measurements or convert unknown verdicts to PASS. Rolling back requires the matching offline components and an explicit restart. An older daemon cannot substitute for the offline profile.

### Log identity and time domains

The optional WebSocket auth field log_events selects JSON log events with an entry matching the HTTP log schema. Its default is false, preserving binary mux frames. A log_gap message includes missed, the number of overwritten events. Fetch history to repair gaps. Within a device, merge by (boot_epoch, stream_epoch, event_seq) and order by event_seq. Two events with identical payloads may share a timestamp. Legacy records lack a reliable identity.

source_pts_us is the original time in source_clock (device, host monotonic, historical or legacy). ingest_mono_us and the live HTTP pts_us alias are receipt microseconds on the daemon monotonic clock. wall_ts_ms is a wall-clock display value. time_quality describes the timestamp provenance. Never order events using producer clock comparisons.

### Diagnostic and archive completeness

Pstore reports boot_epoch, pstore_read and kmsg_live separately. A failed read is an error. A successful empty list means no supported records. An unsupported endpoint does not imply a clean scan.

Forensic responses expose partial. The redaction timeline includes capture_window with inclusive start_mono_us and end_mono_us and a corresponding end_wall_ms. Only complete media groups in this interval are exported. actual_coverage_sec sums clip durations. media_status is complete, empty, redacted, disabled or failed. media_error gives a bounded reason code on failure. pstore_status describes separate previous-boot evidence outside the time window. Capture waits up to 250 ms for a pending read from the same boot. A queued, loading, stale or failed read yields a partial bundle with the original capture boundary. Unavailable media staging yields media_staging_failed.

### Stream samples

sample_seq increases per device. sampled_at_ms records the host wall clock. stream_epoch changes when the active link changes. sample_window_ms covers both rates. video_valid, audio_valid and stale distinguish missing observations from measured zeros. Cumulative frame counters span reconnects. audio_inbound_kbps, audio_inbound_frames_per_sec and audio_inbound_frames_total may be present even with no active video.

### Log history pages

HTTP browsing returns the newest complete records in ascending event_seq order within 512 KiB, with limit clamped to 1 through 1000. Pass next_before_seq as the exclusive before_seq for the next older page. total_matched counts matching retained events before applying limit, limited_count applies the row limit, count reflects the inline result. truncated signals more records. Browsing produces no spill files. exclude_tag applies to tag only, exclude applies to the line. The workbench refines multi-word, alternative, multi-PID and regex predicates locally over loaded pages.
