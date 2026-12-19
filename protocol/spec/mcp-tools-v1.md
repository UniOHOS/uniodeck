# UnioDeck Lean MCP Tool Surface Specification (v1.3)

Plugin name: `uniodeck` (8 chars). Server key: `ctl` (3 chars).
Prefix: `mcp_uniodeck_ctl_` (17 chars). Hard host limit: `<= 64` chars (spec max: `40` chars).
All 13 tools are non-eager (`"eager"` omitted), use `agent_token` against `uniodeckd`, and NEVER return Base64 images or unbounded raw logs (disk file paths + concise JSON summaries only; stdout/log inline summary capped at `4096 B`, full output spilled to `$UNIODECK_STATE_DIR/spills/`).

| # | Tool Name (`<tool>`) | Full Qualified Name (`<= 64`) | Len | LeaseGate Policy | Input Parameters | Output Summary Fields |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- |
| 1 | `device_status` | `mcp_uniodeck_ctl_device_status` | 30 | Snapshot | `{ device_id: string, caller_session_id: string }` | `{ live_read: bool, devices: [{ device_id, simulated?, substate, transport, capabilities, lease_state, telemetry, physical_display_health, physical_stall_detected, stream_stats? }] }` |
| 2 | `screen_capture` | `mcp_uniodeck_ctl_screen_capture` | 31 | Read-only | `{ device_id: string, display_id?: 0\|1, include_ui_tree?: bool }` | `{ image_path, image_url?, ui_tree_path?, width, height, privacy_blanked, visual_anomaly? }` |
| 3 | `ui_tree` | `mcp_uniodeck_ctl_ui_tree` | 24 | Read-only | `{ device_id: string, query?: string, max_nodes?: int }` | `{ total_nodes, matched_nodes: [...], full_json_path, privacy_blanked }` |
| 4 | `ui_act` | `mcp_uniodeck_ctl_ui_act` | 23 | Immediate block if `HUMAN_OWNED` | `{ device_id, caller_session_id, action, display_id?, x?, y?, x2?, y2?, duration_ms?, keycode?, modifiers?, text?, preserve_clipboard?, selector?, timeout_ms? }` | `{ ok, elapsed_ms, text?, error_code?, detail? }` |
| 5 | `shell_exec` | `mcp_uniodeck_ctl_shell_exec` | 27 | Immediate block if `HUMAN_OWNED` | `{ device_id, caller_session_id, command, timeout_ms?: int }` | `{ exit_code, stdout_summary, stderr_summary, full_output_path, timed_out }` |
| 6 | `logs_query` | `mcp_uniodeck_ctl_logs_query` | 27 | Read-only | `{ device_id, sources?: string[], since_ms?: int, until_ms?: int, min_level?: string, keyword?: string, limit?: int }` | `{ total_matched, sample_lines: [...], spill_path }` |
| 7 | `forensic_bundle` | `mcp_uniodeck_ctl_forensic_bundle` | 32 | Read-only dump | `{ device_id, window_sec?: int, reason?: string }` | `{ bundle_id, bundle_dir, summary_path, shareable_dir, raw_private_dir, sha256sums_path, outer_sha256sums_hash, privacy_blanked_intervals, redaction_timeline_path, physical_display_health, physical_stall_detected, ring_empty_reason? }` |
| 8 | `lifecycle_op` | `mcp_uniodeck_ctl_lifecycle_op` | 29 | Atomic safe-point transaction | `{ device_id, caller_session_id, op, params: object }` | `{ ok, substate, guard_verdict?, detail, artifact_path? }` |
| 9 | `regression_run` | `mcp_uniodeck_ctl_regression_run` | 31 | Gate-linked | `{ device_id, caller_session_id, build_tag: string, suite_path?: string, suite_yaml?: string, cold_boot_ms?: int, crash_delta?: int, avc_delta?: int }` (do not pass synthetic overrides for real runs) | `{ ok, simulated, run_id, status, passed, failed, skipped, complete, recovery, capture, result_sha256, crash_delta, avc_delta, report_path }` |
| 10 | `baseline_diff` | `mcp_uniodeck_ctl_baseline_diff` | 30 | Read-only | `{ device_id, baseline_build: string, candidate_build: string }` | `{ verdict: "PASS"\|"WARN"\|"REGRESSION"\|"INCONCLUSIVE", ok, regressions: [...], warnings: [...], cold_boot_ms, stage_diffs: [...], metrics_diff: [...] }` |
| 11 | `takeover_status` | `mcp_uniodeck_ctl_takeover_status` | 32 | Snapshot | `{ device_id: string, caller_session_id: string }` | `{ device_id, live_read: bool, gate_state, external_lease, external_flock?, last_summary? }` |
| 12 | `hil_control` | `mcp_uniodeck_ctl_hil_control` | 28 | Lease-checked for mutations | `{ op: "status"\|"set_usb_route"\|"set_pd_profile"\|"vbus_power_cycle"\|"inject_fault"\|"emergency_cutoff"\|"reset_cutoff", device_id?: string, caller_session_id?, params?: object }` | `{ ok, usb_route, pd_profile, power_sample?, cutoff_active, cutoff_reason?, active_faults, fault_state? }` |
| 13 | `physical_snapshot` | `mcp_uniodeck_ctl_physical_snapshot` | 34 | Read-only (privacy-gated) | `{ device_id: string, camera_id?: string, compare_virtual?: bool, display_id?: 0\|1 }` | `{ ok, available, calibrated, raw_image_path?, rectified_image_path?, virtual_image_path?, metrics?: { norm_ssim, edge_ncc, dhash_hamming, physical_mean_luma, physical_frozen, temporal_mad, temporal_dhash_hamming, temporal_ssim, reprojection_error_px? }, verdict, physical_anomaly_detected, reason }` |

## Dual-Mode Status, Hold-Lock Autostart & Enumeration

1. **Profile Behavior**:
   * Under `offline-simulation-v2`: wildcard `device_id: "*"` is STRICTLY REJECTED (`ERR_INVALID_PARAMS`), `device_status` and `takeover_status` return single-target snapshots with `live_read: false`, and implicit server startup never occurs.
   * Under `live-dev-v2`: when `device_id: "*"` is supplied to `device_status` with an explicit valid `caller_session_id`, `uniodeck-mcp` queries `GET /api/v1/devices` and returns discovered physical/simulated targets with server-reported `live_read`. Single-target `device_status` and `takeover_status` preserve server-reported `live_read` (`true` for live physical targets, `false` for simulated targets).
2. **Hold-Lock On-Demand Autostart (Fail-Closed)**:
   * When `uniodeckd` is not reachable and `UNIODECK_REGISTRY_PATH` is configured, `uniodeck-mcp` performs a strictly read-only (`O_RDONLY | O_NOFOLLOW`) check of `SESSION-REGISTRY.md` plus read-only `/proc/locks` flock inspection (`UNIODECK_DEVICE_LOCK_PATH` if set).
   * Autostart (`uniodeckd --live-dev --state-dir ... --registry-path ... --idle-exit-secs <N>`) is permitted **ONLY** when `caller_session_id` explicitly and strictly matches the active lease holder (`HeldBySelf`) and no collaborative flock conflict (`ERR_EXTERNAL_FLOCK_CONFLICT`) exists. `IDLE`, `HeldByOther`, missing `caller_session_id`, or `ParseErrorFailClosed` NEVER spawn any daemon process.
3. **Single-Target Status Rules**:
   * All single-target status tools require nonempty `device_id` and explicit non-default `caller_session_id` (visible ASCII without whitespace, commas, or a trailing colon). On `offline-simulation-v2`, supply `{"device_id":"demo","caller_session_id":"<full current session ID>"}`. No MCP tool opens an out-of-band managed observation channel.
4. **Regression & Baseline Outcome Validation**:
   * Choose either inline `suite_yaml` or a single private `suites` filename without a directory prefix, and supply the actual `caller_session_id`, `device_id`, and `build_tag`.
   * Do not pass synthetic `cold_boot_ms`, `crash_delta`, or `avc_delta` overrides on real runs.
   * Unsupported, skipped, failed, incomplete, and unrecovered results are treated as errors even over HTTP `200`; inspect `isError`, `ok`, and full evidence including `simulated` and `recovery`.
   * Comparisons require matching suite and plan, exact coverage, and coherent timing/metric rows. `WARN`, `REGRESSION`, and `INCONCLUSIVE` all return `isError=true`; a passing modeled run can still be incomparable.
   * The CLI exits non-zero on rejection and the Python SDK returns `ok=false`. See the [daemon contract](daemon-api-v1.md).
