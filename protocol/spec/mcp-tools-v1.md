# UnioDeck Lean MCP Tool Surface Specification (v1.1)

Plugin name: `uniodeck` (8 chars). Server key: `ctl` (3 chars).
Prefix: `mcp_uniodeck_ctl_` (17 chars). Hard host limit: `<= 64` chars.
All 12 tools are non-eager (`"eager"` omitted), use `agent_token` against `uniodeckd`, and NEVER return Base64 images or unbounded raw logs (disk file paths + concise JSON summaries only; stdout/log inline summary capped at `4096 B`, full output spilled to `$UNIODECK_STATE_DIR/spills/`).

| # | Tool Name (`<tool>`) | Full Qualified Name (`<= 64`) | Len | LeaseGate Policy | Input Parameters | Output Summary Fields |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- |
| 1 | `device_status` | `mcp_uniodeck_ctl_device_status` | 30 | Snapshot | `{ device_id: string, caller_session_id: string }` | `{ live_read: false, devices: [{ device_id, substate, transport, capabilities, lease_state, telemetry }] }` |
| 2 | `screen_capture` | `mcp_uniodeck_ctl_screen_capture` | 31 | Read-only | `{ device_id: string, display_id?: 0\|1, include_ui_tree?: bool }` | `{ image_path, ui_tree_path?, width, height, privacy_blanked, visual_anomaly? }` |
| 3 | `ui_tree` | `mcp_uniodeck_ctl_ui_tree` | 24 | Read-only | `{ device_id: string, query?: string, max_nodes?: int }` | `{ total_nodes, matched_nodes: [...], full_json_path, privacy_blanked }` |
| 4 | `ui_act` | `mcp_uniodeck_ctl_ui_act` | 23 | Immediate block if `HUMAN_OWNED` | `{ device_id, caller_session_id, action, display_id?, x?, y?, x2?, y2?, duration_ms?, keycode?, modifiers?, text?, preserve_clipboard?, selector?, timeout_ms? }` | `{ ok, elapsed_ms, error_code? }` |
| 5 | `shell_exec` | `mcp_uniodeck_ctl_shell_exec` | 27 | Immediate block if `HUMAN_OWNED` | `{ device_id, caller_session_id, command, timeout_ms?: int }` | `{ exit_code, stdout_summary, stderr_summary, full_output_path, timed_out }` |
| 6 | `logs_query` | `mcp_uniodeck_ctl_logs_query` | 27 | Read-only | `{ device_id, sources?: string[], since_ms?: int, until_ms?: int, min_level?: string, keyword?: string, limit?: int }` | `{ total_matched, sample_lines: [...], spill_path }` |
| 7 | `forensic_bundle` | `mcp_uniodeck_ctl_forensic_bundle` | 32 | Read-only dump | `{ device_id, window_sec?: int, reason?: string }` | `{ bundle_id, bundle_dir, summary_path, shareable_dir, raw_private_dir, sha256sums_path, privacy_blanked_intervals }` |
| 8 | `lifecycle_op` | `mcp_uniodeck_ctl_lifecycle_op` | 29 | Atomic safe-point transaction | `{ device_id, caller_session_id, op, params: object }` | `{ ok, substate, guard_verdict?, detail, artifact_path? }` |
| 9 | `regression_run` | `mcp_uniodeck_ctl_regression_run` | 31 | Gate-linked | `{ device_id, caller_session_id, build_tag: string, suite_path?: string, suite_yaml?: string, cold_boot_ms?: int, crash_delta?: int, avc_delta?: int }` | `{ ok, simulated, run_id, status, passed, failed, skipped, complete, recovery, capture, result_sha256, crash_delta, avc_delta, report_path }` |
| 10 | `baseline_diff` | `mcp_uniodeck_ctl_baseline_diff` | 30 | Read-only | `{ device_id, baseline_build: string, candidate_build: string }` | `{ verdict: "PASS"\|"WARN"\|"REGRESSION"\|"INCONCLUSIVE", ok, regressions: [...], warnings: [...], cold_boot_ms, stage_diffs: [...], metrics_diff: [...] }` |
| 11 | `takeover_status` | `mcp_uniodeck_ctl_takeover_status` | 32 | Snapshot | `{ device_id: string, caller_session_id: string }` | `{ device_id, live_read: false, gate_state, external_lease, last_summary? }` |
| 12 | `hil_control` | `mcp_uniodeck_ctl_hil_control` | 28 | Lease-checked for mutations | `{ op: "status"\|"set_usb_route"\|"set_pd_profile"\|"vbus_power_cycle"\|"inject_fault"\|"emergency_cutoff"\|"reset_cutoff", device_id?: string, caller_session_id?, params?: object }` | `{ ok, usb_route, pd_profile, power_sample?, cutoff_active, cutoff_reason?, active_faults, fault_state? }` |

## Single-target status

Both status tools require exactly two nonempty string arguments. Use the full executor ID including its namespace. The caller declaration must be visible ASCII without whitespace or commas and cannot be a default client identity. Each tool constructs one GET with the target encoded as one path segment, no query, agent Bearer and one X-UnioDeck-Caller. Missing targets, arrays, extra selectors and wildcard requests fail without enumeration. The device_status array contains exactly one matching device. Both tools report a snapshot only, even if an upstream response advertises a live read. Older callers including plugins must supply both arguments. No MCP tool opens a managed observation channel.

## Offline regression and comparison

This build exposes only isolated simulation over MCP. For either snapshot tool send exactly `{"device_id":"demo","caller_session_id":"<full current session ID>"}`, replacing both values. A token and these fields never authorize the supervised reader. Never treat a cached snapshot as a fresh device observation.

Choose one of inline suite_yaml or a single private suites filename, without a directory prefix. Supply the actual caller, device and build. Do not pass synthetic cold_boot_ms, crash_delta or avc_delta overrides. Unsupported, skipped, failed, incomplete and unrecovered results are errors even over HTTP 200. Inspect isError, ok and the full evidence, including simulated and recovery. For comparison require matching suite and plan, exact coverage and coherent timing and metric rows. WARN, REGRESSION and INCONCLUSIVE all return isError=true. A passing modeled run can be incomparable. CLI returns nonzero on rejection and Python returns ok=false. See the [daemon contract](daemon-api-v1.md).
