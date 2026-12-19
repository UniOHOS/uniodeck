//! Frozen 13-tool UnioDeck MCP tool catalog (`protocol/spec/mcp-tools-v1.md`) and
//! hard response guardrails (zero Base64 images, `<= 4096 B` inline JSON with disk spill).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::{Value, json};
use uniodeck_core::is_forbidden_ram_tmp;
use uniodeck_daemon::auth::now_epoch_ms;

static SPILL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Plugin namespace prefix (`17` characters).
pub const MCP_TOOL_PREFIX: &str = "mcp_uniodeck_ctl_";

/// Strict host tool-name hard limit (`64` chars).
pub const MCP_TOOL_NAME_HARD_LIMIT: usize = 64;

/// Stricter spec upper bound verified for all 13 tools (`40` chars, well below 64-char host limit).
pub const MCP_TOOL_NAME_SPEC_MAX: usize = 40;

/// Hard maximum inline response payload size in bytes (`4096 B`).
pub const MAX_MCP_INLINE_BYTES: usize = 4096;

/// Declarative specification of one MCP tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub mutates_device: bool,
}

/// Exact 13 coarse-grained MCP tools frozen in `protocol/spec/mcp-tools-v1.md`.
pub const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "device_status",
        description: "Inspect one device snapshot (or '*' to enumerate live devices in live-dev-v2). Supply the full current caller session ID for server validation.",
        mutates_device: false,
    },
    ToolSpec {
        name: "screen_capture",
        description: "Capture a display screenshot to disk (returns file path only, never Base64) with privacy blanking and visual anomaly flags.",
        mutates_device: false,
    },
    ToolSpec {
        name: "ui_tree",
        description: "Dump and filter the device UI hierarchy (spills full JSON to disk and returns bounded matched nodes).",
        mutates_device: false,
    },
    ToolSpec {
        name: "ui_act",
        description: "Execute a LeaseGate-checked UI action (tap, double_tap, long_press, swipe, key, utf8_text, clipboard_get/set, wait_element).",
        mutates_device: true,
    },
    ToolSpec {
        name: "shell_exec",
        description: "Execute a sentinel-wrapped shell command with accurate exit code, bounded summaries, and full disk output path.",
        mutates_device: true,
    },
    ToolSpec {
        name: "logs_query",
        description: "Query multi-source monotonic device logs (hilog, kmsg, avc, pstore, recovery, agent) with automatic >4 KiB spill.",
        mutates_device: false,
    },
    ToolSpec {
        name: "forensic_bundle",
        description: "Create a dual-directory forensic bundle (raw_private 0700 + redacted_shareable + Chinese SUMMARY.md + dual SHA256SUMS).",
        mutates_device: false,
    },
    ToolSpec {
        name: "lifecycle_op",
        description: "Execute an atomic safe-point lifecycle operation (flash_validate, flash_exec, reboot, wait_substate, stage1_read/exec, ms_bind, power_guard).",
        mutates_device: true,
    },
    ToolSpec {
        name: "regression_run",
        description: "Run a regression suite against a device build and persist timings, metrics, and crash/AVC deltas in SQLite WAL.",
        mutates_device: true,
    },
    ToolSpec {
        name: "baseline_diff",
        description: "Compare candidate build against baseline build in SQLite WAL and emit PASS/WARN/REGRESSION/INCONCLUSIVE verdict.",
        mutates_device: false,
    },
    ToolSpec {
        name: "takeover_status",
        description: "Inspect per-device LeaseGate state, read-only external lease status, and latest zero-password HumanInterventionSummary.",
        mutates_device: false,
    },
    ToolSpec {
        name: "hil_control",
        description: "Inspect or control Hardware-in-the-Loop USB mux routing, USB-PD profile, power sampling, and emergency cutoff.",
        mutates_device: true,
    },
    ToolSpec {
        name: "physical_snapshot",
        description: "Capture and perspective-rectify a physical display frame via host optical loopback camera (disk paths + exposure-robust SSIM/Edge-NCC/dHash verdict, never Base64).",
        mutates_device: false,
    },
];

/// Returns the fully-qualified Antigravity MCP tool identifier (`mcp_uniodeck_ctl_<name>`).
#[must_use]
pub fn qualified_tool_name(name: &str) -> String {
    format!("{MCP_TOOL_PREFIX}{name}")
}

/// Wire representation returned in MCP `tools/list`.
#[derive(Debug, Clone, Serialize)]
pub struct McpToolDescriptor {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Builds the complete `tools/list` catalog with JSON Schema definitions for all 13 tools.
#[must_use]
pub fn build_tool_descriptors() -> Vec<McpToolDescriptor> {
    TOOLS
        .iter()
        .map(|spec| McpToolDescriptor {
            name: spec.name,
            description: spec.description,
            input_schema: input_schema_for(spec.name),
        })
        .collect()
}

fn input_schema_for(name: &str) -> Value {
    match name {
        "device_status" | "takeover_status" => json!({
            "type": "object",
            "required": ["device_id","caller_session_id"],
            "properties": {
                "device_id": { "type": "string", "minLength": 1 },
                "caller_session_id": { "type": "string", "minLength": 1, "description": "Full current session identifier, including namespace. Declaration only." }
            },
            "additionalProperties": false
        }),
        "screen_capture" => json!({
            "type": "object",
            "required": ["device_id"],
            "properties": {
                "device_id": { "type": "string" },
                "display_id": { "type": "integer", "enum": [0, 1] },
                "include_ui_tree": { "type": "boolean" }
            },
            "additionalProperties": false
        }),
        "ui_tree" => json!({
            "type": "object",
            "required": ["device_id"],
            "properties": {
                "device_id": { "type": "string" },
                "query": { "type": "string" },
                "max_nodes": { "type": "integer", "minimum": 1, "maximum": 200 }
            },
            "additionalProperties": false
        }),
        "ui_act" => json!({
            "type": "object",
            "required": ["device_id", "caller_session_id", "action"],
            "properties": {
                "device_id": { "type": "string" },
                "caller_session_id": { "type": "string" },
                "action": {
                    "type": "string",
                    "enum": ["tap", "double_tap", "long_press", "swipe", "key", "utf8_text", "clipboard_get", "clipboard_set", "wait_element"]
                },
                "display_id": { "type": "integer", "enum": [0, 1] },
                "x": { "type": "integer" },
                "y": { "type": "integer" },
                "x2": { "type": "integer" },
                "y2": { "type": "integer" },
                "duration_ms": { "type": "integer" },
                "keycode": { "type": "integer" },
                "modifiers": { "type": "integer", "minimum": 0, "maximum": 15 },
                "text": { "type": "string" },
                "preserve_clipboard": { "type": "boolean" },
                "selector": { "type": "string" },
                "timeout_ms": { "type": "integer" }
            },
            "additionalProperties": false
        }),
        "shell_exec" => json!({
            "type": "object",
            "required": ["device_id", "caller_session_id", "command"],
            "properties": {
                "device_id": { "type": "string" },
                "caller_session_id": { "type": "string" },
                "command": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 300000 }
            },
            "additionalProperties": false
        }),
        "logs_query" => json!({
            "type": "object",
            "required": ["device_id"],
            "properties": {
                "device_id": { "type": "string" },
                "sources": { "type": "array", "items": { "type": "string" } },
                "since_ms": { "type": "integer" },
                "until_ms": { "type": "integer" },
                "min_level": { "type": "string" },
                "keyword": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000 }
            },
            "additionalProperties": false
        }),
        "forensic_bundle" => json!({
            "type": "object",
            "required": ["device_id"],
            "properties": {
                "device_id": { "type": "string" },
                "window_sec": { "type": "integer", "minimum": 5, "maximum": 600 },
                "reason": { "type": "string" }
            },
            "additionalProperties": false
        }),
        "lifecycle_op" => json!({
            "type": "object",
            "required": ["device_id", "caller_session_id", "op", "params"],
            "properties": {
                "device_id": { "type": "string" },
                "caller_session_id": { "type": "string" },
                "op": {
                    "type": "string",
                    "enum": ["flash_validate", "flash_exec", "reboot", "wait_substate", "stage1_read", "stage1_exec", "ms_bind", "power_guard"]
                },
                "params": { "type": "object" }
            },
            "additionalProperties": false
        }),
        "regression_run" => json!({
            "type": "object",
            "required": ["device_id", "caller_session_id", "build_tag"],
            "properties": {
                "device_id": { "type": "string" },
                "caller_session_id": { "type": "string" },
                "suite_path": { "type": "string" },
                "build_tag": { "type": "string" },
                "suite_yaml": { "type": "string" },
                "cold_boot_ms": { "type": "integer" },
                "crash_delta": { "type": "integer" },
                "avc_delta": { "type": "integer" }
            },
            "additionalProperties": false
        }),
        "baseline_diff" => json!({
            "type": "object",
            "required": ["device_id", "baseline_build", "candidate_build"],
            "properties": {
                "device_id": { "type": "string" },
                "baseline_build": { "type": "string" },
                "candidate_build": { "type": "string" }
            },
            "additionalProperties": false
        }),
        "hil_control" => json!({
            "type": "object",
            "required": ["op"],
            "properties": {
                "op": {
                    "type": "string",
                    "enum": ["status", "set_usb_route", "set_pd_profile", "vbus_power_cycle", "inject_fault", "emergency_cutoff", "reset_cutoff"]
                },
                "device_id": { "type": "string" },
                "caller_session_id": { "type": "string" },
                "params": { "type": "object" }
            },
            "additionalProperties": false
        }),
        "physical_snapshot" => json!({
            "type": "object",
            "required": ["device_id"],
            "properties": {
                "device_id": { "type": "string", "minLength": 1 },
                "camera_id": { "type": "string" },
                "compare_virtual": { "type": "boolean" },
                "display_id": { "type": "integer", "enum": [0, 1] }
            },
            "additionalProperties": false
        }),
        _ => json!({ "type": "object" }),
    }
}

/// Checks whether a JSON value or serialized text contains inline Base64 image data URIs.
#[must_use]
pub fn contains_base64_image(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("data:image/") && lower.contains("base64,")
}

/// Strips any accidental `data:image/...;base64,...` strings recursively from JSON values.
pub fn strip_base64_images(value: &mut Value) {
    match value {
        Value::String(s) => {
            if contains_base64_image(s) {
                *s = "[OMITTED_BASE64_IMAGE_USE_FILE_PATH]".to_owned();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                strip_base64_images(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                strip_base64_images(v);
            }
        }
        _ => {}
    }
}

/// Enforces the `<= 4096 B` inline MCP text guardrail and zero Base64 image invariant.
///
/// Whenever serialized JSON exceeds `4096 B`, spills the complete JSON to
/// `<state_dir>/spills/mcp_<tool>_<ts>.json` (`0700`/`0600`) and returns a compact valid JSON
/// summary containing `spill_path` strictly `<= 4096 B`.
pub fn format_bounded_mcp_text(
    tool_name: &str,
    mut payload: Value,
    state_dir: &Path,
) -> Result<String, std::io::Error> {
    strip_base64_images(&mut payload);
    let compact = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    if compact.len() <= MAX_MCP_INLINE_BYTES {
        return Ok(compact);
    }

    let spill_path = spill_oversized_payload(tool_name, &compact, state_dir)?;
    let spill_str = spill_path.display().to_string();

    if matches!(tool_name, "baseline_diff" | "regression_run") {
        let mut summary = json!({"truncated":true,"tool":tool_name,"original_bytes":compact.len(),"spill_path":spill_str});
        for k in [
            "ok",
            "verdict",
            "performance_verdict",
            "baseline_run_id",
            "candidate_run_id",
            "baseline_run",
            "candidate_run",
            "run_id",
            "status",
            "passed",
            "failed",
            "skipped",
            "recovery",
        ] {
            if let Some(v) = payload.get(k) {
                summary[k] = v.clone();
            }
        }
        // A shortened response cannot itself establish acceptance.
        let encoded = uniodeck_core::outcome::checked(summary, false).to_string();
        if encoded.len() > MAX_MCP_INLINE_BYTES {
            return Err(std::io::Error::other(
                "outcome summary exceeds inline limit",
            ));
        }
        return Ok(encoded);
    }

    // Reserve plenty of room for JSON envelope + spill_path + preview.
    let base_overhead = spill_str.len() + 200;
    let preview_budget = MAX_MCP_INLINE_BYTES.saturating_sub(base_overhead).min(1024);
    let preview = truncate_utf8(&compact, preview_budget);

    let summary = json!({
        "truncated": true,
        "tool": tool_name,
        "original_bytes": compact.len(),
        "spill_path": spill_str,
        "preview": preview,
    });
    let mut encoded = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_owned());
    if encoded.len() > MAX_MCP_INLINE_BYTES {
        let minimal = json!({
            "truncated": true,
            "tool": tool_name,
            "original_bytes": compact.len(),
            "spill_path": spill_path.display().to_string(),
        });
        encoded = serde_json::to_string(&minimal).unwrap_or_else(|_| "{}".to_owned());
    }
    Ok(encoded)
}

fn ensure_spill_dir_0700(spills_dir: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = spills_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut parent_builder = DirBuilder::new();
        parent_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            parent_builder.mode(0o700);
        }
        parent_builder.create(parent)?;
    }

    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(spills_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(spills_dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink or non-directory spill dir '{}'",
                        spills_dir.display()
                    ),
                ));
            }
        }
        Err(err) => return Err(err),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(spills_dir)?;
        let meta = dir_fd.metadata()?;
        // SAFETY: `geteuid()` is a trivial read-only POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "spill dir '{}' owner uid {} does not match euid {euid}",
                    spills_dir.display(),
                    meta.uid()
                ),
            ));
        }
        dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn spill_oversized_payload(
    tool_name: &str,
    content: &str,
    state_dir: &Path,
) -> Result<PathBuf, std::io::Error> {
    if is_forbidden_ram_tmp(state_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to spill MCP output under RAM tmpfs: {}",
                state_dir.display()
            ),
        ));
    }
    let spills_dir = state_dir.join("spills");
    ensure_spill_dir_0700(&spills_dir)?;

    let safe_tool: String = tool_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let seq = SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
    let seq_nonce = format!("{}_{}_{}", now_epoch_ms(), std::process::id(), seq);
    let path = spills_dir.join(format!("mcp_{safe_tool}_{seq_nonce}.json"));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(path)
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state_dir(tag: &str) -> tempfile::TempDir {
        let base = std::env::var_os("UNIODECK_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(".build_tmp")
                    .join("test-app-state")
            });
        fs::create_dir_all(&base).expect("create test state base");
        tempfile::Builder::new()
            .prefix(&format!("{tag}_"))
            .tempdir_in(&base)
            .expect("create temp dir")
    }

    #[test]
    fn outcome_spill_keeps_both_ids_and_rejection() {
        let dir = test_state_dir("outcome");
        let payload = json!({"ok":false,"verdict":"INCONCLUSIVE","baseline_run_id":"a","candidate_run_id":"b","padding":"x".repeat(8192)});
        let text = format_bounded_mcp_text("baseline_diff", payload, dir.path()).unwrap();
        assert!(text.len() <= MAX_MCP_INLINE_BYTES);
        let summary: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(summary["truncated"], true);
        assert_eq!(summary["ok"], false);
        assert_eq!(summary["baseline_run_id"], "a");
        assert_eq!(summary["candidate_run_id"], "b");
    }

    #[test]
    fn targeted_status_schema_requires_both_declarations() {
        for name in ["device_status", "takeover_status"] {
            let schema = input_schema_for(name);
            assert_eq!(
                schema["required"],
                json!(["device_id", "caller_session_id"])
            );
            assert_eq!(schema["additionalProperties"], false);
            for key in ["device_id", "caller_session_id"] {
                assert_eq!(schema["properties"][key]["type"], "string");
                assert_eq!(schema["properties"][key]["minLength"], 1);
            }
        }
    }

    #[test]
    fn static_contract_exactly_13_tools_and_name_length_bounds() {
        assert_eq!(TOOLS.len(), 13, "MCP surface MUST expose exactly 13 tools");

        let expected_names = [
            "device_status",
            "screen_capture",
            "ui_tree",
            "ui_act",
            "shell_exec",
            "logs_query",
            "forensic_bundle",
            "lifecycle_op",
            "regression_run",
            "baseline_diff",
            "takeover_status",
            "hil_control",
            "physical_snapshot",
        ];
        let actual_names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(actual_names, expected_names);
        assert_eq!(qualified_tool_name("physical_snapshot").len(), 34);

        for tool in TOOLS {
            let full = qualified_tool_name(tool.name);
            assert!(
                full.len() <= MCP_TOOL_NAME_SPEC_MAX,
                "tool '{full}' len {} exceeds spec max {MCP_TOOL_NAME_SPEC_MAX}",
                full.len()
            );
            assert!(
                full.len() <= MCP_TOOL_NAME_HARD_LIMIT,
                "tool '{full}' len {} exceeds host hard limit {MCP_TOOL_NAME_HARD_LIMIT}",
                full.len()
            );
        }

        let descriptors = build_tool_descriptors();
        assert_eq!(descriptors.len(), 13);
    }

    #[test]
    fn strips_base64_images_and_spills_payloads_above_4096_bytes() {
        let dir = test_state_dir("mcp_guardrails");

        let img_payload = json!({
            "image_path": "/var/state/cap.png",
            "accidental_inline": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="
        });
        let clean = format_bounded_mcp_text("screen_capture", img_payload, dir.path())
            .expect("format clean");
        assert!(!contains_base64_image(&clean));
        assert!(clean.len() <= MAX_MCP_INLINE_BYTES);

        let huge_payload = json!({
            "entries": vec!["x".repeat(256); 40]
        });
        let bounded =
            format_bounded_mcp_text("logs_query", huge_payload, dir.path()).expect("format huge");
        assert!(
            bounded.len() <= MAX_MCP_INLINE_BYTES,
            "bounded payload len {} exceeded {MAX_MCP_INLINE_BYTES}",
            bounded.len()
        );
        let parsed: Value = serde_json::from_str(&bounded).expect("parse bounded json");
        assert_eq!(parsed["truncated"], Value::Bool(true));
        let spill_path = PathBuf::from(parsed["spill_path"].as_str().expect("spill_path"));
        assert!(spill_path.is_file());
        let spilled_text = fs::read_to_string(&spill_path).expect("read spill file");
        assert!(spilled_text.len() > MAX_MCP_INLINE_BYTES);
    }

    #[test]
    fn schemas_expose_wave_b_fields_and_hil_enum() {
        let descriptors = build_tool_descriptors();
        let by_name = |name: &str| {
            descriptors
                .iter()
                .find(|d| d.name == name)
                .expect("tool descriptor")
        };

        let ui_act = &by_name("ui_act").input_schema;
        assert_eq!(
            ui_act["properties"]["preserve_clipboard"]["type"],
            "boolean"
        );
        assert_eq!(ui_act["properties"]["modifiers"]["minimum"], 0);
        assert_eq!(ui_act["properties"]["modifiers"]["maximum"], 15);

        let logs = &by_name("logs_query").input_schema;
        assert_eq!(logs["properties"]["until_ms"]["type"], "integer");

        let reg = &by_name("regression_run").input_schema;
        let reg_req = reg["required"].as_array().expect("required array");
        assert!(!reg_req.iter().any(|v| v == "suite_path"));

        let hil = &by_name("hil_control").input_schema;
        assert_eq!(hil["properties"]["device_id"]["type"], "string");
        let ops: Vec<&str> = hil["properties"]["op"]["enum"]
            .as_array()
            .expect("op enum")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            ops,
            vec![
                "status",
                "set_usb_route",
                "set_pd_profile",
                "vbus_power_cycle",
                "inject_fault",
                "emergency_cutoff",
                "reset_cutoff"
            ]
        );
    }

    #[test]
    fn concurrent_spills_never_collide_and_enforce_0600() {
        use std::collections::HashSet;
        use std::sync::Arc;

        let dir = test_state_dir("mcp_concurrent_spill");
        let state_dir = Arc::new(dir.path().to_path_buf());
        let mut handles = Vec::new();

        for idx in 0..16usize {
            let sd = Arc::clone(&state_dir);
            handles.push(std::thread::spawn(move || {
                let payload = json!({
                    "worker": idx,
                    "entries": vec![format!("worker_{idx}_payload_{}", "Z".repeat(256)); 24]
                });
                let bounded =
                    format_bounded_mcp_text("logs_query", payload, &sd).expect("spill ok");
                let parsed: Value = serde_json::from_str(&bounded).expect("parse bounded");
                let path = PathBuf::from(parsed["spill_path"].as_str().expect("spill_path"));
                let content = fs::read_to_string(&path).expect("read spill");
                let full: Value = serde_json::from_str(&content).expect("valid full json");
                assert_eq!(full["worker"], idx);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600);
                }
                path
            }));
        }

        let mut unique_paths = HashSet::new();
        for h in handles {
            let p = h.join().expect("worker join");
            assert!(
                unique_paths.insert(p.clone()),
                "duplicate spill path generated concurrently: {}",
                p.display()
            );
        }
        assert_eq!(unique_paths.len(), 16);
    }
}
