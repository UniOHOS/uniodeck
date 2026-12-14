//! HTTP REST control-plane routes (`/api/v1/*`) and static `ui-web/dist/` hosting matching
//! `protocol/spec/daemon-api-v1.md`.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tower_http::services::{ServeDir, ServeFile};
use uniodeck_core::{
    BaselineDiffError, CallerAuth, LeaseGateError, LeaseGateState, LogAggregatorError, LogQuery,
};
use uniodeck_hil::{HilError, HilStatus};
use uniodeck_proto::{LogLevel, LogSource};

use crate::AppState;
use crate::auth::{
    ApiError, AuthenticatedCaller, DAEMON_VERSION, authenticate_headers, validate_origin_header,
};
use crate::device_manager::{
    DaemonProfile, DeviceManagerError, RegressionRequestDto, UiActRequestDto,
};
use crate::physical_optical::{
    OpticalCalibrationRequest, OpticalSnapshotRequest, ensure_optical_capture_allowed,
    spawn_ffmpeg_mjpeg_stream,
};
use crate::ws_hub::ws_device_handler;

/// Builds the complete Axum router with outer exact-origin CORS middleware, all `/api/v1/*`,
/// `/ws/v1/*`, and optional `/` static UI.
pub fn build_router(state: Arc<AppState>, ui_dist_dir: Option<PathBuf>) -> Router {
    let cors_state = Arc::clone(&state);
    let api_router = Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/devices", get(list_devices_handler))
        .route("/api/v1/devices/{id}/status", get(device_status_handler))
        .route("/api/v1/devices/{id}/capture", post(capture_handler))
        .route(
            "/api/v1/devices/{id}/captures/{filename}",
            get(get_capture_image_handler),
        )
        .route("/api/v1/devices/{id}/ui-tree", get(ui_tree_handler))
        .route("/api/v1/devices/{id}/ui-act", post(ui_act_handler))
        .route("/api/v1/devices/{id}/shell", post(shell_handler))
        .route("/api/v1/devices/{id}/logs", get(logs_handler))
        .route(
            "/api/v1/devices/{id}/faultlogs",
            get(list_faultlogs_handler),
        )
        .route(
            "/api/v1/devices/{id}/faultlogs/{filename}",
            get(get_faultlog_content_handler),
        )
        .route("/api/v1/devices/{id}/pstore", get(get_pstore_handler))
        .route(
            "/api/v1/devices/{id}/forensic-bundle",
            post(forensic_bundle_handler),
        )
        .route("/api/v1/devices/{id}/lifecycle", post(lifecycle_handler))
        .route(
            "/api/v1/devices/{id}/takeover",
            get(get_takeover_handler).post(post_takeover_handler),
        )
        .route("/api/v1/devices/{id}/handback", post(handback_handler))
        .route(
            "/api/v1/devices/{id}/force-unlock",
            post(force_unlock_handler),
        )
        .route("/api/v1/devices/{id}/regression", post(regression_handler))
        .route("/api/v1/baselines/diff", get(baselines_diff_handler))
        .route("/api/v1/hil/status", get(hil_status_handler))
        .route("/api/v1/hil/control", post(hil_control_handler))
        .route(
            "/api/v1/physical/cameras",
            get(list_physical_cameras_handler),
        )
        .route(
            "/api/v1/devices/{id}/physical/calibration",
            get(get_physical_calibration_handler)
                .post(post_physical_calibration_handler)
                .delete(delete_physical_calibration_handler),
        )
        .route(
            "/api/v1/devices/{id}/physical/snapshot",
            post(post_physical_snapshot_handler),
        )
        .route(
            "/api/v1/devices/{id}/physical/frame",
            get(get_physical_frame_handler),
        )
        .route(
            "/api/v1/devices/{id}/physical/stream",
            get(get_physical_stream_handler),
        )
        .route("/ws/v1/devices/{id}", get(ws_device_handler))
        .with_state(state);

    let router = if let Some(dist_dir) = ui_dist_dir
        && dist_dir.join("index.html").is_file()
    {
        let index_file = dist_dir.join("index.html");
        let serve = ServeDir::new(dist_dir).fallback(ServeFile::new(index_file));
        api_router.fallback_service(serve)
    } else {
        api_router
    };

    router.layer(middleware::from_fn_with_state(
        cors_state,
        cors_origin_middleware,
    ))
}

async fn cors_origin_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    state.devices.touch_activity();
    let origin_header = req.headers().get(header::ORIGIN).cloned();
    let Some(raw_origin) = origin_header else {
        return next.run(req).await;
    };

    let Ok(origin_str) = raw_origin.to_str() else {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_ORIGIN_FORBIDDEN",
            "Malformed Origin header",
            false,
        )
        .into_response();
    };
    let trimmed = origin_str.trim();
    if !state.origin_allowlist.is_allowed(trimmed) {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_ORIGIN_FORBIDDEN",
            format!("Origin '{trimmed}' is not in the exact loopback allowlist"),
            false,
        )
        .into_response();
    }

    let Ok(exact_origin) = HeaderValue::from_str(trimmed) else {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_ORIGIN_FORBIDDEN",
            "Malformed Origin header",
            false,
        )
        .into_response();
    };

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let headers = resp.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, exact_origin);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, X-UnioDeck-Caller"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        return resp;
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, exact_origin);
    append_vary_origin(headers);
    resp
}

fn append_vary_origin(headers: &mut HeaderMap) {
    if let Some(existing) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        if existing
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("origin"))
        {
            return;
        }
        let merged = format!("{existing}, Origin");
        if let Ok(val) = HeaderValue::from_str(&merged) {
            headers.insert(header::VARY, val);
            return;
        }
    }
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}

fn map_manager_error(err: DeviceManagerError) -> ApiError {
    match err {
        DeviceManagerError::DeviceNotFound(id) => {
            ApiError::not_found("ERR_DEVICE_NOT_FOUND", format!("device '{id}' not found"))
        }
        DeviceManagerError::InvalidArgument(msg) => {
            ApiError::bad_request("ERR_INVALID_ARGUMENT", msg)
        }
        DeviceManagerError::Logs(LogAggregatorError::InvalidRegex(msg)) => {
            ApiError::bad_request("ERR_INVALID_REGEX", msg)
        }
        DeviceManagerError::BaselineDiff(BaselineDiffError::BaselineNotFound {
            device_id,
            build_tag,
        }) => ApiError::not_found(
            "ERR_BASELINE_NOT_FOUND",
            format!("no baseline run found for device '{device_id}' build '{build_tag}'"),
        ),
        DeviceManagerError::BaselineDiff(BaselineDiffError::CandidateNotFound {
            device_id,
            build_tag,
        }) => ApiError::not_found(
            "ERR_CANDIDATE_NOT_FOUND",
            format!("no candidate run found for device '{device_id}' build '{build_tag}'"),
        ),
        DeviceManagerError::Hil(HilError::CutoffActive { reason }) => {
            ApiError::conflict("ERR_HIL_CUTOFF_ACTIVE", reason)
        }
        DeviceManagerError::Hil(HilError::InvalidPdProfile(msg)) => {
            ApiError::bad_request("ERR_INVALID_PD_PROFILE", msg)
        }
        DeviceManagerError::Hil(other) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "ERR_HIL_FAULT",
            other.to_string(),
            true,
        ),
        DeviceManagerError::PrivacyProtected(msg) => {
            ApiError::new(StatusCode::FORBIDDEN, "ERR_PRIVACY_PROTECTED", msg, false)
        }
        DeviceManagerError::OpticalUnavailable(msg) => {
            ApiError::not_found("ERR_OPTICAL_CAMERA_UNAVAILABLE", msg)
        }
        DeviceManagerError::NotFound(msg) => ApiError::not_found("ERR_NOT_FOUND", msg),
        other => ApiError::internal(other.to_string()),
    }
}

/// `GET /api/v1/health` (unauthenticated loopback liveness).
async fn health_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_origin_header(&headers, &state.origin_allowlist)?;
    let stall_count = state
        .devices
        .registered_device_ids()
        .into_iter()
        .filter(|id| {
            state
                .devices
                .get_device(id)
                .is_ok_and(|dev| dev.physical_display_health_snapshot().stall_detected)
        })
        .count();
    let stall_detected = stall_count > 0;
    let body = match state.devices.runtime_mode() {
        DaemonProfile::OfflineSimulation => serde_json::json!({
            "ok": true,
            "version": DAEMON_VERSION,
            "profile": "offline-simulation-v2",
            "physical_stall_detected": stall_detected,
            "physical_display_stall_count": stall_count,
        }),
        DaemonProfile::LiveDev => serde_json::json!({
            "ok": true,
            "profile": "live-dev-v2",
            "mode": "live-dev",
            "version": DAEMON_VERSION,
            "physical_stall_detected": stall_detected,
            "physical_display_stall_count": stall_count,
        }),
    };
    Ok(Json(body))
}

/// `GET /api/v1/devices`
async fn list_devices_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    if state.devices.runtime_mode() == DaemonProfile::OfflineSimulation {
        let devices = state.devices.list_devices();
        return Ok(Json(
            serde_json::json!({ "devices": devices, "live_read": false }),
        ));
    }

    // `live-dev-v2`: require human_token OR an agent caller with an explicit valid X-UnioDeck-Caller.
    if let AuthenticatedCaller::Agent {
        caller_session_id, ..
    } = &caller
    {
        let valid = caller_session_id
            .as_deref()
            .filter(|id| {
                !id.is_empty()
                    && !id.ends_with(':')
                    && id.bytes().all(|b| b.is_ascii_graphic() && b != b',')
                    && !matches!(*id, "agent-readonly" | "human-operator" | "uniodeck-cli")
                    && id
                        .strip_prefix("py-sdk-")
                        .is_none_or(|s| !s.bytes().all(|b| b.is_ascii_digit()))
            })
            .is_some();
        if !valid {
            return Err(ApiError::from_lease_gate(
                LeaseGateError::MissingCallerSessionId,
            ));
        }
    }
    let devices = state.devices.list_devices_live().await;
    let live_read = devices.is_empty() || devices.iter().any(|d| !d.simulated);
    let device_vals: Vec<serde_json::Value> = devices
        .into_iter()
        .map(|d| {
            let dev_live = !d.simulated;
            let mut val = serde_json::to_value(d).unwrap_or(serde_json::Value::Null);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("live_read".to_owned(), serde_json::Value::Bool(dev_live));
            }
            val
        })
        .collect();
    Ok(Json(serde_json::json!({
        "devices": device_vals,
        "live_read": live_read,
    })))
}

/// `GET /api/v1/devices/{id}/status`
async fn device_status_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, _id) =
        crate::auth::authenticate_status(&headers, &state.tokens, &state.origin_allowlist)?;
    if uri.query().is_some() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "ERR_SUPERVISOR_REQUIRED",
            "Snapshot only",
            false,
        ));
    }
    if device_id.trim() != device_id
        || matches!(device_id.as_str(), "" | "." | ".." | "*")
        || device_id.contains(',')
        || device_id.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(
            "ERR_INVALID_PARAMS",
            "Expected a single target",
        ));
    }
    let (status, live_read) = match state.devices.runtime_mode() {
        DaemonProfile::OfflineSimulation => {
            let st = state
                .devices
                .device_status(&device_id)
                .map_err(map_manager_error)?;
            (st, false)
        }
        DaemonProfile::LiveDev => {
            let st = state
                .devices
                .device_status_live(&device_id)
                .await
                .map_err(map_manager_error)?;
            let lr = !st.simulated;
            (st, lr)
        }
    };
    let mut val = serde_json::to_value(status).map_err(|e| ApiError::internal(e.to_string()))?;
    val["live_read"] = live_read.into();
    if let Some(dev_obj) = val.get_mut("device").and_then(|v| v.as_object_mut()) {
        dev_obj.insert("live_read".to_owned(), live_read.into());
    }
    Ok(Json(val))
}

#[derive(Debug, Default, Deserialize)]
struct CaptureRequestBody {
    #[serde(default)]
    display_id: u8,
    #[serde(default)]
    include_ui_tree: bool,
}

/// `POST /api/v1/devices/{id}/capture`
async fn capture_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<CaptureRequestBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let res = state
        .devices
        .capture_screen(&device_id, req.display_id, req.include_ui_tree)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `GET /api/v1/devices/{id}/captures/{filename}` (Bearer-authenticated single-segment image preview).
async fn get_capture_image_handler(
    State(state): State<Arc<AppState>>,
    Path((device_id, filename)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;

    if filename.is_empty()
        || filename.len() > 160
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || !filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(ApiError::bad_request(
            "ERR_INVALID_FILENAME",
            "capture filename must be a safe single segment",
        ));
    }
    let content_type = if filename.ends_with(".png") {
        "image/png"
    } else if filename.ends_with(".jpg") || filename.ends_with(".jpeg") {
        "image/jpeg"
    } else {
        return Err(ApiError::bad_request(
            "ERR_UNSUPPORTED_MEDIA",
            "capture filename must end with .png, .jpg, or .jpeg",
        ));
    };

    let full_path = state.devices.state_dir().join("captures").join(&filename);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(&full_path)
        .map_err(|_| ApiError::not_found("ERR_CAPTURE_NOT_FOUND", "capture image not found"))?;
    let meta = file
        .metadata()
        .map_err(|_| ApiError::not_found("ERR_CAPTURE_NOT_FOUND", "capture image unavailable"))?;
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err(ApiError::not_found(
            "ERR_CAPTURE_NOT_FOUND",
            "capture image invalid or oversized",
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .map_err(|e| ApiError::internal(format!("read capture image failed: {e}")))?;

    let mut resp = Response::new(axum::body::Body::from(bytes));
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct UiTreeQueryParams {
    query: Option<String>,
    max_nodes: Option<usize>,
}

/// `GET /api/v1/devices/{id}/ui-tree`
async fn ui_tree_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<UiTreeQueryParams>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let res = state
        .devices
        .query_ui_tree_live(&device_id, q.query.as_deref(), q.max_nodes)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `POST /api/v1/devices/{id}/ui-act` (`LeaseGate`-gated)
async fn ui_act_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UiActRequestDto>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let auth = caller.into_mutation_caller()?;
    let gate = state.devices.lease_gates().gate_for(&device_id);
    gate.authorize_mutation(&auth)
        .await
        .map_err(ApiError::from_lease_gate)?;

    let res = state
        .devices
        .execute_ui_act(&device_id, &req, caller.is_human())
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Deserialize)]
struct ShellRequestBody {
    command: String,
    #[serde(default = "default_shell_timeout_ms")]
    timeout_ms: u64,
}

fn default_shell_timeout_ms() -> u64 {
    15_000
}

/// `POST /api/v1/devices/{id}/shell` (`LeaseGate`-gated)
async fn shell_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ShellRequestBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let auth = caller.into_mutation_caller()?;
    let gate = state.devices.lease_gates().gate_for(&device_id);
    gate.authorize_mutation(&auth)
        .await
        .map_err(ApiError::from_lease_gate)?;

    let res = state
        .devices
        .execute_shell(&device_id, &req.command, req.timeout_ms)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Default, Deserialize)]
struct LogsQueryParams {
    before_seq: Option<u64>,
    sources: Option<String>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    min_level: Option<String>,
    keyword: Option<String>,
    regex: Option<bool>,
    exclude: Option<String>,
    exclude_tag: Option<String>,
    tag: Option<String>,
    pid: Option<u32>,
    domain: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub(crate) struct WireLogEntryDto {
    #[serde(flatten)]
    timing: uniodeck_core::log_aggregator::LogTiming,
    seq: u64,
    pts_us: u64,
    wall_ts_ms: u64,
    source_id: u8,
    source: &'static str,
    level_id: u8,
    level: &'static str,
    line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
}

impl From<uniodeck_core::AggregatedLogEntry> for WireLogEntryDto {
    fn from(e: uniodeck_core::AggregatedLogEntry) -> Self {
        Self {
            timing: e.timing,
            seq: e.seq,
            pts_us: e.pts_us,
            wall_ts_ms: e.wall_ts_ms,
            source_id: e.source.as_u8(),
            source: log_source_upper(e.source),
            level_id: e.level.as_u8(),
            level: e.level.as_str(),
            line: e.line,
            pid: e.pid,
            tid: e.tid,
            domain: e.domain,
            tag: e.tag,
        }
    }
}

/// Logs query
async fn logs_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<LogsQueryParams>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let sources = match q.sources {
        Some(ref raw) if !raw.trim().is_empty() => {
            let mut list = Vec::new();
            for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let src = parse_log_source(item).ok_or_else(|| {
                    ApiError::bad_request(
                        "ERR_INVALID_LOG_SOURCE",
                        format!("unknown log source '{item}'"),
                    )
                })?;
                list.push(src);
            }
            Some(list)
        }
        _ => None,
    };
    let min_level = match q.min_level {
        Some(ref raw) if !raw.trim().is_empty() => {
            let lvl = parse_log_level(raw).ok_or_else(|| {
                ApiError::bad_request(
                    "ERR_INVALID_LOG_LEVEL",
                    format!("unknown log level '{raw}'"),
                )
            })?;
            Some(lvl)
        }
        _ => None,
    };

    let query = LogQuery {
        browse: true,
        before_seq: q.before_seq,
        max_inline_bytes: Some(512 * 1024),
        sources,
        since_ms: q.since_ms,
        until_ms: q.until_ms,
        min_level,
        keyword: q.keyword,
        regex: q.regex,
        exclude: q.exclude,
        exclude_tag: q.exclude_tag,
        tag: q.tag,
        pid: q.pid,
        domain: q.domain,
        limit: Some(q.limit.unwrap_or(250).clamp(1, 1000)),
        ..LogQuery::default()
    };
    let res = state
        .devices
        .query_logs_live(&device_id, &query)
        .await
        .map_err(map_manager_error)?;

    let wire_entries: Vec<WireLogEntryDto> =
        res.entries.into_iter().map(WireLogEntryDto::from).collect();

    Ok(Json(serde_json::json!({
        "total_matched": res.total_matched,
        "limited_count": res.limited_count,
        "next_before_seq": res.next_before_seq,
        "count": res.count,
        "entries": wire_entries,
        "truncated": res.truncated,
        "spill_path": res.spill_path.map(|p| p.display().to_string()),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct FaultLogsQueryParams {
    limit: Option<usize>,
}

/// `GET /api/v1/devices/{id}/faultlogs?limit=50`
async fn list_faultlogs_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<FaultLogsQueryParams>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dto = state
        .devices
        .list_faultlogs(&device_id, q.limit)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(dto).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `GET /api/v1/devices/{id}/faultlogs/{filename}`
async fn get_faultlog_content_handler(
    State(state): State<Arc<AppState>>,
    Path((device_id, filename)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dto = state
        .devices
        .read_faultlog_content(&device_id, &filename)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(dto).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `GET /api/v1/devices/{id}/pstore`
async fn get_pstore_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dto = state
        .devices
        .read_pstore(&device_id)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(dto).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Default, Deserialize)]
struct ForensicBundleRequestBody {
    #[serde(default = "default_forensic_window")]
    window_sec: u32,
    #[serde(default)]
    reason: String,
}

fn default_forensic_window() -> u32 {
    60
}

/// `POST /api/v1/devices/{id}/forensic-bundle`
async fn forensic_bundle_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<ForensicBundleRequestBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let dto = state
        .devices
        .create_forensic_bundle_dto_live(&device_id, req.window_sec, &req.reason)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(dto).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `POST /api/v1/devices/{id}/lifecycle` (`LeaseGate` atomic-gated)
async fn lifecycle_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let op = body
        .get("op")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request("ERR_INVALID_ARGUMENT", "lifecycle request requires 'op'")
        })?
        .to_owned();
    let params = body.get("params").cloned().unwrap_or_else(|| body.clone());

    let auth = caller.into_mutation_caller()?;
    let gate = state.devices.lease_gates().gate_for(&device_id);
    let _atomic_guard = gate
        .begin_atomic_op(&auth, format!("lifecycle:{op}"))
        .await
        .map_err(ApiError::from_lease_gate)?;

    let res = state
        .devices
        .execute_lifecycle(&device_id, &op, &params, caller.is_human())
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

/// `GET /api/v1/devices/{id}/takeover`
async fn get_takeover_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (_, _id) =
        crate::auth::authenticate_status(&headers, &state.tokens, &state.origin_allowlist)?;
    if uri.query().is_some()
        || device_id.trim() != device_id
        || matches!(device_id.as_str(), "" | "." | ".." | "*")
        || device_id.contains(',')
        || device_id.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(
            "ERR_INVALID_PARAMS",
            "Expected a single target",
        ));
    }
    let dev = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let gate = state.devices.lease_gates().gate_for(&device_id);
    let status = gate.status(_id).await;
    let live_read = state.devices.runtime_mode() == DaemonProfile::LiveDev && !dev.is_simulated();
    let mut val = serde_json::to_value(status).map_err(|e| ApiError::internal(e.to_string()))?;
    val["live_read"] = live_read.into();
    Ok(Json(val))
}

/// `POST /api/v1/devices/{id}/takeover` (`human_token` exclusive)
async fn post_takeover_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dev = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let human_auth = caller.require_human()?;
    let substate_before = dev.substate_str().to_owned();

    let gate = state.devices.lease_gates().gate_for(&device_id);
    let outcome = gate
        .request_takeover(&human_auth, substate_before)
        .map_err(ApiError::from_lease_gate)?;
    let status = gate.status(caller.session_id_for_read()).await;

    state.devices.broadcast_takeover_state(
        &device_id,
        status.gate_state,
        &status.external_lease,
        status.last_summary.as_ref(),
    );

    Ok(Json(serde_json::json!({
        "device_id": status.device_id,
        "gate_state": outcome.gate_state,
        "drained_immediately": outcome.drained_immediately,
        "active_atomic_ops": outcome.active_atomic_ops,
        "external_lease": status.external_lease,
        "last_summary": status.last_summary,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct HandbackRequestBody {
    #[serde(default)]
    note: Option<String>,
}

/// `POST /api/v1/devices/{id}/handback` (`human_token` exclusive)
async fn handback_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<HandbackRequestBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dev = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let human_auth = caller.require_human()?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let substate_after = dev.substate_str().to_owned();

    let gate = state.devices.lease_gates().gate_for(&device_id);
    let summary = gate
        .handback(&human_auth, substate_after, req.note)
        .map_err(ApiError::from_lease_gate)?;
    let status = gate.status(caller.session_id_for_read()).await;

    state.devices.broadcast_takeover_state(
        &device_id,
        status.gate_state,
        &status.external_lease,
        Some(&summary),
    );

    let val = serde_json::to_value(summary).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Default, Deserialize)]
struct ForceUnlockRequestBody {
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/v1/devices/{id}/force-unlock` (`human_token` exclusive)
async fn force_unlock_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<ForceUnlockRequestBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let human_auth = caller.require_human()?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let reason = req
        .reason
        .unwrap_or_else(|| "operator force-unlock".to_owned());

    let gate = state.devices.lease_gates().gate_for(&device_id);
    let summary = gate
        .force_unlock(&human_auth, reason)
        .map_err(ApiError::from_lease_gate)?;
    let status = gate.status(caller.session_id_for_read()).await;

    state.devices.broadcast_takeover_state(
        &device_id,
        status.gate_state,
        &status.external_lease,
        summary.as_ref(),
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "gate_state": status.gate_state,
        "external_lease": status.external_lease,
        "summary": summary,
    })))
}

/// `POST /api/v1/devices/{id}/regression` (`LeaseGate`-gated)
async fn regression_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<RegressionRequestDto>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let _ = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    let auth = caller.into_mutation_caller()?;
    let gate = state.devices.lease_gates().gate_for(&device_id);
    gate.authorize_mutation(&auth)
        .await
        .map_err(ApiError::from_lease_gate)?;

    let res = state
        .devices
        .run_regression(&device_id, &req)
        .await
        .map_err(map_manager_error)?;
    let mut val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    val["ok"] = uniodeck_core::outcome::run_ok(&val, &device_id, req.build_tag.trim()).into();
    Ok(Json(val))
}

#[derive(Debug, Deserialize)]
struct BaselineDiffQueryParams {
    device_id: String,
    baseline_build: String,
    candidate_build: String,
}

/// `GET /api/v1/baselines/diff`
async fn baselines_diff_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<BaselineDiffQueryParams>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let report = state
        .devices
        .baseline_diff(&q.device_id, &q.baseline_build, &q.candidate_build)
        .map_err(map_manager_error)?;

    // Emit canonical BaselineDiffReport fields plus UI convenience aliases (`overall_verdict`, `metrics`).
    let ui_metrics: Vec<serde_json::Value> = report
        .metrics_diff
        .iter()
        .map(|m| {
            serde_json::json!({
                "metric": m.metric_name,
                "baseline_value": m.baseline_avg,
                "candidate_value": m.candidate_avg,
                "delta_abs": m.abs_delta,
                "delta_pct": m.pct_change,
                "verdict": m.verdict,
            })
        })
        .collect();

    let mut val = serde_json::to_value(&report).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "overall_verdict".to_owned(),
            serde_json::to_value(report.verdict).map_err(|e| ApiError::internal(e.to_string()))?,
        );
        obj.insert("metrics".to_owned(), serde_json::Value::Array(ui_metrics));
    }
    val["ok"] =
        uniodeck_core::outcome::diff_ok(&val, &q.device_id, &q.baseline_build, &q.candidate_build)
            .into();
    Ok(Json(val))
}

/// `GET /api/v1/hil/status`
async fn hil_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let status = state
        .devices
        .hil_status()
        .await
        .map_err(map_manager_error)?;
    let fault_state = compute_hil_fault_state(&status);
    let mut val = serde_json::to_value(&status).map_err(|e| ApiError::internal(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "fault_state".to_owned(),
            fault_state.map_or(serde_json::Value::Null, serde_json::Value::String),
        );
    }
    Ok(Json(val))
}

/// `POST /api/v1/hil/control` (dual `LeaseGate`-checked for mutations)
async fn hil_control_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let op = body
        .get("op")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("ERR_INVALID_ARGUMENT", "hil control requires 'op'"))?
        .to_owned();
    let params = body.get("params").cloned().unwrap_or_else(|| body.clone());

    let is_mutation = !matches!(op.as_str(), "status" | "read_power");
    if is_mutation {
        let auth = caller.into_mutation_caller()?;
        let explicit_device_id = body
            .get("device_id")
            .or_else(|| params.get("device_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut target_gates = Vec::new();
        if let Some(dev_id) = explicit_device_id {
            // Reject unregistered device_id with 404 before ever touching LeaseGateManager.
            let _ = state
                .devices
                .get_device(dev_id)
                .map_err(map_manager_error)?;
            target_gates.push(state.devices.lease_gates().gate_for(dev_id));
            target_gates.push(state.devices.lease_gates().gate_for("hil-bus"));
        } else {
            // Shared bus / power operation: check global "hil-bus" AND every registered device.
            target_gates.push(state.devices.lease_gates().gate_for("hil-bus"));
            for dev_id in state.devices.registered_device_ids() {
                target_gates.push(state.devices.lease_gates().gate_for(&dev_id));
            }
        }

        // Fail-closed pre-check before mutating any gate state.
        for gate in &target_gates {
            match (&auth, gate.state()) {
                (CallerAuth::Agent { .. }, LeaseGateState::HumanOwned) => {
                    return Err(ApiError::from_lease_gate(
                        LeaseGateError::PausedByHumanTakeover,
                    ));
                }
                (_, LeaseGateState::DrainingAtomic) => {
                    return Err(ApiError::from_lease_gate(LeaseGateError::DrainingAtomic {
                        active_op: None,
                    }));
                }
                _ => {}
            }
        }
        for gate in &target_gates {
            gate.authorize_mutation(&auth)
                .await
                .map_err(ApiError::from_lease_gate)?;
        }
    }

    let (status, sample) = state
        .devices
        .hil_control(&op, &params)
        .await
        .map_err(map_manager_error)?;

    let fault_state = compute_hil_fault_state(&status);

    Ok(Json(serde_json::json!({
        "ok": true,
        "usb_route": status.route,
        "pd_profile": status.active_pd_profile,
        "power_sample": sample.or(status.last_sample),
        "cutoff_active": status.cutoff_active,
        "cutoff_reason": status.cutoff_reason,
        "active_faults": status.active_faults,
        "fault_state": fault_state,
        "status": status,
    })))
}

fn compute_hil_fault_state(status: &HilStatus) -> Option<String> {
    if status.cutoff_active {
        Some(
            status
                .cutoff_reason
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cutoff_active".to_owned()),
        )
    } else if !status.active_faults.is_empty() {
        let names: Vec<&'static str> = status
            .active_faults
            .iter()
            .map(|f| match f {
                uniodeck_hil::HilFaultKind::OvercurrentTrip => "overcurrent_trip",
                uniodeck_hil::HilFaultKind::UsbTransientDrop => "usb_transient_drop",
                uniodeck_hil::HilFaultKind::PdRenegotiationFailure => "pd_renegotiation_failure",
            })
            .collect();
        Some(names.join(","))
    } else {
        None
    }
}

fn parse_log_source(raw: &str) -> Option<LogSource> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hilog" => Some(LogSource::Hilog),
        "kmsg" => Some(LogSource::Kmsg),
        "avc" => Some(LogSource::Avc),
        "pstore" => Some(LogSource::Pstore),
        "uefilog" => Some(LogSource::Uefilog),
        "recovery" => Some(LogSource::Recovery),
        "agent" => Some(LogSource::Agent),
        "adapter_diag" => Some(LogSource::AdapterDiag),
        _ => None,
    }
}

fn parse_log_level(raw: &str) -> Option<LogLevel> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "DEBUG" | "D" => Some(LogLevel::Debug),
        "INFO" | "I" => Some(LogLevel::Info),
        "WARN" | "WARNING" | "W" => Some(LogLevel::Warn),
        "ERROR" | "E" => Some(LogLevel::Error),
        "FATAL" | "F" => Some(LogLevel::Fatal),
        _ => None,
    }
}

const fn log_source_upper(src: LogSource) -> &'static str {
    match src {
        LogSource::Hilog => "HILOG",
        LogSource::Kmsg => "KMSG",
        LogSource::Avc => "AVC",
        LogSource::Pstore => "PSTORE",
        LogSource::Uefilog => "UEFILOG",
        LogSource::Recovery => "RECOVERY",
        LogSource::Agent => "AGENT",
        LogSource::AdapterDiag => "ADAPTER_DIAG",
    }
}

/// `GET /api/v1/physical/cameras`
async fn list_physical_cameras_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let cameras = state.devices.list_physical_cameras().await;
    Ok(Json(serde_json::json!({ "cameras": cameras })))
}

#[derive(Debug, Default, Deserialize)]
struct PhysicalCameraQuery {
    camera_id: Option<String>,
}

/// `GET /api/v1/devices/{id}/physical/calibration`
async fn get_physical_calibration_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<PhysicalCameraQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let calibration = state
        .devices
        .get_physical_calibration(&device_id, q.camera_id.as_deref())
        .await
        .map_err(map_manager_error)?;
    Ok(Json(serde_json::json!({
        "calibrated": calibration.is_some(),
        "calibration": calibration,
    })))
}

/// `POST /api/v1/devices/{id}/physical/calibration`
async fn post_physical_calibration_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<OpticalCalibrationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let calibration = state
        .devices
        .save_physical_calibration(&device_id, req)
        .await
        .map_err(map_manager_error)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "calibrated": true,
        "calibration": calibration,
    })))
}

/// `DELETE /api/v1/devices/{id}/physical/calibration`
async fn delete_physical_calibration_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<PhysicalCameraQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let removed = state
        .devices
        .delete_physical_calibration(&device_id, q.camera_id.as_deref())
        .await
        .map_err(map_manager_error)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "removed": removed,
    })))
}

/// `POST /api/v1/devices/{id}/physical/snapshot`
async fn post_physical_snapshot_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<OpticalSnapshotRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let res = state
        .devices
        .capture_physical_snapshot(&device_id, &req)
        .await
        .map_err(map_manager_error)?;
    let val = serde_json::to_value(res).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(val))
}

#[derive(Debug, Default, Deserialize)]
struct PhysicalFrameQuery {
    camera_id: Option<String>,
    #[serde(default)]
    rectified: bool,
    #[serde(default = "default_stream_fps")]
    fps: u8,
}

const fn default_stream_fps() -> u8 {
    5
}

/// `GET /api/v1/devices/{id}/physical/frame`
async fn get_physical_frame_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<PhysicalFrameQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let png_bytes = state
        .devices
        .capture_physical_frame_png(&device_id, q.camera_id.as_deref(), q.rectified)
        .await
        .map_err(map_manager_error)?;

    let mut resp = Response::new(axum::body::Body::from(png_bytes));
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

const OPTICAL_MJPEG_BOUNDARY: &str = "uniodeck_opt_frame";

fn format_multipart_part(content_type: &str, payload: &[u8]) -> Bytes {
    let header_str = format!(
        "--{OPTICAL_MJPEG_BOUNDARY}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    let mut out = Vec::with_capacity(header_str.len() + payload.len() + 2);
    out.extend_from_slice(header_str.as_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(b"\r\n");
    Bytes::from(out)
}

/// `GET /api/v1/devices/{id}/physical/stream` (on-demand low-FPS MJPEG/multipart preview stream).
/// Dropping the HTTP response stream immediately decrements subscriber count and kills any child
/// `ffmpeg` process.
async fn get_physical_stream_handler(
    State(state): State<Arc<AppState>>,
    Path(device_id): Path<String>,
    Query(q): Query<PhysicalFrameQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _caller = authenticate_headers(&headers, &state.tokens, &state.origin_allowlist)?;
    let dev = state
        .devices
        .get_device(&device_id)
        .map_err(map_manager_error)?;
    ensure_optical_capture_allowed(&dev).map_err(map_manager_error)?;

    let optical = Arc::clone(state.devices.optical());
    let camera = optical
        .resolve_camera(q.camera_id.as_deref())
        .await
        .map_err(map_manager_error)?
        .ok_or_else(|| {
            ApiError::not_found(
                "ERR_OPTICAL_CAMERA_UNAVAILABLE",
                "no host USB/UVC optical camera available",
            )
        })?;

    let fps = q.fps.clamp(1, 10);
    let rectified = q.rectified;
    let src = optical.source();
    let subscription = optical.subscribe_stream();

    let body = if !rectified && src.supports_ffmpeg_stream() {
        let (fmt, input_target) = src
            .resolve_ffmpeg_input(&camera.camera_id)
            .await
            .ok_or_else(|| {
                ApiError::not_found(
                    "ERR_OPTICAL_CAMERA_UNAVAILABLE",
                    "optical camera input vanished before stream start",
                )
            })?;
        let rx = spawn_ffmpeg_mjpeg_stream(fmt, input_target, fps, subscription.stop_receiver());
        let stream = futures_util::stream::unfold(
            (rx, subscription, dev),
            |(mut rx, sub, dev)| async move {
                if ensure_optical_capture_allowed(&dev).is_err() {
                    return None;
                }
                match rx.recv().await {
                    Some(jpeg_bytes) => {
                        let part = format_multipart_part("image/jpeg", &jpeg_bytes);
                        Some((Ok::<Bytes, Infallible>(part), (rx, sub, dev)))
                    }
                    None => None,
                }
            },
        );
        axum::body::Body::from_stream(stream)
    } else {
        let period = Duration::from_millis((1000 / u64::from(fps)).max(100));
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let cam_id = camera.camera_id;
        let stream = futures_util::stream::unfold(
            (
                ticker,
                subscription,
                optical,
                dev,
                device_id,
                cam_id,
                rectified,
            ),
            |(mut ticker, sub, optical, dev, device_id, cam_id, rectified)| async move {
                ticker.tick().await;
                if *sub.stop_receiver().borrow() {
                    return None;
                }
                let png = optical
                    .capture_frame_png_bytes(&device_id, &dev, Some(&cam_id), rectified)
                    .await
                    .ok()?;
                let part = format_multipart_part("image/png", &png);
                Some((
                    Ok::<Bytes, Infallible>(part),
                    (ticker, sub, optical, dev, device_id, cam_id, rectified),
                ))
            },
        );
        axum::body::Body::from_stream(stream)
    };

    let mut resp = Response::new(body);
    let hdrs = resp.headers_mut();
    let content_type = format!("multipart/x-mixed-replace; boundary={OPTICAL_MJPEG_BOUNDARY}");
    if let Ok(val) = HeaderValue::from_str(&content_type) {
        hdrs.insert(header::CONTENT_TYPE, val);
    }
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}
