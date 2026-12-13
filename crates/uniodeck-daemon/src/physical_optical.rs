//! Host L3 optical loopback capture manager, on-demand `ffmpeg` / memory fixture sources,
//! `0600` calibration persistence, privacy-protected gating, and MJPEG/PNG streaming.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;
use uniodeck_core::{PhysicalOpticalForensicSummary, is_forbidden_ram_tmp};
use uniodeck_media::{
    DEFAULT_MIN_QUAD_AREA_RATIO, DisplayPowerState, OpticalCornerQuad, OpticalInspectionMetrics,
    OpticalInspectionReport, OwnedRgbFrame, PhysicalOpticalInspector,
};
use uuid::Uuid;

use crate::auth::{ensure_state_dir_0700, now_epoch_ms};
use crate::device_manager::{
    DeviceManagerError, ManagedDevice, ensure_dir_0700, sanitize_path_component, write_file_0600,
};

const CALIBRATION_FILENAME: &str = "physical_calibration.json";
const MAX_FFMPEG_FRAME_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_SINGLE_CAPTURE_TIMEOUT: Duration = Duration::from_secs(6);

/// Host optical capture device descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalCameraInfo {
    pub camera_id: String,
    pub fingerprint: String,
    pub name: String,
    pub backend: String,
    pub device_path: String,
    pub available: bool,
}

/// Request payload for `POST /api/v1/devices/{id}/physical/calibration`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpticalCalibrationRequest {
    #[serde(default)]
    pub camera_id: Option<String>,
    pub quad: OpticalCornerQuad,
    #[serde(default)]
    pub target_width: Option<u32>,
    #[serde(default)]
    pub target_height: Option<u32>,
}

/// Persisted and wire-returned calibration descriptor for `(device_id, camera_fingerprint)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpticalCalibrationDto {
    pub device_id: String,
    pub camera_id: String,
    pub camera_fingerprint: String,
    pub quad: OpticalCornerQuad,
    pub target_width: u32,
    pub target_height: u32,
    pub area_ratio: f64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CalibrationStoreFile {
    records: BTreeMap<String, OpticalCalibrationDto>,
}

/// Request payload for `POST /api/v1/devices/{id}/physical/snapshot`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpticalSnapshotRequest {
    #[serde(default)]
    pub camera_id: Option<String>,
    #[serde(default = "default_compare_virtual")]
    pub compare_virtual: bool,
    #[serde(default)]
    pub display_id: u8,
    /// Optional monotonic timestamp override (ms) for deterministic offline testing.
    #[serde(default)]
    pub timestamp_ms: Option<u64>,
    #[serde(default)]
    pub virtual_changed_hint: Option<bool>,
}

const fn default_compare_virtual() -> bool {
    true
}

/// Full structured optical loopback snapshot & verdict response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpticalSnapshotResponse {
    pub ok: bool,
    pub available: bool,
    pub calibrated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera_backend: Option<String>,
    pub raw_image_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_image_url: Option<String>,
    pub rectified_image_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rectified_image_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_image_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_image_url: Option<String>,
    pub metrics: Option<OpticalInspectionMetrics>,
    pub verdict: String,
    pub physical_anomaly_detected: bool,
    pub reason: String,
}

/// Pluggable optical capture backend trait.
#[async_trait]
pub trait PhysicalCaptureSource: Send + Sync {
    /// Lists host optical capture devices strictly via read-only enumeration (never opening `/dev/video*`).
    async fn list_cameras(&self) -> Vec<PhysicalCameraInfo>;

    /// Captures a single `Rgb888` frame on demand.
    async fn capture_frame(&self, camera_id: &str) -> Result<OwnedRgbFrame, DeviceManagerError>;

    /// Returns `true` when this source can stream raw MJPEG/PPM via persistent on-demand `ffmpeg`.
    fn supports_ffmpeg_stream(&self) -> bool {
        false
    }

    /// Returns `(optional_ffmpeg_input_format, ffmpeg_input_target)` for `supports_ffmpeg_stream()`.
    async fn resolve_ffmpeg_input(
        &self,
        _camera_id: &str,
    ) -> Option<(Option<&'static str>, String)> {
        None
    }
}

/// Default on-demand `ffmpeg` optical source (read-only `/sys/class/video4linux` scan + optional
/// local replay files; zero background processes when idle).
#[derive(Debug, Clone, Default)]
pub struct FfmpegOpticalSource {
    sysfs_root: PathBuf,
    replay_files: Vec<PathBuf>,
}

impl FfmpegOpticalSource {
    #[must_use]
    pub fn new() -> Self {
        let mut replay_files = Vec::new();
        if let Some(raw) = std::env::var_os("UNIODECK_OPTICAL_REPLAY_PATH")
            && !raw.is_empty()
        {
            replay_files.push(PathBuf::from(raw));
        }
        Self {
            sysfs_root: PathBuf::from("/sys/class/video4linux"),
            replay_files,
        }
    }

    #[must_use]
    pub fn with_sysfs_root(mut self, sysfs_root: impl Into<PathBuf>) -> Self {
        self.sysfs_root = sysfs_root.into();
        self
    }

    #[must_use]
    pub fn with_replay_files(mut self, files: Vec<PathBuf>) -> Self {
        self.replay_files = files;
        self
    }

    /// Read-only scan of `sysfs_root` (no `/dev/video*` open) + configured replay files.
    #[must_use]
    pub fn enumerate_cameras_sync(&self) -> Vec<PhysicalCameraInfo> {
        let mut out = enumerate_sysfs_video4linux(&self.sysfs_root);
        for (idx, path) in self.replay_files.iter().enumerate() {
            if path.is_file() {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("replay")
                    .to_owned();
                let canon = path.display().to_string();
                out.push(PhysicalCameraInfo {
                    camera_id: format!("file-{idx}"),
                    fingerprint: format!("file-{}", fnv1a_hex(canon.as_bytes())),
                    name: format!("Replay: {name}"),
                    backend: "file".to_owned(),
                    device_path: canon,
                    available: true,
                });
            }
        }
        out
    }
}

#[async_trait]
impl PhysicalCaptureSource for FfmpegOpticalSource {
    async fn list_cameras(&self) -> Vec<PhysicalCameraInfo> {
        self.enumerate_cameras_sync()
    }

    async fn capture_frame(&self, camera_id: &str) -> Result<OwnedRgbFrame, DeviceManagerError> {
        let cameras = self.enumerate_cameras_sync();
        let cam = cameras
            .into_iter()
            .find(|c| c.camera_id == camera_id)
            .ok_or_else(|| {
                DeviceManagerError::OpticalUnavailable(format!(
                    "optical camera '{camera_id}' not found"
                ))
            })?;
        capture_single_frame_via_ffmpeg(&cam.backend, &cam.device_path).await
    }

    fn supports_ffmpeg_stream(&self) -> bool {
        true
    }

    async fn resolve_ffmpeg_input(
        &self,
        camera_id: &str,
    ) -> Option<(Option<&'static str>, String)> {
        let cam = self
            .enumerate_cameras_sync()
            .into_iter()
            .find(|c| c.camera_id == camera_id)?;
        let fmt = match cam.backend.as_str() {
            "v4l2" => Some("v4l2"),
            "avfoundation" => Some("avfoundation"),
            "dshow" => Some("dshow"),
            _ => None,
        };
        Some((fmt, cam.device_path))
    }
}

async fn capture_single_frame_via_ffmpeg(
    backend: &str,
    input_path: &str,
) -> Result<OwnedRgbFrame, DeviceManagerError> {
    let mut args: Vec<&str> = vec!["-nostdin", "-hide_banner", "-loglevel", "error"];
    if backend == "v4l2" {
        args.extend(["-f", "v4l2"]);
    } else if backend == "avfoundation" {
        args.extend(["-f", "avfoundation"]);
    } else if backend == "dshow" {
        args.extend(["-f", "dshow"]);
    }
    args.extend([
        "-i",
        input_path,
        "-frames:v",
        "1",
        "-pix_fmt",
        "rgb24",
        "-f",
        "image2pipe",
        "-c:v",
        "ppm",
        "pipe:1",
    ]);

    let child = Command::new("ffmpeg")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            DeviceManagerError::OpticalUnavailable(format!("failed to spawn ffmpeg capture: {e}"))
        })?;

    let output = tokio::time::timeout(DEFAULT_SINGLE_CAPTURE_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| {
            DeviceManagerError::OpticalUnavailable("ffmpeg optical capture timed out".to_owned())
        })?
        .map_err(|e| {
            DeviceManagerError::OpticalUnavailable(format!("ffmpeg optical capture I/O error: {e}"))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(DeviceManagerError::OpticalUnavailable(format!(
            "ffmpeg optical capture failed (status={}): {stderr}",
            output.status
        )));
    }
    if output.stdout.len() > MAX_FFMPEG_FRAME_BYTES {
        return Err(DeviceManagerError::OpticalUnavailable(
            "ffmpeg optical capture frame exceeded safety cap".to_owned(),
        ));
    }

    let (w, h, data_start, data_end) = parse_ppm_p6_frame(&output.stdout).ok_or_else(|| {
        DeviceManagerError::OpticalUnavailable(
            "ffmpeg optical capture returned invalid PPM P6 frame".to_owned(),
        )
    })?;
    let rgb = output.stdout[data_start..data_end].to_vec();
    OwnedRgbFrame::new(w, h, rgb)
        .map_err(|e| DeviceManagerError::Operation(format!("invalid optical RGB frame: {e}")))
}

/// Pure read-only Linux sysfs V4L2 camera enumeration. NEVER opens `/dev/video*`.
#[must_use]
pub fn enumerate_sysfs_video4linux(sysfs_root: &Path) -> Vec<PhysicalCameraInfo> {
    let Ok(entries) = fs::read_dir(sysfs_root) else {
        return Vec::new();
    };
    let mut nodes: Vec<(u32, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if let Some(suffix) = name_str.strip_prefix("video")
            && let Ok(num) = suffix.parse::<u32>()
        {
            nodes.push((num, name_str.to_owned(), entry.path()));
        }
    }
    nodes.sort_by_key(|item| item.0);

    let mut out = Vec::new();
    for (_num, dev_name, sys_path) in nodes {
        // Filter out V4L2 metadata subnodes (`index != 0`) without touching `/dev/video*`.
        if let Ok(raw_idx) = fs::read_to_string(sys_path.join("index"))
            && let Ok(idx) = raw_idx.trim().parse::<u32>()
            && idx != 0
        {
            continue;
        }
        let Ok(raw_name) = fs::read_to_string(sys_path.join("name")) else {
            continue;
        };
        let label = raw_name.trim();
        let display_name = if label.is_empty() {
            dev_name.clone()
        } else {
            label.to_owned()
        };
        let hw_link = fs::read_link(sys_path.join("device"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| dev_name.clone());
        let fp_input = format!("v4l2:{display_name}:{hw_link}");
        out.push(PhysicalCameraInfo {
            camera_id: dev_name.clone(),
            fingerprint: format!("v4l2-{}", fnv1a_hex(fp_input.as_bytes())),
            name: display_name,
            backend: "v4l2".to_owned(),
            device_path: format!("/dev/{dev_name}"),
            available: true,
        });
    }
    out
}

/// Pure parser for `v4l2-ctl --list-devices` text output `(card_name, device_node)`.
#[must_use]
pub fn parse_v4l2_ctl_list_devices(stdout: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    let mut current_card: Option<String> = None;
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            current_card = None;
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            let card = trimmed.trim_end_matches(':').trim().to_owned();
            if !card.is_empty() {
                current_card = Some(card);
            }
        } else if let Some(ref card) = current_card
            && trimmed.starts_with("/dev/video")
        {
            results.push((card.clone(), trimmed.to_owned()));
        }
    }
    results
}

/// Pure in-memory fixture capture source for 100% offline deterministic daemon & MCP testing.
pub struct MemoryFixtureSource {
    cameras: Mutex<Vec<PhysicalCameraInfo>>,
    frames_by_camera: Mutex<BTreeMap<String, Vec<OwnedRgbFrame>>>,
    cursor_by_camera: Mutex<BTreeMap<String, usize>>,
    capture_calls: AtomicUsize,
}

impl Default for MemoryFixtureSource {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl MemoryFixtureSource {
    #[must_use]
    pub fn new(cameras: Vec<PhysicalCameraInfo>) -> Self {
        Self {
            cameras: Mutex::new(cameras),
            frames_by_camera: Mutex::new(BTreeMap::new()),
            cursor_by_camera: Mutex::new(BTreeMap::new()),
            capture_calls: AtomicUsize::new(0),
        }
    }

    pub fn set_cameras(&self, cameras: Vec<PhysicalCameraInfo>) {
        *self.cameras.lock() = cameras;
    }

    /// Replaces the queued sequence of frames for `camera_id` and resets cursor to 0.
    /// Once exhausted, repeats the final frame cleanly.
    pub fn set_frames(&self, camera_id: &str, frames: Vec<OwnedRgbFrame>) {
        self.frames_by_camera
            .lock()
            .insert(camera_id.to_owned(), frames);
        self.cursor_by_camera.lock().insert(camera_id.to_owned(), 0);
    }

    #[must_use]
    pub fn capture_call_count(&self) -> usize {
        self.capture_calls.load(Ordering::Acquire)
    }
}

#[async_trait]
impl PhysicalCaptureSource for MemoryFixtureSource {
    async fn list_cameras(&self) -> Vec<PhysicalCameraInfo> {
        self.cameras.lock().clone()
    }

    async fn capture_frame(&self, camera_id: &str) -> Result<OwnedRgbFrame, DeviceManagerError> {
        let cameras = self.cameras.lock();
        if !cameras
            .iter()
            .any(|c| c.camera_id == camera_id && c.available)
        {
            return Err(DeviceManagerError::OpticalUnavailable(format!(
                "fixture camera '{camera_id}' unavailable"
            )));
        }
        drop(cameras);

        self.capture_calls.fetch_add(1, Ordering::AcqRel);
        let frames_guard = self.frames_by_camera.lock();
        let seq = frames_guard.get(camera_id).ok_or_else(|| {
            DeviceManagerError::OpticalUnavailable(format!(
                "no fixture frames queued for camera '{camera_id}'"
            ))
        })?;
        if seq.is_empty() {
            return Err(DeviceManagerError::OpticalUnavailable(format!(
                "empty fixture frame list for camera '{camera_id}'"
            )));
        }
        let mut cursors = self.cursor_by_camera.lock();
        let cursor = cursors.entry(camera_id.to_owned()).or_insert(0);
        let idx = (*cursor).min(seq.len() - 1);
        let frame = seq[idx].clone();
        if *cursor + 1 < seq.len() {
            *cursor += 1;
        }
        Ok(frame)
    }
}

/// RAII stream subscriber counter ensuring 0 subscribers => 0 background processes.
pub struct OpticalStreamSubscription {
    active_subscribers: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

impl OpticalStreamSubscription {
    #[must_use]
    pub fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }
}

impl Drop for OpticalStreamSubscription {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.active_subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Coordinates optical calibration store (`0600`), per-device inspector state, and on-demand streams.
pub struct PhysicalOpticalManager {
    state_dir: PathBuf,
    source: parking_lot::RwLock<Arc<dyn PhysicalCaptureSource>>,
    calibrations: Mutex<CalibrationStoreFile>,
    inspectors: Mutex<BTreeMap<String, PhysicalOpticalInspector>>,
    active_stream_subscribers: Arc<AtomicUsize>,
}

impl PhysicalOpticalManager {
    pub fn new(state_dir: PathBuf) -> Result<Self, DeviceManagerError> {
        if is_forbidden_ram_tmp(&state_dir) {
            return Err(DeviceManagerError::InvalidArgument(format!(
                "refusing RAM tmpfs state dir for optical calibration: {}",
                state_dir.display()
            )));
        }
        ensure_state_dir_0700(&state_dir)?;
        let cal_path = state_dir.join(CALIBRATION_FILENAME);
        let calibrations = load_calibrations_file(&cal_path)?;
        Ok(Self {
            state_dir,
            source: parking_lot::RwLock::new(Arc::new(FfmpegOpticalSource::new())),
            calibrations: Mutex::new(calibrations),
            inspectors: Mutex::new(BTreeMap::new()),
            active_stream_subscribers: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn set_source(&self, source: Arc<dyn PhysicalCaptureSource>) {
        *self.source.write() = source;
    }

    #[must_use]
    pub fn source(&self) -> Arc<dyn PhysicalCaptureSource> {
        Arc::clone(&self.source.read())
    }

    #[must_use]
    pub fn active_stream_subscribers(&self) -> usize {
        self.active_stream_subscribers.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn subscribe_stream(&self) -> OpticalStreamSubscription {
        self.active_stream_subscribers
            .fetch_add(1, Ordering::AcqRel);
        let (stop_tx, _) = watch::channel(false);
        OpticalStreamSubscription {
            active_subscribers: Arc::clone(&self.active_stream_subscribers),
            stop_tx,
        }
    }

    pub async fn list_cameras(&self) -> Vec<PhysicalCameraInfo> {
        let src = self.source();
        src.list_cameras().await
    }

    pub async fn resolve_camera(
        &self,
        camera_id: Option<&str>,
    ) -> Result<Option<PhysicalCameraInfo>, DeviceManagerError> {
        let cameras = self.list_cameras().await;
        if let Some(requested) = camera_id.map(str::trim).filter(|s| !s.is_empty()) {
            let found = cameras
                .into_iter()
                .find(|c| c.camera_id == requested && c.available)
                .ok_or_else(|| {
                    DeviceManagerError::OpticalUnavailable(format!(
                        "requested optical camera '{requested}' not available"
                    ))
                })?;
            Ok(Some(found))
        } else {
            Ok(cameras.into_iter().find(|c| c.available))
        }
    }

    pub async fn get_calibration(
        &self,
        device_id: &str,
        camera_id: Option<&str>,
    ) -> Result<Option<OpticalCalibrationDto>, DeviceManagerError> {
        let cameras = self.list_cameras().await;
        let store = self.calibrations.lock();
        if let Some(req_id) = camera_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(cam) = cameras.iter().find(|c| c.camera_id == req_id) {
                let key = calibration_key(device_id, &cam.fingerprint);
                if let Some(found) = store.records.get(&key) {
                    return Ok(Some(found.clone()));
                }
            }
            return Ok(store
                .records
                .values()
                .find(|r| r.device_id == device_id && r.camera_id == req_id)
                .cloned());
        }
        for cam in &cameras {
            let key = calibration_key(device_id, &cam.fingerprint);
            if let Some(found) = store.records.get(&key) {
                return Ok(Some(found.clone()));
            }
        }
        Ok(store
            .records
            .values()
            .find(|r| r.device_id == device_id)
            .cloned())
    }

    pub async fn save_calibration(
        &self,
        device_id: &str,
        dev: &ManagedDevice,
        req: OpticalCalibrationRequest,
    ) -> Result<OpticalCalibrationDto, DeviceManagerError> {
        let area_ratio = req
            .quad
            .validate(DEFAULT_MIN_QUAD_AREA_RATIO)
            .map_err(|e| {
                DeviceManagerError::InvalidArgument(format!("invalid calibration: {e}"))
            })?;

        let camera = self.resolve_camera(req.camera_id.as_deref()).await?;
        let (camera_id, camera_fingerprint) = match camera {
            Some(c) => (c.camera_id, c.fingerprint),
            None => {
                let fallback_id = req
                    .camera_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        DeviceManagerError::OpticalUnavailable(
                            "no host optical camera detected to calibrate".to_owned(),
                        )
                    })?
                    .to_owned();
                let fp = format!("manual-{}", fnv1a_hex(fallback_id.as_bytes()));
                (fallback_id, fp)
            }
        };

        let target_width = req
            .target_width
            .filter(|&w| w >= 2)
            .unwrap_or_else(|| dev.raw_capabilities.primary_width.max(480));
        let target_height = req
            .target_height
            .filter(|&h| h >= 2)
            .unwrap_or_else(|| dev.raw_capabilities.primary_height.max(960));

        let dto = OpticalCalibrationDto {
            device_id: device_id.to_owned(),
            camera_id,
            camera_fingerprint: camera_fingerprint.clone(),
            quad: req.quad,
            target_width,
            target_height,
            area_ratio,
            updated_at_ms: now_epoch_ms(),
        };

        {
            let mut store = self.calibrations.lock();
            store
                .records
                .insert(calibration_key(device_id, &camera_fingerprint), dto.clone());
            persist_calibrations_atomic(&self.state_dir, &store)?;
        }
        if let Some(insp) = self.inspectors.lock().get_mut(device_id) {
            insp.reset();
        }
        Ok(dto)
    }

    pub async fn delete_calibration(
        &self,
        device_id: &str,
        camera_id: Option<&str>,
    ) -> Result<usize, DeviceManagerError> {
        let cameras = self.list_cameras().await;
        let removed = {
            let mut store = self.calibrations.lock();
            let before = store.records.len();
            if let Some(req_id) = camera_id.map(str::trim).filter(|s| !s.is_empty()) {
                let target_fp = cameras
                    .iter()
                    .find(|c| c.camera_id == req_id)
                    .map(|c| c.fingerprint.clone());
                store.records.retain(|_, rec| {
                    if rec.device_id != device_id {
                        return true;
                    }
                    if let Some(ref fp) = target_fp {
                        &rec.camera_fingerprint != fp && rec.camera_id != req_id
                    } else {
                        rec.camera_id != req_id
                    }
                });
            } else {
                store.records.retain(|_, rec| rec.device_id != device_id);
            }
            let delta = before.saturating_sub(store.records.len());
            if delta > 0 {
                persist_calibrations_atomic(&self.state_dir, &store)?;
            }
            delta
        };
        if let Some(insp) = self.inspectors.lock().get_mut(device_id) {
            insp.reset();
        }
        Ok(removed)
    }

    /// Captures and inspects a single physical frame, rectifies if calibrated, writes `0600` PNGs
    /// under `$UNIODECK_STATE_DIR/captures/`, updates forensic summary, and rejects if privacy active.
    pub async fn capture_and_inspect(
        &self,
        device_id: &str,
        dev: &ManagedDevice,
        req: &OpticalSnapshotRequest,
    ) -> Result<OpticalSnapshotResponse, DeviceManagerError> {
        ensure_optical_capture_allowed(dev)?;

        let camera = match self.resolve_camera(req.camera_id.as_deref()).await {
            Ok(Some(cam)) => cam,
            Ok(None) => {
                return Ok(OpticalSnapshotResponse {
                    ok: true,
                    available: false,
                    calibrated: false,
                    camera_id: None,
                    camera_name: None,
                    camera_backend: None,
                    raw_image_path: None,
                    raw_image_url: None,
                    rectified_image_path: None,
                    rectified_image_url: None,
                    virtual_image_path: None,
                    virtual_image_url: None,
                    metrics: None,
                    verdict: "uncalibrated".to_owned(),
                    physical_anomaly_detected: false,
                    reason: "no host USB/UVC optical camera detected".to_owned(),
                });
            }
            Err(err) if req.camera_id.is_none() => {
                return Ok(OpticalSnapshotResponse {
                    ok: true,
                    available: false,
                    calibrated: false,
                    camera_id: None,
                    camera_name: None,
                    camera_backend: None,
                    raw_image_path: None,
                    raw_image_url: None,
                    rectified_image_path: None,
                    rectified_image_url: None,
                    virtual_image_path: None,
                    virtual_image_url: None,
                    metrics: None,
                    verdict: "uncalibrated".to_owned(),
                    physical_anomaly_detected: false,
                    reason: err.to_string(),
                });
            }
            Err(err) => return Err(err),
        };

        let src = self.source();
        let raw_frame = src.capture_frame(&camera.camera_id).await?;

        // Re-check privacy guard after async capture before touching disk.
        ensure_optical_capture_allowed(dev)?;

        let calibration = self
            .calibrations
            .lock()
            .records
            .get(&calibration_key(device_id, &camera.fingerprint))
            .cloned();

        let captures_dir = self.state_dir.join("captures");
        ensure_dir_0700(&captures_dir)?;
        let safe_id = sanitize_path_component(device_id);
        let stamp = req.timestamp_ms.unwrap_or_else(now_epoch_ms);
        let nonce = &Uuid::new_v4().simple().to_string()[..8];

        let raw_filename = format!("phys_raw_{safe_id}_{stamp}_{nonce}.png");
        let raw_path = captures_dir.join(&raw_filename);
        let raw_png = encode_rgb888_png(raw_frame.width, raw_frame.height, &raw_frame.data)?;
        write_file_0600(&raw_path, &raw_png)?;
        let raw_url = build_capture_url(device_id, &raw_filename);

        let virtual_rgb = if req.compare_virtual {
            extract_virtual_rgb_frame(dev, req.display_id)
        } else {
            None
        };

        let mut virtual_image_path = None;
        let mut virtual_image_url = None;
        if let Some(ref vf) = virtual_rgb {
            let virt_filename = format!("phys_virt_{safe_id}_{stamp}_{nonce}.png");
            let virt_path = captures_dir.join(&virt_filename);
            let virt_png = encode_rgb888_png(vf.width, vf.height, &vf.data)?;
            write_file_0600(&virt_path, &virt_png)?;
            virtual_image_path = Some(virt_path.display().to_string());
            virtual_image_url = Some(build_capture_url(device_id, &virt_filename));
        }

        let (tel, _) = *dev.telemetry.read();
        let power = DisplayPowerState {
            dpms_on: if req.display_id == 1 {
                tel.secondary_dpms_on()
            } else {
                tel.primary_dpms_on()
            },
            brightness: if req.display_id == 1 {
                u16::from(tel.secondary_dpms_on())
            } else {
                tel.brightness_primary
            },
        };

        let target_dims = calibration.as_ref().map(|c| {
            virtual_rgb
                .as_ref()
                .map_or((c.target_width.min(720), c.target_height.min(1600)), |v| {
                    (v.width, v.height)
                })
        });

        let (report, rectified_opt): (OpticalInspectionReport, _) = {
            let mut map = self.inspectors.lock();
            let inspector = map.entry(device_id.to_owned()).or_default();
            let raw_pf = raw_frame.as_pixel_frame();
            let quad_ref = calibration.as_ref().map(|c| &c.quad);
            let virt_pf = virtual_rgb.as_ref().map(|v| v.as_pixel_frame());
            inspector
                .inspect(
                    stamp,
                    &raw_pf,
                    quad_ref,
                    virt_pf.as_ref(),
                    power,
                    target_dims,
                    req.virtual_changed_hint,
                )
                .map_err(|e| {
                    DeviceManagerError::InvalidArgument(format!("optical inspect failed: {e}"))
                })?
        };

        let mut rectified_image_path = None;
        let mut rectified_image_url = None;
        if let Some(rect) = rectified_opt {
            let rect_filename = format!("phys_rect_{safe_id}_{stamp}_{nonce}.png");
            let rect_path = captures_dir.join(&rect_filename);
            let rect_png =
                encode_rgb888_png(rect.frame.width, rect.frame.height, &rect.frame.data)?;
            write_file_0600(&rect_path, &rect_png)?;
            rectified_image_path = Some(rect_path.display().to_string());
            rectified_image_url = Some(build_capture_url(device_id, &rect_filename));
        }

        // Update desensitized forensic summary on the managed device.
        dev.set_latest_optical_forensic_summary(PhysicalOpticalForensicSummary {
            verdict: report.verdict.as_str().to_owned(),
            physical_anomaly_detected: report.physical_anomaly_detected,
            calibrated: report.calibrated,
            camera_name: camera.name.clone(),
            camera_backend: camera.backend.clone(),
            norm_ssim: report.metrics.norm_ssim,
            edge_ncc: report.metrics.edge_ncc,
            dhash_hamming: report.metrics.dhash_hamming,
            physical_mean_luma: report.metrics.physical_mean_luma,
            physical_frozen: report.metrics.physical_frozen,
            temporal_mad: report.metrics.temporal_mad,
            reprojection_error_px: report.metrics.reprojection_error_px,
            captured_at_ms: stamp,
            reason: report.reason.clone(),
        });

        Ok(OpticalSnapshotResponse {
            ok: true,
            available: true,
            calibrated: report.calibrated,
            camera_id: Some(camera.camera_id),
            camera_name: Some(camera.name),
            camera_backend: Some(camera.backend),
            raw_image_path: Some(raw_path.display().to_string()),
            raw_image_url: Some(raw_url),
            rectified_image_path,
            rectified_image_url,
            virtual_image_path,
            virtual_image_url,
            metrics: Some(report.metrics),
            verdict: report.verdict.as_str().to_owned(),
            physical_anomaly_detected: report.physical_anomaly_detected,
            reason: report.reason,
        })
    }

    /// Captures a single PNG image (`raw` or perspective `rectified`) in memory without writing disk.
    pub async fn capture_frame_png_bytes(
        &self,
        device_id: &str,
        dev: &ManagedDevice,
        camera_id: Option<&str>,
        rectified: bool,
    ) -> Result<Vec<u8>, DeviceManagerError> {
        ensure_optical_capture_allowed(dev)?;
        let camera = self.resolve_camera(camera_id).await?.ok_or_else(|| {
            DeviceManagerError::OpticalUnavailable(
                "no host USB/UVC optical camera available".to_owned(),
            )
        })?;
        let src = self.source();
        let raw_frame = src.capture_frame(&camera.camera_id).await?;
        ensure_optical_capture_allowed(dev)?;

        if rectified {
            let cal = self
                .calibrations
                .lock()
                .records
                .get(&calibration_key(device_id, &camera.fingerprint))
                .cloned();
            if let Some(cal_rec) = cal {
                let dst_w = cal_rec.target_width.clamp(64, 720);
                let dst_h = cal_rec.target_height.clamp(64, 1600);
                let rect = uniodeck_media::rectify_perspective_rgb888(
                    &raw_frame.as_pixel_frame(),
                    &cal_rec.quad,
                    dst_w,
                    dst_h,
                )
                .map_err(|e| {
                    DeviceManagerError::InvalidArgument(format!(
                        "optical rectification failed: {e}"
                    ))
                })?;
                return encode_rgb888_png(rect.frame.width, rect.frame.height, &rect.frame.data);
            }
        }
        encode_rgb888_png(raw_frame.width, raw_frame.height, &raw_frame.data)
    }
}

/// Rejects optical loopback capture whenever device privacy blanking or `FLAG_SECURE` is active.
pub fn ensure_optical_capture_allowed(dev: &ManagedDevice) -> Result<(), DeviceManagerError> {
    let p = dev.privacy_state.read();
    if p.blanked || p.flag_secure || p.lockscreen_active || p.password_input_focused {
        let reason = p
            .reason
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("privacy protection active");
        return Err(DeviceManagerError::PrivacyProtected(format!(
            "host optical capture refused while {reason}"
        )));
    }
    Ok(())
}

fn extract_virtual_rgb_frame(dev: &ManagedDevice, display_id: u8) -> Option<OwnedRgbFrame> {
    if display_id == 0
        && let Some(override_frame) = dev.latest_virtual_rgb_for_optical()
    {
        return Some(override_frame);
    }
    if display_id == 0
        && let Some(yuv) = dev.normal_yuv_tx.borrow().clone()
    {
        let decoded = uniodeck_proto::MuxFrame::decode(&yuv.wire).ok()?;
        return yu12_to_rgb888(&decoded.payload);
    }
    None
}

/// Converts a UnioDeck `YU12` (`12-byte header + planar I420`) payload into `OwnedRgbFrame`.
#[must_use]
pub fn yu12_to_rgb888(payload: &[u8]) -> Option<OwnedRgbFrame> {
    if payload.len() < 12 || &payload[0..4] != b"YU12" {
        return None;
    }
    let width = u32::from(u16::from_le_bytes([payload[4], payload[5]]));
    let height = u32::from(u16::from_le_bytes([payload[6], payload[7]]));
    let stride_y = usize::from(u16::from_le_bytes([payload[8], payload[9]]));
    let flags = u16::from_le_bytes([payload[10], payload[11]]);
    if width < 2 || height < 2 || stride_y < width as usize {
        return None;
    }
    let w = width as usize;
    let h = height as usize;
    let uv_w = w.div_ceil(2);
    let uv_h = h.div_ceil(2);
    let y_bytes = stride_y.checked_mul(h)?;
    let uv_bytes = uv_w.checked_mul(uv_h)?;
    let need = 12usize.checked_add(y_bytes)?.checked_add(uv_bytes * 2)?;
    if payload.len() < need {
        return None;
    }
    let y_plane = &payload[12..12 + y_bytes];
    let u_plane = &payload[12 + y_bytes..12 + y_bytes + uv_bytes];
    let v_plane = &payload[12 + y_bytes + uv_bytes..12 + y_bytes + uv_bytes * 2];
    let bt709 = (flags & 1) != 0;

    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let y_val = f64::from(y_plane[y * stride_y + x]) - 16.0;
            let uv_idx = (y / 2) * uv_w + (x / 2);
            let u_val = f64::from(u_plane[uv_idx]) - 128.0;
            let v_val = f64::from(v_plane[uv_idx]) - 128.0;
            let (r, g, b) = if bt709 {
                (
                    1.164 * y_val + 1.793 * v_val,
                    1.164 * y_val - 0.213 * u_val - 0.533 * v_val,
                    1.164 * y_val + 2.112 * u_val,
                )
            } else {
                (
                    1.164 * y_val + 1.596 * v_val,
                    1.164 * y_val - 0.392 * u_val - 0.813 * v_val,
                    1.164 * y_val + 2.017 * u_val,
                )
            };
            let off = (y * w + x) * 3;
            rgb[off] = r.round().clamp(0.0, 255.0) as u8;
            rgb[off + 1] = g.round().clamp(0.0, 255.0) as u8;
            rgb[off + 2] = b.round().clamp(0.0, 255.0) as u8;
        }
    }
    OwnedRgbFrame::new(width, height, rgb).ok()
}

/// Parses one PPM (`P6`) binary frame from a byte stream buffer, returning
/// `(width, height, pixel_data_start, total_frame_end)`.
#[must_use]
pub fn parse_ppm_p6_frame(buf: &[u8]) -> Option<(u32, u32, usize, usize)> {
    if buf.len() < 9 || &buf[0..2] != b"P6" {
        return None;
    }
    let mut pos = 2usize;
    let mut tokens: [u32; 3] = [0; 3];
    let mut tok_idx = 0usize;

    while tok_idx < 3 && pos < buf.len() {
        while pos < buf.len() && buf[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < buf.len() && buf[pos] == b'#' {
            while pos < buf.len() && buf[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        let start = pos;
        while pos < buf.len() && buf[pos].is_ascii_digit() {
            pos += 1;
        }
        if start == pos {
            return None;
        }
        let num_str = std::str::from_utf8(&buf[start..pos]).ok()?;
        tokens[tok_idx] = num_str.parse::<u32>().ok()?;
        tok_idx += 1;
    }
    if tok_idx < 3 || pos >= buf.len() || !buf[pos].is_ascii_whitespace() {
        return None;
    }
    // Exactly one whitespace separator follows maxval in PPM P6.
    let data_start = pos + 1;
    let w = tokens[0];
    let h = tokens[1];
    let maxval = tokens[2];
    if w == 0 || h == 0 || maxval == 0 || maxval > 255 {
        return None;
    }
    let payload_len = (w as usize).checked_mul(h as usize)?.checked_mul(3)?;
    let data_end = data_start.checked_add(payload_len)?;
    if buf.len() < data_end {
        return None;
    }
    Some((w, h, data_start, data_end))
}

/// Encodes an `Rgb888` pixel buffer as a compliant standard PNG using zero external crates.
pub fn encode_rgb888_png(
    width: u32,
    height: u32,
    rgb: &[u8],
) -> Result<Vec<u8>, DeviceManagerError> {
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "invalid PNG dimensions {width}x{height}"
        )));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| DeviceManagerError::Operation("RGB PNG pixel count overflow".into()))?;
    if rgb.len() != expected {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "RGB PNG buffer length {} != expected {expected}",
            rgb.len()
        )));
    }

    let row_bytes = (width as usize) * 3;
    let raw_scanlines_len = (row_bytes + 1) * (height as usize);
    let mut scanlines = Vec::with_capacity(raw_scanlines_len);
    for y in 0..(height as usize) {
        scanlines.push(0u8); // filter type 0 (None)
        let row_off = y * row_bytes;
        scanlines.extend_from_slice(&rgb[row_off..row_off + row_bytes]);
    }

    let idat = deflate_zlib_stored(&scanlines);
    let mut png = Vec::with_capacity(64 + idat.len());
    png.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth 8
    ihdr[9] = 2; // color type 2 (Truecolor RGB)
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &idat);
    push_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn deflate_zlib_stored(raw: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let num_blocks = raw.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + raw.len() + num_blocks * 5 + 4);
    out.push(0x78); // CMF: deflate, 32K window
    out.push(0x01); // FLG: fastest / stored check bits (0x7801 % 31 == 0)

    if raw.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(MAX_BLOCK);
            let is_final = offset + chunk_len >= raw.len();
            out.push(u8::from(is_final));
            let len_u16 = chunk_len as u16;
            let nlen_u16 = !len_u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&nlen_u16.to_le_bytes());
            out.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in tag.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn build_capture_url(device_id: &str, filename: &str) -> String {
    let mut encoded = String::with_capacity(device_id.len());
    for b in device_id.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(b));
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    format!("/api/v1/devices/{encoded}/captures/{filename}")
}

fn calibration_key(device_id: &str, fingerprint: &str) -> String {
    format!("{device_id}::{fingerprint}")
}

fn load_calibrations_file(path: &Path) -> Result<CalibrationStoreFile, DeviceManagerError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(CalibrationStoreFile::default());
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "optical calibration path '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|source| DeviceManagerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if raw.trim().is_empty() {
        return Ok(CalibrationStoreFile::default());
    }
    serde_json::from_str::<CalibrationStoreFile>(&raw).map_err(|e| {
        DeviceManagerError::Operation(format!("corrupt optical calibration store: {e}"))
    })
}

fn persist_calibrations_atomic(
    state_dir: &Path,
    store: &CalibrationStoreFile,
) -> Result<(), DeviceManagerError> {
    if is_forbidden_ram_tmp(state_dir) {
        return Err(DeviceManagerError::InvalidArgument(format!(
            "refusing RAM tmpfs state dir: {}",
            state_dir.display()
        )));
    }
    ensure_state_dir_0700(state_dir)?;
    let target = state_dir.join(CALIBRATION_FILENAME);
    let tmp = state_dir.join(format!(
        ".{CALIBRATION_FILENAME}.tmp.{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| DeviceManagerError::Operation(format!("serialize calibration: {e}")))?;

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp).map_err(|source| DeviceManagerError::Io {
        path: tmp.clone(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| DeviceManagerError::Io {
                path: tmp.clone(),
                source,
            })?;
    }
    f.write_all(&bytes)
        .and_then(|()| f.flush())
        .map_err(|source| DeviceManagerError::Io {
            path: tmp.clone(),
            source,
        })?;
    drop(f);
    fs::rename(&tmp, &target).map_err(|source| DeviceManagerError::Io {
        path: target,
        source,
    })?;
    Ok(())
}

fn fnv1a_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Spawns an on-demand `ffmpeg` MJPEG/PPM stream reader for `/api/v1/devices/{id}/physical/stream`
/// and cleanly terminates the subprocess when `stop_rx` triggers or the HTTP receiver drops.
pub fn spawn_ffmpeg_mjpeg_stream(
    backend: Option<&'static str>,
    input_target: String,
    fps: u8,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    let safe_fps = fps.clamp(1, 10).to_string();

    tokio::spawn(async move {
        let mut args: Vec<String> = vec![
            "-nostdin".to_owned(),
            "-hide_banner".to_owned(),
            "-loglevel".to_owned(),
            "error".to_owned(),
        ];
        if let Some(fmt) = backend {
            args.push("-f".to_owned());
            args.push(fmt.to_owned());
            if fmt == "v4l2" {
                args.push("-framerate".to_owned());
                args.push(safe_fps.clone());
            }
        } else {
            args.push("-re".to_owned());
        }
        args.extend([
            "-i".to_owned(),
            input_target,
            "-vf".to_owned(),
            format!("fps={safe_fps}"),
            "-c:v".to_owned(),
            "mjpeg".to_owned(),
            "-q:v".to_owned(),
            "6".to_owned(),
            "-f".to_owned(),
            "image2pipe".to_owned(),
            "pipe:1".to_owned(),
        ]);

        let Ok(mut child) = Command::new("ffmpeg")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else {
            return;
        };

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.start_kill();
            return;
        };

        let mut buf = Vec::with_capacity(128 * 1024);
        let mut chunk = vec![0u8; 32 * 1024];
        loop {
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = stop_rx.changed() => break,
                read_res = stdout.read(&mut chunk) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() + n > MAX_FFMPEG_FRAME_BYTES {
                                buf.clear();
                                continue;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            while let Some(frame) = extract_next_jpeg_frame(&mut buf) {
                                if tx.send(frame).await.is_err() {
                                    let _ = child.start_kill();
                                    let _ = child.wait().await;
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = child.start_kill();
        let _ = child.wait().await;
    });

    rx
}

fn extract_next_jpeg_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let soi = buf.windows(2).position(|w| w == [0xFF, 0xD8])?;
    if soi > 0 {
        buf.drain(..soi);
    }
    let eoi_rel = buf[2..].windows(2).position(|w| w == [0xFF, 0xD9])?;
    let end = 2 + eoi_rel + 2;
    let frame: Vec<u8> = buf.drain(..end).collect();
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_collector::parse_image_dimensions;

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
        fs::create_dir_all(&base).expect("create test base");
        tempfile::Builder::new()
            .prefix(&format!("{tag}_"))
            .tempdir_in(&base)
            .expect("create tempdir")
    }

    #[test]
    fn encodes_valid_rgb888_png_and_parses_ppm_p6_and_yu12() {
        let mut rgb = vec![0u8; 32 * 24 * 3];
        for y in 0..24usize {
            for x in 0..32usize {
                let off = (y * 32 + x) * 3;
                rgb[off] = (x * 8) as u8;
                rgb[off + 1] = (y * 10) as u8;
                rgb[off + 2] = 200;
            }
        }
        let png = encode_rgb888_png(32, 24, &rgb).expect("encode png");
        assert_eq!(parse_image_dimensions(&png), Some((32, 24)));

        // Construct PPM P6 frame with comment header
        let mut ppm = b"P6\n# synthetic test\n4 3\n255\n".to_vec();
        ppm.extend_from_slice(&[10u8; 4 * 3 * 3]);
        let (pw, ph, start, end) = parse_ppm_p6_frame(&ppm).expect("parse ppm");
        assert_eq!((pw, ph), (4, 3));
        assert_eq!(end - start, 4 * 3 * 3);

        // Construct YU12 4x4 payload
        let mut yu12 = Vec::new();
        yu12.extend_from_slice(b"YU12");
        yu12.extend_from_slice(&4u16.to_le_bytes());
        yu12.extend_from_slice(&4u16.to_le_bytes());
        yu12.extend_from_slice(&4u16.to_le_bytes());
        yu12.extend_from_slice(&1u16.to_le_bytes());
        yu12.extend_from_slice(&[200u8; 16]); // Y
        yu12.extend_from_slice(&[128u8; 4]); // U
        yu12.extend_from_slice(&[128u8; 4]); // V
        let decoded = yu12_to_rgb888(&yu12).expect("decode yu12");
        assert_eq!((decoded.width, decoded.height), (4, 4));
    }

    #[test]
    fn sysfs_and_v4l2_ctl_parsers_work_strictly_readonly() {
        let dir = test_state_dir("sysfs_cam");
        let sys_v4l = dir.path().join("sys_v4l2");
        let v0 = sys_v4l.join("video0");
        let v1 = sys_v4l.join("video1");
        fs::create_dir_all(&v0).unwrap();
        fs::create_dir_all(&v1).unwrap();
        fs::write(v0.join("name"), "UVC Camera (046d:0825)\n").unwrap();
        fs::write(v0.join("index"), "0\n").unwrap();
        fs::write(v1.join("name"), "UVC Camera (046d:0825)\n").unwrap();
        fs::write(v1.join("index"), "1\n").unwrap();

        let cams = enumerate_sysfs_video4linux(&sys_v4l);
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0].camera_id, "video0");
        assert_eq!(cams[0].backend, "v4l2");
        assert_eq!(cams[0].name, "UVC Camera (046d:0825)");

        let sample = "\
HD Pro Webcam C920 (usb-0000:00:14.0-1):
\t/dev/video0
\t/dev/video1

Dummy video device (platform:v4l2loopback-000):
\t/dev/video2
";
        let parsed = parse_v4l2_ctl_list_devices(sample);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, "HD Pro Webcam C920 (usb-0000:00:14.0-1)");
        assert_eq!(parsed[0].1, "/dev/video0");
        assert_eq!(parsed[2].1, "/dev/video2");
    }
}
