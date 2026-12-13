//! Generic portable HarmonyOS / OpenHarmony device adapter (Tier 2A zero-install & Tier 2B helper bridge).
//!
//! This crate is strictly vendor-neutral and contains zero hardware-specific identifiers or
//! system-image modification requirements:
//! - **Tier 2A (Zero-Install)**: Builds safe `execve`-ready argv arrays for built-in system tools
//!   (`/system/bin/uitest`, `/system/bin/uinput`, `/system/bin/snapshot_display`, `/system/bin/wukong`)
//!   and implements a BLAKE2b deduplicating snapshot capture strategy with explicit
//!   `atomic_privacy_blank = false` honesty.
//! - **Tier 2B (Optional Helper Bridge)**: Implements the local Unix Domain Socket client for
//!   UTF-8 / Emoji IME commit and non-destructive clipboard sync, plus the host-testable
//!   [`HelperBridgeImeGuard`] inverted self-healing watchdog state machine guaranteeing default
//!   IME restoration within `<= 300 ms` across normal disconnect, helper crash, agent `SIGKILL`,
//!   and simulated device reboot without corrupting the user's clipboard.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use uniodeck_adapters::{
    AdapterError, AdapterProbeMatch, AdapterResult, CaptureCapabilities, CaptureConfig,
    CaptureMode, CaptureStrategy, CapturedFrame, DeviceAdapter, DeviceIdentity,
};
use uniodeck_proto::{
    AvcMode, CapabilityItem, CapabilityManifest, DeviceSubstate, DeviceTier, DisplayId, InputEvent,
    InputEventKind, VideoCodec,
};

/// System binary path for HarmonyOS UI test runner.
pub const UITEST_BIN: &str = "/system/bin/uitest";
/// System binary path for HarmonyOS uinput event injector.
pub const UINPUT_BIN: &str = "/system/bin/uinput";
/// System binary path for HarmonyOS framebuffer snapshot utility.
pub const SNAPSHOT_DISPLAY_BIN: &str = "/system/bin/snapshot_display";
/// System binary path for HarmonyOS stability/fuzz runner.
pub const WUKONG_BIN: &str = "/system/bin/wukong";

/// Maximum UTF-8 byte length accepted by the Tier 2B local socket protocol.
pub const BRIDGE_2B_MAX_TEXT_BYTES: usize = 4096;
/// Default periodic liveness probe interval inside the inverted IME watchdog (50 ms).
pub const BRIDGE_2B_PROBE_INTERVAL_MS: u64 = 50;
/// Hard upper bound for autonomous IME restoration on any failure mode (300 ms).
pub const BRIDGE_2B_RESTORE_DEADLINE_MS: u64 = 300;
/// Maximum ASCII input length accepted by Tier 2A `uitest uiInput inputText`.
pub const PORTABLE_2A_MAX_ASCII_LEN: usize = 1024;
/// Default Tier 2A idle capture rate (1 fps).
pub const PORTABLE_2A_IDLE_FPS: u32 = 1;
/// Default Tier 2A interaction burst capture rate (10 fps).
pub const PORTABLE_2A_BURST_FPS: u32 = 10;
/// Burst window duration after an input interaction (1.5 seconds).
pub const PORTABLE_2A_BURST_WINDOW_US: u64 = 1_500_000;

type Blake2b256 = Blake2b<U32>;

/// Validates a safe absolute device path without traversal or shell metacharacters.
pub fn validate_safe_device_path(path: &str) -> AdapterResult<()> {
    if !path.starts_with('/') || path.len() < 2 || path.len() > 256 {
        return Err(AdapterError::InvalidArgument(format!(
            "device path must be an absolute path (2..=256 bytes): '{path}'"
        )));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(AdapterError::InvalidArgument(format!(
            "device path must not contain '..' traversal: '{path}'"
        )));
    }
    if path.chars().any(|c| {
        c.is_ascii_control()
            || c.is_ascii_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '\\' | '<' | '>' | '*' | '?'
            )
    }) {
        return Err(AdapterError::InvalidArgument(format!(
            "device path contains disallowed characters: '{path}'"
        )));
    }
    Ok(())
}

/// Validates printable 7-bit ASCII text for Tier 2A `uitest` text injection.
pub fn validate_portable_2a_ascii(text: &str) -> AdapterResult<()> {
    if text.is_empty() || text.len() > PORTABLE_2A_MAX_ASCII_LEN {
        return Err(AdapterError::InvalidArgument(format!(
            "Tier 2A ASCII text length must be 1..={PORTABLE_2A_MAX_ASCII_LEN} bytes, got {}",
            text.len()
        )));
    }
    if !text.is_ascii() {
        return Err(AdapterError::UnsupportedCapability {
            capability: "utf8_ime".to_owned(),
            reason: "non-ASCII UTF-8/Emoji input requires optional Tier 2B HelperBridge".to_owned(),
        });
    }
    if text.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err(AdapterError::InvalidArgument(
            "Tier 2A ASCII input must contain printable 7-bit ASCII characters only".to_owned(),
        ));
    }
    Ok(())
}

fn validate_bundle_name(bundle: &str) -> AdapterResult<()> {
    if bundle.is_empty()
        || bundle.len() > 128
        || !bundle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AdapterError::InvalidArgument(format!(
            "invalid OHOS bundle name: '{bundle}'"
        )));
    }
    Ok(())
}

/// Zero-install Tier 2A command builder producing `execve`-safe argv vectors.
#[derive(Debug, Clone, Copy, Default)]
pub struct Portable2aCommandBuilder;

impl Portable2aCommandBuilder {
    /// Builds `/system/bin/uitest dumpLayout -p <out_path>` for UI hierarchy capture.
    pub fn uitest_dump_layout(out_path: &str) -> AdapterResult<Vec<String>> {
        validate_safe_device_path(out_path)?;
        Ok(vec![
            UITEST_BIN.to_owned(),
            "dumpLayout".to_owned(),
            "-p".to_owned(),
            out_path.to_owned(),
        ])
    }

    /// Builds `/system/bin/uitest uiInput click <x> <y>`.
    pub fn uitest_click(x: i32, y: i32) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "click coordinates must be non-negative: ({x}, {y})"
            )));
        }
        Ok(vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "click".to_owned(),
            x.to_string(),
            y.to_string(),
        ])
    }

    /// Builds `/system/bin/uitest uiInput doubleClick <x> <y>`.
    pub fn uitest_double_click(x: i32, y: i32) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "doubleClick coordinates must be non-negative: ({x}, {y})"
            )));
        }
        Ok(vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "doubleClick".to_owned(),
            x.to_string(),
            y.to_string(),
        ])
    }

    /// Builds `/system/bin/uitest uiInput longClick <x> <y>`.
    pub fn uitest_long_click(x: i32, y: i32) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "longClick coordinates must be non-negative: ({x}, {y})"
            )));
        }
        Ok(vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "longClick".to_owned(),
            x.to_string(),
            y.to_string(),
        ])
    }

    /// Builds `/system/bin/uitest uiInput swipe <x1> <y1> <x2> <y2> [velocity]`.
    pub fn uitest_swipe(
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        velocity: Option<u32>,
    ) -> AdapterResult<Vec<String>> {
        if x1 < 0 || y1 < 0 || x2 < 0 || y2 < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "swipe coordinates must be non-negative: ({x1},{y1})->({x2},{y2})"
            )));
        }
        let mut argv = vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "swipe".to_owned(),
            x1.to_string(),
            y1.to_string(),
            x2.to_string(),
            y2.to_string(),
        ];
        if let Some(vel) = velocity {
            if !(200..=40_000).contains(&vel) {
                return Err(AdapterError::InvalidArgument(format!(
                    "swipe velocity out of safe range (200..=40000): {vel}"
                )));
            }
            argv.push(vel.to_string());
        }
        Ok(argv)
    }

    /// Builds `/system/bin/uitest uiInput inputText <x> <y> <ascii_text>`.
    ///
    /// Rejects non-ASCII text explicitly so callers upgrade to Tier 2B HelperBridge rather
    /// than silently mangling UTF-8/Emoji characters.
    pub fn uitest_input_ascii(x: i32, y: i32, ascii_text: &str) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "inputText coordinates must be non-negative: ({x}, {y})"
            )));
        }
        validate_portable_2a_ascii(ascii_text)?;
        Ok(vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "inputText".to_owned(),
            x.to_string(),
            y.to_string(),
            ascii_text.to_owned(),
        ])
    }

    /// Builds `/system/bin/uitest uiInput keyEvent <keycode>`.
    pub fn uitest_key_event(keycode: i32) -> AdapterResult<Vec<String>> {
        if keycode <= 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "keycode must be positive: {keycode}"
            )));
        }
        Ok(vec![
            UITEST_BIN.to_owned(),
            "uiInput".to_owned(),
            "keyEvent".to_owned(),
            keycode.to_string(),
        ])
    }

    /// Builds atomic single-process `/system/bin/uinput -T -c <x> <y>` tap.
    pub fn uinput_touch_click(x: i32, y: i32) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "uinput click coordinates must be non-negative: ({x}, {y})"
            )));
        }
        Ok(vec![
            UINPUT_BIN.to_owned(),
            "-T".to_owned(),
            "-c".to_owned(),
            x.to_string(),
            y.to_string(),
        ])
    }

    /// Builds atomic single-process `/system/bin/uinput -T -d <x> <y> -i <dur_ms> -u <x> <y>`.
    pub fn uinput_touch_long_press(x: i32, y: i32, dur_ms: u32) -> AdapterResult<Vec<String>> {
        if x < 0 || y < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "uinput long press coordinates must be non-negative: ({x}, {y})"
            )));
        }
        let clamped_ms = dur_ms.clamp(350, 5_000);
        Ok(vec![
            UINPUT_BIN.to_owned(),
            "-T".to_owned(),
            "-d".to_owned(),
            x.to_string(),
            y.to_string(),
            "-i".to_owned(),
            clamped_ms.to_string(),
            "-u".to_owned(),
            x.to_string(),
            y.to_string(),
        ])
    }

    /// Builds atomic single-process 4-coordinate OHOS `/system/bin/uinput -T -m <x1> <y1> <x2> <y2> <dur_ms>`.
    pub fn uinput_touch_swipe(
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        dur_ms: u32,
    ) -> AdapterResult<Vec<String>> {
        if x1 < 0 || y1 < 0 || x2 < 0 || y2 < 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "uinput swipe coordinates must be non-negative: ({x1},{y1})->({x2},{y2})"
            )));
        }
        let clamped_ms = dur_ms.clamp(50, 2_000);
        Ok(vec![
            UINPUT_BIN.to_owned(),
            "-T".to_owned(),
            "-m".to_owned(),
            x1.to_string(),
            y1.to_string(),
            x2.to_string(),
            y2.to_string(),
            clamped_ms.to_string(),
        ])
    }

    /// Builds atomic single-process `/system/bin/uinput -K -d <keycode> -u <keycode>` tap.
    pub fn uinput_key_tap(keycode: i32) -> AdapterResult<Vec<String>> {
        if keycode <= 0 {
            return Err(AdapterError::InvalidArgument(format!(
                "uinput keycode must be positive: {keycode}"
            )));
        }
        Ok(vec![
            UINPUT_BIN.to_owned(),
            "-K".to_owned(),
            "-d".to_owned(),
            keycode.to_string(),
            "-u".to_owned(),
            keycode.to_string(),
        ])
    }

    /// Translates a normalized binary [`InputEvent`] into valid HarmonyOS `/system/bin/uinput` argv.
    pub fn uinput_from_event(event: &InputEvent) -> AdapterResult<Vec<String>> {
        event
            .validate()
            .map_err(|e| AdapterError::InvalidArgument(e.to_string()))?;

        let mut argv = vec![UINPUT_BIN.to_owned()];
        match event.event_kind {
            InputEventKind::TouchDown => {
                argv.extend([
                    "-T".to_owned(),
                    "-d".to_owned(),
                    event.x_or_keycode.to_string(),
                    event.y_or_scancode.to_string(),
                ]);
            }
            InputEventKind::TouchMove => {
                // OHOS `/system/bin/uinput -T -m` strictly requires 4 coordinates + smooth_time.
                let x = event.x_or_keycode.to_string();
                let y = event.y_or_scancode.to_string();
                argv.extend([
                    "-T".to_owned(),
                    "-m".to_owned(),
                    x.clone(),
                    y.clone(),
                    x,
                    y,
                    "10".to_owned(),
                ]);
            }
            InputEventKind::TouchUp | InputEventKind::AbortAllTouch => {
                argv.extend([
                    "-T".to_owned(),
                    "-u".to_owned(),
                    event.x_or_keycode.to_string(),
                    event.y_or_scancode.to_string(),
                ]);
            }
            InputEventKind::KeyDown => {
                // Single-process atomic down+up prevents OHOS uinput exit-code-2 / stuck keys.
                let k = event.x_or_keycode.to_string();
                argv.extend([
                    "-K".to_owned(),
                    "-d".to_owned(),
                    k.clone(),
                    "-u".to_owned(),
                    k,
                ]);
            }
            InputEventKind::KeyUp => {
                argv.extend([
                    "-K".to_owned(),
                    "-u".to_owned(),
                    event.x_or_keycode.to_string(),
                ]);
            }
            InputEventKind::Scroll => {
                let x = event.x_or_keycode.max(100);
                let y = event.y_or_scancode.max(200);
                let delta = if event.delta_y > 0 { -280 } else { 280 };
                let y2 = (y + delta).max(10);
                argv.extend([
                    "-T".to_owned(),
                    "-m".to_owned(),
                    x.to_string(),
                    y.to_string(),
                    x.to_string(),
                    y2.to_string(),
                    "180".to_owned(),
                ]);
            }
        }
        Ok(argv)
    }

    /// Builds `/system/bin/snapshot_display -f <out_path> [-i <display_id>]`.
    pub fn snapshot_display(
        out_path: &str,
        display_id: Option<DisplayId>,
    ) -> AdapterResult<Vec<String>> {
        validate_safe_device_path(out_path)?;
        let mut argv = vec![
            SNAPSHOT_DISPLAY_BIN.to_owned(),
            "-f".to_owned(),
            out_path.to_owned(),
        ];
        if let Some(did) = display_id {
            argv.push("-i".to_owned());
            argv.push(did.as_u8().to_string());
        }
        Ok(argv)
    }

    /// Builds a bounded `/system/bin/wukong exec` invocation for automated UI stress runs.
    pub fn wukong_exec(
        event_count: u32,
        interval_ms: u32,
        seed: Option<u64>,
        bundle: Option<&str>,
    ) -> AdapterResult<Vec<String>> {
        if !(1..=100_000).contains(&event_count) {
            return Err(AdapterError::InvalidArgument(format!(
                "wukong event_count must be 1..=100000, got {event_count}"
            )));
        }
        if !(50..=60_000).contains(&interval_ms) {
            return Err(AdapterError::InvalidArgument(format!(
                "wukong interval_ms must be 50..=60000, got {interval_ms}"
            )));
        }
        let mut argv = vec![
            WUKONG_BIN.to_owned(),
            "exec".to_owned(),
            "-c".to_owned(),
            event_count.to_string(),
            "-i".to_owned(),
            interval_ms.to_string(),
        ];
        if let Some(s) = seed {
            argv.push("-s".to_owned());
            argv.push(s.to_string());
        }
        if let Some(b) = bundle {
            validate_bundle_name(b)?;
            argv.push("-b".to_owned());
            argv.push(b.to_owned());
        }
        Ok(argv)
    }
}

/// Statistics observed by [`Portable2aCaptureStrategy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Portable2aCaptureStats {
    pub frames_emitted: u64,
    pub frames_deduped: u64,
    pub frames_blanked: u64,
    pub burst_frames: u64,
}

#[derive(Debug)]
struct Portable2aCaptureInner {
    running: bool,
    config: Option<CaptureConfig>,
    idle_fps: u32,
    burst_fps: u32,
    burst_window_us: u64,
    last_interaction_us: u64,
    last_capture_us: u64,
    force_next_frame: bool,
    privacy_blanked: bool,
    last_hash: Option<[u8; 32]>,
    latest_frame: Option<CapturedFrame>,
    stats: Portable2aCaptureStats,
}

impl Default for Portable2aCaptureInner {
    fn default() -> Self {
        Self {
            running: false,
            config: None,
            idle_fps: PORTABLE_2A_IDLE_FPS,
            burst_fps: PORTABLE_2A_BURST_FPS,
            burst_window_us: PORTABLE_2A_BURST_WINDOW_US,
            last_interaction_us: 0,
            last_capture_us: 0,
            force_next_frame: true,
            privacy_blanked: false,
            last_hash: None,
            latest_frame: None,
            stats: Portable2aCaptureStats::default(),
        }
    }
}

/// Portable Tier 2A capture strategy with idle/burst pacing and BLAKE2b frame deduplication.
///
/// Explicitly advertises `atomic_privacy_blank = false` because snapshot polling cannot guarantee
/// hardware-atomic compositor blanking on unmodified retail images.
#[derive(Debug, Default)]
pub struct Portable2aCaptureStrategy {
    inner: Mutex<Portable2aCaptureInner>,
}

impl Portable2aCaptureStrategy {
    /// Creates a new portable 2A capture strategy instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_inner(&self) -> AdapterResult<std::sync::MutexGuard<'_, Portable2aCaptureInner>> {
        self.inner
            .lock()
            .map_err(|_| AdapterError::Internal("capture strategy lock poisoned".to_owned()))
    }

    /// Notifies the pacer that an input interaction occurred at `now_us` to trigger burst FPS.
    pub fn notify_interaction(&self, now_us: u64) -> AdapterResult<()> {
        let mut g = self.lock_inner()?;
        g.last_interaction_us = now_us;
        Ok(())
    }

    /// Returns whether the pacer is currently inside an input burst window at `now_us`.
    pub fn is_in_burst(&self, now_us: u64) -> AdapterResult<bool> {
        let g = self.lock_inner()?;
        Ok(g.last_interaction_us > 0
            && now_us >= g.last_interaction_us
            && (now_us - g.last_interaction_us) < g.burst_window_us)
    }

    /// Returns the target inter-frame capture interval in microseconds at `now_us`.
    pub fn target_interval_us(&self, now_us: u64) -> AdapterResult<u64> {
        let g = self.lock_inner()?;
        let in_burst = g.last_interaction_us > 0
            && now_us >= g.last_interaction_us
            && (now_us - g.last_interaction_us) < g.burst_window_us;
        let fps = if in_burst { g.burst_fps } else { g.idle_fps }.max(1);
        Ok(1_000_000 / u64::from(fps))
    }

    /// Updates best-effort non-atomic privacy blanking state.
    pub fn set_privacy_blanked(&self, blanked: bool) -> AdapterResult<()> {
        let mut g = self.lock_inner()?;
        g.privacy_blanked = blanked;
        Ok(())
    }

    /// Submits a newly captured MJPEG snapshot for BLAKE2b deduplication and staging.
    ///
    /// Returns `Ok(None)` when the frame is byte-identical to the previous emitted frame and no
    /// keyframe was requested. Returns a zero-byte `privacy_blanked = true` frame when blanked.
    pub fn submit_snapshot(
        &self,
        frame_bytes: Vec<u8>,
        width: u32,
        height: u32,
        pts_us: u64,
    ) -> AdapterResult<Option<CapturedFrame>> {
        let mut g = self.lock_inner()?;
        if g.privacy_blanked {
            g.last_capture_us = pts_us;
            g.stats.frames_blanked += 1;
            let blank = CapturedFrame {
                display_id: DisplayId::Primary,
                pts_us,
                width,
                height,
                codec: VideoCodec::Mjpeg,
                is_keyframe: true,
                privacy_blanked: true,
                data: Vec::new(),
            };
            g.latest_frame = Some(blank.clone());
            return Ok(Some(blank));
        }
        if frame_bytes.is_empty() {
            return Err(AdapterError::InvalidArgument(
                "snapshot frame_bytes must not be empty".to_owned(),
            ));
        }

        let mut hasher = Blake2b256::new();
        hasher.update(&frame_bytes);
        let digest_bytes = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&digest_bytes);

        let is_dup = !g.force_next_frame && g.last_hash == Some(digest);
        g.last_capture_us = pts_us;
        if is_dup {
            g.stats.frames_deduped += 1;
            return Ok(None);
        }

        let in_burst = g.last_interaction_us > 0
            && pts_us >= g.last_interaction_us
            && (pts_us - g.last_interaction_us) < g.burst_window_us;
        g.last_hash = Some(digest);
        g.force_next_frame = false;
        g.stats.frames_emitted += 1;
        if in_burst {
            g.stats.burst_frames += 1;
        }

        let frame = CapturedFrame {
            display_id: DisplayId::Primary,
            pts_us,
            width,
            height,
            codec: VideoCodec::Mjpeg,
            is_keyframe: true,
            privacy_blanked: false,
            data: frame_bytes,
        };
        g.latest_frame = Some(frame.clone());
        Ok(Some(frame))
    }

    /// Returns a snapshot of deduplication and pacing counters.
    pub fn stats(&self) -> AdapterResult<Portable2aCaptureStats> {
        Ok(self.lock_inner()?.stats)
    }
}

#[async_trait]
impl CaptureStrategy for Portable2aCaptureStrategy {
    fn capabilities(&self) -> CaptureCapabilities {
        CaptureCapabilities {
            mode: CaptureMode::PortableSnapshotDedup,
            supports_secondary_display: false,
            supports_audio_loopback: false,
            atomic_privacy_blank: false,
            max_fps: PORTABLE_2A_BURST_FPS,
        }
    }

    async fn start(&self, config: CaptureConfig) -> AdapterResult<()> {
        if config.display_id != DisplayId::Primary {
            return Err(AdapterError::UnsupportedCapability {
                capability: "display_secondary".to_owned(),
                reason: "generic portable adapter only supports primary display snapshots"
                    .to_owned(),
            });
        }
        let mut g = self.lock_inner()?;
        g.running = true;
        g.burst_fps = config.target_fps.clamp(1, PORTABLE_2A_BURST_FPS);
        g.config = Some(config);
        g.force_next_frame = true;
        Ok(())
    }

    async fn stop(&self, display_id: DisplayId) -> AdapterResult<()> {
        if display_id != DisplayId::Primary {
            return Err(AdapterError::UnsupportedCapability {
                capability: "display_secondary".to_owned(),
                reason: "generic portable adapter only supports primary display snapshots"
                    .to_owned(),
            });
        }
        let mut g = self.lock_inner()?;
        g.running = false;
        Ok(())
    }

    async fn request_keyframe(&self, display_id: DisplayId) -> AdapterResult<()> {
        if display_id != DisplayId::Primary {
            return Err(AdapterError::UnsupportedCapability {
                capability: "display_secondary".to_owned(),
                reason: "generic portable adapter only supports primary display snapshots"
                    .to_owned(),
            });
        }
        let mut g = self.lock_inner()?;
        g.force_next_frame = true;
        Ok(())
    }

    async fn capture_single(&self, display_id: DisplayId) -> AdapterResult<CapturedFrame> {
        if display_id != DisplayId::Primary {
            return Err(AdapterError::UnsupportedCapability {
                capability: "display_secondary".to_owned(),
                reason: "generic portable adapter only supports primary display snapshots"
                    .to_owned(),
            });
        }
        let g = self.lock_inner()?;
        if g.privacy_blanked {
            return Ok(CapturedFrame {
                display_id: DisplayId::Primary,
                pts_us: g.last_capture_us,
                width: 0,
                height: 0,
                codec: VideoCodec::Mjpeg,
                is_keyframe: true,
                privacy_blanked: true,
                data: Vec::new(),
            });
        }
        g.latest_frame.clone().ok_or_else(|| {
            AdapterError::Transport(
                "no snapshot frame available yet from portable 2A capture".to_owned(),
            )
        })
    }
}

/// Structured status returned by the Tier 2B HelperBridge `STATUS` verb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperBridgeStatus {
    pub active_ime: String,
    pub original_ime: String,
    pub helper_active: bool,
}

/// Local Unix Domain Socket client for the optional Tier 2B HelperBridge HAP.
///
/// Speaks the exact wire protocol shared with `device-agent/src/bridge_2b_client.c`, with
/// optional anti-forgery `AUTH <token>` pre-authentication before sensitive verbs.
#[derive(Debug, Clone)]
pub struct HelperBridgeClient {
    sock_path: PathBuf,
    timeout: Duration,
    auth_token: Option<String>,
}

impl HelperBridgeClient {
    /// Creates a new client targeting `sock_path` with a per-request timeout.
    #[must_use]
    pub fn new(sock_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            sock_path: sock_path.into(),
            timeout: if timeout.is_zero() {
                Duration::from_millis(250)
            } else {
                timeout
            },
            auth_token: None,
        }
    }

    /// Configures an anti-forgery local session token sent via `AUTH <token>\n`.
    #[must_use]
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    /// Returns the configured local Unix socket path.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    async fn connect_and_auth(&self) -> AdapterResult<BufReader<UnixStream>> {
        let stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.sock_path))
            .await
            .map_err(|_| AdapterError::Timeout {
                operation: "bridge_2b_connect".to_owned(),
                timeout_ms: self.timeout.as_millis() as u64,
            })?
            .map_err(|e| AdapterError::Transport(format!("bridge_2b connect failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        if let Some(ref token) = self.auth_token {
            validate_auth_token_format(token)?;
            let cmd = format!("AUTH {token}\n");
            write_all_timeout(
                reader.get_mut(),
                cmd.as_bytes(),
                self.timeout,
                "bridge_2b_auth",
            )
            .await?;
            let resp = read_line_timeout(&mut reader, self.timeout, "bridge_2b_auth").await?;
            if resp != "OK" {
                return Err(AdapterError::AuthenticationRequired(format!(
                    "bridge_2b AUTH rejected: {resp}"
                )));
            }
        }
        Ok(reader)
    }

    /// Probes HelperBridge availability (`PING\n` -> `PONG\n`).
    pub async fn ping(&self) -> AdapterResult<bool> {
        let mut reader = self.connect_and_auth().await?;
        write_all_timeout(reader.get_mut(), b"PING\n", self.timeout, "bridge_2b_ping").await?;
        let resp = read_line_timeout(&mut reader, self.timeout, "bridge_2b_ping").await?;
        if resp == "PONG" {
            Ok(true)
        } else if resp.contains("auth_required") || resp.contains("unauthorized") {
            Err(AdapterError::AuthenticationRequired(format!(
                "bridge_2b PING rejected: {resp}"
            )))
        } else {
            Ok(false)
        }
    }

    /// Commits arbitrary UTF-8 / Emoji text through the HelperBridge IME engine.
    pub async fn commit_utf8(&self, text: &str, preserve_clipboard: bool) -> AdapterResult<()> {
        if text.len() > BRIDGE_2B_MAX_TEXT_BYTES {
            return Err(AdapterError::InvalidArgument(format!(
                "UTF-8 text exceeds {BRIDGE_2B_MAX_TEXT_BYTES} byte limit (got {})",
                text.len()
            )));
        }
        let mut reader = self.connect_and_auth().await?;
        let flag = if preserve_clipboard { 1u8 } else { 0u8 };
        let hdr = format!("COMMIT_UTF8 {flag} {}\n", text.len());
        write_all_timeout(
            reader.get_mut(),
            hdr.as_bytes(),
            self.timeout,
            "bridge_2b_commit_hdr",
        )
        .await?;
        if !text.is_empty() {
            write_all_timeout(
                reader.get_mut(),
                text.as_bytes(),
                self.timeout,
                "bridge_2b_commit_body",
            )
            .await?;
        }
        let resp = read_line_timeout(&mut reader, self.timeout, "bridge_2b_commit_resp").await?;
        if resp == "OK" {
            Ok(())
        } else {
            Err(AdapterError::Protocol(format!(
                "bridge_2b COMMIT_UTF8 failed: {resp}"
            )))
        }
    }

    /// Reads the device clipboard via HelperBridge (`CLIP_GET\n` -> `OK <len>\n<utf8>`).
    pub async fn clipboard_get(&self) -> AdapterResult<String> {
        let mut reader = self.connect_and_auth().await?;
        write_all_timeout(
            reader.get_mut(),
            b"CLIP_GET\n",
            self.timeout,
            "bridge_2b_clip_get",
        )
        .await?;
        let hdr = read_line_timeout(&mut reader, self.timeout, "bridge_2b_clip_get_hdr").await?;
        let len_str = hdr.strip_prefix("OK ").ok_or_else(|| {
            AdapterError::Protocol(format!("bridge_2b CLIP_GET unexpected response: {hdr}"))
        })?;
        let nbytes: usize = len_str.parse().map_err(|_| {
            AdapterError::Protocol(format!("bridge_2b CLIP_GET invalid byte length: {len_str}"))
        })?;
        if nbytes > BRIDGE_2B_MAX_TEXT_BYTES {
            return Err(AdapterError::Protocol(format!(
                "bridge_2b CLIP_GET length {nbytes} exceeds max {BRIDGE_2B_MAX_TEXT_BYTES}"
            )));
        }
        let mut buf = vec![0u8; nbytes];
        if nbytes > 0 {
            tokio::time::timeout(self.timeout, reader.read_exact(&mut buf))
                .await
                .map_err(|_| AdapterError::Timeout {
                    operation: "bridge_2b_clip_get_body".to_owned(),
                    timeout_ms: self.timeout.as_millis() as u64,
                })?
                .map_err(|e| AdapterError::Transport(format!("bridge_2b read body failed: {e}")))?;
        }
        String::from_utf8(buf)
            .map_err(|e| AdapterError::Protocol(format!("bridge_2b clipboard invalid UTF-8: {e}")))
    }

    /// Writes UTF-8 text to the device clipboard (`CLIP_SET <len>\n<utf8>` -> `OK\n`).
    pub async fn clipboard_set(&self, text: &str) -> AdapterResult<()> {
        if text.len() > BRIDGE_2B_MAX_TEXT_BYTES {
            return Err(AdapterError::InvalidArgument(format!(
                "clipboard text exceeds {BRIDGE_2B_MAX_TEXT_BYTES} byte limit (got {})",
                text.len()
            )));
        }
        let mut reader = self.connect_and_auth().await?;
        let hdr = format!("CLIP_SET {}\n", text.len());
        write_all_timeout(
            reader.get_mut(),
            hdr.as_bytes(),
            self.timeout,
            "bridge_2b_clip_set_hdr",
        )
        .await?;
        if !text.is_empty() {
            write_all_timeout(
                reader.get_mut(),
                text.as_bytes(),
                self.timeout,
                "bridge_2b_clip_set_body",
            )
            .await?;
        }
        let resp = read_line_timeout(&mut reader, self.timeout, "bridge_2b_clip_set_resp").await?;
        if resp == "OK" {
            Ok(())
        } else {
            Err(AdapterError::Protocol(format!(
                "bridge_2b CLIP_SET failed: {resp}"
            )))
        }
    }

    /// Queries the current IME watchdog status from HelperBridge.
    pub async fn status(&self) -> AdapterResult<HelperBridgeStatus> {
        let mut reader = self.connect_and_auth().await?;
        write_all_timeout(
            reader.get_mut(),
            b"STATUS\n",
            self.timeout,
            "bridge_2b_status",
        )
        .await?;
        let line = read_line_timeout(&mut reader, self.timeout, "bridge_2b_status").await?;
        let rest = line
            .strip_prefix("OK ")
            .ok_or_else(|| AdapterError::Protocol(format!("bridge_2b STATUS failed: {line}")))?;
        let mut active_ime = String::new();
        let mut original_ime = String::new();
        let mut helper_active = false;
        for part in rest.split_whitespace() {
            if let Some(v) = part.strip_prefix("active=") {
                active_ime = v.to_owned();
            } else if let Some(v) = part.strip_prefix("orig=") {
                original_ime = v.to_owned();
            } else if let Some(v) = part.strip_prefix("helper_active=") {
                helper_active = v == "1";
            }
        }
        if active_ime.is_empty() || original_ime.is_empty() {
            return Err(AdapterError::Protocol(format!(
                "bridge_2b STATUS missing required fields: {line}"
            )));
        }
        Ok(HelperBridgeStatus {
            active_ime,
            original_ime,
            helper_active,
        })
    }

    /// Requests immediate restoration of the original default IME.
    pub async fn restore_ime(&self) -> AdapterResult<()> {
        let mut reader = self.connect_and_auth().await?;
        write_all_timeout(
            reader.get_mut(),
            b"RESTORE_IME\n",
            self.timeout,
            "bridge_2b_restore_ime",
        )
        .await?;
        let resp = read_line_timeout(&mut reader, self.timeout, "bridge_2b_restore_ime").await?;
        if resp == "OK" {
            Ok(())
        } else {
            Err(AdapterError::Protocol(format!(
                "bridge_2b RESTORE_IME failed: {resp}"
            )))
        }
    }
}

fn validate_auth_token_format(token: &str) -> AdapterResult<()> {
    if token.len() < 16
        || token.len() > 128
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(AdapterError::InvalidArgument(
            "bridge_2b auth token must be 16..=128 URL-safe ASCII characters".to_owned(),
        ));
    }
    Ok(())
}

async fn write_all_timeout(
    stream: &mut UnixStream,
    data: &[u8],
    timeout: Duration,
    op: &str,
) -> AdapterResult<()> {
    tokio::time::timeout(timeout, stream.write_all(data))
        .await
        .map_err(|_| AdapterError::Timeout {
            operation: op.to_owned(),
            timeout_ms: timeout.as_millis() as u64,
        })?
        .map_err(|e| AdapterError::Transport(format!("{op} write failed: {e}")))
}

async fn read_line_timeout(
    reader: &mut BufReader<UnixStream>,
    timeout: Duration,
    op: &str,
) -> AdapterResult<String> {
    let mut line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .map_err(|_| AdapterError::Timeout {
            operation: op.to_owned(),
            timeout_ms: timeout.as_millis() as u64,
        })?
        .map_err(|e| AdapterError::Transport(format!("{op} read failed: {e}")))?;
    if n == 0 {
        return Err(AdapterError::Transport(format!(
            "{op} unexpected EOF from bridge_2b"
        )));
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Observable OS-level IME and clipboard state used by [`HelperBridgeImeGuard`] host tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedSystemImeState {
    pub active_ime: String,
    pub clipboard: String,
    pub committed_texts: Vec<String>,
    pub switch_history: Vec<String>,
}

impl SimulatedSystemImeState {
    /// Creates a simulated device state with an initial default IME and user clipboard content.
    #[must_use]
    pub fn new(default_ime: impl Into<String>, initial_clipboard: impl Into<String>) -> Self {
        let ime = default_ime.into();
        Self {
            active_ime: ime.clone(),
            clipboard: initial_clipboard.into(),
            committed_texts: Vec::new(),
            switch_history: vec![ime],
        }
    }

    fn switch_ime(&mut self, next_ime: &str) {
        if self.active_ime != next_ime {
            self.active_ime = next_ime.to_owned();
            self.switch_history.push(next_ime.to_owned());
        }
    }
}

/// Reason recorded when [`HelperBridgeImeGuard`] restores the original default IME.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImeRestoreReason {
    GracefulDisconnect,
    AgentLivenessLost,
    BridgeCrashRecovery,
    RebootRecovery,
}

/// Outcome returned when [`HelperBridgeImeGuard`] completes an IME restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImeRestoreOutcome {
    pub restored_ime: String,
    pub reason: ImeRestoreReason,
    pub elapsed_ms: u64,
    pub clipboard_preserved: bool,
}

/// Host-testable inverted self-healing IME watchdog state machine for the Tier 2B HelperBridge.
///
/// Mirrors the exact logic embedded inside `HelperBridgeAbility.ets` and
/// `device-agent/src/bridge_2b_client.c`:
/// 1. Atomically persists `ORIG=<default_ime>` and `HELPER_ACTIVE=1` (`0600` temp + fsync + rename)
///    before activating the helper IME.
/// 2. Probes the local `device-agent` liveness Unix socket every `probe_interval` (`<= 50 ms`).
/// 3. Immediately restores `original_ime` within `<= 300 ms` on normal disconnect, helper bridge
///    crash recovery, `device-agent` `SIGKILL`, or simulated reboot, while never touching the
///    user's clipboard during UTF-8 commits or restoration.
#[derive(Debug)]
pub struct HelperBridgeImeGuard {
    state_file: PathBuf,
    agent_liveness_sock: PathBuf,
    original_ime: String,
    helper_ime: String,
    probe_interval: Duration,
    restore_deadline: Duration,
    system: Arc<Mutex<SimulatedSystemImeState>>,
    helper_active: bool,
    last_alive: Option<Instant>,
    last_restore: Option<ImeRestoreOutcome>,
}

impl HelperBridgeImeGuard {
    /// Creates a new watchdog guard bound to `state_file`, `agent_liveness_sock`, and system state.
    pub fn new(
        state_file: impl Into<PathBuf>,
        agent_liveness_sock: impl Into<PathBuf>,
        original_ime: impl Into<String>,
        helper_ime: impl Into<String>,
        system: Arc<Mutex<SimulatedSystemImeState>>,
    ) -> AdapterResult<Self> {
        let orig = original_ime.into();
        let helper = helper_ime.into();
        if orig.trim().is_empty() || helper.trim().is_empty() || orig == helper {
            return Err(AdapterError::InvalidArgument(
                "original_ime and helper_ime must be distinct non-empty identifiers".to_owned(),
            ));
        }
        Ok(Self {
            state_file: state_file.into(),
            agent_liveness_sock: agent_liveness_sock.into(),
            original_ime: orig,
            helper_ime: helper,
            probe_interval: Duration::from_millis(BRIDGE_2B_PROBE_INTERVAL_MS),
            restore_deadline: Duration::from_millis(BRIDGE_2B_RESTORE_DEADLINE_MS),
            system,
            helper_active: false,
            last_alive: None,
            last_restore: None,
        })
    }

    /// Returns whether the helper IME is currently active.
    #[must_use]
    pub fn is_helper_active(&self) -> bool {
        self.helper_active
    }

    /// Returns the last completed restoration outcome, if any.
    #[must_use]
    pub fn last_restore(&self) -> Option<&ImeRestoreOutcome> {
        self.last_restore.as_ref()
    }

    /// Returns the persisted original default IME identifier.
    #[must_use]
    pub fn original_ime(&self) -> &str {
        &self.original_ime
    }

    /// Checks whether the local `device-agent` liveness socket accepts a connection within 40 ms.
    pub async fn probe_agent_alive(&self) -> bool {
        let probe_timeout = Duration::from_millis(40);
        match tokio::time::timeout(
            probe_timeout,
            UnixStream::connect(&self.agent_liveness_sock),
        )
        .await
        {
            Ok(Ok(_stream)) => true,
            Ok(Err(_)) | Err(_) => false,
        }
    }

    /// Activates the helper IME after verifying the agent liveness socket is alive and durably
    /// persisting `ORIG=<original_ime>` to `state_file` (fail-closed if agent is absent).
    pub async fn activate_helper(&mut self) -> AdapterResult<()> {
        if !self.probe_agent_alive().await {
            return Err(AdapterError::Transport(
                "refusing to activate helper IME while agent liveness socket is unreachable"
                    .to_owned(),
            ));
        }
        self.helper_active = true;
        self.last_alive = Some(Instant::now());
        self.persist_state()?;

        let mut sys = self
            .system
            .lock()
            .map_err(|_| AdapterError::Internal("simulated IME lock poisoned".to_owned()))?;
        sys.switch_ime(&self.helper_ime);
        Ok(())
    }

    /// Commits UTF-8 / Emoji text directly through the IME engine without touching the clipboard
    /// when `preserve_clipboard` is `true`.
    pub async fn commit_utf8(&mut self, text: &str, preserve_clipboard: bool) -> AdapterResult<()> {
        if text.len() > BRIDGE_2B_MAX_TEXT_BYTES {
            return Err(AdapterError::InvalidArgument(format!(
                "UTF-8 text exceeds {BRIDGE_2B_MAX_TEXT_BYTES} bytes"
            )));
        }
        if !self.helper_active {
            return Err(AdapterError::PolicyBlocked {
                rule: "helper_ime_inactive".to_owned(),
                reason: "helper IME must be active before committing UTF-8 text".to_owned(),
            });
        }
        if !self.probe_agent_alive().await {
            let _ = self.restore_now(ImeRestoreReason::AgentLivenessLost, Instant::now())?;
            return Err(AdapterError::Transport(
                "agent liveness lost during commit; original IME restored".to_owned(),
            ));
        }
        self.last_alive = Some(Instant::now());
        let mut sys = self
            .system
            .lock()
            .map_err(|_| AdapterError::Internal("simulated IME lock poisoned".to_owned()))?;
        let clip_before = sys.clipboard.clone();
        sys.committed_texts.push(text.to_owned());
        if preserve_clipboard {
            debug_assert_eq!(sys.clipboard, clip_before);
        }
        Ok(())
    }

    /// Performs a graceful disconnect, restoring the original default IME immediately (`<= 300 ms`).
    pub fn disconnect_gracefully(&mut self) -> AdapterResult<ImeRestoreOutcome> {
        let started = Instant::now();
        self.restore_now(ImeRestoreReason::GracefulDisconnect, started)
    }

    /// Executes one watchdog liveness probe tick; restores original IME if agent is unreachable.
    pub async fn tick(&mut self) -> AdapterResult<Option<ImeRestoreOutcome>> {
        if !self.helper_active {
            return Ok(None);
        }
        if self.probe_agent_alive().await {
            self.last_alive = Some(Instant::now());
            return Ok(None);
        }
        let ref_start = self.last_alive.unwrap_or_else(Instant::now);
        let outcome = self.restore_now(ImeRestoreReason::AgentLivenessLost, ref_start)?;
        Ok(Some(outcome))
    }

    /// Runs the inverted watchdog polling loop until the original IME is restored or `max_wait`
    /// elapses.
    pub async fn wait_for_autonomous_restore(
        &mut self,
        max_wait: Duration,
    ) -> AdapterResult<ImeRestoreOutcome> {
        let start = Instant::now();
        loop {
            if let Some(outcome) = self.tick().await? {
                return Ok(outcome);
            }
            if start.elapsed() >= max_wait {
                return Err(AdapterError::Timeout {
                    operation: "helper_bridge_ime_restore".to_owned(),
                    timeout_ms: max_wait.as_millis() as u64,
                });
            }
            tokio::time::sleep(self.probe_interval).await;
        }
    }

    /// Reconstructs a fresh guard from `state_file` (simulating either a HelperBridge crash
    /// restart or a full device reboot) and autonomously restores the original IME if the helper
    /// was left active without a live `device-agent`.
    pub async fn recover_from_persisted_state(
        state_file: impl Into<PathBuf>,
        agent_liveness_sock: impl Into<PathBuf>,
        helper_ime: impl Into<String>,
        system: Arc<Mutex<SimulatedSystemImeState>>,
        reason: ImeRestoreReason,
    ) -> AdapterResult<(Self, Option<ImeRestoreOutcome>)> {
        let started = Instant::now();
        let state_path = state_file.into();
        let sock_path = agent_liveness_sock.into();
        let helper = helper_ime.into();

        let content = fs::read_to_string(&state_path).map_err(|e| {
            AdapterError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "failed to read persisted IME state '{}': {e}",
                    state_path.display()
                ),
            ))
        })?;

        let mut persisted_orig = String::new();
        let mut was_active = false;
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("ORIG=") {
                persisted_orig = v.trim().to_owned();
            } else if line.trim() == "HELPER_ACTIVE=1" {
                was_active = true;
            }
        }
        if persisted_orig.is_empty() {
            return Err(AdapterError::Protocol(
                "persisted IME state file missing ORIG= entry".to_owned(),
            ));
        }

        let mut guard = Self::new(state_path, sock_path, persisted_orig, helper, system)?;
        guard.helper_active = was_active;

        if was_active && !guard.probe_agent_alive().await {
            let outcome = guard.restore_now(reason, started)?;
            return Ok((guard, Some(outcome)));
        }
        Ok((guard, None))
    }

    fn restore_now(
        &mut self,
        reason: ImeRestoreReason,
        started: Instant,
    ) -> AdapterResult<ImeRestoreOutcome> {
        let clip_before = {
            let sys = self
                .system
                .lock()
                .map_err(|_| AdapterError::Internal("simulated IME lock poisoned".to_owned()))?;
            sys.clipboard.clone()
        };

        {
            let mut sys = self
                .system
                .lock()
                .map_err(|_| AdapterError::Internal("simulated IME lock poisoned".to_owned()))?;
            sys.switch_ime(&self.original_ime);
        }

        self.helper_active = false;
        self.persist_state()?;

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let clip_after = {
            let sys = self
                .system
                .lock()
                .map_err(|_| AdapterError::Internal("simulated IME lock poisoned".to_owned()))?;
            sys.clipboard.clone()
        };

        let outcome = ImeRestoreOutcome {
            restored_ime: self.original_ime.clone(),
            reason,
            elapsed_ms,
            clipboard_preserved: clip_before == clip_after,
        };
        if elapsed_ms > self.restore_deadline.as_millis() as u64 {
            tracing::warn!(
                elapsed_ms,
                deadline_ms = self.restore_deadline.as_millis() as u64,
                "HelperBridge IME restore exceeded target deadline"
            );
        }
        self.last_restore = Some(outcome.clone());
        Ok(outcome)
    }

    fn persist_state(&self) -> AdapterResult<()> {
        if let Some(parent) = self.state_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        let file_name = self
            .state_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ime_guard.state");
        let tmp_path = self
            .state_file
            .with_file_name(format!(".{file_name}.tmp.{pid}"));

        let payload = format!(
            "ORIG={}\nHELPER_ACTIVE={}\n",
            self.original_ime,
            if self.helper_active { 1 } else { 0 }
        );

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &self.state_file)?;
        Ok(())
    }
}

/// Generic portable HarmonyOS / OpenHarmony device adapter (Tier 2A / optional Tier 2B).
#[derive(Debug)]
pub struct GenericOhosAdapter {
    capture: Arc<Portable2aCaptureStrategy>,
    bridge_client: Option<HelperBridgeClient>,
}

impl Default for GenericOhosAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl GenericOhosAdapter {
    /// Creates a pure zero-install Tier 2A generic adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            capture: Arc::new(Portable2aCaptureStrategy::new()),
            bridge_client: None,
        }
    }

    /// Creates a generic adapter configured to use an optional Tier 2B HelperBridge socket.
    #[must_use]
    pub fn with_helper_bridge(client: HelperBridgeClient) -> Self {
        Self {
            capture: Arc::new(Portable2aCaptureStrategy::new()),
            bridge_client: Some(client),
        }
    }

    /// Returns the configured Tier 2B HelperBridge client, if enabled.
    #[must_use]
    pub fn helper_bridge(&self) -> Option<&HelperBridgeClient> {
        self.bridge_client.as_ref()
    }

    /// Returns direct access to the portable 2A capture strategy.
    #[must_use]
    pub fn portable_capture(&self) -> Arc<Portable2aCaptureStrategy> {
        Arc::clone(&self.capture)
    }
}

#[async_trait]
impl DeviceAdapter for GenericOhosAdapter {
    fn name(&self) -> &'static str {
        "generic-ohos"
    }

    fn supports_device(&self, identity: &DeviceIdentity) -> Option<AdapterProbeMatch> {
        let tier_hint = if self.bridge_client.is_some() {
            DeviceTier::TierPortable2b
        } else {
            DeviceTier::TierPortable2a
        };
        let reason = if let Some(ref prod) = identity.product {
            format!("generic portable fallback for product '{prod}'")
        } else {
            "generic portable HarmonyOS fallback".to_owned()
        };
        Some(AdapterProbeMatch {
            adapter_name: self.name().to_owned(),
            priority: 10,
            tier_hint,
            matched_reason: reason,
        })
    }

    fn default_capabilities(&self) -> CapabilityManifest {
        let has_2b = self.bridge_client.is_some();
        let tier = if has_2b {
            DeviceTier::TierPortable2b
        } else {
            DeviceTier::TierPortable2a
        };
        CapabilityManifest {
            tier: tier.into(),
            display_primary: true,
            display_secondary: false,
            max_fps: PORTABLE_2A_BURST_FPS,
            primary_width: 0,
            primary_height: 0,
            secondary_width: 0,
            secondary_height: 0,
            audio_loopback: false,
            input_uinput: true,
            utf8_ime: has_2b,
            clipboard_bidi: has_2b,
            atomic_privacy_blank: false,
            kmsg_pstore: false,
            avc_mode: AvcMode::Unspecified.into(),
            details: vec![
                CapabilityItem {
                    name: "portable_2a_tools".to_owned(),
                    available: true,
                    reason: "uitest, uinput, snapshot_display, and wukong zero-install path"
                        .to_owned(),
                },
                CapabilityItem {
                    name: "atomic_privacy_blank".to_owned(),
                    available: false,
                    reason:
                        "portable snapshot capture cannot guarantee compositor-atomic privacy blanking; silent 60s ring recording disabled by default"
                            .to_owned(),
                },
                CapabilityItem {
                    name: "helper_bridge_2b".to_owned(),
                    available: has_2b,
                    reason: if has_2b {
                        "optional HelperBridge configured with <= 300 ms inverted IME watchdog"
                            .to_owned()
                    } else {
                        "not configured; install optional HelperBridge HAP for UTF-8 IME & clipboard"
                            .to_owned()
                    },
                },
            ],
        }
    }

    fn capture_strategy(&self) -> Option<Arc<dyn CaptureStrategy>> {
        Some(Arc::clone(&self.capture) as Arc<dyn CaptureStrategy>)
    }

    async fn probe_substate(&self, identity: &DeviceIdentity) -> AdapterResult<DeviceSubstate> {
        if identity.serial.trim().is_empty() {
            return Ok(DeviceSubstate::SubstateOffline);
        }
        if let Some(ref desc) = identity.usb_interface_desc {
            let lowered = desc.to_ascii_lowercase();
            if lowered.contains("unauthorized") {
                return Ok(DeviceSubstate::SubstateHmosUnauthorized);
            }
            if lowered.contains("fastbootd") {
                return Ok(DeviceSubstate::SubstateFastbootd);
            }
            if lowered.contains("fastboot") {
                return Ok(DeviceSubstate::SubstateFastbootBootloader);
            }
            if lowered.contains("recovery") {
                return Ok(DeviceSubstate::SubstateRecovery);
            }
        }
        Ok(DeviceSubstate::SubstateHmosOnline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;
    use tokio::net::UnixListener;

    /// Lightweight local Unix socket server speaking the exact Tier 2B HelperBridge protocol.
    struct MockBridge2bServer {
        sock_path: PathBuf,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
        join: Option<tokio::task::JoinHandle<()>>,
    }

    impl MockBridge2bServer {
        async fn start(
            sock_path: PathBuf,
            required_token: Option<String>,
            system: Arc<Mutex<SimulatedSystemImeState>>,
            original_ime: String,
            helper_ime: String,
        ) -> Self {
            let listener = UnixListener::bind(&sock_path).unwrap();
            let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
            let join = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let tok = required_token.clone();
                            let sys = Arc::clone(&system);
                            let orig = original_ime.clone();
                            let help = helper_ime.clone();
                            tokio::spawn(async move {
                                handle_mock_2b_conn(stream, tok, sys, orig, help).await;
                            });
                        }
                    }
                }
            });
            Self {
                sock_path,
                shutdown_tx: Some(tx),
                join: Some(join),
            }
        }

        async fn stop(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(join) = self.join.take() {
                let _ = join.await;
            }
            let _ = fs::remove_file(&self.sock_path);
        }
    }

    async fn handle_mock_2b_conn(
        stream: UnixStream,
        required_token: Option<String>,
        system: Arc<Mutex<SimulatedSystemImeState>>,
        original_ime: String,
        helper_ime: String,
    ) {
        let mut reader = BufReader::new(stream);
        let mut authed = required_token.is_none();

        loop {
            let mut line = String::new();
            let Ok(n) = reader.read_line(&mut line).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);

            if let Some(cand) = trimmed.strip_prefix("AUTH ") {
                if required_token.as_deref() == Some(cand) {
                    authed = true;
                    let _ = reader.get_mut().write_all(b"OK\n").await;
                } else {
                    let _ = reader.get_mut().write_all(b"ERR unauthorized\n").await;
                    return;
                }
                continue;
            }

            if !authed {
                let _ = reader.get_mut().write_all(b"ERR auth_required\n").await;
                return;
            }

            if trimmed == "PING" {
                let _ = reader.get_mut().write_all(b"PONG\n").await;
                return;
            } else if let Some(rest) = trimmed.strip_prefix("COMMIT_UTF8 ") {
                let mut parts = rest.split_whitespace();
                let preserve = parts.next().unwrap_or("1") == "1";
                let len: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let mut buf = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut buf).await.is_err() {
                    let _ = reader.get_mut().write_all(b"ERR truncated\n").await;
                    return;
                }
                let Ok(text) = String::from_utf8(buf) else {
                    let _ = reader.get_mut().write_all(b"ERR invalid_utf8\n").await;
                    return;
                };
                {
                    let mut g = system.lock().unwrap();
                    g.committed_texts.push(text.clone());
                    if !preserve {
                        g.clipboard = text;
                    }
                }
                let _ = reader.get_mut().write_all(b"OK\n").await;
                return;
            } else if trimmed == "CLIP_GET" {
                let clip = { system.lock().unwrap().clipboard.clone() };
                let hdr = format!("OK {}\n", clip.len());
                let _ = reader.get_mut().write_all(hdr.as_bytes()).await;
                if !clip.is_empty() {
                    let _ = reader.get_mut().write_all(clip.as_bytes()).await;
                }
                return;
            } else if let Some(len_str) = trimmed.strip_prefix("CLIP_SET ") {
                let len: usize = len_str.parse().unwrap_or(0);
                let mut buf = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut buf).await.is_err() {
                    let _ = reader.get_mut().write_all(b"ERR truncated\n").await;
                    return;
                }
                let Ok(text) = String::from_utf8(buf) else {
                    let _ = reader.get_mut().write_all(b"ERR invalid_utf8\n").await;
                    return;
                };
                {
                    system.lock().unwrap().clipboard = text;
                }
                let _ = reader.get_mut().write_all(b"OK\n").await;
                return;
            } else if trimmed == "STATUS" {
                let active = { system.lock().unwrap().active_ime.clone() };
                let helper_act = if active == helper_ime { 1 } else { 0 };
                let resp =
                    format!("OK active={active} orig={original_ime} helper_active={helper_act}\n");
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                return;
            } else if trimmed == "RESTORE_IME" {
                {
                    system.lock().unwrap().switch_ime(&original_ime);
                }
                let _ = reader.get_mut().write_all(b"OK\n").await;
                return;
            } else {
                let _ = reader.get_mut().write_all(b"ERR unknown_cmd\n").await;
                return;
            }
        }
    }

    #[test]
    fn portable_2a_command_builders_and_validation() {
        let layout =
            Portable2aCommandBuilder::uitest_dump_layout("/data/local/tmp/ui.json").unwrap();
        assert_eq!(
            layout,
            vec![
                "/system/bin/uitest",
                "dumpLayout",
                "-p",
                "/data/local/tmp/ui.json"
            ]
        );

        let click = Portable2aCommandBuilder::uitest_click(540, 1200).unwrap();
        assert_eq!(
            click,
            vec!["/system/bin/uitest", "uiInput", "click", "540", "1200"]
        );

        let swipe =
            Portable2aCommandBuilder::uitest_swipe(100, 1000, 100, 200, Some(1200)).unwrap();
        assert_eq!(
            swipe,
            vec![
                "/system/bin/uitest",
                "uiInput",
                "swipe",
                "100",
                "1000",
                "100",
                "200",
                "1200"
            ]
        );

        let ascii = Portable2aCommandBuilder::uitest_input_ascii(300, 600, "hello_123").unwrap();
        assert_eq!(
            ascii,
            vec![
                "/system/bin/uitest",
                "uiInput",
                "inputText",
                "300",
                "600",
                "hello_123"
            ]
        );
        // Non-ASCII MUST be rejected on Tier 2A and direct callers to Tier 2B.
        assert!(matches!(
            Portable2aCommandBuilder::uitest_input_ascii(300, 600, "你好世界"),
            Err(AdapterError::UnsupportedCapability { .. })
        ));

        let td = InputEvent::touch_down(DisplayId::Primary, 0, 240, 800, 50);
        assert_eq!(
            Portable2aCommandBuilder::uinput_from_event(&td).unwrap(),
            vec!["/system/bin/uinput", "-T", "-d", "240", "800"]
        );
        let key = InputEvent::key_down(DisplayId::Primary, 2, 0, 0);
        assert_eq!(
            Portable2aCommandBuilder::uinput_from_event(&key).unwrap(),
            vec!["/system/bin/uinput", "-K", "-d", "2", "-u", "2"]
        );
        let tm = InputEvent::touch_move(DisplayId::Primary, 0, 300, 600, 500);
        assert_eq!(
            Portable2aCommandBuilder::uinput_from_event(&tm).unwrap(),
            vec![
                "/system/bin/uinput",
                "-T",
                "-m",
                "300",
                "600",
                "300",
                "600",
                "10"
            ]
        );
        let scroll = InputEvent::scroll(DisplayId::Primary, 100, 200, 0, -3, 0);
        assert_eq!(
            Portable2aCommandBuilder::uinput_from_event(&scroll).unwrap(),
            vec![
                "/system/bin/uinput",
                "-T",
                "-m",
                "100",
                "200",
                "100",
                "480",
                "180"
            ]
        );
        assert_eq!(
            Portable2aCommandBuilder::uinput_touch_click(400, 800).unwrap(),
            vec!["/system/bin/uinput", "-T", "-c", "400", "800"]
        );
        assert_eq!(
            Portable2aCommandBuilder::uinput_touch_swipe(900, 1600, 200, 1600, 220).unwrap(),
            vec![
                "/system/bin/uinput",
                "-T",
                "-m",
                "900",
                "1600",
                "200",
                "1600",
                "220"
            ]
        );
        assert_eq!(
            Portable2aCommandBuilder::uinput_touch_long_press(500, 900, 650).unwrap(),
            vec![
                "/system/bin/uinput",
                "-T",
                "-d",
                "500",
                "900",
                "-i",
                "650",
                "-u",
                "500",
                "900"
            ]
        );
        assert_eq!(
            Portable2aCommandBuilder::uinput_key_tap(18).unwrap(),
            vec!["/system/bin/uinput", "-K", "-d", "18", "-u", "18"]
        );

        let snap = Portable2aCommandBuilder::snapshot_display(
            "/data/local/tmp/frame.jpeg",
            Some(DisplayId::Primary),
        )
        .unwrap();
        assert_eq!(
            snap,
            vec![
                "/system/bin/snapshot_display",
                "-f",
                "/data/local/tmp/frame.jpeg",
                "-i",
                "0"
            ]
        );

        let wk = Portable2aCommandBuilder::wukong_exec(500, 200, Some(42), Some("com.example.app"))
            .unwrap();
        assert_eq!(
            wk,
            vec![
                "/system/bin/wukong",
                "exec",
                "-c",
                "500",
                "-i",
                "200",
                "-s",
                "42",
                "-b",
                "com.example.app"
            ]
        );

        // Path traversal / shell injection must be rejected.
        assert!(Portable2aCommandBuilder::uitest_dump_layout("/data/../etc/passwd").is_err());
        assert!(Portable2aCommandBuilder::snapshot_display("/data/local/tmp/a;rm", None).is_err());
        assert!(Portable2aCommandBuilder::wukong_exec(0, 200, None, None).is_err());
    }

    #[tokio::test]
    async fn adapter_honest_capabilities_and_capture_dedup() {
        let adapter = GenericOhosAdapter::new();
        assert_eq!(adapter.name(), "generic-ohos");
        let caps = adapter.default_capabilities();
        assert_eq!(caps.tier, DeviceTier::TierPortable2a as i32);
        assert!(caps.display_primary);
        assert!(!caps.display_secondary);
        assert!(!caps.atomic_privacy_blank);
        assert!(!caps.utf8_ime);
        assert!(!caps.clipboard_bidi);

        // Default flash policy MUST remain fail-closed.
        let plan = uniodeck_adapters::FlashPlan {
            serial: "SIM-GENERIC-01".to_owned(),
            commands: Vec::new(),
        };
        let flash_res = adapter.validate_flash_plan(&plan).unwrap();
        assert!(!flash_res.allowed);

        // CaptureStrategy: primary works + deduplicates, secondary rejected.
        let cap = adapter.portable_capture();
        assert!(!cap.capabilities().atomic_privacy_blank);
        assert!(
            cap.start(CaptureConfig {
                display_id: DisplayId::Secondary,
                target_fps: 10,
                max_bitrate_kbps: 2000,
                preferred_codec: VideoCodec::Mjpeg,
                burst_on_input: true,
            })
            .await
            .is_err()
        );

        cap.start(CaptureConfig {
            display_id: DisplayId::Primary,
            target_fps: 10,
            max_bitrate_kbps: 2000,
            preferred_codec: VideoCodec::Mjpeg,
            burst_on_input: true,
        })
        .await
        .unwrap();

        let f1 = cap
            .submit_snapshot(vec![0xff, 0xd8, 0x01, 0xff, 0xd9], 1080, 2340, 1_000_000)
            .unwrap();
        assert!(f1.is_some());
        // Duplicate frame deduplicated.
        let f2 = cap
            .submit_snapshot(vec![0xff, 0xd8, 0x01, 0xff, 0xd9], 1080, 2340, 2_000_000)
            .unwrap();
        assert!(f2.is_none());
        // Requesting keyframe forces emission even for identical payload.
        cap.request_keyframe(DisplayId::Primary).await.unwrap();
        let f3 = cap
            .submit_snapshot(vec![0xff, 0xd8, 0x01, 0xff, 0xd9], 1080, 2340, 3_000_000)
            .unwrap();
        assert!(f3.is_some());
        // Input burst reduces capture interval from 1s -> 100ms.
        assert_eq!(cap.target_interval_us(3_000_000).unwrap(), 1_000_000);
        cap.notify_interaction(3_100_000).unwrap();
        assert_eq!(cap.target_interval_us(3_200_000).unwrap(), 100_000);

        // Privacy blank emits zero-byte frame.
        cap.set_privacy_blanked(true).unwrap();
        let blank = cap.capture_single(DisplayId::Primary).await.unwrap();
        assert!(blank.privacy_blanked);
        assert!(blank.data.is_empty());

        let stats = cap.stats().unwrap();
        assert_eq!(stats.frames_emitted, 2);
        assert_eq!(stats.frames_deduped, 1);
    }

    #[tokio::test]
    async fn helper_bridge_2b_client_utf8_clipboard_and_auth() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("helper_bridge.sock");
        let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
            "com.ohos.ime.default",
            "user_secret_clipboard_kept_intact",
        )));
        let token = "test_token_0123456789abcdef";

        let srv = MockBridge2bServer::start(
            sock.clone(),
            Some(token.to_owned()),
            Arc::clone(&sys),
            "com.ohos.ime.default".to_owned(),
            "org.uniodeck.helper.ime".to_owned(),
        )
        .await;

        // Unauthenticated client MUST be rejected.
        let unauth = HelperBridgeClient::new(&sock, Duration::from_millis(250));
        assert!(unauth.ping().await.is_err());

        // Wrong token MUST be rejected.
        let wrong = HelperBridgeClient::new(&sock, Duration::from_millis(250))
            .with_auth_token("test_wrong_token_999999999");
        assert!(matches!(
            wrong.ping().await,
            Err(AdapterError::AuthenticationRequired(_))
        ));

        // Valid token succeeds across PING, UTF-8 + Emoji commit, non-destructive clipboard, STATUS.
        let client =
            HelperBridgeClient::new(&sock, Duration::from_millis(250)).with_auth_token(token);
        assert!(client.ping().await.unwrap());

        let sample_utf8 = "你好，鸿蒙 UnioDeck 🚀 2026!";
        client.commit_utf8(sample_utf8, true).await.unwrap();
        assert_eq!(
            client.clipboard_get().await.unwrap(),
            "user_secret_clipboard_kept_intact"
        );
        assert_eq!(sys.lock().unwrap().committed_texts, vec![sample_utf8]);

        // Explicit CLIP_SET / CLIP_GET roundtrip.
        client.clipboard_set("剪贴板同步测试 ✅").await.unwrap();
        assert_eq!(client.clipboard_get().await.unwrap(), "剪贴板同步测试 ✅");

        let st = client.status().await.unwrap();
        assert_eq!(st.original_ime, "com.ohos.ime.default");

        srv.stop().await;
    }

    #[tokio::test]
    async fn ime_guard_restores_within_300ms_across_all_four_failure_scenarios() {
        let orig_ime = "com.ohos.ime.stock";
        let helper_ime = "org.uniodeck.helper.ime";
        let initial_clip = "keep-this-clipboard-100%-intact-中文";

        // -----------------------------------------------------------------
        // Scenario 1: Normal graceful disconnect
        // -----------------------------------------------------------------
        {
            let dir = TempDir::new().unwrap();
            let state_file = dir.path().join("ime_guard.state");
            let liveness_sock = dir.path().join("agent_live.sock");
            let _listener = UnixListener::bind(&liveness_sock).unwrap();
            let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
                orig_ime,
                initial_clip,
            )));

            let mut guard = HelperBridgeImeGuard::new(
                &state_file,
                &liveness_sock,
                orig_ime,
                helper_ime,
                Arc::clone(&sys),
            )
            .unwrap();
            guard.activate_helper().await.unwrap();
            assert_eq!(sys.lock().unwrap().active_ime, helper_ime);
            guard.commit_utf8("测试输入 🌟", true).await.unwrap();

            let outcome = guard.disconnect_gracefully().unwrap();
            assert_eq!(outcome.reason, ImeRestoreReason::GracefulDisconnect);
            assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
            assert!(outcome.clipboard_preserved);
            assert_eq!(sys.lock().unwrap().active_ime, orig_ime);
            assert_eq!(sys.lock().unwrap().clipboard, initial_clip);
        }

        // -----------------------------------------------------------------
        // Scenario 2: HelperBridge crash (in-memory guard dropped, new instance recovers from disk)
        // -----------------------------------------------------------------
        {
            let dir = TempDir::new().unwrap();
            let state_file = dir.path().join("ime_guard.state");
            let liveness_sock = dir.path().join("agent_live.sock");
            let listener = UnixListener::bind(&liveness_sock).unwrap();
            let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
                orig_ime,
                initial_clip,
            )));

            {
                let mut guard = HelperBridgeImeGuard::new(
                    &state_file,
                    &liveness_sock,
                    orig_ime,
                    helper_ime,
                    Arc::clone(&sys),
                )
                .unwrap();
                guard.activate_helper().await.unwrap();
                guard.commit_utf8("崩溃前输入", true).await.unwrap();
                assert_eq!(sys.lock().unwrap().active_ime, helper_ime);
                // Simulate abrupt HelperBridge crash by dropping `guard` without cleanup!
            }
            // Also drop agent listener so restarting HelperBridge sees no live agent.
            drop(listener);
            let _ = fs::remove_file(&liveness_sock);

            let (recovered, outcome_opt) = HelperBridgeImeGuard::recover_from_persisted_state(
                &state_file,
                &liveness_sock,
                helper_ime,
                Arc::clone(&sys),
                ImeRestoreReason::BridgeCrashRecovery,
            )
            .await
            .unwrap();
            let outcome = outcome_opt.expect("crash recovery must restore IME");
            assert_eq!(outcome.reason, ImeRestoreReason::BridgeCrashRecovery);
            assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
            assert!(outcome.clipboard_preserved);
            assert!(!recovered.is_helper_active());
            assert_eq!(sys.lock().unwrap().active_ime, orig_ime);
            assert_eq!(sys.lock().unwrap().clipboard, initial_clip);
        }

        // -----------------------------------------------------------------
        // Scenario 3: Real `device-agent` SIGKILL (OS child process killed with SIGKILL)
        // -----------------------------------------------------------------
        {
            let dir = TempDir::new().unwrap();
            let state_file = dir.path().join("ime_guard.state");
            let liveness_sock = dir.path().join("agent_sigkill.sock");
            let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
                orig_ime,
                initial_clip,
            )));

            // Spawn an isolated dummy process listening on `liveness_sock` so we can deliver
            // a real POSIX SIGKILL without any graceful teardown.
            let py_script = r#"
import socket, sys, time
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p)
s.listen(8)
print("READY", flush=True)
while True:
    try:
        c, _ = s.accept()
        c.close()
    except OSError:
        time.sleep(0.01)
"#;
            let mut child = Command::new("python3")
                .arg("-c")
                .arg(py_script)
                .arg(&liveness_sock)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("python3 must be available for SIGKILL watchdog test");

            // Wait briefly for the child socket to be bound.
            let ready_deadline = Instant::now() + Duration::from_secs(3);
            while !liveness_sock.exists() && Instant::now() < ready_deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(liveness_sock.exists(), "mock agent socket failed to appear");

            let mut guard = HelperBridgeImeGuard::new(
                &state_file,
                &liveness_sock,
                orig_ime,
                helper_ime,
                Arc::clone(&sys),
            )
            .unwrap();
            guard.activate_helper().await.unwrap();
            guard
                .commit_utf8("SIGKILL 前的中文消息", true)
                .await
                .unwrap();
            assert_eq!(sys.lock().unwrap().active_ime, helper_ime);

            // Deliver hard SIGKILL directly to the mock agent PID (zero graceful cleanup).
            let pid = child.id() as libc::pid_t;
            // SAFETY: `pid` is our own live child process spawned above.
            let kill_rc = unsafe { libc::kill(pid, libc::SIGKILL) };
            assert_eq!(kill_rc, 0, "SIGKILL delivery failed");
            let _ = child.wait();

            let detect_start = Instant::now();
            let outcome = guard
                .wait_for_autonomous_restore(Duration::from_millis(1000))
                .await
                .unwrap();
            let wall_ms = detect_start.elapsed().as_millis() as u64;
            assert_eq!(outcome.reason, ImeRestoreReason::AgentLivenessLost);
            assert!(
                wall_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS,
                "SIGKILL restore took {wall_ms} ms (> {BRIDGE_2B_RESTORE_DEADLINE_MS} ms)"
            );
            assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
            assert!(outcome.clipboard_preserved);
            assert_eq!(sys.lock().unwrap().active_ime, orig_ime);
            assert_eq!(sys.lock().unwrap().clipboard, initial_clip);
        }

        // -----------------------------------------------------------------
        // Scenario 4: Simulated device reboot (volatile socket gone, persisted file remains)
        // -----------------------------------------------------------------
        {
            let dir = TempDir::new().unwrap();
            let state_file = dir.path().join("ime_guard.state");
            let liveness_sock = dir.path().join("volatile_agent.sock");
            let listener = UnixListener::bind(&liveness_sock).unwrap();
            let sys = Arc::new(Mutex::new(SimulatedSystemImeState::new(
                orig_ime,
                initial_clip,
            )));

            let mut before_reboot = HelperBridgeImeGuard::new(
                &state_file,
                &liveness_sock,
                orig_ime,
                helper_ime,
                Arc::clone(&sys),
            )
            .unwrap();
            before_reboot.activate_helper().await.unwrap();
            before_reboot.commit_utf8("重启前文本", true).await.unwrap();
            assert_eq!(sys.lock().unwrap().active_ime, helper_ime);

            // Simulate sudden reboot: destroy volatile socket and drop all runtime instances,
            // while persisted `state_file` and system active IME survive across reboot.
            drop(before_reboot);
            drop(listener);
            let _ = fs::remove_file(&liveness_sock);

            let (after_reboot, outcome_opt) = HelperBridgeImeGuard::recover_from_persisted_state(
                &state_file,
                &liveness_sock,
                helper_ime,
                Arc::clone(&sys),
                ImeRestoreReason::RebootRecovery,
            )
            .await
            .unwrap();
            let outcome = outcome_opt.expect("post-reboot recovery must restore IME");
            assert_eq!(outcome.reason, ImeRestoreReason::RebootRecovery);
            assert!(outcome.elapsed_ms <= BRIDGE_2B_RESTORE_DEADLINE_MS);
            assert!(outcome.clipboard_preserved);
            assert!(!after_reboot.is_helper_active());
            assert_eq!(sys.lock().unwrap().active_ime, orig_ime);
            assert_eq!(sys.lock().unwrap().clipboard, initial_clip);
        }
    }
}
