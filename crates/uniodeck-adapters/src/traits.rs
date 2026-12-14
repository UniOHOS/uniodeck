//! Pure trait boundaries and shared DTOs for pluggable UnioDeck device adapters.
//!
//! This crate intentionally contains zero device-specific logic and zero reverse dependencies
//! on concrete adapter crates (`adapters/*`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{
    CapabilityManifest, DeviceSubstate, DeviceTier, DisplayId, InputEvent, VideoCodec,
};

/// Common error type returned across adapter, privilege, capture, recovery, lease, and serial traits.
#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("capability '{capability}' is unavailable: {reason}")]
    UnsupportedCapability { capability: String, reason: String },

    #[error("operation blocked by safety policy '{rule}': {reason}")]
    PolicyBlocked { rule: String, reason: String },

    #[error("authentication required: {0}")]
    AuthenticationRequired(String),

    #[error("authentication locked due to failed attempts; retry after {retry_after_secs}s")]
    AuthenticationLocked { retry_after_secs: u64 },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("operation '{operation}' timed out after {timeout_ms} ms")]
    Timeout { operation: String, timeout_ms: u64 },

    #[error("external lease conflict: {0}")]
    LeaseConflict(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("internal adapter error: {0}")]
    Internal(String),
}

/// Convenience result alias for adapter trait operations.
pub type AdapterResult<T> = Result<T, AdapterError>;

/// Neutral host-observed identification attributes for a connected or remembered device.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub serial: String,
    pub alias: Option<String>,
    pub product: Option<String>,
    pub usb_vid: Option<u16>,
    pub usb_pid: Option<u16>,
    pub usb_interface_desc: Option<String>,
    pub adapter_name: Option<String>,
}

/// Result returned when an adapter claims support for a probed device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterProbeMatch {
    pub adapter_name: String,
    /// Selection priority when multiple adapters match (higher wins; generic fallback uses low priority).
    pub priority: u8,
    pub tier_hint: DeviceTier,
    pub matched_reason: String,
}

/// Normalized Fastboot / bootloader command verb inspected by policy guards.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashVerb {
    Flash,
    Erase,
    SetActive,
    Reboot,
    RebootBootloader,
    RebootFastboot,
    RebootRecovery,
    Getvar,
    Flashing,
    Oem,
    FlashAll,
    Update,
    WipeSuper,
    DeleteLogicalPartition,
    Fetch,
    Custom(String),
}

/// Single proposed Fastboot / bootloader command prior to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastbootCommandSpec {
    pub serial: Option<String>,
    pub verb: FlashVerb,
    pub partition: Option<String>,
    pub arg: Option<String>,
    pub image_path: Option<PathBuf>,
    pub human_confirm_token: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Batch of proposed Fastboot commands targeting a single explicit device serial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashPlan {
    pub serial: String,
    pub commands: Vec<FastbootCommandSpec>,
}

/// Single validated and ordered physical execution step emitted by a flash policy guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedFlashStep {
    pub argv: Vec<String>,
    pub description: String,
    pub requires_post_reboot_sync: bool,
    pub timeout_secs: u64,
}

/// Outcome of validating a [`FlashPlan`] against an adapter's safety policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashValidationOutcome {
    pub allowed: bool,
    pub ordered_steps: Vec<ValidatedFlashStep>,
    pub blocked_reasons: Vec<String>,
    pub warnings: Vec<String>,
}

impl FlashValidationOutcome {
    /// Constructs a denied outcome with one or more explicit reasons.
    #[must_use]
    pub fn denied(reasons: Vec<String>) -> Self {
        Self {
            allowed: false,
            ordered_steps: Vec::new(),
            blocked_reasons: reasons,
            warnings: Vec::new(),
        }
    }
}

/// Structured output from an executed device shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

/// Structured output from an early Stage-1 serial rescue command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1CommandOutcome {
    pub ok: bool,
    pub errno: Option<i32>,
    pub data: Vec<u8>,
    pub message: String,
}

/// Backend mechanism used to execute privileged device actions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeBackendKind {
    UnprivilegedShell,
    RootHdc,
    Stage1Serial,
    SuperuserBridge,
    Custom(String),
}

/// Reversible bind-mount overlay specification for development hot-swap testing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMountSpec {
    pub source_path: String,
    pub target_path: String,
    pub read_only: bool,
    #[serde(default)]
    pub restart_services: Vec<String>,
}

/// Result of applying a reversible bind mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMountResult {
    pub mounted: bool,
    pub target_path: String,
    pub restarted_services: Vec<String>,
    pub detail: String,
}

/// Policy parameters for unattended charging and display-off panel protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerGuardPolicy {
    pub unattended_mode: bool,
    pub target_min_soc_pct: u8,
    pub bypass_soc_pct: u8,
    pub verify_screen_off_dual_sample: bool,
}

/// A successful power readback is independent of optional display verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PowerEvidence {
    Skipped,
    ReadBack {
        threshold_pct: u8,
        target_bypass: bool,
        observed_bypass: bool,
        observed_soc_pct: u8,
        screen: ScreenCheck,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenCheck {
    NotRequested,
    Verified,
    Failed,
}

/// Verification report returned after applying a [`PowerGuardPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerGuardReport {
    /// Legacy reports without readback deserialize, but cannot prove success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<PowerEvidence>,
    pub applied: bool,
    pub charging_bypass_active: bool,
    pub screen_off_verified: bool,
    pub observed_soc_pct: Option<u8>,
    pub detail: String,
}

/// Video capture strategy mode advertised by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    DevTapZeroCopy,
    PortableSnapshotDedup,
    RecoveryDirtyRect,
}

/// Runtime configuration passed to [`CaptureStrategy::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureConfig {
    pub display_id: DisplayId,
    pub target_fps: u32,
    pub max_bitrate_kbps: u32,
    pub preferred_codec: VideoCodec,
    pub burst_on_input: bool,
}

/// Capabilities declared by a [`CaptureStrategy`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCapabilities {
    pub mode: CaptureMode,
    pub supports_secondary_display: bool,
    pub supports_audio_loopback: bool,
    pub atomic_privacy_blank: bool,
    pub max_fps: u32,
}

/// Single captured encoded or snapshot frame returned by [`CaptureStrategy::capture_single`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub display_id: DisplayId,
    pub pts_us: u64,
    pub width: u32,
    pub height: u32,
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub privacy_blanked: bool,
    pub data: Vec<u8>,
}

/// Challenge issued by a Recovery UI bridge for two-step PIN authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryChallenge {
    pub protocol_banner: String,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub attempts_remaining: u8,
}

/// Outcome of submitting a PIN challenge response to a Recovery UI bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAuthStatus {
    Authenticated {
        session_token: String,
    },
    Denied {
        attempts_remaining: u8,
        backoff_ms: u64,
    },
    Locked {
        retry_after_secs: u64,
    },
    FailClosedUnconfigured,
}

/// Dirty rectangle update from a Recovery framebuffer bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixel_format: String,
    pub pixels: Vec<u8>,
}

/// Frame update containing one or more dirty rectangles from Recovery UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryFrameUpdate {
    pub frame_seq: u64,
    pub pts_us: u64,
    pub screen_width: u32,
    pub screen_height: u32,
    pub rects: Vec<DirtyRect>,
}

/// Observed state of an external read-only device lease registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalLeaseState {
    Unlocked,
    HeldBySelf,
    HeldByOther,
    ParseErrorFailClosed,
}

/// Point-in-time snapshot returned by an [`ExternalLeaseProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalLeaseSnapshot {
    pub state: ExternalLeaseState,
    pub holder_id: Option<String>,
    pub device_serial: Option<String>,
    pub source_path: Option<PathBuf>,
    pub observed_at_ms: u64,
    pub reason: Option<String>,
}

/// Snapshot of RS-232 / USB-ACM serial modem control lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModemControlLines {
    pub dtr: bool,
    pub rts: bool,
    pub cts: bool,
    pub dsr: bool,
    pub dcd: bool,
    pub ri: bool,
}

/// Primary pluggable device adapter trait registered at the daemon composition root.
#[async_trait]
pub trait DeviceAdapter: Send + Sync {
    /// Stable adapter identifier (e.g. `"generic-ohos"`).
    fn name(&self) -> &'static str;

    /// Checks whether this adapter supports `identity` and returns match priority if so.
    fn supports_device(&self, identity: &DeviceIdentity) -> Option<AdapterProbeMatch>;

    /// Baseline capability manifest advertised before runtime probe refinement.
    fn default_capabilities(&self) -> CapabilityManifest;

    /// Validates a proposed Fastboot / bootloader flash plan.
    ///
    /// Default behavior is fail-closed until a concrete adapter policy explicitly validates the plan.
    fn validate_flash_plan(&self, _plan: &FlashPlan) -> AdapterResult<FlashValidationOutcome> {
        Ok(FlashValidationOutcome::denied(vec![format!(
            "adapter '{}' does not implement a Fastboot flash policy (default-deny)",
            self.name()
        )]))
    }

    /// Optional privileged command / hot-swap provider.
    fn privilege_provider(&self) -> Option<Arc<dyn PrivilegeProvider>> {
        None
    }

    /// Optional display capture strategy provider.
    fn capture_strategy(&self) -> Option<Arc<dyn CaptureStrategy>> {
        None
    }

    /// Optional Recovery UI framebuffer & input bridge.
    fn recovery_ui_bridge(&self) -> Option<Arc<dyn RecoveryUiBridge>> {
        None
    }

    /// Optional default reverse read-only audio tap Unix domain socket path exposed by a
    /// privileged system media sidecar (passed to `uniodeck-agent --audio-tap-sock`).
    fn default_audio_tap_sock(&self) -> Option<&'static str> {
        None
    }

    /// Probes the current lifecycle substate of a device handled by this adapter.
    async fn probe_substate(&self, identity: &DeviceIdentity) -> AdapterResult<DeviceSubstate>;

    /// Applies optional unattended power / display protection policy.
    async fn apply_power_guard(
        &self,
        _identity: &DeviceIdentity,
        _policy: &PowerGuardPolicy,
    ) -> AdapterResult<PowerGuardReport> {
        Err(AdapterError::UnsupportedCapability {
            capability: "power_guard".to_owned(),
            reason: format!("adapter '{}' does not support power guard", self.name()),
        })
    }
}

/// Abstraction over privileged command execution and reversible bind-mount operations.
#[async_trait]
pub trait PrivilegeProvider: Send + Sync {
    /// Identifies which privilege mechanism backs this provider.
    fn backend_kind(&self) -> PrivilegeBackendKind;

    /// Checks whether the privilege backend is currently reachable for `serial`.
    async fn is_available(&self, serial: &str) -> AdapterResult<bool>;

    /// Executes a command under this provider's privilege level with explicit timeout.
    async fn exec_privileged(
        &self,
        serial: &str,
        command: &str,
        timeout_ms: u64,
    ) -> AdapterResult<ShellExecutionResult>;

    /// Applies a reversible bind-mount overlay on supported development targets.
    async fn apply_bind_mount(
        &self,
        _serial: &str,
        _spec: &BindMountSpec,
    ) -> AdapterResult<BindMountResult> {
        Err(AdapterError::UnsupportedCapability {
            capability: "bind_mount".to_owned(),
            reason: "privilege provider does not support bind mounts".to_owned(),
        })
    }

    /// Reverts a previously applied bind-mount overlay.
    async fn revert_bind_mount(&self, _serial: &str, _target_path: &str) -> AdapterResult<()> {
        Err(AdapterError::UnsupportedCapability {
            capability: "bind_mount".to_owned(),
            reason: "privilege provider does not support bind mounts".to_owned(),
        })
    }
}

/// Abstraction over display frame capture strategies (zero-copy tap, portable snapshot, recovery).
#[async_trait]
pub trait CaptureStrategy: Send + Sync {
    /// Declares static capture capabilities (including `atomic_privacy_blank` honesty).
    fn capabilities(&self) -> CaptureCapabilities;

    /// Starts continuous frame capture on the configured display.
    async fn start(&self, config: CaptureConfig) -> AdapterResult<()>;

    /// Stops frame capture on `display_id`.
    async fn stop(&self, display_id: DisplayId) -> AdapterResult<()>;

    /// Requests an immediate IDR / keyframe on `display_id`.
    async fn request_keyframe(&self, display_id: DisplayId) -> AdapterResult<()>;

    /// Captures a single frame on demand (returns `privacy_blanked = true` with empty data if blanked).
    async fn capture_single(&self, display_id: DisplayId) -> AdapterResult<CapturedFrame>;
}

/// Isolated Recovery UI bridge for PIN challenge-response, dirty-rect framebuffer streaming,
/// and Recovery input injection.
#[async_trait]
pub trait RecoveryUiBridge: Send + Sync {
    /// Probes the Recovery protocol banner without claiming framebuffer capability prematurely.
    async fn probe_banner(&self) -> AdapterResult<Option<String>>;

    /// Reports whether the active Recovery image supports PIN-gated framebuffer streaming.
    async fn supports_framebuffer_stream(&self) -> AdapterResult<bool>;

    /// Initiates a two-step PIN authentication challenge.
    async fn request_pin_challenge(&self) -> AdapterResult<RecoveryChallenge>;

    /// Submits the keyed challenge response MAC and returns authentication outcome / lockout state.
    async fn submit_pin_response(&self, response_mac: &[u8]) -> AdapterResult<RecoveryAuthStatus>;

    /// Pulls the next set of dirty framebuffer rectangles after authentication succeeds.
    async fn fetch_dirty_rects(&self) -> AdapterResult<RecoveryFrameUpdate>;

    /// Injects a normalized binary input event into the Recovery UI.
    async fn inject_input(&self, event: InputEvent) -> AdapterResult<()>;
}

/// Strictly read-only observer of external device lease ledgers.
///
/// Implementations MUST open external registry files read-only (`O_RDONLY`) and never mutate them.
#[async_trait]
pub trait ExternalLeaseProvider: Send + Sync {
    /// Stable provider name for diagnostics and status reporting.
    fn provider_name(&self) -> &'static str;

    /// Reads the current external lease state relative to `local_session_id`.
    async fn read_lease(&self, local_session_id: &str) -> AdapterResult<ExternalLeaseSnapshot>;

    /// Invariant marker: external lease providers are always strictly read-only.
    fn is_read_only(&self) -> bool {
        true
    }
}

/// Synchronous serial modem-line control trait (`ioctl(TIOCMBIS, TIOCM_DTR | TIOCM_RTS)`).
///
/// Abstracted as a trait so PTY-based offline tests can verify DTR/RTS assertion deterministically.
pub trait ModemControl: Send + Sync {
    /// Asserts both DTR and RTS lines (required before interacting with Recovery serial shells).
    fn assert_dtr_rts(&self) -> AdapterResult<()> {
        self.set_lines(true, true)
    }

    /// Explicitly sets DTR and RTS line levels.
    fn set_lines(&self, dtr: bool, rts: bool) -> AdapterResult<()>;

    /// Reads the current modem control line status.
    fn read_lines(&self) -> AdapterResult<ModemControlLines>;
}

/// Default read-only lease provider for standalone setups with no external lease file.
#[derive(Debug, Default, Clone, Copy)]
pub struct StaticUnlockedLeaseProvider;

#[async_trait]
impl ExternalLeaseProvider for StaticUnlockedLeaseProvider {
    fn provider_name(&self) -> &'static str {
        "static-unlocked"
    }

    async fn read_lease(&self, _local_session_id: &str) -> AdapterResult<ExternalLeaseSnapshot> {
        Ok(ExternalLeaseSnapshot {
            state: ExternalLeaseState::Unlocked,
            holder_id: None,
            device_serial: None,
            source_path: None,
            observed_at_ms: 0,
            reason: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct DummyModem {
        lines: Mutex<ModemControlLines>,
    }

    impl ModemControl for DummyModem {
        fn set_lines(&self, dtr: bool, rts: bool) -> AdapterResult<()> {
            let mut guard = self.lines.lock().unwrap();
            guard.dtr = dtr;
            guard.rts = rts;
            Ok(())
        }

        fn read_lines(&self) -> AdapterResult<ModemControlLines> {
            Ok(*self.lines.lock().unwrap())
        }
    }

    struct DummyAdapter;

    #[async_trait]
    impl DeviceAdapter for DummyAdapter {
        fn name(&self) -> &'static str {
            "dummy-generic"
        }

        fn supports_device(&self, _identity: &DeviceIdentity) -> Option<AdapterProbeMatch> {
            Some(AdapterProbeMatch {
                adapter_name: "dummy-generic".to_owned(),
                priority: 1,
                tier_hint: DeviceTier::TierPortable2a,
                matched_reason: "fallback".to_owned(),
            })
        }

        fn default_capabilities(&self) -> CapabilityManifest {
            CapabilityManifest::default()
        }

        async fn probe_substate(
            &self,
            _identity: &DeviceIdentity,
        ) -> AdapterResult<DeviceSubstate> {
            Ok(DeviceSubstate::SubstateOffline)
        }
    }

    #[test]
    fn traits_are_object_safe_and_default_flash_policy_is_fail_closed() {
        let adapter: Arc<dyn DeviceAdapter> = Arc::new(DummyAdapter);
        let plan = FlashPlan {
            serial: "SIM-001".to_owned(),
            commands: vec![FastbootCommandSpec {
                serial: Some("SIM-001".to_owned()),
                verb: FlashVerb::Flash,
                partition: Some("boot_b".to_owned()),
                arg: None,
                image_path: None,
                human_confirm_token: None,
                metadata: BTreeMap::new(),
            }],
        };
        let outcome = adapter.validate_flash_plan(&plan).unwrap();
        assert!(!outcome.allowed);
        assert!(!outcome.blocked_reasons.is_empty());

        let modem: Arc<dyn ModemControl> = Arc::new(DummyModem {
            lines: Mutex::new(ModemControlLines::default()),
        });
        modem.assert_dtr_rts().unwrap();
        let lines = modem.read_lines().unwrap();
        assert!(lines.dtr && lines.rts);

        let lease_provider: Arc<dyn ExternalLeaseProvider> = Arc::new(StaticUnlockedLeaseProvider);
        assert!(lease_provider.is_read_only());

        // Verify compile-time object safety of remaining trait objects.
        fn _assert_object_safe(
            _: Option<Arc<dyn PrivilegeProvider>>,
            _: Option<Arc<dyn CaptureStrategy>>,
            _: Option<Arc<dyn RecoveryUiBridge>>,
        ) {
        }
        _assert_object_safe(None, None, None);
    }

    #[test]
    fn dto_serde_roundtrip() {
        let snap = ExternalLeaseSnapshot {
            state: ExternalLeaseState::HeldByOther,
            holder_id: Some("session-abc".to_owned()),
            device_serial: Some("SIM-001".to_owned()),
            source_path: Some(PathBuf::from("/var/tmp/registry.md")),
            observed_at_ms: 1_765_317_000_000,
            reason: Some("locked by external controller".to_owned()),
        };
        let encoded = serde_json::to_string(&snap).unwrap();
        let decoded: ExternalLeaseSnapshot = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, snap);
    }
}

/// Fixed operations, never decoded from suite data.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PowerAction {
    Sample,
    Bypass(bool),
    Suspend,
    BacklightOff,
    DozeOff,
}

/// Trusted host boundary. Persist intent, revalidate ownership and acquire an
/// atomic guard before dispatch. Transport cancellation must drain in flight
/// work under the same protection. Record only parsed, non-secret observations.
#[async_trait]
pub trait PowerFence: Send + Sync {
    async fn begin(&self, serial: &str, action: PowerAction) -> AdapterResult<Box<dyn Send>>;
    /// Command success alone never substitutes for readback.
    fn acknowledged(&self, action: PowerAction) -> AdapterResult<()>;
    fn observed(&self, sample: &str) -> AdapterResult<()>;
}
