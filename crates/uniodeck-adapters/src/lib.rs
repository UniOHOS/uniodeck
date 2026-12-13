//! Pure trait boundaries and shared DTOs for UnioDeck adapters.
//!
//! Concrete adapter crates (`adapters/*`) depend on this crate unidirectionally;
//! this crate never depends on any concrete adapter implementation.

pub mod traits;

pub use traits::{
    AdapterError, AdapterProbeMatch, AdapterResult, BindMountResult, BindMountSpec,
    CaptureCapabilities, CaptureConfig, CaptureMode, CaptureStrategy, CapturedFrame, DeviceAdapter,
    DeviceIdentity, DirtyRect, ExternalLeaseProvider, ExternalLeaseSnapshot, ExternalLeaseState,
    FastbootCommandSpec, FlashPlan, FlashValidationOutcome, FlashVerb, ModemControl,
    ModemControlLines, PowerGuardPolicy, PowerGuardReport, PrivilegeBackendKind, PrivilegeProvider,
    RecoveryAuthStatus, RecoveryChallenge, RecoveryFrameUpdate, RecoveryUiBridge,
    ShellExecutionResult, Stage1CommandOutcome, StaticUnlockedLeaseProvider, ValidatedFlashStep,
};
