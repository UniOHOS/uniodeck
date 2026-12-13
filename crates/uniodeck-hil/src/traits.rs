//! Async Hardware-in-the-Loop (HIL) provider trait and shared power/USB/PD types.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by [`HilProvider`] operations and safety interlocks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HilError {
    #[error("HIL emergency cutoff is active ({reason}); explicit reset required")]
    CutoffActive { reason: String },

    #[error(
        "overcurrent protection tripped: measured {measured_ma} mA exceeded limit {limit_ma} mA"
    )]
    OvercurrentTripped { measured_ma: u32, limit_ma: u32 },

    #[error("USB transient disconnect fault during '{operation}'")]
    UsbTransientDisconnect { operation: String },

    #[error("USB-PD renegotiation failed for {requested_mv} mV / {requested_ma} mA: {reason}")]
    PdRenegotiationFailed {
        requested_mv: u32,
        requested_ma: u32,
        reason: String,
    },

    #[error("invalid PD profile: {0}")]
    InvalidPdProfile(String),

    #[error("HIL hardware transport unavailable: {0}")]
    Unavailable(String),
}

/// Convenience result alias for HIL provider methods.
pub type HilResult<T> = Result<T, HilError>;

/// Programmable Type-C / USB multiplexer routing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbRoute {
    /// Device routed directly to host PC (data + standard VBUS).
    #[default]
    HostPc,
    /// Device routed exclusively to programmable PD charger / power analyzer.
    ChargerOnly,
    /// Device routed to an external USB peripheral (OTG storage, USB audio dongle, etc.).
    ExternalPeripheral,
    /// Device routed to an external DisplayPort Alt-Mode sink.
    DisplayAltMode,
    /// Fully electrically isolated / disconnected.
    Disconnected,
}

/// Requested or negotiated USB Power Delivery profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdProfile {
    pub voltage_mv: u32,
    pub max_current_ma: u32,
    pub pps_enabled: bool,
}

impl PdProfile {
    /// Standard USB safe default profile (`5 V / 500 mA`).
    #[must_use]
    pub const fn safe_5v_500ma() -> Self {
        Self {
            voltage_mv: 5_000,
            max_current_ma: 500,
            pps_enabled: false,
        }
    }

    /// Standard USB-PD 9V / 3A fixed profile (`27 W`).
    #[must_use]
    pub const fn pd_9v_3a() -> Self {
        Self {
            voltage_mv: 9_000,
            max_current_ma: 3_000,
            pps_enabled: false,
        }
    }

    /// Standard USB-PD 20V / 3A fixed profile (`60 W`).
    #[must_use]
    pub const fn pd_20v_3a() -> Self {
        Self {
            voltage_mv: 20_000,
            max_current_ma: 3_000,
            pps_enabled: false,
        }
    }

    /// High-power PPS profile (`20 V / 4.5 A`, `90 W`).
    #[must_use]
    pub const fn pps_20v_4500ma() -> Self {
        Self {
            voltage_mv: 20_000,
            max_current_ma: 4_500,
            pps_enabled: true,
        }
    }

    /// Validates voltage and current ranges against USB-PD Rev 3.1 EPR-safe bounds.
    pub fn validate(&self) -> HilResult<()> {
        if self.voltage_mv < 3_300 || self.voltage_mv > 28_000 {
            return Err(HilError::InvalidPdProfile(format!(
                "voltage_mv {} outside 3300..=28000 mV",
                self.voltage_mv
            )));
        }
        if self.max_current_ma == 0 || self.max_current_ma > 6_000 {
            return Err(HilError::InvalidPdProfile(format!(
                "max_current_ma {} outside 1..=6000 mA",
                self.max_current_ma
            )));
        }
        Ok(())
    }
}

impl Default for PdProfile {
    fn default() -> Self {
        Self::safe_5v_500ma()
    }
}

/// Instantaneous VBUS power measurement sampled by an HIL analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerSample {
    pub timestamp_ms: u64,
    pub vbus_mv: u32,
    pub ibus_ma: i32,
    pub power_mw: u32,
    pub route: UsbRoute,
    pub active_pd_profile: PdProfile,
    pub cutoff_active: bool,
}

/// High-level summary of an active or latched HIL fault condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HilFaultKind {
    OvercurrentTrip,
    UsbTransientDrop,
    PdRenegotiationFailure,
}

/// Current operational status reported by an [`HilProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HilStatus {
    pub provider_name: String,
    pub simulated: bool,
    pub connected: bool,
    pub route: UsbRoute,
    pub requested_pd_profile: PdProfile,
    pub active_pd_profile: PdProfile,
    pub cutoff_active: bool,
    pub cutoff_reason: Option<String>,
    pub overcurrent_limit_ma: u32,
    pub active_faults: Vec<HilFaultKind>,
    pub last_sample: Option<PowerSample>,
}

/// Unified asynchronous interface for programmable USB muxes, PD analyzers, and HIL simulators.
#[async_trait]
pub trait HilProvider: Send + Sync {
    /// Switches the physical or simulated Type-C / USB routing path.
    async fn set_usb_route(&self, route: UsbRoute) -> HilResult<()>;

    /// Requests negotiation of a USB-PD / PPS supply profile.
    async fn set_pd_profile(&self, profile: PdProfile) -> HilResult<PdProfile>;

    /// Samples instantaneous VBUS voltage, current, and power.
    async fn read_power_sample(&self) -> HilResult<PowerSample>;

    /// Immediately disconnects power and data lines and latches emergency cutoff fail-closed.
    async fn emergency_cutoff(&self, reason: &str) -> HilResult<()>;

    /// Returns the current provider status, route, negotiated PD profile, and fault flags.
    async fn status(&self) -> HilResult<HilStatus>;
}
