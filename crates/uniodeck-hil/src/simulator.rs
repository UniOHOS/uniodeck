//! Deterministic in-memory HIL simulator with programmable fault injection.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::traits::{
    HilError, HilFaultKind, HilProvider, HilResult, HilStatus, PdProfile, PowerSample, UsbRoute,
};

/// Default overcurrent trip threshold (`5200 mA`).
pub const DEFAULT_OVERCURRENT_LIMIT_MA: u32 = 5_200;

/// Injectable fault scenarios supported by [`SimulatedHilProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultInjection {
    /// Simulates an overcurrent spike on the next power sample, tripping emergency cutoff.
    OvercurrentTrip { spike_ma: u32 },
    /// Simulates transient USB link drops for the next `remaining_ops` route or sample operations.
    UsbTransientDrop { remaining_ops: u32 },
    /// Simulates USB-PD renegotiation failure for the next `remaining_attempts` profile changes.
    PdRenegotiationFailure {
        remaining_attempts: u32,
        fallback_to_safe_5v: bool,
        reason: String,
    },
}

/// Configuration for [`SimulatedHilProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatorConfig {
    pub provider_name: String,
    pub overcurrent_limit_ma: u32,
    pub nominal_load_ratio_pct: u8,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            provider_name: "simulated-hil-v1".to_owned(),
            overcurrent_limit_ma: DEFAULT_OVERCURRENT_LIMIT_MA,
            nominal_load_ratio_pct: 60,
        }
    }
}

#[derive(Debug)]
struct SimState {
    provider_name: String,
    route: UsbRoute,
    requested_pd: PdProfile,
    active_pd: PdProfile,
    cutoff_active: bool,
    cutoff_reason: Option<String>,
    overcurrent_limit_ma: u32,
    nominal_load_ratio_pct: u8,
    override_load_ma: Option<u32>,
    last_sample: Option<PowerSample>,
    overcurrent_fault: Option<u32>,
    usb_drop_remaining: u32,
    pd_reneg_fault: Option<PdRenegFaultState>,
}

#[derive(Debug, Clone)]
struct PdRenegFaultState {
    remaining_attempts: u32,
    fallback_to_safe_5v: bool,
    reason: String,
}

/// Thread-safe simulated [`HilProvider`] supporting normal control plus overcurrent trip,
/// USB transient disconnect, and PD renegotiation failure injection.
#[derive(Debug)]
pub struct SimulatedHilProvider {
    state: Mutex<SimState>,
}

impl Default for SimulatedHilProvider {
    fn default() -> Self {
        Self::new(SimulatorConfig::default())
    }
}

impl SimulatedHilProvider {
    /// Creates a new simulator initialized on `HostPc` with safe `5 V / 500 mA` PD profile.
    #[must_use]
    pub fn new(config: SimulatorConfig) -> Self {
        let ratio = config.nominal_load_ratio_pct.clamp(1, 100);
        Self {
            state: Mutex::new(SimState {
                provider_name: config.provider_name,
                route: UsbRoute::HostPc,
                requested_pd: PdProfile::safe_5v_500ma(),
                active_pd: PdProfile::safe_5v_500ma(),
                cutoff_active: false,
                cutoff_reason: None,
                overcurrent_limit_ma: config.overcurrent_limit_ma,
                nominal_load_ratio_pct: ratio,
                override_load_ma: None,
                last_sample: None,
                overcurrent_fault: None,
                usb_drop_remaining: 0,
                pd_reneg_fault: None,
            }),
        }
    }

    /// Sets an explicit simulated load current in milliamps (pass `None` to derive from active PD profile).
    pub fn set_simulated_load_ma(&self, load_ma: Option<u32>) {
        self.state.lock().override_load_ma = load_ma;
    }

    /// Injects a fault scenario into the simulator.
    pub fn inject_fault(&self, fault: FaultInjection) {
        let mut guard = self.state.lock();
        match fault {
            FaultInjection::OvercurrentTrip { spike_ma } => {
                guard.overcurrent_fault = Some(spike_ma);
            }
            FaultInjection::UsbTransientDrop { remaining_ops } => {
                guard.usb_drop_remaining = remaining_ops;
            }
            FaultInjection::PdRenegotiationFailure {
                remaining_attempts,
                fallback_to_safe_5v,
                reason,
            } => {
                guard.pd_reneg_fault = Some(PdRenegFaultState {
                    remaining_attempts,
                    fallback_to_safe_5v,
                    reason,
                });
            }
        }
    }

    /// Clears all pending injected fault triggers without altering latched emergency cutoff state.
    pub fn clear_faults(&self) {
        let mut guard = self.state.lock();
        guard.overcurrent_fault = None;
        guard.usb_drop_remaining = 0;
        guard.pd_reneg_fault = None;
    }

    /// Explicitly clears a latched emergency cutoff and restores safe `5 V / 500 mA` defaults
    /// while keeping the port disconnected until the caller selects a route.
    pub fn reset_cutoff(&self) {
        let mut guard = self.state.lock();
        guard.cutoff_active = false;
        guard.cutoff_reason = None;
        guard.route = UsbRoute::Disconnected;
        guard.requested_pd = PdProfile::safe_5v_500ma();
        guard.active_pd = PdProfile::safe_5v_500ma();
        guard.overcurrent_fault = None;
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn collect_active_faults(state: &SimState) -> Vec<HilFaultKind> {
    let mut faults = Vec::new();
    if state.overcurrent_fault.is_some() {
        faults.push(HilFaultKind::OvercurrentTrip);
    }
    if state.usb_drop_remaining > 0 {
        faults.push(HilFaultKind::UsbTransientDrop);
    }
    if state
        .pd_reneg_fault
        .as_ref()
        .is_some_and(|f| f.remaining_attempts > 0)
    {
        faults.push(HilFaultKind::PdRenegotiationFailure);
    }
    faults
}

fn trigger_cutoff_locked(state: &mut SimState, reason: String) {
    state.cutoff_active = true;
    state.cutoff_reason = Some(reason);
    state.route = UsbRoute::Disconnected;
    state.active_pd = PdProfile::safe_5v_500ma();
    state.last_sample = Some(PowerSample {
        timestamp_ms: now_epoch_ms(),
        vbus_mv: 0,
        ibus_ma: 0,
        power_mw: 0,
        route: UsbRoute::Disconnected,
        active_pd_profile: state.active_pd,
        cutoff_active: true,
    });
}

#[async_trait]
impl HilProvider for SimulatedHilProvider {
    async fn set_usb_route(&self, route: UsbRoute) -> HilResult<()> {
        let mut guard = self.state.lock();
        if guard.cutoff_active {
            return Err(HilError::CutoffActive {
                reason: guard
                    .cutoff_reason
                    .clone()
                    .unwrap_or_else(|| "emergency cutoff latched".to_owned()),
            });
        }
        if guard.usb_drop_remaining > 0 {
            guard.usb_drop_remaining -= 1;
            warn!(
                remaining = guard.usb_drop_remaining,
                "simulated USB transient drop on set_usb_route"
            );
            return Err(HilError::UsbTransientDisconnect {
                operation: "set_usb_route".to_owned(),
            });
        }
        guard.route = route;
        if route == UsbRoute::Disconnected {
            guard.active_pd = PdProfile::safe_5v_500ma();
        }
        info!(?route, "simulated HIL USB route updated");
        Ok(())
    }

    async fn set_pd_profile(&self, profile: PdProfile) -> HilResult<PdProfile> {
        profile.validate()?;
        let mut guard = self.state.lock();
        if guard.cutoff_active {
            return Err(HilError::CutoffActive {
                reason: guard
                    .cutoff_reason
                    .clone()
                    .unwrap_or_else(|| "emergency cutoff latched".to_owned()),
            });
        }
        guard.requested_pd = profile;

        if let Some(ref mut fault) = guard.pd_reneg_fault
            && fault.remaining_attempts > 0
        {
            fault.remaining_attempts -= 1;
            let fallback = fault.fallback_to_safe_5v;
            let reason = fault.reason.clone();
            if fault.remaining_attempts == 0 {
                guard.pd_reneg_fault = None;
            }
            if fallback {
                guard.active_pd = PdProfile::safe_5v_500ma();
            }
            warn!(
                requested_mv = profile.voltage_mv,
                requested_ma = profile.max_current_ma,
                %reason,
                "simulated PD renegotiation failure"
            );
            return Err(HilError::PdRenegotiationFailed {
                requested_mv: profile.voltage_mv,
                requested_ma: profile.max_current_ma,
                reason,
            });
        }

        guard.active_pd = profile;
        info!(
            voltage_mv = profile.voltage_mv,
            max_current_ma = profile.max_current_ma,
            pps = profile.pps_enabled,
            "simulated HIL PD profile negotiated"
        );
        Ok(profile)
    }

    async fn read_power_sample(&self) -> HilResult<PowerSample> {
        let mut guard = self.state.lock();
        let ts = now_epoch_ms();

        if guard.cutoff_active {
            let sample = PowerSample {
                timestamp_ms: ts,
                vbus_mv: 0,
                ibus_ma: 0,
                power_mw: 0,
                route: UsbRoute::Disconnected,
                active_pd_profile: guard.active_pd,
                cutoff_active: true,
            };
            guard.last_sample = Some(sample);
            return Ok(sample);
        }

        if guard.usb_drop_remaining > 0 {
            guard.usb_drop_remaining -= 1;
            warn!(
                remaining = guard.usb_drop_remaining,
                "simulated USB transient drop on read_power_sample"
            );
            return Err(HilError::UsbTransientDisconnect {
                operation: "read_power_sample".to_owned(),
            });
        }

        if let Some(spike_ma) = guard.overcurrent_fault.take()
            && spike_ma > guard.overcurrent_limit_ma
        {
            let limit_ma = guard.overcurrent_limit_ma;
            let reason = format!("overcurrent trip: {spike_ma} mA > limit {limit_ma} mA");
            warn!(
                spike_ma,
                limit_ma, "simulated HIL overcurrent tripped emergency cutoff"
            );
            trigger_cutoff_locked(&mut guard, reason);
            return Err(HilError::OvercurrentTripped {
                measured_ma: spike_ma,
                limit_ma,
            });
        }

        let (vbus_mv, load_ma) = match guard.route {
            UsbRoute::Disconnected => (0u32, 0u32),
            UsbRoute::ExternalPeripheral => (5_000u32, guard.override_load_ma.unwrap_or(250)),
            UsbRoute::HostPc | UsbRoute::ChargerOnly | UsbRoute::DisplayAltMode => {
                let default_ma = (guard.active_pd.max_current_ma
                    * u32::from(guard.nominal_load_ratio_pct))
                    / 100;
                (
                    guard.active_pd.voltage_mv,
                    guard.override_load_ma.unwrap_or(default_ma),
                )
            }
        };

        if load_ma > guard.overcurrent_limit_ma {
            let limit_ma = guard.overcurrent_limit_ma;
            let reason = format!("load current {load_ma} mA exceeded limit {limit_ma} mA");
            trigger_cutoff_locked(&mut guard, reason);
            return Err(HilError::OvercurrentTripped {
                measured_ma: load_ma,
                limit_ma,
            });
        }

        let ibus_ma = i32::try_from(load_ma).unwrap_or(i32::MAX);
        let power_mw =
            u32::try_from((u64::from(vbus_mv) * u64::from(load_ma)) / 1_000).unwrap_or(u32::MAX);

        let sample = PowerSample {
            timestamp_ms: ts,
            vbus_mv,
            ibus_ma,
            power_mw,
            route: guard.route,
            active_pd_profile: guard.active_pd,
            cutoff_active: false,
        };
        guard.last_sample = Some(sample);
        Ok(sample)
    }

    async fn emergency_cutoff(&self, reason: &str) -> HilResult<()> {
        let mut guard = self.state.lock();
        let reason_text = if reason.trim().is_empty() {
            "manual emergency cutoff".to_owned()
        } else {
            reason.to_owned()
        };
        warn!(reason = %reason_text, "simulated HIL emergency cutoff engaged");
        trigger_cutoff_locked(&mut guard, reason_text);
        Ok(())
    }

    async fn status(&self) -> HilResult<HilStatus> {
        let guard = self.state.lock();
        Ok(HilStatus {
            provider_name: guard.provider_name.clone(),
            simulated: true,
            connected: !guard.cutoff_active && guard.route != UsbRoute::Disconnected,
            route: guard.route,
            requested_pd_profile: guard.requested_pd,
            active_pd_profile: guard.active_pd,
            cutoff_active: guard.cutoff_active,
            cutoff_reason: guard.cutoff_reason.clone(),
            overcurrent_limit_ma: guard.overcurrent_limit_ma,
            active_faults: collect_active_faults(&guard),
            last_sample: guard.last_sample,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn normal_route_pd_and_power_sampling() {
        let hil = SimulatedHilProvider::default();
        hil.set_usb_route(UsbRoute::ChargerOnly).await.unwrap();
        let negotiated = hil
            .set_pd_profile(PdProfile::pps_20v_4500ma())
            .await
            .unwrap();
        assert_eq!(negotiated, PdProfile::pps_20v_4500ma());

        let sample = hil.read_power_sample().await.unwrap();
        assert_eq!(sample.vbus_mv, 20_000);
        assert_eq!(sample.ibus_ma, 2_700); // 60% of 4500 mA
        assert_eq!(sample.power_mw, 54_000);
        assert!(!sample.cutoff_active);

        let st = hil.status().await.unwrap();
        assert!(st.simulated);
        assert!(st.connected);
        assert_eq!(st.route, UsbRoute::ChargerOnly);
        assert_eq!(st.active_pd_profile, PdProfile::pps_20v_4500ma());
        assert!(st.active_faults.is_empty());
    }

    #[tokio::test]
    async fn overcurrent_fault_auto_trips_emergency_cutoff_and_latches() {
        let hil = SimulatedHilProvider::default();
        hil.set_usb_route(UsbRoute::ChargerOnly).await.unwrap();
        hil.set_pd_profile(PdProfile::pd_20v_3a()).await.unwrap();

        hil.inject_fault(FaultInjection::OvercurrentTrip { spike_ma: 6_400 });
        let err = hil.read_power_sample().await.unwrap_err();
        assert_eq!(
            err,
            HilError::OvercurrentTripped {
                measured_ma: 6_400,
                limit_ma: DEFAULT_OVERCURRENT_LIMIT_MA,
            }
        );

        // Cutoff is now latched: route and PD mutations are blocked, power sample reads zero.
        let st = hil.status().await.unwrap();
        assert!(st.cutoff_active);
        assert_eq!(st.route, UsbRoute::Disconnected);
        assert!(!st.connected);

        assert!(matches!(
            hil.set_usb_route(UsbRoute::HostPc).await,
            Err(HilError::CutoffActive { .. })
        ));
        assert!(matches!(
            hil.set_pd_profile(PdProfile::pd_9v_3a()).await,
            Err(HilError::CutoffActive { .. })
        ));

        let zero_sample = hil.read_power_sample().await.unwrap();
        assert_eq!(zero_sample.vbus_mv, 0);
        assert_eq!(zero_sample.ibus_ma, 0);
        assert!(zero_sample.cutoff_active);

        // Explicit reset allows re-enabling safely.
        hil.reset_cutoff();
        hil.set_usb_route(UsbRoute::HostPc).await.unwrap();
        let recovered = hil.read_power_sample().await.unwrap();
        assert_eq!(recovered.vbus_mv, 5_000);
        assert!(!recovered.cutoff_active);
    }

    #[tokio::test]
    async fn usb_transient_drop_recovers_after_configured_ops() {
        let hil = SimulatedHilProvider::default();
        hil.inject_fault(FaultInjection::UsbTransientDrop { remaining_ops: 2 });

        assert_eq!(
            hil.set_usb_route(UsbRoute::ExternalPeripheral).await,
            Err(HilError::UsbTransientDisconnect {
                operation: "set_usb_route".to_owned()
            })
        );
        assert_eq!(
            hil.read_power_sample().await,
            Err(HilError::UsbTransientDisconnect {
                operation: "read_power_sample".to_owned()
            })
        );

        // Third operation succeeds cleanly after transient fault clears.
        hil.set_usb_route(UsbRoute::ExternalPeripheral)
            .await
            .unwrap();
        let sample = hil.read_power_sample().await.unwrap();
        assert_eq!(sample.route, UsbRoute::ExternalPeripheral);
        assert_eq!(sample.vbus_mv, 5_000);
    }

    #[tokio::test]
    async fn pd_renegotiation_failure_falls_back_to_5v_and_recovers() {
        let hil = SimulatedHilProvider::default();
        hil.set_usb_route(UsbRoute::ChargerOnly).await.unwrap();
        hil.set_pd_profile(PdProfile::pd_9v_3a()).await.unwrap();

        hil.inject_fault(FaultInjection::PdRenegotiationFailure {
            remaining_attempts: 1,
            fallback_to_safe_5v: true,
            reason: "source hard reset".to_owned(),
        });

        let err = hil
            .set_pd_profile(PdProfile::pd_20v_3a())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            HilError::PdRenegotiationFailed {
                requested_mv: 20_000,
                requested_ma: 3_000,
                reason: "source hard reset".to_owned(),
            }
        );

        let st = hil.status().await.unwrap();
        assert_eq!(st.active_pd_profile, PdProfile::safe_5v_500ma());
        assert_eq!(st.requested_pd_profile, PdProfile::pd_20v_3a());

        // Retry succeeds once fault attempts are consumed.
        let ok_pd = hil.set_pd_profile(PdProfile::pd_20v_3a()).await.unwrap();
        assert_eq!(ok_pd, PdProfile::pd_20v_3a());
    }

    #[tokio::test]
    async fn manual_emergency_cutoff_and_invalid_pd_validation() {
        let hil: Arc<dyn HilProvider> = Arc::new(SimulatedHilProvider::default());
        assert!(matches!(
            hil.set_pd_profile(PdProfile {
                voltage_mv: 1_000,
                max_current_ma: 500,
                pps_enabled: false
            })
            .await,
            Err(HilError::InvalidPdProfile(_))
        ));

        hil.emergency_cutoff("operator stop").await.unwrap();
        let st = hil.status().await.unwrap();
        assert!(st.cutoff_active);
        assert_eq!(st.cutoff_reason.as_deref(), Some("operator stop"));
    }

    #[tokio::test]
    async fn concurrent_status_and_sampling_via_trait_object() {
        let hil: Arc<dyn HilProvider> = Arc::new(SimulatedHilProvider::default());
        hil.set_usb_route(UsbRoute::DisplayAltMode).await.unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let h = Arc::clone(&hil);
            handles.push(tokio::spawn(async move {
                let sample = h.read_power_sample().await.unwrap();
                let st = h.status().await.unwrap();
                assert_eq!(sample.route, UsbRoute::DisplayAltMode);
                assert_eq!(st.route, UsbRoute::DisplayAltMode);
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
    }
}
