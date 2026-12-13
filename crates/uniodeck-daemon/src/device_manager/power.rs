use super::{DeviceManagerError, LifecycleResponseDto, PowerGuardPolicy};
use uniodeck_adapters::{
    AdapterResult, PowerGuardReport,
    traits::{PowerEvidence, ScreenCheck},
};

pub(crate) const DEFAULT_POWER_BYPASS_SOC_PCT: u8 = 80;

pub(crate) fn power_policy(
    params: &serde_json::Value,
) -> Result<PowerGuardPolicy, DeviceManagerError> {
    let invalid = || DeviceManagerError::InvalidArgument("invalid power policy".into());
    let mut policy = serde_json::to_value(PowerGuardPolicy {
        unattended_mode: false,
        target_min_soc_pct: 75,
        bypass_soc_pct: DEFAULT_POWER_BYPASS_SOC_PCT,
        verify_screen_off_dual_sample: true,
    })
    .map_err(|_| invalid())?;
    for (key, value) in params.as_object().ok_or_else(invalid)? {
        *policy.get_mut(key).ok_or_else(invalid)? = value.clone();
    }
    let mut policy: PowerGuardPolicy = serde_json::from_value(policy).map_err(|_| invalid())?;
    if policy.bypass_soc_pct == 0 {
        policy.bypass_soc_pct = DEFAULT_POWER_BYPASS_SOC_PCT;
    }
    if policy.target_min_soc_pct > 100 || policy.bypass_soc_pct != DEFAULT_POWER_BYPASS_SOC_PCT {
        return Err(invalid());
    }
    Ok(policy)
}
#[derive(PartialEq, Eq, Debug)]
pub(crate) enum PowerOutcome {
    Failed,
    Skipped,
    Passed,
}
pub(crate) fn power_outcome(r: &PowerGuardReport, p: &PowerGuardPolicy) -> PowerOutcome {
    use PowerOutcome::*;
    let Some(last @ 0..=100) = r.observed_soc_pct else {
        return Failed;
    };
    let Some(PowerEvidence::ReadBack {
        threshold_pct,
        target_bypass,
        observed_bypass,
        observed_soc_pct,
        screen,
    }) = r.evidence
    else {
        return if r.evidence == Some(PowerEvidence::Skipped) && !r.applied && !r.screen_off_verified
        {
            Skipped
        } else {
            Failed
        };
    };
    let verified = if p.verify_screen_off_dual_sample {
        ScreenCheck::Verified
    } else {
        ScreenCheck::NotRequested
    };
    if !r.applied
        || threshold_pct != p.bypass_soc_pct
        || threshold_pct != 80
        || observed_soc_pct > 100
        || [
            last >= threshold_pct,
            observed_soc_pct >= threshold_pct,
            observed_bypass,
            r.charging_bypass_active,
        ]
        .iter()
        .any(|x| *x != target_bypass)
        || screen != verified
        || r.screen_off_verified != p.verify_screen_off_dual_sample
    {
        Failed
    } else {
        Passed
    }
}
pub(crate) fn power_response(
    state: &str,
    policy: &PowerGuardPolicy,
    result: AdapterResult<PowerGuardReport>,
) -> LifecycleResponseDto {
    let guard_verdict = result
        .as_ref()
        .ok()
        .and_then(|r| serde_json::to_value(r).ok());
    let ok = guard_verdict.is_some()
        && result
            .as_ref()
            .is_ok_and(|r| power_outcome(r, policy) == PowerOutcome::Passed);
    LifecycleResponseDto {
        ok,
        guard_verdict,
        detail: result.map_or_else(|e| e.to_string(), |r| r.detail),
        substate: state.into(),
        artifact_path: None,
    }
}
