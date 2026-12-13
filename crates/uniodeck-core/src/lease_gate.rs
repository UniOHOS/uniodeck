//! Per-device atomic 4-state [`LeaseGate`] with dual-role token auth, RAII [`AtomicOpGuard`],
//! drain timeout, human WebSocket disconnect auto-release, and zero-password
//! [`HumanInterventionSummary`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;
use uniodeck_adapters::{ExternalLeaseProvider, ExternalLeaseSnapshot, ExternalLeaseState};

use crate::external_flock::{ExternalFlockSnapshot, inspect_external_flock};
use crate::redactor::Redactor;

pub mod config;
pub mod managed;
use config::LeaseMode;

/// Default timeout waiting for in-flight atomic transactions to reach a safe point (`30 s`).
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout before a disconnected human WebSocket automatically releases `HUMAN_OWNED` (`60 s`).
pub const DEFAULT_HUMAN_WS_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_WINDOW_TRANSITIONS: usize = 64;

/// Four-state per-device human/AI arbitration state machine aligned with `daemon-api-v1.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LeaseGateState {
    StandaloneIdle,
    AiActive,
    DrainingAtomic,
    HumanOwned,
}

/// Action taken if [`LeaseGateConfig::drain_timeout`] expires while an atomic transaction is still active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainTimeoutPolicy {
    /// Safer default: revert `DrainingAtomic -> AiActive` so human input cannot collide with an
    /// active flash/bind transaction.
    #[default]
    RevertToAiActive,
    /// Force transition to `HumanOwned` on timeout (caller explicitly opts in).
    ForceHumanOwned,
}

/// Configuration for a per-device [`LeaseGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseGateConfig {
    pub drain_timeout: Duration,
    pub human_ws_timeout: Duration,
    pub drain_timeout_policy: DrainTimeoutPolicy,
}

impl Default for LeaseGateConfig {
    fn default() -> Self {
        Self {
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            human_ws_timeout: DEFAULT_HUMAN_WS_TIMEOUT,
            drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
        }
    }
}

/// Scoped dual-role token pair loaded from `$UNIODECK_STATE_DIR/daemon.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenConfig {
    pub human_token: String,
    pub agent_token: String,
}

impl std::fmt::Debug for TokenConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenConfig")
            .field("human_token", &"[REDACTED]")
            .field("agent_token", &"[REDACTED]")
            .finish()
    }
}

impl TokenConfig {
    /// Creates a new scoped token pair.
    #[must_use]
    pub fn new(human_token: impl Into<String>, agent_token: impl Into<String>) -> Self {
        Self {
            human_token: human_token.into(),
            agent_token: agent_token.into(),
        }
    }

    /// Authenticates a Bearer token and optional `X-UnioDeck-Caller` session ID.
    pub fn authenticate_bearer(
        &self,
        bearer_token: &str,
        caller_session_id: Option<&str>,
    ) -> Result<CallerAuth, LeaseGateError> {
        if bearer_token.is_empty() {
            return Err(LeaseGateError::Unauthorized);
        }
        if constant_time_eq(bearer_token.as_bytes(), self.human_token.as_bytes())
            && !self.human_token.is_empty()
        {
            return Ok(CallerAuth::Human {
                token: bearer_token.to_owned(),
            });
        }
        if constant_time_eq(bearer_token.as_bytes(), self.agent_token.as_bytes())
            && !self.agent_token.is_empty()
        {
            let sid = caller_session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(LeaseGateError::MissingCallerSessionId)?;
            return Ok(CallerAuth::Agent {
                token: bearer_token.to_owned(),
                caller_session_id: sid.to_owned(),
            });
        }
        Err(LeaseGateError::Unauthorized)
    }
}

/// Caller credentials supplied to [`LeaseGate`] operations.
#[derive(Clone, PartialEq, Eq)]
pub enum CallerAuth {
    Human {
        token: String,
    },
    Agent {
        token: String,
        caller_session_id: String,
    },
}

impl std::fmt::Debug for CallerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Human { .. } => f
                .debug_struct("Human")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Agent {
                caller_session_id, ..
            } => f
                .debug_struct("Agent")
                .field("token", &"[REDACTED]")
                .field("caller_session_id", caller_session_id)
                .finish(),
        }
    }
}

/// Structured errors matching HTTP status codes and error codes frozen in `daemon-api-v1.md`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LeaseGateError {
    #[error("invalid or missing Bearer token")]
    Unauthorized,

    #[error("endpoint requires human_token")]
    HumanTokenRequired,

    #[error("agent mutation requires non-empty X-UnioDeck-Caller session id")]
    MissingCallerSessionId,

    #[error("external device lease held by another session ({holder_id:?}): {reason}")]
    LeaseHeldByOther {
        holder_id: Option<String>,
        reason: String,
    },

    #[error("human takeover active; AI mutations are paused")]
    PausedByHumanTakeover,

    #[error("atomic transaction draining for human takeover (active_op={active_op:?})")]
    DrainingAtomic { active_op: Option<String> },

    #[error("timed out waiting {timeout_ms} ms for atomic transaction to drain")]
    DrainTimeout { timeout_ms: u64 },

    #[error("device is not currently in HUMAN_OWNED state")]
    NotHumanOwned,

    #[error("external collaborative flock conflict (pids={holder_pids:?}): {reason}")]
    ExternalFlockConflict {
        holder_pids: Vec<u32>,
        reason: String,
    },
}

impl LeaseGateError {
    /// Returns the HTTP status code specified in `daemon-api-v1.md`.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::HumanTokenRequired
            | Self::MissingCallerSessionId
            | Self::LeaseHeldByOther { .. }
            | Self::ExternalFlockConflict { .. } => 403,
            Self::PausedByHumanTakeover | Self::DrainingAtomic { .. } => 423,
            Self::DrainTimeout { .. } => 504,
            Self::NotHumanOwned => 409,
        }
    }

    /// Returns the stable machine error code string.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "ERR_UNAUTHORIZED",
            Self::HumanTokenRequired => "ERR_FORBIDDEN_HUMAN_ONLY",
            Self::MissingCallerSessionId => "ERR_MISSING_CALLER_SESSION",
            Self::LeaseHeldByOther { .. } => "ERR_LEASE_HELD_BY_OTHER",
            Self::PausedByHumanTakeover => "ERR_PAUSED_BY_HUMAN_TAKEOVER",
            Self::DrainingAtomic { .. } => "ERR_DRAINING_ATOMIC",
            Self::DrainTimeout { .. } => "ERR_DRAIN_TIMEOUT",
            Self::NotHumanOwned => "ERR_NOT_HUMAN_OWNED",
            Self::ExternalFlockConflict { .. } => "ERR_EXTERNAL_FLOCK_CONFLICT",
        }
    }

    /// Returns whether callers should treat this failure as retryable.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        matches!(
            self,
            Self::LeaseHeldByOther { .. }
                | Self::ExternalFlockConflict { .. }
                | Self::PausedByHumanTakeover
                | Self::DrainingAtomic { .. }
                | Self::DrainTimeout { .. }
        )
    }

    /// Serializes into the exact HTTP JSON error payload from `daemon-api-v1.md`.
    #[must_use]
    pub fn to_api_error_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.error_code(),
            "message": self.to_string(),
            "retryable": self.retryable(),
        })
    }
}

/// Zero-password handback summary matching `daemon-api-v1.md` Section 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanInterventionSummary {
    pub device_id: String,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub duration_ms: u64,
    pub substate_before: String,
    pub substate_after: String,
    pub non_secret_input_count: u64,
    pub privacy_blanked_intervals: u64,
    pub window_transitions: Vec<String>,
    pub human_note: String,
}

/// Result returned by a non-blocking takeover request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverOutcome {
    pub gate_state: LeaseGateState,
    pub drained_immediately: bool,
    pub active_atomic_ops: usize,
}

/// Combined status snapshot for `GET /api/v1/devices/{id}/takeover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGateStatus {
    pub device_id: String,
    pub gate_state: LeaseGateState,
    pub active_atomic_ops: usize,
    pub external_lease: ExternalLeaseSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_flock: Option<ExternalFlockSnapshot>,
    pub last_summary: Option<HumanInterventionSummary>,
}

#[derive(Debug)]
struct HumanSessionTracker {
    started_at_ms: u64,
    substate_before: String,
    non_secret_input_count: u64,
    privacy_blanked_intervals: u64,
    currently_blanked: bool,
    window_transitions: Vec<String>,
    last_ws_heartbeat: Instant,
}

impl HumanSessionTracker {
    fn new(substate_before: String) -> Self {
        Self {
            started_at_ms: now_epoch_ms(),
            substate_before,
            non_secret_input_count: 0,
            privacy_blanked_intervals: 0,
            currently_blanked: false,
            window_transitions: Vec::new(),
            last_ws_heartbeat: Instant::now(),
        }
    }

    fn finalize(
        self,
        device_id: &str,
        substate_after: String,
        human_note: Option<String>,
    ) -> HumanInterventionSummary {
        let ended_at_ms = now_epoch_ms();
        let duration_ms = ended_at_ms.saturating_sub(self.started_at_ms);
        let redactor = Redactor::new();
        let clean_note = human_note
            .map(|n| redactor.redact_str(&n).0)
            .unwrap_or_default();
        HumanInterventionSummary {
            device_id: device_id.to_owned(),
            started_at_ms: self.started_at_ms,
            ended_at_ms,
            duration_ms,
            substate_before: self.substate_before,
            substate_after,
            non_secret_input_count: self.non_secret_input_count,
            privacy_blanked_intervals: self.privacy_blanked_intervals,
            window_transitions: self.window_transitions,
            human_note: clean_note,
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveAtomicOp {
    op_name: String,
    is_human: bool,
}

#[derive(Debug)]
struct GateInner {
    managed: bool,
    pause_epoch: u64,
    device_id: String,
    state: LeaseGateState,
    active_ai_session: Option<String>,
    active_atomic_ops: HashMap<u64, ActiveAtomicOp>,
    next_op_id: u64,
    pending_substate_before: Option<String>,
    human_session: Option<HumanSessionTracker>,
    last_summary: Option<HumanInterventionSummary>,
    config: LeaseGateConfig,
}

impl GateInner {
    fn maybe_expire_human_ws(&mut self) -> Option<HumanInterventionSummary> {
        if self.managed || self.state != LeaseGateState::HumanOwned {
            return None;
        }
        let expired = self
            .human_session
            .as_ref()
            .is_some_and(|hs| hs.last_ws_heartbeat.elapsed() >= self.config.human_ws_timeout);
        if !expired {
            return None;
        }
        let tracker = self.human_session.take()?;
        let after = tracker.substate_before.clone();
        let summary = tracker.finalize(
            &self.device_id,
            after,
            Some("Auto-released after human WebSocket heartbeat timeout".to_owned()),
        );
        self.last_summary = Some(summary.clone());
        self.state = if self.active_ai_session.is_some() {
            LeaseGateState::AiActive
        } else {
            LeaseGateState::StandaloneIdle
        };
        Some(summary)
    }

    fn first_active_op_name(&self) -> Option<String> {
        self.active_atomic_ops
            .values()
            .next()
            .map(|op| op.op_name.clone())
    }

    fn has_human_atomic_op(&self) -> bool {
        self.active_atomic_ops.values().any(|op| op.is_human)
    }

    fn has_ai_atomic_op(&self) -> bool {
        self.active_atomic_ops.values().any(|op| !op.is_human)
    }
}

/// RAII guard for an in-flight atomic lifecycle transaction (e.g., Fastboot flash, `MS_BIND`).
///
/// Dropping this guard decrements the active atomic counter; if the gate is in `DrainingAtomic`
/// and this was the last active atomic op, the gate immediately transitions to `HumanOwned` and
/// notifies waiting takeover callers.
#[derive(Debug)]
pub struct AtomicOpGuard {
    op_id: u64,
    op_name: String,
    inner: Arc<Mutex<GateInner>>,
    drain_notify: Arc<Notify>,
    released: bool,
}

impl AtomicOpGuard {
    /// Returns the human-readable name of this atomic transaction.
    #[must_use]
    pub fn op_name(&self) -> &str {
        &self.op_name
    }

    /// Explicitly finishes the atomic transaction before scope exit.
    pub fn finish(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut notify_now = false;
        {
            let mut guard = self.inner.lock();
            guard.active_atomic_ops.remove(&self.op_id);
            if guard.active_atomic_ops.is_empty() && guard.state == LeaseGateState::DrainingAtomic {
                let substate_before = guard
                    .pending_substate_before
                    .take()
                    .unwrap_or_else(|| "UNKNOWN".to_owned());
                guard.state = LeaseGateState::HumanOwned;
                guard.human_session = Some(HumanSessionTracker::new(substate_before));
                notify_now = true;
            }
        }
        if notify_now {
            self.drain_notify.notify_waiters();
        }
    }
}

impl Drop for AtomicOpGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Per-device atomic 4-state arbitration gate between AI automation and human interactive control.
pub struct LeaseGate {
    authority: Option<Arc<dyn managed::Authority>>,
    tokens: TokenConfig,
    external_lease: Arc<dyn ExternalLeaseProvider>,
    external_lock_path: Option<PathBuf>,
    strict_external_flock_for_self: bool,
    inner: Arc<Mutex<GateInner>>,
    drain_notify: Arc<Notify>,
}

impl std::fmt::Debug for LeaseGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("LeaseGate")
            .field("device_id", &self.device_id())
            .field("state", &state)
            .finish()
    }
}

impl LeaseGate {
    /// Legacy isolated gate only. Physical deployments must use LeaseGateManager.
    #[must_use]
    pub fn new(
        device_id: impl Into<String>,
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
    ) -> Self {
        Self::with_config(
            device_id,
            tokens,
            external_lease,
            LeaseGateConfig::default(),
        )
    }

    /// Legacy isolated gate with custom timeouts. Never use for managed resources.
    #[must_use]
    pub fn with_config(
        device_id: impl Into<String>,
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
        config: LeaseGateConfig,
    ) -> Self {
        Self {
            authority: None,
            tokens,
            external_lease,
            external_lock_path: None,
            strict_external_flock_for_self: false,
            inner: Arc::new(Mutex::new(GateInner {
                managed: false,
                pause_epoch: 0,
                device_id: device_id.into(),
                state: LeaseGateState::StandaloneIdle,
                active_ai_session: None,
                active_atomic_ops: HashMap::new(),
                next_op_id: 1,
                pending_substate_before: None,
                human_session: None,
                last_summary: None,
                config,
            })),
            drain_notify: Arc::new(Notify::new()),
        }
    }

    /// Attaches an optional external advisory flock path inspected strictly read-only via `/proc/locks`.
    #[must_use]
    pub fn with_external_lock(
        mut self,
        external_lock_path: Option<PathBuf>,
        strict_for_self: bool,
    ) -> Self {
        self.external_lock_path = external_lock_path.filter(|p| !p.as_os_str().is_empty());
        self.strict_external_flock_for_self = strict_for_self;
        self
    }

    /// Returns the device identifier managed by this gate.
    #[must_use]
    pub fn device_id(&self) -> String {
        self.inner.lock().device_id.clone()
    }

    /// Returns the current gate state (evaluating human WS disconnect timeout first).
    #[must_use]
    pub fn state(&self) -> LeaseGateState {
        let mut guard = self.inner.lock();
        let _ = guard.maybe_expire_human_ws();
        guard.state
    }

    /// Returns the token configuration used for bearer authentication.
    #[must_use]
    pub fn tokens(&self) -> &TokenConfig {
        &self.tokens
    }

    /// Checks WS timeout in isolated mode only. Managed pauses require explicit handback.
    pub fn poll_human_timeout(&self) -> Option<HumanInterventionSummary> {
        self.inner.lock().maybe_expire_human_ws()
    }

    /// Marks the AI session as idle when no atomic operations are running.
    pub fn mark_ai_idle(&self) {
        let mut guard = self.inner.lock();
        let _ = guard.maybe_expire_human_ws();
        if guard.state == LeaseGateState::AiActive && guard.active_atomic_ops.is_empty() {
            guard.state = LeaseGateState::StandaloneIdle;
            guard.active_ai_session = None;
        }
    }

    /// Isolated mode only. Authorizes a non-atomic mutation request (`ui-act`, `shell`, etc.).
    ///
    /// - Human callers with valid `human_token` are allowed (unless draining).
    /// - Agent callers are validated against both `LeaseGate` and read-only `ExternalLeaseProvider`.
    pub async fn authorize_mutation(&self, caller: &CallerAuth) -> Result<(), LeaseGateError> {
        self.require_isolated(caller)?;
        match caller {
            CallerAuth::Human { token } => {
                self.verify_human_token(token)?;
                let mut guard = self.inner.lock();
                let _ = guard.maybe_expire_human_ws();
                if guard.state == LeaseGateState::DrainingAtomic {
                    return Err(LeaseGateError::DrainingAtomic {
                        active_op: guard.first_active_op_name(),
                    });
                }
                Ok(())
            }
            CallerAuth::Agent {
                token,
                caller_session_id,
            } => {
                self.verify_agent_caller(token, caller_session_id).await?;
                let mut guard = self.inner.lock();
                let _ = guard.maybe_expire_human_ws();
                match guard.state {
                    LeaseGateState::HumanOwned => Err(LeaseGateError::PausedByHumanTakeover),
                    LeaseGateState::DrainingAtomic => Err(LeaseGateError::DrainingAtomic {
                        active_op: guard.first_active_op_name(),
                    }),
                    LeaseGateState::StandaloneIdle => {
                        if !guard.active_atomic_ops.is_empty() {
                            return Err(LeaseGateError::PausedByHumanTakeover);
                        }
                        guard.state = LeaseGateState::AiActive;
                        guard.active_ai_session = Some(caller_session_id.clone());
                        Ok(())
                    }
                    LeaseGateState::AiActive => {
                        if guard.has_human_atomic_op() {
                            return Err(LeaseGateError::PausedByHumanTakeover);
                        }
                        guard.active_ai_session = Some(caller_session_id.clone());
                        Ok(())
                    }
                }
            }
        }
    }

    /// Isolated mode only. Acquires an RAII [`AtomicOpGuard`] for safe-point-protected lifecycle operations.
    pub async fn begin_atomic_op(
        &self,
        caller: &CallerAuth,
        op_name: impl Into<String>,
    ) -> Result<AtomicOpGuard, LeaseGateError> {
        self.require_isolated(caller)?;
        let op_name = op_name.into();
        let is_human = match caller {
            CallerAuth::Human { token } => {
                self.verify_human_token(token)?;
                true
            }
            CallerAuth::Agent {
                token,
                caller_session_id,
            } => {
                self.verify_agent_caller(token, caller_session_id).await?;
                false
            }
        };

        let op_id = {
            let mut guard = self.inner.lock();
            let _ = guard.maybe_expire_human_ws();
            match caller {
                CallerAuth::Agent {
                    caller_session_id, ..
                } => match guard.state {
                    LeaseGateState::HumanOwned => {
                        return Err(LeaseGateError::PausedByHumanTakeover);
                    }
                    LeaseGateState::DrainingAtomic => {
                        return Err(LeaseGateError::DrainingAtomic {
                            active_op: guard.first_active_op_name(),
                        });
                    }
                    LeaseGateState::StandaloneIdle => {
                        if !guard.active_atomic_ops.is_empty() {
                            return Err(LeaseGateError::PausedByHumanTakeover);
                        }
                        guard.state = LeaseGateState::AiActive;
                        guard.active_ai_session = Some(caller_session_id.clone());
                    }
                    LeaseGateState::AiActive => {
                        if guard.has_human_atomic_op() {
                            return Err(LeaseGateError::PausedByHumanTakeover);
                        }
                        guard.active_ai_session = Some(caller_session_id.clone());
                    }
                },
                CallerAuth::Human { .. } => {
                    if guard.state == LeaseGateState::DrainingAtomic {
                        return Err(LeaseGateError::DrainingAtomic {
                            active_op: guard.first_active_op_name(),
                        });
                    }
                }
            }
            let id = guard.next_op_id;
            guard.next_op_id = guard.next_op_id.saturating_add(1);
            guard.active_atomic_ops.insert(
                id,
                ActiveAtomicOp {
                    op_name: op_name.clone(),
                    is_human,
                },
            );
            id
        };

        Ok(AtomicOpGuard {
            op_id,
            op_name,
            inner: Arc::clone(&self.inner),
            drain_notify: Arc::clone(&self.drain_notify),
            released: false,
        })
    }

    /// Initiates a non-blocking human takeover (`human_token` exclusive).
    ///
    /// Transitions immediately to `HumanOwned` when no atomic transactions are active, or enters
    /// `DrainingAtomic` while waiting for in-flight [`AtomicOpGuard`] instances to finish.
    pub fn request_takeover(
        &self,
        caller: &CallerAuth,
        substate_before: impl Into<String>,
    ) -> Result<TakeoverOutcome, LeaseGateError> {
        self.require_human(caller)?;
        let substate_before = substate_before.into();
        let mut guard = self.inner.lock();
        let _ = guard.maybe_expire_human_ws();

        match guard.state {
            LeaseGateState::HumanOwned => {
                if let Some(ref mut hs) = guard.human_session {
                    hs.last_ws_heartbeat = Instant::now();
                }
                Ok(TakeoverOutcome {
                    gate_state: LeaseGateState::HumanOwned,
                    drained_immediately: true,
                    active_atomic_ops: guard.active_atomic_ops.len(),
                })
            }
            LeaseGateState::DrainingAtomic => Ok(TakeoverOutcome {
                gate_state: LeaseGateState::DrainingAtomic,
                drained_immediately: false,
                active_atomic_ops: guard.active_atomic_ops.len(),
            }),
            LeaseGateState::StandaloneIdle | LeaseGateState::AiActive => {
                guard.pause_epoch = guard.pause_epoch.wrapping_add(1);
                if guard.active_atomic_ops.is_empty() {
                    guard.state = LeaseGateState::HumanOwned;
                    guard.human_session = Some(HumanSessionTracker::new(substate_before));
                    Ok(TakeoverOutcome {
                        gate_state: LeaseGateState::HumanOwned,
                        drained_immediately: true,
                        active_atomic_ops: 0,
                    })
                } else {
                    guard.state = LeaseGateState::DrainingAtomic;
                    guard.pending_substate_before = Some(substate_before);
                    Ok(TakeoverOutcome {
                        gate_state: LeaseGateState::DrainingAtomic,
                        drained_immediately: false,
                        active_atomic_ops: guard.active_atomic_ops.len(),
                    })
                }
            }
        }
    }

    /// Initiates human takeover and asynchronously awaits atomic safe-point drain up to
    /// [`LeaseGateConfig::drain_timeout`].
    pub async fn takeover_and_wait_drain(
        &self,
        caller: &CallerAuth,
        substate_before: impl Into<String>,
    ) -> Result<LeaseGateState, LeaseGateError> {
        let substate_before = substate_before.into();
        let outcome = self.request_takeover(caller, substate_before.clone())?;
        if outcome.gate_state == LeaseGateState::HumanOwned {
            return Ok(LeaseGateState::HumanOwned);
        }

        let (timeout_dur, policy) = {
            let guard = self.inner.lock();
            (
                guard.config.drain_timeout,
                guard.config.drain_timeout_policy,
            )
        };
        let deadline = tokio::time::Instant::now() + timeout_dur;

        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            {
                let guard = self.inner.lock();
                if guard.state == LeaseGateState::HumanOwned {
                    return Ok(LeaseGateState::HumanOwned);
                }
                if guard.state != LeaseGateState::DrainingAtomic {
                    return Ok(guard.state);
                }
                // Register waiter in Tokio Notify while holding `self.inner` mutex so no
                // concurrent `notify_waiters()` after lock release can ever be missed.
                notified.as_mut().enable();
            }

            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let mut should_notify = false;
                let res = {
                    let mut guard = self.inner.lock();
                    if guard.state == LeaseGateState::HumanOwned {
                        Ok(LeaseGateState::HumanOwned)
                    } else if guard.state == LeaseGateState::DrainingAtomic {
                        if guard.managed {
                            return Err(LeaseGateError::DrainTimeout {
                                timeout_ms: u64::try_from(timeout_dur.as_millis())
                                    .unwrap_or(u64::MAX),
                            });
                        }
                        match policy {
                            DrainTimeoutPolicy::RevertToAiActive => {
                                guard.pending_substate_before = None;
                                guard.state = if guard.has_ai_atomic_op()
                                    || guard.active_ai_session.is_some()
                                {
                                    LeaseGateState::AiActive
                                } else {
                                    LeaseGateState::StandaloneIdle
                                };
                                should_notify = true;
                                Err(LeaseGateError::DrainTimeout {
                                    timeout_ms: u64::try_from(timeout_dur.as_millis())
                                        .unwrap_or(u64::MAX),
                                })
                            }
                            DrainTimeoutPolicy::ForceHumanOwned => {
                                let sb = guard
                                    .pending_substate_before
                                    .take()
                                    .unwrap_or(substate_before);
                                guard.state = LeaseGateState::HumanOwned;
                                guard.human_session = Some(HumanSessionTracker::new(sb));
                                should_notify = true;
                                Ok(LeaseGateState::HumanOwned)
                            }
                        }
                    } else {
                        Ok(guard.state)
                    }
                };
                if should_notify {
                    self.drain_notify.notify_waiters();
                }
                return res;
            }
        }
    }

    /// Records a human interactive input event without ever accepting raw keystrokes or text.
    ///
    /// Only inputs occurring while `privacy_blanked == false` increment `non_secret_input_count`.
    pub fn record_human_input(&self, privacy_blanked: bool) {
        let mut guard = self.inner.lock();
        if guard.state == LeaseGateState::HumanOwned
            && let Some(ref mut hs) = guard.human_session
        {
            hs.last_ws_heartbeat = Instant::now();
            if !privacy_blanked && !hs.currently_blanked {
                hs.non_secret_input_count = hs.non_secret_input_count.saturating_add(1);
            }
        }
    }

    /// Updates privacy blanking state during human takeover, counting each entry into a privacy
    /// interval without storing any credential text.
    pub fn record_privacy_state(&self, blanked: bool) {
        let mut guard = self.inner.lock();
        if guard.state == LeaseGateState::HumanOwned
            && let Some(ref mut hs) = guard.human_session
        {
            if blanked && !hs.currently_blanked {
                hs.privacy_blanked_intervals = hs.privacy_blanked_intervals.saturating_add(1);
            }
            hs.currently_blanked = blanked;
        }
    }

    /// Records a foreground window or package transition during human takeover.
    pub fn record_window_transition(&self, window_name: &str) {
        let trimmed = window_name.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self.inner.lock();
        if guard.state == LeaseGateState::HumanOwned
            && let Some(ref mut hs) = guard.human_session
        {
            // Never record window names while a privacy screen is active.
            if hs.currently_blanked {
                return;
            }
            let clean = Redactor::new().redact_str(trimmed).0;
            if hs.window_transitions.last().map(String::as_str) != Some(clean.as_str())
                && hs.window_transitions.len() < MAX_WINDOW_TRANSITIONS
            {
                hs.window_transitions.push(clean);
            }
        }
    }

    /// Refreshes the human WebSocket liveness heartbeat (`human_token` exclusive).
    pub fn human_ws_heartbeat(&self, caller: &CallerAuth) -> Result<(), LeaseGateError> {
        self.require_human(caller)?;
        let mut guard = self.inner.lock();
        if guard.state == LeaseGateState::HumanOwned
            && let Some(ref mut hs) = guard.human_session
        {
            hs.last_ws_heartbeat = Instant::now();
        }
        Ok(())
    }

    /// Hands device control back from human to AI (`human_token` exclusive) and returns a strictly
    /// zero-password [`HumanInterventionSummary`].
    pub fn handback(
        &self,
        caller: &CallerAuth,
        substate_after: impl Into<String>,
        human_note: Option<String>,
    ) -> Result<HumanInterventionSummary, LeaseGateError> {
        self.require_human(caller)?;
        let substate_after = substate_after.into();
        let mut guard = self.inner.lock();
        let _ = guard.maybe_expire_human_ws();
        if guard.managed && !guard.active_atomic_ops.is_empty() {
            return Err(LeaseGateError::DrainingAtomic {
                active_op: guard.first_active_op_name(),
            });
        }
        if guard.state != LeaseGateState::HumanOwned {
            return Err(LeaseGateError::NotHumanOwned);
        }
        let tracker = guard
            .human_session
            .take()
            .ok_or(LeaseGateError::NotHumanOwned)?;
        let summary = tracker.finalize(&guard.device_id, substate_after, human_note);
        guard.last_summary = Some(summary.clone());
        guard.state = if guard.active_ai_session.is_some() {
            LeaseGateState::AiActive
        } else {
            LeaseGateState::StandaloneIdle
        };
        Ok(summary)
    }

    /// Emergency CLI/UI unlock (`human_token` exclusive) to clear `HumanOwned` or `DrainingAtomic`.
    pub fn force_unlock(
        &self,
        caller: &CallerAuth,
        reason: impl Into<String>,
    ) -> Result<Option<HumanInterventionSummary>, LeaseGateError> {
        self.require_human(caller)?;
        self.require_isolated(caller)?;
        let reason = reason.into();
        let mut guard = self.inner.lock();
        guard.pending_substate_before = None;
        guard.active_ai_session = None;
        let summary = if let Some(tracker) = guard.human_session.take() {
            let after = tracker.substate_before.clone();
            let s = tracker.finalize(&guard.device_id, after, Some(reason));
            guard.last_summary = Some(s.clone());
            Some(s)
        } else {
            None
        };
        guard.state = if guard.has_ai_atomic_op() {
            LeaseGateState::AiActive
        } else {
            LeaseGateState::StandaloneIdle
        };
        drop(guard);
        self.drain_notify.notify_waiters();
        Ok(summary)
    }

    /// Returns the combined gate status, external read-only lease state, and latest handback summary.
    pub async fn status(&self, local_session_id: &str) -> LeaseGateStatus {
        let external_lease = if self.inner.lock().managed {
            ExternalLeaseSnapshot {
                state: ExternalLeaseState::ParseErrorFailClosed,
                holder_id: None,
                device_serial: None,
                source_path: None,
                observed_at_ms: now_epoch_ms(),
                reason: Some("managed authority unbound".into()),
            }
        } else {
            match self.external_lease.read_lease(local_session_id).await {
                Ok(snap) => snap,
                Err(err) => ExternalLeaseSnapshot {
                    state: ExternalLeaseState::ParseErrorFailClosed,
                    holder_id: None,
                    device_serial: None,
                    source_path: None,
                    observed_at_ms: now_epoch_ms(),
                    reason: Some(err.to_string()),
                },
            }
        };
        let external_flock = if self.inner.lock().managed {
            None
        } else {
            self.external_lock_path
                .as_deref()
                .map(|p| inspect_external_flock(Some(p)))
        };
        let mut guard = self.inner.lock();
        let _ = guard.maybe_expire_human_ws();
        LeaseGateStatus {
            device_id: guard.device_id.clone(),
            gate_state: guard.state,
            active_atomic_ops: guard.active_atomic_ops.len(),
            external_lease,
            external_flock,
            last_summary: guard.last_summary.clone(),
        }
    }

    fn verify_human_token(&self, token: &str) -> Result<(), LeaseGateError> {
        if !self.tokens.human_token.is_empty()
            && constant_time_eq(token.as_bytes(), self.tokens.human_token.as_bytes())
        {
            return Ok(());
        }
        if !self.tokens.agent_token.is_empty()
            && constant_time_eq(token.as_bytes(), self.tokens.agent_token.as_bytes())
        {
            return Err(LeaseGateError::HumanTokenRequired);
        }
        Err(LeaseGateError::Unauthorized)
    }

    fn require_human(&self, caller: &CallerAuth) -> Result<(), LeaseGateError> {
        match caller {
            CallerAuth::Human { token } => self.verify_human_token(token),
            CallerAuth::Agent { token, .. } => {
                if !self.tokens.agent_token.is_empty()
                    && constant_time_eq(token.as_bytes(), self.tokens.agent_token.as_bytes())
                {
                    Err(LeaseGateError::HumanTokenRequired)
                } else {
                    Err(LeaseGateError::Unauthorized)
                }
            }
        }
    }

    async fn verify_agent_caller(
        &self,
        token: &str,
        caller_session_id: &str,
    ) -> Result<(), LeaseGateError> {
        if self.tokens.agent_token.is_empty()
            || !constant_time_eq(token.as_bytes(), self.tokens.agent_token.as_bytes())
        {
            return Err(LeaseGateError::Unauthorized);
        }
        if caller_session_id.trim().is_empty() {
            return Err(LeaseGateError::MissingCallerSessionId);
        }

        let ext = self
            .external_lease
            .read_lease(caller_session_id)
            .await
            .map_err(|err| LeaseGateError::LeaseHeldByOther {
                holder_id: None,
                reason: format!("external lease provider error (fail-closed): {err}"),
            })?;

        let flock_snap = self
            .external_lock_path
            .as_deref()
            .map(|p| inspect_external_flock(Some(p)));

        match ext.state {
            ExternalLeaseState::Unlocked => {
                if let Some(flock) = flock_snap
                    && (flock.locked || flock.error.is_some())
                {
                    let reason = flock.error.unwrap_or_else(|| {
                        format!(
                            "registry is IDLE while external advisory flock is held by pids {:?}",
                            flock.holder_pids
                        )
                    });
                    return Err(LeaseGateError::ExternalFlockConflict {
                        holder_pids: flock.holder_pids,
                        reason,
                    });
                }
                Ok(())
            }
            ExternalLeaseState::HeldBySelf => {
                if let Some(flock) = flock_snap {
                    if let Some(err_msg) = flock.error {
                        return Err(LeaseGateError::ExternalFlockConflict {
                            holder_pids: flock.holder_pids,
                            reason: err_msg,
                        });
                    }
                    if self.strict_external_flock_for_self && !flock.locked {
                        return Err(LeaseGateError::ExternalFlockConflict {
                            holder_pids: Vec::new(),
                            reason: "strict external flock enforcement: HeldBySelf requires an active external flock".to_owned(),
                        });
                    }
                }
                Ok(())
            }
            ExternalLeaseState::HeldByOther => Err(LeaseGateError::LeaseHeldByOther {
                holder_id: ext.holder_id,
                reason: ext
                    .reason
                    .unwrap_or_else(|| "external lease held by another session".to_owned()),
            }),
            ExternalLeaseState::ParseErrorFailClosed => Err(LeaseGateError::LeaseHeldByOther {
                holder_id: None,
                reason: format!(
                    "external registry fail-closed: {}",
                    ext.reason.unwrap_or_else(|| "parse error".to_owned())
                ),
            }),
        }
    }
}

/// Multi-device registry creating and caching one isolated [`LeaseGate`] per device ID.
pub struct LeaseGateManager {
    mode: LeaseMode,
    tokens: TokenConfig,
    external_lease: Arc<dyn ExternalLeaseProvider>,
    config: LeaseGateConfig,
    external_lock_path: Option<PathBuf>,
    strict_external_flock_for_self: bool,
    gates: RwLock<HashMap<String, Arc<LeaseGate>>>,
}

impl LeaseGateManager {
    /// Managed by default. A legacy provider cannot establish authenticated ownership.
    /// Until the authoritative binding is implemented physical access is denied.
    #[must_use]
    pub fn new(
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
        config: LeaseGateConfig,
    ) -> Self {
        Self {
            tokens,
            external_lease,
            config,
            mode: LeaseMode::Managed,
            external_lock_path: None,
            strict_external_flock_for_self: false,
            gates: RwLock::new(HashMap::new()),
        }
    }

    /// Explicit opt-in for isolated simulations, never selected by request data or I/O failure.
    #[must_use]
    pub fn isolated(
        tokens: TokenConfig,
        external_lease: Arc<dyn ExternalLeaseProvider>,
        config: LeaseGateConfig,
    ) -> Self {
        Self {
            mode: LeaseMode::IsolatedSimulation,
            ..Self::new(tokens, external_lease, config)
        }
    }

    /// Attaches an optional external advisory flock path inspected read-only on authorization and status checks.
    #[must_use]
    pub fn with_external_lock(
        mut self,
        external_lock_path: Option<PathBuf>,
        strict_for_self: bool,
    ) -> Self {
        self.external_lock_path = external_lock_path.filter(|p| !p.as_os_str().is_empty());
        self.strict_external_flock_for_self = strict_for_self;
        self
    }

    /// Returns the [`LeaseGate`] for `device_id`, initializing a fresh `StandaloneIdle` gate if absent.
    #[must_use]
    pub fn gate_for(&self, device_id: &str) -> Arc<LeaseGate> {
        if let Some(existing) = self.gates.read().get(device_id) {
            return Arc::clone(existing);
        }
        let mut map = self.gates.write();
        Arc::clone(map.entry(device_id.to_owned()).or_insert_with(|| {
            let gate = LeaseGate::with_config(
                device_id,
                self.tokens.clone(),
                Arc::clone(&self.external_lease),
                self.config,
            )
            .with_external_lock(
                self.external_lock_path.clone(),
                self.strict_external_flock_for_self,
            );
            gate.inner.lock().managed = self.mode == LeaseMode::Managed;
            Arc::new(gate)
        }))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_watcher::FileRegistryLeaseProvider;
    use crate::test_support::test_state_subdir;
    use std::fs;
    use uniodeck_adapters::StaticUnlockedLeaseProvider;

    fn sample_tokens() -> TokenConfig {
        TokenConfig::new("test_human_tok_0001", "test_agent_tok_0002")
    }

    #[tokio::test]
    async fn enforces_dual_role_auth_and_human_takeover_423() {
        let tokens = sample_tokens();
        let gate = LeaseGate::new(
            "dev-01",
            tokens.clone(),
            Arc::new(StaticUnlockedLeaseProvider),
        );
        let agent = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-ai-1".to_owned(),
        };
        let human = CallerAuth::Human {
            token: tokens.human_token.clone(),
        };

        // Agent cannot invoke takeover/handback/force_unlock (403).
        let err = gate.request_takeover(&agent, "HMOS_ONLINE").unwrap_err();
        assert_eq!(err.http_status(), 403);
        assert_eq!(err.error_code(), "ERR_FORBIDDEN_HUMAN_ONLY");

        // Agent mutation succeeds in StandaloneIdle -> AiActive.
        gate.authorize_mutation(&agent).await.unwrap();
        assert_eq!(gate.state(), LeaseGateState::AiActive);

        // Human takes over immediately when no atomic ops are running.
        let out = gate.request_takeover(&human, "HMOS_ONLINE").unwrap();
        assert_eq!(out.gate_state, LeaseGateState::HumanOwned);
        assert!(out.drained_immediately);

        // AI mutation immediately blocked with 423 ERR_PAUSED_BY_HUMAN_TAKEOVER.
        let blocked = gate.authorize_mutation(&agent).await.unwrap_err();
        assert_eq!(blocked.http_status(), 423);
        assert_eq!(blocked.error_code(), "ERR_PAUSED_BY_HUMAN_TAKEOVER");

        // Track non-secret inputs, privacy intervals, and verify password in note is redacted.
        gate.record_human_input(false);
        gate.record_human_input(false);
        gate.record_privacy_state(true);
        gate.record_human_input(false); // suppressed because privacy is active
        gate.record_human_input(true); // suppressed
        gate.record_window_transition("com.ohos.secretpin"); // suppressed while blanked
        gate.record_privacy_state(false);
        gate.record_window_transition("com.ohos.settings");

        let summary = gate
            .handback(
                &human,
                "HMOS_ONLINE",
                Some("Checked wifi password=SuperSecret123".to_owned()),
            )
            .unwrap();
        assert_eq!(summary.non_secret_input_count, 2);
        assert_eq!(summary.privacy_blanked_intervals, 1);
        assert_eq!(summary.window_transitions, vec!["com.ohos.settings"]);
        assert!(!summary.human_note.contains("SuperSecret123"));
        assert!(summary.human_note.contains("[REDACTED:PASSWORD]"));

        // AI mutation resumes after handback.
        gate.authorize_mutation(&agent).await.unwrap();
    }

    #[tokio::test]
    async fn atomic_op_guard_drains_cleanly_before_human_owned() {
        let tokens = sample_tokens();
        let gate = Arc::new(LeaseGate::with_config(
            "dev-02",
            tokens.clone(),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig {
                drain_timeout: Duration::from_secs(2),
                human_ws_timeout: Duration::from_secs(60),
                drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
            },
        ));
        let agent = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-flash".to_owned(),
        };
        let human = CallerAuth::Human {
            token: tokens.human_token.clone(),
        };

        let guard = gate.begin_atomic_op(&agent, "flash_super").await.unwrap();
        let gate_takeover = Arc::clone(&gate);
        let human_clone = human.clone();
        let waiter = tokio::spawn(async move {
            gate_takeover
                .takeover_and_wait_drain(&human_clone, "FASTBOOT_BOOTLOADER")
                .await
        });

        // Wait until gate enters DrainingAtomic.
        for _ in 0..40 {
            if gate.state() == LeaseGateState::DrainingAtomic {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gate.state(), LeaseGateState::DrainingAtomic);

        // Concurrent AI request during DrainingAtomic gets 423 ERR_DRAINING_ATOMIC.
        let draining_err = gate.authorize_mutation(&agent).await.unwrap_err();
        assert_eq!(draining_err.http_status(), 423);
        assert_eq!(draining_err.error_code(), "ERR_DRAINING_ATOMIC");

        // Dropping RAII guard completes safe-point drain -> transitions to HumanOwned.
        drop(guard);
        let final_state = waiter.await.unwrap().unwrap();
        assert_eq!(final_state, LeaseGateState::HumanOwned);
    }

    #[tokio::test]
    async fn drain_timeout_and_human_ws_timeout_prevent_deadlocks() {
        let tokens = sample_tokens();
        let gate = LeaseGate::with_config(
            "dev-03",
            tokens.clone(),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig {
                drain_timeout: Duration::from_millis(40),
                human_ws_timeout: Duration::from_millis(60),
                drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
            },
        );
        let agent = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-long".to_owned(),
        };
        let human = CallerAuth::Human {
            token: tokens.human_token.clone(),
        };

        // 1. Drain timeout reverts safely while atomic op is still held.
        let guard = gate.begin_atomic_op(&agent, "long_flash").await.unwrap();
        let err = gate
            .takeover_and_wait_drain(&human, "FASTBOOT_BOOTLOADER")
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "ERR_DRAIN_TIMEOUT");
        assert_eq!(gate.state(), LeaseGateState::AiActive);
        drop(guard);

        // 2. Human WS disconnect auto-releases HumanOwned after timeout.
        gate.request_takeover(&human, "HMOS_ONLINE").unwrap();
        assert_eq!(gate.state(), LeaseGateState::HumanOwned);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let auto_summary = gate
            .poll_human_timeout()
            .expect("expected auto-release summary");
        assert!(auto_summary.human_note.contains("Auto-released"));
        assert_ne!(gate.state(), LeaseGateState::HumanOwned);
        gate.authorize_mutation(&agent).await.unwrap();
    }

    #[tokio::test]
    async fn external_lease_held_by_other_and_fail_closed_return_403() {
        let dir = test_state_subdir("lease_gate_ext");
        let reg_path = dir.path().join("SESSION-REGISTRY.md");
        fs::write(
            &reg_path,
            "## 独占资源租约\n| 字段 | 当前值 |\n| --- | --- |\n| **锁状态** | `LOCKED` |\n| **持锁会话** | `sess-owner` |\n",
        )
        .unwrap();

        let tokens = sample_tokens();
        let gate = LeaseGate::new(
            "dev-04",
            tokens.clone(),
            Arc::new(FileRegistryLeaseProvider::new(&reg_path)),
        );

        let other = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-intruder".to_owned(),
        };
        let err = gate.authorize_mutation(&other).await.unwrap_err();
        assert_eq!(err.http_status(), 403);
        assert_eq!(err.error_code(), "ERR_LEASE_HELD_BY_OTHER");

        let owner = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-owner".to_owned(),
        };
        gate.authorize_mutation(&owner).await.unwrap();

        // Corrupt the registry -> Fail-Closed blocks even previous owner with 403.
        fs::write(&reg_path, "corrupted non-markdown content").unwrap();
        let err_fc = gate.authorize_mutation(&owner).await.unwrap_err();
        assert_eq!(err_fc.http_status(), 403);
        assert_eq!(err_fc.error_code(), "ERR_LEASE_HELD_BY_OTHER");
    }

    #[tokio::test]
    async fn per_device_manager_isolates_devices_and_handles_100_concurrent_requests() {
        let tokens = sample_tokens();
        assert_eq!(
            tokens
                .authenticate_bearer("wrong", None)
                .unwrap_err()
                .http_status(),
            401
        );
        assert_eq!(
            tokens
                .authenticate_bearer(&tokens.agent_token, None)
                .unwrap_err()
                .http_status(),
            403
        );

        let mgr = LeaseGateManager::isolated(
            tokens.clone(),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
        );
        let gate_a = mgr.gate_for("dev-A");
        let gate_b = mgr.gate_for("dev-B");
        let human = CallerAuth::Human {
            token: tokens.human_token.clone(),
        };
        let agent = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-conc".to_owned(),
        };

        // Taking over dev-A must block AI on dev-A (423) while dev-B stays unblocked.
        gate_a.request_takeover(&human, "HMOS_ONLINE").unwrap();
        gate_b.authorize_mutation(&agent).await.unwrap();

        let mut tasks = Vec::new();
        for _ in 0..100 {
            let ga = Arc::clone(&gate_a);
            let ag = agent.clone();
            tasks.push(tokio::spawn(
                async move { ga.authorize_mutation(&ag).await },
            ));
        }
        for t in tasks {
            let err = t.await.unwrap().unwrap_err();
            assert_eq!(err.http_status(), 423);
            assert_eq!(err.error_code(), "ERR_PAUSED_BY_HUMAN_TAKEOVER");
        }

        // Handback JSON schema check (zero password data).
        let summary = gate_a.handback(&human, "HMOS_ONLINE", None).unwrap();
        let val = serde_json::to_value(&summary).unwrap();
        for key in [
            "device_id",
            "started_at_ms",
            "ended_at_ms",
            "duration_ms",
            "substate_before",
            "substate_after",
            "non_secret_input_count",
            "privacy_blanked_intervals",
            "window_transitions",
            "human_note",
        ] {
            assert!(val.get(key).is_some(), "missing summary field '{key}'");
        }
    }

    #[tokio::test]
    async fn debug_masks_tokens_human_atomic_blocks_ai_and_notify_never_loses_wakeup() {
        let tokens = TokenConfig::new("super_secret_human_tok_999", "super_secret_agent_tok_888");
        let dbg_tok = format!("{tokens:?}");
        assert!(dbg_tok.contains("[REDACTED]"));
        assert!(!dbg_tok.contains("super_secret_human_tok_999"));
        assert!(!dbg_tok.contains("super_secret_agent_tok_888"));

        let human = CallerAuth::Human {
            token: tokens.human_token.clone(),
        };
        let agent = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "sess-racer".to_owned(),
        };
        assert!(!format!("{human:?}").contains("super_secret_human_tok_999"));
        assert!(format!("{human:?}").contains("[REDACTED]"));
        assert!(!format!("{agent:?}").contains("super_secret_agent_tok_888"));
        assert!(format!("{agent:?}").contains("[REDACTED]"));
        assert!(format!("{agent:?}").contains("sess-racer"));

        // 1. Human `begin_atomic_op` in StandaloneIdle MUST block concurrent AI until dropped.
        let gate = Arc::new(LeaseGate::with_config(
            "dev-human-atomic",
            tokens.clone(),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig {
                drain_timeout: Duration::from_secs(2),
                human_ws_timeout: Duration::from_secs(60),
                drain_timeout_policy: DrainTimeoutPolicy::RevertToAiActive,
            },
        ));
        assert_eq!(gate.state(), LeaseGateState::StandaloneIdle);
        let h_guard = gate
            .begin_atomic_op(&human, "human_flash_op")
            .await
            .expect("human acquires atomic op in StandaloneIdle");
        let blocked_mut = gate.authorize_mutation(&agent).await.unwrap_err();
        assert_eq!(blocked_mut, LeaseGateError::PausedByHumanTakeover);
        let blocked_atomic = gate.begin_atomic_op(&agent, "ai_op").await.unwrap_err();
        assert_eq!(blocked_atomic, LeaseGateError::PausedByHumanTakeover);
        assert_eq!(gate.state(), LeaseGateState::StandaloneIdle);
        drop(h_guard);
        gate.authorize_mutation(&agent)
            .await
            .expect("AI allowed once human atomic ops drain");
        assert_eq!(gate.state(), LeaseGateState::AiActive);

        // 2. force_unlock clears active_ai_session and returns to StandaloneIdle.
        gate.request_takeover(&human, "HMOS_ONLINE")
            .expect("takeover");
        gate.force_unlock(&human, "emergency_reset")
            .expect("force_unlock");
        assert_eq!(gate.state(), LeaseGateState::StandaloneIdle);
        assert!(gate.inner.lock().active_ai_session.is_none());

        // 3. Tight race between AtomicOpGuard drop and takeover_and_wait_drain must NEVER hang.
        for _ in 0..120 {
            let g = gate
                .begin_atomic_op(&agent, "tight_op")
                .await
                .expect("acquire tight op");
            let gate_c = Arc::clone(&gate);
            let human_c = human.clone();
            let waiter = tokio::spawn(async move {
                gate_c
                    .takeover_and_wait_drain(&human_c, "HMOS_ONLINE")
                    .await
            });
            tokio::task::yield_now().await;
            drop(g);
            let st = tokio::time::timeout(Duration::from_millis(500), waiter)
                .await
                .expect("drain wakeup must never be lost")
                .expect("join")
                .expect("drain ok");
            assert_eq!(st, LeaseGateState::HumanOwned);
            gate.handback(&human, "HMOS_ONLINE", None)
                .expect("handback");
        }

        // 4. RevertToAiActive & ForceHumanOwned timeout policies both notify concurrent waiters.
        let gate_force = Arc::new(LeaseGate::with_config(
            "dev-force-timeout",
            tokens,
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig {
                drain_timeout: Duration::from_millis(30),
                human_ws_timeout: Duration::from_secs(60),
                drain_timeout_policy: DrainTimeoutPolicy::ForceHumanOwned,
            },
        ));
        let held = gate_force
            .begin_atomic_op(&agent, "stuck_op")
            .await
            .expect("held op");
        let gf1 = Arc::clone(&gate_force);
        let gf2 = Arc::clone(&gate_force);
        let h1 = human.clone();
        let h2 = human.clone();
        let t1 = tokio::spawn(async move { gf1.takeover_and_wait_drain(&h1, "HMOS_ONLINE").await });
        let t2 = tokio::spawn(async move { gf2.takeover_and_wait_drain(&h2, "HMOS_ONLINE").await });
        let (r1, r2) = tokio::time::timeout(Duration::from_millis(500), async {
            (t1.await.expect("j1"), t2.await.expect("j2"))
        })
        .await
        .expect("both force-timeout waiters must wake promptly");
        assert_eq!(r1.expect("r1"), LeaseGateState::HumanOwned);
        assert_eq!(r2.expect("r2"), LeaseGateState::HumanOwned);
        drop(held);
    }
}

#[cfg(test)]
mod g6_regression {
    use super::*;
    use crate::registry_watcher::parse_session_registry;
    use uniodeck_adapters::StaticUnlockedLeaseProvider;

    #[test]
    fn suffix_is_not_holder() {
        let id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let doc = format!(
            "## 独占设备与环境锁\n\n| 锁状态 | 持锁会话 | 设备 |\n| --- | --- | --- |\n| 占用 | alpha:{id} | DEV |\n"
        );
        assert_ne!(
            parse_session_registry(&doc, id, None).state,
            ExternalLeaseState::HeldBySelf
        );
    }

    #[tokio::test]
    async fn unbound_manager_zero_touches() {
        let mgr = LeaseGateManager::new(
            TokenConfig::new("human", "agent"),
            Arc::new(StaticUnlockedLeaseProvider),
            LeaseGateConfig::default(),
        );
        let gate = mgr.gate_for("DEV");
        let human = CallerAuth::Human {
            token: "human".into(),
        };
        let agent = CallerAuth::Agent {
            token: "agent".into(),
            caller_session_id: "alpha:claimed".into(),
        };
        let mut touches = 0;
        for caller in [&agent, &human] {
            if gate.authorize_mutation(caller).await.is_ok() {
                touches += 1;
            }
            if let Ok(_guard) = gate.begin_atomic_op(caller, "probe").await {
                touches += 1;
            }
        }
        assert_eq!(touches, 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn collaborative_flock_gate_blocks_idle_conflict_and_reports_pids_on_held_by_self() {
        use crate::registry_watcher::FileRegistryLeaseProvider;
        use crate::test_support::test_state_subdir;
        use std::fs;
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let dir = test_state_subdir("lease_gate_flock");
        let reg_path = dir.path().join("SESSION-REGISTRY.md");
        let lock_path = dir.path().join("collab.lock");
        fs::write(&lock_path, b"").unwrap();
        fs::write(&reg_path, include_str!("../tests/fixtures/kettu_idle.md")).unwrap();

        let py_script = r#"
import fcntl, sys
f = open(sys.argv[1], "r+")
fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
print("LOCKED", flush=True)
sys.stdin.read()
"#;
        let mut child = Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .arg(&lock_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn flock child");
        let child_pid = child.id();
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("read LOCKED");
        assert_eq!(line.trim(), "LOCKED");

        let tokens = TokenConfig::new("h_tok", "a_tok");
        let mgr = LeaseGateManager::isolated(
            tokens.clone(),
            Arc::new(FileRegistryLeaseProvider::new(&reg_path)),
            LeaseGateConfig::default(),
        )
        .with_external_lock(Some(lock_path.clone()), false);
        let gate = mgr.gate_for("dev-flock");

        let self_caller = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "kettu:11111111-2222-4333-8444-555555555555".to_owned(),
        };

        // 1. IDLE registry + active external flock MUST Fail-Closed with ERR_EXTERNAL_FLOCK_CONFLICT.
        let err = gate.authorize_mutation(&self_caller).await.unwrap_err();
        assert_eq!(err.http_status(), 403);
        assert_eq!(err.error_code(), "ERR_EXTERNAL_FLOCK_CONFLICT");
        match err {
            LeaseGateError::ExternalFlockConflict { holder_pids, .. } => {
                assert!(holder_pids.contains(&child_pid));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        // 2. HeldBySelf + active flock allows mutation and records holder_pids in status().
        fs::write(
            &reg_path,
            include_str!("../tests/fixtures/kettu_live_lock.md"),
        )
        .unwrap();
        gate.authorize_mutation(&self_caller).await.unwrap();
        let st = gate
            .status("kettu:11111111-2222-4333-8444-555555555555")
            .await;
        let flock_st = st.external_flock.expect("external_flock status");
        assert!(flock_st.locked);
        assert!(flock_st.holder_pids.contains(&child_pid));

        // 3. HeldByOther MUST still block with ERR_LEASE_HELD_BY_OTHER even when flock is held.
        let other_caller = CallerAuth::Agent {
            token: tokens.agent_token.clone(),
            caller_session_id: "kettu:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
        };
        let err_other = gate.authorize_mutation(&other_caller).await.unwrap_err();
        assert_eq!(err_other.error_code(), "ERR_LEASE_HELD_BY_OTHER");

        // 4. ParseErrorFailClosed MUST still block with ERR_LEASE_HELD_BY_OTHER.
        fs::write(
            &reg_path,
            include_str!("../tests/fixtures/kettu_corrupt.md"),
        )
        .unwrap();
        let err_parse = gate.authorize_mutation(&self_caller).await.unwrap_err();
        assert_eq!(err_parse.error_code(), "ERR_LEASE_HELD_BY_OTHER");

        // 5. Strict HeldBySelf validation: after flock releases, non-strict passes while strict blocks.
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        fs::write(
            &reg_path,
            include_str!("../tests/fixtures/kettu_live_lock.md"),
        )
        .unwrap();
        gate.authorize_mutation(&self_caller).await.unwrap();

        let strict_gate = LeaseGateManager::isolated(
            tokens,
            Arc::new(FileRegistryLeaseProvider::new(&reg_path)),
            LeaseGateConfig::default(),
        )
        .with_external_lock(Some(lock_path), true)
        .gate_for("dev-flock-strict");
        let strict_err = strict_gate
            .authorize_mutation(&self_caller)
            .await
            .unwrap_err();
        assert_eq!(strict_err.error_code(), "ERR_EXTERNAL_FLOCK_CONFLICT");
    }
}
