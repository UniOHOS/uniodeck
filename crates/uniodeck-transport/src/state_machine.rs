//! Full 12-state (+ Unknown) device lifecycle FSM, transition timeline, and per-device
//! async transport mutex to prevent background probes from colliding with active flash ops.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, watch};
use uniodeck_proto::DeviceSubstate;

/// Default timeout for `SUBSTATE_REBOOTING_WAIT` before auto-transitioning to `SUBSTATE_ERROR`.
pub const DEFAULT_REBOOT_WAIT_TIMEOUT: Duration = Duration::from_secs(180);

/// Default maximum number of transition records kept in memory per device.
pub const DEFAULT_TIMELINE_CAPACITY: usize = 1024;

/// Every variant of [`DeviceSubstate`] in protocol numeric order (`0..=12`).
pub const ALL_SUBSTATES: [DeviceSubstate; 13] = [
    DeviceSubstate::SubstateUnknown,
    DeviceSubstate::SubstateOffline,
    DeviceSubstate::SubstateOfflineCharging,
    DeviceSubstate::SubstateFastbootBootloader,
    DeviceSubstate::SubstateFastbootd,
    DeviceSubstate::SubstateStage1Acm,
    DeviceSubstate::SubstateRecovery,
    DeviceSubstate::SubstateRebootingWait,
    DeviceSubstate::SubstateHmosUnauthorized,
    DeviceSubstate::SubstateHmosDeploying,
    DeviceSubstate::SubstateHmosOnline,
    DeviceSubstate::SubstateHmosUsbAbsentWifiOnly,
    DeviceSubstate::SubstateError,
];

/// Errors returned by [`DeviceStateMachine`] and [`DeviceLifecycleHandle`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StateMachineError {
    #[error("illegal lifecycle transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: DeviceSubstate,
        to: DeviceSubstate,
    },

    #[error("timed out waiting for substate {target:?} after {timeout_ms} ms (last={current:?})")]
    WaitTimeout {
        target: DeviceSubstate,
        current: DeviceSubstate,
        timeout_ms: u64,
    },

    #[error("state watch channel closed before reaching {target:?}")]
    WatchClosed { target: DeviceSubstate },
}

/// Returns the complete static slice of legal destination substates reachable from `from`.
#[must_use]
pub const fn allowed_transitions(from: DeviceSubstate) -> &'static [DeviceSubstate] {
    use DeviceSubstate::*;
    match from {
        SubstateUnknown => &[
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateRebootingWait,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateHmosUsbAbsentWifiOnly,
            SubstateError,
        ],
        SubstateOffline => &[
            SubstateOfflineCharging,
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateHmosUsbAbsentWifiOnly,
            SubstateError,
        ],
        SubstateOfflineCharging => &[
            SubstateOffline,
            SubstateFastbootBootloader,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateRebootingWait,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateError,
        ],
        SubstateFastbootBootloader => &[
            SubstateFastbootd,
            SubstateRebootingWait,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateFastbootd => &[
            SubstateFastbootBootloader,
            SubstateRebootingWait,
            SubstateRecovery,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateStage1Acm => &[
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateRecovery,
            SubstateRebootingWait,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateOffline,
            SubstateError,
        ],
        SubstateRecovery => &[
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateStage1Acm,
            SubstateRebootingWait,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateRebootingWait => &[
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateHmosUsbAbsentWifiOnly,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateHmosUnauthorized => &[
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateRebootingWait,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateHmosDeploying => &[
            SubstateHmosOnline,
            SubstateHmosUnauthorized,
            SubstateRebootingWait,
            SubstateOffline,
            SubstateError,
        ],
        SubstateHmosOnline => &[
            SubstateHmosUsbAbsentWifiOnly,
            SubstateHmosDeploying,
            SubstateHmosUnauthorized,
            SubstateRebootingWait,
            SubstateFastbootBootloader,
            SubstateRecovery,
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateError,
        ],
        SubstateHmosUsbAbsentWifiOnly => &[
            SubstateHmosOnline,
            SubstateHmosDeploying,
            SubstateRebootingWait,
            SubstateOffline,
            SubstateError,
        ],
        SubstateError => &[
            SubstateOffline,
            SubstateOfflineCharging,
            SubstateFastbootBootloader,
            SubstateFastbootd,
            SubstateStage1Acm,
            SubstateRecovery,
            SubstateRebootingWait,
            SubstateHmosUnauthorized,
            SubstateHmosDeploying,
            SubstateHmosOnline,
            SubstateHmosUsbAbsentWifiOnly,
        ],
    }
}

/// Returns `true` if `from -> to` is an explicitly permitted lifecycle edge.
#[must_use]
pub fn is_valid_transition(from: DeviceSubstate, to: DeviceSubstate) -> bool {
    if from == to {
        return false;
    }
    allowed_transitions(from).contains(&to)
}

/// Returns current wall-clock UTC epoch milliseconds.
#[must_use]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Immutable timeline entry recorded for every state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransitionRecord {
    pub seq: u64,
    pub from: DeviceSubstate,
    pub to: DeviceSubstate,
    #[serde(default)]
    pub ingest_mono_us: u64,
    pub timestamp_ms: u64,
    pub duration_in_prev_ms: u64,
    pub reason: String,
}

/// Deterministic lifecycle finite state machine for a single managed device.
#[derive(Debug, Clone)]
pub struct DeviceStateMachine {
    device_id: String,
    current: DeviceSubstate,
    entered_current_at_ms: u64,
    reboot_wait_started_at_ms: Option<u64>,
    reboot_wait_timeout: Duration,
    next_seq: u64,
    max_history: usize,
    timeline: VecDeque<StateTransitionRecord>,
}

impl DeviceStateMachine {
    /// Creates a new FSM starting in `SubstateUnknown` with the spec default 180s reboot timeout.
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        Self::with_initial_state(device_id, DeviceSubstate::SubstateUnknown, now_epoch_ms())
    }

    /// Creates a new FSM starting at an explicit initial state and deterministic timestamp.
    #[must_use]
    pub fn with_initial_state(
        device_id: impl Into<String>,
        initial: DeviceSubstate,
        now_ms: u64,
    ) -> Self {
        let reboot_wait_started_at_ms = if initial == DeviceSubstate::SubstateRebootingWait {
            Some(now_ms)
        } else {
            None
        };
        Self {
            device_id: device_id.into(),
            current: initial,
            entered_current_at_ms: now_ms,
            reboot_wait_started_at_ms,
            reboot_wait_timeout: DEFAULT_REBOOT_WAIT_TIMEOUT,
            next_seq: 1,
            max_history: DEFAULT_TIMELINE_CAPACITY,
            timeline: VecDeque::new(),
        }
    }

    /// Overrides the `SUBSTATE_REBOOTING_WAIT` timeout duration.
    #[must_use]
    pub fn with_reboot_timeout(mut self, timeout: Duration) -> Self {
        self.reboot_wait_timeout = timeout;
        self
    }

    /// Overrides the bounded in-memory timeline capacity (minimum 1).
    #[must_use]
    pub fn with_max_history(mut self, max_history: usize) -> Self {
        self.max_history = max_history.max(1);
        while self.timeline.len() > self.max_history {
            self.timeline.pop_front();
        }
        self
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub const fn state(&self) -> DeviceSubstate {
        self.current
    }

    #[must_use]
    pub const fn entered_current_at_ms(&self) -> u64 {
        self.entered_current_at_ms
    }

    #[must_use]
    pub const fn reboot_timeout(&self) -> Duration {
        self.reboot_wait_timeout
    }

    /// Returns the full bounded transition timeline in oldest-to-newest order.
    #[must_use]
    pub fn timeline(&self) -> Vec<StateTransitionRecord> {
        self.timeline.iter().cloned().collect()
    }

    /// Returns the most recent transition record, if any.
    #[must_use]
    pub fn last_transition(&self) -> Option<&StateTransitionRecord> {
        self.timeline.back()
    }

    /// Transitions to `to` using the current wall-clock timestamp.
    pub fn transition(
        &mut self,
        to: DeviceSubstate,
        reason: impl Into<String>,
    ) -> Result<StateTransitionRecord, StateMachineError> {
        self.transition_at(to, now_epoch_ms(), reason)
    }

    /// Transitions to `to` at an explicit monotonic/epoch timestamp in milliseconds.
    pub fn transition_at(
        &mut self,
        to: DeviceSubstate,
        now_ms: u64,
        reason: impl Into<String>,
    ) -> Result<StateTransitionRecord, StateMachineError> {
        let from = self.current;
        if !is_valid_transition(from, to) {
            return Err(StateMachineError::InvalidTransition { from, to });
        }
        let duration_in_prev_ms = now_ms.saturating_sub(self.entered_current_at_ms);
        let record = StateTransitionRecord {
            seq: self.next_seq,
            from,
            to,
            ingest_mono_us: uniodeck_proto::ingest_now_us(),
            timestamp_ms: now_ms,
            duration_in_prev_ms,
            reason: reason.into(),
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.current = to;
        self.entered_current_at_ms = now_ms;
        self.reboot_wait_started_at_ms = if to == DeviceSubstate::SubstateRebootingWait {
            Some(now_ms)
        } else {
            None
        };

        if self.timeline.len() >= self.max_history {
            self.timeline.pop_front();
        }
        self.timeline.push_back(record.clone());
        Ok(record)
    }

    /// Idempotent probe reconciliation: returns `Ok(None)` if `observed == current`,
    /// otherwise validates and records the state transition.
    pub fn reconcile_at(
        &mut self,
        observed: DeviceSubstate,
        now_ms: u64,
        reason: impl Into<String>,
    ) -> Result<Option<StateTransitionRecord>, StateMachineError> {
        if observed == self.current {
            return Ok(None);
        }
        self.transition_at(observed, now_ms, reason).map(Some)
    }

    /// Returns remaining milliseconds before `SUBSTATE_REBOOTING_WAIT` expires, if active.
    #[must_use]
    pub fn remaining_reboot_wait_ms(&self, now_ms: u64) -> Option<u64> {
        let started = self.reboot_wait_started_at_ms?;
        let timeout_ms = u64::try_from(self.reboot_wait_timeout.as_millis()).unwrap_or(u64::MAX);
        let elapsed = now_ms.saturating_sub(started);
        Some(timeout_ms.saturating_sub(elapsed))
    }

    /// Checks whether `SUBSTATE_REBOOTING_WAIT` has exceeded its timeout at `now_ms`.
    ///
    /// If expired, automatically transitions the FSM to `SUBSTATE_ERROR` and returns the record.
    pub fn check_reboot_timeout_at(&mut self, now_ms: u64) -> Option<StateTransitionRecord> {
        if self.current != DeviceSubstate::SubstateRebootingWait {
            return None;
        }
        let started = self.reboot_wait_started_at_ms?;
        let timeout_ms = u64::try_from(self.reboot_wait_timeout.as_millis()).unwrap_or(u64::MAX);
        let elapsed = now_ms.saturating_sub(started);
        if elapsed < timeout_ms {
            return None;
        }
        let reason = format!(
            "rebooting_wait timed out after {} ms (limit {} ms)",
            elapsed, timeout_ms
        );
        self.transition_at(DeviceSubstate::SubstateError, now_ms, reason)
            .ok()
    }

    /// Wall-clock convenience wrapper around [`Self::check_reboot_timeout_at`].
    pub fn check_reboot_timeout(&mut self) -> Option<StateTransitionRecord> {
        self.check_reboot_timeout_at(now_epoch_ms())
    }
}

/// Diagnostic metadata identifying which transport operation currently holds a device mutex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportLockHolder {
    pub operation: String,
    pub acquired_at_ms: u64,
}

/// RAII guard for a per-device async transport mutex.
///
/// Clears holder diagnostic metadata immediately on drop before releasing the async lock.
pub struct TransportLeaseGuard {
    _guard: OwnedMutexGuard<()>,
    holder_slot: Arc<SyncMutex<Option<TransportLockHolder>>>,
    holder: TransportLockHolder,
}

impl TransportLeaseGuard {
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.holder.operation
    }

    #[must_use]
    pub const fn acquired_at_ms(&self) -> u64 {
        self.holder.acquired_at_ms
    }
}

impl Drop for TransportLeaseGuard {
    fn drop(&mut self) {
        let mut slot = self.holder_slot.lock();
        *slot = None;
    }
}

/// Per-device async transport mutex preventing background probes from colliding with active
/// Fastboot flashes, Stage-1 serial I/O, or Recovery sessions.
#[derive(Debug, Clone)]
pub struct DeviceTransportLock {
    device_id: String,
    mutex: Arc<AsyncMutex<()>>,
    holder: Arc<SyncMutex<Option<TransportLockHolder>>>,
}

impl DeviceTransportLock {
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            mutex: Arc::new(AsyncMutex::new(())),
            holder: Arc::new(SyncMutex::new(None)),
        }
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Acquires the device transport mutex asynchronously (FIFO fair across waiters).
    pub async fn acquire(&self, operation: impl Into<String>) -> TransportLeaseGuard {
        let guard = Arc::clone(&self.mutex).lock_owned().await;
        let holder = TransportLockHolder {
            operation: operation.into(),
            acquired_at_ms: now_epoch_ms(),
        };
        *self.holder.lock() = Some(holder.clone());
        TransportLeaseGuard {
            _guard: guard,
            holder_slot: Arc::clone(&self.holder),
            holder,
        }
    }

    /// Non-blocking acquisition intended for periodic background probes so they yield
    /// cleanly whenever a critical operation (e.g. `fastboot flash`) holds the device.
    #[must_use]
    pub fn try_acquire(&self, operation: impl Into<String>) -> Option<TransportLeaseGuard> {
        let guard = Arc::clone(&self.mutex).try_lock_owned().ok()?;
        let holder = TransportLockHolder {
            operation: operation.into(),
            acquired_at_ms: now_epoch_ms(),
        };
        *self.holder.lock() = Some(holder.clone());
        Some(TransportLeaseGuard {
            _guard: guard,
            holder_slot: Arc::clone(&self.holder),
            holder,
        })
    }

    /// Returns metadata for the operation currently holding this device's transport lock.
    #[must_use]
    pub fn current_holder(&self) -> Option<TransportLockHolder> {
        self.holder.lock().clone()
    }

    /// Returns `true` if a task currently holds the transport lock.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.holder.lock().is_some()
    }
}

/// Thread-safe registry mapping `device_id` to its dedicated [`DeviceTransportLock`].
#[derive(Debug, Default)]
pub struct DeviceTransportLockRegistry {
    locks: RwLock<HashMap<String, Arc<DeviceTransportLock>>>,
}

impl DeviceTransportLockRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the existing transport lock for `device_id`, creating one if absent.
    #[must_use]
    pub fn lock_for(&self, device_id: &str) -> Arc<DeviceTransportLock> {
        if let Some(existing) = self.locks.read().get(device_id) {
            return Arc::clone(existing);
        }
        let mut write = self.locks.write();
        Arc::clone(
            write
                .entry(device_id.to_owned())
                .or_insert_with(|| Arc::new(DeviceTransportLock::new(device_id))),
        )
    }

    /// Removes a device lock entry when a device is permanently forgotten.
    pub fn remove(&self, device_id: &str) -> bool {
        self.locks.write().remove(device_id).is_some()
    }
}

/// Shared concurrent lifecycle handle pairing [`DeviceStateMachine`], [`DeviceTransportLock`],
/// and a `watch` notification stream for async `wait_for_substate` callers.
#[derive(Clone)]
pub struct DeviceLifecycleHandle {
    // Only writers take this lock, through publication. A watch Ref may
    // delay publication, but its holder must still be able to read the FSM.
    publish: Arc<SyncMutex<()>>,
    fsm: Arc<SyncMutex<DeviceStateMachine>>,
    transport_lock: Arc<DeviceTransportLock>,
    state_tx: Arc<watch::Sender<DeviceSubstate>>,
}

impl DeviceLifecycleHandle {
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        let id = device_id.into();
        let fsm = DeviceStateMachine::new(id.clone());
        let initial = fsm.state();
        let (tx, _rx) = watch::channel(initial);
        Self {
            publish: Arc::new(SyncMutex::new(())),
            fsm: Arc::new(SyncMutex::new(fsm)),
            transport_lock: Arc::new(DeviceTransportLock::new(id)),
            state_tx: Arc::new(tx),
        }
    }

    #[must_use]
    pub fn from_state_machine(fsm: DeviceStateMachine) -> Self {
        let id = fsm.device_id().to_owned();
        let initial = fsm.state();
        let (tx, _rx) = watch::channel(initial);
        Self {
            publish: Arc::new(SyncMutex::new(())),
            fsm: Arc::new(SyncMutex::new(fsm)),
            transport_lock: Arc::new(DeviceTransportLock::new(id)),
            state_tx: Arc::new(tx),
        }
    }

    #[must_use]
    pub fn state(&self) -> DeviceSubstate {
        self.fsm.lock().state()
    }

    #[must_use]
    pub fn transport_lock(&self) -> &Arc<DeviceTransportLock> {
        &self.transport_lock
    }

    /// Copy the watched value and drop its borrow before waiting for any
    /// writer (even synchronously) or awaiting. A borrow blocks publication.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<DeviceSubstate> {
        self.state_tx.subscribe()
    }

    /// Performs a validated state transition and notifies all `watch` subscribers.
    /// This can wait for watch borrows. Drop your borrow before calling.
    pub fn transition(
        &self,
        to: DeviceSubstate,
        reason: impl Into<String>,
    ) -> Result<StateTransitionRecord, StateMachineError> {
        let reason = reason.into();
        let _writer = self.publish.lock();
        let record = self.fsm.lock().transition(to, reason)?;
        self.state_tx.send_replace(to);
        Ok(record)
    }

    /// Checks `SUBSTATE_REBOOTING_WAIT` timeout and broadcasts `SUBSTATE_ERROR` if expired.
    /// An inactive or unexpired check returns without waiting for publication.
    /// Expiry can race with the call. Drop any watch borrow before a possible write.
    pub fn check_reboot_timeout(&self) -> Option<StateTransitionRecord> {
        if self.fsm.lock().remaining_reboot_wait_ms(now_epoch_ms()) != Some(0) {
            return None;
        }
        // Recheck under writer serialization in case the wait ended or restarted.
        let _writer = self.publish.lock();
        let rec = self.fsm.lock().check_reboot_timeout()?;
        self.state_tx.send_replace(rec.to);
        Some(rec)
    }

    /// Returns a snapshot of the transition timeline.
    #[must_use]
    pub fn timeline(&self) -> Vec<StateTransitionRecord> {
        self.fsm.lock().timeline()
    }

    /// Waits asynchronously until the device reaches `target` or `timeout` elapses.
    pub async fn wait_for_substate(
        &self,
        target: DeviceSubstate,
        timeout: Duration,
    ) -> Result<(), StateMachineError> {
        let mut rx = self.subscribe();
        if *rx.borrow() == target {
            return Ok(());
        }
        let wait_fut = async {
            loop {
                if rx.changed().await.is_err() {
                    return Err(StateMachineError::WatchClosed { target });
                }
                if *rx.borrow() == target {
                    return Ok(());
                }
            }
        };
        match tokio::time::timeout(timeout, wait_fut).await {
            Ok(res) => res,
            Err(_) => Err(StateMachineError::WaitTimeout {
                target,
                current: self.state(),
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all_13_substates_and_rejects_illegal_jumps() {
        assert_eq!(ALL_SUBSTATES.len(), 13);
        for &state in &ALL_SUBSTATES {
            // Self-transition is never an explicit edge.
            assert!(!is_valid_transition(state, state));
            // Every active state has at least one legal outgoing transition.
            assert!(!allowed_transitions(state).is_empty());
        }

        // Valid full lifecycle flow:
        // Unknown -> FastbootBootloader -> RebootingWait -> Stage1Acm -> HmosDeploying
        // -> HmosOnline -> HmosUsbAbsentWifiOnly -> HmosOnline -> Offline.
        let mut fsm = DeviceStateMachine::with_initial_state(
            "dev-sim-01",
            DeviceSubstate::SubstateUnknown,
            1_000,
        );
        let path = [
            DeviceSubstate::SubstateFastbootBootloader,
            DeviceSubstate::SubstateRebootingWait,
            DeviceSubstate::SubstateStage1Acm,
            DeviceSubstate::SubstateHmosDeploying,
            DeviceSubstate::SubstateHmosOnline,
            DeviceSubstate::SubstateHmosUsbAbsentWifiOnly,
            DeviceSubstate::SubstateHmosOnline,
            DeviceSubstate::SubstateOffline,
        ];
        let mut ts = 1_100;
        for next in path {
            let rec = fsm.transition_at(next, ts, "step").unwrap();
            assert_eq!(rec.to, next);
            assert_eq!(rec.duration_in_prev_ms, 100);
            ts += 100;
        }
        assert_eq!(fsm.timeline().len(), path.len());

        // Illegal jump: Offline cannot go directly to RebootingWait or Unknown.
        assert_eq!(
            fsm.transition_at(DeviceSubstate::SubstateRebootingWait, ts, "illegal"),
            Err(StateMachineError::InvalidTransition {
                from: DeviceSubstate::SubstateOffline,
                to: DeviceSubstate::SubstateRebootingWait,
            })
        );
        // FastbootBootloader cannot jump directly to HmosOnline without rebooting.
        fsm.transition_at(DeviceSubstate::SubstateFastbootBootloader, ts, "boot")
            .unwrap();
        assert_eq!(
            fsm.transition_at(DeviceSubstate::SubstateHmosOnline, ts + 50, "illegal"),
            Err(StateMachineError::InvalidTransition {
                from: DeviceSubstate::SubstateFastbootBootloader,
                to: DeviceSubstate::SubstateHmosOnline,
            })
        );
    }

    #[test]
    fn rebooting_wait_180s_timeout_transitions_to_error() {
        let mut fsm = DeviceStateMachine::with_initial_state(
            "dev-sim-02",
            DeviceSubstate::SubstateFastbootBootloader,
            10_000,
        );
        assert_eq!(fsm.reboot_timeout(), Duration::from_secs(180));
        fsm.transition_at(DeviceSubstate::SubstateRebootingWait, 11_000, "reboot")
            .unwrap();

        // At 179.999s, still waiting.
        assert!(fsm.check_reboot_timeout_at(11_000 + 179_999).is_none());
        assert_eq!(fsm.remaining_reboot_wait_ms(11_000 + 179_999), Some(1));
        assert_eq!(fsm.state(), DeviceSubstate::SubstateRebootingWait);

        // At exactly 180.000s, transitions automatically to SubstateError.
        let rec = fsm
            .check_reboot_timeout_at(11_000 + 180_000)
            .expect("180s timeout must transition to SubstateError");
        assert_eq!(rec.from, DeviceSubstate::SubstateRebootingWait);
        assert_eq!(rec.to, DeviceSubstate::SubstateError);
        assert_eq!(fsm.state(), DeviceSubstate::SubstateError);
        assert_eq!(fsm.remaining_reboot_wait_ms(11_000 + 181_000), None);
    }

    #[tokio::test]
    async fn per_device_transport_lock_prevents_probe_flash_collision() {
        let registry = DeviceTransportLockRegistry::new();
        let lock_a = registry.lock_for("dev-a");
        let lock_b = registry.lock_for("dev-b");

        let flash_guard = lock_a.acquire("fastboot_flash").await;
        assert!(lock_a.is_locked());
        assert_eq!(lock_a.current_holder().unwrap().operation, "fastboot_flash");

        // Background probe on dev-a yields immediately instead of colliding.
        assert!(lock_a.try_acquire("background_probe").is_none());
        // Independent device dev-b is unaffected.
        let probe_b = lock_b.try_acquire("background_probe");
        assert!(probe_b.is_some());
        drop(probe_b);

        // Queued writer waits cleanly until flash releases.
        let lock_a_clone = Arc::clone(&lock_a);
        let waiter = tokio::spawn(async move {
            let g = lock_a_clone.acquire("post_flash_sync").await;
            g.operation().to_owned()
        });
        tokio::task::yield_now().await;
        drop(flash_guard);

        let acquired_op = waiter.await.unwrap();
        assert_eq!(acquired_op, "post_flash_sync");
        assert!(!lock_a.is_locked());
    }

    #[tokio::test]
    async fn lifecycle_handle_wait_for_substate_notifies_waiters() {
        let handle = DeviceLifecycleHandle::new("dev-watch-1");
        handle
            .transition(DeviceSubstate::SubstateRebootingWait, "reboot")
            .unwrap();

        let h2 = handle.clone();
        let task = tokio::spawn(async move {
            h2.wait_for_substate(DeviceSubstate::SubstateHmosOnline, Duration::from_secs(2))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle
            .transition(DeviceSubstate::SubstateHmosOnline, "booted")
            .unwrap();

        task.await.unwrap().unwrap();
        assert_eq!(handle.state(), DeviceSubstate::SubstateHmosOnline);
    }
}

#[cfg(test)]
mod subscriptions {
    use super::DeviceLifecycleHandle;
    use uniodeck_proto::DeviceSubstate::SubstateHmosOnline as online;
    #[tokio::test]
    async fn watch_initial() {
        for listen in [false, true] {
            let h = DeviceLifecycleHandle::new("sim");
            let _keep = listen.then(|| h.subscribe());
            h.transition(online, "probe").unwrap();
            let result = h
                .wait_for_substate(online, std::time::Duration::from_millis(5))
                .await;
            eprintln!(
                "early subscriber={listen} current={:?} late={:?} result={result:?}",
                h.state(),
                *h.subscribe().borrow()
            );
            assert!(result.is_ok());
            assert_eq!(*h.subscribe().borrow(), online);
        }
    }

    #[test]
    fn readers_can_inspect_a_commit_while_two_writers_publish_in_order() {
        use super::DeviceStateMachine;
        use std::{sync::mpsc, thread, time::Duration};
        use uniodeck_proto::DeviceSubstate::*;

        for (reboot, unexpired) in [(false, false), (true, false), (false, true)] {
            // Bound even a regression that blocks the borrowing reader itself.
            let (done, result) = mpsc::channel();
            let reader = thread::spawn(move || {
                let h = if unexpired {
                    DeviceLifecycleHandle::from_state_machine(
                        DeviceStateMachine::with_initial_state(
                            "sim",
                            SubstateFastbootBootloader,
                            1,
                        )
                        .with_reboot_timeout(Duration::MAX),
                    )
                } else if reboot {
                    let mut f = DeviceStateMachine::with_initial_state(
                        "sim",
                        SubstateFastbootBootloader,
                        1,
                    );
                    f.transition_at(SubstateRebootingWait, 2, "reset").unwrap();
                    DeviceLifecycleHandle::from_state_machine(f)
                } else {
                    DeviceLifecycleHandle::new("sim")
                };
                let initial = h.state();
                let n = h.timeline().len();
                let mut rx = h.subscribe();
                let held = rx.borrow();
                let first = if reboot {
                    SubstateError
                } else if unexpired {
                    SubstateRebootingWait
                } else {
                    online
                };
                let a = h.clone();
                let writer = thread::spawn(move || {
                    if reboot {
                        a.check_reboot_timeout().unwrap()
                    } else {
                        a.transition(first, "first").unwrap()
                    }
                });
                // Wait for the actual commit, not a scheduling delay.
                while h.state() == initial {
                    thread::yield_now();
                }
                assert!(h.publish.try_lock().is_none());
                let b = h.clone();
                let (entered, ready) = mpsc::sync_channel(0);
                let next = thread::spawn(move || {
                    assert!(b.publish.try_lock().is_none());
                    entered.send(()).unwrap();
                    b.transition(SubstateOffline, "second").unwrap()
                });
                ready.recv().unwrap();
                assert!(h.check_reboot_timeout().is_none());
                assert_eq!(*held, initial);
                assert_eq!(h.state(), first);
                assert_eq!(h.timeline()[n].to, first);
                drop(held);
                assert_eq!(writer.join().unwrap().to, first);
                assert_eq!(next.join().unwrap().from, first);
                let timeline = h.timeline();
                assert_eq!(timeline.len(), n + 2);
                assert_eq!(timeline[n + 1].to, SubstateOffline);
                assert_eq!(*rx.borrow_and_update(), SubstateOffline);
                assert_eq!(*h.subscribe().borrow(), h.state());
                assert!(h.transition(SubstateRebootingWait, "invalid").is_err());
                assert!(h.check_reboot_timeout().is_none());
                assert!(!rx.has_changed().unwrap());
                assert_eq!(h.timeline().len(), n + 2);
                drop(rx);
                h.transition(online, "no subscribers").unwrap();
                assert_eq!(*h.subscribe().borrow(), online);
                done.send(()).unwrap();
            });
            result.recv_timeout(Duration::from_secs(3)).unwrap();
            reader.join().unwrap();
        }
    }
}
