//! Legacy callers have no managed access. The Linux single-reader interface
//! requires a separate, trusted control-plane capability per request.
#[cfg(target_os = "linux")]
pub mod single_read;
use super::{
    ActiveAtomicOp, AtomicOpGuard, CallerAuth, GateInner, LeaseGate, LeaseGateError,
    LeaseGateState, constant_time_eq,
};
use std::sync::Arc;

/// Exact server-selected operation. Bind parameters into the scope before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    ActiveRead(String),
    Mutation(String),
}

// This is an internal decision model, not an external registry schema.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Binding {
    executor: String,
    human: bool,
    entity: String,
    task: String,
    window: (u64, u64),
    access: Access,
    revision: u64,
}

#[derive(Clone)]
pub(super) struct Observation {
    trusted: Binding,
    current: Vec<Binding>,
    now: u64,
    original_fresh: bool,
    authorized: bool,
    continuously_locked: bool,
}

/// Obtain fresh authenticated evidence independently of caller-provided fields.
/// Read outside the gate mutex. The controller must preserve the lock through recovery.
pub(super) trait Authority: Send + Sync {
    fn observe(&self) -> Option<Observation>;
}

fn denied() -> LeaseGateError {
    LeaseGateError::LeaseHeldByOther {
        holder_id: None,
        reason: "managed lease evidence missing, invalid or revoked".into(),
    }
}

impl Observation {
    fn verify(self, human: bool, entity: &str, access: &Access) -> Result<Binding, LeaseGateError> {
        let b = self.trusted;
        let (Access::ActiveRead(scope) | Access::Mutation(scope)) = access;
        let full = b
            .executor
            .split_once(':')
            .is_some_and(|(ns, id)| !ns.is_empty() && !id.is_empty())
            && b.executor.split(':').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            });
        if !full
            || !self.original_fresh
            || !self.authorized
            || !self.continuously_locked
            || b.human != human
            || entity.trim().is_empty()
            || b.entity != entity
            || b.task.trim().is_empty()
            || scope.trim().is_empty()
            || &b.access != access
            || !(b.window.0..b.window.1).contains(&self.now)
            || self.current.as_slice() != std::slice::from_ref(&b)
        {
            return Err(denied());
        }
        Ok(b)
    }
}

/// Single-use queue context, bound to its original gate and action.
#[must_use]
pub struct PendingAccess {
    source: Arc<dyn Authority>,
    gate: Arc<LeaseGate>,
    caller: CallerAuth,
    binding: Binding,
    epoch: u64,
}

/// Explicit completion is required. Cancellation leaves the active entry
/// in place until supervised recovery. Never detach downstream work.
#[must_use]
pub struct ManagedOp {
    revoked: bool,
    pending: PendingAccess,
    guard: AtomicOpGuard,
}

impl LeaseGate {
    fn authenticate_role(&self, caller: &CallerAuth) -> Result<bool, LeaseGateError> {
        if self.tokens.human_token == self.tokens.agent_token {
            return Err(LeaseGateError::Unauthorized);
        }
        match caller {
            CallerAuth::Human { token } => self.verify_human_token(token).map(|()| true),
            CallerAuth::Agent { token, .. }
                if !token.is_empty()
                    && constant_time_eq(token.as_bytes(), self.tokens.agent_token.as_bytes()) =>
            {
                Ok(false)
            }
            _ => Err(LeaseGateError::Unauthorized),
        }
    }

    pub(super) fn require_isolated(&self, caller: &CallerAuth) -> Result<(), LeaseGateError> {
        if self.inner.lock().managed {
            self.authenticate_role(caller)?;
            return Err(denied());
        }
        Ok(())
    }

    fn check_managed(
        &self,
        observation: Observation,
        inner: &GateInner,
        caller: &CallerAuth,
        access: &Access,
    ) -> Result<Binding, LeaseGateError> {
        let human = self.authenticate_role(caller)?;
        if !inner.managed {
            return Err(denied());
        }
        let b = observation.verify(human, &inner.device_id, access)?;
        // An untrusted claim can only narrow the independently authenticated identity.
        if let CallerAuth::Agent {
            caller_session_id, ..
        } = caller
            && caller_session_id != &b.executor
        {
            return Err(denied());
        }
        match inner.state {
            LeaseGateState::DrainingAtomic => Err(LeaseGateError::DrainingAtomic {
                active_op: inner.first_active_op_name(),
            }),
            LeaseGateState::HumanOwned
                if human
                    && inner.human_session.as_ref().is_some_and(|h| {
                        h.last_ws_heartbeat.elapsed() < inner.config.human_ws_timeout
                    }) =>
            {
                Ok(b)
            }
            LeaseGateState::StandaloneIdle | LeaseGateState::AiActive if !human => Ok(b),
            _ => Err(LeaseGateError::PausedByHumanTakeover),
        }
    }

    /// Check before enqueue. No permission to touch an entity yet.
    pub fn queue_access(
        self: &Arc<Self>,
        caller: &CallerAuth,
        access: Access,
    ) -> Result<PendingAccess, LeaseGateError> {
        self.authenticate_role(caller)?;
        self.queue_from(caller, access, self.authority.clone().ok_or_else(denied)?)
    }

    fn queue_from(
        self: &Arc<Self>,
        caller: &CallerAuth,
        access: Access,
        source: Arc<dyn Authority>,
    ) -> Result<PendingAccess, LeaseGateError> {
        self.authenticate_role(caller)?;
        let epoch = self.inner.lock().pause_epoch;
        let observation = source.observe().ok_or_else(denied)?;
        let g = self.inner.lock();
        if epoch != g.pause_epoch {
            return Err(denied());
        }
        let binding = self.check_managed(observation, &g, caller, &access)?;
        Ok(PendingAccess {
            source,
            gate: self.clone(),
            caller: caller.clone(),
            binding,
            epoch: g.pause_epoch,
        })
    }
}

impl PendingAccess {
    fn verify(&self, g: &GateInner, observation: Observation) -> Result<(), LeaseGateError> {
        let latest = self
            .gate
            .check_managed(observation, g, &self.caller, &self.binding.access)?;
        if self.binding != latest || self.epoch != g.pause_epoch {
            return Err(denied());
        }
        Ok(())
    }

    /// Call after all queue and transport waits, immediately before the first effect.
    pub fn begin(self) -> Result<ManagedOp, LeaseGateError> {
        let observation = self.source.observe().ok_or_else(denied)?;
        let mut g = self.gate.inner.lock();
        self.verify(&g, observation)?;
        if !g.active_atomic_ops.is_empty() {
            return Err(LeaseGateError::DrainingAtomic {
                active_op: g.first_active_op_name(),
            });
        }
        let op_id = g.next_op_id;
        g.next_op_id = op_id.checked_add(1).ok_or_else(denied)?;
        let op_name = String::from("managed");
        if !self.binding.human {
            g.state = LeaseGateState::AiActive;
            g.active_ai_session = Some(self.binding.executor.clone());
        }
        g.active_atomic_ops.insert(
            op_id,
            ActiveAtomicOp {
                op_name: op_name.clone(),
                is_human: self.binding.human,
            },
        );
        drop(g);
        let guard = AtomicOpGuard {
            op_id,
            op_name,
            inner: self.gate.inner.clone(),
            drain_notify: self.gate.drain_notify.clone(),
            released: false,
        };
        Ok(ManagedOp {
            revoked: false,
            pending: self,
            guard,
        })
    }
}

impl LeaseGate {
    pub fn pause_epoch(&self) -> u64 {
        self.inner.lock().pause_epoch
    }
}

impl ManagedOp {
    /// Recheck before each further effect. On error stop at the next safe point.
    pub fn revalidate(&mut self) -> Result<(), LeaseGateError> {
        if self.revoked {
            return Err(denied());
        }
        let result = self
            .pending
            .source
            .observe()
            .ok_or_else(denied)
            .and_then(|o| self.pending.verify(&self.pending.gate.inner.lock(), o));
        self.revoked = result.is_err();
        result
    }

    /// The local pause epoch is sticky even if a handback races validation.
    pub fn ensure_epoch(&mut self, admission: u64) -> Result<(), LeaseGateError> {
        if self.revoked
            || admission != self.pending.epoch
            || self.pending.gate.pause_epoch() != admission
        {
            self.revoked = true;
            return Err(denied());
        }
        Ok(())
    }

    pub fn finish_at_safe_point(mut self) {
        self.guard.release_inner();
    }
}

impl Drop for ManagedOp {
    fn drop(&mut self) {
        // Suppress legacy auto-release if a future was cancelled or unwound.
        self.guard.released = true;
    }
}

#[cfg(test)]
mod tests;
