//! Linux-only capability for a single authorized active read. Keep the
//! controller inside the trusted composition root, never in request handlers.
use super::{
    Access, Authority, Binding, CallerAuth, LeaseGate, LeaseGateError, Observation, PendingAccess,
    denied,
};
pub use crate::registry_watcher::slot::OriginalVersion;
use crate::registry_watcher::slot::{Slot, read_slot};
use crate::{FileRegistryLeaseProvider, LeaseGateConfig, LeaseGateManager, TokenConfig};
use std::{path::PathBuf, sync::Arc};

/// Authenticated control-plane decision. No wire representation. The digest
/// must be supplied by the controller after independent original-table readback.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadGrant {
    pub executor: String,
    pub human: bool,
    pub entity: String,
    pub task: String,
    pub resource: String,
    pub allowed: String,
    pub recovery: String,
    pub handback: String,
    pub window_ms: (u64, u64),
    pub scope: String,
    pub revision: u64,
    pub original_version: OriginalVersion,
    pub original_sha256: [u8; 32],
}

/// Live control-plane evidence, never deserialized. Loss of continuity is final
/// for this revision, even when a new lock is acquired immediately afterwards.
#[derive(Clone)]
pub struct ReadEvidence {
    pub grant: ReadGrant,
    pub now_ms: u64,
    pub authorized: bool,
    pub original_current: bool,
    pub continuously_locked: bool,
}

/// One independently authenticated request. Implemented by the trusted lock
/// owner, retaining the operation lock through recovery. Return None on any
/// loss of authentication, authorization, clock trust, or continuous lock.
/// Never reconstruct a window from an HTTP header, WS frame, token or table.
pub trait TrustedReadWindow: Send + Sync {
    fn current(&self) -> Option<ReadEvidence>;
}

pub struct ReadController {
    gate: Arc<LeaseGate>,
    path: PathBuf,
}

#[must_use]
pub struct ApprovedRead {
    gate: Arc<LeaseGate>,
    source: FileAuthority,
}

struct FileAuthority {
    path: PathBuf,
    initial: Slot,
    grant: ReadGrant,
    window: Arc<dyn TrustedReadWindow>,
}

impl LeaseGateManager {
    /// Configure a single canonical device and original path at startup.
    /// All other gates and all mutation paths remain unbound.
    pub fn single_reader(
        tokens: TokenConfig,
        config: LeaseGateConfig,
        path: PathBuf,
        entity: &str,
    ) -> Result<(Self, ReadController), LeaseGateError> {
        if !path.is_absolute() || entity.trim().is_empty() || entity != entity.trim() {
            return Err(denied());
        }
        let manager = Self::new(
            tokens,
            Arc::new(FileRegistryLeaseProvider::new(&path)),
            config,
        );
        let gate = manager.gate_for(entity);
        Ok((manager, ReadController { gate, path }))
    }
}

impl ReadController {
    /// Called by the trusted controller once for the authenticated request.
    pub fn approve(
        &self,
        window: Arc<dyn TrustedReadWindow>,
    ) -> Result<ApprovedRead, LeaseGateError> {
        let evidence = window.current().ok_or_else(denied)?;
        if !evidence.authorized || !evidence.original_current || !evidence.continuously_locked {
            return Err(denied());
        }
        let grant = evidence.grant;
        let now = evidence.now_ms;
        if grant.entity != self.gate.device_id()
            || !(grant.window_ms.0..grant.window_ms.1).contains(&now)
        {
            return Err(denied());
        }
        let initial = read_slot(&self.path).ok_or_else(denied)?;
        if initial.stamp != grant.original_version
            || initial.digest != grant.original_sha256
            || initial.holder != grant.executor
            || initial.terms.resource != grant.resource
            || initial.terms.task != grant.task
            || initial.terms.window != grant.window_ms
            || initial.terms.allowed != grant.allowed
            || !matches!(
                grant.scope.as_str(),
                "telemetry" | "status.dual" | "status.preflight"
            )
            || initial.terms.recovery != grant.recovery
            || initial.terms.handback != grant.handback
            || grant.revision == 0
        {
            return Err(denied());
        }
        Ok(ApprovedRead {
            gate: self.gate.clone(),
            source: FileAuthority {
                path: self.path.clone(),
                initial,
                grant,
                window,
            },
        })
    }
}

impl Authority for FileAuthority {
    fn observe(&self) -> Option<Observation> {
        // Challenge first. A controller may take time or revoke the table
        // while answering. Never rely on the pre-challenge read.
        let evidence = self.window.current()?;
        let slot = read_slot(&self.path)?;
        if slot != self.initial {
            return None;
        }
        let g = evidence.grant;
        if g != self.grant {
            return None;
        }
        // The original supplies holder and logical lease terms. Physical binding,
        // revision and role are bound externally to this exact file digest.
        let trusted = Binding {
            executor: g.executor,
            human: g.human,
            entity: g.entity,
            task: g.task,
            window: g.window_ms,
            access: Access::ActiveRead(g.scope),
            revision: g.revision,
        };
        let current = Binding {
            executor: slot.holder,
            // The physical entity is pinned privately by the supervisor. Only
            // the logical lease terms are asserted in the public registry.
            task: slot.terms.task,
            window: slot.terms.window,
            ..trusted.clone()
        };
        Some(Observation {
            trusted,
            current: vec![current],
            now: evidence.now_ms,
            original_fresh: evidence.original_current,
            authorized: evidence.authorized,
            continuously_locked: evidence.continuously_locked,
        })
    }
}

impl LeaseGate {
    /// Consume the controller's non-cloneable context. No fallback to role-only checks.
    pub fn queue_approved_read(
        self: &Arc<Self>,
        caller: &CallerAuth,
        scope: &str,
        approval: ApprovedRead,
    ) -> Result<PendingAccess, LeaseGateError> {
        if !Arc::ptr_eq(self, &approval.gate) {
            return Err(denied());
        }
        self.queue_from(
            caller,
            Access::ActiveRead(scope.to_owned()),
            Arc::new(approval.source),
        )
    }
}
