//! Blocking, supervisor-embedded control plane. Never install this on the public
//! HTTP server. Only the trusted owner can supply the private per-request channel
//! and a lazy, single-use opener for an authenticated exclusive raw stream.
use crate::{
    auth::{CALLER_SESSION_HEADER, OriginAllowlist, authenticate_status},
    regression_runner::recovery::{Anchor, Authority, check_before_read},
};
use axum::http::{Method, Request, header};
use serde::Serialize;
use std::{
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, Sender, SyncSender},
    },
    time::{Duration, Instant},
};
#[rustfmt::skip]
use uniodeck_core::{
    LeaseGate, LeaseGateManager, TokenConfig,
    lease_gate::managed::single_read::{
        ReadController, ReadEvidence, ReadGrant, TrustedReadWindow,
    },
};
use uuid::Uuid;

/// Read-only panel and battery observation template delegated from the active adapter.
#[must_use]
pub fn status_script() -> String {
    adapter_status_script()
}

/// Each reply is usable exactly once. The owner matches this to the independently
/// authenticated operation, rechecks continuity and reads back the original and
/// independent history. Drop the reply on cancellation or any uncertainty.
pub struct Challenge {
    pub transaction: Uuid,
    pub entity: String,
    pub scope: &'static str,
    pub reply: SyncSender<(ReadEvidence, Anchor)>,
}
/// Unique capability retained in the trusted embedding supervisor, never
/// exposed to the routing layer or its callers. Not cloneable or serializable.
pub struct Supervisor(Arc<()>);
/// Created only after the in-gate preflight and consumed by a single call.
/// The trusted transport must authenticate exactly this peer and transaction.
/// No scan, provisioning, fallback target, PTY, echo or reconnect is allowed.
#[allow(clippy::manual_non_exhaustive)]
pub struct OpenPermit<'a> {
    pub transaction: Uuid,
    pub grant: &'a ReadGrant,
    pub pause_epoch: u64,
    pub history: &'a Anchor,
    _private: (),
}
pub type OpenTarget = Box<dyn FnOnce(OpenPermit<'_>) -> io::Result<(String, UnixStream)> + Send>;
impl Supervisor {
    pub fn bind(
        &self,
        transaction: Uuid,
        channel: Sender<Challenge>,
        open: Option<OpenTarget>,
    ) -> SupervisorRequest {
        SupervisorRequest {
            owner: self.0.clone(),
            transaction,
            channel,
            open,
        }
    }
}
pub struct SupervisorRequest {
    owner: Arc<()>,
    transaction: Uuid,
    channel: Sender<Challenge>,
    open: Option<OpenTarget>,
}
pub struct ManagedStatus {
    owner: Arc<()>,
    tokens: TokenConfig,
    gate: Arc<LeaseGate>,
    issuer: ReadController,
    entity: String,
    task: String,
    directory: PathBuf,
    original: PathBuf,
    serial: Mutex<(u64, std::collections::HashSet<Uuid>)>,
}

#[derive(Serialize, Debug)]
pub struct Sample {
    pub started_ms: u64,
    pub finished_ms: u64,
    pub observation: OledPowerTelemetry,
}

#[derive(Serialize, Debug)]
pub struct Response {
    pub device_id: String,
    pub transaction: String,
    pub revision: u64,
    pub original_sha256: String,
    pub history_blake2b: String,
    pub live_read: bool,
    pub scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub substate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<OledPowerTelemetry>,
    pub samples: Vec<Sample>,
}

fn denied() -> io::Error {
    io::Error::other("managed status unavailable")
}
fn trusted_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
        return Err(denied());
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    for (i, p) in path.ancestors().enumerate() {
        let m = p.symlink_metadata()?;
        if (m.uid() != uid && (i == 0 || m.uid() != 0)) || m.mode() & 0o022 != 0 {
            return Err(denied());
        }
    }
    Ok(())
}
struct Window {
    id: Uuid,
    tx: Sender<Challenge>,
    entity: String,
    scope: &'static str,
    task: String,
    clock: Mutex<Option<(Instant, u64, u64)>>,
    history: Mutex<Option<(ReadGrant, Anchor)>>,
}
impl Window {
    fn stamp(&self) -> io::Result<u64> {
        let (epoch, base, _) = self
            .clock
            .lock()
            .map_err(|_| denied())?
            .ok_or_else(denied)?;
        let now = base
            .checked_add(
                epoch
                    .elapsed()
                    .as_millis()
                    .try_into()
                    .map_err(|_| denied())?,
            )
            .ok_or_else(denied)?;
        let h = self.history.lock().map_err(|_| denied())?;
        let (g, _) = h.as_ref().ok_or_else(denied)?;
        (g.window_ms.0..g.window_ms.1)
            .contains(&now)
            .then_some(now)
            .ok_or_else(denied)
    }
}
impl TrustedReadWindow for Window {
    fn current(&self) -> Option<ReadEvidence> {
        let (reply, rx) = mpsc::sync_channel(0);
        self.tx
            .send(Challenge {
                transaction: self.id,
                entity: self.entity.clone(),
                scope: self.scope,
                reply,
            })
            .ok()?;
        let (e, a) = rx.recv_timeout(Duration::from_secs(1)).ok()?;
        // Trusted supervisor time, bounded against monotonic elapsed time.
        let mut clock = self.clock.lock().ok()?;
        let (epoch, base, last) = clock.get_or_insert((Instant::now(), e.now_ms, e.now_ms));
        let now = base.checked_add(u64::try_from(epoch.elapsed().as_millis()).ok()?)?;
        if e.now_ms < *last {
            return None;
        }
        *last = e.now_ms;
        let g = &e.grant;
        if !e.authorized
            || !e.original_current
            || !e.continuously_locked
            || g.task != self.task
            || g.scope != self.scope
            || g.entity != self.entity
            || g.revision == 0
            || !(g.window_ms.0..g.window_ms.1).contains(&now)
            || !(g.window_ms.0..g.window_ms.1).contains(&e.now_ms)
            || e.now_ms.abs_diff(now) > 250
            || a.serial != self.entity
        {
            return None;
        }
        if *self
            .history
            .lock()
            .ok()?
            .get_or_insert((g.clone(), a.clone()))
            != (g.clone(), a)
        {
            return None;
        }
        Some(e)
    }
}
impl Authority for Window {
    fn load(&self, serial: &str) -> io::Result<Anchor> {
        if serial != self.entity {
            return Err(denied());
        }
        self.history
            .lock()
            .map_err(|_| denied())?
            .clone()
            .map(|(_, a)| a)
            .ok_or_else(denied)
    }
    fn replace(&self, _: &Anchor, _: &Anchor) -> io::Result<()> {
        Err(denied())
    }
}
impl ManagedStatus {
    /// Trusted launch only. Keep exactly one instance under the parent's continuous
    /// exclusive lock. No table, state directory or transport opened on startup.
    pub fn new(
        tokens: TokenConfig,
        entity: String,
        task: String,
        original: PathBuf,
        directory: PathBuf,
    ) -> io::Result<(Self, Supervisor)> {
        if entity.is_empty()
            || !entity
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || matches!(entity.as_str(), "." | "..")
            || task.trim().is_empty()
            || !directory.is_absolute()
            || tokens.agent_token.is_empty()
            || tokens.human_token.is_empty()
            || tokens.agent_token == tokens.human_token
        {
            return Err(denied());
        }
        let (mgr, issuer) = LeaseGateManager::single_reader(
            tokens.clone(),
            Default::default(),
            original.clone(),
            &entity,
        )
        .map_err(|_| denied())?;
        let owner = Arc::new(());
        Ok((
            Self {
                owner: owner.clone(),
                tokens,
                gate: mgr.gate_for(&entity),
                issuer,
                entity,
                task,
                directory,
                original,
                serial: Mutex::default(),
            },
            Supervisor(owner),
        ))
    }
    /// For the trusted takeover coordinator only. The same gate covers the queue,
    /// both reads and handback. It cannot mint a supervisor grant.
    pub fn gate(&self) -> Arc<LeaseGate> {
        self.gate.clone()
    }
    /// Run to completion on a dedicated synchronous thread. On disconnect the
    /// supervisor must stop replying, retain the lock and drain the active frame.
    pub fn handle(&self, req: Request<()>, session: SupervisorRequest) -> io::Result<Response> {
        let h = req.headers();
        if !Arc::ptr_eq(&self.owner, &session.owner)
            || req.method() != Method::GET
            || req.uri().scheme().is_some()
            || req.uri().authority().is_some()
            || session.transaction.is_nil()
            || h.contains_key(header::ORIGIN)
            || [header::AUTHORIZATION.as_str(), CALLER_SESSION_HEADER]
                .iter()
                .any(|k| h.get_all(*k).iter().count() != 1)
        {
            return Err(denied());
        }
        let path = format!("/supervised/v1/devices/{}/power", self.entity);
        let scope = match req.uri().to_string() {
            s if s == path && session.open.is_some() => "status.dual",
            s if s == format!("{path}?preflight=true") && session.open.is_none() => {
                "status.preflight"
            }
            _ => return Err(denied()),
        };
        let (auth, id) = authenticate_status(h, &self.tokens, &OriginAllowlist::new(0, &[]))
            .map_err(|_| denied())?;
        let caller = auth.into_mutation_caller().map_err(|_| denied())?;
        let w = Arc::new(Window {
            id: session.transaction,
            tx: session.channel,
            entity: self.entity.clone(),
            task: self.task.clone(),
            scope,
            clock: Mutex::new(None),
            history: Mutex::new(None),
        });
        let admission = self.gate.pause_epoch();
        let first = w.current().ok_or_else(denied)?;
        if id.as_bytes() != first.grant.executor.as_bytes() {
            return Err(denied());
        }
        trusted_path(&self.original)?;
        let approval = self.issuer.approve(w.clone()).map_err(|_| denied())?;
        let pending = self
            .gate
            .queue_approved_read(&caller, scope, approval)
            .map_err(|_| denied())?;
        let mut revision = self.serial.lock().map_err(|_| denied())?;
        if revision.0 >= first.grant.revision || !revision.1.insert(session.transaction) {
            return Err(denied());
        }
        revision.0 = first.grant.revision;
        let mut op = pending.begin().map_err(|_| denied())?;
        let mut checkpoint = || -> io::Result<u64> {
            // Last remote wait first, then verify local state without any
            // intervening supervisor round trip. External exclusion still
            // has to cover local validation through the action safe point.
            op.revalidate().map_err(|_| denied())?;
            trusted_path(&self.original)?;
            trusted_path(&self.directory)?;
            check_before_read(&*w, &self.entity, &self.directory)?;
            op.ensure_epoch(admission).map_err(|_| denied())?;
            w.stamp()
        };
        // Mandatory admission and preflight under the same operation, even
        // when the caller never requested a standalone dry run.
        checkpoint()?;
        let history = w.load(&self.entity)?;
        checkpoint()?;
        let mut samples = Vec::new();
        if let Some(open) = session.open {
            checkpoint()?;
            let permit = OpenPermit {
                pause_epoch: admission,
                transaction: session.transaction,
                grant: &first.grant,
                history: &history,
                _private: (),
            };
            checkpoint()?;
            let (peer, mut stream) = open(permit)?;
            if peer != self.entity {
                return Err(denied());
            }
            for index in 0..2 {
                if index != 0 {
                    std::thread::sleep(Duration::from_millis(DEFAULT_DUAL_SAMPLE_INTERVAL_MS));
                    checkpoint()?;
                }
                let nonce = Uuid::new_v4().simple().to_string();
                let command = format!(
                    "{{ {}; }} 2>&1; printf '{}:%s\\n' \"$?\"\n",
                    status_script(),
                    nonce
                );
                stream.set_write_timeout(Some(Duration::from_secs(1)))?;
                let started_ms = checkpoint()?;
                stream.write_all(command.as_bytes())?;
                let observation = read_frame(&mut stream, &nonce)?;
                let finished_ms = w.stamp()?;
                if finished_ms < started_ms || (!observation.dpms_on && observation.brightness != 0)
                {
                    return Err(denied());
                }
                samples.push(Sample {
                    started_ms,
                    finished_ms,
                    observation,
                });
                checkpoint()?;
            }
            if samples[1].started_ms.saturating_sub(samples[0].finished_ms)
                < DEFAULT_DUAL_SAMPLE_INTERVAL_MS
                || samples[1].observation.dpms_on != samples[0].observation.dpms_on
                || samples[1].observation.charging_bypass_active
                    != samples[0].observation.charging_bypass_active
                || samples[1].observation.unattended_mode_prop
                    != samples[0].observation.unattended_mode_prop
            {
                return Err(denied());
            }
        }
        let history_blake2b = history.digest;
        let telemetry = samples.last().map(|s| s.observation);
        // Report observed panel state, never infer lifecycle or boot completion.
        let substate = telemetry.map(|s| if s.dpms_on { "PANEL_ON" } else { "PANEL_OFF" });
        let response = Response {
            revision: first.grant.revision,
            original_sha256: hex::encode(first.grant.original_sha256),
            history_blake2b,
            live_read: samples.len() == 2,
            telemetry,
            substate,
            device_id: self.entity.clone(),
            scope,
            transaction: session.transaction.to_string(),
            samples,
        };
        checkpoint()?;
        op.finish_at_safe_point();
        Ok(response)
    }
}
fn read_frame(stream: &mut UnixStream, nonce: &str) -> io::Result<OledPowerTelemetry> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let end = format!("\n{nonce}:0\n");
    let mut buf = Vec::new();
    let mut chunk = [0; 512];
    while buf.len() < 4096 {
        stream.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(denied)?,
        ))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 || buf.len() + n > 4096 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(body) = buf.strip_suffix(end.as_bytes()) {
            return parse_telemetry(std::str::from_utf8(body).map_err(|_| denied())?)
                .map_err(|_| denied());
        }
    }
    Err(denied())
}

/// In-process production composition for the lock-owning supervisor. Keep the
/// whole host private. Only the owner supplies challenges and the opener. The
/// caller supplies a request, never an authority, lease path or stream.
pub struct SupervisedHost {
    reader: ManagedStatus,
    supervisor: Supervisor,
    owner: Sender<Challenge>,
}

impl SupervisedHost {
    pub fn launch(
        tokens: TokenConfig,
        entity: String,
        task: String,
        original: PathBuf,
        directory: PathBuf,
        owner: Sender<Challenge>,
    ) -> io::Result<Self> {
        let (reader, supervisor) = ManagedStatus::new(tokens, entity, task, original, directory)?;
        Ok(Self {
            reader,
            supervisor,
            owner,
        })
    }
    pub fn gate(&self) -> Arc<LeaseGate> {
        self.reader.gate()
    }
    pub fn preflight(&self, transaction: Uuid, request: Request<()>) -> io::Result<Response> {
        self.reader.handle(
            request,
            self.supervisor.bind(transaction, self.owner.clone(), None),
        )
    }
    /// No caller-side ordering assumption. Each read must pass a new preflight
    /// before the authenticated transport factory can consume the permit.
    pub fn sample(
        &self,
        transaction: Uuid,
        request: Request<()>,
        open: OpenTarget,
    ) -> io::Result<Response> {
        self.reader.handle(
            request,
            self.supervisor
                .bind(transaction, self.owner.clone(), Some(open)),
        )
    }
}
