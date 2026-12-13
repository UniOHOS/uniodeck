//! Physical regression boundary. The composition root supplies a trusted,
//! per-device private directory and a transport bound to a single session.
//! No session is inferred from an HTTP field, YAML, or a previous invocation.
use super::*;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use uniodeck_adapters::traits::{PowerAction, PowerFence};
use uniodeck_adapters::{AdapterError, AdapterResult, PowerGuardPolicy};

use blake2::{Blake2b512, Digest};
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Claim {
    Clear,
    Pending([u8; 16]),
}

/// Read only from the independent, trusted per-entity authority. Never derive
/// this record by inspecting a requested directory or provisioning on lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub serial: String,
    pub directory: std::path::PathBuf,
    pub dev: u64,
    pub ino: u64,
    /// Lowercase BLAKE2b-512 of the canonical journal inventory.
    pub digest: String,
    pub active: Claim,
}

/// Local, independent, durable, anti-rollback authority, keyed by physical
/// identity, never by a selectable state path. Unknown, stale or ambiguous
/// commit must remain blocked across restarts. Methods perform no device I/O.
pub trait Authority: Sync {
    fn load(&self, serial: &str) -> io::Result<Anchor>;
    /// Durable compare-and-swap including readback. On any mismatch or
    /// ambiguous publication keep the entity quarantined across restarts.
    fn replace(&self, expected: &Anchor, next: &Anchor) -> io::Result<()>;
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("recovery state pending or untrusted"))
    }
}
fn bound(a: &Anchor, serial: &str, dir: &Path) -> io::Result<()> {
    require(
        !serial.trim().is_empty()
            && serial == a.serial
            && dir.is_absolute()
            && dir.as_os_str() == a.directory.as_os_str()
            && dir.canonicalize()?.as_os_str() == dir.as_os_str(),
    )?;
    let m = dir.symlink_metadata()?;
    require(m.is_dir() && m.mode() & 0o777 == 0o700 && m.dev() == a.dev && m.ino() == a.ino)
}

/// Hash all completed records, including their filenames and lengths.
/// A marker, symlink, invalid name, orphan, unreadable file or oversized
/// inventory fails closed. The authority must never auto-enroll an inventory.
fn inventory(dir: &Path, omit: Option<uuid::Uuid>) -> io::Result<String> {
    let mut files = BTreeMap::new();
    let mut budget = 64_u64 * 1024 * 1024;
    for entry in dir.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        // Only Journal::validate may exclude a live pair. It separately
        // proves the two hard links and the exact intent bytes.
        if omit.is_some() && name == "pending" {
            continue;
        }
        let id = name
            .to_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .ok_or_else(|| io::Error::other("unknown journal entry"))?;
        require(!id.is_nil() && name == std::ffi::OsStr::new(&id.to_string()))?;
        if Some(id) == omit {
            continue;
        }
        let m = entry.path().symlink_metadata()?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o777 == 0o600
                && m.len() > 0
                && m.len() <= budget
                && files.len() < 16384,
        )?;
        budget -= m.len();
        files.insert(id, (entry.path(), m.len()));
    }
    let mut hash = Blake2b512::new();
    for (id, (path, len)) in files {
        use std::io::Read;
        let mut buf = Vec::new();
        File::open(path)?.take(len + 1).read_to_end(&mut buf)?;
        require(
            buf.len() as u64 == len && buf.ends_with(b"\n") && std::str::from_utf8(&buf).is_ok(),
        )?;
        hash.update(id.as_bytes());
        hash.update(len.to_le_bytes());
        hash.update(buf);
    }
    Ok(hex::encode(hash.finalize()))
}

/// Read-only first-read barrier for discovery, telemetry, lifecycle, WS, etc.
/// Caller holds the same exclusive resource guard through dispatch and must
/// separately revalidate authorization. Ok is never a reusable permission.
pub fn check_before_read(authority: &dyn Authority, serial: &str, dir: &Path) -> io::Result<()> {
    checked(authority, serial, dir).map(drop)
}
fn checked<T: Authority + ?Sized>(authority: &T, serial: &str, dir: &Path) -> io::Result<Anchor> {
    let a = authority.load(serial)?;
    bound(&a, serial, dir)?;
    require(a.active == Claim::Clear && a.digest == inventory(dir, None)?)?;
    Ok(a)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Admit,
    Check,
    Power(PowerAction),
    Finish(PowerAction),
    Collect,
    Seal,
}

/// Constructed by the host only. The opaque binding must identify the exact
/// principal, resource, generation, window and approved recovery plan.
pub struct Binding<'a> {
    pub run: uuid::Uuid,
    pub serial: &'a str,
    pub binding: uuid::Uuid,
    pub generation: u64,
    pub directory: &'a Path,
}

/// Only a trusted recovery authority can provide coverage. ReadOnly permits
/// observing a daily skip but never mutating the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    ReadOnly,
    Covered,
    AlreadyRequired,
}

#[async_trait::async_trait]
pub trait Host: Authority {
    /// Recheck after all queue waits, verifying the complete binding (including mode generation,
    /// cancellation, takeover and recovery coverage) under atomic protection.
    /// Reject if the device cannot fence queued work and drain cancellation.
    async fn enter(&self, scope: &Binding<'_>, action: Action) -> AdapterResult<Box<dyn Send>>;
    /// Trusted obligation already established outside the suite.
    fn plan(&self, scope: &Binding<'_>) -> AdapterResult<Plan>;
    /// Only accepts adapter-generated commands. No retries or detached I/O.
    async fn command(
        &self,
        cmd: String,
        timeout: Duration,
    ) -> Result<(i32, String, String), String>;
    /// Fixed read-only operations. A false assertion is a business failure.
    async fn check(&self) -> AdapterResult<bool>;
    async fn collect(&self) -> AdapterResult<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Recovery {
    NotRequired,
    Verified,
    Pending,
}

#[derive(Debug)]
pub struct Outcome {
    pub rows: Vec<RegressionStepResult>,
    pub recovery: Recovery,
    pub business: RunStatus,
}

impl Outcome {
    /// Fail closed for the combined step and recovery result. Additional
    /// evidence gates such as crash deltas must still be applied by the host.
    pub fn status(&self) -> RunStatus {
        if self.recovery == Recovery::Pending {
            RunStatus::Fail
        } else {
            self.business
        }
    }
}

struct Journal {
    claim: Anchor,
    expected: parking_lot::Mutex<Blake2b512>,
    started: Instant,
    file: File,
    directory: File,
}
impl Journal {
    fn start(scope: &Binding<'_>, host: &dyn Host) -> io::Result<Self> {
        let prior = checked(host, scope.serial, scope.directory)?;
        let claim = Anchor {
            active: Claim::Pending(*scope.run.as_bytes()),
            ..prior.clone()
        };
        require(!scope.directory.join(scope.run.to_string()).try_exists()?)?;
        host.replace(&prior, &claim)?;
        require(host.load(scope.serial)? == claim)?;
        bound(&claim, scope.serial, scope.directory)?;
        require(inventory(scope.directory, None)? == claim.digest)?;
        let directory = File::open(scope.directory)?;
        let path = scope.directory.join(scope.run.to_string());
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let log = Self {
            claim,
            expected: parking_lot::Mutex::new(Blake2b512::new()),
            file,
            directory,
            started: Instant::now(),
        };
        log.record(&format!(
            "pending run={} binding={} generation={}",
            scope.run, scope.binding, scope.generation
        ))?;
        // One unresolved claim per physical resource, even after restart.
        std::fs::hard_link(path, scope.directory.join("pending"))?;
        log.directory.sync_all()?;
        Ok(log)
    }
    fn record(&self, event: &str) -> io::Result<()> {
        let line = format!("{}us {event}\n", self.started.elapsed().as_micros());
        (&self.file).write_all(line.as_bytes())?;
        self.expected.lock().update(line.as_bytes());
        self.file.sync_all()
    }
    fn validate(&self, scope: &Binding<'_>, host: &dyn Host) -> io::Result<()> {
        require(host.load(scope.serial)? == self.claim)?;
        bound(&self.claim, scope.serial, scope.directory)?;
        require(inventory(scope.directory, Some(scope.run))? == self.claim.digest)?;
        let m = self.file.metadata()?;
        require(m.nlink() == 2 && m.mode() & 0o777 == 0o600 && m.len() <= 64 * 1024 * 1024)?;
        for name in ["pending".to_string(), scope.run.to_string()] {
            let link = scope.directory.join(name).symlink_metadata()?;
            require(link.dev() == m.dev() && link.ino() == m.ino())?;
        }
        let data = std::fs::read(scope.directory.join(scope.run.to_string()))?;
        require(Blake2b512::digest(data) == self.expected.lock().clone().finalize())
    }
    fn seal(self, scope: &Binding<'_>, state: Recovery, host: &dyn Host) -> io::Result<()> {
        self.validate(scope, host)?;
        self.record(&format!("complete {state:?}"))?;
        // Evidence is durable before releasing the claim. A stale claim
        // after a crash is conservative and requires manual resolution.
        std::fs::remove_file(scope.directory.join("pending"))?;
        #[cfg(test)]
        if FAIL_DIR_SYNC.with(|v| v.replace(false)) {
            return Err(io::Error::other("injected final directory sync failure"));
        }
        self.directory.sync_all()?;
        bound(&self.claim, scope.serial, scope.directory)?;
        require(inventory(scope.directory, Some(scope.run))? == self.claim.digest)?;
        let data = std::fs::read(scope.directory.join(scope.run.to_string()))?;
        require(Blake2b512::digest(data) == self.expected.into_inner().finalize())?;
        let clean = Anchor {
            active: Claim::Clear,
            digest: inventory(scope.directory, None)?,
            ..self.claim.clone()
        };
        // No fallible local cleanup after the authority confirms publication.
        host.replace(&self.claim, &clean)
    }
}

fn pending(_: io::Error) -> AdapterError {
    AdapterError::Transport("pending: recovery journal".into())
}

struct Session<'a> {
    host: &'a dyn Host,
    scope: &'a Binding<'a>,
    log: Journal,
    plan: Plan,
    finishing: bool,
    required: bool,
    stopped: bool,
}
impl Session<'_> {
    async fn enter(&self, action: Action) -> AdapterResult<Box<dyn Send>> {
        self.log
            .record(&format!("intent {action:?}"))
            .map_err(pending)?;
        let guard = self.host.enter(self.scope, action).await?;
        self.log.validate(self.scope, self.host).map_err(pending)?;
        Ok(guard)
    }
    async fn apply(
        &self,
        policy: &PowerGuardPolicy,
    ) -> AdapterResult<uniodeck_adapters::PowerGuardReport> {
        VendorAdapter::enforce_power_guard_controlled(self.scope.serial, policy, self, |cmd, t| {
            self.host.command(cmd, t)
        })
        .await
    }
    async fn settle(&mut self) -> AdapterResult<Recovery> {
        if self.stopped {
            return Err(AdapterError::Transport("pending: interrupted".into()));
        }
        if !self.required {
            return Ok(Recovery::NotRequired);
        }
        self.finishing = true;
        // One fixed plan with the same effective policy at both boundaries.
        let policy = PowerGuardPolicy {
            unattended_mode: true,
            target_min_soc_pct: crate::device_manager::DEFAULT_POWER_BYPASS_SOC_PCT,
            bypass_soc_pct: crate::device_manager::DEFAULT_POWER_BYPASS_SOC_PCT,
            verify_screen_off_dual_sample: true,
        };
        let report = self.apply(&policy).await?;
        if power_outcome(&report, &policy) != PowerOutcome::Passed {
            return Err(AdapterError::Transport(
                "pending: missing finish evidence".into(),
            ));
        }
        Ok(Recovery::Verified)
    }
}
#[async_trait::async_trait]
impl PowerFence for Session<'_> {
    async fn begin(&self, serial: &str, action: PowerAction) -> AdapterResult<Box<dyn Send>> {
        if serial != self.scope.serial
            || self.stopped
            || (self.plan == Plan::ReadOnly && action != PowerAction::Sample)
        {
            return Err(AdapterError::AuthenticationRequired("pending".into()));
        }
        self.enter(if self.finishing {
            Action::Finish(action)
        } else {
            Action::Power(action)
        })
        .await
    }
    fn acknowledged(&self, action: PowerAction) -> AdapterResult<()> {
        self.log
            .record(&format!("command_ok {action:?}"))
            .map_err(pending)
    }
    fn observed(&self, sample: &str) -> AdapterResult<()> {
        self.log.record(sample).map_err(pending)
    }
}
#[async_trait::async_trait]
impl StepExecutor for Session<'_> {
    fn ordered(&self) -> bool {
        true
    }
    async fn power(
        &mut self,
        params: serde_json::Value,
    ) -> Result<LifecycleResponseDto, DeviceManagerError> {
        let policy = power_policy(&params)?;
        let result = self.apply(&policy).await;
        match result.as_ref().map(|r| power_outcome(r, &policy)) {
            Ok(PowerOutcome::Passed) => self.required = true,
            Ok(PowerOutcome::Skipped) if !self.required => {}
            _ => self.stopped = true,
        }
        Ok(crate::device_manager::power_response(
            "controlled",
            &policy,
            result,
        ))
    }
    async fn other(&mut self, step: &RegressionStep) -> (bool, String) {
        if step.action != "assert_telemetry" || !step.fields.is_empty() {
            return (false, "unsupported controlled action".into());
        }
        let check = async {
            let _permit = self.enter(Action::Check).await?;
            self.host.check().await
        }
        .await;
        match check {
            Ok(ok) => (ok, "telemetry assertion".into()),
            Err(_) => {
                self.stopped = true;
                (false, "pending: check interrupted".into())
            }
        }
    }
}

/// Returns pending separately from the business verdict. A pending result is
/// always ineligible, even if every business assertion passed.
pub async fn execute(scope: &Binding<'_>, host: &dyn Host, steps: &[RegressionStep]) -> Outcome {
    let mut outcome = Outcome {
        rows: Vec::new(),
        business: RunStatus::Fail,
        recovery: Recovery::Pending,
    };
    if scope.serial.trim().is_empty()
        || scope.run.is_nil()
        || scope.binding.is_nil()
        || steps.is_empty()
    {
        return outcome;
    }
    if checked(host, scope.serial, scope.directory).is_err() {
        return outcome;
    }
    let Ok(admission) = host.enter(scope, Action::Admit).await else {
        return outcome;
    };
    let Ok(log) = Journal::start(scope, host) else {
        return outcome;
    };
    let Ok(plan) = host.plan(scope) else {
        return outcome;
    };
    if log
        .record(&format!("plan {plan:?}"))
        .and_then(|_| log.validate(scope, host))
        .is_err()
    {
        return outcome;
    }
    drop(admission);
    let mut session = Session {
        host,
        scope,
        log,
        finishing: false,
        plan,
        required: plan == Plan::AlreadyRequired,
        stopped: false,
    };
    outcome.rows = run_steps(steps, &mut session).await;
    outcome.business = score_steps(&mut outcome.rows, 0).3;
    if session
        .log
        .record(&format!("business {}", outcome.business.as_str()))
        .is_err()
    {
        return outcome;
    }
    let Ok(state) = session.settle().await else {
        let _ = session.log.record("pending: interrupted or unverified");
        return outcome;
    };
    {
        let Ok(_permit) = session.enter(Action::Collect).await else {
            return outcome;
        };
        if host.collect().await.is_err() {
            return outcome;
        }
    }
    let Ok(_permit) = session.enter(Action::Seal).await else {
        return outcome;
    };
    if session.log.seal(scope, state, host).is_ok() {
        outcome.recovery = state;
    }
    outcome
}

#[cfg(test)]
mod tests;

#[cfg(test)]
thread_local! { static FAIL_DIR_SYNC: std::cell::Cell<bool> = const {std::cell::Cell::new(false)}; }
