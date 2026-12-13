//! One Linux operation. No listener, discovery, public routing, recovery writer or retry.
mod roots;
mod transport;
mod wire;
use anyhow::{Context, Result, ensure};
use axum::http::Request;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use uniodeck_core::{
    CallerAuth, TokenConfig,
    lease_gate::managed::single_read::{OriginalVersion, ReadEvidence, ReadGrant},
};
use uniodeck_daemon::{
    managed_status::{Challenge, OpenTarget, SupervisedHost},
    regression_runner::recovery::{Anchor, Claim},
};
use uniodeck_proto::noise_ik::NoiseKeypair;
use uuid::Uuid;
use wire::{History, Link, Plan, Proof};

pub struct Roots {
    pub host: [u8; 32],
    pub controller: [u8; 32],
    pub history: [u8; 32],
    pub target: [u8; 32],
    pub entity: &'static str,
    pub resource: &'static str,
    pub original: &'static str,
    pub journal: &'static str,
}
struct ReadOnly(Anchor);
impl uniodeck_daemon::regression_runner::recovery::Authority for ReadOnly {
    fn load(&self, serial: &str) -> io::Result<Anchor> {
        if serial != self.0.serial {
            return Err(io::Error::other("entity"));
        }
        Ok(self.0.clone())
    }
    fn replace(&self, _: &Anchor, _: &Anchor) -> io::Result<()> {
        Err(io::Error::other("read only"))
    }
}
struct Session {
    control: Link,
    ledger: Link,
    plan: Plan,
    anchor: Anchor,
    reserved: bool,
    base: Instant,
    start: u64,
    last: u64,
}
type Shared = Arc<Mutex<Session>>;
fn history(link: &mut Link, p: &Plan, action: &str, pending: bool) -> Result<Anchor> {
    let h: History = link.rpc(
        action,
        json!({"entity":p.entity,"revision":p.revision,"scope":p.scope}),
    )?;
    ensure!(
        h.plan == *p
            && h.durable
            && h.high_water == p.revision
            && h.pending == pending.then_some(*p.tx.as_bytes())
    );
    ensure!(
        h.anchor.serial == p.entity
            && h.anchor.active == Claim::Clear
            && h.anchor.directory.as_os_str() == roots::ROOTS.context("not enrolled")?.journal
            && h.anchor.directory.read_dir()?.next().transpose()?.is_some()
    );
    Ok(h.anchor)
}
impl Session {
    fn verify(&mut self, action: &str) -> Result<(ReadEvidence, Anchor)> {
        let reserve = action == "reserve";
        ensure!(!reserve || !self.reserved);
        let p = &self.plan;
        let a = history(&mut self.ledger, p, action, self.reserved || reserve)?;
        ensure!(a == self.anchor);
        self.reserved |= reserve;
        let e: Proof = self.control.rpc("proof", json!(action))?;
        let now = self
            .start
            .checked_add(self.base.elapsed().as_millis().try_into()?)
            .context("clock")?;
        ensure!(
            e.plan == *p
                && e.original_current
                && e.authenticated
                && e.continuous
                && e.authorized
                && e.running
                && e.now >= self.last
                && e.now.abs_diff(now) <= 250
                && (p.window.0..p.window.1).contains(&now)
                && (p.window.0..p.window.1).contains(&e.now)
        );
        self.last = e.now;
        let m = std::fs::symlink_metadata(&p.table)?;
        ensure!(p.stamp == (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()));
        // A new remote wait after the library checkpoint cannot carry an old
        // local admission across a history change. Check again before relaying.
        if self.reserved || action == "delivery" {
            ensure!(std::path::Path::new(&p.table).canonicalize()?.as_os_str() == p.table.as_str());
            uniodeck_daemon::regression_runner::recovery::check_before_read(
                &ReadOnly(a.clone()),
                &p.entity,
                &a.directory,
            )?;
            let elapsed: u64 = self.base.elapsed().as_millis().try_into()?;
            ensure!(self.start.checked_add(elapsed).context("clock")? < p.window.1);
        }
        let grant = ReadGrant {
            executor: p.executor.clone(),
            human: p.human,
            entity: p.entity.clone(),
            task: p.task.clone(),
            resource: p.resource.clone(),
            allowed: "telemetry".into(),
            recovery: p.recovery.clone(),
            handback: p.handback.clone(),
            window_ms: p.window,
            scope: p.scope.clone(),
            revision: p.revision,
            original_version: OriginalVersion::from_metadata(&m).context("version")?,
            original_sha256: p.sha,
        };
        Ok((
            ReadEvidence {
                grant,
                now_ms: e.now,
                authorized: e.authorized,
                original_current: e.original_current,
                continuously_locked: e.continuous,
            },
            a,
        ))
    }
}
fn lock(shared: &Shared) -> Result<std::sync::MutexGuard<'_, Session>> {
    shared.lock().map_err(|_| anyhow::anyhow!("closed"))
}
fn socket(fd: OwnedFd) -> Result<UnixStream> {
    let s = UnixStream::from(fd);
    ensure!(s.peer_addr()?.is_unnamed() && s.local_addr()?.is_unnamed());
    Ok(s)
}
fn run() -> Result<()> {
    ensure!(std::env::args_os().count() == 1);
    let roots = roots::ROOTS.context("unprovisioned")?;
    let keys = HashSet::from([roots.host, roots.controller, roots.history, roots.target]);
    ensure!(keys.len() == 4 && !keys.contains(&[0; 32]));
    // Private anonymous bootstrap supplied only by the owner. Neither fd is a trust root.
    let mut control = socket(io::stdin().as_fd().try_clone_to_owned()?)?;
    let ledger = socket(io::stdout().as_fd().try_clone_to_owned()?)?;
    let mut bootstrap = [0; 56];
    wire::exact(
        &mut control,
        &mut bootstrap,
        Instant::now() + Duration::from_secs(1),
    )?;
    let secret: [u8; 32] = bootstrap[..32].try_into()?;
    ensure!(NoiseKeypair::from_private(secret)?.public == roots.host);
    let tx = Uuid::from_slice(&bootstrap[32..48])?;
    let epoch = u64::from_be_bytes(bootstrap[48..].try_into()?);
    ensure!(epoch > 0 && !tx.is_nil());
    let mut control = Link::connect(control, &secret, &roots.controller, tx, epoch)?;
    let first: Proof = control.rpc("start", Value::Null)?;
    let p = first.plan;
    ensure!(
        first.authenticated
            && first.authorized
            && first.original_current
            && first.continuous
            && first.running
            && p.tx == tx
            && p.revision == epoch
            && p.history_generation > 0
            && p.pause > 0
            && p.entity == roots.entity
            && p.resource == roots.resource
            && p.table == roots.original
            && p.target == roots.target
            && (p.window.0..p.window.1).contains(&first.now)
    );
    let dual = match p.scope.as_str() {
        "status.dual" => true,
        "status.preflight" => false,
        _ => anyhow::bail!("scope"),
    };
    let mut ledger = Link::connect(ledger, &secret, &roots.history, tx, epoch)?;
    let anchor = history(&mut ledger, &p, "admit", false)?;
    let session = Arc::new(Mutex::new(Session {
        control,
        ledger,
        anchor,
        plan: p.clone(),
        reserved: false,
        base: Instant::now(),
        start: first.now,
        last: first.now,
    }));
    // Convert independently authenticated role into private one-operation bearer credentials.
    let tokens = TokenConfig::new(Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    let (sender, receiver) = mpsc::channel::<Challenge>();
    let host = SupervisedHost::launch(
        tokens.clone(),
        p.entity.clone(),
        p.task.clone(),
        p.table.clone().into(),
        roots.journal.into(),
        sender,
    )?;
    let bearer = if p.human {
        host.gate().request_takeover(
            &CallerAuth::Human {
                token: tokens.human_token.clone(),
            },
            "managed",
        )?;
        tokens.human_token
    } else {
        tokens.agent_token
    };
    let admission = host.gate().pause_epoch();
    let req = Request::get(format!(
        "/supervised/v1/devices/{}/power{}",
        p.entity,
        if dual { "" } else { "?preflight=true" }
    ))
    .header("authorization", format!("Bearer {bearer}"))
    .header("x-uniodeck-caller", &p.executor)
    .body(())?;
    let monitor = session.clone();
    let worker = thread::spawn(move || -> Result<()> {
        for q in receiver {
            let proof = {
                let mut s = lock(&monitor)?;
                ensure!(
                    q.transaction == tx && q.entity == s.plan.entity && q.scope == s.plan.scope
                );
                s.verify("check")?
            };
            q.reply
                .send(proof)
                .map_err(|_| anyhow::anyhow!("cancelled"))?;
        }
        Ok(())
    });
    let (join_tx, join_rx) = mpsc::sync_channel(1);
    let result = if dual {
        let bound = session.clone();
        let open: OpenTarget = Box::new(move |permit| {
            transport::open(bound, permit, admission, secret, join_tx)
                .map_err(|_| io::Error::other("open denied"))
        });
        host.sample(tx, req, open)
    } else {
        host.preflight(tx, req)
    };
    drop(host);
    worker.join().map_err(|_| anyhow::anyhow!("monitor"))??;
    if dual {
        match join_rx.try_recv() {
            Ok(join) => join.join().map_err(|_| anyhow::anyhow!("bridge"))??,
            Err(_) => anyhow::bail!("no authenticated stream"),
        }
    }
    let response = result?;
    ensure!(response.live_read == dual && response.samples.len() == if dual { 2 } else { 0 });
    let mut s = lock(&session)?;
    ensure!(s.reserved == dual);
    s.verify("delivery")?;
    // Only the authenticated controller receives results. This does not retire pending.
    let accepted: bool = s.control.rpc("deliver", serde_json::to_value(response)?)?;
    ensure!(accepted);
    Ok(())
}
fn main() {
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(15));
        std::process::exit(124)
    });
    if run().is_err() {
        std::process::exit(1)
    }
}
