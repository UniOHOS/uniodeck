//! Standalone isolated controller, history custodian and adapter processes.
//! The deterministic fixture identities below never enter the host source.
#![allow(dead_code)]
#[path = "../wire.rs"]
mod wire;
use anyhow::{Context, Result, ensure};
use blake2::Blake2b512;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Write, stdin},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uniodeck_daemon::regression_runner::recovery::{Anchor, Claim};
use uniodeck_proto::noise_ik::*;
use uuid::Uuid;
use wire::*;
const ENTITY: &str = "LAB-A";
const TABLE: &str = include_str!("../../../crates/uniodeck-core/tests/fixtures/home_list.md");
const START: u64 = 946684800000;
fn key(i: u8) -> NoiseKeypair {
    NoiseKeypair::from_private([i; 32]).unwrap()
}
fn note(line: &str) {
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open("events")
            .unwrap(),
        "{line}"
    )
    .unwrap()
}
fn write_new(name: &str, v: &Value) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(name)?;
    let data = serde_json::to_vec(v)?;
    file.write_all(&data)?;
    file.sync_all()?;
    fs::File::open(Path::new(name).parent().unwrap())?.sync_all()?;
    ensure!(fs::read(name)? == data);
    Ok(())
}
fn get(name: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(name)?)?)
}
fn root(name: &str) -> String {
    std::env::current_dir()
        .unwrap()
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}
fn enroll() -> Result<()> {
    fs::create_dir("vault")?;
    fs::create_dir("audit")?;
    fs::write("table", TABLE)?;
    fs::write(
        "isolated/roots.rs",
        format!(
            "pub const ROOTS:Option<super::Roots>=Some(super::Roots{{host:{:?},controller:{:?},history:{:?},target:{:?},entity:\"LAB-A\",resource:\"SIM-1\",original:{:?},journal:{:?}}});",
            key(1).public,
            key(2).public,
            key(3).public,
            key(4).public,
            root("table"),
            root("local/history")
        ),
    )?;
    Ok(())
}
fn provision(g: u64) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create("local")?;
    fs::DirBuilder::new().mode(0o700).create("local/history")?;
    fs::set_permissions("local/history", fs::Permissions::from_mode(0o700))?;
    let id = Uuid::from_u128(g.into());
    let data = format!("synthetic archived record {g}\n");
    let rec_path = format!("local/history/{id}");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&rec_path)?
        .write_all(data.as_bytes())?;
    fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600))?;
    let mut h = Blake2b512::new();
    h.update(id.as_bytes());
    h.update((data.len() as u64).to_le_bytes());
    h.update(data);
    let m = fs::metadata("local/history")?;
    let a = Anchor {
        serial: ENTITY.into(),
        directory: root("local/history").into(),
        dev: m.dev(),
        ino: m.ino(),
        digest: hex::encode(h.finalize()),
        active: Claim::Clear,
    };
    let v = json!({"generation":g,"anchor":a});
    write_new("local/view", &v)?;
    write_new(&format!("vault/head-{g}"), &v)?;
    println!("enrolled {v}");
    Ok(())
}
fn plan(case: &str, revision: u64, tx: Uuid) -> Result<Plan> {
    let m = fs::metadata("table")?;
    let g = get("local/view")?["generation"].as_u64().unwrap();
    Ok(Plan {
        tx,
        revision,
        pause: 30,
        human: case == "human",
        executor: "orca_session_id:11111111-1111-4111-8111-111111111111".into(),
        task: "9001".into(),
        scope: if case.starts_with("preflight") {
            "status.preflight"
        } else {
            "status.dual"
        }
        .into(),
        resource: "SIM-1".into(),
        entity: ENTITY.into(),
        window: (START, START + 300000),
        recovery: "停止读取并核无残留".into(),
        handback: "待双采核验".into(),
        table: root("table"),
        stamp: (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()),
        sha: Sha256::digest(fs::read("table")?).into(),
        history_generation: g,
        target: key(4).public,
    })
}
fn versions(prefix: &str) -> Result<Vec<u64>> {
    let mut a = vec![];
    for path in fs::read_dir("vault")? {
        let name = path?.file_name();
        if let Some(n) = name.to_str().unwrap().strip_prefix(prefix) {
            a.push(n.parse()?);
        }
    }
    a.sort();
    Ok(a)
}
fn pending() -> Result<Vec<u64>> {
    let mut list = vec![];
    for r in versions("pending-")? {
        let name = format!("vault/closed-{r}");
        if !Path::new(&name).exists() {
            list.push(r)
        } else {
            ensure!(get(&name)?["request"] == get(&format!("vault/pending-{r}"))?);
        }
    }
    Ok(list)
}
fn ledger(q: &Message, p: &Plan) -> Result<Value> {
    let g = *versions("head-")?
        .last()
        .context("missing independent enrollment")?;
    let current = get(&format!("vault/head-{g}"))?;
    let a: Anchor = serde_json::from_value(current["anchor"].clone())?;
    ensure!(current["generation"] == g);
    let mut highest = versions("admit-")?.last().copied().unwrap_or(0);
    let mut unresolved = pending()?;
    let rev = p.revision;
    let entry = format!("vault/admit-{rev}");
    if q.action == "admit" && unresolved.is_empty() && g == p.history_generation && rev > highest {
        for old in versions("admit-")? {
            ensure!(get(&format!("vault/admit-{old}"))?["tx"] != p.tx.to_string());
        }
        write_new(&entry, &json!(p))?;
        highest = rev;
    } else if q.action != "admit" {
        ensure!(get(&entry)? == json!(p) && highest == rev && g == p.history_generation);
        if q.action == "reserve" {
            ensure!(unresolved.is_empty());
            write_new(&format!("vault/pending-{rev}"), &json!(p))?;
            write_new("local/pending", &json!(p))?;
            unresolved = pending()?;
            note("durable_pending");
        } else {
            ensure!(q.action == "check" || q.action == "delivery");
        }
    } else if unresolved.is_empty() && g == p.history_generation {
        anyhow::bail!("already consumed");
    }
    ensure!(unresolved.len() <= 1);
    let pending = if let Some(r) = unresolved.first() {
        Some(
            *Uuid::parse_str(get(&format!("vault/pending-{r}"))?["tx"].as_str().unwrap())?
                .as_bytes(),
        )
    } else {
        None
    };
    note(&format!(
        "history {} g={g} high={highest} pending={pending:?}",
        q.action
    ));
    let mut pinned = p.clone();
    pinned.history_generation = g;
    Ok(json!(History {
        plan: pinned,
        anchor: a,
        high_water: highest,
        durable: true,
        pending
    }))
}
fn until() -> Instant {
    Instant::now() + Duration::from_secs(9)
}
struct Server {
    io: UnixStream,
    noise: NoiseTransport,
    tx: Uuid,
}
impl Server {
    fn start(mut io: UnixStream, k: u8, p: &Plan) -> Result<(Self, Message)> {
        let mut h = NoiseResponder::new(&key(k).private)?;
        let m = h.read_msg1(
            &recv(&mut io, until())?,
            &TofuAllowlist::from_pubkeys([key(1).public])?,
        )?;
        ensure!(m.payload.conn_epoch == p.revision && m.payload.session_id == p.tx.to_string());
        let (reply, wait) = h.write_msg2()?;
        send(&mut io, &reply, until())?;
        let (msg, noise) = wait.decrypt_first_and_commit(
            &recv(&mut io, until())?,
            &mut SessionCommitTracker::new(),
            None,
            None,
        )?;
        let q: Message = serde_json::from_slice(&msg)?;
        ensure!(q.tx == p.tx);
        Ok((
            Self {
                io,
                noise,
                tx: p.tx,
            },
            q,
        ))
    }
    fn answer(&mut self, mut q: Message, data: Value) -> Result<()> {
        q.data = data;
        send(
            &mut self.io,
            &self.noise.encrypt_message(&serde_json::to_vec(&q)?)?,
            until(),
        )
    }
    fn next(&mut self) -> Result<Message> {
        let bytes = recv(&mut self.io, until())?;
        let q: Message = serde_json::from_slice(&self.noise.decrypt_message(&bytes)?)?;
        ensure!(q.tx == self.tx);
        Ok(q)
    }
}
fn service(kind: &str, case: &str) -> Result<()> {
    let p: Plan = serde_json::from_slice(&fs::read("request")?)?;
    let peer = kind == "peer";
    let id = if peer {
        if case == "wrong_key" { 5 } else { 4 }
    } else {
        3
    };
    let (mut s, mut q) = Server::start(
        UnixStream::from(stdin().as_fd().try_clone_to_owned()?),
        id,
        &p,
    )?;
    let mut frames = 0;
    let mut previous = String::new();
    loop {
        let value = if !peer {
            ledger(&q, &p)?
        } else {
            match q.action.as_str() {
                "bind" => {
                    ensure!(q.data == json!([ENTITY, "SIM-1", p.revision, p.pause, "status.dual"]));
                    note("handshake");
                    if case == "wrong_mapping" {
                        json!("OTHER")
                    } else {
                        q.data.clone()
                    }
                }
                "power" => {
                    ensure!(q.data[0] == frames && frames < 2);
                    let nonce = q.data[1].as_str().unwrap();
                    ensure!(nonce != previous);
                    note("frame");
                    write_new(
                        &format!("audit/{}-{frames}", p.tx),
                        &json!({"index":frames,"nonce":nonce,"tx":p.tx.to_string()}),
                    )?;
                    write_new(
                        &format!("audit/{}-{frames}.terminal", p.tx),
                        &json!({"nonce":nonce,"result":if case=="drop"{"interrupted"}else{"read_finished"}}),
                    )?;
                    if case == "drop" {
                        return Ok(());
                    }
                    let end = if case == "stale" && frames == 1 {
                        &previous
                    } else {
                        nonce
                    };
                    let result = json!(format!(
                        "UNATTENDED=0\nSOC={}\nBRI=112\nSUSP=0\nDisplay Id=0 State=1\n\n{end}:0\n",
                        62 + frames
                    ));
                    previous = nonce.into();
                    frames += 1;
                    result
                }
                "stop" => {
                    ensure!(frames == 2);
                    note("stop");
                    if case == "no_stop" {
                        json!("unknown")
                    } else {
                        json!("stopped-and-drained")
                    }
                }
                _ => anyhow::bail!("unexpected action"),
            }
        };
        s.answer(q, value)?;
        q = match s.next() {
            Ok(q) => q,
            Err(_) => break,
        };
    }
    Ok(())
}
fn pipe(io: UnixStream) -> Stdio {
    Stdio::from(OwnedFd::from(io))
}
fn start(kind: &str, case: &str, io: UnixStream) -> Result<Child> {
    Ok(Command::new(std::env::current_exe()?)
        .args([kind, case])
        .stdin(pipe(io))
        .spawn()?)
}
fn count(key: &str) -> usize {
    fs::read_to_string("events")
        .unwrap_or_default()
        .lines()
        .filter(|&x| x == key)
        .count()
}
fn controller(case: &str, p: &Plan, mut io: UnixStream, host: &mut Child) -> Result<()> {
    io.write_all(&key(1).private)?;
    io.write_all(p.tx.as_bytes())?;
    io.write_all(&p.revision.to_be_bytes())?;
    let (mut s, mut q) = Server::start(io, if case == "wrong_root" { 6 } else { 2 }, p)?;
    let epoch = Instant::now();
    let mut peer = None;
    let mut checks = 0;
    let result = (|| -> Result<()> {
        loop {
            let data = match q.action.as_str() {
                "start" | "proof" => {
                    checks += 1;
                    let mut plan = p.clone();
                    if case == "wrong_target" {
                        plan.entity = "other".into()
                    }
                    if case == "wrong_role" {
                        plan.human = true
                    }
                    if case == "identity" {
                        plan.executor = plan.executor.replace("orca_session_id", "another")
                    }
                    if case == "pause" && checks > 4 {
                        plan.pause += 1
                    }
                    if case == "epoch" && checks > 3 {
                        plan.revision += 1
                    }
                    if case == "late_table" && checks == 6 {
                        fs::write("table", TABLE)?
                    }
                    if case == "late_history" && q.data == "reserve" {
                        fs::write("local/history/pending", "orphan")?
                    }
                    let now = if case == "expired" {
                        START + 300000
                    } else {
                        START + epoch.elapsed().as_millis() as u64
                    };
                    let sent = count("frame");
                    if case == "cancel" && sent > 0 {
                        anyhow::bail!("cancel supervision")
                    }
                    json!(Proof {
                        plan,
                        now,
                        authenticated: case != "unknown",
                        original_current: true,
                        authorized: !(case == "late_revoke" && sent == 2),
                        continuous: !(case == "revoke" && sent > 0),
                        running: true
                    })
                }
                "open" | "relay" => {
                    if q.action == "open" {
                        ensure!(peer.is_none() && checks >= 9 && pending()? == vec![p.revision]);
                        note("connect");
                        let (a, b) = UnixStream::pair()?;
                        peer = Some((a, start("peer", case, b)?));
                        if case == "stall" {
                            std::thread::sleep(Duration::from_millis(900));
                        }
                    }
                    let (socket, _) = peer.as_mut().unwrap();
                    send(socket, &hex::decode(q.data.as_str().unwrap())?, until())?;
                    let reply = recv(socket, until())?;
                    if case == "kill" && count("frame") == 1 {
                        host.kill()?;
                        note("killed");
                        anyhow::bail!("forced exit")
                    }
                    json!(hex::encode(reply))
                }
                "deliver" => {
                    note("delivery");
                    write_new(&format!("audit/delivery-{}", p.tx), &q.data)?;
                    ensure!(
                        q.data["transaction"] == p.tx.to_string()
                            && q.data["device_id"] == ENTITY
                            && q.data["original_sha256"] == hex::encode(p.sha)
                            && q.data["revision"] == p.revision
                            && q.data["history_blake2b"] == get("local/view")?["anchor"]["digest"]
                    );
                    let a = q.data["samples"].as_array().unwrap();
                    if p.scope == "status.dual" {
                        ensure!(
                            a.len() == 2
                                && a[1]["started_ms"].as_u64().unwrap()
                                    >= a[0]["finished_ms"].as_u64().unwrap() + 3000
                        );
                        ensure!(a[1]["observation"] != a[0]["observation"] && count("stop") == 1);
                    } else {
                        ensure!(a.is_empty() && q.data["live_read"] == false)
                    }
                    note("verified");
                    json!(true)
                }
                _ => anyhow::bail!("bad RPC"),
            };
            s.answer(q, data)?;
            q = match s.next() {
                Ok(q) => q,
                Err(_) => break,
            };
        }
        Ok(())
    })();
    if let Some((io, mut child)) = peer {
        drop(io);
        let pid = child.id();
        let status = child.wait()?;
        ensure!(status.success());
        write_new(
            &format!("audit/peer-{}", p.tx),
            &json!({"pid":pid,"tx":p.tx.to_string(),"exit":status.code(),"frames":count("frame")}),
        )?;
    }
    result
}
fn invoke(case: &str, r: u64, id: Uuid, expected: [usize; 4]) -> Result<()> {
    fs::write("events", "")?;
    let p = plan(case, r, id)?;
    fs::write("request", serde_json::to_vec(&p)?)?;
    let (owner, a) = UnixStream::pair()?;
    let (custodian, b) = UnixStream::pair()?;
    let mut history = start("history", case, custodian)?;
    let mut host = Command::new("./isolated-read")
        .stdin(pipe(a))
        .stdout(pipe(b))
        .spawn()?;
    let start = Instant::now();
    let result = controller(case, &p, owner, &mut host);
    let exit = host.wait()?;
    history.wait()?;
    if count("connect") == 1 {
        write_new(
            &format!("audit/host-{}", p.tx),
            &json!({"pid":host.id(),"tx":p.tx.to_string(),"exit":exit.to_string(),"revision":r,"frames":count("frame")}),
        )?;
    }
    let actual = [
        count("connect"),
        count("handshake"),
        count("frame"),
        count("delivery"),
    ];
    let elapsed = start.elapsed().as_millis();
    println!(
        "case={case} pid={} rev={r} gen={} tx={id} window={:?} exit={exit} delta={actual:?} ms={elapsed} pending={:?} controller={result:?}",
        host.id(),
        p.history_generation,
        p.window,
        pending().ok()
    );
    fs::write(format!("audit/events-{case}-{r}"), fs::read("events")?)?;
    ensure!(
        actual == expected
            && exit.success() == (expected[3] == 1)
            && count("verified") == expected[3]
    );
    if case == "stall" {
        ensure!(elapsed < 2500)
    }
    Ok(())
}
fn receipt(rev: u64) -> Result<Value> {
    let request = get(&format!("vault/pending-{rev}"))?;
    let tx = request["tx"].as_str().unwrap();
    let peer = get(&format!("audit/peer-{tx}"))?;
    let host = get(&format!("audit/host-{tx}"))?;
    ensure!(peer["tx"] == tx && host["tx"] == tx && peer["exit"] == 0 && host["revision"] == rev);
    let n = peer["frames"].as_u64().context("frame count")?;
    ensure!(n <= 2 && host["frames"] == n && get(&format!("vault/admit-{rev}"))? == request);
    let mut frames = vec![];
    let total = fs::read_dir("audit")?
        .filter_map(|v| v.ok())
        .filter(|v| {
            v.file_name()
                .to_string_lossy()
                .starts_with(&format!("{tx}-"))
        })
        .count();
    ensure!(total == 2 * n as usize);
    for i in 0..n {
        let path = format!("audit/{tx}-{i}");
        let input = get(&path)?;
        let terminal = get(&format!("{path}.terminal"))?;
        ensure!(
            input["tx"] == tx
                && input["index"] == i
                && terminal["nonce"] == input["nonce"]
                && matches!(
                    terminal["result"].as_str(),
                    Some("read_finished" | "interrupted")
                )
        );
        frames.push(json!({"input":input,"terminal":terminal}));
    }
    Ok(
        json!({"request":request,"frames":frames,"host_exit":host,"peer_exit":peer,"stopped":true,"drained":true,"handed_back":true}),
    )
}
fn resolve(r: u64, v: Value) -> Result<()> {
    let path = format!("audit/candidate-{}", Uuid::new_v4());
    write_new(&path, &v)?;
    let exit = Command::new(std::env::current_exe()?)
        .args(["review", &r.to_string(), &path])
        .status()?;
    ensure!(exit.success());
    Ok(())
}
fn review(r: u64, v: Value) -> Result<()> {
    println!(
        "review pid={} outstanding={r} submitted_revision={} terminal_count={}",
        std::process::id(),
        v["request"]["revision"],
        v["frames"].as_array().unwrap().len()
    );
    ensure!(pending()? == vec![r] && v == receipt(r)?);
    ensure!(get("local/pending")? == v["request"]);
    write_new(&format!("vault/closed-{r}"), &v)?;
    fs::rename("local/pending", format!("audit/returned-{r}"))?;
    println!(
        "independent synthetic stop/drain/handback checked rev={r} frames={} pending={:?}",
        v["frames"].as_array().unwrap().len(),
        pending()?
    );
    Ok(())
}
fn matrix() -> Result<()> {
    const ZERO: [usize; 4] = [0; 4];
    const FULL: [usize; 4] = [1, 1, 2, 1];
    let tx = Uuid::new_v4;
    provision(8)?;
    let first = tx();
    invoke("human", 1, first, FULL)?;
    let old = receipt(1)?;
    resolve(1, old.clone())?;
    invoke("replayed_tx", 2, first, ZERO)?;
    invoke("replayed_epoch", 1, tx(), ZERO)?;
    let prior = get("local/view")?;
    let prior_bytes = fs::read(fs::read_dir("local/history")?.next().unwrap()?.path())?;
    fs::rename("local", "prior")?;
    provision(9)?;
    invoke("kill", 3, tx(), [1, 1, 1, 0])?;
    invoke("preflight_post_crash", 4, tx(), ZERO)?;
    invoke("post_crash", 5, tx(), ZERO)?;
    fs::rename("local", "newer")?;
    fs::rename("prior", "local")?;
    ensure!(
        get("local/view")? == prior
            && !Path::new("local/pending").exists()
            && fs::read_dir("local")?.count() == 2
    );
    ensure!(
        fs::metadata("local/history")?.ino() == prior["anchor"]["ino"].as_u64().unwrap()
            && fs::read(fs::read_dir("local/history")?.next().unwrap()?.path())? == prior_bytes
    );
    println!("restored exact prior inventory, inode and view without local pending: {prior}");
    fs::rename("vault", "independent-unavailable")?;
    invoke("rollback_absent", 6, tx(), ZERO)?;
    fs::rename("independent-unavailable", "vault")?;
    invoke("rollback_current", 7, tx(), ZERO)?;
    fs::rename("local", "prior")?;
    fs::rename("newer", "local")?;
    ensure!(resolve(3, old).is_err());
    let mut not_returned = receipt(3)?;
    not_returned["handed_back"] = json!(false);
    ensure!(resolve(3, not_returned).is_err());
    let mut undrained = receipt(3)?;
    undrained["drained"] = json!(false);
    ensure!(resolve(3, undrained).is_err());
    let mut incomplete = receipt(3)?;
    incomplete["frames"] = json!([]);
    ensure!(resolve(3, incomplete).is_err());
    println!(
        "prior receipt and incomplete current request set rejected; pending={:?}",
        pending()?
    );
    invoke("old_receipt", 8, tx(), ZERO)?;
    resolve(3, receipt(3)?)?;
    invoke("recovered", 9, tx(), FULL)?;
    resolve(9, receipt(9)?)?;
    invoke("preflight", 10, tx(), [0, 0, 0, 1])?;
    let mut r = 10;
    for c in [
        "wrong_root",
        "unknown",
        "wrong_target",
        "wrong_role",
        "identity",
        "epoch",
        "pause",
        "expired",
        "late_table",
        "idle",
        "wrong_history",
        "empty_history",
    ] {
        r += 1;
        if c == "idle" {
            fs::write("table", TABLE.replace("LOCKED", "IDLE"))?
        }
        if c == "wrong_history" {
            fs::write("local/history/pending", "orphan")?
        }
        if c == "empty_history" {
            fs::rename("local/history", "local/original")?;
            fs::DirBuilder::new().mode(0o700).create("local/history")?;
            fs::set_permissions("local/history", fs::Permissions::from_mode(0o700))?;
        }
        invoke(c, r, tx(), ZERO)?;
        if c == "idle" {
            fs::write("table", TABLE)?
        }
        if c == "wrong_history" {
            fs::rename("local/history/pending", "audit/orphan")?
        }
        if c == "empty_history" {
            fs::rename("local/history", "audit/empty")?;
            fs::rename("local/original", "local/history")?
        }
    }
    for (c, expected) in [
        ("wrong_key", [1, 0, 0, 0]),
        ("wrong_mapping", [1, 1, 0, 0]),
        ("stall", [1, 0, 0, 0]),
        ("drop", [1, 1, 1, 0]),
        ("cancel", [1, 1, 1, 0]),
        ("revoke", [1, 1, 1, 0]),
        ("stale", [1, 1, 2, 0]),
        ("late_revoke", [1, 1, 2, 0]),
        ("no_stop", [1, 1, 2, 0]),
    ] {
        r += 1;
        invoke(c, r, tx(), expected)?;
        invoke(&format!("after_{c}"), r + 1, tx(), ZERO)?;
        resolve(r, receipt(r)?)?;
        r += 1;
    }
    invoke("late_history", r + 1, tx(), ZERO)?;
    fs::rename("local/history/pending", "audit/late-orphan")?;
    invoke("after_late_history", r + 2, tx(), ZERO)?;
    ensure!(pending()? == vec![r + 1]);
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    match args[1].as_str() {
        "review" => review(args[2].parse()?, get(&args[3])?),
        "enroll" => enroll(),
        "matrix" => matrix(),
        "history" | "peer" => {
            if let Err(e) = service(&args[1], &args[2]) {
                note(&format!("{} ended {e}", args[1]))
            }
            Ok(())
        }
        _ => anyhow::bail!("case"),
    }
}
