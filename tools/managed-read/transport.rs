//! The controller blindly relays a second, independently pinned Noise channel.
//! Its peer is a dedicated single-target read adapter, never an ordinary mux or shell.
use super::{Shared, lock};
use crate::wire::Message;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    sync::mpsc::SyncSender,
    thread,
    time::Duration,
};
use uniodeck_daemon::managed_status::OpenPermit;
use uniodeck_proto::noise_ik::{HandshakePayload, NoiseInitiator, NoiseTransport};
use uuid::Uuid;

fn relay(shared: &Shared, kind: &str, packet: Vec<u8>) -> Result<Vec<u8>> {
    let mut s = lock(shared)?;
    s.verify("check")?;
    let encrypted: String = s.control.rpc(kind, json!(hex::encode(packet)))?;
    Ok(hex::decode(encrypted)?)
}
fn call(s: &Shared, t: &mut NoiseTransport, tx: Uuid, action: &str, data: Value) -> Result<Value> {
    let q = Message::new(tx, action, data);
    let response = relay(s, "relay", t.encrypt_message(&serde_json::to_vec(&q)?)?)?;
    q.verify(&t.decrypt_message(&response)?)
}
type Bridge = thread::JoinHandle<Result<()>>;
pub(super) fn open(
    shared: Shared,
    permit: OpenPermit<'_>,
    admission: u64,
    secret: [u8; 32],
    join: SyncSender<Bridge>,
) -> Result<(String, UnixStream)> {
    let p = {
        let mut s = lock(&shared)?;
        ensure!(
            permit.transaction == s.plan.tx
                && permit.pause_epoch == admission
                && permit.history == &s.anchor
        );
        let (e, _) = s.verify("reserve")?;
        ensure!(permit.grant == &e.grant);
        s.plan.clone()
    };
    let mut h = NoiseInitiator::new(&secret, &p.target)?;
    let msg = h.write_msg1(&HandshakePayload::new(p.revision, p.tx.to_string())?)?;
    let mut t = h.read_msg2(&relay(&shared, "open", msg)?)?;
    let bind = json!([p.entity, p.resource, p.revision, p.pause, p.scope]);
    ensure!(call(&shared, &mut t, p.tx, "bind", bind.clone())? == bind);
    let (raw, bridge) = UnixStream::pair()?;
    let task = thread::spawn(move || -> Result<()> {
        bridge.set_read_timeout(Some(Duration::from_secs(6)))?;
        bridge.set_write_timeout(Some(Duration::from_secs(1)))?;
        let mut stream = BufReader::new(bridge);
        let prefix = format!(
            "{{ {}; }} 2>&1; printf '",
            uniodeck_daemon::managed_status::status_script()
        );
        for i in 0..2 {
            let mut command = String::new();
            (&mut stream).take(8192).read_line(&mut command)?;
            let nonce = command
                .strip_prefix(&prefix)
                .and_then(|v| v.strip_suffix(":%s\\n' \"$?\"\n"))
                .ok_or_else(|| anyhow::anyhow!("template"))?;
            ensure!(Uuid::parse_str(nonce)?.simple().to_string() == nonce);
            // Never send a script. Only the two fixed reads are expressible.
            let reply = call(&shared, &mut t, p.tx, "power", json!([i, nonce]))?;
            let frame = reply.as_str().ok_or_else(|| anyhow::anyhow!("frame"))?;
            ensure!(frame.len() <= 4096 && frame.ends_with(&format!("\n{nonce}:0\n")));
            stream.get_mut().write_all(frame.as_bytes())?;
        }
        ensure!(call(&shared, &mut t, p.tx, "stop", Value::Null)? == json!("stopped-and-drained"));
        Ok(())
    });
    join.send(task).map_err(|_| anyhow::anyhow!("cancel"))?;
    Ok((p.entity, raw))
}
