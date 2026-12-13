//! Noise IK from uniodeck-proto on dedicated, pre-paired links.
//! No address lookup or TOFU enrollment. Each RPC is one Noise message.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
use uniodeck_daemon::regression_runner::recovery::Anchor;
use uniodeck_proto::noise_ik::{HandshakePayload, NoiseInitiator, NoiseTransport};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(with = "id")]
    pub tx: Uuid,
    pub revision: u64,
    pub pause: u64,
    pub human: bool,
    pub executor: String,
    pub task: String,
    pub scope: String,
    pub resource: String,
    pub entity: String,
    pub window: (u64, u64),
    pub recovery: String,
    pub handback: String,
    pub table: String,
    pub stamp: (u64, u64, i64, i64, u64),
    pub sha: [u8; 32],
    pub history_generation: u64,
    pub target: [u8; 32],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub plan: Plan,
    pub now: u64,
    pub authenticated: bool,
    pub authorized: bool,
    pub original_current: bool,
    pub continuous: bool,
    pub running: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub plan: Plan,
    pub anchor: Anchor,
    pub high_water: u64,
    pub durable: bool,
    pub pending: Option<[u8; 16]>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    #[serde(with = "id")]
    pub tx: Uuid,
    #[serde(with = "id")]
    pub nonce: Uuid,
    pub action: String,
    pub data: Value,
}
impl Message {
    pub fn new(tx: Uuid, action: &str, data: Value) -> Self {
        Self {
            tx,
            nonce: Uuid::new_v4(),
            action: action.to_owned(),
            data,
        }
    }
    pub fn verify<T: DeserializeOwned>(&self, bytes: &[u8]) -> Result<T> {
        let got: Self = serde_json::from_slice(bytes)?;
        ensure!(got.tx == self.tx && got.action == self.action && got.nonce == self.nonce);
        Ok(serde_json::from_value(got.data)?)
    }
}
fn left(until: Instant) -> Result<Duration> {
    let d = until.saturating_duration_since(Instant::now());
    ensure!(!d.is_zero());
    Ok(d)
}
pub fn exact(io: &mut UnixStream, mut bytes: &mut [u8], until: Instant) -> Result<()> {
    while !bytes.is_empty() {
        io.set_read_timeout(Some(left(until)?))?;
        let n = io.read(bytes)?;
        ensure!(n > 0);
        bytes = &mut bytes[n..];
    }
    Ok(())
}
pub fn recv(io: &mut UnixStream, until: Instant) -> Result<Vec<u8>> {
    let mut h = [0; 2];
    exact(io, &mut h, until)?;
    let mut b = vec![0; u16::from_be_bytes(h) as usize];
    exact(io, &mut b, until)?;
    Ok(b)
}
pub fn send(io: &mut UnixStream, bytes: &[u8], until: Instant) -> Result<()> {
    let packet = uniodeck_proto::noise_ik::encode_u16_be_frame(bytes)?;
    let mut buf = packet.as_slice();
    while !buf.is_empty() {
        io.set_write_timeout(Some(left(until)?))?;
        let n = io.write(buf)?;
        ensure!(n > 0);
        buf = &buf[n..];
    }
    Ok(())
}
pub struct Link {
    io: UnixStream,
    noise: NoiseTransport,
    tx: Uuid,
}
impl Link {
    pub fn connect(
        mut io: UnixStream,
        secret: &[u8; 32],
        pin: &[u8; 32],
        tx: Uuid,
        epoch: u64,
    ) -> Result<Self> {
        let until = Instant::now() + Duration::from_millis(850);
        let mut h = NoiseInitiator::new(secret, pin)?;
        send(
            &mut io,
            &h.write_msg1(&HandshakePayload::new(epoch, tx.to_string())?)?,
            until,
        )?;
        let noise = h.read_msg2(&recv(&mut io, until)?)?;
        Ok(Self { io, noise, tx })
    }
    pub fn rpc<T: DeserializeOwned>(&mut self, action: &str, data: Value) -> Result<T> {
        let until = Instant::now() + Duration::from_millis(420);
        let q = Message::new(self.tx, action, data);
        send(
            &mut self.io,
            &self.noise.encrypt_message(&serde_json::to_vec(&q)?)?,
            until,
        )?;
        q.verify(&self.noise.decrypt_message(&recv(&mut self.io, until)?)?)
    }
}
mod id {
    use uuid::Uuid;
    pub fn serialize<S: serde::Serializer>(id: &Uuid, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&id.to_string())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Uuid, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(d)?;
        let id = Uuid::parse_str(&text).map_err(serde::de::Error::custom)?;
        if text != id.to_string() {
            return Err(serde::de::Error::custom("noncanonical UUID"));
        }
        Ok(id)
    }
}
