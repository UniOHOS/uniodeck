//! `hdc fport` tunnel manager with `500 ms` `HeartbeatPing`, `<= 2000 ms` dead-link detection,
//! automatic stale forward teardown and exponential-backoff rebuild for `hdc E000004` blackholes,
//! and a pluggable simulated link for offline `sim1` end-to-end testing.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::BytesMut;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use uniodeck_proto::{
    ChannelId, ControlEnvelope, HeartbeatPing, HeartbeatPong, MuxFrame, control_envelope,
};

use crate::priority_mux::{TcpSocketTuning, apply_tcp_tuning};
use crate::state_machine::now_epoch_ms;

/// Default interval between consecutive `HeartbeatPing` probes (`500 ms`).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);
/// Default hard dead-link detection threshold (`<= 2000 ms`).
pub const DEFAULT_DEAD_LINK_TIMEOUT: Duration = Duration::from_millis(2_000);
/// Default initial exponential backoff delay when rebuilding a broken `hdc fport`.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
/// Default upper cap for exponential backoff between rebuild attempts.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_millis(3_000);
/// Known `hdc` blackhole / daemon fault code.
pub const HDC_ERROR_CODE_E000004: &str = "E000004";

/// Errors produced by `hdc fport` management, heartbeat supervision, or tunnel framing.
#[derive(Debug, Error)]
pub enum HdcTunnelError {
    #[error("hdc E000004 forward/daemon fault: {0}")]
    E000004Blackhole(String),

    #[error("failed to create hdc fport forward: {0}")]
    ForwardCreateFailed(String),

    #[error("failed to destroy hdc fport forward: {0}")]
    ForwardDestroyFailed(String),

    #[error("dead link detected: no HeartbeatPong received within {timeout_ms} ms")]
    DeadLinkTimeout { timeout_ms: u64 },

    #[error("tunnel connection closed by peer")]
    LinkClosed,

    #[error("exceeded maximum rebuild attempts ({attempts}): {last_error}")]
    RebuildExhausted { attempts: usize, last_error: String },

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Specification for an `hdc fport` TCP-to-remote-endpoint forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdcForwardSpec {
    pub serial: String,
    /// Host TCP port on `127.0.0.1` (use `0` only with simulated/ephemeral controllers).
    pub local_port: u16,
    /// Device-side endpoint (e.g. `localabstract:uniodeck_agent` for HarmonyOS `hdcd`,
    /// which hardcodes `/tmp/` prefix for `localfilesystem:`).
    pub remote_endpoint: String,
}

/// Active `hdc fport` mapping bound on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardBinding {
    pub binding_id: u64,
    pub serial: String,
    pub local_port: u16,
    pub remote_endpoint: String,
}

/// Heartbeat and exponential-backoff rebuild configuration for [`HdcTunnelManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdcTunnelConfig {
    pub heartbeat_interval: Duration,
    pub dead_link_timeout: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_rebuild_attempts: usize,
}

impl Default for HdcTunnelConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            dead_link_timeout: DEFAULT_DEAD_LINK_TIMEOUT,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_rebuild_attempts: 6,
        }
    }
}

/// Telemetry emitted after detecting a dead link and rebuilding the `hdc fport` tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRecoveryReport {
    pub old_binding: Option<ForwardBinding>,
    pub new_binding: ForwardBinding,
    pub attempts: usize,
    pub backoff_delays_ms: Vec<u64>,
    pub detection_elapsed_ms: u64,
    pub total_recovery_ms: u64,
    pub verified_pong_seq: u64,
}

/// Abstraction over `hdc fport` creation, teardown, and listing.
#[async_trait]
pub trait HdcForwardController: Send + Sync {
    async fn create_forward(&self, spec: &HdcForwardSpec)
    -> Result<ForwardBinding, HdcTunnelError>;

    async fn destroy_forward(&self, binding: &ForwardBinding) -> Result<(), HdcTunnelError>;

    async fn list_forwards(&self, serial: &str) -> Result<Vec<String>, HdcTunnelError>;
}

/// Full-duplex `MuxFrame` link carried inside an `hdc fport` tunnel.
#[async_trait]
pub trait TunnelFrameLink: Send {
    async fn send_frame(&mut self, frame: MuxFrame) -> Result<(), HdcTunnelError>;
    async fn recv_frame(&mut self) -> Result<MuxFrame, HdcTunnelError>;
    async fn close(&mut self) -> Result<(), HdcTunnelError>;
}

/// Factory establishing a [`TunnelFrameLink`] over an active [`ForwardBinding`].
#[async_trait]
pub trait TunnelConnector: Send + Sync {
    async fn connect(
        &self,
        binding: &ForwardBinding,
    ) -> Result<Box<dyn TunnelFrameLink>, HdcTunnelError>;
}

/// Production `hdc` CLI forward controller (`hdc -t <serial> fport ...` / `fport rm ...`).
#[derive(Debug, Clone)]
pub struct SystemHdcForwardController {
    hdc_bin: String,
    command_timeout: Duration,
    next_id: Arc<AtomicU64>,
}

impl Default for SystemHdcForwardController {
    fn default() -> Self {
        Self::new("hdc")
    }
}

impl SystemHdcForwardController {
    #[must_use]
    pub fn new(hdc_bin: impl Into<String>) -> Self {
        Self {
            hdc_bin: hdc_bin.into(),
            command_timeout: Duration::from_secs(5),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    async fn run_hdc(&self, args: &[&str]) -> Result<String, HdcTunnelError> {
        let mut cmd = Command::new(&self.hdc_bin);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn()?;
        let output = tokio::time::timeout(self.command_timeout, child.wait_with_output())
            .await
            .map_err(|_| {
                HdcTunnelError::E000004Blackhole(format!(
                    "hdc command timed out after {} ms",
                    self.command_timeout.as_millis()
                ))
            })??;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if combined.contains(HDC_ERROR_CODE_E000004) {
            return Err(HdcTunnelError::E000004Blackhole(combined.trim().to_owned()));
        }
        if !output.status.success() || combined.contains("[Fail]") {
            return Err(HdcTunnelError::ForwardCreateFailed(
                combined.trim().to_owned(),
            ));
        }
        Ok(combined)
    }
}

#[async_trait]
impl HdcForwardController for SystemHdcForwardController {
    async fn create_forward(
        &self,
        spec: &HdcForwardSpec,
    ) -> Result<ForwardBinding, HdcTunnelError> {
        let local_arg = format!("tcp:{}", spec.local_port);
        self.run_hdc(&[
            "-t",
            &spec.serial,
            "fport",
            &local_arg,
            &spec.remote_endpoint,
        ])
        .await?;
        let binding_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Ok(ForwardBinding {
            binding_id,
            serial: spec.serial.clone(),
            local_port: spec.local_port,
            remote_endpoint: spec.remote_endpoint.clone(),
        })
    }

    async fn destroy_forward(&self, binding: &ForwardBinding) -> Result<(), HdcTunnelError> {
        let local_arg = format!("tcp:{}", binding.local_port);
        let res = self
            .run_hdc(&[
                "-t",
                &binding.serial,
                "fport",
                "rm",
                &local_arg,
                &binding.remote_endpoint,
            ])
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(HdcTunnelError::ForwardCreateFailed(msg)) => {
                Err(HdcTunnelError::ForwardDestroyFailed(msg))
            }
            Err(other) => Err(other),
        }
    }

    async fn list_forwards(&self, serial: &str) -> Result<Vec<String>, HdcTunnelError> {
        let out = self.run_hdc(&["-t", serial, "fport", "ls"]).await?;
        Ok(out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }
}

/// Real loopback TCP connector for `hdc fport` tunnels with `TCP_NODELAY` & `SO_SNDBUF` tuning.
#[derive(Debug, Clone, Default)]
pub struct TcpTunnelConnector {
    pub tuning: TcpSocketTuning,
}

/// `MuxFrame` stream over a tuned loopback TCP connection.
pub struct TcpFrameLink {
    stream: TcpStream,
    rx_buf: BytesMut,
}

#[async_trait]
impl TunnelConnector for TcpTunnelConnector {
    async fn connect(
        &self,
        binding: &ForwardBinding,
    ) -> Result<Box<dyn TunnelFrameLink>, HdcTunnelError> {
        let addr = format!("127.0.0.1:{}", binding.local_port);
        let stream = TcpStream::connect(&addr).await?;
        apply_tcp_tuning(&stream, &self.tuning)
            .map_err(|e| HdcTunnelError::Protocol(format!("tcp tuning failed: {e}")))?;
        Ok(Box::new(TcpFrameLink {
            stream,
            rx_buf: BytesMut::with_capacity(64 * 1024),
        }))
    }
}

#[async_trait]
impl TunnelFrameLink for TcpFrameLink {
    async fn send_frame(&mut self, frame: MuxFrame) -> Result<(), HdcTunnelError> {
        let mut wire =
            BytesMut::with_capacity(uniodeck_proto::MUX_HEADER_LEN + frame.payload.len());
        frame
            .encode_into(&mut wire)
            .map_err(|e| HdcTunnelError::Protocol(e.to_string()))?;
        self.stream.write_all(&wire).await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<MuxFrame, HdcTunnelError> {
        loop {
            if let Some(frame) = MuxFrame::decode_from_stream(&mut self.rx_buf)
                .map_err(|e| HdcTunnelError::Protocol(e.to_string()))?
            {
                return Ok(frame);
            }
            let n = self.stream.read_buf(&mut self.rx_buf).await?;
            if n == 0 {
                return Err(HdcTunnelError::LinkClosed);
            }
        }
    }

    async fn close(&mut self) -> Result<(), HdcTunnelError> {
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

/// Manages the lifecycle, `500 ms` heartbeat supervision, `<= 2000 ms` dead-link judgment,
/// stale forward teardown, and exponential-backoff rebuild of an `hdc fport` tunnel.
pub struct HdcTunnelManager<F, C> {
    spec: HdcForwardSpec,
    config: HdcTunnelConfig,
    forwards: Arc<F>,
    connector: Arc<C>,
    active_binding: Option<ForwardBinding>,
    active_link: Option<Box<dyn TunnelFrameLink>>,
    next_ping_seq: u64,
    next_request_id: u32,
    pending_non_pong: VecDeque<MuxFrame>,
    reconnect_count: u64,
    dead_link_count: u64,
}

impl<F: HdcForwardController, C: TunnelConnector> HdcTunnelManager<F, C> {
    #[must_use]
    pub fn new(
        spec: HdcForwardSpec,
        config: HdcTunnelConfig,
        forwards: Arc<F>,
        connector: Arc<C>,
    ) -> Self {
        Self {
            spec,
            config,
            forwards,
            connector,
            active_binding: None,
            active_link: None,
            next_ping_seq: 1,
            next_request_id: 1,
            pending_non_pong: VecDeque::new(),
            reconnect_count: 0,
            dead_link_count: 0,
        }
    }

    #[must_use]
    pub fn active_binding(&self) -> Option<&ForwardBinding> {
        self.active_binding.as_ref()
    }

    #[must_use]
    pub const fn reconnect_count(&self) -> u64 {
        self.reconnect_count
    }

    #[must_use]
    pub const fn dead_link_count(&self) -> u64 {
        self.dead_link_count
    }

    #[must_use]
    pub fn pop_buffered_frame(&mut self) -> Option<MuxFrame> {
        self.pending_non_pong.pop_front()
    }

    /// Creates the initial `hdc fport` forward and connects the underlying frame link.
    pub async fn connect_initial(&mut self) -> Result<ForwardBinding, HdcTunnelError> {
        let binding = self.forwards.create_forward(&self.spec).await?;
        match self.connector.connect(&binding).await {
            Ok(link) => {
                self.active_binding = Some(binding.clone());
                self.active_link = Some(link);
                Ok(binding)
            }
            Err(err) => {
                let _ = self.forwards.destroy_forward(&binding).await;
                Err(err)
            }
        }
    }

    /// Sends one `HeartbeatPing` and awaits a matching `HeartbeatPong` within `dead_link_timeout`.
    ///
    /// Non-pong frames received while awaiting the pong are buffered so no media/log frames are lost.
    pub async fn probe_heartbeat_once(&mut self) -> Result<HeartbeatPong, HdcTunnelError> {
        let seq = self.next_ping_seq;
        self.next_ping_seq = self.next_ping_seq.saturating_add(1);
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let host_ts_us = now_epoch_ms().saturating_mul(1_000);

        let ping_frame = ControlEnvelope::ping(req_id, HeartbeatPing { seq, host_ts_us })
            .to_mux_frame(host_ts_us)
            .map_err(|e| HdcTunnelError::Protocol(e.to_string()))?;

        let timeout = self.config.dead_link_timeout;
        let link = self
            .active_link
            .as_mut()
            .ok_or(HdcTunnelError::LinkClosed)?;

        match tokio::time::timeout(timeout, link.send_frame(ping_frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(HdcTunnelError::DeadLinkTimeout {
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                });
            }
        }

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HdcTunnelError::DeadLinkTimeout {
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                });
            }
            let frame = match tokio::time::timeout(remaining, link.recv_frame()).await {
                Ok(Ok(f)) => f,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(HdcTunnelError::DeadLinkTimeout {
                        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                    });
                }
            };

            if frame.header.channel == ChannelId::Control
                && let Ok(env) = ControlEnvelope::from_mux_frame(&frame)
                && let Some(control_envelope::Payload::Pong(pong)) = env.payload
                && pong.seq == seq
            {
                return Ok(pong);
            }
            self.pending_non_pong.push_back(frame);
        }
    }

    /// Destroys the broken `hdc fport` binding and rebuilds with capped exponential backoff,
    /// then verifies liveness via an immediate `HeartbeatPing`/`HeartbeatPong`.
    pub async fn rebuild_after_failure(
        &mut self,
        detection_elapsed_ms: u64,
    ) -> Result<TunnelRecoveryReport, HdcTunnelError> {
        let recovery_started = Instant::now();
        self.dead_link_count = self.dead_link_count.saturating_add(1);

        if let Some(mut old_link) = self.active_link.take() {
            let _ = old_link.close().await;
        }
        let old_binding = self.active_binding.take();
        if let Some(ref binding) = old_binding {
            // Best-effort teardown of stale forward; proceed to recreate even if hdc already dropped it.
            let _ = self.forwards.destroy_forward(binding).await;
        }

        let mut backoff = self.config.initial_backoff;
        let mut backoff_delays_ms = Vec::new();
        let mut last_error = String::new();

        for attempt in 1..=self.config.max_rebuild_attempts {
            match self.forwards.create_forward(&self.spec).await {
                Ok(new_binding) => match self.connector.connect(&new_binding).await {
                    Ok(new_link) => {
                        self.active_binding = Some(new_binding.clone());
                        self.active_link = Some(new_link);
                        match self.probe_heartbeat_once().await {
                            Ok(pong) => {
                                self.reconnect_count = self.reconnect_count.saturating_add(1);
                                return Ok(TunnelRecoveryReport {
                                    old_binding,
                                    new_binding,
                                    attempts: attempt,
                                    backoff_delays_ms,
                                    detection_elapsed_ms,
                                    total_recovery_ms: u64::try_from(
                                        recovery_started.elapsed().as_millis(),
                                    )
                                    .unwrap_or(u64::MAX),
                                    verified_pong_seq: pong.seq,
                                });
                            }
                            Err(err) => {
                                last_error = err.to_string();
                                if let Some(mut l) = self.active_link.take() {
                                    let _ = l.close().await;
                                }
                                if let Some(b) = self.active_binding.take() {
                                    let _ = self.forwards.destroy_forward(&b).await;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        last_error = err.to_string();
                        let _ = self.forwards.destroy_forward(&new_binding).await;
                    }
                },
                Err(err) => {
                    last_error = err.to_string();
                }
            }

            if attempt < self.config.max_rebuild_attempts {
                let delay_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX);
                backoff_delays_ms.push(delay_ms);
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(self.config.max_backoff);
            }
        }

        Err(HdcTunnelError::RebuildExhausted {
            attempts: self.config.max_rebuild_attempts,
            last_error,
        })
    }

    /// Runs periodic `heartbeat_interval` (`500 ms`) probes until a dead link (`<= 2000 ms`) or
    /// I/O error is detected, then automatically tears down and rebuilds the tunnel once.
    pub async fn supervise_until_single_recovery(
        &mut self,
    ) -> Result<TunnelRecoveryReport, HdcTunnelError> {
        loop {
            let probe_start = Instant::now();
            match self.probe_heartbeat_once().await {
                Ok(_pong) => {
                    tokio::time::sleep(self.config.heartbeat_interval).await;
                }
                Err(_) => {
                    let detection_elapsed_ms =
                        u64::try_from(probe_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    return self.rebuild_after_failure(detection_elapsed_ms).await;
                }
            }
        }
    }
}

/// Pluggable in-memory `hdc fport` simulator with `E000004` blackhole & fault injection for `sim1`.
#[derive(Debug, Default)]
pub struct SimHdcEnvironment {
    next_binding_id: AtomicU64,
    next_ephemeral_port: AtomicUsize,
    created_count: AtomicUsize,
    destroyed_count: AtomicUsize,
    pongs_sent: Arc<AtomicU64>,
    pending_create_e000004_failures: AtomicUsize,
    active_bindings: Mutex<HashMap<u64, ForwardBinding>>,
    binding_blackholes: Mutex<HashMap<u64, Arc<AtomicBool>>>,
}

impl SimHdcEnvironment {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            next_binding_id: AtomicU64::new(1),
            next_ephemeral_port: AtomicUsize::new(41_000),
            created_count: AtomicUsize::new(0),
            destroyed_count: AtomicUsize::new(0),
            pongs_sent: Arc::new(AtomicU64::new(0)),
            pending_create_e000004_failures: AtomicUsize::new(0),
            active_bindings: Mutex::new(HashMap::new()),
            binding_blackholes: Mutex::new(HashMap::new()),
        })
    }

    /// Injects a silent `hdc E000004` blackhole on ALL currently active bindings: writes succeed
    /// silently and reads stall indefinitely until the host detects dead-link and destroys the binding.
    pub fn inject_blackhole_on_active(&self) {
        let map = self.binding_blackholes.lock();
        for flag in map.values() {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// Causes the next `count` `create_forward` calls to fail with `HdcTunnelError::E000004Blackhole`.
    pub fn inject_create_e000004_failures(&self, count: usize) {
        self.pending_create_e000004_failures
            .store(count, Ordering::SeqCst);
    }

    #[must_use]
    pub fn created_count(&self) -> usize {
        self.created_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn destroyed_count(&self) -> usize {
        self.destroyed_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn pongs_sent(&self) -> u64 {
        self.pongs_sent.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn active_bindings(&self) -> Vec<ForwardBinding> {
        self.active_bindings.lock().values().cloned().collect()
    }
}

#[async_trait]
impl HdcForwardController for SimHdcEnvironment {
    async fn create_forward(
        &self,
        spec: &HdcForwardSpec,
    ) -> Result<ForwardBinding, HdcTunnelError> {
        let prev = self.pending_create_e000004_failures.fetch_update(
            Ordering::SeqCst,
            Ordering::SeqCst,
            |v| v.checked_sub(1),
        );
        if prev.is_ok() {
            return Err(HdcTunnelError::E000004Blackhole(
                "[Fail]ExecuteCommand need connect-key? E000004 simulated transient fport failure"
                    .to_owned(),
            ));
        }

        let binding_id = self.next_binding_id.fetch_add(1, Ordering::SeqCst);
        let port = if spec.local_port == 0 {
            u16::try_from(self.next_ephemeral_port.fetch_add(1, Ordering::SeqCst)).unwrap_or(41_000)
        } else {
            spec.local_port
        };
        let binding = ForwardBinding {
            binding_id,
            serial: spec.serial.clone(),
            local_port: port,
            remote_endpoint: spec.remote_endpoint.clone(),
        };
        self.active_bindings
            .lock()
            .insert(binding_id, binding.clone());
        self.binding_blackholes
            .lock()
            .insert(binding_id, Arc::new(AtomicBool::new(false)));
        self.created_count.fetch_add(1, Ordering::SeqCst);
        Ok(binding)
    }

    async fn destroy_forward(&self, binding: &ForwardBinding) -> Result<(), HdcTunnelError> {
        self.active_bindings.lock().remove(&binding.binding_id);
        self.binding_blackholes.lock().remove(&binding.binding_id);
        self.destroyed_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn list_forwards(&self, serial: &str) -> Result<Vec<String>, HdcTunnelError> {
        let list = self
            .active_bindings
            .lock()
            .values()
            .filter(|b| b.serial == serial)
            .map(|b| format!("{} tcp:{} {}", b.serial, b.local_port, b.remote_endpoint))
            .collect();
        Ok(list)
    }
}

struct SimTunnelLink {
    blackhole: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<MuxFrame>,
    rx: mpsc::UnboundedReceiver<MuxFrame>,
    closed: bool,
}

#[async_trait]
impl TunnelConnector for SimHdcEnvironment {
    async fn connect(
        &self,
        binding: &ForwardBinding,
    ) -> Result<Box<dyn TunnelFrameLink>, HdcTunnelError> {
        let blackhole = self
            .binding_blackholes
            .lock()
            .get(&binding.binding_id)
            .cloned()
            .ok_or_else(|| {
                HdcTunnelError::ForwardCreateFailed(format!(
                    "binding {} not active",
                    binding.binding_id
                ))
            })?;

        let (to_peer_tx, mut to_peer_rx) = mpsc::unbounded_channel::<MuxFrame>();
        let (from_peer_tx, from_peer_rx) = mpsc::unbounded_channel::<MuxFrame>();
        let bh_clone = Arc::clone(&blackhole);
        let pongs_counter = Arc::clone(&self.pongs_sent);

        tokio::spawn(async move {
            while let Some(frame) = to_peer_rx.recv().await {
                if bh_clone.load(Ordering::SeqCst) {
                    // Silent blackhole: drop inbound ping without closing socket.
                    continue;
                }
                if frame.header.channel == ChannelId::Control
                    && let Ok(env) = ControlEnvelope::from_mux_frame(&frame)
                    && let Some(control_envelope::Payload::Ping(ping)) = env.payload
                {
                    let dev_pts = now_epoch_ms().saturating_mul(1_000);
                    let pong_env = ControlEnvelope::pong(
                        env.request_id,
                        HeartbeatPong {
                            seq: ping.seq,
                            host_ts_us: ping.host_ts_us,
                            device_pts_us: dev_pts,
                        },
                    );
                    if let Ok(pong_frame) = pong_env.to_mux_frame(dev_pts) {
                        pongs_counter.fetch_add(1, Ordering::SeqCst);
                        if from_peer_tx.send(pong_frame).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Box::new(SimTunnelLink {
            blackhole,
            tx: to_peer_tx,
            rx: from_peer_rx,
            closed: false,
        }))
    }
}

/// Wrapper exposing exact shared pong counter in `SimHdcEnvironment` tests.
pub struct SimHdcCluster {
    pub env: Arc<SimHdcEnvironment>,
}

impl SimHdcCluster {
    #[must_use]
    pub fn new() -> Self {
        Self {
            env: SimHdcEnvironment::new(),
        }
    }
}

impl Default for SimHdcCluster {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TunnelFrameLink for SimTunnelLink {
    async fn send_frame(&mut self, frame: MuxFrame) -> Result<(), HdcTunnelError> {
        if self.closed {
            return Err(HdcTunnelError::LinkClosed);
        }
        if self.blackhole.load(Ordering::SeqCst) {
            // Silent blackhole accepts bytes into kernel buffer without error.
            return Ok(());
        }
        self.tx.send(frame).map_err(|_| HdcTunnelError::LinkClosed)
    }

    async fn recv_frame(&mut self) -> Result<MuxFrame, HdcTunnelError> {
        if self.closed {
            return Err(HdcTunnelError::LinkClosed);
        }
        loop {
            if self.blackhole.load(Ordering::SeqCst) {
                // Silent hang until caller's <= 2000 ms dead-link timeout fires.
                std::future::pending::<()>().await;
            }
            match self.rx.recv().await {
                Some(frame) => {
                    if !self.blackhole.load(Ordering::SeqCst) {
                        return Ok(frame);
                    }
                }
                None => return Err(HdcTunnelError::LinkClosed),
            }
        }
    }

    async fn close(&mut self) -> Result<(), HdcTunnelError> {
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn detects_e000004_blackhole_within_2000ms_and_rebuilds_with_exponential_backoff() {
        let sim = SimHdcEnvironment::new();
        let spec = HdcForwardSpec {
            serial: "SIM-HDC-001".to_owned(),
            local_port: 0,
            remote_endpoint: "localfilesystem:/data/local/tmp/uniodeck/agent.sock".to_owned(),
        };
        let cfg = HdcTunnelConfig {
            heartbeat_interval: Duration::from_millis(50),
            dead_link_timeout: Duration::from_millis(250),
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(200),
            max_rebuild_attempts: 5,
        };
        let mut mgr = HdcTunnelManager::new(spec, cfg, Arc::clone(&sim), Arc::clone(&sim));

        let initial_binding = mgr.connect_initial().await.unwrap();
        assert_eq!(sim.created_count(), 1);
        assert_eq!(sim.destroyed_count(), 0);

        // Initial heartbeat succeeds.
        let pong1 = mgr.probe_heartbeat_once().await.unwrap();
        assert_eq!(pong1.seq, 1);

        // Inject silent blackhole on active forward AND 2 transient E000004 failures on recreate.
        sim.inject_blackhole_on_active();
        sim.inject_create_e000004_failures(2);

        let report = mgr.supervise_until_single_recovery().await.unwrap();

        // Detection must respect <= 2000 ms hard SLA (and our configured 250 ms budget).
        assert!(report.detection_elapsed_ms <= 2_000);
        assert!(report.detection_elapsed_ms >= 200);
        assert_eq!(
            report.old_binding.as_ref().unwrap().binding_id,
            initial_binding.binding_id
        );
        assert_ne!(report.new_binding.binding_id, initial_binding.binding_id);
        // 2 transient E000004 failures + 1 success = 3 attempts, backoff delays [20ms, 40ms].
        assert_eq!(report.attempts, 3);
        assert_eq!(report.backoff_delays_ms, vec![20, 40]);
        assert_eq!(sim.destroyed_count(), 1);
        assert_eq!(sim.created_count(), 2);
        assert_eq!(sim.active_bindings().len(), 1);
        assert_eq!(mgr.reconnect_count(), 1);
        assert_eq!(mgr.dead_link_count(), 1);

        // Post-recovery heartbeat works cleanly on the rebuilt forward.
        let pong_after = mgr.probe_heartbeat_once().await.unwrap();
        assert!(pong_after.seq > report.verified_pong_seq);
    }

    #[tokio::test]
    async fn default_spec_timings_match_500ms_ping_and_2000ms_dead_link() {
        let cfg = HdcTunnelConfig::default();
        assert_eq!(cfg.heartbeat_interval, Duration::from_millis(500));
        assert_eq!(cfg.dead_link_timeout, Duration::from_millis(2_000));
    }
}
