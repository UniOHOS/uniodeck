//! USB-to-Wi-Fi hot failover coordinator with `< 100 ms` Linux `libudev`/netlink unplug trigger,
//! `<= 2000 ms` heartbeat dead-link fallback, `< 1000 ms` `Noise_IK` Wi-Fi reconnection carrying
//! strictly increasing `conn_epoch` + `resume_from_pts_us` + `RequestIdr`, and USB replug debounce.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uniodeck_proto::{
    ControlEnvelope, DeviceSubstate, DisplayId, HandshakePayload, Hello, MuxFrame,
    NetworkEndpointsUpdate, NoiseError, NoiseInitiator, NoiseKeypair, NoiseTransport,
    decode_u16_be_from_stream,
};

use crate::priority_mux::{TcpSocketTuning, apply_tcp_tuning};
use crate::state_machine::now_epoch_ms;

/// Target upper bound for detecting physical USB removal via `libudev` (`< 100 ms`).
pub const USB_UNPLUG_TRIGGER_SLA: Duration = Duration::from_millis(100);
/// Fallback dead-link detection budget when no USB remove event arrives (`<= 2000 ms`).
pub const HEARTBEAT_FALLBACK_SLA: Duration = Duration::from_millis(2_000);
/// Target upper bound for establishing Noise_IK Wi-Fi link & issuing resume/IDR (`< 1000 ms`).
pub const WIFI_RECONNECT_SLA: Duration = Duration::from_millis(1_000);
/// Default continuous USB presence duration required before switching back from Wi-Fi to USB.
pub const DEFAULT_USB_REPLUG_DEBOUNCE: Duration = Duration::from_millis(1_500);

const LIBUDEV_MAGIC_BE: [u8; 4] = [0xfe, 0xed, 0xca, 0xfe];
const NETLINK_KOBJECT_UEVENT: libc::c_int = 15;
const UDEV_MONITOR_GROUP_KERNEL: u32 = 1;
const UDEV_MONITOR_GROUP_UDEV: u32 = 2;

/// Errors produced during USB hotplug monitoring, Wi-Fi Noise_IK failover, or stream framing.
#[derive(Debug, Error)]
pub enum WifiFailoverError {
    #[error("no candidate Wi-Fi endpoints available for failover")]
    NoEndpointsAvailable,

    #[error("Wi-Fi reconnect timed out after {timeout_ms} ms")]
    ReconnectTimeout { timeout_ms: u64 },

    #[error("all candidate Wi-Fi endpoints failed; last error: {last_error}")]
    AllEndpointsFailed { last_error: String },

    #[error("Noise_IK handshake or transport error: {0}")]
    Noise(#[from] NoiseError),

    #[error("protocol framing error: {0}")]
    Protocol(String),

    #[error("peer closed Wi-Fi connection")]
    ConnectionClosed,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// USB hotplug event direction parsed from `libudev` / kernel uevent packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbHotplugAction {
    Add,
    Remove,
}

/// Normalized USB hotplug notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbHotplugEvent {
    pub action: UsbHotplugAction,
    pub subsystem: String,
    pub serial: Option<String>,
    pub devpath: String,
    pub timestamp_ms: u64,
}

/// Parses either a `libudev` netlink group-2 binary-header packet (`"libudev\0"` + `0xfeedcafe`)
/// or a raw kernel `NETLINK_KOBJECT_UEVENT` group-1 packet into a [`UsbHotplugEvent`].
#[must_use]
pub fn parse_udev_event_bytes(packet: &[u8]) -> Option<UsbHotplugEvent> {
    let props_slice = if packet.len() >= 40 && &packet[0..8] == b"libudev\0" {
        if packet[8..12] != LIBUDEV_MAGIC_BE {
            return None;
        }
        let prop_off = usize::try_from(u32::from_ne_bytes([
            packet[16], packet[17], packet[18], packet[19],
        ]))
        .ok()?;
        let prop_len = usize::try_from(u32::from_ne_bytes([
            packet[20], packet[21], packet[22], packet[23],
        ]))
        .ok()?;
        let end = prop_off.checked_add(prop_len)?;
        if end > packet.len() {
            return None;
        }
        &packet[prop_off..end]
    } else {
        packet
    };

    let mut action: Option<UsbHotplugAction> = None;
    let mut subsystem: Option<String> = None;
    let mut serial: Option<String> = None;
    let mut devpath: Option<String> = None;

    for raw_entry in props_slice.split(|&b| b == 0) {
        if raw_entry.is_empty() {
            continue;
        }
        let Ok(entry) = std::str::from_utf8(raw_entry) else {
            continue;
        };
        if let Some((k, v)) = entry.split_once('=') {
            match k {
                "ACTION" => {
                    action = match v {
                        "add" => Some(UsbHotplugAction::Add),
                        "remove" => Some(UsbHotplugAction::Remove),
                        _ => None,
                    };
                }
                "SUBSYSTEM" => subsystem = Some(v.to_owned()),
                "ID_SERIAL_SHORT" | "SERIAL" => {
                    if !v.is_empty() {
                        serial = Some(v.to_owned());
                    }
                }
                "DEVPATH" => devpath = Some(v.to_owned()),
                _ => {}
            }
        }
    }

    let action = action?;
    let subsystem = subsystem?;
    if subsystem != "usb" && subsystem != "tty" {
        return None;
    }
    Some(UsbHotplugEvent {
        action,
        subsystem,
        serial,
        devpath: devpath.unwrap_or_default(),
        timestamp_ms: now_epoch_ms(),
    })
}

/// Real Linux `AF_NETLINK` `NETLINK_KOBJECT_UEVENT` async monitor listening to `libudev` events.
pub struct LinuxUdevMonitor {
    fd: AsyncFd<OwnedFd>,
}

impl LinuxUdevMonitor {
    /// Opens a non-blocking `libudev` monitor socket (falling back to kernel uevent group if needed).
    pub fn open() -> io::Result<Self> {
        Self::open_group(UDEV_MONITOR_GROUP_UDEV)
            .or_else(|_| Self::open_group(UDEV_MONITOR_GROUP_KERNEL))
    }

    fn open_group(group: u32) -> io::Result<Self> {
        // SAFETY: Standard Linux `socket(AF_NETLINK, ...)` syscall with checked return value.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                NETLINK_KOBJECT_UEVENT,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` was just returned by `socket()` and is uniquely owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
        addr.nl_groups = group;
        addr.nl_pid = 0;

        // SAFETY: `owned` is a valid AF_NETLINK socket and `addr` is properly initialized `sockaddr_nl`.
        let bind_rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `owned` is a newly created, open, non-blocking AF_NETLINK `OwnedFd` exclusively owned by this `AsyncFd`.
        let fd = unsafe { AsyncFd::register(owned)? };
        Ok(Self { fd })
    }

    /// Receives the next parsed USB/TTY `libudev` hotplug event asynchronously.
    pub async fn next_event(&self) -> io::Result<UsbHotplugEvent> {
        let mut buf = vec![0u8; 8192];
        loop {
            let mut guard = self.fd.readable().await?;
            let recv_res = guard.try_io(|inner| {
                // SAFETY: Valid non-blocking socket fd and writable `buf`.
                let n = unsafe {
                    libc::recv(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(usize::try_from(n).unwrap_or(0))
                }
            });
            match recv_res {
                Ok(Ok(n)) if n > 0 => {
                    if let Some(ev) = parse_udev_event_bytes(&buf[..n]) {
                        return Ok(ev);
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Device Wi-Fi network endpoints cached from `PairUsbTofu` / `NetworkEndpointsUpdate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEndpoints {
    pub wlan_ipv4: Option<String>,
    pub wlan_ipv6: Option<String>,
    pub wlan_port: u16,
}

impl NetworkEndpoints {
    #[must_use]
    pub fn from_update(update: &NetworkEndpointsUpdate) -> Self {
        Self {
            wlan_ipv4: (!update.wlan_ipv4.is_empty()).then(|| update.wlan_ipv4.clone()),
            wlan_ipv6: (!update.wlan_ipv6.is_empty()).then(|| update.wlan_ipv6.clone()),
            wlan_port: u16::try_from(update.wlan_port).unwrap_or(0),
        }
    }

    /// Returns parsed socket address candidates in preference order (IPv4 first, then IPv6).
    #[must_use]
    pub fn candidate_addrs(&self) -> Vec<SocketAddr> {
        if self.wlan_port == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(ref v4) = self.wlan_ipv4
            && let Ok(ip) = v4.parse::<IpAddr>()
        {
            out.push(SocketAddr::new(ip, self.wlan_port));
        }
        if let Some(ref v6) = self.wlan_ipv6
            && let Ok(ip) = v6.parse::<IpAddr>()
        {
            out.push(SocketAddr::new(ip, self.wlan_port));
        }
        out
    }
}

/// Reason why USB-to-Wi-Fi failover was initiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverTrigger {
    UdevUsbRemoved,
    HeartbeatTimeoutFallback,
    Manual,
}

/// Current active link and USB replug switchback state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveLinkMode {
    UsbActive,
    FailoverSwitching,
    WifiOnly,
    UsbReplugDebouncing,
    SwitchingBackToUsb,
}

/// Debounce state machine preventing rapid USB/Wi-Fi flapping during unstable USB re-insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbReplugDebouncer {
    debounce_window_ms: u64,
    usb_present: bool,
    stable_since_ms: Option<u64>,
    cancelled_flaps: u64,
}

impl UsbReplugDebouncer {
    #[must_use]
    pub fn new(debounce_window: Duration) -> Self {
        Self {
            debounce_window_ms: u64::try_from(debounce_window.as_millis()).unwrap_or(1_500),
            usb_present: false,
            stable_since_ms: None,
            cancelled_flaps: 0,
        }
    }

    #[must_use]
    pub const fn is_debouncing(&self) -> bool {
        self.usb_present && self.stable_since_ms.is_some()
    }

    #[must_use]
    pub const fn cancelled_flaps(&self) -> u64 {
        self.cancelled_flaps
    }

    /// Records a USB `add` event while operating on Wi-Fi.
    pub fn on_usb_added(&mut self, now_ms: u64) {
        if !self.usb_present {
            self.usb_present = true;
            self.stable_since_ms = Some(now_ms);
        }
    }

    /// Records a USB `remove` event during debounce, cancelling pending switchback cleanly.
    pub fn on_usb_removed(&mut self) {
        if self.usb_present {
            self.cancelled_flaps = self.cancelled_flaps.saturating_add(1);
        }
        self.usb_present = false;
        self.stable_since_ms = None;
    }

    /// Returns `true` once USB has stayed continuously attached for the full debounce window.
    #[must_use]
    pub fn is_ready_to_switch_back(&self, now_ms: u64) -> bool {
        if !self.usb_present {
            return false;
        }
        match self.stable_since_ms {
            Some(since) => now_ms.saturating_sub(since) >= self.debounce_window_ms,
            None => false,
        }
    }

    /// Resets debounce state after switchback completes.
    pub fn mark_switched_to_usb(&mut self) {
        self.usb_present = true;
        self.stable_since_ms = None;
    }
}

/// Active authenticated `Noise_IK` Wi-Fi stream carrying `MuxFrame` packets over single TCP.
pub struct WifiNoiseSession {
    stream: TcpStream,
    noise: NoiseTransport,
    conn_epoch: u64,
    peer_addr: SocketAddr,
    wire_rx_buf: BytesMut,
    plain_rx_buf: BytesMut,
}

impl WifiNoiseSession {
    #[must_use]
    pub const fn conn_epoch(&self) -> u64 {
        self.conn_epoch
    }

    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Connects to `addr`, runs the `Noise_IK_25519_ChaChaPoly_BLAKE2b` handshake with
    /// `conn_epoch || session_id`, and immediately transmits `Hello(is_resume=true, resume_from_pts_us)`
    /// + `RequestIdr` as the first encrypted transport message (committing deferred takeover).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_resume(
        addr: SocketAddr,
        host_keypair: &NoiseKeypair,
        device_static_pub: &[u8; 32],
        conn_epoch: u64,
        session_id: &str,
        device_serial: &str,
        resume_from_pts_us: u64,
        request_idr_displays: &[DisplayId],
        tuning: TcpSocketTuning,
        timeout: Duration,
    ) -> Result<Self, WifiFailoverError> {
        let fut = async move {
            let mut stream = TcpStream::connect(addr).await?;
            apply_tcp_tuning(&stream, &tuning)
                .map_err(|e| WifiFailoverError::Protocol(format!("tcp tuning failed: {e}")))?;

            let mut initiator = NoiseInitiator::new(&host_keypair.private, device_static_pub)?;
            let hs_payload = HandshakePayload::new(conn_epoch, session_id)?;
            let msg1_framed = initiator.write_msg1_framed(&hs_payload)?;
            stream.write_all(&msg1_framed).await?;

            // Read u16_be-prefixed Msg 2 (exact 2 + 63 bytes).
            let mut wire_rx_buf = BytesMut::with_capacity(64 * 1024);
            let msg2_raw = loop {
                if let Some(pkt) = decode_u16_be_from_stream(&mut wire_rx_buf)? {
                    break pkt;
                }
                let n = stream.read_buf(&mut wire_rx_buf).await?;
                if n == 0 {
                    return Err(WifiFailoverError::ConnectionClosed);
                }
            };
            let mut noise = initiator.read_msg2(&msg2_raw)?;

            // Build first post-handshake plaintext carrying Hello(resume) + RequestIdr(s).
            let mut first_plain = BytesMut::with_capacity(512);
            let hello_frame = ControlEnvelope::hello(
                1,
                Hello {
                    protocol_version: 1,
                    session_id: session_id.to_owned(),
                    agent_version: "uniodeck-host-0.1.0".to_owned(),
                    device_serial: device_serial.to_owned(),
                    tier: 0,
                    substate: DeviceSubstate::SubstateHmosUsbAbsentWifiOnly as i32,
                    is_resume: true,
                    conn_epoch,
                    resume_from_pts_us,
                },
            )
            .to_mux_frame(resume_from_pts_us)
            .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?;
            hello_frame
                .encode_into(&mut first_plain)
                .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?;

            for (idx, &display) in request_idr_displays.iter().enumerate() {
                let req_id = u32::try_from(idx + 2).unwrap_or(2);
                let idr_frame = ControlEnvelope::request_idr(req_id, u32::from(display.as_u8()))
                    .to_mux_frame(resume_from_pts_us)
                    .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?;
                idr_frame
                    .encode_into(&mut first_plain)
                    .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?;
            }

            let encrypted = noise.encrypt_stream_default(&first_plain)?;
            stream.write_all(&encrypted).await?;

            Ok(Self {
                stream,
                noise,
                conn_epoch,
                peer_addr: addr,
                wire_rx_buf,
                plain_rx_buf: BytesMut::with_capacity(64 * 1024),
            })
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(WifiFailoverError::ReconnectTimeout {
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }),
        }
    }

    /// Encrypts and writes a [`MuxFrame`] over the authenticated Noise_IK stream.
    pub async fn send_frame(&mut self, frame: &MuxFrame) -> Result<(), WifiFailoverError> {
        let mut raw = BytesMut::with_capacity(uniodeck_proto::MUX_HEADER_LEN + frame.payload.len());
        frame
            .encode_into(&mut raw)
            .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?;
        let encrypted = self.noise.encrypt_stream_default(&raw)?;
        self.stream.write_all(&encrypted).await?;
        Ok(())
    }

    /// Decrypts ordered Noise_IK transport chunks and yields the next complete [`MuxFrame`].
    pub async fn recv_frame(&mut self) -> Result<MuxFrame, WifiFailoverError> {
        loop {
            if let Some(frame) = MuxFrame::decode_from_stream(&mut self.plain_rx_buf)
                .map_err(|e| WifiFailoverError::Protocol(e.to_string()))?
            {
                return Ok(frame);
            }
            let decrypted = self
                .noise
                .decrypt_stream_into(&mut self.wire_rx_buf, &mut self.plain_rx_buf)?;
            if decrypted > 0 {
                continue;
            }
            let n = self.stream.read_buf(&mut self.wire_rx_buf).await?;
            if n == 0 {
                return Err(WifiFailoverError::ConnectionClosed);
            }
        }
    }
}

/// Configuration for [`WifiFailoverCoordinator`].
#[derive(Debug, Clone)]
pub struct WifiFailoverConfig {
    pub device_serial: String,
    pub session_id: String,
    pub host_keypair: NoiseKeypair,
    pub device_static_pub: [u8; 32],
    pub endpoints: NetworkEndpoints,
    pub socket_tuning: TcpSocketTuning,
    pub heartbeat_fallback_timeout: Duration,
    pub wifi_connect_timeout: Duration,
    pub usb_replug_debounce: Duration,
    pub active_displays: Vec<DisplayId>,
}

/// Outcome returned when failover to Wi-Fi succeeds.
pub struct FailoverOutcome {
    pub trigger: FailoverTrigger,
    pub trigger_latency_ms: u64,
    pub reconnect_latency_ms: u64,
    pub new_conn_epoch: u64,
    pub resume_from_pts_us: u64,
    pub session: WifiNoiseSession,
}

/// Coordinates fast USB-unplug detection (`libudev` `< 100 ms`), heartbeat timeout fallback
/// (`<= 2000 ms`), Noise_IK Wi-Fi resume (`< 1000 ms`), and debounced USB switchback.
pub struct WifiFailoverCoordinator {
    config: WifiFailoverConfig,
    mode: ActiveLinkMode,
    conn_epoch: u64,
    last_received_pts_us: u64,
    debouncer: UsbReplugDebouncer,
}

impl WifiFailoverCoordinator {
    #[must_use]
    pub fn new(config: WifiFailoverConfig, initial_epoch: u64) -> Self {
        let debouncer = UsbReplugDebouncer::new(config.usb_replug_debounce);
        Self {
            config,
            mode: ActiveLinkMode::UsbActive,
            conn_epoch: initial_epoch,
            last_received_pts_us: 0,
            debouncer,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> ActiveLinkMode {
        self.mode
    }

    #[must_use]
    pub const fn conn_epoch(&self) -> u64 {
        self.conn_epoch
    }

    #[must_use]
    pub const fn last_received_pts_us(&self) -> u64 {
        self.last_received_pts_us
    }

    /// Updates the monotonic watermark used as `resume_from_pts_us` during failover.
    pub fn observe_device_pts(&mut self, pts_us: u64) {
        if pts_us > self.last_received_pts_us {
            self.last_received_pts_us = pts_us;
        }
    }

    /// Updates cached Wi-Fi endpoints pushed by the device over USB.
    pub fn update_endpoints(&mut self, update: &NetworkEndpointsUpdate) {
        self.config.endpoints = NetworkEndpoints::from_update(update);
    }

    /// Waits for either a matching `libudev` USB `Remove` event (`< 100 ms`) or a heartbeat
    /// dead-link signal (`<= 2000 ms`), then immediately connects over Noise_IK Wi-Fi.
    pub async fn await_and_failover(
        &mut self,
        usb_events: &mut mpsc::UnboundedReceiver<UsbHotplugEvent>,
        heartbeat_dead_rx: &mut mpsc::UnboundedReceiver<()>,
    ) -> Result<FailoverOutcome, WifiFailoverError> {
        let wait_started = Instant::now();
        let target_serial = self.config.device_serial.clone();

        let trigger = loop {
            tokio::select! {
                maybe_ev = usb_events.recv() => {
                    if let Some(ev) = maybe_ev
                        && ev.action == UsbHotplugAction::Remove
                        && (ev.serial.is_none() || ev.serial.as_deref() == Some(target_serial.as_str()))
                    {
                        break FailoverTrigger::UdevUsbRemoved;
                    }
                }
                maybe_dead = heartbeat_dead_rx.recv() => {
                    if maybe_dead.is_some() {
                        break FailoverTrigger::HeartbeatTimeoutFallback;
                    }
                }
                () = tokio::time::sleep(self.config.heartbeat_fallback_timeout) => {
                    break FailoverTrigger::HeartbeatTimeoutFallback;
                }
            }
        };

        let trigger_latency_ms =
            u64::try_from(wait_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.execute_failover(trigger, trigger_latency_ms).await
    }

    /// Executes immediate Wi-Fi Noise_IK failover with strictly increasing `conn_epoch`.
    pub async fn execute_failover(
        &mut self,
        trigger: FailoverTrigger,
        trigger_latency_ms: u64,
    ) -> Result<FailoverOutcome, WifiFailoverError> {
        let candidates = self.config.endpoints.candidate_addrs();
        if candidates.is_empty() {
            return Err(WifiFailoverError::NoEndpointsAvailable);
        }

        self.mode = ActiveLinkMode::FailoverSwitching;
        let reconnect_started = Instant::now();
        let next_epoch = self.conn_epoch.saturating_add(1);
        let resume_pts = self.last_received_pts_us;
        let mut last_error = String::new();

        for addr in candidates {
            match WifiNoiseSession::connect_and_resume(
                addr,
                &self.config.host_keypair,
                &self.config.device_static_pub,
                next_epoch,
                &self.config.session_id,
                &self.config.device_serial,
                resume_pts,
                &self.config.active_displays,
                self.config.socket_tuning,
                self.config.wifi_connect_timeout,
            )
            .await
            {
                Ok(session) => {
                    self.conn_epoch = next_epoch;
                    self.mode = ActiveLinkMode::WifiOnly;
                    self.debouncer.on_usb_removed();
                    return Ok(FailoverOutcome {
                        trigger,
                        trigger_latency_ms,
                        reconnect_latency_ms: u64::try_from(
                            reconnect_started.elapsed().as_millis(),
                        )
                        .unwrap_or(u64::MAX),
                        new_conn_epoch: next_epoch,
                        resume_from_pts_us: resume_pts,
                        session,
                    });
                }
                Err(err) => {
                    last_error = err.to_string();
                }
            }
        }

        Err(WifiFailoverError::AllEndpointsFailed { last_error })
    }

    /// Feeds a USB hotplug event into the replug debouncer while operating on Wi-Fi.
    pub fn handle_usb_event_while_wifi(&mut self, event: &UsbHotplugEvent) {
        if self.mode != ActiveLinkMode::WifiOnly && self.mode != ActiveLinkMode::UsbReplugDebouncing
        {
            return;
        }
        if event.serial.is_some()
            && event.serial.as_deref() != Some(self.config.device_serial.as_str())
        {
            return;
        }
        match event.action {
            UsbHotplugAction::Add => {
                self.debouncer.on_usb_added(event.timestamp_ms);
                self.mode = ActiveLinkMode::UsbReplugDebouncing;
            }
            UsbHotplugAction::Remove => {
                self.debouncer.on_usb_removed();
                self.mode = ActiveLinkMode::WifiOnly;
            }
        }
    }

    /// Checks whether the USB replug debounce window has elapsed without flapping;
    /// if ready, advances `conn_epoch` and switches mode back to `UsbActive`.
    pub fn poll_usb_switchback(&mut self, now_ms: u64) -> Option<u64> {
        if self.mode != ActiveLinkMode::UsbReplugDebouncing {
            return None;
        }
        if !self.debouncer.is_ready_to_switch_back(now_ms) {
            return None;
        }
        self.mode = ActiveLinkMode::SwitchingBackToUsb;
        self.conn_epoch = self.conn_epoch.saturating_add(1);
        self.debouncer.mark_switched_to_usb();
        self.mode = ActiveLinkMode::UsbActive;
        Some(self.conn_epoch)
    }

    #[must_use]
    pub const fn cancelled_usb_flaps(&self) -> u64 {
        self.debouncer.cancelled_flaps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use uniodeck_proto::{
        ChannelId, FrameFlags, LogEntry, LogLevel, LogSource, NoiseResponder, SessionCommitTracker,
        TelemetrySnapshot, TofuAllowlist, control_envelope,
    };

    #[test]
    fn parses_both_kernel_uevent_and_libudev_binary_packets() {
        // 1. Kernel uevent format.
        let kernel_pkt =
            b"remove@/devices/pci0/usb1\0ACTION=remove\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1\0ID_SERIAL_SHORT=SN-12345\0";
        let ev1 = parse_udev_event_bytes(kernel_pkt).unwrap();
        assert_eq!(ev1.action, UsbHotplugAction::Remove);
        assert_eq!(ev1.subsystem, "usb");
        assert_eq!(ev1.serial.as_deref(), Some("SN-12345"));

        // 2. libudev binary header + properties payload.
        let props =
            b"ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb2\0ID_SERIAL_SHORT=SN-99999\0";
        let header_size: u32 = 40;
        let props_off: u32 = 40;
        let props_len: u32 = u32::try_from(props.len()).unwrap();
        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"libudev\0");
        pkt.extend_from_slice(&LIBUDEV_MAGIC_BE);
        pkt.extend_from_slice(&header_size.to_ne_bytes());
        pkt.extend_from_slice(&props_off.to_ne_bytes());
        pkt.extend_from_slice(&props_len.to_ne_bytes());
        pkt.extend_from_slice(&[0u8; 16]); // filter hashes padding up to 40 bytes
        pkt.extend_from_slice(props);

        let ev2 = parse_udev_event_bytes(&pkt).unwrap();
        assert_eq!(ev2.action, UsbHotplugAction::Add);
        assert_eq!(ev2.serial.as_deref(), Some("SN-99999"));
    }

    #[tokio::test]
    async fn fast_udev_failover_reconnects_noise_ik_replays_logs_and_gets_idr_under_budget() {
        let host_kp = NoiseKeypair::generate();
        let dev_kp = NoiseKeypair::generate();
        let mut allowlist = TofuAllowlist::new();
        allowlist.pair_host("host-test", host_kp.public).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = listener.local_addr().unwrap();

        // Spawn simulated device Noise_IK Wi-Fi responder with a flight ring.
        let dev_priv = dev_kp.private;
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut tracker = SessionCommitTracker::with_committed_epoch(1);
            let mut rx_buf = BytesMut::new();

            // Read Msg 1.
            let msg1 = loop {
                if let Some(pkt) = decode_u16_be_from_stream(&mut rx_buf).unwrap() {
                    break pkt;
                }
                let n = sock.read_buf(&mut rx_buf).await.unwrap();
                assert!(n > 0);
            };
            let mut resp = NoiseResponder::new(&dev_priv).unwrap();
            let verified = resp.read_msg1(&msg1, &allowlist).unwrap();
            assert_eq!(verified.payload.conn_epoch, 2);

            let (msg2_framed, pending) = resp.write_msg2_framed().unwrap();
            sock.write_all(&msg2_framed).await.unwrap();

            // Read first transport frame and commit session takeover.
            let first_ct = loop {
                if let Some(pkt) = decode_u16_be_from_stream(&mut rx_buf).unwrap() {
                    break pkt;
                }
                let n = sock.read_buf(&mut rx_buf).await.unwrap();
                assert!(n > 0);
            };
            let (first_pt, mut transport) = pending
                .decrypt_first_and_commit(&first_ct, &mut tracker, None, None)
                .unwrap();
            assert_eq!(tracker.committed_epoch(), Some(2));

            let mut pt_buf = BytesMut::from(first_pt.as_slice());
            let mut got_hello_resume_pts = None;
            let mut got_idr_req = false;
            while let Some(frame) = MuxFrame::decode_from_stream(&mut pt_buf).unwrap() {
                let env = ControlEnvelope::from_mux_frame(&frame).unwrap();
                match env.payload {
                    Some(control_envelope::Payload::Hello(h)) => {
                        assert!(h.is_resume);
                        assert_eq!(h.conn_epoch, 2);
                        got_hello_resume_pts = Some(h.resume_from_pts_us);
                    }
                    Some(control_envelope::Payload::RequestIdr(req)) => {
                        assert_eq!(req.display_id, 0);
                        got_idr_req = true;
                    }
                    _ => {}
                }
            }
            assert_eq!(got_hello_resume_pts, Some(5_000_000));
            assert!(got_idr_req);

            // Replay missed log + telemetry from flight ring (> resume_from_pts_us) + fresh IDR!
            let mut reply_plain = BytesMut::new();
            LogEntry::new(
                LogSource::Kmsg,
                LogLevel::Info,
                1_765_317_001,
                "usb unplugged",
            )
            .to_mux_frame(5_100_000)
            .unwrap()
            .encode_into(&mut reply_plain)
            .unwrap();
            TelemetrySnapshot {
                battery_mv: 4200,
                soc_pct: 80,
                dpms_flags: uniodeck_proto::DPMS_PRIMARY_ON,
                brightness_primary: 1200,
                ..TelemetrySnapshot::default()
            }
            .to_mux_frame(5_200_000)
            .unwrap()
            .encode_into(&mut reply_plain)
            .unwrap();
            MuxFrame::new(
                ChannelId::VideoPrimary,
                FrameFlags::KEYFRAME,
                5_300_000,
                vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88],
            )
            .unwrap()
            .encode_into(&mut reply_plain)
            .unwrap();

            let enc = transport.encrypt_stream_default(&reply_plain).unwrap();
            sock.write_all(&enc).await.unwrap();
        });

        let cfg = WifiFailoverConfig {
            device_serial: "SIM-WIFI-01".to_owned(),
            session_id: "sess-failover-1".to_owned(),
            host_keypair: host_kp,
            device_static_pub: dev_kp.public,
            endpoints: NetworkEndpoints {
                wlan_ipv4: Some("127.0.0.1".to_owned()),
                wlan_ipv6: None,
                wlan_port: bind_addr.port(),
            },
            socket_tuning: TcpSocketTuning::default(),
            heartbeat_fallback_timeout: Duration::from_millis(2_000),
            wifi_connect_timeout: Duration::from_millis(1_000),
            usb_replug_debounce: Duration::from_millis(1_500),
            active_displays: vec![DisplayId::Primary],
        };
        let mut coord = WifiFailoverCoordinator::new(cfg, 1);
        coord.observe_device_pts(5_000_000);

        let (usb_tx, mut usb_rx) = mpsc::unbounded_channel();
        let (_hb_tx, mut hb_rx) = mpsc::unbounded_channel();

        // Trigger USB unplug event immediately (< 100 ms SLA).
        usb_tx
            .send(UsbHotplugEvent {
                action: UsbHotplugAction::Remove,
                subsystem: "usb".to_owned(),
                serial: Some("SIM-WIFI-01".to_owned()),
                devpath: "/devices/usb1".to_owned(),
                timestamp_ms: now_epoch_ms(),
            })
            .unwrap();

        let mut outcome = coord
            .await_and_failover(&mut usb_rx, &mut hb_rx)
            .await
            .unwrap();
        assert_eq!(outcome.trigger, FailoverTrigger::UdevUsbRemoved);
        assert!(outcome.trigger_latency_ms < 100);
        assert!(outcome.reconnect_latency_ms < 1_000);
        assert_eq!(outcome.new_conn_epoch, 2);
        assert_eq!(outcome.resume_from_pts_us, 5_000_000);
        assert_eq!(coord.mode(), ActiveLinkMode::WifiOnly);

        // Verify replayed flight-ring log, telemetry, and fresh IDR frame arrive cleanly.
        let f_log = outcome.session.recv_frame().await.unwrap();
        assert_eq!(f_log.header.channel, ChannelId::Logs);
        assert_eq!(f_log.header.pts_us, 5_100_000);

        let f_tel = outcome.session.recv_frame().await.unwrap();
        assert_eq!(f_tel.header.channel, ChannelId::Telemetry);
        assert_eq!(f_tel.header.pts_us, 5_200_000);

        let f_idr = outcome.session.recv_frame().await.unwrap();
        assert_eq!(f_idr.header.channel, ChannelId::VideoPrimary);
        assert!(f_idr.header.flags.contains(FrameFlags::KEYFRAME));

        server_task.await.unwrap();
    }

    #[test]
    fn usb_replug_debounce_suppresses_flaps_and_switches_back_when_stable() {
        let kp = NoiseKeypair::generate();
        let cfg = WifiFailoverConfig {
            device_serial: "SIM-DEBOUNCE".to_owned(),
            session_id: "sess".to_owned(),
            host_keypair: kp.clone(),
            device_static_pub: kp.public,
            endpoints: NetworkEndpoints::default(),
            socket_tuning: TcpSocketTuning::default(),
            heartbeat_fallback_timeout: Duration::from_millis(2_000),
            wifi_connect_timeout: Duration::from_millis(1_000),
            usb_replug_debounce: Duration::from_millis(1_000),
            active_displays: vec![DisplayId::Primary],
        };
        let mut coord = WifiFailoverCoordinator::new(cfg, 3);
        coord.mode = ActiveLinkMode::WifiOnly;

        // Transient plug at t=1000, unplug at t=1400 (< 1000 ms) -> cancelled flap!
        coord.handle_usb_event_while_wifi(&UsbHotplugEvent {
            action: UsbHotplugAction::Add,
            subsystem: "usb".to_owned(),
            serial: Some("SIM-DEBOUNCE".to_owned()),
            devpath: "/usb".to_owned(),
            timestamp_ms: 1_000,
        });
        assert_eq!(coord.mode(), ActiveLinkMode::UsbReplugDebouncing);
        assert_eq!(coord.poll_usb_switchback(1_400), None);

        coord.handle_usb_event_while_wifi(&UsbHotplugEvent {
            action: UsbHotplugAction::Remove,
            subsystem: "usb".to_owned(),
            serial: Some("SIM-DEBOUNCE".to_owned()),
            devpath: "/usb".to_owned(),
            timestamp_ms: 1_450,
        });
        assert_eq!(coord.mode(), ActiveLinkMode::WifiOnly);
        assert_eq!(coord.cancelled_usb_flaps(), 1);

        // Stable replug from t=2000 to t=3000 -> switches back to UsbActive with epoch 4.
        coord.handle_usb_event_while_wifi(&UsbHotplugEvent {
            action: UsbHotplugAction::Add,
            subsystem: "usb".to_owned(),
            serial: Some("SIM-DEBOUNCE".to_owned()),
            devpath: "/usb".to_owned(),
            timestamp_ms: 2_000,
        });
        assert_eq!(coord.poll_usb_switchback(2_999), None);
        assert_eq!(coord.poll_usb_switchback(3_000), Some(4));
        assert_eq!(coord.mode(), ActiveLinkMode::UsbActive);
        assert_eq!(coord.conn_epoch(), 4);
    }

    #[tokio::test]
    async fn heartbeat_timeout_fallback_triggers_failover_without_udev_event() {
        let host_kp = NoiseKeypair::generate();
        let dev_kp = NoiseKeypair::generate();
        let mut allowlist = TofuAllowlist::new();
        allowlist.pair_host("host-fb", host_kp.public).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = listener.local_addr().unwrap();
        let dev_priv = dev_kp.private;

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut tracker = SessionCommitTracker::with_committed_epoch(10);
            let mut rx_buf = BytesMut::new();
            let msg1 = loop {
                if let Some(pkt) = decode_u16_be_from_stream(&mut rx_buf).unwrap() {
                    break pkt;
                }
                let n = sock.read_buf(&mut rx_buf).await.unwrap();
                assert!(n > 0);
            };
            let mut resp = NoiseResponder::new(&dev_priv).unwrap();
            let verified = resp.read_msg1(&msg1, &allowlist).unwrap();
            assert_eq!(verified.payload.conn_epoch, 11);
            let (msg2, pending) = resp.write_msg2_framed().unwrap();
            sock.write_all(&msg2).await.unwrap();

            let ct1 = loop {
                if let Some(pkt) = decode_u16_be_from_stream(&mut rx_buf).unwrap() {
                    break pkt;
                }
                let n = sock.read_buf(&mut rx_buf).await.unwrap();
                assert!(n > 0);
            };
            let (_pt, _tx) = pending
                .decrypt_first_and_commit(&ct1, &mut tracker, None, None)
                .unwrap();
            assert_eq!(tracker.committed_epoch(), Some(11));
        });

        let cfg = WifiFailoverConfig {
            device_serial: "SIM-HB-FALLBACK".to_owned(),
            session_id: "sess-fb".to_owned(),
            host_keypair: host_kp,
            device_static_pub: dev_kp.public,
            endpoints: NetworkEndpoints {
                wlan_ipv4: Some("127.0.0.1".to_owned()),
                wlan_ipv6: None,
                wlan_port: bind_addr.port(),
            },
            socket_tuning: TcpSocketTuning::default(),
            heartbeat_fallback_timeout: Duration::from_millis(120),
            wifi_connect_timeout: Duration::from_millis(1_000),
            usb_replug_debounce: Duration::from_millis(500),
            active_displays: vec![DisplayId::Primary],
        };
        let mut coord = WifiFailoverCoordinator::new(cfg, 10);
        coord.observe_device_pts(9_500_000);

        let (_usb_tx, mut usb_rx) = mpsc::unbounded_channel();
        let (_hb_tx, mut hb_rx) = mpsc::unbounded_channel();

        // No udev event sent -> heartbeat fallback deadline triggers failover automatically.
        let outcome = coord
            .await_and_failover(&mut usb_rx, &mut hb_rx)
            .await
            .unwrap();
        assert_eq!(outcome.trigger, FailoverTrigger::HeartbeatTimeoutFallback);
        assert!(outcome.trigger_latency_ms <= 2_000);
        assert!(outcome.reconnect_latency_ms < 1_000);
        assert_eq!(outcome.new_conn_epoch, 11);
        assert_eq!(outcome.resume_from_pts_us, 9_500_000);
        server_task.await.unwrap();
    }
}
