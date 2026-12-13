//! UnioDeck host transport layer:
//! - 12-state (+ Unknown) device lifecycle FSM and per-device async transport mutex ([`state_machine`])
//! - Strict 7-channel priority multiplexer with TCP tuning and backpressure shedding ([`priority_mux`])
//! - Sentinel-wrapped subshell exit-code executor ([`sentinel_shell`])
//! - `hdc fport` tunnel supervisor with `500 ms` heartbeat and `<= 2000 ms` dead-link rebuild ([`hdc_tunnel`])
//! - `libudev` + Noise_IK USB-to-Wi-Fi hot failover and replug debouncer ([`wifi_failover`])
//! - Linux `TIOCMBIS`/`TIOCMBIC` serial modem control and gated PTY test harness ([`serial_port`])

pub mod hdc_tunnel;
pub mod priority_mux;
pub mod sentinel_shell;
pub mod serial_port;
pub mod state_machine;
pub mod wifi_failover;

pub use hdc_tunnel::{
    DEFAULT_DEAD_LINK_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_INITIAL_BACKOFF,
    DEFAULT_MAX_BACKOFF, ForwardBinding, HDC_ERROR_CODE_E000004, HdcForwardController,
    HdcForwardSpec, HdcTunnelConfig, HdcTunnelError, HdcTunnelManager, SimHdcCluster,
    SimHdcEnvironment, SystemHdcForwardController, TcpFrameLink, TcpTunnelConnector,
    TunnelConnector, TunnelFrameLink, TunnelRecoveryReport,
};
pub use priority_mux::{
    AsyncPriorityMux, DEFAULT_MAX_QUEUED_BYTES, DEFAULT_SO_SNDBUF_BYTES, EnqueueOutcome,
    MAX_SO_SNDBUF_BYTES, MIN_SO_SNDBUF_BYTES, PriorityMuxConfig, PriorityMuxError,
    PriorityMuxQueue, PriorityMuxStats, TcpSocketTuning, TcpTuningApplied, apply_tcp_tuning,
};
pub use sentinel_shell::{
    DEFAULT_SHELL_TIMEOUT, HdcShellTransport, LocalShTransport, ParsedSentinelOutput,
    RawShellOutput, RawShellTransport, SENTINEL_PREFIX, SENTINEL_SUFFIX, SentinelError,
    SentinelShellExecutor, SimulatedShellTransport, generate_sentinel_token,
    normalize_line_endings, parse_sentinel_output, shell_single_quote, validate_hdc_serial,
    wrap_shell_command,
};
pub use serial_port::{
    GatedPtyDevice, GatedPtyHost, GatedPtyModemControl, GatedPtyPair, LinuxSerialModemControl,
    open_raw_serial_fd,
};
pub use state_machine::{
    ALL_SUBSTATES, DEFAULT_REBOOT_WAIT_TIMEOUT, DEFAULT_TIMELINE_CAPACITY, DeviceLifecycleHandle,
    DeviceStateMachine, DeviceTransportLock, DeviceTransportLockRegistry, StateMachineError,
    StateTransitionRecord, TransportLeaseGuard, TransportLockHolder, allowed_transitions,
    is_valid_transition, now_epoch_ms,
};
pub use wifi_failover::{
    ActiveLinkMode, DEFAULT_USB_REPLUG_DEBOUNCE, FailoverOutcome, FailoverTrigger,
    HEARTBEAT_FALLBACK_SLA, LinuxUdevMonitor, NetworkEndpoints, USB_UNPLUG_TRIGGER_SLA,
    UsbHotplugAction, UsbHotplugEvent, UsbReplugDebouncer, WIFI_RECONNECT_SLA, WifiFailoverConfig,
    WifiFailoverCoordinator, WifiFailoverError, WifiNoiseSession, parse_udev_event_bytes,
};
