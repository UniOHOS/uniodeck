//! UnioDeck wire protocol crate (`mux-frame-v1`, `control.proto`, `noise-ik-v1`).
//!
//! Provides zero-device-coupling codecs for:
//! - 16-byte little-endian multiplexing frames ([`frame`])
//! - Protobuf v3 control-plane envelopes ([`control`])
//! - Standard `Noise_IK_25519_ChaChaPoly_BLAKE2b` handshake & stream framing ([`noise_ik`])
//! - Fixed binary subformats for input ([`input_bin`]), logs ([`logs_bin`]),
//!   and telemetry ([`telemetry_bin`])

pub mod control;
pub mod frame;
pub mod input_bin;
pub mod logs_bin;
pub mod noise_ik;
pub mod telemetry_bin;

pub use control::{
    AudioCodec, AvcMode, CapabilityItem, CapabilityManifest, ClipboardSync, ControlEnvelope,
    ControlError, DeviceSubstate, DeviceTier, ErrorReport, HeartbeatPing, HeartbeatPong, Hello,
    NetworkEndpointsUpdate, PairUsbTofu, PrivacyState, RequestIdr, ShutdownAgent, StreamControl,
    UiTreeChunk, Utf8TextCommit, VideoCodec, control_envelope,
};
pub use frame::{
    ChannelId, FrameError, FrameFlags, FrameHeader, MAX_CONTROL_PAYLOAD, MAX_FRAME_PAYLOAD,
    MUX_HEADER_LEN, MUX_MAGIC, MUX_VERSION, MuxFrame,
};
pub use input_bin::{
    DisplayId, INPUT_EVENT_LEN, InputBinError, InputEvent, InputEventKind, InputFrameWrapError,
    MAX_POINTER_SLOT, MODIFIER_ALT, MODIFIER_CTRL, MODIFIER_META, MODIFIER_SHIFT,
    VALID_MODIFIERS_MASK,
};
pub use logs_bin::{
    LOG_SUBHEADER_LEN, LogEntry, LogLevel, LogSource, LogsBinError, LogsFrameWrapError,
    MAX_LOG_LINE_LEN, MAX_LOG_PAYLOAD_LEN,
};
pub use noise_ik::{
    DeterministicNoiseInputs, DeterministicNoiseVector, HANDSHAKE_TIMEOUT_MS, HandshakePayload,
    MAX_PENDING_HANDSHAKES, MAX_TOFU_HOSTS, NOISE_DEFAULT_CHUNK_PLAINTEXT, NOISE_KEY_LEN,
    NOISE_MAX_SESSION_ID_LEN, NOISE_MSG1_MAX_LEN, NOISE_MSG1_MIN_LEN, NOISE_MSG1_PAYLOAD_MAX_LEN,
    NOISE_MSG1_PAYLOAD_MIN_LEN, NOISE_MSG2_ACK, NOISE_MSG2_LEN, NOISE_PATTERN, NOISE_PROLOGUE,
    NOISE_TAG_LEN, NOISE_TRANSPORT_MAX_LEN, NOISE_TRANSPORT_MAX_PLAINTEXT, NOISE_TRANSPORT_MIN_LEN,
    NoiseError, NoiseInitiator, NoiseKeypair, NoiseResponder, NoiseTransport,
    PendingResponderTransport, SessionCommitTracker, TofuAllowlist, TofuHostEntry, VerifiedMsg1,
    decode_hex, decode_u16_be_exact, decode_u16_be_from_stream, encode_hex, encode_u16_be_frame,
    generate_deterministic_vector, verify_deterministic_vector,
};
pub use telemetry_bin::{
    DPMS_PRIMARY_ON, DPMS_SECONDARY_ON, MAX_BRIGHTNESS_PRIMARY, MAX_SOC_PCT,
    TELEMETRY_SNAPSHOT_LEN, TelemetryBinError, TelemetryFrameWrapError, TelemetrySnapshot,
    VALID_DPMS_FLAGS_MASK,
};

/// Process-local host receipt clock shared across producers.
#[must_use]
pub fn ingest_now_us() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_micros() as u64
        + 1
}
