//! Protobuf v3 control-plane (`CH_CONTROL`) bindings and `ControlEnvelope` helpers.

use prost::Message;
use thiserror::Error;

use crate::frame::{ChannelId, FrameError, FrameFlags, MAX_CONTROL_PAYLOAD, MuxFrame};

/// Auto-generated `prost` types compiled from `protocol/schema/control.proto`.
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/uniodeck.proto.v1.rs"));
}

pub use pb::{
    AudioCodec, AvcMode, CapabilityItem, CapabilityManifest, ClipboardSync, ControlEnvelope,
    DeviceSubstate, DeviceTier, ErrorReport, HeartbeatPing, HeartbeatPong, Hello,
    NetworkEndpointsUpdate, PairUsbTofu, PrivacyState, RequestIdr, ShutdownAgent, StreamControl,
    UiTreeChunk, Utf8TextCommit, VideoCodec, control_envelope,
};

/// Errors returned while encoding or decoding `CH_CONTROL` Protobuf envelopes.
#[derive(Debug, Error)]
pub enum ControlError {
    #[error(
        "control payload length {actual} exceeds hard CH_CONTROL bound of {MAX_CONTROL_PAYLOAD} bytes"
    )]
    PayloadTooLarge { actual: usize },

    #[error("expected CH_CONTROL frame, got channel {actual:?}")]
    UnexpectedChannel { actual: ChannelId },

    #[error("protobuf decode failed: {0}")]
    Decode(#[from] prost::DecodeError),

    #[error("protobuf encode failed: {0}")]
    Encode(#[from] prost::EncodeError),

    #[error(transparent)]
    Frame(#[from] FrameError),
}

impl ControlEnvelope {
    /// Creates an envelope carrying the given `request_id` and `payload`.
    #[must_use]
    pub fn with_payload(request_id: u32, payload: control_envelope::Payload) -> Self {
        Self {
            request_id,
            payload: Some(payload),
        }
    }

    #[must_use]
    pub fn hello(request_id: u32, msg: Hello) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::Hello(msg))
    }

    #[must_use]
    pub fn capabilities(request_id: u32, msg: CapabilityManifest) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::Capabilities(msg))
    }

    #[must_use]
    pub fn pair_usb_tofu(request_id: u32, msg: PairUsbTofu) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::PairUsbTofu(msg))
    }

    #[must_use]
    pub fn network_endpoints(request_id: u32, msg: NetworkEndpointsUpdate) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::NetworkEndpoints(msg))
    }

    #[must_use]
    pub fn ping(request_id: u32, msg: HeartbeatPing) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::Ping(msg))
    }

    #[must_use]
    pub fn pong(request_id: u32, msg: HeartbeatPong) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::Pong(msg))
    }

    #[must_use]
    pub fn stream_control(request_id: u32, msg: StreamControl) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::StreamControl(msg))
    }

    #[must_use]
    pub fn request_idr(request_id: u32, display_id: u32) -> Self {
        Self::with_payload(
            request_id,
            control_envelope::Payload::RequestIdr(RequestIdr { display_id }),
        )
    }

    #[must_use]
    pub fn privacy_state(request_id: u32, msg: PrivacyState) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::PrivacyState(msg))
    }

    #[must_use]
    pub fn utf8_text_commit(request_id: u32, msg: Utf8TextCommit) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::Utf8TextCommit(msg))
    }

    #[must_use]
    pub fn clipboard_sync(request_id: u32, msg: ClipboardSync) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::ClipboardSync(msg))
    }

    #[must_use]
    pub fn ui_tree_chunk(request_id: u32, msg: UiTreeChunk) -> Self {
        Self::with_payload(request_id, control_envelope::Payload::UiTreeChunk(msg))
    }

    #[must_use]
    pub fn shutdown_agent(request_id: u32, for_upgrade: bool, reason: impl Into<String>) -> Self {
        Self::with_payload(
            request_id,
            control_envelope::Payload::ShutdownAgent(ShutdownAgent {
                for_upgrade,
                reason: reason.into(),
            }),
        )
    }

    #[must_use]
    pub fn error_report(
        request_id: u32,
        code: impl Into<String>,
        message: impl Into<String>,
        fatal: bool,
    ) -> Self {
        Self::with_payload(
            request_id,
            control_envelope::Payload::ErrorReport(ErrorReport {
                code: code.into(),
                message: message.into(),
                fatal,
            }),
        )
    }

    /// Encodes this envelope into Protobuf bytes while enforcing `<= 16 KiB`.
    pub fn encode_bounded(&self) -> Result<Vec<u8>, ControlError> {
        let len = self.encoded_len();
        if len > MAX_CONTROL_PAYLOAD {
            return Err(ControlError::PayloadTooLarge { actual: len });
        }
        let mut buf = Vec::with_capacity(len);
        self.encode(&mut buf)?;
        Ok(buf)
    }

    /// Decodes Protobuf bytes into a `ControlEnvelope`, enforcing `<= 16 KiB` before decoding.
    pub fn decode_bounded(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() > MAX_CONTROL_PAYLOAD {
            return Err(ControlError::PayloadTooLarge {
                actual: bytes.len(),
            });
        }
        Ok(Self::decode(bytes)?)
    }

    /// Encodes this envelope directly into a `CH_CONTROL` `MuxFrame`.
    pub fn to_mux_frame(&self, pts_us: u64) -> Result<MuxFrame, ControlError> {
        let payload = self.encode_bounded()?;
        let frame = MuxFrame::new(ChannelId::Control, FrameFlags::NONE, pts_us, payload)?;
        Ok(frame)
    }

    /// Decodes a `CH_CONTROL` `MuxFrame` into a `ControlEnvelope`.
    pub fn from_mux_frame(frame: &MuxFrame) -> Result<Self, ControlError> {
        if frame.header.channel != ChannelId::Control {
            return Err(ControlError::UnexpectedChannel {
                actual: frame.header.channel,
            });
        }
        Self::decode_bounded(&frame.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_envelope_roundtrip_and_partial_stream_control() {
        let env = ControlEnvelope::stream_control(
            7,
            StreamControl {
                enable_video_primary: Some(true),
                enable_video_secondary: None,
                enable_audio: Some(true),
                target_fps_primary: Some(60),
                max_bitrate_kbps_primary: Some(8000),
                target_fps_secondary: None,
                max_bitrate_kbps_secondary: None,
                preferred_video_codec: Some(VideoCodec::H264Annexb as i32),
                preferred_audio_codec: Some(AudioCodec::PcmS16le48k as i32),
                allow_human_lockscreen_preview: Some(true),
            },
        );
        let frame = env.to_mux_frame(999_000).unwrap();
        assert_eq!(frame.header.channel, ChannelId::Control);
        let decoded = ControlEnvelope::from_mux_frame(&frame).unwrap();
        assert_eq!(decoded, env);
    }

    #[test]
    fn rejects_oversized_control_payload() {
        let env = ControlEnvelope::ui_tree_chunk(
            9,
            UiTreeChunk {
                chunk_index: 0,
                total_chunks: 1,
                is_request: false,
                json_chunk: vec![b'x'; MAX_CONTROL_PAYLOAD + 128],
            },
        );
        assert!(matches!(
            env.encode_bounded(),
            Err(ControlError::PayloadTooLarge { .. })
        ));
    }
}
