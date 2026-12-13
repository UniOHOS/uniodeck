//! Fixed 16-byte little-endian multiplexing frame codec (`mux-frame-v1`).

use std::cmp::Ordering;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::input_bin::INPUT_EVENT_LEN;
use crate::logs_bin::MAX_LOG_PAYLOAD_LEN;
use crate::telemetry_bin::TELEMETRY_SNAPSHOT_LEN;

/// Fixed magic byte `'U'` (`0x55`) at offset 0 of every mux frame header.
pub const MUX_MAGIC: u8 = 0x55;
/// Wire protocol major version (`0x01`) at offset 1.
pub const MUX_VERSION: u8 = 0x01;
/// Exact fixed size of the mux frame header in bytes.
pub const MUX_HEADER_LEN: usize = 16;
/// Hard upper bound for `CH_CONTROL` payload (16 KiB).
pub const MAX_CONTROL_PAYLOAD: usize = 16 * 1024;
/// Hard upper bound for media channel payload (4 MiB).
pub const MAX_FRAME_PAYLOAD: usize = 4 * 1024 * 1024;

/// Errors returned during mux frame validation, encoding, or decoding.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FrameError {
    #[error("truncated mux header: expected {MUX_HEADER_LEN} bytes, got {actual}")]
    TruncatedHeader { actual: usize },

    #[error("invalid mux magic byte: expected 0x{MUX_MAGIC:02x}, got 0x{0:02x}")]
    InvalidMagic(u8),

    #[error("unsupported mux protocol version: expected 0x{MUX_VERSION:02x}, got 0x{0:02x}")]
    UnsupportedVersion(u8),

    #[error("unknown mux channel id: 0x{0:02x}")]
    UnknownChannel(u8),

    #[error("reserved or unknown mux flag bits set: 0x{0:02x}")]
    ReservedFlags(u8),

    #[error(
        "payload length {payload_len} exceeds channel {channel:?} maximum of {max_allowed} bytes"
    )]
    PayloadTooLarge {
        channel: ChannelId,
        payload_len: usize,
        max_allowed: usize,
    },

    #[error("FLAG_PRIVACY_BLANK requires empty payload, got {payload_len} bytes")]
    PrivacyBlankNonEmptyPayload { payload_len: usize },

    #[error("header payload_len ({declared}) does not match actual payload length ({actual})")]
    PayloadLengthMismatch { declared: usize, actual: usize },

    #[error("truncated mux payload: expected {expected} bytes, got {actual}")]
    TruncatedPayload { expected: usize, actual: usize },

    #[error("trailing bytes after mux frame: {trailing} unexpected bytes")]
    TrailingBytes { trailing: usize },
}

/// Logical multiplexing channels defined by `mux-frame-v1`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChannelId {
    Control = 0x00,
    VideoPrimary = 0x01,
    VideoSecondary = 0x02,
    Audio = 0x03,
    Input = 0x04,
    Logs = 0x05,
    Telemetry = 0x06,
}

impl ChannelId {
    /// All valid channels in numeric wire-ID order (`0x00..=0x06`).
    pub const ALL: [ChannelId; 7] = [
        ChannelId::Control,
        ChannelId::VideoPrimary,
        ChannelId::VideoSecondary,
        ChannelId::Audio,
        ChannelId::Input,
        ChannelId::Logs,
        ChannelId::Telemetry,
    ];

    /// Channels ordered from highest to lowest sender dequeue priority.
    pub const PRIORITY_ORDER: [ChannelId; 7] = [
        ChannelId::Control,
        ChannelId::Input,
        ChannelId::Telemetry,
        ChannelId::Audio,
        ChannelId::VideoPrimary,
        ChannelId::VideoSecondary,
        ChannelId::Logs,
    ];

    /// Wire byte representation of this channel.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Strict sender scheduling priority (higher numeric value = higher priority).
    ///
    /// Order:
    /// `Control > Input > Telemetry > Audio > VideoPrimary > VideoSecondary > Logs`.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            ChannelId::Control => 6,
            ChannelId::Input => 5,
            ChannelId::Telemetry => 4,
            ChannelId::Audio => 3,
            ChannelId::VideoPrimary => 2,
            ChannelId::VideoSecondary => 1,
            ChannelId::Logs => 0,
        }
    }

    /// Compares two channels by strict sender dequeue priority.
    #[must_use]
    pub fn cmp_priority(self, other: Self) -> Ordering {
        self.priority().cmp(&other.priority())
    }

    /// Hard maximum allowed payload size in bytes for this channel.
    #[must_use]
    pub const fn max_payload_len(self) -> usize {
        match self {
            ChannelId::Control => MAX_CONTROL_PAYLOAD,
            ChannelId::VideoPrimary | ChannelId::VideoSecondary | ChannelId::Audio => {
                MAX_FRAME_PAYLOAD
            }
            ChannelId::Input => INPUT_EVENT_LEN,
            ChannelId::Logs => MAX_LOG_PAYLOAD_LEN,
            ChannelId::Telemetry => TELEMETRY_SNAPSHOT_LEN,
        }
    }
}

impl TryFrom<u8> for ChannelId {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(ChannelId::Control),
            0x01 => Ok(ChannelId::VideoPrimary),
            0x02 => Ok(ChannelId::VideoSecondary),
            0x03 => Ok(ChannelId::Audio),
            0x04 => Ok(ChannelId::Input),
            0x05 => Ok(ChannelId::Logs),
            0x06 => Ok(ChannelId::Telemetry),
            other => Err(FrameError::UnknownChannel(other)),
        }
    }
}

/// Bitmask flags at header offset 3 (`0x01 | 0x02 | 0x04`; bits `0x08..=0x80` reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FrameFlags(u8);

impl FrameFlags {
    /// No flags set.
    pub const NONE: Self = Self(0x00);
    /// Video IDR / keyframe access unit (carries inline SPS/PPS for H.264/H.265).
    pub const KEYFRAME: Self = Self(0x01);
    /// Source Privacy Blanker metadata marker (must carry `payload_len == 0`).
    pub const PRIVACY_BLANK: Self = Self(0x02);
    /// Logical end-of-stream marker.
    pub const EOS: Self = Self(0x04);
    /// Bitmask of all defined v1.1 flag bits.
    pub const ALL_VALID_MASK: u8 = 0x01 | 0x02 | 0x04;

    /// Constructs validated flags, rejecting any non-zero reserved bit (`0x08..=0x80`).
    pub fn from_bits(bits: u8) -> Result<Self, FrameError> {
        if (bits & !Self::ALL_VALID_MASK) != 0 {
            return Err(FrameError::ReservedFlags(bits));
        }
        Ok(Self(bits))
    }

    /// Raw wire bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if no flag bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise OR of two valid flag masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for FrameFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for FrameFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for FrameFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Decoded 16-byte fixed little-endian mux header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameHeader {
    pub channel: ChannelId,
    pub flags: FrameFlags,
    pub payload_len: u32,
    pub pts_us: u64,
}

impl FrameHeader {
    /// Constructs and validates a frame header against channel caps and flag invariants.
    pub fn new(
        channel: ChannelId,
        flags: FrameFlags,
        payload_len: u32,
        pts_us: u64,
    ) -> Result<Self, FrameError> {
        let header = Self {
            channel,
            flags,
            payload_len,
            pts_us,
        };
        header.validate()?;
        Ok(header)
    }

    /// Validates all v1.1 header invariants before allocation or serialization.
    pub fn validate(&self) -> Result<(), FrameError> {
        if (self.flags.bits() & !FrameFlags::ALL_VALID_MASK) != 0 {
            return Err(FrameError::ReservedFlags(self.flags.bits()));
        }
        let len = self.payload_len as usize;
        let max_allowed = self.channel.max_payload_len();
        if len > max_allowed {
            return Err(FrameError::PayloadTooLarge {
                channel: self.channel,
                payload_len: len,
                max_allowed,
            });
        }
        if self.flags.contains(FrameFlags::PRIVACY_BLANK) && self.payload_len != 0 {
            return Err(FrameError::PrivacyBlankNonEmptyPayload { payload_len: len });
        }
        Ok(())
    }

    /// Encodes the header into its exact 16-byte little-endian wire layout.
    pub fn encode(&self) -> Result<[u8; MUX_HEADER_LEN], FrameError> {
        self.validate()?;
        let mut out = [0u8; MUX_HEADER_LEN];
        out[0] = MUX_MAGIC;
        out[1] = MUX_VERSION;
        out[2] = self.channel.as_u8();
        out[3] = self.flags.bits();
        out[4..8].copy_from_slice(&self.payload_len.to_le_bytes());
        out[8..16].copy_from_slice(&self.pts_us.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 16-byte little-endian header slice before any payload allocation.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < MUX_HEADER_LEN {
            return Err(FrameError::TruncatedHeader { actual: buf.len() });
        }
        if buf[0] != MUX_MAGIC {
            return Err(FrameError::InvalidMagic(buf[0]));
        }
        if buf[1] != MUX_VERSION {
            return Err(FrameError::UnsupportedVersion(buf[1]));
        }
        let channel = ChannelId::try_from(buf[2])?;
        let flags = FrameFlags::from_bits(buf[3])?;
        let payload_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let pts_us = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Self::new(channel, flags, payload_len, pts_us)
    }
}

/// Complete validated mux frame (16-byte header + bounded payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

impl MuxFrame {
    /// Creates a validated `MuxFrame` from components.
    pub fn new(
        channel: ChannelId,
        flags: FrameFlags,
        pts_us: u64,
        payload: impl Into<Bytes>,
    ) -> Result<Self, FrameError> {
        let payload = payload.into();
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge {
                channel,
                payload_len: payload.len(),
                max_allowed: channel.max_payload_len(),
            })?;
        let header = FrameHeader::new(channel, flags, payload_len, pts_us)?;
        Ok(Self { header, payload })
    }

    /// Creates a zero-byte `FLAG_PRIVACY_BLANK` marker frame on the target channel.
    pub fn privacy_blank(channel: ChannelId, pts_us: u64) -> Result<Self, FrameError> {
        Self::new(channel, FrameFlags::PRIVACY_BLANK, pts_us, Bytes::new())
    }

    /// Creates a zero-byte `FLAG_EOS` marker frame on the target channel.
    pub fn eos(channel: ChannelId, pts_us: u64) -> Result<Self, FrameError> {
        Self::new(channel, FrameFlags::EOS, pts_us, Bytes::new())
    }

    /// Validates header/payload consistency and appends the wire frame to `dst`.
    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<(), FrameError> {
        if self.header.payload_len as usize != self.payload.len() {
            return Err(FrameError::PayloadLengthMismatch {
                declared: self.header.payload_len as usize,
                actual: self.payload.len(),
            });
        }
        let hdr = self.header.encode()?;
        dst.reserve(MUX_HEADER_LEN + self.payload.len());
        dst.put_slice(&hdr);
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Encodes the frame into a standalone byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let mut buf = BytesMut::with_capacity(MUX_HEADER_LEN + self.payload.len());
        self.encode_into(&mut buf)?;
        Ok(buf.to_vec())
    }

    /// Decodes a single exact frame from `buf` (rejecting truncated payloads or trailing bytes).
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        let header = FrameHeader::decode(buf)?;
        let expected_payload = header.payload_len as usize;
        let available_payload = buf.len() - MUX_HEADER_LEN;
        if available_payload < expected_payload {
            return Err(FrameError::TruncatedPayload {
                expected: expected_payload,
                actual: available_payload,
            });
        }
        if available_payload > expected_payload {
            return Err(FrameError::TrailingBytes {
                trailing: available_payload - expected_payload,
            });
        }
        let payload =
            Bytes::copy_from_slice(&buf[MUX_HEADER_LEN..MUX_HEADER_LEN + expected_payload]);
        Ok(Self { header, payload })
    }

    /// Incrementally decodes the next frame from a streaming byte buffer.
    ///
    /// Invalid headers are rejected immediately before waiting for or allocating the payload.
    /// Returns `Ok(None)` if more bytes are needed.
    pub fn decode_from_stream(buf: &mut BytesMut) -> Result<Option<Self>, FrameError> {
        if buf.len() < MUX_HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&buf[..MUX_HEADER_LEN])?;
        let total_len = MUX_HEADER_LEN + header.payload_len as usize;
        if buf.len() < total_len {
            return Ok(None);
        }
        buf.advance(MUX_HEADER_LEN);
        let payload = buf.split_to(header.payload_len as usize).freeze();
        Ok(Some(Self { header, payload }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_priority_is_strictly_ordered() {
        let expected = [
            ChannelId::Control,
            ChannelId::Input,
            ChannelId::Telemetry,
            ChannelId::Audio,
            ChannelId::VideoPrimary,
            ChannelId::VideoSecondary,
            ChannelId::Logs,
        ];
        assert_eq!(ChannelId::PRIORITY_ORDER, expected);
        for pair in expected.windows(2) {
            assert!(
                pair[0].priority() > pair[1].priority(),
                "expected {:?} > {:?}",
                pair[0],
                pair[1]
            );
            assert_eq!(pair[0].cmp_priority(pair[1]), Ordering::Greater);
        }
    }

    #[test]
    fn header_roundtrip_and_little_endian_layout() {
        let hdr = FrameHeader::new(
            ChannelId::VideoPrimary,
            FrameFlags::KEYFRAME,
            0x0001_0203,
            0x0102_0304_0506_0708,
        )
        .unwrap();
        let bytes = hdr.encode().unwrap();
        assert_eq!(bytes[0], 0x55);
        assert_eq!(bytes[1], 0x01);
        assert_eq!(bytes[2], 0x01);
        assert_eq!(bytes[3], 0x01);
        assert_eq!(&bytes[4..8], &[0x03, 0x02, 0x01, 0x00]);
        assert_eq!(
            &bytes[8..16],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(FrameHeader::decode(&bytes).unwrap(), hdr);
    }

    #[test]
    fn rejects_invalid_magic_version_channel_flags_and_bounds() {
        let base = FrameHeader::new(ChannelId::Control, FrameFlags::NONE, 4, 100)
            .unwrap()
            .encode()
            .unwrap();

        let mut bad_magic = base;
        bad_magic[0] = 0x54;
        assert_eq!(
            FrameHeader::decode(&bad_magic),
            Err(FrameError::InvalidMagic(0x54))
        );

        let mut bad_ver = base;
        bad_ver[1] = 0x02;
        assert_eq!(
            FrameHeader::decode(&bad_ver),
            Err(FrameError::UnsupportedVersion(0x02))
        );

        let mut bad_ch = base;
        bad_ch[2] = 0x07;
        assert_eq!(
            FrameHeader::decode(&bad_ch),
            Err(FrameError::UnknownChannel(0x07))
        );

        let mut bad_flag = base;
        bad_flag[3] = 0x08;
        assert_eq!(
            FrameHeader::decode(&bad_flag),
            Err(FrameError::ReservedFlags(0x08))
        );

        let mut control_overflow = base;
        control_overflow[4..8].copy_from_slice(&((MAX_CONTROL_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(matches!(
            FrameHeader::decode(&control_overflow),
            Err(FrameError::PayloadTooLarge {
                channel: ChannelId::Control,
                ..
            })
        ));

        let mut media_overflow = base;
        media_overflow[2] = ChannelId::VideoPrimary.as_u8();
        media_overflow[4..8].copy_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_le_bytes());
        assert!(matches!(
            FrameHeader::decode(&media_overflow),
            Err(FrameError::PayloadTooLarge {
                channel: ChannelId::VideoPrimary,
                ..
            })
        ));

        let mut privacy_non_empty = base;
        privacy_non_empty[2] = ChannelId::VideoPrimary.as_u8();
        privacy_non_empty[3] = FrameFlags::PRIVACY_BLANK.bits();
        assert_eq!(
            FrameHeader::decode(&privacy_non_empty),
            Err(FrameError::PrivacyBlankNonEmptyPayload { payload_len: 4 })
        );
    }

    #[test]
    fn stream_decoder_handles_partial_and_concatenated_frames() {
        let f1 = MuxFrame::new(
            ChannelId::VideoPrimary,
            FrameFlags::KEYFRAME,
            1000,
            vec![0x00, 0x00, 0x00, 0x01, 0x67],
        )
        .unwrap();
        let f2 = MuxFrame::privacy_blank(ChannelId::VideoPrimary, 2000).unwrap();

        let mut wire = f1.encode().unwrap();
        wire.extend_from_slice(&f2.encode().unwrap());

        let mut stream = BytesMut::new();
        let mut decoded = Vec::new();
        for &byte in &wire {
            stream.put_u8(byte);
            while let Some(frame) = MuxFrame::decode_from_stream(&mut stream).unwrap() {
                decoded.push(frame);
            }
        }
        assert!(stream.is_empty());
        assert_eq!(decoded, vec![f1, f2]);
    }
}
