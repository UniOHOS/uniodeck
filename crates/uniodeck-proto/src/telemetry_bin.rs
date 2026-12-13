//! Fixed 32-byte little-endian `CH_TELEMETRY` binary snapshot codec (`mux-frame-v1` Section 6).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::frame::{ChannelId, FrameError, FrameFlags, MuxFrame};

/// Exact wire size of a `CH_TELEMETRY` snapshot in bytes.
pub const TELEMETRY_SNAPSHOT_LEN: usize = 32;
/// `dpms_flags` bit 0: primary display DPMS powered on.
pub const DPMS_PRIMARY_ON: u8 = 1 << 0;
/// `dpms_flags` bit 1: secondary display DPMS powered on.
pub const DPMS_SECONDARY_ON: u8 = 1 << 1;
/// Mask of all valid `dpms_flags` bits.
pub const VALID_DPMS_FLAGS_MASK: u8 = DPMS_PRIMARY_ON | DPMS_SECONDARY_ON;
/// Maximum valid primary backlight brightness value (`0..=4095`).
pub const MAX_BRIGHTNESS_PRIMARY: u16 = 4095;
/// Maximum valid battery state-of-charge percentage (`0..=100`).
pub const MAX_SOC_PCT: u8 = 100;

/// Errors returned while validating, encoding, or decoding `CH_TELEMETRY` payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TelemetryBinError {
    #[error(
        "invalid CH_TELEMETRY snapshot length: expected {TELEMETRY_SNAPSHOT_LEN} bytes, got {actual}"
    )]
    InvalidLength { actual: usize },

    #[error("soc_pct {0} exceeds 100")]
    InvalidSocPct(u8),

    #[error("reserved dpms_flags bits set: 0x{0:02x}")]
    ReservedDpmsFlags(u8),

    #[error("brightness_primary {0} exceeds maximum {MAX_BRIGHTNESS_PRIMARY}")]
    InvalidBrightness(u16),

    #[error("non-zero reserved0 field in CH_TELEMETRY snapshot: 0x{0:04x}")]
    NonZeroReserved(u16),
}

/// Fixed 32-byte little-endian telemetry snapshot.
///
/// Serves as the single authoritative source for `dpms_flags` and `brightness_primary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub battery_mv: u32,
    pub current_ua: i32,
    pub temp_decidegc: i16,
    pub soc_pct: u8,
    pub dpms_flags: u8,
    pub brightness_primary: u16,
    pub fps_x10_primary: u16,
    pub fps_x10_secondary: u16,
    pub pd_mv: u32,
    pub pd_ma: u32,
    pub dropped_frames_total: u32,
}

impl TelemetrySnapshot {
    /// Returns `true` if the primary display panel DPMS is on.
    #[must_use]
    pub const fn primary_dpms_on(&self) -> bool {
        (self.dpms_flags & DPMS_PRIMARY_ON) != 0
    }

    /// Returns `true` if the secondary display DPMS is on.
    #[must_use]
    pub const fn secondary_dpms_on(&self) -> bool {
        (self.dpms_flags & DPMS_SECONDARY_ON) != 0
    }

    /// Returns `true` only when primary DPMS is on and backlight brightness is non-zero.
    #[must_use]
    pub const fn is_primary_screen_lit(&self) -> bool {
        self.primary_dpms_on() && self.brightness_primary > 0
    }

    /// Returns battery temperature in degrees Celsius.
    #[must_use]
    pub fn temp_celsius(&self) -> f32 {
        f32::from(self.temp_decidegc) / 10.0
    }

    /// Validates all range and bitmask constraints.
    pub fn validate(&self) -> Result<(), TelemetryBinError> {
        if self.soc_pct > MAX_SOC_PCT {
            return Err(TelemetryBinError::InvalidSocPct(self.soc_pct));
        }
        if (self.dpms_flags & !VALID_DPMS_FLAGS_MASK) != 0 {
            return Err(TelemetryBinError::ReservedDpmsFlags(self.dpms_flags));
        }
        if self.brightness_primary > MAX_BRIGHTNESS_PRIMARY {
            return Err(TelemetryBinError::InvalidBrightness(
                self.brightness_primary,
            ));
        }
        Ok(())
    }

    /// Encodes this snapshot into its exact 32-byte little-endian layout.
    pub fn encode(&self) -> Result<[u8; TELEMETRY_SNAPSHOT_LEN], TelemetryBinError> {
        self.validate()?;
        let mut out = [0u8; TELEMETRY_SNAPSHOT_LEN];
        out[0..4].copy_from_slice(&self.battery_mv.to_le_bytes());
        out[4..8].copy_from_slice(&self.current_ua.to_le_bytes());
        out[8..10].copy_from_slice(&self.temp_decidegc.to_le_bytes());
        out[10] = self.soc_pct;
        out[11] = self.dpms_flags;
        out[12..14].copy_from_slice(&self.brightness_primary.to_le_bytes());
        out[14..16].copy_from_slice(&self.fps_x10_primary.to_le_bytes());
        out[16..18].copy_from_slice(&self.fps_x10_secondary.to_le_bytes());
        out[18..20].copy_from_slice(&0u16.to_le_bytes());
        out[20..24].copy_from_slice(&self.pd_mv.to_le_bytes());
        out[24..28].copy_from_slice(&self.pd_ma.to_le_bytes());
        out[28..32].copy_from_slice(&self.dropped_frames_total.to_le_bytes());
        Ok(out)
    }

    /// Decodes a 32-byte little-endian `CH_TELEMETRY` payload.
    pub fn decode(buf: &[u8]) -> Result<Self, TelemetryBinError> {
        if buf.len() != TELEMETRY_SNAPSHOT_LEN {
            return Err(TelemetryBinError::InvalidLength { actual: buf.len() });
        }
        let battery_mv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let current_ua = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let temp_decidegc = i16::from_le_bytes([buf[8], buf[9]]);
        let soc_pct = buf[10];
        let dpms_flags = buf[11];
        let brightness_primary = u16::from_le_bytes([buf[12], buf[13]]);
        let fps_x10_primary = u16::from_le_bytes([buf[14], buf[15]]);
        let fps_x10_secondary = u16::from_le_bytes([buf[16], buf[17]]);
        let reserved0 = u16::from_le_bytes([buf[18], buf[19]]);
        if reserved0 != 0 {
            return Err(TelemetryBinError::NonZeroReserved(reserved0));
        }
        let pd_mv = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let pd_ma = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let dropped_frames_total = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);

        let snap = Self {
            battery_mv,
            current_ua,
            temp_decidegc,
            soc_pct,
            dpms_flags,
            brightness_primary,
            fps_x10_primary,
            fps_x10_secondary,
            pd_mv,
            pd_ma,
            dropped_frames_total,
        };
        snap.validate()?;
        Ok(snap)
    }

    /// Wraps this snapshot into a `CH_TELEMETRY` `MuxFrame`.
    pub fn to_mux_frame(&self, pts_us: u64) -> Result<MuxFrame, TelemetryFrameWrapError> {
        let payload = self.encode()?;
        let frame = MuxFrame::new(
            ChannelId::Telemetry,
            FrameFlags::NONE,
            pts_us,
            payload.to_vec(),
        )?;
        Ok(frame)
    }
}

/// Combined error when wrapping a `TelemetrySnapshot` into a `MuxFrame`.
#[derive(Debug, Error)]
pub enum TelemetryFrameWrapError {
    #[error(transparent)]
    Telemetry(#[from] TelemetryBinError),
    #[error(transparent)]
    Frame(#[from] FrameError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_roundtrip_32b() {
        let snap = TelemetrySnapshot {
            battery_mv: 4210,
            current_ua: -485_000,
            temp_decidegc: 342,
            soc_pct: 82,
            dpms_flags: DPMS_PRIMARY_ON | DPMS_SECONDARY_ON,
            brightness_primary: 1800,
            fps_x10_primary: 1200,
            fps_x10_secondary: 600,
            pd_mv: 20_000,
            pd_ma: 4500,
            dropped_frames_total: 3,
        };
        let raw = snap.encode().unwrap();
        assert_eq!(raw.len(), 32);
        assert!(snap.is_primary_screen_lit());
        assert_eq!(TelemetrySnapshot::decode(&raw).unwrap(), snap);
    }

    #[test]
    fn rejects_out_of_range_fields_and_reserved() {
        let mut snap = TelemetrySnapshot {
            soc_pct: 101,
            ..TelemetrySnapshot::default()
        };
        assert_eq!(snap.encode(), Err(TelemetryBinError::InvalidSocPct(101)));

        snap.soc_pct = 50;
        snap.dpms_flags = 0x04;
        assert_eq!(
            snap.encode(),
            Err(TelemetryBinError::ReservedDpmsFlags(0x04))
        );

        snap.dpms_flags = DPMS_PRIMARY_ON;
        snap.brightness_primary = 4096;
        assert_eq!(
            snap.encode(),
            Err(TelemetryBinError::InvalidBrightness(4096))
        );
    }
}
