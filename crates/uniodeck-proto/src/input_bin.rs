//! Fixed 24-byte little-endian `CH_INPUT` binary event codec (`mux-frame-v1` Section 4).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::frame::{ChannelId, FrameError, FrameFlags, MuxFrame};

/// Exact wire size of a `CH_INPUT` event record in bytes.
pub const INPUT_EVENT_LEN: usize = 24;
/// Highest valid multi-touch pointer/slot index (`0..=9`).
pub const MAX_POINTER_SLOT: u16 = 9;

/// Modifier bitmask: Shift key.
pub const MODIFIER_SHIFT: u32 = 1 << 0;
/// Modifier bitmask: Control key.
pub const MODIFIER_CTRL: u32 = 1 << 1;
/// Modifier bitmask: Alt key.
pub const MODIFIER_ALT: u32 = 1 << 2;
/// Modifier bitmask: Meta / Super key.
pub const MODIFIER_META: u32 = 1 << 3;
/// Mask of all defined modifier bits (`bit0..=bit3`).
pub const VALID_MODIFIERS_MASK: u32 = MODIFIER_SHIFT | MODIFIER_CTRL | MODIFIER_ALT | MODIFIER_META;

/// Errors returned while validating, encoding, or decoding `CH_INPUT` binary records.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InputBinError {
    #[error("invalid CH_INPUT record length: expected {INPUT_EVENT_LEN} bytes, got {actual}")]
    InvalidLength { actual: usize },

    #[error("unknown CH_INPUT event_kind: {0}")]
    UnknownEventKind(u8),

    #[error("unknown CH_INPUT display_id: {0}")]
    UnknownDisplayId(u8),

    #[error("pointer_or_slot {0} exceeds maximum {MAX_POINTER_SLOT}")]
    InvalidPointerSlot(u16),

    #[error("reserved modifier bits set: 0x{0:08x}")]
    ReservedModifiers(u32),
}

/// Logical display target (`0 = PRIMARY_DISPLAY`, `1 = SECONDARY_DISPLAY`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DisplayId {
    #[default]
    Primary = 0,
    Secondary = 1,
}

impl DisplayId {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for DisplayId {
    type Error = InputBinError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(DisplayId::Primary),
            1 => Ok(DisplayId::Secondary),
            other => Err(InputBinError::UnknownDisplayId(other)),
        }
    }
}

/// Binary input event kind (`1..=7`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputEventKind {
    TouchDown = 1,
    TouchMove = 2,
    TouchUp = 3,
    KeyDown = 4,
    KeyUp = 5,
    Scroll = 6,
    AbortAllTouch = 7,
}

impl InputEventKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for InputEventKind {
    type Error = InputBinError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(InputEventKind::TouchDown),
            2 => Ok(InputEventKind::TouchMove),
            3 => Ok(InputEventKind::TouchUp),
            4 => Ok(InputEventKind::KeyDown),
            5 => Ok(InputEventKind::KeyUp),
            6 => Ok(InputEventKind::Scroll),
            7 => Ok(InputEventKind::AbortAllTouch),
            other => Err(InputBinError::UnknownEventKind(other)),
        }
    }
}

/// Fixed 24-byte little-endian `CH_INPUT` event record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputEvent {
    pub event_kind: InputEventKind,
    pub display_id: DisplayId,
    pub pointer_or_slot: u16,
    pub x_or_keycode: i32,
    pub y_or_scancode: i32,
    pub pressure_or_delta_x: i32,
    pub delta_y: i32,
    pub modifiers: u32,
}

impl InputEvent {
    /// Creates a `TOUCH_DOWN` event.
    #[must_use]
    pub const fn touch_down(
        display_id: DisplayId,
        slot: u16,
        x: i32,
        y: i32,
        pressure: i32,
    ) -> Self {
        Self {
            event_kind: InputEventKind::TouchDown,
            display_id,
            pointer_or_slot: slot,
            x_or_keycode: x,
            y_or_scancode: y,
            pressure_or_delta_x: pressure,
            delta_y: 0,
            modifiers: 0,
        }
    }

    /// Creates a `TOUCH_MOVE` event.
    #[must_use]
    pub const fn touch_move(
        display_id: DisplayId,
        slot: u16,
        x: i32,
        y: i32,
        pressure: i32,
    ) -> Self {
        Self {
            event_kind: InputEventKind::TouchMove,
            display_id,
            pointer_or_slot: slot,
            x_or_keycode: x,
            y_or_scancode: y,
            pressure_or_delta_x: pressure,
            delta_y: 0,
            modifiers: 0,
        }
    }

    /// Creates a `TOUCH_UP` event.
    #[must_use]
    pub const fn touch_up(display_id: DisplayId, slot: u16, x: i32, y: i32) -> Self {
        Self {
            event_kind: InputEventKind::TouchUp,
            display_id,
            pointer_or_slot: slot,
            x_or_keycode: x,
            y_or_scancode: y,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers: 0,
        }
    }

    /// Creates a `KEY_DOWN` event.
    #[must_use]
    pub const fn key_down(
        display_id: DisplayId,
        keycode: i32,
        scancode: i32,
        modifiers: u32,
    ) -> Self {
        Self {
            event_kind: InputEventKind::KeyDown,
            display_id,
            pointer_or_slot: 0,
            x_or_keycode: keycode,
            y_or_scancode: scancode,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers,
        }
    }

    /// Creates a `KEY_UP` event.
    #[must_use]
    pub const fn key_up(
        display_id: DisplayId,
        keycode: i32,
        scancode: i32,
        modifiers: u32,
    ) -> Self {
        Self {
            event_kind: InputEventKind::KeyUp,
            display_id,
            pointer_or_slot: 0,
            x_or_keycode: keycode,
            y_or_scancode: scancode,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers,
        }
    }

    /// Creates a `SCROLL` event.
    #[must_use]
    pub const fn scroll(
        display_id: DisplayId,
        x: i32,
        y: i32,
        delta_x: i32,
        delta_y: i32,
        modifiers: u32,
    ) -> Self {
        Self {
            event_kind: InputEventKind::Scroll,
            display_id,
            pointer_or_slot: 0,
            x_or_keycode: x,
            y_or_scancode: y,
            pressure_or_delta_x: delta_x,
            delta_y,
            modifiers,
        }
    }

    /// Creates an `ABORT_ALL_TOUCH` event.
    #[must_use]
    pub const fn abort_all_touch(display_id: DisplayId) -> Self {
        Self {
            event_kind: InputEventKind::AbortAllTouch,
            display_id,
            pointer_or_slot: 0,
            x_or_keycode: 0,
            y_or_scancode: 0,
            pressure_or_delta_x: 0,
            delta_y: 0,
            modifiers: 0,
        }
    }

    /// Validates range and bitmask constraints.
    pub fn validate(&self) -> Result<(), InputBinError> {
        if self.pointer_or_slot > MAX_POINTER_SLOT {
            return Err(InputBinError::InvalidPointerSlot(self.pointer_or_slot));
        }
        if (self.modifiers & !VALID_MODIFIERS_MASK) != 0 {
            return Err(InputBinError::ReservedModifiers(self.modifiers));
        }
        Ok(())
    }

    /// Encodes this event into its exact 24-byte little-endian representation.
    pub fn encode(&self) -> Result<[u8; INPUT_EVENT_LEN], InputBinError> {
        self.validate()?;
        let mut out = [0u8; INPUT_EVENT_LEN];
        out[0] = self.event_kind.as_u8();
        out[1] = self.display_id.as_u8();
        out[2..4].copy_from_slice(&self.pointer_or_slot.to_le_bytes());
        out[4..8].copy_from_slice(&self.x_or_keycode.to_le_bytes());
        out[8..12].copy_from_slice(&self.y_or_scancode.to_le_bytes());
        out[12..16].copy_from_slice(&self.pressure_or_delta_x.to_le_bytes());
        out[16..20].copy_from_slice(&self.delta_y.to_le_bytes());
        out[20..24].copy_from_slice(&self.modifiers.to_le_bytes());
        Ok(out)
    }

    /// Decodes a 24-byte little-endian `CH_INPUT` payload.
    pub fn decode(buf: &[u8]) -> Result<Self, InputBinError> {
        if buf.len() != INPUT_EVENT_LEN {
            return Err(InputBinError::InvalidLength { actual: buf.len() });
        }
        let event_kind = InputEventKind::try_from(buf[0])?;
        let display_id = DisplayId::try_from(buf[1])?;
        let pointer_or_slot = u16::from_le_bytes([buf[2], buf[3]]);
        let x_or_keycode = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let y_or_scancode = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let pressure_or_delta_x = i32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let delta_y = i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let modifiers = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

        let ev = Self {
            event_kind,
            display_id,
            pointer_or_slot,
            x_or_keycode,
            y_or_scancode,
            pressure_or_delta_x,
            delta_y,
            modifiers,
        };
        ev.validate()?;
        Ok(ev)
    }

    /// Wraps this event in a `CH_INPUT` `MuxFrame`.
    pub fn to_mux_frame(&self, pts_us: u64) -> Result<MuxFrame, InputFrameWrapError> {
        let payload = self.encode()?;
        let frame = MuxFrame::new(ChannelId::Input, FrameFlags::NONE, pts_us, payload.to_vec())?;
        Ok(frame)
    }
}

/// Combined error when wrapping an `InputEvent` into a `MuxFrame`.
#[derive(Debug, Error)]
pub enum InputFrameWrapError {
    #[error(transparent)]
    Input(#[from] InputBinError),
    #[error(transparent)]
    Frame(#[from] FrameError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_event_roundtrip_exact_24b() {
        let ev = InputEvent::scroll(
            DisplayId::Secondary,
            720,
            1600,
            -12,
            24,
            MODIFIER_CTRL | MODIFIER_SHIFT,
        );
        let raw = ev.encode().unwrap();
        assert_eq!(raw.len(), 24);
        assert_eq!(raw[0], InputEventKind::Scroll as u8);
        assert_eq!(raw[1], DisplayId::Secondary as u8);
        assert_eq!(InputEvent::decode(&raw).unwrap(), ev);
    }

    #[test]
    fn rejects_invalid_slot_and_modifiers() {
        let mut ev = InputEvent::touch_down(DisplayId::Primary, 10, 100, 200, 50);
        assert_eq!(ev.encode(), Err(InputBinError::InvalidPointerSlot(10)));
        ev.pointer_or_slot = 0;
        ev.modifiers = 0x10;
        assert_eq!(ev.encode(), Err(InputBinError::ReservedModifiers(0x10)));
    }
}
