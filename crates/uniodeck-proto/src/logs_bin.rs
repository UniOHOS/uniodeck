//! `CH_LOGS` structured binary log payload codec (`12-byte LE subheader + UTF-8`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::frame::{ChannelId, FrameError, FrameFlags, MuxFrame};

/// Fixed size of the `CH_LOGS` subheader preceding UTF-8 log text.
pub const LOG_SUBHEADER_LEN: usize = 12;
/// Maximum UTF-8 log line byte length (`65524` bytes, total payload `<= 65536` bytes).
pub const MAX_LOG_LINE_LEN: usize = 65_524;
/// Maximum total payload length for a `CH_LOGS` frame (`12 + 65524 = 65536`).
pub const MAX_LOG_PAYLOAD_LEN: usize = LOG_SUBHEADER_LEN + MAX_LOG_LINE_LEN;

/// Errors returned while encoding or decoding `CH_LOGS` payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LogsBinError {
    #[error(
        "truncated CH_LOGS subheader: expected at least {LOG_SUBHEADER_LEN} bytes, got {actual}"
    )]
    TruncatedSubheader { actual: usize },

    #[error("unknown CH_LOGS source_id: {0}")]
    UnknownSource(u8),

    #[error("unknown CH_LOGS level: {0}")]
    UnknownLevel(u8),

    #[error("non-zero reserved field in CH_LOGS subheader: 0x{0:04x}")]
    NonZeroReserved(u16),

    #[error("CH_LOGS utf8_line length {actual} exceeds maximum {MAX_LOG_LINE_LEN} bytes")]
    LineTooLong { actual: usize },

    #[error("CH_LOGS utf8_line must not contain trailing NUL byte")]
    TrailingNul,

    #[error("CH_LOGS payload is not valid UTF-8: {0}")]
    InvalidUtf8(String),
}

/// Log stream source identifier (`1..=8`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogSource {
    Hilog = 1,
    Kmsg = 2,
    Avc = 3,
    Pstore = 4,
    Uefilog = 5,
    Recovery = 6,
    Agent = 7,
    AdapterDiag = 8,
}

impl LogSource {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            LogSource::Hilog => "hilog",
            LogSource::Kmsg => "kmsg",
            LogSource::Avc => "avc",
            LogSource::Pstore => "pstore",
            LogSource::Uefilog => "uefilog",
            LogSource::Recovery => "recovery",
            LogSource::Agent => "agent",
            LogSource::AdapterDiag => "adapter_diag",
        }
    }
}

impl TryFrom<u8> for LogSource {
    type Error = LogsBinError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(LogSource::Hilog),
            2 => Ok(LogSource::Kmsg),
            3 => Ok(LogSource::Avc),
            4 => Ok(LogSource::Pstore),
            5 => Ok(LogSource::Uefilog),
            6 => Ok(LogSource::Recovery),
            7 => Ok(LogSource::Agent),
            8 => Ok(LogSource::AdapterDiag),
            other => Err(LogsBinError::UnknownSource(other)),
        }
    }
}

/// Log severity level (`1..=5`, strictly ordered from `Debug` to `Fatal`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LogLevel {
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
}

impl LogLevel {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Fatal => "FATAL",
        }
    }
}

impl TryFrom<u8> for LogLevel {
    type Error = LogsBinError;

    fn try_from(value: u8) -> Result<Self, LogsBinError> {
        match value {
            1 => Ok(LogLevel::Debug),
            2 => Ok(LogLevel::Info),
            3 => Ok(LogLevel::Warn),
            4 => Ok(LogLevel::Error),
            5 => Ok(LogLevel::Fatal),
            other => Err(LogsBinError::UnknownLevel(other)),
        }
    }
}

/// Structured single log line carried in a `CH_LOGS` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub source: LogSource,
    pub level: LogLevel,
    pub wall_ts_ms: u64,
    pub line: String,
}

impl LogEntry {
    /// Constructs a new `LogEntry`.
    #[must_use]
    pub fn new(
        source: LogSource,
        level: LogLevel,
        wall_ts_ms: u64,
        line: impl Into<String>,
    ) -> Self {
        Self {
            source,
            level,
            wall_ts_ms,
            line: line.into(),
        }
    }

    /// Validates line length and absence of trailing NUL byte.
    pub fn validate(&self) -> Result<(), LogsBinError> {
        let bytes = self.line.as_bytes();
        if bytes.len() > MAX_LOG_LINE_LEN {
            return Err(LogsBinError::LineTooLong {
                actual: bytes.len(),
            });
        }
        if bytes.last() == Some(&0) {
            return Err(LogsBinError::TrailingNul);
        }
        Ok(())
    }

    /// Encodes the entry into `12B little-endian subheader || utf8_line`.
    pub fn encode(&self) -> Result<Vec<u8>, LogsBinError> {
        self.validate()?;
        let line_bytes = self.line.as_bytes();
        let mut out = Vec::with_capacity(LOG_SUBHEADER_LEN + line_bytes.len());
        out.push(self.source.as_u8());
        out.push(self.level.as_u8());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.wall_ts_ms.to_le_bytes());
        out.extend_from_slice(line_bytes);
        Ok(out)
    }

    /// Decodes a `CH_LOGS` payload into a `LogEntry`.
    pub fn decode(buf: &[u8]) -> Result<Self, LogsBinError> {
        if buf.len() < LOG_SUBHEADER_LEN {
            return Err(LogsBinError::TruncatedSubheader { actual: buf.len() });
        }
        let source = LogSource::try_from(buf[0])?;
        let level = LogLevel::try_from(buf[1])?;
        let reserved = u16::from_le_bytes([buf[2], buf[3]]);
        if reserved != 0 {
            return Err(LogsBinError::NonZeroReserved(reserved));
        }
        let wall_ts_ms = u64::from_le_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]);
        let text_bytes = &buf[LOG_SUBHEADER_LEN..];
        if text_bytes.len() > MAX_LOG_LINE_LEN {
            return Err(LogsBinError::LineTooLong {
                actual: text_bytes.len(),
            });
        }
        if text_bytes.last() == Some(&0) {
            return Err(LogsBinError::TrailingNul);
        }
        let line = std::str::from_utf8(text_bytes)
            .map_err(|e| LogsBinError::InvalidUtf8(e.to_string()))?
            .to_owned();
        Ok(Self {
            source,
            level,
            wall_ts_ms,
            line,
        })
    }

    /// Wraps this log entry in a `CH_LOGS` `MuxFrame`.
    pub fn to_mux_frame(&self, pts_us: u64) -> Result<MuxFrame, LogsFrameWrapError> {
        let payload = self.encode()?;
        let frame = MuxFrame::new(ChannelId::Logs, FrameFlags::NONE, pts_us, payload)?;
        Ok(frame)
    }
}

/// Combined error when wrapping a `LogEntry` into a `MuxFrame`.
#[derive(Debug, Error)]
pub enum LogsFrameWrapError {
    #[error(transparent)]
    Logs(#[from] LogsBinError),
    #[error(transparent)]
    Frame(#[from] FrameError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_entry_roundtrip_utf8() {
        let entry = LogEntry::new(
            LogSource::Hilog,
            LogLevel::Warn,
            1_765_317_123_456,
            "display composer frame late: 中文状态正常",
        );
        let raw = entry.encode().unwrap();
        assert_eq!(raw[0], 1);
        assert_eq!(raw[1], 3);
        assert_eq!(&raw[2..4], &[0, 0]);
        assert_eq!(LogEntry::decode(&raw).unwrap(), entry);
    }

    #[test]
    fn rejects_trailing_nul_and_nonzero_reserved() {
        let bad = LogEntry::new(LogSource::Agent, LogLevel::Info, 1, "hello\0");
        assert_eq!(bad.encode(), Err(LogsBinError::TrailingNul));

        let mut raw = LogEntry::new(LogSource::Kmsg, LogLevel::Error, 42, "err")
            .encode()
            .unwrap();
        raw[2] = 1;
        assert_eq!(
            LogEntry::decode(&raw),
            Err(LogsBinError::NonZeroReserved(1))
        );
    }
}
