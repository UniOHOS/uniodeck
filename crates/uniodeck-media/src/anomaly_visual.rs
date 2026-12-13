//! Low-false-positive visual anomaly detector correlated with authoritative `CH_TELEMETRY`
//! `(dpms_flags, brightness_primary)`:
//! - Screen off (`!dpms_on || brightness == 0`): ALWAYS classified normal (zero false positives).
//! - Lit-screen full black: mean luma `< 4.0` AND `>= 99%` of pixels `< 8` sustained `>= 2s`.
//! - Frozen frame: identical frame hash sustained `>= 5s` while screen is lit.
//! - Four-color test bars: low intra-band horizontal stripe variance + high inter-band contrast.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::{DisplayId, TelemetrySnapshot};

/// Default sustained duration for lit-screen full-black detection (`2` seconds).
pub const DEFAULT_BLACK_DURATION_US: u64 = 2_000_000;
/// Default sustained duration for frozen-frame detection (`5` seconds).
pub const DEFAULT_FREEZE_DURATION_US: u64 = 5_000_000;
/// Mean luma upper bound for lit-screen black frames (`< 4.0`).
pub const BLACK_MEAN_LUMA_THRESHOLD: f64 = 4.0;
/// Pixel luma threshold (`< 8`) for the 99% dark-pixel check.
pub const BLACK_PIXEL_LUMA_THRESHOLD: u8 = 8;
/// Minimum fraction of pixels below `8` luma (`99%`).
pub const BLACK_DARK_RATIO_THRESHOLD: f64 = 0.99;

/// Errors returned when validating raw pixel frame buffers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VisualDetectorError {
    #[error("invalid frame dimensions {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },

    #[error("pixel buffer length {actual} does not match expected {expected} bytes for {format:?}")]
    InvalidBufferLength {
        format: PixelFormat,
        expected: usize,
        actual: usize,
    },
}

/// Supported uncompressed pixel layouts for visual inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PixelFormat {
    Rgb888,
    Rgba8888,
    /// Single 8-bit luma plane (supports black & freeze checks; color-bar RGB check skipped).
    Luma8,
}

/// Borrowed raw pixel frame passed into [`VisualAnomalyDetector::inspect`].
#[derive(Debug, Clone, Copy)]
pub struct PixelFrame<'a> {
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    pub data: &'a [u8],
}

impl<'a> PixelFrame<'a> {
    pub fn validate(&self) -> Result<(), VisualDetectorError> {
        if self.width == 0 || self.height == 0 {
            return Err(VisualDetectorError::InvalidDimensions {
                width: self.width,
                height: self.height,
            });
        }
        let bpp = match self.format {
            PixelFormat::Rgb888 => 3usize,
            PixelFormat::Rgba8888 => 4usize,
            PixelFormat::Luma8 => 1usize,
        };
        let expected = (self.width as usize)
            .saturating_mul(self.height as usize)
            .saturating_mul(bpp);
        if self.data.len() != expected {
            return Err(VisualDetectorError::InvalidBufferLength {
                format: self.format,
                expected,
                actual: self.data.len(),
            });
        }
        Ok(())
    }
}

/// Authoritative panel power state extracted from `CH_TELEMETRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayPowerState {
    pub dpms_on: bool,
    pub brightness: u16,
}

impl DisplayPowerState {
    /// Extracts panel power state for `display_id` from a `CH_TELEMETRY` [`TelemetrySnapshot`].
    #[must_use]
    pub const fn from_telemetry(snapshot: &TelemetrySnapshot, display_id: DisplayId) -> Self {
        match display_id {
            DisplayId::Primary => Self {
                dpms_on: snapshot.primary_dpms_on(),
                brightness: snapshot.brightness_primary,
            },
            DisplayId::Secondary => {
                let on = snapshot.secondary_dpms_on();
                Self {
                    dpms_on: on,
                    brightness: if on { 1 } else { 0 },
                }
            }
        }
    }

    /// Returns `true` ONLY when DPMS is powered on AND backlight brightness is non-zero.
    #[must_use]
    pub const fn is_lit(&self) -> bool {
        self.dpms_on && self.brightness > 0
    }
}

/// Quantitative detector thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VisualDetectorConfig {
    pub black_mean_luma_max: f64,
    pub black_pixel_luma_lt: u8,
    pub black_dark_ratio_min: f64,
    pub black_sustain_us: u64,
    pub freeze_sustain_us: u64,
    /// Maximum average per-channel RGB variance inside each of the 4 horizontal bands.
    pub four_bar_max_intra_variance: f64,
    /// Minimum Euclidean RGB distance between every adjacent pair of horizontal bands.
    pub four_bar_min_adjacent_distance: f64,
}

impl Default for VisualDetectorConfig {
    fn default() -> Self {
        Self {
            black_mean_luma_max: BLACK_MEAN_LUMA_THRESHOLD,
            black_pixel_luma_lt: BLACK_PIXEL_LUMA_THRESHOLD,
            black_dark_ratio_min: BLACK_DARK_RATIO_THRESHOLD,
            black_sustain_us: DEFAULT_BLACK_DURATION_US,
            freeze_sustain_us: DEFAULT_FREEZE_DURATION_US,
            four_bar_max_intra_variance: 36.0,
            four_bar_min_adjacent_distance: 60.0,
        }
    }
}

/// Specific visual fault detected while the display panel is genuinely lit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VisualAnomaly {
    LitScreenBlack {
        mean_luma: f64,
        pct_below_8: f64,
        sustained_ms: u64,
    },
    FrozenFrame {
        frame_hash: String,
        sustained_ms: u64,
    },
    FourColorBars {
        max_intra_band_variance: f64,
        min_adjacent_band_distance: f64,
        band_means_rgb: [[f64; 3]; 4],
    },
}

/// High-level classification returned for each inspected frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualStatus {
    NormalScreenOff,
    NormalLit,
    AnomalyDetected,
}

/// Per-frame diagnostic measurements attached to every inspection outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualFrameMetrics {
    pub pts_us: u64,
    pub dpms_on: bool,
    pub brightness: u16,
    pub mean_luma: f64,
    pub pct_below_8: f64,
    pub frame_hash: String,
    pub black_sustained_ms: u64,
    pub freeze_sustained_ms: u64,
}

/// Complete inspection result returned by [`VisualAnomalyDetector::inspect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualInspectionReport {
    pub status: VisualStatus,
    pub anomalies: Vec<VisualAnomaly>,
    pub metrics: VisualFrameMetrics,
}

/// Stateful per-display low-false-positive visual anomaly detector.
#[derive(Debug, Clone)]
pub struct VisualAnomalyDetector {
    config: VisualDetectorConfig,
    black_since_pts_us: Option<u64>,
    last_frame_hash: Option<(u64, u64)>,
    freeze_since_pts_us: Option<u64>,
}

impl Default for VisualAnomalyDetector {
    fn default() -> Self {
        Self::new(VisualDetectorConfig::default())
    }
}

impl VisualAnomalyDetector {
    #[must_use]
    pub const fn new(config: VisualDetectorConfig) -> Self {
        Self {
            config,
            black_since_pts_us: None,
            last_frame_hash: None,
            freeze_since_pts_us: None,
        }
    }

    /// Resets stateful sustain timers (e.g. after screen off, resume, or privacy blanking).
    pub fn reset(&mut self) {
        self.black_since_pts_us = None;
        self.last_frame_hash = None;
        self.freeze_since_pts_us = None;
    }

    /// Convenience wrapper deriving panel power state directly from a `CH_TELEMETRY` snapshot.
    pub fn inspect_with_telemetry(
        &mut self,
        pts_us: u64,
        frame: &PixelFrame<'_>,
        telemetry: &TelemetrySnapshot,
        display_id: DisplayId,
    ) -> Result<VisualInspectionReport, VisualDetectorError> {
        let power = DisplayPowerState::from_telemetry(telemetry, display_id);
        self.inspect(pts_us, frame, power)
    }

    /// Inspects one decoded frame correlated with authoritative `(dpms_on, brightness)` state.
    pub fn inspect(
        &mut self,
        pts_us: u64,
        frame: &PixelFrame<'_>,
        power: DisplayPowerState,
    ) -> Result<VisualInspectionReport, VisualDetectorError> {
        frame.validate()?;

        // Hard Rule 0: `!dpms_on || brightness == 0` MUST be classified as NormalScreenOff
        // with zero false positives and immediately reset sustain timers.
        if !power.is_lit() {
            self.reset();
            return Ok(VisualInspectionReport {
                status: VisualStatus::NormalScreenOff,
                anomalies: Vec::new(),
                metrics: VisualFrameMetrics {
                    pts_us,
                    dpms_on: power.dpms_on,
                    brightness: power.brightness,
                    mean_luma: 0.0,
                    pct_below_8: 100.0,
                    frame_hash: String::new(),
                    black_sustained_ms: 0,
                    freeze_sustained_ms: 0,
                },
            });
        }

        let (mean_luma, dark_ratio) = compute_luma_stats(frame);
        let pct_below_8 = dark_ratio * 100.0;
        let hash = dual_fnv1a_128(frame.data);
        let frame_hash = format!("{:016x}{:016x}", hash.0, hash.1);

        let mut anomalies = Vec::new();

        // Rule 1: Lit-screen full black (mean luma < 4 AND >= 99% pixels < 8 sustained >= 2s).
        let is_black_frame = mean_luma < self.config.black_mean_luma_max
            && dark_ratio >= self.config.black_dark_ratio_min;
        let black_sustained_us = if is_black_frame {
            let start = *self.black_since_pts_us.get_or_insert(pts_us);
            pts_us.saturating_sub(start)
        } else {
            self.black_since_pts_us = None;
            0
        };
        if is_black_frame && black_sustained_us >= self.config.black_sustain_us {
            anomalies.push(VisualAnomaly::LitScreenBlack {
                mean_luma,
                pct_below_8,
                sustained_ms: black_sustained_us / 1_000,
            });
        }

        // Rule 2: Frozen frame (zero hash change sustained >= 5s while lit).
        let freeze_sustained_us = if self.last_frame_hash == Some(hash) {
            let start = *self.freeze_since_pts_us.get_or_insert(pts_us);
            pts_us.saturating_sub(start)
        } else {
            self.last_frame_hash = Some(hash);
            self.freeze_since_pts_us = Some(pts_us);
            0
        };
        if freeze_sustained_us >= self.config.freeze_sustain_us {
            anomalies.push(VisualAnomaly::FrozenFrame {
                frame_hash: frame_hash.clone(),
                sustained_ms: freeze_sustained_us / 1_000,
            });
        }

        // Rule 3: Four-color horizontal test bar variance check (RGB/RGBA frames).
        if let Some(bars) = detect_four_color_horizontal_bars(frame, &self.config) {
            anomalies.push(bars);
        }

        let status = if anomalies.is_empty() {
            VisualStatus::NormalLit
        } else {
            VisualStatus::AnomalyDetected
        };

        Ok(VisualInspectionReport {
            status,
            anomalies,
            metrics: VisualFrameMetrics {
                pts_us,
                dpms_on: power.dpms_on,
                brightness: power.brightness,
                mean_luma,
                pct_below_8,
                frame_hash,
                black_sustained_ms: black_sustained_us / 1_000,
                freeze_sustained_ms: freeze_sustained_us / 1_000,
            },
        })
    }
}

fn compute_luma_stats(frame: &PixelFrame<'_>) -> (f64, f64) {
    let pixel_count = (frame.width as usize) * (frame.height as usize);
    let mut sum_luma = 0.0f64;
    let mut below_threshold = 0usize;

    match frame.format {
        PixelFormat::Luma8 => {
            for &y in frame.data {
                sum_luma += f64::from(y);
                if y < BLACK_PIXEL_LUMA_THRESHOLD {
                    below_threshold += 1;
                }
            }
        }
        PixelFormat::Rgb888 => {
            for px in frame.data.as_chunks::<3>().0 {
                let y = rgb_to_luma(px[0], px[1], px[2]);
                sum_luma += y;
                if y < f64::from(BLACK_PIXEL_LUMA_THRESHOLD) {
                    below_threshold += 1;
                }
            }
        }
        PixelFormat::Rgba8888 => {
            for px in frame.data.as_chunks::<4>().0 {
                let y = rgb_to_luma(px[0], px[1], px[2]);
                sum_luma += y;
                if y < f64::from(BLACK_PIXEL_LUMA_THRESHOLD) {
                    below_threshold += 1;
                }
            }
        }
    }

    let denom = (pixel_count.max(1)) as f64;
    (sum_luma / denom, (below_threshold as f64) / denom)
}

fn rgb_to_luma(r: u8, g: u8, b: u8) -> f64 {
    0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)
}

fn dual_fnv1a_128(data: &[u8]) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for (idx, &b) in data.iter().enumerate() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= u64::from(b).wrapping_add(idx as u64);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h1, h2)
}

pub(crate) fn detect_four_color_horizontal_bars(
    frame: &PixelFrame<'_>,
    config: &VisualDetectorConfig,
) -> Option<VisualAnomaly> {
    let bpp = match frame.format {
        PixelFormat::Rgb888 => 3usize,
        PixelFormat::Rgba8888 => 4usize,
        PixelFormat::Luma8 => return None,
    };
    let width = frame.width as usize;
    let height = frame.height as usize;
    if height < 16 || width < 4 {
        return None;
    }

    let band_h = height / 4;
    let margin = usize::from(band_h >= 8);
    let mut band_means = [[0.0f64; 3]; 4];
    let mut max_intra_var = 0.0f64;

    for (band_idx, mean_slot) in band_means.iter_mut().enumerate() {
        let y_start = band_idx * band_h + margin;
        let y_end = if band_idx == 3 {
            height.saturating_sub(margin)
        } else {
            (band_idx + 1) * band_h - margin
        };
        if y_end <= y_start {
            return None;
        }

        let mut sum = [0.0f64; 3];
        let mut sum_sq = [0.0f64; 3];
        let mut count = 0usize;

        for y in y_start..y_end {
            let row_off = y * width * bpp;
            for x in 0..width {
                let off = row_off + x * bpp;
                let r = f64::from(frame.data[off]);
                let g = f64::from(frame.data[off + 1]);
                let b = f64::from(frame.data[off + 2]);
                sum[0] += r;
                sum[1] += g;
                sum[2] += b;
                sum_sq[0] += r * r;
                sum_sq[1] += g * g;
                sum_sq[2] += b * b;
                count += 1;
            }
        }
        if count == 0 {
            return None;
        }
        let n = count as f64;
        let mut avg_ch_var = 0.0f64;
        for ch in 0..3 {
            let mean = sum[ch] / n;
            let var = (sum_sq[ch] / n - mean * mean).max(0.0);
            mean_slot[ch] = mean;
            avg_ch_var += var;
        }
        avg_ch_var /= 3.0;
        if avg_ch_var > max_intra_var {
            max_intra_var = avg_ch_var;
        }
    }

    if max_intra_var > config.four_bar_max_intra_variance {
        return None;
    }

    // Check adjacent band contrasts AND require >= 3 distinct band colors so 2-band split UIs do not false-trigger.
    let mut min_adj_dist = f64::MAX;
    for pair in band_means.windows(2) {
        let dist = rgb_dist(pair[0], pair[1]);
        if dist < min_adj_dist {
            min_adj_dist = dist;
        }
    }
    if min_adj_dist < config.four_bar_min_adjacent_distance {
        return None;
    }

    let mut distinct = 0usize;
    for i in 0..4 {
        let is_dup = (0..i).any(|j| {
            rgb_dist(band_means[i], band_means[j]) < config.four_bar_min_adjacent_distance * 0.5
        });
        if !is_dup {
            distinct += 1;
        }
    }
    if distinct < 3 {
        return None;
    }

    Some(VisualAnomaly::FourColorBars {
        max_intra_band_variance: max_intra_var,
        min_adjacent_band_distance: min_adj_dist,
        band_means_rgb: band_means,
    })
}

fn rgb_dist(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dr = a[0] - b[0];
    let dg = a[1] - b[1];
    let db = a[2] - b[2];
    (dr * dr + dg * dg + db * db).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniodeck_proto::DPMS_PRIMARY_ON;

    fn solid_rgb(w: u32, h: u32, r: u8, g: u8, b: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity((w * h * 3) as usize);
        for _ in 0..(w * h) {
            buf.extend_from_slice(&[r, g, b]);
        }
        buf
    }

    #[test]
    fn screen_off_by_dpms_or_zero_brightness_always_zero_false_positives() {
        let mut det = VisualAnomalyDetector::default();
        let black = solid_rgb(64, 64, 0, 0, 0);
        let frame = PixelFrame {
            width: 64,
            height: 64,
            format: PixelFormat::Rgb888,
            data: &black,
        };

        // Case 1: dpms_flags = 0 (panel off), brightness non-zero -> NormalScreenOff even after 10s!
        let tel_dpms_off = TelemetrySnapshot {
            dpms_flags: 0,
            brightness_primary: 1200,
            ..TelemetrySnapshot::default()
        };
        for sec in 0..=10u64 {
            let rep = det
                .inspect_with_telemetry(sec * 1_000_000, &frame, &tel_dpms_off, DisplayId::Primary)
                .unwrap();
            assert_eq!(rep.status, VisualStatus::NormalScreenOff);
            assert!(rep.anomalies.is_empty());
        }

        // Case 2: dpms_flags = ON, brightness = 0 -> NormalScreenOff even after 10s!
        let tel_bri_zero = TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 0,
            ..TelemetrySnapshot::default()
        };
        for sec in 11..=20u64 {
            let rep = det
                .inspect_with_telemetry(sec * 1_000_000, &frame, &tel_bri_zero, DisplayId::Primary)
                .unwrap();
            assert_eq!(rep.status, VisualStatus::NormalScreenOff);
            assert!(rep.anomalies.is_empty());
        }
    }

    #[test]
    fn detects_lit_screen_black_only_after_2s_and_ignores_dark_mode_ui() {
        let mut det = VisualAnomalyDetector::default();
        let lit_tel = TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 800,
            ..TelemetrySnapshot::default()
        };

        // Dark mode UI with 2% bright white text (only 98% < 8) MUST NOT trigger black alert.
        let mut dark_ui = solid_rgb(100, 100, 1, 1, 1);
        for px in 0..200usize {
            dark_ui[px * 3] = 240;
            dark_ui[px * 3 + 1] = 240;
            dark_ui[px * 3 + 2] = 240;
        }
        let ui_frame = PixelFrame {
            width: 100,
            height: 100,
            format: PixelFormat::Rgb888,
            data: &dark_ui,
        };
        let rep_ui = det
            .inspect_with_telemetry(0, &ui_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(rep_ui.status, VisualStatus::NormalLit);
        let rep_ui2 = det
            .inspect_with_telemetry(3_000_000, &ui_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert!(
            !rep_ui2
                .anomalies
                .iter()
                .any(|a| matches!(a, VisualAnomaly::LitScreenBlack { .. }))
        );

        // True lit-screen black: mean < 4 and 100% < 8.
        let black = solid_rgb(64, 64, 2, 2, 2);
        let black_frame = PixelFrame {
            width: 64,
            height: 64,
            format: PixelFormat::Rgb888,
            data: &black,
        };
        det.reset();
        let r0 = det
            .inspect_with_telemetry(10_000_000, &black_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert!(r0.anomalies.is_empty());
        let r_1_9s = det
            .inspect_with_telemetry(11_900_000, &black_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert!(r_1_9s.anomalies.is_empty());
        let r_2_1s = det
            .inspect_with_telemetry(12_100_000, &black_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(r_2_1s.status, VisualStatus::AnomalyDetected);
        assert!(r_2_1s.anomalies.iter().any(|a| matches!(
            a,
            VisualAnomaly::LitScreenBlack {
                sustained_ms: 2100,
                ..
            }
        )));
    }

    #[test]
    fn detects_frozen_frame_at_5s_and_clears_on_single_pixel_change() {
        let mut det = VisualAnomalyDetector::default();
        let lit_tel = TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1500,
            ..TelemetrySnapshot::default()
        };

        let mut img = solid_rgb(32, 32, 80, 120, 200);
        let frame1 = PixelFrame {
            width: 32,
            height: 32,
            format: PixelFormat::Rgb888,
            data: &img,
        };
        assert!(
            det.inspect_with_telemetry(0, &frame1, &lit_tel, DisplayId::Primary)
                .unwrap()
                .anomalies
                .is_empty()
        );
        assert!(
            det.inspect_with_telemetry(4_900_000, &frame1, &lit_tel, DisplayId::Primary)
                .unwrap()
                .anomalies
                .is_empty()
        );

        let rep_frozen = det
            .inspect_with_telemetry(5_100_000, &frame1, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert!(rep_frozen.anomalies.iter().any(|a| matches!(
            a,
            VisualAnomaly::FrozenFrame {
                sustained_ms: 5100,
                ..
            }
        )));

        // Single pixel change clears frozen state immediately.
        img[0] = 81;
        let frame2 = PixelFrame {
            width: 32,
            height: 32,
            format: PixelFormat::Rgb888,
            data: &img,
        };
        let rep_recovered = det
            .inspect_with_telemetry(5_200_000, &frame2, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(rep_recovered.status, VisualStatus::NormalLit);
        assert!(rep_recovered.anomalies.is_empty());
    }

    #[test]
    fn detects_four_color_horizontal_bars_without_false_triggering_on_normal_ui() {
        let mut det = VisualAnomalyDetector::default();
        let lit_tel = TelemetrySnapshot {
            dpms_flags: DPMS_PRIMARY_ON,
            brightness_primary: 1600,
            ..TelemetrySnapshot::default()
        };

        // Construct 64x64 4-color horizontal test bar: Red, Green, Blue, White.
        let mut bars = Vec::with_capacity(64 * 64 * 3);
        let palette = [
            [240u8, 10, 10],
            [10, 235, 10],
            [10, 20, 240],
            [245, 245, 245],
        ];
        for y in 0..64usize {
            let color = palette[y / 16];
            for _ in 0..64usize {
                bars.extend_from_slice(&color);
            }
        }
        let bars_frame = PixelFrame {
            width: 64,
            height: 64,
            format: PixelFormat::Rgb888,
            data: &bars,
        };
        let rep = det
            .inspect_with_telemetry(1_000, &bars_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(rep.status, VisualStatus::AnomalyDetected);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, VisualAnomaly::FourColorBars { .. }))
        );

        // Normal textured UI frame (varying pixels across rows & columns) -> zero false positives.
        let mut normal_ui = Vec::with_capacity(64 * 64 * 3);
        for y in 0..64u8 {
            for x in 0..64u8 {
                normal_ui.push(x.wrapping_mul(4));
                normal_ui.push(y.wrapping_mul(4));
                normal_ui.push(x.wrapping_add(y).wrapping_mul(2));
            }
        }
        let ui_frame = PixelFrame {
            width: 64,
            height: 64,
            format: PixelFormat::Rgb888,
            data: &normal_ui,
        };
        det.reset();
        let rep_ui = det
            .inspect_with_telemetry(2_000, &ui_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(rep_ui.status, VisualStatus::NormalLit);
        assert!(rep_ui.anomalies.is_empty());

        // Two-band split screen (e.g. header + body) MUST NOT false-trigger FourColorBars.
        let mut two_band = Vec::with_capacity(64 * 64 * 3);
        for y in 0..64usize {
            let color = if y < 32 {
                [240u8, 240, 240]
            } else {
                [30u8, 30, 30]
            };
            for _ in 0..64usize {
                two_band.extend_from_slice(&color);
            }
        }
        let split_frame = PixelFrame {
            width: 64,
            height: 64,
            format: PixelFormat::Rgb888,
            data: &two_band,
        };
        det.reset();
        let rep_split = det
            .inspect_with_telemetry(3_000, &split_frame, &lit_tel, DisplayId::Primary)
            .unwrap();
        assert_eq!(rep_split.status, VisualStatus::NormalLit);
        assert!(rep_split.anomalies.is_empty());
    }
}
