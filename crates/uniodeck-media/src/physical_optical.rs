//! Pure-Rust L3 host optical loopback visual engine (zero C++/CV dependencies):
//! - 4-point normalized corner validation (bounds, strict convexity, non-collinearity, area >= 2%)
//! - Hartley-normalized 4-point DLT homography solver (8x8 column-pivoted Gaussian elimination)
//!   and inverse bilinear perspective rectification
//! - 3x3 box-filtered canonical grid resampling (anti-moiré & anti-readout-noise)
//! - Exposure/white-balance-robust metrics: gain/variance-normalized windowed SSIM (8x8),
//!   Sobel gradient cosine similarity (Edge-NCC), and 64-bit dHash Hamming distance
//! - Noise-tolerant temporal freeze detection and 4-quadrant virtual-vs-physical verdict engine

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anomaly_visual::{
    DisplayPowerState, PixelFormat, PixelFrame, VisualDetectorConfig, VisualDetectorError,
    detect_four_color_horizontal_bars,
};

/// Minimum projected screen quadrilateral area ratio relative to full camera frame (`2%`).
pub const DEFAULT_MIN_QUAD_AREA_RATIO: f64 = 0.02;
/// Maximum allowed target rectification width/height.
pub const MAX_RECTIFY_DIMENSION: u32 = 16_384;
/// Canonical long edge used during exposure-robust structural comparison.
pub const DEFAULT_COMPARE_LONG_EDGE: u32 = 256;
/// Minimum sustained freeze duration in milliseconds (`5s`).
pub const DEFAULT_OPTICAL_FREEZE_SUSTAIN_MS: u64 = 5_000;

/// Normalized 2D coordinate in `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NormalizedPoint {
    pub x: f64,
    pub y: f64,
}

impl NormalizedPoint {
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
}

/// Ordered 4 corners (`TL, TR, BR, BL`) describing the physical display inside a camera frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OpticalCornerQuad {
    pub tl: NormalizedPoint,
    pub tr: NormalizedPoint,
    pub br: NormalizedPoint,
    pub bl: NormalizedPoint,
}

impl OpticalCornerQuad {
    #[must_use]
    pub const fn full_frame() -> Self {
        Self {
            tl: NormalizedPoint::new(0.0, 0.0),
            tr: NormalizedPoint::new(1.0, 0.0),
            br: NormalizedPoint::new(1.0, 1.0),
            bl: NormalizedPoint::new(0.0, 1.0),
        }
    }

    #[must_use]
    pub const fn from_array(pts: [NormalizedPoint; 4]) -> Self {
        Self {
            tl: pts[0],
            tr: pts[1],
            br: pts[2],
            bl: pts[3],
        }
    }

    #[must_use]
    pub const fn as_array(&self) -> [NormalizedPoint; 4] {
        [self.tl, self.tr, self.br, self.bl]
    }

    /// Validates that all 4 corners lie in `[0.0, 1.0]`, form a strictly convex non-self-intersecting
    /// quadrilateral without collinear triples, and occupy at least `min_area_ratio` of the frame.
    ///
    /// Returns the normalized quadrilateral area ratio `(0.0, 1.0]` on success.
    pub fn validate(&self, min_area_ratio: f64) -> Result<f64, OpticalError> {
        let pts = self.as_array();
        for (idx, p) in pts.iter().enumerate() {
            if !p.x.is_finite()
                || !p.y.is_finite()
                || p.x < 0.0
                || p.x > 1.0
                || p.y < 0.0
                || p.y > 1.0
            {
                return Err(OpticalError::OutOfBoundsCorner {
                    index: idx,
                    x: p.x,
                    y: p.y,
                });
            }
        }

        // Reject duplicate vertices or zero-length edges/diagonals.
        for i in 0..4 {
            let a = pts[i];
            let b = pts[(i + 1) % 4];
            let dx = b.x - a.x;
            let dy = b.y - a.y;
            if dx * dx + dy * dy <= 1e-8 {
                return Err(OpticalError::DegenerateOrCollinear);
            }
        }
        for i in 0..2 {
            let a = pts[i];
            let c = pts[i + 2];
            let dx = c.x - a.x;
            let dy = c.y - a.y;
            if dx * dx + dy * dy <= 1e-8 {
                return Err(OpticalError::DegenerateOrCollinear);
            }
        }

        // Strict convexity and non-self-intersection: all 4 consecutive edge cross products
        // must be strictly non-zero and share identical sign.
        let mut first_sign: i8 = 0;
        for i in 0..4 {
            let a = pts[i];
            let b = pts[(i + 1) % 4];
            let c = pts[(i + 2) % 4];
            let cross = (b.x - a.x) * (c.y - b.y) - (b.y - a.y) * (c.x - b.x);
            if cross.abs() <= 1e-7 {
                return Err(OpticalError::DegenerateOrCollinear);
            }
            let sign = if cross > 0.0 { 1 } else { -1 };
            if first_sign == 0 {
                first_sign = sign;
            } else if first_sign != sign {
                return Err(OpticalError::NonConvexOrSelfIntersecting);
            }
        }

        // Shoelace area over [0, 1]^2 normalized coordinates.
        let mut twice_area = 0.0f64;
        for i in 0..4 {
            let a = pts[i];
            let b = pts[(i + 1) % 4];
            twice_area += a.x * b.y - b.x * a.y;
        }
        let area_ratio = 0.5 * twice_area.abs();
        if !area_ratio.is_finite() || area_ratio < min_area_ratio {
            return Err(OpticalError::AreaTooSmall {
                area_ratio,
                min_ratio: min_area_ratio,
            });
        }
        Ok(area_ratio)
    }
}

/// Owned `Rgb888` pixel buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRgbFrame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

impl OwnedRgbFrame {
    /// Creates an `OwnedRgbFrame` after validating dimensions and `width * height * 3` byte count.
    pub fn new(width: u32, height: u32, data: Vec<u8>) -> Result<Self, OpticalError> {
        let frame = Self {
            width,
            height,
            data,
        };
        frame.as_pixel_frame().validate()?;
        Ok(frame)
    }

    #[must_use]
    pub fn as_pixel_frame(&self) -> PixelFrame<'_> {
        PixelFrame {
            width: self.width,
            height: self.height,
            format: PixelFormat::Rgb888,
            data: &self.data,
        }
    }
}

/// Planar 3x3 homography matrix `[w*x', w*y', w]^T = M * [x, y, 1]^T`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Homography3x3 {
    pub m: [[f64; 3]; 3],
}

impl Homography3x3 {
    /// Projects `(x, y)` through the homography matrix, rejecting zero or non-positive denominator.
    pub fn project(&self, x: f64, y: f64) -> Result<(f64, f64), OpticalError> {
        let w = self.m[2][0] * x + self.m[2][1] * y + self.m[2][2];
        if !w.is_finite() || w.abs() <= 1e-9 {
            return Err(OpticalError::SingularHomography);
        }
        let px = (self.m[0][0] * x + self.m[0][1] * y + self.m[0][2]) / w;
        let py = (self.m[1][0] * x + self.m[1][1] * y + self.m[1][2]) / w;
        if !px.is_finite() || !py.is_finite() {
            return Err(OpticalError::SingularHomography);
        }
        Ok((px, py))
    }
}

/// Errors produced during optical calibration validation, rectification, or comparison.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum OpticalError {
    #[error(transparent)]
    VisualFrame(#[from] VisualDetectorError),

    #[error("invalid target rectification dimensions {width}x{height}")]
    InvalidTargetDimensions { width: u32, height: u32 },

    #[error("calibration corner {index} ({x}, {y}) is out of [0.0, 1.0] bounds or non-finite")]
    OutOfBoundsCorner { index: usize, x: f64, y: f64 },

    #[error("calibration corners are degenerate or contain collinear triples")]
    DegenerateOrCollinear,

    #[error("calibration corners must form a strictly convex, non-self-intersecting quadrilateral")]
    NonConvexOrSelfIntersecting,

    #[error("calibrated quadrilateral area ratio {area_ratio:.4} is below minimum {min_ratio:.4}")]
    AreaTooSmall { area_ratio: f64, min_ratio: f64 },

    #[error("homography matrix is singular or ill-conditioned")]
    SingularHomography,
}

/// Output of perspective rectification.
#[derive(Debug, Clone, PartialEq)]
pub struct RectifiedFrame {
    pub frame: OwnedRgbFrame,
    pub inv_homography: Homography3x3,
    pub fwd_homography: Homography3x3,
    pub reprojection_error_px: f64,
    pub area_ratio: f64,
}

/// Exposure-robust structural similarity metrics between two frames.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OpticalComparisonMetrics {
    pub norm_ssim: f64,
    pub edge_ncc: f64,
    pub dhash_hamming: u8,
    pub physical_mean_luma: f64,
    pub virtual_mean_luma: Option<f64>,
    pub physical_dark_ratio: f64,
}

/// Final 4-quadrant verdict produced by [`PhysicalOpticalInspector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpticalVerdict {
    NormalScreenOff,
    Uncalibrated,
    Match,
    PhysicalBlackScreen,
    PhysicalFrozenOrTeStall,
    PhysicalArtifactOrMismatch,
}

impl OpticalVerdict {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NormalScreenOff => "normal_screen_off",
            Self::Uncalibrated => "uncalibrated",
            Self::Match => "match",
            Self::PhysicalBlackScreen => "physical_black_screen",
            Self::PhysicalFrozenOrTeStall => "physical_frozen_or_te_stall",
            Self::PhysicalArtifactOrMismatch => "physical_artifact_or_mismatch",
        }
    }

    #[must_use]
    pub const fn is_anomaly(&self) -> bool {
        matches!(
            self,
            Self::PhysicalBlackScreen
                | Self::PhysicalFrozenOrTeStall
                | Self::PhysicalArtifactOrMismatch
        )
    }
}

/// Configurable thresholds for optical rectification and virtual-vs-physical inspection.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OpticalDetectorConfig {
    pub min_quad_area_ratio: f64,
    pub compare_long_edge: u32,
    pub freeze_max_temporal_mad: f64,
    pub freeze_max_temporal_dhash: u8,
    pub freeze_min_temporal_ssim: f64,
    pub freeze_sustain_ms: u64,
    pub physical_black_max_luma: f64,
    pub physical_black_pixel_lt: u8,
    pub physical_black_min_dark_ratio: f64,
    pub virtual_active_min_luma: f64,
    pub match_min_ssim: f64,
    pub match_min_edge_ncc: f64,
    pub match_max_dhash: u8,
}

impl Default for OpticalDetectorConfig {
    fn default() -> Self {
        Self {
            min_quad_area_ratio: DEFAULT_MIN_QUAD_AREA_RATIO,
            compare_long_edge: DEFAULT_COMPARE_LONG_EDGE,
            freeze_max_temporal_mad: 2.0,
            freeze_max_temporal_dhash: 2,
            freeze_min_temporal_ssim: 0.992,
            freeze_sustain_ms: DEFAULT_OPTICAL_FREEZE_SUSTAIN_MS,
            physical_black_max_luma: 14.0,
            physical_black_pixel_lt: 24,
            physical_black_min_dark_ratio: 0.95,
            virtual_active_min_luma: 6.0,
            match_min_ssim: 0.72,
            match_min_edge_ncc: 0.65,
            match_max_dhash: 10,
        }
    }
}

/// Combined inspection metrics returned in daemon HTTP and MCP responses.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OpticalInspectionMetrics {
    pub norm_ssim: f64,
    pub edge_ncc: f64,
    pub dhash_hamming: u8,
    pub physical_mean_luma: f64,
    pub physical_frozen: bool,
    pub temporal_mad: f64,
    pub temporal_dhash_hamming: u8,
    pub temporal_ssim: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reprojection_error_px: Option<f64>,
}

/// Complete optical inspection report emitted by [`PhysicalOpticalInspector::inspect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpticalInspectionReport {
    pub calibrated: bool,
    pub verdict: OpticalVerdict,
    pub physical_anomaly_detected: bool,
    pub reason: String,
    pub metrics: OpticalInspectionMetrics,
}

#[derive(Debug, Clone)]
struct CanonicalLumaPlane {
    width: u32,
    height: u32,
    filtered: Vec<f64>,
    dhash: u64,
    dhash_grid: [f64; 72],
    norm_dhash_grid: [f64; 72],
    mean_luma: f64,
    std_luma: f64,
}

/// Stateful per-device optical loopback inspector tracking physical freeze duration and virtual
/// display content changes across snapshots.
#[derive(Debug, Clone)]
pub struct PhysicalOpticalInspector {
    config: OpticalDetectorConfig,
    prev_physical: Option<CanonicalLumaPlane>,
    freeze_since_ms: Option<u64>,
    freeze_sustained_ms: u64,
    prev_virtual_dhash: Option<u64>,
    prev_virtual_plane: Option<CanonicalLumaPlane>,
    virtual_changed_during_freeze: bool,
}

impl Default for PhysicalOpticalInspector {
    fn default() -> Self {
        Self::new(OpticalDetectorConfig::default())
    }
}

impl PhysicalOpticalInspector {
    #[must_use]
    pub const fn new(config: OpticalDetectorConfig) -> Self {
        Self {
            config,
            prev_physical: None,
            freeze_since_ms: None,
            freeze_sustained_ms: 0,
            prev_virtual_dhash: None,
            prev_virtual_plane: None,
            virtual_changed_during_freeze: false,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &OpticalDetectorConfig {
        &self.config
    }

    /// Resets temporal freeze and virtual change history (e.g. on recalibration or screen-off).
    pub fn reset(&mut self) {
        self.prev_physical = None;
        self.freeze_since_ms = None;
        self.freeze_sustained_ms = 0;
        self.prev_virtual_dhash = None;
        self.prev_virtual_plane = None;
        self.virtual_changed_during_freeze = false;
    }

    /// Inspects a raw camera frame, optionally rectifying via `quad` and comparing against
    /// `virtual_frame`, correlated with authoritative `CH_TELEMETRY` power state.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect(
        &mut self,
        timestamp_ms: u64,
        raw_camera: &PixelFrame<'_>,
        quad: Option<&OpticalCornerQuad>,
        virtual_frame: Option<&PixelFrame<'_>>,
        power: DisplayPowerState,
        target_dims: Option<(u32, u32)>,
        virtual_changed_hint: Option<bool>,
    ) -> Result<(OpticalInspectionReport, Option<RectifiedFrame>), OpticalError> {
        raw_camera.validate()?;
        if let Some(vf) = virtual_frame {
            vf.validate()?;
        }

        // Rule 0: `!dpms_on || brightness == 0` -> NormalScreenOff with zero false positives.
        if !power.is_lit() {
            self.reset();
            let raw_luma = mean_luma(raw_camera);
            return Ok((
                OpticalInspectionReport {
                    calibrated: quad.is_some(),
                    verdict: OpticalVerdict::NormalScreenOff,
                    physical_anomaly_detected: false,
                    reason: "target display is off (dpms_on=false or brightness=0)".to_owned(),
                    metrics: OpticalInspectionMetrics {
                        norm_ssim: 1.0,
                        edge_ncc: 1.0,
                        dhash_hamming: 0,
                        physical_mean_luma: raw_luma,
                        physical_frozen: false,
                        temporal_mad: 0.0,
                        temporal_dhash_hamming: 0,
                        temporal_ssim: 1.0,
                        reprojection_error_px: None,
                    },
                },
                None,
            ));
        }

        // Rule 1: Refusing blind judgment when uncalibrated.
        let Some(cal_quad) = quad else {
            let raw_luma = mean_luma(raw_camera);
            return Ok((
                OpticalInspectionReport {
                    calibrated: false,
                    verdict: OpticalVerdict::Uncalibrated,
                    physical_anomaly_detected: false,
                    reason: "optical 4-corner calibration not configured yet".to_owned(),
                    metrics: OpticalInspectionMetrics {
                        norm_ssim: 0.0,
                        edge_ncc: 0.0,
                        dhash_hamming: 64,
                        physical_mean_luma: raw_luma,
                        physical_frozen: false,
                        temporal_mad: 0.0,
                        temporal_dhash_hamming: 0,
                        temporal_ssim: 1.0,
                        reprojection_error_px: None,
                    },
                },
                None,
            ));
        };

        // Determine rectified target pixel dimensions.
        let (dst_w, dst_h) = match target_dims {
            Some((w, h)) if w >= 2 && h >= 2 => (w, h),
            _ => match virtual_frame {
                Some(vf) => (vf.width.max(2), vf.height.max(2)),
                None => canonical_rectified_dims_from_quad(raw_camera, cal_quad),
            },
        };

        let rectified = rectify_perspective_rgb888(raw_camera, cal_quad, dst_w, dst_h)?;
        let rect_pf = rectified.frame.as_pixel_frame();
        let (physical_mean_luma, physical_dark_ratio) =
            compute_luma_and_dark_ratio(&rect_pf, self.config.physical_black_pixel_lt);

        let (cmp_w, cmp_h) = canonical_compare_dims(
            virtual_frame.map_or(dst_w, |v| v.width),
            virtual_frame.map_or(dst_h, |v| v.height),
            self.config.compare_long_edge,
        );
        let phys_plane = build_canonical_luma_plane(&rect_pf, cmp_w, cmp_h);

        // Track physical temporal freeze using box-filtered canonical luma plane.
        let (temporal_mad, temporal_dhash, temporal_ssim, physical_frozen) = if let Some(prev) =
            self.prev_physical.as_ref()
        {
            if prev.width == phys_plane.width && prev.height == phys_plane.height {
                let mad = compute_mad(&prev.filtered, &phys_plane.filtered);
                let dhash_diff = compare_dhash_grids(&prev.dhash_grid, &phys_plane.dhash_grid, 1.5);
                let t_ssim = compute_windowed_ssim(
                    &prev.filtered,
                    &phys_plane.filtered,
                    phys_plane.width as usize,
                    phys_plane.height as usize,
                );
                let similar = mad < self.config.freeze_max_temporal_mad
                    && dhash_diff <= self.config.freeze_max_temporal_dhash
                    && t_ssim >= self.config.freeze_min_temporal_ssim;
                if similar {
                    let start = *self.freeze_since_ms.get_or_insert(timestamp_ms);
                    self.freeze_sustained_ms = timestamp_ms.saturating_sub(start);
                } else {
                    self.freeze_since_ms = Some(timestamp_ms);
                    self.freeze_sustained_ms = 0;
                    self.virtual_changed_during_freeze = false;
                }
                let frozen = similar && self.freeze_sustained_ms >= self.config.freeze_sustain_ms;
                (mad, dhash_diff, t_ssim, frozen)
            } else {
                self.freeze_since_ms = Some(timestamp_ms);
                self.freeze_sustained_ms = 0;
                self.virtual_changed_during_freeze = false;
                (0.0, 0, 1.0, false)
            }
        } else {
            self.freeze_since_ms = Some(timestamp_ms);
            self.freeze_sustained_ms = 0;
            self.virtual_changed_during_freeze = false;
            (0.0, 0, 1.0, false)
        };
        self.prev_physical = Some(phys_plane.clone());

        // Track virtual frame changes if virtual frame is provided.
        let (virt_plane_opt, virtual_changed) = if let Some(vf) = virtual_frame {
            let vp = build_canonical_luma_plane(vf, cmp_w, cmp_h);
            let mut changed = virtual_changed_hint.unwrap_or(false);
            if let Some(prev_v) = self.prev_virtual_plane.as_ref() {
                if prev_v.width == vp.width && prev_v.height == vp.height {
                    let v_mad = compute_mad(&prev_v.filtered, &vp.filtered);
                    let v_dhash = (prev_v.dhash ^ vp.dhash).count_ones() as u8;
                    let v_ssim = compute_windowed_ssim(
                        &prev_v.filtered,
                        &vp.filtered,
                        vp.width as usize,
                        vp.height as usize,
                    );
                    if v_mad >= 3.0 || v_dhash >= 3 || v_ssim < 0.96 {
                        changed = true;
                    }
                } else {
                    changed = true;
                }
            } else if let Some(prev_hash) = self.prev_virtual_dhash
                && (prev_hash ^ vp.dhash).count_ones() >= 3
            {
                changed = true;
            }
            if changed && self.freeze_since_ms.is_some() {
                self.virtual_changed_during_freeze = true;
            }
            self.prev_virtual_dhash = Some(vp.dhash);
            self.prev_virtual_plane = Some(vp.clone());
            (Some(vp), changed || self.virtual_changed_during_freeze)
        } else {
            let changed = virtual_changed_hint.unwrap_or(false);
            if changed && self.freeze_since_ms.is_some() {
                self.virtual_changed_during_freeze = true;
            }
            (None, changed || self.virtual_changed_during_freeze)
        };

        let (norm_ssim, edge_ncc, dhash_hamming, verdict, reason) = if let Some(ref virt_plane) =
            virt_plane_opt
        {
            let n_ssim = compute_normalized_windowed_ssim(&phys_plane, virt_plane);
            let e_ncc = compute_sobel_edge_ncc(
                &phys_plane.filtered,
                &virt_plane.filtered,
                cmp_w as usize,
                cmp_h as usize,
            );
            let dh = compare_dhash_grids(
                &phys_plane.norm_dhash_grid,
                &virt_plane.norm_dhash_grid,
                3.0,
            );

            let phys_is_black = physical_mean_luma < self.config.physical_black_max_luma
                && physical_dark_ratio >= self.config.physical_black_min_dark_ratio;
            let virt_has_content = virt_plane.mean_luma >= self.config.virtual_active_min_luma
                || virt_plane.std_luma >= 4.0;

            if phys_is_black && virt_has_content {
                (
                    n_ssim,
                    e_ncc,
                    dh,
                    OpticalVerdict::PhysicalBlackScreen,
                    format!(
                        "physical screen dark (luma={physical_mean_luma:.1}, dark_ratio={physical_dark_ratio:.2}) while virtual display is active (luma={:.1})",
                        virt_plane.mean_luma
                    ),
                )
            } else if n_ssim >= self.config.match_min_ssim
                && e_ncc >= self.config.match_min_edge_ncc
                && dh <= self.config.match_max_dhash
            {
                (
                    n_ssim,
                    e_ncc,
                    dh,
                    OpticalVerdict::Match,
                    format!(
                        "physical and virtual screens match (norm_ssim={n_ssim:.3}, edge_ncc={e_ncc:.3}, dhash={dh})"
                    ),
                )
            } else if physical_frozen && virtual_changed {
                (
                    n_ssim,
                    e_ncc,
                    dh,
                    OpticalVerdict::PhysicalFrozenOrTeStall,
                    format!(
                        "physical frame frozen for {} ms (temporal_mad={temporal_mad:.2}) while virtual UI changed (norm_ssim={n_ssim:.3}, edge_ncc={e_ncc:.3})",
                        self.freeze_sustained_ms
                    ),
                )
            } else {
                (
                    n_ssim,
                    e_ncc,
                    dh,
                    OpticalVerdict::PhysicalArtifactOrMismatch,
                    format!(
                        "physical display diverges from virtual display (norm_ssim={n_ssim:.3}, edge_ncc={e_ncc:.3}, dhash={dh})"
                    ),
                )
            }
        } else {
            // Physical-only inspection mode (no virtual comparison frame).
            let phys_is_black = physical_mean_luma < self.config.physical_black_max_luma
                && physical_dark_ratio >= self.config.physical_black_min_dark_ratio;
            let has_bars =
                detect_four_color_horizontal_bars(&rect_pf, &VisualDetectorConfig::default())
                    .is_some();

            if phys_is_black {
                (
                    0.0,
                    0.0,
                    64,
                    OpticalVerdict::PhysicalBlackScreen,
                    format!(
                        "physical display appears black while lit (luma={physical_mean_luma:.1}, dark_ratio={physical_dark_ratio:.2})"
                    ),
                )
            } else if has_bars {
                (
                    0.0,
                    0.0,
                    64,
                    OpticalVerdict::PhysicalArtifactOrMismatch,
                    "physical display shows four-color horizontal test bars / artifact".to_owned(),
                )
            } else if physical_frozen && virtual_changed {
                (
                    0.0,
                    0.0,
                    64,
                    OpticalVerdict::PhysicalFrozenOrTeStall,
                    format!(
                        "physical display frozen for {} ms while virtual activity hinted",
                        self.freeze_sustained_ms
                    ),
                )
            } else {
                (
                    1.0,
                    1.0,
                    0,
                    OpticalVerdict::Match,
                    format!(
                        "physical display lit and active (luma={physical_mean_luma:.1}, compare_virtual=false)"
                    ),
                )
            }
        };

        let report = OpticalInspectionReport {
            calibrated: true,
            verdict,
            physical_anomaly_detected: verdict.is_anomaly(),
            reason,
            metrics: OpticalInspectionMetrics {
                norm_ssim,
                edge_ncc,
                dhash_hamming,
                physical_mean_luma,
                physical_frozen,
                temporal_mad,
                temporal_dhash_hamming: temporal_dhash,
                temporal_ssim,
                reprojection_error_px: Some(rectified.reprojection_error_px),
            },
        };
        Ok((report, Some(rectified)))
    }
}

/// Solves a 3x3 planar homography `H` mapping `src[i] -> dst[i]` for 4 point pairs via
/// Hartley coordinate normalization + 8x8 column-pivoted Gaussian elimination.
pub fn solve_homography_4pt(
    src: [(f64, f64); 4],
    dst: [(f64, f64); 4],
) -> Result<Homography3x3, OpticalError> {
    let (norm_src, t_src) = hartley_normalize(&src)?;
    let (norm_dst, t_dst) = hartley_normalize(&dst)?;

    // Build 8x8 linear system A * h = b where h = [h00, h01, h02, h10, h11, h12, h20, h21]^T
    // and h22 = 1.0 in normalized coordinates.
    let mut mat = [[0.0f64; 9]; 8];
    for i in 0..4 {
        let (x, y) = norm_src[i];
        let (u, v) = norm_dst[i];
        let r0 = 2 * i;
        let r1 = r0 + 1;

        mat[r0][0] = x;
        mat[r0][1] = y;
        mat[r0][2] = 1.0;
        mat[r0][6] = -x * u;
        mat[r0][7] = -y * u;
        mat[r0][8] = u;

        mat[r1][3] = x;
        mat[r1][4] = y;
        mat[r1][5] = 1.0;
        mat[r1][6] = -x * v;
        mat[r1][7] = -y * v;
        mat[r1][8] = v;
    }

    let h = solve_8x8_gaussian(&mut mat)?;
    let h_norm = [[h[0], h[1], h[2]], [h[3], h[4], h[5]], [h[6], h[7], 1.0]];
    let t_dst_inv = invert_norm_transform(&t_dst);
    let mut combined = mat_mul_3x3(&t_dst_inv, &mat_mul_3x3_norm(&h_norm, &t_src));

    // Verify homogeneous denominators at all 4 source vertices share non-zero uniform sign.
    let mut w_signs = [0i8; 4];
    for (i, &(x, y)) in src.iter().enumerate() {
        let w = combined[2][0] * x + combined[2][1] * y + combined[2][2];
        if !w.is_finite() || w.abs() <= 1e-9 {
            return Err(OpticalError::SingularHomography);
        }
        w_signs[i] = if w > 0.0 { 1 } else { -1 };
    }
    if w_signs.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(OpticalError::SingularHomography);
    }
    if w_signs[0] < 0 {
        for row in &mut combined {
            for val in row.iter_mut() {
                *val = -*val;
            }
        }
    }

    if combined[2][2].abs() > 1e-12 {
        let s = combined[2][2].abs();
        for row in &mut combined {
            for val in row.iter_mut() {
                *val /= s;
            }
        }
    }

    Ok(Homography3x3 { m: combined })
}

/// Rectifies a camera frame (`Rgb888`, `Rgba8888`, or `Luma8`) defined by `quad` into a target
/// `dst_width x dst_height` `Rgb888` frame via inverse homography + bilinear interpolation.
pub fn rectify_perspective_rgb888(
    src: &PixelFrame<'_>,
    quad: &OpticalCornerQuad,
    dst_width: u32,
    dst_height: u32,
) -> Result<RectifiedFrame, OpticalError> {
    src.validate()?;
    if dst_width < 2
        || dst_height < 2
        || dst_width > MAX_RECTIFY_DIMENSION
        || dst_height > MAX_RECTIFY_DIMENSION
    {
        return Err(OpticalError::InvalidTargetDimensions {
            width: dst_width,
            height: dst_height,
        });
    }

    let area_ratio = quad.validate(DEFAULT_MIN_QUAD_AREA_RATIO)?;
    let sw_max = f64::from(src.width - 1);
    let sh_max = f64::from(src.height - 1);
    let dw_max = f64::from(dst_width - 1);
    let dh_max = f64::from(dst_height - 1);

    let src_corners = [
        (quad.tl.x * sw_max, quad.tl.y * sh_max),
        (quad.tr.x * sw_max, quad.tr.y * sh_max),
        (quad.br.x * sw_max, quad.br.y * sh_max),
        (quad.bl.x * sw_max, quad.bl.y * sh_max),
    ];
    let dst_corners = [(0.0, 0.0), (dw_max, 0.0), (dw_max, dh_max), (0.0, dh_max)];

    let inv_homography = solve_homography_4pt(dst_corners, src_corners)?;
    let fwd_homography = solve_homography_4pt(src_corners, dst_corners)?;

    // Measure worst-case corner round-trip reprojection residual in target pixels.
    let mut max_err = 0.0f64;
    for &(dx_corner, dy_corner) in &dst_corners {
        let (sx, sy) = inv_homography.project(dx_corner, dy_corner)?;
        let (rx, ry) = fwd_homography.project(sx, sy)?;
        let err = (rx - dx_corner).hypot(ry - dy_corner);
        if err > max_err {
            max_err = err;
        }
    }

    let sw = src.width as usize;
    let sh = src.height as usize;
    let dw = dst_width as usize;
    let dh = dst_height as usize;
    let mut out = vec![0u8; dw * dh * 3];

    let hm = inv_homography.m;
    for y in 0..dh {
        let fy = y as f64;
        let row_num_x = hm[0][1] * fy + hm[0][2];
        let row_num_y = hm[1][1] * fy + hm[1][2];
        let row_den = hm[2][1] * fy + hm[2][2];

        for x in 0..dw {
            let fx = x as f64;
            let w = hm[2][0] * fx + row_den;
            let (u, v) = if w.abs() > 1e-9 {
                (
                    ((hm[0][0] * fx + row_num_x) / w).clamp(0.0, sw_max),
                    ((hm[1][0] * fx + row_num_y) / w).clamp(0.0, sh_max),
                )
            } else {
                (0.0, 0.0)
            };

            let x0 = (u.floor() as usize).min(sw - 1);
            let y0 = (v.floor() as usize).min(sh - 1);
            let x1 = (x0 + 1).min(sw - 1);
            let y1 = (y0 + 1).min(sh - 1);
            let tx = u - x0 as f64;
            let ty = v - y0 as f64;

            let w00 = (1.0 - tx) * (1.0 - ty);
            let w10 = tx * (1.0 - ty);
            let w01 = (1.0 - tx) * ty;
            let w11 = tx * ty;

            let p00 = sample_rgb(src, sw, x0, y0);
            let p10 = sample_rgb(src, sw, x1, y0);
            let p01 = sample_rgb(src, sw, x0, y1);
            let p11 = sample_rgb(src, sw, x1, y1);

            let out_off = (y * dw + x) * 3;
            for ch in 0..3 {
                let val = p00[ch] * w00 + p10[ch] * w10 + p01[ch] * w01 + p11[ch] * w11;
                out[out_off + ch] = val.round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    Ok(RectifiedFrame {
        frame: OwnedRgbFrame {
            width: dst_width,
            height: dst_height,
            data: out,
        },
        inv_homography,
        fwd_homography,
        reprojection_error_px: max_err,
        area_ratio,
    })
}

/// Computes exposure-robust `(norm_ssim, edge_ncc, dhash_hamming)` between two aligned frames.
pub fn compare_frames_exposure_robust(
    physical: &PixelFrame<'_>,
    virtual_ref: &PixelFrame<'_>,
    compare_long_edge: u32,
) -> Result<OpticalComparisonMetrics, OpticalError> {
    physical.validate()?;
    virtual_ref.validate()?;
    let (cw, ch) = canonical_compare_dims(virtual_ref.width, virtual_ref.height, compare_long_edge);
    let phys_plane = build_canonical_luma_plane(physical, cw, ch);
    let virt_plane = build_canonical_luma_plane(virtual_ref, cw, ch);

    let (physical_mean_luma, physical_dark_ratio) = compute_luma_and_dark_ratio(physical, 24);
    let norm_ssim = compute_normalized_windowed_ssim(&phys_plane, &virt_plane);
    let edge_ncc = compute_sobel_edge_ncc(
        &phys_plane.filtered,
        &virt_plane.filtered,
        cw as usize,
        ch as usize,
    );
    let dhash_hamming = compare_dhash_grids(
        &phys_plane.norm_dhash_grid,
        &virt_plane.norm_dhash_grid,
        3.0,
    );

    Ok(OpticalComparisonMetrics {
        norm_ssim,
        edge_ncc,
        dhash_hamming,
        physical_mean_luma,
        virtual_mean_luma: Some(virt_plane.mean_luma),
        physical_dark_ratio,
    })
}

fn canonical_rectified_dims_from_quad(
    raw: &PixelFrame<'_>,
    quad: &OpticalCornerQuad,
) -> (u32, u32) {
    let w = f64::from(raw.width);
    let h = f64::from(raw.height);
    let top_w = ((quad.tr.x - quad.tl.x) * w).hypot((quad.tr.y - quad.tl.y) * h);
    let bot_w = ((quad.br.x - quad.bl.x) * w).hypot((quad.br.y - quad.bl.y) * h);
    let left_h = ((quad.bl.x - quad.tl.x) * w).hypot((quad.bl.y - quad.tl.y) * h);
    let right_h = ((quad.br.x - quad.tr.x) * w).hypot((quad.br.y - quad.tr.y) * h);
    let est_w = (0.5 * (top_w + bot_w)).round().clamp(64.0, 2048.0) as u32;
    let est_h = (0.5 * (left_h + right_h)).round().clamp(64.0, 2048.0) as u32;
    (est_w, est_h)
}

fn canonical_compare_dims(width: u32, height: u32, long_edge: u32) -> (u32, u32) {
    let long = long_edge.clamp(64, 512);
    let w = f64::from(width.max(1));
    let h = f64::from(height.max(1));
    if w >= h {
        let ch = ((f64::from(long) * (h / w)).round() as u32).clamp(32, long);
        (long, ch)
    } else {
        let cw = ((f64::from(long) * (w / h)).round() as u32).clamp(32, long);
        (cw, long)
    }
}

#[inline]
fn sample_rgb(frame: &PixelFrame<'_>, width: usize, x: usize, y: usize) -> [f64; 3] {
    let idx = y * width + x;
    match frame.format {
        PixelFormat::Rgb888 => {
            let off = idx * 3;
            [
                f64::from(frame.data[off]),
                f64::from(frame.data[off + 1]),
                f64::from(frame.data[off + 2]),
            ]
        }
        PixelFormat::Rgba8888 => {
            let off = idx * 4;
            [
                f64::from(frame.data[off]),
                f64::from(frame.data[off + 1]),
                f64::from(frame.data[off + 2]),
            ]
        }
        PixelFormat::Luma8 => {
            let yv = f64::from(frame.data[idx]);
            [yv, yv, yv]
        }
    }
}

#[inline]
fn sample_luma(frame: &PixelFrame<'_>, width: usize, x: usize, y: usize) -> f64 {
    let idx = y * width + x;
    match frame.format {
        PixelFormat::Luma8 => f64::from(frame.data[idx]),
        PixelFormat::Rgb888 => {
            let off = idx * 3;
            0.299 * f64::from(frame.data[off])
                + 0.587 * f64::from(frame.data[off + 1])
                + 0.114 * f64::from(frame.data[off + 2])
        }
        PixelFormat::Rgba8888 => {
            let off = idx * 4;
            0.299 * f64::from(frame.data[off])
                + 0.587 * f64::from(frame.data[off + 1])
                + 0.114 * f64::from(frame.data[off + 2])
        }
    }
}

fn mean_luma(frame: &PixelFrame<'_>) -> f64 {
    let (m, _) = compute_luma_and_dark_ratio(frame, 24);
    m
}

fn compute_luma_and_dark_ratio(frame: &PixelFrame<'_>, dark_lt: u8) -> (f64, f64) {
    let total = (frame.width as usize).saturating_mul(frame.height as usize);
    if total == 0 {
        return (0.0, 1.0);
    }
    let thresh = f64::from(dark_lt);
    let mut sum = 0.0f64;
    let mut dark = 0usize;
    match frame.format {
        PixelFormat::Luma8 => {
            for &y in frame.data {
                let yf = f64::from(y);
                sum += yf;
                if yf < thresh {
                    dark += 1;
                }
            }
        }
        PixelFormat::Rgb888 => {
            for px in frame.data.as_chunks::<3>().0 {
                let y =
                    0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]);
                sum += y;
                if y < thresh {
                    dark += 1;
                }
            }
        }
        PixelFormat::Rgba8888 => {
            for px in frame.data.as_chunks::<4>().0 {
                let y =
                    0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]);
                sum += y;
                if y < thresh {
                    dark += 1;
                }
            }
        }
    }
    let denom = total as f64;
    (sum / denom, (dark as f64) / denom)
}

fn build_canonical_luma_plane(
    frame: &PixelFrame<'_>,
    target_w: u32,
    target_h: u32,
) -> CanonicalLumaPlane {
    let resampled = resample_luma_area_or_bilinear(frame, target_w as usize, target_h as usize);
    let filtered = box_filter_3x3(&resampled, target_w as usize, target_h as usize);
    let (mean_luma, std_luma) = mean_and_std(&filtered);
    let (dhash, dhash_grid) =
        compute_dhash_64_and_grid(&filtered, target_w as usize, target_h as usize);
    let scale = 48.0 / std_luma.max(12.0);
    let mut norm_dhash_grid = [0.0f64; 72];
    for (dst, &src) in norm_dhash_grid.iter_mut().zip(dhash_grid.iter()) {
        *dst = (128.0 + (src - mean_luma) * scale).clamp(0.0, 255.0);
    }
    CanonicalLumaPlane {
        width: target_w,
        height: target_h,
        filtered,
        dhash,
        dhash_grid,
        norm_dhash_grid,
        mean_luma,
        std_luma,
    }
}

fn resample_luma_area_or_bilinear(frame: &PixelFrame<'_>, dst_w: usize, dst_h: usize) -> Vec<f64> {
    let sw = frame.width as usize;
    let sh = frame.height as usize;
    let mut out = vec![0.0f64; dst_w * dst_h];

    if sw >= dst_w && sh >= dst_h {
        let sx_scale = sw as f64 / dst_w as f64;
        let sy_scale = sh as f64 / dst_h as f64;
        for dy in 0..dst_h {
            let y0 = (dy as f64 * sy_scale).floor() as usize;
            let y1 = (((dy + 1) as f64 * sy_scale).ceil() as usize).clamp(y0 + 1, sh);
            for dx in 0..dst_w {
                let x0 = (dx as f64 * sx_scale).floor() as usize;
                let x1 = (((dx + 1) as f64 * sx_scale).ceil() as usize).clamp(x0 + 1, sw);
                let mut acc = 0.0f64;
                let mut cnt = 0usize;
                for sy in y0..y1 {
                    for sx in x0..x1 {
                        acc += sample_luma(frame, sw, sx, sy);
                        cnt += 1;
                    }
                }
                out[dy * dst_w + dx] = acc / (cnt.max(1) as f64);
            }
        }
    } else {
        let sw_max = (sw.saturating_sub(1)) as f64;
        let sh_max = (sh.saturating_sub(1)) as f64;
        let dw_max = (dst_w.saturating_sub(1)).max(1) as f64;
        let dh_max = (dst_h.saturating_sub(1)).max(1) as f64;
        for dy in 0..dst_h {
            let v = (dy as f64 / dh_max) * sh_max;
            let y0 = (v.floor() as usize).min(sh - 1);
            let y1 = (y0 + 1).min(sh - 1);
            let ty = v - y0 as f64;
            for dx in 0..dst_w {
                let u = (dx as f64 / dw_max) * sw_max;
                let x0 = (u.floor() as usize).min(sw - 1);
                let x1 = (x0 + 1).min(sw - 1);
                let tx = u - x0 as f64;
                let p00 = sample_luma(frame, sw, x0, y0);
                let p10 = sample_luma(frame, sw, x1, y0);
                let p01 = sample_luma(frame, sw, x0, y1);
                let p11 = sample_luma(frame, sw, x1, y1);
                out[dy * dst_w + dx] = p00 * (1.0 - tx) * (1.0 - ty)
                    + p10 * tx * (1.0 - ty)
                    + p01 * (1.0 - tx) * ty
                    + p11 * tx * ty;
            }
        }
    }
    out
}

fn box_filter_3x3(src: &[f64], w: usize, h: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; w * h];
    for y in 0..h {
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(h - 1);
        for x in 0..w {
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(w - 1);
            let sum = src[ym * w + xm]
                + src[ym * w + x]
                + src[ym * w + xp]
                + src[y * w + xm]
                + src[y * w + x]
                + src[y * w + xp]
                + src[yp * w + xm]
                + src[yp * w + x]
                + src[yp * w + xp];
            out[y * w + x] = sum / 9.0;
        }
    }
    out
}

fn mean_and_std(data: &[f64]) -> (f64, f64) {
    if data.is_empty() {
        return (0.0, 0.0);
    }
    let n = data.len() as f64;
    let sum: f64 = data.iter().sum();
    let mean = sum / n;
    let var: f64 = data
        .iter()
        .map(|&v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    (mean, var.max(0.0).sqrt())
}

fn compute_dhash_64_and_grid(luma: &[f64], w: usize, h: usize) -> (u64, [f64; 72]) {
    let mut grid = [0.0f64; 9 * 8];
    let sx_scale = w as f64 / 9.0;
    let sy_scale = h as f64 / 8.0;
    for gy in 0..8usize {
        let y0 = (gy as f64 * sy_scale).floor() as usize;
        let y1 = (((gy + 1) as f64 * sy_scale).ceil() as usize).clamp(y0 + 1, h);
        for gx in 0..9usize {
            let x0 = (gx as f64 * sx_scale).floor() as usize;
            let x1 = (((gx + 1) as f64 * sx_scale).ceil() as usize).clamp(x0 + 1, w);
            let mut acc = 0.0f64;
            let mut cnt = 0usize;
            for sy in y0..y1 {
                for sx in x0..x1 {
                    acc += luma[sy * w + sx];
                    cnt += 1;
                }
            }
            grid[gy * 9 + gx] = acc / (cnt.max(1) as f64);
        }
    }
    let mut hash = 0u64;
    let mut bit = 0u32;
    for row in 0..8usize {
        for col in 0..8usize {
            if grid[row * 9 + col + 1] > grid[row * 9 + col] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    (hash, grid)
}

fn compare_dhash_grids(a: &[f64; 72], b: &[f64; 72], flat_thresh: f64) -> u8 {
    let mut diffs = 0u8;
    for row in 0..8usize {
        for col in 0..8usize {
            let da = a[row * 9 + col + 1] - a[row * 9 + col];
            let db = b[row * 9 + col + 1] - b[row * 9 + col];
            let a_flat = da.abs() < flat_thresh;
            let b_flat = db.abs() < flat_thresh;
            if a_flat && b_flat {
                continue;
            }
            if !a_flat && !b_flat {
                if (da > 0.0) != (db > 0.0) {
                    diffs += 1;
                }
            } else if da.abs() >= flat_thresh * 1.5 || db.abs() >= flat_thresh * 1.5 {
                diffs += 1;
            }
        }
    }
    diffs
}

fn compute_mad(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 255.0;
    }
    let sum: f64 = a.iter().zip(b.iter()).map(|(x, y)| (x - y).abs()).sum();
    sum / (a.len() as f64)
}

fn compute_normalized_windowed_ssim(a: &CanonicalLumaPlane, b: &CanonicalLumaPlane) -> f64 {
    let w = a.width as usize;
    let h = a.height as usize;
    if w != b.width as usize || h != b.height as usize || w < 8 || h < 8 {
        return 0.0;
    }
    // Flat-vs-flat luminance guard.
    if a.std_luma < 2.0 && b.std_luma < 2.0 {
        return if (a.mean_luma - b.mean_luma).abs() < 12.0 {
            1.0
        } else {
            0.0
        };
    }

    // Clamp noise-floor scale so dark sensor noise (~1..3 LSB) is never amplified into UI contrast.
    let scale_a = 48.0 / a.std_luma.max(12.0);
    let scale_b = 48.0 / b.std_luma.max(12.0);
    let norm_a: Vec<f64> = a
        .filtered
        .iter()
        .map(|&v| (128.0 + (v - a.mean_luma) * scale_a).clamp(0.0, 255.0))
        .collect();
    let norm_b: Vec<f64> = b
        .filtered
        .iter()
        .map(|&v| (128.0 + (v - b.mean_luma) * scale_b).clamp(0.0, 255.0))
        .collect();
    compute_windowed_ssim(&norm_a, &norm_b, w, h)
}

fn compute_windowed_ssim(a: &[f64], b: &[f64], w: usize, h: usize) -> f64 {
    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2
    if w < 8 || h < 8 || a.len() != w * h || b.len() != w * h {
        return 0.0;
    }
    let margin = usize::from(w >= 24 && h >= 24) * 2;
    let y_start = margin;
    let x_start = margin;
    let y_end = h.saturating_sub(margin);
    let x_end = w.saturating_sub(margin);
    if y_end < y_start + 8 || x_end < x_start + 8 {
        return 0.0;
    }

    let mut ssim_sum = 0.0f64;
    let mut blocks = 0usize;
    let mut by = y_start;
    while by + 8 <= y_end {
        let mut bx = x_start;
        while bx + 8 <= x_end {
            let mut sum_a = 0.0f64;
            let mut sum_b = 0.0f64;
            let mut sum_aa = 0.0f64;
            let mut sum_bb = 0.0f64;
            let mut sum_ab = 0.0f64;
            for dy in 0..8usize {
                let row = (by + dy) * w + bx;
                for dx in 0..8usize {
                    let va = a[row + dx];
                    let vb = b[row + dx];
                    sum_a += va;
                    sum_b += vb;
                    sum_aa += va * va;
                    sum_bb += vb * vb;
                    sum_ab += va * vb;
                }
            }
            let n = 64.0f64;
            let mu_a = sum_a / n;
            let mu_b = sum_b / n;
            let var_a = (sum_aa / n - mu_a * mu_a).max(0.0);
            let var_b = (sum_bb / n - mu_b * mu_b).max(0.0);
            let cov = sum_ab / n - mu_a * mu_b;
            let num = (2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2);
            let den = (mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2);
            ssim_sum += (num / den.max(1e-12)).clamp(0.0, 1.0);
            blocks += 1;
            bx += 8;
        }
        by += 8;
    }
    if blocks == 0 {
        0.0
    } else {
        (ssim_sum / (blocks as f64)).clamp(0.0, 1.0)
    }
}

fn compute_sobel_edge_ncc(a: &[f64], b: &[f64], w: usize, h: usize) -> f64 {
    if w < 6 || h < 6 || a.len() != w * h || b.len() != w * h {
        return 0.0;
    }
    let margin = usize::from(w >= 16 && h >= 16) + 1;
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;

    for y in margin..(h - margin) {
        for x in margin..(w - margin) {
            let (gxa, gya) = sobel_grad_at(a, w, x, y);
            let (gxb, gyb) = sobel_grad_at(b, w, x, y);
            dot += gxa * gxb + gya * gyb;
            norm_a += gxa * gxa + gya * gya;
            norm_b += gxb * gxb + gyb * gyb;
        }
    }

    let eps = 1e-3f64;
    let mag_a = norm_a.sqrt();
    let mag_b = norm_b.sqrt();
    if mag_a < eps && mag_b < eps {
        return 1.0;
    }
    if mag_a < eps || mag_b < eps {
        return 0.0;
    }
    (dot / (mag_a * mag_b)).clamp(0.0, 1.0)
}

#[inline]
fn sobel_grad_at(img: &[f64], w: usize, x: usize, y: usize) -> (f64, f64) {
    let r0 = (y - 1) * w;
    let r1 = y * w;
    let r2 = (y + 1) * w;
    let gx = -img[r0 + x - 1] + img[r0 + x + 1] - 2.0 * img[r1 + x - 1] + 2.0 * img[r1 + x + 1]
        - img[r2 + x - 1]
        + img[r2 + x + 1];
    let gy = -img[r0 + x - 1] - 2.0 * img[r0 + x] - img[r0 + x + 1]
        + img[r2 + x - 1]
        + 2.0 * img[r2 + x]
        + img[r2 + x + 1];
    (gx, gy)
}

#[derive(Debug, Clone, Copy)]
struct NormTransform {
    mx: f64,
    my: f64,
    scale: f64,
}

fn hartley_normalize(
    pts: &[(f64, f64); 4],
) -> Result<([(f64, f64); 4], NormTransform), OpticalError> {
    let mut mx = 0.0f64;
    let mut my = 0.0f64;
    for &(x, y) in pts {
        if !x.is_finite() || !y.is_finite() {
            return Err(OpticalError::SingularHomography);
        }
        mx += x;
        my += y;
    }
    mx *= 0.25;
    my *= 0.25;

    let mut mean_dist = 0.0f64;
    for &(x, y) in pts {
        mean_dist += (x - mx).hypot(y - my);
    }
    mean_dist *= 0.25;
    if !mean_dist.is_finite() || mean_dist <= 1e-9 {
        return Err(OpticalError::SingularHomography);
    }
    let scale = std::f64::consts::SQRT_2 / mean_dist;
    let mut normed = [(0.0, 0.0); 4];
    for (i, &(x, y)) in pts.iter().enumerate() {
        normed[i] = ((x - mx) * scale, (y - my) * scale);
    }
    Ok((normed, NormTransform { mx, my, scale }))
}

fn invert_norm_transform(t: &NormTransform) -> [[f64; 3]; 3] {
    let inv_s = 1.0 / t.scale;
    [[inv_s, 0.0, t.mx], [0.0, inv_s, t.my], [0.0, 0.0, 1.0]]
}

fn mat_mul_3x3(a: &[[f64; 3]; 3], b: &[[f64; 3]; 3]) -> [[f64; 3]; 3] {
    let b_mat = b;
    let mut out = [[0.0f64; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            out[i][j] = a[i][0] * b_mat[0][j] + a[i][1] * b_mat[1][j] + a[i][2] * b_mat[2][j];
        }
    }
    out
}

fn mat_mul_3x3_norm(h: &[[f64; 3]; 3], t: &NormTransform) -> [[f64; 3]; 3] {
    let tm = [
        [t.scale, 0.0, -t.scale * t.mx],
        [0.0, t.scale, -t.scale * t.my],
        [0.0, 0.0, 1.0],
    ];
    mat_mul_3x3(h, &tm)
}

fn solve_8x8_gaussian(mat: &mut [[f64; 9]; 8]) -> Result<[f64; 8], OpticalError> {
    for col in 0..8 {
        let mut pivot_row = col;
        let mut max_abs = mat[col][col].abs();
        for (row, rdata) in mat.iter().enumerate().skip(col + 1) {
            let cand = rdata[col].abs();
            if cand > max_abs {
                max_abs = cand;
                pivot_row = row;
            }
        }
        if !max_abs.is_finite() || max_abs <= 1e-12 {
            return Err(OpticalError::SingularHomography);
        }
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let pivot = mat[col][col];
        let (head, tail) = mat.split_at_mut(col + 1);
        let pivot_row_slice = &head[col];
        for rdata in tail {
            let factor = rdata[col] / pivot;
            if factor == 0.0 {
                continue;
            }
            rdata[col] = 0.0;
            for (dst, &src) in rdata[(col + 1)..9]
                .iter_mut()
                .zip(pivot_row_slice[(col + 1)..9].iter())
            {
                *dst -= factor * src;
            }
        }
    }

    let mut x = [0.0f64; 8];
    for row in (0..8).rev() {
        let mut rhs = mat[row][8];
        for col in (row + 1)..8 {
            rhs -= mat[row][col] * x[col];
        }
        let diag = mat[row][row];
        if !diag.is_finite() || diag.abs() <= 1e-12 {
            return Err(OpticalError::SingularHomography);
        }
        let val = rhs / diag;
        if !val.is_finite() {
            return Err(OpticalError::SingularHomography);
        }
        x[row] = val;
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LcgRng(u64);
    impl LcgRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u32(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 32) as u32
        }
        fn next_signed(&mut self, amp: i32) -> i32 {
            if amp <= 0 {
                return 0;
            }
            let span = (amp * 2 + 1) as u32;
            (self.next_u32() % span) as i32 - amp
        }
    }

    fn synth_ui_screen(w: u32, h: u32, variant: u8) -> OwnedRgbFrame {
        let mut data = vec![20u8; (w * h * 3) as usize];
        let wi = w as usize;
        let hi = h as usize;
        let shift = (variant as usize) * 28;
        for y in 0..hi {
            for x in 0..wi {
                let mut r = 24u8;
                let mut g = 30u8;
                let mut b = 46u8;

                // Top status & app header bar
                if (14..56).contains(&y) {
                    r = 45;
                    g = 96;
                    b = 205;
                    if x >= 20 && x < wi.saturating_sub(24) && (28..40).contains(&y) {
                        r = 235;
                        g = 240;
                        b = 250;
                    }
                }

                // Bright card 1
                let c1_y0 = (76 + shift).min(hi.saturating_sub(80));
                if y >= c1_y0 && y < c1_y0 + 96 && x >= 18 && x < wi.saturating_sub(18) {
                    r = 228;
                    g = 234;
                    b = 244;
                    if ((28..72).contains(&x) && y >= c1_y0 + 18 && y < c1_y0 + 62)
                        || (x >= 84
                            && x < wi.saturating_sub(32)
                            && y >= c1_y0 + 24
                            && y < c1_y0 + 34)
                        || (x >= 84
                            && x < wi.saturating_sub(64)
                            && y >= c1_y0 + 46
                            && y < c1_y0 + 56)
                    {
                        r = 26;
                        g = 34;
                        b = 52;
                    }
                }

                // Mid accent card 2 with distinct variant layout
                let c2_y0 = (200 + shift / 2).min(hi.saturating_sub(120));
                if y >= c2_y0 && y < c2_y0 + 110 && x >= 22 && x < wi.saturating_sub(22) {
                    if variant == 0 {
                        r = 16;
                        g = 152;
                        b = 128;
                    } else if variant == 1 {
                        r = 214;
                        g = 122;
                        b = 28;
                    } else {
                        r = 148;
                        g = 72;
                        b = 212;
                    }
                    // High contrast grid blocks inside card 2
                    if ((x / 18) + (y / 18) + variant as usize).is_multiple_of(2)
                        && y >= c2_y0 + 18
                        && y < c2_y0 + 92
                        && x >= 38
                        && x < wi.saturating_sub(38)
                    {
                        r = 244;
                        g = 246;
                        b = 250;
                    }
                }

                // Bottom navigation bar with 3 high-contrast icons
                if y >= hi.saturating_sub(54) && y < hi.saturating_sub(14) {
                    r = 42;
                    g = 52;
                    b = 72;
                    let third = wi / 3;
                    let cx = (x % third) as isize - (third as isize / 2);
                    let cy = y as isize - (hi as isize - 34);
                    if cx.abs() <= 10 && cy.abs() <= 10 {
                        r = 240;
                        g = 240;
                        b = 245;
                    }
                }

                // Crisp outer display border
                if x < 4 || x >= wi - 4 || y < 4 || y >= hi - 4 {
                    r = 250;
                    g = 250;
                    b = 250;
                }

                let off = (y * wi + x) * 3;
                data[off] = r;
                data[off + 1] = g;
                data[off + 2] = b;
            }
        }
        OwnedRgbFrame::new(w, h, data).expect("valid synth screen")
    }

    /// Simulates an oblique 25-degree camera photograph with gain, color temp bias, and LCG noise.
    fn warp_into_camera_canvas(
        screen: &OwnedRgbFrame,
        cam_w: u32,
        cam_h: u32,
        quad: &OpticalCornerQuad,
        gain_rgb: [f64; 3],
        noise_amp: i32,
        seed: u64,
    ) -> OwnedRgbFrame {
        let mut cam = vec![34u8; (cam_w * cam_h * 3) as usize];
        let mut rng = LcgRng::new(seed);
        let cw_max = f64::from(cam_w - 1);
        let ch_max = f64::from(cam_h - 1);
        let sw_max = f64::from(screen.width - 1);
        let sh_max = f64::from(screen.height - 1);

        let cam_corners = [
            (quad.tl.x * cw_max, quad.tl.y * ch_max),
            (quad.tr.x * cw_max, quad.tr.y * ch_max),
            (quad.br.x * cw_max, quad.br.y * ch_max),
            (quad.bl.x * cw_max, quad.bl.y * ch_max),
        ];
        let scr_corners = [(0.0, 0.0), (sw_max, 0.0), (sw_max, sh_max), (0.0, sh_max)];
        let cam_to_scr = solve_homography_4pt(cam_corners, scr_corners).expect("valid warp");
        let scr_pf = screen.as_pixel_frame();
        let sw = screen.width as usize;
        let sh = screen.height as usize;

        for y in 0..cam_h as usize {
            for x in 0..cam_w as usize {
                let off = (y * cam_w as usize + x) * 3;
                if let Ok((u, v)) = cam_to_scr.project(x as f64, y as f64)
                    && u >= 0.0
                    && u <= sw_max
                    && v >= 0.0
                    && v <= sh_max
                {
                    let x0 = (u.floor() as usize).min(sw - 1);
                    let y0 = (v.floor() as usize).min(sh - 1);
                    let x1 = (x0 + 1).min(sw - 1);
                    let y1 = (y0 + 1).min(sh - 1);
                    let tx = u - x0 as f64;
                    let ty = v - y0 as f64;
                    let p00 = sample_rgb(&scr_pf, sw, x0, y0);
                    let p10 = sample_rgb(&scr_pf, sw, x1, y0);
                    let p01 = sample_rgb(&scr_pf, sw, x0, y1);
                    let p11 = sample_rgb(&scr_pf, sw, x1, y1);
                    for ch in 0..3 {
                        let base = p00[ch] * (1.0 - tx) * (1.0 - ty)
                            + p10[ch] * tx * (1.0 - ty)
                            + p01[ch] * (1.0 - tx) * ty
                            + p11[ch] * tx * ty;
                        let biased = base * gain_rgb[ch] + f64::from(rng.next_signed(noise_amp));
                        cam[off + ch] = biased.round().clamp(0.0, 255.0) as u8;
                    }
                    continue;
                }
                for ch in 0..3 {
                    let bg = 36 + rng.next_signed(2);
                    cam[off + ch] = bg.clamp(0, 255) as u8;
                }
            }
        }
        OwnedRgbFrame::new(cam_w, cam_h, cam).expect("valid camera frame")
    }

    #[test]
    fn perspective_25deg_dlt_rectification_and_comparison_closure() {
        let virt = synth_ui_screen(240, 480, 0);
        // Simulate ~25-degree tilted phone display inside a 640x480 camera frame.
        let quad = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.27, 0.11),
            tr: NormalizedPoint::new(0.69, 0.16),
            br: NormalizedPoint::new(0.75, 0.87),
            bl: NormalizedPoint::new(0.22, 0.81),
        };
        let cam = warp_into_camera_canvas(&virt, 640, 480, &quad, [1.3, 1.3, 1.3], 3, 20261213);

        let rect = rectify_perspective_rgb888(&cam.as_pixel_frame(), &quad, 240, 480)
            .expect("rectify succeeds");
        assert!(
            rect.reprojection_error_px < 0.5,
            "reprojection error {} >= 0.5 px",
            rect.reprojection_error_px
        );

        let metrics = compare_frames_exposure_robust(
            &rect.frame.as_pixel_frame(),
            &virt.as_pixel_frame(),
            DEFAULT_COMPARE_LONG_EDGE,
        )
        .expect("compare succeeds");
        assert!(
            metrics.norm_ssim >= 0.90,
            "norm_ssim {} < 0.90",
            metrics.norm_ssim
        );
        assert!(
            metrics.edge_ncc >= 0.88,
            "edge_ncc {} < 0.88",
            metrics.edge_ncc
        );
        assert!(
            metrics.dhash_hamming <= 4,
            "dhash_hamming {} > 4",
            metrics.dhash_hamming
        );

        let mut inspector = PhysicalOpticalInspector::default();
        let (report, _) = inspector
            .inspect(
                1_000,
                &cam.as_pixel_frame(),
                Some(&quad),
                Some(&virt.as_pixel_frame()),
                DisplayPowerState {
                    dpms_on: true,
                    brightness: 1200,
                },
                None,
                None,
            )
            .expect("inspect succeeds");
        assert_eq!(report.verdict, OpticalVerdict::Match);
        assert!(!report.physical_anomaly_detected);
    }

    #[test]
    fn invalid_calibration_quads_fail_cleanly_without_panic() {
        let dummy = OwnedRgbFrame::new(64, 64, vec![100u8; 64 * 64 * 3]).unwrap();
        let dummy_pf = dummy.as_pixel_frame();

        // 1. Out of bounds & NaN
        for bad in [
            OpticalCornerQuad {
                tl: NormalizedPoint::new(-0.01, 0.1),
                tr: NormalizedPoint::new(0.8, 0.1),
                br: NormalizedPoint::new(0.8, 0.9),
                bl: NormalizedPoint::new(0.1, 0.9),
            },
            OpticalCornerQuad {
                tl: NormalizedPoint::new(0.1, 0.1),
                tr: NormalizedPoint::new(1.05, 0.1),
                br: NormalizedPoint::new(0.8, 0.9),
                bl: NormalizedPoint::new(0.1, 0.9),
            },
            OpticalCornerQuad {
                tl: NormalizedPoint::new(f64::NAN, 0.1),
                tr: NormalizedPoint::new(0.8, 0.1),
                br: NormalizedPoint::new(0.8, 0.9),
                bl: NormalizedPoint::new(0.1, 0.9),
            },
        ] {
            assert!(matches!(
                bad.validate(DEFAULT_MIN_QUAD_AREA_RATIO),
                Err(OpticalError::OutOfBoundsCorner { .. })
            ));
            assert!(rectify_perspective_rgb888(&dummy_pf, &bad, 64, 64).is_err());
        }

        // 2. Collinear triple
        let collinear = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.1, 0.1),
            tr: NormalizedPoint::new(0.5, 0.1),
            br: NormalizedPoint::new(0.9, 0.1),
            bl: NormalizedPoint::new(0.5, 0.8),
        };
        assert_eq!(
            collinear.validate(DEFAULT_MIN_QUAD_AREA_RATIO),
            Err(OpticalError::DegenerateOrCollinear)
        );

        // 3. Concave quadrilateral (BR pushed inward across TL-BL-TR diagonal)
        let concave = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.1, 0.1),
            tr: NormalizedPoint::new(0.9, 0.1),
            br: NormalizedPoint::new(0.45, 0.45),
            bl: NormalizedPoint::new(0.3, 0.9),
        };
        assert_eq!(
            concave.validate(DEFAULT_MIN_QUAD_AREA_RATIO),
            Err(OpticalError::NonConvexOrSelfIntersecting)
        );

        // 4. Self-intersecting butterfly (TL -> BR -> TR -> BL)
        let butterfly = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.2, 0.2),
            tr: NormalizedPoint::new(0.8, 0.8),
            br: NormalizedPoint::new(0.8, 0.2),
            bl: NormalizedPoint::new(0.2, 0.8),
        };
        assert_eq!(
            butterfly.validate(DEFAULT_MIN_QUAD_AREA_RATIO),
            Err(OpticalError::NonConvexOrSelfIntersecting)
        );

        // 5. Too small area (< 2%)
        let tiny = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.45, 0.45),
            tr: NormalizedPoint::new(0.50, 0.45),
            br: NormalizedPoint::new(0.50, 0.50),
            bl: NormalizedPoint::new(0.45, 0.50),
        };
        assert!(matches!(
            tiny.validate(DEFAULT_MIN_QUAD_AREA_RATIO),
            Err(OpticalError::AreaTooSmall { .. })
        ));
    }

    #[test]
    fn exposure_and_color_temp_drift_within_35pct_remain_match() {
        let virt = synth_ui_screen(240, 480, 0);
        let quad = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.25, 0.12),
            tr: NormalizedPoint::new(0.72, 0.14),
            br: NormalizedPoint::new(0.74, 0.86),
            bl: NormalizedPoint::new(0.23, 0.84),
        };
        let power = DisplayPowerState {
            dpms_on: true,
            brightness: 1400,
        };

        for (idx, gain) in [
            [1.35, 1.35, 1.35],
            [0.65, 0.65, 0.65],
            [1.22, 1.00, 0.78], // warm color balance shift
            [0.78, 1.02, 1.24], // cool color balance shift
        ]
        .iter()
        .enumerate()
        {
            let cam = warp_into_camera_canvas(&virt, 480, 480, &quad, *gain, 3, 900 + idx as u64);
            let mut inspector = PhysicalOpticalInspector::default();
            let (rep, _) = inspector
                .inspect(
                    (idx as u64 + 1) * 1_000,
                    &cam.as_pixel_frame(),
                    Some(&quad),
                    Some(&virt.as_pixel_frame()),
                    power,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                rep.verdict,
                OpticalVerdict::Match,
                "drift case {idx} metrics={:?}",
                rep.metrics
            );
            assert!(!rep.physical_anomaly_detected);
        }
    }

    #[test]
    fn adversarial_four_fault_classes_and_screen_off_zero_false_positives() {
        let quad = OpticalCornerQuad {
            tl: NormalizedPoint::new(0.26, 0.10),
            tr: NormalizedPoint::new(0.73, 0.12),
            br: NormalizedPoint::new(0.75, 0.88),
            bl: NormalizedPoint::new(0.24, 0.86),
        };
        let lit = DisplayPowerState {
            dpms_on: true,
            brightness: 1200,
        };

        // Case A: Physical frozen / TE stall (>= 5s physical unchanging frame + sensor noise while virtual UI changes across 3 frames)
        let v0 = synth_ui_screen(240, 480, 0);
        let v1 = synth_ui_screen(240, 480, 1);
        let v2 = synth_ui_screen(240, 480, 2);
        let mut inspector = PhysicalOpticalInspector::default();

        let cam0 = warp_into_camera_canvas(&v0, 480, 480, &quad, [1.0, 1.0, 1.0], 3, 101);
        let (r0, _) = inspector
            .inspect(
                0,
                &cam0.as_pixel_frame(),
                Some(&quad),
                Some(&v0.as_pixel_frame()),
                lit,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r0.verdict, OpticalVerdict::Match);

        // Virtual transitions to v1, physical stays on v0 with new readout noise at 2.5s
        let cam1 = warp_into_camera_canvas(&v0, 480, 480, &quad, [1.0, 1.0, 1.0], 3, 202);
        let (r1, _) = inspector
            .inspect(
                2_500,
                &cam1.as_pixel_frame(),
                Some(&quad),
                Some(&v1.as_pixel_frame()),
                lit,
                None,
                None,
            )
            .unwrap();
        assert!(!r1.metrics.physical_frozen);

        // Virtual transitions to v2, physical still stuck on v0 at 5.2s -> PhysicalFrozenOrTeStall!
        let cam2 = warp_into_camera_canvas(&v0, 480, 480, &quad, [1.0, 1.0, 1.0], 3, 303);
        let (r2, _) = inspector
            .inspect(
                5_200,
                &cam2.as_pixel_frame(),
                Some(&quad),
                Some(&v2.as_pixel_frame()),
                lit,
                None,
                None,
            )
            .unwrap();
        assert!(
            r2.metrics.physical_frozen,
            "expected physical_frozen=true: {r2:?}"
        );
        assert_eq!(r2.verdict, OpticalVerdict::PhysicalFrozenOrTeStall);
        assert!(r2.physical_anomaly_detected);

        // Case B: Lit-screen physical black screen (DPMS ON, BRI 1200, virtual UI active, camera dark noise)
        inspector.reset();
        let mut rng = LcgRng::new(777);
        let mut dark_cam_buf = vec![0u8; 480 * 480 * 3];
        for b in &mut dark_cam_buf {
            *b = (2 + rng.next_signed(2)).clamp(0, 255) as u8;
        }
        let dark_cam = OwnedRgbFrame::new(480, 480, dark_cam_buf).unwrap();
        let (r_black, _) = inspector
            .inspect(
                10_000,
                &dark_cam.as_pixel_frame(),
                Some(&quad),
                Some(&v0.as_pixel_frame()),
                lit,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_black.verdict, OpticalVerdict::PhysicalBlackScreen);
        assert!(r_black.physical_anomaly_detected);

        // Case C: Four-color bars / artifact mismatch while lit
        inspector.reset();
        let mut bars = vec![0u8; 240 * 480 * 3];
        let palette = [
            [240u8, 12, 12],
            [12, 235, 12],
            [12, 18, 240],
            [242, 242, 242],
        ];
        for y in 0..480usize {
            let color = palette[y / 120];
            for x in 0..240usize {
                let off = (y * 240 + x) * 3;
                bars[off..off + 3].copy_from_slice(&color);
            }
        }
        let bars_screen = OwnedRgbFrame::new(240, 480, bars).unwrap();
        let bars_cam =
            warp_into_camera_canvas(&bars_screen, 480, 480, &quad, [1.0, 1.0, 1.0], 2, 888);
        let (r_art, _) = inspector
            .inspect(
                20_000,
                &bars_cam.as_pixel_frame(),
                Some(&quad),
                Some(&v0.as_pixel_frame()),
                lit,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_art.verdict, OpticalVerdict::PhysicalArtifactOrMismatch);
        assert!(r_art.physical_anomaly_detected);

        // Case D: Screen off (dpms_on=false or brightness=0) -> NormalScreenOff, zero false positives
        for power in [
            DisplayPowerState {
                dpms_on: false,
                brightness: 1200,
            },
            DisplayPowerState {
                dpms_on: true,
                brightness: 0,
            },
        ] {
            let (r_off, _) = inspector
                .inspect(
                    30_000,
                    &dark_cam.as_pixel_frame(),
                    Some(&quad),
                    Some(&v0.as_pixel_frame()),
                    power,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(r_off.verdict, OpticalVerdict::NormalScreenOff);
            assert!(!r_off.physical_anomaly_detected);
        }
    }
}
