//! UnioDeck unified host media engine:
//! - H.264 / H.265 Annex-B NAL parser, SPS resolution extractor, and pure-Rust decodable H.264 generator ([`annexb`])
//! - Unified ISO BMFF (`ftyp + moov + [moof + mdat]*`) 60-second `<= 96 MiB` compressed GOP ring ([`fmp4_ring`])
//! - Zero-byte `FLAG_PRIVACY_BLANK` clip splitter (`clip_01.mp4`, ...) + `redaction_timeline.json` + Tier 2A opt-in guard ([`privacy_splitter`])
//! - Tier 2A MJPEG passthrough and dynamic-downsampling ring with honest coverage reports ([`mjpeg_stream`])
//! - Telemetry-correlated low-false-positive visual anomaly detector ([`anomaly_visual`])
//! - Pure-Rust L3 perspective rectification & exposure-robust virtual-vs-physical inspection ([`physical_optical`])

pub mod annexb;
pub mod anomaly_visual;
pub mod fmp4_ring;
pub mod mjpeg_stream;
pub mod physical_optical;
pub mod privacy_splitter;

pub use annexb::{
    AnnexBError, FrameType, H264TestSampleGenerator, NalUnit, ParsedAccessUnit, SpsInfo,
    ebsp_to_rbsp, parse_access_unit, parse_h264_sps, parse_h265_sps, rbsp_to_ebsp,
    split_annexb_nals,
};
pub use anomaly_visual::{
    BLACK_DARK_RATIO_THRESHOLD, BLACK_MEAN_LUMA_THRESHOLD, BLACK_PIXEL_LUMA_THRESHOLD,
    DEFAULT_BLACK_DURATION_US, DEFAULT_FREEZE_DURATION_US, DisplayPowerState, PixelFormat,
    PixelFrame, VisualAnomaly, VisualAnomalyDetector, VisualDetectorConfig, VisualDetectorError,
    VisualFrameMetrics, VisualInspectionReport, VisualStatus,
};
pub use fmp4_ring::{
    CodecConfig, DEFAULT_FRAME_DURATION_TICKS, DEFAULT_MAX_RING_BYTES, DEFAULT_RING_WINDOW_US,
    ExportedMp4, Fmp4Error, Fmp4RingBuffer, Fmp4RingStats, GopEntry,
    LIVE_MSE_DEFAULT_FRAME_DURATION_TICKS, LIVE_MSE_MAX_FRAME_DURATION_TICKS,
    LIVE_MSE_MIN_FRAME_DURATION_TICKS, LiveMseMuxer, LiveMseOutput, RingPushOutput, StoredSample,
    VIDEO_TIMESCALE, build_init_segment, build_media_fragment, export_gops_to_mp4,
    format_avc1_codec_mime,
};
pub use mjpeg_stream::{
    DEFAULT_MAX_MJPEG_RING_BYTES, DEFAULT_MJPEG_WINDOW_US, MjpegCoverageReport, MjpegError,
    MjpegFrame, MjpegPushResult, MjpegRingBuffer, validate_jpeg,
};
pub use physical_optical::{
    DEFAULT_COMPARE_LONG_EDGE, DEFAULT_MIN_QUAD_AREA_RATIO, DEFAULT_OPTICAL_FREEZE_SUSTAIN_MS,
    Homography3x3, MAX_RECTIFY_DIMENSION, NormalizedPoint, OpticalComparisonMetrics,
    OpticalCornerQuad, OpticalDetectorConfig, OpticalError, OpticalInspectionMetrics,
    OpticalInspectionReport, OpticalVerdict, OwnedRgbFrame, PhysicalOpticalInspector,
    RectifiedFrame, compare_frames_exposure_robust, rectify_perspective_rgb888,
    solve_homography_4pt,
};
pub use privacy_splitter::{
    ExportedClipMeta, PrivacyAwareRingRecorder, PrivacySplitExportResult, PrivacySplitterError,
    REDACTION_TIMELINE_SCHEMA_VERSION, RecorderIngestOutcome, RedactedIntervalMeta,
    RedactionTimeline, RingRecordingPolicy,
};
