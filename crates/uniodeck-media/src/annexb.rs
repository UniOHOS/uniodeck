//! H.264 / H.265 Annex-B NAL parser, SPS resolution extractor, AVCC/HVCC length-prefix converter,
//! and a pure-Rust spec-compliant H.264 Constrained Baseline (I_PCM IDR + P_Skip) sample generator
//! whose output decodes cleanly through `ffmpeg -v error`.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uniodeck_proto::VideoCodec;

/// Errors returned while parsing Annex-B NAL streams, SPS headers, or generating test bitstreams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AnnexBError {
    #[error("empty Annex-B buffer or no NAL units found")]
    EmptyStream,

    #[error("unsupported video codec for Annex-B parsing: {0:?}")]
    UnsupportedCodec(VideoCodec),

    #[error("truncated NAL unit or bitstream while reading {context}")]
    TruncatedBitstream { context: &'static str },

    #[error("invalid Exp-Golomb code in {context}")]
    InvalidExpGolomb { context: &'static str },

    #[error("invalid video dimensions {width}x{height} (must be non-zero even integers)")]
    InvalidDimensions { width: u32, height: u32 },
}

/// Logical frame classification extracted from an Annex-B access unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameType {
    Idr,
    NonIdr,
    ParameterSetOnly,
    Other,
}

/// Single Annex-B NAL unit slice (excluding its 3-byte or 4-byte start code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NalUnit<'a> {
    pub codec: VideoCodec,
    pub nal_type: u8,
    pub start_code_len: usize,
    pub data: &'a [u8],
}

impl<'a> NalUnit<'a> {
    #[must_use]
    pub fn is_sps(&self) -> bool {
        match self.codec {
            VideoCodec::H264Annexb => self.nal_type == 7,
            VideoCodec::H265Annexb => self.nal_type == 33,
            _ => false,
        }
    }

    #[must_use]
    pub fn is_pps(&self) -> bool {
        match self.codec {
            VideoCodec::H264Annexb => self.nal_type == 8,
            VideoCodec::H265Annexb => self.nal_type == 34,
            _ => false,
        }
    }

    #[must_use]
    pub fn is_vps(&self) -> bool {
        self.codec == VideoCodec::H265Annexb && self.nal_type == 32
    }

    #[must_use]
    pub fn is_idr(&self) -> bool {
        match self.codec {
            VideoCodec::H264Annexb => self.nal_type == 5,
            VideoCodec::H265Annexb => matches!(self.nal_type, 19..=21),
            _ => false,
        }
    }

    #[must_use]
    pub fn is_vcl_slice(&self) -> bool {
        match self.codec {
            VideoCodec::H264Annexb => matches!(self.nal_type, 1..=5),
            VideoCodec::H265Annexb => self.nal_type <= 31,
            _ => false,
        }
    }

    #[must_use]
    pub fn is_aud(&self) -> bool {
        match self.codec {
            VideoCodec::H264Annexb => self.nal_type == 9,
            VideoCodec::H265Annexb => self.nal_type == 35,
            _ => false,
        }
    }
}

/// Decoded SPS header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpsInfo {
    pub codec: VideoCodec,
    pub profile_idc: u8,
    pub constraint_flags: u8,
    pub level_idc: u8,
    pub width: u32,
    pub height: u32,
}

/// Parsed video access unit ready for ISO BMFF framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAccessUnit {
    pub codec: VideoCodec,
    pub frame_type: FrameType,
    pub is_keyframe: bool,
    pub vps: Option<Vec<u8>>,
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
    pub sps_info: Option<SpsInfo>,
    /// 4-byte big-endian length-prefixed VCL/SEI NAL payload suitable for ISO BMFF `mdat`.
    pub avcc_sample: Vec<u8>,
    pub nal_types: Vec<u8>,
}

/// Splits an Annex-B byte buffer into individual NAL units (handling both `00 00 01` and `00 00 00 01`).
pub fn split_annexb_nals(codec: VideoCodec, data: &[u8]) -> Result<Vec<NalUnit<'_>>, AnnexBError> {
    if !matches!(codec, VideoCodec::H264Annexb | VideoCodec::H265Annexb) {
        return Err(AnnexBError::UnsupportedCodec(codec));
    }
    let mut positions: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                positions.push((i, 3));
                i += 3;
                continue;
            }
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                positions.push((i, 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    if positions.is_empty() {
        return Err(AnnexBError::EmptyStream);
    }

    let mut out = Vec::with_capacity(positions.len());
    for (idx, &(sc_pos, sc_len)) in positions.iter().enumerate() {
        let start = sc_pos + sc_len;
        let mut end = if idx + 1 < positions.len() {
            positions[idx + 1].0
        } else {
            data.len()
        };
        // Strip trailing zero padding bytes before the next start code.
        while end > start && data[end - 1] == 0 && idx + 1 < positions.len() {
            end -= 1;
        }
        if start >= end {
            continue;
        }
        let nal_slice = &data[start..end];
        let nal_type = match codec {
            VideoCodec::H264Annexb => nal_slice[0] & 0x1F,
            VideoCodec::H265Annexb => (nal_slice[0] >> 1) & 0x3F,
            _ => 0,
        };
        out.push(NalUnit {
            codec,
            nal_type,
            start_code_len: sc_len,
            data: nal_slice,
        });
    }

    if out.is_empty() {
        return Err(AnnexBError::EmptyStream);
    }
    Ok(out)
}

/// Removes H.264/H.265 emulation prevention bytes (`0x00 0x00 0x03 -> 0x00 0x00`).
#[must_use]
pub fn ebsp_to_rbsp(ebsp: &[u8]) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(ebsp.len());
    let mut zeros = 0usize;
    for &b in ebsp {
        if zeros == 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        rbsp.push(b);
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    rbsp
}

/// Inserts H.264/H.265 emulation prevention bytes into `rbsp` after `nal_header`.
#[must_use]
pub fn rbsp_to_ebsp(nal_header: u8, rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + rbsp.len() + rbsp.len() / 64);
    out.push(nal_header);
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros == 2 && b <= 0x03 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bit(&mut self, ctx: &'static str) -> Result<u32, AnnexBError> {
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        let Some(&b) = self.bytes.get(byte_idx) else {
            return Err(AnnexBError::TruncatedBitstream { context: ctx });
        };
        self.bit_pos += 1;
        Ok(u32::from((b >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: u8, ctx: &'static str) -> Result<u32, AnnexBError> {
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit(ctx)?;
        }
        Ok(val)
    }

    fn skip_bits(&mut self, n: usize, ctx: &'static str) -> Result<(), AnnexBError> {
        let next = self
            .bit_pos
            .checked_add(n)
            .ok_or(AnnexBError::TruncatedBitstream { context: ctx })?;
        if next > self.bytes.len() * 8 {
            return Err(AnnexBError::TruncatedBitstream { context: ctx });
        }
        self.bit_pos = next;
        Ok(())
    }

    fn read_ue(&mut self, ctx: &'static str) -> Result<u32, AnnexBError> {
        let mut zeros = 0u8;
        while self.read_bit(ctx)? == 0 {
            zeros += 1;
            if zeros > 31 {
                return Err(AnnexBError::InvalidExpGolomb { context: ctx });
            }
        }
        if zeros == 0 {
            return Ok(0);
        }
        let suffix = self.read_bits(zeros, ctx)?;
        let base = 1u32
            .checked_shl(u32::from(zeros))
            .ok_or(AnnexBError::InvalidExpGolomb { context: ctx })?;
        Ok((base - 1).saturating_add(suffix))
    }

    fn read_se(&mut self, ctx: &'static str) -> Result<i32, AnnexBError> {
        let code = self.read_ue(ctx)?;
        let mag = i32::try_from(code.div_ceil(2))
            .map_err(|_| AnnexBError::InvalidExpGolomb { context: ctx })?;
        if code % 2 == 0 { Ok(-mag) } else { Ok(mag) }
    }
}

/// Parses an H.264 SPS NAL unit (including its 1-byte NAL header `0x67`) to extract profile, level,
/// and exact cropped resolution.
pub fn parse_h264_sps(nal_data: &[u8]) -> Result<SpsInfo, AnnexBError> {
    if nal_data.len() < 4 {
        return Err(AnnexBError::TruncatedBitstream {
            context: "h264_sps_header",
        });
    }
    let rbsp = ebsp_to_rbsp(&nal_data[1..]);
    let mut r = BitReader::new(&rbsp);

    let profile_idc = u8::try_from(r.read_bits(8, "profile_idc")?).unwrap_or(0);
    let constraint_flags = u8::try_from(r.read_bits(8, "constraint_flags")?).unwrap_or(0);
    let level_idc = u8::try_from(r.read_bits(8, "level_idc")?).unwrap_or(0);
    let _sps_id = r.read_ue("sps_id")?;

    let mut chroma_format_idc = 1u32;
    let mut separate_colour_plane_flag = 0u32;

    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma_format_idc = r.read_ue("chroma_format_idc")?;
        if chroma_format_idc == 3 {
            separate_colour_plane_flag = r.read_bit("separate_colour_plane_flag")?;
        }
        let _bit_depth_luma = r.read_ue("bit_depth_luma")?;
        let _bit_depth_chroma = r.read_ue("bit_depth_chroma")?;
        let _qpprime_y_zero = r.read_bit("qpprime_y_zero")?;
        let seq_scaling_matrix_present = r.read_bit("seq_scaling_matrix_present")?;
        if seq_scaling_matrix_present != 0 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for idx in 0..count {
                let present = r.read_bit("seq_scaling_list_present")?;
                if present != 0 {
                    let size = if idx < 6 { 16 } else { 64 };
                    skip_h264_scaling_list(&mut r, size)?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = r.read_ue("log2_max_frame_num_minus4")?;
    let pic_order_cnt_type = r.read_ue("pic_order_cnt_type")?;
    if pic_order_cnt_type == 0 {
        let _log2_max_poc = r.read_ue("log2_max_pic_order_cnt_lsb_minus4")?;
    } else if pic_order_cnt_type == 1 {
        let _delta_pic_order = r.read_bit("delta_pic_order_always_zero")?;
        let _offset_non_ref = r.read_se("offset_for_non_ref_pic")?;
        let _offset_t2b = r.read_se("offset_for_top_to_bottom_field")?;
        let num_ref_in_cycle = r.read_ue("num_ref_frames_in_poc_cycle")?;
        for _ in 0..num_ref_in_cycle {
            let _ = r.read_se("offset_for_ref_frame")?;
        }
    }

    let _max_num_ref_frames = r.read_ue("max_num_ref_frames")?;
    let _gaps_allowed = r.read_bit("gaps_in_frame_num_allowed")?;
    let pic_width_in_mbs_minus1 = r.read_ue("pic_width_in_mbs_minus1")?;
    let pic_height_in_map_units_minus1 = r.read_ue("pic_height_in_map_units_minus1")?;
    let frame_mbs_only_flag = r.read_bit("frame_mbs_only_flag")?;
    if frame_mbs_only_flag == 0 {
        let _mb_adaptive = r.read_bit("mb_adaptive_frame_field_flag")?;
    }
    let _direct_8x8 = r.read_bit("direct_8x8_inference_flag")?;
    let frame_cropping_flag = r.read_bit("frame_cropping_flag")?;

    let (crop_left, crop_right, crop_top, crop_bottom) = if frame_cropping_flag != 0 {
        (
            r.read_ue("crop_left")?,
            r.read_ue("crop_right")?,
            r.read_ue("crop_top")?,
            r.read_ue("crop_bottom")?,
        )
    } else {
        (0, 0, 0, 0)
    };

    let (crop_unit_x, crop_unit_y) = if separate_colour_plane_flag == 1 || chroma_format_idc == 0 {
        (1u32, 2u32 - frame_mbs_only_flag)
    } else {
        let sub_width_c = if chroma_format_idc == 1 || chroma_format_idc == 2 {
            2u32
        } else {
            1u32
        };
        let sub_height_c = if chroma_format_idc == 1 { 2u32 } else { 1u32 };
        (sub_width_c, sub_height_c * (2u32 - frame_mbs_only_flag))
    };

    let raw_w = (pic_width_in_mbs_minus1 + 1).saturating_mul(16);
    let raw_h = (pic_height_in_map_units_minus1 + 1)
        .saturating_mul(16)
        .saturating_mul(2u32 - frame_mbs_only_flag);
    let width = raw_w.saturating_sub((crop_left + crop_right).saturating_mul(crop_unit_x));
    let height = raw_h.saturating_sub((crop_top + crop_bottom).saturating_mul(crop_unit_y));

    if width == 0 || height == 0 {
        return Err(AnnexBError::InvalidDimensions { width, height });
    }

    Ok(SpsInfo {
        codec: VideoCodec::H264Annexb,
        profile_idc,
        constraint_flags,
        level_idc,
        width,
        height,
    })
}

fn skip_h264_scaling_list(r: &mut BitReader<'_>, size: usize) -> Result<(), AnnexBError> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size {
        if next_scale != 0 {
            let delta = r.read_se("delta_scale")?;
            next_scale = (last_scale + delta + 256) % 256;
        }
        if next_scale != 0 {
            last_scale = next_scale;
        }
    }
    Ok(())
}

/// Parses an H.265/HEVC SPS NAL unit (including its 2-byte NAL header) to extract profile, level,
/// and exact cropped resolution.
pub fn parse_h265_sps(nal_data: &[u8]) -> Result<SpsInfo, AnnexBError> {
    if nal_data.len() < 16 {
        return Err(AnnexBError::TruncatedBitstream {
            context: "h265_sps_header",
        });
    }
    let rbsp = ebsp_to_rbsp(&nal_data[2..]);
    let mut r = BitReader::new(&rbsp);

    let _vps_id = r.read_bits(4, "sps_video_parameter_set_id")?;
    let max_sub_layers_minus1 = r.read_bits(3, "sps_max_sub_layers_minus1")?;
    let _temporal_id_nesting = r.read_bit("sps_temporal_id_nesting_flag")?;

    // profile_tier_level(1, max_sub_layers_minus1)
    let _general_profile_space = r.read_bits(2, "general_profile_space")?;
    let _general_tier_flag = r.read_bit("general_tier_flag")?;
    let profile_idc = u8::try_from(r.read_bits(5, "general_profile_idc")?).unwrap_or(0);
    r.skip_bits(32, "general_profile_compatibility_flags")?;
    r.skip_bits(48, "general_constraint_indicator_flags")?;
    let level_idc = u8::try_from(r.read_bits(8, "general_level_idc")?).unwrap_or(0);

    let mut sub_profile_present = Vec::new();
    let mut sub_level_present = Vec::new();
    for _ in 0..max_sub_layers_minus1 {
        sub_profile_present.push(r.read_bit("sub_layer_profile_present_flag")? != 0);
        sub_level_present.push(r.read_bit("sub_layer_level_present_flag")? != 0);
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.skip_bits(2, "reserved_zero_2bits")?;
        }
    }
    for i in 0..sub_profile_present.len() {
        if sub_profile_present[i] {
            r.skip_bits(88, "sub_layer_profile")?;
        }
        if sub_level_present[i] {
            r.skip_bits(8, "sub_layer_level")?;
        }
    }

    let _sps_id = r.read_ue("sps_seq_parameter_set_id")?;
    let chroma_format_idc = r.read_ue("chroma_format_idc")?;
    if chroma_format_idc == 3 {
        let _sep = r.read_bit("separate_colour_plane_flag")?;
    }
    let pic_width = r.read_ue("pic_width_in_luma_samples")?;
    let pic_height = r.read_ue("pic_height_in_luma_samples")?;
    let conf_win = r.read_bit("conformance_window_flag")?;
    let (left, right, top, bottom) = if conf_win != 0 {
        (
            r.read_ue("conf_win_left_offset")?,
            r.read_ue("conf_win_right_offset")?,
            r.read_ue("conf_win_top_offset")?,
            r.read_ue("conf_win_bottom_offset")?,
        )
    } else {
        (0, 0, 0, 0)
    };

    let sub_w = if chroma_format_idc == 1 || chroma_format_idc == 2 {
        2u32
    } else {
        1u32
    };
    let sub_h = if chroma_format_idc == 1 { 2u32 } else { 1u32 };
    let width = pic_width.saturating_sub((left + right).saturating_mul(sub_w));
    let height = pic_height.saturating_sub((top + bottom).saturating_mul(sub_h));
    if width == 0 || height == 0 {
        return Err(AnnexBError::InvalidDimensions { width, height });
    }

    Ok(SpsInfo {
        codec: VideoCodec::H265Annexb,
        profile_idc,
        constraint_flags: 0,
        level_idc,
        width,
        height,
    })
}

/// Parses an Annex-B access unit into parameter sets, frame classification, SPS info, and
/// 4-byte length-prefixed AVCC/HVCC sample payload suitable for ISO BMFF `mdat`.
pub fn parse_access_unit(
    codec: VideoCodec,
    annexb: &[u8],
) -> Result<ParsedAccessUnit, AnnexBError> {
    let nals = split_annexb_nals(codec, annexb)?;
    let mut vps = None;
    let mut sps = None;
    let mut pps = None;
    let mut sps_info = None;
    let mut has_idr = false;
    let mut has_non_idr = false;
    let mut avcc_sample = Vec::with_capacity(annexb.len());
    let mut nal_types = Vec::with_capacity(nals.len());

    for nal in nals {
        nal_types.push(nal.nal_type);
        if nal.is_vps() {
            vps = Some(nal.data.to_vec());
            continue;
        }
        if nal.is_sps() {
            sps = Some(nal.data.to_vec());
            sps_info = match codec {
                VideoCodec::H264Annexb => parse_h264_sps(nal.data).ok(),
                VideoCodec::H265Annexb => parse_h265_sps(nal.data).ok(),
                _ => None,
            };
            continue;
        }
        if nal.is_pps() {
            pps = Some(nal.data.to_vec());
            continue;
        }
        if nal.is_aud() {
            continue;
        }
        if nal.is_idr() {
            has_idr = true;
        } else if nal.is_vcl_slice() {
            has_non_idr = true;
        }
        let len_u32 = u32::try_from(nal.data.len()).unwrap_or(u32::MAX);
        avcc_sample.extend_from_slice(&len_u32.to_be_bytes());
        avcc_sample.extend_from_slice(nal.data);
    }

    let frame_type = if has_idr {
        FrameType::Idr
    } else if has_non_idr {
        FrameType::NonIdr
    } else if sps.is_some() || pps.is_some() || vps.is_some() {
        FrameType::ParameterSetOnly
    } else {
        FrameType::Other
    };

    Ok(ParsedAccessUnit {
        codec,
        frame_type,
        is_keyframe: has_idr,
        vps,
        sps,
        pps,
        sps_info,
        avcc_sample,
        nal_types,
    })
}

struct BitWriter {
    bytes: Vec<u8>,
    cur_byte: u8,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            cur_byte: 0,
            bit_count: 0,
        }
    }

    fn write_bit(&mut self, bit: bool) {
        self.cur_byte = (self.cur_byte << 1) | u8::from(bit);
        self.bit_count += 1;
        if self.bit_count == 8 {
            self.bytes.push(self.cur_byte);
            self.cur_byte = 0;
            self.bit_count = 0;
        }
    }

    fn write_bits(&mut self, val: u32, count: u8) {
        for shift in (0..count).rev() {
            self.write_bit(((val >> shift) & 1) != 0);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = val.saturating_add(1);
        let leading_zeros = u8::try_from(31 - code_num.leading_zeros()).unwrap_or(0);
        for _ in 0..leading_zeros {
            self.write_bit(false);
        }
        self.write_bits(code_num, leading_zeros + 1);
    }

    fn write_se(&mut self, val: i32) {
        let code_num = if val <= 0 {
            u32::try_from(val.saturating_neg().saturating_mul(2)).unwrap_or(0)
        } else {
            u32::try_from(val.saturating_mul(2).saturating_sub(1)).unwrap_or(0)
        };
        self.write_ue(code_num);
    }

    fn align_zero_bits(&mut self) {
        while self.bit_count != 0 {
            self.write_bit(false);
        }
    }

    fn write_raw_bytes_aligned(&mut self, data: &[u8]) {
        self.align_zero_bits();
        self.bytes.extend_from_slice(data);
    }

    fn write_rbsp_trailing_bits(&mut self) {
        self.write_bit(true);
        self.align_zero_bits();
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Pure-Rust generator of 100% standards-compliant H.264 Constrained Baseline Annex-B frames
/// (SPS + PPS + I_PCM IDR keyframes + P_Skip predicted frames).
///
/// Produces genuine decodable H.264 streams verified by `ffmpeg -v error -i <mp4> -f null -`
/// without invoking external encoder binaries.
#[derive(Debug, Clone)]
pub struct H264TestSampleGenerator {
    width: u32,
    height: u32,
    mb_w: u32,
    mb_h: u32,
    sps_nal: Vec<u8>,
    pps_nal: Vec<u8>,
    next_idr_pic_id: u32,
    frame_num_in_gop: u32,
}

impl H264TestSampleGenerator {
    /// Creates a generator for `width x height` (both must be non-zero even dimensions).
    pub fn new(width: u32, height: u32) -> Result<Self, AnnexBError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(AnnexBError::InvalidDimensions { width, height });
        }
        let mb_w = width.div_ceil(16);
        let mb_h = height.div_ceil(16);
        let sps_nal = build_baseline_sps(width, height, mb_w, mb_h);
        let pps_nal = build_baseline_pps();
        Ok(Self {
            width,
            height,
            mb_w,
            mb_h,
            sps_nal,
            pps_nal,
            next_idr_pic_id: 0,
            frame_num_in_gop: 0,
        })
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub fn sps_nal(&self) -> &[u8] {
        &self.sps_nal
    }

    #[must_use]
    pub fn pps_nal(&self) -> &[u8] {
        &self.pps_nal
    }

    /// Generates an Annex-B IDR keyframe (inline SPS + PPS + I_PCM IDR slice) filled with solid `(y, cb, cr)`.
    #[must_use]
    pub fn generate_idr_annexb(&mut self, y: u8, cb: u8, cr: u8) -> Vec<u8> {
        let idr_id = self.next_idr_pic_id;
        self.next_idr_pic_id = (self.next_idr_pic_id + 1) & 1;
        self.frame_num_in_gop = 1;

        let idr_nal = build_ipcm_idr_slice(self.mb_w, self.mb_h, idr_id, y, cb, cr);
        let mut out =
            Vec::with_capacity(12 + self.sps_nal.len() + self.pps_nal.len() + idr_nal.len());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&self.sps_nal);
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&self.pps_nal);
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&idr_nal);
        out
    }

    /// Generates a legal Annex-B P_Skip reference slice advancing `frame_num` mod 16.
    #[must_use]
    pub fn generate_p_frame_annexb(&mut self) -> Vec<u8> {
        let frame_num = self.frame_num_in_gop & 0x0F;
        self.frame_num_in_gop = self.frame_num_in_gop.wrapping_add(1);
        let p_nal = build_pskip_slice(self.mb_w * self.mb_h, frame_num);
        let mut out = Vec::with_capacity(4 + p_nal.len());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&p_nal);
        out
    }
}

fn build_baseline_sps(width: u32, height: u32, mb_w: u32, mb_h: u32) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.write_bits(66, 8); // profile_idc = Constrained Baseline
    w.write_bits(0xC0, 8); // constraint_set0=1, constraint_set1=1
    w.write_bits(30, 8); // level_idc = 3.0
    w.write_ue(0); // seq_parameter_set_id = 0
    w.write_ue(0); // log2_max_frame_num_minus4 = 0 (4-bit frame_num)
    w.write_ue(2); // pic_order_cnt_type = 2
    w.write_ue(1); // max_num_ref_frames = 1
    w.write_bit(false); // gaps_in_frame_num_value_allowed_flag = 0
    w.write_ue(mb_w - 1);
    w.write_ue(mb_h - 1);
    w.write_bit(true); // frame_mbs_only_flag = 1
    w.write_bit(false); // direct_8x8_inference_flag = 0

    let padded_w = mb_w * 16;
    let padded_h = mb_h * 16;
    if padded_w != width || padded_h != height {
        w.write_bit(true); // frame_cropping_flag = 1
        w.write_ue(0); // crop_left
        w.write_ue((padded_w - width) / 2); // crop_right (4:2:0 crop_unit_x = 2)
        w.write_ue(0); // crop_top
        w.write_ue((padded_h - height) / 2); // crop_bottom (4:2:0 crop_unit_y = 2)
    } else {
        w.write_bit(false);
    }
    w.write_bit(false); // vui_parameters_present_flag = 0
    w.write_rbsp_trailing_bits();
    rbsp_to_ebsp(0x67, &w.into_bytes())
}

fn build_baseline_pps() -> Vec<u8> {
    let mut w = BitWriter::new();
    w.write_ue(0); // pic_parameter_set_id
    w.write_ue(0); // seq_parameter_set_id
    w.write_bit(false); // entropy_coding_mode_flag = 0 (CAVLC)
    w.write_bit(false); // bottom_field_pic_order_in_frame_present_flag = 0
    w.write_ue(0); // num_slice_groups_minus1 = 0
    w.write_ue(0); // num_ref_idx_l0_default_active_minus1 = 0
    w.write_ue(0); // num_ref_idx_l1_default_active_minus1 = 0
    w.write_bit(false); // weighted_pred_flag = 0
    w.write_bits(0, 2); // weighted_bipred_idc = 0
    w.write_se(0); // pic_init_qp_minus26
    w.write_se(0); // pic_init_qs_minus26
    w.write_se(0); // chroma_qp_index_offset
    w.write_bit(false); // deblocking_filter_control_present_flag = 0
    w.write_bit(false); // constrained_intra_pred_flag = 0
    w.write_bit(false); // redundant_pic_cnt_present_flag = 0
    w.write_rbsp_trailing_bits();
    rbsp_to_ebsp(0x68, &w.into_bytes())
}

fn build_ipcm_idr_slice(mb_w: u32, mb_h: u32, idr_pic_id: u32, y: u8, cb: u8, cr: u8) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.write_ue(0); // first_mb_in_slice
    w.write_ue(7); // slice_type = I (all-I)
    w.write_ue(0); // pic_parameter_set_id
    w.write_bits(0, 4); // frame_num = 0 (mandatory for IDR)
    w.write_ue(idr_pic_id); // idr_pic_id
    w.write_bit(false); // no_output_of_prior_pics_flag
    w.write_bit(false); // long_term_reference_flag
    w.write_se(0); // slice_qp_delta = 0

    let y_block = [y; 256];
    let cb_block = [cb; 64];
    let cr_block = [cr; 64];
    let total_mbs = mb_w * mb_h;
    for _ in 0..total_mbs {
        w.write_ue(25); // mb_type = I_PCM in I-slice
        w.write_raw_bytes_aligned(&y_block);
        w.write_raw_bytes_aligned(&cb_block);
        w.write_raw_bytes_aligned(&cr_block);
    }
    w.write_rbsp_trailing_bits();
    rbsp_to_ebsp(0x65, &w.into_bytes())
}

fn build_pskip_slice(total_mbs: u32, frame_num: u32) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.write_ue(0); // first_mb_in_slice
    w.write_ue(0); // slice_type = P
    w.write_ue(0); // pic_parameter_set_id
    w.write_bits(frame_num & 0x0F, 4); // frame_num
    w.write_bit(false); // num_ref_idx_active_override_flag
    w.write_bit(false); // ref_pic_list_modification_flag_l0
    w.write_bit(false); // adaptive_ref_pic_marking_mode_flag (nal_ref_idc != 0)
    w.write_se(0); // slice_qp_delta
    w.write_ue(total_mbs); // mb_skip_run = all macroblocks skipped
    w.write_rbsp_trailing_bits();
    rbsp_to_ebsp(0x41, &w.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_generated_h264_sps_pps_idr_and_p_frames_with_exact_dimensions() {
        let mut sample_gen = H264TestSampleGenerator::new(160, 90).unwrap();
        let idr_bytes = sample_gen.generate_idr_annexb(128, 128, 128);
        let p_bytes = sample_gen.generate_p_frame_annexb();

        let idr_au = parse_access_unit(VideoCodec::H264Annexb, &idr_bytes).unwrap();
        assert_eq!(idr_au.frame_type, FrameType::Idr);
        assert!(idr_au.is_keyframe);
        assert!(idr_au.sps.is_some());
        assert!(idr_au.pps.is_some());
        let sps_info = idr_au.sps_info.unwrap();
        assert_eq!(sps_info.profile_idc, 66);
        assert_eq!(sps_info.width, 160);
        assert_eq!(sps_info.height, 90);
        assert!(!idr_au.avcc_sample.is_empty());

        let p_au = parse_access_unit(VideoCodec::H264Annexb, &p_bytes).unwrap();
        assert_eq!(p_au.frame_type, FrameType::NonIdr);
        assert!(!p_au.is_keyframe);
        assert!(p_au.sps.is_none());
        assert!(!p_au.avcc_sample.is_empty());
    }

    #[test]
    fn handles_3_byte_and_4_byte_start_codes_and_ebsp_roundtrip() {
        let raw_rbsp = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x03, 0xAA, 0x00, 0x00, 0x00];
        let ebsp = rbsp_to_ebsp(0x65, &raw_rbsp);
        assert_eq!(ebsp_to_rbsp(&ebsp[1..]), raw_rbsp);

        let mixed = [
            0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80, // 3-byte start code PPS
            0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22, // 4-byte start code P-slice
        ];
        let nals = split_annexb_nals(VideoCodec::H264Annexb, &mixed).unwrap();
        assert_eq!(nals.len(), 2);
        assert_eq!(nals[0].start_code_len, 3);
        assert_eq!(nals[0].nal_type, 8);
        assert_eq!(nals[1].start_code_len, 4);
        assert_eq!(nals[1].nal_type, 1);
    }

    #[test]
    fn splits_h265_annexb_nals_and_parses_h265_sps_dimensions() {
        // Synthesize a minimal H.265 SPS RBSP for 1920x1080 (cropped from 1920x1088).
        let mut w = BitWriter::new();
        w.write_bits(0, 4); // sps_video_parameter_set_id
        w.write_bits(0, 3); // sps_max_sub_layers_minus1 = 0
        w.write_bit(true); // sps_temporal_id_nesting_flag
        // profile_tier_level(1, 0): 88 bits total
        w.write_bits(0, 2); // general_profile_space
        w.write_bit(false); // general_tier_flag
        w.write_bits(1, 5); // general_profile_idc = Main (1)
        w.write_bits(0x6000_0000, 32); // profile_compatibility_flags
        w.write_bits(0, 24); // constraint_indicator_flags high
        w.write_bits(0, 24); // constraint_indicator_flags low
        w.write_bits(120, 8); // general_level_idc = 4.0
        w.write_ue(0); // sps_seq_parameter_set_id
        w.write_ue(1); // chroma_format_idc = 4:2:0
        w.write_ue(1920); // pic_width_in_luma_samples
        w.write_ue(1088); // pic_height_in_luma_samples
        w.write_bit(true); // conformance_window_flag
        w.write_ue(0); // left
        w.write_ue(0); // right
        w.write_ue(0); // top
        w.write_ue(4); // bottom (4 * sub_h(2) = 8 -> 1088 - 8 = 1080)
        w.write_rbsp_trailing_bits();

        // H.265 SPS NAL header: forbidden(0), type=33 (0x42), layer_id=0, tid=1 -> [0x42, 0x01]
        let mut sps_nal = vec![0x42, 0x01];
        sps_nal.extend_from_slice(&rbsp_to_ebsp(0x00, &w.into_bytes())[1..]);

        let mut annexb = Vec::new();
        annexb.extend_from_slice(&[0, 0, 0, 1, 0x40, 0x01, 0x0C]); // VPS (type 32)
        annexb.extend_from_slice(&[0, 0, 0, 1]);
        annexb.extend_from_slice(&sps_nal); // SPS (type 33)
        annexb.extend_from_slice(&[0, 0, 0, 1, 0x44, 0x01, 0xC0]); // PPS (type 34)
        annexb.extend_from_slice(&[0, 0, 0, 1, 0x26, 0x01, 0xAF]); // IDR_W_RADL (type 19)

        let au = parse_access_unit(VideoCodec::H265Annexb, &annexb).unwrap();
        assert_eq!(au.frame_type, FrameType::Idr);
        assert!(au.is_keyframe);
        assert!(au.vps.is_some());
        assert!(au.sps.is_some());
        assert!(au.pps.is_some());
        let info = au.sps_info.unwrap();
        assert_eq!(info.codec, VideoCodec::H265Annexb);
        assert_eq!(info.profile_idc, 1);
        assert_eq!(info.width, 1920);
        assert_eq!(info.height, 1080);
    }
}
