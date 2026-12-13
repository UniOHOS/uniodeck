//! Deterministic generator for `protocol/vectors/golden_frames.json` and `protocol/vectors/*.bin`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};
use uniodeck_proto::{
    AudioCodec, AvcMode, CapabilityItem, CapabilityManifest, ChannelId, ControlEnvelope,
    DPMS_PRIMARY_ON, DPMS_SECONDARY_ON, DeterministicNoiseInputs, DeterministicNoiseVector,
    DeviceSubstate, DeviceTier, DisplayId, FrameFlags, FrameHeader, HeartbeatPing, HeartbeatPong,
    Hello, InputEvent, LogEntry, LogLevel, LogSource, MAX_CONTROL_PAYLOAD, MAX_FRAME_PAYLOAD,
    MODIFIER_CTRL, MODIFIER_SHIFT, MUX_MAGIC, MUX_VERSION, MuxFrame, PrivacyState, StreamControl,
    TelemetrySnapshot, VideoCodec, decode_hex, encode_hex, encode_u16_be_frame,
    generate_deterministic_vector,
};

#[derive(Serialize)]
struct ValidFrameVector {
    name: String,
    bin_file: String,
    channel_id: u8,
    flags: u8,
    pts_us: u64,
    payload_len: usize,
    kind: String,
    wire_hex: String,
    payload_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_request_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_variant: Option<String>,
    decoded: Value,
}

#[derive(Serialize)]
struct InvalidFrameVector {
    name: String,
    bin_file: String,
    expected_error: String,
    wire_hex: String,
}

#[derive(Serialize)]
struct NoiseVectorBundle {
    #[serde(flatten)]
    vector: DeterministicNoiseVector,
    msg1_bin_file: String,
    msg2_bin_file: String,
    transport_i2r_bin_file: String,
    transport_r2i_bin_file: String,
    framed_i2r_bin_file: String,
    framed_r2i_bin_file: String,
    framed_i2r_hex: String,
    framed_r2i_hex: String,
}

#[derive(Serialize)]
struct GoldenVectorsDoc {
    schema_version: u32,
    protocol_version: u8,
    mux_magic_hex: String,
    priority_order: Vec<u8>,
    valid_frames: Vec<ValidFrameVector>,
    invalid_frames: Vec<InvalidFrameVector>,
    noise_ik: NoiseVectorBundle,
}

struct ValidFrameInput<'a> {
    name: &'a str,
    kind: &'a str,
    frame: &'a MuxFrame,
    control_request_id: Option<u32>,
    control_variant: Option<&'a str>,
    decoded: Value,
}

fn write_bin(dir: &Path, file_name: &str, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(dir.join(file_name), bytes)?;
    Ok(())
}

fn push_valid_frame(
    dir: &Path,
    out: &mut Vec<ValidFrameVector>,
    input: ValidFrameInput<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bin_file = format!("{}.bin", input.name);
    let wire = input.frame.encode()?;
    write_bin(dir, &bin_file, &wire)?;
    out.push(ValidFrameVector {
        name: input.name.to_owned(),
        bin_file,
        channel_id: input.frame.header.channel.as_u8(),
        flags: input.frame.header.flags.bits(),
        pts_us: input.frame.header.pts_us,
        payload_len: input.frame.payload.len(),
        kind: input.kind.to_owned(),
        wire_hex: encode_hex(&wire),
        payload_hex: encode_hex(&input.frame.payload),
        control_request_id: input.control_request_id,
        control_variant: input.control_variant.map(str::to_owned),
        decoded: input.decoded,
    });
    Ok(())
}

fn push_invalid_frame(
    dir: &Path,
    out: &mut Vec<InvalidFrameVector>,
    name: &str,
    expected_error: &str,
    wire: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let bin_file = format!("{name}.bin");
    write_bin(dir, &bin_file, wire)?;
    out.push(InvalidFrameVector {
        name: name.to_owned(),
        bin_file,
        expected_error: expected_error.to_owned(),
        wire_hex: encode_hex(wire),
    });
    Ok(())
}

fn clamped_seq(start: u8, last: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = start.wrapping_add(i as u8);
    }
    k[0] &= 248;
    k[31] = (last & 127) | 64;
    k
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vectors_dir = manifest_dir.join("../../protocol/vectors");
    fs::create_dir_all(&vectors_dir)?;

    let mut valid_frames = Vec::new();

    // 1. CH_CONTROL (0x00) Protobuf vectors
    let hello_env = ControlEnvelope::hello(
        1,
        Hello {
            protocol_version: 1,
            session_id: "session-golden-01".to_owned(),
            agent_version: "0.1.0".to_owned(),
            device_serial: "DEV-SIM-0001".to_owned(),
            tier: DeviceTier::TierPortable2a as i32,
            substate: DeviceSubstate::SubstateHmosOnline as i32,
            is_resume: false,
            conn_epoch: 1,
            resume_from_pts_us: 0,
        },
    );
    let hello_frame = hello_env.to_mux_frame(100_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_hello",
            kind: "control_protobuf",
            frame: &hello_frame,
            control_request_id: Some(1),
            control_variant: Some("hello"),
            decoded: serde_json::to_value(&hello_env)?,
        },
    )?;

    let ping_env = ControlEnvelope::ping(
        2,
        HeartbeatPing {
            seq: 42,
            host_ts_us: 1_765_317_000_000_000,
        },
    );
    let ping_frame = ping_env.to_mux_frame(200_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_ping",
            kind: "control_protobuf",
            frame: &ping_frame,
            control_request_id: Some(2),
            control_variant: Some("ping"),
            decoded: serde_json::to_value(&ping_env)?,
        },
    )?;

    let pong_env = ControlEnvelope::pong(
        2,
        HeartbeatPong {
            seq: 42,
            host_ts_us: 1_765_317_000_000_000,
            device_pts_us: 205_500,
        },
    );
    let pong_frame = pong_env.to_mux_frame(205_500)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_pong",
            kind: "control_protobuf",
            frame: &pong_frame,
            control_request_id: Some(2),
            control_variant: Some("pong"),
            decoded: serde_json::to_value(&pong_env)?,
        },
    )?;

    let stream_ctrl_env = ControlEnvelope::stream_control(
        3,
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
            allow_human_lockscreen_preview: None,
        },
    );
    let stream_ctrl_frame = stream_ctrl_env.to_mux_frame(300_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_stream_control",
            kind: "control_protobuf",
            frame: &stream_ctrl_frame,
            control_request_id: Some(3),
            control_variant: Some("stream_control"),
            decoded: serde_json::to_value(&stream_ctrl_env)?,
        },
    )?;

    let idr_env = ControlEnvelope::request_idr(4, 0);
    let idr_frame = idr_env.to_mux_frame(350_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_request_idr",
            kind: "control_protobuf",
            frame: &idr_frame,
            control_request_id: Some(4),
            control_variant: Some("request_idr"),
            decoded: serde_json::to_value(&idr_env)?,
        },
    )?;

    let privacy_env = ControlEnvelope::privacy_state(
        5,
        PrivacyState {
            blanked: true,
            flag_secure: false,
            lockscreen_active: true,
            password_input_focused: true,
            reason: "lockscreen_pin".to_owned(),
        },
    );
    let privacy_frame = privacy_env.to_mux_frame(400_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_privacy_state",
            kind: "control_protobuf",
            frame: &privacy_frame,
            control_request_id: Some(5),
            control_variant: Some("privacy_state"),
            decoded: serde_json::to_value(&privacy_env)?,
        },
    )?;

    let cap_env = ControlEnvelope::capabilities(
        6,
        CapabilityManifest {
            tier: DeviceTier::TierPortable2b as i32,
            display_primary: true,
            display_secondary: false,
            max_fps: 60,
            primary_width: 1440,
            primary_height: 3200,
            secondary_width: 0,
            secondary_height: 0,
            audio_loopback: false,
            input_uinput: false,
            utf8_ime: true,
            clipboard_bidi: true,
            atomic_privacy_blank: false,
            kmsg_pstore: false,
            avc_mode: AvcMode::Phase1Ledger as i32,
            details: vec![CapabilityItem {
                name: "secondary_display".to_owned(),
                available: false,
                reason: "not_connected".to_owned(),
            }],
        },
    );
    let cap_frame = cap_env.to_mux_frame(450_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch0_control_capabilities",
            kind: "control_protobuf",
            frame: &cap_frame,
            control_request_id: Some(6),
            control_variant: Some("capabilities"),
            decoded: serde_json::to_value(&cap_env)?,
        },
    )?;

    // 2. CH_VIDEO_PRIMARY (0x01): H.264 Annex-B IDR sample + 0-byte FLAG_PRIVACY_BLANK
    let h264_idr_payload: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1e, // minimal SPS stub
        0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80, // minimal PPS stub
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // minimal IDR slice stub
    ];
    let v1_idr = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::KEYFRAME,
        500_000,
        h264_idr_payload,
    )?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch1_video_primary_keyframe",
            kind: "video_primary",
            frame: &v1_idr,
            control_request_id: None,
            control_variant: None,
            decoded: json!({ "keyframe": true, "privacy_blank": false, "eos": false }),
        },
    )?;

    let v1_blank = MuxFrame::privacy_blank(ChannelId::VideoPrimary, 516_667)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch1_video_primary_privacy_blank",
            kind: "video_primary",
            frame: &v1_blank,
            control_request_id: None,
            control_variant: None,
            decoded: json!({ "keyframe": false, "privacy_blank": true, "eos": false }),
        },
    )?;

    // 3. CH_VIDEO_SECONDARY (0x02): P-frame + EOS marker
    let v2_pframe = MuxFrame::new(
        ChannelId::VideoSecondary,
        FrameFlags::NONE,
        600_000,
        vec![0x00, 0x00, 0x00, 0x01, 0x41, 0x9a, 0x01, 0x02],
    )?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch2_video_secondary_pframe",
            kind: "video_secondary",
            frame: &v2_pframe,
            control_request_id: None,
            control_variant: None,
            decoded: json!({ "keyframe": false, "privacy_blank": false, "eos": false }),
        },
    )?;

    let v2_eos = MuxFrame::eos(ChannelId::VideoSecondary, 616_667)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch2_video_secondary_eos",
            kind: "video_secondary",
            frame: &v2_eos,
            control_request_id: None,
            control_variant: None,
            decoded: json!({ "keyframe": false, "privacy_blank": false, "eos": true }),
        },
    )?;

    // 4. CH_AUDIO (0x03): PCM_S16LE_48K stereo samples (8 stereo frames = 32 bytes)
    let mut pcm_bytes = Vec::with_capacity(32);
    for sample_idx in 0i16..8i16 {
        let left = sample_idx * 1024;
        let right = -left;
        pcm_bytes.extend_from_slice(&left.to_le_bytes());
        pcm_bytes.extend_from_slice(&right.to_le_bytes());
    }
    let audio_frame = MuxFrame::new(ChannelId::Audio, FrameFlags::NONE, 700_000, pcm_bytes)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch3_audio_pcm48k",
            kind: "audio_pcm",
            frame: &audio_frame,
            control_request_id: None,
            control_variant: None,
            decoded: json!({ "sample_rate_hz": 48000, "channels": 2, "stereo_frames": 8 }),
        },
    )?;

    // 5. CH_INPUT (0x04): 24B LE touch & key & abort records
    let touch_ev = InputEvent::touch_down(DisplayId::Primary, 0, 720, 1600, 128);
    let touch_frame = touch_ev.to_mux_frame(800_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch4_input_touch_down",
            kind: "input_bin",
            frame: &touch_frame,
            control_request_id: None,
            control_variant: None,
            decoded: serde_json::to_value(touch_ev)?,
        },
    )?;

    let key_ev = InputEvent::key_down(
        DisplayId::Secondary,
        30,
        0x1e,
        MODIFIER_SHIFT | MODIFIER_CTRL,
    );
    let key_frame = key_ev.to_mux_frame(810_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch4_input_key_down",
            kind: "input_bin",
            frame: &key_frame,
            control_request_id: None,
            control_variant: None,
            decoded: serde_json::to_value(key_ev)?,
        },
    )?;

    let abort_ev = InputEvent::abort_all_touch(DisplayId::Primary);
    let abort_frame = abort_ev.to_mux_frame(820_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch4_input_abort_all_touch",
            kind: "input_bin",
            frame: &abort_frame,
            control_request_id: None,
            control_variant: None,
            decoded: serde_json::to_value(abort_ev)?,
        },
    )?;

    // 6. CH_LOGS (0x05): 12B LE subheader + UTF-8 text
    let log_entry = LogEntry::new(
        LogSource::Hilog,
        LogLevel::Warn,
        1_765_317_123_456,
        "window_manager: frame deadline missed (测试日志UTF8)",
    );
    let log_frame = log_entry.to_mux_frame(900_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch5_logs_hilog_utf8",
            kind: "logs_bin",
            frame: &log_frame,
            control_request_id: None,
            control_variant: None,
            decoded: serde_json::to_value(&log_entry)?,
        },
    )?;

    // 7. CH_TELEMETRY (0x06): 32B LE snapshot
    let telemetry = TelemetrySnapshot {
        battery_mv: 4215,
        current_ua: -412_000,
        temp_decidegc: 338,
        soc_pct: 84,
        dpms_flags: DPMS_PRIMARY_ON | DPMS_SECONDARY_ON,
        brightness_primary: 2048,
        fps_x10_primary: 1200,
        fps_x10_secondary: 600,
        pd_mv: 20_000,
        pd_ma: 4500,
        dropped_frames_total: 2,
    };
    let telemetry_frame = telemetry.to_mux_frame(1_000_000)?;
    push_valid_frame(
        &vectors_dir,
        &mut valid_frames,
        ValidFrameInput {
            name: "ch6_telemetry_snapshot",
            kind: "telemetry_bin",
            frame: &telemetry_frame,
            control_request_id: None,
            control_variant: None,
            decoded: serde_json::to_value(telemetry)?,
        },
    )?;

    // Invalid / rejected frame vectors
    let mut invalid_frames = Vec::new();
    let valid_base_hdr =
        FrameHeader::new(ChannelId::Control, FrameFlags::NONE, 0, 1234)?.encode()?;

    let mut bad_magic = valid_base_hdr;
    bad_magic[0] = 0x54;
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_magic",
        "invalid_magic",
        &bad_magic,
    )?;

    let mut bad_version = valid_base_hdr;
    bad_version[1] = 0x02;
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_version",
        "unsupported_version",
        &bad_version,
    )?;

    let mut bad_channel = valid_base_hdr;
    bad_channel[2] = 0x07;
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_channel",
        "unknown_channel",
        &bad_channel,
    )?;

    let mut reserved_flags_08 = valid_base_hdr;
    reserved_flags_08[3] = 0x08;
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_reserved_flags_0x08",
        "reserved_flags",
        &reserved_flags_08,
    )?;

    let mut reserved_flags_80 = valid_base_hdr;
    reserved_flags_80[3] = 0x80;
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_reserved_flags_0x80",
        "reserved_flags",
        &reserved_flags_80,
    )?;

    let mut control_over = valid_base_hdr;
    control_over[2] = ChannelId::Control.as_u8();
    control_over[4..8].copy_from_slice(&((MAX_CONTROL_PAYLOAD as u32) + 1).to_le_bytes());
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_control_over_16k",
        "payload_too_large",
        &control_over,
    )?;

    let mut media_over = valid_base_hdr;
    media_over[2] = ChannelId::VideoPrimary.as_u8();
    media_over[4..8].copy_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_le_bytes());
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_media_over_4m",
        "payload_too_large",
        &media_over,
    )?;

    let mut privacy_non_empty = Vec::with_capacity(20);
    let mut privacy_hdr = valid_base_hdr;
    privacy_hdr[2] = ChannelId::VideoPrimary.as_u8();
    privacy_hdr[3] = FrameFlags::PRIVACY_BLANK.bits();
    privacy_hdr[4..8].copy_from_slice(&4u32.to_le_bytes());
    privacy_non_empty.extend_from_slice(&privacy_hdr);
    privacy_non_empty.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_privacy_blank_non_empty",
        "privacy_blank_non_empty",
        &privacy_non_empty,
    )?;

    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_truncated_header",
        "truncated_header",
        &valid_base_hdr[..12],
    )?;

    let mut truncated_payload = Vec::with_capacity(24);
    let mut trunc_hdr = valid_base_hdr;
    trunc_hdr[2] = ChannelId::VideoPrimary.as_u8();
    trunc_hdr[4..8].copy_from_slice(&16u32.to_le_bytes());
    truncated_payload.extend_from_slice(&trunc_hdr);
    truncated_payload.extend_from_slice(&[0x11; 8]);
    push_invalid_frame(
        &vectors_dir,
        &mut invalid_frames,
        "invalid_truncated_payload",
        "truncated_payload",
        &truncated_payload,
    )?;

    // Deterministic Noise_IK vector carrying real encoded mux frames (ping I->R, pong R->I)
    let ping_wire = ping_frame.encode()?;
    let pong_wire = pong_frame.encode()?;
    let noise_inputs = DeterministicNoiseInputs {
        initiator_static_priv: clamped_seq(0x00, 0x5f),
        initiator_ephemeral_priv: clamped_seq(0x20, 0x7f),
        responder_static_priv: clamped_seq(0x40, 0x5f),
        responder_ephemeral_priv: clamped_seq(0x60, 0x7f),
        conn_epoch: 1,
        session_id: "session-golden-01",
        transport_i2r_plaintext: &ping_wire,
        transport_r2i_plaintext: &pong_wire,
    };
    let noise_vec = generate_deterministic_vector(&noise_inputs)?;

    let msg1_bytes = decode_hex(&noise_vec.msg1_wire_hex)?;
    let msg2_bytes = decode_hex(&noise_vec.msg2_wire_hex)?;
    let i2r_ct_bytes = decode_hex(&noise_vec.transport_i2r_ciphertext_hex)?;
    let r2i_ct_bytes = decode_hex(&noise_vec.transport_r2i_ciphertext_hex)?;
    let framed_i2r = encode_u16_be_frame(&i2r_ct_bytes)?;
    let framed_r2i = encode_u16_be_frame(&r2i_ct_bytes)?;

    write_bin(&vectors_dir, "noise_ik_msg1.bin", &msg1_bytes)?;
    write_bin(&vectors_dir, "noise_ik_msg2.bin", &msg2_bytes)?;
    write_bin(&vectors_dir, "noise_ik_transport_i2r.bin", &i2r_ct_bytes)?;
    write_bin(&vectors_dir, "noise_ik_transport_r2i.bin", &r2i_ct_bytes)?;
    write_bin(&vectors_dir, "noise_ik_framed_i2r.bin", &framed_i2r)?;
    write_bin(&vectors_dir, "noise_ik_framed_r2i.bin", &framed_r2i)?;

    let doc = GoldenVectorsDoc {
        schema_version: 1,
        protocol_version: MUX_VERSION,
        mux_magic_hex: format!("{MUX_MAGIC:02x}"),
        priority_order: ChannelId::PRIORITY_ORDER
            .iter()
            .map(|c| c.as_u8())
            .collect(),
        valid_frames,
        invalid_frames,
        noise_ik: NoiseVectorBundle {
            vector: noise_vec,
            msg1_bin_file: "noise_ik_msg1.bin".to_owned(),
            msg2_bin_file: "noise_ik_msg2.bin".to_owned(),
            transport_i2r_bin_file: "noise_ik_transport_i2r.bin".to_owned(),
            transport_r2i_bin_file: "noise_ik_transport_r2i.bin".to_owned(),
            framed_i2r_bin_file: "noise_ik_framed_i2r.bin".to_owned(),
            framed_r2i_bin_file: "noise_ik_framed_r2i.bin".to_owned(),
            framed_i2r_hex: encode_hex(&framed_i2r),
            framed_r2i_hex: encode_hex(&framed_r2i),
        },
    };

    let json_text = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    fs::write(vectors_dir.join("golden_frames.json"), json_text)?;
    println!(
        "GOLDEN_VECTORS_GENERATED valid={} invalid={} dir={}",
        doc.valid_frames.len(),
        doc.invalid_frames.len(),
        vectors_dir.display()
    );
    Ok(())
}
