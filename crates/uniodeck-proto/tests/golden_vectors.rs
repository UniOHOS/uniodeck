//! Cross-language golden vector verification tests against `protocol/vectors/`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use bytes::BytesMut;
use serde::Deserialize;
use serde_json::Value;
use uniodeck_proto::{
    ChannelId, ControlEnvelope, DeterministicNoiseVector, FrameError, FrameFlags, FrameHeader,
    HandshakePayload, InputEvent, LogEntry, MUX_MAGIC, MUX_VERSION, MuxFrame, NoiseError,
    NoiseInitiator, NoiseResponder, SessionCommitTracker, TelemetrySnapshot, TofuAllowlist,
    control_envelope, decode_hex, decode_u16_be_exact, encode_hex, encode_u16_be_frame,
    verify_deterministic_vector,
};

#[derive(Deserialize)]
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
    control_request_id: Option<u32>,
    control_variant: Option<String>,
    decoded: Value,
}

#[derive(Deserialize)]
struct InvalidFrameVector {
    name: String,
    bin_file: String,
    expected_error: String,
    wire_hex: String,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
struct GoldenVectorsDoc {
    schema_version: u32,
    protocol_version: u8,
    mux_magic_hex: String,
    priority_order: Vec<u8>,
    valid_frames: Vec<ValidFrameVector>,
    invalid_frames: Vec<InvalidFrameVector>,
    noise_ik: NoiseVectorBundle,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../protocol/vectors")
}

fn load_golden_doc() -> GoldenVectorsDoc {
    let raw = fs::read_to_string(vectors_dir().join("golden_frames.json"))
        .expect("read golden_frames.json");
    serde_json::from_str(&raw).expect("parse golden_frames.json")
}

#[test]
fn golden_valid_frames_cover_all_7_channels_and_roundtrip_exactly() {
    let dir = vectors_dir();
    let doc = load_golden_doc();
    assert_eq!(doc.schema_version, 1);
    assert_eq!(doc.protocol_version, MUX_VERSION);
    assert_eq!(doc.mux_magic_hex, format!("{MUX_MAGIC:02x}"));
    assert_eq!(
        doc.priority_order,
        ChannelId::PRIORITY_ORDER
            .iter()
            .map(|c| c.as_u8())
            .collect::<Vec<_>>()
    );

    let mut seen_channels = HashSet::new();
    for item in &doc.valid_frames {
        let bin_bytes = fs::read(dir.join(&item.bin_file)).unwrap();
        let hex_bytes = decode_hex(&item.wire_hex).unwrap();
        assert_eq!(
            bin_bytes, hex_bytes,
            "bin file mismatch for valid frame {}",
            item.name
        );

        let frame = MuxFrame::decode(&bin_bytes).unwrap();
        assert_eq!(frame.header.channel.as_u8(), item.channel_id);
        assert_eq!(frame.header.flags.bits(), item.flags);
        assert_eq!(frame.header.pts_us, item.pts_us);
        assert_eq!(frame.payload.len(), item.payload_len);
        assert_eq!(encode_hex(&frame.payload), item.payload_hex);
        assert_eq!(frame.encode().unwrap(), bin_bytes);

        seen_channels.insert(frame.header.channel);

        match item.kind.as_str() {
            "control_protobuf" => {
                let env = ControlEnvelope::from_mux_frame(&frame).unwrap();
                assert_eq!(Some(env.request_id), item.control_request_id);
                let variant_name = match env.payload.as_ref().unwrap() {
                    control_envelope::Payload::Hello(_) => "hello",
                    control_envelope::Payload::Capabilities(_) => "capabilities",
                    control_envelope::Payload::PairUsbTofu(_) => "pair_usb_tofu",
                    control_envelope::Payload::NetworkEndpoints(_) => "network_endpoints",
                    control_envelope::Payload::Ping(_) => "ping",
                    control_envelope::Payload::Pong(_) => "pong",
                    control_envelope::Payload::StreamControl(_) => "stream_control",
                    control_envelope::Payload::RequestIdr(_) => "request_idr",
                    control_envelope::Payload::PrivacyState(_) => "privacy_state",
                    control_envelope::Payload::Utf8TextCommit(_) => "utf8_text_commit",
                    control_envelope::Payload::ClipboardSync(_) => "clipboard_sync",
                    control_envelope::Payload::UiTreeChunk(_) => "ui_tree_chunk",
                    control_envelope::Payload::ShutdownAgent(_) => "shutdown_agent",
                    control_envelope::Payload::ErrorReport(_) => "error_report",
                };
                assert_eq!(Some(variant_name), item.control_variant.as_deref());
                let reencoded = env.to_mux_frame(item.pts_us).unwrap();
                assert_eq!(reencoded.encode().unwrap(), bin_bytes);
                assert_eq!(serde_json::to_value(&env).unwrap(), item.decoded);
            }
            "input_bin" => {
                let ev = InputEvent::decode(&frame.payload).unwrap();
                assert_eq!(ev.encode().unwrap().as_slice(), frame.payload.as_ref());
                assert_eq!(serde_json::to_value(ev).unwrap(), item.decoded);
            }
            "logs_bin" => {
                let entry = LogEntry::decode(&frame.payload).unwrap();
                assert_eq!(entry.encode().unwrap().as_slice(), frame.payload.as_ref());
                assert_eq!(serde_json::to_value(&entry).unwrap(), item.decoded);
            }
            "telemetry_bin" => {
                let snap = TelemetrySnapshot::decode(&frame.payload).unwrap();
                assert_eq!(snap.encode().unwrap().as_slice(), frame.payload.as_ref());
                assert_eq!(serde_json::to_value(snap).unwrap(), item.decoded);
            }
            "video_primary" | "video_secondary" | "audio_pcm" => {
                if frame.header.flags.contains(FrameFlags::PRIVACY_BLANK) {
                    assert!(frame.payload.is_empty());
                }
            }
            other => panic!("unexpected vector kind: {other}"),
        }
    }

    for ch in ChannelId::ALL {
        assert!(
            seen_channels.contains(&ch),
            "channel {ch:?} missing from golden valid_frames"
        );
    }
}

#[test]
fn golden_invalid_frames_are_rejected_with_expected_errors() {
    let dir = vectors_dir();
    let doc = load_golden_doc();
    assert!(!doc.invalid_frames.is_empty());

    for item in &doc.invalid_frames {
        let bin_bytes = fs::read(dir.join(&item.bin_file)).unwrap();
        let hex_bytes = decode_hex(&item.wire_hex).unwrap();
        assert_eq!(
            bin_bytes, hex_bytes,
            "bin file mismatch for invalid frame {}",
            item.name
        );

        let err = MuxFrame::decode(&bin_bytes).unwrap_err();
        match item.expected_error.as_str() {
            "invalid_magic" => assert!(
                matches!(err, FrameError::InvalidMagic(_)),
                "{}: got {err:?}",
                item.name
            ),
            "unsupported_version" => assert!(
                matches!(err, FrameError::UnsupportedVersion(_)),
                "{}: got {err:?}",
                item.name
            ),
            "unknown_channel" => assert!(
                matches!(err, FrameError::UnknownChannel(_)),
                "{}: got {err:?}",
                item.name
            ),
            "reserved_flags" => assert!(
                matches!(err, FrameError::ReservedFlags(_)),
                "{}: got {err:?}",
                item.name
            ),
            "payload_too_large" => {
                assert!(
                    matches!(err, FrameError::PayloadTooLarge { .. }),
                    "{}: got {err:?}",
                    item.name
                );
                // Must also be rejected at header decode before payload allocation!
                assert!(matches!(
                    FrameHeader::decode(&bin_bytes),
                    Err(FrameError::PayloadTooLarge { .. })
                ));
            }
            "privacy_blank_non_empty" => assert!(
                matches!(err, FrameError::PrivacyBlankNonEmptyPayload { .. }),
                "{}: got {err:?}",
                item.name
            ),
            "truncated_header" => assert!(
                matches!(err, FrameError::TruncatedHeader { .. }),
                "{}: got {err:?}",
                item.name
            ),
            "truncated_payload" => assert!(
                matches!(err, FrameError::TruncatedPayload { .. }),
                "{}: got {err:?}",
                item.name
            ),
            other => panic!("unexpected expected_error {other}"),
        }
    }
}

#[test]
fn golden_noise_ik_vector_matches_bin_files_and_decrypts_inner_mux_frames() {
    let dir = vectors_dir();
    let doc = load_golden_doc();
    let bundle = &doc.noise_ik;

    verify_deterministic_vector(&bundle.vector).unwrap();

    let msg1_bin = fs::read(dir.join(&bundle.msg1_bin_file)).unwrap();
    let msg2_bin = fs::read(dir.join(&bundle.msg2_bin_file)).unwrap();
    let i2r_bin = fs::read(dir.join(&bundle.transport_i2r_bin_file)).unwrap();
    let r2i_bin = fs::read(dir.join(&bundle.transport_r2i_bin_file)).unwrap();
    let framed_i2r_bin = fs::read(dir.join(&bundle.framed_i2r_bin_file)).unwrap();
    let framed_r2i_bin = fs::read(dir.join(&bundle.framed_r2i_bin_file)).unwrap();

    assert_eq!(msg1_bin, decode_hex(&bundle.vector.msg1_wire_hex).unwrap());
    assert_eq!(msg2_bin, decode_hex(&bundle.vector.msg2_wire_hex).unwrap());
    assert_eq!(
        i2r_bin,
        decode_hex(&bundle.vector.transport_i2r_ciphertext_hex).unwrap()
    );
    assert_eq!(
        r2i_bin,
        decode_hex(&bundle.vector.transport_r2i_ciphertext_hex).unwrap()
    );
    assert_eq!(framed_i2r_bin, encode_u16_be_frame(&i2r_bin).unwrap());
    assert_eq!(framed_r2i_bin, encode_u16_be_frame(&r2i_bin).unwrap());
    assert_eq!(encode_hex(&framed_i2r_bin), bundle.framed_i2r_hex);
    assert_eq!(encode_hex(&framed_r2i_bin), bundle.framed_r2i_hex);

    // Replay the exact deterministic handshake using the bin files directly.
    let i_priv: [u8; 32] = decode_hex(&bundle.vector.initiator_static_priv_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let i_pub: [u8; 32] = decode_hex(&bundle.vector.initiator_static_pub_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let i_ephem: [u8; 32] = decode_hex(&bundle.vector.initiator_ephemeral_priv_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let r_priv: [u8; 32] = decode_hex(&bundle.vector.responder_static_priv_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let r_pub: [u8; 32] = decode_hex(&bundle.vector.responder_static_pub_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let r_ephem: [u8; 32] = decode_hex(&bundle.vector.responder_ephemeral_priv_hex)
        .unwrap()
        .try_into()
        .unwrap();

    let mut allowlist = TofuAllowlist::new();
    allowlist.pair_host("golden-host", i_pub).unwrap();

    let mut init = NoiseInitiator::new_deterministic(&i_priv, &r_pub, &i_ephem).unwrap();
    let mut resp = NoiseResponder::new_deterministic(&r_priv, &r_ephem).unwrap();

    let payload =
        HandshakePayload::new(bundle.vector.conn_epoch, &bundle.vector.session_id).unwrap();
    assert_eq!(init.write_msg1(&payload).unwrap(), msg1_bin);
    let verified = resp.read_msg1(&msg1_bin, &allowlist).unwrap();
    assert_eq!(verified.remote_static_pub, i_pub);
    assert_eq!(verified.payload, payload);

    let (produced_msg2, pending_resp) = resp.write_msg2().unwrap();
    assert_eq!(produced_msg2, msg2_bin);
    let mut init_tx = init.read_msg2(&msg2_bin).unwrap();

    let mut tracker = SessionCommitTracker::new();
    let (i2r_pt, mut resp_tx) = pending_resp
        .decrypt_first_framed_and_commit(&framed_i2r_bin, &mut tracker, None, None)
        .unwrap();
    assert_eq!(tracker.committed_epoch(), Some(bundle.vector.conn_epoch));

    // Inner plaintext decodes directly to the golden CH_CONTROL HeartbeatPing frame.
    let ping_frame = MuxFrame::decode(&i2r_pt).unwrap();
    let ping_env = ControlEnvelope::from_mux_frame(&ping_frame).unwrap();
    assert!(matches!(
        ping_env.payload,
        Some(control_envelope::Payload::Ping(_))
    ));

    // Decrypt responder -> initiator framed stream and verify inner HeartbeatPong frame.
    let mut wire_buf = BytesMut::from(framed_r2i_bin.as_slice());
    let mut pt_buf = BytesMut::new();
    let count = init_tx
        .decrypt_stream_into(&mut wire_buf, &mut pt_buf)
        .unwrap();
    assert_eq!(count, 1);
    assert!(wire_buf.is_empty());
    let pong_frame = MuxFrame::decode_from_stream(&mut pt_buf).unwrap().unwrap();
    let pong_env = ControlEnvelope::from_mux_frame(&pong_frame).unwrap();
    assert!(matches!(
        pong_env.payload,
        Some(control_envelope::Payload::Pong(_))
    ));

    // Verify u16_be exact extraction rejects corrupted length and u64::MAX fails closed.
    assert!(matches!(
        decode_u16_be_exact(&[0x00, 0x00]),
        Err(NoiseError::InvalidFramePrefixLength { len: 0 })
    ));
    resp_tx.set_nonces_for_testing(u64::MAX, 0);
    assert_eq!(
        resp_tx.encrypt_message(b"exhausted"),
        Err(NoiseError::NonceExhausted)
    );
}
