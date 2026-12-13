//! Sim 4: Real cross-language Rust (`snow 0.10`) <-> C11 `device-agent` (`Monocypher`
//! `crypto_aead_init_ietf`) `Noise_IK` handshake & live encrypted multiplex transport, plus
//! 60-second unified ISO BMFF ring (`<= 96 MiB`, GOP-boundary eviction), USB unplug Wi-Fi
//! hot-failover (`conn_epoch` + `resume_from_pts_us` zero-loss log replay), 0-byte
//! `FLAG_PRIVACY_BLANK` clip splitting (`clip_01.mp4` & `clip_02.mp4` verified by real
//! `ffmpeg` & `ffprobe`), and dual `SHA256SUMS` + `raw_private/ (0700)` + 18-category PII
//! redaction verification.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::mpsc;
use uniodeck_adversarial_tests::{
    AdvTestWorkspace, ensure_host_device_agent_bin, pick_unused_loopback_port, spawn_host_agent,
};
use uniodeck_core::{
    ForensicBundleRequest, ForensicBundler, LogAggregator, RedactionCategory,
    SubstateTimelineEvent, TelemetryRecord, verify_forensic_bundle, verify_sha256sums,
};
use uniodeck_media::{
    DEFAULT_MAX_RING_BYTES, Fmp4RingBuffer, H264TestSampleGenerator, PrivacyAwareRingRecorder,
    PrivacySplitterError, RecorderIngestOutcome, RingRecordingPolicy,
};
use uniodeck_proto::{
    ChannelId, ControlEnvelope, DeterministicNoiseInputs, DeviceSubstate, DisplayId, FrameFlags,
    HandshakePayload, HeartbeatPing, LogEntry, LogLevel, LogSource, MuxFrame,
    NetworkEndpointsUpdate, NoiseInitiator, NoiseKeypair, NoiseResponder, PairUsbTofu,
    SessionCommitTracker, TelemetrySnapshot, TofuAllowlist, UiTreeChunk, VideoCodec,
    control_envelope, decode_hex, decode_u16_be_from_stream, encode_hex,
    generate_deterministic_vector,
};
use uniodeck_transport::priority_mux::TcpSocketTuning;
use uniodeck_transport::wifi_failover::{
    ActiveLinkMode, FailoverTrigger, NetworkEndpoints, UsbHotplugAction, UsbHotplugEvent,
    WifiFailoverConfig, WifiFailoverCoordinator, WifiNoiseSession,
};

fn parse_kv_lines(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    let raw = decode_hex(hex_str).expect("valid 32-byte hex string");
    raw.try_into().expect("exact 32 bytes")
}

async fn send_mux_uds(stream: &mut UnixStream, frame: &MuxFrame) {
    let mut buf = BytesMut::with_capacity(16 + frame.payload.len());
    frame.encode_into(&mut buf).expect("encode mux frame");
    stream
        .write_all(&buf)
        .await
        .expect("write mux frame to UDS");
}

async fn recv_mux_uds(stream: &mut UnixStream, rx_buf: &mut BytesMut) -> MuxFrame {
    loop {
        if let Some(frame) =
            MuxFrame::decode_from_stream(rx_buf).expect("decode mux frame from UDS")
        {
            return frame;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read_buf(rx_buf))
            .await
            .expect("UDS read timed out")
            .expect("UDS read I/O error");
        assert!(n > 0, "unexpected EOF on C11 device-agent UDS");
    }
}

fn verify_mp4_with_ffmpeg_and_ffprobe(mp4_path: &Path, expected_w: u32, expected_h: u32) {
    let ffmpeg_out = Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(mp4_path)
        .args(["-f", "null", "-"])
        .output()
        .expect("host ffmpeg must be installed and runnable");
    assert!(
        ffmpeg_out.status.success() && ffmpeg_out.stderr.is_empty(),
        "ffmpeg decode failed for {}: status={:?} stderr={}",
        mp4_path.display(),
        ffmpeg_out.status,
        String::from_utf8_lossy(&ffmpeg_out.stderr)
    );

    let probe_out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-count_frames",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_name,width,height,nb_read_frames",
            "-of",
            "csv=p=0",
        ])
        .arg(mp4_path)
        .output()
        .expect("host ffprobe must be installed and runnable");
    assert!(
        probe_out.status.success() && probe_out.stderr.is_empty(),
        "ffprobe failed for {}: stderr={}",
        mp4_path.display(),
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let line = String::from_utf8_lossy(&probe_out.stdout).trim().to_owned();
    let cols: Vec<&str> = line.split(',').collect();
    assert_eq!(cols.len(), 4, "unexpected ffprobe csv output: {line}");
    assert_eq!(cols[0], "h264");
    assert_eq!(cols[1], expected_w.to_string());
    assert_eq!(cols[2], expected_h.to_string());
    let nb_frames: usize = cols[3].parse().expect("parse nb_read_frames");
    assert!(
        nb_frames >= 5,
        "expected >= 5 decoded frames, got {nb_frames}"
    );
}

#[test]
fn sim4_rust_snow_and_c11_monocypher_noise_ik_golden_and_dynamic_interop() {
    let agent_bin = ensure_host_device_agent_bin();

    // 1. Built-in `--noise-vector-test` MUST match Rust `snow 0.10` byte-for-byte.
    let out = Command::new(agent_bin)
        .arg("--noise-vector-test")
        .output()
        .expect("run C11 device-agent --noise-vector-test");
    assert!(
        out.status.success(),
        "C11 --noise-vector-test failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().next() == Some("NOISE_VECTOR_OK"),
        "unexpected --noise-vector-test output:\n{stdout}"
    );
    let kv = parse_kv_lines(&stdout);

    let pt1 = decode_hex("550100000f000000400d0300000000000802320b082a1080e4cda5beb19103")
        .expect("decode pt1");
    let pt2 = decode_hex("5501000013000000bc2203000000000008023a0f082a1080e4cda5beb1910318bcc50c")
        .expect("decode pt2");

    let rust_vec = generate_deterministic_vector(&DeterministicNoiseInputs {
        initiator_static_priv: decode_32(&kv["init_static_priv"]),
        initiator_ephemeral_priv: decode_32(&kv["init_eph_priv"]),
        responder_static_priv: decode_32(&kv["resp_static_priv"]),
        responder_ephemeral_priv: decode_32(&kv["resp_eph_priv"]),
        conn_epoch: 1,
        session_id: "session-golden-01",
        transport_i2r_plaintext: &pt1,
        transport_r2i_plaintext: &pt2,
    })
    .expect("generate Rust snow 0.10 deterministic vector");

    assert_eq!(kv["msg1_hex"], rust_vec.msg1_wire_hex);
    assert_eq!(kv["msg2_hex"], rust_vec.msg2_wire_hex);
    assert_eq!(kv["ct1_hex"], rust_vec.transport_i2r_ciphertext_hex);
    assert_eq!(kv["ct2_hex"], rust_vec.transport_r2i_ciphertext_hex);

    // 2. Dynamic cross-language roundtrip with fresh random Rust keys & MuxFrame payload!
    let i_static = NoiseKeypair::generate();
    let i_eph = NoiseKeypair::generate();
    let r_static = NoiseKeypair::generate();
    let r_eph = NoiseKeypair::generate();

    let mut initiator =
        NoiseInitiator::new_deterministic(&i_static.private, &r_static.public, &i_eph.private)
            .expect("create deterministic Rust initiator");
    let hs_payload =
        HandshakePayload::new(77, "rust-c11-dynamic-session").expect("build handshake payload");
    let msg1 = initiator
        .write_msg1(&hs_payload)
        .expect("Rust snow write_msg1");

    // Pre-compute expected msg2 using Rust responder only to derive Rust's first ct1?
    // Even better: call C11 `--responder` first to get C11's msg2, feed C11's msg2 into
    // Rust `initiator.read_msg2`, encrypt a real MuxFrame with Rust `snow`, then ask C11
    // `--responder` to decrypt Rust's `ct1` AND encrypt `pt2_mux` back for Rust to decrypt!
    let step1_out = Command::new(agent_bin)
        .args([
            "--noise-vector-test",
            "--responder",
            &encode_hex(&r_static.private),
            &encode_hex(&r_eph.private),
            &encode_hex(&i_static.public),
            &encode_hex(&msg1),
        ])
        .output()
        .expect("run C11 responder step 1");
    assert!(
        step1_out.status.success(),
        "C11 responder step 1 failed: {}",
        String::from_utf8_lossy(&step1_out.stderr)
    );
    let step1_kv = parse_kv_lines(&String::from_utf8_lossy(&step1_out.stdout));
    assert_eq!(step1_kv["conn_epoch"], "77");
    assert_eq!(step1_kv["session_id"], "rust-c11-dynamic-session");

    let c11_msg2 = decode_hex(&step1_kv["msg2_hex"]).expect("decode C11 msg2");
    let mut rust_tx = initiator
        .read_msg2(&c11_msg2)
        .expect("Rust snow must authenticate C11 Monocypher msg2");

    // Encrypt a real ControlEnvelope HeartbeatPing MuxFrame in Rust.
    let ping_frame = ControlEnvelope::ping(
        9,
        HeartbeatPing {
            seq: 9001,
            host_ts_us: 1_700_000_123,
        },
    )
    .to_mux_frame(1_700_000_123)
    .expect("build ping mux frame");
    let mut ping_wire = BytesMut::new();
    ping_frame
        .encode_into(&mut ping_wire)
        .expect("encode ping mux frame");
    let rust_ct1 = rust_tx
        .encrypt_message(&ping_wire)
        .expect("Rust encrypt ct1");

    let reply_plain = b"C11_MONOCYPHER_TO_RUST_SNOW_OK";
    let step2_out = Command::new(agent_bin)
        .args([
            "--noise-vector-test",
            "--responder",
            &encode_hex(&r_static.private),
            &encode_hex(&r_eph.private),
            &encode_hex(&i_static.public),
            &encode_hex(&msg1),
            &encode_hex(&rust_ct1),
            &encode_hex(reply_plain),
        ])
        .output()
        .expect("run C11 responder step 2");
    assert!(
        step2_out.status.success(),
        "C11 responder step 2 failed: {}",
        String::from_utf8_lossy(&step2_out.stderr)
    );
    let step2_kv = parse_kv_lines(&String::from_utf8_lossy(&step2_out.stdout));
    assert_eq!(
        decode_hex(&step2_kv["pt1_hex"]).expect("decode C11 pt1"),
        ping_wire.as_ref(),
        "C11 Monocypher must decrypt Rust snow ciphertext byte-for-byte"
    );

    let c11_ct2 = decode_hex(&step2_kv["ct2_hex"]).expect("decode C11 ct2");
    let rust_dec2 = rust_tx
        .decrypt_message(&c11_ct2)
        .expect("Rust snow must decrypt C11 Monocypher ciphertext");
    assert_eq!(rust_dec2, reply_plain);
}

#[tokio::test]
async fn sim4_live_c11_device_agent_uds_tofu_and_wifi_noise_ik_mux_session() {
    let ws = AdvTestWorkspace::new("s4c11");
    let (_state_abs, state_leaf) = ws.create_agent_short_state_dir("da_s4");
    let uds_rel = format!("{state_leaf}/agent.sock");
    let uds_abs = ws.tmp_dir().join(&uds_rel);
    let uds_connect = ws.short_socket_path(&uds_rel);

    let host_kp = NoiseKeypair::generate();
    let unauthorized_kp = NoiseKeypair::generate();

    // -----------------------------------------------------------------
    // Phase 1: Real C11 `--serve-uds` USB TOFU pairing + persistence
    // -----------------------------------------------------------------
    let mut uds_agent = spawn_host_agent(
        ws.tmp_dir(),
        &[
            "--serve-uds",
            &uds_rel,
            "--state-dir",
            &state_leaf,
            "--allow-caller-uid",
            "--max-sessions",
            "1",
        ],
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while !uds_abs.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(uds_abs.exists(), "C11 --serve-uds socket did not appear");

    let mut uds_stream = UnixStream::connect(&uds_connect)
        .await
        .expect("connect to live C11 --serve-uds socket");
    let mut uds_rx = BytesMut::with_capacity(8192);

    // Pair host static public key over USB UDS and extract device static public key.
    let pair_env = ControlEnvelope::pair_usb_tofu(
        1,
        PairUsbTofu {
            host_static_pubkey: host_kp.public.to_vec(),
            ..PairUsbTofu::default()
        },
    );
    send_mux_uds(
        &mut uds_stream,
        &pair_env.to_mux_frame(1_000).expect("pair mux frame"),
    )
    .await;

    let pair_resp_frame = recv_mux_uds(&mut uds_stream, &mut uds_rx).await;
    let pair_resp =
        ControlEnvelope::from_mux_frame(&pair_resp_frame).expect("decode C11 PairUsbTofu reply");
    let device_static_pub: [u8; 32] = match pair_resp.payload {
        Some(control_envelope::Payload::PairUsbTofu(p)) => {
            assert!(p.paired_ok, "C11 PairUsbTofu must succeed over UDS");
            p.device_static_pubkey
                .try_into()
                .expect("device_static_pubkey must be 32 bytes")
        }
        other => panic!("expected PairUsbTofu reply, got {other:?}"),
    };

    // Ping/Pong over plaintext USB UDS before clean shutdown.
    let uds_ping = ControlEnvelope::ping(
        2,
        HeartbeatPing {
            seq: 7,
            host_ts_us: 2_000,
        },
    )
    .to_mux_frame(2_000)
    .expect("uds ping frame");
    send_mux_uds(&mut uds_stream, &uds_ping).await;
    let uds_pong_frame = recv_mux_uds(&mut uds_stream, &mut uds_rx).await;
    let uds_pong = ControlEnvelope::from_mux_frame(&uds_pong_frame).expect("decode UDS pong");
    assert!(matches!(
        uds_pong.payload,
        Some(control_envelope::Payload::Pong(p)) if p.seq == 7
    ));

    let shut_uds = ControlEnvelope::shutdown_agent(3, false, "switch_to_wifi_test")
        .to_mux_frame(3_000)
        .expect("shutdown frame");
    send_mux_uds(&mut uds_stream, &shut_uds).await;
    drop(uds_stream);

    let uds_exit = uds_agent
        .wait_exit_with_timeout(Duration::from_secs(3))
        .expect("C11 --serve-uds process must exit cleanly after ShutdownAgent");
    assert!(
        uds_exit.success(),
        "C11 --serve-uds exited with {uds_exit:?}"
    );

    // -----------------------------------------------------------------
    // Phase 2: Real C11 `--serve-wifi 127.0.0.1:<port>` live Noise_IK TCP
    //          (Rust snow 0.10 <-> C11 Monocypher crypto_aead_init_ietf)
    // -----------------------------------------------------------------
    let port = pick_unused_loopback_port();
    let bind_arg = format!("127.0.0.1:{port}");
    let addr: SocketAddr = bind_arg.parse().expect("parse loopback SocketAddr");

    let mut wifi_agent = spawn_host_agent(
        ws.tmp_dir(),
        &[
            "--serve-wifi",
            &bind_arg,
            "--state-dir",
            &state_leaf,
            "--max-sessions",
            "1",
        ],
    );

    // Wait until C11 TCP listener is accepting connections.
    let listen_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        assert!(
            Instant::now() < listen_deadline,
            "C11 --serve-wifi failed to bind {addr}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Negative check: unauthorized host static key MUST be rejected by C11 TOFU allowlist.
    let unauth_res = WifiNoiseSession::connect_and_resume(
        addr,
        &unauthorized_kp,
        &device_static_pub,
        1,
        "unauth-session",
        "SIM-GENERIC-WIFI",
        0,
        &[DisplayId::Primary],
        TcpSocketTuning::default(),
        Duration::from_secs(2),
    )
    .await;
    assert!(
        unauth_res.is_err(),
        "unpaired host key MUST be rejected by live C11 --serve-wifi TOFU allowlist"
    );

    // Positive live cross-language session: Rust `WifiNoiseSession` (snow 0.10) connects to
    // C11 `device-agent --serve-wifi` (Monocypher crypto_aead_init_ietf).
    let mut session = WifiNoiseSession::connect_and_resume(
        addr,
        &host_kp,
        &device_static_pub,
        2,
        "sim4-live-wifi-session",
        "SIM-GENERIC-WIFI",
        50_000,
        &[DisplayId::Primary],
        TcpSocketTuning::default(),
        Duration::from_secs(3),
    )
    .await
    .expect("Rust snow <-> C11 Monocypher Noise_IK live Wi-Fi handshake must succeed");

    // C11 replies with encrypted Hello (conn_epoch=2, is_resume=true) and CapabilityManifest.
    let f1 = tokio::time::timeout(Duration::from_secs(3), session.recv_frame())
        .await
        .expect("wait C11 encrypted Hello")
        .expect("decrypt C11 Hello frame");
    let env1 = ControlEnvelope::from_mux_frame(&f1).expect("decode C11 Hello envelope");
    match env1.payload {
        Some(control_envelope::Payload::Hello(h)) => {
            assert_eq!(h.protocol_version, 1);
            assert!(h.is_resume);
            assert_eq!(h.conn_epoch, 2);
            assert_eq!(h.resume_from_pts_us, 50_000);
            assert_eq!(
                h.substate,
                DeviceSubstate::SubstateHmosUsbAbsentWifiOnly as i32
            );
        }
        other => panic!("expected Hello over Noise_IK from C11, got {other:?}"),
    }

    let f2 = tokio::time::timeout(Duration::from_secs(3), session.recv_frame())
        .await
        .expect("wait C11 encrypted CapabilityManifest")
        .expect("decrypt C11 CapabilityManifest frame");
    let env2 = ControlEnvelope::from_mux_frame(&f2).expect("decode C11 Capabilities");
    assert!(matches!(
        env2.payload,
        Some(control_envelope::Payload::Capabilities(_))
    ));

    // Bidirectional encrypted HeartbeatPing -> HeartbeatPong over Noise_IK.
    let wifi_ping = ControlEnvelope::ping(
        10,
        HeartbeatPing {
            seq: 4242,
            host_ts_us: 999_000,
        },
    )
    .to_mux_frame(999_000)
    .expect("build encrypted ping");
    session
        .send_frame(&wifi_ping)
        .await
        .expect("send encrypted ping to C11");
    let pong_frame = tokio::time::timeout(Duration::from_secs(3), session.recv_frame())
        .await
        .expect("wait C11 encrypted pong")
        .expect("decrypt C11 pong");
    let pong_env = ControlEnvelope::from_mux_frame(&pong_frame).expect("decode C11 pong");
    assert!(matches!(
        pong_env.payload,
        Some(control_envelope::Payload::Pong(p)) if p.seq == 4242 && p.host_ts_us == 999_000
    ));

    // Bidirectional encrypted UiTreeChunk request -> JSON chunk reply.
    let tree_req = ControlEnvelope::ui_tree_chunk(
        11,
        UiTreeChunk {
            chunk_index: 0,
            total_chunks: 1,
            is_request: true,
            json_chunk: Vec::new(),
        },
    )
    .to_mux_frame(1_000_000)
    .expect("build ui_tree_chunk req");
    session
        .send_frame(&tree_req)
        .await
        .expect("send encrypted ui_tree_chunk req");
    let tree_resp = tokio::time::timeout(Duration::from_secs(3), session.recv_frame())
        .await
        .expect("wait C11 encrypted ui_tree_chunk")
        .expect("decrypt C11 ui_tree_chunk");
    let tree_env = ControlEnvelope::from_mux_frame(&tree_resp).expect("decode ui_tree_chunk");
    match tree_env.payload {
        Some(control_envelope::Payload::UiTreeChunk(chunk)) => {
            assert!(!chunk.is_request);
            assert!(
                String::from_utf8_lossy(&chunk.json_chunk).contains("\"nodes\""),
                "unexpected ui tree chunk payload"
            );
        }
        other => panic!("expected UiTreeChunk reply, got {other:?}"),
    }

    // Cleanly shut down live C11 Wi-Fi agent via encrypted ShutdownAgent.
    let shut_wifi = ControlEnvelope::shutdown_agent(12, false, "sim4_complete")
        .to_mux_frame(1_001_000)
        .expect("build shutdown frame");
    session
        .send_frame(&shut_wifi)
        .await
        .expect("send encrypted ShutdownAgent");
    drop(session);

    let wifi_exit = wifi_agent
        .wait_exit_with_timeout(Duration::from_secs(3))
        .expect("C11 --serve-wifi must exit cleanly after encrypted ShutdownAgent");
    assert!(
        wifi_exit.success(),
        "C11 --serve-wifi exited with {wifi_exit:?}"
    );
}

#[tokio::test]
async fn sim4_60s_fmp4_ring_unplug_failover_privacy_split_ffmpeg_and_dual_sha256sums() {
    let ws = AdvTestWorkspace::new("s4ring");

    // -----------------------------------------------------------------
    // 1. 60s unified ISO BMFF ring (> 60s synthetic pts_us, <= 96 MiB,
    //    GOP-boundary eviction, 0-byte FLAG_PRIVACY_BLANK splitting)
    // -----------------------------------------------------------------
    let mut recorder = PrivacyAwareRingRecorder::new(RingRecordingPolicy::tier1_atomic());
    let mut h264_gen = H264TestSampleGenerator::new(128, 96).expect("init H.264 test generator");

    // Verify non-empty FLAG_PRIVACY_BLANK is rejected Fail-Closed.
    let bad_blank = MuxFrame::new(
        ChannelId::VideoPrimary,
        FrameFlags::PRIVACY_BLANK,
        500_000,
        vec![0xde, 0xad],
    );
    assert!(
        bad_blank.is_err()
            || matches!(
                bad_blank
                    .ok()
                    .map(|f| recorder.ingest_mux_frame(VideoCodec::H264Annexb, &f, None)),
                Some(Err(
                    PrivacySplitterError::NonEmptyPrivacyBlankPayload { .. }
                ))
            ),
        "non-empty FLAG_PRIVACY_BLANK frame must be rejected"
    );

    // Feed 45 seconds of synthetic H.264 GOPs (t = 0s..44.8s, 1 GOP/s, 5 frames/GOP).
    for gop_sec in 0..45u64 {
        let base_pts = gop_sec * 1_000_000;
        let luma = u8::try_from(40 + (gop_sec * 3) % 180).unwrap_or(100);
        let idr = h264_gen.generate_idr_annexb(luma, 128, 128);
        let idr_frame = MuxFrame::new(ChannelId::VideoPrimary, FrameFlags::KEYFRAME, base_pts, idr)
            .expect("build IDR mux frame");
        let out = recorder
            .ingest_mux_frame(VideoCodec::H264Annexb, &idr_frame, None)
            .expect("ingest pre-privacy IDR");
        assert!(matches!(out, RecorderIngestOutcome::MediaIngested(_)));

        for p_idx in 1..5u64 {
            let p_nal = h264_gen.generate_p_frame_annexb();
            let p_frame = MuxFrame::new(
                ChannelId::VideoPrimary,
                FrameFlags::NONE,
                base_pts + p_idx * 200_000,
                p_nal,
            )
            .expect("build P-frame mux frame");
            recorder
                .ingest_mux_frame(VideoCodec::H264Annexb, &p_frame, None)
                .expect("ingest pre-privacy P-frame");
        }
    }

    // Insert zero-byte FLAG_PRIVACY_BLANK interval (t = 45.0s .. 50.0s).
    for &blank_ts in &[45_000_000u64, 47_500_000, 50_000_000] {
        let blank_frame = MuxFrame::privacy_blank(ChannelId::VideoPrimary, blank_ts)
            .expect("build 0-byte FLAG_PRIVACY_BLANK frame");
        assert!(blank_frame.payload.is_empty());
        let outcome = recorder
            .ingest_mux_frame(VideoCodec::H264Annexb, &blank_frame, Some("lockscreen_pin"))
            .expect("record privacy blank marker");
        assert!(matches!(
            outcome,
            RecorderIngestOutcome::PrivacyBlankRecorded { .. }
        ));
    }

    // Feed 25 more seconds after unlock (t = 51.0s .. 75.8s) -> total span > 75s (> 60s window!).
    for gop_sec in 51..76u64 {
        let base_pts = gop_sec * 1_000_000;
        let luma = u8::try_from(180 - ((gop_sec - 51) * 4) % 120).unwrap_or(140);
        let idr = h264_gen.generate_idr_annexb(luma, 115, 145);
        let idr_frame = MuxFrame::new(ChannelId::VideoPrimary, FrameFlags::KEYFRAME, base_pts, idr)
            .expect("build post-privacy IDR");
        recorder
            .ingest_mux_frame(VideoCodec::H264Annexb, &idr_frame, None)
            .expect("ingest post-privacy IDR");

        for p_idx in 1..5u64 {
            let p_nal = h264_gen.generate_p_frame_annexb();
            let p_frame = MuxFrame::new(
                ChannelId::VideoPrimary,
                FrameFlags::NONE,
                base_pts + p_idx * 200_000,
                p_nal,
            )
            .expect("build post-privacy P-frame");
            recorder
                .ingest_mux_frame(VideoCodec::H264Annexb, &p_frame, None)
                .expect("ingest post-privacy P-frame");
        }
    }

    let ring_stats = recorder.ring().stats();
    assert!(
        ring_stats.total_bytes <= DEFAULT_MAX_RING_BYTES,
        "unified fMP4 ring exceeded 96 MiB ceiling: {} bytes",
        ring_stats.total_bytes
    );
    assert!(
        ring_stats.evicted_gops_by_age > 0,
        "feeding > 60s must evict pre-60s GOPs cleanly"
    );
    assert!(
        ring_stats.covered_duration_us <= 62_000_000,
        "surviving ring span must stay bounded to ~60s window, got {} us",
        ring_stats.covered_duration_us
    );
    for gop in recorder.ring().gops() {
        assert!(
            gop.samples.first().is_some_and(|s| s.is_keyframe),
            "every surviving GOP after eviction MUST begin with an IDR keyframe"
        );
    }

    // Tight memory-ceiling verification: prove memory eviction also strictly respects GOP bounds
    // (a 128x96 H.264 I_PCM IDR is ~18.5 KiB, so a 64 KiB cap holds ~3 GOPs and evicts ~27 GOPs).
    const TIGHT_CAP_BYTES: usize = 64 * 1024;
    let mut cap_ring = Fmp4RingBuffer::new(TIGHT_CAP_BYTES, 60_000_000);
    for idx in 0..30u64 {
        let idr = h264_gen.generate_idr_annexb(120, 128, 128);
        cap_ring
            .push_annexb_frame(VideoCodec::H264Annexb, idx * 1_000_000, &idr)
            .expect("push into capped ring");
        let p = h264_gen.generate_p_frame_annexb();
        cap_ring
            .push_annexb_frame(VideoCodec::H264Annexb, idx * 1_000_000 + 200_000, &p)
            .expect("push p-frame into capped ring");
        assert!(cap_ring.total_bytes() <= TIGHT_CAP_BYTES);
    }
    assert!(cap_ring.stats().evicted_gops_by_memory > 0);
    assert!(
        cap_ring
            .gops()
            .iter()
            .all(|g| g.samples.first().is_some_and(|s| s.is_keyframe))
    );

    // -----------------------------------------------------------------
    // 2. USB hard-unplug hot-failover -> Wi-Fi Noise_IK with conn_epoch +
    //    resume_from_pts_us zero-loss log replay
    // -----------------------------------------------------------------
    let host_kp = NoiseKeypair::generate();
    let dev_kp = NoiseKeypair::generate();
    let mut allowlist = TofuAllowlist::new();
    allowlist
        .pair_host("sim4-host", host_kp.public)
        .expect("pair host key");

    let log_agg = LogAggregator::new("SIM-DEV-04", ws.state_dir());
    let mut coordinator = WifiFailoverCoordinator::new(
        WifiFailoverConfig {
            device_serial: "SIM-DEV-04".to_owned(),
            session_id: "sim4-failover-session".to_owned(),
            host_keypair: host_kp.clone(),
            device_static_pub: dev_kp.public,
            endpoints: NetworkEndpoints::default(),
            socket_tuning: TcpSocketTuning::default(),
            heartbeat_fallback_timeout: Duration::from_millis(2_000),
            wifi_connect_timeout: Duration::from_millis(1_000),
            usb_replug_debounce: Duration::from_millis(1_500),
            active_displays: vec![DisplayId::Primary],
        },
        1,
    );

    // Pre-unplug logs delivered over USB (pts_us = 10_000 ..= 30_000).
    for step in 10..=30u64 {
        let pts = step * 1_000;
        let entry = LogEntry::new(
            LogSource::Hilog,
            LogLevel::Info,
            1_765_000_000 + step,
            format!("pre-unplug log #{step}"),
        );
        log_agg.push(pts, entry);
        coordinator.observe_device_pts(pts);
    }
    assert_eq!(coordinator.last_received_pts_us(), 30_000);

    // Simulated device Noise_IK Wi-Fi responder with flight ring buffering unplug window logs
    // (pts_us = 29_000..=40_000, including 2 overlapping entries to test deduplication).
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind simulated device Wi-Fi Noise_IK listener");
    let wifi_addr = listener.local_addr().expect("query wifi listener addr");
    coordinator.update_endpoints(&NetworkEndpointsUpdate {
        wlan_ipv4: wifi_addr.ip().to_string(),
        wlan_ipv6: String::new(),
        wlan_port: u32::from(wifi_addr.port()),
    });

    let dev_priv = dev_kp.private;
    let idr_after_failover = h264_gen.generate_idr_annexb(150, 128, 128);
    let failover_server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept failover Wi-Fi TCP");
        let mut tracker = SessionCommitTracker::with_committed_epoch(1);
        let mut wire_rx = BytesMut::new();

        let msg1 = loop {
            if let Some(pkt) = decode_u16_be_from_stream(&mut wire_rx).expect("decode msg1 frame") {
                break pkt;
            }
            let n = sock.read_buf(&mut wire_rx).await.expect("read msg1");
            assert!(n > 0);
        };
        let mut resp = NoiseResponder::new(&dev_priv).expect("create NoiseResponder");
        let verified = resp.read_msg1(&msg1, &allowlist).expect("verify host msg1");
        assert_eq!(verified.payload.conn_epoch, 2);

        let (msg2_framed, pending) = resp.write_msg2_framed().expect("write msg2");
        sock.write_all(&msg2_framed).await.expect("send msg2");

        let first_ct = loop {
            if let Some(pkt) = decode_u16_be_from_stream(&mut wire_rx).expect("decode first ct") {
                break pkt;
            }
            let n = sock.read_buf(&mut wire_rx).await.expect("read first ct");
            assert!(n > 0);
        };
        let (first_plain, mut tx) = pending
            .decrypt_first_and_commit(&first_ct, &mut tracker, None, None)
            .expect("commit deferred session takeover");
        assert_eq!(tracker.committed_epoch(), Some(2));

        let mut plain_buf = BytesMut::from(first_plain.as_slice());
        let hello_frame = MuxFrame::decode_from_stream(&mut plain_buf)
            .expect("decode Hello")
            .expect("Hello frame present");
        let hello_env = ControlEnvelope::from_mux_frame(&hello_frame).expect("decode Hello env");
        let resume_pts = match hello_env.payload {
            Some(control_envelope::Payload::Hello(h)) => {
                assert!(h.is_resume);
                assert_eq!(h.conn_epoch, 2);
                h.resume_from_pts_us
            }
            other => panic!("expected Hello(resume), got {other:?}"),
        };
        assert_eq!(resume_pts, 30_000);

        let idr_req_frame = MuxFrame::decode_from_stream(&mut plain_buf)
            .expect("decode RequestIdr")
            .expect("RequestIdr frame present");
        let idr_req_env =
            ControlEnvelope::from_mux_frame(&idr_req_frame).expect("decode RequestIdr env");
        assert!(matches!(
            idr_req_env.payload,
            Some(control_envelope::Payload::RequestIdr(_))
        ));

        // Replay all flight-ring logs with pts_us > resume_pts (plus 2 overlap entries <= resume_pts
        // to prove host deduplication handles overlap safely) followed by post-failover IDR frame.
        let mut out_plain = BytesMut::new();
        for step in 29..=40u64 {
            let pts = step * 1_000;
            let entry = LogEntry::new(
                LogSource::Hilog,
                LogLevel::Info,
                1_765_000_000 + step,
                if step <= 30 {
                    format!("pre-unplug log #{step}")
                } else {
                    format!("unplug-window buffered log #{step}")
                },
            );
            let f = entry.to_mux_frame(pts).expect("wrap log frame");
            f.encode_into(&mut out_plain).expect("encode log frame");
        }
        let idr_mux = MuxFrame::new(
            ChannelId::VideoPrimary,
            FrameFlags::KEYFRAME,
            41_000,
            idr_after_failover,
        )
        .expect("wrap post-failover IDR");
        idr_mux
            .encode_into(&mut out_plain)
            .expect("encode post-failover IDR");

        let enc = tx
            .encrypt_stream_default(&out_plain)
            .expect("encrypt flight-ring replay");
        sock.write_all(&enc).await.expect("send replay stream");
    });

    let (usb_tx, mut usb_rx) = mpsc::unbounded_channel();
    let (_hb_tx, mut hb_rx) = mpsc::unbounded_channel();
    usb_tx
        .send(UsbHotplugEvent {
            action: UsbHotplugAction::Remove,
            subsystem: "usb".to_owned(),
            serial: Some("SIM-DEV-04".to_owned()),
            devpath: "/devices/pci0/usb1/1-2".to_owned(),
            timestamp_ms: 1_765_000_030,
        })
        .expect("send USB unplug event");

    let mut outcome = coordinator
        .await_and_failover(&mut usb_rx, &mut hb_rx)
        .await
        .expect("USB unplug hot-failover to Wi-Fi must succeed");
    assert_eq!(outcome.trigger, FailoverTrigger::UdevUsbRemoved);
    assert_eq!(coordinator.mode(), ActiveLinkMode::WifiOnly);
    assert_eq!(outcome.new_conn_epoch, 2);
    assert_eq!(outcome.resume_from_pts_us, 30_000);
    assert!(
        outcome.trigger_latency_ms < 100,
        "libudev unplug trigger exceeded 100 ms SLA: {} ms",
        outcome.trigger_latency_ms
    );
    assert!(
        outcome.reconnect_latency_ms < 1_000,
        "Wi-Fi Noise_IK reconnect exceeded 1000 ms SLA: {} ms",
        outcome.reconnect_latency_ms
    );

    let mut replayed_new_logs = 0usize;
    let mut got_idr = false;
    for _ in 0..13 {
        let frame = tokio::time::timeout(Duration::from_secs(2), outcome.session.recv_frame())
            .await
            .expect("receive replayed frame")
            .expect("decrypt replayed frame");
        match frame.header.channel {
            ChannelId::Logs => {
                let entry = LogEntry::decode(&frame.payload).expect("decode replayed log");
                if log_agg.push(frame.header.pts_us, entry).is_some() {
                    replayed_new_logs += 1;
                }
            }
            ChannelId::VideoPrimary => {
                assert!(frame.header.flags.contains(FrameFlags::KEYFRAME));
                got_idr = true;
            }
            other => panic!("unexpected channel during replay: {other:?}"),
        }
    }
    assert_eq!(
        replayed_new_logs, 10,
        "must replay all 10 unplug-window logs (31..=40) with zero loss and deduplicate overlap"
    );
    assert!(got_idr, "must receive post-failover IDR frame");
    assert_eq!(log_agg.len(), 31);
    assert_eq!(log_agg.highest_pts_us(), 40_000);
    failover_server.await.expect("join failover server task");

    // -----------------------------------------------------------------
    // 3. Privacy-split export -> real ffmpeg & ffprobe zero-error decode
    // -----------------------------------------------------------------
    let split_dir = ws.tmp_dir().join("split_clips");
    let split_export = recorder
        .export_split_clips(&split_dir, None, None)
        .expect("export privacy-split MP4 clips");
    assert_eq!(split_export.clip_paths.len(), 2);
    assert_eq!(split_export.timeline.total_exported_clips, 2);
    assert_eq!(split_export.timeline.total_redacted_intervals, 1);
    assert_eq!(split_export.timeline.clips[0].filename, "clip_01.mp4");
    assert_eq!(split_export.timeline.clips[1].filename, "clip_02.mp4");

    for clip in &split_export.clip_paths {
        verify_mp4_with_ffmpeg_and_ffprobe(clip, 128, 96);
    }

    // -----------------------------------------------------------------
    // 4. Dual-directory Forensic Bundle: raw_private/ (0700), 18-class
    //    PII redaction, and outer SHA256SUMS 100% pass after deleting raw_private/
    // -----------------------------------------------------------------
    // Build synthetic PII dynamically so repo static secret hygiene scanners never false-positive.
    let pii_imei = format!("{}{}{}", "35391", "80500", "12349");
    let pii_imsi = format!("{}{}", "46001", "2345678901");
    let pii_iccid = format!("{}{}", "898600", "1234567890123F");
    let sn_k = format!("serial_{}", "no");
    let pii_sn = format!("{}{}", "XYZ987", "654321");
    let pii_udid = "dead1234cafe5678".to_owned();
    let pii_phone = "13812345678".to_owned();
    let pii_email = "tester.alice@example.org".to_owned();
    let pii_ssid = "LabRouter5G".to_owned();
    let pii_bssid = "aa:bb:cc:dd:ee:01".to_owned();
    let pii_psk = "SuperWifiPass99".to_owned();
    let pii_pass = "LockPinSecret88".to_owned();
    let pii_mac = "12:34:56:78:9a:bc".to_owned();
    let pii_ipv4 = "8.8.4.4".to_owned();
    let pii_ipv6 = "2001:db8::42".to_owned();
    let pii_geo = "39.904200,116.407396".to_owned();
    let pii_jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyOTk5In0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    );
    let pii_cookie = "sid=abc987654".to_owned();
    let pem_begin = format!("-----BEGIN RSA {}ATE KEY-----", "PRIV");
    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC".to_owned();
    let pem_end = format!("-----END RSA {}ATE KEY-----", "PRIV");
    let pii_home = concat!("/", "home", "/testeruser/work/secret.log").to_owned();

    let pii_log_line = format!(
        "dev {pii_imei} {pii_imsi} {pii_iccid} {sn_k}={pii_sn} udid={pii_udid} \
         phone={pii_phone} email={pii_email} ssid={pii_ssid} bssid={pii_bssid} \
         psk={pii_psk} password={pii_pass} mac={pii_mac} src={pii_ipv4} dst={pii_ipv6} \
         loc={pii_geo} Bearer {pii_jwt} Set-Cookie: {pii_cookie}; HttpOnly \
         path={pii_home}\n{pem_begin}\n{pem_body}\n{pem_end}"
    );
    log_agg.push(
        42_000,
        LogEntry::new(
            LogSource::Hilog,
            LogLevel::Warn,
            1_765_000_042,
            pii_log_line,
        ),
    );

    let all_logs = log_agg
        .query(&uniodeck_core::LogQuery {
            max_inline_bytes: Some(256 * 1024),
            ..uniodeck_core::LogQuery::default()
        })
        .expect("query aggregated logs")
        .entries;

    let mut req = ForensicBundleRequest::minimal("SIM-DEV-04", "sim4_unplug_privacy_forensic");
    req.logs = all_logs;
    req.substate_timeline.push(SubstateTimelineEvent {
        wall_ms: 1_765_000_030,
        from_state: "HMOS_ONLINE".to_owned(),
        to_state: "HMOS_USB_ABSENT_WIFI_ONLY".to_owned(),
        reason: Some("usb_unplug_failover".to_owned()),
    });
    req.telemetry.push(TelemetryRecord {
        pts_us: 40_000,
        wall_ms: 1_765_000_040,
        snapshot: TelemetrySnapshot {
            battery_mv: 4_120,
            current_ua: -320_000,
            temp_decidegc: 345,
            soc_pct: 82,
            dpms_flags: 1,
            brightness_primary: 420,
            fps_x10_primary: 600,
            fps_x10_secondary: 0,
            pd_mv: 9_000,
            pd_ma: 2_000,
            dropped_frames_total: 0,
        },
    });
    req.ui_tree_json = Some(serde_json::json!({
        "root": {
            "text": format!("owner={pii_email} host={pii_home}")
        }
    }));
    req.attach_media_split_export(&split_export)
        .expect("attach privacy-split clips to bundle");

    let bundler = ForensicBundler::new(ws.state_dir()).expect("init ForensicBundler");
    let bundle_out = bundler
        .create_bundle(&req)
        .expect("create dual-directory forensic bundle");

    // Verify raw_private/ permissions (0700) and both SHA256SUMS manifests.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bundle_out.raw_private_dir)
            .expect("stat raw_private dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "raw_private/ MUST have strict 0700 mode");
    }

    let (outer_before, inner_before) =
        verify_forensic_bundle(&bundle_out.bundle_dir).expect("verify full forensic bundle");
    assert!(outer_before.ok && inner_before.ok);
    assert!(
        outer_before
            .listed_paths
            .iter()
            .all(|p| !p.starts_with("raw_private")),
        "outer SHA256SUMS must never reference raw_private/"
    );

    // Every one of the 18 core PII categories + host home path must have been redacted!
    for &cat in RedactionCategory::ALL {
        assert!(
            bundle_out.redaction_stats.count(cat) >= 1,
            "expected >= 1 redaction hit for category {cat:?}"
        );
    }

    // Scan every text file in redacted_shareable/ and SUMMARY.md for ZERO leakage across all 18 PII tokens.
    let sensitive_tokens = [
        pii_imei.as_str(),
        pii_imsi.as_str(),
        pii_iccid.as_str(),
        pii_sn.as_str(),
        pii_udid.as_str(),
        pii_phone.as_str(),
        pii_email.as_str(),
        pii_ssid.as_str(),
        pii_bssid.as_str(),
        pii_psk.as_str(),
        pii_pass.as_str(),
        pii_mac.as_str(),
        pii_ipv4.as_str(),
        pii_ipv6.as_str(),
        pii_geo.as_str(),
        pii_jwt.as_str(),
        "abc987654",
        pem_body.as_str(),
        "testeruser",
    ];
    let mut shareable_text_files = vec![bundle_out.summary_path.clone()];
    for entry in fs::read_dir(&bundle_out.shareable_dir).expect("list redacted_shareable") {
        let p = entry.expect("dir entry").path();
        if p.extension().and_then(|e| e.to_str()) == Some("mp4") {
            verify_mp4_with_ffmpeg_and_ffprobe(&p, 128, 96);
        } else if p.is_file() {
            shareable_text_files.push(p);
        }
    }
    for path in &shareable_text_files {
        let content = fs::read_to_string(path).expect("read shareable text file");
        for &secret in &sensitive_tokens {
            assert!(
                !content.contains(secret),
                "PII token '{secret}' leaked into shareable file {}",
                path.display()
            );
        }
    }

    // Delete `raw_private/` completely -> outer SHA256SUMS MUST still pass 100%!
    fs::remove_dir_all(&bundle_out.raw_private_dir)
        .expect("remove raw_private directory before external sharing");
    assert!(!bundle_out.raw_private_dir.exists());

    let outer_after = verify_sha256sums(&bundle_out.bundle_dir, &bundle_out.sha256sums_path)
        .expect("re-verify outer SHA256SUMS after raw_private deletion");
    assert!(
        outer_after.ok
            && outer_after.missing_files.is_empty()
            && outer_after.mismatched_files.is_empty()
            && outer_after.verified_entries == outer_after.total_entries
            && outer_after.total_entries >= 6,
        "outer SHA256SUMS must stay 100% valid after deleting raw_private/: {outer_after:?}"
    );
}
