#define _GNU_SOURCE
#include "agent_config.h"
#include "capture_2a.h"
#include "dev_tap_ingest.h"
#include "proto_mux.h"

#include <fcntl.h>
#include <linux/input.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_checks = 0;
static atomic_int g_fails = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        atomic_fetch_add(&g_checks, 1);                                      \
        if (!(cond)) {                                                       \
            atomic_fetch_add(&g_fails, 1);                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

static void test_mux_header_and_rejects(void)
{
    for (uint8_t ch = 0u; ch < UD_CH_COUNT; ++ch) {
        ud_mux_hdr_t h;
        h.magic = UD_MUX_MAGIC;
        h.version = UD_MUX_VERSION;
        h.channel_id = ch;
        h.flags = (ch == UD_CH_VIDEO_PRIMARY) ? UD_FLAG_KEYFRAME : 0u;
        h.payload_len = (ch == UD_CH_INPUT)       ? UD_INPUT_RECORD_SIZE
                        : (ch == UD_CH_TELEMETRY) ? UD_TELEMETRY_SIZE
                        : (ch == UD_CH_LOGS)      ? (UD_LOG_SUBHDR_SIZE + 5u)
                                                  : 64u;
        h.pts_us = 1000000ULL + (uint64_t)ch * 100ULL;

        uint8_t wire[UD_MUX_HDR_SIZE];
        ud_mux_hdr_t dec;
        CHECK(ud_mux_encode_hdr(&h, wire) == UD_OK);
        CHECK(wire[0] == 0x55u && wire[1] == 0x01u && wire[2] == ch);
        CHECK(ud_mux_decode_hdr(wire, &dec) == UD_OK);
        CHECK(dec.magic == h.magic && dec.version == h.version &&
              dec.channel_id == h.channel_id && dec.flags == h.flags &&
              dec.payload_len == h.payload_len && dec.pts_us == h.pts_us);
    }

    /* Invalid magic */
    uint8_t bad[UD_MUX_HDR_SIZE] = {0x54u, 0x01u, 0x00u, 0x00u, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
    ud_mux_hdr_t out;
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_PROTOCOL);

    /* Invalid version */
    bad[0] = 0x55u;
    bad[1] = 0x02u;
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_PROTOCOL);

    /* Invalid channel */
    bad[1] = 0x01u;
    bad[2] = 0x07u;
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_PROTOCOL);

    /* Reserved flag bit 0x08 */
    bad[2] = 0x01u;
    bad[3] = 0x08u;
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_PROTOCOL);

    /* Control payload > 16 KiB */
    bad[2] = UD_CH_CONTROL;
    bad[3] = 0x00u;
    ud_store32_le(bad + 4u, UD_MAX_CONTROL_PAYLOAD + 1u);
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_BOUNDS);

    /* Media payload > 4 MiB */
    bad[2] = UD_CH_VIDEO_PRIMARY;
    ud_store32_le(bad + 4u, UD_MAX_FRAME_PAYLOAD + 1u);
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_BOUNDS);

    /* FLAG_PRIVACY_BLANK with payload_len != 0 MUST be rejected */
    bad[2] = UD_CH_VIDEO_PRIMARY;
    bad[3] = UD_FLAG_PRIVACY_BLANK;
    ud_store32_le(bad + 4u, 1u);
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_ERR_PROTOCOL);

    /* FLAG_PRIVACY_BLANK with payload_len == 0 MUST pass */
    ud_store32_le(bad + 4u, 0u);
    CHECK(ud_mux_decode_hdr(bad, &out) == UD_OK);
}

static void test_fixed_binary_records(void)
{
    /* 24B CH_INPUT */
    ud_input_event_t ev = {UD_INPUT_TOUCH_DOWN, 0u, 1u, 720, 1600, 128, 0, 0x01u};
    uint8_t in_wire[UD_INPUT_RECORD_SIZE];
    ud_input_event_t ev_dec;
    CHECK(ud_input_encode(&ev, in_wire) == UD_OK);
    CHECK(ud_input_decode(in_wire, &ev_dec) == UD_OK);
    CHECK(ev_dec.event_kind == UD_INPUT_TOUCH_DOWN && ev_dec.x_or_keycode == 720 &&
          ev_dec.y_or_scancode == 1600 && ev_dec.modifiers == 0x01u);

    in_wire[0] = 0u; /* invalid kind */
    CHECK(ud_input_decode(in_wire, &ev_dec) == UD_ERR_PROTOCOL);

    /* CH_INPUT reserved modifier bits (~0x0Fu) MUST be rejected on encode and decode */
    ud_input_event_t bad_mod = {UD_INPUT_KEY_DOWN, 0u, 0u, 30, 0, 0, 0, 0x10u};
    CHECK(ud_input_encode(&bad_mod, in_wire) == UD_ERR_PROTOCOL);
    ev.modifiers = 0x0Fu;
    CHECK(ud_input_encode(&ev, in_wire) == UD_OK);
    CHECK(ud_input_decode(in_wire, &ev_dec) == UD_OK && ev_dec.modifiers == 0x0Fu);
    ud_store32_le(in_wire + 20u, 0x80000001u);
    CHECK(ud_input_decode(in_wire, &ev_dec) == UD_ERR_PROTOCOL);

    /* 12B CH_LOGS subheader */
    ud_log_subhdr_t lsub = {UD_LOG_SRC_AVC, UD_LOG_LEVEL_WARN, 0u, 1765317000123ULL};
    uint8_t lwire[UD_LOG_SUBHDR_SIZE];
    ud_log_subhdr_t ldec;
    CHECK(ud_log_encode_subhdr(&lsub, lwire) == UD_OK);
    CHECK(ud_log_decode_subhdr(lwire, &ldec) == UD_OK);
    CHECK(ldec.source_id == UD_LOG_SRC_AVC && ldec.level == UD_LOG_LEVEL_WARN &&
          ldec.wall_ts_ms == 1765317000123ULL);

    lwire[2] = 1u; /* non-zero reserved */
    CHECK(ud_log_decode_subhdr(lwire, &ldec) == UD_ERR_PROTOCOL);

    /* 32B CH_TELEMETRY */
    ud_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.battery_mv = 4250u;
    tel.current_ua = -350000;
    tel.temp_decidegc = 325;
    tel.soc_pct = 88u;
    tel.dpms_flags = 0x03u;
    tel.brightness_primary = 2048u;
    tel.fps_x10_primary = 1200u;
    tel.fps_x10_secondary = 600u;
    tel.pd_mv = 9000u;
    tel.pd_ma = 3000u;
    tel.dropped_frames_total = 4u;

    uint8_t twire[UD_TELEMETRY_SIZE];
    ud_telemetry_t tdec;
    CHECK(ud_telemetry_encode(&tel, twire) == UD_OK);
    CHECK(ud_telemetry_decode(twire, &tdec) == UD_OK);
    CHECK(tdec.battery_mv == 4250u && tdec.current_ua == -350000 &&
          tdec.temp_decidegc == 325 && tdec.soc_pct == 88u &&
          tdec.dpms_flags == 0x03u && tdec.brightness_primary == 2048u &&
          tdec.pd_mv == 9000u && tdec.pd_ma == 3000u);

    twire[10] = 101u; /* soc_pct > 100 */
    CHECK(ud_telemetry_decode(twire, &tdec) == UD_ERR_PROTOCOL);

    /* CH_TELEMETRY reserved dpms_flags bits (~0x03u) MUST be rejected on encode and decode */
    ud_telemetry_t bad_dpms = tel;
    bad_dpms.dpms_flags = 0x04u;
    CHECK(ud_telemetry_encode(&bad_dpms, twire) == UD_ERR_PROTOCOL);
    CHECK(ud_telemetry_encode(&tel, twire) == UD_OK);
    twire[11] = 0x80u;
    CHECK(ud_telemetry_decode(twire, &tdec) == UD_ERR_PROTOCOL);
}

static void test_priority_queue_and_backpressure(void)
{
    ud_prio_queue_t q;
    CHECK(ud_prio_queue_init(&q) == UD_OK);

    /* Push in reverse priority order (lowest -> highest) */
    const uint8_t push_order[UD_CH_COUNT] = {
        UD_CH_LOGS,
        UD_CH_VIDEO_SECONDARY,
        UD_CH_VIDEO_PRIMARY,
        UD_CH_AUDIO,
        UD_CH_TELEMETRY,
        UD_CH_INPUT,
        UD_CH_CONTROL
    };
    uint8_t dummy[64];
    memset(dummy, 0xAB, sizeof(dummy));
    ud_log_subhdr_t ls = {UD_LOG_SRC_AGENT, UD_LOG_LEVEL_INFO, 0u, 1000ULL};
    (void)ud_log_encode_subhdr(&ls, dummy);

    for (size_t i = 0; i < UD_CH_COUNT; ++i) {
        uint8_t ch = push_order[i];
        ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, ch,
                          (ch == UD_CH_VIDEO_PRIMARY || ch == UD_CH_VIDEO_SECONDARY) ? UD_FLAG_KEYFRAME : 0u,
                          (ch == UD_CH_INPUT) ? UD_INPUT_RECORD_SIZE
                          : (ch == UD_CH_TELEMETRY) ? UD_TELEMETRY_SIZE
                                                    : 32u,
                          100ULL + i};
        CHECK(ud_prio_queue_push(&q, &h, dummy) == UD_OK);
    }

    /* Must pop in strict priority order */
    const uint8_t expect_order[UD_CH_COUNT] = {
        UD_CH_CONTROL,
        UD_CH_INPUT,
        UD_CH_TELEMETRY,
        UD_CH_AUDIO,
        UD_CH_VIDEO_PRIMARY,
        UD_CH_VIDEO_SECONDARY,
        UD_CH_LOGS
    };
    for (size_t i = 0; i < UD_CH_COUNT; ++i) {
        ud_mux_hdr_t out_h;
        uint8_t out_p[64];
        CHECK(ud_prio_queue_pop(&q, &out_h, out_p, sizeof(out_p)) == UD_OK);
        CHECK(out_h.channel_id == expect_order[i]);
    }

    /* Backpressure GOP P-frame drop until next IDR */
    ud_prio_queue_set_backpressure(&q, true);
    ud_mux_hdr_t pframe = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, 0u, 16u, 1000ULL};
    CHECK(ud_prio_queue_push(&q, &pframe, dummy) == UD_OK);
    CHECK(ud_prio_queue_dropped_video(&q) == 1u);
    CHECK(ud_prio_queue_total_count(&q) == 0u);

    /* Even after backpressure clears, P-frames stay dropped until IDR arrives */
    ud_prio_queue_set_backpressure(&q, false);
    CHECK(ud_prio_queue_push(&q, &pframe, dummy) == UD_OK);
    CHECK(ud_prio_queue_dropped_video(&q) == 2u);

    ud_mux_hdr_t idr = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, UD_FLAG_KEYFRAME, 16u, 1001ULL};
    CHECK(ud_prio_queue_push(&q, &idr, dummy) == UD_OK);
    CHECK(ud_prio_queue_total_count(&q) == 1u);
    /* Next P-frame after IDR passes */
    CHECK(ud_prio_queue_push(&q, &pframe, dummy) == UD_OK);
    CHECK(ud_prio_queue_total_count(&q) == 2u);

    /* Drain video */
    ud_mux_hdr_t tmp_h;
    uint8_t tmp_p[64];
    while (ud_prio_queue_pop(&q, &tmp_h, tmp_p, sizeof(tmp_p)) == UD_OK) {
    }

    /* Non-error log drop preserves ERROR logs */
    for (size_t i = 0; i < UD_PRIO_Q_SLOTS_PER_CH; ++i) {
        uint8_t lbuf[20];
        ud_log_subhdr_t sub = {UD_LOG_SRC_HILOG,
                               (i % 2u == 0u) ? UD_LOG_LEVEL_DEBUG : UD_LOG_LEVEL_ERROR,
                               0u, 2000ULL + i};
        (void)ud_log_encode_subhdr(&sub, lbuf);
        memcpy(lbuf + 12u, "logmsg00", 8u);
        ud_mux_hdr_t lh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_LOGS, 0u, 20u, 2000ULL + i};
        CHECK(ud_prio_queue_push(&q, &lh, lbuf) == UD_OK);
    }
    /* Push another ERROR log -> must evict oldest DEBUG log, NOT ERROR */
    uint8_t err_buf[20];
    ud_log_subhdr_t esub = {UD_LOG_SRC_HILOG, UD_LOG_LEVEL_FATAL, 0u, 9999ULL};
    (void)ud_log_encode_subhdr(&esub, err_buf);
    memcpy(err_buf + 12u, "fatalmsg", 8u);
    ud_mux_hdr_t eh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_LOGS, 0u, 20u, 9999ULL};
    CHECK(ud_prio_queue_push(&q, &eh, err_buf) == UD_OK);
    CHECK(ud_prio_queue_dropped_logs(&q) == 1u);

    size_t err_or_fatal_seen = 0u;
    while (ud_prio_queue_pop(&q, &tmp_h, tmp_p, sizeof(tmp_p)) == UD_OK) {
        if (tmp_p[1] >= UD_LOG_LEVEL_ERROR) {
            err_or_fatal_seen++;
        }
    }
    CHECK(err_or_fatal_seen == (UD_PRIO_Q_SLOTS_PER_CH / 2u) + 1u);

    ud_prio_queue_destroy(&q);
}

static void test_nanopb_control_envelopes(void)
{
    uniodeck_proto_v1_ControlEnvelope *env =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
    uniodeck_proto_v1_ControlEnvelope *dec =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*dec));
    uint8_t *buf = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(env != NULL && dec != NULL && buf != NULL);
    if (env == NULL || dec == NULL || buf == NULL) {
        free(env);
        free(dec);
        free(buf);
        return;
    }

    /* StreamControl partial optional fields */
    env->request_id = 101u;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_stream_control_tag;
    env->payload.stream_control.has_enable_video_primary = true;
    env->payload.stream_control.enable_video_primary = true;
    env->payload.stream_control.has_enable_audio = false;
    env->payload.stream_control.has_target_fps_primary = true;
    env->payload.stream_control.target_fps_primary = 60u;

    size_t enc_len = 0u;
    CHECK(ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &enc_len) == UD_OK);
    CHECK(ud_control_decode(buf, enc_len, dec) == UD_OK);
    CHECK(dec->request_id == 101u);
    CHECK(dec->which_payload == uniodeck_proto_v1_ControlEnvelope_stream_control_tag);
    CHECK(dec->payload.stream_control.has_enable_video_primary &&
          dec->payload.stream_control.enable_video_primary);
    CHECK(!dec->payload.stream_control.has_enable_audio);
    CHECK(dec->payload.stream_control.has_target_fps_primary &&
          dec->payload.stream_control.target_fps_primary == 60u);

    /* UiTreeChunk 8192-byte chunk round-trip */
    memset(env, 0, sizeof(*env));
    env->request_id = 202u;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
    env->payload.ui_tree_chunk.chunk_index = 0u;
    env->payload.ui_tree_chunk.total_chunks = 2u;
    env->payload.ui_tree_chunk.is_request = false;
    env->payload.ui_tree_chunk.json_chunk.size = 8192u;
    memset(env->payload.ui_tree_chunk.json_chunk.bytes, 'A', 8192u);
    CHECK(ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &enc_len) == UD_OK);
    CHECK(enc_len <= UD_MAX_CONTROL_PAYLOAD);
    CHECK(ud_control_decode(buf, enc_len, dec) == UD_OK);
    CHECK(dec->payload.ui_tree_chunk.json_chunk.size == 8192u);

    /* Full 40-byte Hello.session_id round-trip (control.options max_length:40 -> [41]) */
    memset(env, 0, sizeof(*env));
    env->request_id = 303u;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_hello_tag;
    env->payload.hello.protocol_version = UNIODECK_PROTOCOL_VERSION;
    const char *sid40 = "0123456789abcdef0123456789abcdef01234567";
    CHECK(strlen(sid40) == 40u);
    ud_strlcpy(env->payload.hello.session_id, sid40, sizeof(env->payload.hello.session_id));
    CHECK(ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &enc_len) == UD_OK);
    CHECK(ud_control_decode(buf, enc_len, dec) == UD_OK);
    CHECK(strlen(dec->payload.hello.session_id) == 40u);
    CHECK(strcmp(dec->payload.hello.session_id, sid40) == 0);

    /* Full 4096-byte UTF-8 Utf8TextCommit & ClipboardSync round-trip (max_length:4096 -> [4097]) */
    memset(env, 0, sizeof(*env));
    env->request_id = 304u;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_utf8_text_commit_tag;
    /* Fill 1365 * 3 = 4095 bytes of 3-byte UTF-8 ('中' = E4 B8 AD) + 1 ASCII '!' = 4096 bytes */
    for (size_t i = 0u; i < 1365u; ++i) {
        env->payload.utf8_text_commit.text[i * 3u + 0u] = (char)0xE4;
        env->payload.utf8_text_commit.text[i * 3u + 1u] = (char)0xB8;
        env->payload.utf8_text_commit.text[i * 3u + 2u] = (char)0xAD;
    }
    env->payload.utf8_text_commit.text[4095] = '!';
    env->payload.utf8_text_commit.text[4096] = '\0';
    env->payload.utf8_text_commit.preserve_clipboard = true;
    CHECK(strlen(env->payload.utf8_text_commit.text) == 4096u);
    CHECK(ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &enc_len) == UD_OK);
    CHECK(enc_len <= UD_MAX_CONTROL_PAYLOAD);
    CHECK(ud_control_decode(buf, enc_len, dec) == UD_OK);
    CHECK(strlen(dec->payload.utf8_text_commit.text) == 4096u);
    CHECK(memcmp(dec->payload.utf8_text_commit.text, env->payload.utf8_text_commit.text, 4096u) == 0);

    /* ClipboardSync 4096-byte UTF-8 */
    char clip4096[4097];
    memcpy(clip4096, env->payload.utf8_text_commit.text, 4097u);
    memset(env, 0, sizeof(*env));
    env->request_id = 305u;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_clipboard_sync_tag;
    env->payload.clipboard_sync.is_set = true;
    memcpy(env->payload.clipboard_sync.text, clip4096, 4097u);
    CHECK(ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &enc_len) == UD_OK);
    CHECK(ud_control_decode(buf, enc_len, dec) == UD_OK);
    CHECK(strlen(dec->payload.clipboard_sync.text) == 4096u);
    CHECK(memcmp(dec->payload.clipboard_sync.text, clip4096, 4096u) == 0);

    /* log_collector UTF-8 boundary truncation & trailing NUL stripping */
    {
        ud_log_collector_t lc;
        ud_prio_queue_t lq;
        ud_log_collector_init(&lc);
        CHECK(ud_prio_queue_init(&lq) == UD_OK);

        const char nul_tail[10] = {'h', 'i', 'l', 'o', 'g', '\0', '\0', '\0', '\0', '\0'};
        CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_HILOG, UD_LOG_LEVEL_INFO,
                                    100ULL, 1000ULL, nul_tail, sizeof(nul_tail),
                                    NULL, NULL, &lq) == UD_OK);
        ud_mux_hdr_t lh;
        uint8_t lpl[UD_LOG_SUBHDR_SIZE + 32u];
        CHECK(ud_prio_queue_pop(&lq, &lh, lpl, sizeof(lpl)) == UD_OK);
        CHECK(lh.payload_len == UD_LOG_SUBHDR_SIZE + 5u);
        CHECK(memcmp(lpl + UD_LOG_SUBHDR_SIZE, "hilog", 5u) == 0);

        /* Over-long (> UD_MAX_LOG_TEXT = 65524) with 3-byte UTF-8 '中' straddling byte 65524 */
        size_t big_len = UD_MAX_LOG_TEXT + 16u;
        char *big_utf8 = (char *)malloc(big_len);
        uint8_t *big_out = (uint8_t *)malloc(UD_LOG_SUBHDR_SIZE + UD_MAX_LOG_TEXT);
        CHECK(big_utf8 != NULL && big_out != NULL);
        if (big_utf8 != NULL && big_out != NULL) {
            memset(big_utf8, 'a', UD_MAX_LOG_TEXT - 1u);
            /* Place 3-byte char at offset 65523..65525 -> straddles max 65524 */
            big_utf8[UD_MAX_LOG_TEXT - 1u] = (char)0xE4;
            big_utf8[UD_MAX_LOG_TEXT + 0u] = (char)0xB8;
            big_utf8[UD_MAX_LOG_TEXT + 1u] = (char)0xAD;
            memset(big_utf8 + UD_MAX_LOG_TEXT + 2u, 'z', big_len - (UD_MAX_LOG_TEXT + 2u));

            CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_AGENT, UD_LOG_LEVEL_INFO,
                                        200ULL, 2000ULL, big_utf8, big_len,
                                        NULL, NULL, &lq) == UD_OK);
            CHECK(ud_prio_queue_pop(&lq, &lh, big_out, UD_LOG_SUBHDR_SIZE + UD_MAX_LOG_TEXT) == UD_OK);
            CHECK(lh.payload_len == UD_LOG_SUBHDR_SIZE + (UD_MAX_LOG_TEXT - 1u));

            /* Place 4-byte Emoji '🚀' (F0 9F 9A 80) at offset 65522..65525 -> straddles 65524 */
            memset(big_utf8, 'b', UD_MAX_LOG_TEXT - 2u);
            big_utf8[UD_MAX_LOG_TEXT - 2u] = (char)0xF0;
            big_utf8[UD_MAX_LOG_TEXT - 1u] = (char)0x9F;
            big_utf8[UD_MAX_LOG_TEXT + 0u] = (char)0x9A;
            big_utf8[UD_MAX_LOG_TEXT + 1u] = (char)0x80;
            CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_AGENT, UD_LOG_LEVEL_INFO,
                                        300ULL, 3000ULL, big_utf8, big_len,
                                        NULL, NULL, &lq) == UD_OK);
            CHECK(ud_prio_queue_pop(&lq, &lh, big_out, UD_LOG_SUBHDR_SIZE + UD_MAX_LOG_TEXT) == UD_OK);
            CHECK(lh.payload_len == UD_LOG_SUBHDR_SIZE + (UD_MAX_LOG_TEXT - 2u));
        }
        free(big_utf8);
        free(big_out);
        ud_prio_queue_destroy(&lq);
    }

    /* Telemetry immediate dpms/brightness emit check */
    ud_telemetry_sampler_t ts;
    ud_telemetry_sampler_init(&ts);
    ud_telemetry_t ov;
    memset(&ov, 0, sizeof(ov));
    ov.soc_pct = 80u;
    ov.dpms_flags = 1u;
    ov.brightness_primary = 1000u;
    ud_telemetry_sampler_set_override(&ts, &ov);

    ud_telemetry_t snap;
    bool emit = false, imm = false;
    CHECK(ud_telemetry_sampler_poll(&ts, 100000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit && imm);
    /* 100 ms later with no change -> should NOT emit */
    CHECK(ud_telemetry_sampler_poll(&ts, 200000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(!emit && !imm);
    /* 10 ms later with brightness changed -> MUST emit immediately */
    ov.brightness_primary = 0u;
    ov.dpms_flags = 0u;
    ud_telemetry_sampler_set_override(&ts, &ov);
    CHECK(ud_telemetry_sampler_poll(&ts, 210000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit && imm && snap.brightness_primary == 0u && snap.dpms_flags == 0u);

    free(env);
    free(dec);
    free(buf);
}

static void write_text_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    if (fd >= 0) {
        size_t len = strlen(content);
        ssize_t n = write(fd, content, len);
        CHECK(n == (ssize_t)len);
        close(fd);
    }
}

static void test_telemetry_sysfs_normalization_and_zero_defaults(void)
{
    /* 1. Direct brightness linear normalization checks (16383 -> 4095, 0 -> 0 exact) */
    CHECK(ud_telemetry_normalize_brightness(0, 16383) == 0u);
    CHECK(ud_telemetry_normalize_brightness(1, 16383) == 1u);
    CHECK(ud_telemetry_normalize_brightness(8192, 16383) == 2047u);
    CHECK(ud_telemetry_normalize_brightness(16383, 16383) == 4095u);
    CHECK(ud_telemetry_normalize_brightness(20000, 16383) == 4095u);
    CHECK(ud_telemetry_normalize_brightness(-5, 16383) == 0u);
    CHECK(ud_telemetry_normalize_brightness(0, 4095) == 0u);
    CHECK(ud_telemetry_normalize_brightness(2048, 4095) == 2048u);
    CHECK(ud_telemetry_normalize_brightness(4095, 4095) == 4095u);
    CHECK(ud_telemetry_normalize_brightness(255, 255) == 4095u);
    CHECK(ud_telemetry_normalize_brightness(128, 255) == 2055u);

    /* 2. Missing sysfs MUST report honest zeros (NO fake 4100/80/1024/300 defaults) */
    char empty_root[64];
    (void)snprintf(empty_root, sizeof(empty_root), ".ud_tsys_empty_%ld", (long)getpid());
    CHECK(ud_uds_ensure_dir_0700(empty_root) == UD_OK);

    ud_telemetry_sampler_t ts_empty;
    ud_telemetry_sampler_init(&ts_empty);
    ud_telemetry_sampler_set_sysfs_root(&ts_empty, empty_root);

    ud_telemetry_t snap;
    bool emit = false, imm = false;
    CHECK(ud_telemetry_sampler_poll(&ts_empty, 100000ULL, 3u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit);
    CHECK(snap.battery_mv == 0u);
    CHECK(snap.current_ua == 0);
    CHECK(snap.temp_decidegc == 0);
    CHECK(snap.soc_pct == 0u);
    CHECK(snap.brightness_primary == 0u);
    CHECK(snap.dpms_flags == 0u);
    CHECK(snap.pd_mv == 0u);
    CHECK(snap.pd_ma == 0u);
    CHECK(snap.dropped_frames_total == 3u);
    (void)rmdir(empty_root);

    /* 3. Real sysfs parsing: battery + USB PD + 16383 backlight scaling */
    char mock_root[64];
    (void)snprintf(mock_root, sizeof(mock_root), ".ud_tsys_mock_%ld", (long)getpid());
    char d_bat[128], d_usb[128], d_bl[128];
    (void)snprintf(d_bat, sizeof(d_bat), "%s/class/power_supply/battery", mock_root);
    (void)snprintf(d_usb, sizeof(d_usb), "%s/class/power_supply/usb", mock_root);
    (void)snprintf(d_bl, sizeof(d_bl), "%s/class/backlight/panel0-backlight", mock_root);
    CHECK(ud_uds_ensure_dir_0700(d_bat) == UD_OK);
    CHECK(ud_uds_ensure_dir_0700(d_usb) == UD_OK);
    CHECK(ud_uds_ensure_dir_0700(d_bl) == UD_OK);

    char p_bat_v[160], p_bat_c[160], p_bat_t[160], p_bat_cap[160];
    char p_usb_v[160], p_usb_c[160], p_bl_max[160], p_bl_bri[160];
    (void)snprintf(p_bat_v, sizeof(p_bat_v), "%s/voltage_now", d_bat);
    (void)snprintf(p_bat_c, sizeof(p_bat_c), "%s/current_now", d_bat);
    (void)snprintf(p_bat_t, sizeof(p_bat_t), "%s/temp", d_bat);
    (void)snprintf(p_bat_cap, sizeof(p_bat_cap), "%s/capacity", d_bat);
    (void)snprintf(p_usb_v, sizeof(p_usb_v), "%s/voltage_now", d_usb);
    (void)snprintf(p_usb_c, sizeof(p_usb_c), "%s/current_now", d_usb);
    (void)snprintf(p_bl_max, sizeof(p_bl_max), "%s/max_brightness", d_bl);
    (void)snprintf(p_bl_bri, sizeof(p_bl_bri), "%s/brightness", d_bl);

    write_text_file(p_bat_v, "4444000\n");
    write_text_file(p_bat_c, "-320000\n");
    write_text_file(p_bat_t, "285\n");
    write_text_file(p_bat_cap, "92\n");
    write_text_file(p_usb_v, "9000000\n");
    write_text_file(p_usb_c, "2500000\n");
    write_text_file(p_bl_max, "16383\n");
    write_text_file(p_bl_bri, "8192\n");

    ud_telemetry_sampler_t ts_mock;
    ud_telemetry_sampler_init(&ts_mock);
    ud_telemetry_sampler_set_sysfs_root(&ts_mock, mock_root);

    CHECK(ud_telemetry_sampler_poll(&ts_mock, 100000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit && imm);
    CHECK(snap.battery_mv == 4444u);
    CHECK(snap.current_ua == -320000);
    CHECK(snap.temp_decidegc == 285);
    CHECK(snap.soc_pct == 92u);
    CHECK(snap.pd_mv == 9000u);
    CHECK(snap.pd_ma == 2500u);
    CHECK(snap.brightness_primary == 2047u);
    CHECK(snap.dpms_flags == 0x01u);

    /* Brightness drops to 0 -> strictly 0 and immediate DPMS OFF emit */
    write_text_file(p_bl_bri, "0\n");
    CHECK(ud_telemetry_sampler_poll(&ts_mock, 110000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit && imm && snap.brightness_primary == 0u && snap.dpms_flags == 0x00u);

    /* Brightness rises to 16383 -> strictly 4095 and immediate DPMS ON emit */
    write_text_file(p_bl_bri, "16383\n");
    CHECK(ud_telemetry_sampler_poll(&ts_mock, 120000ULL, 0u, &snap, &emit, &imm) == UD_OK);
    CHECK(emit && imm && snap.brightness_primary == 4095u && snap.dpms_flags == 0x01u);

    /* Cleanup mock sysfs tree */
    (void)unlink(p_bat_v);
    (void)unlink(p_bat_c);
    (void)unlink(p_bat_t);
    (void)unlink(p_bat_cap);
    (void)unlink(p_usb_v);
    (void)unlink(p_usb_c);
    (void)unlink(p_bl_max);
    (void)unlink(p_bl_bri);
    (void)rmdir(d_bat);
    (void)rmdir(d_usb);
    (void)rmdir(d_bl);
    char d_ps[128], d_bl_p[128], d_cls[128];
    (void)snprintf(d_ps, sizeof(d_ps), "%s/class/power_supply", mock_root);
    (void)snprintf(d_bl_p, sizeof(d_bl_p), "%s/class/backlight", mock_root);
    (void)snprintf(d_cls, sizeof(d_cls), "%s/class", mock_root);
    (void)rmdir(d_ps);
    (void)rmdir(d_bl_p);
    (void)rmdir(d_cls);
    (void)rmdir(mock_root);
}

typedef struct mock_input_cap {
    char bin[64];
    char args[12][32];
    size_t argc;
    size_t calls;
} mock_input_cap_t;

static ud_status_t mock_input_exec(const char *bin_path, char *const argv[], void *user_ctx)
{
    mock_input_cap_t *c = (mock_input_cap_t *)user_ctx;
    ud_strlcpy(c->bin, bin_path != NULL ? bin_path : "", sizeof(c->bin));
    c->argc = 0u;
    for (size_t i = 0u; i < 12u && argv != NULL && argv[i] != NULL; ++i) {
        ud_strlcpy(c->args[i], argv[i], sizeof(c->args[i]));
        c->argc++;
    }
    c->calls++;
    return UD_OK;
}

static size_t drain_input_events(int fd, struct input_event *out, size_t cap)
{
    size_t count = 0u;
    while (count < cap) {
        ssize_t n = read(fd, &out[count], sizeof(struct input_event));
        if (n == (ssize_t)sizeof(struct input_event)) {
            count++;
        } else {
            break;
        }
    }
    return count;
}

static void test_input_2a_ohos_keycode_mapping(void)
{
    static const struct {
        int32_t in_code;
        int32_t expect_code;
        const char *expect_str;
    } k_cases[] = {
        {102, 1, "1"},
        {158, 2, "2"},
        {114, 17, "17"},
        {115, 16, "16"},
        {116, 18, "18"},
        {139, 2067, "2067"},
        {580, 2078, "2078"},
        {103, 2012, "2012"},
        {108, 2013, "2013"},
        {105, 2014, "2014"},
        {106, 2015, "2015"},
        {111, 2071, "2071"},
        /* Native OHOS keycodes must pass through untouched */
        {1, 1, "1"},
        {2, 2, "2"},
        {16, 16, "16"},
        {17, 17, "17"},
        {18, 18, "18"},
        {2000, 2000, "2000"},
        {2054, 2054, "2054"},
        {2100, 2100, "2100"},
    };

    for (size_t i = 0u; i < sizeof(k_cases) / sizeof(k_cases[0]); ++i) {
        CHECK(ud_input_2a_map_keycode(k_cases[i].in_code) == k_cases[i].expect_code);

        mock_input_cap_t cap_down;
        memset(&cap_down, 0, sizeof(cap_down));
        ud_input_event_t ev_down = {UD_INPUT_KEY_DOWN, 0u, 0u, k_cases[i].in_code, 0, 0, 0, 0u};
        CHECK(ud_input_2a_dispatch(&ev_down, mock_input_exec, &cap_down) == UD_OK);
        CHECK(cap_down.calls == 1u && cap_down.argc == 6u);
        CHECK(strcmp(cap_down.bin, "/system/bin/uinput") == 0);
        CHECK(strcmp(cap_down.args[1], "-K") == 0);
        CHECK(strcmp(cap_down.args[2], "-d") == 0);
        CHECK(strcmp(cap_down.args[3], k_cases[i].expect_str) == 0);
        CHECK(strcmp(cap_down.args[4], "-u") == 0);
        CHECK(strcmp(cap_down.args[5], k_cases[i].expect_str) == 0);

        mock_input_cap_t cap_up;
        memset(&cap_up, 0, sizeof(cap_up));
        ud_input_event_t ev_up = {UD_INPUT_KEY_UP, 0u, 0u, k_cases[i].in_code, 0, 0, 0, 0u};
        CHECK(ud_input_2a_dispatch(&ev_up, mock_input_exec, &cap_up) == UD_OK);
        CHECK(cap_up.calls == 0u); /* CLI mode skips redundant KEY_UP */
    }

    /* Bidirectional OHOS -> Linux evdev keycode mapping */
    CHECK(ud_input_ohos_to_linux_keycode(1) == KEY_HOME);
    CHECK(ud_input_ohos_to_linux_keycode(2) == KEY_BACK);
    CHECK(ud_input_ohos_to_linux_keycode(16) == KEY_VOLUMEUP);
    CHECK(ud_input_ohos_to_linux_keycode(17) == KEY_VOLUMEDOWN);
    CHECK(ud_input_ohos_to_linux_keycode(18) == KEY_POWER);
    CHECK(ud_input_ohos_to_linux_keycode(2067) == KEY_MENU);
    CHECK(ud_input_ohos_to_linux_keycode(2078) == KEY_APPSELECT);
    CHECK(ud_input_ohos_to_linux_keycode(2012) == KEY_UP);
    CHECK(ud_input_ohos_to_linux_keycode(2013) == KEY_DOWN);
    CHECK(ud_input_ohos_to_linux_keycode(2014) == KEY_LEFT);
    CHECK(ud_input_ohos_to_linux_keycode(2015) == KEY_RIGHT);
    CHECK(ud_input_ohos_to_linux_keycode(2054) == KEY_ENTER);
    CHECK(ud_input_ohos_to_linux_keycode(2055) == KEY_BACKSPACE);
    CHECK(ud_input_ohos_to_linux_keycode(2050) == KEY_SPACE);
    CHECK(ud_input_ohos_to_linux_keycode(2070) == KEY_ESC);
    CHECK(ud_input_ohos_to_linux_keycode(2049) == KEY_TAB);
    CHECK(ud_input_ohos_to_linux_keycode(2071) == KEY_DELETE);
    CHECK(ud_input_ohos_to_linux_keycode(2000) == KEY_0);
    CHECK(ud_input_ohos_to_linux_keycode(2001) == KEY_1);
    CHECK(ud_input_ohos_to_linux_keycode(2009) == KEY_9);
    CHECK(ud_input_ohos_to_linux_keycode(2017) == KEY_A);
    CHECK(ud_input_ohos_to_linux_keycode(2033) == KEY_Q);
    CHECK(ud_input_ohos_to_linux_keycode(2042) == KEY_Z);
    CHECK(ud_input_ohos_to_linux_keycode(99999) == -1);
}

static void test_input_engine_cli_gestures_and_uinput_direct(void)
{
    /* 1. Portable 2A CLI fallback gesture state machine (non-writable uinput_path) */
    mock_input_cap_t cap;
    memset(&cap, 0, sizeof(cap));
    ud_input_engine_t eng;
    CHECK(ud_input_engine_init(&eng, "/nonexistent/uinput", mock_input_exec, &cap) == UD_OK);
    ud_input_engine_set_display_size(&eng, 1440u, 3200u);

    /* 1a. Short tap (<18px, <450ms) -> single-process -T -c x y (zero fork on DOWN/MOVE) */
    ud_input_event_t down = {UD_INPUT_TOUCH_DOWN, 0u, 0u, 500, 1000, 512, 0, 0u};
    ud_input_event_t move = {UD_INPUT_TOUCH_MOVE, 0u, 0u, 505, 1004, 512, 0, 0u};
    ud_input_event_t up = {UD_INPUT_TOUCH_UP, 0u, 0u, 506, 1005, 0, 0, 0u};
    CHECK(ud_input_engine_dispatch(&eng, &down, 1000000ULL) == UD_OK);
    CHECK(cap.calls == 0u);
    CHECK(ud_input_engine_dispatch(&eng, &move, 1050000ULL) == UD_OK);
    CHECK(cap.calls == 0u); /* NEVER emits illegal 2-arg -T -m x y */
    CHECK(ud_input_engine_dispatch(&eng, &up, 1120000ULL) == UD_OK);
    CHECK(cap.calls == 1u && cap.argc == 5u);
    CHECK(strcmp(cap.args[1], "-T") == 0 && strcmp(cap.args[2], "-c") == 0 &&
          strcmp(cap.args[3], "506") == 0 && strcmp(cap.args[4], "1005") == 0);

    /* 1b. Long press (<18px, >=450ms) -> -T -d x0 y0 -i dur -u x1 y1 */
    memset(&cap, 0, sizeof(cap));
    CHECK(ud_input_engine_dispatch(&eng, &down, 2000000ULL) == UD_OK);
    CHECK(ud_input_engine_dispatch(&eng, &up, 2650000ULL) == UD_OK);
    CHECK(cap.calls == 1u && cap.argc == 10u);
    CHECK(strcmp(cap.args[1], "-T") == 0 && strcmp(cap.args[2], "-d") == 0 &&
          strcmp(cap.args[3], "500") == 0 && strcmp(cap.args[4], "1000") == 0 &&
          strcmp(cap.args[5], "-i") == 0 && strcmp(cap.args[6], "650") == 0 &&
          strcmp(cap.args[7], "-u") == 0 && strcmp(cap.args[8], "506") == 0 &&
          strcmp(cap.args[9], "1005") == 0);

    /* 1c. 4-coordinate swipe (>=18px) -> -T -m x0 y0 x1 y1 dur_ms (clamped 80..1500) */
    memset(&cap, 0, sizeof(cap));
    ud_input_event_t s_down = {UD_INPUT_TOUCH_DOWN, 0u, 1u, 720, 2800, 512, 0, 0u};
    ud_input_event_t s_move = {UD_INPUT_TOUCH_MOVE, 0u, 1u, 720, 1800, 512, 0, 0u};
    ud_input_event_t s_up = {UD_INPUT_TOUCH_UP, 0u, 1u, 720, 900, 0, 0, 0u};
    CHECK(ud_input_engine_dispatch(&eng, &s_down, 3000000ULL) == UD_OK);
    CHECK(ud_input_engine_dispatch(&eng, &s_move, 3100000ULL) == UD_OK);
    CHECK(cap.calls == 0u);
    CHECK(ud_input_engine_dispatch(&eng, &s_up, 3250000ULL) == UD_OK);
    CHECK(cap.calls == 1u && cap.argc == 8u);
    CHECK(strcmp(cap.args[1], "-T") == 0 && strcmp(cap.args[2], "-m") == 0 &&
          strcmp(cap.args[3], "720") == 0 && strcmp(cap.args[4], "2800") == 0 &&
          strcmp(cap.args[5], "720") == 0 && strcmp(cap.args[6], "900") == 0 &&
          strcmp(cap.args[7], "250") == 0);

    /* 1d. Scroll -> -T -m x y0 x y1 180 */
    memset(&cap, 0, sizeof(cap));
    ud_input_event_t scr = {UD_INPUT_SCROLL, 0u, 0u, 720, 1600, 0, 120, 0u};
    CHECK(ud_input_engine_dispatch(&eng, &scr, 4000000ULL) == UD_OK);
    CHECK(cap.calls == 1u && cap.argc == 8u);
    CHECK(strcmp(cap.args[1], "-T") == 0 && strcmp(cap.args[2], "-m") == 0 &&
          strcmp(cap.args[3], "720") == 0 && strcmp(cap.args[4], "1600") == 0 &&
          strcmp(cap.args[5], "720") == 0 && strcmp(cap.args[6], "1240") == 0 &&
          strcmp(cap.args[7], "180") == 0);

    /* 1e. Atomic single-process key press+release on KEY_DOWN, skip KEY_UP */
    memset(&cap, 0, sizeof(cap));
    ud_input_event_t kd = {UD_INPUT_KEY_DOWN, 0u, 0u, 18, 0, 0, 0, 0u};
    ud_input_event_t ku = {UD_INPUT_KEY_UP, 0u, 0u, 18, 0, 0, 0, 0u};
    CHECK(ud_input_engine_dispatch(&eng, &kd, 5000000ULL) == UD_OK);
    CHECK(cap.calls == 1u && cap.argc == 6u);
    CHECK(strcmp(cap.args[1], "-K") == 0 && strcmp(cap.args[2], "-d") == 0 &&
          strcmp(cap.args[3], "18") == 0 && strcmp(cap.args[4], "-u") == 0 &&
          strcmp(cap.args[5], "18") == 0);
    CHECK(ud_input_engine_dispatch(&eng, &ku, 5050000ULL) == UD_OK);
    CHECK(cap.calls == 1u);

    /* 1f. ABORT_ALL_TOUCH clears in-flight gesture without emitting ghost tap */
    memset(&cap, 0, sizeof(cap));
    CHECK(ud_input_engine_dispatch(&eng, &down, 6000000ULL) == UD_OK);
    CHECK(ud_input_engine_abort_all(&eng, 6010000ULL) == UD_OK);
    CHECK(cap.calls == 0u && eng.active_mask == 0u);
    ud_input_engine_destroy(&eng);

    /* 2. Direct /dev/uinput MT Type B + Virtual Keys verification via mock pipes */
    int touch_pipe[2] = {-1, -1};
    int kbd_pipe[2] = {-1, -1};
    CHECK(pipe2(touch_pipe, O_NONBLOCK | O_CLOEXEC) == 0);
    CHECK(pipe2(kbd_pipe, O_NONBLOCK | O_CLOEXEC) == 0);
    if (touch_pipe[0] >= 0 && kbd_pipe[0] >= 0) {
        memset(&cap, 0, sizeof(cap));
        ud_input_engine_t ueng;
        CHECK(ud_input_engine_init(&ueng, NULL, mock_input_exec, &cap) == UD_OK);
        ud_input_engine_attach_mock_fds(&ueng, touch_pipe[1], kbd_pipe[1], 1440u, 3200u);
        ud_input_engine_set_scroll_step_us(&ueng, 0u);

        struct input_event evs[128];

        /* Multi-touch slot 0 down -> BTN_TOUCH=1, BTN_TOOL_FINGER=1, SYN_REPORT */
        ud_input_event_t td0 = {UD_INPUT_TOUCH_DOWN, 0u, 0u, 300, 600, 700, 0, 0u};
        CHECK(ud_input_engine_dispatch(&ueng, &td0, 1000ULL) == UD_OK);
        size_t n = drain_input_events(touch_pipe[0], evs, 128u);
        CHECK(n == 9u);
        if (n == 9u) {
            CHECK(evs[0].type == EV_ABS && evs[0].code == ABS_MT_SLOT && evs[0].value == 0);
            CHECK(evs[1].type == EV_ABS && evs[1].code == ABS_MT_TRACKING_ID && evs[1].value > 0);
            CHECK(evs[2].type == EV_ABS && evs[2].code == ABS_MT_POSITION_X && evs[2].value == 300);
            CHECK(evs[3].type == EV_ABS && evs[3].code == ABS_MT_POSITION_Y && evs[3].value == 600);
            CHECK(evs[4].type == EV_ABS && evs[4].code == ABS_MT_TOUCH_MAJOR && evs[4].value == 16);
            CHECK(evs[5].type == EV_ABS && evs[5].code == ABS_MT_PRESSURE && evs[5].value == 700);
            CHECK(evs[6].type == EV_KEY && evs[6].code == BTN_TOUCH && evs[6].value == 1);
            CHECK(evs[7].type == EV_KEY && evs[7].code == BTN_TOOL_FINGER && evs[7].value == 1);
            CHECK(evs[8].type == EV_SYN && evs[8].code == SYN_REPORT);
        }

        /* Second finger slot 1 down + move -> does NOT re-emit BTN_TOUCH */
        ud_input_event_t td1 = {UD_INPUT_TOUCH_DOWN, 0u, 1u, 900, 1200, 500, 0, 0u};
        CHECK(ud_input_engine_dispatch(&ueng, &td1, 1010ULL) == UD_OK);
        n = drain_input_events(touch_pipe[0], evs, 128u);
        CHECK(n == 7u && evs[0].value == 1 && evs[6].type == EV_SYN);

        /* ABORT_ALL_TOUCH releases both slot 0 & slot 1 + BTN_TOUCH=0 + BTN_TOOL_FINGER=0 */
        CHECK(ud_input_engine_abort_all(&ueng, 1020ULL) == UD_OK);
        n = drain_input_events(touch_pipe[0], evs, 128u);
        CHECK(n == 7u && ueng.active_mask == 0u);
        if (n == 7u) {
            CHECK(evs[1].code == ABS_MT_TRACKING_ID && evs[1].value == -1);
            CHECK(evs[3].code == ABS_MT_TRACKING_ID && evs[3].value == -1);
            CHECK(evs[4].code == BTN_TOUCH && evs[4].value == 0);
            CHECK(evs[5].code == BTN_TOOL_FINGER && evs[5].value == 0);
            CHECK(evs[6].type == EV_SYN);
        }

        /* Direct uinput 6-step smooth scroll: 1 DOWN (9) + 6 MOVE (6*6=36) + 1 UP (5) = 50 events */
        CHECK(ud_input_engine_dispatch(&ueng, &scr, 2000ULL) == UD_OK);
        n = drain_input_events(touch_pipe[0], evs, 128u);
        CHECK(n == 50u && ueng.active_mask == 0u);

        /* Direct uinput known key (OHOS 1 -> KEY_HOME=102) + unknown key CLI fallback */
        ud_input_event_t kh_d = {UD_INPUT_KEY_DOWN, 0u, 0u, 1, 0, 0, 0, 0u};
        ud_input_event_t kh_u = {UD_INPUT_KEY_UP, 0u, 0u, 1, 0, 0, 0, 0u};
        CHECK(ud_input_engine_dispatch(&ueng, &kh_d, 3000ULL) == UD_OK);
        CHECK(ud_input_engine_dispatch(&ueng, &kh_u, 3010ULL) == UD_OK);
        n = drain_input_events(kbd_pipe[0], evs, 128u);
        CHECK(n == 4u);
        if (n == 4u) {
            CHECK(evs[0].type == EV_KEY && evs[0].code == KEY_HOME && evs[0].value == 1);
            CHECK(evs[1].type == EV_SYN);
            CHECK(evs[2].type == EV_KEY && evs[2].code == KEY_HOME && evs[2].value == 0);
            CHECK(evs[3].type == EV_SYN);
        }

        ud_input_event_t k_unk = {UD_INPUT_KEY_DOWN, 0u, 0u, 2999, 0, 0, 0, 0u};
        CHECK(ud_input_engine_dispatch(&ueng, &k_unk, 3020ULL) == UD_OK);
        CHECK(cap.calls == 1u && strcmp(cap.args[3], "2999") == 0);

        ud_input_engine_destroy(&ueng);
        close(touch_pipe[0]);
        close(kbd_pipe[0]);
    }
}

static void test_capture_2a_dedup_and_burst(void)
{
    ud_capture_2a_t cap;
    ud_capture_2a_init(&cap);
    CHECK(UD_CAP2A_IDLE_FPS == 4u);
    CHECK(UD_CAP2A_BURST_FPS == 20u);
    CHECK(UD_CAP2A_BURST_WINDOW_US == 3000000ULL);

    const uint8_t img1[32] = {1, 2, 3, 4, 5};
    const uint8_t img2[32] = {9, 8, 7, 6, 5};
    bool should_send = false;

    CHECK(ud_capture_2a_should_capture(&cap, 1000000ULL));
    CHECK(ud_capture_2a_submit_frame(&cap, img1, sizeof(img1), 1000000ULL, &should_send) == UD_OK);
    CHECK(should_send && cap.frames_captured == 1u);
    /* Idle interval is 4 fps = 250 ms */
    CHECK(!ud_capture_2a_should_capture(&cap, 1200000ULL));
    CHECK(ud_capture_2a_should_capture(&cap, 1250000ULL));
    /* Identical frame -> deduped (zero duplicate bytes sent) */
    CHECK(ud_capture_2a_submit_frame(&cap, img1, sizeof(img1), 2000000ULL, &should_send) == UD_OK);
    CHECK(!should_send && cap.frames_deduped == 1u);
    /* IDR forces send even if identical */
    ud_capture_2a_request_idr(&cap);
    CHECK(ud_capture_2a_should_capture(&cap, 2001000ULL));
    CHECK(ud_capture_2a_submit_frame(&cap, img1, sizeof(img1), 2500000ULL, &should_send) == UD_OK);
    CHECK(should_send);
    /* New frame sends */
    CHECK(ud_capture_2a_submit_frame(&cap, img2, sizeof(img2), 3000000ULL, &should_send) == UD_OK);
    CHECK(should_send);

    /* Idle (4 fps = 250ms) vs burst (20 fps = 50ms, 3s window) interval */
    CHECK(ud_capture_2a_interval_us(&cap, 4000000ULL) == (1000000ULL / UD_CAP2A_IDLE_FPS));
    ud_capture_2a_notify_interaction(&cap, 4000000ULL);
    CHECK(ud_capture_2a_in_burst(&cap, 4200000ULL));
    CHECK(ud_capture_2a_in_burst(&cap, 6500000ULL));
    CHECK(ud_capture_2a_interval_us(&cap, 4200000ULL) == (1000000ULL / UD_CAP2A_BURST_FPS));
    CHECK(ud_capture_2a_submit_frame(&cap, img1, sizeof(img1), 4200000ULL, &should_send) == UD_OK);
    CHECK(should_send && cap.frames_burst == 1u);
    /* Burst throttle: 20 ms too soon, 55 ms ready */
    CHECK(!ud_capture_2a_should_capture(&cap, 4220000ULL));
    CHECK(ud_capture_2a_should_capture(&cap, 4255000ULL));
    CHECK(!ud_capture_2a_in_burst(&cap, 7100000ULL));

    /* Real 1s sliding window FPS x10 calculation: 12.5 fps -> 125, decays to 0 after >1s */
    ud_fps_window_t win;
    ud_fps_window_init(&win);
    for (uint64_t i = 0u; i < 10u; ++i) {
        ud_fps_window_record(&win, 10000000ULL + i * 80000ULL);
    }
    CHECK(ud_fps_window_calc_x10(&win, 10000000ULL + 9ULL * 80000ULL) == 125u);
    CHECK(ud_fps_window_calc_x10(&win, 10000000ULL + 9ULL * 80000ULL + 1000001ULL) == 0u);

    /* Telemetry live FPS propagation */
    ud_telemetry_sampler_t tsam;
    ud_telemetry_sampler_init(&tsam);
    ud_telemetry_sampler_set_sysfs_root(&tsam, "/nonexistent_sysfs");
    ud_telemetry_sampler_set_live_fps(&tsam, 125u, 600u);
    ud_telemetry_t tsnap;
    bool temit = false, timm = false;
    CHECK(ud_telemetry_sampler_poll(&tsam, 500000ULL, 0u, &tsnap, &temit, &timm) == UD_OK);
    CHECK(temit && tsnap.fps_x10_primary == 125u && tsnap.fps_x10_secondary == 600u);

    /* Image dimension parsing: PNG IHDR, JPEG SOF0, JPEG SOF2, and truncated/invalid safety */
    static const uint8_t k_png_1440x3200[24] = {
        0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au,
        0x00u, 0x00u, 0x00u, 0x0Du, 'I', 'H', 'D', 'R',
        0x00u, 0x00u, 0x05u, 0xA0u, 0x00u, 0x00u, 0x0Cu, 0x80u
    };
    static const uint8_t k_jpg_sof0_1440x3200[] = {
        0xFFu, 0xD8u,
        0xFFu, 0xE0u, 0x00u, 0x06u, 'J', 'F', 'I', 'F',
        0xFFu, 0xC0u, 0x00u, 0x0Bu, 0x08u, 0x0Cu, 0x80u, 0x05u, 0xA0u, 0x03u, 0x01u, 0x11u, 0x00u,
        0xFFu, 0xD9u
    };
    static const uint8_t k_jpg_sof2_720x1600[] = {
        0xFFu, 0xD8u,
        0xFFu, 0xFFu, 0xC2u, 0x00u, 0x0Bu, 0x08u, 0x06u, 0x40u, 0x02u, 0xD0u, 0x03u, 0x01u, 0x11u, 0x00u,
        0xFFu, 0xD9u
    };
    static const uint8_t k_bad_trunc[] = {0xFFu, 0xD8u, 0xFFu, 0xC0u, 0x00u, 0x0Bu, 0x08u};
    uint32_t w = 0u, h = 0u;
    CHECK(ud_capture_2a_parse_image_dims(k_png_1440x3200, sizeof(k_png_1440x3200), &w, &h) &&
          w == 1440u && h == 3200u);
    CHECK(ud_capture_2a_parse_image_dims(k_jpg_sof0_1440x3200, sizeof(k_jpg_sof0_1440x3200), &w, &h) &&
          w == 1440u && h == 3200u);
    CHECK(ud_capture_2a_parse_image_dims(k_jpg_sof2_720x1600, sizeof(k_jpg_sof2_720x1600), &w, &h) &&
          w == 720u && h == 1600u);
    CHECK(!ud_capture_2a_parse_image_dims(k_bad_trunc, sizeof(k_bad_trunc), &w, &h));
    CHECK(!ud_capture_2a_parse_image_dims(k_png_1440x3200, 12u, &w, &h));

    /* Capture frame arg validation */
    uint8_t *cbuf = NULL;
    size_t clen = 0u;
    CHECK(ud_capture_2a_capture_frame(NULL, 0u, ".", 1ULL, &cbuf, &clen, &should_send) == UD_ERR_INVALID_ARG);
}

static void test_on_disk_golden_vectors(void)
{
    const char *vdir = getenv("UNIODECK_VECTORS_DIR");
    if (vdir == NULL || vdir[0] == '\0') {
        return;
    }
    static const char *const k_valid_bins[] = {
        "ch0_control_hello.bin",
        "ch0_control_ping.bin",
        "ch0_control_pong.bin",
        "ch0_control_stream_control.bin",
        "ch0_control_request_idr.bin",
        "ch0_control_privacy_state.bin",
        "ch0_control_capabilities.bin",
        "ch1_video_primary_keyframe.bin",
        "ch1_video_primary_privacy_blank.bin",
        "ch2_video_secondary_pframe.bin",
        "ch2_video_secondary_eos.bin",
        "ch3_audio_pcm48k.bin",
        "ch4_input_touch_down.bin",
        "ch4_input_key_down.bin",
        "ch4_input_abort_all_touch.bin",
        "ch5_logs_hilog_utf8.bin",
        "ch6_telemetry_snapshot.bin"
    };
    static const char *const k_invalid_bins[] = {
        "invalid_magic.bin",
        "invalid_version.bin",
        "invalid_channel.bin",
        "invalid_reserved_flags_0x08.bin",
        "invalid_reserved_flags_0x80.bin",
        "invalid_control_over_16k.bin",
        "invalid_media_over_4m.bin",
        "invalid_privacy_blank_non_empty.bin",
        "invalid_truncated_header.bin",
        "invalid_truncated_payload.bin"
    };

    uint8_t buf[1024];
    char path[256];
    uniodeck_proto_v1_ControlEnvelope *cenv =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*cenv));
    CHECK(cenv != NULL);

    for (size_t i = 0; i < sizeof(k_valid_bins) / sizeof(k_valid_bins[0]); ++i) {
        (void)snprintf(path, sizeof(path), "%s/%s", vdir, k_valid_bins[i]);
        FILE *fp = fopen(path, "rb");
        CHECK(fp != NULL);
        if (fp == NULL) {
            continue;
        }
        size_t n = fread(buf, 1u, sizeof(buf), fp);
        fclose(fp);
        CHECK(n >= UD_MUX_HDR_SIZE);

        ud_mux_hdr_t hdr;
        CHECK(ud_mux_decode_hdr(buf, &hdr) == UD_OK);
        CHECK(n == UD_MUX_HDR_SIZE + hdr.payload_len);

        uint8_t rehdr[UD_MUX_HDR_SIZE];
        CHECK(ud_mux_encode_hdr(&hdr, rehdr) == UD_OK);
        CHECK(memcmp(rehdr, buf, UD_MUX_HDR_SIZE) == 0);

        const uint8_t *pl = buf + UD_MUX_HDR_SIZE;
        if (hdr.channel_id == UD_CH_CONTROL && cenv != NULL) {
            CHECK(ud_control_decode(pl, hdr.payload_len, cenv) == UD_OK);
            CHECK(cenv->request_id > 0u);
        } else if (hdr.channel_id == UD_CH_INPUT) {
            ud_input_event_t ev;
            uint8_t re[UD_INPUT_RECORD_SIZE];
            CHECK(ud_input_decode(pl, &ev) == UD_OK);
            CHECK(ud_input_encode(&ev, re) == UD_OK && memcmp(re, pl, UD_INPUT_RECORD_SIZE) == 0);
        } else if (hdr.channel_id == UD_CH_LOGS) {
            ud_log_subhdr_t sub;
            uint8_t re[UD_LOG_SUBHDR_SIZE];
            CHECK(ud_log_decode_subhdr(pl, &sub) == UD_OK);
            CHECK(ud_log_encode_subhdr(&sub, re) == UD_OK && memcmp(re, pl, UD_LOG_SUBHDR_SIZE) == 0);
        } else if (hdr.channel_id == UD_CH_TELEMETRY) {
            ud_telemetry_t tel;
            uint8_t re[UD_TELEMETRY_SIZE];
            CHECK(ud_telemetry_decode(pl, &tel) == UD_OK);
            CHECK(ud_telemetry_encode(&tel, re) == UD_OK && memcmp(re, pl, UD_TELEMETRY_SIZE) == 0);
        }
    }

    for (size_t i = 0; i < sizeof(k_invalid_bins) / sizeof(k_invalid_bins[0]); ++i) {
        (void)snprintf(path, sizeof(path), "%s/%s", vdir, k_invalid_bins[i]);
        FILE *fp = fopen(path, "rb");
        CHECK(fp != NULL);
        if (fp == NULL) {
            continue;
        }
        size_t n = fread(buf, 1u, sizeof(buf), fp);
        fclose(fp);
        if (n < UD_MUX_HDR_SIZE) {
            CHECK(n < UD_MUX_HDR_SIZE);
        } else {
            ud_mux_hdr_t hdr;
            ud_status_t st = ud_mux_decode_hdr(buf, &hdr);
            bool rejected = (st != UD_OK) || (n != UD_MUX_HDR_SIZE + hdr.payload_len);
            CHECK(rejected);
        }
    }

    free(cenv);
}

int main(void)
{
    test_mux_header_and_rejects();
    test_fixed_binary_records();
    test_priority_queue_and_backpressure();
    test_nanopb_control_envelopes();
    test_telemetry_sysfs_normalization_and_zero_defaults();
    test_input_2a_ohos_keycode_mapping();
    test_input_engine_cli_gestures_and_uinput_direct();
    test_capture_2a_dedup_and_burst();
    test_on_disk_golden_vectors();

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_proto_vectors: checks=%d fail=%d\n", c, f);
    return (f == 0) ? 0 : 1;
}
