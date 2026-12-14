#define _GNU_SOURCE
#include "agent_config.h"
#include "bridge_2b.h"
#include "capture_2a.h"
#include "dev_tap_ingest.h"
#include "flight_ring.h"
#include "monocypher.h"
#include "noise_ik.h"
#include "privacy_blanker.h"
#include "proto_mux.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void print_hex(const uint8_t *buf, size_t len)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        putchar(k_hex[(buf[i] >> 4) & 0x0Fu]);
        putchar(k_hex[buf[i] & 0x0Fu]);
    }
}

static int parse_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool decode_hex(const char *hex, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t slen = strlen(hex);
    if ((slen % 2u) != 0u || (slen / 2u) > cap) {
        return false;
    }
    for (size_t i = 0; i < slen / 2u; ++i) {
        int hi = parse_hex_nibble(hex[i * 2u]);
        int lo = parse_hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2u;
    return true;
}

static void print_usage(void)
{
    printf("uniodeck-agent %s (protocol v%u)\n"
           "Usage:\n"
           "  uniodeck-agent --selftest\n"
           "  uniodeck-agent --noise-vector-test\n"
           "  uniodeck-agent --noise-vector-test --responder <rs_priv> <re_priv> <is_pub> <msg1> [ct1] [pt2]\n"
#ifdef UNIODECK_TESTING
           "  uniodeck-agent [--serve-uds <socket_path>] [--serve-wifi <ip:port>] [--state-dir <dir>] [--audio-tap-sock <path>] [--daemon] [--live-collectors] [--allow-caller-uid] [--max-sessions N]\n",
#else
           "  uniodeck-agent [--serve-uds <socket_path>] [--serve-wifi <ip:port>] [--state-dir <dir>] [--audio-tap-sock <path>] [--daemon] [--live-collectors] [--max-sessions N]\n",
#endif
           UNIODECK_AGENT_VERSION,
           UNIODECK_PROTOCOL_VERSION);
}

static int run_noise_vector_responder(int argc, char **argv)
{
    /* args: --noise-vector-test --responder <rs_priv> <re_priv> <is_pub> <msg1> [ct1] [pt2] */
    if (argc < 7) {
        fprintf(stderr, "noise-vector responder requires at least 4 hex args\n");
        return 2;
    }
    uint8_t rs_priv[32], re_priv[32], is_pub[32];
    uint8_t msg1[256];
    size_t l1 = 0u, l2 = 0u, l3 = 0u, msg1_len = 0u;
    if (!decode_hex(argv[3], rs_priv, 32u, &l1) || l1 != 32u ||
        !decode_hex(argv[4], re_priv, 32u, &l2) || l2 != 32u ||
        !decode_hex(argv[5], is_pub, 32u, &l3) || l3 != 32u ||
        !decode_hex(argv[6], msg1, sizeof(msg1), &msg1_len)) {
        fprintf(stderr, "invalid hex argument\n");
        return 2;
    }

    ud_tofu_store_t tofu;
    if (ud_tofu_init(&tofu, NULL) != UD_OK) {
        return 3;
    }
    if (ud_tofu_pair_host(&tofu, is_pub, "vec_host") != UD_OK) {
        ud_tofu_destroy(&tofu);
        return 3;
    }

    uint8_t msg2[UD_NOISE_MSG2_LEN];
    size_t msg2_len = 0u;
    ud_noise_session_t sess;
    ud_status_t st = ud_noise_responder_handshake(&tofu, rs_priv, re_priv,
                                                  msg1, msg1_len, msg2, &msg2_len, &sess);
    ud_tofu_destroy(&tofu);
    crypto_wipe(rs_priv, sizeof(rs_priv));
    crypto_wipe(re_priv, sizeof(re_priv));
    if (st != UD_OK) {
        fprintf(stderr, "responder handshake failed: %d\n", (int)st);
        return 4;
    }

    printf("msg2_hex=");
    print_hex(msg2, msg2_len);
    printf("\nhandshake_hash_hex=");
    print_hex(sess.handshake_hash, UD_NOISE_HASH_LEN);
    printf("\nconn_epoch=%llu\nsession_id=%s\n",
           (unsigned long long)sess.conn_epoch, sess.session_id);

    if (argc >= 8 && argv[7][0] != '\0') {
        uint8_t ct1[1024], pt1[1024];
        size_t ct1_len = 0u, pt1_len = 0u;
        if (!decode_hex(argv[7], ct1, sizeof(ct1), &ct1_len)) {
            ud_noise_session_wipe(&sess);
            return 5;
        }
        if (ud_noise_session_decrypt(&sess, ct1, ct1_len, pt1, sizeof(pt1), &pt1_len) != UD_OK) {
            ud_noise_session_wipe(&sess);
            return 6;
        }
        printf("pt1_hex=");
        print_hex(pt1, pt1_len);
        printf("\n");
    }

    if (argc >= 9 && argv[8][0] != '\0') {
        uint8_t pt2[1024], ct2[1024];
        size_t pt2_len = 0u, ct2_len = 0u;
        if (!decode_hex(argv[8], pt2, sizeof(pt2), &pt2_len)) {
            ud_noise_session_wipe(&sess);
            return 7;
        }
        if (ud_noise_session_encrypt(&sess, pt2, pt2_len, ct2, sizeof(ct2), &ct2_len) != UD_OK) {
            ud_noise_session_wipe(&sess);
            return 8;
        }
        printf("ct2_hex=");
        print_hex(ct2, ct2_len);
        printf("\n");
    }

    ud_noise_session_wipe(&sess);
    return 0;
}

static int run_noise_vector_test(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[2], "--responder") == 0) {
        return run_noise_vector_responder(argc, argv);
    }

    /* Verify exact byte-for-byte match against Rust snow 0.10 golden vector */
    uint8_t is_priv[32], ie_priv[32], rs_priv[32], re_priv[32];
    uint8_t is_pub[32], rs_pub[32];
    uint8_t msg1_exp[128], msg2_exp[64], pt1[64], ct1_exp[80], pt2[64], ct2_exp[80];
    size_t l_tmp = 0u, msg1_exp_len = 0u, msg2_exp_len = 0u;
    size_t pt1_len = 0u, ct1_exp_len = 0u, pt2_len = 0u, ct2_exp_len = 0u;

    if (!decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e5f", is_priv, 32u, &l_tmp) ||
        !decode_hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e7f", ie_priv, 32u, &l_tmp) ||
        !decode_hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f", rs_priv, 32u, &l_tmp) ||
        !decode_hex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f", re_priv, 32u, &l_tmp) ||
        !decode_hex(
            "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
            "b7fe662fc9e12e3e58fc8818a2d0ee30a83aecf62316a62c9dc74dd4b198ebfc"
            "f35925148b914e8011471a6d3cfc431c628cd6e8639b683b556f026840f99cd4"
            "0773f5614e86950052fe760dba1f4e0214707b3519c9e0a51e",
            msg1_exp, sizeof(msg1_exp), &msg1_exp_len) ||
        !decode_hex(
            "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f"
            "2b7b2f067e44253cee440f0fb2f8e60d63eeba9ef8e8103e9e89520d01dc2f",
            msg2_exp, sizeof(msg2_exp), &msg2_exp_len) ||
        !decode_hex("550100000f000000400d0300000000000802320b082a1080e4cda5beb19103",
                    pt1, sizeof(pt1), &pt1_len) ||
        !decode_hex(
            "97e3d014fdfd048c3cef78091d0a2bf60dec5b81900b562328331b20069d0c25"
            "b4a597468478109f18dd21ce4b1a78",
            ct1_exp, sizeof(ct1_exp), &ct1_exp_len) ||
        !decode_hex("5501000013000000bc2203000000000008023a0f082a1080e4cda5beb1910318bcc50c",
                    pt2, sizeof(pt2), &pt2_len) ||
        !decode_hex(
            "25b80aaa0afaddb57aab022bf36ccef22eebded1cacb78b95faee0f365f2931e"
            "555d40d8ff03d3ed845b12ab1edb76c5f05dc0",
            ct2_exp, sizeof(ct2_exp), &ct2_exp_len)) {
        return 1;
    }
    crypto_x25519_public_key(is_pub, is_priv);
    crypto_x25519_public_key(rs_pub, rs_priv);

    ud_tofu_store_t tofu;
    if (ud_tofu_init(&tofu, NULL) != UD_OK ||
        ud_tofu_pair_host(&tofu, is_pub, "rust_interop") != UD_OK) {
        ud_tofu_destroy(&tofu);
        return 1;
    }

    ud_noise_initiator_hs_t hs;
    uint8_t msg1[UD_NOISE_MSG1_MAX_LEN];
    size_t msg1_len = 0u;
    if (ud_noise_initiator_write_msg1(&hs, is_priv, rs_pub, ie_priv,
                                      1ULL, "session-golden-01",
                                      msg1, sizeof(msg1), &msg1_len) != UD_OK ||
        msg1_len != msg1_exp_len || memcmp(msg1, msg1_exp, msg1_exp_len) != 0) {
        ud_tofu_destroy(&tofu);
        return 2;
    }

    uint8_t msg2[UD_NOISE_MSG2_LEN];
    size_t msg2_len = 0u;
    ud_noise_session_t resp_sess;
    if (ud_noise_responder_handshake(&tofu, rs_priv, re_priv,
                                     msg1, msg1_len, msg2, &msg2_len, &resp_sess) != UD_OK ||
        msg2_len != msg2_exp_len || memcmp(msg2, msg2_exp, msg2_exp_len) != 0) {
        ud_noise_initiator_wipe(&hs);
        ud_tofu_destroy(&tofu);
        return 3;
    }

    ud_noise_session_t init_sess;
    if (ud_noise_initiator_read_msg2(&hs, msg2, msg2_len, &init_sess) != UD_OK) {
        ud_noise_session_wipe(&resp_sess);
        ud_tofu_destroy(&tofu);
        return 4;
    }

    if (crypto_verify64(init_sess.handshake_hash, resp_sess.handshake_hash) != 0) {
        ud_noise_session_wipe(&init_sess);
        ud_noise_session_wipe(&resp_sess);
        ud_tofu_destroy(&tofu);
        return 5;
    }

    uint8_t ct1[128], dec1[128], ct2[128], dec2[128];
    size_t ct1_len = 0u, dec1_len = 0u, ct2_len = 0u, dec2_len = 0u;

    if (ud_noise_session_encrypt(&init_sess, pt1, pt1_len, ct1, sizeof(ct1), &ct1_len) != UD_OK ||
        ct1_len != ct1_exp_len || memcmp(ct1, ct1_exp, ct1_exp_len) != 0 ||
        ud_noise_session_decrypt(&resp_sess, ct1, ct1_len, dec1, sizeof(dec1), &dec1_len) != UD_OK ||
        dec1_len != pt1_len || memcmp(dec1, pt1, dec1_len) != 0) {
        ud_noise_session_wipe(&init_sess);
        ud_noise_session_wipe(&resp_sess);
        ud_tofu_destroy(&tofu);
        return 6;
    }

    if (ud_noise_session_encrypt(&resp_sess, pt2, pt2_len, ct2, sizeof(ct2), &ct2_len) != UD_OK ||
        ct2_len != ct2_exp_len || memcmp(ct2, ct2_exp, ct2_exp_len) != 0 ||
        ud_noise_session_decrypt(&init_sess, ct2, ct2_len, dec2, sizeof(dec2), &dec2_len) != UD_OK ||
        dec2_len != pt2_len || memcmp(dec2, pt2, dec2_len) != 0) {
        ud_noise_session_wipe(&init_sess);
        ud_noise_session_wipe(&resp_sess);
        ud_tofu_destroy(&tofu);
        return 7;
    }

    printf("NOISE_VECTOR_OK\n");
    printf("init_static_priv="); print_hex(is_priv, 32u); printf("\n");
    printf("init_static_pub="); print_hex(is_pub, 32u); printf("\n");
    printf("init_eph_priv="); print_hex(ie_priv, 32u); printf("\n");
    printf("resp_static_priv="); print_hex(rs_priv, 32u); printf("\n");
    printf("resp_static_pub="); print_hex(rs_pub, 32u); printf("\n");
    printf("resp_eph_priv="); print_hex(re_priv, 32u); printf("\n");
    printf("msg1_hex="); print_hex(msg1, msg1_len); printf("\n");
    printf("msg2_hex="); print_hex(msg2, msg2_len); printf("\n");
    printf("ct1_hex="); print_hex(ct1, ct1_len); printf("\n");
    printf("ct2_hex="); print_hex(ct2, ct2_len); printf("\n");
    printf("handshake_hash_hex="); print_hex(init_sess.handshake_hash, 64u); printf("\n");

    ud_noise_session_wipe(&init_sess);
    ud_noise_session_wipe(&resp_sess);
    ud_tofu_destroy(&tofu);
    return 0;
}

typedef struct replay_check_ctx {
    size_t count;
    uint64_t last_pts;
    bool monotonic_ok;
} replay_check_ctx_t;

static ud_status_t selftest_replay_cb(const ud_mux_hdr_t *hdr,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      void *user_ctx)
{
    (void)payload;
    (void)payload_len;
    replay_check_ctx_t *ctx = (replay_check_ctx_t *)user_ctx;
    if (ctx->count > 0u && hdr->pts_us < ctx->last_pts) {
        ctx->monotonic_ok = false;
    }
    ctx->last_pts = hdr->pts_us;
    ctx->count++;
    return UD_OK;
}

static int run_selftest(void)
{
    int checks = 0;
    int fails = 0;

    char work_dir[64];
    const char *env_state = getenv("UNIODECK_STATE_DIR");
    if (env_state != NULL && env_state[0] != '\0' && strlen(env_state) < 48u) {
        (void)snprintf(work_dir, sizeof(work_dir), "%s/st_%ld", env_state, (long)getpid());
    } else {
        (void)snprintf(work_dir, sizeof(work_dir), ".ud_selftest_%ld", (long)getpid());
    }

    if (ud_uds_ensure_dir_0700(work_dir) != UD_OK) {
        fprintf(stderr, "SELFTEST FAIL: cannot create work dir %s\n", work_dir);
        return 1;
    }

    /* 1. Protocol mux header & fixed records & nanopb ControlEnvelope */
    checks++;
    {
        ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u, UD_TELEMETRY_SIZE, 123456ULL};
        uint8_t wire[UD_MUX_HDR_SIZE];
        ud_mux_hdr_t dec;
        if (ud_mux_encode_hdr(&h, wire) != UD_OK ||
            ud_mux_decode_hdr(wire, &dec) != UD_OK ||
            dec.pts_us != 123456ULL || dec.channel_id != UD_CH_TELEMETRY) {
            fails++;
        }
        /* Reject bad magic, reserved flag, non-zero privacy blank */
        wire[0] = 0x54u;
        if (ud_mux_decode_hdr(wire, &dec) == UD_OK) {
            fails++;
        }
        h.flags = 0x08u;
        if (ud_mux_validate_hdr(&h) == UD_OK) {
            fails++;
        }
        h.channel_id = UD_CH_VIDEO_PRIMARY;
        h.flags = UD_FLAG_PRIVACY_BLANK;
        h.payload_len = 16u;
        if (ud_mux_validate_hdr(&h) == UD_OK) {
            fails++;
        }
    }

    checks++;
    {
        uniodeck_proto_v1_ControlEnvelope *env =
            (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
        uniodeck_proto_v1_ControlEnvelope *dec =
            (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*dec));
        uint8_t buf[512];
        size_t enc_len = 0u;
        if (env == NULL || dec == NULL) {
            fails++;
        } else {
            env->request_id = 77u;
            env->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
            env->payload.ping.seq = 9u;
            env->payload.ping.host_ts_us = 999999ULL;
            if (ud_control_encode(env, buf, sizeof(buf), &enc_len) != UD_OK ||
                ud_control_decode(buf, enc_len, dec) != UD_OK ||
                dec->request_id != 77u ||
                dec->which_payload != uniodeck_proto_v1_ControlEnvelope_ping_tag ||
                dec->payload.ping.seq != 9u) {
                fails++;
            }
        }
        free(env);
        free(dec);
    }

    /* 2. Priority queue strict ordering */
    checks++;
    {
        ud_prio_queue_t pq;
        if (ud_prio_queue_init(&pq) != UD_OK) {
            fails++;
        } else {
            uint8_t log_pl[UD_LOG_SUBHDR_SIZE + 4u];
            ud_log_subhdr_t lsub = {UD_LOG_SRC_AGENT, UD_LOG_LEVEL_INFO, 0u, 1000ULL};
            (void)ud_log_encode_subhdr(&lsub, log_pl);
            memcpy(log_pl + UD_LOG_SUBHDR_SIZE, "info", 4u);
            ud_mux_hdr_t h_log = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_LOGS, 0u, sizeof(log_pl), 1ULL};

            uint8_t vid_pl[8] = {0, 0, 0, 1, 0x65, 1, 2, 3};
            ud_mux_hdr_t h_vid = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, UD_FLAG_KEYFRAME, 8u, 2ULL};

            uint8_t ctrl_pl[4] = {0x08, 0x01, 0x00, 0x00};
            ud_mux_hdr_t h_ctrl = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_CONTROL, 0u, 2u, 3ULL};

            (void)ud_prio_queue_push(&pq, &h_log, log_pl);
            (void)ud_prio_queue_push(&pq, &h_vid, vid_pl);
            (void)ud_prio_queue_push(&pq, &h_ctrl, ctrl_pl);

            ud_mux_hdr_t out_h;
            uint8_t out_p[64];
            if (ud_prio_queue_pop(&pq, &out_h, out_p, sizeof(out_p)) != UD_OK ||
                out_h.channel_id != UD_CH_CONTROL) {
                fails++;
            }
            if (ud_prio_queue_pop(&pq, &out_h, out_p, sizeof(out_p)) != UD_OK ||
                out_h.channel_id != UD_CH_VIDEO_PRIMARY) {
                fails++;
            }
            if (ud_prio_queue_pop(&pq, &out_h, out_p, sizeof(out_p)) != UD_OK ||
                out_h.channel_id != UD_CH_LOGS) {
                fails++;
            }
            ud_prio_queue_destroy(&pq);
        }
    }

    /* 3. TOFU persistence (max 8, conflict rejection) & Noise_IK + delayed commit + UINT64_MAX */
    checks++;
    {
        char tofu_path[96];
        (void)snprintf(tofu_path, sizeof(tofu_path), "%s/tofu.store", work_dir);
        ud_tofu_store_t tofu;
        uint8_t is_priv[32], is_pub[32], other_priv[32], other_pub[32];
        if (ud_tofu_init(&tofu, tofu_path) != UD_OK ||
            ud_noise_keygen(is_priv, is_pub) != UD_OK ||
            ud_noise_keygen(other_priv, other_pub) != UD_OK) {
            fails++;
        } else {
            if (ud_tofu_pair_host(&tofu, is_pub, "dev_host") != UD_OK) {
                fails++;
            }
            /* Conflict check: same label, different key MUST fail with UD_ERR_CONFLICT */
            if (ud_tofu_pair_host(&tofu, other_pub, "dev_host") != UD_ERR_CONFLICT) {
                fails++;
            }

            /* Reload from disk and verify device key + host auth persisted */
            uint8_t dev_pub_before[32], dev_pub_after[32], dev_priv[32];
            if (ud_tofu_get_device_pubkey(&tofu, dev_pub_before) != UD_OK) {
                fails++;
            }
            ud_tofu_destroy(&tofu);

            if (ud_tofu_init(&tofu, tofu_path) != UD_OK) {
                fails++;
            } else {
                if (ud_tofu_get_device_pubkey(&tofu, dev_pub_after) != UD_OK ||
                    ud_tofu_get_device_privkey(&tofu, dev_priv) != UD_OK ||
                    crypto_verify32(dev_pub_before, dev_pub_after) != 0 ||
                    !ud_tofu_is_authorized(&tofu, is_pub) ||
                    ud_tofu_is_authorized(&tofu, other_pub)) {
                    fails++;
                }

                /* Noise_IK handshake + delayed commit + replay protection + UINT64_MAX fail-closed */
                ud_noise_initiator_hs_t ihs;
                uint8_t msg1[UD_NOISE_MSG1_MAX_LEN], msg2[UD_NOISE_MSG2_LEN];
                size_t m1_len = 0u, m2_len = 0u;
                ud_noise_session_t init_s, pend_s, active_s;
                memset(&active_s, 0, sizeof(active_s));

                ud_noise_pending_table_t ptbl;
                ud_noise_pending_init(&ptbl);

                if (ud_noise_initiator_write_msg1(&ihs, is_priv, dev_pub_after, NULL,
                                                  10ULL, "st-sess", msg1, sizeof(msg1), &m1_len) != UD_OK ||
                    ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                                 msg1, m1_len, msg2, &m2_len, &pend_s) != UD_OK ||
                    ud_noise_initiator_read_msg2(&ihs, msg2, m2_len, &init_s) != UD_OK) {
                    fails++;
                } else {
                    size_t slot = 0u;
                    if (ud_noise_pending_insert(&ptbl, -1, ud_monotonic_us(), &pend_s, &slot) != UD_OK) {
                        fails++;
                    }
                    /* Before first transport frame, active_s MUST NOT be committed */
                    if (active_s.committed) {
                        fails++;
                    }
                    uint8_t ct[64], pt_out[64];
                    size_t ct_len = 0u, pt_len = 0u;
                    const uint8_t hello_b[] = "FIRST_FRAME";
                    if (ud_noise_session_encrypt(&init_s, hello_b, sizeof(hello_b) - 1u,
                                                 ct, sizeof(ct), &ct_len) != UD_OK ||
                        ud_noise_pending_commit_on_first_frame(&ptbl, slot, ct, ct_len,
                                                               &active_s, pt_out, sizeof(pt_out),
                                                               &pt_len) != UD_OK ||
                        !active_s.committed || pt_len != sizeof(hello_b) - 1u ||
                        memcmp(pt_out, hello_b, pt_len) != 0) {
                        fails++;
                    }

                    /* Nonce exhaustion fail-closed at UINT64_MAX */
                    init_s.tx.nonce = UINT64_MAX;
                    if (ud_noise_session_encrypt(&init_s, hello_b, 4u, ct, sizeof(ct), &ct_len) != UD_ERR_NONCE_EXHAUSTED) {
                        fails++;
                    }
                    ud_noise_session_wipe(&init_s);
                    ud_noise_session_wipe(&pend_s);
                    ud_noise_session_wipe(&active_s);
                }
                ud_noise_pending_wipe_all(&ptbl);
                crypto_wipe(dev_priv, sizeof(dev_priv));
                ud_tofu_destroy(&tofu);
            }
        }
        crypto_wipe(is_priv, sizeof(is_priv));
        crypto_wipe(other_priv, sizeof(other_priv));
        (void)unlink(tofu_path);
    }

    /* 4. Flight ring <= 256 KiB static storage + zero-loss replay */
    checks++;
    {
        ud_flight_ring_t *ring = (ud_flight_ring_t *)calloc(1u, sizeof(*ring));
        if (ring == NULL || ud_flight_ring_init(ring) != UD_OK) {
            fails++;
        } else {
            /* Reject video frame */
            ud_mux_hdr_t vh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, 0u, 4u, 100ULL};
            uint8_t vp[4] = {1, 2, 3, 4};
            if (ud_flight_ring_push(ring, &vh, vp) == UD_OK) {
                fails++;
            }
            for (uint64_t i = 1u; i <= 20u; ++i) {
                ud_telemetry_t tel;
                memset(&tel, 0, sizeof(tel));
                tel.battery_mv = 4100u;
                tel.soc_pct = 85u;
                tel.dpms_flags = 1u;
                tel.brightness_primary = 512u;
                uint8_t tbuf[UD_TELEMETRY_SIZE];
                (void)ud_telemetry_encode(&tel, tbuf);
                ud_mux_hdr_t th = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u, UD_TELEMETRY_SIZE, i * 1000ULL};
                if (ud_flight_ring_push(ring, &th, tbuf) != UD_OK) {
                    fails++;
                }
            }
            replay_check_ctx_t rctx = {0u, 0u, true};
            size_t replayed = 0u;
            if (ud_flight_ring_replay(ring, 15000ULL, selftest_replay_cb, &rctx, &replayed) != UD_OK ||
                replayed != 5u || !rctx.monotonic_ok) {
                fails++;
            }
            ud_flight_ring_destroy(ring);
        }
        free(ring);
    }

    /* 5. Privacy blanker cross-channel barrier */
    checks++;
    {
        ud_privacy_blanker_t pb;
        if (ud_privacy_init(&pb, true) != UD_OK) {
            fails++;
        } else {
            bool changed = false;
            uniodeck_proto_v1_PrivacyState pstate;
            if (ud_privacy_update(&pb, true, true, false, "lockscreen", &changed, &pstate) != UD_OK ||
                !changed || !pstate.blanked) {
                fails++;
            }
            ud_mux_hdr_t bh;
            if (ud_privacy_gate_video(&pb, UD_CH_VIDEO_PRIMARY, 5555ULL, false, &bh) ||
                bh.payload_len != 0u || (bh.flags & UD_FLAG_PRIVACY_BLANK) == 0u) {
                fails++;
            }
            if (ud_privacy_gate_ui_tree(&pb)) {
                fails++;
            }
            if (ud_privacy_gate_clipboard(&pb)) {
                fails++;
            }
            const char *secret_log = "password=123456";
            if (ud_privacy_gate_log_line(&pb, UD_LOG_SRC_HILOG, secret_log, strlen(secret_log))) {
                fails++;
            }
            const char *ok_log = "thermal zone 3 temp=34000";
            if (!ud_privacy_gate_log_line(&pb, UD_LOG_SRC_KMSG, ok_log, strlen(ok_log))) {
                fails++;
            }
            ud_privacy_destroy(&pb);
        }
    }

    /* 6. Tier 2A Monocypher BLAKE2b dedup + burst throttle */
    checks++;
    {
        ud_capture_2a_t cap;
        ud_capture_2a_init(&cap);
        const uint8_t frameA[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        bool send1 = false, send2 = true;
        if (ud_capture_2a_submit_frame(&cap, frameA, sizeof(frameA), 1000000ULL, &send1) != UD_OK ||
            !send1 ||
            ud_capture_2a_submit_frame(&cap, frameA, sizeof(frameA), 2000000ULL, &send2) != UD_OK ||
            send2) {
            fails++;
        }
        ud_capture_2a_notify_interaction(&cap, 3000000ULL);
        if (!ud_capture_2a_in_burst(&cap, 3500000ULL) ||
            !ud_capture_2a_in_burst(&cap, 5500000ULL) ||
            ud_capture_2a_in_burst(&cap, 6500000ULL)) {
            fails++;
        }
        /* Bidirectional keycode mapping & image dimension parsing sanity */
        if (ud_input_ohos_to_linux_keycode(1) != 102 ||
            ud_input_ohos_to_linux_keycode(2) != 158 ||
            ud_input_ohos_to_linux_keycode(18) != 116 ||
            ud_input_ohos_to_linux_keycode(2078) != 580 ||
            ud_input_ohos_to_linux_keycode(99999) != -1) {
            fails++;
        }
        static const uint8_t k_png_1440x3200[24] = {
            0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au,
            0x00u, 0x00u, 0x00u, 0x0Du, 'I', 'H', 'D', 'R',
            0x00u, 0x00u, 0x05u, 0xA0u, 0x00u, 0x00u, 0x0Cu, 0x80u
        };
        uint32_t pw = 0u, ph = 0u;
        if (!ud_capture_2a_parse_image_dims(k_png_1440x3200, sizeof(k_png_1440x3200), &pw, &ph) ||
            pw != 1440u || ph != 3200u) {
            fails++;
        }
    }

    /* 7. Tier 2B IME self-healing watchdog (<= 300 ms restore + reboot recovery) */
    checks++;
    {
        char wd_sock[96], wd_state[96];
        (void)snprintf(wd_sock, sizeof(wd_sock), "%s/live.sock", work_dir);
        (void)snprintf(wd_state, sizeof(wd_state), "%s/ime.state", work_dir);

        int lfd = -1;
        ud_bridge_2b_watchdog_t wd;
        if (ud_uds_listen_0600(wd_sock, 2, &lfd) != UD_OK ||
            ud_bridge_2b_watchdog_init(&wd, wd_state, wd_sock,
                                       "com.ohos.ime.default",
                                       "org.uniodeck.helper.ime") != UD_OK) {
            fails++;
        } else {
            if (ud_bridge_2b_watchdog_activate_helper(&wd) != UD_OK) {
                fails++;
            }
            /* Simulate SIGKILL / socket close */
            close(lfd);
            lfd = -1;
            (void)unlink(wd_sock);

            bool restored = false;
            char cur_ime[UD_BRIDGE_2B_IME_ID_MAX];
            if (ud_bridge_2b_watchdog_tick(&wd, &restored) != UD_OK || !restored) {
                fails++;
            }
            ud_bridge_2b_watchdog_get_active_ime(&wd, cur_ime, sizeof(cur_ime));
            if (strcmp(cur_ime, "com.ohos.ime.default") != 0 ||
                ud_bridge_2b_watchdog_restored_ms(&wd) > UD_BRIDGE_2B_WATCHDOG_MS) {
                fails++;
            }
            ud_bridge_2b_watchdog_destroy(&wd);
        }
        if (lfd >= 0) {
            close(lfd);
        }
        (void)unlink(wd_sock);
        (void)unlink(wd_state);
    }

    /* 8. Dev Tap local-socket packet ingest + atomic per-frame privacy blank */
    checks++;
    {
        ud_dev_tap_ingest_t tap;
        memset(&tap, 0, sizeof(tap));
        tap.listen_fd = -1;
        tap.client_fd = -1;
        ud_privacy_blanker_t pb;
        ud_prio_queue_t pq;
        if (ud_privacy_init(&pb, true) != UD_OK || ud_prio_queue_init(&pq) != UD_OK) {
            fails++;
        } else {
            ud_tap_wire_hdr_t th = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                                    UD_TAP_FLAG_KEYFRAME | UD_TAP_FLAG_SECURE, 0u, 8u, 1440u, 7777ULL};
            const uint8_t dummy[8] = {0, 0, 0, 1, 0x65, 9, 9, 9};
            ud_mux_hdr_t out_h;
            uint8_t out_p[16];
            if (ud_dev_tap_ingest_packet(&tap, &th, dummy, &pb, &pq) != UD_OK ||
                ud_prio_queue_pop(&pq, &out_h, out_p, sizeof(out_p)) != UD_OK ||
                out_h.payload_len != 0u || (out_h.flags & UD_FLAG_PRIVACY_BLANK) == 0u) {
                fails++;
            }
            ud_prio_queue_destroy(&pq);
            ud_privacy_destroy(&pb);
        }
    }

    /* 9. Daemon flock exclusion */
    checks++;
    {
        char lpath[96];
        (void)snprintf(lpath, sizeof(lpath), "%s/test.lock", work_dir);
        int fd1 = -1, fd2 = -1;
        if (ud_daemon_acquire_lock(lpath, &fd1) != UD_OK ||
            ud_daemon_acquire_lock(lpath, &fd2) != UD_ERR_BUSY) {
            fails++;
        }
        ud_daemon_release_lock(&fd1);
        ud_daemon_release_lock(&fd2);
        (void)unlink(lpath);
    }

    (void)rmdir(work_dir);

    printf("UNIODECK_AGENT_SELFTEST checks=%d fail=%d\n", checks, fails);
    return (fails == 0) ? 0 : 1;
}

static bool parse_ip_port(const char *arg, char *out_ip, size_t ip_cap, uint16_t *out_port)
{
    const char *colon = strrchr(arg, ':');
    if (colon == NULL || colon == arg || colon[1] == '\0') {
        return false;
    }
    size_t ip_len = (size_t)(colon - arg);
    if (ip_len >= ip_cap) {
        return false;
    }
    memcpy(out_ip, arg, ip_len);
    out_ip[ip_len] = '\0';
    char *endp = NULL;
    unsigned long p = strtoul(colon + 1u, &endp, 10);
    if (endp == colon + 1u || *endp != '\0' || p > 65535ul) {
        return false;
    }
    *out_port = (uint16_t)p;
    return true;
}

int main(int argc, char **argv)
{
    ud_uds_init_umask_0077();

    if (argc < 2) {
        print_usage();
        return 0;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0) {
        printf("uniodeck-agent %s\n", UNIODECK_AGENT_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "--selftest") == 0) {
        return run_selftest();
    }
    if (strcmp(argv[1], "--noise-vector-test") == 0) {
        return run_noise_vector_test(argc, argv);
    }

    const char *serve_uds = NULL;
    const char *serve_wifi = NULL;
    const char *state_dir = getenv("UNIODECK_STATE_DIR");
    const char *audio_tap_sock = NULL;
    bool daemon_mode = false;
    bool allow_caller_uid = false;
    bool enable_live_collectors = false;
    int max_sessions = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--serve-uds") == 0 && i + 1 < argc) {
            serve_uds = argv[++i];
        } else if (strcmp(argv[i], "--serve-wifi") == 0 && i + 1 < argc) {
            serve_wifi = argv[++i];
        } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (strcmp(argv[i], "--audio-tap-sock") == 0 && i + 1 < argc) {
            audio_tap_sock = argv[++i];
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = true;
        } else if (strcmp(argv[i], "--live-collectors") == 0) {
            enable_live_collectors = true;
#ifdef UNIODECK_TESTING
        } else if (strcmp(argv[i], "--allow-caller-uid") == 0) {
            allow_caller_uid = true;
#endif
        } else if (strcmp(argv[i], "--max-sessions") == 0 && i + 1 < argc) {
            max_sessions = (int)strtol(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (serve_uds == NULL && serve_wifi == NULL) {
        print_usage();
        return 2;
    }

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, state_dir);
    if (audio_tap_sock != NULL) {
        cfg.audio_tap_auto_discover = false;
        if (audio_tap_sock[0] == '\0' || strcmp(audio_tap_sock, "none") == 0) {
            cfg.audio_tap_path[0] = '\0';
        } else {
            ud_strlcpy(cfg.audio_tap_path, audio_tap_sock, sizeof(cfg.audio_tap_path));
        }
    }
    cfg.daemonize = daemon_mode;
    cfg.allow_caller_uid = allow_caller_uid;
    cfg.enable_live_collectors = enable_live_collectors;

    int lock_fd = -1;
    if (ud_uds_ensure_dir_0700(cfg.state_dir) != UD_OK) {
        fprintf(stderr, "Failed to prepare state dir: %s\n", cfg.state_dir);
        return 1;
    }

    if (daemon_mode) {
        if (ud_daemonize(cfg.lock_path, &lock_fd) != UD_OK) {
            fprintf(stderr, "Failed to daemonize or acquire lock\n");
            return 1;
        }
    } else {
        (void)ud_daemon_setup_signals();
        if (ud_daemon_acquire_lock(cfg.lock_path, &lock_fd) != UD_OK) {
            fprintf(stderr, "Another uniodeck-agent instance holds %s\n", cfg.lock_path);
            return 1;
        }
    }

    ud_transport_state_t *st = (ud_transport_state_t *)calloc(1u, sizeof(*st));
    if (st == NULL || ud_transport_init(st, &cfg) != UD_OK) {
        free(st);
        ud_daemon_release_lock(&lock_fd);
        return 1;
    }

    ud_status_t rc = UD_OK;
    if (serve_uds != NULL && serve_wifi != NULL) {
        char ip_buf[64];
        uint16_t port = UD_DEFAULT_WIFI_PORT;
        if (!parse_ip_port(serve_wifi, ip_buf, sizeof(ip_buf), &port)) {
            fprintf(stderr, "Invalid --serve-wifi address (expected ip:port): %s\n", serve_wifi);
            rc = UD_ERR_INVALID_ARG;
        } else {
            rc = ud_transport_serve_dual(st, serve_uds, ip_buf, port, max_sessions);
        }
    } else if (serve_uds != NULL) {
        rc = ud_transport_serve_uds(st, serve_uds, max_sessions);
    } else if (serve_wifi != NULL) {
        char ip_buf[64];
        uint16_t port = UD_DEFAULT_WIFI_PORT;
        if (!parse_ip_port(serve_wifi, ip_buf, sizeof(ip_buf), &port)) {
            fprintf(stderr, "Invalid --serve-wifi address (expected ip:port): %s\n", serve_wifi);
            rc = UD_ERR_INVALID_ARG;
        } else {
            rc = ud_transport_serve_wifi(st, ip_buf, port, max_sessions);
        }
    }

    ud_transport_destroy(st);
    free(st);
    ud_daemon_release_lock(&lock_fd);
    return (rc == UD_OK) ? 0 : 1;
}
