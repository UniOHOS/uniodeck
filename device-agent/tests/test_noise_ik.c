#define _GNU_SOURCE
#include "agent_config.h"
#include "dev_tap_ingest.h"
#include "monocypher.h"
#include "noise_ik.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

static void test_rfc2104_hmac_vs_native_keyed(void)
{
    const uint8_t key[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };
    const uint8_t msg[] = "uniodeck-hmac-rfc2104";

    uint8_t hmac_out[64];
    ud_hmac_blake2b(hmac_out, key, sizeof(key), msg, sizeof(msg) - 1u);

    /* Independently compute RFC 2104 with block=128 via single-shot crypto_blake2b */
    uint8_t ipad[128 + sizeof(msg) - 1u];
    uint8_t opad[128 + 64];
    memset(ipad, 0x36, 128u);
    memset(opad, 0x5c, 128u);
    for (size_t i = 0; i < sizeof(key); ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    memcpy(ipad + 128u, msg, sizeof(msg) - 1u);
    crypto_blake2b(opad + 128u, 64u, ipad, sizeof(ipad));
    uint8_t expected[64];
    crypto_blake2b(expected, 64u, opad, sizeof(opad));

    CHECK(crypto_verify64(hmac_out, expected) == 0);

    /* Ensure RFC 2104 HMAC is NOT equal to BLAKE2b native keyed mode */
    uint8_t native_keyed[64];
    crypto_blake2b_keyed(native_keyed, 64u, key, sizeof(key), msg, sizeof(msg) - 1u);
    CHECK(crypto_verify64(hmac_out, native_keyed) != 0);

    /* NULL pointer with len > 0 MUST NOT read out-of-bounds; output is wiped */
    uint8_t wiped[64];
    memset(wiped, 0xAA, sizeof(wiped));
    ud_hmac_blake2b(wiped, NULL, 200u, msg, sizeof(msg) - 1u);
    uint8_t zeros[64];
    memset(zeros, 0, sizeof(zeros));
    CHECK(crypto_verify64(wiped, zeros) == 0);

    memset(wiped, 0xBB, sizeof(wiped));
    ud_hmac_blake2b(wiped, key, sizeof(key), NULL, 200u);
    CHECK(crypto_verify64(wiped, zeros) == 0);
}

static void test_null_bounds_and_error_wipes(void)
{
    uint8_t priv[32], pub[32], ct[64], pt[64];
    size_t out_len = 0u;
    CHECK(ud_noise_keygen(priv, pub) == UD_OK);

    ud_noise_cipher_t c;
    ud_noise_cipher_init(&c, priv);

    /* Reject (ptr == NULL && len > 0) immediately without using 1-byte sentinel */
    CHECK(ud_noise_cipher_encrypt(&c, NULL, 64u, pt, 8u, ct, sizeof(ct), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(ud_noise_cipher_encrypt(&c, pt, 8u, NULL, 64u, ct, sizeof(ct), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(ud_noise_cipher_decrypt(&c, NULL, 64u, ct, 32u, pt, sizeof(pt), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(ud_noise_cipher_decrypt(&c, pt, 8u, NULL, 32u, pt, sizeof(pt), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(ud_noise_cipher_decrypt(&c, NULL, 0u, ct, 32u, NULL, sizeof(pt), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(c.nonce == 0u);

    ud_noise_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.active = true;
    ud_noise_cipher_init(&sess.tx, priv);
    ud_noise_cipher_init(&sess.rx, priv);
    CHECK(ud_noise_session_encrypt(&sess, NULL, 16u, ct, sizeof(ct), &out_len) == UD_ERR_INVALID_ARG);
    CHECK(ud_noise_session_decrypt(&sess, NULL, 32u, pt, sizeof(pt), &out_len) == UD_ERR_INVALID_ARG);
    ud_noise_session_wipe(&sess);

    /* Initiator read_msg2 MUST wipe handshake key material on ANY error path */
    uint8_t rs_priv[32], rs_pub[32];
    CHECK(ud_noise_keygen(rs_priv, rs_pub) == UD_OK);
    ud_noise_initiator_hs_t hs;
    uint8_t m1[UD_NOISE_MSG1_MAX_LEN];
    size_t m1_len = 0u;
    CHECK(ud_noise_initiator_write_msg1(&hs, priv, rs_pub, NULL, 1ULL, "wipe-test",
                                        m1, sizeof(m1), &m1_len) == UD_OK);
    uint8_t bad_msg2[UD_NOISE_MSG2_LEN];
    memset(bad_msg2, 0x5A, sizeof(bad_msg2));
    ud_noise_session_t out_s;
    CHECK(ud_noise_initiator_read_msg2(&hs, bad_msg2, 10u, &out_s) == UD_ERR_PROTOCOL);
    uint8_t z32[32];
    memset(z32, 0, sizeof(z32));
    CHECK(!hs.msg1_sent);
    CHECK(crypto_verify32(hs.e_priv, z32) == 0);
    CHECK(crypto_verify32(hs.s_priv, z32) == 0);

    /* Also verify wipe on AEAD tag failure with valid-length Msg 2 */
    CHECK(ud_noise_initiator_write_msg1(&hs, priv, rs_pub, NULL, 2ULL, "wipe-test2",
                                        m1, sizeof(m1), &m1_len) == UD_OK);
    CHECK(ud_noise_initiator_read_msg2(&hs, bad_msg2, sizeof(bad_msg2), &out_s) == UD_ERR_CRYPTO);
    CHECK(!hs.msg1_sent);
    CHECK(crypto_verify32(hs.e_priv, z32) == 0);
    CHECK(crypto_verify32(hs.s_priv, z32) == 0);

    ud_noise_cipher_wipe(&c);
    crypto_wipe(priv, sizeof(priv));
    crypto_wipe(rs_priv, sizeof(rs_priv));
}

static void test_all_zero_dh_and_nonce_exhaustion(void)
{
    uint8_t priv[32], pub[32], zero_pub[32], shared[32];
    CHECK(ud_noise_keygen(priv, pub) == UD_OK);
    memset(zero_pub, 0, sizeof(zero_pub));
    CHECK(ud_noise_dh(shared, priv, zero_pub) == UD_ERR_CRYPTO);

    ud_noise_cipher_t c;
    ud_noise_cipher_init(&c, priv);
    c.nonce = UINT64_MAX;
    uint8_t ct[32];
    size_t ct_len = 0u;
    const uint8_t pt[4] = {1, 2, 3, 4};
    CHECK(ud_noise_cipher_encrypt(&c, NULL, 0u, pt, sizeof(pt), ct, sizeof(ct), &ct_len) == UD_ERR_NONCE_EXHAUSTED);
    CHECK(ud_noise_cipher_decrypt(&c, NULL, 0u, ct, 20u, ct, sizeof(ct), &ct_len) == UD_ERR_NONCE_EXHAUSTED);
    ud_noise_cipher_wipe(&c);
    crypto_wipe(priv, sizeof(priv));
}

static void test_tofu_max8_conflict_and_persistence(void)
{
    char dir[64], path[96];
    (void)snprintf(dir, sizeof(dir), ".ud_tnoise_%ld", (long)getpid());
    (void)snprintf(path, sizeof(path), "%s/tofu.store", dir);
    CHECK(ud_uds_ensure_dir_0700(dir) == UD_OK);

    ud_tofu_store_t store;
    CHECK(ud_tofu_init(&store, path) == UD_OK);

    /* Verify file permissions are 0600 (no group/other access) */
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    uint8_t keys[10][32];
    uint8_t priv[32];
    for (size_t i = 0; i < 10u; ++i) {
        CHECK(ud_noise_keygen(priv, keys[i]) == UD_OK);
    }

    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        char lbl[24];
        (void)snprintf(lbl, sizeof(lbl), "host-%zu", i);
        CHECK(ud_tofu_pair_host(&store, keys[i], lbl) == UD_OK);
    }

    /* Idempotent re-pair of existing key succeeds */
    CHECK(ud_tofu_pair_host(&store, keys[0], "host-0") == UD_OK);

    /* Conflicting key on existing label MUST return UD_ERR_CONFLICT */
    CHECK(ud_tofu_pair_host(&store, keys[8], "host-0") == UD_ERR_CONFLICT);

    /* 9th distinct host MUST fail with UD_ERR_FULL */
    CHECK(ud_tofu_pair_host(&store, keys[8], "host-8") == UD_ERR_FULL);

    /* Explicit revoke frees a slot */
    CHECK(ud_tofu_revoke_host(&store, keys[7]) == UD_OK);
    CHECK(!ud_tofu_is_authorized(&store, keys[7]));
    CHECK(ud_tofu_pair_host(&store, keys[8], "host-8") == UD_OK);
    CHECK(ud_tofu_is_authorized(&store, keys[8]));

    /* Explicit rotate replaces key, rejects all-zero & conflicts */
    uint8_t zero_key[32];
    memset(zero_key, 0, sizeof(zero_key));
    CHECK(ud_tofu_rotate_host(&store, keys[0], zero_key, "zero") == UD_ERR_CRYPTO);
    CHECK(ud_tofu_rotate_host(&store, keys[0], keys[1], "host-0-rot") == UD_ERR_CONFLICT);
    CHECK(ud_tofu_rotate_host(&store, keys[0], keys[9], "host-1") == UD_ERR_CONFLICT);
    CHECK(ud_tofu_rotate_host(&store, keys[0], keys[9], "host-0-rot") == UD_OK);
    CHECK(!ud_tofu_is_authorized(&store, keys[0]));
    CHECK(ud_tofu_is_authorized(&store, keys[9]));

    /* Uninitialized store MUST fail safely without locking uninitialized mutex */
    ud_tofu_store_t uninit_store;
    memset(&uninit_store, 0, sizeof(uninit_store));
    uint8_t tmp_key[32];
    CHECK(ud_tofu_get_device_pubkey(&uninit_store, tmp_key) == UD_ERR_INVALID_ARG);
    CHECK(ud_tofu_get_device_privkey(&uninit_store, tmp_key) == UD_ERR_INVALID_ARG);

    /* Overlong store_path truncation check */
    char long_path[128];
    memset(long_path, 'x', sizeof(long_path) - 1u);
    long_path[sizeof(long_path) - 1u] = '\0';
    CHECK(ud_tofu_init(&uninit_store, long_path) == UD_ERR_BOUNDS);

    /* Reload from disk */
    uint8_t dev_pub1[32], dev_pub2[32];
    CHECK(ud_tofu_get_device_pubkey(&store, dev_pub1) == UD_OK);
    ud_tofu_destroy(&store);

    CHECK(ud_tofu_init(&store, path) == UD_OK);
    CHECK(ud_tofu_get_device_pubkey(&store, dev_pub2) == UD_OK);
    CHECK(crypto_verify32(dev_pub1, dev_pub2) == 0);
    CHECK(ud_tofu_is_authorized(&store, keys[9]));
    CHECK(ud_tofu_is_authorized(&store, keys[8]));
    CHECK(!ud_tofu_is_authorized(&store, keys[0]));

    /* Trailing hex garbage on DEV line MUST fail load without corrupting live store */
    char bad_path[96], link_path[96];
    (void)snprintf(bad_path, sizeof(bad_path), "%s/bad.store", dir);
    (void)snprintf(link_path, sizeof(link_path), "%s/sym.store", dir);
    FILE *bfp = fopen(bad_path, "wb");
    CHECK(bfp != NULL);
    if (bfp != NULL) {
        char bad_hex[67];
        memset(bad_hex, 'a', 66u);
        bad_hex[66] = '\0';
        fprintf(bfp, "UNIODECK_TOFU_V1\nDEV %s\n", bad_hex);
        fclose(bfp);
        ud_tofu_store_t bad_store;
        CHECK(ud_tofu_init(&bad_store, bad_path) == UD_ERR_PROTOCOL);
    }
    /* Symlink TOFU file MUST be rejected via O_NOFOLLOW */
    CHECK(symlink(path, link_path) == 0);
    ud_tofu_store_t sym_store;
    CHECK(ud_tofu_init(&sym_store, link_path) == UD_ERR_AUTH);
    (void)unlink(link_path);
    (void)unlink(bad_path);
    ud_tofu_destroy(&store);

    (void)unlink(path);
    (void)rmdir(dir);
    crypto_wipe(priv, sizeof(priv));
}

static void test_noise_ik_delayed_commit_and_replay(void)
{
    ud_tofu_store_t tofu;
    CHECK(ud_tofu_init(&tofu, NULL) == UD_OK);

    uint8_t host_priv[32], host_pub[32], rogue_priv[32], rogue_pub[32];
    CHECK(ud_noise_keygen(host_priv, host_pub) == UD_OK);
    CHECK(ud_noise_keygen(rogue_priv, rogue_pub) == UD_OK);
    CHECK(ud_tofu_pair_host(&tofu, host_pub, "trusted") == UD_OK);

    uint8_t dev_priv[32], dev_pub[32];
    CHECK(ud_tofu_get_device_privkey(&tofu, dev_priv) == UD_OK);
    CHECK(ud_tofu_get_device_pubkey(&tofu, dev_pub) == UD_OK);

    /* Unauthorized rogue host MUST be rejected */
    ud_noise_initiator_hs_t rogue_hs;
    uint8_t rogue_m1[UD_NOISE_MSG1_MAX_LEN], m2[UD_NOISE_MSG2_LEN];
    size_t rm1_len = 0u, m2_len = 0u;
    ud_noise_session_t tmp_s;
    CHECK(ud_noise_initiator_write_msg1(&rogue_hs, rogue_priv, dev_pub, NULL,
                                        1ULL, "rogue", rogue_m1, sizeof(rogue_m1), &rm1_len) == UD_OK);
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       rogue_m1, rm1_len, m2, &m2_len, &tmp_s) == UD_ERR_AUTH);
    ud_noise_initiator_wipe(&rogue_hs);

    /* Authorized session epoch=10 */
    ud_noise_initiator_hs_t hs1;
    uint8_t m1_ep10[UD_NOISE_MSG1_MAX_LEN];
    size_t m1_ep10_len = 0u;
    ud_noise_session_t init_s1, pend_s1, active_s;
    memset(&active_s, 0, sizeof(active_s));
    ud_noise_pending_table_t ptbl;
    ud_noise_pending_init(&ptbl);

    CHECK(ud_noise_initiator_write_msg1(&hs1, host_priv, dev_pub, NULL,
                                        10ULL, "sess-10", m1_ep10, sizeof(m1_ep10), &m1_ep10_len) == UD_OK);
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       m1_ep10, m1_ep10_len, m2, &m2_len, &pend_s1) == UD_OK);
    CHECK(ud_noise_initiator_read_msg2(&hs1, m2, m2_len, &init_s1) == UD_OK);
    CHECK(crypto_verify64(init_s1.handshake_hash, pend_s1.handshake_hash) == 0);

    size_t slot = 0u;
    uint64_t t_now = ud_monotonic_us();
    CHECK(ud_noise_pending_insert(&ptbl, -1, t_now, &pend_s1, &slot) == UD_OK);
    CHECK(!active_s.committed);

    uint8_t ct[128], pt[128];
    size_t ct_len = 0u, pt_len = 0u;
    const uint8_t frame1[] = "HELLO_EPOCH_10";
    CHECK(ud_noise_session_encrypt(&init_s1, frame1, sizeof(frame1) - 1u, ct, sizeof(ct), &ct_len) == UD_OK);
    CHECK(ud_noise_pending_commit_on_first_frame(&ptbl, slot, ct, ct_len,
                                                 &active_s, pt, sizeof(pt), &pt_len) == UD_OK);
    CHECK(active_s.committed && active_s.conn_epoch == 10ULL);
    CHECK(!ptbl.slots[slot].in_use && ptbl.slots[slot].fd == -1 && ptbl.slots[slot].created_pts_us == 0u);
    CHECK(pt_len == sizeof(frame1) - 1u && memcmp(pt, frame1, pt_len) == 0);

    /* Replayed Msg 1 (epoch=10, NOT strictly greater than 10) MUST NOT evict active session! */
    ud_noise_session_t pend_rep;
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       m1_ep10, m1_ep10_len, m2, &m2_len, &pend_rep) == UD_OK);
    CHECK(ud_noise_pending_insert(&ptbl, -1, ud_monotonic_us(), &pend_rep, &slot) == UD_OK);
    /* Active session still intact */
    CHECK(active_s.committed && active_s.conn_epoch == 10ULL);
    /* Tampered first frame on replay slot fails closed and keeps active_s untouched */
    ct[0] ^= 0xFFu;
    CHECK(ud_noise_pending_commit_on_first_frame(&ptbl, slot, ct, ct_len,
                                                 &active_s, pt, sizeof(pt), &pt_len) == UD_ERR_CRYPTO);
    CHECK(!ptbl.slots[slot].in_use && ptbl.slots[slot].created_pts_us == 0u);
    CHECK(active_s.committed && active_s.conn_epoch == 10ULL);

    /* Even a valid handshake with stale epoch=10 (<= 10) MUST be rejected with UD_ERR_REPLAY */
    ud_noise_initiator_hs_t hs_stale;
    uint8_t m1_stale[UD_NOISE_MSG1_MAX_LEN];
    size_t m1_stale_len = 0u;
    ud_noise_session_t init_stale, pend_stale;
    CHECK(ud_noise_initiator_write_msg1(&hs_stale, host_priv, dev_pub, NULL,
                                        10ULL, "sess-stale", m1_stale, sizeof(m1_stale), &m1_stale_len) == UD_OK);
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       m1_stale, m1_stale_len, m2, &m2_len, &pend_stale) == UD_OK);
    CHECK(ud_noise_initiator_read_msg2(&hs_stale, m2, m2_len, &init_stale) == UD_OK);
    CHECK(ud_noise_pending_insert(&ptbl, -1, ud_monotonic_us(), &pend_stale, &slot) == UD_OK);
    CHECK(ud_noise_session_encrypt(&init_stale, frame1, sizeof(frame1) - 1u, ct, sizeof(ct), &ct_len) == UD_OK);
    CHECK(ud_noise_pending_commit_on_first_frame(&ptbl, slot, ct, ct_len,
                                                 &active_s, pt, sizeof(pt), &pt_len) == UD_ERR_REPLAY);
    CHECK(active_s.conn_epoch == 10ULL && strcmp(active_s.session_id, "sess-10") == 0);

    /* Expired pending slot MUST fail commit with UD_ERR_TIMEOUT and release slot cleanly */
    ud_noise_initiator_hs_t hs_exp;
    uint8_t m1_exp[UD_NOISE_MSG1_MAX_LEN];
    size_t m1_exp_len = 0u;
    ud_noise_session_t init_exp, pend_exp;
    CHECK(ud_noise_initiator_write_msg1(&hs_exp, host_priv, dev_pub, NULL,
                                        11ULL, "sess-exp", m1_exp, sizeof(m1_exp), &m1_exp_len) == UD_OK);
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       m1_exp, m1_exp_len, m2, &m2_len, &pend_exp) == UD_OK);
    CHECK(ud_noise_initiator_read_msg2(&hs_exp, m2, m2_len, &init_exp) == UD_OK);
    CHECK(ud_noise_pending_insert(&ptbl, -1, 1000000ULL, &pend_exp, &slot) == UD_OK);
    CHECK(ud_noise_session_encrypt(&init_exp, frame1, sizeof(frame1) - 1u, ct, sizeof(ct), &ct_len) == UD_OK);
    CHECK(ud_noise_pending_commit_on_first_frame_at(&ptbl, slot, 1000000ULL + UD_NOISE_HANDSHAKE_TTL_US,
                                                    ct, ct_len, &active_s, pt, sizeof(pt), &pt_len) == UD_ERR_TIMEOUT);
    CHECK(!ptbl.slots[slot].in_use && ptbl.slots[slot].fd == -1 && ptbl.slots[slot].created_pts_us == 0u);
    CHECK(active_s.conn_epoch == 10ULL);
    ud_noise_session_wipe(&init_exp);
    ud_noise_session_wipe(&pend_exp);

    /* New handshake with epoch=11 (> 10) commits takeover */
    ud_noise_initiator_hs_t hs2;
    uint8_t m1_ep11[UD_NOISE_MSG1_MAX_LEN];
    size_t m1_ep11_len = 0u;
    ud_noise_session_t init_s2, pend_s2;
    CHECK(ud_noise_initiator_write_msg1(&hs2, host_priv, dev_pub, NULL,
                                        11ULL, "sess-11", m1_ep11, sizeof(m1_ep11), &m1_ep11_len) == UD_OK);
    CHECK(ud_noise_responder_handshake(&tofu, dev_priv, NULL,
                                       m1_ep11, m1_ep11_len, m2, &m2_len, &pend_s2) == UD_OK);
    CHECK(ud_noise_initiator_read_msg2(&hs2, m2, m2_len, &init_s2) == UD_OK);
    CHECK(ud_noise_pending_insert(&ptbl, -1, ud_monotonic_us(), &pend_s2, &slot) == UD_OK);
    const uint8_t frame2[] = "HELLO_EPOCH_11";
    CHECK(ud_noise_session_encrypt(&init_s2, frame2, sizeof(frame2) - 1u, ct, sizeof(ct), &ct_len) == UD_OK);
    CHECK(ud_noise_pending_commit_on_first_frame(&ptbl, slot, ct, ct_len,
                                                 &active_s, pt, sizeof(pt), &pt_len) == UD_OK);
    CHECK(active_s.conn_epoch == 11ULL && strcmp(active_s.session_id, "sess-11") == 0);

    /* Pending slot 4-slot cap & 3s TTL prune */
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        CHECK(ud_noise_pending_insert(&ptbl, -1, 2000000ULL, &pend_s2, &slot) == UD_OK);
    }
    CHECK(ud_noise_pending_insert(&ptbl, -1, 2500000ULL, &pend_s2, &slot) == UD_ERR_FULL);
    /* After 3s TTL, slots expire and insert succeeds */
    CHECK(ud_noise_pending_insert(&ptbl, -1, 6000000ULL, &pend_s2, &slot) == UD_OK);

    /* Wildcard 0.0.0.0 bind MUST be rejected */
    int bad_fd = -1;
    CHECK(ud_transport_bind_wifi("wlan0", "0.0.0.0", 0u, &bad_fd, NULL, NULL, 0u) == UD_ERR_AUTH);

    ud_noise_pending_wipe_all(&ptbl);
    ud_noise_session_wipe(&init_s1);
    ud_noise_session_wipe(&init_stale);
    ud_noise_session_wipe(&init_s2);
    ud_noise_session_wipe(&pend_s1);
    ud_noise_session_wipe(&pend_rep);
    ud_noise_session_wipe(&pend_stale);
    ud_noise_session_wipe(&pend_s2);
    ud_noise_session_wipe(&active_s);
    crypto_wipe(host_priv, sizeof(host_priv));
    crypto_wipe(rogue_priv, sizeof(rogue_priv));
    crypto_wipe(dev_priv, sizeof(dev_priv));
    ud_tofu_destroy(&tofu);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex) / 2u;
    if (n > cap) {
        return 0u;
    }
    for (size_t i = 0; i < n; ++i) {
        int hi = hex_val(hex[i * 2u]);
        int lo = hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return 0u;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static void test_rust_snow_golden_interop(void)
{
    /* Exact golden vector generated by Rust snow 0.10 in protocol/vectors/golden_frames.json */
    uint8_t is_priv[32], is_pub_exp[32], ie_priv[32];
    uint8_t rs_priv[32], rs_pub_exp[32], re_priv[32];
    uint8_t msg1_exp[128], msg2_exp[64];
    uint8_t pt_i2r[64], ct_i2r_exp[80], pt_r2i[64], ct_r2i_exp[80];

    CHECK(hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e5f", is_priv, 32u) == 32u);
    CHECK(hex_to_bytes("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f", is_pub_exp, 32u) == 32u);
    CHECK(hex_to_bytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e7f", ie_priv, 32u) == 32u);
    CHECK(hex_to_bytes("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f", rs_priv, 32u) == 32u);
    CHECK(hex_to_bytes("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a", rs_pub_exp, 32u) == 32u);
    CHECK(hex_to_bytes("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f", re_priv, 32u) == 32u);

    size_t msg1_exp_len = hex_to_bytes(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        "b7fe662fc9e12e3e58fc8818a2d0ee30a83aecf62316a62c9dc74dd4b198ebfc"
        "f35925148b914e8011471a6d3cfc431c628cd6e8639b683b556f026840f99cd4"
        "0773f5614e86950052fe760dba1f4e0214707b3519c9e0a51e",
        msg1_exp, sizeof(msg1_exp));
    size_t msg2_exp_len = hex_to_bytes(
        "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f"
        "2b7b2f067e44253cee440f0fb2f8e60d63eeba9ef8e8103e9e89520d01dc2f",
        msg2_exp, sizeof(msg2_exp));
    size_t pt_i2r_len = hex_to_bytes(
        "550100000f000000400d0300000000000802320b082a1080e4cda5beb19103",
        pt_i2r, sizeof(pt_i2r));
    size_t ct_i2r_exp_len = hex_to_bytes(
        "97e3d014fdfd048c3cef78091d0a2bf60dec5b81900b562328331b20069d0c25"
        "b4a597468478109f18dd21ce4b1a78",
        ct_i2r_exp, sizeof(ct_i2r_exp));
    size_t pt_r2i_len = hex_to_bytes(
        "5501000013000000bc2203000000000008023a0f082a1080e4cda5beb1910318bcc50c",
        pt_r2i, sizeof(pt_r2i));
    size_t ct_r2i_exp_len = hex_to_bytes(
        "25b80aaa0afaddb57aab022bf36ccef22eebded1cacb78b95faee0f365f2931e"
        "555d40d8ff03d3ed845b12ab1edb76c5f05dc0",
        ct_r2i_exp, sizeof(ct_r2i_exp));

    uint8_t is_pub[32], rs_pub[32];
    crypto_x25519_public_key(is_pub, is_priv);
    crypto_x25519_public_key(rs_pub, rs_priv);
    CHECK(crypto_verify32(is_pub, is_pub_exp) == 0);
    CHECK(crypto_verify32(rs_pub, rs_pub_exp) == 0);

    ud_tofu_store_t tofu;
    CHECK(ud_tofu_init(&tofu, NULL) == UD_OK);
    CHECK(ud_tofu_pair_host(&tofu, is_pub, "rust_snow") == UD_OK);

    /* C11 Initiator must produce BIT-FOR-BIT identical Msg 1 to Rust snow 0.10 */
    ud_noise_initiator_hs_t hs;
    uint8_t msg1_got[128];
    size_t msg1_got_len = 0u;
    CHECK(ud_noise_initiator_write_msg1(&hs, is_priv, rs_pub, ie_priv,
                                        1ULL, "session-golden-01",
                                        msg1_got, sizeof(msg1_got), &msg1_got_len) == UD_OK);
    CHECK(msg1_got_len == msg1_exp_len);
    CHECK(memcmp(msg1_got, msg1_exp, msg1_exp_len) == 0);

    /* C11 Responder must accept Rust snow Msg 1 and produce BIT-FOR-BIT identical Msg 2 */
    uint8_t msg2_got[UD_NOISE_MSG2_LEN];
    size_t msg2_got_len = 0u;
    ud_noise_session_t resp_sess, init_sess;
    CHECK(ud_noise_responder_handshake(&tofu, rs_priv, re_priv,
                                       msg1_exp, msg1_exp_len,
                                       msg2_got, &msg2_got_len, &resp_sess) == UD_OK);
    CHECK(msg2_got_len == msg2_exp_len);
    CHECK(memcmp(msg2_got, msg2_exp, msg2_exp_len) == 0);
    CHECK(resp_sess.conn_epoch == 1ULL);
    CHECK(strcmp(resp_sess.session_id, "session-golden-01") == 0);

    /* C11 Initiator must accept Rust snow Msg 2 */
    CHECK(ud_noise_initiator_read_msg2(&hs, msg2_exp, msg2_exp_len, &init_sess) == UD_OK);
    CHECK(crypto_verify64(init_sess.handshake_hash, resp_sess.handshake_hash) == 0);

    /* Transport I2R ciphertext must match Rust snow BIT-FOR-BIT and decrypt to Ping frame */
    uint8_t ct_i2r_got[80], dec_i2r[80];
    size_t ct_i2r_got_len = 0u, dec_i2r_len = 0u;
    CHECK(ud_noise_session_encrypt(&init_sess, pt_i2r, pt_i2r_len,
                                   ct_i2r_got, sizeof(ct_i2r_got), &ct_i2r_got_len) == UD_OK);
    CHECK(ct_i2r_got_len == ct_i2r_exp_len);
    CHECK(memcmp(ct_i2r_got, ct_i2r_exp, ct_i2r_exp_len) == 0);

    CHECK(ud_noise_session_decrypt(&resp_sess, ct_i2r_exp, ct_i2r_exp_len,
                                   dec_i2r, sizeof(dec_i2r), &dec_i2r_len) == UD_OK);
    CHECK(dec_i2r_len == pt_i2r_len && memcmp(dec_i2r, pt_i2r, pt_i2r_len) == 0);

    /* Transport R2I ciphertext must match Rust snow BIT-FOR-BIT and decrypt to Pong frame */
    uint8_t ct_r2i_got[80], dec_r2i[80];
    size_t ct_r2i_got_len = 0u, dec_r2i_len = 0u;
    CHECK(ud_noise_session_encrypt(&resp_sess, pt_r2i, pt_r2i_len,
                                   ct_r2i_got, sizeof(ct_r2i_got), &ct_r2i_got_len) == UD_OK);
    CHECK(ct_r2i_got_len == ct_r2i_exp_len);
    CHECK(memcmp(ct_r2i_got, ct_r2i_exp, ct_r2i_exp_len) == 0);

    CHECK(ud_noise_session_decrypt(&init_sess, ct_r2i_exp, ct_r2i_exp_len,
                                   dec_r2i, sizeof(dec_r2i), &dec_r2i_len) == UD_OK);
    CHECK(dec_r2i_len == pt_r2i_len && memcmp(dec_r2i, pt_r2i, pt_r2i_len) == 0);

    /* Also verify on-disk .bin files from protocol/vectors/ when UNIODECK_VECTORS_DIR is set */
    const char *vdir = getenv("UNIODECK_VECTORS_DIR");
    if (vdir != NULL && vdir[0] != '\0') {
        char p[256];
        uint8_t fbuf[256];
        FILE *fp;
        (void)snprintf(p, sizeof(p), "%s/noise_ik_msg1.bin", vdir);
        fp = fopen(p, "rb");
        CHECK(fp != NULL);
        if (fp != NULL) {
            size_t n = fread(fbuf, 1u, sizeof(fbuf), fp);
            fclose(fp);
            CHECK(n == msg1_got_len && memcmp(fbuf, msg1_got, n) == 0);
        }
        (void)snprintf(p, sizeof(p), "%s/noise_ik_msg2.bin", vdir);
        fp = fopen(p, "rb");
        CHECK(fp != NULL);
        if (fp != NULL) {
            size_t n = fread(fbuf, 1u, sizeof(fbuf), fp);
            fclose(fp);
            CHECK(n == msg2_got_len && memcmp(fbuf, msg2_got, n) == 0);
        }
        (void)snprintf(p, sizeof(p), "%s/noise_ik_framed_i2r.bin", vdir);
        fp = fopen(p, "rb");
        CHECK(fp != NULL);
        if (fp != NULL) {
            size_t n = fread(fbuf, 1u, sizeof(fbuf), fp);
            fclose(fp);
            CHECK(n == 2u + ct_i2r_got_len && ud_load16_be(fbuf) == ct_i2r_got_len &&
                  memcmp(fbuf + 2u, ct_i2r_got, ct_i2r_got_len) == 0);
        }
        (void)snprintf(p, sizeof(p), "%s/noise_ik_framed_r2i.bin", vdir);
        fp = fopen(p, "rb");
        CHECK(fp != NULL);
        if (fp != NULL) {
            size_t n = fread(fbuf, 1u, sizeof(fbuf), fp);
            fclose(fp);
            CHECK(n == 2u + ct_r2i_got_len && ud_load16_be(fbuf) == ct_r2i_got_len &&
                  memcmp(fbuf + 2u, ct_r2i_got, ct_r2i_got_len) == 0);
        }
    }

    ud_noise_session_wipe(&init_sess);
    ud_noise_session_wipe(&resp_sess);
    ud_tofu_destroy(&tofu);
}

int main(void)
{
    test_rfc2104_hmac_vs_native_keyed();
    test_null_bounds_and_error_wipes();
    test_all_zero_dh_and_nonce_exhaustion();
    test_tofu_max8_conflict_and_persistence();
    test_noise_ik_delayed_commit_and_replay();
    test_rust_snow_golden_interop();

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_noise_ik: checks=%d fail=%d\n", c, f);
    return (f == 0) ? 0 : 1;
}
