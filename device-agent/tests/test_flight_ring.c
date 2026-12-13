#define _GNU_SOURCE
#include "flight_ring.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

typedef struct replay_verify {
    size_t count;
    uint64_t first_pts;
    uint64_t last_pts;
    bool strictly_increasing;
    size_t log_count;
    size_t tel_count;
} replay_verify_t;

static ud_status_t on_replay(const ud_mux_hdr_t *hdr,
                             const uint8_t *payload,
                             size_t payload_len,
                             void *user_ctx)
{
    replay_verify_t *rv = (replay_verify_t *)user_ctx;
    if (rv->count == 0u) {
        rv->first_pts = hdr->pts_us;
    } else if (hdr->pts_us <= rv->last_pts) {
        rv->strictly_increasing = false;
    }
    rv->last_pts = hdr->pts_us;
    rv->count++;
    if (hdr->channel_id == UD_CH_LOGS) {
        rv->log_count++;
        if (payload_len < UD_LOG_SUBHDR_SIZE || payload == NULL) {
            return UD_ERR_PROTOCOL;
        }
    } else if (hdr->channel_id == UD_CH_TELEMETRY) {
        rv->tel_count++;
        if (payload_len != UD_TELEMETRY_SIZE || payload == NULL) {
            return UD_ERR_PROTOCOL;
        }
    } else {
        return UD_ERR_PROTOCOL;
    }
    return UD_OK;
}

typedef struct reentrant_ctx {
    ud_flight_ring_t *ring;
    size_t count;
    bool pushed_inside;
} reentrant_ctx_t;

static ud_status_t on_replay_reentrant(const ud_mux_hdr_t *hdr,
                                       const uint8_t *payload,
                                       size_t payload_len,
                                       void *user_ctx)
{
    (void)hdr;
    (void)payload;
    (void)payload_len;
    reentrant_ctx_t *rc = (reentrant_ctx_t *)user_ctx;
    /* Calling back into ring APIs from replay cb proves ring->mu is released (no deadlock) */
    if (ud_flight_ring_count(rc->ring) == 0u) {
        return UD_ERR_PROTOCOL;
    }
    if (!rc->pushed_inside) {
        ud_telemetry_t t;
        memset(&t, 0, sizeof(t));
        t.soc_pct = 50u;
        uint8_t tb[UD_TELEMETRY_SIZE];
        (void)ud_telemetry_encode(&t, tb);
        ud_mux_hdr_t nh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u,
                           UD_TELEMETRY_SIZE, 9999999ULL};
        if (ud_flight_ring_push(rc->ring, &nh, tb) != UD_OK) {
            return UD_ERR_IO;
        }
        rc->pushed_inside = true;
    }
    rc->count++;
    return UD_OK;
}

int main(void)
{
    CHECK(sizeof(ud_flight_ring_t) <= 256u * 1024u);

    ud_flight_ring_t *ring = (ud_flight_ring_t *)calloc(1u, sizeof(*ring));
    CHECK(ring != NULL);
    if (ring == NULL) {
        return 1;
    }
    CHECK(ud_flight_ring_init(ring) == UD_OK);

    /* Reject channels other than CH_LOGS and CH_TELEMETRY */
    uint8_t dummy[64] = {0};
    const uint8_t disallowed[] = {
        UD_CH_CONTROL, UD_CH_VIDEO_PRIMARY, UD_CH_VIDEO_SECONDARY, UD_CH_AUDIO, UD_CH_INPUT
    };
    for (size_t i = 0; i < sizeof(disallowed); ++i) {
        ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, disallowed[i], 0u,
                          (disallowed[i] == UD_CH_INPUT) ? UD_INPUT_RECORD_SIZE : 16u, 100ULL + i};
        CHECK(ud_flight_ring_push(ring, &h, dummy) == UD_ERR_INVALID_ARG);
    }

    /* Push > 512 KiB total (over 2x ring capacity) to verify wrap-around & eviction */
    uint8_t log_pl[UD_LOG_SUBHDR_SIZE + 512u];
    ud_log_subhdr_t sub = {UD_LOG_SRC_HILOG, UD_LOG_LEVEL_INFO, 0u, 1765317000000ULL};
    (void)ud_log_encode_subhdr(&sub, log_pl);
    memset(log_pl + UD_LOG_SUBHDR_SIZE, 'L', 512u);

    ud_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.battery_mv = 4150u;
    tel.soc_pct = 79u;
    tel.dpms_flags = 1u;
    tel.brightness_primary = 1024u;
    uint8_t tel_pl[UD_TELEMETRY_SIZE];
    CHECK(ud_telemetry_encode(&tel, tel_pl) == UD_OK);

    for (uint64_t i = 1u; i <= 1200u; ++i) {
        if ((i % 5u) == 0u) {
            ud_mux_hdr_t th = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u,
                               UD_TELEMETRY_SIZE, i * 1000ULL};
            CHECK(ud_flight_ring_push(ring, &th, tel_pl) == UD_OK);
        } else {
            ud_mux_hdr_t lh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_LOGS, 0u,
                               sizeof(log_pl), i * 1000ULL};
            CHECK(ud_flight_ring_push(ring, &lh, log_pl) == UD_OK);
        }
    }

    CHECK(ud_flight_ring_evicted(ring) > 0u);
    CHECK(ud_flight_ring_used_bytes(ring) <= UD_FLIGHT_RING_STORAGE_BYTES);

    /* Replay all surviving records */
    replay_verify_t rv_all = {0u, 0u, 0u, true, 0u, 0u};
    size_t n_all = 0u;
    CHECK(ud_flight_ring_replay(ring, 0ULL, on_replay, &rv_all, &n_all) == UD_OK);
    CHECK(n_all == ud_flight_ring_count(ring));
    CHECK(rv_all.strictly_increasing);
    CHECK(rv_all.last_pts == 1200000ULL);
    CHECK(rv_all.log_count > 0u && rv_all.tel_count > 0u);

    /* Zero-loss resume replay from last 50 entries */
    replay_verify_t rv_tail = {0u, 0u, 0u, true, 0u, 0u};
    size_t n_tail = 0u;
    CHECK(ud_flight_ring_replay(ring, 1150000ULL, on_replay, &rv_tail, &n_tail) == UD_OK);
    CHECK(n_tail == 50u);
    CHECK(rv_tail.first_pts == 1151000ULL && rv_tail.last_pts == 1200000ULL);
    CHECK(rv_tail.strictly_increasing);

    /* Large (> 4 KiB) log record across wrap boundary */
    uint8_t big_log[UD_LOG_SUBHDR_SIZE + 5000u];
    (void)ud_log_encode_subhdr(&sub, big_log);
    memset(big_log + UD_LOG_SUBHDR_SIZE, 'X', 5000u);
    ud_mux_hdr_t bh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_LOGS, 0u, sizeof(big_log), 1201000ULL};
    CHECK(ud_flight_ring_push(ring, &bh, big_log) == UD_OK);

    replay_verify_t rv_big = {0u, 0u, 0u, true, 0u, 0u};
    size_t n_big = 0u;
    CHECK(ud_flight_ring_replay(ring, 1200000ULL, on_replay, &rv_big, &n_big) == UD_OK);
    CHECK(n_big == 1u && rv_big.last_pts == 1201000ULL);

    /* Lock-order deadlock defense: replay callback re-enters ring push & count cleanly */
    reentrant_ctx_t rctx = {ring, 0u, false};
    size_t n_reent = 0u;
    CHECK(ud_flight_ring_replay(ring, 1200000ULL, on_replay_reentrant, &rctx, &n_reent) == UD_OK);
    CHECK(n_reent == 1u && rctx.pushed_inside);

    /* Clear MUST crypto_wipe all storage bytes */
    ud_flight_ring_clear(ring);
    uint8_t acc = 0u;
    for (size_t i = 0; i < UD_FLIGHT_RING_STORAGE_BYTES; ++i) {
        acc |= ring->storage[i];
    }
    CHECK(acc == 0u);

    /* Corrupted payload_len > ring->used MUST be rejected without OOB read */
    ud_mux_hdr_t ok_th = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u,
                          UD_TELEMETRY_SIZE, 5000ULL};
    CHECK(ud_flight_ring_push(ring, &ok_th, tel_pl) == UD_OK);
    /* Tamper payload_len in stored log record to 4096 while ring->used is only 48 */
    ring->storage[2] = UD_CH_LOGS;
    ud_store32_le(ring->storage + 4u, 4096u);
    replay_verify_t rv_bad = {0u, 0u, 0u, true, 0u, 0u};
    size_t n_bad = 0u;
    CHECK(ud_flight_ring_replay(ring, 0ULL, on_replay, &rv_bad, &n_bad) == UD_ERR_PROTOCOL);

    ud_flight_ring_destroy(ring);
    /* Destroy MUST crypto_wipe all storage bytes */
    acc = 0u;
    for (size_t i = 0; i < UD_FLIGHT_RING_STORAGE_BYTES; ++i) {
        acc |= ring->storage[i];
    }
    CHECK(acc == 0u);
    free(ring);

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_flight_ring: checks=%d fail=%d\n", c, f);
    return (f == 0) ? 0 : 1;
}
