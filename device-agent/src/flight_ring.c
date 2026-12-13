#include "flight_ring.h"
#include "monocypher.h"

#include <stdlib.h>
#include <string.h>

static void ring_write_wrap(ud_flight_ring_t *r, size_t pos, const uint8_t *src, size_t len)
{
    size_t first = UD_FLIGHT_RING_STORAGE_BYTES - pos;
    if (first >= len) {
        memcpy(r->storage + pos, src, len);
    } else {
        memcpy(r->storage + pos, src, first);
        memcpy(r->storage, src + first, len - first);
    }
}

static void ring_read_wrap(const ud_flight_ring_t *r, size_t pos, uint8_t *dst, size_t len)
{
    size_t first = UD_FLIGHT_RING_STORAGE_BYTES - pos;
    if (first >= len) {
        memcpy(dst, r->storage + pos, len);
    } else {
        memcpy(dst, r->storage + pos, first);
        memcpy(dst + first, r->storage, len - first);
    }
}

ud_status_t ud_flight_ring_init(ud_flight_ring_t *ring)
{
    if (ring == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(ring, 0, sizeof(*ring));
    if (pthread_mutex_init(&ring->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    ring->initialized = true;
    return UD_OK;
}

void ud_flight_ring_destroy(ud_flight_ring_t *ring)
{
    if (ring == NULL || !ring->initialized) {
        return;
    }
    pthread_mutex_lock(&ring->mu);
    crypto_wipe(ring->storage, sizeof(ring->storage));
    ring->head = 0u;
    ring->tail = 0u;
    ring->used = 0u;
    ring->record_count = 0u;
    ring->evicted_count = 0u;
    ring->last_pts_us = 0u;
    ring->initialized = false;
    pthread_mutex_unlock(&ring->mu);
    pthread_mutex_destroy(&ring->mu);
}

void ud_flight_ring_clear(ud_flight_ring_t *ring)
{
    if (ring == NULL || !ring->initialized) {
        return;
    }
    pthread_mutex_lock(&ring->mu);
    crypto_wipe(ring->storage, sizeof(ring->storage));
    ring->head = 0u;
    ring->tail = 0u;
    ring->used = 0u;
    ring->record_count = 0u;
    ring->last_pts_us = 0u;
    pthread_mutex_unlock(&ring->mu);
}

ud_status_t ud_flight_ring_push(ud_flight_ring_t *ring,
                                const ud_mux_hdr_t *hdr,
                                const uint8_t *payload)
{
    if (ring == NULL || !ring->initialized || hdr == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    /* Strictly cache ONLY CH_LOGS and CH_TELEMETRY */
    if (hdr->channel_id != UD_CH_LOGS && hdr->channel_id != UD_CH_TELEMETRY) {
        return UD_ERR_INVALID_ARG;
    }
    ud_status_t st = ud_mux_validate_hdr(hdr);
    if (st != UD_OK) {
        return st;
    }
    if (hdr->payload_len > 0u && payload == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    size_t rec_len = UD_MUX_HDR_SIZE + (size_t)hdr->payload_len;
    if (rec_len > UD_FLIGHT_RING_STORAGE_BYTES) {
        return UD_ERR_BOUNDS;
    }

    uint8_t wire_hdr[UD_MUX_HDR_SIZE];
    st = ud_mux_encode_hdr(hdr, wire_hdr);
    if (st != UD_OK) {
        return st;
    }

    pthread_mutex_lock(&ring->mu);

    while (ring->used + rec_len > UD_FLIGHT_RING_STORAGE_BYTES && ring->record_count > 0u) {
        uint8_t old_hdr_buf[UD_MUX_HDR_SIZE];
        ring_read_wrap(ring, ring->head, old_hdr_buf, UD_MUX_HDR_SIZE);
        uint32_t old_plen = ud_load32_le(old_hdr_buf + 4u);
        size_t old_rec_len = UD_MUX_HDR_SIZE + (size_t)old_plen;
        if (old_plen > UD_FLIGHT_RING_STORAGE_BYTES - UD_MUX_HDR_SIZE || old_rec_len > ring->used) {
            /* Defensive recovery */
            crypto_wipe(ring->storage, sizeof(ring->storage));
            ring->head = 0u;
            ring->tail = 0u;
            ring->used = 0u;
            ring->record_count = 0u;
            break;
        }
        ring->head = (ring->head + old_rec_len) % UD_FLIGHT_RING_STORAGE_BYTES;
        ring->used -= old_rec_len;
        ring->record_count--;
        ring->evicted_count++;
    }

    ring_write_wrap(ring, ring->tail, wire_hdr, UD_MUX_HDR_SIZE);
    ring->tail = (ring->tail + UD_MUX_HDR_SIZE) % UD_FLIGHT_RING_STORAGE_BYTES;
    if (hdr->payload_len > 0u) {
        ring_write_wrap(ring, ring->tail, payload, hdr->payload_len);
        ring->tail = (ring->tail + hdr->payload_len) % UD_FLIGHT_RING_STORAGE_BYTES;
    }
    ring->used += rec_len;
    ring->record_count++;
    if (hdr->pts_us > ring->last_pts_us) {
        ring->last_pts_us = hdr->pts_us;
    }

    pthread_mutex_unlock(&ring->mu);
    return UD_OK;
}

ud_status_t ud_flight_ring_replay(ud_flight_ring_t *ring,
                                  uint64_t resume_from_pts_us,
                                  ud_flight_replay_cb cb,
                                  void *user_ctx,
                                  size_t *out_replayed)
{
    if (ring == NULL || !ring->initialized || cb == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (out_replayed != NULL) {
        *out_replayed = 0u;
    }

    /* Copy a linear snapshot under ring->mu, then release lock BEFORE invoking cb(...) */
    pthread_mutex_lock(&ring->mu);
    size_t snap_used = ring->used;
    size_t snap_records = ring->record_count;
    if (snap_records == 0u || snap_used == 0u) {
        pthread_mutex_unlock(&ring->mu);
        return UD_OK;
    }
    if (snap_used > UD_FLIGHT_RING_STORAGE_BYTES || ring->head >= UD_FLIGHT_RING_STORAGE_BYTES) {
        pthread_mutex_unlock(&ring->mu);
        return UD_ERR_PROTOCOL;
    }
    uint8_t *snap = (uint8_t *)malloc(snap_used);
    if (snap == NULL) {
        pthread_mutex_unlock(&ring->mu);
        return UD_ERR_IO;
    }
    ring_read_wrap(ring, ring->head, snap, snap_used);
    pthread_mutex_unlock(&ring->mu);

    size_t replayed = 0u;
    size_t offset = 0u;
    ud_status_t st = UD_OK;

    for (size_t i = 0; i < snap_records; ++i) {
        if (offset > snap_used || (snap_used - offset) < UD_MUX_HDR_SIZE) {
            st = UD_ERR_PROTOCOL;
            break;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(snap + offset, &hdr) != UD_OK) {
            st = UD_ERR_PROTOCOL;
            break;
        }
        if (hdr.channel_id != UD_CH_LOGS && hdr.channel_id != UD_CH_TELEMETRY) {
            st = UD_ERR_PROTOCOL;
            break;
        }
        if (hdr.payload_len > UD_FLIGHT_RING_STORAGE_BYTES - UD_MUX_HDR_SIZE) {
            st = UD_ERR_PROTOCOL;
            break;
        }
        size_t rec_len = UD_MUX_HDR_SIZE + (size_t)hdr.payload_len;
        if (rec_len > snap_used || rec_len > UD_FLIGHT_RING_STORAGE_BYTES ||
            rec_len > (snap_used - offset)) {
            st = UD_ERR_PROTOCOL;
            break;
        }

        const uint8_t *payload_ptr = snap + offset + UD_MUX_HDR_SIZE;
        offset += rec_len;

        if (hdr.pts_us <= resume_from_pts_us) {
            continue;
        }

        ud_status_t cb_st = cb(&hdr, payload_ptr, hdr.payload_len, user_ctx);
        if (cb_st != UD_OK) {
            st = cb_st;
            break;
        }
        replayed++;
    }

    crypto_wipe(snap, snap_used);
    free(snap);
    if (out_replayed != NULL) {
        *out_replayed = replayed;
    }
    return st;
}

size_t ud_flight_ring_count(ud_flight_ring_t *ring)
{
    if (ring == NULL || !ring->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&ring->mu);
    size_t v = ring->record_count;
    pthread_mutex_unlock(&ring->mu);
    return v;
}

size_t ud_flight_ring_used_bytes(ud_flight_ring_t *ring)
{
    if (ring == NULL || !ring->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&ring->mu);
    size_t v = ring->used;
    pthread_mutex_unlock(&ring->mu);
    return v;
}

uint64_t ud_flight_ring_evicted(ud_flight_ring_t *ring)
{
    if (ring == NULL || !ring->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&ring->mu);
    uint64_t v = ring->evicted_count;
    pthread_mutex_unlock(&ring->mu);
    return v;
}
