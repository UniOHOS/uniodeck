#define _GNU_SOURCE
#include "proto_mux.h"
#include "monocypher.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t k_prio_order[UD_CH_COUNT] = {
    UD_CH_CONTROL,
    UD_CH_INPUT,
    UD_CH_TELEMETRY,
    UD_CH_AUDIO,
    UD_CH_VIDEO_PRIMARY,
    UD_CH_VIDEO_SECONDARY,
    UD_CH_LOGS
};

uint8_t ud_channel_priority(uint8_t channel_id)
{
    switch (channel_id) {
    case UD_CH_CONTROL:         return 0u;
    case UD_CH_INPUT:           return 1u;
    case UD_CH_TELEMETRY:       return 2u;
    case UD_CH_AUDIO:           return 3u;
    case UD_CH_VIDEO_PRIMARY:   return 4u;
    case UD_CH_VIDEO_SECONDARY: return 5u;
    case UD_CH_LOGS:            return 6u;
    default:                    return 255u;
    }
}

uint8_t ud_priority_to_channel(uint8_t prio_rank)
{
    if (prio_rank >= UD_CH_COUNT) {
        return 255u;
    }
    return k_prio_order[prio_rank];
}

ud_status_t ud_mux_validate_hdr(const ud_mux_hdr_t *hdr)
{
    if (hdr == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (hdr->magic != UD_MUX_MAGIC) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->version != UD_MUX_VERSION) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->channel_id >= UD_CH_COUNT) {
        return UD_ERR_PROTOCOL;
    }
    if ((hdr->flags & (uint8_t)(~UD_FLAG_VALID_MASK)) != 0u) {
        return UD_ERR_PROTOCOL;
    }
    if ((hdr->flags & UD_FLAG_PRIVACY_BLANK) != 0u && hdr->payload_len != 0u) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->payload_len > UD_MAX_FRAME_PAYLOAD) {
        return UD_ERR_BOUNDS;
    }
    if (hdr->channel_id == UD_CH_CONTROL && hdr->payload_len > UD_MAX_CONTROL_PAYLOAD) {
        return UD_ERR_BOUNDS;
    }
    if ((hdr->flags & UD_FLAG_EOS) != 0u && hdr->payload_len == 0u) {
        return UD_OK;
    }
    if (hdr->channel_id == UD_CH_INPUT && hdr->payload_len != UD_INPUT_RECORD_SIZE) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->channel_id == UD_CH_TELEMETRY && hdr->payload_len != UD_TELEMETRY_SIZE) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->channel_id == UD_CH_LOGS) {
        if (hdr->payload_len < UD_LOG_SUBHDR_SIZE ||
            hdr->payload_len > (UD_LOG_SUBHDR_SIZE + UD_MAX_LOG_TEXT)) {
            return UD_ERR_PROTOCOL;
        }
    }
    return UD_OK;
}

ud_status_t ud_mux_encode_hdr(const ud_mux_hdr_t *hdr, uint8_t out[UD_MUX_HDR_SIZE])
{
    if (hdr == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_status_t st = ud_mux_validate_hdr(hdr);
    if (st != UD_OK) {
        return st;
    }
    out[0] = hdr->magic;
    out[1] = hdr->version;
    out[2] = hdr->channel_id;
    out[3] = hdr->flags;
    ud_store32_le(out + 4, hdr->payload_len);
    ud_store64_le(out + 8, hdr->pts_us);
    return UD_OK;
}

ud_status_t ud_mux_decode_hdr(const uint8_t in[UD_MUX_HDR_SIZE], ud_mux_hdr_t *out)
{
    if (in == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_mux_hdr_t tmp;
    tmp.magic = in[0];
    tmp.version = in[1];
    tmp.channel_id = in[2];
    tmp.flags = in[3];
    tmp.payload_len = ud_load32_le(in + 4);
    tmp.pts_us = ud_load64_le(in + 8);

    ud_status_t st = ud_mux_validate_hdr(&tmp);
    if (st != UD_OK) {
        return st;
    }
    *out = tmp;
    return UD_OK;
}

ud_status_t ud_input_encode(const ud_input_event_t *ev, uint8_t out[UD_INPUT_RECORD_SIZE])
{
    if (ev == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (ev->event_kind < UD_INPUT_TOUCH_DOWN || ev->event_kind > UD_INPUT_ABORT_ALL_TOUCH) {
        return UD_ERR_PROTOCOL;
    }
    if (ev->display_id > 1u || ev->pointer_or_slot > 9u) {
        return UD_ERR_PROTOCOL;
    }
    if ((ev->modifiers & ~0x0Fu) != 0u) {
        return UD_ERR_PROTOCOL;
    }
    out[0] = ev->event_kind;
    out[1] = ev->display_id;
    ud_store16_le(out + 2, ev->pointer_or_slot);
    ud_store32_le(out + 4, (uint32_t)ev->x_or_keycode);
    ud_store32_le(out + 8, (uint32_t)ev->y_or_scancode);
    ud_store32_le(out + 12, (uint32_t)ev->pressure_or_delta_x);
    ud_store32_le(out + 16, (uint32_t)ev->delta_y);
    ud_store32_le(out + 20, ev->modifiers);
    return UD_OK;
}

ud_status_t ud_input_decode(const uint8_t in[UD_INPUT_RECORD_SIZE], ud_input_event_t *out)
{
    if (in == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_input_event_t tmp;
    tmp.event_kind = in[0];
    tmp.display_id = in[1];
    tmp.pointer_or_slot = ud_load16_le(in + 2);
    tmp.x_or_keycode = (int32_t)ud_load32_le(in + 4);
    tmp.y_or_scancode = (int32_t)ud_load32_le(in + 8);
    tmp.pressure_or_delta_x = (int32_t)ud_load32_le(in + 12);
    tmp.delta_y = (int32_t)ud_load32_le(in + 16);
    tmp.modifiers = ud_load32_le(in + 20);

    if (tmp.event_kind < UD_INPUT_TOUCH_DOWN || tmp.event_kind > UD_INPUT_ABORT_ALL_TOUCH) {
        return UD_ERR_PROTOCOL;
    }
    if (tmp.display_id > 1u || tmp.pointer_or_slot > 9u) {
        return UD_ERR_PROTOCOL;
    }
    if ((tmp.modifiers & ~0x0Fu) != 0u) {
        return UD_ERR_PROTOCOL;
    }
    *out = tmp;
    return UD_OK;
}

ud_status_t ud_log_encode_subhdr(const ud_log_subhdr_t *sub, uint8_t out[UD_LOG_SUBHDR_SIZE])
{
    if (sub == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (sub->source_id < UD_LOG_SRC_HILOG || sub->source_id > UD_LOG_SRC_ADAPTER_DIAG) {
        return UD_ERR_PROTOCOL;
    }
    if (sub->level < UD_LOG_LEVEL_DEBUG || sub->level > UD_LOG_LEVEL_FATAL) {
        return UD_ERR_PROTOCOL;
    }
    if (sub->reserved != 0u) {
        return UD_ERR_PROTOCOL;
    }
    out[0] = sub->source_id;
    out[1] = sub->level;
    ud_store16_le(out + 2, 0u);
    ud_store64_le(out + 4, sub->wall_ts_ms);
    return UD_OK;
}

ud_status_t ud_log_decode_subhdr(const uint8_t in[UD_LOG_SUBHDR_SIZE], ud_log_subhdr_t *out)
{
    if (in == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_log_subhdr_t tmp;
    tmp.source_id = in[0];
    tmp.level = in[1];
    tmp.reserved = ud_load16_le(in + 2);
    tmp.wall_ts_ms = ud_load64_le(in + 4);

    if (tmp.source_id < UD_LOG_SRC_HILOG || tmp.source_id > UD_LOG_SRC_ADAPTER_DIAG) {
        return UD_ERR_PROTOCOL;
    }
    if (tmp.level < UD_LOG_LEVEL_DEBUG || tmp.level > UD_LOG_LEVEL_FATAL) {
        return UD_ERR_PROTOCOL;
    }
    if (tmp.reserved != 0u) {
        return UD_ERR_PROTOCOL;
    }
    *out = tmp;
    return UD_OK;
}

ud_status_t ud_telemetry_encode(const ud_telemetry_t *tel, uint8_t out[UD_TELEMETRY_SIZE])
{
    if (tel == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (tel->soc_pct > 100u || tel->brightness_primary > 4095u ||
        tel->reserved0 != 0u || (tel->dpms_flags & (uint8_t)(~0x03u)) != 0u) {
        return UD_ERR_PROTOCOL;
    }
    ud_store32_le(out + 0, tel->battery_mv);
    ud_store32_le(out + 4, (uint32_t)tel->current_ua);
    ud_store16_le(out + 8, (uint16_t)tel->temp_decidegc);
    out[10] = tel->soc_pct;
    out[11] = tel->dpms_flags;
    ud_store16_le(out + 12, tel->brightness_primary);
    ud_store16_le(out + 14, tel->fps_x10_primary);
    ud_store16_le(out + 16, tel->fps_x10_secondary);
    ud_store16_le(out + 18, 0u);
    ud_store32_le(out + 20, tel->pd_mv);
    ud_store32_le(out + 24, tel->pd_ma);
    ud_store32_le(out + 28, tel->dropped_frames_total);
    return UD_OK;
}

ud_status_t ud_telemetry_decode(const uint8_t in[UD_TELEMETRY_SIZE], ud_telemetry_t *out)
{
    if (in == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_telemetry_t tmp;
    tmp.battery_mv = ud_load32_le(in + 0);
    tmp.current_ua = (int32_t)ud_load32_le(in + 4);
    tmp.temp_decidegc = (int16_t)ud_load16_le(in + 8);
    tmp.soc_pct = in[10];
    tmp.dpms_flags = in[11];
    tmp.brightness_primary = ud_load16_le(in + 12);
    tmp.fps_x10_primary = ud_load16_le(in + 14);
    tmp.fps_x10_secondary = ud_load16_le(in + 16);
    tmp.reserved0 = ud_load16_le(in + 18);
    tmp.pd_mv = ud_load32_le(in + 20);
    tmp.pd_ma = ud_load32_le(in + 24);
    tmp.dropped_frames_total = ud_load32_le(in + 28);

    if (tmp.soc_pct > 100u || tmp.brightness_primary > 4095u ||
        tmp.reserved0 != 0u || (tmp.dpms_flags & (uint8_t)(~0x03u)) != 0u) {
        return UD_ERR_PROTOCOL;
    }
    *out = tmp;
    return UD_OK;
}

/* ============================================================================
 * Strict-Priority Bounded Multiplexer Queue
 * ============================================================================ */

static ud_status_t slot_store_payload(ud_mux_frame_slot_t *slot,
                                      const ud_mux_hdr_t *hdr,
                                      const uint8_t *payload)
{
    if (hdr->payload_len > 0u) {
        if (payload == NULL) {
            return UD_ERR_INVALID_ARG;
        }
        if (slot->payload_cap < hdr->payload_len) {
            uint8_t *nbuf = (uint8_t *)realloc(slot->payload, hdr->payload_len);
            if (nbuf == NULL) {
                return UD_ERR_IO;
            }
            slot->payload = nbuf;
            slot->payload_cap = hdr->payload_len;
        }
        memcpy(slot->payload, payload, hdr->payload_len);
    }
    slot->hdr = *hdr;
    slot->queued_us = ud_monotonic_us();
    return UD_OK;
}

ud_status_t ud_prio_queue_init(ud_prio_queue_t *q)
{
    if (q == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(q, 0, sizeof(*q));
    if (pthread_mutex_init(&q->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    q->initialized = true;
    return UD_OK;
}

void ud_prio_queue_destroy(ud_prio_queue_t *q)
{
    if (q == NULL || !q->initialized) {
        return;
    }
    pthread_mutex_lock(&q->mu);
    for (size_t c = 0; c < UD_CH_COUNT; ++c) {
        for (size_t s = 0; s < UD_PRIO_Q_SLOTS_PER_CH; ++s) {
            if (q->ch[c].slots[s].payload != NULL) {
                crypto_wipe(q->ch[c].slots[s].payload, q->ch[c].slots[s].payload_cap);
                free(q->ch[c].slots[s].payload);
                q->ch[c].slots[s].payload = NULL;
            }
            q->ch[c].slots[s].payload_cap = 0u;
        }
        q->ch[c].head = 0u;
        q->ch[c].count = 0u;
    }
    pthread_mutex_unlock(&q->mu);
    pthread_mutex_destroy(&q->mu);
    q->initialized = false;
}

void ud_prio_queue_set_backpressure(ud_prio_queue_t *q, bool active)
{
    if (q == NULL || !q->initialized) {
        return;
    }
    pthread_mutex_lock(&q->mu);
    q->backpressure = active;
    pthread_mutex_unlock(&q->mu);
}

void ud_prio_queue_clear_channel(ud_prio_queue_t *q, uint8_t channel_id)
{
    if (q == NULL || !q->initialized || channel_id >= UD_CH_COUNT) {
        return;
    }
    pthread_mutex_lock(&q->mu);
    ud_ch_queue_t *cq = &q->ch[channel_id];
    for (size_t i = 0u; i < cq->count; ++i) {
        size_t idx = (cq->head + i) % UD_PRIO_Q_SLOTS_PER_CH;
        if (cq->slots[idx].payload != NULL && cq->slots[idx].hdr.payload_len > 0u) {
            crypto_wipe(cq->slots[idx].payload, cq->slots[idx].hdr.payload_len);
        }
        memset(&cq->slots[idx].hdr, 0, sizeof(cq->slots[idx].hdr));
    }
    cq->head = 0u;
    cq->count = 0u;
    pthread_mutex_unlock(&q->mu);
}

static bool evict_oldest_non_error_log(ud_ch_queue_t *cq)
{
    for (size_t i = 0; i < cq->count; ++i) {
        size_t idx = (cq->head + i) % UD_PRIO_Q_SLOTS_PER_CH;
        ud_mux_frame_slot_t *s = &cq->slots[idx];
        uint8_t lvl = UD_LOG_LEVEL_INFO;
        if (s->hdr.payload_len >= UD_LOG_SUBHDR_SIZE && s->payload != NULL) {
            lvl = s->payload[1];
        }
        if (lvl < UD_LOG_LEVEL_ERROR) {
            /* Compact by swapping buffers forward to preserve FIFO order */
            uint8_t *reusable_buf = s->payload;
            uint32_t reusable_cap = s->payload_cap;
            for (size_t j = i; j + 1u < cq->count; ++j) {
                size_t cur = (cq->head + j) % UD_PRIO_Q_SLOTS_PER_CH;
                size_t nxt = (cq->head + j + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
                cq->slots[cur] = cq->slots[nxt];
            }
            size_t tail = (cq->head + cq->count - 1u) % UD_PRIO_Q_SLOTS_PER_CH;
            cq->slots[tail].payload = reusable_buf;
            cq->slots[tail].payload_cap = reusable_cap;
            memset(&cq->slots[tail].hdr, 0, sizeof(cq->slots[tail].hdr));
            cq->count--;
            return true;
        }
    }
    return false;
}

ud_status_t ud_prio_queue_push(ud_prio_queue_t *q,
                               const ud_mux_hdr_t *hdr,
                               const uint8_t *payload)
{
    if (q == NULL || !q->initialized || hdr == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_status_t st = ud_mux_validate_hdr(hdr);
    if (st != UD_OK) {
        return st;
    }
    if (hdr->payload_len > 0u && payload == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    pthread_mutex_lock(&q->mu);
    ud_ch_queue_t *cq = &q->ch[hdr->channel_id];

    /* Video GOP P-frame drop policy under backpressure or full queue */
    if (hdr->channel_id == UD_CH_VIDEO_PRIMARY || hdr->channel_id == UD_CH_VIDEO_SECONDARY) {
        size_t disp = (hdr->channel_id == UD_CH_VIDEO_PRIMARY) ? 0u : 1u;
        bool is_critical = ((hdr->flags & (UD_FLAG_KEYFRAME | UD_FLAG_PRIVACY_BLANK)) != 0u);

        if (!is_critical && (q->drop_until_idr[disp] || q->backpressure ||
                             cq->count >= UD_PRIO_Q_SLOTS_PER_CH)) {
            q->drop_until_idr[disp] = true;
            cq->drops++;
            q->dropped_video_frames++;
            pthread_mutex_unlock(&q->mu);
            return UD_OK;
        }
        if (is_critical) {
            q->drop_until_idr[disp] = false;
            if (cq->count >= UD_PRIO_Q_SLOTS_PER_CH) {
                /* Drop oldest queued frame to let keyframe / privacy marker pass */
                cq->head = (cq->head + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
                cq->count--;
                cq->drops++;
                q->dropped_video_frames++;
            }
        }
    } else if (hdr->channel_id == UD_CH_AUDIO) {
        /* Drop-oldest audio policy prevents latency avalanche on transient stalls */
        if (cq->count >= UD_PRIO_Q_SLOTS_PER_CH) {
            cq->head = (cq->head + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
            cq->count--;
            cq->drops++;
            q->dropped_audio_frames++;
        }
    } else if (hdr->channel_id == UD_CH_LOGS) {
        uint8_t in_lvl = (hdr->payload_len >= UD_LOG_SUBHDR_SIZE) ? payload[1] : UD_LOG_LEVEL_INFO;
        if (cq->count >= UD_PRIO_Q_SLOTS_PER_CH) {
            if (evict_oldest_non_error_log(cq)) {
                cq->drops++;
                q->dropped_log_entries++;
            } else if (in_lvl < UD_LOG_LEVEL_ERROR) {
                cq->drops++;
                q->dropped_log_entries++;
                pthread_mutex_unlock(&q->mu);
                return UD_OK;
            } else {
                /* All slots hold ERROR/FATAL and incoming is ERROR/FATAL: evict oldest */
                cq->head = (cq->head + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
                cq->count--;
                cq->drops++;
                q->dropped_log_entries++;
            }
        }
    } else if (cq->count >= UD_PRIO_Q_SLOTS_PER_CH) {
        cq->drops++;
        pthread_mutex_unlock(&q->mu);
        return UD_ERR_FULL;
    }

    size_t tail = (cq->head + cq->count) % UD_PRIO_Q_SLOTS_PER_CH;
    st = slot_store_payload(&cq->slots[tail], hdr, payload);
    if (st == UD_OK) {
        cq->count++;
        if (cq->count > cq->peak_count) cq->peak_count = cq->count;
    }
    pthread_mutex_unlock(&q->mu);
    return st;
}

ud_status_t ud_prio_queue_pop(ud_prio_queue_t *q,
                              ud_mux_hdr_t *out_hdr,
                              uint8_t *out_payload,
                              size_t out_cap)
{
    if (q == NULL || !q->initialized || out_hdr == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&q->mu);
    for (size_t rank = 0; rank < UD_CH_COUNT; ++rank) {
        uint8_t ch = k_prio_order[rank];
        ud_ch_queue_t *cq = &q->ch[ch];
        if (cq->count == 0u) {
            continue;
        }
        ud_mux_frame_slot_t *slot = &cq->slots[cq->head];
        if (slot->hdr.payload_len > out_cap) {
            pthread_mutex_unlock(&q->mu);
            return UD_ERR_BOUNDS;
        }
        uint64_t waited = ud_monotonic_us() - slot->queued_us;
        if (waited > cq->peak_wait_us) cq->peak_wait_us = waited;
        *out_hdr = slot->hdr;
        if (slot->hdr.payload_len > 0u) {
            if (out_payload == NULL) {
                pthread_mutex_unlock(&q->mu);
                return UD_ERR_INVALID_ARG;
            }
            memcpy(out_payload, slot->payload, slot->hdr.payload_len);
        }
        cq->head = (cq->head + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
        cq->count--;
        pthread_mutex_unlock(&q->mu);
        return UD_OK;
    }
    pthread_mutex_unlock(&q->mu);
    return UD_ERR_EMPTY;
}

ud_status_t ud_prio_queue_pop_dynamic(ud_prio_queue_t *q,
                                      ud_mux_hdr_t *out_hdr,
                                      uint8_t **io_buf,
                                      size_t *io_cap,
                                      size_t header_prefix)
{
    if (q == NULL || !q->initialized || out_hdr == NULL ||
        io_buf == NULL || io_cap == NULL || header_prefix > 64u) {
        return UD_ERR_INVALID_ARG;
    }
retry:
    pthread_mutex_lock(&q->mu);
    for (size_t rank = 0; rank < UD_CH_COUNT; ++rank) {
        uint8_t ch = k_prio_order[rank];
        ud_ch_queue_t *cq = &q->ch[ch];
        if (cq->count == 0u) {
            continue;
        }
        ud_mux_frame_slot_t *slot = &cq->slots[cq->head];
        if (slot->hdr.payload_len > UD_MAX_FRAME_PAYLOAD) {
            pthread_mutex_unlock(&q->mu);
            return UD_ERR_BOUNDS;
        }
        size_t need = header_prefix + (size_t)slot->hdr.payload_len;
        if (need > 0u && (*io_buf == NULL || *io_cap < need)) {
            pthread_mutex_unlock(&q->mu);
            uint8_t *nbuf = (uint8_t *)realloc(*io_buf, need);
            if (nbuf == NULL) {
                return UD_ERR_IO;
            }
            *io_buf = nbuf;
            *io_cap = need;
            goto retry;
        }
        uint64_t waited = ud_monotonic_us() - slot->queued_us;
        if (waited > cq->peak_wait_us) cq->peak_wait_us = waited;
        *out_hdr = slot->hdr;
        if (slot->hdr.payload_len > 0u) {
            memcpy(*io_buf + header_prefix, slot->payload, slot->hdr.payload_len);
        }
        cq->head = (cq->head + 1u) % UD_PRIO_Q_SLOTS_PER_CH;
        cq->count--;
        pthread_mutex_unlock(&q->mu);
        return UD_OK;
    }
    pthread_mutex_unlock(&q->mu);
    return UD_ERR_EMPTY;
}

size_t ud_prio_queue_total_count(ud_prio_queue_t *q)
{
    if (q == NULL || !q->initialized) {
        return 0u;
    }
    size_t total = 0u;
    pthread_mutex_lock(&q->mu);
    for (size_t c = 0; c < UD_CH_COUNT; ++c) {
        total += q->ch[c].count;
    }
    pthread_mutex_unlock(&q->mu);
    return total;
}

size_t ud_prio_queue_channel_count(ud_prio_queue_t *q, uint8_t channel_id)
{
    if (q == NULL || !q->initialized || channel_id >= UD_CH_COUNT) {
        return 0u;
    }
    pthread_mutex_lock(&q->mu);
    size_t count = q->ch[channel_id].count;
    pthread_mutex_unlock(&q->mu);
    return count;
}

uint64_t ud_prio_queue_dropped_video(ud_prio_queue_t *q)
{
    if (q == NULL || !q->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&q->mu);
    uint64_t v = q->dropped_video_frames;
    pthread_mutex_unlock(&q->mu);
    return v;
}

uint64_t ud_prio_queue_dropped_audio(ud_prio_queue_t *q)
{
    if (q == NULL || !q->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&q->mu);
    uint64_t v = q->dropped_audio_frames;
    pthread_mutex_unlock(&q->mu);
    return v;
}

uint64_t ud_prio_queue_dropped_logs(ud_prio_queue_t *q)
{
    if (q == NULL || !q->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&q->mu);
    uint64_t v = q->dropped_log_entries;
    pthread_mutex_unlock(&q->mu);
    return v;
}
