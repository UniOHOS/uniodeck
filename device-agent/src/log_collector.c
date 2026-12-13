#include "dev_tap_ingest.h"
#include "monocypher.h"

#include <stdlib.h>
#include <string.h>

static size_t truncate_utf8_boundary(const char *s, size_t len, size_t max_len)
{
    if (len <= max_len) {
        return len;
    }
    size_t end = max_len;
    /* Back up past any UTF-8 continuation bytes (10xxxxxx) */
    while (end > 0u && (((uint8_t)s[end - 1u]) & 0xC0u) == 0x80u) {
        end--;
    }
    if (end == 0u) {
        return 0u;
    }
    uint8_t lead = (uint8_t)s[end - 1u];
    size_t seq_len = 1u;
    if ((lead & 0x80u) == 0x00u) {
        seq_len = 1u;
    } else if ((lead & 0xE0u) == 0xC0u) {
        seq_len = 2u;
    } else if ((lead & 0xF0u) == 0xE0u) {
        seq_len = 3u;
    } else if ((lead & 0xF8u) == 0xF0u) {
        seq_len = 4u;
    } else {
        /* Invalid lead byte (0xF8..0xFF): drop it */
        return end - 1u;
    }
    size_t start = end - 1u;
    if (start + seq_len <= max_len) {
        return start + seq_len;
    }
    return start;
}

void ud_log_collector_init(ud_log_collector_t *lc)
{
    if (lc == NULL) {
        return;
    }
    memset(lc, 0, sizeof(*lc));
}

ud_status_t ud_log_collector_emit(ud_log_collector_t *lc,
                                  uint8_t source_id,
                                  uint8_t level,
                                  uint64_t pts_us,
                                  uint64_t wall_ms,
                                  const char *utf8_line,
                                  size_t line_len,
                                  ud_privacy_blanker_t *blanker,
                                  ud_flight_ring_t *ring,
                                  ud_prio_queue_t *queue)
{
    if (lc == NULL || utf8_line == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    /* Strip trailing NUL bytes, truncate cleanly on UTF-8 char boundary, re-strip trailing NULs */
    while (line_len > 0u && utf8_line[line_len - 1u] == '\0') {
        line_len--;
    }
    line_len = truncate_utf8_boundary(utf8_line, line_len, UD_MAX_LOG_TEXT);
    while (line_len > 0u && utf8_line[line_len - 1u] == '\0') {
        line_len--;
    }

    if (blanker != NULL && !ud_privacy_gate_log_line(blanker, source_id, utf8_line, line_len)) {
        lc->suppressed_privacy_count++;
        return UD_ERR_BLOCKED_PRIVACY;
    }

    ud_log_subhdr_t sub;
    sub.source_id = source_id;
    sub.level = level;
    sub.reserved = 0u;
    sub.wall_ts_ms = wall_ms;

    uint8_t sub_wire[UD_LOG_SUBHDR_SIZE];
    ud_status_t st = ud_log_encode_subhdr(&sub, sub_wire);
    if (st != UD_OK) {
        return st;
    }

    size_t total_len = UD_LOG_SUBHDR_SIZE + line_len;
    uint8_t small_buf[1024];
    uint8_t *heap_buf = NULL;
    uint8_t *payload = small_buf;
    if (total_len > sizeof(small_buf)) {
        heap_buf = (uint8_t *)malloc(total_len);
        if (heap_buf == NULL) {
            return UD_ERR_IO;
        }
        payload = heap_buf;
    }

    memcpy(payload, sub_wire, UD_LOG_SUBHDR_SIZE);
    if (line_len > 0u) {
        memcpy(payload + UD_LOG_SUBHDR_SIZE, utf8_line, line_len);
    }

    ud_mux_hdr_t hdr;
    hdr.magic = UD_MUX_MAGIC;
    hdr.version = UD_MUX_VERSION;
    hdr.channel_id = UD_CH_LOGS;
    hdr.flags = 0u;
    hdr.payload_len = (uint32_t)total_len;
    hdr.pts_us = pts_us;

    if (ring != NULL) {
        (void)ud_flight_ring_push(ring, &hdr, payload);
    }
    if (queue != NULL) {
        st = ud_prio_queue_push(queue, &hdr, payload);
    } else {
        st = UD_OK;
    }

    crypto_wipe(payload, total_len);
    free(heap_buf);
    if (st == UD_OK) {
        lc->emitted_count++;
    }
    return st;
}
