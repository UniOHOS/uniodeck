#define _GNU_SOURCE
#include "dev_tap_ingest.h"
#include "monocypher.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

ud_status_t ud_tap_encode_hdr(const ud_tap_wire_hdr_t *hdr, uint8_t out[UD_TAP_WIRE_HDR_SIZE])
{
    if (hdr == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (hdr->magic != UD_TAP_WIRE_MAGIC || hdr->reserved != 0u ||
        hdr->payload_len > UD_MAX_FRAME_PAYLOAD) {
        return UD_ERR_PROTOCOL;
    }
    if (hdr->stream_kind < UD_TAP_STREAM_VIDEO_PRI ||
        hdr->stream_kind > UD_TAP_STREAM_AUDIO_PCM) {
        return UD_ERR_PROTOCOL;
    }
    ud_store32_le(out + 0u, hdr->magic);
    out[4] = hdr->stream_kind;
    out[5] = hdr->flags;
    ud_store16_le(out + 6u, hdr->reserved);
    ud_store32_le(out + 8u, hdr->payload_len);
    ud_store32_le(out + 12u, hdr->meta);
    ud_store64_le(out + 16u, hdr->pts_us);
    return UD_OK;
}

ud_status_t ud_tap_decode_hdr(const uint8_t in[UD_TAP_WIRE_HDR_SIZE], ud_tap_wire_hdr_t *out)
{
    if (in == NULL || out == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_tap_wire_hdr_t tmp;
    tmp.magic = ud_load32_le(in + 0u);
    tmp.stream_kind = in[4];
    tmp.flags = in[5];
    tmp.reserved = ud_load16_le(in + 6u);
    tmp.payload_len = ud_load32_le(in + 8u);
    tmp.meta = ud_load32_le(in + 12u);
    tmp.pts_us = ud_load64_le(in + 16u);

    if (tmp.magic != UD_TAP_WIRE_MAGIC || tmp.reserved != 0u ||
        tmp.payload_len > UD_MAX_FRAME_PAYLOAD) {
        return UD_ERR_PROTOCOL;
    }
    if (tmp.stream_kind < UD_TAP_STREAM_VIDEO_PRI ||
        tmp.stream_kind > UD_TAP_STREAM_AUDIO_PCM) {
        return UD_ERR_PROTOCOL;
    }
    *out = tmp;
    return UD_OK;
}

ud_status_t ud_dev_tap_init(ud_dev_tap_ingest_t *tap,
                            const char *sock_path,
                            bool allow_caller_uid,
                            uint32_t extra_allowed_uid)
{
    if (tap == NULL || sock_path == NULL || sock_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    memset(tap, 0, sizeof(*tap));
    tap->listen_fd = -1;
    tap->client_fd = -1;
    tap->allow_caller_uid = allow_caller_uid;
    tap->extra_allowed_uid = extra_allowed_uid;
    if (ud_strlcpy(tap->sock_path, sock_path, sizeof(tap->sock_path)) >= sizeof(tap->sock_path)) {
        return UD_ERR_BOUNDS;
    }
    return ud_uds_listen_0600(tap->sock_path, 4, &tap->listen_fd);
}

void ud_dev_tap_close(ud_dev_tap_ingest_t *tap)
{
    if (tap == NULL) {
        return;
    }
    if (tap->client_fd >= 0) {
        close(tap->client_fd);
        tap->client_fd = -1;
    }
    if (tap->listen_fd >= 0) {
        close(tap->listen_fd);
        tap->listen_fd = -1;
    }
    if (tap->sock_path[0] != '\0') {
        ud_uds_unlink_sock(tap->sock_path);
        tap->sock_path[0] = '\0';
    }
}

ud_status_t ud_dev_tap_accept_once(ud_dev_tap_ingest_t *tap)
{
    if (tap == NULL || tap->listen_fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    if (tap->client_fd >= 0) {
        return UD_OK;
    }
    int cfd = -1;
    ud_status_t st = ud_uds_accept_verified(tap->listen_fd,
                                            tap->allow_caller_uid,
                                            tap->extra_allowed_uid,
                                            &cfd,
                                            NULL);
    if (st != UD_OK) {
        return st;
    }
    tap->client_fd = cfd;
    return UD_OK;
}

ud_status_t ud_dev_tap_ingest_packet_ex(ud_dev_tap_ingest_t *tap,
                                        const ud_tap_wire_hdr_t *hdr,
                                        const uint8_t *payload,
                                        ud_privacy_blanker_t *blanker,
                                        bool allow_human_lockscreen_preview,
                                        ud_prio_queue_t *queue)
{
    if (tap == NULL || hdr == NULL || queue == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    if (hdr->stream_kind == UD_TAP_STREAM_VIDEO_PRI ||
        hdr->stream_kind == UD_TAP_STREAM_VIDEO_SEC) {
        uint8_t ch = (hdr->stream_kind == UD_TAP_STREAM_VIDEO_PRI)
                         ? UD_CH_VIDEO_PRIMARY
                         : UD_CH_VIDEO_SECONDARY;
        bool per_frame_secure = ((hdr->flags & UD_TAP_FLAG_SECURE) != 0u);
        ud_mux_hdr_t blank_hdr;
        if (!ud_privacy_gate_video_ex(blanker, ch, hdr->pts_us, per_frame_secure,
                                      allow_human_lockscreen_preview, &blank_hdr)) {
            tap->frames_blanked++;
            return ud_prio_queue_push(queue, &blank_hdr, NULL);
        }

        ud_mux_hdr_t mhdr;
        mhdr.magic = UD_MUX_MAGIC;
        mhdr.version = UD_MUX_VERSION;
        mhdr.channel_id = ch;
        mhdr.flags = ((hdr->flags & UD_TAP_FLAG_KEYFRAME) != 0u) ? UD_FLAG_KEYFRAME : 0u;
        mhdr.payload_len = hdr->payload_len;
        mhdr.pts_us = hdr->pts_us;

        ud_status_t st = ud_prio_queue_push(queue, &mhdr, payload);
        if (st == UD_OK) {
            tap->frames_ingested++;
        } else {
            tap->frames_dropped++;
        }
        return st;
    }

    if (hdr->stream_kind == UD_TAP_STREAM_AUDIO_PCM) {
        ud_mux_hdr_t mhdr;
        mhdr.magic = UD_MUX_MAGIC;
        mhdr.version = UD_MUX_VERSION;
        mhdr.channel_id = UD_CH_AUDIO;
        mhdr.flags = 0u;
        mhdr.payload_len = hdr->payload_len;
        mhdr.pts_us = hdr->pts_us;

        ud_status_t st = ud_prio_queue_push(queue, &mhdr, payload);
        if (st == UD_OK) {
            tap->frames_ingested++;
        } else {
            tap->frames_dropped++;
        }
        return st;
    }

    return UD_ERR_PROTOCOL;
}

ud_status_t ud_dev_tap_ingest_packet(ud_dev_tap_ingest_t *tap,
                                     const ud_tap_wire_hdr_t *hdr,
                                     const uint8_t *payload,
                                     ud_privacy_blanker_t *blanker,
                                     ud_prio_queue_t *queue)
{
    return ud_dev_tap_ingest_packet_ex(tap, hdr, payload, blanker, false, queue);
}

static ud_status_t tap_recv_exact(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    bool has_deadline = (timeout_ms >= 0);
    uint64_t deadline_us = has_deadline
                               ? (ud_monotonic_us() + (uint64_t)timeout_ms * 1000ULL)
                               : 0u;
    size_t got = 0u;
    bool first_attempt = true;
    while (got < len) {
        int wait_ms = -1;
        if (has_deadline) {
            uint64_t now = ud_monotonic_us();
            if (now >= deadline_us) {
                if (!first_attempt || timeout_ms > 0) {
                    return UD_ERR_TIMEOUT;
                }
                wait_ms = 0;
            } else {
                wait_ms = ud_poll_remaining_ms(deadline_us, now);
            }
        }
        first_attempt = false;

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc == 0) {
            return UD_ERR_TIMEOUT;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return UD_ERR_IO;
        }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        got += (size_t)n;
    }
    return UD_OK;
}

ud_status_t ud_dev_tap_ingest_one_ex(ud_dev_tap_ingest_t *tap,
                                     ud_privacy_blanker_t *blanker,
                                     bool allow_human_lockscreen_preview,
                                     ud_prio_queue_t *queue,
                                     int *out_video_disp)
{
    if (out_video_disp != NULL) {
        *out_video_disp = -1;
    }
    if (tap == NULL || tap->client_fd < 0 || queue == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    uint8_t raw_hdr[UD_TAP_WIRE_HDR_SIZE];
    ud_status_t st = tap_recv_exact(tap->client_fd, raw_hdr, sizeof(raw_hdr), 200);
    if (st != UD_OK) {
        return st;
    }
    ud_tap_wire_hdr_t hdr;
    st = ud_tap_decode_hdr(raw_hdr, &hdr);
    if (st != UD_OK) {
        return st;
    }

    uint8_t *payload = NULL;
    if (hdr.payload_len > 0u) {
        payload = (uint8_t *)malloc(hdr.payload_len);
        if (payload == NULL) {
            return UD_ERR_IO;
        }
        st = tap_recv_exact(tap->client_fd, payload, hdr.payload_len, 500);
        if (st != UD_OK) {
            crypto_wipe(payload, hdr.payload_len);
            free(payload);
            return st;
        }
    }

    uint64_t before_ing = tap->frames_ingested;
    st = ud_dev_tap_ingest_packet_ex(tap, &hdr, payload, blanker,
                                     allow_human_lockscreen_preview, queue);
    if (st == UD_OK && tap->frames_ingested > before_ing && out_video_disp != NULL) {
        if (hdr.stream_kind == UD_TAP_STREAM_VIDEO_PRI) {
            *out_video_disp = 0;
        } else if (hdr.stream_kind == UD_TAP_STREAM_VIDEO_SEC) {
            *out_video_disp = 1;
        }
    }
    if (payload != NULL) {
        crypto_wipe(payload, hdr.payload_len);
        free(payload);
    }
    return st;
}

ud_status_t ud_dev_tap_ingest_one(ud_dev_tap_ingest_t *tap,
                                  ud_privacy_blanker_t *blanker,
                                  ud_prio_queue_t *queue)
{
    return ud_dev_tap_ingest_one_ex(tap, blanker, false, queue, NULL);
}
