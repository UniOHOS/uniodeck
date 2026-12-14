#define _GNU_SOURCE
#include "dev_tap_ingest.h"
#include "monocypher.h"

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define UD_TAP_READER_SHRINK_CAP (64u * 1024u)
#define UD_AUDIO_TAP_SCAN_LIMIT  64u

static bool tap_audio_payload_len_valid(uint32_t payload_len)
{
    return payload_len > 0u &&
           payload_len <= UD_MAX_FRAME_PAYLOAD &&
           (payload_len % 4u) == 0u;
}

void ud_tap_stream_reader_reset(ud_tap_stream_reader_t *r)
{
    if (r == NULL) {
        return;
    }
    if (r->payload_buf != NULL) {
        crypto_wipe(r->payload_buf, r->payload_cap);
        free(r->payload_buf);
        r->payload_buf = NULL;
    }
    crypto_wipe(r->hdr_buf, sizeof(r->hdr_buf));
    memset(r, 0, sizeof(*r));
}

static void tap_reader_finish_packet(ud_tap_stream_reader_t *r)
{
    if (r == NULL) {
        return;
    }
    if (r->payload_buf != NULL && r->hdr.payload_len > 0u) {
        size_t wipe_len = (r->hdr.payload_len <= r->payload_cap)
                              ? (size_t)r->hdr.payload_len
                              : r->payload_cap;
        crypto_wipe(r->payload_buf, wipe_len);
    }
    if (r->payload_buf != NULL && r->payload_cap > UD_TAP_READER_SHRINK_CAP) {
        free(r->payload_buf);
        r->payload_buf = NULL;
        r->payload_cap = 0u;
    }
    r->hdr_got = 0u;
    r->payload_got = 0u;
    r->have_hdr = false;
    memset(&r->hdr, 0, sizeof(r->hdr));
}

static ud_status_t tap_reader_read_packet_nb(int fd, ud_tap_stream_reader_t *r)
{
    if (fd < 0 || r == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    if (!r->have_hdr) {
        while (r->hdr_got < UD_TAP_WIRE_HDR_SIZE) {
            ssize_t n = recv(fd,
                             r->hdr_buf + r->hdr_got,
                             UD_TAP_WIRE_HDR_SIZE - r->hdr_got,
                             MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return UD_ERR_EMPTY;
                }
                return UD_ERR_IO;
            }
            if (n == 0) {
                return UD_ERR_IO;
            }
            r->hdr_got += (size_t)n;
        }

        ud_status_t dst = ud_tap_decode_hdr(r->hdr_buf, &r->hdr);
        if (dst != UD_OK) {
            return dst;
        }
        if (r->hdr.stream_kind == UD_TAP_STREAM_AUDIO_PCM &&
            !tap_audio_payload_len_valid(r->hdr.payload_len)) {
            return UD_ERR_PROTOCOL;
        }
        if (r->hdr.payload_len > 0u && r->payload_cap < (size_t)r->hdr.payload_len) {
            uint8_t *nbuf = (uint8_t *)malloc((size_t)r->hdr.payload_len);
            if (nbuf == NULL) {
                return UD_ERR_IO;
            }
            if (r->payload_buf != NULL) {
                crypto_wipe(r->payload_buf, r->payload_cap);
                free(r->payload_buf);
            }
            r->payload_buf = nbuf;
            r->payload_cap = (size_t)r->hdr.payload_len;
        }
        r->payload_got = 0u;
        r->have_hdr = true;
    }

    while (r->payload_got < (size_t)r->hdr.payload_len) {
        ssize_t n = recv(fd,
                         r->payload_buf + r->payload_got,
                         (size_t)r->hdr.payload_len - r->payload_got,
                         MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return UD_ERR_EMPTY;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        r->payload_got += (size_t)n;
    }

    return UD_OK;
}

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

void ud_dev_tap_disconnect_client(ud_dev_tap_ingest_t *tap)
{
    if (tap == NULL) {
        return;
    }
    if (tap->client_fd >= 0) {
        close(tap->client_fd);
        tap->client_fd = -1;
    }
    ud_tap_stream_reader_reset(&tap->reader);
}

void ud_dev_tap_close(ud_dev_tap_ingest_t *tap)
{
    if (tap == NULL) {
        return;
    }
    ud_dev_tap_disconnect_client(tap);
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
        if (!tap_audio_payload_len_valid(hdr->payload_len) || payload == NULL) {
            return UD_ERR_PROTOCOL;
        }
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

ud_status_t ud_dev_tap_drain_nonblock(ud_dev_tap_ingest_t *tap,
                                      ud_privacy_blanker_t *blanker,
                                      bool allow_human_lockscreen_preview,
                                      bool audio_enabled,
                                      ud_prio_queue_t *queue,
                                      size_t max_packets,
                                      bool *out_saw_video,
                                      bool *out_saw_audio,
                                      int *out_last_video_disp)
{
    if (out_saw_video != NULL) {
        *out_saw_video = false;
    }
    if (out_saw_audio != NULL) {
        *out_saw_audio = false;
    }
    if (out_last_video_disp != NULL) {
        *out_last_video_disp = -1;
    }
    if (tap == NULL || tap->client_fd < 0 || queue == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (max_packets == 0u) {
        max_packets = UD_TAP_MAX_BATCH_PACKETS;
    }

    size_t processed = 0u;
    while (processed < max_packets) {
        ud_status_t rst = tap_reader_read_packet_nb(tap->client_fd, &tap->reader);
        if (rst == UD_ERR_EMPTY) {
            return (processed > 0u) ? UD_OK : UD_ERR_EMPTY;
        }
        if (rst != UD_OK) {
            return rst;
        }

        const ud_tap_wire_hdr_t hdr = tap->reader.hdr;
        const uint8_t *payload = (hdr.payload_len > 0u) ? tap->reader.payload_buf : NULL;
        if (hdr.stream_kind == UD_TAP_STREAM_VIDEO_PRI ||
            hdr.stream_kind == UD_TAP_STREAM_VIDEO_SEC) {
            if (out_saw_video != NULL) {
                *out_saw_video = true;
            }
            uint64_t before_ing = tap->frames_ingested;
            ud_status_t ist = ud_dev_tap_ingest_packet_ex(tap, &hdr, payload, blanker,
                                                          allow_human_lockscreen_preview, queue);
            if (ist == UD_OK && tap->frames_ingested > before_ing && out_last_video_disp != NULL) {
                *out_last_video_disp = (hdr.stream_kind == UD_TAP_STREAM_VIDEO_PRI) ? 0 : 1;
            }
        } else if (hdr.stream_kind == UD_TAP_STREAM_AUDIO_PCM) {
            if (out_saw_audio != NULL) {
                *out_saw_audio = true;
            }
            if (!audio_enabled) {
                tap->frames_dropped_disabled++;
            } else {
                (void)ud_dev_tap_ingest_packet_ex(tap, &hdr, payload, blanker,
                                                  allow_human_lockscreen_preview, queue);
            }
        }

        tap_reader_finish_packet(&tap->reader);
        processed++;
    }
    return UD_OK;
}

static ud_status_t verify_audio_tap_peercred(int fd)
{
    if (fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t len = (socklen_t)sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
        len != (socklen_t)sizeof(cred)) {
        return UD_ERR_AUTH;
    }
    if (cred.uid == 0u || (uint32_t)cred.uid == (uint32_t)geteuid()) {
        return UD_OK;
    }
    return UD_ERR_AUTH;
}

static ud_status_t check_audio_tap_sock_inode(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? UD_ERR_NOT_FOUND : UD_ERR_IO;
    }
    if (!S_ISSOCK(st.st_mode)) {
        return UD_ERR_AUTH;
    }
    if (st.st_uid != 0u && st.st_uid != geteuid()) {
        return UD_ERR_AUTH;
    }
    return UD_OK;
}

static ud_status_t resolve_audio_tap_candidate(const ud_audio_tap_client_t *client,
                                               char *out_path,
                                               size_t out_cap)
{
    if (client == NULL || out_path == NULL || out_cap == 0u) {
        return UD_ERR_INVALID_ARG;
    }
    out_path[0] = '\0';

    if (client->sock_path[0] != '\0') {
        ud_status_t cst = check_audio_tap_sock_inode(client->sock_path);
        if (cst == UD_OK) {
            if (ud_strlcpy(out_path, client->sock_path, out_cap) >= out_cap) {
                return UD_ERR_BOUNDS;
            }
            return UD_OK;
        }
        if (!client->auto_discover || cst == UD_ERR_AUTH) {
            return cst;
        }
    }

    if (!client->auto_discover) {
        return UD_ERR_NOT_FOUND;
    }

    DIR *dir = opendir(UD_DEFAULT_AUDIO_TAP_DIR);
    if (dir == NULL) {
        return UD_ERR_NOT_FOUND;
    }

    const size_t base_len = strlen(UD_DEFAULT_AUDIO_TAP_DIR);
    const size_t name_len = strlen(UD_DEFAULT_AUDIO_TAP_NAME);
    size_t scanned = 0u;
    ud_status_t rc = UD_ERR_NOT_FOUND;

    struct dirent *de = NULL;
    while (scanned < UD_AUDIO_TAP_SCAN_LIMIT && (de = readdir(dir)) != NULL) {
        scanned++;
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
            continue;
        }
        size_t dlen = strlen(de->d_name);
        if (base_len + 1u + dlen + 1u >= out_cap) {
            continue;
        }
        char sub_dir[UD_MAX_PATH_SOCK];
        if (base_len + 1u + dlen + 1u >= sizeof(sub_dir)) {
            continue;
        }
        memcpy(sub_dir, UD_DEFAULT_AUDIO_TAP_DIR, base_len);
        sub_dir[base_len] = '/';
        memcpy(sub_dir + base_len + 1u, de->d_name, dlen);
        sub_dir[base_len + 1u + dlen] = '\0';

        struct stat dst;
        if (lstat(sub_dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
            continue;
        }

        size_t total_len = base_len + 1u + dlen + 1u + name_len;
        if (total_len >= out_cap) {
            continue;
        }
        memcpy(out_path, sub_dir, base_len + 1u + dlen);
        out_path[base_len + 1u + dlen] = '/';
        memcpy(out_path + base_len + 1u + dlen + 1u, UD_DEFAULT_AUDIO_TAP_NAME, name_len);
        out_path[total_len] = '\0';

        if (check_audio_tap_sock_inode(out_path) == UD_OK) {
            rc = UD_OK;
            break;
        }
        out_path[0] = '\0';
    }

    closedir(dir);
    return rc;
}

void ud_audio_tap_init(ud_audio_tap_client_t *client,
                       const char *sock_path,
                       bool auto_discover)
{
    if (client == NULL) {
        return;
    }
    memset(client, 0, sizeof(*client));
    client->fd = -1;
    client->connecting = false;
    client->auto_discover = auto_discover;
    client->reconnect_interval_us = UD_AUDIO_TAP_RETRY_US;
    if (sock_path != NULL && sock_path[0] != '\0') {
        ud_strlcpy(client->sock_path, sock_path, sizeof(client->sock_path));
    }
    client->enabled = (client->sock_path[0] != '\0' || client->auto_discover);
}

void ud_audio_tap_disconnect(ud_audio_tap_client_t *client)
{
    if (client == NULL) {
        return;
    }
    if (client->fd >= 0) {
        close(client->fd);
        client->fd = -1;
    }
    client->connecting = false;
    client->resolved_path[0] = '\0';
    ud_tap_stream_reader_reset(&client->reader);
}

void ud_audio_tap_close(ud_audio_tap_client_t *client)
{
    if (client == NULL) {
        return;
    }
    ud_audio_tap_disconnect(client);
    client->enabled = false;
    client->auto_discover = false;
    client->sock_path[0] = '\0';
}

bool ud_audio_tap_is_connected(const ud_audio_tap_client_t *client)
{
    return client != NULL && client->fd >= 0 && !client->connecting;
}

ud_status_t ud_audio_tap_try_connect(ud_audio_tap_client_t *client, uint64_t now_us)
{
    if (client == NULL || !client->enabled) {
        return UD_ERR_UNSUPPORTED;
    }
    if (client->fd >= 0) {
        return client->connecting ? UD_ERR_BUSY : UD_OK;
    }
    uint64_t interval = (client->reconnect_interval_us > 0u)
                            ? client->reconnect_interval_us
                            : UD_AUDIO_TAP_RETRY_US;
    if (client->last_connect_attempt_us != 0u &&
        now_us >= client->last_connect_attempt_us &&
        (now_us - client->last_connect_attempt_us) < interval) {
        return UD_ERR_BUSY;
    }
    client->last_connect_attempt_us = now_us;

    char cand_path[UD_MAX_PATH_SOCK];
    ud_status_t rst = resolve_audio_tap_candidate(client, cand_path, sizeof(cand_path));
    if (rst != UD_OK) {
        if (rst == UD_ERR_AUTH) {
            client->auth_rejections++;
        }
        return rst;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    size_t plen = strlen(cand_path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) {
        return UD_ERR_BOUNDS;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return UD_ERR_IO;
    }

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, cand_path, plen + 1u);

    int crc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (crc == 0) {
        ud_status_t ast = verify_audio_tap_peercred(fd);
        if (ast != UD_OK) {
            close(fd);
            client->auth_rejections++;
            return ast;
        }
        client->fd = fd;
        client->connecting = false;
        ud_strlcpy(client->resolved_path, cand_path, sizeof(client->resolved_path));
        ud_tap_stream_reader_reset(&client->reader);
        return UD_OK;
    }

    if (errno == EINPROGRESS || errno == EAGAIN) {
        client->fd = fd;
        client->connecting = true;
        ud_strlcpy(client->resolved_path, cand_path, sizeof(client->resolved_path));
        ud_tap_stream_reader_reset(&client->reader);
        return UD_ERR_BUSY;
    }

    close(fd);
    return UD_ERR_IO;
}

ud_status_t ud_audio_tap_finish_connect(ud_audio_tap_client_t *client)
{
    if (client == NULL || client->fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    if (!client->connecting) {
        return UD_OK;
    }
    int so_err = 0;
    socklen_t slen = (socklen_t)sizeof(so_err);
    if (getsockopt(client->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        ud_audio_tap_disconnect(client);
        return UD_ERR_IO;
    }
    ud_status_t ast = verify_audio_tap_peercred(client->fd);
    if (ast != UD_OK) {
        client->auth_rejections++;
        ud_audio_tap_disconnect(client);
        return ast;
    }
    client->connecting = false;
    return UD_OK;
}

ud_status_t ud_audio_tap_drain_nonblock(ud_audio_tap_client_t *client,
                                        bool audio_enabled,
                                        ud_prio_queue_t *queue,
                                        size_t max_packets,
                                        size_t *out_packets_processed)
{
    if (out_packets_processed != NULL) {
        *out_packets_processed = 0u;
    }
    if (client == NULL || client->fd < 0 || client->connecting || queue == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (max_packets == 0u) {
        max_packets = UD_TAP_MAX_BATCH_PACKETS;
    }

    size_t processed = 0u;
    while (processed < max_packets) {
        ud_status_t rst = tap_reader_read_packet_nb(client->fd, &client->reader);
        if (rst == UD_ERR_EMPTY) {
            if (out_packets_processed != NULL) {
                *out_packets_processed = processed;
            }
            return (processed > 0u) ? UD_OK : UD_ERR_EMPTY;
        }
        if (rst != UD_OK) {
            if (out_packets_processed != NULL) {
                *out_packets_processed = processed;
            }
            return rst;
        }

        const ud_tap_wire_hdr_t hdr = client->reader.hdr;
        if (hdr.stream_kind == UD_TAP_STREAM_AUDIO_PCM) {
            if (!audio_enabled) {
                client->frames_dropped_disabled++;
            } else {
                ud_mux_hdr_t mhdr;
                mhdr.magic = UD_MUX_MAGIC;
                mhdr.version = UD_MUX_VERSION;
                mhdr.channel_id = UD_CH_AUDIO;
                mhdr.flags = 0u;
                mhdr.payload_len = hdr.payload_len;
                mhdr.pts_us = hdr.pts_us;

                ud_status_t pst = ud_prio_queue_push(queue, &mhdr, client->reader.payload_buf);
                if (pst == UD_OK) {
                    client->frames_ingested++;
                } else {
                    client->frames_dropped_queue++;
                }
            }
        }
        /* Non-audio stream kinds on audio-only reverse tap are ignored and never hijack video. */

        tap_reader_finish_packet(&client->reader);
        processed++;
    }

    if (out_packets_processed != NULL) {
        *out_packets_processed = processed;
    }
    return UD_OK;
}
