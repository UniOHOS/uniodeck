#define _GNU_SOURCE
#include "uitest_bridge.h"

#include "monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define UD_TMP_PREFIX       "/data/local/tmp/"
#define UD_TMP_PREFIX_LEN   16u
#define UD_EXT_SO_NAME      "libuniodeck_uitest_ext.so"

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0u; i < len; ++i) {
        out[i * 2u] = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static void add_ms_to_timespec_mono(struct timespec *ts, int add_ms)
{
    if (add_ms < 0) {
        add_ms = 0;
    }
    ts->tv_sec += (time_t)(add_ms / 1000);
    ts->tv_nsec += (long)(add_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static bool has_parent_traversal(const char *rel)
{
    if (rel == NULL || rel[0] == '\0' || rel[0] == '/') {
        return true;
    }
    if (strcmp(rel, "..") == 0) {
        return true;
    }
    if (strncmp(rel, "../", 3u) == 0) {
        return true;
    }
    if (strstr(rel, "/../") != NULL) {
        return true;
    }
    size_t n = strlen(rel);
    if (n >= 3u && strcmp(rel + n - 3u, "/..") == 0) {
        return true;
    }
    return false;
}

static bool try_extract_tmp_rel(const char *cand, char *out_rel, size_t out_cap)
{
    if (cand == NULL || cand[0] == '\0') {
        return false;
    }
    if (access(cand, R_OK) != 0) {
        return false;
    }
    char resolved[PATH_MAX];
    const char *use_path = cand;
    if (realpath(cand, resolved) != NULL) {
        use_path = resolved;
    }
    if (strncmp(use_path, UD_TMP_PREFIX, UD_TMP_PREFIX_LEN) != 0) {
        return false;
    }
    const char *rel = use_path + UD_TMP_PREFIX_LEN;
    if (has_parent_traversal(rel)) {
        return false;
    }
    size_t rlen = strlen(rel);
    if (rlen == 0u || rlen >= out_cap) {
        return false;
    }
    ud_strlcpy(out_rel, rel, out_cap);
    return true;
}

bool ud_uitest_bridge_resolve_rel_path(const char *state_dir,
                                       const char *opt_explicit_path,
                                       char *out_rel,
                                       size_t out_cap)
{
    if (out_rel == NULL || out_cap < 8u) {
        return false;
    }
    out_rel[0] = '\0';

    if (opt_explicit_path != NULL &&
        try_extract_tmp_rel(opt_explicit_path, out_rel, out_cap)) {
        return true;
    }

    const char *env_path = getenv("UNIODECK_UITEST_EXT_PATH");
    if (env_path != NULL && try_extract_tmp_rel(env_path, out_rel, out_cap)) {
        return true;
    }

    /* Check sibling directory of /proc/self/exe */
    char exe_buf[PATH_MAX];
    ssize_t exe_n = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1u);
    if (exe_n > 0) {
        exe_buf[exe_n] = '\0';
        char *slash = strrchr(exe_buf, '/');
        if (slash != NULL) {
            *slash = '\0';
            char cand[PATH_MAX];
            int n = snprintf(cand, sizeof(cand), "%s/%s", exe_buf, UD_EXT_SO_NAME);
            if (n > 0 && (size_t)n < sizeof(cand) &&
                try_extract_tmp_rel(cand, out_rel, out_cap)) {
                return true;
            }
        }
    }

    if (state_dir != NULL && state_dir[0] != '\0') {
        char cand[PATH_MAX];
        int n = snprintf(cand, sizeof(cand), "%s/%s", state_dir, UD_EXT_SO_NAME);
        if (n > 0 && (size_t)n < sizeof(cand) &&
            try_extract_tmp_rel(cand, out_rel, out_cap)) {
            return true;
        }
    }

    if (try_extract_tmp_rel("/data/local/tmp/uniodeck/" UD_EXT_SO_NAME, out_rel, out_cap)) {
        return true;
    }
    if (try_extract_tmp_rel("/data/local/tmp/" UD_EXT_SO_NAME, out_rel, out_cap)) {
        return true;
    }
    return false;
}

static bool recv_exact_timeout(int fd, uint8_t *buf, size_t len, uint64_t deadline_us)
{
    size_t off = 0u;
    while (off < len) {
        uint64_t now = ud_monotonic_us();
        if (now >= deadline_us) {
            return false;
        }
        int rem_ms = ud_poll_remaining_ms(deadline_us, now);
        if (rem_ms > 100) {
            rem_ms = 100;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (prc == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfd.revents & POLLIN) == 0) {
            return false;
        }
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool recv_exact_stoppable(int fd, uint8_t *buf, size_t len, atomic_int *stop_flag)
{
    size_t off = 0u;
    while (off < len) {
        if (atomic_load(stop_flag) != 0) {
            return false;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 100);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (prc == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfd.revents & POLLIN) == 0) {
            return false;
        }
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool send_all_nosignal(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static ud_status_t send_cmd_locked(ud_uitest_bridge_t *br,
                                   uint8_t type,
                                   uint8_t flags,
                                   uint64_t pts_or_seq,
                                   const uint8_t *payload,
                                   size_t payload_len)
{
    if (br->client_fd < 0 || !br->available) {
        return UD_ERR_UNSUPPORTED;
    }
    uint8_t raw_hdr[UD_EXT_HDR_SIZE];
    ud_ext_hdr_t hdr = {type, flags, 0u, (uint32_t)payload_len, pts_or_seq};
    ud_ext_encode_hdr(&hdr, raw_hdr);
    if (!send_all_nosignal(br->client_fd, raw_hdr, sizeof(raw_hdr))) {
        return UD_ERR_IO;
    }
    if (payload_len > 0u && !send_all_nosignal(br->client_fd, payload, payload_len)) {
        return UD_ERR_IO;
    }
    return UD_OK;
}

static bool json_extract_str(const char *json, const char *key, char *out, size_t cap)
{
    char needle[48];
    int nn = snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    if (nn <= 0 || (size_t)nn >= sizeof(needle)) {
        return false;
    }
    const char *p = strstr(json, needle);
    if (p == NULL) {
        return false;
    }
    p += (size_t)nn;
    const char *end = strchr(p, '"');
    if (end == NULL) {
        return false;
    }
    size_t n = (size_t)(end - p);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool json_extract_u32(const char *json, const char *key, uint32_t *out)
{
    char needle[48];
    int nn = snprintf(needle, sizeof(needle), "\"%s\":", key);
    if (nn <= 0 || (size_t)nn >= sizeof(needle)) {
        return false;
    }
    const char *p = strstr(json, needle);
    if (p == NULL) {
        return false;
    }
    p += (size_t)nn;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    char *endp = NULL;
    unsigned long v = strtoul(p, &endp, 10);
    if (endp == p || v > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static void apply_hello_json(ud_uitest_bridge_t *br, const uint8_t *payload, size_t len)
{
    char json[512];
    size_t copy_n = (len < sizeof(json) - 1u) ? len : (sizeof(json) - 1u);
    memcpy(json, payload, copy_n);
    json[copy_n] = '\0';

    char eng[24];
    eng[0] = '\0';
    uint32_t vw = 0u, vh = 0u, lw = 0u, lh = 0u, fps = 0u;
    (void)json_extract_str(json, "engine", eng, sizeof(eng));
    (void)json_extract_u32(json, "w", &vw);
    (void)json_extract_u32(json, "h", &vh);
    (void)json_extract_u32(json, "logical_w", &lw);
    (void)json_extract_u32(json, "logical_h", &lh);
    (void)json_extract_u32(json, "fps", &fps);

    ud_uitest_hello_cb cb = NULL;
    void *ctx = NULL;
    pthread_mutex_lock(&br->mu);
    if (eng[0] != '\0') {
        ud_strlcpy(br->engine_name, eng, sizeof(br->engine_name));
        br->use_h264 = (strcmp(eng, "h264_vs") == 0);
    }
    if (vw > 0u) {
        br->video_w = vw;
    }
    if (vh > 0u) {
        br->video_h = vh;
    }
    if (lw > 0u) {
        br->logical_w = lw;
    }
    if (lh > 0u) {
        br->logical_h = lh;
    }
    if (fps > 0u) {
        br->stream_fps = fps;
    }
    cb = br->on_hello;
    ctx = br->user_ctx;
    ud_strlcpy(eng, br->engine_name, sizeof(eng));
    vw = br->video_w;
    vh = br->video_h;
    lw = br->logical_w;
    lh = br->logical_h;
    fps = br->stream_fps;
    pthread_mutex_unlock(&br->mu);

    if (cb != NULL) {
        cb(eng, vw, vh, lw, lh, fps, ctx);
    }
}

static void *bridge_reader_thread(void *arg)
{
    ud_uitest_bridge_t *br = (ud_uitest_bridge_t *)arg;
    int fd = -1;
    pthread_mutex_lock(&br->mu);
    fd = br->client_fd;
    pthread_mutex_unlock(&br->mu);

    uint8_t *buf = NULL;
    size_t buf_cap = 0u;

    while (fd >= 0 && atomic_load(&br->stop_flag) == 0) {
        uint8_t raw_hdr[UD_EXT_HDR_SIZE];
        if (!recv_exact_stoppable(fd, raw_hdr, sizeof(raw_hdr), &br->stop_flag)) {
            break;
        }
        ud_ext_hdr_t hdr;
        if (!ud_ext_decode_hdr(raw_hdr, &hdr)) {
            break;
        }
        if (hdr.len > 0u) {
            if (buf_cap < hdr.len) {
                uint8_t *nb = (uint8_t *)realloc(buf, hdr.len);
                if (nb == NULL) {
                    break;
                }
                buf = nb;
                buf_cap = hdr.len;
            }
            if (!recv_exact_stoppable(fd, buf, hdr.len, &br->stop_flag)) {
                break;
            }
        }

        switch (hdr.type) {
        case UD_EXT_MSG_HELLO:
            if (hdr.len > 0u && buf != NULL) {
                apply_hello_json(br, buf, hdr.len);
            }
            break;
        case UD_EXT_MSG_VIDEO_H264:
        case UD_EXT_MSG_VIDEO_JPEG: {
            bool is_h264 = (hdr.type == UD_EXT_MSG_VIDEO_H264);
            bool is_kf = (!is_h264) || ((hdr.flags & UD_EXT_VFLAG_KEYFRAME) != 0u);
            ud_uitest_frame_cb fcb = NULL;
            void *fctx = NULL;
            pthread_mutex_lock(&br->mu);
            if (is_h264) {
                br->frames_h264++;
            } else {
                br->frames_jpeg++;
            }
            fcb = br->on_frame;
            fctx = br->user_ctx;
            pthread_mutex_unlock(&br->mu);

            if (fcb != NULL && hdr.len > 0u && buf != NULL) {
                fcb(is_h264, is_kf, hdr.pts_us, buf, hdr.len, fctx);
            }
            if (buf != NULL && hdr.len > 0u) {
                crypto_wipe(buf, hdr.len);
            }
            break;
        }
        case UD_EXT_MSG_INPUT_ACK:
            if (hdr.len == UD_EXT_INPUT_ACK_LEN && buf != NULL) {
                ud_ext_input_ack_t ack;
                ud_ext_decode_input_ack(buf, &ack);
                pthread_mutex_lock(&br->mu);
                br->ack_valid = true;
                br->ack_seq = ack.seq;
                br->ack_rc = ack.rc;
                pthread_cond_broadcast(&br->ack_cv);
                pthread_mutex_unlock(&br->mu);
            }
            break;
        case UD_EXT_MSG_LOG:
            break;
        default:
            break;
        }
    }

    if (buf != NULL) {
        crypto_wipe(buf, buf_cap);
        free(buf);
    }

    ud_uitest_disconnect_cb dcb = NULL;
    void *dctx = NULL;
    pthread_mutex_lock(&br->mu);
    br->available = false;
    br->streaming = false;
    br->touch_active = false;
    br->active_touch_mask = 0u;
    dcb = br->on_disconnect;
    dctx = br->user_ctx;
    pthread_cond_broadcast(&br->ack_cv);
    pthread_mutex_unlock(&br->mu);

    if (atomic_load(&br->stop_flag) == 0 && dcb != NULL) {
        dcb(dctx);
    }
    return NULL;
}

ud_status_t ud_uitest_bridge_init(ud_uitest_bridge_t *br,
                                  ud_uitest_frame_cb on_frame,
                                  ud_uitest_hello_cb on_hello,
                                  ud_uitest_disconnect_cb on_disconnect,
                                  void *user_ctx)
{
    if (br == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(br, 0, sizeof(*br));
    br->listen_fd = -1;
    br->client_fd = -1;
    br->child_pid = -1;
    br->on_frame = on_frame;
    br->on_hello = on_hello;
    br->on_disconnect = on_disconnect;
    br->user_ctx = user_ctx;

    if (pthread_mutex_init(&br->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        pthread_mutex_destroy(&br->mu);
        return UD_ERR_IO;
    }
    (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    int crc = pthread_cond_init(&br->ack_cv, &cattr);
    pthread_condattr_destroy(&cattr);
    if (crc != 0) {
        pthread_mutex_destroy(&br->mu);
        return UD_ERR_IO;
    }

    br->initialized = true;
    return UD_OK;
}

void ud_uitest_bridge_destroy(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return;
    }
    ud_uitest_bridge_stop(br);
    crypto_wipe(br->auth_secret, sizeof(br->auth_secret));
    pthread_cond_destroy(&br->ack_cv);
    pthread_mutex_destroy(&br->mu);
    br->initialized = false;
}

ud_status_t ud_uitest_bridge_listen_only(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }

    ud_uitest_bridge_stop(br);

    uint8_t secret_raw[16];
    uint8_t name_raw[8];
    if (ud_random_bytes(secret_raw, sizeof(secret_raw)) != UD_OK ||
        ud_random_bytes(name_raw, sizeof(name_raw)) != UD_OK) {
        crypto_wipe(secret_raw, sizeof(secret_raw));
        crypto_wipe(name_raw, sizeof(name_raw));
        return UD_ERR_CRYPTO;
    }
    char name_hex[17];
    bytes_to_hex(secret_raw, sizeof(secret_raw), br->auth_secret);
    bytes_to_hex(name_raw, sizeof(name_raw), name_hex);
    crypto_wipe(secret_raw, sizeof(secret_raw));
    crypto_wipe(name_raw, sizeof(name_raw));

    int sn = snprintf(br->sock_name, sizeof(br->sock_name),
                      "uniodeck_ext_%ld_%s", (long)getpid(), name_hex);
    if (sn <= 0 || (size_t)sn >= sizeof(br->sock_name)) {
        return UD_ERR_BOUNDS;
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) {
        return UD_ERR_IO;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(br->sock_name);
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, br->sock_name, nlen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);

    if (bind(lfd, (const struct sockaddr *)&addr, addrlen) != 0 ||
        listen(lfd, 4) != 0) {
        close(lfd);
        return UD_ERR_IO;
    }

    pthread_mutex_lock(&br->mu);
    br->listen_fd = lfd;
    br->available = false;
    br->streaming = false;
    br->ack_valid = false;
    atomic_store(&br->stop_flag, 0);
    pthread_mutex_unlock(&br->mu);
    return UD_OK;
}

static bool peer_uid_allowed(int fd, pid_t *out_pid)
{
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t clen = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return false;
    }
    if (out_pid != NULL) {
        *out_pid = (pid_t)cred.pid;
    }
    uid_t my_uid = geteuid();
    return (cred.uid == my_uid || cred.uid == 0u);
}

ud_status_t ud_uitest_bridge_accept_and_run(ud_uitest_bridge_t *br, int connect_timeout_ms)
{
    if (br == NULL || !br->initialized || br->listen_fd < 0) {
        return UD_ERR_INVALID_ARG;
    }

    int timeout_ms = (connect_timeout_ms > 0) ? connect_timeout_ms : 3000;
    uint64_t deadline_us = ud_monotonic_us() + (uint64_t)timeout_ms * 1000ULL;

    int authed_fd = -1;
    pid_t authed_peer_pid = -1;
    while (authed_fd < 0) {
        if (br->child_pid > 0) {
            int st = 0;
            pid_t w = waitpid(br->child_pid, &st, WNOHANG);
            if (w == br->child_pid) {
                br->child_pid = -1;
                /*
                 * `uitest start-daemon` calls daemon(0, 0) so the launcher child
                 * exits with status 0 immediately while the daemonized grandchild
                 * loads the extension .so and connects to our abstract UDS.
                 * Only fail fast when the launcher exited with a non-zero error.
                 */
                if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                    return UD_ERR_UNSUPPORTED;
                }
            }
        }

        uint64_t now = ud_monotonic_us();
        if (now >= deadline_us) {
            return UD_ERR_TIMEOUT;
        }
        int rem_ms = ud_poll_remaining_ms(deadline_us, now);
        if (rem_ms > 50) {
            rem_ms = 50;
        }

        struct pollfd pfd;
        pfd.fd = br->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (prc == 0) {
            continue;
        }

        int cfd = accept4(br->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }

        pid_t peer_pid = -1;
        if (!peer_uid_allowed(cfd, &peer_pid)) {
            pthread_mutex_lock(&br->mu);
            br->auth_rejects++;
            pthread_mutex_unlock(&br->mu);
            close(cfd);
            continue;
        }

        /* Read AUTH packet and constant-time verify 32-byte hex secret */
        uint8_t raw_hdr[UD_EXT_HDR_SIZE];
        ud_ext_hdr_t hdr;
        uint8_t secret_in[UD_EXT_AUTH_HEX_LEN];
        bool ok = recv_exact_timeout(cfd, raw_hdr, sizeof(raw_hdr), deadline_us) &&
                  ud_ext_decode_hdr(raw_hdr, &hdr) &&
                  hdr.type == UD_EXT_MSG_AUTH &&
                  hdr.len == UD_EXT_AUTH_HEX_LEN &&
                  recv_exact_timeout(cfd, secret_in, sizeof(secret_in), deadline_us) &&
                  crypto_verify32((const uint8_t *)br->auth_secret, secret_in) == 0;
        crypto_wipe(secret_in, sizeof(secret_in));
        if (!ok) {
            pthread_mutex_lock(&br->mu);
            br->auth_rejects++;
            pthread_mutex_unlock(&br->mu);
            close(cfd);
            continue;
        }

        authed_fd = cfd;
        authed_peer_pid = peer_pid;
    }

    if (authed_peer_pid > 0 && authed_peer_pid != getpid()) {
        br->child_pid = authed_peer_pid;
    }

    int rcvbuf = 1024 * 1024;
    (void)setsockopt(authed_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct timeval stv = {0, 200000}; /* 200 ms send timeout */
    (void)setsockopt(authed_fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));

    /* Close listener immediately once legitimate child authenticated */
    close(br->listen_fd);
    br->listen_fd = -1;

    /* Read initial HELLO synchronously (up to 500ms) if immediately sent */
    uint64_t hello_deadline = ud_monotonic_us() + 500000ULL;
    if (hello_deadline > deadline_us) {
        hello_deadline = deadline_us;
    }
    struct pollfd hpfd;
    hpfd.fd = authed_fd;
    hpfd.events = POLLIN;
    hpfd.revents = 0;
    int hrem = ud_poll_remaining_ms(hello_deadline, ud_monotonic_us());
    if (hrem > 0 && poll(&hpfd, 1, hrem) > 0 && (hpfd.revents & POLLIN) != 0) {
        uint8_t raw_hdr[UD_EXT_HDR_SIZE];
        ud_ext_hdr_t hdr;
        if (recv_exact_timeout(authed_fd, raw_hdr, sizeof(raw_hdr), hello_deadline) &&
            ud_ext_decode_hdr(raw_hdr, &hdr) &&
            hdr.type == UD_EXT_MSG_HELLO &&
            hdr.len > 0u && hdr.len <= 512u) {
            uint8_t hbuf[512];
            if (recv_exact_timeout(authed_fd, hbuf, hdr.len, hello_deadline)) {
                apply_hello_json(br, hbuf, hdr.len);
            }
        }
    }

    pthread_mutex_lock(&br->mu);
    br->client_fd = authed_fd;
    br->available = true;
    atomic_store(&br->stop_flag, 0);
    pthread_mutex_unlock(&br->mu);

    pthread_attr_t attr;
    bool has_attr = (pthread_attr_init(&attr) == 0);
    if (has_attr) {
        (void)pthread_attr_setstacksize(&attr, 512u * 1024u);
    }
    int prc = pthread_create(&br->reader_thread, has_attr ? &attr : NULL,
                             bridge_reader_thread, br);
    if (has_attr) {
        pthread_attr_destroy(&attr);
    }
    if (prc != 0) {
        pthread_mutex_lock(&br->mu);
        br->available = false;
        close(br->client_fd);
        br->client_fd = -1;
        pthread_mutex_unlock(&br->mu);
        return UD_ERR_IO;
    }

    pthread_mutex_lock(&br->mu);
    br->reader_running = true;
    pthread_mutex_unlock(&br->mu);
    return UD_OK;
}

ud_status_t ud_uitest_bridge_start(ud_uitest_bridge_t *br,
                                   const char *state_dir,
                                   int connect_timeout_ms)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (access("/system/bin/uitest", X_OK) != 0) {
        return UD_ERR_UNSUPPORTED;
    }

    char rel_path[256];
    if (!ud_uitest_bridge_resolve_rel_path(state_dir, NULL, rel_path, sizeof(rel_path))) {
        return UD_ERR_UNSUPPORTED;
    }

    ud_status_t lrc = ud_uitest_bridge_listen_only(br);
    if (lrc != UD_OK) {
        return lrc;
    }

    pid_t pid = fork();
    if (pid < 0) {
        ud_uitest_bridge_stop(br);
        return UD_ERR_IO;
    }
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) {
                close(dn);
            }
        }
        for (int fd = 3; fd < 128; ++fd) {
            close(fd);
        }
        char bin[] = "/system/bin/uitest";
        char sub[] = "start-daemon";
        char tok[] = "singleness";
        char flag_ext[] = "--extension-name";
        char *argv[] = {
            bin, sub, tok, flag_ext, rel_path, br->sock_name, br->auth_secret, NULL
        };
        char env_path[] = "PATH=/system/bin:/vendor/bin";
        char *const envp[] = {env_path, NULL};
        execve(bin, argv, envp);
        _exit(127);
    }

    br->child_pid = pid;
    ud_status_t arc = ud_uitest_bridge_accept_and_run(br, connect_timeout_ms);
    if (arc != UD_OK) {
        ud_uitest_bridge_stop(br);
        return arc;
    }
    return UD_OK;
}

void ud_uitest_bridge_stop(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return;
    }

    bool need_join = false;
    pid_t child = -1;

    pthread_mutex_lock(&br->mu);
    if (br->client_fd >= 0 && br->available) {
        (void)send_cmd_locked(br, UD_EXT_CMD_SHUTDOWN, 0u, 0u, NULL, 0u);
    }
    atomic_store(&br->stop_flag, 1);
    br->available = false;
    br->streaming = false;
    br->touch_active = false;
    if (br->client_fd >= 0) {
        (void)shutdown(br->client_fd, SHUT_RDWR);
    }
    need_join = br->reader_running;
    child = br->child_pid;
    br->child_pid = -1;
    pthread_cond_broadcast(&br->ack_cv);
    pthread_mutex_unlock(&br->mu);

    /* Wait up to 400 ms for graceful uitest exit, then SIGKILL (handles daemonized grandchild) */
    if (child > 0 && child != getpid()) {
        bool exited = false;
        bool is_grandchild = false;
        uint64_t deadline = ud_monotonic_us() + 400000ULL;
        for (;;) {
            if (!is_grandchild) {
                int st = 0;
                pid_t w = waitpid(child, &st, WNOHANG);
                if (w == child) {
                    exited = true;
                    break;
                }
                if (w < 0 && errno == ECHILD) {
                    is_grandchild = true;
                } else if (w < 0 && errno != EINTR) {
                    exited = true;
                    break;
                }
            }
            if (is_grandchild) {
                if (kill(child, 0) != 0 && errno == ESRCH) {
                    exited = true;
                    break;
                }
            }
            if (ud_monotonic_us() >= deadline) {
                break;
            }
            struct timespec ts = {0, 10000000L}; /* 10 ms */
            (void)nanosleep(&ts, NULL);
        }
        if (!exited) {
            (void)kill(child, SIGKILL);
            if (!is_grandchild) {
                for (;;) {
                    int st = 0;
                    pid_t w = waitpid(child, &st, 0);
                    if (w == child || (w < 0 && errno != EINTR)) {
                        break;
                    }
                }
            }
        }
    }

    if (need_join) {
        (void)pthread_join(br->reader_thread, NULL);
    }

    pthread_mutex_lock(&br->mu);
    br->reader_running = false;
    if (br->client_fd >= 0) {
        close(br->client_fd);
        br->client_fd = -1;
    }
    if (br->listen_fd >= 0) {
        close(br->listen_fd);
        br->listen_fd = -1;
    }
    pthread_mutex_unlock(&br->mu);
}

bool ud_uitest_bridge_is_available(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return false;
    }
    pthread_mutex_lock(&br->mu);
    bool v = br->available;
    pthread_mutex_unlock(&br->mu);
    return v;
}

bool ud_uitest_bridge_is_streaming(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return false;
    }
    pthread_mutex_lock(&br->mu);
    bool v = br->available && br->streaming;
    pthread_mutex_unlock(&br->mu);
    return v;
}

void ud_uitest_bridge_get_info(ud_uitest_bridge_t *br,
                               bool *out_available,
                               bool *out_use_h264,
                               char *out_engine,
                               size_t engine_cap,
                               uint32_t *out_logical_w,
                               uint32_t *out_logical_h,
                               uint32_t *out_fps)
{
    if (br == NULL || !br->initialized) {
        if (out_available != NULL) *out_available = false;
        if (out_use_h264 != NULL) *out_use_h264 = false;
        if (out_engine != NULL && engine_cap > 0u) out_engine[0] = '\0';
        if (out_logical_w != NULL) *out_logical_w = 0u;
        if (out_logical_h != NULL) *out_logical_h = 0u;
        if (out_fps != NULL) *out_fps = 0u;
        return;
    }
    pthread_mutex_lock(&br->mu);
    if (out_available != NULL) *out_available = br->available;
    if (out_use_h264 != NULL) *out_use_h264 = br->use_h264;
    if (out_engine != NULL && engine_cap > 0u) {
        ud_strlcpy(out_engine, br->engine_name, engine_cap);
    }
    if (out_logical_w != NULL) *out_logical_w = br->logical_w;
    if (out_logical_h != NULL) *out_logical_h = br->logical_h;
    if (out_fps != NULL) *out_fps = br->stream_fps;
    pthread_mutex_unlock(&br->mu);
}

ud_status_t ud_uitest_bridge_start_stream(ud_uitest_bridge_t *br,
                                          uint32_t target_fps,
                                          uint32_t bitrate_bps,
                                          uint16_t scale_pct,
                                          bool prefer_h264)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    ud_ext_start_stream_cmd_t cmd;
    cmd.target_fps = (target_fps > 0u) ? target_fps : 120u;
    cmd.bitrate = (bitrate_bps > 0u)
                      ? bitrate_bps
                      : ((cmd.target_fps >= 90u) ? 12000000u : 8000000u);
    cmd.scale_pct = (scale_pct >= 25u && scale_pct <= 100u) ? scale_pct : 50u;
    cmd.prefer_h264 = prefer_h264 ? 1u : 0u;
    cmd.pad = 0u;

    uint8_t pl[UD_EXT_START_STREAM_LEN];
    ud_ext_encode_start_stream(&cmd, pl);

    pthread_mutex_lock(&br->mu);
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_START_STREAM, 0u, ud_monotonic_us(),
                                     pl, sizeof(pl));
    if (rc == UD_OK) {
        br->streaming = true;
    }
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_stop_stream(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&br->mu);
    ud_status_t rc = UD_OK;
    if (br->streaming) {
        rc = send_cmd_locked(br, UD_EXT_CMD_STOP_STREAM, 0u, ud_monotonic_us(), NULL, 0u);
        br->streaming = false;
    }
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_request_idr(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&br->mu);
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_REQ_IDR, 0u, ud_monotonic_us(), NULL, 0u);
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_ping(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&br->mu);
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_PING, 0u, ud_monotonic_us(), NULL, 0u);
    pthread_mutex_unlock(&br->mu);
    return rc;
}

static ud_status_t wait_for_ack_locked(ud_uitest_bridge_t *br, uint32_t seq, int timeout_ms)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return UD_ERR_IO;
    }
    add_ms_to_timespec_mono(&ts, (timeout_ms > 0) ? timeout_ms : 120);

    while (br->available && atomic_load(&br->stop_flag) == 0) {
        if (br->ack_valid && br->ack_seq == seq) {
            return (br->ack_rc == 0) ? UD_OK : UD_ERR_IO;
        }
        int wrc = pthread_cond_timedwait(&br->ack_cv, &br->mu, &ts);
        if (wrc == ETIMEDOUT) {
            return UD_ERR_TIMEOUT;
        }
        if (wrc != 0) {
            return UD_ERR_IO;
        }
    }
    return UD_ERR_IO;
}

ud_status_t ud_uitest_bridge_send_touch(ud_uitest_bridge_t *br,
                                        uint8_t stage,
                                        uint8_t slot,
                                        int32_t x,
                                        int32_t y,
                                        bool wait_ack,
                                        int ack_timeout_ms)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (stage < UD_EXT_TOUCH_DOWN || stage > UD_EXT_TOUCH_CANCEL) {
        return UD_ERR_PROTOCOL;
    }

    ud_ext_touch_cmd_t tc = {stage, slot, 0u, x, y};
    uint8_t pl[UD_EXT_TOUCH_CMD_LEN];
    ud_ext_encode_touch(&tc, pl);

    pthread_mutex_lock(&br->mu);
    uint32_t seq = ++br->next_seq;
    if (seq == 0u) {
        seq = ++br->next_seq;
    }
    uint8_t flags = wait_ack ? UD_EXT_IFLAG_WANT_ACK : 0u;
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_TOUCH, flags, (uint64_t)seq, pl, sizeof(pl));
    if (rc == UD_OK) {
        br->input_touch_sent++;
        if (stage == UD_EXT_TOUCH_DOWN || stage == UD_EXT_TOUCH_MOVE) {
            if (slot < 16u) {
                br->active_touch_mask |= (uint16_t)(1u << slot);
            }
            br->touch_active = true;
            br->last_touch_slot = slot;
            br->last_touch_x = x;
            br->last_touch_y = y;
        } else if (stage == UD_EXT_TOUCH_UP) {
            if (slot < 16u) {
                br->active_touch_mask &= (uint16_t)~(1u << slot);
            }
            br->touch_active = (br->active_touch_mask != 0u);
        } else {
            br->active_touch_mask = 0u;
            br->touch_active = false;
        }
        if (wait_ack) {
            rc = wait_for_ack_locked(br, seq, ack_timeout_ms);
            if (rc != UD_OK && stage == UD_EXT_TOUCH_DOWN) {
                if (slot < 16u) {
                    br->active_touch_mask &= (uint16_t)~(1u << slot);
                }
                br->touch_active = (br->active_touch_mask != 0u);
            }
        }
    }
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_abort_touch(ud_uitest_bridge_t *br)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&br->mu);
    if (!br->available || !br->touch_active) {
        br->touch_active = false;
        br->active_touch_mask = 0u;
        pthread_mutex_unlock(&br->mu);
        return UD_OK;
    }
    ud_ext_touch_cmd_t tc = {
        UD_EXT_TOUCH_CANCEL, br->last_touch_slot, 0u, br->last_touch_x, br->last_touch_y
    };
    uint8_t pl[UD_EXT_TOUCH_CMD_LEN];
    ud_ext_encode_touch(&tc, pl);
    uint32_t seq = ++br->next_seq;
    if (seq == 0u) {
        seq = ++br->next_seq;
    }
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_TOUCH, 0u, (uint64_t)seq, pl, sizeof(pl));
    br->touch_active = false;
    br->active_touch_mask = 0u;
    if (rc == UD_OK) {
        br->input_touch_sent++;
    }
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_send_key_mod(ud_uitest_bridge_t *br,
                                          uint8_t action,
                                          int32_t ohos_keycode,
                                          uint8_t modifiers,
                                          bool wait_ack,
                                          int ack_timeout_ms)
{
    if (br == NULL || !br->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (action < UD_EXT_KEY_DOWN || action > UD_EXT_KEY_CLICK) {
        return UD_ERR_PROTOCOL;
    }

    ud_ext_key_cmd_t kc = {action, (uint8_t)(modifiers & 0x0Fu), {0u, 0u}, ohos_keycode};
    uint8_t pl[UD_EXT_KEY_CMD_LEN];
    ud_ext_encode_key(&kc, pl);

    pthread_mutex_lock(&br->mu);
    uint32_t seq = ++br->next_seq;
    if (seq == 0u) {
        seq = ++br->next_seq;
    }
    uint8_t flags = wait_ack ? UD_EXT_IFLAG_WANT_ACK : 0u;
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_KEY, flags, (uint64_t)seq, pl, sizeof(pl));
    if (rc == UD_OK) {
        br->input_key_sent++;
        if (wait_ack) {
            rc = wait_for_ack_locked(br, seq, ack_timeout_ms);
        }
    }
    pthread_mutex_unlock(&br->mu);
    return rc;
}

ud_status_t ud_uitest_bridge_send_key(ud_uitest_bridge_t *br,
                                      uint8_t action,
                                      int32_t ohos_keycode,
                                      bool wait_ack,
                                      int ack_timeout_ms)
{
    return ud_uitest_bridge_send_key_mod(br, action, ohos_keycode, 0u, wait_ack, ack_timeout_ms);
}

ud_status_t ud_uitest_bridge_send_text(ud_uitest_bridge_t *br,
                                       const char *utf8_text,
                                       int32_t x,
                                       int32_t y,
                                       int ack_timeout_ms)
{
    if (br == NULL || !br->initialized || utf8_text == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    size_t tlen = strnlen(utf8_text, UD_EXT_TEXT_MAX_BYTES + 1u);
    if (tlen == 0u) {
        return UD_ERR_INVALID_ARG;
    }
    if (tlen > UD_EXT_TEXT_MAX_BYTES) {
        return UD_ERR_BOUNDS;
    }

    uint8_t pl[UD_EXT_TEXT_MAX_PAYLOAD];
    ud_ext_text_hdr_t th = {x, y};
    ud_ext_encode_text_hdr(&th, pl);
    memcpy(pl + UD_EXT_TEXT_HDR_LEN, utf8_text, tlen);
    size_t pl_len = UD_EXT_TEXT_HDR_LEN + tlen;

    pthread_mutex_lock(&br->mu);
    uint32_t seq = ++br->next_seq;
    if (seq == 0u) {
        seq = ++br->next_seq;
    }
    ud_status_t rc = send_cmd_locked(br, UD_EXT_CMD_TEXT, UD_EXT_IFLAG_WANT_ACK,
                                     (uint64_t)seq, pl, pl_len);
    if (rc == UD_OK) {
        br->input_text_sent++;
        rc = wait_for_ack_locked(br, seq, (ack_timeout_ms > 0) ? ack_timeout_ms : 2000);
    }
    pthread_mutex_unlock(&br->mu);
    crypto_wipe(pl, pl_len);
    return rc;
}

bool ud_uitest_bridge_is_screen_off(const char *sysfs_root)
{
    const char *root = (sysfs_root != NULL && sysfs_root[0] != '\0') ? sysfs_root : "/sys";
    static const char *const k_paths[2] = {
        "class/backlight/panel0-backlight/actual_brightness",
        "class/backlight/panel0-backlight/brightness"
    };
    for (size_t i = 0u; i < 2u; ++i) {
        char full[256];
        int n = snprintf(full, sizeof(full), "%s/%s", root, k_paths[i]);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            continue;
        }
        int fd = open(full, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        char buf[32];
        ssize_t r = read(fd, buf, sizeof(buf) - 1u);
        close(fd);
        if (r > 0) {
            buf[r] = '\0';
            char *endp = NULL;
            long long v = strtoll(buf, &endp, 10);
            if (endp != buf) {
                return (v <= 0);
            }
        }
    }
    return false;
}
