#define _GNU_SOURCE
#include "bridge_2b.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static ud_status_t connect_uds_timeout(const char *sock_path, int timeout_ms, int *out_fd)
{
    if (sock_path == NULL || sock_path[0] == '\0' || out_fd == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    *out_fd = -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    size_t plen = strlen(sock_path);
    if (plen >= sizeof(addr.sun_path)) {
        return UD_ERR_BOUNDS;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return UD_ERR_IO;
    }

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return UD_ERR_IO;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 200);
        if (prc <= 0) {
            close(fd);
            return UD_ERR_TIMEOUT;
        }
        int so_err = 0;
        socklen_t slen = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return UD_ERR_IO;
        }
    }

    *out_fd = fd;
    return UD_OK;
}

static ud_status_t send_all_timeout(int fd, const uint8_t *buf, size_t len, int timeout_ms)
{
    uint64_t deadline_us = ud_monotonic_us() +
                           (uint64_t)(timeout_ms > 0 ? timeout_ms : 200) * 1000ULL;
    size_t sent = 0u;
    while (sent < len) {
        uint64_t now = ud_monotonic_us();
        if (now >= deadline_us) {
            return UD_ERR_TIMEOUT;
        }
        int wait_ms = ud_poll_remaining_ms(deadline_us, now);
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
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
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        sent += (size_t)n;
    }
    return UD_OK;
}

static ud_status_t recv_line_timeout(int fd, char *buf, size_t cap, int timeout_ms, size_t *out_len)
{
    uint64_t deadline_us = ud_monotonic_us() +
                           (uint64_t)(timeout_ms > 0 ? timeout_ms : 200) * 1000ULL;
    size_t got = 0u;
    while (got + 1u < cap) {
        uint64_t now = ud_monotonic_us();
        if (now >= deadline_us) {
            return UD_ERR_TIMEOUT;
        }
        int wait_ms = ud_poll_remaining_ms(deadline_us, now);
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
        char ch = '\0';
        ssize_t n = recv(fd, &ch, 1u, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        if (ch == '\n') {
            break;
        }
        buf[got++] = ch;
    }
    buf[got] = '\0';
    if (out_len != NULL) {
        *out_len = got;
    }
    return UD_OK;
}

static ud_status_t recv_exact_timeout(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    uint64_t deadline_us = ud_monotonic_us() +
                           (uint64_t)(timeout_ms > 0 ? timeout_ms : 200) * 1000ULL;
    size_t got = 0u;
    while (got < len) {
        uint64_t now = ud_monotonic_us();
        if (now >= deadline_us) {
            return UD_ERR_TIMEOUT;
        }
        int wait_ms = ud_poll_remaining_ms(deadline_us, now);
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

ud_status_t ud_bridge_2b_init(ud_bridge_2b_client_t *cli,
                              const char *sock_path,
                              int timeout_ms)
{
    if (cli == NULL || sock_path == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(cli, 0, sizeof(*cli));
    if (ud_strlcpy(cli->sock_path, sock_path, sizeof(cli->sock_path)) >= sizeof(cli->sock_path)) {
        return UD_ERR_BOUNDS;
    }
    cli->timeout_ms = (timeout_ms > 0) ? timeout_ms : 250;
    cli->available = false;
    return UD_OK;
}

bool ud_bridge_2b_probe(ud_bridge_2b_client_t *cli)
{
    if (cli == NULL || cli->sock_path[0] == '\0') {
        return false;
    }
    int fd = -1;
    if (connect_uds_timeout(cli->sock_path, cli->timeout_ms, &fd) != UD_OK) {
        cli->available = false;
        return false;
    }
    const char ping[] = "PING\n";
    char resp[32];
    size_t rlen = 0u;
    ud_status_t st = send_all_timeout(fd, (const uint8_t *)ping, sizeof(ping) - 1u, cli->timeout_ms);
    if (st == UD_OK) {
        st = recv_line_timeout(fd, resp, sizeof(resp), cli->timeout_ms, &rlen);
    }
    close(fd);
    cli->available = (st == UD_OK && strcmp(resp, "PONG") == 0);
    return cli->available;
}

ud_status_t ud_bridge_2b_commit_utf8(ud_bridge_2b_client_t *cli,
                                     const char *utf8_text,
                                     bool preserve_clipboard,
                                     char *err_buf,
                                     size_t err_cap)
{
    if (cli == NULL || utf8_text == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    size_t tlen = strnlen(utf8_text, UD_BRIDGE_2B_MAX_TEXT + 1u);
    if (tlen > UD_BRIDGE_2B_MAX_TEXT) {
        if (err_buf != NULL) {
            ud_strlcpy(err_buf, "text_too_long", err_cap);
        }
        return UD_ERR_BOUNDS;
    }

    int fd = -1;
    ud_status_t st = connect_uds_timeout(cli->sock_path, cli->timeout_ms, &fd);
    if (st != UD_OK) {
        if (err_buf != NULL) {
            ud_strlcpy(err_buf, "bridge_2b_unavailable", err_cap);
        }
        return st;
    }

    char hdr[64];
    int hlen = snprintf(hdr, sizeof(hdr), "COMMIT_UTF8 %u %zu\n",
                        preserve_clipboard ? 1u : 0u, tlen);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
        close(fd);
        return UD_ERR_BOUNDS;
    }

    st = send_all_timeout(fd, (const uint8_t *)hdr, (size_t)hlen, cli->timeout_ms);
    if (st == UD_OK && tlen > 0u) {
        st = send_all_timeout(fd, (const uint8_t *)utf8_text, tlen, cli->timeout_ms);
    }

    char resp[128];
    size_t rlen = 0u;
    if (st == UD_OK) {
        st = recv_line_timeout(fd, resp, sizeof(resp), cli->timeout_ms, &rlen);
    }
    close(fd);

    if (st != UD_OK) {
        if (err_buf != NULL) {
            ud_strlcpy(err_buf, "bridge_2b_io_error", err_cap);
        }
        return st;
    }
    if (strcmp(resp, "OK") == 0) {
        if (err_buf != NULL && err_cap > 0u) {
            err_buf[0] = '\0';
        }
        return UD_OK;
    }
    if (err_buf != NULL) {
        ud_strlcpy(err_buf, resp, err_cap);
    }
    return UD_ERR_PROTOCOL;
}

ud_status_t ud_bridge_2b_clipboard_get(ud_bridge_2b_client_t *cli,
                                       char *out_text,
                                       size_t out_cap)
{
    if (cli == NULL || out_text == NULL || out_cap == 0u) {
        return UD_ERR_INVALID_ARG;
    }
    out_text[0] = '\0';
    int fd = -1;
    ud_status_t st = connect_uds_timeout(cli->sock_path, cli->timeout_ms, &fd);
    if (st != UD_OK) {
        return st;
    }

    const char req[] = "CLIP_GET\n";
    st = send_all_timeout(fd, (const uint8_t *)req, sizeof(req) - 1u, cli->timeout_ms);
    char hdr[64];
    size_t rlen = 0u;
    if (st == UD_OK) {
        st = recv_line_timeout(fd, hdr, sizeof(hdr), cli->timeout_ms, &rlen);
    }
    if (st == UD_OK && strncmp(hdr, "OK ", 3u) == 0) {
        char *endp = NULL;
        unsigned long nbytes = strtoul(hdr + 3u, &endp, 10);
        if (endp == hdr + 3u || *endp != '\0' || nbytes >= out_cap) {
            close(fd);
            return UD_ERR_BOUNDS;
        }
        if (nbytes > 0u) {
            st = recv_exact_timeout(fd, (uint8_t *)out_text, (size_t)nbytes, cli->timeout_ms);
        }
        if (st == UD_OK) {
            out_text[nbytes] = '\0';
        }
    } else if (st == UD_OK) {
        st = UD_ERR_PROTOCOL;
    }
    close(fd);
    return st;
}

ud_status_t ud_bridge_2b_clipboard_set(ud_bridge_2b_client_t *cli,
                                       const char *utf8_text)
{
    if (cli == NULL || utf8_text == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    size_t tlen = strnlen(utf8_text, UD_BRIDGE_2B_MAX_TEXT + 1u);
    if (tlen > UD_BRIDGE_2B_MAX_TEXT) {
        return UD_ERR_BOUNDS;
    }
    int fd = -1;
    ud_status_t st = connect_uds_timeout(cli->sock_path, cli->timeout_ms, &fd);
    if (st != UD_OK) {
        return st;
    }

    char hdr[64];
    int hlen = snprintf(hdr, sizeof(hdr), "CLIP_SET %zu\n", tlen);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
        close(fd);
        return UD_ERR_BOUNDS;
    }
    st = send_all_timeout(fd, (const uint8_t *)hdr, (size_t)hlen, cli->timeout_ms);
    if (st == UD_OK && tlen > 0u) {
        st = send_all_timeout(fd, (const uint8_t *)utf8_text, tlen, cli->timeout_ms);
    }
    char resp[64];
    size_t rlen = 0u;
    if (st == UD_OK) {
        st = recv_line_timeout(fd, resp, sizeof(resp), cli->timeout_ms, &rlen);
    }
    close(fd);
    if (st != UD_OK) {
        return st;
    }
    return (strcmp(resp, "OK") == 0) ? UD_OK : UD_ERR_PROTOCOL;
}

/* ============================================================================
 * 2B HelperBridge Inverted Self-Healing IME Watchdog (<= 300 ms restore)
 * ============================================================================ */

static ud_status_t wd_persist_state(const ud_bridge_2b_watchdog_t *wd)
{
    if (wd->state_file[0] == '\0') {
        return UD_OK;
    }
    char tmp_path[120];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld",
                     wd->state_file, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return UD_ERR_BOUNDS;
    }
    ud_uds_init_umask_0077();
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return UD_ERR_IO;
    }
    char buf[256];
    int blen = snprintf(buf, sizeof(buf), "ORIG=%s\nHELPER_ACTIVE=%u\n",
                        wd->original_ime, wd->helper_active ? 1u : 0u);
    ud_status_t st = UD_OK;
    if (blen <= 0 || (size_t)blen >= sizeof(buf)) {
        st = UD_ERR_BOUNDS;
    } else {
        ssize_t wr = write(fd, buf, (size_t)blen);
        if (wr != (ssize_t)blen) {
            st = UD_ERR_IO;
        }
    }
    if (st == UD_OK) {
        (void)fsync(fd);
    }
    close(fd);
    if (st != UD_OK) {
        (void)unlink(tmp_path);
        return st;
    }
    if (rename(tmp_path, wd->state_file) != 0) {
        (void)unlink(tmp_path);
        return UD_ERR_IO;
    }
    return UD_OK;
}

static bool probe_agent_socket_alive(const char *sock_path)
{
    if (sock_path == NULL || sock_path[0] == '\0') {
        return false;
    }
    int fd = -1;
    if (connect_uds_timeout(sock_path, 40, &fd) != UD_OK) {
        return false;
    }
    close(fd);
    return true;
}

ud_status_t ud_bridge_2b_watchdog_init(ud_bridge_2b_watchdog_t *wd,
                                       const char *state_file,
                                       const char *agent_liveness_sock,
                                       const char *original_ime,
                                       const char *helper_ime)
{
    if (wd == NULL || original_ime == NULL || helper_ime == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(wd, 0, sizeof(*wd));
    if (pthread_mutex_init(&wd->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    if (state_file != NULL) {
        ud_strlcpy(wd->state_file, state_file, sizeof(wd->state_file));
    }
    if (agent_liveness_sock != NULL) {
        ud_strlcpy(wd->agent_liveness_sock, agent_liveness_sock, sizeof(wd->agent_liveness_sock));
    }
    ud_strlcpy(wd->original_ime, original_ime, sizeof(wd->original_ime));
    ud_strlcpy(wd->helper_ime, helper_ime, sizeof(wd->helper_ime));
    ud_strlcpy(wd->active_ime, original_ime, sizeof(wd->active_ime));
    wd->probe_interval_ms = UD_BRIDGE_2B_PROBE_MS;
    wd->restore_deadline_ms = UD_BRIDGE_2B_WATCHDOG_MS;
    wd->initialized = true;
    return UD_OK;
}

void ud_bridge_2b_watchdog_destroy(ud_bridge_2b_watchdog_t *wd)
{
    if (wd == NULL || !wd->initialized) {
        return;
    }
    pthread_mutex_destroy(&wd->mu);
    wd->initialized = false;
}

ud_status_t ud_bridge_2b_watchdog_activate_helper(ud_bridge_2b_watchdog_t *wd)
{
    if (wd == NULL || !wd->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&wd->mu);
    if (!probe_agent_socket_alive(wd->agent_liveness_sock)) {
        /* Fail closed: never switch IME if agent liveness socket is absent */
        pthread_mutex_unlock(&wd->mu);
        return UD_ERR_IO;
    }
    wd->helper_active = true;
    wd->restored = false;
    wd->last_alive_us = ud_monotonic_us();
    wd->restored_elapsed_ms = 0u;
    ud_status_t st = wd_persist_state(wd);
    if (st == UD_OK) {
        ud_strlcpy(wd->active_ime, wd->helper_ime, sizeof(wd->active_ime));
    } else {
        wd->helper_active = false;
    }
    pthread_mutex_unlock(&wd->mu);
    return st;
}

ud_status_t ud_bridge_2b_watchdog_tick(ud_bridge_2b_watchdog_t *wd,
                                       bool *out_restored)
{
    if (wd == NULL || !wd->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (out_restored != NULL) {
        *out_restored = false;
    }
    pthread_mutex_lock(&wd->mu);
    if (!wd->helper_active) {
        pthread_mutex_unlock(&wd->mu);
        return UD_OK;
    }
    uint64_t now = ud_monotonic_us();
    if (probe_agent_socket_alive(wd->agent_liveness_sock)) {
        wd->last_alive_us = now;
        pthread_mutex_unlock(&wd->mu);
        return UD_OK;
    }

    /* Agent unreachable (disconnect / SIGKILL): immediately restore original IME <= 300 ms */
    uint64_t elapsed_ms = (now >= wd->last_alive_us) ? ((now - wd->last_alive_us) / 1000ULL) : 0ULL;
    ud_strlcpy(wd->active_ime, wd->original_ime, sizeof(wd->active_ime));
    wd->helper_active = false;
    wd->restored = true;
    wd->restored_elapsed_ms = elapsed_ms;
    ud_status_t st = wd_persist_state(wd);
    pthread_mutex_unlock(&wd->mu);

    if (out_restored != NULL) {
        *out_restored = true;
    }
    return st;
}

ud_status_t ud_bridge_2b_watchdog_recover_after_reboot(ud_bridge_2b_watchdog_t *wd)
{
    if (wd == NULL || !wd->initialized || wd->state_file[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&wd->mu);
    int fd = open(wd->state_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        pthread_mutex_unlock(&wd->mu);
        return UD_ERR_NOT_FOUND;
    }
    char buf[256];
    ssize_t rd = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (rd <= 0) {
        pthread_mutex_unlock(&wd->mu);
        return UD_ERR_PROTOCOL;
    }
    buf[rd] = '\0';

    char orig[UD_BRIDGE_2B_IME_ID_MAX];
    orig[0] = '\0';
    bool was_active = false;

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line != NULL) {
        if (strncmp(line, "ORIG=", 5u) == 0) {
            ud_strlcpy(orig, line + 5u, sizeof(orig));
        } else if (strcmp(line, "HELPER_ACTIVE=1") == 0) {
            was_active = true;
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }

    if (orig[0] != '\0') {
        ud_strlcpy(wd->original_ime, orig, sizeof(wd->original_ime));
    }
    if (was_active && !probe_agent_socket_alive(wd->agent_liveness_sock)) {
        ud_strlcpy(wd->active_ime, wd->original_ime, sizeof(wd->active_ime));
        wd->helper_active = false;
        wd->restored = true;
        wd->restored_elapsed_ms = 1u;
        (void)wd_persist_state(wd);
    }
    pthread_mutex_unlock(&wd->mu);
    return UD_OK;
}

void ud_bridge_2b_watchdog_get_active_ime(ud_bridge_2b_watchdog_t *wd,
                                          char *out_buf,
                                          size_t out_cap)
{
    if (wd == NULL || !wd->initialized || out_buf == NULL || out_cap == 0u) {
        return;
    }
    pthread_mutex_lock(&wd->mu);
    ud_strlcpy(out_buf, wd->active_ime, out_cap);
    pthread_mutex_unlock(&wd->mu);
}

uint64_t ud_bridge_2b_watchdog_restored_ms(ud_bridge_2b_watchdog_t *wd)
{
    if (wd == NULL || !wd->initialized) {
        return 0u;
    }
    pthread_mutex_lock(&wd->mu);
    uint64_t v = wd->restored_elapsed_ms;
    pthread_mutex_unlock(&wd->mu);
    return v;
}
