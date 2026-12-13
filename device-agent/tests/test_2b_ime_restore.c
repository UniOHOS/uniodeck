#define _GNU_SOURCE
#include "agent_config.h"
#include "bridge_2b.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

typedef struct mock_2b_server {
    int listen_fd;
    atomic_int stop;
    pthread_mutex_t mu;
    char last_commit[4200];
    char clipboard[4200];
} mock_2b_server_t;

static bool srv_recv_line(int fd, char *buf, size_t cap)
{
    size_t got = 0u;
    while (got + 1u < cap) {
        char ch = '\0';
        ssize_t n = recv(fd, &ch, 1u, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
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
    return got > 0u;
}

static bool srv_recv_exact(int fd, char *buf, size_t len)
{
    size_t got = 0u;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        got += (size_t)n;
    }
    buf[len] = '\0';
    return true;
}

static void *mock_2b_thread(void *arg)
{
    mock_2b_server_t *srv = (mock_2b_server_t *)arg;
    while (atomic_load(&srv->stop) == 0) {
        struct pollfd pfd = {srv->listen_fd, POLLIN, 0};
        if (poll(&pfd, 1, 30) <= 0) {
            continue;
        }
        int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            continue;
        }
        char line[128];
        if (srv_recv_line(cfd, line, sizeof(line))) {
            if (strcmp(line, "PING") == 0) {
                (void)send(cfd, "PONG\n", 5u, MSG_NOSIGNAL);
            } else if (strncmp(line, "COMMIT_UTF8 ", 12u) == 0) {
                unsigned int preserve = 0u;
                unsigned long plen = 0ul;
                if (sscanf(line + 12u, "%u %lu", &preserve, &plen) == 2 &&
                    plen < sizeof(srv->last_commit)) {
                    (void)preserve;
                    char *body = (char *)malloc(plen + 1u);
                    if (body != NULL && srv_recv_exact(cfd, body, (size_t)plen)) {
                        pthread_mutex_lock(&srv->mu);
                        ud_strlcpy(srv->last_commit, body, sizeof(srv->last_commit));
                        pthread_mutex_unlock(&srv->mu);
                        (void)send(cfd, "OK\n", 3u, MSG_NOSIGNAL);
                    } else {
                        (void)send(cfd, "ERR short\n", 10u, MSG_NOSIGNAL);
                    }
                    free(body);
                } else {
                    (void)send(cfd, "ERR bad\n", 8u, MSG_NOSIGNAL);
                }
            } else if (strncmp(line, "CLIP_SET ", 9u) == 0) {
                unsigned long plen = 0ul;
                if (sscanf(line + 9u, "%lu", &plen) == 1 && plen < sizeof(srv->clipboard)) {
                    char *body = (char *)malloc(plen + 1u);
                    if (body != NULL && srv_recv_exact(cfd, body, (size_t)plen)) {
                        pthread_mutex_lock(&srv->mu);
                        ud_strlcpy(srv->clipboard, body, sizeof(srv->clipboard));
                        pthread_mutex_unlock(&srv->mu);
                        (void)send(cfd, "OK\n", 3u, MSG_NOSIGNAL);
                    }
                    free(body);
                }
            } else if (strcmp(line, "CLIP_GET") == 0) {
                char *clip_copy = (char *)malloc(sizeof(srv->clipboard));
                if (clip_copy != NULL) {
                    pthread_mutex_lock(&srv->mu);
                    ud_strlcpy(clip_copy, srv->clipboard, sizeof(srv->clipboard));
                    pthread_mutex_unlock(&srv->mu);
                    size_t clen = strlen(clip_copy);
                    char hdr[64];
                    int hlen = snprintf(hdr, sizeof(hdr), "OK %zu\n", clen);
                    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
                        (void)send(cfd, hdr, (size_t)hlen, MSG_NOSIGNAL);
                        if (clen > 0u) {
                            (void)send(cfd, clip_copy, clen, MSG_NOSIGNAL);
                        }
                    }
                    free(clip_copy);
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

int main(void)
{
    char dir[64], bridge_sock[96], live_sock[96], wd_state[96];
    (void)snprintf(dir, sizeof(dir), ".ud_t2b_%ld", (long)getpid());
    (void)snprintf(bridge_sock, sizeof(bridge_sock), "%s/b2b.sock", dir);
    (void)snprintf(live_sock, sizeof(live_sock), "%s/live.sock", dir);
    (void)snprintf(wd_state, sizeof(wd_state), "%s/ime.state", dir);
    CHECK(ud_uds_ensure_dir_0700(dir) == UD_OK);

    /* 1. Test 2B client UTF-8 Chinese + Emoji commit and bidirectional clipboard */
    mock_2b_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = -1;
    atomic_store(&srv.stop, 0);
    CHECK(pthread_mutex_init(&srv.mu, NULL) == 0);
    CHECK(ud_uds_listen_0600(bridge_sock, 4, &srv.listen_fd) == UD_OK);

    pthread_t th;
    CHECK(pthread_create(&th, NULL, mock_2b_thread, &srv) == 0);

    ud_bridge_2b_client_t cli;
    CHECK(ud_bridge_2b_init(&cli, bridge_sock, 500) == UD_OK);
    CHECK(ud_bridge_2b_probe(&cli));

    const char *utf8_sample = "Hello \xE4\xB8\xAD\xE6\x96\x87 \xF0\x9F\x9A\x80";
    char err_buf[64];
    CHECK(ud_bridge_2b_commit_utf8(&cli, utf8_sample, true, err_buf, sizeof(err_buf)) == UD_OK);

    char commit_snap[256];
    pthread_mutex_lock(&srv.mu);
    ud_strlcpy(commit_snap, srv.last_commit, sizeof(commit_snap));
    pthread_mutex_unlock(&srv.mu);
    CHECK(strcmp(commit_snap, utf8_sample) == 0);

    CHECK(ud_bridge_2b_clipboard_set(&cli, "clip-\xE6\xB5\x8B\xE8\xAF\x95") == UD_OK);
    char clip_out[4097];
    CHECK(ud_bridge_2b_clipboard_get(&cli, clip_out, sizeof(clip_out)) == UD_OK);
    CHECK(strcmp(clip_out, "clip-\xE6\xB5\x8B\xE8\xAF\x95") == 0);

    /* Exact 4096-byte UTF-8 boundary commit & clipboard round-trip; 4097 bytes rejected */
    char utf8_4096[4097];
    memset(utf8_4096, 'U', 4096u);
    utf8_4096[4096] = '\0';
    CHECK(ud_bridge_2b_commit_utf8(&cli, utf8_4096, true, err_buf, sizeof(err_buf)) == UD_OK);
    CHECK(ud_bridge_2b_clipboard_set(&cli, utf8_4096) == UD_OK);
    CHECK(ud_bridge_2b_clipboard_get(&cli, clip_out, sizeof(clip_out)) == UD_OK);
    CHECK(strlen(clip_out) == 4096u && memcmp(clip_out, utf8_4096, 4096u) == 0);

    char utf8_4097[4098];
    memset(utf8_4097, 'X', 4097u);
    utf8_4097[4097] = '\0';
    CHECK(ud_bridge_2b_commit_utf8(&cli, utf8_4097, true, err_buf, sizeof(err_buf)) == UD_ERR_BOUNDS);
    CHECK(ud_bridge_2b_clipboard_set(&cli, utf8_4097) == UD_ERR_BOUNDS);

    atomic_store(&srv.stop, 1);
    (void)pthread_join(th, NULL);
    pthread_mutex_destroy(&srv.mu);
    close(srv.listen_fd);
    (void)unlink(bridge_sock);

    /* 2. Test 2B inverted self-healing IME watchdog (<= 300 ms on SIGKILL + reboot recovery) */
    ud_bridge_2b_watchdog_t wd;
    CHECK(ud_bridge_2b_watchdog_init(&wd, wd_state, live_sock,
                                     "com.ohos.ime.system",
                                     "org.uniodeck.helper.ime") == UD_OK);

    /* Fail closed if agent socket is NOT running */
    CHECK(ud_bridge_2b_watchdog_activate_helper(&wd) != UD_OK);

    /* Start agent liveness socket -> activation succeeds */
    int live_fd = -1;
    CHECK(ud_uds_listen_0600(live_sock, 4, &live_fd) == UD_OK);
    CHECK(ud_bridge_2b_watchdog_activate_helper(&wd) == UD_OK);

    char active_ime[UD_BRIDGE_2B_IME_ID_MAX];
    ud_bridge_2b_watchdog_get_active_ime(&wd, active_ime, sizeof(active_ime));
    CHECK(strcmp(active_ime, "org.uniodeck.helper.ime") == 0);

    bool restored = true;
    CHECK(ud_bridge_2b_watchdog_tick(&wd, &restored) == UD_OK);
    CHECK(!restored);

    /* Simulate agent SIGKILL: close and unlink liveness socket */
    close(live_fd);
    live_fd = -1;
    (void)unlink(live_sock);

    CHECK(ud_bridge_2b_watchdog_tick(&wd, &restored) == UD_OK);
    CHECK(restored);
    ud_bridge_2b_watchdog_get_active_ime(&wd, active_ime, sizeof(active_ime));
    CHECK(strcmp(active_ime, "com.ohos.ime.system") == 0);
    CHECK(ud_bridge_2b_watchdog_restored_ms(&wd) <= UD_BRIDGE_2B_WATCHDOG_MS);
    ud_bridge_2b_watchdog_destroy(&wd);

    /* 3. Simulate device reboot while helper was still persisted as active */
    CHECK(ud_uds_listen_0600(live_sock, 4, &live_fd) == UD_OK);
    CHECK(ud_bridge_2b_watchdog_init(&wd, wd_state, live_sock,
                                     "com.ohos.ime.system",
                                     "org.uniodeck.helper.ime") == UD_OK);
    CHECK(ud_bridge_2b_watchdog_activate_helper(&wd) == UD_OK);
    ud_bridge_2b_watchdog_destroy(&wd);
    close(live_fd);
    (void)unlink(live_sock);

    /* Fresh watchdog instance after reboot reads persisted state file and restores original IME */
    ud_bridge_2b_watchdog_t wd_reboot;
    CHECK(ud_bridge_2b_watchdog_init(&wd_reboot, wd_state, live_sock,
                                     "unknown",
                                     "org.uniodeck.helper.ime") == UD_OK);
    CHECK(ud_bridge_2b_watchdog_recover_after_reboot(&wd_reboot) == UD_OK);
    ud_bridge_2b_watchdog_get_active_ime(&wd_reboot, active_ime, sizeof(active_ime));
    CHECK(strcmp(active_ime, "com.ohos.ime.system") == 0);
    ud_bridge_2b_watchdog_destroy(&wd_reboot);

    (void)unlink(wd_state);
    (void)rmdir(dir);

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_2b_ime_restore: checks=%d fail=%d\n", c, f);
    return (f == 0) ? 0 : 1;
}
