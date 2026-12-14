#define _GNU_SOURCE
#include "agent_config.h"
#include "monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_stop_flag = 0;

static void handle_term_signal(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_stop_flag, 1, memory_order_relaxed);
}

uint64_t ud_monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t ud_wall_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

ud_status_t ud_random_bytes(uint8_t *out, size_t len)
{
    if (out == NULL && len > 0u) {
        return UD_ERR_INVALID_ARG;
    }
    if (len == 0u) {
        return UD_OK;
    }
    size_t done = 0u;
    bool use_urandom = false;

    while (done < len && !use_urandom) {
        ssize_t n = getrandom(out + done, len - done, 0u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                use_urandom = true;
                break;
            }
            crypto_wipe(out, len);
            return UD_ERR_IO;
        }
        if (n == 0) {
            crypto_wipe(out, len);
            return UD_ERR_IO;
        }
        done += (size_t)n;
    }

    if (use_urandom && done < len) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            crypto_wipe(out, len);
            return UD_ERR_IO;
        }
        while (done < len) {
            ssize_t n = read(fd, out + done, len - done);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                crypto_wipe(out, len);
                return UD_ERR_IO;
            }
            if (n == 0) {
                close(fd);
                crypto_wipe(out, len);
                return UD_ERR_IO;
            }
            done += (size_t)n;
        }
        close(fd);
    }

    if (done != len) {
        crypto_wipe(out, len);
        return UD_ERR_IO;
    }
    return UD_OK;
}

void ud_config_init_defaults(ud_agent_config_t *cfg, const char *state_dir)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    const char *base = (state_dir != NULL && state_dir[0] != '\0')
                           ? state_dir
                           : "/data/local/tmp/uniodeck";
    char base_short[64];
    ud_strlcpy(base_short, base, sizeof(base_short));
    ud_strlcpy(cfg->state_dir, base_short, sizeof(cfg->state_dir));
    (void)snprintf(cfg->uds_dir, sizeof(cfg->uds_dir), "%s/run", base_short);
    (void)snprintf(cfg->uds_path, sizeof(cfg->uds_path), "%s/run/agent.sock", base_short);
    (void)snprintf(cfg->lock_path, sizeof(cfg->lock_path), "%s/agent.lock", base_short);
    (void)snprintf(cfg->tofu_path, sizeof(cfg->tofu_path), "%s/tofu.store", base_short);
    (void)snprintf(cfg->dev_tap_path, sizeof(cfg->dev_tap_path), "%s/run/tap.sock", base_short);
    const char *env_audio_tap = getenv("UNIODECK_AUDIO_TAP_SOCK");
    if (env_audio_tap != NULL) {
        cfg->audio_tap_auto_discover = false;
        if (env_audio_tap[0] != '\0' && strcmp(env_audio_tap, "none") != 0) {
            ud_strlcpy(cfg->audio_tap_path, env_audio_tap, sizeof(cfg->audio_tap_path));
        }
    } else {
        ud_strlcpy(cfg->audio_tap_path, UD_DEFAULT_AUDIO_TAP_SOCK, sizeof(cfg->audio_tap_path));
        cfg->audio_tap_auto_discover = true;
    }
    (void)snprintf(cfg->bridge_2b_path, sizeof(cfg->bridge_2b_path), "%s/run/bridge2b.sock", base_short);
    ud_strlcpy(cfg->wifi_iface, UD_DEFAULT_WIFI_IFACE, sizeof(cfg->wifi_iface));
    ud_strlcpy(cfg->device_serial, "generic-ohos-01", sizeof(cfg->device_serial));
    cfg->wifi_port = UD_DEFAULT_WIFI_PORT;
    cfg->daemonize = false;
    cfg->allow_caller_uid = false;
    cfg->enable_live_collectors = false;
    cfg->extra_allowed_uid = 0u;
}

ud_status_t ud_daemon_setup_signals(void)
{
    struct sigaction ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);

    if (sigaction(SIGHUP, &ign, NULL) != 0) {
        return UD_ERR_IO;
    }
    if (sigaction(SIGPIPE, &ign, NULL) != 0) {
        return UD_ERR_IO;
    }

    struct sigaction term;
    memset(&term, 0, sizeof(term));
    term.sa_handler = handle_term_signal;
    sigemptyset(&term.sa_mask);

    if (sigaction(SIGINT, &term, NULL) != 0) {
        return UD_ERR_IO;
    }
    if (sigaction(SIGTERM, &term, NULL) != 0) {
        return UD_ERR_IO;
    }
    return UD_OK;
}

ud_status_t ud_daemon_acquire_lock(const char *lock_path, int *out_fd)
{
    if (lock_path == NULL || lock_path[0] == '\0' || out_fd == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    *out_fd = -1;
    ud_uds_init_umask_0077();
    int fd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return (errno == ELOOP) ? UD_ERR_AUTH : UD_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        return UD_ERR_AUTH;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        close(fd);
        return (err == EWOULDBLOCK || err == EAGAIN) ? UD_ERR_BUSY : UD_ERR_IO;
    }
    char pid_buf[32];
    int n = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
    if (n > 0 && (size_t)n < sizeof(pid_buf)) {
        if (ftruncate(fd, 0) == 0) {
            (void)lseek(fd, 0, SEEK_SET);
            ssize_t wr = write(fd, pid_buf, (size_t)n);
            (void)wr;
        }
    }
    *out_fd = fd;
    return UD_OK;
}

void ud_daemon_release_lock(int *lock_fd)
{
    if (lock_fd == NULL || *lock_fd < 0) {
        return;
    }
    (void)flock(*lock_fd, LOCK_UN);
    close(*lock_fd);
    *lock_fd = -1;
}

ud_status_t ud_daemonize(const char *lock_path, int *out_lock_fd)
{
    if (out_lock_fd == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    pid_t pid = fork();
    if (pid < 0) {
        return UD_ERR_IO;
    }
    if (pid > 0) {
        _exit(0);
    }

    if (setsid() < 0) {
        return UD_ERR_IO;
    }

    ud_status_t st = ud_daemon_setup_signals();
    if (st != UD_OK) {
        return st;
    }

    if (lock_path != NULL && lock_path[0] != '\0') {
        st = ud_daemon_acquire_lock(lock_path, out_lock_fd);
        if (st != UD_OK) {
            return st;
        }
    } else {
        *out_lock_fd = -1;
    }

    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }
    }
    return UD_OK;
}

bool ud_daemon_should_stop(void)
{
    return atomic_load_explicit(&g_stop_flag, memory_order_relaxed) != 0;
}

void ud_daemon_request_stop(void)
{
    atomic_store_explicit(&g_stop_flag, 1, memory_order_relaxed);
}

void ud_daemon_reset_stop(void)
{
    atomic_store_explicit(&g_stop_flag, 0, memory_order_relaxed);
}
