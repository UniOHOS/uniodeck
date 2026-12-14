#define _GNU_SOURCE
#include "log_stream.h"
#include "monocypher.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <time.h>
#include <unistd.h>

static bool line_contains_icase(const char *line, size_t len, const char *needle)
{
    if (line == NULL || needle == NULL) {
        return false;
    }
    size_t nlen = strlen(needle);
    if (nlen == 0u || len < nlen) {
        return false;
    }
    for (size_t i = 0u; i + nlen <= len; ++i) {
        size_t j = 0u;
        while (j < nlen &&
               tolower((unsigned char)line[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static bool is_benign_hilog_init_succ(const char *line, size_t len)
{
    return line_contains_icase(line, len, "ffrt_hcs_init") &&
           line_contains_icase(line, len, "init succ");
}

static bool is_valid_ohos_date_tok(const char *s, size_t len)
{
    if (len < 3u) {
        return false;
    }
    bool saw_dash = false;
    bool saw_digit = false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isdigit(c) != 0) {
            saw_digit = true;
        } else if (c == (unsigned char)'-') {
            saw_dash = true;
        } else {
            return false;
        }
    }
    return saw_dash && saw_digit;
}

static bool is_valid_ohos_time_tok(const char *s, size_t len)
{
    if (len < 5u) {
        return false;
    }
    bool saw_colon = false;
    bool saw_digit = false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isdigit(c) != 0) {
            saw_digit = true;
        } else if (c == (unsigned char)':') {
            saw_colon = true;
        } else if (c != (unsigned char)'.') {
            return false;
        }
    }
    return saw_colon && saw_digit;
}

static bool is_all_ascii_digits(const char *s, size_t len)
{
    if (len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < len; ++i) {
        if (isdigit((unsigned char)s[i]) == 0) {
            return false;
        }
    }
    return true;
}

static bool extract_col5_level(const char *line, size_t len, char *out_ch)
{
    const char *toks[5] = {NULL, NULL, NULL, NULL, NULL};
    size_t tlens[5] = {0u, 0u, 0u, 0u, 0u};
    size_t tok_idx = 0u;
    size_t i = 0u;
    while (i < len && tok_idx < 5u) {
        while (i < len && isspace((unsigned char)line[i])) {
            i++;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && !isspace((unsigned char)line[i])) {
            i++;
        }
        toks[tok_idx] = line + start;
        tlens[tok_idx] = i - start;
        tok_idx++;
    }
    if (tok_idx < 5u || tlens[4] != 1u) {
        return false;
    }
    if (!is_valid_ohos_date_tok(toks[0], tlens[0]) ||
        !is_valid_ohos_time_tok(toks[1], tlens[1]) ||
        !is_all_ascii_digits(toks[2], tlens[2]) ||
        !is_all_ascii_digits(toks[3], tlens[3])) {
        return false;
    }
    *out_ch = toks[4][0];
    return true;
}

size_t ud_log_utf8_truncate_len(const char *s, size_t len, size_t max_len)
{
    if (s == NULL || len == 0u || max_len == 0u) {
        return 0u;
    }
    size_t lim = (len < max_len) ? len : max_len;
    size_t i = 0u;
    const uint8_t *bytes = (const uint8_t *)s;
    while (i < lim) {
        uint8_t lead = bytes[i];
        if (lead < 0x80u) { ++i; continue; }
        if (lead < 0xc2u || lead > 0xf4u) break;
        size_t width = lead < 0xe0u ? 2u : (lead < 0xf0u ? 3u : 4u);
        if (lim - i < width) break;
        uint8_t second = bytes[i + 1];
        if ((lead == 0xe0u && second < 0xa0u) || (lead == 0xedu && second >= 0xa0u) ||
            (lead == 0xf0u && second < 0x90u) || (lead == 0xf4u && second >= 0x90u)) break;
        for (size_t j = 1; j < width; ++j) {
            if ((bytes[i+j] & 0xc0u) != 0x80u) return i;
        }
        i += width;
    }
    return i;
}

uint8_t ud_log_classify_hilog_level(const char *line, size_t len)
{
    if (line == NULL || len == 0u) {
        return UD_LOG_LEVEL_INFO;
    }
    if (is_benign_hilog_init_succ(line, len)) {
        return UD_LOG_LEVEL_INFO;
    }
    char ch = '\0';
    if (extract_col5_level(line, len, &ch)) {
        switch (ch) {
        case 'F': return UD_LOG_LEVEL_FATAL;
        case 'E': return UD_LOG_LEVEL_ERROR;
        case 'W': return UD_LOG_LEVEL_WARN;
        case 'D': return UD_LOG_LEVEL_DEBUG;
        default:  return UD_LOG_LEVEL_INFO;
        }
    }
    return UD_LOG_LEVEL_INFO;
}

static bool is_ident_char(unsigned char ch)
{
    return isalnum(ch) != 0 || ch == (unsigned char)'_';
}

static bool line_contains_word_prefix_icase(const char *line, size_t len, const char *needle)
{
    if (line == NULL || needle == NULL) {
        return false;
    }
    size_t nlen = strlen(needle);
    if (nlen == 0u || len < nlen) {
        return false;
    }
    for (size_t i = 0u; i + nlen <= len; ++i) {
        if (i > 0u && is_ident_char((unsigned char)line[i - 1u])) {
            continue;
        }
        size_t j = 0u;
        while (j < nlen &&
               tolower((unsigned char)line[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static uint8_t classify_kmsg_keywords(const char *line, size_t len)
{
    if (line_contains_icase(line, len, "Kernel panic") ||
        line_contains_word_prefix_icase(line, len, "BUG:") ||
        line_contains_word_prefix_icase(line, len, "Oops:") ||
        line_contains_icase(line, len, "Unable to handle kernel") ||
        line_contains_icase(line, len, "watchdog timeout") ||
        line_contains_icase(line, len, "hung_task")) {
        return UD_LOG_LEVEL_FATAL;
    }
    if (line_contains_icase(line, len, "[DPU-E]") ||
        line_contains_icase(line, len, "underflow") ||
        line_contains_icase(line, len, "need_restart_dpu_display") ||
        line_contains_icase(line, len, "dsi_tmg_te_det") ||
        line_contains_icase(line, len, "fence wait failed") ||
        line_contains_word_prefix_icase(line, len, "ERR:")) {
        return UD_LOG_LEVEL_ERROR;
    }
    return UD_LOG_LEVEL_INFO;
}

static bool line_has_syslog_prio(const char *line, size_t len, char digit)
{
    if (line == NULL || len < 3u) {
        return false;
    }
    for (size_t i = 0u; i + 3u <= len; ++i) {
        if (line[i] == '<' && line[i + 1u] == digit && line[i + 2u] == '>') {
            if (i == 0u || !is_ident_char((unsigned char)line[i - 1u])) {
                return true;
            }
        }
    }
    return false;
}

uint8_t ud_log_classify_kmsg_level(const char *line, size_t len)
{
    if (line == NULL || len == 0u) {
        return UD_LOG_LEVEL_INFO;
    }
    if (line_contains_word_prefix_icase(line, len, "avc:")) {
        return UD_LOG_LEVEL_WARN;
    }
    /* Priority 1: syslog angle-bracket level (<0>..<2> FATAL, <3> ERROR, <4>/<5> WARN, <7> DEBUG). */
    if (line_has_syslog_prio(line, len, '0') ||
        line_has_syslog_prio(line, len, '1') ||
        line_has_syslog_prio(line, len, '2')) {
        return UD_LOG_LEVEL_FATAL;
    }
    if (line_has_syslog_prio(line, len, '3')) {
        return UD_LOG_LEVEL_ERROR;
    }
    if (line_has_syslog_prio(line, len, '4') ||
        line_has_syslog_prio(line, len, '5')) {
        return UD_LOG_LEVEL_WARN;
    }
    if (line_has_syslog_prio(line, len, '7')) {
        return UD_LOG_LEVEL_DEBUG;
    }
    /* Priority 2: OHOS `hilog -t kmsg` standard 5th-column single-letter severity. */
    char col5 = '\0';
    if (extract_col5_level(line, len, &col5)) {
        switch (col5) {
        case 'F': return UD_LOG_LEVEL_FATAL;
        case 'E': return UD_LOG_LEVEL_ERROR;
        case 'W': return UD_LOG_LEVEL_WARN;
        case 'D': return UD_LOG_LEVEL_DEBUG;
        case 'I': return classify_kmsg_keywords(line, len);
        default:  break;
        }
    }
    /* Priority 3: high-risk kernel keyword fallback. */
    return classify_kmsg_keywords(line, len);
}

void ud_log_classify_line(bool is_kmsg,
                          const char *line,
                          size_t len,
                          uint8_t *out_source_id,
                          uint8_t *out_level)
{
    uint8_t src_id = is_kmsg ? UD_LOG_SRC_KMSG : UD_LOG_SRC_HILOG;
    uint8_t lvl = is_kmsg ? ud_log_classify_kmsg_level(line, len)
                          : ud_log_classify_hilog_level(line, len);
    if (is_kmsg && line_contains_word_prefix_icase(line, len, "avc:")) {
        src_id = UD_LOG_SRC_AVC;
        lvl = UD_LOG_LEVEL_WARN;
    }
    if (out_source_id != NULL) {
        *out_source_id = src_id;
    }
    if (out_level != NULL) {
        *out_level = lvl;
    }
}

uint64_t ud_log_stream_backoff_us(uint32_t step)
{
    if (step == 0u) {
        return UD_LOG_STREAM_BACKOFF_1_US;
    }
    if (step == 1u) {
        return UD_LOG_STREAM_BACKOFF_2_US;
    }
    return UD_LOG_STREAM_BACKOFF_3_US;
}

static ud_status_t configure_fd_nonblock_cloexec(int fd)
{
    if (fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0) {
        return UD_ERR_IO;
    }
    if ((fd_flags & FD_CLOEXEC) == 0) {
        if (fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) != 0) {
            return UD_ERR_IO;
        }
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) {
        return UD_ERR_IO;
    }
    if ((fl & O_NONBLOCK) == 0) {
        if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
            return UD_ERR_IO;
        }
    }
    return UD_OK;
}

static bool parse_env_cmd(ud_log_stream_t *s, const char *env_val)
{
    if (s == NULL || env_val == NULL || env_val[0] == '\0') {
        return false;
    }
    size_t argc = 0u;
    const char *p = env_val;
    while (*p != '\0' && argc < UD_LOG_STREAM_MAX_ARGS) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        size_t tlen = (size_t)(p - start);
        if (tlen >= UD_LOG_STREAM_ARG_CAP) {
            tlen = UD_LOG_STREAM_ARG_CAP - 1u;
        }
        memcpy(s->cmd_args[argc], start, tlen);
        s->cmd_args[argc][tlen] = '\0';
        argc++;
    }
    if (argc == 0u) {
        return false;
    }
    ud_strlcpy(s->cmd_bin, s->cmd_args[0], sizeof(s->cmd_bin));
    s->cmd_argc = argc;
    return true;
}

static void set_default_cmd(ud_log_stream_t *s, bool is_kmsg)
{
    const char *env_val = getenv(is_kmsg ? "UNIODECK_KMSG_CMD" : "UNIODECK_HILOG_CMD");
    if (env_val != NULL && parse_env_cmd(s, env_val)) {
        return;
    }
    ud_strlcpy(s->cmd_bin, "/system/bin/hilog", sizeof(s->cmd_bin));
    ud_strlcpy(s->cmd_args[0], "/system/bin/hilog", sizeof(s->cmd_args[0]));
    if (is_kmsg) {
        ud_strlcpy(s->cmd_args[1], "-t", sizeof(s->cmd_args[1]));
        ud_strlcpy(s->cmd_args[2], "kmsg", sizeof(s->cmd_args[2]));
        s->cmd_argc = 3u;
    } else {
        s->cmd_argc = 1u;
    }
}

ud_status_t ud_log_stream_init(ud_log_stream_t *s, bool is_kmsg)
{
    if (s == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(s, 0, sizeof(*s));
    s->is_kmsg = is_kmsg;
    s->fd = -1;
    s->child_pid = -1;
    s->max_line_bytes = UD_LOG_STREAM_DEFAULT_MAX_LINE;

    s->rx_buf = (uint8_t *)malloc(UD_LOG_STREAM_RX_BUF_CAP);
    s->line_buf = (char *)malloc(s->max_line_bytes + 1u);
    if (s->rx_buf == NULL || s->line_buf == NULL) {
        free(s->rx_buf);
        free(s->line_buf);
        s->rx_buf = NULL;
        s->line_buf = NULL;
        return UD_ERR_IO;
    }
    s->rx_cap = UD_LOG_STREAM_RX_BUF_CAP;
    s->line_cap = s->max_line_bytes + 1u;
    set_default_cmd(s, is_kmsg);
    s->initialized = true;
    return UD_OK;
}

static void terminate_and_reap_child(pid_t pid)
{
    if (pid <= 0) {
        return;
    }
    /* Pin the group leader until after the final group signal, even after early exit. */
    uint64_t deadline = ud_monotonic_us() + UD_LOG_STREAM_STOP_WAIT_US;
    bool signalled = false;
    for (;;) {
        siginfo_t info = {0};
        if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) != 0) {
            if (errno == EINTR) continue;
            return; /* no longer our child */
        }
        if (!signalled) {
            (void)kill(-pid, SIGTERM);
            (void)kill(pid, SIGTERM);
            signalled = true;
        }
        if (info.si_pid == pid || ud_monotonic_us() >= deadline) break;
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, NULL);
    }
    (void)kill(-pid, SIGKILL);
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

void ud_log_stream_stop(ud_log_stream_t *s)
{
    if (s == NULL) {
        return;
    }
    if (s->fd >= 0) {
        if (s->owns_fd) {
            close(s->fd);
        }
        s->fd = -1;
    }
    s->owns_fd = false;
    s->external_fd = false;

    if (s->child_pid > 0) {
        pid_t pid = s->child_pid;
        s->child_pid = -1;
        terminate_and_reap_child(pid);
    }

    if (s->rx_buf != NULL && s->rx_cap > 0u) {
        crypto_wipe(s->rx_buf, s->rx_cap);
    }
    s->rx_head = 0u;
    s->rx_len = 0u;
    if (s->line_buf != NULL && s->line_cap > 0u) {
        crypto_wipe(s->line_buf, s->line_cap);
    }
    s->line_len = 0u;
    s->dropping_oversized = false;
    s->started_us = 0u;
    s->next_spawn_us = 0u;
    s->backoff_step = 0u;
}

void ud_log_stream_destroy(ud_log_stream_t *s)
{
    if (s == NULL) {
        return;
    }
    ud_log_stream_stop(s);
    if (s->rx_buf != NULL) {
        free(s->rx_buf);
        s->rx_buf = NULL;
    }
    if (s->line_buf != NULL) {
        free(s->line_buf);
        s->line_buf = NULL;
    }
    s->rx_cap = 0u;
    s->line_cap = 0u;
    s->initialized = false;
}

ud_status_t ud_log_stream_set_cmd(ud_log_stream_t *s,
                                  const char *bin_path,
                                  const char *const *argv)
{
    if (s == NULL || !s->initialized || bin_path == NULL || bin_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    ud_log_stream_stop(s);
    ud_strlcpy(s->cmd_bin, bin_path, sizeof(s->cmd_bin));
    s->cmd_argc = 0u;

    if (argv == NULL || argv[0] == NULL) {
        ud_strlcpy(s->cmd_args[0], bin_path, sizeof(s->cmd_args[0]));
        s->cmd_argc = 1u;
    } else {
        while (s->cmd_argc < UD_LOG_STREAM_MAX_ARGS && argv[s->cmd_argc] != NULL) {
            ud_strlcpy(s->cmd_args[s->cmd_argc],
                       argv[s->cmd_argc],
                       sizeof(s->cmd_args[s->cmd_argc]));
            s->cmd_argc++;
        }
    }
    s->next_spawn_us = 0u;
    s->backoff_step = 0u;
    return UD_OK;
}

ud_status_t ud_log_stream_set_max_line_bytes(ud_log_stream_t *s, size_t max_bytes)
{
    if (s == NULL || !s->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (max_bytes < 16u) {
        max_bytes = 16u;
    }
    if (max_bytes > UD_MAX_LOG_TEXT) {
        max_bytes = UD_MAX_LOG_TEXT;
    }
    char *nbuf = (char *)malloc(max_bytes + 1u);
    if (nbuf == NULL) {
        return UD_ERR_IO;
    }
    if (s->line_buf != NULL) {
        crypto_wipe(s->line_buf, s->line_cap);
        free(s->line_buf);
    }
    s->line_buf = nbuf;
    s->line_cap = max_bytes + 1u;
    s->max_line_bytes = max_bytes;
    s->line_len = 0u;
    s->dropping_oversized = false;
    return UD_OK;
}

ud_status_t ud_log_stream_attach_fd(ud_log_stream_t *s, int fd, bool take_ownership)
{
    if (s == NULL || !s->initialized || fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    ud_log_stream_stop(s);
    ud_status_t st = configure_fd_nonblock_cloexec(fd);
    if (st != UD_OK) {
        return st;
    }
    s->fd = fd;
    s->owns_fd = take_ownership;
    s->external_fd = true;
    s->child_pid = -1;
    s->next_spawn_us = 0u;
    s->backoff_step = 0u;
    return UD_OK;
}

static void schedule_backoff(ud_log_stream_t *s, uint64_t now_us)
{
    if (s->started_us > 0u && now_us >= s->started_us &&
        (now_us - s->started_us) >= UD_LOG_STREAM_STABLE_US) {
        s->backoff_step = 0u;
    }
    uint64_t wait_us = ud_log_stream_backoff_us(s->backoff_step);
    s->next_spawn_us = now_us + wait_us;
    if (s->backoff_step < 2u) {
        s->backoff_step++;
    }
    s->started_us = 0u;
}

ud_status_t ud_log_stream_ensure_started(ud_log_stream_t *s, uint64_t now_us)
{
    if (s == NULL || !s->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (s->fd >= 0) {
        return UD_OK;
    }
    if (s->external_fd) {
        return UD_ERR_EMPTY;
    }
    if (s->next_spawn_us > 0u && now_us < s->next_spawn_us) {
        return UD_ERR_BUSY;
    }
    if (s->cmd_bin[0] == '\0' || s->cmd_argc == 0u || access(s->cmd_bin, X_OK) != 0) {
        schedule_backoff(s, now_us);
        return UD_ERR_UNSUPPORTED;
    }

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        schedule_backoff(s, now_us);
        return UD_ERR_IO;
    }
    if (configure_fd_nonblock_cloexec(pfd[0]) != UD_OK) {
        close(pfd[0]);
        close(pfd[1]);
        schedule_backoff(s, now_us);
        return UD_ERR_IO;
    }

    char *argv_exec[UD_LOG_STREAM_MAX_ARGS + 1u];
    for (size_t i = 0u; i < s->cmd_argc && i < UD_LOG_STREAM_MAX_ARGS; ++i) {
        argv_exec[i] = s->cmd_args[i];
    }
    argv_exec[s->cmd_argc] = NULL;

    static char k_env_path[] = "PATH=/system/bin:/vendor/bin:/usr/bin:/bin";
    char *const envp[] = {k_env_path, NULL};

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        schedule_backoff(s, now_us);
        return UD_ERR_IO;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (setpgid(0, 0) < 0) _exit(126);
#ifdef __linux__
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
#endif
        (void)signal(SIGPIPE, SIG_DFL);
        (void)signal(SIGTERM, SIG_DFL);
        (void)signal(SIGINT, SIG_DFL);
        (void)signal(SIGHUP, SIG_DFL);

        /* Move pipe write end onto STDOUT_FILENO first so /dev/null dup2 never clobbers it. */
        if (pfd[1] != STDOUT_FILENO) {
            (void)dup2(pfd[1], STDOUT_FILENO);
            if (pfd[1] > STDERR_FILENO) {
                close(pfd[1]);
            }
        } else {
            int fdf = fcntl(STDOUT_FILENO, F_GETFD, 0);
            if (fdf >= 0) {
                (void)fcntl(STDOUT_FILENO, F_SETFD, fdf & ~FD_CLOEXEC);
            }
        }

        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            if (dn != STDIN_FILENO) {
                (void)dup2(dn, STDIN_FILENO);
            }
            if (dn != STDERR_FILENO) {
                (void)dup2(dn, STDERR_FILENO);
            }
            if (dn > STDERR_FILENO) {
                close(dn);
            }
        }
        execve(s->cmd_bin, argv_exec, envp);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    s->fd = pfd[0];
    s->owns_fd = true;
    s->external_fd = false;
    s->child_pid = pid;
    s->started_us = now_us;
    s->next_spawn_us = 0u;
    s->rx_head = 0u;
    s->rx_len = 0u;
    s->line_len = 0u;
    s->dropping_oversized = false;
    if (s->spawn_count > 0u) {
        s->restart_count++;
    }
    s->spawn_count++;
    return UD_OK;
}

bool ud_log_stream_is_running(const ud_log_stream_t *s)
{
    return (s != NULL && s->initialized && (s->fd >= 0 || s->child_pid > 0));
}

bool ud_log_stream_has_pending(const ud_log_stream_t *s)
{
    return (s != NULL && s->initialized && s->rx_len > 0u);
}

static bool emit_accumulated_line(ud_log_stream_t *s,
                                  ud_log_stream_line_cb_t cb,
                                  void *user_ctx)
{
    size_t len = s->line_len;
    bool was_oversized = s->dropping_oversized;
    s->line_len = 0u;
    s->dropping_oversized = false;

    if (!was_oversized) {
        while (len > 0u && s->line_buf[len - 1u] == '\r') {
            len--;
        }
    }
    while (len > 0u && s->line_buf[len - 1u] == '\0') {
        len--;
    }
    size_t valid = ud_log_utf8_truncate_len(s->line_buf, len, s->max_line_bytes);
    if (valid < len) {
        if (!was_oversized) {
            s->invalid_utf8_count++;
            s->lines_truncated++;
        }
        if (valid == 0u) s->dropped_decode_count++;
        len = valid;
    }
    if (len == 0u) {
        return false;
    }
    s->line_buf[len] = '\0';

    uint8_t src_id = UD_LOG_SRC_HILOG;
    uint8_t lvl = UD_LOG_LEVEL_INFO;
    ud_log_classify_line(s->is_kmsg, s->line_buf, len, &src_id, &lvl);

    s->lines_emitted++;
    if (cb != NULL) {
        cb(src_id, lvl, s->line_buf, len, user_ctx);
    }
    return true;
}

static size_t drain_rx_buffer(ud_log_stream_t *s,
                              size_t max_lines,
                              size_t emitted_so_far,
                              ud_log_stream_line_cb_t cb,
                              void *user_ctx)
{
    size_t emitted = emitted_so_far;
    while (s->rx_len > 0u && emitted < max_lines) {
        const uint8_t *cur = s->rx_buf + s->rx_head;
        const uint8_t *nl = (const uint8_t *)memchr(cur, '\n', s->rx_len);
        size_t raw_chunk_len = (nl != NULL) ? (size_t)(nl - cur) : s->rx_len;
        size_t chunk_len = raw_chunk_len;
        if (nl != NULL) {
            while (chunk_len > 0u && cur[chunk_len - 1u] == '\r') {
                chunk_len--;
            }
        }

        if (!s->dropping_oversized && chunk_len > 0u) {
            size_t avail = s->max_line_bytes - s->line_len;
            if (chunk_len <= avail) {
                memcpy(s->line_buf + s->line_len, cur, chunk_len);
                s->line_len += chunk_len;
            } else {
                if (avail > 0u) {
                    memcpy(s->line_buf + s->line_len, cur, avail);
                    s->line_len += avail;
                }
                s->dropping_oversized = true;
                s->lines_truncated++;
            }
        }

        if (nl != NULL) {
            size_t consume = raw_chunk_len + 1u;
            s->rx_head += consume;
            s->rx_len -= consume;
            if (s->rx_len == 0u) {
                s->rx_head = 0u;
            }
            if (emit_accumulated_line(s, cb, user_ctx)) {
                emitted++;
            }
        } else {
            s->rx_head = 0u;
            s->rx_len = 0u;
        }
    }
    return emitted;
}

static void handle_stream_eof(ud_log_stream_t *s, uint64_t now_us)
{
    bool was_external = s->external_fd;
    if (s->fd >= 0) {
        if (s->owns_fd) {
            close(s->fd);
        }
        s->fd = -1;
    }
    s->owns_fd = false;

    if (s->child_pid > 0) {
        pid_t pid = s->child_pid;
        s->child_pid = -1;
        terminate_and_reap_child(pid);
    }

    if (!was_external) {
        schedule_backoff(s, now_us);
    }
}

ud_status_t ud_log_stream_drain(ud_log_stream_t *s,
                                uint64_t now_us,
                                size_t max_lines,
                                ud_log_stream_line_cb_t cb,
                                void *user_ctx,
                                size_t *out_emitted)
{
    if (out_emitted != NULL) {
        *out_emitted = 0u;
    }
    if (s == NULL || !s->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    if (max_lines == 0u) {
        return UD_OK;
    }

    size_t emitted = 0u;
    if (s->rx_len > 0u) {
        emitted = drain_rx_buffer(s, max_lines, emitted, cb, user_ctx);
    }

    size_t reads_done = 0u;
    while (emitted < max_lines && s->fd >= 0 && reads_done < UD_LOG_STREAM_MAX_READS_PER_DRAIN) {
        /* Invariant: rx_len == 0 whenever we enter read(). */
        s->rx_head = 0u;
        s->rx_len = 0u;

        ssize_t n = read(s->fd, s->rx_buf, s->rx_cap);
        if (n > 0) {
            reads_done++;
            s->rx_len = (size_t)n;
            emitted = drain_rx_buffer(s, max_lines, emitted, cb, user_ctx);
            continue;
        }
        if (n == 0) {
            if (s->line_len > 0u) s->incomplete++;
            /* EOF: flush any trailing partial line without newline. */
            if (s->line_len > 0u && emit_accumulated_line(s, cb, user_ctx)) {
                emitted++;
            }
            handle_stream_eof(s, now_us);
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        if (s->line_len > 0u) s->incomplete++;
        /* Fatal read error: flush partial line, close, reap, schedule backoff. */
        if (s->line_len > 0u && emit_accumulated_line(s, cb, user_ctx)) {
            emitted++;
        }
        handle_stream_eof(s, now_us);
        break;
    }

    if (out_emitted != NULL) {
        *out_emitted = emitted;
    }
    return UD_OK;
}
