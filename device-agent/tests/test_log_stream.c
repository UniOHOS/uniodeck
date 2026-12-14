#define _GNU_SOURCE
#include "agent_config.h"
#include "dev_tap_ingest.h"
#include "log_stream.h"
#include "proto_mux.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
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

static void *tsan_warmup_fn(void *arg)
{
    (void)arg;
    return NULL;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (d == NULL) {
        return -1;
    }
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static bool write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool is_valid_utf8(const char *s, size_t len)
{
    size_t i = 0u;
    while (i < len) {
        uint8_t b0 = (uint8_t)s[i];
        if ((b0 & 0x80u) == 0u) {
            i += 1u;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1u >= len || (((uint8_t)s[i + 1u]) & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2u;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2u >= len ||
                (((uint8_t)s[i + 1u]) & 0xC0u) != 0x80u ||
                (((uint8_t)s[i + 2u]) & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3u;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3u >= len ||
                (((uint8_t)s[i + 1u]) & 0xC0u) != 0x80u ||
                (((uint8_t)s[i + 2u]) & 0xC0u) != 0x80u ||
                (((uint8_t)s[i + 3u]) & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4u;
        } else {
            return false;
        }
    }
    return true;
}

typedef struct burst_verify_ctx {
    size_t count;
    size_t expected_next;
    size_t mismatches;
    uint8_t last_src;
    uint8_t last_lvl;
} burst_verify_ctx_t;

static void on_burst_line(uint8_t source_id,
                          uint8_t level,
                          const char *line,
                          size_t line_len,
                          void *user_ctx)
{
    burst_verify_ctx_t *ctx = (burst_verify_ctx_t *)user_ctx;
    char expect[128];
    int elen = snprintf(expect, sizeof(expect),
                        "12-13 18:01:22.%03zu  2420  3554 W C05320/CamPipe: burst_seq=%05zu payload=ok",
                        ctx->expected_next % 1000u,
                        ctx->expected_next);
    if (elen <= 0 || (size_t)elen != line_len || memcmp(line, expect, line_len) != 0) {
        ctx->mismatches++;
    }
    ctx->count++;
    ctx->expected_next++;
    ctx->last_src = source_id;
    ctx->last_lvl = level;
}

typedef struct pipe_writer_arg {
    int wr_fd;
    size_t total_lines;
} pipe_writer_arg_t;

static void *pipe_burst_writer_thread(void *arg)
{
    pipe_writer_arg_t *wa = (pipe_writer_arg_t *)arg;
    static const size_t k_splits[] = {1u, 7u, 13u, 31u, 53u, 117u, 512u};
    char line[160];

    for (size_t i = 0u; i < wa->total_lines; ++i) {
        int n = snprintf(line, sizeof(line),
                         "12-13 18:01:22.%03zu  2420  3554 W C05320/CamPipe: burst_seq=%05zu payload=ok\n",
                         i % 1000u,
                         i);
        if (n <= 0) {
            break;
        }
        size_t len = (size_t)n;
        size_t off = 0u;
        size_t step = k_splits[i % (sizeof(k_splits) / sizeof(k_splits[0]))];
        while (off < len) {
            size_t take = len - off;
            if (take > step) {
                take = step;
            }
            if (!write_all_fd(wa->wr_fd, line + off, take)) {
                close(wa->wr_fd);
                return NULL;
            }
            off += take;
        }
    }
    close(wa->wr_fd);
    return NULL;
}

static void test_pipe_burst_2000_zero_drop_and_partial_reads(void)
{
    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_CLOEXEC) == 0);
    if (pfd[0] < 0) {
        return;
    }

    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    CHECK(ud_log_stream_attach_fd(&s, pfd[0], true) == UD_OK);

    /* Verify O_NONBLOCK and FD_CLOEXEC were enforced on attached fd. */
    int fl = fcntl(pfd[0], F_GETFL, 0);
    int fdf = fcntl(pfd[0], F_GETFD, 0);
    CHECK(fl >= 0 && (fl & O_NONBLOCK) != 0);
    CHECK(fdf >= 0 && (fdf & FD_CLOEXEC) != 0);

    pipe_writer_arg_t warg = {pfd[1], 2000u};
    pthread_t wr_th;
    CHECK(pthread_create(&wr_th, NULL, pipe_burst_writer_thread, &warg) == 0);

    burst_verify_ctx_t vctx;
    memset(&vctx, 0, sizeof(vctx));

    uint64_t deadline = ud_monotonic_us() + 5000000ULL;
    size_t max_single_batch = 0u;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, ud_monotonic_us(), UD_LOG_STREAM_BATCH_CAP,
                                  on_burst_line, &vctx, &got) == UD_OK);
        if (got > max_single_batch) {
            max_single_batch = got;
        }
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 1000000L}; /* 1 ms */
            (void)nanosleep(&ts, NULL);
        }
    }

    (void)pthread_join(wr_th, NULL);

    CHECK(vctx.count == 2000u);
    CHECK(vctx.mismatches == 0u);
    CHECK(vctx.last_src == UD_LOG_SRC_HILOG);
    CHECK(vctx.last_lvl == UD_LOG_LEVEL_WARN);
    CHECK(max_single_batch <= UD_LOG_STREAM_BATCH_CAP);
    CHECK(s.lines_emitted == 2000u);
    CHECK(!ud_log_stream_is_running(&s));

    ud_log_stream_destroy(&s);
}

typedef struct capture_lines_ctx {
    char lines[8][128];
    size_t lens[8];
    uint8_t srcs[8];
    uint8_t lvls[8];
    size_t count;
} capture_lines_ctx_t;

static void on_capture_line(uint8_t source_id,
                            uint8_t level,
                            const char *line,
                            size_t line_len,
                            void *user_ctx)
{
    capture_lines_ctx_t *ctx = (capture_lines_ctx_t *)user_ctx;
    if (ctx->count < 8u) {
        size_t copy = (line_len < sizeof(ctx->lines[0]) - 1u)
                          ? line_len
                          : (sizeof(ctx->lines[0]) - 1u);
        memcpy(ctx->lines[ctx->count], line, copy);
        ctx->lines[ctx->count][copy] = '\0';
        ctx->lens[ctx->count] = line_len;
        ctx->srcs[ctx->count] = source_id;
        ctx->lvls[ctx->count] = level;
    }
    ctx->count++;
}

static void test_utf8_oversized_truncation_and_next_line_intact(void)
{
    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_CLOEXEC) == 0);
    if (pfd[0] < 0) {
        return;
    }

    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    /* Set max_line_bytes = 20 so 3-byte Chinese and 4-byte emoji cross exact cut boundaries. */
    CHECK(ud_log_stream_set_max_line_bytes(&s, 20u) == UD_OK);
    CHECK(ud_log_stream_attach_fd(&s, pfd[0], true) == UD_OK);

    /* Line 1: 18 ASCII + 3-byte Chinese char '中' (0xE4 0xB8 0xAD) + extra -> cut at 20 -> must trim to 18! */
    const char *l1 = "0123456789abcdefAB\xE4\xB8\xAD""OVERFLOW_TAIL_IGNORED\r\n";
    /* Line 2: 17 ASCII + 4-byte emoji (0xF0 0x9F 0x9A 0x80) + extra -> cut at 20 -> must trim to 17! */
    const char *l2 = "0123456789abcdefA\xF0\x9F\x9A\x80""MORE_OVERFLOW\n";
    /* Line 3: exact max_line_bytes (20) + \r\n MUST NOT be flagged as truncated! */
    const char *l3 = "0123456789abcdefghij\r\n";
    /* Line 4: normal short line without trailing newline at EOF */
    const char *l4 = "intact_after_big";

    CHECK(write_all_fd(pfd[1], l1, strlen(l1)));
    CHECK(write_all_fd(pfd[1], l2, strlen(l2)));
    CHECK(write_all_fd(pfd[1], l3, strlen(l3)));
    CHECK(write_all_fd(pfd[1], l4, strlen(l4)));
    close(pfd[1]);

    capture_lines_ctx_t cctx;
    memset(&cctx, 0, sizeof(cctx));
    size_t got = 0u;
    CHECK(ud_log_stream_drain(&s, ud_monotonic_us(), 16u, on_capture_line, &cctx, &got) == UD_OK);
    CHECK(got == 4u);
    CHECK(cctx.count == 4u);
    CHECK(s.lines_truncated == 2u);
    CHECK(s.incomplete == 1u);

    CHECK(cctx.lens[0] == 18u);
    CHECK(is_valid_utf8(cctx.lines[0], cctx.lens[0]));
    CHECK(strcmp(cctx.lines[0], "0123456789abcdefAB") == 0);

    CHECK(cctx.lens[1] == 17u);
    CHECK(is_valid_utf8(cctx.lines[1], cctx.lens[1]));
    CHECK(strcmp(cctx.lines[1], "0123456789abcdefA") == 0);

    CHECK(cctx.lens[2] == 20u);
    CHECK(strcmp(cctx.lines[2], "0123456789abcdefghij") == 0);

    CHECK(cctx.lens[3] == strlen(l4));
    CHECK(strcmp(cctx.lines[3], "intact_after_big") == 0);

    ud_log_stream_destroy(&s);
}

static void test_incomplete_sequences(void)
{
    int fds[2];
    CHECK(pipe(fds) == 0);
    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    CHECK(ud_log_stream_attach_fd(&s, fds[0], true) == UD_OK);
    const char data[] = "\xed\xa0\x80\nvalid\nlast\xf0\x9f";
    CHECK(write_all_fd(fds[1], data, sizeof(data)-1));
    close(fds[1]);
    size_t got = 0;
    capture_lines_ctx_t ctx = {0};
    CHECK(ud_log_stream_drain(&s, ud_monotonic_us(), 4, on_capture_line, &ctx, &got) == UD_OK);
    CHECK(got == 2 && strcmp(ctx.lines[1], "last") == 0);
    CHECK(s.incomplete == 1 && s.invalid_utf8_count == 2 && s.dropped_decode_count == 1);
    ud_log_stream_destroy(&s);
}

static void *blank_flood_writer_thread(void *arg)
{
    int wr_fd = *(int *)arg;
    char zeros[4096];
    memset(zeros, '\n', sizeof(zeros));
    for (int i = 0; i < 32; ++i) { /* 128 KiB continuous blank lines */
        if (!write_all_fd(wr_fd, zeros, sizeof(zeros))) {
            break;
        }
    }
    close(wr_fd);
    return NULL;
}

static void test_bounded_reads_prevent_blank_flood_starvation(void)
{
    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_CLOEXEC) == 0);
    if (pfd[0] < 0) {
        return;
    }
    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    CHECK(ud_log_stream_attach_fd(&s, pfd[0], true) == UD_OK);

    int wr_fd = pfd[1];
    pthread_t th;
    CHECK(pthread_create(&th, NULL, blank_flood_writer_thread, &wr_fd) == 0);

    /* Single drain MUST return promptly (bounded reads_done <= 4) even under 128 KiB blank flood. */
    capture_lines_ctx_t cctx;
    memset(&cctx, 0, sizeof(cctx));
    size_t got = 0u;
    uint64_t t0 = ud_monotonic_us();
    CHECK(ud_log_stream_drain(&s, t0, 16u, on_capture_line, &cctx, &got) == UD_OK);
    CHECK(got == 0u);
    CHECK(cctx.count == 0u);
    CHECK((ud_monotonic_us() - t0) < 500000ULL);

    ud_log_stream_destroy(&s);
    (void)pthread_join(th, NULL);
}

static bool write_exec_script(const char *path, const char *body)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) {
        return false;
    }
    bool ok = write_all_fd(fd, body, strlen(body));
    close(fd);
    return ok && chmod(path, 0700) == 0;
}

static void test_child_script_2000_burst_backoff_and_reap(const char *work_dir)
{
    /* 1. Fake script emitting 2000 burst lines via real child pipe -> 100% zero drop. */
    char burst_script[512];
    (void)snprintf(burst_script, sizeof(burst_script), "%s/fake_hilog_burst.sh", work_dir);
    CHECK(write_exec_script(
        burst_script,
        "#!/bin/sh\n"
        "i=0\n"
        "while [ \"$i\" -lt 2000 ]; do\n"
        "  printf '12-13 18:01:22.%03d  2420  3554 W C05320/CamPipe: burst_seq=%05d payload=ok\\n' $((i % 1000)) \"$i\"\n"
        "  i=$((i + 1))\n"
        "done\n"));

    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    const char *argv_burst[] = {burst_script, NULL};
    CHECK(ud_log_stream_set_cmd(&s, burst_script, argv_burst) == UD_OK);

    uint64_t t0 = 1000000ULL;
    CHECK(ud_log_stream_ensure_started(&s, t0) == UD_OK);
    CHECK(s.spawn_count == 1u && s.child_pid > 0);
    pid_t first_pid = s.child_pid;

    burst_verify_ctx_t vctx;
    memset(&vctx, 0, sizeof(vctx));
    uint64_t wall_deadline = ud_monotonic_us() + 8000000ULL;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < wall_deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, t0 + 10000ULL, UD_LOG_STREAM_BATCH_CAP,
                                  on_burst_line, &vctx, &got) == UD_OK);
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 2000000L}; /* 2 ms */
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(vctx.count == 2000u);
    CHECK(vctx.mismatches == 0u);
    CHECK(!ud_log_stream_is_running(&s));
    /* First child must already be reaped (zero zombie). */
    int st_chk = 0;
    CHECK(waitpid(first_pid, &st_chk, WNOHANG) < 0 && errno == ECHILD);

    /* 2. Verify exponential backoff schedule: 500ms -> 2s -> 5s and self-healing restart! */
    CHECK(ud_log_stream_backoff_us(0u) == 500000ULL);
    CHECK(ud_log_stream_backoff_us(1u) == 2000000ULL);
    CHECK(ud_log_stream_backoff_us(2u) == 5000000ULL);
    CHECK(ud_log_stream_backoff_us(9u) == 5000000ULL);

    char crash_script[512];
    (void)snprintf(crash_script, sizeof(crash_script), "%s/fake_crash_hilog.sh", work_dir);
    CHECK(write_exec_script(
        crash_script,
        "#!/bin/sh\n"
        "printf '12-13 18:01:23.001  1000  1001 E C01000/Recovery: restarted_ok\\n'\n"
        "exit 1\n"));
    const char *argv_crash[] = {crash_script, NULL};
    CHECK(ud_log_stream_set_cmd(&s, crash_script, argv_crash) == UD_OK);

    uint64_t sim_now = 10000000ULL;
    CHECK(ud_log_stream_ensure_started(&s, sim_now) == UD_OK);
    capture_lines_ctx_t cctx;
    memset(&cctx, 0, sizeof(cctx));
    wall_deadline = ud_monotonic_us() + 3000000ULL;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < wall_deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, sim_now + 1000ULL, 8u, on_capture_line, &cctx, &got) == UD_OK);
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 2000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(cctx.count == 1u);
    CHECK(s.backoff_step == 1u);
    CHECK(s.next_spawn_us == (sim_now + 1000ULL) + 500000ULL); /* 500ms backoff */
    /* Before 500ms elapsed -> UD_ERR_BUSY */
    CHECK(ud_log_stream_ensure_started(&s, sim_now + 400000ULL) == UD_ERR_BUSY);

    /* After 500ms -> respawns (2nd attempt), exits -> next backoff must be 2s! */
    sim_now = s.next_spawn_us;
    CHECK(ud_log_stream_ensure_started(&s, sim_now) == UD_OK);
    CHECK(s.restart_count >= 1u);
    wall_deadline = ud_monotonic_us() + 3000000ULL;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < wall_deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, sim_now + 1000ULL, 8u, on_capture_line, &cctx, &got) == UD_OK);
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 2000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(cctx.count == 2u);
    CHECK(s.backoff_step == 2u);
    CHECK(s.next_spawn_us == (sim_now + 1000ULL) + 2000000ULL); /* 2s backoff */
    CHECK(ud_log_stream_ensure_started(&s, s.next_spawn_us - 1ULL) == UD_ERR_BUSY);

    /* After 2s -> respawns (3rd attempt), exits -> next backoff must clamp at 5s! */
    sim_now = s.next_spawn_us;
    CHECK(ud_log_stream_ensure_started(&s, sim_now) == UD_OK);
    wall_deadline = ud_monotonic_us() + 3000000ULL;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < wall_deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, sim_now + 1000ULL, 8u, on_capture_line, &cctx, &got) == UD_OK);
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 2000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(cctx.count == 3u);
    CHECK(s.backoff_step == 2u);
    CHECK(s.next_spawn_us == (sim_now + 1000ULL) + 5000000ULL); /* 5s backoff */

    /* Explicit ud_log_stream_stop() MUST clear stale backoff for immediate fresh session start. */
    ud_log_stream_stop(&s);
    CHECK(s.backoff_step == 0u);
    CHECK(s.next_spawn_us == 0u);

    /* 3. Stubborn child ignoring SIGTERM + background grandchild must BOTH be killed with zero orphans. */
    char stubborn_script[512];
    char grandchild_pid_file[512];
    char stubborn_body[1024];
    (void)snprintf(stubborn_script, sizeof(stubborn_script), "%s/fake_stubborn.sh", work_dir);
    (void)snprintf(grandchild_pid_file, sizeof(grandchild_pid_file), "%s/grandchild.pid", work_dir);
    (void)snprintf(stubborn_body, sizeof(stubborn_body),
                   "#!/bin/sh\n"
                   "trap '' TERM\n"
                   "sleep 30 &\n"
                   "echo $! > '%s'\n"
                   "printf '12-13 18:01:24.000  999  999 I C01000/Stubborn: alive\\n'\n"
                   "wait\n",
                   grandchild_pid_file);
    CHECK(write_exec_script(stubborn_script, stubborn_body));
    const char *argv_stubborn[] = {stubborn_script, NULL};
    CHECK(ud_log_stream_set_cmd(&s, stubborn_script, argv_stubborn) == UD_OK);
    CHECK(ud_log_stream_ensure_started(&s, ud_monotonic_us()) == UD_OK);
    pid_t stub_pid = s.child_pid;
    CHECK(stub_pid > 0);

    /* Wait briefly for first line so trap '' TERM and grandchild PID file are ready. */
    capture_lines_ctx_t sctx;
    memset(&sctx, 0, sizeof(sctx));
    wall_deadline = ud_monotonic_us() + 2000000ULL;
    while (sctx.count == 0u && ud_monotonic_us() < wall_deadline) {
        size_t got = 0u;
        (void)ud_log_stream_drain(&s, ud_monotonic_us(), 4u, on_capture_line, &sctx, &got);
        if (got == 0u) {
            struct timespec ts = {0, 5000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(sctx.count == 1u);

    pid_t grandchild_pid = -1;
    FILE *gpf = fopen(grandchild_pid_file, "r");
    if (gpf != NULL) {
        long parsed = 0;
        if (fscanf(gpf, "%ld", &parsed) == 1 && parsed > 0) {
            grandchild_pid = (pid_t)parsed;
        }
        fclose(gpf);
    }
    CHECK(grandchild_pid > 0);

    ud_log_stream_stop(&s);
    CHECK(!ud_log_stream_is_running(&s));
    CHECK(waitpid(stub_pid, &st_chk, WNOHANG) < 0 && errno == ECHILD);
    if (grandchild_pid > 0) {
        struct timespec gts = {0, 20000000L}; /* 20 ms for kernel process group reap */
        (void)nanosleep(&gts, NULL);
        CHECK(kill(grandchild_pid, 0) != 0 && errno == ESRCH);
    }

    /* Leader exits first, leaving a writer holding the pipe. */
    (void)unlink(grandchild_pid_file);
    (void)snprintf(stubborn_body, sizeof(stubborn_body),
                   "#!/bin/sh\ntrap '' TERM\nsleep 30 &\necho $! > '%s'\nexit 0\n", grandchild_pid_file);
    CHECK(write_exec_script(stubborn_script, stubborn_body));
    CHECK(ud_log_stream_ensure_started(&s, ud_monotonic_us()) == UD_OK);
    siginfo_t info = {0};
    CHECK(waitid(P_PID, (id_t)s.child_pid, &info, WEXITED | WNOWAIT) == 0);
    gpf = fopen(grandchild_pid_file, "r");
    CHECK(gpf != NULL);
    long orphan = 0;
    if (gpf) { CHECK(fscanf(gpf, "%ld", &orphan) == 1); fclose(gpf); }
    ud_log_stream_destroy(&s);
    CHECK(orphan > 0);
    if (orphan > 0) {
        for (int i = 0; i < 100 && kill((pid_t)orphan, 0) == 0; ++i) usleep(5000);
        CHECK(kill((pid_t)orphan, 0) != 0 && errno == ESRCH);
    }
    (void)unlink(grandchild_pid_file);
    (void)unlink(burst_script);
    (void)unlink(crash_script);
    (void)unlink(stubborn_script);
}

static void test_logs_never_starve_video_audio_input_priority(void)
{
    ud_prio_queue_t q;
    CHECK(ud_prio_queue_init(&q) == UD_OK);

    ud_log_collector_t lc;
    ud_log_collector_init(&lc);

    /* Push 16 logs first. */
    for (size_t i = 0u; i < UD_LOG_STREAM_BATCH_CAP; ++i) {
        CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_HILOG, UD_LOG_LEVEL_INFO,
                                    1000ULL + i, 1765317000000ULL + i,
                                    "burst log", 9u, NULL, NULL, &q) == UD_OK);
    }
    CHECK(ud_prio_queue_channel_count(&q, UD_CH_LOGS) == UD_LOG_STREAM_BATCH_CAP);

    /* Push video, audio, and input frames after logs. */
    uint8_t dummy[UD_INPUT_RECORD_SIZE];
    memset(dummy, 0, sizeof(dummy));
    ud_input_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.event_kind = UD_INPUT_TOUCH_DOWN;
    CHECK(ud_input_encode(&ev, dummy) == UD_OK);
    ud_mux_hdr_t vh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, UD_FLAG_KEYFRAME, 4u, 2000ULL};
    ud_mux_hdr_t ah = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_AUDIO, 0u, 4u, 2001ULL};
    ud_mux_hdr_t ih = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_INPUT, 0u, UD_INPUT_RECORD_SIZE, 2002ULL};
    CHECK(ud_prio_queue_push(&q, &vh, dummy) == UD_OK);
    CHECK(ud_prio_queue_push(&q, &ah, dummy) == UD_OK);
    CHECK(ud_prio_queue_push(&q, &ih, dummy) == UD_OK);

    /* Pop order must be strictly INPUT -> AUDIO -> VIDEO -> LOGS. */
    ud_mux_hdr_t out_h;
    uint8_t out_p[64];
    CHECK(ud_prio_queue_pop(&q, &out_h, out_p, sizeof(out_p)) == UD_OK);
    CHECK(out_h.channel_id == UD_CH_INPUT);
    CHECK(ud_prio_queue_pop(&q, &out_h, out_p, sizeof(out_p)) == UD_OK);
    CHECK(out_h.channel_id == UD_CH_AUDIO);
    CHECK(ud_prio_queue_pop(&q, &out_h, out_p, sizeof(out_p)) == UD_OK);
    CHECK(out_h.channel_id == UD_CH_VIDEO_PRIMARY);
    CHECK(ud_prio_queue_pop(&q, &out_h, out_p, sizeof(out_p)) == UD_OK);
    CHECK(out_h.channel_id == UD_CH_LOGS);

    ud_prio_queue_destroy(&q);
}

static void test_env_override_command(const char *work_dir)
{
    char env_script[512];
    (void)snprintf(env_script, sizeof(env_script), "%s/fake_env_hilog.sh", work_dir);
    CHECK(write_exec_script(
        env_script,
        "#!/bin/sh\n"
        "printf '12-13 18:01:25.000  500  501 D C02000/EnvTag: env_override_ok\\n'\n"));

    CHECK(setenv("UNIODECK_HILOG_CMD", env_script, 1) == 0);
    ud_log_stream_t s;
    CHECK(ud_log_stream_init(&s, false) == UD_OK);
    CHECK(strcmp(s.cmd_bin, env_script) == 0);
    CHECK(ud_log_stream_ensure_started(&s, ud_monotonic_us()) == UD_OK);

    capture_lines_ctx_t cctx;
    memset(&cctx, 0, sizeof(cctx));
    uint64_t deadline = ud_monotonic_us() + 2000000ULL;
    while (ud_log_stream_is_running(&s) && ud_monotonic_us() < deadline) {
        size_t got = 0u;
        CHECK(ud_log_stream_drain(&s, ud_monotonic_us(), 8u, on_capture_line, &cctx, &got) == UD_OK);
        if (got == 0u && ud_log_stream_is_running(&s)) {
            struct timespec ts = {0, 2000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(cctx.count == 1u);
    CHECK(cctx.lvls[0] == UD_LOG_LEVEL_DEBUG);
    CHECK(strstr(cctx.lines[0], "env_override_ok") != NULL);

    ud_log_stream_destroy(&s);
    (void)unsetenv("UNIODECK_HILOG_CMD");
    (void)unlink(env_script);
}

static void test_kmsg_all_severity_rules_and_avc_split(void)
{
    struct kmsg_case {
        const char *line;
        uint8_t expect_src;
        uint8_t expect_lvl;
    };
    static const struct kmsg_case k_cases[] = {
        /* Priority 1: syslog angle-bracket levels */
        {"<0>[ 1.00] emergency halt", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"<1>[ 1.01] alert condition", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"<2>[ 1.02] critical thermal", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"<3>[ 1.03] regulator failed", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"<4>[ 1.04] irq latency warn", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_WARN},
        {"<5>[ 1.05] notice event", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_WARN},
        {"<7>[ 1.07] verbose trace", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_DEBUG},
        {"08-05 14:22:01.100 0 0 I C02510/kmsg: <3>[ 12.1] prio1 beats col5", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        /* Priority 2: OHOS hilog -t kmsg 5th column single-letter severity */
        {"08-05 14:22:01.101 0 0 F C02510/kmsg: fatal kmsg", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"08-05 14:22:01.102 0 0 E C02510/kmsg: error kmsg", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"08-05 14:22:01.103 0 0 W C02510/kmsg: warn kmsg", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_WARN},
        {"08-05 14:22:01.104 0 0 D C02510/kmsg: debug kmsg", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_DEBUG},
        {"08-05 14:22:01.105 0 0 I C02510/kmsg: ordinary boot info", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        /* Priority 3: high-risk FATAL kernel keywords (raw and wrapped in hilog I) */
        {"[ 42.10] Kernel panic - not syncing: Attempted to kill init!", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"08-05 14:22:01.106 0 0 I C02510/kmsg: [ 42.11] BUG: KASAN slab-out-of-bounds", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"[ 42.12] Internal error: Oops: 96000004 [#1] PREEMPT SMP", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"[ 42.13] Unable to handle kernel NULL pointer dereference", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"[ 42.14] sched: watchdog timeout on cpu3", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"[ 42.15] INFO: task render_service blocked; hung_task_timeout_secs=120", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        /* Priority 3: high-risk ERROR kernel keywords */
        {"08-05 14:22:01.107 0 0 I C02510/kmsg: [ 50.0] [DPU-E] pipe0 irq fail", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 50.1] dpu_drv: underflow detected on layer 2", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 50.2] display: need_restart_dpu_display triggered", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 50.3] dsi_tmg_te_det timeout wait", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 50.4] drm_atomic: fence wait failed ret=-110", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 50.5] [cam_isp] ERR: failed to power on sensor", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        /* Negative boundary checks: must NOT false-match inside words or raw kmsg 5th tokens */
        {"[ 51.0] debug: calibration ok", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.1] stderr: redirected cleanly", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.2] whoops: harmless metric", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.3] h264avc: decoder init ok", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.4] usb port D Kernel panic - not syncing", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_FATAL},
        {"[ 51.5] dpu pipe W underflow detected", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_ERROR},
        {"[ 51.6] drm crtc F nominal init ok", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.7] template vec<3> normal", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        {"[ 51.8] reg<0> value ok", UD_LOG_SRC_KMSG, UD_LOG_LEVEL_INFO},
        /* AVC split to UD_LOG_SRC_AVC + WARN */
        {"08-05 14:22:01.108 0 0 I C02510/kmsg: audit: type=1400 avc: denied { read } for pid=4321", UD_LOG_SRC_AVC, UD_LOG_LEVEL_WARN},
        {"<5>[ 52.0] type=1400 avc: denied { open } comm=\"camera_host\"", UD_LOG_SRC_AVC, UD_LOG_LEVEL_WARN},
    };

    for (size_t i = 0u; i < sizeof(k_cases) / sizeof(k_cases[0]); ++i) {
        uint8_t src = 0u;
        uint8_t lvl = 0u;
        ud_log_classify_line(true, k_cases[i].line, strlen(k_cases[i].line), &src, &lvl);
        CHECK(src == k_cases[i].expect_src);
        CHECK(lvl == k_cases[i].expect_lvl);
    }
}

int main(void)
{
    (void)signal(SIGPIPE, SIG_IGN);
    pthread_t warm;
    if (pthread_create(&warm, NULL, tsan_warmup_fn, NULL) == 0) {
        (void)pthread_join(warm, NULL);
    }

    int fd_before = count_open_fds();

    char work_dir[64];
    (void)snprintf(work_dir, sizeof(work_dir), "./.ud_tlog_%ld", (long)getpid());
    CHECK(ud_uds_ensure_dir_0700(work_dir) == UD_OK);

    test_incomplete_sequences();
    test_pipe_burst_2000_zero_drop_and_partial_reads();
    test_utf8_oversized_truncation_and_next_line_intact();
    test_bounded_reads_prevent_blank_flood_starvation();
    test_child_script_2000_burst_backoff_and_reap(work_dir);
    test_logs_never_starve_video_audio_input_priority();
    test_env_override_command(work_dir);
    test_kmsg_all_severity_rules_and_avc_split();

    (void)rmdir(work_dir);

    int fd_after = count_open_fds();
    CHECK(fd_before < 0 || fd_after == fd_before);

    int total = atomic_load(&g_checks);
    int failed = atomic_load(&g_fails);
    printf("test_log_stream: checks=%d fails=%d fd_delta=%d\n",
           total, failed, (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0);
    return (failed == 0) ? 0 : 1;
}
