#ifndef UNIODECK_LOG_STREAM_H
#define UNIODECK_LOG_STREAM_H

#include "agent_config.h"
#include "proto_mux.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_LOG_STREAM_RX_BUF_CAP        16384u
#define UD_LOG_STREAM_DEFAULT_MAX_LINE  4096u
#define UD_LOG_STREAM_MAX_ARGS          8u
#define UD_LOG_STREAM_ARG_CAP           512u
#define UD_LOG_STREAM_BATCH_CAP         16u
#define UD_LOG_STREAM_MAX_READS_PER_DRAIN 4u

#define UD_LOG_STREAM_BACKOFF_1_US      500000ULL   /* 500 ms */
#define UD_LOG_STREAM_BACKOFF_2_US      2000000ULL  /* 2 s */
#define UD_LOG_STREAM_BACKOFF_3_US      5000000ULL  /* 5 s */
#define UD_LOG_STREAM_STABLE_US         10000000ULL /* 10 s stable resets backoff */
#define UD_LOG_STREAM_STOP_WAIT_US      150000ULL   /* 150 ms SIGTERM grace */

typedef void (*ud_log_stream_line_cb_t)(uint8_t source_id,
                                        uint8_t level,
                                        const char *line,
                                        size_t line_len,
                                        void *user_ctx);

typedef struct ud_log_stream {
    bool is_kmsg;
    bool initialized;
    bool owns_fd;
    bool external_fd;
    int fd;
    pid_t child_pid;

    char cmd_bin[UD_LOG_STREAM_ARG_CAP];
    char cmd_args[UD_LOG_STREAM_MAX_ARGS][UD_LOG_STREAM_ARG_CAP];
    size_t cmd_argc;

    uint8_t *rx_buf;
    size_t rx_cap;
    size_t rx_head;
    size_t rx_len;

    char *line_buf;
    size_t line_cap;
    size_t line_len;
    size_t max_line_bytes;
    bool dropping_oversized;

    uint64_t started_us;
    uint64_t next_spawn_us;
    uint32_t backoff_step;
    uint64_t spawn_count;
    uint64_t restart_count;
    uint64_t lines_emitted;
    uint64_t lines_truncated;
    uint64_t incomplete;
    uint64_t invalid_utf8_count;
    uint64_t dropped_decode_count;
} ud_log_stream_t;

/* UTF-8 safe tail truncation helper (also handles incomplete sequences at len == max_len). */
size_t ud_log_utf8_truncate_len(const char *s, size_t len, size_t max_len);

/* Source and severity classification shared by device-agent streaming collectors. */
uint8_t ud_log_classify_hilog_level(const char *line, size_t len);
uint8_t ud_log_classify_kmsg_level(const char *line, size_t len);
void ud_log_classify_line(bool is_kmsg,
                          const char *line,
                          size_t len,
                          uint8_t *out_source_id,
                          uint8_t *out_level);

/* Exponential backoff schedule: step 0 -> 500ms, step 1 -> 2s, step >= 2 -> 5s. */
uint64_t ud_log_stream_backoff_us(uint32_t step);

/* Persistent non-blocking streaming log collector lifecycle. */
ud_status_t ud_log_stream_init(ud_log_stream_t *s, bool is_kmsg);
void ud_log_stream_destroy(ud_log_stream_t *s);

/* Override command binary and argv (for host unit tests or custom environments). */
ud_status_t ud_log_stream_set_cmd(ud_log_stream_t *s,
                                  const char *bin_path,
                                  const char *const *argv);

/* Adjust max emitted line length (16 ..= UD_MAX_LOG_TEXT). */
ud_status_t ud_log_stream_set_max_line_bytes(ud_log_stream_t *s, size_t max_bytes);

/* Attach an external pipe/socket read fd directly (enforces O_NONBLOCK + FD_CLOEXEC). */
ud_status_t ud_log_stream_attach_fd(ud_log_stream_t *s, int fd, bool take_ownership);

/* Start or backoff-restart the persistent child process without blocking. */
ud_status_t ud_log_stream_ensure_started(ud_log_stream_t *s, uint64_t now_us);

/* Stop child process strictly (SIGTERM -> short wait -> SIGKILL -> waitpid) and close fd. */
void ud_log_stream_stop(ud_log_stream_t *s);

bool ud_log_stream_is_running(const ud_log_stream_t *s);
bool ud_log_stream_has_pending(const ud_log_stream_t *s);

/*
 * Non-blocking bounded drain: emits up to max_lines complete lines per call,
 * preserves partial chunks across read() boundaries, truncates oversized lines on
 * UTF-8 char boundaries, and schedules exponential backoff restart on child EOF.
 */
ud_status_t ud_log_stream_drain(ud_log_stream_t *s,
                                uint64_t now_us,
                                size_t max_lines,
                                ud_log_stream_line_cb_t cb,
                                void *user_ctx,
                                size_t *out_emitted);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_LOG_STREAM_H */
