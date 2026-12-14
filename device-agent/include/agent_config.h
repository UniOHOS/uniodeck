#ifndef UNIODECK_AGENT_CONFIG_H
#define UNIODECK_AGENT_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UNIODECK_AGENT_VERSION    "0.1.0"
#define UNIODECK_PROTOCOL_VERSION 1u

#define UD_DEFAULT_WIFI_IFACE     "wlan0"
#define UD_DEFAULT_WIFI_PORT      27183u
#define UD_DEFAULT_SNDBUF_BYTES   (96 * 1024)
#define UD_MAX_PATH_SHORT         96u
#define UD_MAX_PATH_SOCK          108u
#define UD_DEFAULT_AUDIO_TAP_DIR  "/dev/unix/socket"
#define UD_DEFAULT_AUDIO_TAP_NAME "uniodeck_audio_tap.v1"
#define UD_DEFAULT_AUDIO_TAP_SOCK "/dev/unix/socket/uniodeck_audio_tap.v1"

typedef enum ud_status {
    UD_OK = 0,
    UD_ERR_INVALID_ARG = -1,
    UD_ERR_BOUNDS = -2,
    UD_ERR_PROTOCOL = -3,
    UD_ERR_CRYPTO = -4,
    UD_ERR_AUTH = -5,
    UD_ERR_REPLAY = -6,
    UD_ERR_NONCE_EXHAUSTED = -7,
    UD_ERR_FULL = -8,
    UD_ERR_EMPTY = -9,
    UD_ERR_IO = -10,
    UD_ERR_TIMEOUT = -11,
    UD_ERR_BUSY = -12,
    UD_ERR_BLOCKED_PRIVACY = -13,
    UD_ERR_CONFLICT = -14,
    UD_ERR_NOT_FOUND = -15,
    UD_ERR_UNSUPPORTED = -16
} ud_status_t;

typedef struct ud_agent_config {
    char state_dir[UD_MAX_PATH_SHORT];
    char uds_dir[UD_MAX_PATH_SHORT];
    char uds_path[UD_MAX_PATH_SHORT];
    char lock_path[UD_MAX_PATH_SHORT];
    char tofu_path[UD_MAX_PATH_SHORT];
    char dev_tap_path[UD_MAX_PATH_SHORT];
    char audio_tap_path[UD_MAX_PATH_SOCK];
    char bridge_2b_path[UD_MAX_PATH_SHORT];
    char wifi_iface[32];
    char wifi_bind_ip[64];
    char device_serial[49];
    uint16_t wifi_port;
    bool daemonize;
    bool allow_caller_uid;
    bool enable_live_collectors;
    bool audio_tap_auto_discover;
    uint32_t extra_allowed_uid;
} ud_agent_config_t;

static inline uint16_t ud_load16_le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void ud_store16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline uint16_t ud_load16_be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void ud_store16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t ud_load32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void ud_store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint64_t ud_load64_le(const uint8_t *p)
{
    return ((uint64_t)ud_load32_le(p)) |
           ((uint64_t)ud_load32_le(p + 4) << 32);
}

static inline void ud_store64_le(uint8_t *p, uint64_t v)
{
    ud_store32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    ud_store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline size_t ud_strlcpy(char *dst, const char *src, size_t dst_size)
{
    if (dst == NULL || dst_size == 0u) {
        return 0u;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0u;
    }
    size_t i = 0u;
    while (i + 1u < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    while (src[i] != '\0') {
        i++;
    }
    return i;
}

static inline int ud_poll_remaining_ms(uint64_t deadline_us, uint64_t now_us)
{
    if (now_us >= deadline_us) {
        return 0;
    }
    uint64_t rem_us = deadline_us - now_us;
    uint64_t rem_ms = (rem_us + 999ULL) / 1000ULL;
    if (rem_ms > 2147483647ULL) {
        return 2147483647;
    }
    return (int)rem_ms;
}

uint64_t ud_monotonic_us(void);
uint64_t ud_wall_ms(void);
ud_status_t ud_random_bytes(uint8_t *out, size_t len);
void ud_config_init_defaults(ud_agent_config_t *cfg, const char *state_dir);

/* daemonize.c */
ud_status_t ud_daemon_setup_signals(void);
ud_status_t ud_daemon_acquire_lock(const char *lock_path, int *out_fd);
void ud_daemon_release_lock(int *lock_fd);
ud_status_t ud_daemonize(const char *lock_path, int *out_lock_fd);
bool ud_daemon_should_stop(void);
void ud_daemon_request_stop(void);
void ud_daemon_reset_stop(void);

/* uds_peercred.c */
void ud_uds_init_umask_0077(void);
void ud_uds_unlink_sock(const char *sock_path);
ud_status_t ud_uds_ensure_dir_0700(const char *dir_path);
ud_status_t ud_uds_listen_0600(const char *sock_path, int backlog, int *out_fd);
ud_status_t ud_uds_check_peercred(int client_fd,
                                  bool allow_caller_uid,
                                  uint32_t extra_uid,
                                  uint32_t *out_uid,
                                  int32_t *out_pid);
ud_status_t ud_uds_accept_verified(int listen_fd,
                                   bool allow_caller_uid,
                                   uint32_t extra_uid,
                                   int *out_client_fd,
                                   uint32_t *out_uid);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_AGENT_CONFIG_H */
