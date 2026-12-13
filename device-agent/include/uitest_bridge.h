#ifndef UNIODECK_UITEST_BRIDGE_H
#define UNIODECK_UITEST_BRIDGE_H

#include "agent_config.h"
#include "uitest_ext_proto.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*ud_uitest_frame_cb)(bool is_h264,
                                   bool is_keyframe,
                                   uint64_t pts_us,
                                   const uint8_t *payload,
                                   size_t payload_len,
                                   void *user_ctx);

typedef void (*ud_uitest_hello_cb)(const char *engine,
                                   uint32_t video_w,
                                   uint32_t video_h,
                                   uint32_t logical_w,
                                   uint32_t logical_h,
                                   uint32_t fps,
                                   void *user_ctx);

typedef void (*ud_uitest_disconnect_cb)(void *user_ctx);

typedef struct ud_uitest_bridge {
    pthread_mutex_t mu;
    pthread_cond_t ack_cv;
    bool initialized;

    bool available;
    bool streaming;
    bool use_h264;
    char engine_name[24];
    uint32_t video_w;
    uint32_t video_h;
    uint32_t logical_w;
    uint32_t logical_h;
    uint32_t stream_fps;

    int listen_fd;
    int client_fd;
    pid_t child_pid;
    char sock_name[64];
    char auth_secret[UD_EXT_AUTH_HEX_LEN + 1u];

    pthread_t reader_thread;
    bool reader_running;
    atomic_int stop_flag;

    uint32_t next_seq;
    bool ack_valid;
    uint32_t ack_seq;
    int32_t ack_rc;

    bool touch_active;
    uint16_t active_touch_mask;
    uint8_t last_touch_slot;
    int32_t last_touch_x;
    int32_t last_touch_y;

    ud_uitest_frame_cb on_frame;
    ud_uitest_hello_cb on_hello;
    ud_uitest_disconnect_cb on_disconnect;
    void *user_ctx;

    uint64_t frames_h264;
    uint64_t frames_jpeg;
    uint64_t input_touch_sent;
    uint64_t input_key_sent;
    uint64_t input_text_sent;
    uint64_t auth_rejects;
} ud_uitest_bridge_t;

ud_status_t ud_uitest_bridge_init(ud_uitest_bridge_t *br,
                                  ud_uitest_frame_cb on_frame,
                                  ud_uitest_hello_cb on_hello,
                                  ud_uitest_disconnect_cb on_disconnect,
                                  void *user_ctx);

void ud_uitest_bridge_destroy(ud_uitest_bridge_t *br);

/* Compute relative path under /data/local/tmp/ for uitest --extension-name. */
bool ud_uitest_bridge_resolve_rel_path(const char *state_dir,
                                       const char *opt_explicit_path,
                                       char *out_rel,
                                       size_t out_cap);

/* Start /system/bin/uitest child and complete AUTH + HELLO handshake within timeout_ms. */
ud_status_t ud_uitest_bridge_start(ud_uitest_bridge_t *br,
                                   const char *state_dir,
                                   int connect_timeout_ms);

/* Test / mock-extension helper: bind abstract UDS + generate secret without forking uitest. */
ud_status_t ud_uitest_bridge_listen_only(ud_uitest_bridge_t *br);

/* Complete AUTH + initial HELLO accept on an already-bound listener and launch reader thread. */
ud_status_t ud_uitest_bridge_accept_and_run(ud_uitest_bridge_t *br, int connect_timeout_ms);

/* Graceful shutdown: EXT_CMD_SHUTDOWN -> wait <=400ms -> SIGKILL + waitpid -> join reader. */
void ud_uitest_bridge_stop(ud_uitest_bridge_t *br);

bool ud_uitest_bridge_is_available(ud_uitest_bridge_t *br);
bool ud_uitest_bridge_is_streaming(ud_uitest_bridge_t *br);
void ud_uitest_bridge_get_info(ud_uitest_bridge_t *br,
                               bool *out_available,
                               bool *out_use_h264,
                               char *out_engine,
                               size_t engine_cap,
                               uint32_t *out_logical_w,
                               uint32_t *out_logical_h,
                               uint32_t *out_fps);

ud_status_t ud_uitest_bridge_start_stream(ud_uitest_bridge_t *br,
                                          uint32_t target_fps,
                                          uint32_t bitrate_bps,
                                          uint16_t scale_pct,
                                          bool prefer_h264);

ud_status_t ud_uitest_bridge_stop_stream(ud_uitest_bridge_t *br);
ud_status_t ud_uitest_bridge_request_idr(ud_uitest_bridge_t *br);
ud_status_t ud_uitest_bridge_ping(ud_uitest_bridge_t *br);

ud_status_t ud_uitest_bridge_send_touch(ud_uitest_bridge_t *br,
                                        uint8_t stage,
                                        uint8_t slot,
                                        int32_t x,
                                        int32_t y,
                                        bool wait_ack,
                                        int ack_timeout_ms);

ud_status_t ud_uitest_bridge_abort_touch(ud_uitest_bridge_t *br);

ud_status_t ud_uitest_bridge_send_key(ud_uitest_bridge_t *br,
                                      uint8_t action,
                                      int32_t ohos_keycode,
                                      bool wait_ack,
                                      int ack_timeout_ms);

ud_status_t ud_uitest_bridge_send_key_mod(ud_uitest_bridge_t *br,
                                          uint8_t action,
                                          int32_t ohos_keycode,
                                          uint8_t modifiers,
                                          bool wait_ack,
                                          int ack_timeout_ms);

ud_status_t ud_uitest_bridge_send_text(ud_uitest_bridge_t *br,
                                       const char *utf8_text,
                                       int32_t x,
                                       int32_t y,
                                       int ack_timeout_ms);

/* Helper to check panel backlight brightness == 0 (for KEY_POWER wake fallback). */
bool ud_uitest_bridge_is_screen_off(const char *sysfs_root);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_UITEST_BRIDGE_H */
