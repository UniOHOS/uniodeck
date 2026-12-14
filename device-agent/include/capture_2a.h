#ifndef UNIODECK_CAPTURE_2A_H
#define UNIODECK_CAPTURE_2A_H

#include "agent_config.h"
#include "proto_mux.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_CAP2A_IDLE_FPS          4u
#define UD_CAP2A_BURST_FPS         20u
#define UD_CAP2A_BURST_WINDOW_US   3000000ULL
#define UD_CAP2A_HASH_LEN          32u
#define UD_FPS_WINDOW_CAP          128u
#define UD_INPUT_MAX_SLOTS         10u

typedef struct ud_fps_window {
    uint64_t stamps_us[UD_FPS_WINDOW_CAP];
    size_t head;
    size_t count;
} ud_fps_window_t;

typedef struct ud_capture_2a {
    uint32_t idle_fps;
    uint32_t burst_fps;
    uint64_t burst_window_us;
    uint64_t last_interaction_us;
    uint64_t last_capture_us;
    uint8_t last_hash[UD_CAP2A_HASH_LEN];
    bool has_last_hash;
    bool force_next_frame;
    uint32_t native_width;
    uint32_t native_height;
    bool scale_unsupported;
    ud_fps_window_t fps_win;
    uint16_t live_fps_x10;
    uint64_t frames_captured;
    uint64_t frames_deduped;
    uint64_t frames_burst;
} ud_capture_2a_t;

typedef ud_status_t (*ud_input_exec_fn)(const char *bin_path,
                                        char *const argv[],
                                        void *user_ctx);

typedef struct ud_input_slot_state {
    bool active;
    int32_t tracking_id;
    int32_t down_x;
    int32_t down_y;
    int32_t last_x;
    int32_t last_y;
    uint64_t down_us;
    uint64_t max_dist_sq;
} ud_input_slot_state_t;

typedef struct ud_input_engine {
    pthread_mutex_t mu;
    bool mu_initialized;
    char uinput_path[UD_MAX_PATH_SHORT];
    int touch_fd;
    int kbd_fd;
    bool uinput_probed;
    bool uinput_available;
    bool touch_created;
    bool kbd_created;
    bool mock_fds_attached;
    uint32_t logical_w;
    uint32_t logical_h;
    uint32_t created_w;
    uint32_t created_h;
    int32_t next_tracking_id;
    uint16_t active_mask;
    uint32_t held_modifiers;
    uint32_t scroll_step_us;
    ud_input_slot_state_t slots[UD_INPUT_MAX_SLOTS];
    ud_input_exec_fn opt_exec_fn;
    void *opt_exec_ctx;
} ud_input_engine_t;

void ud_fps_window_init(ud_fps_window_t *win);
void ud_fps_window_record(ud_fps_window_t *win, uint64_t now_us);
uint16_t ud_fps_window_calc_x10(ud_fps_window_t *win, uint64_t now_us);

void ud_capture_2a_init(ud_capture_2a_t *cap);
void ud_capture_2a_notify_interaction(ud_capture_2a_t *cap, uint64_t now_us);
void ud_capture_2a_request_idr(ud_capture_2a_t *cap);
bool ud_capture_2a_in_burst(const ud_capture_2a_t *cap, uint64_t now_us);
uint64_t ud_capture_2a_interval_us(const ud_capture_2a_t *cap, uint64_t now_us);
bool ud_capture_2a_should_capture(const ud_capture_2a_t *cap, uint64_t now_us);
uint16_t ud_capture_2a_current_fps_x10(ud_capture_2a_t *cap, uint64_t now_us);

/* Parse native image width/height from JPEG (SOF0/1/2/3) or PNG (IHDR) */
bool ud_capture_2a_parse_image_dims(const uint8_t *data,
                                    size_t len,
                                    uint32_t *out_w,
                                    uint32_t *out_h);

/* Deduplicates frame payload using Monocypher crypto_blake2b */
ud_status_t ud_capture_2a_submit_frame(ud_capture_2a_t *cap,
                                       const uint8_t *frame_data,
                                       size_t frame_len,
                                       uint64_t now_us,
                                       bool *out_should_send);

/* Executes /system/bin/snapshot_display via fork()+execve() (zero system/popen) */
ud_status_t ud_capture_2a_exec_snapshot(const char *out_path, int timeout_ms);
ud_status_t ud_capture_2a_exec_snapshot_display(uint8_t display_id,
                                                const char *out_path,
                                                int timeout_ms);
ud_status_t ud_capture_2a_exec_snapshot_display_scaled(uint8_t display_id,
                                                       const char *out_path,
                                                       uint32_t width,
                                                       uint32_t height,
                                                       int timeout_ms);
ud_status_t ud_capture_2a_capture_frame(ud_capture_2a_t *cap,
                                        uint8_t display_id,
                                        const char *state_dir,
                                        uint64_t now_us,
                                        uint8_t **out_buf,
                                        size_t *out_len,
                                        bool *out_should_send);

/* input_portable2a.c */
int32_t ud_input_2a_map_keycode(int32_t keycode);
int32_t ud_input_ohos_to_linux_keycode(int32_t ohos_code);

ud_status_t ud_input_engine_init(ud_input_engine_t *eng,
                                 const char *opt_uinput_path,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *opt_exec_ctx);
void ud_input_engine_destroy(ud_input_engine_t *eng);
void ud_input_engine_set_uinput_path(ud_input_engine_t *eng, const char *uinput_path);
void ud_input_engine_set_exec_fn(ud_input_engine_t *eng,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *opt_exec_ctx);
void ud_input_engine_set_scroll_step_us(ud_input_engine_t *eng, uint32_t step_us);
void ud_input_engine_attach_mock_fds(ud_input_engine_t *eng,
                                     int touch_fd,
                                     int kbd_fd,
                                     uint32_t logical_w,
                                     uint32_t logical_h);
void ud_input_engine_set_display_size(ud_input_engine_t *eng,
                                      uint32_t logical_w,
                                      uint32_t logical_h);
bool ud_input_engine_has_uinput(ud_input_engine_t *eng);
ud_status_t ud_input_engine_dispatch(ud_input_engine_t *eng,
                                     const ud_input_event_t *ev,
                                     uint64_t now_us);
ud_status_t ud_input_engine_abort_all(ud_input_engine_t *eng, uint64_t now_us);

ud_status_t ud_input_2a_dispatch(const ud_input_event_t *ev,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *user_ctx);
typedef bool (*ud_cancel_check_fn)(void *user_ctx);

ud_status_t ud_input_2a_exec_safe(const char *bin_path,
                                  char *const argv[],
                                  int timeout_ms);
ud_status_t ud_input_2a_exec_safe_cancelable(const char *bin_path,
                                             char *const argv[],
                                             int timeout_ms,
                                             ud_cancel_check_fn should_cancel,
                                             void *cancel_ctx);
ud_status_t ud_input_2a_exec_capture(const char *bin_path,
                                     char *const argv[],
                                     int timeout_ms,
                                     bool keep_tail,
                                     char *out_buf,
                                     size_t out_cap,
                                     size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_CAPTURE_2A_H */
