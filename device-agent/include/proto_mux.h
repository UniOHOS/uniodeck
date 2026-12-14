#ifndef UNIODECK_PROTO_MUX_H
#define UNIODECK_PROTO_MUX_H

#include "agent_config.h"
#include "control.pb.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_MUX_MAGIC            0x55u
#define UD_MUX_VERSION          0x01u
#define UD_MUX_HDR_SIZE         16u
#define UD_MAX_FRAME_PAYLOAD    (4u * 1024u * 1024u)
#define UD_MAX_CONTROL_PAYLOAD  (16u * 1024u)
#define UD_MAX_LOG_TEXT         65524u
#define UD_INPUT_RECORD_SIZE    24u
#define UD_LOG_SUBHDR_SIZE      12u
#define UD_TELEMETRY_SIZE       32u
#define UD_AUDIO_FRAME_BYTES    3840u

typedef enum ud_channel_id {
    UD_CH_CONTROL = 0x00,
    UD_CH_VIDEO_PRIMARY = 0x01,
    UD_CH_VIDEO_SECONDARY = 0x02,
    UD_CH_AUDIO = 0x03,
    UD_CH_INPUT = 0x04,
    UD_CH_LOGS = 0x05,
    UD_CH_TELEMETRY = 0x06,
    UD_CH_COUNT = 7
} ud_channel_id_t;

#define UD_FLAG_KEYFRAME       0x01u
#define UD_FLAG_PRIVACY_BLANK  0x02u
#define UD_FLAG_EOS            0x04u
#define UD_FLAG_VALID_MASK     0x07u

typedef enum ud_input_kind {
    UD_INPUT_TOUCH_DOWN = 1,
    UD_INPUT_TOUCH_MOVE = 2,
    UD_INPUT_TOUCH_UP = 3,
    UD_INPUT_KEY_DOWN = 4,
    UD_INPUT_KEY_UP = 5,
    UD_INPUT_SCROLL = 6,
    UD_INPUT_ABORT_ALL_TOUCH = 7
} ud_input_kind_t;

#ifndef UD_INPUT_MOD_SHIFT
#define UD_INPUT_MOD_SHIFT 0x01u
#define UD_INPUT_MOD_CTRL  0x02u
#define UD_INPUT_MOD_ALT   0x04u
#define UD_INPUT_MOD_META  0x08u
#endif

typedef enum ud_log_source {
    UD_LOG_SRC_HILOG = 1,
    UD_LOG_SRC_KMSG = 2,
    UD_LOG_SRC_AVC = 3,
    UD_LOG_SRC_PSTORE = 4,
    UD_LOG_SRC_UEFILOG = 5,
    UD_LOG_SRC_RECOVERY = 6,
    UD_LOG_SRC_AGENT = 7,
    UD_LOG_SRC_ADAPTER_DIAG = 8
} ud_log_source_t;

typedef enum ud_log_level {
    UD_LOG_LEVEL_DEBUG = 1,
    UD_LOG_LEVEL_INFO = 2,
    UD_LOG_LEVEL_WARN = 3,
    UD_LOG_LEVEL_ERROR = 4,
    UD_LOG_LEVEL_FATAL = 5
} ud_log_level_t;

typedef struct ud_mux_hdr {
    uint8_t magic;
    uint8_t version;
    uint8_t channel_id;
    uint8_t flags;
    uint32_t payload_len;
    uint64_t pts_us;
} ud_mux_hdr_t;

typedef struct ud_input_event {
    uint8_t event_kind;
    uint8_t display_id;
    uint16_t pointer_or_slot;
    int32_t x_or_keycode;
    int32_t y_or_scancode;
    int32_t pressure_or_delta_x;
    int32_t delta_y;
    uint32_t modifiers;
} ud_input_event_t;

typedef struct __attribute__((packed)) ud_log_subhdr {
    uint8_t source_id;
    uint8_t level;
    uint16_t reserved;
    uint64_t wall_ts_ms;
} ud_log_subhdr_t;

typedef struct ud_telemetry {
    uint32_t battery_mv;
    int32_t current_ua;
    int16_t temp_decidegc;
    uint8_t soc_pct;
    uint8_t dpms_flags;
    uint16_t brightness_primary;
    uint16_t fps_x10_primary;
    uint16_t fps_x10_secondary;
    uint16_t reserved0;
    uint32_t pd_mv;
    uint32_t pd_ma;
    uint32_t dropped_frames_total;
} ud_telemetry_t;

_Static_assert(sizeof(ud_mux_hdr_t) == 16u, "ud_mux_hdr_t must be 16 bytes");
_Static_assert(sizeof(ud_input_event_t) == 24u, "ud_input_event_t must be 24 bytes");
_Static_assert(sizeof(ud_log_subhdr_t) == 12u, "ud_log_subhdr_t must be 12 bytes");
_Static_assert(sizeof(ud_telemetry_t) == 32u, "ud_telemetry_t must be 32 bytes");

/* Priority rank: 0 = highest (CH_CONTROL), 6 = lowest (CH_LOGS) */
uint8_t ud_channel_priority(uint8_t channel_id);
uint8_t ud_priority_to_channel(uint8_t prio_rank);

ud_status_t ud_mux_validate_hdr(const ud_mux_hdr_t *hdr);
ud_status_t ud_mux_encode_hdr(const ud_mux_hdr_t *hdr, uint8_t out[UD_MUX_HDR_SIZE]);
ud_status_t ud_mux_decode_hdr(const uint8_t in[UD_MUX_HDR_SIZE], ud_mux_hdr_t *out);

ud_status_t ud_input_encode(const ud_input_event_t *ev, uint8_t out[UD_INPUT_RECORD_SIZE]);
ud_status_t ud_input_decode(const uint8_t in[UD_INPUT_RECORD_SIZE], ud_input_event_t *out);

ud_status_t ud_log_encode_subhdr(const ud_log_subhdr_t *sub, uint8_t out[UD_LOG_SUBHDR_SIZE]);
ud_status_t ud_log_decode_subhdr(const uint8_t in[UD_LOG_SUBHDR_SIZE], ud_log_subhdr_t *out);

ud_status_t ud_telemetry_encode(const ud_telemetry_t *tel, uint8_t out[UD_TELEMETRY_SIZE]);
ud_status_t ud_telemetry_decode(const uint8_t in[UD_TELEMETRY_SIZE], ud_telemetry_t *out);

/* Bounded strict-priority mux queue with GOP P-frame & non-error log drop */
#define UD_PRIO_Q_SLOTS_PER_CH 32u

typedef struct ud_mux_frame_slot {
    ud_mux_hdr_t hdr;
    uint8_t *payload;
    uint32_t payload_cap;
    uint64_t queued_us;
} ud_mux_frame_slot_t;

typedef struct ud_ch_queue {
    ud_mux_frame_slot_t slots[UD_PRIO_Q_SLOTS_PER_CH];
    size_t head;
    size_t count;
    size_t peak_count;
    uint64_t peak_wait_us, drops;
} ud_ch_queue_t;

typedef struct ud_prio_queue {
    pthread_mutex_t mu;
    bool initialized;
    ud_ch_queue_t ch[UD_CH_COUNT];
    bool drop_until_idr[2];
    bool backpressure;
    uint64_t dropped_video_frames;
    uint64_t dropped_audio_frames;
    uint64_t dropped_log_entries;
} ud_prio_queue_t;

ud_status_t ud_prio_queue_init(ud_prio_queue_t *q);
void ud_prio_queue_destroy(ud_prio_queue_t *q);
void ud_prio_queue_set_backpressure(ud_prio_queue_t *q, bool active);
void ud_prio_queue_clear_channel(ud_prio_queue_t *q, uint8_t channel_id);
ud_status_t ud_prio_queue_push(ud_prio_queue_t *q,
                               const ud_mux_hdr_t *hdr,
                               const uint8_t *payload);
ud_status_t ud_prio_queue_pop(ud_prio_queue_t *q,
                              ud_mux_hdr_t *out_hdr,
                              uint8_t *out_payload,
                              size_t out_cap);
ud_status_t ud_prio_queue_pop_dynamic(ud_prio_queue_t *q,
                                      ud_mux_hdr_t *out_hdr,
                                      uint8_t **io_buf,
                                      size_t *io_cap,
                                      size_t header_prefix);
size_t ud_prio_queue_total_count(ud_prio_queue_t *q);
size_t ud_prio_queue_channel_count(ud_prio_queue_t *q, uint8_t channel_id);
uint64_t ud_prio_queue_dropped_video(ud_prio_queue_t *q);
uint64_t ud_prio_queue_dropped_audio(ud_prio_queue_t *q);
uint64_t ud_prio_queue_dropped_logs(ud_prio_queue_t *q);

/* proto_control.c: nanopb static <= 16 KiB encode/decode helpers */
ud_status_t ud_control_encode(const uniodeck_proto_v1_ControlEnvelope *env,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len);
ud_status_t ud_control_decode(const uint8_t *in_buf,
                              size_t in_len,
                              uniodeck_proto_v1_ControlEnvelope *out_env);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_PROTO_MUX_H */
