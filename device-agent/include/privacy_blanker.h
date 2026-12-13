#ifndef UNIODECK_PRIVACY_BLANKER_H
#define UNIODECK_PRIVACY_BLANKER_H

#include "agent_config.h"
#include "proto_mux.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ud_privacy_blanker {
    pthread_mutex_t mu;
    bool initialized;
    bool atomic_capable;
    bool blanked;
    bool flag_secure;
    bool lockscreen_active;
    bool password_input_focused;
    char reason[49];
    uint64_t blank_transitions;
    uint64_t blocked_video_frames;
    uint64_t blocked_ui_trees;
    uint64_t blocked_sensitive_logs;
    uint64_t blocked_clipboard_ops;
} ud_privacy_blanker_t;

ud_status_t ud_privacy_init(ud_privacy_blanker_t *pb, bool atomic_capable);
void ud_privacy_destroy(ud_privacy_blanker_t *pb);

ud_status_t ud_privacy_update(ud_privacy_blanker_t *pb,
                              bool flag_secure,
                              bool lockscreen_active,
                              bool password_input_focused,
                              const char *reason,
                              bool *out_changed,
                              uniodeck_proto_v1_PrivacyState *out_state);

bool ud_privacy_is_blanked(ud_privacy_blanker_t *pb);
void ud_privacy_get_state(ud_privacy_blanker_t *pb,
                          uniodeck_proto_v1_PrivacyState *out_state);

/* Build a payload_len == 0 FLAG_PRIVACY_BLANK mux header for a video channel */
ud_status_t ud_privacy_build_blank_frame(uint8_t video_channel_id,
                                         uint64_t pts_us,
                                         ud_mux_hdr_t *out_hdr);

/* Cross-channel barriers */
bool ud_privacy_gate_video(ud_privacy_blanker_t *pb,
                           uint8_t video_channel_id,
                           uint64_t pts_us,
                           bool per_frame_secure,
                           ud_mux_hdr_t *out_blank_hdr);

bool ud_privacy_gate_video_ex(ud_privacy_blanker_t *pb,
                              uint8_t video_channel_id,
                              uint64_t pts_us,
                              bool per_frame_secure,
                              bool allow_human_lockscreen_preview,
                              ud_mux_hdr_t *out_blank_hdr);

bool ud_privacy_gate_ui_tree(ud_privacy_blanker_t *pb);
bool ud_privacy_gate_clipboard(ud_privacy_blanker_t *pb);
bool ud_privacy_gate_log_line(ud_privacy_blanker_t *pb,
                              uint8_t source_id,
                              const char *utf8_line,
                              size_t line_len);

/* Emits PrivacyState control frame + zero-byte FLAG_PRIVACY_BLANK video marker */
ud_status_t ud_privacy_emit_blank_barrier(ud_privacy_blanker_t *pb,
                                          ud_prio_queue_t *q,
                                          uint32_t request_id,
                                          uint64_t pts_us,
                                          bool include_secondary);

ud_status_t ud_privacy_emit_blank_barrier_ex(ud_privacy_blanker_t *pb,
                                             ud_prio_queue_t *q,
                                             uint32_t request_id,
                                             uint64_t pts_us,
                                             bool include_secondary,
                                             bool allow_primary_preview);

/* Parse read-only hidumper 3704/4606 text outputs into privacy flags */
void ud_privacy_parse_ohos_dumps(const char *dump_3704,
                                 size_t len_3704,
                                 const char *dump_4606,
                                 size_t len_4606,
                                 bool *out_flag_secure,
                                 bool *out_lockscreen,
                                 bool *out_pwd_focus,
                                 char *out_reason,
                                 size_t reason_cap);

/* Read-only OHOS lockscreen/privacy probe via fork+execve+pipe on /system/bin/hidumper */
ud_status_t ud_privacy_probe_ohos(bool *out_flag_secure,
                                  bool *out_lockscreen,
                                  bool *out_pwd_focus,
                                  char *out_reason,
                                  size_t reason_cap);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_PRIVACY_BLANKER_H */
