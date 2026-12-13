#ifndef UNIODECK_DEV_TAP_INGEST_H
#define UNIODECK_DEV_TAP_INGEST_H

#include "agent_config.h"
#include "bridge_2b.h"
#include "capture_2a.h"
#include "flight_ring.h"
#include "noise_ik.h"
#include "privacy_blanker.h"
#include "proto_mux.h"
#include "uitest_bridge.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_TAP_WIRE_MAGIC         0x54415031u /* "TAP1" */
#define UD_TAP_WIRE_HDR_SIZE      24u

#define UD_TAP_STREAM_VIDEO_PRI   1u
#define UD_TAP_STREAM_VIDEO_SEC   2u
#define UD_TAP_STREAM_AUDIO_PCM   3u

#define UD_TAP_FLAG_KEYFRAME      0x01u
#define UD_TAP_FLAG_SECURE        0x02u

/*
 * Encoded media packets received strictly over a local Unix Domain Socket
 * from an authorized system media producer. The device agent never opens
 * raw display or audio kernel device nodes directly.
 */
typedef struct ud_tap_wire_hdr {
    uint32_t magic;
    uint8_t stream_kind;
    uint8_t flags;
    uint16_t reserved;
    uint32_t payload_len;
    uint32_t meta;
    uint64_t pts_us;
} ud_tap_wire_hdr_t;

_Static_assert(sizeof(ud_tap_wire_hdr_t) == 24u, "ud_tap_wire_hdr_t must be 24 bytes");

typedef struct ud_dev_tap_ingest {
    int listen_fd;
    int client_fd;
    char sock_path[UD_MAX_PATH_SHORT];
    bool allow_caller_uid;
    uint32_t extra_allowed_uid;
    uint64_t frames_ingested;
    uint64_t frames_blanked;
    uint64_t frames_dropped;
} ud_dev_tap_ingest_t;

ud_status_t ud_tap_encode_hdr(const ud_tap_wire_hdr_t *hdr, uint8_t out[UD_TAP_WIRE_HDR_SIZE]);
ud_status_t ud_tap_decode_hdr(const uint8_t in[UD_TAP_WIRE_HDR_SIZE], ud_tap_wire_hdr_t *out);

ud_status_t ud_dev_tap_init(ud_dev_tap_ingest_t *tap,
                            const char *sock_path,
                            bool allow_caller_uid,
                            uint32_t extra_allowed_uid);
void ud_dev_tap_close(ud_dev_tap_ingest_t *tap);
ud_status_t ud_dev_tap_accept_once(ud_dev_tap_ingest_t *tap);
ud_status_t ud_dev_tap_ingest_one(ud_dev_tap_ingest_t *tap,
                                  ud_privacy_blanker_t *blanker,
                                  ud_prio_queue_t *queue);
ud_status_t ud_dev_tap_ingest_one_ex(ud_dev_tap_ingest_t *tap,
                                     ud_privacy_blanker_t *blanker,
                                     bool allow_human_lockscreen_preview,
                                     ud_prio_queue_t *queue,
                                     int *out_video_disp);
ud_status_t ud_dev_tap_ingest_packet(ud_dev_tap_ingest_t *tap,
                                     const ud_tap_wire_hdr_t *hdr,
                                     const uint8_t *payload,
                                     ud_privacy_blanker_t *blanker,
                                     ud_prio_queue_t *queue);
ud_status_t ud_dev_tap_ingest_packet_ex(ud_dev_tap_ingest_t *tap,
                                        const ud_tap_wire_hdr_t *hdr,
                                        const uint8_t *payload,
                                        ud_privacy_blanker_t *blanker,
                                        bool allow_human_lockscreen_preview,
                                        ud_prio_queue_t *queue);

/* capability.c */
ud_status_t ud_capability_probe(const ud_agent_config_t *cfg,
                                bool dev_tap_ready,
                                bool bridge_2b_ready,
                                uniodeck_proto_v1_CapabilityManifest *out_manifest);

/* telemetry.c */
typedef struct ud_telemetry_sampler {
    ud_telemetry_t last;
    bool has_last;
    bool override_enabled;
    ud_telemetry_t override_val;
    uint64_t last_emit_us;
    uint16_t live_fps_x10_primary;
    uint16_t live_fps_x10_secondary;
    char sysfs_root[UD_MAX_PATH_SHORT];
} ud_telemetry_sampler_t;

void ud_telemetry_sampler_init(ud_telemetry_sampler_t *s);
void ud_telemetry_sampler_set_override(ud_telemetry_sampler_t *s, const ud_telemetry_t *val);
void ud_telemetry_sampler_set_sysfs_root(ud_telemetry_sampler_t *s, const char *sysfs_root);
void ud_telemetry_sampler_set_live_fps(ud_telemetry_sampler_t *s,
                                       uint16_t fps_x10_primary,
                                       uint16_t fps_x10_secondary);
uint16_t ud_telemetry_normalize_brightness(int64_t raw_brightness, int64_t max_brightness);
ud_status_t ud_telemetry_sampler_poll(ud_telemetry_sampler_t *s,
                                      uint64_t now_us,
                                      uint32_t dropped_frames_total,
                                      ud_telemetry_t *out_snap,
                                      bool *out_should_emit,
                                      bool *out_immediate_dpms_bri);

/* log_collector.c */
#include "flight_ring.h"

typedef struct ud_log_collector {
    uint64_t emitted_count;
    uint64_t suppressed_privacy_count;
} ud_log_collector_t;

void ud_log_collector_init(ud_log_collector_t *lc);
ud_status_t ud_log_collector_emit(ud_log_collector_t *lc,
                                  uint8_t source_id,
                                  uint8_t level,
                                  uint64_t pts_us,
                                  uint64_t wall_ms,
                                  const char *utf8_line,
                                  size_t line_len,
                                  ud_privacy_blanker_t *blanker,
                                  ud_flight_ring_t *ring,
                                  ud_prio_queue_t *queue);

/* transport_loop.c */
#include "noise_ik.h"

#define UD_INPUT_QUEUE_CAP 64u

typedef struct ud_input_queue_item {
    ud_input_event_t ev;
    uint64_t ts_us;
} ud_input_queue_item_t;

typedef struct ud_transport_state {
    ud_agent_config_t cfg;
    ud_tofu_store_t tofu;
    ud_flight_ring_t ring;
    ud_prio_queue_t queue;
    ud_privacy_blanker_t privacy;
    ud_capture_2a_t cap2a;
    ud_capture_2a_t cap2a_secondary;
    ud_input_engine_t input_engine;
    ud_bridge_2b_client_t bridge2b;
    ud_dev_tap_ingest_t dev_tap;
    ud_uitest_bridge_t uitest_bridge;
    ud_telemetry_sampler_t telemetry;
    ud_log_collector_t logs;
    ud_noise_pending_table_t pending_noise;
    ud_noise_session_t active_noise;
    bool dev_tap_ready;
    bool bridge_2b_ready;
    bool video_primary_enabled;
    bool video_secondary_enabled;
    bool audio_enabled;
    bool allow_human_lockscreen_preview;
    uint32_t target_fps_primary;
    uint32_t max_bitrate_kbps_primary;
    uint32_t target_fps_secondary;
    uint32_t max_bitrate_kbps_secondary;
    uint64_t current_conn_epoch;
    char current_session_id[41];
    uint16_t bound_wifi_port;
    char bound_wifi_ip[64];
    char bound_wifi_ipv6[64];
    bool shutdown_requested;
    bool shutdown_for_upgrade;
    int wake_pipe[2];
    pthread_mutex_t live_mu;
    pthread_cond_t video_cv;
    pthread_cond_t aux_cv;
    bool live_sync_initialized;
    bool live_stop;
    bool live_has_active_client;
    bool video_thread_running;
    bool aux_thread_running;
    bool live_pending_idr[2];
    uint64_t live_pending_interaction_us[2];
    ud_fps_window_t live_fps_win[2];
    uint16_t live_fps_x10[2];
    uint64_t last_uitest_blank_us;
    pthread_mutex_t input_mu;
    pthread_cond_t input_cv;
    bool input_sync_initialized;
    bool input_stop;
    bool input_thread_running;
    ud_input_queue_item_t input_ring[UD_INPUT_QUEUE_CAP];
    size_t input_head;
    size_t input_count;
    uint64_t input_coalesced_moves;
    uint64_t input_dropped_events;
    uint16_t input_uinput_touch_mask;
    uint16_t input_uitest_touch_mask;
    int32_t input_uitest_last_x[UD_INPUT_MAX_SLOTS];
    int32_t input_uitest_last_y[UD_INPUT_MAX_SLOTS];
    uint8_t *pending_ui_json;
    size_t pending_ui_len;
    uint32_t pending_ui_req_id;
    uint32_t pending_ui_chunk_idx;
    uint32_t pending_ui_total_chunks;
    uint64_t pending_ui_pts_us;
} ud_transport_state_t;

ud_status_t ud_transport_init(ud_transport_state_t *st, const ud_agent_config_t *cfg);
void ud_transport_destroy(ud_transport_state_t *st);
ud_status_t ud_transport_enqueue_input(ud_transport_state_t *st,
                                       const ud_input_event_t *ev,
                                       uint64_t now_us);
bool ud_transport_get_allow_lockscreen_preview(ud_transport_state_t *st);
ud_status_t ud_transport_handle_control(ud_transport_state_t *st,
                                        bool is_usb_peer,
                                        const uint8_t *pb_bytes,
                                        size_t pb_len,
                                        uint64_t now_us);
ud_status_t ud_transport_get_iface_ipv4(const char *iface_name,
                                        char *out_ip,
                                        size_t out_cap);
ud_status_t ud_transport_bind_wifi(const char *iface_name,
                                   const char *explicit_ip,
                                   uint16_t port,
                                   int *out_fd,
                                   uint16_t *out_bound_port,
                                   char *out_bound_ip,
                                   size_t out_ip_cap);
ud_status_t ud_transport_record_wifi_endpoint(ud_transport_state_t *st,
                                              int wifi_listen_fd);
ud_status_t ud_transport_emit_network_endpoints(ud_transport_state_t *st,
                                                uint32_t request_id,
                                                uint64_t now_us);
ud_status_t ud_transport_recv_raw_exact(int fd,
                                        uint8_t *buf,
                                        size_t len,
                                        int timeout_ms);
ud_status_t ud_transport_serve_fds(ud_transport_state_t *st,
                                   int uds_listen_fd,
                                   int wifi_listen_fd,
                                   int max_sessions);
ud_status_t ud_transport_serve_dual(ud_transport_state_t *st,
                                    const char *uds_path,
                                    const char *wifi_bind_ip,
                                    uint16_t wifi_port,
                                    int max_sessions);
ud_status_t ud_transport_serve_uds(ud_transport_state_t *st,
                                   const char *uds_path,
                                   int max_sessions);
ud_status_t ud_transport_serve_wifi_fd(ud_transport_state_t *st,
                                       int listen_fd,
                                       int max_sessions);
ud_status_t ud_transport_serve_wifi(ud_transport_state_t *st,
                                    const char *bind_ip,
                                    uint16_t port,
                                    int max_sessions);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_DEV_TAP_INGEST_H */
