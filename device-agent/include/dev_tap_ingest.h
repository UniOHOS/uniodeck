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
#define UD_TAP_MAX_BATCH_PACKETS  16u
#define UD_AUDIO_TAP_RETRY_US     1000000ULL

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

typedef struct ud_tap_stream_reader {
    uint8_t hdr_buf[UD_TAP_WIRE_HDR_SIZE];
    size_t hdr_got;
    ud_tap_wire_hdr_t hdr;
    uint8_t *payload_buf;
    size_t payload_cap;
    size_t payload_got;
    bool have_hdr;
} ud_tap_stream_reader_t;

typedef struct ud_dev_tap_ingest {
    int listen_fd;
    int client_fd;
    char sock_path[UD_MAX_PATH_SHORT];
    bool allow_caller_uid;
    uint32_t extra_allowed_uid;
    ud_tap_stream_reader_t reader;
    uint64_t frames_ingested;
    uint64_t frames_blanked;
    uint64_t frames_dropped;
    uint64_t frames_dropped_disabled;
} ud_dev_tap_ingest_t;

typedef struct ud_audio_tap_client {
    int fd;
    bool connecting;
    bool enabled;
    bool auto_discover;
    char sock_path[UD_MAX_PATH_SOCK];
    char resolved_path[UD_MAX_PATH_SOCK];
    uint64_t last_connect_attempt_us;
    uint64_t reconnect_interval_us;
    ud_tap_stream_reader_t reader;
    uint64_t frames_ingested;
    uint64_t frames_dropped_disabled;
    uint64_t frames_dropped_queue;
    uint64_t auth_rejections;
} ud_audio_tap_client_t;

ud_status_t ud_tap_encode_hdr(const ud_tap_wire_hdr_t *hdr, uint8_t out[UD_TAP_WIRE_HDR_SIZE]);
ud_status_t ud_tap_decode_hdr(const uint8_t in[UD_TAP_WIRE_HDR_SIZE], ud_tap_wire_hdr_t *out);

void ud_tap_stream_reader_reset(ud_tap_stream_reader_t *r);

ud_status_t ud_dev_tap_init(ud_dev_tap_ingest_t *tap,
                            const char *sock_path,
                            bool allow_caller_uid,
                            uint32_t extra_allowed_uid);
void ud_dev_tap_close(ud_dev_tap_ingest_t *tap);
void ud_dev_tap_disconnect_client(ud_dev_tap_ingest_t *tap);
ud_status_t ud_dev_tap_accept_once(ud_dev_tap_ingest_t *tap);
ud_status_t ud_dev_tap_ingest_one(ud_dev_tap_ingest_t *tap,
                                  ud_privacy_blanker_t *blanker,
                                  ud_prio_queue_t *queue);
ud_status_t ud_dev_tap_ingest_one_ex(ud_dev_tap_ingest_t *tap,
                                     ud_privacy_blanker_t *blanker,
                                     bool allow_human_lockscreen_preview,
                                     ud_prio_queue_t *queue,
                                     int *out_video_disp);
ud_status_t ud_dev_tap_drain_nonblock(ud_dev_tap_ingest_t *tap,
                                      ud_privacy_blanker_t *blanker,
                                      bool allow_human_lockscreen_preview,
                                      bool audio_enabled,
                                      ud_prio_queue_t *queue,
                                      size_t max_packets,
                                      bool *out_saw_video,
                                      bool *out_saw_audio,
                                      int *out_last_video_disp);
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

void ud_audio_tap_init(ud_audio_tap_client_t *client,
                       const char *sock_path,
                       bool auto_discover);
void ud_audio_tap_disconnect(ud_audio_tap_client_t *client);
void ud_audio_tap_close(ud_audio_tap_client_t *client);
bool ud_audio_tap_is_connected(const ud_audio_tap_client_t *client);
ud_status_t ud_audio_tap_try_connect(ud_audio_tap_client_t *client, uint64_t now_us);
ud_status_t ud_audio_tap_finish_connect(ud_audio_tap_client_t *client);
ud_status_t ud_audio_tap_drain_nonblock(ud_audio_tap_client_t *client,
                                        bool audio_enabled,
                                        ud_prio_queue_t *queue,
                                        size_t max_packets,
                                        size_t *out_packets_processed);

/* capability.c */
ud_status_t ud_capability_probe_ex(const ud_agent_config_t *cfg,
                                   bool dev_tap_video_ready,
                                   bool dev_tap_audio_ready,
                                   bool bridge_2b_ready,
                                   uniodeck_proto_v1_CapabilityManifest *out_manifest);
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
#define UD_BOUND_CTRL_QUEUE_CAP 32u

typedef enum ud_tx_transport {
    UD_TX_TRANSPORT_NONE = 0,
    UD_TX_TRANSPORT_UDS = 1,
    UD_TX_TRANSPORT_WIFI = 2
} ud_tx_transport_t;

typedef struct ud_bound_ctrl_item {
    ud_tx_transport_t target_transport;
    uint64_t target_conn_gen;
    ud_mux_hdr_t hdr;
    uint8_t *payload;
    size_t payload_len;
} ud_bound_ctrl_item_t;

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
    ud_audio_tap_client_t audio_tap;
    ud_uitest_bridge_t uitest_bridge;
    ud_telemetry_sampler_t telemetry;
    ud_log_collector_t logs;
    ud_noise_pending_table_t pending_noise;
    ud_noise_session_t active_noise;
    bool dev_tap_video_ready;
    bool dev_tap_audio_ready;
    bool dev_tap_seen_audio;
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
    uint64_t pending_ui_conn_epoch;
    ud_tx_transport_t pending_ui_transport;
    uint64_t pending_ui_conn_gen;
    /* Transport-bound control replies (pinned strictly to originating transport + conn_gen) */
    ud_bound_ctrl_item_t bound_ctrl[UD_BOUND_CTRL_QUEUE_CAP];
    size_t bound_ctrl_count;
    /* Dedicated asynchronous UI tree capture worker state (keeps poll/heartbeat loop non-blocking) */
    pthread_mutex_t ui_tree_mu;
    pthread_cond_t ui_tree_cv;
    bool ui_tree_sync_initialized;
    bool ui_tree_stop;
    bool ui_tree_thread_running;
    bool ui_tree_job_pending;
    uint64_t ui_tree_conn_epoch;
    uint64_t uds_conn_gen_seq;
    uint64_t uds_active_conn_gen;
    uint64_t wifi_conn_gen_seq;
    uint64_t wifi_active_conn_gen;
    uint64_t ui_tree_cancel_gen;
    uint64_t ui_tree_req_gen;
    uint64_t ui_tree_req_conn_epoch;
    ud_tx_transport_t ui_tree_req_transport;
    uint64_t ui_tree_req_conn_gen;
    uint32_t ui_tree_req_id;
    uint64_t ui_tree_req_pts_us;
    bool ui_tree_result_ready;
    uint64_t ui_tree_result_gen;
    uint64_t ui_tree_result_conn_epoch;
    ud_tx_transport_t ui_tree_result_transport;
    uint64_t ui_tree_result_conn_gen;
    uint32_t ui_tree_result_req_id;
    uint64_t ui_tree_result_pts_us;
    ud_status_t ui_tree_result_status;
    bool ui_tree_result_privacy_blocked;
    uint8_t *ui_tree_result_json;
    size_t ui_tree_result_len;
    char ui_tree_uitest_bin[256];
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
