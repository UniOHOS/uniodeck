#define _GNU_SOURCE
#include "dev_tap_ingest.h"
#include "log_stream.h"
#include "monocypher.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define UD_MAX_UI_TREE_BYTES       (2u * 1024u * 1024u)
#define UD_UI_TREE_BATCH_CHUNKS    1u
#define UD_LIVE_PRIVACY_INTERVAL   1000000ULL

static void wake_main_poll(const ud_transport_state_t *st);
static void record_live_fps_sample(ud_transport_state_t *st, size_t disp_idx, uint64_t now_us);

static void on_uitest_frame_cb(bool is_h264,
                               bool is_keyframe,
                               uint64_t pts_us,
                               const uint8_t *payload,
                               size_t payload_len,
                               void *user_ctx)
{
    ud_transport_state_t *st = (ud_transport_state_t *)user_ctx;
    if (st == NULL || payload == NULL || payload_len == 0u || payload_len > UD_MAX_FRAME_PAYLOAD) {
        return;
    }

    bool active = false;
    bool vid_pri = false;
    bool tap_video_ready = false;
    bool allow_preview = false;
    if (st->live_sync_initialized) {
        pthread_mutex_lock(&st->live_mu);
        active = st->live_has_active_client;
        vid_pri = st->video_primary_enabled;
        tap_video_ready = st->dev_tap_video_ready;
        allow_preview = st->allow_human_lockscreen_preview;
        pthread_mutex_unlock(&st->live_mu);
    } else {
        active = st->live_has_active_client;
        vid_pri = st->video_primary_enabled;
        tap_video_ready = st->dev_tap_video_ready;
        allow_preview = st->allow_human_lockscreen_preview;
    }

    if (!active || !vid_pri || tap_video_ready) {
        return;
    }

    uint64_t now_us = ud_monotonic_us();
    uint64_t frame_pts = (pts_us > 0u) ? pts_us : now_us;
    ud_mux_hdr_t blank_hdr;
    bool woke = false;

    /* Strict privacy blanker barrier: NEVER write lockscreen frames to ud_flight_ring */
    if (!ud_privacy_gate_video_ex(&st->privacy, UD_CH_VIDEO_PRIMARY, frame_pts, false,
                                  allow_preview, &blank_hdr)) {
        bool emit_blank = false;
        if (st->live_sync_initialized) {
            pthread_mutex_lock(&st->live_mu);
            if (st->last_uitest_blank_us == 0u ||
                (now_us >= st->last_uitest_blank_us &&
                 (now_us - st->last_uitest_blank_us) >= UD_LIVE_PRIVACY_INTERVAL)) {
                st->last_uitest_blank_us = now_us;
                emit_blank = true;
            }
            pthread_mutex_unlock(&st->live_mu);
        } else {
            emit_blank = true;
        }
        if (emit_blank && ud_prio_queue_push(&st->queue, &blank_hdr, NULL) == UD_OK) {
            woke = true;
        }
    } else {
        if (st->live_sync_initialized) {
            pthread_mutex_lock(&st->live_mu);
            st->last_uitest_blank_us = 0u;
            pthread_mutex_unlock(&st->live_mu);
        } else {
            st->last_uitest_blank_us = 0u;
        }
        record_live_fps_sample(st, 0u, now_us);

        /* Strictly outbound mux queue only, NEVER ud_flight_ring */
        ud_mux_hdr_t vhdr;
        vhdr.magic = UD_MUX_MAGIC;
        vhdr.version = UD_MUX_VERSION;
        vhdr.channel_id = UD_CH_VIDEO_PRIMARY;
        vhdr.flags = (is_keyframe || !is_h264) ? UD_FLAG_KEYFRAME : 0u;
        vhdr.payload_len = (uint32_t)payload_len;
        vhdr.pts_us = frame_pts;
        if (ud_prio_queue_push(&st->queue, &vhdr, payload) == UD_OK) {
            woke = true;
        }
    }

    if (woke) {
        wake_main_poll(st);
    }
}

static void on_uitest_hello_cb(const char *engine,
                               uint32_t video_w,
                               uint32_t video_h,
                               uint32_t logical_w,
                               uint32_t logical_h,
                               uint32_t fps,
                               void *user_ctx)
{
    (void)engine;
    (void)video_w;
    (void)video_h;
    (void)fps;
    ud_transport_state_t *st = (ud_transport_state_t *)user_ctx;
    if (st == NULL) {
        return;
    }
    if (logical_w >= 64u && logical_h >= 64u) {
        ud_input_engine_set_display_size(&st->input_engine, logical_w, logical_h);
    }
}

static void on_uitest_disconnect_cb(void *user_ctx)
{
    ud_transport_state_t *st = (ud_transport_state_t *)user_ctx;
    if (st == NULL || !st->live_sync_initialized) {
        return;
    }
    pthread_mutex_lock(&st->live_mu);
    st->live_pending_idr[0] = true;
    pthread_cond_signal(&st->video_cv);
    pthread_mutex_unlock(&st->live_mu);
}

static uint16_t effective_wifi_port(const ud_transport_state_t *st)
{
    if (st->bound_wifi_port != 0u) {
        return st->bound_wifi_port;
    }
    return st->cfg.wifi_port;
}

static void effective_wifi_ipv4(const ud_transport_state_t *st, char *out_ip, size_t out_cap)
{
    if (out_ip == NULL || out_cap == 0u) {
        return;
    }
    out_ip[0] = '\0';
    if (st->bound_wifi_ip[0] != '\0') {
        ud_strlcpy(out_ip, st->bound_wifi_ip, out_cap);
        return;
    }
    if (st->cfg.wifi_bind_ip[0] != '\0') {
        ud_strlcpy(out_ip, st->cfg.wifi_bind_ip, out_cap);
        return;
    }
    char iface_ip[64];
    if (ud_transport_get_iface_ipv4(st->cfg.wifi_iface, iface_ip, sizeof(iface_ip)) == UD_OK) {
        ud_strlcpy(out_ip, iface_ip, out_cap);
    }
}

static ud_status_t enqueue_control_env(ud_prio_queue_t *q,
                                       const uniodeck_proto_v1_ControlEnvelope *env,
                                       uint64_t pts_us)
{
    uint8_t *buf = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    if (buf == NULL) {
        return UD_ERR_IO;
    }
    size_t len = 0u;
    ud_status_t st = ud_control_encode(env, buf, UD_MAX_CONTROL_PAYLOAD, &len);
    if (st == UD_OK) {
        ud_mux_hdr_t hdr;
        hdr.magic = UD_MUX_MAGIC;
        hdr.version = UD_MUX_VERSION;
        hdr.channel_id = UD_CH_CONTROL;
        hdr.flags = 0u;
        hdr.payload_len = (uint32_t)len;
        hdr.pts_us = pts_us;
        st = ud_prio_queue_push(q, &hdr, buf);
    }
    crypto_wipe(buf, UD_MAX_CONTROL_PAYLOAD);
    free(buf);
    return st;
}

static ud_status_t replay_to_queue_cb(const ud_mux_hdr_t *hdr,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      void *user_ctx)
{
    (void)payload_len;
    ud_prio_queue_t *q = (ud_prio_queue_t *)user_ctx;
    return ud_prio_queue_push(q, hdr, payload);
}

static void set_fd_nonblock(int fd)
{
    if (fd < 0) {
        return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

static void clear_pending_ui_tree(ud_transport_state_t *st)
{
    if (st == NULL) {
        return;
    }
    if (st->pending_ui_json != NULL) {
        crypto_wipe(st->pending_ui_json, st->pending_ui_len);
        free(st->pending_ui_json);
        st->pending_ui_json = NULL;
    }
    st->pending_ui_len = 0u;
    st->pending_ui_req_id = 0u;
    st->pending_ui_chunk_idx = 0u;
    st->pending_ui_total_chunks = 0u;
    st->pending_ui_pts_us = 0u;
    st->pending_ui_conn_epoch = 0u;
    st->pending_ui_transport = UD_TX_TRANSPORT_NONE;
    st->pending_ui_conn_gen = 0u;
}

static uint64_t active_conn_gen_for_transport_locked(const ud_transport_state_t *st,
                                                     ud_tx_transport_t transport)
{
    if (st == NULL) {
        return 0u;
    }
    if (transport == UD_TX_TRANSPORT_UDS) {
        return st->uds_active_conn_gen;
    }
    if (transport == UD_TX_TRANSPORT_WIFI) {
        return st->wifi_active_conn_gen;
    }
    return 0u;
}

static uint64_t get_active_conn_gen_for_transport(ud_transport_state_t *st,
                                                  ud_tx_transport_t transport)
{
    if (st == NULL || transport == UD_TX_TRANSPORT_NONE) {
        return 0u;
    }
    if (!st->ui_tree_sync_initialized) {
        return active_conn_gen_for_transport_locked(st, transport);
    }
    pthread_mutex_lock(&st->ui_tree_mu);
    uint64_t gen = active_conn_gen_for_transport_locked(st, transport);
    pthread_mutex_unlock(&st->ui_tree_mu);
    return gen;
}

static void clear_bound_ctrl_item(ud_bound_ctrl_item_t *it)
{
    if (it == NULL) {
        return;
    }
    if (it->payload != NULL) {
        crypto_wipe(it->payload, it->payload_len);
        free(it->payload);
    }
    memset(it, 0, sizeof(*it));
}

static void clear_bound_ctrl_for_transport(ud_transport_state_t *st,
                                           ud_tx_transport_t transport)
{
    if (st == NULL) {
        return;
    }
    size_t write_idx = 0u;
    for (size_t i = 0u; i < st->bound_ctrl_count; ++i) {
        bool drop = (transport == UD_TX_TRANSPORT_NONE) ||
                    (st->bound_ctrl[i].target_transport == transport);
        if (drop) {
            clear_bound_ctrl_item(&st->bound_ctrl[i]);
        } else {
            if (write_idx != i) {
                st->bound_ctrl[write_idx] = st->bound_ctrl[i];
                memset(&st->bound_ctrl[i], 0, sizeof(st->bound_ctrl[i]));
            }
            write_idx++;
        }
    }
    st->bound_ctrl_count = write_idx;
}

static void prune_stale_bound_outbound(ud_transport_state_t *st)
{
    if (st == NULL) {
        return;
    }
    uint64_t uds_gen = 0u;
    uint64_t wifi_gen = 0u;
    if (st->ui_tree_sync_initialized) {
        pthread_mutex_lock(&st->ui_tree_mu);
        uds_gen = st->uds_active_conn_gen;
        wifi_gen = st->wifi_active_conn_gen;
        pthread_mutex_unlock(&st->ui_tree_mu);
    } else {
        uds_gen = st->uds_active_conn_gen;
        wifi_gen = st->wifi_active_conn_gen;
    }

    if (st->pending_ui_json != NULL) {
        uint64_t cur = (st->pending_ui_transport == UD_TX_TRANSPORT_UDS)
                           ? uds_gen
                           : ((st->pending_ui_transport == UD_TX_TRANSPORT_WIFI) ? wifi_gen : 0u);
        if (st->pending_ui_conn_gen == 0u || cur != st->pending_ui_conn_gen) {
            clear_pending_ui_tree(st);
        }
    }

    size_t write_idx = 0u;
    for (size_t i = 0u; i < st->bound_ctrl_count; ++i) {
        ud_bound_ctrl_item_t *it = &st->bound_ctrl[i];
        uint64_t cur = (it->target_transport == UD_TX_TRANSPORT_UDS)
                           ? uds_gen
                           : ((it->target_transport == UD_TX_TRANSPORT_WIFI) ? wifi_gen : 0u);
        if (it->target_conn_gen == 0u || cur != it->target_conn_gen) {
            clear_bound_ctrl_item(it);
        } else {
            if (write_idx != i) {
                st->bound_ctrl[write_idx] = st->bound_ctrl[i];
                memset(&st->bound_ctrl[i], 0, sizeof(st->bound_ctrl[i]));
            }
            write_idx++;
        }
    }
    st->bound_ctrl_count = write_idx;
}

static bool has_bound_ctrl_item_for(const ud_transport_state_t *st,
                                    ud_tx_transport_t transport,
                                    uint64_t active_conn_gen)
{
    if (st == NULL || transport == UD_TX_TRANSPORT_NONE || active_conn_gen == 0u) {
        return false;
    }
    for (size_t i = 0u; i < st->bound_ctrl_count; ++i) {
        if (st->bound_ctrl[i].target_transport == transport &&
            st->bound_ctrl[i].target_conn_gen == active_conn_gen) {
            return true;
        }
    }
    return false;
}

static bool has_bound_outbound_for(const ud_transport_state_t *st,
                                   ud_tx_transport_t transport,
                                   uint64_t active_conn_gen)
{
    if (st == NULL || transport == UD_TX_TRANSPORT_NONE || active_conn_gen == 0u) {
        return false;
    }
    if (st->pending_ui_json != NULL &&
        st->pending_ui_transport == transport &&
        st->pending_ui_conn_gen == active_conn_gen) {
        return true;
    }
    return has_bound_ctrl_item_for(st, transport, active_conn_gen);
}

static ud_status_t enqueue_bound_control_env(ud_transport_state_t *st,
                                             ud_tx_transport_t target_transport,
                                             uint64_t target_conn_gen,
                                             const uniodeck_proto_v1_ControlEnvelope *env,
                                             uint64_t pts_us)
{
    if (st == NULL || env == NULL ||
        target_transport == UD_TX_TRANSPORT_NONE || target_conn_gen == 0u) {
        return UD_ERR_INVALID_ARG;
    }
    prune_stale_bound_outbound(st);
    if (get_active_conn_gen_for_transport(st, target_transport) != target_conn_gen) {
        return UD_OK;
    }
    if (st->bound_ctrl_count >= UD_BOUND_CTRL_QUEUE_CAP) {
        return UD_ERR_FULL;
    }
    uint8_t *tmp = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    if (tmp == NULL) {
        return UD_ERR_IO;
    }
    size_t len = 0u;
    ud_status_t rc = ud_control_encode(env, tmp, UD_MAX_CONTROL_PAYLOAD, &len);
    uint8_t *pl = NULL;
    if (rc == UD_OK && len > 0u) {
        pl = (uint8_t *)malloc(len);
        if (pl == NULL) {
            rc = UD_ERR_IO;
        } else {
            memcpy(pl, tmp, len);
        }
    }
    crypto_wipe(tmp, UD_MAX_CONTROL_PAYLOAD);
    free(tmp);
    if (rc != UD_OK) {
        return rc;
    }

    ud_bound_ctrl_item_t *slot = &st->bound_ctrl[st->bound_ctrl_count++];
    memset(slot, 0, sizeof(*slot));
    slot->target_transport = target_transport;
    slot->target_conn_gen = target_conn_gen;
    slot->hdr.magic = UD_MUX_MAGIC;
    slot->hdr.version = UD_MUX_VERSION;
    slot->hdr.channel_id = UD_CH_CONTROL;
    slot->hdr.flags = 0u;
    slot->hdr.payload_len = (uint32_t)len;
    slot->hdr.pts_us = pts_us;
    slot->payload = pl;
    slot->payload_len = len;
    return UD_OK;
}

static ud_status_t enqueue_control_reply(ud_transport_state_t *st,
                                         ud_tx_transport_t target_transport,
                                         uint64_t target_conn_gen,
                                         const uniodeck_proto_v1_ControlEnvelope *env,
                                         uint64_t pts_us)
{
    if (target_transport != UD_TX_TRANSPORT_NONE && target_conn_gen != 0u) {
        return enqueue_bound_control_env(st, target_transport, target_conn_gen, env, pts_us);
    }
    return enqueue_control_env(&st->queue, env, pts_us);
}

static ud_status_t pop_bound_control_for(ud_transport_state_t *st,
                                         ud_tx_transport_t transport,
                                         uint64_t active_conn_gen,
                                         ud_mux_hdr_t *out_hdr,
                                         uint8_t **io_buf,
                                         size_t *io_cap,
                                         size_t header_prefix)
{
    if (st == NULL || out_hdr == NULL || io_buf == NULL || io_cap == NULL ||
        transport == UD_TX_TRANSPORT_NONE || active_conn_gen == 0u) {
        return UD_ERR_EMPTY;
    }
    for (size_t i = 0u; i < st->bound_ctrl_count; ++i) {
        ud_bound_ctrl_item_t *it = &st->bound_ctrl[i];
        if (it->target_transport != transport || it->target_conn_gen != active_conn_gen) {
            continue;
        }
        size_t need = header_prefix + it->payload_len;
        if (need > 0u && (*io_buf == NULL || *io_cap < need)) {
            uint8_t *nbuf = (uint8_t *)realloc(*io_buf, need);
            if (nbuf == NULL) {
                return UD_ERR_IO;
            }
            if (need > *io_cap) {
                memset(nbuf + *io_cap, 0, need - *io_cap);
            }
            *io_buf = nbuf;
            *io_cap = need;
        }
        *out_hdr = it->hdr;
        if (it->payload_len > 0u && it->payload != NULL) {
            memcpy(*io_buf + header_prefix, it->payload, it->payload_len);
        }
        clear_bound_ctrl_item(it);
        for (size_t j = i + 1u; j < st->bound_ctrl_count; ++j) {
            st->bound_ctrl[j - 1u] = st->bound_ctrl[j];
        }
        st->bound_ctrl_count--;
        memset(&st->bound_ctrl[st->bound_ctrl_count], 0, sizeof(st->bound_ctrl[0]));
        return UD_OK;
    }
    return UD_ERR_EMPTY;
}

static void clear_async_ui_tree_result_locked(ud_transport_state_t *st)
{
    if (st->ui_tree_result_json != NULL) {
        crypto_wipe(st->ui_tree_result_json, st->ui_tree_result_len);
        free(st->ui_tree_result_json);
        st->ui_tree_result_json = NULL;
    }
    st->ui_tree_result_len = 0u;
    st->ui_tree_result_ready = false;
    st->ui_tree_result_gen = 0u;
    st->ui_tree_result_conn_epoch = 0u;
    st->ui_tree_result_transport = UD_TX_TRANSPORT_NONE;
    st->ui_tree_result_conn_gen = 0u;
    st->ui_tree_result_req_id = 0u;
    st->ui_tree_result_pts_us = 0u;
    st->ui_tree_result_status = UD_ERR_IO;
    st->ui_tree_result_privacy_blocked = false;
}

static uint64_t update_transport_conn_gen(ud_transport_state_t *st,
                                          ud_tx_transport_t transport,
                                          bool connected,
                                          bool clear_all_transports)
{
    if (st == NULL) {
        return 0u;
    }
    ud_tx_transport_t clear_scope = clear_all_transports ? UD_TX_TRANSPORT_NONE : transport;
    clear_bound_ctrl_for_transport(st, clear_scope);
    if (st->pending_ui_json != NULL &&
        (clear_scope == UD_TX_TRANSPORT_NONE ||
         st->pending_ui_transport == clear_scope ||
         st->pending_ui_transport == UD_TX_TRANSPORT_NONE)) {
        clear_pending_ui_tree(st);
    }

    uint64_t next_gen = 0u;
    if (st->ui_tree_sync_initialized) {
        pthread_mutex_lock(&st->ui_tree_mu);
    }
    st->ui_tree_conn_epoch++;
    if (transport == UD_TX_TRANSPORT_UDS) {
        next_gen = connected ? ++st->uds_conn_gen_seq : 0u;
        st->uds_active_conn_gen = next_gen;
    } else if (transport == UD_TX_TRANSPORT_WIFI) {
        next_gen = connected ? ++st->wifi_conn_gen_seq : 0u;
        st->wifi_active_conn_gen = next_gen;
    }
    if (clear_all_transports) {
        if (!connected && transport != UD_TX_TRANSPORT_UDS) {
            st->uds_active_conn_gen = 0u;
        }
        if (!connected && transport != UD_TX_TRANSPORT_WIFI) {
            st->wifi_active_conn_gen = 0u;
        }
    }
    if (clear_scope == UD_TX_TRANSPORT_NONE ||
        st->ui_tree_req_transport == clear_scope ||
        st->ui_tree_req_transport == UD_TX_TRANSPORT_NONE) {
        st->ui_tree_cancel_gen++;
        st->ui_tree_job_pending = false;
    }
    if (st->ui_tree_result_ready &&
        (clear_scope == UD_TX_TRANSPORT_NONE ||
         st->ui_tree_result_transport == clear_scope ||
         st->ui_tree_result_transport == UD_TX_TRANSPORT_NONE)) {
        clear_async_ui_tree_result_locked(st);
    }
    if (st->ui_tree_sync_initialized) {
        pthread_mutex_unlock(&st->ui_tree_mu);
    }
    return next_gen;
}

static void wake_main_poll(const ud_transport_state_t *st);

typedef struct ui_tree_cancel_ctx {
    ud_transport_state_t *st;
    uint64_t req_gen;
    ud_tx_transport_t req_transport;
    uint64_t req_conn_gen;
} ui_tree_cancel_ctx_t;

static bool ui_tree_should_cancel_cb(void *user_ctx)
{
    ui_tree_cancel_ctx_t *ctx = (ui_tree_cancel_ctx_t *)user_ctx;
    if (ctx == NULL || ctx->st == NULL) {
        return true;
    }
    if (ud_daemon_should_stop()) {
        return true;
    }
    pthread_mutex_lock(&ctx->st->ui_tree_mu);
    uint64_t cur_conn_gen = active_conn_gen_for_transport_locked(ctx->st, ctx->req_transport);
    bool cancelled = ctx->st->ui_tree_stop ||
                     ctx->st->ui_tree_cancel_gen != ctx->req_gen ||
                     ctx->req_conn_gen == 0u ||
                     cur_conn_gen != ctx->req_conn_gen;
    pthread_mutex_unlock(&ctx->st->ui_tree_mu);
    return cancelled;
}

static ud_status_t read_and_unlink_ui_json(const char *path,
                                           uint8_t **out_buf,
                                           size_t *out_len);
static ud_status_t pump_pending_ui_tree(ud_transport_state_t *st);

static void *ui_tree_worker_thread(void *arg)
{
    ud_transport_state_t *st = (ud_transport_state_t *)arg;
    for (;;) {
        pthread_mutex_lock(&st->ui_tree_mu);
        while (!st->ui_tree_stop && !ud_daemon_should_stop() && !st->ui_tree_job_pending) {
            (void)pthread_cond_wait(&st->ui_tree_cv, &st->ui_tree_mu);
        }
        if (st->ui_tree_stop || ud_daemon_should_stop()) {
            pthread_mutex_unlock(&st->ui_tree_mu);
            break;
        }
        uint64_t req_gen = st->ui_tree_req_gen;
        uint64_t req_conn_epoch = st->ui_tree_req_conn_epoch;
        ud_tx_transport_t req_transport = st->ui_tree_req_transport;
        uint64_t req_conn_gen = st->ui_tree_req_conn_gen;
        uint32_t req_id = st->ui_tree_req_id;
        uint64_t req_pts_us = st->ui_tree_req_pts_us;
        char uitest_bin[256];
        ud_strlcpy(uitest_bin, st->ui_tree_uitest_bin, sizeof(uitest_bin));
        st->ui_tree_job_pending = false;
        pthread_mutex_unlock(&st->ui_tree_mu);

        char ui_path[512];
        int npath = snprintf(ui_path, sizeof(ui_path), "%s/live_ui_%llu.json",
                             st->cfg.state_dir, (unsigned long long)req_gen);
        uint8_t *json_buf = NULL;
        size_t json_len = 0u;
        ud_status_t res_status = UD_ERR_IO;
        bool privacy_blocked = false;

        if (npath > 0 && (size_t)npath < sizeof(ui_path)) {
            (void)unlink(ui_path);
            char cmd[] = "dumpLayout";
            char flag_p[] = "-p";
            char *argv[] = {uitest_bin, cmd, flag_p, ui_path, NULL};
            ui_tree_cancel_ctx_t cctx = {st, req_gen, req_transport, req_conn_gen};
            ud_status_t est = ud_input_2a_exec_safe_cancelable(
                uitest_bin, argv, 4000, ui_tree_should_cancel_cb, &cctx);
            if (est == UD_OK) {
                if (!ud_privacy_gate_ui_tree(&st->privacy)) {
                    (void)unlink(ui_path);
                    privacy_blocked = true;
                    res_status = UD_ERR_BLOCKED_PRIVACY;
                } else if (read_and_unlink_ui_json(ui_path, &json_buf, &json_len) == UD_OK &&
                           json_buf != NULL && json_len > 0u) {
                    res_status = UD_OK;
                } else {
                    (void)unlink(ui_path);
                    res_status = UD_ERR_IO;
                }
            } else {
                (void)unlink(ui_path);
                res_status = est;
            }
        }

        bool publish = false;
        pthread_mutex_lock(&st->ui_tree_mu);
        uint64_t cur_conn_gen = active_conn_gen_for_transport_locked(st, req_transport);
        if (!st->ui_tree_stop &&
            st->ui_tree_cancel_gen == req_gen &&
            req_transport != UD_TX_TRANSPORT_NONE &&
            req_conn_gen != 0u &&
            cur_conn_gen == req_conn_gen) {
            clear_async_ui_tree_result_locked(st);
            st->ui_tree_result_ready = true;
            st->ui_tree_result_gen = req_gen;
            st->ui_tree_result_conn_epoch = req_conn_epoch;
            st->ui_tree_result_transport = req_transport;
            st->ui_tree_result_conn_gen = req_conn_gen;
            st->ui_tree_result_req_id = req_id;
            st->ui_tree_result_pts_us = req_pts_us;
            st->ui_tree_result_status = res_status;
            st->ui_tree_result_privacy_blocked = privacy_blocked;
            st->ui_tree_result_json = json_buf;
            st->ui_tree_result_len = json_len;
            json_buf = NULL;
            json_len = 0u;
            publish = true;
        }
        pthread_mutex_unlock(&st->ui_tree_mu);

        if (json_buf != NULL) {
            crypto_wipe(json_buf, json_len);
            free(json_buf);
        }
        if (publish) {
            wake_main_poll(st);
        }
    }
    return NULL;
}

static void drain_completed_ui_tree(ud_transport_state_t *st)
{
    if (st == NULL || !st->ui_tree_sync_initialized) {
        return;
    }
    bool ready = false;
    uint64_t res_gen = 0u;
    uint64_t cur_gen = 0u;
    uint64_t res_conn_epoch = 0u;
    ud_tx_transport_t res_transport = UD_TX_TRANSPORT_NONE;
    uint64_t res_conn_gen = 0u;
    uint64_t cur_transport_conn_gen = 0u;
    uint32_t req_id = 0u;
    uint64_t pts_us = 0u;
    ud_status_t res_status = UD_ERR_IO;
    bool privacy_blocked = false;
    uint8_t *json_buf = NULL;
    size_t json_len = 0u;

    pthread_mutex_lock(&st->ui_tree_mu);
    if (st->ui_tree_result_ready) {
        ready = true;
        res_gen = st->ui_tree_result_gen;
        cur_gen = st->ui_tree_cancel_gen;
        res_conn_epoch = st->ui_tree_result_conn_epoch;
        res_transport = st->ui_tree_result_transport;
        res_conn_gen = st->ui_tree_result_conn_gen;
        cur_transport_conn_gen = active_conn_gen_for_transport_locked(st, res_transport);
        req_id = st->ui_tree_result_req_id;
        pts_us = st->ui_tree_result_pts_us;
        res_status = st->ui_tree_result_status;
        privacy_blocked = st->ui_tree_result_privacy_blocked;
        json_buf = st->ui_tree_result_json;
        json_len = st->ui_tree_result_len;
        st->ui_tree_result_json = NULL;
        st->ui_tree_result_len = 0u;
        st->ui_tree_result_ready = false;
        st->ui_tree_result_gen = 0u;
        st->ui_tree_result_conn_epoch = 0u;
        st->ui_tree_result_transport = UD_TX_TRANSPORT_NONE;
        st->ui_tree_result_conn_gen = 0u;
    }
    pthread_mutex_unlock(&st->ui_tree_mu);

    if (!ready) {
        return;
    }
    if (res_gen != cur_gen ||
        res_transport == UD_TX_TRANSPORT_NONE ||
        res_conn_gen == 0u ||
        res_conn_gen != cur_transport_conn_gen) {
        if (json_buf != NULL) {
            crypto_wipe(json_buf, json_len);
            free(json_buf);
        }
        return;
    }

    if (privacy_blocked || !ud_privacy_gate_ui_tree(&st->privacy)) {
        if (json_buf != NULL) {
            crypto_wipe(json_buf, json_len);
            free(json_buf);
        }
        uniodeck_proto_v1_ControlEnvelope *reply =
            (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*reply));
        if (reply != NULL) {
            reply->request_id = req_id;
            reply->which_payload = uniodeck_proto_v1_ControlEnvelope_error_report_tag;
            ud_strlcpy(reply->payload.error_report.code, "ERR_PRIVACY_BLANKED",
                       sizeof(reply->payload.error_report.code));
            ud_strlcpy(reply->payload.error_report.message,
                       "ui tree blocked during privacy blank",
                       sizeof(reply->payload.error_report.message));
            reply->payload.error_report.fatal = false;
            (void)enqueue_bound_control_env(st, res_transport, res_conn_gen, reply, pts_us);
            crypto_wipe(reply, sizeof(*reply));
            free(reply);
        }
        return;
    }

    if (res_status == UD_OK && json_buf != NULL && json_len > 0u) {
        clear_pending_ui_tree(st);
        const size_t chunk_cap =
            sizeof(((uniodeck_proto_v1_ControlEnvelope *)0)->payload.ui_tree_chunk.json_chunk.bytes);
        st->pending_ui_json = json_buf;
        st->pending_ui_len = json_len;
        st->pending_ui_req_id = req_id;
        st->pending_ui_chunk_idx = 0u;
        st->pending_ui_total_chunks = (uint32_t)((json_len + chunk_cap - 1u) / chunk_cap);
        st->pending_ui_pts_us = pts_us;
        st->pending_ui_conn_epoch = res_conn_epoch;
        st->pending_ui_transport = res_transport;
        st->pending_ui_conn_gen = res_conn_gen;
        return;
    }

    if (json_buf != NULL) {
        crypto_wipe(json_buf, json_len);
        free(json_buf);
    }
    uniodeck_proto_v1_ControlEnvelope *reply =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*reply));
    if (reply != NULL) {
        reply->request_id = req_id;
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_error_report_tag;
        ud_strlcpy(reply->payload.error_report.code, "ERR_UITEST_FAILED",
                   sizeof(reply->payload.error_report.code));
        ud_strlcpy(reply->payload.error_report.message, "uitest dumpLayout failed",
                   sizeof(reply->payload.error_report.message));
        reply->payload.error_report.fatal = false;
        (void)enqueue_bound_control_env(st, res_transport, res_conn_gen, reply, pts_us);
        crypto_wipe(reply, sizeof(*reply));
        free(reply);
    }
}

static ud_status_t pump_pending_ui_tree(ud_transport_state_t *st)
{
    if (st == NULL || st->pending_ui_json == NULL) {
        return UD_OK;
    }
    if (st->pending_ui_transport == UD_TX_TRANSPORT_NONE ||
        st->pending_ui_conn_gen == 0u ||
        get_active_conn_gen_for_transport(st, st->pending_ui_transport) != st->pending_ui_conn_gen) {
        clear_pending_ui_tree(st);
        return UD_OK;
    }
    uniodeck_proto_v1_ControlEnvelope *chunk_env =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*chunk_env));
    if (chunk_env == NULL) {
        clear_pending_ui_tree(st);
        return UD_ERR_IO;
    }

    const size_t chunk_cap = sizeof(chunk_env->payload.ui_tree_chunk.json_chunk.bytes);
    size_t sent_in_batch = 0u;
    ud_status_t rc = UD_OK;

    while (st->pending_ui_chunk_idx < st->pending_ui_total_chunks &&
           sent_in_batch < UD_UI_TREE_BATCH_CHUNKS) {
        size_t offset = (size_t)st->pending_ui_chunk_idx * chunk_cap;
        if (offset >= st->pending_ui_len) {
            break;
        }
        size_t rem = st->pending_ui_len - offset;
        size_t take = (rem < chunk_cap) ? rem : chunk_cap;

        memset(chunk_env, 0, sizeof(*chunk_env));
        chunk_env->request_id = st->pending_ui_req_id;
        chunk_env->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        chunk_env->payload.ui_tree_chunk.chunk_index = st->pending_ui_chunk_idx;
        chunk_env->payload.ui_tree_chunk.total_chunks = st->pending_ui_total_chunks;
        chunk_env->payload.ui_tree_chunk.is_request = false;
        chunk_env->payload.ui_tree_chunk.json_chunk.size = (pb_size_t)take;
        memcpy(chunk_env->payload.ui_tree_chunk.json_chunk.bytes,
               st->pending_ui_json + offset,
               take);

        ud_status_t qst = enqueue_bound_control_env(st,
                                                    st->pending_ui_transport,
                                                    st->pending_ui_conn_gen,
                                                    chunk_env,
                                                    st->pending_ui_pts_us);
        if (qst == UD_ERR_FULL) {
            /* Queue full: leave remaining chunks for next flush cycle */
            break;
        }
        if (qst != UD_OK) {
            rc = qst;
            clear_pending_ui_tree(st);
            break;
        }
        st->pending_ui_chunk_idx++;
        sent_in_batch++;
    }

    crypto_wipe(chunk_env, sizeof(*chunk_env));
    free(chunk_env);

    if (st->pending_ui_json != NULL &&
        st->pending_ui_chunk_idx >= st->pending_ui_total_chunks) {
        clear_pending_ui_tree(st);
    }
    return rc;
}

static ud_status_t read_and_unlink_ui_json(const char *path,
                                           uint8_t **out_buf,
                                           size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0u;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        (void)unlink(path);
        return UD_ERR_IO;
    }

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size <= 0) {
        close(fd);
        (void)unlink(path);
        return UD_ERR_IO;
    }
    if ((uint64_t)fst.st_size > (uint64_t)UD_MAX_UI_TREE_BYTES) {
        close(fd);
        (void)unlink(path);
        return UD_ERR_BOUNDS;
    }

    size_t want = (size_t)fst.st_size;
    uint8_t *buf = (uint8_t *)malloc(want);
    if (buf == NULL) {
        close(fd);
        (void)unlink(path);
        return UD_ERR_IO;
    }

    size_t got = 0u;
    while (got < want) {
        ssize_t n = read(fd, buf + got, want - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlink(path);
            crypto_wipe(buf, want);
            free(buf);
            return UD_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }

    close(fd);
    (void)unlink(path);

    if (got == 0u) {
        crypto_wipe(buf, want);
        free(buf);
        return UD_ERR_IO;
    }

    *out_buf = buf;
    *out_len = got;
    return UD_OK;
}

ud_status_t ud_transport_init(ud_transport_state_t *st, const ud_agent_config_t *cfg)
{
    if (st == NULL || cfg == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(st, 0, sizeof(*st));
    st->cfg = *cfg;
    st->wake_pipe[0] = -1;
    st->wake_pipe[1] = -1;
    st->dev_tap.listen_fd = -1;
    st->dev_tap.client_fd = -1;
    st->audio_tap.fd = -1;
    st->uitest_bridge.listen_fd = -1;
    st->uitest_bridge.client_fd = -1;
    st->uitest_bridge.child_pid = -1;

    if (pipe2(st->wake_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return UD_ERR_IO;
    }

    if (pthread_mutex_init(&st->live_mu, NULL) != 0) {
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        pthread_mutex_destroy(&st->live_mu);
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    int vrc = pthread_cond_init(&st->video_cv, &cattr);
    int arc = (vrc == 0) ? pthread_cond_init(&st->aux_cv, &cattr) : -1;
    pthread_condattr_destroy(&cattr);
    if (vrc != 0 || arc != 0) {
        if (vrc == 0) {
            pthread_cond_destroy(&st->video_cv);
        }
        pthread_mutex_destroy(&st->live_mu);
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    st->live_sync_initialized = true;

    if (pthread_mutex_init(&st->input_mu, NULL) != 0) {
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    if (pthread_cond_init(&st->input_cv, NULL) != 0) {
        pthread_mutex_destroy(&st->input_mu);
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    st->input_sync_initialized = true;

    if (pthread_mutex_init(&st->ui_tree_mu, NULL) != 0) {
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    if (pthread_cond_init(&st->ui_tree_cv, NULL) != 0) {
        pthread_mutex_destroy(&st->ui_tree_mu);
        ud_transport_destroy(st);
        return UD_ERR_IO;
    }
    st->ui_tree_sync_initialized = true;
    st->ui_tree_conn_epoch = 1u;
    ud_strlcpy(st->ui_tree_uitest_bin, "/system/bin/uitest", sizeof(st->ui_tree_uitest_bin));
#ifdef UNIODECK_TESTING
    {
        const char *test_uitest = getenv("UNIODECK_UITEST_BIN");
        if (test_uitest != NULL && test_uitest[0] != '\0') {
            ud_strlcpy(st->ui_tree_uitest_bin, test_uitest, sizeof(st->ui_tree_uitest_bin));
        }
    }
#endif

    ud_status_t rc = ud_input_engine_init(&st->input_engine, NULL, NULL, NULL);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }

    rc = ud_uds_ensure_dir_0700(cfg->state_dir);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }
    rc = ud_tofu_init(&st->tofu, cfg->tofu_path);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }
    rc = ud_flight_ring_init(&st->ring);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }
    rc = ud_prio_queue_init(&st->queue);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }
    rc = ud_privacy_init(&st->privacy, false);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }

    ud_capture_2a_init(&st->cap2a);
    ud_capture_2a_init(&st->cap2a_secondary);
    ud_fps_window_init(&st->live_fps_win[0]);
    ud_fps_window_init(&st->live_fps_win[1]);
    (void)ud_bridge_2b_init(&st->bridge2b, cfg->bridge_2b_path, 200);
    st->bridge_2b_ready = ud_bridge_2b_probe(&st->bridge2b);
    if (cfg->enable_live_collectors && cfg->dev_tap_path[0] != '\0') {
        (void)ud_dev_tap_init(&st->dev_tap,
                              cfg->dev_tap_path,
                              cfg->allow_caller_uid,
                              cfg->extra_allowed_uid);
    }
    if (cfg->enable_live_collectors &&
        (cfg->audio_tap_path[0] != '\0' || cfg->audio_tap_auto_discover)) {
        ud_audio_tap_init(&st->audio_tap,
                          cfg->audio_tap_path,
                          cfg->audio_tap_auto_discover);
    }
    ud_telemetry_sampler_init(&st->telemetry);
    ud_log_collector_init(&st->logs);
    ud_noise_pending_init(&st->pending_noise);
    rc = ud_uitest_bridge_init(&st->uitest_bridge,
                               on_uitest_frame_cb,
                               on_uitest_hello_cb,
                               on_uitest_disconnect_cb,
                               st);
    if (rc != UD_OK) {
        ud_transport_destroy(st);
        return rc;
    }
    st->allow_human_lockscreen_preview = false;
    st->target_fps_primary = 120u;
    st->max_bitrate_kbps_primary = 0u;
    st->target_fps_secondary = 30u;
    st->max_bitrate_kbps_secondary = 4000u;
    return UD_OK;
}

void ud_transport_destroy(ud_transport_state_t *st)
{
    if (st == NULL) {
        return;
    }
    clear_bound_ctrl_for_transport(st, UD_TX_TRANSPORT_NONE);
    clear_pending_ui_tree(st);
    if (st->ui_tree_sync_initialized) {
        pthread_mutex_lock(&st->ui_tree_mu);
        clear_async_ui_tree_result_locked(st);
        pthread_mutex_unlock(&st->ui_tree_mu);
        pthread_cond_destroy(&st->ui_tree_cv);
        pthread_mutex_destroy(&st->ui_tree_mu);
        st->ui_tree_sync_initialized = false;
    }
    ud_uitest_bridge_destroy(&st->uitest_bridge);
    ud_audio_tap_close(&st->audio_tap);
    ud_dev_tap_close(&st->dev_tap);
    ud_input_engine_destroy(&st->input_engine);
    ud_noise_pending_wipe_all(&st->pending_noise);
    ud_noise_session_wipe(&st->active_noise);
    ud_privacy_destroy(&st->privacy);
    ud_prio_queue_destroy(&st->queue);
    ud_flight_ring_destroy(&st->ring);
    ud_tofu_destroy(&st->tofu);
    if (st->input_sync_initialized) {
        pthread_cond_destroy(&st->input_cv);
        pthread_mutex_destroy(&st->input_mu);
        st->input_sync_initialized = false;
    }
    if (st->live_sync_initialized) {
        pthread_cond_destroy(&st->aux_cv);
        pthread_cond_destroy(&st->video_cv);
        pthread_mutex_destroy(&st->live_mu);
        st->live_sync_initialized = false;
    }
    if (st->wake_pipe[0] >= 0) {
        close(st->wake_pipe[0]);
        st->wake_pipe[0] = -1;
    }
    if (st->wake_pipe[1] >= 0) {
        close(st->wake_pipe[1]);
        st->wake_pipe[1] = -1;
    }
}

ud_status_t ud_transport_enqueue_input(ud_transport_state_t *st,
                                       const ud_input_event_t *ev,
                                       uint64_t now_us)
{
    if (st == NULL || ev == NULL || !st->input_sync_initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&st->input_mu);

    /* Lossless coalescing: overwrite tail TOUCH_MOVE for identical (display, slot) */
    if (ev->event_kind == UD_INPUT_TOUCH_MOVE && st->input_count > 0u) {
        size_t tail_idx = (st->input_head + st->input_count - 1u) % UD_INPUT_QUEUE_CAP;
        ud_input_queue_item_t *tail = &st->input_ring[tail_idx];
        if (tail->ev.event_kind == UD_INPUT_TOUCH_MOVE &&
            tail->ev.display_id == ev->display_id &&
            tail->ev.pointer_or_slot == ev->pointer_or_slot) {
            tail->ev = *ev;
            tail->ts_us = now_us;
            st->input_coalesced_moves++;
            pthread_cond_signal(&st->input_cv);
            pthread_mutex_unlock(&st->input_mu);
            return UD_OK;
        }
    }

    if (st->input_count >= UD_INPUT_QUEUE_CAP) {
        if (ev->event_kind == UD_INPUT_TOUCH_MOVE) {
            st->input_dropped_events++;
            pthread_mutex_unlock(&st->input_mu);
            return UD_OK;
        }
        /* Protect critical events (TOUCH_UP / ABORT_ALL_TOUCH / KEY) by evicting oldest */
        size_t evict_rel = 0u;
        for (size_t i = 0u; i < st->input_count; ++i) {
            size_t idx = (st->input_head + i) % UD_INPUT_QUEUE_CAP;
            if (st->input_ring[idx].ev.event_kind == UD_INPUT_TOUCH_MOVE) {
                evict_rel = i;
                break;
            }
        }
        if (evict_rel == 0u) {
            st->input_head = (st->input_head + 1u) % UD_INPUT_QUEUE_CAP;
            st->input_count--;
        } else {
            for (size_t i = evict_rel; i + 1u < st->input_count; ++i) {
                size_t dst = (st->input_head + i) % UD_INPUT_QUEUE_CAP;
                size_t src = (st->input_head + i + 1u) % UD_INPUT_QUEUE_CAP;
                st->input_ring[dst] = st->input_ring[src];
            }
            st->input_count--;
        }
        st->input_dropped_events++;
    }

    size_t write_idx = (st->input_head + st->input_count) % UD_INPUT_QUEUE_CAP;
    st->input_ring[write_idx].ev = *ev;
    st->input_ring[write_idx].ts_us = now_us;
    st->input_count++;
    pthread_cond_signal(&st->input_cv);
    pthread_mutex_unlock(&st->input_mu);
    return UD_OK;
}

bool ud_transport_get_allow_lockscreen_preview(ud_transport_state_t *st)
{
    if (st == NULL) {
        return false;
    }
    if (!st->live_sync_initialized) {
        return st->allow_human_lockscreen_preview;
    }
    pthread_mutex_lock(&st->live_mu);
    bool v = st->allow_human_lockscreen_preview;
    pthread_mutex_unlock(&st->live_mu);
    return v;
}

ud_status_t ud_transport_get_iface_ipv4(const char *iface_name,
                                        char *out_ip,
                                        size_t out_cap)
{
    if (iface_name == NULL || iface_name[0] == '\0' || out_ip == NULL || out_cap < 16u) {
        return UD_ERR_INVALID_ARG;
    }
    out_ip[0] = '\0';
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        return UD_ERR_IO;
    }
    ud_status_t rc = UD_ERR_NOT_FOUND;
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_name == NULL) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_INET && strcmp(ifa->ifa_name, iface_name) == 0) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, out_ip, (socklen_t)out_cap) != NULL) {
                rc = UD_OK;
                break;
            }
        }
    }
    freeifaddrs(ifaddr);
    return rc;
}

static void configure_tcp_low_latency(int fd)
{
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    int sndbuf = UD_DEFAULT_SNDBUF_BYTES;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, (socklen_t)sizeof(sndbuf));
}

ud_status_t ud_transport_bind_wifi(const char *iface_name,
                                   const char *explicit_ip,
                                   uint16_t port,
                                   int *out_fd,
                                   uint16_t *out_bound_port,
                                   char *out_bound_ip,
                                   size_t out_ip_cap)
{
    if (out_fd == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    *out_fd = -1;

    char ip_buf[64];
    ip_buf[0] = '\0';
    if (explicit_ip != NULL && explicit_ip[0] != '\0') {
        /* Refuse wildcard 0.0.0.0 or :: so cellular interfaces are never exposed */
        if (strcmp(explicit_ip, "0.0.0.0") == 0 || strcmp(explicit_ip, "::") == 0) {
            return UD_ERR_AUTH;
        }
        ud_strlcpy(ip_buf, explicit_ip, sizeof(ip_buf));
    } else {
        const char *iface = (iface_name != NULL && iface_name[0] != '\0')
                                ? iface_name
                                : UD_DEFAULT_WIFI_IFACE;
        ud_status_t ist = ud_transport_get_iface_ipv4(iface, ip_buf, sizeof(ip_buf));
        if (ist != UD_OK) {
            return ist;
        }
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_buf, &sin.sin_addr) != 1) {
        return UD_ERR_INVALID_ARG;
    }
    if (sin.sin_addr.s_addr == htonl(INADDR_ANY)) {
        return UD_ERR_AUTH;
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return UD_ERR_IO;
    }

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
    configure_tcp_low_latency(fd);

    /* Bind to wlan0 device when binding to non-loopback address */
    if (iface_name != NULL && iface_name[0] != '\0' && strcmp(ip_buf, "127.0.0.1") != 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
                         iface_name, (socklen_t)(strlen(iface_name) + 1u));
    }

    if (bind(fd, (const struct sockaddr *)&sin, (socklen_t)sizeof(sin)) != 0) {
        close(fd);
        return UD_ERR_IO;
    }
    if (listen(fd, 8) != 0) {
        close(fd);
        return UD_ERR_IO;
    }

    struct sockaddr_in actual;
    socklen_t alen = (socklen_t)sizeof(actual);
    if (getsockname(fd, (struct sockaddr *)&actual, &alen) == 0) {
        if (out_bound_port != NULL) {
            *out_bound_port = ntohs(actual.sin_port);
        }
    } else if (out_bound_port != NULL) {
        *out_bound_port = port;
    }

    if (out_bound_ip != NULL && out_ip_cap > 0u) {
        ud_strlcpy(out_bound_ip, ip_buf, out_ip_cap);
    }
    *out_fd = fd;
    return UD_OK;
}

ud_status_t ud_transport_record_wifi_endpoint(ud_transport_state_t *st,
                                              int wifi_listen_fd)
{
    if (st == NULL || wifi_listen_fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t slen = (socklen_t)sizeof(ss);
    if (getsockname(wifi_listen_fd, (struct sockaddr *)&ss, &slen) != 0) {
        return UD_ERR_IO;
    }
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
        uint16_t port = ntohs(sin->sin_port);
        if (port > 0u) {
            st->bound_wifi_port = port;
            st->cfg.wifi_port = port;
        }
        char ip[64];
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, (socklen_t)sizeof(ip)) != NULL &&
            strcmp(ip, "0.0.0.0") != 0) {
            ud_strlcpy(st->bound_wifi_ip, ip, sizeof(st->bound_wifi_ip));
            ud_strlcpy(st->cfg.wifi_bind_ip, ip, sizeof(st->cfg.wifi_bind_ip));
        }
        return UD_OK;
    }
    if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
        uint16_t port = ntohs(sin6->sin6_port);
        if (port > 0u) {
            st->bound_wifi_port = port;
            st->cfg.wifi_port = port;
        }
        char ip6[64];
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, ip6, (socklen_t)sizeof(ip6)) != NULL &&
            strcmp(ip6, "::") != 0) {
            ud_strlcpy(st->bound_wifi_ipv6, ip6, sizeof(st->bound_wifi_ipv6));
        }
        return UD_OK;
    }
    return UD_ERR_UNSUPPORTED;
}

ud_status_t ud_transport_emit_network_endpoints(ud_transport_state_t *st,
                                                uint32_t request_id,
                                                uint64_t now_us)
{
    if (st == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    uniodeck_proto_v1_ControlEnvelope *env =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
    if (env == NULL) {
        return UD_ERR_IO;
    }
    env->request_id = request_id;
    env->which_payload = uniodeck_proto_v1_ControlEnvelope_network_endpoints_tag;
    effective_wifi_ipv4(st, env->payload.network_endpoints.wlan_ipv4,
                        sizeof(env->payload.network_endpoints.wlan_ipv4));
    if (st->bound_wifi_ipv6[0] != '\0') {
        ud_strlcpy(env->payload.network_endpoints.wlan_ipv6, st->bound_wifi_ipv6,
                   sizeof(env->payload.network_endpoints.wlan_ipv6));
    }
    env->payload.network_endpoints.wlan_port = effective_wifi_port(st);

    ud_status_t rc = enqueue_control_env(&st->queue, env, now_us);
    crypto_wipe(env, sizeof(*env));
    free(env);
    return rc;
}

static bool get_tap_video_ready_flag(ud_transport_state_t *st)
{
    if (st == NULL) {
        return false;
    }
    if (!st->live_sync_initialized) {
        return st->dev_tap_video_ready;
    }
    pthread_mutex_lock(&st->live_mu);
    bool v = st->dev_tap_video_ready;
    pthread_mutex_unlock(&st->live_mu);
    return v;
}

static bool get_audio_enabled_flag(ud_transport_state_t *st)
{
    if (st == NULL) {
        return false;
    }
    if (!st->live_sync_initialized) {
        return st->audio_enabled;
    }
    pthread_mutex_lock(&st->live_mu);
    bool v = st->audio_enabled;
    pthread_mutex_unlock(&st->live_mu);
    return v;
}

static void build_live_capability_manifest(ud_transport_state_t *st,
                                           uniodeck_proto_v1_CapabilityManifest *out_caps)
{
    bool tap_video_ready = false;
    bool tap_audio_ready = false;
    if (st->live_sync_initialized) {
        pthread_mutex_lock(&st->live_mu);
        tap_video_ready = st->dev_tap_video_ready;
        tap_audio_ready = st->dev_tap_audio_ready;
        pthread_mutex_unlock(&st->live_mu);
    } else {
        tap_video_ready = st->dev_tap_video_ready;
        tap_audio_ready = st->dev_tap_audio_ready;
    }

    (void)ud_capability_probe_ex(&st->cfg,
                                 tap_video_ready,
                                 tap_audio_ready,
                                 st->bridge_2b_ready,
                                 out_caps);

    bool ub_avail = false;
    bool ub_h264 = false;
    char ub_eng[24];
    uint32_t ub_lw = 0u, ub_lh = 0u, ub_fps = 0u;
    ud_uitest_bridge_get_info(&st->uitest_bridge, &ub_avail, &ub_h264,
                              ub_eng, sizeof(ub_eng), &ub_lw, &ub_lh, &ub_fps);
    if (ub_avail) {
        out_caps->utf8_ime = true;
        if (!tap_video_ready) {
            out_caps->display_primary = true;
            out_caps->input_uinput = true;
            out_caps->max_fps = (ub_fps > 0u) ? ub_fps : (ub_h264 ? 120u : 30u);
            if (ub_lw >= 64u && ub_lh >= 64u) {
                out_caps->primary_width = ub_lw;
                out_caps->primary_height = ub_lh;
            }
            if (out_caps->details_count < 16u) {
                uniodeck_proto_v1_CapabilityItem *it =
                    &out_caps->details[out_caps->details_count++];
                ud_strlcpy(it->name, "uitest_ext", sizeof(it->name));
                it->available = true;
                ud_strlcpy(it->reason,
                           ub_eng[0] != '\0' ? ub_eng : (ub_h264 ? "h264_vs" : "copyscreen"),
                           sizeof(it->reason));
            }
        }
    }
}

static void sync_tap_readiness_and_push_caps(ud_transport_state_t *st,
                                             bool next_video_ready,
                                             bool next_audio_ready,
                                             bool has_host_client,
                                             uint64_t now_us)
{
    if (st == NULL) {
        return;
    }
    bool video_changed = false;
    bool audio_changed = false;
    if (st->live_sync_initialized) {
        pthread_mutex_lock(&st->live_mu);
        video_changed = (st->dev_tap_video_ready != next_video_ready);
        audio_changed = (st->dev_tap_audio_ready != next_audio_ready);
        st->dev_tap_video_ready = next_video_ready;
        st->dev_tap_audio_ready = next_audio_ready;
        if (video_changed) {
            pthread_cond_signal(&st->video_cv);
        }
        pthread_mutex_unlock(&st->live_mu);
    } else {
        video_changed = (st->dev_tap_video_ready != next_video_ready);
        audio_changed = (st->dev_tap_audio_ready != next_audio_ready);
        st->dev_tap_video_ready = next_video_ready;
        st->dev_tap_audio_ready = next_audio_ready;
    }

    if ((video_changed || audio_changed) && has_host_client) {
        uniodeck_proto_v1_ControlEnvelope *push =
            (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*push));
        if (push != NULL) {
            push->request_id = 0u;
            push->which_payload = uniodeck_proto_v1_ControlEnvelope_capabilities_tag;
            build_live_capability_manifest(st, &push->payload.capabilities);
            (void)enqueue_control_env(&st->queue, push, now_us);
            crypto_wipe(push, sizeof(*push));
            free(push);
        }
    }
}

static void derive_usb_tofu_label(const uint8_t pubkey[UD_NOISE_KEY_LEN], char out_label[24])
{
    static const char k_hex[] = "0123456789abcdef";
    memcpy(out_label, "usb_", 4u);
    for (size_t i = 0u; i < 6u; ++i) {
        uint8_t b = pubkey[i];
        out_label[4u + i * 2u] = k_hex[(b >> 4) & 0x0Fu];
        out_label[4u + i * 2u + 1u] = k_hex[b & 0x0Fu];
    }
    out_label[16] = '\0';
}

ud_status_t ud_transport_handle_control(ud_transport_state_t *st,
                                        bool is_usb_peer,
                                        const uint8_t *pb_bytes,
                                        size_t pb_len,
                                        uint64_t now_us)
{
    if (st == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    uniodeck_proto_v1_ControlEnvelope *env =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
    uniodeck_proto_v1_ControlEnvelope *reply =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*reply));
    if (env == NULL || reply == NULL) {
        free(env);
        free(reply);
        return UD_ERR_IO;
    }

    ud_status_t rc = ud_control_decode(pb_bytes, pb_len, env);
    if (rc != UD_OK) {
        crypto_wipe(env, sizeof(*env));
        crypto_wipe(reply, sizeof(*reply));
        free(env);
        free(reply);
        return rc;
    }

    reply->request_id = env->request_id;
    ud_tx_transport_t req_transport = is_usb_peer ? UD_TX_TRANSPORT_UDS : UD_TX_TRANSPORT_WIFI;
    uint64_t req_conn_gen = get_active_conn_gen_for_transport(st, req_transport);

    switch (env->which_payload) {
    case uniodeck_proto_v1_ControlEnvelope_hello_tag: {
        const uniodeck_proto_v1_Hello *h = &env->payload.hello;
        if (h->protocol_version != UNIODECK_PROTOCOL_VERSION) {
            reply->which_payload = uniodeck_proto_v1_ControlEnvelope_error_report_tag;
            ud_strlcpy(reply->payload.error_report.code, "ERR_PROTOCOL_VERSION",
                       sizeof(reply->payload.error_report.code));
            ud_strlcpy(reply->payload.error_report.message, "unsupported protocol version",
                       sizeof(reply->payload.error_report.message));
            reply->payload.error_report.fatal = true;
            rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
            break;
        }
        ud_strlcpy(st->current_session_id, h->session_id, sizeof(st->current_session_id));
        if (h->conn_epoch > st->current_conn_epoch) {
            st->current_conn_epoch = h->conn_epoch;
        }
        /* Keep pending_noise epoch watermark synchronized so USB epoch bump blocks Wi-Fi replay */
        if (st->current_conn_epoch > 0u &&
            (!st->pending_noise.has_committed_epoch ||
             st->current_conn_epoch > st->pending_noise.committed_conn_epoch)) {
            st->pending_noise.committed_conn_epoch = st->current_conn_epoch;
            st->pending_noise.has_committed_epoch = true;
        }

        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_hello_tag;
        reply->payload.hello.protocol_version = UNIODECK_PROTOCOL_VERSION;
        ud_strlcpy(reply->payload.hello.session_id, st->current_session_id,
                   sizeof(reply->payload.hello.session_id));
        ud_strlcpy(reply->payload.hello.agent_version, UNIODECK_AGENT_VERSION,
                   sizeof(reply->payload.hello.agent_version));
        ud_strlcpy(reply->payload.hello.device_serial, st->cfg.device_serial,
                   sizeof(reply->payload.hello.device_serial));
        bool tap_video_ready = get_tap_video_ready_flag(st);
        reply->payload.hello.tier = tap_video_ready
                                        ? uniodeck_proto_v1_DeviceTier_TIER_DEV_NATIVE_1
                                        : (st->bridge_2b_ready
                                               ? uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2B
                                               : uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2A);
        reply->payload.hello.substate = is_usb_peer
                                            ? uniodeck_proto_v1_DeviceSubstate_SUBSTATE_HMOS_ONLINE
                                            : uniodeck_proto_v1_DeviceSubstate_SUBSTATE_HMOS_USB_ABSENT_WIFI_ONLY;
        reply->payload.hello.is_resume = h->is_resume;
        reply->payload.hello.conn_epoch = st->current_conn_epoch;
        reply->payload.hello.resume_from_pts_us = h->resume_from_pts_us;
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);

        if (rc == UD_OK) {
            memset(reply, 0, sizeof(*reply));
            reply->request_id = env->request_id;
            reply->which_payload = uniodeck_proto_v1_ControlEnvelope_capabilities_tag;
            build_live_capability_manifest(st, &reply->payload.capabilities);
            rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        }
        if (rc == UD_OK && h->is_resume) {
            size_t replayed = 0u;
            (void)ud_flight_ring_replay(&st->ring, h->resume_from_pts_us,
                                        replay_to_queue_cb, &st->queue, &replayed);
        }
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag: {
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag;
        const uniodeck_proto_v1_PairUsbTofu *req = &env->payload.pair_usb_tofu;
        bool paired_ok = false;
        if (is_usb_peer && req->host_static_pubkey.size == UD_NOISE_KEY_LEN) {
            char usb_label[24];
            derive_usb_tofu_label(req->host_static_pubkey.bytes, usb_label);
            if (ud_tofu_pair_host(&st->tofu, req->host_static_pubkey.bytes, usb_label) == UD_OK) {
                paired_ok = true;
            }
        }
        if (paired_ok) {
            if (ud_tofu_get_device_pubkey(&st->tofu,
                                          reply->payload.pair_usb_tofu.device_static_pubkey.bytes) != UD_OK) {
                paired_ok = false;
            } else {
                reply->payload.pair_usb_tofu.device_static_pubkey.size = UD_NOISE_KEY_LEN;
                effective_wifi_ipv4(st, reply->payload.pair_usb_tofu.wlan_ip,
                                    sizeof(reply->payload.pair_usb_tofu.wlan_ip));
                reply->payload.pair_usb_tofu.wlan_port = effective_wifi_port(st);
            }
        }
        reply->payload.pair_usb_tofu.paired_ok = paired_ok;
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_network_endpoints_tag: {
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_network_endpoints_tag;
        effective_wifi_ipv4(st, reply->payload.network_endpoints.wlan_ipv4,
                            sizeof(reply->payload.network_endpoints.wlan_ipv4));
        if (st->bound_wifi_ipv6[0] != '\0') {
            ud_strlcpy(reply->payload.network_endpoints.wlan_ipv6, st->bound_wifi_ipv6,
                       sizeof(reply->payload.network_endpoints.wlan_ipv6));
        }
        reply->payload.network_endpoints.wlan_port = effective_wifi_port(st);
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_ping_tag: {
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_pong_tag;
        reply->payload.pong.seq = env->payload.ping.seq;
        reply->payload.pong.host_ts_us = env->payload.ping.host_ts_us;
        reply->payload.pong.device_pts_us = now_us;
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_stream_control_tag: {
        const uniodeck_proto_v1_StreamControl *sc = &env->payload.stream_control;
        bool clear_audio_queue = false;
        if (st->live_sync_initialized) {
            pthread_mutex_lock(&st->live_mu);
        }
        if (sc->has_enable_video_primary) {
            bool turned_on = (!st->video_primary_enabled && sc->enable_video_primary);
            st->video_primary_enabled = sc->enable_video_primary;
            if (turned_on) {
                if (st->video_thread_running) {
                    st->live_pending_idr[0] = true;
                } else {
                    ud_capture_2a_request_idr(&st->cap2a);
                }
            }
        }
        if (sc->has_enable_video_secondary) {
            bool turned_on = (!st->video_secondary_enabled && sc->enable_video_secondary);
            st->video_secondary_enabled = sc->enable_video_secondary;
            if (turned_on) {
                if (st->video_thread_running) {
                    st->live_pending_idr[1] = true;
                } else {
                    ud_capture_2a_request_idr(&st->cap2a_secondary);
                }
            }
        }
        if (sc->has_enable_audio) {
            if (st->audio_enabled && !sc->enable_audio) {
                clear_audio_queue = true;
            }
            st->audio_enabled = sc->enable_audio;
        }
        if (sc->has_target_fps_primary && sc->target_fps_primary > 0u) {
            st->target_fps_primary = sc->target_fps_primary;
        }
        if (sc->has_max_bitrate_kbps_primary && sc->max_bitrate_kbps_primary > 0u) {
            st->max_bitrate_kbps_primary = sc->max_bitrate_kbps_primary;
        }
        if (sc->has_target_fps_secondary && sc->target_fps_secondary > 0u) {
            st->target_fps_secondary = sc->target_fps_secondary;
        }
        if (sc->has_max_bitrate_kbps_secondary && sc->max_bitrate_kbps_secondary > 0u) {
            st->max_bitrate_kbps_secondary = sc->max_bitrate_kbps_secondary;
        }
        if (sc->has_allow_human_lockscreen_preview) {
            bool prev_preview = st->allow_human_lockscreen_preview;
            st->allow_human_lockscreen_preview = sc->allow_human_lockscreen_preview;
            if (!prev_preview && st->allow_human_lockscreen_preview) {
                if (st->video_thread_running) {
                    st->live_pending_idr[0] = true;
                } else {
                    ud_capture_2a_request_idr(&st->cap2a);
                }
            }
        }
        if (st->live_sync_initialized) {
            pthread_cond_signal(&st->video_cv);
            pthread_cond_signal(&st->aux_cv);
            pthread_mutex_unlock(&st->live_mu);
        }
        if (clear_audio_queue) {
            ud_prio_queue_clear_channel(&st->queue, UD_CH_AUDIO);
        }
        rc = UD_OK;
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_request_idr_tag: {
        uint32_t disp = env->payload.request_idr.display_id;
        if (st->live_sync_initialized) {
            pthread_mutex_lock(&st->live_mu);
        }
        if (st->video_thread_running) {
            st->live_pending_idr[(disp == 1u) ? 1u : 0u] = true;
            pthread_cond_signal(&st->video_cv);
        } else if (disp == 1u) {
            ud_capture_2a_request_idr(&st->cap2a_secondary);
        } else {
            ud_capture_2a_request_idr(&st->cap2a);
        }
        if (st->live_sync_initialized) {
            pthread_mutex_unlock(&st->live_mu);
        }
        rc = UD_OK;
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_utf8_text_commit_tag: {
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_utf8_text_commit_tag;
        if (ud_privacy_is_blanked(&st->privacy)) {
            reply->payload.utf8_text_commit.ok = false;
            ud_strlcpy(reply->payload.utf8_text_commit.error, "privacy_blanked",
                       sizeof(reply->payload.utf8_text_commit.error));
        } else {
            char err_buf[65];
            err_buf[0] = '\0';
            ud_status_t bst = UD_ERR_UNSUPPORTED;
            if (st->bridge_2b_ready) {
                bst = ud_bridge_2b_commit_utf8(
                    &st->bridge2b,
                    env->payload.utf8_text_commit.text,
                    env->payload.utf8_text_commit.preserve_clipboard,
                    err_buf,
                    sizeof(err_buf));
            }
            if (bst != UD_OK && ud_uitest_bridge_is_available(&st->uitest_bridge)) {
                bst = ud_uitest_bridge_send_text(
                    &st->uitest_bridge,
                    env->payload.utf8_text_commit.text,
                    0,
                    0,
                    2000);
                if (bst == UD_OK) {
                    err_buf[0] = '\0';
                } else {
                    ud_strlcpy(err_buf, "uitest_input_text_failed", sizeof(err_buf));
                }
            } else if (!st->bridge_2b_ready) {
                bst = ud_bridge_2b_commit_utf8(
                    &st->bridge2b,
                    env->payload.utf8_text_commit.text,
                    env->payload.utf8_text_commit.preserve_clipboard,
                    err_buf,
                    sizeof(err_buf));
            }
            reply->payload.utf8_text_commit.ok = (bst == UD_OK);
            ud_strlcpy(reply->payload.utf8_text_commit.error, err_buf,
                       sizeof(reply->payload.utf8_text_commit.error));
        }
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_clipboard_sync_tag: {
        reply->which_payload = uniodeck_proto_v1_ControlEnvelope_clipboard_sync_tag;
        reply->payload.clipboard_sync.is_set = env->payload.clipboard_sync.is_set;
        if (!ud_privacy_gate_clipboard(&st->privacy)) {
            reply->payload.clipboard_sync.ok = false;
        } else if (env->payload.clipboard_sync.is_set) {
            reply->payload.clipboard_sync.ok =
                (ud_bridge_2b_clipboard_set(&st->bridge2b, env->payload.clipboard_sync.text) == UD_OK);
        } else {
            reply->payload.clipboard_sync.ok =
                (ud_bridge_2b_clipboard_get(&st->bridge2b,
                                            reply->payload.clipboard_sync.text,
                                            sizeof(reply->payload.clipboard_sync.text)) == UD_OK);
        }
        rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag: {
        if (env->payload.ui_tree_chunk.is_request) {
            char uitest_bin[256];
            uitest_bin[0] = '\0';
            if (st->ui_tree_sync_initialized) {
                pthread_mutex_lock(&st->ui_tree_mu);
                ud_strlcpy(uitest_bin, st->ui_tree_uitest_bin, sizeof(uitest_bin));
                pthread_mutex_unlock(&st->ui_tree_mu);
            } else {
                ud_strlcpy(uitest_bin, st->ui_tree_uitest_bin, sizeof(uitest_bin));
            }
            if (!ud_privacy_gate_ui_tree(&st->privacy)) {
                reply->which_payload = uniodeck_proto_v1_ControlEnvelope_error_report_tag;
                ud_strlcpy(reply->payload.error_report.code, "ERR_PRIVACY_BLANKED",
                           sizeof(reply->payload.error_report.code));
                ud_strlcpy(reply->payload.error_report.message, "ui tree blocked during privacy blank",
                           sizeof(reply->payload.error_report.message));
                reply->payload.error_report.fatal = false;
                rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
            } else if (st->cfg.enable_live_collectors &&
                       uitest_bin[0] != '\0' &&
                       access(uitest_bin, X_OK) == 0) {
                clear_pending_ui_tree(st);
                bool dispatched_async = false;
                if (st->ui_tree_sync_initialized) {
                    pthread_mutex_lock(&st->ui_tree_mu);
                    uint64_t active_gen = active_conn_gen_for_transport_locked(st, req_transport);
                    if (st->ui_tree_thread_running && active_gen != 0u) {
                        st->ui_tree_cancel_gen++;
                        clear_async_ui_tree_result_locked(st);
                        st->ui_tree_req_gen = st->ui_tree_cancel_gen;
                        st->ui_tree_req_conn_epoch = st->ui_tree_conn_epoch;
                        st->ui_tree_req_transport = req_transport;
                        st->ui_tree_req_conn_gen = active_gen;
                        st->ui_tree_req_id = env->request_id;
                        st->ui_tree_req_pts_us = now_us;
                        st->ui_tree_job_pending = true;
                        pthread_cond_signal(&st->ui_tree_cv);
                        dispatched_async = true;
                    }
                    pthread_mutex_unlock(&st->ui_tree_mu);
                }
                if (dispatched_async) {
                    rc = UD_OK;
                } else {
                    /* Strictly never fall back to synchronous 4000ms dumpLayout on the main poll loop. */
                    reply->which_payload = uniodeck_proto_v1_ControlEnvelope_error_report_tag;
                    ud_strlcpy(reply->payload.error_report.code, "ERR_UITEST_WORKER_UNAVAILABLE",
                               sizeof(reply->payload.error_report.code));
                    ud_strlcpy(reply->payload.error_report.message,
                               "async ui_tree worker unavailable",
                               sizeof(reply->payload.error_report.message));
                    reply->payload.error_report.fatal = false;
                    rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
                }
            } else {
                static const char k_min_tree[] = "{\"root\":{\"nodes\":[]}}";
                reply->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
                reply->payload.ui_tree_chunk.chunk_index = 0u;
                reply->payload.ui_tree_chunk.total_chunks = 1u;
                reply->payload.ui_tree_chunk.is_request = false;
                reply->payload.ui_tree_chunk.json_chunk.size = (pb_size_t)(sizeof(k_min_tree) - 1u);
                memcpy(reply->payload.ui_tree_chunk.json_chunk.bytes,
                       k_min_tree, sizeof(k_min_tree) - 1u);
                rc = enqueue_control_reply(st, req_transport, req_conn_gen, reply, now_us);
            }
        }
        break;
    }
    case uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag: {
        st->shutdown_requested = true;
        st->shutdown_for_upgrade = env->payload.shutdown_agent.for_upgrade;
        rc = UD_OK;
        break;
    }
    default:
        rc = UD_OK;
        break;
    }

    crypto_wipe(env, sizeof(*env));
    crypto_wipe(reply, sizeof(*reply));
    free(env);
    free(reply);
    return rc;
}

static ud_status_t recv_raw_exact(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    if (fd < 0 || (buf == NULL && len > 0u)) {
        return UD_ERR_INVALID_ARG;
    }
    bool has_deadline = (timeout_ms >= 0);
    uint64_t deadline_us = has_deadline
                               ? (ud_monotonic_us() + (uint64_t)timeout_ms * 1000ULL)
                               : 0u;
    size_t got = 0u;
    bool first_attempt = true;
    while (got < len) {
        int wait_ms = -1;
        if (has_deadline) {
            uint64_t now = ud_monotonic_us();
            if (now >= deadline_us) {
                if (!first_attempt || timeout_ms > 0) {
                    return UD_ERR_TIMEOUT;
                }
                wait_ms = 0;
            } else {
                wait_ms = ud_poll_remaining_ms(deadline_us, now);
            }
        }
        first_attempt = false;

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc == 0) {
            return UD_ERR_TIMEOUT;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return UD_ERR_IO;
        }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        got += (size_t)n;
    }
    return UD_OK;
}

ud_status_t ud_transport_recv_raw_exact(int fd,
                                        uint8_t *buf,
                                        size_t len,
                                        int timeout_ms)
{
    return recv_raw_exact(fd, buf, len, timeout_ms);
}

static ud_status_t dispatch_inbound_mux_frame(ud_transport_state_t *st,
                                              bool is_usb_peer,
                                              const ud_mux_hdr_t *hdr,
                                              const uint8_t *payload,
                                              uint64_t now_us)
{
    if (hdr->channel_id == UD_CH_CONTROL) {
        return ud_transport_handle_control(st, is_usb_peer, payload, hdr->payload_len, now_us);
    }
    if (hdr->channel_id == UD_CH_INPUT && hdr->payload_len == UD_INPUT_RECORD_SIZE) {
        ud_input_event_t ev;
        if (ud_input_decode(payload, &ev) == UD_OK) {
            size_t disp = (ev.display_id == 1u) ? 1u : 0u;
            if (st->live_sync_initialized) {
                pthread_mutex_lock(&st->live_mu);
            }
            if (st->video_thread_running) {
                st->live_pending_interaction_us[disp] = now_us;
                pthread_cond_signal(&st->video_cv);
            } else if (disp == 1u) {
                ud_capture_2a_notify_interaction(&st->cap2a_secondary, now_us);
            } else {
                ud_capture_2a_notify_interaction(&st->cap2a, now_us);
            }
            if (st->live_sync_initialized) {
                pthread_mutex_unlock(&st->live_mu);
            }
            /* Strictly non-blocking (<5 us): never fork/exec on main poll() thread */
            (void)ud_transport_enqueue_input(st, &ev, now_us);
        }
        return UD_OK;
    }
    return UD_OK;
}

static bool mux_prefix_is_valid(const uint8_t *buf, size_t len)
{
    if (len >= 1u && buf[0] != UD_MUX_MAGIC) {
        return false;
    }
    if (len >= 2u && buf[1] != UD_MUX_VERSION) {
        return false;
    }
    if (len >= 3u && buf[2] >= UD_CH_COUNT) {
        return false;
    }
    if (len >= 4u && (buf[3] & (uint8_t)(~UD_FLAG_VALID_MASK)) != 0u) {
        return false;
    }
    return true;
}

static bool process_rx_mux_stream(ud_transport_state_t *st,
                                  bool is_usb_peer,
                                  uint8_t *rx_stream,
                                  size_t rx_cap,
                                  size_t *rx_used)
{
    while (*rx_used > 0u) {
        if (!mux_prefix_is_valid(rx_stream, *rx_used)) {
            return false;
        }
        if (*rx_used < UD_MUX_HDR_SIZE) {
            break;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(rx_stream, &hdr) != UD_OK) {
            return false;
        }
        size_t need = UD_MUX_HDR_SIZE + (size_t)hdr.payload_len;
        if (need > rx_cap) {
            return false;
        }
        if (*rx_used < need) {
            break;
        }
        (void)dispatch_inbound_mux_frame(st,
                                         is_usb_peer,
                                         &hdr,
                                         rx_stream + UD_MUX_HDR_SIZE,
                                         ud_monotonic_us());
        if (*rx_used > need) {
            memmove(rx_stream, rx_stream + need, *rx_used - need);
        }
        *rx_used -= need;
        if (st->shutdown_requested) {
            break;
        }
    }
    return true;
}

/* Non-blocking Noise wire frame reader state (u16_be len || body) */
typedef enum nb_frame_res {
    NB_FRAME_WANT_MORE = 0,
    NB_FRAME_COMPLETE = 1,
    NB_FRAME_ERROR = -1
} nb_frame_res_t;

typedef enum wp_stage {
    WP_STAGE_NONE = 0,
    WP_STAGE_RECV_MSG1 = 1,
    WP_STAGE_SEND_MSG2 = 2,
    WP_STAGE_RECV_FIRST_FRAME = 3
} wp_stage_t;

typedef struct wifi_pending_conn {
    bool in_use;
    int fd;
    wp_stage_t stage;
    uint64_t created_us;
    bool has_noise_slot;
    size_t noise_slot_idx;
    uint8_t len_buf[2];
    size_t len_got;
    uint16_t frame_len;
    size_t rx_got;
    uint8_t msg1_buf[UD_NOISE_MSG1_MAX_LEN];
    uint8_t *first_ct_buf;
    size_t first_ct_cap;
    uint8_t msg2_wire[2u + UD_NOISE_MSG2_LEN];
    size_t msg2_len;
    size_t msg2_sent;
} wifi_pending_conn_t;

static void pending_conn_close(ud_transport_state_t *st, wifi_pending_conn_t *p)
{
    if (!p->in_use) {
        return;
    }
    if (p->has_noise_slot) {
        ud_noise_pending_release_slot(&st->pending_noise, p->noise_slot_idx, false);
        p->has_noise_slot = false;
    }
    if (p->fd >= 0) {
        close(p->fd);
        p->fd = -1;
    }
    if (p->first_ct_buf != NULL) {
        crypto_wipe(p->first_ct_buf, p->first_ct_cap);
        free(p->first_ct_buf);
        p->first_ct_buf = NULL;
        p->first_ct_cap = 0u;
    }
    crypto_wipe(p->msg1_buf, sizeof(p->msg1_buf));
    crypto_wipe(p->msg2_wire, sizeof(p->msg2_wire));
    memset(p, 0, sizeof(*p));
    p->fd = -1;
}

static nb_frame_res_t nb_recv_noise_prefix_and_body(int fd,
                                                    uint8_t len_buf[2],
                                                    size_t *len_got,
                                                    uint16_t *frame_len,
                                                    uint8_t *body_buf,
                                                    size_t *rx_got,
                                                    size_t min_len,
                                                    size_t max_len)
{
    while (*len_got < 2u) {
        ssize_t n = recv(fd, len_buf + *len_got, 2u - *len_got, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return NB_FRAME_WANT_MORE;
            }
            return NB_FRAME_ERROR;
        }
        if (n == 0) {
            return NB_FRAME_ERROR;
        }
        *len_got += (size_t)n;
        if (*len_got == 2u) {
            uint16_t fl = ud_load16_be(len_buf);
            if (fl < min_len || fl > max_len) {
                return NB_FRAME_ERROR;
            }
            *frame_len = fl;
            *rx_got = 0u;
        }
    }

    if (body_buf == NULL) {
        return NB_FRAME_WANT_MORE;
    }

    while (*rx_got < *frame_len) {
        ssize_t n = recv(fd, body_buf + *rx_got, (size_t)(*frame_len) - *rx_got, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return NB_FRAME_WANT_MORE;
            }
            return NB_FRAME_ERROR;
        }
        if (n == 0) {
            return NB_FRAME_ERROR;
        }
        *rx_got += (size_t)n;
    }
    return NB_FRAME_COMPLETE;
}

static nb_frame_res_t nb_send_pending_msg2(wifi_pending_conn_t *p)
{
    while (p->msg2_sent < p->msg2_len) {
        ssize_t n = send(p->fd,
                         p->msg2_wire + p->msg2_sent,
                         p->msg2_len - p->msg2_sent,
                         MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return NB_FRAME_WANT_MORE;
            }
            return NB_FRAME_ERROR;
        }
        if (n == 0) {
            return NB_FRAME_ERROR;
        }
        p->msg2_sent += (size_t)n;
    }
    return NB_FRAME_COMPLETE;
}

static void prune_expired_pending_conns(ud_transport_state_t *st,
                                        wifi_pending_conn_t pending[UD_NOISE_MAX_PENDING],
                                        uint64_t now_us)
{
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        if (!pending[i].in_use) {
            continue;
        }
        if (now_us >= pending[i].created_us &&
            (now_us - pending[i].created_us) >= UD_NOISE_HANDSHAKE_TTL_US) {
            pending_conn_close(st, &pending[i]);
        }
    }
    ud_noise_pending_prune_expired(&st->pending_noise, now_us);
}

typedef enum poll_slot_kind {
    POLL_KIND_UDS_LISTEN = 1,
    POLL_KIND_UDS_CLIENT = 2,
    POLL_KIND_WIFI_LISTEN = 3,
    POLL_KIND_WIFI_ACTIVE = 4,
    POLL_KIND_WIFI_PENDING = 5,
    POLL_KIND_WAKE_PIPE = 6,
    POLL_KIND_DEV_TAP_LISTEN = 7,
    POLL_KIND_DEV_TAP_CLIENT = 8,
    POLL_KIND_AUDIO_TAP_CLIENT = 9
} poll_slot_kind_t;

typedef enum last_tx_transport {
    LAST_TX_NONE = 0,
    LAST_TX_UDS = 1,
    LAST_TX_WIFI = 2
} last_tx_transport_t;

/* The connection owns both the unfinished mux frame and its encrypted record.
 * Never encrypt the same plaintext twice on short writes. */
typedef struct {
    uint8_t *frame, *wire;
    size_t cap, len, off, wire_len, wire_off;
    uint64_t progress_us;
} tx_cursor_t;

static void discard_tx(tx_cursor_t *tx)
{
    if (tx->frame) { crypto_wipe(tx->frame, tx->cap); free(tx->frame); }
    if (tx->wire) { crypto_wipe(tx->wire, UD_NOISE_MAX_WIRE_LEN + 2u); free(tx->wire); }
    memset(tx, 0, sizeof(*tx));
}

static ud_status_t flush_outbound(ud_transport_state_t *st, int fd, ud_noise_session_t *sess,
                                  tx_cursor_t *tx, bool take_new,
                                  ud_tx_transport_t transport, uint64_t active_conn_gen)
{
    size_t budget = 256u * 1024u;
    uint64_t deadline = ud_monotonic_us() + 2000u;
    while (budget && ud_monotonic_us() < deadline) {
        if (!tx->len) {
            prune_stale_bound_outbound(st);
            bool popped = false;
            ud_mux_hdr_t hdr;
            if (transport != UD_TX_TRANSPORT_NONE && active_conn_gen != 0u) {
                if (st->pending_ui_json != NULL &&
                    st->pending_ui_transport == transport &&
                    st->pending_ui_conn_gen == active_conn_gen &&
                    !has_bound_ctrl_item_for(st, transport, active_conn_gen)) {
                    if (pump_pending_ui_tree(st) != UD_OK) {
                        return UD_ERR_IO;
                    }
                }
                ud_status_t brc = pop_bound_control_for(st, transport, active_conn_gen,
                                                        &hdr, &tx->frame, &tx->cap,
                                                        UD_MUX_HDR_SIZE);
                if (brc == UD_OK) {
                    popped = true;
                } else if (brc != UD_ERR_EMPTY) {
                    return UD_ERR_IO;
                }
            }
            if (!popped) {
                if (!take_new) break;
                ud_status_t rc = ud_prio_queue_pop_dynamic(&st->queue, &hdr, &tx->frame,
                                                           &tx->cap, UD_MUX_HDR_SIZE);
                if (rc == UD_ERR_EMPTY) break;
                if (rc != UD_OK) return UD_ERR_IO;
            }
            if (ud_mux_encode_hdr(&hdr, tx->frame) != UD_OK) return UD_ERR_IO;
            tx->len = UD_MUX_HDR_SIZE + (size_t)hdr.payload_len;
            tx->progress_us = ud_monotonic_us();
        }
        if (sess && !tx->wire_len) {
            if (!tx->wire) tx->wire = malloc(UD_NOISE_MAX_WIRE_LEN + 2u);
            if (!tx->wire) return UD_ERR_IO;
            size_t chunk = tx->len - tx->off;
            if (chunk > UD_NOISE_CHUNK_PT_MAX) chunk = UD_NOISE_CHUNK_PT_MAX;
            size_t encrypted = 0;
            if (ud_noise_session_encrypt(sess, tx->frame + tx->off, chunk, tx->wire + 2,
                                         UD_NOISE_MAX_WIRE_LEN, &encrypted) != UD_OK) return UD_ERR_IO;
            ud_store16_be(tx->wire, (uint16_t)encrypted);
            tx->wire_len = encrypted + 2;
            tx->off += chunk;
        }
        size_t left = sess ? tx->wire_len - tx->wire_off : tx->len - tx->off;
        uint8_t *ptr = sess ? tx->wire + tx->wire_off : tx->frame + tx->off;
        ssize_t n = send(fd, ptr, left < budget ? left : budget, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return ud_monotonic_us() - tx->progress_us >= 2000000u ? UD_ERR_TIMEOUT : UD_OK;
        }
        if (n <= 0) return UD_ERR_IO;
        tx->progress_us = ud_monotonic_us();
        budget -= (size_t)n;
        if (sess) {
            tx->wire_off += (size_t)n;
            if (tx->wire_off == tx->wire_len) tx->wire_off = tx->wire_len = 0;
        } else {
            tx->off += (size_t)n;
        }
        if (tx->off == tx->len && !tx->wire_len) {
            crypto_wipe(tx->frame, tx->len);
            tx->len = tx->off = 0;
        }
    }
    return UD_OK;
}

static size_t kmsg_share(size_t budget, bool *prefer_kmsg)
{
    size_t share = (budget + (*prefer_kmsg ? 1u : 0u)) / 2u;
    if (budget % 2u) *prefer_kmsg = !*prefer_kmsg;
    return share;
}

#ifdef UNIODECK_TESTING
bool ud_test_slow_writer(ud_transport_state_t *st, int fd, int peer)
{
    tx_cursor_t tx = {0};
    bool prefer = true;
    size_t k = 0;
    for (int i = 0; i < 100; ++i) k += kmsg_share(1, &prefer);
    uint64_t start = ud_monotonic_us();
    bool ok = k == 50 &&
              flush_outbound(st, fd, NULL, &tx, true, UD_TX_TRANSPORT_NONE, 0u) == UD_OK &&
              tx.len && tx.off && tx.off < tx.len && ud_monotonic_us() - start < 100000u;
    size_t expected = tx.len, received = 0;
    uint8_t buf[8192];
    for (size_t i = 0; i < 2048 && received < expected; ++i) {
        ssize_t n = recv(peer, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) received += (size_t)n;
        if (flush_outbound(st, fd, NULL, &tx, true, UD_TX_TRANSPORT_NONE, 0u) != UD_OK) break;
    }
    discard_tx(&tx);
    return ok && received == expected;
}
#endif

static void set_live_active_client(ud_transport_state_t *st, bool active)
{
    if (st == NULL || !st->live_sync_initialized) {
        return;
    }
    pthread_mutex_lock(&st->live_mu);
    bool changed = (st->live_has_active_client != active);
    st->live_has_active_client = active;
    if (!active) {
        st->allow_human_lockscreen_preview = false;
    }
    if (changed && active) {
        pthread_cond_signal(&st->video_cv);
        pthread_cond_signal(&st->aux_cv);
    }
    pthread_mutex_unlock(&st->live_mu);
}

static void on_client_disconnected(ud_transport_state_t *st,
                                   ud_tx_transport_t disconnected_transport,
                                   bool any_client_remains)
{
    if (st == NULL) {
        return;
    }
    /* Always abort active touches on disconnect so no finger stays stuck */
    if (st->input_sync_initialized) {
        ud_input_event_t abort_ev;
        memset(&abort_ev, 0, sizeof(abort_ev));
        abort_ev.event_kind = UD_INPUT_ABORT_ALL_TOUCH;
        abort_ev.display_id = 0u;
        (void)ud_transport_enqueue_input(st, &abort_ev, ud_monotonic_us());
    }
    if (st->live_sync_initialized) {
        pthread_mutex_lock(&st->live_mu);
        st->allow_human_lockscreen_preview = false;
        st->live_has_active_client = any_client_remains;
        if (!any_client_remains) {
            st->audio_enabled = false;
        }
        pthread_cond_signal(&st->video_cv);
        pthread_cond_signal(&st->aux_cv);
        pthread_mutex_unlock(&st->live_mu);
    } else {
        st->allow_human_lockscreen_preview = false;
        st->live_has_active_client = any_client_remains;
        if (!any_client_remains) {
            st->audio_enabled = false;
        }
    }
    /* Always invalidate per-transport connection generation, cancel in-flight worker job
     * belonging to the disconnected/replaced transport, and discard bound/pending residue. */
    (void)update_transport_conn_gen(st, disconnected_transport, false, !any_client_remains);
    if (!any_client_remains) {
        ud_prio_queue_clear_channel(&st->queue, UD_CH_CONTROL);
        ud_prio_queue_clear_channel(&st->queue, UD_CH_AUDIO);
    }
}

static void sleep_ms_uninterrupted(uint32_t ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    struct timespec rem;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static int32_t clamp_scroll_span(int32_t delta)
{
    if (delta == 0) {
        return 0;
    }
    int64_t mag = (delta < 0) ? -(int64_t)delta : (int64_t)delta;
    mag *= 2;
    if (mag < 120) {
        mag = 120;
    } else if (mag > 260) {
        mag = 260;
    }
    return (int32_t)mag;
}

static bool dispatch_scroll_via_uitest(ud_transport_state_t *st, const ud_input_event_t *ev)
{
    int32_t dx = ev->pressure_or_delta_x;
    int32_t dy = ev->delta_y;
    if (dx == 0 && dy == 0) {
        return true;
    }
    uint32_t lw = 0u, lh = 0u;
    ud_uitest_bridge_get_info(&st->uitest_bridge, NULL, NULL, NULL, 0u, &lw, &lh, NULL);
    if (lw < 64u || lh < 64u) {
        lw = 1440u;
        lh = 3200u;
    }
    int32_t sx = (ev->x_or_keycode > 0 && ev->x_or_keycode < (int32_t)lw)
                     ? ev->x_or_keycode
                     : (int32_t)(lw / 2u);
    int32_t sy = (ev->y_or_scancode > 0 && ev->y_or_scancode < (int32_t)lh)
                     ? ev->y_or_scancode
                     : (int32_t)(lh / 2u);

    int32_t span_x = clamp_scroll_span(dx);
    int32_t span_y = clamp_scroll_span(dy);

    /* Natural direction: wheel down (dy > 0) drags finger UP (sy1 < sy); dx > 0 drags finger LEFT */
    int32_t sx1 = sx;
    if (dx != 0) {
        int32_t raw_x1 = (dx > 0) ? (sx - span_x) : (sx + span_x);
        if (raw_x1 < 40) {
            sx1 = 40;
            if (sx - sx1 < 80 && (int32_t)lw > 80 + span_x) {
                sx = 40 + span_x;
            }
        } else if (raw_x1 > (int32_t)lw - 40) {
            sx1 = (int32_t)lw - 40;
            if (sx1 - sx < 80 && (int32_t)lw > 80 + span_x) {
                sx = (int32_t)lw - 40 - span_x;
            }
        } else {
            sx1 = raw_x1;
        }
    }

    int32_t sy1 = sy;
    if (dy != 0) {
        int32_t raw_y1 = (dy > 0) ? (sy - span_y) : (sy + span_y);
        if (raw_y1 < 40) {
            sy1 = 40;
            if (sy - sy1 < 80 && (int32_t)lh > 80 + span_y) {
                sy = 40 + span_y;
            }
        } else if (raw_y1 > (int32_t)lh - 40) {
            sy1 = (int32_t)lh - 40;
            if (sy1 - sy < 80 && (int32_t)lh > 80 + span_y) {
                sy = (int32_t)lh - 40 - span_y;
            }
        } else {
            sy1 = raw_y1;
        }
    }

    bool wait_ack = ud_privacy_is_blanked(&st->privacy);
    if (ud_uitest_bridge_send_touch(&st->uitest_bridge, UD_EXT_TOUCH_DOWN, 0u,
                                    sx, sy, wait_ack, 120) != UD_OK) {
        return false;
    }
    /* Interpolate across 8 steps x 10 ms = 80 ms */
    for (int step = 1; step <= 8; ++step) {
        sleep_ms_uninterrupted(10u);
        int32_t cx = sx + ((sx1 - sx) * step) / 8;
        int32_t cy = sy + ((sy1 - sy) * step) / 8;
        if (ud_uitest_bridge_send_touch(&st->uitest_bridge, UD_EXT_TOUCH_MOVE, 0u,
                                        cx, cy, false, 0) != UD_OK) {
            (void)ud_uitest_bridge_abort_touch(&st->uitest_bridge);
            return false;
        }
    }
    /* Hold stationary 45 ms (22 ms + stationary MOVE + 23 ms) so VelocityTracker drops to 0 px/s */
    sleep_ms_uninterrupted(22u);
    (void)ud_uitest_bridge_send_touch(&st->uitest_bridge, UD_EXT_TOUCH_MOVE, 0u,
                                      sx1, sy1, false, 0);
    sleep_ms_uninterrupted(23u);
    (void)ud_uitest_bridge_send_touch(&st->uitest_bridge, UD_EXT_TOUCH_UP, 0u,
                                      sx1, sy1, false, 0);
    return true;
}

static void dispatch_input_item(ud_transport_state_t *st,
                                const ud_input_event_t *ev,
                                uint64_t ts_us)
{
    if (ev->display_id == 0u && ud_uitest_bridge_is_available(&st->uitest_bridge)) {
        switch (ev->event_kind) {
        case UD_INPUT_TOUCH_DOWN:
        case UD_INPUT_TOUCH_MOVE:
        case UD_INPUT_TOUCH_UP: {
            uint16_t slot = ev->pointer_or_slot;
            if (slot >= UD_INPUT_MAX_SLOTS) {
                break;
            }
            uint16_t slot_bit = (uint16_t)(1u << slot);
            bool has_uinput = ud_input_engine_has_uinput(&st->input_engine);

            if (ev->event_kind == UD_INPUT_TOUCH_DOWN) {
                bool multi_mod = ((ev->modifiers & (UD_INPUT_MOD_CTRL | UD_INPUT_MOD_SHIFT)) != 0u);
                bool multi_active = (slot > 0u) || multi_mod ||
                                    (st->input_uinput_touch_mask != 0u) ||
                                    ((st->input_uitest_touch_mask & (uint16_t)~slot_bit) != 0u);
                if (has_uinput && multi_active) {
                    if (st->input_uitest_touch_mask != 0u) {
                        (void)ud_uitest_bridge_abort_touch(&st->uitest_bridge);
                        for (uint16_t s = 0u; s < UD_INPUT_MAX_SLOTS; ++s) {
                            uint16_t b = (uint16_t)(1u << s);
                            if ((st->input_uitest_touch_mask & b) != 0u) {
                                ud_input_event_t replay;
                                memset(&replay, 0, sizeof(replay));
                                replay.event_kind = UD_INPUT_TOUCH_DOWN;
                                replay.display_id = ev->display_id;
                                replay.pointer_or_slot = s;
                                replay.x_or_keycode = st->input_uitest_last_x[s];
                                replay.y_or_scancode = st->input_uitest_last_y[s];
                                replay.pressure_or_delta_x = 512;
                                (void)ud_input_engine_dispatch(&st->input_engine, &replay, ts_us);
                                st->input_uinput_touch_mask |= b;
                            }
                        }
                        st->input_uitest_touch_mask = 0u;
                    }
                    st->input_uinput_touch_mask |= slot_bit;
                    (void)ud_input_engine_dispatch(&st->input_engine, ev, ts_us);
                    return;
                }
            } else if ((st->input_uinput_touch_mask & slot_bit) != 0u) {
                if (ev->event_kind == UD_INPUT_TOUCH_UP) {
                    st->input_uinput_touch_mask &= (uint16_t)~slot_bit;
                }
                (void)ud_input_engine_dispatch(&st->input_engine, ev, ts_us);
                return;
            }

            uint8_t stage = (ev->event_kind == UD_INPUT_TOUCH_DOWN)
                                ? UD_EXT_TOUCH_DOWN
                                : ((ev->event_kind == UD_INPUT_TOUCH_MOVE)
                                       ? UD_EXT_TOUCH_MOVE
                                       : UD_EXT_TOUCH_UP);
            bool wait_ack = ud_privacy_is_blanked(&st->privacy);
            if (ud_uitest_bridge_send_touch(&st->uitest_bridge, stage,
                                            (uint8_t)slot,
                                            ev->x_or_keycode, ev->y_or_scancode,
                                            wait_ack, 120) == UD_OK) {
                if (stage == UD_EXT_TOUCH_DOWN) {
                    st->input_uitest_touch_mask |= slot_bit;
                    st->input_uitest_last_x[slot] = ev->x_or_keycode;
                    st->input_uitest_last_y[slot] = ev->y_or_scancode;
                } else if (stage == UD_EXT_TOUCH_MOVE) {
                    st->input_uitest_last_x[slot] = ev->x_or_keycode;
                    st->input_uitest_last_y[slot] = ev->y_or_scancode;
                } else {
                    st->input_uitest_touch_mask &= (uint16_t)~slot_bit;
                }
                return;
            }
            break;
        }
        case UD_INPUT_ABORT_ALL_TOUCH:
            st->input_uinput_touch_mask = 0u;
            st->input_uitest_touch_mask = 0u;
            (void)ud_uitest_bridge_abort_touch(&st->uitest_bridge);
            break;
        case UD_INPUT_KEY_DOWN:
        case UD_INPUT_KEY_UP: {
            int32_t ohos = ud_input_2a_map_keycode(ev->x_or_keycode);
            /* Always route KEY_POWER while screen is off (BRI==0) to uinput -K for wake */
            if (!(ohos == 18 && ud_uitest_bridge_is_screen_off(st->telemetry.sysfs_root))) {
                uint8_t act = (ev->event_kind == UD_INPUT_KEY_DOWN)
                                  ? UD_EXT_KEY_DOWN
                                  : UD_EXT_KEY_UP;
                if (ud_uitest_bridge_send_key_mod(&st->uitest_bridge, act, ohos,
                                                  (uint8_t)(ev->modifiers & 0x0Fu),
                                                  true, 1000) == UD_OK) {
                    return;
                }
            }
            break;
        }
        case UD_INPUT_SCROLL:
            if (dispatch_scroll_via_uitest(st, ev)) {
                return;
            }
            break;
        default:
            break;
        }
    }
    if (ev->event_kind == UD_INPUT_ABORT_ALL_TOUCH) {
        st->input_uinput_touch_mask = 0u;
        st->input_uitest_touch_mask = 0u;
    }
    (void)ud_input_engine_dispatch(&st->input_engine, ev, ts_us);
}

static void *input_worker_thread(void *arg)
{
    ud_transport_state_t *st = (ud_transport_state_t *)arg;
    for (;;) {
        pthread_mutex_lock(&st->input_mu);
        while (!st->input_stop && !ud_daemon_should_stop() && st->input_count == 0u) {
            (void)pthread_cond_wait(&st->input_cv, &st->input_mu);
        }
        if (st->input_count == 0u && (st->input_stop || ud_daemon_should_stop())) {
            pthread_mutex_unlock(&st->input_mu);
            break;
        }
        ud_input_queue_item_t item = st->input_ring[st->input_head];
        st->input_head = (st->input_head + 1u) % UD_INPUT_QUEUE_CAP;
        st->input_count--;
        pthread_mutex_unlock(&st->input_mu);

        dispatch_input_item(st, &item.ev, item.ts_us);
    }

    (void)ud_uitest_bridge_abort_touch(&st->uitest_bridge);
    (void)ud_input_engine_abort_all(&st->input_engine, ud_monotonic_us());
    return NULL;
}

static void wake_main_poll(const ud_transport_state_t *st)
{
    if (st != NULL && st->wake_pipe[1] >= 0) {
        uint8_t wb = 1u;
        ssize_t wn = write(st->wake_pipe[1], &wb, 1u);
        (void)wn;
    }
}

static uint64_t next_monotonic_pts(uint64_t *last_pts, uint64_t now_us)
{
    uint64_t pts = (now_us > *last_pts) ? now_us : (*last_pts + 1ULL);
    *last_pts = pts;
    return pts;
}

typedef struct ud_live_log_emit_ctx {
    ud_transport_state_t *st;
    uint64_t *last_pts;
    uint64_t now_us;
    uint64_t wall_ms;
    bool emitted_any;
} ud_live_log_emit_ctx_t;

static void on_live_log_stream_line(uint8_t source_id,
                                    uint8_t level,
                                    const char *line,
                                    size_t line_len,
                                    void *user_ctx)
{
    ud_live_log_emit_ctx_t *ctx = (ud_live_log_emit_ctx_t *)user_ctx;
    if (ctx == NULL || ctx->st == NULL || line == NULL || line_len == 0u) {
        return;
    }
    uint64_t pts = next_monotonic_pts(ctx->last_pts, ctx->now_us);
    ud_status_t est = ud_log_collector_emit(&ctx->st->logs,
                                            source_id,
                                            level,
                                            pts,
                                            ctx->wall_ms,
                                            line,
                                            line_len,
                                            &ctx->st->privacy,
                                            &ctx->st->ring,
                                            &ctx->st->queue);
    if (est == UD_OK) {
        ctx->emitted_any = true;
    }
}

static void record_live_fps_sample(ud_transport_state_t *st, size_t disp_idx, uint64_t now_us)
{
    if (st == NULL || disp_idx >= 2u) {
        return;
    }
    if (st->live_sync_initialized) {
        pthread_mutex_lock(&st->live_mu);
        ud_fps_window_record(&st->live_fps_win[disp_idx], now_us);
        st->live_fps_x10[disp_idx] = ud_fps_window_calc_x10(&st->live_fps_win[disp_idx], now_us);
        pthread_mutex_unlock(&st->live_mu);
    } else {
        ud_fps_window_record(&st->live_fps_win[disp_idx], now_us);
        st->live_fps_x10[disp_idx] = ud_fps_window_calc_x10(&st->live_fps_win[disp_idx], now_us);
    }
}

static bool capture_and_enqueue_display(ud_transport_state_t *st,
                                        ud_capture_2a_t *cap,
                                        uint8_t display_id,
                                        uint8_t channel_id,
                                        uint64_t now_us,
                                        uint32_t *io_synced_w,
                                        uint32_t *io_synced_h)
{
    uint8_t *frame_buf = NULL;
    size_t frame_len = 0u;
    bool should_send = false;
    ud_status_t cst = ud_capture_2a_capture_frame(cap,
                                                  display_id,
                                                  st->cfg.state_dir,
                                                  now_us,
                                                  &frame_buf,
                                                  &frame_len,
                                                  &should_send);
    if (cst == UD_ERR_UNSUPPORTED) {
        /* Avoid busy-looping when snapshot_display is unavailable on host */
        cap->last_capture_us = now_us;
        cap->force_next_frame = false;
        return false;
    }

    if (display_id == 0u && cap->native_width > 0u && cap->native_height > 0u &&
        (io_synced_w == NULL || io_synced_h == NULL ||
         *io_synced_w != cap->native_width || *io_synced_h != cap->native_height)) {
        ud_input_engine_set_display_size(&st->input_engine,
                                         cap->native_width,
                                         cap->native_height);
        if (io_synced_w != NULL) {
            *io_synced_w = cap->native_width;
        }
        if (io_synced_h != NULL) {
            *io_synced_h = cap->native_height;
        }
    }

    if (cst == UD_OK) {
        record_live_fps_sample(st, (display_id == 1u) ? 1u : 0u, now_us);
    }

    if (cst != UD_OK || !should_send || frame_buf == NULL || frame_len == 0u) {
        if (frame_buf != NULL) {
            crypto_wipe(frame_buf, frame_len);
            free(frame_buf);
        }
        return false;
    }

    bool allow_preview = ud_transport_get_allow_lockscreen_preview(st);
    ud_mux_hdr_t blank_hdr;
    bool woke = false;
    if (!ud_privacy_gate_video_ex(&st->privacy, channel_id, now_us, false,
                                  allow_preview, &blank_hdr)) {
        if (ud_prio_queue_push(&st->queue, &blank_hdr, NULL) == UD_OK) {
            woke = true;
        }
    } else {
        /* Live video frame goes strictly to outbound mux queue, NEVER to ud_flight_ring */
        ud_mux_hdr_t vhdr;
        vhdr.magic = UD_MUX_MAGIC;
        vhdr.version = UD_MUX_VERSION;
        vhdr.channel_id = channel_id;
        vhdr.flags = UD_FLAG_KEYFRAME;
        vhdr.payload_len = (uint32_t)frame_len;
        vhdr.pts_us = now_us;
        if (ud_prio_queue_push(&st->queue, &vhdr, frame_buf) == UD_OK) {
            woke = true;
        }
    }

    crypto_wipe(frame_buf, frame_len);
    free(frame_buf);
    return woke;
}

static bool live_should_stop(ud_transport_state_t *st)
{
    if (ud_daemon_should_stop()) {
        return true;
    }
    pthread_mutex_lock(&st->live_mu);
    bool stop = st->live_stop || !st->live_has_active_client;
    pthread_mutex_unlock(&st->live_mu);
    return stop;
}

static void add_ms_to_timespec(struct timespec *ts, uint32_t add_ms)
{
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)(add_ms % 1000u) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static uint32_t cap2a_remaining_ms(const ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap->force_next_frame || cap->last_capture_us == 0u || now_us < cap->last_capture_us) {
        return 5u;
    }
    uint64_t iv = ud_capture_2a_interval_us(cap, now_us);
    uint64_t elapsed = now_us - cap->last_capture_us;
    if (elapsed >= iv) {
        return 5u;
    }
    uint64_t rem_ms = (iv - elapsed + 999ULL) / 1000ULL;
    if (rem_ms < 5ULL) {
        return 5u;
    }
    if (rem_ms > 250ULL) {
        return 250u;
    }
    return (uint32_t)rem_ms;
}

static void *video_capture_thread(void *arg)
{
    ud_transport_state_t *st = (ud_transport_state_t *)arg;
    uint64_t last_blank_pri_us = 0u;
    uint64_t last_blank_sec_us = 0u;
    uint64_t last_uitest_respawn_us = 0u;
    uint32_t synced_w = 0u;
    uint32_t synced_h = 0u;
    bool had_active_client = false;
    bool prev_allow_preview = false;

    for (;;) {
        pthread_mutex_lock(&st->live_mu);
        while (!st->live_stop && !ud_daemon_should_stop() &&
               (!st->live_has_active_client ||
                (!st->video_primary_enabled && !st->video_secondary_enabled))) {
            if (!st->live_has_active_client) {
                had_active_client = false;
                prev_allow_preview = false;
                last_blank_pri_us = 0u;
                last_blank_sec_us = 0u;
                st->last_uitest_blank_us = 0u;
            }
            if (ud_uitest_bridge_is_streaming(&st->uitest_bridge)) {
                pthread_mutex_unlock(&st->live_mu);
                (void)ud_uitest_bridge_stop_stream(&st->uitest_bridge);
                pthread_mutex_lock(&st->live_mu);
                continue;
            }
            (void)pthread_cond_wait(&st->video_cv, &st->live_mu);
        }
        if (st->live_stop || ud_daemon_should_stop()) {
            pthread_mutex_unlock(&st->live_mu);
            break;
        }

        bool active = st->live_has_active_client;
        bool vid_pri = st->video_primary_enabled;
        bool vid_sec = st->video_secondary_enabled;
        bool tap_video_ready = st->dev_tap_video_ready;
        bool allow_preview = st->allow_human_lockscreen_preview;
        uint32_t target_fps_pri = st->target_fps_primary;
        uint32_t max_br_kbps_pri = st->max_bitrate_kbps_primary;
        bool idr0 = st->live_pending_idr[0];
        bool idr1 = st->live_pending_idr[1];
        uint64_t inter0 = st->live_pending_interaction_us[0];
        uint64_t inter1 = st->live_pending_interaction_us[1];
        st->live_pending_idr[0] = false;
        st->live_pending_idr[1] = false;
        st->live_pending_interaction_us[0] = 0u;
        st->live_pending_interaction_us[1] = 0u;
        pthread_mutex_unlock(&st->live_mu);

        if (!active || (!vid_pri && !vid_sec)) {
            continue;
        }

        /* Manage uitest extension streaming lifecycle (only stops for video dev_tap, NEVER audio tap) */
        if (!vid_pri || tap_video_ready) {
            if (ud_uitest_bridge_is_streaming(&st->uitest_bridge)) {
                (void)ud_uitest_bridge_stop_stream(&st->uitest_bridge);
            }
        } else {
            if (!ud_uitest_bridge_is_available(&st->uitest_bridge)) {
                uint64_t respawn_now = ud_monotonic_us();
                if (access("/system/bin/uitest", X_OK) == 0 &&
                    (last_uitest_respawn_us == 0u ||
                     (respawn_now >= last_uitest_respawn_us &&
                      (respawn_now - last_uitest_respawn_us) >= 3000000ULL))) {
                    last_uitest_respawn_us = respawn_now;
                    (void)ud_uitest_bridge_start(&st->uitest_bridge, st->cfg.state_dir, 3000);
                }
            }
            if (ud_uitest_bridge_is_available(&st->uitest_bridge)) {
                if (!ud_uitest_bridge_is_streaming(&st->uitest_bridge)) {
                    uint32_t br_bps = (max_br_kbps_pri > 0u && max_br_kbps_pri <= 30000u)
                                          ? (max_br_kbps_pri * 1000u)
                                          : ((target_fps_pri >= 90u) ? 16000000u : 8000000u);
                    (void)ud_uitest_bridge_start_stream(&st->uitest_bridge,
                                                        target_fps_pri,
                                                        br_bps,
                                                        50u,
                                                        true);
                } else if (idr0) {
                    (void)ud_uitest_bridge_request_idr(&st->uitest_bridge);
                }
            }
        }
        bool ub_streaming = ud_uitest_bridge_is_streaming(&st->uitest_bridge);

        if (!had_active_client) {
            had_active_client = true;
            ud_capture_2a_request_idr(&st->cap2a);
            ud_capture_2a_request_idr(&st->cap2a_secondary);
            last_blank_pri_us = 0u;
            last_blank_sec_us = 0u;
        }
        if (prev_allow_preview && !allow_preview) {
            /* Turning off lockscreen preview immediately re-emits zero-byte blank frame */
            last_blank_pri_us = 0u;
        }
        prev_allow_preview = allow_preview;

        if (idr0) {
            ud_capture_2a_request_idr(&st->cap2a);
        }
        if (idr1) {
            ud_capture_2a_request_idr(&st->cap2a_secondary);
        }
        if (inter0 > 0u) {
            ud_capture_2a_notify_interaction(&st->cap2a, inter0);
        }
        if (inter1 > 0u) {
            ud_capture_2a_notify_interaction(&st->cap2a_secondary, inter1);
        }

        bool woke_main = false;
        uint64_t now_us = ud_monotonic_us();
        bool blanked = ud_privacy_is_blanked(&st->privacy);

        if (!blanked) {
            last_blank_pri_us = 0u;
            last_blank_sec_us = 0u;
        }

        if (blanked && !allow_preview) {
            /* Strictly NEVER call snapshot_display when blanked and preview is disabled */
            if (vid_pri && (last_blank_pri_us == 0u ||
                            (now_us >= last_blank_pri_us &&
                             (now_us - last_blank_pri_us) >= UD_LIVE_PRIVACY_INTERVAL))) {
                ud_mux_hdr_t bh;
                if (ud_privacy_build_blank_frame(UD_CH_VIDEO_PRIMARY, now_us, &bh) == UD_OK &&
                    ud_prio_queue_push(&st->queue, &bh, NULL) == UD_OK) {
                    last_blank_pri_us = now_us;
                    woke_main = true;
                }
            }
            if (vid_sec && (last_blank_sec_us == 0u ||
                            (now_us >= last_blank_sec_us &&
                             (now_us - last_blank_sec_us) >= UD_LIVE_PRIVACY_INTERVAL))) {
                ud_mux_hdr_t bh;
                if (ud_privacy_build_blank_frame(UD_CH_VIDEO_SECONDARY, now_us, &bh) == UD_OK &&
                    ud_prio_queue_push(&st->queue, &bh, NULL) == UD_OK) {
                    last_blank_sec_us = now_us;
                    woke_main = true;
                }
            }
        } else if (!tap_video_ready) {
            /* Primary: when uitest_bridge is streaming, frames arrive via on_uitest_frame_cb (no snapshot_display fork!) */
            if (vid_pri && !ub_streaming && ud_capture_2a_should_capture(&st->cap2a, now_us)) {
                if (capture_and_enqueue_display(st, &st->cap2a, 0u,
                                                UD_CH_VIDEO_PRIMARY, now_us,
                                                &synced_w, &synced_h)) {
                    woke_main = true;
                }
            }
            /* Secondary: NEVER reveals pixels while blanked, even if primary preview is on */
            now_us = ud_monotonic_us();
            if (vid_sec) {
                if (blanked) {
                    if (last_blank_sec_us == 0u ||
                        (now_us >= last_blank_sec_us &&
                         (now_us - last_blank_sec_us) >= UD_LIVE_PRIVACY_INTERVAL)) {
                        ud_mux_hdr_t bh;
                        if (ud_privacy_build_blank_frame(UD_CH_VIDEO_SECONDARY, now_us, &bh) == UD_OK &&
                            ud_prio_queue_push(&st->queue, &bh, NULL) == UD_OK) {
                            last_blank_sec_us = now_us;
                            woke_main = true;
                        }
                    }
                } else if (ud_capture_2a_should_capture(&st->cap2a_secondary, now_us)) {
                    if (capture_and_enqueue_display(st, &st->cap2a_secondary, 1u,
                                                    UD_CH_VIDEO_SECONDARY, now_us,
                                                    NULL, NULL)) {
                        woke_main = true;
                    }
                }
            }
        }

        if (woke_main) {
            wake_main_poll(st);
        }

        uint32_t sleep_ms = 150u;
        if (!tap_video_ready && (!blanked || allow_preview)) {
            now_us = ud_monotonic_us();
            sleep_ms = 250u;
            if (vid_pri && !ub_streaming) {
                uint32_t r0 = cap2a_remaining_ms(&st->cap2a, now_us);
                if (r0 < sleep_ms) {
                    sleep_ms = r0;
                }
            }
            if (vid_sec && !blanked) {
                uint32_t r1 = cap2a_remaining_ms(&st->cap2a_secondary, now_us);
                if (r1 < sleep_ms) {
                    sleep_ms = r1;
                }
            }
        }

        pthread_mutex_lock(&st->live_mu);
        if (!st->live_stop && !ud_daemon_should_stop() && st->live_has_active_client &&
            (st->video_primary_enabled || st->video_secondary_enabled) &&
            !st->live_pending_idr[0] && !st->live_pending_idr[1] &&
            st->live_pending_interaction_us[0] == 0u &&
            st->live_pending_interaction_us[1] == 0u &&
            st->allow_human_lockscreen_preview == allow_preview) {
            struct timespec ts;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
                add_ms_to_timespec(&ts, sleep_ms);
                (void)pthread_cond_timedwait(&st->video_cv, &st->live_mu, &ts);
            }
        }
        pthread_mutex_unlock(&st->live_mu);
    }
    (void)ud_uitest_bridge_stop_stream(&st->uitest_bridge);
    return NULL;
}

static void *aux_collector_thread(void *arg)
{
    ud_transport_state_t *st = (ud_transport_state_t *)arg;
    bool prefer_kmsg = true;
    ud_log_stream_t hilog_stream;
    ud_log_stream_t kmsg_stream;
    bool hilog_ready = (ud_log_stream_init(&hilog_stream, false) == UD_OK);
    bool kmsg_ready = (ud_log_stream_init(&kmsg_stream, true) == UD_OK);

    uint64_t last_privacy_probe_us = 0u;
    uint64_t last_ring_pts = 0u;
    bool had_active_client = false;

    for (;;) {
        pthread_mutex_lock(&st->live_mu);
        while (!st->live_stop && !ud_daemon_should_stop() && !st->live_has_active_client) {
            had_active_client = false;
            if ((hilog_ready && ud_log_stream_is_running(&hilog_stream)) ||
                (kmsg_ready && ud_log_stream_is_running(&kmsg_stream))) {
                pthread_mutex_unlock(&st->live_mu);
                if (hilog_ready) {
                    ud_log_stream_stop(&hilog_stream);
                }
                if (kmsg_ready) {
                    ud_log_stream_stop(&kmsg_stream);
                }
                pthread_mutex_lock(&st->live_mu);
                continue;
            }
            (void)pthread_cond_wait(&st->aux_cv, &st->live_mu);
        }
        if (st->live_stop || ud_daemon_should_stop()) {
            pthread_mutex_unlock(&st->live_mu);
            break;
        }
        bool active = st->live_has_active_client;
        bool vid_sec = st->video_secondary_enabled;
        bool allow_preview = st->allow_human_lockscreen_preview;
        pthread_mutex_unlock(&st->live_mu);

        if (!active) {
            continue;
        }
        if (!had_active_client) {
            had_active_client = true;
            last_privacy_probe_us = 0u;
        }

        bool woke_main = false;
        uint64_t now_us = ud_monotonic_us();

        /* 1. Privacy probe (hidumper, every 1000ms) - never blocks video_capture_thread */
        if (last_privacy_probe_us == 0u ||
            (now_us >= last_privacy_probe_us &&
             (now_us - last_privacy_probe_us) >= UD_LIVE_PRIVACY_INTERVAL)) {
            last_privacy_probe_us = now_us;
            bool flag_sec = false;
            bool lockscreen = false;
            bool pwd_focus = false;
            char reason[49];
            reason[0] = '\0';
            if (ud_privacy_probe_ohos(&flag_sec, &lockscreen, &pwd_focus,
                                      reason, sizeof(reason)) == UD_OK) {
                bool changed = false;
                uniodeck_proto_v1_PrivacyState pstate;
                if (ud_privacy_update(&st->privacy, flag_sec, lockscreen, pwd_focus,
                                      reason, &changed, &pstate) == UD_OK) {
                    if (changed) {
                        pthread_mutex_lock(&st->live_mu);
                        allow_preview = st->allow_human_lockscreen_preview;
                        vid_sec = st->video_secondary_enabled;
                        pthread_mutex_unlock(&st->live_mu);
                        if (ud_privacy_emit_blank_barrier_ex(&st->privacy, &st->queue,
                                                             0u, now_us, vid_sec,
                                                             allow_preview) == UD_OK) {
                            woke_main = true;
                        }
                        if (!pstate.blanked) {
                            pthread_mutex_lock(&st->live_mu);
                            st->live_pending_idr[0] = true;
                            st->live_pending_idr[1] = true;
                            pthread_cond_signal(&st->video_cv);
                            pthread_mutex_unlock(&st->live_mu);
                            (void)ud_uitest_bridge_request_idr(&st->uitest_bridge);
                        }
                    }
                }
            }
        }

        /* 2. Real-time telemetry (1000ms periodic or immediate on DPMS/brightness change) */
        now_us = ud_monotonic_us();
        {
            uint16_t fps0 = 0u;
            uint16_t fps1 = 0u;
            pthread_mutex_lock(&st->live_mu);
            fps0 = ud_fps_window_calc_x10(&st->live_fps_win[0], now_us);
            fps1 = ud_fps_window_calc_x10(&st->live_fps_win[1], now_us);
            st->live_fps_x10[0] = fps0;
            st->live_fps_x10[1] = fps1;
            pthread_mutex_unlock(&st->live_mu);

            ud_telemetry_sampler_set_live_fps(&st->telemetry, fps0, fps1);

            ud_telemetry_t snap;
            bool should_emit = false;
            bool imm_dpms_bri = false;
            uint32_t dropped = (uint32_t)ud_prio_queue_dropped_video(&st->queue);
            if (ud_telemetry_sampler_poll(&st->telemetry, now_us, dropped,
                                          &snap, &should_emit, &imm_dpms_bri) == UD_OK &&
                should_emit) {
                uint8_t tbuf[UD_TELEMETRY_SIZE];
                if (ud_telemetry_encode(&snap, tbuf) == UD_OK) {
                    uint64_t tpts = next_monotonic_pts(&last_ring_pts, now_us);
                    ud_mux_hdr_t thdr = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY,
                                         0u, UD_TELEMETRY_SIZE, tpts};
                    (void)ud_flight_ring_push(&st->ring, &thdr, tbuf);
                    if (ud_prio_queue_push(&st->queue, &thdr, tbuf) == UD_OK) {
                        woke_main = true;
                    }
                }
            }
        }

        /* 3. Persistent non-blocking streaming OHOS logs (zero polling drops, bounded batch) */
        bool log_burst_active = false;
        bool log_queue_congested = false;
        now_us = ud_monotonic_us();
        if (!live_should_stop(st)) {
            if (hilog_ready) {
                (void)ud_log_stream_ensure_started(&hilog_stream, now_us);
            }
            if (kmsg_ready) {
                (void)ud_log_stream_ensure_started(&kmsg_stream, now_us);
            }

            size_t queued_logs = ud_prio_queue_channel_count(&st->queue, UD_CH_LOGS);
            size_t free_slots = (queued_logs < UD_PRIO_Q_SLOTS_PER_CH)
                                    ? (UD_PRIO_Q_SLOTS_PER_CH - queued_logs)
                                    : 0u;
            size_t budget = (free_slots < UD_LOG_STREAM_BATCH_CAP)
                                ? free_slots
                                : UD_LOG_STREAM_BATCH_CAP;
            if (budget > 0u) {
                ud_live_log_emit_ctx_t lctx;
                lctx.st = st;
                lctx.last_pts = &last_ring_pts;
                lctx.now_us = now_us;
                lctx.wall_ms = ud_wall_ms();
                lctx.emitted_any = false;

                size_t kmsg_cap = kmsg_share(budget, &prefer_kmsg);
                size_t kmsg_emitted = 0u;
                if (kmsg_cap && kmsg_ready && ud_log_stream_is_running(&kmsg_stream)) {
                    (void)ud_log_stream_drain(&kmsg_stream, now_us, kmsg_cap,
                                              on_live_log_stream_line, &lctx, &kmsg_emitted);
                }

                size_t hilog_cap = budget - kmsg_emitted;
                size_t hilog_emitted = 0u;
                if (hilog_cap > 0u && hilog_ready && ud_log_stream_is_running(&hilog_stream)) {
                    (void)ud_log_stream_drain(&hilog_stream, now_us, hilog_cap,
                                              on_live_log_stream_line, &lctx, &hilog_emitted);
                }

                size_t rem_cap = budget - (kmsg_emitted + hilog_emitted);
                size_t kmsg_extra = 0u;
                if (rem_cap > 0u && kmsg_ready && ud_log_stream_is_running(&kmsg_stream)) {
                    (void)ud_log_stream_drain(&kmsg_stream, now_us, rem_cap,
                                              on_live_log_stream_line, &lctx, &kmsg_extra);
                }

                if (lctx.emitted_any) {
                    woke_main = true;
                }
                if ((kmsg_emitted + hilog_emitted + kmsg_extra) >= budget ||
                    (hilog_ready && ud_log_stream_has_pending(&hilog_stream)) ||
                    (kmsg_ready && ud_log_stream_has_pending(&kmsg_stream))) {
                    log_burst_active = true;
                    if (free_slots < UD_LOG_STREAM_BATCH_CAP) {
                        log_queue_congested = true;
                    }
                }
            } else if ((hilog_ready && ud_log_stream_is_running(&hilog_stream)) ||
                       (kmsg_ready && ud_log_stream_is_running(&kmsg_stream))) {
                log_burst_active = true;
                log_queue_congested = true;
            }
        }

        if (woke_main) {
            wake_main_poll(st);
        }

        uint32_t wait_ms = 200u;
        if (log_burst_active) {
            wait_ms = log_queue_congested ? 5u : 2u;
        } else if ((hilog_ready && ud_log_stream_is_running(&hilog_stream)) ||
                   (kmsg_ready && ud_log_stream_is_running(&kmsg_stream))) {
            wait_ms = 50u;
        }

        pthread_mutex_lock(&st->live_mu);
        if (!st->live_stop && !ud_daemon_should_stop() && st->live_has_active_client) {
            struct timespec ts;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
                add_ms_to_timespec(&ts, wait_ms);
                (void)pthread_cond_timedwait(&st->aux_cv, &st->live_mu, &ts);
            }
        }
        pthread_mutex_unlock(&st->live_mu);
    }

    if (hilog_ready) {
        ud_log_stream_destroy(&hilog_stream);
    }
    if (kmsg_ready) {
        ud_log_stream_destroy(&kmsg_stream);
    }
    return NULL;
}

ud_status_t ud_transport_serve_fds(ud_transport_state_t *st,
                                   int uds_listen_fd,
                                   int wifi_listen_fd,
                                   int max_sessions)
{
    if (st == NULL || (uds_listen_fd < 0 && wifi_listen_fd < 0)) {
        if (uds_listen_fd >= 0) {
            close(uds_listen_fd);
        }
        if (wifi_listen_fd >= 0) {
            close(wifi_listen_fd);
        }
        return UD_ERR_INVALID_ARG;
    }

    if (uds_listen_fd >= 0) {
        set_fd_nonblock(uds_listen_fd);
    }
    if (wifi_listen_fd >= 0) {
        set_fd_nonblock(wifi_listen_fd);
        (void)ud_transport_record_wifi_endpoint(st, wifi_listen_fd);
    }
    if (st->dev_tap.listen_fd >= 0) {
        set_fd_nonblock(st->dev_tap.listen_fd);
    }

    const size_t wifi_rx_cap = UD_MAX_CONTROL_PAYLOAD + UD_NOISE_MAX_PT_LEN + 1024u;
    const size_t uds_rx_cap = UD_MAX_CONTROL_PAYLOAD + 1024u;
    uint8_t *wire_buf = (uint8_t *)malloc(UD_NOISE_MAX_WIRE_LEN);
    uint8_t *pt_buf = (uint8_t *)malloc(UD_NOISE_MAX_PT_LEN);
    uint8_t *wifi_rx_stream = (uint8_t *)malloc(wifi_rx_cap);
    uint8_t *uds_rx_stream = (uint8_t *)malloc(uds_rx_cap);
    if (wire_buf == NULL || pt_buf == NULL || wifi_rx_stream == NULL || uds_rx_stream == NULL) {
        free(wire_buf);
        free(pt_buf);
        free(wifi_rx_stream);
        free(uds_rx_stream);
        if (uds_listen_fd >= 0) {
            close(uds_listen_fd);
        }
        if (wifi_listen_fd >= 0) {
            close(wifi_listen_fd);
        }
        return UD_ERR_IO;
    }

    pthread_t input_thread;
    bool input_thread_started = false;
    if (st->input_sync_initialized) {
        pthread_mutex_lock(&st->input_mu);
        st->input_stop = false;
        st->input_thread_running = true;
        pthread_mutex_unlock(&st->input_mu);

        pthread_attr_t iattr;
        bool has_iattr = (pthread_attr_init(&iattr) == 0);
        if (has_iattr) {
            (void)pthread_attr_setstacksize(&iattr, 512u * 1024u);
        }
        if (pthread_create(&input_thread, has_iattr ? &iattr : NULL,
                           input_worker_thread, st) == 0) {
            input_thread_started = true;
        } else {
            pthread_mutex_lock(&st->input_mu);
            st->input_thread_running = false;
            pthread_mutex_unlock(&st->input_mu);
        }
        if (has_iattr) {
            pthread_attr_destroy(&iattr);
        }
    }

    pthread_t ui_tree_thread;
    bool ui_tree_thread_started = false;
    if (st->cfg.enable_live_collectors && st->ui_tree_sync_initialized) {
        pthread_mutex_lock(&st->ui_tree_mu);
        st->ui_tree_stop = false;
        st->ui_tree_job_pending = false;
        clear_async_ui_tree_result_locked(st);
        st->ui_tree_thread_running = true;
        pthread_mutex_unlock(&st->ui_tree_mu);

        pthread_attr_t uattr;
        bool has_uattr = (pthread_attr_init(&uattr) == 0);
        if (has_uattr) {
            (void)pthread_attr_setstacksize(&uattr, 512u * 1024u);
        }
        bool force_fail_ui_tree_thread = false;
#ifdef UNIODECK_TESTING
        {
            const char *fail_ui_env = getenv("UNIODECK_TEST_FAIL_UI_TREE_THREAD");
            if (fail_ui_env != NULL && strcmp(fail_ui_env, "1") == 0) {
                force_fail_ui_tree_thread = true;
            }
        }
#endif
        if (!force_fail_ui_tree_thread &&
            pthread_create(&ui_tree_thread, has_uattr ? &uattr : NULL,
                           ui_tree_worker_thread, st) == 0) {
            ui_tree_thread_started = true;
        } else {
            pthread_mutex_lock(&st->ui_tree_mu);
            st->ui_tree_thread_running = false;
            pthread_mutex_unlock(&st->ui_tree_mu);
        }
        if (has_uattr) {
            pthread_attr_destroy(&uattr);
        }
    }

    pthread_t video_thread;
    pthread_t aux_thread;
    bool video_thread_started = false;
    bool aux_thread_started = false;
    if (st->cfg.enable_live_collectors && st->live_sync_initialized) {
        /* Try launching pure-C11 uitest extension (seamless fallback to Tier 2A on failure) */
        if (!ud_uitest_bridge_is_available(&st->uitest_bridge)) {
            if (ud_uitest_bridge_start(&st->uitest_bridge, st->cfg.state_dir, 3000) == UD_OK) {
                uint32_t ub_lw = 0u, ub_lh = 0u;
                ud_uitest_bridge_get_info(&st->uitest_bridge, NULL, NULL, NULL, 0u,
                                          &ub_lw, &ub_lh, NULL);
                if (ub_lw >= 64u && ub_lh >= 64u) {
                    ud_input_engine_set_display_size(&st->input_engine, ub_lw, ub_lh);
                }
            }
        }

        pthread_mutex_lock(&st->live_mu);
        st->live_stop = false;
        st->live_has_active_client = false;
        st->video_thread_running = true;
        st->aux_thread_running = true;
        pthread_mutex_unlock(&st->live_mu);

        pthread_attr_t attr;
        bool has_attr = (pthread_attr_init(&attr) == 0);
        if (has_attr) {
            (void)pthread_attr_setstacksize(&attr, 512u * 1024u);
        }
        if (pthread_create(&video_thread, has_attr ? &attr : NULL,
                           video_capture_thread, st) == 0) {
            video_thread_started = true;
        } else {
            pthread_mutex_lock(&st->live_mu);
            st->video_thread_running = false;
            pthread_mutex_unlock(&st->live_mu);
        }
        if (pthread_create(&aux_thread, has_attr ? &attr : NULL,
                           aux_collector_thread, st) == 0) {
            aux_thread_started = true;
        } else {
            pthread_mutex_lock(&st->live_mu);
            st->aux_thread_running = false;
            pthread_mutex_unlock(&st->live_mu);
        }
        if (has_attr) {
            pthread_attr_destroy(&attr);
        }
    }

    wifi_pending_conn_t pending[UD_NOISE_MAX_PENDING];
    memset(pending, 0, sizeof(pending));
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        pending[i].fd = -1;
    }

    int uds_client_fd = -1;
    uint64_t uds_conn_gen = 0u;
    size_t uds_rx_used = 0u;

    int wifi_active_fd = -1;
    uint64_t wifi_conn_gen = 0u;
    size_t wifi_rx_used = 0u;
    uint8_t wifi_len_buf[2] = {0, 0};
    size_t wifi_len_got = 0u;
    uint16_t wifi_frame_len = 0u;
    size_t wifi_wire_got = 0u;

    tx_cursor_t wifi_tx = {0}, uds_tx = {0};
    last_tx_transport_t last_tx = LAST_TX_NONE;
    int served = 0;
    ud_status_t rc = UD_OK;

    while (!st->shutdown_requested && !ud_daemon_should_stop()) {
        if (max_sessions > 0 && served >= max_sessions &&
            uds_client_fd < 0 && wifi_active_fd < 0) {
            break;
        }

        uint64_t now_us = ud_monotonic_us();
        prune_expired_pending_conns(st, pending, now_us);

        /* Throttled non-blocking connect to reverse read-only audio tap server (0 CPU when disabled) */
        if (st->audio_tap.enabled && st->audio_tap.fd < 0) {
            if (ud_audio_tap_try_connect(&st->audio_tap, now_us) == UD_OK) {
                bool has_host = (uds_client_fd >= 0 || wifi_active_fd >= 0);
                sync_tap_readiness_and_push_caps(st,
                                                 get_tap_video_ready_flag(st),
                                                 true,
                                                 has_host,
                                                 now_us);
            }
        }

        /* Drain any asynchronously completed UI tree capture before flushing outbound frames */
        drain_completed_ui_tree(st);
        prune_stale_bound_outbound(st);

        /* Flush any asynchronously enqueued outbound frames (video/telemetry/logs/bound ui_tree) */
        bool has_bound_wifi = (wifi_active_fd >= 0) &&
                              has_bound_outbound_for(st, UD_TX_TRANSPORT_WIFI, wifi_conn_gen);
        bool has_bound_uds = (uds_client_fd >= 0) &&
                             has_bound_outbound_for(st, UD_TX_TRANSPORT_UDS, uds_conn_gen);
        bool queued = ud_prio_queue_total_count(&st->queue) > 0u;
        bool to_wifi = wifi_active_fd >= 0 && (last_tx == LAST_TX_WIFI || uds_client_fd < 0);
        if (queued || has_bound_wifi || has_bound_uds || wifi_tx.len || uds_tx.len) {
            if (wifi_active_fd >= 0 && (to_wifi || has_bound_wifi || wifi_tx.len)) {
                if (flush_outbound(st, wifi_active_fd, &st->active_noise, &wifi_tx, to_wifi,
                                   UD_TX_TRANSPORT_WIFI, wifi_conn_gen) != UD_OK) {
                    discard_tx(&wifi_tx);
                    close(wifi_active_fd);
                    wifi_active_fd = -1;
                    wifi_conn_gen = 0u;
                    served++;
                    ud_noise_session_wipe(&st->active_noise);
                    crypto_wipe(wifi_rx_stream, wifi_rx_cap);
                    crypto_wipe(wire_buf, UD_NOISE_MAX_WIRE_LEN);
                    crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);
                    wifi_rx_used = 0u;
                    wifi_len_got = 0u;
                    wifi_frame_len = 0u;
                    wifi_wire_got = 0u;
                    on_client_disconnected(st, UD_TX_TRANSPORT_WIFI,
                                           uds_client_fd >= 0 || wifi_active_fd >= 0);
                }
            }
            if (uds_client_fd >= 0 && (!to_wifi || has_bound_uds || uds_tx.len)) {
                if (flush_outbound(st, uds_client_fd, NULL, &uds_tx, !to_wifi,
                                   UD_TX_TRANSPORT_UDS, uds_conn_gen) != UD_OK) {
                    discard_tx(&uds_tx);
                    close(uds_client_fd);
                    uds_client_fd = -1;
                    uds_conn_gen = 0u;
                    served++;
                    crypto_wipe(uds_rx_stream, uds_rx_cap);
                    uds_rx_used = 0u;
                    on_client_disconnected(st, UD_TX_TRANSPORT_UDS,
                                           uds_client_fd >= 0 || wifi_active_fd >= 0);
                }
            }
        }

        if (max_sessions > 0 && served >= max_sessions &&
            uds_client_fd < 0 && wifi_active_fd < 0) {
            break;
        }

        struct pollfd pfds[24];
        poll_slot_kind_t kinds[24];
        size_t kind_idx[24];
        nfds_t nfds = 0u;
        bool any_active = false;

        if (st->wake_pipe[0] >= 0) {
            pfds[nfds].fd = st->wake_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_WAKE_PIPE;
            kind_idx[nfds] = 0u;
            nfds++;
        }
        if (uds_listen_fd >= 0) {
            pfds[nfds].fd = uds_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_UDS_LISTEN;
            kind_idx[nfds] = 0u;
            nfds++;
        }
        if (uds_client_fd >= 0) {
            pfds[nfds].fd = uds_client_fd;
            pfds[nfds].events = POLLIN | (uds_tx.len ? POLLOUT : 0);
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_UDS_CLIENT;
            kind_idx[nfds] = 0u;
            nfds++;
            any_active = true;
        }
        if (wifi_listen_fd >= 0) {
            pfds[nfds].fd = wifi_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_WIFI_LISTEN;
            kind_idx[nfds] = 0u;
            nfds++;
        }
        if (wifi_active_fd >= 0) {
            pfds[nfds].fd = wifi_active_fd;
            pfds[nfds].events = POLLIN | (wifi_tx.len ? POLLOUT : 0);
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_WIFI_ACTIVE;
            kind_idx[nfds] = 0u;
            nfds++;
            any_active = true;
        }
        if (st->dev_tap.listen_fd >= 0 && st->dev_tap.client_fd < 0) {
            pfds[nfds].fd = st->dev_tap.listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_DEV_TAP_LISTEN;
            kind_idx[nfds] = 0u;
            nfds++;
        }
        if (st->dev_tap.client_fd >= 0) {
            pfds[nfds].fd = st->dev_tap.client_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_DEV_TAP_CLIENT;
            kind_idx[nfds] = 0u;
            nfds++;
            any_active = true;
        }
        if (st->audio_tap.fd >= 0) {
            pfds[nfds].fd = st->audio_tap.fd;
            pfds[nfds].events = st->audio_tap.connecting ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_AUDIO_TAP_CLIENT;
            kind_idx[nfds] = 0u;
            nfds++;
        }

        int poll_timeout_ms = any_active ? 25 : 100;
        for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
            if (!pending[i].in_use || pending[i].fd < 0) {
                continue;
            }
            pfds[nfds].fd = pending[i].fd;
            pfds[nfds].events = (pending[i].stage == WP_STAGE_SEND_MSG2) ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            kinds[nfds] = POLL_KIND_WIFI_PENDING;
            kind_idx[nfds] = i;
            nfds++;

            uint64_t deadline = pending[i].created_us + UD_NOISE_HANDSHAKE_TTL_US;
            int rem_ms = ud_poll_remaining_ms(deadline, now_us);
            if (rem_ms < poll_timeout_ms) {
                poll_timeout_ms = (rem_ms > 0) ? rem_ms : 1;
            }
        }

        bool next_to_wifi = wifi_active_fd >= 0 && (last_tx == LAST_TX_WIFI || uds_client_fd < 0);
        bool more_wifi = wifi_active_fd >= 0 && !wifi_tx.len &&
                         (has_bound_outbound_for(st, UD_TX_TRANSPORT_WIFI, wifi_conn_gen) ||
                          (next_to_wifi && ud_prio_queue_total_count(&st->queue) > 0u));
        bool more_uds = uds_client_fd >= 0 && !uds_tx.len &&
                        (has_bound_outbound_for(st, UD_TX_TRANSPORT_UDS, uds_conn_gen) ||
                         (!next_to_wifi && ud_prio_queue_total_count(&st->queue) > 0u));
        if (more_wifi || more_uds) {
            poll_timeout_ms = 0;
        }
        int prc = poll(pfds, nfds, poll_timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = UD_ERR_IO;
            break;
        }
        if (prc == 0) {
            continue;
        }

        for (nfds_t p = 0u; p < nfds; ++p) {
            short rev = pfds[p].revents;
            if (rev == 0) {
                continue;
            }

            switch (kinds[p]) {
            case POLL_KIND_WAKE_PIPE: {
                uint8_t drain[32];
                while (read(st->wake_pipe[0], drain, sizeof(drain)) > 0) {
                }
                break;
            }
            case POLL_KIND_DEV_TAP_LISTEN: {
                if (st->dev_tap.listen_fd >= 0 && st->dev_tap.client_fd < 0) {
                    if (ud_dev_tap_accept_once(&st->dev_tap) == UD_OK &&
                        st->dev_tap.client_fd >= 0) {
                        set_fd_nonblock(st->dev_tap.client_fd);
                        ud_tap_stream_reader_reset(&st->dev_tap.reader);
                        st->dev_tap_seen_audio = false;
                    }
                }
                break;
            }
            case POLL_KIND_DEV_TAP_CLIENT: {
                if (st->dev_tap.client_fd < 0) {
                    break;
                }
                bool has_host = (uds_client_fd >= 0 || wifi_active_fd >= 0);
                bool close_tap = false;
                if ((rev & (POLLERR | POLLNVAL)) != 0) {
                    close_tap = true;
                } else {
                    bool allow_preview = ud_transport_get_allow_lockscreen_preview(st);
                    bool audio_en = has_host && get_audio_enabled_flag(st);
                    bool saw_video = false;
                    bool saw_audio = false;
                    int video_disp = -1;
                    ud_status_t ist = ud_dev_tap_drain_nonblock(&st->dev_tap,
                                                                &st->privacy,
                                                                allow_preview,
                                                                audio_en,
                                                                &st->queue,
                                                                UD_TAP_MAX_BATCH_PACKETS,
                                                                &saw_video,
                                                                &saw_audio,
                                                                &video_disp);
                    uint64_t tap_now = ud_monotonic_us();
                    if (video_disp == 0 || video_disp == 1) {
                        record_live_fps_sample(st, (size_t)video_disp, tap_now);
                    }
                    if (saw_video || saw_audio) {
                        if (saw_audio) {
                            st->dev_tap_seen_audio = true;
                        }
                        bool next_vid = get_tap_video_ready_flag(st) || saw_video;
                        bool next_aud = ud_audio_tap_is_connected(&st->audio_tap) || st->dev_tap_seen_audio;
                        sync_tap_readiness_and_push_caps(st, next_vid, next_aud, has_host, tap_now);
                    }
                    if (ist == UD_ERR_IO || ist == UD_ERR_PROTOCOL ||
                        ((rev & POLLHUP) != 0 && ist == UD_ERR_EMPTY)) {
                        close_tap = true;
                    }
                }
                if (close_tap) {
                    ud_dev_tap_disconnect_client(&st->dev_tap);
                    st->dev_tap_seen_audio = false;
                    bool next_aud = ud_audio_tap_is_connected(&st->audio_tap);
                    sync_tap_readiness_and_push_caps(st, false, next_aud, has_host, ud_monotonic_us());
                }
                break;
            }
            case POLL_KIND_AUDIO_TAP_CLIENT: {
                if (st->audio_tap.fd < 0) {
                    break;
                }
                bool has_host = (uds_client_fd >= 0 || wifi_active_fd >= 0);
                if (st->audio_tap.connecting) {
                    if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 ||
                        ud_audio_tap_finish_connect(&st->audio_tap) != UD_OK) {
                        ud_audio_tap_disconnect(&st->audio_tap);
                    } else {
                        sync_tap_readiness_and_push_caps(st,
                                                         get_tap_video_ready_flag(st),
                                                         true,
                                                         has_host,
                                                         ud_monotonic_us());
                    }
                } else {
                    bool close_audio_tap = false;
                    if ((rev & (POLLERR | POLLNVAL)) != 0) {
                        close_audio_tap = true;
                    } else {
                        bool audio_en = has_host && get_audio_enabled_flag(st);
                        size_t processed = 0u;
                        ud_status_t ast = ud_audio_tap_drain_nonblock(&st->audio_tap,
                                                                      audio_en,
                                                                      &st->queue,
                                                                      UD_TAP_MAX_BATCH_PACKETS,
                                                                      &processed);
                        if (ast == UD_ERR_IO || ast == UD_ERR_PROTOCOL ||
                            ((rev & POLLHUP) != 0 && ast == UD_ERR_EMPTY)) {
                            close_audio_tap = true;
                        }
                    }
                    if (close_audio_tap) {
                        ud_audio_tap_disconnect(&st->audio_tap);
                        bool next_aud = st->dev_tap_seen_audio;
                        sync_tap_readiness_and_push_caps(st,
                                                         get_tap_video_ready_flag(st),
                                                         next_aud,
                                                         has_host,
                                                         ud_monotonic_us());
                    }
                }
                break;
            }
            case POLL_KIND_UDS_LISTEN: {
                for (;;) {
                    int cfd = -1;
                    uint32_t peer_uid = 0u;
                    ud_status_t ast = ud_uds_accept_verified(uds_listen_fd,
                                                             st->cfg.allow_caller_uid,
                                                             st->cfg.extra_allowed_uid,
                                                             &cfd,
                                                             &peer_uid);
                    if (ast == UD_ERR_EMPTY) {
                        break;
                    }
                    if (ast != UD_OK) {
                        /* Unauthorized peer or transient accept error; keep serving existing client */
                        if (ast == UD_ERR_IO) {
                            break;
                        }
                        continue;
                    }
                    set_fd_nonblock(cfd);
                    if (uds_client_fd >= 0) {
                        discard_tx(&uds_tx);
                        close(uds_client_fd);
                        uds_client_fd = -1;
                        uds_conn_gen = 0u;
                        served++;
                        crypto_wipe(uds_rx_stream, uds_rx_cap);
                        uds_rx_used = 0u;
                        on_client_disconnected(st, UD_TX_TRANSPORT_UDS, true);
                        if (wifi_active_fd < 0) {
                            ud_prio_queue_clear_channel(&st->queue, UD_CH_CONTROL);
                        }
                    }
                    uds_client_fd = cfd;
                    uds_conn_gen = update_transport_conn_gen(st, UD_TX_TRANSPORT_UDS, true, false);
                    last_tx = LAST_TX_UDS;
                    set_live_active_client(st, true);
                }
                break;
            }
            case POLL_KIND_UDS_CLIENT: {
                if (uds_client_fd < 0) {
                    break;
                }
                bool close_uds = false;
                if ((rev & POLLNVAL) != 0) {
                    close_uds = true;
                } else {
                    for (;;) {
                        if (uds_rx_used >= uds_rx_cap) {
                            close_uds = true;
                            break;
                        }
                        ssize_t n = recv(uds_client_fd,
                                         uds_rx_stream + uds_rx_used,
                                         uds_rx_cap - uds_rx_used,
                                         0);
                        if (n < 0) {
                            if (errno == EINTR) {
                                continue;
                            }
                            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                                break;
                            }
                            close_uds = true;
                            break;
                        }
                        if (n == 0) {
                            close_uds = true;
                            break;
                        }
                        uds_rx_used += (size_t)n;
                        last_tx = LAST_TX_UDS;
                        if (!process_rx_mux_stream(st, true, uds_rx_stream,
                                                   uds_rx_cap, &uds_rx_used)) {
                            close_uds = true;
                            break;
                        }
                        if (ud_prio_queue_total_count(&st->queue) > 0u ||
                            has_bound_outbound_for(st, UD_TX_TRANSPORT_UDS, uds_conn_gen)) {
                            if (flush_outbound(st, uds_client_fd, NULL, &uds_tx, true,
                                               UD_TX_TRANSPORT_UDS, uds_conn_gen) != UD_OK) {
                                close_uds = true;
                                break;
                            }
                        }
                        if (st->shutdown_requested) {
                            break;
                        }
                    }
                }
                if (close_uds) {
                    discard_tx(&uds_tx);
                    close(uds_client_fd);
                    uds_client_fd = -1;
                    uds_conn_gen = 0u;
                    served++;
                    crypto_wipe(uds_rx_stream, uds_rx_cap);
                    uds_rx_used = 0u;
                    on_client_disconnected(st, UD_TX_TRANSPORT_UDS,
                                           uds_client_fd >= 0 || wifi_active_fd >= 0);
                }
                break;
            }
            case POLL_KIND_WIFI_LISTEN: {
                uint64_t accept_now = ud_monotonic_us();
                prune_expired_pending_conns(st, pending, accept_now);
                for (;;) {
                    int cfd = accept4(wifi_listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (cfd < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        break;
                    }
                    size_t free_idx = UD_NOISE_MAX_PENDING;
                    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
                        if (!pending[i].in_use) {
                            free_idx = i;
                            break;
                        }
                    }
                    if (free_idx >= UD_NOISE_MAX_PENDING) {
                        /* Bounded pending table full: fail-closed drop to defeat Slowloris */
                        close(cfd);
                        continue;
                    }
                    configure_tcp_low_latency(cfd);
                    memset(&pending[free_idx], 0, sizeof(pending[free_idx]));
                    pending[free_idx].in_use = true;
                    pending[free_idx].fd = cfd;
                    pending[free_idx].stage = WP_STAGE_RECV_MSG1;
                    pending[free_idx].created_us = accept_now;
                }
                break;
            }
            case POLL_KIND_WIFI_PENDING: {
                size_t idx = kind_idx[p];
                wifi_pending_conn_t *pc = &pending[idx];
                if (!pc->in_use || pc->fd < 0) {
                    break;
                }
                if ((rev & POLLNVAL) != 0) {
                    pending_conn_close(st, pc);
                    break;
                }
                uint64_t step_now = ud_monotonic_us();
                if (step_now >= pc->created_us &&
                    (step_now - pc->created_us) >= UD_NOISE_HANDSHAKE_TTL_US) {
                    pending_conn_close(st, pc);
                    break;
                }

                if (pc->stage == WP_STAGE_RECV_MSG1) {
                    nb_frame_res_t r = nb_recv_noise_prefix_and_body(pc->fd,
                                                                     pc->len_buf,
                                                                     &pc->len_got,
                                                                     &pc->frame_len,
                                                                     pc->msg1_buf,
                                                                     &pc->rx_got,
                                                                     UD_NOISE_MSG1_MIN_LEN,
                                                                     UD_NOISE_MSG1_MAX_LEN);
                    if (r == NB_FRAME_ERROR) {
                        pending_conn_close(st, pc);
                        break;
                    }
                    if (r == NB_FRAME_WANT_MORE) {
                        break;
                    }

                    uint8_t resp_priv[UD_NOISE_KEY_LEN];
                    if (ud_tofu_get_device_privkey(&st->tofu, resp_priv) != UD_OK) {
                        crypto_wipe(resp_priv, sizeof(resp_priv));
                        pending_conn_close(st, pc);
                        break;
                    }

                    uint8_t msg2_body[UD_NOISE_MSG2_LEN];
                    size_t msg2_len = 0u;
                    ud_noise_session_t pending_sess;
                    ud_status_t hst = ud_noise_responder_handshake(&st->tofu,
                                                                   resp_priv,
                                                                   NULL,
                                                                   pc->msg1_buf,
                                                                   pc->frame_len,
                                                                   msg2_body,
                                                                   &msg2_len,
                                                                   &pending_sess);
                    crypto_wipe(resp_priv, sizeof(resp_priv));
                    crypto_wipe(pc->msg1_buf, sizeof(pc->msg1_buf));
                    if (hst != UD_OK || msg2_len != UD_NOISE_MSG2_LEN) {
                        ud_noise_session_wipe(&pending_sess);
                        pending_conn_close(st, pc);
                        break;
                    }

                    /* Register candidate in pending_noise table (pc remains sole fd owner) */
                    size_t slot_idx = 0u;
                    ud_status_t ist = ud_noise_pending_insert(&st->pending_noise,
                                                              -1,
                                                              pc->created_us,
                                                              &pending_sess,
                                                              &slot_idx);
                    ud_noise_session_wipe(&pending_sess);
                    if (ist != UD_OK) {
                        crypto_wipe(msg2_body, sizeof(msg2_body));
                        pending_conn_close(st, pc);
                        break;
                    }
                    pc->has_noise_slot = true;
                    pc->noise_slot_idx = slot_idx;

                    ud_store16_be(pc->msg2_wire, (uint16_t)msg2_len);
                    memcpy(pc->msg2_wire + 2u, msg2_body, msg2_len);
                    crypto_wipe(msg2_body, sizeof(msg2_body));
                    pc->msg2_len = 2u + msg2_len;
                    pc->msg2_sent = 0u;
                    pc->stage = WP_STAGE_SEND_MSG2;

                    /* Optimistically try sending Msg 2 right away non-blocking */
                    nb_frame_res_t sr = nb_send_pending_msg2(pc);
                    if (sr == NB_FRAME_ERROR) {
                        pending_conn_close(st, pc);
                        break;
                    }
                    if (sr == NB_FRAME_COMPLETE) {
                        crypto_wipe(pc->msg2_wire, sizeof(pc->msg2_wire));
                        pc->stage = WP_STAGE_RECV_FIRST_FRAME;
                        pc->len_got = 0u;
                        pc->frame_len = 0u;
                        pc->rx_got = 0u;
                    }
                } else if (pc->stage == WP_STAGE_SEND_MSG2) {
                    nb_frame_res_t sr = nb_send_pending_msg2(pc);
                    if (sr == NB_FRAME_ERROR) {
                        pending_conn_close(st, pc);
                        break;
                    }
                    if (sr == NB_FRAME_COMPLETE) {
                        crypto_wipe(pc->msg2_wire, sizeof(pc->msg2_wire));
                        pc->stage = WP_STAGE_RECV_FIRST_FRAME;
                        pc->len_got = 0u;
                        pc->frame_len = 0u;
                        pc->rx_got = 0u;
                    }
                } else if (pc->stage == WP_STAGE_RECV_FIRST_FRAME) {
                    if (pc->len_got < 2u) {
                        nb_frame_res_t pr = nb_recv_noise_prefix_and_body(
                            pc->fd,
                            pc->len_buf,
                            &pc->len_got,
                            &pc->frame_len,
                            NULL,
                            &pc->rx_got,
                            UD_NOISE_TAG_LEN + 1u,
                            UD_NOISE_MAX_WIRE_LEN);
                        if (pr == NB_FRAME_ERROR) {
                            pending_conn_close(st, pc);
                            break;
                        }
                        if (pc->len_got < 2u) {
                            break;
                        }
                        pc->first_ct_buf = (uint8_t *)malloc(pc->frame_len);
                        if (pc->first_ct_buf == NULL) {
                            pending_conn_close(st, pc);
                            break;
                        }
                        pc->first_ct_cap = pc->frame_len;
                    }

                    nb_frame_res_t br = nb_recv_noise_prefix_and_body(
                        pc->fd,
                        pc->len_buf,
                        &pc->len_got,
                        &pc->frame_len,
                        pc->first_ct_buf,
                        &pc->rx_got,
                        UD_NOISE_TAG_LEN + 1u,
                        UD_NOISE_MAX_WIRE_LEN);
                    if (br == NB_FRAME_ERROR) {
                        pending_conn_close(st, pc);
                        break;
                    }
                    if (br == NB_FRAME_WANT_MORE) {
                        break;
                    }

                    size_t first_pt_len = 0u;
                    ud_status_t cst = ud_noise_pending_commit_on_first_frame_at(
                        &st->pending_noise,
                        pc->noise_slot_idx,
                        ud_monotonic_us(),
                        pc->first_ct_buf,
                        pc->frame_len,
                        &st->active_noise,
                        pt_buf,
                        UD_NOISE_MAX_PT_LEN,
                        &first_pt_len);
                    /* commit_on_first_frame always releases the pending_noise slot */
                    pc->has_noise_slot = false;

                    if (cst != UD_OK) {
                        crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);
                        pending_conn_close(st, pc);
                        break;
                    }

                    /* Takeover committed: replace any stale/half-open active Wi-Fi socket */
                    if (wifi_active_fd >= 0) {
                        discard_tx(&wifi_tx);
                        close(wifi_active_fd);
                        wifi_active_fd = -1;
                        wifi_conn_gen = 0u;
                        served++;
                        on_client_disconnected(st, UD_TX_TRANSPORT_WIFI, true);
                        if (uds_client_fd < 0) {
                            ud_prio_queue_clear_channel(&st->queue, UD_CH_CONTROL);
                        }
                    }
                    crypto_wipe(wifi_rx_stream, wifi_rx_cap);
                    wifi_rx_used = 0u;
                    wifi_len_got = 0u;
                    wifi_frame_len = 0u;
                    wifi_wire_got = 0u;

                    /* Transfer socket ownership from pending slot to wifi_active_fd */
                    wifi_active_fd = pc->fd;
                    pc->fd = -1;
                    pending_conn_close(st, pc);
                    wifi_conn_gen = update_transport_conn_gen(st, UD_TX_TRANSPORT_WIFI, true, false);
                    last_tx = LAST_TX_WIFI;
                    set_live_active_client(st, true);

                    if (st->active_noise.conn_epoch > st->current_conn_epoch) {
                        st->current_conn_epoch = st->active_noise.conn_epoch;
                    }
                    if (st->active_noise.session_id[0] != '\0') {
                        ud_strlcpy(st->current_session_id,
                                   st->active_noise.session_id,
                                   sizeof(st->current_session_id));
                    }

                    bool first_ok = false;
                    if (first_pt_len > 0u && first_pt_len <= wifi_rx_cap) {
                        memcpy(wifi_rx_stream, pt_buf, first_pt_len);
                        wifi_rx_used = first_pt_len;
                        first_ok = process_rx_mux_stream(st, false, wifi_rx_stream,
                                                         wifi_rx_cap, &wifi_rx_used);
                    }
                    crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);

                    if (!first_ok) {
                        /* Invalid mux header on first packet -> immediately disconnect */
                        discard_tx(&wifi_tx);
                        close(wifi_active_fd);
                        wifi_active_fd = -1;
                        wifi_conn_gen = 0u;
                        served++;
                        ud_noise_session_wipe(&st->active_noise);
                        crypto_wipe(wifi_rx_stream, wifi_rx_cap);
                        crypto_wipe(wire_buf, UD_NOISE_MAX_WIRE_LEN);
                        wifi_rx_used = 0u;
                        on_client_disconnected(st, UD_TX_TRANSPORT_WIFI,
                                               uds_client_fd >= 0 || wifi_active_fd >= 0);
                        break;
                    }

                    if (ud_prio_queue_total_count(&st->queue) > 0u ||
                        has_bound_outbound_for(st, UD_TX_TRANSPORT_WIFI, wifi_conn_gen)) {
                        if (flush_outbound(st, wifi_active_fd, &st->active_noise, &wifi_tx, true,
                                           UD_TX_TRANSPORT_WIFI, wifi_conn_gen) != UD_OK) {
                            discard_tx(&wifi_tx);
                            close(wifi_active_fd);
                            wifi_active_fd = -1;
                            wifi_conn_gen = 0u;
                            served++;
                            ud_noise_session_wipe(&st->active_noise);
                            crypto_wipe(wifi_rx_stream, wifi_rx_cap);
                            crypto_wipe(wire_buf, UD_NOISE_MAX_WIRE_LEN);
                            wifi_rx_used = 0u;
                            on_client_disconnected(st, UD_TX_TRANSPORT_WIFI,
                                                   uds_client_fd >= 0 || wifi_active_fd >= 0);
                        }
                    }
                }
                break;
            }
            case POLL_KIND_WIFI_ACTIVE: {
                if (wifi_active_fd < 0) {
                    break;
                }
                bool close_wifi = false;
                if ((rev & POLLNVAL) != 0) {
                    close_wifi = true;
                } else {
                    for (;;) {
                        nb_frame_res_t r = nb_recv_noise_prefix_and_body(
                            wifi_active_fd,
                            wifi_len_buf,
                            &wifi_len_got,
                            &wifi_frame_len,
                            wire_buf,
                            &wifi_wire_got,
                            UD_NOISE_TAG_LEN + 1u,
                            UD_NOISE_MAX_WIRE_LEN);
                        if (r == NB_FRAME_WANT_MORE) {
                            break;
                        }
                        if (r == NB_FRAME_ERROR) {
                            close_wifi = true;
                            break;
                        }

                        size_t ct_len = wifi_frame_len;
                        wifi_len_got = 0u;
                        wifi_frame_len = 0u;
                        wifi_wire_got = 0u;

                        size_t pt_len = 0u;
                        ud_status_t dst = ud_noise_session_decrypt(&st->active_noise,
                                                                   wire_buf,
                                                                   ct_len,
                                                                   pt_buf,
                                                                   UD_NOISE_MAX_PT_LEN,
                                                                   &pt_len);
                        crypto_wipe(wire_buf, ct_len);
                        if (dst != UD_OK) {
                            crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);
                            close_wifi = true;
                            break;
                        }
                        if (wifi_rx_used + pt_len > wifi_rx_cap) {
                            crypto_wipe(pt_buf, pt_len);
                            close_wifi = true;
                            break;
                        }
                        memcpy(wifi_rx_stream + wifi_rx_used, pt_buf, pt_len);
                        wifi_rx_used += pt_len;
                        crypto_wipe(pt_buf, pt_len);
                        last_tx = LAST_TX_WIFI;

                        if (!process_rx_mux_stream(st, false, wifi_rx_stream,
                                                   wifi_rx_cap, &wifi_rx_used)) {
                            close_wifi = true;
                            break;
                        }
                        if (ud_prio_queue_total_count(&st->queue) > 0u ||
                            has_bound_outbound_for(st, UD_TX_TRANSPORT_WIFI, wifi_conn_gen)) {
                            if (flush_outbound(st, wifi_active_fd, &st->active_noise, &wifi_tx, true,
                                               UD_TX_TRANSPORT_WIFI, wifi_conn_gen) != UD_OK) {
                                close_wifi = true;
                                break;
                            }
                        }
                        if (st->shutdown_requested) {
                            break;
                        }
                    }
                }
                if (close_wifi) {
                    discard_tx(&wifi_tx);
                    close(wifi_active_fd);
                    wifi_active_fd = -1;
                    wifi_conn_gen = 0u;
                    served++;
                    ud_noise_session_wipe(&st->active_noise);
                    crypto_wipe(wifi_rx_stream, wifi_rx_cap);
                    crypto_wipe(wire_buf, UD_NOISE_MAX_WIRE_LEN);
                    crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);
                    wifi_rx_used = 0u;
                    wifi_len_got = 0u;
                    wifi_frame_len = 0u;
                    wifi_wire_got = 0u;
                    on_client_disconnected(st, UD_TX_TRANSPORT_WIFI,
                                           uds_client_fd >= 0 || wifi_active_fd >= 0);
                }
                break;
            }
            }
        }
    }

    if (ui_tree_thread_started) {
        pthread_mutex_lock(&st->ui_tree_mu);
        st->ui_tree_stop = true;
        st->ui_tree_cancel_gen++;
        st->ui_tree_job_pending = false;
        clear_async_ui_tree_result_locked(st);
        pthread_cond_signal(&st->ui_tree_cv);
        pthread_mutex_unlock(&st->ui_tree_mu);
        (void)pthread_join(ui_tree_thread, NULL);
        pthread_mutex_lock(&st->ui_tree_mu);
        st->ui_tree_thread_running = false;
        clear_async_ui_tree_result_locked(st);
        pthread_mutex_unlock(&st->ui_tree_mu);
    }

    if (input_thread_started) {
        pthread_mutex_lock(&st->input_mu);
        st->input_stop = true;
        pthread_cond_signal(&st->input_cv);
        pthread_mutex_unlock(&st->input_mu);
        (void)pthread_join(input_thread, NULL);
        pthread_mutex_lock(&st->input_mu);
        st->input_thread_running = false;
        pthread_mutex_unlock(&st->input_mu);
    }

    if (video_thread_started || aux_thread_started) {
        pthread_mutex_lock(&st->live_mu);
        st->live_stop = true;
        st->allow_human_lockscreen_preview = false;
        pthread_cond_signal(&st->video_cv);
        pthread_cond_signal(&st->aux_cv);
        pthread_mutex_unlock(&st->live_mu);
        if (video_thread_started) {
            (void)pthread_join(video_thread, NULL);
        }
        if (aux_thread_started) {
            (void)pthread_join(aux_thread, NULL);
        }
        pthread_mutex_lock(&st->live_mu);
        st->video_thread_running = false;
        st->aux_thread_running = false;
        pthread_mutex_unlock(&st->live_mu);
    }

    /* Guarantee zero orphan uitest daemons on SIGINT/SIGTERM/shutdown */
    ud_uitest_bridge_stop(&st->uitest_bridge);
    ud_audio_tap_disconnect(&st->audio_tap);
    ud_dev_tap_disconnect_client(&st->dev_tap);

    clear_bound_ctrl_for_transport(st, UD_TX_TRANSPORT_NONE);
    clear_pending_ui_tree(st);
    if (st->ui_tree_sync_initialized) {
        pthread_mutex_lock(&st->ui_tree_mu);
        st->uds_active_conn_gen = 0u;
        st->wifi_active_conn_gen = 0u;
        pthread_mutex_unlock(&st->ui_tree_mu);
    }

    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        pending_conn_close(st, &pending[i]);
    }
    ud_noise_pending_wipe_all(&st->pending_noise);

    if (wifi_active_fd >= 0) {
        discard_tx(&wifi_tx);
        close(wifi_active_fd);
        wifi_active_fd = -1;
    }
    if (uds_client_fd >= 0) {
        discard_tx(&uds_tx);
        close(uds_client_fd);
        uds_client_fd = -1;
    }
    ud_noise_session_wipe(&st->active_noise);

    crypto_wipe(wifi_rx_stream, wifi_rx_cap);
    crypto_wipe(uds_rx_stream, uds_rx_cap);
    crypto_wipe(wire_buf, UD_NOISE_MAX_WIRE_LEN);
    crypto_wipe(pt_buf, UD_NOISE_MAX_PT_LEN);
    free(wifi_rx_stream);
    free(uds_rx_stream);
    free(wire_buf);
    free(pt_buf);

    if (uds_listen_fd >= 0) {
        close(uds_listen_fd);
    }
    if (wifi_listen_fd >= 0) {
        close(wifi_listen_fd);
    }
    return rc;
}

ud_status_t ud_transport_serve_uds(ud_transport_state_t *st,
                                   const char *uds_path,
                                   int max_sessions)
{
    if (st == NULL || uds_path == NULL || uds_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    int listen_fd = -1;
    ud_status_t rc = ud_uds_listen_0600(uds_path, 4, &listen_fd);
    if (rc != UD_OK) {
        return rc;
    }
    rc = ud_transport_serve_fds(st, listen_fd, -1, max_sessions);
    ud_uds_unlink_sock(uds_path);
    return rc;
}

ud_status_t ud_transport_serve_wifi_fd(ud_transport_state_t *st,
                                       int listen_fd,
                                       int max_sessions)
{
    if (st == NULL || listen_fd < 0) {
        if (listen_fd >= 0) {
            close(listen_fd);
        }
        return UD_ERR_INVALID_ARG;
    }
    return ud_transport_serve_fds(st, -1, listen_fd, max_sessions);
}

ud_status_t ud_transport_serve_wifi(ud_transport_state_t *st,
                                    const char *bind_ip,
                                    uint16_t port,
                                    int max_sessions)
{
    if (st == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    int listen_fd = -1;
    uint16_t actual_port = port;
    char actual_ip[64];
    ud_status_t rc = ud_transport_bind_wifi(st->cfg.wifi_iface,
                                            bind_ip,
                                            port,
                                            &listen_fd,
                                            &actual_port,
                                            actual_ip,
                                            sizeof(actual_ip));
    if (rc != UD_OK) {
        return rc;
    }
    st->bound_wifi_port = actual_port;
    st->cfg.wifi_port = actual_port;
    ud_strlcpy(st->bound_wifi_ip, actual_ip, sizeof(st->bound_wifi_ip));
    ud_strlcpy(st->cfg.wifi_bind_ip, actual_ip, sizeof(st->cfg.wifi_bind_ip));
    return ud_transport_serve_wifi_fd(st, listen_fd, max_sessions);
}

ud_status_t ud_transport_serve_dual(ud_transport_state_t *st,
                                    const char *uds_path,
                                    const char *wifi_bind_ip,
                                    uint16_t wifi_port,
                                    int max_sessions)
{
    if (st == NULL || uds_path == NULL || uds_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    int uds_fd = -1;
    ud_status_t rc = ud_uds_listen_0600(uds_path, 4, &uds_fd);
    if (rc != UD_OK) {
        return rc;
    }

    int wifi_fd = -1;
    uint16_t actual_port = wifi_port;
    char actual_ip[64];
    rc = ud_transport_bind_wifi(st->cfg.wifi_iface,
                                wifi_bind_ip,
                                wifi_port,
                                &wifi_fd,
                                &actual_port,
                                actual_ip,
                                sizeof(actual_ip));
    if (rc != UD_OK) {
        close(uds_fd);
        ud_uds_unlink_sock(uds_path);
        return rc;
    }
    st->bound_wifi_port = actual_port;
    st->cfg.wifi_port = actual_port;
    ud_strlcpy(st->bound_wifi_ip, actual_ip, sizeof(st->bound_wifi_ip));
    ud_strlcpy(st->cfg.wifi_bind_ip, actual_ip, sizeof(st->cfg.wifi_bind_ip));

    rc = ud_transport_serve_fds(st, uds_fd, wifi_fd, max_sessions);
    ud_uds_unlink_sock(uds_path);
    return rc;
}
