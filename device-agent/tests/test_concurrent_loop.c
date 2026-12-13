#define _GNU_SOURCE
#include "agent_config.h"
#include "dev_tap_ingest.h"
#include "flight_ring.h"
#include "monocypher.h"
#include "noise_ik.h"
#include "privacy_blanker.h"
#include "proto_mux.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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

typedef struct stress_ctx {
    ud_prio_queue_t *pq;
    ud_flight_ring_t *ring;
    ud_privacy_blanker_t *pb;
    ud_tofu_store_t *tofu;
    uint8_t trusted_pub[32];
    atomic_int stop;
} stress_ctx_t;

static void *producer_thread(void *arg)
{
    stress_ctx_t *sc = (stress_ctx_t *)arg;
    uint8_t tel_pl[UD_TELEMETRY_SIZE];
    ud_telemetry_t tel;
    memset(&tel, 0, sizeof(tel));
    tel.battery_mv = 4120u;
    tel.soc_pct = 82u;
    tel.dpms_flags = 1u;
    tel.brightness_primary = 1000u;
    (void)ud_telemetry_encode(&tel, tel_pl);

    for (uint64_t i = 1u; i <= 120u; ++i) {
        ud_mux_hdr_t th = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_TELEMETRY, 0u,
                           UD_TELEMETRY_SIZE, 10000ULL + i};
        (void)ud_flight_ring_push(sc->ring, &th, tel_pl);
        (void)ud_prio_queue_push(sc->pq, &th, tel_pl);
        CHECK(ud_tofu_is_authorized(sc->tofu, sc->trusted_pub));
        (void)ud_privacy_is_blanked(sc->pb);
    }
    return NULL;
}

static void *consumer_thread(void *arg)
{
    stress_ctx_t *sc = (stress_ctx_t *)arg;
    uint8_t out_p[128];
    ud_mux_hdr_t out_h;
    size_t popped = 0u;
    while (atomic_load(&sc->stop) == 0 || ud_prio_queue_total_count(sc->pq) > 0u) {
        ud_status_t st = ud_prio_queue_pop(sc->pq, &out_h, out_p, sizeof(out_p));
        if (st == UD_OK) {
            popped++;
        } else {
            struct timespec ts = {0, 1000000L};
            (void)nanosleep(&ts, NULL);
        }
    }
    CHECK(popped > 0u);
    return NULL;
}

typedef struct drip_arg {
    int fd;
    atomic_int stop;
} drip_arg_t;

static void *slowloris_drip_thread(void *arg)
{
    drip_arg_t *da = (drip_arg_t *)arg;
    uint8_t b = 0x41u;
    for (int i = 0; i < 20 && atomic_load(&da->stop) == 0; ++i) {
        if (send(da->fd, &b, 1u, MSG_NOSIGNAL) != 1) {
            break;
        }
        struct timespec ts = {0, 20000000L}; /* 20 ms */
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

static void test_slowloris_absolute_deadline(void)
{
    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    if (sv[0] < 0) {
        return;
    }

    drip_arg_t da;
    da.fd = sv[1];
    atomic_store(&da.stop, 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, slowloris_drip_thread, &da) == 0);

    /* Ask for 32 bytes with 80 ms total deadline while peer drips 1 byte / 20 ms */
    uint8_t buf[32];
    uint64_t t0 = ud_monotonic_us();
    ud_status_t st = ud_transport_recv_raw_exact(sv[0], buf, sizeof(buf), 80);
    uint64_t elapsed_ms = (ud_monotonic_us() - t0) / 1000ULL;
    CHECK(st == UD_ERR_TIMEOUT);
    /* Must NOT reset 80 ms timeout on each dripped byte (total would be > 600 ms) */
    CHECK(elapsed_ms >= 60ULL && elapsed_ms < 350ULL);

    atomic_store(&da.stop, 1);
    close(sv[0]);
    (void)pthread_join(th, NULL);
    close(sv[1]);
}

static bool send_all_blocking(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static bool uds_send_control(int fd, const uniodeck_proto_v1_ControlEnvelope *env, uint64_t pts_us)
{
    uint8_t buf[UD_MUX_HDR_SIZE + UD_MAX_CONTROL_PAYLOAD];
    size_t pb_len = 0u;
    if (ud_control_encode(env, buf + UD_MUX_HDR_SIZE, UD_MAX_CONTROL_PAYLOAD, &pb_len) != UD_OK) {
        return false;
    }
    ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_CONTROL, 0u, (uint32_t)pb_len, pts_us};
    if (ud_mux_encode_hdr(&h, buf) != UD_OK) {
        return false;
    }
    return send_all_blocking(fd, buf, UD_MUX_HDR_SIZE + pb_len);
}

static bool uds_recv_control(int fd, uniodeck_proto_v1_ControlEnvelope *out_env)
{
    uint8_t raw_hdr[UD_MUX_HDR_SIZE];
    if (ud_transport_recv_raw_exact(fd, raw_hdr, sizeof(raw_hdr), 3000) != UD_OK) {
        return false;
    }
    ud_mux_hdr_t h;
    if (ud_mux_decode_hdr(raw_hdr, &h) != UD_OK || h.channel_id != UD_CH_CONTROL ||
        h.payload_len > UD_MAX_CONTROL_PAYLOAD) {
        return false;
    }
    uint8_t *pl = (uint8_t *)malloc(h.payload_len > 0u ? h.payload_len : 1u);
    if (pl == NULL) {
        return false;
    }
    bool ok = true;
    if (h.payload_len > 0u && ud_transport_recv_raw_exact(fd, pl, h.payload_len, 3000) != UD_OK) {
        ok = false;
    }
    if (ok && ud_control_decode(pl, h.payload_len, out_env) != UD_OK) {
        ok = false;
    }
    free(pl);
    return ok;
}

static int connect_tcp_loopback(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    (void)inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    if (connect(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool wifi_handshake_client(int tcp_fd,
                                  const uint8_t host_priv[32],
                                  const uint8_t dev_pub[32],
                                  uint64_t conn_epoch,
                                  const char *session_id,
                                  ud_noise_session_t *out_sess)
{
    ud_noise_initiator_hs_t hs;
    uint8_t m1[UD_NOISE_MSG1_MAX_LEN], m2[UD_NOISE_MSG2_LEN];
    size_t m1_len = 0u, m2_len = 0u;
    if (ud_noise_initiator_write_msg1(&hs, host_priv, dev_pub, NULL,
                                      conn_epoch, session_id,
                                      m1, sizeof(m1), &m1_len) != UD_OK) {
        return false;
    }
    if (ud_noise_send_framed(tcp_fd, m1, m1_len) != UD_OK) {
        ud_noise_initiator_wipe(&hs);
        return false;
    }
    if (ud_noise_recv_framed(tcp_fd, m2, sizeof(m2), &m2_len, 3000) != UD_OK) {
        ud_noise_initiator_wipe(&hs);
        return false;
    }
    return ud_noise_initiator_read_msg2(&hs, m2, m2_len, out_sess) == UD_OK;
}

static bool wifi_send_ping(int tcp_fd, ud_noise_session_t *sess, uint32_t req_id, uint64_t seq)
{
    uniodeck_proto_v1_ControlEnvelope *ping =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ping));
    if (ping == NULL) {
        return false;
    }
    ping->request_id = req_id;
    ping->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
    ping->payload.ping.seq = seq;
    ping->payload.ping.host_ts_us = 12345678ULL + seq;

    uint8_t frame_pt[256];
    size_t pb_len = 0u;
    bool ok = false;
    if (ud_control_encode(ping, frame_pt + UD_MUX_HDR_SIZE,
                          sizeof(frame_pt) - UD_MUX_HDR_SIZE, &pb_len) == UD_OK) {
        ud_mux_hdr_t ph = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_CONTROL, 0u,
                           (uint32_t)pb_len, 1234ULL + seq};
        uint8_t ct[512];
        size_t ct_len = 0u;
        if (ud_mux_encode_hdr(&ph, frame_pt) == UD_OK &&
            ud_noise_session_encrypt(sess, frame_pt, UD_MUX_HDR_SIZE + pb_len,
                                     ct, sizeof(ct), &ct_len) == UD_OK &&
            ud_noise_send_framed(tcp_fd, ct, ct_len) == UD_OK) {
            ok = true;
        }
    }
    free(ping);
    return ok;
}

static bool wifi_recv_pong(int tcp_fd, ud_noise_session_t *sess, uint32_t expect_req, uint64_t expect_seq)
{
    uint8_t rx_ct[512], rx_pt[512];
    size_t rx_ct_len = 0u, rx_pt_len = 0u;
    if (ud_noise_recv_framed(tcp_fd, rx_ct, sizeof(rx_ct), &rx_ct_len, 3000) != UD_OK) {
        return false;
    }
    if (ud_noise_session_decrypt(sess, rx_ct, rx_ct_len, rx_pt, sizeof(rx_pt), &rx_pt_len) != UD_OK) {
        return false;
    }
    ud_mux_hdr_t resp_h;
    if (rx_pt_len < UD_MUX_HDR_SIZE || ud_mux_decode_hdr(rx_pt, &resp_h) != UD_OK ||
        resp_h.channel_id != UD_CH_CONTROL ||
        rx_pt_len < UD_MUX_HDR_SIZE + resp_h.payload_len) {
        return false;
    }
    uniodeck_proto_v1_ControlEnvelope *pong =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*pong));
    if (pong == NULL) {
        return false;
    }
    bool ok = (ud_control_decode(rx_pt + UD_MUX_HDR_SIZE, resp_h.payload_len, pong) == UD_OK &&
               pong->request_id == expect_req &&
               pong->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
               pong->payload.pong.seq == expect_seq);
    free(pong);
    return ok;
}

typedef struct dual_srv_arg {
    ud_transport_state_t *st;
    int uds_fd;
    int wifi_fd;
} dual_srv_arg_t;

static void *dual_server_thread(void *arg)
{
    dual_srv_arg_t *da = (dual_srv_arg_t *)arg;
    (void)ud_transport_serve_fds(da->st, da->uds_fd, da->wifi_fd, 0);
    return NULL;
}

static void test_uds_peercred_and_live_dual_transport(const char *work_dir)
{
    /* 1. UDS socket permissions (owner-only, zero group/other) + refuse non-socket unlink */
    char sock_path[96], reg_path[96];
    (void)snprintf(sock_path, sizeof(sock_path), "%s/peer.sock", work_dir);
    (void)snprintf(reg_path, sizeof(reg_path), "%s/not_a_sock", work_dir);

    int rfd = open(reg_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    CHECK(rfd >= 0);
    if (rfd >= 0) {
        close(rfd);
    }
    int dummy_lfd = -1;
    CHECK(ud_uds_listen_0600(reg_path, 4, &dummy_lfd) == UD_ERR_AUTH);
    CHECK(dummy_lfd < 0);
    /* Regular file must still exist untouched */
    struct stat st_reg;
    CHECK(lstat(reg_path, &st_reg) == 0 && S_ISREG(st_reg.st_mode));
    (void)unlink(reg_path);

    int lfd = -1;
    CHECK(ud_uds_listen_0600(sock_path, 4, &lfd) == UD_OK);

    struct stat st_sock;
    CHECK(lstat(sock_path, &st_sock) == 0);
    CHECK(S_ISSOCK(st_sock.st_mode));
    CHECK(st_sock.st_uid == geteuid());
    CHECK((st_sock.st_mode & 0077) == 0);

    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, sock_path, sizeof(un.sun_path));
    CHECK(connect(cfd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    int afd = -1;
    uint32_t peer_uid = 0u;
    CHECK(ud_uds_accept_verified(lfd, true, 0u, &afd, &peer_uid) == UD_OK);
    CHECK(peer_uid == (uint32_t)geteuid());
    close(afd);
    close(cfd);
    close(lfd);
    ud_uds_unlink_sock(sock_path);

    /* 2. Unified Dual-Listener (UDS + Wi-Fi Noise_IK) integration test:
     *    - Multi-host PairUsbTofu (3 hosts, derived usb_<12hex> labels) + dynamic bound port
     *    - NetworkEndpointsUpdate dynamic bound port
     *    - USB Hello conn_epoch sync blocks stale Wi-Fi replay
     *    - Slowloris pending Wi-Fi peer does NOT block legitimate Wi-Fi client
     *    - > 150 KiB (192 KiB) multi-chunk encrypted Noise video keyframe reassembly (B9)
     *    - Half-open Wi-Fi takeover by higher conn_epoch (B10)
     *    - Invalid first mux header immediately disconnects (M8)
     */
    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);

    char dual_uds_path[96];
    (void)snprintf(dual_uds_path, sizeof(dual_uds_path), "%s/dual.sock", work_dir);
    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(dual_uds_path, 4, &uds_lfd) == UD_OK);

    int wifi_lfd = -1;
    uint16_t chosen_port = 0u;
    char bound_ip[64];
    CHECK(ud_transport_bind_wifi(NULL, "127.0.0.1", 0u, &wifi_lfd, &chosen_port,
                                 bound_ip, sizeof(bound_ip)) == UD_OK);
    CHECK(wifi_lfd >= 0 && chosen_port > 0u && chosen_port != UD_DEFAULT_WIFI_PORT);
    CHECK(ud_transport_record_wifi_endpoint(tst, wifi_lfd) == UD_OK);

    dual_srv_arg_t darg = {tst, uds_lfd, wifi_lfd};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    /* Connect UDS client while Wi-Fi listener is simultaneously active */
    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, dual_uds_path, sizeof(un.sun_path));
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    /* Pair 3 distinct hosts over USB PairUsbTofu (B11) & verify dynamic bound port (M8) */
    uint8_t host_priv[3][32], host_pub[3][32], dev_pub[32];
    memset(dev_pub, 0, sizeof(dev_pub));
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    uniodeck_proto_v1_ControlEnvelope *rep =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*rep));
    CHECK(req != NULL && rep != NULL);

    for (size_t i = 0; i < 3u && req != NULL && rep != NULL; ++i) {
        CHECK(ud_noise_keygen(host_priv[i], host_pub[i]) == UD_OK);
        memset(req, 0, sizeof(*req));
        req->request_id = (uint32_t)(10u + i);
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag;
        req->payload.pair_usb_tofu.host_static_pubkey.size = 32u;
        memcpy(req->payload.pair_usb_tofu.host_static_pubkey.bytes, host_pub[i], 32u);
        CHECK(uds_send_control(uds_fd, req, 1000ULL + i));
        memset(rep, 0, sizeof(*rep));
        CHECK(uds_recv_control(uds_fd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag);
        CHECK(rep->payload.pair_usb_tofu.paired_ok);
        CHECK(rep->payload.pair_usb_tofu.wlan_port == chosen_port);
        CHECK(strcmp(rep->payload.pair_usb_tofu.wlan_ip, "127.0.0.1") == 0);
        if (i == 0u) {
            memcpy(dev_pub, rep->payload.pair_usb_tofu.device_static_pubkey.bytes, 32u);
        }
    }

    /* NetworkEndpointsUpdate over UDS returns real dynamic bound Wi-Fi port */
    if (req != NULL && rep != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 20u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_network_endpoints_tag;
        CHECK(uds_send_control(uds_fd, req, 2000ULL));
        memset(rep, 0, sizeof(*rep));
        CHECK(uds_recv_control(uds_fd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_network_endpoints_tag);
        CHECK(rep->payload.network_endpoints.wlan_port == chosen_port);
        CHECK(strcmp(rep->payload.network_endpoints.wlan_ipv4, "127.0.0.1") == 0);

        /* USB Hello with conn_epoch = 10 syncs pending_noise.committed_conn_epoch = 10 */
        memset(req, 0, sizeof(*req));
        req->request_id = 21u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_hello_tag;
        req->payload.hello.protocol_version = UNIODECK_PROTOCOL_VERSION;
        req->payload.hello.conn_epoch = 10ULL;
        ud_strlcpy(req->payload.hello.session_id, "usb-epoch-10",
                   sizeof(req->payload.hello.session_id));
        CHECK(uds_send_control(uds_fd, req, 3000ULL));
        /* Hello returns Hello + CapabilityManifest */
        CHECK(uds_recv_control(uds_fd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_hello_tag &&
              rep->payload.hello.conn_epoch == 10ULL);
        CHECK(uds_recv_control(uds_fd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_capabilities_tag);
    }

    /* Open a Slowloris Wi-Fi TCP connection that sends 1 byte and stalls */
    int slow_fd = connect_tcp_loopback(chosen_port);
    CHECK(slow_fd >= 0);
    if (slow_fd >= 0) {
        uint8_t one_byte = 0x00u;
        CHECK(send(slow_fd, &one_byte, 1u, MSG_NOSIGNAL) == 1);
    }

    /* Stale Wi-Fi conn_epoch = 10 (<= USB epoch 10) MUST be rejected on commit */
    int stale_fd = connect_tcp_loopback(chosen_port);
    CHECK(stale_fd >= 0);
    if (stale_fd >= 0) {
        ud_noise_session_t stale_sess;
        CHECK(wifi_handshake_client(stale_fd, host_priv[0], dev_pub, 10ULL,
                                    "stale-wifi-10", &stale_sess));
        CHECK(wifi_send_ping(stale_fd, &stale_sess, 100u, 1u));
        /* Server must reject commit (UD_ERR_REPLAY) and close socket */
        uint8_t dummy_ct[64];
        size_t dummy_len = 0u;
        CHECK(ud_noise_recv_framed(stale_fd, dummy_ct, sizeof(dummy_ct), &dummy_len, 2000) == UD_ERR_IO);
        ud_noise_session_wipe(&stale_sess);
        close(stale_fd);
    }

    /* Legitimate Wi-Fi Host #2 with conn_epoch = 11 succeeds WHILE Slowloris & UDS stay open! */
    int wifi_fd1 = connect_tcp_loopback(chosen_port);
    CHECK(wifi_fd1 >= 0);
    ud_noise_session_t wifi_s1;
    memset(&wifi_s1, 0, sizeof(wifi_s1));
    if (wifi_fd1 >= 0) {
        CHECK(wifi_handshake_client(wifi_fd1, host_priv[1], dev_pub, 11ULL,
                                    "live-wifi-11", &wifi_s1));
        CHECK(wifi_send_ping(wifi_fd1, &wifi_s1, 9001u, 77u));
        CHECK(wifi_recv_pong(wifi_fd1, &wifi_s1, 9001u, 77u));

        /* B9: Large 192 KiB (> 150 KiB) encrypted video keyframe split across 4 Noise chunks */
        const size_t big_payload_len = 192u * 1024u; /* 196608 B -> total 196624 B (4 chunks) */
        uint8_t *big_tx = (uint8_t *)malloc(big_payload_len);
        uint8_t *big_rx = (uint8_t *)malloc(UD_MUX_HDR_SIZE + big_payload_len);
        uint8_t *chunk_ct = (uint8_t *)malloc(UD_NOISE_MAX_WIRE_LEN);
        uint8_t *chunk_pt = (uint8_t *)malloc(UD_NOISE_MAX_PT_LEN);
        CHECK(big_tx != NULL && big_rx != NULL && chunk_ct != NULL && chunk_pt != NULL);
        if (big_tx != NULL && big_rx != NULL && chunk_ct != NULL && chunk_pt != NULL) {
            for (size_t i = 0; i < big_payload_len; ++i) {
                big_tx[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);
            }
            ud_mux_hdr_t vh = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY,
                               UD_FLAG_KEYFRAME, (uint32_t)big_payload_len, 555555ULL};
            CHECK(ud_prio_queue_push(&tst->queue, &vh, big_tx) == UD_OK);
            uint8_t wb = 1u;
            CHECK(write(tst->wake_pipe[1], &wb, 1u) == 1);

            size_t want_total = UD_MUX_HDR_SIZE + big_payload_len;
            size_t got_total = 0u;
            size_t noise_chunks = 0u;
            while (got_total < want_total) {
                size_t clen = 0u, plen = 0u;
                CHECK(ud_noise_recv_framed(wifi_fd1, chunk_ct, UD_NOISE_MAX_WIRE_LEN, &clen, 3000) == UD_OK);
                if (clen == 0u) {
                    break;
                }
                CHECK(ud_noise_session_decrypt(&wifi_s1, chunk_ct, clen,
                                               chunk_pt, UD_NOISE_MAX_PT_LEN, &plen) == UD_OK);
                CHECK(plen <= UD_NOISE_CHUNK_PT_MAX);
                CHECK(got_total + plen <= want_total);
                memcpy(big_rx + got_total, chunk_pt, plen);
                got_total += plen;
                noise_chunks++;
            }
            CHECK(got_total == want_total);
            CHECK(noise_chunks == 4u); /* ceil(196624 / 65000) == 4 */
            ud_mux_hdr_t dec_vh;
            CHECK(ud_mux_decode_hdr(big_rx, &dec_vh) == UD_OK);
            CHECK(dec_vh.channel_id == UD_CH_VIDEO_PRIMARY &&
                  dec_vh.flags == UD_FLAG_KEYFRAME &&
                  dec_vh.payload_len == big_payload_len &&
                  dec_vh.pts_us == 555555ULL);
            CHECK(memcmp(big_rx + UD_MUX_HDR_SIZE, big_tx, big_payload_len) == 0);

            /* Verify connection remains healthy (no HOL stall/disconnect) after 192 KiB frame */
            CHECK(wifi_send_ping(wifi_fd1, &wifi_s1, 9002u, 78u));
            CHECK(wifi_recv_pong(wifi_fd1, &wifi_s1, 9002u, 78u));
        }
        free(big_tx);
        free(big_rx);
        free(chunk_ct);
        free(chunk_pt);
    }

    /* B10: Leave wifi_fd1 HALF-OPEN; Host #3 reconnects with conn_epoch = 12 and takes over! */
    int wifi_fd2 = connect_tcp_loopback(chosen_port);
    CHECK(wifi_fd2 >= 0);
    if (wifi_fd2 >= 0) {
        ud_noise_session_t wifi_s2;
        CHECK(wifi_handshake_client(wifi_fd2, host_priv[2], dev_pub, 12ULL,
                                    "takeover-12", &wifi_s2));
        CHECK(wifi_send_ping(wifi_fd2, &wifi_s2, 9003u, 79u));
        CHECK(wifi_recv_pong(wifi_fd2, &wifi_s2, 9003u, 79u));

        /* Old half-open wifi_fd1 must have been closed by server */
        uint8_t eof_buf[16];
        size_t eof_len = 0u;
        CHECK(ud_noise_recv_framed(wifi_fd1, eof_buf, sizeof(eof_buf), &eof_len, 2000) == UD_ERR_IO);

        ud_noise_session_wipe(&wifi_s2);
        close(wifi_fd2);
    }
    if (wifi_fd1 >= 0) {
        ud_noise_session_wipe(&wifi_s1);
        close(wifi_fd1);
    }

    /* M8: Invalid mux header on first Noise transport packet MUST immediately disconnect */
    int wifi_fd3 = connect_tcp_loopback(chosen_port);
    CHECK(wifi_fd3 >= 0);
    if (wifi_fd3 >= 0) {
        ud_noise_session_t wifi_s3;
        CHECK(wifi_handshake_client(wifi_fd3, host_priv[0], dev_pub, 13ULL,
                                    "bad-first-mux", &wifi_s3));
        uint8_t bad_mux[24];
        memset(bad_mux, 0xDE, sizeof(bad_mux)); /* bad magic 0xDE != 0x55 */
        uint8_t ct[64];
        size_t ct_len = 0u;
        CHECK(ud_noise_session_encrypt(&wifi_s3, bad_mux, sizeof(bad_mux),
                                       ct, sizeof(ct), &ct_len) == UD_OK);
        CHECK(ud_noise_send_framed(wifi_fd3, ct, ct_len) == UD_OK);
        /* Server must immediately close connection */
        uint8_t eof_buf[64];
        size_t eof_len = 0u;
        CHECK(ud_noise_recv_framed(wifi_fd3, eof_buf, sizeof(eof_buf), &eof_len, 2000) == UD_ERR_IO);
        ud_noise_session_wipe(&wifi_s3);
        close(wifi_fd3);
    }

    /* Cleanly shut down dual server via UDS ShutdownAgent */
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 99u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        req->payload.shutdown_agent.for_upgrade = false;
        ud_strlcpy(req->payload.shutdown_agent.reason, "dual_test_done",
                   sizeof(req->payload.shutdown_agent.reason));
        CHECK(uds_send_control(uds_fd, req, 9999ULL));
    }

    if (slow_fd >= 0) {
        close(slow_fd);
    }
    if (uds_fd >= 0) {
        close(uds_fd);
    }
    free(req);
    free(rep);

    (void)pthread_join(srv_th, NULL);
    ud_uds_unlink_sock(dual_uds_path);
    ud_transport_destroy(tst);
    free(tst);
    for (size_t i = 0; i < 3u; ++i) {
        crypto_wipe(host_priv[i], sizeof(host_priv[i]));
    }
    (void)unlink(cfg.tofu_path);
}

static bool uds_recv_mux_frame(int fd, ud_mux_hdr_t *out_hdr, uint8_t *out_payload, size_t cap)
{
    uint8_t raw_hdr[UD_MUX_HDR_SIZE];
    if (ud_transport_recv_raw_exact(fd, raw_hdr, sizeof(raw_hdr), 3000) != UD_OK) {
        return false;
    }
    if (ud_mux_decode_hdr(raw_hdr, out_hdr) != UD_OK || out_hdr->payload_len > cap) {
        return false;
    }
    if (out_hdr->payload_len > 0u) {
        if (ud_transport_recv_raw_exact(fd, out_payload, out_hdr->payload_len, 3000) != UD_OK) {
            return false;
        }
    }
    return true;
}

static void test_live_collectors_and_dev_tap_poll(const char *work_dir)
{
    char empty_sys[96];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/esys", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    CHECK(tst->dev_tap.listen_fd >= 0);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    char live_uds_path[96];
    (void)snprintf(live_uds_path, sizeof(live_uds_path), "%s/live.sock", work_dir);
    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(live_uds_path, 4, &uds_lfd) == UD_OK);

    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    /* Brief idle window with 0 viewers (background worker sleeps on condvar) */
    struct timespec idle_ts = {0, 20000000L}; /* 20 ms */
    (void)nanosleep(&idle_ts, NULL);

    /* Connect UDS client -> live_collector_thread immediately emits CH_TELEMETRY */
    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, live_uds_path, sizeof(un.sun_path));
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    ud_mux_hdr_t rx_hdr;
    uint8_t rx_pl[512];
    bool got_telemetry = false;
    for (int tries = 0; tries < 4 && !got_telemetry; ++tries) {
        if (uds_recv_mux_frame(uds_fd, &rx_hdr, rx_pl, sizeof(rx_pl)) &&
            rx_hdr.channel_id == UD_CH_TELEMETRY &&
            rx_hdr.payload_len == UD_TELEMETRY_SIZE) {
            ud_telemetry_t tel;
            CHECK(ud_telemetry_decode(rx_pl, &tel) == UD_OK);
            CHECK(tel.battery_mv == 0u && tel.brightness_primary == 0u && tel.dpms_flags == 0u);
            got_telemetry = true;
        }
    }
    CHECK(got_telemetry);

    /* Connect DevTap producer socket and push TAP1 primary video + audio frames */
    int tap_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(tap_fd >= 0);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, cfg.dev_tap_path, sizeof(un.sun_path));
    CHECK(connect(tap_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uint8_t tap_pkt[UD_TAP_WIRE_HDR_SIZE + 12u];
    const uint8_t vid_bytes[12] = {0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    ud_tap_wire_hdr_t thdr = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                              UD_TAP_FLAG_KEYFRAME, 0u, 12u, 1440u, 888888ULL};
    CHECK(ud_tap_encode_hdr(&thdr, tap_pkt) == UD_OK);
    memcpy(tap_pkt + UD_TAP_WIRE_HDR_SIZE, vid_bytes, sizeof(vid_bytes));
    CHECK(send_all_blocking(tap_fd, tap_pkt, sizeof(tap_pkt)));

    bool got_tap_video = false;
    for (int tries = 0; tries < 6 && !got_tap_video; ++tries) {
        if (!uds_recv_mux_frame(uds_fd, &rx_hdr, rx_pl, sizeof(rx_pl))) {
            break;
        }
        if (rx_hdr.channel_id == UD_CH_VIDEO_PRIMARY &&
            rx_hdr.flags == UD_FLAG_KEYFRAME &&
            rx_hdr.payload_len == 12u &&
            memcmp(rx_pl, vid_bytes, 12u) == 0) {
            got_tap_video = true;
        }
    }
    CHECK(got_tap_video);

    /* Push TAP1 audio PCM frame via DevTap and verify CH_AUDIO arrival */
    uint8_t tap_aud_pkt[UD_TAP_WIRE_HDR_SIZE + 16u];
    const uint8_t pcm_bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    ud_tap_wire_hdr_t ahdr = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM,
                              0u, 0u, 16u, 48000u, 888999ULL};
    CHECK(ud_tap_encode_hdr(&ahdr, tap_aud_pkt) == UD_OK);
    memcpy(tap_aud_pkt + UD_TAP_WIRE_HDR_SIZE, pcm_bytes, sizeof(pcm_bytes));
    CHECK(send_all_blocking(tap_fd, tap_aud_pkt, sizeof(tap_aud_pkt)));

    bool got_tap_audio = false;
    for (int tries = 0; tries < 6 && !got_tap_audio; ++tries) {
        if (!uds_recv_mux_frame(uds_fd, &rx_hdr, rx_pl, sizeof(rx_pl))) {
            break;
        }
        if (rx_hdr.channel_id == UD_CH_AUDIO &&
            rx_hdr.payload_len == 16u &&
            memcmp(rx_pl, pcm_bytes, 16u) == 0) {
            got_tap_audio = true;
        }
    }
    CHECK(got_tap_audio);

    /* Enable primary + secondary video and send ShutdownAgent cleanly */
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 301u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_stream_control_tag;
        req->payload.stream_control.has_enable_video_primary = true;
        req->payload.stream_control.enable_video_primary = true;
        req->payload.stream_control.has_enable_video_secondary = true;
        req->payload.stream_control.enable_video_secondary = true;
        CHECK(uds_send_control(uds_fd, req, 10000ULL));

        memset(req, 0, sizeof(*req));
        req->request_id = 302u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        req->payload.shutdown_agent.for_upgrade = false;
        ud_strlcpy(req->payload.shutdown_agent.reason, "live_test_done",
                   sizeof(req->payload.shutdown_agent.reason));
        CHECK(uds_send_control(uds_fd, req, 10001ULL));
        free(req);
    }

    if (tap_fd >= 0) {
        close(tap_fd);
    }
    if (uds_fd >= 0) {
        close(uds_fd);
    }

    (void)pthread_join(srv_th, NULL);
    ud_uds_unlink_sock(live_uds_path);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)rmdir(cfg.uds_dir);
    (void)rmdir(empty_sys);
}

static bool uds_send_input(int fd, const ud_input_event_t *ev, uint64_t pts_us)
{
    uint8_t buf[UD_MUX_HDR_SIZE + UD_INPUT_RECORD_SIZE];
    ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_INPUT, 0u,
                      UD_INPUT_RECORD_SIZE, pts_us};
    if (ud_mux_encode_hdr(&h, buf) != UD_OK ||
        ud_input_encode(ev, buf + UD_MUX_HDR_SIZE) != UD_OK) {
        return false;
    }
    return send_all_blocking(fd, buf, sizeof(buf));
}

typedef struct slow_exec_ctx {
    atomic_int calls;
    atomic_int in_flight;
} slow_exec_ctx_t;

static ud_status_t slow_mock_input_exec(const char *bin_path, char *const argv[], void *user_ctx)
{
    (void)bin_path;
    (void)argv;
    slow_exec_ctx_t *ctx = (slow_exec_ctx_t *)user_ctx;
    atomic_fetch_add(&ctx->in_flight, 1);
    struct timespec ts = {0, 80000000L}; /* 80 ms simulated slow CLI exec */
    (void)nanosleep(&ts, NULL);
    atomic_fetch_sub(&ctx->in_flight, 1);
    atomic_fetch_add(&ctx->calls, 1);
    return UD_OK;
}

static void test_nonblocking_input_queue_and_lockscreen_preview_reset(const char *work_dir)
{
    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);

    /* 1. Direct unit test of TOUCH_MOVE lossless coalescing in input queue */
    ud_input_event_t d0 = {UD_INPUT_TOUCH_DOWN, 0u, 0u, 100, 200, 512, 0, 0u};
    ud_input_event_t m0a = {UD_INPUT_TOUCH_MOVE, 0u, 0u, 120, 220, 512, 0, 0u};
    ud_input_event_t m0b = {UD_INPUT_TOUCH_MOVE, 0u, 0u, 140, 260, 512, 0, 0u};
    ud_input_event_t m0c = {UD_INPUT_TOUCH_MOVE, 0u, 0u, 180, 320, 512, 0, 0u};
    ud_input_event_t m1 = {UD_INPUT_TOUCH_MOVE, 0u, 1u, 400, 500, 512, 0, 0u};
    CHECK(ud_transport_enqueue_input(tst, &d0, 1000ULL) == UD_OK);
    CHECK(ud_transport_enqueue_input(tst, &m0a, 1010ULL) == UD_OK);
    CHECK(ud_transport_enqueue_input(tst, &m0b, 1020ULL) == UD_OK);
    CHECK(ud_transport_enqueue_input(tst, &m0c, 1030ULL) == UD_OK);
    CHECK(ud_transport_enqueue_input(tst, &m1, 1040ULL) == UD_OK);

    pthread_mutex_lock(&tst->input_mu);
    /* d0 + coalesced m0c + distinct slot m1 == 3 queued items, 2 coalesced */
    CHECK(tst->input_count == 3u);
    CHECK(tst->input_coalesced_moves == 2u);
    size_t idx1 = (tst->input_head + 1u) % UD_INPUT_QUEUE_CAP;
    CHECK(tst->input_ring[idx1].ev.x_or_keycode == 180 &&
          tst->input_ring[idx1].ev.y_or_scancode == 320);
    /* Drain queue before starting worker thread */
    tst->input_head = 0u;
    tst->input_count = 0u;
    pthread_mutex_unlock(&tst->input_mu);

    /* 2. End-to-end UDS test: slow input exec must NOT stall HeartbeatPing/Pong (<50ms)
     *    and disconnect MUST reset allow_human_lockscreen_preview to false */
    slow_exec_ctx_t sctx;
    atomic_store(&sctx.calls, 0);
    atomic_store(&sctx.in_flight, 0);
    ud_input_engine_set_exec_fn(&tst->input_engine, slow_mock_input_exec, &sctx);

    char nb_uds_path[96];
    (void)snprintf(nb_uds_path, sizeof(nb_uds_path), "%s/nb_input.sock", work_dir);
    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(nb_uds_path, 4, &uds_lfd) == UD_OK);

    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, nb_uds_path, sizeof(un.sun_path));
    CHECK(connect(cfd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    /* Enable allow_human_lockscreen_preview via StreamControl */
    CHECK(!ud_transport_get_allow_lockscreen_preview(tst));
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    uniodeck_proto_v1_ControlEnvelope *rep =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*rep));
    CHECK(req != NULL && rep != NULL);
    if (req != NULL && rep != NULL) {
        req->request_id = 501u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_stream_control_tag;
        req->payload.stream_control.has_allow_human_lockscreen_preview = true;
        req->payload.stream_control.allow_human_lockscreen_preview = true;
        CHECK(uds_send_control(cfd, req, 10000ULL));

        /* Send 3 slow key events immediately followed by HeartbeatPing */
        ud_input_event_t k_ev = {UD_INPUT_KEY_DOWN, 0u, 0u, 1, 0, 0, 0, 0u};
        CHECK(uds_send_input(cfd, &k_ev, 10010ULL));
        CHECK(uds_send_input(cfd, &k_ev, 10020ULL));
        CHECK(uds_send_input(cfd, &k_ev, 10030ULL));

        memset(req, 0, sizeof(*req));
        req->request_id = 502u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 42u;
        req->payload.ping.host_ts_us = 99999ULL;
        uint64_t t0 = ud_monotonic_us();
        CHECK(uds_send_control(cfd, req, 10040ULL));
        CHECK(uds_recv_control(cfd, rep));
        uint64_t rtt_ms = (ud_monotonic_us() - t0) / 1000ULL;
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
              rep->payload.pong.seq == 42u);
        /* 3 slow inputs would take 240ms if synchronous; async worker keeps ping RTT < 120ms */
        CHECK(rtt_ms < 120ULL);
        CHECK(ud_transport_get_allow_lockscreen_preview(tst));
    }

    /* Disconnect client 1 -> allow_human_lockscreen_preview MUST reset to false */
    close(cfd);
    cfd = -1;
    for (int wait_i = 0; wait_i < 40 && ud_transport_get_allow_lockscreen_preview(tst); ++wait_i) {
        struct timespec wts = {0, 10000000L}; /* 10 ms */
        (void)nanosleep(&wts, NULL);
    }
    CHECK(!ud_transport_get_allow_lockscreen_preview(tst));

    /* Connect client 2 to send ShutdownAgent cleanly */
    int cfd2 = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd2 >= 0);
    CHECK(connect(cfd2, (const struct sockaddr *)&un, sizeof(un)) == 0);
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 503u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        req->payload.shutdown_agent.for_upgrade = false;
        ud_strlcpy(req->payload.shutdown_agent.reason, "nb_test_done",
                   sizeof(req->payload.shutdown_agent.reason));
        CHECK(uds_send_control(cfd2, req, 20000ULL));
    }
    close(cfd2);
    free(req);
    free(rep);

    (void)pthread_join(srv_th, NULL);
    CHECK(atomic_load(&sctx.calls) >= 1);
    ud_uds_unlink_sock(nb_uds_path);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
}

int main(void)
{
    /* TSan warmup thread BEFORE sampling baseline FD count */
    pthread_t warm;
    CHECK(pthread_create(&warm, NULL, tsan_warmup_fn, NULL) == 0);
    (void)pthread_join(warm, NULL);

    int fds_before = count_open_fds();
    CHECK(fds_before > 0);

    char work_dir[64];
    (void)snprintf(work_dir, sizeof(work_dir), ".ud_tconc_%ld", (long)getpid());
    CHECK(ud_uds_ensure_dir_0700(work_dir) == UD_OK);

    /* Concurrent lock-protected stress across queue, ring, privacy, and TOFU */
    ud_prio_queue_t pq;
    ud_flight_ring_t *ring = (ud_flight_ring_t *)calloc(1u, sizeof(*ring));
    ud_privacy_blanker_t pb;
    ud_tofu_store_t tofu;
    CHECK(ring != NULL);
    CHECK(ud_prio_queue_init(&pq) == UD_OK);
    CHECK(ud_flight_ring_init(ring) == UD_OK);
    CHECK(ud_privacy_init(&pb, true) == UD_OK);
    CHECK(ud_tofu_init(&tofu, NULL) == UD_OK);

    stress_ctx_t sc;
    sc.pq = &pq;
    sc.ring = ring;
    sc.pb = &pb;
    sc.tofu = &tofu;
    atomic_store(&sc.stop, 0);

    uint8_t priv[32];
    CHECK(ud_noise_keygen(priv, sc.trusted_pub) == UD_OK);
    CHECK(ud_tofu_pair_host(&tofu, sc.trusted_pub, "conc_host") == UD_OK);

    pthread_t p1, p2, c1;
    CHECK(pthread_create(&c1, NULL, consumer_thread, &sc) == 0);
    CHECK(pthread_create(&p1, NULL, producer_thread, &sc) == 0);
    CHECK(pthread_create(&p2, NULL, producer_thread, &sc) == 0);
    (void)pthread_join(p1, NULL);
    (void)pthread_join(p2, NULL);
    atomic_store(&sc.stop, 1);
    (void)pthread_join(c1, NULL);

    ud_tofu_destroy(&tofu);
    ud_privacy_destroy(&pb);
    ud_flight_ring_destroy(ring);
    free(ring);
    ud_prio_queue_destroy(&pq);
    crypto_wipe(priv, sizeof(priv));

    test_slowloris_absolute_deadline();
    test_uds_peercred_and_live_dual_transport(work_dir);
    test_live_collectors_and_dev_tap_poll(work_dir);
    test_nonblocking_input_queue_and_lockscreen_preview_reset(work_dir);

    (void)rmdir(work_dir);

    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0);

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_concurrent_loop: checks=%d fail=%d fd_delta=%d\n", c, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
