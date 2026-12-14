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
#include <signal.h>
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
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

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

    /* Push TAP1 audio PCM frame via DevTap while audio_enabled==false -> dropped at source,
     * yet CapabilityManifest(audio_loopback=true) is hot-pushed! Then enable audio and verify CH_AUDIO. */
    uint8_t tap_aud_pkt[UD_TAP_WIRE_HDR_SIZE + 16u];
    const uint8_t pcm_bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    ud_tap_wire_hdr_t ahdr = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM,
                              0u, 0u, 16u, 48000u, 888999ULL};
    CHECK(ud_tap_encode_hdr(&ahdr, tap_aud_pkt) == UD_OK);
    memcpy(tap_aud_pkt + UD_TAP_WIRE_HDR_SIZE, pcm_bytes, sizeof(pcm_bytes));
    CHECK(send_all_blocking(tap_fd, tap_aud_pkt, sizeof(tap_aud_pkt)));

    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 300u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_stream_control_tag;
        req->payload.stream_control.has_enable_audio = true;
        req->payload.stream_control.enable_audio = true;
        CHECK(uds_send_control(uds_fd, req, 9500ULL));
    }

    /* Send Ping so we know StreamControl(enable_audio=true) has been processed before pushing audio */
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 3001u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 77u;
        CHECK(uds_send_control(uds_fd, req, 9501ULL));
    }
    bool got_pong_after_enable = false;
    bool leaked_audio_before_enable = false;
    for (int tries = 0; tries < 10 && !got_pong_after_enable; ++tries) {
        if (!uds_recv_mux_frame(uds_fd, &rx_hdr, rx_pl, sizeof(rx_pl))) {
            break;
        }
        if (rx_hdr.channel_id == UD_CH_AUDIO) {
            leaked_audio_before_enable = true;
        } else if (rx_hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *dec =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*dec));
            if (dec != NULL && ud_control_decode(rx_pl, rx_hdr.payload_len, dec) == UD_OK &&
                dec->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                dec->payload.pong.seq == 77u) {
                got_pong_after_enable = true;
            }
            free(dec);
        }
    }
    CHECK(got_pong_after_enable);
    CHECK(!leaked_audio_before_enable);

    /* Now push TAP1 audio PCM frame with audio_enabled==true and verify CH_AUDIO arrival */
    ahdr.pts_us = 889100ULL;
    CHECK(ud_tap_encode_hdr(&ahdr, tap_aud_pkt) == UD_OK);
    CHECK(send_all_blocking(tap_fd, tap_aud_pkt, sizeof(tap_aud_pkt)));

    bool got_tap_audio = false;
    for (int tries = 0; tries < 8 && !got_tap_audio; ++tries) {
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
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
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

static bool uds_wait_for_caps(int fd,
                              bool expected_audio_loopback,
                              uniodeck_proto_v1_CapabilityManifest *out_caps)
{
    uint8_t *rx_pl = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    uniodeck_proto_v1_ControlEnvelope *env =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
    if (rx_pl == NULL || env == NULL) {
        free(rx_pl);
        free(env);
        return false;
    }
    bool found = false;
    for (int tries = 0; tries < 24 && !found; ++tries) {
        ud_mux_hdr_t h;
        if (!uds_recv_mux_frame(fd, &h, rx_pl, UD_MAX_CONTROL_PAYLOAD)) {
            break;
        }
        if (h.channel_id == UD_CH_CONTROL) {
            memset(env, 0, sizeof(*env));
            if (ud_control_decode(rx_pl, h.payload_len, env) == UD_OK &&
                env->which_payload == uniodeck_proto_v1_ControlEnvelope_capabilities_tag &&
                env->payload.capabilities.audio_loopback == expected_audio_loopback) {
                if (out_caps != NULL) {
                    *out_caps = env->payload.capabilities;
                }
                found = true;
            }
        }
    }
    free(rx_pl);
    free(env);
    return found;
}

static void test_reverse_audio_tap_decoupled_hotpush_and_gating(const char *work_dir)
{
    /* 1. Verify ud_capability_probe_ex decouples dev_tap_video_ready vs dev_tap_audio_ready */
    uniodeck_proto_v1_CapabilityManifest caps_audio_only;
    CHECK(ud_capability_probe_ex(NULL, false, true, false, &caps_audio_only) == UD_OK);
    CHECK(caps_audio_only.tier == uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2A);
    CHECK(caps_audio_only.audio_loopback);
    CHECK(!caps_audio_only.atomic_privacy_blank);
    CHECK(!caps_audio_only.display_secondary);

    uniodeck_proto_v1_CapabilityManifest caps_video_only;
    CHECK(ud_capability_probe_ex(NULL, true, false, false, &caps_video_only) == UD_OK);
    CHECK(caps_video_only.tier == uniodeck_proto_v1_DeviceTier_TIER_DEV_NATIVE_1);
    CHECK(!caps_video_only.audio_loopback);
    CHECK(caps_video_only.atomic_privacy_blank);
    CHECK(caps_video_only.display_secondary);

    /* 2. Verify strict 4-byte stereo alignment & non-zero payload check on audio packets */
    {
        ud_dev_tap_ingest_t tap;
        memset(&tap, 0, sizeof(tap));
        tap.listen_fd = -1;
        tap.client_fd = -1;
        ud_privacy_blanker_t pb;
        ud_prio_queue_t pq;
        CHECK(ud_privacy_init(&pb, false) == UD_OK);
        CHECK(ud_prio_queue_init(&pq) == UD_OK);

        const uint8_t sample6[6] = {1, 2, 3, 4, 5, 6};
        ud_tap_wire_hdr_t bad_zero = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM, 0u, 0u, 0u, 48000u, 100ULL};
        ud_tap_wire_hdr_t bad_align = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM, 0u, 0u, 6u, 48000u, 101ULL};
        ud_tap_wire_hdr_t good_aud = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM, 0u, 0u, 4u, 48000u, 102ULL};
        CHECK(ud_dev_tap_ingest_packet_ex(&tap, &bad_zero, sample6, &pb, false, &pq) == UD_ERR_PROTOCOL);
        CHECK(ud_dev_tap_ingest_packet_ex(&tap, &bad_align, sample6, &pb, false, &pq) == UD_ERR_PROTOCOL);
        CHECK(ud_dev_tap_ingest_packet_ex(&tap, &good_aud, sample6, &pb, false, &pq) == UD_OK);

        ud_prio_queue_destroy(&pq);
        ud_privacy_destroy(&pb);
    }

    /* 3. End-to-end reverse audio tap test:
     *    - Agent starts with no audio tap server -> Hello reports audio_loopback=false
     *    - Reverse audio tap server starts -> agent connects, verifies SO_PEERCRED, hot-pushes
     *      CapabilityManifest(audio_loopback=true) WITHOUT flipping dev_tap_video_ready
     *    - audio_enabled=false drops PCM at source (0 CH_AUDIO leaked)
     *    - audio_enabled=true delivers 20 x 3840B PCM frames losslessly across >16 batch
     *    - Server disconnects -> agent hot-pushes CapabilityManifest(audio_loopback=false)
     *    - Agent reconnects automatically -> hot-pushes CapabilityManifest(audio_loopback=true)
     */
    char empty_sys[96], audio_sock[96], uds_sock[96];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/asys", work_dir);
    (void)snprintf(audio_sock, sizeof(audio_sock), "%s/audio_tap.v1", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/audio_uds.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_auto_discover = false;
    ud_strlcpy(cfg.audio_tap_path, audio_sock, sizeof(cfg.audio_tap_path));

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    tst->audio_tap.reconnect_interval_us = 50000ULL; /* 50 ms retry for deterministic fast test */
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);

    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    int host_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(host_fd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));
    CHECK(connect(host_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);

    /* Send Hello before audio tap server exists -> initial CapabilityManifest has audio_loopback=false */
    if (req != NULL) {
        req->request_id = 701u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_hello_tag;
        req->payload.hello.protocol_version = UNIODECK_PROTOCOL_VERSION;
        req->payload.hello.conn_epoch = 1ULL;
        ud_strlcpy(req->payload.hello.session_id, "audio-tap-e2e", sizeof(req->payload.hello.session_id));
        CHECK(uds_send_control(host_fd, req, 1000ULL));
    }
    uniodeck_proto_v1_CapabilityManifest init_caps;
    memset(&init_caps, 0, sizeof(init_caps));
    CHECK(uds_wait_for_caps(host_fd, false, &init_caps));
    CHECK(!init_caps.audio_loopback);
    CHECK(init_caps.tier == uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2A);

    /* Start mock reverse audio tap server -> agent auto-connects & hot-pushes audio_loopback=true */
    int audio_srv_lfd = -1;
    CHECK(ud_uds_listen_0600(audio_sock, 4, &audio_srv_lfd) == UD_OK);

    int audio_peer_fd = accept4(audio_srv_lfd, NULL, NULL, SOCK_CLOEXEC);
    CHECK(audio_peer_fd >= 0);

    uniodeck_proto_v1_CapabilityManifest hot_caps_on;
    memset(&hot_caps_on, 0, sizeof(hot_caps_on));
    CHECK(uds_wait_for_caps(host_fd, true, &hot_caps_on));
    CHECK(hot_caps_on.audio_loopback);
    /* CRITICAL: pure audio tap MUST NEVER promote tier/dev_tap_video_ready or kill uitest_ext video */
    CHECK(hot_caps_on.tier == uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2A);
    pthread_mutex_lock(&tst->live_mu);
    CHECK(!tst->dev_tap_video_ready);
    CHECK(tst->dev_tap_audio_ready);
    pthread_mutex_unlock(&tst->live_mu);

    /* Send 4 audio PCM packets while audio_enabled == false -> MUST be dropped at source */
    const size_t pcm_len = UD_AUDIO_FRAME_BYTES; /* 3840 bytes = 20 ms 48kHz stereo S16LE */
    uint8_t *pkt = (uint8_t *)malloc(UD_TAP_WIRE_HDR_SIZE + pcm_len);
    uint8_t *rx_buf = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(pkt != NULL && rx_buf != NULL);
    if (pkt != NULL && audio_peer_fd >= 0) {
        for (uint32_t i = 0u; i < 4u; ++i) {
            ud_tap_wire_hdr_t ah = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM, 0u, 0u,
                                    (uint32_t)pcm_len, (48000u << 8) | 2u, 20000ULL + i * 20000ULL};
            CHECK(ud_tap_encode_hdr(&ah, pkt) == UD_OK);
            memset(pkt + UD_TAP_WIRE_HDR_SIZE, (int)(0x10u + i), pcm_len);
            CHECK(send_all_blocking(audio_peer_fd, pkt, UD_TAP_WIRE_HDR_SIZE + pcm_len));
        }
        struct timespec wait_drop = {0, 40000000L}; /* 40 ms */
        (void)nanosleep(&wait_drop, NULL);
    }

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 702u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 88u;
        CHECK(uds_send_control(host_fd, req, 2000ULL));
    }
    bool saw_pong1 = false;
    bool leaked_audio = false;
    for (int tries = 0; tries < 16 && !saw_pong1 && rx_buf != NULL; ++tries) {
        ud_mux_hdr_t h;
        if (!uds_recv_mux_frame(host_fd, &h, rx_buf, UD_MAX_CONTROL_PAYLOAD)) {
            break;
        }
        if (h.channel_id == UD_CH_AUDIO) {
            leaked_audio = true;
        } else if (h.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *env =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
            if (env != NULL && ud_control_decode(rx_buf, h.payload_len, env) == UD_OK &&
                env->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                env->payload.pong.seq == 88u) {
                saw_pong1 = true;
            }
            free(env);
        }
    }
    CHECK(saw_pong1);
    CHECK(!leaked_audio);

    /* Enable audio via StreamControl -> send 20 x 3840B frames -> receive all 20 losslessly */
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 703u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_stream_control_tag;
        req->payload.stream_control.has_enable_audio = true;
        req->payload.stream_control.enable_audio = true;
        CHECK(uds_send_control(host_fd, req, 3000ULL));

        memset(req, 0, sizeof(*req));
        req->request_id = 704u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 89u;
        CHECK(uds_send_control(host_fd, req, 3001ULL));
    }
    bool saw_pong2 = false;
    for (int tries = 0; tries < 16 && !saw_pong2 && rx_buf != NULL; ++tries) {
        ud_mux_hdr_t h;
        if (!uds_recv_mux_frame(host_fd, &h, rx_buf, UD_MAX_CONTROL_PAYLOAD)) {
            break;
        }
        if (h.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *env =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*env));
            if (env != NULL && ud_control_decode(rx_buf, h.payload_len, env) == UD_OK &&
                env->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                env->payload.pong.seq == 89u) {
                saw_pong2 = true;
            }
            free(env);
        }
    }
    CHECK(saw_pong2);

    const uint32_t burst_count = 20u;
    if (pkt != NULL && audio_peer_fd >= 0) {
        for (uint32_t i = 0u; i < burst_count; ++i) {
            ud_tap_wire_hdr_t ah = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_AUDIO_PCM, 0u, 0u,
                                    (uint32_t)pcm_len, (48000u << 8) | 2u, 100000ULL + i * 20000ULL};
            CHECK(ud_tap_encode_hdr(&ah, pkt) == UD_OK);
            uint8_t tag = (uint8_t)(0x40u + i);
            memset(pkt + UD_TAP_WIRE_HDR_SIZE, tag, pcm_len);
            pkt[UD_TAP_WIRE_HDR_SIZE] = (uint8_t)i;
            pkt[UD_TAP_WIRE_HDR_SIZE + pcm_len - 1u] = (uint8_t)(0xFFu - i);
            CHECK(send_all_blocking(audio_peer_fd, pkt, UD_TAP_WIRE_HDR_SIZE + pcm_len));
        }
    }

    uint32_t audio_received = 0u;
    for (int tries = 0; tries < 60 && audio_received < burst_count && rx_buf != NULL; ++tries) {
        ud_mux_hdr_t h;
        if (!uds_recv_mux_frame(host_fd, &h, rx_buf, UD_MAX_CONTROL_PAYLOAD)) {
            break;
        }
        if (h.channel_id == UD_CH_AUDIO) {
            CHECK(h.payload_len == pcm_len);
            CHECK(rx_buf[0] == (uint8_t)audio_received);
            CHECK(rx_buf[1] == (uint8_t)(0x40u + audio_received));
            CHECK(rx_buf[pcm_len - 1u] == (uint8_t)(0xFFu - audio_received));
            audio_received++;
        }
    }
    CHECK(audio_received == burst_count);

    /* Disconnect audio tap server peer -> agent MUST hot-push audio_loopback=false */
    if (audio_peer_fd >= 0) {
        close(audio_peer_fd);
        audio_peer_fd = -1;
    }
    uniodeck_proto_v1_CapabilityManifest hot_caps_off;
    memset(&hot_caps_off, 0, sizeof(hot_caps_off));
    CHECK(uds_wait_for_caps(host_fd, false, &hot_caps_off));
    CHECK(!hot_caps_off.audio_loopback);

    /* Agent automatically reconnects -> hot-pushes audio_loopback=true again */
    int audio_peer_fd2 = accept4(audio_srv_lfd, NULL, NULL, SOCK_CLOEXEC);
    CHECK(audio_peer_fd2 >= 0);
    uniodeck_proto_v1_CapabilityManifest hot_caps_reconn;
    memset(&hot_caps_reconn, 0, sizeof(hot_caps_reconn));
    CHECK(uds_wait_for_caps(host_fd, true, &hot_caps_reconn));
    CHECK(hot_caps_reconn.audio_loopback);

    /* Clean shutdown */
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 705u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        req->payload.shutdown_agent.for_upgrade = false;
        ud_strlcpy(req->payload.shutdown_agent.reason, "audio_tap_test_done",
                   sizeof(req->payload.shutdown_agent.reason));
        CHECK(uds_send_control(host_fd, req, 9000ULL));
    }

    if (audio_peer_fd2 >= 0) {
        close(audio_peer_fd2);
    }
    if (audio_srv_lfd >= 0) {
        close(audio_srv_lfd);
    }
    if (host_fd >= 0) {
        close(host_fd);
    }
    free(pkt);
    free(rx_buf);
    free(req);

    (void)pthread_join(srv_th, NULL);
    CHECK(tst->audio_tap.frames_dropped_disabled >= 4u);
    CHECK(tst->audio_tap.frames_ingested == burst_count);
    ud_uds_unlink_sock(audio_sock);
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)rmdir(cfg.uds_dir);
    (void)rmdir(empty_sys);
}

static bool write_test_script_0700(const char *path, const char *body)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(body);
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, body + off, len - off);
        if (n <= 0) {
            close(fd);
            return false;
        }
        off += (size_t)n;
    }
    close(fd);
    return chmod(path, 0700) == 0;
}

static void test_live_transport_log_stream_burst_and_video_priority(const char *work_dir)
{
    char empty_sys[96];
    char hilog_script[128];
    char kmsg_script[128];
    char uds_sock[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/lsys", work_dir);
    (void)snprintf(hilog_script, sizeof(hilog_script), "%s/e2e_hilog.sh", work_dir);
    (void)snprintf(kmsg_script, sizeof(kmsg_script), "%s/e2e_kmsg.sh", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/e2e_logs.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);

    /* Emit 1000 hilog lines + 1000 kmsg/avc lines (2000 total) concurrently with DevTap video */
    CHECK(write_test_script_0700(
        hilog_script,
        "#!/bin/sh\n"
        "i=0\n"
        "while [ \"$i\" -lt 1000 ]; do\n"
        "  printf '12-13 18:01:22.%03d  2420  3554 W C05320/CamPipe: e2e_hilog=%04d\\n' $((i % 1000)) \"$i\"\n"
        "  i=$((i + 1))\n"
        "done\n"
        "sleep 30\n"));
    CHECK(write_test_script_0700(
        kmsg_script,
        "#!/bin/sh\n"
        "i=0\n"
        "while [ \"$i\" -lt 998 ]; do\n"
        "  printf '08-05 14:22:01.%03d 0 0 I C02510/kmsg: [ 50.0] [DPU-E] e2e_kmsg=%04d\\n' $((i % 1000)) \"$i\"\n"
        "  i=$((i + 1))\n"
        "done\n"
        "printf '[ 51.4] usb port D Kernel panic - not syncing\\n'\n"
        "printf '08-05 14:22:01.999 0 0 I C02510/kmsg: audit: avc: denied { read } for pid=4321\\n'\n"
        "sleep 30\n"));

    CHECK(setenv("UNIODECK_HILOG_CMD", hilog_script, 1) == 0);
    CHECK(setenv("UNIODECK_KMSG_CMD", kmsg_script, 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_HILOG_CMD");
        (void)unsetenv("UNIODECK_KMSG_CMD");
        (void)unlink(hilog_script);
        (void)unlink(kmsg_script);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    /* Connect DevTap video producer and push 4 keyframes during the 2000-line log burst */
    int tap_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(tap_fd >= 0);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, cfg.dev_tap_path, sizeof(un.sun_path));
    CHECK(connect(tap_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    for (uint64_t v = 0u; v < 4u; ++v) {
        uint8_t tap_pkt[UD_TAP_WIRE_HDR_SIZE + 8u];
        const uint8_t vid_bytes[8] = {0, 0, 0, 1, 0x65, 0xAA, 0xBB, (uint8_t)v};
        ud_tap_wire_hdr_t thdr = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                                  UD_TAP_FLAG_KEYFRAME, 0u, 8u, 1440u, 900000ULL + v};
        CHECK(ud_tap_encode_hdr(&thdr, tap_pkt) == UD_OK);
        memcpy(tap_pkt + UD_TAP_WIRE_HDR_SIZE, vid_bytes, sizeof(vid_bytes));
        CHECK(send_all_blocking(tap_fd, tap_pkt, sizeof(tap_pkt)));
    }

    size_t got_hilog = 0u;
    size_t got_kmsg_err = 0u;
    bool got_kmsg_fatal_trap = false;
    bool got_avc_warn = false;
    size_t got_video = 0u;
    ud_mux_hdr_t rx_hdr;
    uint8_t rx_pl[512];
    uint64_t deadline = ud_monotonic_us() + 8000000ULL;

    while ((got_hilog < 1000u || got_kmsg_err < 998u || !got_kmsg_fatal_trap ||
            !got_avc_warn || got_video < 4u) &&
           ud_monotonic_us() < deadline) {
        if (!uds_recv_mux_frame(uds_fd, &rx_hdr, rx_pl, sizeof(rx_pl))) {
            break;
        }
        if (rx_hdr.channel_id == UD_CH_VIDEO_PRIMARY) {
            got_video++;
        } else if (rx_hdr.channel_id == UD_CH_LOGS && rx_hdr.payload_len > UD_LOG_SUBHDR_SIZE) {
            ud_log_subhdr_t sub;
            if (ud_log_decode_subhdr(rx_pl, &sub) == UD_OK) {
                const char *txt = (const char *)(rx_pl + UD_LOG_SUBHDR_SIZE);
                size_t tlen = rx_hdr.payload_len - UD_LOG_SUBHDR_SIZE;
                if (sub.source_id == UD_LOG_SRC_HILOG && sub.level == UD_LOG_LEVEL_WARN &&
                    tlen >= 10u && memmem(txt, tlen, "e2e_hilog=", 10u) != NULL) {
                    got_hilog++;
                } else if (sub.source_id == UD_LOG_SRC_KMSG && sub.level == UD_LOG_LEVEL_ERROR &&
                           tlen >= 9u && memmem(txt, tlen, "e2e_kmsg=", 9u) != NULL) {
                    got_kmsg_err++;
                } else if (sub.source_id == UD_LOG_SRC_KMSG && sub.level == UD_LOG_LEVEL_FATAL &&
                           tlen >= 12u && memmem(txt, tlen, "Kernel panic", 12u) != NULL) {
                    got_kmsg_fatal_trap = true;
                } else if (sub.source_id == UD_LOG_SRC_AVC && sub.level == UD_LOG_LEVEL_WARN &&
                           tlen >= 11u && memmem(txt, tlen, "avc: denied", 11u) != NULL) {
                    got_avc_warn = true;
                }
            }
        }
    }

    CHECK(got_hilog == 1000u);
    CHECK(got_kmsg_err == 998u);
    CHECK(got_kmsg_fatal_trap);
    CHECK(got_avc_warn);
    CHECK(got_video == 4u);
    CHECK(ud_prio_queue_dropped_logs(&tst->queue) == 0u);
    CHECK(ud_prio_queue_dropped_video(&tst->queue) == 0u);

    /* Cleanly shut down server and confirm zero lingering children/FDs */
    uniodeck_proto_v1_ControlEnvelope *sd =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*sd));
    if (sd != NULL) {
        sd->request_id = 888u;
        sd->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(sd->payload.shutdown_agent.reason, "e2e_logs_done",
                   sizeof(sd->payload.shutdown_agent.reason));
        CHECK(uds_send_control(uds_fd, sd, 999999ULL));
        free(sd);
    }

    close(tap_fd);
    close(uds_fd);
    (void)pthread_join(srv_th, NULL);

    (void)unsetenv("UNIODECK_HILOG_CMD");
    (void)unsetenv("UNIODECK_KMSG_CMD");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(hilog_script);
    (void)unlink(kmsg_script);
    (void)rmdir(empty_sys);
}

extern bool ud_test_slow_writer(ud_transport_state_t *st, int fd, int peer);
static void test_backpressure_resume(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
    int size = 4096;
    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0);
    ud_transport_state_t *st = calloc(1, sizeof(*st));
    CHECK(st != NULL);
    CHECK(ud_prio_queue_init(&st->queue) == UD_OK);
    ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY, UD_FLAG_KEYFRAME, 524288u, 1u};
    uint8_t *payload = calloc(1, h.payload_len);
    CHECK(ud_prio_queue_push(&st->queue, &h, payload) == UD_OK);
    free(payload);
    CHECK(ud_test_slow_writer(st, sv[0], sv[1]));
    CHECK(st->queue.ch[UD_CH_VIDEO_PRIMARY].peak_count == 1);
    ud_prio_queue_destroy(&st->queue);
    free(st);
    close(sv[0]);
    close(sv[1]);
}

static void test_async_ui_tree_worker_nonblocking_heartbeat_and_cancel_cleanup(const char *work_dir)
{
    char empty_sys[96];
    char slow_uitest[128];
    char hang_uitest[128];
    char hang_pid_file[128];
    char uds_sock[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/uisys", work_dir);
    (void)snprintf(slow_uitest, sizeof(slow_uitest), "%s/fake_uitest_slow.sh", work_dir);
    (void)snprintf(hang_uitest, sizeof(hang_uitest), "%s/fake_uitest_hang.sh", work_dir);
    (void)snprintf(hang_pid_file, sizeof(hang_pid_file), "%s/hang_uitest.pid", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/async_uitree.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);

    /* Part 1: 700ms slow dumpLayout MUST NOT stall 100ms heartbeat ping/pong on the main poll loop */
    CHECK(write_test_script_0700(
        slow_uitest,
        "#!/bin/sh\n"
        "out=\"$3\"\n"
        "sleep 0.7\n"
        "printf '{\"bundle\":\"com.ohos.async\",\"nodes\":[{\"id\":\"n1\",\"text\":\"ok\"}]}' > \"$out\"\n"
        "exit 0\n"));
    CHECK(setenv("UNIODECK_UITEST_BIN", slow_uitest, 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_UITEST_BIN");
        (void)unlink(slow_uitest);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    /* Send ui_tree request */
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 701u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd, req, 10000ULL));
        free(req);
    }

    /* Immediately send 5 heartbeat pings while uitest is sleeping 700ms; every pong must arrive quickly */
    int pongs_before_ui_tree = 0;
    bool got_ui_tree = false;
    uint8_t *rx_payload = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(rx_payload != NULL);
    for (int ping_i = 0; ping_i < 5 && rx_payload != NULL; ++ping_i) {
        uniodeck_proto_v1_ControlEnvelope *ping =
            (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ping));
        CHECK(ping != NULL);
        if (ping != NULL) {
            ping->request_id = (uint32_t)(800 + ping_i);
            ping->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
            ping->payload.ping.seq = (uint64_t)(ping_i + 1);
            ping->payload.ping.host_ts_us = ud_monotonic_us();
            CHECK(uds_send_control(uds_fd, ping, 20000ULL + (uint64_t)ping_i * 1000ULL));
            free(ping);
        }
        uint64_t t_send = ud_monotonic_us();
        bool saw_this_pong = false;
        while (!saw_this_pong && (ud_monotonic_us() - t_send) < 400000ULL) {
            uint8_t hdr_raw[UD_MUX_HDR_SIZE];
            if (ud_transport_recv_raw_exact(uds_fd, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
                break;
            }
            ud_mux_hdr_t hdr;
            if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
                break;
            }
            if (hdr.payload_len > 0u &&
                ud_transport_recv_raw_exact(uds_fd, rx_payload, hdr.payload_len, 200) != UD_OK) {
                break;
            }
            if (hdr.channel_id == UD_CH_CONTROL) {
                uniodeck_proto_v1_ControlEnvelope *ev =
                    (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
                if (ev != NULL &&
                    ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK) {
                    if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                        ev->payload.pong.seq == (uint64_t)(ping_i + 1)) {
                        saw_this_pong = true;
                        uint64_t rtt_us = ud_monotonic_us() - t_send;
                        CHECK(rtt_us < 250000ULL);
                        if (!got_ui_tree) {
                            pongs_before_ui_tree++;
                        }
                    } else if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                               ev->request_id == 701u &&
                               !ev->payload.ui_tree_chunk.is_request) {
                        if (ev->payload.ui_tree_chunk.json_chunk.size > 0u &&
                            strstr((const char *)ev->payload.ui_tree_chunk.json_chunk.bytes,
                                   "com.ohos.async") != NULL) {
                            got_ui_tree = true;
                        }
                    }
                }
                free(ev);
            }
        }
        CHECK(saw_this_pong);
        struct timespec sl = {0, 60000000L}; /* 60ms */
        (void)nanosleep(&sl, NULL);
    }
    CHECK(pongs_before_ui_tree >= 3);

    /* Wait for async UI tree completion */
    uint64_t ui_deadline = ud_monotonic_us() + 2500000ULL;
    while (!got_ui_tree && rx_payload != NULL && ud_monotonic_us() < ui_deadline) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(uds_fd, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(uds_fd, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL &&
                ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK &&
                ev->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                ev->request_id == 701u &&
                !ev->payload.ui_tree_chunk.is_request) {
                char json_str[512];
                size_t cp = ev->payload.ui_tree_chunk.json_chunk.size;
                if (cp >= sizeof(json_str)) {
                    cp = sizeof(json_str) - 1u;
                }
                memcpy(json_str, ev->payload.ui_tree_chunk.json_chunk.bytes, cp);
                json_str[cp] = '\0';
                if (strstr(json_str, "com.ohos.async") != NULL) {
                    got_ui_tree = true;
                }
            }
            free(ev);
        }
    }
    CHECK(got_ui_tree);

    /* Part 2: 5000ms hanging uitest MUST be cancelled & reaped promptly on disconnect/shutdown */
    char hang_body[256];
    (void)snprintf(hang_body, sizeof(hang_body),
                   "#!/bin/sh\necho $$ > '%s'\nsleep 5\nexit 0\n",
                   hang_pid_file);
    CHECK(write_test_script_0700(hang_uitest, hang_body));
    pthread_mutex_lock(&tst->ui_tree_mu);
    ud_strlcpy(tst->ui_tree_uitest_bin, hang_uitest, sizeof(tst->ui_tree_uitest_bin));
    pthread_mutex_unlock(&tst->ui_tree_mu);

    uniodeck_proto_v1_ControlEnvelope *req2 =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req2));
    CHECK(req2 != NULL);
    if (req2 != NULL) {
        req2->request_id = 702u;
        req2->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req2->payload.ui_tree_chunk.chunk_index = 0u;
        req2->payload.ui_tree_chunk.total_chunks = 1u;
        req2->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd, req2, 30000ULL));
        free(req2);
    }

    /* Wait until hanging uitest starts writing its PID, then disconnect & request shutdown */
    uint64_t wait_pid_dl = ud_monotonic_us() + 1000000ULL;
    pid_t hang_pid = 0;
    while (ud_monotonic_us() < wait_pid_dl) {
        FILE *pf = fopen(hang_pid_file, "r");
        if (pf != NULL) {
            long p = 0;
            if (fscanf(pf, "%ld", &p) == 1 && p > 0) {
                hang_pid = (pid_t)p;
            }
            fclose(pf);
            if (hang_pid > 0) {
                break;
            }
        }
        struct timespec sl = {0, 10000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(hang_pid > 0);

    uint64_t t_shut = ud_monotonic_us();
    uniodeck_proto_v1_ControlEnvelope *sd =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*sd));
    if (sd != NULL) {
        sd->request_id = 799u;
        sd->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(sd->payload.shutdown_agent.reason, "ui_tree_cancel_test",
                   sizeof(sd->payload.shutdown_agent.reason));
        CHECK(uds_send_control(uds_fd, sd, 40000ULL));
        free(sd);
    }
    close(uds_fd);
    (void)pthread_join(srv_th, NULL);
    uint64_t shut_elapsed_us = ud_monotonic_us() - t_shut;
    CHECK(shut_elapsed_us < 1000000ULL);
    if (hang_pid > 0) {
        CHECK(kill(hang_pid, 0) != 0);
    }

    free(rx_payload);
    (void)unsetenv("UNIODECK_UITEST_BIN");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(slow_uitest);
    (void)unlink(hang_uitest);
    (void)unlink(hang_pid_file);
    (void)rmdir(empty_sys);
}

static void test_ui_tree_worker_unavailable_fails_fast_without_blocking_heartbeat(const char *work_dir)
{
    char empty_sys[96];
    char slow_uitest[128];
    char sentinel_file[128];
    char uds_sock[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/ui_unavail_sys", work_dir);
    (void)snprintf(slow_uitest, sizeof(slow_uitest), "%s/fake_uitest_never_sync.sh", work_dir);
    (void)snprintf(sentinel_file, sizeof(sentinel_file), "%s/uitest_sync_ran.flag", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/ui_unavail.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);
    (void)unlink(sentinel_file);

    char script_body[320];
    (void)snprintf(script_body, sizeof(script_body),
                   "#!/bin/sh\necho ran > '%s'\nsleep 3\nexit 0\n",
                   sentinel_file);
    CHECK(write_test_script_0700(slow_uitest, script_body));
    CHECK(setenv("UNIODECK_UITEST_BIN", slow_uitest, 1) == 0);
    CHECK(setenv("UNIODECK_TEST_FAIL_UI_TREE_THREAD", "1", 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_TEST_FAIL_UI_TREE_THREAD");
        (void)unsetenv("UNIODECK_UITEST_BIN");
        (void)unlink(slow_uitest);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uint64_t t_start = ud_monotonic_us();
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 901u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd, req, 10000ULL));

        memset(req, 0, sizeof(*req));
        req->request_id = 902u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 902u;
        req->payload.ping.host_ts_us = ud_monotonic_us();
        CHECK(uds_send_control(uds_fd, req, 11000ULL));
        free(req);
    }

    bool saw_err = false;
    bool saw_pong = false;
    uint8_t *rx_payload = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(rx_payload != NULL);
    for (int i = 0; i < 16 && (!saw_err || !saw_pong) && rx_payload != NULL; ++i) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(uds_fd, hdr_raw, UD_MUX_HDR_SIZE, 300) != UD_OK) {
            break;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(uds_fd, rx_payload, hdr.payload_len, 300) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL && ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK) {
                if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_error_report_tag &&
                    ev->request_id == 901u &&
                    strcmp(ev->payload.error_report.code, "ERR_UITEST_WORKER_UNAVAILABLE") == 0) {
                    saw_err = true;
                } else if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                           ev->payload.pong.seq == 902u) {
                    saw_pong = true;
                }
            }
            free(ev);
        }
    }
    uint64_t elapsed_us = ud_monotonic_us() - t_start;
    CHECK(saw_err);
    CHECK(saw_pong);
    CHECK(elapsed_us < 500000ULL);
    CHECK(access(sentinel_file, F_OK) != 0);

    uniodeck_proto_v1_ControlEnvelope *sd =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*sd));
    if (sd != NULL) {
        sd->request_id = 909u;
        sd->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(sd->payload.shutdown_agent.reason, "ui_unavail_done",
                   sizeof(sd->payload.shutdown_agent.reason));
        CHECK(uds_send_control(uds_fd, sd, 12000ULL));
        free(sd);
    }
    close(uds_fd);
    (void)pthread_join(srv_th, NULL);

    free(rx_payload);
    (void)unsetenv("UNIODECK_TEST_FAIL_UI_TREE_THREAD");
    (void)unsetenv("UNIODECK_UITEST_BIN");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(slow_uitest);
    (void)unlink(sentinel_file);
    (void)rmdir(empty_sys);
}

static void test_ui_tree_connection_replacement_never_leaks_stale_result(const char *work_dir)
{
    char empty_sys[96];
    char conn1_uitest[128];
    char conn2_uitest[128];
    char started_flag[128];
    char uds_sock[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/ui_repl_sys", work_dir);
    (void)snprintf(conn1_uitest, sizeof(conn1_uitest), "%s/fake_uitest_c1.sh", work_dir);
    (void)snprintf(conn2_uitest, sizeof(conn2_uitest), "%s/fake_uitest_c2.sh", work_dir);
    (void)snprintf(started_flag, sizeof(started_flag), "%s/c1_started.pid", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/ui_repl.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);
    (void)unlink(started_flag);

    char c1_body[384];
    (void)snprintf(c1_body, sizeof(c1_body),
                   "#!/bin/sh\n"
                   "echo $$ > '%s'\n"
                   "sleep 0.35\n"
                   "printf '{\"tag\":\"stale_from_conn1\"}' > \"$3\"\n"
                   "exit 0\n",
                   started_flag);
    CHECK(write_test_script_0700(conn1_uitest, c1_body));
    CHECK(write_test_script_0700(
        conn2_uitest,
        "#!/bin/sh\n"
        "printf '{\"tag\":\"fresh_from_conn2\"}' > \"$3\"\n"
        "exit 0\n"));
    CHECK(setenv("UNIODECK_UITEST_BIN", conn1_uitest, 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_UITEST_BIN");
        (void)unlink(conn1_uitest);
        (void)unlink(conn2_uitest);
        (void)unlink(started_flag);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));

    int c1_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(c1_fd >= 0);
    CHECK(connect(c1_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 910u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 910u;
        req->payload.ping.host_ts_us = ud_monotonic_us();
        CHECK(uds_send_control(c1_fd, req, 10000ULL));
    }

    uint8_t *rx_payload = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(rx_payload != NULL);
    bool c1_ready = false;
    uint64_t c1_dl = ud_monotonic_us() + 1000000ULL;
    while (!c1_ready && rx_payload != NULL && ud_monotonic_us() < c1_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(c1_fd, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(c1_fd, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL && ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK &&
                ev->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                ev->payload.pong.seq == 910u) {
                c1_ready = true;
            }
            free(ev);
        }
    }
    CHECK(c1_ready);

    pthread_mutex_lock(&tst->ui_tree_mu);
    uint64_t epoch_before_repl = tst->ui_tree_conn_epoch;
    pthread_mutex_unlock(&tst->ui_tree_mu);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 911u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(c1_fd, req, 15000ULL));
    }

    pid_t c1_pid = 0;
    uint64_t start_dl = ud_monotonic_us() + 1000000ULL;
    while (ud_monotonic_us() < start_dl) {
        FILE *pf = fopen(started_flag, "r");
        if (pf != NULL) {
            long p = 0;
            if (fscanf(pf, "%ld", &p) == 1 && p > 0) {
                c1_pid = (pid_t)p;
            }
            fclose(pf);
            if (c1_pid > 0) {
                break;
            }
        }
        struct timespec sl = {0, 10000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(c1_pid > 0);

    /* Connect c2 WITHOUT closing c1 first: triggers UDS connection replacement (on_client_disconnected(st, true)) */
    int c2_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(c2_fd >= 0);
    CHECK(connect(c2_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    bool epoch_bumped = false;
    uint64_t rep_dl = ud_monotonic_us() + 1000000ULL;
    while (ud_monotonic_us() < rep_dl) {
        pthread_mutex_lock(&tst->ui_tree_mu);
        uint64_t cur_ep = tst->ui_tree_conn_epoch;
        pthread_mutex_unlock(&tst->ui_tree_mu);
        if (cur_ep > epoch_before_repl) {
            epoch_bumped = true;
            break;
        }
        struct timespec sl = {0, 10000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(epoch_bumped);

    pthread_mutex_lock(&tst->ui_tree_mu);
    ud_strlcpy(tst->ui_tree_uitest_bin, conn2_uitest, sizeof(tst->ui_tree_uitest_bin));
    pthread_mutex_unlock(&tst->ui_tree_mu);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 912u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 912u;
        req->payload.ping.host_ts_us = ud_monotonic_us();
        CHECK(uds_send_control(c2_fd, req, 20000ULL));

        memset(req, 0, sizeof(*req));
        req->request_id = 913u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(c2_fd, req, 25000ULL));
        free(req);
    }

    bool saw_stale_911 = false;
    bool saw_pong_912 = false;
    bool saw_fresh_913 = false;
    uint64_t c2_dl = ud_monotonic_us() + 2000000ULL;
    while ((!saw_pong_912 || !saw_fresh_913) && rx_payload != NULL && ud_monotonic_us() < c2_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(c2_fd, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(c2_fd, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL && ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK) {
                if (ev->request_id == 911u) {
                    saw_stale_911 = true;
                }
                if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                    ev->payload.pong.seq == 912u) {
                    saw_pong_912 = true;
                } else if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                           !ev->payload.ui_tree_chunk.is_request) {
                    char txt[256];
                    size_t cp = ev->payload.ui_tree_chunk.json_chunk.size;
                    if (cp >= sizeof(txt)) {
                        cp = sizeof(txt) - 1u;
                    }
                    memcpy(txt, ev->payload.ui_tree_chunk.json_chunk.bytes, cp);
                    txt[cp] = '\0';
                    if (strstr(txt, "stale_from_conn1") != NULL) {
                        saw_stale_911 = true;
                    }
                    if (ev->request_id == 913u && strstr(txt, "fresh_from_conn2") != NULL) {
                        saw_fresh_913 = true;
                    }
                }
            }
            free(ev);
        }
    }
    CHECK(!saw_stale_911);
    CHECK(saw_pong_912);
    CHECK(saw_fresh_913);

    uniodeck_proto_v1_ControlEnvelope *sd =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*sd));
    if (sd != NULL) {
        sd->request_id = 919u;
        sd->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(sd->payload.shutdown_agent.reason, "ui_repl_done",
                   sizeof(sd->payload.shutdown_agent.reason));
        CHECK(uds_send_control(c2_fd, sd, 30000ULL));
        free(sd);
    }
    close(c1_fd);
    close(c2_fd);
    (void)pthread_join(srv_th, NULL);

    if (c1_pid > 0) {
        CHECK(kill(c1_pid, 0) != 0);
    }

    free(rx_payload);
    (void)unsetenv("UNIODECK_UITEST_BIN");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(conn1_uitest);
    (void)unlink(conn2_uitest);
    (void)unlink(started_flag);
    (void)rmdir(empty_sys);
}

static void test_ui_tree_large_chunked_send_disconnect_clears_pending_residue(const char *work_dir)
{
    char empty_sys[96];
    char giant_uitest[128];
    char giant_json[128];
    char uds_sock[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/ui_big_sys", work_dir);
    (void)snprintf(giant_uitest, sizeof(giant_uitest), "%s/fake_uitest_big.sh", work_dir);
    (void)snprintf(giant_json, sizeof(giant_json), "%s/giant_tree_src.json", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/ui_big.sock", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);

    const size_t giant_len = 1024u * 1024u;
    uint8_t *big_buf = (uint8_t *)malloc(giant_len);
    CHECK(big_buf != NULL);
    if (big_buf != NULL) {
        static const char k_hdr[] = "{\"tag\":\"stale_giant_tree\",\"pad\":\"";
        size_t hlen = sizeof(k_hdr) - 1u;
        memcpy(big_buf, k_hdr, hlen);
        memset(big_buf + hlen, 'A', giant_len - hlen - 2u);
        big_buf[giant_len - 2u] = '"';
        big_buf[giant_len - 1u] = '}';
        int gfd = open(giant_json, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(gfd >= 0);
        if (gfd >= 0) {
            size_t off = 0u;
            while (off < giant_len) {
                ssize_t n = write(gfd, big_buf + off, giant_len - off);
                if (n <= 0) {
                    break;
                }
                off += (size_t)n;
            }
            CHECK(off == giant_len);
            close(gfd);
        }
        free(big_buf);
    }

    char script_body[320];
    (void)snprintf(script_body, sizeof(script_body),
                   "#!/bin/sh\ncp '%s' \"$3\"\nexit 0\n",
                   giant_json);
    CHECK(write_test_script_0700(giant_uitest, script_body));
    CHECK(setenv("UNIODECK_UITEST_BIN", giant_uitest, 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_UITEST_BIN");
        (void)unlink(giant_uitest);
        (void)unlink(giant_json);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    dual_srv_arg_t darg = {tst, uds_lfd, -1};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));

    int c1_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(c1_fd >= 0);
    int small_rcv = 16384;
    (void)setsockopt(c1_fd, SOL_SOCKET, SO_RCVBUF, &small_rcv, (socklen_t)sizeof(small_rcv));
    CHECK(connect(c1_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    CHECK(req != NULL);
    if (req != NULL) {
        req->request_id = 921u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(c1_fd, req, 10000ULL));
    }

    uint8_t *rx_payload = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(rx_payload != NULL);
    bool got_first_chunk = false;
    uint32_t total_chunks = 0u;
    uint64_t c1_dl = ud_monotonic_us() + 2000000ULL;
    while (!got_first_chunk && rx_payload != NULL && ud_monotonic_us() < c1_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(c1_fd, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(c1_fd, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL && ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK &&
                ev->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                ev->request_id == 921u &&
                !ev->payload.ui_tree_chunk.is_request) {
                got_first_chunk = true;
                total_chunks = ev->payload.ui_tree_chunk.total_chunks;
            }
            free(ev);
        }
    }
    CHECK(got_first_chunk);
    CHECK(total_chunks >= 64u);

    pthread_mutex_lock(&tst->ui_tree_mu);
    uint64_t epoch_before_close = tst->ui_tree_conn_epoch;
    pthread_mutex_unlock(&tst->ui_tree_mu);

    close(c1_fd);
    c1_fd = -1;

    bool disconnected_cleanup = false;
    uint64_t cl_dl = ud_monotonic_us() + 1500000ULL;
    while (ud_monotonic_us() < cl_dl) {
        pthread_mutex_lock(&tst->ui_tree_mu);
        uint64_t cur_ep = tst->ui_tree_conn_epoch;
        pthread_mutex_unlock(&tst->ui_tree_mu);
        if (cur_ep > epoch_before_close) {
            disconnected_cleanup = true;
            break;
        }
        struct timespec sl = {0, 10000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(disconnected_cleanup);

    int c2_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(c2_fd >= 0);
    CHECK(connect(c2_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 922u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 922u;
        req->payload.ping.host_ts_us = ud_monotonic_us();
        CHECK(uds_send_control(c2_fd, req, 20000ULL));
        free(req);
    }

    bool saw_pong_922 = false;
    bool saw_stale_chunk = false;
    uint64_t c2_dl = ud_monotonic_us() + 400000ULL;
    while (rx_payload != NULL && ud_monotonic_us() < c2_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(c2_fd, hdr_raw, UD_MUX_HDR_SIZE, 100) != UD_OK) {
            if (saw_pong_922) {
                break;
            }
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(c2_fd, rx_payload, hdr.payload_len, 100) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL) {
            uniodeck_proto_v1_ControlEnvelope *ev =
                (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*ev));
            if (ev != NULL && ud_control_decode(rx_payload, hdr.payload_len, ev) == UD_OK) {
                if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag ||
                    ev->request_id == 921u) {
                    saw_stale_chunk = true;
                } else if (ev->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                           ev->payload.pong.seq == 922u) {
                    saw_pong_922 = true;
                }
            }
            free(ev);
        }
    }
    CHECK(saw_pong_922);
    CHECK(!saw_stale_chunk);

    uniodeck_proto_v1_ControlEnvelope *sd =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*sd));
    if (sd != NULL) {
        sd->request_id = 929u;
        sd->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(sd->payload.shutdown_agent.reason, "ui_big_done",
                   sizeof(sd->payload.shutdown_agent.reason));
        CHECK(uds_send_control(c2_fd, sd, 30000ULL));
        free(sd);
    }
    close(c2_fd);
    (void)pthread_join(srv_th, NULL);
    CHECK(tst->pending_ui_json == NULL);
    CHECK(tst->ui_tree_result_json == NULL);

    free(rx_payload);
    (void)unsetenv("UNIODECK_UITEST_BIN");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(giant_uitest);
    (void)unlink(giant_json);
    (void)rmdir(empty_sys);
}

static bool wifi_send_control_env(int tcp_fd,
                                  ud_noise_session_t *sess,
                                  const uniodeck_proto_v1_ControlEnvelope *env,
                                  uint64_t pts_us)
{
    uint8_t *frame_pt = (uint8_t *)malloc(UD_MUX_HDR_SIZE + UD_MAX_CONTROL_PAYLOAD);
    uint8_t *ct = (uint8_t *)malloc(UD_NOISE_MAX_WIRE_LEN);
    if (frame_pt == NULL || ct == NULL) {
        free(frame_pt);
        free(ct);
        return false;
    }
    size_t pb_len = 0u;
    size_t ct_len = 0u;
    bool ok = false;
    if (ud_control_encode(env, frame_pt + UD_MUX_HDR_SIZE, UD_MAX_CONTROL_PAYLOAD, &pb_len) == UD_OK) {
        ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_CONTROL, 0u,
                          (uint32_t)pb_len, pts_us};
        if (ud_mux_encode_hdr(&h, frame_pt) == UD_OK &&
            ud_noise_session_encrypt(sess, frame_pt, UD_MUX_HDR_SIZE + pb_len,
                                     ct, UD_NOISE_MAX_WIRE_LEN, &ct_len) == UD_OK &&
            ud_noise_send_framed(tcp_fd, ct, ct_len) == UD_OK) {
            ok = true;
        }
    }
    free(frame_pt);
    free(ct);
    return ok;
}

static ud_status_t wifi_recv_control_timeout(int tcp_fd,
                                             ud_noise_session_t *sess,
                                             int timeout_ms,
                                             uniodeck_proto_v1_ControlEnvelope *out_env)
{
    uint8_t *rx_ct = (uint8_t *)malloc(UD_NOISE_MAX_WIRE_LEN);
    uint8_t *rx_pt = (uint8_t *)malloc(UD_NOISE_MAX_PT_LEN);
    if (rx_ct == NULL || rx_pt == NULL) {
        free(rx_ct);
        free(rx_pt);
        return UD_ERR_IO;
    }
    ud_status_t rc = UD_ERR_TIMEOUT;
    uint64_t dl = ud_monotonic_us() + (uint64_t)timeout_ms * 1000ULL;
    while (ud_monotonic_us() < dl) {
        uint64_t now = ud_monotonic_us();
        int rem_ms = (now < dl) ? (int)((dl - now + 999ULL) / 1000ULL) : 1;
        size_t rx_ct_len = 0u;
        size_t rx_pt_len = 0u;
        ud_status_t r = ud_noise_recv_framed(tcp_fd, rx_ct, UD_NOISE_MAX_WIRE_LEN,
                                             &rx_ct_len, rem_ms);
        if (r != UD_OK) {
            rc = r;
            break;
        }
        if (ud_noise_session_decrypt(sess, rx_ct, rx_ct_len,
                                     rx_pt, UD_NOISE_MAX_PT_LEN, &rx_pt_len) != UD_OK) {
            rc = UD_ERR_PROTOCOL;
            break;
        }
        ud_mux_hdr_t h;
        if (rx_pt_len < UD_MUX_HDR_SIZE || ud_mux_decode_hdr(rx_pt, &h) != UD_OK ||
            rx_pt_len < UD_MUX_HDR_SIZE + h.payload_len) {
            rc = UD_ERR_PROTOCOL;
            break;
        }
        if (h.channel_id != UD_CH_CONTROL) {
            continue;
        }
        memset(out_env, 0, sizeof(*out_env));
        if (ud_control_decode(rx_pt + UD_MUX_HDR_SIZE, h.payload_len, out_env) != UD_OK) {
            rc = UD_ERR_PROTOCOL;
            break;
        }
        rc = UD_OK;
        break;
    }
    free(rx_ct);
    free(rx_pt);
    return rc;
}

static void test_ui_tree_dual_transport_routing_and_disconnect_isolation(const char *work_dir)
{
    char empty_sys[96];
    char uds_sock[128];
    char slow_uitest[128];
    char slow_json[128];
    char disc_uitest[128];
    char disc_pid_file[128];
    char big_uitest[128];
    char big_json[128];
    (void)snprintf(empty_sys, sizeof(empty_sys), "%s/ui_dual_sys", work_dir);
    (void)snprintf(uds_sock, sizeof(uds_sock), "%s/ui_dual.sock", work_dir);
    (void)snprintf(slow_uitest, sizeof(slow_uitest), "%s/fake_uitest_dual_slow.sh", work_dir);
    (void)snprintf(slow_json, sizeof(slow_json), "%s/dual_slow_src.json", work_dir);
    (void)snprintf(disc_uitest, sizeof(disc_uitest), "%s/fake_uitest_dual_disc.sh", work_dir);
    (void)snprintf(disc_pid_file, sizeof(disc_pid_file), "%s/dual_disc.pid", work_dir);
    (void)snprintf(big_uitest, sizeof(big_uitest), "%s/fake_uitest_dual_big.sh", work_dir);
    (void)snprintf(big_json, sizeof(big_json), "%s/dual_big_src.json", work_dir);
    CHECK(ud_uds_ensure_dir_0700(empty_sys) == UD_OK);
    (void)unlink(disc_pid_file);

    /* Multi-chunk (~24 KiB -> >= 2 chunks) payload so both initial and follow-up chunks are exercised */
    const size_t slow_len = 24u * 1024u;
    uint8_t *slow_buf = (uint8_t *)malloc(slow_len);
    CHECK(slow_buf != NULL);
    if (slow_buf != NULL) {
        static const char k_hdr[] = "{\"tag\":\"uds_only_ui_tree_payload\",\"pad\":\"";
        size_t hlen = sizeof(k_hdr) - 1u;
        memcpy(slow_buf, k_hdr, hlen);
        memset(slow_buf + hlen, 'U', slow_len - hlen - 2u);
        slow_buf[slow_len - 2u] = '"';
        slow_buf[slow_len - 1u] = '}';
        int sfd = open(slow_json, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(sfd >= 0);
        if (sfd >= 0) {
            size_t off = 0u;
            while (off < slow_len) {
                ssize_t n = write(sfd, slow_buf + off, slow_len - off);
                if (n <= 0) {
                    break;
                }
                off += (size_t)n;
            }
            CHECK(off == slow_len);
            close(sfd);
        }
        free(slow_buf);
    }

    const size_t big_len = 512u * 1024u;
    uint8_t *big_buf = (uint8_t *)malloc(big_len);
    CHECK(big_buf != NULL);
    if (big_buf != NULL) {
        static const char k_bhdr[] = "{\"tag\":\"uds_mid_chunk_disconnect_drop\",\"pad\":\"";
        size_t hlen = sizeof(k_bhdr) - 1u;
        memcpy(big_buf, k_bhdr, hlen);
        memset(big_buf + hlen, 'B', big_len - hlen - 2u);
        big_buf[big_len - 2u] = '"';
        big_buf[big_len - 1u] = '}';
        int bfd = open(big_json, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(bfd >= 0);
        if (bfd >= 0) {
            size_t off = 0u;
            while (off < big_len) {
                ssize_t n = write(bfd, big_buf + off, big_len - off);
                if (n <= 0) {
                    break;
                }
                off += (size_t)n;
            }
            CHECK(off == big_len);
            close(bfd);
        }
        free(big_buf);
    }

    char slow_script_body[320];
    (void)snprintf(slow_script_body, sizeof(slow_script_body),
                   "#!/bin/sh\nsleep 0.45\ncp '%s' \"$3\"\nexit 0\n",
                   slow_json);
    CHECK(write_test_script_0700(slow_uitest, slow_script_body));

    char disc_script_body[384];
    (void)snprintf(disc_script_body, sizeof(disc_script_body),
                   "#!/bin/sh\n"
                   "echo $$ > '%s'\n"
                   "sleep 0.30\n"
                   "printf '{\"tag\":\"orphan_uds_ui_tree_must_drop\"}' > \"$3\"\n"
                   "exit 0\n",
                   disc_pid_file);
    CHECK(write_test_script_0700(disc_uitest, disc_script_body));

    char big_script_body[320];
    (void)snprintf(big_script_body, sizeof(big_script_body),
                   "#!/bin/sh\ncp '%s' \"$3\"\nexit 0\n",
                   big_json);
    CHECK(write_test_script_0700(big_uitest, big_script_body));

    CHECK(setenv("UNIODECK_UITEST_BIN", slow_uitest, 1) == 0);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = true;
    cfg.audio_tap_path[0] = '\0';
    cfg.audio_tap_auto_discover = false;

    ud_transport_state_t *tst = (ud_transport_state_t *)calloc(1u, sizeof(*tst));
    CHECK(tst != NULL);
    if (tst == NULL) {
        (void)unsetenv("UNIODECK_UITEST_BIN");
        (void)unlink(slow_uitest);
        (void)unlink(slow_json);
        (void)unlink(disc_uitest);
        (void)unlink(big_uitest);
        (void)unlink(big_json);
        (void)rmdir(empty_sys);
        return;
    }
    CHECK(ud_transport_init(tst, &cfg) == UD_OK);
    ud_telemetry_sampler_set_sysfs_root(&tst->telemetry, empty_sys);

    int uds_lfd = -1;
    CHECK(ud_uds_listen_0600(uds_sock, 4, &uds_lfd) == UD_OK);
    int wifi_lfd = -1;
    uint16_t chosen_port = 0u;
    char bound_ip[64];
    CHECK(ud_transport_bind_wifi(NULL, "127.0.0.1", 0u, &wifi_lfd, &chosen_port,
                                 bound_ip, sizeof(bound_ip)) == UD_OK);
    CHECK(ud_transport_record_wifi_endpoint(tst, wifi_lfd) == UD_OK);

    dual_srv_arg_t darg = {tst, uds_lfd, wifi_lfd};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, dual_server_thread, &darg) == 0);

    /* Connect UDS client and pair Wi-Fi Noise_IK host key */
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_sock, sizeof(un.sun_path));

    int uds_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd >= 0);
    CHECK(connect(uds_fd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    uint8_t host_priv[32], host_pub[32], dev_pub[32];
    memset(dev_pub, 0, sizeof(dev_pub));
    CHECK(ud_noise_keygen(host_priv, host_pub) == UD_OK);

    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    uniodeck_proto_v1_ControlEnvelope *rep =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*rep));
    uint8_t *rx_payload = (uint8_t *)malloc(UD_MAX_CONTROL_PAYLOAD);
    CHECK(req != NULL && rep != NULL && rx_payload != NULL);

    if (req != NULL && rep != NULL) {
        req->request_id = 950u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag;
        req->payload.pair_usb_tofu.host_static_pubkey.size = 32u;
        memcpy(req->payload.pair_usb_tofu.host_static_pubkey.bytes, host_pub, 32u);
        CHECK(uds_send_control(uds_fd, req, 1000ULL));
        CHECK(uds_recv_control(uds_fd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pair_usb_tofu_tag);
        CHECK(rep->payload.pair_usb_tofu.paired_ok);
        memcpy(dev_pub, rep->payload.pair_usb_tofu.device_static_pubkey.bytes, 32u);
    }

    /* Keep BOTH UDS and Wi-Fi Noise_IK simultaneously connected */
    int wifi_fd = connect_tcp_loopback(chosen_port);
    CHECK(wifi_fd >= 0);
    ud_noise_session_t wifi_sess;
    memset(&wifi_sess, 0, sizeof(wifi_sess));
    CHECK(wifi_handshake_client(wifi_fd, host_priv, dev_pub, 10ULL, "dual_ui_sess", &wifi_sess));
    CHECK(wifi_send_ping(wifi_fd, &wifi_sess, 959u, 959ULL));
    CHECK(wifi_recv_pong(wifi_fd, &wifi_sess, 959u, 959ULL));

    /* Part A: UDS issues async UI tree request while Wi-Fi continuously sends heartbeats
     * (updating last_tx = LAST_TX_WIFI). Every UI tree chunk MUST route strictly to UDS,
     * and Wi-Fi MUST receive 0 misrouted UI tree / error frames. */
    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 951u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd, req, 2000ULL));
    }

    int wifi_pongs_ok = 0;
    int wifi_misrouted_part_a = 0;
    for (int i = 0; i < 10 && rep != NULL; ++i) {
        uint32_t ping_req = (uint32_t)(960 + i);
        uint64_t ping_seq = (uint64_t)(1 + i);
        CHECK(wifi_send_ping(wifi_fd, &wifi_sess, ping_req, ping_seq));
        bool got_this_pong = false;
        uint64_t wdl = ud_monotonic_us() + 500000ULL;
        while (!got_this_pong && ud_monotonic_us() < wdl) {
            ud_status_t wr = wifi_recv_control_timeout(wifi_fd, &wifi_sess, 250, rep);
            if (wr != UD_OK) {
                break;
            }
            if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                rep->request_id == ping_req &&
                rep->payload.pong.seq == ping_seq) {
                got_this_pong = true;
                wifi_pongs_ok++;
            } else if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag ||
                       rep->which_payload == uniodeck_proto_v1_ControlEnvelope_error_report_tag ||
                       rep->request_id == 951u) {
                wifi_misrouted_part_a++;
            }
        }
        CHECK(got_this_pong);
        struct timespec sl = {0, 65000000L}; /* 65ms * 10 = 650ms, spans beyond 450ms capture */
        (void)nanosleep(&sl, NULL);
    }
    CHECK(wifi_pongs_ok == 10);
    CHECK(wifi_misrouted_part_a == 0);

    /* Reassemble ALL UI tree chunks on UDS */
    uint32_t uds_chunks_got = 0u;
    uint32_t uds_chunks_total = 0u;
    bool uds_saw_marker = false;
    uint64_t uds_dl = ud_monotonic_us() + 2500000ULL;
    while (rx_payload != NULL && ud_monotonic_us() < uds_dl) {
        if (uds_chunks_total > 0u && uds_chunks_got >= uds_chunks_total) {
            break;
        }
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(uds_fd, hdr_raw, UD_MUX_HDR_SIZE, 250) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(uds_fd, rx_payload, hdr.payload_len, 250) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL && rep != NULL) {
            memset(rep, 0, sizeof(*rep));
            if (ud_control_decode(rx_payload, hdr.payload_len, rep) == UD_OK &&
                rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                rep->request_id == 951u &&
                !rep->payload.ui_tree_chunk.is_request) {
                CHECK(rep->payload.ui_tree_chunk.chunk_index == uds_chunks_got);
                uds_chunks_total = rep->payload.ui_tree_chunk.total_chunks;
                uds_chunks_got++;
                if (rep->payload.ui_tree_chunk.chunk_index == 0u) {
                    char head_txt[128];
                    size_t cp = rep->payload.ui_tree_chunk.json_chunk.size;
                    if (cp >= sizeof(head_txt)) {
                        cp = sizeof(head_txt) - 1u;
                    }
                    memcpy(head_txt, rep->payload.ui_tree_chunk.json_chunk.bytes, cp);
                    head_txt[cp] = '\0';
                    if (strstr(head_txt, "uds_only_ui_tree_payload") != NULL) {
                        uds_saw_marker = true;
                    }
                }
            }
        }
    }
    CHECK(uds_chunks_total >= 2u);
    CHECK(uds_chunks_got == uds_chunks_total);
    CHECK(uds_saw_marker);

    /* Verify one more Wi-Fi heartbeat after UDS finished receiving chunks -> still 0 misrouted frames */
    if (rep != NULL) {
        CHECK(wifi_send_ping(wifi_fd, &wifi_sess, 969u, 969ULL));
        bool got_tail_pong = false;
        uint64_t tdl = ud_monotonic_us() + 500000ULL;
        while (!got_tail_pong && ud_monotonic_us() < tdl) {
            if (wifi_recv_control_timeout(wifi_fd, &wifi_sess, 250, rep) != UD_OK) {
                break;
            }
            if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                rep->request_id == 969u) {
                got_tail_pong = true;
            } else if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag ||
                       rep->which_payload == uniodeck_proto_v1_ControlEnvelope_error_report_tag ||
                       rep->request_id == 951u) {
                wifi_misrouted_part_a++;
            }
        }
        CHECK(got_tail_pong);
        CHECK(wifi_misrouted_part_a == 0);
    }

    /* Part B (negative): UDS disconnects mid-capture while Wi-Fi remains online ->
     * async UI tree MUST be discarded and NEVER delivered to Wi-Fi or to a reconnected UDS peer. */
    pthread_mutex_lock(&tst->ui_tree_mu);
    ud_strlcpy(tst->ui_tree_uitest_bin, disc_uitest, sizeof(tst->ui_tree_uitest_bin));
    pthread_mutex_unlock(&tst->ui_tree_mu);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 952u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd, req, 3000ULL));
    }

    pid_t disc_pid = 0;
    uint64_t pid_dl = ud_monotonic_us() + 1000000ULL;
    while (ud_monotonic_us() < pid_dl) {
        FILE *pf = fopen(disc_pid_file, "r");
        if (pf != NULL) {
            long p = 0;
            if (fscanf(pf, "%ld", &p) == 1 && p > 0) {
                disc_pid = (pid_t)p;
            }
            fclose(pf);
            if (disc_pid > 0) {
                break;
            }
        }
        struct timespec sl = {0, 10000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(disc_pid > 0);

    /* Close UDS while Wi-Fi remains connected and active */
    close(uds_fd);
    uds_fd = -1;

    int wifi_misrouted_part_b = 0;
    int wifi_pongs_part_b = 0;
    for (int i = 0; i < 6 && rep != NULL; ++i) {
        uint32_t ping_req = (uint32_t)(970 + i);
        uint64_t ping_seq = (uint64_t)(101 + i);
        CHECK(wifi_send_ping(wifi_fd, &wifi_sess, ping_req, ping_seq));
        bool got_this_pong = false;
        uint64_t wdl = ud_monotonic_us() + 500000ULL;
        while (!got_this_pong && ud_monotonic_us() < wdl) {
            if (wifi_recv_control_timeout(wifi_fd, &wifi_sess, 250, rep) != UD_OK) {
                break;
            }
            if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                rep->request_id == ping_req &&
                rep->payload.pong.seq == ping_seq) {
                got_this_pong = true;
                wifi_pongs_part_b++;
            } else if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag ||
                       rep->which_payload == uniodeck_proto_v1_ControlEnvelope_error_report_tag ||
                       rep->request_id == 952u) {
                wifi_misrouted_part_b++;
            }
        }
        CHECK(got_this_pong);
        struct timespec sl = {0, 70000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(wifi_pongs_part_b == 6);
    CHECK(wifi_misrouted_part_b == 0);
    if (disc_pid > 0) {
        CHECK(kill(disc_pid, 0) != 0);
    }

    /* Part C (negative): Reconnect fresh UDS peer (new conn_gen), verify 0 stale 952 residue,
     * then start a large multi-chunk UI tree on UDS, disconnect UDS mid-chunk while Wi-Fi stays
     * online -> Wi-Fi receives 0 leaked chunks. */
    int uds_fd2 = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(uds_fd2 >= 0);
    int small_rcv = 16384;
    (void)setsockopt(uds_fd2, SOL_SOCKET, SO_RCVBUF, &small_rcv, (socklen_t)sizeof(small_rcv));
    CHECK(connect(uds_fd2, (const struct sockaddr *)&un, sizeof(un)) == 0);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 979u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ping_tag;
        req->payload.ping.seq = 979ULL;
        req->payload.ping.host_ts_us = ud_monotonic_us();
        CHECK(uds_send_control(uds_fd2, req, 4000ULL));
    }
    bool uds2_pong = false;
    bool uds2_stale = false;
    uint64_t u2_dl = ud_monotonic_us() + 600000ULL;
    while (!uds2_pong && rx_payload != NULL && ud_monotonic_us() < u2_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(uds_fd2, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(uds_fd2, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL && rep != NULL) {
            memset(rep, 0, sizeof(*rep));
            if (ud_control_decode(rx_payload, hdr.payload_len, rep) == UD_OK) {
                if (rep->request_id == 952u ||
                    rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag) {
                    uds2_stale = true;
                } else if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                           rep->request_id == 979u) {
                    uds2_pong = true;
                }
            }
        }
    }
    CHECK(uds2_pong);
    CHECK(!uds2_stale);

    pthread_mutex_lock(&tst->ui_tree_mu);
    ud_strlcpy(tst->ui_tree_uitest_bin, big_uitest, sizeof(tst->ui_tree_uitest_bin));
    pthread_mutex_unlock(&tst->ui_tree_mu);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 953u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag;
        req->payload.ui_tree_chunk.chunk_index = 0u;
        req->payload.ui_tree_chunk.total_chunks = 1u;
        req->payload.ui_tree_chunk.is_request = true;
        CHECK(uds_send_control(uds_fd2, req, 5000ULL));
    }

    bool uds2_first_chunk = false;
    uint64_t u2_c0_dl = ud_monotonic_us() + 2000000ULL;
    while (!uds2_first_chunk && rx_payload != NULL && ud_monotonic_us() < u2_c0_dl) {
        uint8_t hdr_raw[UD_MUX_HDR_SIZE];
        if (ud_transport_recv_raw_exact(uds_fd2, hdr_raw, UD_MUX_HDR_SIZE, 200) != UD_OK) {
            continue;
        }
        ud_mux_hdr_t hdr;
        if (ud_mux_decode_hdr(hdr_raw, &hdr) != UD_OK || hdr.payload_len > UD_MAX_CONTROL_PAYLOAD) {
            break;
        }
        if (hdr.payload_len > 0u &&
            ud_transport_recv_raw_exact(uds_fd2, rx_payload, hdr.payload_len, 200) != UD_OK) {
            break;
        }
        if (hdr.channel_id == UD_CH_CONTROL && rep != NULL) {
            memset(rep, 0, sizeof(*rep));
            if (ud_control_decode(rx_payload, hdr.payload_len, rep) == UD_OK &&
                rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag &&
                rep->request_id == 953u &&
                !rep->payload.ui_tree_chunk.is_request) {
                uds2_first_chunk = true;
            }
        }
    }
    CHECK(uds2_first_chunk);

    /* Disconnect UDS mid-chunk-transfer while Wi-Fi remains connected */
    close(uds_fd2);
    uds_fd2 = -1;

    int wifi_misrouted_part_c = 0;
    int wifi_pongs_part_c = 0;
    for (int i = 0; i < 4 && rep != NULL; ++i) {
        uint32_t ping_req = (uint32_t)(980 + i);
        uint64_t ping_seq = (uint64_t)(201 + i);
        CHECK(wifi_send_ping(wifi_fd, &wifi_sess, ping_req, ping_seq));
        bool got_this_pong = false;
        uint64_t wdl = ud_monotonic_us() + 500000ULL;
        while (!got_this_pong && ud_monotonic_us() < wdl) {
            if (wifi_recv_control_timeout(wifi_fd, &wifi_sess, 250, rep) != UD_OK) {
                break;
            }
            if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_pong_tag &&
                rep->request_id == ping_req &&
                rep->payload.pong.seq == ping_seq) {
                got_this_pong = true;
                wifi_pongs_part_c++;
            } else if (rep->which_payload == uniodeck_proto_v1_ControlEnvelope_ui_tree_chunk_tag ||
                       rep->which_payload == uniodeck_proto_v1_ControlEnvelope_error_report_tag ||
                       rep->request_id == 953u) {
                wifi_misrouted_part_c++;
            }
        }
        CHECK(got_this_pong);
        struct timespec sl = {0, 40000000L};
        (void)nanosleep(&sl, NULL);
    }
    CHECK(wifi_pongs_part_c == 4);
    CHECK(wifi_misrouted_part_c == 0);

    if (req != NULL) {
        memset(req, 0, sizeof(*req));
        req->request_id = 989u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_shutdown_agent_tag;
        ud_strlcpy(req->payload.shutdown_agent.reason, "ui_dual_done",
                   sizeof(req->payload.shutdown_agent.reason));
        CHECK(wifi_send_control_env(wifi_fd, &wifi_sess, req, 6000ULL));
    }

    close(wifi_fd);
    (void)pthread_join(srv_th, NULL);
    CHECK(tst->pending_ui_json == NULL);
    CHECK(tst->ui_tree_result_json == NULL);
    CHECK(tst->bound_ctrl_count == 0u);

    ud_noise_session_wipe(&wifi_sess);
    crypto_wipe(host_priv, sizeof(host_priv));
    free(req);
    free(rep);
    free(rx_payload);
    (void)unsetenv("UNIODECK_UITEST_BIN");
    ud_uds_unlink_sock(uds_sock);
    ud_transport_destroy(tst);
    free(tst);
    (void)unlink(cfg.tofu_path);
    (void)unlink(slow_uitest);
    (void)unlink(slow_json);
    (void)unlink(disc_uitest);
    (void)unlink(disc_pid_file);
    (void)unlink(big_uitest);
    (void)unlink(big_json);
    (void)rmdir(empty_sys);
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

    test_backpressure_resume();
    test_slowloris_absolute_deadline();
    test_uds_peercred_and_live_dual_transport(work_dir);
    test_live_collectors_and_dev_tap_poll(work_dir);
    test_nonblocking_input_queue_and_lockscreen_preview_reset(work_dir);
    test_reverse_audio_tap_decoupled_hotpush_and_gating(work_dir);
    test_live_transport_log_stream_burst_and_video_priority(work_dir);
    test_async_ui_tree_worker_nonblocking_heartbeat_and_cancel_cleanup(work_dir);
    test_ui_tree_worker_unavailable_fails_fast_without_blocking_heartbeat(work_dir);
    test_ui_tree_connection_replacement_never_leaks_stale_result(work_dir);
    test_ui_tree_large_chunked_send_disconnect_clears_pending_residue(work_dir);
    test_ui_tree_dual_transport_routing_and_disconnect_isolation(work_dir);

    (void)rmdir(work_dir);

    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0);

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_concurrent_loop: checks=%d fail=%d fd_delta=%d\n", c, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
