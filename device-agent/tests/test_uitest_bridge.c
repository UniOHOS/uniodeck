#define _GNU_SOURCE
#include "agent_config.h"
#include "dev_tap_ingest.h"
#include "flight_ring.h"
#include "privacy_blanker.h"
#include "proto_mux.h"
#include "uitest_bridge.h"
#include "uitest_ext_proto.h"

/* Include the real pure-C11 uitest extension directly under UNIODECK_TESTING
 * so all 5 host sanitizer/fortify modes verify its RPC, gesture, text, and
 * PointerMatrix paths end-to-end over real abstract UDS sockets. */
#include "../uitest-ext/uniodeck_uitest_ext.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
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

static int connect_abstract_uds(const char *sock_name)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(sock_name);
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, sock_name, nlen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);
    if (connect(fd, (const struct sockaddr *)&addr, addrlen) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool send_ext_msg(int fd,
                         uint8_t type,
                         uint8_t flags,
                         uint64_t pts_us,
                         const uint8_t *payload,
                         size_t len)
{
    uint8_t raw[UD_EXT_HDR_SIZE];
    ud_ext_hdr_t h = {type, flags, 0u, (uint32_t)len, pts_us};
    ud_ext_encode_hdr(&h, raw);
    size_t off = 0u;
    while (off < sizeof(raw)) {
        ssize_t n = send(fd, raw + off, sizeof(raw) - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    off = 0u;
    while (off < len) {
        ssize_t n = send(fd, payload + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool recv_ext_msg(int fd, ud_ext_hdr_t *out_hdr, uint8_t *buf, size_t cap)
{
    uint8_t raw[UD_EXT_HDR_SIZE];
    size_t off = 0u;
    while (off < sizeof(raw)) {
        ssize_t n = recv(fd, raw + off, sizeof(raw) - off, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    if (!ud_ext_decode_hdr(raw, out_hdr) || out_hdr->len > cap) {
        return false;
    }
    off = 0u;
    while (off < out_hdr->len) {
        ssize_t n = recv(fd, buf + off, out_hdr->len - off, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

/* ============================================================================
 * 1. Protocol Framing & VirtualScreenOption ABI Layout Tests
 * ============================================================================ */

static void test_protocol_and_abi(void)
{
    /* Verify VirtualScreenOption ABI layout matches libdm.z.so disassembly */
    CHECK(sizeof(UdVirtualScreenOption) == 176u);
    CHECK(offsetof(UdVirtualScreenOption, name_sso) == 0u);
    CHECK(offsetof(UdVirtualScreenOption, width) == 24u);
    CHECK(offsetof(UdVirtualScreenOption, height) == 28u);
    CHECK(offsetof(UdVirtualScreenOption, density) == 32u);
    CHECK(offsetof(UdVirtualScreenOption, surface_sptr) == 40u);
    CHECK(offsetof(UdVirtualScreenOption, flags) == 48u);
    CHECK(offsetof(UdVirtualScreenOption, is_for_shot) == 52u);
    CHECK(offsetof(UdVirtualScreenOption, mission_begin) == 56u);
    CHECK(offsetof(UdVirtualScreenOption, mission_end) == 64u);
    CHECK(offsetof(UdVirtualScreenOption, mission_cap) == 72u);
    CHECK(offsetof(UdVirtualScreenOption, vs_type) == 80u);
    CHECK(offsetof(UdVirtualScreenOption, supports_focus) == 84u);
    CHECK(offsetof(UdVirtualScreenOption, supports_input) == 92u);
    CHECK(offsetof(UdVirtualScreenOption, str96) == 96u);
    CHECK(offsetof(UdVirtualScreenOption, str120) == 120u);
    CHECK(offsetof(UdVirtualScreenOption, u144) == 144u);

    CHECK(sizeof(UdUiLowLevelFunctions) == 48u);
    CHECK(sizeof(UdUiTestPort) == 32u);
    CHECK(sizeof(UdU64Vec) == 24u);

    /* Verify libc++ SSO encoding */
    UdVirtualScreenOption opt;
    memset(&opt, 0, sizeof(opt));
    ud_ext_set_sso_short(opt.name_sso, "UnioDeckVS");
    CHECK(opt.name_sso[0] == (10u << 1));
    CHECK(memcmp(opt.name_sso + 1, "UnioDeckVS", 10u) == 0);
    CHECK(opt.name_sso[11] == 0u);

    /* Wire header encode/decode + bounds reject */
    ud_ext_hdr_t h_in = {UD_EXT_MSG_VIDEO_H264, UD_EXT_VFLAG_KEYFRAME, 0x1234u,
                         65536u, 0x0123456789ABCDEFULL};
    uint8_t raw[UD_EXT_HDR_SIZE];
    ud_ext_encode_hdr(&h_in, raw);
    ud_ext_hdr_t h_out;
    CHECK(ud_ext_decode_hdr(raw, &h_out));
    CHECK(h_out.type == h_in.type);
    CHECK(h_out.flags == h_in.flags);
    CHECK(h_out.reserved == h_in.reserved);
    CHECK(h_out.len == h_in.len);
    CHECK(h_out.pts_us == h_in.pts_us);

    ud_ext_hdr_t h_bad = {UD_EXT_MSG_VIDEO_H264, 0u, 0u, UD_EXT_MAX_PAYLOAD + 1u, 0u};
    ud_ext_encode_hdr(&h_bad, raw);
    CHECK(!ud_ext_decode_hdr(raw, &h_out));

    /* START_STREAM / TOUCH / KEY / INPUT_ACK round-trips */
    ud_ext_start_stream_cmd_t sc_in = {60u, 8000000u, 50u, 1u, 0u}, sc_out;
    uint8_t sc_buf[UD_EXT_START_STREAM_LEN];
    ud_ext_encode_start_stream(&sc_in, sc_buf);
    ud_ext_decode_start_stream(sc_buf, &sc_out);
    CHECK(sc_out.target_fps == 60u && sc_out.bitrate == 8000000u &&
          sc_out.scale_pct == 50u && sc_out.prefer_h264 == 1u);

    ud_ext_touch_cmd_t tc_in = {UD_EXT_TOUCH_MOVE, 2u, 0u, 720, 1600}, tc_out;
    uint8_t tc_buf[UD_EXT_TOUCH_CMD_LEN];
    ud_ext_encode_touch(&tc_in, tc_buf);
    ud_ext_decode_touch(tc_buf, &tc_out);
    CHECK(tc_out.stage == UD_EXT_TOUCH_MOVE && tc_out.slot == 2u &&
          tc_out.x == 720 && tc_out.y == 1600);

    ud_ext_key_cmd_t kc_in = {
        UD_EXT_KEY_CLICK,
        (uint8_t)(UD_INPUT_MOD_CTRL | UD_INPUT_MOD_SHIFT),
        {0u, 0u},
        2019
    }, kc_out;
    uint8_t kc_buf[UD_EXT_KEY_CMD_LEN];
    ud_ext_encode_key(&kc_in, kc_buf);
    ud_ext_decode_key(kc_buf, &kc_out);
    CHECK(sizeof(ud_ext_key_cmd_t) == UD_EXT_KEY_CMD_LEN);
    CHECK(kc_out.action == UD_EXT_KEY_CLICK &&
          kc_out.modifiers == (uint8_t)(UD_INPUT_MOD_CTRL | UD_INPUT_MOD_SHIFT) &&
          kc_out.ohos_keycode == 2019);

    ud_ext_text_hdr_t th_in = {333, 444}, th_out;
    uint8_t th_buf[UD_EXT_TEXT_HDR_LEN];
    ud_ext_encode_text_hdr(&th_in, th_buf);
    ud_ext_decode_text_hdr(th_buf, &th_out);
    CHECK(sizeof(ud_ext_text_hdr_t) == UD_EXT_TEXT_HDR_LEN);
    CHECK(th_out.x == 333 && th_out.y == 444);
    CHECK(UD_EXT_TEXT_MAX_BYTES == 4096u && UD_EXT_TEXT_MAX_PAYLOAD == 4104u);

    /* Keycode mapping preserves special HarmonyOS dock/system codes */
    CHECK(ud_input_2a_map_keycode(1) == 1);
    CHECK(ud_input_2a_map_keycode(2) == 2);
    CHECK(ud_input_2a_map_keycode(224) == 224);
    CHECK(ud_input_2a_map_keycode(2067) == 2067);
    CHECK(ud_input_2a_map_keycode(2078) == 2078);
    CHECK(ud_input_2a_map_keycode(2800) == 2800);
    CHECK(ud_input_2a_map_keycode(2801) == 2801);
    CHECK(ud_input_2a_map_keycode(580) == 2078);
    CHECK(ud_input_2a_map_keycode(139) == 2067);

    ud_ext_input_ack_t ack_in = {42u, -7}, ack_out;
    uint8_t ack_buf[UD_EXT_INPUT_ACK_LEN];
    ud_ext_encode_input_ack(&ack_in, ack_buf);
    ud_ext_decode_input_ack(ack_buf, &ack_out);
    CHECK(ack_out.seq == 42u && ack_out.rc == -7);
}

/* ============================================================================
 * 2. Auth Reject/Accept + Frame Dispatch + Touch/Key ACK + Disconnect Release
 * ============================================================================ */

typedef struct frame_capture_sink {
    pthread_mutex_t mu;
    int jpeg_count;
    int h264_idr_count;
    int h264_p_count;
    uint8_t last_idr[64];
    size_t last_idr_len;
    bool hello_seen;
    char engine[24];
    uint32_t lw;
    uint32_t lh;
} frame_capture_sink_t;

static void test_on_frame(bool is_h264,
                          bool is_keyframe,
                          uint64_t pts_us,
                          const uint8_t *payload,
                          size_t payload_len,
                          void *user_ctx)
{
    (void)pts_us;
    frame_capture_sink_t *s = (frame_capture_sink_t *)user_ctx;
    pthread_mutex_lock(&s->mu);
    if (!is_h264) {
        s->jpeg_count++;
    } else if (is_keyframe) {
        s->h264_idr_count++;
        size_t n = (payload_len < sizeof(s->last_idr)) ? payload_len : sizeof(s->last_idr);
        memcpy(s->last_idr, payload, n);
        s->last_idr_len = n;
    } else {
        s->h264_p_count++;
    }
    pthread_mutex_unlock(&s->mu);
}

static void test_on_hello(const char *engine,
                          uint32_t vw,
                          uint32_t vh,
                          uint32_t lw,
                          uint32_t lh,
                          uint32_t fps,
                          void *user_ctx)
{
    (void)vw;
    (void)vh;
    (void)fps;
    frame_capture_sink_t *s = (frame_capture_sink_t *)user_ctx;
    pthread_mutex_lock(&s->mu);
    s->hello_seen = true;
    ud_strlcpy(s->engine, engine, sizeof(s->engine));
    s->lw = lw;
    s->lh = lh;
    pthread_mutex_unlock(&s->mu);
}

typedef struct mock_ext_arg {
    char sock_name[64];
    char secret[UD_EXT_AUTH_HEX_LEN + 1u];
    atomic_int got_start;
    atomic_int got_idr;
    atomic_int got_stop;
    atomic_int got_shutdown;
    atomic_int touch_down_x;
    atomic_int touch_cancel_seen;
    atomic_int key_seen;
    bool fail_next_key;
} mock_ext_arg_t;

static void *mock_ext_thread(void *arg)
{
    mock_ext_arg_t *m = (mock_ext_arg_t *)arg;

    /* Attack 1: Wrong 32-byte secret MUST be rejected */
    int bad1 = connect_abstract_uds(m->sock_name);
    if (bad1 >= 0) {
        const char *wrong_secret = "00000000000000000000000000000000";
        if (strcmp(wrong_secret, m->secret) == 0) {
            wrong_secret = "ffffffffffffffffffffffffffffffff";
        }
        (void)send_ext_msg(bad1, UD_EXT_MSG_AUTH, 0u, 1ULL,
                           (const uint8_t *)wrong_secret, UD_EXT_AUTH_HEX_LEN);
        uint8_t drain[16];
        (void)recv(bad1, drain, sizeof(drain), 0);
        close(bad1);
    }

    /* Attack 2: Wrong initial packet type (HELLO without AUTH) MUST be rejected */
    int bad2 = connect_abstract_uds(m->sock_name);
    if (bad2 >= 0) {
        const char *hello = "{\"engine\":\"h264_vs\"}";
        (void)send_ext_msg(bad2, UD_EXT_MSG_HELLO, 0u, 2ULL,
                           (const uint8_t *)hello, strlen(hello));
        uint8_t drain[16];
        (void)recv(bad2, drain, sizeof(drain), 0);
        close(bad2);
    }

    /* Legitimate extension connection */
    int fd = connect_abstract_uds(m->sock_name);
    if (fd < 0) {
        return NULL;
    }
    if (!send_ext_msg(fd, UD_EXT_MSG_AUTH, 0u, 10ULL,
                      (const uint8_t *)m->secret, UD_EXT_AUTH_HEX_LEN)) {
        close(fd);
        return NULL;
    }
    const char *hello = "{\"engine\":\"h264_vs\",\"w\":720,\"h\":1600,"
                        "\"logical_w\":1440,\"logical_h\":3200,\"fps\":60}";
    (void)send_ext_msg(fd, UD_EXT_MSG_HELLO, 0u, 11ULL,
                       (const uint8_t *)hello, strlen(hello));

    uint8_t buf[256];
    ud_ext_hdr_t hdr;
    while (recv_ext_msg(fd, &hdr, buf, sizeof(buf))) {
        if (hdr.type == UD_EXT_CMD_START_STREAM) {
            atomic_store(&m->got_start, 1);
            /* Send 1 initial static JPEG, then 1 H.264 IDR (SPS+PPS+IDR), then 1 P-frame */
            static const uint8_t k_jpg[6] = {0xFFu, 0xD8u, 0xFFu, 0xE0u, 0xFFu, 0xD9u};
            static const uint8_t k_idr[18] = {
                0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1E,
                0, 0, 0, 1, 0x68, 0xCE, 0, 0, 0, 1
            };
            static const uint8_t k_p[6] = {0, 0, 0, 1, 0x41, 0x9Au};
            (void)send_ext_msg(fd, UD_EXT_MSG_VIDEO_JPEG, UD_EXT_VFLAG_KEYFRAME, 1000ULL,
                               k_jpg, sizeof(k_jpg));
            (void)send_ext_msg(fd, UD_EXT_MSG_VIDEO_H264, UD_EXT_VFLAG_KEYFRAME, 2000ULL,
                               k_idr, sizeof(k_idr));
            (void)send_ext_msg(fd, UD_EXT_MSG_VIDEO_H264, 0u, 3000ULL,
                               k_p, sizeof(k_p));
        } else if (hdr.type == UD_EXT_CMD_REQ_IDR) {
            atomic_store(&m->got_idr, 1);
        } else if (hdr.type == UD_EXT_CMD_STOP_STREAM) {
            atomic_store(&m->got_stop, 1);
        } else if (hdr.type == UD_EXT_CMD_TOUCH && hdr.len == UD_EXT_TOUCH_CMD_LEN) {
            ud_ext_touch_cmd_t tc;
            ud_ext_decode_touch(buf, &tc);
            if (tc.stage == UD_EXT_TOUCH_DOWN) {
                atomic_store(&m->touch_down_x, tc.x);
            } else if (tc.stage == UD_EXT_TOUCH_CANCEL) {
                atomic_store(&m->touch_cancel_seen, 1);
            }
            if ((hdr.flags & UD_EXT_IFLAG_WANT_ACK) != 0u) {
                ud_ext_input_ack_t ack = {(uint32_t)hdr.pts_us, 0};
                uint8_t abuf[UD_EXT_INPUT_ACK_LEN];
                ud_ext_encode_input_ack(&ack, abuf);
                (void)send_ext_msg(fd, UD_EXT_MSG_INPUT_ACK, 0u, 4000ULL, abuf, sizeof(abuf));
            }
        } else if (hdr.type == UD_EXT_CMD_KEY && hdr.len == UD_EXT_KEY_CMD_LEN) {
            ud_ext_key_cmd_t kc;
            ud_ext_decode_key(buf, &kc);
            atomic_store(&m->key_seen, kc.ohos_keycode);
            int32_t rc = m->fail_next_key ? -1 : 0;
            ud_ext_input_ack_t ack = {(uint32_t)hdr.pts_us, rc};
            uint8_t abuf[UD_EXT_INPUT_ACK_LEN];
            ud_ext_encode_input_ack(&ack, abuf);
            (void)send_ext_msg(fd, UD_EXT_MSG_INPUT_ACK, 0u, 5000ULL, abuf, sizeof(abuf));
        } else if (hdr.type == UD_EXT_CMD_SHUTDOWN) {
            atomic_store(&m->got_shutdown, 1);
            break;
        }
    }
    close(fd);
    return NULL;
}

static void test_auth_dispatch_and_touch_release(void)
{
    frame_capture_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    CHECK(pthread_mutex_init(&sink.mu, NULL) == 0);

    ud_uitest_bridge_t br;
    CHECK(ud_uitest_bridge_init(&br, test_on_frame, test_on_hello, NULL, &sink) == UD_OK);
    CHECK(ud_uitest_bridge_listen_only(&br) == UD_OK);

    mock_ext_arg_t m;
    memset(&m, 0, sizeof(m));
    ud_strlcpy(m.sock_name, br.sock_name, sizeof(m.sock_name));
    ud_strlcpy(m.secret, br.auth_secret, sizeof(m.secret));
    m.fail_next_key = true;

    pthread_t mt;
    CHECK(pthread_create(&mt, NULL, mock_ext_thread, &m) == 0);
    CHECK(ud_uitest_bridge_accept_and_run(&br, 3000) == UD_OK);

    /* Both rogue connections MUST have been rejected before legitimate auth succeeded */
    pthread_mutex_lock(&br.mu);
    uint64_t rejects = br.auth_rejects;
    pthread_mutex_unlock(&br.mu);
    CHECK(rejects == 2u);
    CHECK(ud_uitest_bridge_is_available(&br));

    bool avail = false, is_h264 = false;
    char eng[24];
    uint32_t lw = 0u, lh = 0u, fps = 0u;
    ud_uitest_bridge_get_info(&br, &avail, &is_h264, eng, sizeof(eng), &lw, &lh, &fps);
    CHECK(avail && is_h264 && strcmp(eng, "h264_vs") == 0);
    CHECK(lw == 1440u && lh == 3200u && fps == 60u);

    /* Start stream and verify JPEG + H.264 IDR + H.264 P dispatch */
    CHECK(ud_uitest_bridge_start_stream(&br, 60u, 8000000u, 50u, true) == UD_OK);
    CHECK(ud_uitest_bridge_is_streaming(&br));

    for (int i = 0; i < 200; ++i) {
        pthread_mutex_lock(&sink.mu);
        bool done = (sink.jpeg_count >= 1 && sink.h264_idr_count >= 1 && sink.h264_p_count >= 1);
        pthread_mutex_unlock(&sink.mu);
        if (done) break;
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, NULL);
    }
    pthread_mutex_lock(&sink.mu);
    CHECK(sink.jpeg_count == 1);
    CHECK(sink.h264_idr_count == 1);
    CHECK(sink.h264_p_count == 1);
    CHECK(sink.last_idr_len == 18u && sink.last_idr[4] == 0x67u);
    pthread_mutex_unlock(&sink.mu);

    /* Touch DOWN with ACK + MOVE + disconnect abort_touch release */
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_DOWN, 0u, 555, 1111, true, 500) == UD_OK);
    CHECK(atomic_load(&m.touch_down_x) == 555);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_MOVE, 0u, 560, 1120, false, 0) == UD_OK);
    CHECK(ud_uitest_bridge_abort_touch(&br) == UD_OK);

    /* Key failure ACK returns UD_ERR_IO so input_worker_thread triggers uinput fallback */
    CHECK(ud_uitest_bridge_send_key(&br, UD_EXT_KEY_DOWN, 18, true, 500) == UD_ERR_IO);
    CHECK(atomic_load(&m.key_seen) == 18);

    CHECK(ud_uitest_bridge_request_idr(&br) == UD_OK);
    CHECK(ud_uitest_bridge_stop_stream(&br) == UD_OK);

    /* Wait briefly for cancel/idr/stop to arrive before shutdown */
    for (int i = 0; i < 100; ++i) {
        if (atomic_load(&m.touch_cancel_seen) != 0 &&
            atomic_load(&m.got_idr) != 0 &&
            atomic_load(&m.got_stop) != 0) {
            break;
        }
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, NULL);
    }
    CHECK(atomic_load(&m.touch_cancel_seen) == 1);
    CHECK(atomic_load(&m.got_idr) == 1);
    CHECK(atomic_load(&m.got_stop) == 1);

    ud_uitest_bridge_stop(&br);
    (void)pthread_join(mt, NULL);
    CHECK(atomic_load(&m.got_shutdown) == 1);
    CHECK(!ud_uitest_bridge_is_available(&br));

    ud_uitest_bridge_destroy(&br);
    pthread_mutex_destroy(&sink.mu);
}

/* ============================================================================
 * 3. Privacy Blanking Zero-Leak to ud_flight_ring + Live FPS Integration
 * ============================================================================ */

typedef struct privacy_mock_arg {
    char sock_name[64];
    char secret[UD_EXT_AUTH_HEX_LEN + 1u];
    atomic_int phase; /* 0=wait, 1=send_blanked_frame, 2=send_preview_frame, 3=exit */
    atomic_int phase1_sent;
    atomic_int phase2_sent;
} privacy_mock_arg_t;

static void *privacy_mock_thread(void *arg)
{
    privacy_mock_arg_t *pm = (privacy_mock_arg_t *)arg;
    int fd = connect_abstract_uds(pm->sock_name);
    if (fd < 0) {
        return NULL;
    }
    (void)send_ext_msg(fd, UD_EXT_MSG_AUTH, 0u, 1ULL,
                       (const uint8_t *)pm->secret, UD_EXT_AUTH_HEX_LEN);
    const char *hello = "{\"engine\":\"h264_vs\",\"w\":720,\"h\":1600,"
                        "\"logical_w\":1440,\"logical_h\":3200,\"fps\":60}";
    (void)send_ext_msg(fd, UD_EXT_MSG_HELLO, 0u, 2ULL,
                       (const uint8_t *)hello, strlen(hello));

    while (atomic_load(&pm->phase) < 3) {
        int ph = atomic_load(&pm->phase);
        if (ph == 1 && atomic_load(&pm->phase1_sent) == 0) {
            const uint8_t secret_frame[] = {
                0, 0, 0, 1, 0x65, 'S', 'E', 'C', 'R', 'E', 'T', '_', 'P', 'I', 'N'
            };
            (void)send_ext_msg(fd, UD_EXT_MSG_VIDEO_H264, UD_EXT_VFLAG_KEYFRAME, 10000ULL,
                               secret_frame, sizeof(secret_frame));
            atomic_store(&pm->phase1_sent, 1);
        } else if (ph == 2 && atomic_load(&pm->phase2_sent) == 0) {
            const uint8_t preview_frame[] = {
                0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88
            };
            (void)send_ext_msg(fd, UD_EXT_MSG_VIDEO_H264, UD_EXT_VFLAG_KEYFRAME, 20000ULL,
                               preview_frame, sizeof(preview_frame));
            atomic_store(&pm->phase2_sent, 1);
        }
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, NULL);
    }
    close(fd);
    return NULL;
}

static void test_privacy_zero_leak_and_sysfs(void)
{
    /* Use short relative path inside cwd ($sdir) to fit UD_MAX_PATH_SHORT (96 bytes) */
    char work_dir[64];
    (void)snprintf(work_dir, sizeof(work_dir), "ut_priv_%ld", (long)getpid());
    (void)mkdir(work_dir, 0700);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);

    ud_transport_state_t *st = (ud_transport_state_t *)calloc(1u, sizeof(*st));
    CHECK(st != NULL);
    if (st != NULL) {
        ud_status_t irc = ud_transport_init(st, &cfg);
        CHECK(irc == UD_OK);
        if (irc == UD_OK) {
            CHECK(ud_uitest_bridge_listen_only(&st->uitest_bridge) == UD_OK);

            privacy_mock_arg_t pm;
            memset(&pm, 0, sizeof(pm));
            ud_strlcpy(pm.sock_name, st->uitest_bridge.sock_name, sizeof(pm.sock_name));
            ud_strlcpy(pm.secret, st->uitest_bridge.auth_secret, sizeof(pm.secret));

            pthread_t mt;
            CHECK(pthread_create(&mt, NULL, privacy_mock_thread, &pm) == 0);
            CHECK(ud_uitest_bridge_accept_and_run(&st->uitest_bridge, 3000) == UD_OK);

            /* Enable active client + primary video + lockscreen privacy blanking */
            pthread_mutex_lock(&st->live_mu);
            st->live_has_active_client = true;
            st->video_primary_enabled = true;
            st->allow_human_lockscreen_preview = false;
            pthread_mutex_unlock(&st->live_mu);

            bool changed = false;
            uniodeck_proto_v1_PrivacyState pstate;
            CHECK(ud_privacy_update(&st->privacy, false, true, false, "lockscreen",
                                    &changed, &pstate) == UD_OK);
            CHECK(pstate.blanked);

            /* Phase 1: lockscreen frame MUST be replaced with 0-byte FLAG_PRIVACY_BLANK & 0 ring writes */
            atomic_store(&pm.phase, 1);
            ud_mux_hdr_t out_h;
            uint8_t out_p[64];
            bool got_frame = false;
            for (int i = 0; i < 200; ++i) {
                if (ud_prio_queue_pop(&st->queue, &out_h, out_p, sizeof(out_p)) == UD_OK) {
                    got_frame = true;
                    break;
                }
                struct timespec ts = {0, 5000000L};
                (void)nanosleep(&ts, NULL);
            }
            CHECK(got_frame);
            CHECK(out_h.channel_id == UD_CH_VIDEO_PRIMARY);
            CHECK(out_h.payload_len == 0u);
            CHECK((out_h.flags & UD_FLAG_PRIVACY_BLANK) != 0u);
            CHECK(ud_flight_ring_count(&st->ring) == 0u);

            /* Phase 2: enable human lockscreen preview -> passes to mux queue ONLY, STILL 0 ring writes */
            pthread_mutex_lock(&st->live_mu);
            st->allow_human_lockscreen_preview = true;
            pthread_mutex_unlock(&st->live_mu);

            atomic_store(&pm.phase, 2);
            got_frame = false;
            for (int i = 0; i < 200; ++i) {
                if (ud_prio_queue_pop(&st->queue, &out_h, out_p, sizeof(out_p)) == UD_OK) {
                    got_frame = true;
                    break;
                }
                struct timespec ts = {0, 5000000L};
                (void)nanosleep(&ts, NULL);
            }
            CHECK(got_frame);
            CHECK(out_h.channel_id == UD_CH_VIDEO_PRIMARY);
            CHECK(out_h.payload_len == 12u);
            CHECK((out_h.flags & UD_FLAG_KEYFRAME) != 0u);
            CHECK((out_h.flags & UD_FLAG_PRIVACY_BLANK) == 0u);
            CHECK(ud_flight_ring_count(&st->ring) == 0u);

            pthread_mutex_lock(&st->live_mu);
            uint16_t fps0 = st->live_fps_x10[0];
            pthread_mutex_unlock(&st->live_mu);
            CHECK(fps0 > 0u);

            atomic_store(&pm.phase, 3);
            ud_uitest_bridge_stop(&st->uitest_bridge);
            (void)pthread_join(mt, NULL);
            ud_transport_destroy(st);
        }
        free(st);
    }

    /* Screen-off backlight helper check (for KEY_POWER wake fallback) */
    char bl_dir[160], bl_file[200];
    (void)snprintf(bl_dir, sizeof(bl_dir), "%s/class", work_dir);
    (void)mkdir(bl_dir, 0700);
    (void)snprintf(bl_dir, sizeof(bl_dir), "%s/class/backlight", work_dir);
    (void)mkdir(bl_dir, 0700);
    (void)snprintf(bl_dir, sizeof(bl_dir), "%s/class/backlight/panel0-backlight", work_dir);
    (void)mkdir(bl_dir, 0700);
    (void)snprintf(bl_file, sizeof(bl_file), "%s/actual_brightness", bl_dir);

    int bfd = open(bl_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(bfd >= 0);
    if (bfd >= 0) {
        CHECK(write(bfd, "0\n", 2u) == 2);
        close(bfd);
    }
    CHECK(ud_uitest_bridge_is_screen_off(work_dir));

    bfd = open(bl_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(bfd >= 0);
    if (bfd >= 0) {
        CHECK(write(bfd, "1024\n", 5u) == 5);
        close(bfd);
    }
    CHECK(!ud_uitest_bridge_is_screen_off(work_dir));

    /* Path traversal rejection check */
    char rel[64];
    CHECK(!ud_uitest_bridge_resolve_rel_path(work_dir, "/etc/passwd", rel, sizeof(rel)));
    CHECK(!ud_uitest_bridge_resolve_rel_path(work_dir, "/data/local/tmp/../etc/passwd",
                                             rel, sizeof(rel)));

    /* Clean temp files without rm -rf */
    (void)unlink(bl_file);
    (void)rmdir(bl_dir);
    (void)snprintf(bl_dir, sizeof(bl_dir), "%s/class/backlight", work_dir);
    (void)rmdir(bl_dir);
    (void)snprintf(bl_dir, sizeof(bl_dir), "%s/class", work_dir);
    (void)rmdir(bl_dir);
    char tofu_f[160];
    (void)snprintf(tofu_f, sizeof(tofu_f), "%s/tofu_hosts.json", work_dir);
    (void)unlink(tofu_f);
    (void)rmdir(work_dir);
}

/* ============================================================================
 * 4. Real Extension callThroughMessage JSON-RPC, Gestures, UTF-8 Text & PointerMatrix
 * ============================================================================ */

#define MAX_RPC_LOG 64u
#define MAX_TOUCH_LOG 128u

typedef struct ext_touch_rec {
    int32_t stage;
    int32_t x;
    int32_t y;
    uint64_t ts_us;
} ext_touch_rec_t;

typedef struct ext_mock_env {
    pthread_mutex_t mu;
    bool mu_init;
    int create_calls;
    bool inject_busy_once;
    size_t rpc_count;
    char rpc_log[MAX_RPC_LOG][1024];
    size_t touch_count;
    ext_touch_rec_t touch_log[MAX_TOUCH_LOG];
} ext_mock_env_t;

static ext_mock_env_t g_mock_env;

static void mock_env_reset(void)
{
    pthread_mutex_lock(&g_mock_env.mu);
    g_mock_env.rpc_count = 0u;
    g_mock_env.touch_count = 0u;
    pthread_mutex_unlock(&g_mock_env.mu);
}

static UdRetCode mock_call_through(UdUiText in, UdUiRecvBuf out, bool *fatalError)
{
    if (fatalError != NULL) {
        *fatalError = false;
    }
    if (in.data == NULL || out.data == NULL || out.size == NULL || out.capacity < 32u) {
        return UD_RETCODE_FAIL;
    }

    char req[1024];
    size_t rlen = (in.size < sizeof(req) - 1u) ? in.size : (sizeof(req) - 1u);
    memcpy(req, in.data, rlen);
    req[rlen] = '\0';

    pthread_mutex_lock(&g_mock_env.mu);
    if (strstr(req, "\"Driver.create\"") != NULL) {
        if (g_mock_env.inject_busy_once) {
            g_mock_env.inject_busy_once = false;
            pthread_mutex_unlock(&g_mock_env.mu);
            return UD_RETCODE_FAIL; /* Simulate transient g_callThroughLock try_lock busy */
        }
        g_mock_env.create_calls++;
    }
    if (g_mock_env.rpc_count < MAX_RPC_LOG) {
        ud_strlcpy(g_mock_env.rpc_log[g_mock_env.rpc_count++], req,
                   sizeof(g_mock_env.rpc_log[0]));
    }
    pthread_mutex_unlock(&g_mock_env.mu);

    const char *resp = "{\"result\":null,\"exception\":null}";
    if (strstr(req, "\"Driver.create\"") != NULL) {
        resp = "{\"result\":\"Driver#0\",\"exception\":null}";
    } else if (strstr(req, "\"PointerMatrix.create\"") != NULL) {
        resp = "{\"result\":\"PointerMatrix#1\",\"exception\":null}";
    }
    size_t n = strlen(resp);
    if (n >= out.capacity) {
        n = out.capacity - 1u;
    }
    memcpy(out.data, resp, n);
    *out.size = n;
    return UD_RETCODE_SUCCESS;
}

static UdRetCode mock_atomic_touch(int32_t stage, int32_t px, int32_t py)
{
    pthread_mutex_lock(&g_mock_env.mu);
    if (g_mock_env.touch_count < MAX_TOUCH_LOG) {
        ext_touch_rec_t *r = &g_mock_env.touch_log[g_mock_env.touch_count++];
        r->stage = stage;
        r->x = px;
        r->y = py;
        r->ts_us = ud_monotonic_us();
    }
    pthread_mutex_unlock(&g_mock_env.mu);
    return UD_RETCODE_SUCCESS;
}

static UdRetCode mock_init_low_level(UdUiLowLevelFunctions *out)
{
    if (out == NULL) {
        return UD_RETCODE_FAIL;
    }
    uintptr_t sz = 0u;
    memcpy(&sz, &out->callThroughMessage, sizeof(sz));
    if (sz != sizeof(UdUiLowLevelFunctions)) {
        return UD_RETCODE_FAIL;
    }
    memset(out, 0, sizeof(*out));
    out->callThroughMessage = mock_call_through;
    out->atomicTouch = mock_atomic_touch;
    return UD_RETCODE_SUCCESS;
}

typedef struct real_ext_thread_arg {
    char sock_name[64];
    char secret[UD_EXT_AUTH_HEX_LEN + 1u];
    atomic_int init_rc;
    atomic_int run_rc;
} real_ext_thread_arg_t;

static void *real_ext_thread_fn(void *arg)
{
    real_ext_thread_arg_t *ea = (real_ext_thread_arg_t *)arg;
    UdUiTestPort port;
    memset(&port, 0, sizeof(port));
    port.initLowLevelFunctions = mock_init_low_level;
    char *argv[2] = {ea->sock_name, ea->secret};
    UdRetCode irc = UiTestExtension_OnInit(port, 2u, argv);
    atomic_store(&ea->init_rc, irc);
    if (irc != UD_RETCODE_SUCCESS) {
        return NULL;
    }
    UdRetCode rrc = UiTestExtension_OnRun();
    atomic_store(&ea->run_rc, rrc);
    return NULL;
}

static void test_ext_callthrough_rpc_gestures_text_and_multitouch(void)
{
    memset(&g_mock_env, 0, sizeof(g_mock_env));
    CHECK(pthread_mutex_init(&g_mock_env.mu, NULL) == 0);
    g_mock_env.mu_init = true;
    g_mock_env.inject_busy_once = true;

    ud_uitest_bridge_t br;
    CHECK(ud_uitest_bridge_init(&br, NULL, NULL, NULL, NULL) == UD_OK);
    CHECK(ud_uitest_bridge_listen_only(&br) == UD_OK);

    /* Text bounds check before connection */
    CHECK(ud_uitest_bridge_send_text(&br, "", 0, 0, 500) == UD_ERR_INVALID_ARG);
    char big_text[UD_EXT_TEXT_MAX_BYTES + 2u];
    memset(big_text, 'A', UD_EXT_TEXT_MAX_BYTES + 1u);
    big_text[UD_EXT_TEXT_MAX_BYTES + 1u] = '\0';
    CHECK(ud_uitest_bridge_send_text(&br, big_text, 0, 0, 500) == UD_ERR_BOUNDS);

    real_ext_thread_arg_t ea;
    memset(&ea, 0, sizeof(ea));
    ud_strlcpy(ea.sock_name, br.sock_name, sizeof(ea.sock_name));
    ud_strlcpy(ea.secret, br.auth_secret, sizeof(ea.secret));

    pthread_t eth;
    CHECK(pthread_create(&eth, NULL, real_ext_thread_fn, &ea) == 0);
    CHECK(ud_uitest_bridge_accept_and_run(&br, 3000) == UD_OK);

    /* 1. Back (2): Driver.create (with busy retry!) + Driver.pressBack, zero re-fire on UP */
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2, 0u, true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.create_calls == 1);
    CHECK(g_mock_env.rpc_count == 2u);
    CHECK(strcmp(g_mock_env.rpc_log[0],
                 "{\"api\":\"Driver.create\",\"this\":null,\"args\":[]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[1],
                 "{\"api\":\"Driver.pressBack\",\"this\":\"Driver#0\",\"args\":[]}") == 0);
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 2. Home (1) & Wake (224), zero double-fire on UP */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 1, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 1, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 224, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 224, 0u, true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.rpc_count == 2u);
    CHECK(strcmp(g_mock_env.rpc_log[0],
                 "{\"api\":\"Driver.pressHome\",\"this\":\"Driver#0\",\"args\":[]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[1],
                 "{\"api\":\"Driver.wakeUpDisplay\",\"this\":\"Driver#0\",\"args\":[]}") == 0);
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 3. Single key (2017 'A'), 1-mod (Ctrl+C), 2-mod (Ctrl+Shift+Z), 3-mod clamp, self-dedup */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2017, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2017, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2019, UD_INPUT_MOD_CTRL,
                                        true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2019, UD_INPUT_MOD_CTRL,
                                        true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2042,
                                        (uint8_t)(UD_INPUT_MOD_CTRL | UD_INPUT_MOD_SHIFT),
                                        true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2017, 0x0Fu, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2072, UD_INPUT_MOD_CTRL,
                                        true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.rpc_count == 5u);
    CHECK(strcmp(g_mock_env.rpc_log[0],
                 "{\"api\":\"Driver.triggerKey\",\"this\":\"Driver#0\",\"args\":[2017]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[1],
                 "{\"api\":\"Driver.triggerCombineKeys\",\"this\":\"Driver#0\","
                 "\"args\":[2072,2019]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[2],
                 "{\"api\":\"Driver.triggerCombineKeys\",\"this\":\"Driver#0\","
                 "\"args\":[2072,2047,2042]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[3],
                 "{\"api\":\"Driver.triggerCombineKeys\",\"this\":\"Driver#0\","
                 "\"args\":[2072,2045,2017]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[4],
                 "{\"api\":\"Driver.triggerKey\",\"this\":\"Driver#0\",\"args\":[2072]}") == 0);
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 4. Direct UTF-8 Chinese + JSON escaping via UD_EXT_CMD_TEXT (last-touch & explicit coords) */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_DOWN, 0u, 333, 444, true, 500) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_UP, 0u, 333, 444, true, 500) == UD_OK);
    CHECK(ud_uitest_bridge_send_text(&br, "\xE4\xBD\xA0\xE5\xA5\xBD\"\\A\n\t\x01",
                                     0, 0, 2000) == UD_OK);
    CHECK(ud_uitest_bridge_send_text(&br, "\xE6\xB5\x8B\xE8\xAF\x95", 500, 900, 2000) == UD_OK);
    /* Exact 4096-byte UTF-8 boundary succeeds cleanly inside cmd_payload[4608] */
    big_text[UD_EXT_TEXT_MAX_BYTES] = '\0';
    CHECK(ud_uitest_bridge_send_text(&br, big_text, 100, 200, 2000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.rpc_count == 3u);
    CHECK(strcmp(g_mock_env.rpc_log[0],
                 "{\"api\":\"Driver.inputText\",\"this\":\"Driver#0\","
                 "\"args\":[{\"x\":333,\"y\":444},\"\xE4\xBD\xA0\xE5\xA5\xBD\\\"\\\\A\\n\\t\\u0001\"]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[1],
                 "{\"api\":\"Driver.inputText\",\"this\":\"Driver#0\","
                 "\"args\":[{\"x\":500,\"y\":900},\"\xE6\xB5\x8B\xE8\xAF\x95\"]}") == 0);
    CHECK(strstr(g_mock_env.rpc_log[2], "\"api\":\"Driver.inputText\"") != NULL);
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 5. Recents gesture on 2078 AND legacy 2067 (8 steps + 260 ms pause-hold, zero re-fire on UP) */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2078, 0u, true, 1500) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2078, 0u, true, 1500) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.touch_count == 11u); /* 1 DOWN + 8 moves + 1 midpoint hold MOVE + 1 UP */
    if (g_mock_env.touch_count == 11u) {
        CHECK(g_mock_env.touch_log[0].stage == 1 &&
              g_mock_env.touch_log[0].x == 720 && g_mock_env.touch_log[0].y == 3190);
        CHECK(g_mock_env.touch_log[8].stage == 2 && g_mock_env.touch_log[8].y == 2176);
        CHECK(g_mock_env.touch_log[9].stage == 2 && g_mock_env.touch_log[9].y == 2176);
        CHECK(g_mock_env.touch_log[10].stage == 3 && g_mock_env.touch_log[10].y == 2176);
        uint64_t hold_us = g_mock_env.touch_log[10].ts_us - g_mock_env.touch_log[8].ts_us;
        CHECK(hold_us >= 200000ULL);
    }
    pthread_mutex_unlock(&g_mock_env.mu);

    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2067, 0u, true, 1500) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2067, 0u, true, 1500) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.touch_count == 11u);
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 6. Notification Shade (2800) & Control Center (2801) */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2800, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2800, 0u, true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.touch_count == 8u); /* 1 DOWN + 6 moves + 1 UP */
    if (g_mock_env.touch_count == 8u) {
        CHECK(g_mock_env.touch_log[0].x == 360 && g_mock_env.touch_log[0].y == 14);
        CHECK(g_mock_env.touch_log[7].x == 360 && g_mock_env.touch_log[7].y == 1216);
    }
    pthread_mutex_unlock(&g_mock_env.mu);

    mock_env_reset();
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_DOWN, 2801, 0u, true, 1000) == UD_OK);
    CHECK(ud_uitest_bridge_send_key_mod(&br, UD_EXT_KEY_UP, 2801, 0u, true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.touch_count == 8u);
    if (g_mock_env.touch_count == 8u) {
        CHECK(g_mock_env.touch_log[0].x == 1123 && g_mock_env.touch_log[0].y == 14);
        CHECK(g_mock_env.touch_log[7].x == 1123 && g_mock_env.touch_log[7].y == 1216);
    }
    pthread_mutex_unlock(&g_mock_env.mu);

    /* 7. Non-root 2-finger pinch -> PointerMatrix.create(2,6) + 12 setPoint + injectMultiPointerAction */
    mock_env_reset();
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_DOWN, 0u, 400, 1000, true, 500) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_DOWN, 1u, 800, 1000, true, 500) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_MOVE, 0u, 300, 1000, false, 0) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_MOVE, 1u, 900, 1000, false, 0) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_UP, 0u, 300, 1000, true, 500) == UD_OK);
    CHECK(ud_uitest_bridge_send_touch(&br, UD_EXT_TOUCH_UP, 1u, 900, 1000, true, 1000) == UD_OK);
    pthread_mutex_lock(&g_mock_env.mu);
    CHECK(g_mock_env.create_calls == 1); /* Still cached from first call! */
    CHECK(g_mock_env.rpc_count == 14u);  /* 1 create + 12 setPoint + 1 injectMultiPointerAction */
    CHECK(strcmp(g_mock_env.rpc_log[0],
                 "{\"api\":\"PointerMatrix.create\",\"this\":null,\"args\":[2,6]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[1],
                 "{\"api\":\"PointerMatrix.setPoint\",\"this\":\"PointerMatrix#1\","
                 "\"args\":[0,0,{\"x\":400,\"y\":1000}]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[6],
                 "{\"api\":\"PointerMatrix.setPoint\",\"this\":\"PointerMatrix#1\","
                 "\"args\":[0,5,{\"x\":300,\"y\":1000}]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[7],
                 "{\"api\":\"PointerMatrix.setPoint\",\"this\":\"PointerMatrix#1\","
                 "\"args\":[1,0,{\"x\":800,\"y\":1000}]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[12],
                 "{\"api\":\"PointerMatrix.setPoint\",\"this\":\"PointerMatrix#1\","
                 "\"args\":[1,5,{\"x\":900,\"y\":1000}]}") == 0);
    CHECK(strcmp(g_mock_env.rpc_log[13],
                 "{\"api\":\"Driver.injectMultiPointerAction\",\"this\":\"Driver#0\","
                 "\"args\":[\"PointerMatrix#1\"]}") == 0);
    pthread_mutex_unlock(&g_mock_env.mu);

    ud_uitest_bridge_stop(&br);
    (void)pthread_join(eth, NULL);
    CHECK(atomic_load(&ea.init_rc) == UD_RETCODE_SUCCESS);
    CHECK(atomic_load(&ea.run_rc) == UD_RETCODE_SUCCESS);
    ud_uitest_bridge_destroy(&br);
    pthread_mutex_destroy(&g_mock_env.mu);
    g_mock_env.mu_init = false;
}

/* ============================================================================
 * 5. Transport Loop: 120Hz CapabilityManifest, UTF-8 Text, Natural Zero-Fling
 *    Scroll, Non-Blocking Touch & /dev/uinput MT-B 2-Finger Pinch Routing
 * ============================================================================ */

typedef struct scroll_touch_rec {
    uint8_t stage;
    uint8_t slot;
    uint8_t flags;
    int32_t x;
    int32_t y;
    uint64_t ts_us;
} scroll_touch_rec_t;

typedef struct t5_ext_arg {
    char sock_name[64];
    char secret[UD_EXT_AUTH_HEX_LEN + 1u];
    pthread_mutex_t mu;
    size_t touch_cnt;
    scroll_touch_rec_t touches[128];
    int text_cnt;
    char last_text[128];
} t5_ext_arg_t;

static void *t5_mock_ext_thread(void *arg)
{
    t5_ext_arg_t *m = (t5_ext_arg_t *)arg;
    int fd = connect_abstract_uds(m->sock_name);
    if (fd < 0) {
        return NULL;
    }
    (void)send_ext_msg(fd, UD_EXT_MSG_AUTH, 0u, 1ULL,
                       (const uint8_t *)m->secret, UD_EXT_AUTH_HEX_LEN);
    const char *hello = "{\"engine\":\"h264_vs\",\"w\":720,\"h\":1600,"
                        "\"logical_w\":1440,\"logical_h\":3200,\"fps\":120}";
    (void)send_ext_msg(fd, UD_EXT_MSG_HELLO, 0u, 2ULL,
                       (const uint8_t *)hello, strlen(hello));

    uint8_t buf[4608];
    ud_ext_hdr_t hdr;
    while (recv_ext_msg(fd, &hdr, buf, sizeof(buf))) {
        if (hdr.type == UD_EXT_CMD_TOUCH && hdr.len == UD_EXT_TOUCH_CMD_LEN) {
            ud_ext_touch_cmd_t tc;
            ud_ext_decode_touch(buf, &tc);
            pthread_mutex_lock(&m->mu);
            if (m->touch_cnt < 128u) {
                scroll_touch_rec_t *r = &m->touches[m->touch_cnt++];
                r->stage = tc.stage;
                r->slot = tc.slot;
                r->flags = hdr.flags;
                r->x = tc.x;
                r->y = tc.y;
                r->ts_us = ud_monotonic_us();
            }
            pthread_mutex_unlock(&m->mu);
            if ((hdr.flags & UD_EXT_IFLAG_WANT_ACK) != 0u) {
                ud_ext_input_ack_t ack = {(uint32_t)hdr.pts_us, 0};
                uint8_t abuf[UD_EXT_INPUT_ACK_LEN];
                ud_ext_encode_input_ack(&ack, abuf);
                (void)send_ext_msg(fd, UD_EXT_MSG_INPUT_ACK, 0u, 10ULL, abuf, sizeof(abuf));
            }
        } else if (hdr.type == UD_EXT_CMD_TEXT && hdr.len > UD_EXT_TEXT_HDR_LEN) {
            size_t tlen = hdr.len - UD_EXT_TEXT_HDR_LEN;
            pthread_mutex_lock(&m->mu);
            m->text_cnt++;
            size_t cp = (tlen < sizeof(m->last_text) - 1u) ? tlen : (sizeof(m->last_text) - 1u);
            memcpy(m->last_text, buf + UD_EXT_TEXT_HDR_LEN, cp);
            m->last_text[cp] = '\0';
            pthread_mutex_unlock(&m->mu);
            ud_ext_input_ack_t ack = {(uint32_t)hdr.pts_us, 0};
            uint8_t abuf[UD_EXT_INPUT_ACK_LEN];
            ud_ext_encode_input_ack(&ack, abuf);
            (void)send_ext_msg(fd, UD_EXT_MSG_INPUT_ACK, 0u, 11ULL, abuf, sizeof(abuf));
        } else if (hdr.type == UD_EXT_CMD_SHUTDOWN) {
            break;
        }
    }
    close(fd);
    return NULL;
}

typedef struct t5_srv_arg {
    ud_transport_state_t *st;
    int listen_fd;
} t5_srv_arg_t;

static void *t5_server_thread(void *arg)
{
    t5_srv_arg_t *sa = (t5_srv_arg_t *)arg;
    (void)ud_transport_serve_fds(sa->st, sa->listen_fd, -1, 1);
    return NULL;
}

static bool t5_send_mux(int fd, uint8_t ch, const uint8_t *pl, size_t len, uint64_t pts)
{
    ud_mux_hdr_t h = {UD_MUX_MAGIC, UD_MUX_VERSION, ch, 0u, (uint32_t)len, pts};
    uint8_t raw[UD_MUX_HDR_SIZE];
    if (ud_mux_encode_hdr(&h, raw) != UD_OK) {
        return false;
    }
    if (send(fd, raw, sizeof(raw), MSG_NOSIGNAL) != (ssize_t)sizeof(raw)) {
        return false;
    }
    if (len > 0u && send(fd, pl, len, MSG_NOSIGNAL) != (ssize_t)len) {
        return false;
    }
    return true;
}

static bool t5_recv_control(int fd, uniodeck_proto_v1_ControlEnvelope *out)
{
    uint8_t raw[UD_MUX_HDR_SIZE];
    if (ud_transport_recv_raw_exact(fd, raw, sizeof(raw), 2000) != UD_OK) {
        return false;
    }
    ud_mux_hdr_t h;
    if (ud_mux_decode_hdr(raw, &h) != UD_OK || h.channel_id != UD_CH_CONTROL ||
        h.payload_len > UD_MAX_CONTROL_PAYLOAD) {
        return false;
    }
    uint8_t *pl = (uint8_t *)malloc(h.payload_len + 1u);
    if (pl == NULL) {
        return false;
    }
    bool ok = (ud_transport_recv_raw_exact(fd, pl, h.payload_len, 2000) == UD_OK) &&
              (ud_control_decode(pl, h.payload_len, out) == UD_OK);
    free(pl);
    return ok;
}

static void test_transport_scroll_caps_text_and_multitouch(void)
{
    char work_dir[64];
    (void)snprintf(work_dir, sizeof(work_dir), "ut_p8_%ld", (long)getpid());
    (void)mkdir(work_dir, 0700);

    ud_agent_config_t cfg;
    ud_config_init_defaults(&cfg, work_dir);
    cfg.allow_caller_uid = true;
    cfg.enable_live_collectors = false;

    ud_transport_state_t *st = (ud_transport_state_t *)calloc(1u, sizeof(*st));
    CHECK(st != NULL);
    if (st == NULL) {
        (void)rmdir(work_dir);
        return;
    }
    CHECK(ud_transport_init(st, &cfg) == UD_OK);
    CHECK(st->target_fps_primary == 120u);
    CHECK(st->max_bitrate_kbps_primary == 0u);

    CHECK(ud_uitest_bridge_listen_only(&st->uitest_bridge) == UD_OK);

    t5_ext_arg_t ext;
    memset(&ext, 0, sizeof(ext));
    CHECK(pthread_mutex_init(&ext.mu, NULL) == 0);
    ud_strlcpy(ext.sock_name, st->uitest_bridge.sock_name, sizeof(ext.sock_name));
    ud_strlcpy(ext.secret, st->uitest_bridge.auth_secret, sizeof(ext.secret));

    pthread_t ext_th;
    CHECK(pthread_create(&ext_th, NULL, t5_mock_ext_thread, &ext) == 0);
    CHECK(ud_uitest_bridge_accept_and_run(&st->uitest_bridge, 3000) == UD_OK);

    /* Start UDS transport server for 1 session so input_worker_thread runs live */
    char uds_path[96];
    (void)snprintf(uds_path, sizeof(uds_path), "%s/p8.sock", work_dir);
    int lfd = -1;
    CHECK(ud_uds_listen_0600(uds_path, 2, &lfd) == UD_OK);

    t5_srv_arg_t sa = {st, lfd};
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, t5_server_thread, &sa) == 0);

    int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(cfd >= 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    ud_strlcpy(un.sun_path, uds_path, sizeof(un.sun_path));
    CHECK(connect(cfd, (const struct sockaddr *)&un, sizeof(un)) == 0);

    /* 1. Hello -> CapabilityManifest must advertise max_fps==120 and utf8_ime==true */
    uniodeck_proto_v1_ControlEnvelope *req =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*req));
    uniodeck_proto_v1_ControlEnvelope *rep =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*rep));
    uint8_t pb_buf[UD_MAX_CONTROL_PAYLOAD];
    size_t pb_len = 0u;
    CHECK(req != NULL && rep != NULL);

    if (req != NULL && rep != NULL) {
        req->request_id = 1u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_hello_tag;
        req->payload.hello.protocol_version = UNIODECK_PROTOCOL_VERSION;
        ud_strlcpy(req->payload.hello.session_id, "p8-test", sizeof(req->payload.hello.session_id));
        CHECK(ud_control_encode(req, pb_buf, sizeof(pb_buf), &pb_len) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_CONTROL, pb_buf, pb_len, 100ULL));

        CHECK(t5_recv_control(cfd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_hello_tag);
        memset(rep, 0, sizeof(*rep));
        CHECK(t5_recv_control(cfd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_capabilities_tag);
        CHECK(rep->payload.capabilities.max_fps == 120u);
        CHECK(rep->payload.capabilities.utf8_ime == true);

        /* 2. Utf8TextCommit falls back to uitest_bridge when 2B is absent */
        memset(req, 0, sizeof(*req));
        req->request_id = 2u;
        req->which_payload = uniodeck_proto_v1_ControlEnvelope_utf8_text_commit_tag;
        ud_strlcpy(req->payload.utf8_text_commit.text, "\xE4\xBD\xA0\xE5\xA5\xBDUnioDeck",
                   sizeof(req->payload.utf8_text_commit.text));
        CHECK(ud_control_encode(req, pb_buf, sizeof(pb_buf), &pb_len) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_CONTROL, pb_buf, pb_len, 200ULL));

        memset(rep, 0, sizeof(*rep));
        CHECK(t5_recv_control(cfd, rep));
        CHECK(rep->which_payload == uniodeck_proto_v1_ControlEnvelope_utf8_text_commit_tag);
        CHECK(rep->payload.utf8_text_commit.ok == true);
        pthread_mutex_lock(&ext.mu);
        CHECK(ext.text_cnt == 1);
        CHECK(strcmp(ext.last_text, "\xE4\xBD\xA0\xE5\xA5\xBDUnioDeck") == 0);
        pthread_mutex_unlock(&ext.mu);

        /* 3. Privacy blanked still rejects Utf8TextCommit with "privacy_blanked" */
        bool pchanged = false;
        uniodeck_proto_v1_PrivacyState pstate;
        CHECK(ud_privacy_update(&st->privacy, false, true, false, "lockscreen",
                                &pchanged, &pstate) == UD_OK);
        req->request_id = 3u;
        CHECK(ud_control_encode(req, pb_buf, sizeof(pb_buf), &pb_len) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_CONTROL, pb_buf, pb_len, 300ULL));
        memset(rep, 0, sizeof(*rep));
        CHECK(t5_recv_control(cfd, rep));
        CHECK(rep->payload.utf8_text_commit.ok == false);
        CHECK(strcmp(rep->payload.utf8_text_commit.error, "privacy_blanked") == 0);
        CHECK(ud_privacy_update(&st->privacy, false, false, false, "",
                                &pchanged, &pstate) == UD_OK);
    }

    /* 4. Unlocked single-finger TOUCH_DOWN fires NON-BLOCKING (WANT_ACK == 0) */
    {
        ud_input_event_t td = {UD_INPUT_TOUCH_DOWN, 0u, 0u, 500, 800, 512, 0, 0u};
        ud_input_event_t tu = {UD_INPUT_TOUCH_UP, 0u, 0u, 500, 800, 0, 0, 0u};
        uint8_t wire[UD_INPUT_RECORD_SIZE];
        CHECK(ud_input_encode(&td, wire) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_INPUT, wire, sizeof(wire), 400ULL));
        CHECK(ud_input_encode(&tu, wire) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_INPUT, wire, sizeof(wire), 401ULL));
        for (int i = 0; i < 100; ++i) {
            pthread_mutex_lock(&ext.mu);
            size_t cnt = ext.touch_cnt;
            pthread_mutex_unlock(&ext.mu);
            if (cnt >= 2u) break;
            struct timespec ts = {0, 5000000L};
            (void)nanosleep(&ts, NULL);
        }
        pthread_mutex_lock(&ext.mu);
        CHECK(ext.touch_cnt == 2u);
        if (ext.touch_cnt >= 2u) {
            CHECK(ext.touches[0].stage == UD_EXT_TOUCH_DOWN);
            CHECK((ext.touches[0].flags & UD_EXT_IFLAG_WANT_ACK) == 0u);
            CHECK(ext.touches[1].stage == UD_EXT_TOUCH_UP);
        }
        ext.touch_cnt = 0u;
        pthread_mutex_unlock(&ext.mu);
    }

    /* 5. Natural-direction zero-fling scroll: wheel DOWN (delta_y=+100) -> finger UP (-200px) */
    {
        ud_input_event_t sc = {UD_INPUT_SCROLL, 0u, 0u, 720, 1600, 0, 100, 0u};
        uint8_t wire[UD_INPUT_RECORD_SIZE];
        CHECK(ud_input_encode(&sc, wire) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_INPUT, wire, sizeof(wire), 500ULL));
        for (int i = 0; i < 100; ++i) {
            pthread_mutex_lock(&ext.mu);
            size_t cnt = ext.touch_cnt;
            pthread_mutex_unlock(&ext.mu);
            if (cnt >= 11u) break;
            struct timespec ts = {0, 5000000L};
            (void)nanosleep(&ts, NULL);
        }
        pthread_mutex_lock(&ext.mu);
        /* 1 DOWN + 8 interpolated MOVEs + 1 stationary hold MOVE + 1 UP = 11 events */
        CHECK(ext.touch_cnt == 11u);
        if (ext.touch_cnt == 11u) {
            CHECK(ext.touches[0].stage == UD_EXT_TOUCH_DOWN &&
                  ext.touches[0].x == 720 && ext.touches[0].y == 1600);
            CHECK(ext.touches[8].stage == UD_EXT_TOUCH_MOVE &&
                  ext.touches[8].x == 720 && ext.touches[8].y == 1400);
            CHECK(ext.touches[9].stage == UD_EXT_TOUCH_MOVE &&
                  ext.touches[9].x == 720 && ext.touches[9].y == 1400);
            CHECK(ext.touches[10].stage == UD_EXT_TOUCH_UP &&
                  ext.touches[10].x == 720 && ext.touches[10].y == 1400);
            /* Settle hold between step 8 and UP must be >= 35 ms (target 45 ms) */
            CHECK((ext.touches[10].ts_us - ext.touches[8].ts_us) >= 35000ULL);
        }
        ext.touch_cnt = 0u;
        pthread_mutex_unlock(&ext.mu);
    }

    /* 6. Horizontal scroll: delta_x=+100 -> finger drags LEFT (x: 720 -> 520) */
    {
        ud_input_event_t sc = {UD_INPUT_SCROLL, 0u, 0u, 720, 1600, 100, 0, 0u};
        uint8_t wire[UD_INPUT_RECORD_SIZE];
        CHECK(ud_input_encode(&sc, wire) == UD_OK);
        CHECK(t5_send_mux(cfd, UD_CH_INPUT, wire, sizeof(wire), 600ULL));
        for (int i = 0; i < 100; ++i) {
            pthread_mutex_lock(&ext.mu);
            size_t cnt = ext.touch_cnt;
            pthread_mutex_unlock(&ext.mu);
            if (cnt >= 11u) break;
            struct timespec ts = {0, 5000000L};
            (void)nanosleep(&ts, NULL);
        }
        pthread_mutex_lock(&ext.mu);
        CHECK(ext.touch_cnt == 11u);
        if (ext.touch_cnt == 11u) {
            CHECK(ext.touches[0].x == 720 && ext.touches[0].y == 1600);
            CHECK(ext.touches[10].x == 520 && ext.touches[10].y == 1600);
        }
        ext.touch_cnt = 0u;
        pthread_mutex_unlock(&ext.mu);
    }

    /* 7. Rooted /dev/uinput MT-B 2-finger pinch routing (Ctrl+Drag slots 0 & 1 -> uinput pipe) */
    {
        int pfd[2] = {-1, -1};
        CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);
        if (pfd[0] >= 0 && pfd[1] >= 0) {
            ud_input_engine_attach_mock_fds(&st->input_engine, pfd[1], -1, 1440u, 3200u);
            CHECK(ud_input_engine_has_uinput(&st->input_engine));

            ud_input_event_t evs[4] = {
                {UD_INPUT_TOUCH_DOWN, 0u, 0u, 400, 1000, 512, 0, UD_INPUT_MOD_CTRL},
                {UD_INPUT_TOUCH_DOWN, 0u, 1u, 800, 1000, 512, 0, UD_INPUT_MOD_CTRL},
                {UD_INPUT_TOUCH_UP, 0u, 0u, 350, 1000, 0, 0, UD_INPUT_MOD_CTRL},
                {UD_INPUT_TOUCH_UP, 0u, 1u, 850, 1000, 0, 0, UD_INPUT_MOD_CTRL}
            };
            for (size_t i = 0u; i < 4u; ++i) {
                uint8_t wire[UD_INPUT_RECORD_SIZE];
                CHECK(ud_input_encode(&evs[i], wire) == UD_OK);
                CHECK(t5_send_mux(cfd, UD_CH_INPUT, wire, sizeof(wire), 700ULL + i));
            }

            bool saw_slot0 = false;
            bool saw_slot1 = false;
            for (int i = 0; i < 100; ++i) {
                struct input_event ie;
                ssize_t n = read(pfd[0], &ie, sizeof(ie));
                if (n == (ssize_t)sizeof(ie)) {
                    if (ie.type == EV_ABS && ie.code == ABS_MT_SLOT && ie.value == 0) {
                        saw_slot0 = true;
                    }
                    if (ie.type == EV_ABS && ie.code == ABS_MT_SLOT && ie.value == 1) {
                        saw_slot1 = true;
                    }
                    if (saw_slot0 && saw_slot1) break;
                } else {
                    struct timespec ts = {0, 5000000L};
                    (void)nanosleep(&ts, NULL);
                }
            }
            CHECK(saw_slot0 && saw_slot1);
            /* Confirm uitest_bridge did NOT receive the uinput-routed MT-B events */
            pthread_mutex_lock(&ext.mu);
            CHECK(ext.touch_cnt == 0u);
            pthread_mutex_unlock(&ext.mu);
            close(pfd[0]);
            /* pfd[1] is owned & closed by ud_input_engine_destroy inside ud_transport_destroy */
        }
    }

    free(req);
    free(rep);
    close(cfd);
    (void)pthread_join(srv_th, NULL);
    close(lfd);

    ud_uitest_bridge_stop(&st->uitest_bridge);
    (void)pthread_join(ext_th, NULL);
    pthread_mutex_destroy(&ext.mu);
    ud_transport_destroy(st);
    free(st);

    (void)unlink(uds_path);
    char tofu_f[160];
    (void)snprintf(tofu_f, sizeof(tofu_f), "%s/tofu_hosts.json", work_dir);
    (void)unlink(tofu_f);
    (void)rmdir(work_dir);
}

int main(void)
{
    /* TSan FD baseline warmup (first pthread_create allocates internal TSan FDs) */
    pthread_t warm;
    if (pthread_create(&warm, NULL, tsan_warmup_fn, NULL) == 0) {
        (void)pthread_join(warm, NULL);
    }

    int fd_before = count_open_fds();

    test_protocol_and_abi();
    test_auth_dispatch_and_touch_release();
    test_privacy_zero_leak_and_sysfs();
    test_ext_callthrough_rpc_gestures_text_and_multitouch();
    test_transport_scroll_caps_text_and_multitouch();

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before);

    int checks = atomic_load(&g_checks);
    int fails = atomic_load(&g_fails);
    printf("TEST_UITEST_BRIDGE checks=%d fail=%d fd_delta=%d\n",
           checks, fails, fd_after - fd_before);
    return (fails == 0) ? 0 : 1;
}
