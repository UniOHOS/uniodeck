#define _GNU_SOURCE
#include "dev_tap_ingest.h"
#include "privacy_blanker.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int main(void)
{
    ud_privacy_blanker_t pb;
    ud_prio_queue_t q;
    ud_log_collector_t lc;
    CHECK(ud_privacy_init(&pb, true) == UD_OK);
    CHECK(ud_prio_queue_init(&q) == UD_OK);
    ud_log_collector_init(&lc);

    /* Unblanked initially */
    CHECK(!ud_privacy_is_blanked(&pb));
    CHECK(ud_privacy_gate_ui_tree(&pb));
    CHECK(ud_privacy_gate_clipboard(&pb));

    /* Trigger lockscreen + FLAG_SECURE */
    bool changed = false;
    uniodeck_proto_v1_PrivacyState pstate;
    CHECK(ud_privacy_update(&pb, true, true, false, "lockscreen_pin", &changed, &pstate) == UD_OK);
    CHECK(changed && pstate.blanked && pstate.flag_secure && pstate.lockscreen_active);
    CHECK(ud_privacy_is_blanked(&pb));

    /* Emit cross-channel privacy barrier (Control PrivacyState + 0B primary & secondary video) */
    CHECK(ud_privacy_emit_blank_barrier(&pb, &q, 55u, 444444ULL, true) == UD_OK);

    ud_mux_hdr_t hdr;
    uint8_t payload[512];
    /* Highest priority first: CH_CONTROL PrivacyState */
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_CONTROL && hdr.payload_len > 0u);
    uniodeck_proto_v1_ControlEnvelope *dec =
        (uniodeck_proto_v1_ControlEnvelope *)calloc(1u, sizeof(*dec));
    CHECK(dec != NULL);
    if (dec != NULL) {
        CHECK(ud_control_decode(payload, hdr.payload_len, dec) == UD_OK);
        CHECK(dec->which_payload == uniodeck_proto_v1_ControlEnvelope_privacy_state_tag);
        CHECK(dec->payload.privacy_state.blanked);
        free(dec);
    }

    /* Primary & secondary video frames MUST have FLAG_PRIVACY_BLANK and payload_len == 0 */
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_VIDEO_PRIMARY &&
          hdr.flags == UD_FLAG_PRIVACY_BLANK && hdr.payload_len == 0u);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_VIDEO_SECONDARY &&
          hdr.flags == UD_FLAG_PRIVACY_BLANK && hdr.payload_len == 0u);

    /* Cross-channel blocks: video, UiTree, clipboard, sensitive text logs */
    ud_mux_hdr_t blank_hdr;
    CHECK(!ud_privacy_gate_video(&pb, UD_CH_VIDEO_PRIMARY, 555555ULL, false, &blank_hdr));
    CHECK(blank_hdr.payload_len == 0u && blank_hdr.flags == UD_FLAG_PRIVACY_BLANK);
    CHECK(!ud_privacy_gate_ui_tree(&pb));
    CHECK(!ud_privacy_gate_clipboard(&pb));

    const char *sens1 = "clipboard text: secret-token";
    const char *sens2 = "IME_TEXT commit pin=123456";
    const char *safe1 = "kernel thermal zone0 temp=35000";
    CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_HILOG, UD_LOG_LEVEL_INFO, 100ULL, 1000ULL,
                                sens1, strlen(sens1), &pb, NULL, &q) == UD_ERR_BLOCKED_PRIVACY);
    CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_AGENT, UD_LOG_LEVEL_INFO, 101ULL, 1001ULL,
                                sens2, strlen(sens2), &pb, NULL, &q) == UD_ERR_BLOCKED_PRIVACY);
    CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_KMSG, UD_LOG_LEVEL_WARN, 102ULL, 1002ULL,
                                safe1, strlen(safe1), &pb, NULL, &q) == UD_OK);
    CHECK(lc.suppressed_privacy_count == 2u && lc.emitted_count == 1u);

    /* Drain safe log */
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_LOGS);

    /* Unblank -> normal frames pass, but per-frame UD_TAP_FLAG_SECURE still atomically blanks */
    CHECK(ud_privacy_update(&pb, false, false, false, "", &changed, &pstate) == UD_OK);
    CHECK(changed && !pstate.blanked);
    CHECK(ud_privacy_gate_ui_tree(&pb));
    CHECK(ud_privacy_gate_clipboard(&pb));

    ud_dev_tap_ingest_t tap;
    memset(&tap, 0, sizeof(tap));
    tap.listen_fd = -1;
    tap.client_fd = -1;
    const uint8_t enc_nal[12] = {0, 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6, 7};
    ud_tap_wire_hdr_t sec_pkt = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                                 UD_TAP_FLAG_KEYFRAME | UD_TAP_FLAG_SECURE, 0u, 12u, 1440u, 8888ULL};
    CHECK(ud_dev_tap_ingest_packet(&tap, &sec_pkt, enc_nal, &pb, &q) == UD_OK);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.flags == UD_FLAG_PRIVACY_BLANK && hdr.payload_len == 0u);
    CHECK(tap.frames_blanked == 1u);

    ud_tap_wire_hdr_t clr_pkt = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                                 UD_TAP_FLAG_KEYFRAME, 0u, 12u, 1440u, 8899ULL};
    CHECK(ud_dev_tap_ingest_packet(&tap, &clr_pkt, enc_nal, &pb, &q) == UD_OK);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.flags == UD_FLAG_KEYFRAME && hdr.payload_len == 12u);
    CHECK(tap.frames_ingested == 1u);

    /* Human lockscreen preview isolation: primary live preview only, flight_ring/ui/clip/logs/secondary blocked */
    ud_flight_ring_t *fring = (ud_flight_ring_t *)calloc(1u, sizeof(*fring));
    CHECK(fring != NULL && ud_flight_ring_init(fring) == UD_OK);
    CHECK(ud_privacy_update(&pb, false, true, false, "lockscreen_active", &changed, &pstate) == UD_OK);
    CHECK(ud_privacy_is_blanked(&pb));

    /* With preview=false, primary is blocked */
    CHECK(!ud_privacy_gate_video_ex(&pb, UD_CH_VIDEO_PRIMARY, 9000ULL, false, false, &blank_hdr));
    CHECK(blank_hdr.payload_len == 0u && blank_hdr.flags == UD_FLAG_PRIVACY_BLANK);

    /* With preview=true, primary live passes, secondary STILL blocked */
    CHECK(ud_privacy_gate_video_ex(&pb, UD_CH_VIDEO_PRIMARY, 9001ULL, false, true, &blank_hdr));
    CHECK(!ud_privacy_gate_video_ex(&pb, UD_CH_VIDEO_SECONDARY, 9001ULL, false, true, &blank_hdr));
    CHECK(blank_hdr.payload_len == 0u && blank_hdr.flags == UD_FLAG_PRIVACY_BLANK);

    /* UI tree, clipboard, and sensitive logs remain 100% blocked */
    CHECK(!ud_privacy_gate_ui_tree(&pb));
    CHECK(!ud_privacy_gate_clipboard(&pb));
    CHECK(ud_log_collector_emit(&lc, UD_LOG_SRC_HILOG, UD_LOG_LEVEL_INFO, 9002ULL, 9002ULL,
                                sens1, strlen(sens1), &pb, fring, &q) == UD_ERR_BLOCKED_PRIVACY);

    /* DevTap respects allow_human_lockscreen_preview on primary ONLY, never writes flight_ring */
    ud_tap_wire_hdr_t lp_pri = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_PRI,
                                UD_TAP_FLAG_KEYFRAME, 0u, 12u, 1440u, 9010ULL};
    CHECK(ud_dev_tap_ingest_packet_ex(&tap, &lp_pri, enc_nal, &pb, true, &q) == UD_OK);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_VIDEO_PRIMARY && hdr.payload_len == 12u);

    ud_tap_wire_hdr_t lp_sec = {UD_TAP_WIRE_MAGIC, UD_TAP_STREAM_VIDEO_SEC,
                                UD_TAP_FLAG_KEYFRAME, 0u, 12u, 1920u, 9011ULL};
    CHECK(ud_dev_tap_ingest_packet_ex(&tap, &lp_sec, enc_nal, &pb, true, &q) == UD_OK);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_VIDEO_SECONDARY &&
          hdr.flags == UD_FLAG_PRIVACY_BLANK && hdr.payload_len == 0u);

    /* Zero video pixels ever enter ud_flight_ring */
    if (fring != NULL) {
        ud_mux_hdr_t vring_hdr = {UD_MUX_MAGIC, UD_MUX_VERSION, UD_CH_VIDEO_PRIMARY,
                                  UD_FLAG_KEYFRAME, 12u, 9012ULL};
        CHECK(ud_flight_ring_push(fring, &vring_hdr, enc_nal) == UD_ERR_INVALID_ARG);
        CHECK(ud_flight_ring_count(fring) == 0u);
        ud_flight_ring_destroy(fring);
        free(fring);
    }

    /* Privacy barrier with allow_primary_preview=true emits PrivacyState control without blanking primary */
    CHECK(ud_privacy_emit_blank_barrier_ex(&pb, &q, 88u, 9020ULL, true, true) == UD_OK);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_CONTROL);
    CHECK(ud_prio_queue_pop(&q, &hdr, payload, sizeof(payload)) == UD_OK);
    CHECK(hdr.channel_id == UD_CH_VIDEO_SECONDARY &&
          hdr.flags == UD_FLAG_PRIVACY_BLANK && hdr.payload_len == 0u);
    CHECK(ud_prio_queue_total_count(&q) == 0u);

    /* Unblanked per-frame SECURE still atomically blanks even if allow_preview=true */
    CHECK(ud_privacy_update(&pb, false, false, false, "", &changed, &pstate) == UD_OK);
    CHECK(!ud_privacy_gate_video_ex(&pb, UD_CH_VIDEO_PRIMARY, 9030ULL, true, true, &blank_hdr));
    CHECK(blank_hdr.payload_len == 0u && blank_hdr.flags == UD_FLAG_PRIVACY_BLANK);

    ud_prio_queue_destroy(&q);
    ud_privacy_destroy(&pb);

    /* OHOS hidumper 3704/4606 read-only privacy parser tests */
    {
        bool fsec = false, lock = false, pwd = false;
        char reason[49];

        const char *d3704_locked = " * deviceLocked  true  100\n * screenLocked  true  100\n";
        const char *d4606_lock =
            "WindowName DisplayId Pid WinId Type Mode Flag ZOrd\n"
            "SCBScreenLock13 0 4035 20 2110 1 0 2000\n"
            "Focus window: 20\n";
        ud_privacy_parse_ohos_dumps(d3704_locked, strlen(d3704_locked),
                                    d4606_lock, strlen(d4606_lock),
                                    &fsec, &lock, &pwd, reason, sizeof(reason));
        CHECK(!fsec && lock && !pwd);
        CHECK(strcmp(reason, "lockscreen_active") == 0);

        const char *d3704_unlocked = " * deviceLocked  false  100\n * screenLocked  false  100\n";
        const char *d4606_desktop =
            "WindowName DisplayId Pid WinId Type Mode Flag ZOrd\n"
            "SCBDesktop 0 2100 12 2001 1 0 100\n"
            "SCBScreenLock13 0 4035 20 2110 1 0 0\n"
            "Focus window: 12\n";
        ud_privacy_parse_ohos_dumps(d3704_unlocked, strlen(d3704_unlocked),
                                    d4606_desktop, strlen(d4606_desktop),
                                    &fsec, &lock, &pwd, reason, sizeof(reason));
        CHECK(!fsec && !lock && !pwd && reason[0] == '\0');

        const char *d4606_secure =
            "WindowName DisplayId Pid WinId Type Mode Flag ZOrd\n"
            "com.bank.app 0 5100 33 1 1 2 100\n"
            "Focus window: 33\n";
        ud_privacy_parse_ohos_dumps(d3704_unlocked, strlen(d3704_unlocked),
                                    d4606_secure, strlen(d4606_secure),
                                    &fsec, &lock, &pwd, reason, sizeof(reason));
        CHECK(fsec && !lock && !pwd);
        CHECK(strcmp(reason, "flag_secure_window") == 0);

        const char *d4606_sec_input = "WindowName: SecurityInputOverlay FLAG_SECURE\n";
        ud_privacy_parse_ohos_dumps(d3704_unlocked, strlen(d3704_unlocked),
                                    d4606_sec_input, strlen(d4606_sec_input),
                                    &fsec, &lock, &pwd, reason, sizeof(reason));
        CHECK(fsec && !lock && pwd);
        CHECK(strcmp(reason, "password_input_focused") == 0);
    }

    int c = atomic_load(&g_checks);
    int f = atomic_load(&g_fails);
    printf("test_privacy_blanker: checks=%d fail=%d\n", c, f);
    return (f == 0) ? 0 : 1;
}
