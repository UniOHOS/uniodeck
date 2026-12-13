#define _GNU_SOURCE
#include "privacy_blanker.h"
#include "capture_2a.h"
#include "monocypher.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool contains_icase(const char *haystack, size_t hay_len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0u || hay_len < nlen) {
        return false;
    }
    for (size_t i = 0; i + nlen <= hay_len; ++i) {
        size_t j = 0u;
        while (j < nlen) {
            unsigned char hc = (unsigned char)haystack[i + j];
            unsigned char nc = (unsigned char)needle[j];
            if (tolower(hc) != tolower(nc)) {
                break;
            }
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

ud_status_t ud_privacy_init(ud_privacy_blanker_t *pb, bool atomic_capable)
{
    if (pb == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(pb, 0, sizeof(*pb));
    if (pthread_mutex_init(&pb->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    pb->atomic_capable = atomic_capable;
    pb->initialized = true;
    return UD_OK;
}

void ud_privacy_destroy(ud_privacy_blanker_t *pb)
{
    if (pb == NULL || !pb->initialized) {
        return;
    }
    pthread_mutex_destroy(&pb->mu);
    pb->initialized = false;
}

ud_status_t ud_privacy_update(ud_privacy_blanker_t *pb,
                              bool flag_secure,
                              bool lockscreen_active,
                              bool password_input_focused,
                              const char *reason,
                              bool *out_changed,
                              uniodeck_proto_v1_PrivacyState *out_state)
{
    if (pb == NULL || !pb->initialized) {
        return UD_ERR_INVALID_ARG;
    }

    bool next_blanked = flag_secure || lockscreen_active || password_input_focused;

    pthread_mutex_lock(&pb->mu);
    bool changed = (pb->blanked != next_blanked) ||
                   (pb->flag_secure != flag_secure) ||
                   (pb->lockscreen_active != lockscreen_active) ||
                   (pb->password_input_focused != password_input_focused);
    if (!pb->blanked && next_blanked) {
        pb->blank_transitions++;
    }
    pb->blanked = next_blanked;
    pb->flag_secure = flag_secure;
    pb->lockscreen_active = lockscreen_active;
    pb->password_input_focused = password_input_focused;
    if (next_blanked) {
        ud_strlcpy(pb->reason,
                   (reason != NULL && reason[0] != '\0') ? reason : "privacy_active",
                   sizeof(pb->reason));
    } else {
        pb->reason[0] = '\0';
    }

    if (out_state != NULL) {
        memset(out_state, 0, sizeof(*out_state));
        out_state->blanked = pb->blanked;
        out_state->flag_secure = pb->flag_secure;
        out_state->lockscreen_active = pb->lockscreen_active;
        out_state->password_input_focused = pb->password_input_focused;
        ud_strlcpy(out_state->reason, pb->reason, sizeof(out_state->reason));
    }
    pthread_mutex_unlock(&pb->mu);

    if (out_changed != NULL) {
        *out_changed = changed;
    }
    return UD_OK;
}

bool ud_privacy_is_blanked(ud_privacy_blanker_t *pb)
{
    if (pb == NULL || !pb->initialized) {
        return false;
    }
    pthread_mutex_lock(&pb->mu);
    bool b = pb->blanked;
    pthread_mutex_unlock(&pb->mu);
    return b;
}

void ud_privacy_get_state(ud_privacy_blanker_t *pb,
                          uniodeck_proto_v1_PrivacyState *out_state)
{
    if (pb == NULL || !pb->initialized || out_state == NULL) {
        return;
    }
    memset(out_state, 0, sizeof(*out_state));
    pthread_mutex_lock(&pb->mu);
    out_state->blanked = pb->blanked;
    out_state->flag_secure = pb->flag_secure;
    out_state->lockscreen_active = pb->lockscreen_active;
    out_state->password_input_focused = pb->password_input_focused;
    ud_strlcpy(out_state->reason, pb->reason, sizeof(out_state->reason));
    pthread_mutex_unlock(&pb->mu);
}

ud_status_t ud_privacy_build_blank_frame(uint8_t video_channel_id,
                                         uint64_t pts_us,
                                         ud_mux_hdr_t *out_hdr)
{
    if (out_hdr == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (video_channel_id != UD_CH_VIDEO_PRIMARY &&
        video_channel_id != UD_CH_VIDEO_SECONDARY) {
        return UD_ERR_INVALID_ARG;
    }
    out_hdr->magic = UD_MUX_MAGIC;
    out_hdr->version = UD_MUX_VERSION;
    out_hdr->channel_id = video_channel_id;
    out_hdr->flags = UD_FLAG_PRIVACY_BLANK;
    out_hdr->payload_len = 0u; /* Zero pixel bytes transmitted */
    out_hdr->pts_us = pts_us;
    return UD_OK;
}

bool ud_privacy_gate_video_ex(ud_privacy_blanker_t *pb,
                              uint8_t video_channel_id,
                              uint64_t pts_us,
                              bool per_frame_secure,
                              bool allow_human_lockscreen_preview,
                              ud_mux_hdr_t *out_blank_hdr)
{
    if (pb == NULL || !pb->initialized) {
        if (per_frame_secure && out_blank_hdr != NULL) {
            (void)ud_privacy_build_blank_frame(video_channel_id, pts_us, out_blank_hdr);
            return false;
        }
        return !per_frame_secure;
    }

    pthread_mutex_lock(&pb->mu);
    bool should_block = false;
    if (pb->blanked) {
        /* Only primary live video may pass when human lockscreen preview is explicitly enabled */
        if (!(allow_human_lockscreen_preview && video_channel_id == UD_CH_VIDEO_PRIMARY)) {
            should_block = true;
        }
    } else if (per_frame_secure) {
        should_block = true;
    }
    if (should_block) {
        pb->blocked_video_frames++;
    }
    pthread_mutex_unlock(&pb->mu);

    if (should_block) {
        if (out_blank_hdr != NULL) {
            (void)ud_privacy_build_blank_frame(video_channel_id, pts_us, out_blank_hdr);
        }
        return false;
    }
    return true;
}

bool ud_privacy_gate_video(ud_privacy_blanker_t *pb,
                           uint8_t video_channel_id,
                           uint64_t pts_us,
                           bool per_frame_secure,
                           ud_mux_hdr_t *out_blank_hdr)
{
    return ud_privacy_gate_video_ex(pb, video_channel_id, pts_us, per_frame_secure, false,
                                    out_blank_hdr);
}

bool ud_privacy_gate_ui_tree(ud_privacy_blanker_t *pb)
{
    if (pb == NULL || !pb->initialized) {
        return true;
    }
    pthread_mutex_lock(&pb->mu);
    bool allow = !pb->blanked;
    if (!allow) {
        pb->blocked_ui_trees++;
    }
    pthread_mutex_unlock(&pb->mu);
    return allow;
}

bool ud_privacy_gate_clipboard(ud_privacy_blanker_t *pb)
{
    if (pb == NULL || !pb->initialized) {
        return true;
    }
    pthread_mutex_lock(&pb->mu);
    bool allow = !pb->blanked;
    if (!allow) {
        pb->blocked_clipboard_ops++;
    }
    pthread_mutex_unlock(&pb->mu);
    return allow;
}

bool ud_privacy_gate_log_line(ud_privacy_blanker_t *pb,
                              uint8_t source_id,
                              const char *utf8_line,
                              size_t line_len)
{
    if (pb == NULL || !pb->initialized) {
        return true;
    }
    pthread_mutex_lock(&pb->mu);
    bool blanked = pb->blanked;
    if (!blanked) {
        pthread_mutex_unlock(&pb->mu);
        return true;
    }

    bool sensitive = false;
    if (utf8_line != NULL && line_len > 0u) {
        static const char *const k_sensitive_keywords[] = {
            "clipboard",
            "pasteboard",
            "password",
            "passwd",
            "pin_code",
            "pin=",
            "ime_text",
            "utf8_text",
            "text_commit",
            "secret",
            "keyevent",
            "keystroke"
        };
        for (size_t i = 0; i < sizeof(k_sensitive_keywords) / sizeof(k_sensitive_keywords[0]); ++i) {
            if (contains_icase(utf8_line, line_len, k_sensitive_keywords[i])) {
                sensitive = true;
                break;
            }
        }
    }
    (void)source_id;

    if (sensitive) {
        pb->blocked_sensitive_logs++;
        pthread_mutex_unlock(&pb->mu);
        return false;
    }
    pthread_mutex_unlock(&pb->mu);
    return true;
}

ud_status_t ud_privacy_emit_blank_barrier_ex(ud_privacy_blanker_t *pb,
                                             ud_prio_queue_t *q,
                                             uint32_t request_id,
                                             uint64_t pts_us,
                                             bool include_secondary,
                                             bool allow_primary_preview)
{
    if (pb == NULL || !pb->initialized || q == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    uniodeck_proto_v1_ControlEnvelope env = uniodeck_proto_v1_ControlEnvelope_init_zero;
    env.request_id = request_id;
    env.which_payload = uniodeck_proto_v1_ControlEnvelope_privacy_state_tag;
    ud_privacy_get_state(pb, &env.payload.privacy_state);

    uint8_t pb_buf[256];
    size_t pb_len = 0u;
    ud_status_t st = ud_control_encode(&env, pb_buf, sizeof(pb_buf), &pb_len);
    if (st != UD_OK) {
        return st;
    }

    ud_mux_hdr_t ctrl_hdr;
    ctrl_hdr.magic = UD_MUX_MAGIC;
    ctrl_hdr.version = UD_MUX_VERSION;
    ctrl_hdr.channel_id = UD_CH_CONTROL;
    ctrl_hdr.flags = 0u;
    ctrl_hdr.payload_len = (uint32_t)pb_len;
    ctrl_hdr.pts_us = pts_us;

    st = ud_prio_queue_push(q, &ctrl_hdr, pb_buf);
    if (st != UD_OK) {
        return st;
    }

    if (env.payload.privacy_state.blanked) {
        if (!allow_primary_preview) {
            ud_mux_hdr_t blank_pri;
            st = ud_privacy_build_blank_frame(UD_CH_VIDEO_PRIMARY, pts_us, &blank_pri);
            if (st != UD_OK) {
                return st;
            }
            st = ud_prio_queue_push(q, &blank_pri, NULL);
            if (st != UD_OK) {
                return st;
            }
        }
        if (include_secondary) {
            ud_mux_hdr_t blank_sec;
            st = ud_privacy_build_blank_frame(UD_CH_VIDEO_SECONDARY, pts_us, &blank_sec);
            if (st != UD_OK) {
                return st;
            }
            st = ud_prio_queue_push(q, &blank_sec, NULL);
            if (st != UD_OK) {
                return st;
            }
        }
    }
    return UD_OK;
}

ud_status_t ud_privacy_emit_blank_barrier(ud_privacy_blanker_t *pb,
                                          ud_prio_queue_t *q,
                                          uint32_t request_id,
                                          uint64_t pts_us,
                                          bool include_secondary)
{
    return ud_privacy_emit_blank_barrier_ex(pb, q, request_id, pts_us, include_secondary, false);
}

static bool is_ascii_digits(const char *s, size_t len)
{
    if (s == NULL || len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < len; ++i) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

static bool extract_nth_token(const char *line,
                              size_t line_len,
                              size_t target_idx,
                              const char **out_tok,
                              size_t *out_len)
{
    size_t idx = 0u;
    size_t i = 0u;
    while (i < line_len) {
        while (i < line_len && isspace((unsigned char)line[i])) {
            i++;
        }
        if (i >= line_len) {
            break;
        }
        size_t start = i;
        while (i < line_len && !isspace((unsigned char)line[i])) {
            i++;
        }
        if (idx == target_idx) {
            *out_tok = line + start;
            *out_len = i - start;
            return true;
        }
        idx++;
    }
    return false;
}

typedef struct wms_row {
    char name[64];
    char win_id[24];
    uint32_t flag;
} wms_row_t;

void ud_privacy_parse_ohos_dumps(const char *dump_3704,
                                 size_t len_3704,
                                 const char *dump_4606,
                                 size_t len_4606,
                                 bool *out_flag_secure,
                                 bool *out_lockscreen,
                                 bool *out_pwd_focus,
                                 char *out_reason,
                                 size_t reason_cap)
{
    bool flag_secure = false;
    bool lockscreen = false;
    bool pwd_focus = false;

    /* 1. Parse ScreenlockService (hidumper -s 3704 -a -all) */
    if (dump_3704 != NULL && len_3704 > 0u) {
        size_t pos = 0u;
        while (pos < len_3704) {
            size_t end = pos;
            while (end < len_3704 && dump_3704[end] != '\n' && dump_3704[end] != '\r') {
                end++;
            }
            const char *line = dump_3704 + pos;
            size_t llen = end - pos;
            if (llen > 0u) {
                if ((contains_icase(line, llen, "deviceLocked") ||
                     contains_icase(line, llen, "screenLocked")) &&
                    contains_icase(line, llen, "true")) {
                    lockscreen = true;
                }
            }
            pos = end + 1u;
        }
    }

    /* 2. Parse WindowManagerService (hidumper -s 4606 -a -a) */
    if (dump_4606 != NULL && len_4606 > 0u) {
        wms_row_t *rows = (wms_row_t *)calloc(64u, sizeof(wms_row_t));
        size_t row_count = 0u;
        char focus_win_id[24];
        focus_win_id[0] = '\0';

        size_t pos = 0u;
        while (pos < len_4606) {
            size_t end = pos;
            while (end < len_4606 && dump_4606[end] != '\n' && dump_4606[end] != '\r') {
                end++;
            }
            const char *line = dump_4606 + pos;
            size_t llen = end - pos;
            if (llen > 0u) {
                if (contains_icase(line, llen, "FLAG_SECURE")) {
                    flag_secure = true;
                }
                if (contains_icase(line, llen, "SecurityInput")) {
                    pwd_focus = true;
                }

                /* Trim leading whitespace for "Focus window:" */
                size_t lstart = 0u;
                while (lstart < llen && isspace((unsigned char)line[lstart])) {
                    lstart++;
                }
                static const char k_focus_prefix[] = "Focus window:";
                size_t fplen = sizeof(k_focus_prefix) - 1u;
                if (llen - lstart >= fplen &&
                    strncasecmp(line + lstart, k_focus_prefix, fplen) == 0) {
                    const char *ftok = NULL;
                    size_t ftlen = 0u;
                    if (extract_nth_token(line + lstart + fplen,
                                          llen - lstart - fplen,
                                          0u,
                                          &ftok,
                                          &ftlen) &&
                        ftlen > 0u && ftlen < sizeof(focus_win_id)) {
                        memcpy(focus_win_id, ftok, ftlen);
                        focus_win_id[ftlen] = '\0';
                    }
                } else if (rows != NULL && row_count < 64u) {
                    /* Table row: WindowName DisplayId Pid WinId Type Mode Flag ... */
                    const char *c0 = NULL, *c1 = NULL, *c2 = NULL, *c3 = NULL, *c6 = NULL;
                    size_t l0 = 0u, l1 = 0u, l2 = 0u, l3 = 0u, l6 = 0u;
                    if (extract_nth_token(line, llen, 0u, &c0, &l0) &&
                        extract_nth_token(line, llen, 1u, &c1, &l1) &&
                        extract_nth_token(line, llen, 2u, &c2, &l2) &&
                        extract_nth_token(line, llen, 3u, &c3, &l3) &&
                        extract_nth_token(line, llen, 6u, &c6, &l6) &&
                        !(l0 == 10u && strncasecmp(c0, "WindowName", 10u) == 0) &&
                        is_ascii_digits(c1, l1) &&
                        is_ascii_digits(c2, l2) &&
                        is_ascii_digits(c3, l3)) {
                        wms_row_t *r = &rows[row_count++];
                        size_t ncopy = (l0 < sizeof(r->name) - 1u) ? l0 : (sizeof(r->name) - 1u);
                        memcpy(r->name, c0, ncopy);
                        r->name[ncopy] = '\0';
                        size_t wcopy = (l3 < sizeof(r->win_id) - 1u) ? l3 : (sizeof(r->win_id) - 1u);
                        memcpy(r->win_id, c3, wcopy);
                        r->win_id[wcopy] = '\0';
                        char fbuf[16];
                        size_t fcopy = (l6 < sizeof(fbuf) - 1u) ? l6 : (sizeof(fbuf) - 1u);
                        memcpy(fbuf, c6, fcopy);
                        fbuf[fcopy] = '\0';
                        r->flag = (uint32_t)strtoul(fbuf, NULL, 0);
                    }
                }
            }
            pos = end + 1u;
        }

        bool matched_focus = false;
        if (rows != NULL && focus_win_id[0] != '\0') {
            for (size_t i = 0u; i < row_count; ++i) {
                if (strcmp(rows[i].win_id, focus_win_id) == 0) {
                    matched_focus = true;
                    size_t nlen = strlen(rows[i].name);
                    if (contains_icase(rows[i].name, nlen, "SCBScreenLock") ||
                        contains_icase(rows[i].name, nlen, "screenlock") ||
                        contains_icase(rows[i].name, nlen, "keyguard")) {
                        lockscreen = true;
                    }
                    if (contains_icase(rows[i].name, nlen, "SecurityInput") ||
                        contains_icase(rows[i].name, nlen, "password") ||
                        contains_icase(rows[i].name, nlen, "authwidget") ||
                        contains_icase(rows[i].name, nlen, "pininput")) {
                        pwd_focus = true;
                    }
                    if ((rows[i].flag & 0x02u) != 0u ||
                        contains_icase(rows[i].name, nlen, "secure")) {
                        flag_secure = true;
                    }
                    break;
                }
            }
        }
        if (!matched_focus) {
            if (contains_icase(dump_4606, len_4606, "SCBScreenLock")) {
                lockscreen = true;
            }
        }
        if (rows != NULL) {
            crypto_wipe(rows, 64u * sizeof(wms_row_t));
            free(rows);
        }
    }

    if (out_flag_secure != NULL) {
        *out_flag_secure = flag_secure;
    }
    if (out_lockscreen != NULL) {
        *out_lockscreen = lockscreen;
    }
    if (out_pwd_focus != NULL) {
        *out_pwd_focus = pwd_focus;
    }
    if (out_reason != NULL && reason_cap > 0u) {
        if (lockscreen) {
            ud_strlcpy(out_reason, "lockscreen_active", reason_cap);
        } else if (pwd_focus) {
            ud_strlcpy(out_reason, "password_input_focused", reason_cap);
        } else if (flag_secure) {
            ud_strlcpy(out_reason, "flag_secure_window", reason_cap);
        } else {
            out_reason[0] = '\0';
        }
    }
}

ud_status_t ud_privacy_probe_ohos(bool *out_flag_secure,
                                  bool *out_lockscreen,
                                  bool *out_pwd_focus,
                                  char *out_reason,
                                  size_t reason_cap)
{
    if (out_flag_secure != NULL) {
        *out_flag_secure = false;
    }
    if (out_lockscreen != NULL) {
        *out_lockscreen = false;
    }
    if (out_pwd_focus != NULL) {
        *out_pwd_focus = false;
    }
    if (out_reason != NULL && reason_cap > 0u) {
        out_reason[0] = '\0';
    }

    if (access("/system/bin/hidumper", X_OK) != 0) {
        return UD_ERR_UNSUPPORTED;
    }

    const size_t cap_3704 = 32u * 1024u;
    const size_t cap_4606 = 64u * 1024u;
    char *buf_3704 = (char *)malloc(cap_3704);
    char *buf_4606 = (char *)malloc(cap_4606);
    if (buf_3704 == NULL || buf_4606 == NULL) {
        free(buf_3704);
        free(buf_4606);
        return UD_ERR_IO;
    }

    char bin[] = "/system/bin/hidumper";
    char flag_s[] = "-s";
    char flag_a[] = "-a";
    char sa_3704[] = "3704";
    char arg_all[] = "-all";
    char *argv_3704[] = {bin, flag_s, sa_3704, flag_a, arg_all, NULL};

    size_t len_3704 = 0u;
    ud_status_t st1 = ud_input_2a_exec_capture(bin, argv_3704, 1500, false,
                                               buf_3704, cap_3704, &len_3704);

    char sa_4606[] = "4606";
    char arg_a[] = "-a";
    char *argv_4606[] = {bin, flag_s, sa_4606, flag_a, arg_a, NULL};

    size_t len_4606 = 0u;
    ud_status_t st2 = ud_input_2a_exec_capture(bin, argv_4606, 1500, false,
                                               buf_4606, cap_4606, &len_4606);

    if (st1 == UD_OK || st2 == UD_OK) {
        ud_privacy_parse_ohos_dumps(st1 == UD_OK ? buf_3704 : NULL,
                                    st1 == UD_OK ? len_3704 : 0u,
                                    st2 == UD_OK ? buf_4606 : NULL,
                                    st2 == UD_OK ? len_4606 : 0u,
                                    out_flag_secure,
                                    out_lockscreen,
                                    out_pwd_focus,
                                    out_reason,
                                    reason_cap);
    }

    crypto_wipe(buf_3704, cap_3704);
    crypto_wipe(buf_4606, cap_4606);
    free(buf_3704);
    free(buf_4606);

    return (st1 == UD_OK || st2 == UD_OK) ? UD_OK : st1;
}
