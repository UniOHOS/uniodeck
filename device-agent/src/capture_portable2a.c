#define _GNU_SOURCE
#include "capture_2a.h"

#include "monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void ud_fps_window_init(ud_fps_window_t *win)
{
    if (win == NULL) {
        return;
    }
    memset(win, 0, sizeof(*win));
}

static void fps_window_prune(ud_fps_window_t *win, uint64_t now_us)
{
    while (win->count > 0u) {
        uint64_t oldest = win->stamps_us[win->head];
        if (now_us < oldest || (now_us - oldest) <= 1000000ULL) {
            break;
        }
        win->head = (win->head + 1u) % UD_FPS_WINDOW_CAP;
        win->count--;
    }
}

void ud_fps_window_record(ud_fps_window_t *win, uint64_t now_us)
{
    if (win == NULL) {
        return;
    }
    fps_window_prune(win, now_us);
    if (win->count >= UD_FPS_WINDOW_CAP) {
        win->head = (win->head + 1u) % UD_FPS_WINDOW_CAP;
        win->count--;
    }
    size_t idx = (win->head + win->count) % UD_FPS_WINDOW_CAP;
    win->stamps_us[idx] = now_us;
    win->count++;
}

uint16_t ud_fps_window_calc_x10(ud_fps_window_t *win, uint64_t now_us)
{
    if (win == NULL) {
        return 0u;
    }
    fps_window_prune(win, now_us);
    if (win->count == 0u) {
        return 0u;
    }
    if (win->count == 1u) {
        return 10u;
    }
    uint64_t oldest = win->stamps_us[win->head];
    size_t last_idx = (win->head + win->count - 1u) % UD_FPS_WINDOW_CAP;
    uint64_t newest = win->stamps_us[last_idx];
    uint64_t span_us = (newest > oldest) ? (newest - oldest) : 0ULL;
    if (span_us == 0ULL) {
        uint64_t v = (uint64_t)win->count * 10ULL;
        return (v > 2400ULL) ? 2400u : (uint16_t)v;
    }
    uint64_t intervals = (uint64_t)(win->count - 1u);
    uint64_t avg_iv = span_us / intervals;
    uint64_t gap = (now_us > newest) ? (now_us - newest) : 0ULL;
    uint64_t denom = (gap <= avg_iv) ? span_us : (now_us - oldest);
    if (denom == 0ULL) {
        denom = span_us;
    }
    uint64_t fps_x10 = (intervals * 10000000ULL + denom / 2ULL) / denom;
    if (fps_x10 > 2400ULL) {
        fps_x10 = 2400ULL;
    }
    return (uint16_t)fps_x10;
}

bool ud_capture_2a_parse_image_dims(const uint8_t *data,
                                    size_t len,
                                    uint32_t *out_w,
                                    uint32_t *out_h)
{
    if (data == NULL || out_w == NULL || out_h == NULL) {
        return false;
    }
    *out_w = 0u;
    *out_h = 0u;

    /* 1. PNG IHDR check */
    static const uint8_t k_png_sig[8] = {0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    if (len >= 24u && memcmp(data, k_png_sig, sizeof(k_png_sig)) == 0) {
        uint32_t chunk_len = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
                             ((uint32_t)data[10] << 8) | (uint32_t)data[11];
        if (chunk_len >= 13u &&
            data[12] == 'I' && data[13] == 'H' && data[14] == 'D' && data[15] == 'R') {
            uint32_t w = ((uint32_t)data[16] << 24) | ((uint32_t)data[17] << 16) |
                         ((uint32_t)data[18] << 8) | (uint32_t)data[19];
            uint32_t h = ((uint32_t)data[20] << 24) | ((uint32_t)data[21] << 16) |
                         ((uint32_t)data[22] << 8) | (uint32_t)data[23];
            if (w > 0u && h > 0u && w <= 16384u && h <= 16384u) {
                *out_w = w;
                *out_h = h;
                return true;
            }
        }
        return false;
    }

    /* 2. JPEG SOF0/SOF1/SOF2/SOF3 check */
    if (len >= 4u && data[0] == 0xFFu && data[1] == 0xD8u) {
        size_t pos = 2u;
        while (pos < len) {
            if (data[pos] != 0xFFu) {
                return false;
            }
            while (pos < len && data[pos] == 0xFFu) {
                pos++;
            }
            if (pos >= len) {
                break;
            }
            uint8_t marker = data[pos++];
            if (marker == 0xD9u || marker == 0xDAu) {
                break;
            }
            if (marker == 0x00u || marker == 0x01u ||
                (marker >= 0xD0u && marker <= 0xD8u)) {
                continue;
            }
            if (pos + 2u > len) {
                break;
            }
            uint16_t seg_len = ud_load16_be(data + pos);
            if (seg_len < 2u || pos + (size_t)seg_len > len) {
                break;
            }
            if (marker == 0xC0u || marker == 0xC1u ||
                marker == 0xC2u || marker == 0xC3u) {
                if (seg_len < 7u) {
                    return false;
                }
                uint32_t h = (uint32_t)ud_load16_be(data + pos + 3u);
                uint32_t w = (uint32_t)ud_load16_be(data + pos + 5u);
                if (w > 0u && h > 0u && w <= 16384u && h <= 16384u) {
                    *out_w = w;
                    *out_h = h;
                    return true;
                }
                return false;
            }
            pos += (size_t)seg_len;
        }
    }
    return false;
}

void ud_capture_2a_init(ud_capture_2a_t *cap)
{
    if (cap == NULL) {
        return;
    }
    memset(cap, 0, sizeof(*cap));
    cap->idle_fps = UD_CAP2A_IDLE_FPS;
    cap->burst_fps = UD_CAP2A_BURST_FPS;
    cap->burst_window_us = UD_CAP2A_BURST_WINDOW_US;
    cap->force_next_frame = true;
    ud_fps_window_init(&cap->fps_win);
}

uint16_t ud_capture_2a_current_fps_x10(ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap == NULL) {
        return 0u;
    }
    cap->live_fps_x10 = ud_fps_window_calc_x10(&cap->fps_win, now_us);
    return cap->live_fps_x10;
}

void ud_capture_2a_notify_interaction(ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap == NULL) {
        return;
    }
    cap->last_interaction_us = now_us;
}

void ud_capture_2a_request_idr(ud_capture_2a_t *cap)
{
    if (cap == NULL) {
        return;
    }
    cap->force_next_frame = true;
}

bool ud_capture_2a_in_burst(const ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap == NULL || cap->last_interaction_us == 0u || now_us < cap->last_interaction_us) {
        return false;
    }
    return (now_us - cap->last_interaction_us) < cap->burst_window_us;
}

uint64_t ud_capture_2a_interval_us(const ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap == NULL) {
        return 1000000ULL / UD_CAP2A_IDLE_FPS;
    }
    uint32_t fps = ud_capture_2a_in_burst(cap, now_us) ? cap->burst_fps : cap->idle_fps;
    if (fps == 0u) {
        fps = 1u;
    }
    return 1000000ULL / (uint64_t)fps;
}

bool ud_capture_2a_should_capture(const ud_capture_2a_t *cap, uint64_t now_us)
{
    if (cap == NULL) {
        return false;
    }
    if (cap->force_next_frame || cap->last_capture_us == 0u) {
        return true;
    }
    if (now_us < cap->last_capture_us) {
        return true;
    }
    uint64_t interval = ud_capture_2a_interval_us(cap, now_us);
    return (now_us - cap->last_capture_us) >= interval;
}

ud_status_t ud_capture_2a_submit_frame(ud_capture_2a_t *cap,
                                       const uint8_t *frame_data,
                                       size_t frame_len,
                                       uint64_t now_us,
                                       bool *out_should_send)
{
    if (cap == NULL || frame_data == NULL || frame_len == 0u || out_should_send == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    uint8_t digest[UD_CAP2A_HASH_LEN];
    crypto_blake2b(digest, sizeof(digest), frame_data, frame_len);

    bool is_dup = cap->has_last_hash &&
                  !cap->force_next_frame &&
                  (crypto_verify32(cap->last_hash, digest) == 0);

    cap->last_capture_us = now_us;
    ud_fps_window_record(&cap->fps_win, now_us);
    cap->live_fps_x10 = ud_fps_window_calc_x10(&cap->fps_win, now_us);
    if (is_dup) {
        cap->frames_deduped++;
        *out_should_send = false;
        return UD_OK;
    }

    memcpy(cap->last_hash, digest, sizeof(digest));
    cap->has_last_hash = true;
    cap->force_next_frame = false;
    cap->frames_captured++;
    if (ud_capture_2a_in_burst(cap, now_us)) {
        cap->frames_burst++;
    }
    *out_should_send = true;
    return UD_OK;
}

ud_status_t ud_capture_2a_exec_snapshot_display_scaled(uint8_t display_id,
                                                       const char *out_path,
                                                       uint32_t width,
                                                       uint32_t height,
                                                       int timeout_ms)
{
    if (out_path == NULL || out_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    if (access("/system/bin/snapshot_display", X_OK) != 0) {
        return UD_ERR_UNSUPPORTED;
    }
    char bin[] = "/system/bin/snapshot_display";
    char flag_i[] = "-i";
    char flag_f[] = "-f";
    char flag_w[] = "-w";
    char flag_h[] = "-h";
    char disp_str[8];
    char w_str[16];
    char h_str[16];
    (void)snprintf(disp_str, sizeof(disp_str), "%u", (unsigned)display_id);
    char path_copy[256];
    if (ud_strlcpy(path_copy, out_path, sizeof(path_copy)) >= sizeof(path_copy)) {
        return UD_ERR_BOUNDS;
    }
    if (width > 0u && height > 0u) {
        (void)snprintf(w_str, sizeof(w_str), "%u", width);
        (void)snprintf(h_str, sizeof(h_str), "%u", height);
        char *argv[] = {bin, flag_i, disp_str, flag_f, path_copy,
                        flag_w, w_str, flag_h, h_str, NULL};
        return ud_input_2a_exec_safe(bin, argv, timeout_ms);
    }
    char *argv[] = {bin, flag_i, disp_str, flag_f, path_copy, NULL};
    return ud_input_2a_exec_safe(bin, argv, timeout_ms);
}

ud_status_t ud_capture_2a_exec_snapshot_display(uint8_t display_id,
                                                const char *out_path,
                                                int timeout_ms)
{
    return ud_capture_2a_exec_snapshot_display_scaled(display_id, out_path, 0u, 0u, timeout_ms);
}

ud_status_t ud_capture_2a_exec_snapshot(const char *out_path, int timeout_ms)
{
    return ud_capture_2a_exec_snapshot_display(0u, out_path, timeout_ms);
}

static ud_status_t read_and_unlink_capture_file(const char *path,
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

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        (void)unlink(path);
        return UD_ERR_IO;
    }
    if ((uint64_t)st.st_size > (uint64_t)UD_MAX_FRAME_PAYLOAD) {
        close(fd);
        (void)unlink(path);
        return UD_ERR_BOUNDS;
    }

    size_t want = (size_t)st.st_size;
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

ud_status_t ud_capture_2a_capture_frame(ud_capture_2a_t *cap,
                                        uint8_t display_id,
                                        const char *state_dir,
                                        uint64_t now_us,
                                        uint8_t **out_buf,
                                        size_t *out_len,
                                        bool *out_should_send)
{
    if (cap == NULL || state_dir == NULL || state_dir[0] == '\0' ||
        out_buf == NULL || out_len == NULL || out_should_send == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    *out_buf = NULL;
    *out_len = 0u;
    *out_should_send = false;

    char jpeg_path[256];
    char png_path[256];
    int nj = snprintf(jpeg_path, sizeof(jpeg_path), "%s/cap_d%u.jpeg",
                      state_dir, (unsigned)display_id);
    int np = snprintf(png_path, sizeof(png_path), "%s/cap_d%u.png",
                      state_dir, (unsigned)display_id);
    if (nj < 0 || (size_t)nj >= sizeof(jpeg_path) ||
        np < 0 || (size_t)np >= sizeof(png_path)) {
        return UD_ERR_BOUNDS;
    }

    uint8_t *buf = NULL;
    size_t len = 0u;
    ud_status_t st = UD_ERR_IO;

    /*
     * First frame captures at native full resolution so JPEG/PNG headers reveal
     * true logical display dimensions (e.g. 1440x3200). Subsequent frames use
     * half-resolution fast preview (-w/-h) unless latched scale_unsupported.
     */
    bool have_native = (cap->native_width > 0u && cap->native_height > 0u);
    uint32_t half_w = have_native ? ((cap->native_width / 2u) & ~1u) : 0u;
    uint32_t half_h = have_native ? ((cap->native_height / 2u) & ~1u) : 0u;
    bool try_scaled = have_native && !cap->scale_unsupported &&
                      half_w >= 320u && half_h >= 320u;

    if (try_scaled) {
        (void)unlink(jpeg_path);
        st = ud_capture_2a_exec_snapshot_display_scaled(display_id, jpeg_path,
                                                        half_w, half_h, 3000);
        if (st == UD_ERR_UNSUPPORTED) {
            return UD_ERR_UNSUPPORTED;
        }
        if (st == UD_OK) {
            st = read_and_unlink_capture_file(jpeg_path, &buf, &len);
        } else {
            (void)unlink(jpeg_path);
            cap->scale_unsupported = true;
        }
        if (buf == NULL && !cap->scale_unsupported) {
            cap->scale_unsupported = true;
        }
    }

    if (buf == NULL) {
        /* Full-resolution capture: compact JPEG first, then automatic PNG fallback */
        (void)unlink(jpeg_path);
        st = ud_capture_2a_exec_snapshot_display(display_id, jpeg_path, 3000);
        if (st == UD_ERR_UNSUPPORTED) {
            return UD_ERR_UNSUPPORTED;
        }
        if (st == UD_OK) {
            st = read_and_unlink_capture_file(jpeg_path, &buf, &len);
        } else {
            (void)unlink(jpeg_path);
        }

        if (buf == NULL) {
            (void)unlink(png_path);
            st = ud_capture_2a_exec_snapshot_display(display_id, png_path, 3000);
            if (st == UD_OK) {
                st = read_and_unlink_capture_file(png_path, &buf, &len);
            } else {
                (void)unlink(png_path);
            }
        }

        if (buf != NULL && len > 0u && !have_native) {
            uint32_t det_w = 0u, det_h = 0u;
            if (ud_capture_2a_parse_image_dims(buf, len, &det_w, &det_h)) {
                cap->native_width = det_w;
                cap->native_height = det_h;
            }
        }
    }

    if (buf == NULL || len == 0u) {
        return (st != UD_OK) ? st : UD_ERR_IO;
    }

    bool should_send = false;
    st = ud_capture_2a_submit_frame(cap, buf, len, now_us, &should_send);
    if (st != UD_OK || !should_send) {
        crypto_wipe(buf, len);
        free(buf);
        *out_should_send = false;
        return st;
    }

    *out_buf = buf;
    *out_len = len;
    *out_should_send = true;
    return UD_OK;
}
