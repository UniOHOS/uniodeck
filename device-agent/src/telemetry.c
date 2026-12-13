#define _GNU_SOURCE
#include "dev_tap_ingest.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool read_sysfs_i64(const char *root, const char *rel_path, int64_t *out_val)
{
    char full_path[256];
    int n = snprintf(full_path, sizeof(full_path), "%s/%s", root, rel_path);
    if (n < 0 || (size_t)n >= sizeof(full_path)) {
        return false;
    }

    int fd = open(full_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[64];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (r <= 0) {
        return false;
    }
    buf[r] = '\0';
    char *endp = NULL;
    long long v = strtoll(buf, &endp, 10);
    if (endp == buf) {
        return false;
    }
    *out_val = (int64_t)v;
    return true;
}

uint16_t ud_telemetry_normalize_brightness(int64_t raw_brightness, int64_t max_brightness)
{
    if (raw_brightness <= 0) {
        return 0u;
    }
    if (max_brightness <= 0) {
        if (raw_brightness >= 4095) {
            return 4095u;
        }
        return (uint16_t)raw_brightness;
    }
    if (raw_brightness >= max_brightness) {
        return 4095u;
    }
    uint64_t scaled = ((uint64_t)raw_brightness * 4095ULL) / (uint64_t)max_brightness;
    if (scaled == 0ULL) {
        return 1u;
    }
    if (scaled > 4095ULL) {
        return 4095u;
    }
    return (uint16_t)scaled;
}

void ud_telemetry_sampler_init(ud_telemetry_sampler_t *s)
{
    if (s == NULL) {
        return;
    }
    memset(s, 0, sizeof(*s));
}

void ud_telemetry_sampler_set_override(ud_telemetry_sampler_t *s, const ud_telemetry_t *val)
{
    if (s == NULL || val == NULL) {
        return;
    }
    s->override_val = *val;
    s->override_enabled = true;
}

void ud_telemetry_sampler_set_sysfs_root(ud_telemetry_sampler_t *s, const char *sysfs_root)
{
    if (s == NULL) {
        return;
    }
    if (sysfs_root == NULL || sysfs_root[0] == '\0') {
        s->sysfs_root[0] = '\0';
        return;
    }
    ud_strlcpy(s->sysfs_root, sysfs_root, sizeof(s->sysfs_root));
}

void ud_telemetry_sampler_set_live_fps(ud_telemetry_sampler_t *s,
                                       uint16_t fps_x10_primary,
                                       uint16_t fps_x10_secondary)
{
    if (s == NULL) {
        return;
    }
    s->live_fps_x10_primary = fps_x10_primary;
    s->live_fps_x10_secondary = fps_x10_secondary;
}

ud_status_t ud_telemetry_sampler_poll(ud_telemetry_sampler_t *s,
                                      uint64_t now_us,
                                      uint32_t dropped_frames_total,
                                      ud_telemetry_t *out_snap,
                                      bool *out_should_emit,
                                      bool *out_immediate_dpms_bri)
{
    if (s == NULL || out_snap == NULL || out_should_emit == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    ud_telemetry_t cur;
    memset(&cur, 0, sizeof(cur));

    if (s->override_enabled) {
        cur = s->override_val;
        cur.fps_x10_primary = s->live_fps_x10_primary;
        cur.fps_x10_secondary = s->live_fps_x10_secondary;
        cur.dropped_frames_total = dropped_frames_total;
        cur.reserved0 = 0u;
    } else {
        const char *root = (s->sysfs_root[0] != '\0') ? s->sysfs_root : "/sys";
        int64_t v = 0;

        if (read_sysfs_i64(root, "class/power_supply/battery/voltage_now", &v) && v > 0) {
            int64_t mv = (v > 100000) ? (v / 1000) : v;
            cur.battery_mv = (mv > (int64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)mv;
        }
        if (read_sysfs_i64(root, "class/power_supply/battery/current_now", &v)) {
            if (v > (int64_t)INT32_MAX) {
                cur.current_ua = INT32_MAX;
            } else if (v < (int64_t)INT32_MIN) {
                cur.current_ua = INT32_MIN;
            } else {
                cur.current_ua = (int32_t)v;
            }
        }
        if (read_sysfs_i64(root, "class/power_supply/battery/temp", &v)) {
            if (v > (int64_t)INT16_MAX) {
                cur.temp_decidegc = INT16_MAX;
            } else if (v < (int64_t)INT16_MIN) {
                cur.temp_decidegc = INT16_MIN;
            } else {
                cur.temp_decidegc = (int16_t)v;
            }
        }
        if (read_sysfs_i64(root, "class/power_supply/battery/capacity", &v) && v >= 0) {
            cur.soc_pct = (v > 100) ? 100u : (uint8_t)v;
        }

        int64_t max_bri = 4095;
        if (read_sysfs_i64(root, "class/backlight/panel0-backlight/max_brightness", &v) && v > 0) {
            max_bri = v;
        }
        int64_t raw_bri = 0;
        bool has_bri = read_sysfs_i64(root, "class/backlight/panel0-backlight/actual_brightness", &raw_bri);
        if (!has_bri) {
            has_bri = read_sysfs_i64(root, "class/backlight/panel0-backlight/brightness", &raw_bri);
        }
        if (has_bri && raw_bri >= 0) {
            cur.brightness_primary = ud_telemetry_normalize_brightness(raw_bri, max_bri);
            cur.dpms_flags = (raw_bri > 0) ? 0x01u : 0x00u;
        }

        if (read_sysfs_i64(root, "class/power_supply/usb/voltage_now", &v) && v > 0) {
            int64_t mv = (v > 100000) ? (v / 1000) : v;
            cur.pd_mv = (mv > (int64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)mv;
        }
        if (read_sysfs_i64(root, "class/power_supply/usb/current_now", &v)) {
            uint64_t abs_ua = (v < 0) ? ((uint64_t)(-(v + 1)) + 1ULL) : (uint64_t)v;
            uint64_t ma = abs_ua / 1000ULL;
            cur.pd_ma = (ma > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)ma;
        }

        cur.fps_x10_primary = s->live_fps_x10_primary;
        cur.fps_x10_secondary = s->live_fps_x10_secondary;
        cur.dropped_frames_total = dropped_frames_total;
        cur.reserved0 = 0u;
    }

    bool dpms_bri_changed = (!s->has_last) ||
                            (cur.dpms_flags != s->last.dpms_flags) ||
                            (cur.brightness_primary != s->last.brightness_primary);
    bool periodic_due = (!s->has_last) ||
                        (now_us >= s->last_emit_us && (now_us - s->last_emit_us) >= 1000000ULL);

    *out_snap = cur;
    *out_should_emit = dpms_bri_changed || periodic_due;
    if (out_immediate_dpms_bri != NULL) {
        *out_immediate_dpms_bri = dpms_bri_changed;
    }

    if (*out_should_emit) {
        s->last = cur;
        s->has_last = true;
        s->last_emit_us = now_us;
    }
    return UD_OK;
}
