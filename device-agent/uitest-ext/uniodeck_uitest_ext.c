#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* ============================================================================
 * UnioDeck Pure-C11 OHOS NDK uitest Extension (libuniodeck_uitest_ext.so)
 *
 * Capabilities:
 *   - Engine A (Primary): Up to 120 FPS hardware H.264 via libdm.z.so VirtualScreen
 *     + official NDK OH_VideoEncoder (libnative_media_venc.so), Baseline
 *     profile (num_reorder_frames=0), cached SPS/PPS prepended onto every IDR,
 *     500 ms keyframe interval for fast resync.
 *   - Engine B (Automatic Fallback): In-process zero-fork copyScreen JPEG
 *     streaming when VirtualScreen or OH_VideoEncoder is unavailable.
 *   - Real-Time Input (<0.5 ms): uitest atomicTouch(1/2/3, x, y), in-process
 *     callThroughMessage JSON-RPC (pressBack/pressHome/wakeUpDisplay/triggerKey/
 *     triggerCombineKeys/inputText/PointerMatrix), smooth synthetic gestures,
 *     and OH_Input_InjectKeyEvent fallback.
 *   - Zero libc++_shared.so dependency: DT_NEEDED contains ONLY libc.so; all
 *     system/NDK libraries are resolved lazily via dlopen(RTLD_NOLOAD|RTLD_LAZY).
 * ============================================================================ */

#include "uitest_ext_proto.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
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
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __OHOS__
#include <multimedia/player_framework/native_avbuffer_info.h>
#include <multimedia/player_framework/native_avcodec_base.h>
#endif

/* ============================================================================
 * Local NDK C-API ABI Mirror Types (100% pure C11, zero link-time deps)
 * ============================================================================ */

typedef struct UdAvCodecBufferAttr {
    int64_t pts;
    int32_t size;
    int32_t offset;
    uint32_t flags;
} UdAvCodecBufferAttr;

typedef void (*UdAvOnErrorFn)(void *codec, int32_t errorCode, void *userData);
typedef void (*UdAvOnStreamChangedFn)(void *codec, void *format, void *userData);
typedef void (*UdAvOnNeedInputBufFn)(void *codec, uint32_t index, void *buffer, void *userData);
typedef void (*UdAvOnNewOutputBufFn)(void *codec, uint32_t index, void *buffer, void *userData);

typedef struct UdAvCodecCallback {
    UdAvOnErrorFn onError;
    UdAvOnStreamChangedFn onStreamChanged;
    UdAvOnNeedInputBufFn onNeedInputBuffer;
    UdAvOnNewOutputBufFn onNewOutputBuffer;
} UdAvCodecCallback;

#ifdef __OHOS__
_Static_assert(sizeof(UdAvCodecBufferAttr) == sizeof(OH_AVCodecBufferAttr),
               "UdAvCodecBufferAttr size mismatch with OHOS NDK");
_Static_assert(sizeof(UdAvCodecCallback) == sizeof(OH_AVCodecCallback),
               "UdAvCodecCallback size mismatch with OHOS NDK");
#endif

/* OH_AVCodecBufferFlags */
#define UD_AV_FLAG_EOS        (1u << 0)
#define UD_AV_FLAG_SYNC_FRAME (1u << 1)
#define UD_AV_FLAG_CODEC_DATA (1u << 3)

/* OH_AVPixelFormat / OH_AVCProfile / OH_BitrateMode */
#define UD_AV_PIXFMT_SURFACE  4
#define UD_AVC_PROFILE_BASE   0
#define UD_BITRATE_MODE_CBR   0
#define UD_BITRATE_MODE_VBR   1

/* Input_KeyEventAction */
#define UD_OHOS_KEY_ACTION_DOWN 1
#define UD_OHOS_KEY_ACTION_UP   2

/* Dynamic function pointer types */
typedef void *(*pfn_venc_create_mime)(const char *mime);
typedef int32_t (*pfn_venc_reg_cb)(void *codec, UdAvCodecCallback cb, void *user_data);
typedef int32_t (*pfn_venc_configure)(void *codec, void *fmt);
typedef int32_t (*pfn_venc_get_surface)(void *codec, void **out_win);
typedef int32_t (*pfn_venc_prepare)(void *codec);
typedef int32_t (*pfn_venc_start)(void *codec);
typedef int32_t (*pfn_venc_stop)(void *codec);
typedef int32_t (*pfn_venc_destroy)(void *codec);
typedef int32_t (*pfn_venc_free_out)(void *codec, uint32_t index);
typedef int32_t (*pfn_venc_set_param)(void *codec, void *fmt);

typedef void *(*pfn_avfmt_create)(void);
typedef void (*pfn_avfmt_destroy)(void *fmt);
typedef bool (*pfn_avfmt_set_i32)(void *fmt, const char *key, int32_t val);
typedef bool (*pfn_avfmt_set_i64)(void *fmt, const char *key, int64_t val);
typedef bool (*pfn_avfmt_set_f64)(void *fmt, const char *key, double val);

typedef uint8_t *(*pfn_avbuf_get_addr)(void *buf);
typedef int32_t (*pfn_avbuf_get_attr)(void *buf, UdAvCodecBufferAttr *attr);

typedef void (*pfn_natwin_destroy)(void *win);

typedef int32_t (*pfn_dm_get_u64)(uint64_t *out);
typedef int32_t (*pfn_dm_get_i32)(int32_t *out);
typedef int32_t (*pfn_dm_get_u32)(uint32_t *out);
typedef int32_t (*pfn_dm_get_f32)(float *out);

typedef void *(*pfn_input_create_key)(void);
typedef void (*pfn_input_destroy_key)(void **ev);
typedef void (*pfn_input_set_key_i32)(void *ev, int32_t val);
typedef void (*pfn_input_set_key_i64)(void *ev, int64_t val);
typedef int32_t (*pfn_input_inject_key)(const void *ev);

typedef void *(*pfn_sm_get_instance)(void);
typedef uint64_t (*pfn_sm_create_vs)(void *mgr, const UdVirtualScreenOption *opt);
typedef int32_t (*pfn_sm_make_mirror)(void *mgr, uint64_t main_id,
                                      const UdU64Vec *mirror_ids, uint64_t *group_id);
typedef int32_t (*pfn_sm_stop_mirror)(void *mgr, const UdU64Vec *mirror_ids);
typedef int32_t (*pfn_sm_destroy_vs)(void *mgr, uint64_t screen_id, bool is_third_party);
typedef int32_t (*pfn_sm_set_fps)(void *mgr, uint64_t screen_id, uint32_t refresh_interval);

typedef void (*pfn_refbase_ref)(void *obj, const void *id);

#define RESOLVE_FN(lib, sym_name, dst)                     \
    do {                                                   \
        void *_sym = dlsym((lib), (sym_name));             \
        if (_sym != NULL) {                                \
            memcpy(&(dst), &_sym, sizeof(dst));            \
        }                                                  \
    } while (0)

typedef struct ud_dyn_apis {
    bool loaded;

    /* AVCodec / VEnc */
    bool venc_ok;
    pfn_venc_create_mime venc_create_mime;
    pfn_venc_reg_cb venc_reg_cb;
    pfn_venc_configure venc_configure;
    pfn_venc_get_surface venc_get_surface;
    pfn_venc_prepare venc_prepare;
    pfn_venc_start venc_start;
    pfn_venc_stop venc_stop;
    pfn_venc_destroy venc_destroy;
    pfn_venc_free_out venc_free_out;
    pfn_venc_set_param venc_set_param;

    pfn_avfmt_create avfmt_create;
    pfn_avfmt_destroy avfmt_destroy;
    pfn_avfmt_set_i32 avfmt_set_i32;
    pfn_avfmt_set_i64 avfmt_set_i64;
    pfn_avfmt_set_f64 avfmt_set_f64;

    pfn_avbuf_get_addr avbuf_get_addr;
    pfn_avbuf_get_attr avbuf_get_attr;
    pfn_natwin_destroy natwin_destroy;

    const char *mime_avc;
    const char *key_width;
    const char *key_height;
    const char *key_pixfmt;
    const char *key_fps;
    const char *key_bitrate;
    const char *key_bitrate_mode;
    const char *key_profile;
    const char *key_i_interval;
    const char *key_req_idr;
    const char *key_repeat_hdr;

    /* ScreenManager (libdm.z.so) + RefBase */
    bool vs_ok;
    pfn_sm_get_instance sm_get_instance;
    pfn_sm_create_vs sm_create_vs;
    pfn_sm_make_mirror sm_make_mirror;
    pfn_sm_stop_mirror sm_stop_mirror;
    pfn_sm_destroy_vs sm_destroy_vs;
    pfn_sm_set_fps sm_set_fps;
    pfn_refbase_ref ref_inc;
    pfn_refbase_ref ref_dec;

    /* NativeDisplayManager */
    pfn_dm_get_u64 dm_get_id;
    pfn_dm_get_i32 dm_get_w;
    pfn_dm_get_i32 dm_get_h;
    pfn_dm_get_f32 dm_get_density;
    pfn_dm_get_u32 dm_get_hz;

    /* OH_Input */
    bool input_ok;
    pfn_input_create_key input_create_key;
    pfn_input_destroy_key input_destroy_key;
    pfn_input_set_key_i32 input_set_action;
    pfn_input_set_key_i32 input_set_code;
    pfn_input_set_key_i64 input_set_time;
    pfn_input_inject_key input_inject_key;
} ud_dyn_apis_t;

typedef enum ud_stream_engine {
    UD_ENGINE_NONE = 0,
    UD_ENGINE_H264_VS = 1,
    UD_ENGINE_COPYSCREEN = 2
} ud_stream_engine_t;

typedef struct ud_ext_state {
    UdUiTestPort port;
    UdUiLowLevelFunctions low;
    bool low_ready;

    char sock_name[64];
    char auth_hex[UD_EXT_AUTH_HEX_LEN + 1u];
    int sock_fd;

    pthread_mutex_t tx_mu;
    pthread_mutex_t csd_mu;
    pthread_mutex_t call_mu;
    bool sync_init;

    /* Cached uitest Driver handle (protected by call_mu) */
    char driver_ref[64];

    atomic_int stop_requested;
    atomic_int streaming_active;
    atomic_int copy_mode; /* 0 = off, 2 = continuous Engine B fallback */
    atomic_int encoder_errored;

    ud_dyn_apis_t api;
    ud_stream_engine_t active_engine;
    bool copyscreen_started;

    /* Engine A active handles */
    void *codec;
    void *native_win;
    void *sm_mgr;
    uint64_t main_display_id;
    uint64_t vs_id;
    uint64_t mirror_group_id;
    bool vs_mirrored;

    /* Display & stream geometry */
    uint32_t logical_w;
    uint32_t logical_h;
    float display_density;
    uint32_t display_hz;
    uint32_t enc_w;
    uint32_t enc_h;
    uint32_t target_fps;

    /* SPS/PPS cache (protected by csd_mu) */
    uint8_t csd_buf[4096];
    size_t csd_len;

    /* Reusable merge buffer for SPS/PPS + IDR (protected by tx_mu) */
    uint8_t *idr_merge_buf;
    size_t idr_merge_cap;

    /* Active touch tracking for safe release on CANCEL / disconnect / shutdown */
    bool touch_down;
    int32_t last_touch_x;
    int32_t last_touch_y;

    /* Non-root 2-finger multi-touch accumulator (PointerMatrix fallback) */
    bool mt_mode;
    uint8_t mt_active_mask;
    bool mt_seen[2];
    int32_t mt_start_x[2];
    int32_t mt_start_y[2];
    int32_t mt_end_x[2];
    int32_t mt_end_y[2];
} ud_ext_state_t;

static ud_ext_state_t g_ext;

/* ============================================================================
 * Utilities
 * ============================================================================ */

static uint64_t ext_monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static void ext_sleep_ms(uint32_t ms)
{
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    struct timespec rem;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static void ext_secure_wipe(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0u) {
        return;
    }
    volatile uint8_t *vp = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        vp[i] = 0u;
    }
}

static size_t ext_strlcpy(char *dst, const char *src, size_t cap)
{
    if (dst == NULL || cap == 0u) {
        return 0u;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0u;
    }
    size_t i = 0u;
    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    while (src[i] != '\0') {
        i++;
    }
    return i;
}

#ifndef UNIODECK_TESTING
static void *load_lib_safe(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return NULL;
    }
    void *h = dlopen(name, RTLD_LAZY | RTLD_NOLOAD);
    if (h != NULL) {
        return h;
    }
    /* Search standard OHOS system/NDK directories first to avoid musl default-ns ENOENT */
    static const char *const k_dirs[] = {
        "/system/lib64/",
        "/system/lib64/ndk/",
        "/system/lib64/chipset-sdk-sp/",
        "/system/lib64/platformsdk/",
        "/system/lib64/chipset-pub-sdk/",
    };
    if (name[0] != '/') {
        for (size_t i = 0u; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
            char path[256];
            int n = snprintf(path, sizeof(path), "%s%s", k_dirs[i], name);
            if (n > 0 && (size_t)n < sizeof(path) && access(path, R_OK) == 0) {
                h = dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
                if (h != NULL) {
                    return h;
                }
                h = dlopen(path, RTLD_LAZY);
                if (h != NULL) {
                    return h;
                }
            }
        }
    }
    return dlopen(name, RTLD_LAZY);
}

static const char *resolve_cstr_sym(void *lib, const char *sym_name, const char *fallback)
{
    if (lib != NULL) {
        const char *const *p = (const char *const *)dlsym(lib, sym_name);
        if (p != NULL && *p != NULL && (*p)[0] != '\0') {
            return *p;
        }
    }
    return fallback;
}
#endif

static bool send_all_locked(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool send_ext_packet(uint8_t type,
                            uint8_t flags,
                            uint16_t reserved,
                            uint64_t pts_us,
                            const uint8_t *payload,
                            size_t payload_len)
{
    if (payload_len > UD_EXT_MAX_PAYLOAD) {
        return false;
    }
    if (payload_len > 0u && payload == NULL) {
        return false;
    }
    uint8_t raw_hdr[UD_EXT_HDR_SIZE];
    ud_ext_hdr_t hdr;
    hdr.type = type;
    hdr.flags = flags;
    hdr.reserved = reserved;
    hdr.len = (uint32_t)payload_len;
    hdr.pts_us = pts_us;
    ud_ext_encode_hdr(&hdr, raw_hdr);

    pthread_mutex_lock(&g_ext.tx_mu);
    int fd = g_ext.sock_fd;
    bool ok = false;
    if (fd >= 0) {
        ok = send_all_locked(fd, raw_hdr, sizeof(raw_hdr));
        if (ok && payload_len > 0u) {
            ok = send_all_locked(fd, payload, payload_len);
        }
    }
    pthread_mutex_unlock(&g_ext.tx_mu);
    if (!ok) {
        atomic_store(&g_ext.stop_requested, 1);
    }
    return ok;
}

static void send_ext_log(const char *msg)
{
    if (msg == NULL) {
        return;
    }
    size_t n = strlen(msg);
    if (n > 512u) {
        n = 512u;
    }
    if (n > 0u) {
        (void)send_ext_packet(UD_EXT_MSG_LOG, 0u, 0u, ext_monotonic_us(),
                              (const uint8_t *)msg, n);
    }
}

static void send_ext_hello(const char *engine_str,
                           uint32_t video_w,
                           uint32_t video_h,
                           uint32_t logical_w,
                           uint32_t logical_h,
                           uint32_t fps)
{
    char json[256];
    int n = snprintf(json, sizeof(json),
                     "{\"engine\":\"%s\",\"w\":%u,\"h\":%u,"
                     "\"logical_w\":%u,\"logical_h\":%u,\"fps\":%u}",
                     (engine_str != NULL) ? engine_str : "copyscreen",
                     video_w, video_h, logical_w, logical_h, fps);
    if (n > 0 && (size_t)n < sizeof(json)) {
        (void)send_ext_packet(UD_EXT_MSG_HELLO, 0u, 0u, ext_monotonic_us(),
                              (const uint8_t *)json, (size_t)n);
    }
}

static bool recv_exact(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

/* ============================================================================
 * Lazy Dynamic API Resolution (Zero Hard DT_NEEDED Besides libc.so)
 * ============================================================================ */

static void resolve_all_apis(void)
{
    if (g_ext.api.loaded) {
        return;
    }
    g_ext.api.loaded = true;

#ifdef UNIODECK_TESTING
    return;
#else
    void *h_venc = load_lib_safe("libnative_media_venc.so");
    void *h_cbase = load_lib_safe("libnative_media_codecbase.so");
    void *h_core = load_lib_safe("libnative_media_core.so");
    void *h_win = load_lib_safe("libnative_window.so");
    void *h_ndm = load_lib_safe("libnative_display_manager.so");
    void *h_inp = load_lib_safe("libohinput.so");
    void *h_dm = load_lib_safe("libdm.z.so");
    void *h_utils = load_lib_safe("libutils.z.so");

    if (h_venc != NULL && h_core != NULL && h_win != NULL) {
        RESOLVE_FN(h_venc, "OH_VideoEncoder_CreateByMime", g_ext.api.venc_create_mime);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_RegisterCallback", g_ext.api.venc_reg_cb);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_Configure", g_ext.api.venc_configure);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_GetSurface", g_ext.api.venc_get_surface);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_Prepare", g_ext.api.venc_prepare);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_Start", g_ext.api.venc_start);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_Stop", g_ext.api.venc_stop);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_Destroy", g_ext.api.venc_destroy);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_FreeOutputBuffer", g_ext.api.venc_free_out);
        RESOLVE_FN(h_venc, "OH_VideoEncoder_SetParameter", g_ext.api.venc_set_param);

        RESOLVE_FN(h_core, "OH_AVFormat_Create", g_ext.api.avfmt_create);
        RESOLVE_FN(h_core, "OH_AVFormat_Destroy", g_ext.api.avfmt_destroy);
        RESOLVE_FN(h_core, "OH_AVFormat_SetIntValue", g_ext.api.avfmt_set_i32);
        RESOLVE_FN(h_core, "OH_AVFormat_SetLongValue", g_ext.api.avfmt_set_i64);
        RESOLVE_FN(h_core, "OH_AVFormat_SetDoubleValue", g_ext.api.avfmt_set_f64);
        RESOLVE_FN(h_core, "OH_AVBuffer_GetAddr", g_ext.api.avbuf_get_addr);
        RESOLVE_FN(h_core, "OH_AVBuffer_GetBufferAttr", g_ext.api.avbuf_get_attr);

        RESOLVE_FN(h_win, "OH_NativeWindow_DestroyNativeWindow", g_ext.api.natwin_destroy);

        g_ext.api.mime_avc = resolve_cstr_sym(h_cbase, "OH_AVCODEC_MIMETYPE_VIDEO_AVC", "video/avc");
        g_ext.api.key_width = resolve_cstr_sym(h_cbase, "OH_MD_KEY_WIDTH", "width");
        g_ext.api.key_height = resolve_cstr_sym(h_cbase, "OH_MD_KEY_HEIGHT", "height");
        g_ext.api.key_pixfmt = resolve_cstr_sym(h_cbase, "OH_MD_KEY_PIXEL_FORMAT", "pixel_format");
        g_ext.api.key_fps = resolve_cstr_sym(h_cbase, "OH_MD_KEY_FRAME_RATE", "frame_rate");
        g_ext.api.key_bitrate = resolve_cstr_sym(h_cbase, "OH_MD_KEY_BITRATE", "bitrate");
        g_ext.api.key_bitrate_mode = resolve_cstr_sym(h_cbase, "OH_MD_KEY_VIDEO_ENCODE_BITRATE_MODE",
                                                      "video_encode_bitrate_mode");
        g_ext.api.key_profile = resolve_cstr_sym(h_cbase, "OH_MD_KEY_PROFILE", "codec_profile");
        g_ext.api.key_i_interval = resolve_cstr_sym(h_cbase, "OH_MD_KEY_I_FRAME_INTERVAL",
                                                    "i_frame_interval");
        g_ext.api.key_req_idr = resolve_cstr_sym(h_cbase, "OH_MD_KEY_REQUEST_I_FRAME",
                                                 "req_i_frame");
        g_ext.api.key_repeat_hdr = resolve_cstr_sym(
            h_cbase, "OH_MD_KEY_VIDEO_ENCODER_REPEAT_HEADER_BEFORE_SYNC_FRAMES", NULL);

        g_ext.api.venc_ok = (g_ext.api.venc_create_mime != NULL &&
                             g_ext.api.venc_reg_cb != NULL &&
                             g_ext.api.venc_configure != NULL &&
                             g_ext.api.venc_get_surface != NULL &&
                             g_ext.api.venc_prepare != NULL &&
                             g_ext.api.venc_start != NULL &&
                             g_ext.api.venc_stop != NULL &&
                             g_ext.api.venc_destroy != NULL &&
                             g_ext.api.venc_free_out != NULL &&
                             g_ext.api.avfmt_create != NULL &&
                             g_ext.api.avfmt_destroy != NULL &&
                             g_ext.api.avfmt_set_i32 != NULL &&
                             g_ext.api.avfmt_set_i64 != NULL &&
                             g_ext.api.avfmt_set_f64 != NULL &&
                             g_ext.api.avbuf_get_addr != NULL &&
                             g_ext.api.avbuf_get_attr != NULL);
    }

    if (h_dm != NULL) {
        RESOLVE_FN(h_dm, "_ZN4OHOS5Rosen13ScreenManager11GetInstanceEv",
                   g_ext.api.sm_get_instance);
        RESOLVE_FN(h_dm,
                   "_ZN4OHOS5Rosen13ScreenManager19CreateVirtualScreenENS0_19VirtualScreenOptionE",
                   g_ext.api.sm_create_vs);
        RESOLVE_FN(h_dm,
                   "_ZN4OHOS5Rosen13ScreenManager10MakeMirrorEmNSt3__h6vectorImNS2_9allocatorImEEEERm",
                   g_ext.api.sm_make_mirror);
        RESOLVE_FN(h_dm,
                   "_ZN4OHOS5Rosen13ScreenManager10StopMirrorERKNSt3__h6vectorImNS2_9allocatorImEEEE",
                   g_ext.api.sm_stop_mirror);
        RESOLVE_FN(h_dm, "_ZN4OHOS5Rosen13ScreenManager20DestroyVirtualScreenEmb",
                   g_ext.api.sm_destroy_vs);
        RESOLVE_FN(h_dm, "_ZN4OHOS5Rosen13ScreenManager27SetVirtualScreenRefreshRateEmj",
                   g_ext.api.sm_set_fps);
    }

    RESOLVE_FN(RTLD_DEFAULT, "_ZN4OHOS7RefBase12IncStrongRefEPKv", g_ext.api.ref_inc);
    RESOLVE_FN(RTLD_DEFAULT, "_ZN4OHOS7RefBase12DecStrongRefEPKv", g_ext.api.ref_dec);
    if ((g_ext.api.ref_inc == NULL || g_ext.api.ref_dec == NULL) && h_utils != NULL) {
        RESOLVE_FN(h_utils, "_ZN4OHOS7RefBase12IncStrongRefEPKv", g_ext.api.ref_inc);
        RESOLVE_FN(h_utils, "_ZN4OHOS7RefBase12DecStrongRefEPKv", g_ext.api.ref_dec);
    }

    g_ext.api.vs_ok = (g_ext.api.sm_get_instance != NULL &&
                       g_ext.api.sm_create_vs != NULL &&
                       g_ext.api.sm_make_mirror != NULL &&
                       g_ext.api.sm_stop_mirror != NULL &&
                       g_ext.api.sm_destroy_vs != NULL &&
                       g_ext.api.ref_inc != NULL &&
                       g_ext.api.ref_dec != NULL);

    if (h_ndm != NULL) {
        RESOLVE_FN(h_ndm, "OH_NativeDisplayManager_GetDefaultDisplayId", g_ext.api.dm_get_id);
        RESOLVE_FN(h_ndm, "OH_NativeDisplayManager_GetDefaultDisplayWidth", g_ext.api.dm_get_w);
        RESOLVE_FN(h_ndm, "OH_NativeDisplayManager_GetDefaultDisplayHeight", g_ext.api.dm_get_h);
        RESOLVE_FN(h_ndm, "OH_NativeDisplayManager_GetDefaultDisplayDensityPixels",
                   g_ext.api.dm_get_density);
        RESOLVE_FN(h_ndm, "OH_NativeDisplayManager_GetDefaultDisplayRefreshRate",
                   g_ext.api.dm_get_hz);
    }

    if (h_inp != NULL) {
        RESOLVE_FN(h_inp, "OH_Input_CreateKeyEvent", g_ext.api.input_create_key);
        RESOLVE_FN(h_inp, "OH_Input_DestroyKeyEvent", g_ext.api.input_destroy_key);
        RESOLVE_FN(h_inp, "OH_Input_SetKeyEventAction", g_ext.api.input_set_action);
        RESOLVE_FN(h_inp, "OH_Input_SetKeyEventKeyCode", g_ext.api.input_set_code);
        RESOLVE_FN(h_inp, "OH_Input_SetKeyEventActionTime", g_ext.api.input_set_time);
        RESOLVE_FN(h_inp, "OH_Input_InjectKeyEvent", g_ext.api.input_inject_key);

        g_ext.api.input_ok = (g_ext.api.input_create_key != NULL &&
                              g_ext.api.input_destroy_key != NULL &&
                              g_ext.api.input_set_action != NULL &&
                              g_ext.api.input_set_code != NULL &&
                              g_ext.api.input_inject_key != NULL);
    }
#endif
}

static void query_display_metrics(void)
{
    uint64_t did = 0u;
    int32_t w = 1440;
    int32_t h = 3200;
    float density = 3.0f;
    uint32_t hz = 120u;

    if (g_ext.api.dm_get_id != NULL && g_ext.api.dm_get_id(&did) == 0) {
        g_ext.main_display_id = did;
    } else {
        g_ext.main_display_id = 0u;
    }
    if (g_ext.api.dm_get_w != NULL && g_ext.api.dm_get_w(&w) == 0 && w >= 120 && w <= 8192) {
        g_ext.logical_w = (uint32_t)w;
    } else {
        g_ext.logical_w = 1440u;
    }
    if (g_ext.api.dm_get_h != NULL && g_ext.api.dm_get_h(&h) == 0 && h >= 120 && h <= 8192) {
        g_ext.logical_h = (uint32_t)h;
    } else {
        g_ext.logical_h = 3200u;
    }
    if (g_ext.api.dm_get_density != NULL && g_ext.api.dm_get_density(&density) == 0 &&
        density >= 0.5f && density <= 8.0f) {
        g_ext.display_density = density;
    } else {
        g_ext.display_density = 3.0f;
    }
    if (g_ext.api.dm_get_hz != NULL && g_ext.api.dm_get_hz(&hz) == 0 && hz >= 24u && hz <= 240u) {
        g_ext.display_hz = hz;
    } else {
        g_ext.display_hz = 120u;
    }
}

static uint32_t align16_clamped(uint32_t v)
{
    uint32_t a = (v + 8u) & ~15u;
    if (a < 160u) {
        a = 160u;
    }
    if (a > 2160u) {
        a = 2160u;
    }
    return a;
}

/* ============================================================================
 * Annex-B H.264 NAL Scanner & OH_VideoEncoder Callbacks
 * ============================================================================ */

static void scan_annexb_nals(const uint8_t *buf,
                             size_t len,
                             bool *out_has_sps,
                             bool *out_has_pps,
                             bool *out_has_idr,
                             bool *out_has_vcl,
                             size_t *out_first_vcl_off)
{
    bool has_sps = false;
    bool has_pps = false;
    bool has_idr = false;
    bool has_vcl = false;
    size_t first_vcl = len;

    size_t i = 0u;
    while (i + 3u < len) {
        size_t sc_len = 0u;
        if (buf[i] == 0u && buf[i + 1u] == 0u) {
            if (buf[i + 2u] == 1u) {
                sc_len = 3u;
            } else if (i + 4u < len && buf[i + 2u] == 0u && buf[i + 3u] == 1u) {
                sc_len = 4u;
            }
        }
        if (sc_len > 0u && i + sc_len < len) {
            uint8_t nal_type = buf[i + sc_len] & 0x1Fu;
            if (nal_type == 7u) {
                has_sps = true;
            } else if (nal_type == 8u) {
                has_pps = true;
            } else if (nal_type >= 1u && nal_type <= 5u) {
                if (!has_vcl) {
                    first_vcl = i;
                }
                has_vcl = true;
                if (nal_type == 5u) {
                    has_idr = true;
                }
            }
            i += sc_len + 1u;
        } else {
            i++;
        }
    }

    *out_has_sps = has_sps;
    *out_has_pps = has_pps;
    *out_has_idr = has_idr;
    *out_has_vcl = has_vcl;
    *out_first_vcl_off = first_vcl;
}

static void on_venc_error(void *codec, int32_t errorCode, void *userData)
{
    (void)codec;
    (void)userData;
    atomic_store(&g_ext.encoder_errored, 1);
    char msg[96];
    (void)snprintf(msg, sizeof(msg), "venc_error code=%d", (int)errorCode);
    send_ext_log(msg);
}

static void on_venc_stream_changed(void *codec, void *format, void *userData)
{
    (void)codec;
    (void)format;
    (void)userData;
}

static void on_venc_need_input(void *codec, uint32_t index, void *buffer, void *userData)
{
    (void)codec;
    (void)index;
    (void)buffer;
    (void)userData;
}

static void on_venc_new_output(void *codec, uint32_t index, void *buffer, void *userData)
{
    (void)userData;
    if (codec == NULL || buffer == NULL) {
        return;
    }

    if (atomic_load(&g_ext.streaming_active) == 0 || atomic_load(&g_ext.stop_requested) != 0) {
        if (g_ext.api.venc_free_out != NULL) {
            (void)g_ext.api.venc_free_out(codec, index);
        }
        return;
    }

    UdAvCodecBufferAttr attr;
    memset(&attr, 0, sizeof(attr));
    uint8_t *base = g_ext.api.avbuf_get_addr(buffer);
    int32_t grc = g_ext.api.avbuf_get_attr(buffer, &attr);
    if (grc != 0 || base == NULL || attr.size <= 0 || attr.offset < 0) {
        (void)g_ext.api.venc_free_out(codec, index);
        return;
    }

    const uint8_t *data = base + (size_t)attr.offset;
    size_t len = (size_t)attr.size;
    uint64_t pts_us = (attr.pts > 0) ? (uint64_t)attr.pts : ext_monotonic_us();

    bool has_sps = false;
    bool has_pps = false;
    bool has_idr = false;
    bool has_vcl = false;
    size_t first_vcl_off = len;
    scan_annexb_nals(data, len, &has_sps, &has_pps, &has_idr, &has_vcl, &first_vcl_off);

    bool is_codec_data = ((attr.flags & UD_AV_FLAG_CODEC_DATA) != 0u) ||
                         ((has_sps || has_pps) && !has_vcl);
    bool is_keyframe = ((attr.flags & UD_AV_FLAG_SYNC_FRAME) != 0u) || has_idr;

    if (is_codec_data) {
        if (len <= sizeof(g_ext.csd_buf)) {
            pthread_mutex_lock(&g_ext.csd_mu);
            memcpy(g_ext.csd_buf, data, len);
            g_ext.csd_len = len;
            pthread_mutex_unlock(&g_ext.csd_mu);
        }
        (void)g_ext.api.venc_free_out(codec, index);
        return;
    }

    /* If encoder embedded SPS+PPS ahead of IDR, refresh our cache */
    if ((has_sps || has_pps) && has_vcl && first_vcl_off > 0u &&
        first_vcl_off <= sizeof(g_ext.csd_buf)) {
        pthread_mutex_lock(&g_ext.csd_mu);
        memcpy(g_ext.csd_buf, data, first_vcl_off);
        g_ext.csd_len = first_vcl_off;
        pthread_mutex_unlock(&g_ext.csd_mu);
    }

    if (is_keyframe && !(has_sps && has_pps)) {
        /* Prepend cached SPS/PPS onto IDR so decoder can join mid-stream immediately */
        uint8_t csd_local[4096];
        size_t csd_local_len = 0u;
        pthread_mutex_lock(&g_ext.csd_mu);
        if (g_ext.csd_len > 0u && g_ext.csd_len <= sizeof(csd_local)) {
            memcpy(csd_local, g_ext.csd_buf, g_ext.csd_len);
            csd_local_len = g_ext.csd_len;
        }
        pthread_mutex_unlock(&g_ext.csd_mu);

        if (csd_local_len > 0u && csd_local_len + len <= UD_EXT_MAX_PAYLOAD) {
            size_t total_len = csd_local_len + len;
            uint8_t raw_hdr[UD_EXT_HDR_SIZE];
            ud_ext_hdr_t hdr = {
                UD_EXT_MSG_VIDEO_H264,
                UD_EXT_VFLAG_KEYFRAME,
                0u,
                (uint32_t)total_len,
                pts_us
            };
            ud_ext_encode_hdr(&hdr, raw_hdr);

            pthread_mutex_lock(&g_ext.tx_mu);
            if (g_ext.idr_merge_cap < total_len) {
                uint8_t *nb = (uint8_t *)realloc(g_ext.idr_merge_buf, total_len);
                if (nb != NULL) {
                    g_ext.idr_merge_buf = nb;
                    g_ext.idr_merge_cap = total_len;
                }
            }
            bool ok = false;
            if (g_ext.sock_fd >= 0 && g_ext.idr_merge_buf != NULL &&
                g_ext.idr_merge_cap >= total_len) {
                memcpy(g_ext.idr_merge_buf, csd_local, csd_local_len);
                memcpy(g_ext.idr_merge_buf + csd_local_len, data, len);
                ok = send_all_locked(g_ext.sock_fd, raw_hdr, sizeof(raw_hdr)) &&
                     send_all_locked(g_ext.sock_fd, g_ext.idr_merge_buf, total_len);
            }
            pthread_mutex_unlock(&g_ext.tx_mu);
            if (!ok) {
                atomic_store(&g_ext.stop_requested, 1);
            }
            (void)g_ext.api.venc_free_out(codec, index);
            return;
        }
    }

    if (len <= UD_EXT_MAX_PAYLOAD) {
        uint8_t vflags = is_keyframe ? UD_EXT_VFLAG_KEYFRAME : 0u;
        (void)send_ext_packet(UD_EXT_MSG_VIDEO_H264, vflags, 0u, pts_us, data, len);
    }

    (void)g_ext.api.venc_free_out(codec, index);
}

/* ============================================================================
 * copyScreen Callback (Continuous Engine B Fallback Only)
 * ============================================================================ */

static void on_copyscreen_frame(UdUiText bytes)
{
    if (bytes.data == NULL || bytes.size == 0u || bytes.size > UD_EXT_MAX_PAYLOAD) {
        return;
    }
    if (atomic_load(&g_ext.stop_requested) != 0) {
        return;
    }

    int mode = atomic_load(&g_ext.copy_mode);
    if (mode == 2 && atomic_load(&g_ext.streaming_active) != 0) {
        (void)send_ext_packet(UD_EXT_MSG_VIDEO_JPEG, UD_EXT_VFLAG_KEYFRAME, 0u,
                              ext_monotonic_us(), (const uint8_t *)bytes.data, bytes.size);
    }
}

/* ============================================================================
 * Engine A (VirtualScreen + OH_VideoEncoder) & Engine B Lifecycle
 * ============================================================================ */

static void stop_stream_locked_main(void)
{
    atomic_store(&g_ext.streaming_active, 0);
    atomic_store(&g_ext.copy_mode, 0);

    if (g_ext.copyscreen_started && g_ext.low_ready && g_ext.low.stopCapture != NULL) {
        UdUiText cap_name = {"copyScreen", 10u};
        (void)g_ext.low.stopCapture(cap_name);
        g_ext.copyscreen_started = false;
    }

    /* Stop RenderService mirroring BEFORE destroying encoder surface */
    if (g_ext.vs_mirrored && g_ext.sm_mgr != NULL && g_ext.vs_id != UINT64_MAX &&
        g_ext.api.sm_stop_mirror != NULL) {
        uint64_t ids[1] = {g_ext.vs_id};
        UdU64Vec vec = {ids, ids + 1, ids + 1};
        (void)g_ext.api.sm_stop_mirror(g_ext.sm_mgr, &vec);
        g_ext.vs_mirrored = false;
    }
    if (g_ext.vs_id != UINT64_MAX && g_ext.sm_mgr != NULL &&
        g_ext.api.sm_destroy_vs != NULL) {
        (void)g_ext.api.sm_destroy_vs(g_ext.sm_mgr, g_ext.vs_id, false);
        g_ext.vs_id = UINT64_MAX;
    }
    if (g_ext.codec != NULL) {
        if (g_ext.api.venc_stop != NULL) {
            (void)g_ext.api.venc_stop(g_ext.codec);
        }
        if (g_ext.api.venc_destroy != NULL) {
            (void)g_ext.api.venc_destroy(g_ext.codec);
        }
        g_ext.codec = NULL;
    }
    if (g_ext.native_win != NULL) {
        if (g_ext.api.natwin_destroy != NULL) {
            g_ext.api.natwin_destroy(g_ext.native_win);
        }
        g_ext.native_win = NULL;
    }

    pthread_mutex_lock(&g_ext.csd_mu);
    g_ext.csd_len = 0u;
    pthread_mutex_unlock(&g_ext.csd_mu);
    g_ext.active_engine = UD_ENGINE_NONE;
}

static bool configure_encoder_format(void *codec,
                                     uint32_t w,
                                     uint32_t h,
                                     uint32_t fps,
                                     uint32_t bitrate_bps,
                                     bool minimal_fallback)
{
    void *fmt = g_ext.api.avfmt_create();
    if (fmt == NULL) {
        return false;
    }
    (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_width, (int32_t)w);
    (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_height, (int32_t)h);
    (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_pixfmt, UD_AV_PIXFMT_SURFACE);
    (void)g_ext.api.avfmt_set_f64(fmt, g_ext.api.key_fps, (double)fps);
    (void)g_ext.api.avfmt_set_i64(fmt, g_ext.api.key_bitrate, (int64_t)bitrate_bps);
    (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_i_interval, 500);
    if (!minimal_fallback) {
        (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_bitrate_mode, UD_BITRATE_MODE_VBR);
        (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_profile, UD_AVC_PROFILE_BASE);
        if (g_ext.api.key_repeat_hdr != NULL) {
            (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_repeat_hdr, 1);
        }
    } else {
        (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_bitrate_mode, UD_BITRATE_MODE_CBR);
    }

    int32_t rc = g_ext.api.venc_configure(codec, fmt);
    g_ext.api.avfmt_destroy(fmt);
    return (rc == 0);
}

static void request_encoder_idr(void)
{
    if (g_ext.active_engine != UD_ENGINE_H264_VS || g_ext.codec == NULL ||
        g_ext.api.venc_set_param == NULL || g_ext.api.avfmt_create == NULL) {
        return;
    }
    void *fmt = g_ext.api.avfmt_create();
    if (fmt == NULL) {
        return;
    }
    (void)g_ext.api.avfmt_set_i32(fmt, g_ext.api.key_req_idr, 1);
    (void)g_ext.api.venc_set_param(g_ext.codec, fmt);
    g_ext.api.avfmt_destroy(fmt);
}

static bool start_engine_a_h264(uint32_t enc_w,
                                uint32_t enc_h,
                                uint32_t fps,
                                uint32_t bitrate_bps)
{
    if (!g_ext.api.venc_ok || !g_ext.api.vs_ok) {
        send_ext_log("engine_a_skip: missing venc or libdm symbols");
        return false;
    }

    void *codec = g_ext.api.venc_create_mime(g_ext.api.mime_avc);
    if (codec == NULL) {
        send_ext_log("engine_a_fail: CreateByMime returned NULL");
        return false;
    }
    g_ext.codec = codec;

    UdAvCodecCallback cb;
    cb.onError = on_venc_error;
    cb.onStreamChanged = on_venc_stream_changed;
    cb.onNeedInputBuffer = on_venc_need_input;
    cb.onNewOutputBuffer = on_venc_new_output;

    if (g_ext.api.venc_reg_cb(codec, cb, &g_ext) != 0) {
        send_ext_log("engine_a_fail: RegisterCallback failed");
        stop_stream_locked_main();
        return false;
    }

    if (!configure_encoder_format(codec, enc_w, enc_h, fps, bitrate_bps, false) &&
        !configure_encoder_format(codec, enc_w, enc_h, fps, bitrate_bps, true)) {
        send_ext_log("engine_a_fail: Configure failed");
        stop_stream_locked_main();
        return false;
    }

    void *nwin = NULL;
    if (g_ext.api.venc_get_surface(codec, &nwin) != 0 || nwin == NULL) {
        send_ext_log("engine_a_fail: GetSurface failed");
        stop_stream_locked_main();
        return false;
    }
    g_ext.native_win = nwin;

    /* Validate verified OHNativeWindow magic at +16 before reading OHOS::Surface* at +24 */
    uint32_t win_magic = 0u;
    void *surface_ptr = NULL;
    memcpy(&win_magic, (const uint8_t *)nwin + UD_NATIVE_WIN_OFF_MAGIC, sizeof(win_magic));
    if (win_magic != UD_NATIVE_WIN_MAGIC_WBUF && win_magic != UD_NATIVE_WIN_MAGIC_WIND) {
        char msg[96];
        (void)snprintf(msg, sizeof(msg), "engine_a_fail: bad OHNativeWindow magic 0x%08x",
                       win_magic);
        send_ext_log(msg);
        stop_stream_locked_main();
        return false;
    }
    memcpy(&surface_ptr, (const uint8_t *)nwin + UD_NATIVE_WIN_OFF_SURF, sizeof(surface_ptr));
    if (surface_ptr == NULL) {
        send_ext_log("engine_a_fail: null OHOS::Surface*");
        stop_stream_locked_main();
        return false;
    }

    if (g_ext.api.venc_prepare(codec) != 0) {
        send_ext_log("engine_a_fail: Prepare failed");
        stop_stream_locked_main();
        return false;
    }

    void *mgr = g_ext.api.sm_get_instance();
    if (mgr == NULL) {
        send_ext_log("engine_a_fail: ScreenManager::GetInstance NULL");
        stop_stream_locked_main();
        return false;
    }
    g_ext.sm_mgr = mgr;

    UdVirtualScreenOption opt;
    memset(&opt, 0, sizeof(opt));
    ud_ext_set_sso_short(opt.name_sso, "UnioDeckVS");
    opt.width = enc_w;
    opt.height = enc_h;
    opt.density = g_ext.display_density;
    opt.surface_sptr = surface_ptr;
    opt.flags = 0;
    opt.is_for_shot = 1u;
    opt.i156 = -1; /* OHOS Rosen VirtualScreenOption::screenId_ = -1 (auto-allocate) */

    /* Hold strong ref across CreateVirtualScreen (copy ctor takes its own strong ref) */
    g_ext.api.ref_inc(surface_ptr, &opt.surface_sptr);
    uint64_t vs_id = g_ext.api.sm_create_vs(mgr, &opt);
    g_ext.api.ref_dec(surface_ptr, &opt.surface_sptr);

    if (vs_id == UINT64_MAX) {
        send_ext_log("engine_a_fail: CreateVirtualScreen returned INVALID");
        stop_stream_locked_main();
        return false;
    }
    g_ext.vs_id = vs_id;

    atomic_store(&g_ext.encoder_errored, 0);
    atomic_store(&g_ext.streaming_active, 1);

    if (g_ext.api.venc_start(codec) != 0) {
        send_ext_log("engine_a_fail: OH_VideoEncoder_Start failed");
        stop_stream_locked_main();
        return false;
    }

    uint64_t mirror_ids[1] = {vs_id};
    UdU64Vec vec = {mirror_ids, mirror_ids + 1, mirror_ids + 1};
    uint64_t group_id = UINT64_MAX;
    int32_t mrc = g_ext.api.sm_make_mirror(mgr, g_ext.main_display_id, &vec, &group_id);
    if (mrc != 0) {
        char msg[96];
        (void)snprintf(msg, sizeof(msg), "engine_a_fail: MakeMirror rc=%d", (int)mrc);
        send_ext_log(msg);
        stop_stream_locked_main();
        return false;
    }
    g_ext.mirror_group_id = group_id;
    g_ext.vs_mirrored = true;

    if (g_ext.api.sm_set_fps != NULL) {
        /* Keep skipFrameInterval=1 for 60+ fps targets so 60Hz LTPO states are NEVER halved to 30fps! */
        uint32_t interval = 1u;
        if (fps > 0u && fps <= 30u && g_ext.display_hz > fps) {
            interval = (g_ext.display_hz + (fps / 2u)) / fps;
            if (interval < 1u) {
                interval = 1u;
            }
        }
        (void)g_ext.api.sm_set_fps(mgr, vs_id, interval);
    }

    g_ext.active_engine = UD_ENGINE_H264_VS;
    g_ext.enc_w = enc_w;
    g_ext.enc_h = enc_h;
    g_ext.target_fps = fps;
    request_encoder_idr();
    return true;
}

static bool start_engine_b_copyscreen(uint16_t scale_pct)
{
    if (!g_ext.low_ready || g_ext.low.startCapture == NULL) {
        send_ext_log("engine_b_fail: copyScreen unavailable");
        return false;
    }
    double scale = (scale_pct >= 25u && scale_pct <= 100u)
                       ? ((double)scale_pct / 100.0)
                       : 0.5;
    char opt_json[48];
    int on = snprintf(opt_json, sizeof(opt_json), "{\"scale\":%.2f}", scale);
    if (on <= 0 || (size_t)on >= sizeof(opt_json)) {
        ext_strlcpy(opt_json, "{\"scale\":0.5}", sizeof(opt_json));
    }

    UdUiText cap_name = {"copyScreen", 10u};
    UdUiText opt = {opt_json, strlen(opt_json)};
    atomic_store(&g_ext.copy_mode, 2);
    atomic_store(&g_ext.streaming_active, 1);

    if (g_ext.low.startCapture(cap_name, on_copyscreen_frame, opt) != UD_RETCODE_SUCCESS) {
        atomic_store(&g_ext.copy_mode, 0);
        atomic_store(&g_ext.streaming_active, 0);
        send_ext_log("engine_b_fail: startCapture(copyScreen) returned fail");
        return false;
    }

    g_ext.copyscreen_started = true;
    g_ext.active_engine = UD_ENGINE_COPYSCREEN;
    g_ext.enc_w = (uint32_t)((double)g_ext.logical_w * scale);
    g_ext.enc_h = (uint32_t)((double)g_ext.logical_h * scale);
    g_ext.target_fps = 30u;
    return true;
}

static void handle_start_stream(const ud_ext_start_stream_cmd_t *cmd)
{
    stop_stream_locked_main();
    query_display_metrics();

    uint32_t default_fps = g_ext.display_hz;
    if (default_fps < 60u) {
        default_fps = 60u;
    } else if (default_fps > 120u) {
        default_fps = 120u;
    }
    uint32_t fps = (cmd->target_fps >= 10u && cmd->target_fps <= 120u)
                       ? cmd->target_fps
                       : default_fps;
    uint32_t default_br = (fps >= 90u) ? 12000000u : 8000000u;
    uint32_t bitrate = (cmd->bitrate >= 500000u && cmd->bitrate <= 30000000u)
                           ? cmd->bitrate
                           : default_br;
    uint16_t scale_pct = (cmd->scale_pct >= 25u && cmd->scale_pct <= 100u) ? cmd->scale_pct : 50u;

    uint32_t enc_w = align16_clamped((g_ext.logical_w * (uint32_t)scale_pct) / 100u);
    uint32_t enc_h = align16_clamped((g_ext.logical_h * (uint32_t)scale_pct) / 100u);

    if (cmd->prefer_h264 != 0u) {
        /* Start 60+ FPS Hardware H.264 VirtualScreen encoder (Engine A) directly without
         * calling startCapture/stopCapture("copyScreen") first, avoiding uitest's stopCapture
         * futex_wait deadlock race on startup. */
        if (start_engine_a_h264(enc_w, enc_h, fps, bitrate)) {
            send_ext_hello("h264_vs", g_ext.enc_w, g_ext.enc_h,
                           g_ext.logical_w, g_ext.logical_h, g_ext.target_fps);
            return;
        }
    }

    /* 3. Automatic Engine B fallback: in-process copyScreen JPEG */
    if (start_engine_b_copyscreen(scale_pct)) {
        send_ext_hello("copyscreen", g_ext.enc_w, g_ext.enc_h,
                       g_ext.logical_w, g_ext.logical_h, g_ext.target_fps);
    }
}

/* ============================================================================
 * Real-Time Touch, Key, Gesture & Text Injection (callThroughMessage + atomicTouch)
 * ============================================================================ */

static void send_input_ack(uint32_t seq, int32_t rc)
{
    ud_ext_input_ack_t ack = {seq, rc};
    uint8_t buf[UD_EXT_INPUT_ACK_LEN];
    ud_ext_encode_input_ack(&ack, buf);
    (void)send_ext_packet(UD_EXT_MSG_INPUT_ACK, 0u, 0u, ext_monotonic_us(), buf, sizeof(buf));
}

static bool ext_json_extract_result_str(const char *json, char *out, size_t out_cap)
{
    if (json == NULL || out == NULL || out_cap < 2u) {
        return false;
    }
    const char *p = strstr(json, "\"result\"");
    if (p == NULL) {
        return false;
    }
    p += 8;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p != ':') {
        return false;
    }
    p++;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p != '"') {
        return false;
    }
    p++;
    const char *end = strchr(p, '"');
    if (end == NULL || end == p) {
        return false;
    }
    size_t n = (size_t)(end - p);
    if (n >= out_cap) {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        if (p[i] == '\\' || (unsigned char)p[i] < 0x20u) {
            return false;
        }
    }
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool ext_json_escape_utf8(const uint8_t *src,
                                 size_t src_len,
                                 char *dst,
                                 size_t dst_cap,
                                 size_t *out_len)
{
    static const char k_hex[] = "0123456789abcdef";
    if (dst == NULL || dst_cap == 0u || (src_len > 0u && src == NULL)) {
        return false;
    }
    size_t w = 0u;
    for (size_t i = 0u; i < src_len; ++i) {
        uint8_t c = src[i];
        if (c == '"' || c == '\\') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = (char)c;
        } else if (c == '\b') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 'b';
        } else if (c == '\f') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 'f';
        } else if (c == '\n') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 'n';
        } else if (c == '\r') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 'r';
        } else if (c == '\t') {
            if (w + 2u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 't';
        } else if (c < 0x20u) {
            if (w + 6u >= dst_cap) return false;
            dst[w++] = '\\';
            dst[w++] = 'u';
            dst[w++] = '0';
            dst[w++] = '0';
            dst[w++] = k_hex[(c >> 4) & 0x0Fu];
            dst[w++] = k_hex[c & 0x0Fu];
        } else {
            /* Keep printable ASCII and multi-byte UTF-8 (Chinese/Emoji) bytes intact */
            if (w + 1u >= dst_cap) return false;
            dst[w++] = (char)c;
        }
    }
    dst[w] = '\0';
    if (out_len != NULL) {
        *out_len = w;
    }
    return true;
}

static int32_t ext_call_through_locked(const char *req_json,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len)
{
    if (!g_ext.low_ready || g_ext.low.callThroughMessage == NULL ||
        req_json == NULL || out_buf == NULL || out_cap < 2u) {
        return -1;
    }
    size_t req_len = strlen(req_json);
    for (int attempt = 0; attempt < 4; ++attempt) {
        size_t resp_len = 0u;
        bool fatal = false;
        UdUiText in_txt = {req_json, req_len};
        UdUiRecvBuf out_rb = {(uint8_t *)out_buf, out_cap - 1u, &resp_len};
        UdRetCode rc = g_ext.low.callThroughMessage(in_txt, out_rb, &fatal);
        if (rc == UD_RETCODE_SUCCESS) {
            if (resp_len >= out_cap) {
                resp_len = out_cap - 1u;
            }
            out_buf[resp_len] = '\0';
            if (out_len != NULL) {
                *out_len = resp_len;
            }
            if (strstr(out_buf, "\"exception\":{") != NULL ||
                strstr(out_buf, "\"exception\": {") != NULL) {
                send_ext_log(out_buf);
                return -1;
            }
            return 0;
        }
        if (fatal) {
            return -1;
        }
        if (attempt < 3) {
            ext_sleep_ms(5u);
        }
    }
    return -1;
}

static bool ext_ensure_driver_locked(void)
{
    if (g_ext.driver_ref[0] != '\0') {
        return true;
    }
    static const char k_create[] = "{\"api\":\"Driver.create\",\"this\":null,\"args\":[]}";
    char resp[512];
    size_t resp_len = 0u;
    if (ext_call_through_locked(k_create, resp, sizeof(resp), &resp_len) != 0) {
        return false;
    }
    char ref[64];
    if (!ext_json_extract_result_str(resp, ref, sizeof(ref))) {
        return false;
    }
    ext_strlcpy(g_ext.driver_ref, ref, sizeof(g_ext.driver_ref));
    return true;
}

static int32_t ext_inject_multipointer_2f(int32_t s0x, int32_t s0y, int32_t e0x, int32_t e0y,
                                          int32_t s1x, int32_t s1y, int32_t e1x, int32_t e1y)
{
    if (!g_ext.low_ready || g_ext.low.callThroughMessage == NULL) {
        return -1;
    }
    pthread_mutex_lock(&g_ext.call_mu);
    if (!ext_ensure_driver_locked()) {
        pthread_mutex_unlock(&g_ext.call_mu);
        return -1;
    }

    char resp[512];
    size_t resp_len = 0u;
    static const char k_pm_create[] = "{\"api\":\"PointerMatrix.create\",\"this\":null,\"args\":[2,6]}";
    if (ext_call_through_locked(k_pm_create, resp, sizeof(resp), &resp_len) != 0) {
        pthread_mutex_unlock(&g_ext.call_mu);
        return -1;
    }
    char pm_ref[64];
    if (!ext_json_extract_result_str(resp, pm_ref, sizeof(pm_ref))) {
        pthread_mutex_unlock(&g_ext.call_mu);
        return -1;
    }

    int32_t sx[2] = {s0x, s1x};
    int32_t sy[2] = {s0y, s1y};
    int32_t ex[2] = {e0x, e1x};
    int32_t ey[2] = {e0y, e1y};
    char req[256];
    for (int f = 0; f < 2; ++f) {
        for (int step = 0; step < 6; ++step) {
            int32_t px = sx[f] + ((ex[f] - sx[f]) * step) / 5;
            int32_t py = sy[f] + ((ey[f] - sy[f]) * step) / 5;
            int n = snprintf(req, sizeof(req),
                             "{\"api\":\"PointerMatrix.setPoint\",\"this\":\"%s\","
                             "\"args\":[%d,%d,{\"x\":%d,\"y\":%d}]}",
                             pm_ref, f, step, (int)px, (int)py);
            if (n <= 0 || (size_t)n >= sizeof(req) ||
                ext_call_through_locked(req, resp, sizeof(resp), &resp_len) != 0) {
                pthread_mutex_unlock(&g_ext.call_mu);
                return -1;
            }
        }
    }

    int n = snprintf(req, sizeof(req),
                     "{\"api\":\"Driver.injectMultiPointerAction\",\"this\":\"%s\","
                     "\"args\":[\"%s\"]}",
                     g_ext.driver_ref, pm_ref);
    int32_t rc = -1;
    if (n > 0 && (size_t)n < sizeof(req)) {
        rc = ext_call_through_locked(req, resp, sizeof(resp), &resp_len);
    }
    pthread_mutex_unlock(&g_ext.call_mu);
    return rc;
}

static void release_active_touch_if_needed(void)
{
    g_ext.mt_mode = false;
    g_ext.mt_active_mask = 0u;
    g_ext.mt_seen[0] = false;
    g_ext.mt_seen[1] = false;
    if (g_ext.touch_down && g_ext.low_ready && g_ext.low.atomicTouch != NULL) {
        (void)g_ext.low.atomicTouch((int32_t)UD_EXT_TOUCH_UP,
                                    g_ext.last_touch_x,
                                    g_ext.last_touch_y);
        g_ext.touch_down = false;
    }
}

static void handle_touch_cmd(const ud_ext_hdr_t *hdr, const ud_ext_touch_cmd_t *cmd)
{
    int32_t rc = -1;
    if (g_ext.low_ready && g_ext.low.atomicTouch != NULL) {
        if (cmd->stage == UD_EXT_TOUCH_CANCEL) {
            bool was_down = g_ext.touch_down;
            g_ext.mt_mode = false;
            g_ext.mt_active_mask = 0u;
            g_ext.mt_seen[0] = false;
            g_ext.mt_seen[1] = false;
            if (was_down) {
                rc = g_ext.low.atomicTouch(3, g_ext.last_touch_x, g_ext.last_touch_y);
                g_ext.touch_down = false;
            } else {
                rc = 0;
            }
        } else if (g_ext.mt_mode || cmd->slot > 0u) {
            /* Non-root 2-finger multi-touch accumulator -> PointerMatrix on final lift */
            if (!g_ext.mt_mode) {
                if (g_ext.touch_down) {
                    (void)g_ext.low.atomicTouch(3, g_ext.last_touch_x, g_ext.last_touch_y);
                    g_ext.touch_down = false;
                }
                g_ext.mt_mode = true;
            }
            if (cmd->slot < 2u) {
                uint8_t s = cmd->slot;
                if (cmd->stage == UD_EXT_TOUCH_DOWN) {
                    g_ext.mt_active_mask |= (uint8_t)(1u << s);
                    g_ext.mt_seen[s] = true;
                    g_ext.mt_start_x[s] = cmd->x;
                    g_ext.mt_start_y[s] = cmd->y;
                    g_ext.mt_end_x[s] = cmd->x;
                    g_ext.mt_end_y[s] = cmd->y;
                    rc = 0;
                } else if (cmd->stage == UD_EXT_TOUCH_MOVE) {
                    g_ext.mt_end_x[s] = cmd->x;
                    g_ext.mt_end_y[s] = cmd->y;
                    rc = 0;
                } else if (cmd->stage == UD_EXT_TOUCH_UP) {
                    g_ext.mt_end_x[s] = cmd->x;
                    g_ext.mt_end_y[s] = cmd->y;
                    g_ext.mt_active_mask &= (uint8_t)~(1u << s);
                    rc = 0;
                    if (g_ext.mt_active_mask == 0u) {
                        if (g_ext.mt_seen[0] && g_ext.mt_seen[1]) {
                            rc = ext_inject_multipointer_2f(
                                g_ext.mt_start_x[0], g_ext.mt_start_y[0],
                                g_ext.mt_end_x[0], g_ext.mt_end_y[0],
                                g_ext.mt_start_x[1], g_ext.mt_start_y[1],
                                g_ext.mt_end_x[1], g_ext.mt_end_y[1]);
                        }
                        g_ext.mt_mode = false;
                        g_ext.mt_seen[0] = false;
                        g_ext.mt_seen[1] = false;
                    }
                }
            } else {
                rc = 0;
            }
        } else if (cmd->stage == UD_EXT_TOUCH_DOWN) {
            rc = g_ext.low.atomicTouch(1, cmd->x, cmd->y);
            if (rc == 0) {
                g_ext.touch_down = true;
                g_ext.last_touch_x = cmd->x;
                g_ext.last_touch_y = cmd->y;
                g_ext.mt_active_mask = 0x01u;
                g_ext.mt_seen[0] = true;
                g_ext.mt_seen[1] = false;
                g_ext.mt_start_x[0] = cmd->x;
                g_ext.mt_start_y[0] = cmd->y;
                g_ext.mt_end_x[0] = cmd->x;
                g_ext.mt_end_y[0] = cmd->y;
            }
        } else if (cmd->stage == UD_EXT_TOUCH_MOVE) {
            rc = g_ext.low.atomicTouch(2, cmd->x, cmd->y);
            if (rc == 0) {
                g_ext.last_touch_x = cmd->x;
                g_ext.last_touch_y = cmd->y;
                g_ext.mt_end_x[0] = cmd->x;
                g_ext.mt_end_y[0] = cmd->y;
            }
        } else if (cmd->stage == UD_EXT_TOUCH_UP) {
            rc = g_ext.low.atomicTouch(3, cmd->x, cmd->y);
            g_ext.touch_down = false;
            g_ext.last_touch_x = cmd->x;
            g_ext.last_touch_y = cmd->y;
            g_ext.mt_active_mask = 0u;
            g_ext.mt_seen[0] = false;
            g_ext.mt_seen[1] = false;
        }
    }

    if ((hdr->flags & UD_EXT_IFLAG_WANT_ACK) != 0u || rc != 0) {
        send_input_ack((uint32_t)(hdr->pts_us & 0xFFFFFFFFULL), rc);
    }
}

static int32_t inject_single_key(int32_t ohos_keycode, int32_t action)
{
    if (!g_ext.api.input_ok) {
        return -1;
    }
    void *kev = g_ext.api.input_create_key();
    if (kev == NULL) {
        return -1;
    }
    g_ext.api.input_set_code(kev, ohos_keycode);
    g_ext.api.input_set_action(kev, action);
    if (g_ext.api.input_set_time != NULL) {
        g_ext.api.input_set_time(kev, (int64_t)ext_monotonic_us());
    }
    int32_t rc = g_ext.api.input_inject_key(kev);
    g_ext.api.input_destroy_key(&kev);
    if (rc == 201) {
        /* NDK OH_Input_InjectKeyEvent requires app INJECT_INPUT_EVENT; fall back cleanly to uinput */
        g_ext.api.input_ok = false;
    }
    return rc;
}

static int32_t ext_gesture_recents(void)
{
    if (!g_ext.low_ready || g_ext.low.atomicTouch == NULL) {
        return -1;
    }
    release_active_touch_if_needed();
    uint32_t lw = (g_ext.logical_w >= 64u) ? g_ext.logical_w : 1440u;
    uint32_t lh = (g_ext.logical_h >= 64u) ? g_ext.logical_h : 3200u;
    int32_t sx = (int32_t)(lw / 2u);
    int32_t sy0 = (lh > 10u) ? ((int32_t)lh - 10) : 1;
    int32_t sy1 = (int32_t)((lh * 68u) / 100u);

    int32_t rc = g_ext.low.atomicTouch(1, sx, sy0);
    if (rc != 0) {
        return rc;
    }
    g_ext.touch_down = true;
    for (int step = 1; step <= 8; ++step) {
        ext_sleep_ms(12u);
        int32_t cy = sy0 + ((sy1 - sy0) * step) / 8;
        rc = g_ext.low.atomicTouch(2, sx, cy);
        if (rc != 0) {
            (void)g_ext.low.atomicTouch(3, sx, cy);
            g_ext.touch_down = false;
            return rc;
        }
    }
    /* Hold 260 ms with a midpoint stationary MOVE so SceneBoard recognizes recents pause-hold */
    ext_sleep_ms(130u);
    (void)g_ext.low.atomicTouch(2, sx, sy1);
    ext_sleep_ms(130u);
    rc = g_ext.low.atomicTouch(3, sx, sy1);
    g_ext.touch_down = false;
    return rc;
}

static int32_t ext_gesture_top_pull(uint32_t x_pct)
{
    if (!g_ext.low_ready || g_ext.low.atomicTouch == NULL) {
        return -1;
    }
    release_active_touch_if_needed();
    uint32_t lw = (g_ext.logical_w >= 64u) ? g_ext.logical_w : 1440u;
    uint32_t lh = (g_ext.logical_h >= 64u) ? g_ext.logical_h : 3200u;
    int32_t sx = (int32_t)((lw * x_pct) / 100u);
    int32_t sy0 = 14;
    int32_t sy1 = (int32_t)((lh * 38u) / 100u);

    int32_t rc = g_ext.low.atomicTouch(1, sx, sy0);
    if (rc != 0) {
        return rc;
    }
    g_ext.touch_down = true;
    for (int step = 1; step <= 6; ++step) {
        ext_sleep_ms(12u);
        int32_t cy = sy0 + ((sy1 - sy0) * step) / 6;
        rc = g_ext.low.atomicTouch(2, sx, cy);
        if (rc != 0) {
            (void)g_ext.low.atomicTouch(3, sx, cy);
            g_ext.touch_down = false;
            return rc;
        }
    }
    rc = g_ext.low.atomicTouch(3, sx, sy1);
    g_ext.touch_down = false;
    return rc;
}

static int32_t ext_inject_key_via_rpc(int32_t ohos_keycode, uint8_t modifiers)
{
    if (!g_ext.low_ready || g_ext.low.callThroughMessage == NULL) {
        return -1;
    }
    pthread_mutex_lock(&g_ext.call_mu);
    if (!ext_ensure_driver_locked()) {
        pthread_mutex_unlock(&g_ext.call_mu);
        return -1;
    }

    char req[256];
    int n = 0;
    if (ohos_keycode == 2) {
        n = snprintf(req, sizeof(req),
                     "{\"api\":\"Driver.pressBack\",\"this\":\"%s\",\"args\":[]}",
                     g_ext.driver_ref);
    } else if (ohos_keycode == 1) {
        n = snprintf(req, sizeof(req),
                     "{\"api\":\"Driver.pressHome\",\"this\":\"%s\",\"args\":[]}",
                     g_ext.driver_ref);
    } else if (ohos_keycode == 224) {
        n = snprintf(req, sizeof(req),
                     "{\"api\":\"Driver.wakeUpDisplay\",\"this\":\"%s\",\"args\":[]}",
                     g_ext.driver_ref);
    } else {
        /* Map up to 2 modifier bits + main key (max 3 keys in uitest triggerCombineKeys) */
        int32_t mods[2];
        size_t nmods = 0u;
        if ((modifiers & UD_INPUT_MOD_CTRL) != 0u &&
            ohos_keycode != 2072 && ohos_keycode != 2073 && nmods < 2u) {
            mods[nmods++] = 2072;
        }
        if ((modifiers & UD_INPUT_MOD_ALT) != 0u &&
            ohos_keycode != 2045 && ohos_keycode != 2046 && nmods < 2u) {
            mods[nmods++] = 2045;
        }
        if ((modifiers & UD_INPUT_MOD_SHIFT) != 0u &&
            ohos_keycode != 2047 && ohos_keycode != 2048 && nmods < 2u) {
            mods[nmods++] = 2047;
        }
        if ((modifiers & UD_INPUT_MOD_META) != 0u &&
            ohos_keycode != 2076 && ohos_keycode != 2077 && nmods < 2u) {
            mods[nmods++] = 2076;
        }

        if (nmods == 1u) {
            n = snprintf(req, sizeof(req),
                         "{\"api\":\"Driver.triggerCombineKeys\",\"this\":\"%s\",\"args\":[%d,%d]}",
                         g_ext.driver_ref, (int)mods[0], (int)ohos_keycode);
        } else if (nmods == 2u) {
            n = snprintf(req, sizeof(req),
                         "{\"api\":\"Driver.triggerCombineKeys\",\"this\":\"%s\","
                         "\"args\":[%d,%d,%d]}",
                         g_ext.driver_ref, (int)mods[0], (int)mods[1], (int)ohos_keycode);
        } else {
            n = snprintf(req, sizeof(req),
                         "{\"api\":\"Driver.triggerKey\",\"this\":\"%s\",\"args\":[%d]}",
                         g_ext.driver_ref, (int)ohos_keycode);
        }
    }

    int32_t rc = -1;
    if (n > 0 && (size_t)n < sizeof(req)) {
        char resp[512];
        size_t resp_len = 0u;
        rc = ext_call_through_locked(req, resp, sizeof(resp), &resp_len);
    }
    pthread_mutex_unlock(&g_ext.call_mu);
    return rc;
}

static void handle_key_cmd(const ud_ext_hdr_t *hdr, const ud_ext_key_cmd_t *cmd)
{
    int32_t rc = -1;
    int32_t ohos = cmd->ohos_keycode;
    bool has_rpc = (g_ext.low_ready && g_ext.low.callThroughMessage != NULL);
    bool is_gesture = (ohos == 2078 || ohos == 2067 || ohos == 2800 || ohos == 2801);

    if (cmd->action == UD_EXT_KEY_UP) {
        /* NO-DOUBLE-FIRE INVARIANT: RPC & synthetic gestures complete press+release on DOWN/CLICK */
        if (has_rpc || (is_gesture && g_ext.low_ready && g_ext.low.atomicTouch != NULL)) {
            rc = 0;
        } else {
            rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_UP);
        }
    } else if (cmd->action == UD_EXT_KEY_DOWN || cmd->action == UD_EXT_KEY_CLICK) {
        if (ohos == 2078 || ohos == 2067) {
            rc = ext_gesture_recents();
        } else if (ohos == 2800) {
            rc = ext_gesture_top_pull(25u);
        } else if (ohos == 2801) {
            rc = ext_gesture_top_pull(78u);
        } else if (has_rpc) {
            rc = ext_inject_key_via_rpc(ohos, cmd->modifiers);
            if (rc != 0 && g_ext.api.input_ok) {
                if (cmd->action == UD_EXT_KEY_DOWN) {
                    rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_DOWN);
                } else {
                    rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_DOWN);
                    if (rc == 0) {
                        ext_sleep_ms(15u);
                        rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_UP);
                    }
                }
            }
        } else if (cmd->action == UD_EXT_KEY_DOWN) {
            rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_DOWN);
        } else {
            rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_DOWN);
            if (rc == 0) {
                ext_sleep_ms(15u);
                rc = inject_single_key(ohos, UD_OHOS_KEY_ACTION_UP);
            }
        }
    }

    if ((hdr->flags & UD_EXT_IFLAG_WANT_ACK) != 0u || rc != 0) {
        send_input_ack((uint32_t)(hdr->pts_us & 0xFFFFFFFFULL), rc);
    }
}

static void handle_text_cmd(const ud_ext_hdr_t *hdr, const uint8_t *payload, size_t payload_len)
{
    int32_t rc = -1;
    if (payload != NULL &&
        payload_len > UD_EXT_TEXT_HDR_LEN &&
        payload_len <= UD_EXT_TEXT_MAX_PAYLOAD &&
        g_ext.low_ready && g_ext.low.callThroughMessage != NULL) {
        ud_ext_text_hdr_t th;
        ud_ext_decode_text_hdr(payload, &th);
        const uint8_t *utf8 = payload + UD_EXT_TEXT_HDR_LEN;
        size_t utf8_len = payload_len - UD_EXT_TEXT_HDR_LEN;

        uint32_t lw = (g_ext.logical_w >= 64u) ? g_ext.logical_w : 1440u;
        uint32_t lh = (g_ext.logical_h >= 64u) ? g_ext.logical_h : 3200u;
        int32_t tx = th.x;
        int32_t ty = th.y;
        if (tx <= 0 || ty <= 0) {
            if (g_ext.last_touch_x > 0 && g_ext.last_touch_x < (int32_t)lw &&
                g_ext.last_touch_y > 0 && g_ext.last_touch_y < (int32_t)lh) {
                tx = g_ext.last_touch_x;
                ty = g_ext.last_touch_y;
            } else {
                tx = (int32_t)(lw / 2u);
                ty = (int32_t)(lh / 2u);
            }
        }

        size_t esc_cap = utf8_len * 6u + 1u;
        size_t req_cap = esc_cap + 256u;
        char *esc_buf = (char *)malloc(esc_cap);
        char *req_buf = (char *)malloc(req_cap);
        if (esc_buf != NULL && req_buf != NULL) {
            size_t esc_len = 0u;
            if (ext_json_escape_utf8(utf8, utf8_len, esc_buf, esc_cap, &esc_len)) {
                pthread_mutex_lock(&g_ext.call_mu);
                if (ext_ensure_driver_locked()) {
                    int n = snprintf(req_buf, req_cap,
                                     "{\"api\":\"Driver.inputText\",\"this\":\"%s\","
                                     "\"args\":[{\"x\":%d,\"y\":%d},\"%s\"]}",
                                     g_ext.driver_ref, (int)tx, (int)ty, esc_buf);
                    if (n > 0 && (size_t)n < req_cap) {
                        char resp[512];
                        size_t resp_len = 0u;
                        rc = ext_call_through_locked(req_buf, resp, sizeof(resp), &resp_len);
                    }
                }
                pthread_mutex_unlock(&g_ext.call_mu);
            }
        }
        if (esc_buf != NULL) {
            ext_secure_wipe(esc_buf, esc_cap);
            free(esc_buf);
        }
        if (req_buf != NULL) {
            ext_secure_wipe(req_buf, req_cap);
            free(req_buf);
        }
    }

    if ((hdr->flags & UD_EXT_IFLAG_WANT_ACK) != 0u || rc != 0) {
        send_input_ack((uint32_t)(hdr->pts_us & 0xFFFFFFFFULL), rc);
    }
}

/* ============================================================================
 * Exported uitest Extension Entrypoints
 * ============================================================================ */

__attribute__((visibility("default")))
UdRetCode UiTestExtension_OnInit(UdUiTestPort port, size_t argc, char **argv)
{
    memset(&g_ext, 0, sizeof(g_ext));
    g_ext.sock_fd = -1;
    g_ext.vs_id = UINT64_MAX;
    g_ext.mirror_group_id = UINT64_MAX;
    g_ext.port = port;

    if (argc < 2u || argv == NULL || argv[0] == NULL || argv[1] == NULL) {
        return UD_RETCODE_FAIL;
    }
    if (strlen(argv[0]) == 0u || strlen(argv[0]) >= sizeof(g_ext.sock_name) ||
        strlen(argv[1]) != UD_EXT_AUTH_HEX_LEN) {
        return UD_RETCODE_FAIL;
    }
    ext_strlcpy(g_ext.sock_name, argv[0], sizeof(g_ext.sock_name));
    ext_strlcpy(g_ext.auth_hex, argv[1], sizeof(g_ext.auth_hex));

    if (port.initLowLevelFunctions == NULL) {
        return UD_RETCODE_FAIL;
    }
    /* OpenHarmony arkxtest ABI size handshake: pass sizeof(low) in first slot */
    uintptr_t sz_handshake = (uintptr_t)sizeof(g_ext.low);
    memcpy(&g_ext.low.callThroughMessage, &sz_handshake, sizeof(g_ext.low.callThroughMessage));
    if (port.initLowLevelFunctions(&g_ext.low) != UD_RETCODE_SUCCESS) {
        return UD_RETCODE_FAIL;
    }
    g_ext.low_ready = true;

    if (pthread_mutex_init(&g_ext.tx_mu, NULL) != 0) {
        return UD_RETCODE_FAIL;
    }
    if (pthread_mutex_init(&g_ext.csd_mu, NULL) != 0) {
        pthread_mutex_destroy(&g_ext.tx_mu);
        return UD_RETCODE_FAIL;
    }
    if (pthread_mutex_init(&g_ext.call_mu, NULL) != 0) {
        pthread_mutex_destroy(&g_ext.csd_mu);
        pthread_mutex_destroy(&g_ext.tx_mu);
        return UD_RETCODE_FAIL;
    }
    g_ext.sync_init = true;

    resolve_all_apis();
    query_display_metrics();
    return UD_RETCODE_SUCCESS;
}

__attribute__((visibility("default")))
UdRetCode UiTestExtension_OnRun(void)
{
    if (!g_ext.sync_init) {
        return UD_RETCODE_FAIL;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return UD_RETCODE_FAIL;
    }

    int sndbuf = 512 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    struct timeval stv = {0, 500000}; /* 500 ms send timeout to prevent callback hang */
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t nlen = strlen(g_ext.sock_name);
    if (nlen == 0u || nlen + 1u >= sizeof(addr.sun_path)) {
        close(fd);
        return UD_RETCODE_FAIL;
    }
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, g_ext.sock_name, nlen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);

    if (connect(fd, (const struct sockaddr *)&addr, addrlen) != 0) {
        close(fd);
        return UD_RETCODE_FAIL;
    }

    pthread_mutex_lock(&g_ext.tx_mu);
    g_ext.sock_fd = fd;
    pthread_mutex_unlock(&g_ext.tx_mu);

    /* 1. Authenticate immediately with 32-byte hex secret from argv[1] */
    if (!send_ext_packet(UD_EXT_MSG_AUTH, 0u, 0u, ext_monotonic_us(),
                         (const uint8_t *)g_ext.auth_hex, UD_EXT_AUTH_HEX_LEN)) {
        goto cleanup;
    }

    /* 2. Advertise detected engine capability & display dimensions */
    {
        bool can_h264 = (g_ext.api.venc_ok && g_ext.api.vs_ok);
        uint32_t init_w = align16_clamped(g_ext.logical_w / 2u);
        uint32_t init_h = align16_clamped(g_ext.logical_h / 2u);
        /* LTPO displays often idle at 60Hz on lockscreen while ramping to 120Hz on touch;
         * advertise 120Hz hardware H.264 headroom so encoder bitrate/stream control aren't capped at 60. */
        uint32_t init_fps = can_h264 ? 120u : 30u;
        send_ext_hello(can_h264 ? "h264_vs" : "copyscreen",
                       init_w, init_h,
                       g_ext.logical_w, g_ext.logical_h,
                       init_fps);
    }

    /* 3. Main command dispatch loop */
    uint8_t cmd_payload[4608];
    while (atomic_load(&g_ext.stop_requested) == 0) {
        if (atomic_load(&g_ext.encoder_errored) != 0 &&
            g_ext.active_engine == UD_ENGINE_H264_VS) {
            atomic_store(&g_ext.encoder_errored, 0);
            stop_stream_locked_main();
            if (start_engine_b_copyscreen(50u)) {
                send_ext_hello("copyscreen", g_ext.enc_w, g_ext.enc_h,
                               g_ext.logical_w, g_ext.logical_h, g_ext.target_fps);
            }
        }

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 100);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfd.revents & POLLIN) == 0) {
            break;
        }

        uint8_t raw_hdr[UD_EXT_HDR_SIZE];
        if (!recv_exact(fd, raw_hdr, sizeof(raw_hdr))) {
            break;
        }
        ud_ext_hdr_t hdr;
        if (!ud_ext_decode_hdr(raw_hdr, &hdr)) {
            break;
        }
        if (hdr.len > sizeof(cmd_payload)) {
            break;
        }
        if (hdr.len > 0u && !recv_exact(fd, cmd_payload, hdr.len)) {
            break;
        }

        switch (hdr.type) {
        case UD_EXT_CMD_START_STREAM:
            if (hdr.len == UD_EXT_START_STREAM_LEN) {
                ud_ext_start_stream_cmd_t sc;
                ud_ext_decode_start_stream(cmd_payload, &sc);
                handle_start_stream(&sc);
            }
            break;
        case UD_EXT_CMD_STOP_STREAM:
            stop_stream_locked_main();
            break;
        case UD_EXT_CMD_REQ_IDR:
            if (g_ext.active_engine == UD_ENGINE_H264_VS) {
                request_encoder_idr();
            }
            break;
        case UD_EXT_CMD_TOUCH:
            if (hdr.len == UD_EXT_TOUCH_CMD_LEN) {
                ud_ext_touch_cmd_t tc;
                ud_ext_decode_touch(cmd_payload, &tc);
                handle_touch_cmd(&hdr, &tc);
            }
            break;
        case UD_EXT_CMD_KEY:
            if (hdr.len == UD_EXT_KEY_CMD_LEN) {
                ud_ext_key_cmd_t kc;
                ud_ext_decode_key(cmd_payload, &kc);
                handle_key_cmd(&hdr, &kc);
            }
            break;
        case UD_EXT_CMD_TEXT:
            handle_text_cmd(&hdr, cmd_payload, hdr.len);
            if (hdr.len > 0u) {
                ext_secure_wipe(cmd_payload, hdr.len);
            }
            break;
        case UD_EXT_CMD_PING:
            (void)send_ext_packet(UD_EXT_MSG_LOG, 0u, 0u, ext_monotonic_us(),
                                  (const uint8_t *)"pong", 4u);
            break;
        case UD_EXT_CMD_SHUTDOWN:
            atomic_store(&g_ext.stop_requested, 1);
            break;
        default:
            break;
        }
    }

cleanup:
    release_active_touch_if_needed();
    stop_stream_locked_main();

    pthread_mutex_lock(&g_ext.tx_mu);
    if (g_ext.sock_fd >= 0) {
        close(g_ext.sock_fd);
        g_ext.sock_fd = -1;
    }
    free(g_ext.idr_merge_buf);
    g_ext.idr_merge_buf = NULL;
    g_ext.idr_merge_cap = 0u;
    pthread_mutex_unlock(&g_ext.tx_mu);

    ext_secure_wipe(g_ext.auth_hex, sizeof(g_ext.auth_hex));
    pthread_mutex_destroy(&g_ext.call_mu);
    pthread_mutex_destroy(&g_ext.csd_mu);
    pthread_mutex_destroy(&g_ext.tx_mu);
    g_ext.sync_init = false;
    return UD_RETCODE_SUCCESS;
}
