#ifndef UNIODECK_UITEST_EXT_PROTO_H
#define UNIODECK_UITEST_EXT_PROTO_H

/* ============================================================================
 * UnioDeck Binary UDS Bridge Protocol & Verified HarmonyOS 7.0 Extension ABI
 *
 * Self-contained pure-C11 header shared by:
 *   1. device-agent/uitest-ext/uniodeck_uitest_ext.c (libuniodeck_uitest_ext.so)
 *   2. device-agent/src/uitest_bridge.c (uniodeck-agent)
 *   3. device-agent/tests/test_uitest_bridge.c (5-mode host test suite)
 *
 * Zero C++ / libc++_shared / nanopb / monocypher dependencies.
 * ============================================================================ */

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------------------
 * 1. Binary UDS Wire Framing (16-byte Little-Endian Header)
 *    Layout: [u8 type][u8 flags][u16 reserved][u32 len][u64 pts_us][payload]
 * ---------------------------------------------------------------------------- */

#define UD_EXT_HDR_SIZE           16u
#define UD_EXT_MAX_PAYLOAD        (4u * 1024u * 1024u)
#define UD_EXT_AUTH_HEX_LEN       32u
#define UD_EXT_START_STREAM_LEN   12u
#define UD_EXT_TOUCH_CMD_LEN      12u
#define UD_EXT_KEY_CMD_LEN        8u
#define UD_EXT_TEXT_HDR_LEN       8u
#define UD_EXT_TEXT_MAX_BYTES     4096u
#define UD_EXT_TEXT_MAX_PAYLOAD   (UD_EXT_TEXT_HDR_LEN + UD_EXT_TEXT_MAX_BYTES)
#define UD_EXT_INPUT_ACK_LEN      8u

/* Extension -> Agent message types */
#define UD_EXT_MSG_AUTH           0x00u
#define UD_EXT_MSG_HELLO          0x01u
#define UD_EXT_MSG_VIDEO_H264     0x02u
#define UD_EXT_MSG_VIDEO_JPEG     0x03u
#define UD_EXT_MSG_INPUT_ACK      0x04u
#define UD_EXT_MSG_LOG            0x05u

/* Agent -> Extension command types */
#define UD_EXT_CMD_START_STREAM   0x10u
#define UD_EXT_CMD_STOP_STREAM    0x11u
#define UD_EXT_CMD_REQ_IDR        0x12u
#define UD_EXT_CMD_TOUCH          0x13u
#define UD_EXT_CMD_KEY            0x14u
#define UD_EXT_CMD_PING           0x15u
#define UD_EXT_CMD_SHUTDOWN       0x16u
#define UD_EXT_CMD_TEXT           0x17u

#ifndef UD_INPUT_MOD_SHIFT
#define UD_INPUT_MOD_SHIFT 0x01u
#define UD_INPUT_MOD_CTRL  0x02u
#define UD_INPUT_MOD_ALT   0x04u
#define UD_INPUT_MOD_META  0x08u
#endif

/* Video frame flags (UD_EXT_MSG_VIDEO_H264) */
#define UD_EXT_VFLAG_KEYFRAME     0x01u
#define UD_EXT_VFLAG_CODEC_CONFIG 0x02u

/* Input command flags (UD_EXT_CMD_TOUCH / UD_EXT_CMD_KEY) */
#define UD_EXT_IFLAG_WANT_ACK     0x01u

/* Touch stages */
#define UD_EXT_TOUCH_DOWN         1u
#define UD_EXT_TOUCH_MOVE         2u
#define UD_EXT_TOUCH_UP           3u
#define UD_EXT_TOUCH_CANCEL       4u

/* Key actions */
#define UD_EXT_KEY_DOWN           1u
#define UD_EXT_KEY_UP             2u
#define UD_EXT_KEY_CLICK          3u

typedef struct ud_ext_hdr {
    uint8_t type;
    uint8_t flags;
    uint16_t reserved;
    uint32_t len;
    uint64_t pts_us; /* For TOUCH/KEY commands: low 32 bits carry input sequence id */
} ud_ext_hdr_t;

_Static_assert(sizeof(ud_ext_hdr_t) == UD_EXT_HDR_SIZE, "ud_ext_hdr_t must be 16 bytes");

typedef struct ud_ext_start_stream_cmd {
    uint32_t target_fps;
    uint32_t bitrate;
    uint16_t scale_pct;
    uint8_t prefer_h264;
    uint8_t pad;
} ud_ext_start_stream_cmd_t;

typedef struct ud_ext_touch_cmd {
    uint8_t stage;
    uint8_t slot;
    uint16_t pad;
    int32_t x;
    int32_t y;
} ud_ext_touch_cmd_t;

typedef struct ud_ext_key_cmd {
    uint8_t action;
    uint8_t modifiers; /* UD_INPUT_MOD_* bitmask (bit0=Shift, bit1=Ctrl, bit2=Alt, bit3=Meta) */
    uint8_t pad[2];
    int32_t ohos_keycode;
} ud_ext_key_cmd_t;

_Static_assert(sizeof(ud_ext_key_cmd_t) == UD_EXT_KEY_CMD_LEN, "ud_ext_key_cmd_t must be 8 bytes");

typedef struct ud_ext_text_hdr {
    int32_t x;
    int32_t y;
} ud_ext_text_hdr_t;

_Static_assert(sizeof(ud_ext_text_hdr_t) == UD_EXT_TEXT_HDR_LEN, "ud_ext_text_hdr_t must be 8 bytes");

typedef struct ud_ext_input_ack {
    uint32_t seq;
    int32_t rc;
} ud_ext_input_ack_t;

static inline uint16_t ud_ext_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void ud_ext_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline uint32_t ud_ext_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void ud_ext_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint64_t ud_ext_le64(const uint8_t *p)
{
    return ((uint64_t)ud_ext_le32(p)) |
           ((uint64_t)ud_ext_le32(p + 4) << 32);
}

static inline void ud_ext_put_le64(uint8_t *p, uint64_t v)
{
    ud_ext_put_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    ud_ext_put_le32(p + 4, (uint32_t)(v >> 32));
}

static inline void ud_ext_encode_hdr(const ud_ext_hdr_t *h, uint8_t out[UD_EXT_HDR_SIZE])
{
    out[0] = h->type;
    out[1] = h->flags;
    ud_ext_put_le16(out + 2, h->reserved);
    ud_ext_put_le32(out + 4, h->len);
    ud_ext_put_le64(out + 8, h->pts_us);
}

static inline bool ud_ext_decode_hdr(const uint8_t in[UD_EXT_HDR_SIZE], ud_ext_hdr_t *out)
{
    if (in == NULL || out == NULL) {
        return false;
    }
    out->type = in[0];
    out->flags = in[1];
    out->reserved = ud_ext_le16(in + 2);
    out->len = ud_ext_le32(in + 4);
    out->pts_us = ud_ext_le64(in + 8);
    if (out->len > UD_EXT_MAX_PAYLOAD) {
        return false;
    }
    return true;
}

static inline void ud_ext_encode_start_stream(const ud_ext_start_stream_cmd_t *cmd,
                                              uint8_t out[UD_EXT_START_STREAM_LEN])
{
    ud_ext_put_le32(out + 0, cmd->target_fps);
    ud_ext_put_le32(out + 4, cmd->bitrate);
    ud_ext_put_le16(out + 8, cmd->scale_pct);
    out[10] = cmd->prefer_h264;
    out[11] = cmd->pad;
}

static inline void ud_ext_decode_start_stream(const uint8_t in[UD_EXT_START_STREAM_LEN],
                                              ud_ext_start_stream_cmd_t *out)
{
    out->target_fps = ud_ext_le32(in + 0);
    out->bitrate = ud_ext_le32(in + 4);
    out->scale_pct = ud_ext_le16(in + 8);
    out->prefer_h264 = in[10];
    out->pad = in[11];
}

static inline void ud_ext_encode_touch(const ud_ext_touch_cmd_t *cmd,
                                       uint8_t out[UD_EXT_TOUCH_CMD_LEN])
{
    out[0] = cmd->stage;
    out[1] = cmd->slot;
    ud_ext_put_le16(out + 2, cmd->pad);
    ud_ext_put_le32(out + 4, (uint32_t)cmd->x);
    ud_ext_put_le32(out + 8, (uint32_t)cmd->y);
}

static inline void ud_ext_decode_touch(const uint8_t in[UD_EXT_TOUCH_CMD_LEN],
                                       ud_ext_touch_cmd_t *out)
{
    out->stage = in[0];
    out->slot = in[1];
    out->pad = ud_ext_le16(in + 2);
    out->x = (int32_t)ud_ext_le32(in + 4);
    out->y = (int32_t)ud_ext_le32(in + 8);
}

static inline void ud_ext_encode_key(const ud_ext_key_cmd_t *cmd,
                                     uint8_t out[UD_EXT_KEY_CMD_LEN])
{
    out[0] = cmd->action;
    out[1] = cmd->modifiers;
    out[2] = cmd->pad[0];
    out[3] = cmd->pad[1];
    ud_ext_put_le32(out + 4, (uint32_t)cmd->ohos_keycode);
}

static inline void ud_ext_decode_key(const uint8_t in[UD_EXT_KEY_CMD_LEN],
                                     ud_ext_key_cmd_t *out)
{
    out->action = in[0];
    out->modifiers = in[1];
    out->pad[0] = in[2];
    out->pad[1] = in[3];
    out->ohos_keycode = (int32_t)ud_ext_le32(in + 4);
}

static inline void ud_ext_encode_text_hdr(const ud_ext_text_hdr_t *th,
                                          uint8_t out[UD_EXT_TEXT_HDR_LEN])
{
    ud_ext_put_le32(out + 0, (uint32_t)th->x);
    ud_ext_put_le32(out + 4, (uint32_t)th->y);
}

static inline void ud_ext_decode_text_hdr(const uint8_t in[UD_EXT_TEXT_HDR_LEN],
                                          ud_ext_text_hdr_t *out)
{
    out->x = (int32_t)ud_ext_le32(in + 0);
    out->y = (int32_t)ud_ext_le32(in + 4);
}

static inline void ud_ext_encode_input_ack(const ud_ext_input_ack_t *ack,
                                           uint8_t out[UD_EXT_INPUT_ACK_LEN])
{
    ud_ext_put_le32(out + 0, ack->seq);
    ud_ext_put_le32(out + 4, (uint32_t)ack->rc);
}

static inline void ud_ext_decode_input_ack(const uint8_t in[UD_EXT_INPUT_ACK_LEN],
                                           ud_ext_input_ack_t *out)
{
    out->seq = ud_ext_le32(in + 0);
    out->rc = (int32_t)ud_ext_le32(in + 4);
}

/* ----------------------------------------------------------------------------
 * 2. OpenHarmony uitest extension_c_api.h ABI (Apache-2.0 arkxtest)
 * ---------------------------------------------------------------------------- */

typedef int32_t UdRetCode;
#define UD_RETCODE_SUCCESS 0
#define UD_RETCODE_FAIL    (-1)

typedef struct UdUiText {
    const char *data;
    size_t size;
} UdUiText;

typedef struct UdUiRecvBuf {
    uint8_t *data;
    size_t capacity;
    size_t *size;
} UdUiRecvBuf;

typedef void (*UdUiDataCallback)(UdUiText bytes);

typedef struct UdUiLowLevelFunctions {
    UdRetCode (*callThroughMessage)(UdUiText in, UdUiRecvBuf out, bool *fatalError);
    UdRetCode (*setCallbackMessageHandler)(UdUiDataCallback handler);
    UdRetCode (*atomicTouch)(int32_t stage, int32_t px, int32_t py);
    UdRetCode (*startCapture)(UdUiText name, UdUiDataCallback callback, UdUiText optJson);
    UdRetCode (*stopCapture)(UdUiText name);
    UdRetCode (*atomicMouseAction)(int32_t stage, int32_t px, int32_t py, int32_t btn);
} UdUiLowLevelFunctions;

typedef struct UdUiTestPort {
    UdRetCode (*getUiTestVersion)(UdUiRecvBuf out);
    UdRetCode (*printLog)(int32_t level, UdUiText tag, UdUiText format, va_list ap);
    UdRetCode (*getAndClearLastError)(int32_t *codeOut, UdUiRecvBuf msgOut);
    UdRetCode (*initLowLevelFunctions)(UdUiLowLevelFunctions *out);
} UdUiTestPort;

_Static_assert(sizeof(UdUiLowLevelFunctions) == 48u, "UdUiLowLevelFunctions must be 48 bytes");
_Static_assert(sizeof(UdUiTestPort) == 32u, "UdUiTestPort must be 32 bytes");

/* ----------------------------------------------------------------------------
 * 3. Verified HarmonyOS 7.0 libdm.z.so VirtualScreenOption & std::vector ABI
 *    Verified from libdm.z.so copy ctor @ 0xa6a00 & CreateVirtualScreen @ 0xb1cfc
 * ---------------------------------------------------------------------------- */

#define UD_NATIVE_WIN_MAGIC_WBUF 0x57425546u /* 'WBUF' */
#define UD_NATIVE_WIN_MAGIC_WIND 0x57494E44u /* 'WIND' */
#define UD_NATIVE_WIN_OFF_MAGIC  16u
#define UD_NATIVE_WIN_OFF_SURF   24u

typedef struct UdU64Vec {
    uint64_t *begin;
    uint64_t *end;
    uint64_t *cap;
} UdU64Vec;

_Static_assert(sizeof(UdU64Vec) == 24u, "UdU64Vec must match libc++ std::vector<uint64_t>");

typedef struct UdVirtualScreenOption {
    uint8_t name_sso[24];      /* +0: libc++ short string: [0]=(len<<1), [1..len]=ascii, rest 0 */
    uint32_t width;            /* +24 */
    uint32_t height;           /* +28 */
    float density;             /* +32 */
    uint32_t pad36;            /* +36 */
    void *surface_sptr;        /* +40: OHOS::Surface* (IncStrongRef before call, DecStrongRef after) */
    int32_t flags;             /* +48 */
    uint8_t is_for_shot;       /* +52: 1 */
    uint8_t pad53[3];          /* +53 */
    void *mission_begin;       /* +56: NULL */
    void *mission_end;         /* +64: NULL */
    void *mission_cap;         /* +72: NULL */
    uint32_t vs_type;          /* +80: 0 */
    uint8_t supports_focus;    /* +84: 0 */
    uint8_t pad85[3];          /* +85 */
    uint32_t flags88;          /* +88: 0 */
    uint8_t supports_input;    /* +92: 0 */
    uint8_t flag93;            /* +93: 0 */
    uint8_t pad94[2];          /* +94 */
    uint8_t str96[24];         /* +96: empty SSO (all zeros) */
    uint8_t str120[24];        /* +120: empty SSO (all zeros) */
    uint32_t u144;             /* +144: 0 */
    uint32_t u148;             /* +148: 0 */
    int32_t i152;              /* +152: 0 */
    int32_t i156;              /* +156: 0 */
    uint32_t u160;             /* +160: 0 */
    uint32_t u164;             /* +164: 0 */
    uint32_t u168;             /* +168: 0 */
    uint32_t pad172;           /* +172: 0 */
} UdVirtualScreenOption;

_Static_assert(sizeof(UdVirtualScreenOption) == 176u, "UdVirtualScreenOption ABI size must be 176");
_Static_assert(offsetof(UdVirtualScreenOption, width) == 24u, "width offset");
_Static_assert(offsetof(UdVirtualScreenOption, height) == 28u, "height offset");
_Static_assert(offsetof(UdVirtualScreenOption, density) == 32u, "density offset");
_Static_assert(offsetof(UdVirtualScreenOption, surface_sptr) == 40u, "surface_sptr offset");
_Static_assert(offsetof(UdVirtualScreenOption, flags) == 48u, "flags offset");
_Static_assert(offsetof(UdVirtualScreenOption, is_for_shot) == 52u, "is_for_shot offset");
_Static_assert(offsetof(UdVirtualScreenOption, mission_begin) == 56u, "mission_begin offset");
_Static_assert(offsetof(UdVirtualScreenOption, vs_type) == 80u, "vs_type offset");
_Static_assert(offsetof(UdVirtualScreenOption, supports_focus) == 84u, "supports_focus offset");
_Static_assert(offsetof(UdVirtualScreenOption, supports_input) == 92u, "supports_input offset");
_Static_assert(offsetof(UdVirtualScreenOption, str96) == 96u, "str96 offset");
_Static_assert(offsetof(UdVirtualScreenOption, str120) == 120u, "str120 offset");
_Static_assert(offsetof(UdVirtualScreenOption, u144) == 144u, "u144 offset");

static inline void ud_ext_set_sso_short(uint8_t sso[24], const char *ascii)
{
    memset(sso, 0, 24u);
    if (ascii == NULL) {
        return;
    }
    size_t n = strlen(ascii);
    if (n > 22u) {
        n = 22u;
    }
    sso[0] = (uint8_t)(n << 1);
    if (n > 0u) {
        memcpy(sso + 1, ascii, n);
    }
}

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_UITEST_EXT_PROTO_H */
