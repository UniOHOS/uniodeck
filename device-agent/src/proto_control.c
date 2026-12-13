#include "proto_mux.h"

#include <pb_decode.h>
#include <pb_encode.h>
#include <string.h>

ud_status_t ud_control_encode(const uniodeck_proto_v1_ControlEnvelope *env,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len)
{
    if (env == NULL || out_buf == NULL || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    size_t limit = out_cap;
    if (limit > UD_MAX_CONTROL_PAYLOAD) {
        limit = UD_MAX_CONTROL_PAYLOAD;
    }
    pb_ostream_t stream = pb_ostream_from_buffer(out_buf, limit);
    if (!pb_encode(&stream, uniodeck_proto_v1_ControlEnvelope_fields, env)) {
        return UD_ERR_BOUNDS;
    }
    if (stream.bytes_written > UD_MAX_CONTROL_PAYLOAD) {
        return UD_ERR_BOUNDS;
    }
    *out_len = stream.bytes_written;
    return UD_OK;
}

ud_status_t ud_control_decode(const uint8_t *in_buf,
                              size_t in_len,
                              uniodeck_proto_v1_ControlEnvelope *out_env)
{
    if (out_env == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (in_len > UD_MAX_CONTROL_PAYLOAD) {
        return UD_ERR_BOUNDS;
    }
    if (in_len > 0u && in_buf == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    static const uint8_t k_empty[1] = {0};
    const uint8_t *src = (in_len > 0u) ? in_buf : k_empty;

    memset(out_env, 0, sizeof(*out_env));
    pb_istream_t stream = pb_istream_from_buffer(src, in_len);
    if (!pb_decode(&stream, uniodeck_proto_v1_ControlEnvelope_fields, out_env)) {
        return UD_ERR_PROTOCOL;
    }
    return UD_OK;
}
