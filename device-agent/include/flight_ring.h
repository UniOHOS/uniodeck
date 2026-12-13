#ifndef UNIODECK_FLIGHT_RING_H
#define UNIODECK_FLIGHT_RING_H

#include "agent_config.h"
#include "proto_mux.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Total struct must fit strictly within <= 256 KiB static memory budget */
#define UD_FLIGHT_RING_STORAGE_BYTES (248u * 1024u)

typedef struct ud_flight_ring {
    pthread_mutex_t mu;
    bool initialized;
    size_t head;
    size_t tail;
    size_t used;
    size_t record_count;
    uint64_t evicted_count;
    uint64_t last_pts_us;
    uint8_t storage[UD_FLIGHT_RING_STORAGE_BYTES];
} ud_flight_ring_t;

_Static_assert(sizeof(ud_flight_ring_t) <= (256u * 1024u),
               "ud_flight_ring_t must stay statically <= 256 KiB");

typedef ud_status_t (*ud_flight_replay_cb)(const ud_mux_hdr_t *hdr,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           void *user_ctx);

ud_status_t ud_flight_ring_init(ud_flight_ring_t *ring);
void ud_flight_ring_destroy(ud_flight_ring_t *ring);
void ud_flight_ring_clear(ud_flight_ring_t *ring);

/* Only CH_LOGS (0x05) and CH_TELEMETRY (0x06) are accepted */
ud_status_t ud_flight_ring_push(ud_flight_ring_t *ring,
                                const ud_mux_hdr_t *hdr,
                                const uint8_t *payload);

/* Zero-loss replay of every record with hdr.pts_us > resume_from_pts_us */
ud_status_t ud_flight_ring_replay(ud_flight_ring_t *ring,
                                  uint64_t resume_from_pts_us,
                                  ud_flight_replay_cb cb,
                                  void *user_ctx,
                                  size_t *out_replayed);

size_t ud_flight_ring_count(ud_flight_ring_t *ring);
size_t ud_flight_ring_used_bytes(ud_flight_ring_t *ring);
uint64_t ud_flight_ring_evicted(ud_flight_ring_t *ring);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_FLIGHT_RING_H */
