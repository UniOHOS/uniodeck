#ifndef UNIODECK_NOISE_IK_H
#define UNIODECK_NOISE_IK_H

#include "agent_config.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_NOISE_PROTOCOL_NAME      "Noise_IK_25519_ChaChaPoly_BLAKE2b"
#define UD_NOISE_PROLOGUE           "uniodeck-v1"
#define UD_NOISE_PROLOGUE_LEN       11u
#define UD_NOISE_ACK_PAYLOAD        "UNIODECK_ACK_V1"
#define UD_NOISE_ACK_PAYLOAD_LEN    15u

#define UD_NOISE_KEY_LEN            32u
#define UD_NOISE_HASH_LEN           64u
#define UD_NOISE_BLOCK_LEN          128u
#define UD_NOISE_TAG_LEN            16u
#define UD_NOISE_NONCE_LEN          12u

#define UD_NOISE_SESSION_PAYLOAD_MIN 8u
#define UD_NOISE_SESSION_PAYLOAD_MAX 48u
#define UD_NOISE_MSG1_MIN_LEN       104u
#define UD_NOISE_MSG1_MAX_LEN       144u
#define UD_NOISE_MSG2_LEN           63u

#define UD_NOISE_MAX_WIRE_LEN       65535u
#define UD_NOISE_MAX_PT_LEN         65519u
#define UD_NOISE_CHUNK_PT_MAX       65000u

#define UD_TOFU_MAX_HOSTS           8u
#define UD_NOISE_MAX_PENDING        4u
#define UD_NOISE_HANDSHAKE_TTL_US   3000000ULL

typedef struct ud_noise_cipher {
    uint8_t key[UD_NOISE_KEY_LEN];
    uint64_t nonce;
    bool has_key;
} ud_noise_cipher_t;

typedef struct ud_noise_sym {
    ud_noise_cipher_t cipher;
    uint8_t ck[UD_NOISE_HASH_LEN];
    uint8_t h[UD_NOISE_HASH_LEN];
} ud_noise_sym_t;

typedef struct ud_noise_initiator_hs {
    ud_noise_sym_t sym;
    uint8_t s_priv[UD_NOISE_KEY_LEN];
    uint8_t s_pub[UD_NOISE_KEY_LEN];
    uint8_t e_priv[UD_NOISE_KEY_LEN];
    uint8_t e_pub[UD_NOISE_KEY_LEN];
    uint8_t rs_pub[UD_NOISE_KEY_LEN];
    uint64_t conn_epoch;
    char session_id[41];
    bool msg1_sent;
} ud_noise_initiator_hs_t;

typedef struct ud_noise_session {
    ud_noise_cipher_t tx;
    ud_noise_cipher_t rx;
    uint8_t handshake_hash[UD_NOISE_HASH_LEN];
    uint8_t remote_static_pub[UD_NOISE_KEY_LEN];
    uint64_t conn_epoch;
    char session_id[41];
    bool is_initiator;
    bool committed;
    bool active;
} ud_noise_session_t;

typedef struct ud_tofu_entry {
    uint8_t pubkey[UD_NOISE_KEY_LEN];
    char label[40];
    uint64_t paired_at_ms;
    bool used;
} ud_tofu_entry_t;

typedef struct ud_tofu_store {
    pthread_mutex_t mu;
    bool initialized;
    uint8_t device_static_priv[UD_NOISE_KEY_LEN];
    uint8_t device_static_pub[UD_NOISE_KEY_LEN];
    ud_tofu_entry_t hosts[UD_TOFU_MAX_HOSTS];
    size_t host_count;
    char store_path[UD_MAX_PATH_SHORT];
} ud_tofu_store_t;

typedef struct ud_noise_pending_slot {
    bool in_use;
    int fd;
    uint64_t created_pts_us;
    ud_noise_session_t session;
} ud_noise_pending_slot_t;

typedef struct ud_noise_pending_table {
    ud_noise_pending_slot_t slots[UD_NOISE_MAX_PENDING];
    uint64_t committed_conn_epoch;
    bool has_committed_epoch;
} ud_noise_pending_table_t;

/* RFC 2104 HMAC-BLAKE2b (unkeyed crypto_blake2b) & Noise HKDF */
void ud_hmac_blake2b(uint8_t out[UD_NOISE_HASH_LEN],
                     const uint8_t *key,
                     size_t key_len,
                     const uint8_t *data,
                     size_t data_len);
void ud_hkdf_blake2b(uint8_t out1[UD_NOISE_HASH_LEN],
                     uint8_t out2[UD_NOISE_HASH_LEN],
                     const uint8_t ck[UD_NOISE_HASH_LEN],
                     const uint8_t *ikm,
                     size_t ikm_len);

/* X25519 keygen & DH with all-zero rejection */
ud_status_t ud_noise_keygen(uint8_t priv[UD_NOISE_KEY_LEN],
                            uint8_t pub[UD_NOISE_KEY_LEN]);
ud_status_t ud_noise_dh(uint8_t out[UD_NOISE_KEY_LEN],
                        const uint8_t priv[UD_NOISE_KEY_LEN],
                        const uint8_t pub[UD_NOISE_KEY_LEN]);

/* CipherState with fresh crypto_aead_init_ietf + crypto_wipe & UINT64_MAX fail-closed */
void ud_noise_cipher_init(ud_noise_cipher_t *c, const uint8_t key[UD_NOISE_KEY_LEN]);
void ud_noise_cipher_wipe(ud_noise_cipher_t *c);
ud_status_t ud_noise_cipher_encrypt(ud_noise_cipher_t *c,
                                    const uint8_t *ad,
                                    size_t ad_len,
                                    const uint8_t *pt,
                                    size_t pt_len,
                                    uint8_t *out_ct_and_tag,
                                    size_t out_cap,
                                    size_t *out_len);
ud_status_t ud_noise_cipher_decrypt(ud_noise_cipher_t *c,
                                    const uint8_t *ad,
                                    size_t ad_len,
                                    const uint8_t *ct_and_tag,
                                    size_t ct_len,
                                    uint8_t *out_pt,
                                    size_t out_cap,
                                    size_t *out_len);

/* Noise_IK Handshake (Initiator & Responder) */
ud_status_t ud_noise_initiator_write_msg1(ud_noise_initiator_hs_t *hs,
                                          const uint8_t init_static_priv[UD_NOISE_KEY_LEN],
                                          const uint8_t resp_static_pub[UD_NOISE_KEY_LEN],
                                          const uint8_t *opt_eph_priv,
                                          uint64_t conn_epoch,
                                          const char *session_id,
                                          uint8_t *out_msg1,
                                          size_t out_cap,
                                          size_t *out_len);
ud_status_t ud_noise_initiator_read_msg2(ud_noise_initiator_hs_t *hs,
                                         const uint8_t *msg2,
                                         size_t msg2_len,
                                         ud_noise_session_t *out_session);
void ud_noise_initiator_wipe(ud_noise_initiator_hs_t *hs);

ud_status_t ud_noise_responder_handshake(const ud_tofu_store_t *tofu,
                                         const uint8_t resp_static_priv[UD_NOISE_KEY_LEN],
                                         const uint8_t *opt_eph_priv,
                                         const uint8_t *msg1,
                                         size_t msg1_len,
                                         uint8_t out_msg2[UD_NOISE_MSG2_LEN],
                                         size_t *out_msg2_len,
                                         ud_noise_session_t *out_pending);

/* Transport encrypt/decrypt */
ud_status_t ud_noise_session_encrypt(ud_noise_session_t *sess,
                                     const uint8_t *pt,
                                     size_t pt_len,
                                     uint8_t *out_ct,
                                     size_t out_cap,
                                     size_t *out_len);
ud_status_t ud_noise_session_decrypt(ud_noise_session_t *sess,
                                     const uint8_t *ct,
                                     size_t ct_len,
                                     uint8_t *out_pt,
                                     size_t out_cap,
                                     size_t *out_len);
void ud_noise_session_wipe(ud_noise_session_t *sess);

/* Pending handshake table & Msg 1 delayed commit */
void ud_noise_pending_init(ud_noise_pending_table_t *tbl);
void ud_noise_pending_release_slot(ud_noise_pending_table_t *tbl,
                                   size_t slot_idx,
                                   bool close_fd);
void ud_noise_pending_wipe_all(ud_noise_pending_table_t *tbl);
void ud_noise_pending_prune_expired(ud_noise_pending_table_t *tbl, uint64_t now_pts_us);
ud_status_t ud_noise_pending_insert(ud_noise_pending_table_t *tbl,
                                    int fd,
                                    uint64_t now_pts_us,
                                    const ud_noise_session_t *pending_sess,
                                    size_t *out_slot);
ud_status_t ud_noise_pending_commit_on_first_frame_at(ud_noise_pending_table_t *tbl,
                                                      size_t slot_idx,
                                                      uint64_t now_pts_us,
                                                      const uint8_t *wire_ct,
                                                      size_t wire_len,
                                                      ud_noise_session_t *active_sess,
                                                      uint8_t *out_pt,
                                                      size_t out_pt_cap,
                                                      size_t *out_pt_len);
ud_status_t ud_noise_pending_commit_on_first_frame(ud_noise_pending_table_t *tbl,
                                                   size_t slot_idx,
                                                   const uint8_t *wire_ct,
                                                   size_t wire_len,
                                                   ud_noise_session_t *active_sess,
                                                   uint8_t *out_pt,
                                                   size_t out_pt_cap,
                                                   size_t *out_pt_len);

/* u16_be length-prefixed wire message IO */
ud_status_t ud_noise_send_framed(int fd, const uint8_t *msg, size_t len);
ud_status_t ud_noise_recv_framed(int fd,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len,
                                 int timeout_ms);

/* TOFU store (tofu_store.c) */
ud_status_t ud_tofu_init(ud_tofu_store_t *store, const char *store_path);
void ud_tofu_destroy(ud_tofu_store_t *store);
ud_status_t ud_tofu_pair_host(ud_tofu_store_t *store,
                              const uint8_t host_pub[UD_NOISE_KEY_LEN],
                              const char *label);
bool ud_tofu_is_authorized(const ud_tofu_store_t *store,
                           const uint8_t host_pub[UD_NOISE_KEY_LEN]);
ud_status_t ud_tofu_revoke_host(ud_tofu_store_t *store,
                                const uint8_t host_pub[UD_NOISE_KEY_LEN]);
ud_status_t ud_tofu_rotate_host(ud_tofu_store_t *store,
                                const uint8_t old_pub[UD_NOISE_KEY_LEN],
                                const uint8_t new_pub[UD_NOISE_KEY_LEN],
                                const char *label);
ud_status_t ud_tofu_save(ud_tofu_store_t *store);
ud_status_t ud_tofu_load(ud_tofu_store_t *store);
ud_status_t ud_tofu_get_device_pubkey(const ud_tofu_store_t *store,
                                      uint8_t out_pub[UD_NOISE_KEY_LEN]);
ud_status_t ud_tofu_get_device_privkey(const ud_tofu_store_t *store,
                                       uint8_t out_priv[UD_NOISE_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_NOISE_IK_H */
