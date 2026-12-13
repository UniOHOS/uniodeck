#define _GNU_SOURCE
#include "noise_ik.h"

#include "monocypher.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const uint8_t k_empty_byte[1] = {0};

/* ============================================================================
 * RFC 2104 HMAC-BLAKE2b (BLOCKLEN = 128, HASHLEN = 64)
 * Strictly uses unkeyed crypto_blake2b (never BLAKE2b native keyed mode).
 * ============================================================================ */

void ud_hmac_blake2b(uint8_t out[UD_NOISE_HASH_LEN],
                     const uint8_t *key,
                     size_t key_len,
                     const uint8_t *data,
                     size_t data_len)
{
    if (out == NULL) {
        return;
    }
    if ((key == NULL && key_len > 0u) || (data == NULL && data_len > 0u)) {
        crypto_wipe(out, UD_NOISE_HASH_LEN);
        return;
    }

    uint8_t k0[UD_NOISE_BLOCK_LEN];
    uint8_t pad[UD_NOISE_BLOCK_LEN];
    uint8_t inner[UD_NOISE_HASH_LEN];
    crypto_blake2b_ctx ctx;

    memset(k0, 0, sizeof(k0));
    if (key_len > UD_NOISE_BLOCK_LEN) {
        crypto_blake2b(k0, UD_NOISE_HASH_LEN, key, key_len);
    } else if (key_len > 0u) {
        memcpy(k0, key, key_len);
    }

    for (size_t i = 0; i < UD_NOISE_BLOCK_LEN; ++i) {
        pad[i] = (uint8_t)(k0[i] ^ 0x36u);
    }
    crypto_blake2b_init(&ctx, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, pad, UD_NOISE_BLOCK_LEN);
    if (data_len > 0u) {
        crypto_blake2b_update(&ctx, data, data_len);
    }
    crypto_blake2b_final(&ctx, inner);

    for (size_t i = 0; i < UD_NOISE_BLOCK_LEN; ++i) {
        pad[i] = (uint8_t)(k0[i] ^ 0x5cu);
    }
    crypto_blake2b_init(&ctx, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, pad, UD_NOISE_BLOCK_LEN);
    crypto_blake2b_update(&ctx, inner, UD_NOISE_HASH_LEN);
    crypto_blake2b_final(&ctx, out);

    crypto_wipe(k0, sizeof(k0));
    crypto_wipe(pad, sizeof(pad));
    crypto_wipe(inner, sizeof(inner));
    crypto_wipe(&ctx, sizeof(ctx));
}

void ud_hkdf_blake2b(uint8_t out1[UD_NOISE_HASH_LEN],
                     uint8_t out2[UD_NOISE_HASH_LEN],
                     const uint8_t ck[UD_NOISE_HASH_LEN],
                     const uint8_t *ikm,
                     size_t ikm_len)
{
    if (out1 == NULL || out2 == NULL || ck == NULL || (ikm == NULL && ikm_len > 0u)) {
        if (out1 != NULL) {
            crypto_wipe(out1, UD_NOISE_HASH_LEN);
        }
        if (out2 != NULL) {
            crypto_wipe(out2, UD_NOISE_HASH_LEN);
        }
        return;
    }

    uint8_t temp_key[UD_NOISE_HASH_LEN];
    uint8_t input2[UD_NOISE_HASH_LEN + 1u];
    const uint8_t one = 0x01u;

    ud_hmac_blake2b(temp_key, ck, UD_NOISE_HASH_LEN, ikm, ikm_len);
    ud_hmac_blake2b(out1, temp_key, UD_NOISE_HASH_LEN, &one, 1u);

    memcpy(input2, out1, UD_NOISE_HASH_LEN);
    input2[UD_NOISE_HASH_LEN] = 0x02u;
    ud_hmac_blake2b(out2, temp_key, UD_NOISE_HASH_LEN, input2, sizeof(input2));

    crypto_wipe(temp_key, sizeof(temp_key));
    crypto_wipe(input2, sizeof(input2));
}

/* ============================================================================
 * Curve25519 / X25519 with constant-time all-zero shared secret rejection
 * ============================================================================ */

ud_status_t ud_noise_keygen(uint8_t priv[UD_NOISE_KEY_LEN],
                            uint8_t pub[UD_NOISE_KEY_LEN])
{
    if (priv == NULL || pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_status_t st = ud_random_bytes(priv, UD_NOISE_KEY_LEN);
    if (st != UD_OK) {
        crypto_wipe(priv, UD_NOISE_KEY_LEN);
        crypto_wipe(pub, UD_NOISE_KEY_LEN);
        return st;
    }
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;
    crypto_x25519_public_key(pub, priv);
    return UD_OK;
}

ud_status_t ud_noise_dh(uint8_t out[UD_NOISE_KEY_LEN],
                        const uint8_t priv[UD_NOISE_KEY_LEN],
                        const uint8_t pub[UD_NOISE_KEY_LEN])
{
    if (out == NULL || priv == NULL || pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    crypto_x25519(out, priv, pub);

    uint8_t acc = 0u;
    for (size_t i = 0; i < UD_NOISE_KEY_LEN; ++i) {
        acc |= out[i];
    }
    if (acc == 0u) {
        crypto_wipe(out, UD_NOISE_KEY_LEN);
        return UD_ERR_CRYPTO;
    }
    return UD_OK;
}

/* ============================================================================
 * Noise CipherState: RFC 8439 IETF ChaCha20-Poly1305
 * Uses fresh crypto_aead_init_ietf + crypto_aead_write/read + crypto_wipe
 * per message (never 24-byte XChaCha20 one-shot API; never reuses ctx).
 * ============================================================================ */

void ud_noise_cipher_init(ud_noise_cipher_t *c, const uint8_t key[UD_NOISE_KEY_LEN])
{
    if (c == NULL || key == NULL) {
        return;
    }
    memcpy(c->key, key, UD_NOISE_KEY_LEN);
    c->nonce = 0u;
    c->has_key = true;
}

void ud_noise_cipher_wipe(ud_noise_cipher_t *c)
{
    if (c == NULL) {
        return;
    }
    crypto_wipe(c, sizeof(*c));
}

ud_status_t ud_noise_cipher_encrypt(ud_noise_cipher_t *c,
                                    const uint8_t *ad,
                                    size_t ad_len,
                                    const uint8_t *pt,
                                    size_t pt_len,
                                    uint8_t *out_ct_and_tag,
                                    size_t out_cap,
                                    size_t *out_len)
{
    if (c == NULL || out_ct_and_tag == NULL || out_len == NULL ||
        (ad == NULL && ad_len > 0u) || (pt == NULL && pt_len > 0u)) {
        return UD_ERR_INVALID_ARG;
    }
    if (!c->has_key) {
        return UD_ERR_CRYPTO;
    }
    if (c->nonce == UINT64_MAX) {
        return UD_ERR_NONCE_EXHAUSTED;
    }
    if (pt_len > SIZE_MAX - UD_NOISE_TAG_LEN || out_cap < pt_len + UD_NOISE_TAG_LEN) {
        return UD_ERR_BOUNDS;
    }

    uint8_t nonce12[UD_NOISE_NONCE_LEN];
    memset(nonce12, 0, 4u);
    ud_store64_le(nonce12 + 4u, c->nonce);

    /* Sentinel pointer is ONLY used when the corresponding length is strictly 0 */
    const uint8_t *ad_ptr = (ad_len > 0u) ? ad : k_empty_byte;
    const uint8_t *pt_ptr = (pt_len > 0u) ? pt : k_empty_byte;

    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, c->key, nonce12);
    crypto_aead_write(&ctx,
                      out_ct_and_tag,
                      out_ct_and_tag + pt_len,
                      ad_ptr,
                      ad_len,
                      pt_ptr,
                      pt_len);
    crypto_wipe(&ctx, sizeof(ctx));
    crypto_wipe(nonce12, sizeof(nonce12));

    c->nonce++;
    *out_len = pt_len + UD_NOISE_TAG_LEN;
    return UD_OK;
}

ud_status_t ud_noise_cipher_decrypt(ud_noise_cipher_t *c,
                                    const uint8_t *ad,
                                    size_t ad_len,
                                    const uint8_t *ct_and_tag,
                                    size_t ct_len,
                                    uint8_t *out_pt,
                                    size_t out_cap,
                                    size_t *out_len)
{
    if (c == NULL || ct_and_tag == NULL || out_len == NULL ||
        (ad == NULL && ad_len > 0u)) {
        return UD_ERR_INVALID_ARG;
    }
    if (!c->has_key) {
        return UD_ERR_CRYPTO;
    }
    if (c->nonce == UINT64_MAX) {
        return UD_ERR_NONCE_EXHAUSTED;
    }
    if (ct_len < UD_NOISE_TAG_LEN) {
        return UD_ERR_CRYPTO;
    }
    size_t plain_len = ct_len - UD_NOISE_TAG_LEN;
    if (plain_len > 0u && out_pt == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (plain_len > out_cap) {
        return UD_ERR_BOUNDS;
    }

    uint8_t nonce12[UD_NOISE_NONCE_LEN];
    memset(nonce12, 0, 4u);
    ud_store64_le(nonce12 + 4u, c->nonce);

    /* Sentinel pointer is ONLY used when ad_len == 0 */
    const uint8_t *ad_ptr = (ad_len > 0u) ? ad : k_empty_byte;
    uint8_t dummy_pt[1] = {0};
    uint8_t *pt_dst = (plain_len > 0u) ? out_pt : dummy_pt;

    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, c->key, nonce12);
    int rc = crypto_aead_read(&ctx,
                              pt_dst,
                              ct_and_tag + plain_len,
                              ad_ptr,
                              ad_len,
                              ct_and_tag,
                              plain_len);
    crypto_wipe(&ctx, sizeof(ctx));
    crypto_wipe(nonce12, sizeof(nonce12));

    if (rc != 0) {
        if (plain_len > 0u) {
            crypto_wipe(out_pt, plain_len);
        }
        return UD_ERR_CRYPTO;
    }
    c->nonce++;
    *out_len = plain_len;
    return UD_OK;
}

/* ============================================================================
 * Noise SymmetricState (Revision 34)
 * ============================================================================ */

static void sym_init(ud_noise_sym_t *sym, const uint8_t rs_pub[UD_NOISE_KEY_LEN])
{
    memset(sym, 0, sizeof(*sym));
    size_t name_len = strlen(UD_NOISE_PROTOCOL_NAME);
    /* 33 <= 64 (HASHLEN), so h = protocol_name || zeros */
    memcpy(sym->h, UD_NOISE_PROTOCOL_NAME, name_len);
    memcpy(sym->ck, sym->h, UD_NOISE_HASH_LEN);

    /* MixHash(prologue) */
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, sym->h, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, (const uint8_t *)UD_NOISE_PROLOGUE, UD_NOISE_PROLOGUE_LEN);
    crypto_blake2b_final(&ctx, sym->h);

    /* Pre-message <- s: MixHash(responder_static_pub) */
    crypto_blake2b_init(&ctx, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, sym->h, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, rs_pub, UD_NOISE_KEY_LEN);
    crypto_blake2b_final(&ctx, sym->h);
    crypto_wipe(&ctx, sizeof(ctx));
}

static void sym_mix_hash(ud_noise_sym_t *sym, const uint8_t *data, size_t len)
{
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, UD_NOISE_HASH_LEN);
    crypto_blake2b_update(&ctx, sym->h, UD_NOISE_HASH_LEN);
    if (len > 0u && data != NULL) {
        crypto_blake2b_update(&ctx, data, len);
    }
    crypto_blake2b_final(&ctx, sym->h);
    crypto_wipe(&ctx, sizeof(ctx));
}

static void sym_mix_key(ud_noise_sym_t *sym, const uint8_t *ikm, size_t ikm_len)
{
    uint8_t new_ck[UD_NOISE_HASH_LEN];
    uint8_t temp_k[UD_NOISE_HASH_LEN];
    ud_hkdf_blake2b(new_ck, temp_k, sym->ck, ikm, ikm_len);
    memcpy(sym->ck, new_ck, UD_NOISE_HASH_LEN);
    ud_noise_cipher_init(&sym->cipher, temp_k);
    crypto_wipe(new_ck, sizeof(new_ck));
    crypto_wipe(temp_k, sizeof(temp_k));
}

static ud_status_t sym_encrypt_and_hash(ud_noise_sym_t *sym,
                                        const uint8_t *pt,
                                        size_t pt_len,
                                        uint8_t *out,
                                        size_t out_cap,
                                        size_t *out_len)
{
    if (sym->cipher.has_key) {
        ud_status_t st = ud_noise_cipher_encrypt(&sym->cipher,
                                                 sym->h,
                                                 UD_NOISE_HASH_LEN,
                                                 pt,
                                                 pt_len,
                                                 out,
                                                 out_cap,
                                                 out_len);
        if (st != UD_OK) {
            return st;
        }
    } else {
        if (out_cap < pt_len) {
            return UD_ERR_BOUNDS;
        }
        if (pt_len > 0u) {
            memcpy(out, pt, pt_len);
        }
        *out_len = pt_len;
    }
    sym_mix_hash(sym, out, *out_len);
    return UD_OK;
}

static ud_status_t sym_decrypt_and_hash(ud_noise_sym_t *sym,
                                        const uint8_t *ct,
                                        size_t ct_len,
                                        uint8_t *out_pt,
                                        size_t out_cap,
                                        size_t *out_len)
{
    if (sym->cipher.has_key) {
        ud_status_t st = ud_noise_cipher_decrypt(&sym->cipher,
                                                 sym->h,
                                                 UD_NOISE_HASH_LEN,
                                                 ct,
                                                 ct_len,
                                                 out_pt,
                                                 out_cap,
                                                 out_len);
        if (st != UD_OK) {
            return st;
        }
    } else {
        if (out_cap < ct_len) {
            return UD_ERR_BOUNDS;
        }
        if (ct_len > 0u) {
            memcpy(out_pt, ct, ct_len);
        }
        *out_len = ct_len;
    }
    sym_mix_hash(sym, ct, ct_len);
    return UD_OK;
}

static void sym_split(ud_noise_sym_t *sym, ud_noise_cipher_t *c1, ud_noise_cipher_t *c2)
{
    uint8_t k1[UD_NOISE_HASH_LEN];
    uint8_t k2[UD_NOISE_HASH_LEN];
    ud_hkdf_blake2b(k1, k2, sym->ck, NULL, 0u);
    ud_noise_cipher_init(c1, k1);
    ud_noise_cipher_init(c2, k2);
    crypto_wipe(k1, sizeof(k1));
    crypto_wipe(k2, sizeof(k2));
}

/* ============================================================================
 * Noise_IK Initiator & Responder Handshake
 * ============================================================================ */

ud_status_t ud_noise_initiator_write_msg1(ud_noise_initiator_hs_t *hs,
                                          const uint8_t init_static_priv[UD_NOISE_KEY_LEN],
                                          const uint8_t resp_static_pub[UD_NOISE_KEY_LEN],
                                          const uint8_t *opt_eph_priv,
                                          uint64_t conn_epoch,
                                          const char *session_id,
                                          uint8_t *out_msg1,
                                          size_t out_cap,
                                          size_t *out_len)
{
    if (hs == NULL || init_static_priv == NULL || resp_static_pub == NULL ||
        session_id == NULL || out_msg1 == NULL || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    size_t sid_len = strnlen(session_id, 41u);
    if (sid_len > 40u) {
        return UD_ERR_BOUNDS;
    }
    size_t payload_len = 8u + sid_len;
    size_t total_len = 32u + 48u + payload_len + 16u;
    if (out_cap < total_len) {
        return UD_ERR_BOUNDS;
    }

    memset(hs, 0, sizeof(*hs));
    memcpy(hs->s_priv, init_static_priv, UD_NOISE_KEY_LEN);
    crypto_x25519_public_key(hs->s_pub, hs->s_priv);
    memcpy(hs->rs_pub, resp_static_pub, UD_NOISE_KEY_LEN);
    hs->conn_epoch = conn_epoch;
    ud_strlcpy(hs->session_id, session_id, sizeof(hs->session_id));

    if (opt_eph_priv != NULL) {
        memcpy(hs->e_priv, opt_eph_priv, UD_NOISE_KEY_LEN);
        crypto_x25519_public_key(hs->e_pub, hs->e_priv);
    } else {
        ud_status_t kst = ud_noise_keygen(hs->e_priv, hs->e_pub);
        if (kst != UD_OK) {
            ud_noise_initiator_wipe(hs);
            return kst;
        }
    }

    sym_init(&hs->sym, hs->rs_pub);

    /* -> e */
    memcpy(out_msg1, hs->e_pub, UD_NOISE_KEY_LEN);
    sym_mix_hash(&hs->sym, hs->e_pub, UD_NOISE_KEY_LEN);

    /* es: DH(ie, rs) */
    uint8_t dh[UD_NOISE_KEY_LEN];
    ud_status_t st = ud_noise_dh(dh, hs->e_priv, hs->rs_pub);
    if (st != UD_OK) {
        ud_noise_initiator_wipe(hs);
        return st;
    }
    sym_mix_key(&hs->sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* s: EncryptAndHash(is_pub) */
    size_t enc_s_len = 0u;
    st = sym_encrypt_and_hash(&hs->sym, hs->s_pub, UD_NOISE_KEY_LEN,
                              out_msg1 + 32u, 48u, &enc_s_len);
    if (st != UD_OK || enc_s_len != 48u) {
        ud_noise_initiator_wipe(hs);
        return UD_ERR_CRYPTO;
    }

    /* ss: DH(is, rs) */
    st = ud_noise_dh(dh, hs->s_priv, hs->rs_pub);
    if (st != UD_OK) {
        ud_noise_initiator_wipe(hs);
        return st;
    }
    sym_mix_key(&hs->sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* payload: conn_epoch(u64_le) || session_id */
    uint8_t payload[UD_NOISE_SESSION_PAYLOAD_MAX];
    ud_store64_le(payload, conn_epoch);
    if (sid_len > 0u) {
        memcpy(payload + 8u, session_id, sid_len);
    }
    size_t enc_pl_len = 0u;
    st = sym_encrypt_and_hash(&hs->sym, payload, payload_len,
                              out_msg1 + 80u, out_cap - 80u, &enc_pl_len);
    crypto_wipe(payload, sizeof(payload));
    if (st != UD_OK) {
        ud_noise_initiator_wipe(hs);
        return st;
    }

    hs->msg1_sent = true;
    *out_len = 80u + enc_pl_len;
    return UD_OK;
}

ud_status_t ud_noise_initiator_read_msg2(ud_noise_initiator_hs_t *hs,
                                         const uint8_t *msg2,
                                         size_t msg2_len,
                                         ud_noise_session_t *out_session)
{
    if (hs == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (!hs->msg1_sent || msg2 == NULL || out_session == NULL) {
        ud_noise_initiator_wipe(hs);
        return UD_ERR_INVALID_ARG;
    }
    if (msg2_len != UD_NOISE_MSG2_LEN) {
        ud_noise_initiator_wipe(hs);
        return UD_ERR_PROTOCOL;
    }

    /* <- e */
    const uint8_t *re_pub = msg2;
    sym_mix_hash(&hs->sym, re_pub, UD_NOISE_KEY_LEN);

    /* ee: DH(ie, re) */
    uint8_t dh[UD_NOISE_KEY_LEN];
    ud_status_t st = ud_noise_dh(dh, hs->e_priv, re_pub);
    if (st != UD_OK) {
        crypto_wipe(dh, sizeof(dh));
        ud_noise_initiator_wipe(hs);
        return st;
    }
    sym_mix_key(&hs->sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* se: DH(is, re) */
    st = ud_noise_dh(dh, hs->s_priv, re_pub);
    if (st != UD_OK) {
        crypto_wipe(dh, sizeof(dh));
        ud_noise_initiator_wipe(hs);
        return st;
    }
    sym_mix_key(&hs->sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* payload: "UNIODECK_ACK_V1" */
    uint8_t ack[UD_NOISE_ACK_PAYLOAD_LEN + 1u];
    size_t ack_len = 0u;
    st = sym_decrypt_and_hash(&hs->sym, msg2 + 32u, msg2_len - 32u,
                              ack, UD_NOISE_ACK_PAYLOAD_LEN, &ack_len);
    if (st != UD_OK || ack_len != UD_NOISE_ACK_PAYLOAD_LEN) {
        crypto_wipe(ack, sizeof(ack));
        ud_noise_initiator_wipe(hs);
        return UD_ERR_CRYPTO;
    }

    uint8_t diff = 0u;
    for (size_t i = 0; i < UD_NOISE_ACK_PAYLOAD_LEN; ++i) {
        diff |= (uint8_t)(ack[i] ^ (uint8_t)UD_NOISE_ACK_PAYLOAD[i]);
    }
    crypto_wipe(ack, sizeof(ack));
    if (diff != 0u) {
        ud_noise_initiator_wipe(hs);
        return UD_ERR_PROTOCOL;
    }

    memset(out_session, 0, sizeof(*out_session));
    sym_split(&hs->sym, &out_session->tx, &out_session->rx);
    memcpy(out_session->handshake_hash, hs->sym.h, UD_NOISE_HASH_LEN);
    memcpy(out_session->remote_static_pub, hs->rs_pub, UD_NOISE_KEY_LEN);
    out_session->conn_epoch = hs->conn_epoch;
    ud_strlcpy(out_session->session_id, hs->session_id, sizeof(out_session->session_id));
    out_session->is_initiator = true;
    out_session->committed = true;
    out_session->active = true;

    ud_noise_initiator_wipe(hs);
    return UD_OK;
}

void ud_noise_initiator_wipe(ud_noise_initiator_hs_t *hs)
{
    if (hs == NULL) {
        return;
    }
    crypto_wipe(hs, sizeof(*hs));
}

ud_status_t ud_noise_responder_handshake(const ud_tofu_store_t *tofu,
                                         const uint8_t resp_static_priv[UD_NOISE_KEY_LEN],
                                         const uint8_t *opt_eph_priv,
                                         const uint8_t *msg1,
                                         size_t msg1_len,
                                         uint8_t out_msg2[UD_NOISE_MSG2_LEN],
                                         size_t *out_msg2_len,
                                         ud_noise_session_t *out_pending)
{
    if (tofu == NULL || resp_static_priv == NULL || msg1 == NULL ||
        out_msg2 == NULL || out_msg2_len == NULL || out_pending == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (msg1_len < UD_NOISE_MSG1_MIN_LEN || msg1_len > UD_NOISE_MSG1_MAX_LEN) {
        return UD_ERR_PROTOCOL;
    }

    uint8_t rs_pub[UD_NOISE_KEY_LEN];
    crypto_x25519_public_key(rs_pub, resp_static_priv);

    ud_noise_sym_t sym;
    sym_init(&sym, rs_pub);

    /* -> e */
    const uint8_t *ie_pub = msg1;
    sym_mix_hash(&sym, ie_pub, UD_NOISE_KEY_LEN);

    /* es: DH(rs, ie) */
    uint8_t dh[UD_NOISE_KEY_LEN];
    ud_status_t st = ud_noise_dh(dh, resp_static_priv, ie_pub);
    if (st != UD_OK) {
        crypto_wipe(&sym, sizeof(sym));
        return st;
    }
    sym_mix_key(&sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* s: DecryptAndHash(enc_s) -> is_pub */
    uint8_t is_pub[UD_NOISE_KEY_LEN];
    size_t is_len = 0u;
    st = sym_decrypt_and_hash(&sym, msg1 + 32u, 48u, is_pub, sizeof(is_pub), &is_len);
    if (st != UD_OK || is_len != UD_NOISE_KEY_LEN) {
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return UD_ERR_CRYPTO;
    }

    /* Fail-closed TOFU authorization check before accepting */
    if (!ud_tofu_is_authorized(tofu, is_pub)) {
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return UD_ERR_AUTH;
    }

    /* ss: DH(rs, is) */
    st = ud_noise_dh(dh, resp_static_priv, is_pub);
    if (st != UD_OK) {
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return st;
    }
    sym_mix_key(&sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* payload: conn_epoch(u64_le) || session_id */
    uint8_t payload[UD_NOISE_SESSION_PAYLOAD_MAX];
    size_t payload_len = 0u;
    st = sym_decrypt_and_hash(&sym, msg1 + 80u, msg1_len - 80u,
                              payload, sizeof(payload), &payload_len);
    if (st != UD_OK || payload_len < UD_NOISE_SESSION_PAYLOAD_MIN ||
        payload_len > UD_NOISE_SESSION_PAYLOAD_MAX) {
        crypto_wipe(payload, sizeof(payload));
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return UD_ERR_CRYPTO;
    }

    uint64_t conn_epoch = ud_load64_le(payload);
    char session_id[41];
    size_t sid_len = payload_len - 8u;
    if (sid_len > 40u) {
        sid_len = 40u;
    }
    memcpy(session_id, payload + 8u, sid_len);
    session_id[sid_len] = '\0';
    crypto_wipe(payload, sizeof(payload));

    /* Generate responder ephemeral keypair */
    uint8_t re_priv[UD_NOISE_KEY_LEN];
    uint8_t re_pub[UD_NOISE_KEY_LEN];
    if (opt_eph_priv != NULL) {
        memcpy(re_priv, opt_eph_priv, UD_NOISE_KEY_LEN);
        crypto_x25519_public_key(re_pub, re_priv);
    } else {
        st = ud_noise_keygen(re_priv, re_pub);
        if (st != UD_OK) {
            crypto_wipe(is_pub, sizeof(is_pub));
            crypto_wipe(&sym, sizeof(sym));
            return st;
        }
    }

    /* <- e */
    memcpy(out_msg2, re_pub, UD_NOISE_KEY_LEN);
    sym_mix_hash(&sym, re_pub, UD_NOISE_KEY_LEN);

    /* ee: DH(re, ie) */
    st = ud_noise_dh(dh, re_priv, ie_pub);
    if (st != UD_OK) {
        crypto_wipe(re_priv, sizeof(re_priv));
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return st;
    }
    sym_mix_key(&sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* se: DH(re, is) */
    st = ud_noise_dh(dh, re_priv, is_pub);
    crypto_wipe(re_priv, sizeof(re_priv));
    if (st != UD_OK) {
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return st;
    }
    sym_mix_key(&sym, dh, UD_NOISE_KEY_LEN);
    crypto_wipe(dh, sizeof(dh));

    /* payload: "UNIODECK_ACK_V1" */
    size_t enc_ack_len = 0u;
    st = sym_encrypt_and_hash(&sym,
                              (const uint8_t *)UD_NOISE_ACK_PAYLOAD,
                              UD_NOISE_ACK_PAYLOAD_LEN,
                              out_msg2 + 32u,
                              UD_NOISE_MSG2_LEN - 32u,
                              &enc_ack_len);
    if (st != UD_OK || enc_ack_len != UD_NOISE_MSG2_LEN - 32u) {
        crypto_wipe(is_pub, sizeof(is_pub));
        crypto_wipe(&sym, sizeof(sym));
        return UD_ERR_CRYPTO;
    }

    /* Split: responder rx = c1 (initiator->responder), tx = c2 (responder->initiator) */
    memset(out_pending, 0, sizeof(*out_pending));
    sym_split(&sym, &out_pending->rx, &out_pending->tx);
    memcpy(out_pending->handshake_hash, sym.h, UD_NOISE_HASH_LEN);
    memcpy(out_pending->remote_static_pub, is_pub, UD_NOISE_KEY_LEN);
    out_pending->conn_epoch = conn_epoch;
    ud_strlcpy(out_pending->session_id, session_id, sizeof(out_pending->session_id));
    out_pending->is_initiator = false;
    out_pending->committed = false; /* Msg 1 delayed commit! */
    out_pending->active = true;

    crypto_wipe(is_pub, sizeof(is_pub));
    crypto_wipe(&sym, sizeof(sym));
    *out_msg2_len = UD_NOISE_MSG2_LEN;
    return UD_OK;
}

/* ============================================================================
 * Transport Encryption & Delayed Commit Pending Table
 * ============================================================================ */

ud_status_t ud_noise_session_encrypt(ud_noise_session_t *sess,
                                     const uint8_t *pt,
                                     size_t pt_len,
                                     uint8_t *out_ct,
                                     size_t out_cap,
                                     size_t *out_len)
{
    if (sess == NULL || !sess->active || pt == NULL || pt_len == 0u ||
        pt_len > UD_NOISE_MAX_PT_LEN || out_ct == NULL || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    return ud_noise_cipher_encrypt(&sess->tx, NULL, 0u, pt, pt_len, out_ct, out_cap, out_len);
}

ud_status_t ud_noise_session_decrypt(ud_noise_session_t *sess,
                                     const uint8_t *ct,
                                     size_t ct_len,
                                     uint8_t *out_pt,
                                     size_t out_cap,
                                     size_t *out_len)
{
    if (sess == NULL || !sess->active || ct == NULL || ct_len < UD_NOISE_TAG_LEN + 1u ||
        ct_len > UD_NOISE_MAX_WIRE_LEN || out_pt == NULL || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    return ud_noise_cipher_decrypt(&sess->rx, NULL, 0u, ct, ct_len, out_pt, out_cap, out_len);
}

void ud_noise_session_wipe(ud_noise_session_t *sess)
{
    if (sess == NULL) {
        return;
    }
    crypto_wipe(sess, sizeof(*sess));
}

void ud_noise_pending_init(ud_noise_pending_table_t *tbl)
{
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        tbl->slots[i].fd = -1;
    }
}

void ud_noise_pending_release_slot(ud_noise_pending_table_t *tbl,
                                   size_t slot_idx,
                                   bool close_fd)
{
    if (tbl == NULL || slot_idx >= UD_NOISE_MAX_PENDING) {
        return;
    }
    if (close_fd && tbl->slots[slot_idx].fd >= 0) {
        close(tbl->slots[slot_idx].fd);
    }
    ud_noise_session_wipe(&tbl->slots[slot_idx].session);
    tbl->slots[slot_idx].in_use = false;
    tbl->slots[slot_idx].fd = -1;
    tbl->slots[slot_idx].created_pts_us = 0u;
}

void ud_noise_pending_wipe_all(ud_noise_pending_table_t *tbl)
{
    if (tbl == NULL) {
        return;
    }
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        ud_noise_pending_release_slot(tbl, i, true);
    }
}

void ud_noise_pending_prune_expired(ud_noise_pending_table_t *tbl, uint64_t now_pts_us)
{
    if (tbl == NULL) {
        return;
    }
    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        if (!tbl->slots[i].in_use) {
            continue;
        }
        if (now_pts_us >= tbl->slots[i].created_pts_us &&
            (now_pts_us - tbl->slots[i].created_pts_us) >= UD_NOISE_HANDSHAKE_TTL_US) {
            ud_noise_pending_release_slot(tbl, i, true);
        }
    }
}

ud_status_t ud_noise_pending_insert(ud_noise_pending_table_t *tbl,
                                    int fd,
                                    uint64_t now_pts_us,
                                    const ud_noise_session_t *pending_sess,
                                    size_t *out_slot)
{
    if (tbl == NULL || pending_sess == NULL || out_slot == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_noise_pending_prune_expired(tbl, now_pts_us);

    for (size_t i = 0; i < UD_NOISE_MAX_PENDING; ++i) {
        if (!tbl->slots[i].in_use) {
            tbl->slots[i].in_use = true;
            tbl->slots[i].fd = fd;
            tbl->slots[i].created_pts_us = now_pts_us;
            tbl->slots[i].session = *pending_sess;
            tbl->slots[i].session.committed = false;
            *out_slot = i;
            return UD_OK;
        }
    }
    return UD_ERR_FULL;
}

ud_status_t ud_noise_pending_commit_on_first_frame_at(ud_noise_pending_table_t *tbl,
                                                      size_t slot_idx,
                                                      uint64_t now_pts_us,
                                                      const uint8_t *wire_ct,
                                                      size_t wire_len,
                                                      ud_noise_session_t *active_sess,
                                                      uint8_t *out_pt,
                                                      size_t out_pt_cap,
                                                      size_t *out_pt_len)
{
    if (tbl == NULL || slot_idx >= UD_NOISE_MAX_PENDING || !tbl->slots[slot_idx].in_use ||
        active_sess == NULL || wire_ct == NULL || wire_len == 0u ||
        out_pt == NULL || out_pt_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }

    /* Enforce UD_NOISE_HANDSHAKE_TTL_US strictly before attempting decryption/commit */
    uint64_t created_us = tbl->slots[slot_idx].created_pts_us;
    if (now_pts_us < created_us || (now_pts_us - created_us) >= UD_NOISE_HANDSHAKE_TTL_US) {
        ud_noise_pending_release_slot(tbl, slot_idx, false);
        return UD_ERR_TIMEOUT;
    }

    ud_noise_session_t *cand = &tbl->slots[slot_idx].session;

    /* First verify authentic decryption using post-handshake ee+se key */
    ud_status_t st = ud_noise_session_decrypt(cand, wire_ct, wire_len, out_pt, out_pt_cap, out_pt_len);
    if (st != UD_OK) {
        /* Fail closed; active_sess remains completely untouched */
        ud_noise_pending_release_slot(tbl, slot_idx, false);
        return st;
    }

    /* Require strictly increasing conn_epoch to defend against Msg 1 replay */
    if (tbl->has_committed_epoch && cand->conn_epoch <= tbl->committed_conn_epoch) {
        crypto_wipe(out_pt, *out_pt_len);
        *out_pt_len = 0u;
        ud_noise_pending_release_slot(tbl, slot_idx, false);
        return UD_ERR_REPLAY;
    }

    /* Commit takeover: atomically wipe old active session and promote candidate */
    ud_noise_session_wipe(active_sess);
    *active_sess = *cand;
    active_sess->committed = true;
    active_sess->active = true;
    tbl->committed_conn_epoch = active_sess->conn_epoch;
    tbl->has_committed_epoch = true;

    ud_noise_pending_release_slot(tbl, slot_idx, false);
    return UD_OK;
}

ud_status_t ud_noise_pending_commit_on_first_frame(ud_noise_pending_table_t *tbl,
                                                   size_t slot_idx,
                                                   const uint8_t *wire_ct,
                                                   size_t wire_len,
                                                   ud_noise_session_t *active_sess,
                                                   uint8_t *out_pt,
                                                   size_t out_pt_cap,
                                                   size_t *out_pt_len)
{
    return ud_noise_pending_commit_on_first_frame_at(tbl,
                                                     slot_idx,
                                                     ud_monotonic_us(),
                                                     wire_ct,
                                                     wire_len,
                                                     active_sess,
                                                     out_pt,
                                                     out_pt_cap,
                                                     out_pt_len);
}

/* ============================================================================
 * u16_be Length-Prefixed Stream Framing (monotonic absolute deadlines)
 * ============================================================================ */

static ud_status_t write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    const uint64_t deadline_us = ud_monotonic_us() + 3000000ULL;
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                uint64_t now = ud_monotonic_us();
                if (now >= deadline_us) {
                    return UD_ERR_TIMEOUT;
                }
                int wait_ms = ud_poll_remaining_ms(deadline_us, now);
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, wait_ms);
                if (prc == 0) {
                    return UD_ERR_TIMEOUT;
                }
                if (prc < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    return UD_ERR_IO;
                }
                if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    return UD_ERR_IO;
                }
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        sent += (size_t)n;
    }
    return UD_OK;
}

static ud_status_t read_all_fd_deadline(int fd,
                                        uint8_t *buf,
                                        size_t len,
                                        bool has_deadline,
                                        uint64_t deadline_us,
                                        int orig_timeout_ms)
{
    size_t got = 0u;
    bool first_attempt = true;
    while (got < len) {
        int wait_ms = -1;
        if (has_deadline) {
            uint64_t now = ud_monotonic_us();
            if (now >= deadline_us) {
                if (!first_attempt || orig_timeout_ms > 0) {
                    return UD_ERR_TIMEOUT;
                }
                wait_ms = 0;
            } else {
                wait_ms = ud_poll_remaining_ms(deadline_us, now);
            }
        }
        first_attempt = false;

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc == 0) {
            return UD_ERR_TIMEOUT;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return UD_ERR_IO;
        }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        got += (size_t)n;
    }
    return UD_OK;
}

ud_status_t ud_noise_send_framed(int fd, const uint8_t *msg, size_t len)
{
    if (fd < 0 || msg == NULL || len == 0u || len > UD_NOISE_MAX_WIRE_LEN) {
        return UD_ERR_INVALID_ARG;
    }
    uint8_t prefix[2];
    ud_store16_be(prefix, (uint16_t)len);
    ud_status_t st = write_all_fd(fd, prefix, sizeof(prefix));
    if (st != UD_OK) {
        return st;
    }
    return write_all_fd(fd, msg, len);
}

ud_status_t ud_noise_recv_framed(int fd,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len,
                                 int timeout_ms)
{
    if (fd < 0 || out_buf == NULL || out_cap == 0u || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    bool has_deadline = (timeout_ms >= 0);
    uint64_t deadline_us = has_deadline
                               ? (ud_monotonic_us() + (uint64_t)timeout_ms * 1000ULL)
                               : 0u;
    uint8_t prefix[2];
    ud_status_t st = read_all_fd_deadline(fd, prefix, sizeof(prefix),
                                          has_deadline, deadline_us, timeout_ms);
    if (st != UD_OK) {
        return st;
    }
    uint16_t msg_len = ud_load16_be(prefix);
    if (msg_len == 0u || msg_len > out_cap) {
        return UD_ERR_BOUNDS;
    }
    st = read_all_fd_deadline(fd, out_buf, msg_len,
                              has_deadline, deadline_us, timeout_ms);
    if (st != UD_OK) {
        crypto_wipe(out_buf, msg_len);
        return st;
    }
    *out_len = msg_len;
    return UD_OK;
}
