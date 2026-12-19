# UnioDeck Noise_IK Wire Security Specification (v1.1)

## 1. Cipher Suite & Standards Compliance

Exact Noise Protocol Framework Revision 34 suite: **`Noise_IK_25519_ChaChaPoly_BLAKE2b`**.

*   `DHLEN = 32` (Curve25519 / X25519, RFC 7748 clamping; reject all-zero shared secret).
*   `HASHLEN = 64` (unkeyed BLAKE2b-512), `BLOCKLEN = 128`.
*   `AEAD`: **RFC 8439 IETF ChaCha20-Poly1305** with 32-byte key, **12-byte nonce** `[0x00, 0x00, 0x00, 0x00] || u64_le(n)`, 16-byte Poly1305 tag appended immediately after ciphertext (`ciphertext || tag`).
    *   **Rust side**: Uses audited `snow` crate (`Noise_IK_25519_ChaChaPoly_BLAKE2b`), NOT hand-rolled Noise state machines.
    *   **C11 side (`third_party/monocypher` v4.0.2)**: **CRITICAL — DO NOT call `crypto_aead_lock` / `crypto_aead_unlock`** (in Monocypher v4 those are 24-byte nonce XChaCha20-Poly1305 and cause a 12-byte OOB read plus incompatibility). Every single AEAD operation MUST use a fresh incremental IETF context and wipe it immediately (because `crypto_aead_write` / `crypto_aead_read` rekeys `ctx` internally at `monocypher.c:2908`):
        ```c
        crypto_aead_ctx ctx;
        crypto_aead_init_ietf(&ctx, key32, nonce12);
        crypto_aead_write(&ctx, ciphertext, mac16, ad, ad_len, plaintext, pt_len);
        crypto_wipe(&ctx, sizeof(ctx));
        ```
    *   **HMAC-BLAKE2b in C11**: Implement standard RFC 2104 HMAC (`BLOCKLEN = 128`, `HASHLEN = 64`) using unkeyed `crypto_blake2b` (ipad `0x36`, opad `0x5c`). **CRITICAL — DO NOT call `crypto_blake2b_keyed`** (that is BLAKE2b's native keyed mode, NOT RFC 2104 HMAC).
    *   **Nonce exhaustion (Noise Rev 34)**: Before encrypting or decrypting, if `n == UINT64_MAX`, immediately fail-closed and terminate the connection.

## 2. Handshake Pattern (`IK`), TOFU Auth & Replay Defense

*   Prologue: ASCII `"uniodeck-v1"` (`MixHash("uniodeck-v1")`).
*   Pre-message (`<- s`): Both sides run `MixHash(responder_static_pub)`.
*   **Message 1 (`-> e, es, s, ss`)** (Initiator = Host Daemon, Responder = Device Agent):
    *   Payload: exact binary `session_payload` = `conn_epoch (u64_le) || session_id_utf8` (`8..=48` bytes).
    *   Total Message 1 wire size: `32 (e) + 48 (enc s) + len(payload) + 16 (tag)` -> `104..=144` bytes.
    *   Responder decrypts `is_pub` and MUST verify `is_pub` exists in the `0600` TOFU authorized host table (max 8 paired hosts; USB pairing never silently overwrites a conflicting slot without explicit host revoke/rotate).
    *   **Message 1 Replay & Slowloris Defense**: Because Message 1 contains no responder ephemeral freshness, the device MUST place the handshake into a bounded pending slot (max 4 concurrent unauthenticated sockets, 3-second handshake timeout) and MUST NOT evict the currently active session upon receiving Message 1. Session takeover commits ONLY AFTER Message 2 is sent AND the device successfully decrypts the first valid post-handshake transport frame (derived from `ee + se`) whose `conn_epoch` is strictly greater than the previous committed `conn_epoch`.
*   **Message 2 (`<- e, ee, se`)**:
    *   Payload: ASCII `"UNIODECK_ACK_V1"` (15 bytes).
    *   Total Message 2 wire size: `32 (e) + 15 + 16 (tag) = 63` bytes.
*   **Split**: Standard Noise Rev 34 `Split()` yielding 2 `CipherState` instances (`tx_initiator`, `tx_responder`), transport AD = empty.

## 3. Listener Binding & Pure Ordered Byte-Stream Framing

*   **Device Wi-Fi Listener**: Binds strictly to the active `wlan0` interface address (NEVER `0.0.0.0` so cellular interfaces are never exposed).
*   **Device USB `hdc fport` Listener**: For HarmonyOS `hdc fport` sessions, `uniodeckd` uses a Linux abstract Unix Domain Socket (`--serve-uds @uniodeck_agent` / `localabstract:uniodeck_agent`). Device-side `ud_uds_listen_0600` also supports a filesystem Unix Domain Socket inside a `0700` directory (`0600` socket perms). Both modes enforce kernel `SO_PEERCRED` (`uid == 0 || uid == 2000`) on `accept()` before reading any frame (prevents untrusted on-device apps from forging `PairUsbTofu` or injecting `CH_INPUT`).
*   **Wi-Fi TCP Framing**: Pure ordered encrypted byte stream over single TCP socket. Each handshake or transport message is prefixed with `u16_be(len)`:
    *   Handshake Msg 1: `104 <= len <= 144`, Msg 2: `len == 63`.
    *   Transport messages: `len >= 17 && len <= 65535` (16-byte AEAD tag + `1..=65519` plaintext bytes).
    *   The plaintext stream inside Noise transport messages carries concatenated 16-byte-header mux frames across arbitrary Noise chunk boundaries (up to 65000 plaintext bytes per Noise packet).
