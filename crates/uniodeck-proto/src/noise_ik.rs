//! Standard `Noise_IK_25519_ChaChaPoly_BLAKE2b` handshake, TOFU allowlist, replay defense,
//! and `u16_be` ordered byte-stream framing (`noise-ik-v1`).

use bytes::{Buf, BytesMut};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, StatelessTransportState};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

/// Exact Noise Protocol Framework Revision 34 suite name.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2b";
/// Protocol prologue mixed into handshake hash (`MixHash("uniodeck-v1")`).
pub const NOISE_PROLOGUE: &[u8] = b"uniodeck-v1";
/// Fixed Message 2 acknowledgment payload (`15` bytes).
pub const NOISE_MSG2_ACK: &[u8] = b"UNIODECK_ACK_V1";
/// Curve25519 key length in bytes (`DHLEN = 32`).
pub const NOISE_KEY_LEN: usize = 32;
/// ChaCha20-Poly1305 authentication tag length in bytes.
pub const NOISE_TAG_LEN: usize = 16;

/// Minimum Message 1 payload size (`conn_epoch` u64_le + empty session_id).
pub const NOISE_MSG1_PAYLOAD_MIN_LEN: usize = 8;
/// Maximum Message 1 payload size (`conn_epoch` u64_le + 40-byte UTF-8 session_id).
pub const NOISE_MSG1_PAYLOAD_MAX_LEN: usize = 48;
/// Maximum UTF-8 byte length of `session_id` inside Message 1 payload.
pub const NOISE_MAX_SESSION_ID_LEN: usize = 40;
/// Minimum Message 1 wire length: `32 (e) + 48 (enc s) + 8 (min payload) + 16 (tag) = 104`.
pub const NOISE_MSG1_MIN_LEN: usize = 104;
/// Maximum Message 1 wire length: `32 (e) + 48 (enc s) + 48 (max payload) + 16 (tag) = 144`.
pub const NOISE_MSG1_MAX_LEN: usize = 144;
/// Exact Message 2 wire length: `32 (e) + 15 ("UNIODECK_ACK_V1") + 16 (tag) = 63`.
pub const NOISE_MSG2_LEN: usize = 63;

/// Minimum transport ciphertext length (`16` tag + `1` byte plaintext).
pub const NOISE_TRANSPORT_MIN_LEN: usize = NOISE_TAG_LEN + 1;
/// Maximum transport ciphertext length (`u16::MAX = 65535`).
pub const NOISE_TRANSPORT_MAX_LEN: usize = u16::MAX as usize;
/// Maximum plaintext bytes in a single Noise transport message (`65519`).
pub const NOISE_TRANSPORT_MAX_PLAINTEXT: usize = NOISE_TRANSPORT_MAX_LEN - NOISE_TAG_LEN;
/// Recommended plaintext chunk size for ordered mux stream framing (`65000`).
pub const NOISE_DEFAULT_CHUNK_PLAINTEXT: usize = 65_000;

/// Maximum paired host entries stored in the TOFU allowlist.
pub const MAX_TOFU_HOSTS: usize = 8;
/// Maximum concurrent unauthenticated pending handshakes allowed on responder.
pub const MAX_PENDING_HANDSHAKES: usize = 4;
/// Maximum age in milliseconds of a pending handshake slot before timeout eviction.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 3_000;

/// Errors produced by Noise_IK key validation, handshake, TOFU, replay defense, or transport.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NoiseError {
    #[error("all-zero X25519 key or non-contributory DH shared secret rejected")]
    WeakKeyOrZeroSharedSecret,

    #[error("invalid key length: expected {NOISE_KEY_LEN} bytes, got {actual}")]
    InvalidKeyLength { actual: usize },

    #[error("session_id length {actual} exceeds maximum {NOISE_MAX_SESSION_ID_LEN} bytes")]
    SessionIdTooLong { actual: usize },

    #[error(
        "invalid Message 1 payload length {actual} (must be {NOISE_MSG1_PAYLOAD_MIN_LEN}..={NOISE_MSG1_PAYLOAD_MAX_LEN})"
    )]
    InvalidMsg1PayloadLength { actual: usize },

    #[error("Message 1 session_id is not valid UTF-8")]
    InvalidSessionIdUtf8,

    #[error(
        "invalid Message 1 wire length {actual} (must be {NOISE_MSG1_MIN_LEN}..={NOISE_MSG1_MAX_LEN})"
    )]
    InvalidMsg1WireLength { actual: usize },

    #[error("invalid Message 2 wire length: expected {NOISE_MSG2_LEN} bytes, got {actual}")]
    InvalidMsg2WireLength { actual: usize },

    #[error("Message 2 payload did not match UNIODECK_ACK_V1")]
    InvalidMsg2Ack,

    #[error("remote static public key is not in the TOFU allowlist")]
    UnauthorizedPeer,

    #[error(
        "TOFU host '{host_id}' already paired with a different public key; explicit revoke or rotate required"
    )]
    TofuKeyConflict { host_id: String },

    #[error("TOFU public key is already bound to host '{existing_host_id}'")]
    TofuPubkeyConflict { existing_host_id: String },

    #[error("TOFU allowlist is full (maximum {MAX_TOFU_HOSTS} paired hosts)")]
    TofuTableFull,

    #[error("TOFU host '{host_id}' not found")]
    TofuHostNotFound { host_id: String },

    #[error("pending handshake capacity exceeded (maximum {MAX_PENDING_HANDSHAKES} concurrent)")]
    TooManyPendingHandshakes,

    #[error("pending handshake timed out after {HANDSHAKE_TIMEOUT_MS} ms")]
    HandshakeTimeout,

    #[error(
        "stale or replayed conn_epoch {received} (must be strictly greater than committed {committed})"
    )]
    StaleConnEpoch { received: u64, committed: u64 },

    #[error("noise handshake state order violated: {0}")]
    InvalidHandshakeState(&'static str),

    #[error(
        "transport plaintext cannot be empty (wire frame requires >= {NOISE_TRANSPORT_MIN_LEN} bytes)"
    )]
    EmptyTransportMessage,

    #[error("transport plaintext length {actual} exceeds maximum {NOISE_TRANSPORT_MAX_PLAINTEXT}")]
    PlaintextTooLarge { actual: usize },

    #[error(
        "transport ciphertext length {actual} outside {NOISE_TRANSPORT_MIN_LEN}..={NOISE_TRANSPORT_MAX_LEN}"
    )]
    InvalidCiphertextLength { actual: usize },

    #[error("invalid u16_be length prefix: {len}")]
    InvalidFramePrefixLength { len: usize },

    #[error(
        "framed packet truncated or contains trailing bytes: declared {declared}, available {available}"
    )]
    InvalidExactFrame { declared: usize, available: usize },

    #[error("chunk size must be within 1..={NOISE_TRANSPORT_MAX_PLAINTEXT}, got {chunk_size}")]
    InvalidChunkSize { chunk_size: usize },

    #[error("noise nonce exhausted (n == u64::MAX); session failed closed")]
    NonceExhausted,

    #[error("noise transport session failed closed after prior fatal error")]
    SessionPoisoned,

    #[error("noise decryption or authentication failed")]
    DecryptFailed,

    #[error("snow engine error: {0}")]
    Snow(String),

    #[error("invalid hex encoding in test vector: {0}")]
    InvalidHex(String),

    #[error("deterministic vector mismatch on field '{field}'")]
    VectorMismatch { field: &'static str },
}

/// Lowercase hex encoder (zero external crate dependency).
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    out
}

/// Hex decoder accepting lowercase or uppercase ASCII hex characters.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, NoiseError> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(NoiseError::InvalidHex("odd hex string length".to_owned()));
    }
    let decode_nibble = |b: u8| -> Result<u8, NoiseError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(NoiseError::InvalidHex(format!(
                "invalid hex byte 0x{b:02x}"
            ))),
        }
    };
    let mut out = Vec::with_capacity(raw.len() / 2);
    for &[hi_b, lo_b] in raw.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_b)?;
        let lo = decode_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Wrapper over `snow`'s Curve25519 DH that rejects all-zero shared secrets per RFC 7748 / Noise Rev 34.
struct ContributoryDh25519(Box<dyn Dh>);

impl Dh for ContributoryDh25519 {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }

    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }

    fn set(&mut self, privkey: &[u8]) {
        self.0.set(privkey);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.0.generate(rng)
    }

    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }

    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        if pubkey.len() < NOISE_KEY_LEN || out.len() < NOISE_KEY_LEN {
            return Err(snow::Error::Input);
        }
        self.0.dh(pubkey, out)?;
        if is_all_zero(&out[..NOISE_KEY_LEN]) {
            out[..NOISE_KEY_LEN].fill(0);
            return Err(snow::Error::Dh);
        }
        Ok(())
    }
}

/// Strict `CryptoResolver` delegating primitives to `snow::resolvers::DefaultResolver`
/// while enforcing contributory (non-zero) X25519 shared secrets.
struct StrictNoiseResolver;

impl CryptoResolver for StrictNoiseResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => DefaultResolver
                .resolve_dh(choice)
                .map(|inner| Box::new(ContributoryDh25519(inner)) as Box<dyn Dh>),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

fn parse_noise_params() -> Result<NoiseParams, NoiseError> {
    NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| NoiseError::Snow(e.to_string()))
}

fn map_snow_error(err: snow::Error) -> NoiseError {
    match err {
        snow::Error::Dh => NoiseError::WeakKeyOrZeroSharedSecret,
        snow::Error::Decrypt => NoiseError::DecryptFailed,
        snow::Error::State(snow::error::StateProblem::Exhausted) => NoiseError::NonceExhausted,
        other => NoiseError::Snow(other.to_string()),
    }
}

/// Curve25519 static keypair for Noise_IK peers.
#[derive(Clone, PartialEq, Eq)]
pub struct NoiseKeypair {
    pub private: [u8; NOISE_KEY_LEN],
    pub public: [u8; NOISE_KEY_LEN],
}

impl std::fmt::Debug for NoiseKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseKeypair")
            .field("public_hex", &encode_hex(&self.public))
            .field("private", &"[REDACTED]")
            .finish()
    }
}

impl NoiseKeypair {
    /// Generates a fresh random Curve25519 keypair from OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            private: secret.to_bytes(),
            public,
        }
    }

    /// Derives the corresponding RFC 7748 clamped X25519 public key from a 32-byte private key.
    pub fn from_private(private: [u8; NOISE_KEY_LEN]) -> Result<Self, NoiseError> {
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret).to_bytes();
        if is_all_zero(&public) {
            return Err(NoiseError::WeakKeyOrZeroSharedSecret);
        }
        Ok(Self { private, public })
    }
}

/// Binary Message 1 payload: `conn_epoch (u64_le) || session_id_utf8` (`8..=48` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakePayload {
    pub conn_epoch: u64,
    pub session_id: String,
}

impl HandshakePayload {
    /// Creates and validates a Message 1 handshake payload.
    pub fn new(conn_epoch: u64, session_id: impl Into<String>) -> Result<Self, NoiseError> {
        let session_id = session_id.into();
        if session_id.len() > NOISE_MAX_SESSION_ID_LEN {
            return Err(NoiseError::SessionIdTooLong {
                actual: session_id.len(),
            });
        }
        Ok(Self {
            conn_epoch,
            session_id,
        })
    }

    /// Encodes into `conn_epoch(u64_le) || session_id_utf8`.
    pub fn encode(&self) -> Result<Vec<u8>, NoiseError> {
        if self.session_id.len() > NOISE_MAX_SESSION_ID_LEN {
            return Err(NoiseError::SessionIdTooLong {
                actual: self.session_id.len(),
            });
        }
        let mut out = Vec::with_capacity(8 + self.session_id.len());
        out.extend_from_slice(&self.conn_epoch.to_le_bytes());
        out.extend_from_slice(self.session_id.as_bytes());
        Ok(out)
    }

    /// Decodes and validates a Message 1 payload slice (`8..=48` bytes).
    pub fn decode(bytes: &[u8]) -> Result<Self, NoiseError> {
        if bytes.len() < NOISE_MSG1_PAYLOAD_MIN_LEN || bytes.len() > NOISE_MSG1_PAYLOAD_MAX_LEN {
            return Err(NoiseError::InvalidMsg1PayloadLength {
                actual: bytes.len(),
            });
        }
        let conn_epoch = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let session_id = std::str::from_utf8(&bytes[8..])
            .map_err(|_| NoiseError::InvalidSessionIdUtf8)?
            .to_owned();
        Ok(Self {
            conn_epoch,
            session_id,
        })
    }
}

/// Single paired host entry in the TOFU allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TofuHostEntry {
    pub host_id: String,
    pub public_key: [u8; NOISE_KEY_LEN],
}

/// Bounded Trust-On-First-Use (TOFU) host static public key allowlist (max 8 entries).
///
/// Enforces no silent overwrite of conflicting slots without explicit revoke/rotate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TofuAllowlist {
    entries: Vec<TofuHostEntry>,
}

impl TofuAllowlist {
    /// Creates an empty allowlist.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Builds an allowlist from a list of raw 32-byte public keys (assigned synthetic IDs).
    pub fn from_pubkeys(
        keys: impl IntoIterator<Item = [u8; NOISE_KEY_LEN]>,
    ) -> Result<Self, NoiseError> {
        let mut list = Self::new();
        for (idx, key) in keys.into_iter().enumerate() {
            list.pair_host(format!("host-{idx}"), key)?;
        }
        Ok(list)
    }

    /// Returns all currently paired host entries.
    #[must_use]
    pub fn entries(&self) -> &[TofuHostEntry] {
        &self.entries
    }

    /// Number of paired hosts currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no hosts are paired.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Pairs a host static public key under `host_id`.
    ///
    /// - Idempotent when `(host_id, public_key)` already matches.
    /// - Rejects conflicting keys for an existing `host_id` (never silently overwrites).
    /// - Rejects all-zero keys and refuses insertion past `MAX_TOFU_HOSTS` (8).
    pub fn pair_host(
        &mut self,
        host_id: impl Into<String>,
        public_key: [u8; NOISE_KEY_LEN],
    ) -> Result<(), NoiseError> {
        if is_all_zero(&public_key) {
            return Err(NoiseError::WeakKeyOrZeroSharedSecret);
        }
        let host_id = host_id.into();
        for entry in &self.entries {
            if entry.host_id == host_id {
                if constant_time_eq_32(&entry.public_key, &public_key) {
                    return Ok(());
                }
                return Err(NoiseError::TofuKeyConflict { host_id });
            }
            if constant_time_eq_32(&entry.public_key, &public_key) {
                return Err(NoiseError::TofuPubkeyConflict {
                    existing_host_id: entry.host_id.clone(),
                });
            }
        }
        if self.entries.len() >= MAX_TOFU_HOSTS {
            return Err(NoiseError::TofuTableFull);
        }
        self.entries.push(TofuHostEntry {
            host_id,
            public_key,
        });
        Ok(())
    }

    /// Explicitly rotates an existing paired host's static public key.
    pub fn rotate_host(
        &mut self,
        host_id: &str,
        new_public_key: [u8; NOISE_KEY_LEN],
    ) -> Result<(), NoiseError> {
        if is_all_zero(&new_public_key) {
            return Err(NoiseError::WeakKeyOrZeroSharedSecret);
        }
        for entry in &self.entries {
            if entry.host_id != host_id && constant_time_eq_32(&entry.public_key, &new_public_key) {
                return Err(NoiseError::TofuPubkeyConflict {
                    existing_host_id: entry.host_id.clone(),
                });
            }
        }
        for entry in &mut self.entries {
            if entry.host_id == host_id {
                entry.public_key = new_public_key;
                return Ok(());
            }
        }
        Err(NoiseError::TofuHostNotFound {
            host_id: host_id.to_owned(),
        })
    }

    /// Revokes a paired host by its `host_id`.
    pub fn revoke_host(&mut self, host_id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.host_id != host_id);
        self.entries.len() != before
    }

    /// Revokes a paired host by its 32-byte public key.
    pub fn revoke_pubkey(&mut self, public_key: &[u8; NOISE_KEY_LEN]) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| !constant_time_eq_32(&e.public_key, public_key));
        self.entries.len() != before
    }

    /// Constant-time check across all entries to determine if `public_key` is authorized.
    #[must_use]
    pub fn is_authorized(&self, public_key: &[u8; NOISE_KEY_LEN]) -> bool {
        if is_all_zero(public_key) {
            return false;
        }
        let mut matched = 0u8;
        for entry in &self.entries {
            if constant_time_eq_32(&entry.public_key, public_key) {
                matched |= 1;
            }
        }
        matched != 0
    }

    /// Looks up the `host_id` associated with an authorized public key.
    #[must_use]
    pub fn find_host_id(&self, public_key: &[u8; NOISE_KEY_LEN]) -> Option<&str> {
        let mut found = None;
        for entry in &self.entries {
            if constant_time_eq_32(&entry.public_key, public_key) {
                found = Some(entry.host_id.as_str());
            }
        }
        found
    }
}

/// Verified metadata extracted from Message 1 prior to deferred session commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMsg1 {
    pub remote_static_pub: [u8; NOISE_KEY_LEN],
    pub payload: HandshakePayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingHandshakeSlot {
    socket_id: u64,
    created_at_ms: u64,
}

/// Tracks committed session state (`conn_epoch`) and bounded pending handshakes on responder.
///
/// Implements the `noise-ik-v1` replay and Slowloris defense:
/// - At most 4 concurrent unauthenticated pending sockets, 3-second timeout.
/// - Active session is NEVER evicted on Message 1 alone.
/// - Takeover commits ONLY after decrypting the first valid post-handshake transport frame
///   with `conn_epoch` strictly greater than the previously committed epoch.
#[derive(Debug, Clone, Default)]
pub struct SessionCommitTracker {
    committed_epoch: Option<u64>,
    active_session_id: Option<String>,
    active_peer_pubkey: Option<[u8; NOISE_KEY_LEN]>,
    pending_slots: Vec<PendingHandshakeSlot>,
}

impl SessionCommitTracker {
    /// Creates a new tracker with no committed session yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a tracker pre-seeded with an existing committed `conn_epoch`.
    #[must_use]
    pub fn with_committed_epoch(epoch: u64) -> Self {
        Self {
            committed_epoch: Some(epoch),
            active_session_id: None,
            active_peer_pubkey: None,
            pending_slots: Vec::new(),
        }
    }

    /// Returns the last committed `conn_epoch`, if any.
    #[must_use]
    pub const fn committed_epoch(&self) -> Option<u64> {
        self.committed_epoch
    }

    /// Returns the active committed `session_id`, if any.
    #[must_use]
    pub fn active_session_id(&self) -> Option<&str> {
        self.active_session_id.as_deref()
    }

    /// Returns the active committed peer static public key, if any.
    #[must_use]
    pub const fn active_peer_pubkey(&self) -> Option<&[u8; NOISE_KEY_LEN]> {
        self.active_peer_pubkey.as_ref()
    }

    /// Current number of tracked pending handshake slots.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_slots.len()
    }

    /// Evicts all pending slots whose age exceeds `HANDSHAKE_TIMEOUT_MS` (3000 ms).
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.pending_slots.len();
        self.pending_slots
            .retain(|slot| now_ms.saturating_sub(slot.created_at_ms) <= HANDSHAKE_TIMEOUT_MS);
        before - self.pending_slots.len()
    }

    /// Registers a new unauthenticated incoming socket in a bounded pending slot.
    pub fn admit_pending(&mut self, socket_id: u64, now_ms: u64) -> Result<(), NoiseError> {
        self.purge_expired(now_ms);
        if self.pending_slots.iter().any(|s| s.socket_id == socket_id) {
            return Ok(());
        }
        if self.pending_slots.len() >= MAX_PENDING_HANDSHAKES {
            return Err(NoiseError::TooManyPendingHandshakes);
        }
        self.pending_slots.push(PendingHandshakeSlot {
            socket_id,
            created_at_ms: now_ms,
        });
        Ok(())
    }

    /// Releases a pending handshake slot (e.g., on disconnect or handshake error).
    pub fn release_pending(&mut self, socket_id: u64) {
        self.pending_slots.retain(|s| s.socket_id != socket_id);
    }

    fn verify_pending_active(&mut self, socket_id: u64, now_ms: u64) -> Result<(), NoiseError> {
        self.purge_expired(now_ms);
        if self.pending_slots.iter().any(|s| s.socket_id == socket_id) {
            Ok(())
        } else {
            Err(NoiseError::HandshakeTimeout)
        }
    }

    fn commit(
        &mut self,
        verified: &VerifiedMsg1,
        socket_id: Option<u64>,
    ) -> Result<(), NoiseError> {
        if let Some(prev) = self.committed_epoch
            && verified.payload.conn_epoch <= prev
        {
            return Err(NoiseError::StaleConnEpoch {
                received: verified.payload.conn_epoch,
                committed: prev,
            });
        }
        self.committed_epoch = Some(verified.payload.conn_epoch);
        self.active_session_id = Some(verified.payload.session_id.clone());
        self.active_peer_pubkey = Some(verified.remote_static_pub);
        if let Some(id) = socket_id {
            self.release_pending(id);
        }
        Ok(())
    }
}

/// Host-side Noise_IK handshake initiator (`-> e, es, s, ss` then `<- e, ee, se`).
pub struct NoiseInitiator {
    state: HandshakeState,
    sent_msg1: bool,
}

impl NoiseInitiator {
    /// Creates a production initiator using OS entropy for the ephemeral key.
    pub fn new(
        local_static_priv: &[u8; NOISE_KEY_LEN],
        remote_static_pub: &[u8; NOISE_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        Self::build(local_static_priv, remote_static_pub, None)
    }

    /// Creates a deterministic initiator with a fixed ephemeral private key for C11/Rust test vectors.
    pub fn new_deterministic(
        local_static_priv: &[u8; NOISE_KEY_LEN],
        remote_static_pub: &[u8; NOISE_KEY_LEN],
        fixed_ephemeral_priv: &[u8; NOISE_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        Self::build(
            local_static_priv,
            remote_static_pub,
            Some(fixed_ephemeral_priv),
        )
    }

    fn build(
        local_static_priv: &[u8; NOISE_KEY_LEN],
        remote_static_pub: &[u8; NOISE_KEY_LEN],
        fixed_ephemeral_priv: Option<&[u8; NOISE_KEY_LEN]>,
    ) -> Result<Self, NoiseError> {
        if is_all_zero(remote_static_pub) {
            return Err(NoiseError::WeakKeyOrZeroSharedSecret);
        }
        let params = parse_noise_params()?;
        let mut builder = Builder::with_resolver(params, Box::new(StrictNoiseResolver))
            .local_private_key(local_static_priv)
            .map_err(map_snow_error)?
            .remote_public_key(remote_static_pub)
            .map_err(map_snow_error)?
            .prologue(NOISE_PROLOGUE)
            .map_err(map_snow_error)?;
        if let Some(ephem) = fixed_ephemeral_priv {
            builder = builder.fixed_ephemeral_key_for_testing_only(ephem);
        }
        let state = builder.build_initiator().map_err(map_snow_error)?;
        Ok(Self {
            state,
            sent_msg1: false,
        })
    }

    /// Produces Message 1 (`-> e, es, s, ss`) carrying `conn_epoch || session_id_utf8`.
    pub fn write_msg1(&mut self, payload: &HandshakePayload) -> Result<Vec<u8>, NoiseError> {
        if self.sent_msg1 {
            return Err(NoiseError::InvalidHandshakeState("msg1 already sent"));
        }
        let encoded_payload = payload.encode()?;
        let mut out = vec![0u8; NOISE_MSG1_MAX_LEN];
        let written = self
            .state
            .write_message(&encoded_payload, &mut out)
            .map_err(map_snow_error)?;
        out.truncate(written);
        if !(NOISE_MSG1_MIN_LEN..=NOISE_MSG1_MAX_LEN).contains(&out.len()) {
            return Err(NoiseError::InvalidMsg1WireLength { actual: out.len() });
        }
        self.sent_msg1 = true;
        Ok(out)
    }

    /// Produces `u16_be(len) || msg1`.
    pub fn write_msg1_framed(&mut self, payload: &HandshakePayload) -> Result<Vec<u8>, NoiseError> {
        let raw = self.write_msg1(payload)?;
        encode_u16_be_frame(&raw)
    }

    /// Processes Message 2 (`<- e, ee, se`), verifies `"UNIODECK_ACK_V1"`, and enters transport mode.
    pub fn read_msg2(mut self, msg2: &[u8]) -> Result<NoiseTransport, NoiseError> {
        if !self.sent_msg1 {
            return Err(NoiseError::InvalidHandshakeState(
                "cannot read msg2 before sending msg1",
            ));
        }
        if msg2.len() != NOISE_MSG2_LEN {
            return Err(NoiseError::InvalidMsg2WireLength { actual: msg2.len() });
        }
        let mut ack_buf = [0u8; 64];
        let ack_len = self
            .state
            .read_message(msg2, &mut ack_buf)
            .map_err(map_snow_error)?;
        if &ack_buf[..ack_len] != NOISE_MSG2_ACK {
            return Err(NoiseError::InvalidMsg2Ack);
        }
        let transport = self
            .state
            .into_stateless_transport_mode()
            .map_err(map_snow_error)?;
        Ok(NoiseTransport::new(transport))
    }

    /// Parses an exact `u16_be(len) || msg2` packet and completes the initiator handshake.
    pub fn read_msg2_framed(self, framed: &[u8]) -> Result<NoiseTransport, NoiseError> {
        let raw = decode_u16_be_exact(framed)?;
        self.read_msg2(raw)
    }
}

/// Device-side Noise_IK handshake responder with TOFU allowlist check and deferred session commit.
pub struct NoiseResponder {
    state: HandshakeState,
    verified_msg1: Option<VerifiedMsg1>,
}

impl NoiseResponder {
    /// Creates a production responder using OS entropy for the ephemeral key.
    pub fn new(local_static_priv: &[u8; NOISE_KEY_LEN]) -> Result<Self, NoiseError> {
        Self::build(local_static_priv, None)
    }

    /// Creates a deterministic responder with a fixed ephemeral private key for C11/Rust test vectors.
    pub fn new_deterministic(
        local_static_priv: &[u8; NOISE_KEY_LEN],
        fixed_ephemeral_priv: &[u8; NOISE_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        Self::build(local_static_priv, Some(fixed_ephemeral_priv))
    }

    fn build(
        local_static_priv: &[u8; NOISE_KEY_LEN],
        fixed_ephemeral_priv: Option<&[u8; NOISE_KEY_LEN]>,
    ) -> Result<Self, NoiseError> {
        let params = parse_noise_params()?;
        let mut builder = Builder::with_resolver(params, Box::new(StrictNoiseResolver))
            .local_private_key(local_static_priv)
            .map_err(map_snow_error)?
            .prologue(NOISE_PROLOGUE)
            .map_err(map_snow_error)?;
        if let Some(ephem) = fixed_ephemeral_priv {
            builder = builder.fixed_ephemeral_key_for_testing_only(ephem);
        }
        let state = builder.build_responder().map_err(map_snow_error)?;
        Ok(Self {
            state,
            verified_msg1: None,
        })
    }

    /// Decrypts Message 1, validates the initiator static public key against `allowlist`,
    /// and decodes `conn_epoch || session_id` WITHOUT committing session takeover yet.
    pub fn read_msg1(
        &mut self,
        msg1: &[u8],
        allowlist: &TofuAllowlist,
    ) -> Result<VerifiedMsg1, NoiseError> {
        if self.verified_msg1.is_some() {
            return Err(NoiseError::InvalidHandshakeState("msg1 already processed"));
        }
        if !(NOISE_MSG1_MIN_LEN..=NOISE_MSG1_MAX_LEN).contains(&msg1.len()) {
            return Err(NoiseError::InvalidMsg1WireLength { actual: msg1.len() });
        }
        let mut payload_buf = [0u8; NOISE_MSG1_PAYLOAD_MAX_LEN + 16];
        let payload_len = self
            .state
            .read_message(msg1, &mut payload_buf)
            .map_err(map_snow_error)?;
        let remote_slice = self
            .state
            .get_remote_static()
            .ok_or(NoiseError::UnauthorizedPeer)?;
        let remote_static_pub: [u8; NOISE_KEY_LEN] =
            remote_slice
                .try_into()
                .map_err(|_| NoiseError::InvalidKeyLength {
                    actual: remote_slice.len(),
                })?;
        if !allowlist.is_authorized(&remote_static_pub) {
            return Err(NoiseError::UnauthorizedPeer);
        }
        let payload = HandshakePayload::decode(&payload_buf[..payload_len])?;
        let verified = VerifiedMsg1 {
            remote_static_pub,
            payload,
        };
        self.verified_msg1 = Some(verified.clone());
        Ok(verified)
    }

    /// Parses an exact `u16_be(len) || msg1` packet and runs [`Self::read_msg1`].
    pub fn read_msg1_framed(
        &mut self,
        framed: &[u8],
        allowlist: &TofuAllowlist,
    ) -> Result<VerifiedMsg1, NoiseError> {
        let raw = decode_u16_be_exact(framed)?;
        self.read_msg1(raw, allowlist)
    }

    /// Writes Message 2 (`<- e, ee, se`, `"UNIODECK_ACK_V1"`, exact 63 bytes) and yields an
    /// uncommitted [`PendingResponderTransport`] awaiting the first authenticated transport frame.
    pub fn write_msg2(mut self) -> Result<(Vec<u8>, PendingResponderTransport), NoiseError> {
        let verified = self
            .verified_msg1
            .take()
            .ok_or(NoiseError::InvalidHandshakeState(
                "cannot send msg2 before verifying msg1",
            ))?;
        let mut out = vec![0u8; NOISE_MSG2_LEN];
        let written = self
            .state
            .write_message(NOISE_MSG2_ACK, &mut out)
            .map_err(map_snow_error)?;
        if written != NOISE_MSG2_LEN {
            return Err(NoiseError::InvalidMsg2WireLength { actual: written });
        }
        let transport = self
            .state
            .into_stateless_transport_mode()
            .map_err(map_snow_error)?;
        Ok((
            out,
            PendingResponderTransport {
                transport: NoiseTransport::new(transport),
                verified,
            },
        ))
    }

    /// Writes `u16_be(63) || msg2` and yields an uncommitted [`PendingResponderTransport`].
    pub fn write_msg2_framed(self) -> Result<(Vec<u8>, PendingResponderTransport), NoiseError> {
        let (raw, pending) = self.write_msg2()?;
        let framed = encode_u16_be_frame(&raw)?;
        Ok((framed, pending))
    }
}

/// Post-Msg2 responder transport that has NOT yet committed session takeover.
///
/// Enforces deferred commit: the active session is replaced only after decrypting the first
/// valid transport frame (proving initiator possession of `ee + se`) and verifying strictly
/// increasing `conn_epoch`.
pub struct PendingResponderTransport {
    transport: NoiseTransport,
    verified: VerifiedMsg1,
}

impl PendingResponderTransport {
    /// Returns metadata verified from Message 1.
    #[must_use]
    pub fn verified(&self) -> &VerifiedMsg1 {
        &self.verified
    }

    /// Decrypts the first post-handshake transport ciphertext and commits session takeover
    /// if and only if decryption succeeds and `conn_epoch` is strictly greater than previously committed.
    pub fn decrypt_first_and_commit(
        mut self,
        first_ciphertext: &[u8],
        tracker: &mut SessionCommitTracker,
        socket_id: Option<u64>,
        now_ms: Option<u64>,
    ) -> Result<(Vec<u8>, NoiseTransport), NoiseError> {
        if let (Some(id), Some(now)) = (socket_id, now_ms) {
            tracker.verify_pending_active(id, now)?;
        }
        // Step 1: Verify cryptographic freshness via ee+se transport decryption BEFORE mutating tracker.
        let plaintext = self.transport.decrypt_message(first_ciphertext)?;
        // Step 2: Enforce strictly increasing conn_epoch before committing session takeover.
        tracker.commit(&self.verified, socket_id)?;
        Ok((plaintext, self.transport))
    }

    /// Same as [`Self::decrypt_first_and_commit`], accepting an exact `u16_be`-prefixed packet.
    pub fn decrypt_first_framed_and_commit(
        self,
        framed_ciphertext: &[u8],
        tracker: &mut SessionCommitTracker,
        socket_id: Option<u64>,
        now_ms: Option<u64>,
    ) -> Result<(Vec<u8>, NoiseTransport), NoiseError> {
        let raw = decode_u16_be_exact(framed_ciphertext)?;
        self.decrypt_first_and_commit(raw, tracker, socket_id, now_ms)
    }
}

/// Authenticated Noise_IK transport session wrapping `snow::StatelessTransportState`
/// with strict `n == u64::MAX` Fail-Closed and ordered byte-stream framing.
pub struct NoiseTransport {
    state: StatelessTransportState,
    tx_nonce: u64,
    rx_nonce: u64,
    poisoned: bool,
}

impl NoiseTransport {
    fn new(state: StatelessTransportState) -> Self {
        Self {
            state,
            tx_nonce: 0,
            rx_nonce: 0,
            poisoned: false,
        }
    }

    /// Returns the remote peer's static public key if known.
    #[must_use]
    pub fn remote_static(&self) -> Option<[u8; NOISE_KEY_LEN]> {
        let slice = self.state.get_remote_static()?;
        slice.try_into().ok()
    }

    /// Returns the next outbound AEAD nonce counter.
    #[must_use]
    pub const fn tx_nonce(&self) -> u64 {
        self.tx_nonce
    }

    /// Returns the next expected inbound AEAD nonce counter.
    #[must_use]
    pub const fn rx_nonce(&self) -> u64 {
        self.rx_nonce
    }

    /// Returns `true` if the session has failed closed due to nonce exhaustion or auth failure.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Sets internal nonce counters for boundary testing (`u64::MAX` Fail-Closed verification).
    #[doc(hidden)]
    pub fn set_nonces_for_testing(&mut self, tx_nonce: u64, rx_nonce: u64) {
        self.tx_nonce = tx_nonce;
        self.rx_nonce = rx_nonce;
    }

    /// Encrypts one transport message (`1..=65519` plaintext bytes -> `17..=65535` ciphertext bytes).
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.poisoned {
            return Err(NoiseError::SessionPoisoned);
        }
        if self.tx_nonce == u64::MAX {
            self.poisoned = true;
            return Err(NoiseError::NonceExhausted);
        }
        if plaintext.is_empty() {
            return Err(NoiseError::EmptyTransportMessage);
        }
        if plaintext.len() > NOISE_TRANSPORT_MAX_PLAINTEXT {
            return Err(NoiseError::PlaintextTooLarge {
                actual: plaintext.len(),
            });
        }
        let mut out = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let written = self
            .state
            .write_message(self.tx_nonce, plaintext, &mut out)
            .map_err(|e| {
                self.poisoned = true;
                map_snow_error(e)
            })?;
        out.truncate(written);
        self.tx_nonce = self.tx_nonce.saturating_add(1);
        Ok(out)
    }

    /// Decrypts one transport message (`17..=65535` ciphertext bytes -> `1..=65519` plaintext bytes).
    pub fn decrypt_message(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.poisoned {
            return Err(NoiseError::SessionPoisoned);
        }
        if self.rx_nonce == u64::MAX {
            self.poisoned = true;
            return Err(NoiseError::NonceExhausted);
        }
        if !(NOISE_TRANSPORT_MIN_LEN..=NOISE_TRANSPORT_MAX_LEN).contains(&ciphertext.len()) {
            self.poisoned = true;
            return Err(NoiseError::InvalidCiphertextLength {
                actual: ciphertext.len(),
            });
        }
        let mut out = vec![0u8; ciphertext.len() - NOISE_TAG_LEN];
        let written = self
            .state
            .read_message(self.rx_nonce, ciphertext, &mut out)
            .map_err(|e| {
                self.poisoned = true;
                map_snow_error(e)
            })?;
        out.truncate(written);
        self.rx_nonce = self.rx_nonce.saturating_add(1);
        Ok(out)
    }

    /// Encrypts one transport message and prepends its `u16_be` wire length.
    pub fn encrypt_framed(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let ct = self.encrypt_message(plaintext)?;
        encode_u16_be_frame(&ct)
    }

    /// Decrypts an exact single `u16_be`-prefixed transport packet.
    pub fn decrypt_framed(&mut self, framed: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let ct = decode_u16_be_exact(framed)?;
        self.decrypt_message(ct)
    }

    /// Encrypts an arbitrary non-empty byte stream into concatenated `u16_be`-prefixed Noise packets,
    /// splitting plaintext into chunks of at most `max_chunk_plaintext` bytes.
    pub fn encrypt_stream(
        &mut self,
        data: &[u8],
        max_chunk_plaintext: usize,
    ) -> Result<Vec<u8>, NoiseError> {
        if data.is_empty() {
            return Err(NoiseError::EmptyTransportMessage);
        }
        if max_chunk_plaintext == 0 || max_chunk_plaintext > NOISE_TRANSPORT_MAX_PLAINTEXT {
            return Err(NoiseError::InvalidChunkSize {
                chunk_size: max_chunk_plaintext,
            });
        }
        let chunks = data.len().div_ceil(max_chunk_plaintext);
        let mut out = Vec::with_capacity(data.len() + chunks * (2 + NOISE_TAG_LEN));
        for chunk in data.chunks(max_chunk_plaintext) {
            let ct = self.encrypt_message(chunk)?;
            let len_u16 = u16::try_from(ct.len())
                .map_err(|_| NoiseError::InvalidFramePrefixLength { len: ct.len() })?;
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }

    /// Encrypts an arbitrary byte stream using the spec default 65000-byte chunk limit.
    pub fn encrypt_stream_default(&mut self, data: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.encrypt_stream(data, NOISE_DEFAULT_CHUNK_PLAINTEXT)
    }

    /// Decrypts all complete `u16_be`-prefixed transport packets available in `wire_buf`
    /// and appends the ordered plaintext stream into `plaintext_out`.
    pub fn decrypt_stream_into(
        &mut self,
        wire_buf: &mut BytesMut,
        plaintext_out: &mut BytesMut,
    ) -> Result<usize, NoiseError> {
        let mut count = 0usize;
        while let Some(ct) = decode_u16_be_from_stream(wire_buf)? {
            let pt = self.decrypt_message(&ct)?;
            plaintext_out.extend_from_slice(&pt);
            count += 1;
        }
        Ok(count)
    }
}

/// Encodes a Noise handshake or transport message with its 2-byte big-endian length prefix.
pub fn encode_u16_be_frame(msg: &[u8]) -> Result<Vec<u8>, NoiseError> {
    if msg.is_empty() || msg.len() > NOISE_TRANSPORT_MAX_LEN {
        return Err(NoiseError::InvalidFramePrefixLength { len: msg.len() });
    }
    let len_u16 = u16::try_from(msg.len())
        .map_err(|_| NoiseError::InvalidFramePrefixLength { len: msg.len() })?;
    let mut out = Vec::with_capacity(2 + msg.len());
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(msg);
    Ok(out)
}

/// Decodes an exact single `u16_be(len) || body` slice.
pub fn decode_u16_be_exact(framed: &[u8]) -> Result<&[u8], NoiseError> {
    if framed.len() < 2 {
        return Err(NoiseError::InvalidExactFrame {
            declared: 2,
            available: framed.len(),
        });
    }
    let declared = usize::from(u16::from_be_bytes([framed[0], framed[1]]));
    if declared == 0 {
        return Err(NoiseError::InvalidFramePrefixLength { len: 0 });
    }
    let body = &framed[2..];
    if body.len() != declared {
        return Err(NoiseError::InvalidExactFrame {
            declared,
            available: body.len(),
        });
    }
    Ok(body)
}

/// Incrementally reads one `u16_be`-prefixed packet from a TCP byte stream buffer.
pub fn decode_u16_be_from_stream(buf: &mut BytesMut) -> Result<Option<Vec<u8>>, NoiseError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let declared = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if declared == 0 {
        return Err(NoiseError::InvalidFramePrefixLength { len: 0 });
    }
    if buf.len() < 2 + declared {
        return Ok(None);
    }
    buf.advance(2);
    let body = buf.split_to(declared).to_vec();
    Ok(Some(body))
}

/// Deterministic `Noise_IK_25519_ChaChaPoly_BLAKE2b` vector for Rust <-> C11 cross-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicNoiseVector {
    pub pattern: String,
    pub prologue_ascii: String,
    pub initiator_static_priv_hex: String,
    pub initiator_static_pub_hex: String,
    pub initiator_ephemeral_priv_hex: String,
    pub responder_static_priv_hex: String,
    pub responder_static_pub_hex: String,
    pub responder_ephemeral_priv_hex: String,
    pub conn_epoch: u64,
    pub session_id: String,
    pub msg1_payload_hex: String,
    pub msg1_wire_hex: String,
    pub msg2_payload_ascii: String,
    pub msg2_wire_hex: String,
    pub transport_i2r_plaintext_hex: String,
    pub transport_i2r_ciphertext_hex: String,
    pub transport_r2i_plaintext_hex: String,
    pub transport_r2i_ciphertext_hex: String,
}

/// Parameters for generating a deterministic Rust <-> C11 Noise_IK interop vector.
#[derive(Debug, Clone)]
pub struct DeterministicNoiseInputs<'a> {
    pub initiator_static_priv: [u8; NOISE_KEY_LEN],
    pub initiator_ephemeral_priv: [u8; NOISE_KEY_LEN],
    pub responder_static_priv: [u8; NOISE_KEY_LEN],
    pub responder_ephemeral_priv: [u8; NOISE_KEY_LEN],
    pub conn_epoch: u64,
    pub session_id: &'a str,
    pub transport_i2r_plaintext: &'a [u8],
    pub transport_r2i_plaintext: &'a [u8],
}

/// Generates a deterministic, byte-reproducible Noise_IK handshake + bidirectional transport vector.
pub fn generate_deterministic_vector(
    inputs: &DeterministicNoiseInputs<'_>,
) -> Result<DeterministicNoiseVector, NoiseError> {
    let i_static = NoiseKeypair::from_private(inputs.initiator_static_priv)?;
    let r_static = NoiseKeypair::from_private(inputs.responder_static_priv)?;

    let mut allowlist = TofuAllowlist::new();
    allowlist.pair_host("deterministic-host", i_static.public)?;

    let payload = HandshakePayload::new(inputs.conn_epoch, inputs.session_id)?;
    let msg1_payload_bytes = payload.encode()?;

    let mut initiator = NoiseInitiator::new_deterministic(
        &i_static.private,
        &r_static.public,
        &inputs.initiator_ephemeral_priv,
    )?;
    let mut responder =
        NoiseResponder::new_deterministic(&r_static.private, &inputs.responder_ephemeral_priv)?;

    let msg1_wire = initiator.write_msg1(&payload)?;
    let verified = responder.read_msg1(&msg1_wire, &allowlist)?;
    if verified.remote_static_pub != i_static.public || verified.payload != payload {
        return Err(NoiseError::VectorMismatch {
            field: "verified_msg1",
        });
    }

    let (msg2_wire, pending_resp) = responder.write_msg2()?;
    let mut init_tx = initiator.read_msg2(&msg2_wire)?;

    let i2r_ct = init_tx.encrypt_message(inputs.transport_i2r_plaintext)?;
    let mut tracker = SessionCommitTracker::new();
    let (i2r_pt_check, mut resp_tx) =
        pending_resp.decrypt_first_and_commit(&i2r_ct, &mut tracker, None, None)?;
    if i2r_pt_check != inputs.transport_i2r_plaintext {
        return Err(NoiseError::VectorMismatch {
            field: "transport_i2r_plaintext",
        });
    }

    let r2i_ct = resp_tx.encrypt_message(inputs.transport_r2i_plaintext)?;
    let r2i_pt_check = init_tx.decrypt_message(&r2i_ct)?;
    if r2i_pt_check != inputs.transport_r2i_plaintext {
        return Err(NoiseError::VectorMismatch {
            field: "transport_r2i_plaintext",
        });
    }

    Ok(DeterministicNoiseVector {
        pattern: NOISE_PATTERN.to_owned(),
        prologue_ascii: std::str::from_utf8(NOISE_PROLOGUE)
            .map_err(|_| NoiseError::InvalidSessionIdUtf8)?
            .to_owned(),
        initiator_static_priv_hex: encode_hex(&i_static.private),
        initiator_static_pub_hex: encode_hex(&i_static.public),
        initiator_ephemeral_priv_hex: encode_hex(&inputs.initiator_ephemeral_priv),
        responder_static_priv_hex: encode_hex(&r_static.private),
        responder_static_pub_hex: encode_hex(&r_static.public),
        responder_ephemeral_priv_hex: encode_hex(&inputs.responder_ephemeral_priv),
        conn_epoch: inputs.conn_epoch,
        session_id: inputs.session_id.to_owned(),
        msg1_payload_hex: encode_hex(&msg1_payload_bytes),
        msg1_wire_hex: encode_hex(&msg1_wire),
        msg2_payload_ascii: std::str::from_utf8(NOISE_MSG2_ACK)
            .map_err(|_| NoiseError::InvalidMsg2Ack)?
            .to_owned(),
        msg2_wire_hex: encode_hex(&msg2_wire),
        transport_i2r_plaintext_hex: encode_hex(inputs.transport_i2r_plaintext),
        transport_i2r_ciphertext_hex: encode_hex(&i2r_ct),
        transport_r2i_plaintext_hex: encode_hex(inputs.transport_r2i_plaintext),
        transport_r2i_ciphertext_hex: encode_hex(&r2i_ct),
    })
}

fn decode_hex_32(input: &str) -> Result<[u8; NOISE_KEY_LEN], NoiseError> {
    let bytes = decode_hex(input)?;
    let actual = bytes.len();
    bytes
        .try_into()
        .map_err(|_| NoiseError::InvalidKeyLength { actual })
}

/// Re-computes and strictly verifies every field of a [`DeterministicNoiseVector`].
pub fn verify_deterministic_vector(vector: &DeterministicNoiseVector) -> Result<(), NoiseError> {
    if vector.pattern != NOISE_PATTERN {
        return Err(NoiseError::VectorMismatch { field: "pattern" });
    }
    if vector.prologue_ascii.as_bytes() != NOISE_PROLOGUE {
        return Err(NoiseError::VectorMismatch {
            field: "prologue_ascii",
        });
    }
    let i_priv = decode_hex_32(&vector.initiator_static_priv_hex)?;
    let i_ephem = decode_hex_32(&vector.initiator_ephemeral_priv_hex)?;
    let r_priv = decode_hex_32(&vector.responder_static_priv_hex)?;
    let r_ephem = decode_hex_32(&vector.responder_ephemeral_priv_hex)?;
    let i2r_pt = decode_hex(&vector.transport_i2r_plaintext_hex)?;
    let r2i_pt = decode_hex(&vector.transport_r2i_plaintext_hex)?;

    let recomputed = generate_deterministic_vector(&DeterministicNoiseInputs {
        initiator_static_priv: i_priv,
        initiator_ephemeral_priv: i_ephem,
        responder_static_priv: r_priv,
        responder_ephemeral_priv: r_ephem,
        conn_epoch: vector.conn_epoch,
        session_id: &vector.session_id,
        transport_i2r_plaintext: &i2r_pt,
        transport_r2i_plaintext: &r2i_pt,
    })?;

    if recomputed.initiator_static_pub_hex != vector.initiator_static_pub_hex {
        return Err(NoiseError::VectorMismatch {
            field: "initiator_static_pub_hex",
        });
    }
    if recomputed.responder_static_pub_hex != vector.responder_static_pub_hex {
        return Err(NoiseError::VectorMismatch {
            field: "responder_static_pub_hex",
        });
    }
    if recomputed.msg1_payload_hex != vector.msg1_payload_hex {
        return Err(NoiseError::VectorMismatch {
            field: "msg1_payload_hex",
        });
    }
    if recomputed.msg1_wire_hex != vector.msg1_wire_hex {
        return Err(NoiseError::VectorMismatch {
            field: "msg1_wire_hex",
        });
    }
    if recomputed.msg2_payload_ascii != vector.msg2_payload_ascii {
        return Err(NoiseError::VectorMismatch {
            field: "msg2_payload_ascii",
        });
    }
    if recomputed.msg2_wire_hex != vector.msg2_wire_hex {
        return Err(NoiseError::VectorMismatch {
            field: "msg2_wire_hex",
        });
    }
    if recomputed.transport_i2r_ciphertext_hex != vector.transport_i2r_ciphertext_hex {
        return Err(NoiseError::VectorMismatch {
            field: "transport_i2r_ciphertext_hex",
        });
    }
    if recomputed.transport_r2i_ciphertext_hex != vector.transport_r2i_ciphertext_hex {
        return Err(NoiseError::VectorMismatch {
            field: "transport_r2i_ciphertext_hex",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{ChannelId, FrameFlags, MuxFrame};

    #[test]
    fn full_handshake_deferred_commit_and_mux_stream_across_chunk_boundaries() {
        let host = NoiseKeypair::generate();
        let dev = NoiseKeypair::generate();

        let mut allowlist = TofuAllowlist::new();
        allowlist.pair_host("workstation-1", host.public).unwrap();

        let mut tracker = SessionCommitTracker::new();
        tracker.admit_pending(101, 1_000).unwrap();

        let mut init = NoiseInitiator::new(&host.private, &dev.public).unwrap();
        let mut resp = NoiseResponder::new(&dev.private).unwrap();

        let payload = HandshakePayload::new(1, "session-live-01").unwrap();
        let msg1 = init.write_msg1_framed(&payload).unwrap();
        let verified = resp.read_msg1_framed(&msg1, &allowlist).unwrap();
        assert_eq!(verified.payload, payload);
        // Active session MUST NOT be committed after Msg 1 alone.
        assert_eq!(tracker.committed_epoch(), None);

        let (msg2, pending_resp) = resp.write_msg2_framed().unwrap();
        assert_eq!(tracker.committed_epoch(), None);

        let mut init_tx = init.read_msg2_framed(&msg2).unwrap();

        // Send a multi-frame stream split intentionally into tiny Noise chunks (17B each)
        let f1 = MuxFrame::new(
            ChannelId::VideoPrimary,
            FrameFlags::KEYFRAME,
            10_000,
            vec![0xAB; 64],
        )
        .unwrap();
        let f2 = MuxFrame::privacy_blank(ChannelId::VideoPrimary, 20_000).unwrap();
        let mut concat = f1.encode().unwrap();
        concat.extend_from_slice(&f2.encode().unwrap());

        let encrypted_stream = init_tx.encrypt_stream(&concat, 17).unwrap();
        let mut wire_buf = BytesMut::from(encrypted_stream.as_slice());

        // First packet commits session takeover.
        let first_ct = decode_u16_be_from_stream(&mut wire_buf).unwrap().unwrap();
        let (first_pt, mut resp_tx) = pending_resp
            .decrypt_first_and_commit(&first_ct, &mut tracker, Some(101), Some(1_500))
            .unwrap();
        assert_eq!(tracker.committed_epoch(), Some(1));
        assert_eq!(tracker.active_session_id(), Some("session-live-01"));
        assert_eq!(tracker.pending_count(), 0);

        let mut pt_buf = BytesMut::from(first_pt.as_slice());
        resp_tx
            .decrypt_stream_into(&mut wire_buf, &mut pt_buf)
            .unwrap();
        assert!(wire_buf.is_empty());

        let decoded_1 = MuxFrame::decode_from_stream(&mut pt_buf).unwrap().unwrap();
        let decoded_2 = MuxFrame::decode_from_stream(&mut pt_buf).unwrap().unwrap();
        assert!(pt_buf.is_empty());
        assert_eq!(decoded_1, f1);
        assert_eq!(decoded_2, f2);
    }

    #[test]
    fn msg1_replay_and_stale_epoch_cannot_evict_active_session() {
        let host = NoiseKeypair::generate();
        let dev = NoiseKeypair::generate();
        let mut allowlist = TofuAllowlist::new();
        allowlist.pair_host("host-a", host.public).unwrap();

        let mut tracker = SessionCommitTracker::new();

        // Session 1 with epoch 5 commits cleanly.
        let mut init1 = NoiseInitiator::new(&host.private, &dev.public).unwrap();
        let mut resp1 = NoiseResponder::new(&dev.private).unwrap();
        let msg1_epoch5 = init1
            .write_msg1(&HandshakePayload::new(5, "sess-5").unwrap())
            .unwrap();
        resp1.read_msg1(&msg1_epoch5, &allowlist).unwrap();
        let (msg2_1, pending1) = resp1.write_msg2().unwrap();
        let mut tx1 = init1.read_msg2(&msg2_1).unwrap();
        let first_ct1 = tx1.encrypt_message(b"hello-epoch-5").unwrap();
        pending1
            .decrypt_first_and_commit(&first_ct1, &mut tracker, None, None)
            .unwrap();
        assert_eq!(tracker.committed_epoch(), Some(5));

        // Attacker replays exact msg1_epoch5; responder sends msg2, attacker replays old transport ct.
        let mut resp_replay = NoiseResponder::new(&dev.private).unwrap();
        resp_replay.read_msg1(&msg1_epoch5, &allowlist).unwrap();
        let (_msg2_replay, pending_replay) = resp_replay.write_msg2().unwrap();
        let err = pending_replay
            .decrypt_first_and_commit(&first_ct1, &mut tracker, None, None)
            .err()
            .unwrap();
        assert_eq!(err, NoiseError::DecryptFailed);
        assert_eq!(tracker.committed_epoch(), Some(5));
        assert_eq!(tracker.active_session_id(), Some("sess-5"));

        // Even a legitimate host with stale epoch <= 5 is rejected at commit.
        let mut init_stale = NoiseInitiator::new(&host.private, &dev.public).unwrap();
        let mut resp_stale = NoiseResponder::new(&dev.private).unwrap();
        let msg1_stale = init_stale
            .write_msg1(&HandshakePayload::new(5, "sess-stale").unwrap())
            .unwrap();
        resp_stale.read_msg1(&msg1_stale, &allowlist).unwrap();
        let (msg2_stale, pending_stale) = resp_stale.write_msg2().unwrap();
        let mut tx_stale = init_stale.read_msg2(&msg2_stale).unwrap();
        let ct_stale = tx_stale.encrypt_message(b"stale").unwrap();
        let err = pending_stale
            .decrypt_first_and_commit(&ct_stale, &mut tracker, None, None)
            .err()
            .unwrap();
        assert_eq!(
            err,
            NoiseError::StaleConnEpoch {
                received: 5,
                committed: 5
            }
        );
        assert_eq!(tracker.active_session_id(), Some("sess-5"));
    }

    #[test]
    fn enforces_tofu_bounds_no_silent_overwrite_and_unauthorized_reject() {
        let mut allowlist = TofuAllowlist::new();
        let host0 = NoiseKeypair::generate();
        let host0_new = NoiseKeypair::generate();
        allowlist.pair_host("host-0", host0.public).unwrap();
        // Idempotent re-pair with identical key succeeds.
        allowlist.pair_host("host-0", host0.public).unwrap();
        // Conflicting key for same host_id is rejected without overwriting.
        assert_eq!(
            allowlist.pair_host("host-0", host0_new.public),
            Err(NoiseError::TofuKeyConflict {
                host_id: "host-0".to_owned()
            })
        );
        assert!(allowlist.is_authorized(&host0.public));
        assert!(!allowlist.is_authorized(&host0_new.public));

        // Fill remaining 7 slots up to MAX_TOFU_HOSTS = 8.
        for i in 1..MAX_TOFU_HOSTS {
            let kp = NoiseKeypair::generate();
            allowlist.pair_host(format!("host-{i}"), kp.public).unwrap();
        }
        assert_eq!(allowlist.len(), MAX_TOFU_HOSTS);
        let extra = NoiseKeypair::generate();
        assert_eq!(
            allowlist.pair_host("host-overflow", extra.public),
            Err(NoiseError::TofuTableFull)
        );

        // Unauthorized peer is rejected on Msg 1.
        let dev = NoiseKeypair::generate();
        let mut init = NoiseInitiator::new(&extra.private, &dev.public).unwrap();
        let mut resp = NoiseResponder::new(&dev.private).unwrap();
        let msg1 = init
            .write_msg1(&HandshakePayload::new(1, "unauth").unwrap())
            .unwrap();
        assert_eq!(
            resp.read_msg1(&msg1, &allowlist),
            Err(NoiseError::UnauthorizedPeer)
        );
    }

    #[test]
    fn enforces_pending_slot_limit_and_timeout() {
        let mut tracker = SessionCommitTracker::new();
        for id in 1..=4 {
            tracker.admit_pending(id, 1000).unwrap();
        }
        assert_eq!(
            tracker.admit_pending(5, 2000),
            Err(NoiseError::TooManyPendingHandshakes)
        );
        // After > 3000ms, expired slots are purged and slot 5 is admitted.
        tracker.admit_pending(5, 4001).unwrap();
        assert_eq!(tracker.pending_count(), 1);
    }

    #[test]
    fn nonce_exhaustion_u64_max_fails_closed() {
        let host = NoiseKeypair::generate();
        let dev = NoiseKeypair::generate();
        let allowlist = TofuAllowlist::from_pubkeys([host.public]).unwrap();

        let mut init = NoiseInitiator::new(&host.private, &dev.public).unwrap();
        let mut resp = NoiseResponder::new(&dev.private).unwrap();
        let msg1 = init
            .write_msg1(&HandshakePayload::new(1, "nonce-test").unwrap())
            .unwrap();
        resp.read_msg1(&msg1, &allowlist).unwrap();
        let (msg2, pending) = resp.write_msg2().unwrap();
        let mut init_tx = init.read_msg2(&msg2).unwrap();
        let ct0 = init_tx.encrypt_message(b"init").unwrap();
        let mut tracker = SessionCommitTracker::new();
        let (_, mut resp_tx) = pending
            .decrypt_first_and_commit(&ct0, &mut tracker, None, None)
            .unwrap();

        // Nonce u64::MAX - 1 succeeds, advancing to u64::MAX.
        init_tx.set_nonces_for_testing(u64::MAX - 1, 0);
        resp_tx.set_nonces_for_testing(0, u64::MAX - 1);
        let ct_last = init_tx.encrypt_message(b"last-valid-frame").unwrap();
        assert_eq!(init_tx.tx_nonce(), u64::MAX);
        assert_eq!(
            resp_tx.decrypt_message(&ct_last).unwrap(),
            b"last-valid-frame"
        );
        assert_eq!(resp_tx.rx_nonce(), u64::MAX);

        // Next encrypt at u64::MAX MUST fail closed.
        assert_eq!(
            init_tx.encrypt_message(b"overflow"),
            Err(NoiseError::NonceExhausted)
        );
        assert!(init_tx.is_poisoned());
        assert_eq!(
            init_tx.encrypt_message(b"after-poison"),
            Err(NoiseError::SessionPoisoned)
        );

        // Next decrypt at u64::MAX MUST fail closed.
        assert_eq!(
            resp_tx.decrypt_message(&ct_last),
            Err(NoiseError::NonceExhausted)
        );
        assert!(resp_tx.is_poisoned());
    }

    #[test]
    fn rejects_all_zero_and_low_order_curve25519_points() {
        let host = NoiseKeypair::generate();
        assert_eq!(
            NoiseInitiator::new(&host.private, &[0u8; 32]).err(),
            Some(NoiseError::WeakKeyOrZeroSharedSecret)
        );

        // Low-order Curve25519 point (order 4: [1, 0, ..., 0]) yields all-zero shared secret.
        let mut order4_point = [0u8; 32];
        order4_point[0] = 1;
        let mut init = NoiseInitiator::new(&host.private, &order4_point).unwrap();
        let err = init
            .write_msg1(&HandshakePayload::new(1, "low-order").unwrap())
            .err()
            .unwrap();
        assert_eq!(err, NoiseError::WeakKeyOrZeroSharedSecret);
    }

    #[test]
    fn deterministic_vector_roundtrip_is_stable() {
        let inputs = DeterministicNoiseInputs {
            initiator_static_priv: [0x11u8; 32],
            initiator_ephemeral_priv: [0x22u8; 32],
            responder_static_priv: [0x33u8; 32],
            responder_ephemeral_priv: [0x44u8; 32],
            conn_epoch: 42,
            session_id: "session-golden-01",
            transport_i2r_plaintext: b"uniodeck-i2r-golden",
            transport_r2i_plaintext: b"uniodeck-r2i-golden",
        };
        let v1 = generate_deterministic_vector(&inputs).unwrap();
        let v2 = generate_deterministic_vector(&inputs).unwrap();
        assert_eq!(v1, v2);
        verify_deterministic_vector(&v1).unwrap();
    }
}
