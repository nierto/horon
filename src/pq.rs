//! Post-Quantum Cryptography (Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`) and
//! lossless, atomic `.htt` PQ auto-conversion.
//!
//! ## Wire Compatibility (`geomesh-pq` / `GeoGovernor` / `geodineum-mailbak`)
//!
//! All key and signature layouts match the Geodineum ecosystem PQC standard
//! bit-for-bit:
//!
//! - **Signing seed (`64 B`)**: `ed25519_seed[32] || mldsa65_seed[32]`, encoded
//!   as `gss1:<standard-base64>` (or 128-char hex).
//! - **Verifying key (`1,984 B`)**: `ed25519_pk[32] || mldsa65_pk[1952]`,
//!   encoded as `gsp1:<standard-base64>` (or 3,968-char hex).
//! - **Hybrid signature (`3,373 B`)**: `ed25519_sig[64] || mldsa65_sig[3309]`,
//!   encoded as `gsg1:<standard-base64>` (or 6,746-char hex).
//! - **Deterministic FIPS 204 signing**: `ed.sign(msg)` +
//!   `ml.expanded_key().sign_deterministic(msg, b"HORON-PQC-REPL-V1")`.
//! - **Strict dual verification**: BOTH `Ed25519::verify_strict` AND
//!   `MlDsa65::verify_with_context` MUST pass — a single-bit flip in either
//!   component fails closed.
//! - **HTTP Replication (`X-Horon-Signature`)**:
//!   - Full snapshot: `b"horon-full-hybrid-pqc-v1:" || SHA256(bytes)`
//!   - WAL tail: `b"horon-tail-hybrid-pqc-v1:" || offset.to_le_bytes() || SHA256(tail_bytes)`
//!   - Header value: `hybrid-pqc=gsg1:<base64>` (servers may also emit a
//!     comma-separated dual transition header `ed25519=<128-hex>, hybrid-pqc=gsg1:<b64>`;
//!     `HybridPqVerifier` strictly requires `hybrid-pqc=` and refuses downgrade
//!     to `ed25519=`-only headers).
//!
//! ## Lossless `.htt` PQ Auto-Converter
//!
//! Existing `.htt` files (v1–v4, unsigned or accompanied by a legacy
//! `horon-checkpoint-v1` Ed25519 checkpoint) can be upgraded automatically on
//! open (`HoronConfig::pq_auto_upgrade`) or explicitly via [`pq_upgrade_file`],
//! preserving 100% identical data, metadata, semantic vectors, `epoch`, and
//! `next_seq` while atomically emitting a verified `horon-checkpoint-v2` C2SP
//! signed note (`gsg1:` + SHA-256 + SHA3-256).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, EncodedVerifyingKey as MlDsaEncodedVk, Keypair as _,
    MlDsa65, Signature as MlDsaSig, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha3::{Digest, Sha3_256};

use crate::error::{HoronError, HoronResult};
use crate::format::{
    DIM_USER_DEFINED_START, EPOCH_FLAG_RESTAMP, FLAG_MEANING_ADDRESSED, HEADER_SIZE, OP_DELETE,
    OP_EPOCH, OP_INSERT, OP_SET_META, OP_SET_SEMANTIC, OP_UPDATE, VERSION,
};
use crate::fsck::{fsck_file, FsckStatus};
use crate::header::GeoHeader;
use crate::pull::{ReplicaVerifier, SignedCheckpoint};
use crate::quant::SemLayout;
use crate::snapshot::{self, NodeEntry};
use crate::wal::{self, WalBlockReadStatus, WalEntry, WalPayload, WalReadStatus};

/// Canonical HTTP header scheme token for hybrid `Ed25519 + ML-DSA-65`.
pub const ALG_HYBRID_PQC: &str = "hybrid-pqc";
/// Canonical wire identifier for hybrid `Ed25519 + ML-DSA-65` checkpoints.
pub const ALG_HYBRID_ED25519_MLDSA65: &str = "hybrid-ed25519-mldsa65";
/// Wire identifier for pure NIST FIPS 204 ML-DSA-65 signatures.
pub const ALG_MLDSA65: &str = "ml-dsa-65";
/// Wire identifier for symmetric HMAC-SHA3-256 authentication.
pub const ALG_HMAC_SHA3_256: &str = "hmac-sha3-256";

/// NIST FIPS 204 ML-DSA-65 domain separation context for Horon replication &
/// checkpoints (`geomesh-pq` / `horon-memory` interop standard).
pub const HORON_PQC_REPL_CTX: &[u8] = b"HORON-PQC-REPL-V1";

/// Geodineum PQC signing seed wire prefix (`gss1:<standard-base64(64B)>`).
pub const PREFIX_GSS1: &str = "gss1:";
/// Geodineum PQC verifying key wire prefix (`gsp1:<standard-base64(1984B)>`).
pub const PREFIX_GSP1: &str = "gsp1:";
/// Geodineum PQC hybrid signature wire prefix (`gsg1:<standard-base64(3373B)>`).
pub const PREFIX_GSG1: &str = "gsg1:";

/// Raw Ed25519 seed length in bytes.
pub const ED25519_SEED_LEN: usize = 32;
/// Raw Ed25519 public key length in bytes.
pub const ED25519_PK_LEN: usize = 32;
/// Raw Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// Raw ML-DSA-65 seed length in bytes (FIPS 204 `ξ`).
pub const MLDSA65_SEED_LEN: usize = 32;
/// Encoded ML-DSA-65 verifying key length in bytes (FIPS 204).
pub const MLDSA65_PK_LEN: usize = 1952;
/// Encoded ML-DSA-65 signature length in bytes (FIPS 204).
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Combined hybrid secret seed length (`ed25519[32] || mldsa65[32]` = 64 B).
pub const HYBRID_SEED_LEN: usize = ED25519_SEED_LEN + MLDSA65_SEED_LEN;
/// Combined hybrid verifying key length (`ed25519[32] || mldsa65[1952]` = 1,984 B).
pub const HYBRID_PK_LEN: usize = ED25519_PK_LEN + MLDSA65_PK_LEN;
/// Alias matching the Geodineum PQC specification (`1,984` bytes).
pub const HYBRID_PQ_PK_LEN: usize = HYBRID_PK_LEN;
/// Combined hybrid signature length (`ed25519[64] || mldsa65[3309]` = 3,373 B).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;
/// Alias matching the Geodineum PQC specification (`3,373` bytes).
pub const HYBRID_PQ_SIG_LEN: usize = HYBRID_SIG_LEN;

/// SHA3-256 Keccak rate (block size in bytes) for RFC 2104 HMAC-SHA3-256.
const SHA3_256_BLOCK_LEN: usize = 136;

// ---------------------------------------------------------------------------
// Core hash, MAC, Base64 (RFC 4648 STANDARD), Hex, and constant-time utils
// ---------------------------------------------------------------------------

/// Compute a 32-byte FIPS 202 SHA3-256 digest.
pub fn sha3_256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha3_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute RFC 2104 HMAC-SHA3-256 over a slice of message chunks.
pub fn hmac_sha3_256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; SHA3_256_BLOCK_LEN];
    if key.len() > SHA3_256_BLOCK_LEN {
        let d = sha3_256_bytes(key);
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA3_256_BLOCK_LEN];
    let mut opad = [0x5cu8; SHA3_256_BLOCK_LEN];
    for i in 0..SHA3_256_BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha3_256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha3_256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    tag
}

/// Constant-time byte-slice equality check.
#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lowercase hexadecimal encoder.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decode a hexadecimal string into raw bytes.
pub(crate) fn hex_decode_vec(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let v = hex_decode_vec(hex)?;
    v.try_into().ok()
}

/// Strict RFC 4648 standard Base64 encoder (bit-exact match with
/// `base64::engine::general_purpose::STANDARD`).
pub(crate) fn b64_encode(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPHA[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALPHA[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
            out.push(ALPHA[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 standard Base64 decoder (rejects non-canonical trailing bits
/// and invalid characters; accepts padded standard Base64 and unpadded cleanly).
pub(crate) fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = input.trim().as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let trimmed_len = if bytes.ends_with(b"==") {
        if bytes.len() % 4 != 0 {
            return None;
        }
        bytes.len() - 2
    } else if bytes.ends_with(b"=") {
        if bytes.len() % 4 != 0 {
            return None;
        }
        bytes.len() - 1
    } else {
        bytes.len()
    };
    let rem = trimmed_len % 4;
    if rem == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((trimmed_len / 4) * 3 + rem.saturating_sub(1));
    let full = trimmed_len - rem;
    let mut i = 0;
    while i < full {
        let a = val(bytes[i])? as u32;
        let b = val(bytes[i + 1])? as u32;
        let c = val(bytes[i + 2])? as u32;
        let d = val(bytes[i + 3])? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    if rem == 2 {
        let a = val(bytes[i])? as u32;
        let b = val(bytes[i + 1])? as u32;
        if (b & 0x0f) != 0 {
            return None; // non-canonical trailing bits
        }
        out.push(((a << 2) | (b >> 4)) as u8);
    } else if rem == 3 {
        let a = val(bytes[i])? as u32;
        let b = val(bytes[i + 1])? as u32;
        let c = val(bytes[i + 2])? as u32;
        if (c & 0x03) != 0 {
            return None; // non-canonical trailing bits
        }
        let n = (a << 12) | (b << 6) | c;
        out.push(((n >> 10) & 0xff) as u8);
        out.push(((n >> 2) & 0xff) as u8);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Hybrid Ed25519 + ML-DSA-65 Keypair, Verifying Key, and Signature
// ---------------------------------------------------------------------------

/// Hybrid `Ed25519 + ML-DSA-65` signing keypair stored as two compact 32-byte
/// seeds (64 bytes total).
///
/// Wire encoding matches `geomesh-pq` / `geodineum-mailbak`:
/// `gss1:<standard-base64(ed25519_seed[32] || mldsa65_seed[32])>`.
/// The `Debug` implementation intentionally redacts secret seed material.
#[derive(Clone)]
pub struct PqSigningKeypair {
    ed25519_seed: [u8; ED25519_SEED_LEN],
    mldsa65_seed: [u8; MLDSA65_SEED_LEN],
}

impl fmt::Debug for PqSigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSigningKeypair")
            .field("key_id", &self.verifying_key().key_id())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl PqSigningKeypair {
    /// Generate a fresh hybrid keypair using OS cryptographic randomness.
    pub fn generate() -> HoronResult<Self> {
        let mut seed = [0u8; HYBRID_SEED_LEN];
        getrandom::getrandom(&mut seed)
            .map_err(|e| HoronError::Config(format!("OS CSPRNG failed: {}", e)))?;
        Ok(Self::from_hybrid_seed(seed))
    }

    /// Construct a keypair from separate 32-byte Ed25519 and ML-DSA-65 seeds.
    pub fn from_seeds(
        ed25519_seed: [u8; ED25519_SEED_LEN],
        mldsa65_seed: [u8; MLDSA65_SEED_LEN],
    ) -> Self {
        Self {
            ed25519_seed,
            mldsa65_seed,
        }
    }

    /// Construct a keypair from a contiguous 64-byte hybrid seed
    /// (`ed25519_seed[32] || mldsa65_seed[32]`).
    pub fn from_hybrid_seed(seed: [u8; HYBRID_SEED_LEN]) -> Self {
        let mut ed = [0u8; ED25519_SEED_LEN];
        let mut pq = [0u8; MLDSA65_SEED_LEN];
        ed.copy_from_slice(&seed[..32]);
        pq.copy_from_slice(&seed[32..]);
        Self {
            ed25519_seed: ed,
            mldsa65_seed: pq,
        }
    }

    /// Deterministically upgrade an existing 32-byte Ed25519 signing seed to a
    /// hybrid `Ed25519 + ML-DSA-65` keypair, keeping the Ed25519 public key
    /// identical while deriving a domain-separated ML-DSA-65 seed via SHA3-256.
    pub fn derive_from_ed25519(ed25519_seed: [u8; ED25519_SEED_LEN], domain: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"horon-pq-seed-v1|");
        h.update(domain);
        h.update(b"|");
        h.update(ed25519_seed);
        let out = h.finalize();
        let mut mldsa65_seed = [0u8; MLDSA65_SEED_LEN];
        mldsa65_seed.copy_from_slice(&out);
        Self {
            ed25519_seed,
            mldsa65_seed,
        }
    }

    /// Return the 64-byte hybrid seed (`ed25519_seed || mldsa65_seed`).
    pub fn to_hybrid_seed(&self) -> [u8; HYBRID_SEED_LEN] {
        let mut out = [0u8; HYBRID_SEED_LEN];
        out[..32].copy_from_slice(&self.ed25519_seed);
        out[32..].copy_from_slice(&self.mldsa65_seed);
        out
    }

    /// Return the 32-byte Ed25519 signing seed.
    pub fn ed25519_seed(&self) -> &[u8; ED25519_SEED_LEN] {
        &self.ed25519_seed
    }

    /// Return the 32-byte ML-DSA-65 signing seed.
    pub fn mldsa65_seed(&self) -> &[u8; MLDSA65_SEED_LEN] {
        &self.mldsa65_seed
    }

    /// Encode the 64-byte hybrid seed in canonical `geomesh-pq` `gss1:<b64>` format.
    pub fn to_gss1(&self) -> String {
        format!("{}{}", PREFIX_GSS1, b64_encode(&self.to_hybrid_seed()))
    }

    /// Decode a canonical `gss1:<base64>` 64-byte signing seed.
    pub fn from_gss1(s: &str) -> HoronResult<Self> {
        let b64 = s.trim().strip_prefix(PREFIX_GSS1).ok_or_else(|| {
            HoronError::Config("expected gss1:<base64> hybrid PQ signing key".into())
        })?;
        let raw = b64_decode(b64).ok_or_else(|| {
            HoronError::Config("invalid base64 in gss1 signing key".into())
        })?;
        let seed: [u8; HYBRID_SEED_LEN] = raw.try_into().map_err(|_| {
            HoronError::Config(format!(
                "gss1 signing key must decode to {} bytes",
                HYBRID_SEED_LEN
            ))
        })?;
        Ok(Self::from_hybrid_seed(seed))
    }

    /// Encode the 64-byte hybrid seed as a 128-character lowercase hex string.
    pub fn to_seed_hex(&self) -> String {
        hex_encode(&self.to_hybrid_seed())
    }

    /// Parse a `gss1:<base64>` seed, a 128-character hex seed, or a
    /// `horon-pq-key-v1` text block (`signing_key=gss1:...` or `seed_hex=...`).
    pub fn from_seed_text(text: &str) -> HoronResult<Self> {
        let trimmed = text.trim();
        if let Some(gss) = trimmed
            .lines()
            .find_map(|l| l.trim().strip_prefix("signing_key="))
        {
            return Self::from_gss1(gss.trim());
        }
        if let Some(seed_line) = trimmed
            .lines()
            .find_map(|l| l.trim().strip_prefix("seed_hex="))
        {
            return Self::from_seed_hex(seed_line.trim());
        }
        if trimmed.starts_with(PREFIX_GSS1) {
            return Self::from_gss1(trimmed);
        }
        Self::from_seed_hex(trimmed)
    }

    /// Parse a 128-character hex-encoded 64-byte hybrid seed.
    pub fn from_seed_hex(hex: &str) -> HoronResult<Self> {
        let raw = hex_decode_fixed::<HYBRID_SEED_LEN>(hex.trim()).ok_or_else(|| {
            HoronError::Config(
                "hybrid PQ signing seed must be gss1:<b64> or 128 hex characters (64 bytes)".into(),
            )
        })?;
        Ok(Self::from_hybrid_seed(raw))
    }

    /// Serialize to a human-inspectable `horon-pq-key-v1` text keyfile using
    /// canonical `gss1:` / `gsp1:` wire prefixes.
    pub fn to_keyfile_text(&self) -> String {
        let vk = self.verifying_key();
        format!(
            "horon-pq-key-v1\nkey_id={}\npublic_key={}\nsigning_key={}\n",
            vk.key_id(),
            vk.to_gsp1(),
            self.to_gss1()
        )
    }

    /// Derive the public [`PqVerifyingKey`] for this keypair.
    pub fn verifying_key(&self) -> PqVerifyingKey {
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&self.mldsa65_seed.into());
        let pq_pk = pq_sk.verifying_key().encode().to_vec();
        PqVerifyingKey {
            ed25519: ed_pk,
            mldsa65: pq_pk,
        }
    }

    /// Produce a deterministic hybrid `Ed25519 + ML-DSA-65` signature over
    /// `msg` using the canonical Horon PQC context [`HORON_PQC_REPL_CTX`].
    pub fn sign_hybrid(&self, msg: &[u8]) -> HoronResult<HybridPqSignature> {
        self.sign_hybrid_with_context(msg, HORON_PQC_REPL_CTX)
    }

    /// Produce a deterministic hybrid `Ed25519 + ML-DSA-65` signature over
    /// `msg` with explicit NIST FIPS 204 ML-DSA-65 context `ctx`.
    pub fn sign_hybrid_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
    ) -> HoronResult<HybridPqSignature> {
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed_sig = ed_sk.sign(msg).to_bytes();
        let pq_sig = self.sign_mldsa65_with_context(msg, ctx)?;
        Ok(HybridPqSignature {
            ed25519: ed_sig,
            mldsa65: pq_sig,
        })
    }

    /// Produce a deterministic FIPS 204 `ML-DSA-65` signature (3,309 bytes)
    /// over `msg` using [`HORON_PQC_REPL_CTX`].
    pub fn sign_mldsa65(&self, msg: &[u8]) -> HoronResult<Vec<u8>> {
        self.sign_mldsa65_with_context(msg, HORON_PQC_REPL_CTX)
    }

    /// Produce a deterministic FIPS 204 `ML-DSA-65` signature (3,309 bytes)
    /// over `msg` with explicit FIPS 204 context `ctx`.
    pub fn sign_mldsa65_with_context(&self, msg: &[u8], ctx: &[u8]) -> HoronResult<Vec<u8>> {
        let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&self.mldsa65_seed.into());
        let sig = pq_sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|e| HoronError::Config(format!("ML-DSA-65 signing failed: {}", e)))?;
        Ok(sig.encode().to_vec())
    }
}

/// Public verifying key for hybrid `Ed25519 + ML-DSA-65` signatures
/// (`1,984` raw bytes = `32B Ed25519 || 1952B ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqVerifyingKey {
    /// 32-byte RFC 8032 Ed25519 public key.
    ed25519: [u8; ED25519_PK_LEN],
    /// 1,952-byte FIPS 204 ML-DSA-65 public key.
    mldsa65: Vec<u8>,
}

impl PqVerifyingKey {
    /// Construct and validate a hybrid verifying key from its Ed25519 and
    /// ML-DSA-65 public components.
    pub fn from_parts(ed25519: [u8; ED25519_PK_LEN], mldsa65: Vec<u8>) -> HoronResult<Self> {
        EdVerifyingKey::from_bytes(&ed25519)
            .map_err(|e| HoronError::Config(format!("invalid Ed25519 verifying key: {}", e)))?;
        validate_mldsa65_pubkey(&mldsa65)?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Construct a hybrid verifying key from 1,984 contiguous bytes
    /// (`ed25519[32] || mldsa65[1952]`).
    pub fn from_hybrid_bytes(bytes: &[u8]) -> HoronResult<Self> {
        if bytes.len() != HYBRID_PK_LEN {
            return Err(HoronError::Config(format!(
                "hybrid PQ public key must be {} bytes, got {}",
                HYBRID_PK_LEN,
                bytes.len()
            )));
        }
        let mut ed = [0u8; ED25519_PK_LEN];
        ed.copy_from_slice(&bytes[..ED25519_PK_LEN]);
        Self::from_parts(ed, bytes[ED25519_PK_LEN..].to_vec())
    }

    /// Return the 1,984-byte concatenated public key (`ed25519[32] || mldsa65[1952]`).
    pub fn to_hybrid_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PK_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65);
        out
    }

    /// Return the 32-byte Ed25519 public key.
    pub fn ed25519_bytes(&self) -> &[u8; ED25519_PK_LEN] {
        &self.ed25519
    }

    /// Return the 1,952-byte ML-DSA-65 public key.
    pub fn mldsa65_bytes(&self) -> &[u8] {
        &self.mldsa65
    }

    /// 16-character lowercase SHA3-256 key fingerprint (`horon-pq-key-v1:`).
    pub fn key_id(&self) -> String {
        let mut h = Sha3_256::new();
        h.update(b"horon-pq-key-v1:");
        h.update(self.ed25519);
        h.update(&self.mldsa65);
        let digest = h.finalize();
        hex_encode(&digest[..8])
    }

    /// Encode in canonical `geomesh-pq` `gsp1:<standard-base64(1984B)>` format.
    pub fn to_gsp1(&self) -> String {
        format!("{}{}", PREFIX_GSP1, b64_encode(&self.to_hybrid_bytes()))
    }

    /// Alias returning canonical `gsp1:<base64>` encoding.
    pub fn to_compact_string(&self) -> String {
        self.to_gsp1()
    }

    /// Decode a canonical `gsp1:<base64>` verifying key.
    pub fn from_gsp1(text: &str) -> HoronResult<Self> {
        let b64 = text.trim().strip_prefix(PREFIX_GSP1).ok_or_else(|| {
            HoronError::Config("expected gsp1:<base64> hybrid PQ verifying key".into())
        })?;
        let raw = b64_decode(b64).ok_or_else(|| {
            HoronError::Config("invalid base64 in gsp1 verifying key".into())
        })?;
        Self::from_hybrid_bytes(&raw)
    }

    /// Parse from `gsp1:<base64>`, a 3,968-char hex string,
    /// `hybrid-ed25519-mldsa65:<ed_hex>:<pq_hex>`, or a `horon-pq-key-v1` file
    /// containing a `public_key=` line.
    pub fn from_compact_string(text: &str) -> HoronResult<Self> {
        let trimmed = text.trim();
        let spec = trimmed
            .lines()
            .find_map(|l| l.trim().strip_prefix("public_key="))
            .map(str::trim)
            .unwrap_or(trimmed);

        if spec.starts_with(PREFIX_GSP1) {
            return Self::from_gsp1(spec);
        }

        if let Some(rest) = spec.strip_prefix(&format!("{}:", ALG_HYBRID_ED25519_MLDSA65)) {
            let (ed_hex, pq_hex) = rest.split_once(':').ok_or_else(|| {
                HoronError::Config(
                    "malformed hybrid PQ public key (expected gsp1:<b64> or 3968-char hex)".into(),
                )
            })?;
            let ed = hex_decode_fixed::<ED25519_PK_LEN>(ed_hex).ok_or_else(|| {
                HoronError::Config("invalid 32-byte Ed25519 hex in hybrid public key".into())
            })?;
            let pq = hex_decode_vec(pq_hex).ok_or_else(|| {
                HoronError::Config("invalid ML-DSA-65 hex in hybrid public key".into())
            })?;
            return Self::from_parts(ed, pq);
        }

        let raw = hex_decode_vec(spec).ok_or_else(|| {
            HoronError::Config(
                "invalid hybrid PQ public key (expected gsp1:<base64> or 3968-char hex)".into(),
            )
        })?;
        Self::from_hybrid_bytes(&raw)
    }

    /// Verify BOTH strict RFC 8032 Ed25519 AND FIPS 204 ML-DSA-65 signatures
    /// over `msg` using [`HORON_PQC_REPL_CTX`]. Fails closed if either fails.
    pub fn verify_hybrid(&self, msg: &[u8], sig: &HybridPqSignature) -> HoronResult<()> {
        self.verify_hybrid_with_context(msg, HORON_PQC_REPL_CTX, sig)
    }

    /// Verify BOTH strict RFC 8032 Ed25519 AND FIPS 204 ML-DSA-65 signatures
    /// over `msg` with explicit context `ctx`. Fails closed if either fails.
    pub fn verify_hybrid_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &HybridPqSignature,
    ) -> HoronResult<()> {
        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519)
            .map_err(|e| HoronError::Config(format!("invalid Ed25519 verifying key: {}", e)))?;
        let ed_sig = EdSignature::from_bytes(&sig.ed25519);
        ed_vk.verify_strict(msg, &ed_sig).map_err(|_| {
            HoronError::InvalidFormat("hybrid PQ signature failed Ed25519 verification".into())
        })?;
        self.verify_mldsa65_with_context(msg, ctx, &sig.mldsa65)
    }

    /// Verify a pure FIPS 204 ML-DSA-65 signature over `msg` with [`HORON_PQC_REPL_CTX`].
    pub fn verify_mldsa65(&self, msg: &[u8], sig_bytes: &[u8]) -> HoronResult<()> {
        self.verify_mldsa65_with_context(msg, HORON_PQC_REPL_CTX, sig_bytes)
    }

    /// Verify a pure FIPS 204 ML-DSA-65 signature over `msg` with explicit `ctx`.
    pub fn verify_mldsa65_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> HoronResult<()> {
        if verify_mldsa65_raw(&self.mldsa65, msg, ctx, sig_bytes) {
            Ok(())
        } else {
            Err(HoronError::InvalidFormat(
                "ML-DSA-65 signature verification failed".into(),
            ))
        }
    }
}

/// Hybrid `Ed25519 + ML-DSA-65` signature (`64 + 3,309 = 3,373` raw bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPqSignature {
    /// Strict RFC 8032 Ed25519 signature bytes.
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// NIST FIPS 204 ML-DSA-65 signature bytes (3,309 bytes).
    pub mldsa65: Vec<u8>,
}

impl HybridPqSignature {
    /// Concatenate raw signature bytes (`ed25519[64] || mldsa65[3309]` = 3,373 B).
    pub fn to_raw_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65);
        out
    }

    /// Parse raw 3,373-byte concatenated signature (`ed25519[64] || mldsa65[3309]`).
    pub fn from_raw_bytes(bytes: &[u8]) -> HoronResult<Self> {
        if bytes.len() != HYBRID_SIG_LEN {
            return Err(HoronError::InvalidFormat(format!(
                "invalid hybrid PQ signature length: expected {}, got {}",
                HYBRID_SIG_LEN,
                bytes.len()
            )));
        }
        let mut ed25519 = [0u8; ED25519_SIG_LEN];
        ed25519.copy_from_slice(&bytes[..ED25519_SIG_LEN]);
        Ok(Self {
            ed25519,
            mldsa65: bytes[ED25519_SIG_LEN..].to_vec(),
        })
    }

    /// Encode in canonical `geomesh-pq` `gsg1:<standard-base64(3373B)>` format.
    pub fn to_gsg1(&self) -> String {
        format!("{}{}", PREFIX_GSG1, b64_encode(&self.to_raw_bytes()))
    }

    /// Parse canonical `gsg1:<base64>`, bare standard Base64 (3,373 B), bare
    /// 6,746-char hex (3,373 B), or colon-separated `<ed_hex>:<pq_hex>`.
    pub fn parse_wire(s: &str) -> HoronResult<Self> {
        let trimmed = s.trim();
        if let Some(b64) = trimmed.strip_prefix(PREFIX_GSG1) {
            let raw = b64_decode(b64).ok_or_else(|| {
                HoronError::InvalidFormat("invalid base64 in gsg1 hybrid PQ signature".into())
            })?;
            return Self::from_raw_bytes(&raw);
        }
        if trimmed.contains(':') {
            return Self::from_colon_hex(trimmed);
        }
        if trimmed.len() == HYBRID_SIG_LEN * 2 {
            if let Some(raw) = hex_decode_vec(trimmed) {
                return Self::from_raw_bytes(&raw);
            }
        }
        if let Some(raw) = b64_decode(trimmed) {
            if raw.len() == HYBRID_SIG_LEN {
                return Self::from_raw_bytes(&raw);
            }
        }
        Err(HoronError::InvalidFormat(
            "malformed hybrid PQ signature (expected gsg1:<base64>, raw base64, or 6746-char hex)"
                .into(),
        ))
    }

    /// Encode as `<128-hex-ed25519>:<6618-hex-mldsa65>`.
    pub fn to_colon_hex(&self) -> String {
        format!("{}:{}", hex_encode(&self.ed25519), hex_encode(&self.mldsa65))
    }

    /// Parse `<128-hex-ed25519>:<6618-hex-mldsa65>`.
    pub fn from_colon_hex(s: &str) -> HoronResult<Self> {
        let (ed_hex, pq_hex) = s.trim().split_once(':').ok_or_else(|| {
            HoronError::InvalidFormat(
                "malformed hybrid PQ signature (expected <ed25519_hex>:<mldsa65_hex>)".into(),
            )
        })?;
        let ed25519 = hex_decode_fixed::<ED25519_SIG_LEN>(ed_hex).ok_or_else(|| {
            HoronError::InvalidFormat(
                "malformed 64-byte Ed25519 component in hybrid signature".into(),
            )
        })?;
        let mldsa65 = hex_decode_vec(pq_hex).ok_or_else(|| {
            HoronError::InvalidFormat(
                "malformed hex ML-DSA-65 component in hybrid signature".into(),
            )
        })?;
        if mldsa65.len() != MLDSA65_SIG_LEN {
            return Err(HoronError::InvalidFormat(format!(
                "invalid ML-DSA-65 signature length: expected {}, got {}",
                MLDSA65_SIG_LEN,
                mldsa65.len()
            )));
        }
        Ok(Self { ed25519, mldsa65 })
    }
}

fn validate_mldsa65_pubkey(bytes: &[u8]) -> HoronResult<()> {
    if bytes.len() != MLDSA65_PK_LEN {
        return Err(HoronError::Config(format!(
            "ML-DSA-65 verifying key must be {} bytes, got {}",
            MLDSA65_PK_LEN,
            bytes.len()
        )));
    }
    let enc_vk: MlDsaEncodedVk<MlDsa65> = bytes
        .try_into()
        .map_err(|_| HoronError::Config("invalid ML-DSA-65 verifying key encoding".into()))?;
    let _ = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    Ok(())
}

fn verify_mldsa65_raw(public_bytes: &[u8], msg: &[u8], ctx: &[u8], sig_bytes: &[u8]) -> bool {
    if public_bytes.len() != MLDSA65_PK_LEN || sig_bytes.len() != MLDSA65_SIG_LEN {
        return false;
    }
    let enc_vk: MlDsaEncodedVk<MlDsa65> = match public_bytes.try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let enc_sig: MlDsaEncodedSig<MlDsa65> = match sig_bytes.try_into() {
        Ok(s) => s,
        Err(_) => return false,
    };
    let Some(sig) = MlDsaSig::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &sig)
}

// ---------------------------------------------------------------------------
// Canonical Geodineum PQC Replication API (`geomesh-pq` / `horon-memory` parity)
// ---------------------------------------------------------------------------

/// Domain-separated message signed for full `.htt` snapshot responses:
/// `b"horon-full-hybrid-pqc-v1:" || SHA256(bytes)`.
fn hybrid_pqc_full_message(bytes: &[u8]) -> Vec<u8> {
    let digest = crate::pull::sha256_bytes_pub(bytes);
    let mut msg = Vec::with_capacity(b"horon-full-hybrid-pqc-v1:".len() + 32);
    msg.extend_from_slice(b"horon-full-hybrid-pqc-v1:");
    msg.extend_from_slice(&digest);
    msg
}

/// Domain-separated message signed for incremental `206` WAL tails:
/// `b"horon-tail-hybrid-pqc-v1:" || offset.to_le_bytes() || SHA256(tail_bytes)`.
fn hybrid_pqc_tail_message(offset: u64, tail_bytes: &[u8]) -> Vec<u8> {
    let digest = crate::pull::sha256_bytes_pub(tail_bytes);
    let mut msg = Vec::with_capacity(b"horon-tail-hybrid-pqc-v1:".len() + 8 + 32);
    msg.extend_from_slice(b"horon-tail-hybrid-pqc-v1:");
    msg.extend_from_slice(&offset.to_le_bytes());
    msg.extend_from_slice(&digest);
    msg
}

/// Deterministically derive the 1,984-byte raw hybrid public key
/// (`32B Ed25519 || 1952B ML-DSA-65`) from a 64-byte hybrid signing seed.
pub fn hybrid_pqc_public_key_from_seed(seed_64: &[u8; HYBRID_SEED_LEN]) -> Vec<u8> {
    PqSigningKeypair::from_hybrid_seed(*seed_64)
        .verifying_key()
        .to_hybrid_bytes()
}

/// Parse a hybrid `Ed25519 + ML-DSA-65` verifying key from `gsp1:<base64>`,
/// 3,968-char hex, or a `horon-pq-key-v1` keyfile, validating both components
/// and returning the canonical 1,984-byte raw key (`32B Ed25519 || 1952B ML-DSA-65`).
pub fn parse_hybrid_pqc_pubkey(input: &str) -> HoronResult<Vec<u8>> {
    Ok(PqVerifyingKey::from_compact_string(input)?.to_hybrid_bytes())
}

/// Sign a full `.htt` snapshot payload with a 64-byte hybrid seed
/// (`ed25519[32] || mldsa65[32]`), returning the canonical `X-Horon-Signature`
/// header value `hybrid-pqc=gsg1:<standard-base64(3373B)>`.
pub fn sign_full_hybrid_pqc(seed_64: &[u8; HYBRID_SEED_LEN], bytes: &[u8]) -> HoronResult<String> {
    let kp = PqSigningKeypair::from_hybrid_seed(*seed_64);
    sign_full_hybrid_pq(&kp, bytes)
}

/// Sign an incremental `206` WAL tail starting at `offset` with a 64-byte
/// hybrid seed, returning `hybrid-pqc=gsg1:<standard-base64(3373B)>`.
pub fn sign_tail_hybrid_pqc(
    seed_64: &[u8; HYBRID_SEED_LEN],
    offset: u64,
    tail_bytes: &[u8],
) -> HoronResult<String> {
    let kp = PqSigningKeypair::from_hybrid_seed(*seed_64);
    sign_tail_hybrid_pq(&kp, offset, tail_bytes)
}

/// Sign a full `.htt` payload with a [`PqSigningKeypair`], returning
/// `hybrid-pqc=gsg1:<base64>`.
pub fn sign_full_hybrid_pq(keypair: &PqSigningKeypair, bytes: &[u8]) -> HoronResult<String> {
    let sig = keypair.sign_hybrid(&hybrid_pqc_full_message(bytes))?;
    Ok(format!("{}={}", ALG_HYBRID_PQC, sig.to_gsg1()))
}

/// Sign an incremental `206` WAL tail with a [`PqSigningKeypair`], returning
/// `hybrid-pqc=gsg1:<base64>`.
pub fn sign_tail_hybrid_pq(
    keypair: &PqSigningKeypair,
    offset: u64,
    tail_bytes: &[u8],
) -> HoronResult<String> {
    let sig = keypair.sign_hybrid(&hybrid_pqc_tail_message(offset, tail_bytes))?;
    Ok(format!("{}={}", ALG_HYBRID_PQC, sig.to_gsg1()))
}

/// Extract the `hybrid-pqc=<sig>` value from a single or comma-separated
/// multi-value `X-Horon-Signature` header (e.g.
/// `ed25519=<128-hex>, hybrid-pqc=gsg1:<b64>`).
///
/// Legacy `ed25519=`-only headers are explicitly rejected (zero silent downgrade).
pub fn parse_hybrid_pqc_sig_header(header_val: &str, context: &str) -> HoronResult<HybridPqSignature> {
    for part in header_val.split(',') {
        let token = part.trim();
        if let Some(raw) = token.strip_prefix(&format!("{}=", ALG_HYBRID_PQC)) {
            return HybridPqSignature::parse_wire(raw);
        }
        if let Some(raw) = token.strip_prefix(&format!("{}=", ALG_HYBRID_ED25519_MLDSA65)) {
            return HybridPqSignature::parse_wire(raw);
        }
    }
    Err(HoronError::InvalidFormat(format!(
        "missing hybrid-pqc= signature in X-Horon-Signature header for {} (refusing downgrade to legacy-only signature)",
        context
    )))
}

/// Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` [`ReplicaVerifier`].
///
/// Expects `X-Horon-Signature` to carry `hybrid-pqc=gsg1:<base64>` (or
/// `hybrid-pqc=<base64|6746-hex>`), optionally alongside a comma-separated
/// transitional `ed25519=<128-hex>` signature for legacy pullers.
/// Refuses legacy `ed25519=`-only headers (strict anti-downgrade).
#[derive(Clone, Debug)]
pub struct HybridPqVerifier {
    verifying_key: PqVerifyingKey,
}

impl HybridPqVerifier {
    /// Construct a verifier from a validated [`PqVerifyingKey`].
    pub fn new(verifying_key: PqVerifyingKey) -> Self {
        Self { verifying_key }
    }

    /// Construct a verifier from raw 1,984-byte hybrid verifying key bytes.
    pub fn from_public_key_bytes(bytes: &[u8]) -> HoronResult<Self> {
        Ok(Self::new(PqVerifyingKey::from_hybrid_bytes(bytes)?))
    }

    /// Construct a verifier from `gsp1:<base64>`, 3,968-char hex, or a keyfile.
    pub fn from_compact_string(spec: &str) -> HoronResult<Self> {
        Ok(Self::new(PqVerifyingKey::from_compact_string(spec)?))
    }

    /// Borrow the underlying hybrid verifying key.
    pub fn verifying_key(&self) -> &PqVerifyingKey {
        &self.verifying_key
    }
}

impl ReplicaVerifier for HybridPqVerifier {
    fn verify_full(
        &self,
        bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on full replica response".into(),
            )
        })?;
        let sig = parse_hybrid_pqc_sig_header(hdr, "full replica")?;
        let msg = hybrid_pqc_full_message(bytes);
        self.verifying_key.verify_hybrid(&msg, &sig)
    }

    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on incremental WAL tail response".into(),
            )
        })?;
        let sig = parse_hybrid_pqc_sig_header(hdr, "incremental WAL tail")?;
        let msg = hybrid_pqc_tail_message(offset, tail_bytes);
        self.verifying_key.verify_hybrid(&msg, &sig)
    }
}

/// Pure NIST FIPS 204 `ML-DSA-65` [`ReplicaVerifier`].
///
/// Expects `X-Horon-Signature: ml-dsa-65=<6618-hex>` (or comma-separated).
#[derive(Clone, Debug)]
pub struct MlDsa65Verifier {
    public_key: Vec<u8>,
}

impl MlDsa65Verifier {
    /// Construct a verifier from a raw 1,952-byte ML-DSA-65 verifying key.
    pub fn from_public_key_bytes(public_key: Vec<u8>) -> HoronResult<Self> {
        validate_mldsa65_pubkey(&public_key)?;
        Ok(Self { public_key })
    }

    /// Construct a verifier from a 3,904-character hex-encoded ML-DSA-65 key.
    pub fn from_hex(hex_key: &str) -> HoronResult<Self> {
        let raw = hex_decode_vec(hex_key.trim())
            .ok_or_else(|| HoronError::Config("invalid hex in ML-DSA-65 public key".into()))?;
        Self::from_public_key_bytes(raw)
    }

    /// Borrow the 1,952-byte ML-DSA-65 public key.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
}

impl ReplicaVerifier for MlDsa65Verifier {
    fn verify_full(
        &self,
        bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on full replica response".into(),
            )
        })?;
        let hex = hdr
            .split(',')
            .map(str::trim)
            .find_map(|tok| tok.strip_prefix(&format!("{}=", ALG_MLDSA65)))
            .ok_or_else(|| {
                HoronError::InvalidFormat("expected X-Horon-Signature: ml-dsa-65=<hex>".into())
            })?;
        let sig = hex_decode_vec(hex)
            .ok_or_else(|| HoronError::InvalidFormat("malformed hex ML-DSA-65 signature".into()))?;
        let msg = hybrid_pqc_full_message(bytes);
        if verify_mldsa65_raw(&self.public_key, &msg, HORON_PQC_REPL_CTX, &sig) {
            Ok(())
        } else {
            Err(HoronError::InvalidFormat(
                "ML-DSA-65 X-Horon-Signature verification failed for full replica".into(),
            ))
        }
    }

    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on incremental WAL tail response".into(),
            )
        })?;
        let hex = hdr
            .split(',')
            .map(str::trim)
            .find_map(|tok| tok.strip_prefix(&format!("{}=", ALG_MLDSA65)))
            .ok_or_else(|| {
                HoronError::InvalidFormat("expected X-Horon-Signature: ml-dsa-65=<hex>".into())
            })?;
        let sig = hex_decode_vec(hex)
            .ok_or_else(|| HoronError::InvalidFormat("malformed hex ML-DSA-65 signature".into()))?;
        let msg = hybrid_pqc_tail_message(offset, tail_bytes);
        if verify_mldsa65_raw(&self.public_key, &msg, HORON_PQC_REPL_CTX, &sig) {
            Ok(())
        } else {
            Err(HoronError::InvalidFormat(
                "ML-DSA-65 X-Horon-Signature verification failed for incremental WAL tail".into(),
            ))
        }
    }
}

/// Sign a full `.htt` payload with pure ML-DSA-65 (`ml-dsa-65=<6618-hex>`).
pub fn sign_full_mldsa65(keypair: &PqSigningKeypair, bytes: &[u8]) -> HoronResult<String> {
    let sig = keypair.sign_mldsa65(&hybrid_pqc_full_message(bytes))?;
    Ok(format!("{}={}", ALG_MLDSA65, hex_encode(&sig)))
}

/// Sign an incremental `206` WAL tail with pure ML-DSA-65 (`ml-dsa-65=<6618-hex>`).
pub fn sign_tail_mldsa65(
    keypair: &PqSigningKeypair,
    offset: u64,
    tail_bytes: &[u8],
) -> HoronResult<String> {
    let sig = keypair.sign_mldsa65(&hybrid_pqc_tail_message(offset, tail_bytes))?;
    Ok(format!("{}={}", ALG_MLDSA65, hex_encode(&sig)))
}

/// Quantum-resistant symmetric `HMAC-SHA3-256` [`ReplicaVerifier`].
///
/// Expects `X-Horon-Signature: hmac-sha3-256=<64-hex>`.
#[derive(Clone)]
pub struct HmacSha3_256Verifier {
    key: Vec<u8>,
}

impl HmacSha3_256Verifier {
    /// Construct a verifier from a shared secret key.
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into() }
    }
}

impl ReplicaVerifier for HmacSha3_256Verifier {
    fn verify_full(
        &self,
        bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on full replica response".into(),
            )
        })?;
        let hex = hdr
            .split(',')
            .map(str::trim)
            .find_map(|tok| tok.strip_prefix(&format!("{}=", ALG_HMAC_SHA3_256)))
            .ok_or_else(|| {
                HoronError::InvalidFormat(
                    "expected X-Horon-Signature: hmac-sha3-256=<64-hex>".into(),
                )
            })?;
        let provided = hex_decode_fixed::<32>(hex).ok_or_else(|| {
            HoronError::InvalidFormat("malformed 32-byte HMAC-SHA3-256 header".into())
        })?;
        let expected = hmac_sha3_256(&self.key, &[b"horon-full-sha3-v1:", bytes]);
        if ct_eq(&provided, &expected) {
            Ok(())
        } else {
            Err(HoronError::InvalidFormat(
                "HMAC-SHA3-256 verification failed for full replica".into(),
            ))
        }
    }

    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on incremental WAL tail response".into(),
            )
        })?;
        let hex = hdr
            .split(',')
            .map(str::trim)
            .find_map(|tok| tok.strip_prefix(&format!("{}=", ALG_HMAC_SHA3_256)))
            .ok_or_else(|| {
                HoronError::InvalidFormat(
                    "expected X-Horon-Signature: hmac-sha3-256=<64-hex>".into(),
                )
            })?;
        let provided = hex_decode_fixed::<32>(hex).ok_or_else(|| {
            HoronError::InvalidFormat("malformed 32-byte HMAC-SHA3-256 header".into())
        })?;
        let off_le = offset.to_le_bytes();
        let expected = hmac_sha3_256(&self.key, &[b"horon-tail-sha3-v1:", &off_le, tail_bytes]);
        if ct_eq(&provided, &expected) {
            Ok(())
        } else {
            Err(HoronError::InvalidFormat(
                "HMAC-SHA3-256 verification failed for incremental WAL tail".into(),
            ))
        }
    }
}

/// Sign a full `.htt` payload with `HMAC-SHA3-256` (`hmac-sha3-256=<64-hex>`).
pub fn sign_full_hmac_sha3_256(key: &[u8], bytes: &[u8]) -> String {
    let mac = hmac_sha3_256(key, &[b"horon-full-sha3-v1:", bytes]);
    format!("{}={}", ALG_HMAC_SHA3_256, hex_encode(&mac))
}

/// Sign an incremental `206` WAL tail with `HMAC-SHA3-256`
/// (`hmac-sha3-256=<64-hex>`).
pub fn sign_tail_hmac_sha3_256(key: &[u8], offset: u64, tail_bytes: &[u8]) -> String {
    let off_le = offset.to_le_bytes();
    let mac = hmac_sha3_256(key, &[b"horon-tail-sha3-v1:", &off_le, tail_bytes]);
    format!("{}={}", ALG_HMAC_SHA3_256, hex_encode(&mac))
}

// ---------------------------------------------------------------------------
// Post-Quantum Signed Checkpoints (`horon-checkpoint-v2`)
// ---------------------------------------------------------------------------

/// Signature scheme recorded in a [`PqSignedCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqCheckpointScheme {
    /// Hybrid `Ed25519 + ML-DSA-65` (both signatures must verify).
    HybridEd25519MlDsa65,
    /// Pure FIPS 204 `ML-DSA-65`.
    MlDsa65,
}

impl PqCheckpointScheme {
    /// Wire identifier string embedded inside the signed checkpoint body.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HybridEd25519MlDsa65 => ALG_HYBRID_PQC,
            Self::MlDsa65 => ALG_MLDSA65,
        }
    }

    fn parse(s: &str) -> HoronResult<Self> {
        match s.trim() {
            ALG_HYBRID_PQC | ALG_HYBRID_ED25519_MLDSA65 => Ok(Self::HybridEd25519MlDsa65),
            ALG_MLDSA65 => Ok(Self::MlDsa65),
            other => Err(HoronError::InvalidFormat(format!(
                "unsupported PQ checkpoint scheme '{}'",
                other
            ))),
        }
    }
}

/// Post-quantum C2SP-style signed checkpoint (`horon-checkpoint-v2`) binding a
/// `.htt` file's origin, logical `(epoch, next_seq)` watermark, format version,
/// live node count, byte length, SHA-256, and SHA3-256 digests under hybrid
/// `Ed25519 + ML-DSA-65` (`gsg1:<b64>`) or pure `ML-DSA-65`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSignedCheckpoint {
    /// Logical origin identifier (e.g. `"prod.example/users.htt"`).
    pub origin: String,
    /// Highest sealed epoch present in the file (`0` if epochs unused).
    pub epoch: u64,
    /// Next expected WAL sequence number.
    pub next_seq: u32,
    /// Exact byte length of the `.htt` file.
    pub file_bytes: u64,
    /// `.htt` binary format version (`2`–`4`).
    pub format_version: u8,
    /// Live node count (snapshot + WAL replay) attested by this checkpoint.
    pub node_count: u32,
    /// SHA-256 digest of the `.htt` bytes.
    pub sha256: [u8; 32],
    /// FIPS 202 SHA3-256 digest of the `.htt` bytes.
    pub sha3_256: [u8; 32],
    /// 16-char SHA3-256 fingerprint of the signing [`PqVerifyingKey`].
    pub key_id: String,
    /// Signature scheme folded into the signed body to prevent downgrade.
    pub scheme: PqCheckpointScheme,
    /// Strict RFC 8032 Ed25519 signature (present for hybrid scheme).
    pub ed25519_sig: Option<[u8; ED25519_SIG_LEN]>,
    /// NIST FIPS 204 ML-DSA-65 signature (3,309 bytes).
    pub mldsa65_sig: Vec<u8>,
}

impl PqSignedCheckpoint {
    /// Canonical line-delimited text signed by the PQ scheme.
    pub fn canonical_body(&self) -> String {
        format!(
            "horon-checkpoint-v2\norigin={}\nscheme={}\nkey_id={}\nepoch={}\nnext_seq={}\nformat_version={}\nnode_count={}\nbytes={}\nsha256={}\nsha3_256={}\n",
            self.origin,
            self.scheme.as_str(),
            self.key_id,
            self.epoch,
            self.next_seq,
            self.format_version,
            self.node_count,
            self.file_bytes,
            hex_encode(&self.sha256),
            hex_encode(&self.sha3_256),
        )
    }

    /// Create and sign a hybrid `Ed25519 + ML-DSA-65` checkpoint for `payload`.
    pub fn sign_hybrid(
        origin: impl Into<String>,
        epoch: u64,
        next_seq: u32,
        format_version: u8,
        node_count: u32,
        payload: &[u8],
        keypair: &PqSigningKeypair,
    ) -> HoronResult<Self> {
        let vk = keypair.verifying_key();
        let mut cp = Self {
            origin: origin.into(),
            epoch,
            next_seq,
            file_bytes: payload.len() as u64,
            format_version,
            node_count,
            sha256: crate::pull::sha256_bytes_pub(payload),
            sha3_256: sha3_256_bytes(payload),
            key_id: vk.key_id(),
            scheme: PqCheckpointScheme::HybridEd25519MlDsa65,
            ed25519_sig: None,
            mldsa65_sig: Vec::new(),
        };
        let sig = keypair.sign_hybrid(cp.canonical_body().as_bytes())?;
        cp.ed25519_sig = Some(sig.ed25519);
        cp.mldsa65_sig = sig.mldsa65;
        Ok(cp)
    }

    /// Create and sign a pure `ML-DSA-65` checkpoint for `payload`.
    pub fn sign_mldsa65(
        origin: impl Into<String>,
        epoch: u64,
        next_seq: u32,
        format_version: u8,
        node_count: u32,
        payload: &[u8],
        keypair: &PqSigningKeypair,
    ) -> HoronResult<Self> {
        let vk = keypair.verifying_key();
        let mut cp = Self {
            origin: origin.into(),
            epoch,
            next_seq,
            file_bytes: payload.len() as u64,
            format_version,
            node_count,
            sha256: crate::pull::sha256_bytes_pub(payload),
            sha3_256: sha3_256_bytes(payload),
            key_id: vk.key_id(),
            scheme: PqCheckpointScheme::MlDsa65,
            ed25519_sig: None,
            mldsa65_sig: Vec::new(),
        };
        cp.mldsa65_sig = keypair.sign_mldsa65(cp.canonical_body().as_bytes())?;
        Ok(cp)
    }

    /// Serialize to a C2SP-style signed note text block (`horon-checkpoint-v2`),
    /// emitting canonical `hybrid-pqc=gsg1:<base64>` for hybrid checkpoints.
    pub fn to_note(&self) -> String {
        let sig_payload = match (self.scheme, self.ed25519_sig) {
            (PqCheckpointScheme::HybridEd25519MlDsa65, Some(ed)) => {
                let sig = HybridPqSignature {
                    ed25519: ed,
                    mldsa65: self.mldsa65_sig.clone(),
                };
                format!("{}={}", ALG_HYBRID_PQC, sig.to_gsg1())
            }
            _ => format!("{}={}", ALG_MLDSA65, hex_encode(&self.mldsa65_sig)),
        };
        format!(
            "{}\n— {} {}\n",
            self.canonical_body(),
            self.origin,
            sig_payload
        )
    }

    /// Parse a `horon-checkpoint-v2` C2SP-style note produced by [`Self::to_note`].
    pub fn from_note(text: &str) -> HoronResult<Self> {
        let (body, sig_section) = text.split_once("\n\n").ok_or_else(|| {
            HoronError::InvalidFormat(
                "PQ signed checkpoint missing blank-line signature separator".into(),
            )
        })?;
        let mut lines = body.lines();
        if lines.next() != Some("horon-checkpoint-v2") {
            return Err(HoronError::InvalidFormat(
                "PQ signed checkpoint missing horon-checkpoint-v2 header".into(),
            ));
        }

        let mut origin: Option<String> = None;
        let mut scheme: Option<PqCheckpointScheme> = None;
        let mut key_id: Option<String> = None;
        let mut epoch: Option<u64> = None;
        let mut next_seq: Option<u32> = None;
        let mut format_version: Option<u8> = None;
        let mut node_count: Option<u32> = None;
        let mut file_bytes: Option<u64> = None;
        let mut sha256: Option<[u8; 32]> = None;
        let mut sha3_256: Option<[u8; 32]> = None;

        for line in lines {
            if let Some(v) = line.strip_prefix("origin=") {
                origin = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("scheme=") {
                scheme = Some(PqCheckpointScheme::parse(v)?);
            } else if let Some(v) = line.strip_prefix("key_id=") {
                key_id = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("epoch=") {
                epoch = v.parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("next_seq=") {
                next_seq = v.parse::<u32>().ok();
            } else if let Some(v) = line.strip_prefix("format_version=") {
                format_version = v.parse::<u8>().ok();
            } else if let Some(v) = line.strip_prefix("node_count=") {
                node_count = v.parse::<u32>().ok();
            } else if let Some(v) = line.strip_prefix("bytes=") {
                file_bytes = v.parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("sha256=") {
                sha256 = hex_decode_fixed::<32>(v);
            } else if let Some(v) = line.strip_prefix("sha3_256=") {
                sha3_256 = hex_decode_fixed::<32>(v);
            }
        }

        let origin =
            origin.ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing origin".into()))?;
        let scheme =
            scheme.ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing scheme".into()))?;
        let key_id =
            key_id.ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing key_id".into()))?;
        let epoch =
            epoch.ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing epoch".into()))?;
        let next_seq = next_seq
            .ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing next_seq".into()))?;
        let format_version = format_version.ok_or_else(|| {
            HoronError::InvalidFormat("PQ checkpoint missing format_version".into())
        })?;
        let node_count = node_count
            .ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing node_count".into()))?;
        let file_bytes = file_bytes
            .ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing bytes".into()))?;
        let sha256 = sha256
            .ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing sha256".into()))?;
        let sha3_256 = sha3_256
            .ok_or_else(|| HoronError::InvalidFormat("PQ checkpoint missing sha3_256".into()))?;

        let sig_line = sig_section
            .lines()
            .find(|l| l.starts_with("— "))
            .ok_or_else(|| {
                HoronError::InvalidFormat("PQ checkpoint missing signature line".into())
            })?;
        let rest = sig_line.trim_start_matches("— ").trim();
        let (sig_origin, sig_spec) = rest.rsplit_once(' ').ok_or_else(|| {
            HoronError::InvalidFormat("malformed PQ checkpoint signature line".into())
        })?;
        if sig_origin != origin {
            return Err(HoronError::InvalidFormat(format!(
                "PQ checkpoint signature origin '{}' does not match body origin '{}'",
                sig_origin, origin
            )));
        }

        let (ed25519_sig, mldsa65_sig) = match scheme {
            PqCheckpointScheme::HybridEd25519MlDsa65 => {
                let parsed = parse_hybrid_pqc_sig_header(sig_spec, "PQ checkpoint")?;
                (Some(parsed.ed25519), parsed.mldsa65)
            }
            PqCheckpointScheme::MlDsa65 => {
                let raw = sig_spec
                    .strip_prefix(&format!("{}=", ALG_MLDSA65))
                    .ok_or_else(|| {
                        HoronError::InvalidFormat(
                            "PQ checkpoint signature line does not match ml-dsa-65 scheme".into(),
                        )
                    })?;
                let pq = hex_decode_vec(raw).ok_or_else(|| {
                    HoronError::InvalidFormat("malformed hex ML-DSA-65 checkpoint signature".into())
                })?;
                if pq.len() != MLDSA65_SIG_LEN {
                    return Err(HoronError::InvalidFormat(format!(
                        "invalid ML-DSA-65 checkpoint signature length: expected {}, got {}",
                        MLDSA65_SIG_LEN,
                        pq.len()
                    )));
                }
                (None, pq)
            }
        };

        Ok(Self {
            origin,
            epoch,
            next_seq,
            file_bytes,
            format_version,
            node_count,
            sha256,
            sha3_256,
            key_id,
            scheme,
            ed25519_sig,
            mldsa65_sig,
        })
    }

    /// Verify signature authenticity, key ID, origin, `(epoch, next_seq)`,
    /// byte length, SHA-256, and SHA3-256 digests against `payload`.
    pub fn verify(
        &self,
        expected_origin: &str,
        verifying_key: &PqVerifyingKey,
        payload: &[u8],
        observed_epoch: u64,
        observed_next_seq: u32,
    ) -> HoronResult<()> {
        if self.origin != expected_origin {
            return Err(HoronError::InvalidFormat(format!(
                "PQ checkpoint origin mismatch: expected '{}', got '{}'",
                expected_origin, self.origin
            )));
        }
        let expected_kid = verifying_key.key_id();
        if self.key_id != expected_kid {
            return Err(HoronError::InvalidFormat(format!(
                "PQ checkpoint key_id mismatch: expected '{}', got '{}'",
                expected_kid, self.key_id
            )));
        }
        if self.epoch != observed_epoch || self.next_seq != observed_next_seq {
            return Err(HoronError::InvalidFormat(format!(
                "PQ checkpoint position (epoch={}, next_seq={}) does not match file (epoch={}, next_seq={})",
                self.epoch, self.next_seq, observed_epoch, observed_next_seq
            )));
        }
        if self.file_bytes != payload.len() as u64 {
            return Err(HoronError::InvalidFormat(format!(
                "PQ checkpoint byte length {} does not match payload {} bytes",
                self.file_bytes,
                payload.len()
            )));
        }
        let actual_sha3 = sha3_256_bytes(payload);
        if !ct_eq(&actual_sha3, &self.sha3_256) {
            return Err(HoronError::InvalidFormat(
                "PQ checkpoint SHA3-256 digest does not match payload".into(),
            ));
        }
        let actual_sha256 = crate::pull::sha256_bytes_pub(payload);
        if !ct_eq(&actual_sha256, &self.sha256) {
            return Err(HoronError::InvalidFormat(
                "PQ checkpoint SHA-256 digest does not match payload".into(),
            ));
        }

        let body = self.canonical_body();
        match self.scheme {
            PqCheckpointScheme::HybridEd25519MlDsa65 => {
                let ed = self.ed25519_sig.ok_or_else(|| {
                    HoronError::InvalidFormat(
                        "hybrid PQ checkpoint missing Ed25519 signature component".into(),
                    )
                })?;
                let sig = HybridPqSignature {
                    ed25519: ed,
                    mldsa65: self.mldsa65_sig.clone(),
                };
                verifying_key.verify_hybrid(body.as_bytes(), &sig)
            }
            PqCheckpointScheme::MlDsa65 => {
                verifying_key.verify_mldsa65(body.as_bytes(), &self.mldsa65_sig)
            }
        }
    }
}

/// Unified parser for either a legacy Ed25519 `horon-checkpoint-v1` note or a
/// post-quantum `horon-checkpoint-v2` note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointEnvelope {
    /// Legacy classical Ed25519 + SHA-256 checkpoint (`horon-checkpoint-v1`).
    LegacyV1(SignedCheckpoint),
    /// Post-quantum hybrid `Ed25519 + ML-DSA-65` or `ML-DSA-65` + SHA3-256
    /// checkpoint (`horon-checkpoint-v2`).
    PostQuantumV2(PqSignedCheckpoint),
}

impl CheckpointEnvelope {
    /// Parse a C2SP checkpoint note of either v1 (legacy) or v2 (PQ).
    pub fn parse(text: &str) -> HoronResult<Self> {
        let first = text.lines().next().unwrap_or("");
        if first == "horon-checkpoint-v2" {
            Ok(Self::PostQuantumV2(PqSignedCheckpoint::from_note(text)?))
        } else if first == "horon-checkpoint-v1" {
            Ok(Self::LegacyV1(SignedCheckpoint::from_note(text)?))
        } else {
            Err(HoronError::InvalidFormat(format!(
                "unrecognized checkpoint header '{}'",
                first
            )))
        }
    }

    /// Returns `true` iff this checkpoint uses post-quantum cryptography (`v2`).
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantumV2(_))
    }
}

// ---------------------------------------------------------------------------
// Lossless, Atomic, Epoch-Preserving `.htt` PQ Auto-Converter
// ---------------------------------------------------------------------------

/// Policy governing automatic conversion of legacy `.htt` files and checkpoints
/// to post-quantum `horon-checkpoint-v2` attestation.
#[derive(Clone, Debug)]
pub struct PqUpgradePolicy {
    /// Logical origin name written into the signed PQ checkpoint.
    pub origin: String,
    /// Hybrid `Ed25519 + ML-DSA-65` signing keypair used to seal upgraded files.
    pub keypair: PqSigningKeypair,
    /// Optional legacy 32-byte Ed25519 public key. When set and a legacy
    /// `horon-checkpoint-v1` sidecar exists, the legacy signature MUST verify
    /// before auto-upgrade is allowed (prevents re-signing a tampered file).
    pub legacy_ed25519_pubkey: Option<[u8; ED25519_PK_LEN]>,
    /// If `true`, refuse to auto-upgrade an unsigned `.htt` file that lacks a
    /// verified legacy `horon-checkpoint-v1` sidecar (default: `false`).
    pub require_legacy_signature: bool,
    /// If `true`, atomically upgrade legacy `v1` `.htt` files (which lack a
    /// snapshot CRC32) to `v2`, preserving 100% identical data, metadata,
    /// semantic vectors, `epoch`, and `next_seq` (default: `true`).
    pub upgrade_v1_format: bool,
    /// If `true`, save any replaced legacy `horon-checkpoint-v1` file to
    /// `<checkpoint>.legacy-v1.bak` (default: `true`).
    pub keep_legacy_backup: bool,
    /// Override checkpoint sidecar path (default: `<file>.htt.checkpoint`).
    pub checkpoint_path: Option<PathBuf>,
}

impl PqUpgradePolicy {
    /// Construct a default auto-upgrade policy for `origin` and `keypair`.
    pub fn new(origin: impl Into<String>, keypair: PqSigningKeypair) -> Self {
        Self {
            origin: origin.into(),
            keypair,
            legacy_ed25519_pubkey: None,
            require_legacy_signature: false,
            upgrade_v1_format: true,
            keep_legacy_backup: true,
            checkpoint_path: None,
        }
    }

    /// Require any existing legacy `horon-checkpoint-v1` signature to verify
    /// against `ed25519_pubkey` before upgrading.
    pub fn with_legacy_ed25519_pubkey(mut self, ed25519_pubkey: [u8; ED25519_PK_LEN]) -> Self {
        self.legacy_ed25519_pubkey = Some(ed25519_pubkey);
        self
    }

    /// Require a verified legacy signature before upgrading (reject unsigned files).
    pub fn with_require_legacy_signature(mut self, require: bool) -> Self {
        self.require_legacy_signature = require;
        self
    }

    /// Control whether legacy `v1` `.htt` files are atomically upgraded to `v2`.
    pub fn with_upgrade_v1_format(mut self, upgrade: bool) -> Self {
        self.upgrade_v1_format = upgrade;
        self
    }

    /// Control whether replaced legacy `v1` checkpoints are backed up.
    pub fn with_keep_legacy_backup(mut self, keep: bool) -> Self {
        self.keep_legacy_backup = keep;
        self
    }

    /// Override the checkpoint sidecar path.
    pub fn with_checkpoint_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.checkpoint_path = Some(path.into());
        self
    }
}

/// Action taken by [`pq_upgrade_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqUpgradeAction {
    /// File already had a valid `horon-checkpoint-v2` matching exact bytes,
    /// `epoch`, `next_seq`, and `SHA3-256`; no disk writes performed.
    AlreadyPostQuantum,
    /// Verified legacy `horon-checkpoint-v1` and atomically upgraded it to
    /// `horon-checkpoint-v2` with zero modifications to `.htt` data or epoch.
    UpgradedFromLegacyCheckpoint,
    /// Verified a healthy unsigned `.htt` file and atomically emitted its
    /// `horon-checkpoint-v2` sidecar.
    SealedUnsignedFile,
    /// Atomically converted a legacy `v1` `.htt` file to `v2` (preserving
    /// identical live data, metadata, semantic vectors, `epoch`, and `next_seq`)
    /// and sealed it with `horon-checkpoint-v2`.
    UpgradedFormatAndSealed,
}

/// Detailed audit report returned by [`pq_upgrade_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqUpgradeReport {
    /// Action taken during upgrade.
    pub action: PqUpgradeAction,
    /// `.htt` format version observed prior to upgrade.
    pub source_format_version: u8,
    /// `.htt` format version after upgrade.
    pub target_format_version: u8,
    /// Exact live node count verified across snapshot + WAL.
    pub node_count: usize,
    /// Preserved epoch counter (`0` if epochs unused).
    pub epoch: u64,
    /// Preserved next WAL sequence number.
    pub next_seq: u32,
    /// Exact `.htt` byte length covered by the PQ checkpoint.
    pub file_bytes: u64,
    /// Hex-encoded SHA3-256 digest of the `.htt` file.
    pub sha3_256_hex: String,
    /// Path of the written or verified `horon-checkpoint-v2` sidecar.
    pub checkpoint_path: PathBuf,
    /// Path where a replaced legacy `v1` checkpoint was backed up, if any.
    pub legacy_backup_path: Option<PathBuf>,
    /// Key fingerprint of the PQ verifying key.
    pub key_id: String,
}

/// Read-only integrity & watermark snapshot extracted from a `.htt` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttIntegritySnapshot {
    /// `.htt` binary format version (`1`–`4`).
    pub format_version: u8,
    /// Header flags byte.
    pub flags: u8,
    /// Live node count after replaying snapshot + WAL.
    pub live_node_count: usize,
    /// Highest sealed epoch present in the file (`0` if epochs unused).
    pub epoch: u64,
    /// Next WAL sequence number.
    pub next_seq: u32,
    /// Exact file length in bytes.
    pub file_bytes: u64,
    /// SHA-256 digest of the file.
    pub sha256: [u8; 32],
    /// SHA3-256 digest of the file.
    pub sha3_256: [u8; 32],
}

/// Canonical PQ checkpoint sidecar path for `htt_path` (`<file>.htt.checkpoint`).
pub fn default_checkpoint_path(htt_path: &Path) -> PathBuf {
    let mut os = htt_path.as_os_str().to_os_string();
    os.push(".checkpoint");
    PathBuf::from(os)
}

/// Inspect a `.htt` file in strictly read-only mode, asserting `fsck_file == Healthy`
/// and returning its authoritative `(format_version, live_node_count, epoch, next_seq, sha256, sha3_256)`.
pub fn inspect_htt_state<P: AsRef<Path>>(path: P) -> HoronResult<HttIntegritySnapshot> {
    let path = path.as_ref();
    let report = fsck_file(path)?;
    if report.status != FsckStatus::Healthy {
        return Err(HoronError::InvalidFormat(format!(
            "cannot inspect/upgrade unhealthy .htt file ({:?}): {:?}",
            report.status, report.issues
        )));
    }
    let raw_bytes = fs::read(path)?;
    let parsed = parse_healthy_htt_full(path)?;
    Ok(HttIntegritySnapshot {
        format_version: parsed.header.version,
        flags: parsed.header.flags,
        live_node_count: parsed.live_nodes.len(),
        epoch: parsed.highest_epoch,
        next_seq: parsed.next_seq,
        file_bytes: raw_bytes.len() as u64,
        sha256: crate::pull::sha256_bytes_pub(&raw_bytes),
        sha3_256: sha3_256_bytes(&raw_bytes),
    })
}

/// Verify a `.htt` file against its `horon-checkpoint-v2` PQ checkpoint sidecar.
pub fn verify_htt_pq_checkpoint<P: AsRef<Path>>(
    path: P,
    expected_origin: &str,
    verifying_key: &PqVerifyingKey,
    checkpoint_path: Option<&Path>,
) -> HoronResult<PqSignedCheckpoint> {
    let path = path.as_ref();
    let cp_path = checkpoint_path
        .map(PathBuf::from)
        .unwrap_or_else(|| default_checkpoint_path(path));
    let note = fs::read_to_string(&cp_path)?;
    let cp = PqSignedCheckpoint::from_note(&note)?;
    let state = inspect_htt_state(path)?;
    let payload = fs::read(path)?;
    cp.verify(
        expected_origin,
        verifying_key,
        &payload,
        state.epoch,
        state.next_seq,
    )?;
    if cp.format_version != state.format_version || cp.node_count as usize != state.live_node_count
    {
        return Err(HoronError::InvalidFormat(format!(
            "PQ checkpoint metadata (v{}, {} nodes) does not match .htt file (v{}, {} nodes)",
            cp.format_version, cp.node_count, state.format_version, state.live_node_count
        )));
    }
    Ok(cp)
}

/// Losslessly and atomically upgrade a `.htt` file (and/or its legacy
/// `horon-checkpoint-v1` Ed25519 checkpoint) to a post-quantum
/// `horon-checkpoint-v2` (`hybrid-pqc=gsg1:...` + `SHA3-256`) file.
pub fn pq_upgrade_file<P: AsRef<Path>>(
    path: P,
    policy: &PqUpgradePolicy,
) -> HoronResult<PqUpgradeReport> {
    let path = path.as_ref();
    let cp_path = policy
        .checkpoint_path
        .clone()
        .unwrap_or_else(|| default_checkpoint_path(path));
    let vk = policy.keypair.verifying_key();
    let key_id = vk.key_id();

    // 1. Read-only structural verification & watermark extraction.
    let initial_state = inspect_htt_state(path)?;
    let initial_bytes = fs::read(path)?;
    let needs_v1_format_upgrade = initial_state.format_version < VERSION && policy.upgrade_v1_format;

    // 2. Inspect any existing checkpoint sidecar.
    let mut existing_legacy_note: Option<String> = None;
    let mut saw_verified_legacy = false;

    if cp_path.exists() {
        let existing_text = fs::read_to_string(&cp_path)?;
        match CheckpointEnvelope::parse(&existing_text)? {
            CheckpointEnvelope::PostQuantumV2(cp) => {
                if !needs_v1_format_upgrade
                    && cp
                        .verify(
                            &policy.origin,
                            &vk,
                            &initial_bytes,
                            initial_state.epoch,
                            initial_state.next_seq,
                        )
                        .is_ok()
                    && cp.format_version == initial_state.format_version
                    && cp.node_count as usize == initial_state.live_node_count
                {
                    return Ok(PqUpgradeReport {
                        action: PqUpgradeAction::AlreadyPostQuantum,
                        source_format_version: initial_state.format_version,
                        target_format_version: initial_state.format_version,
                        node_count: initial_state.live_node_count,
                        epoch: initial_state.epoch,
                        next_seq: initial_state.next_seq,
                        file_bytes: initial_state.file_bytes,
                        sha3_256_hex: hex_encode(&initial_state.sha3_256),
                        checkpoint_path: cp_path,
                        legacy_backup_path: None,
                        key_id,
                    });
                }
                return Err(HoronError::InvalidFormat(
                    "existing horon-checkpoint-v2 does not verify against current .htt file or key"
                        .into(),
                ));
            }
            CheckpointEnvelope::LegacyV1(legacy_cp) => {
                if let Some(legacy_pk) = policy.legacy_ed25519_pubkey {
                    legacy_cp.verify(
                        &policy.origin,
                        &legacy_pk,
                        &initial_bytes,
                        initial_state.epoch,
                        initial_state.next_seq,
                    )?;
                    saw_verified_legacy = true;
                } else {
                    if legacy_cp.origin != policy.origin
                        || legacy_cp.epoch != initial_state.epoch
                        || legacy_cp.next_seq != initial_state.next_seq
                        || legacy_cp.file_bytes != initial_state.file_bytes
                        || !ct_eq(&legacy_cp.sha256, &initial_state.sha256)
                    {
                        return Err(HoronError::InvalidFormat(
                            "legacy horon-checkpoint-v1 metadata/digest does not match .htt file"
                                .into(),
                        ));
                    }
                    if legacy_cp
                        .verify(
                            &policy.origin,
                            vk.ed25519_bytes(),
                            &initial_bytes,
                            initial_state.epoch,
                            initial_state.next_seq,
                        )
                        .is_ok()
                    {
                        saw_verified_legacy = true;
                    }
                }
                existing_legacy_note = Some(existing_text);
            }
        }
    }

    if policy.require_legacy_signature && !saw_verified_legacy {
        return Err(HoronError::InvalidFormat(
            "PQ upgrade policy requires a verified legacy horon-checkpoint-v1 signature, but none was present/verified"
                .into(),
        ));
    }

    // 3. Optional lossless atomic v1 -> v2 `.htt` format upgrade.
    let (final_state, final_bytes) = if needs_v1_format_upgrade {
        upgrade_v1_to_v2_atomic(path)?;
        let st = inspect_htt_state(path)?;
        if st.epoch != initial_state.epoch
            || st.next_seq != initial_state.next_seq
            || st.live_node_count != initial_state.live_node_count
        {
            return Err(HoronError::InvalidFormat(format!(
                "v1->v2 upgrade invariant mismatch: before=(nodes={}, epoch={}, next_seq={}) after=(nodes={}, epoch={}, next_seq={})",
                initial_state.live_node_count,
                initial_state.epoch,
                initial_state.next_seq,
                st.live_node_count,
                st.epoch,
                st.next_seq
            )));
        }
        let bytes = fs::read(path)?;
        (st, bytes)
    } else {
        (initial_state.clone(), initial_bytes)
    };

    // 4. Backup replaced legacy v1 checkpoint if requested.
    let legacy_backup_path = if let Some(ref legacy_text) = existing_legacy_note {
        if policy.keep_legacy_backup {
            let mut bak = cp_path.as_os_str().to_os_string();
            bak.push(".legacy-v1.bak");
            let bak_path = PathBuf::from(bak);
            atomic_write_text(&bak_path, legacy_text)?;
            Some(bak_path)
        } else {
            None
        }
    } else {
        None
    };

    // 5. Sign & atomically install `horon-checkpoint-v2`, then self-verify from disk.
    let node_count_u32 = u32::try_from(final_state.live_node_count)
        .map_err(|_| HoronError::InvalidFormat("live node count exceeds u32::MAX".into()))?;
    let cp = PqSignedCheckpoint::sign_hybrid(
        &policy.origin,
        final_state.epoch,
        final_state.next_seq,
        final_state.format_version,
        node_count_u32,
        &final_bytes,
        &policy.keypair,
    )?;
    atomic_write_text(&cp_path, &cp.to_note())?;

    let disk_note = fs::read_to_string(&cp_path)?;
    let parsed_back = PqSignedCheckpoint::from_note(&disk_note)?;
    parsed_back.verify(
        &policy.origin,
        &vk,
        &final_bytes,
        final_state.epoch,
        final_state.next_seq,
    )?;

    let action = if needs_v1_format_upgrade {
        PqUpgradeAction::UpgradedFormatAndSealed
    } else if existing_legacy_note.is_some() {
        PqUpgradeAction::UpgradedFromLegacyCheckpoint
    } else {
        PqUpgradeAction::SealedUnsignedFile
    };

    Ok(PqUpgradeReport {
        action,
        source_format_version: initial_state.format_version,
        target_format_version: final_state.format_version,
        node_count: final_state.live_node_count,
        epoch: final_state.epoch,
        next_seq: final_state.next_seq,
        file_bytes: final_state.file_bytes,
        sha3_256_hex: hex_encode(&final_state.sha3_256),
        checkpoint_path: cp_path,
        legacy_backup_path,
        key_id,
    })
}

// ---------------------------------------------------------------------------
// Internal lossless v1 -> v2 rewriter & healthy-file parser
// ---------------------------------------------------------------------------

struct ParsedHealthyHtt {
    header: GeoHeader,
    live_nodes: BTreeMap<String, NodeEntry>,
    highest_epoch: u64,
    next_seq: u32,
}

fn parse_healthy_htt_full(path: &Path) -> HoronResult<ParsedHealthyHtt> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();

    let mut header_bytes = [0u8; HEADER_SIZE];
    file.read_exact(&mut header_bytes)?;
    let header = GeoHeader::from_bytes(&header_bytes)?;
    let layout = SemLayout::from_header(&header);

    if header.flags & FLAG_MEANING_ADDRESSED != 0 {
        let user_dims = (header.semantic_dims as usize).saturating_sub(DIM_USER_DEFINED_START);
        let skip = (user_dims as u64).checked_mul(16).ok_or_else(|| {
            HoronError::InvalidFormat("meaning-addressed bounds size overflow".into())
        })?;
        file.seek(std::io::SeekFrom::Current(skip as i64))?;
    }

    let snap_entries = snapshot::read_snapshot(
        &mut file,
        header.compression_enabled(),
        &layout,
        header.version >= 2,
    )?;
    let (_advisory_count, wal_base_seq) = wal::read_wal_header(&mut file)?;

    let mut wal_entries = Vec::new();
    let mut next_seq = wal_base_seq;

    if header.wal_compressed() {
        let algo = header.compression_algo();
        loop {
            if file.stream_position()? >= file_len {
                break;
            }
            match wal::read_wal_block_detailed(&mut file, algo) {
                WalBlockReadStatus::CleanEof => break,
                WalBlockReadStatus::Valid {
                    decompressed,
                    entry_count,
                } => {
                    let mut cursor = Cursor::new(&decompressed);
                    for _ in 0..entry_count {
                        match WalEntry::read_from_detailed(&mut cursor, &layout) {
                            WalReadStatus::Valid(e) => {
                                next_seq = e.seq.saturating_add(1);
                                wal_entries.push(e);
                            }
                            _ => {
                                return Err(HoronError::InvalidFormat(
                                    "unexpected WAL block entry status during PQ inspection".into(),
                                ));
                            }
                        }
                    }
                }
                _ => {
                    return Err(HoronError::InvalidFormat(
                        "unexpected WAL block status during PQ inspection".into(),
                    ));
                }
            }
        }
    } else {
        loop {
            if file.stream_position()? >= file_len {
                break;
            }
            match WalEntry::read_from_detailed(&mut file, &layout) {
                WalReadStatus::CleanEof => break,
                WalReadStatus::Valid(e) => {
                    next_seq = e.seq.saturating_add(1);
                    wal_entries.push(e);
                }
                _ => {
                    return Err(HoronError::InvalidFormat(
                        "unexpected WAL entry status during PQ inspection".into(),
                    ));
                }
            }
        }
    }

    let mut live_nodes: BTreeMap<String, NodeEntry> = BTreeMap::new();
    for entry in snap_entries {
        live_nodes.insert(entry.key.clone(), entry);
    }
    let mut highest_epoch = 0u64;
    for entry in wal_entries {
        match (entry.op, entry.payload) {
            (OP_INSERT, WalPayload::Insert(mut node)) => {
                node.key = entry.key.clone();
                live_nodes.insert(entry.key, node);
            }
            (OP_UPDATE, WalPayload::Update { data, metadata }) => {
                if let Some(node) = live_nodes.get_mut(&entry.key) {
                    node.data = data;
                    for (mk, mv) in metadata {
                        if let Some(existing) = node.metadata.iter_mut().find(|(k, _)| *k == mk) {
                            existing.1 = mv;
                        } else {
                            node.metadata.push((mk, mv));
                        }
                    }
                }
            }
            (OP_DELETE, WalPayload::Delete) => {
                live_nodes.remove(&entry.key);
            }
            (OP_SET_META, WalPayload::SetMeta { meta_key, meta_value }) => {
                if let Some(node) = live_nodes.get_mut(&entry.key) {
                    if let Some(existing) = node.metadata.iter_mut().find(|(k, _)| *k == meta_key) {
                        existing.1 = meta_value;
                    } else {
                        node.metadata.push((meta_key, meta_value));
                    }
                }
            }
            (OP_SET_SEMANTIC, WalPayload::SetSemantic { coords }) => {
                if let Some(node) = live_nodes.get_mut(&entry.key) {
                    node.semantic_coords = coords;
                }
            }
            (OP_EPOCH, WalPayload::Epoch { epoch_id, .. }) => {
                if epoch_id > highest_epoch {
                    highest_epoch = epoch_id;
                }
            }
            _ => {}
        }
    }

    Ok(ParsedHealthyHtt {
        header,
        live_nodes,
        highest_epoch,
        next_seq,
    })
}

fn upgrade_v1_to_v2_atomic(path: &Path) -> HoronResult<()> {
    let parsed = parse_healthy_htt_full(path)?;
    let layout = SemLayout::from_header(&parsed.header);

    let mut out_header = parsed.header.clone();
    out_header.version = VERSION;
    out_header.node_count = u32::try_from(parsed.live_nodes.len()).map_err(|_| {
        HoronError::InvalidFormat("node count exceeds u32::MAX during v1->v2 upgrade".into())
    })?;

    let mut entries: Vec<NodeEntry> = parsed.live_nodes.values().cloned().collect();
    entries.sort_by(|a, b| {
        let da = a.key.matches('/').count();
        let db = b.key.matches('/').count();
        da.cmp(&db).then_with(|| a.key.cmp(&b.key))
    });

    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".pq-upgrade.tmp");
    let tmp_path = PathBuf::from(tmp_os);

    let mut tmp = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;

    let write_res: HoronResult<()> = (|| {
        tmp.write_all(&out_header.to_bytes())?;
        snapshot::write_snapshot(
            &mut tmp,
            &entries,
            out_header.compression_enabled(),
            true,
            &layout,
        )?;
        if parsed.highest_epoch > 0 {
            let restamp_seq = parsed.next_seq.saturating_sub(1);
            wal::write_wal_header(&mut tmp, 1, restamp_seq)?;
            let ep = WalEntry {
                seq: restamp_seq,
                op: OP_EPOCH,
                key: String::new(),
                payload: WalPayload::Epoch {
                    epoch_id: parsed.highest_epoch,
                    flags: EPOCH_FLAG_RESTAMP,
                },
            };
            if out_header.wal_compressed() {
                let mut raw = Vec::new();
                ep.write_to(&mut raw, &layout)?;
                wal::write_wal_block(&mut tmp, &raw, 1, out_header.compression_algo())?;
            } else {
                ep.write_to(&mut tmp, &layout)?;
            }
        } else {
            wal::write_wal_header(&mut tmp, 0, parsed.next_seq)?;
        }
        tmp.flush()?;
        tmp.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(tmp);

    let check = fsck_file(&tmp_path)?;
    if check.status != FsckStatus::Healthy {
        let _ = fs::remove_file(&tmp_path);
        return Err(HoronError::InvalidFormat(format!(
            "v1->v2 upgraded temp file failed fsck: {:?}",
            check.issues
        )));
    }
    let verified = parse_healthy_htt_full(&tmp_path)?;
    if !nodes_equivalent(&verified.live_nodes, &parsed.live_nodes)
        || verified.highest_epoch != parsed.highest_epoch
        || verified.next_seq != parsed.next_seq
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(HoronError::InvalidFormat(
            "v1->v2 upgraded temp file failed lossless data/epoch/seq equivalence check".into(),
        ));
    }

    fs::rename(&tmp_path, path)?;
    fsync_parent_dir(path)?;
    Ok(())
}

fn nodes_equivalent(a: &BTreeMap<String, NodeEntry>, b: &BTreeMap<String, NodeEntry>) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for ((ka, na), (kb, nb)) in a.iter().zip(b.iter()) {
        if ka != kb
            || na.key != nb.key
            || na.data != nb.data
            || na.semantic_coords != nb.semantic_coords
        {
            return false;
        }
        let mut ma = na.metadata.clone();
        let mut mb = nb.metadata.clone();
        ma.sort();
        mb.sort();
        if ma != mb {
            return false;
        }
    }
    true
}

fn atomic_write_text(path: &Path, content: &str) -> HoronResult<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(f);
    fs::rename(&tmp_path, path)?;
    fsync_parent_dir(path)?;
    Ok(())
}

fn fsync_parent_dir(path: &Path) -> HoronResult<()> {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pull::{sign_full_ed25519, Ed25519Verifier};
    use crate::{Horon, HoronConfig};
    use tempfile::tempdir;

    #[test]
    fn rfc4648_base64_vectors() {
        for (plain, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(plain), enc);
            assert_eq!(b64_decode(enc).unwrap(), plain);
        }
    }

    #[test]
    fn gss1_gsp1_gsg1_roundtrip_and_tamper_rejection() {
        let kp = PqSigningKeypair::generate().unwrap();
        let gss = kp.to_gss1();
        assert!(gss.starts_with("gss1:"));
        let kp2 = PqSigningKeypair::from_gss1(&gss).unwrap();
        assert_eq!(kp.to_hybrid_seed(), kp2.to_hybrid_seed());

        let vk = kp.verifying_key();
        let gsp = vk.to_gsp1();
        assert!(gsp.starts_with("gsp1:"));
        let raw_pk = parse_hybrid_pqc_pubkey(&gsp).unwrap();
        assert_eq!(raw_pk.len(), HYBRID_PQ_PK_LEN);
        assert_eq!(raw_pk, hybrid_pqc_public_key_from_seed(&kp.to_hybrid_seed()));
        // Also accepts 3968-char hex
        assert_eq!(parse_hybrid_pqc_pubkey(&hex_encode(&raw_pk)).unwrap(), raw_pk);

        let msg = b"geodineum-horon-pq-test";
        let sig = kp.sign_hybrid(msg).unwrap();
        let gsg = sig.to_gsg1();
        assert!(gsg.starts_with("gsg1:"));
        assert_eq!(HybridPqSignature::parse_wire(&gsg).unwrap(), sig);
        vk.verify_hybrid(msg, &sig).unwrap();

        // Flip 1 bit in Ed25519 -> must fail
        let mut bad_ed = sig.clone();
        bad_ed.ed25519[0] ^= 0x01;
        assert!(vk.verify_hybrid(msg, &bad_ed).is_err());

        // Flip 1 bit in ML-DSA-65 -> must fail
        let mut bad_pq = sig.clone();
        bad_pq.mldsa65[10] ^= 0x01;
        assert!(vk.verify_hybrid(msg, &bad_pq).is_err());

        // Wrong message -> must fail
        assert!(vk.verify_hybrid(b"tampered", &sig).is_err());
    }

    #[test]
    fn hybrid_dual_header_transition_and_anti_downgrade() {
        let seed = [42u8; 64];
        let ed_seed: [u8; 32] = seed[..32].try_into().unwrap();
        let pk_raw = hybrid_pqc_public_key_from_seed(&seed);
        let ed_pk: [u8; 32] = pk_raw[..32].try_into().unwrap();
        let payload = b"synthetic-htt-payload-bytes";
        let tail = b"wal-tail-bytes";

        let hv = HybridPqVerifier::from_public_key_bytes(&pk_raw).unwrap();
        let ev = Ed25519Verifier::from_public_key_bytes(ed_pk).unwrap();

        let pq_full = sign_full_hybrid_pqc(&seed, payload).unwrap();
        assert!(pq_full.starts_with("hybrid-pqc=gsg1:"));
        let pq_tail = sign_tail_hybrid_pqc(&seed, 4096, tail).unwrap();
        let ed_full = sign_full_ed25519(&ed_seed, payload);

        // Dual transition header works for BOTH HybridPq AND legacy Ed25519 pullers!
        let dual_full = format!("{}, {}", ed_full, pq_full);
        hv.verify_full(payload, None, Some(&dual_full)).unwrap();
        ev.verify_full(payload, None, Some(&dual_full)).unwrap();

        // Legacy Ed25519-only header against HybridPq puller -> MUST FAIL CLOSED!
        assert!(hv.verify_full(payload, None, Some(&ed_full)).is_err());

        // Tail verification & offset tamper check
        hv.verify_tail(4096, tail, None, Some(&pq_tail)).unwrap();
        assert!(hv.verify_tail(4097, tail, None, Some(&pq_tail)).is_err());

        // Single-bit flip in ML-DSA-65 component inside gsg1 header -> MUST FAIL CLOSED!
        let mut raw_sig = HybridPqSignature::parse_wire(
            pq_full.strip_prefix("hybrid-pqc=").unwrap(),
        )
        .unwrap()
        .to_raw_bytes();
        raw_sig[ED25519_SIG_LEN + 5] ^= 0x80;
        let bad_hdr = format!("hybrid-pqc=gsg1:{}", b64_encode(&raw_sig));
        assert!(hv.verify_full(payload, None, Some(&bad_hdr)).is_err());
    }

    #[test]
    fn mldsa65_and_hmac_sha3_replica_verifiers() {
        let kp = PqSigningKeypair::generate().unwrap();
        let vk = kp.verifying_key();
        let payload = b"synthetic-htt-payload-bytes";
        let tail = b"wal-tail-bytes";

        let mv = MlDsa65Verifier::from_public_key_bytes(vk.mldsa65_bytes().to_vec()).unwrap();
        let m_full = sign_full_mldsa65(&kp, payload).unwrap();
        let m_tail = sign_tail_mldsa65(&kp, 128, tail).unwrap();
        mv.verify_full(payload, None, Some(&m_full)).unwrap();
        mv.verify_tail(128, tail, None, Some(&m_tail)).unwrap();
        assert!(mv.verify_full(b"wrong", None, Some(&m_full)).is_err());

        let secret = b"super-secret-horon-sha3-key-32-bytes!!";
        let sv = HmacSha3_256Verifier::new(secret.to_vec());
        let s_full = sign_full_hmac_sha3_256(secret, payload);
        let s_tail = sign_tail_hmac_sha3_256(secret, 512, tail);
        sv.verify_full(payload, None, Some(&s_full)).unwrap();
        sv.verify_tail(512, tail, None, Some(&s_tail)).unwrap();
        assert!(sv.verify_tail(513, tail, None, Some(&s_tail)).is_err());
    }

    #[test]
    fn pq_checkpoint_v2_roundtrip_and_downgrade_rejection() {
        let kp = PqSigningKeypair::generate().unwrap();
        let vk = kp.verifying_key();
        let payload = b"checkpoint-payload-data";

        let cp = PqSignedCheckpoint::sign_hybrid(
            "aesir.geodineum/mesh.htt",
            7,
            42,
            2,
            19,
            payload,
            &kp,
        )
        .unwrap();
        let note = cp.to_note();
        assert!(note.contains("hybrid-pqc=gsg1:"));
        let env = CheckpointEnvelope::parse(&note).unwrap();
        assert!(env.is_post_quantum());

        let parsed = PqSignedCheckpoint::from_note(&note).unwrap();
        assert_eq!(parsed, cp);
        parsed
            .verify("aesir.geodineum/mesh.htt", &vk, payload, 7, 42)
            .unwrap();

        assert!(parsed
            .verify("aesir.geodineum/mesh.htt", &vk, payload, 6, 42)
            .is_err());
        assert!(parsed
            .verify("aesir.geodineum/mesh.htt", &vk, b"other", 7, 42)
            .is_err());
    }

    #[test]
    fn auto_upgrade_legacy_ed25519_checkpoint_preserves_exact_data_and_epoch() {
        let dir = tempdir().unwrap();
        let htt_path = dir.path().join("mesh.htt");

        let legacy_ed_seed = [0x42u8; 32];
        let legacy_ed_pk = EdSigningKey::from_bytes(&legacy_ed_seed)
            .verifying_key()
            .to_bytes();

        let (epoch_before, seq_before) = {
            let htt = Horon::open(&htt_path).unwrap();
            htt.put("/services/a", b"alpha").unwrap();
            htt.set_meta("/services/a", "role", "master").unwrap();
            htt.seal_epoch().unwrap();
            htt.put("/services/b", b"beta").unwrap();
            htt.seal_epoch().unwrap();
            htt.seal_epoch().unwrap();
            let ep = htt.current_epoch();
            let sq = htt.next_seq();
            htt.close().unwrap();
            (ep, sq)
        };
        assert_eq!(epoch_before, 3);

        let bytes_before = fs::read(&htt_path).unwrap();
        let legacy_cp = SignedCheckpoint::sign(
            "aesir/mesh.htt",
            epoch_before,
            seq_before,
            &bytes_before,
            &legacy_ed_seed,
        );
        let cp_path = default_checkpoint_path(&htt_path);
        fs::write(&cp_path, legacy_cp.to_note()).unwrap();

        let pq_kp = PqSigningKeypair::derive_from_ed25519(legacy_ed_seed, b"horon-test");
        let policy = PqUpgradePolicy::new("aesir/mesh.htt", pq_kp.clone())
            .with_legacy_ed25519_pubkey(legacy_ed_pk)
            .with_require_legacy_signature(true);

        let report = pq_upgrade_file(&htt_path, &policy).unwrap();
        assert_eq!(report.action, PqUpgradeAction::UpgradedFromLegacyCheckpoint);
        assert_eq!(report.epoch, epoch_before);
        assert_eq!(report.next_seq, seq_before);
        assert!(report.legacy_backup_path.as_ref().unwrap().exists());
        assert_eq!(fs::read(&htt_path).unwrap(), bytes_before);

        let report2 = pq_upgrade_file(&htt_path, &policy).unwrap();
        assert_eq!(report2.action, PqUpgradeAction::AlreadyPostQuantum);

        let verified = verify_htt_pq_checkpoint(
            &htt_path,
            "aesir/mesh.htt",
            &pq_kp.verifying_key(),
            None,
        )
        .unwrap();
        assert_eq!(verified.epoch, 3);
        assert_eq!(verified.next_seq, seq_before);

        let htt = Horon::open(&htt_path).unwrap();
        assert_eq!(htt.current_epoch(), 3);
        assert_eq!(htt.get("/services/a").unwrap(), b"alpha");
        assert_eq!(htt.get("/services/b").unwrap(), b"beta");
    }

    #[test]
    fn auto_upgrade_refuses_tampered_legacy_checkpoint() {
        let dir = tempdir().unwrap();
        let htt_path = dir.path().join("tampered.htt");

        let legacy_ed_seed = [0x11u8; 32];
        let legacy_ed_pk = EdSigningKey::from_bytes(&legacy_ed_seed)
            .verifying_key()
            .to_bytes();

        let (ep, sq) = {
            let htt = Horon::open(&htt_path).unwrap();
            htt.put("/k", b"original").unwrap();
            htt.seal_epoch().unwrap();
            let ep = htt.current_epoch();
            let sq = htt.next_seq();
            htt.close().unwrap();
            (ep, sq)
        };
        let bytes = fs::read(&htt_path).unwrap();
        let legacy_cp = SignedCheckpoint::sign("prod/t.htt", ep, sq, &bytes, &legacy_ed_seed);
        fs::write(default_checkpoint_path(&htt_path), legacy_cp.to_note()).unwrap();

        {
            let htt = Horon::open(&htt_path).unwrap();
            htt.put("/k", b"attacker-injected").unwrap();
            htt.close().unwrap();
        }

        let pq_kp = PqSigningKeypair::generate().unwrap();
        let policy = PqUpgradePolicy::new("prod/t.htt", pq_kp)
            .with_legacy_ed25519_pubkey(legacy_ed_pk);
        assert!(pq_upgrade_file(&htt_path, &policy).is_err());
    }

    #[test]
    fn auto_upgrade_lossless_v1_to_v2_preserves_data_metadata_and_epoch() {
        let dir = tempdir().unwrap();
        let htt_path = dir.path().join("legacy_v1.htt");

        let mut hdr = GeoHeader::new(4, 16, 1i128 << 64, false);
        hdr.version = 1;
        hdr.node_count = 1;
        let layout = SemLayout::from_header(&hdr);

        let snap_node = NodeEntry {
            key: "/alpha".to_string(),
            data: b"payload-alpha".to_vec(),
            metadata: vec![("env".to_string(), "prod".to_string())],
            semantic_coords: vec![0u8; 16 * 16],
        };

        let mut f = File::create(&htt_path).unwrap();
        f.write_all(&hdr.to_bytes()).unwrap();
        snapshot::write_snapshot(&mut f, &[snap_node], false, false, &layout).unwrap();
        wal::write_wal_header(&mut f, 2, 10).unwrap();
        let e1 = WalEntry {
            seq: 10,
            op: OP_INSERT,
            key: "/beta".to_string(),
            payload: WalPayload::Insert(NodeEntry {
                key: "/beta".to_string(),
                data: b"payload-beta".to_vec(),
                metadata: Vec::new(),
                semantic_coords: vec![0u8; 16 * 16],
            }),
        };
        let e2 = WalEntry {
            seq: 11,
            op: OP_EPOCH,
            key: String::new(),
            payload: WalPayload::Epoch {
                epoch_id: 5,
                flags: 0,
            },
        };
        e1.write_to(&mut f, &layout).unwrap();
        e2.write_to(&mut f, &layout).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let before = inspect_htt_state(&htt_path).unwrap();
        assert_eq!(before.format_version, 1);
        assert_eq!(before.epoch, 5);
        assert_eq!(before.next_seq, 12);
        assert_eq!(before.live_node_count, 2);

        let pq_kp = PqSigningKeypair::generate().unwrap();
        let cfg = HoronConfig {
            pq_auto_upgrade: Some(PqUpgradePolicy::new("legacy/v1.htt", pq_kp.clone())),
            ..Default::default()
        };
        let htt = Horon::open_with_config(&htt_path, cfg).unwrap();
        assert_eq!(htt.current_epoch(), 5);
        assert_eq!(htt.next_seq(), 12);
        assert_eq!(htt.get("/alpha").unwrap(), b"payload-alpha");
        assert_eq!(htt.get("/beta").unwrap(), b"payload-beta");
        assert_eq!(
            htt.get_meta("/alpha").unwrap().get("env").map(String::as_str),
            Some("prod")
        );
        htt.close().unwrap();

        let after = inspect_htt_state(&htt_path).unwrap();
        assert_eq!(after.format_version, 2);
        assert_eq!(after.epoch, 5);
        assert_eq!(after.next_seq, 12);
        assert_eq!(after.live_node_count, 2);

        let cp = verify_htt_pq_checkpoint(
            &htt_path,
            "legacy/v1.htt",
            &pq_kp.verifying_key(),
            None,
        )
        .unwrap();
        assert_eq!(cp.format_version, 2);
        assert_eq!(cp.epoch, 5);
        assert_eq!(cp.next_seq, 12);
    }
}
