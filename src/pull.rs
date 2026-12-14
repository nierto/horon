//! Zero-server live replication over static HTTP/S3 (`Range` requests).
//!
//! [`HoronPuller`] replicates a remote `.htt` file hosted on any static HTTP
//! server, CDN, or object store (S3, R2, GCS, nginx, GitHub Pages) to a local
//! mirror using only standard `HEAD` and `GET Range: bytes=<offset>-` requests:
//!
//! - **Up-to-date polls**: one `HEAD` request, zero `GET` bytes transferred.
//! - **Live WAL appends**: one `HEAD` + one `GET Range: bytes=<local_len>-`
//!   request transferring only the newly appended WAL tail bytes. Before
//!   touching the local file, the received tail is verified in memory against
//!   Horon's WAL framing, CRC32 checksums, and monotonic sequence continuity.
//! - **Compactions / rewrites**: detected via shrinking `Content-Length`,
//!   same-length `ETag` change, `412`/`416` range rejection, or WAL tail
//!   continuity mismatch (compaction followed by regrowth). Replaced atomically
//!   via `<local>.pull.tmp` + `fsync` + `rename`, which triggers
//!   [`HoronReader::refresh`] to swap cleanly to the new snapshot inode.
//!
//! No extra HTTP or TLS crates are required: [`StdHttpTransport`] speaks
//! HTTP/1.1 directly over `std::net::TcpStream` for `http://` URLs and
//! delegates `https://` URLs to the system `curl` binary. Callers that already
//! depend on a custom HTTP client can implement [`HttpRangeTransport`] in a few
//! lines and pass it to [`HoronPuller::with_transport`].

use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{HoronError, HoronResult};
use crate::file::{HoronReader, RefreshOutcome};
use crate::format::{DIM_USER_DEFINED_START, FLAG_MEANING_ADDRESSED, HEADER_SIZE};
use crate::header::GeoHeader;
use crate::quant::SemLayout;
use crate::wal::{self, WalEntry, WalPayload};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Default socket / request timeout for [`StdHttpTransport`].
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Default maximum redirect hops followed by [`StdHttpTransport`].
const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Hard ceiling on response header size (64 KiB) to bound untrusted input.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Default maximum HTTP response body size (1 GiB, matching `MAX_SNAPSHOT_BYTES`).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = crate::format::MAX_SNAPSHOT_BYTES;

/// Cryptographic authenticity verifier for replicated `.htt` payloads.
///
/// CRC32 checksums inside `.htt` files detect accidental corruption, not an
/// active attacker or untrusted CDN/mirror. Attach a `ReplicaVerifier` (such as
/// [`HmacSha256Verifier`]) via [`HoronPuller::with_verifier`] or
/// [`HoronPuller::with_hmac_sha256_key`] so every full snapshot and incremental
/// WAL tail is cryptographically verified *before* touching the local file.
pub trait ReplicaVerifier: Send + Sync {
    /// Verify a complete `.htt` file payload before atomic installation.
    fn verify_full(
        &self,
        bytes: &[u8],
        etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()>;

    /// Verify an incremental WAL tail starting at `offset` before appending.
    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()>;
}

/// Zero-dependency HMAC-SHA256 [`ReplicaVerifier`].
///
/// Publishers sign responses in the `X-Horon-Signature` HTTP header as
/// `hmac-sha256=<64-lowercase-hex>` (or bare `<64-hex>`):
/// - Full file (`200 OK`): [`sign_full_hmac_sha256`] computes
///   `HMAC-SHA256(key, b"horon-full-v1:" || bytes)`.
/// - Incremental range tail (`206 Partial Content`): [`sign_tail_hmac_sha256`]
///   computes `HMAC-SHA256(key, b"horon-tail-v1:" || offset.to_le_bytes() || tail_bytes)`.
#[derive(Clone)]
pub struct HmacSha256Verifier {
    key: Vec<u8>,
}

impl HmacSha256Verifier {
    /// Create a verifier from a shared secret key.
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into() }
    }
}

impl ReplicaVerifier for HmacSha256Verifier {
    fn verify_full(
        &self,
        bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let sig_hex = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on full replica response".to_string(),
            )
        })?;
        let expected = compute_full_mac(&self.key, bytes);
        verify_mac_header(sig_hex, &expected, "full replica")
    }

    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let sig_hex = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on incremental WAL tail response".to_string(),
            )
        })?;
        let expected = compute_tail_mac(&self.key, offset, tail_bytes);
        verify_mac_header(sig_hex, &expected, "incremental WAL tail")
    }
}

/// Compute the `X-Horon-Signature` header value (`hmac-sha256=<hex>`) for a
/// full `.htt` file payload.
pub fn sign_full_hmac_sha256(key: &[u8], bytes: &[u8]) -> String {
    format!("hmac-sha256={}", hex_encode(&compute_full_mac(key, bytes)))
}

/// Compute the `X-Horon-Signature` header value (`hmac-sha256=<hex>`) for an
/// incremental `206` WAL tail starting at `offset`.
pub fn sign_tail_hmac_sha256(key: &[u8], offset: u64, tail_bytes: &[u8]) -> String {
    format!(
        "hmac-sha256={}",
        hex_encode(&compute_tail_mac(key, offset, tail_bytes))
    )
}

/// Asymmetric RFC 8032 Ed25519 [`ReplicaVerifier`] using strict verification
/// (`VerifyingKey::verify_strict`, rejecting small-order and malleable signatures).
///
/// Replicas hold only the 32-byte public key — compromising a replica never
/// reveals a signing secret. Publishers set `X-Horon-Signature: ed25519=<128-hex>`:
/// - Full snapshot (`200 OK`): [`sign_full_ed25519`] signs
///   `b"horon-full-ed25519-v1:" || SHA256(bytes)`.
/// - Incremental WAL tail (`206 Partial Content`): [`sign_tail_ed25519`] signs
///   `b"horon-tail-ed25519-v1:" || offset.to_le_bytes() || SHA256(tail_bytes)`.
#[derive(Clone, Debug)]
pub struct Ed25519Verifier {
    verifying_key: VerifyingKey,
}

impl Ed25519Verifier {
    /// Construct a verifier from a raw 32-byte Ed25519 public key.
    pub fn from_public_key_bytes(public_key: [u8; 32]) -> HoronResult<Self> {
        let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|e| {
            HoronError::Config(format!("invalid Ed25519 verifying key: {}", e))
        })?;
        Ok(Self { verifying_key })
    }

    /// Construct a verifier from a 64-character hex-encoded Ed25519 public key.
    pub fn from_hex(hex_key: &str) -> HoronResult<Self> {
        let raw = hex_decode_32(hex_key.trim()).ok_or_else(|| {
            HoronError::Config("Ed25519 public key must be 64 hex characters (32 bytes)".into())
        })?;
        Self::from_public_key_bytes(raw)
    }

    /// Return the 32-byte public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }
}

impl ReplicaVerifier for Ed25519Verifier {
    fn verify_full(
        &self,
        bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let sig_hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on full replica response".to_string(),
            )
        })?;
        let sig = parse_ed25519_sig_header(sig_hdr, "full replica")?;
        let msg = ed25519_full_message(bytes);
        self.verifying_key.verify_strict(&msg, &sig).map_err(|_| {
            HoronError::InvalidFormat(
                "Ed25519 X-Horon-Signature verification failed for full replica".to_string(),
            )
        })
    }

    fn verify_tail(
        &self,
        offset: u64,
        tail_bytes: &[u8],
        _etag: Option<&str>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        let sig_hdr = signature.ok_or_else(|| {
            HoronError::InvalidFormat(
                "missing X-Horon-Signature header on incremental WAL tail response".to_string(),
            )
        })?;
        let sig = parse_ed25519_sig_header(sig_hdr, "incremental WAL tail")?;
        let msg = ed25519_tail_message(offset, tail_bytes);
        self.verifying_key.verify_strict(&msg, &sig).map_err(|_| {
            HoronError::InvalidFormat(
                "Ed25519 X-Horon-Signature verification failed for incremental WAL tail"
                    .to_string(),
            )
        })
    }
}

/// Sign a full `.htt` file payload with a 32-byte Ed25519 signing seed,
/// returning the `X-Horon-Signature` header value (`ed25519=<128-hex>`).
pub fn sign_full_ed25519(signing_key_bytes: &[u8; 32], bytes: &[u8]) -> String {
    let sk = SigningKey::from_bytes(signing_key_bytes);
    let msg = ed25519_full_message(bytes);
    let sig = sk.sign(&msg);
    format!("ed25519={}", hex_encode(&sig.to_bytes()))
}

/// Sign an incremental `206` WAL tail starting at `offset` with a 32-byte Ed25519
/// signing seed, returning `ed25519=<128-hex>`.
pub fn sign_tail_ed25519(
    signing_key_bytes: &[u8; 32],
    offset: u64,
    tail_bytes: &[u8],
) -> String {
    let sk = SigningKey::from_bytes(signing_key_bytes);
    let msg = ed25519_tail_message(offset, tail_bytes);
    let sig = sk.sign(&msg);
    format!("ed25519={}", hex_encode(&sig.to_bytes()))
}

/// Canonical, C2SP-signed-note-inspired replication checkpoint binding a `.htt`
/// file's identity (`origin`), monotonic logical position (`epoch`, `next_seq`),
/// exact byte length, and SHA-256 content digest under an Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// Logical origin identifier (e.g. `"prod.example/users.htt"`).
    pub origin: String,
    /// Highest sealed epoch present in the file (`0` if epochs unused).
    pub epoch: u64,
    /// Next expected WAL sequence number (strictly monotonic across writes).
    pub next_seq: u32,
    /// Exact byte length of the `.htt` file.
    pub file_bytes: u64,
    /// SHA-256 digest of the complete `.htt` file bytes.
    pub sha256: [u8; 32],
    /// Strict RFC 8032 Ed25519 signature over [`Self::canonical_body`].
    pub signature: [u8; 64],
}

impl SignedCheckpoint {
    /// Canonical line-delimited body signed by Ed25519.
    pub fn canonical_body(&self) -> String {
        format!(
            "horon-checkpoint-v1\norigin={}\nepoch={}\nnext_seq={}\nbytes={}\nsha256={}\n",
            self.origin,
            self.epoch,
            self.next_seq,
            self.file_bytes,
            hex_encode(&self.sha256)
        )
    }

    /// Create and Ed25519-sign a checkpoint for `payload` at `(epoch, next_seq)`.
    pub fn sign(
        origin: impl Into<String>,
        epoch: u64,
        next_seq: u32,
        payload: &[u8],
        signing_key_bytes: &[u8; 32],
    ) -> Self {
        let sha256 = sha256_bytes(payload);
        let mut cp = Self {
            origin: origin.into(),
            epoch,
            next_seq,
            file_bytes: payload.len() as u64,
            sha256,
            signature: [0u8; 64],
        };
        let sk = SigningKey::from_bytes(signing_key_bytes);
        cp.signature = sk.sign(cp.canonical_body().as_bytes()).to_bytes();
        cp
    }

    /// Serialize to a C2SP-style signed note text block.
    pub fn to_note(&self) -> String {
        format!(
            "{}\n— {} {}\n",
            self.canonical_body(),
            self.origin,
            hex_encode(&self.signature)
        )
    }

    /// Parse a C2SP-style signed note produced by [`Self::to_note`].
    pub fn from_note(text: &str) -> HoronResult<Self> {
        let (body, sig_section) = text.split_once("\n\n").ok_or_else(|| {
            HoronError::InvalidFormat("signed checkpoint missing blank-line signature separator".into())
        })?;
        let mut lines = body.lines();
        if lines.next() != Some("horon-checkpoint-v1") {
            return Err(HoronError::InvalidFormat(
                "signed checkpoint missing horon-checkpoint-v1 header".into(),
            ));
        }
        let mut origin: Option<String> = None;
        let mut epoch: Option<u64> = None;
        let mut next_seq: Option<u32> = None;
        let mut file_bytes: Option<u64> = None;
        let mut sha256: Option<[u8; 32]> = None;
        for line in lines {
            if let Some(v) = line.strip_prefix("origin=") {
                origin = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("epoch=") {
                epoch = v.parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("next_seq=") {
                next_seq = v.parse::<u32>().ok();
            } else if let Some(v) = line.strip_prefix("bytes=") {
                file_bytes = v.parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("sha256=") {
                sha256 = hex_decode_32(v);
            }
        }
        let origin = origin.ok_or_else(|| HoronError::InvalidFormat("checkpoint missing origin".into()))?;
        let epoch = epoch.ok_or_else(|| HoronError::InvalidFormat("checkpoint missing epoch".into()))?;
        let next_seq = next_seq.ok_or_else(|| HoronError::InvalidFormat("checkpoint missing next_seq".into()))?;
        let file_bytes = file_bytes.ok_or_else(|| HoronError::InvalidFormat("checkpoint missing bytes".into()))?;
        let sha256 = sha256.ok_or_else(|| HoronError::InvalidFormat("checkpoint missing sha256".into()))?;

        let sig_line = sig_section
            .lines()
            .find(|l| l.starts_with("— "))
            .ok_or_else(|| HoronError::InvalidFormat("checkpoint missing signature line".into()))?;
        let rest = sig_line.trim_start_matches("— ").trim();
        let (sig_origin, sig_hex) = rest.rsplit_once(' ').ok_or_else(|| {
            HoronError::InvalidFormat("malformed checkpoint signature line".into())
        })?;
        if sig_origin != origin {
            return Err(HoronError::InvalidFormat(format!(
                "checkpoint signature origin '{}' does not match body origin '{}'",
                sig_origin, origin
            )));
        }
        let signature = hex_decode_64(sig_hex).ok_or_else(|| {
            HoronError::InvalidFormat("malformed 64-byte Ed25519 checkpoint signature".into())
        })?;

        Ok(Self {
            origin,
            epoch,
            next_seq,
            file_bytes,
            sha256,
            signature,
        })
    }

    /// Verify signature authenticity, expected origin, exact payload SHA-256 &
    /// byte length, and exact `(epoch, next_seq)` match.
    pub fn verify(
        &self,
        expected_origin: &str,
        public_key_bytes: &[u8; 32],
        payload: &[u8],
        observed_epoch: u64,
        observed_next_seq: u32,
    ) -> HoronResult<()> {
        if self.origin != expected_origin {
            return Err(HoronError::InvalidFormat(format!(
                "checkpoint origin mismatch: expected '{}', got '{}'",
                expected_origin, self.origin
            )));
        }
        if self.epoch != observed_epoch || self.next_seq != observed_next_seq {
            return Err(HoronError::InvalidFormat(format!(
                "checkpoint position (epoch={}, next_seq={}) does not match file (epoch={}, next_seq={})",
                self.epoch, self.next_seq, observed_epoch, observed_next_seq
            )));
        }
        if self.file_bytes != payload.len() as u64 {
            return Err(HoronError::InvalidFormat(format!(
                "checkpoint byte length {} does not match payload {} bytes",
                self.file_bytes,
                payload.len()
            )));
        }
        let actual_sha = sha256_bytes(payload);
        if !ct_eq_32(&actual_sha, &self.sha256) {
            return Err(HoronError::InvalidFormat(
                "checkpoint SHA-256 digest does not match payload".into(),
            ));
        }
        let vk = VerifyingKey::from_bytes(public_key_bytes).map_err(|e| {
            HoronError::Config(format!("invalid Ed25519 verifying key: {}", e))
        })?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(self.canonical_body().as_bytes(), &sig)
            .map_err(|_| {
                HoronError::InvalidFormat("Ed25519 signed checkpoint verification failed".into())
            })
    }
}

/// Metadata returned by an HTTP `HEAD` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadResponse {
    /// Value of `Content-Length`, if sent by the server.
    pub content_length: Option<u64>,
    /// Value of `ETag` (trimmed, preserving quotes as sent), if present.
    pub etag: Option<String>,
    /// Whether the server advertised `Accept-Ranges: bytes`.
    pub accepts_ranges: bool,
}

/// Response returned by an HTTP `GET` or `GET Range` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetResponse {
    /// HTTP status code (e.g. `200`, `206`, `412`, `416`).
    pub status: u16,
    /// Value of `ETag`, if present.
    pub etag: Option<String>,
    /// Byte start offset parsed from `Content-Range: bytes <start>-<end>/<total>`.
    pub content_range_start: Option<u64>,
    /// Total entity length parsed from `Content-Range` or `Content-Length`.
    pub total_length: Option<u64>,
    /// Response payload bytes (empty on error statuses like `412`/`416`).
    pub body: Vec<u8>,
    /// Optional cryptographic signature from the `X-Horon-Signature` response header.
    pub signature: Option<String>,
}

/// Pluggable HTTP transport supporting `HEAD` and byte-range `GET`.
///
/// [`StdHttpTransport`] provides a zero-dependency implementation out of the
/// box; callers using an async or custom HTTP stack can implement this trait
/// and pass it to [`HoronPuller::with_transport`].
pub trait HttpRangeTransport {
    /// Issue an HTTP `HEAD` request for `url`.
    fn head(&self, url: &str) -> HoronResult<HeadResponse>;

    /// Issue an HTTP `GET` request for `url`.
    ///
    /// When `start` is `Some(offset)`, send `Range: bytes=<offset>-`.
    /// When `if_match` is `Some(etag)`, send `If-Match: <etag>`.
    ///
    /// Non-2xx status codes that carry semantic meaning for range sync
    /// (`412 Precondition Failed`, `416 Range Not Satisfiable`) MUST be
    /// returned as `Ok(GetResponse { status, .. })` rather than `Err`, so
    /// [`HoronPuller`] can fall back cleanly to a full download.
    fn get_range(
        &self,
        url: &str,
        start: Option<u64>,
        if_match: Option<&str>,
    ) -> HoronResult<GetResponse>;
}

/// Zero-dependency HTTP/1.1 range transport.
///
/// Speaks HTTP/1.1 directly over [`TcpStream`] for `http://` URLs and delegates
/// `https://` URLs to the system `curl` executable so TLS works without adding
/// certificate/crypto crates to `horon`.
#[derive(Debug, Clone)]
pub struct StdHttpTransport {
    timeout: Duration,
    max_redirects: usize,
    max_body_bytes: usize,
    user_agent: String,
}

impl Default for StdHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl StdHttpTransport {
    /// Create a transport with a 30-second timeout, up to 5 redirects, and a
    /// bounded response body ceiling ([`DEFAULT_MAX_HTTP_BODY_BYTES`]).
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            user_agent: "horon-pull/1".to_string(),
        }
    }

    /// Override the connect / read / write timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the maximum number of HTTP redirects followed.
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Override the maximum accepted HTTP response body size in bytes.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    fn request_http(
        &self,
        method: &str,
        url: &str,
        range_start: Option<u64>,
        if_match: Option<&str>,
        redirects_left: usize,
    ) -> HoronResult<RawHttpResponse> {
        let parsed = parse_http_url(url)?;
        reject_crlf(&self.user_agent, "User-Agent")?;
        if let Some(etag) = if_match {
            reject_crlf(etag, "If-Match")?;
        }
        let addr_str = format!("{}:{}", parsed.host_for_connect(), parsed.port);
        let addr = addr_str
            .to_socket_addrs()
            .map_err(HoronError::Io)?
            .next()
            .ok_or_else(|| {
                HoronError::Io(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("could not resolve host '{}'", parsed.host),
                ))
            })?;

        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            method,
            parsed.path_and_query,
            parsed.host_header(),
            self.user_agent,
        );
        if let Some(offset) = range_start {
            req.push_str(&format!("Range: bytes={}-\r\n", offset));
        }
        if let Some(etag) = if_match {
            req.push_str(&format!("If-Match: {}\r\n", etag));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let (header_bytes, leftover) = read_http_header_block(&mut stream)?;
        let (status, headers) = parse_http_headers(&header_bytes)?;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects_left == 0 {
                return Err(HoronError::Io(io::Error::other("too many HTTP redirects")));
            }
            let location = header_value(&headers, "location").ok_or_else(|| {
                HoronError::Io(io::Error::other(format!(
                    "HTTP {} redirect missing Location header",
                    status
                )))
            })?;
            let next_url = resolve_redirect(&parsed, location);
            if next_url.starts_with("https://") {
                return self.request_curl(method, &next_url, range_start, if_match);
            }
            return self.request_http(method, &next_url, range_start, if_match, redirects_left - 1);
        }

        let body = if method == "HEAD" || matches!(status, 204 | 304) {
            Vec::new()
        } else {
            let chunked = header_value(&headers, "transfer-encoding")
                .map(|v| v.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false);
            let content_length = match header_value(&headers, "content-length") {
                Some(v) => Some(v.parse::<u64>().map_err(|_| {
                    HoronError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Content-Length header '{}'", v),
                    ))
                })?),
                None => None,
            };
            read_http_body(
                &mut stream,
                leftover,
                chunked,
                content_length,
                self.max_body_bytes,
            )?
        };

        Ok(RawHttpResponse {
            status,
            headers,
            body,
        })
    }

    fn request_curl(
        &self,
        method: &str,
        url: &str,
        range_start: Option<u64>,
        if_match: Option<&str>,
    ) -> HoronResult<RawHttpResponse> {
        let mut cmd = Command::new("curl");
        cmd.arg("-sS")
            .arg("--proto")
            .arg("=https")
            .arg("--proto-redir")
            .arg("=https")
            .arg("--location")
            .arg("--max-redirs")
            .arg(self.max_redirects.to_string())
            .arg("--max-time")
            .arg(self.timeout.as_secs().max(1).to_string())
            .arg("--max-filesize")
            .arg(self.max_body_bytes.to_string())
            .arg("-A")
            .arg(&self.user_agent);

        if method == "HEAD" {
            cmd.arg("-I");
        } else {
            cmd.arg("-D").arg("-");
            if let Some(offset) = range_start {
                cmd.arg("-H").arg(format!("Range: bytes={}-", offset));
            }
            if let Some(etag) = if_match {
                reject_crlf(etag, "If-Match")?;
                cmd.arg("-H").arg(format!("If-Match: {}", etag));
            }
        }
        cmd.arg("--").arg(url);

        let output = cmd.output().map_err(|e| {
            HoronError::Io(io::Error::new(
                e.kind(),
                format!(
                    "failed to invoke `curl` for HTTPS URL (install curl or pass a custom HttpRangeTransport): {}",
                    e
                ),
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(HoronError::Io(io::Error::other(format!(
                "curl {} {} failed: {}",
                method,
                url,
                stderr.trim()
            ))));
        }

        parse_curl_output(&output.stdout, method == "HEAD")
    }

    fn dispatch(
        &self,
        method: &str,
        url: &str,
        range_start: Option<u64>,
        if_match: Option<&str>,
    ) -> HoronResult<RawHttpResponse> {
        if url.starts_with("http://") {
            self.request_http(method, url, range_start, if_match, self.max_redirects)
        } else if url.starts_with("https://") {
            self.request_curl(method, url, range_start, if_match)
        } else {
            Err(HoronError::Config(format!(
                "unsupported URL scheme (expected http:// or https://): {}",
                url
            )))
        }
    }
}

impl HttpRangeTransport for StdHttpTransport {
    fn head(&self, url: &str) -> HoronResult<HeadResponse> {
        let raw = self.dispatch("HEAD", url, None, None)?;
        if !(200..300).contains(&raw.status) {
            return Err(HoronError::Io(io::Error::other(format!(
                "HTTP HEAD {} returned status {}",
                url, raw.status
            ))));
        }
        let content_length = header_value(&raw.headers, "content-length")
            .and_then(|v| v.parse::<u64>().ok());
        let etag = header_value(&raw.headers, "etag").map(str::to_string);
        let accepts_ranges = header_value(&raw.headers, "accept-ranges")
            .map(|v| v.eq_ignore_ascii_case("bytes"))
            .unwrap_or(false);
        Ok(HeadResponse {
            content_length,
            etag,
            accepts_ranges,
        })
    }

    fn get_range(
        &self,
        url: &str,
        start: Option<u64>,
        if_match: Option<&str>,
    ) -> HoronResult<GetResponse> {
        let raw = self.dispatch("GET", url, start, if_match)?;
        if raw.body.len() > self.max_body_bytes {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "HTTP response body {} bytes exceeds limit {}",
                    raw.body.len(),
                    self.max_body_bytes
                ),
            )));
        }
        let etag = header_value(&raw.headers, "etag").map(str::to_string);
        let signature = header_values_joined(&raw.headers, "x-horon-signature");
        let (content_range_start, range_total) = header_value(&raw.headers, "content-range")
            .map(parse_content_range)
            .unwrap_or((None, None));
        let total_length = range_total.or_else(|| {
            if raw.status == 200 {
                header_value(&raw.headers, "content-length")
                    .and_then(|v| v.parse::<u64>().ok())
                    .or(Some(raw.body.len() as u64))
            } else {
                None
            }
        });
        Ok(GetResponse {
            status: raw.status,
            etag,
            content_range_start,
            total_length,
            body: raw.body,
            signature,
        })
    }
}

/// Why [`HoronPuller::pull_once`] performed a full atomic file download rather
/// than an incremental `Range` append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullSyncReason {
    /// Local replica did not exist yet (or was empty).
    Initial,
    /// Remote `ETag` changed or the fetched tail did not continue the local WAL
    /// (e.g. writer compacted the primary).
    EtagChanged,
    /// Remote `Content-Length` became smaller than the local file (compaction
    /// or truncation).
    RemoteShrank,
    /// Server rejected the conditional range request (`412` or `416`).
    RangeRejected,
    /// Server ignored the `Range` header and returned `200 OK` with the full
    /// file.
    ServerIgnoredRange,
    /// Server returned `206` with a `Content-Range` starting at an unexpected
    /// byte offset.
    RangeMismatch,
}

/// Result of a single [`HoronPuller::pull_once`] cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullOutcome {
    /// Remote matches the local replica; no bytes were downloaded.
    UpToDate {
        /// Current local file length in bytes.
        bytes: u64,
    },
    /// Appended validated WAL tail bytes fetched via HTTP `206 Partial Content`.
    Appended {
        /// Number of new bytes appended to the local file.
        added_bytes: u64,
        /// New total local file length in bytes.
        total_bytes: u64,
    },
    /// Replaced the local file atomically with a full snapshot download.
    FullSync {
        /// New local file length in bytes.
        total_bytes: u64,
        /// Reason a full sync was required.
        reason: FullSyncReason,
    },
}

/// Cached local WAL tail metadata used to validate incremental HTTP `Range`
/// tails before appending them to the local replica.
#[derive(Debug, Clone)]
struct LocalSyncState {
    file_len: u64,
    wal_compressed: bool,
    compression_algo: u8,
    layout: SemLayout,
    next_seq: u32,
    highest_epoch: u64,
    seen_any_wal_entry: bool,
}

/// Monotonic anti-rollback watermark persisted across replica restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Watermark {
    epoch: u64,
    next_seq: u32,
}

/// Incremental HTTP/S3 replica puller for a single remote `.htt` file.
///
/// Tracks the last observed `ETag` in `<local>.pull.etag` and the highest
/// verified `(epoch, next_seq)` watermark in `<local>.pull.state` so restarts
/// resume incrementally AND reject old-snapshot replay/rollback attacks.
///
/// **Secure by default**: [`HoronPuller::new`], [`HoronPuller::with_ed25519_key`],
/// and [`HoronPuller::with_hmac_key`] require `https://`, cryptographic
/// verification, and monotonic anti-rollback. For plaintext local testing
/// without signatures, opt out explicitly with [`HoronPuller::insecure_unsigned`].
pub struct HoronPuller<T: HttpRangeTransport = StdHttpTransport> {
    url: String,
    local_path: PathBuf,
    transport: T,
    last_etag: Option<String>,
    local_state: Option<LocalSyncState>,
    high_watermark: Option<Watermark>,
    verifier: Option<Box<dyn ReplicaVerifier>>,
    require_https: bool,
    allow_rollback: bool,
}

impl HoronPuller<StdHttpTransport> {
    /// Create a secure-by-default puller using [`StdHttpTransport`], requiring
    /// `https://`, cryptographic verification via `verifier`, and monotonic
    /// anti-rollback protection.
    pub fn new(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        verifier: impl ReplicaVerifier + 'static,
    ) -> Self {
        Self::with_transport(url, local_path, StdHttpTransport::new())
            .with_verifier(verifier)
            .with_require_https(true)
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with a 32-byte Ed25519 public key over `https://`.
    pub fn with_ed25519_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        public_key: [u8; 32],
    ) -> HoronResult<Self> {
        let verifier = Ed25519Verifier::from_public_key_bytes(public_key)?;
        Ok(Self::new(url, local_path, verifier))
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with a 1,984-byte hybrid `Ed25519 + ML-DSA-65` public key
    /// (`32B Ed25519 || 1952B ML-DSA-65`) over `https://`.
    pub fn with_hybrid_pq_public_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        pubkey_1984b: Vec<u8>,
    ) -> HoronResult<Self> {
        let verifier = crate::pq::HybridPqVerifier::from_public_key_bytes(&pubkey_1984b)?;
        Ok(Self::new(url, local_path, verifier))
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with a validated [`crate::pq::PqVerifyingKey`] over `https://`.
    pub fn with_hybrid_pq_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        public_key: crate::pq::PqVerifyingKey,
    ) -> Self {
        Self::new(url, local_path, crate::pq::HybridPqVerifier::new(public_key))
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with a pure FIPS 204 `ML-DSA-65` public key over `https://`.
    pub fn with_mldsa65_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        public_key: Vec<u8>,
    ) -> HoronResult<Self> {
        let verifier = crate::pq::MlDsa65Verifier::from_public_key_bytes(public_key)?;
        Ok(Self::new(url, local_path, verifier))
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with an `HMAC-SHA3-256` shared key over `https://`.
    pub fn with_hmac_sha3_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        key: impl Into<Vec<u8>>,
    ) -> Self {
        Self::new(url, local_path, crate::pq::HmacSha3_256Verifier::new(key))
    }

    /// Create a secure-by-default puller authenticating all snapshots and WAL
    /// tails with an HMAC-SHA256 shared key over `https://`.
    pub fn with_hmac_key(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        key: impl Into<Vec<u8>>,
    ) -> Self {
        Self::new(url, local_path, HmacSha256Verifier::new(key))
    }

    /// Explicitly create an **unauthenticated, plaintext-HTTP-capable** puller
    /// for local testing or trusted-LAN development. Monotonic anti-rollback
    /// remains active unless `.with_allow_rollback(true)` is also called.
    pub fn insecure_unsigned(url: impl Into<String>, local_path: impl AsRef<Path>) -> Self {
        Self::with_transport(url, local_path, StdHttpTransport::new())
    }
}

impl<T: HttpRangeTransport> HoronPuller<T> {
    /// Create a puller with a custom [`HttpRangeTransport`].
    pub fn with_transport(
        url: impl Into<String>,
        local_path: impl AsRef<Path>,
        transport: T,
    ) -> Self {
        let local_path = local_path.as_ref().to_path_buf();
        let last_etag = load_etag_sidecar(&local_path);
        let high_watermark = load_watermark_sidecar(&local_path).or_else(|| {
            inspect_local_file(&local_path).ok().map(|s| Watermark {
                epoch: s.highest_epoch,
                next_seq: s.next_seq,
            })
        });
        Self {
            url: url.into(),
            local_path,
            transport,
            last_etag,
            local_state: None,
            high_watermark,
            verifier: None,
            require_https: false,
            allow_rollback: false,
        }
    }

    /// Attach a cryptographic [`ReplicaVerifier`] so every full sync and
    /// incremental WAL tail is authenticated before modifying the local file.
    pub fn with_verifier(mut self, verifier: impl ReplicaVerifier + 'static) -> Self {
        self.verifier = Some(Box::new(verifier));
        self
    }

    /// Authenticate pulled snapshots and WAL tails using HMAC-SHA256 over the
    /// `X-Horon-Signature` HTTP header.
    pub fn with_hmac_sha256_key(self, key: impl Into<Vec<u8>>) -> Self {
        self.with_verifier(HmacSha256Verifier::new(key))
    }

    /// Authenticate pulled snapshots and WAL tails using an Ed25519 public key.
    pub fn with_ed25519_public_key(self, public_key: [u8; 32]) -> HoronResult<Self> {
        Ok(self.with_verifier(Ed25519Verifier::from_public_key_bytes(public_key)?))
    }

    /// Authenticate pulled snapshots and WAL tails using a hybrid
    /// `Ed25519 + ML-DSA-65` verifying key.
    pub fn with_hybrid_pq_verifier(self, public_key: crate::pq::PqVerifyingKey) -> Self {
        self.with_verifier(crate::pq::HybridPqVerifier::new(public_key))
    }

    /// Authenticate pulled snapshots and WAL tails using a raw 1,984-byte
    /// hybrid `Ed25519 + ML-DSA-65` public key (`32B Ed25519 || 1952B ML-DSA-65`).
    pub fn with_hybrid_pq_public_key_bytes(self, pubkey_1984b: &[u8]) -> HoronResult<Self> {
        Ok(self.with_verifier(crate::pq::HybridPqVerifier::from_public_key_bytes(
            pubkey_1984b,
        )?))
    }

    /// Authenticate pulled snapshots and WAL tails using a pure FIPS 204
    /// `ML-DSA-65` verifying key.
    pub fn with_mldsa65_public_key(self, public_key: Vec<u8>) -> HoronResult<Self> {
        Ok(self.with_verifier(crate::pq::MlDsa65Verifier::from_public_key_bytes(public_key)?))
    }

    /// Authenticate pulled snapshots and WAL tails using `HMAC-SHA3-256`.
    pub fn with_hmac_sha3_256_key(self, key: impl Into<Vec<u8>>) -> Self {
        self.with_verifier(crate::pq::HmacSha3_256Verifier::new(key))
    }

    /// When enabled, refuse to pull from non-`https://` URLs.
    pub fn with_require_https(mut self, require_https: bool) -> Self {
        self.require_https = require_https;
        self
    }

    /// Allow full-snapshot downloads with an `(epoch, next_seq)` older than
    /// the previously verified watermark. Defaults to `false` (anti-rollback
    /// enforced); set to `true` only for deliberate disaster-recovery resets.
    pub fn with_allow_rollback(mut self, allow_rollback: bool) -> Self {
        self.allow_rollback = allow_rollback;
        self
    }

    /// Remote URL being replicated.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Local `.htt` path being maintained.
    pub fn local_path(&self) -> &Path {
        &self.local_path
    }

    /// Last persisted `ETag`, if any.
    pub fn last_etag(&self) -> Option<&str> {
        self.last_etag.as_deref()
    }

    /// Perform one incremental sync cycle against the remote URL.
    pub fn pull_once(&mut self) -> HoronResult<PullOutcome> {
        if self.require_https && !self.url.starts_with("https://") {
            return Err(HoronError::Config(format!(
                "refusing non-HTTPS replication URL '{}' (require_https is enabled)",
                self.url
            )));
        }
        let local_len = match fs::metadata(&self.local_path) {
            Ok(meta) if meta.len() > 0 => Some(meta.len()),
            Ok(_) => None,
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(HoronError::Io(e)),
        };

        let Some(local_len) = local_len else {
            return self.full_sync(FullSyncReason::Initial);
        };

        let head = self.transport.head(&self.url)?;

        if let Some(remote_len) = head.content_length {
            if remote_len < local_len {
                return self.full_sync(FullSyncReason::RemoteShrank);
            }
            if remote_len == local_len {
                let etag_changed = match (&self.last_etag, &head.etag) {
                    (Some(old), Some(new)) => old != new,
                    _ => false,
                };
                if etag_changed {
                    return self.full_sync(FullSyncReason::EtagChanged);
                }
                if self.last_etag.is_none() {
                    if let Some(etag) = head.etag {
                        self.record_etag(Some(etag))?;
                    }
                }
                return Ok(PullOutcome::UpToDate { bytes: local_len });
            }
        }

        // Remote has grown (or Content-Length was absent). Fetch only the
        // tail starting at `local_len`. Pass the ETag observed on HEAD in
        // `If-Match` so a compaction racing between HEAD and GET returns 412.
        let resp = self
            .transport
            .get_range(&self.url, Some(local_len), head.etag.as_deref())?;

        match resp.status {
            412 | 416 => self.full_sync(FullSyncReason::RangeRejected),
            200 => {
                let effective_etag = resp.etag.or(head.etag);
                self.install_full_bytes(
                    &resp.body,
                    effective_etag,
                    resp.signature.as_deref(),
                )?;
                Ok(PullOutcome::FullSync {
                    total_bytes: resp.body.len() as u64,
                    reason: FullSyncReason::ServerIgnoredRange,
                })
            }
            206 => {
                if let Some(start) = resp.content_range_start {
                    if start != local_len {
                        return self.full_sync(FullSyncReason::RangeMismatch);
                    }
                }
                if resp.body.is_empty() {
                    return Ok(PullOutcome::UpToDate { bytes: local_len });
                }

                // Authenticate incremental tail BEFORE validating or appending.
                if let Some(verifier) = &self.verifier {
                    let effective_etag = resp.etag.as_deref().or(head.etag.as_deref());
                    verifier.verify_tail(
                        local_len,
                        &resp.body,
                        effective_etag,
                        resp.signature.as_deref(),
                    )?;
                }

                // Validate WAL framing, CRC32 checksums, and sequence
                // continuity in memory before modifying the local file. This
                // catches the rare case where the remote compacted AND regrew
                // past `local_len` between polls.
                let state = self.ensure_local_state(local_len)?;
                let Some((new_next_seq, new_epoch, saw_entries)) =
                    validate_wal_tail(&resp.body, &state)
                else {
                    return self.full_sync(FullSyncReason::EtagChanged);
                };

                let mut f = OpenOptions::new().append(true).open(&self.local_path)?;
                f.write_all(&resp.body)?;
                f.sync_all()?;

                let added_bytes = resp.body.len() as u64;
                let total_bytes = local_len + added_bytes;

                let mut updated = state;
                updated.file_len = total_bytes;
                updated.next_seq = new_next_seq;
                updated.highest_epoch = new_epoch;
                if saw_entries {
                    updated.seen_any_wal_entry = true;
                }
                self.local_state = Some(updated);
                self.record_watermark(Watermark {
                    epoch: new_epoch,
                    next_seq: new_next_seq,
                })?;

                if let Some(etag) = resp.etag.or(head.etag) {
                    self.record_etag(Some(etag))?;
                }

                Ok(PullOutcome::Appended {
                    added_bytes,
                    total_bytes,
                })
            }
            other => Err(HoronError::Io(io::Error::other(format!(
                "unexpected HTTP status {} from GET Range on {}",
                other, self.url
            )))),
        }
    }

    /// Pull remote changes and immediately refresh a live [`HoronReader`].
    ///
    /// - When [`pull_once`](Self::pull_once) appends WAL tail bytes,
    ///   `reader.refresh()` replays only the new bytes in `O(new bytes)` and
    ///   returns [`RefreshOutcome::Applied`].
    /// - When [`pull_once`](Self::pull_once) performs an atomic full sync
    ///   (e.g. after remote compaction), `reader.refresh()` detects the new
    ///   inode and returns [`RefreshOutcome::Reloaded`].
    pub fn sync_reader(
        &mut self,
        reader: &mut HoronReader,
    ) -> HoronResult<(PullOutcome, RefreshOutcome)> {
        let pull = self.pull_once()?;
        let refresh = reader.refresh()?;
        Ok((pull, refresh))
    }

    fn full_sync(&mut self, reason: FullSyncReason) -> HoronResult<PullOutcome> {
        let resp = self.transport.get_range(&self.url, None, None)?;
        if resp.status != 200 {
            return Err(HoronError::Io(io::Error::other(format!(
                "HTTP GET {} returned status {}",
                self.url, resp.status
            ))));
        }
        self.install_full_bytes(&resp.body, resp.etag, resp.signature.as_deref())?;
        Ok(PullOutcome::FullSync {
            total_bytes: resp.body.len() as u64,
            reason,
        })
    }

    fn install_full_bytes(
        &mut self,
        bytes: &[u8],
        etag: Option<String>,
        signature: Option<&str>,
    ) -> HoronResult<()> {
        if let Some(verifier) = &self.verifier {
            verifier.verify_full(bytes, etag.as_deref(), signature)?;
        }
        if bytes.len() < HEADER_SIZE {
            return Err(HoronError::InvalidFormat(format!(
                "remote response too short to be a .htt file ({} bytes)",
                bytes.len()
            )));
        }
        let hdr_arr: &[u8; HEADER_SIZE] = bytes[..HEADER_SIZE].try_into().unwrap();
        let _header = GeoHeader::from_bytes(hdr_arr)?;

        if let Some(parent) = self.local_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = tmp_file_path(&self.local_path);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        // Validate the entire staged `.htt` file (snapshot CRC + WAL integrity)
        // before atomically replacing the live replica.
        if let Err(e) = HoronReader::open_lazy(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // Inspect staged file's monotonic watermark `(highest_epoch, next_seq)`
        // and reject old-snapshot replay / rollback unless explicitly permitted.
        let staged_state = match inspect_local_file(&tmp) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let candidate_wm = Watermark {
            epoch: staged_state.highest_epoch,
            next_seq: staged_state.next_seq,
        };
        if !self.allow_rollback {
            if let Some(prev_wm) = self.high_watermark {
                if candidate_wm < prev_wm {
                    let _ = fs::remove_file(&tmp);
                    return Err(HoronError::InvalidFormat(format!(
                        "replication rollback rejected: remote (epoch={}, next_seq={}) is older than local watermark (epoch={}, next_seq={})",
                        candidate_wm.epoch, candidate_wm.next_seq, prev_wm.epoch, prev_wm.next_seq
                    )));
                }
            }
        }
        fs::rename(&tmp, &self.local_path)?;
        fsync_parent_dir(&self.local_path);

        self.local_state = Some(staged_state);
        self.record_watermark(candidate_wm)?;
        self.record_etag(etag)?;
        Ok(())
    }

    fn record_watermark(&mut self, wm: Watermark) -> HoronResult<()> {
        let effective = match self.high_watermark {
            Some(prev) if !self.allow_rollback => prev.max(wm),
            _ => wm,
        };
        self.high_watermark = Some(effective);
        let sidecar = watermark_sidecar_path(&self.local_path);
        let tmp = sidecar.with_extension("state.tmp");
        let text = format!("epoch={}\nnext_seq={}\n", effective.epoch, effective.next_seq);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &sidecar)?;
        fsync_parent_dir(&sidecar);
        Ok(())
    }

    fn record_etag(&mut self, etag: Option<String>) -> HoronResult<()> {
        self.last_etag = etag.clone();
        let sidecar = etag_sidecar_path(&self.local_path);
        match etag {
            Some(val) => {
                let tmp = sidecar.with_extension("etag.tmp");
                fs::write(&tmp, val.as_bytes())?;
                fs::rename(&tmp, &sidecar)?;
            }
            None => {
                let _ = fs::remove_file(&sidecar);
            }
        }
        Ok(())
    }

    fn ensure_local_state(&mut self, expected_len: u64) -> HoronResult<LocalSyncState> {
        if let Some(state) = &self.local_state {
            if state.file_len == expected_len {
                return Ok(state.clone());
            }
        }
        let state = inspect_local_file(&self.local_path)?;
        self.local_state = Some(state.clone());
        Ok(state)
    }
}

/// Inspect a local `.htt` file to recover its header, semantic layout, and the
/// next expected WAL sequence number.
fn inspect_local_file(path: &Path) -> HoronResult<LocalSyncState> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();

    let mut header_bytes = [0u8; HEADER_SIZE];
    file.read_exact(&mut header_bytes)?;
    let header = GeoHeader::from_bytes(&header_bytes)?;
    let layout = SemLayout::from_header(&header);

    let compressed = header.compression_enabled();
    let meaning_addressed = header.flags & FLAG_MEANING_ADDRESSED != 0;
    if meaning_addressed {
        let bounds_len = (header.semantic_dims as usize)
            .saturating_sub(DIM_USER_DEFINED_START)
            * 16;
        file.seek(SeekFrom::Current(bounds_len as i64))?;
    }

    let mut buf4 = [0u8; 4];
    file.read_exact(&mut buf4)?;
    let snap_byte_len = u32::from_le_bytes(buf4);
    file.read_exact(&mut buf4)?;
    let node_count = u32::from_le_bytes(buf4);
    if node_count != header.node_count {
        return Err(HoronError::InvalidFormat(format!(
            "snapshot node count {} does not match header node_count {}",
            node_count, header.node_count
        )));
    }
    if node_count > 0 && compressed {
        file.read_exact(&mut buf4)?;
        let comp_len = u32::from_le_bytes(buf4) as u64;
        file.seek(SeekFrom::Current(comp_len as i64))?;
    } else {
        file.seek(SeekFrom::Current(snap_byte_len as i64))?;
    }
    if header.version >= 2 {
        file.seek(SeekFrom::Current(4))?; // snapshot CRC32
    }

    let (_entry_count, wal_base_seq) = wal::read_wal_header(&mut file)?;
    let mut next_seq = wal_base_seq;
    let mut highest_epoch = 0u64;
    let mut seen_any = false;

    if header.wal_compressed() {
        let algo = header.compression_algo();
        'blocks: while let wal::WalBlockReadStatus::Valid {
            decompressed,
            entry_count: block_count,
        } = wal::read_wal_block_detailed(&mut file, algo)
        {
            let mut cursor = Cursor::new(&decompressed);
            for _ in 0..block_count {
                match WalEntry::read_from_detailed(&mut cursor, &layout) {
                    wal::WalReadStatus::Valid(entry) => {
                        if let WalPayload::Epoch { epoch_id, .. } = entry.payload {
                            highest_epoch = highest_epoch.max(epoch_id);
                        }
                        next_seq = entry.seq.saturating_add(1);
                        seen_any = true;
                    }
                    _ => break 'blocks,
                }
            }
        }
    } else {
        while let wal::WalReadStatus::Valid(entry) = WalEntry::read_from_detailed(&mut file, &layout)
        {
            if let WalPayload::Epoch { epoch_id, .. } = entry.payload {
                highest_epoch = highest_epoch.max(epoch_id);
            }
            next_seq = entry.seq.saturating_add(1);
            seen_any = true;
        }
    }

    Ok(LocalSyncState {
        file_len,
        wal_compressed: header.wal_compressed(),
        compression_algo: header.compression_algo(),
        layout,
        next_seq,
        highest_epoch,
        seen_any_wal_entry: seen_any,
    })
}

/// Validate that `tail` consists solely of complete, CRC-valid WAL entries or
/// compressed WAL blocks continuing cleanly from `state.next_seq`.
fn validate_wal_tail(tail: &[u8], state: &LocalSyncState) -> Option<(u32, u64, bool)> {
    let mut cursor = Cursor::new(tail);
    let mut expected_seq = state.next_seq;
    let mut highest_epoch = state.highest_epoch;
    let mut seen_any = state.seen_any_wal_entry;
    let mut count = 0usize;

    let mut check_entry = |entry: WalEntry| -> bool {
        if seen_any {
            if entry.seq != expected_seq {
                return false;
            }
        } else if entry.seq < expected_seq {
            return false;
        }
        if let WalPayload::Epoch { epoch_id, .. } = entry.payload {
            highest_epoch = highest_epoch.max(epoch_id);
        }
        expected_seq = entry.seq.saturating_add(1);
        seen_any = true;
        count += 1;
        true
    };

    let mut used_mem = 0usize;
    let mem_budget = crate::snapshot::decoded_memory_budget(tail.len());

    if state.wal_compressed {
        while (cursor.position() as usize) < tail.len() {
            let (decompressed, block_count) =
                match wal::read_wal_block_detailed(&mut cursor, state.compression_algo) {
                    wal::WalBlockReadStatus::Valid {
                        decompressed,
                        entry_count,
                    } => (decompressed, entry_count),
                    _ => return None,
                };
            used_mem = used_mem.saturating_add(decompressed.len());
            if used_mem > mem_budget {
                return None;
            }
            let mut inner = Cursor::new(&decompressed);
            for _ in 0..block_count {
                let entry = match WalEntry::read_from_detailed(&mut inner, &state.layout) {
                    wal::WalReadStatus::Valid(e) => e,
                    _ => return None,
                };
                if !check_entry(entry) {
                    return None;
                }
            }
            if (inner.position() as usize) != decompressed.len() {
                return None;
            }
        }
    } else {
        while (cursor.position() as usize) < tail.len() {
            let entry = match WalEntry::read_from_detailed(&mut cursor, &state.layout) {
                wal::WalReadStatus::Valid(e) => e,
                _ => return None,
            };
            if !check_entry(entry) {
                return None;
            }
        }
    }

    if count == 0 || (cursor.position() as usize) != tail.len() {
        return None;
    }
    Some((expected_seq, highest_epoch, true))
}

fn etag_sidecar_path(local_path: &Path) -> PathBuf {
    let mut os = local_path.as_os_str().to_os_string();
    os.push(".pull.etag");
    PathBuf::from(os)
}

fn watermark_sidecar_path(local_path: &Path) -> PathBuf {
    let mut os = local_path.as_os_str().to_os_string();
    os.push(".pull.state");
    PathBuf::from(os)
}

fn load_watermark_sidecar(local_path: &Path) -> Option<Watermark> {
    let text = fs::read_to_string(watermark_sidecar_path(local_path)).ok()?;
    let mut epoch = None;
    let mut next_seq = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("epoch=") {
            epoch = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("next_seq=") {
            next_seq = v.trim().parse::<u32>().ok();
        }
    }
    Some(Watermark {
        epoch: epoch?,
        next_seq: next_seq?,
    })
}

fn tmp_file_path(local_path: &Path) -> PathBuf {
    let mut os = local_path.as_os_str().to_os_string();
    os.push(".pull.tmp");
    PathBuf::from(os)
}

fn load_etag_sidecar(local_path: &Path) -> Option<String> {
    let text = fs::read_to_string(etag_sidecar_path(local_path)).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(unix)]
fn fsync_parent_dir(path: &Path) {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) {}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 client helpers
// ---------------------------------------------------------------------------

struct ParsedHttpUrl {
    host: String,
    port: u16,
    explicit_port: bool,
    path_and_query: String,
}

impl ParsedHttpUrl {
    fn host_for_connect(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    fn host_header(&self) -> String {
        let h = self.host_for_connect();
        if self.explicit_port {
            format!("{}:{}", h, self.port)
        } else {
            h
        }
    }
}

fn reject_crlf(val: &str, field: &str) -> HoronResult<()> {
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(HoronError::Config(format!(
            "invalid control character in HTTP {}",
            field
        )));
    }
    Ok(())
}

fn parse_http_url(url: &str) -> HoronResult<ParsedHttpUrl> {
    reject_crlf(url, "URL")?;
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        HoronError::Config(format!("expected http:// URL, got '{}'", url))
    })?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(HoronError::Config(format!("missing host in URL '{}'", url)));
    }
    let (host, port, explicit_port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            HoronError::Config(format!("unclosed IPv6 literal in URL '{}'", url))
        })?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        if let Some(p) = tail.strip_prefix(':') {
            let port = p.parse::<u16>().map_err(|_| {
                HoronError::Config(format!("invalid port '{}' in URL '{}'", p, url))
            })?;
            (host, port, true)
        } else if tail.is_empty() {
            (host, 80, false)
        } else {
            return Err(HoronError::Config(format!("invalid authority in URL '{}'", url)));
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            HoronError::Config(format!("invalid port '{}' in URL '{}'", p, url))
        })?;
        (h.to_string(), port, true)
    } else {
        (authority.to_string(), 80, false)
    };

    Ok(ParsedHttpUrl {
        host,
        port,
        explicit_port,
        path_and_query,
    })
}

fn resolve_redirect(base: &ParsedHttpUrl, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with('/') {
        format!("http://{}{}", base.host_header(), location)
    } else {
        format!("http://{}/{}", base.host_header(), location)
    }
}

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_header_block(stream: &mut TcpStream) -> HoronResult<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = find_header_terminator(&buf) {
            let sep_len = if buf[end..].starts_with(b"\r\n\r\n") { 4 } else { 2 };
            let leftover = buf[end + sep_len..].to_vec();
            buf.truncate(end);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HoronError::Io(io::Error::other(
                "HTTP response headers exceeded 64 KiB limit",
            )));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP response headers completed",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") || buf[i..].starts_with(b"\n\n") {
            return Some(i);
        }
    }
    None
}

fn parse_http_headers(header_bytes: &[u8]) -> HoronResult<(u16, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.lines();
    let status_line = lines.next().ok_or_else(|| {
        HoronError::Io(io::Error::other("empty HTTP status line"))
    })?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        return Err(HoronError::Io(io::Error::other(format!(
            "invalid HTTP status line: '{}'",
            status_line
        ))));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            HoronError::Io(io::Error::other(format!(
                "invalid HTTP status code in '{}'",
                status_line
            )))
        })?;

    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn header_values_joined(headers: &[(String, String)], name: &str) -> Option<String> {
    let vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.join(", "))
    }
}

fn read_http_body(
    stream: &mut TcpStream,
    mut leftover: Vec<u8>,
    chunked: bool,
    content_length: Option<u64>,
    max_body_bytes: usize,
) -> HoronResult<Vec<u8>> {
    if chunked {
        let mut raw = leftover;
        // Allow small framing overhead above max_body_bytes for chunk headers.
        let raw_cap = max_body_bytes.saturating_add(1024 * 1024);
        read_bounded_stream(stream, &mut raw, raw_cap)?;
        return decode_chunked(&raw, max_body_bytes);
    }
    if let Some(len_u64) = content_length {
        if len_u64 > max_body_bytes as u64 {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "HTTP Content-Length {} exceeds maximum allowed body size {}",
                    len_u64, max_body_bytes
                ),
            )));
        }
        let len = len_u64 as usize;
        if leftover.len() >= len {
            leftover.truncate(len);
            return Ok(leftover);
        }
        // Never pre-allocate `len` from an untrusted Content-Length header;
        // grow only as bytes actually arrive from the socket.
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        body.extend_from_slice(&leftover);
        let remaining = (len - body.len()) as u64;
        stream.take(remaining).read_to_end(&mut body)?;
        if body.len() != len {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated HTTP body: Content-Length {} but received {} bytes",
                    len,
                    body.len()
                ),
            )));
        }
        return Ok(body);
    }
    read_bounded_stream(stream, &mut leftover, max_body_bytes)?;
    Ok(leftover)
}

fn read_bounded_stream<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> HoronResult<()> {
    if buf.len() > max_bytes {
        return Err(HoronError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP body exceeds maximum allowed size {}", max_bytes),
        )));
    }
    let allowed = (max_bytes - buf.len()) as u64;
    let mut chunk = [0u8; 64 * 1024];
    let mut read_total = 0u64;
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > allowed {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP body exceeds maximum allowed size {}", max_bytes),
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn decode_chunked(raw: &[u8], max_body_bytes: usize) -> HoronResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| HoronError::Io(io::Error::other("malformed chunked HTTP body")))?;
        let size_str = String::from_utf8_lossy(&raw[pos..pos + crlf]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            HoronError::Io(io::Error::other(format!(
                "invalid HTTP chunk size '{}'",
                size_hex
            )))
        })?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out
            .len()
            .checked_add(chunk_len)
            .is_none_or(|n| n > max_body_bytes)
        {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "chunked HTTP body exceeds maximum allowed size {}",
                    max_body_bytes
                ),
            )));
        }
        let end = pos.checked_add(chunk_len).ok_or_else(|| {
            HoronError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP chunk length overflow",
            ))
        })?;
        if end > raw.len() {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP chunked body",
            )));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Parse `Content-Range: bytes <start>-<end>/<total>` or `bytes */<total>`.
fn parse_content_range(val: &str) -> (Option<u64>, Option<u64>) {
    let rest = val
        .trim()
        .strip_prefix("bytes")
        .or_else(|| val.trim().strip_prefix("BYTES"))
        .map(str::trim)
        .unwrap_or("");
    let Some((range_part, total_part)) = rest.split_once('/') else {
        return (None, None);
    };
    let total = if total_part == "*" {
        None
    } else {
        total_part.parse::<u64>().ok()
    };
    let start = if range_part == "*" {
        None
    } else {
        range_part.split_once('-').and_then(|(s, _)| s.parse::<u64>().ok())
    };
    (start, total)
}

/// Parse `curl -I` or `curl -D -` output, skipping intermediate 1xx/3xx header
/// blocks so only the final response headers and body are returned.
fn parse_curl_output(raw: &[u8], head_only: bool) -> HoronResult<RawHttpResponse> {
    let mut offset = 0usize;
    let mut last_status = 0u16;
    let mut last_headers = Vec::new();

    loop {
        let slice = &raw[offset..];
        if !slice.starts_with(b"HTTP/") {
            break;
        }
        let (end, sep_len) = match find_header_terminator(slice) {
            Some(pos) => {
                let sl = if slice[pos..].starts_with(b"\r\n\r\n") { 4 } else { 2 };
                (pos, sl)
            }
            None => (slice.len(), 0),
        };
        let (status, headers) = parse_http_headers(&slice[..end])?;
        last_status = status;
        last_headers = headers;
        offset += end + sep_len;
        if sep_len == 0 {
            break;
        }
        if head_only {
            continue;
        }
        // Only keep consuming header blocks if this was an interim/redirect
        // response followed immediately by another HTTP/ header block.
        if !((100..200).contains(&status) || (300..400).contains(&status)) {
            break;
        }
    }

    if last_status == 0 {
        return Err(HoronError::Io(io::Error::other(
            "could not parse HTTP headers from curl output",
        )));
    }
    let body = if head_only {
        Vec::new()
    } else {
        raw[offset..].to_vec()
    };
    Ok(RawHttpResponse {
        status: last_status,
        headers: last_headers,
        body,
    })
}

// ---------------------------------------------------------------------------
// Zero-dependency FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) << 3);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

fn compute_full_mac(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    hmac_sha256(key, &[b"horon-full-v1:", bytes])
}

fn compute_tail_mac(key: &[u8], offset: u64, tail_bytes: &[u8]) -> [u8; 32] {
    let off_le = offset.to_le_bytes();
    hmac_sha256(key, &[b"horon-tail-v1:", &off_le, tail_bytes])
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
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

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(crate) fn sha256_bytes_pub(data: &[u8]) -> [u8; 32] {
    sha256_bytes(data)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn ed25519_full_message(bytes: &[u8]) -> Vec<u8> {
    let digest = sha256_bytes(bytes);
    let mut msg = Vec::with_capacity(22 + 32);
    msg.extend_from_slice(b"horon-full-ed25519-v1:");
    msg.extend_from_slice(&digest);
    msg
}

fn ed25519_tail_message(offset: u64, tail_bytes: &[u8]) -> Vec<u8> {
    let digest = sha256_bytes(tail_bytes);
    let mut msg = Vec::with_capacity(22 + 8 + 32);
    msg.extend_from_slice(b"horon-tail-ed25519-v1:");
    msg.extend_from_slice(&offset.to_le_bytes());
    msg.extend_from_slice(&digest);
    msg
}

fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    let b = s.as_bytes();
    if b.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn parse_ed25519_sig_header(header_val: &str, context: &str) -> HoronResult<Signature> {
    let trimmed = header_val.trim();
    for part in trimmed.split(',') {
        let tok = part.trim();
        if let Some(hex_part) = tok
            .strip_prefix("ed25519=")
            .or_else(|| tok.strip_prefix("ED25519="))
        {
            let raw = hex_decode_64(hex_part.trim()).ok_or_else(|| {
                HoronError::InvalidFormat(format!(
                    "malformed Ed25519 X-Horon-Signature header for {}",
                    context
                ))
            })?;
            return Ok(Signature::from_bytes(&raw));
        }
    }
    if !trimmed.contains(',') {
        if let Some(raw) = hex_decode_64(trimmed) {
            return Ok(Signature::from_bytes(&raw));
        }
    }
    Err(HoronError::InvalidFormat(format!(
        "malformed Ed25519 X-Horon-Signature header for {}",
        context
    )))
}

fn verify_mac_header(header_val: &str, expected: &[u8; 32], context: &str) -> HoronResult<()> {
    let trimmed = header_val.trim();
    let hex_part = trimmed
        .strip_prefix("hmac-sha256=")
        .or_else(|| trimmed.strip_prefix("HMAC-SHA256="))
        .unwrap_or(trimmed);
    let provided = hex_decode_32(hex_part).ok_or_else(|| {
        HoronError::InvalidFormat(format!(
            "malformed X-Horon-Signature header for {}",
            context
        ))
    })?;
    if !ct_eq_32(&provided, expected) {
        return Err(HoronError::InvalidFormat(format!(
            "X-Horon-Signature authentication failed for {}",
            context
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_url_variants() {
        let u1 = parse_http_url("http://127.0.0.1:8080/sub/data.htt?x=1").unwrap();
        assert_eq!(u1.host, "127.0.0.1");
        assert_eq!(u1.port, 8080);
        assert_eq!(u1.path_and_query, "/sub/data.htt?x=1");
        assert_eq!(u1.host_header(), "127.0.0.1:8080");

        let u2 = parse_http_url("http://example.com").unwrap();
        assert_eq!(u2.host, "example.com");
        assert_eq!(u2.port, 80);
        assert_eq!(u2.path_and_query, "/");
        assert_eq!(u2.host_header(), "example.com");

        let u3 = parse_http_url("http://[::1]:9000/a.htt").unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 9000);
        assert_eq!(u3.host_header(), "[::1]:9000");
    }

    #[test]
    fn parse_content_range_variants() {
        assert_eq!(parse_content_range("bytes 100-199/500"), (Some(100), Some(500)));
        assert_eq!(parse_content_range("bytes 0-10/*"), (Some(0), None));
        assert_eq!(parse_content_range("bytes */500"), (None, Some(500)));
        assert_eq!(parse_content_range("invalid"), (None, None));
    }

    #[test]
    fn decode_chunked_roundtrip() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw, DEFAULT_MAX_HTTP_BODY_BYTES).unwrap(), b"hello world");
    }

    #[test]
    fn hmac_sha256_rfc4231_case2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]);
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn parse_curl_output_skips_redirect_block() {
        let raw = concat!(
            "HTTP/1.1 302 Found\r\nLocation: https://cdn.example/a.htt\r\n\r\n",
            "HTTP/2 206 \r\nETag: \"v2\"\r\nContent-Range: bytes 10-14/15\r\n\r\n",
            "HELLO"
        );
        let parsed = parse_curl_output(raw.as_bytes(), false).unwrap();
        assert_eq!(parsed.status, 206);
        assert_eq!(header_value(&parsed.headers, "etag"), Some("\"v2\""));
        assert_eq!(parsed.body, b"HELLO");
    }
}
