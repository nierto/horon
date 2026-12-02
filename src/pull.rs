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
use crate::wal::{self, WalEntry};

/// Default socket / request timeout for [`StdHttpTransport`].
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Default maximum redirect hops followed by [`StdHttpTransport`].
const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Hard ceiling on response header size (64 KiB) to bound untrusted input.
const MAX_HEADER_BYTES: usize = 64 * 1024;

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
    user_agent: String,
}

impl Default for StdHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl StdHttpTransport {
    /// Create a transport with a 30-second timeout and up to 5 redirects.
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_redirects: DEFAULT_MAX_REDIRECTS,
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

    fn request_http(
        &self,
        method: &str,
        url: &str,
        range_start: Option<u64>,
        if_match: Option<&str>,
        redirects_left: usize,
    ) -> HoronResult<RawHttpResponse> {
        let parsed = parse_http_url(url)?;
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
            let content_length = header_value(&headers, "content-length")
                .and_then(|v| v.parse::<usize>().ok());
            read_http_body(&mut stream, leftover, chunked, content_length)?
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
            .arg("--location")
            .arg("--max-redirs")
            .arg(self.max_redirects.to_string())
            .arg("--max-time")
            .arg(self.timeout.as_secs().max(1).to_string())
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
                cmd.arg("-H").arg(format!("If-Match: {}", etag));
            }
        }
        cmd.arg(url);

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
        let etag = header_value(&raw.headers, "etag").map(str::to_string);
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
    seen_any_wal_entry: bool,
}

/// Incremental HTTP/S3 replica puller for a single remote `.htt` file.
///
/// Tracks the last observed `ETag` in a `<local>.pull.etag` sidecar so
/// restarts resume incrementally from the local file size without re-fetching
/// the snapshot.
pub struct HoronPuller<T: HttpRangeTransport = StdHttpTransport> {
    url: String,
    local_path: PathBuf,
    transport: T,
    last_etag: Option<String>,
    local_state: Option<LocalSyncState>,
}

impl HoronPuller<StdHttpTransport> {
    /// Create a puller using the default zero-dependency [`StdHttpTransport`].
    pub fn new(url: impl Into<String>, local_path: impl AsRef<Path>) -> Self {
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
        Self {
            url: url.into(),
            local_path,
            transport,
            last_etag,
            local_state: None,
        }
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
                self.install_full_bytes(&resp.body, resp.etag.or(head.etag))?;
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

                // Validate WAL framing, CRC32 checksums, and sequence
                // continuity in memory before modifying the local file. This
                // catches the rare case where the remote compacted AND regrew
                // past `local_len` between polls.
                let state = self.ensure_local_state(local_len)?;
                let Some((new_next_seq, saw_entries)) = validate_wal_tail(&resp.body, &state)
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
                if saw_entries {
                    updated.seen_any_wal_entry = true;
                }
                self.local_state = Some(updated);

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
        self.install_full_bytes(&resp.body, resp.etag)?;
        Ok(PullOutcome::FullSync {
            total_bytes: resp.body.len() as u64,
            reason,
        })
    }

    fn install_full_bytes(&mut self, bytes: &[u8], etag: Option<String>) -> HoronResult<()> {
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
        fs::rename(&tmp, &self.local_path)?;
        fsync_parent_dir(&self.local_path);

        self.local_state = None;
        self.record_etag(etag)?;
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
    let mut seen_any = false;

    if header.wal_compressed() {
        let algo = header.compression_algo();
        while let Ok(Some((decompressed, block_count))) = wal::read_wal_block(&mut file, algo) {
            let mut cursor = Cursor::new(&decompressed);
            for _ in 0..block_count {
                match WalEntry::read_from(&mut cursor, &layout) {
                    Ok(Some(entry)) => {
                        next_seq = entry.seq.saturating_add(1);
                        seen_any = true;
                    }
                    _ => break,
                }
            }
        }
    } else {
        while let Ok(Some(entry)) = WalEntry::read_from(&mut file, &layout) {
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
        seen_any_wal_entry: seen_any,
    })
}

/// Validate that `tail` consists solely of complete, CRC-valid WAL entries or
/// compressed WAL blocks continuing cleanly from `state.next_seq`.
fn validate_wal_tail(tail: &[u8], state: &LocalSyncState) -> Option<(u32, bool)> {
    let mut cursor = Cursor::new(tail);
    let mut expected_seq = state.next_seq;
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
        expected_seq = entry.seq.checked_add(1).unwrap_or(u32::MAX);
        seen_any = true;
        count += 1;
        true
    };

    if state.wal_compressed {
        while (cursor.position() as usize) < tail.len() {
            let block = match wal::read_wal_block(&mut cursor, state.compression_algo) {
                Ok(Some(b)) => b,
                _ => return None,
            };
            let (decompressed, block_count) = block;
            let mut inner = Cursor::new(&decompressed);
            for _ in 0..block_count {
                let entry = match WalEntry::read_from(&mut inner, &state.layout) {
                    Ok(Some(e)) => e,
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
            let entry = match WalEntry::read_from(&mut cursor, &state.layout) {
                Ok(Some(e)) => e,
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
    Some((expected_seq, true))
}

fn etag_sidecar_path(local_path: &Path) -> PathBuf {
    let mut os = local_path.as_os_str().to_os_string();
    os.push(".pull.etag");
    PathBuf::from(os)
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

fn parse_http_url(url: &str) -> HoronResult<ParsedHttpUrl> {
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

fn read_http_body(
    stream: &mut TcpStream,
    mut leftover: Vec<u8>,
    chunked: bool,
    content_length: Option<usize>,
) -> HoronResult<Vec<u8>> {
    if chunked {
        stream.read_to_end(&mut leftover)?;
        return decode_chunked(&leftover);
    }
    if let Some(len) = content_length {
        if leftover.len() >= len {
            leftover.truncate(len);
            return Ok(leftover);
        }
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(&leftover);
        let remaining = len - body.len();
        let mut rest = vec![0u8; remaining];
        stream.read_exact(&mut rest)?;
        body.extend_from_slice(&rest);
        return Ok(body);
    }
    stream.read_to_end(&mut leftover)?;
    Ok(leftover)
}

fn decode_chunked(raw: &[u8]) -> HoronResult<Vec<u8>> {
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
        if pos + chunk_len > raw.len() {
            return Err(HoronError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP chunked body",
            )));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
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
        assert_eq!(decode_chunked(raw).unwrap(), b"hello world");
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
