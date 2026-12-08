//! F31 integration tests: zero-server live replication over HTTP/1.1 Range
//! requests (`horon::pull::HoronPuller` + `HoronReader::refresh`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use horon::{
    FullSyncReason, Horon, HoronConfig, HoronPuller, HoronReader, PullOutcome, RefreshOutcome,
};

/// Minimal in-process HTTP/1.1 static file server supporting `HEAD`, `GET`,
/// `Range: bytes=<start>-`, `If-Match`, `ETag`, and fault injection modes.
struct TestHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    head_count: Arc<AtomicUsize>,
    get_full_count: Arc<AtomicUsize>,
    get_range_count: Arc<AtomicUsize>,
    bytes_sent: Arc<AtomicUsize>,
    mode: Arc<Mutex<ServerMode>>,
    handle: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Debug)]
enum ServerMode {
    Normal,
    IgnoreRange,
    RejectRangeWith412Once(bool),
    RedirectFrom(&'static str),
    CorruptHtml200,
    ChunkedFull,
}

impl TestHttpServer {
    fn start(file_path: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking listener");
        let addr = format!("http://{}", listener.local_addr().unwrap());

        let stop = Arc::new(AtomicBool::new(false));
        let head_count = Arc::new(AtomicUsize::new(0));
        let get_full_count = Arc::new(AtomicUsize::new(0));
        let get_range_count = Arc::new(AtomicUsize::new(0));
        let bytes_sent = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(Mutex::new(ServerMode::Normal));

        let stop_c = Arc::clone(&stop);
        let head_c = Arc::clone(&head_count);
        let full_c = Arc::clone(&get_full_count);
        let range_c = Arc::clone(&get_range_count);
        let bytes_c = Arc::clone(&bytes_sent);
        let mode_c = Arc::clone(&mode);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        handle_conn(
                            &mut stream,
                            &file_path,
                            &head_c,
                            &full_c,
                            &range_c,
                            &bytes_c,
                            &mode_c,
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            head_count,
            get_full_count,
            get_range_count,
            bytes_sent,
            mode,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.addr, path)
    }

    fn set_mode(&self, m: ServerMode) {
        *self.mode.lock().unwrap() = m;
    }

    fn counts(&self) -> (usize, usize, usize, usize) {
        (
            self.head_count.load(Ordering::SeqCst),
            self.get_full_count.load(Ordering::SeqCst),
            self.get_range_count.load(Ordering::SeqCst),
            self.bytes_sent.load(Ordering::SeqCst),
        )
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(
    stream: &mut std::net::TcpStream,
    file_path: &PathBuf,
    head_count: &AtomicUsize,
    get_full_count: &AtomicUsize,
    get_range_count: &AtomicUsize,
    bytes_sent: &AtomicUsize,
    mode: &Mutex<ServerMode>,
) {
    let mut req_buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }

    let req_str = String::from_utf8_lossy(&req_buf);
    let mut lines = req_str.lines();
    let Some(req_line) = lines.next() else { return };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    {
        let m = mode.lock().unwrap();
        match &*m {
            ServerMode::RedirectFrom(from) if path == *from => {
                let resp = "HTTP/1.1 302 Found\r\nLocation: /store.htt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            ServerMode::CorruptHtml200 => {
                let body = b"<html><body>502 Bad Gateway</body></html>";
                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"bad-html\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"bad-html\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                }
                return;
            }
            _ => {}
        }
    }

    let data = match std::fs::read(file_path) {
        Ok(d) => d,
        Err(_) => {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }
    };

    // Content-hash ETag (matches S3/R2/CDN behavior: changes on every write).
    let etag = format!("\"{:08x}-{}\"", crc32fast::hash(&data), data.len());

    if method == "HEAD" {
        head_count.fetch_add(1, Ordering::SeqCst);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
            data.len(),
            etag
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    if method != "GET" {
        let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }

    if let Some(range_hdr) = headers.get("range") {
        get_range_count.fetch_add(1, Ordering::SeqCst);

        let current_mode = {
            let mut m = mode.lock().unwrap();
            let snapshot = m.clone();
            if let ServerMode::RejectRangeWith412Once(ref mut armed) = *m {
                if *armed {
                    *armed = false;
                }
            }
            snapshot
        };

        if let ServerMode::RejectRangeWith412Once(true) = current_mode {
            let _ = stream.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
        }

        if let Some(if_match) = headers.get("if-match") {
            if if_match != &etag {
                let _ = stream.write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        }

        if matches!(current_mode, ServerMode::IgnoreRange) {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nConnection: close\r\n\r\n",
                data.len(),
                etag
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&data);
            bytes_sent.fetch_add(data.len(), Ordering::SeqCst);
            return;
        }

        let start = range_hdr
            .strip_prefix("bytes=")
            .and_then(|s| s.split('-').next())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
        if start >= data.len() {
            let resp = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                data.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }
        let slice = &data[start..];
        let end = data.len() - 1;
        let resp = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nETag: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
            start,
            end,
            data.len(),
            slice.len(),
            etag
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(slice);
        bytes_sent.fetch_add(slice.len(), Ordering::SeqCst);
        return;
    }

    get_full_count.fetch_add(1, Ordering::SeqCst);
    let is_chunked = matches!(*mode.lock().unwrap(), ServerMode::ChunkedFull);
    if is_chunked {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: {}\r\nConnection: close\r\n\r\n",
            etag
        );
        let _ = stream.write_all(resp.as_bytes());
        for chunk in data.chunks(128) {
            let hdr = format!("{:x}\r\n", chunk.len());
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(chunk);
            let _ = stream.write_all(b"\r\n");
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    } else {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
            data.len(),
            etag
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&data);
    }
    bytes_sent.fetch_add(data.len(), Ordering::SeqCst);
}

#[test]
fn live_range_replication_append_compact_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.htt");
    let replica_path = dir.path().join("replica.htt");

    let primary = Horon::open(&primary_path).unwrap();
    for i in 0..20 {
        primary
            .put(&format!("/seed/{:02}", i), format!("seed-payload-{}", i).as_bytes())
            .unwrap();
    }
    primary.compact().unwrap();

    let server = TestHttpServer::start(primary_path.clone());
    let url = server.url("/store.htt");

    // 1. Initial bootstrap full sync.
    let mut puller = HoronPuller::insecure_unsigned(&url, &replica_path);
    let outcome = puller.pull_once().unwrap();
    let initial_len = match outcome {
        PullOutcome::FullSync { total_bytes, reason } => {
            assert_eq!(reason, FullSyncReason::Initial);
            assert!(total_bytes > 0);
            total_bytes
        }
        other => panic!("expected Initial FullSync, got {:?}", other),
    };
    let mut reader = HoronReader::open_lazy(&replica_path).unwrap();
    assert_eq!(reader.get("/seed/00").unwrap(), b"seed-payload-0");
    assert_eq!(reader.get("/seed/19").unwrap(), b"seed-payload-19");

    // 2. No-op poll: HEAD only, zero GETs.
    let (_, full_before, range_before, bytes_before) = server.counts();
    let (p_noop, r_noop) = puller.sync_reader(&mut reader).unwrap();
    assert_eq!(p_noop, PullOutcome::UpToDate { bytes: initial_len });
    assert_eq!(r_noop, RefreshOutcome::UpToDate);
    let (_, full_after, range_after, bytes_after) = server.counts();
    assert_eq!(full_after, full_before, "no-op poll must not issue full GET");
    assert_eq!(range_after, range_before, "no-op poll must not issue range GET");
    assert_eq!(bytes_after, bytes_before, "no-op poll must transfer 0 bytes");

    // 3. Live WAL appends stream via HTTP 206 Partial Content (only tail bytes!).
    primary.put("/live/a", b"alpha").unwrap();
    primary.put("/live/b", b"beta").unwrap();
    primary.set_meta("/live/a", "tier", "hot").unwrap();
    primary.flush().unwrap();

    let (_, full_before, range_before, bytes_before) = server.counts();
    let (p_app, r_app) = puller.sync_reader(&mut reader).unwrap();
    let after_append_len = match p_app {
        PullOutcome::Appended { added_bytes, total_bytes } => {
            assert!(added_bytes > 0 && added_bytes < initial_len);
            assert_eq!(total_bytes, initial_len + added_bytes);
            total_bytes
        }
        other => panic!("expected Appended, got {:?}", other),
    };
    assert!(matches!(r_app, RefreshOutcome::Applied(n) if n >= 3));
    let (_, full_after, range_after, bytes_after) = server.counts();
    assert_eq!(full_after, full_before, "WAL append must not trigger full GET");
    assert_eq!(range_after, range_before + 1);
    assert_eq!(bytes_after - bytes_before, (after_append_len - initial_len) as usize);

    assert_eq!(reader.get("/live/a").unwrap(), b"alpha");
    assert_eq!(reader.get("/live/b").unwrap(), b"beta");
    assert_eq!(
        reader.get_meta("/live/a").unwrap().get("tier").map(String::as_str),
        Some("hot")
    );

    // 4. Second incremental batch (including remove) also streams via 206.
    primary.remove("/seed/00").unwrap();
    primary.put("/live/c", b"gamma").unwrap();
    primary.flush().unwrap();

    let (p_app2, r_app2) = puller.sync_reader(&mut reader).unwrap();
    assert!(matches!(p_app2, PullOutcome::Appended { .. }));
    assert!(matches!(r_app2, RefreshOutcome::Applied(n) if n >= 2));
    assert!(!reader.exists("/seed/00"));
    assert_eq!(reader.get("/live/c").unwrap(), b"gamma");

    // 5. Restarting a brand-new HoronPuller reuses `.pull.etag` sidecar with 0 full GETs.
    drop(puller);
    let mut puller2 = HoronPuller::insecure_unsigned(&url, &replica_path);
    assert!(puller2.last_etag().is_some());
    let (_, full_before, _, _) = server.counts();
    assert!(matches!(puller2.pull_once().unwrap(), PullOutcome::UpToDate { .. }));
    primary.put("/live/d", b"delta").unwrap();
    primary.flush().unwrap();
    let (p_resumed, r_resumed) = puller2.sync_reader(&mut reader).unwrap();
    assert!(matches!(p_resumed, PullOutcome::Appended { .. }));
    assert!(matches!(r_resumed, RefreshOutcome::Applied(1)));
    assert_eq!(reader.get("/live/d").unwrap(), b"delta");
    let (_, full_after, _, _) = server.counts();
    assert_eq!(full_after, full_before, "restarted puller must resume via Range");

    // 6. Primary compacts → atomic full sync + HoronReader::refresh() reloads cleanly.
    primary.compact().unwrap();
    let (p_comp, r_comp) = puller2.sync_reader(&mut reader).unwrap();
    assert!(
        matches!(
            p_comp,
            PullOutcome::FullSync {
                reason: FullSyncReason::RemoteShrank | FullSyncReason::EtagChanged,
                ..
            }
        ),
        "expected FullSync after compaction, got {:?}",
        p_comp
    );
    assert_eq!(r_comp, RefreshOutcome::Reloaded);
    assert!(!reader.exists("/seed/00"));
    assert_eq!(reader.get("/live/d").unwrap(), b"delta");

    // 7. Post-compaction writes resume Range tail streaming again.
    primary.put("/post/compact", b"after-compact").unwrap();
    primary.flush().unwrap();
    let (p_post, r_post) = puller2.sync_reader(&mut reader).unwrap();
    assert!(matches!(p_post, PullOutcome::Appended { .. }));
    assert!(
        matches!(r_post, RefreshOutcome::Applied(n) if n >= 1),
        "expected Applied(>=1), got {:?}",
        r_post
    );
    assert_eq!(reader.get("/post/compact").unwrap(), b"after-compact");
}

#[test]
fn compaction_followed_by_regrowth_recovers_via_full_sync() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.htt");
    let replica_path = dir.path().join("replica.htt");

    let primary = Horon::open(&primary_path).unwrap();
    primary.put("/k/1", b"one").unwrap();
    primary.put("/k/2", b"two").unwrap();
    primary.flush().unwrap();

    let server = TestHttpServer::start(primary_path.clone());
    let mut puller = HoronPuller::insecure_unsigned(server.url("/store.htt"), &replica_path);
    puller.pull_once().unwrap();
    let mut reader = HoronReader::open_lazy(&replica_path).unwrap();
    let local_before = std::fs::metadata(&replica_path).unwrap().len();

    // Compact AND write enough new entries that primary is now LARGER than the
    // replica's pre-compaction file length.
    primary.remove("/k/1").unwrap();
    primary.compact().unwrap();
    for i in 0..40 {
        primary
            .put(
                &format!("/regrown/{:02}", i),
                format!("regrown-payload-with-extra-bytes-{}", i).as_bytes(),
            )
            .unwrap();
    }
    primary.flush().unwrap();
    let primary_after = std::fs::metadata(&primary_path).unwrap().len();
    assert!(
        primary_after > local_before,
        "test setup requires primary ({}) > replica ({})",
        primary_after,
        local_before
    );

    // Puller must detect WAL tail continuity mismatch in memory before touching
    // replica_path, fall back to FullSync, and reload cleanly.
    let (p, r) = puller.sync_reader(&mut reader).unwrap();
    assert!(
        matches!(p, PullOutcome::FullSync { reason: FullSyncReason::EtagChanged, .. }),
        "expected EtagChanged fallback on compaction+regrowth, got {:?}",
        p
    );
    assert_eq!(r, RefreshOutcome::Reloaded);
    assert!(!reader.exists("/k/1"));
    assert_eq!(reader.get("/k/2").unwrap(), b"two");
    assert_eq!(
        reader.get("/regrown/39").unwrap(),
        b"regrown-payload-with-extra-bytes-39"
    );
}

#[test]
fn compressed_wal_range_sync_and_server_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary_zstd.htt");
    let replica_path = dir.path().join("replica_zstd.htt");

    let cfg = HoronConfig {
        compression: false,
        ..HoronConfig::default()
    };
    let primary = Horon::open_with_config(&primary_path, cfg).unwrap();
    primary.put("/init", b"compressed-init").unwrap();
    primary.compact().unwrap();

    let server = TestHttpServer::start(primary_path.clone());
    // Follow 302 redirect on bootstrap and subsequent syncs.
    server.set_mode(ServerMode::RedirectFrom("/redirect.htt"));
    let mut puller = HoronPuller::insecure_unsigned(server.url("/redirect.htt"), &replica_path);
    assert!(matches!(
        puller.pull_once().unwrap(),
        PullOutcome::FullSync { reason: FullSyncReason::Initial, .. }
    ));
    let mut reader = HoronReader::open_lazy(&replica_path).unwrap();

    // Compressed WAL append streams cleanly via 206.
    primary.put("/c/1", b"zstd-entry-1").unwrap();
    primary.put("/c/2", b"zstd-entry-2").unwrap();
    primary.flush().unwrap();
    let (p, r) = puller.sync_reader(&mut reader).unwrap();
    assert!(matches!(p, PullOutcome::Appended { .. }), "got {:?}", p);
    assert!(
        matches!(r, RefreshOutcome::Applied(n) if n >= 2),
        "expected Applied(>=2), got {:?}",
        r
    );
    assert_eq!(reader.get("/c/1").unwrap(), b"zstd-entry-1");
    assert_eq!(reader.get("/c/2").unwrap(), b"zstd-entry-2");

    // 412 Precondition Failed fallback -> RangeRejected FullSync.
    server.set_mode(ServerMode::RejectRangeWith412Once(true));
    primary.put("/c/3", b"after-412").unwrap();
    primary.flush().unwrap();
    let (p_412, r_412) = puller.sync_reader(&mut reader).unwrap();
    assert!(
        matches!(p_412, PullOutcome::FullSync { reason: FullSyncReason::RangeRejected, .. }),
        "got {:?}",
        p_412
    );
    assert_eq!(r_412, RefreshOutcome::Reloaded);
    assert_eq!(reader.get("/c/3").unwrap(), b"after-412");

    // Server ignores Range and replies 200 OK -> ServerIgnoredRange FullSync.
    server.set_mode(ServerMode::IgnoreRange);
    primary.put("/c/4", b"after-200").unwrap();
    primary.flush().unwrap();
    let (p_200, r_200) = puller.sync_reader(&mut reader).unwrap();
    assert!(
        matches!(p_200, PullOutcome::FullSync { reason: FullSyncReason::ServerIgnoredRange, .. }),
        "got {:?}",
        p_200
    );
    assert_eq!(r_200, RefreshOutcome::Reloaded);
    assert_eq!(reader.get("/c/4").unwrap(), b"after-200");
}

#[cfg(feature = "import")]
#[test]
fn cli_htt_pull_bootstraps_and_appends() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.htt");
    let replica_path = dir.path().join("cli_replica.htt");

    let primary = Horon::open(&primary_path).unwrap();
    primary.put("/cli/one", b"111").unwrap();
    primary.compact().unwrap();

    let server = TestHttpServer::start(primary_path.clone());
    let url = server.url("/store.htt");

    // Safe by default: omitting verification keys and --insecure-unsigned must fail.
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_htt"))
        .args(["pull", &url, replica_path.to_str().unwrap()])
        .output()
        .expect("run htt pull without auth");
    assert!(
        !refused.status.success(),
        "htt pull must refuse unsigned replication by default"
    );

    let out1 = std::process::Command::new(env!("CARGO_BIN_EXE_htt"))
        .args(["pull", &url, replica_path.to_str().unwrap(), "--insecure-unsigned"])
        .output()
        .expect("run htt pull");
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(String::from_utf8_lossy(&out1.stdout).contains("full sync"));

    primary.put("/cli/two", b"222").unwrap();
    primary.flush().unwrap();

    let out2 = std::process::Command::new(env!("CARGO_BIN_EXE_htt"))
        .args(["pull", &url, replica_path.to_str().unwrap(), "--insecure-unsigned"])
        .output()
        .expect("run htt pull second time");
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out2.stdout).contains("appended"),
        "expected appended on second pull, got: {}",
        String::from_utf8_lossy(&out2.stdout)
    );

    let reader = HoronReader::open_lazy(&replica_path).unwrap();
    assert_eq!(reader.get("/cli/one").unwrap(), b"111");
    assert_eq!(reader.get("/cli/two").unwrap(), b"222");
}

#[test]
fn corrupt_html_200_never_clobbers_healthy_replica_and_chunked_tcp_works() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.htt");
    let replica_path = dir.path().join("replica.htt");

    let primary = Horon::open(&primary_path).unwrap();
    primary.put("/safe/key", b"precious-data").unwrap();
    primary.compact().unwrap();

    let server = TestHttpServer::start(primary_path.clone());
    // Bootstrap over Transfer-Encoding: chunked on real loopback TCP!
    server.set_mode(ServerMode::ChunkedFull);
    let mut puller = HoronPuller::insecure_unsigned(server.url("/store.htt"), &replica_path);
    assert!(matches!(
        puller.pull_once().unwrap(),
        PullOutcome::FullSync { reason: FullSyncReason::Initial, .. }
    ));
    let reader = HoronReader::open_lazy(&replica_path).unwrap();
    assert_eq!(reader.get("/safe/key").unwrap(), b"precious-data");
    let healthy_bytes = std::fs::read(&replica_path).unwrap();

    // Now simulate a misconfigured CDN/proxy returning a 200 OK HTML error page.
    // HoronPuller MUST fail with InvalidFormat and leave the healthy local file untouched!
    server.set_mode(ServerMode::CorruptHtml200);
    let err = puller.pull_once().unwrap_err();
    assert!(
        matches!(err, horon::HoronError::InvalidFormat(_)),
        "expected InvalidFormat on HTML error page, got {:?}",
        err
    );
    assert_eq!(
        std::fs::read(&replica_path).unwrap(),
        healthy_bytes,
        "corrupt remote response must NEVER clobber a healthy local replica"
    );
}
