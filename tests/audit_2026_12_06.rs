//! Regression tests for the 2026-12-06 ecosystem audit findings in `horon`:
//! - #16: WAL-before-memory & rollback on disk I/O failure (EFBIG) so subsequent
//!   Ok puts are never silently lost on reopen.
//! - #17: Mid-WAL corruption (single flipped bit in uncompressed or compressed
//!   WAL) must return `CorruptedWalEntry` and NEVER truncate the file.
//! - M1: Untrusted HTTP `Content-Length` must not abort/OOM.
//! - M2: Cryptographic replication authenticity via `HmacSha256Verifier`.
//! - M3: Tiny crafted `.htt` zstd bombs must fail cleanly without huge RAM.
//! - M4: Crafted `.htt` headers with valid CRC32 must never panic.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Mutex;
use std::thread;

use g_math::fixed_point::Q64_64 as FixedPoint;
use horon::format::{
    ALGO_ZSTD, FLAG_COMPRESSION, FLAG_MEANING_ADDRESSED, FLAG_WAL_COMPRESSED, HEADER_SIZE,
    VERSION, VERSION_MEANING_ADDRESSED,
};
use horon::header::GeoHeader;
use horon::{
    sign_full_hmac_sha256, sign_tail_hmac_sha256, Horon, HoronConfig, HoronError, HoronPuller,
    HttpRangeTransport, PullOutcome, StdHttpTransport,
};
use tempfile::NamedTempFile;

fn temp_path() -> PathBuf {
    NamedTempFile::new().unwrap().into_temp_path().to_path_buf()
}

fn plain_config() -> HoronConfig {
    HoronConfig {
        compression: false,
        auto_compact_threshold: 0,
        ..Default::default()
    }
}

fn compressed_config() -> HoronConfig {
    HoronConfig {
        compression: true,
        auto_compact_threshold: 0,
        ..Default::default()
    }
}

// ===========================================================================
// #16: EFBIG / WAL I/O failure must NOT corrupt memory or lose later Ok puts
// ===========================================================================

#[cfg(unix)]
#[test]
fn audit_16_efbig_rolls_back_and_later_puts_survive_reopen() {
    static RLIMIT_LOCK: Mutex<()> = Mutex::new(());
    let _guard = RLIMIT_LOCK.lock().unwrap();

    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        gf.put("/before", b"ok_before").unwrap();
        gf.flush().unwrap();

        let current_len = fs::metadata(&path).unwrap().len();
        // Allow only 1 KiB of additional growth so a 16 KiB write triggers EFBIG.
        let limit = current_len + 1024;

        unsafe {
            // Ignore SIGXFSZ so the kernel returns EFBIG instead of killing the test.
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        let mut old_rlim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut old_rlim) }, 0);

        struct RestoreRlimit(libc::rlimit);
        impl Drop for RestoreRlimit {
            fn drop(&mut self) {
                unsafe {
                    libc::setrlimit(libc::RLIMIT_FSIZE, &self.0);
                }
            }
        }
        let _restore = RestoreRlimit(old_rlim);

        let tight = libc::rlimit {
            rlim_cur: limit,
            rlim_max: old_rlim.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &tight) }, 0);

        // Oversized put MUST fail with I/O error (EFBIG), leave memory unchanged,
        // and leave NO torn bytes on disk.
        let big = vec![b'X'; 16 * 1024];
        let err = gf.put("/too_big", &big).unwrap_err();
        assert!(matches!(err, HoronError::Io(_)), "expected Io(EFBIG), got {err:?}");
        assert!(
            !gf.exists("/too_big"),
            "failed WAL write must NOT leave key visible in memory"
        );
        // Also test nested key (creating new ancestors) failing on EFBIG.
        let err2 = gf.put("/deep/nested/too_big", &big).unwrap_err();
        assert!(matches!(err2, HoronError::Io(_)), "expected Io(EFBIG), got {err2:?}");
        assert!(!gf.exists("/deep/nested/too_big"));
        assert!(!gf.exists("/deep/nested"));
        assert!(!gf.exists("/deep"));

        // Restore limit and write 10 normal Ok puts.
        drop(_restore);
        for i in 0..10 {
            gf.put(&format!("/after_{i}"), format!("val_{i}").as_bytes())
                .unwrap();
        }
        gf.flush().unwrap();
    }

    // Reopen: all 10 post-EFBIG puts MUST be present, and neither failed write exists.
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    assert_eq!(gf.get("/before").unwrap(), b"ok_before");
    assert!(!gf.exists("/too_big"));
    assert!(!gf.exists("/deep"));
    for i in 0..10 {
        assert_eq!(
            gf.get(&format!("/after_{i}")).unwrap(),
            format!("val_{i}").as_bytes(),
            "post-EFBIG Ok put /after_{i} was lost on reopen"
        );
    }
}

// ===========================================================================
// #17: Mid-WAL single bit-flip MUST fail open and MUST NOT truncate the file
// ===========================================================================

#[test]
fn audit_17_mid_wal_bitflip_uncompressed_errors_without_truncation() {
    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        for i in 0..100 {
            gf.put(&format!("/k_{i:03}"), format!("payload_{i:03}_data").as_bytes())
                .unwrap();
        }
        gf.flush().unwrap();
    }

    let original = fs::read(&path).unwrap();
    let orig_len = original.len();

    // Flip 1 bit right in the middle of the WAL (around entry #50 of 100).
    let mid = orig_len / 2;
    let mut corrupted = original.clone();
    corrupted[mid] ^= 0x01;
    fs::write(&path, &corrupted).unwrap();

    let res = Horon::open_with_config(&path, plain_config());
    assert!(
        matches!(res, Err(HoronError::CorruptedWalEntry { .. })),
        "mid-WAL 1-bit flip must fail with CorruptedWalEntry, not silently drop keys; got {:?}",
        res.err()
    );
    assert_eq!(
        fs::metadata(&path).unwrap().len() as usize,
        orig_len,
        "mid-WAL corruption must NEVER truncate the file on disk"
    );
}

#[test]
fn audit_17_mid_wal_bitflip_compressed_errors_without_truncation() {
    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, compressed_config()).unwrap();
        for i in 0..100 {
            gf.put(&format!("/k_{i:03}"), format!("payload_{i:03}_data").as_bytes())
                .unwrap();
        }
        gf.flush().unwrap();
    }

    let original = fs::read(&path).unwrap();
    let orig_len = original.len();

    // Sweep several offsets in the middle region (covering block header, length, and zstd payload).
    for delta in [0usize, 1, 2, 4, 8, 16, 32] {
        let pos = orig_len / 2 + delta;
        let mut corrupted = original.clone();
        corrupted[pos] ^= 0x04;
        fs::write(&path, &corrupted).unwrap();

        let res = Horon::open_with_config(&path, compressed_config());
        assert!(
            matches!(res, Err(HoronError::CorruptedWalEntry { .. })),
            "compressed mid-WAL bit-flip at offset {pos} must fail with CorruptedWalEntry"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len() as usize,
            orig_len,
            "compressed mid-WAL bit-flip at offset {pos} must NOT truncate the file"
        );
    }
}

// ===========================================================================
// M1: Untrusted HTTP Content-Length must not abort / OOM
// ===========================================================================

#[test]
fn audit_m1_huge_content_length_does_not_oom_or_abort() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Request 1: absurd Content-Length (1 exabyte)
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999\r\nConnection: close\r\n\r\n",
            );
        }
        // Request 2: large Content-Length under cap (500 MiB) with immediate EOF
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 524288000\r\nConnection: close\r\n\r\n",
            );
        }
    });

    let transport = StdHttpTransport::new();
    let url = format!("http://{addr}/data.htt");
    let err1 = transport.get_range(&url, None, None).unwrap_err();
    assert!(matches!(err1, HoronError::Io(_)), "expected Io error, got {err1:?}");

    let err2 = transport.get_range(&url, None, None).unwrap_err();
    assert!(matches!(err2, HoronError::Io(_)), "expected UnexpectedEof Io error, got {err2:?}");

    server.join().unwrap();
}

// ===========================================================================
// M2: Replication authenticity with HMAC-SHA256 verifier
// ===========================================================================

#[test]
fn audit_m2_replication_hmac_authenticity_enforced() {
    let key = b"super-secret-replication-key-2026";
    let primary_path = temp_path();
    let replica_path = temp_path();
    let _ = fs::remove_file(&replica_path);

    {
        let primary = Horon::open_with_config(&primary_path, plain_config()).unwrap();
        primary.put("/a", b"authentic_v1").unwrap();
        primary.flush().unwrap();
    }
    let full_bytes = fs::read(&primary_path).unwrap();
    let valid_sig = sign_full_hmac_sha256(key, &full_bytes);

    // Append a second entry on primary to get a real incremental tail.
    let offset_before_tail = full_bytes.len() as u64;
    {
        let primary = Horon::open_with_config(&primary_path, plain_config()).unwrap();
        primary.put("/b", b"authentic_v2").unwrap();
        primary.flush().unwrap();
    }
    let full_bytes_v2 = fs::read(&primary_path).unwrap();
    let tail_bytes = full_bytes_v2[offset_before_tail as usize..].to_vec();
    let valid_tail_sig = sign_tail_hmac_sha256(key, offset_before_tail, &tail_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let fb = full_bytes.clone();
    let tb = tail_bytes.clone();
    let vs = valid_sig.clone();
    let vts = valid_tail_sig.clone();
    let total_v2 = full_bytes_v2.len();

    let server = thread::spawn(move || {
        // 1. Unsigned full sync -> must be rejected
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                fb.len()
            );
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&fb).unwrap();
        }
        // 2. Signed full sync -> accepted
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nX-Horon-Signature: {}\r\nConnection: close\r\n\r\n",
                fb.len(),
                vs
            );
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&fb).unwrap();
        }
        // 3. HEAD shows growth, then 206 with BAD signature -> rejected
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                total_v2
            );
            s.write_all(hdr.as_bytes()).unwrap();
        }
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: \"v1\"\r\nX-Horon-Signature: hmac-sha256={}\r\nConnection: close\r\n\r\n",
                tb.len(),
                offset_before_tail,
                total_v2 - 1,
                total_v2,
                "0".repeat(64)
            );
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&tb).unwrap();
        }
        // 4. HEAD shows growth, then 206 with VALID signature -> accepted
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                total_v2
            );
            s.write_all(hdr.as_bytes()).unwrap();
        }
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: \"v1\"\r\nX-Horon-Signature: {}\r\nConnection: close\r\n\r\n",
                tb.len(),
                offset_before_tail,
                total_v2 - 1,
                total_v2,
                vts
            );
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&tb).unwrap();
        }
    });

    let url = format!("http://{addr}/db.htt");
    // HoronPuller::with_hmac_key requires https:// by default and refuses plain http://.
    let mut https_only = HoronPuller::with_hmac_key(&url, &replica_path, key.to_vec());
    assert!(matches!(https_only.pull_once(), Err(HoronError::Config(_))));

    let mut puller = HoronPuller::with_hmac_key(&url, &replica_path, key.to_vec())
        .with_require_https(false);
    // 1. Unsigned full sync rejected; local file not created.
    assert!(puller.pull_once().is_err());
    assert!(!replica_path.exists());

    // 2. Signed full sync succeeds.
    assert!(matches!(puller.pull_once().unwrap(), PullOutcome::FullSync { .. }));

    // 3. Forged tail signature rejected; local file unchanged.
    assert!(puller.pull_once().is_err());
    assert_eq!(fs::metadata(&replica_path).unwrap().len(), offset_before_tail);

    // 4. Valid signed tail succeeds.
    assert!(matches!(puller.pull_once().unwrap(), PullOutcome::Appended { .. }));
    let rep = Horon::open_with_config(&replica_path, plain_config()).unwrap();
    assert_eq!(rep.get("/a").unwrap(), b"authentic_v1");
    assert_eq!(rep.get("/b").unwrap(), b"authentic_v2");

    server.join().unwrap();
}

// ===========================================================================
// M3: Tiny zstd bomb files must be rejected without massive RAM allocation
// ===========================================================================

#[test]
fn audit_m3_tiny_zstd_snapshot_bomb_rejected() {
    // 128 MiB of zeros compresses to ~4 KB with zstd, declaring snap_byte_len = 128 MiB.
    let raw_size: usize = 128 * 1024 * 1024;
    let compressed = {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..128 {
            enc.write_all(&zeros).unwrap();
        }
        enc.finish().unwrap()
    };
    assert!(compressed.len() < 16 * 1024, "bomb should be tiny on disk");

    let header = GeoHeader::new(4, 0, FixedPoint::from_int(1).raw(), true);
    let mut file_bytes = Vec::new();
    file_bytes.extend_from_slice(&header.to_bytes());
    file_bytes.extend_from_slice(&(raw_size as u32).to_le_bytes()); // snap_byte_len
    file_bytes.extend_from_slice(&1u32.to_le_bytes()); // snap_node_count
    file_bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    file_bytes.extend_from_slice(&compressed);
    file_bytes.extend_from_slice(&0u32.to_le_bytes()); // crc
    file_bytes.extend_from_slice(&0u32.to_le_bytes()); // wal count
    file_bytes.extend_from_slice(&1u32.to_le_bytes()); // wal base_seq

    let path = temp_path();
    fs::write(&path, &file_bytes).unwrap();

    let res = Horon::open(&path);
    assert!(
        matches!(res, Err(HoronError::CompressionError(_))),
        "zstd bomb must fail cleanly with CompressionError; got {:?}",
        res.err()
    );
}

// ===========================================================================
// M4: Crafted headers with valid CRC32 must return Err, never panic
// ===========================================================================

#[test]
fn audit_m4_crafted_headers_never_panic() {
    let mut bad_headers = Vec::new();

    // 1. dimension = 0 and dimension = 255
    for dim in [0u8, 1, 2, 255] {
        bad_headers.push(GeoHeader::new(dim, 16, FixedPoint::from_int(1).raw(), false));
    }
    // 2. extreme / invalid tau_raw values (0, negative, i128::MIN, i128::MAX, tiny 1)
    for tau in [0i128, -1, -(100i128 << 64), i128::MIN, i128::MAX, 1, 100i128 << 64] {
        bad_headers.push(GeoHeader::new(4, 16, tau, false));
    }
    // 3. meaning-addressed with compression enabled
    bad_headers.push(GeoHeader {
        version: VERSION_MEANING_ADDRESSED,
        flags: FLAG_MEANING_ADDRESSED | FLAG_COMPRESSION,
        dimension: 4,
        semantic_dims: 20,
        tau_raw: FixedPoint::from_int(1).raw(),
        node_count: 0,
    });
    // 4. meaning-addressed with <= 16 semantic dims
    bad_headers.push(GeoHeader {
        version: VERSION_MEANING_ADDRESSED,
        flags: FLAG_MEANING_ADDRESSED,
        dimension: 4,
        semantic_dims: 16,
        tau_raw: FixedPoint::from_int(1).raw(),
        node_count: 0,
    });
    // 5. WAL compressed with unsupported algo (3) without snapshot compression flag
    bad_headers.push(GeoHeader {
        version: VERSION,
        flags: FLAG_WAL_COMPRESSED | (3 << 1),
        dimension: 4,
        semantic_dims: 16,
        tau_raw: FixedPoint::from_int(1).raw(),
        node_count: 0,
    });

    for (idx, h) in bad_headers.into_iter().enumerate() {
        let bytes = h.to_bytes(); // valid magic + valid CRC32!
        assert!(
            GeoHeader::from_bytes(&bytes).is_err(),
            "crafted header #{idx} should be rejected by GeoHeader::from_bytes"
        );
        let path = temp_path();
        let mut full = Vec::with_capacity(HEADER_SIZE + 20);
        full.extend_from_slice(&bytes);
        full.extend_from_slice(&[0u8; 20]);
        fs::write(&path, &full).unwrap();
        assert!(
            Horon::open(&path).is_err(),
            "crafted header #{idx} must return Err on open, never panic"
        );
    }

    // 6. Meaning-addressed file with huge finite f64 bounds (-1e300, 1e300)
    let path = temp_path();
    let h = GeoHeader {
        version: VERSION_MEANING_ADDRESSED,
        flags: FLAG_MEANING_ADDRESSED,
        dimension: 4,
        semantic_dims: 18,
        tau_raw: FixedPoint::from_int(1).raw(),
        node_count: 0,
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(&h.to_bytes());
    for _ in 0..2 {
        raw.extend_from_slice(&(-1e300f64).to_le_bytes());
        raw.extend_from_slice(&(1e300f64).to_le_bytes());
    }
    raw.extend_from_slice(&[0u8; 20]);
    fs::write(&path, &raw).unwrap();
    assert!(
        Horon::open(&path).is_err(),
        "out-of-Q64.64 bounds section must return Err, never panic"
    );

    // 7. WAL entry with seq == u32::MAX must not overflow/panic on open
    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        gf.flush().unwrap();
    }
    let mut fbytes = fs::read(&path).unwrap();
    let entry = horon::WalEntry {
        seq: u32::MAX,
        op: horon::format::OP_DELETE,
        key: "/x".to_string(),
        payload: horon::WalPayload::Delete,
    };
    entry
        .write_to(&mut fbytes, &horon::SemLayout::plain(16))
        .unwrap();
    fs::write(&path, &fbytes).unwrap();
    assert!(
        Horon::open_with_config(&path, plain_config()).is_err(),
        "seq == u32::MAX must return Err, never overflow panic"
    );
    let _ = ALGO_ZSTD;
}
