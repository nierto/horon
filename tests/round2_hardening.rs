//! Round-2 security & durability regressions for Horon:
//! - Concurrent purge vs active writers (previously produced unopenable files 12/12)
//! - 270 KB -> 3.2 GB decoded-memory OOM bombs (quantized 255-dim, tiny-entry flood, WAL-block flood)
//! - Snapshot header tamper (decremented `snap_node_count` with valid raw CRC32 -> 0 silent entry loss)

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use horon::format::{
    ALGO_ZSTD, FLAG_COMPRESSION, FLAG_QUANTIZED_SEMANTIC, FLAG_SEMANTIC, FLAG_WAL_COMPRESSED,
    HEADER_SIZE, VERSION, VERSION_QUANTIZED,
};
use horon::header::GeoHeader;
use horon::quant::SemLayout;
use horon::snapshot::NodeEntry;
use horon::{DurabilityMode, HistoryRetention, Horon, HoronConfig, HoronError, HoronReader};
use tempfile::TempDir;

/// Regression: running `purge_prefix` concurrently with active writer threads
/// hammering both purged and surviving keys must NEVER produce a WAL sequence
/// gap, corrupt file, or unopenable `.htt` file (in both normal and
/// `HistoryRetention::Archive` modes).
#[test]
fn round2_purge_vs_concurrent_writers_always_reopens_cleanly() {
    for retention in [HistoryRetention::Off, HistoryRetention::Archive] {
        for round in 0..8 {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join(format!("purge_race_{round}.htt"));
            let durability = if round == 0 {
                DurabilityMode::Fsync
            } else {
                DurabilityMode::Relaxed
            };
            let ops_per_writer = if round == 0 { 15 } else { 80 };
            let make_cfg = || HoronConfig {
                history_retention: retention,
                durability,
                auto_compact_threshold: 200,
                ..HoronConfig::default()
            };
            let db = Arc::new(Horon::open_with_config(&path, make_cfg()).unwrap());

            // Seed initial surviving and purgeable trees.
            for i in 0..25 {
                db.put(&format!("/keep/seed_{i}"), b"seed-keep").unwrap();
                db.put(&format!("/victim/seed_{i}"), b"seed-victim").unwrap();
            }

            let stop = Arc::new(AtomicBool::new(false));
            let mut writers = Vec::new();
            for tid in 0..4 {
                let db = Arc::clone(&db);
                let stop = Arc::clone(&stop);
                writers.push(thread::spawn(move || {
                    let mut seq = 0u32;
                    while !stop.load(Ordering::Relaxed) && seq < ops_per_writer {
                        let k_keep = format!("/keep/t{tid}_{seq}");
                        let k_vic = format!("/victim/t{tid}_{seq}");
                        let _ = db.put(&k_keep, b"live-keep");
                        let _ = db.put(&k_vic, b"live-victim");
                        let _ = db.set_meta(&k_keep, "writer", &tid.to_string());
                        if seq.is_multiple_of(5) {
                            let _ = db.remove(&k_vic);
                        }
                        seq += 1;
                    }
                }));
            }

            // Hammer purge_prefix repeatedly while all 4 writers are active.
            for _ in 0..4 {
                let report = db.purge_prefix("/victim").unwrap();
                assert_eq!(report.residual_bytes, 0);
            }

            stop.store(true, Ordering::Relaxed);
            for w in writers {
                w.join().expect("writer thread panicked");
            }

            // Final purge once writers are quiescent: zero victim keys remain.
            let final_report = db.purge_prefix("/victim").unwrap();
            assert_eq!(final_report.residual_bytes, 0);

            let live_before = db.list("/keep").unwrap();
            assert!(!live_before.is_empty());
            drop(db);

            // Reopen with BOTH Horon and HoronReader — must succeed with 0 errors.
            let reader = HoronReader::open(&path).expect("HoronReader must open after concurrent purge");
            assert!(reader.list("/victim").unwrap().is_empty());
            drop(reader);

            let reopened = Horon::open_with_config(&path, make_cfg())
                .expect("Horon::open must succeed cleanly after concurrent purge");
            assert!(reopened.list("/victim").unwrap().is_empty());
            for k in &live_before {
                assert!(
                    reopened.exists(k),
                    "surviving key {k} disappeared across concurrent purge + reopen"
                );
            }
        }
    }
}

/// Regression: a small crafted `.htt` file declaring huge quantized semantic
/// expansion or millions of tiny entries must be rejected cleanly before
/// allocating gigabytes of memory.
#[test]
fn round2_small_file_oom_amplification_bombs_rejected() {
    let dir = TempDir::new().unwrap();

    // Case 1: v4 quantized 255-dim bomb (255 dims -> 4080 bytes/entry in RAM,
    // 478 bytes/entry on disk; 100,000 entries -> >430 MB RAM from a few KB compressed).
    let path_q = dir.path().join("quantized_bomb.htt");
    {
        let mut header = GeoHeader::new(4, 255, 1i128 << 64, true);
        header.version = VERSION_QUANTIZED;
        header.flags = FLAG_COMPRESSION | FLAG_WAL_COMPRESSED | FLAG_SEMANTIC | FLAG_QUANTIZED_SEMANTIC;
        header.node_count = 100_000;

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header.to_bytes());
        let raw_len: u32 = 100_000 * 490;
        bytes.extend_from_slice(&raw_len.to_le_bytes()); // snap_byte_len
        bytes.extend_from_slice(&100_000u32.to_le_bytes()); // snap_node_count
        let dummy_comp = horon::compression::compress(&[0u8; 256], ALGO_ZSTD).unwrap();
        bytes.extend_from_slice(&(dummy_comp.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&dummy_comp);
        bytes.extend_from_slice(&0u32.to_le_bytes()); // snap CRC
        bytes.extend_from_slice(&0u32.to_le_bytes()); // wal count
        bytes.extend_from_slice(&1u32.to_le_bytes()); // wal base_seq
        std::fs::write(&path_q, &bytes).unwrap();
    }
    let err = Horon::open(&path_q).err().expect("quantized bomb must be rejected");
    assert!(
        matches!(err, HoronError::InvalidFormat(_) | HoronError::CompressionError(_)),
        "expected clean format/compression error, got {err:?}"
    );

    // Case 2: 2,000,000 tiny 0-dim entries declared in a tiny compressed file.
    let path_tiny = dir.path().join("tiny_entries_bomb.htt");
    {
        let mut header = GeoHeader::new(4, 0, 1i128 << 64, true);
        header.version = VERSION;
        header.node_count = 2_000_000;

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header.to_bytes());
        let raw_len: u32 = 2_000_000 * 12; // 24 MB raw (< 32 MiB floor!), but 2M nodes -> >512 MB in RAM!
        bytes.extend_from_slice(&raw_len.to_le_bytes());
        bytes.extend_from_slice(&2_000_000u32.to_le_bytes());
        let dummy_comp = horon::compression::compress(&[0u8; 256], ALGO_ZSTD).unwrap();
        bytes.extend_from_slice(&(dummy_comp.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&dummy_comp);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        std::fs::write(&path_tiny, &bytes).unwrap();
    }
    let err = Horon::open(&path_tiny).err().expect("tiny-entry node-count bomb must be rejected");
    assert!(
        matches!(err, HoronError::InvalidFormat(_)),
        "expected InvalidFormat for node-count OOM bomb, got {err:?}"
    );
}

/// Regression: decrementing `snap_node_count` (even when updating `header.node_count`
/// and recomputing `header_crc` while keeping the snapshot raw CRC32 valid!) must
/// NEVER silently drop trailing entries in full mode, read-only mode, or partial-mmap mode.
#[test]
fn round2_snapshot_header_tamper_cannot_silently_drop_entries() {
    for compressed in [false, true] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(format!("snap_tamper_{compressed}.htt"));
        let cfg = HoronConfig {
            compression: compressed,
            ..HoronConfig::default()
        };
        {
            let db = Horon::open_with_config(&path, cfg).unwrap();
            for i in 0..20 {
                db.put(&format!("/item/{i:02}"), format!("payload-{i}").as_bytes())
                    .unwrap();
            }
            db.compact().unwrap();
        }

        let original = std::fs::read(&path).unwrap();

        // Attack A: tamper ONLY `snap_node_count` (offset 36..40) downward by 3
        // while leaving `header_crc` and `snapshot_crc` untouched.
        let mut attack_a = original.clone();
        let orig_count = u32::from_le_bytes(attack_a[36..40].try_into().unwrap());
        assert!(orig_count >= 20);
        let reduced = orig_count - 3;
        attack_a[36..40].copy_from_slice(&reduced.to_le_bytes());
        let path_a = dir.path().join(format!("attack_a_{compressed}.htt"));
        std::fs::write(&path_a, &attack_a).unwrap();

        assert!(
            Horon::open(&path_a).is_err(),
            "Horon::open must reject tampered snap_node_count (compressed={compressed})"
        );
        assert!(
            HoronReader::open(&path_a).is_err(),
            "HoronReader::open must reject tampered snap_node_count (compressed={compressed})"
        );

        // Attack B: ALSO forge `header.node_count` (24..28) and recompute `header_crc`
        // (28..32), leaving snapshot payload + snapshot CRC32 completely untouched.
        // Cursor exhaustion MUST still catch the 3 unconsumed trailing entries!
        let mut attack_b = attack_a;
        attack_b[24..28].copy_from_slice(&reduced.to_le_bytes());
        let forged_crc = crc32fast::hash(&attack_b[0..28]);
        attack_b[28..32].copy_from_slice(&forged_crc.to_le_bytes());
        let path_b = dir.path().join(format!("attack_b_{compressed}.htt"));
        std::fs::write(&path_b, &attack_b).unwrap();

        assert!(
            Horon::open(&path_b).is_err(),
            "Horon::open must reject forged header+snap_node_count with unconsumed trailing entries (compressed={compressed})"
        );
        assert!(
            HoronReader::open(&path_b).is_err(),
            "HoronReader::open must reject forged header+snap_node_count (compressed={compressed})"
        );

        if !compressed {
            let partial_cfg = HoronConfig {
                compression: false,
                partial_reads: true,
                ..HoronConfig::default()
            };
            assert!(
                Horon::open_with_config(&path_b, partial_cfg).is_err(),
                "partial_reads open must reject unconsumed trailing snapshot entries"
            );
            assert!(
                HoronReader::open_partial(&path_b).is_err(),
                "HoronReader::open_partial must reject unconsumed trailing snapshot entries"
            );
        }
    }

    // Direct `read_snapshot` unit check with raw cursor trailing bytes.
    let entries = vec![
        NodeEntry {
            key: "/a".into(),
            data: b"1".to_vec(),
            metadata: vec![],
            semantic_coords: vec![],
        },
        NodeEntry {
            key: "/b".into(),
            data: b"2".to_vec(),
            metadata: vec![],
            semantic_coords: vec![],
        },
    ];
    let mut snap = Vec::new();
    horon::snapshot::write_snapshot(&mut snap, &entries, false, true, &SemLayout::plain(0))
        .unwrap();
    // Decrement snap_node_count from 2 to 1 while keeping valid raw payload & CRC.
    snap[4..8].copy_from_slice(&1u32.to_le_bytes());
    let err = horon::snapshot::read_snapshot(
        &mut std::io::Cursor::new(&snap),
        false,
        &SemLayout::plain(0),
        true,
    )
    .unwrap_err();
    assert!(
        matches!(err, HoronError::InvalidFormat(_)),
        "expected InvalidFormat for trailing snapshot bytes, got {err:?}"
    );
    let _ = HEADER_SIZE;
}

/// Asymmetric Ed25519 verification + C2SP-style `SignedCheckpoint` + monotonic
/// anti-rollback protection against old-snapshot replay attacks.
#[test]
fn round2_ed25519_signed_replication_and_anti_rollback_blocks_replay() {
    use ed25519_dalek::SigningKey;
    use horon::{
        sign_full_ed25519, sign_tail_ed25519, Ed25519Verifier, GetResponse, HeadResponse,
        HoronPuller, HttpRangeTransport, PullOutcome, SignedCheckpoint,
    };
    use std::sync::Mutex;

    // Deterministic Ed25519 keypair (test seed).
    let seed: [u8; 32] = [0x42; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    let dir = TempDir::new().unwrap();
    let src_path = dir.path().join("primary.htt");
    let replica_path = dir.path().join("replica.htt");

    // Create v1 (seq 1..=2) and snapshot bytes.
    let v1_bytes: Vec<u8>;
    let v2_bytes: Vec<u8>;
    let v2_tail_offset: u64;
    let v3_bytes: Vec<u8>;
    {
        let db = Horon::open_with_config(
            &src_path,
            HoronConfig {
                compression: false,
                durability: DurabilityMode::Relaxed,
                auto_compact_threshold: 0,
                ..HoronConfig::default()
            },
        )
        .unwrap();
        db.put("/state", b"v1").unwrap();
        db.flush().unwrap();
        v1_bytes = std::fs::read(&src_path).unwrap();

        db.put("/state", b"v2").unwrap();
        db.put("/extra", b"more").unwrap();
        db.flush().unwrap();
        v2_bytes = std::fs::read(&src_path).unwrap();
        v2_tail_offset = v2_bytes.len() as u64;

        db.put("/state", b"v3").unwrap();
        db.flush().unwrap();
        v3_bytes = std::fs::read(&src_path).unwrap();
    }

    // 1. Safe-by-default HoronPuller::with_ed25519_key rejects plain http://.
    let mut insecure_url =
        HoronPuller::with_ed25519_key("http://example.invalid/db.htt", &replica_path, pubkey_bytes)
            .unwrap();
    assert!(matches!(insecure_url.pull_once(), Err(HoronError::Config(_))));

    // 2. C2SP-style SignedCheckpoint roundtrip + tamper / cross-origin / seq rejection.
    let cp = SignedCheckpoint::sign("prod.example/db.htt", 0, 5, &v3_bytes, &seed);
    let note = cp.to_note();
    let parsed_cp = SignedCheckpoint::from_note(&note).unwrap();
    assert_eq!(parsed_cp, cp);
    parsed_cp
        .verify("prod.example/db.htt", &pubkey_bytes, &v3_bytes, 0, 5)
        .unwrap();
    // Cross-origin rejected.
    assert!(parsed_cp
        .verify("other.example/db.htt", &pubkey_bytes, &v3_bytes, 0, 5)
        .is_err());
    // Wrong seq rejected.
    assert!(parsed_cp
        .verify("prod.example/db.htt", &pubkey_bytes, &v3_bytes, 0, 4)
        .is_err());
    // Tampered payload rejected.
    let mut tampered = v3_bytes.clone();
    tampered[0] ^= 0x01;
    assert!(parsed_cp
        .verify("prod.example/db.htt", &pubkey_bytes, &tampered, 0, 5)
        .is_err());

    // 3. In-memory transport simulating a CDN serving v2 (full) -> v3 (206 tail)
    //    -> attacker replay of validly-signed v1 (full rollback!).
    struct MockServer {
        body: Vec<u8>,
        etag: String,
        seed: [u8; 32],
        corrupt_sig: bool,
    }
    struct MockTransport(Arc<Mutex<MockServer>>);
    impl HttpRangeTransport for MockTransport {
        fn head(&self, _url: &str) -> horon::HoronResult<HeadResponse> {
            let s = self.0.lock().unwrap();
            Ok(HeadResponse {
                content_length: Some(s.body.len() as u64),
                etag: Some(s.etag.clone()),
                accepts_ranges: true,
            })
        }
        fn get_range(
            &self,
            _url: &str,
            start: Option<u64>,
            _if_match: Option<&str>,
        ) -> horon::HoronResult<GetResponse> {
            let s = self.0.lock().unwrap();
            if let Some(off) = start {
                let off_usize = off as usize;
                let tail = s.body[off_usize..].to_vec();
                let mut sig = sign_tail_ed25519(&s.seed, off, &tail);
                if s.corrupt_sig {
                    sig.replace_range(8..10, "00");
                }
                Ok(GetResponse {
                    status: 206,
                    etag: Some(s.etag.clone()),
                    content_range_start: Some(off),
                    total_length: Some(s.body.len() as u64),
                    body: tail,
                    signature: Some(sig),
                })
            } else {
                let mut sig = sign_full_ed25519(&s.seed, &s.body);
                if s.corrupt_sig {
                    sig.replace_range(8..10, "00");
                }
                Ok(GetResponse {
                    status: 200,
                    etag: Some(s.etag.clone()),
                    content_range_start: None,
                    total_length: Some(s.body.len() as u64),
                    body: s.body.clone(),
                    signature: Some(sig),
                })
            }
        }
    }

    let srv = Arc::new(Mutex::new(MockServer {
        body: v2_bytes.clone(),
        etag: "\"v2\"".into(),
        seed,
        corrupt_sig: true,
    }));

    let mut puller = HoronPuller::with_transport(
        "https://cdn.example/db.htt",
        &replica_path,
        MockTransport(Arc::clone(&srv)),
    )
    .with_verifier(Ed25519Verifier::from_public_key_bytes(pubkey_bytes).unwrap())
    .with_require_https(true);

    // 3a. Bad Ed25519 signature rejected; local file not created.
    assert!(puller.pull_once().is_err());
    assert!(!replica_path.exists());

    // 3b. Valid Ed25519 full sync of v2 succeeds.
    srv.lock().unwrap().corrupt_sig = false;
    assert!(matches!(puller.pull_once().unwrap(), PullOutcome::FullSync { .. }));
    assert_eq!(HoronReader::open(&replica_path).unwrap().get("/state").unwrap(), b"v2");

    // 3c. Incremental 206 WAL tail to v3 verified with Ed25519.
    {
        let mut s = srv.lock().unwrap();
        s.body = v3_bytes.clone();
        s.etag = "\"v3\"".into();
    }
    let out = puller.pull_once().unwrap();
    assert_eq!(
        out,
        PullOutcome::Appended {
            added_bytes: (v3_bytes.len() as u64) - v2_tail_offset,
            total_bytes: v3_bytes.len() as u64,
        }
    );
    assert_eq!(HoronReader::open(&replica_path).unwrap().get("/state").unwrap(), b"v3");

    // 3d. Compromised CDN replays validly-signed older v1 snapshot!
    //     MUST be rejected as rollback, even across a fresh HoronPuller instance!
    {
        let mut s = srv.lock().unwrap();
        s.body = v1_bytes.clone();
        s.etag = "\"v1\"".into();
        s.corrupt_sig = false;
    }
    let err = puller.pull_once().unwrap_err();
    assert!(
        matches!(&err, HoronError::InvalidFormat(msg) if msg.contains("rollback")),
        "expected rollback rejection error, got {err:?}"
    );
    assert_eq!(HoronReader::open(&replica_path).unwrap().get("/state").unwrap(), b"v3");

    // Restart puller from disk sidecar `.pull.state` — rollback MUST STILL be blocked!
    let mut restarted = HoronPuller::with_transport(
        "https://cdn.example/db.htt",
        &replica_path,
        MockTransport(Arc::clone(&srv)),
    )
    .with_verifier(Ed25519Verifier::from_public_key_bytes(pubkey_bytes).unwrap())
    .with_require_https(true);
    assert!(restarted.pull_once().is_err());
    assert_eq!(HoronReader::open(&replica_path).unwrap().get("/state").unwrap(), b"v3");
}

/// Stratified queries and Pareto frontier through `Horon` must enforce GACL
/// read permissions BEFORE candidate hashing/scoring so restricted nodes never
/// leak through either candidates or SHA3-256 receipts.
#[test]
fn round2_stratified_query_enforces_gacl_before_receipt() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::{
        AccessBand, AxisObjective, Credentials, MetaPredicate, NodeAccessBands, StratifiedQuery,
    };

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("gacl_stratified.htt");
    let db = Horon::open_with_config(
        &path,
        HoronConfig {
            semantic_dims: 18, // 0..16 GACL/reserved + dims 16..18 user SLA axes
            gacl: true,
            ..HoronConfig::default()
        },
    )
    .unwrap();

    let make_sem = |bands: &NodeAccessBands, vram: f64, lat: f64| -> Vec<u8> {
        let mut out = bands.to_semantic_bytes(18);
        out[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_f64(vram).raw().to_le_bytes());
        out[17 * 16..18 * 16].copy_from_slice(&FixedPoint::from_f64(lat).raw().to_le_bytes());
        out
    };

    let public_bands = NodeAccessBands::public();
    let mut secret_bands = NodeAccessBands::public();
    secret_bands.read = AccessBand::new(FixedPoint::from_f64(0.5), FixedPoint::from_f64(1.0));
    secret_bands.write = AccessBand::new(FixedPoint::from_f64(0.5), FixedPoint::from_f64(1.0));

    db.put("/nodes/public", b"pub").unwrap();
    db.set_meta("/nodes/public", "region", "eu").unwrap();
    db.set_semantic("/nodes/public", make_sem(&public_bands, 90.0, 40.0))
        .unwrap();

    db.put("/nodes/secret_fast", b"sec").unwrap();
    db.set_meta("/nodes/secret_fast", "region", "eu").unwrap();
    db.set_semantic("/nodes/secret_fast", make_sem(&secret_bands, 256.0, 5.0))
        .unwrap();

    let query = StratifiedQuery::new()
        .prefix("/nodes")
        .filter(MetaPredicate::eq("region", "eu"))
        .objective(AxisObjective::at_least(16, FixedPoint::from_f64(80.0), FixedPoint::from_int(1)))
        .objective(AxisObjective::at_most(17, FixedPoint::from_f64(50.0), FixedPoint::from_int(1)));

    let make_creds = |lvl: f64| Credentials {
        read: FixedPoint::from_f64(lvl),
        write: FixedPoint::from_f64(lvl),
        exec: FixedPoint::from_f64(0.5),
        domain: FixedPoint::from_f64(0.5),
        classification: FixedPoint::from_f64(0.5),
        identity: FixedPoint::from_f64(0.5),
    };

    // Low-clearance caller sees ONLY `/nodes/public` (never `/nodes/secret_fast`).
    db.set_credentials(make_creds(0.1));
    let low_res = db.query_stratified(&query).unwrap();
    assert_eq!(low_res.candidates.len(), 1);
    assert_eq!(low_res.candidates[0].key, "/nodes/public");
    assert_eq!(low_res.receipt.candidates_passed_stage1, 1);

    let low_pareto = db.pareto_frontier(&query).unwrap();
    assert_eq!(low_pareto.candidates.len(), 1);
    assert_eq!(low_pareto.candidates[0].key, "/nodes/public");

    // High-clearance caller sees BOTH and `/nodes/secret_fast` wins on headroom.
    db.set_credentials(make_creds(0.75));
    let high_res = db.query_stratified(&query).unwrap();
    assert_eq!(high_res.candidates.len(), 2);
    assert_eq!(high_res.candidates[0].key, "/nodes/secret_fast");
    assert_ne!(
        low_res.receipt.candidate_set_hash,
        high_res.receipt.candidate_set_hash
    );
}
