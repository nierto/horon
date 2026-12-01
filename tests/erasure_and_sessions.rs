//! Integration tests for F29 (real byte-level erasure via `purge` / `purge_prefix`)
//! and F30 (cross-process write lock handoff via `lock_timeout`, `with_write_session`, `close`).

use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use horon::{
    DurabilityMode, HistoryRetention, Horon, HoronConfig, HoronError, HoronHistory,
};

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Read raw bytes of every `<file>.hNNNNNN` sidecar and return decompressed
/// payloads concatenated so we can verify true byte absence even inside
/// zstd-compressed history segments.
fn read_all_sidecar_raw_and_decompressed(base: &Path) -> (Vec<u8>, Vec<u8>) {
    let dir = base.parent().unwrap();
    let stem = base.file_name().unwrap().to_str().unwrap();
    let prefix = format!("{}.h", stem);
    let mut raw_all = Vec::new();
    let mut decomp_all = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(suf) = name.strip_prefix(&prefix) {
            if suf.len() == 6 && suf.bytes().all(|b| b.is_ascii_digit()) {
                let bytes = fs::read(entry.path()).unwrap();
                raw_all.extend_from_slice(&bytes);
                // Header is 24 bytes: comp_len at 20..24, followed by zstd frame.
                let raw_len = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
                let comp_len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
                let comp = &bytes[24..24 + comp_len];
                let decomp = horon::compression::decompress(comp, horon::format::ALGO_ZSTD, raw_len)
                    .unwrap();
                decomp_all.extend_from_slice(&decomp);
            }
        }
    }
    (raw_all, decomp_all)
}

// ===========================================================================
// F29: Real byte-level erasure (`purge` / `purge_prefix`)
// ===========================================================================

#[test]
fn purge_removes_all_bytes_from_main_file_and_history_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("erasure.htt");

    let secret_payload = b"GDPR_SECRET_TOKEN_9f86d081884c7d659a2feaa0c55ad015";
    let secret_meta_val = "SECRET_EMAIL_alice@example.invalid";
    let keep_payload = b"PUBLIC_KEEP_RECORD_VISIBLE_AFTER_PURGE";

    let cfg = HoronConfig {
        compression: false, // Uncompressed main file so raw byte scan is a strict oracle
        history_retention: HistoryRetention::Archive,
        durability: DurabilityMode::Relaxed,
        ..Default::default()
    };

    let gf = Horon::open_with_config(&path, cfg).unwrap();

    // Epoch 1: write secret + kept key, seal, compact -> creates .h000001 sidecar
    gf.put("/users/alice/profile", secret_payload).unwrap();
    gf.set_meta("/users/alice/profile", "email", secret_meta_val).unwrap();
    gf.put("/users/bob/profile", keep_payload).unwrap();
    let e1 = gf.seal_epoch().unwrap();
    assert!(gf.compact().unwrap());

    // Epoch 2: update secret again in live WAL, seal (not yet compacted)
    gf.put("/users/alice/profile", b"GDPR_SECRET_V2_UPDATED_PAYLOAD").unwrap();
    let e2 = gf.seal_epoch().unwrap();
    gf.flush().unwrap();

    // Sanity check BEFORE purge: secret bytes ARE present in main file AND in decompressed sidecar.
    let main_before = fs::read(&path).unwrap();
    let (_raw_sc_before, decomp_sc_before) = read_all_sidecar_raw_and_decompressed(&path);
    assert!(contains_subslice(&main_before, b"GDPR_SECRET_V2_UPDATED_PAYLOAD"));
    assert!(contains_subslice(&decomp_sc_before, secret_payload));
    assert!(contains_subslice(&decomp_sc_before, secret_meta_val.as_bytes()));

    // PURGE!
    let report = gf.purge("/users/alice/profile").unwrap();
    assert_eq!(report.removed_live, 1);
    assert!(report.scrubbed_segments >= 1);
    assert!(report.removed_history_entries >= 2); // insert + set_meta in .h000001

    assert!(!gf.exists("/users/alice/profile"));
    assert_eq!(gf.get("/users/bob/profile").unwrap(), keep_payload);
    gf.close().unwrap();

    // STRICT BYTE-ABSENCE ASSERTION on main `.htt` file (uncompressed)
    let main_after = fs::read(&path).unwrap();
    assert!(
        !contains_subslice(&main_after, secret_payload),
        "secret v1 payload bytes still found in main .htt after purge!"
    );
    assert!(
        !contains_subslice(&main_after, b"GDPR_SECRET_V2_UPDATED_PAYLOAD"),
        "secret v2 payload bytes still found in main .htt after purge!"
    );
    assert!(
        !contains_subslice(&main_after, secret_meta_val.as_bytes()),
        "secret metadata bytes still found in main .htt after purge!"
    );
    assert!(
        !contains_subslice(&main_after, b"/users/alice/profile"),
        "purged key name still found in main .htt after purge!"
    );
    assert!(
        contains_subslice(&main_after, keep_payload),
        "unrelated kept payload should remain in main .htt"
    );

    // STRICT BYTE-ABSENCE ASSERTION on EVERY history sidecar (both raw and decompressed!)
    let (raw_sc_after, decomp_sc_after) = read_all_sidecar_raw_and_decompressed(&path);
    for needle in [
        secret_payload.as_slice(),
        b"GDPR_SECRET_V2_UPDATED_PAYLOAD".as_slice(),
        secret_meta_val.as_bytes(),
        b"/users/alice/profile".as_slice(),
    ] {
        assert!(
            !contains_subslice(&raw_sc_after, needle),
            "erased bytes found in raw sidecar"
        );
        assert!(
            !contains_subslice(&decomp_sc_after, needle),
            "erased bytes found in decompressed sidecar!"
        );
    }

    // History remains readable, complete (even though seq 1 belonged to alice!),
    // epochs survive, and bob's state at e1 & e2 is intact.
    let hist = HoronHistory::open(&path).unwrap();
    assert!(hist.is_complete(), "history should stay complete after purging seq 1");
    assert_eq!(hist.epochs().len(), 2);
    let view_e1 = hist.as_of(e1).unwrap();
    assert!(view_e1.get("/users/alice/profile").is_none());
    assert_eq!(view_e1.get("/users/bob/profile").unwrap().data, keep_payload);
    let view_e2 = hist.as_of(e2).unwrap();
    assert!(view_e2.get("/users/alice/profile").is_none());
    assert_eq!(view_e2.get("/users/bob/profile").unwrap().data, keep_payload);
}

#[test]
fn purge_works_after_logical_remove_and_purge_prefix_erases_subtree() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prefix_erasure.htt");

    let cfg = HoronConfig {
        compression: false,
        history_retention: HistoryRetention::Archive,
        durability: DurabilityMode::Relaxed,
        ..Default::default()
    };

    let gf = Horon::open_with_config(&path, cfg).unwrap();
    gf.put("/tenant_a/doc1", b"TENANT_A_SECRET_1").unwrap();
    gf.put("/tenant_a/sub/doc2", b"TENANT_A_SECRET_2").unwrap();
    gf.put("/tenant_b/doc1", b"TENANT_B_SAFE").unwrap();
    gf.compact().unwrap();

    // Logically remove doc1 first — its bytes are still in .h000001 and WAL!
    gf.remove("/tenant_a/doc1").unwrap();
    assert!(!gf.exists("/tenant_a/doc1"));

    // Now purge the entire /tenant_a subtree (including already-removed doc1!)
    let report = gf.purge_prefix("/tenant_a").unwrap();
    assert!(report.removed_live >= 2); // /tenant_a, /tenant_a/sub, /tenant_a/sub/doc2
    assert!(report.scrubbed_segments >= 1);
    gf.close().unwrap();

    let main_bytes = fs::read(&path).unwrap();
    let (_raw_sc, decomp_sc) = read_all_sidecar_raw_and_decompressed(&path);
    for secret in [b"TENANT_A_SECRET_1".as_slice(), b"TENANT_A_SECRET_2".as_slice()] {
        assert!(!contains_subslice(&main_bytes, secret));
        assert!(!contains_subslice(&decomp_sc, secret));
    }
    assert!(contains_subslice(&main_bytes, b"TENANT_B_SAFE"));
}

// ===========================================================================
// F30: Cross-process write lock handoff & short write sessions
// ===========================================================================

#[test]
fn default_lock_timeout_fails_fast_while_configured_timeout_waits_for_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("handoff.htt");

    // Seed file
    Horon::with_write_session(
        &path,
        HoronConfig {
            durability: DurabilityMode::Relaxed,
            ..Default::default()
        },
        |gf| {
            gf.put("/seed", b"v0")?;
            Ok(())
        },
    )
    .unwrap();

    // Hold lock in writer 1
    let w1 = Horon::open(&path).unwrap();

    // Default config (lock_timeout: None) fails immediately with Locked.
    let err = Horon::open(&path).err().expect("default open should fail while locked");
    assert!(matches!(err, HoronError::Locked(_)));

    // Short timeout expires cleanly with Locked.
    let t0 = Instant::now();
    let err = Horon::open_with_config(
        &path,
        HoronConfig {
            lock_timeout: Some(Duration::from_millis(40)),
            ..Default::default()
        },
    )
    .err()
    .expect("short timeout should expire while w1 holds lock");
    assert!(matches!(err, HoronError::Locked(_)));
    assert!(t0.elapsed() >= Duration::from_millis(35));

    // Spawn writer 2 with generous timeout; release writer 1 (with compaction!)
    // after 60ms so writer 2 ALSO exercises the post-compaction inode-change retry!
    let path2 = path.clone();
    let handle = thread::spawn(move || {
        Horon::with_write_session(
            &path2,
            HoronConfig {
                lock_timeout: Some(Duration::from_secs(3)),
                durability: DurabilityMode::Relaxed,
                ..Default::default()
            },
            |gf| {
                // Must see writer 1's write + compaction!
                assert_eq!(gf.get("/from_w1")?, b"hello_from_w1");
                gf.put("/from_w2", b"hello_from_w2")?;
                Ok(())
            },
        )
    });

    thread::sleep(Duration::from_millis(60));
    w1.put("/from_w1", b"hello_from_w1").unwrap();
    w1.compact().unwrap(); // Atomically swaps inode on disk while w2 is waiting!
    w1.close().unwrap();

    handle.join().unwrap().unwrap();

    // Final verification: both writers' keys persisted cleanly!
    let verify = Horon::open(&path).unwrap();
    assert_eq!(verify.get("/seed").unwrap(), b"v0");
    assert_eq!(verify.get("/from_w1").unwrap(), b"hello_from_w1");
    assert_eq!(verify.get("/from_w2").unwrap(), b"hello_from_w2");
}

#[test]
fn multiple_concurrent_write_sessions_serialize_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("contended.htt");

    let n_threads = 6;
    let writes_per_thread = 5;
    let barrier = Arc::new(Barrier::new(n_threads));

    let mut handles = Vec::new();
    for tid in 0..n_threads {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..writes_per_thread {
                Horon::with_write_session(
                    &p,
                    HoronConfig {
                        lock_timeout: Some(Duration::from_secs(10)),
                        durability: DurabilityMode::Relaxed,
                        ..Default::default()
                    },
                    |gf| {
                        let key = format!("/worker_{}/item_{}", tid, i);
                        let val = format!("payload_{}_{}", tid, i);
                        gf.put(&key, val.as_bytes())?;
                        if i == 2 {
                            gf.compact()?;
                        }
                        Ok(())
                    },
                )
                .unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let gf = Horon::open(&path).unwrap();
    for tid in 0..n_threads {
        for i in 0..writes_per_thread {
            let key = format!("/worker_{}/item_{}", tid, i);
            let expected = format!("payload_{}_{}", tid, i);
            assert_eq!(gf.get(&key).unwrap(), expected.as_bytes());
        }
    }
}
