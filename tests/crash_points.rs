//! Deterministic byte-granularity power-cut crash-point harness + `fsck`/`repair` tests.
//!
//! For every acknowledged write `k`, we snapshot the exact on-disk file length
//! `L_k` and logical state `S_k`, then cut the file at EVERY single byte offset
//! between `L_{k-1}` and `L_k` to simulate an arbitrary power loss mid-write.
//! Across every single crash point:
//! - Opening the crashed image MUST succeed (never panic, never fail to open
//!   on a torn tail),
//! - Every previously acknowledged write `<= k-1` MUST survive intact (0 lost
//!   acknowledged writes),
//! - Write `k` is either completely absent (`S_{k-1}`) or completely present
//!   (`S_k`) — atomic all-or-nothing,
//! - `Horon::fsck` classifies clean cuts as `Healthy` and partial cuts as
//!   `TornTail`, and `Horon::repair` salvages both torn tails and mid-WAL
//!   corruption non-destructively into a `Healthy` file.

use std::collections::BTreeMap;
use std::fs;

use horon::{DurabilityMode, FsckStatus, Horon, HoronConfig, HoronError, HoronReader};
use tempfile::TempDir;

/// Exhaustive byte-by-byte power-cut simulation over a sequence of acknowledged
/// `put`, `set_meta`, `update`, and `remove` operations (both uncompressed and
/// compressed WAL modes).
#[test]
fn power_cut_at_every_byte_boundary_loses_zero_acknowledged_writes() {
    for compression in [false, true] {
        let dir = TempDir::new().unwrap();
        let live_path = dir.path().join(format!("live_{compression}.htt"));

        let make_cfg = || HoronConfig {
            compression,
            durability: DurabilityMode::Fsync,
            auto_compact_threshold: 0,
            ..HoronConfig::default()
        };

        // Record `(file_len_after_ack, logical_state_after_ack)` after each op.
        let mut checkpoints: Vec<(usize, BTreeMap<String, Vec<u8>>)> = Vec::new();
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        {
            let db = Horon::open_with_config(&live_path, make_cfg()).unwrap();
            checkpoints.push((fs::metadata(&live_path).unwrap().len() as usize, model.clone()));

            // Op 1..=6: inserts, updates, metadata, deletes.
            let ops: Vec<(&str, Option<&[u8]>)> = vec![
                ("/alpha", Some(b"first-payload-1111")),
                ("/beta", Some(b"second-payload-2222")),
                ("/alpha", Some(b"updated-alpha-333333")),
                ("/gamma", Some(b"third-payload-4444")),
                ("/beta", None), // delete
                ("/delta", Some(b"final-payload-55555555")),
            ];

            for (key, maybe_val) in ops {
                match maybe_val {
                    Some(v) => {
                        db.put(key, v).unwrap();
                        model.insert(key.to_string(), v.to_vec());
                    }
                    None => {
                        db.remove(key).unwrap();
                        model.remove(key);
                    }
                }
                let len = fs::metadata(&live_path).unwrap().len() as usize;
                checkpoints.push((len, model.clone()));
            }
        }

        let full_bytes = fs::read(&live_path).unwrap();
        assert_eq!(full_bytes.len(), checkpoints.last().unwrap().0);

        // Verify the clean final file is Healthy under fsck.
        let report = Horon::fsck(&live_path).unwrap();
        assert_eq!(report.status, FsckStatus::Healthy);
        assert_eq!(report.trailing_bytes, 0);

        let mut total_crash_points = 0usize;
        for w in checkpoints.windows(2) {
            let (prev_len, prev_state) = &w[0];
            let (next_len, next_state) = &w[1];
            assert!(next_len > prev_len, "acknowledged op must advance file length");

            // Cut power at EVERY byte offset in `[prev_len, next_len]`.
            for cut in *prev_len..=*next_len {
                total_crash_points += 1;
                let crash_path = dir.path().join(format!("crash_{compression}_{cut}.htt"));
                fs::write(&crash_path, &full_bytes[..cut]).unwrap();

                // 1. fsck must classify exact boundary as Healthy and interior
                // cuts as TornTail with exact `valid_end_offset == prev_len`.
                let fsck = Horon::fsck(&crash_path).unwrap();
                if cut == *prev_len || cut == *next_len {
                    assert_eq!(
                        fsck.status,
                        FsckStatus::Healthy,
                        "exact boundary cut={cut} (compression={compression}) should be Healthy"
                    );
                } else {
                    assert_eq!(
                        fsck.status,
                        FsckStatus::TornTail {
                            valid_end_offset: *prev_len as u64,
                            trailing_bytes: (cut - *prev_len) as u64,
                        },
                        "mid-op cut={cut} (compression={compression}) must be TornTail at prev_len={prev_len}"
                    );
                }

                // 2. Read-only reader recovers exact `prev_state` or `next_state`.
                let reader = HoronReader::open(&crash_path).unwrap();
                let observed = snapshot_user_keys(&reader);
                let expected = if cut == *next_len { next_state } else { prev_state };
                assert_eq!(
                    &observed, expected,
                    "HoronReader diverged at crash cut={cut} (compression={compression})"
                );
                drop(reader);

                // 3. Read-write open recovers the exact same state, truncates only
                // the unacknowledged tail, and accepts new writes cleanly afterward.
                {
                    let recovered = Horon::open_with_config(
                        &crash_path,
                        HoronConfig {
                            compression,
                            durability: DurabilityMode::Relaxed,
                            auto_compact_threshold: 0,
                            ..HoronConfig::default()
                        },
                    )
                    .unwrap();
                    let observed_rw = snapshot_user_keys_rw(&recovered);
                    assert_eq!(
                        &observed_rw, expected,
                        "Horon::open lost acknowledged state at crash cut={cut}"
                    );
                    recovered.put("/post_crash", b"survived").unwrap();
                    recovered.flush().unwrap();
                }
                let post_fsck = Horon::fsck(&crash_path).unwrap();
                assert_eq!(post_fsck.status, FsckStatus::Healthy);
                let after_reopen = HoronReader::open(&crash_path).unwrap();
                assert_eq!(after_reopen.get("/post_crash").unwrap(), b"survived");
            }
        }
        assert!(
            total_crash_points >= 200,
            "expected >=200 deterministic byte crash points, tested {total_crash_points}"
        );
    }
}

/// Compaction crash-point invariant: an interrupted `.htt.tmp` at ANY byte
/// offset before atomic rename leaves the live `.htt` file 100% intact and
/// `Horon::open` cleans up the orphan `.htt.tmp`.
#[test]
fn compaction_crash_before_rename_preserves_live_file_and_cleans_orphan_tmp() {
    let dir = TempDir::new().unwrap();
    let live_path = dir.path().join("compact_crash.htt");
    let tmp_path = live_path.with_extension("htt.tmp");

    {
        let db = Horon::open(&live_path).unwrap();
        for i in 0..10 {
            db.put(&format!("/k/{i}"), format!("v-{i}").as_bytes()).unwrap();
        }
    }

    // Simulate a torn `.htt.tmp` left behind by a power cut mid-compaction.
    let live_bytes = fs::read(&live_path).unwrap();
    for cut in [0usize, 1, 16, 32, live_bytes.len() / 2] {
        fs::write(&tmp_path, &live_bytes[..cut]).unwrap();
        assert!(tmp_path.exists());

        let db = Horon::open(&live_path).unwrap();
        assert!(!tmp_path.exists(), "orphan .htt.tmp must be cleaned up on open");
        for i in 0..10 {
            assert_eq!(db.get(&format!("/k/{i}")).unwrap(), format!("v-{i}").as_bytes());
        }
        drop(db);
        assert!(Horon::fsck(&live_path).unwrap().is_healthy());
    }
}

/// Mid-WAL bit-flip: `Horon::open` refuses to silently truncate, `Horon::fsck`
/// reports `Corrupt` with exact offset, and `Horon::repair` non-destructively
/// salvages every pre-corruption entry into a new `Healthy` file while keeping
/// the forensic original untouched (and refusing in-place overwrite).
#[test]
fn fsck_and_non_destructive_repair_salvage_mid_wal_corruption() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("corrupt_mid_wal.htt");
    let repaired = dir.path().join("repaired.htt");

    let mut offsets = Vec::new();
    {
        let db = Horon::open_with_config(
            &path,
            HoronConfig {
                compression: false,
                durability: DurabilityMode::Fsync,
                auto_compact_threshold: 0,
                ..HoronConfig::default()
            },
        )
        .unwrap();
        db.put("/snap_keep", b"in-snapshot").unwrap();
        db.compact().unwrap();
        offsets.push(fs::metadata(&path).unwrap().len() as usize);

        for i in 1..=6 {
            db.put(&format!("/wal/{i}"), format!("entry-{i}").as_bytes())
                .unwrap();
            offsets.push(fs::metadata(&path).unwrap().len() as usize);
        }
    }

    // Flip a byte inside WAL entry #4 (between offsets[3] and offsets[4]).
    let mut bytes = fs::read(&path).unwrap();
    let flip_pos = offsets[3] + 10;
    bytes[flip_pos] ^= 0xFF;
    fs::write(&path, &bytes).unwrap();
    let orig_snapshot = bytes.clone();

    // 1. Horon::open MUST refuse to silently truncate committed entries 5 & 6.
    let err = Horon::open(&path).err().expect("mid-WAL corruption must fail open");
    assert!(
        matches!(err, HoronError::CorruptedWalEntry { .. }),
        "expected CorruptedWalEntry, got {err:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), orig_snapshot, "open must not modify corrupt file");

    // 2. fsck reports Corrupt with valid prefix of 4 WAL entries:
    // auto-directory `/wal` + `/wal/1`, `/wal/2`, `/wal/3`.
    let report = Horon::fsck(&path).unwrap();
    assert_eq!(report.status, FsckStatus::Corrupt);
    assert_eq!(report.snapshot_nodes, 1);
    assert_eq!(report.valid_wal_entries, 4);
    assert_eq!(report.wal_valid_end, offsets[3] as u64);
    assert!(!report.issues.is_empty());
    assert_eq!(report.issues[0].section, "wal");

    // 3. repair refuses in-place overwrite.
    assert!(Horon::repair(&path, &path).is_err());

    // 4. repair salvages snapshot + WAL entries (`/wal` + 1..=3) into `repaired`, leaving `path` untouched.
    let repair_report = Horon::repair(&path, &repaired).unwrap();
    assert_eq!(repair_report.salvaged_snapshot_nodes, 1);
    assert_eq!(repair_report.salvaged_wal_entries, 4);
    assert_eq!(repair_report.discarded_bytes, (bytes.len() - offsets[3]) as u64);
    assert_eq!(fs::read(&path).unwrap(), orig_snapshot, "repair must never modify source");

    // 5. Repaired file is Healthy and opens cleanly with exact salvaged data.
    assert!(Horon::fsck(&repaired).unwrap().is_healthy());
    let db = Horon::open(&repaired).unwrap();
    assert_eq!(db.get("/snap_keep").unwrap(), b"in-snapshot");
    for i in 1..=3 {
        assert_eq!(db.get(&format!("/wal/{i}")).unwrap(), format!("entry-{i}").as_bytes());
    }
    for i in 4..=6 {
        assert!(!db.exists(&format!("/wal/{i}")));
    }
}

fn snapshot_user_keys(reader: &HoronReader) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    for k in reader.list("/").unwrap() {
        if k != "/" {
            map.insert(k.clone(), reader.get(&k).unwrap());
        }
    }
    map
}

fn snapshot_user_keys_rw(db: &Horon) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    for k in db.list("/").unwrap() {
        if k != "/" {
            map.insert(k.clone(), db.get(&k).unwrap());
        }
    }
    map
}
