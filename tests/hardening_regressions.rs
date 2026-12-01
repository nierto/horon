//! Regression tests for hardening fixes.
//!
//! Each test pins a verified silent-data-loss bug: torn WAL tails swallowing
//! post-recovery writes, write-side length wraps corrupting the log, and
//! partial-mode compaction resurrecting deletes. Every one of them lost data
//! without reporting an error, which is why they get dedicated tests rather
//! than living inside a broader suite.

use std::io::Write;
use std::path::PathBuf;

use horon::{Horon, HoronConfig};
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

/// recovery must TRUNCATE the torn WAL tail. Without truncation,
/// writes made after a recovery land behind the garbage and the next open
/// (which stops scanning at the garbage) silently loses fsync-acked data.
#[test]
fn recovery_truncates_torn_tail_so_new_writes_survive() {
    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        gf.put("/a", b"1").unwrap();
        gf.put("/b", b"2").unwrap();
        gf.put("/c", b"3").unwrap();
        gf.flush().unwrap();
    }
    // Simulate a crash mid-append: garbage bytes at the tail.
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x99]).unwrap();
    }
    // Recover, then write MORE data (fsync-acked).
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        assert_eq!(gf.len(), 3, "recovery should keep the 3 committed entries");
        gf.put("/d", b"4").unwrap();
        gf.flush().unwrap();
    }
    // The post-recovery write must survive the next open.
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    assert_eq!(
        gf.get("/d").unwrap(),
        b"4".to_vec(),
        "post-recovery write was lost — torn tail not truncated"
    );
    assert_eq!(gf.len(), 4);
}

/// oversized keys/data must be rejected at the write path — a key
/// longer than the u16 length field silently wrapped at serialization time,
/// corrupting the WAL and destroying the committed entries behind it.
#[test]
fn oversized_writes_rejected_before_corrupting_the_log() {
    let path = temp_path();
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    gf.put("/ok", b"fine").unwrap();

    let huge_key = format!("/{}", "k".repeat(70_000));
    assert!(gf.put(&huge_key, b"x").is_err(), "70k-byte key must be rejected");

    let huge_meta = "v".repeat(70_000);
    assert!(
        gf.set_meta("/ok", "m", &huge_meta).is_err(),
        "70k-byte metadata value must be rejected"
    );

    gf.put("/after", b"still fine").unwrap();
    gf.flush().unwrap();
    drop(gf);

    // Everything committed around the rejected writes survives reopen.
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    assert_eq!(gf.get("/ok").unwrap(), b"fine".to_vec());
    assert_eq!(gf.get("/after").unwrap(), b"still fine".to_vec());
    assert!(gf.get(&huge_key).is_err());
}

/// a delete issued while a partial-mode compaction is folding the
/// snapshot must stay deleted — clearing all tombstones resurrected it.
#[test]
fn partial_mode_delete_survives_compaction() {
    let path = temp_path();
    let config = || HoronConfig {
        compression: false,
        partial_reads: true,
        auto_compact_threshold: 0,
        ..Default::default()
    };
    // Build a file whose entries are snapshot-resident.
    {
        let gf = Horon::open_with_config(&path, config()).unwrap();
        gf.put("/keep", b"k").unwrap();
        gf.put("/gone", b"g").unwrap();
        gf.compact().unwrap();
    }
    // Reopen in partial mode: delete a snapshot-resident key, then compact.
    // (Single-threaded stand-in for the concurrent interleaving: the
    // tombstone exists while compaction merges the snapshot.)
    {
        let gf = Horon::open_with_config(&path, config()).unwrap();
        gf.remove("/gone").unwrap();
        assert!(gf.get("/gone").is_err(), "deleted before compaction");
        gf.compact().unwrap();
        assert!(
            gf.get("/gone").is_err(),
            "compaction resurrected a deleted key (tombstones cleared)"
        );
        assert_eq!(gf.get("/keep").unwrap(), b"k".to_vec());
    }
    // And it stays gone across reopen.
    let gf = Horon::open_with_config(&path, config()).unwrap();
    assert!(gf.get("/gone").is_err());
    assert_eq!(gf.get("/keep").unwrap(), b"k".to_vec());
}

/// A `put_data_only` node must survive `compact()` + reopen.
///
/// Data-only inserts skip the geometric path, so they never reserve a slot in
/// their parent's sibling sequence. Reopening without `lazy_geometry` replays
/// every node through the full geometric path, where the data-only node is
/// assigned an index from the parent's counter — which could be an index some
/// sibling had already recorded in `_child_index`. Both quantized to the same
/// point, the insert was refused as a signature collision, and the whole file
/// failed to open with `Failed to add node to tensor network`: the data was
/// written, acknowledged, compacted, and then unreachable.
///
/// Placement now probes past an occupied slot instead of refusing.
#[test]
fn data_only_node_survives_compaction_and_reopen() {
    let path = temp_path();

    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        // Geometric siblings first: these record `_child_index` values.
        for i in 0..20 {
            gf.put(&format!("/catalog/course/c{i}"), b"geo").unwrap();
        }
        // A data-only node whose ancestor (/catalog/_meta) is created by the
        // data-only path and so never reserves a sibling slot under /catalog.
        gf.put_data_only("/catalog/_meta/epochs", b"payload").unwrap();
        gf.set_meta("/catalog/_meta/epochs", "kind", "index").unwrap();
        gf.compact().unwrap();
    }

    // The reopen that used to fail outright.
    let gf = Horon::open_with_config(&path, plain_config())
        .expect("a file containing a data-only node must reopen");

    // Reopening is not enough — the data has to still be there and correct.
    assert_eq!(gf.get("/catalog/_meta/epochs").unwrap(), b"payload".to_vec());
    assert_eq!(
        gf.get_meta("/catalog/_meta/epochs").unwrap().get("kind").map(String::as_str),
        Some("index"),
        "metadata on the data-only node must survive"
    );
    for i in 0..20 {
        assert_eq!(
            gf.get(&format!("/catalog/course/c{i}")).unwrap(),
            b"geo".to_vec(),
            "geometric siblings must be unharmed by the probe"
        );
    }
}

/// The same file must reopen repeatedly, not just once: an incremental
/// pipeline opens, writes, compacts and closes on every run.
#[test]
fn data_only_node_survives_repeated_reopen_cycles() {
    let path = temp_path();

    for round in 0..4 {
        let gf = Horon::open_with_config(&path, plain_config())
            .unwrap_or_else(|e| panic!("round {round} failed to open: {e:?}"));
        gf.put(&format!("/catalog/course/c{round}"), b"geo").unwrap();
        gf.put_data_only("/catalog/_meta/epochs", format!("round-{round}").as_bytes())
            .unwrap();
        gf.compact().unwrap();
    }

    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    assert_eq!(gf.get("/catalog/_meta/epochs").unwrap(), b"round-3".to_vec());
    for round in 0..4 {
        assert_eq!(gf.get(&format!("/catalog/course/c{round}")).unwrap(), b"geo".to_vec());
    }
}

/// Deleting a snapshot-resident key in partial mode and then calling
/// `set_meta`, `set_semantic`, `clear_semantic`, or `embed` on it must fail
/// with NotFound rather than promoting (resurrecting) the deleted node from
/// the mmap. Re-inserting it afterwards must also start clean without
/// resurrecting old metadata/semantics.
#[test]
fn partial_mode_mutations_do_not_resurrect_tombstoned_snapshot_key() {
    use g_math::fixed_point::Q64_64 as FixedPoint;

    let path = temp_path();
    let cfg = || HoronConfig {
        compression: false,
        semantic_dims: 18,
        partial_reads: true,
        auto_compact_threshold: 0,
        ..Default::default()
    };
    let mut coords = vec![0u8; 18 * 16];
    coords[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_int(3).raw().to_le_bytes());

    {
        let gf = Horon::open_with_config(&path, cfg()).unwrap();
        gf.put("/victim", b"old").unwrap();
        gf.set_meta("/victim", "tag", "stale").unwrap();
        gf.set_semantic("/victim", coords.clone()).unwrap();
        gf.compact().unwrap();
    }

    let gf = Horon::open_with_config(&path, cfg()).unwrap();
    gf.remove("/victim").unwrap();
    assert!(!gf.exists("/victim"));

    assert!(gf.set_meta("/victim", "x", "y").is_err(), "set_meta resurrected tombstoned key");
    assert!(gf.set_semantic("/victim", coords).is_err(), "set_semantic resurrected tombstoned key");
    assert!(gf.clear_semantic("/victim").is_err(), "clear_semantic resurrected tombstoned key");
    assert!(gf.embed("/victim").is_err(), "embed resurrected tombstoned key");
    assert!(!gf.exists("/victim"), "key must remain deleted");

    // Re-inserting after delete must start clean without old metadata/semantics.
    gf.put("/victim", b"fresh").unwrap();
    assert_eq!(gf.get("/victim").unwrap(), b"fresh");
    assert!(gf.get_meta("/victim").unwrap().is_empty(), "stale metadata resurrected on re-insert");
    assert!(gf.get_semantic("/victim").unwrap().is_empty(), "stale semantics resurrected on re-insert");
}

/// `clear_semantic` writes an all-zero WAL tail. Replaying that WAL entry in
/// partial mode (`Horon` partial_reads AND `HoronReader::open_partial`) must
/// restore "not set" instead of placing the node at the origin `[0, 0, ...]`.
#[test]
fn partial_mode_wal_replay_respects_clear_semantic_zero_tail() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::HoronReader;

    let path = temp_path();
    let cfg = |partial| HoronConfig {
        compression: false,
        semantic_dims: 18,
        partial_reads: partial,
        auto_compact_threshold: 0,
        ..Default::default()
    };
    let mut coords = vec![0u8; 18 * 16];
    coords[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_int(1).raw().to_le_bytes());

    {
        let gf = Horon::open_with_config(&path, cfg(false)).unwrap();
        gf.put("/n", b"v").unwrap();
        gf.set_semantic("/n", coords.clone()).unwrap();
        gf.compact().unwrap();
        // Clear in the WAL (uncompacted).
        gf.clear_semantic("/n").unwrap();
        gf.flush().unwrap();
    }

    // Both partial reader and partial writer must see unset semantics.
    let r = HoronReader::open_partial(&path).unwrap();
    assert!(r.get_semantic("/n").unwrap().is_empty(), "partial reader saw origin instead of unset");
    assert!(r.nearest_semantic(&coords, 5, 16..18).unwrap().is_empty());
    drop(r);

    let gf = Horon::open_with_config(&path, cfg(true)).unwrap();
    assert!(gf.get_semantic("/n").unwrap().is_empty(), "partial writer saw origin instead of unset");
    assert!(gf.nearest_semantic(&coords, 5, 16..18).unwrap().is_empty());
}

/// `HoronHistory` must respect `clear_semantic` (all-zero tail = unset),
/// update metadata in place without duplicates, and report `is_complete() == false`
/// after a compaction with `HistoryRetention::Off`.
#[test]
fn history_handles_clear_semantic_meta_updates_and_incomplete_empty_wal() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::{DurabilityMode, HistoryRetention, HoronHistory};

    // 1. clear_semantic + SetMeta deduplication in archived history
    let path1 = temp_path();
    {
        let gf = Horon::open_with_config(
            &path1,
            HoronConfig {
                semantic_dims: 18,
                auto_compact_threshold: 0,
                durability: DurabilityMode::Relaxed,
                history_retention: HistoryRetention::Archive,
                ..Default::default()
            },
        )
        .unwrap();
        let mut c = vec![0u8; 18 * 16];
        c[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_int(2).raw().to_le_bytes());
        gf.put("/k", b"v").unwrap();
        gf.set_meta("/k", "stage", "alpha").unwrap();
        gf.set_semantic("/k", c).unwrap();
        gf.seal_epoch().unwrap(); // e1: placed

        gf.set_meta("/k", "stage", "beta").unwrap();
        gf.clear_semantic("/k").unwrap();
        gf.seal_epoch().unwrap(); // e2: cleared
        gf.flush().unwrap();
    }
    let h1 = HoronHistory::open(&path1).unwrap();
    assert!(h1.is_complete());
    let traj = h1.trajectory("/k", &(16..18));
    assert_eq!(traj.len(), 1, "cleared epoch 2 must be omitted from trajectory");
    assert_eq!(traj[0].0, 1);
    let s2 = h1.as_of(2).unwrap();
    let node = s2.get("/k").unwrap();
    assert!(node.semantic.is_empty(), "cleared semantic must be empty in as_of(2)");
    let stage_entries: Vec<_> = node.metadata.iter().filter(|(k, _)| k == "stage").collect();
    assert_eq!(stage_entries, vec![&("stage".to_string(), "beta".to_string())]);

    // 2. Compacted with HistoryRetention::Off and empty WAL => incomplete!
    let path2 = temp_path();
    {
        let gf = Horon::open_with_config(
            &path2,
            HoronConfig {
                auto_compact_threshold: 0,
                history_retention: HistoryRetention::Off,
                ..Default::default()
            },
        )
        .unwrap();
        gf.put("/a", b"1").unwrap();
        gf.compact().unwrap();
    }
    let h2 = HoronHistory::open(&path2).unwrap();
    assert!(
        !h2.is_complete(),
        "compacted file with HistoryRetention::Off and empty WAL must report incomplete"
    );
}

/// `HoronReader::is_empty()` in `ReaderMode::Partial` must count snapshot-
/// resident entries, not just the WAL overlay.
#[test]
fn partial_reader_is_empty_reflects_snapshot() {
    use horon::HoronReader;

    let path = temp_path();
    {
        let gf = Horon::open_with_config(&path, plain_config()).unwrap();
        gf.put("/only_in_snapshot", b"v").unwrap();
        gf.compact().unwrap();
    }
    let r = HoronReader::open_partial(&path).unwrap();
    assert_eq!(r.len(), 1);
    assert!(!r.is_empty(), "partial reader reported is_empty() == true with 1 snapshot node");
}

/// `HoronReader::refresh()` resumes incrementally from the last validated WAL
/// offset AND detects exact-sequence compaction (`wal_base_seq == next_seq`)
/// so pinned pre-compaction inodes are released.
#[test]
fn reader_refresh_incremental_and_exact_seq_compaction() {
    use horon::{HoronReader, RefreshOutcome};

    let path = temp_path();
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    gf.put("/a", b"1").unwrap();
    gf.flush().unwrap();

    let mut full = HoronReader::open(&path).unwrap();
    let mut part = HoronReader::open_partial(&path).unwrap();
    assert_eq!(full.refresh().unwrap(), RefreshOutcome::UpToDate);
    assert_eq!(part.refresh().unwrap(), RefreshOutcome::UpToDate);

    // Append more WAL entries -> incremental Applied
    gf.put("/b", b"2").unwrap();
    gf.put("/c", b"3").unwrap();
    gf.flush().unwrap();
    assert_eq!(full.refresh().unwrap(), RefreshOutcome::Applied(2));
    assert_eq!(part.refresh().unwrap(), RefreshOutcome::Applied(2));
    assert_eq!(full.get("/c").unwrap(), b"3");
    assert_eq!(part.get("/c").unwrap(), b"3");

    // Exact-seq compaction: NO new writes before compact(), so wal_base_seq == reader.next_seq.
    gf.compact().unwrap();
    assert_eq!(
        part.refresh().unwrap(),
        RefreshOutcome::Reloaded,
        "partial reader must reload on exact-seq compaction to release old inode"
    );
    assert_eq!(full.refresh().unwrap(), RefreshOutcome::Reloaded);
    assert_eq!(part.get("/c").unwrap(), b"3");
    assert!(!part.is_empty());
}

/// Reserved `_`-prefixed metadata keys belong to the `.htt` format and must
/// be rejected on user `set_meta()` calls (`docs/HTT_FORMAT.md` §3).
#[test]
fn reserved_underscore_metadata_keys_rejected() {
    let path = temp_path();
    let gf = Horon::open_with_config(&path, plain_config()).unwrap();
    gf.put("/node", b"v").unwrap();
    assert!(gf.set_meta("/node", "_child_index", "999").is_err());
    assert!(gf.set_meta("/node", "_internal", "x").is_err());
    gf.set_meta("/node", "user_key", "ok").unwrap();
    assert_eq!(gf.get_meta("/node").unwrap().get("user_key").map(String::as_str), Some("ok"));
}

/// GACL must check read access on the anchor key of `neighbors`,
/// `neighbors_semantic`, and `find_within`.
#[test]
fn gacl_checks_anchor_read_access_on_neighborhood_queries() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::gacl::{AccessBand, Credentials, NodeAccessBands};

    let path = temp_path();
    let gf = Horon::open_with_config(
        &path,
        HoronConfig {
            semantic_dims: 20,
            compression: false,
            auto_compact_threshold: 0,
            gacl: true,
            ..Default::default()
        },
    )
    .unwrap();
    gf.put("/public", b"p").unwrap();
    gf.put("/secret", b"s").unwrap();
    let bands = NodeAccessBands {
        read: AccessBand::new(FixedPoint::from_str("0.8"), FixedPoint::from_int(1)),
        ..NodeAccessBands::public()
    };
    let mut coords = bands.to_semantic_bytes(20);
    coords[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_int(1).raw().to_le_bytes());
    gf.set_semantic("/secret", coords).unwrap();

    gf.set_credentials(Credentials {
        read: FixedPoint::from_str("0.2"),
        write: FixedPoint::from_int(1),
        exec: FixedPoint::from_int(1),
        domain: FixedPoint::from_int(1),
        classification: FixedPoint::from_int(1),
        identity: FixedPoint::from_int(1),
    });

    assert!(gf.neighbors("/secret", 2).is_err());
    assert!(gf.neighbors_semantic("/secret", 2, 16..18).is_err());
    assert!(gf.find_within("/secret", FixedPoint::from_int(5)).is_err());
}

/// Concurrent writes to the exact same new key must serialize in the same
/// order in memory and in the WAL so reopening reproduces the in-memory winner.
#[test]
fn concurrent_upserts_same_key_stay_consistent_across_reopen() {
    use std::sync::Arc;

    let path = temp_path();
    let in_mem_winner = {
        let gf = Arc::new(
            Horon::open_with_config(
                &path,
                HoronConfig {
                    compression: false,
                    auto_compact_threshold: 0,
                    durability: horon::DurabilityMode::Relaxed,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut handles = Vec::new();
        for t in 0..4 {
            let gf = Arc::clone(&gf);
            handles.push(std::thread::spawn(move || {
                for i in 0..25 {
                    gf.put("/contended", format!("t{t}-{i}").as_bytes()).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        gf.flush().unwrap();
        gf.get("/contended").unwrap()
    };

    let reopened = Horon::open_with_config(&path, plain_config()).unwrap();
    assert_eq!(
        reopened.get("/contended").unwrap(),
        in_mem_winner,
        "WAL replay diverged from in-memory winner under concurrent upserts"
    );
}

/// Full-mode WAL replay must honor non-zero `semantic_coords` carried on an
/// `OP_INSERT` record (matching partial mode and `HTT_FORMAT.md` §4/§7).
#[test]
fn full_mode_wal_replay_preserves_semantic_coords_on_insert() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::format::OP_INSERT;
    use horon::quant::SemLayout;
    use horon::snapshot::NodeEntry;
    use horon::wal::{WalEntry, WalPayload};

    let path = temp_path();
    let cfg = || HoronConfig {
        compression: false,
        semantic_dims: 18,
        auto_compact_threshold: 0,
        ..Default::default()
    };
    {
        let gf = Horon::open_with_config(&path, cfg()).unwrap();
        gf.flush().unwrap();
    }

    let mut coords = vec![0u8; 18 * 16];
    coords[16 * 16..17 * 16].copy_from_slice(&FixedPoint::from_int(7).raw().to_le_bytes());

    let entry = WalEntry {
        seq: 1,
        op: OP_INSERT,
        key: "/ext".to_string(),
        payload: WalPayload::Insert(NodeEntry {
            key: "/ext".to_string(),
            data: b"payload".to_vec(),
            metadata: vec![],
            semantic_coords: coords.clone(),
        }),
    };
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        entry.write_to(&mut f, &SemLayout::plain(18)).unwrap();
    }

    let gf = Horon::open_with_config(&path, cfg()).unwrap();
    assert_eq!(gf.get_semantic("/ext").unwrap(), coords);
}

/// Unnormalized keys (`"a//b/"` vs `"/a/b"`) must resolve identically in
/// partial mode and across reopen.
#[test]
fn key_normalization_consistent_in_partial_mode() {
    let path = temp_path();
    let cfg = || HoronConfig {
        compression: false,
        partial_reads: true,
        auto_compact_threshold: 0,
        ..Default::default()
    };
    {
        let gf = Horon::open_with_config(&path, cfg()).unwrap();
        gf.put("a//b/", b"v1").unwrap();
        gf.compact().unwrap();
    }
    let gf = Horon::open_with_config(&path, cfg()).unwrap();
    assert_eq!(gf.get("/a/b").unwrap(), b"v1");
    assert_eq!(gf.get("a//b/").unwrap(), b"v1");
    gf.remove("a/b/").unwrap();
    assert!(!gf.exists("/a/b"));
}

/// `find_outliers` must error cleanly in `partial_reads` mode rather than
/// silently returning empty results over an empty overlay store, and
/// `HoronReader::open_lazy` must read unlocked alongside a live writer.
#[test]
fn partial_find_outliers_errors_and_open_lazy_reads_unlocked() {
    use g_math::fixed_point::Q64_64 as FixedPoint;
    use horon::HoronReader;

    let path = temp_path();
    let gf = Horon::open_with_config(
        &path,
        HoronConfig {
            compression: false,
            semantic_dims: 18,
            partial_reads: true,
            auto_compact_threshold: 0,
            ..Default::default()
        },
    )
    .unwrap();
    gf.put("/x", b"1").unwrap();
    gf.set_meta("/x", "k", "v").unwrap();
    gf.flush().unwrap();

    assert!(
        gf.find_outliers("/", FixedPoint::from_int(2), 16..18).is_err(),
        "find_outliers must not silently run on empty overlay in partial mode"
    );

    let lazy = HoronReader::open_lazy(&path).unwrap();
    assert_eq!(lazy.get("/x").unwrap(), b"1");
    assert_eq!(lazy.get_meta("/x").unwrap().get("k").map(String::as_str), Some("v"));
    assert!(lazy.nearest(&[FixedPoint::ZERO; 4]).is_err());
}
