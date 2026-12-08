//! Read-only structural verification (`fsck`) and non-destructive salvage
//! (`repair`) for `.htt` files.
//!
//! `Horon::open` intentionally refuses to silently truncate a `.htt` file when
//! it detects mid-WAL corruption or a tampered snapshot header. This module
//! provides:
//!
//! - [`fsck_file`]: strictly read-only deep inspection of header, bounds,
//!   snapshot CRC / header parity / cursor exhaustion, and every WAL entry or
//!   compressed WAL block, returning a structured [`FsckReport`].
//! - [`repair_file`]: non-destructive salvage that reads the valid snapshot
//!   and the longest valid contiguous WAL prefix from `src`, writes a clean,
//!   compacted, CRC-verified `.htt` file to `dst` via atomic temp-file rename,
//!   and verifies `fsck_file(dst)` is [`FsckStatus::Healthy`]. The original
//!   `src` file is never modified.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use g_math::fixed_point::Q64_64 as FixedPoint;

use crate::error::{HoronError, HoronResult};
use crate::format::{
    DIM_USER_DEFINED_START, EPOCH_FLAG_RESTAMP, FLAG_MEANING_ADDRESSED, HEADER_SIZE,
    MAX_SNAPSHOT_BYTES, OP_DELETE, OP_EPOCH, OP_INSERT, OP_SET_META, OP_SET_SEMANTIC, OP_UPDATE,
    VERSION, VERSION_MEANING_ADDRESSED, VERSION_QUANTIZED, WAL_BLOCK_SIZE,
};
use crate::header::GeoHeader;
use crate::quant::SemLayout;
use crate::snapshot::{self, NodeEntry};
use crate::wal::{self, WalBlockReadStatus, WalEntry, WalPayload, WalReadStatus};

/// Overall integrity classification returned by [`fsck_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsckStatus {
    /// Header, snapshot, and every WAL entry are valid with zero trailing garbage.
    Healthy,
    /// Snapshot and WAL prefix up to `valid_end_offset` are intact, followed by
    /// `trailing_bytes` of crash-truncated tail bytes at EOF.
    TornTail {
        /// Byte offset where the last valid WAL entry or block ends.
        valid_end_offset: u64,
        /// Number of incomplete/torn bytes at the end of the file.
        trailing_bytes: u64,
    },
    /// Structural, checksum, or sequence corruption was detected.
    Corrupt,
}

/// A single diagnostic finding recorded by [`fsck_file`] or [`repair_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckIssue {
    /// Logical section where the issue occurred (`"header"`, `"bounds"`, `"snapshot"`, `"wal"`).
    pub section: &'static str,
    /// Byte offset from the start of the file where the issue was observed.
    pub byte_offset: u64,
    /// Human-readable diagnostic description.
    pub detail: String,
}

/// Structured integrity report produced by [`fsck_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckReport {
    /// High-level integrity verdict.
    pub status: FsckStatus,
    /// Total on-disk file length in bytes.
    pub file_bytes: u64,
    /// Parsed `.htt` format version (`0` if header could not be parsed).
    pub format_version: u8,
    /// Number of entries decoded from the snapshot section.
    pub snapshot_nodes: usize,
    /// Number of valid contiguous WAL entries scanned.
    pub valid_wal_entries: usize,
    /// Byte offset where the last valid WAL entry or block ended.
    pub wal_valid_end: u64,
    /// Unconsumed trailing bytes after `wal_valid_end`.
    pub trailing_bytes: u64,
    /// Detailed issues observed (empty for [`FsckStatus::Healthy`]).
    pub issues: Vec<FsckIssue>,
}

impl FsckReport {
    /// Returns `true` if and only if [`Self::status`] is [`FsckStatus::Healthy`].
    pub fn is_healthy(&self) -> bool {
        self.status == FsckStatus::Healthy
    }
}

/// Summary returned by [`repair_file`] after writing and verifying a salvaged `.htt` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    /// Number of snapshot entries recovered from the source file.
    pub salvaged_snapshot_nodes: usize,
    /// Number of contiguous valid WAL entries replayed from the source file.
    pub salvaged_wal_entries: usize,
    /// Number of source bytes past the last valid WAL entry/block that were discarded.
    pub discarded_bytes: u64,
    /// Total live nodes written into the repaired snapshot.
    pub live_nodes: usize,
    /// Issues observed in the source file prior to salvage.
    pub issues_encountered: Vec<FsckIssue>,
}

/// Inspect a `.htt` file in strictly read-only mode, verifying header CRC,
/// optional bounds, snapshot CRC + header parity + trailing bytes, and every
/// WAL entry or compressed block. Never modifies the file.
pub fn fsck_file<P: AsRef<Path>>(path: P) -> HoronResult<FsckReport> {
    let path = path.as_ref();
    let mut file = File::open(path)?;
    let file_bytes = file.metadata()?.len();

    let mut report = FsckReport {
        status: FsckStatus::Corrupt,
        file_bytes,
        format_version: 0,
        snapshot_nodes: 0,
        valid_wal_entries: 0,
        wal_valid_end: 0,
        trailing_bytes: file_bytes,
        issues: Vec::new(),
    };

    // 1. Header (32 bytes, CRC32 over 0..28)
    let mut header_bytes = [0u8; HEADER_SIZE];
    if let Err(e) = file.read_exact(&mut header_bytes) {
        report.issues.push(FsckIssue {
            section: "header",
            byte_offset: 0,
            detail: format!("failed to read 32-byte file header: {}", e),
        });
        return Ok(report);
    }
    let header = match GeoHeader::from_bytes(&header_bytes) {
        Ok(h) => h,
        Err(e) => {
            report.issues.push(FsckIssue {
                section: "header",
                byte_offset: 0,
                detail: e.to_string(),
            });
            return Ok(report);
        }
    };
    report.format_version = header.version;
    let layout = SemLayout::from_header(&header);

    // 2. Optional v3 bounds section
    if header.flags & FLAG_MEANING_ADDRESSED != 0 {
        let off = file.stream_position()?;
        if let Err(e) = read_bounds_raw(&mut file, header.semantic_dims as usize) {
            report.issues.push(FsckIssue {
                section: "bounds",
                byte_offset: off,
                detail: e.to_string(),
            });
            return Ok(report);
        }
    }

    // 3. Snapshot section (header parity + bounds + CRC + exact cursor consumption)
    let snap_off = file.stream_position()?;
    let snap_entries = match snapshot::read_snapshot(
        &mut file,
        header.compression_enabled(),
        &layout,
        header.version >= 2,
    ) {
        Ok(entries) => entries,
        Err(e) => {
            report.issues.push(FsckIssue {
                section: "snapshot",
                byte_offset: snap_off,
                detail: e.to_string(),
            });
            return Ok(report);
        }
    };
    report.snapshot_nodes = snap_entries.len();
    if snap_entries.len() != header.node_count as usize {
        report.issues.push(FsckIssue {
            section: "snapshot",
            byte_offset: snap_off,
            detail: format!(
                "snapshot node count {} does not match header node_count {}",
                snap_entries.len(),
                header.node_count
            ),
        });
        return Ok(report);
    }

    // 4. WAL header
    let wal_hdr_off = file.stream_position()?;
    let (_advisory_count, wal_base_seq) = match wal::read_wal_header(&mut file) {
        Ok(pair) => pair,
        Err(e) => {
            report.issues.push(FsckIssue {
                section: "wal",
                byte_offset: wal_hdr_off,
                detail: format!("failed to read 8-byte WAL header: {}", e),
            });
            return Ok(report);
        }
    };

    // 5. WAL scan (strict mid-WAL corruption detection, torn-tail classification)
    let wal_scan = scan_wal_for_fsck(&mut file, &header, &layout, wal_base_seq, file_bytes, None)?;
    report.valid_wal_entries = wal_scan.valid_count;
    report.wal_valid_end = wal_scan.valid_end;
    report.trailing_bytes = file_bytes.saturating_sub(wal_scan.valid_end);
    report.issues = wal_scan.issues;

    if report.issues.is_empty() && report.trailing_bytes == 0 {
        report.status = FsckStatus::Healthy;
    } else if wal_scan.torn_tail_only && report.trailing_bytes > 0 {
        report.status = FsckStatus::TornTail {
            valid_end_offset: report.wal_valid_end,
            trailing_bytes: report.trailing_bytes,
        };
    } else {
        report.status = FsckStatus::Corrupt;
    }

    Ok(report)
}

/// Non-destructively salvage a `.htt` file from `src` into a fresh, compacted,
/// verified `.htt` file at `dst`.
///
/// - Refuses to overwrite `src` in place (`src` and `dst` must refer to
///   different paths) so the forensic original is always preserved.
/// - Replays the valid snapshot plus the longest contiguous valid WAL prefix
///   (stopping at the first torn or corrupted entry/block without skipping
///   over sequence gaps).
/// - Writes the reconstructed file atomically via a sibling `.repair.tmp`,
///   fsyncs file + parent directory, and confirms `fsck_file(dst)` reports
///   [`FsckStatus::Healthy`] before returning.
pub fn repair_file<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> HoronResult<RepairReport> {
    let src = src.as_ref();
    let dst = dst.as_ref();

    if paths_refer_to_same_file(src, dst) {
        return Err(HoronError::InvalidOperation(
            "repair_file refuses in-place overwrite: destination must differ from source"
                .to_string(),
        ));
    }

    let mut file = File::open(src)?;
    let file_bytes = file.metadata()?.len();

    let mut header_bytes = [0u8; HEADER_SIZE];
    file.read_exact(&mut header_bytes)?;
    let header = GeoHeader::from_bytes(&header_bytes)?;
    let layout = SemLayout::from_header(&header);

    let ma_bounds = if header.flags & FLAG_MEANING_ADDRESSED != 0 {
        Some(read_bounds_raw(&mut file, header.semantic_dims as usize)?)
    } else {
        None
    };

    let snap_entries = snapshot::read_snapshot(
        &mut file,
        header.compression_enabled(),
        &layout,
        header.version >= 2,
    )?;
    if snap_entries.len() != header.node_count as usize {
        return Err(HoronError::InvalidFormat(format!(
            "cannot repair: snapshot node count {} does not match header node_count {}",
            snap_entries.len(),
            header.node_count
        )));
    }
    let salvaged_snapshot_nodes = snap_entries.len();

    // Reconstruct logical state starting from snapshot.
    let mut state: BTreeMap<String, NodeEntry> = BTreeMap::new();
    for entry in snap_entries {
        state.insert(entry.key.clone(), entry);
    }

    let mut highest_epoch = 0u64;
    let mut next_seq = 1u32;
    let mut salvaged_wal_entries = 0usize;
    let mut wal_valid_end = file.stream_position()?;
    let mut issues = Vec::new();

    if let Ok((_advisory_count, wal_base_seq)) = wal::read_wal_header(&mut file) {
        let mut collected = Vec::new();
        let wal_scan = scan_wal_for_fsck(
            &mut file,
            &header,
            &layout,
            wal_base_seq,
            file_bytes,
            Some(&mut collected),
        )?;
        salvaged_wal_entries = wal_scan.valid_count;
        wal_valid_end = wal_scan.valid_end;
        next_seq = wal_scan.next_seq;
        issues = wal_scan.issues;

        for entry in collected {
            apply_wal_to_map(&mut state, &entry, &mut highest_epoch);
        }
    } else {
        issues.push(FsckIssue {
            section: "wal",
            byte_offset: wal_valid_end,
            detail: "WAL header missing or truncated; salvaged snapshot only".to_string(),
        });
    }

    let discarded_bytes = file_bytes.saturating_sub(wal_valid_end);

    // Order entries deterministically (matching compaction).
    let mut entries: Vec<NodeEntry> = state.into_values().collect();
    if let Some((lo_f, hi_f)) = ma_bounds {
        let sem_dims = header.semantic_dims as usize;
        let bounds = (FixedPoint::from_f64(lo_f), FixedPoint::from_f64(hi_f));
        let mut indexed: Vec<(u128, NodeEntry)> = entries
            .into_iter()
            .map(|e| {
                (
                    crate::file::global_hilbert_for_repair(&e.semantic_coords, sem_dims, bounds),
                    e,
                )
            })
            .collect();
        indexed.sort_by(|(ra, a), (rb, b)| ra.cmp(rb).then(a.key.cmp(&b.key)));
        entries = indexed.into_iter().map(|(_, e)| e).collect();
    } else {
        entries.sort_by(|a, b| {
            let da = a.key.matches('/').count();
            let db = b.key.matches('/').count();
            da.cmp(&db).then(a.key.cmp(&b.key))
        });
    }

    let live_nodes = entries.len();
    let mut out_header = header.clone();
    out_header.node_count = u32::try_from(live_nodes).map_err(|_| {
        HoronError::InvalidOperation(format!("repaired node count {} exceeds u32", live_nodes))
    })?;
    out_header.version = if layout.quantized {
        VERSION_QUANTIZED
    } else if ma_bounds.is_some() {
        VERSION_MEANING_ADDRESSED
    } else {
        VERSION
    };

    // Write atomically to sibling temp file, fsync, rename, fsync parent dir.
    let tmp_path = repair_tmp_path(dst);
    let mut tmp = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;

    let write_res: HoronResult<()> = (|| {
        tmp.write_all(&out_header.to_bytes())?;
        if let Some((lo_f, hi_f)) = ma_bounds {
            let user_dims = (out_header.semantic_dims as usize).saturating_sub(DIM_USER_DEFINED_START);
            for _ in 0..user_dims {
                tmp.write_all(&lo_f.to_le_bytes())?;
                tmp.write_all(&hi_f.to_le_bytes())?;
            }
        }
        snapshot::write_snapshot(
            &mut tmp,
            &entries,
            out_header.compression_enabled(),
            true,
            &layout,
        )?;
        let restamp = highest_epoch > 0;
        let wal_entries_out = u32::from(restamp);
        wal::write_wal_header(&mut tmp, wal_entries_out, next_seq)?;
        if restamp {
            let ep = WalEntry {
                seq: next_seq,
                op: OP_EPOCH,
                key: String::new(),
                payload: WalPayload::Epoch {
                    epoch_id: highest_epoch,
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
    fs::rename(&tmp_path, dst)?;
    fsync_parent_dir(dst)?;

    // Self-verify the repaired file before claiming success.
    let verify = fsck_file(dst)?;
    if !verify.is_healthy() {
        return Err(HoronError::InvalidFormat(format!(
            "repaired file failed post-repair fsck: {:?}",
            verify.issues
        )));
    }

    Ok(RepairReport {
        salvaged_snapshot_nodes,
        salvaged_wal_entries,
        discarded_bytes,
        live_nodes,
        issues_encountered: issues,
    })
}

struct WalFsckResult {
    valid_count: usize,
    valid_end: u64,
    next_seq: u32,
    torn_tail_only: bool,
    issues: Vec<FsckIssue>,
}

fn scan_wal_for_fsck(
    file: &mut File,
    header: &GeoHeader,
    layout: &SemLayout,
    wal_base_seq: u32,
    file_len: u64,
    mut sink: Option<&mut Vec<WalEntry>>,
) -> HoronResult<WalFsckResult> {
    let mem_budget = snapshot::decoded_memory_budget(file_len as usize);
    let mut decoded_mem = 0usize;
    let mut valid_count = 0usize;
    let mut valid_end = file.stream_position()?;
    let mut next_seq = wal_base_seq;
    let mut expected_seq: Option<u32> = None;
    let mut torn_tail_only = true;
    let mut issues = Vec::new();

    if header.wal_compressed() {
        let algo = header.compression_algo();
        'blocks: loop {
            let block_start = file.stream_position()?;
            if block_start >= file_len {
                break;
            }
            match wal::read_wal_block_detailed(file, algo) {
                WalBlockReadStatus::CleanEof => break,
                WalBlockReadStatus::Valid {
                    decompressed,
                    entry_count,
                } => {
                    let block_end = file.stream_position()?;
                    let more_follows = block_end < file_len;
                    decoded_mem = decoded_mem.saturating_add(decompressed.len());
                    if decoded_mem > mem_budget {
                        torn_tail_only = false;
                        issues.push(FsckIssue {
                            section: "wal",
                            byte_offset: block_start,
                            detail: format!(
                                "cumulative decompressed WAL ({} bytes) exceeds budget ({} bytes)",
                                decoded_mem, mem_budget
                            ),
                        });
                        break;
                    }
                    let mut cursor = Cursor::new(&decompressed);
                    let mut batch = Vec::with_capacity((entry_count as usize).min(WAL_BLOCK_SIZE));
                    for _ in 0..entry_count {
                        match WalEntry::read_from_detailed(&mut cursor, layout) {
                            WalReadStatus::Valid(e) => batch.push(e),
                            WalReadStatus::BadCrc { seq } => {
                                if more_follows {
                                    torn_tail_only = false;
                                }
                                issues.push(FsckIssue {
                                    section: "wal",
                                    byte_offset: block_start,
                                    detail: format!(
                                        "CRC mismatch on WAL seq {} inside compressed block{}",
                                        seq,
                                        if more_follows { " (mid-WAL)" } else { " (at EOF)" }
                                    ),
                                });
                                break 'blocks;
                            }
                            WalReadStatus::Truncated | WalReadStatus::CleanEof => {
                                if more_follows {
                                    torn_tail_only = false;
                                }
                                issues.push(FsckIssue {
                                    section: "wal",
                                    byte_offset: block_start,
                                    detail: "truncated entry inside compressed WAL block".into(),
                                });
                                break 'blocks;
                            }
                            WalReadStatus::Invalid(e) => {
                                if more_follows {
                                    torn_tail_only = false;
                                }
                                issues.push(FsckIssue {
                                    section: "wal",
                                    byte_offset: block_start,
                                    detail: format!("invalid WAL entry in block: {}", e),
                                });
                                break 'blocks;
                            }
                        }
                    }
                    if (cursor.position() as usize) != decompressed.len() {
                        torn_tail_only = false;
                        issues.push(FsckIssue {
                            section: "wal",
                            byte_offset: block_start,
                            detail: format!(
                                "compressed WAL block has {} unconsumed trailing bytes",
                                decompressed.len().saturating_sub(cursor.position() as usize)
                            ),
                        });
                        break;
                    }
                    // Verify sequence continuity across the block.
                    let mut seq_cursor = expected_seq;
                    for e in &batch {
                        if let Some(exp) = seq_cursor {
                            if e.seq != exp {
                                torn_tail_only = false;
                                issues.push(FsckIssue {
                                    section: "wal",
                                    byte_offset: block_start,
                                    detail: format!(
                                        "WAL sequence break: expected {}, found {}",
                                        exp, e.seq
                                    ),
                                });
                                break 'blocks;
                            }
                        }
                        match e.seq.checked_add(1) {
                            Some(n) => seq_cursor = Some(n),
                            None => {
                                torn_tail_only = false;
                                issues.push(FsckIssue {
                                    section: "wal",
                                    byte_offset: block_start,
                                    detail: "WAL sequence u32::MAX overflow".into(),
                                });
                                break 'blocks;
                            }
                        }
                    }
                    if let Some(last) = batch.last() {
                        next_seq = last.seq.saturating_add(1);
                        expected_seq = Some(next_seq);
                    }
                    valid_count += batch.len();
                    valid_end = block_end;
                    if let Some(out) = sink.as_deref_mut() {
                        out.extend(batch);
                    }
                }
                WalBlockReadStatus::Truncated => {
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: block_start,
                        detail: format!(
                            "truncated compressed WAL block at EOF ({} trailing bytes)",
                            file_len.saturating_sub(block_start)
                        ),
                    });
                    break;
                }
                WalBlockReadStatus::InvalidHeader => {
                    let pos = file.stream_position()?;
                    if pos < file_len {
                        torn_tail_only = false;
                    }
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: block_start,
                        detail: "invalid compressed WAL block header".into(),
                    });
                    break;
                }
                WalBlockReadStatus::DecompressFailed { error } => {
                    let pos = file.stream_position()?;
                    if pos < file_len {
                        torn_tail_only = false;
                    }
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: block_start,
                        detail: format!("compressed WAL block decode failed: {}", error),
                    });
                    break;
                }
            }
        }
    } else {
        loop {
            let entry_start = file.stream_position()?;
            if entry_start >= file_len {
                break;
            }
            match WalEntry::read_from_detailed(file, layout) {
                WalReadStatus::CleanEof => break,
                WalReadStatus::Valid(e) => {
                    let entry_end = file.stream_position()?;
                    if let Some(exp) = expected_seq {
                        if e.seq != exp {
                            torn_tail_only = false;
                            issues.push(FsckIssue {
                                section: "wal",
                                byte_offset: entry_start,
                                detail: format!(
                                    "WAL sequence break: expected {}, found {}",
                                    exp, e.seq
                                ),
                            });
                            break;
                        }
                    }
                    let Some(next) = e.seq.checked_add(1) else {
                        torn_tail_only = false;
                        issues.push(FsckIssue {
                            section: "wal",
                            byte_offset: entry_start,
                            detail: "WAL sequence u32::MAX overflow".into(),
                        });
                        break;
                    };
                    expected_seq = Some(next);
                    next_seq = next;
                    valid_count += 1;
                    valid_end = entry_end;
                    if let Some(out) = sink.as_deref_mut() {
                        out.push(e);
                    }
                }
                WalReadStatus::Truncated => {
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: entry_start,
                        detail: format!(
                            "truncated WAL entry at EOF ({} trailing bytes)",
                            file_len.saturating_sub(entry_start)
                        ),
                    });
                    break;
                }
                WalReadStatus::BadCrc { seq } => {
                    let pos = file.stream_position()?;
                    if pos < file_len {
                        torn_tail_only = false;
                    }
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: entry_start,
                        detail: format!(
                            "WAL CRC mismatch on seq {}{}",
                            seq,
                            if pos < file_len {
                                " (mid-WAL corruption)"
                            } else {
                                " (at EOF)"
                            }
                        ),
                    });
                    break;
                }
                WalReadStatus::Invalid(e) => {
                    let pos = file.stream_position()?;
                    if pos < file_len {
                        torn_tail_only = false;
                    }
                    issues.push(FsckIssue {
                        section: "wal",
                        byte_offset: entry_start,
                        detail: format!("invalid WAL entry: {}", e),
                    });
                    break;
                }
            }
        }
    }

    Ok(WalFsckResult {
        valid_count,
        valid_end,
        next_seq,
        torn_tail_only,
        issues,
    })
}

fn read_bounds_raw(file: &mut File, semantic_dims: usize) -> HoronResult<(f64, f64)> {
    let user_dims = semantic_dims.saturating_sub(DIM_USER_DEFINED_START);
    if user_dims == 0 {
        return Err(HoronError::InvalidFormat(
            "meaning-addressed file with no user semantic dims".into(),
        ));
    }
    let byte_len = user_dims * 16;
    if byte_len > MAX_SNAPSHOT_BYTES {
        return Err(HoronError::InvalidFormat("bounds section too large".into()));
    }
    let mut buf = vec![0u8; byte_len];
    file.read_exact(&mut buf)?;
    let lo = f64::from_le_bytes(buf[0..8].try_into().unwrap());
    let hi = f64::from_le_bytes(buf[8..16].try_into().unwrap());
    const MAX_BOUND_MAG: f64 = 1e15;
    if !lo.is_finite()
        || !hi.is_finite()
        || hi <= lo
        || lo.abs() > MAX_BOUND_MAG
        || hi.abs() > MAX_BOUND_MAG
    {
        return Err(HoronError::InvalidFormat(
            "corrupt bounds section (max <= min, non-finite, or out of Q64.64 range)".into(),
        ));
    }
    Ok((lo, hi))
}

fn apply_wal_to_map(
    state: &mut BTreeMap<String, NodeEntry>,
    entry: &WalEntry,
    highest_epoch: &mut u64,
) {
    match (&entry.op, &entry.payload) {
        (&OP_INSERT, WalPayload::Insert(node)) => {
            state.insert(
                entry.key.clone(),
                NodeEntry {
                    key: entry.key.clone(),
                    data: node.data.clone(),
                    metadata: node.metadata.clone(),
                    semantic_coords: node.semantic_coords.clone(),
                },
            );
        }
        (&OP_UPDATE, WalPayload::Update { data, metadata }) => {
            if let Some(existing) = state.get_mut(&entry.key) {
                existing.data = data.clone();
                for (mk, mv) in metadata {
                    if let Some(pair) = existing.metadata.iter_mut().find(|(k, _)| k == mk) {
                        pair.1 = mv.clone();
                    } else {
                        existing.metadata.push((mk.clone(), mv.clone()));
                    }
                }
            }
        }
        (&OP_DELETE, WalPayload::Delete) => {
            state.remove(&entry.key);
        }
        (&OP_SET_META, WalPayload::SetMeta { meta_key, meta_value }) => {
            if let Some(existing) = state.get_mut(&entry.key) {
                if let Some(pair) = existing.metadata.iter_mut().find(|(k, _)| k == meta_key) {
                    pair.1 = meta_value.clone();
                } else {
                    existing
                        .metadata
                        .push((meta_key.clone(), meta_value.clone()));
                }
            }
        }
        (&OP_SET_SEMANTIC, WalPayload::SetSemantic { coords }) => {
            if let Some(existing) = state.get_mut(&entry.key) {
                existing.semantic_coords = coords.clone();
            }
        }
        (&OP_EPOCH, WalPayload::Epoch { epoch_id, .. }) => {
            *highest_epoch = (*highest_epoch).max(*epoch_id);
        }
        _ => {}
    }
}

fn repair_tmp_path(dst: &Path) -> std::path::PathBuf {
    let mut os = dst.as_os_str().to_os_string();
    os.push(".repair.tmp");
    std::path::PathBuf::from(os)
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    false
}

fn fsync_parent_dir(path: &Path) -> HoronResult<()> {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let f = File::open(dir)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

// Keep SeekFrom imported only if needed by future extensions.
#[allow(dead_code)]
fn _seek_anchor(file: &mut File, off: u64) -> HoronResult<u64> {
    Ok(file.seek(SeekFrom::Start(off))?)
}
