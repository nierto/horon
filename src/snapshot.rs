//! Snapshot section — serialization and deserialization of node entries.
//!
//! A snapshot is a point-in-time representation of all live nodes,
//! stored in insertion order so that Sarkar reconstruction on replay
//! produces identical geometric state.

use std::io::{Read, Write, Cursor};

use crate::error::{HoronError, HoronResult};
use crate::format::{MAX_ENTRY_DATA, MAX_SNAPSHOT_BYTES};
use crate::quant::SemLayout;

/// A single node entry in a snapshot or INSERT WAL op.
#[derive(Debug, Clone)]
pub struct NodeEntry {
    /// Hierarchical path key identifying the node.
    pub key: String,
    /// Raw payload bytes stored at the node.
    pub data: Vec<u8>,
    /// Metadata key/value pairs attached to the node.
    pub metadata: Vec<(String, String)>,
    /// Semantic coordinates as raw Q64.64 bytes (16 bytes per dimension) —
    /// always full-width in memory; the on-disk tail encoding is decided by
    /// the [`SemLayout`] passed to `write_to`/`read_from` (quantization).
    /// Empty if no semantic dimensions.
    pub semantic_coords: Vec<u8>,
}

impl NodeEntry {
    /// Serialize this entry to bytes.
    pub fn write_to<W: Write>(&self, w: &mut W, layout: &SemLayout) -> HoronResult<usize> {
        let mut written = 0;

        // key_len (u16) + key
        let key_bytes = self.key.as_bytes();
        let key_len = u16::try_from(key_bytes.len()).map_err(|_| {
            HoronError::InvalidOperation(format!(
                "key length {} exceeds u16 maximum",
                key_bytes.len()
            ))
        })?;
        w.write_all(&key_len.to_le_bytes())?;
        w.write_all(key_bytes)?;
        written += 2 + key_bytes.len();

        // data_len (u32) + data
        if self.data.len() > MAX_ENTRY_DATA {
            return Err(HoronError::InvalidOperation(format!(
                "data length {} exceeds format maximum {}",
                self.data.len(),
                MAX_ENTRY_DATA
            )));
        }
        let data_len = u32::try_from(self.data.len()).map_err(|_| {
            HoronError::InvalidOperation(format!(
                "data length {} exceeds u32 maximum",
                self.data.len()
            ))
        })?;
        w.write_all(&data_len.to_le_bytes())?;
        w.write_all(&self.data)?;
        written += 4 + self.data.len();

        // meta_count (u16) + metadata pairs
        let meta_count = u16::try_from(self.metadata.len()).map_err(|_| {
            HoronError::InvalidOperation(format!(
                "metadata count {} exceeds u16 maximum",
                self.metadata.len()
            ))
        })?;
        w.write_all(&meta_count.to_le_bytes())?;
        written += 2;
        for (mk, mv) in &self.metadata {
            let mk_bytes = mk.as_bytes();
            let mv_bytes = mv.as_bytes();
            let mk_len = u16::try_from(mk_bytes.len()).map_err(|_| {
                HoronError::InvalidOperation(format!(
                    "metadata key length {} exceeds u16 maximum",
                    mk_bytes.len()
                ))
            })?;
            let mv_len = u16::try_from(mv_bytes.len()).map_err(|_| {
                HoronError::InvalidOperation(format!(
                    "metadata value length {} exceeds u16 maximum",
                    mv_bytes.len()
                ))
            })?;
            w.write_all(&mk_len.to_le_bytes())?;
            w.write_all(mk_bytes)?;
            w.write_all(&mv_len.to_le_bytes())?;
            w.write_all(mv_bytes)?;
            written += 2 + mk_bytes.len() + 2 + mv_bytes.len();
        }

        // semantic coords (fixed-size tail, length known from the layout)
        let disk_bytes = layout.disk_bytes();
        if layout.quantized {
            if disk_bytes > 0 {
                let disk = layout.encode_tail(&self.semantic_coords)?;
                w.write_all(&disk)?;
                written += disk.len();
            }
        } else if disk_bytes > 0 {
            if self.semantic_coords.is_empty() {
                // Empty vector encodes "not set" — write the fixed-width zero tail
                // so the reader consumes the exact layout width without desyncing.
                let zeros = vec![0u8; disk_bytes];
                w.write_all(&zeros)?;
                written += disk_bytes;
            } else if self.semantic_coords.len() == disk_bytes {
                w.write_all(&self.semantic_coords)?;
                written += disk_bytes;
            } else {
                return Err(HoronError::InvalidOperation(format!(
                    "semantic_coords length {} does not match layout width {} bytes",
                    self.semantic_coords.len(),
                    disk_bytes
                )));
            }
        } else if !self.semantic_coords.is_empty() {
            return Err(HoronError::InvalidOperation(format!(
                "non-empty semantic_coords ({} bytes) for zero-dim layout",
                self.semantic_coords.len()
            )));
        }

        Ok(written)
    }

    /// Deserialize an entry from bytes. Semantic coordinates come back
    /// full-width regardless of the disk encoding.
    pub fn read_from<R: Read>(r: &mut R, layout: &SemLayout) -> HoronResult<Self> {
        // key
        let mut buf2 = [0u8; 2];
        let mut buf4 = [0u8; 4];

        r.read_exact(&mut buf2)?;
        let key_len = u16::from_le_bytes(buf2) as usize;
        let key_buf = crate::format::read_bounded_vec(r, key_len, "entry key")?;
        let key = String::from_utf8(key_buf)
            .map_err(|e| HoronError::InvalidFormat(format!("invalid UTF-8 key: {}", e)))?;

        // data
        r.read_exact(&mut buf4)?;
        let data_len = u32::from_le_bytes(buf4) as usize;
        if data_len > MAX_ENTRY_DATA {
            return Err(HoronError::InvalidFormat(format!(
                "entry data length {} exceeds maximum {} — corrupt length field",
                data_len, MAX_ENTRY_DATA
            )));
        }
        let data = crate::format::read_bounded_vec(r, data_len, "entry data")?;

        // metadata
        r.read_exact(&mut buf2)?;
        let meta_count = u16::from_le_bytes(buf2) as usize;
        let mut metadata = Vec::with_capacity(meta_count.min(64));
        for _ in 0..meta_count {
            r.read_exact(&mut buf2)?;
            let mk_len = u16::from_le_bytes(buf2) as usize;
            let mk_buf = crate::format::read_bounded_vec(r, mk_len, "entry meta key")?;
            let mk = String::from_utf8(mk_buf)
                .map_err(|e| HoronError::InvalidFormat(format!("invalid UTF-8 meta key: {}", e)))?;

            r.read_exact(&mut buf2)?;
            let mv_len = u16::from_le_bytes(buf2) as usize;
            let mv_buf = crate::format::read_bounded_vec(r, mv_len, "entry meta value")?;
            let mv = String::from_utf8(mv_buf)
                .map_err(|e| HoronError::InvalidFormat(format!("invalid UTF-8 meta value: {}", e)))?;

            metadata.push((mk, mv));
        }

        // semantic coords
        let disk_bytes = layout.disk_bytes();
        let mut semantic_coords = vec![0u8; disk_bytes];
        if disk_bytes > 0 {
            r.read_exact(&mut semantic_coords)?;
            if layout.quantized {
                semantic_coords = layout.decode_tail(&semantic_coords)?;
            }
        }

        Ok(Self { key, data, metadata, semantic_coords })
    }
}

/// Serialize a snapshot section (header + entries).
///
/// `with_crc` (format v2): append a CRC32 of the raw (uncompressed) entry
/// bytes after the data section, so corruption is detected on read rather
/// than silently loading wrong data.
pub fn write_snapshot<W: Write>(
    w: &mut W,
    entries: &[NodeEntry],
    compress: bool,
    with_crc: bool,
    layout: &SemLayout,
) -> HoronResult<()> {
    write_snapshot_with_raw_len(w, entries, compress, with_crc, layout).map(|_| ())
}

/// Serialize a snapshot section and return the raw (uncompressed) byte length
/// of the entry payload — avoids a duplicate serialization pass in compaction.
pub(crate) fn write_snapshot_with_raw_len<W: Write>(
    w: &mut W,
    entries: &[NodeEntry],
    compress: bool,
    with_crc: bool,
    layout: &SemLayout,
) -> HoronResult<usize> {
    // Serialize entries to buffer first — needed for byte length and CRC.
    let mut raw = Vec::new();
    for entry in entries {
        entry.write_to(&mut raw, layout)?;
    }
    if raw.len() > MAX_SNAPSHOT_BYTES {
        return Err(HoronError::InvalidOperation(format!(
            "snapshot raw length {} exceeds format maximum {}",
            raw.len(),
            MAX_SNAPSHOT_BYTES
        )));
    }
    let raw_len_u32 = u32::try_from(raw.len()).map_err(|_| {
        HoronError::InvalidOperation(format!(
            "snapshot raw length {} exceeds u32 maximum",
            raw.len()
        ))
    })?;
    let node_count_u32 = u32::try_from(entries.len()).map_err(|_| {
        HoronError::InvalidOperation(format!(
            "snapshot node count {} exceeds u32 maximum",
            entries.len()
        ))
    })?;

    // An empty snapshot always takes the raw branch: the reader early-returns
    // on node_count == 0 without consuming a compressed_len field, so writing
    // a compressed empty section would misalign the WAL header that follows.
    let compress = compress && !entries.is_empty();

    // snap_byte_len (decompressed size) + snap_node_count
    w.write_all(&raw_len_u32.to_le_bytes())?;
    w.write_all(&node_count_u32.to_le_bytes())?;

    if compress {
        let compressed = zstd::bulk::compress(&raw, 3)
            .map_err(|e| HoronError::CompressionError(e.to_string()))?;
        let comp_len_u32 = u32::try_from(compressed.len()).map_err(|_| {
            HoronError::InvalidOperation(format!(
                "compressed snapshot length {} exceeds u32 maximum",
                compressed.len()
            ))
        })?;
        w.write_all(&comp_len_u32.to_le_bytes())?;
        w.write_all(&compressed)?;
    } else {
        w.write_all(&raw)?;
    }

    if with_crc {
        w.write_all(&crc32fast::hash(&raw).to_le_bytes())?;
    }
    Ok(raw.len())
}

/// Conservative lower bound on per-node in-memory overhead across `NodeEntry`
/// and `Store` (maps, signatures, hyperbolic point). Used to
/// prevent small crafted files with huge node counts or quantized tails from
/// expanding into multi-gigabyte allocations.
pub(crate) const MIN_IN_MEMORY_NODE_OVERHEAD: usize = 256;

/// Maximum ratio of estimated decoded in-memory bytes to on-disk bytes above
/// [`MIN_DECODED_MEMORY_BUDGET`].
pub(crate) const MAX_DECODED_MEMORY_RATIO: usize = 256;

/// Small-file floor for the decoded in-memory budget (32 MiB) so legitimate
/// small files with zero-padded or quantized semantic tails never trip the cap.
pub(crate) const MIN_DECODED_MEMORY_BUDGET: usize = 32 * 1024 * 1024;

/// Compute the maximum estimated in-memory footprint permitted when decoding a
/// section of `on_disk_bytes` bytes.
pub(crate) fn decoded_memory_budget(on_disk_bytes: usize) -> usize {
    MIN_DECODED_MEMORY_BUDGET
        .max(on_disk_bytes.saturating_mul(MAX_DECODED_MEMORY_RATIO))
        .min(MAX_SNAPSHOT_BYTES)
}

/// Estimate the in-memory footprint of one decoded [`NodeEntry`] once loaded.
pub(crate) fn estimate_entry_memory(entry: &NodeEntry) -> usize {
    let meta_bytes: usize = entry
        .metadata
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(48))
        .sum();
    MIN_IN_MEMORY_NODE_OVERHEAD
        .saturating_add(entry.key.len())
        .saturating_add(entry.data.len())
        .saturating_add(meta_bytes)
        .saturating_add(entry.semantic_coords.len())
}

/// Read a snapshot section, returning all node entries.
///
/// `with_crc` must match the file's format version (v2+ carries a trailing
/// CRC32 of the raw entry bytes). Length fields, node counts, decoded memory
/// amplification, and exact trailing-byte consumption are all validated so a
/// corrupt or hostile file produces a clean error instead of silent entry loss
/// or multi-gigabyte allocation.
pub fn read_snapshot<R: Read>(
    r: &mut R,
    compressed: bool,
    layout: &SemLayout,
    with_crc: bool,
) -> HoronResult<Vec<NodeEntry>> {
    let mut buf4 = [0u8; 4];

    // snap_byte_len (decompressed size)
    r.read_exact(&mut buf4)?;
    let snap_byte_len = u32::from_le_bytes(buf4) as usize;
    if snap_byte_len > MAX_SNAPSHOT_BYTES {
        return Err(HoronError::InvalidFormat(format!(
            "snapshot byte length {} exceeds maximum {} — corrupt length field",
            snap_byte_len, MAX_SNAPSHOT_BYTES
        )));
    }

    // snap_node_count — each serialized entry is at least 8 + disk_bytes bytes,
    // so a count that implies more entries than the section can hold is corrupt.
    r.read_exact(&mut buf4)?;
    let snap_node_count = u32::from_le_bytes(buf4) as usize;
    let min_disk_entry = 8usize.saturating_add(layout.disk_bytes());
    if snap_node_count > snap_byte_len / min_disk_entry + 1 {
        return Err(HoronError::InvalidFormat(format!(
            "snapshot node count {} impossible for {} section bytes (min entry {} bytes)",
            snap_node_count, snap_byte_len, min_disk_entry
        )));
    }

    if snap_node_count == 0 {
        if snap_byte_len != 0 {
            return Err(HoronError::InvalidFormat(format!(
                "empty snapshot declared non-zero byte length {}",
                snap_byte_len
            )));
        }
        if with_crc {
            r.read_exact(&mut buf4)?;
            let stored = u32::from_le_bytes(buf4);
            let computed = crc32fast::hash(&[]);
            if stored != computed {
                return Err(HoronError::ChecksumMismatch {
                    expected: stored,
                    actual: computed,
                    context: "snapshot section (empty)".to_string(),
                });
            }
        }
        return Ok(Vec::new());
    }

    let min_entry_mem = MIN_IN_MEMORY_NODE_OVERHEAD.saturating_add(layout.mem_bytes());
    let (raw_data, memory_budget) = if compressed {
        // Read compressed_len + compressed_data
        r.read_exact(&mut buf4)?;
        let compressed_len = u32::from_le_bytes(buf4) as usize;
        if compressed_len > MAX_SNAPSHOT_BYTES {
            return Err(HoronError::InvalidFormat(format!(
                "snapshot compressed length {} exceeds maximum {} — corrupt length field",
                compressed_len, MAX_SNAPSHOT_BYTES
            )));
        }
        let budget = decoded_memory_budget(compressed_len);
        // Reject zstd expansion bombs and impossible decoded-memory
        // amplification BEFORE reading or decompressing a single byte.
        if snap_byte_len > budget {
            return Err(HoronError::CompressionError(format!(
                "snapshot decompressed length {} exceeds budget {} for {} compressed bytes",
                snap_byte_len, budget, compressed_len
            )));
        }
        if snap_node_count.saturating_mul(min_entry_mem) > budget {
            return Err(HoronError::InvalidFormat(format!(
                "snapshot decoded memory estimate exceeds budget {} bytes (nodes={}, raw_len={}, compressed_len={}, sem_mem={})",
                budget,
                snap_node_count,
                snap_byte_len,
                compressed_len,
                layout.mem_bytes()
            )));
        }
        let compressed =
            crate::format::read_bounded_vec(r, compressed_len, "compressed snapshot")?;

        // Bounded streaming decode (shared with WAL blocks); the snapshot
        // header declares the exact decompressed size, so require equality.
        let raw = crate::compression::decompress(
            &compressed,
            crate::format::ALGO_ZSTD,
            snap_byte_len,
        )?;
        if raw.len() != snap_byte_len {
            return Err(HoronError::InvalidFormat(format!(
                "snapshot decompressed to {} bytes, header declared {}",
                raw.len(),
                snap_byte_len
            )));
        }
        (raw, budget)
    } else {
        let budget = decoded_memory_budget(snap_byte_len);
        if snap_node_count.saturating_mul(min_entry_mem) > budget {
            return Err(HoronError::InvalidFormat(format!(
                "snapshot decoded memory estimate exceeds budget {} bytes (nodes={}, raw_len={}, sem_mem={})",
                budget,
                snap_node_count,
                snap_byte_len,
                layout.mem_bytes()
            )));
        }
        (
            crate::format::read_bounded_vec(r, snap_byte_len, "snapshot section")?,
            budget,
        )
    };

    if with_crc {
        r.read_exact(&mut buf4)?;
        let stored = u32::from_le_bytes(buf4);
        let computed = crc32fast::hash(&raw_data);
        if stored != computed {
            return Err(HoronError::ChecksumMismatch {
                expected: stored,
                actual: computed,
                context: "snapshot section".to_string(),
            });
        }
    }

    let mut cursor = Cursor::new(&raw_data);
    let mut entries = Vec::with_capacity(snap_node_count.min(4096));
    let mut used_mem = 0usize;
    for _ in 0..snap_node_count {
        let entry = NodeEntry::read_from(&mut cursor, layout)?;
        used_mem = used_mem.saturating_add(estimate_entry_memory(&entry));
        if used_mem > memory_budget {
            return Err(HoronError::InvalidFormat(format!(
                "snapshot decoded memory ({} bytes) exceeds budget ({} bytes)",
                used_mem, memory_budget
            )));
        }
        entries.push(entry);
    }

    // Seal snapshot header against silent entry loss: if `snap_node_count` was
    // tampered downward outside the CRC, `raw_data` will still have unconsumed
    // trailing entry bytes here.
    if (cursor.position() as usize) != raw_data.len() {
        return Err(HoronError::InvalidFormat(format!(
            "snapshot section has {} unconsumed trailing bytes after decoding {} entries (possible snapshot header tamper)",
            raw_data.len().saturating_sub(cursor.position() as usize),
            snap_node_count
        )));
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_entry_roundtrip() {
        let entry = NodeEntry {
            key: "/test/path".to_string(),
            data: b"hello world".to_vec(),
            metadata: vec![
                ("author".to_string(), "alice".to_string()),
                ("type".to_string(), "text".to_string()),
            ],
            semantic_coords: vec![],
        };

        let mut buf = Vec::new();
        entry.write_to(&mut buf, &SemLayout::plain(0)).unwrap();

        let mut cursor = Cursor::new(&buf);
        let parsed = NodeEntry::read_from(&mut cursor, &SemLayout::plain(0)).unwrap();

        assert_eq!(parsed.key, entry.key);
        assert_eq!(parsed.data, entry.data);
        assert_eq!(parsed.metadata, entry.metadata);
    }

    #[test]
    fn test_node_entry_with_semantic_coords() {
        let coords = vec![0u8; 48]; // 3 semantic dims × 16 bytes
        let entry = NodeEntry {
            key: "/node".to_string(),
            data: b"data".to_vec(),
            metadata: vec![],
            semantic_coords: coords.clone(),
        };

        let mut buf = Vec::new();
        entry.write_to(&mut buf, &SemLayout::plain(3)).unwrap();

        let mut cursor = Cursor::new(&buf);
        let parsed = NodeEntry::read_from(&mut cursor, &SemLayout::plain(3)).unwrap();

        assert_eq!(parsed.semantic_coords, coords);
    }

    #[test]
    fn test_snapshot_roundtrip_uncompressed() {
        let entries = vec![
            NodeEntry {
                key: "/a".to_string(),
                data: b"aaa".to_vec(),
                metadata: vec![],
                semantic_coords: vec![],
            },
            NodeEntry {
                key: "/a/b".to_string(),
                data: b"bbb".to_vec(),
                metadata: vec![("k".to_string(), "v".to_string())],
                semantic_coords: vec![],
            },
        ];

        let mut buf = Vec::new();
        write_snapshot(&mut buf, &entries, false, true, &SemLayout::plain(0)).unwrap();

        let mut cursor = Cursor::new(&buf);
        let parsed = read_snapshot(&mut cursor, false, &SemLayout::plain(0), true).unwrap();

        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].key, "/a");
        assert_eq!(parsed[1].key, "/a/b");
        assert_eq!(parsed[1].metadata[0], ("k".to_string(), "v".to_string()));
    }

    #[test]
    fn test_snapshot_roundtrip_compressed() {
        let entries: Vec<NodeEntry> = (0..100).map(|i| NodeEntry {
            key: format!("/node_{}", i),
            data: format!("data for node {}", i).into_bytes(),
            metadata: vec![("idx".to_string(), i.to_string())],
            semantic_coords: vec![],
        }).collect();

        let mut buf = Vec::new();
        write_snapshot(&mut buf, &entries, true, true, &SemLayout::plain(0)).unwrap();

        let mut cursor = Cursor::new(&buf);
        let parsed = read_snapshot(&mut cursor, true, &SemLayout::plain(0), true).unwrap();

        assert_eq!(parsed.len(), 100);
        assert_eq!(parsed[42].key, "/node_42");
    }

    #[test]
    fn test_empty_snapshot() {
        let mut buf = Vec::new();
        write_snapshot(&mut buf, &[], false, true, &SemLayout::plain(0)).unwrap();

        let mut cursor = Cursor::new(&buf);
        let parsed = read_snapshot(&mut cursor, false, &SemLayout::plain(0), true).unwrap();
        assert!(parsed.is_empty());
    }
}
