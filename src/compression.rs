//! Compression utilities for .htt format.
//!
//! Supports zstd (default), with the algorithm selectable via the flags byte.

use crate::error::{HoronError, HoronResult};
use crate::format::*;

/// Compress a block of data using the specified algorithm.
pub fn compress(data: &[u8], algo: u8) -> HoronResult<Vec<u8>> {
    match algo {
        ALGO_ZSTD => {
            zstd::bulk::compress(data, 3)
                .map_err(|e| HoronError::CompressionError(e.to_string()))
        }
        _ => Err(HoronError::UnsupportedCompression(algo)),
    }
}

/// Maximum decompression expansion ratio (decompressed / compressed) permitted
/// above the small-payload floor. Blocks crafted zstd bombs (e.g. a 270 KB file
/// expanding to hundreds of megabytes) while leaving generous headroom for real
/// sparse `.htt` snapshots (~50-200x).
const MAX_EXPANSION_RATIO: usize = 256;

/// Small-payload floor for snapshot decompression (4 MiB): small legitimate
/// snapshots with zero-filled semantic tails never trip the ratio cap.
const DEFAULT_DECOMPRESS_FLOOR: usize = 4 * 1024 * 1024;

/// Decompress a block of data using the specified algorithm.
/// `max_size` caps the decompressed size; the output buffer grows with the
/// actual decompressed bytes rather than pre-allocating `max_size`, and a
/// compression-ratio cap prevents tiny zstd bombs from exhausting RAM.
pub fn decompress(data: &[u8], algo: u8, max_size: usize) -> HoronResult<Vec<u8>> {
    decompress_bounded(data, algo, max_size, DEFAULT_DECOMPRESS_FLOOR)
}

/// Decompress with an explicit small-payload floor (used by WAL blocks to keep
/// per-block worst-case memory tight even across many tiny blocks).
pub(crate) fn decompress_bounded(
    data: &[u8],
    algo: u8,
    max_size: usize,
    ratio_floor: usize,
) -> HoronResult<Vec<u8>> {
    use std::io::Read;
    match algo {
        ALGO_ZSTD => {
            let ratio_cap = ratio_floor.max(data.len().saturating_mul(MAX_EXPANSION_RATIO));
            let effective_max = max_size.min(ratio_cap);
            let mut decoder = zstd::stream::read::Decoder::new(data)
                .map_err(|e| HoronError::CompressionError(e.to_string()))?;
            let mut out = Vec::with_capacity(data.len().min(64 * 1024));
            let mut chunk = [0u8; 64 * 1024];
            loop {
                let n = decoder
                    .read(&mut chunk)
                    .map_err(|e| HoronError::CompressionError(e.to_string()))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > effective_max {
                    return Err(HoronError::CompressionError(format!(
                        "decompressed size exceeds maximum {} (input {} bytes)",
                        effective_max,
                        data.len()
                    )));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Ok(out)
        }
        _ => Err(HoronError::UnsupportedCompression(algo)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zstd_roundtrip() {
        let data = b"hello world, this is a test of zstd compression in Horon";
        let compressed = compress(data, ALGO_ZSTD).unwrap();
        let decompressed = decompress(&compressed, ALGO_ZSTD, data.len()).unwrap();
        assert_eq!(decompressed, data);
    }

    #[test]
    fn test_unsupported_algo() {
        let result = compress(b"data", 3);
        assert!(matches!(result, Err(HoronError::UnsupportedCompression(3))));
    }
}
