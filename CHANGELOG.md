# Changelog

## 0.21.0 - 2026-12-14

### Added

- **Hybrid Post-Quantum Cryptography (`pq` module — `Ed25519 + NIST FIPS 204 ML-DSA-65` + `SHA3-256`):**
  - Implements deterministic dual signing (`ed25519-dalek` + `ml-dsa 0.1.2` `MlDsa65` with FIPS 204 context `HORON-PQC-REPL-V1`) and strict fail-closed dual verification (BOTH `Ed25519::verify_strict` AND `MlDsa65::verify_with_context` must pass — a single-bit flip in either component fails closed).
  - Canonical `geomesh-pq` / Geodineum wire encoding (zero-dependency RFC 4648 standard Base64, plus hex fallback):
    - Signing seed (`64 B` = `32B Ed25519 || 32B ML-DSA-65`): `gss1:<base64>`
    - Verifying key (`1,984 B` = `32B Ed25519 || 1952B ML-DSA-65`, `HYBRID_PQ_PK_LEN`): `gsp1:<base64>`
    - Hybrid signature (`3,373 B` = `64B Ed25519 || 3309B ML-DSA-65`, `HYBRID_PQ_SIG_LEN`): `gsg1:<base64>`
  - Public replication API at crate root (`horon::*`): `sign_full_hybrid_pqc`, `sign_tail_hybrid_pqc`, `hybrid_pqc_public_key_from_seed`, `parse_hybrid_pqc_pubkey`, `parse_hybrid_pqc_sig_header`, `HoronPuller::with_hybrid_pq_public_key`, plus `HybridPqVerifier`, `MlDsa65Verifier`, `HmacSha3_256Verifier`, `PqSigningKeypair` (including deterministic `derive_from_ed25519`), and `PqVerifyingKey`.
  - **Zero-downtime dual-header replication transition:** servers may emit both `ed25519=<128-hex>` and `hybrid-pqc=gsg1:<base64>` (comma-separated or multi-value `X-Horon-Signature` headers) during rollout. Legacy `Ed25519Verifier` pullers read `ed25519=`; `HybridPqVerifier` pullers strictly require `hybrid-pqc=` and fail closed against legacy-only downgrade headers. HTTP response header buffer remains `64 KiB` (`4×` above the `~4.5 KiB` base64 hybrid signature overhead).
- **Post-Quantum Signed Checkpoints (`horon-checkpoint-v2`) & Lossless `.htt` PQ Auto-Converter:**
  - Added `PqSignedCheckpoint` (`horon-checkpoint-v2`, C2SP-style signed note binding `origin`, `scheme`, `key_id`, `epoch`, `next_seq`, `format_version`, `node_count`, `bytes`, `sha256`, and `sha3_256` under `hybrid-pqc=gsg1:...`) and unified `CheckpointEnvelope` parser accepting both legacy `horon-checkpoint-v1` and `horon-checkpoint-v2`.
  - Added atomic, idempotent, lossless `.htt` PQ auto-conversion via `pq_upgrade_file`, `Horon::upgrade_to_pq`, `Horon::seal_pq_checkpoint`, `Horon::next_seq`, and `HoronConfig::pq_auto_upgrade`:
    - Verifies `fsck_file == Healthy` and (when `legacy_ed25519_pubkey` is supplied) verifies existing `horon-checkpoint-v1` Ed25519 signatures first (refusing to re-sign tampered legacy files).
    - Keeps `v2`–`v4` `.htt` files 100% byte-identical (preserving all nodes, metadata, semantic vectors, `.hNNNNNN` history sidecars, `epoch`, and `next_seq`), backing up any replaced legacy v1 checkpoint to `.legacy-v1.bak`.
    - Atomically upgrades legacy pre-CRC32 `v1` `.htt` files to `v2` via sibling temp file + `fsync` + `fsck` + full data/metadata/semantic/`epoch`/`next_seq` equivalence check + atomic `rename`, then seals with `horon-checkpoint-v2`.
- **`htt` CLI PQC commands & flags (`--features import`):**
  - `htt keygen --hybrid-pq [--out <keyfile>]` (and `htt pq-keygen <out.key>`), writing `0600` keyfiles on Unix and printing `gss1:` / `gsp1:` keys.
  - `htt pull <url> <local.htt> --hybrid-pq-pubkey <gsp1:...|3968-hex|file>` (plus `--mldsa65-pubkey`, `--hmac-sha3-key`; keeps `--ed25519-pubkey`, `--hmac-key`, `--insecure-unsigned` for transitional backward compatibility).
  - `htt upgrade-pq <file.htt> --pq-key <gss1:...|keyfile|hex> [--origin <name>] [--legacy-ed25519-pubkey <64-hex>] [--require-legacy-sig]`
  - `htt verify-pq <file.htt> --pq-pubkey <gsp1:...|pubfile|hex> [--origin <name>]`
- **Deterministic golden PQC test vectors (`tests/golden_pqc_vectors.json` + `tests/pqc_golden.rs`):** pinned `seed = [42u8; 64]` (`key_id = 17e318dd58b405a9`) full + tail signatures plus end-to-end dual-header, single-bit Ed25519 tamper, single-bit ML-DSA-65 tamper, anti-downgrade, and anti-rollback tests for cross-repo CI verification (`horon-memory`, `Geo`).

### Unchanged / Compatibility

- **Zero `.htt` binary format break & zero GACL changes:** all 4 golden determinism CRCs and all 15/15 conformance corpus files remain byte-identical.
- **`horon-engine 0.13.1` & `topon 0.5.0` unchanged:** `horon-engine` already uses only quantum-resistant `sha3 = "0.10"` (zero asymmetric crypto), and `topon` contains zero cryptography. MSRV remains Rust `1.89` (`ml-dsa 0.1.2` requires Rust `1.87`).

## 0.20.1 - 2026-12-14

### Fixed

- **Green CI release (`horon-engine 0.13.1`, `topon 0.5` from crates.io):** removed temporary local `path = "../topon"` from `Cargo.toml`, resolved Rust 1.100 `clippy::chunks_exact_to_as_chunks` and redundant `package.homepage`, so all CI legs (`x86-64`, `arm64`, `msrv` 1.89.0, `readers` Python/JS/live differential oracle) pass green on the release tag.

## 0.20.0 - 2026-12-13

### Breaking / Changed

- **`g_math` 0.7.8 → 0.8.0, `horon-engine` 0.12.0 → 0.13.0, and optional `topon` 0.4 → 0.5.0:** unifies the entire stack onto a single `g_math 0.8.0` dependency (`cargo tree --all-features`). Callers passing `g_math::fixed_point::Q64_64` or `horon_engine` types must upgrade to `g_math 0.8` together.
- **Zero `.htt` format break:** all 15/15 conformance corpus files regenerate byte-identically and all golden determinism CRCs are unchanged.
- **Browser viewer WASM rebuilt (`horon-viewer-wasm` `0.20.0`):** verified across all corpus fixtures via `viewer/verify_wasm.mjs`.

## 0.19.0 - 2026-12-08

### Security & Durability

- **Fixed concurrent `purge` vs writer corruption race:** `purge_matching` now holds the WAL mutex continuously across live-key collection, GACL verification, removal, atomic compaction rewrite, history scrub, and rename — eliminating the window that previously produced WAL sequence gaps and unopenable files under concurrent writes (`tests/round2_hardening.rs`).
- **Bounded decoded-memory budget (blocks 270 KB → 3.2 GB OOM bombs):** `snapshot::read_snapshot` and `scan_wal_from` now enforce pre-decompression and per-entry decoded-memory budgets (`256×` on-disk size above a 32 MiB small-file floor, plus tightened `256×` zstd expansion cap), rejecting quantized 255-dim expansion, tiny-entry floods, and WAL-block floods cleanly in O(1) before allocating gigabytes.
- **Sealed snapshot header against silent entry drop (v1–v4 backward-compatible):** `read_snapshot`, `SnapView::scan`, `Horon::open`, `HoronReader`, `HoronHistory`, `pull`, and both independent conformance readers (`readers/js/htt_reader.mjs`, `readers/python/htt_reader.py`) now enforce `snap_node_count == header.node_count` (bound by `header_crc`) AND exact cursor exhaustion (`cursor == raw_data.len()`), preventing 1–16 silent entry drops with zero format break (15/15 corpus files remain byte-identical).
- **Eliminated remaining lenient `WalEntry::read_from` production call sites:** upgraded compaction, archival, history, and replication scanners to `WalEntry::read_from_detailed` and `wal::read_wal_block_detailed`.
- **Safe-by-default signed & anti-rollback replication (`pull`):**
  - Added constant-time RFC 8032 `Ed25519Verifier` (`ed25519-dalek` strict verification), `sign_full_ed25519`, `sign_tail_ed25519`, and C2SP-style `SignedCheckpoint` (`to_note` / `from_note` / `verify`).
  - Added persistent monotonic `(epoch, next_seq)` anti-rollback watermarking (`<local>.pull.state`) blocking old-snapshot replay attacks across restarts.
  - `HoronPuller::new`, `with_ed25519_key`, and `with_hmac_key` now require `https://` + cryptographic verification + anti-rollback by default; plaintext unsigned pulls require explicit `HoronPuller::insecure_unsigned` (and `--insecure-unsigned` on `htt pull`).
  - Minor bump (`0.18.2 → 0.19.0`) properly versions the `GetResponse.signature` field and `HoronPuller::new` signature under SemVer.

### Added

- **Read-only `fsck` & non-destructive `repair` (`fsck` module + `htt fsck` / `htt repair`):** `Horon::fsck` inspects header, bounds, snapshot, and WAL without mutating the file; `Horon::repair` salvages the valid snapshot and longest valid contiguous WAL prefix into a fresh atomically-written, post-verified `.htt` file without touching the source.
- **Deterministic byte-granularity power-cut crash-point suite (`tests/crash_points.rs`):** verifies 0 lost acknowledged writes across every single byte offset of uncompressed and compressed WAL writes plus interrupted compaction tempfiles.
- **GACL-enforced two-stage stratified queries & Pareto frontier:** `Horon::query_stratified` and `Horon::pareto_frontier` (backed by `horon-engine 0.12.0`) filter unauthorized nodes before candidate hashing or scoring.
- **MSRV declared:** `rust-version = "1.89"`, enforced in CI alongside `cargo clippy --all-targets --all-features -- -D warnings`.

## 0.18.2 - 2026-12-07

### Security & Durability

- **WAL write-ahead rollback:** disk WAL append now commits before updating in-memory state, preventing silent post-`EFBIG` data loss on reopen (audit #16).
- **Mid-WAL corruption detection:** mid-log CRC mismatches now return an explicit corruption error instead of silently truncating valid trailing commits as a torn tail (audit #17).
- **Bounded zstd decompression:** caps snapshot/WAL decompression expansion to reject tiny zstd memory bombs (audit M3).
- **Crafted header validation:** rejects malformed headers/bounds without panicking (audit M4).
- **HTTP pull hardening & replication authenticity:** caps `Content-Length` allocations, rejects CRLF header injection, and adds `ReplicaVerifier` / `HmacSha256Verifier` authenticity checks (audit M1, M2).

### Changed

- **`horon-engine` 0.11.1 → 0.11.2 & `g_math` 0.7.7 → 0.7.8:** zero `.htt` format break; all conformance corpus files remain byte-identical.

## 0.18.1 - 2026-12-05

### Changed

- **horon-engine 0.11.0 → 0.11.1:** Inherits epoch-cached `O(log N_sub)`
  indexed `Store::nearest_in_subtree` for non-root subtrees,
  `MetricVpTree::knn_filtered`, and `Store::is_auto_directory`. Zero `.htt`
  format break — all golden determinism CRCs and conformance corpus files stay
  byte-identical.

### Added

- **`Horon::is_auto_directory`:** Passthrough helper distinguishing implicit
  auto-created empty directory placeholders (`"/"` and auto-materialized parent
  paths) from user-written nodes.

## 0.18.0 - 2026-12-02

### Changed

- **horon-engine 0.10.0 → 0.11.0:** Inherits G23 delta-overlay semantic VP-tree
  (1,284× faster write→query), G22 geodesics & exact subtree queries, G28
  parallel bulk embed & slice warm-up, and G29 pluggable placement seam. Zero
  `.htt` format break — all 15/15 corpus files and golden determinism CRCs stay
  byte-identical.
- **`PurgeReport::residual_bytes` (F29):** `Horon::purge` and `Horon::purge_prefix`
  now verify zero residual matching keys/bytes post-compaction and report
  `residual_bytes` on `PurgeReport`.
- **`HoronReader::store()`:** Exposed read-only access to the underlying
  in-memory engine `Store` (matching `Horon::store()`).

### Added

- **Zero-server static HTTP/S3 `Range` live replication (F31):** Added
  `HoronPuller`, `HttpRangeTransport`, `StdHttpTransport`, `PullOutcome`,
  `FullSyncReason`, `HoronPuller::sync_reader`, and `htt pull <url> <local.htt>
  [--watch N]` with zero extra crate dependencies. Polls via `HEAD` (0 bytes when
  up-to-date), streams newly appended WAL tail bytes via `GET Range`, verifies
  WAL CRC32 & sequence continuity in memory before touching disk, persists
  `.pull.etag`, and falls back atomically on remote compaction.
- **Optional deterministic `topon` label encoding (F27 & F38):** Added
  feature-gated `features = ["topon"]` (`topon 0.4.0`) exposing `LabelEncoder`,
  `hyperboloid_to_poincare`, `Horon::set_semantic_labeled`,
  `set_semantic_domain`, and `set_semantic_tag` — deterministic Q64.64 semantic
  vectors strictly in `(-1, 1)` (TQ1.9 v4 & Hilbert v3 native) with zero ML
  models. Wired `--label-col`/`--domain-col`/`--tag-col` (and `--*-field`) plus
  `--topon-dims` into `htt import-csv`, `import-json`, and `import-sqlite`.
- **G22 GACL-enforced passthroughs:** Exposed `Horon::nearest_in_subtree`,
  `Horon::nearest_semantic_in_subtree`, `Horon::hyperbolic_midpoint`, and
  `Horon::geodesic_path` with full GACL read filtering, and refreshed
  `viewer/horon_engine.wasm`.

## 0.17.0 - 2026-12-01

### Breaking / Changed

- **Zero floating-point arithmetic in all compute paths.** Migrated
  `HoronConfig::semantic_bounds`, `HilbertMapper` normalization, `HoronHistory::delta`,
  and `htt` CLI diagnostics to pure `g_math::fixed_point::Q64_64` (format v3
  on-disk bounds remain 100% backward-compatible via boundary canonicalization).
- **horon-engine 0.10.0 and g_math 0.7.7.** Both golden determinism CRCs
  (`0x69C5_E988` and `0xAA7E_4AD3`) and all 15/15 `.htt` conformance corpus
  files regenerate byte-identically — zero disk-format break.

### Added

- **Incremental `HoronReader::refresh()` (F28):** Tracks `wal_valid_end` and
  Unix `(dev, ino)` so live readers do O(1) up-to-date checks, O(new bytes)
  WAL catch-up, and exact-seq reload detection across atomic compactions.
- **Real byte-level erasure (F29):** Added `Horon::purge` and `Horon::purge_prefix`
  returning `PurgeReport` — removes live keys deepest-first, compacts without
  archiving purged entries, and crash-safely scrubs every `<file>.hNNNNNN`
  history sidecar while preserving `HoronHistory::is_complete()`. Verified by
  uncompressed raw + decompressed sidecar byte-absence tests.
- **Cross-process write lock handoff & short write sessions (F30):** Added
  `HoronConfig::lock_timeout` (with Unix `(dev, ino)` verification across
  concurrent compaction renames), `Horon::close(self)`, and
  `Horon::with_write_session`.
- **Integrated Python & JavaScript `.htt` readers (W1, W2, W5):** Moved the
  reference Python (`readers/python/`, `pyproject.toml`) and JS/TS
  (`readers/js/`, `package.json`, `htt_reader.d.ts`) readers into `horon/readers/`
  (excluded from crates.io via `Cargo.toml`'s `include` allowlist), added
  concurrent compaction live-oracle verification (`readers/live_oracle.sh`), and
  wired a `readers` job into CI.
- **Browser `.htt` viewer with WebAssembly geometry (W3):** Added `viewer/`
  (`index.html`, `viewer.js`, `viewer/wasm/` → `horon_engine.wasm`) combining
  `readers/js/htt_reader.mjs` with exact Q64.64 WASM Poincaré coordinates,
  interactive 2D/3D ball with click-to-Möbius-recenter, semantic manifold
  scatter, and full header/node/GACL/payload inspector.

### Fixed

- **Hardening audit fixes:** Tightened key normalization parity in `partial_reads`
  mode, prevented tombstoned snapshot keys from resurrecting on partial mutations,
  fixed `clear_semantic` zero-tail replay in partial mode and `HoronHistory`,
  enforced reserved `_` metadata key validation, bounded oversized writes before
  WAL corruption, truncated torn tails cleanly on recovery, checked GACL read
  access on anchor nodes in neighborhood queries, and fixed `benches/throughput.rs`
  semantic layout width.

## 0.16.1 - 2026-11-22

### Changed

- **horon-engine 0.9.1 and g_math 0.7.3** (requirement now `0.7.3`). 0.7.3
  makes g_math's division, square roots and transcendentals much faster and
  returns the same integers as before. Not a disk-format change: the corpus
  regenerates byte-identically and both determinism checksums still match.
  No API change.

  Measured with `benches/throughput.rs` against 0.7.0, same machine and
  settings: spatial queries (`nearest`, `neighbors`) −60% to −78%, opening
  a file −59% to −62%, cold start from WAL replay −51% to −53% and from a
  snapshot −55% to −62%. Serialization, `get`/`exists`, GACL checks and
  compaction do no geometry and move by a few percent either way; a full
  insert is bound by the disk sync and is unchanged.

## 0.16.0 - 2026-10-17

### Changed

- **g_math 0.6 → 0.7**, with horon-engine. 0.7 makes the fixed-point format a
  type and removes `FixedPoint` and `GMATH_PROFILE`; horon uses
  `g_math::fixed_point::Q64_64`, the Q64.64 format the embedded profile
  selected. Not a disk-format change: the corpus and both determinism suites
  regenerate byte-identically. Recomputed distances and scores can differ
  from 0.15.1 in the last place (0.7 rounds the transcendentals correctly),
  so do not mix query results across the boundary in one dataset.
- Picks up horon-engine's fixes for a small `tau` (which now panicked on the
  first insert instead of silently wrapping) and for outside-disk queries.

## 0.15.1

### Fixed

- **`get_meta` returned a different shape under `partial_reads`.** The partial
  path builds its map from the persisted entry and was still inserting `key`
  and `size`, which `horon-engine` 0.8.0 stopped synthesising on the normal
  path. The same call therefore returned four keys or two depending on a config
  flag the caller may not have set deliberately. Both paths now return
  caller-supplied metadata only. Missed in 0.15.0 because nothing exercises
  `get_meta` under partial reads.

## 0.15.0

Determinism by default. Reported by gMaterials (2026-09-05), which builds a
154 248-node store and hashes the file: four runs over identical input gave
four different hashes.

### Fixed

- **`.htt` bytes depended on thread scheduling above the auto-compaction
  threshold.** Crossing `auto_compact_threshold` (default 10 000 entries)
  handed compaction to a detached `std::thread`. That thread recorded its
  fence — `wal.next_seq` — whenever the scheduler got to it, while the writer
  kept appending. Where the fence lands decides which entries fold into the
  snapshot and which stay in the WAL, and the snapshot is compressed as a unit,
  so two runs over the same input produced different files. Logical content was
  never affected; only the layout, and therefore any hash of it.

  Auto-compaction now runs **synchronously on the writer**, during the write
  that crosses the threshold, so the fence is that write's sequence number and
  the split is a pure function of the input. Cost: one compaction stall per
  `auto_compact_threshold` writes.

  Below the threshold nothing changed, which is why every existing test passed —
  `tests/determinism.rs` sets `auto_compact_threshold: 0`.

### Added

- **`AutoCompactMode`**, on `HoronConfig::auto_compact_mode`. `Sync` is the
  default and is the reproducible one. `Background` restores the pre-0.15.0
  detached thread for writers that must never stall, and documents both of its
  costs: bytes vary run to run, and the file stays locked briefly after drop
  because the compaction thread outlives the handle.

- **`tests/determinism_above_threshold.rs`** — the case the suite was missing.
  Its fixture size is measured, not guessed: 130 nodes at threshold 40 passed
  under `Background` too, so it would have passed with or without the fix.
  Sweeping for the scale that actually reproduces gave 2000 nodes at threshold
  100 under contention, where `Background` produced 5 distinct hashes in 5
  builds and `Sync` produced 1. Shrinking that fixture would quietly restore a
  test that cannot fail.

### Changed

**Breaking**: `HoronConfig` gains a field, so struct-literal construction
without `..Default::default()` needs updating. Requires `horon-engine 0.8`,
whose `get_meta` no longer injects wall-clock fields.
