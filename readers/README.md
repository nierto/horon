# Horon Readers (Python & JavaScript)

Zero-dependency readers for the `.htt` file format in languages other than Rust,
living alongside the canonical `horon` Rust implementation so applications can
query `.htt` files wherever they already live — a Python notebook, a Node.js
service, a browser — without embedding the Rust engine.

## Scope

**Readers (and future data-plane writes).** These readers open `.htt` files,
replay their snapshots and WAL tails, and recover the full logical state
(metadata, keys, payloads, semantic vectors, GACL bands, epochs, history
sidecars). They do not compute geometry: Sarkar embedding, compaction,
meaning-addressed layout and quantization stay in Rust (`horon` /
`horon-engine`), which owns the fixed-point determinism guarantees.

## Layout

- `python/` — Reference Python reader (`htt_reader.py`), edge extractor (`htt_edges.py`), `pyproject.toml`, and conformance runner (`conformance.py`)
- `js/` — Zero-dependency ES-module reader (`htt_reader.mjs`), TypeScript definitions (`htt_reader.d.ts`), `package.json`, and conformance runner (`conformance.mjs`)
- `live_oracle.sh` — Concurrent read-while-writing & read-while-compacting oracle verifying Python + JS readers against a live Rust writer

## Conformance & Live Oracle

Every reader is graded against the 15-case `.htt` corpus in `../tests/corpus/`:

```bash
cd python && python3 conformance.py
cd ../js  && node conformance.mjs
```

To run the concurrent live-write + atomic-compaction oracle:

```bash
bash live_oracle.sh
```

Note: `readers/` is excluded from the crates.io `horon` package by `Cargo.toml`'s
`include` allowlist.
