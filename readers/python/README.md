# horon-reader (Python)

Reference Python reader for Horon `.htt` files (format versions v1–v4,
snapshots, WAL replay, TQ1.9 semantic dequantization, GACL bands, epochs,
and history sidecars).

## Usage

```python
from htt_reader import read_htt

f = read_htt("catalog.htt")
print(f.header.version, len(f.nodes))
print(f.nodes["/catalog/alpha/item_00000"].data)
```

## Installation (local / PyPI-ready)

```bash
# Zero-dependency install (uses zstd CLI fallback for compressed files)
pip install .

# Recommended: include native zstandard binding
pip install ".[zstd]"
```

## Edge Extraction CLI

```bash
htt-edges notes.htt --links > edges.tsv
```

## Conformance

```bash
python3 conformance.py  # 15/15 corpus cases against ../../tests/corpus
```
