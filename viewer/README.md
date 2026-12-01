# Horon Browser `.htt` Viewer

Interactive zero-build web viewer for `.htt` files powered by:

- **`../readers/js/htt_reader.mjs`** — pure ES-module `.htt` reader (v1–v4 snapshots, WAL replay, TQ1.9 semantic vectors, GACL bands, epochs)
- **`horon_engine.wasm`** — real fixed-point `horon-engine` compiled to `wasm32-unknown-unknown`, computing exact Q64.64 Poincaré ball coordinates in the browser

## Quick Start

Serve the `horon` repository root with any static HTTP server (needed for ES modules and WASM `fetch`):

```bash
cd /path/to/horon
python3 -m http.server 8080
```

Then open: <http://localhost:8080/viewer/>

- Drop any `.htt` file onto the canvas, click **Open .htt file**, or pick one of the built-in corpus fixtures from the dropdown.
- Switch between **Poincaré Disk** (2D axis projections with click-to-Möbius-recenter, or interactive 3D Ball) and **Semantic Manifold** (scatter over any pair of user semantic dimensions 16+).
- Click any node to inspect its exact Poincaré coordinates, payload, metadata, GACL bands, and semantic vector.

## Rebuilding the WASM Bridge

Requires only the `wasm32-unknown-unknown` Rust target (`rustup target add wasm32-unknown-unknown`) — no `wasm-pack` or bundler needed:

```bash
bash viewer/build_wasm.sh
node viewer/verify_wasm.mjs
```
