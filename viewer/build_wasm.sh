#!/usr/bin/env bash
# Build the WebAssembly horon-engine bridge for the browser .htt viewer.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/wasm"
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/horon_viewer_wasm.wasm "$SCRIPT_DIR/horon_engine.wasm"
ls -lh "$SCRIPT_DIR/horon_engine.wasm"
