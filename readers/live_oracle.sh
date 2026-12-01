#!/usr/bin/env bash
set -euo pipefail

# Cross-language differential oracle: Python and JavaScript readers sample the
# same live .htt while a Rust writer appends to it (and, in phase 2, compacts
# it repeatedly), holding an exclusive lock neither reader takes.
#
#     bash readers/live_oracle.sh
#
# Passing here proves a live .htt is safe to read concurrently across both
# appends and atomic compaction renames by independent implementations written
# purely from docs/HTT_FORMAT.md.

HERE="$(cd "$(dirname "$0")" && pwd)"
HORON="${HORON:-$(cd "$HERE/.." && pwd)}"
ENTRIES="${ENTRIES:-300}"
DELAY_MS="${DELAY_MS:-4}"
COMPACT_EVERY="${COMPACT_EVERY:-50}"
MAX_SAMPLES="${MAX_SAMPLES:-2000}"

run_phase() {
    local label="$1"
    local compact_every="$2"
    local target="${TMPDIR:-/tmp}/horon_live_oracle_${label}_$$.htt"
    local rc=0

    trap 'rm -f "$target" "$target.tmp" "$target".h* 2>/dev/null || true' RETURN

    echo "==> [$label] writer: $ENTRIES entries, ${DELAY_MS}ms apart, compact_every=$compact_every -> $target"
    "$HORON/target/release/examples/live_writer" "$target" "$ENTRIES" "$DELAY_MS" "$compact_every" &
    local writer=$!

    for _ in $(seq 50); do [ -f "$target" ] && break; sleep 0.05; done

    local interval_ms=$(( ENTRIES * DELAY_MS / 40 ))
    [ "$interval_ms" -lt 2 ] && interval_ms=2

    echo "==> [$label] sampling concurrently (Python + JS)"
    python3 "$HERE/live_oracle.py" "$target" "$MAX_SAMPLES" "$ENTRIES" "$interval_ms" & local py=$!
    node "$HERE/live_oracle.mjs" "$target" "$MAX_SAMPLES" "$ENTRIES" "$interval_ms" & local js=$!
    wait "$py" || rc=1
    wait "$js" || rc=1
    wait "$writer" || rc=1

    local final_py final_js
    final_py=$(python3 -c "
import sys; sys.path.insert(0, '$HERE/python')
from htt_reader import read_htt
f = read_htt('$target')
print(len([k for k in f.nodes if k.startswith('/n/')]))
")
    final_js=$(node --input-type=module -e "
import { readFile } from 'node:fs/promises';
import { parseHtt } from '$HERE/js/htt_reader.mjs';
const f = await parseHtt(await readFile('$target'));
console.log([...f.nodes.keys()].filter(k => k.startsWith('/n/')).length);
")

    echo "    [$label] final: python=$final_py  js=$final_js  expected=$ENTRIES"
    if [ "$final_py" != "$ENTRIES" ] || [ "$final_js" != "$ENTRIES" ]; then
        echo "FAIL [$label]: readers disagree with the writer"
        rc=1
    fi
    return "$rc"
}

echo "==> building live_writer"
( cd "$HORON" && cargo build --release --example live_writer -q )

rc=0
run_phase "append-only" 0 || rc=1
run_phase "with-compaction" "$COMPACT_EVERY" || rc=1

if [ "$rc" -eq 0 ]; then
    echo "PASS: live cross-language reads consistent across appends AND compactions"
else
    echo "FAILED"
fi
exit "$rc"
