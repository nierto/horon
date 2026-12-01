"""Grade an `.htt` reader against the conformance corpus.

The corpus lives in the horon repository (`tests/corpus/`): every `.htt` file
is paired with an `.expected.json` describing the logical state the reference
implementation recovers from it. A conforming reader must reproduce that state
exactly.

    python3 conformance.py [path/to/corpus]

Exits non-zero if any case fails, so it can be wired into CI.
"""

from __future__ import annotations

import json
import os
import sys
from typing import List, Tuple

from htt_reader import read_htt

DEFAULT_CORPUS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests", "corpus"
)


def hexs(blob: bytes) -> str:
    return blob.hex()


def compare(case: dict, corpus_dir: str) -> Tuple[bool, List[str]]:
    """Return (passed, list of human-readable differences)."""
    expected_path = os.path.join(corpus_dir, case["expected"])
    with open(expected_path) as handle:
        expected = json.load(handle)

    problems: List[str] = []
    htt_path = os.path.join(corpus_dir, case["file"])
    actual = read_htt(htt_path)

    # --- header ---
    eh = expected["header"]
    checks = [
        ("version", eh["version"], actual.header.version),
        ("flags_byte", eh["flags_byte"], actual.header.flags),
        ("dimension", eh["dimension"], actual.header.dimension),
        ("semantic_dims", eh["semantic_dims"], actual.header.semantic_dims),
        ("node_count", eh["node_count"], actual.header.node_count),
        ("header_crc", eh["header_crc"], actual.header.header_crc),
        ("tau_hex", eh["tau_hex"], hexs(actual.header.tau)),
    ]
    for name, want, got in checks:
        if want != got:
            problems.append(f"header.{name}: expected {want!r}, got {got!r}")

    for name, want in eh["flags"].items():
        got = {
            "compressed": actual.header.compressed,
            "algorithm": actual.header.algorithm,
            "has_semantic": actual.header.has_semantic,
            "wal_block_compressed": actual.header.wal_block_compressed,
            "gacl": actual.header.gacl,
            "meaning_addressed": actual.header.meaning_addressed,
            "quantized": actual.header.quantized,
        }[name]
        if want != got:
            problems.append(f"header.flags.{name}: expected {want!r}, got {got!r}")

    # --- epoch ---
    if expected["current_epoch"] != actual.epoch:
        problems.append(
            f"current_epoch: expected {expected['current_epoch']}, got {actual.epoch}"
        )

    # --- nodes ---
    expected_nodes = {n["key"]: n for n in expected["nodes"]}
    actual_keys = set(actual.nodes)
    missing = sorted(set(expected_nodes) - actual_keys)
    extra = sorted(actual_keys - set(expected_nodes))
    if missing:
        problems.append(f"missing {len(missing)} node(s): {missing[:4]}")
    if extra:
        problems.append(f"unexpected {len(extra)} node(s): {extra[:4]}")

    for key in sorted(set(expected_nodes) & actual_keys):
        want = expected_nodes[key]
        got = actual.nodes[key]
        if want["data_hex"] != hexs(got.data):
            problems.append(f"{key}: data differs")
        want_meta = {k: v for k, v in (pair for pair in want["meta"])}
        if want_meta != got.meta:
            only_expected = {k: v for k, v in want_meta.items() if got.meta.get(k) != v}
            only_actual = {k: v for k, v in got.meta.items() if want_meta.get(k) != v}
            problems.append(
                f"{key}: metadata differs (expected-only {only_expected}, actual-only {only_actual})"
            )
        if want["semantic_hex"] != hexs(got.semantic):
            problems.append(
                f"{key}: semantic coords differ "
                f"(expected {len(want['semantic_hex'])//2}B, got {len(got.semantic)}B)"
            )

    if expected["live_nodes"] != len(actual.nodes):
        problems.append(
            f"live_nodes: expected {expected['live_nodes']}, got {len(actual.nodes)}"
        )

    return (not problems), problems


def main() -> int:
    corpus_dir = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CORPUS
    manifest_path = os.path.join(corpus_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        print(f"no manifest at {manifest_path}", file=sys.stderr)
        return 2

    with open(manifest_path) as handle:
        manifest = json.load(handle)

    passed = failed = 0
    for case in manifest["cases"]:
        try:
            ok, problems = compare(case, corpus_dir)
        except Exception as exc:  # a crash is a conformance failure too
            ok, problems = False, [f"{type(exc).__name__}: {exc}"]
        if ok:
            passed += 1
            print(f"  PASS  {case['name']}")
        else:
            failed += 1
            print(f"  FAIL  {case['name']}")
            for problem in problems[:6]:
                print(f"          {problem}")
            if len(problems) > 6:
                print(f"          ... and {len(problems) - 6} more")

    total = passed + failed
    print(f"\n{passed}/{total} cases pass")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
