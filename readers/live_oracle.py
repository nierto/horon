#!/usr/bin/env python3
"""Sample a LIVE .htt being appended to, and validate what we observe.

The Rust writer holds an exclusive advisory lock; this reader takes none. That
is the whole point: a `.htt` under active append must still read correctly
from an unrelated process, in an unrelated language.

Invariants asserted on every sample:

  1. Payload matches key. `/n/{i}` must hold `v{i}`. A misattributed or torn
     WAL entry breaks this.
  2. Indices form a contiguous prefix. A reader mid-append may see FEWER
     entries; it must never see a hole, which would mean it accepted an entry
     past a torn one.
  3. The declared WAL count is advisory. `wal_entries_declared` may disagree
     with `wal_entries_read` while the writer is mid-flush — that is expected
     and is exactly why a reader must derive from entries, not trust the
     header. It is reported, never asserted on.

    python3 live_oracle.py <path.htt> [samples] [total] [interval_ms]

With `total`, sampling stops as soon as a sample sees all `total` entries
(`samples` becomes a cap), and the run fails unless it both saw them all and
caught the file mid-write at least once: a run that only ever read the
finished file proves nothing about concurrent reads.

Exits non-zero on any violation.
"""
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0] + "/python")
from htt_reader import read_htt  # noqa: E402


def sample(path):
    f = read_htt(path)
    keys = [k for k in f.nodes if k.startswith("/n/")]
    idx = sorted(int(k.rsplit("/", 1)[1]) for k in keys)

    for i in idx:
        got = f.nodes[f"/n/{i}"].data
        want = f"v{i}".encode()
        if got != want:
            raise AssertionError(f"payload mismatch at /n/{i}: {got!r} != {want!r}")

    if idx and idx != list(range(idx[0], idx[0] + len(idx))):
        missing = sorted(set(range(idx[0], idx[-1] + 1)) - set(idx))
        raise AssertionError(f"non-contiguous view, holes at {missing[:10]}")

    return len(idx), f.wal_entries_declared, f.wal_entries_read


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    samples = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    total = int(sys.argv[3]) if len(sys.argv) > 3 else None
    interval = (int(sys.argv[4]) if len(sys.argv) > 4 else 10) / 1000

    seen, advisory_divergences, ok = [], 0, 0
    for _ in range(samples):
        try:
            n, declared, read = sample(path)
        except FileNotFoundError:
            time.sleep(0.02)
            continue
        seen.append(n)
        if declared != read:
            advisory_divergences += 1
        ok += 1
        if total is not None and n >= total:
            break
        time.sleep(interval)

    if ok == 0:
        print("FAIL python: no successful sample")
        return 1
    if seen != sorted(seen):
        print(f"FAIL python: view shrank across samples {seen}")
        return 1
    if total is not None and seen[-1] < total:
        print(f"FAIL python: sample cap reached at {seen[-1]}/{total} entries")
        return 1
    partial = sum(1 for n in seen if total is not None and n < total)
    if total is not None and partial == 0:
        print(f"FAIL python: every sample saw the finished file ({total}); never overlapped the writer")
        return 1

    print(
        f"ok python: {ok} samples, {seen[0]}..{seen[-1]} entries, "
        f"{partial} mid-write, {advisory_divergences} advisory-header divergences"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
