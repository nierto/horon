#!/usr/bin/env python3
"""A records `.htt` as an edge list: `child<TAB>parent` lines.

    python3 htt_edges.py notes.htt [--links] > edges.tsv

The tree comes from each record's path. `--links` adds the relations that cut across the tree,
read from the `links` of a clear payload: learned hyperbolic placement only has work to do on
those. A sealed payload has no readable links and is counted on stderr.
"""
import json
import sys

from htt_reader import read_htt


def edges(path, links=False):
    f = read_htt(path)
    keys = sorted(k for k in f.nodes if k.startswith("/r/") and "_" in k.rsplit("/", 1)[1])
    by_hash = {k.rsplit("_", 1)[1]: k for k in keys}
    seen, out, sealed = set(), [], 0
    for k in keys:
        parts = k.strip("/").split("/")
        for i in range(1, len(parts)):
            e = ("/".join(parts[: i + 1]), "/".join(parts[:i]))
            if e not in seen:
                seen.add(e)
                out.append(e)
    if links:
        for k in keys:
            payload = json.loads(json.loads(f.nodes[k].data)["payload"])
            if "sc" in payload:
                sealed += 1
                continue
            raw = payload.get("links") or "{}"
            for targets in (json.loads(raw) if isinstance(raw, str) else raw).values():
                for t in targets if isinstance(targets, list) else [targets]:
                    if t in by_hash:
                        e = (k.strip("/"), by_hash[t].strip("/"))
                        if e not in seen:
                            seen.add(e)
                            out.append(e)
    return out, sealed


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print("usage: htt-edges <file.htt> [--links]", file=sys.stderr)
        return 2
    out, sealed = edges(args[0], "--links" in args[1:])
    for c, p in out:
        print(f"{c}\t{p}")
    print(f"{len(out)} edges, {sealed} sealed records without readable links", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
