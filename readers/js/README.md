# @geodineum/horon-reader

A zero-dependency JavaScript/TypeScript reader for `.htt` files —
environment-neutral ES module core that runs in Node.js and the browser.

```js
import { parseHtt } from "@geodineum/horon-reader";

const bytes = new Uint8Array(await (await fetch("catalog.htt")).arrayBuffer());
const file = await parseHtt(bytes);          // uncompressed files: no deps
file.nodes.get("/catalog/alpha/item_00000"); // { data, meta, semantic, ... }
```

## zstd

Compressed files need a zstd decompressor. In Node, `parseHtt` uses
`node:zlib`'s built-in zstd (Node ≥ 22.15) and falls back to the `zstd`
CLI. In the browser, pass one in — e.g. wrapping `fzstd`:

```js
import { decompress as fzstd } from "fzstd";
await parseHtt(bytes, { decompress: async (blob) => fzstd(blob) });
```

Or sidestep it entirely: files written with `compression: false` parse with
zero dependencies anywhere. For browser demos, generate the fixture
uncompressed.

## Conformance

```bash
npm test                     # grades against ../../tests/corpus (15/15 cases)
```

Status: 15/15 corpus cases; reads the 1500-node v1 scale fixture in ~25 ms
with a node count identical to the Rust and Python implementations.

TypeScript declarations are bundled (`htt_reader.d.ts`).

## Packaging

Ready for npm publication (`npm pack --dry-run` verified). To publish:

```bash
npm publish --access public
```
