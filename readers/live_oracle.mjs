/**
 * Sample a LIVE .htt being appended to, and validate what we observe.
 *
 * Same invariants as live_oracle.py, in a second independent implementation —
 * two readers agreeing is much stronger evidence than one reader passing its
 * own tests. Takes no lock, by a process unrelated to the writer.
 *
 *     node live_oracle.mjs <path.htt> [samples] [total] [interval_ms]
 *
 * With `total`, sampling stops as soon as a sample sees all `total` entries
 * (`samples` becomes a cap), and the run fails unless it both saw them all and
 * caught the file mid-write at least once: a run that only ever read the
 * finished file proves nothing about concurrent reads.
 *
 * Exits non-zero on any violation.
 */
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import process from "node:process";

import { parseHtt } from "./js/htt_reader.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.argv[2];
const samples = Number(process.argv[3] ?? 40);
const total = process.argv[4] === undefined ? null : Number(process.argv[4]);
const interval = Number(process.argv[5] ?? 10);

if (!target) {
  console.error("usage: node live_oracle.mjs <path.htt> [samples]");
  process.exit(2);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const dec = new TextDecoder();

async function sample() {
  const bytes = await readFile(target);
  const f = await parseHtt(bytes);

  // `nodes` is a Map, not a plain object.
  const idx = [];
  for (const key of f.nodes.keys()) {
    if (key.startsWith("/n/")) idx.push(Number(key.slice(3)));
  }
  idx.sort((a, b) => a - b);

  for (const i of idx) {
    const got = dec.decode(f.nodes.get(`/n/${i}`).data ?? new Uint8Array());
    if (got !== `v${i}`) {
      throw new Error(`payload mismatch at /n/${i}: ${got} != v${i}`);
    }
  }
  if (idx.length) {
    for (let j = 1; j < idx.length; j++) {
      if (idx[j] !== idx[j - 1] + 1) {
        throw new Error(`non-contiguous view: gap between ${idx[j - 1]} and ${idx[j]}`);
      }
    }
  }
  return idx.length;
}

const seen = [];
let ok = 0;
for (let s = 0; s < samples; s++) {
  try {
    seen.push(await sample());
    ok++;
    if (total !== null && seen[seen.length - 1] >= total) break;
  } catch (e) {
    if (e.code === "ENOENT") {
      await sleep(20);
      continue;
    }
    console.error(`FAIL js: ${e.message}`);
    process.exit(1);
  }
  await sleep(interval);
}

if (ok === 0) {
  console.error("FAIL js: no successful sample");
  process.exit(1);
}
for (let j = 1; j < seen.length; j++) {
  if (seen[j] < seen[j - 1]) {
    console.error(`FAIL js: view shrank across samples ${seen.join(",")}`);
    process.exit(1);
  }
}
if (total !== null && seen[seen.length - 1] < total) {
  console.error(`FAIL js: sample cap reached at ${seen[seen.length - 1]}/${total} entries`);
  process.exit(1);
}
const partial = total === null ? 0 : seen.filter((n) => n < total).length;
if (total !== null && partial === 0) {
  console.error(`FAIL js: every sample saw the finished file (${total}); never overlapped the writer`);
  process.exit(1);
}
console.log(`ok js: ${ok} samples, ${seen[0]}..${seen[seen.length - 1]} entries, ${partial} mid-write`);
