/**
 * Grade the JS `.htt` reader against the conformance corpus (Node).
 *
 *     node conformance.mjs [path/to/corpus]
 *
 * Exits non-zero on any failure, so it can be wired into CI.
 */

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import process from "node:process";

import { parseHtt } from "./htt_reader.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const corpusDir =
  process.argv[2] ?? path.join(here, "..", "..", "tests", "corpus");

const hex = (bytes) => Buffer.from(bytes).toString("hex");

async function compare(testCase) {
  const expected = JSON.parse(
    await readFile(path.join(corpusDir, testCase.expected), "utf-8")
  );
  const bytes = new Uint8Array(await readFile(path.join(corpusDir, testCase.file)));
  const actual = await parseHtt(bytes);
  const problems = [];

  const eh = expected.header;
  const headerChecks = [
    ["version", eh.version, actual.header.version],
    ["flags_byte", eh.flags_byte, actual.header.flags],
    ["dimension", eh.dimension, actual.header.dimension],
    ["semantic_dims", eh.semantic_dims, actual.header.semanticDims],
    ["node_count", eh.node_count, actual.header.nodeCount],
    ["header_crc", eh.header_crc, actual.header.headerCrc],
    ["tau_hex", eh.tau_hex, hex(actual.header.tau)],
  ];
  const flagChecks = {
    compressed: actual.header.compressed,
    algorithm: actual.header.algorithm,
    has_semantic: actual.header.hasSemantic,
    wal_block_compressed: actual.header.walBlockCompressed,
    gacl: actual.header.gacl,
    meaning_addressed: actual.header.meaningAddressed,
    quantized: actual.header.quantized,
  };
  for (const [name, want, got] of headerChecks) {
    if (want !== got) problems.push(`header.${name}: expected ${want}, got ${got}`);
  }
  for (const [name, want] of Object.entries(eh.flags)) {
    if (want !== flagChecks[name]) {
      problems.push(`header.flags.${name}: expected ${want}, got ${flagChecks[name]}`);
    }
  }

  if (BigInt(expected.current_epoch) !== actual.epoch) {
    problems.push(`current_epoch: expected ${expected.current_epoch}, got ${actual.epoch}`);
  }

  const expectedNodes = new Map(expected.nodes.map((n) => [n.key, n]));
  for (const key of expectedNodes.keys()) {
    if (!actual.nodes.has(key)) problems.push(`missing node: ${key}`);
  }
  for (const key of actual.nodes.keys()) {
    if (!expectedNodes.has(key)) problems.push(`unexpected node: ${key}`);
  }

  for (const [key, want] of expectedNodes) {
    const got = actual.nodes.get(key);
    if (!got) continue;
    if (want.data_hex !== hex(got.data)) problems.push(`${key}: data differs`);
    const wantMeta = new Map(want.meta);
    const sameMeta =
      wantMeta.size === got.meta.size &&
      [...wantMeta].every(([k, v]) => got.meta.get(k) === v);
    if (!sameMeta) {
      problems.push(
        `${key}: metadata differs (expected ${JSON.stringify([...wantMeta])}, got ${JSON.stringify([...got.meta])})`
      );
    }
    if (want.semantic_hex !== hex(got.semantic)) {
      problems.push(
        `${key}: semantic coords differ (expected ${want.semantic_hex.length / 2}B, got ${got.semantic.length}B)`
      );
    }
  }

  if (expected.live_nodes !== actual.nodes.size) {
    problems.push(`live_nodes: expected ${expected.live_nodes}, got ${actual.nodes.size}`);
  }
  return problems;
}

const manifest = JSON.parse(
  await readFile(path.join(corpusDir, "manifest.json"), "utf-8")
);

let passed = 0;
let failed = 0;
for (const testCase of manifest.cases) {
  let problems;
  try {
    problems = await compare(testCase);
  } catch (e) {
    problems = [`${e.constructor.name}: ${e.message}`];
  }
  if (problems.length === 0) {
    passed += 1;
    console.log(`  PASS  ${testCase.name}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${testCase.name}`);
    for (const p of problems.slice(0, 6)) console.log(`          ${p}`);
    if (problems.length > 6) console.log(`          ... and ${problems.length - 6} more`);
  }
}

console.log(`\n${passed}/${passed + failed} cases pass`);
process.exit(failed === 0 ? 0 : 1);
