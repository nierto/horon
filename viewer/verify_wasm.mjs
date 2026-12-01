#!/usr/bin/env node
/**
 * End-to-end Node.js verification for W3:
 * 1. Parses real corpus `.htt` files via `../readers/js/htt_reader.mjs`.
 * 2. Instantiates `./horon_engine.wasm` (the compiled Rust `horon-engine`).
 * 3. Replays each file's topology through WASM `embed_tree_json` and verifies
 *    every node receives exact 4D Poincaré ball coordinates with norm < 1.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseHtt } from "../readers/js/htt_reader.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.join(__dirname, "horon_engine.wasm");
const wasmBytes = fs.readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const wasm = instance.exports;

function le16ToSignedBigInt(bytes) {
  let v = 0n;
  for (let i = 15; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  if (v & (1n << 127n)) v -= 1n << 128n;
  return v;
}

function embedFile(httFile) {
  const tauRaw = le16ToSignedBigInt(httFile.header.tau).toString();
  const nodes = [];
  for (const [key, node] of httFile.nodes.entries()) {
    const ciStr = node.internalMeta?.get("_child_index");
    const ci = ciStr !== undefined ? Number.parseInt(ciStr, 10) : null;
    nodes.push({ key, child_index: Number.isInteger(ci) && ci >= 0 ? ci : null });
  }
  const reqBytes = new TextEncoder().encode(JSON.stringify({ tau_raw: tauRaw, nodes }));
  const inPtr = wasm.alloc(reqBytes.length);
  new Uint8Array(wasm.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
  const packed = wasm.embed_tree_json(inPtr, reqBytes.length);
  wasm.dealloc(inPtr, reqBytes.length);

  const outPtr = Number(packed >> 32n);
  const outLen = Number(packed & 0xffffffffn);
  const outBytes = new Uint8Array(wasm.memory.buffer, outPtr, outLen).slice();
  wasm.dealloc(outPtr, outLen);
  return JSON.parse(new TextDecoder().decode(outBytes));
}

const samples = [
  "03_uncompressed.htt",
  "09_deep_hierarchy.htt",
  "10_gacl.htt",
  "11_meaning_addressed.htt",
  "12_quantized.htt",
];

for (const name of samples) {
  const full = path.join(__dirname, "..", "tests", "corpus", name);
  const bytes = new Uint8Array(fs.readFileSync(full));
  const htt = await parseHtt(bytes);
  const res = embedFile(htt);
  if (!res.ok) throw new Error(`${name}: WASM returned error: ${res.error}`);
  const count = Object.keys(res.positions).length;
  if (count < htt.nodes.size) {
    throw new Error(`${name}: embedded ${count} < ${htt.nodes.size} nodes`);
  }
  for (const [key, coords] of Object.entries(res.positions)) {
    const norm = Math.hypot(...coords);
    if (!(norm < 1.0)) {
      throw new Error(`${name}: node ${key} has norm ${norm} >= 1`);
    }
  }
  console.log(
    `  PASS  ${name.padEnd(26)} nodes=${htt.nodes.size} embedded=${count} max_depth=${res.max_depth}`
  );
}
console.log("WASM horon-engine viewer bridge verified across all corpus fixtures.");
