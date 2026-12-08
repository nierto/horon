/**
 * A reader for `.htt` files, implemented from the format specification
 * (docs/HTT_FORMAT.md in the horon repository) — the second independent
 * implementation after the Python reference reader, and the first written
 * against the post-revision spec (zero-tail rules, ancestor synthesis,
 * metadata namespaces, corrected WAL block framing).
 *
 * Environment-neutral core: `parseHtt(bytes, options)` takes a Uint8Array
 * and pure functions — it runs identically in Node and the browser. The
 * only environment-specific concern is zstd decompression:
 *
 *   - Node: the default decompressor uses node:zlib's zstd support and
 *     falls back to spawning the `zstd` CLI.
 *   - Browser: pass `options.decompress` (e.g. wrapping the `fzstd`
 *     library); uncompressed files need nothing.
 *
 * Scope is read-only logical state: keys, payloads, metadata, semantic
 * coordinates, epoch. Geometry (Sarkar, VP-trees) is derived state and out
 * of scope, per the spec's "Key insight".
 */

// --- Format constants (spec §2, §4, §7) -----------------------------------

const MAGIC = [0x48, 0x54, 0x54, 0x00]; // "HTT\0"
const HEADER_SIZE = 32;

const FLAG_COMPRESSED = 1 << 0;
const FLAG_HAS_SEMANTIC = 1 << 3;
const FLAG_WAL_BLOCK_COMPRESSED = 1 << 4;
const FLAG_GACL = 1 << 5;
const FLAG_MEANING_ADDRESSED = 1 << 6;
const FLAG_QUANTIZED = 1 << 7;

const ALGORITHMS = ["zstd", "zlib", "lz4", "reserved"];

const OP_INSERT = 0x01;
const OP_UPDATE = 0x02;
const OP_DELETE = 0x03;
const OP_SET_META = 0x04;
const OP_SET_SEMANTIC = 0x05;
const OP_EPOCH = 0x06;

const RESERVED_DIMS = 16;

// TQ1.9 (spec §7.3): i16 holding value × 3^9.
const TQ_SCALE = 19683n;
const TQ_HALF = 9841n; // floor(TQ_SCALE / 2), mirroring the reference rounding

// Reserved metadata namespace (spec §3, Metadata namespaces).
const INTERNAL_META_PREFIX = "_";
const DIRECTORY_CONTENT_TYPE = "application/x-directory";

export class HttError extends Error {}

class Truncated extends Error {}
class BadCrc extends Error {
  constructor(seq) {
    super(`WAL entry ${seq} failed CRC`);
    this.seq = seq;
  }
}

// --- CRC32 (spec Appendix A: ISO 3309, 0xEDB88320 reflected) --------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// --- Default decompressor (Node only; browsers supply their own) ----------

async function nodeDecompress(blob, algorithm) {
  if (algorithm === "zlib") {
    const zlib = await import("node:zlib");
    return new Uint8Array(zlib.inflateSync(blob));
  }
  if (algorithm !== "zstd") {
    throw new HttError(`unsupported compression algorithm: ${algorithm}`);
  }
  const zlib = await import("node:zlib");
  if (typeof zlib.zstdDecompressSync === "function") {
    return new Uint8Array(zlib.zstdDecompressSync(blob));
  }
  // Fallback: the zstd CLI. Real packaging should depend on a zstd binding.
  const { spawnSync } = await import("node:child_process");
  const result = spawnSync("zstd", ["-d", "-c"], { input: blob, maxBuffer: 1 << 28 });
  if (result.status !== 0) {
    throw new HttError(`zstd decompression failed: ${result.stderr}`);
  }
  return new Uint8Array(result.stdout);
}

// --- Cursor ----------------------------------------------------------------

class Cursor {
  constructor(bytes, offset = 0) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = offset;
  }
  remaining() {
    return this.bytes.length - this.pos;
  }
  take(n) {
    if (n < 0 || this.remaining() < n) throw new Truncated();
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  u8() {
    if (this.remaining() < 1) throw new Truncated();
    return this.view.getUint8(this.pos++);
  }
  u16() {
    if (this.remaining() < 2) throw new Truncated();
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32() {
    if (this.remaining() < 4) throw new Truncated();
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  u64() {
    if (this.remaining() < 8) throw new Truncated();
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true });

// --- Header ----------------------------------------------------------------

export class Header {
  constructor(bytes) {
    this.version = bytes[4];
    this.flags = bytes[5];
    this.dimension = bytes[6];
    this.semanticDims = bytes[7];
    this.tau = bytes.slice(8, 24);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.nodeCount = view.getUint32(24, true);
    this.headerCrc = view.getUint32(28, true);
  }
  get compressed() {
    return (this.flags & FLAG_COMPRESSED) !== 0;
  }
  get algorithm() {
    return this.compressed ? ALGORITHMS[(this.flags >> 1) & 0b11] : null;
  }
  get hasSemantic() {
    return (this.flags & FLAG_HAS_SEMANTIC) !== 0;
  }
  get walBlockCompressed() {
    return (this.flags & FLAG_WAL_BLOCK_COMPRESSED) !== 0;
  }
  get gacl() {
    return (this.flags & FLAG_GACL) !== 0;
  }
  get meaningAddressed() {
    return (this.flags & FLAG_MEANING_ADDRESSED) !== 0;
  }
  get quantized() {
    return (this.flags & FLAG_QUANTIZED) !== 0;
  }
  get userDims() {
    return Math.max(0, this.semanticDims - RESERVED_DIMS);
  }
  /** On-disk byte length of a record's semantic tail (spec §7, §7.3). */
  semanticTailSize() {
    if (!this.hasSemantic || this.semanticDims === 0) return 0;
    if (!this.quantized) return this.semanticDims * 16;
    const reserved = this.gacl ? Math.min(this.semanticDims, RESERVED_DIMS) * 16 : 0;
    return reserved + this.userDims * 2;
  }
}

// --- Quantized tails (spec §7.3) -------------------------------------------

function bigintToLe16(value) {
  const out = new Uint8Array(16);
  let v = BigInt.asUintN(128, value); // two's complement
  for (let i = 0; i < 16; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Expand a quantized tail to full Q64.64 width: round(q × 2^64 / 19683),
 *  halves away from zero, reserved region stored (GACL) or implied zero. */
export function dequantizeTail(disk, header) {
  const reserved = Math.min(header.semanticDims, RESERVED_DIMS);
  const out = new Uint8Array(header.semanticDims * 16);
  let cursor = 0;
  if (header.gacl) {
    out.set(disk.subarray(0, reserved * 16), 0);
    cursor = reserved * 16;
  }
  const view = new DataView(disk.buffer, disk.byteOffset, disk.byteLength);
  for (let i = 0; i < header.userDims; i++) {
    const q = BigInt(view.getInt16(cursor + i * 2, true));
    const num = q << 64n;
    const value =
      num >= 0n ? (num + TQ_HALF) / TQ_SCALE : -((-num + TQ_HALF) / TQ_SCALE);
    out.set(bigintToLe16(value), (RESERVED_DIMS + i) * 16);
  }
  return out;
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== 0) return false;
  return true;
}

/** Read a semantic tail; the all-zero tail encodes "not set" (spec §7,
 *  "The zero tail means not set") and collapses to empty. */
function readSemantic(cur, header) {
  const size = header.semanticTailSize();
  if (size === 0) return new Uint8Array(0);
  const raw = cur.take(size);
  const coords = header.quantized ? dequantizeTail(raw, header) : raw.slice();
  return isAllZero(coords) ? new Uint8Array(0) : coords;
}

// --- Records ----------------------------------------------------------------

/** Metadata block → { meta, internalMeta } (spec §3, Metadata namespaces). */
function readMetadata(cur) {
  const count = cur.u16();
  const meta = new Map();
  const internalMeta = new Map();
  for (let i = 0; i < count; i++) {
    const key = utf8.decode(cur.take(cur.u16()));
    const value = utf8.decode(cur.take(cur.u16()));
    (key.startsWith(INTERNAL_META_PREFIX) ? internalMeta : meta).set(key, value);
  }
  return { meta, internalMeta };
}

function makeNode(key) {
  return {
    key,
    data: new Uint8Array(0),
    meta: new Map(),
    internalMeta: new Map(),
    semantic: new Uint8Array(0),
  };
}

function parseSnapshotEntries(body, count, header) {
  const cur = new Cursor(body);
  const nodes = [];
  for (let i = 0; i < count; i++) {
    const key = utf8.decode(cur.take(cur.u16()));
    const data = cur.take(cur.u32()).slice();
    const { meta, internalMeta } = readMetadata(cur);
    const semantic = readSemantic(cur, header);
    nodes.push({ key, data, meta, internalMeta, semantic });
  }
  if (cur.pos !== body.length) {
    throw new HttError(
      `snapshot has ${body.length - cur.pos} unconsumed trailing bytes after decoding ${count} entries`,
    );
  }
  return nodes;
}

function applyWalEntry(cur, header, nodes, state) {
  const start = cur.pos;
  const seq = cur.u32();
  const op = cur.u8();
  const key = utf8.decode(cur.take(cur.u16()));

  const payload = {};
  switch (op) {
    case OP_INSERT: {
      payload.data = cur.take(cur.u32()).slice();
      Object.assign(payload, readMetadata(cur));
      payload.semantic = readSemantic(cur, header);
      break;
    }
    case OP_UPDATE: {
      payload.data = cur.take(cur.u32()).slice();
      Object.assign(payload, readMetadata(cur));
      break;
    }
    case OP_DELETE:
      break;
    case OP_SET_META: {
      payload.metaKey = utf8.decode(cur.take(cur.u16()));
      payload.metaValue = utf8.decode(cur.take(cur.u16()));
      break;
    }
    case OP_SET_SEMANTIC: {
      payload.semantic = readSemantic(cur, header);
      break;
    }
    case OP_EPOCH: {
      payload.epochId = cur.u64();
      payload.epochFlags = cur.u8();
      break;
    }
    default:
      throw new HttError(`unknown WAL operation code 0x${op.toString(16)} at seq ${seq}`);
  }

  const body = cur.bytes.subarray(start, cur.pos);
  const storedCrc = cur.u32();
  if (crc32(body) !== storedCrc) throw new BadCrc(seq);

  switch (op) {
    case OP_INSERT: {
      // Explicit re-INSERT of an existing key (ancestor-race duplicate) is
      // skipped per spec §4 "Implicit ancestors"; last-write-wins is fine
      // for our map semantics since duplicates are byte-identical.
      const node = makeNode(key);
      node.data = payload.data;
      node.meta = payload.meta;
      node.internalMeta = payload.internalMeta;
      node.semantic = payload.semantic;
      nodes.set(key, node);
      break;
    }
    case OP_UPDATE: {
      const node = nodes.get(key) ?? makeNode(key);
      node.data = payload.data;
      node.meta = payload.meta;
      node.internalMeta = payload.internalMeta;
      nodes.set(key, node);
      break;
    }
    case OP_DELETE:
      nodes.delete(key);
      break;
    case OP_SET_META: {
      const node = nodes.get(key) ?? makeNode(key);
      node.meta.set(payload.metaKey, payload.metaValue);
      nodes.set(key, node);
      break;
    }
    case OP_SET_SEMANTIC: {
      const node = nodes.get(key) ?? makeNode(key);
      // A zero tail already collapsed to empty in readSemantic — which is
      // exactly the spec's "clear" semantics for SET_SEMANTIC of zeros.
      node.semantic = payload.semantic;
      nodes.set(key, node);
      break;
    }
    case OP_EPOCH: {
      state.epoch = payload.epochId > state.epoch ? payload.epochId : state.epoch;
      break;
    }
  }
  state.read += 1;
}

/** Spec §4 "Implicit ancestors": synthesis after replay is idempotent over
 *  explicit entries, so one implementation serves files from both eras. */
function materializeAncestors(nodes) {
  for (const key of [...nodes.keys()]) {
    const parts = key.split("/").filter(Boolean);
    for (let depth = 1; depth < parts.length; depth++) {
      const ancestor = "/" + parts.slice(0, depth).join("/");
      if (!nodes.has(ancestor)) {
        const node = makeNode(ancestor);
        node.meta.set("content_type", DIRECTORY_CONTENT_TYPE);
        nodes.set(ancestor, node);
      }
    }
  }
}

// --- Top level --------------------------------------------------------------

/**
 * Parse a `.htt` file from bytes.
 *
 * @param {Uint8Array} bytes - the whole file
 * @param {{decompress?: (blob: Uint8Array, algorithm: string) => Promise<Uint8Array>}} [options]
 * @returns {Promise<{header: Header, nodes: Map<string, object>, epoch: bigint,
 *           snapshotNodeCount: number, walEntriesDeclared: number,
 *           walEntriesRead: number, walBaseSeq: number, bounds: Uint8Array,
 *           warnings: string[]}>}
 */
export async function parseHtt(bytes, options = {}) {
  const decompress = options.decompress ?? nodeDecompress;

  if (bytes.length < HEADER_SIZE) throw new HttError("file shorter than the 32-byte header");
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== MAGIC[i]) throw new HttError("bad magic — not an .htt file");
  }
  if (crc32(bytes.subarray(0, 28)) !== new DataView(bytes.buffer, bytes.byteOffset).getUint32(28, true)) {
    throw new HttError("header CRC mismatch");
  }

  const header = new Header(bytes);
  const warnings = [];
  const cur = new Cursor(bytes, HEADER_SIZE);

  // v3 bounds section sits between header and snapshot (spec §1).
  let bounds = new Uint8Array(0);
  if (header.meaningAddressed) {
    bounds = cur.take(header.userDims * 16).slice();
  }

  // --- snapshot (spec §3) ---
  const snapByteLen = cur.u32();
  const snapNodeCount = cur.u32();
  if (snapNodeCount !== header.nodeCount) {
    throw new HttError(
      `snapshot node count ${snapNodeCount} does not match header node_count ${header.nodeCount}`,
    );
  }

  let body;
  if (header.compressed && snapByteLen > 0) {
    const frame = cur.take(cur.u32());
    body = await decompress(frame, header.algorithm ?? "zstd");
    if (body.length !== snapByteLen) {
      throw new HttError(
        `snapshot decompressed to ${body.length} bytes, header declared ${snapByteLen}`,
      );
    }
  } else {
    body = cur.take(snapByteLen);
  }

  if (header.version >= 2) {
    const snapshotCrc = cur.u32();
    if (crc32(body) !== snapshotCrc) throw new HttError("snapshot CRC mismatch");
  }

  const nodes = new Map();
  for (const node of parseSnapshotEntries(body, snapNodeCount, header)) {
    nodes.set(node.key, node);
  }

  // --- WAL (spec §4, §5) ---
  const walEntriesDeclared = cur.u32();
  const walBaseSeq = cur.u32();

  const state = { epoch: 0n, read: 0 };
  if (header.walBlockCompressed) {
    await replayBlocks(cur, header, nodes, state, warnings, decompress);
  } else {
    replayRaw(cur, header, nodes, state, warnings);
  }

  materializeAncestors(nodes);

  if (state.read !== walEntriesDeclared) {
    // Advisory since v2 (spec §9) — informational, not an error.
    warnings.push(
      `WAL header declares ${walEntriesDeclared} entries, recovered ${state.read}`
    );
  }

  return {
    header,
    nodes,
    epoch: state.epoch,
    snapshotNodeCount: snapNodeCount,
    walEntriesDeclared,
    walEntriesRead: state.read,
    walBaseSeq,
    bounds,
    warnings,
  };
}

function replayRaw(cur, header, nodes, state, warnings) {
  while (cur.remaining() > 0) {
    try {
      applyWalEntry(cur, header, nodes, state);
    } catch (e) {
      if (e instanceof Truncated) {
        warnings.push("WAL tail truncated — stopped at the last complete entry");
        return;
      }
      if (e instanceof BadCrc) {
        warnings.push(`WAL entry ${e.seq} failed CRC — tail truncated there`);
        return;
      }
      throw e;
    }
  }
}

async function replayBlocks(cur, header, nodes, state, warnings, decompress) {
  while (cur.remaining() > 0) {
    let blockEntryCount, frame;
    try {
      blockEntryCount = cur.u16();
      frame = cur.take(cur.u32());
    } catch (e) {
      if (e instanceof Truncated) {
        warnings.push("WAL block header truncated — stopped before it");
        return;
      }
      throw e;
    }
    if (blockEntryCount === 0 || blockEntryCount > 64) {
      warnings.push(`implausible block entry count ${blockEntryCount} — stopping`);
      return;
    }
    let body;
    try {
      body = await decompress(frame, header.algorithm ?? "zstd");
    } catch {
      warnings.push("WAL block failed to decompress — tail truncated there");
      return;
    }
    const inner = new Cursor(body);
    for (let i = 0; i < blockEntryCount; i++) {
      try {
        applyWalEntry(inner, header, nodes, state);
      } catch (e) {
        if (e instanceof Truncated) {
          warnings.push("entry truncated inside a WAL block");
          return;
        }
        if (e instanceof BadCrc) {
          warnings.push(`WAL entry ${e.seq} failed CRC inside a block`);
          return;
        }
        throw e;
      }
    }
  }
}
