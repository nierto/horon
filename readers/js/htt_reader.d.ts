/**
 * TypeScript definitions for @geodineum/horon-reader (`.htt` file reader).
 */

export class HttError extends Error {}

export type CompressionAlgorithm = "zstd" | "zlib" | "lz4" | "reserved";

export type DecompressFn = (
  blob: Uint8Array,
  algorithm: CompressionAlgorithm | string
) => Promise<Uint8Array> | Uint8Array;

export interface ParseHttOptions {
  /**
   * Custom decompressor for compressed snapshots and WAL blocks.
   * Defaults to Node's built-in `node:zlib` (with `zstd` CLI fallback).
   * In the browser, supply e.g. `async (blob) => fzstd.decompress(blob)`;
   * uncompressed `.htt` files need no decompressor.
   */
  decompress?: DecompressFn;
}

export class Header {
  readonly version: number;
  readonly flags: number;
  readonly dimension: number;
  readonly semanticDims: number;
  /** Raw 16-byte little-endian Q64.64 tau parameter. */
  readonly tau: Uint8Array;
  readonly nodeCount: number;
  readonly headerCrc: number;

  constructor(bytes: Uint8Array);

  get compressed(): boolean;
  get algorithm(): CompressionAlgorithm | null;
  get hasSemantic(): boolean;
  get walBlockCompressed(): boolean;
  get gacl(): boolean;
  get meaningAddressed(): boolean;
  get quantized(): boolean;
  get userDims(): number;
  /** On-disk byte length of a record's semantic tail. */
  semanticTailSize(): number;
}

export interface HttNode {
  key: string;
  data: Uint8Array;
  meta: Map<string, string>;
  internalMeta: Map<string, string>;
  /** Full Q64.64 little-endian semantic coordinate bytes (16 bytes/dim), or empty if unset. */
  semantic: Uint8Array;
}

export interface HttFile {
  header: Header;
  nodes: Map<string, HttNode>;
  epoch: bigint;
  snapshotNodeCount: number;
  walEntriesDeclared: number;
  walEntriesRead: number;
  walBaseSeq: number;
  /** Raw Q64.64 min/max bounds for meaning-addressed files (16 bytes/user dim), else empty. */
  bounds: Uint8Array;
  warnings: string[];
}

export function crc32(bytes: Uint8Array): number;

export function dequantizeTail(disk: Uint8Array, header: Header): Uint8Array;

export function parseHtt(
  bytes: Uint8Array,
  options?: ParseHttOptions
): Promise<HttFile>;
