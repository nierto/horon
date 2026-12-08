"""A reader for `.htt` files, implemented from the format specification.

This is the reference implementation for the conformance effort: it was
written against `docs/HTT_FORMAT.md` as the sole contract, not against the
Rust source, so that gaps in the specification surface as implementation
questions rather than being silently filled in from the original code. Every
place the spec turned out to be insufficient is recorded in SPEC_DEFECTS.md.

Scope is deliberately read-only. It recovers the *logical* state of a file —
keys, payloads, metadata and semantic coordinates — and does not attempt to
rebuild geometry (Sarkar coordinates, VP-trees, power diagrams), which the
spec describes as derived state reconstructible from the tree topology.

Usage:

    from htt_reader import read_htt
    f = read_htt("catalog.htt")
    print(f.header.version, len(f.nodes))
    print(f.nodes["/catalog/alpha/item_00000"].data)
"""

from __future__ import annotations

import binascii
import struct
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# --- Format constants, all from the specification -------------------------

MAGIC = b"HTT\0"
HEADER_SIZE = 32
SNAPSHOT_HEADER_SIZE = 8
WAL_HEADER_SIZE = 8

# Header flag bits (spec section 2).
FLAG_COMPRESSED = 1 << 0
FLAG_HAS_SEMANTIC = 1 << 3
FLAG_WAL_BLOCK_COMPRESSED = 1 << 4
FLAG_GACL = 1 << 5
FLAG_MEANING_ADDRESSED = 1 << 6
FLAG_QUANTIZED = 1 << 7

# Compression algorithm, flag bits 1-2.
ALGORITHMS = {0: "zstd", 1: "zlib", 2: "lz4", 3: "reserved"}

# Operation codes (spec section 4).
OP_INSERT = 0x01
OP_UPDATE = 0x02
OP_DELETE = 0x03
OP_SET_META = 0x04
OP_SET_SEMANTIC = 0x05
OP_EPOCH = 0x06

# Reserved semantic dimensions (spec section 7.1): indices 0-15.
RESERVED_DIMS = 16

# TQ1.9 quantization (spec section 7.3): an i16 holding value x 3^9.
TQ_SCALE = 19683
TQ_MAX = 29524

# Epoch marker flags (spec section 4.1).
EPOCH_FLAG_SPECULATIVE = 1 << 0
EPOCH_FLAG_RESTAMP = 1 << 1

# Metadata keys the writer stores for its own use rather than on the user's
# behalf. `_child_index` records sibling order so that replay is
# order-insensitive; the reference implementation writes it to disk but hides
# it from readers, so it is kept out of `Node.meta` and exposed separately.
INTERNAL_META_PREFIX = "_"

# Metadata attached to directory nodes that exist only because a descendant
# was written.
DIRECTORY_CONTENT_TYPE = "application/x-directory"


class HttError(Exception):
    """A file that cannot be parsed as `.htt` at all."""


# --- Decompression --------------------------------------------------------


def _decompress_zstd(blob: bytes, expected_len: int) -> bytes:
    """Decompress a zstd frame.

    Tries the two common Python bindings and falls back to the `zstd` CLI, so
    the reader works on hosts where no binding is installed. Any real
    packaging of this reader should depend on `zstandard` and drop the
    fallback.
    """
    try:
        import zstandard  # type: ignore

        return zstandard.ZstdDecompressor().decompress(
            blob, max_output_size=max(expected_len, 1)
        )
    except ImportError:
        pass
    try:
        import pyzstd  # type: ignore

        return pyzstd.decompress(blob)
    except ImportError:
        pass
    result = subprocess.run(
        ["zstd", "-d", "-c"], input=blob, capture_output=True, check=False
    )
    if result.returncode != 0:
        raise HttError(f"zstd decompression failed: {result.stderr.decode(errors='replace')}")
    return result.stdout


def _decompress(blob: bytes, algorithm: str, expected_len: int) -> bytes:
    if algorithm == "zstd":
        return _decompress_zstd(blob, expected_len)
    if algorithm == "zlib":
        import zlib

        return zlib.decompress(blob)
    raise HttError(f"unsupported compression algorithm: {algorithm}")


# --- Data model -----------------------------------------------------------


@dataclass
class Header:
    version: int
    flags: int
    dimension: int
    semantic_dims: int
    tau: bytes
    node_count: int
    header_crc: int

    @property
    def compressed(self) -> bool:
        return bool(self.flags & FLAG_COMPRESSED)

    @property
    def algorithm(self) -> Optional[str]:
        if not self.compressed:
            return None
        return ALGORITHMS[(self.flags >> 1) & 0b11]

    @property
    def has_semantic(self) -> bool:
        return bool(self.flags & FLAG_HAS_SEMANTIC)

    @property
    def wal_block_compressed(self) -> bool:
        return bool(self.flags & FLAG_WAL_BLOCK_COMPRESSED)

    @property
    def gacl(self) -> bool:
        return bool(self.flags & FLAG_GACL)

    @property
    def meaning_addressed(self) -> bool:
        return bool(self.flags & FLAG_MEANING_ADDRESSED)

    @property
    def quantized(self) -> bool:
        return bool(self.flags & FLAG_QUANTIZED)

    @property
    def user_dims(self) -> int:
        return max(0, self.semantic_dims - RESERVED_DIMS)

    def semantic_tail_size(self) -> int:
        """On-disk byte length of a record's semantic tail.

        Plain files store every dimension at the full Q64.64 width. Quantized
        files (spec 7.3) store user dimensions as 2-byte TQ1.9 and elide the
        reserved region entirely unless GACL is enabled.
        """
        if not self.has_semantic or self.semantic_dims == 0:
            return 0
        if not self.quantized:
            return self.semantic_dims * 16
        reserved = min(self.semantic_dims, RESERVED_DIMS) * 16 if self.gacl else 0
        return reserved + self.user_dims * 2


@dataclass
class Node:
    key: str
    data: bytes = b""
    meta: Dict[str, str] = field(default_factory=dict)
    semantic: bytes = b""
    internal_meta: Dict[str, str] = field(default_factory=dict)


@dataclass
class HttFile:
    header: Header
    nodes: Dict[str, Node]
    epoch: int = 0
    snapshot_node_count: int = 0
    wal_entries_declared: int = 0
    wal_entries_read: int = 0
    wal_base_seq: int = 0
    bounds: bytes = b""
    warnings: List[str] = field(default_factory=list)


# --- Cursor ---------------------------------------------------------------


class _Cursor:
    """Bounds-checked sequential reader over a bytes buffer."""

    def __init__(self, buf: bytes, offset: int = 0):
        self.buf = buf
        self.pos = offset

    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.remaining() < n:
            raise _Truncated()
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]


class _Truncated(Exception):
    """Ran off the end of a record — the tail is torn."""


# --- Quantized coordinates ------------------------------------------------


def dequantize_tail(disk: bytes, header: Header) -> bytes:
    """Expand a quantized semantic tail to full Q64.64 width.

    Per spec 7.3, decoding is `round(q * 2**64 / 19683)` with halves rounded
    away from zero. The reserved region is either stored full-width (GACL on)
    or implied zero.
    """
    out = bytearray()
    cursor = 0
    reserved = min(header.semantic_dims, RESERVED_DIMS)
    if header.gacl:
        width = reserved * 16
        out += disk[:width]
        cursor = width
    else:
        out += b"\x00" * (reserved * 16)

    scale = 1 << 64
    for i in range(header.user_dims):
        (q,) = struct.unpack_from("<h", disk, cursor + i * 2)
        num = q * scale
        if num >= 0:
            value = (num + TQ_SCALE // 2) // TQ_SCALE
        else:
            value = -((-num + TQ_SCALE // 2) // TQ_SCALE)
        out += value.to_bytes(16, "little", signed=True)
    return bytes(out)


def _read_semantic(cur: _Cursor, header: Header) -> bytes:
    """Read a record's semantic tail.

    An all-zero tail means "no coordinates set" rather than "positioned at the
    origin": the writer always emits a fixed-size tail, so an unset node is
    indistinguishable on disk from one at zero, and the reference
    implementation reports both as absent. Readers must collapse it the same
    way or they will disagree about which nodes are semantically placed.
    """
    size = header.semantic_tail_size()
    if size == 0:
        return b""
    raw = cur.take(size)
    coords = dequantize_tail(raw, header) if header.quantized else raw
    if not any(coords):
        return b""
    return coords


# --- Record parsing -------------------------------------------------------


def _read_metadata(cur: _Cursor) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Read a metadata block, split into (user metadata, internal metadata)."""
    count = cur.u16()
    meta: Dict[str, str] = {}
    internal: Dict[str, str] = {}
    for _ in range(count):
        klen = cur.u16()
        key = cur.take(klen).decode("utf-8")
        vlen = cur.u16()
        value = cur.take(vlen).decode("utf-8")
        if key.startswith(INTERNAL_META_PREFIX):
            internal[key] = value
        else:
            meta[key] = value
    return meta, internal


def _parse_snapshot_entries(blob: bytes, count: int, header: Header) -> List[Node]:
    """Parse node entries from the (decompressed) snapshot body."""
    cur = _Cursor(blob)
    nodes: List[Node] = []
    for _ in range(count):
        klen = cur.u16()
        key = cur.take(klen).decode("utf-8")
        dlen = cur.u32()
        data = cur.take(dlen)
        meta, internal = _read_metadata(cur)
        semantic = _read_semantic(cur, header)
        nodes.append(
            Node(key=key, data=data, meta=meta, semantic=semantic, internal_meta=internal)
        )
    if cur.pos != len(blob):
        raise HttError(
            f"snapshot has {len(blob) - cur.pos} unconsumed trailing bytes after decoding {count} entries"
        )
    return nodes


def _apply_wal_entry(cur: _Cursor, header: Header, nodes: Dict[str, Node], state: dict) -> None:
    """Parse one WAL entry, verify its CRC, and apply it to `nodes`.

    Raises _Truncated when the entry runs past the end of the buffer, which
    the caller treats as a torn tail.
    """
    start = cur.pos
    seq = cur.u32()
    op = cur.u8()
    klen = cur.u16()
    key = cur.take(klen).decode("utf-8")

    payload: dict = {}
    if op == OP_INSERT:
        dlen = cur.u32()
        payload["data"] = cur.take(dlen)
        payload["meta"], payload["internal_meta"] = _read_metadata(cur)
        payload["semantic"] = _read_semantic(cur, header)
    elif op == OP_UPDATE:
        dlen = cur.u32()
        payload["data"] = cur.take(dlen)
        payload["meta"], payload["internal_meta"] = _read_metadata(cur)
    elif op == OP_DELETE:
        pass
    elif op == OP_SET_META:
        mklen = cur.u16()
        mk = cur.take(mklen).decode("utf-8")
        mvlen = cur.u16()
        mv = cur.take(mvlen).decode("utf-8")
        payload["meta_pair"] = (mk, mv)
    elif op == OP_SET_SEMANTIC:
        payload["semantic"] = _read_semantic(cur, header)
    elif op == OP_EPOCH:
        payload["epoch_id"] = cur.u64()
        payload["epoch_flags"] = cur.u8()
    else:
        raise HttError(f"unknown WAL operation code 0x{op:02x} at sequence {seq}")

    body = cur.buf[start : cur.pos]
    stored_crc = cur.u32()
    if binascii.crc32(body) & 0xFFFFFFFF != stored_crc:
        raise _BadCrc(seq)

    # CRC verified — the entry is committed, so apply it.
    if op == OP_INSERT:
        nodes[key] = Node(
            key=key,
            data=payload["data"],
            meta=payload["meta"],
            semantic=payload["semantic"],
            internal_meta=payload["internal_meta"],
        )
    elif op == OP_UPDATE:
        node = nodes.setdefault(key, Node(key=key))
        node.data = payload["data"]
        node.meta = payload["meta"]
        node.internal_meta = payload["internal_meta"]
    elif op == OP_DELETE:
        nodes.pop(key, None)
    elif op == OP_SET_META:
        node = nodes.setdefault(key, Node(key=key))
        mk, mv = payload["meta_pair"]
        node.meta[mk] = mv
    elif op == OP_SET_SEMANTIC:
        node = nodes.setdefault(key, Node(key=key))
        node.semantic = payload["semantic"]
    elif op == OP_EPOCH:
        # Markers carry no node state; a restamp restates the counter after
        # compaction rather than sealing a new epoch.
        state["epoch"] = payload["epoch_id"]

    state["read"] += 1


class _BadCrc(Exception):
    def __init__(self, seq: int):
        self.seq = seq


# --- Top level ------------------------------------------------------------


def read_htt(path: str) -> HttFile:
    raw = open(path, "rb").read()
    if len(raw) < HEADER_SIZE:
        raise HttError("file shorter than the 32-byte header")
    if raw[0:4] != MAGIC:
        raise HttError("bad magic — not an .htt file")

    stored_crc = struct.unpack_from("<I", raw, 28)[0]
    if binascii.crc32(raw[0:28]) & 0xFFFFFFFF != stored_crc:
        raise HttError("header CRC mismatch")

    header = Header(
        version=raw[4],
        flags=raw[5],
        dimension=raw[6],
        semantic_dims=raw[7],
        tau=raw[8:24],
        node_count=struct.unpack_from("<I", raw, 24)[0],
        header_crc=stored_crc,
    )

    warnings: List[str] = []
    cur = _Cursor(raw, HEADER_SIZE)

    # Meaning-addressed files carry a bounds section between the header and
    # the snapshot (spec section 9, version 3).
    bounds = b""
    if header.meaning_addressed:
        bounds = cur.take(header.user_dims * 16)

    # --- snapshot ---
    snap_byte_len = cur.u32()
    snap_node_count = cur.u32()
    if snap_node_count != header.node_count:
        raise HttError(
            f"snapshot node count {snap_node_count} does not match header node_count {header.node_count}"
        )

    if header.compressed and snap_byte_len > 0:
        compressed_len = cur.u32()
        frame = cur.take(compressed_len)
        body = _decompress(frame, header.algorithm or "zstd", snap_byte_len)
        if len(body) != snap_byte_len:
            raise HttError(
                f"snapshot decompressed to {len(body)} bytes, header declared {snap_byte_len}"
            )
    else:
        body = cur.take(snap_byte_len)

    if header.version >= 2:
        snapshot_crc = cur.u32()
        if binascii.crc32(body) & 0xFFFFFFFF != snapshot_crc:
            raise HttError("snapshot CRC mismatch")

    nodes: Dict[str, Node] = {}
    for node in _parse_snapshot_entries(body, snap_node_count, header):
        nodes[node.key] = node

    # --- WAL ---
    wal_entries_declared = cur.u32()
    wal_base_seq = cur.u32()

    state = {"epoch": 0, "read": 0}
    if header.wal_block_compressed:
        _replay_blocks(cur, header, nodes, state, warnings)
    else:
        _replay_raw(cur, header, nodes, state, warnings)

    _materialize_ancestors(nodes)

    if state["read"] != wal_entries_declared:
        # The count is advisory (spec section 9, version 2), so a mismatch is
        # informational rather than an error.
        warnings.append(
            f"WAL header declares {wal_entries_declared} entries, recovered {state['read']}"
        )

    return HttFile(
        header=header,
        nodes=nodes,
        epoch=state["epoch"],
        snapshot_node_count=snap_node_count,
        wal_entries_declared=wal_entries_declared,
        wal_entries_read=state["read"],
        wal_base_seq=wal_base_seq,
        bounds=bounds,
        warnings=warnings,
    )


def _materialize_ancestors(nodes: Dict[str, Node]) -> None:
    """Create the directory nodes implied by every stored key.

    Writing `/a/b/c` makes `/a` and `/a/b` exist as nodes in their own right.
    Compaction persists them as ordinary entries, so a snapshot already
    contains them — but entries replayed from the WAL do not, and the
    reference implementation conjures them during replay. A reader that skips
    this reports fewer nodes than the writer believes exist, for any file that
    has not been compacted since its last write. The root is not a node.
    """
    for key in list(nodes):
        parts = [p for p in key.split("/") if p]
        for depth in range(1, len(parts)):
            ancestor = "/" + "/".join(parts[:depth])
            if ancestor not in nodes:
                nodes[ancestor] = Node(
                    key=ancestor, meta={"content_type": DIRECTORY_CONTENT_TYPE}
                )


def _replay_raw(cur: _Cursor, header: Header, nodes, state, warnings) -> None:
    while cur.remaining() > 0:
        try:
            _apply_wal_entry(cur, header, nodes, state)
        except _Truncated:
            warnings.append("WAL tail truncated — stopped at the last complete entry")
            return
        except _BadCrc as bad:
            warnings.append(f"WAL entry {bad.seq} failed CRC — tail truncated there")
            return


def _replay_blocks(cur: _Cursor, header: Header, nodes, state, warnings) -> None:
    """Replay a block-framed WAL.

    Each block is an independently decompressible frame holding 1-64 entries
    (spec section 5).
    """
    while cur.remaining() > 0:
        try:
            block_entry_count = cur.u16()
            compressed_len = cur.u32()
            frame = cur.take(compressed_len)
        except _Truncated:
            warnings.append("WAL block header truncated — stopped before it")
            return
        if block_entry_count == 0 or block_entry_count > 64:
            warnings.append(f"implausible block entry count {block_entry_count} — stopping")
            return
        try:
            body = _decompress(frame, header.algorithm or "zstd", 0)
        except HttError:
            warnings.append("WAL block failed to decompress — tail truncated there")
            return

        inner = _Cursor(body)
        for _ in range(block_entry_count):
            try:
                _apply_wal_entry(inner, header, nodes, state)
            except _Truncated:
                warnings.append("entry truncated inside a WAL block")
                return
            except _BadCrc as bad:
                warnings.append(f"WAL entry {bad.seq} failed CRC inside a block")
                return
