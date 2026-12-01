# HTT_FORMAT.md — defects found by independent implementation

Method: implement a complete `.htt` reader using `docs/HTT_FORMAT.md` as the
sole contract, then grade it against the conformance corpus. Every behaviour
the reader had to get right that the specification does not state is recorded
below. Each entry gives the evidence, the consequence for an implementer who
follows the spec faithfully, and the proposed patch.

**Caveat on method.** Parts of the Rust implementation had been read earlier in
the same working session, so this is not a clean-room exercise. The test
applied to every decision was therefore "which line of the spec tells me
this?" — a behaviour is logged as a defect when the answer is "none", whether
or not it was already known. Defects 1-3 were found the honest way: as
conformance failures against the corpus, in a reader that had implemented the
spec as written. Defects 4-6 were found earlier while building the corpus.
Defects 7-9 are inconsistencies noticed while reading the spec as a contract.

Status after the fixes below: **15/15 corpus cases pass**, and the reader also
recovers the 1500-node v1 scale fixture with a node count identical to the
reference implementation's.

**Rulings (owner, 2026-07-25).** Defect 1: resolved in code — `set_semantic`
rejects the all-zero vector and a new `clear_semantic()` is the explicit
unplace operation; WAL replay normalizes zero tails to "unset" for parity
with snapshot load. Defect 2: resolved in code — `put()` now logs explicit
INSERT entries for the ancestors it creates (parents-first, before the
leaf), so a replica built from the WAL matches the primary; readers still
synthesize ancestors for files written by older code. Defect 6: ruling
deferred pending an empirical Windows lock-semantics run (`examples/
lock_probe.rs` in gFile, since renamed horon). The spec revision incorporating all of this is
pending and should be written against the post-ruling behaviour.

---

## 1. An all-zero semantic tail means "unset", not "the origin"

**Severity: critical — silent semantic divergence.**

Section 7 states that each snapshot entry and INSERT record carries
`semantic_dims × 16` bytes of coordinates. The writer always emits that tail,
so a node whose coordinates were never set is byte-identical to one placed
exactly at zero. The reference implementation reports the former as having no
coordinates at all.

*Evidence:* 13 of 15 corpus cases initially failed with `semantic coords
differ (expected 0B, got 320B)`. Every implicit directory node and every node
written without `set_semantic` is affected.

*Consequence:* a spec-faithful reader reports coordinates for nodes the writer
considers unplaced, so "which nodes are semantically positioned?" — the
question every semantic query depends on — gets a different answer in every
independent implementation.

*Patch:* state in §7 that an all-zero tail is the encoding of "no coordinates
set", that readers MUST collapse it to absent, and that writers therefore
cannot place a node at exact zero in every dimension.

## 2. Writing a key materializes its ancestors as nodes

**Severity: critical — node counts disagree.**

Writing `/a/b/c` causes `/a` and `/a/b` to exist as nodes carrying
`content_type: application/x-directory` and no data. Compaction persists them
as ordinary snapshot entries — so a compacted file *looks* self-describing —
but entries replayed from the WAL do not include them, and the reference
conjures them during replay. The root `/` is not a node.

*Evidence:* corpus cases `13_epochs` and `15_torn_tail` were missing
`/timeline`, `/timeline/round_0..2` and `/intact`; the same files' compacted
counterparts had them present as real entries.

*Consequence:* any reader that skips this disagrees about node count and about
`children()`/`list()` results for every file not compacted since its last
write — i.e. the normal state of a live file.

*Patch:* document ancestor materialization in §4 (replay) and §6 (lifecycle),
including the directory `content_type` and the exclusion of the root.

## 3. `_`-prefixed metadata is a reserved internal namespace

**Severity: high — internal fields leak into user data.**

`_child_index` is written into the metadata block of persisted entries, and
the reference implementation hides it from readers. §9 mentions the key once,
in passing, when explaining why v3 replay is order-insensitive; nothing states
that it is internal, that it will appear in the metadata block a reader parses,
or that a namespace is reserved.

*Evidence:* every corpus case initially reported
`metadata differs (actual-only {'_child_index': '...'})`.

*Consequence:* implementations either surface a private writer field as user
metadata, or strip a key they were never told to expect. A wrapper that
round-trips metadata could also drop `_child_index`, breaking replay ordering.

*Patch:* declare in §3 that metadata keys beginning with `_` are reserved for
the format, MUST be preserved byte-for-byte on rewrite, and SHOULD NOT be
presented as user metadata. List the currently defined keys.

## 4. Some metadata the read API returns is never in the file

**Severity: high — unimplementable expectations.**

The reference read API returns `key`, `size`, `created_at` and `updated_at`
for every node. None are persisted; all four are synthesized during replay
(`created_at`/`updated_at` from the wall clock). No independent implementation
can produce them.

*Evidence:* found while building the corpus oracle — the first generated dumps
contained wall-clock timestamps and were not reproducible between runs.

*Consequence:* a conformance oracle built naively from the reference API
demands fields that cannot be read from the bytes; worse, an implementer might
conclude the format is nondeterministic.

*Patch:* add a short "synthesized vs persisted" subsection to §3 listing these
four keys as API conveniences that are not part of the format.

## 5. WAL block framing does not match the implementation

**Severity: high — wrong and more dangerous than the truth.**

§5 states: "New entries append to the current (last) block. When a block
reaches 64 entries, it is sealed and compressed; the next entry starts a new
block." The writer never revisits a block: each flush emits one or more fresh
blocks holding exactly that flush's pending entries, chunked at a maximum of
64.

*Evidence:* `05_wal_live` (default flush-every-append) contains 48 entries in
**48 single-entry blocks**; `06_wal_batched` (batch size 8) contains 40 entries
in **5 blocks of 8**.

*Consequence:* an implementer building a writer from §5 would decompress,
extend and recompress the tail block in place — a read-modify-write where the
format actually only requires an append, and one that turns a crash during
write into corruption of up to 64 previously-committed entries.

*Patch:* rewrite the §5 paragraph to describe flush-sized blocks of 1-64
entries, and state explicitly that written blocks are immutable.

## 6. The advisory file lock is undocumented

**Severity: high — silent corruption for concurrent writers.**

The implementation takes a non-blocking exclusive `flock` on open and relies
on it as its only inter-process protection. The specification never mentions
locking.

*Consequence:* a wrapper that writes without taking the lock is invisible to
the reference implementation's protection, and two writers interleave appends
into the same file. The failure mode is data loss, not an error.

*Patch:* add a "Concurrency" section: writers MUST hold an exclusive advisory
lock on the main file for the duration of a write; readers of a live file
SHOULD expect a torn tail and recover per §4.

## 7. The file-structure diagram omits the v3 bounds section

**Severity: medium — misparses every meaning-addressed file.**

§1 and §2 present the layout as header → snapshot → WAL. Meaning-addressed
files interpose a `user_dims × 16` byte bounds section between the header and
the snapshot, which is documented only in §9's version-3 paragraph.

*Consequence:* an implementer working from the structure diagram parses the
bounds section as the snapshot header and fails on every v3 file.

*Patch:* show the optional bounds section in the §1 diagram and cross-reference
it from §2.

## 8. §6 "Create" specifies a version byte that is never written

**Severity: low — stale.**

§6 step 1 says "Write header (32 bytes): magic, **version=1**". Writers emit 2,
or 3/4 when the corresponding flag is set. (The same drift appears in the Rust
`src/header.rs` module docstring, which still says "version (1–3)" although
version 4 exists.)

*Patch:* say "the highest version required by the enabled features".

## 9. §6 and §3 disagree about compaction ordering

**Severity: low — contradictory, though §3 is authoritative in practice.**

§6 Compaction step 2 says the new snapshot is written "with all live nodes in
insertion order". §3 says compaction of a file with user semantic dims sorts by
`(depth, hilbert_index, key)`, and that v3 files use pure global-Hilbert order.

*Patch:* replace §6's clause with a cross-reference to §3.

---

## Corpus coverage gap (not a spec defect)

The conformance corpus has no **format v1** case, even though v1 files exist in
the wild, the committed scale fixture is v1, and §9 requires v2+ readers to
accept them. The v1 path is currently exercised only by a Rust test.
`gen_fixture` can already emit v1; adding an equivalent case to `gen_corpus`
would close this.

## What the specification got right

Worth recording, since the list above is one-sided: the 32-byte header, the
snapshot and WAL record layouts, the operation codes, the CRC coverage rules,
the torn-tail recovery semantics, and the TQ1.9 quantized tail (including the
rounding rule) were each precise enough to implement correctly on the first
attempt, with no reference to the source. The format itself is in good shape;
what is missing is a handful of behaviours that live only in the code.
