# kv-tier

**Zero-dependency park/restore tier for large binary blobs — LLM KV caches
first — on a 4KiB-grain io_uring block store with sha256-per-block
receipts.** S0 of the Thor-native KV-tier design (QB3b). Rust 2021,
MSRV 1.74, one crate, one binary, no dependencies at all.

```
  llama.cpp slot  --state bytes-->  kv-tier  --io_uring-->  NVMe file
       ^                               |
       |                               +--> receipts (sha256, hash-chained journal)
       +--------- restore into the same unified pages the GPU reads
```

## Lineage

Built to `~/fleet-handoff/grok-lanes/qb3b-mflashkv-thor/report.md` (S0,
§3–§5) on the corrected KV arithmetic: **qwen4 131k-context q8_0 ≈ 1.72
GiB per session** (10 QSA layers 10,880 B + indexer 2,720 B/token q8_0 =
13.28 KiB/token × 131,072 + ~63 MiB fixed GDN state — NOT the 5.4 GiB the
original brief's dense-attention count implied). The default test payload
is exactly **1,845,493,760 B**.

### Relationship to MFlashKV (stated honestly)

**Inspired-by, deliberately leaner — this is not a port.** MFlashKV is a
GPU-initiated 4KiB block transport (IoLink/lkey/doorbell/RoCE/staging
slots) built to cross the GPU↔SSD memory split. On Thor there is no split
to cross: CPU, GPU and NVMe share one 122 GiB coherent pool, so the entire
transport is deleted (§1): no IoContext/IoLink/IoBuffer/IoBatch types, no
`lkey`, no doorbell export, no kernel module, no staging copies, no
peer-memory registration, no GPU-side LRU. What was kept, from §4's four
concepts: **Tier, Session(→manifest), BlockId, Receipt**, with Batch as
internal method-level waves, not a caller-facing type.

## Quickstart

```bash
# park a 1.72 GiB KV blob (streaming — never loads it all into RAM)
kv-tier park   --tier /srv/kv --session 0x1 --backend auto blob.bin
# later, on this or any process with access to the tier dir:
kv-tier resume --tier /srv/kv --session 0x1 out.bin            # warm (default)
kv-tier resume --tier /srv/kv --session 0x1 out.bin --cold     # O_DIRECT + qd
kv-tier verify --tier /srv/kv --session 0x1                    # re-hash, no materialization
kv-tier list   --tier /srv/kv
kv-tier evict  --tier /srv/kv --bytes 4294967296               # LRU, returns evicted set
kv-tier journal-verify --tier /srv/kv
```

Exit codes (fleet convention): `0` ok · `1` integrity finding (digest
mismatch, tombstone, broken chain) · `2` usage/IO error.

Library use:

```rust
use kv_tier::{Tier, OpenOpts, SessionId, ResumeMode};
let mut t = Tier::open(OpenOpts::default())?;            // dir kv-tier-data/
let r = t.park_file(SessionId(1), "blob.bin".as_ref())?; // receipt, journaled
t.resume(SessionId(1), &mut dst_file, ResumeMode::Warm)?; // verifies per block
```

## API surface (as shipped)

| Item | Role |
|---|---|
| `Tier::open(OpenOpts)` | handle over a tier dir (blocks/, manifests/, journal.jsonl) |
| `Tier::park_file / park_bytes / park_reader` | stream a blob in, write blocks + manifest, fdatasync, receipt |
| `Tier::resume(session, dst, Warm|Cold)` | restore + per-block verify; mismatch **refuses** |
| `Tier::verify(session)` | re-hash in place, no materialization |
| `Tier::evict_lru(bytes)` | LRU by last-touch; unlink blocks + tombstone manifest; returns evicted list |
| `Tier::list / stat` | inventory (warm/cold/evicted), per-session manifest |
| `Tier::pin / drop_session` | LRU protection / hard delete |
| `Tier::journal_verify` | re-walk the receipt chain |
| `Receipt`, `Journal`, `Manifest`, `SessionId(u64)`, `BlockId(u64)` | the four §4 concepts + chain types |

`OpenOpts` knobs (all runtime, all receipt-visible): `queue_depth` (128),
`block_bytes` (1 MiB), `io_chunk_bytes` (128 KiB), `backend` (Auto/Uring/
Buffered), `sqpoll` (**off**), `registered_buffers` (off),
`direct_when_cold` (true).

## The zero-dep io_uring decision

QB3b §5: "the ring is three syscalls and two mmaps." Chosen route:
**inline `svc #0` via stable `core::arch::asm!`** — one 7-arg syscall
wrapper in `src/uring.rs`, no libc, no build script, stable since Rust
1.59. Rejected: (b) "mini-libc syscall wrapper" — on stable Rust that
IS route (a) with extra steps; there is no libc-free non-asm way to
enter the kernel; (c) `libc`/`io-uring`/`rustix` crates — forbidden by
the house zero-dep gate for ~10 syscall numbers.

All `unsafe` lives in `src/uring.rs` plus one documented `from_raw_fd`
(fd injection) in the buffered backend's cold path. KAT:
`tests/uring_kat.rs` writes + reads a scratch file through the raw ring
(buffered, O_DIRECT, and registered-buffer) and checks sha256. Two real
ABI bugs were caught this way (aarch64 `O_DIRECT` is `0o200000`, not the
asm-generic `0o40000`; `io_cqring_offsets` field widths) — which is the
argument for the KAT existing.

**Fallback backend**: std::fs buffered; its cold path opens O_DIRECT via
the same raw `openat` (the "opened-fd injection" option from the brief).
`BackendPref::Auto` falls back with the reason recorded in every
receipt's `note` — never silent.

## Receipts

Every park/resume/verify/evict/drop/pin returns a `kv-tier-receipt/v1`
JSON (also the CLI's stdout) and appends it to `<tier>/journal.jsonl`,
hash-chained: each line carries `prev = sha256(previous line's bytes)`
(genesis 64 zeros), plus a monotonic `seq`. Fleet-cell chaining pattern,
standalone implementation — no fleet-cell dependency.

Schema: `schema, op, session, backend, queue_depth, block_bytes, bytes,
blocks, total_sha256?, detail{block_sha256s|verified+mismatches|evicted+
freed+skipped_pinned}, timings_ms{read,write,sync|verify,total,…},
io{chunks,submits,bytes}, loadavg[3], contended, note?, created_at`.
`contended` = 1-min loadavg ≥ 6.0 (fleet burst rule), read from
`/proc/loadavg` via std::fs.

## Measurements consumed (kv-tier-measurements lane, 2027-01-01)

`~/fleet-handoff/reports/kv-tier-measurements.md` landed mid-build; this
S0's defaults were validated against it, and **every shipped default
stands as configured**:

- **F2 NOT TRIGGERED** — sequential O_DIRECT 128KiB QD32 measured
  **5,749 MB/s** (19× the 300 MB/s durability-only trip). Full hibernate
  role stands; cold path stays as designed.
- **Request size**: `max_hw_sectors_kb=128` → `io_chunk_bytes` default
  128 KiB confirmed optimal (1 MiB app-requests split to the same rate).
- **Depth**: 4K random tops at ~116k IOPS == device-bound at QD32;
  QD128 adds only queueing → `queue_depth=128` default is safe (never
  below device), and **`sqpoll` stays OFF** — the lane's own rule: CPU
  path is not the limiter.
- **E3 integrity**: park-leg digest equality held for the lane
  (sha `bc4a873f…` across copies); same-size test payload adopted
  (1,845,493,760 B).
- **Park timing reality**: SLC burst 0.9–1.7 GB/s, post-cliff steady
  70–250 MB/s → serialize parks away from latency-sensitive windows
  (documented behavior; no format change needed).
- **F4**: S2 doorbell stays killed (BAR EACCES non-root + GPU@domain0000
  vs NVMe@domain0005, no peer path) — consistent with this crate being
  host-side only.
- Known S0 limit, honestly: cold reads pipeline within one block
  (in-flight = `block_bytes/io_chunk_bytes` = 8), not across blocks; the
  lane's clean-device QD8-128K figure (~1.2 GB/s) is what the cold path
  targets today; cross-block QD32+ is an S1 knob if ever needed. Our own
  1.72 GiB leg under CONTENDED (load 5.9→8.3, writeback behind park)
  still restored byte-exact in ≤90 s.

**Flip-trigger status**: F2 clear · F3 restore-side clear (prefill rate
casey-gated) · F4 S2 closed pending root-errno confirm (non-root witnessed
negative) · F1/F5 gated on model-load windows. None of the shipped
S0 surface depends on any pending trigger.

## Testing

`cargo test` (debug, big leg auto-skips) ·
`KV_TIER_BIG=1 cargo test --release` (adds the 1.72 GiB courtesy leg;
skips itself if loadavg > 6, recording the skip).

| Suite | Covers |
|---|---|
| `sha256_kat` | empty, "abc", 1M×'a', 448-bit vector, 64-B exact block, 55/56-B padding boundary — external vectors (NIST + coreutils cross-pin) |
| `uring_kat` | raw ring write+fsync+read+O_DIRECT+READ_FIXED digest KAT |
| `roundtrip` | 1 MiB / 64 MiB / 1.72 GiB park→verify→warm→cold byte-exact, journal + manifest agreement |
| `discrimination` | flipped byte → refusal naming the exact block id; truncated manifest → clean error; tombstone resume → refusal naming the session; double-park → refused |
| `backend_parity` | uring ≡ buffered: same per-block + total digests, all 4 backend×mode resumes byte-exact |
| `journal` | chain continuity across reopen; tamper + orphan-tail detection; canonical receipt form |
| `lru` | evict order, pins, partial-freedom note, tombstone finding, drop semantics |
| `cli` | all commands via `CARGO_BIN_EXE`, exit codes 0/1/2 |

## What S0 deliberately is not

No CUDA path (S1), no GPU doorbell (S2 — killed per §8/E4), no kernel
module, no live per-token sparse attention, no second KV copy, no
content-addressed dedup (BlockId is positional; per-block sha256s make
dedup a format-compatible later step). `resume` writes through a
`&mut dyn Write`; integrating with llama.cpp Seam A (state_seq buffers)
is the sidecar's job, not the tier's.

## Housekeeping

- License: MIT OR Apache-2.0 (mirrors `eval-seal`/`write-witness`).
- Author: SuperInstance (Casey DiGennaro).
- MSRV: **1.74** — full suite verified on the isolated
  `1.74-aarch64-unknown-linux-gnu` toolchain on this box (and on
  1.100.1).
- `cargo clippy --all-targets -- -D warnings` clean, `cargo fmt` clean,
  `unsafe` confined to `src/uring.rs` (+ one documented `from_raw_fd`).
