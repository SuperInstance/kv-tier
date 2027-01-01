# Changelog

All notable changes to `kv-tier` are documented here. The format follows
Keep-a-Changelog; the project adheres to Semantic Versioning.

## [0.1.0] — 2027-01-01 — S0 (first release, Thor)

Initial ship of the S0 stage of the QB3b Thor-native KV-tier design
(`~/fleet-handoff/grok-lanes/qb3b-mflashkv-thor/report.md` §3–§5):
zero-dependency Rust library + CLI for parking and restoring large binary
blobs (LLM KV caches first) through a 4KiB-grain io_uring block store with
sha256-per-block receipts.

### Added

- **`uring` module** — raw aarch64 syscalls (`io_uring_setup/enter/
  register`, `openat`, `mmap`) via stable `core::arch::asm!` `svc #0`;
  full unsafe isolation (the crate's only unsafe module) + ABI size pins;
  SQPOLL runtime option (default off), registered buffers runtime option
  (default off). O_DIRECT constant taken from the aarch64 header
  (`0o200000`), not asm-generic.
- **Block store** — positional `BlockId`, `block_bytes` default 1 MiB
  (256 × 4KiB), files zero-padded to the 4KiB grain so O_DIRECT reads stay
  aligned; wave-based submit/wait batching at `queue_depth` (128) ×
  `io_chunk_bytes` (128 KiB, = measured `max_hw_sectors_kb`).
- **`Tier` API** — `park_file` / `park_bytes` / `park_reader`,
  `resume(Warm|Cold)` (warm buffered default per design §2; cold
  O_DIRECT via the ring), `verify` (in-place re-hash), `evict_lru` (LRU by
  last touch, tombstone manifests, evicted list returned — never silent),
  `list` / `stat` / `pin` / `drop_session`, `journal_verify`.
- **Manifests** — `kv-tier-manifest/v1` canonical JSON, atomic
  tmp+rename writes; total + per-block sha256, backend, queue depth,
  io_stats, timestamps; total parse (truncated/corrupt → clean error, no
  panic). Warmth claims are per Tier instance: reopen demotes `warm` →
  `cold`.
- **Receipts + journal** — `kv-tier-receipt/v1` on every mutating or
  verifying op: per-leg timings, io accounting, backend, queue depth,
  `/proc/loadavg` triple + `contended` flag (≥6.0 gate). Hash-chained
  JSONL journal (`prev` = sha256 of previous line, genesis 64 zeros),
  fleet-cell pattern, standalone.
- **sha256** — in-crate FIPS 180-4 (`Sha256` streaming, no per-chunk
  allocation), KAT'd against NIST vectors + coreutils-pinned boundary
  cases (0 B, 3 B, 1M×'a', 448-bit, exactly-64 B, 55/56 B padding split).
- **CLI** — `park|resume|verify|stat|list|evict|drop|pin|journal-verify`,
  std::env::args only, fleet exit codes 0/1/2.
- **Fallback backend** — std::fs buffered with raw-openat O_DIRECT fd
  injection for its cold path; `BackendPref::Auto` fallback reason is
  recorded in every receipt's `note`.

### Tests (26 green; debug + release + MSRV 1.74 toolchain)

- uring KAT (write+fsync+read+O_DIRECT+READ_FIXED digest), sha256 KATs,
  roundtrip 1 MiB / 64 MiB / 1.72 GiB courtesy leg (loadavg-gated,
  ≤90 s, skip recorded honestly), discrimination (flip/truncate/tombstone/
  double-park), backend parity (4 MiB, uring ≡ buffered), journal
  chain/tamper, LRU order/pins/partial, CLI exit codes.

### Notes

- Release staged: crates.io NEW-CRATE 429 regime in effect
  (quilt-mhs window blocked; `LIB-BLOCKED-AGAIN-GIVE-UP-UNTIL-MANUAL` in
  the root publish queue) — 0.1.0 is packaged + git-tagged locally, publish
  executes from the root queue.
- Measurement-lane consumption: E2/E3/E4 verdicts honored (sequential
  O_DIRECT 5.75 GB/s → full hibernate role stands; SQPOLL stays off;
  128 KiB chunk confirmed; 1,845,493,760 B payload adopted; S2 closed).
