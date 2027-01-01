//! `kv-tier` — a zero-dependency park/restore tier for large binary blobs,
//! built for LLM KV caches on unified-memory ARM boxes (Jetson Thor first).
//!
//! # Lineage
//!
//! S0 of the QB3b design (`~/fleet-handoff/grok-lanes/qb3b-mflashkv-thor/
//! report.md`): a host control plane that parks multi-GiB sequence state to
//! NVMe through a block store, restores it warm (buffered — the page cache
//! may serve at memory speed) or cold (O_DIRECT + queue depth through
//! io_uring), and stamps every block with a sha256 receipt. Inspired by
//! MFlashKV, deliberately leaner: no IoLink/lkey/doorbell/RoCE machinery —
//! on Thor the GPU and the SSD already share one physical memory pool, so
//! the transport MFlashKV exists to bridge is absent (QB3b §1).
//!
//! # Structure
//!
//! - [`Tier`] — the handle: park/resume/verify/evict/list/stat/pin/drop.
//! - [`OpenOpts`] — everything the pending E2/E3 measurement lane could
//!   decide is a runtime knob here (queue depth, chunk size, block grain,
//!   SQPOLL, registered buffers, cold-path policy), not a compile-time bet.
//! - `uring` — the crate's ONLY unsafe module: raw aarch64 `svc #0`
//!   syscalls, io_uring setup/enter/register, mmap. Route decision and
//!   rejected alternatives documented at the top of that module.
//! - [`Receipt`] / [`Journal`] — every operation returns a receipt and
//!   appends it to a hash-chained JSONL journal (fleet-cell pattern,
//!   standalone implementation).
//! - `sha256` — in-crate FIPS 180-4, KAT'd against published vectors.
//!
//! Zero dependencies. `unsafe` is isolated in `uring` and one documented
//! `from_raw_fd` in the buffered backend's cold path.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod json;
pub mod rfc3339;
pub mod sha256;
pub mod uring;

mod backend;
mod manifest;
mod receipt;
mod tier;

use std::fmt;

pub use backend::IoStats;
pub use manifest::{BlockEntry, Manifest, State, SCHEMA as MANIFEST_SCHEMA};
pub use receipt::{
    contended, loadavg, Journal, Receipt, CONTENTION_LOADAVG, GENESIS, RECEIPT_SCHEMA,
};
pub use tier::{BackendPref, ListEntry, OpenOpts, ResumeMode, Tier};

use uring::SysErr;

/// A parked session's identity. CLI-facing u64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// Positional block id within a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u64);

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:010}", self.0)
    }
}

/// Everything that can fail, with enough context that a CLI exit code and a
/// receipt note can both be derived from it. No panics on corrupt input.
#[derive(Debug)]
pub enum Error {
    /// std I/O failure.
    Io(std::io::Error),
    /// Raw syscall / io_uring failure (errno + context).
    Syscall(SysErr),
    /// A block's digest did not match the manifest. Names the block.
    Verify {
        /// Session under verification.
        session: SessionId,
        /// Offending block.
        block: BlockId,
        /// Manifest digest (hex).
        expected: String,
        /// On-disk digest (hex).
        found: String,
    },
    /// The whole-blob digest did not match (blocks individually fine —
    /// e.g. reordered or duplicated manifest entries).
    TotalMismatch {
        /// Session under verification.
        session: SessionId,
        /// Manifest digest (hex).
        expected: String,
        /// Computed digest (hex).
        found: String,
    },
    /// Manifest missing, truncated, or corrupt (reason included).
    Manifest(String),
    /// Session was LRU-evicted; the manifest is a tombstone.
    Tombstone { session: SessionId },
    /// No manifest for this session.
    NotFound { session: SessionId },
    /// Session already parked (re-park over a live manifest is refused —
    /// never silent; drop or evict first).
    Exists { session: SessionId },
    /// Bad arguments / options.
    Usage(String),
    /// A block file was shorter than its manifest entry.
    ShortRead {
        block: BlockId,
        expected: u64,
        got: u64,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O: {e}"),
            Error::Syscall(e) => write!(f, "syscall: {}", uring::errno_str(e)),
            Error::Verify { session, block, expected, found } => write!(
                f,
                "verify FAILED: session {session} block {block}: expected {expected}, found {found}"
            ),
            Error::TotalMismatch { session, expected, found } => write!(
                f,
                "verify FAILED: session {session} total sha256: expected {expected}, found {found}"
            ),
            Error::Manifest(s) => write!(f, "manifest: {s}"),
            Error::Tombstone { session } => write!(
                f,
                "session {session} is EVICTED (tombstone): blocks unlinked by LRU eviction; re-park required"
            ),
            Error::NotFound { session } => write!(f, "session {session}: no manifest"),
            Error::Exists { session } => write!(
                f,
                "session {session} already parked; drop_session or evict first (never silent-overwrite)"
            ),
            Error::Usage(s) => write!(f, "usage: {s}"),
            Error::ShortRead { block, expected, got } => write!(
                f,
                "block {block}: short read (expected {expected} bytes, got {got})"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e)
    }
}

impl From<SysErr> for Error {
    fn from(e: SysErr) -> Error {
        Error::Syscall(e)
    }
}

/// True when this Error is an integrity FINDING (CLI exit 1) rather than a
/// usage/IO failure (exit 2). Fleet exit-code convention.
pub fn is_finding(e: &Error) -> bool {
    matches!(
        e,
        Error::Verify { .. } | Error::TotalMismatch { .. } | Error::Tombstone { .. }
    )
}
