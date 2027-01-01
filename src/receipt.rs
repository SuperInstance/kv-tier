//! Receipts + the hash-chained JSONL journal (house culture).
//!
//! Every park/resume/verify/evict/drop/pin returns a [`Receipt`] and appends
//! it to `<tier>/journal.jsonl`. Each line is canonical JSON
//! `{"prev":<hex>,"receipt":{...},"seq":<n>}` where `prev` is the sha256 hex
//! of the PREVIOUS line's bytes (genesis: 64 '0's) — the fleet-cell chaining
//! pattern reimplemented standalone (no fleet-cell dependency).
//!
//! Receipts carry per-leg timings, backend, queue depth, bytes, block
//! digests, and a `contended` flag derived from `/proc/loadavg` (read with
//! std::fs, no deps). `CONTENTION_LOADAVG` is the fleet's burst gate.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::backend::IoStats;
use crate::json::Value;
use crate::rfc3339;
use crate::sha256::sha256_hex;
use crate::Error;

/// Receipt schema tag.
pub const RECEIPT_SCHEMA: &str = "kv-tier-receipt/v1";

/// 1-minute loadavg at/above which the fleet labels a burst CONTENDED and
/// courtesy-burst tests skip (the 1.7 GiB round-trip leg honors this).
pub const CONTENTION_LOADAVG: f64 = 6.0;

/// Genesis `prev` hash: 64 '0' characters (fleet tape convention).
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Read the 1/5/15-minute load averages from `/proc/loadavg`.
/// `None` if unreadable (non-Linux, sandboxed /proc) — the receipt records
/// the absence honestly instead of guessing.
pub fn loadavg() -> Option<[f64; 3]> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    let mut it = text.split_whitespace();
    let a = it.next()?.parse::<f64>().ok()?;
    let b = it.next()?.parse::<f64>().ok()?;
    let c = it.next()?.parse::<f64>().ok()?;
    Some([a, b, c])
}

/// True when the 1-minute loadavg says the box is busy.
pub fn contended() -> bool {
    loadavg().is_some_and(|l| l[0] >= CONTENTION_LOADAVG)
}

/// The receipt every mutating or verifying Tier operation returns and
/// journals. One struct for all ops (op-specific payloads live in `detail`)
/// because the journal is one chain over one shape — the fleet pattern.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// "park" | "resume" | "verify" | "evict" | "drop" | "pin".
    pub op: String,
    /// Session the op acted on (None for tier-wide evict).
    pub session: Option<u64>,
    /// Backend that did the I/O.
    pub backend: String,
    /// Queue depth in effect.
    pub queue_depth: u32,
    /// Block grain in effect.
    pub block_bytes: u32,
    /// Real bytes processed.
    pub bytes: u64,
    /// Blocks processed.
    pub blocks: u64,
    /// Blob digest (empty string when the op has none).
    pub total_sha256: String,
    /// Op-specific payload: park → {"block_sha256s":[hex,...]};
    /// verify/resume → {"verified":n,"mismatches":[block ids]};
    /// evict → {"evicted":[{"session":n,"bytes":n},...],"freed":n,
    /// "skipped_pinned":[n,...]}.
    pub detail: Value,
    /// Per-leg wall timings: [("read", ms), ("write", ms), ("sync", ms),
    /// ("total", ms), ...] in op order.
    pub timings_ms: Vec<(String, u64)>,
    /// Backend I/O accounting.
    pub io: IoStats,
    /// /proc/loadavg at receipt time, if readable.
    pub loadavg: Option<[f64; 3]>,
    /// `loadavg[0] >= CONTENTION_LOADAVG`.
    pub contended: bool,
    /// Human note (degraded cold path, partial eviction, backend fallback…).
    pub note: String,
    /// RFC 3339 creation time.
    pub created_at: String,
}

impl Receipt {
    /// Start a receipt with the common fields and honest defaults.
    pub(crate) fn new(op: &str, backend: &str, queue_depth: u32, block_bytes: u32) -> Receipt {
        let la = loadavg();
        Receipt {
            op: op.to_string(),
            session: None,
            backend: backend.to_string(),
            queue_depth,
            block_bytes,
            bytes: 0,
            blocks: 0,
            total_sha256: String::new(),
            detail: Value::Null,
            timings_ms: Vec::new(),
            io: IoStats::default(),
            loadavg: la,
            contended: la.is_some_and(|l| l[0] >= CONTENTION_LOADAVG),
            note: String::new(),
            created_at: rfc3339::now_rfc3339(),
        }
    }

    /// Canonical JSON form (the journal payload).
    pub fn to_json(&self) -> Value {
        let mut pairs = vec![
            ("schema", Value::Str(RECEIPT_SCHEMA.into())),
            ("op", Value::Str(self.op.clone())),
            (
                "session",
                match self.session {
                    Some(s) => Value::num_u(s),
                    None => Value::Null,
                },
            ),
            ("backend", Value::Str(self.backend.clone())),
            ("queue_depth", Value::num_u(self.queue_depth as u64)),
            ("block_bytes", Value::num_u(self.block_bytes as u64)),
            ("bytes", Value::num_u(self.bytes)),
            ("blocks", Value::num_u(self.blocks)),
            ("created_at", Value::Str(self.created_at.clone())),
            ("contended", Value::Bool(self.contended)),
            (
                "loadavg",
                match self.loadavg {
                    Some(l) => Value::Arr(vec![
                        Value::num_f2(l[0]),
                        Value::num_f2(l[1]),
                        Value::num_f2(l[2]),
                    ]),
                    None => Value::Null,
                },
            ),
            (
                "io",
                Value::obj(vec![
                    ("chunks", Value::num_u(self.io.chunks)),
                    ("submits", Value::num_u(self.io.submits)),
                    ("bytes", Value::num_u(self.io.bytes)),
                ]),
            ),
            (
                "timings_ms",
                Value::Obj(
                    self.timings_ms
                        .iter()
                        .map(|(k, v)| (k.clone(), Value::num_u(*v)))
                        .collect(),
                ),
            ),
        ];
        if !self.total_sha256.is_empty() {
            pairs.push(("total_sha256", Value::Str(self.total_sha256.clone())));
        }
        if self.detail != Value::Null {
            pairs.push(("detail", self.detail.clone()));
        }
        if !self.note.is_empty() {
            pairs.push(("note", Value::Str(self.note.clone())));
        }
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
}

/// Hash-chained JSONL journal writer/verifier.
pub struct Journal {
    path: PathBuf,
    seq: u64,
    prev: String,
}

/// A broken chain: (line index, reason).
pub type JournalBreak = (u64, String);

impl Journal {
    /// Open (or create) the journal at `path`, resuming seq/prev from its
    /// last line. A corrupt LAST line is an error (refuse to extend a broken
    /// chain); verifying history is `verify_file`.
    pub fn open(path: PathBuf) -> Result<Journal, Error> {
        let (seq, prev) = match last_line(&path)? {
            None => (0, GENESIS.to_string()),
            Some(line) => {
                let v = Value::parse(&line).map_err(|e| {
                    Error::Manifest(format!(
                        "journal {}: last line unparseable: {e}",
                        path.display()
                    ))
                })?;
                let s = v.get("seq").and_then(|x| x.as_u64()).ok_or_else(|| {
                    Error::Manifest(format!("journal {}: last line has no seq", path.display()))
                })?;
                (s + 1, sha256_hex(line.as_bytes()))
            }
        };
        Ok(Journal { path, seq, prev })
    }

    /// Append one receipt; fsync (receipts are few and small; durability is
    /// the point).
    pub fn append(&mut self, r: &Receipt) -> Result<(), Error> {
        let line = Value::obj(vec![
            ("prev", Value::Str(self.prev.clone())),
            ("receipt", r.to_json()),
            ("seq", Value::num_u(self.seq)),
        ])
        .canonical();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        self.prev = sha256_hex(line.as_bytes());
        self.seq += 1;
        Ok(())
    }

    /// Walk the whole chain; Ok(line count) or the first break.
    pub fn verify_file(path: &Path) -> Result<u64, JournalBreak> {
        let f = match File::open(path) {
            Ok(f) => f,
            Err(_) => return Ok(0), // no journal yet = empty chain
        };
        let mut expected_prev = GENESIS.to_string();
        let mut count = 0u64;
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let line = line.map_err(|e| (i as u64, format!("read error: {e}")))?;
            if line.is_empty() {
                continue;
            }
            let v = Value::parse(&line).map_err(|e| (i as u64, format!("unparseable: {e}")))?;
            let seq = v
                .get("seq")
                .and_then(|x| x.as_u64())
                .ok_or((i as u64, "no seq".to_string()))?;
            if seq != count {
                return Err((i as u64, format!("seq {seq}, expected {count}")));
            }
            let prev = v
                .get("prev")
                .and_then(|x| x.as_str())
                .ok_or((i as u64, "no prev".to_string()))?;
            if prev != expected_prev {
                return Err((i as u64, format!("prev {prev} != {expected_prev}")));
            }
            expected_prev = sha256_hex(line.as_bytes());
            count += 1;
        }
        Ok(count)
    }
}

fn last_line(path: &Path) -> Result<Option<String>, Error> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io(e)),
    };
    let mut last = None;
    for line in BufReader::new(f).lines() {
        let l = line?;
        if !l.is_empty() {
            last = Some(l);
        }
    }
    Ok(last)
}
