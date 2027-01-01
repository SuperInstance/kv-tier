//! The Tier handle: park / resume / verify / evict / list / stat / pin /
//! drop, receipts + journal on every operation.
//!
//! API vs the QB3b §4 sketch — deviations, argued:
//! - `park(session, bytes: &[u8]) -> Vec<Receipt>` became `park_bytes` +
//!   `park_file` + `park_reader`, returning ONE [`Receipt`] that carries the
//!   per-block sha256 list in its `detail`. A 1.7 GiB blob should stream
//!   from its source file, not sit in RAM twice; and the journal chains one
//!   receipt per operation, not 1742 of them.
//! - `resume(session, dst: &mut [u8])` became `resume(session, dst: &mut dyn
//!   Write, mode)` — same reason: streaming, and the explicit warm/cold
//!   choice is the design's core policy (QB3b §2/§3).
//! - `pin`/`evict_lru`/`drop_session` kept as sketched. `Session` as a
//!   separate handle type was NOT added — the manifest file is the session.

use std::fs;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::backend::{Backend, BufferedBackend, IoStats, UringBackend};
use crate::json::Value;
use crate::manifest::{BlockEntry, Manifest, State};
use crate::receipt::Journal;
use crate::rfc3339;
use crate::sha256::{hex, Sha256};
use crate::uring::AlignedBuf;
use crate::{BlockId, Error, Receipt, SessionId};

/// Which I/O backend the Tier should run on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BackendPref {
    /// Try io_uring; on setup failure fall back to buffered (the fallback is
    /// recorded in the receipt `note` — never silent).
    #[default]
    Auto,
    /// Require io_uring; propagate setup errors.
    Uring,
    /// Require the std::fs buffered backend (its cold path still opens
    /// O_DIRECT through the uring module's raw openat).
    Buffered,
}

/// Warm (buffered, page-cache-friendly — DEFAULT) or cold (O_DIRECT +
/// queue depth) restore, per QB3b §2's design rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResumeMode {
    /// Buffered reads; the page cache may serve at memory speed.
    #[default]
    Warm,
    /// O_DIRECT reads through the ring at `queue_depth`.
    Cold,
}

/// Tier configuration. Every knob the pending E2/E3 measurements could
/// decide is here at runtime (see README "Pending measurement inputs").
#[derive(Clone, Debug)]
pub struct OpenOpts {
    /// Tier directory (blocks/, manifests/, journal.jsonl live inside).
    pub dir: PathBuf,
    /// io_uring queue depth. QB3b default 128; 32 is the E2 comparison.
    pub queue_depth: u32,
    /// Block grain. QB3b default 1 MiB (256 × 4 KiB); must be a multiple of
    /// 4096.
    pub block_bytes: u32,
    /// Per-request I/O size. 128 KiB = the SN5000S `max_hw_sectors_kb` root
    /// measured; must be a multiple of 4096 and ≤ block_bytes.
    pub io_chunk_bytes: u32,
    /// Backend selection.
    pub backend: BackendPref,
    /// Kernel submission thread. Default OFF (QB3b §3: 14 CPUs, co-tenants).
    pub sqpoll: bool,
    /// IORING_REGISTER_BUFFERS pool for the cold path. Default OFF: OP_READ
    /// lands directly in the caller's aligned buffer (no bounce).
    pub registered_buffers: bool,
    /// When false, `ResumeMode::Cold` degrades to buffered (noted in the
    /// receipt). QB3b §3's `direct_when_cold`, default true.
    pub direct_when_cold: bool,
}

impl Default for OpenOpts {
    fn default() -> Self {
        OpenOpts {
            dir: PathBuf::from("kv-tier-data"),
            queue_depth: 128,
            block_bytes: 1 << 20,
            io_chunk_bytes: 128 << 10,
            backend: BackendPref::default(),
            sqpoll: false,
            registered_buffers: false,
            direct_when_cold: true,
        }
    }
}

impl OpenOpts {
    fn validate(&self) -> Result<(), Error> {
        if self.block_bytes < 4096 || self.block_bytes % 4096 != 0 {
            return Err(Error::Usage(format!(
                "block_bytes {} must be a multiple of 4096",
                self.block_bytes
            )));
        }
        if self.io_chunk_bytes < 4096
            || self.io_chunk_bytes % 4096 != 0
            || self.io_chunk_bytes > self.block_bytes
        {
            return Err(Error::Usage(format!(
                "io_chunk_bytes {} must be a 4096 multiple and ≤ block_bytes",
                self.io_chunk_bytes
            )));
        }
        if self.queue_depth == 0 || self.queue_depth > 4096 {
            return Err(Error::Usage(format!(
                "queue_depth {} must be in 1..=4096",
                self.queue_depth
            )));
        }
        Ok(())
    }
}

/// One row of [`Tier::list`].
#[derive(Clone, Debug)]
pub struct ListEntry {
    /// Session id.
    pub session: SessionId,
    /// warm / cold / evicted-tombstone.
    pub state: State,
    /// Real blob bytes.
    pub bytes: u64,
    /// Block count.
    pub blocks: u64,
    /// LRU-protected.
    pub pinned: bool,
    /// RFC 3339 creation.
    pub created_at: String,
    /// LRU key (unix ms).
    pub last_access_ms: u64,
    /// Blob digest.
    pub total_sha256: String,
}

/// The tier handle.
pub struct Tier {
    dir: PathBuf,
    opts: OpenOpts,
    backend: Box<dyn Backend>,
    journal: Journal,
    note: String,
    sqpoll_effective: bool,
    registered_effective: bool,
}

impl Tier {
    /// Open (creating the directory layout if needed).
    pub fn open(opts: OpenOpts) -> Result<Tier, Error> {
        opts.validate()?;
        fs::create_dir_all(opts.dir.join("blocks"))?;
        fs::create_dir_all(opts.dir.join("manifests"))?;
        let journal = Journal::open(opts.dir.join("journal.jsonl"))?;
        let mut note = String::new();
        let backend: Box<dyn Backend> = match opts.backend {
            BackendPref::Buffered => Box::new(BufferedBackend::new()),
            BackendPref::Uring => Box::new(UringBackend::new(
                opts.queue_depth,
                opts.io_chunk_bytes,
                opts.sqpoll,
                opts.registered_buffers,
            )?),
            BackendPref::Auto => {
                match UringBackend::new(
                    opts.queue_depth,
                    opts.io_chunk_bytes,
                    opts.sqpoll,
                    opts.registered_buffers,
                ) {
                    Ok(b) => Box::new(b),
                    Err(e) => {
                        note = format!(
                            "io_uring unavailable ({}); fell back to buffered",
                            crate::uring::errno_str(&e)
                        );
                        Box::new(BufferedBackend::new())
                    }
                }
            }
        };
        // Warmth claims are per Tier INSTANCE: a fresh process cannot know
        // whether the page cache still holds the blocks, so on open every
        // `warm` manifest is demoted to `cold` until the next buffered
        // touch. (Never silent: list() shows exactly what is claimed.)
        let mdir = opts.dir.join("manifests");
        if let Ok(rd) = fs::read_dir(&mdir) {
            for de in rd.flatten() {
                let p = de.path();
                if p.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(mut m) = Manifest::read(&p) {
                    if m.state == State::Warm {
                        m.state = State::Cold;
                        m.write(&p)?;
                    }
                }
            }
        }
        let ring_on = backend.name() == "uring";
        let (sqpoll_effective, registered_effective) = if ring_on {
            // Downcast-free: the flags only take effect when the uring
            // backend is live, and Auto-fallback zeroes them honestly.
            (opts.sqpoll, opts.registered_buffers)
        } else {
            (false, false)
        };
        Ok(Tier {
            dir: opts.dir.clone(),
            opts,
            backend,
            journal,
            note,
            sqpoll_effective,
            registered_effective,
        })
    }

    /// Tier directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Options in effect.
    pub fn opts(&self) -> &OpenOpts {
        &self.opts
    }

    /// Backend name ("uring" | "buffered") — after any Auto fallback.
    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    /// Effective queue depth of the live backend.
    pub fn queue_depth(&self) -> u32 {
        self.backend.queue_depth()
    }

    fn manifest_path(&self, s: SessionId) -> PathBuf {
        self.dir.join("manifests").join(format!("{s}.json"))
    }

    fn block_rel(&self, s: SessionId, b: BlockId) -> String {
        format!("blocks/{s}/{b}.blk")
    }

    fn load_manifest(&self, s: SessionId) -> Result<Manifest, Error> {
        let p = self.manifest_path(s);
        if !p.exists() {
            return Err(Error::NotFound { session: s });
        }
        Manifest::read(&p)
    }

    fn unlink_blocks(&self, m: &Manifest) -> Result<u64, Error> {
        let mut n = 0u64;
        for b in &m.blocks {
            let p = self.dir.join(&b.file);
            match fs::remove_file(&p) {
                Ok(()) => n += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(n)
    }

    fn fresh_receipt(&self, op: &str) -> Receipt {
        let mut r = Receipt::new(
            op,
            self.backend.name(),
            self.queue_depth(),
            self.opts.block_bytes,
        );
        if !self.note.is_empty() {
            r.note = self.note.clone();
        }
        // Runtime ring options are receipt-visible (never silent knobs).
        if self.sqpoll_effective {
            r.note = push_note(&r.note, "sqpoll=on");
        }
        if self.registered_effective {
            r.note = push_note(&r.note, "registered-buffers=on");
        }
        r
    }

    // ------------------------------------------------------------------
    // park
    // ------------------------------------------------------------------

    /// Park a file (streamed — the blob never needs to fit in RAM).
    pub fn park_file(&mut self, session: SessionId, src: &Path) -> Result<Receipt, Error> {
        let f = fs::File::open(src)?;
        let mut br = BufReader::with_capacity(1 << 20, f);
        self.park_reader(session, &mut br)
    }

    /// Park an in-memory blob (QB3b §4 sketch shape).
    pub fn park_bytes(&mut self, session: SessionId, data: &[u8]) -> Result<Receipt, Error> {
        self.park_reader(session, &mut &data[..])
    }

    /// Park from any reader.
    pub fn park_reader(
        &mut self,
        session: SessionId,
        src: &mut dyn Read,
    ) -> Result<Receipt, Error> {
        // Re-park over a LIVE manifest is refused (never silent). Re-park
        // over a tombstone is allowed after unlinking any stragglers.
        let mp = self.manifest_path(session);
        if mp.exists() {
            let old = self.load_manifest(session)?;
            if old.state != State::Evicted {
                return Err(Error::Exists { session });
            }
            self.unlink_blocks(&old)?;
            fs::remove_file(&mp)?;
        }
        let bdir = self.dir.join("blocks").join(session.to_string());
        fs::create_dir_all(&bdir)?;

        let mut r = self.fresh_receipt("park");
        r.session = Some(session.0);
        let mut stats = IoStats::default();
        let t_all = Instant::now();
        let (mut t_read, mut t_write, mut t_sync) = (0u128, 0u128, 0u128);

        let bs = self.opts.block_bytes as usize;
        let mut buf = vec![0u8; bs];
        let mut total = Sha256::new();
        let mut blocks: Vec<BlockEntry> = Vec::new();
        let mut paths: Vec<PathBuf> = Vec::new();
        let mut byte_len = 0u64;
        let mut bid = 0u64;
        loop {
            let t0 = Instant::now();
            let n = read_fill(src, &mut buf)?;
            t_read += t0.elapsed().as_millis();
            if n == 0 {
                break;
            }
            let data = &buf[..n];
            let mut bh = Sha256::new();
            bh.update(data);
            let bsha = bh.finish();
            total.update(data);
            let rel = self.block_rel(session, BlockId(bid));
            let t0 = Instant::now();
            self.backend
                .write_block(&self.dir.join(&rel), data, &mut stats)?;
            t_write += t0.elapsed().as_millis();
            paths.push(self.dir.join(&rel));
            blocks.push(BlockEntry {
                id: BlockId(bid),
                file: rel,
                len: n as u64,
                sha256: hex(&bsha),
            });
            byte_len += n as u64;
            bid += 1;
        }

        let t0 = Instant::now();
        self.backend.sync_session(&paths, &mut stats)?;
        t_sync += t0.elapsed().as_millis();

        let now = rfc3339::now_ms();
        let total_sha = hex(&total.finish());
        let m = Manifest {
            session,
            state: State::Warm,
            byte_len,
            block_bytes: self.opts.block_bytes,
            total_sha256: total_sha.clone(),
            created_at: rfc3339::rfc3339(now),
            created_ms: now,
            last_access_ms: now,
            backend: self.backend.name().to_string(),
            queue_depth: self.queue_depth(),
            pinned: false,
            evicted_at: None,
            blocks: blocks.clone(),
            io_stats: Value::obj(vec![
                ("chunks", Value::num_u(stats.chunks)),
                ("submits", Value::num_u(stats.submits)),
                ("bytes", Value::num_u(stats.bytes)),
            ]),
        };
        m.write(&mp)?;

        r.bytes = byte_len;
        r.blocks = blocks.len() as u64;
        r.total_sha256 = total_sha;
        r.detail = Value::obj(vec![(
            "block_sha256s",
            Value::Arr(
                blocks
                    .iter()
                    .map(|b| Value::Str(b.sha256.clone()))
                    .collect(),
            ),
        )]);
        r.timings_ms = vec![
            ("read".into(), t_read as u64),
            ("write".into(), t_write as u64),
            ("sync".into(), t_sync as u64),
            ("total".into(), t_all.elapsed().as_millis() as u64),
        ];
        r.io = stats;
        self.journal.append(&r)?;
        Ok(r)
    }

    // ------------------------------------------------------------------
    // resume / verify
    // ------------------------------------------------------------------

    /// Restore a parked blob into `dst`, verifying every block digest and
    /// the total. `mode` picks the I/O path; a digest mismatch REFUSES the
    /// resume with `Error::Verify` naming the block.
    pub fn resume(
        &mut self,
        session: SessionId,
        dst: &mut dyn Write,
        mode: ResumeMode,
    ) -> Result<Receipt, Error> {
        self.stream_out(session, Some(dst), mode)
    }

    /// Re-hash every block in place (no materialization). Touches
    /// `last_access` (verify is an access) and journals a receipt.
    pub fn verify(&mut self, session: SessionId) -> Result<Receipt, Error> {
        self.stream_out(session, None, ResumeMode::Warm)
    }

    fn stream_out(
        &mut self,
        session: SessionId,
        mut dst: Option<&mut dyn Write>,
        mode: ResumeMode,
    ) -> Result<Receipt, Error> {
        let m = self.load_manifest(session)?;
        if m.state == State::Evicted {
            return Err(Error::Tombstone { session });
        }
        let op = if dst.is_some() { "resume" } else { "verify" };
        let mut r = self.fresh_receipt(op);
        r.session = Some(session.0);
        let mut cold = mode == ResumeMode::Cold;
        if cold && !self.opts.direct_when_cold {
            cold = false;
            r.note = push_note(
                &r.note,
                "direct_when_cold=false: cold resume degraded to buffered",
            );
        }
        let mut stats = IoStats::default();
        let t_all = Instant::now();
        let (mut t_read, mut t_verify, mut t_write) = (0u128, 0u128, 0u128);
        let mut total = Sha256::new();
        let mut verified = 0u64;

        for b in &m.blocks {
            let path = self.dir.join(&b.file);
            let plen = b.padded();
            // Cold path needs a 4096-aligned destination (O_DIRECT);
            // AlignedBuf is an anonymous mmap from the uring module (safe
            // surface — no unsafe needed here).
            let mut plain = if cold { None } else { Some(vec![0u8; plen]) };
            let mut aligned = if cold {
                Some(AlignedBuf::zeroed(plen)?)
            } else {
                None
            };
            let out: &mut [u8] = match (&mut plain, &mut aligned) {
                (Some(p), _) => p.as_mut_slice(),
                (None, Some(a)) => a.as_slice_mut(),
                (None, None) => unreachable!(),
            };
            let t0 = Instant::now();
            let rr = self.backend.read_block(&path, out, cold, &mut stats);
            t_read += t0.elapsed().as_millis();
            rr?;
            let real = &out[..b.len as usize];
            let t0 = Instant::now();
            let mut bh = Sha256::new();
            bh.update(real);
            let found = hex(&bh.finish());
            total.update(real);
            t_verify += t0.elapsed().as_millis();
            if found != b.sha256 {
                // Journal the failed receipt before refusing (house rule:
                // findings are recorded, not swallowed).
                r.detail = Value::obj(vec![
                    ("verified", Value::num_u(verified)),
                    ("mismatches", Value::Arr(vec![Value::num_u(b.id.0)])),
                ]);
                r.timings_ms = vec![
                    ("read".into(), t_read as u64),
                    ("verify".into(), t_verify as u64),
                    ("total".into(), t_all.elapsed().as_millis() as u64),
                ];
                r.io = stats;
                r.note = push_note(&r.note, "MISMATCH: resume refused");
                self.journal.append(&r)?;
                return Err(Error::Verify {
                    session,
                    block: b.id,
                    expected: b.sha256.clone(),
                    found,
                });
            }
            verified += 1;
            if let Some(d) = dst.as_deref_mut() {
                let t0 = Instant::now();
                d.write_all(real)?;
                t_write += t0.elapsed().as_millis();
            }
        }

        let total_sha = hex(&total.finish());
        if total_sha != m.total_sha256 {
            r.note = push_note(&r.note, "total mismatch: resume refused");
            self.journal.append(&r)?;
            return Err(Error::TotalMismatch {
                session,
                expected: m.total_sha256.clone(),
                found: total_sha,
            });
        }

        // Success: update LRU key + warmth claim, rewrite manifest.
        let mut m2 = m.clone();
        m2.last_access_ms = rfc3339::now_ms();
        if op == "resume" {
            m2.state = if cold { State::Cold } else { State::Warm };
        } else {
            m2.state = State::Warm;
        }
        m2.write(&self.manifest_path(session))?;

        r.bytes = m.byte_len;
        r.blocks = m.blocks.len() as u64;
        r.total_sha256 = total_sha;
        r.detail = Value::obj(vec![
            ("verified", Value::num_u(verified)),
            ("mismatches", Value::Arr(vec![])),
            (
                "mode",
                Value::Str(if cold { "cold" } else { "warm" }.into()),
            ),
        ]);
        let mut timings = vec![
            ("read".to_string(), t_read as u64),
            ("verify".to_string(), t_verify as u64),
        ];
        if dst.is_some() {
            timings.push(("write".to_string(), t_write as u64));
        }
        timings.push(("total".to_string(), t_all.elapsed().as_millis() as u64));
        r.timings_ms = timings;
        r.io = stats;
        self.journal.append(&r)?;
        Ok(r)
    }

    // ------------------------------------------------------------------
    // inventory / lifecycle
    // ------------------------------------------------------------------

    /// Full manifest of one session.
    pub fn stat(&self, session: SessionId) -> Result<Manifest, Error> {
        self.load_manifest(session)
    }

    /// Inventory of every manifest, sorted by session id.
    pub fn list(&self) -> Result<Vec<ListEntry>, Error> {
        let mut out = Vec::new();
        let mdir = self.dir.join("manifests");
        for e in fs::read_dir(&mdir)? {
            let e = e?;
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue; // skip .tmp mid-writes
            }
            let m = Manifest::read(&p)?;
            out.push(ListEntry {
                session: m.session,
                state: m.state,
                bytes: m.byte_len,
                blocks: m.blocks.len() as u64,
                pinned: m.pinned,
                created_at: m.created_at.clone(),
                last_access_ms: m.last_access_ms,
                total_sha256: m.total_sha256.clone(),
            });
        }
        out.sort_by_key(|e| e.session.0);
        Ok(out)
    }

    /// Evict least-recently-accessed sessions until `bytes_needed` is freed
    /// (or nothing evictable remains — the receipt says which). Pinned
    /// sessions are skipped and named. Eviction = unlink blocks + tombstone
    /// the manifest; the evicted list is RETURNED (never silent).
    pub fn evict_lru(&mut self, bytes_needed: u64) -> Result<Receipt, Error> {
        let mut r = self.fresh_receipt("evict");
        let t_all = Instant::now();
        let mut cands: Vec<Manifest> = Vec::new();
        let mut skipped_pinned: Vec<u64> = Vec::new();
        for e in self.list()? {
            if e.state == State::Evicted {
                continue;
            }
            let m = self.load_manifest(e.session)?;
            if m.pinned {
                skipped_pinned.push(m.session.0);
            } else {
                cands.push(m);
            }
        }
        cands.sort_by_key(|m| (m.last_access_ms, m.session.0));

        let mut freed = 0u64;
        let mut evicted: Vec<Value> = Vec::new();
        let mut touched: Vec<Manifest> = Vec::new();
        for mut m in cands {
            if freed >= bytes_needed {
                break;
            }
            self.unlink_blocks(&m)?;
            freed += m.byte_len;
            m.state = State::Evicted;
            let now = rfc3339::now_ms();
            m.evicted_at = Some(rfc3339::rfc3339(now));
            m.last_access_ms = now;
            evicted.push(Value::obj(vec![
                ("session", Value::num_u(m.session.0)),
                ("bytes", Value::num_u(m.byte_len)),
            ]));
            touched.push(m);
        }
        for m in &touched {
            m.write(&self.manifest_path(m.session))?;
        }
        if freed < bytes_needed {
            r.note = push_note(
                &r.note,
                &format!(
                    "only freed {freed} of {bytes_needed} requested (evictable set exhausted)"
                ),
            );
        }
        r.bytes = freed;
        r.blocks = touched.iter().map(|m| m.blocks.len() as u64).sum();
        r.detail = Value::obj(vec![
            ("evicted", Value::Arr(evicted)),
            ("freed", Value::num_u(freed)),
            ("requested", Value::num_u(bytes_needed)),
            (
                "skipped_pinned",
                Value::Arr(skipped_pinned.into_iter().map(Value::num_u).collect()),
            ),
        ]);
        r.timings_ms = vec![("total".into(), t_all.elapsed().as_millis() as u64)];
        self.journal.append(&r)?;
        Ok(r)
    }

    /// Pin/unpin a session against LRU eviction.
    pub fn pin(&mut self, session: SessionId, pinned: bool) -> Result<Receipt, Error> {
        let mut m = self.load_manifest(session)?;
        m.pinned = pinned;
        m.write(&self.manifest_path(session))?;
        let mut r = self.fresh_receipt("pin");
        r.session = Some(session.0);
        r.detail = Value::obj(vec![("pinned", Value::Bool(pinned))]);
        self.journal.append(&r)?;
        Ok(r)
    }

    /// Delete a session outright: blocks unlinked, manifest removed (NOT a
    /// tombstone — that is `evict_lru`'s job).
    pub fn drop_session(&mut self, session: SessionId) -> Result<Receipt, Error> {
        let m = self.load_manifest(session)?;
        let n = self.unlink_blocks(&m)?;
        fs::remove_file(self.manifest_path(session))?;
        let _ = fs::remove_dir(self.dir.join("blocks").join(session.to_string()));
        let mut r = self.fresh_receipt("drop");
        r.session = Some(session.0);
        r.bytes = m.byte_len;
        r.blocks = n;
        r.total_sha256 = m.total_sha256.clone();
        self.journal.append(&r)?;
        Ok(r)
    }

    /// Re-walk the journal chain. Ok(count) or the first break.
    pub fn journal_verify(&self) -> Result<u64, crate::receipt::JournalBreak> {
        Journal::verify_file(&self.dir.join("journal.jsonl"))
    }
}

fn push_note(existing: &str, add: &str) -> String {
    if existing.is_empty() {
        add.to_string()
    } else {
        format!("{existing}; {add}")
    }
}

/// Read until `buf` is full or EOF; returns bytes read (0 = EOF).
fn read_fill(src: &mut dyn Read, buf: &mut [u8]) -> Result<usize, Error> {
    let mut off = 0usize;
    while off < buf.len() {
        match src.read(&mut buf[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(off)
}
