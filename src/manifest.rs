//! Per-session manifest: the block map, digests, and LRU metadata.
//!
//! Layout on disk: `<tier>/manifests/<session:016x>.json`, canonical JSON
//! (one line). Blocks live at `<tier>/blocks/<session:016x>/<block:010>.blk`
//! and are zero-padded to a 4096 multiple so the O_DIRECT cold path can read
//! them whole; `len` here is the REAL length, and the block `sha256` covers
//! only the real bytes.
//!
//! Parsing is total: a truncated or corrupt manifest yields
//! `Error::Manifest` with the path and reason — never a panic (the
//! truncated-manifest discrimination test leans on this).

use std::fs;
use std::path::{Path, PathBuf};

use crate::backend::padded_len;
use crate::json::Value;
use crate::{BlockId, Error, SessionId};

/// Manifest schema tag.
pub const SCHEMA: &str = "kv-tier-manifest/v1";

/// Lifecycle state of a parked session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Blocks present; this Tier instance wrote or read them buffered, so
    /// the page cache plausibly still serves them (no residency claim
    /// survives process restart — a reopened Tier reports `Cold` until the
    /// next warm touch).
    Warm,
    /// Blocks present; no page-cache warmth claimed (cold O_DIRECT resume,
    /// or untouched since this Tier opened).
    Cold,
    /// Tombstone: blocks unlinked by LRU eviction; digests retained for
    /// audit. Resume/verify refuse with `Error::Tombstone`.
    Evicted,
}

impl State {
    /// Wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Warm => "warm",
            State::Cold => "cold",
            State::Evicted => "evicted",
        }
    }

    fn parse(s: &str) -> Result<State, String> {
        match s {
            "warm" => Ok(State::Warm),
            "cold" => Ok(State::Cold),
            "evicted" => Ok(State::Evicted),
            other => Err(format!("unknown state {other:?}")),
        }
    }
}

/// One parked block: positional id within the session, on-disk file
/// (relative to the tier dir), real length, sha256 of the real bytes.
#[derive(Clone, Debug)]
pub struct BlockEntry {
    /// Positional block id (0-based within the session). Content-addressed
    /// ids were cut for S0: nothing in the park/resume/verify path consumes
    /// them, and the per-block sha256 below already supports dedup or
    /// content ids later without a format change.
    pub id: BlockId,
    /// Block file path, relative to the tier dir.
    pub file: String,
    /// Real (unpadded) byte length.
    pub len: u64,
    /// Lowercase hex sha256 of the real bytes.
    pub sha256: String,
}

impl BlockEntry {
    /// On-disk (padded) length — what a cold O_DIRECT read must request.
    pub fn padded(&self) -> usize {
        padded_len(self.len as usize)
    }
}

/// The full manifest of one parked session.
#[derive(Clone, Debug)]
pub struct Manifest {
    /// Session this manifest belongs to.
    pub session: SessionId,
    /// Lifecycle state.
    pub state: State,
    /// Total real byte length of the parked blob.
    pub byte_len: u64,
    /// Block grain the park used.
    pub block_bytes: u32,
    /// Lowercase hex sha256 over the whole blob (sequential, real bytes).
    pub total_sha256: String,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// Creation time, unix ms (chain-stable numeric form).
    pub created_ms: u64,
    /// Last park/resume/verify touch, unix ms — the LRU key.
    pub last_access_ms: u64,
    /// Backend that parked this session ("uring" | "buffered").
    pub backend: String,
    /// Queue depth the park ran at.
    pub queue_depth: u32,
    /// Pin protects the session from LRU eviction.
    pub pinned: bool,
    /// When eviction tombstoned this manifest (if it did).
    pub evicted_at: Option<String>,
    /// Block map, in positional order.
    pub blocks: Vec<BlockEntry>,
    /// Park-time I/O stats, as written by the parking Tier.
    pub io_stats: Value,
}

impl Manifest {
    /// Serialize to the canonical JSON form written on disk.
    pub fn to_json(&self) -> Value {
        let blocks = Value::Arr(
            self.blocks
                .iter()
                .map(|b| {
                    Value::obj(vec![
                        ("id", Value::num_u(b.id.0)),
                        ("file", Value::Str(b.file.clone())),
                        ("len", Value::num_u(b.len)),
                        ("sha256", Value::Str(b.sha256.clone())),
                    ])
                })
                .collect(),
        );
        let mut pairs = vec![
            ("schema", Value::Str(SCHEMA.into())),
            ("session", Value::num_u(self.session.0)),
            ("state", Value::Str(self.state.as_str().into())),
            ("byte_len", Value::num_u(self.byte_len)),
            ("block_bytes", Value::num_u(self.block_bytes as u64)),
            ("total_sha256", Value::Str(self.total_sha256.clone())),
            ("created_at", Value::Str(self.created_at.clone())),
            ("created_ms", Value::num_u(self.created_ms)),
            ("last_access_ms", Value::num_u(self.last_access_ms)),
            ("backend", Value::Str(self.backend.clone())),
            ("queue_depth", Value::num_u(self.queue_depth as u64)),
            ("pinned", Value::Bool(self.pinned)),
            ("blocks", blocks),
        ];
        if let Some(ev) = &self.evicted_at {
            pairs.push(("evicted_at", Value::Str(ev.clone())));
        }
        if self.io_stats != Value::Null {
            pairs.push(("io_stats", self.io_stats.clone()));
        }
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// Parse from JSON; total (no panics on any input).
    pub fn from_json(v: &Value) -> Result<Manifest, String> {
        let need = |k: &str| -> Result<&Value, String> {
            v.get(k).ok_or_else(|| format!("missing field {k:?}"))
        };
        let schema = need("schema")?.as_str().ok_or("schema not a string")?;
        if schema != SCHEMA {
            return Err(format!("unsupported schema {schema:?}"));
        }
        let state = State::parse(need("state")?.as_str().ok_or("state not a string")?)?;
        let blocks_v = need("blocks")?.as_arr().ok_or("blocks not an array")?;
        let mut blocks = Vec::with_capacity(blocks_v.len());
        for (i, b) in blocks_v.iter().enumerate() {
            let g = |k: &str| -> Result<&Value, String> {
                b.get(k).ok_or_else(|| format!("block {i}: missing {k:?}"))
            };
            blocks.push(BlockEntry {
                id: BlockId(g("id")?.as_u64().ok_or(format!("block {i}: id"))?),
                file: g("file")?
                    .as_str()
                    .ok_or(format!("block {i}: file"))?
                    .to_string(),
                len: g("len")?.as_u64().ok_or(format!("block {i}: len"))?,
                sha256: g("sha256")?
                    .as_str()
                    .ok_or(format!("block {i}: sha256"))?
                    .to_string(),
            });
        }
        Ok(Manifest {
            session: SessionId(need("session")?.as_u64().ok_or("session not u64")?),
            state,
            byte_len: need("byte_len")?.as_u64().ok_or("byte_len not u64")?,
            block_bytes: need("block_bytes")?.as_u32().ok_or("block_bytes not u32")?,
            total_sha256: need("total_sha256")?
                .as_str()
                .ok_or("total_sha256")?
                .to_string(),
            created_at: need("created_at")?
                .as_str()
                .ok_or("created_at")?
                .to_string(),
            created_ms: need("created_ms")?.as_u64().ok_or("created_ms")?,
            last_access_ms: need("last_access_ms")?.as_u64().ok_or("last_access_ms")?,
            backend: need("backend")?.as_str().ok_or("backend")?.to_string(),
            queue_depth: need("queue_depth")?.as_u32().unwrap_or(1),
            pinned: v.get("pinned").and_then(|p| p.as_bool()).unwrap_or(false),
            evicted_at: v
                .get("evicted_at")
                .and_then(|e| e.as_str())
                .map(str::to_string),
            blocks,
            io_stats: v.get("io_stats").cloned().unwrap_or(Value::Null),
        })
    }

    /// Write canonically (one line + newline), atomically via tmp+rename.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        let tmp = path.with_extension("json.tmp");
        let mut line = self.to_json().canonical();
        line.push('\n');
        fs::write(&tmp, line.as_bytes())?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Read + parse; corrupt/truncated input is `Error::Manifest`.
    pub fn read(path: &Path) -> Result<Manifest, Error> {
        let text = fs::read_to_string(path)
            .map_err(|e| Error::Manifest(format!("{}: {e}", path.display())))?;
        let v =
            Value::parse(&text).map_err(|e| Error::Manifest(format!("{}: {e}", path.display())))?;
        Manifest::from_json(&v).map_err(|e| Error::Manifest(format!("{}: {e}", path.display())))
    }

    /// Absolute path of a block file given the tier dir.
    pub fn block_abs(&self, dir: &Path, b: &BlockEntry) -> PathBuf {
        dir.join(&b.file)
    }
}
