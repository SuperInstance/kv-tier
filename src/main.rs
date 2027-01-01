//! `kv-tier` CLI — plain `std::env::args` parsing, no clap.
//!
//! Exit codes (fleet convention): 0 = ok, 1 = integrity FINDING (verify
//! mismatch, tombstone, journal break), 2 = usage/IO error.

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use kv_tier::{is_finding, BackendPref, Journal, OpenOpts, Receipt, ResumeMode, SessionId, Tier};

const USAGE: &str = "\
kv-tier 0.1.0 — park/restore tier for large binary blobs (LLM KV caches first)

USAGE:
  kv-tier park   --tier DIR --session N SRC [--backend auto|uring|buffered]
                 [--qd N] [--block-bytes N] [--chunk N] [--sqpoll]
                 [--registered-buffers] [--no-direct-cold]
  kv-tier resume --tier DIR --session N OUT [--cold] [open options…]
  kv-tier verify --tier DIR --session N [open options…]
  kv-tier stat   --tier DIR [--session N]
  kv-tier list   --tier DIR
  kv-tier evict  --tier DIR --bytes N [open options…]
  kv-tier drop   --tier DIR --session N
  kv-tier pin    --tier DIR --session N [--unpin]
  kv-tier journal-verify --tier DIR

EXIT: 0 ok · 1 integrity finding · 2 usage/IO error.
Receipts (canonical JSON) print to stdout; every op also appends to
<tier>/journal.jsonl (hash-chained).
";

struct Args {
    rest: Vec<String>,
    flags: Vec<String>,
}

impl Args {
    fn opt(&self, name: &str) -> Option<String> {
        self.rest
            .iter()
            .position(|a| a == name)
            .and_then(|i| self.rest.get(i + 1))
            .cloned()
    }
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|a| a == name)
    }
    fn positional(&self) -> Vec<String> {
        self.rest
            .iter()
            .enumerate()
            .filter(|(i, a)| {
                !a.starts_with("--")
                    && !self
                        .rest
                        .get(i.wrapping_sub(1))
                        .is_some_and(|p| OPTION_TAKING_VALUE.iter().any(|o| o == p))
            })
            .map(|(_, a)| a.clone())
            .collect()
    }
}

const OPTION_TAKING_VALUE: &[&str] = &[
    "--tier",
    "--session",
    "--backend",
    "--qd",
    "--block-bytes",
    "--chunk",
    "--bytes",
];

fn split_args(argv: Vec<String>) -> Args {
    let (rest, flags) = argv.into_iter().partition(|a: &String| !is_bool_flag(a));
    Args { rest, flags }
}

fn is_bool_flag(a: &str) -> bool {
    matches!(
        a,
        "--cold"
            | "--sqpoll"
            | "--registered-buffers"
            | "--no-direct-cold"
            | "--unpin"
            | "--json"
            | "--help"
            | "-h"
    )
}

fn build_opts(args: &Args) -> Result<OpenOpts, String> {
    let dir = args.opt("--tier").ok_or("--tier DIR required")?;
    let mut o = OpenOpts {
        dir: PathBuf::from(dir),
        ..OpenOpts::default()
    };
    if let Some(v) = args.opt("--backend") {
        o.backend = match v.as_str() {
            "auto" => BackendPref::Auto,
            "uring" => BackendPref::Uring,
            "buffered" => BackendPref::Buffered,
            other => return Err(format!("--backend: auto|uring|buffered, got {other:?}")),
        };
    }
    if let Some(v) = args.opt("--qd") {
        o.queue_depth = v.parse().map_err(|e| format!("--qd: {e}"))?;
    }
    if let Some(v) = args.opt("--block-bytes") {
        o.block_bytes = v.parse().map_err(|e| format!("--block-bytes: {e}"))?;
    }
    if let Some(v) = args.opt("--chunk") {
        o.io_chunk_bytes = v.parse().map_err(|e| format!("--chunk: {e}"))?;
    }
    o.sqpoll = args.has("--sqpoll");
    o.registered_buffers = args.has("--registered-buffers");
    if args.has("--no-direct-cold") {
        o.direct_when_cold = false;
    }
    Ok(o)
}

fn session_of(args: &Args) -> Result<SessionId, String> {
    let s = args.opt("--session").ok_or("--session N required")?;
    let n: u64 = if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).map_err(|e| format!("--session: {e}"))?
    } else {
        s.parse().map_err(|e| format!("--session: {e}"))?
    };
    Ok(SessionId(n))
}

fn print_receipt(r: &Receipt) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    writeln!(lock, "{}", r.to_json().canonical())
}

fn run(argv: Vec<String>) -> Result<i32, (i32, String)> {
    let Some(cmd) = argv.get(1).cloned() else {
        return Err((2, USAGE.to_string()));
    };
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        print!("{USAGE}");
        return Ok(0);
    }
    let args = split_args(argv[2..].to_vec());
    if args.has("--help") || args.has("-h") {
        print!("{USAGE}");
        return Ok(0);
    }

    // Commands that need no Tier open.
    if cmd == "journal-verify" {
        let dir = args
            .opt("--tier")
            .ok_or((2, "--tier DIR required".to_string()))?;
        let path = PathBuf::from(dir).join("journal.jsonl");
        return match Journal::verify_file(&path) {
            Ok(n) => {
                println!("{{\"chain\":\"ok\",\"lines\":{n}}}");
                Ok(0)
            }
            Err((seq, reason)) => {
                println!(
                    "{{\"chain\":\"BROKEN\",\"at_seq\":{seq},\"reason\":{:?}}}",
                    reason
                );
                Ok(1)
            }
        };
    }

    let opts = build_opts(&args).map_err(|e| (2, e))?;
    let mut tier = Tier::open(opts).map_err(|e| (2, e.to_string()))?;

    match cmd.as_str() {
        "park" => {
            let s = session_of(&args).map_err(|e| (2, e))?;
            let src = args
                .positional()
                .first()
                .cloned()
                .ok_or((2, "park needs SRC path".to_string()))?;
            let r = tier
                .park_file(s, &PathBuf::from(src))
                .map_err(|e| err_exit(&e))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        "resume" => {
            let s = session_of(&args).map_err(|e| (2, e))?;
            let out = args
                .positional()
                .first()
                .cloned()
                .ok_or((2, "resume needs OUT path".to_string()))?;
            let mode = if args.has("--cold") {
                ResumeMode::Cold
            } else {
                ResumeMode::Warm
            };
            let f = std::fs::File::create(&out).map_err(|e| (2, e.to_string()))?;
            let mut bw = BufWriter::with_capacity(1 << 20, f);
            let r = tier.resume(s, &mut bw, mode).map_err(|e| err_exit(&e))?;
            bw.flush().map_err(|e| (2, e.to_string()))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        "verify" => {
            let s = session_of(&args).map_err(|e| (2, e))?;
            let r = tier.verify(s).map_err(|e| err_exit(&e))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        "stat" => {
            let dir = tier.dir().to_path_buf();
            match args.opt("--session") {
                Some(_) => {
                    let s = session_of(&args).map_err(|e| (2, e))?;
                    let m = tier.stat(s).map_err(|e| err_exit(&e))?;
                    println!("{}", m.to_json().canonical());
                }
                None => {
                    let entries = tier.list().map_err(|e| err_exit(&e))?;
                    let sessions = entries.len();
                    let live = entries
                        .iter()
                        .filter(|e| e.state != kv_tier::State::Evicted)
                        .count();
                    let bytes: u64 = entries
                        .iter()
                        .filter(|e| e.state != kv_tier::State::Evicted)
                        .map(|e| e.bytes)
                        .sum();
                    println!(
                        "{{\"dir\":{:?},\"backend\":{:?},\"queue_depth\":{},\"block_bytes\":{},\"sessions\":{sessions},\"live\":{live},\"live_bytes\":{bytes}}}",
                        dir.display().to_string(),
                        tier.backend_name(),
                        tier.queue_depth(),
                        tier.opts().block_bytes
                    );
                }
            }
            Ok(0)
        }
        "list" => {
            for e in tier.list().map_err(|e| err_exit(&e))? {
                println!(
                    "{{\"session\":{},\"state\":{:?},\"bytes\":{},\"blocks\":{},\"pinned\":{},\"created_at\":{:?},\"last_access_ms\":{},\"total_sha256\":{:?}}}",
                    e.session.0,
                    e.state.as_str(),
                    e.bytes,
                    e.blocks,
                    e.pinned,
                    e.created_at,
                    e.last_access_ms,
                    e.total_sha256
                );
            }
            Ok(0)
        }
        "evict" => {
            let n: u64 = args
                .opt("--bytes")
                .ok_or((2, "--bytes N required".to_string()))?
                .parse()
                .map_err(|e| (2, format!("--bytes: {e}")))?;
            let r = tier.evict_lru(n).map_err(|e| err_exit(&e))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        "drop" => {
            let s = session_of(&args).map_err(|e| (2, e))?;
            let r = tier.drop_session(s).map_err(|e| err_exit(&e))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        "pin" => {
            let s = session_of(&args).map_err(|e| (2, e))?;
            let r = tier
                .pin(s, !args.has("--unpin"))
                .map_err(|e| err_exit(&e))?;
            print_receipt(&r).map_err(|e| (2, e.to_string()))?;
            Ok(0)
        }
        other => Err((2, format!("unknown command {other:?}\n\n{USAGE}"))),
    }
}

fn err_exit(e: &kv_tier::Error) -> (i32, String) {
    (if is_finding(e) { 1 } else { 2 }, e.to_string())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    match run(argv) {
        Ok(code) => ExitCode::from(code as u8),
        Err((code, msg)) => {
            let stderr = std::io::stderr();
            let mut lock = stderr.lock();
            let _ = writeln!(lock, "kv-tier: {msg}");
            ExitCode::from(code as u8)
        }
    }
}
