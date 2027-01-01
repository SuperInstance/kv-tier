//! Park → verify → resume round-trip invariants at 1 MiB, 64 MiB, and the
//! courtesy-burst 1.72 GiB leg (qwen4 131k q8_0 session size, QB3b §2
//! corrected arithmetic).
//!
//! The 1.72 GiB leg runs ONLY with KV_TIER_BIG=1 set and only when
//! /proc/loadavg 1-min ≤ CONTENTION_LOADAVG (6.0); the skip is recorded
//! honestly to KV_TIER_SKIPLOG (or the scratch dir) with the observed
//! loadavg. Loadavg is labeled before AND after the burst.

use kv_tier::json::Value;
use kv_tier::sha256::sha256_hex;
use kv_tier::{loadavg, OpenOpts, ResumeMode, SessionId, Tier, CONTENTION_LOADAVG};
use std::path::PathBuf;

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(1103515245).wrapping_add(12345)) >> 11) as u8)
        .collect()
}

fn tier_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-rt-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn opts(dir: PathBuf, block: u32, chunk: u32) -> OpenOpts {
    OpenOpts {
        dir,
        block_bytes: block,
        io_chunk_bytes: chunk,
        ..OpenOpts::default()
    }
}

fn check_leg(tag: &str, size: usize, block: u32, chunk: u32, use_bytes_api: bool) {
    let data = pattern(size);
    let src = tier_dir(&format!("{tag}-src"));
    let src_file = src.join("blob.bin");
    std::fs::write(&src_file, &data).unwrap();

    let mut tier = Tier::open(opts(tier_dir(tag), block, chunk)).unwrap();
    let backend = tier.backend_name().to_string();
    let s = SessionId(0x51);
    let park = if use_bytes_api {
        tier.park_bytes(s, &data).unwrap()
    } else {
        tier.park_file(s, &src_file).unwrap()
    };
    let want_sha = sha256_hex(&data);
    assert_eq!(park.total_sha256, want_sha, "park total ({tag})");
    assert_eq!(park.bytes, size as u64);
    let expect_blocks = (size as u64).div_ceil(block as u64);
    assert_eq!(park.blocks, expect_blocks, "park block count ({tag})");
    let blocks_v = park
        .detail
        .get("block_sha256s")
        .and_then(|v| v.as_arr())
        .unwrap();
    assert_eq!(blocks_v.len(), expect_blocks as usize);
    assert!(park.loadavg.is_some(), "loadavg recorded");

    // verify (re-hash in place, no materialization)
    let v = tier.verify(s).unwrap();
    assert_eq!(v.total_sha256, want_sha);

    // warm resume (buffered — the default path)
    let mut out = Vec::new();
    let r = tier.resume(s, &mut out, ResumeMode::Warm).unwrap();
    assert_eq!(out, data, "warm resume byte-exact ({tag})");
    assert_eq!(r.backend, backend);

    // cold resume (O_DIRECT + queue depth)
    let mut out2 = Vec::new();
    tier.resume(s, &mut out2, ResumeMode::Cold).unwrap();
    assert_eq!(out2, data, "cold resume byte-exact ({tag})");

    // manifest agrees with the receipt
    let m = tier.stat(s).unwrap();
    assert_eq!(m.total_sha256, want_sha);
    assert_eq!(m.blocks.len(), expect_blocks as usize);
    assert_eq!(
        tier.journal_verify().unwrap(),
        4,
        "park+verify+2 resumes journaled"
    );

    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn roundtrip_1mib() {
    check_leg("1mib", 1 << 20, 128 << 10, 64 << 10, true);
}

#[test]
fn roundtrip_64mib() {
    check_leg("64mib", 64 << 20, 1 << 20, 128 << 10, false);
}

/// E3-shaped: one session-size blob (1.72 GiB corrected arithmetic) end to
/// end, ≤90 s target, loadavg-labeled, skipped when the box is busy.
#[test]
fn roundtrip_172gib_courtesy_burst() {
    // 1.72 GiB == 1,845,493,760 B, the corrected q8_0 131k session size
    // (QB3b §2), matching the measurement lane's kvblob exactly.
    const SIZE: usize = 1_845_493_760;
    let size = SIZE;
    let big = std::env::var("KV_TIER_BIG").unwrap_or_default() == "1";
    if !big {
        record_skip("KV_TIER_BIG=1 not set (debug/default run) — leg not attempted");
        eprintln!("SKIP 1.72 GiB leg: KV_TIER_BIG=1 not set");
        return;
    }
    let la_before = loadavg();
    if la_before.is_some_and(|l| l[0] > CONTENTION_LOADAVG) {
        record_skip(&format!(
            "loadavg {:?} > {CONTENTION_LOADAVG} at start",
            la_before
        ));
        eprintln!("SKIP 1.72 GiB leg: contended (loadavg {la_before:?})");
        return;
    }
    let t0 = std::time::Instant::now();
    let mut tier = Tier::open(opts(tier_dir("172gib"), 1 << 20, 128 << 10)).unwrap();
    let backend = tier.backend_name().to_string();
    let data = pattern(size);
    let want = sha256_hex(&data);
    let park = tier.park_bytes(SessionId(0x172), &data).unwrap();
    let t_park = t0.elapsed().as_secs_f64();
    assert_eq!(park.total_sha256, want);
    let mut out = Vec::with_capacity(size);
    tier.resume(SessionId(0x172), &mut out, ResumeMode::Warm)
        .unwrap();
    let t_warm = t0.elapsed().as_secs_f64();
    assert_eq!(out.len(), size);
    out.clear();
    tier.resume(SessionId(0x172), &mut out, ResumeMode::Cold)
        .unwrap();
    let t_cold = t0.elapsed().as_secs_f64();
    assert_eq!(out, data, "1.72 GiB round-trip byte-exact");
    let la_after = loadavg();
    let wall = t0.elapsed().as_secs_f64();
    let rec = Value::obj(vec![
        ("ran", Value::Bool(true)),
        ("backend", Value::Str(backend)),
        ("bytes", Value::num_u(size as u64)),
        ("total_sha256", Value::Str(want)),
        ("park_s", Value::num_f2(t_park)),
        ("resume_warm_s", Value::num_f2(t_warm)),
        ("resume_cold_s", Value::num_f2(t_cold)),
        ("wall_s", Value::num_f2(wall)),
        ("within_90s", Value::Bool(wall <= 90.0)),
        ("loadavg_before", la_json(la_before)),
        ("loadavg_after", la_json(la_after)),
    ]);
    record(&format!("{}\n", rec.canonical()));
    eprintln!("1.72 GiB leg: park {t_park:.1}s warm {t_warm:.1}s cold {t_cold:.1}s wall {wall:.1}s (≤ 90s: {}) backend {} loadavg {la_before:?}->{la_after:?}", wall <= 90.0, tier.backend_name());
    assert!(
        wall <= 90.0,
        "courtesy-burst rule: ≤ 90 s (wall was {wall:.1} s)"
    );
}

fn la_json(l: Option<[f64; 3]>) -> Value {
    match l {
        Some([a, b, c]) => Value::Arr(vec![Value::num_f2(a), Value::num_f2(b), Value::num_f2(c)]),
        None => Value::Null,
    }
}

fn record_skip(reason: &str) {
    record(&format!(
        "{{\"ran\":false,\"reason\":\"{reason}\",\"loadavg_now\":\"{}\"}}\n",
        loadavg().map_or("n/a".into(), |l| format!("{:.2}", l[0]))
    ));
}

fn record(line: &str) {
    use std::io::Write;
    let path = std::env::var("KV_TIER_SKIPLOG").unwrap_or_else(|_| {
        format!(
            "{}/fleet-handoff/scratch/kv-tier-build/big-leg.jsonl",
            std::env::var("HOME").unwrap_or_default()
        )
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}
