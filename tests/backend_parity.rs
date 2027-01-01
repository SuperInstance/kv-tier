//! Backend parity: uring and buffered must produce IDENTICAL block maps,
//! digests, and byte-exact round-trips for the same payload (the manifest's
//! backend/queue_depth/timing fields legitimately differ).

use kv_tier::sha256::sha256_hex;
use kv_tier::{BackendPref, Error, OpenOpts, ResumeMode, SessionId, Tier};
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-par-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn uring_and_buffered_agree_on_4mib() {
    let size = 4 << 20;
    let data: Vec<u8> = (0..size)
        .map(|i: usize| (((i >> 8) ^ i.wrapping_mul(7) ^ 0x5A) & 0xff) as u8)
        .collect();
    let want = sha256_hex(&data);

    let u = Tier::open(OpenOpts {
        dir: dir("uring"),
        block_bytes: 1 << 20,
        io_chunk_bytes: 128 << 10,
        backend: BackendPref::Uring,
        ..OpenOpts::default()
    });
    let mut t_u = match u {
        Ok(t) => t,
        Err(Error::Syscall(_)) => {
            eprintln!("SKIP backend parity: io_uring unavailable on this box");
            return;
        }
        Err(e) => panic!("unexpected Uring open failure: {e}"),
    };
    let mut t_b = Tier::open(OpenOpts {
        dir: dir("buffered"),
        block_bytes: 1 << 20,
        io_chunk_bytes: 128 << 10,
        backend: BackendPref::Buffered,
        ..OpenOpts::default()
    })
    .unwrap();

    let s = SessionId(0x44);
    let pu = t_u.park_bytes(s, &data).unwrap();
    let pb = t_b.park_bytes(s, &data).unwrap();

    assert_eq!(pu.backend, "uring");
    assert_eq!(pb.backend, "buffered");
    assert_eq!(pu.total_sha256, want);
    assert_eq!(pb.total_sha256, want);
    assert_eq!(pu.bytes, pb.bytes);
    assert_eq!(pu.blocks, pb.blocks);

    // Per-block sha256 lists identical.
    let list = |r: &kv_tier::Receipt| -> Vec<String> {
        r.detail
            .get("block_sha256s")
            .unwrap()
            .as_arr()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(list(&pu), list(&pb), "per-block digests must agree");

    // Every backend × mode combination reproduces the payload byte-exact.
    for (t, tag) in [(&mut t_u, "uring"), (&mut t_b, "buffered")].map(|(x, y)| (x, y)) {
        for mode in [ResumeMode::Warm, ResumeMode::Cold] {
            let mut out = Vec::new();
            t.resume(s, &mut out, mode).unwrap();
            assert_eq!(out, data, "{} {mode:?} resume byte-exact", tag);
        }
    }

    // Manifests: block maps identical (file names, lens, shas, total).
    let mu = t_u.stat(s).unwrap();
    let mb = t_b.stat(s).unwrap();
    assert_eq!(mu.total_sha256, mb.total_sha256);
    assert_eq!(mu.blocks.len(), mb.blocks.len());
    for (a, b) in mu.blocks.iter().zip(mb.blocks.iter()) {
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.len, b.len);
        assert_eq!(a.file, b.file);
    }
}
