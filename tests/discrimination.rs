//! Discrimination tests: the integrity surfaces must FAIL LOUDLY and
//! NAME THE OFFENDER, never silently, never with a panic.

use kv_tier::{
    is_finding, BackendPref, BlockId, Error, OpenOpts, ResumeMode, SessionId, State, Tier,
};
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-disc-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn open_tier(tag: &str) -> Tier {
    Tier::open(OpenOpts {
        dir: dir(tag),
        block_bytes: 64 << 10,
        io_chunk_bytes: 8 << 10,
        backend: BackendPref::Auto,
        ..OpenOpts::default()
    })
    .unwrap()
}

fn data() -> Vec<u8> {
    (0..(200 * 1024)).map(|i| (i % 253) as u8).collect() // 4 blocks (last partial)
}

#[test]
fn flipped_byte_rejects_naming_the_block() {
    let mut tier = open_tier("flip");
    let d = data();
    let s = SessionId(0xF11);
    let park = tier.park_bytes(s, &d).unwrap();
    assert_eq!(park.blocks, 4);

    // Flip one byte inside block #2 (offset 64KiB*2 + 17).
    let m = tier.stat(s).unwrap();
    let blk_path = tier.dir().join(&m.blocks[2].file);
    let mut raw = std::fs::read(&blk_path).unwrap();
    raw[17] ^= 0xFF;
    std::fs::write(&blk_path, &raw).unwrap();

    // verify must reject, naming block 2.
    let e = tier.verify(s).unwrap_err();
    match &e {
        Error::Verify {
            block,
            expected,
            found,
            ..
        } => {
            assert_eq!(*block, BlockId(2), "verify must name block 2");
            assert_ne!(expected, found);
        }
        other => panic!("expected Verify, got {other:?}"),
    }
    assert!(is_finding(&e));
    assert!(
        e.to_string().contains("0000000002"),
        "message carries the block id: {e}"
    );

    // resume must refuse too.
    let mut sink = Vec::new();
    let e2 = tier.resume(s, &mut sink, ResumeMode::Warm).unwrap_err();
    assert!(matches!(e2, Error::Verify { block, .. } if block == BlockId(2)));

    // The failed legs are journaled, not swallowed (park + verify-fail +
    // resume-fail = 3 lines… park=1, verify fail=1, resume fail=1).
    assert_eq!(tier.journal_verify().unwrap(), 3);
}

#[test]
fn truncated_manifest_is_clean_error_not_panic() {
    let mut tier = open_tier("trunc");
    let s = SessionId(0x77);
    tier.park_bytes(s, &data()).unwrap();
    let mp = tier.dir().join("manifests").join(format!("{s}.json"));
    let raw = std::fs::read(&mp).unwrap();
    std::fs::write(&mp, &raw[..raw.len() / 2]).unwrap();

    // Fresh Tier over the same dir; verify/stat/resume all return Err,
    // none panic.
    let mut tier2 = open_tier("trunc"); // reopens same dir
    let e = tier2.verify(s).unwrap_err();
    assert!(
        matches!(e, Error::Manifest(_)),
        "expected Manifest error, got {e:?}"
    );
    let _ = tier2.stat(s).unwrap_err();
    let mut sink = Vec::new();
    let _ = tier2.resume(s, &mut sink, ResumeMode::Warm).unwrap_err();
    // Garbage manifest (valid JSON, wrong schema) is also clean.
    std::fs::write(
        &mp,
        b"{\"schema\":\"nope\",\"session\":12345678901234567890}",
    )
    .unwrap();
    let e = tier2.stat(s).unwrap_err();
    assert!(matches!(e, Error::Manifest(_)));
}

#[test]
fn evict_then_resume_names_the_entry() {
    let mut tier = open_tier("tomb");
    let s = SessionId(0xABCD);
    tier.park_bytes(s, &data()).unwrap();
    let ev = tier.evict_lru(64 << 10).unwrap();
    assert_eq!(ev.bytes, 200 * 1024);

    let e = tier
        .resume(s, &mut Vec::new(), ResumeMode::Warm)
        .unwrap_err();
    assert!(matches!(e, Error::Tombstone { session } if session == s));
    assert!(is_finding(&e));
    assert!(
        e.to_string().contains("000000000000abcd"),
        "tombstone names the session: {e}"
    );
    assert!(e.to_string().contains("EVICTED"));

    // verify refuses too; list() shows the tombstone state; blocks gone.
    let _ = tier.verify(s).unwrap_err();
    let l = tier.list().unwrap();
    assert_eq!(l[0].state, State::Evicted);
    let m = tier.stat(s).unwrap();
    assert!(m.evicted_at.is_some());
    for b in &m.blocks {
        assert!(
            !tier.dir().join(&b.file).exists(),
            "evicted block file unlinked"
        );
    }
    // Re-park over a tombstone is allowed (not silent — fresh park receipt).
    tier.park_bytes(s, &data()).unwrap();
    assert_eq!(tier.verify(s).unwrap().blocks, 4);
}

#[test]
fn double_park_refused_never_silent() {
    let mut tier = open_tier("dbl");
    let s = SessionId(9);
    tier.park_bytes(s, &data()).unwrap();
    let e = tier.park_bytes(s, &data()).unwrap_err();
    assert!(matches!(e, Error::Exists { session } if session == s));
    // Original remains fully intact + verifiable after the refusal.
    assert_eq!(tier.verify(s).unwrap().blocks, 4);
}
