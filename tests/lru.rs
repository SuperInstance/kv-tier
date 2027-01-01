//! LRU + capacity behavior at tiny sizes: order, pins, tombstones,
//! partial-freedom notes, and the evicted list being RETURNED (never
//! silent).

use kv_tier::{OpenOpts, ResumeMode, SessionId, State, Tier};
use std::path::PathBuf;
use std::time::Duration;

fn dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-lru-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn evict_order_pins_and_partial() {
    let mut tier = Tier::open(OpenOpts {
        dir: dir("lru"),
        block_bytes: 16 << 10,
        io_chunk_bytes: 4 << 10,
        ..OpenOpts::default()
    })
    .unwrap();
    let mk = |n: usize| vec![0xC0u8; n];
    // Three sessions with distinct LRU timestamps (ms-granular key).
    tier.park_bytes(SessionId(1), &mk(32 << 10)).unwrap(); // oldest
    std::thread::sleep(Duration::from_millis(3));
    tier.park_bytes(SessionId(2), &mk(48 << 10)).unwrap();
    std::thread::sleep(Duration::from_millis(3));
    tier.park_bytes(SessionId(3), &mk(16 << 10)).unwrap(); // newest

    // Protect the oldest.
    tier.pin(SessionId(1), true).unwrap();

    // Need 40 KiB → LRU unpinned first: session 2 (48 KiB).
    let ev = tier.evict_lru(40 << 10).unwrap();
    let list = ev.detail.get("evicted").unwrap().as_arr().unwrap();
    assert_eq!(list.len(), 1, "evicted list returned: {list:?}");
    assert_eq!(list[0].get("session").unwrap().as_u64().unwrap(), 2);
    assert_eq!(ev.bytes, 48 << 10);
    let skipped = ev.detail.get("skipped_pinned").unwrap().as_arr().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].as_u64().unwrap(), 1);

    // Pinned session survives and still resumes byte-exact.
    let mut out = Vec::new();
    tier.resume(SessionId(1), &mut out, ResumeMode::Warm)
        .unwrap();
    assert_eq!(out, mk(32 << 10));

    // Evicted session: tombstone, listed as evicted.
    let l = tier.list().unwrap();
    let s2 = l.iter().find(|e| e.session == SessionId(2)).unwrap();
    assert_eq!(s2.state, State::Evicted);
    let e = tier
        .resume(SessionId(2), &mut Vec::new(), ResumeMode::Warm)
        .unwrap_err();
    assert!(kv_tier::is_finding(&e), "tombstone refusal is a finding");
    let _ = tier.verify(SessionId(2)).unwrap_err();

    // Ask for more than exists → freed what it could, note says partial.
    let ev2 = tier.evict_lru(1 << 30).unwrap();
    assert!(
        ev2.note.contains("only freed"),
        "partial eviction noted: {}",
        ev2.note
    );
    // Only the pinned session remains live.
    let l = tier.list().unwrap();
    assert_eq!(l.iter().filter(|e| e.state == State::Evicted).count(), 2);
    assert_eq!(l.iter().filter(|e| e.state != State::Evicted).count(), 1);

    // drop_session removes the manifest entirely (not a tombstone).
    tier.drop_session(SessionId(1)).unwrap();
    let l = tier.list().unwrap();
    assert_eq!(l.iter().filter(|e| e.session == SessionId(1)).count(), 0);
    assert_eq!(tier.journal_verify().unwrap(), 8); // 3 park + pin + evict + resume + evict + drop
}
