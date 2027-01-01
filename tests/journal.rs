//! Journal chain tests: append + reopen continuity + tamper detection.

use kv_tier::json::Value;
use kv_tier::{Journal, OpenOpts, Receipt, SessionId, Tier, GENESIS};
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-jrn-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn chain_survives_reopen_and_detects_tamper() {
    let d = dir("chain");
    let mut tier = Tier::open(OpenOpts {
        dir: d.clone(),
        block_bytes: 16 << 10,
        io_chunk_bytes: 4 << 10,
        ..OpenOpts::default()
    })
    .unwrap();
    let data = vec![7u8; 40 * 1024];
    tier.park_bytes(SessionId(1), &data).unwrap();
    tier.verify(SessionId(1)).unwrap();
    assert_eq!(tier.journal_verify().unwrap(), 2);

    // Reopen: the next append must continue the chain (seq 2, prev =
    // sha256 of line 1).
    drop(tier);
    let mut tier = Tier::open(OpenOpts {
        dir: d.clone(),
        block_bytes: 16 << 10,
        io_chunk_bytes: 4 << 10,
        ..OpenOpts::default()
    })
    .unwrap();
    tier.pin(SessionId(1), true).unwrap();
    assert_eq!(tier.journal_verify().unwrap(), 3);

    // Tamper line index 1 (seq field 1→5): verify walks forward; at that
    // line the seq no longer matches the walk count — and even if it did,
    // editing the bytes changes their hash so the next line's prev would
    // mismatch. Either way the break is detected at this index.
    let jp = d.join("journal.jsonl");
    let lines: Vec<String> = std::fs::read_to_string(&jp)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 3);
    let v0: Value = Value::parse(&lines[0]).unwrap();
    assert_eq!(v0.get("prev").unwrap().as_str().unwrap(), GENESIS);
    let mut bad = lines.clone();
    bad[1] = bad[1].replace("\"seq\":1", "\"seq\":5");
    std::fs::write(&jp, bad.join("\n") + "\n").unwrap();
    let err = Journal::verify_file(&jp).unwrap_err();
    assert_eq!(
        err.0, 1,
        "break reported at the tampered line's successor index"
    );

    // Fix and re-break by appending an orphan line at the end.
    std::fs::write(&jp, lines.join("\n") + "\n").unwrap();
    assert_eq!(Journal::verify_file(&jp).unwrap(), 3);
    std::fs::OpenOptions::new().append(true).open(&jp).unwrap();
    std::fs::write(
        &jp,
        format!(
            "{}\n{{\"prev\":\"deadbeef\",\"receipt\":{{\"op\":\"bogus\"}},\"seq\":99}}\n",
            lines.join("\n")
        ),
    )
    .unwrap();
    let err = Journal::verify_file(&jp).unwrap_err();
    assert_eq!(err.0, 3, "orphan tail line detected");
}

#[test]
fn receipt_serialization_is_canonical_and_stable() {
    let d = dir("canon");
    let mut tier = Tier::open(OpenOpts {
        dir: d.clone(),
        ..OpenOpts::default()
    })
    .unwrap();
    let r: Receipt = tier.park_bytes(SessionId(2), b"hello receipts").unwrap();
    let a = r.to_json().canonical();
    let b = Value::parse(&a).unwrap().canonical();
    assert_eq!(a, b, "receipt canonical form is parse-stable");
    assert!(a.contains("\"schema\":\"kv-tier-receipt/v1\""));
    assert!(a.contains("\"contended\":"));
    assert!(a.contains("\"loadavg\":"));
    assert!(a.contains("\"timings_ms\":"));
    assert!(a.contains("\"io\":{"));
}
