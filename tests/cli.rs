//! CLI end-to-end: exact exit codes (fleet convention 0/1/2), receipt JSON
//! shape on stdout, and the journal file the CLI leaves behind.

use kv_tier::json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kv-tier")
}

fn dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-cli-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn src_file(dir: &Path, n: usize) -> PathBuf {
    let p = dir.join("src.bin");
    let data: Vec<u8> = (0..n).map(|i: usize| (i % 251) as u8).collect();
    std::fs::write(&p, data).unwrap();
    p
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

#[test]
fn cli_park_resume_verify_evict_cycle() {
    let d = dir("cycle");
    let dd = d.display().to_string();
    let src = src_file(&d, 300 * 1024); // 3 blocks at 128KiB
    let srcs = src.display().to_string();

    let (rc, out) = run(&[
        "park",
        "--tier",
        &dd,
        "--session",
        "42",
        "--block-bytes",
        &((128 * 1024).to_string()),
        "--chunk",
        &((16 * 1024).to_string()),
        "--backend",
        "auto",
        &srcs,
    ]);
    assert_eq!(rc, 0, "park rc: {out}");
    let v = Value::parse(out.trim()).expect("park receipt is valid JSON");
    assert_eq!(v.get("op").unwrap().as_str().unwrap(), "park");
    assert_eq!(v.get("bytes").unwrap().as_u64().unwrap(), 300 * 1024);
    assert_eq!(v.get("blocks").unwrap().as_u64().unwrap(), 3);
    assert!(v.get("contended").is_some());
    assert!(v.get("loadavg").is_some());
    assert!(v.get("timings_ms").is_some());

    let (rc, _) = run(&["verify", "--tier", &dd, "--session", "42"]);
    assert_eq!(rc, 0);

    let outbin = d.join("out.bin");
    let obs = outbin.display().to_string();
    let (rc, _) = run(&["resume", "--tier", &dd, "--session", "42", &obs]);
    assert_eq!(rc, 0);
    assert_eq!(
        std::fs::read(&outbin).unwrap(),
        std::fs::read(&src).unwrap(),
        "CLI warm byte-exact"
    );

    let outbin2 = d.join("out2.bin");
    let obs2 = outbin2.display().to_string();
    let (rc, _) = run(&["resume", "--tier", &dd, "--session", "42", "--cold", &obs2]);
    assert_eq!(rc, 0);
    assert_eq!(
        std::fs::read(&outbin2).unwrap(),
        std::fs::read(&src).unwrap(),
        "CLI cold byte-exact"
    );

    let (rc, out) = run(&["journal-verify", "--tier", &dd]);
    assert_eq!(rc, 0, "journal: {out}");
    assert!(out.contains("\"chain\":\"ok\""));

    let (rc, _) = run(&["evict", "--tier", &dd, "--bytes", "1048576"]);
    assert_eq!(rc, 0);
    let (rc, _) = run(&["resume", "--tier", &dd, "--session", "42", &obs]);
    assert_eq!(rc, 1, "tombstone resume must exit 1 (integrity finding)");
    let (rc, _) = run(&["list", "--tier", &dd]);
    assert_eq!(rc, 0);
}

#[test]
fn cli_usage_errors() {
    let (rc, _) = run(&[]);
    assert_eq!(rc, 2);
    let (rc, _) = run(&["frobnicate"]);
    assert_eq!(rc, 2);
    let (rc, _) = run(&[
        "park",
        "--tier",
        "/tmp/kv-cli-nonexistent-$$",
        "--session",
        "x",
        "/nope",
    ]);
    assert_eq!(rc, 2, "bad session parse → usage error");
    let (rc, _) = run(&["--help"]);
    assert_eq!(rc, 0);
}
