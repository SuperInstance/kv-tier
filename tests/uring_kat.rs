//! io_uring KAT (QB3b §5): set up a raw ring via the in-crate syscall
//! route, WRITE a scratch file, READ it back (plain, O_DIRECT, and
//! registered-buffer), and check the sha256 digest. If io_uring_setup is
//! unavailable in this environment (EPERM/ENOSYS), the test SKIPs loudly —
//! the skip is surfaced, not hidden, and Tier::open's Auto fallback is
//! separately exercised in backend_parity.

use kv_tier::sha256::{hex, sha256, sha256_hex, Sha256};
use kv_tier::uring::{self, AlignedBuf, IoUring};
use std::path::PathBuf;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn scratch(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("kv-tier-uring-kat-{}-{name}", std::process::id()));
    p
}

fn skip_unavailable(err: &uring::SysErr) -> bool {
    matches!(err.errno, 1 | 38) // EPERM / ENOSYS
}

#[test]
fn ring_write_read_digest_kat() {
    let path = scratch("rw");
    let data = pattern(1 << 20); // 1 MiB
    let want = sha256_hex(&data);
    let ring = match IoUring::new(32, false) {
        Ok(r) => r,
        Err(e) => {
            if skip_unavailable(&e) {
                eprintln!("SKIP uring KAT: io_uring unavailable: {e}");
                return;
            }
            panic!("io_uring_setup failed: {e}");
        }
    };
    drop(ring);

    // --- write path ---
    let mut ring = IoUring::new(32, false).expect("re-setup");
    let fd = uring::open_file(&path, uring::O_WRONLY | uring::O_CREAT | uring::O_TRUNC).unwrap();
    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(128 * 1024);
        ring.submit_write(fd, data[off..].as_ptr(), n as u32, off as u64, off as u64)
            .unwrap();
        if ring.wait_all().unwrap().iter().any(|c| c.res != n as i32) {
            panic!("short/failed OP_WRITE");
        }
        off += n;
    }
    ring.submit_fdatasync(fd, 999).unwrap();
    for c in ring.wait_all().unwrap() {
        assert_eq!(c.res, 0, "OP_FSYNC user_data {}", c.user_data);
    }
    uring::close_fd(fd).unwrap();

    // --- read-back path (buffered) ---
    let fd = uring::open_file(&path, uring::O_RDONLY).unwrap();
    let mut buf = vec![0u8; data.len()];
    let mut off = 0usize;
    while off < buf.len() {
        let n = (buf.len() - off).min(128 * 1024);
        ring.submit_read(
            fd,
            buf[off..].as_mut_ptr(),
            n as u32,
            off as u64,
            off as u64,
        )
        .unwrap();
        for c in ring.wait_all().unwrap() {
            assert_eq!(c.res, n as i32, "short OP_READ");
        }
        off += n;
    }
    uring::close_fd(fd).unwrap();
    assert_eq!(hex(&sha256(&buf)), want, "uring write/read digest");

    // --- O_DIRECT read-back into an aligned buffer ---
    let mut ab = AlignedBuf::zeroed(buf.len()).unwrap();
    let fd = uring::open_file(&path, uring::O_RDONLY | uring::O_DIRECT).unwrap();
    let mut off = 0usize;
    while off < ab.len() {
        let n = (ab.len() - off).min(128 * 1024);
        let p = unsafe_ptr_at(ab.as_slice_mut(), off);
        ring.submit_read(fd, p, n as u32, off as u64, off as u64)
            .unwrap();
        for c in ring.wait_all().unwrap() {
            assert_eq!(c.res, n as i32, "short O_DIRECT read");
        }
        off += n;
    }
    uring::close_fd(fd).unwrap();
    let mut h = Sha256::new();
    h.update(ab.as_slice());
    assert_eq!(hex(&h.finish()), want, "O_DIRECT read digest");

    // --- registered buffers (OP_READ_FIXED) ---
    let slot = AlignedBuf::zeroed(128 * 1024).unwrap();
    ring.register_buffers(std::slice::from_ref(&slot)).unwrap();
    let fd = uring::open_file(&path, uring::O_RDONLY | uring::O_DIRECT).unwrap();
    let mut rh = Sha256::new();
    let nchunks = ab.len() / (128 * 1024);
    for i in 0..nchunks {
        ring.submit_read_fixed(
            fd,
            0,
            128 * 1024,
            (i * 128 * 1024) as u64,
            slot.as_ptr(),
            i as u64,
        )
        .unwrap();
        let comps = ring.wait_all().unwrap();
        assert_eq!(comps.len(), 1);
        assert_eq!(comps[0].res, 128 * 1024);
        assert_eq!(comps[0].user_data, i as u64);
        rh.update(slot.as_slice());
    }
    uring::close_fd(fd).unwrap();
    assert_eq!(hex(&rh.finish()), want, "OP_READ_FIXED digest");

    std::fs::remove_file(&path).ok();
}

/// Mutable sub-slice pointer helper: &mut slice, offset — returns the raw
/// pointer (the ring holds it only until wait_all completes).
fn unsafe_ptr_at(s: &mut [u8], off: usize) -> *mut u8 {
    &mut s[off] as *mut u8
}
