//! Raw `io_uring` + file syscalls for aarch64 Linux — the crate's ONLY
//! unsafe module. Zero dependencies, stable Rust.
//!
//! # The syscall-route decision
//!
//! QB3b §5: "the ring is three syscalls and two mmaps" — `io_uring_setup`,
//! `io_uring_enter`, `io_uring_register`, plus `mmap` of the SQ ring, CQ
//! ring, and SQE array. Routes considered for issuing them with zero deps:
//!
//! - **(a) CHOSEN: inline `svc #0` via [`core::arch::asm!`]** — stable since
//!   Rust 1.59, needs no libc, no build script, no cfg gymnastics. One
//!   8-instruction wrapper covers every syscall number; aarch64 passes args
//!   in `x0..x5` and the number in `x8`, returns in `x0`. This is exactly
//!   what the `raw-syscall` crate does, inlined.
//! - **(b) REJECTED: a "mini-libc" syscall wrapper** — honestly evaluated,
//!   this does not exist on stable Rust: there is no way to enter the kernel
//!   without either (i) linking libc (a dependency, violating the house
//!   zero-dep gate) or (ii) inline asm (i.e. route (a)). A "mini-libc" is
//!   route (a) with extra steps; the name promises a distinction the ABI
//!   does not offer.
//! - **(c) REJECTED: `libc` / `rustix` / `io-uring` crates** — all fine
//!   code, all dependencies. QB3b's house rule is zero-dep, KAT-able,
//!   publish-gated; the entire kernel surface this crate needs is 10
//!   syscall numbers and 3 structs, smaller than the dependency metadata.
//!
//! # Safety boundary
//!
//! Everything `unsafe` in kv-tier lives in this module. The public surface
//! exported to the rest of the crate is safe (`IoUring`, `AlignedBuf`,
//! `open_file`, `close_fd`); raw pointers never escape. Invariants:
//!
//! - One [`IoUring`] is used from ONE thread at a time (the ring is not
//!   `Send`/`Sync`; the raw pointers prevent auto-derivation).
//! - Buffers handed to `submit_read`/`submit_write` must stay alive and
//!   unmutated until the completion is reaped by `wait`. The backend
//!   module honors this by always waiting before the buffers' scope ends.
//! - O_DIRECT reads (`submit_read` on a directly-opened fd) require the
//!   destination pointer, length, and file offset to be aligned to the
//!   device logical block size; [`AlignedBuf`] + the 4096-padded block
//!   file format guarantee this.
//!
//! KAT: `tests/uring_kat.rs` sets up a ring, writes a scratch file with
//! `OP_WRITE`, reads it back with `OP_READ` and `OP_READ_FIXED`, and checks
//! the sha256 digest against the in-crate hasher.

use std::path::Path;

use core::sync::atomic::{AtomicU32, Ordering};

// ---- aarch64 generic syscall numbers (asm-generic/unistd.h) ----
const SYS_OPENAT: usize = 56;
const SYS_CLOSE: usize = 57;
const SYS_FSYNC: usize = 82;
const SYS_MMAP: usize = 222;
const SYS_MUNMAP: usize = 223;
const SYS_IO_URING_SETUP: usize = 425;
const SYS_IO_URING_ENTER: usize = 426;
const SYS_IO_URING_REGISTER: usize = 427;

// ---- open flags (asm-generic/fcntl.h) ----
const AT_FDCWD: i32 = -100;
/// Open for reading only.
pub const O_RDONLY: i32 = 0;
/// Open for writing only.
pub const O_WRONLY: i32 = 1;
/// Create if missing.
pub const O_CREAT: i32 = 0o100;
/// Truncate to zero length.
pub const O_TRUNC: i32 = 0o1000;
/// Bypass the page cache. Requires 4096-aligned offset/len/buffer here.
///
/// ARCH GOTCHA (caught by the cold-path KAT): on aarch64 the kernel header
/// (`asm/fcntl.h`) uses `0200000` (octal) for `O_DIRECT` and `040000` for
/// `O_DIRECTORY` — the *reverse* of asm-generic, which many references
/// quote. Passing `0o40000` here opens regular files as `O_DIRECTORY` and
/// every cold read fails `ENOTDIR` (errno 20). Verified against
/// `/usr/include/aarch64-linux-gnu/asm/fcntl.h` on this box (0x10000).
pub const O_DIRECT: i32 = 0o200000; // 0x10000

const PROT_READ: isize = 1;
const PROT_WRITE: isize = 2;
const MAP_SHARED: isize = 0x01;
const MAP_PRIVATE: isize = 0x02;
const MAP_ANONYMOUS: isize = 0x20;

const IORING_OFF_SQ_RING: isize = 0;
const IORING_OFF_CQ_RING: isize = 0x0800_0000;
const IORING_OFF_SQES: isize = 0x1000_0000;

const IORING_SETUP_SQPOLL: u32 = 1 << 1;
const IORING_ENTER_GETEVENTS: u32 = 1;
const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
const IORING_SQ_NEED_WAKEUP: u32 = 1;

const OP_FSYNC: u8 = 3;
const OP_READ_FIXED: u8 = 4;
const OP_READ: u8 = 22;
const OP_WRITE: u8 = 23;
const FSYNC_DATASYNC: u32 = 1;
const REGISTER_BUFFERS: u32 = 0;

/// Logical-block alignment the O_DIRECT cold path is built around.
pub const DIRECT_ALIGN: usize = 4096;

// ---------------------------------------------------------------------------
// The one asm site.
// ---------------------------------------------------------------------------

/// Raw syscall: number in `x8`, args in `x0..x5`, result in `x0`.
/// Kernel error returns land in `[-4095, -1]` (negated errno).
///
/// # Safety
///
/// The caller must pass a valid syscall number and arguments valid for that
/// syscall (pointer args must point at memory the kernel may touch for the
/// call's duration). `svc` itself does not touch the userspace stack, so
/// `nostack` is sound; it does not modify NZCV, so `preserves_flags` is
/// sound. All registers are `inlateout` so the compiler cannot keep live
/// values in the kernel-clobbered set.
#[inline(always)]
unsafe fn syscall(
    n: usize,
    a1: isize,
    a2: isize,
    a3: isize,
    a4: isize,
    a5: isize,
    a6: isize,
) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "svc #0",
            inlateout("x8") n => _,
            inlateout("x0") a1 => ret,
            inlateout("x1") a2 => _,
            inlateout("x2") a3 => _,
            inlateout("x3") a4 => _,
            inlateout("x4") a5 => _,
            inlateout("x5") a6 => _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

/// A failed raw syscall: errno + what was being attempted.
#[derive(Clone, Copy, Debug)]
pub struct SysErr {
    /// Positive errno value (e.g. 22 = EINVAL).
    pub errno: i32,
    /// The operation that failed.
    pub ctx: &'static str,
}

impl std::fmt::Display for SysErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: errno {}", self.ctx, self.errno)
    }
}

impl std::error::Error for SysErr {}

/// Translate a kernel return in `[-4095, -1]` to `Err(SysErr)`.
fn chk(ret: isize, ctx: &'static str) -> Result<isize, SysErr> {
    if ret < 0 && ret > -4096 {
        Err(SysErr {
            errno: (-ret) as i32,
            ctx,
        })
    } else if ret < 0 {
        // Kernel fault addresses (e.g. -EFAULT as a raw pointer) never occur
        // for our calls; treat anything else negative as EIO.
        Err(SysErr { errno: 5, ctx })
    } else {
        Ok(ret)
    }
}

fn errno_name(e: i32) -> &'static str {
    match e {
        1 => "EPERM",
        2 => "ENOENT",
        5 => "EIO",
        9 => "EBADF",
        12 => "ENOMEM",
        13 => "EACCES",
        22 => "EINVAL",
        24 => "EMFILE",
        38 => "ENOSYS",
        _ => "errno",
    }
}

/// Open `path` relative to the CWD with the given flags (mode 0644 on
/// create). Returns a raw fd. The only way this crate opens O_DIRECT files
/// without a libc dependency.
pub fn open_file(path: &Path, flags: i32) -> Result<i32, SysErr> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if bytes.contains(&0) {
        return Err(SysErr {
            errno: 22,
            ctx: "openat (NUL in path)",
        });
    }
    let mut buf = [0u8; 4096];
    if bytes.len() + 1 > buf.len() {
        return Err(SysErr {
            errno: 22,
            ctx: "openat (path too long)",
        });
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `buf` holds a NUL-terminated path and outlives the call;
    // AT_FDCWD + flags + mode are valid openat arguments.
    let ret = unsafe {
        syscall(
            SYS_OPENAT,
            AT_FDCWD as isize,
            buf.as_ptr() as isize,
            flags as isize,
            0o644,
            0,
            0,
        )
    };
    let fd = chk(ret, "openat")?;
    if fd > i32::MAX as isize {
        Err(SysErr {
            errno: 5,
            ctx: "openat (bad fd)",
        })
    } else {
        Ok(fd as i32)
    }
}

/// Close a raw fd.
pub fn close_fd(fd: i32) -> Result<(), SysErr> {
    // SAFETY: fd came from open_file/IoUring and is closed exactly once
    // (all callers consume ownership of the fd).
    let ret = unsafe { syscall(SYS_CLOSE, fd as isize, 0, 0, 0, 0, 0) };
    chk(ret, "close").map(|_| ())
}

/// Blocking `fdatasync` of a raw fd (used by the buffered backend; the uring
/// backend syncs through the ring).
pub fn fdatasync_fd(fd: i32) -> Result<(), SysErr> {
    // SAFETY: valid fd; the raw fsync syscall takes only the fd. fsync is
    // a superset of fdatasync (it also flushes metadata), which is the
    // durability guarantee the park receipt needs.
    let ret = unsafe { syscall(SYS_FSYNC, fd as isize, 0, 0, 0, 0, 0) };
    chk(ret, "fsync").map(|_| ())
}

fn mmap(len: usize, prot: isize, flags: isize, fd: i32, off: isize) -> Result<*mut u8, SysErr> {
    // SAFETY: mmap with a valid (fd, offset) pair from io_uring_setup, or
    // anonymous with fd = -1; length > 0; the mapping is owned by the
    // caller (IoUring/AlignedBuf) and munmapped exactly once in Drop.
    let ret = unsafe { syscall(SYS_MMAP, 0, len as isize, prot, flags, fd as isize, off) };
    let p = chk(ret, "mmap")?;
    Ok(p as *mut u8)
}

// ---------------------------------------------------------------------------
// io_uring ABI structs (include/linux/io_uring.h)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct Sqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    op_flags: u32,
    user_data: u64,
    buf_index: u16,
    personality: u16,
    splice_fd_in: i32,
    addr3: u64,
    pad2: u64,
}

// Kernel io_uring_cqe order: user_data (u64) first, then res (i32), flags
// (u32). (Size stays 16 either way, so the abi_sizes pin alone can't catch a
// swap — the KAT's exact res/user_data asserts do.)
#[repr(C)]
#[derive(Clone, Copy)]
struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

#[repr(C)]
struct SqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

// Kernel + uapi layout (io_uring/types.h, io_uring.h): eight u32 then a
// u64. `overflow` and `cqes` precede `flags`; a wrong width here shifts the
// `cqes` offset and garbles every CQE (this is the ABI bug the uring KAT is
// built to catch). Size stays 40 so Params is 120.
#[repr(C)]
struct CqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
struct Params {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: SqOffsets,
    cq_off: CqOffsets,
}

#[repr(C)]
struct Iovec {
    base: u64,
    len: u64,
}

/// Zeroed `Params`.
fn zeroed_params() -> Params {
    // SAFETY: Params is repr(C) all-integer/POD; every field is valid at 0.
    unsafe { std::mem::zeroed() }
}

// ---------------------------------------------------------------------------
// IoUring
// ---------------------------------------------------------------------------

/// A minimal single-threaded io_uring: setup, SQE push, enter, CQE reap,
/// optional registered buffers, optional SQPOLL.
pub struct IoUring {
    fd: i32,
    sq_entries: u32,
    sq_mask: u32,
    sqpoll: bool,

    sq_ring: *mut u8,
    sq_ring_len: usize,
    cq_ring: *mut u8,
    cq_ring_len: usize,
    sqes: *mut u8,
    sqes_len: usize,

    sq_head: *mut AtomicU32,
    sq_tail: *mut AtomicU32,
    sq_flags: *mut AtomicU32,
    sq_array: *mut u32,
    cq_head: *mut AtomicU32,
    cq_tail: *mut AtomicU32,
    cq_mask: u32,
    cqes: *mut u8,

    /// SQEs pushed but not yet handed to the kernel by `enter`.
    pending: u32,
    /// SQEs handed to the kernel, completions not yet reaped.
    inflight: u32,
}

/// One completion: `(user_data, res)`; `res < 0` is `-errno`.
#[derive(Clone, Copy, Debug)]
pub struct Completion {
    /// The `user_data` the submitter attached.
    pub user_data: u64,
    /// Bytes transferred, or negative errno.
    pub res: i32,
}

impl IoUring {
    /// Create a ring with `entries` SQ/CQ slots. `sqpoll` enables the kernel
    /// submission thread (QB3b: default OFF on a 14-CPU box with co-tenants).
    pub fn new(entries: u32, sqpoll: bool) -> Result<IoUring, SysErr> {
        if entries == 0 || entries > 4096 {
            return Err(SysErr {
                errno: 22,
                ctx: "io_uring_setup (entries)",
            });
        }
        let mut params = zeroed_params();
        if sqpoll {
            params.flags |= IORING_SETUP_SQPOLL;
            params.sq_thread_idle = 2_000; // ms before the kthread sleeps
        }
        // SAFETY: params is a valid zeroed io_uring_params the kernel may
        // fill; it outlives the call.
        let ret = unsafe {
            syscall(
                SYS_IO_URING_SETUP,
                entries as isize,
                &mut params as *mut Params as isize,
                0,
                0,
                0,
                0,
            )
        };
        let fd = chk(ret, "io_uring_setup")? as i32;

        let mut r = IoUring {
            fd,
            sq_entries: params.sq_entries,
            sq_mask: 0,
            sqpoll,
            sq_ring: std::ptr::null_mut(),
            sq_ring_len: 0,
            cq_ring: std::ptr::null_mut(),
            cq_ring_len: 0,
            sqes: std::ptr::null_mut(),
            sqes_len: 0,
            sq_head: std::ptr::null_mut(),
            sq_tail: std::ptr::null_mut(),
            sq_flags: std::ptr::null_mut(),
            sq_array: std::ptr::null_mut(),
            cq_head: std::ptr::null_mut(),
            cq_tail: std::ptr::null_mut(),
            cq_mask: 0,
            cqes: std::ptr::null_mut(),
            pending: 0,
            inflight: 0,
        };
        if let Some(err) = r.map_rings(&params).err() {
            // Drop would touch null maps; clean up the fd manually.
            let _ = close_fd(fd);
            return Err(err);
        }
        Ok(r)
    }

    fn map_rings(&mut self, p: &Params) -> Result<(), SysErr> {
        let sq_ring_len = p.sq_off.array as usize + p.sq_entries as usize * 4;
        let cq_ring_len = p.cq_off.cqes as usize + p.cq_entries as usize * 16;
        let sqes_len = p.sq_entries as usize * 64;
        self.sq_ring = mmap(
            sq_ring_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            self.fd,
            IORING_OFF_SQ_RING,
        )?;
        self.sq_ring_len = sq_ring_len;
        self.cq_ring = mmap(
            cq_ring_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            self.fd,
            IORING_OFF_CQ_RING,
        )?;
        self.cq_ring_len = cq_ring_len;
        self.sqes = mmap(
            sqes_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            self.fd,
            IORING_OFF_SQES,
        )?;
        self.sqes_len = sqes_len;
        // SAFETY: the mmaps above are the kernel-owned ring pages at the
        // documented offsets; every field pointer below is derived from the
        // kernel-written offsets in `p`, which is the ABI contract.
        unsafe {
            let sq = self.sq_ring;
            let cq = self.cq_ring;
            self.sq_head = sq.add(p.sq_off.head as usize).cast();
            self.sq_tail = sq.add(p.sq_off.tail as usize).cast();
            self.sq_mask = *(sq.add(p.sq_off.ring_mask as usize) as *const u32);
            self.sq_flags = sq.add(p.sq_off.flags as usize).cast();
            self.sq_array = sq.add(p.sq_off.array as usize).cast();
            self.cq_head = cq.add(p.cq_off.head as usize).cast();
            self.cq_tail = cq.add(p.cq_off.tail as usize).cast();
            self.cq_mask = *(cq.add(p.cq_off.ring_mask as usize) as *const u32);
            self.cqes = cq.add(p.cq_off.cqes as usize);
        }
        Ok(())
    }

    /// Registered SQ/CQ capacity.
    pub fn entries(&self) -> u32 {
        self.sq_entries
    }

    fn push(&mut self, mut sqe: Sqe, user_data: u64) -> Result<(), SysErr> {
        if self.pending + self.inflight >= self.sq_entries {
            return Err(SysErr {
                errno: 22,
                ctx: "sqe push (ring full)",
            });
        }
        sqe.user_data = user_data;
        // SAFETY: single-threaded use; `pending + inflight < sq_entries`
        // guarantees the tail slot is not an unsubmitted/unreaped entry;
        // the sqes mmap is `sq_entries * 64` bytes so the write is in
        // bounds; Release on the tail store publishes the SQE bytes and
        // the array entry before the kernel reads them.
        unsafe {
            let tail = (*self.sq_tail).load(Ordering::Relaxed);
            let idx = (tail & self.sq_mask) as usize;
            let slot = self.sqes.add(idx * 64) as *mut Sqe;
            std::ptr::write_volatile(slot, sqe);
            *self.sq_array.add(idx) = idx as u32;
            (*self.sq_tail).store(tail.wrapping_add(1), Ordering::Release);
        }
        self.pending += 1;
        Ok(())
    }

    fn enter(&mut self, to_submit: u32, min_complete: u32) -> Result<u32, SysErr> {
        let mut flags = IORING_ENTER_GETEVENTS;
        if self.sqpoll {
            // SAFETY: sq_flags points into the SQ ring mmap (read-only use).
            let f = unsafe { (*self.sq_flags).load(Ordering::Acquire) };
            if f & IORING_SQ_NEED_WAKEUP != 0 {
                flags |= IORING_ENTER_SQ_WAKEUP;
            }
        }
        loop {
            // SAFETY: valid ring fd; to_submit ≤ pending SQEs; args 5-6
            // (sig, sigsz) are 0.
            let ret = unsafe {
                syscall(
                    SYS_IO_URING_ENTER,
                    self.fd as isize,
                    to_submit as isize,
                    min_complete as isize,
                    flags as isize,
                    0,
                    0,
                )
            };
            if ret == -4 {
                // EINTR
                continue;
            }
            return Ok(chk(ret, "io_uring_enter")? as u32);
        }
    }

    fn reap(&mut self, out: &mut Vec<Completion>, want: usize) {
        loop {
            if out.len() >= want {
                return;
            }
            // SAFETY: cq head/tail/cqes point into the CQ ring mmap.
            // Acquire on the tail pairs with the kernel's Release store.
            let (head, tail) = unsafe {
                (
                    (*self.cq_head).load(Ordering::Relaxed),
                    (*self.cq_tail).load(Ordering::Acquire),
                )
            };
            if head == tail {
                return;
            }
            let n = (tail.wrapping_sub(head)).min((want - out.len()) as u32);
            for i in 0..n {
                // SAFETY: i < tail-head ≤ cq ring capacity; CQE is POD.
                let cqe = unsafe {
                    std::ptr::read_volatile(
                        self.cqes
                            .add(((head.wrapping_add(i)) & self.cq_mask) as usize * 16)
                            as *const Cqe,
                    )
                };
                out.push(Completion {
                    user_data: cqe.user_data,
                    res: cqe.res,
                });
            }
            // SAFETY: publishing the head advance after copying the CQEs.
            unsafe {
                (*self.cq_head).store(head.wrapping_add(n), Ordering::Release);
            }
            self.inflight = self.inflight.saturating_sub(n);
        }
    }

    /// Block until all pushed SQEs have completed; return their completions.
    pub fn wait_all(&mut self) -> Result<Vec<Completion>, SysErr> {
        let mut out = Vec::new();
        let want = (self.pending + self.inflight) as usize;
        if want == 0 {
            return Ok(out);
        }
        self.reap(&mut out, want);
        while out.len() < want {
            let to_submit = self.pending;
            self.pending = 0;
            let min = (want - out.len()) as u32;
            match self.enter(to_submit, min) {
                Ok(submitted) => {
                    if submitted < to_submit {
                        self.pending = to_submit - submitted;
                    }
                }
                Err(e) => {
                    self.pending = to_submit;
                    return Err(e);
                }
            }
            self.reap(&mut out, want);
        }
        Ok(out)
    }

    /// Queue a read of `len` bytes at file offset `off` into `buf`.
    /// The caller must keep `buf` alive until the completion is reaped.
    pub fn submit_read(
        &mut self,
        fd: i32,
        buf: *mut u8,
        len: u32,
        off: u64,
        user_data: u64,
    ) -> Result<(), SysErr> {
        self.push(
            Sqe {
                opcode: OP_READ,
                flags: 0,
                ioprio: 0,
                fd,
                off,
                addr: buf as u64,
                len,
                op_flags: 0,
                user_data: 0,
                buf_index: 0,
                personality: 0,
                splice_fd_in: 0,
                addr3: 0,
                pad2: 0,
            },
            user_data,
        )
    }

    /// Queue a write of `len` bytes at file offset `off` from `buf`.
    /// The caller must keep `buf` alive until the completion is reaped.
    pub fn submit_write(
        &mut self,
        fd: i32,
        buf: *const u8,
        len: u32,
        off: u64,
        user_data: u64,
    ) -> Result<(), SysErr> {
        self.push(
            Sqe {
                opcode: OP_WRITE,
                flags: 0,
                ioprio: 0,
                fd,
                off,
                addr: buf as u64,
                len,
                op_flags: 0,
                user_data: 0,
                buf_index: 0,
                personality: 0,
                splice_fd_in: 0,
                addr3: 0,
                pad2: 0,
            },
            user_data,
        )
    }

    /// Queue a read into slot `buf_index` of the registered buffer table.
    pub fn submit_read_fixed(
        &mut self,
        fd: i32,
        buf_index: u16,
        len: u32,
        off: u64,
        addr: *mut u8,
        user_data: u64,
    ) -> Result<(), SysErr> {
        self.push(
            Sqe {
                opcode: OP_READ_FIXED,
                flags: 0,
                ioprio: 0,
                fd,
                off,
                addr: addr as u64,
                len,
                op_flags: 0,
                user_data: 0,
                buf_index,
                personality: 0,
                splice_fd_in: 0,
                addr3: 0,
                pad2: 0,
            },
            user_data,
        )
    }

    /// Queue an `fdatasync` of `fd` (IORING_FSYNC_DATASYNC).
    pub fn submit_fdatasync(&mut self, fd: i32, user_data: u64) -> Result<(), SysErr> {
        self.push(
            Sqe {
                opcode: OP_FSYNC,
                flags: 0,
                ioprio: 0,
                fd,
                off: 0,
                addr: 0,
                len: 0,
                op_flags: FSYNC_DATASYNC,
                user_data: 0,
                buf_index: 0,
                personality: 0,
                splice_fd_in: 0,
                addr3: 0,
                pad2: 0,
            },
            user_data,
        )
    }

    /// Register `bufs` as the fixed-buffer table (IORING_REGISTER_BUFFERS).
    /// Runtime option per QB3b §3 — default off; the cold-read path opts in
    /// via `OpenOpts::registered_buffers`.
    pub fn register_buffers(&mut self, bufs: &[AlignedBuf]) -> Result<(), SysErr> {
        if bufs.is_empty() || bufs.len() > u16::MAX as usize {
            return Err(SysErr {
                errno: 22,
                ctx: "register_buffers (count)",
            });
        }
        let iov: Vec<Iovec> = bufs
            .iter()
            .map(|b| Iovec {
                base: b.ptr as u64,
                len: b.len as u64,
            })
            .collect();
        // SAFETY: `iov` is a contiguous iovec array that outlives the call;
        // each base/len describes a live anonymous mmap owned by `bufs`.
        let ret = unsafe {
            syscall(
                SYS_IO_URING_REGISTER,
                self.fd as isize,
                REGISTER_BUFFERS as isize,
                iov.as_ptr() as isize,
                iov.len() as isize,
                0,
                0,
            )
        };
        chk(ret, "io_uring_register").map(|_| ())
    }
}

impl Drop for IoUring {
    fn drop(&mut self) {
        // SAFETY: each mapping was created once in `map_rings` with these
        // exact lengths; null maps (setup failure path) are skipped.
        unsafe {
            if !self.sq_ring.is_null() {
                let _ = syscall(
                    SYS_MUNMAP,
                    self.sq_ring as isize,
                    self.sq_ring_len as isize,
                    0,
                    0,
                    0,
                    0,
                );
            }
            if !self.cq_ring.is_null() {
                let _ = syscall(
                    SYS_MUNMAP,
                    self.cq_ring as isize,
                    self.cq_ring_len as isize,
                    0,
                    0,
                    0,
                    0,
                );
            }
            if !self.sqes.is_null() {
                let _ = syscall(
                    SYS_MUNMAP,
                    self.sqes as isize,
                    self.sqes_len as isize,
                    0,
                    0,
                    0,
                    0,
                );
            }
        }
        let _ = close_fd(self.fd);
    }
}

// ---------------------------------------------------------------------------
// AlignedBuf
// ---------------------------------------------------------------------------

/// A page-aligned, zero-filled anonymous mmap buffer. The O_DIRECT cold
/// path needs 4096-aligned destinations; `Vec<u8>` alignment is
/// unspecified, so this exists (and lives in the unsafe module).
pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
}

impl AlignedBuf {
    /// Allocate `len` bytes (rounded up to a page) of zeroed, page-aligned
    /// memory.
    pub fn zeroed(len: usize) -> Result<AlignedBuf, SysErr> {
        if len == 0 {
            return Err(SysErr {
                errno: 22,
                ctx: "AlignedBuf (zero len)",
            });
        }
        let page = 4096usize;
        let rounded = len.div_ceil(page) * page;
        let p = mmap(
            rounded,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )?;
        Ok(AlignedBuf { ptr: p, len })
    }

    /// The buffer's usable bytes (always zeroed at construction; contents
    /// undefined while an io_uring read into them is in flight).
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr..ptr+len is the anonymous mmap from `zeroed`; no
        // outstanding kernel writes when the caller holds &self by the
        // module's single-thread contract.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Mutable view of the buffer.
    pub fn as_slice_mut(&mut self) -> &mut [u8] {
        // SAFETY: as `as_slice`, exclusive borrow.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Raw pointer (for SQE `addr` fields).
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    /// Usable length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the usable length is zero (never, by construction).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: single munmap of the mapping `zeroed` created.
        unsafe {
            let _ = syscall(
                SYS_MUNMAP,
                self.ptr as isize,
                (self.len.div_ceil(4096) * 4096) as isize,
                0,
                0,
                0,
                0,
            );
        }
    }
}

/// Human-readable errno suffix for receipts/errors.
pub fn errno_str(e: &SysErr) -> String {
    format!("{} ({})", e, errno_name(e.errno))
}

// ABI size pins — a layout mistake must fail the test suite, not corrupt a
// KV cache at 3 a.m.
#[cfg(test)]
mod abi_tests {
    use super::*;
    #[test]
    fn abi_sizes() {
        assert_eq!(std::mem::size_of::<Sqe>(), 64);
        assert_eq!(std::mem::size_of::<Cqe>(), 16);
        assert_eq!(std::mem::size_of::<Params>(), 120);
        assert_eq!(std::mem::size_of::<Iovec>(), 16);
    }
}
