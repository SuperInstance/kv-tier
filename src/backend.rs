//! Block I/O backends: raw-syscall io_uring (primary) and std::fs buffered
//! (fallback). Safe surface; all unsafe lives in `crate::uring`.
//!
//! QB3b §3 policy, implemented here:
//! - **Writes: buffered + fdatasync.** Durability comes from the sync, not
//!   from O_DIRECT; the receipt is emitted after the sync completes.
//! - **Warm reads: buffered** — the page cache may serve them at memory
//!   speed (root measured 549k IOPS / 2.25 GB/s on page-cache-resident 4KiB
//!   reads).
//! - **Cold reads: O_DIRECT + queue depth**, 128 KiB requests (the
//!   `max_hw_sectors_kb` root measured), so a multi-GiB resume never
//!   degrades into QD1 4KiB serial reads (77.3 MB/s).
//!
//! The buffered fallback uses `std::fs` for everything EXCEPT opening the
//! O_DIRECT fd, which needs `O_DIRECT` at open time and therefore borrows
//! `uring::open_file` (the same unsafe module). This is the documented
//! "opened-fd injection" route: no libc dependency, cold path still real.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write as IoWrite};
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};

use crate::uring::{self, AlignedBuf, IoUring, SysErr};
use crate::Error;

/// Per-call I/O accounting that ends up in receipts.
#[derive(Clone, Copy, Debug, Default)]
pub struct IoStats {
    /// Ring chunks (OP_READ/OP_WRITE/OP_FSYNC SQEs) or std I/O calls issued.
    pub chunks: u64,
    /// io_uring_enter waves (0 for the buffered backend).
    pub submits: u64,
    /// Bytes transferred.
    pub bytes: u64,
}

/// What a backend must do. `write_block` never syncs; `sync_session`
/// fdatasyncs a parked session's blocks in one pass.
pub(crate) trait Backend {
    fn name(&self) -> &'static str;
    fn queue_depth(&self) -> u32;

    /// Write `data` followed by zero padding to a 4096 multiple (the block
    /// file format keeps O_DIRECT reads aligned; the manifest records the
    /// real length).
    fn write_block(&mut self, path: &Path, data: &[u8], stats: &mut IoStats) -> Result<(), Error>;

    /// Durability pass over every block of one parked session.
    fn sync_session(&mut self, paths: &[PathBuf], stats: &mut IoStats) -> Result<(), Error>;

    /// Read the WHOLE (padded) block file into `out`.
    /// Contract: `out.len()` == on-disk padded length. If `cold`, `out` is
    /// 4096-aligned (Tier guarantees via `AlignedBuf`) and the fd is opened
    /// O_DIRECT.
    fn read_block(
        &mut self,
        path: &Path,
        out: &mut [u8],
        cold: bool,
        stats: &mut IoStats,
    ) -> Result<(), Error>;
}

/// Round `len` up to the O_DIRECT alignment grain.
pub(crate) fn padded_len(len: usize) -> usize {
    len.div_ceil(uring::DIRECT_ALIGN) * uring::DIRECT_ALIGN
}

// ---------------------------------------------------------------------------
// io_uring backend
// ---------------------------------------------------------------------------

pub(crate) struct UringBackend {
    ring: IoUring,
    chunk: u32,
    qd: u32,
    /// Registered-buffer pool for the cold path
    /// (`OpenOpts::registered_buffers`). Each slot is `chunk` bytes; cold
    /// reads land here via OP_READ_FIXED, then memcpy out. Default None:
    /// OP_READ straight into the caller's aligned buffer (no bounce).
    pool: Option<Vec<AlignedBuf>>,
}

impl UringBackend {
    pub(crate) fn new(
        qd: u32,
        chunk: u32,
        sqpoll: bool,
        registered: bool,
    ) -> Result<UringBackend, SysErr> {
        let ring = IoUring::new(qd, sqpoll)?;
        let mut b = UringBackend {
            ring,
            chunk,
            qd,
            pool: None,
        };
        if registered {
            // qd × chunk pool (128 × 128KiB = 16 MiB at defaults) —
            // bounded, registered once, used only on the cold path.
            let mut pool = Vec::with_capacity(qd as usize);
            for _ in 0..qd {
                pool.push(AlignedBuf::zeroed(chunk as usize)?);
            }
            b.ring.register_buffers(&pool)?;
            b.pool = Some(pool);
        }
        Ok(b)
    }

    fn check(comps: &[uring::Completion], ctx: &'static str) -> Result<u64, Error> {
        let mut bytes = 0u64;
        for c in comps {
            if c.res < 0 {
                return Err(Error::Syscall(SysErr { errno: -c.res, ctx }));
            }
            bytes += c.res as u64;
        }
        Ok(bytes)
    }

    /// OP_WRITE `data.len()` bytes at offset 0 of `fd` in ≤qd-deep waves.
    fn ring_write(&mut self, fd: i32, data: &[u8], stats: &mut IoStats) -> Result<(), Error> {
        let mut off = 0usize;
        while off < data.len() {
            let mut wave = 0u32;
            while off < data.len() && wave < self.qd {
                let n = self.chunk.min((data.len() - off) as u32);
                self.ring
                    .submit_write(fd, data[off..].as_ptr(), n, off as u64, off as u64)?;
                off += n as usize;
                wave += 1;
                stats.chunks += 1;
            }
            let comps = self.ring.wait_all()?;
            stats.submits += 1;
            stats.bytes += Self::check(&comps, "io_uring OP_WRITE")?;
        }
        Ok(())
    }

    /// OP_READ `out.len()` bytes at offset 0 of `fd` in ≤qd-deep waves.
    fn ring_read_into(
        &mut self,
        fd: i32,
        out: &mut [u8],
        stats: &mut IoStats,
    ) -> Result<(), Error> {
        let mut off = 0usize;
        while off < out.len() {
            let mut wave = 0u32;
            while off < out.len() && wave < self.qd {
                let n = self.chunk.min((out.len() - off) as u32);
                self.ring
                    .submit_read(fd, out[off..].as_mut_ptr(), n, off as u64, off as u64)?;
                off += n as usize;
                wave += 1;
                stats.chunks += 1;
            }
            let comps = self.ring.wait_all()?;
            stats.submits += 1;
            stats.bytes += Self::check(&comps, "io_uring OP_READ")?;
        }
        Ok(())
    }

    /// Cold read through the registered pool: OP_READ_FIXED into pool
    /// slots, then memcpy to `out`.
    fn ring_read_registered(
        &mut self,
        fd: i32,
        out: &mut [u8],
        stats: &mut IoStats,
    ) -> Result<(), Error> {
        let nslots = self.pool.as_ref().map_or(0, |p| p.len());
        if nslots == 0 {
            return Err(Error::Usage("registered pool absent".into()));
        }
        let mut off = 0usize;
        while off < out.len() {
            let mut wave: Vec<(usize, u32, usize)> = Vec::new(); // (slot, len, dst_off)
            for s in 0..nslots {
                if off >= out.len() {
                    break;
                }
                let n = self.chunk.min((out.len() - off) as u32);
                let p = self.pool.as_ref().expect("nslots > 0")[s].as_ptr();
                self.ring
                    .submit_read_fixed(fd, s as u16, n, off as u64, p, off as u64)?;
                wave.push((s, n, off));
                off += n as usize;
                stats.chunks += 1;
            }
            let comps = self.ring.wait_all()?;
            stats.submits += 1;
            stats.bytes += Self::check(&comps, "io_uring OP_READ_FIXED")?;
            let pool = self.pool.as_ref().expect("nslots > 0");
            for (s, n, dst) in wave {
                out[dst..dst + n as usize].copy_from_slice(&pool[s].as_slice()[..n as usize]);
            }
        }
        Ok(())
    }
}

impl Backend for UringBackend {
    fn name(&self) -> &'static str {
        "uring"
    }
    fn queue_depth(&self) -> u32 {
        self.qd
    }

    fn write_block(&mut self, path: &Path, data: &[u8], stats: &mut IoStats) -> Result<(), Error> {
        let fd = uring::open_file(path, uring::O_WRONLY | uring::O_CREAT | uring::O_TRUNC)?;
        let r = self.ring_write(fd, data, stats).and_then(|()| {
            // Zero-pad to the O_DIRECT grain so cold reads stay aligned.
            let pad = padded_len(data.len()) - data.len();
            if pad > 0 {
                let zeros = vec![0u8; pad];
                self.ring.submit_write(
                    fd,
                    zeros.as_ptr(),
                    pad as u32,
                    data.len() as u64,
                    u64::MAX,
                )?;
                let comps = self.ring.wait_all()?;
                stats.submits += 1;
                stats.chunks += 1;
                stats.bytes += Self::check(&comps, "io_uring OP_WRITE (pad)")?;
            }
            Ok(())
        });
        let cr = uring::close_fd(fd);
        r.and(cr.map_err(Error::Syscall))
    }

    fn sync_session(&mut self, paths: &[PathBuf], stats: &mut IoStats) -> Result<(), Error> {
        let mut idx = 0usize;
        while idx < paths.len() {
            let mut fds: Vec<i32> = Vec::new();
            while idx < paths.len() && fds.len() < self.qd as usize {
                match uring::open_file(&paths[idx], uring::O_RDONLY) {
                    Ok(fd) => fds.push(fd),
                    Err(e) => {
                        for f in &fds {
                            let _ = uring::close_fd(*f);
                        }
                        return Err(Error::Syscall(e));
                    }
                }
                idx += 1;
            }
            for (i, &fd) in fds.iter().enumerate() {
                self.ring.submit_fdatasync(fd, i as u64)?;
                stats.chunks += 1;
            }
            let comps = self.ring.wait_all();
            stats.submits += 1;
            let r = match comps {
                Ok(c) => Self::check(&c, "io_uring OP_FSYNC").map(|_| ()),
                Err(e) => Err(Error::Syscall(e)),
            };
            for fd in fds {
                let _ = uring::close_fd(fd);
            }
            r?;
        }
        Ok(())
    }

    fn read_block(
        &mut self,
        path: &Path,
        out: &mut [u8],
        cold: bool,
        stats: &mut IoStats,
    ) -> Result<(), Error> {
        let flags = if cold {
            uring::O_RDONLY | uring::O_DIRECT
        } else {
            uring::O_RDONLY
        };
        let fd = uring::open_file(path, flags)?;
        let r = if cold && self.pool.is_some() {
            self.ring_read_registered(fd, out, stats)
        } else {
            self.ring_read_into(fd, out, stats)
        };
        let cr = uring::close_fd(fd);
        r.and(cr.map_err(Error::Syscall))
    }
}

// ---------------------------------------------------------------------------
// Buffered fallback backend
// ---------------------------------------------------------------------------

pub(crate) struct BufferedBackend;

impl BufferedBackend {
    pub(crate) fn new() -> BufferedBackend {
        BufferedBackend
    }
}

impl Default for BufferedBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for BufferedBackend {
    fn name(&self) -> &'static str {
        "buffered"
    }
    fn queue_depth(&self) -> u32 {
        1
    }

    fn write_block(&mut self, path: &Path, data: &[u8], stats: &mut IoStats) -> Result<(), Error> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(data)?;
        let pad = padded_len(data.len()) - data.len();
        if pad > 0 {
            f.write_all(&vec![0u8; pad])?;
        }
        stats.chunks += 1;
        stats.bytes += data.len() as u64 + pad as u64;
        Ok(())
    }

    fn sync_session(&mut self, paths: &[PathBuf], stats: &mut IoStats) -> Result<(), Error> {
        for p in paths {
            let f = File::open(p)?;
            f.sync_data()?;
            stats.chunks += 1;
        }
        Ok(())
    }

    fn read_block(
        &mut self,
        path: &Path,
        out: &mut [u8],
        cold: bool,
        stats: &mut IoStats,
    ) -> Result<(), Error> {
        let mut f = if cold {
            // O_DIRECT must be set at open time and std::fs has no flag for
            // it, so borrow the uring module's raw openat and inject the fd
            // into std::fs::File. Contract: `out` is 4096-aligned and its
            // length is a 4096 multiple.
            let fd = uring::open_file(path, uring::O_RDONLY | uring::O_DIRECT)?;
            // SAFETY: fd is freshly opened by the line above, exclusively
            // owned here, and not aliased; File closes it on drop.
            unsafe { File::from_raw_fd(fd) }
        } else {
            File::open(path)?
        };
        f.read_exact(out)?;
        stats.chunks += 1;
        stats.bytes += out.len() as u64;
        Ok(())
    }
}
