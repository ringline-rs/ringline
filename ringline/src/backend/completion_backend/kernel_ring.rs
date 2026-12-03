//! Ringkern's completion ring, which [`super::mio_backend::MioBackend`]
//! uses on Hermit with the `ringkern` feature for `Read` and `Write` on
//! block devices.
//!
//! Ringkern runs ring operations only on its NVMe block device
//! (`/dev/nvme0n1`); `file_ops` is false for every other file, which the
//! driver sends to the disk-I/O pool. The ring's descriptor is registered
//! with the backend's `Poll` and polls readable while completions wait;
//! `wait` and `poll` reap them.
//!
//! A write's data is copied when its command reaches one of the kernel
//! driver's slots: inside `sys_ring_enter`, on the worker, if a slot is
//! free, and otherwise when one frees, after `sys_ring_enter` has returned;
//! the buffer stays borrowed until the completion is reaped. The ring finds
//! the file by descriptor at submission and does not use the descriptor
//! afterwards.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::sys::{RingCqe, RingSqe};

/// Completions moved out per `sys_ring_enter` while reaping.
const REAP_BATCH: usize = 64;

pub(crate) struct KernelRing {
    fd: OwnedFd,
    /// The operations submitted and not yet reaped: `user_data` to the
    /// backend slot of the file.
    in_flight: HashMap<u64, u32>,
    /// Whether the descriptor's readable interest is registered with mio.
    /// mio's poll selector drops it once it reports the descriptor.
    pub(crate) armed: bool,
    cqes: Vec<RingCqe>,
}

impl KernelRing {
    /// A ring that holds `entries` operations submitted and not yet reaped,
    /// at most 4096: the sum of the disk subsystems'
    /// `max_commands_in_flight` (`Limits::max_file_ops`), so the driver's
    /// bounds keep it from filling unless that sum is above 4096. A
    /// submission to a full ring then completes with `-EBUSY`.
    pub(crate) fn new(entries: usize) -> io::Result<Self> {
        Ok(Self {
            fd: crate::sys::ring_setup(entries.clamp(1, 4096) as u32)?,
            in_flight: HashMap::new(),
            armed: false,
            cqes: vec![RingCqe::default(); REAP_BATCH],
        })
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Whether `fd` takes ring operations: whether it is a block device.
    pub(crate) fn takes(fd: RawFd) -> bool {
        // SAFETY: plain data, filled by `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `st` outlives the call.
        let stat = unsafe { libc::fstat(fd, &mut st) };
        stat == 0 && st.st_mode & libc::S_IFMT == libc::S_IFBLK
    }

    /// Submit one operation on the file in backend slot `slot`.
    pub(crate) fn submit(&mut self, sqe: RingSqe, slot: u32) -> io::Result<()> {
        crate::sys::ring_enter(self.fd(), &[sqe], &mut [], 0)?;
        self.in_flight.insert(sqe.user_data, slot);
        Ok(())
    }

    /// Operations submitted and not yet reaped.
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// Move every waiting completion into `out` as `(user_data, result,
    /// slot)`, waiting for at least one if `wait` and an operation is in
    /// flight.
    pub(crate) fn reap(&mut self, out: &mut Vec<(u64, i32, u32)>, wait: bool) -> io::Result<()> {
        let mut min = usize::from(wait && self.in_flight() > 0);
        loop {
            let n = crate::sys::ring_enter(self.fd(), &[], &mut self.cqes, min)?;
            for c in &self.cqes[..n] {
                if let Some(slot) = self.in_flight.remove(&c.user_data) {
                    out.push((c.user_data, c.result as i32, slot));
                }
            }
            if n < self.cqes.len() {
                return Ok(());
            }
            min = 0;
        }
    }
}
