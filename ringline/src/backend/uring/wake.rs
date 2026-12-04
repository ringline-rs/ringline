//! The io_uring driver's worker wakeup: an `eventfd(2)` that the event loop
//! reads with `IORING_OP_READ`. Writing 8 bytes wakes the worker. The
//! shared half, [`WakeHandle`], is in `crate::wakeup`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use crate::wakeup::WakeHandle;

/// What [`create_wake_fd`] returns beside the handle, for the worker: the
/// eventfd the event loop reads.
pub(crate) type WakeSource = RawFd;

/// The constructor of [`acceptor::StopSignal`](crate::acceptor)'s
/// descriptor, which stays readable once written: [`create_wake_fd`]'s
/// eventfd.
pub(crate) use create_wake_fd as create_signal_fd;

/// Internal fd carrier used on hot paths inside the runtime.
///
/// Cheap to copy; does not own the fd. The fd is owned by the
/// [`Arc<WakeFdInner>`] held inside [`WakeHandle`]. A `WakeFd` must not be
/// used after the last `WakeHandle` clone drops, so every thread `launch()`
/// starts that carries one also holds owning handles (a
/// [`WakeKeepAlive`](crate::wakeup::WakeKeepAlive), or the acceptor's
/// per-worker `WakeHandle`s) for as long as it runs.
#[derive(Clone, Copy)]
pub(crate) struct WakeFd {
    fd: RawFd,
}

impl WakeFd {
    /// A carrier for what `inner` wakes, for [`WakeHandle::as_wake_fd`].
    pub(crate) fn new(inner: &Arc<WakeFdInner>) -> Self {
        WakeFd {
            fd: inner.fd.as_raw_fd(),
        }
    }

    /// Wrap io_uring's eventfd, which accepts writes, as a non-owning
    /// carrier.
    pub(crate) fn from_raw_fd(fd: RawFd) -> Self {
        WakeFd { fd }
    }

    /// Return the underlying file descriptor.
    #[allow(dead_code)]
    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Wake the worker by writing to the underlying fd.
    pub(crate) fn wake(&self) {
        wake_fd(self.fd);
    }
}

/// Owns the worker's eventfd.
pub(crate) struct WakeFdInner {
    fd: OwnedFd,
}

impl WakeFdInner {
    /// Wake the worker. If the eventfd is full the write fails with
    /// `EAGAIN`, and a wake is already pending.
    pub(crate) fn wake(&self) {
        wake_fd(self.fd.as_raw_fd());
    }
}

fn wake_fd(fd: RawFd) {
    // eventfd expects exactly 8 bytes (a u64).
    let val: u64 = 1;
    unsafe {
        libc::write(fd, &val as *const u64 as *const libc::c_void, 8);
    }
}

/// Create a per-worker `eventfd(2)` and the handle that owns it.
pub(crate) fn create_wake_fd() -> io::Result<(RawFd, WakeHandle)> {
    let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if efd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        efd,
        // SAFETY: `eventfd` returned a fresh descriptor nothing else owns.
        WakeHandle::new(WakeFdInner {
            fd: unsafe { OwnedFd::from_raw_fd(efd) },
        }),
    ))
}
