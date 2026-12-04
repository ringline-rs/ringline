//! Cross-platform worker wakeup mechanism.
//!
//! [`WakeHandle`] wakes a worker from any thread. What it wakes through is
//! the driver's, in `backend::uring::wake` or `backend::portable::wake`:
//!
//! - io_uring: an `eventfd(2)` that the event loop reads with
//!   `IORING_OP_READ`. Writing 8 bytes wakes the worker.
//! - portable: the worker's completion backend's waker
//!   (`CompletionBackend::waker`), which the worker installs when it creates
//!   its backend (`WakeFd::install`). A wake made before that is recorded and
//!   delivered at the install. The acceptor's stop signal, which the acceptor
//!   polls as a descriptor, is a `pipe(2)` pair instead (`create_signal_fd`).

use std::sync::Arc;

/// The driver's half: `WakeSource` (what `create_wake_fd` returns beside the
/// handle, for the worker), the `WakeFd` carrier, what a handle owns
/// (`WakeFdInner`), and the constructors `create_wake_fd` and
/// `create_signal_fd` (the descriptor `acceptor::StopSignal` polls).
pub(crate) use crate::backend::wake::{
    WakeFd, WakeFdInner, WakeSource, create_signal_fd, create_wake_fd,
};

/// Refcounted handle for waking a worker thread from any thread.
///
/// Returned by [`crate::Runtime::worker_wake_handle`]. Cloning is cheap
/// (an atomic refcount bump), and what it wakes through (an eventfd on
/// io_uring, the worker's backend waker on mio) stays open until the last
/// clone is dropped, so it is safe to keep clones around past
/// [`crate::Runtime`] drop — a wake after the worker has exited does
/// nothing.
///
/// Typical use is to deliver a response on a crossbeam channel and then call
/// [`wake`](Self::wake) so the target worker observes the channel without
/// waiting on its idle timeout.
#[derive(Clone)]
pub struct WakeHandle {
    inner: Arc<WakeFdInner>,
}

impl WakeHandle {
    /// Wake the associated worker.
    ///
    /// Non-blocking and never reports an error. On io_uring, if the eventfd
    /// is full the write fails with `EAGAIN`, and a wake is already pending.
    pub fn wake(&self) {
        self.inner.wake();
    }

    /// A handle owning `inner`, for the driver's `create_wake_fd` and
    /// `create_signal_fd`.
    pub(crate) fn new(inner: WakeFdInner) -> Self {
        WakeHandle {
            inner: Arc::new(inner),
        }
    }

    /// Extract a non-owning [`WakeFd`] carrier for use on hot paths.
    pub(crate) fn as_wake_fd(&self) -> WakeFd {
        WakeFd::new(&self.inner)
    }
}

/// Owning clones of every worker's wake handle, held by each pool and worker
/// thread.
///
/// A thread holding one keeps what every worker's [`WakeFd`] points to alive
/// (the eventfd on io_uring, the backend waker on mio), so the `WakeFd`s it
/// carries stay valid for as long as it runs, including after the
/// `Runtime` has dropped. Cloned when a thread starts, never per request.
pub(crate) type WakeKeepAlive = Arc<[WakeHandle]>;
