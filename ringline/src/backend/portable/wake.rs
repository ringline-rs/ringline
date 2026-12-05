//! The portable driver's worker wakeup. A worker's
//! [`WakeHandle`] wakes the worker through its completion backend's waker
//! (`CompletionBackend::waker`), which the worker installs when it creates
//! its backend ([`WakeFd::install`]). A wake made before that is recorded and
//! delivered at the install. The acceptor's stop signal, which the acceptor
//! polls as a descriptor, is a `pipe(2)` pair instead ([`create_signal_fd`]).
//! The shared half, [`WakeHandle`], is in `crate::wakeup`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use crate::wakeup::WakeHandle;

/// What [`create_wake_fd`] returns beside the handle, for the worker:
/// nothing, since the worker's backend owns its waker.
pub(crate) type WakeSource = ();

/// Internal wake carrier used on hot paths inside the runtime.
///
/// Cheap to copy; does not own what it points to, which the
/// [`Arc<WakeFdInner>`] held inside [`WakeHandle`] owns. A `WakeFd` must not
/// be used after the last `WakeHandle` clone drops, so every thread
/// `launch()` starts that carries one also holds owning handles (a
/// [`WakeKeepAlive`](crate::wakeup::WakeKeepAlive), or the acceptor's
/// per-worker `WakeHandle`s) for as long as it runs.
#[derive(Clone, Copy)]
pub(crate) struct WakeFd {
    inner: std::ptr::NonNull<WakeFdInner>,
}

// SAFETY: `WakeFdInner` is `Send` and `Sync`, and a `WakeFd` only reads it
// through a shared reference.
unsafe impl Send for WakeFd {}
// SAFETY: as for `Send`.
unsafe impl Sync for WakeFd {}

impl WakeFd {
    /// A carrier for what `inner` wakes, for [`WakeHandle::as_wake_fd`].
    pub(crate) fn new(inner: &Arc<WakeFdInner>) -> Self {
        WakeFd {
            // SAFETY: `Arc::as_ptr` is never null.
            inner: unsafe { std::ptr::NonNull::new_unchecked(Arc::as_ptr(inner).cast_mut()) },
        }
    }

    fn inner(&self) -> &WakeFdInner {
        // SAFETY: a `WakeFd` is not used after the last `WakeHandle` clone,
        // whose `Arc` owns the value, drops (see the type's documentation).
        unsafe { self.inner.as_ref() }
    }

    /// Wake the worker.
    pub(crate) fn wake(&self) {
        self.inner().wake();
    }

    /// Route this worker's wakes to `waker`, its backend's, from now on, and
    /// deliver a wake made before this call through it. Called once, by the
    /// worker, when it creates its backend.
    pub(crate) fn install(&self, waker: crate::backend::portable::BackendWaker) {
        self.inner().install(waker);
    }
}

/// What a [`WakeHandle`] wakes in the portable driver.
pub(crate) enum WakeFdInner {
    /// A worker, through its backend's waker once the worker has installed
    /// it.
    Worker {
        waker: std::sync::OnceLock<crate::backend::portable::BackendWaker>,
        /// Wakes made before the install, saturating. The install takes
        /// this lock to set the waker, so a wake either finds the waker set
        /// or records itself here before the install reads the count.
        early: std::sync::Mutex<u32>,
    },
    /// A pipe that a thread polls ([`create_signal_fd`]). A write to a pipe
    /// whose read end has closed raises SIGPIPE, which kills a process whose
    /// SIGPIPE disposition is `SIG_DFL`. With both ends owned here, a write
    /// after the reader has gone goes into the pipe buffer, or fails with
    /// `EAGAIN` once the buffer is full.
    Signal {
        fd: OwnedFd,
        /// Never read here: held so the read end stays open until the last
        /// `WakeHandle` drops. The reader polls it through its raw number.
        #[allow(dead_code)]
        read_fd: OwnedFd,
    },
}

impl WakeFdInner {
    pub(crate) fn wake(&self) {
        match self {
            WakeFdInner::Worker { waker, early } => {
                use crate::backend::completion_backend::Wake;
                if let Some(w) = waker.get() {
                    w.wake();
                    return;
                }
                let mut early = early
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match waker.get() {
                    Some(w) => w.wake(),
                    None => *early = early.saturating_add(1),
                }
            }
            WakeFdInner::Signal { fd, .. } => wake_fd(fd.as_raw_fd()),
        }
    }

    fn install(&self, w: crate::backend::portable::BackendWaker) {
        use crate::backend::completion_backend::Wake;
        let WakeFdInner::Worker { waker, early } = self else {
            debug_assert!(false, "a waker installed into a signal fd");
            return;
        };
        let early = early
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waker.set(w).is_err() {
            debug_assert!(false, "a worker's waker installed twice");
            return;
        }
        if *early > 0
            && let Some(w) = waker.get()
        {
            w.wake();
        }
    }

    /// How many wakes were made before any worker installed its waker, and
    /// clear the count: for tests of a wake with no worker behind it.
    #[cfg(test)]
    fn take_early_wakes(&self) -> u32 {
        match self {
            WakeFdInner::Worker { early, .. } => std::mem::take(&mut *early.lock().unwrap()),
            WakeFdInner::Signal { .. } => 0,
        }
    }
}

#[cfg(test)]
impl WakeHandle {
    /// How many wakes were made before any worker installed its waker, and
    /// clear the count: for tests of a wake with no worker behind it.
    pub(crate) fn take_early_wakes(&self) -> u32 {
        self.as_wake_fd().inner().take_early_wakes()
    }
}

fn wake_fd(fd: RawFd) {
    crate::sys::write_token(fd);
}

/// Create a worker's wake handle. Wakes are recorded until the worker
/// installs its backend's waker ([`WakeFd::install`]), and go through that
/// waker from then on.
pub(crate) fn create_wake_fd() -> io::Result<(WakeSource, WakeHandle)> {
    Ok((
        (),
        WakeHandle::new(WakeFdInner::Worker {
            waker: std::sync::OnceLock::new(),
            early: std::sync::Mutex::new(0),
        }),
    ))
}

/// Create a pipe that stays readable once a [`WakeHandle::wake`] has
/// written it, for a thread that polls it (`acceptor::StopSignal`).
///
/// Returns `(read_fd, WakeHandle)`. `read_fd` is not owned by the caller;
/// `WakeHandle` writes to the write end and owns both ends.
pub(crate) fn create_signal_fd() -> io::Result<(RawFd, WakeHandle)> {
    #[cfg(target_os = "hermit")]
    let fds = {
        let (r, w) = crate::sys::token_pair()?;
        [r, w]
    };
    #[cfg(not(target_os = "hermit"))]
    let mut fds = [0i32; 2];
    // Both ends non-blocking and close-on-exec. On Linux `pipe2` sets the
    // flags atomically, so a child spawned on another thread cannot inherit
    // the pipe; elsewhere they are set after `pipe`.
    #[cfg(target_os = "linux")]
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(any(target_os = "linux", target_os = "hermit")))]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in &fds {
            unsafe {
                let flags = libc::fcntl(*fd, libc::F_GETFL, 0);
                libc::fcntl(*fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                let fd_flags = libc::fcntl(*fd, libc::F_GETFD, 0);
                libc::fcntl(*fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
    }
    let read_fd = fds[0];
    let write_fd = fds[1];

    Ok((
        read_fd,
        // SAFETY: `pipe` returned two fresh descriptors nothing else owns.
        WakeHandle::new(WakeFdInner::Signal {
            fd: unsafe { OwnedFd::from_raw_fd(write_fd) },
            read_fd: unsafe { OwnedFd::from_raw_fd(read_fd) },
        }),
    ))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use crate::backend::completion_backend::{CompletionBackend, Limits};
    use crate::backend::portable::PortableBackend;

    fn backend() -> PortableBackend {
        PortableBackend::setup(&Limits {
            max_fds: 4,
            max_in_flight: 8,
            max_file_ops: 0,
        })
        .expect("backend")
    }

    /// How long `wait(Some(limit))` blocks.
    fn time_wait(b: &mut PortableBackend, limit: Duration) -> Duration {
        let mut out = Vec::new();
        let start = Instant::now();
        b.wait(&mut out, Some(limit)).expect("wait");
        assert!(out.is_empty(), "no operation was submitted");
        start.elapsed()
    }

    /// Control for the two tests below: with no wake, the wait lasts its
    /// timeout.
    #[test]
    fn with_no_wake_the_wait_lasts_its_timeout() {
        let ((), handle) = super::create_wake_fd().expect("wake handle");
        let mut b = backend();
        handle.as_wake_fd().install(b.waker());
        assert!(time_wait(&mut b, Duration::from_millis(200)) >= Duration::from_millis(150));
    }

    /// A wake made before the worker installs its backend's waker ends the
    /// backend's first wait.
    #[test]
    fn a_wake_before_the_install_ends_the_first_wait() {
        let ((), handle) = super::create_wake_fd().expect("wake handle");
        handle.wake();
        let mut b = backend();
        handle.as_wake_fd().install(b.waker());
        assert!(time_wait(&mut b, Duration::from_secs(10)) < Duration::from_secs(5));
    }

    /// After the install, a wake from another thread through a `WakeFd`
    /// ends a wait in progress.
    #[test]
    fn a_wake_from_another_thread_ends_the_wait() {
        let ((), handle) = super::create_wake_fd().expect("wake handle");
        let mut b = backend();
        handle.as_wake_fd().install(b.waker());
        let wake = handle.as_wake_fd();
        let waker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            wake.wake();
        });
        assert!(time_wait(&mut b, Duration::from_secs(10)) < Duration::from_secs(5));
        waker.join().expect("waking thread");
        assert_eq!(handle.take_early_wakes(), 0, "the wake went to the backend");
    }

    /// A wake made while the worker is not waiting ends the next wait even
    /// when that wait first arms a socket. Under mio's poll selector every
    /// register, reregister and deregister writes and then drains the
    /// selector's notify descriptor, which erases a wake written to it
    /// before; `MioBackend::wait` checks the flag `MioWaker` sets instead.
    #[test]
    fn a_wake_before_an_arm_ends_the_wait() {
        use crate::backend::completion_backend::{FdKind, Op};
        let ((), handle) = super::create_wake_fd().expect("wake handle");
        let mut b = backend();
        handle.as_wake_fd().install(b.waker());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let fd = b
            .register(std::os::fd::OwnedFd::from(server), FdKind::Stream)
            .unwrap();
        // SAFETY: a hangup poll references no driver memory.
        unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
        let _ = time_wait(&mut b, Duration::from_millis(50));
        // Another thread wakes the worker while it is not waiting.
        let wake = handle.as_wake_fd();
        std::thread::spawn(move || wake.wake()).join().unwrap();
        // A second socket, whose operation the next wait arms before it polls.
        let _client2 = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server2, _) = listener.accept().unwrap();
        let fd2 = b
            .register(std::os::fd::OwnedFd::from(server2), FdKind::Stream)
            .unwrap();
        // SAFETY: as above.
        unsafe { b.submit(Op::Hangup { fd: fd2 }, 2).unwrap() };
        let took = time_wait(&mut b, Duration::from_secs(3));
        assert!(
            took < Duration::from_secs(1),
            "the wake was lost: waited {took:?}"
        );
    }
}
