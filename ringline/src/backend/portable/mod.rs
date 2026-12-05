pub(crate) mod conn_io;
pub(crate) mod ctx;
pub(crate) mod driver;
pub(crate) mod event_loop;
pub(crate) mod launch;
// `MioBackend`, the completion backend the driver runs every operation on,
// except in the `ringline_uring_backend` build. Compiled there too, so its
// contract tests keep running; the driver does not use it.
#[cfg_attr(uring_engine_only, allow(dead_code))]
pub(crate) mod mio;
// `UringBackend`, the completion backend on io_uring, which the driver runs
// on in the `ringline_uring_backend` build (`uring_engine_only`).
#[cfg(uring_engine_only)]
pub(crate) mod uring;
pub(crate) mod wake;
// Ringkern's completion ring, which `MioBackend` runs block-device file
// operations in.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) mod kernel_ring;

use crate::backend::completion_backend::CompletionBackend;

/// The completion backend this build's portable driver runs on: mio.
#[cfg(not(uring_engine_only))]
pub(crate) type PortableBackend = mio::MioBackend;
/// The completion backend this build's portable driver runs on: io_uring.
#[cfg(uring_engine_only)]
pub(crate) type PortableBackend = uring::UringBackend;

/// A descriptor registered with [`PortableBackend`].
pub(crate) type BackendFd = <PortableBackend as CompletionBackend>::Fd;
/// [`PortableBackend`]'s waker.
pub(crate) type BackendWaker = <PortableBackend as CompletionBackend>::Waker;

/// Create one worker's backend.
#[cfg(not(uring_engine_only))]
pub(crate) fn new_backend(
    _config: &crate::config::Config,
    limits: &crate::backend::completion_backend::Limits,
) -> std::io::Result<PortableBackend> {
    PortableBackend::setup(limits)
}

/// Create one worker's backend, with the ring sized and flagged from
/// `config`.
#[cfg(uring_engine_only)]
pub(crate) fn new_backend(
    config: &crate::config::Config,
    limits: &crate::backend::completion_backend::Limits,
) -> std::io::Result<PortableBackend> {
    PortableBackend::for_worker(config, limits)
}
