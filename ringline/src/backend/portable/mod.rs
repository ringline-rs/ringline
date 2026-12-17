pub(crate) mod conn_io;
pub(crate) mod ctx;
pub(crate) mod driver;
pub(crate) mod event_loop;
pub(crate) mod launch;
// `MioBackend`, the completion backend the driver runs every operation on,
// except in the `ringline_uring_backend` build and on Hermit with
// `ringkern-backend`. Compiled there too; the driver does not use it.
#[cfg_attr(
    any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    ),
    allow(dead_code)
)]
pub(crate) mod mio;
// `RingkernBackend`, the completion backend on Ringkern's ring2 ring, which
// the driver runs on under Hermit with `ringkern-backend`. Tests run it on a
// scripted ring on every target.
#[cfg(any(test, all(target_os = "hermit", feature = "ringkern-backend")))]
pub(crate) mod ringkern;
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
#[cfg(not(any(
    uring_engine_only,
    all(target_os = "hermit", feature = "ringkern-backend")
)))]
pub(crate) type PortableBackend = mio::MioBackend;
/// The completion backend this build's portable driver runs on: Ringkern's
/// ring2 ring.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) type PortableBackend = ringkern::RingkernBackend<ringkern::Kernel>;
/// The completion backend this build's portable driver runs on: io_uring.
#[cfg(uring_engine_only)]
pub(crate) type PortableBackend = uring::UringBackend;

/// A descriptor registered with [`PortableBackend`].
pub(crate) type BackendFd = <PortableBackend as CompletionBackend>::Fd;
/// [`PortableBackend`]'s waker.
pub(crate) type BackendWaker = <PortableBackend as CompletionBackend>::Waker;

/// Create one worker's backend.
#[cfg(not(any(
    uring_engine_only,
    all(target_os = "hermit", feature = "ringkern-backend")
)))]
pub(crate) fn new_backend(
    _config: &crate::config::Config,
    limits: &crate::backend::completion_backend::Limits,
) -> std::io::Result<PortableBackend> {
    PortableBackend::setup(limits)
}

/// Create one worker's backend, with the ring sized and flagged from
/// `config`, optionally registering the worker's send pool in the slot past
/// `max_registered_regions`.
#[cfg(uring_engine_only)]
pub(crate) fn new_backend_with_send_pool(
    config: &crate::config::Config,
    limits: &crate::backend::completion_backend::Limits,
    send_pool_region: Option<&crate::buffer::fixed::MemoryRegion>,
) -> Result<PortableBackend, crate::error::Error> {
    PortableBackend::for_worker_with_send_pool(config, limits, send_pool_region)
}

/// Create one worker's backend, with `Config::registered_regions`
/// registered with its ring for NVMe transfers without the bounce buffer.
#[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
pub(crate) fn new_backend(
    config: &crate::config::Config,
    limits: &crate::backend::completion_backend::Limits,
) -> std::io::Result<PortableBackend> {
    PortableBackend::with_regions(limits, &config.registered_regions)
}
