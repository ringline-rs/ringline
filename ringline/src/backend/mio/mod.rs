pub(crate) mod driver;
pub(crate) mod event_loop;
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) mod kernel_ring;

/// mio's registration wrapper for a raw fd, for Ringkern's completion ring.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) use mio::hermit::SourceFd;
