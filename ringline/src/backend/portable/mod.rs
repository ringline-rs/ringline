pub(crate) mod driver;
pub(crate) mod event_loop;
// Uses the mio driver's selector cfg, so it is compiled where the mio driver
// is.
pub(crate) mod mio;
// Ringkern's completion ring, which `MioBackend` runs block-device file
// operations in.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
pub(crate) mod kernel_ring;
