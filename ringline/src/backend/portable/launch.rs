//! The portable driver's launch steps and region operations
//! ([`DriverLaunch`]).
//!
//! - On `MioBackend`: no kernel floor, no `RLIMIT_MEMLOCK` charge, no
//!   registered regions and no fixed-buffer sends.
//! - On `RingkernBackend` (Hermit with `ringkern-backend`): registered regions
//!   for NVMe transfers, no fixed-buffer sends.
//! - On `UringBackend` (`uring_engine_only`): the io_uring driver's kernel
//!   floor, `RLIMIT_MEMLOCK` check (for each worker's ring, configured
//!   regions, registered TLS send pool, and UDP provided buffer rings),
//!   fixed-buffer send probe, and region registration.

use std::io;

use crate::config::Config;
use crate::driver_ops::DriverLaunch;

use super::driver::Driver;
use super::event_loop::AsyncEventLoop;

impl DriverLaunch for Driver {
    const MERGED_ACCEPT: bool = false;
    const PER_TABLE_FILES: bool = false;
    const PER_TABLE_CONNECTIONS: bool = cfg!(uring_engine_only);

    #[cfg(not(uring_engine_only))]
    fn check_kernel() -> Result<(), crate::error::Error> {
        Ok(())
    }

    #[cfg(uring_engine_only)]
    fn check_kernel() -> Result<(), crate::error::Error> {
        crate::backend::uring::launch::check_kernel_floor(crate::memlock::KernelVersion::current())
    }

    #[cfg(not(uring_engine_only))]
    fn ensure_memlock_limit(
        _config: &mut Config,
        _workers: usize,
    ) -> Result<(), crate::error::Error> {
        Ok(())
    }

    /// As on the io_uring driver, for each worker's ring, configured regions,
    /// registered TLS send pool, and UDP provided buffer rings.
    #[cfg(uring_engine_only)]
    fn ensure_memlock_limit(
        config: &mut Config,
        workers: usize,
    ) -> Result<(), crate::error::Error> {
        // Before the limit is counted, so a pool no send would name is
        // neither counted nor registered.
        decide_send_pool_registration(config, workers);
        crate::backend::uring::launch::ensure_memlock_limit(config, workers)
    }

    #[cfg(not(uring_engine_only))]
    fn prepare_fixed_buffer_sends(_config: &mut Config, _workers: usize) {}

    #[cfg(uring_engine_only)]
    fn prepare_fixed_buffer_sends(config: &mut Config, workers: usize) {
        if !config.fixed_buffer_sends {
            return;
        }
        let _ = crate::backend::uring::launch::reserve_probe_memlock(config, workers);
        // Before the workers start, so they read the probe result and each
        // initial region's `base_pages` flag.
        if !config.registered_regions.is_empty() {
            let results = crate::backend::uring::fixed_send::probe_once();
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
            for (slot, region) in config.registered_regions.iter_mut().enumerate() {
                region.base_pages =
                    crate::backend::uring::fixed_send::in_base_pages_by(&smaps, region);
                crate::backend::uring::fixed_send::log_region(
                    crate::buffer::fixed::RegionId(slot as u16),
                    region.len(),
                    region.base_pages,
                    &results.for_region(region.base_pages),
                );
            }
        }
    }

    fn new_event_loop<A: crate::runtime::handler::AsyncEventHandler>(
        config: &Config,
        handler: A,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        wake: (crate::wakeup::WakeSource, crate::wakeup::WakeFd),
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
        region_rx: crate::region_registry::RegionControlRx,
    ) -> Result<AsyncEventLoop<A>, crate::error::Error> {
        #[cfg(not(any(
            uring_engine_only,
            all(target_os = "hermit", feature = "ringkern-backend")
        )))]
        drop(region_rx);
        let event_loop = AsyncEventLoop::new(
            config,
            handler,
            accept_rx,
            wake.1,
            shutdown_flag,
            resolve_rx,
            resolve_tx,
            resolver,
            spawn_rx,
            spawn_tx,
            spawner,
            blocking_rx,
            blocking_tx,
            blocking_pool,
        );
        #[cfg(any(
            uring_engine_only,
            all(target_os = "hermit", feature = "ringkern-backend")
        ))]
        let event_loop = event_loop.map(|mut event_loop| {
            event_loop.set_region_rx(region_rx);
            event_loop
        });
        event_loop
    }

    /// On `UringBackend`, run the fixed-buffer send probe (when enabled),
    /// check `/proc/self/smaps` for base pages, and register the region with
    /// every worker's ring, as on the io_uring driver.
    #[cfg(uring_engine_only)]
    fn register_region(
        registrar: &crate::region_registry::RegionRegistrar,
        fixed_buffer_sends: bool,
        mut region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId> {
        if !fixed_buffer_sends {
            return registrar.register(region);
        }
        let results = crate::backend::uring::fixed_send::probe_once();
        region.base_pages =
            crate::backend::uring::fixed_send::in_base_pages(registrar.smaps(), &region);
        let (start, len, base_pages) = (region.ptr() as usize, region.len(), region.base_pages);
        let id = registrar.register(region)?;
        crate::backend::uring::fixed_send::registered(registrar.smaps(), start, len);
        crate::backend::uring::fixed_send::log_region(
            id,
            len,
            base_pages,
            &results.for_region(base_pages),
        );
        Ok(id)
    }

    /// On the Ringkern backend each worker registers the region with its
    /// ring, for NVMe reads and writes without the bounce buffer.
    #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
    fn register_region(
        registrar: &crate::region_registry::RegionRegistrar,
        _fixed_buffer_sends: bool,
        region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId> {
        registrar.register(region)
    }

    #[cfg(not(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    )))]
    fn register_region(
        _registrar: &crate::region_registry::RegionRegistrar,
        _fixed_buffer_sends: bool,
        _region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "register_region requires the io_uring backend",
        ))
    }

    #[cfg(uring_engine_only)]
    fn fixed_buffer_sends(enabled: bool) -> crate::FixedBufferSends {
        if enabled {
            crate::backend::uring::fixed_send::probe_once().huge
        } else {
            crate::FixedBufferSends::Disabled
        }
    }

    #[cfg(not(uring_engine_only))]
    fn fixed_buffer_sends(_enabled: bool) -> crate::FixedBufferSends {
        crate::FixedBufferSends::Unsupported
    }

    #[cfg(uring_engine_only)]
    fn region_fixed_buffer_sends(
        registrar: &crate::region_registry::RegionRegistrar,
        enabled: bool,
        id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends> {
        let base_pages = registrar.base_pages(id)?;
        Some(if enabled {
            crate::backend::uring::fixed_send::probe_once().for_region(base_pages)
        } else {
            crate::FixedBufferSends::Disabled
        })
    }

    #[cfg(not(uring_engine_only))]
    fn region_fixed_buffer_sends(
        _registrar: &crate::region_registry::RegionRegistrar,
        _enabled: bool,
        _id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends> {
        None
    }

    #[cfg(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    ))]
    fn unregister_region(
        registrar: &crate::region_registry::RegionRegistrar,
        id: crate::buffer::fixed::RegionId,
    ) -> io::Result<()> {
        // Before the slot is released, so a region registered after this
        // call returns is checked against a new read of smaps.
        #[cfg(uring_engine_only)]
        crate::backend::uring::fixed_send::unregistered(registrar.smaps());
        registrar.unregister(id)
    }

    #[cfg(not(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    )))]
    fn unregister_region(
        _registrar: &crate::region_registry::RegionRegistrar,
        _id: crate::buffer::fixed::RegionId,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unregister_region requires the io_uring backend",
        ))
    }
}

/// With `tls_send_zc_registered` in effect (`Config::registers_send_pool`),
/// run the fixed-buffer send probe before `RLIMIT_MEMLOCK` is counted, and
/// turn the setting off unless the probe passed a fixed `SENDMSG_ZC` for the
/// pool's kind of memory (base pages, or huge pages with
/// `tls_send_zc_pool_huge_pages`). Mirrors `backend/uring/launch.rs`.
#[cfg(uring_engine_only)]
fn decide_send_pool_registration(config: &mut Config, workers: usize) {
    use crate::backend::uring::{fixed_send, launch::reserve_probe_memlock};
    let with = config.clone();
    let mut without = config.clone();
    without.tls_send_zc_registered = false;
    decide_with(
        config,
        || reserve_probe_memlock(&with, workers) || reserve_probe_memlock(&without, workers),
        |base_pages| fixed_send::probe_once().for_region(base_pages),
    );
}

/// `decide_send_pool_registration` with the reservation and the probe passed
/// in. `probe` is not called when `reserve` returns false.
#[cfg(uring_engine_only)]
fn decide_with(
    config: &mut Config,
    reserve: impl FnOnce() -> bool,
    probe: impl FnOnce(bool) -> crate::FixedBufferSends,
) {
    use crate::FixedBufferSends;
    use crate::backend::uring::fixed_send;
    if !config.registers_send_pool() {
        return;
    }
    if !reserve() {
        log::warn!(
            "tls_send_zc_registered turned off: RLIMIT_MEMLOCK has no room for the \
             fixed-buffer send probe; TLS zero-copy runs are sent from plain iovecs and the \
             send pool is not registered"
        );
        config.tls_send_zc_registered = false;
        return;
    }
    let base_pages = !config.tls_send_zc_pool_huge_pages;
    let result = probe(base_pages);
    let kind = if base_pages {
        "base pages"
    } else {
        "huge pages"
    };
    if matches!(result, FixedBufferSends::Enabled { multi_guard: true }) {
        log::info!(
            "tls_send_zc_registered: the probe passed a fixed SENDMSG_ZC from {kind}; \
             each worker registers its send pool"
        );
        return;
    }
    log::warn!(
        "tls_send_zc_registered turned off: the probe did not pass a fixed SENDMSG_ZC from \
         {kind} ({}); TLS zero-copy runs are sent from plain iovecs and the send pool is not \
         registered",
        fixed_send::describe(&result)
    );
    config.tls_send_zc_registered = false;
}

#[cfg(all(test, uring_engine_only))]
mod tests {
    use super::*;
    use crate::FixedBufferSends;

    #[test]
    fn decide_send_pool_registration_turns_off_unless_probe_passes_multi_guard() {
        let base_config = || {
            crate::ConfigBuilder::new()
                .tls_send_zc_threshold(65536)
                .tls_send_zc_registered(true)
                .tls_client(
                    ringline_tls_config::TlsClientConfig::builder()
                        .build()
                        .unwrap(),
                )
        };
        // No room for the probe: turned off without calling the probe.
        let mut config = base_config().build().unwrap();
        assert!(config.registers_send_pool());
        decide_with(&mut config, || false, |_| panic!("probe must not run"));
        assert!(!config.tls_send_zc_registered());

        for (huge, result, passes) in [
            (false, FixedBufferSends::Enabled { multi_guard: true }, true),
            (
                false,
                FixedBufferSends::Enabled { multi_guard: false },
                false,
            ),
            (false, FixedBufferSends::Unsupported, false),
            (true, FixedBufferSends::Enabled { multi_guard: true }, true),
            (true, FixedBufferSends::Overcharged, false),
        ] {
            let mut config = base_config()
                .tls_send_zc_pool_huge_pages(huge)
                .build()
                .unwrap();
            let mut saw_base_pages = None;
            decide_with(
                &mut config,
                || true,
                |bp| {
                    saw_base_pages = Some(bp);
                    result.clone()
                },
            );
            assert_eq!(saw_base_pages, Some(!huge));
            assert_eq!(config.tls_send_zc_registered(), passes, "huge={huge}");
            assert_eq!(config.registers_send_pool(), passes);
        }
    }
}
