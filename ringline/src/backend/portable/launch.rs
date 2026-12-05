//! The portable driver's launch steps and region operations
//! ([`DriverLaunch`]). It has no fixed-buffer sends, and registered regions
//! only on the Ringkern backend, for NVMe transfers. On `MioBackend` it has no kernel floor and nothing charged to
//! `RLIMIT_MEMLOCK`; on `UringBackend` (`uring_engine_only`) it has the
//! io_uring driver's floor and memlock check, since each worker's ring is
//! charged the same way.

use std::io;

use crate::config::Config;
use crate::driver_ops::DriverLaunch;

use super::driver::Driver;
use super::event_loop::AsyncEventLoop;

impl DriverLaunch for Driver {
    const MERGED_ACCEPT: bool = false;
    const PER_TABLE_FILES: bool = false;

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

    /// As on the io_uring driver, for the ring alone: this driver registers
    /// neither `registered_regions` nor a provided buffer ring per UDP
    /// socket, so the count leaves both out.
    #[cfg(uring_engine_only)]
    fn ensure_memlock_limit(
        config: &mut Config,
        workers: usize,
    ) -> Result<(), crate::error::Error> {
        let regions = std::mem::take(&mut config.registered_regions);
        let udp = std::mem::take(&mut config.udp_bind);
        let result = crate::backend::uring::launch::ensure_memlock_limit(config, workers);
        config.registered_regions = regions;
        config.udp_bind = udp;
        result
    }

    fn prepare_fixed_buffer_sends(_config: &mut Config, _workers: usize) {}

    fn new_event_loop<A: crate::runtime::handler::AsyncEventHandler>(
        config: &Config,
        handler: A,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        park_rx: Option<crate::handoff::Receiver<crate::park::ParkedFd>>,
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
        #[cfg(not(all(target_os = "hermit", feature = "ringkern-backend")))]
        drop(region_rx);
        drop(park_rx);
        #[cfg_attr(
            not(all(target_os = "hermit", feature = "ringkern-backend")),
            allow(unused_mut)
        )]
        let mut event_loop = AsyncEventLoop::new(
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
        )
        .map_err(crate::error::Error::Io)?;
        #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
        event_loop.set_region_rx(region_rx);
        Ok(event_loop)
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

    #[cfg(not(all(target_os = "hermit", feature = "ringkern-backend")))]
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

    fn fixed_buffer_sends(_enabled: bool) -> crate::FixedBufferSends {
        crate::FixedBufferSends::Unsupported
    }

    fn region_fixed_buffer_sends(
        _registrar: &crate::region_registry::RegionRegistrar,
        _enabled: bool,
        _id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends> {
        None
    }

    #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
    fn unregister_region(
        registrar: &crate::region_registry::RegionRegistrar,
        id: crate::buffer::fixed::RegionId,
    ) -> io::Result<()> {
        registrar.unregister(id)
    }

    #[cfg(not(all(target_os = "hermit", feature = "ringkern-backend")))]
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
