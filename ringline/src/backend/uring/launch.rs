//! The io_uring driver's launch steps and region operations
//! ([`DriverLaunch`]): the kernel floor, `RLIMIT_MEMLOCK` for the rings and
//! registered regions, the fixed-buffer send probe, and building a worker's
//! event loop.
//!
//! With `uring_engine_only` only the kernel floor, the `RLIMIT_MEMLOCK`
//! check, and the fixed-buffer send probe's memlock reservation are compiled,
//! for the portable driver's launch on `UringBackend`.

use std::io;

use crate::config::Config;
#[cfg(has_io_uring)]
use crate::driver_ops::DriverLaunch;
use crate::memlock::{memlock_required, memlock_required_for};

#[cfg(has_io_uring)]
use super::driver::Driver;
#[cfg(has_io_uring)]
use super::event_loop::AsyncEventLoop;

#[cfg(has_io_uring)]
impl DriverLaunch for Driver {
    const MERGED_ACCEPT: bool = true;
    const PER_TABLE_FILES: bool = true;
    const PER_TABLE_CONNECTIONS: bool = true;

    fn check_kernel() -> Result<(), crate::error::Error> {
        check_kernel_floor(crate::memlock::KernelVersion::current())
    }

    fn ensure_memlock_limit(
        config: &mut Config,
        workers: usize,
    ) -> Result<(), crate::error::Error> {
        // Before the limit is counted, so a pool no send would name is
        // neither counted nor registered.
        decide_send_pool_registration(config, workers);
        ensure_memlock_limit(config, workers)
    }

    fn prepare_fixed_buffer_sends(config: &mut Config, workers: usize) {
        if !config.fixed_buffer_sends {
            return;
        }
        let _ = reserve_probe_memlock(config, workers);
        // Before the workers start, so they read the result. The probe has
        // already run if `decide_send_pool_registration` needed it.
        if !config.registered_regions.is_empty() {
            let results = super::fixed_send::probe_once();
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
            for (slot, region) in config.registered_regions.iter_mut().enumerate() {
                region.base_pages = super::fixed_send::in_base_pages_by(&smaps, region);
                super::fixed_send::log_region(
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
        AsyncEventLoop::new(
            config,
            handler,
            accept_rx,
            wake.0,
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
            region_rx,
        )
    }

    fn register_region(
        registrar: &crate::region_registry::RegionRegistrar,
        fixed_buffer_sends: bool,
        mut region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId> {
        // The probe runs before the first region is registered, so a send
        // from the region finds its result (`fixed_send::allowed`).
        if !fixed_buffer_sends {
            return registrar.register(region);
        }
        let results = super::fixed_send::probe_once();
        region.base_pages = super::fixed_send::in_base_pages(registrar.smaps(), &region);
        let (start, len, base_pages) = (region.ptr() as usize, region.len(), region.base_pages);
        let id = registrar.register(region)?;
        super::fixed_send::registered(registrar.smaps(), start, len);
        super::fixed_send::log_region(id, len, base_pages, &results.for_region(base_pages));
        Ok(id)
    }

    fn fixed_buffer_sends(enabled: bool) -> crate::FixedBufferSends {
        if enabled {
            super::fixed_send::probe_once().huge
        } else {
            crate::FixedBufferSends::Disabled
        }
    }

    fn region_fixed_buffer_sends(
        registrar: &crate::region_registry::RegionRegistrar,
        enabled: bool,
        id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends> {
        let base_pages = registrar.base_pages(id)?;
        Some(if enabled {
            super::fixed_send::probe_once().for_region(base_pages)
        } else {
            crate::FixedBufferSends::Disabled
        })
    }

    fn unregister_region(
        registrar: &crate::region_registry::RegionRegistrar,
        id: crate::buffer::fixed::RegionId,
    ) -> io::Result<()> {
        // Before the slot is released, so a region registered after this
        // call returns is checked against a new read of smaps.
        super::fixed_send::unregistered(registrar.smaps());
        registrar.unregister(id)
    }
}

/// Refuse a running kernel below the io_uring backend's floor, naming both.
/// The backend is chosen when the crate is built, from the build host's
/// kernel, so a binary built on one host can run on an older one. A kernel
/// whose version cannot be read passes, and ring setup reports what it
/// refuses.
pub(crate) fn check_kernel_floor(
    kernel: Option<crate::memlock::KernelVersion>,
) -> Result<(), crate::error::Error> {
    use crate::memlock::IO_URING_FLOOR;
    match kernel {
        Some(kernel) if kernel < IO_URING_FLOOR => Err(crate::error::Error::RingSetup(format!(
            "this build uses the io_uring backend, which needs Linux {IO_URING_FLOOR} or \
             later, and the running kernel is Linux {kernel}. Run on Linux {IO_URING_FLOOR} \
             or later, or build with the `force-mio` feature \
             (`--features ringline/force-mio`)"
        ))),
        _ => Ok(()),
    }
}

/// Make sure `RLIMIT_MEMLOCK` covers what the workers' rings will charge to it,
/// before any worker thread exists.
///
/// Every worker registers the configured regions as fixed buffers, and on a
/// kernel that charges rings (see [`crate::memlock`]) each worker's ring and
/// its UDP provided buffer rings are charged too. The rings are counted
/// whenever the version may charge them, and the running kernel is tested
/// (`kernel_charges_rings`) only when that count does not fit the hard limit:
/// below that, an overcount can only raise the soft limit to the hard limit
/// where an exact count would have left it. The kernel's default limit is 8 MiB
/// (64 KiB before Linux 5.16), and it reports a shortfall as a bare `ENOMEM`.
/// When the hard limit covers the need, this raises the soft limit to the hard
/// limit, which leaves room for the charges it cannot count. Otherwise it fails
/// with the fix spelled out.
///
/// When the hard limit is too low and the CQ was left at its default, the
/// rings are fitted to the hard limit instead (`fit_ring_sizes`), which lowers
/// `cq_entries`, and the `sq_entries` and `max_connections` left at their
/// defaults, in `config`, and logs one line at `warn` naming the sizes.
///
/// The kernel compares the limit with everything the same user has charged in
/// any process, which this cannot see, so passing here does not rule out an
/// `ENOMEM` at setup; the setup error names the limit in that case. A region
/// added later through `Runtime::register_region` is not counted here; if that
/// call fails with `ENOMEM`, its error names the limit and the regions already
/// registered.
pub(crate) fn ensure_memlock_limit(
    config: &mut Config,
    workers: usize,
) -> Result<(), crate::error::Error> {
    use crate::error::{MemlockLimit, MemlockPlan, describe_memlock_shortfall, memlock_plan};
    use crate::memlock::{
        FitStop, KernelVersion, RingCharge, RingSizes, charges_rings_by_version, fit_ring_sizes,
        has_cap_ipc_lock, kernel_charges_rings,
    };

    if has_cap_ipc_lock() {
        return Ok(());
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let kernel = KernelVersion::current();
    let mut charge = RingCharge {
        charged: charges_rings_by_version(kernel),
        measured: false,
    };
    let mut required = memlock_required(config, workers, charge.charged, page);
    if required == 0 {
        return Ok(());
    }
    let limit = MemlockLimit::read().map_err(crate::error::Error::Io)?;
    let mut plan = memlock_plan(required, &limit);
    if plan == MemlockPlan::HardTooLow && charge.charged {
        charge = kernel_charges_rings();
        if !charge.charged {
            required = memlock_required(config, workers, false, page);
            if required == 0 {
                return Ok(());
            }
            plan = memlock_plan(required, &limit);
        }
    }
    let charges_rings = charge.charged;
    match plan {
        MemlockPlan::Sufficient => Ok(()),
        MemlockPlan::RaiseSoftTo(soft) => {
            let rlim = libc::rlimit {
                rlim_cur: soft,
                rlim_max: limit.hard,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } != 0 {
                return Err(crate::error::Error::Io(io::Error::last_os_error()));
            }
            Ok(())
        }
        MemlockPlan::HardTooLow => {
            let current = RingSizes {
                max_connections: config.max_connections,
                sq_entries: config.sq_entries,
                cq_entries: config.cq_entries,
            };
            let fit = charges_rings.then(|| {
                fit_ring_sizes(current, config.sizes_set, |sizes| {
                    memlock_required_for(
                        config,
                        sizes.sq_entries,
                        sizes.cq_entries,
                        workers,
                        true,
                        page,
                    ) <= limit.hard
                })
            });
            if let Some(Ok(sizes)) = fit {
                let rlim = libc::rlimit {
                    rlim_cur: limit.hard,
                    rlim_max: limit.hard,
                };
                if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } != 0 {
                    return Err(crate::error::Error::Io(io::Error::last_os_error()));
                }
                config.max_connections = sizes.max_connections;
                config.sq_entries = sizes.sq_entries;
                config.cq_entries = sizes.cq_entries;
                log::warn!(
                    "RLIMIT_MEMLOCK hard limit {} KiB is below the {} KiB that \
                         {workers} worker(s) need at max_connections {}, sq_entries {}, \
                         cq_entries {}; using max_connections {}, sq_entries {}, cq_entries {} \
                         per worker. Raise the limit (`ulimit -l`, or `LimitMEMLOCK=`) to run \
                         at max_connections {}, sq_entries {}, cq_entries {}, or set \
                         cq_entries on the builder to fail instead of running smaller.",
                    limit.hard.div_ceil(1024),
                    required.div_ceil(1024),
                    current.max_connections,
                    current.sq_entries,
                    current.cq_entries,
                    sizes.max_connections,
                    sizes.sq_entries,
                    sizes.cq_entries,
                    current.max_connections,
                    current.sq_entries,
                    current.cq_entries,
                );
                return Ok(());
            }
            let stop = fit.and_then(Result::err);
            let mut what = format!("{workers} worker(s)");
            if charges_rings {
                what.push_str(&match kernel {
                    Some(k) if charge.measured => {
                        format!(", whose io_uring rings Linux {k} charges to the limit,")
                    }
                    _ => ", whose io_uring rings this kernel may charge to the limit,".into(),
                });
            }
            let mut registers = Vec::new();
            if !config.registered_regions.is_empty() {
                registers.push(format!("{} region(s)", config.registered_regions.len()));
            }
            if config.registers_send_pool() {
                registers.push(format!(
                    "its send pool ({} bytes, tls_send_zc_registered)",
                    config.send_pool_mapping_bytes(page)
                ));
            }
            if !registers.is_empty() {
                what.push_str(&format!(" each registering {}", registers.join(" and ")));
            }
            let mut message = describe_memlock_shortfall(required, &limit, &what);
            match stop {
                None => {}
                Some(FitStop::CqSet) => message.push_str(
                    " cq_entries was set on the builder, so launch did not lower it to fit the \
                     limit; left at its default, launch would have tried smaller CQs.",
                ),
                Some(FitStop::MaxConnections {
                    max_connections,
                    needs_cq,
                }) => message.push_str(&format!(
                    " Launch lowers cq_entries left at its default to fit the limit, but \
                     max_connections {max_connections}, set on the builder, needs a CQ of at \
                     least {needs_cq} entries (16000 connections per 65536), and that does not \
                     fit; set a lower max_connections, or leave it at its default."
                )),
                Some(FitStop::SqEntries { sq_entries }) => message.push_str(&format!(
                    " Launch lowers cq_entries left at its default to fit the limit, but \
                     sq_entries {sq_entries}, set on the builder, needs a CQ at least that \
                     large, and that does not fit; set a lower sq_entries, or leave it at its \
                     default."
                )),
                Some(FitStop::Floor) => message.push_str(&format!(
                    " Lowering cq_entries, and the sq_entries and max_connections left at \
                     their defaults, did not fit the rings either, down to {} CQ entries.",
                    crate::memlock::FIT_MIN_CQ_ENTRIES
                )),
            }
            Err(crate::error::Error::ResourceLimit(message))
        }
    }
}

/// With `tls_send_zc_registered` in effect (`Config::registers_send_pool`),
/// run the fixed-buffer send probe now, before `RLIMIT_MEMLOCK` is counted,
/// and turn the setting off unless the probe passed a fixed `SENDMSG_ZC`
/// for the pool's kind of memory (base pages, or huge pages with
/// `tls_send_zc_pool_huge_pages`). The reason is logged at `warn`. Without
/// this, a kernel that cannot name the pool (before 6.15, or overcharging
/// huge pages) would register and charge it for nothing, and a launch under
/// a low hard limit would fail for it.
#[cfg(has_io_uring)]
fn decide_send_pool_registration(config: &mut Config, workers: usize) {
    use crate::backend::uring::fixed_send;
    // Room for the probe beside what the workers need with the pool, so the
    // probe ring's charge, which is released asynchronously on kernels that
    // charge rings, does not eat into the pool's; failing that, beside what
    // they need without it.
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
#[cfg(has_io_uring)]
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
        // The probe has no room yet. Running it now would cache an
        // inconclusive result for the process and turn off fixed sends for
        // `registered_regions` too; `prepare_fixed_buffer_sends` reserves
        // again after `ensure_memlock_limit` has fitted the rings.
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

/// Make room in `RLIMIT_MEMLOCK` for the fixed-buffer send probe
/// (`backend/uring/fixed_send.rs`), on top of what the workers need, by
/// raising the soft limit when the hard limit allows. When it does not, the
/// probe is told not to run, so its charge cannot take memory the workers or
/// the regions were given; launch does not fail for it.
pub(crate) fn reserve_probe_memlock(config: &Config, workers: usize) -> bool {
    use crate::backend::uring::fixed_send;
    use crate::error::MemlockLimit;
    use crate::memlock::{
        KernelVersion, charges_rings_by_version, has_cap_ipc_lock, kernel_charges_rings,
    };

    if fixed_send::probed() || has_cap_ipc_lock() {
        fixed_send::allow();
        return true;
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let Ok(limit) = MemlockLimit::read() else {
        fixed_send::refuse("RLIMIT_MEMLOCK could not be read".into());
        return false;
    };
    let needed = |charges_rings| {
        let workers = memlock_required(config, workers, charges_rings, page);
        (
            workers,
            workers.saturating_add(fixed_send::memlock_charge(charges_rings, page)),
        )
    };
    // As `ensure_memlock_limit`: the version rule first, and a measurement
    // of the running kernel when that does not fit.
    let mut charges_rings = charges_rings_by_version(KernelVersion::current());
    if charges_rings && needed(true).1 > limit.hard {
        charges_rings = kernel_charges_rings().charged;
    }
    let (workers_need, total) = needed(charges_rings);
    if limit.soft >= total {
        fixed_send::allow();
        return true;
    }
    if limit.hard >= total {
        let rlim = libc::rlimit {
            rlim_cur: total,
            rlim_max: limit.hard,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } == 0 {
            fixed_send::allow();
            return true;
        }
    }
    fixed_send::refuse(format!(
        "RLIMIT_MEMLOCK (hard limit {} KiB) has no room for the probe's buffer beside the \
         {} KiB the workers need",
        limit.hard.div_ceil(1024),
        workers_need.div_ceil(1024),
    ));
    false
}

#[cfg(test)]
mod kernel_floor_tests {
    use super::check_kernel_floor;
    use crate::memlock::KernelVersion;

    fn k(major: u32, minor: u32) -> Option<KernelVersion> {
        Some(KernelVersion { major, minor })
    }

    #[test]
    fn a_kernel_below_the_floor_is_refused_with_both_versions_named() {
        let err = check_kernel_floor(k(6, 7)).expect_err("6.7 is below the floor");
        let crate::error::Error::RingSetup(msg) = err else {
            panic!("not RingSetup: {err:?}");
        };
        assert!(msg.contains("Linux 6.7"), "{msg}");
        assert!(msg.contains("Linux 6.8 or later"), "{msg}");
        assert!(msg.contains("force-mio"), "{msg}");
        assert!(check_kernel_floor(k(5, 15)).is_err());
    }

    #[test]
    fn the_floor_and_later_kernels_pass_and_an_unknown_one_is_not_refused() {
        for kernel in [k(6, 8), k(6, 12), k(7, 0), None] {
            assert!(check_kernel_floor(kernel).is_ok(), "{kernel:?}");
        }
    }
}

/// `decide_send_pool_registration` keeps `tls_send_zc_registered` exactly
/// when the probe passed a fixed `SENDMSG_ZC` for the pool's kind of memory,
/// and `memlock_required` then counts the pool only when it is kept
/// (RINGLINE-64).
#[cfg(all(test, has_io_uring))]
mod send_pool_registration_tests {
    use super::{decide_send_pool_registration, decide_with};
    use crate::FixedBufferSends;
    use crate::backend::uring::fixed_send;
    use crate::config::ConfigBuilder;
    use crate::memlock::memlock_required;

    /// When the probe has no room in `RLIMIT_MEMLOCK` yet, the option is
    /// turned off without running the probe, which would cache an
    /// inconclusive result for user `registered_regions` too.
    #[test]
    fn a_refused_reservation_turns_registration_off_without_running_the_probe() {
        let mut config = ConfigBuilder::new()
            .tls_send_zc_threshold(65536)
            .tls_send_zc_registered(true)
            .tls_client(
                ringline_tls_config::TlsClientConfig::builder()
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(config.registers_send_pool());
        decide_with(&mut config, || false, |_| panic!("the probe ran"));
        assert!(!config.tls_send_zc_registered());
    }

    #[test]
    fn registration_follows_the_probe_for_the_pools_kind_of_memory() {
        for huge in [false, true] {
            let mut config = ConfigBuilder::new()
                .send_pool(64, 16448)
                .tls_send_zc_threshold(65536)
                .tls_send_zc_registered(true)
                .tls_client(
                    ringline_tls_config::TlsClientConfig::builder()
                        .build()
                        .unwrap(),
                )
                .tls_send_zc_pool_huge_pages(huge)
                .build()
                .unwrap();
            decide_send_pool_registration(&mut config, 2);
            let passes = matches!(
                fixed_send::probe_once().for_region(!huge),
                FixedBufferSends::Enabled { multi_guard: true }
            );
            eprintln!("huge pages {huge}: probe passes {passes}");
            assert_eq!(config.tls_send_zc_registered(), passes, "huge pages {huge}");
            assert_eq!(config.registers_send_pool(), passes);
            let pool = if passes {
                2 * config.send_pool_mapping_bytes(4096)
            } else {
                0
            };
            assert_eq!(memlock_required(&config, 2, false, 4096), pool);
        }
    }
}
