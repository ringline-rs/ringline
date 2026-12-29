//! Launch-to-"regions registered" timing for RINGLINE-141 and RINGLINE-143.
//!
//! Mirrors the startup of bakeoff's cachebench ringline server (c2bd171,
//! `cachebench/server-ringline/src/main.rs`): one private anonymous mapping
//! advised `MADV_NOHUGEPAGE` and zeroed before launch, a runtime with the
//! same send pool, direct I/O and pinning, then the mapping registered with
//! `Runtime::register_region` in pieces of at most 1 GiB, one after another.
//! Each phase is timed from the start of `main`, so the line it prints says
//! where the time between process start and the last registration went.
//!
//! Env knobs:
//!   TOTAL_MIB  bytes to map and register, in MiB (0: map and register nothing)
//!   WORKERS    runtime workers (default 2, the BAKEOFF-54 arms' count)
//!   FBS        1 (default): fixed_buffer_sends on, as cachebench runs, so each
//!              register_region also reads /proc/self/smaps; 0: off
//!   NOHUGE     1 (default): advise the mapping MADV_NOHUGEPAGE before
//!              touching it, as cachebench does; 0: do not, so no region is
//!              in base pages (a control for the base-pages decision)
//!   LABEL      free text copied into the result line
//!
//! Prints `RESULT key=value ...`, `REGIONS ms,ms,...` (each
//! register_region call's wall time) and `DECISIONS` (each distinct
//! `Runtime::region_fixed_buffer_sends` result, with the regions that got
//! it) and `BASEPAGES in=N not=M` (how many regions ringline's per-region
//! log line, which a logger here counts, called in base pages and not), then
//! exits without unregistering.
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, DirectIoConfig, MemoryRegion, RinglineBuilder,
};

const MAX_REGION: usize = 1 << 30;

/// Regions ringline logged as in base pages, and as not.
static IN_BASE: AtomicUsize = AtomicUsize::new(0);
static NOT_BASE: AtomicUsize = AtomicUsize::new(0);

/// Counts ringline's per-region lines (`region N (L bytes, in base pages)`
/// or `..., not shown to be in base pages)`) and prints warnings.
struct Count;

impl log::Log for Count {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let msg = record.args().to_string();
        if msg.starts_with("region ") {
            if msg.contains(", in base pages)") {
                IN_BASE.fetch_add(1, Ordering::Relaxed);
            } else if msg.contains("not shown to be in base pages)") {
                NOT_BASE.fetch_add(1, Ordering::Relaxed);
            }
        }
        if record.level() <= log::Level::Warn {
            eprintln!("{}: {msg}", record.level());
        }
    }
    fn flush(&self) {}
}

struct Idle;

impl AsyncEventHandler for Idle {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }
    fn create_for_worker(_worker_id: usize) -> Self {
        Idle
    }
}

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let _ = log::set_logger(&Count);
    log::set_max_level(log::LevelFilter::Debug);
    let total = env_u64("TOTAL_MIB", 0) as usize * (1 << 20);
    let workers = env_u64("WORKERS", 2) as usize;
    let fbs = env_u64("FBS", 1) == 1;
    let nohuge = env_u64("NOHUGE", 1) == 1;
    let label = std::env::var("LABEL").unwrap_or_default();

    // The mapping, as cachebench's map(): advised before it is touched, then
    // zeroed so registration does not fault it in.
    let t = Instant::now();
    let base = if total > 0 {
        // SAFETY: a fresh private anonymous mapping, checked below.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the mapping just made.
        unsafe {
            if nohuge {
                libc::madvise(ptr, total, libc::MADV_NOHUGEPAGE);
            }
            std::ptr::write_bytes(ptr.cast::<u8>(), 0, total);
        }
        ptr.cast::<u8>()
    } else {
        std::ptr::null_mut()
    };
    let touch_ms = ms(t);

    let t = Instant::now();
    let config = ConfigBuilder::new()
        .workers(workers)
        .direct_io(DirectIoConfig::default())
        .send_pool(2048, 16448)
        .pin_to_core(true)
        .fixed_buffer_sends(fbs)
        .build()?;
    let (runtime, _handles) = RinglineBuilder::new(config).launch::<Idle>()?;
    let launch_ms = ms(t);

    // cachebench's first register_region runs the fixed-buffer send probe;
    // run it here so its time is reported on its own.
    let t = Instant::now();
    let probe = runtime.fixed_buffer_sends();
    let probe_ms = ms(t);

    let t = Instant::now();
    let mut per = Vec::new();
    let mut ids = Vec::new();
    let mut at = 0;
    while at < total {
        let len = MAX_REGION.min(total - at);
        let r = Instant::now();
        // SAFETY: inside the mapping, which is never unmapped.
        let id = runtime
            .register_region(unsafe { MemoryRegion::new(base.add(at), len) })
            .map_err(|e| format!("registering {len} bytes at {at}: {e}"))?;
        ids.push(id);
        per.push(ms(r));
        at += len;
    }
    let reg_ms = ms(t);
    let ready_ms = ms(t0);

    // What one /proc/self/smaps read costs with everything mapped and
    // registered: the read each register_region makes when FBS=1.
    let t = Instant::now();
    let smaps_bytes = std::fs::read_to_string("/proc/self/smaps")
        .map(|s| s.len())
        .unwrap_or(0);
    let smaps_ms = ms(t);

    let n = per.len();
    let first = per.first().copied().unwrap_or(0.0);
    let last = per.last().copied().unwrap_or(0.0);
    let max = per.iter().copied().fold(0.0, f64::max);
    let min = per.iter().copied().fold(f64::INFINITY, f64::min);
    println!(
        "RESULT label={label} total_mib={} workers={workers} fbs={} nohuge={} regions={n} \
         touch_ms={touch_ms:.1} launch_ms={launch_ms:.1} probe_ms={probe_ms:.1} \
         reg_ms={reg_ms:.1} reg_first_ms={first:.1} reg_last_ms={last:.1} \
         reg_min_ms={:.1} reg_max_ms={max:.1} ready_ms={ready_ms:.1} \
         smaps_ms={smaps_ms:.1} smaps_bytes={smaps_bytes} probe={probe:?}",
        total >> 20,
        u8::from(fbs),
        u8::from(nohuge),
        if n > 0 { min } else { 0.0 },
    );
    println!(
        "REGIONS {}",
        per.iter()
            .map(|v| format!("{v:.1}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut decisions: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let d = format!("{:?}", runtime.region_fixed_buffer_sends(*id));
        match decisions.iter_mut().find(|(k, _)| *k == d) {
            Some((_, v)) => v.push(i),
            None => decisions.push((d, vec![i])),
        }
    }
    println!(
        "DECISIONS {}",
        decisions
            .iter()
            .map(|(d, v)| format!("{d} x{} [{:?}]", v.len(), v))
            .collect::<Vec<_>>()
            .join("; ")
    );
    println!(
        "BASEPAGES in={} not={}",
        IN_BASE.load(Ordering::Relaxed),
        NOT_BASE.load(Ordering::Relaxed)
    );
    // Exit without unregistering, as the server never does; the kernel
    // releases the rings and the mapping.
    std::process::exit(0);
}
