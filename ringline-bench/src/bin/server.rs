//! Standalone echo server for distributed benchmarking.
//!
//! Usage:
//!   bench-server --runtime ringline --addr 0.0.0.0:7878 --workers 4 --msg-size 64
//!
//! `--runtime` takes only `ringline`: the tokio and tokio-uring comparison
//! servers moved to the bakeoff repository.

use ringline::{ConfigBuilder, Connection};
use std::net::SocketAddr;

use clap::Parser;

/// Everything the proxy mode needs, bundled because the argument list had
/// outgrown what clippy will accept and most of it travels together anyway.
#[derive(Clone)]
struct ProxyCfg {
    addr: SocketAddr,
    workers: usize,
    msg_size: usize,
    backend: SocketAddr,
    conn_chunk_size: usize,
    pin_to_core: bool,
    prefault_buffers: bool,
    api: ProxyApi,
    metrics_out: Option<std::path::PathBuf>,
    zc_copied_fallback: bool,
}

/// A self-signed server config for the connect-rate arm.
///
/// Generated per process: the connect-rate benchmark is about handshake cost,
/// not about key management, and generating here keeps cert material out of
/// the repo and off the guests.
fn self_signed_server_config() -> ringline::TlsConfig {
    use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let chain = vec![CertificateDer::from(cert.cert)];
    ringline::TlsConfig::builder()
        .cert(chain, key.into())
        .build()
        .expect("valid server config")
}

/// Everything the echo arm needs. A struct for the same reason `ProxyCfg` is
/// one: the argument list had outgrown what clippy accepts, and these travel
/// together anyway.
#[derive(Clone)]
struct EchoCfg {
    addr: SocketAddr,
    workers: usize,
    msg_size: usize,
    metrics_out: Option<std::path::PathBuf>,
    echo_mode: EchoMode,
    conn_chunk_size: usize,
    pin_to_core: bool,
    prefault_buffers: bool,
    defer_recv_arm: bool,
    iowq_max_workers: Option<u32>,
    accept_mode: AcceptModeArg,
    /// Terminate TLS on the listener, with a self-signed certificate generated
    /// at startup so nothing has to be staged onto a guest.
    tls: bool,
    /// Smallest coalesced TLS run sent with `SENDMSG_ZC`; 0 is off.
    tls_send_zc_threshold: u32,
    /// Send those runs from the registered send pool (fixed-buffer
    /// `SENDMSG_ZC`, Linux 6.15+).
    tls_send_zc_registered: bool,
    /// Map that registered pool on huge pages.
    tls_send_zc_pool_huge: bool,
    /// Send pool slots per worker.
    send_pool_slots: u16,
    /// Send slab entries per worker.
    send_slab_slots: u16,
    /// Event-loop tick interval, microseconds.
    tick_timeout_us: u64,
    /// Simulated per-request application work, microseconds.
    service_time_us: u64,
    /// `bytes-admitted-timeout`: the bound on the wait for admission.
    admit_limit_ms: u64,
    /// `bytes-admitted-timeout`: the bound on the wait for settlement.
    settle_limit_ms: u64,
    /// SQPOLL settings; `None` leaves SQPOLL off.
    sqpoll: Option<SqpollArgs>,
    /// Reply from a registered region instead of copying the request.
    region: Option<RegionArgs>,
    /// `ConfigBuilder::zero_copy_copied_fallback`, resolved from
    /// `--zc-copied-fallback`.
    zc_copied_fallback: bool,
}

/// `--sqpoll`, `--sqpoll-idle-ms` and `--sqpoll-cpu`.
#[derive(Clone, Copy)]
struct SqpollArgs {
    idle_ms: Option<u32>,
    cpu: Option<u32>,
}

/// `--registered-region`, `--region-pages` and `--region-parts`.
#[derive(Clone, Copy)]
struct RegionArgs {
    pages: RegionPages,
    parts: usize,
}

/// `--zc-copied-fallback`: whether a connection whose zero-copy send the
/// kernel reported copying falls back to copy sends
/// (`ConfigBuilder::zero_copy_copied_fallback`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CopiedFallback {
    /// Fall back to copy sends.
    On,
    /// Keep sending zero-copy.
    Off,
    /// The mode's default: off with `--protocol segcache`, or for the
    /// echo server with `--tls-send-zc-threshold` above 0; on otherwise.
    Auto,
}

impl CopiedFallback {
    /// The value for `ConfigBuilder::zero_copy_copied_fallback`, given what
    /// `auto` means for the arm being launched.
    fn resolve(self, auto: bool) -> bool {
        match self {
            CopiedFallback::On => true,
            CopiedFallback::Off => false,
            CopiedFallback::Auto => auto,
        }
    }
}

/// A switch given as `on` or `off`, so a spec names the arm it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

/// What memory backs the `--registered-region` reply buffer. The fixed-buffer
/// send probe gives a separate result for each
/// (`Runtime::region_fixed_buffer_sends`).
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum RegionPages {
    /// A 2 MiB-aligned anonymous mapping advised `MADV_HUGEPAGE`, which the
    /// kernel may back with a transparent huge page.
    Huge,
    /// An anonymous mapping advised `MADV_NOHUGEPAGE` before it is touched.
    Base,
}

/// Simulated per-request application work, nanoseconds. A static because
/// the handlers are unit structs.
static SERVICE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Request size, so a recv buffer carrying several pipelined requests can be
/// charged for each of them rather than once for the buffer.
static SERVICE_MSG_SIZE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Burn `ns` nanoseconds of CPU.
///
/// A busy spin and deliberately **not** a sleep: the point is to model
/// application work that occupies the core, and sleeping would yield it and
/// let the worker serve other connections — which is the opposite of what
/// CPU-bound request handling does, and would make the knob measure nothing.
///
/// `Instant::now()` costs ~20-25 ns, so this cannot resolve much below ~50 ns;
/// the flag documents that floor. The clock read is also what stops the loop
/// being optimised away.
#[inline]
fn burn_ns(ns: u64) {
    if ns == 0 {
        return;
    }
    let start = std::time::Instant::now();
    while (start.elapsed().as_nanos() as u64) < ns {
        std::hint::spin_loop();
    }
}

/// Charge simulated work for every request in `data`.
///
/// A recv buffer under load carries several pipelined requests — that is the
/// whole coalescing effect this harness exists to measure — so charging once
/// per `with_data` call would bill per *buffer* and make simulated work get
/// cheaper the more the runtime batches. Exactly backwards. Charge per
/// `msg_size` chunk instead.
#[inline]
fn burn_for(data_len: usize) {
    let ns = SERVICE_NS.load(std::sync::atomic::Ordering::Relaxed);
    if ns == 0 {
        return;
    }
    let msg = SERVICE_MSG_SIZE
        .load(std::sync::atomic::Ordering::Relaxed)
        .max(1);
    let requests = (data_len as u64 / msg).max(1);
    burn_ns(ns.saturating_mul(requests));
}

/// Which accept path the echo arm runs, so a pool-vs-merged A/B does not need
/// two builds. Mirrors `ringline::AcceptMode`; `Merged` is io_uring only and is
/// ignored on a mio build.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum AcceptModeArg {
    /// One acceptor thread per listener, explicit round-robin placement.
    Pool,
    /// Each worker owns a SO_REUSEPORT listener and accepts on its own ring.
    Merged,
}

impl From<AcceptModeArg> for ringline::AcceptMode {
    fn from(a: AcceptModeArg) -> Self {
        match a {
            AcceptModeArg::Pool => ringline::AcceptMode::Pool,
            AcceptModeArg::Merged => ringline::AcceptMode::Merged,
        }
    }
}

/// Which forwarding entry point the proxy arm drives.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ProxyApi {
    /// `forward_to_conn` with a ringline connection as the sink, on both
    /// backends. On io_uring an accepted plaintext connection receives into
    /// its accumulator, and the forward sends from there.
    Conn,
}

/// Which ringline echo strategy `bench-server` drives.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum EchoMode {
    /// `with_data` + `send`, with the `SendCompletion` dropped.
    Copy,
    /// `with_data` + `forward_recv_buf`.
    Forward,
    /// `with_bytes`, then `send` after the closure returns, with the
    /// `SendCompletion` dropped. The baseline of Experiment B
    /// (`docs/send-admission-design.md`, section 4), which ran it on
    /// `send_nowait`.
    /// `bytes-nowait` and `bytes-admitted` differ only in the send call;
    /// `bytes-admitted-await` and `bytes-admitted-timeout` also await the
    /// reply's settlement before the next read, which arms the next receive
    /// after the send completes.
    BytesNowait,
    /// `with_bytes`, then `send_admitted` after the closure returns, with the
    /// `SendCompletion` dropped once the send is admitted.
    BytesAdmitted,
    /// `with_bytes`, then `send_admitted`, then the `SendCompletion` awaited
    /// with no bound before the next read: `bytes-admitted-timeout` without
    /// its two timers.
    BytesAdmittedAwait,
    /// `with_bytes`, then `send_admitted` bounded by `--admit-limit-ms` and
    /// its `SendCompletion` bounded by `--settle-limit-ms`, as in section 2's
    /// example. A connection past either limit is closed.
    BytesAdmittedTimeout,
}

/// What the server answers each request with.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Protocol {
    /// Send the received bytes back (`--echo-mode` picks the ringline loop).
    Echo,
    /// Read-heavy cache: each `--msg-size` bytes received is one GET, answered
    /// with a `--msg-size`-byte value from a pre-populated Segcache
    /// (`ringline_bench::servers::segcache`).
    Segcache,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Runtime {
    Ringline,
}

#[derive(Parser)]
#[command(
    name = "bench-server",
    about = "Echo server for distributed benchmarking"
)]
struct Args {
    /// Server runtime
    #[arg(long, required_unless_present = "print_backend")]
    runtime: Option<Runtime>,

    /// Listen address
    #[arg(long, default_value = "0.0.0.0:7878")]
    addr: SocketAddr,

    /// Number of worker threads (0 = available parallelism)
    #[arg(long, default_value_t = 0)]
    workers: usize,

    /// Message size hint for buffer tuning (bytes)
    #[arg(long, default_value_t = 4096)]
    msg_size: usize,

    /// (required unless `--proxy-backend` or `--protocol segcache` is set)
    /// Which echo strategy the handler uses:
    ///
    /// - `copy`: `with_data` + `send`, which copies the received bytes
    ///   into a send, with the `SendCompletion` dropped.
    /// - `forward`: `with_data` + `forward_recv_buf` — the ordinary
    ///   parse-then-forward loop a protocol server would write. On io_uring,
    ///   and on mio in a `ringline_uring_backend` build, it sends the
    ///   accumulator under a guard (zero-copy at or above
    ///   `send_zc_threshold`); on mio otherwise it copies.
    ///
    /// In both (but not with `--registered-region`, which has its own
    /// handler), a send refused for want of send-pool or slab capacity, or
    /// a reply larger than the whole send pool, is resent with
    /// `send_admitted`, which waits for capacity, and counted: the
    /// `echo_refused` count printed at shutdown. A run with a nonzero count
    /// did not send every reply with the call it names.
    #[arg(long, value_enum)]
    echo_mode: Option<EchoMode>,

    /// Which accept path the echo arm runs. `merged` is
    /// io_uring only and is ignored on a mio build.
    #[arg(long, value_enum, default_value_t = AcceptModeArg::Pool)]
    accept_mode: AcceptModeArg,

    /// Terminate TLS, with a self-signed certificate
    /// generated at startup.
    #[arg(long, default_value_t = false)]
    tls: bool,

    /// (with --tls) Send TLS ciphertext runs of at least this
    /// many bytes with `SENDMSG_ZC` (`ConfigBuilder::tls_send_zc_threshold`);
    /// 0 sends them with a copying `sendmsg`. Above 0, runs stay zero-copy
    /// where the kernel reports copying them, as on loopback and on some NIC
    /// connections, unless `--zc-copied-fallback on` is given.
    #[arg(long, default_value_t = 0)]
    tls_send_zc_threshold: u32,

    /// (with --tls-send-zc-threshold) `on` registers each
    /// worker's send pool as a fixed buffer and sends the zero-copy runs as
    /// a fixed-buffer `SENDMSG_ZC` where the kernel's probe passes it
    /// (`ConfigBuilder::tls_send_zc_registered`, Linux 6.15+); `off` sends
    /// them from plain iovecs, which the kernel pins per send.
    #[arg(long, value_enum, default_value_t = OnOff::Off)]
    tls_send_zc_registered: OnOff,

    /// (with --tls-send-zc-registered on) What memory backs
    /// the registered send pool (`ConfigBuilder::tls_send_zc_pool_huge_pages`):
    /// `base` pages advised `MADV_NOHUGEPAGE`, or `huge`, 2 MiB-aligned and
    /// advised `MADV_HUGEPAGE`. Fixed sends from huge pages need a kernel
    /// with the charge fix; elsewhere the probe refuses them.
    #[arg(long, value_enum, default_value_t = RegionPages::Base)]
    tls_send_zc_pool_pages: RegionPages,

    /// Send pool slots per worker (`ConfigBuilder::send_pool`);
    /// `--proxy-backend` and `--protocol segcache` use 512.
    #[arg(long, default_value_t = 512)]
    send_pool_slots: u16,

    /// (ringline echo) Send slab entries per worker
    /// (`ConfigBuilder::send_slab_slots`), which hold zero-copy sends and the
    /// accumulators `--echo-mode forward` detaches. The mio backend ignores
    /// it outside a `ringline_uring_backend` build.
    #[arg(long, default_value_t = 512)]
    send_slab_slots: u16,

    /// Event-loop tick interval in microseconds. Exposed to
    /// tell a stall that is waiting for the periodic tick from one that is
    /// not: if throughput tracks this knob, the work is tick-driven.
    #[arg(long, default_value_t = 1000)]
    tick_timeout_us: u64,

    /// Simulated per-request application work in MICROSECONDS, burned as a busy
    /// spin before each response.
    ///
    /// Echo with no work is a byte pipe, so runtime overhead *is* its cost and
    /// any change to that overhead shows up at full strength. A real server pays
    /// parsing, lookup and response building on top, which dilutes it: at ~8us
    /// per completion, the whole spread-vs-concentrate difference is ~12us per
    /// request, worth 4x at 0us of work and ~1.06x at 200us. This knob makes that
    /// dilution measurable instead of arithmetic.
    ///
    /// Charged **per request**, not per recv buffer: a buffer carrying several
    /// pipelined requests is billed for each, otherwise simulated work would get
    /// cheaper the more the runtime batches.
    ///
    /// A busy spin, not a sleep — sleeping would yield the core to other
    /// connections, which CPU-bound request handling does not do. Resolution
    /// floor is ~50ns (the cost of the clock read), so values below ~1us are
    /// approximate. Needs `--echo-mode forward`.
    #[arg(long, default_value_t = 0)]
    service_time_us: u64,

    /// (ringline, `--echo-mode bytes-admitted-timeout`) How long a reply may
    /// wait for admission to the send pool before its connection is closed.
    #[arg(long, default_value_t = 1000)]
    admit_limit_ms: u64,

    /// (ringline, `--echo-mode bytes-admitted-timeout`) How long an admitted
    /// reply may stay unsettled before its connection is closed.
    #[arg(long, default_value_t = 1000)]
    settle_limit_ms: u64,

    /// (ringline) Run as a one-way proxy to this backend instead of echoing:
    /// every accepted connection is forwarded to a fresh connection to
    /// `--proxy-backend` with `forward_to_conn`.
    #[arg(long)]
    proxy_backend: Option<SocketAddr>,

    /// Print which ringline backend this binary was built against and exit.
    ///
    /// The backend is a compile-time choice, so an io_uring build and a mio
    /// build are two different binaries that look identical from the outside.
    /// An A/B harness that builds both must verify it got both — a build that
    /// fails and leaves the previous binary in place otherwise measures the
    /// same arm twice and reports a dead heat.
    #[arg(long)]
    print_backend: bool,

    /// (ringline) Write ringline's runtime counters to this path as JSON when
    /// the server shuts down, and print the interesting ones to stderr.
    ///
    /// Counters such as `send_eagain`, `send_exhausted` and
    /// `recv_arm_failures` say why an arm was slower, which a throughput
    /// number alone cannot.
    #[arg(long)]
    metrics_out: Option<std::path::PathBuf>,

    /// (ringline, `--proxy-backend` only) Which forwarding API the proxy uses.
    /// `conn` (`forward_to_conn`) is the only one.
    #[arg(long, value_enum, default_value_t = ProxyApi::Conn)]
    proxy_api: ProxyApi,

    /// Connections assigned to each worker before moving to the next.
    /// 1 = classic round-robin. Higher values pack connections onto fewer workers
    /// at low connection counts, keeping per-worker CQE density high for batching.
    #[arg(long, default_value_t = 1)]
    conn_chunk_size: usize,

    /// (ringline) Touch every send-pool page at startup so the minor faults
    /// are paid before traffic instead of on the send path
    /// (`ConfigBuilder::prefault_buffers`).
    #[arg(long, default_value_t = false)]
    prefault_buffers: bool,

    /// (ringline echo) Arm a parked reader's receive after the worker's next
    /// wait (`ConfigBuilder::defer_recv_arm`).
    #[arg(long, default_value_t = false)]
    defer_recv_arm: bool,

    /// (ringline echo) Cap each worker's bounded io-wq pool
    /// (`ConfigBuilder::iowq_max_workers`; 0 leaves the kernel default).
    /// Omitted, ringline's default applies. The knob under measurement in
    /// #584.
    #[arg(long)]
    iowq_max_workers: Option<u32>,

    /// (ringline echo) Run each worker's ring with SQPOLL
    /// (`ConfigBuilder::sqpoll`): a kernel thread per worker polls the
    /// submission queue. The mio backend ignores it.
    #[arg(long, default_value_t = false)]
    sqpoll: bool,

    /// (ringline echo, with `--sqpoll`) The SQ thread's idle timeout in
    /// milliseconds (`ConfigBuilder::sqpoll_idle_ms`). Omitted, ringline's
    /// default applies.
    #[arg(long, requires = "sqpoll")]
    sqpoll_idle_ms: Option<u32>,

    /// (ringline echo, with `--sqpoll`) Pin worker `i`'s SQ thread to logical
    /// CPU `N + i` (`ConfigBuilder::sqpoll_cpu`). Omitted, the SQ threads are
    /// not pinned.
    #[arg(long, requires = "sqpoll")]
    sqpoll_cpu: Option<u32>,

    /// (ringline echo, with `--echo-mode copy`; needs the io_uring backend or a
    /// `ringline_uring_backend` build) Answer each `--msg-size` request with
    /// `--msg-size` bytes sent from a buffer registered with
    /// `Runtime::register_region`, as guard parts
    /// (`send_parts().submit_batch`). With fixed-buffer sends enabled by the
    /// kernel probe, these sends name the region's buffer; a reply shorter
    /// than the runtime's `send_zc_threshold` (4096 bytes by default) is
    /// copied into the send pool instead. The request's bytes are not echoed
    /// back; `bench-client` checks only lengths. Prints the probe's results
    /// at startup, and at shutdown the replies sent, the sends counted as
    /// fixed-buffer sends and the process's CPU time per GB sent. On a
    /// connection where the kernel reports copying a reply, as on loopback
    /// and on some NIC connections, later replies are copied into the send
    /// pool, unless `--zc-copied-fallback off` is given.
    #[arg(long, default_value_t = false)]
    registered_region: bool,

    /// (with `--registered-region`) What memory backs the region.
    #[arg(long, value_enum, default_value_t = RegionPages::Huge, requires = "registered_region")]
    region_pages: RegionPages,

    /// (with `--registered-region`) Split each reply into this many guard
    /// parts of equal length (the last takes the remainder). One part is sent
    /// as `SEND_ZC`, several as `SENDMSG_ZC`. At most 8, the guard limit of
    /// one send, and at most `--msg-size`.
    #[arg(long, default_value_t = 1, requires = "registered_region")]
    region_parts: usize,

    /// Restrict the whole process to these logical CPUs, e.g. `0-7,16-23` or
    /// `12,13,14,15` (the "taskset the task" model). When set, the process
    /// affinity mask is applied before launch and ringline's per-worker core
    /// pinning is disabled (so it doesn't pin to cores outside the mask).
    /// Pass `--workers N` to match the number of physical cores in the list.
    #[arg(long)]
    cpu_list: Option<String>,

    /// What the server answers each request with. `segcache` ignores
    /// `--echo-mode`.
    #[arg(long, value_enum, default_value_t = Protocol::Echo)]
    protocol: Protocol,

    /// (segcache) Number of keys pre-populated in the cache. Each request
    /// reads one, chosen per connection by an LCG over all of them.
    #[arg(long, default_value_t = 16384)]
    cache_keys: u64,

    /// (segcache, ringline) Value size in bytes at or above which each value
    /// is sent from segment memory under a send guard, one send per request.
    /// Smaller values are copied, up to one send-pool slot of them per send.
    /// The default keeps every size up to 8 KiB on the copy path. Guarded
    /// values stay zero-copy where the kernel reports copying them, as on
    /// loopback and on some NIC connections, unless
    /// `--zc-copied-fallback on` is given.
    #[arg(long, default_value_t = 16384)]
    zc_threshold: usize,

    /// (ringline) Whether a connection whose zero-copy send the kernel reported
    /// copying, as every loopback send and some NIC sends are, falls back to
    /// copy sends (`ConfigBuilder::zero_copy_copied_fallback`). `on` falls
    /// back, `off` keeps sending zero-copy. `auto` is off with
    /// `--protocol segcache`, or for the echo server with
    /// `--tls-send-zc-threshold` above 0; on otherwise, including with
    /// `--registered-region` and the proxy.
    #[arg(long, value_enum, default_value_t = CopiedFallback::Auto)]
    zc_copied_fallback: CopiedFallback,
}

/// The ringline send-pool slot size for a plaintext server: `msg_size` rounded
/// up to a power of two, at least 4 KiB.
fn plaintext_send_slot(msg_size: usize) -> usize {
    msg_size.next_power_of_two().max(4096)
}

/// Parse a cpu-list spec (`0-7,16-23` / `12,13,14,15`) into logical CPU ids.
fn parse_cpu_list(spec: &str) -> Vec<usize> {
    let mut cpus = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: usize = lo.trim().parse().expect("invalid cpu-list range start");
            let hi: usize = hi.trim().parse().expect("invalid cpu-list range end");
            cpus.extend(lo..=hi);
        } else {
            cpus.push(part.parse().expect("invalid cpu-list entry"));
        }
    }
    cpus
}

/// Pin the current process to `cpus` via `sched_setaffinity` (taskset-equivalent,
/// in-process). Worker threads spawned afterwards inherit this mask.
#[cfg(target_os = "linux")]
fn apply_cpu_affinity(cpus: &[usize]) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for &c in cpus {
            libc::CPU_SET(c, &mut set);
        }
        let ret = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if ret != 0 {
            panic!(
                "sched_setaffinity({cpus:?}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Process CPU affinity is not supported on this platform (no-op).
#[cfg(not(target_os = "linux"))]
fn apply_cpu_affinity(_cpus: &[usize]) {
    eprintln!("bench-server: --cpu-list ignored (CPU affinity unsupported on this platform)");
}

/// Print ringline's runtime counters, and write them to `path` if one was
/// given. Called after the shutdown signal so the numbers cover the whole run.
fn dump_runtime_metrics(path: Option<&std::path::Path>) {
    ringline_bench::runtime_metrics::print_summary();
    if let Some(path) = path {
        match ringline_bench::runtime_metrics::dump_to(path) {
            Ok(()) => eprintln!("bench-server: wrote runtime metrics to {}", path.display()),
            // Loud: an arm whose counters did not land cannot be explained
            // later, and a silently missing file looks like a healthy run.
            Err(e) => eprintln!(
                "bench-server: FAILED to write runtime metrics to {}: {e}",
                path.display()
            ),
        }
    }
}

/// The backend this binary was compiled against, as a word.
const RINGLINE_BACKEND: &str = if cfg!(has_io_uring) {
    "io_uring"
} else if cfg!(uring_engine_only) {
    "portable-io_uring"
} else {
    "mio"
};

/// Whether `--registered-region` runs on this build: both io_uring builds
/// (the io_uring driver, and the portable driver on io_uring) register
/// regions and send from them; mio refuses the mode.
const REGION_BACKEND: bool = cfg!(any(has_io_uring, uring_engine_only));

/// Prints ringline's log lines at `info` and above to stderr, so a run's
/// log shows what each worker reports at startup (for example the registered
/// send pool's line).
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "bench-server: {} {}: {}",
                record.level(),
                record.target(),
                record.args()
            );
        }
    }
    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn main() {
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    let args = Args::parse();

    if args.print_backend {
        println!("{RINGLINE_BACKEND}");
        return;
    }

    // Apply process CPU affinity before launch so worker threads inherit it.
    // Disables ringline's own per-worker pinning (see run_ringline) to avoid
    // pinning workers to cores outside the requested mask.
    let pin_to_core = match &args.cpu_list {
        Some(spec) => {
            let cpus = parse_cpu_list(spec);
            assert!(!cpus.is_empty(), "--cpu-list parsed to an empty set");
            apply_cpu_affinity(&cpus);
            eprintln!("bench-server: pinned process to CPUs {cpus:?}");
            false
        }
        None => true,
    };

    let workers = if args.workers == 0 {
        ringline::physical_core_count()
    } else {
        args.workers
    };

    // `--print-backend` is the only path that may omit it, and that returned
    // above.
    let runtime = args.runtime.expect("--runtime is required");
    let runtime_name = match runtime {
        Runtime::Ringline => "ringline",
    };

    eprintln!(
        "bench-server: {} runtime, {} workers, listening on {}",
        runtime_name, workers, args.addr,
    );

    let segcache = args.protocol == Protocol::Segcache;
    if segcache {
        if args.proxy_backend.is_some() || args.tls {
            eprintln!("bench-server: --protocol segcache runs without --proxy-backend or --tls");
            std::process::exit(2);
        }
        ringline_bench::servers::segcache::install(
            args.cache_keys,
            args.msg_size,
            args.zc_threshold,
            plaintext_send_slot(args.msg_size),
        );
    }

    match runtime {
        Runtime::Ringline if args.proxy_backend.is_some() => run_ringline_proxy(ProxyCfg {
            addr: args.addr,
            workers,
            msg_size: args.msg_size,
            backend: args.proxy_backend.expect("checked"),
            conn_chunk_size: args.conn_chunk_size,
            pin_to_core,
            prefault_buffers: args.prefault_buffers,
            api: args.proxy_api,
            metrics_out: args.metrics_out.clone(),
            zc_copied_fallback: args.zc_copied_fallback.resolve(true),
        }),
        Runtime::Ringline if segcache => run_ringline_segcache(SegcacheCfg {
            addr: args.addr,
            workers,
            msg_size: args.msg_size,
            metrics_out: args.metrics_out.clone(),
            conn_chunk_size: args.conn_chunk_size,
            pin_to_core,
            prefault_buffers: args.prefault_buffers,
            defer_recv_arm: args.defer_recv_arm,
            tick_timeout_us: args.tick_timeout_us,
            zc_copied_fallback: args.zc_copied_fallback.resolve(false),
        }),
        Runtime::Ringline => run_ringline(EchoCfg {
            addr: args.addr,
            workers,
            msg_size: args.msg_size,
            metrics_out: args.metrics_out.clone(),
            prefault_buffers: args.prefault_buffers,
            defer_recv_arm: args.defer_recv_arm,
            iowq_max_workers: args.iowq_max_workers,
            echo_mode: args.echo_mode.unwrap_or_else(|| {
                // No default: a spec must name the loop it measures.
                eprintln!("bench-server: --runtime ringline needs --echo-mode");
                std::process::exit(2);
            }),
            conn_chunk_size: args.conn_chunk_size,
            pin_to_core,
            accept_mode: args.accept_mode,
            tls: args.tls,
            tls_send_zc_threshold: args.tls_send_zc_threshold,
            tls_send_zc_registered: args.tls_send_zc_registered == OnOff::On,
            tls_send_zc_pool_huge: args.tls_send_zc_pool_pages == RegionPages::Huge,
            send_pool_slots: args.send_pool_slots,
            send_slab_slots: args.send_slab_slots,
            tick_timeout_us: args.tick_timeout_us,
            service_time_us: args.service_time_us,
            admit_limit_ms: args.admit_limit_ms,
            settle_limit_ms: args.settle_limit_ms,
            sqpoll: args.sqpoll.then_some(SqpollArgs {
                idle_ms: args.sqpoll_idle_ms,
                cpu: args.sqpoll_cpu,
            }),
            region: args.registered_region.then_some(RegionArgs {
                pages: args.region_pages,
                parts: args.region_parts,
            }),
            zc_copied_fallback: args
                .zc_copied_fallback
                .resolve(args.tls_send_zc_threshold == 0),
        }),
    }
}

/// One-way proxy: forward every accepted connection's stream to a fresh
/// connection to `backend` with `forward_to_conn`, which exists on both
/// backends.
#[allow(clippy::manual_async_fn)]
fn run_ringline_proxy(cfg: ProxyCfg) {
    let ProxyCfg {
        addr,
        workers,
        msg_size,
        backend,
        conn_chunk_size,
        pin_to_core,
        prefault_buffers,
        api,
        metrics_out,
        zc_copied_fallback,
    } = cfg;
    use ringline::{AsyncEventHandler, Connection, RinglineBuilder};

    /// Forward for the life of the connection: the caller asks for a byte
    /// count, and a proxy does not know one, so ask for more than any run will
    /// carry and let the peer's FIN end it (both APIs resolve short on FIN).
    const UNTIL_EOF: usize = usize::MAX / 2;

    static BACKEND: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();
    let _ = BACKEND.set(backend);

    /// `forward_to_conn` with a ringline connection as the sink — the form
    /// both backends have. The connect is the runtime's, so it costs one
    /// async round trip instead of a blocking syscall on the worker.
    struct ConnProxy;
    impl AsyncEventHandler for ConnProxy {
        fn on_accept(
            &self,
            mut conn: Connection,
        ) -> impl std::future::Future<Output = ()> + 'static {
            async move {
                let addr = *BACKEND.get().expect("backend set before launch");
                let sink = match ringline::connect(addr).await {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("proxy: backend connect failed: {e}");
                        return;
                    }
                };
                // The sink is presented as its write half: holding it is the
                // permission to write, and the borrow keeps anything else from
                // sending to that socket while the forward runs.
                // A `Connection` already owns both halves, so the write half is
                // taken by splitting rather than claimed from a shared handle.
                let (mut sink_tx, _sink_rx) = sink.split();
                if let Err(e) = conn.forward_to_conn(&mut sink_tx, UNTIL_EOF).await {
                    eprintln!("proxy: forward failed: {e}");
                }
            }
        }
        fn create_for_worker(_id: usize) -> Self {
            ConnProxy
        }
    }

    let config = ConfigBuilder::new()
        .workers(workers)
        .pin_to_core(pin_to_core)
        .sq_entries(256)
        .prefault_buffers(prefault_buffers)
        .send_pool(512, msg_size.next_power_of_two().max(4096) as u32)
        .conn_chunk_size(conn_chunk_size)
        .zero_copy_copied_fallback(zc_copied_fallback)
        .build()
        .expect("valid config");

    let builder = RinglineBuilder::new(config).bind(addr);
    let (shutdown, handles) = match api {
        ProxyApi::Conn => builder.launch::<ConnProxy>(),
    }
    .expect("failed to launch ringline proxy");
    let api_name = match api {
        ProxyApi::Conn => "forward_to_conn",
    };
    // Installed before the ready line, so a signal sent after it shuts the
    // server down instead of ending the process.
    ringline::signal::install();
    eprintln!(
        "bench-server: ready (backend={RINGLINE_BACKEND}, proxy -> {backend}, api={api_name}, zc_copied_fallback={zc_copied_fallback})"
    );
    shutdown.wait_on_signal();
    dump_runtime_metrics(metrics_out.as_deref());
    for h in handles {
        h.join().ok();
    }
}

/// What the segcache arm takes from the command line.
struct SegcacheCfg {
    addr: SocketAddr,
    workers: usize,
    msg_size: usize,
    metrics_out: Option<std::path::PathBuf>,
    conn_chunk_size: usize,
    pin_to_core: bool,
    prefault_buffers: bool,
    defer_recv_arm: bool,
    tick_timeout_us: u64,
    zc_copied_fallback: bool,
}

/// `--protocol segcache` on ringline. The config sets the same send pool,
/// `sq_entries`, pinning, prefault, `defer_recv_arm`, chunk size and tick as
/// the plaintext echo arm. `--echo-mode`, `--accept-mode`,
/// `--iowq-max-workers` and `--service-time-us` are not applied.
fn run_ringline_segcache(cfg: SegcacheCfg) {
    use ringline::RinglineBuilder;
    use ringline_bench::servers::segcache;
    let config = ConfigBuilder::new()
        .workers(cfg.workers)
        .pin_to_core(cfg.pin_to_core)
        .sq_entries(256)
        .prefault_buffers(cfg.prefault_buffers)
        .defer_recv_arm(cfg.defer_recv_arm)
        .send_pool(512, plaintext_send_slot(cfg.msg_size) as u32)
        .conn_chunk_size(cfg.conn_chunk_size)
        .tick_timeout_us(cfg.tick_timeout_us)
        // `--zc-copied-fallback auto` is off here: the guard sends from
        // segment memory are what this arm measures, so they stay zero-copy
        // where the kernel reports copying them (as on loopback, and on some
        // NIC connections) instead of falling back to copy sends (#842).
        .zero_copy_copied_fallback(cfg.zc_copied_fallback)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind(cfg.addr)
        .launch::<segcache::SegcacheHandler>()
        .expect("failed to launch ringline server");
    // Installed before the ready line, so a signal sent after it shuts the
    // server down instead of ending the process.
    ringline::signal::install();
    eprintln!(
        "bench-server: ready (backend={RINGLINE_BACKEND}, protocol=segcache, zc_copied_fallback={})",
        cfg.zc_copied_fallback
    );
    shutdown.wait_on_signal();
    dump_runtime_metrics(cfg.metrics_out.as_deref());
    segcache::print_summary();
    for h in handles {
        h.join().ok();
    }
}

#[allow(clippy::manual_async_fn)]
fn run_ringline(cfg: EchoCfg) {
    let EchoCfg {
        addr,
        workers,
        msg_size,
        metrics_out,
        echo_mode,
        conn_chunk_size,
        pin_to_core,
        prefault_buffers,
        defer_recv_arm,
        iowq_max_workers,
        accept_mode,
        tls,
        tls_send_zc_threshold,
        tls_send_zc_registered,
        tls_send_zc_pool_huge,
        send_pool_slots,
        send_slab_slots,
        tick_timeout_us,
        service_time_us,
        admit_limit_ms,
        settle_limit_ms,
        sqpoll,
        region,
        zc_copied_fallback,
    } = cfg;
    if let Some(r) = region {
        let refuse = |why: &str| {
            eprintln!("bench-server: --registered-region {why}");
            std::process::exit(2);
        };
        if echo_mode != EchoMode::Copy {
            refuse("needs --echo-mode copy");
        }
        if tls {
            refuse("cannot be combined with --tls");
        }
        if !REGION_BACKEND {
            refuse("needs the io_uring backend or a ringline_uring_backend build");
        }
        // A send takes at most 8 guards (ringline's `MAX_GUARDS`).
        if r.parts == 0 || r.parts > 8 || r.parts > msg_size {
            refuse("needs --region-parts between 1 and 8, and at most --msg-size");
        }
    }
    use ringline::ParseResult;
    use ringline::{AsyncEventHandler, RinglineBuilder};

    // `copy`: copy the received bytes into a send.
    struct EchoHandler;
    impl AsyncEventHandler for EchoHandler {
        fn on_accept(&self, conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
            async move { copy_echo_loop(conn).await }
        }
        fn create_for_worker(_id: usize) -> Self {
            EchoHandler
        }
    }

    /// Replies the `copy` and `forward` arms' first send refused for
    /// capacity: with `Other`, when the send pool, or for a forward the send
    /// slab, had no room (or a bounded send on the connection was waiting),
    /// or with `InvalidInput`, when the reply needs more send-pool slots than
    /// the pool has. Each was resent with `send_admitted`, which waits for
    /// pool capacity and sends a reply larger than the pool in pieces. On a
    /// TLS connection a pool of one or two slots is too small for one piece;
    /// that resend fails and is counted in [`ECHO_SEND_FAILED`]. A nonzero
    /// count means some replies waited for capacity and went out as copy
    /// sends, so the run did not measure only the send call it names. Printed
    /// at shutdown.
    static ECHO_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// Replies the `copy` and `forward` arms' first send failed for any other
    /// reason, usually that the peer has gone (`BrokenPipe`, `NotConnected`),
    /// plus resends of refused replies that failed. The connection's task
    /// ends on each. Printed at shutdown.
    static ECHO_SEND_FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Handles the error of a reply sent from inside a `with_data` closure.
    /// A refusal for capacity (`Other`, or `InvalidInput` for a reply larger
    /// than the send pool) copies `data` into `resend`, to be sent once the
    /// closure has returned, counts it in [`ECHO_REFUSED`] and returns true;
    /// any other error is counted in [`ECHO_SEND_FAILED`] and returns false.
    fn keep_refused(e: std::io::Error, data: &[u8], resend: &mut Vec<u8>, what: &str) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if matches!(
            e.kind(),
            std::io::ErrorKind::Other | std::io::ErrorKind::InvalidInput
        ) {
            ECHO_REFUSED.fetch_add(1, Relaxed);
            resend.extend_from_slice(data);
            true
        } else {
            ECHO_SEND_FAILED.fetch_add(1, Relaxed);
            eprintln!("echo: {what} failed: {e}");
            false
        }
    }

    /// Sends the reply [`keep_refused`] kept, waiting for send-pool capacity.
    /// Returns false when it could not be sent. A peer that closes with a FIN
    /// while the task waits here is noticed only once capacity frees and the
    /// send runs; a reset ends the wait at once.
    async fn resend_refused(tx: &mut ringline::SendHalf, resend: &mut Vec<u8>) -> bool {
        if resend.is_empty() {
            return true;
        }
        let admitted = tx.send_admitted(resend).await;
        resend.clear();
        match admitted {
            Ok(sent) => {
                drop(sent);
                true
            }
            Err(e) => {
                ECHO_SEND_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                eprintln!("echo: resend of a refused reply failed: {e}");
                false
            }
        }
    }

    /// `with_data` + `send`: the bytes are copied into a send, and the
    /// `SendCompletion` is dropped. A send refused for capacity is resent
    /// after the closure returns ([`ECHO_REFUSED`]).
    async fn copy_echo_loop(conn: Connection) {
        let (mut tx, mut rx) = conn.split();
        let mut resend = Vec::new();
        loop {
            let mut failed = false;
            let n = rx
                .with_data(|data| {
                    burn_for(data.len());
                    if let Err(e) = tx.send(data) {
                        failed = !keep_refused(e, data, &mut resend, "send");
                    }
                    ParseResult::Consumed(data.len())
                })
                .await;
            if n == 0 || failed || !resend_refused(&mut tx, &mut resend).await {
                break;
            }
        }
    }

    /// `with_data` + `forward_recv_buf` — what a protocol server's read loop
    /// looks like. A forward refused for capacity is resent as a copy after
    /// the closure returns ([`ECHO_REFUSED`]).
    async fn forward_echo_loop(conn: Connection) {
        // The send happens inside the recv closure, so the two halves have to
        // be separately borrowable.
        let (mut tx, mut rx) = conn.split();
        let mut resend = Vec::new();
        loop {
            let mut failed = false;
            let n = rx
                .with_data(|data| {
                    // Before the response: a real server parses, works, replies.
                    burn_for(data.len());
                    if let Err(e) = tx.forward_recv_buf(data) {
                        failed = !keep_refused(e, data, &mut resend, "forward_recv_buf");
                    }
                    ParseResult::Consumed(data.len())
                })
                .await;
            if n == 0 || failed || !resend_refused(&mut tx, &mut resend).await {
                break;
            }
        }
    }

    struct ForwardEchoHandler;
    impl AsyncEventHandler for ForwardEchoHandler {
        fn on_accept(&self, conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
            async move { forward_echo_loop(conn).await }
        }
        fn create_for_worker(_id: usize) -> Self {
            ForwardEchoHandler
        }
    }

    /// `--admit-limit-ms` and `--settle-limit-ms`. Statics because the
    /// handlers are unit structs constructed per worker.
    static ADMIT_LIMIT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static SETTLE_LIMIT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    /// Replies a `bytes-*` arm could not send, and connections
    /// `bytes-admitted-timeout` closed at each limit. Printed at shutdown: a
    /// nonzero count means some replies were refused or connections closed,
    /// so the run did not measure only the send call.
    static BYTES_SEND_FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static ADMIT_TIMEOUTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static SETTLE_TIMEOUTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    const BYTES_NOWAIT: u8 = 0;
    const BYTES_ADMITTED: u8 = 1;
    const BYTES_ADMITTED_TIMEOUT: u8 = 2;
    const BYTES_ADMITTED_AWAIT: u8 = 3;

    /// The `bytes-*` arms. `with_bytes` hands the closure a `Bytes` view of
    /// the received data, which is kept and sent after the closure returns,
    /// so `send_admitted` can be awaited. The send call is chosen at compile
    /// time (`MODE`), so no arm pays for a branch the others do not.
    async fn bytes_echo_loop<const MODE: u8>(conn: Connection) {
        use std::sync::atomic::Ordering::Relaxed;
        let (mut tx, mut rx) = conn.split();
        let admit_limit = std::time::Duration::from_millis(ADMIT_LIMIT_MS.load(Relaxed));
        let settle_limit = std::time::Duration::from_millis(SETTLE_LIMIT_MS.load(Relaxed));
        loop {
            let mut got = None;
            let n = rx
                .with_bytes(|data| {
                    let len = data.len();
                    got = Some(data);
                    ParseResult::Consumed(len)
                })
                .await;
            let Some(data) = got.filter(|_| n > 0) else {
                break;
            };
            burn_for(data.len());
            match MODE {
                BYTES_NOWAIT => {
                    if let Err(e) = tx.send(&data) {
                        BYTES_SEND_FAILED.fetch_add(1, Relaxed);
                        eprintln!("echo: send failed: {e}");
                        break;
                    }
                }
                BYTES_ADMITTED => match tx.send_admitted(&data).await {
                    Ok(sent) => drop(sent),
                    Err(e) => {
                        BYTES_SEND_FAILED.fetch_add(1, Relaxed);
                        eprintln!("echo: send_admitted failed: {e}");
                        break;
                    }
                },
                BYTES_ADMITTED_AWAIT => {
                    let settled = match tx.send_admitted(&data).await {
                        Ok(sent) => sent.await,
                        Err(e) => Err(e),
                    };
                    if let Err(e) = settled {
                        BYTES_SEND_FAILED.fetch_add(1, Relaxed);
                        eprintln!("echo: send failed: {e}");
                        break;
                    }
                }
                _ => {
                    let sent = match ringline::timeout(admit_limit, tx.send_admitted(&data)).await {
                        Ok(Ok(sent)) => sent,
                        Ok(Err(e)) => {
                            BYTES_SEND_FAILED.fetch_add(1, Relaxed);
                            eprintln!("echo: send_admitted failed: {e}");
                            break;
                        }
                        Err(_elapsed) => {
                            ADMIT_TIMEOUTS.fetch_add(1, Relaxed);
                            tx.close();
                            break;
                        }
                    };
                    match ringline::timeout(settle_limit, sent).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            BYTES_SEND_FAILED.fetch_add(1, Relaxed);
                            eprintln!("echo: send failed: {e}");
                            break;
                        }
                        Err(_elapsed) => {
                            SETTLE_TIMEOUTS.fetch_add(1, Relaxed);
                            tx.close();
                            break;
                        }
                    }
                }
            }
        }
    }

    struct BytesEchoHandler<const MODE: u8>;
    impl<const MODE: u8> AsyncEventHandler for BytesEchoHandler<MODE> {
        fn on_accept(&self, conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
            async move { bytes_echo_loop::<MODE>(conn).await }
        }
        fn create_for_worker(_id: usize) -> Self {
            BytesEchoHandler
        }
    }

    ADMIT_LIMIT_MS.store(admit_limit_ms, std::sync::atomic::Ordering::Relaxed);
    SETTLE_LIMIT_MS.store(settle_limit_ms, std::sync::atomic::Ordering::Relaxed);

    // Simulated work is charged per request, so the handler needs the request
    // size as well as the duration.
    SERVICE_NS.store(
        service_time_us.saturating_mul(1_000),
        std::sync::atomic::Ordering::Relaxed,
    );
    SERVICE_MSG_SIZE.store(msg_size as u64, std::sync::atomic::Ordering::Relaxed);

    let staged = ConfigBuilder::new()
        .workers(workers)
        // When --cpu-list set a process affinity mask, leave the OS to schedule
        // workers within it; otherwise pin each worker to its own core (0..N).
        .pin_to_core(pin_to_core)
        .sq_entries(256)
        .cq_entries(4096)
        .prefault_buffers(prefault_buffers)
        .defer_recv_arm(defer_recv_arm)
        // With --tls the slot must hold one whole TLS record (16413 bytes at
        // the default fragment size), which the unbuffered engine requires.
        .send_pool(
            send_pool_slots,
            msg_size
                .next_power_of_two()
                .max(if tls { 16448 } else { 4096 }) as u32,
        )
        .send_slab_slots(send_slab_slots)
        .conn_chunk_size(conn_chunk_size)
        .accept_mode(accept_mode.into())
        .tls_send_zc_threshold(tls_send_zc_threshold)
        .tls_send_zc_registered(tls_send_zc_registered)
        .tls_send_zc_pool_huge_pages(tls_send_zc_pool_huge)
        // `--zc-copied-fallback auto` is off with `--tls-send-zc-threshold`
        // above 0, which measures zero-copy TLS runs, and on otherwise
        // (#842).
        .zero_copy_copied_fallback(zc_copied_fallback)
        .tick_timeout_us(tick_timeout_us);
    let staged = match iowq_max_workers {
        Some(n) => staged.iowq_max_workers(n),
        None => staged,
    };
    let staged = if tls {
        staged.tls(self_signed_server_config())
    } else {
        staged
    };
    let staged = match sqpoll {
        Some(sq) => {
            let staged = staged.sqpoll(true);
            let staged = match sq.idle_ms {
                Some(ms) => staged.sqpoll_idle_ms(ms),
                None => staged,
            };
            match sq.cpu {
                Some(cpu) => staged.sqpoll_cpu(cpu),
                None => staged,
            }
        }
        None => staged,
    };
    let config = staged.build().expect("valid config");

    let builder = RinglineBuilder::new(config).bind(addr);
    let (shutdown, handles) = match echo_mode {
        EchoMode::Copy if region.is_some() => builder.launch::<region_echo::RegionEchoHandler>(),
        EchoMode::Forward => builder.launch::<ForwardEchoHandler>(),
        EchoMode::Copy => builder.launch::<EchoHandler>(),
        EchoMode::BytesNowait => builder.launch::<BytesEchoHandler<BYTES_NOWAIT>>(),
        EchoMode::BytesAdmitted => builder.launch::<BytesEchoHandler<BYTES_ADMITTED>>(),
        EchoMode::BytesAdmittedAwait => builder.launch::<BytesEchoHandler<BYTES_ADMITTED_AWAIT>>(),
        EchoMode::BytesAdmittedTimeout => {
            builder.launch::<BytesEchoHandler<BYTES_ADMITTED_TIMEOUT>>()
        }
    }
    .expect("failed to launch ringline server");

    // The address the listener bound, which differs from `--addr` when it
    // names port 0.
    if let Some(bound) = shutdown.bound_addr() {
        eprintln!("bench-server: bound {bound}");
    }
    if let Some(r) = region {
        region_echo::register(&shutdown, msg_size, r);
    }

    let mode = match echo_mode {
        EchoMode::Copy if region.is_some() => "copy (registered-region replies)",
        EchoMode::Copy => "copy",
        EchoMode::Forward => "forward",
        EchoMode::BytesNowait => "bytes-nowait",
        EchoMode::BytesAdmitted => "bytes-admitted",
        EchoMode::BytesAdmittedAwait => "bytes-admitted-await",
        EchoMode::BytesAdmittedTimeout => "bytes-admitted-timeout",
    };
    // Installed before the ready line, so a signal sent after it shuts the
    // server down instead of ending the process.
    ringline::signal::install();
    eprintln!(
        "bench-server: ready (backend={RINGLINE_BACKEND}, echo_mode={mode}, sqpoll={}, service_time={service_time_us}us/req, zc_copied_fallback={zc_copied_fallback})",
        sqpoll.is_some()
    );

    // Block until SIGINT/SIGTERM, then trigger graceful shutdown so each
    // worker's event loop runs its shutdown path — including the
    // `[ringline diag]`/`[ringline stall]` counter dump. (A SIGKILL at
    // teardown skips that, hiding the server-side loop diagnostics.)
    shutdown.wait_on_signal();
    dump_runtime_metrics(metrics_out.as_deref());
    if region.is_some() {
        region_echo::print_summary();
    } else if matches!(echo_mode, EchoMode::Copy | EchoMode::Forward) {
        use std::sync::atomic::Ordering::Relaxed;
        eprintln!(
            "bench-server: echo_refused={} echo_send_failed={}",
            ECHO_REFUSED.load(Relaxed),
            ECHO_SEND_FAILED.load(Relaxed)
        );
    }
    if matches!(
        echo_mode,
        EchoMode::BytesNowait
            | EchoMode::BytesAdmitted
            | EchoMode::BytesAdmittedAwait
            | EchoMode::BytesAdmittedTimeout
    ) {
        use std::sync::atomic::Ordering::Relaxed;
        eprintln!(
            "bench-server: bytes_send_failed={} admit_timeouts={} settle_timeouts={}",
            BYTES_SEND_FAILED.load(Relaxed),
            ADMIT_TIMEOUTS.load(Relaxed),
            SETTLE_TIMEOUTS.load(Relaxed)
        );
    }

    for h in handles {
        h.join().ok();
    }
}

/// `--registered-region`: replies sent as guard parts from one registered
/// buffer, so that with fixed-buffer sends enabled each reply names the
/// region's buffer instead of having its pages pinned per send.
mod region_echo {
    use super::{RegionArgs, RegionPages};
    use ringline::{
        AsyncEventHandler, Connection, GuardBox, MemoryRegion, ParseResult, RegionId, SendGuard,
        SendPart,
    };
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use std::time::Duration;

    /// The registered buffer. Set once, after launch, by [`register`];
    /// connections accepted before then wait for it.
    struct Reply {
        base: usize,
        msg_size: usize,
        parts: usize,
        id: RegionId,
    }

    static REPLY: OnceLock<Reply> = OnceLock::new();
    static REPLIES: AtomicU64 = AtomicU64::new(0);
    static BYTES: AtomicU64 = AtomicU64::new(0);
    static SEND_FAILED: AtomicU64 = AtomicU64::new(0);

    /// One part of a reply: `len` bytes at `ptr`, inside region `id`.
    struct Part {
        ptr: usize,
        len: usize,
        id: RegionId,
    }

    impl SendGuard for Part {
        fn as_bytes(&self) -> &[u8] {
            // SAFETY: the mapping is never unmapped, and is written only
            // before it is registered.
            unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
        }
        fn region(&self) -> RegionId {
            self.id
        }
    }

    /// Map, fill and register the reply buffer, and print the fixed-buffer
    /// send probe's results for the process and for the region. Exits the
    /// process when the registration fails.
    pub(super) fn register(runtime: &ringline::Runtime, msg_size: usize, args: RegionArgs) {
        const HUGE: usize = 2 << 20;
        let len = match args.pages {
            RegionPages::Huge => msg_size.div_ceil(HUGE) * HUGE,
            RegionPages::Base => msg_size.div_ceil(4096) * 4096,
        };
        let base = map(len, args.pages);
        // SAFETY: a fresh private mapping of `len` bytes, never unmapped.
        let region = unsafe { MemoryRegion::new(base, len) };
        let id = match runtime.register_region(region) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("bench-server: register_region failed: {e}");
                std::process::exit(1);
            }
        };
        eprintln!(
            "bench-server: registered region {id:?}: {len} bytes, pages={}, parts={}",
            match args.pages {
                RegionPages::Huge => "huge",
                RegionPages::Base => "base",
            },
            args.parts,
        );
        eprintln!(
            "bench-server: fixed_buffer_sends={:?} region_fixed_buffer_sends={:?}",
            runtime.fixed_buffer_sends(),
            runtime.region_fixed_buffer_sends(id),
        );
        let reply = Reply {
            base: base as usize,
            msg_size,
            parts: args.parts,
            id,
        };
        if REPLY.set(reply).is_err() {
            unreachable!("registered once");
        }
    }

    /// An anonymous mapping of `len` bytes, advised for `pages` before it is
    /// first touched, then filled with a pattern.
    fn map(len: usize, pages: RegionPages) -> *mut u8 {
        const HUGE: usize = 2 << 20;
        // Map one extra huge page so the region can start on a 2 MiB
        // boundary, where a transparent huge page can back it.
        let extra = match pages {
            RegionPages::Huge => HUGE,
            RegionPages::Base => 0,
        };
        // SAFETY: a new private anonymous mapping, checked below.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len + extra,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            eprintln!(
                "bench-server: mmap of {len} bytes failed: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        let base = (raw as usize).next_multiple_of(if extra > 0 { HUGE } else { 1 }) as *mut u8;
        #[cfg(target_os = "linux")]
        {
            let advice = match pages {
                RegionPages::Huge => libc::MADV_HUGEPAGE,
                RegionPages::Base => libc::MADV_NOHUGEPAGE,
            };
            // SAFETY: inside the mapping made above.
            if unsafe { libc::madvise(base.cast(), len, advice) } != 0 {
                eprintln!(
                    "bench-server: madvise failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        // SAFETY: `len` bytes from `base` lie inside the mapping.
        let bytes = unsafe { std::slice::from_raw_parts_mut(base, len) };
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        base
    }

    /// Print the reply counters, the fixed-buffer send counter and the
    /// process's CPU time per GB sent, all over the whole run.
    pub(super) fn print_summary() {
        let bytes = BYTES.load(Relaxed);
        let fixed = ringline::metrics::RING
            .value(ringline::metrics::ring::SEND_FIXED_BUFFER)
            .unwrap_or(0);
        let cpu_ns = ringline_bench::stats::process_cpu_time_ns();
        let cpu_ns_per_gb = if bytes == 0 {
            0.0
        } else {
            cpu_ns as f64 * 1e9 / bytes as f64
        };
        eprintln!(
            "bench-server: region_replies={} region_bytes={bytes} region_send_failed={} \
             send_fixed_buffer={fixed} process_cpu_ns={cpu_ns} cpu_ns_per_gb={cpu_ns_per_gb:.0}",
            REPLIES.load(Relaxed),
            SEND_FAILED.load(Relaxed),
        );
    }

    pub(super) struct RegionEchoHandler;

    impl AsyncEventHandler for RegionEchoHandler {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
            async move { echo_loop(conn).await }
        }
        fn create_for_worker(_id: usize) -> Self {
            RegionEchoHandler
        }
    }

    /// The parts of one reply.
    fn reply_parts(r: &Reply) -> Vec<SendPart<'static>> {
        let each = r.msg_size / r.parts;
        (0..r.parts)
            .map(|i| {
                let len = if i + 1 == r.parts {
                    r.msg_size - each * i
                } else {
                    each
                };
                SendPart::Guard(GuardBox::new(Part {
                    ptr: r.base + each * i,
                    len,
                    id: r.id,
                }))
            })
            .collect()
    }

    async fn echo_loop(conn: Connection) {
        let reply = loop {
            match REPLY.get() {
                Some(r) => break r,
                None => ringline::sleep(Duration::from_millis(1)).await,
            }
        };
        let (mut tx, mut rx) = conn.split();
        // Bytes received and not yet answered: a reply goes out for each
        // whole `msg_size` request.
        let mut owed = 0usize;
        // The last reply's completion, awaited when the send slab is full.
        let mut last: Option<ringline::SendCompletion> = None;
        loop {
            let n = rx.with_data(|data| ParseResult::Consumed(data.len())).await;
            if n == 0 {
                break;
            }
            owed += n;
            while owed >= reply.msg_size {
                owed -= reply.msg_size;
                if !send_reply(&mut tx, reply, &mut last).await {
                    return;
                }
            }
        }
    }

    /// Send one reply. A refusal for a full send slab (`Other`) waits for the
    /// previous reply to complete, or 50 us when none is held, and retries,
    /// up to 1,000 times. Returns false when the reply could not be sent.
    async fn send_reply(
        tx: &mut ringline::SendHalf,
        reply: &Reply,
        last: &mut Option<ringline::SendCompletion>,
    ) -> bool {
        for _ in 0..1000 {
            match tx.send_parts().submit_batch(reply_parts(reply)) {
                Ok((_, sent)) => {
                    *last = Some(sent);
                    REPLIES.fetch_add(1, Relaxed);
                    BYTES.fetch_add(reply.msg_size as u64, Relaxed);
                    return true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Other => match last.take() {
                    Some(prev) => {
                        let _ = prev.await;
                    }
                    None => ringline::sleep(Duration::from_micros(50)).await,
                },
                Err(e) => {
                    SEND_FAILED.fetch_add(1, Relaxed);
                    eprintln!("echo: region reply failed: {e}");
                    return false;
                }
            }
        }
        SEND_FAILED.fetch_add(1, Relaxed);
        eprintln!("echo: region reply refused 1000 times");
        false
    }
}

#[cfg(test)]
mod service_time_tests {
    use super::{SERVICE_MSG_SIZE, SERVICE_NS, burn_for, burn_ns};
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    /// The shortest of `tries` timings of `f`. A thread can be preempted
    /// mid-measurement, which only adds time, so the minimum is the timing to
    /// hold to an upper bound.
    fn fastest(tries: usize, mut f: impl FnMut()) -> std::time::Duration {
        (0..tries)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed()
            })
            .min()
            .expect("tries > 0")
    }

    /// One test rather than several, deliberately: `SERVICE_NS` and
    /// `SERVICE_MSG_SIZE` are process-global, and the test harness runs tests in
    /// parallel threads, so separate tests touching them would race each other
    /// and flake. A single test is single-threaded by construction.
    ///
    /// Lower bounds are measured once: `burn_ns` spins until the clock says it
    /// is done, so it cannot finish early. Upper bounds take the fastest of
    /// several runs, because preemption can stretch any single one.
    #[test]
    fn simulated_work_is_charged_per_request_not_per_buffer() {
        // Zero is free, and must not consult the clock at all.
        let took = fastest(20, || burn_ns(0));
        assert!(took.as_micros() < 50, "burn_ns(0) took {took:?}");

        // A requested duration is actually burned. Generous lower bound only:
        // the spin can overshoot (scheduling, clock granularity) but must never
        // undershoot, or every arm using it would silently model less work than
        // asked for -- the failure that makes a knob look inert.
        let t = Instant::now();
        burn_ns(2_000_000);
        let took = t.elapsed();
        assert!(
            took.as_micros() >= 2_000,
            "burn_ns(2ms) returned after {took:?}"
        );

        // Disabled by default: no service time set means no spin regardless of
        // how much data arrives.
        SERVICE_NS.store(0, Ordering::Relaxed);
        SERVICE_MSG_SIZE.store(64, Ordering::Relaxed);
        let took = fastest(20, || burn_for(64 * 100));
        assert!(
            took.as_micros() < 50,
            "burn_for with SERVICE_NS=0 took {took:?}"
        );

        // The point of the whole knob: a buffer holding several pipelined
        // requests is charged for EACH. If this were per-buffer instead,
        // simulated work would get cheaper the more the runtime coalesced --
        // exactly backwards, and it would quietly cancel the effect being
        // measured.
        //
        // Checked against the requested cost rather than against a measured
        // single request, whose own timing preemption can stretch.
        SERVICE_NS.store(200_000, Ordering::Relaxed); // 200us per request
        let t = Instant::now();
        burn_for(64 * 5); // five requests in one buffer
        let five = t.elapsed();
        assert!(
            five.as_micros() >= 5 * 200,
            "five requests in one buffer took {five:?}, less than 5 x 200us; \
             charging per buffer would take 200us"
        );

        // A short buffer still costs one request rather than zero, so a partial
        // read cannot be free.
        let t = Instant::now();
        burn_for(1);
        assert!(
            t.elapsed().as_micros() >= 150,
            "a sub-request buffer should still be charged once"
        );

        SERVICE_NS.store(0, Ordering::Relaxed);
    }
}
