#![allow(clippy::manual_async_fn, clippy::too_many_arguments)]
//! Does a packet capture make `IORING_SEND_ZC_REPORT_USAGE` report copies
//! on a NIC connection, and so flag connections under the #842 fallback
//! (RINGLINE-146)?
//!
//! Usage:
//!   zc_capture_probe sink ADDR [STATADDR]
//!   zc_capture_probe send TARGET CONNS SECS SIZE WINDOW [FALLBACK] [WARMUP] [SLOT] [RATE] [SLAB] [STATADDR] [HOLDCAP]
//!   zc_capture_probe raw TARGET SECS SIZE
//!
//! `sink`: accepts TCP connections on ADDR and reads and discards
//! everything, one thread per connection, until killed. With STATADDR
//! (RINGLINE-169) it also listens there and answers each connection with
//! the first line of its guest's `/proc/stat`, then closes it, so the sender
//! can read the receiving guest's CPU over the measured window.
//!
//! `send`: one ringline worker opens CONNS connections to TARGET and sends
//! SIZE-byte guard sends (`send_parts().guard(..)`) on each for SECS
//! seconds, at most WINDOW outstanding per connection. SIZE at or above the
//! default `send_zc_threshold` (4096) goes out zero-copy unless the
//! connection has been flagged. Each send records whether its guard was
//! dropped by the time `submit` returned: a gathered copy drops it there, a
//! zero-copy send holds it until its notification (the method of
//! `ringline/tests/zc_copied_fallback.rs`). The main thread prints a TICK
//! line every second with `ringline/pool` `send_zc_copied` (connections
//! flagged, process-wide) and the bytes sent; at the end each connection
//! prints a CONN line with its zero-copy and gathered send counts and when
//! its first gathered send happened.
//!
//! Three optional trailing arguments (RINGLINE-163), each defaulting to the
//! probe's old behaviour:
//!   FALLBACK  `on` (default) or `off`: `ConfigBuilder::zero_copy_copied_fallback`.
//!   WARMUP    seconds at the start of the run to leave out of the measured
//!             window. When 0 < WARMUP < SECS, the ticker snapshots the bytes
//!             sent, the process's CPU time (`CLOCK_PROCESS_CPUTIME_ID`) and
//!             the whole guest's `/proc/stat` cpu line at t=WARMUP and
//!             t=SECS, and prints one WINDOW line with the deltas
//!             (jiffies; `clk_tck` converts to seconds). Default 0: no
//!             WINDOW line.
//!   SLOT      send-pool slot size in bytes (`ConfigBuilder::send_pool`,
//!             1024 slots). Default 0: ringline's default pool. The flagged
//!             fallback gathers a guard send into one slot only when the
//!             slot can take the whole message.
//!
//! Three more (RINGLINE-169), each defaulting to the old behaviour:
//!   RATE      total target send rate in bytes/s over all connections
//!             (decimal). Default 0: unpaced. From 500 ms into the run
//!             (`PACE_FROM_NS`; RINGLINE-192 shortened it from 1 s; the first
//!             500 ms are unpaced so the fallback flags connections as it does
//!             unpaced), each submission takes
//!             SIZE bytes from a shared budget that refills at RATE and holds
//!             at most 10 ms of it, so a connection that fell behind cannot
//!             send a burst above the rate; a submission the budget cannot
//!             take waits for it with `ringline::sleep`. Several sleeps can
//!             end at one wake of the worker: each connection's task sleeps
//!             on its own timer, and timers that expire together fire in one
//!             pass, so `pace_wakes` counts sleeps, not worker wake-ups.
//!   SLAB      `ConfigBuilder::send_slab_slots`. Default 0: ringline's
//!             default (512).
//!   STATADDR  the sink's STATADDR, or `-` (default): the WINDOW line then
//!             also carries the receiving guest's `/proc/stat` deltas as
//!             `rstat_*` fields, or `rstat=none` when there is no STATADDR
//!             or a read failed.
//! One more (RINGLINE-192), defaulting to the old behaviour:
//!   HOLDCAP   `ConfigBuilder::zero_copy_hold_cap`: a number, `max`
//!             (`usize::MAX`, the cap off: a guard send is refused only when
//!             the slab is full) or 0 (default): ringline's default (16).
//! The WINDOW line also gives, over the window, `pace_wakes` (the pacing
//! sleeps the connections' tasks took: each is one timer the worker wakes
//! for), `idle_sleeps` (50 us sleeps taken with nothing in flight) and the
//! process's voluntary and involuntary context switches (`getrusage(2)`
//! `ru_nvcsw` / `ru_nivcsw`, all threads, the ticker's one sleep a second
//! included); each TICK line gives `held`, the guards held at that moment.
//! The WINDOW line also gives `peak_held_win`, the most guards held at once
//! from t=WARMUP to t=SECS, and `refused_win`, the guard sends refused in
//! that span (RINGLINE-192): the unpaced burst at the start lies before the
//! window and does not count in them. The whole-run values
//! stay in SUMMARY (`peak_held_guards`) and the CONN lines (`refused`).
//! The SUMMARY line also gives `pace_lost_ms`, the time by which the
//! sender fell behind the rate beyond the budget's cap (0 when it kept up),
//! and `peak_held_guards`, the most zero-copy guards
//! held at once in the process (a guard is held from its creation until
//! its notification, so this is the send slab entries held by guard sends).
//!
//! `raw`: no ringline. One blocking TCP connection to TARGET; SIZE-byte
//! `SEND_ZC` with `IORING_SEND_ZC_REPORT_USAGE`, one at a time, each waited
//! for until its notification. Prints a RAW line every second with the
//! notifications seen and how many reported `IORING_NOTIF_USAGE_ZC_COPIED`
//! (notifications of submissions that sent 0 bytes are not counted).
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use metriken::CounterGroupMetric;
use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, GuardBox, RegionId, RinglineBuilder, SendGuard,
};

struct Args {
    target: SocketAddr,
    conns: usize,
    secs: u64,
    window: usize,
    payload: Arc<Vec<u8>>,
}

static ARGS: OnceLock<Args> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();
static BYTES: AtomicU64 = AtomicU64::new(0);
static GATHERED: AtomicU64 = AtomicU64::new(0);
static ZEROCOPY: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
static HELD: AtomicU64 = AtomicU64::new(0);
static PEAK_HELD: AtomicU64 = AtomicU64::new(0);
/// The most guards held at once from t=WARMUP on (RINGLINE-192), and
/// whether the window has started (before that, `WIN_PEAK_HELD` is not
/// updated). Reset to the guards held at t=WARMUP by the ticker.
static WIN_PEAK_HELD: AtomicU64 = AtomicU64::new(0);
static IN_WINDOW: AtomicBool = AtomicBool::new(false);
/// Guard sends refused (submit returned `ErrorKind::Other`) from t=WARMUP
/// on; the whole run's count per connection is in the CONN lines.
static REFUSED_WIN: AtomicU64 = AtomicU64::new(0);
/// Pacing: send rate in bytes/s (0 = unpaced) and the time, in ns since
/// START, at which the shared budget next has room for a send.
static RATE: AtomicU64 = AtomicU64::new(0);
static PACE_NEXT_NS: AtomicU64 = AtomicU64::new(0);
/// Budget the pacing cap discarded: time the sender was not ready to send
/// for more than `PACE_BURST_NS`, so the rate fell behind by that much.
static PACE_LOST_NS: AtomicU64 = AtomicU64::new(0);
static STAT_ADDR: OnceLock<Option<SocketAddr>> = OnceLock::new();
/// Pacing sleeps taken (RINGLINE-192): each is one `ringline::sleep` the
/// worker wakes for, the pacer's own cost.
static PACE_WAKES: AtomicU64 = AtomicU64::new(0);
/// 50 us sleeps taken with nothing in flight (a refused submission).
static IDLE_SLEEPS: AtomicU64 = AtomicU64::new(0);
/// The most the pacing budget can hold: 10 ms at the target rate, so a
/// late wake-up does not lose rate; over a 13 s window it can add at most
/// 0.08% above RATE.
const PACE_BURST_NS: u64 = 10_000_000;
/// Pacing starts 500 ms into the run. Before that the run is unpaced, so
/// that with the fallback on every connection is flagged as in the unpaced
/// runs (the last zero-copy send of `on` came by 231 ms in RINGLINE-163 and
/// by 39 ms in RINGLINE-169) whatever the rate. RINGLINE-192 shortened it
/// from 1 s to shorten the burst held guards can build up in. WARMUP must
/// exceed it so the measured window is paced throughout.
const PACE_FROM_NS: u64 = 500_000_000;
static CONN_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct FlagGuard {
    bytes: Arc<Vec<u8>>,
    dropped: Arc<AtomicBool>,
}

impl SendGuard for FlagGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

impl FlagGuard {
    fn new(bytes: Arc<Vec<u8>>, dropped: Arc<AtomicBool>) -> Self {
        let held = HELD.fetch_add(1, Ordering::Relaxed) + 1;
        PEAK_HELD.fetch_max(held, Ordering::Relaxed);
        if IN_WINDOW.load(Ordering::Relaxed) {
            WIN_PEAK_HELD.fetch_max(held, Ordering::Relaxed);
        }
        FlagGuard { bytes, dropped }
    }
}

impl Drop for FlagGuard {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Ordering::Relaxed);
        self.dropped.store(true, Ordering::Release);
    }
}

/// How long the next SIZE-byte submission must wait for the pacing budget,
/// or `None` if it may go now. Only the worker thread calls it.
fn pace_wait(now_ns: u64) -> Option<Duration> {
    if RATE.load(Ordering::Relaxed) == 0 || now_ns < PACE_FROM_NS {
        return None;
    }
    let next = PACE_NEXT_NS
        .load(Ordering::Relaxed)
        .max(now_ns.saturating_sub(PACE_BURST_NS));
    (next > now_ns).then(|| Duration::from_nanos(next - now_ns))
}

/// Charge one submission of `size` bytes to the pacing budget.
fn pace_commit(now_ns: u64, size: u64) {
    let rate = RATE.load(Ordering::Relaxed);
    if rate == 0 || now_ns < PACE_FROM_NS {
        return;
    }
    let prev = PACE_NEXT_NS.load(Ordering::Relaxed);
    let floor = now_ns.saturating_sub(PACE_BURST_NS);
    if prev > 0 && floor > prev {
        PACE_LOST_NS.fetch_add(floor - prev, Ordering::Relaxed);
    }
    let next = prev.max(floor);
    let cost = (size as u128 * 1_000_000_000 / rate as u128) as u64;
    PACE_NEXT_NS.store(next + cost, Ordering::Relaxed);
}

fn now_ns() -> u64 {
    START.get().unwrap().elapsed().as_nanos() as u64
}

fn copied_counter() -> u64 {
    ringline::metrics::POOL
        .counter_value(ringline::metrics::pool::SEND_ZC_COPIED)
        .unwrap_or(0)
}

fn enomem_counter() -> u64 {
    ringline::metrics::POOL
        .counter_value(ringline::metrics::pool::SEND_ZC_ENOMEM)
        .unwrap_or(0)
}

fn ms() -> u128 {
    START.get().unwrap().elapsed().as_millis()
}

/// One measured-window boundary: the bytes-sent counter, the process's CPU
/// time, and the guest-wide `/proc/stat` aggregate cpu line.
struct Snapshot {
    at: Instant,
    bytes: u64,
    pace_lost_ns: u64,
    pace_wakes: u64,
    idle_sleeps: u64,
    /// `getrusage(RUSAGE_SELF)` voluntary and involuntary context switches.
    nvcsw: u64,
    nivcsw: u64,
    proc_cpu_ns: u64,
    /// `/proc/stat` first line: user nice system idle iowait irq softirq
    /// steal guest guest_nice, in jiffies.
    stat: Vec<u64>,
    /// The same line from the receiving guest, when STATADDR is set and
    /// the read succeeded.
    rstat: Option<Vec<u64>>,
}

fn proc_cpu_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_PROCESS_CPUTIME_ID)");
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn csw() -> (u64, u64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    assert_eq!(rc, 0, "getrusage(RUSAGE_SELF)");
    (ru.ru_nvcsw as u64, ru.ru_nivcsw as u64)
}

fn parse_cpu_line(line: &str) -> Option<Vec<u64>> {
    let rest = line.strip_prefix("cpu ")?;
    rest.split_whitespace().map(|f| f.parse().ok()).collect()
}

fn stat_first_line() -> String {
    let stat = std::fs::read_to_string("/proc/stat").expect("/proc/stat");
    stat.lines().next().expect("/proc/stat empty").to_string()
}

fn stat_cpu_line() -> Vec<u64> {
    let line = stat_first_line();
    parse_cpu_line(&line).unwrap_or_else(|| panic!("/proc/stat first line: {line}"))
}

/// The receiving guest's `/proc/stat` cpu line from the sink's STATADDR.
fn remote_stat() -> Option<Vec<u64>> {
    let addr = (*STAT_ADDR.get()?)?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut line = String::new();
    s.read_to_string(&mut line).ok()?;
    parse_cpu_line(line.trim_end())
}

fn snapshot() -> Snapshot {
    let (nvcsw, nivcsw) = csw();
    Snapshot {
        at: Instant::now(),
        bytes: BYTES.load(Ordering::Relaxed),
        pace_lost_ns: PACE_LOST_NS.load(Ordering::Relaxed),
        pace_wakes: PACE_WAKES.load(Ordering::Relaxed),
        idle_sleeps: IDLE_SLEEPS.load(Ordering::Relaxed),
        nvcsw,
        nivcsw,
        proc_cpu_ns: proc_cpu_ns(),
        stat: stat_cpu_line(),
        rstat: remote_stat(),
    }
}

fn window_line(warmup: u64, secs: u64, s0: &Snapshot, s1: &Snapshot) -> String {
    // proc_stat(5): iowait can decrease, so no delta may underflow.
    let d = |i: usize| {
        s1.stat
            .get(i)
            .unwrap_or(&0)
            .saturating_sub(*s0.stat.get(i).unwrap_or(&0))
    };
    let remote = match (&s0.rstat, &s1.rstat) {
        (Some(r0), Some(r1)) => {
            let rd = |i: usize| {
                r1.get(i)
                    .unwrap_or(&0)
                    .saturating_sub(*r0.get(i).unwrap_or(&0))
            };
            format!(
                "rstat=ok rstat_user={} rstat_nice={} rstat_system={} rstat_idle={} \
                 rstat_iowait={} rstat_irq={} rstat_softirq={} rstat_steal={}",
                rd(0),
                rd(1),
                rd(2),
                rd(3),
                rd(4),
                rd(5),
                rd(6),
                rd(7),
            )
        }
        _ => "rstat=none".to_string(),
    };
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    format!(
        "WINDOW warmup={warmup} secs={secs} span_ms={} bytes={} proc_cpu_ns={} \
         stat_user={} stat_nice={} stat_system={} stat_idle={} stat_iowait={} \
         stat_irq={} stat_softirq={} stat_steal={} clk_tck={clk_tck} pace_lost_ms={} \
         pace_wakes={} idle_sleeps={} nvcsw={} nivcsw={} peak_held_win={} refused_win={} {remote}",
        (s1.at - s0.at).as_millis(),
        s1.bytes.saturating_sub(s0.bytes),
        s1.proc_cpu_ns.saturating_sub(s0.proc_cpu_ns),
        d(0),
        d(1),
        d(2),
        d(3),
        d(4),
        d(5),
        d(6),
        d(7),
        s1.pace_lost_ns.saturating_sub(s0.pace_lost_ns) / 1_000_000,
        s1.pace_wakes.saturating_sub(s0.pace_wakes),
        s1.idle_sleeps.saturating_sub(s0.idle_sleeps),
        s1.nvcsw.saturating_sub(s0.nvcsw),
        s1.nivcsw.saturating_sub(s0.nivcsw),
        WIN_PEAK_HELD.load(Ordering::Relaxed),
        REFUSED_WIN.load(Ordering::Relaxed),
    )
}

async fn drive(idx: usize, mut conn: Connection) -> Result<String, String> {
    let a = ARGS.get().unwrap();
    let deadline = *START.get().unwrap() + Duration::from_secs(a.secs);
    let mut inflight = VecDeque::new();
    let (mut zc, mut gathered, mut refused) = (0u64, 0u64, 0u64);
    let mut first_gathered_ms: Option<u128> = None;
    let mut last_zc_ms: Option<u128> = None;
    while Instant::now() < deadline {
        if inflight.len() < a.window {
            if let Some(wait) = pace_wait(now_ns()) {
                PACE_WAKES.fetch_add(1, Ordering::Relaxed);
                ringline::sleep(wait).await;
                continue;
            }
            let dropped = Arc::new(AtomicBool::new(false));
            let g = GuardBox::new(FlagGuard::new(a.payload.clone(), dropped.clone()));
            match conn.send_parts().build(|b| b.guard(g).submit()) {
                Ok(c) => {
                    pace_commit(now_ns(), a.payload.len() as u64);
                    if dropped.load(Ordering::Acquire) {
                        gathered += 1;
                        GATHERED.fetch_add(1, Ordering::Relaxed);
                        first_gathered_ms.get_or_insert_with(ms);
                    } else {
                        zc += 1;
                        ZEROCOPY.fetch_add(1, Ordering::Relaxed);
                        last_zc_ms = Some(ms());
                    }
                    inflight.push_back(c);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Other => {
                    refused += 1;
                    if IN_WINDOW.load(Ordering::Relaxed) {
                        REFUSED_WIN.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) => return Err(format!("conn {idx} submit: {e}")),
            }
        }
        match inflight.pop_front() {
            Some(c) => match c.await {
                Ok(n) => {
                    BYTES.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e) => return Err(format!("conn {idx} send: {e}")),
            },
            None => {
                IDLE_SLEEPS.fetch_add(1, Ordering::Relaxed);
                ringline::sleep(Duration::from_micros(50)).await
            }
        }
    }
    while let Some(c) = inflight.pop_front() {
        let n = c.await.map_err(|e| format!("conn {idx} send: {e}"))?;
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
    }
    let fg = first_gathered_ms.map_or("none".to_string(), |v| v.to_string());
    let lz = last_zc_ms.map_or("none".to_string(), |v| v.to_string());
    Ok(format!(
        "CONN idx={idx} zc_sends={zc} gathered_sends={gathered} first_gathered_ms={fg} last_zc_ms={lz} refused={refused}"
    ))
}

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let a = ARGS.get().unwrap();
            for idx in 0..a.conns {
                let target = a.target;
                ringline::spawn(async move {
                    let line = match ringline::connect(target).await {
                        Ok(conn) => match drive(idx, conn).await {
                            Ok(l) => l,
                            Err(e) => format!("CONN idx={idx} ERROR {e}"),
                        },
                        Err(e) => format!("CONN idx={idx} ERROR connect: {e}"),
                    };
                    CONN_LINES.lock().unwrap().push(line);
                    if DONE.fetch_add(1, Ordering::AcqRel) + 1 == ARGS.get().unwrap().conns {
                        ringline::request_shutdown().ok();
                    }
                })
                .expect("spawn");
            }
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Sender
    }
}

fn send(
    target: SocketAddr,
    conns: usize,
    secs: u64,
    size: usize,
    window: usize,
    fallback: bool,
    warmup: u64,
    slot: u32,
    rate: u64,
    slab: u16,
    stat_addr: Option<SocketAddr>,
    hold_cap: usize,
) {
    assert!(
        warmup < secs,
        "WARMUP ({warmup}) must be below SECS ({secs})"
    );
    assert!(
        rate == 0 || warmup * 1_000_000_000 > PACE_FROM_NS,
        "with RATE set, WARMUP ({warmup} s) must exceed the unpaced start"
    );
    ARGS.set(Args {
        target,
        conns,
        secs,
        window,
        payload: Arc::new((0..size).map(|i| (i % 251) as u8).collect()),
    })
    .ok()
    .unwrap();
    RATE.store(rate, Ordering::Relaxed);
    STAT_ADDR.set(stat_addr).unwrap();
    START.set(Instant::now()).unwrap();
    let mut builder = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .zero_copy_copied_fallback(fallback);
    if slot > 0 {
        builder = builder.send_pool(1024, slot);
    }
    if slab > 0 {
        builder = builder.send_slab_slots(slab);
    }
    if hold_cap > 0 {
        builder = builder.zero_copy_hold_cap(hold_cap);
    }
    let config = builder.build().expect("config");
    let (rt, handles) = RinglineBuilder::new(config)
        .launch::<Sender>()
        .expect("launch");
    println!(
        "START epoch_ms={} conns={conns} secs={secs} size={size} window={window} \
         fallback={} warmup={warmup} slot={slot} rate={rate} slab={slab} holdcap={} stat={} target={target}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
        if fallback { "on" } else { "off" },
        match hold_cap {
            0 => "default".to_string(),
            usize::MAX => "max".to_string(),
            n => n.to_string(),
        },
        stat_addr.map_or("-".to_string(), |a| a.to_string()),
    );
    let ticker = std::thread::spawn(move || {
        let t0 = *START.get().unwrap();
        let mut warm: Option<Snapshot> = None;
        let mut n = 1u64;
        // Tick through t=secs even if the connections finish early (an
        // error path), so the window's end snapshot is taken at t=secs
        // whenever its start was; then keep ticking until they are done.
        while n <= secs || DONE.load(Ordering::Acquire) < conns {
            let next = t0 + Duration::from_secs(n);
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
            if warmup > 0 && n == warmup {
                WIN_PEAK_HELD.store(HELD.load(Ordering::Relaxed), Ordering::Relaxed);
                IN_WINDOW.store(true, Ordering::Relaxed);
                warm = Some(snapshot());
            }
            if n == secs
                && let Some(s0) = warm.take()
            {
                println!("{}", window_line(warmup, secs, &s0, &snapshot()));
            }
            println!(
                "TICK t={n} send_zc_copied={} send_zc_enomem={} zc_sends={} gathered_sends={} bytes={} held={}",
                copied_counter(),
                enomem_counter(),
                ZEROCOPY.load(Ordering::Relaxed),
                GATHERED.load(Ordering::Relaxed),
                BYTES.load(Ordering::Relaxed),
                HELD.load(Ordering::Relaxed)
            );
            n += 1;
        }
    });
    let mut failed = false;
    for h in handles {
        if let Err(e) = h
            .join()
            .map_err(|_| "panic".to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
        {
            eprintln!("worker: {e}");
            failed = true;
        }
    }
    drop(rt);
    let _ = ticker.join();
    let lines = CONN_LINES.lock().unwrap();
    for l in lines.iter() {
        println!("{l}");
        failed |= l.contains("ERROR");
    }
    failed |= lines.len() != conns;
    println!(
        "SUMMARY send_zc_copied={} send_zc_enomem={} zc_sends={} gathered_sends={} bytes={} \
         peak_held_guards={} pace_lost_ms={} pace_wakes_total={} conns_reported={}",
        copied_counter(),
        enomem_counter(),
        ZEROCOPY.load(Ordering::Relaxed),
        GATHERED.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed),
        PEAK_HELD.load(Ordering::Relaxed),
        PACE_LOST_NS.load(Ordering::Relaxed) / 1_000_000,
        PACE_WAKES.load(Ordering::Relaxed),
        lines.len()
    );
    if failed {
        std::process::exit(1);
    }
}

fn sink(addr: SocketAddr, stat_addr: Option<SocketAddr>) {
    if let Some(sa) = stat_addr {
        let sl = TcpListener::bind(sa).expect("bind stat");
        println!("SINK stat listening {}", sl.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in sl.incoming() {
                let Ok(mut s) = s else { continue };
                let _ = writeln!(s, "{}", stat_first_line());
            }
        });
    }
    let l = TcpListener::bind(addr).expect("bind");
    println!("SINK listening {}", l.local_addr().unwrap());
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 1 << 18];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        });
    }
}

/// `IORING_SEND_ZC_REPORT_USAGE` and `IORING_NOTIF_USAGE_ZC_COPIED`.
const REPORT_USAGE: u16 = 1 << 3;
const ZC_COPIED: u32 = 1 << 31;

fn raw(target: SocketAddr, secs: u64, size: usize) {
    use io_uring::{IoUring, opcode, types};
    use std::os::fd::AsRawFd;
    let c = TcpStream::connect(target).expect("connect");
    let buf: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut ring = IoUring::new(8).unwrap();
    let start = Instant::now();
    println!(
        "START epoch_ms={} raw secs={secs} size={size} target={target}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    );
    let (mut notifs, mut copied, mut zero_sends, mut bytes, mut enomem) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut next_tick = 1u64;
    while start.elapsed() < Duration::from_secs(secs) {
        let sqe = opcode::SendZc::new(types::Fd(c.as_raw_fd()), buf.as_ptr(), size as u32)
            .zc_flags(REPORT_USAGE)
            .build()
            .user_data(1);
        unsafe { ring.submission().push(&sqe).unwrap() };
        let (mut res, mut got_notif, mut need_notif) = (None::<i32>, false, true);
        while res.is_none() || (need_notif && !got_notif) {
            ring.submit_and_wait(1).unwrap();
            for cqe in ring.completion() {
                if io_uring::cqueue::notif(cqe.flags()) {
                    got_notif = true;
                    if res.unwrap_or(0) > 0 {
                        notifs += 1;
                        if (cqe.result() as u32) & ZC_COPIED != 0 {
                            copied += 1;
                        }
                    }
                } else {
                    res = Some(cqe.result());
                    need_notif = io_uring::cqueue::more(cqe.flags());
                }
            }
        }
        match res.unwrap() {
            n if n > 0 => bytes += n as u64,
            0 => zero_sends += 1,
            e if e == -libc::ENOMEM => {
                enomem += 1;
                if enomem > 1000 {
                    panic!("send_zc: ENOMEM 1000 times");
                }
            }
            e => panic!("send_zc: {}", std::io::Error::from_raw_os_error(-e)),
        }
        if start.elapsed() >= Duration::from_secs(next_tick) {
            println!(
                "RAW t={next_tick} notifs={notifs} copied={copied} zero_sends={zero_sends} enomem={enomem} bytes={bytes}"
            );
            next_tick += 1;
        }
    }
    println!(
        "RAWSUMMARY notifs={notifs} copied={copied} zero_sends={zero_sends} enomem={enomem} bytes={bytes}"
    );
}

/// An optional address argument: absent or `-` is none.
fn opt_addr(v: Option<&String>) -> Option<SocketAddr> {
    match v.map(String::as_str) {
        None | Some("-") => None,
        Some(s) => Some(s.parse().expect("address")),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "sink" => sink(a[2].parse().unwrap(), opt_addr(a.get(3))),
        "send" => send(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
            a[5].parse().unwrap(),
            a[6].parse().unwrap(),
            match a.get(7).map(String::as_str) {
                None | Some("on") => true,
                Some("off") => false,
                Some(v) => panic!("FALLBACK must be on or off, got {v}"),
            },
            a.get(8).map_or(0, |v| v.parse().unwrap()),
            a.get(9).map_or(0, |v| v.parse().unwrap()),
            a.get(10).map_or(0, |v| v.parse().unwrap()),
            a.get(11).map_or(0, |v| v.parse().unwrap()),
            opt_addr(a.get(12)),
            match a.get(13).map(String::as_str) {
                None => 0,
                Some("max") => usize::MAX,
                Some(v) => v.parse().expect("HOLDCAP"),
            },
        ),
        "raw" => raw(
            a[2].parse().unwrap(),
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
        ),
        m => panic!("unknown command {m}"),
    }
}
