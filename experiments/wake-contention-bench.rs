//! Cross-thread wake cost against waker count, for RINGLINE-4 (#844).
//!
//! One ringline worker (the target) runs `MAX_WAKERS` standalone tasks that
//! never finish: each poll counts itself and returns `Pending`. The first
//! poll publishes the task's own waker (`cx.waker()`, the executor's
//! zero-allocation standalone waker). `N` std threads, none of them a
//! ringline worker, then call `wake_by_ref` on those wakers, so every call
//! goes through ringline's real cross-thread path (`runtime/waker.rs`,
//! `wake_remote`: since RINGLINE-153 the inbox table read, two atomic
//! loads, then the inbox `Mutex` push, the `nonempty` swap, and the wake
//! handle's `RwLock` read and eventfd write when the swap sets the flag).
//! Waker thread `i` wakes task `i` only.
//!
//! Modes (MODE):
//!   flood     each waker thread calls wake_by_ref in a tight loop for SECS.
//!             Reports total wakes/s and ns per wake_by_ref call (each
//!             thread's elapsed time over its wake count, averaged over
//!             threads). Most calls find the inbox flag already set and
//!             write no eventfd.
//!   pingpong  each waker thread wakes its task, then spins until the
//!             task's poll count moves before waking it again. Each wake
//!             call is timed alone, so the flag is clear and the call
//!             writes the eventfd unless another thread's wake set it
//!             first. Reports the wake call's mean/p50/p99 ns and the
//!             round trip (wake to poll seen) mean/p50/p99 ns.
//!   lockonly  NOT ringline's path: a replica of the inbox lookup
//!             `wake_remote` used before RINGLINE-153 (a read of a global
//!             `RwLock<HashMap<u32, Arc<_>>>`, an `Arc` clone and drop) in
//!             a tight loop, as a component measurement. Reports ns per
//!             lookup.
//!
//! Env knobs: MODE (flood), N waker threads (1), SECS (2), LABEL (free text).
//!
//! Placement: the target worker, the main thread and the waker threads are
//! each pinned to one CPU, taking first one CPU per physical core (the
//! lowest CPU of each `thread_siblings_list`) and only then SMT siblings.
//! The `CPUS` line names the CPUs and whether any two share a core.
//!
//! Prints `CPUS ...` and one `RESULT key=value ...` line, then exits.
#![allow(clippy::manual_async_fn)]

use std::collections::HashMap;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock, RwLock};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

const MAX_WAKERS: usize = 16;

/// One cache line per task, so ping-pong threads do not share a line.
#[repr(align(128))]
struct Slot {
    polls: AtomicU64,
}

static POLLS: [Slot; MAX_WAKERS] = [const {
    Slot {
        polls: AtomicU64::new(0),
    }
}; MAX_WAKERS];
static WAKERS: Mutex<Vec<Option<Waker>>> = Mutex::new(Vec::new());
static PUBLISHED: AtomicUsize = AtomicUsize::new(0);
static TARGET_CPU: OnceLock<usize> = OnceLock::new();
static TARGET_PINNED: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn pin(cpu: usize) -> bool {
    // SAFETY: cpu_set_t is plain data; zeroed is the empty set.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

/// CPUs ordered one per physical core first, then the SMT siblings, each
/// with the core key it belongs to.
fn cpu_order() -> Vec<(usize, String)> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for cpu in 0..n {
        let sib = std::fs::read_to_string(format!(
            "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
        ))
        .unwrap_or_else(|_| cpu.to_string());
        let sib = sib.trim().to_string();
        let first: usize = sib
            .split([',', '-'])
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(cpu);
        if first == cpu {
            primary.push((cpu, sib));
        } else {
            secondary.push((cpu, sib));
        }
    }
    primary.extend(secondary);
    primary
}

struct Bench;

impl AsyncEventHandler for Bench {
    fn on_accept(&self, _c: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        // on_start runs on the worker's thread: pin it here.
        if let Some(&cpu) = TARGET_CPU.get() {
            TARGET_PINNED.store(pin(cpu), Ordering::Relaxed);
        }
        Some(Box::pin(async {
            for i in 0..MAX_WAKERS {
                let mut published = false;
                ringline::spawn(std::future::poll_fn(move |cx| {
                    if !published {
                        WAKERS.lock().unwrap()[i] = Some(cx.waker().clone());
                        PUBLISHED.fetch_add(1, Ordering::Release);
                        published = true;
                    }
                    POLLS[i].polls.fetch_add(1, Ordering::Release);
                    Poll::<()>::Pending
                }))
                .expect("spawn");
            }
        }))
    }

    fn create_for_worker(_worker_id: usize) -> Self {
        Bench
    }
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

/// Mean cost of one `Instant::now()` call, for reading the timed modes.
fn clock_ns() -> f64 {
    let k = 1_000_000u64;
    let t = Instant::now();
    for _ in 0..k {
        black_box(Instant::now());
    }
    t.elapsed().as_nanos() as f64 / k as f64
}

struct Lookup {
    _x: AtomicU64,
}

fn lookup_map() -> &'static RwLock<HashMap<u32, Arc<Lookup>>> {
    static M: OnceLock<RwLock<HashMap<u32, Arc<Lookup>>>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        m.insert(1, Arc::new(Lookup { _x: AtomicU64::new(0) }));
        RwLock::new(m)
    })
}

fn main() {
    let mode = std::env::var("MODE").unwrap_or_else(|_| "flood".into());
    let n = env_u64("N", 1) as usize;
    let secs = env_u64("SECS", 2);
    let label = std::env::var("LABEL").unwrap_or_default();
    if !matches!(mode.as_str(), "flood" | "pingpong" | "lockonly") || n == 0 || n > MAX_WAKERS {
        eprintln!("bad MODE={mode} or N={n}");
        std::process::exit(2);
    }

    let order = cpu_order();
    if order.len() < n + 2 {
        eprintln!("need {} CPUs, have {}", n + 2, order.len());
        std::process::exit(2);
    }
    let target = order[0].0;
    let main_cpu = order[1].0;
    let waker_cpus: Vec<usize> = order[2..2 + n].iter().map(|c| c.0).collect();
    let used = &order[..2 + n];
    let mut keys: Vec<&str> = used.iter().map(|c| c.1.as_str()).collect();
    keys.sort();
    keys.dedup();
    let shared = keys.len() != used.len();
    println!(
        "CPUS target={target} main={main_cpu} wakers={waker_cpus:?} shared_core={shared} cores={:?}",
        used.iter().map(|c| c.1.as_str()).collect::<Vec<_>>()
    );
    TARGET_CPU.set(target).unwrap();
    let main_pinned = pin(main_cpu);

    *WAKERS.lock().unwrap() = vec![None; MAX_WAKERS];
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .build()
        .expect("valid config");
    let (_runtime, _handles) = RinglineBuilder::new(config)
        .launch::<Bench>()
        .expect("launch");
    let t = Instant::now();
    while PUBLISHED.load(Ordering::Acquire) < MAX_WAKERS {
        if t.elapsed() > Duration::from_secs(10) {
            eprintln!("tasks never published their wakers");
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let wakers: Vec<Waker> = WAKERS
        .lock()
        .unwrap()
        .iter()
        .map(|w| w.clone().unwrap())
        .collect();
    let clk = clock_ns();
    let polls_before: u64 = POLLS.iter().map(|s| s.polls.load(Ordering::Relaxed)).sum();

    let barrier = Arc::new(Barrier::new(n + 1));
    let mut joins = Vec::new();
    for (i, &cpu) in waker_cpus.iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let w = wakers[i].clone();
        let mode = mode.clone();
        joins.push(std::thread::spawn(move || {
            let pinned = pin(cpu);
            barrier.wait();
            let start = Instant::now();
            let mut count = 0u64;
            let mut call = Vec::new();
            let mut rtt = Vec::new();
            match mode.as_str() {
                "flood" => {
                    while !STOP.load(Ordering::Relaxed) {
                        for _ in 0..1024 {
                            w.wake_by_ref();
                        }
                        count += 1024;
                    }
                }
                "pingpong" => {
                    call.reserve(1 << 20);
                    rtt.reserve(1 << 20);
                    while !STOP.load(Ordering::Relaxed) {
                        let p = POLLS[i].polls.load(Ordering::Acquire);
                        let t0 = Instant::now();
                        w.wake_by_ref();
                        let t1 = Instant::now();
                        while POLLS[i].polls.load(Ordering::Acquire) == p {
                            if STOP.load(Ordering::Relaxed) {
                                break;
                            }
                            std::hint::spin_loop();
                        }
                        let t2 = Instant::now();
                        call.push((t1 - t0).as_nanos() as u64);
                        rtt.push((t2 - t0).as_nanos() as u64);
                        count += 1;
                    }
                }
                _ => {
                    let m = lookup_map();
                    while !STOP.load(Ordering::Relaxed) {
                        for _ in 0..1024 {
                            let a = m
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(black_box(&1))
                                .cloned();
                            black_box(a);
                        }
                        count += 1024;
                    }
                }
            }
            (pinned, start.elapsed(), count, call, rtt)
        }));
    }
    barrier.wait();
    std::thread::sleep(Duration::from_secs(secs));
    STOP.store(true, Ordering::Relaxed);

    let mut all_pinned = main_pinned && TARGET_PINNED.load(Ordering::Relaxed);
    let mut total = 0u64;
    let mut max_elapsed = Duration::ZERO;
    let mut per_call = Vec::new();
    let mut calls = Vec::new();
    let mut rtts = Vec::new();
    for j in joins {
        let (pinned, elapsed, count, call, rtt) = j.join().unwrap();
        all_pinned &= pinned;
        total += count;
        max_elapsed = max_elapsed.max(elapsed);
        per_call.push(elapsed.as_nanos() as f64 / count.max(1) as f64);
        calls.extend(call);
        rtts.extend(rtt);
    }
    // Let the target drain what the wakers left in its inbox.
    std::thread::sleep(Duration::from_millis(200));
    let polls: u64 =
        POLLS.iter().map(|s| s.polls.load(Ordering::Relaxed)).sum::<u64>() - polls_before;
    let ns_per_op = per_call.iter().sum::<f64>() / per_call.len() as f64;
    let ops_s = total as f64 / max_elapsed.as_secs_f64();
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: getrusage writes the struct.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let mut extra = String::new();
    if mode == "pingpong" {
        calls.sort_unstable();
        rtts.sort_unstable();
        let mean = |v: &[u64]| v.iter().sum::<u64>() as f64 / v.len().max(1) as f64;
        extra = format!(
            " call_mean_ns={:.1} call_p50_ns={} call_p99_ns={} rtt_mean_ns={:.1} rtt_p50_ns={} rtt_p99_ns={}",
            mean(&calls),
            pct(&calls, 0.5),
            pct(&calls, 0.99),
            mean(&rtts),
            pct(&rtts, 0.5),
            pct(&rtts, 0.99),
        );
    }
    println!(
        "RESULT label={label} mode={mode} n={n} secs={secs} ops={total} ops_per_s={ops_s:.0} \
         ns_per_op={ns_per_op:.2} per_thread_ns={:?} target_polls={polls} \
         polls_per_op={:.4} clock_now_ns={clk:.1} pinned={all_pinned} maxrss_kib={}{extra}",
        per_call.iter().map(|x| format!("{x:.1}")).collect::<Vec<_>>(),
        polls as f64 / total.max(1) as f64,
        ru.ru_maxrss,
    );
    std::process::exit(0);
}
