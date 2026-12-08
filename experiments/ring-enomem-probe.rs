//! Ring setup under memory conditions, for the intermittent `io_uring_setup`
//! ENOMEM in CI's "Test (portable driver on io_uring)" job.
//!
//! Built as a ringline example (it uses ringline's `io-uring` dependency) by
//! `experiments/ring-enomem-probe.toml`. Rings are built as
//! `UringEngine::setup` builds them: 128-byte SQEs, 32-byte CQEs,
//! `setup_cqsize`, `SINGLE_ISSUER`, `COOP_TASKRUN`, `DEFER_TASKRUN`.
//!
//! Subcommands (sizes are SQ and CQ entries):
//!
//! - `one SQ CQ`: set up one ring and exit; exit status 12 on ENOMEM, after
//!   printing the state below (not with `PROBE_QUIET` set). With
//!   `PROBE_RETRY_MS` set, a failed setup is retried at that interval for up
//!   to 5 s and the first success reported.
//! - `hold N SQ CQ`: set up N rings in this process and keep them; prints
//!   one line per failure and a summary.
//! - `churn PROCS ITERS SQ CQ`: PROCS threads each run `one` as a child
//!   process ITERS times, the way nextest runs one process per test; prints
//!   the number of ENOMEM exits.
//! - `frag PCT SECS`: allocate PCT% of MemAvailable as anonymous memory without
//!   huge pages, touch it, release every other 4 KiB page, print buddyinfo,
//!   and hold the rest for SECS seconds. Leaves free memory in order-0
//!   pieces.
//! - `state`: print the state below.
//!
//! State: selected `/proc/meminfo` lines, `/proc/buddyinfo`, the cgroup v2
//! `memory.*` files of this process's cgroup, `VmLck`, memory PSI.

use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

use io_uring::{IoUring, cqueue, squeue};

fn ring(sq: u32, cq: u32) -> io::Result<IoUring<squeue::Entry128, cqueue::Entry32>> {
    let mut b = IoUring::<squeue::Entry128, cqueue::Entry32>::builder();
    b.setup_cqsize(cq);
    b.setup_single_issuer();
    b.setup_coop_taskrun();
    b.setup_defer_taskrun();
    b.build(sq)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| format!("({path}: {e})\n"))
}

fn state(tag: &str) {
    let mut out = format!("=== STATE {tag} pid={} ===\n", std::process::id());
    for line in read("/proc/meminfo").lines() {
        let key = line.split(':').next().unwrap_or("");
        if matches!(
            key,
            "MemTotal"
                | "MemFree"
                | "MemAvailable"
                | "Cached"
                | "Active(file)"
                | "Inactive(file)"
                | "AnonPages"
                | "Mlocked"
                | "Unevictable"
                | "VmallocUsed"
                | "Percpu"
                | "KReclaimable"
                | "SUnreclaim"
                | "PageTables"
                | "AnonHugePages"
                | "CommitLimit"
                | "Committed_AS"
        ) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("--- buddyinfo ---\n");
    out.push_str(&read("/proc/buddyinfo"));
    let cg = read("/proc/self/cgroup");
    let path = cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or("/")
        .to_string();
    out.push_str(&format!("--- cgroup {path} ---\n"));
    for f in [
        "memory.max",
        "memory.high",
        "memory.current",
        "memory.peak",
        "memory.events",
        "memory.events.local",
    ] {
        let p = format!("/sys/fs/cgroup{path}/{f}");
        out.push_str(&format!("{f}: {}\n", read(&p).trim().replace('\n', "; ")));
    }
    for line in read("/proc/self/status").lines() {
        if line.starts_with("VmLck") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "psi memory: {}\n",
        read("/proc/pressure/memory").trim().replace('\n', "; ")
    ));
    print!("{out}");
}

fn arg<T: std::str::FromStr>(args: &[String], i: usize) -> T {
    args.get(i)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("argument {i} missing or invalid: {args:?}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("one") => {
            let (sq, cq) = (arg(&args, 2), arg(&args, 3));
            match ring(sq, cq) {
                Ok(r) => drop(r),
                Err(e) => {
                    println!("ONE_FAIL sq={sq} cq={cq} err={e}");
                    if std::env::var_os("PROBE_QUIET").is_none() {
                        state("one-fail");
                    }
                    // With PROBE_RETRY_MS set, retry every that many ms (up
                    // to 5 s) and report when setup first succeeds, to tell a
                    // transient failure from a lasting one.
                    if let Some(ms) = std::env::var("PROBE_RETRY_MS")
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        let start = Instant::now();
                        let mut tries = 0u32;
                        loop {
                            std::thread::sleep(Duration::from_millis(ms));
                            tries += 1;
                            if ring(sq, cq).is_ok() {
                                println!(
                                    "ONE_RETRY_OK tries={tries} ms={}",
                                    start.elapsed().as_millis()
                                );
                                break;
                            }
                            if start.elapsed() > Duration::from_secs(5) {
                                println!("ONE_RETRY_GAVE_UP tries={tries}");
                                break;
                            }
                        }
                    }
                    std::process::exit(e.raw_os_error().unwrap_or(1));
                }
            }
        }
        Some("hold") => {
            let (n, sq, cq): (usize, u32, u32) = (arg(&args, 2), arg(&args, 3), arg(&args, 4));
            let mut rings = Vec::new();
            let mut fails = 0usize;
            for i in 0..n {
                match ring(sq, cq) {
                    Ok(r) => rings.push(r),
                    Err(e) => {
                        fails += 1;
                        println!("HOLD_FAIL i={i} sq={sq} cq={cq} err={e}");
                        if fails == 1 {
                            state("hold-first-fail");
                        }
                    }
                }
            }
            println!("HOLD n={n} sq={sq} cq={cq} ok={} fail={fails}", rings.len());
            state("hold-end");
        }
        Some("churn") => {
            let (procs, iters, sq, cq): (usize, usize, u32, u32) =
                (arg(&args, 2), arg(&args, 3), arg(&args, 4), arg(&args, 5));
            let exe = std::env::current_exe().expect("current_exe");
            let start = Instant::now();
            let handles: Vec<_> = (0..procs)
                .map(|_| {
                    let exe = exe.clone();
                    std::thread::spawn(move || {
                        let (mut enomem, mut other) = (0usize, 0usize);
                        for _ in 0..iters {
                            let out = Command::new(&exe)
                                .args(["one", &sq.to_string(), &cq.to_string()])
                                .output()
                                .expect("spawn");
                            match out.status.code() {
                                Some(0) => {}
                                Some(12) => {
                                    enomem += 1;
                                    let text = String::from_utf8_lossy(&out.stdout);
                                    if enomem <= 2 {
                                        print!("{text}");
                                    } else {
                                        for l in text.lines().filter(|l| l.starts_with("ONE_RETRY")) {
                                            println!("{l}");
                                        }
                                    }
                                }
                                _ => other += 1,
                            }
                        }
                        (enomem, other)
                    })
                })
                .collect();
            let (mut enomem, mut other) = (0, 0);
            for h in handles {
                let (a, b) = h.join().expect("join");
                enomem += a;
                other += b;
            }
            println!(
                "CHURN procs={procs} iters={iters} sq={sq} cq={cq} runs={} enomem={enomem} other={other} secs={:.1}",
                procs * iters,
                start.elapsed().as_secs_f64()
            );
        }
        Some("frag") => {
            let (pct, secs): (u64, u64) = (arg(&args, 2), arg(&args, 3));
            let total_kib: u64 = read("/proc/meminfo")
                .lines()
                .find_map(|l| l.strip_prefix("MemAvailable:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
                .expect("MemAvailable");
            let len = (total_kib * 1024 * pct / 100) as usize;
            // SAFETY: an anonymous private mapping owned by this process for
            // its lifetime; the madvise calls name ranges inside it.
            unsafe {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                assert_ne!(p, libc::MAP_FAILED, "mmap {len}");
                libc::madvise(p, len, libc::MADV_NOHUGEPAGE);
                let base = p as *mut u8;
                for off in (0..len).step_by(4096) {
                    *base.add(off) = 1;
                }
                for off in (0..len).step_by(8192) {
                    libc::madvise(base.add(off) as *mut libc::c_void, 4096, libc::MADV_DONTNEED);
                }
            }
            println!("FRAG pct={pct} bytes={len} released_half=1");
            state("frag-ready");
            std::thread::sleep(Duration::from_secs(secs));
        }
        Some("state") => state("state"),
        _ => {
            eprintln!("usage: see the module comment");
            std::process::exit(2);
        }
    }
}
