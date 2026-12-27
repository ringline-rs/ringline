#![allow(clippy::manual_async_fn)]
//! Loopback cost of guard sends zero-copy against the copy path (#842).
//!
//! Usage:
//!   zc_loopback_bench bench MODE SIZE SECS WINDOW
//!   zc_loopback_bench probe SIZE
//!   zc_loopback_bench probe-eagain
//!
//! `bench`: one ringline worker accepts one loopback connection from a std
//! thread that reads and discards everything, then sends SIZE-byte guard
//! sends (`send_parts().guard(..)`) for SECS seconds with at most WINDOW
//! sends outstanding. MODE `zc` keeps the default `send_zc_threshold`
//! (4096), so every send goes out as `SENDMSG_ZC`; MODE `copy` sets the
//! threshold to `u32::MAX`, so every send is gathered into a send-pool slot
//! and sent with a plain `SEND` — what a copy fallback would do. Both modes
//! use the same 64 KiB send pool. Prints one BENCH line: bytes, wall time,
//! the worker thread's CPU time, the process's CPU time, and the sends
//! refused for a full slab or pool.
//!
//! `probe`: sends SIZE bytes with a raw io_uring `SEND_ZC` carrying
//! `IORING_SEND_ZC_REPORT_USAGE` over a loopback TCP connection and prints
//! the notification's `res`, so the run shows whether the kernel reported
//! `IORING_NOTIF_USAGE_ZC_COPIED` on loopback.
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, GuardBox, ParseResult, RegionId,
    RinglineBuilder, SendGuard,
};

static ARGS: OnceLock<(usize, u64, usize)> = OnceLock::new();
static OUTCOME: OnceLock<Result<String, String>> = OnceLock::new();
static PAYLOAD: OnceLock<Arc<Vec<u8>>> = OnceLock::new();

struct ArcGuard(Arc<Vec<u8>>);

impl SendGuard for ArcGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

fn thread_cpu() -> Duration {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn process_cpu() -> Duration {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |tv: libc::timeval| Duration::new(tv.tv_sec as u64, tv.tv_usec as u32 * 1000);
    t(ru.ru_utime) + t(ru.ru_stime)
}

async fn run(mut conn: Connection) -> Result<String, String> {
    let (size, secs, window) = *ARGS.get().unwrap();
    let payload = PAYLOAD.get().unwrap().clone();
    if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
        return Err("no trigger".into());
    }
    let mut inflight = VecDeque::new();
    let (mut sent, mut refused) = (0u64, 0u64);
    let start = Instant::now();
    let (tcpu0, pcpu0) = (thread_cpu(), process_cpu());
    let deadline = start + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if inflight.len() < window {
            let g = GuardBox::new(ArcGuard(payload.clone()));
            match conn.send_parts().build(|b| b.guard(g).submit()) {
                Ok(c) => {
                    inflight.push_back(c);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Other => refused += 1,
                Err(e) => return Err(format!("submit: {e}")),
            }
        }
        match inflight.pop_front() {
            Some(c) => match c.await {
                Ok(n) => sent += n as u64,
                Err(e) => return Err(format!("send: {e}")),
            },
            None => ringline::sleep(Duration::from_micros(20)).await,
        }
    }
    while let Some(c) = inflight.pop_front() {
        sent += c.await.map_err(|e| format!("send: {e}"))? as u64;
    }
    let wall = start.elapsed();
    let tcpu = thread_cpu() - tcpu0;
    let pcpu = process_cpu() - pcpu0;
    let w = wall.as_secs_f64();
    Ok(format!(
        "size={size} window={window} bytes={sent} wall_s={w:.3} worker_cpu_s={:.3} proc_cpu_s={:.3} \
         gbit_s={:.3} worker_ns_per_kib={:.1} proc_ns_per_kib={:.1} refused={refused}",
        tcpu.as_secs_f64(),
        pcpu.as_secs_f64(),
        sent as f64 * 8.0 / w / 1e9,
        tcpu.as_secs_f64() * 1e9 / (sent as f64 / 1024.0),
        pcpu.as_secs_f64() * 1e9 / (sent as f64 / 1024.0),
    ))
}

struct Bench;

impl AsyncEventHandler for Bench {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let r = run(conn).await;
            let _ = OUTCOME.set(r);
            ringline::request_shutdown().ok();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Bench
    }
}

fn bench(mode: &str, size: usize, secs: u64, window: usize) {
    ARGS.set((size, secs, window)).unwrap();
    PAYLOAD
        .set(Arc::new((0..size).map(|i| (i % 251) as u8).collect()))
        .unwrap();
    let threshold = match mode {
        "zc" => 4096,
        "copy" => u32::MAX,
        m => panic!("unknown mode {m}"),
    };
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .send_pool(256, 65536)
        .send_zc_threshold(threshold)
        .build()
        .expect("config");
    let (rt, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Bench>()
        .expect("launch");
    let addr = rt.bound_addr().expect("bound addr");
    let read = Arc::new(AtomicU64::new(0));
    let r2 = read.clone();
    let reader = std::thread::spawn(move || {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.write_all(b"go").unwrap();
        let mut buf = vec![0u8; 1 << 18];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    r2.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    });
    for h in handles {
        let _ = h.join();
    }
    drop(rt);
    let _ = reader.join();
    match OUTCOME.get() {
        Some(Ok(line)) => println!(
            "BENCH mode={mode} {line} read={}",
            read.load(Ordering::Relaxed)
        ),
        Some(Err(e)) => {
            eprintln!("bench failed: {e}");
            std::process::exit(1)
        }
        None => {
            eprintln!("bench did not finish");
            std::process::exit(1)
        }
    }
}

/// `IORING_SEND_ZC_REPORT_USAGE` and `IORING_NOTIF_USAGE_ZC_COPIED` (the
/// io-uring crate keeps its `sys` module private).
const REPORT_USAGE: u16 = 1 << 3;
const ZC_COPIED: u32 = 1 << 31;

fn probe(size: usize) {
    use io_uring::{IoUring, opcode, types};
    use std::os::fd::AsRawFd;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut s, _) = l.accept().unwrap();
    let buf: Vec<u8> = vec![7; size];
    let mut ring = IoUring::new(8).unwrap();
    let sqe = opcode::SendZc::new(types::Fd(c.as_raw_fd()), buf.as_ptr(), size as u32)
        .zc_flags(REPORT_USAGE)
        .build()
        .user_data(1);
    unsafe { ring.submission().push(&sqe).unwrap() };
    let mut seen = 0;
    while seen < 2 {
        ring.submit_and_wait(1).unwrap();
        for cqe in ring.completion() {
            let notif = io_uring::cqueue::notif(cqe.flags());
            let copied = notif && (cqe.result() as u32) & ZC_COPIED != 0;
            println!(
                "PROBE size={size} notif={notif} res={:#x} flags={:#x} more={} copied={copied}",
                cqe.result(),
                cqe.flags(),
                io_uring::cqueue::more(cqe.flags()),
            );
            seen += 1;
            if !io_uring::cqueue::more(cqe.flags()) && !notif {
                seen += 1;
            }
        }
    }
    let mut rb = vec![0u8; size];
    s.read_exact(&mut rb).unwrap();
}

/// `probe-eagain`: fills a loopback connection's send buffer (the peer does
/// not read), then submits a `SEND_ZC` with `MSG_DONTWAIT` and
/// `IORING_SEND_ZC_REPORT_USAGE`, once with the report and once without, and
/// prints both completions of each: whether a submission that sent nothing
/// (`-EAGAIN`) reports `IORING_NOTIF_USAGE_ZC_COPIED`.
fn probe_eagain() {
    use io_uring::{IoUring, opcode, types};
    use std::os::fd::AsRawFd;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (_peer, _) = l.accept().unwrap();
    c.set_nonblocking(true).unwrap();
    let fill = vec![1u8; 1 << 16];
    let mut filled = 0usize;
    loop {
        match (&c).write(&fill) {
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("fill: {e}"),
        }
    }
    let buf: Vec<u8> = vec![7; 4096];
    let mut ring = IoUring::new(8).unwrap();
    for (ud, zc_flags) in [(1u64, REPORT_USAGE), (2, 0)] {
        let sqe = opcode::SendZc::new(types::Fd(c.as_raw_fd()), buf.as_ptr(), 4096)
            .flags(libc::MSG_DONTWAIT)
            .zc_flags(zc_flags)
            .build()
            .user_data(ud);
        unsafe { ring.submission().push(&sqe).unwrap() };
        let mut done = false;
        while !done {
            ring.submit_and_wait(1).unwrap();
            for cqe in ring.completion() {
                let notif = io_uring::cqueue::notif(cqe.flags());
                let more = io_uring::cqueue::more(cqe.flags());
                println!(
                    "PROBE_EAGAIN report={} filled={filled} notif={notif} res={} ({:#x}) more={more} copied={}",
                    zc_flags != 0,
                    cqe.result(),
                    cqe.result(),
                    notif && (cqe.result() as u32) & ZC_COPIED != 0,
                );
                done |= notif || !more;
            }
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "bench" => bench(
            &a[2],
            a[3].parse().unwrap(),
            a[4].parse().unwrap(),
            a[5].parse().unwrap(),
        ),
        "probe" => probe(a[2].parse().unwrap()),
        "probe-eagain" => probe_eagain(),
        m => panic!("unknown command {m}"),
    }
}
