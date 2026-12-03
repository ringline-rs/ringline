//! Probe for L17.1 in `docs/journal/2026-11-send-recv-paradigms-audit.md`:
//! what `connect_unix` resolves to on io_uring when the listener's backlog is
//! full.
//!
//! A listener bound with backlog 1 never accepts. Linux admits a Unix
//! connection while the listener's queue length is at most its backlog
//! (`unix_recvq_full` tests `>`), so the first two connects complete and the
//! third and fourth meet a full queue. A nonblocking `connect(2)` returns
//! `EAGAIN` there; this probe records what `IORING_OP_CONNECT` posts instead.
//!
//! Each connect is awaited under `ringline::timeout` of 2 s through a pinned
//! future, so a connect still pending at the timeout is kept, not dropped, and
//! is polled again after the listener accepts. The probe prints one `RESULT`
//! line per observation and asserts nothing, because the outcome is the
//! kernel's. It is `#[ignore]`d; run it with
//!
//! ```text
//! cargo nextest run -p ringline --test unix_connect_backlog --run-ignored all --no-capture
//! ```
//!
//! `experiments/unix-connect-backlog.toml` runs it on two kernels.

#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnectFuture, Connection, RinglineBuilder};

static PATH: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
/// Commands to the listener thread: `n` asks it to accept up to `n`
/// connections without blocking; it replies with how many it accepted.
static CMD: Mutex<Option<(mpsc::Sender<usize>, mpsc::Receiver<usize>)>> = Mutex::new(None);
static DONE: Mutex<bool> = Mutex::new(false);

const CONNECTS: usize = 4;
const CONNECT_WAIT: Duration = Duration::from_secs(2);
const ACCEPT_WAIT: Duration = Duration::from_secs(3);

/// User plus system CPU time of the whole process, io-wq workers included.
fn cpu_ms() -> f64 {
    // SAFETY: all-zero is a valid `rusage`, and getrusage fills it.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |tv: libc::timeval| tv.tv_sec as f64 * 1e3 + tv.tv_usec as f64 / 1e3;
    t(ru.ru_utime) + t(ru.ru_stime)
}

fn describe(r: &io::Result<Connection>) -> String {
    match r {
        Ok(_) => "outcome=ok".to_string(),
        Err(e) => format!(
            "outcome=err kind={:?} errno={:?} msg={:?}",
            e.kind(),
            e.raw_os_error(),
            e.to_string()
        ),
    }
}

/// A plain nonblocking `connect(2)` to `path`, as a control: what the kernel
/// returns outside io_uring with the queue in the same state.
fn raw_nonblocking_connect(path: &std::path::Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: a new socket this function owns and closes.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    assert!(fd >= 0);
    // SAFETY: all-zero is a valid `sockaddr_un`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_un` of length `len`.
    let rc = unsafe { libc::connect(fd, (&raw const addr).cast(), len) };
    let out = if rc == 0 {
        "outcome=ok".to_string()
    } else {
        let e = io::Error::last_os_error();
        format!(
            "outcome=err kind={:?} errno={:?}",
            e.kind(),
            e.raw_os_error()
        )
    };
    // SAFETY: `fd` is ours. Closing a connected control socket frees its
    // queue slot only once the listener accepts and closes it; this probe
    // prints the control after the ringline connects for that reason.
    unsafe { libc::close(fd) };
    out
}

/// Poll every pending connect until it resolves or `wait` passes, printing
/// each resolution with its time since `t0`.
async fn drain_pending(
    phase: &str,
    pending: &mut Vec<(usize, Pin<Box<ConnectFuture>>)>,
    held: &mut Vec<Connection>,
    wait: Duration,
) {
    let t0 = Instant::now();
    let c0 = cpu_ms();
    while !pending.is_empty() && t0.elapsed() < wait {
        let mut i = 0;
        while i < pending.len() {
            let (n, fut) = &mut pending[i];
            match ringline::timeout(Duration::from_millis(10), fut.as_mut()).await {
                Ok(r) => {
                    println!(
                        "RESULT phase={phase} connect={n} {} elapsed_ms={}",
                        describe(&r),
                        t0.elapsed().as_millis()
                    );
                    if let Ok(c) = r {
                        held.push(c);
                    }
                    drop(pending.remove(i));
                }
                Err(_) => i += 1,
            }
        }
    }
    for (n, _) in pending.iter() {
        println!(
            "RESULT phase={phase} connect={n} outcome=pending after_ms={}",
            t0.elapsed().as_millis()
        );
    }
    println!(
        "RESULT phase={phase} cpu_ms={:.1} wall_ms={}",
        cpu_ms() - c0,
        t0.elapsed().as_millis()
    );
}

struct Probe;

impl AsyncEventHandler for Probe {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let path = PATH.lock().unwrap().clone().unwrap();
            let (tx, rx) = CMD.lock().unwrap().take().unwrap();
            let mut held: Vec<Connection> = Vec::new();
            let mut pending: Vec<(usize, Pin<Box<ConnectFuture>>)> = Vec::new();

            // Phase 1: four connects in turn, each under a 2 s timeout, the
            // earlier ones held open (or kept pending).
            for n in 1..=CONNECTS {
                let mut fut = Box::pin(ringline::connect_unix(&path).into_future());
                let t0 = Instant::now();
                let c0 = cpu_ms();
                match ringline::timeout(CONNECT_WAIT, fut.as_mut()).await {
                    Ok(r) => {
                        println!(
                            "RESULT phase=connect connect={n} {} elapsed_ms={} cpu_ms={:.1}",
                            describe(&r),
                            t0.elapsed().as_millis(),
                            cpu_ms() - c0
                        );
                        if let Ok(c) = r {
                            held.push(c);
                        }
                    }
                    Err(_) => {
                        println!(
                            "RESULT phase=connect connect={n} outcome=timeout elapsed_ms={} cpu_ms={:.1}",
                            t0.elapsed().as_millis(),
                            cpu_ms() - c0
                        );
                        pending.push((n, fut));
                    }
                }
            }

            // Control: the same connect made with connect(2) directly.
            println!(
                "RESULT phase=control raw_nonblocking_connect {}",
                raw_nonblocking_connect(&path)
            );

            // Phase 2: the listener accepts one connection.
            tx.send(1).unwrap();
            let got = rx.recv().unwrap();
            println!("RESULT phase=accept1 accepted={got}");
            drain_pending("accept1", &mut pending, &mut held, ACCEPT_WAIT).await;

            // Phase 3: the listener accepts everything queued.
            tx.send(16).unwrap();
            let got = rx.recv().unwrap();
            println!("RESULT phase=accept_all accepted={got}");
            drain_pending("accept_all", &mut pending, &mut held, ACCEPT_WAIT).await;

            println!("RESULT held={}", held.len());
            drop(pending);
            drop(held);
            *DONE.lock().unwrap() = true;
            let _ = ringline::request_shutdown();
        }))
    }
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        Probe
    }
}

#[test]
#[ignore = "probe for L17.1; prints kernel-dependent results, asserts nothing"]
fn connect_unix_to_a_full_backlog() {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut uts) };
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    println!("RESULT kernel={}", release.to_string_lossy());

    let dir = std::env::temp_dir().join(format!("ringline-unix-backlog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sock");
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // std listens with a large backlog; a second listen(2) on a listening
    // Unix socket sets the backlog (`unix_listen`).
    // SAFETY: the listener's own descriptor.
    let rc = unsafe { libc::listen(listener.as_raw_fd(), 1) };
    assert_eq!(rc, 0, "listen: {}", io::Error::last_os_error());
    listener.set_nonblocking(true).unwrap();

    let (to_listener, cmds) = mpsc::channel::<usize>();
    let (replies, from_listener) = mpsc::channel::<usize>();
    *PATH.lock().unwrap() = Some(path.clone());
    *CMD.lock().unwrap() = Some((to_listener, from_listener));
    *DONE.lock().unwrap() = false;

    let server = std::thread::spawn(move || {
        let mut accepted = Vec::new();
        while let Ok(n) = cmds.recv() {
            let mut got = 0;
            for _ in 0..n {
                match listener.accept() {
                    Ok((s, _)) => {
                        accepted.push(s);
                        got += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("accept: {e}"),
                }
            }
            if replies.send(got).is_err() {
                break;
            }
        }
        accepted.len()
    });

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(64)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Probe>()
        .expect("launch");
    common::join_workers(&runtime, handles);
    let total = server.join().unwrap();
    println!("RESULT listener_accepted_total={total}");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(*DONE.lock().unwrap(), "probe did not finish");
}
