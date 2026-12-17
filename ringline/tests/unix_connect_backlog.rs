//! `connect_unix` to a listener whose backlog is full, on Linux (L17.1 in
//! `docs/journal/2026-11-send-recv-paradigms-audit.md`).
//!
//! A nonblocking `connect(2)` or `IORING_OP_CONNECT` to a full `AF_UNIX`
//! backlog fails with `EAGAIN` at once, and a freed backlog slot completes
//! nothing (measured on 6.8, 6.12 and 7.3, RINGLINE-35). With a connect
//! timeout ringline retries until it runs out; without one the connect
//! resolves `WouldBlock` at once.
//!
//! Each test binds a listener, sets its backlog to 1 with a second
//! `listen(2)`, and fills it with two blocking std connects: Linux admits a
//! Unix connection while the queue length is at most the backlog, so a
//! backlog of 1 admits two. A nonblocking `connect(2)` must
//! then fail with `EAGAIN`, which the test asserts before it starts ringline.
//! The abstract-name test skips that check: a backlog with room would let its
//! connect succeed, which fails the test.
//!
//! `experiments/unix-connect-backlog.toml` runs these on Linux.

#![cfg(target_os = "linux")]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::{Future, IntoFuture};
use std::io;
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// What a case's connect does.
#[derive(Clone, Copy)]
struct Case {
    /// The connect timeout, if any.
    timeout: Option<Duration>,
    /// A bound on the whole connect, so a connect that never resolves fails
    /// the test instead of hanging it.
    outer: Duration,
}

const CASES: [Case; 4] = [
    // 0: timeout 200 ms, nobody accepts.
    Case {
        timeout: Some(Duration::from_millis(200)),
        outer: Duration::from_secs(5),
    },
    // 1: timeout 2 s, one queued connection accepted after 100 ms.
    Case {
        timeout: Some(Duration::from_secs(2)),
        outer: Duration::from_secs(5),
    },
    // 2: no timeout.
    Case {
        timeout: None,
        outer: Duration::from_secs(1),
    },
    // 3: as 0, to an abstract name.
    Case {
        timeout: Some(Duration::from_millis(200)),
        outer: Duration::from_secs(5),
    },
];

/// The case that connects to an abstract name.
const ABSTRACT_CASE: usize = 3;

/// One case's socket path (for case 3, its abstract name) in, and its outcome
/// out, indexed by case, so the tests can run in parallel in one process.
static PATHS: [Mutex<Option<PathBuf>>; 4] = [const { Mutex::new(None) }; 4];

/// A case's outcome: `Ok(true)` connected, `Err(kind, raw errno)` failed,
/// `Ok(false)` still pending at the outer bound; and the time it took.
type Outcome = (Result<bool, (io::ErrorKind, Option<i32>)>, Duration);

static OUTCOMES: [Mutex<Option<Outcome>>; 4] = [const { Mutex::new(None) }; 4];

/// When each case's connect started, so case 1's acceptor frees the slot a
/// known time after the connect began rather than after the launch.
static STARTED: [OnceLock<Instant>; 4] = [const { OnceLock::new() }; 4];

struct Connector<const N: usize>;

impl<const N: usize> AsyncEventHandler for Connector<N> {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let case = CASES[N];
            let path = PATHS[N].lock().unwrap().clone().unwrap();
            let t0 = Instant::now();
            let _ = STARTED[N].set(t0);
            let mut connect = if N == ABSTRACT_CASE {
                ringline::connect_unix_abstract(path.as_os_str().as_bytes())
            } else {
                ringline::connect_unix(&path)
            };
            if let Some(d) = case.timeout {
                connect = connect.timeout(d);
            }
            let result = ringline::timeout(case.outer, connect.into_future()).await;
            let elapsed = t0.elapsed();
            let (outcome, conn) = match result {
                Ok(Ok(conn)) => (Ok(true), Some(conn)),
                Ok(Err(e)) => (Err((e.kind(), e.raw_os_error())), None),
                Err(_) => (Ok(false), None),
            };
            drop(conn);
            *OUTCOMES[N].lock().unwrap() = Some((outcome, elapsed));
            let _ = ringline::request_shutdown();
        }))
    }

    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn create_for_worker(_id: usize) -> Self {
        Connector
    }
}

/// A plain nonblocking `connect(2)` to `path`: `Ok` if it connected (the
/// socket is closed again), otherwise the error.
fn raw_nonblocking_connect(path: &Path) -> io::Result<()> {
    // SAFETY: a new socket this function owns and closes.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: all-zero is a valid `sockaddr_un`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, s) in addr.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
        *d = *s as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_un` of length `len`.
    let rc = unsafe { libc::connect(fd, (&raw const addr).cast(), len) };
    let out = if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: `fd` is ours.
    unsafe { libc::close(fd) };
    out
}

/// A listener with backlog 1 whose queue is full: the listener, the two
/// queued client sockets, and the directory holding the socket.
struct FullBacklog {
    listener: UnixListener,
    _queued: [UnixStream; 2],
    dir: PathBuf,
    path: PathBuf,
}

impl Drop for FullBacklog {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn full_backlog(case: usize) -> FullBacklog {
    let dir = std::env::temp_dir().join(format!(
        "ringline-unix-backlog-{}-{case}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sock");
    let listener = UnixListener::bind(&path).unwrap();
    // std listens with a large backlog; a second listen(2) on a listening
    // Unix socket sets the backlog.
    // SAFETY: the listener's own descriptor.
    let rc = unsafe { libc::listen(listener.as_raw_fd(), 1) };
    assert_eq!(rc, 0, "listen: {}", io::Error::last_os_error());
    let queued = [
        UnixStream::connect(&path).unwrap(),
        UnixStream::connect(&path).unwrap(),
    ];
    let control = raw_nonblocking_connect(&path);
    assert_eq!(
        control.as_ref().map_err(|e| e.raw_os_error()),
        Err(Some(libc::EAGAIN)),
        "precondition: a nonblocking connect(2) to the full backlog fails with EAGAIN"
    );
    FullBacklog {
        listener,
        _queued: queued,
        dir,
        path,
    }
}

fn run<const N: usize>(path: &Path) -> Outcome {
    *PATHS[N].lock().unwrap() = Some(path.to_path_buf());
    *OUTCOMES[N].lock().unwrap() = None;
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(64)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Connector<N>>()
        .expect("launch");
    common::join_workers(&runtime, handles);
    OUTCOMES[N]
        .lock()
        .unwrap()
        .take()
        .expect("the connect task did not finish")
}

/// With a 200 ms timeout and nobody accepting, the connect retries until the
/// timeout and resolves `TimedOut`, not `WouldBlock` at once.
#[test]
fn full_backlog_with_timeout_times_out() {
    let backlog = full_backlog(0);
    let (outcome, elapsed) = run::<0>(&backlog.path);
    assert_eq!(
        outcome.map_err(|(kind, _)| kind),
        Err(io::ErrorKind::TimedOut),
        "after {elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(200),
        "resolved after {elapsed:?}, before the 200 ms timeout"
    );
}

/// With a 2 s timeout, a connect retried while the backlog is full succeeds
/// once the listener accepts one queued connection, 100 ms after the connect
/// started.
#[test]
fn full_backlog_with_timeout_connects_when_a_slot_frees() {
    let backlog = full_backlog(1);
    let accepted = std::thread::scope(|s| {
        let acceptor = s.spawn(|| {
            let bound = Instant::now() + Duration::from_secs(5);
            let started = loop {
                if let Some(t) = STARTED[1].get() {
                    break *t;
                }
                assert!(Instant::now() < bound, "the connect never started");
                std::thread::sleep(Duration::from_millis(1));
            };
            std::thread::sleep(
                (started + Duration::from_millis(100)).saturating_duration_since(Instant::now()),
            );
            let accept_at = Instant::now();
            (
                accept_at,
                backlog.listener.accept().map(|(stream, _)| stream),
            )
        });
        let outcome = run::<1>(&backlog.path);
        (outcome, acceptor.join().unwrap())
    });
    let ((outcome, elapsed), (accept_at, accept)) = accepted;
    let _held = accept.expect("accept");
    assert_eq!(outcome, Ok(true), "after {elapsed:?}");
    // The slot frees only once `accept` dequeues a connection, so the
    // connect cannot have completed before `accept_at`.
    let started = *STARTED[1].get().unwrap();
    assert!(
        started + elapsed >= accept_at,
        "connected after {elapsed:?}, before the listener accepted"
    );
}

/// Without a timeout, a full backlog resolves `WouldBlock` (`EAGAIN`) at once.
#[test]
fn full_backlog_without_timeout_would_block() {
    let backlog = full_backlog(2);
    let (outcome, elapsed) = run::<2>(&backlog.path);
    assert_eq!(
        outcome,
        Err((io::ErrorKind::WouldBlock, Some(libc::EAGAIN))),
        "after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(100),
        "resolved after {elapsed:?}, not at once"
    );
}

/// A connect to an abstract name is retried like one to a path: each retry
/// passes the name's own length. With a wrong length the retry would fail
/// with another error than the timeout's.
#[test]
fn full_backlog_on_an_abstract_name_with_timeout_times_out() {
    let name = format!("ringline-unix-backlog-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(&name).expect("abstract name");
    let listener = UnixListener::bind_addr(&addr).expect("bind");
    // SAFETY: the listener's own descriptor.
    let rc = unsafe { libc::listen(listener.as_raw_fd(), 1) };
    assert_eq!(rc, 0, "listen: {}", io::Error::last_os_error());
    let _queued = [
        UnixStream::connect_addr(&addr).expect("connect"),
        UnixStream::connect_addr(&addr).expect("connect"),
    ];
    let (outcome, elapsed) = run::<ABSTRACT_CASE>(Path::new(&name));
    assert_eq!(
        outcome.map_err(|(kind, _)| kind),
        Err(io::ErrorKind::TimedOut),
        "after {elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(200),
        "resolved after {elapsed:?}, before the 200 ms timeout"
    );
}
