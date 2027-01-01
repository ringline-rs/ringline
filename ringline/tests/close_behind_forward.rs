//! How a `forward_to` started behind the peer's FIN ends, and what a
//! `forward_held` after the application's close does (io_uring,
//! RINGLINE-212).
//!
//! With `keep_open_after_peer_fin` off, the peer's FIN requests the close;
//! a `forward_to` started after it runs to its end, and the close waits for
//! it. These tests check that the close is then committed (the peer sees
//! the end, and the connection's task is dropped) within 2 s, with the task
//! still waiting on something else, when the forward finished, failed, or
//! was dropped with its write in flight; and that the application's close
//! (`ConnCtx::close` from another task) stops such a forward into a sink
//! that never takes its bytes, so the slot is freed within 3 s, with the
//! flag off and on.
//!
//! After the application's close, `ConnCtx::close` or `DriverCtx::close`,
//! `forward_held` resolves `Ok(0)`: the close gave the held buffers back
//! (`DriverCtx::close` too since RINGLINE-224), and the peer gets no more
//! bytes.
#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ConnToken, DriverCtx, ParseResult, RinglineBuilder,
    SinkFd,
};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// The forward finishes into a file, then the task waits.
const MODE_FINISHED: u8 = 0;
/// The forward's file sink is open read-only: its write fails.
const MODE_FAILED: u8 = 1;
/// The forward is polled once (its write starts) and dropped.
const MODE_DROPPED: u8 = 2;
/// The forward goes to a socket that never takes its bytes; another task
/// calls `close()` 200 ms after it started.
const MODE_STALLED_CLOSED: u8 = 3;
/// `forward_held` after `ConnCtx::close`.
const MODE_HELD_CONN_CLOSE: u8 = 4;
/// `forward_held` after `DriverCtx::close`.
const MODE_HELD_DRIVER_CLOSE: u8 = 5;
/// As `MODE_DROPPED`, into a socket with room: the write completes before
/// its cancel is seen, with bytes written.
const MODE_DROPPED_SOCKET: u8 = 6;

static MODE: AtomicU8 = AtomicU8::new(0);
static BODY_LEN: AtomicUsize = AtomicUsize::new(0);
static SINK_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
static SINK_ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// What the task saw, per run.
static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Connection tasks that have returned or been dropped.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// A `DriverCtx::close` for `on_tick` to make.
static TICK_CLOSE: Mutex<Option<ConnToken>> = Mutex::new(None);
static TICK_CLOSED: AtomicBool = AtomicBool::new(false);

const HEADER: &[u8] = b"GO\n";
/// `MODE_HELD_*`: what the task queues before the close; the peer must get
/// exactly this. More than the socket buffers hold while the peer waits
/// before reading, so the send is still outstanding when the task polls
/// after the close (else the close completes and drops the task first).
const QUEUED_LEN: usize = 6_000_000;

fn event(e: String) {
    EVENTS.lock().unwrap_or_else(|p| p.into_inner()).push(e);
}

struct CountDone;

impl Drop for CountDone {
    fn drop(&mut self) {
        DONE.fetch_add(1, Ordering::SeqCst);
    }
}

fn set_buf(fd: i32, opt: libc::c_int, n: i32) {
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &n as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt");
}

/// Reads the header line.
async fn header(conn: &ConnCtx) -> bool {
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        let n = conn
            .with_data(|d| {
                let take = d
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(d.len(), |p| p + 1);
                line.extend_from_slice(&d[..take]);
                ParseResult::Consumed(take)
            })
            .await;
        if n == 0 {
            event(format!("end of stream before the header: {line:?}"));
            return false;
        }
    }
    true
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _done = CountDone;
            let mode = MODE.load(Ordering::SeqCst);
            let len = BODY_LEN.load(Ordering::SeqCst);
            match mode {
                MODE_FINISHED | MODE_FAILED | MODE_DROPPED | MODE_DROPPED_SOCKET => {
                    let path = SINK_PATH.lock().unwrap().clone().expect("sink path");
                    let file = std::fs::File::create(&path).expect("create sink file");
                    let file = if mode == MODE_FAILED {
                        drop(file);
                        std::fs::File::open(&path).expect("open sink read-only")
                    } else {
                        file
                    };
                    let socket = (mode == MODE_DROPPED_SOCKET).then(|| {
                        let addr = SINK_ADDR.lock().unwrap().expect("sink address");
                        let s = TcpStream::connect(addr).expect("connect to sink");
                        s.set_nonblocking(true).unwrap();
                        s
                    });
                    // The body and the FIN are in before the header is read.
                    std::thread::sleep(Duration::from_millis(60));
                    if !header(&conn).await {
                        return;
                    }
                    let sink = match &socket {
                        Some(s) => SinkFd::socket(s.as_fd()),
                        None => SinkFd::file(file.as_fd()).expect("file sink"),
                    };
                    let mut fwd = conn.forward_to(&sink, len);
                    if mode == MODE_DROPPED || mode == MODE_DROPPED_SOCKET {
                        // One poll starts the write; the future is then
                        // dropped with it in flight.
                        let mut polled = false;
                        std::future::poll_fn(|cx| {
                            if !polled {
                                polled = true;
                                if let Poll::Ready(r) = Pin::new(&mut fwd).poll(cx) {
                                    event(format!("forward resolved at once: {r:?}"));
                                }
                            }
                            Poll::Ready(())
                        })
                        .await;
                        drop(fwd);
                        event("dropped".into());
                    } else {
                        match fwd.await {
                            Ok(n) => event(format!("forward Ok({n})")),
                            Err(e) => event(format!("forward Err({:?})", e.kind())),
                        }
                    }
                    // Wait on something else: the close does not wait for
                    // this task.
                    ringline::sleep(Duration::from_secs(10)).await;
                    event("slept to the end".into());
                }
                MODE_STALLED_CLOSED => {
                    let addr = SINK_ADDR.lock().unwrap().expect("sink address");
                    let s = TcpStream::connect(addr).expect("connect to sink");
                    set_buf(s.as_raw_fd(), libc::SO_SNDBUF, 4096);
                    s.set_nonblocking(true).unwrap();
                    std::thread::sleep(Duration::from_millis(60));
                    if !header(&conn).await {
                        return;
                    }
                    ringline::spawn(async move {
                        ringline::sleep(Duration::from_millis(200)).await;
                        conn.close();
                    })
                    .unwrap();
                    let r = conn.forward_to(&SinkFd::socket(s.as_fd()), len).await;
                    event(format!("forward {:?}", r.map_err(|e| e.kind())));
                }
                MODE_HELD_CONN_CLOSE | MODE_HELD_DRIVER_CLOSE => {
                    conn.enable_recv_forward();
                    conn.recv_ready().await;
                    // Outstanding, so the connection stays past the close.
                    conn.send_nowait(&vec![1u8; QUEUED_LEN]).unwrap();
                    if mode == MODE_HELD_CONN_CLOSE {
                        conn.close();
                    } else {
                        TICK_CLOSED.store(false, Ordering::SeqCst);
                        *TICK_CLOSE.lock().unwrap() = Some(conn.token());
                        while !TICK_CLOSED.load(Ordering::SeqCst) {
                            ringline::sleep(Duration::from_millis(1)).await;
                        }
                    }
                    match conn.forward_held() {
                        Ok(f) => match f.await {
                            Ok(n) => event(format!("forward_held Ok({n})")),
                            Err(e) => event(format!("forward_held resolved Err({:?})", e.kind())),
                        },
                        Err(e) => event(format!("forward_held Err({:?})", e.kind())),
                    }
                    ringline::sleep(Duration::from_secs(5)).await;
                }
                _ => unreachable!(),
            }
        }
    }

    fn on_tick(&mut self, ctx: &mut DriverCtx<'_>) {
        if let Some(t) = TICK_CLOSE.lock().unwrap().take() {
            ctx.close(t);
            TICK_CLOSED.store(true, Ordering::SeqCst);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn wait_done(within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if DONE.load(Ordering::SeqCst) >= 1 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

/// One connection in `mode`; `client` drives the peer. Returns the events
/// the task recorded.
fn run(mode: u8, keep_open: bool, len: usize, client: impl FnOnce(SocketAddr)) -> Vec<String> {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    MODE.store(mode, Ordering::SeqCst);
    BODY_LEN.store(len, Ordering::SeqCst);
    DONE.store(0, Ordering::SeqCst);
    EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clear();
    let dir = std::env::temp_dir().join(format!(
        "ringline-close-behind-forward-{}-{mode}-{keep_open}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    *SINK_PATH.lock().unwrap() = Some(dir.join("sink"));
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .send_pool(1024, 16 * 1024)
        .tick_timeout_us(1000)
        .keep_open_after_peer_fin(keep_open)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    client(runtime.bound_addr().expect("bound address"));
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Writes the header, `len` body bytes and the FIN at once; then the peer
/// must see the server's end, and the task must be dropped, within 2 s.
fn forward_behind_fin_commits_close(mode: u8) -> Vec<String> {
    let len = 60_000;
    run(mode, false, len, |addr| {
        // A socket sink for `MODE_DROPPED_SOCKET`: accepted by the kernel,
        // with room for the body.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        *SINK_ADDR.lock().unwrap() = Some(listener.local_addr().unwrap());
        let mut c = TcpStream::connect(addr).unwrap();
        let mut all = HEADER.to_vec();
        all.resize(HEADER.len() + len, 7);
        c.write_all(&all).unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let start = Instant::now();
        c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let mut got = Vec::new();
        let end = c.read_to_end(&mut got);
        let elapsed = start.elapsed();
        assert!(
            end.is_ok() && elapsed < Duration::from_secs(2),
            "the peer saw {end:?} after {elapsed:?}, {} bytes; events {:?}",
            got.len(),
            EVENTS.lock().unwrap()
        );
        assert!(
            wait_done(Duration::from_secs(2)),
            "the task was not dropped; events {:?}",
            EVENTS.lock().unwrap()
        );
        drop(listener);
    })
}

/// The last write of a forward behind the FIN completes: the close is
/// committed then, not when the task ends.
#[test]
fn finished_forward_behind_fin_commits_close() {
    let events = forward_behind_fin_commits_close(MODE_FINISHED);
    assert_eq!(events, vec!["forward Ok(60000)".to_string()]);
}

/// A forward behind the FIN whose write fails: the task is woken with the
/// error, and the close is committed after it.
#[test]
fn failed_forward_behind_fin_commits_close() {
    let events = forward_behind_fin_commits_close(MODE_FAILED);
    assert_eq!(events, vec!["forward Err(Uncategorized)".to_string()]);
}

/// A forward behind the FIN dropped with its write in flight: the close is
/// committed once the write's completion comes. Into a file, the write is
/// cancelled (its completion is `ECANCELED`).
#[test]
fn dropped_forward_behind_fin_commits_close() {
    let events = forward_behind_fin_commits_close(MODE_DROPPED);
    assert_eq!(events, vec!["dropped".to_string()]);
}

/// As `dropped_forward_behind_fin_commits_close`, into a socket with room:
/// the write completes with bytes written, and the close is committed then.
#[test]
fn dropped_socket_forward_behind_fin_commits_close() {
    let events = forward_behind_fin_commits_close(MODE_DROPPED_SOCKET);
    assert_eq!(events, vec!["dropped".to_string()]);
}

/// The body and the FIN in one batch, a sink with a 4 KiB send buffer that
/// is never read, and `close()` from another task 200 ms later: the close
/// stops the forward and the slot is freed within 3 s. The forward does not
/// resolve; the task is dropped with it at the close.
fn app_close_stops_stalled_forward(keep_open: bool) {
    let len = 200_000;
    let events = run(MODE_STALLED_CLOSED, keep_open, len, |addr| {
        // Accepted by the kernel, never read.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_buf(listener.as_raw_fd(), libc::SO_RCVBUF, 4096);
        *SINK_ADDR.lock().unwrap() = Some(listener.local_addr().unwrap());
        let mut c = TcpStream::connect(addr).unwrap();
        let mut all = HEADER.to_vec();
        all.resize(HEADER.len() + len, 7);
        c.write_all(&all).unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        assert!(
            wait_done(Duration::from_secs(3)),
            "the slot was not freed within 3 s; events {:?}",
            EVENTS.lock().unwrap()
        );
        drop(listener);
    });
    // The stopped forward does not resolve: the task is dropped with it.
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn app_close_stops_stalled_forward_behind_fin_flag_off() {
    app_close_stops_stalled_forward(false);
}

#[test]
fn app_close_stops_stalled_forward_behind_fin_flag_on() {
    app_close_stops_stalled_forward(true);
}

/// `forward_held` after the application's close, with bytes held: the peer
/// gets what was queued before the close, and nothing more.
fn forward_held_after_close(mode: u8, keep_open: bool) -> Vec<String> {
    run(mode, keep_open, 0, |addr| {
        let mut c = TcpStream::connect(addr).unwrap();
        set_buf(c.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024);
        c.write_all(b"held-data").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        assert_eq!(
            got.len(),
            QUEUED_LEN,
            "the peer got {} bytes, {:?} past the queued send; events {:?}",
            got.len(),
            String::from_utf8_lossy(&got[got.len().min(QUEUED_LEN)..]),
            EVENTS.lock().unwrap()
        );
    })
}

/// `ConnCtx::close` gave the held buffers back: nothing is left to
/// forward, and `forward_held` resolves `Ok(0)`.
#[test]
fn forward_held_after_conn_close_resolves_zero() {
    for keep_open in [false, true] {
        let events = forward_held_after_close(MODE_HELD_CONN_CLOSE, keep_open);
        assert_eq!(events, vec!["forward_held Ok(0)".to_string()]);
    }
}

/// `DriverCtx::close` gives the held buffers back to the ring, as
/// `ConnCtx::close` does: `forward_held` finds the hold empty and resolves
/// `Ok(0)`, and they are not sent. (Before RINGLINE-224 the buffers stayed
/// held, and `forward_held` was refused with `NotConnected`.)
#[test]
fn forward_held_after_driver_close_resolves_zero() {
    for keep_open in [false, true] {
        let events = forward_held_after_close(MODE_HELD_DRIVER_CLOSE, keep_open);
        assert_eq!(events, vec!["forward_held Ok(0)".to_string()]);
    }
}
