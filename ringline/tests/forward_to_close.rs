#![allow(clippy::manual_async_fn)]
#![cfg(has_io_uring)]
//! A forward that is given up, or that runs into the connection's close, must
//! free the connection's slot and must never write bytes it does not own
//! (RINGLINE-189).
//!
//! - A `ForwardToFuture` dropped by a timeout after the peer's FIN, on a
//!   connection from `connect()`: the close the FIN waited with must start,
//!   or the slot is never freed.
//! - The same when the future is dropped before the FIN, and when a forward
//!   from a `connect()`ed connection is dropped with its task, whose own
//!   client left.
//! - An outbound `forward_held` given up and then `close()`d frees its slot.
//! - A `forward_to` started once the connection's `Close` was submitted, with
//!   a slow sink: at the `Close` CQE its write was still in the kernel, and the
//!   receive buffer it read was given back to the ring. Later connections then
//!   received into it, and the sink got their bytes.
//!
//! A `ForwardToFuture` dropped with its write in the kernel must not resubmit
//! to its sink, whose descriptor the caller may close and reuse: unit tests in
//! `backend/uring/event_loop.rs` (`a_dropped_forward_to_*`), because a short
//! write or an `EAGAIN` from a socket sink is not reliably produced here.
//!
//! `RINGLINE_FIN_RUNS` sets the rounds of the slow-sink test (default 5).

use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, SinkFd};

/// The tests share statics; run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static MODE: AtomicUsize = AtomicUsize::new(0);
static SINK: Mutex<Option<SocketAddr>> = Mutex::new(None);
static PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static DONE: AtomicUsize = AtomicUsize::new(0);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pattern(seed: u8, i: usize) -> u8 {
    (i.wrapping_mul(7) % 251) as u8 ^ seed
}

fn body(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| pattern(seed, i)).collect()
}

fn runs(default: usize) -> usize {
    std::env::var("RINGLINE_FIN_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn config(max_connections: u32) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(64, 16 * 1024)
        .max_connections(max_connections)
}

fn set_buf(fd: RawFd, opt: i32, bytes: i32) {
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &bytes as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
}

/// A listener whose accepted sockets have a small receive buffer, so a sink
/// connected to it fills fast.
fn small_listener() -> TcpListener {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    set_buf(l.as_raw_fd(), libc::SO_RCVBUF, 4096);
    l
}

/// A nonblocking socket to `addr` with a small send buffer.
fn small_sink(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    set_buf(s.as_raw_fd(), libc::SO_SNDBUF, 4096);
    s.set_nonblocking(true).unwrap();
    s
}

struct H;
impl AsyncEventHandler for H {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match MODE.load(SeqCst) {
                // Length-prefixed bodies, each forwarded to a fresh slow sink.
                1 => loop {
                    let mut hdr = [0u8; 4];
                    let n = conn
                        .with_data(|d| {
                            if d.len() < 4 {
                                return ParseResult::NeedMore;
                            }
                            hdr.copy_from_slice(&d[..4]);
                            ParseResult::Consumed(4)
                        })
                        .await;
                    if n == 0 {
                        break;
                    }
                    let len = u32::from_be_bytes(hdr) as usize;
                    let s = small_sink(SINK.lock().unwrap().unwrap());
                    let k = SinkFd::socket(s.as_fd());
                    if conn.forward_to(&k, len).await.is_err() {
                        break;
                    }
                },
                // A plain echo, for the connections that reuse the slot.
                2 => loop {
                    let mut v = Vec::new();
                    let n = conn
                        .with_data(|d| {
                            v.extend_from_slice(d);
                            ParseResult::Consumed(d.len())
                        })
                        .await;
                    if n == 0 {
                        break;
                    }
                    let _ = conn.send_nowait(&v);
                },
                // Forward from a `connect()`ed connection until the client
                // leaves, which drops this task.
                mode @ (20 | 21) => {
                    let Some(source) = connect_peer().await else {
                        return;
                    };
                    DONE.fetch_add(1, SeqCst);
                    if mode == 20 {
                        let s = small_sink(SINK.lock().unwrap().unwrap());
                        let k = SinkFd::socket(s.as_fd());
                        let _ = source.forward_to(&k, 1 << 30).await;
                    } else {
                        source.enable_recv_forward();
                        loop {
                            source.recv_ready().await;
                            let Ok(f) = source.forward_held() else { break };
                            if f.await.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    }
                    source.close();
                }
                // Drop a `forward_to` in the poll that pushed its write, close
                // the sink, and open another socket under its number. In mode 7
                // a request that fails as it is submitted is ahead of it.
                mode @ (3 | 7) => {
                    let mut failing = None;
                    let s = small_sink(SINK.lock().unwrap().unwrap());
                    let number = s.as_raw_fd();
                    {
                        let k = SinkFd::socket(s.as_fd());
                        let mut f = Box::pin(conn.forward_to(&k, 1 << 20));
                        let mut polls = 0;
                        std::future::poll_fn(|cx| {
                            polls += 1;
                            if polls == 2 && mode == 7 {
                                failing = Some(ringline::fs::remove("a".repeat(5000)).unwrap());
                            }
                            let _ = f.as_mut().poll(cx);
                            // The second poll is the data's: it starts the write.
                            if polls == 2 {
                                std::task::Poll::Ready(())
                            } else {
                                std::task::Poll::Pending
                            }
                        })
                        .await;
                    }
                    drop(s);
                    let other = TcpStream::connect(PEER.lock().unwrap().unwrap()).unwrap();
                    if other.as_raw_fd() == number {
                        DONE.fetch_add(1, SeqCst);
                    }
                    if let Some(f) = failing {
                        assert!(f.await.is_err());
                    }
                    ringline::sleep(ms(50)).await;
                }
                // Leave a forwarding connection from `connect` without `close()`.
                4 => {
                    if let Some(u) = connect_peer().await {
                        u.enable_recv_forward();
                    }
                }
                // Hand one to a task that enables forwarding, then is busy.
                5 => {
                    let Some(u) = connect_peer().await else {
                        return;
                    };
                    let _ = ringline::timeout(ms(5), u.recv_ready()).await;
                    let _ = ringline::spawn(async move {
                        u.enable_recv_forward();
                        DONE.fetch_add(1, SeqCst);
                        ringline::sleep(ms(100)).await;
                        loop {
                            u.recv_ready().await;
                            let Ok(f) = u.forward_held() else { break };
                            if f.await.unwrap_or(0) == 0 {
                                break;
                            }
                        }
                    });
                }
                // Abort the task that forwards, and start another, which gets
                // its id.
                6 => {
                    let Some(u) = connect_peer().await else {
                        return;
                    };
                    let h = ringline::spawn_with_handle(async move {
                        u.enable_recv_forward();
                        ringline::sleep(Duration::from_secs(60)).await;
                    })
                    .unwrap();
                    ringline::sleep(ms(5)).await;
                    h.abort();
                    let _ = ringline::spawn(ringline::sleep(Duration::from_secs(60)));
                }
                // The same for a task that aborts itself, then waits.
                8 => {
                    let Some(u) = connect_peer().await else {
                        return;
                    };
                    let own = Rc::new(Cell::new(None::<ringline::TaskId>));
                    let id = own.clone();
                    let task = ringline::spawn(async move {
                        ringline::sleep(ms(1)).await;
                        u.enable_recv_forward();
                        id.get().unwrap().cancel();
                        u.recv_ready().await;
                        ringline::sleep(Duration::from_secs(60)).await;
                    })
                    .unwrap();
                    own.set(Some(task));
                    ringline::sleep(ms(20)).await;
                    let _ = ringline::spawn(ringline::sleep(Duration::from_secs(60)));
                }
                _ => {}
            }
        }
    }

    fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
        match MODE.load(SeqCst) {
            10..=12 => Some(Box::pin(outbound(MODE.load(SeqCst)))),
            _ => None,
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        H
    }
}

/// `None` when no connection slot is free.
async fn connect_peer() -> Option<ConnCtx> {
    let peer = PEER.lock().unwrap().unwrap();
    ringline::connect(peer).ok()?.await.ok()
}

/// Twelve connections to a peer that sends and then its FIN, one after the
/// other, each given up: 10 drops a `forward_to` by a timeout after the FIN,
/// 12 before it, and 11 stops `forward_held` with buffers held and calls
/// `close()`.
async fn outbound(mode: usize) {
    for _ in 0..12 {
        let Some(conn) = connect_peer().await else {
            return;
        };
        if mode != 11 {
            let s = small_sink(SINK.lock().unwrap().unwrap());
            let k = SinkFd::socket(s.as_fd());
            let wait = if mode == 10 { ms(100) } else { ms(20) };
            let _ = ringline::timeout(wait, conn.forward_to(&k, 1 << 30)).await;
            if mode == 12 {
                // Let the rest and the FIN in.
                ringline::sleep(ms(200)).await;
            }
        } else {
            conn.enable_recv_forward();
            conn.recv_ready().await;
            // Let the FIN in, then give up with the buffers still held.
            ringline::sleep(ms(30)).await;
            conn.close();
        }
        ringline::sleep(ms(30)).await;
        DONE.fetch_add(1, SeqCst);
    }
}

fn outbound_case(mode: usize) -> usize {
    let _sink = small_listener();
    *SINK.lock().unwrap() = Some(_sink.local_addr().unwrap());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    *PEER.lock().unwrap() = Some(peer.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut keep = Vec::new();
        for s in peer.incoming() {
            let Ok(mut s) = s else { break };
            let _ = s.write_all(&body(1, 100_000));
            if mode >= 12 {
                // More data and the FIN once the forward is gone.
                std::thread::sleep(ms(100));
                let _ = s.write_all(&body(1, 1000));
            }
            let _ = s.shutdown(Shutdown::Write);
            keep.push(s);
        }
    });
    MODE.store(mode, SeqCst);
    DONE.store(0, SeqCst);
    let (rt, handles) = RinglineBuilder::new(config(4).build().unwrap())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .unwrap();
    if mode >= 20 {
        for _ in 0..12 {
            // A client that leaves while its task forwards.
            let client = TcpStream::connect(rt.bound_addr().unwrap()).unwrap();
            std::thread::sleep(ms(50));
            drop(client);
            std::thread::sleep(ms(200));
        }
    }
    let t = Instant::now();
    while DONE.load(SeqCst) < 12 && t.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(ms(20));
    }
    let done = DONE.load(SeqCst);
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
    done
}

/// Before: only 4 of 12 connects worked with 4 slots, because the dropped
/// forward never started the close the FIN waited with.
#[test]
fn outbound_forward_to_dropped_after_a_fin_frees_its_slot() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(outbound_case(10), 12, "connections completed with 4 slots");
}

#[test]
fn outbound_forward_to_dropped_before_the_fin_frees_its_slot() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(outbound_case(12), 12, "connections completed with 4 slots");
}

/// The client's close drops the task, so the task cannot call `close()`.
#[test]
fn outbound_forwards_dropped_with_their_task_free_their_slots() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        outbound_case(20),
        12,
        "forward_to: connections with 4 slots"
    );
    assert_eq!(
        outbound_case(21),
        12,
        "forward_held: connections with 4 slots"
    );
}

#[test]
fn outbound_forward_held_given_up_and_closed_frees_its_slot() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(outbound_case(11), 12, "connections completed with 4 slots");
}

/// `forward_to` started after the `Close` was submitted, with a slow sink,
/// then later connections take the slot and receive into the ring. The sink
/// must get a prefix of the body and nothing else. Before: wrong bytes at the
/// sink in 9 or 10 of 10 rounds.
#[test]
fn forward_to_after_the_close_never_sends_another_connections_bytes() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let rounds = runs(5);
    // FIN before the only forward, and FIN during the first of two.
    for fin_first in [true, false] {
        let mut wrong = Vec::new();
        for round in 0..rounds {
            let l = small_listener();
            *SINK.lock().unwrap() = Some(l.local_addr().unwrap());
            MODE.store(1, SeqCst);
            let (rt, handles) =
                RinglineBuilder::new(config(1).forward_hold_cap(60).build().unwrap())
                    .bind("127.0.0.1:0".parse().unwrap())
                    .launch::<H>()
                    .unwrap();
            let addr = rt.bound_addr().unwrap();

            let (l1, l2) = (60_000usize, 300_000usize);
            let mut msg = Vec::new();
            if !fin_first {
                msg.extend((l1 as u32).to_be_bytes());
                msg.extend(body(1, l1));
            }
            msg.extend((l2 as u32).to_be_bytes());
            msg.extend(body(2, l2));
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.write_all(&msg).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            if !fin_first {
                // The first sink: let the FIN in, then read it all.
                l.set_nonblocking(true).unwrap();
                let t = Instant::now();
                let mut k1 = loop {
                    match l.accept() {
                        Ok((k, _)) => break k,
                        Err(e) => assert!(t.elapsed() < Duration::from_secs(30), "no sink: {e}"),
                    }
                    std::thread::sleep(ms(1));
                };
                k1.set_nonblocking(false).unwrap();
                std::thread::sleep(ms(80));
                k1.set_read_timeout(Some(ms(3000))).unwrap();
                let mut v = Vec::new();
                let _ = k1.read_to_end(&mut v);
            }
            l.set_nonblocking(true).unwrap();
            let t = Instant::now();
            let k2 = loop {
                if let Ok((k, _)) = l.accept() {
                    break Some(k);
                }
                if t.elapsed() > ms(500) {
                    break None;
                }
                std::thread::sleep(ms(1));
            };
            // The connection is closed: its slot is free.
            let mut v = Vec::new();
            let _ = s.read_to_end(&mut v);
            // Later connections take the slot and fill receive buffers.
            MODE.store(2, SeqCst);
            for _ in 0..20 {
                if let Ok(mut q) = TcpStream::connect(addr) {
                    q.set_read_timeout(Some(ms(200))).unwrap();
                    let _ = q.write_all(&vec![b'Z'; 200_000]);
                    let mut r = vec![0u8; 200_000];
                    let _ = q.read_exact(&mut r);
                }
            }
            if let Some(mut k2) = k2 {
                k2.set_nonblocking(false).unwrap();
                k2.set_read_timeout(Some(ms(1000))).unwrap();
                let mut v = Vec::new();
                let _ = k2.read_to_end(&mut v);
                if let Some(p) = v.iter().enumerate().position(|(i, x)| *x != pattern(2, i)) {
                    wrong.push(format!(
                        "round {round}: byte {p} of {}: {:?}",
                        v.len(),
                        String::from_utf8_lossy(&v[p..(p + 12).min(v.len())])
                    ));
                }
            }
            rt.shutdown();
            for h in handles {
                let _ = h.join();
            }
        }
        assert!(
            wrong.is_empty(),
            "FIN first {fin_first}: the sink got bytes that are not the body's: {wrong:?}"
        );
    }
}

/// The next connection to `l`, or a panic after 30 s.
fn accept(l: &TcpListener) -> TcpStream {
    l.set_nonblocking(true).unwrap();
    let t = Instant::now();
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return s;
            }
            Err(e) => assert!(t.elapsed() < Duration::from_secs(30), "no connection: {e}"),
        }
        std::thread::sleep(ms(1));
    }
}

fn launch(mode: usize) -> (ringline::ShutdownHandle, Vec<Worker>, SocketAddr) {
    MODE.store(mode, SeqCst);
    DONE.store(0, SeqCst);
    let (rt, handles) = RinglineBuilder::new(config(16).build().unwrap())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .unwrap();
    let addr = rt.bound_addr().unwrap();
    (rt, handles, addr)
}

type Worker = std::thread::JoinHandle<Result<(), ringline::Error>>;

/// The write of a `forward_to` dropped before the worker submitted it goes to
/// the sink, not to a later file with the sink's descriptor number.
#[test]
fn forward_to_dropped_before_its_write_is_submitted_never_writes_to_a_reused_number() {
    dropped_before_submitted(3);
}

/// The same with a request ahead of the write that fails as it is submitted:
/// the kernel must still take the write behind it.
#[test]
fn forward_to_dropped_behind_a_failing_request_never_writes_to_a_reused_number() {
    dropped_before_submitted(7);
}

fn dropped_before_submitted(mode: usize) {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sinks = TcpListener::bind("127.0.0.1:0").unwrap();
    *SINK.lock().unwrap() = Some(sinks.local_addr().unwrap());
    let others = TcpListener::bind("127.0.0.1:0").unwrap();
    *PEER.lock().unwrap() = Some(others.local_addr().unwrap());
    let (rt, handles, addr) = launch(mode);
    for _ in 0..10 {
        let mut c = TcpStream::connect(addr).unwrap();
        let _sink = accept(&sinks);
        std::thread::sleep(ms(20));
        c.write_all(&body(1, 3000)).unwrap();
        let mut got = Vec::new();
        let _ = accept(&others).read_to_end(&mut got);
        assert_eq!(got.len(), 0, "the other socket got the forward's bytes");
    }
    assert!(DONE.load(SeqCst) > 0, "the number was never reused");
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
}

/// The task that owned a forwarding connection has ended and another client
/// has its slot, so its id, when the FIN arrives: the connection still closes.
#[test]
fn outbound_forwarder_whose_owners_id_is_reused_closes_at_the_fin() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    *PEER.lock().unwrap() = Some(peer.local_addr().unwrap());
    let (rt, handles, addr) = launch(4);
    let mut stay = Vec::new();
    for _ in 0..4 {
        MODE.store(4, SeqCst);
        let mut c = TcpStream::connect(addr).unwrap();
        let mut u = accept(&peer);
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = c.read_to_end(&mut Vec::new());
        std::thread::sleep(ms(30));
        MODE.store(2, SeqCst);
        let mut next = TcpStream::connect(addr).unwrap();
        next.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        next.write_all(b"x").unwrap();
        next.read_exact(&mut [0u8; 1]).unwrap();
        stay.push(next);
        u.write_all(&body(1, 3000)).unwrap();
        u.shutdown(Shutdown::Write).unwrap();
        // The end or a reset; a timeout means it stayed open.
        if let Err(e) = u.read_to_end(&mut Vec::new()) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "still open");
        }
    }
    drop(stay);
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
}

/// The same when the owner was a spawned task that was aborted, and the next
/// spawned task has its id.
#[test]
fn outbound_forwarder_whose_owner_was_aborted_closes_at_the_fin() {
    aborted_owner(6);
}

/// The same when the owner aborted itself.
#[test]
fn outbound_forwarder_whose_owner_aborted_itself_closes_at_the_fin() {
    aborted_owner(8);
}

fn aborted_owner(mode: usize) {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    *PEER.lock().unwrap() = Some(peer.local_addr().unwrap());
    let (rt, handles, addr) = launch(mode);
    for _ in 0..4 {
        let mut c = TcpStream::connect(addr).unwrap();
        let mut u = accept(&peer);
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = c.read_to_end(&mut Vec::new());
        u.write_all(&body(1, 3000)).unwrap();
        u.shutdown(Shutdown::Write).unwrap();
        // The end or a reset; a timeout means it stayed open.
        if let Err(e) = u.read_to_end(&mut Vec::new()) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "still open");
        }
    }
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
}

/// A task handed a connection from `connect` owns it once it has called
/// `enable_recv_forward`, also when the first task gave up a wait on it.
#[test]
fn outbound_forwarder_handed_over_echoes_everything_before_the_fin() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    *PEER.lock().unwrap() = Some(peer.local_addr().unwrap());
    let (rt, handles, addr) = launch(5);
    for i in 0..5 {
        let _c = TcpStream::connect(addr).unwrap();
        let mut u = accept(&peer);
        let t = Instant::now();
        while DONE.load(SeqCst) <= i {
            assert!(t.elapsed() < Duration::from_secs(30), "not handed over");
            std::thread::sleep(ms(1));
        }
        u.write_all(&body(1, 50_000)).unwrap();
        u.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        let _ = u.read_to_end(&mut got);
        assert!(got == body(1, 50_000), "{} of 50000 bytes", got.len());
    }
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
}
