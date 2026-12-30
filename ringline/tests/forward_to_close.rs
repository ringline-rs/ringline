#![allow(clippy::manual_async_fn)]
#![cfg(has_io_uring)]
//! A forward that is given up, or that runs into the connection's close, must
//! free the connection's slot and must never write bytes it does not own
//! (RINGLINE-189).
//!
//! - A `ForwardToFuture` dropped by a timeout after the peer's FIN, on a
//!   connection from `connect()`: the close the FIN waited with must start,
//!   or the slot is never freed.
//! - An outbound `forward_held` given up and then `close()`d frees its slot.
//! - A `forward_to` started once the connection's `Close` was submitted, with
//!   a slow sink: at the `Close` CQE its write was still in the kernel, and the
//!   receive buffer it read was given back to the ring. Later connections then
//!   received into it, and the sink got their bytes.
//! - A `ForwardToFuture` dropped with its write waiting for room in the sink:
//!   the caller closes the sink, its descriptor number goes to a new socket,
//!   and the runtime must not resubmit the remainder to that number.
//!
//! `RINGLINE_FIN_RUNS` sets the rounds of the slow-sink test (default 5).

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, SinkFd};

/// The tests share statics; run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static MODE: AtomicUsize = AtomicUsize::new(0);
static SINK: Mutex<Option<SocketAddr>> = Mutex::new(None);
static TRAP: Mutex<Option<SocketAddr>> = Mutex::new(None);
static PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static DONE: AtomicUsize = AtomicUsize::new(0);
static OLD_FD: AtomicI32 = AtomicI32::new(-1);
static NEW_FD: AtomicI32 = AtomicI32::new(-1);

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
                // forward_to a sink that fills; give up after 100 ms, close
                // the sink, and open a socket that takes its number.
                3 => {
                    let s = small_sink(SINK.lock().unwrap().unwrap());
                    OLD_FD.store(s.as_raw_fd(), SeqCst);
                    {
                        let k = SinkFd::socket(s.as_fd());
                        let _ = ringline::timeout(ms(100), conn.forward_to(&k, 1 << 30)).await;
                    }
                    drop(s);
                    let t = TcpStream::connect(TRAP.lock().unwrap().unwrap()).unwrap();
                    t.set_nonblocking(true).unwrap();
                    NEW_FD.store(t.as_raw_fd(), SeqCst);
                    DONE.store(1, SeqCst);
                    ringline::sleep(ms(1500)).await;
                    drop(t);
                }
                _ => {}
            }
        }
    }

    fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
        match MODE.load(SeqCst) {
            10 | 11 => Some(Box::pin(outbound(MODE.load(SeqCst)))),
            _ => None,
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        H
    }
}

/// Twelve connections to a peer that sends and then its FIN, one after the
/// other, each given up: 10 drops a `forward_to` by a timeout, 11 stops
/// `forward_held` with buffers held and calls `close()`.
async fn outbound(mode: usize) {
    let peer = PEER.lock().unwrap().unwrap();
    for _ in 0..12 {
        let conn = match ringline::connect(peer) {
            Ok(f) => match f.await {
                Ok(c) => c,
                Err(_) => return,
            },
            Err(_) => return,
        };
        if mode == 10 {
            let s = small_sink(SINK.lock().unwrap().unwrap());
            let k = SinkFd::socket(s.as_fd());
            let _ = ringline::timeout(ms(100), conn.forward_to(&k, 1 << 30)).await;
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
            let _ = s.shutdown(Shutdown::Write);
            keep.push(s);
        }
    });
    MODE.store(mode, SeqCst);
    DONE.store(0, SeqCst);
    let (rt, handles) = RinglineBuilder::new(config(4).build().unwrap())
        .launch::<H>()
        .unwrap();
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
                let (mut k1, _) = l.accept().unwrap();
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

/// A `forward_to` dropped while its write waits for room in the sink, whose
/// descriptor the caller then closes and a new socket takes. When the old
/// sink drains, the runtime must not send the rest to the new socket.
#[test]
fn a_dropped_forward_to_never_writes_to_a_reused_descriptor() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sink = small_listener();
    *SINK.lock().unwrap() = Some(sink.local_addr().unwrap());
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    *TRAP.lock().unwrap() = Some(trap.local_addr().unwrap());
    MODE.store(3, SeqCst);
    DONE.store(0, SeqCst);
    OLD_FD.store(-1, SeqCst);
    NEW_FD.store(-1, SeqCst);
    let (rt, handles) = RinglineBuilder::new(config(4).build().unwrap())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .unwrap();
    let addr = rt.bound_addr().unwrap();

    let client = TcpStream::connect(addr).unwrap();
    let (mut k, _) = sink.accept().unwrap();
    let writer = {
        let mut w = client.try_clone().unwrap();
        w.set_write_timeout(Some(ms(3000))).unwrap();
        std::thread::spawn(move || {
            let _ = w.write_all(&body(3, 2 << 20));
        })
    };
    let t = Instant::now();
    while DONE.load(SeqCst) == 0 && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(ms(5));
    }
    assert_eq!(DONE.load(SeqCst), 1, "the forward was given up");
    let (mut trapped, _) = trap.accept().unwrap();
    // The old sink drains: its socket has room again.
    k.set_read_timeout(Some(ms(500))).unwrap();
    let mut v = Vec::new();
    let _ = k.read_to_end(&mut v);
    trapped.set_read_timeout(Some(ms(500))).unwrap();
    let mut got = Vec::new();
    let _ = trapped.read_to_end(&mut got);
    let reused = OLD_FD.load(SeqCst) == NEW_FD.load(SeqCst);
    let _ = client.shutdown(Shutdown::Both);
    let _ = writer.join();
    rt.shutdown();
    for h in handles {
        let _ = h.join();
    }
    assert!(
        got.is_empty(),
        "the socket that took the closed sink's number got {} bytes (number reused: {reused})",
        got.len()
    );
    assert!(
        v.iter().enumerate().all(|(i, x)| *x == pattern(3, i)),
        "the old sink got a prefix of the body"
    );
}
