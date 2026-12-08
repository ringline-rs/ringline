#![allow(clippy::manual_async_fn)]
#![cfg(target_os = "linux")]
//! Arrival order of UDP sends from one socket whose send buffer is full (L14
//! in `docs/journal/2026-11-send-recv-paradigms-audit.md`).
//!
//! On io_uring each `send_to` is its own SQE, with no link and no per-socket
//! queue. A send that finds the socket's send buffer full waits in the kernel
//! for room, so whether a later send can overtake it is up to the kernel.
//! This test sends numbered datagrams as fast as the send slots allow and
//! counts, at a local receiver, the datagrams that arrive after one with a
//! higher number. It asserts nothing about the order; it prints one line
//! starting `udp-send-order:` for the experiment to collect.
//!
//! The send buffer only fills when something holds the sent skbs charged
//! to the socket. On loopback with the default `noqueue` qdisc,
//! `loopback_xmit` orphans each skb at transmit, so no send waits. `netem`
//! with a delay does not help: it orphans the skb at enqueue
//! (`skb_orphan_partial`). `tbf` holds skbs without orphaning them, so the
//! socket's send buffer fills and sends wait for room. Run it as root:
//!
//! ```text
//! tc qdisc add dev lo root tbf rate 2gbit burst 64kb limit 8mb
//! UDP_SEND_ORDER_COUNT=200000 cargo test -p ringline --test udp_send_order -- --ignored --nocapture
//! ```
//!
//! A qdisc dequeued from a timer can hand packets to loopback's receive on
//! another CPU, and two CPUs' backlogs can reorder them after the send path.
//! `UDP_SEND_ORDER_STD=1` sends the same datagrams from one thread with
//! blocking `std` sends, which leave the socket in order, as the control for
//! that: inversions it shows were made after the send path. Running both
//! under `taskset -c 0` keeps everything on one CPU.
//!
//! The `waits` count in the output is how many times every send slot was in
//! flight (`PoolExhausted`); it happens without a qdisc too. That sends were
//! held for room shows in `elapsed_ms`, which the qdisc's rate then bounds.

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder, UdpSendError};

mod common;

static PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);
static COUNT: AtomicU64 = AtomicU64::new(0);
static WAITS: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicBool = AtomicBool::new(false);
/// Microseconds from the sender's first send to its last `send_to` call.
static SEND_US: AtomicU64 = AtomicU64::new(0);
/// Microseconds from the start of `receive` to the last datagram received.
static LAST_ARRIVAL_US: AtomicU64 = AtomicU64::new(0);

const PAYLOAD: usize = 1200;

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        Sender
    }

    fn on_udp_bind(
        &self,
        mut udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let peer = PEER.lock().unwrap().expect("peer");
            let count = COUNT.load(Ordering::SeqCst);
            let mut buf = [0u8; PAYLOAD];
            let mut seq = 0u64;
            let start = Instant::now();
            while seq < count {
                buf[..8].copy_from_slice(&seq.to_le_bytes());
                match udp.send_to(peer, &buf) {
                    Ok(()) => seq += 1,
                    Err(UdpSendError::PoolExhausted) | Err(UdpSendError::SubmissionQueueFull) => {
                        WAITS.fetch_add(1, Ordering::Relaxed);
                        udp.send_ready().await;
                    }
                    // On io_uring an earlier send's error is reported by a
                    // later call, which does not send its own datagram, so
                    // the same number is sent again.
                    Err(_) => {
                        ERRORS.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            SEND_US.store(start.elapsed().as_micros() as u64, Ordering::SeqCst);
            DONE.store(true, Ordering::SeqCst);
        }))
    }
}

fn set_rcvbuf(sock: &UdpSocket, bytes: libc::c_int) {
    use std::os::fd::AsRawFd;
    // `SO_RCVBUFFORCE` passes `rmem_max` as root; otherwise fall back to the
    // capped `SO_RCVBUF`. A receive drop removes a datagram and cannot make an
    // inversion, so a smaller buffer costs only coverage.
    for opt in [libc::SO_RCVBUFFORCE, libc::SO_RCVBUF] {
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&raw const bytes).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return;
        }
    }
}

#[test]
#[ignore = "a measurement: needs a qdisc on lo that holds packets; see the module doc"]
fn udp_send_order_with_a_full_send_buffer() {
    let count: u64 = std::env::var("UDP_SEND_ORDER_COUNT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    COUNT.store(count, Ordering::SeqCst);
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    set_rcvbuf(&rx, 64 << 20);
    rx.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    *PEER.lock().unwrap() = Some(rx.local_addr().unwrap());

    if std::env::var_os("UDP_SEND_ORDER_STD").is_some() {
        let peer = rx.local_addr().unwrap();
        std::thread::spawn(move || {
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut buf = [0u8; PAYLOAD];
            let start = Instant::now();
            for seq in 0..count {
                buf[..8].copy_from_slice(&seq.to_le_bytes());
                while tx.send_to(&buf, peer).is_err() {
                    ERRORS.fetch_add(1, Ordering::Relaxed);
                }
            }
            SEND_US.store(start.elapsed().as_micros() as u64, Ordering::SeqCst);
            DONE.store(true, Ordering::SeqCst);
        });
        let (received, inversions, max_displacement, elapsed) = receive(&rx);
        report(
            "std",
            count,
            received,
            inversions,
            max_displacement,
            elapsed,
        );
        return;
    }

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .send_pool(1024, 2048)
        // `UDP_SEND_ORDER_SLOTS` overrides the send slots (RINGLINE-48: one
        // slot keeps order without any change to the driver).
        .udp_send_slots(
            std::env::var("UDP_SEND_ORDER_SLOTS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(256),
        )
        .standalone_task_capacity(16)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<Sender>()
        .expect("launch");

    let (received, inversions, max_displacement, elapsed) = receive(&rx);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    report(
        "ringline",
        count,
        received,
        inversions,
        max_displacement,
        elapsed,
    );
    assert!(DONE.load(Ordering::SeqCst), "the sender did not finish");
}

/// Read datagrams until the sender is done and the socket is quiet. Returns
/// the count received, the inversions (a datagram arriving after one with a
/// higher number), the largest such gap, and the time taken.
fn receive(rx: &UdpSocket) -> (u64, u64, u64, Duration) {
    let start = Instant::now();
    let mut received = 0u64;
    let mut inversions = 0u64;
    let mut max_displacement = 0u64;
    let mut highest: Option<u64> = None;
    let mut buf = [0u8; PAYLOAD + 64];
    loop {
        match rx.recv(&mut buf) {
            Ok(n) if n >= 8 => {
                let seq = u64::from_le_bytes(buf[..8].try_into().unwrap());
                received += 1;
                LAST_ARRIVAL_US.store(start.elapsed().as_micros() as u64, Ordering::Relaxed);
                match highest {
                    Some(h) if seq < h => {
                        inversions += 1;
                        max_displacement = max_displacement.max(h - seq);
                    }
                    _ => highest = Some(seq),
                }
            }
            Ok(_) => {}
            Err(_) if DONE.load(Ordering::SeqCst) => break,
            Err(_) if start.elapsed() > Duration::from_secs(300) => break,
            Err(_) => {}
        }
    }
    (received, inversions, max_displacement, start.elapsed())
}

fn report(
    sender: &str,
    count: u64,
    received: u64,
    inversions: u64,
    max_displacement: u64,
    elapsed: Duration,
) {
    // `RINGLINE_UDP_ORDERED` selected the RINGLINE-48 ordered-send
    // prototype (commit d9efe2e9); the driver on `main` ignores it.
    let ordered = std::env::var("RINGLINE_UDP_ORDERED").unwrap_or_else(|_| "0".into());
    println!(
        "udp-send-order: sender={sender} ordered={} sent={count} received={received} inversions={inversions} \
         max_displacement={max_displacement} waits={} send_errors={} elapsed_ms={} send_us={} last_arrival_us={}",
        ordered,
        WAITS.load(Ordering::Relaxed),
        ERRORS.load(Ordering::Relaxed),
        elapsed.as_millis(),
        SEND_US.load(Ordering::SeqCst),
        LAST_ARRIVAL_US.load(Ordering::Relaxed),
    );
    assert!(DONE.load(Ordering::SeqCst), "the sender did not finish");
}
