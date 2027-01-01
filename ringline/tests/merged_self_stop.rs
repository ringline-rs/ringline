//! A worker in `AcceptMode::Merged` that stops itself through
//! `request_shutdown()`, while the runtime runs on, leaves the accept
//! rotation: every connection queued on its `SO_REUSEPORT` socket is served
//! or sees its end, and every later one reaches the worker still running
//! (RINGLINE-210).
//!
//! Each round launches two tick-free workers, makes a burst of 40 connects,
//! has worker 0 request its shutdown on its first accept, and then connects
//! 20 more clients after worker 0 has exited. A client that neither answers
//! an echo nor sees its connection end within 2 s is open and silent. One
//! round by default; `RINGLINE_210_ROUNDS=<n>` runs more and prints each
//! round.
//!
//! `the_last_merged_worker_to_stop_itself_shuts_the_listeners` runs one
//! worker, which stops itself: the listeners must then refuse a connect.
//!
//! On a build whose driver has no merged accept (the portable driver),
//! `AcceptMode::Merged` runs as the pool, and the test checks the same.

#![cfg(feature = "unstable-accept")]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use ringline::{AcceptMode, AsyncEventHandler, ConfigBuilder, Connection, ParseResult};

struct StopsWorkerZero {
    id: usize,
}

impl AsyncEventHandler for StopsWorkerZero {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        let id = self.id;
        async move {
            if id == 0 {
                ringline::request_shutdown().expect("inside the executor");
                std::future::pending::<()>().await;
            }
            // Echo until the peer closes.
            loop {
                let mut buf = Vec::new();
                let n = conn
                    .with_data(|d| {
                        buf.extend_from_slice(d);
                        ParseResult::Consumed(d.len())
                    })
                    .await;
                if n == 0 || conn.send(&buf).is_err() {
                    return;
                }
            }
        }
    }
    fn create_for_worker(id: usize) -> Self {
        StopsWorkerZero { id }
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct Fates {
    served: usize,
    closed: usize,
    silent: usize,
}

fn probe(mut s: TcpStream, fates: &mut Fates) {
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    if s.write_all(b"ping").is_err() {
        fates.closed += 1;
        return;
    }
    let mut buf = [0u8; 4];
    match s.read(&mut buf) {
        Ok(0) => fates.closed += 1,
        Ok(_) => fates.served += 1,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            fates.silent += 1
        }
        Err(_) => fates.closed += 1,
    }
}

/// One round: the fates of the burst and of the later clients.
fn round() -> (Fates, Fates) {
    let config = ConfigBuilder::new()
        .workers(2)
        .pin_to_core(false)
        .sq_entries(64)
        .cq_entries(256)
        .max_connections(128)
        .send_pool(64, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tick_timeout_us(0)
        .accept_mode(AcceptMode::Merged)
        .build()
        .expect("valid config");
    let (runtime, mut handles) = ringline::RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<StopsWorkerZero>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound");
    let burst: Vec<TcpStream> = (0..40)
        .map(|_| TcpStream::connect(addr).expect("connect"))
        .collect();
    // Generous: growing the process's fd table during the burst can stall
    // worker 0 in the kernel for seconds on an overloaded host (8 s was
    // measured).
    let deadline = Instant::now() + Duration::from_secs(60);
    while !handles[0].is_finished() {
        assert!(Instant::now() < deadline, "worker 0 never exited");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!handles[1].is_finished(), "worker 1 exited");

    let late: Vec<TcpStream> = (0..20)
        .map(|_| TcpStream::connect(addr).expect("late connect"))
        .collect();
    let mut late_fates = Fates::default();
    for c in late {
        probe(c, &mut late_fates);
    }
    let mut burst_fates = Fates::default();
    for c in burst {
        probe(c, &mut burst_fates);
    }

    // A requested stop is a clean exit, not a failure.
    let rest = handles.split_off(1);
    for h in handles {
        h.join()
            .expect("worker 0 panicked")
            .expect("worker 0's stop returned an error");
    }
    runtime.shutdown();
    common::join_workers_within(&runtime, rest, Duration::from_secs(10));
    (burst_fates, late_fates)
}

#[test]
fn a_merged_worker_that_stops_itself_leaves_the_rotation() {
    let rounds: usize = std::env::var("RINGLINE_210_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut failures = Vec::new();
    for r in 0..rounds {
        let (burst, late) = round();
        eprintln!("round {r}: burst {burst:?}, late {late:?}");
        if burst.silent > 0 || late.served != 20 {
            failures.push((r, burst, late));
        }
    }
    assert!(
        failures.is_empty(),
        "rounds with a silent burst client or a late client not served, of {rounds}: \
         {failures:?}"
    );
}

/// The last worker accepting stops itself: the merged listeners are shut
/// down, so every client of the burst sees its connection end within 2 s and
/// a later connect is refused rather than queued with nobody to accept it
/// (RINGLINE-214). io_uring only: the portable driver runs the pool, whose
/// acceptor learns of the exit only from the next connection it places.
#[cfg(has_io_uring)]
#[test]
fn the_last_merged_worker_to_stop_itself_shuts_the_listeners() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .cq_entries(256)
        .max_connections(128)
        .send_pool(64, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tick_timeout_us(0)
        .accept_mode(AcceptMode::Merged)
        .build()
        .expect("valid config");
    let (runtime, handles) = ringline::RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<StopsWorkerZero>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound");
    // The worker stops on its first accept, so over a long round trip a
    // connect late in the burst can be refused: it counts as closed.
    let mut burst_fates = Fates::default();
    let burst: Vec<TcpStream> = (0..40)
        .filter_map(|_| {
            let c = TcpStream::connect(addr).ok();
            burst_fates.closed += usize::from(c.is_none());
            c
        })
        .collect();
    // Generous: growing the process's fd table during the burst can stall
    // worker 0 in the kernel for seconds on an overloaded host (8 s was
    // measured).
    let deadline = Instant::now() + Duration::from_secs(60);
    while !handles[0].is_finished() {
        assert!(Instant::now() < deadline, "worker 0 never exited");
        std::thread::sleep(Duration::from_millis(1));
    }
    for c in burst {
        probe(c, &mut burst_fates);
    }
    let accepted: Vec<_> = (0..5)
        .filter_map(|_| TcpStream::connect(addr).ok())
        .collect();

    for h in handles {
        h.join()
            .expect("worker 0 panicked")
            .expect("worker 0's stop returned an error");
    }
    runtime.shutdown();
    assert_eq!(
        (burst_fates.served, burst_fates.silent),
        (0, 0),
        "burst {burst_fates:?}"
    );
    assert!(
        accepted.is_empty(),
        "{} of 5 later connects were accepted",
        accepted.len()
    );
}
