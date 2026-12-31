//! A worker that requests its shutdown while connections are queued for it
//! leaves none of them open and silent: each one is served by another
//! worker or closed (RINGLINE-193).
//!
//! Each round launches two tick-free workers, makes a burst of 40 connects,
//! has worker 0 request its shutdown on its first accept, and probes every
//! client 1 s after worker 0 exits: a client that neither answers an echo
//! nor sees its connection end within 2 s is open and silent. One round by
//! default; `RINGLINE_193_ROUNDS=<n>` runs more and prints each round.

#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

struct ShutsDownWorkerZero {
    id: usize,
}

impl AsyncEventHandler for ShutsDownWorkerZero {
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
        ShutsDownWorkerZero { id }
    }
}

enum Fate {
    Served,
    Closed,
    Silent,
}

fn probe(mut s: TcpStream) -> Fate {
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    if s.write_all(b"ping").is_err() {
        return Fate::Closed;
    }
    let mut buf = [0u8; 4];
    match s.read(&mut buf) {
        Ok(0) => Fate::Closed,
        Ok(_) => Fate::Served,
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Fate::Silent,
        Err(_) => Fate::Closed,
    }
}

fn round() -> (usize, usize, usize) {
    let config = ConfigBuilder::new()
        .workers(2)
        .pin_to_core(false)
        .sq_entries(64)
        .cq_entries(256)
        .max_connections(64)
        .send_pool(64, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tick_timeout_us(0)
        .build()
        .expect("valid config");
    let (runtime, mut handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ShutsDownWorkerZero>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound");
    let clients: Vec<TcpStream> = (0..40)
        .map(|_| TcpStream::connect(addr).expect("connect"))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !handles[0].is_finished() {
        assert!(Instant::now() < deadline, "worker 0 never exited");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!handles[1].is_finished(), "worker 1 exited");
    std::thread::sleep(Duration::from_secs(1));
    let (mut served, mut closed, mut silent) = (0, 0, 0);
    for c in clients {
        match probe(c) {
            Fate::Served => served += 1,
            Fate::Closed => closed += 1,
            Fate::Silent => silent += 1,
        }
    }
    let rest = handles.split_off(1);
    common::join_workers_within(&runtime, handles, Duration::from_secs(1));
    runtime.shutdown();
    common::join_workers_within(&runtime, rest, Duration::from_secs(5));
    (served, closed, silent)
}

#[test]
fn queued_connections_of_a_worker_that_shuts_down_are_not_left_silent() {
    let rounds: usize = std::env::var("RINGLINE_193_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut total_silent = 0;
    for r in 0..rounds {
        let (served, closed, silent) = round();
        eprintln!("round {r}: served={served} closed={closed} silent={silent}");
        total_silent += silent;
    }
    assert_eq!(
        total_silent, 0,
        "clients left open and silent over {rounds} rounds"
    );
}
