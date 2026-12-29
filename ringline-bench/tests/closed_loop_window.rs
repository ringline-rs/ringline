//! The closed-loop client's `total_ops` counts exactly the operations that
//! completed in the measured window (RINGLINE-158).
//!
//! The server here is a `std` echo server that answers in two bursts. Each
//! connection gets [`WARM`] answers as soon as it sends, during the client's
//! warmup, then nothing until [`PHASE_B`] after the first request, which is
//! inside the measured window. It then gets `window_answers(i)` more answers,
//! fewer than 256, after which even connections are closed and odd ones are
//! held open with a request unanswered. So the operations completed in the
//! window number exactly the sum of `window_answers(i)`.
//!
//! The test does not cover the window's end: every answer has gone out well
//! before it, so it still passes with `measure.store(false, ..)` removed from
//! `run_bench_ringline`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ringline_bench::client::run_bench;

const CONNS: usize = 64;
const MSG: usize = 64;
/// Answers per connection in warmup: not a multiple of 256.
const WARM: u64 = 37;
const WARMUP: Duration = Duration::from_secs(1);
const DURATION: Duration = Duration::from_secs(2);
/// When the window's answers go out, from the first request. With the first
/// request at the warmup's start, they go out 0.5 s into the window and
/// 1.5 s before its end. A first request `d` after the warmup's start moves
/// them `d` later, and nothing orders the two: the client's runtime makes
/// its connections on its own threads, and the warmup's clock starts when
/// `RinglineClientRuntime::start` returns. The test fails when `d` is more
/// than about 1 s, less the time the warmup answers take (they then complete
/// in the window and are counted), or less than -0.5 s (the window's answers
/// then go out in the warmup).
const PHASE_B: Duration = Duration::from_millis(1500);

/// Answers in the window for the connection whose first request was `i`th.
fn window_answers(i: usize) -> u64 {
    5 + (i % 7) as u64
}

struct Shared {
    /// When the first request arrived.
    first: OnceLock<Instant>,
    /// Connections that sent a request, in the order of their first one.
    next_index: AtomicUsize,
    /// Answers sent in the window, over every connection.
    window_sent: AtomicU64,
    /// Set when the run is over; held connections are then dropped.
    done: AtomicBool,
}

/// Serve one connection; returns when it has been answered, or at once for
/// `run_bench`'s readiness probe, which closes without sending.
fn serve(mut s: TcpStream, shared: Arc<Shared>) {
    let mut buf = [0u8; MSG];
    if s.read_exact(&mut buf).is_err() {
        return;
    }
    let first = *shared.first.get_or_init(Instant::now);
    let i = shared.next_index.fetch_add(1, Ordering::Relaxed);
    let answer = |s: &mut TcpStream, buf: &mut [u8; MSG], read: bool| -> bool {
        (!read || s.read_exact(buf).is_ok()) && s.write_all(buf).is_ok()
    };
    for n in 0..WARM {
        if !answer(&mut s, &mut buf, n > 0) {
            return;
        }
    }
    std::thread::sleep(PHASE_B.saturating_sub(first.elapsed()));
    for _ in 0..window_answers(i) {
        if !answer(&mut s, &mut buf, true) {
            return;
        }
        shared.window_sent.fetch_add(1, Ordering::Relaxed);
    }
    if i % 2 == 1 {
        while !shared.done.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// One run of the client against a fresh server: `None` when no request
/// arrived, which is a client runtime that did not launch (ring setup can
/// fail with `ENOMEM` while other processes hold the user's
/// `RLIMIT_MEMLOCK`).
fn run_once() -> Option<(ringline_bench::stats::BenchResult, u64)> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Shared {
        first: OnceLock::new(),
        next_index: AtomicUsize::new(0),
        window_sent: AtomicU64::new(0),
        done: AtomicBool::new(false),
    });
    let acceptor = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let mut conns = Vec::new();
            // The readiness probe and CONNS connections.
            for _ in 0..=CONNS {
                let Ok((s, _)) = listener.accept() else { break };
                let shared = shared.clone();
                conns.push(std::thread::spawn(move || serve(s, shared)));
            }
            conns
        })
    };

    let result = run_bench(
        &addr.to_string(),
        CONNS,
        MSG,
        1,
        WARMUP,
        DURATION,
        1,
        None,
        1,
        false,
        None,
    );

    shared.done.store(true, Ordering::Relaxed);
    if shared.next_index.load(Ordering::Relaxed) == 0 {
        // Unblock the acceptor, which still waits for the client's
        // connections.
        for _ in 0..=CONNS {
            let _ = TcpStream::connect(addr);
        }
        for t in acceptor.join().unwrap() {
            t.join().unwrap();
        }
        return None;
    }
    for t in acceptor.join().unwrap() {
        t.join().unwrap();
    }
    assert_eq!(
        shared.next_index.load(Ordering::Relaxed),
        CONNS,
        "every connection sent a request"
    );
    Some((result, shared.window_sent.load(Ordering::Relaxed)))
}

#[test]
fn closed_loop_counts_the_window_only() {
    let (result, window_sent) = (0..50)
        .find_map(|_| run_once())
        .expect("client runtime failed to launch 50 times");

    let expected: u64 = (0..CONNS).map(window_answers).sum();
    assert_eq!(window_sent, expected, "the server sent every window answer");
    assert_eq!(result.connect_failures, 0);
    // Every answer sent in the window, on connections closed afterwards
    // and on connections still waiting at the end, and no warmup answer.
    assert_eq!(
        result.total_ops,
        expected,
        "total_ops is the sum of the per-connection window counts ({expected}); \
         the warmup answers were {}",
        WARM * CONNS as u64
    );
    // One latency sample per counted operation.
    assert_eq!(result.latency.count, expected);
}
