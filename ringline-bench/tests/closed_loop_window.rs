//! The closed-loop client's `total_ops` counts exactly the operations that
//! completed in the measured window (RINGLINE-158).
//!
//! The server here is a `std` echo server that answers in two phases. Each
//! connection gets [`WARM`] answers as soon as it sends, during the client's
//! warmup. The server then holds the connection's next request, which the
//! closed-loop client sends only once it has completed the last warmup
//! answer, and keeps the window shut (`WindowHooks::before_open`) until it
//! holds such a request on every connection. Once the window is open
//! (`WindowHooks::opened`), it answers `window_answers(i)` requests, fewer
//! than 256, and reads the request the client sends once it has completed
//! the last of them. Even connections are then closed and odd ones held open
//! with that request unanswered. The window is held open
//! (`WindowHooks::before_close`) until the server has read such a request on
//! every connection. So the operations completed in the window number
//! exactly the sum of `window_answers(i)`, however slowly the host runs
//! either phase (RINGLINE-174).
//!
//! The test does not cover the window's end: every answer has completed
//! before it, so it still passes with `measure.store(false, ..)` removed from
//! `run_bench_ringline`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline_bench::client::{WindowHooks, run_bench_with_hooks};

const CONNS: usize = 64;
const MSG: usize = 64;
/// Answers per connection in warmup: not a multiple of 256.
const WARM: u64 = 37;
const WARMUP: Duration = Duration::from_secs(1);
const DURATION: Duration = Duration::from_secs(2);
/// How long `before_open` waits for every connection to finish its warmup,
/// and `before_close` for every connection to finish its window answers,
/// before letting the window open or close anyway, which fails the test.
const PHASE_BOUND: Duration = Duration::from_secs(60);

/// Answers in the window for the connection whose first request was `i`th.
fn window_answers(i: usize) -> u64 {
    5 + (i % 7) as u64
}

struct Shared {
    /// Connections that sent a request, in the order of their first one.
    next_index: AtomicUsize,
    /// Connections whose client completed every warmup answer: the server
    /// holds a request from it, sent after the last one.
    warm_done: AtomicUsize,
    /// Set by `WindowHooks::opened`.
    open: AtomicBool,
    /// Connections whose client completed every window answer: the server
    /// read a request from it, sent after the last one.
    window_done: AtomicUsize,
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
    let i = shared.next_index.fetch_add(1, Ordering::Relaxed);
    for n in 0..WARM {
        if (n > 0 && s.read_exact(&mut buf).is_err()) || s.write_all(&buf).is_err() {
            return;
        }
    }
    // The client sends this request only after completing the last warmup
    // answer, so none of them is still in flight once it has arrived.
    if s.read_exact(&mut buf).is_err() {
        return;
    }
    shared.warm_done.fetch_add(1, Ordering::SeqCst);
    while !shared.open.load(Ordering::SeqCst) {
        if shared.done.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    for n in 0..window_answers(i) {
        if (n > 0 && s.read_exact(&mut buf).is_err()) || s.write_all(&buf).is_err() {
            return;
        }
        shared.window_sent.fetch_add(1, Ordering::Relaxed);
    }
    // Sent only after the client completed the last window answer.
    if s.read_exact(&mut buf).is_err() {
        return;
    }
    shared.window_done.fetch_add(1, Ordering::SeqCst);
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
fn run_once() -> Option<(ringline_bench::stats::BenchResult, usize, usize, u64)> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = Arc::new(Shared {
        next_index: AtomicUsize::new(0),
        warm_done: AtomicUsize::new(0),
        open: AtomicBool::new(false),
        window_done: AtomicUsize::new(0),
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

    let wait_for_all = |count: &AtomicUsize| {
        let bound = Instant::now() + PHASE_BOUND;
        while count.load(Ordering::SeqCst) < CONNS && Instant::now() < bound {
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let before_open = || wait_for_all(&shared.warm_done);
    let opened = || shared.open.store(true, Ordering::SeqCst);
    let before_close = || wait_for_all(&shared.window_done);
    let result = run_bench_with_hooks(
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
        WindowHooks {
            before_open: &before_open,
            opened: &opened,
            before_close: &before_close,
        },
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
    Some((
        result,
        shared.warm_done.load(Ordering::SeqCst),
        shared.window_done.load(Ordering::SeqCst),
        shared.window_sent.load(Ordering::Relaxed),
    ))
}

#[test]
fn closed_loop_counts_the_window_only() {
    let (result, warm_done, window_done, window_sent) = (0..50)
        .find_map(|_| run_once())
        .expect("client runtime failed to launch 50 times");

    let expected: u64 = (0..CONNS).map(window_answers).sum();
    assert_eq!(
        warm_done, CONNS,
        "every connection finished its warmup within {PHASE_BOUND:?}"
    );
    assert_eq!(
        window_done, CONNS,
        "every connection finished its window answers within {PHASE_BOUND:?}"
    );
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
