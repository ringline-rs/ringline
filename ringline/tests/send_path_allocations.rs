#![allow(clippy::manual_async_fn)]
//! Heap allocations on the worker thread per echoed message, in steady
//! state, on the portable driver's plain TCP send path.
//!
//! A counting global allocator counts the allocations made on threads that
//! have set `COUNTING`, which the handler sets on the worker thread. A
//! client echoes a message over one connection until the worker's state has
//! grown to fit (warm-up), then echoes `ROUNDS` more, and the test checks the
//! allocations the worker made in those rounds. The allocator is
//! process-wide, so this file is its own test binary and holds one test.
//!
//! A single-buffer plaintext send allocates nothing in the driver or the
//! backend in steady state: the driver reuses the vectors of completed sends
//! (`Driver::spare_send_vecs`) and, in a `ringline_uring_backend` build,
//! `UringBackend` reuses the send states of finished operations
//! (`spare_sends`) and the driver copies the bytes into `SendCopyPool`
//! slots. Vectored, zero-copy and TLS sends are not counted here. On
//! `MioBackend` a plaintext `send` copies its bytes into a `Vec` the
//! connection's queue owns (`DriverCtx::send_inner`), which is one allocation
//! per send; the test allows that one there.

#![cfg(not(has_io_uring))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

struct CountingAlloc;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Whether allocations on this thread are counted. A `const` `Cell` with
    /// no destructor, so reading it from the allocator allocates nothing.
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

fn note_allocation() {
    // `try_with`: a thread that is exiting has no thread-locals left.
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: every method forwards to `System` with the caller's arguments.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: the caller's contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: the caller's contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        // SAFETY: the caller's contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Echoes every byte it receives, sending from inside `with_data`.
struct CountedEcho;

impl AsyncEventHandler for CountedEcho {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // This task runs on the worker thread: count its allocations,
            // the event loop's included, from here on.
            COUNTING.with(|c| c.set(true));
            let (mut tx, mut rx) = conn.split();
            loop {
                let n = rx
                    .with_data(|data| {
                        tx.send(data).expect("echo send");
                        ParseResult::Consumed(data.len())
                    })
                    .await;
                if n == 0 {
                    break;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        CountedEcho
    }
}

const MESSAGE: usize = 256;
const WARMUP: usize = 2_000;
const ROUNDS: usize = 20_000;

/// Allocations the worker may make per echoed message beyond the send path:
/// on `MioBackend`, the `Vec` a plaintext `send` copies its bytes into.
#[cfg(uring_engine_only)]
const ALLOWED_PER_ROUND: usize = 0;
#[cfg(not(uring_engine_only))]
const ALLOWED_PER_ROUND: usize = 1;

fn echo(stream: &mut TcpStream, msg: &[u8], buf: &mut [u8]) {
    stream.write_all(msg).expect("write");
    stream.read_exact(buf).expect("read the echo");
    assert_eq!(buf, msg, "echoed bytes differ");
}

#[test]
fn steady_state_echo_allocates_nothing_per_send() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<CountedEcho>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_nodelay(true).expect("nodelay");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let msg: Vec<u8> = (0..MESSAGE).map(|i| (i % 251) as u8).collect();
    let mut buf = vec![0u8; MESSAGE];

    for _ in 0..WARMUP {
        echo(&mut stream, &msg, &mut buf);
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..ROUNDS {
        echo(&mut stream, &msg, &mut buf);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);

    drop(stream);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }

    let made = after - before;
    let allowed = ROUNDS * ALLOWED_PER_ROUND;
    // Allocations that do not recur per message (a table growing, a log
    // line) are tolerated up to one per hundred rounds.
    let slack = ROUNDS / 100;
    eprintln!(
        "worker allocations in {ROUNDS} echoed messages of {MESSAGE} bytes: {made} \
         ({:.3} per message; allowed {ALLOWED_PER_ROUND} per message + {slack})",
        made as f64 / ROUNDS as f64
    );
    assert!(
        made as usize <= allowed + slack,
        "the worker made {made} heap allocations in {ROUNDS} echoed messages \
         ({:.3} per message), more than {ALLOWED_PER_ROUND} per message + {slack}",
        made as f64 / ROUNDS as f64
    );
}
