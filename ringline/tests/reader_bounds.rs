#![allow(clippy::manual_async_fn)]
//! Reader bounds and unwind safety (D12 and PL9 in
//! `docs/journal/2026-11-send-recv-paradigms-audit.md`).
//!
//! - D12: a closure that returns `Consumed(n)` for more bytes than it was
//!   shown consumes the bytes shown, and the reader returns their count,
//!   including the empty call at end of stream, which returns `0`.
//! - PL9: a `with_bytes` callback that panics leaves the buffered bytes in
//!   the accumulator, so a later read on the same connection sees them.
//!
//! Its own test binary: each test launches a runtime whose `on_accept` reads
//! the statics below.

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, Config, ConfigBuilder, Connection, ParseResult, RecvHalf, RinglineBuilder,
};

/// Tests share the statics below, so they run one at a time under `cargo test`.
static SERIAL: Mutex<()> = Mutex::new(());
/// What the handler does: one of the `MODE_*` constants.
static MODE: AtomicU8 = AtomicU8::new(0);
/// What the handler recorded, or an error string.
static OUTCOME: Mutex<Option<Result<Outcome, String>>> = Mutex::new(None);

const MODE_DATA: u8 = 1;
const MODE_DATA_RESULT: u8 = 2;
const MODE_BYTES: u8 = 3;
const MODE_TRY: u8 = 4;
const MODE_BYTES_PANIC: u8 = 5;
const MODE_DATA_FORWARD_PANIC: u8 = 6;
const MODE_TRY_FORWARD_PANIC: u8 = 7;

/// How far past the bytes shown the over-long closures claim to consume.
const OVER: usize = 100;

#[derive(Debug, PartialEq, Eq, Clone)]
struct Outcome {
    /// What the first read returned.
    first: usize,
    /// The bytes the second read was shown.
    second: Vec<u8>,
    /// What the read at end of stream returned.
    eof: usize,
}

fn config() -> Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .build()
        .expect("valid config")
}

fn record(outcome: Result<Outcome, String>) {
    let mut slot = OUTCOME.lock().unwrap();
    if slot.is_none() {
        *slot = Some(outcome);
    }
}

/// Records an error when the task's future is dropped or panics before it
/// recorded an outcome.
struct DropMarker;

impl Drop for DropMarker {
    fn drop(&mut self) {
        record(Err("the task ended without recording an outcome".into()));
    }
}

/// Reads at least `n` bytes and returns them, consuming them.
async fn read_exact(rx: &mut RecvHalf, n: usize) -> Vec<u8> {
    let mut seen = Vec::new();
    rx.with_data(|d| {
        if d.len() < n {
            return ParseResult::NeedMore;
        }
        seen = d.to_vec();
        ParseResult::Consumed(d.len())
    })
    .await;
    seen
}

/// The first read, in the way `mode` selects, of the 5 bytes `hello`.
async fn first_read(rx: &mut RecvHalf, tx: &mut ringline::SendHalf, mode: u8) -> usize {
    match mode {
        MODE_DATA => rx.with_data(|d| over_long(d.len(), 5)).await,
        MODE_DATA_RESULT => rx
            .with_data_result(|d| over_long(d.len(), 5))
            .await
            .expect("no error"),
        MODE_BYTES => rx.with_bytes(|b| over_long(b.len(), 5)).await,
        MODE_TRY => loop {
            rx.recv_ready().await;
            match rx.try_with_data(|d| over_long(d.len(), 5)) {
                Some(ParseResult::Consumed(n)) if n > 0 => break n,
                _ => continue,
            }
        },
        MODE_BYTES_PANIC => {
            let mut fut = rx.with_bytes(|b| {
                if b.len() < 5 {
                    return ParseResult::NeedMore;
                }
                panic!("the parser panics (expected by the test)")
            });
            let caught = std::future::poll_fn(|cx| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| Pin::new(&mut fut).poll(cx))) {
                    Ok(Poll::Ready(n)) => Poll::Ready(Ok(n)),
                    Ok(Poll::Pending) => Poll::Pending,
                    Err(_) => Poll::Ready(Err(())),
                }
            })
            .await;
            assert!(caught.is_err(), "the callback did not panic");
            // The bytes the panicking callback was shown are still buffered.
            read_exact(rx, 5).await.len()
        }
        MODE_DATA_FORWARD_PANIC => {
            let mut fut = rx.with_data(|d| {
                if d.len() < 5 {
                    return ParseResult::NeedMore;
                }
                // On io_uring this detaches the whole accumulator and records
                // the count the delivery path subtracts from the next consume.
                tx.forward_recv_buf(d).expect("forward");
                panic!("the parser panics after forwarding (expected by the test)")
            });
            let caught = std::future::poll_fn(|cx| {
                match std::panic::catch_unwind(AssertUnwindSafe(|| Pin::new(&mut fut).poll(cx))) {
                    Ok(Poll::Ready(n)) => Poll::Ready(Ok(n)),
                    Ok(Poll::Pending) => Poll::Pending,
                    Err(_) => Poll::Ready(Err(())),
                }
            })
            .await;
            assert!(caught.is_err(), "the callback did not panic");
            5
        }
        MODE_TRY_FORWARD_PANIC => loop {
            rx.recv_ready().await;
            let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
                rx.try_with_data(|d| {
                    if d.len() < 5 {
                        return ParseResult::NeedMore;
                    }
                    tx.forward_recv_buf(d).expect("forward");
                    panic!("the parser panics after forwarding (expected by the test)")
                })
            }));
            if caught.is_err() {
                break 5;
            }
        },
        other => panic!("unknown mode {other}"),
    }
}

/// Whether `mode` forwards `hello` and then panics.
fn forwards(mode: u8) -> bool {
    mode == MODE_DATA_FORWARD_PANIC || mode == MODE_TRY_FORWARD_PANIC
}

/// `Consumed` for `OVER` bytes more than the `len` shown, once `want` bytes
/// are buffered.
fn over_long(len: usize, want: usize) -> ParseResult {
    if len < want {
        ParseResult::NeedMore
    } else {
        ParseResult::Consumed(len + OVER)
    }
}

/// The read at end of stream, in the way `mode` selects. Its closure claims
/// `OVER` bytes for the empty call.
async fn eof_read(rx: &mut RecvHalf, mode: u8) -> usize {
    let f = |d: &[u8]| ParseResult::Consumed(d.len() + OVER);
    match mode {
        MODE_DATA_RESULT => rx.with_data_result(f).await.expect("clean close"),
        MODE_BYTES | MODE_BYTES_PANIC => {
            rx.with_bytes(|b| ParseResult::Consumed(b.len() + OVER))
                .await
        }
        // `try_with_data` does not call its closure with nothing buffered.
        _ => rx.with_data(f).await,
    }
}

struct Reader;

impl AsyncEventHandler for Reader {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _marker = DropMarker;
            let mode = MODE.load(Ordering::SeqCst);
            let (mut tx, mut rx) = conn.split();
            let run = async {
                let first = first_read(&mut rx, &mut tx, mode).await;
                // The peer sends `world` once it reads this byte (after the
                // forwarded `hello`, in the modes `forwards` names).
                tx.send(b"k").expect("send");
                if forwards(mode) {
                    // Everything delivered from here to the end of stream.
                    let mut second = Vec::new();
                    while rx
                        .with_data(|d| {
                            second.extend_from_slice(d);
                            ParseResult::Consumed(d.len())
                        })
                        .await
                        > 0
                    {}
                    return Outcome {
                        first,
                        second,
                        eof: 0,
                    };
                }
                let second = read_exact(&mut rx, 5).await;
                tx.send(b"k").expect("send");
                let eof = eof_read(&mut rx, mode).await;
                Outcome { first, second, eof }
            };
            match ringline::timeout(Duration::from_secs(5), run).await {
                Ok(outcome) => record(Ok(outcome)),
                Err(_) => record(Err("the reads timed out".into())),
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Reader
    }
}

fn read_byte(peer: &mut TcpStream, expected: u8) {
    let mut b = [0u8; 1];
    peer.read_exact(&mut b).expect("reply");
    assert_eq!(b[0], expected);
}

fn run(mode: u8) -> Outcome {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    MODE.store(mode, Ordering::SeqCst);
    *OUTCOME.lock().unwrap() = None;

    let (runtime, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Reader>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut peer = TcpStream::connect(addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.write_all(b"hello").unwrap();
    if forwards(mode) {
        let mut echoed = [0u8; 5];
        peer.read_exact(&mut echoed).expect("forwarded bytes");
        assert_eq!(&echoed, b"hello");
    }
    read_byte(&mut peer, b'k');
    peer.write_all(b"world").unwrap();
    if !forwards(mode) {
        read_byte(&mut peer, b'k');
    }
    peer.shutdown(Shutdown::Write).unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let outcome = loop {
        if let Some(outcome) = OUTCOME.lock().unwrap().clone() {
            break outcome;
        }
        assert!(Instant::now() < deadline, "the handler recorded nothing");
        std::thread::sleep(Duration::from_millis(10));
    };
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    drop(peer);
    outcome.unwrap_or_else(|e| panic!("mode {mode}: {e}"))
}

fn expected(first: usize) -> Outcome {
    Outcome {
        first,
        second: b"world".to_vec(),
        eof: 0,
    }
}

#[test]
fn with_data_clamps_an_over_long_consumed() {
    assert_eq!(run(MODE_DATA), expected(5));
}

#[test]
fn with_data_result_clamps_an_over_long_consumed() {
    assert_eq!(run(MODE_DATA_RESULT), expected(5));
}

#[test]
fn with_bytes_clamps_an_over_long_consumed() {
    assert_eq!(run(MODE_BYTES), expected(5));
}

#[test]
fn try_with_data_clamps_an_over_long_consumed() {
    assert_eq!(run(MODE_TRY), expected(5));
}

/// The bytes a panicking `with_bytes` callback was shown are read again.
#[test]
fn a_panicking_with_bytes_callback_leaves_the_bytes_buffered() {
    assert_eq!(run(MODE_BYTES_PANIC), expected(5));
}

/// On io_uring, and in the `ringline_uring_backend` build, a `with_data`
/// callback that forwards the whole accumulator zero-copy and then panics
/// must not leave the forwarded count for the next read, which would then
/// consume nothing and deliver its bytes twice. The forward took `hello` out
/// of the accumulator, so only `world` follows. On mio otherwise the forward
/// copies, the panic consumed nothing, and `hello` is read again; there the
/// test is a control.
#[test]
fn a_panicking_with_data_callback_after_a_forward_leaves_no_stale_count() {
    assert_eq!(run(MODE_DATA_FORWARD_PANIC), after_forward());
}

/// The same for `try_with_data`.
#[test]
fn a_panicking_try_with_data_callback_after_a_forward_leaves_no_stale_count() {
    assert_eq!(run(MODE_TRY_FORWARD_PANIC), after_forward());
}

/// What the forward tests read after the panic.
fn after_forward() -> Outcome {
    let second = if cfg!(any(has_io_uring, uring_engine_only)) {
        b"world".to_vec()
    } else {
        b"helloworld".to_vec()
    };
    Outcome {
        first: 5,
        second,
        eof: 0,
    }
}
