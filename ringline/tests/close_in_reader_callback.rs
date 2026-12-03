#![allow(clippy::manual_async_fn)]
//! A reader callback that closes its own connection and returns `NeedMore`
//! resolves the read to `0`: the close finishes the read half, so the rest of
//! the message is not coming (F21 in
//! `docs/journal/2026-11-send-recv-paradigms-audit.md`).
//!
//! Its own test binary: each test launches a runtime whose `on_accept` reads
//! the statics below.

mod common;

use std::future::Future;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, Config, ConfigBuilder, Connection, ParseResult, RinglineBuilder,
};

/// Tests share the statics below, so they run one at a time under `cargo test`.
static SERIAL: Mutex<()> = Mutex::new(());
/// Which reader the task uses: `READER_DATA` or `READER_BYTES`.
static READER: AtomicU8 = AtomicU8::new(0);
/// What the read resolved to, or `DROPPED` if the task was dropped first.
static OUTCOME: Mutex<Option<Outcome>> = Mutex::new(None);

const READER_DATA: u8 = 1;
const READER_BYTES: u8 = 2;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Outcome {
    Resolved(usize),
    TimedOut,
    Dropped,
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

fn record(outcome: Outcome) {
    let mut slot = OUTCOME.lock().unwrap();
    if slot.is_none() {
        *slot = Some(outcome);
    }
}

/// Records `Dropped` when the task's future is dropped before the read
/// resolved.
struct DropMarker;

impl Drop for DropMarker {
    fn drop(&mut self) {
        record(Outcome::Dropped);
    }
}

/// Reads an accepted connection with the reader `READER` selects, and in the
/// callback closes the connection and asks for more bytes. A connection's
/// task is dropped when its slot is released, so a read that parks instead
/// of resolving is recorded as `Dropped`.
struct ClosesInCallback;

impl AsyncEventHandler for ClosesInCallback {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _marker = DropMarker;
            let (mut tx, mut rx) = conn.split();
            let read = async {
                match READER.load(Ordering::SeqCst) {
                    READER_DATA => {
                        rx.with_data(|_| {
                            tx.close();
                            ParseResult::NeedMore
                        })
                        .await
                    }
                    READER_BYTES => {
                        rx.with_bytes(|_| {
                            tx.close();
                            ParseResult::NeedMore
                        })
                        .await
                    }
                    other => panic!("unknown reader {other}"),
                }
            };
            match ringline::timeout(Duration::from_secs(2), read).await {
                Ok(n) => record(Outcome::Resolved(n)),
                Err(_) => record(Outcome::TimedOut),
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ClosesInCallback
    }
}

fn run(reader: u8) -> Outcome {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    READER.store(reader, Ordering::SeqCst);
    *OUTCOME.lock().unwrap() = None;

    let (runtime, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ClosesInCallback>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut peer = TcpStream::connect(addr).unwrap();
    // An incomplete message: the callback sees bytes and asks for more.
    peer.write_all(b"partial").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let outcome = loop {
        if let Some(outcome) = *OUTCOME.lock().unwrap() {
            break outcome;
        }
        assert!(
            Instant::now() < deadline,
            "the read neither resolved nor timed out"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    drop(peer);
    outcome
}

/// The control: `with_data` reads `recv_finished()` after its callback.
#[test]
fn with_data_resolves_zero_when_the_callback_closes() {
    assert_eq!(run(READER_DATA), Outcome::Resolved(0));
}

/// Before the fix `with_bytes` used the `recv_finished()` it read before the
/// callback and parked, and the close released the connection and dropped
/// its task.
#[test]
fn with_bytes_resolves_zero_when_the_callback_closes() {
    assert_eq!(run(READER_BYTES), Outcome::Resolved(0));
}
